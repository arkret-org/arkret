from __future__ import annotations

import sys
import unittest


# --- Suite section: check_object_member_source_gates ---
"""Mutation probes for per-object patch ownership and member-source closure."""


import copy
import sys
import unittest
from pathlib import Path

CHECK_OBJECT_MEMBER_SOURCE_GATES_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(CHECK_OBJECT_MEMBER_SOURCE_GATES_ROOT))
from tools.artifact_lint import proof_context_schemas as gate
from tools.artifact_lint import schemas as frontier_gate

CHECK_OBJECT_MEMBER_SOURCE_GATES_EVENT_KINDS = gate.EVENT_KIND_REGISTRY
REDUCER_PATHS = gate.REDUCER_MANAGED_PATH_REGISTRY

STRAND_UPDATE = "ak.strand.update"


def _row(registry: dict, kind: str) -> dict:
    for row in registry["event_kinds"]:
        if row["event_kind"] == kind:
            return row
    raise AssertionError(f"{kind} is not a registered Event kind")


def _write(registry: dict, kind: str, family: str = "strand") -> dict:
    for write in _row(registry, kind).get("state_writes") or ():
        if write.get("state_family") == family:
            return write
    raise AssertionError(f"{kind} declares no write of {family}")


def _object_row(registry: dict, object_kind: str) -> dict:
    for row in registry["objects"]:
        if row["object_kind"] == object_kind:
            return row
    raise AssertionError(f"{object_kind} has no reducer-managed path row")


class _Harness(unittest.TestCase):
    """Run one gate with zero or more registries swapped for mutated copies."""

    check = None

    def _run(self, mutations: dict[Path, object] | None = None) -> list[str]:
        original = gate.load_json
        documents: dict[Path, object] = {}
        for path, mutate in (mutations or {}).items():
            document = copy.deepcopy(original(gate.Lint(), path))
            mutate(document)
            documents[path.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original(lint, path))

        gate.load_json = load_json_with_mutation
        try:
            lint = gate.Lint()
            type(self).check(lint)
            return lint.errors
        finally:
            gate.load_json = original

    def _newly_reported(self, mutations: dict[Path, object]) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(mutations)) - baseline)

    def assertNewFailure(self, mutations: dict[Path, object], fragment: str) -> None:
        reported = self._newly_reported(mutations)
        self.assertTrue(reported, "the mutation reported nothing new")
        self.assertTrue(
            any(fragment in message for message in reported),
            f"no new error mentions {fragment!r}; got {reported}",
        )


class ReducerManagedPathSolveTest(_Harness):
    """The forbidden set is solved per object, from the registry's own rules."""

    check = staticmethod(gate.check_result_write_contracts)

    def test_the_live_registry_is_clean(self) -> None:
        self.assertEqual(self._run(), [])

    def test_object_specific_bans_do_not_spread_to_other_families(self) -> None:
        def forbid_fields_on_space(document: dict) -> None:
            _object_row(document, "space")["forbidden_patch_paths"].append({
                "path": "fields",
                "basis": "probe",
                "reason_code": "patch_path_reducer_managed",
                "owner_kind": "event_kind",
                "owner": "ak.space.update",
                "schema_enforced": False,
                "description": "Test one object's own patch surface.",
            })

        errors = self._newly_reported({REDUCER_PATHS: forbid_fields_on_space})
        self.assertTrue(any("ak.space.update" in item for item in errors), errors)
        self.assertFalse(any("ak.strand.update" in item for item in errors), errors)

    def test_reaching_under_a_banned_path_is_refused(self) -> None:
        """``created_by`` is reducer-managed, so ``created_by.account_id`` is not a way in.

        This projection's grammar is stricter still -- ``allowed_paths`` here are
        top-level member names -- so the dotted spelling is refused one layer
        earlier than the ownership solve. Both layers matter: the registry's own
        forbidden paths MAY be dotted, and the ownership solve is what has to
        cover those.
        """

        def reach_under_a_banned_path(document: dict) -> None:
            write = _write(document, STRAND_UPDATE)
            write["state_projection"]["allowed_paths"].append("created_by.account_id")

        self.assertNewFailure({CHECK_OBJECT_MEMBER_SOURCE_GATES_EVENT_KINDS: reach_under_a_banned_path}, "allowed_paths")

    def test_a_banned_path_covers_its_descendants_and_not_its_namesakes(self) -> None:
        """The subtree test is a dotted-prefix test, not a substring test."""

        forbidden = {"created_by", "layout.columns"}
        self.assertTrue(gate._names_a_forbidden_path("created_by", forbidden))
        self.assertTrue(gate._names_a_forbidden_path("created_by.account_id", forbidden))
        self.assertTrue(
            gate._names_a_forbidden_path("layout.columns.width", forbidden)
        )
        self.assertFalse(gate._names_a_forbidden_path("created_byte", forbidden))
        self.assertFalse(gate._names_a_forbidden_path("layout", forbidden))

    def test_a_write_without_a_value_schema_cannot_resolve_its_target(self) -> None:
        """No fallback to a flat set, and no fallback to an empty one.

        Both fallbacks are silent in opposite directions: a flat set forbids
        names this object never reserved, an empty set forbids nothing at all.
        """

        def drop_the_value_schema(document: dict) -> None:
            _write(document, STRAND_UPDATE).pop("value_schema_ref")

        self.assertNewFailure({CHECK_OBJECT_MEMBER_SOURCE_GATES_EVENT_KINDS: drop_the_value_schema}, "value_schema_ref")

    def test_the_family_and_the_value_schema_must_agree(self) -> None:
        def disagree(document: dict) -> None:
            _object_row(document, "strand")["state_family"] = "realm_profile"

        self.assertNewFailure({REDUCER_PATHS: disagree}, "state_family")


class ValueMemberClosureTest(_Harness):
    """Every member of a covered value has a source on every write."""

    check = staticmethod(gate.check_result_value_member_closure)

    def test_the_live_registry_is_clean(self) -> None:
        self.assertEqual(self._run(), [])

    def test_a_write_that_stops_maintaining_update_metadata_turns_red(self) -> None:
        """``always_maintained`` is what a required-members rule cannot say.

        ``updated_by`` is optional in the value schema, so a required-member
        accounting would never ask for it. Dropping its producer from one write
        leaves a family where the member is set once at create and then points
        at the wrong Actor after every later write -- while every other gate
        stays green.
        """

        def drop_the_producer(document: dict) -> None:
            write = _write(document, STRAND_UPDATE)
            write["derived_members"] = [
                item for item in write["derived_members"] if item.get("name") != "updated_by"
            ]

        self.assertNewFailure({CHECK_OBJECT_MEMBER_SOURCE_GATES_EVENT_KINDS: drop_the_producer}, "updated_by")

    def test_an_unregistered_kind_may_not_produce_the_transition_time(self) -> None:
        """``state_changed_at`` belongs to the one registered transition carrier."""

        def add_a_second_producer(document: dict) -> None:
            _write(document, STRAND_UPDATE)["derived_members"].append(
                {"name": "state_changed_at", "derivation": "object_state_transition_time"}
            )

        self.assertNewFailure({CHECK_OBJECT_MEMBER_SOURCE_GATES_EVENT_KINDS: add_a_second_producer}, "state_changed_at")

    def test_create_input_cannot_claim_a_reducer_managed_field(self) -> None:
        def author_creator(document: dict) -> None:
            write = _write(document, "ak.strand.create")
            write["state_projection"]["value_projection"]["members"].append({
                "name": "created_by",
                "field": "payload.object.created_by",
            })

        self.assertNewFailure({CHECK_OBJECT_MEMBER_SOURCE_GATES_EVENT_KINDS: author_creator}, "created_by")

    def test_a_later_write_may_not_re_derive_a_create_locked_member(self) -> None:
        def re_derive_at_update(document: dict) -> None:
            write = _write(document, STRAND_UPDATE)
            write["retained_members"] = [
                name for name in write["retained_members"] if name != "created_at"
            ]
            write["derived_members"].append(
                {"name": "created_at", "derivation": "object_create_time"}
            )

        self.assertNewFailure({CHECK_OBJECT_MEMBER_SOURCE_GATES_EVENT_KINDS: re_derive_at_update}, "created_at")

    def test_a_later_write_must_carry_a_create_locked_member(self) -> None:
        """Dropping the retention is not "the member is optional here".

        The value schema requires ``created_at``, and the update projection is a
        patch that cannot reach it, so a write that neither retains nor derives
        it describes a result the reducer cannot produce.
        """

        def stop_retaining(document: dict) -> None:
            write = _write(document, STRAND_UPDATE)
            write["retained_members"] = [
                name for name in write["retained_members"] if name != "created_at"
            ]

        self.assertNewFailure({CHECK_OBJECT_MEMBER_SOURCE_GATES_EVENT_KINDS: stop_retaining}, "created_at")

    def test_a_member_may_not_hold_two_roles_on_one_write(self) -> None:
        def derive_and_retain(document: dict) -> None:
            _write(document, STRAND_UPDATE)["retained_members"].append("updated_by")

        self.assertNewFailure({CHECK_OBJECT_MEMBER_SOURCE_GATES_EVENT_KINDS: derive_and_retain}, "updated_by")

    def test_a_declared_maintenance_rule_needs_a_value_schema(self) -> None:
        """The coverage frontier is declared, so it cannot be widened silently."""

        def declare_maintenance_without_a_value(document: dict) -> None:
            row = _object_row(document, "strand")
            row.pop("value_schema_ref")
            row["value_schema_open_gap_owner"] = "probe"

        self.assertNewFailure(
            {REDUCER_PATHS: declare_maintenance_without_a_value}, "value_schema_ref"
        )


class ValueMemberFrontierTest(unittest.TestCase):
    """Mutation coverage for both measured/unmeasured frontier branches."""

    def _new_errors(self, mutate) -> list[str]:
        original = frontier_gate.load_json
        path = frontier_gate.REDUCER_MANAGED_REGISTRY_PATH.resolve()

        def run(with_mutation: bool) -> set[str]:
            document = copy.deepcopy(original(frontier_gate.Lint(), path))
            if with_mutation:
                mutate(document)

            def load(lint, requested):
                if requested.resolve() == path:
                    return document
                return original(lint, requested)

            frontier_gate.load_json = load
            try:
                lint = frontier_gate.Lint()
                frontier_gate.check_reducer_managed_path_registry(lint)
                return set(lint.errors)
            finally:
                frontier_gate.load_json = original

        return sorted(run(True) - run(False))

    def test_measured_family_cannot_keep_a_gap_owner(self) -> None:
        def reopen(document: dict) -> None:
            _object_row(document, "space")["value_schema_open_gap_owner"] = "probe"

        errors = self._new_errors(reopen)
        self.assertTrue(any("MUST NOT also name a gap owner" in item for item in errors), errors)

    def test_unmeasured_family_must_name_its_gap_owner(self) -> None:
        def silence(document: dict) -> None:
            _object_row(document, "space").pop("value_member_maintenance")

        self.assertTrue(any("does not measure this family" in item for item in self._new_errors(silence)))


# --- Suite section: check_state_family_writer_gate ---
"""Mutation tests for the writer direction of the current state contract.

`check_result_write_contracts` closes write -> family: a `state_writes[]` row
may only name a registered family. This file covers the other direction, which
is the one that actually decayed under `cell_writes[]` -- a family can carry a
closed selector/value schema, a resolvable `$defs` entry and a prose paragraph,
and still have no Event kind that produces it. Nothing in the pipeline used to
say so.

Every mutation test here reads as a delta against the live baseline rather than
as an absolute error count, so each one keeps testing its own proposition while
`state_writes[]` coverage is extended kind by kind.
"""


import copy
import sys
import unittest
from pathlib import Path

CHECK_STATE_FAMILY_WRITER_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(CHECK_STATE_FAMILY_WRITER_GATE_ROOT))

from tools.artifact_lint import proof_context_schemas as gate

CHECK_STATE_FAMILY_WRITER_GATE_EVENT_KINDS = gate.EVENT_KIND_REGISTRY
FAMILIES = gate.CURRENT_RESULT_REGISTRY


class StateFamilyWriterGateTest(unittest.TestCase):
    def _run(self, mutations=None) -> list[str]:
        mutations = mutations or {}
        original_load_json = gate.load_json
        documents = {}
        for path, mutate in mutations.items():
            document = copy.deepcopy(original_load_json(gate.Lint(), path))
            mutate(document)
            documents[path.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        gate.load_json = load_json_with_mutation
        try:
            lint = gate.Lint()
            gate.check_every_state_family_has_a_writer(lint)
            return lint.errors
        finally:
            gate.load_json = original_load_json

    def _newly_reported(self, mutations) -> list[str]:
        """Families this mutation makes writer-less, over whatever the baseline is."""
        baseline = set(self._run())
        return sorted(set(self._run(mutations)) - baseline)

    def _writers_of(self, family: str) -> list[str]:
        registry = gate.load_json(gate.Lint(), CHECK_STATE_FAMILY_WRITER_GATE_EVENT_KINDS)
        return [
            row["event_kind"]
            for row in registry["event_kinds"]
            if any(
                write.get("state_family") == family
                for write in row.get("state_writes") or ()
            )
        ]

    def test_the_live_registries_leave_no_family_unwritten(self) -> None:
        """Every registered family has at least one Event kind that produces it.

        This one is deliberately absolute. It is the whole point of the gate, and
        a registered family nobody writes is exactly the shell the gate exists to
        refuse.
        """
        self.assertEqual(self._run(), [])

    def test_a_family_that_loses_its_only_writer_is_reported(self) -> None:
        """Dropping the write makes the family a shell, and the gate must say so."""
        family = "realm_genesis"
        self.assertEqual(
            self._writers_of(family),
            ["ak.realm.create"],
            "fixture assumption: realm_genesis is written by exactly one kind",
        )

        def drop_the_write(registry):
            for row in registry["event_kinds"]:
                if row["event_kind"] != "ak.realm.create":
                    continue
                row["state_writes"] = [
                    write
                    for write in row["state_writes"]
                    if write.get("state_family") != family
                ]
                if not row["state_writes"]:
                    del row["state_writes"]

        reported = self._newly_reported({CHECK_STATE_FAMILY_WRITER_GATE_EVENT_KINDS: drop_the_write})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn(repr(family), reported[0])
        self.assertIn("no Event kind declares", reported[0])

    def test_a_family_registered_without_a_writer_is_reported(self) -> None:
        """Registering a family is not enough; someone has to produce it."""

        def register_an_unwritten_family(registry):
            registry["current_state_registry"]["state_kinds"].append(
                {
                    "state_kind": "hypothetical_family",
                    "schema_ref": (
                        "schemas/current-state.schema.json"
                        "#/$defs/current_realm_profile"
                    ),
                }
            )

        reported = self._newly_reported({FAMILIES: register_an_unwritten_family})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("'hypothetical_family'", reported[0])

    def test_a_second_writer_keeps_the_family_covered(self) -> None:
        """One writer is the floor, not the ceiling: extra writers stay silent."""

        def add_a_redundant_writer(registry):
            for row in registry["event_kinds"]:
                if row["event_kind"] != "ak.realm.lifecycle.set":
                    continue
                row["state_writes"] = [
                    *row["state_writes"],
                    {
                        "state_family": "realm_genesis",
                        "state_selector": None,
                        "state_projection": {
                            "kind": "set",
                            "value": {"field": "payload.object"},
                        },
                    }
                ]

        self.assertEqual(self._newly_reported({CHECK_STATE_FAMILY_WRITER_GATE_EVENT_KINDS: add_a_redundant_writer}), [])

    def test_a_write_that_names_no_family_stops_counting_as_a_writer(self) -> None:
        """A row missing `state_family` writes nothing, so its family goes bare.

        `check_result_write_contracts` separately reports the malformed row. The
        two findings are complementary, not duplicates: one says the row is
        ill-formed, this one says the family it was supposed to cover is now
        produced by nobody. Suppressing this one would let a typo silently
        uncover a family.
        """

        def blank_the_family(registry):
            for row in registry["event_kinds"]:
                for write in row.get("state_writes") or ():
                    if write.get("state_family") == "realm_settings":
                        del write["state_family"]

        reported = self._newly_reported({CHECK_STATE_FAMILY_WRITER_GATE_EVENT_KINDS: blank_the_family})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("'realm_settings'", reported[0])


# --- Suite section: test_local_signature_binding_fields ---
import sys
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TEST_LOCAL_SIGNATURE_BINDING_FIELDS_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_LOCAL_SIGNATURE_BINDING_FIELDS_ROOT))

from tools.artifact_lint import proof_context_schemas as gate
from tools.artifact_lint.core import ARTIFACTS, Lint, ROOT as TEST_LOCAL_SIGNATURE_BINDING_FIELDS_ROOT


class LocalSignatureBindingFieldsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.artifacts = Path(self.temporary.name) / "artifacts"
        for relative in (
            "registry/proof-context-registry.json",
            "registry/signature-alg-registry.json",
            "schemas/account-operations.schema.json",
        ):
            target = self.artifacts / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ARTIFACTS / relative, target)
        registry_path = self.artifacts / "registry/proof-context-registry.json"
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
        registry["domain_separations"] = [
            row
            for row in registry["domain_separations"]
            if row.get("domain") == "ak.identity_creation_control_proof.v1"
        ]
        registry_path.write_text(
            json.dumps(registry, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def read(self, relative: str) -> dict:
        return json.loads((self.artifacts / relative).read_text(encoding="utf-8"))

    def write(self, relative: str, value: dict) -> None:
        (self.artifacts / relative).write_text(
            json.dumps(value, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    def run_gate(self) -> list[str]:
        lint = Lint()
        with (
            patch.object(gate, "ARTIFACTS", self.artifacts),
            patch.object(gate, "PROOF_CONTEXT_REGISTRY", self.artifacts / "registry/proof-context-registry.json"),
        ):
            gate.check_local_signature_binding_fields_match_schema(lint)
        return lint.errors

    def mutate_identity_row(self, mutation) -> None:
        relative = "registry/proof-context-registry.json"
        data = self.read(relative)
        row = next(
            item
            for item in data["domain_separations"]
            if item.get("domain") == "ak.identity_creation_control_proof.v1"
        )
        mutation(row)
        self.write(relative, data)

    def assert_rejected(self, phrase: str) -> None:
        errors = self.run_gate()
        self.assertTrue(any(phrase in error for error in errors), "\n".join(errors))

    def test_shipped_local_signature_contract_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_missing_required_binding_field_is_rejected(self) -> None:
        self.mutate_identity_row(lambda row: row["binding_fields"].remove("account_subject"))
        self.assert_rejected("missing=['account_subject']")

    def test_unknown_binding_field_is_rejected(self) -> None:
        self.mutate_identity_row(lambda row: row["binding_fields"].append("phantom"))
        self.assert_rejected("extra=['phantom']")

    def test_schema_required_member_cannot_outpace_registry(self) -> None:
        relative = "schemas/account-operations.schema.json"
        data = self.read(relative)
        proof = data["$defs"]["identity_creation_control_proof"]
        proof["required"].append("new_signed_member")
        proof["properties"]["new_signed_member"] = {"type": "string"}
        self.write(relative, data)
        self.assert_rejected("missing=['new_signed_member']")

    def test_signature_algorithm_must_be_an_active_raw_mapping(self) -> None:
        relative = "schemas/account-operations.schema.json"
        data = self.read(relative)
        data["$defs"]["identity_creation_control_proof"]["properties"]["signature_algorithm"]["const"] = "EdDSA"
        self.write(relative, data)
        self.assert_rejected("active raw_signature_algorithm")

    def test_outer_shared_proof_carrier_is_not_subject_to_required_equality(self) -> None:
        relative = "registry/proof-context-registry.json"
        data = self.read(relative)
        data["contexts"][0]["binding_fields"] = ["proof_leaf_binding_only"]
        self.write(relative, data)
        self.assertEqual(self.run_gate(), [])

    def test_identity_domain_is_not_a_shared_proof_context(self) -> None:
        data = self.read("registry/proof-context-registry.json")
        self.assertNotIn(
            "ak.identity_creation_control_proof.v1",
            {row.get("context") for row in data["contexts"]},
        )
        self.assertIn(
            "ak.identity_creation_control_proof.v1",
            {row.get("domain") for row in data["domain_separations"]},
        )

    def test_runner_invokes_gate(self) -> None:
        source = (TEST_LOCAL_SIGNATURE_BINDING_FIELDS_ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8")
        self.assertIn("check_local_signature_binding_fields_match_schema(lint)", source)


# --- Suite section: test_proof_context_anchor_and_binding_gates ---
"""Validate proof family anchors and Event proof binding sources."""


import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_PROOF_CONTEXT_ANCHOR_AND_BINDING_GATES_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_PROOF_CONTEXT_ANCHOR_AND_BINDING_GATES_ROOT))

from tools.artifact_lint import proof_context_schemas as gate
from tools.artifact_lint.core import Lint


def carrier_row(**overrides) -> dict:
    row = {
        "domain": "ak.probe.carrier_digest.v1",
        "object_family": "probe_carrier_digest",
        "primitive": "canonical_json_sha256",
        "binding_fields": ["realm_id"],
    }
    row.update(overrides)
    return row


class AnchorGateTest(unittest.TestCase):
    """A carrier-bound family that nothing defines is a promise nobody can keep."""

    def run_gate(
        self,
        rows: list[dict],
        *,
        prose: str | None = None,
        schema: dict | None = None,
        vectors: dict | None = None,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec_root = root / "spec"
            artifacts = spec_root / "artifacts"
            (spec_root / "zh" / "sync").mkdir(parents=True)
            (artifacts / "registry").mkdir(parents=True)
            (artifacts / "schemas").mkdir(parents=True)
            (artifacts / "fixtures").mkdir(parents=True)
            (spec_root / "zh" / "sync" / "probe.md").write_text(
                prose if prose is not None else "no anchor here", encoding="utf-8"
            )
            (artifacts / "schemas" / "probe.schema.json").write_text(
                json.dumps(schema if schema is not None else {"$defs": {}}), encoding="utf-8"
            )
            (artifacts / "registry" / "vector-registry.json").write_text(
                json.dumps(vectors if vectors is not None else {"vectors": []}), encoding="utf-8"
            )
            registry_path = artifacts / "registry" / "proof-context-registry.json"
            registry_path.write_text(
                json.dumps({"contexts": [], "domain_separations": rows}), encoding="utf-8"
            )
            lint = Lint()
            with (
                mock.patch.object(gate, "SPEC_ROOT", spec_root),
                mock.patch.object(gate, "ARTIFACTS", artifacts),
                mock.patch.object(gate, "PROOF_CONTEXT_REGISTRY", registry_path),
            ):
                gate.check_proof_context_carrier_family_anchors(lint)
            return lint.errors

    def test_family_defined_nowhere_fails(self) -> None:
        errors = self.run_gate([carrier_row()])
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("is defined nowhere", errors[0])

    def test_merkle_family_with_no_definition_fails(self) -> None:
        """The exact shape that was withdrawn: a Merkle separator with no prose."""
        errors = self.run_gate(
            [
                carrier_row(
                    domain="ak.events.checkpoint.leaf.v1",
                    object_family="events_checkpoint_leaf",
                    primitive="merkle_leaf_sha256",
                    binding_fields=["kind", "event_id"],
                )
            ]
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("events_checkpoint_leaf", errors[0])

    def test_prose_mention_does_not_anchor_the_family(self) -> None:
        errors = self.run_gate([carrier_row()], prose="probe_carrier_digest is …")
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("bare family/domain occurrence", errors[0])

    def test_domain_literal_does_not_anchor_the_family(self) -> None:
        errors = self.run_gate([carrier_row()], prose="see ak.probe.carrier_digest.v1")
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("bare family/domain occurrence", errors[0])

    def test_schema_mention_does_not_anchor_the_family(self) -> None:
        errors = self.run_gate(
            [carrier_row()], schema={"$defs": {"probe_carrier_digest": {}}}
        )
        self.assertEqual(len(errors), 1, errors)

    def test_vector_registry_mention_does_not_anchor_the_family(self) -> None:
        errors = self.run_gate(
            [carrier_row()], vectors={"vectors": ["probe_carrier_digest"]}
        )
        self.assertEqual(len(errors), 1, errors)

    def test_declared_reference_anchors_the_family(self) -> None:
        for field, value in (
            ("schema_ref", "schemas/probe.schema.json"),
            ("transcript_schema_refs", ["schemas/probe.schema.json"]),
            ("defined_in", "zh/sync/probe.md"),
            ("transcript_defined_in", "zh/sync/probe.md"),
        ):
            with self.subTest(field=field):
                self.assertEqual(self.run_gate([carrier_row(**{field: value})]), [])

    def test_object_bearing_primitive_is_left_to_the_schema_gate(self) -> None:
        self.assertEqual(self.run_gate([carrier_row(primitive="detached_signature")]), [])

    def test_shipped_registry_anchors_all_carrier_families(self) -> None:
        lint = Lint()
        gate.check_proof_context_carrier_family_anchors(lint)
        self.assertEqual(lint.errors, [])


class EventBindingSourceTest(unittest.TestCase):
    def test_event_bindings_use_declared_sources(self) -> None:
        lint = Lint()
        gate.check_domain_separation_binding_fields_are_carriable(lint)
        self.assertEqual(lint.errors, [])

    def test_unavailable_event_input_is_rejected(self) -> None:
        registry = json.loads(gate.PROOF_CONTEXT_REGISTRY.read_text(encoding="utf-8"))
        row = next(r for r in registry["contexts"] if r["object_family"] == "event_envelope")
        row["binding_fields"].append("undeclared_input?")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "proof-context-registry.json"
            path.write_text(json.dumps(registry), encoding="utf-8")
            lint = Lint()
            with mock.patch.object(gate, "PROOF_CONTEXT_REGISTRY", path):
                gate.check_domain_separation_binding_fields_are_carriable(lint)
            self.assertTrue(any("undeclared_input" in e for e in lint.errors))


class RunnerWiringTest(unittest.TestCase):
    def test_runner_calls_both_new_gates(self) -> None:
        source = (TEST_PROOF_CONTEXT_ANCHOR_AND_BINDING_GATES_ROOT / "tools" / "artifact_lint" / "runner.py").read_text(encoding="utf-8")
        for name in (
            "check_digest_construction_registration",
            "check_realm_join_candidate_locator_contract",
            "check_realm_join_locator_carriers_and_bounds",
            "check_proof_context_carrier_family_anchors",
            "check_domain_separation_binding_fields_are_carriable",
        ):
            self.assertIn(f"{name}(lint)", source, f"{name} is imported but never invoked")


# --- Suite section: test_proof_context_closure_lint ---
"""Mutation tests for the shared detached-proof context closure gate.

Every case below is a state the artifacts were actually in, or could reach without
any other gate noticing: a shared proof leaf spliced into a new object family with
no registered context, a registry row pointing at a whole file instead of the inner
family it claims, a schema annotation drifting away from the registry, a second
consumer quietly borrowing the first consumer's transcript context, a DTO container
packing dozens of request/outcome families behind one proof node, or a replay-cache
namespace living only in prose. The gate is worth nothing unless it fails on each of
them, and unless the artifact-lint main entrypoint actually runs it.
"""


import copy
import inspect
import sys
import unittest
from pathlib import Path

TEST_PROOF_CONTEXT_CLOSURE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_PROOF_CONTEXT_CLOSURE_LINT_ROOT))

from tools.artifact_lint import foundation, runner
from tools.artifact_lint.core import Lint

ARTIFACTS = TEST_PROOF_CONTEXT_CLOSURE_LINT_ROOT / "spec" / "v1" / "artifacts"
TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY = ARTIFACTS / "registry" / "proof-context-registry.json"
TEST_PROOF_CONTEXT_CLOSURE_LINT_SCHEMAS = ARTIFACTS / "schemas"
TEST_PROOF_CONTEXT_CLOSURE_LINT_FIXTURES = ARTIFACTS / "fixtures"
SESSION_FIXTURE = TEST_PROOF_CONTEXT_CLOSURE_LINT_FIXTURES / "auth-session-proof-fixture.json"

DIRECTORY_PROOF_FAMILIES = (
    "directory_resolve_target_request_body",
    "directory_resolve_organization_request_body",
    "directory_resolve_handle_request_body",
    "directory_resolve_agent_selector_request_body",
    "directory_list_handles_for_subject_request_body",
)


class ProofContextClosureLintTest(unittest.TestCase):
    def _run_with_mutations(self, mutations: dict[Path, object]) -> list[str]:
        """Run the gate with selected artifacts replaced by mutated copies."""
        original_load_json = foundation.load_json
        targets: dict[Path, object] = {}
        for path, mutate in mutations.items():
            document = copy.deepcopy(original_load_json(Lint(), path))
            mutate(document)
            targets[path.resolve()] = document

        def load_json_with_mutation(lint, path):
            resolved = path.resolve()
            if resolved in targets:
                return targets[resolved]
            return original_load_json(lint, path)

        foundation.load_json = load_json_with_mutation
        try:
            lint = Lint()
            foundation.check_proof_context_registry(lint)
            return lint.errors
        finally:
            foundation.load_json = original_load_json

    @staticmethod
    def _row(document, context: str) -> dict:
        for row in document["contexts"]:
            if row.get("context") == context:
                return row
        raise AssertionError(f"missing registry row {context}")

    @staticmethod
    def _domain_row(document, domain: str) -> dict:
        for row in document["domain_separations"]:
            if row.get("domain") == domain:
                return row
        raise AssertionError(f"missing domain-separation row {domain}")

    @staticmethod
    def _drop_row(document, context: str) -> None:
        document["contexts"] = [
            row for row in document["contexts"] if row.get("context") != context
        ]

    def assertAnyContains(self, errors: list[str], needle: str) -> None:
        self.assertTrue(
            any(needle in error for error in errors),
            f"no error contained {needle!r}; got {errors}",
        )

    def test_baseline_is_clean(self) -> None:
        lint = Lint()
        foundation.check_proof_context_registry(lint)
        self.assertEqual(lint.errors, [])

    def test_domain_separation_binding_field_must_match_schema(self) -> None:
        def drift(document) -> None:
            row = self._domain_row(
                document, "ak.device_authorize_accepted_device_possession_proof.v1"
            )
            row["binding_fields"][-1] = "evidence"

        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: drift})
        self.assertAnyContains(errors, "binding_fields names ['evidence']")

    def test_managed_actor_bindings_are_schema_closed(self) -> None:
        def drift(document) -> None:
            authoring = self._domain_row(
                document, "ak.applet_managed_actor_authoring_request_proof.v1"
            )
            authoring["binding_fields"][1] = "delegation_ref"
            candidate = self._domain_row(
                document, "ak.realm_actor_manager_acceptance_signature.v1"
            )
            candidate["binding_fields"][-1] = "issuer"

        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: drift})
        self.assertAnyContains(errors, "binding_fields names ['delegation_ref']")
        self.assertAnyContains(errors, "binding_fields names ['issuer']")

    def test_unregistered_use_point_family_fails(self) -> None:
        """The MIMI provider directory state: a whole object family with no row."""
        errors = self._run_with_mutations(
            {
                TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: lambda doc: self._drop_row(doc, "ak.mimi_provider_directory_proof.v1"),
                TEST_PROOF_CONTEXT_CLOSURE_LINT_SCHEMAS
                / "mimi-interop.schema.json": lambda doc: doc["$defs"]["provider_directory"].pop(
                    "x-arkret-proof-context"
                ),
            }
        )
        self.assertAnyContains(
            errors,
            "shared detached-proof use point has no registered context: "
            "schemas/mimi-interop.schema.json#/$defs/provider_directory/properties/proof",
        )

    def test_unregistered_shared_leaf_family_fails(self) -> None:
        """The high-risk key-backup state: three branch use points, zero rows."""
        errors = self._run_with_mutations(
            {
                TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: lambda doc: self._drop_row(doc, "ak.key_backup_delete_proof.v1"),
                TEST_PROOF_CONTEXT_CLOSURE_LINT_SCHEMAS
                / "high-risk-authority-proof.schema.json": lambda doc: doc.pop(
                    "x-arkret-proof-contexts"
                ),
            }
        )
        for use_point in (
            "recovery_unlock_proof/properties/proof",
            "device_quorum_signature/properties/proof",
            "did_root_proof/properties/proof",
            "trusted_recovery_service_proof/properties/initiating_device_proof",
            "trusted_recovery_service_proof/properties/recovery_service_proof",
        ):
            self.assertAnyContains(
                errors,
                "shared detached-proof use point has no registered context: "
                f"schemas/high-risk-authority-proof.schema.json#/$defs/{use_point}",
            )

    def test_over_broad_file_level_schema_ref_fails(self) -> None:
        """A row claiming an inner family while pointing at the whole file."""

        def widen(document) -> None:
            self._row(document, "ak.agent_session_refresh_proof.v1")[
                "schema_ref"
            ] = "schemas/account-operations.schema.json"

        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: widen})
        self.assertAnyContains(errors, "tighten schema_ref to the object family it describes")

    def test_unresolvable_fragment_fails(self) -> None:
        """A fragment that names no node used to pass: only the file part was checked."""

        def break_fragment(document) -> None:
            self._row(document, "ak.account_status_record_proof.v1")[
                "schema_ref"
            ] = "schemas/account-operations.schema.json#/$defs/no_such_family"

        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: break_fragment})
        self.assertAnyContains(errors, "schema_ref fragment does not resolve to a schema node")

    def test_annotated_family_cannot_lose_its_registry_row(self) -> None:
        """Deleting the row leaves the schema claiming an unregistered context."""
        errors = self._run_with_mutations(
            {TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: lambda doc: self._drop_row(doc, "ak.account_status_record_proof.v1")}
        )
        self.assertAnyContains(
            errors, "names an unregistered proof context: ak.account_status_record_proof.v1"
        )

    def test_two_contexts_cannot_claim_one_anchor(self) -> None:
        """Two rows on one anchor are a multi-consumer family, not a silent alias."""

        def flatten(document) -> None:
            self._row(document, "ak.account_status_replication_receipt_proof.v1")[
                "schema_ref"
            ] = self._row(document, "ak.account_status_record_proof.v1")["schema_ref"]

        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: flatten})
        self.assertAnyContains(errors, "is claimed by 2 contexts")

    def test_annotation_must_match_the_registry_row(self) -> None:
        def drift(document) -> None:
            document["$defs"]["account_status_record"][
                "x-arkret-proof-context"
            ] = "ak.account_status_replication_receipt_proof.v1"

        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_SCHEMAS / "account-operations.schema.json": drift})
        self.assertAnyContains(errors, "but the registry binds")

    def test_second_consumer_of_a_shared_leaf_needs_its_own_operation(self) -> None:
        """A second high-risk consumer may not inherit the key-backup transcript context."""

        def add_consumer(document) -> None:
            row = copy.deepcopy(self._row(document, "ak.key_backup_delete_proof.v1"))
            row["context"] = "ak.realm_history_erasure_proof.v1"
            row["object_family"] = "realm_history_erasure_authority"
            row.pop("consumer_operation")
            document["contexts"].append(row)

        errors = self._run_with_mutations(
            {
                TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: add_consumer,
                TEST_PROOF_CONTEXT_CLOSURE_LINT_SCHEMAS
                / "high-risk-authority-proof.schema.json": lambda doc: doc[
                    "x-arkret-proof-contexts"
                ].append("ak.realm_history_erasure_proof.v1"),
            }
        )
        self.assertAnyContains(errors, "must each declare consumer_operation")

    def test_shared_leaf_annotation_must_enumerate_every_consumer_row(self) -> None:
        def add_consumer(document) -> None:
            row = copy.deepcopy(self._row(document, "ak.key_backup_delete_proof.v1"))
            row["context"] = "ak.realm_history_erasure_proof.v1"
            row["object_family"] = "realm_history_erasure_authority"
            row["consumer_operation"] = "ak.self.keys.backup.command.unlock.v1"
            document["contexts"].append(row)

        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: add_consumer})
        self.assertAnyContains(errors, "x-arkret-proof-contexts")

    def test_consumer_operation_must_be_registered(self) -> None:
        def bogus(document) -> None:
            self._row(document, "ak.key_backup_delete_proof.v1")[
                "consumer_operation"
            ] = "ak.self.keys.backup.command.not_an_operation.v1"

        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: bogus})
        self.assertAnyContains(errors, "consumer_operation is not a registered operation")

    def test_dto_container_may_not_pack_families_behind_one_proof_node(self) -> None:
        families = {
            "mimi_update_consent_request_body": "ak.mimi_update_consent_request_proof.v1",
            "mimi_request_consent_request_body": "ak.mimi_request_consent_request_proof.v1",
        }
        def repack_registry(document) -> None:
            for context in families.values():
                self._drop_row(document, context)
            document["contexts"].append({
                "context": "ak.mimi_packed_operation_proof.v1",
                "object_family": "mimi_packed_operation",
                "binding_fields": ["payload_digest", "issuer", "operation"],
                "defined_in": "zh/sync/federation.md",
                "schema_ref": "schemas/mimi-operations.schema.json",
            })
        def repack_schema(document) -> None:
            document["$defs"]["proofs"] = {"type": "array", "items": {"$ref": "./event-envelope.schema.json#/$defs/proof"}, "minItems": 1}
            for family in families:
                node = document["$defs"][family]
                node.pop("x-arkret-proof-context")
                node["properties"].pop("proof", None)
                node["properties"]["proofs"] = {"$ref": "#/$defs/proofs"}
        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: repack_registry, TEST_PROOF_CONTEXT_CLOSURE_LINT_SCHEMAS / "mimi-operations.schema.json": repack_schema})
        self.assertAnyContains(errors, "is a packed shared-proof leaf")
        self.assertAnyContains(errors, f"{len(families)} object families")


    def test_each_dto_request_family_needs_its_own_row(self) -> None:
        """Dropping one per-family row must not fall back to a sibling family's context."""
        errors = self._run_with_mutations(
            {
                TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: lambda doc: self._drop_row(
                    doc, "ak.mimi_request_consent_request_proof.v1"
                ),
                TEST_PROOF_CONTEXT_CLOSURE_LINT_SCHEMAS
                / "mimi-operations.schema.json": lambda doc: doc["$defs"][
                    "mimi_request_consent_request_body"
                ].pop("x-arkret-proof-context"),
            }
        )
        self.assertAnyContains(
            errors,
            "shared detached-proof use point has no registered context: "
            "schemas/mimi-operations.schema.json#/$defs/mimi_request_consent_request_body"
            "/properties/proofs/items",
        )

    def test_replay_cache_namespace_must_be_registered(self) -> None:
        """The websocket state: a replay-ledger namespace living only in prose."""

        def drop_namespace(document) -> None:
            document["domain_separations"] = [
                row
                for row in document["domain_separations"]
                if row.get("domain") != "ak.websocket_auth.v1"
            ]

        def carry_namespace(document) -> None:
            document["cases"][0]["replay_cache_namespace"] = "ak.websocket_auth.v1"

        errors = self._run_with_mutations(
            {TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: drop_namespace, SESSION_FIXTURE: carry_namespace}
        )
        self.assertAnyContains(errors, "is not a registered replay-cache namespace")

    def test_replay_cache_namespace_must_appear_in_its_declared_source(self) -> None:
        def move_source(document) -> None:
            for row in document["domain_separations"]:
                if row.get("domain") == "ak.approval.signature.v1":
                    from tools.artifact_lint.foundation import REPLAY_CACHE_NAMESPACE_PRIMITIVE
                    row["primitive"] = REPLAY_CACHE_NAMESPACE_PRIMITIVE
                    row["defined_in"] = "zh/sync/federation.md"

        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: move_source})
        self.assertAnyContains(
            errors, "ak.approval.signature.v1 is not defined in its declared source"
        )

    def test_domain_separation_may_not_reuse_a_proof_context_label(self) -> None:
        def rename(document) -> None:
            for row in document["domain_separations"]:
                if row.get("domain") == "ak.approval.signature.v1":
                    row["domain"] = "ak.event_proof.v1"

        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: rename})
        self.assertAnyContains(
            errors, "registered as both context and domain separation"
        )

    def test_domain_separation_primitive_is_a_closed_set(self) -> None:
        def widen(document) -> None:
            for row in document["domain_separations"]:
                if row.get("domain") == "ak.approval.signature.v1":
                    row["primitive"] = "replay_namespace"

        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: widen})
        self.assertAnyContains(errors, "is not a registered primitive")

    def test_proof_context_field_may_not_carry_a_replay_namespace(self) -> None:
        """The exact naming collision: a namespace in a proof_context field."""

        def collide(document) -> None:
            document["cases"][0]["proof_context"] = "ak.websocket_auth.v1"

        errors = self._run_with_mutations({SESSION_FIXTURE: collide})
        self.assertAnyContains(errors, "is not a registered proof context: 'ak.websocket_auth.v1'")

    def test_domain_separation_label_must_use_dot_and_snake_case(self) -> None:
        def drift(document) -> None:
            for row in document["domain_separations"]:
                if row.get("domain") == "ak.approval.signature.v1":
                    row["domain"] = "ak.websocket-auth.v1"

        errors = self._run_with_mutations({TEST_PROOF_CONTEXT_CLOSURE_LINT_REGISTRY: drift})
        self.assertAnyContains(errors, "canonical dot-separated snake_case v1 label")

    def test_main_entrypoint_runs_the_gate_and_fails(self) -> None:
        """The gate is worthless unless artifact-lint's own entrypoint calls it."""
        self.assertIn(
            "check_proof_context_registry(lint)",
            inspect.getsource(runner.main),
        )


# --- Suite section: test_proof_context_object_family_schema_lint ---
"""Tests for the proof-context object-family schema gate.

The gate exists because `controller_account_gate_attestation` sat in
`proof-context-registry.json` as a `detached_signature` domain separation with ten
`binding_fields` and no schema at all: the registry promised a signed wire object
whose members and closure lived only in prose, and a downstream `schema` member
spelling an unregistered `ak.schema.*.v1` id could not be caught anywhere.

These tests pin the four rules -- an in-scope row must name a schema, the file
must be an active row of the schema registry, the pointer must resolve, and the
node must be covered by a registered schema id -- plus the rule that the gate is
actually invoked by the runner. The last one matters: a gate that is imported and
never called is indistinguishable from no gate at all.
"""


import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_PROOF_CONTEXT_OBJECT_FAMILY_SCHEMA_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_PROOF_CONTEXT_OBJECT_FAMILY_SCHEMA_LINT_ROOT))

from tools.artifact_lint import proof_context_schemas as gate
from tools.artifact_lint.core import Lint

SCHEMA_FILE = "schemas/probe.schema.json"
SCHEMA_DOCUMENT = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$defs": {
        "probe_receipt": {
            "type": "object",
            "properties": {"domain": {"type": "string"}},
        }
    },
}


def run(test_proof_context_object_family_schema_lint_registry: dict, schema_registry: dict, documents: dict[str, dict] | None = None) -> list[str]:
    with tempfile.TemporaryDirectory() as directory:
        artifacts = Path(directory)
        (artifacts / "registry").mkdir(parents=True)
        (artifacts / "schemas").mkdir(parents=True)
        (artifacts / "registry" / "proof-context-registry.json").write_text(
            json.dumps(test_proof_context_object_family_schema_lint_registry), encoding="utf-8"
        )
        (artifacts / "registry" / "schema-registry.json").write_text(
            json.dumps(schema_registry), encoding="utf-8"
        )
        for name, document in (documents or {SCHEMA_FILE: SCHEMA_DOCUMENT}).items():
            (artifacts / name).write_text(json.dumps(document), encoding="utf-8")
        lint = Lint()
        with (
            mock.patch.object(gate, "ARTIFACTS", artifacts),
            mock.patch.object(
                gate, "PROOF_CONTEXT_REGISTRY", artifacts / "registry" / "proof-context-registry.json"
            ),
            mock.patch.object(
                gate, "SCHEMA_REGISTRY", artifacts / "registry" / "schema-registry.json"
            ),
        ):
            gate.check_proof_context_object_family_schemas(lint)
        return lint.errors


def separation(**overrides) -> dict:
    row = {
        "domain": "ak.probe.receipt.v1",
        "object_family": "probe_receipt",
        "primitive": "detached_signature",
        "binding_fields": ["domain"],
    }
    row.update(overrides)
    return row


def test_proof_context_object_family_schema_lint_registry(*rows: dict) -> dict:
    return {"contexts": [], "domain_separations": list(rows)}


def schema_registry(*, fragment: str | None = None, file: str = SCHEMA_FILE) -> dict:
    row = {"schema": "ak.schema.probe.v1", "file": file, "status": "active"}
    if fragment is not None:
        row["fragment"] = fragment
    return {"schemas": [row]}


class ProofContextObjectFamilySchemaTest(unittest.TestCase):
    def test_signature_row_without_any_schema_reference_fails(self) -> None:
        errors = run(test_proof_context_object_family_schema_lint_registry(separation()), schema_registry())
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("signs a wire object but names no schema", errors[0])

    def test_signature_row_with_resolvable_registered_schema_passes(self) -> None:
        errors = run(
            test_proof_context_object_family_schema_lint_registry(separation(schema_ref=f"{SCHEMA_FILE}#/$defs/probe_receipt")),
            schema_registry(),
        )
        self.assertEqual(errors, [])

    def test_unregistered_schema_file_fails(self) -> None:
        errors = run(
            test_proof_context_object_family_schema_lint_registry(separation(schema_ref=f"{SCHEMA_FILE}#/$defs/probe_receipt")),
            schema_registry(file="schemas/other.schema.json"),
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("is not an active row of registry/schema-registry.json", errors[0])

    def test_inactive_schema_row_does_not_count_as_registered(self) -> None:
        inactive = schema_registry()
        inactive["schemas"][0]["status"] = "withdrawn"
        errors = run(
            test_proof_context_object_family_schema_lint_registry(separation(schema_ref=f"{SCHEMA_FILE}#/$defs/probe_receipt")),
            inactive,
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("is not an active row", errors[0])

    def test_unresolvable_pointer_fails(self) -> None:
        errors = run(
            test_proof_context_object_family_schema_lint_registry(separation(schema_ref=f"{SCHEMA_FILE}#/$defs/absent")),
            schema_registry(),
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("does not resolve to a schema object", errors[0])

    def test_node_outside_every_registered_fragment_fails(self) -> None:
        errors = run(
            test_proof_context_object_family_schema_lint_registry(separation(schema_ref=f"{SCHEMA_FILE}#/$defs/probe_receipt")),
            schema_registry(fragment="#/$defs/other_family"),
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("is not covered by any registered schema id", errors[0])

    def test_transcript_schema_refs_satisfy_the_rule(self) -> None:
        errors = run(
            test_proof_context_object_family_schema_lint_registry(
                separation(transcript_schema_refs=[f"{SCHEMA_FILE}#/$defs/probe_receipt"])
            ),
            schema_registry(),
        )
        self.assertEqual(errors, [])

    def test_non_object_bearing_primitive_is_out_of_scope(self) -> None:
        errors = run(
            test_proof_context_object_family_schema_lint_registry(separation(primitive="merkle_leaf_sha256")),
            schema_registry(),
        )
        self.assertEqual(errors, [])

    def test_context_rows_are_in_scope_without_a_primitive(self) -> None:
        errors = run(
            {
                "contexts": [
                    {
                        "context": "ak.probe_receipt_proof.v1",
                        "object_family": "probe_receipt",
                        "binding_fields": ["domain"],
                    }
                ],
                "domain_separations": [],
            },
            schema_registry(),
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("signs a wire object but names no schema", errors[0])


class StateWriteContractTest(unittest.TestCase):
    """`state_writes[]` coverage is partial by design, so the danger is prose over-promising."""

    def run_gate(self, event_kinds: list[dict], prose: dict[str, str] | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            artifacts = Path(directory) / "artifacts"
            (artifacts / "registry").mkdir(parents=True)
            (artifacts / "schemas").mkdir(parents=True)
            (artifacts / "registry" / "event-kind-registry.json").write_text(
                json.dumps({"event_kinds": event_kinds}), encoding="utf-8"
            )
            (artifacts / "registry" / "contract-registry.json").write_text(
                json.dumps(
                    {"current_state_registry": {
                        "state_kinds": [
                            {
                                "state_kind": "probe_result",
                                "schema_ref": "schemas/probe.schema.json#/$defs/probe_result_result",
                            }
                        ]
                    }}
                ),
                encoding="utf-8",
            )
            (artifacts / "schemas" / "probe.schema.json").write_text(
                json.dumps({"$defs": {"probe_result_result": {"type": "object"}}}),
                encoding="utf-8",
            )
            zh = Path(directory) / "zh"
            zh.mkdir()
            for name, text in (prose or {}).items():
                (zh / name).write_text(text, encoding="utf-8")
            lint = Lint()
            with (
                mock.patch.object(gate, "ARTIFACTS", artifacts),
                mock.patch.object(
                    gate, "EVENT_KIND_REGISTRY", artifacts / "registry" / "event-kind-registry.json"
                ),
                mock.patch.object(
                    gate,
                    "CURRENT_RESULT_REGISTRY",
                    artifacts / "registry" / "contract-registry.json",
                ),
            ):
                gate.check_result_write_contracts(lint)
            return lint.errors

    @staticmethod
    def kind(**overrides) -> dict:
        row = {
            "event_kind": "ak.probe.write",
            "reducer_input": True,
            "state_writes": [
                {
                    "state_family": "probe_result",
                    "state_selector": None,
                    "state_projection": {"kind": "set", "value": {"field": "payload.value"}},
                }
            ],
        }
        row.update(overrides)
        return row

    def test_minimal_contract_passes(self) -> None:
        self.assertEqual(self.run_gate([self.kind()]), [])

    def test_missing_state_selector_fails(self) -> None:
        row = self.kind()
        del row["state_writes"][0]["state_selector"]
        errors = self.run_gate([row])
        self.assertTrue(any("state_selector is required" in e for e in errors), errors)

    def test_selector_kind_outside_the_closed_table_fails(self) -> None:
        row = self.kind()
        row["state_writes"][0]["state_selector"] = {"kind": "canonical_json", "field": "payload.x"}
        errors = self.run_gate([row])
        self.assertTrue(any("closed subject table" in e for e in errors), errors)

    def test_unregistered_derivation_fails(self) -> None:
        row = self.kind()
        row["state_writes"][0]["derived_members"] = [
            {"name": "whatever", "derivation": "invented_derivation"}
        ]
        errors = self.run_gate([row])
        self.assertTrue(any("derivation must be one of" in e for e in errors), errors)

    def test_non_reducer_input_kind_may_not_declare_writes(self) -> None:
        errors = self.run_gate([self.kind(reducer_input=False)])
        self.assertTrue(any("not a reducer_input Event kind" in e for e in errors), errors)

    def test_prose_may_cite_a_declared_kind(self) -> None:
        errors = self.run_gate(
            [self.kind()],
            prose={"probe.md": "see ak.probe.write.state_writes[] for the contract"},
        )
        self.assertEqual(errors, [])

    def test_prose_citing_an_undeclared_kind_fails(self) -> None:
        errors = self.run_gate(
            [self.kind()],
            prose={"probe.md": "see ak.other.kind.state_writes[] for the contract"},
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("declares no state_writes", errors[0])

    def test_unregistered_state_family_fails(self) -> None:
        row = self.kind()
        row["state_writes"][0]["state_family"] = "ghost_family"
        errors = self.run_gate([row])
        self.assertTrue(any("not a registered state_kinds[] row" in e for e in errors), errors)

    def test_result_kind_row_with_unresolvable_schema_ref_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            artifacts = Path(directory) / "artifacts"
            (artifacts / "registry").mkdir(parents=True)
            (artifacts / "registry" / "event-kind-registry.json").write_text(
                json.dumps({"event_kinds": []}), encoding="utf-8"
            )
            (artifacts / "registry" / "contract-registry.json").write_text(
                json.dumps(
                    {"current_state_registry": {
                        "state_kinds": [
                            {
                                "state_kind": "probe_result",
                                "schema_ref": "schemas/probe.schema.json#/$defs/missing",
                            }
                        ]
                    }}
                ),
                encoding="utf-8",
            )
            (artifacts / "schemas").mkdir(parents=True)
            (artifacts / "schemas" / "probe.schema.json").write_text(
                json.dumps({"$defs": {}}), encoding="utf-8"
            )
            lint = Lint()
            with (
                mock.patch.object(gate, "ARTIFACTS", artifacts),
                mock.patch.object(
                    gate, "EVENT_KIND_REGISTRY", artifacts / "registry" / "event-kind-registry.json"
                ),
                mock.patch.object(
                    gate,
                    "CURRENT_RESULT_REGISTRY",
                    artifacts / "registry" / "contract-registry.json",
                ),
            ):
                gate.check_result_write_contracts(lint)
            self.assertTrue(
                any("does not resolve to a schema object" in e for e in lint.errors),
                lint.errors,
            )


class GateIsWiredTest(unittest.TestCase):
    """A gate that is imported but never called is the failure mode this repo has hit."""

    def test_runner_calls_both_new_gates(self) -> None:
        source = (TEST_PROOF_CONTEXT_OBJECT_FAMILY_SCHEMA_LINT_ROOT / "tools" / "artifact_lint" / "runner.py").read_text(encoding="utf-8")
        for name in (
            "check_proof_context_object_family_schemas",
            "check_result_write_contracts",
        ):
            self.assertIn(f"{name}(lint)", source, f"{name} is imported but never invoked")

    def test_live_registry_passes_the_gate(self) -> None:
        lint = Lint()
        gate.check_proof_context_object_family_schemas(lint)
        self.assertEqual(lint.errors, [])

    def test_live_result_write_contracts_pass(self) -> None:
        lint = Lint()
        gate.check_result_write_contracts(lint)
        self.assertEqual(lint.errors, [])


# --- Suite section: test_recovery_transcript_closure_lint ---
"""Mutation tests for recovery transcript and registered-context closure."""


import copy
import sys
import unittest
from pathlib import Path

TEST_RECOVERY_TRANSCRIPT_CLOSURE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_RECOVERY_TRANSCRIPT_CLOSURE_LINT_ROOT))

from tools.artifact_lint import proof_context_schemas as recovery_transcripts
from tools.artifact_lint.core import Lint


class RecoveryTranscriptClosureLintTest(unittest.TestCase):
    def _recovery_lint(self, mutate) -> list[str]:
        original = recovery_transcripts.load_json

        def mutated_load(lint, path):
            value = original(lint, path)
            if isinstance(value, dict):
                value = copy.deepcopy(value)
                mutate(path.resolve(), value)
            return value

        recovery_transcripts.load_json = mutated_load
        try:
            lint = Lint()
            recovery_transcripts.check_recovery_transcript_closure(lint)
            return lint.errors
        finally:
            recovery_transcripts.load_json = original

    def test_current_recovery_closure_passes(self) -> None:
        self.assertEqual(self._recovery_lint(lambda _path, _value: None), [])

    def test_generic_did_root_path_fails(self) -> None:
        schema = recovery_transcripts.SCHEMA.resolve()

        def mutate(path, value):
            if path == schema:
                value["$defs"]["generic_recovery_transcript"]["properties"]["kind"]["enum"].insert(
                    0, "did_root"
                )

        errors = self._recovery_lint(mutate)
        self.assertTrue(any("generic_recovery_transcript kind enum" in error for error in errors), errors)

    def test_missing_domain_registration_fails(self) -> None:
        registry = recovery_transcripts.REGISTRY.resolve()

        def mutate(path, value):
            if path == registry:
                value["domain_separations"] = [
                    row
                    for row in value["domain_separations"]
                    if row.get("domain") != recovery_transcripts.DOMAIN
                ]

        errors = self._recovery_lint(mutate)
        self.assertTrue(any("exactly one domain_separations row" in error for error in errors), errors)

    def test_policy_method_branch_kind_drift_fails(self) -> None:
        policy = recovery_transcripts.POLICY_SCHEMA.resolve()

        def mutate(path, value):
            if path == policy:
                value["$defs"]["recovery_method"]["oneOf"].append(
                    {"properties": {"kind": {"const": "threshold_recovery"}}}
                )

        errors = self._recovery_lint(mutate)
        self.assertTrue(
            any("recovery_method branch kinds must be exactly" in error for error in errors), errors
        )

    def test_recovery_unlock_proof_rejects_an_extra_member(self) -> None:
        schema = recovery_transcripts.SCHEMA.resolve()

        def mutate(path, value):
            if path == schema:
                proof = value["$defs"]["recovery_unlock_proof"]
                proof["properties"]["unregistered_field"] = {"$ref": "#/$defs/digest"}
                proof["required"].append("unregistered_field")

        errors = self._recovery_lint(mutate)
        self.assertTrue(any("recovery_unlock_proof must expose exactly" in error for error in errors), errors)

    def test_recovery_unlock_projection_must_delete_only_signature(self) -> None:
        fixture = recovery_transcripts.FIXTURE.resolve()

        def mutate(path, value):
            if path == fixture:
                case = next(case for case in value["cases"] if case["kind"] == "recovery_unlock")
                case["forbidden_signature_carriers"].append("kind")

        errors = self._recovery_lint(mutate)
        self.assertTrue(any("must delete only signature" in error for error in errors), errors)

    def test_registered_context_schema_copy_fails(self) -> None:
        original = recovery_transcripts.load_json
        target = recovery_transcripts.SCHEMA.resolve()
        registry = original(Lint(), recovery_transcripts.REGISTRY)
        row = registry["contexts"][0]
        fields = [field.removesuffix("?") for field in row["binding_fields"]]

        def mutated_load(lint, path):
            value = original(lint, path)
            if isinstance(value, dict):
                value = copy.deepcopy(value)
            if path.resolve() == target:
                value["$defs"]["registered_context_copy_probe"] = {
                    "type": "object",
                    "properties": {
                        "context": {"const": row["context"]},
                        **{field: {} for field in fields},
                    },
                    "additionalProperties": False,
                }
            return value

        recovery_transcripts.load_json = mutated_load
        try:
            lint = Lint()
            recovery_transcripts.check_registered_context_schema_duplicates(lint)
            errors = lint.errors
        finally:
            recovery_transcripts.load_json = original
        self.assertTrue(any("registered_context_copy_probe" in error for error in errors), errors)


# --- Suite section: test_result_effect_ownership ---
"""Mutation coverage for the closed persistent Event effect-owner classification."""


import copy
import sys
import unittest
from unittest.mock import patch
from pathlib import Path

TEST_RESULT_EFFECT_OWNERSHIP_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_RESULT_EFFECT_OWNERSHIP_ROOT))

from tools.artifact_lint import bindings as _effect_ownership_gate


def event_row(document: dict, kind: str) -> dict:
    return next(
        row
        for row in document["event_kind_registry"]["event_kinds"]
        if row["event_kind"] == kind
    )


class EffectOwnershipTest(unittest.TestCase):
    def _run(self, mutate=None) -> list[str]:
        original = _effect_ownership_gate.load_json
        document = copy.deepcopy(original(_effect_ownership_gate.Lint(), _effect_ownership_gate.EFFECT_OWNERSHIP_CONTRACT_REGISTRY))
        if mutate is not None:
            mutate(document)

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            if Path(path).resolve() == _effect_ownership_gate.EFFECT_OWNERSHIP_CONTRACT_REGISTRY.resolve():
                return document
            return original(lint, path)

        _effect_ownership_gate.load_json = load_json
        try:
            lint = _effect_ownership_gate.Lint()
            _effect_ownership_gate.check_effect_ownership(lint)
            return lint.errors
        finally:
            _effect_ownership_gate.load_json = original

    def _new_errors(self, mutate) -> list[str]:
        return sorted(set(self._run(mutate)) - set(self._run()))

    def test_live_contract_is_closed(self) -> None:
        self.assertEqual(self._run(), [])

    def test_active_durable_kind_cannot_omit_ownership(self) -> None:
        errors = self._new_errors(
            lambda d: event_row(d, "ak.message.create").pop("effect_ownership")
        )
        self.assertTrue(any("must be a closed object" in error for error in errors), errors)

    def test_unknown_classification_is_reported(self) -> None:
        def mutate(document: dict) -> None:
            event_row(document, "ak.message.create")["effect_ownership"]["kind"] = "mystery"

        errors = self._new_errors(mutate)
        self.assertTrue(any("must be one of" in error for error in errors), errors)

    def test_typed_writer_cannot_name_a_second_owner(self) -> None:
        def mutate(document: dict) -> None:
            event_row(document, "ak.reaction.add")["effect_ownership"][
                "service_contract_id"
            ] = "example_service"

        errors = self._new_errors(mutate)
        self.assertTrue(any("must have exactly" in error for error in errors), errors)

    def test_typed_writer_requires_nonempty_result_writes(self) -> None:
        def mutate(document: dict) -> None:
            event_row(document, "ak.reaction.add").pop("state_writes")

        errors = self._new_errors(mutate)
        self.assertTrue(any("non-empty state_writes" in error for error in errors), errors)

    def test_private_effect_must_resolve_to_a_covering_service_branch(self) -> None:
        def mutate(document: dict) -> None:
            event_row(document, "ak.contact.accepted")["effect_ownership"][
                "service_contract_id"
            ] = "ak.push.bridge.v1"

        errors = self._new_errors(mutate)
        self.assertTrue(any("no branch" in error for error in errors), errors)

    def test_private_effect_branch_must_close_maintenance_and_rejection(self) -> None:
        def mutate(document: dict) -> None:
            service = next(
                row
                for row in document["service_contracts"]
                if row["contract_id"] == "ak.contact.admission.v1"
            )
            branch = next(row for row in service["branches"] if row["branch"] == "ak.contact.accepted")
            branch.pop("prior_state_cas")

        errors = self._new_errors(mutate)
        self.assertTrue(any("incomplete" in error and "prior_state_cas" in error for error in errors), errors)

    def test_service_branch_cannot_be_left_with_an_orphan_owner(self) -> None:
        def mutate(document: dict) -> None:
            event_row(document, "ak.contact.accepted").pop("effect_ownership")

        errors = self._new_errors(mutate)
        self.assertTrue(any("orphan private effect owner" in error for error in errors), errors)

    def test_audit_fact_must_resolve_its_normative_definition(self) -> None:
        def mutate(document: dict) -> None:
            event_row(document, "ak.audit.erasure_receipt")["effect_ownership"][
                "defined_in"
            ] = "zh/identity/missing.md"

        errors = self._new_errors(mutate)
        self.assertTrue(any("defined_in" in error for error in errors), errors)

    def test_non_audit_durable_fact_cannot_gain_a_typed_write(self) -> None:
        def mutate(document: dict) -> None:
            row = event_row(document, "ak.applet.bridge_error")
            row["state_writes"] = copy.deepcopy(
                event_row(document, "ak.reaction.add")["state_writes"]
            )

        errors = self._new_errors(mutate)
        self.assertTrue(any("declares state_writes" in error for error in errors), errors)

    def test_authority_commit_effect_cannot_duplicate_the_counter(self) -> None:
        def mutate(document: dict) -> None:
            service = next(
                row
                for row in document["service_contracts"]
                if row["contract_id"] == "ak.realm.governance_station_handoff.v1"
            )
            service["branches"][0]["current_state_effect"] = "realm_governance_generation"

        errors = self._new_errors(mutate)
        self.assertTrue(any("duplicates governance_generation" in error for error in errors), errors)

    def test_actor_private_kind_cannot_omit_ownership(self) -> None:
        def mutate(document: dict) -> None:
            event_row(document, "ak.device.push_route").pop("effect_ownership")

        errors = self._new_errors(mutate)
        self.assertTrue(any("must be a closed object" in error for error in errors), errors)

    def test_actor_private_effect_rejects_wrong_storage_owner(self) -> None:
        def mutate(document: dict) -> None:
            document["event_kind_registry"]["actor_private_contracts"]["event_writes"][
                "ak.device.push_route"
            ]["storage_owner"]["account_id_source"] = "payload.controller_account_id"

        errors = self._new_errors(mutate)
        self.assertTrue(any("wrong private account owner" in error for error in errors), errors)

    def test_actor_private_effect_cannot_drop_structured_maintenance(self) -> None:
        def mutate(document: dict) -> None:
            document["event_kind_registry"]["actor_private_contracts"]["event_writes"][
                "ak.device.push_route"
            ].pop("field_maintenance")

        errors = self._new_errors(mutate)
        self.assertTrue(any("field_maintenance" in error for error in errors), errors)

    def test_actor_private_effect_cannot_omit_its_service_branch(self) -> None:
        def mutate(document: dict) -> None:
            service = next(
                row
                for row in document["service_contracts"]
                if row["contract_id"] == "ak.actor_private.effects.v1"
            )
            service["branches"] = [
                branch
                for branch in service["branches"]
                if branch["event_kind"] != "ak.device.push_route"
            ]

        errors = self._new_errors(mutate)
        self.assertTrue(any("no branch" in error for error in errors), errors)

    def test_actor_private_effect_rejects_unknown_service_branch_kind(self) -> None:
        def mutate(document: dict) -> None:
            service = next(
                row
                for row in document["service_contracts"]
                if row["contract_id"] == "ak.actor_private.effects.v1"
            )
            service["branches"].append(
                {
                    "event_kind": "ak.unknown.private_effect",
                    "effect_contract_ref": "#/event_kind_registry/actor_private_contracts/event_writes/ak.unknown.private_effect",
                }
            )

        errors = self._new_errors(mutate)
        self.assertTrue(any("unknown or inactive Event kind" in error for error in errors), errors)

    def test_actor_private_effect_branch_cannot_be_orphaned(self) -> None:
        def mutate(document: dict) -> None:
            event_row(document, "ak.device.push_route").pop("effect_ownership")

        errors = self._new_errors(mutate)
        self.assertTrue(any("orphan private effect owner" in error for error in errors), errors)

    def test_actor_private_effect_cannot_mix_shared_scope(self) -> None:
        def mutate(document: dict) -> None:
            event_row(document, "ak.device.push_route")["wire_scope"] = "durable_event"

        errors = self._new_errors(mutate)
        self.assertTrue(any("mixes a shared durable Event" in error for error in errors), errors)

    def test_actor_private_effect_rejects_unknown_merge_kind(self) -> None:
        def mutate(document: dict) -> None:
            document["event_kind_registry"]["actor_private_contracts"]["event_writes"][
                "ak.device.push_route"
            ]["concurrency"]["kind"] = "mystery_merge"

        errors = self._new_errors(mutate)
        self.assertTrue(any("concurrency.kind is unknown" in error for error in errors), errors)


# --- Suite section: test_result_write_value_schema_binding ---
"""A `state_writes[]` row must be checkable against the value schema it names.

`value_schema_ref` sat in every row and nothing read it past "does this pointer
resolve to an object". A `value_projection` builds the stored value out of
members named one at a time, so two things the registry already claims were
unverified: that a projected member belongs to the value at all, and that a
whole-value `set` writes everything that value requires.

`ak.member.state` is what that costs. Its ref pointed at
`current_member_state` -- the enclosing envelope, whose own members are
selector/revision/value -- while its projection wrote `membership`, a member of
the value inside. Every other family names a value def; this one named the
envelope, and the row's own notes reasoned about "current_member_state.value"
because the ref could not say it.

The third proposition is one level up: `registry_rules` describes coverage as a
known partial gap and tells the next editor to shrink the note. Nothing read
that either, so it stayed at 12 of 139 across four commits that raised coverage
to 34 -- a source-of-truth registry describing itself wrongly, which no digest
catches because the digest covers whatever the note currently says.

Every mutation test reads as a delta against the live baseline, so each keeps
testing its own proposition while coverage is extended kind by kind.
"""


import copy
import sys
import unittest
from pathlib import Path

TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_ROOT))

from tools.artifact_lint import proof_context_schemas as gate

TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS = gate.EVENT_KIND_REGISTRY
TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_SCHEMAS = TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_ROOT / "spec/v1/artifacts/schemas"
TYPED_CURRENT_RESULT = "schemas/current-state.schema.json"


def row_of(document: dict, kind: str) -> dict:
    for row in document["event_kinds"]:
        if row["event_kind"] == kind:
            return row
    raise AssertionError(f"{kind} is not a registered Event kind")


class StateWriteValueSchemaBindingTest(unittest.TestCase):
    def _run(self, mutations=None) -> list[str]:
        mutations = mutations or {}
        original_load_json = gate.load_json
        documents = {}
        for path, mutate in mutations.items():
            document = copy.deepcopy(original_load_json(gate.Lint(), path))
            mutate(document)
            documents[path.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        gate.load_json = load_json_with_mutation
        try:
            lint = gate.Lint()
            gate.check_result_write_contracts(lint)
            gate.check_result_write_coverage_note(lint)
            return lint.errors
        finally:
            gate.load_json = original_load_json

    def _newly_reported(self, mutations) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(mutations)) - baseline)

    # ---- the live baseline ----------------------------------------------

    def test_the_live_registry_is_clean(self) -> None:
        """Absolute on purpose: a gate whose baseline is not zero cannot say
        whether the next edit broke something."""
        self.assertEqual(self._run(), [])

    def test_every_projected_member_has_a_value_schema_to_check_it(self) -> None:
        registry = gate.load_json(gate.Lint(), TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS)
        seen = 0
        for row in registry["event_kinds"]:
            for index, write in enumerate(row.get("state_writes") or ()):
                projection = write["state_projection"]
                value_projection = projection.get("value_projection") or {}
                if not value_projection.get("members"):
                    continue
                seen += 1
                with self.subTest(kind=row["event_kind"], index=index):
                    self.assertIsNotNone(write.get("value_schema_ref"))
        self.assertGreater(seen, 0)

    def test_member_state_names_a_value_rather_than_its_envelope(self) -> None:
        """The one row that named the envelope, and the extraction that fixed it.

        `current_member_state.properties.value` is now a `$ref` at the same def,
        so the envelope and the registry cannot drift apart again."""
        registry = gate.load_json(gate.Lint(), TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS)
        write = row_of(registry, "ak.member.state")["state_writes"][0]
        self.assertEqual(
            write["value_schema_ref"],
            f"{TYPED_CURRENT_RESULT}#/$defs/member_state_value",
        )
        schema = gate.load_json(gate.Lint(), TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_SCHEMAS / "current-state.schema.json")
        self.assertEqual(
            schema["$defs"]["current_member_state"]["properties"]["value"],
            {"$ref": "#/$defs/member_state_value"},
        )
        self.assertIn("membership", schema["$defs"]["member_state_value"]["properties"])

    # ---- resolving a registered value schema -----------------------------

    def _alternatives(self, ref: str):
        file_ref, _, fragment = ref.partition("#")
        document = gate.load_json(gate.Lint(), gate.ARTIFACTS / file_ref)
        node = gate.resolve_json_pointer(document, f"#{fragment}") if fragment else document
        return gate._value_schema_alternatives(gate.Lint(), file_ref, node)

    def test_a_local_ref_resolves_to_the_value_it_points_at(self) -> None:
        declared, required = self._alternatives(
            f"{TYPED_CURRENT_RESULT}#/$defs/member_state_value"
        )[0]
        self.assertEqual(declared, {"membership"})
        self.assertEqual(required, {"membership"})

    def test_a_whole_file_ref_resolves(self) -> None:
        """`capability_grant` names a schema file, not a `$defs` fragment."""
        declared, required = self._alternatives("schemas/capability-grant.schema.json")[0]
        self.assertIn("revoked_by", declared)
        self.assertIn("updated_at", declared)
        self.assertIn("status", required)

    def test_a_null_branch_is_dropped_rather_than_treated_as_a_shape(self) -> None:
        """`strand_position_value` spells pre-placement as a `null` branch. An
        object projection can never produce it, so it must not weaken the
        required floor of the branch that does describe an object."""
        alternatives = self._alternatives(f"{TYPED_CURRENT_RESULT}#/$defs/strand_position_value")
        self.assertEqual(len(alternatives), 1)
        declared, required = alternatives[0]
        self.assertEqual(declared, {"list_space_id", "rank"})
        self.assertEqual(required, {"list_space_id", "rank"})

    # ---- what the gate refuses -------------------------------------------

    def test_pointing_a_write_back_at_its_result_envelope_is_reported(self) -> None:
        """The exact pre-existing defect: the members of the envelope are not the
        members of the value, and a `set` against the envelope would additionally
        owe it a selector and a revision."""

        def mutate(document):
            write = row_of(document, "ak.member.state")["state_writes"][0]
            write["value_schema_ref"] = f"{TYPED_CURRENT_RESULT}#/$defs/current_member_state"

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 4, reported)
        self.assertTrue(any("member 'membership' is not declared" in line for line in reported))
        for owed in ("'selector'", "'revision'", "'value'"):
            self.assertTrue(
                any(f"does not write {owed}" in line for line in reported), (owed, reported)
            )

    def test_a_member_the_value_schema_never_declares_is_reported(self) -> None:
        def mutate(document):
            write = row_of(document, "ak.capability.revoke")["state_writes"][0]
            write["state_projection"]["value_projection"]["members"][0]["name"] = "revoked_reason"

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("member 'revoked_reason' is not declared", reported[0])

    def test_a_whole_value_set_that_drops_a_required_member_is_reported(self) -> None:
        """`ak.mls.genesis` writes every member `mls_group_value` requires;
        a `set` that drops one materialises a value that violates its own
        registered schema on the first replay."""

        def mutate(document):
            projection = row_of(document, "ak.mls.genesis")["state_writes"][0][
                "state_projection"
            ]
            members = projection["value_projection"]["members"]
            projection["value_projection"]["members"] = [
                member for member in members if member["name"] != "epoch"
            ]

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("whole-value set but does not write 'epoch'", reported[0])

    def test_genesis_must_write_the_immutable_cipher_suite(self) -> None:
        def mutate(document):
            projection = row_of(document, "ak.mls.genesis")["state_writes"][0]["state_projection"]
            projection["value_projection"]["members"] = [
                member for member in projection["value_projection"]["members"]
                if member["name"] != "cipher_suite"
            ]

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("whole-value set but does not write 'cipher_suite'", reported[0])

    def test_a_merge_is_not_held_to_the_required_floor(self) -> None:
        """A `merge` writes only the members it names; the rest belong to the
        already-projected value, so demanding them here would forbid every
        partial write the registry has."""
        registry = gate.load_json(gate.Lint(), TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS)
        write = row_of(registry, "ak.capability.revoke")["state_writes"][0]
        self.assertEqual(write["state_projection"]["kind"], "merge")
        projected = {
            member["name"]
            for member in write["state_projection"]["value_projection"]["members"]
        }
        declared, required = self._alternatives(write["value_schema_ref"])[0]
        self.assertTrue(required - projected, "the fixture stopped exercising the exemption")
        self.assertEqual(self._run(), [])

    def test_a_value_projection_without_a_value_schema_is_reported(self) -> None:
        """Otherwise the whole check is opt-out: drop the ref and the members
        answer to nothing."""

        def mutate(document):
            del row_of(document, "ak.member.state")["state_writes"][0]["value_schema_ref"]

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("declares no value_schema_ref", reported[0])

    def test_a_value_schema_with_no_members_at_all_is_reported(self) -> None:
        """A scalar value schema cannot host a `value_projection` at all, and
        saying so is better than silently checking nothing. `agent_status` is a
        bare enum, so it is the shape that has no members to check against."""

        def mutate(document):
            row_of(document, "ak.member.state")["state_writes"][0]["value_schema_ref"] = (
                f"{TYPED_CURRENT_RESULT}#/$defs/current_agent_status/properties/value"
            )

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("declares no members", reported[0])

    # ---- the coverage note ------------------------------------------------

    def _note_index(self, document: dict) -> int:
        for index, rule in enumerate(document["registry_rules"]):
            if "COVERAGE IS PARTIAL" in rule:
                return index
        raise AssertionError("the coverage note is gone")

    def test_the_note_counts_the_rows_that_are_there(self) -> None:
        registry = gate.load_json(gate.Lint(), TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS)
        reducer_inputs = [row for row in registry["event_kinds"] if row.get("reducer_input")]
        covered = [row for row in reducer_inputs if row.get("state_writes")]
        note = registry["registry_rules"][self._note_index(registry)]
        self.assertIn(
            f"{len(covered)} of the {len(reducer_inputs)} reducer_input kinds declare it; "
            f"the remaining {len(reducer_inputs) - len(covered)}",
            note,
        )

    def test_a_note_that_lags_the_rows_is_reported(self) -> None:
        """This is the mutation that was true on disk for four commits.

        The stale counts are rewritten out of the note the registry currently
        carries rather than spelled out here: a hand-copied count in the test is
        the same defect one level down, and it would go stale the next time
        coverage grows."""

        def mutate(document):
            index = self._note_index(document)
            note = document["registry_rules"][index]
            document["registry_rules"][index] = gate._COVERAGE_NOTE_RE.sub(
                "12 of the 139 reducer_input kinds declare it; the remaining 127",
                note,
                count=1,
            )

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("says 12 of 139 with 127 remaining", reported[0])

    def test_re_enumerating_the_declaring_kinds_is_reported(self) -> None:
        """The enumeration is what went stale; `event_kinds[]` is that list."""

        def mutate(document):
            index = self._note_index(document)
            document["registry_rules"][index] += " Declaring kinds: ak.member.state."

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("must not enumerate the declaring kinds", reported[0])

    def test_losing_the_note_is_reported(self) -> None:
        def mutate(document):
            del document["registry_rules"][self._note_index(document)]

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("exactly one state_writes[] coverage note, found 0", reported[0])

    def test_an_unparseable_note_is_reported(self) -> None:
        """A note the gate cannot read is a note nobody is checking."""

        def mutate(document):
            index = self._note_index(document)
            document["registry_rules"][index] = (
                "COVERAGE IS PARTIAL AND THIS IS A KNOWN GAP: most kinds still have no contract."
            )

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("must state coverage as", reported[0])

    # ---- the whole-value source closure ----------------------------------
    #
    # `state_projection.value` had no validator outside the keyed-set branch:
    # the gate checked that `value` or `value_projection` was present and then
    # read neither, so all 31 registered `set` values went unread. The grammar
    # that did validate it, `foundation.lint_effect_source`, was written for
    # `effect_projection` and lost its only caller with the `cell_writes[]`
    # loop.

    @staticmethod
    def _a_set_write(document: dict) -> dict:
        for row in document["event_kinds"]:
            for write in row.get("state_writes") or ():
                projection = write.get("state_projection") or {}
                if projection.get("kind") == "set" and "value" in projection:
                    return write
        raise AssertionError("no set projection with a value in the registry")

    def test_every_live_whole_value_names_exactly_one_source(self) -> None:
        """Zero baseline, stated as its own assertion: the closure describes
        what is registered rather than a grammar nobody uses. `const` joined
        `field` and `envelope_field` for the release write, and only as the
        literal null, the two Realm actor initial active gates, or recovery's
        owner pause, so the exceptions are asserted exactly."""
        registry = gate.load_json(gate.Lint(), TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS)
        seen = 0
        for row in registry["event_kinds"]:
            for index, write in enumerate(row.get("state_writes") or ()):
                value = (write["state_projection"] or {}).get("value")
                if value is None:
                    continue
                seen += 1
                with self.subTest(kind=row["event_kind"], index=index):
                    self.assertEqual(
                        [m for m in ("field", "envelope_field", "const", "derivation") if m in value],
                        list(value),
                    )
                    if "derivation" in value:
                        self.assertEqual(row["event_kind"], "ak.mls.commit")
                        self.assertEqual(write["state_family"], "direct_conversation_binding")
                        self.assertEqual(value, {"derivation": "direct_conversation_binding_facts"})
                    if "const" in value:
                        self.assertIsNone(value["const"])
        self.assertGreater(seen, 0)

    def test_a_value_naming_two_sources_is_reported(self) -> None:
        def mutate(document: dict) -> None:
            self._a_set_write(document)["state_projection"]["value"] = {
                "field": "payload.value",
                "envelope_field": "event_id",
            }

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("exactly one of field/envelope_field", reported[0])

    def test_a_value_naming_a_retired_source_is_reported(self) -> None:
        """`projected_value`, `object_without_fields` and `dot` were all legal in
        the grammar this closure replaced. Re-admitting a spelling nothing needs
        is how removed vocabulary comes back."""

        def mutate(document: dict) -> None:
            self._a_set_write(document)["state_projection"]["value"] = {
                "projected_value": "active"
            }

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 2, reported)
        self.assertIn("unknown member(s) ['projected_value']", reported[0])
        self.assertIn("exactly one of field/envelope_field", reported[1])

    def test_a_whole_value_const_that_is_not_null_is_reported(self) -> None:
        """`const` is admitted for exactly one thing: the release write whose
        value is the absent state. Any other literal would let a row carry
        protocol state no payload and no envelope supplies."""

        def mutate(document: dict) -> None:
            self._a_set_write(document)["state_projection"]["value"] = {
                "const": "active"
            }

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("const may only be null", reported[0])

    def test_a_malformed_value_field_path_is_reported(self) -> None:
        """The path closure is the loose one the retired grammar used and the
        keyed-set branch still uses: dot-separated named fields, no index, no
        wildcard, no empty segment."""

        def mutate(document: dict) -> None:
            self._a_set_write(document)["state_projection"]["value"] = {
                "field": "payload.items[0]"
            }

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("no array index, wildcard or empty segment", reported[0])

    def test_an_unregistered_envelope_field_is_reported(self) -> None:
        def mutate(document: dict) -> None:
            self._a_set_write(document)["state_projection"]["value"] = {
                "envelope_field": "signature"
            }

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("envelope_field must be one of", reported[0])

    def test_the_keyed_set_value_uses_the_same_closure(self) -> None:
        """The keyed-set branch had the rule all along; both call one helper now,
        so the two cannot drift apart."""

        def mutate(document: dict) -> None:
            for row in document["event_kinds"]:
                for write in row.get("state_writes") or ():
                    projection = write.get("state_projection") or {}
                    if projection.get("kind") == "keyed_set_add":
                        projection["value"] = {"projected_value": "x"}
                        return
            raise AssertionError("no keyed_set_add projection in the registry")

        reported = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertEqual(len(reported), 2, reported)
        self.assertIn("unknown member(s) ['projected_value']", reported[0])

    def test_complete_call_cannot_drop_its_last_source_projection(self) -> None:
        def mutate(document: dict) -> None:
            writes = row_of(document, "ak.call.state")["state_writes"]
            projection = next(w for w in writes if w["state_family"] == "call_roster")["state_projection"]
            projection["value_projection"]["members"].pop()
        errors = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertTrue(any("requires exact complete Call projection" in error for error in errors), errors)

    def test_source_commit_cannot_be_read_from_a_producer_field(self) -> None:
        def mutate(document: dict) -> None:
            writes = row_of(document, "ak.call.state")["state_writes"]
            next(w for w in writes if w["state_family"] == "call_roster")["state_projection"]["source_commit"] = {"field": "payload.source_commit"}
        errors = self._newly_reported({TEST_RESULT_WRITE_VALUE_SCHEMA_BINDING_EVENT_KINDS: mutate})
        self.assertTrue(any("producer-supplied source_commit is forbidden" in error for error in errors), errors)


# --- Suite section: test_stated_digest_suite_lint ---
"""Mutation tests for domain-selectable Blob versus fixed-SHA digest sources."""


import copy
import sys
import unittest
from pathlib import Path

TEST_STATED_DIGEST_SUITE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_STATED_DIGEST_SUITE_LINT_ROOT))

from tools.artifact_lint import core, schemas

SCHEMA_DIR = TEST_STATED_DIGEST_SUITE_LINT_ROOT / "spec" / "v1" / "artifacts" / "schemas"
SCHEMA_NAMES = (
    "security-transaction.schema.json",
    "event-payload.schema.json",
    "service-operation-dtos.schema.json",
    "erasure-receipt.schema.json",
    "realm-genesis.schema.json",
)


class StatedDigestSuiteLintTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.documents = {
            name: core.parse_json_text((SCHEMA_DIR / name).read_text(encoding="utf-8"))
            for name in SCHEMA_NAMES
        }

    def _lint(self, schema_name=None, mutation=None) -> list[str]:
        documents = copy.deepcopy(self.documents)
        if schema_name is not None and mutation is not None:
            mutation(documents[schema_name])
        original_load_json = schemas.load_json

        def load_json_with_mutation(lint, path):
            if path.parent.resolve() == SCHEMA_DIR.resolve() and path.name in documents:
                return documents[path.name]
            return original_load_json(lint, path)

        schemas.load_json = load_json_with_mutation
        try:
            lint = schemas.Lint()
            schemas.check_stated_digest_suite_sources(lint)
            return lint.errors
        finally:
            schemas.load_json = original_load_json

    def test_current_suite_sources_are_closed(self) -> None:
        self.assertEqual(self._lint(), [])

    def test_group_state_blob_ref_cannot_select_a_realm_suite(self) -> None:
        def mutate(schema) -> None:
            fields = schema["$defs"]["MlsGroupStateMaterialRequestBody"]["properties"]
            fields["ratchet_tree_ref"]["x-arkret-digest-suite-source"] = "realm"

        errors = self._lint("service-operation-dtos.schema.json", mutate)
        self.assertTrue(any("Realm-selected digest suite source" in error for error in errors), errors)

    def test_mls_blob_sha256_narrowing_fails(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["mls_genesis_payload"]["properties"]["group_info_ref"] = {
                "type": "string",
                "pattern": "^ak:blob:[A-Za-z0-9_-]{44}$",
            }

        errors = self._lint("event-payload.schema.json", mutate)
        self.assertTrue(any("must reference ./common-ids.schema.json#/$defs/blob_ref" in error for error in errors), errors)

    def test_founding_descriptor_digest_restore_fails(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["founding_device_descriptor"]["properties"]["device_key_digest"] = {
                "$ref": "./string-profiles.schema.json#/$defs/sha256_digest"
            }

        errors = self._lint("realm-genesis.schema.json", mutate)
        self.assertTrue(any("must not restore derived device_key_digest" in error for error in errors), errors)

    def test_stream_commit_fact_digest_is_fixed_sha256(self) -> None:
        schema = core.parse_json_text((SCHEMA_DIR / "stream-commit.schema.json").read_text())
        self.assertEqual(schema["properties"]["producer_signer_fact_digest"]["$ref"], "./string-profiles.schema.json#/$defs/sha256_digest")
        digest = core.parse_json_text((SCHEMA_DIR / "string-profiles.schema.json").read_text())["$defs"]["sha256_digest"]
        self.assertEqual(digest["pattern"], "^sha256:[0-9a-f]{64}$")

    def test_erasure_receipt_linkage_and_target_ref_closure_enforced(self) -> None:
        def restore_mixed_subject_ref(schema) -> None:
            schema["$defs"]["subject_ref"] = {"type": "string", "pattern": "^did:[^\\s]+$"}

        errors = self._lint("erasure-receipt.schema.json", restore_mixed_subject_ref)
        self.assertTrue(any("mixed $defs/subject_ref" in error for error in errors), errors)

        def loosen_commit_inclusion(schema) -> None:
            schema["properties"]["verification_linkage"]["properties"]["commit_inclusion"] = {
                "type": "object",
                "additionalProperties": false if False else False,
            }

        errors = self._lint("erasure-receipt.schema.json", loosen_commit_inclusion)
        self.assertTrue(any("committed_event_ref" in error for error in errors), errors)

        def widen_authorization_ref(schema) -> None:
            schema["$defs"]["redaction_authorization_ref"]["oneOf"].append(
                {"$ref": "./common-ids.schema.json#/$defs/blob_ref"}
            )

        errors = self._lint("erasure-receipt.schema.json", widen_authorization_ref)
        self.assertTrue(any("redaction_authorization_ref must be closed" in error for error in errors), errors)


# --- Suite section: test_stated_preimage_lint ---
"""Mutation tests for the stated-preimage / stated-digest gate.

Every case below is a state the fixtures were once actually in, or could reach
without any other gate noticing: a KAT whose input moved while its output did
not. The gate is worth nothing unless it fails on each of them.
"""


import copy
import sys
import unittest
from pathlib import Path

TEST_STATED_PREIMAGE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_STATED_PREIMAGE_LINT_ROOT))

from tools.artifact_lint import fixtures as lint_artifacts

TEST_STATED_PREIMAGE_LINT_FIXTURES = TEST_STATED_PREIMAGE_LINT_ROOT / "spec" / "v1" / "artifacts" / "fixtures"


class StatedPreimageLintTest(unittest.TestCase):
    def _lint_mutated_fixture(self, fixture_name: str, mutate) -> list[str]:
        """Run the gate with one fixture replaced by a mutated copy."""
        target = (TEST_STATED_PREIMAGE_LINT_FIXTURES / fixture_name).resolve()
        original_load_json = lint_artifacts.load_json
        loaded = original_load_json(lint_artifacts.Lint(), target)
        mutated = copy.deepcopy(loaded)
        mutate(mutated)

        def load_json_with_mutation(lint, path):
            if path.resolve() == target:
                return mutated
            return original_load_json(lint, path)

        lint_artifacts.load_json = load_json_with_mutation
        try:
            lint = lint_artifacts.Lint()
            lint_artifacts.check_stated_preimage_matches_stated_digest(lint)
            return lint.errors
        finally:
            lint_artifacts.load_json = original_load_json

    @staticmethod
    def _first_node_with(node, key):
        """Depth-first search for the first dict carrying `key`."""
        if isinstance(node, dict):
            if key in node:
                return node
            for value in node.values():
                found = StatedPreimageLintTest._first_node_with(value, key)
                if found is not None:
                    return found
        elif isinstance(node, list):
            for value in node:
                found = StatedPreimageLintTest._first_node_with(value, key)
                if found is not None:
                    return found
        return None

    def test_unmutated_fixtures_pass(self) -> None:
        lint = lint_artifacts.Lint()
        lint_artifacts.check_stated_preimage_matches_stated_digest(lint)
        self.assertEqual(lint.errors, [])

    def test_stale_expected_digest_fails(self) -> None:
        # `expected_canonical_bytes_utf8` / `expected_digest` was outside the
        # original two-pair table: eight vectors were unchecked.
        def mutate(fixture):
            node = self._first_node_with(fixture, "expected_canonical_bytes_utf8")
            assert node is not None and "expected_digest" in node, node
            node["expected_canonical_bytes_utf8"] += " "

        errors = self._lint_mutated_fixture("encoding-fixture.json", mutate)
        self.assertTrue(
            any("stated preimage and the stated digest disagree" in error for error in errors),
            errors,
        )

    def test_content_bound_event_id_preimage_is_checked(self) -> None:
        def mutate(fixture):
            node = self._first_node_with(fixture, "digest_preimage_canonical_bytes_utf8")
            assert node is not None and "event_digest" in node, node
            node["event_digest"] = "sha256:" + "1" * 64

        errors = self._lint_mutated_fixture("content-bound-event-id-fixture.json", mutate)
        self.assertTrue(
            any("digest_preimage_canonical_bytes_utf8" in error for error in errors),
            errors,
        )

    def test_dropping_the_domain_separator_fails(self) -> None:
        # The registration epoch is only reachable through
        # `arkret-applet-registration-epoch-v1\n`. A digest computed over the
        # bare canonical bytes is the classic domain-separation regression.
        import hashlib

        def mutate(fixture):
            node = self._first_node_with(fixture, "canonical_bytes_utf8")
            assert node is not None and "expected_registration_epoch" in node, node
            undomained = hashlib.sha256(node["canonical_bytes_utf8"].encode("utf-8")).hexdigest()
            node["expected_registration_epoch"] = f"sha256:{undomained}"

        errors = self._lint_mutated_fixture("applet-registration-epoch-fixture.json", mutate)
        self.assertTrue(
            any("arkret-applet-registration-epoch-v1" in error for error in errors),
            errors,
        )

    def test_unregistered_stated_preimage_key_fails(self) -> None:
        # The recurring failure is a fixture family nobody thought to add. A new
        # key that states canonical bytes must be registered before it can ship.
        def mutate(fixture):
            node = self._first_node_with(fixture, "expected_canonical_bytes_utf8")
            assert node is not None, node
            node["new_family_preimage_utf8"] = "{}"

        errors = self._lint_mutated_fixture("encoding-fixture.json", mutate)
        self.assertTrue(
            any(
                "new_family_preimage_utf8" in error and "not registered" in error
                for error in errors
            ),
            errors,
        )

    def test_schema_validation_placeholders_stay_exempt(self) -> None:
        # Inject a registered shape-only pair; existing cases no longer state bytes.
        # No accepted outcome or cryptographic truth is asserted by this probe.
        def mutate(fixture):
            fixture["shape_only_registered_pair_probe"] = {
                "canonical_bytes_base64url": "e30",
                "digest": "sha256:" + "e" * 64,
            }
        errors = self._lint_mutated_fixture("schema-validation-fixture.json", mutate)
        self.assertEqual(errors, [])


# --- Suite section: test_typed_current_key_derivations ---
"""Mutation tests for family-specific current-row keys."""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_TYPED_CURRENT_KEY_DERIVATIONS_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_TYPED_CURRENT_KEY_DERIVATIONS_ROOT))

from tools.artifact_lint import foundation as _typed_key_gate

TEST_TYPED_CURRENT_KEY_DERIVATIONS_REGISTRY = TEST_TYPED_CURRENT_KEY_DERIVATIONS_ROOT / "spec/v1/artifacts/registry/contract-registry.json"


def test_typed_current_key_derivations_registry() -> dict:
    return json.loads(TEST_TYPED_CURRENT_KEY_DERIVATIONS_REGISTRY.read_text(encoding="utf-8"))["event_kind_registry"]


def test_typed_current_key_derivations_errors_for(mutate) -> list[str]:
    document = copy.deepcopy(test_typed_current_key_derivations_registry())
    mutate(document)
    lint = _typed_key_gate.Lint()
    _typed_key_gate._check_typed_current_key_derivations(lint, document)
    return lint.errors


class TypedCurrentKeyDerivationsTest(unittest.TestCase):
    def test_live_registry_is_closed_and_recomputable(self) -> None:
        lint = _typed_key_gate.Lint()
        _typed_key_gate._check_typed_current_key_derivations(lint, test_typed_current_key_derivations_registry())
        self.assertEqual(lint.errors, [])

    def test_a_family_row_cannot_be_removed(self) -> None:
        reported = test_typed_current_key_derivations_errors_for(
            lambda doc: doc["typed_current_key_derivations"]["families"].pop()
        )
        self.assertTrue(any("families must be exactly" in error for error in reported), reported)

    def test_a_generic_api_name_is_rejected(self) -> None:
        def mutate(doc: dict) -> None:
            doc["typed_current_key_derivations"]["families"][0]["api_name"] = (
                "composite_subject"
            )

        reported = test_typed_current_key_derivations_errors_for(mutate)
        self.assertTrue(any("family-specific typed API" in error for error in reported), reported)

    def test_parameter_order_and_arity_are_closed(self) -> None:
        def mutate(doc: dict) -> None:
            row = next(
                row
                for row in doc["typed_current_key_derivations"]["families"]
                if row["state_family"] == "agent_key"
            )
            row["parameters"].reverse()

        reported = test_typed_current_key_derivations_errors_for(mutate)
        self.assertTrue(any("closed typed signature" in error for error in reported), reported)

    def test_kat_output_and_domain_are_recomputed(self) -> None:
        def mutate(doc: dict) -> None:
            row = next(
                row
                for row in doc["typed_current_key_derivations"]["families"]
                if row["state_family"] == "agent_key"
            )
            row["kat"]["expected_output"] = "A" * 43

        reported = test_typed_current_key_derivations_errors_for(mutate)
        self.assertTrue(any("expected_output does not recompute" in error for error in reported), reported)

    def test_reorder_negative_kat_must_diverge(self) -> None:
        def mutate(doc: dict) -> None:
            row = next(
                row
                for row in doc["typed_current_key_derivations"]["families"]
                if row["state_family"] == "key_backup_active_series"
            )
            row["kat"]["negative_cases"]["reordered_components"]["expected_output"] = (
                row["kat"]["expected_output"]
            )

        reported = test_typed_current_key_derivations_errors_for(mutate)
        self.assertTrue(any("reordered-component KAT" in error for error in reported), reported)

    def test_extra_component_and_type_mismatch_must_reject_before_hash(self) -> None:
        def mutate(doc: dict) -> None:
            row = doc["typed_current_key_derivations"]["families"][0]
            row["kat"]["negative_cases"]["extra_component"] = {
                "disposition": "hash_anyway"
            }
            row["kat"]["negative_cases"]["type_mismatch"] = {
                "disposition": "coerce_to_string"
            }

        reported = test_typed_current_key_derivations_errors_for(mutate)
        self.assertTrue(any("reject an extra component" in error for error in reported), reported)
        self.assertTrue(any("typed-parameter mismatch" in error for error in reported), reported)

    def test_live_selector_source_must_match_the_family_descriptor(self) -> None:
        def mutate(doc: dict) -> None:
            event = next(row for row in doc["event_kinds"] if row["event_kind"] == "ak.member.state")
            write = next(
                row for row in event["state_writes"] if row["state_family"] == "member_state"
            )
            write["state_selector"]["components"][0]["field"] = "payload.actor_id"

        reported = test_typed_current_key_derivations_errors_for(mutate)
        self.assertTrue(any("component 0 is not registered" in error for error in reported), reported)

    def test_unregistered_family_cannot_gain_a_derivation(self) -> None:
        def mutate(doc: dict) -> None:
            template = copy.deepcopy(doc["typed_current_key_derivations"]["families"][2])
            template["state_family"] = "unregistered_current_family"
            doc["typed_current_key_derivations"]["families"].append(template)

        reported = test_typed_current_key_derivations_errors_for(mutate)
        self.assertTrue(any("unknown or duplicate state_family" in error for error in reported), reported)


# --- Suite section: test_typed_pair_subject_lint ---
"""Grammar tests for the `typed_pair` current state subject.

`zh/models/realm-and-space.md` section 3.6 first pins a
family to this subject kind, and it pins two properties that a free-form
component list cannot carry: the wire form
`strand_position:<board_space_id>:<strand_id>` MUST stay invertible, and a
reader MUST validate BOTH typed-ID components instead of slicing the tail. Two
ordered components, each naming its own registered id kind, is exactly what
makes that true, so the shape is closed rather than inherited from `composite`.

Each test states one proposition about that closure. The first one is the live
assertion -- if `strand_position` ever stops being spelled the way the section
spells it, this file says so before the pipeline has to.
"""


import sys
import unittest
from pathlib import Path

TEST_TYPED_PAIR_SUBJECT_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_TYPED_PAIR_SUBJECT_LINT_ROOT))

from tools.artifact_lint import proof_context_schemas as gate

LIVE = {
    "kind": "typed_pair",
    "components": [
        {"kind": "id:space", "field": "payload.board_space_id"},
        {"kind": "id:strand", "field": "payload.strand_id"},
    ],
}


def test_typed_pair_subject_lint_errors_for(selector) -> list[str]:
    lint = gate.Lint()
    gate._check_state_selector(lint, "probe.state_selector", selector)
    return lint.errors


class TypedPairSubjectTest(unittest.TestCase):
    def test_the_registered_strand_position_subject_is_accepted(self) -> None:
        self.assertEqual(test_typed_pair_subject_lint_errors_for(LIVE), [])

    def test_every_registry_use_of_typed_pair_is_a_registered_closed_pair(self) -> None:
        """Every use is pinned to its own normative family and fixed types.

        Strand position and Applet registration each pin their exact two typed
        components. Any unregistered family or changed order must fail.
        """
        registry = gate.load_json(gate.Lint(), gate.EVENT_KIND_REGISTRY)
        observed = [
            (row["event_kind"], write["state_family"], write["state_selector"])
            for row in registry["event_kinds"]
            for write in row.get("state_writes") or ()
            if isinstance(write.get("state_selector"), dict)
            and write["state_selector"].get("kind") == "typed_pair"
        ]
        self.assertEqual(
            sorted(kind for kind, _, _ in observed),
            ["ak.applet.registration", "ak.space.rebalance_ranks", "ak.strand.create", "ak.strand.move", "ak.strand.move", "ak.strand.reorder"],
        )
        for kind, family, selector in observed:
            if kind == "ak.applet.registration":
                self.assertEqual(family, "applet_registration")
                self.assertEqual(selector, {"kind": "typed_pair", "components": [{"kind": "id:applet", "field": "payload.applet_id"}, {"kind": "id:did_core", "field": "payload.service_id"}]})
            else:
                self.assertEqual(family, "strand_position", kind)
                expected = LIVE
                if kind == "ak.strand.create":
                    expected = {"kind": "typed_pair", "components": [
                        {"kind": "id:space", "field": "payload.initial_placement.board_space_id"},
                        {"kind": "id:strand", "field": "event_id"}]}
                if kind == "ak.space.rebalance_ranks":
                    expected = {"kind": "typed_pair", "components": [
                        LIVE["components"][0], {"kind": "id:strand", "field": "item.strand_id"}]}
                self.assertEqual(selector, expected, kind)

    def test_an_arity_other_than_two_is_reported(self) -> None:
        for components in ([LIVE["components"][0]], LIVE["components"] + [LIVE["components"][0]], []):
            with self.subTest(arity=len(components)):
                reported = test_typed_pair_subject_lint_errors_for({"kind": "typed_pair", "components": components})
                self.assertEqual(len(reported), 1, reported)
                self.assertIn("exactly two ordered components", reported[0])

    def test_a_component_that_is_not_exactly_kind_and_field_is_reported(self) -> None:
        for component in (
            {"kind": "id:space"},
            {"field": "payload.board_space_id"},
            {"kind": "id:space", "field": "payload.board_space_id", "name": "board"},
            "payload.board_space_id",
        ):
            with self.subTest(component=component):
                reported = test_typed_pair_subject_lint_errors_for(
                    {"kind": "typed_pair", "components": [component, LIVE["components"][1]]}
                )
                self.assertEqual(len(reported), 1, reported)
                self.assertIn("must be exactly {kind, field}", reported[0])

    def test_an_untyped_component_kind_is_reported(self) -> None:
        """`canonical_json` is a legal `composite` component descriptor and an
        illegal `typed_pair` one: hashing or stringifying a component is what
        makes the pair non-invertible."""
        reported = test_typed_pair_subject_lint_errors_for(
            {
                "kind": "typed_pair",
                "components": [
                    {"kind": "canonical_json", "field": "payload.board_space_id"},
                    LIVE["components"][1],
                ],
            }
        )
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("must be an `id:<object kind>` typed-ID kind", reported[0])

    def test_an_unregistered_id_kind_is_reported(self) -> None:
        reported = test_typed_pair_subject_lint_errors_for(
            {
                "kind": "typed_pair",
                "components": [
                    {"kind": "id:board", "field": "payload.board_space_id"},
                    LIVE["components"][1],
                ],
            }
        )
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("is not a registered id_kinds[] row", reported[0])

    def test_repeating_one_field_is_reported(self) -> None:
        reported = test_typed_pair_subject_lint_errors_for(
            {
                "kind": "typed_pair",
                "components": [
                    {"kind": "id:strand", "field": "payload.strand_id"},
                    {"kind": "id:strand", "field": "payload.strand_id"},
                ],
            }
        )
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("must not read the same field twice", reported[0])

    def test_an_unknown_selector_member_is_reported(self) -> None:
        reported = test_typed_pair_subject_lint_errors_for(dict(LIVE, digest_subject=True))
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("unknown member(s) ['digest_subject']", reported[0])

    def test_a_malformed_field_path_is_reported(self) -> None:
        reported = test_typed_pair_subject_lint_errors_for(
            {
                "kind": "typed_pair",
                "components": [
                    {"kind": "id:space", "field": "payload.spaces[0]"},
                    LIVE["components"][1],
                ],
            }
        )
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("dot-separated named fields", reported[0])


# --- Suite section: test_value_projection_identity_metadata_lint ---
"""Mutation tests for value-projection identity carrier metadata."""


import sys
import unittest
from pathlib import Path

TEST_VALUE_PROJECTION_IDENTITY_METADATA_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_VALUE_PROJECTION_IDENTITY_METADATA_LINT_ROOT))

from tools.artifact_lint.core import Lint
from tools.artifact_lint.foundation import lint_value_projection


class ValueProjectionIdentityMetadataLintTest(unittest.TestCase):
    def _lint(self, member: dict[str, object]) -> list[str]:
        lint = Lint()
        lint_value_projection(
            lint,
            Path("registry/event-kind-registry.json"),
            "probe.value_projection",
            {"kind": "object", "members": [member]},
        )
        return list(lint.errors)

    def test_actor_projection_metadata_is_accepted(self) -> None:
        self.assertEqual(
            self._lint(
                {
                    "name": "controller_actor_id",
                    "envelope_field": "actor_id",
                    "terminal_category": "actor_id",
                    "subject_class": "actor",
                }
            ),
            [],
        )

    def test_identity_metadata_must_be_complete(self) -> None:
        failures = self._lint(
            {
                "name": "controller_actor_id",
                "envelope_field": "actor_id",
                "terminal_category": "actor_id",
            }
        )
        self.assertTrue(any("must be declared together" in item for item in failures), failures)

    def test_subject_class_must_match_terminal_category(self) -> None:
        failures = self._lint(
            {
                "name": "controller_actor_id",
                "envelope_field": "actor_id",
                "terminal_category": "account_id",
                "subject_class": "actor",
            }
        )
        self.assertTrue(any("for terminal_category='account_id'" in item for item in failures), failures)

    def test_metadata_types_fail_without_crashing(self) -> None:
        failures = self._lint(
            {
                "name": "controller_actor_id",
                "envelope_field": "actor_id",
                "terminal_category": ["actor_id"],
                "subject_class": "actor",
            }
        )
        self.assertTrue(any("terminal_category must be one of" in item for item in failures), failures)


if __name__ == "__main__":
    unittest.main()
