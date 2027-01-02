from __future__ import annotations

import sys
import unittest


# --- Suite section: test_asserted_result_family_gate ---
"""Mutation tests for the asserted-family / registry gate.

`artifacts/**` descriptions are a normative surface: they carry the closed field
sets, subjects and write contracts that `zh` prose defers to. So a payload
description saying "rule_id is the stable policy_rule current state
subject" is a registration claim, and nothing checked it -- both existing family
gates start from the registry, so neither can see a family that was only ever
asserted.

Each test states one proposition about the connection the gate adds.
"""


import json
import sys
import unittest
from pathlib import Path

TEST_ASSERTED_RESULT_FAMILY_GATE_ROOT = Path(__file__).resolve().parents[3]
TEST_ASSERTED_RESULT_FAMILY_GATE_CONTRACT_REGISTRY = TEST_ASSERTED_RESULT_FAMILY_GATE_ROOT / "spec/v1/artifacts/registry/contract-registry.json"
ERROR_CODE_REGISTRY = TEST_ASSERTED_RESULT_FAMILY_GATE_ROOT / "spec/v1/artifacts/registry/error-code-registry.json"
sys.path.insert(0, str(TEST_ASSERTED_RESULT_FAMILY_GATE_ROOT))

from tools.artifact_lint import proof_context_schemas as gate
from tools.artifact_lint.core import parse_json_file, read_text as cached_read_text


def test_asserted_result_family_gate_errors_for(
    payload_schema: str | None = None,
    families: list[str] | None = None,
    artifact_overrides: dict[Path, str] | None = None,
) -> list[str]:
    """Run the gate against substituted sources."""
    lint = gate.Lint()
    original_read = Path.read_text
    original_families = gate._registered_state_families
    original_sources = gate._asserted_state_family_sources
    overrides = dict(artifact_overrides or {})
    if payload_schema is not None:
        overrides[gate.EVENT_PAYLOAD_SCHEMA] = payload_schema
        overrides[TEST_ASSERTED_RESULT_FAMILY_GATE_CONTRACT_REGISTRY] = "{}"

    def read_text(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        if self in overrides:
            return overrides[self]
        return original_read(self, *args, **kwargs)

    # load_json memoises per path, so a substituted document would otherwise
    # outlive its own test and be read back as if it were the live tree.
    parse_json_file.cache_clear()
    cached_read_text.cache_clear()
    Path.read_text = read_text  # type: ignore[method-assign]
    if overrides:
        gate._asserted_state_family_sources = lambda: sorted(overrides)  # type: ignore[assignment]
    if families is not None:
        gate._registered_state_families = lambda _lint: set(families)  # type: ignore[assignment]
    try:
        gate.check_asserted_state_families_are_registered(lint)
    finally:
        Path.read_text = original_read  # type: ignore[method-assign]
        gate._registered_state_families = original_families  # type: ignore[assignment]
        gate._asserted_state_family_sources = original_sources  # type: ignore[assignment]
        parse_json_file.cache_clear()
        cached_read_text.cache_clear()
    return lint.errors


class AssertedStateFamilyGateTest(unittest.TestCase):
    def test_the_live_tree_passes(self) -> None:
        self.assertEqual(test_asserted_result_family_gate_errors_for(), [])

    def test_an_asserted_unregistered_family_is_reported(self) -> None:
        """The exact regression the gate exists for: a description claims a
        family the registry never carried."""
        reported = test_asserted_result_family_gate_errors_for(
            payload_schema='{"d": "x_id is the never_registered current state subject."}',
            families=["realm_profile"],
        )
        self.assertTrue(
            any("never_registered" in error for error in reported), reported
        )

    def test_a_registered_family_is_accepted(self) -> None:
        reported = test_asserted_result_family_gate_errors_for(
            payload_schema='{"d": "Writes the realm_profile current state."}',
            families=["realm_profile"],
        )
        self.assertEqual(reported, [])

    def test_exemption_ledger_is_retired_and_unconditional(self) -> None:
        self.assertFalse(
            (TEST_ASSERTED_RESULT_FAMILY_GATE_ROOT / "tools/data/exemptions/asserted-result-family-exemptions.json").exists()
        )
        self.assertFalse(hasattr(gate, "ASSERTED_FAMILY_EXEMPTIONS"))

    def test_single_word_assignment_claims_are_reported(self) -> None:
        """A role noun plus ``stable`` is an assignment, not ordinary prose."""
        reported = test_asserted_result_family_gate_errors_for(
            payload_schema='{"d": "policy_id is the stable policy current state subject."}',
            families=["realm_profile"],
        )
        self.assertTrue(any("'policy'" in error for error in reported), reported)

    def test_a_single_word_claim_in_another_artifact_file_is_reported(self) -> None:
        reported = test_asserted_result_family_gate_errors_for(
            artifact_overrides={
                ERROR_CODE_REGISTRY: '{"d": "The stable phantom current state family."}'
            },
            families=["realm_profile"],
        )
        self.assertTrue(any("'phantom'" in error for error in reported), reported)

    def test_a_negated_family_sentence_is_not_an_assignment(self) -> None:
        reported = test_asserted_result_family_gate_errors_for(
            payload_schema=(
                '{"d": "A refusal does not produce never_registered current state state."}'
            ),
            families=["realm_profile"],
        )
        self.assertEqual(reported, [])

    def test_a_generated_only_assertion_cannot_hide_from_the_source_scan(self) -> None:
        """Generated prose is not proof, but it remains a normative read surface."""
        generated = TEST_ASSERTED_RESULT_FAMILY_GATE_ROOT / "spec/v1/artifacts/registry/event-kind-registry.json"
        reported = test_asserted_result_family_gate_errors_for(
            artifact_overrides={
                TEST_ASSERTED_RESULT_FAMILY_GATE_CONTRACT_REGISTRY: "{}",
                generated: '{"d": "Writes generated_split current state state."}',
            },
            families=["realm_profile"],
        )
        self.assertTrue(any("generated_split" in error for error in reported), reported)


# --- Suite section: test_asserted_result_family_surface_mutations ---
"""Seven one-point mutations for the F2 machine-artifact prose boundary.

The prose scanner is only the discovery edge.  Writer existence, selector
agreement, value members and maintenance ownership remain structural checks;
these mutations pin the hand-off between those layers without pretending that
a regular expression proves arbitrary English.
"""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_ASSERTED_RESULT_FAMILY_SURFACE_MUTATIONS_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_ASSERTED_RESULT_FAMILY_SURFACE_MUTATIONS_ROOT))

from tools.artifact_lint import proof_context_schemas as gate
from tools.artifact_lint.core import parse_json_file, read_text as cached_read_text


def test_asserted_result_family_surface_mutations_row_of(document: dict, kind: str) -> dict:
    return next(row for row in document["event_kinds"] if row["event_kind"] == kind)


class AssertedStateFamilySurfaceMutationTest(unittest.TestCase):
    def _assertion_errors(self, documents: dict[Path, str], families=()) -> list[str]:
        original_read = Path.read_text
        original_sources = gate._asserted_state_family_sources
        original_families = gate._registered_state_families
        original_is_file = Path.is_file

        def read_text(path, *args, **kwargs):  # type: ignore[no-untyped-def]
            if path in documents:
                return documents[path]
            return original_read(path, *args, **kwargs)

        def is_file(path):  # type: ignore[no-untyped-def]
            if path in documents:
                return True
            return original_is_file(path)

        parse_json_file.cache_clear()
        cached_read_text.cache_clear()
        Path.read_text = read_text  # type: ignore[method-assign]
        Path.is_file = is_file  # type: ignore[method-assign]
        gate._asserted_state_family_sources = lambda: sorted(documents)  # type: ignore[assignment]
        gate._registered_state_families = lambda _lint: set(families)  # type: ignore[assignment]
        try:
            lint = gate.Lint()
            gate.check_asserted_state_families_are_registered(lint)
            return lint.errors
        finally:
            Path.read_text = original_read  # type: ignore[method-assign]
            Path.is_file = original_is_file  # type: ignore[method-assign]
            gate._asserted_state_family_sources = original_sources  # type: ignore[assignment]
            gate._registered_state_families = original_families  # type: ignore[assignment]
            parse_json_file.cache_clear()
            cached_read_text.cache_clear()

    def _structural_errors(self, check, mutate_path: Path, mutate) -> list[str]:
        original = gate.load_json
        document = copy.deepcopy(original(gate.Lint(), mutate_path))
        mutate(document)

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            if Path(path).resolve() == mutate_path.resolve():
                return document
            return original(lint, path)

        gate.load_json = load_json
        try:
            lint = gate.Lint()
            check(lint)
            return lint.errors
        finally:
            gate.load_json = original

    def test_other_artifact_single_word_family_is_reported(self) -> None:
        path = gate.ARTIFACTS / "registry" / "error-code-registry.json"
        errors = self._assertion_errors(
            {path: '{"description":"The stable phantom current state family."}'}
        )
        self.assertTrue(any("'phantom'" in error for error in errors), errors)

    def test_wrong_coalesce_subject_is_reported(self) -> None:
        def mutate(document: dict) -> None:
            write = test_asserted_result_family_surface_mutations_row_of(document, "ak.capability.revoke")["state_writes"][0]
            write["state_selector"] = {
                "kind": "coalesce",
                "fields": ["payload.a", "payload.b"],
            }
            write["condition"] = {
                "kind": "any_field_present",
                "fields": ["payload.b", "payload.a"],
            }

        errors = self._structural_errors(
            gate.check_result_write_target_uniqueness, gate.EVENT_KIND_REGISTRY, mutate
        )
        self.assertTrue(any("item-for-item and in order" in error for error in errors), errors)

    def test_nonexistent_writer_citation_is_reported(self) -> None:
        path = gate.ARTIFACTS / "registry" / "error-code-registry.json"
        original_read = Path.read_text
        original_sources = gate._asserted_state_family_sources

        def read_text(target, *args, **kwargs):  # type: ignore[no-untyped-def]
            if target == path:
                return '{"description":"See ak.no_such_kind.state_writes[]."}'
            return original_read(target, *args, **kwargs)

        Path.read_text = read_text  # type: ignore[method-assign]
        gate._asserted_state_family_sources = lambda: [path]  # type: ignore[assignment]
        try:
            lint = gate.Lint()
            registry = gate.load_json(lint, gate.EVENT_KIND_REGISTRY)
            gate._check_prose_result_write_citations(lint, registry["event_kinds"])
            errors = lint.errors
        finally:
            Path.read_text = original_read  # type: ignore[method-assign]
            gate._asserted_state_family_sources = original_sources  # type: ignore[assignment]
        self.assertTrue(any("ak.no_such_kind.state_writes[]" in error for error in errors), errors)

    def test_wrong_projected_member_is_reported(self) -> None:
        def mutate(document: dict) -> None:
            write = test_asserted_result_family_surface_mutations_row_of(document, "ak.capability.revoke")["state_writes"][0]
            write["state_projection"]["value_projection"]["members"][0]["name"] = (
                "member_not_in_value_schema"
            )

        errors = self._structural_errors(
            gate.check_result_write_contracts, gate.EVENT_KIND_REGISTRY, mutate
        )
        self.assertTrue(
            any("member_not_in_value_schema" in error and "not declared" in error for error in errors),
            errors,
        )

    def test_negated_family_sentence_is_not_an_assignment(self) -> None:
        path = gate.ARTIFACTS / "schemas" / "event-payload.schema.json"
        errors = self._assertion_errors(
            {
                path: (
                    '{"description":"A rejected Event does not produce phantom_family '
                    'current state state."}'
                )
            }
        )
        self.assertEqual(errors, [])

    def test_generated_source_split_is_still_scanned(self) -> None:
        source = gate.ARTIFACTS / "registry" / "contract-registry.json"
        generated = gate.EVENT_KIND_REGISTRY
        errors = self._assertion_errors(
            {
                source: "{}",
                generated: (
                    '{"description":"Writes generated_only current state state."}'
                ),
            }
        )
        self.assertTrue(any("generated_only" in error for error in errors), errors)

    def test_missing_maintenance_owner_is_reported(self) -> None:
        def mutate(document: dict) -> None:
            rows = [*(document.get("objects") or []), *(document.get("non_object_results") or [])]
            row = next(
                item
                for item in rows
                if isinstance(item.get("value_member_maintenance"), dict)
            )
            row["value_member_maintenance"].pop("normative_source")

        errors = self._structural_errors(
            gate.check_result_value_member_closure,
            gate.REDUCER_MANAGED_PATH_REGISTRY,
            mutate,
        )
        self.assertTrue(any("MUST name normative_source" in error for error in errors), errors)

    def test_legacy_maintenance_owner_key_is_rejected(self) -> None:
        def mutate(document: dict) -> None:
            rows = [*(document.get("objects") or []), *(document.get("non_object_results") or [])]
            row = next(
                item
                for item in rows
                if isinstance(item.get("value_member_maintenance"), dict)
            )
            row["value_member_maintenance"]["owner"] = "zh/models/common-fields.md"

        errors = self._structural_errors(
            gate.check_result_value_member_closure,
            gate.REDUCER_MANAGED_PATH_REGISTRY,
            mutate,
        )
        self.assertTrue(any("declares unknown field(s): owner" in error for error in errors), errors)


# --- Suite section: test_current_state_projection ---
"""Round-trip the snapshot projection and check every field against its canonical owner."""
import unittest

from tools.formal import artifact
from tools.artifact_lint.core import resolve_json_pointer


def restore(plan, shape, selector, realm):
    bindings = {}
    for key, source in plan["restore"].items():
        if source == "constant":
            bindings[key] = shape["properties"][key]["const"]
        elif source == "enclosing_realm_id":
            bindings[key] = realm
        else:
            value = {"selector": selector}
            for part in source.split("."):
                value = value[part]
            bindings[key] = value
    return bindings


def expand(bindings, value):
    if bindings.keys() & value.keys():
        raise ValueError("shadowed selector or implicit member")
    return {**bindings, **value}


def compact(bindings, materialized):
    if any(key not in materialized or materialized[key] != value for key, value in bindings.items()):
        raise ValueError("materialized value belongs to another selector")
    return {k: v for k, v in materialized.items() if k not in bindings}


class SnapshotProjection(unittest.TestCase):
    def test_every_projection_is_a_partition_of_the_materialized_shape(self):
        registry = artifact("registry/contract-registry.json")["current_state_registry"]
        definitions = artifact("schemas/current-state.schema.json")["$defs"]
        plans = registry["snapshot_projections"]
        self.assertTrue(plans)
        for kind, plan in plans.items():
            with self.subTest(kind=kind):
                path, _, pointer = plan["materialized_schema"].partition("#")
                owner = artifact("schemas/" + (path.removeprefix("./") or "current-state.schema.json"))
                shape = resolve_json_pointer(owner, "#" + pointer)
                projected = definitions[kind + "_state_value"]
                removed = plan["restore"].keys()
                fields = projected["properties"]
                self.assertTrue(removed)
                self.assertFalse(removed & fields.keys())
                self.assertEqual(removed | fields.keys(), shape["properties"].keys())
                required = set(shape["required"]) - removed
                if kind == "relation":
                    # The create shape omits the event-derived id. Every current
                    # projection, including both terminal shapes, must retain it.
                    required.add("id")
                self.assertEqual(set(projected["required"]), required)
                self.assertFalse(projected["additionalProperties"])
                base = path + "#" + pointer
                for name, field in fields.items():
                    self.assertEqual(field, {"$ref": base + "/properties/" + name})
                selector = {}
                for source in plan["restore"].values():
                    if source.startswith("selector."):
                        target = selector
                        parts = source.split(".")[1:]
                        for part in parts[:-1]:
                            target = target.setdefault(part, {})
                        target[parts[-1]] = source
                bound = restore(plan, shape, selector, "realm")
                payload = {k: k for k in fields}
                original = expand(bound, payload)
                self.assertEqual(compact(bound, original), payload)
                for key in bound:
                    with self.assertRaises(ValueError):
                        expand(bound, {**payload, key: bound[key]})
                    with self.assertRaises(ValueError):
                        compact(bound, {**original, key: "tampered"})

    def test_scope_must_be_present_before_expansion(self):
        registry = artifact("registry/contract-registry.json")["current_state_registry"]
        plan = registry["snapshot_projections"]["mls_group"]
        with self.assertRaises(KeyError):
            restore(plan, {}, {}, "realm")


# --- Suite section: test_current_state_roots ---
"""Validate public current rows and their registered typed selectors."""
import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

TEST_CURRENT_STATE_ROOTS_ROOT = Path(__file__).resolve().parents[3]
BASE = "https://arkret.org/v1/schemas/"


class TypedCurrentRootTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        documents = [json.loads(path.read_text(encoding="utf-8")) for path in
                     (TEST_CURRENT_STATE_ROOTS_ROOT / "spec/v1/artifacts/schemas").glob("*.json")]
        registry = Registry().with_resources(
            (document["$id"], Resource.from_contents(document)) for document in documents)
        cls.current = Draft202012Validator(
            {"$ref": BASE + "current-state.schema.json"}, registry=registry)

    def row(self, kind, field, value):
        return {
            "selector": {"kind": kind},
            "revision": {"commit_id": "ak:stream_commit:" + "B" * 44, "stream_position": 25},
            "value": {"archived": False, "frozen": False, field: value} if kind == "realm_lifecycle" else {field: value},
        }

    def test_archive_restore_and_freeze_unfreeze_are_readable(self):
        for kind, field in [("realm_lifecycle", "archived"), ("realm_lifecycle", "frozen")]:
            for value in [True, False]:
                with self.subTest(kind=kind, value=value):
                    self.current.validate(self.row(kind, field, value))

    def test_reversible_gate_values_remain_closed_and_boolean(self):
        for kind, field in [("realm_lifecycle", "archived"), ("realm_lifecycle", "frozen")]:
            row = self.row(kind, field, True)
            for value in [{field: "true"}, {field: True, "undeclared_authority": True}]:
                with self.subTest(kind=kind, value=value):
                    self.assertFalse(self.current.is_valid({**row, "value": value}))

    def test_unknown_selector_and_source_fields_remain_rejected(self):
        row = self.row("realm_lifecycle", "archived", True)
        unknown = copy.deepcopy(row)
        unknown["selector"]["kind"] = "unknown_realm_gate"
        self.assertFalse(self.current.is_valid(unknown))
        self.assertFalse(self.current.is_valid({**row, "unverified_source": True}))

    def test_pin_selector_requires_the_complete_typed_scope(self):
        scope_ids = {
            "realm": "ak:realm:AZWz8L0RjBwZ2rbkDRNo8J8zA6NFBm-wxEsKVW4_Matt",
            "space": "ak:space:AYF9kISN3EO4c1c2LZQghlctBD8FjXKkkpKmZU86tBEk",
            "strand": "ak:strand:AUWg9ZNZBVNnkaSzPmpzkVewAlUWyhg0zoQttwVeVCzo",
        }
        row = self.row("pin", "entries", [])
        for kind, scope_id in scope_ids.items():
            with self.subTest(kind=kind):
                selector = {"kind": "pin", "pin_scope": {"kind": kind, "id": scope_id}}
                self.current.validate({**row, "selector": selector})
                self.assertFalse(self.current.is_valid({**row, "selector": f"pin:{kind}:{scope_id}"}))
                self.assertFalse(self.current.is_valid({**row, "selector": f"pin:{scope_id}"}))
        for scope in (
            {"kind": "space", "id": scope_ids["strand"]},
            {"id": scope_ids["realm"]},
        ):
            with self.subTest(scope=scope):
                selector = {"kind": "pin", "pin_scope": scope}
                self.assertFalse(self.current.is_valid({**row, "selector": selector}))


# --- Suite section: test_event_submit_retry ---
"""Event-submit transport controls, evaluated after independent business authorization."""

import base64
import hashlib
import json
import re
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.artifact_lint.core import ARTIFACTS
from tools.checks.check_fixture_cases import atomic_retry
from tools.generators.lib.native_proof import Ed25519PublicKey


KEY = "019a0000-0000-7000-8000-00000000000b"
OTHER = "019a0000-0000-7000-8000-00000000000c"
BRANCHES = {
    "self": {"mls": "client_mls_commit_submission", "bootstrap": "ordinary_realm_bootstrap",
             "direct": "direct_conversation_founding"},
    "peer": {"mls": "mls_submission", "direct": "direct_conversation_founding_forward"},
}


def transcript(components, route, key, nonce):
    # This isolates RFC 9421 component binding. No role receives new admission privileges.
    values = {"@method": "POST", "@authority": "target.example", "@target-uri": "https://target.example" + route,
              "source-service-id": "ak:did_core:web:source.example",
              "destination-service-id": "ak:did_core:web:target.example",
              "arkret-managed-device": "device",
              "content-digest": "sha-256=:" + base64.b64encode(hashlib.sha256(b"{}").digest()).decode() + ":",
              "idempotency-key": key}
    lines = [f'"{name}": {values[name]}' for name in components]
    covered = " ".join(f'"{name}"' for name in components)
    lines.append(f'"@signature-params": ({covered});created=1700000000;expires=1700000010;keyid="test";alg="ed25519";nonce="{nonce}"')
    return "\n".join(lines).encode()


class EventSubmitRetry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        registry = ARTIFACTS / "registry"
        cls.signatures = json.loads((registry / "contract-registry.json").read_text("utf8"))["http_signature_contract_registry"]
        cls.operations = {op["operation"]: op for op in json.loads(
            (registry / "operation-registry.json").read_text("utf8"))["operations"]}

    def test_branch_key_matrix(self):
        for surface, branches in BRANCHES.items():
            op = self.operations[f"ak.{surface}.events.command.submit.v1"]
            header, = [p for p in op["http_binding"]["parameters"] if p["name"] == "Idempotency-Key"]
            self.assertFalse(header["required"])
            for kind, wire in branches.items():
                with self.subTest(surface=surface, branch=wire):
                    if kind != "mls" or surface == "peer":
                        self.assertIn(wire, header["description"])
                    for value in (KEY, None, KEY.upper(), KEY.replace("-7", "-4"), KEY.replace("-8", "-c"),
                                  KEY.replace("-", ""), KEY + "," + KEY, KEY + " "):
                        valid = value == KEY
                        if value is not None:
                            self.assertEqual(bool(re.fullmatch(header["schema"]["pattern"], value)), valid)
                        probe = dict(surface=surface, kind=kind, key=value, signed_key=value)
                        self.assertEqual(atomic_retry(probe), "accepted_once" if valid else "rejected_zero_writes")
        for kind in ("bootstrap", "replication", "event"):
            for value in (KEY, None) if kind == "bootstrap" else (KEY,):
                self.assertEqual(atomic_retry(dict(surface="peer", kind=kind, key=value, signed_key=value)),
                                 "rejected_zero_writes")

    def test_conditionally_covered_component(self):
        for scenario in ("applet_managed_device", "service_to_service"):
            row, = [s for s in self.signatures["scenarios"]
                    if s["scenario_id"] == f"ak.http_signature.scenario.{scenario}.v1"]
            component, = [c for c in row["conditional_covered_components"] if c["component"] == "idempotency-key"]
            self.assertIn("operation or selected branch requires Idempotency-Key or the request carries it",
                          component["condition"])
            surface = "peer" if scenario == "service_to_service" else "self"
            operation = f"ak.{surface}.events.command.submit.v1"
            self.assertIn(operation, row["operations"])
            route = self.operations[operation]["http"].split()[1]
            covered = self.signatures["common_contract"]["covered_components"] + row["additional_covered_components"]
            covered += ["content-digest", component["component"]]
            signer = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(scenario.encode()).digest())
            verifier = Ed25519PublicKey.from_public_bytes(signer.public_key().public_bytes_raw())
            with self.subTest(scenario=scenario):
                for nonce in ("first", "renewed"):
                    required = transcript(covered, route, KEY, nonce)
                    signature = signer.sign(required)
                    verifier.verify(signature, required)
                    with self.assertRaises(InvalidSignature):
                        verifier.verify(signature, transcript(covered, route, OTHER, nonce))
                    with self.assertRaises(InvalidSignature):
                        verifier.verify(signer.sign(transcript(covered[:-1], route, KEY, nonce)), required)


# --- Suite section: test_exact_current_state_read ---
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


TEST_EXACT_CURRENT_STATE_READ_ROOT = Path(__file__).resolve().parents[3]
TEST_EXACT_CURRENT_STATE_READ_ARTIFACTS = TEST_EXACT_CURRENT_STATE_READ_ROOT / "spec" / "v1" / "artifacts"
_EXACT_READ_SCHEMA = TEST_EXACT_CURRENT_STATE_READ_ARTIFACTS / "schemas" / "exact-current-state-read.schema.json"
_EXACT_READ_FIXTURE = TEST_EXACT_CURRENT_STATE_READ_ARTIFACTS / "fixtures" / "exact-current-state-read-fixture.json"
TEST_EXACT_CURRENT_STATE_READ_REGISTRY = TEST_EXACT_CURRENT_STATE_READ_ARTIFACTS / "registry" / "contract-registry.json"


class ExactCurrentStateReadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(_EXACT_READ_SCHEMA.read_text(encoding="utf-8"))
        cls.fixture = json.loads(_EXACT_READ_FIXTURE.read_text(encoding="utf-8"))
        cls.registry = json.loads(TEST_EXACT_CURRENT_STATE_READ_REGISTRY.read_text(encoding="utf-8"))
        cls.schema_store = {}
        for path in (TEST_EXACT_CURRENT_STATE_READ_ARTIFACTS / "schemas").glob("*.json"):
            schema = json.loads(path.read_text(encoding="utf-8"))
            cls.schema_store[path.as_uri()] = schema
            if "$id" in schema:
                cls.schema_store[schema["$id"]] = schema
        cls.resource_registry = Registry().with_resources((key, Resource.from_contents(value)) for key, value in cls.schema_store.items())
        cls.validator = Draft202012Validator(
            cls.schema,
            registry=cls.resource_registry,
        )

    def validate_fragment(self, fragment, value):
        definition = {"$ref": self.schema["$id"] + "#/$defs/" + fragment}
        validator = Draft202012Validator(
            definition,
            registry=self.resource_registry,
        )
        self.assertEqual([], list(validator.iter_errors(value)))

    def test_cleanup_payload_uses_the_selected_original_join(self):
        cases = json.loads((TEST_EXACT_CURRENT_STATE_READ_ARTIFACTS / "fixtures" / "final-conformance-closure-fixture.json").read_text(encoding="utf-8"))["cases"]
        cleanup = next(case for case in cases if case["vector"] == "ak.vector.realm.member_cleanup_basis.v1")
        sample = next(item for item in cleanup["samples"] if item["name"] == "reactivated_self_after_cache_loss")
        basis = next(case["value"] for case in self.fixture["valid_outcomes"] if case["name"] == "reactivated_self_cleanup_basis")
        self.assertEqual(sample["basis"], basis)
        self.assertEqual(sample["payload"]["member_actor_id"], basis["selector"]["actor_id"])
        self.assertEqual(sample["payload"]["cleanup"]["expected_commit_id"], basis["join_commit_id"])
        schema = {"$ref": "https://arkret.org/v1/schemas/event-payload.schema.json#/$defs/membership_payload"}
        Draft202012Validator(schema, registry=self.resource_registry).validate(sample["payload"])

    def test_request_and_outcomes_match_closed_schema(self):
        self.validate_fragment("exact_current_state_read_request_body", self.fixture["request"])
        for case in self.fixture["valid_outcomes"]:
            self.validate_fragment("exact_current_state_read_response_body", case["value"])

    def test_selector_union_rejects_unknown_kind_and_extra_fields(self):
        request = json.loads(json.dumps(self.fixture["request"]))
        request["selector"]["kind"] = "strand"
        definition = {"$ref": self.schema["$id"] + "#/$defs/exact_current_state_read_request_body"}
        validator = Draft202012Validator(
            definition,
            registry=self.resource_registry,
        )
        self.assertTrue(list(validator.iter_errors(request)))

        request = json.loads(json.dumps(self.fixture["request"]))
        request["expected_commit_id"] = None
        self.assertTrue(list(validator.iter_errors(request)))

    def test_moderation_never_written_is_not_a_schema_outcome(self):
        definition = {"$ref": self.schema["$id"] + "#/$defs/exact_current_state_read_response_body"}
        validator = Draft202012Validator(
            definition,
            registry=self.resource_registry,
        )
        negative = next(case for case in self.fixture["schema_validation_cases"] if case["name"] == "moderation_never_written_is_not_a_schema_outcome")
        self.assertTrue(list(validator.iter_errors(negative["instance"])))

    def test_all_schema_vectors_respect_their_declared_fragment(self):
        for case in self.fixture["schema_validation_cases"]:
            fragment = case["schema_ref"].split("#/$defs/")[1]
            validator = Draft202012Validator({"$ref": self.schema["$id"] + "#/$defs/" + fragment}, registry=self.resource_registry)
            self.assertEqual(case["expect_valid"], not list(validator.iter_errors(case["instance"])), case["name"])

    def test_withheld_redaction_snapshot_and_scan_converge(self):
        snapshot = json.loads((TEST_EXACT_CURRENT_STATE_READ_ARTIFACTS / "schemas/realm-state-snapshot.schema.json").read_bytes())
        entries = Draft202012Validator(
            {"$ref": snapshot["$id"] + "#/$defs/snapshot_page/properties/entries"},
            registry=self.resource_registry,
        )
        cases = {c["case_id"]: c["instance"] for c in self.fixture["schema_validation_cases"]}
        for kind, member, removed in [
            ("message", "redacted_message", "created_by"),
            ("event", "redacted_event_stub", "actor_id"),
        ]:
            exact = cases[f"redaction_{kind}_present"]
            request = cases[f"redaction_{kind}_request"]
            row = exact["current_state"]
            self.assertEqual([], list(entries.iter_errors([row])))
            requester = self.fixture["request"]["selector"]["primary_conflict_domain"]["to_ref"]["account_id"]
            self.validate_fragment("peer_exact_current_state_read_request_body", {
                "realm_id": request["stream_ref"]["realm_id"],
                "requester_account_id": requester,
                "selector": request["selector"],
            })
            self.assertEqual(request["selector"], row["selector"])
            self.assertEqual(request["stream_ref"], exact["effective_stream_head"]["stream_ref"])
            value = row["value"]
            assertions = value["assertions"]
            self.assertEqual(sorted(a["tag_id"] for a in assertions), [a["tag_id"] for a in assertions])
            first, tightened = sorted(assertions, key=lambda a: -len(a["value"]["preserve"]))
            self.assertEqual(set(first["value"]["preserve"]), {"created_at", removed})
            self.assertEqual(tightened["value"]["preserve"], ["created_at"])
            for assertion in assertions:
                target = assertion["value"].get("message_id", assertion["value"].get("target_ref"))
                self.assertEqual(target, row["selector"]["target_ref"])
            stub = value[member]
            self.assertIn("created_at", stub)
            self.assertNotIn(removed, stub)
            if kind == "message":
                self.assertEqual(first["tag_id"], stub["redaction_event_id"] + ":0")
                self.assertEqual(stub["id"], stub["revision_root_id"])
                self.assertEqual(stub["id"], row["selector"]["target_ref"])
                self.assertIn("strand_id", stub)
            else:
                self.assertEqual(stub["redaction_revision"], row["revision"])
                self.assertEqual(stub["event_id"], row["selector"]["target_ref"])

            # A withheld prefix supplies no create/revise bytes. Each replay
            # step can consume only a covered dot from the same exact scope.
            def recover(result, position, tag):
                if result.get("status") != "present" or result["governance_generation"] != exact["governance_generation"]:
                    return None
                current = result["current_state"]
                if result["effective_stream_head"]["stream_ref"] != request["stream_ref"] or current["selector"] != request["selector"]:
                    return None
                if not position <= current["revision"]["stream_position"] <= result["effective_stream_head"]["stream_position"]:
                    return None
                if not any(a["tag_id"] == tag for a in current["value"]["assertions"]):
                    return None
                return current["value"][member]

            for pos, assertion in [(11, first), (12, tightened)]:
                self.assertEqual(stub, recover(exact, pos, assertion["tag_id"]))
            self.assertIsNone(recover(exact, 13, first["tag_id"]))
            self.assertIsNone(recover(exact, 11, first["tag_id"][:-1] + "1"))
            self.assertIsNone(recover({"status": "not_found"}, 11, first["tag_id"]))
            self.assertIsNone(recover(dict(exact, governance_generation="5"), 11, first["tag_id"]))
            self.assertIsNone(recover(dict(exact, effective_stream_head={"stream_ref": {}}), 11, first["tag_id"]))

    def test_operation_is_closed_and_read_only(self):
        operation = next(
            row
            for row in self.registry["operation_registry"]["operations"]
            if row["operation"] == "ak.self.current_state.read.exact.v1"
        )
        self.assertEqual(
            "schemas/exact-current-state-read.schema.json#/$defs/exact_current_state_read_request_body",
            operation["request_schema_ref"],
        )
        self.assertEqual(
            "schemas/exact-current-state-read.schema.json#/$defs/exact_current_state_read_response_body",
            operation["response_schema_ref"],
        )
        self.assertEqual("none", operation["durable_effect"]["kind"])

    def test_relation_is_a_closed_snapshot_current_carrier(self):
        path = TEST_EXACT_CURRENT_STATE_READ_ARTIFACTS / "schemas" / "realm-state-snapshot.schema.json"
        snapshot = json.loads(path.read_text(encoding="utf-8"))
        validator = Draft202012Validator(
            {"$ref": snapshot["$id"] + "#/$defs/snapshot_page/properties/entries"},
            registry=self.resource_registry,
        )
        entry = next(
            case["value"]["current_state"] for case in self.fixture["valid_outcomes"]
            if case["name"] == "authorized_relation_present_snapshot_carrier"
        )
        self.assertEqual([], list(validator.iter_errors([entry])))
        mutations = [
            lambda row: row["selector"].update(kind="unknown"),
            lambda row: row["selector"]["primary_conflict_domain"].update(unregistered_field=None),
            lambda row: row["selector"].pop("primary_conflict_domain"),
            lambda row: row["value"].update(to_ref="ak:did_core:web:alice.example"),
            lambda row: row.update(source_stream_ref={"kind": "realm", "realm_id": "ak:realm:" + "A" * 44}),
            lambda row: row.pop("revision"),
        ]
        for mutate in mutations:
            invalid = json.loads(json.dumps(entry))
            mutate(invalid)
            self.assertTrue(list(validator.iter_errors([invalid])))


# --- Suite section: test_fsm_transition_contract_gate ---
"""A current state lifecycle axis must have a machine behind it.

`check_fsm_state_reachability` has been running since before the
authority-commit clean break. The break renamed everything it reads:
`transition_contracts`, `transition_templates` and `cell_contracts` off the
registry, `cell_writes[].cell_family` and `effect_projection` off each write.
None of those names survived. Three `or {}` absorbed the first three, the write
loop then iterated an empty dict, and the gate returned without a word -- while
`zh/models/realm-and-space.md` and
`zh/models/strand-and-message.md` each still say, verbatim, that object
lifecycle transitions have their source of truth in `transition_contracts`.

That is worse than having no gate: `check` recorded "nobody looked" as "the
check passed". So the gate now reads `state_writes[]`, and an absent contract
block is a failure rather than an early return.

Declaring the machines exposed the second half. Three families were written by
two different vocabularies at once -- `ak.call.recording.start` and
`ak.realm.create` opened them with a `transition`, and every later change came
through a `set`. A whole-value `set` installs a state without consulting
`allowed_transitions`, so the transition table was decorative for exactly the
edges that matter. Those three writes are transitions now, and a non-transition
write to a family that declares a machine is an error.

Every mutation reads as a delta against the live baseline, so each test keeps
testing its own proposition as coverage grows.
"""


import copy
import sys
import unittest
from pathlib import Path

TEST_FSM_TRANSITION_CONTRACT_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_FSM_TRANSITION_CONTRACT_GATE_ROOT))

from tools.artifact_lint import proof_context_schemas as write_gate
from tools.artifact_lint import schemas as _fsm_schemas_gate

TEST_FSM_TRANSITION_CONTRACT_GATE_CONTRACT_REGISTRY = _fsm_schemas_gate.ARTIFACTS / "registry" / "contract-registry.json"
FSM_FAMILIES = (
    "agent_status",
    "call_recording_state",
    "call_transcript_state",
    "invite_lifecycle",
    "realm_invite_link_lifecycle",
)


def test_fsm_transition_contract_gate_row_of(registry: dict, kind: str) -> dict:
    for row in registry["event_kind_registry"]["event_kinds"]:
        if row["event_kind"] == kind:
            return row
    raise AssertionError(f"{kind} is not a registered Event kind")


def test_fsm_transition_contract_gate_write_of(registry: dict, kind: str, family: str) -> dict:
    for write in test_fsm_transition_contract_gate_row_of(registry, kind)["state_writes"]:
        if write["state_family"] == family:
            return write
    raise AssertionError(f"{kind} declares no write of {family}")


class FsmTransitionContractGateTest(unittest.TestCase):
    def _run(self, mutate=None) -> list[str]:
        original_load_json = _fsm_schemas_gate.load_json
        documents = {}
        if mutate is not None:
            document = copy.deepcopy(original_load_json(_fsm_schemas_gate.Lint(), TEST_FSM_TRANSITION_CONTRACT_GATE_CONTRACT_REGISTRY))
            mutate(document)
            documents[TEST_FSM_TRANSITION_CONTRACT_GATE_CONTRACT_REGISTRY.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        _fsm_schemas_gate.load_json = load_json_with_mutation
        try:
            lint = _fsm_schemas_gate.Lint()
            _fsm_schemas_gate.check_fsm_state_reachability(lint)
            return lint.errors
        finally:
            _fsm_schemas_gate.load_json = original_load_json

    def _newly_reported(self, mutate) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(mutate)) - baseline)

    # ---- the live baseline ----------------------------------------------

    def test_the_live_registry_is_clean(self) -> None:
        """Absolute on purpose: a gate whose baseline is not zero cannot say
        whether the next edit broke something."""
        self.assertEqual(self._run(), [])

    def test_every_transition_write_has_a_declared_machine(self) -> None:
        registry = _fsm_schemas_gate.load_json(_fsm_schemas_gate.Lint(), TEST_FSM_TRANSITION_CONTRACT_GATE_CONTRACT_REGISTRY)
        contracts = registry["event_kind_registry"]["transition_contracts"]
        written: set[str] = set()
        for row in registry["event_kind_registry"]["event_kinds"]:
            for write in row.get("state_writes") or ():
                if write["state_projection"]["kind"] == "transition":
                    written.add(write["state_family"])
        self.assertEqual(written, set(contracts))
        self.assertEqual(sorted(contracts), sorted(FSM_FAMILIES))

    def test_no_fsm_family_is_written_by_a_whole_value_projection(self) -> None:
        """The defect this gate was blind to for the whole clean break."""
        registry = _fsm_schemas_gate.load_json(_fsm_schemas_gate.Lint(), TEST_FSM_TRANSITION_CONTRACT_GATE_CONTRACT_REGISTRY)
        contracts = registry["event_kind_registry"]["transition_contracts"]
        offenders = [
            (row["event_kind"], write["state_family"])
            for row in registry["event_kind_registry"]["event_kinds"]
            for write in row.get("state_writes") or ()
            if write["state_family"] in contracts
            and write["state_projection"]["kind"] != "transition"
        ]
        self.assertEqual(offenders, [])

    def test_the_agent_lifecycle_kinds_carry_the_edges_the_table_declares(self) -> None:
        """`account-lifecycle.md` section 9.1 is a four-edge table; before this
        batch three of the four edges had no registered writer at all."""
        registry = _fsm_schemas_gate.load_json(_fsm_schemas_gate.Lint(), TEST_FSM_TRANSITION_CONTRACT_GATE_CONTRACT_REGISTRY)
        edges = {
            ("ak.agent.pause", "paused"),
            ("ak.agent.resume", "active"),
            ("ak.agent.deactivate", "deactivated"),
        }
        for kind, to_state in edges:
            write = test_fsm_transition_contract_gate_write_of(registry, kind, "agent_status")
            projection = write["state_projection"]
            self.assertEqual(projection["kind"], "transition")
            self.assertEqual(projection["to"], {"const": to_state})
            expected = {"ak.agent.pause": {"const": "active"},
                        "ak.agent.resume": {"const": "paused"},
                        "ak.agent.deactivate": {"field": "payload.expected_status"}}
            self.assertEqual(projection["from"], expected[kind])

    # ---- the gate cannot be silenced by removing its input ---------------

    def test_a_missing_contract_block_is_a_failure_not_a_no_op(self) -> None:
        def mutate(registry: dict) -> None:
            del registry["event_kind_registry"]["transition_contracts"]

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("transition_contracts must be a non-empty object", reported[0])

    def test_an_empty_contract_block_is_a_failure_too(self) -> None:
        def mutate(registry: dict) -> None:
            registry["event_kind_registry"]["transition_contracts"] = {}

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("transition_contracts must be a non-empty object", reported[0])

    # ---- the rules that make a declared machine bind ---------------------

    def test_a_transition_write_with_no_declared_machine_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            del registry["event_kind_registry"]["transition_contracts"]["agent_status"]

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("transition_contracts declares no machine for it", reported[0])

    def test_a_whole_value_write_to_an_fsm_family_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            write = test_fsm_transition_contract_gate_write_of(registry, "ak.agent.pause", "agent_status")
            write["state_projection"] = {
                "kind": "set",
                "value": {"field": "payload.to"},
            }

        reported = self._newly_reported(mutate)
        # Bypassing pause also breaks reachability of the paused state.
        self.assertEqual(len(reported), 3, reported)
        self.assertTrue(any("unreachable" in e for e in reported))
        self.assertTrue(
            any("without passing allowed_transitions" in e for e in reported), reported
        )

    def test_a_machine_for_an_unregistered_family_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            contracts = registry["event_kind_registry"]["transition_contracts"]
            contracts["unregistered_family"] = copy.deepcopy(contracts["call_recording_state"])

        reported = self._newly_reported(mutate)
        # The unregistered family, plus the two ways a machine nothing writes
        # fails on its own terms: no writer for its edge, no way to reach its
        # second state.
        self.assertEqual(len(reported), 3, reported)
        self.assertTrue(
            any("no such current state family" in error for error in reported),
            reported,
        )

    # ---- the reachability and table rules still bind ---------------------

    def test_an_allowed_edge_with_no_writer_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            del test_fsm_transition_contract_gate_row_of(registry, "ak.agent.resume")["state_writes"]

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("allowed transitions with no registered write", reported[0])
        self.assertIn("paused", reported[0])

    def test_a_state_no_write_can_reach_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            writes = test_fsm_transition_contract_gate_row_of(registry, "ak.realm.create")["state_writes"]
            writes[:] = [w for w in writes if w["state_family"] != "agent_status"]

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 2, reported)
        self.assertTrue(
            any("unreachable from the entry set" in error for error in reported), reported
        )

    def test_an_edge_out_of_a_terminal_state_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            contract = registry["event_kind_registry"]["transition_contracts"]["agent_status"]
            contract["allowed_transitions"].append(["deactivated", "active"])

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 2, reported)
        self.assertTrue(
            any("terminal state has an outgoing transition" in e for e in reported), reported
        )

    def test_a_write_to_a_state_the_machine_never_declares_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            write = test_fsm_transition_contract_gate_write_of(registry, "ak.agent.pause", "agent_status")
            write["state_projection"]["to"] = {"const": "retired"}

        reported = self._newly_reported(mutate)
        # The undeclared target, plus the edge and the state that pause was the
        # only writer of.
        self.assertEqual(len(reported), 4, reported)
        self.assertTrue(any("undeclared state retired" in e for e in reported), reported)

    def test_a_const_edge_outside_the_table_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            write = test_fsm_transition_contract_gate_write_of(registry, "ak.call.state", "call_recording_state")
            write["state_projection"]["from"] = {"const": "stopped"}

        reported = self._newly_reported(mutate)
        self.assertTrue(
            any("outside allowed_transitions" in error for error in reported), reported
        )

    def test_two_entry_idioms_at_once_are_reported(self) -> None:
        def mutate(registry: dict) -> None:
            contract = registry["event_kind_registry"]["transition_contracts"]["agent_status"]
            contract["initial_states"] = ["uninitialized"]

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("exactly one of initial_state", reported[0])

    def test_a_replay_rule_that_contradicts_the_causal_model_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            contract = registry["event_kind_registry"]["transition_contracts"]["agent_status"]
            contract["idempotent_replay"] = "same_transition_same_basis_noop"

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("same_event_identity_replay_noop", reported[0])


class TransitionProjectionEndpointTest(unittest.TestCase):
    """`from` / `to` must name exactly one source.

    A `field` endpoint is what lets one row carry several edges, but it must not
    become a way to declare nothing: the gate above resolves the field against
    the payload schema, and an endpoint with neither source -- or with both --
    resolves to nothing at all.
    """

    def _run(self, mutate=None) -> list[str]:
        original_load_json = write_gate.load_json
        documents = {}
        if mutate is not None:
            document = copy.deepcopy(
                original_load_json(write_gate.Lint(), write_gate.EVENT_KIND_REGISTRY)
            )
            mutate(document)
            documents[write_gate.EVENT_KIND_REGISTRY.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        write_gate.load_json = load_json_with_mutation
        try:
            lint = write_gate.Lint()
            write_gate.check_result_write_contracts(lint)
            return lint.errors
        finally:
            write_gate.load_json = original_load_json

    def _newly_reported(self, mutate) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(mutate)) - baseline)

    def _write(self, registry: dict) -> dict:
        for row in registry["event_kinds"]:
            if row["event_kind"] == "ak.agent.deactivate":
                return row["state_writes"][0]
        raise AssertionError("ak.agent.deactivate is not registered")

    def test_the_live_registry_is_clean(self) -> None:
        self.assertEqual(self._run(), [])

    def test_an_endpoint_with_no_source_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            self._write(registry)["state_projection"]["from"] = {}

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("exactly one of const/field", reported[0])

    def test_an_endpoint_with_both_sources_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            self._write(registry)["state_projection"]["from"] = {
                "const": "active",
                "field": "payload.expected_status",
            }

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("exactly one of const/field", reported[0])

    def test_an_unwalkable_field_path_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            self._write(registry)["state_projection"]["from"] = {
                "field": "payload.expected_status[0]"
            }

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("dot-separated named fields", reported[0])

    def test_an_unknown_projection_member_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            self._write(registry)["state_projection"]["transition_contract"] = "agent_status"

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("unknown member(s)", reported[0])


class FsmTemplateIdiomTest(unittest.TestCase):
    """The third entry idiom, which no registered contract uses.

    `sync/current-state.md` section 2.1 says a transition contract declares
    exactly one of `initial_state` / `initial_states` / `template`, and the
    registry rule repeats it. Nothing has ever declared a template: the
    `transition_templates` block has been absent for the whole life of the
    registry, not renamed away by the clean break like the keys around it. So
    the template half of this gate has never once executed against real data,
    which is the same position `check_fsm_state_reachability` as a whole was in
    until 2026-09-18 -- the difference being that here the silence is correct.

    These tests are what keeps it correct: they drive every branch of the
    template path with a synthetic registry, so the day someone writes the first
    template the merge, the key closure and the conditional-edge lookup are
    known to work rather than assumed to.
    """

    def _run(self, mutate=None) -> list[str]:
        original_load_json = _fsm_schemas_gate.load_json
        documents = {}
        if mutate is not None:
            document = copy.deepcopy(original_load_json(_fsm_schemas_gate.Lint(), TEST_FSM_TRANSITION_CONTRACT_GATE_CONTRACT_REGISTRY))
            mutate(document)
            documents[TEST_FSM_TRANSITION_CONTRACT_GATE_CONTRACT_REGISTRY.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        _fsm_schemas_gate.load_json = load_json_with_mutation
        try:
            lint = _fsm_schemas_gate.Lint()
            _fsm_schemas_gate.check_fsm_state_reachability(lint)
            return lint.errors
        finally:
            _fsm_schemas_gate.load_json = original_load_json

    def _newly_reported(self, mutate) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(mutate)) - baseline)

    @staticmethod
    def _templatize(registry: dict, *, name: str = "agent_lifecycle") -> dict:
        """Rewrite `agent_status` into template form without changing meaning.

        Every key except `axis` is a template key, so the merged view must come
        back byte-identical to the contract the other tests in this file run
        against. Returns the template body for the caller to perturb.
        """
        block = registry["event_kind_registry"]
        contract = block["transition_contracts"]["agent_status"]
        template = {key: value for key, value in contract.items() if key != "axis"}
        block["transition_templates"] = {name: template}
        block["transition_contracts"]["agent_status"] = {
            "axis": contract["axis"],
            "template": name,
        }
        return template

    def test_the_live_registry_declares_no_template(self) -> None:
        """Pinned on purpose. An absent block is the correct state, and if one
        appears these tests stop describing the gate's real input."""
        registry = _fsm_schemas_gate.load_json(_fsm_schemas_gate.Lint(), TEST_FSM_TRANSITION_CONTRACT_GATE_CONTRACT_REGISTRY)
        self.assertNotIn(
            "transition_templates", registry["event_kind_registry"]
        )
        self.assertEqual(self._run(), [])

    def test_a_template_based_contract_is_equivalent_to_an_inline_one(self) -> None:
        self.assertEqual(self._newly_reported(self._templatize), [])

    def test_a_contract_declaring_an_unknown_template_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            self._templatize(registry)
            registry["event_kind_registry"]["transition_contracts"]["agent_status"][
                "template"
            ] = "no_such_template"

        reported = self._newly_reported(mutate)
        self.assertTrue(
            any("unknown template no_such_template" in error for error in reported),
            reported,
        )

    def test_a_contract_declaring_both_a_template_and_an_initial_state_is_reported(
        self,
    ) -> None:
        """The three entry idioms are exclusive, and a template that carries its
        own entry plus an overriding one is how a machine ends up with two."""

        def mutate(registry: dict) -> None:
            self._templatize(registry)
            registry["event_kind_registry"]["transition_contracts"]["agent_status"][
                "initial_state"
            ] = "uninitialized"

        reported = self._newly_reported(mutate)
        self.assertTrue(
            any("exactly one of initial_state" in error for error in reported),
            reported,
        )

    def test_a_template_key_outside_the_closed_set_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            self._templatize(registry)["axis"] = "lifecycle"

        reported = self._newly_reported(mutate)
        self.assertTrue(
            any("unknown keys ['axis']" in error for error in reported), reported
        )

    def test_a_present_but_empty_template_block_is_reported(self) -> None:
        """An absent block means "no contract uses templates"; an empty one
        means "the template registry is here and says nothing", which is the
        shape a lost block has."""

        def mutate(registry: dict) -> None:
            registry["event_kind_registry"]["transition_templates"] = {}

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("must be a non-empty object", reported[0])

    def test_a_declared_parameter_schema_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            self._templatize(registry)["parameter_schema"] = {
                "type": "object",
                "properties": {"tier": {"type": "string"}},
            }

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("parameter_schema is not enforced", reported[0])

    def test_state_preserving_profiles_is_reported(self) -> None:
        """The one family that used to declare this
        (`ak.component.mls_last_resort_keypackage.*`) is gone, and no gate ever
        read it. Accepting it again would register an unchecked claim."""

        def mutate(registry: dict) -> None:
            registry["event_kind_registry"]["transition_contracts"]["agent_status"][
                "state_preserving_profiles"
            ] = [
                {
                    "profile": "ak.feature.mls_last_resort_keypackage.v1",
                    "action": "claim_or_consume",
                    "required_state": "published",
                }
            ]

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("has no reader in this gate", reported[0])

    # ---- conditional transitions ----------------------------------------

    # The one const -> const edge in the family (`ak.realm.create`). Withholding
    # a field-sourced edge changes nothing the gate can see, so it would not
    # tell a real reader from one that admits every conditional edge.
    _CONDITIONAL_EDGE = ["uninitialized", "active"]

    def _templatize_with_conditional_edge(
        self, registry: dict, *, tier: str
    ) -> None:
        """Move one live edge out of `allowed_transitions` and back in as a
        conditional edge the instance parameters do or do not select."""
        template = self._templatize(registry)
        template["allowed_transitions"] = [
            pair
            for pair in template["allowed_transitions"]
            if pair != self._CONDITIONAL_EDGE
        ]
        template["conditional_transitions"] = [
            {
                "when": {"parameter": "tier", "const": "full"},
                "transition": self._CONDITIONAL_EDGE,
            }
        ]
        registry["event_kind_registry"]["transition_contracts"]["agent_status"][
            "instance_parameters"
        ] = {"tier": tier}

    def test_a_conditional_edge_is_admitted_when_its_parameter_matches(self) -> None:
        def mutate(registry: dict) -> None:
            self._templatize_with_conditional_edge(registry, tier="full")

        self.assertEqual(self._newly_reported(mutate), [])

    def test_a_conditional_edge_is_withheld_when_its_parameter_does_not(self) -> None:
        """The negative half. Without it, a `conditional_transitions` reader that
        admitted every edge unconditionally would pass the test above."""

        def mutate(registry: dict) -> None:
            self._templatize_with_conditional_edge(registry, tier="reduced")

        reported = self._newly_reported(mutate)
        self.assertTrue(reported, "withholding the edge must change something")
        self.assertTrue(
            any("uninitialized -> active" in error for error in reported), reported
        )


# --- Suite section: federation_stream_convergence_contracts ---
"""Executable boundary checks for the joint-full repair adjudication."""


import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

FEDERATION_REPAIR_ROOT = Path(__file__).resolve().parents[3]
FEDERATION_REPAIR_ARTIFACTS = FEDERATION_REPAIR_ROOT / 'spec/v1/artifacts'


def load(relative: str) -> dict:
    return json.loads((FEDERATION_REPAIR_ARTIFACTS / relative).read_text(encoding='utf-8'))


class FederationRepairTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        resources = []
        for path in (FEDERATION_REPAIR_ARTIFACTS / 'schemas').glob('*.schema.json'):
            value = json.loads(path.read_text(encoding='utf-8'))
            resources.append((value['$id'], Resource.from_contents(value)))
        cls.registry = Registry().with_resources(resources)

    def validator(self, schema: str, definition: str) -> Draft202012Validator:
        return Draft202012Validator(
            {'$ref': f'https://arkret.org/v1/schemas/{schema}#/$defs/{definition}'},
            registry=self.registry,
        )

    def test_synthesis_content_paths_do_not_open_track_configuration(self) -> None:
        validator = self.validator('event-payload.schema.json', 'strand_patch_payload')
        target = 'ak:strand:' + 'A' * 44
        commit = 'ak:stream_commit:AQ' + 'A' * 42
        for path in ('tracks.synthesis.content', 'tracks.synthesis.encrypted_content', 'metadata.title'):
            with self.subTest(path=path):
                body = {'strand_id': target, 'patch': {path: 'value'}}
                if path.startswith('tracks.synthesis.'):
                    body['expected_synthesis_commit_id'] = None
                else:
                    body['expected_commit_id'] = commit
                self.assertTrue(validator.is_valid(body))
        for path in ('tracks', 'tracks.synthesis', 'tracks.synthesis.enabled',
                     'tracks.discussion.content', 'tracks.synthesis.content.text'):
            with self.subTest(path=path):
                self.assertFalse(validator.is_valid({'strand_id': target, 'expected_commit_id': commit, 'patch': {path: 'value'}}))

    def test_track_configuration_cannot_replace_or_delete_content(self) -> None:
        validator = self.validator('event-payload.schema.json', 'strand_tracks_update_payload')
        target = 'ak:strand:' + 'A' * 44
        valid = {'strand_id': target, 'expected_commit_id': 'ak:stream_commit:AQ' + 'A' * 42,
                 'patch': {'tracks.discussion.enabled': True, 'tracks.synthesis.primary': False}}
        self.assertTrue(validator.is_valid(valid))
        for path in ('tracks', 'tracks.synthesis', 'tracks.synthesis.content',
                     'tracks.synthesis.encrypted_content', 'tracks.unknown.enabled'):
            invalid = copy.deepcopy(valid)
            invalid['patch'] = {path: {'$op': 'unset'}}
            with self.subTest(path=path):
                self.assertFalse(validator.is_valid(invalid))

    def test_blob_upload_requires_private_safe_classification(self) -> None:
        validator = self.validator('blob-operations.schema.json', 'blob_upload_request_body')
        request = {'content': 'bytes', 'size_bytes': 5, 'encryption': None}
        self.assertTrue(validator.is_valid(request))
        request['encryption'] = {'encryption_profile': 'ak.blob.whole_file_aead.v1'}
        self.assertTrue(validator.is_valid(request))
        invalid = copy.deepcopy(request)
        invalid['media_type'] = 'text/plain'
        self.assertFalse(validator.is_valid(invalid))
        invalid['media_type'] = 'application/octet-stream'
        self.assertTrue(validator.is_valid(invalid))
        for extra in ('media_type', 'size_bytes', 'key_ref', 'nonce'):
            invalid = copy.deepcopy(request)
            invalid['encryption'][extra] = 'private'
            with self.subTest(extra=extra):
                self.assertFalse(validator.is_valid(invalid))
        invalid = copy.deepcopy(request)
        invalid.pop('encryption')
        self.assertFalse(validator.is_valid(invalid))
        request['purpose'] = 'privilege'
        self.assertFalse(validator.is_valid(request))

    def test_membership_reason_is_active_and_has_real_ingress_producers(self) -> None:
        errors = load('registry/error-code-registry.json')
        row = next(row for row in errors['reason_codes'] if row['code'] == 'invalid_membership_transition')
        self.assertEqual(row['status'], 'active')
        self.assertNotIn('activation_condition', row)
        catalog = load('registry/contract-registry.json')
        kinds = {row['event_kind']: row for row in catalog['event_kind_registry']['event_kinds']}
        self.assertIn('invalid_membership_transition', kinds['ak.member.state']['payload'])
        mapping = load('registry/operations-error-mapping.json')
        operations = {row['operation']: row for row in mapping['operations']}
        for operation in ('ak.self.events.command.submit.v1', 'ak.peer.events.command.submit.v1'):
            self.assertIn('invalid_membership_transition', operations[operation]['operation_specific'])
        batch = operations['ak.edge.applet.transaction.command.submit.v1']
        self.assertNotIn('invalid_membership_transition', batch['operation_specific'])
        self.assertIn('invalid_membership_transition',
                      {row['reason_code'] for row in batch['response_carrier_reasons']})

    def test_revoke_membership_intent_has_no_nonexistent_remove_state(self) -> None:
        schema = load('schemas/applet-install-operations.schema.json')
        membership = schema['$defs']['applet_membership_remove_intent']['properties']['membership']
        self.assertTrue(Draft202012Validator(membership).is_valid('leave'))
        self.assertFalse(Draft202012Validator(membership).is_valid('remove'))

    def test_only_the_founding_genesis_can_carry_genesis_semantic_roles(self) -> None:
        schema = load('schemas/authority-commit-operations.schema.json')
        for definition in ('direct_conversation_member_join_submission',
                           'direct_conversation_strand_create_submission'):
            event = schema['$defs'][definition]['allOf'][1]['properties']['event']
            validator = Draft202012Validator(event['properties']['semantic_refs'])
            for role in ('direct_conversation_contact_round', 'direct_conversation_agent_provision'):
                with self.subTest(definition=definition, role=role):
                    self.assertFalse(validator.is_valid([{'role': role}]))
            self.assertTrue(validator.is_valid([{'role': 'references'}]))

    def test_argon2_kdf_null_cannot_enter_the_signed_envelope(self) -> None:
        validator = Draft202012Validator(
            {'$ref': 'https://arkret.org/v1/schemas/key-backup.schema.json#/properties/encryption/properties/kdf'},
            registry=self.registry,
        )
        kdf = {'name': 'argon2id', 'salt': 'A' * 22,
               'parameters': {'memory_kib': 65536, 'iterations': 3, 'parallelism': 1}}
        self.assertTrue(validator.is_valid(kdf))
        kdf['parameters']['digest_algorithm'] = None
        self.assertFalse(validator.is_valid(kdf))
        kdf = {'name': 'pbkdf2', 'salt': 'A' * 22, 'degraded_profile_reason': 'restricted runtime',
               'parameters': {'iterations': 600000, 'digest_algorithm': 'sha256'}}
        self.assertTrue(validator.is_valid(kdf))
        kdf['parameters']['digest_algorithm'] = None
        self.assertFalse(validator.is_valid(kdf))
        kdf['parameters'].pop('digest_algorithm')
        self.assertFalse(validator.is_valid(kdf))


# --- Suite section: test_keyed_set_match_predicate_gate ---
"""`keyed_set_remove_observed.match` has exactly two spellings, and only two.

The sub-grammar sat in the lint with no registered user and no prose definition
until `ak.agent.key.revoke` landed. It now has both, and it carries a security
obligation that a one-character edit would silently invert:
`identity/key-management.md` section 3.6.1 removes every *active authorize* dot
and keeps every revocation boundary marker, and the only thing standing between
those two sets is `present: true` on `verification_method`.

So the propositions under test are the ones a future edit could break:

* the equality spelling `{element_field, source}` still validates;
* the existence spelling `{element_field, present: true}` validates;
* `present: false` -- the complement, which would delete the markers -- is
  refused;
* a truthy non-boolean in `present` is refused, so no language's truthiness
  rules can smuggle the complement back in;
* the two spellings are exclusive, and naming neither is refused.

Every mutation reads as a delta against the live baseline, so each test keeps
testing its own proposition as coverage grows.
"""


import copy
import sys
import unittest
from pathlib import Path

TEST_KEYED_SET_MATCH_PREDICATE_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_KEYED_SET_MATCH_PREDICATE_GATE_ROOT))

from tools.artifact_lint import proof_context_schemas as gate

TEST_KEYED_SET_MATCH_PREDICATE_GATE_REGISTRY = gate.EVENT_KIND_REGISTRY
REVOKE = "ak.agent.key.revoke"


def test_keyed_set_match_predicate_gate_row_of(registry: dict, kind: str) -> dict:
    for row in registry["event_kinds"]:
        if row["event_kind"] == kind:
            return row
    raise AssertionError(f"{kind} is not a registered Event kind")


def remove_write(registry: dict) -> dict:
    """The one registered `keyed_set_remove_observed` write."""
    for write in test_keyed_set_match_predicate_gate_row_of(registry, REVOKE)["state_writes"]:
        if write["state_projection"]["kind"] == "keyed_set_remove_observed":
            return write
    raise AssertionError("ak.agent.key.revoke no longer removes observed elements")


class KeyedSetMatchPredicateTest(unittest.TestCase):
    def _run(self, mutate=None) -> list[str]:
        original_load_json = gate.load_json
        documents = {}
        if mutate is not None:
            document = copy.deepcopy(original_load_json(gate.Lint(), TEST_KEYED_SET_MATCH_PREDICATE_GATE_REGISTRY))
            mutate(document)
            documents[TEST_KEYED_SET_MATCH_PREDICATE_GATE_REGISTRY.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        gate.load_json = load_json_with_mutation
        try:
            lint = gate.Lint()
            gate.check_result_write_contracts(lint)
            return lint.errors
        finally:
            gate.load_json = original_load_json

    def _newly_reported(self, mutate) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(mutate)) - baseline)

    # ---- the live baseline ----------------------------------------------

    def test_the_live_registry_is_clean(self) -> None:
        """Absolute on purpose: a gate whose baseline is not zero cannot say
        whether the next edit broke something."""
        self.assertEqual(self._run(), [])

    def test_the_registered_predicate_is_the_existence_form(self) -> None:
        registry = gate.load_json(gate.Lint(), TEST_KEYED_SET_MATCH_PREDICATE_GATE_REGISTRY)
        self.assertEqual(
            remove_write(registry)["state_projection"]["match"],
            {"element_field": "verification_method", "present": True},
        )

    # ---- both spellings are accepted ------------------------------------

    def test_the_equality_spelling_validates(self) -> None:
        def mutate(registry: dict) -> None:
            remove_write(registry)["state_projection"]["match"] = {
                "element_field": "key_id",
                "source": "payload.key_id",
            }

        self.assertEqual(self._newly_reported(mutate), [])

    # ---- the complement stays out ---------------------------------------

    def test_present_false_is_refused(self) -> None:
        def mutate(registry: dict) -> None:
            remove_write(registry)["state_projection"]["match"]["present"] = False

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("present may only be true", reported[0])

    def test_a_truthy_non_boolean_is_refused(self) -> None:
        """`if not match["present"]` would let 1, "true" or a non-empty list
        through; identity against True is what keeps the complement out."""
        for value in (1, "true", ["yes"], {"x": 1}):
            with self.subTest(value=value):

                def mutate(registry: dict, value=value) -> None:
                    remove_write(registry)["state_projection"]["match"]["present"] = value

                reported = self._newly_reported(mutate)
                self.assertTrue(
                    any("present may only be true" in message for message in reported), reported
                )

    # ---- the two spellings are exclusive --------------------------------

    def test_both_sources_at_once_are_refused(self) -> None:
        def mutate(registry: dict) -> None:
            remove_write(registry)["state_projection"]["match"]["source"] = "payload.key_id"

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("exactly one of source/present", reported[0])

    def test_naming_neither_source_is_refused(self) -> None:
        def mutate(registry: dict) -> None:
            remove_write(registry)["state_projection"]["match"] = {
                "element_field": "verification_method"
            }

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("exactly one of source/present", reported[0])

    def test_an_unknown_match_member_is_refused(self) -> None:
        def mutate(registry: dict) -> None:
            remove_write(registry)["state_projection"]["match"]["absent"] = True

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("{element_field, source}", reported[0])

    def test_the_element_field_must_be_a_named_path(self) -> None:
        def mutate(registry: dict) -> None:
            remove_write(registry)["state_projection"]["match"]["element_field"] = "items[0]"

        reported = self._newly_reported(mutate)
        self.assertTrue(
            any("element_field" in message for message in reported), reported
        )


# --- Suite section: test_partial_update_base_producer_gate ---
"""A partial update must land on a value some registered write created.

Two gates are covered here, both recovered from the authority-commit clean
break's dead list.

`check_partial_update_base_producers` was `check_apply_patch_base_producers`.
It read `cell_writes[].cell_family` / `effect_projection`, all renamed, and it
was called only from inside `if any("cell_writes" in row ...)`, a condition no
row has satisfied since the break -- so it did not merely read nothing, it was
never entered. An
update that lands on a current state nobody wrote has no pre-state, the
current-value contract forbids a registered `initial_value`, and `null` MUST NOT
be read as implicit initialization. `apply_patch` is not in the v1 projection
closed set, but `merge` is, and the same sentence covers it verbatim.

`check_state_family_write_agreement` is what survives of
`check_concurrency_class_closure`, which compared `execution` / `state_model` /
`value_shape` across the writers of one family. The break removed all three
members, so it compared three absent values on an absent array. Its one live
rule -- the retired-`concurrency_class` row guard -- moved to the removed-field
guards in `check_registries`; its proposition, that a family's writers agree on
one contract, is spelled in v1 as one `value_schema_ref` per family.

Every mutation reads as a delta against the live baseline.
"""


import copy
import sys
import unittest
from pathlib import Path

TEST_PARTIAL_UPDATE_BASE_PRODUCER_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_PARTIAL_UPDATE_BASE_PRODUCER_GATE_ROOT))

from tools.artifact_lint import proof_context_schemas as gate

TEST_PARTIAL_UPDATE_BASE_PRODUCER_GATE_EVENT_KIND_REGISTRY = gate.EVENT_KIND_REGISTRY


def test_partial_update_base_producer_gate_row_of(registry: dict, kind: str) -> dict:
    for row in registry["event_kinds"]:
        if row["event_kind"] == kind:
            return row
    raise AssertionError(f"{kind} is not a registered Event kind")


def test_partial_update_base_producer_gate_write_of(registry: dict, kind: str, family: str) -> dict:
    for write in test_partial_update_base_producer_gate_row_of(registry, kind).get("state_writes") or ():
        if write["state_family"] == family:
            return write
    raise AssertionError(f"{kind} declares no write of {family}")


class _GateHarness(unittest.TestCase):
    check = None

    def _run(self, mutate=None) -> list[str]:
        original_load_json = gate.load_json
        documents = {}
        if mutate is not None:
            document = copy.deepcopy(
                original_load_json(gate.Lint(), TEST_PARTIAL_UPDATE_BASE_PRODUCER_GATE_EVENT_KIND_REGISTRY)
            )
            mutate(document)
            documents[TEST_PARTIAL_UPDATE_BASE_PRODUCER_GATE_EVENT_KIND_REGISTRY.resolve()] = document
        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        gate.load_json = load_json_with_mutation
        try:
            lint = gate.Lint()
            type(self).check(lint)
            return lint.errors
        finally:
            gate.load_json = original_load_json

    def _newly_reported(self, mutate=None) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(mutate)) - baseline)


class PartialUpdateBaseProducerTest(_GateHarness):
    check = staticmethod(gate.check_partial_update_base_producers)

    # ---- the live baseline ----------------------------------------------

    def test_the_live_registry_is_clean(self) -> None:
        self.assertEqual(self._run(), [])

    def test_every_partial_update_family_has_a_whole_value_producer(self) -> None:
        registry = gate.load_json(gate.Lint(), TEST_PARTIAL_UPDATE_BASE_PRODUCER_GATE_EVENT_KIND_REGISTRY)
        updated: set[str] = set()
        produced: set[str] = set()
        for row in registry["event_kinds"]:
            for write in row.get("state_writes") or ():
                family = write["state_family"]
                if write["state_projection"]["kind"] in gate._PARTIAL_UPDATE_PROJECTIONS:
                    updated.add(family)
                elif gate._is_base_producer(write["state_projection"]):
                    produced.add(family)
        self.assertEqual(
            updated,
            # The object families joined in the lifecycle contract, which stopped
            # them at `state_writes: []` -- every one of them had an `update`
            # kind that was a reducer_input writing nothing, so the patch
            # surface these gates measure did not exist to be measured. Each
            # one's base producer is its own `ak.<kind>.create` whole-value
            # `set` of the closed authoring region, so the pairing this gate
            # asks for holds by construction rather than by coincidence.
            {
                "actor_profile",
                "actor_profile_realm_override",
                "capability_grant",
                "mls_group",
                "strand",
                "realm_authority_root",
                "realm_settings",
                "relation",
                "space",
                "strand",
                "realm_ghost_status",
            },
        )
        # Only a null predecessor seeds an override from an empty display.
        override = test_partial_update_base_producer_gate_write_of(registry, "ak.actor_profile.realm_override", "actor_profile_realm_override")
        self.assertEqual(override["state_projection"]["kind"], "apply_patch")
        self.assertEqual(updated - produced, {"actor_profile_realm_override"})
        # Consent is now a complete replacement; it has no partial writer.
        self.assertNotIn("consent", updated)
        self.assertIn("consent", produced)

    def test_a_keyed_set_family_is_not_asked_for_a_base(self) -> None:
        """`agent_key` has no `set` writer and needs none: a keyed set begins
        empty and `keyed_set_add` is its genesis. A gate that demanded a base
        here would be demanding one the family's own contract denies. The revoke
        ruling added `keyed_set_remove_observed` beside the authorize pair; it is
        a removal too, so it changes nothing about the base question."""
        registry = gate.load_json(gate.Lint(), TEST_PARTIAL_UPDATE_BASE_PRODUCER_GATE_EVENT_KIND_REGISTRY)
        projections = {
            write["state_projection"]["kind"]
            for row in registry["event_kinds"]
            for write in row.get("state_writes") or ()
            if write["state_family"] == "agent_key"
        }
        self.assertEqual(
            projections,
            {"keyed_set_add", "keyed_set_remove_dots", "keyed_set_remove_observed"},
        )
        self.assertEqual(self._run(), [])

    def test_only_set_and_the_genesis_edge_count_as_producers(self) -> None:
        self.assertTrue(gate._is_base_producer({"kind": "set", "value": {"field": "payload"}}))
        self.assertTrue(
            gate._is_base_producer(
                {"kind": "transition", "from": {"const": None}, "to": {"const": "recording"}}
            )
        )
        self.assertFalse(
            gate._is_base_producer(
                {"kind": "transition", "from": {"const": "active"}, "to": {"const": "paused"}}
            )
        )
        self.assertFalse(
            gate._is_base_producer(
                {"kind": "transition", "from": {"field": "payload.from"}, "to": {"const": "x"}}
            )
        )
        self.assertFalse(gate._is_base_producer({"kind": "keyed_set_add"}))

    # ---- the gate cannot be silenced by renaming its input ---------------

    def test_an_empty_sweep_is_a_failure_not_a_pass(self) -> None:
        def mutate(registry: dict) -> None:
            for row in registry["event_kinds"]:
                row.pop("state_writes", None)

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("inspected no state_writes[] entry", reported[0])

    # ---- the rules ------------------------------------------------------

    def test_a_partial_update_with_no_producer_at_all_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            row = test_partial_update_base_producer_gate_row_of(registry, "ak.mls.genesis")
            row["state_writes"] = [
                write
                for write in row["state_writes"]
                if write["state_family"] != "mls_group"
            ]

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("no registered write produces a base value for it", reported[0])

    def test_a_producer_that_writes_no_whole_value_does_not_count(self) -> None:
        """An `ak.mls.genesis` that only added to a keyed set would leave the
        commit's `merge` with nothing to merge into."""

        def mutate(registry: dict) -> None:
            write = test_partial_update_base_producer_gate_write_of(registry, "ak.mls.genesis", "mls_group")
            write["state_projection"] = {"kind": "keyed_set_add", "tag": {"dot": True}}

        reported = self._newly_reported(mutate)
        # The missing base, and the fact that what is left writes no whole value.
        self.assertEqual(len(reported), 2, reported)
        self.assertTrue(
            any("none of them writes a whole value" in error for error in reported),
            reported,
        )

    def test_a_producer_on_a_different_selector_shape_is_reported(self) -> None:
        """A base written to a different object is not this update's base."""

        def mutate(registry: dict) -> None:
            write = test_partial_update_base_producer_gate_write_of(registry, "ak.mls.genesis", "mls_group")
            write["state_selector"] = {"kind": "id:realm", "field": "payload.realm_id"}

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn(
            "a base value has to be written to the same object the update addresses",
            reported[0],
        )


class StateFamilyWriteAgreementTest(_GateHarness):
    check = staticmethod(gate.check_state_family_write_agreement)

    def test_the_live_registry_is_clean(self) -> None:
        self.assertEqual(self._run(), [])

    def test_a_row_may_omit_the_value_schema_ref(self) -> None:
        """Transition writers for Agent status do not need value member projections."""
        registry = gate.load_json(gate.Lint(), TEST_PARTIAL_UPDATE_BASE_PRODUCER_GATE_EVENT_KIND_REGISTRY)
        refs = [
            write.get("value_schema_ref")
            for row in registry["event_kinds"]
            for write in row.get("state_writes") or ()
            if write["state_family"] == "agent_status"
        ]
        self.assertGreater(len(refs), 1)
        self.assertIn(None, refs)
        self.assertEqual(self._run(), [])

    def test_two_writers_naming_different_value_schemas_are_reported(self) -> None:
        def mutate(registry: dict) -> None:
            write = test_partial_update_base_producer_gate_write_of(registry, "ak.capability.revoke", "capability_grant")
            write["value_schema_ref"] = (
                "schemas/current-state.schema.json#/$defs/mls_group_value"
            )

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("do not agree on what the family's value is", reported[0])
        # Both spellings and their writers are named, so the reader can tell
        # which row moved without opening the registry.
        self.assertIn("ak.capability.revoke", reported[0])
        self.assertIn("ak.capability.grant", reported[0])


class RetiredRowFieldGuardTest(unittest.TestCase):
    """The one live rule `check_concurrency_class_closure` had.

    It sat at the top of that function, ahead of the dead write loop, so
    deleting the function without moving it would have quietly dropped the only
    thing it still did. It now lives with the other removed-field guards in
    `check_registries`, and this test is what says so.
    """

    def _run(self, mutate=None) -> list[str]:
        from tools.artifact_lint import foundation

        original_load_json = foundation.load_json
        path = foundation.ARTIFACTS / "registry" / "event-kind-registry.json"
        documents = {}
        if mutate is not None:
            document = copy.deepcopy(original_load_json(foundation.Lint(), path))
            mutate(document)
            documents[path.resolve()] = document

        def load_json_with_mutation(lint, target):
            return documents.get(target.resolve(), original_load_json(lint, target))

        foundation.load_json = load_json_with_mutation
        try:
            lint = foundation.Lint()
            foundation.check_registries(lint)
            return lint.errors
        finally:
            foundation.load_json = original_load_json

    def test_a_row_carrying_concurrency_class_is_reported(self) -> None:
        baseline = set(self._run())

        def mutate(registry: dict) -> None:
            registry["event_kinds"][0]["concurrency_class"] = "security"

        reported = sorted(set(self._run(mutate)) - baseline)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("carries removed typed-state fields", reported[0])
        self.assertIn("concurrency_class", reported[0])


# --- Suite section: test_peer_watch_current ---
"""Mutation tests for the normative cross-Station Watch read gate."""

import copy
import json
import unittest

from tools.artifact_lint.core import ARTIFACTS, Lint
from tools.artifact_lint import peer_watch_current as _pwc


class PeerWatchCurrentTest(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads(_pwc.CONTRACT.read_text(encoding="utf-8"))
        self.fixture = json.loads(_pwc.FIXTURE.read_text(encoding="utf-8"))

    def test_canonical_contract_and_all_schema_vectors(self):
        lint = Lint()
        _pwc.check_peer_watch_current(lint)
        self.assertEqual([], lint.errors)

    def test_missing_operation_rejected(self):
        self.catalog["operation_registry"]["operations"] = [row for row in self.catalog["operation_registry"]["operations"] if row["operation"] != _pwc.PEER]
        self.assertTrue(_pwc.contract_errors(self.catalog, self.fixture))

    def test_signature_removal_rejected(self):
        peer = next(row for row in self.catalog["operation_registry"]["operations"] if row["operation"] == _pwc.PEER)
        peer.pop("auth_requirements")
        self.assertTrue(_pwc.contract_errors(self.catalog, self.fixture))

    def test_shared_dto_and_budget_mutations_rejected(self):
        for field, value in [("request_schema_ref", "schemas/exact-current-state-read.schema.json"), ("response_schema_ref", "schemas/realm-state-snapshot.schema.json"), ("max_canonical_body_bytes", 32768)]:
            catalog = copy.deepcopy(self.catalog)
            peer = next(row for row in catalog["operation_registry"]["operations"] if row["operation"] == _pwc.PEER)
            peer[field] = value
            self.assertTrue(_pwc.contract_errors(catalog, self.fixture), field)

    def test_missing_required_evidence_case_rejected(self):
        self.fixture["cross_station_cases"] = [case for case in self.fixture["cross_station_cases"] if case["name"] != "handoff_omitted_clear_row_fails_closed"]
        self.assertTrue(_pwc.contract_errors(self.catalog, self.fixture))

    def test_wrong_negative_verdict_cannot_be_blessed(self):
        for name in ["snapshot_omission_does_not_prove_never_written", "others_author_write_prevents_never_written", "handoff_late_response_is_discarded", "same_principal_other_station_is_private_cell"]:
            fixture = copy.deepcopy(self.fixture)
            next(case for case in fixture["cross_station_cases"] if case["name"] == name)["expected"] = "never_written"
            self.assertTrue(_pwc.contract_errors(self.catalog, fixture), name)

    def test_known_response_faults_have_concrete_wrong_bindings(self):
        for name in ["realm", "selector", "generation", "revision"]:
            case = next(case for case in self.fixture["cross_station_cases"] if case["name"] == "wrong_response_" + name + "_rejected")
            value = _pwc.case_input(self.fixture, case)
            self.assertEqual("revision_unavailable", _pwc.evaluate_read(value), name)
            clean = copy.deepcopy(value["confirmed_response"])
            value["response"] = clean
            self.assertIn(_pwc.evaluate_read(value), {"present", "never_written"}, name)

    def test_cas_mutation_rejected(self):
        next(case for case in self.fixture["submit_cas_cases"] if case["name"] == "written_clear_omission_rejected")["expected"] = "accepted"
        self.assertTrue(_pwc.contract_errors(self.catalog, self.fixture))


# --- Suite section: test_reducer_managed_owner_gate ---
"""A reducer-managed path's owner must name a write authority that exists.

`reducer-managed-path-registry.json` bans a patch path because some other
authority owns the write. `_check_owner` validates that authority: an
`event_kind` owner must be an active Event kind, and a `state_family` owner must
be a family `current-state-registry.json` registers.

"""


import copy
import sys
import unittest
from pathlib import Path

TEST_REDUCER_MANAGED_OWNER_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_REDUCER_MANAGED_OWNER_GATE_ROOT))

from tools.artifact_lint import schemas as _rmp_schemas_gate

TEST_REDUCER_MANAGED_OWNER_GATE_REGISTRY = _rmp_schemas_gate.REDUCER_MANAGED_REGISTRY_PATH
FAMILIES = _rmp_schemas_gate.CURRENT_RESULT_REGISTRY_PATH
def object_of(registry: dict, kind: str) -> dict:
    for row in registry["objects"]:
        if row["object_kind"] == kind:
            return row
    raise AssertionError(f"{kind} is not a classified object kind")


def path_row(registry: dict, kind: str, path: str) -> dict:
    for row in object_of(registry, kind)["forbidden_patch_paths"]:
        if row["path"] == path:
            return row
    raise AssertionError(f"{kind} does not forbid {path}")


class ReducerManagedOwnerGateTest(unittest.TestCase):
    def _run(self, mutations: dict | None = None) -> list[str]:
        original_load_json = _rmp_schemas_gate.load_json
        documents = {}
        for path, mutate in (mutations or {}).items():
            document = copy.deepcopy(original_load_json(_rmp_schemas_gate.Lint(), path))
            mutate(document)
            documents[path.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        _rmp_schemas_gate.load_json = load_json_with_mutation
        try:
            lint = _rmp_schemas_gate.Lint()
            _rmp_schemas_gate.check_reducer_managed_path_registry(lint)
            return lint.errors
        finally:
            _rmp_schemas_gate.load_json = original_load_json

    def _newly_reported(self, mutations: dict) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(mutations)) - baseline)

    # ---- the live baseline ----------------------------------------------

    def test_the_live_registries_are_clean(self) -> None:
        """Absolute on purpose: a gate whose baseline is not zero cannot say
        whether the next edit broke something."""
        self.assertEqual(self._run(), [])

    # ---- the gate cannot be silenced by an empty family set --------------

    def test_an_empty_family_registry_is_a_failure_not_a_pass(self) -> None:
        """Exactly what the clean break did: the families were still there,
        under a name this reader no longer walked, and an empty set read as
        'every owner is fine'."""

        def mutate(families: dict) -> None:
            families["current_state_registry"]["state_kinds"] = []

        reported = self._newly_reported({FAMILIES: mutate})
        self.assertTrue(
            any("its silence would mean nothing" in error for error in reported),
            reported,
        )

    def test_an_unregistered_state_owner_is_reported(self) -> None:

        def mutate(registry: dict) -> None:
            path_row(registry, "space", "parent_space_id")["owner"] = "space_parent_successor"

        reported = self._newly_reported({TEST_REDUCER_MANAGED_OWNER_GATE_REGISTRY: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn(
            "current-state-registry.json does not register: 'space_parent_successor'",
            reported[0],
        )

    # ---- the half of the guard that was already live ---------------------

    def test_an_unknown_event_kind_owner_is_still_reported(self) -> None:
        """`_check_owner`'s other branch never died. It is pinned here so the
        repair to its neighbour cannot quietly take it along."""

        def mutate(registry: dict) -> None:
            row = path_row(registry, "space", "parent_space_id")
            row["owner_kind"] = "event_kind"
            row["owner"] = "ak.space.invent"

        reported = self._newly_reported({TEST_REDUCER_MANAGED_OWNER_GATE_REGISTRY: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("unknown or inactive event kind: 'ak.space.invent'", reported[0])

    def test_an_unregistered_derived_member_owner_on_non_object_result_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            for row in registry["non_object_results"]:
                if row["state_family"] == "realm_authority_root":
                    row["forbidden_patch_paths"][0]["owner"] = "invented_counter_successor"
                    return
            raise AssertionError("missing realm_authority_root row")

        reported = self._newly_reported({TEST_REDUCER_MANAGED_OWNER_GATE_REGISTRY: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("unregistered derived_member rule: 'invented_counter_successor'", reported[0])

    def test_free_prose_reducer_owner_on_universal_path_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            registry["universal_forbidden_patch_paths"][0]["owner"] = (
                "The create Event's own event_id, retyped."
            )

        reported = self._newly_reported({TEST_REDUCER_MANAGED_OWNER_GATE_REGISTRY: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("must name a registered closed reducer rule", reported[0])

    def test_undeclared_property_on_non_object_result_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            for row in registry["non_object_results"]:
                if row["state_family"] == "realm_authority_root":
                    row["forbidden_patch_paths"][0]["path"] = "invented_member"
                    return
            raise AssertionError("missing realm_authority_root row")

        reported = self._newly_reported({TEST_REDUCER_MANAGED_OWNER_GATE_REGISTRY: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("is not a declared property of this object schema", reported[0])


# --- Suite section: test_registered_atomic_units ---
"""Reject widening the surviving registered atomic boundaries."""
import copy
import hashlib
import json
import unittest
import sys

from tools.checks.check_fixture_cases import trace
from tools.generators.lib.reference_json import jcs_bytes
from tools.artifact_lint.collaboration_and_mls import REGISTERED_ATOMIC_UNITS_CONTRACT as CONTRACT, REGISTERED_ATOMIC_UNITS_SCHEMA as SCHEMA, contract_errors

class RegisteredAtomicUnitsTest(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads(CONTRACT.read_text(encoding='utf-8'))
        self.schema = json.loads(SCHEMA.read_text(encoding='utf-8'))
    def test_registered_units_are_closed(self):
        self.assertEqual([], contract_errors(self.catalog, self.schema))
    def test_unregistered_unit_is_rejected(self):
        row = copy.deepcopy(self.catalog['atomic_unit_registry']['units'][0])
        row['unit_kind'] = 'arbitrary_event_batch'
        self.catalog['atomic_unit_registry']['units'].append(row)
        self.assertTrue(contract_errors(self.catalog, self.schema))
    def test_cross_stream_claim_is_rejected(self):
        self.catalog['atomic_unit_registry']['units'][-1]['same_realm_stream'] = False
        self.assertTrue(contract_errors(self.catalog, self.schema))
    def test_replication_cannot_introduce_first_admission(self):
        self.schema['$defs']['peer_registered_atomic_unit']['oneOf'].append({'$ref': '#/$defs/ordinary_realm_bootstrap_unit_submission'})
        self.assertTrue(contract_errors(self.catalog, self.schema))

    def test_termination_authority_tracks_the_last_joined_interval(self):
        path = CONTRACT.parent.parent / "fixtures/terminal-replication-authority-fixture.json"
        rows = json.loads(path.read_bytes())["membership_intervals"]
        self.assertTrue(rows)
        self.assertEqual(len({row["scenario"] for row in rows}), len(rows))
        for row in rows:
            with self.subTest(row["scenario"]):
                self.assertEqual(trace(row["steps"]), row["expected"])

    def test_registered_boundary_fixture_mutations(self):
        for result in run_cases(self.catalog, self.schema):
            self.assertGreater(result["assertions"], 0)


def run_cases(catalog, schema):
    fixture = json.loads((CONTRACT.parent.parent / "fixtures/registered-atomic-units-fixture.json").read_bytes())
    direct = fixture["given"].pop("direct_founding")
    ids = direct["event_ids"]
    preimage = b"ak.direct_conversation.founding_unit.v1\n" + jcs_bytes({"event_ids": ids})
    if len(set(ids)) != 5 or len(ids) != 5 or direct != {
        "event_ids": ids,
        "positions": list(range(5)),
        "main_strand_id": ids[3].replace("ak:event:", "ak:strand:"),
        "founding_unit_digest": "sha256:" + hashlib.sha256(preimage).hexdigest(),
    }:
        raise ValueError("invalid Direct founding transcript")
    if fixture["given"] != {
        "registry_ref": "registry/contract-registry.json#/atomic_unit_registry/units",
        "replicas_ref": "schemas/authority-commit-operations.schema.json#/$defs/peer_registered_atomic_unit/oneOf",
    }:
        raise ValueError("unexpected atomic admission input")
    seen = set()
    for case in fixture["cases"]:
        name = case["case_id"]
        if name in seen:
            raise ValueError(f"duplicate case_id {name}")
        seen.add(name)
        current, definitions = copy.deepcopy(catalog), copy.deepcopy(schema)
        units = current["atomic_unit_registry"]["units"]
        mutation = case["mutation"]
        if set(mutation) == {"append_unit"}:
            units.append(mutation["append_unit"])
        elif set(mutation) == {"unit_kind", "replace"}:
            unit, = [u for u in units if u["unit_kind"] == mutation["unit_kind"]]
            if not mutation["replace"].keys() <= unit.keys():
                raise ValueError(f"{name}: missing unit field")
            unit.update(mutation["replace"])
        elif set(mutation) == {"append_replica_ref"}:
            definitions["$defs"]["peer_registered_atomic_unit"]["oneOf"].append({"$ref": mutation["append_replica_ref"]})
        elif mutation != {}:
            raise ValueError(f"{name}: unknown mutation")
        errors = contract_errors(current, definitions)
        if case["expect_valid"] is not (not errors):
            raise AssertionError(f"{name}: contract mismatch {errors}")
        yield {"case_id": name, "assertions": 1}
    if not seen:
        raise ValueError("no atomic admission cases")


# --- Suite section: test_replica_and_stage_contracts ---
"""Receipt signature and optional-field contract regressions."""

import base64
import hashlib
import json
import unittest

from cryptography.exceptions import InvalidSignature
from tools.generators.lib.native_proof import Ed25519PublicKey

from tools.artifact_lint.core import ARTIFACTS, Lint, schema_validator
from tools.artifact_lint.schemas import check_presence_contract


def canonical(value):
    # This vector uses only ASCII strings and safe integers.
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class ReplicaAndStageContracts(unittest.TestCase):
    def test_receipt_rotation_and_digest(self):
        data = json.loads((ARTIFACTS / "fixtures/account-status-issuer-ledger-fixture.json").read_text("utf-8"))
        vector = data["receipt_kat"]
        record = data["ledger"]["records"][2]["record"]
        receipt = vector["accepted"]["receipt"].copy()
        self.assertEqual(receipt, vector["duplicate"]["receipt"])
        proof = receipt.pop("proof")
        self.assertEqual(receipt["record_digest"], digest(record))
        self.assertEqual(proof["payload_digest"], digest(receipt))
        self.assertEqual(proof["created_at"], receipt["accepted_at"])
        self.assertLess(record["issued_at"], vector["rotation_at"])
        self.assertLess(vector["rotation_at"], receipt["accepted_at"])
        signature = proof.pop("signature")
        binding = dict(proof, context="ak.account_status_replication_receipt_proof.v1")
        self.assertEqual(binding, vector["binding"])
        signed = (binding["context"] + "\n").encode() + canonical(binding)
        Ed25519PublicKey.from_public_bytes(decode(vector["after_public_key"])).verify(decode(signature), signed)
        with self.assertRaises(InvalidSignature):
            Ed25519PublicKey.from_public_bytes(decode(vector["before_public_key"])).verify(decode(signature), signed)

    def test_reference_presence(self):
        lint = Lint()
        path = ARTIFACTS / "schemas/event-payload.schema.json"
        for ref in ("#/$defs/nullable_timestamp", "./time.schema.json#/$defs/nullable_timestamp"):
            check_presence_contract(lint, path, "$", {"type": "object", "properties": {"t": {"$ref": ref}}})
        self.assertEqual(len(lint.errors), 2)

    def test_stage_pair(self):
        for file, name in (("service-operation-dtos", "StrandView"), ("strand", ""), ("current-state", "strand_state_value")):
            path = ARTIFACTS / ("schemas/" + file + ".schema.json")
            schema = json.loads(path.read_text("utf-8"))
            node = schema["$defs"][name] if name else schema
            self.assertEqual(node["dependentRequired"]["stage"], ["stage_changed_at"])
            self.assertEqual(node["dependentRequired"]["stage_changed_at"], ["stage"])
            for member in ("stage", "stage_changed_at"):
                fragment = "#/" + ("$defs/" + name + "/" if name else "") + "properties/" + member
                self.assertFalse(schema_validator(path, fragment).is_valid(None))

    def test_read_models_and_create_example(self):
        text = (ARTIFACTS.parent / "zh/models/strand-and-message.md").read_text("utf-8")

        def example(section):
            return json.loads(text.split(section, 1)[1].split("\n```json", 1)[1].split("\n", 1)[1].split("\n```")[0])

        def validator(name, key=""):
            return schema_validator(ARTIFACTS / ("schemas/" + name + ".schema.json"), "#/$defs/" + key if key else "")

        strand = example("### 3.1")
        payload = example("### 9.4")[0]["payload"]
        validator("event-payload", "strand_create_payload").validate(payload)
        view = dict(realm_id=strand["realm_id"], strand_id=strand["id"], state="active")
        current = {k: strand[k] for k in ("created_at", "created_by", "tracks")}
        for check, obj in ((validator("strand"), strand), (validator("current-state", "strand_state_value"), current),
                           (validator("service-operation-dtos", "StrandView"), view)):
            for stage in ("absent", "in_progress", None):
                for time in ("absent", strand["stage_changed_at"], None):
                    row = dict(obj, stage=stage, stage_changed_at=time)
                    row = {k: v for k, v in row.items() if v != "absent"}
                    expected = stage is not None and time is not None and (stage == "absent") == (time == "absent")
                    self.assertEqual(check.is_valid(row), expected, row)
        space = dict(realm_id=strand["realm_id"], space_id="ak:space:ATqrupSFYozzL7O90hPaSlvHmLnxxSRiRUZA4RgeuZpD",
                     kind="folder", title="Folder", state="active")
        for key, obj in (("SpaceView", space), ("StrandView", view)):
            check = validator("service-operation-dtos", key)
            check.validate(obj)
            for name in ("state_changed_at", "created_at", "updated_at"):
                self.assertFalse(check.is_valid(dict(obj, **{name: None})))
                check.validate(dict(obj, **{name: strand["created_at"]}))


# --- Suite section: test_result_selector_endpoint_gate ---
"""A current state key must exist in the payload it is derived from.

`check_composite_subject_terminal_types` reads every `state_selector` in the
Event kind registry and resolves each endpoint against the payload class the
Envelope dispatch selects for that kind. Until 2026-09-18 it read
`cell_writes[].cell_subject`. The authority-commit clean break had renamed the
array to `state_writes[]` and the member to `state_selector`, so the row loop
iterated an absent key on every row, the gate returned with nothing to say, and
`check` recorded that as a pass.

What it was passing over: the four `ak.call.state` capture rows keyed themselves
on `payload.recording_id`, a field `call_state_payload` does not have.
`crypto-media/call-state.md` section 4.2 says the segment key comes from
`recording_transition.recording_id` / `transcript_transition.recording_id` and
MUST equal the segment's start Event value byte for byte. A selector is the key
a reducer writes under, so an unresolvable component is not cosmetic: the row
cannot be implemented at all.

The port carries a fail-closed empty-sweep guard, because the failure above was
not a wrong answer -- it was no answer at all, and nothing distinguished it from
a clean run.

Every mutation reads as a delta against the live baseline, so each test keeps
testing its own proposition as the registry grows.
"""


import copy
import sys
import unittest
from pathlib import Path

TEST_RESULT_SELECTOR_ENDPOINT_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_RESULT_SELECTOR_ENDPOINT_GATE_ROOT))

from tools.artifact_lint import schemas as _sel_schemas_gate

TEST_RESULT_SELECTOR_ENDPOINT_GATE_EVENT_KIND_REGISTRY = _sel_schemas_gate.ARTIFACTS / "registry" / "event-kind-registry.json"
ENVELOPE_SCHEMA = _sel_schemas_gate.ARTIFACTS / "schemas" / "event-envelope.schema.json"

CAPTURE_ROWS = {
    "call_recording_state": "payload.recording_transition.recording_id",
    "call_recording_artifact": "payload.recording_transition.recording_id",
    "call_transcript_state": "payload.transcript_transition.recording_id",
    "call_transcript_artifact": "payload.transcript_transition.recording_id",
}


def test_result_selector_endpoint_gate_row_of(registry: dict, kind: str) -> dict:
    for row in registry["event_kinds"]:
        if row["event_kind"] == kind:
            return row
    raise AssertionError(f"{kind} is not a registered Event kind")


def test_result_selector_endpoint_gate_write_of(registry: dict, kind: str, family: str) -> dict:
    for write in test_result_selector_endpoint_gate_row_of(registry, kind).get("state_writes") or ():
        if write["state_family"] == family:
            return write
    raise AssertionError(f"{kind} declares no write of {family}")


class StateSelectorEndpointGateTest(unittest.TestCase):
    def _run(self, mutate=None) -> list[str]:
        original_load_json = _sel_schemas_gate.load_json
        documents = {}
        if mutate is not None:
            document = copy.deepcopy(
                original_load_json(_sel_schemas_gate.Lint(), TEST_RESULT_SELECTOR_ENDPOINT_GATE_EVENT_KIND_REGISTRY)
            )
            mutate(document)
            documents[TEST_RESULT_SELECTOR_ENDPOINT_GATE_EVENT_KIND_REGISTRY.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        _sel_schemas_gate.load_json = load_json_with_mutation
        try:
            lint = _sel_schemas_gate.Lint()
            envelope = load_json_with_mutation(lint, ENVELOPE_SCHEMA)
            _sel_schemas_gate.check_composite_subject_terminal_types(lint, ENVELOPE_SCHEMA, envelope)
            return lint.errors
        finally:
            _sel_schemas_gate.load_json = original_load_json

    def _newly_reported(self, mutate) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(mutate)) - baseline)

    # ---- the live baseline ----------------------------------------------

    def test_the_live_registry_is_clean(self) -> None:
        """Absolute on purpose: a gate whose baseline is not zero cannot say
        whether the next edit broke something."""
        self.assertEqual(self._run(), [])

    def test_the_capture_rows_key_on_the_per_transition_segment_id(self) -> None:
        """The defect the port caught. `call_state_payload` has no top-level
        `recording_id`; each transition object carries its own."""
        registry = _sel_schemas_gate.load_json(_sel_schemas_gate.Lint(), TEST_RESULT_SELECTOR_ENDPOINT_GATE_EVENT_KIND_REGISTRY)
        for family, expected in CAPTURE_ROWS.items():
            write = test_result_selector_endpoint_gate_write_of(registry, "ak.call.state", family)
            self.assertEqual(
                write["state_selector"]["components"],
                ["payload.call_id", expected],
                family,
            )

    def test_the_start_rows_still_key_on_the_top_level_segment_id(self) -> None:
        """`ak.call.recording.start` is the counterpart: its payload declares
        `recording_id` at the top level, and section 4.2 requires both sides to
        derive the same key."""
        registry = _sel_schemas_gate.load_json(_sel_schemas_gate.Lint(), TEST_RESULT_SELECTOR_ENDPOINT_GATE_EVENT_KIND_REGISTRY)
        for family in ("call_recording_state", "call_transcript_state"):
            write = test_result_selector_endpoint_gate_write_of(registry, "ak.call.recording.start", family)
            self.assertEqual(
                write["state_selector"]["components"],
                ["payload.call_id", "payload.recording_id"],
                family,
            )

    # ---- the gate cannot be silenced by renaming its input ---------------

    def test_an_empty_sweep_is_a_failure_not_a_pass(self) -> None:
        def mutate(registry: dict) -> None:
            for row in registry["event_kinds"]:
                row.pop("state_writes", None)

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("inspected no state_writes[] entry", reported[0])

    def test_the_historical_defect_is_reported_if_it_returns(self) -> None:
        def mutate(registry: dict) -> None:
            write = test_result_selector_endpoint_gate_write_of(registry, "ak.call.state", "call_recording_state")
            write["state_selector"]["components"] = [
                "payload.call_id",
                "payload.recording_id",
            ]

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("'payload.recording_id' has no schema endpoint", reported[0])

    # ---- the endpoint rules ---------------------------------------------

    def test_a_component_that_resolves_to_an_object_is_reported(self) -> None:
        """A selector component is embedded as a scalar; an object endpoint
        would make the key depend on member order."""

        def mutate(registry: dict) -> None:
            write = test_result_selector_endpoint_gate_write_of(registry, "ak.call.state", "call_recording_state")
            write["state_selector"]["components"] = [
                "payload.call_id",
                "payload.recording_transition",
            ]

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn(
            "must be a schema-declared JSON string/integer/boolean/null scalar",
            reported[0],
        )

    def test_a_single_field_selector_endpoint_is_resolved_too(self) -> None:
        """Not only composites: an `id:<kind>` selector names its source field
        and that field must exist."""

        def mutate(registry: dict) -> None:
            write = test_result_selector_endpoint_gate_write_of(registry, "ak.capability.revoke", "capability_grant")
            assert write["state_selector"]["kind"].startswith("id:")
            write["state_selector"]["field"] = "payload.not_a_field"

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("'payload.not_a_field' has no schema endpoint", reported[0])

    # ---- the canonical_json component rules ------------------------------

    def test_canonical_json_as_a_top_level_selector_kind_is_reported(self) -> None:
        """`canonical_json` has no row in the
        `encoding.md` section 4.1 embedding table, so a top-level use has no
        defined wire id. It is spelled as a one-component composite."""

        def mutate(registry: dict) -> None:
            write = test_result_selector_endpoint_gate_write_of(registry, "ak.member.state", "member_state")
            write["state_selector"] = {
                "kind": "canonical_json",
                "field": "payload.member_actor_id",
            }

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("uses canonical_json as a top-level subject kind", reported[0])

    def test_a_canonical_json_component_over_a_scalar_is_reported(self) -> None:
        """`canonical_json` exists to embed a composite identifier. Over a plain
        string it is a slower spelling of the string itself, and it hides that
        the key is really a single field."""

        def mutate(registry: dict) -> None:
            write = test_result_selector_endpoint_gate_write_of(registry, "ak.member.state", "member_state")
            write["state_selector"]["components"] = [
                {"kind": "canonical_json", "field": "payload.realm_id"}
            ]

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("must be a closed object", reported[0])

    def test_a_canonical_json_component_outside_the_payload_is_reported(self) -> None:
        """The control Event ID is only a scalar component of its own Sidecar selector."""

        def mutate(registry: dict) -> None:
            write = test_result_selector_endpoint_gate_write_of(registry, "ak.member.state", "member_state")
            write["state_selector"]["components"] = [
                {"kind": "canonical_json", "field": "envelope.event_id"}
            ]

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn(
            "canonical_json component must name one payload field or registered envelope subject source",
            reported[0],
        )

    # ---- the coalesce and string_set_digest rules -------------------------

    def test_a_coalesce_selector_needs_one_resolvable_candidate(self) -> None:
        """A coalesce descriptor may be shared across payload classes, so a
        candidate that is absent here is legal -- but all of them absent means
        the key is underivable for this kind."""

        def mutate(registry: dict) -> None:
            write = test_result_selector_endpoint_gate_write_of(registry, "ak.member.state", "member_state")
            write["state_selector"] = {
                "kind": "coalesce",
                "fields": ["payload.not_here", "payload.nor_here"],
            }

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("coalesce fields have no schema endpoint", reported[0])

    def test_a_coalesce_selector_passes_on_one_resolvable_candidate(self) -> None:
        def mutate(registry: dict) -> None:
            write = test_result_selector_endpoint_gate_write_of(registry, "ak.member.state", "member_state")
            write["state_selector"] = {
                "kind": "coalesce",
                "fields": ["payload.not_here", "payload.realm_id"],
            }

        self.assertEqual(self._newly_reported(mutate), [])

    def test_a_string_set_digest_component_keeps_its_closed_schema_contract(self) -> None:
        """No live row uses one today. The contract is still enforced, so the
        first row that does gets the check rather than discovering it later.

        An array-only endpoint is the interesting case: the digest normalizes a
        bare string as the one-element set, so `string` alone stays legal, but
        `array` alone means one writer can never produce the singleton form the
        other side may send."""

        def mutate(registry: dict) -> None:
            write = test_result_selector_endpoint_gate_write_of(registry, "ak.member.state", "member_state")
            write["state_selector"]["components"] = [
                {"kind": "string_set_digest", "field": "payload.gate_proofs"}
            ]

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("must be a closed string | array<string> union", reported[0])

    def test_a_typed_pair_component_endpoint_is_resolved(self) -> None:
        """Both halves of a reversible typed-ID pair are validated; slicing the
        tail of the wire form is exactly what `typed_pair` exists to prevent."""

        def mutate(registry: dict) -> None:
            for row in registry["event_kinds"]:
                for write in row.get("state_writes") or ():
                    selector = write.get("state_selector")
                    if isinstance(selector, dict) and selector.get("kind") == "typed_pair":
                        selector["components"][0]["field"] = "payload.not_a_field"
                        return
            raise AssertionError("no typed_pair selector in the registry")

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("'payload.not_a_field' has no schema endpoint", reported[0])


# --- Suite section: test_result_selector_grammar ---
"""Mutation tests for the closed `state_selector` subject grammar.

`zh/conformance/encoding.md` section 9.5.1 states the whole rule: a subject's
registry field source MUST be named explicitly, a bare field name or a
payload-then-envelope fallback is undefined and MUST be rejected, and
`envelope.actor_id` is the only registered envelope source.

Until this closure the gate checked only that `kind` was in the closed table,
plus a shallow non-empty/no-duplicate pass over `composite.components`. A
subject could therefore name no source at all, read an unregistered envelope
field, or carry members nobody reads. Two normative sentences -- the
`payload.grant_id` revoke selector of `authz/capabilities.md` and the
`payload.mimi_room_uri` subject of `extensions/mimi-interop.md` -- could not be
spelled at all, because a non-composite subject had nowhere to name its field.

Each test states one proposition about the closure. `typed_pair` has its own
file; this one covers everything else.
"""


import json
import sys
import unittest
from pathlib import Path

TEST_RESULT_SELECTOR_GRAMMAR_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_RESULT_SELECTOR_GRAMMAR_ROOT))

from tools.artifact_lint import proof_context_schemas as gate

TEST_RESULT_SELECTOR_GRAMMAR_REGISTRY = TEST_RESULT_SELECTOR_GRAMMAR_ROOT / "spec/v1/artifacts/registry/contract-registry.json"


def test_result_selector_grammar_errors_for(selector, id_source=None, event_kind=None) -> list[str]:
    lint = gate.Lint()
    gate._check_state_selector(
        lint, "probe.state_selector", selector, id_source, event_kind
    )
    return lint.errors


class StateSelectorGrammarTest(unittest.TestCase):
    def test_every_live_selector_is_accepted(self) -> None:
        """The live registry is the first assertion: the closure must describe
        what is already registered, not a grammar nobody uses."""
        registry = json.loads(TEST_RESULT_SELECTOR_GRAMMAR_REGISTRY.read_text(encoding="utf-8"))
        lint = gate.Lint()
        seen = 0
        for row in registry["event_kind_registry"]["event_kinds"]:
            for index, write in enumerate(row.get("state_writes") or ()):
                seen += 1
                gate._check_state_selector(
                    lint,
                    f"{row['event_kind']}.state_writes[{index}].state_selector",
                    write["state_selector"],
                    row.get("id_source"),
                    row["event_kind"],
                )
        self.assertGreater(seen, 40)
        self.assertEqual(lint.errors, [])

    def test_bot_creation_rejects_legacy_composite_literal_selectors(self):
        for event in ("ak.realm.actor.create", "ak.realm.actor.status.set"):
            for value in ("owner", "governance", "other"):
                selector = {"kind": "composite", "components": [
                    {"kind": "canonical_json", "field": "payload.actor_id"},
                    {"kind": "literal", "value": value},
                ]}
                with self.subTest(event=event, value=value):
                    self.assertTrue(test_result_selector_grammar_errors_for(selector, event_kind=event))

    def test_a_singleton_is_json_null(self) -> None:
        self.assertEqual(test_result_selector_grammar_errors_for(None), [])

    # ---- the source a subject reads -------------------------------------

    def test_a_non_composite_subject_without_a_field_is_reported(self) -> None:
        """This is the gap that made two normative sentences unspellable."""
        for kind in ("uri", "did", "string", "typed_id", "id:grant"):
            with self.subTest(kind=kind):
                reported = test_result_selector_grammar_errors_for({"kind": kind})
                self.assertEqual(len(reported), 1, reported)
                self.assertIn("field is required", reported[0])

    def test_a_non_composite_subject_naming_its_field_is_accepted(self) -> None:
        for kind in ("uri", "did", "string", "typed_id", "id:grant"):
            with self.subTest(kind=kind):
                self.assertEqual(test_result_selector_grammar_errors_for({"kind": kind, "field": "payload.grant_id"}), [])

    def test_a_fieldless_id_subject_is_accepted_only_on_an_event_derived_kind(self) -> None:
        self.assertEqual(test_result_selector_grammar_errors_for({"kind": "id:strand"}, "event_derived"), [])
        for id_source in ("reference", "not_an_object_id", None):
            with self.subTest(id_source=id_source):
                reported = test_result_selector_grammar_errors_for({"kind": "id:strand"}, id_source)
                self.assertEqual(len(reported), 1, reported)
                self.assertIn("field is required", reported[0])

    def test_naming_a_field_on_an_event_derived_id_subject_is_reported(self) -> None:
        """The fieldless form already means this Event's own id retyped, so a
        field says the opposite of what the row says."""
        reported = test_result_selector_grammar_errors_for({"kind": "id:strand", "field": "payload.strand_id"}, "event_derived")
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("contradicts the row", reported[0])

    def test_an_unregistered_envelope_source_is_reported(self) -> None:
        for field in ("envelope.realm_id", "envelope.executed_by", "envelope.event_id"):
            with self.subTest(field=field):
                reported = test_result_selector_grammar_errors_for({"kind": "uri", "field": field})
                self.assertEqual(len(reported), 1, reported)
                self.assertIn("unregistered envelope source", reported[0])

    def test_a_bare_field_name_is_reported(self) -> None:
        reported = test_result_selector_grammar_errors_for({"kind": "uri", "field": "grant_id"})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("explicit payload.*", reported[0])

    # ---- component descriptors ------------------------------------------

    def test_a_component_descriptor_is_not_a_top_level_subject_kind(self) -> None:
        """Both describe how one component is reduced to bytes, so neither has a
        row in the closed embedding table and neither has a wire id on its own.
        `CELL_SUBJECT_KINDS` is what excludes them; this asserts it stays that
        way, because adding one there would give it an undefined encoding."""
        for kind in ("canonical_json", "string_set_digest"):
            with self.subTest(kind=kind):
                reported = test_result_selector_grammar_errors_for({"kind": kind, "field": "payload.member_actor_id"})
                self.assertEqual(len(reported), 1, reported)
                self.assertIn("closed subject table", reported[0])

    def test_a_composite_component_with_an_unregistered_source_is_reported(self) -> None:
        reported = test_result_selector_grammar_errors_for(
            {"kind": "composite", "components": ["payload.call_id", "envelope.realm_id"]}
        )
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("unregistered envelope source", reported[0])

    def test_a_composite_component_descriptor_of_an_unknown_kind_is_reported(self) -> None:
        reported = test_result_selector_grammar_errors_for(
            {
                "kind": "composite",
                "components": [{"kind": "id:space", "field": "payload.board_space_id"}],
            }
        )
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("only registered component descriptors", reported[0])

    def test_a_composite_component_descriptor_without_a_field_is_reported(self) -> None:
        reported = test_result_selector_grammar_errors_for({"kind": "composite", "components": [{"kind": "canonical_json"}]})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("field is required", reported[0])

    def test_a_composite_component_with_unknown_members_is_reported(self) -> None:
        reported = test_result_selector_grammar_errors_for(
            {
                "kind": "composite",
                "components": [
                    {"kind": "canonical_json", "field": "payload.member_actor_id", "name": "member"}
                ],
            }
        )
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("unknown member(s) ['name']", reported[0])

    def test_an_empty_or_repeating_component_list_is_reported(self) -> None:
        reported = test_result_selector_grammar_errors_for({"kind": "composite", "components": []})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("non-empty array", reported[0])
        reported = test_result_selector_grammar_errors_for(
            {"kind": "composite", "components": ["payload.call_id", "payload.call_id"]}
        )
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("must not repeat a component", reported[0])

    def test_tuple_is_validated_like_composite(self) -> None:
        """`tuple` sat in the closed table with no validation at all, which is
        how a subject kind becomes three different things."""
        self.assertEqual(test_result_selector_grammar_errors_for({"kind": "tuple", "components": ["payload.call_id"]}), [])
        reported = test_result_selector_grammar_errors_for({"kind": "tuple", "components": ["call_id"]})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("explicit payload.*", reported[0])

    # ---- coalesce --------------------------------------------------------

    def test_coalesce_fields_are_validated(self) -> None:
        self.assertEqual(
            test_result_selector_grammar_errors_for(
                {"kind": "coalesce", "fields": ["payload.realm_id", "payload.target_ref"]}
            ),
            [],
        )
        for selector, expected in (
            ({"kind": "coalesce", "fields": []}, "non-empty array"),
            (
                {"kind": "coalesce", "fields": ["payload.realm_id", "payload.realm_id"]},
                "must not repeat a field",
            ),
            ({"kind": "coalesce", "fields": ["realm_id"]}, "explicit payload.*"),
        ):
            with self.subTest(selector=selector):
                reported = test_result_selector_grammar_errors_for(selector)
                self.assertEqual(len(reported), 1, reported)
                self.assertIn(expected, reported[0])

    def test_coalesce_spelled_with_components_is_reported(self) -> None:
        reported = test_result_selector_grammar_errors_for({"kind": "coalesce", "components": ["payload.realm_id"]})
        self.assertEqual(len(reported), 2, reported)
        self.assertIn("unknown member(s) ['components']", reported[0])
        self.assertIn("fields must be a non-empty array", reported[1])

    # ---- the enclosing shape --------------------------------------------

    def test_an_unregistered_subject_kind_is_reported(self) -> None:
        reported = test_result_selector_grammar_errors_for({"kind": "sha256_of_everything", "field": "payload.x"})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("closed subject table", reported[0])

    def test_a_non_object_selector_is_reported(self) -> None:
        reported = test_result_selector_grammar_errors_for("payload.grant_id")
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("must be JSON null or an object", reported[0])

    # ---- the string_set_digest component carries a context ---------------
    #
    # `zh/models/actor.md:141` fixes both sides of the identity_accountability
    # selector as
    # `string_set_digest(payload.accountability_scope, ak.accountability_scope_set.v1)`
    # so the general grant and the provision projection land on one result. The
    # component grammar closed to {kind, field} during the clean break, which
    # made that sentence unregisterable, and the validator that knew about
    # `context` lost its only caller with the `cell_writes[]` loop. No live row
    # uses the descriptor yet -- these tests are what keeps the contract true for
    # the first one that does.

    def test_a_string_set_digest_component_requires_a_context(self) -> None:
        reported = test_result_selector_grammar_errors_for(
            {
                "kind": "composite",
                "components": [
                    {"kind": "string_set_digest", "field": "payload.accountability_scope"}
                ],
            }
        )
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("context must be non-empty printable ASCII", reported[0])

    def test_a_string_set_digest_component_accepts_its_context(self) -> None:
        self.assertEqual(
            test_result_selector_grammar_errors_for(
                {
                    "kind": "composite",
                    "components": [
                        {
                            "kind": "string_set_digest",
                            "field": "payload.accountability_scope",
                            "context": "ak.accountability_scope_set.v1",
                        }
                    ],
                }
            ),
            [],
        )

    def test_a_string_set_digest_component_rejects_an_unregistered_context(self) -> None:
        reported = test_result_selector_grammar_errors_for(
            {
                "kind": "composite",
                "components": [
                    {
                        "kind": "string_set_digest",
                        "field": "payload.accountability_scope",
                        "context": "ak.unregistered_scope_set.v1",
                    }
                ],
            }
        )
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("is not a registered domain separation", reported[0])

    def test_the_accountability_context_is_pinned_to_its_kind(self) -> None:
        """Domain separation is the point: the same scope set under a second
        context is a second key, and the two registered writers of
        identity_accountability have to land on one."""
        reported = test_result_selector_grammar_errors_for(
            {
                "kind": "composite",
                "components": [
                    {
                        "kind": "string_set_digest",
                        "field": "payload.accountability_scope",
                        "context": "ak.something.else.v1",
                    }
                ],
            },
            event_kind="ak.identity.accountability_grant",
        )
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("ak.accountability_scope_set.v1", reported[0])

    def test_a_string_set_digest_component_rejects_extra_members(self) -> None:
        reported = test_result_selector_grammar_errors_for(
            {
                "kind": "composite",
                "components": [
                    {
                        "kind": "string_set_digest",
                        "field": "payload.accountability_scope",
                        "context": "ak.accountability_scope_set.v1",
                        "salt": "payload.nonce",
                    }
                ],
            }
        )
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("unknown member(s) ['salt']", reported[0])


# --- Suite section: test_result_write_target_uniqueness_gate ---
"""Two writes of one Event must not land on the same current state.

`check_registries` used to carry this rule, plus the same-row agreement between
an `any_field_present` condition and a `coalesce` subject. Both walked
`cell_writes[]`, and the authority-commit clean break renamed the array to
`state_writes[]`, so both went down with the rest of that loop: every row took
the `continue` above it and nothing past that point ever ran again.

`check_result_write_contracts` closed the per-write grammar during the break but
says nothing about two writes agreeing on a target, so the propositions had no
subject at all until they were ported here. They are the same two rules, with the
same two exceptions, restated in v1 vocabulary:

* a keyed set's atomic remove-then-add (`zh/identity/key-management.md` section
  3.6.1, live on `ak.agent.key.authorize`);
* a provably disjoint condition pair (`foundation.complementary_conditions`,
  whose only caller was the dead loop).

Every mutation reads as a delta against the live baseline, so each test keeps
testing its own proposition as coverage grows.
"""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_RESULT_WRITE_TARGET_UNIQUENESS_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_RESULT_WRITE_TARGET_UNIQUENESS_GATE_ROOT))

from tools.artifact_lint import proof_context_schemas as gate

TEST_RESULT_WRITE_TARGET_UNIQUENESS_GATE_REGISTRY = gate.EVENT_KIND_REGISTRY


def test_result_write_target_uniqueness_gate_row_of(registry: dict, kind: str) -> dict:
    for row in registry["event_kinds"]:
        if row["event_kind"] == kind:
            return row
    raise AssertionError(f"{kind} is not a registered Event kind")


def any_covered_row(registry: dict, *, exclude: str = "") -> dict:
    """A covered Event kind whose writes already address distinct targets.

    A row that legitimately repeats a target -- the atomic remove-then-add both
    Agent key kinds register -- proves nothing when a test duplicates one of its
    writes, because the gate is meant to allow that shape. Naming those kinds
    one by one went stale the moment a second one landed, so the filter reads
    the property itself.
    """
    for row in registry["event_kinds"]:
        writes = row.get("state_writes")
        if row["event_kind"] == exclude or not writes:
            continue
        targets = [
            json.dumps(
                [write.get("state_family"), write.get("state_selector")],
                sort_keys=True,
            )
            for write in writes
        ]
        if len(set(targets)) == len(targets):
            return row
    raise AssertionError("no covered Event kind with distinct write targets")


class StateWriteTargetUniquenessTest(unittest.TestCase):
    def _run(self, mutate=None) -> list[str]:
        original_load_json = gate.load_json
        documents = {}
        if mutate is not None:
            document = copy.deepcopy(original_load_json(gate.Lint(), TEST_RESULT_WRITE_TARGET_UNIQUENESS_GATE_REGISTRY))
            mutate(document)
            documents[TEST_RESULT_WRITE_TARGET_UNIQUENESS_GATE_REGISTRY.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        gate.load_json = load_json_with_mutation
        try:
            lint = gate.Lint()
            gate.check_result_write_target_uniqueness(lint)
            return lint.errors
        finally:
            gate.load_json = original_load_json

    def _newly_reported(self, mutate) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(mutate)) - baseline)

    # ---- the live baseline ----------------------------------------------

    def test_the_live_registry_is_clean(self) -> None:
        """Absolute on purpose: a gate whose baseline is not zero cannot say
        whether the next edit broke something."""
        self.assertEqual(self._run(), [])

    def test_an_empty_sweep_is_a_failure_not_a_pass(self) -> None:
        def mutate(registry: dict) -> None:
            for row in registry["event_kinds"]:
                row.pop("state_writes", None)

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("inspected no state_writes[] entry", reported[0])

    # ---- the duplicate-target rule ---------------------------------------

    def test_a_repeated_target_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            row = any_covered_row(registry)
            row["state_writes"].append(copy.deepcopy(row["state_writes"][0]))

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("addresses the same (state_family, state_selector)", reported[0])

    def test_a_different_family_on_one_selector_is_not_a_duplicate(self) -> None:
        """The target is the pair, not the key: one Event routinely writes two
        families off the same id."""

        def mutate(registry: dict) -> None:
            row = any_covered_row(registry)
            clone = copy.deepcopy(row["state_writes"][0])
            clone["state_family"] = "realm_genesis"
            row["state_writes"].append(clone)

        self.assertEqual(self._newly_reported(mutate), [])

    def test_the_keyed_set_remove_then_add_pair_stays_legal(self) -> None:
        """`ak.agent.key.authorize` is the live shape: key-management.md 3.6.1
        requires the remove and the add to be one atomic Event."""
        registry = gate.load_json(gate.Lint(), TEST_RESULT_WRITE_TARGET_UNIQUENESS_GATE_REGISTRY)
        writes = test_result_write_target_uniqueness_gate_row_of(registry, "ak.agent.key.authorize")["state_writes"]
        kinds = [write["state_projection"]["kind"] for write in writes]
        self.assertIn("keyed_set_add", kinds)
        self.assertTrue(
            {"keyed_set_remove_observed", "keyed_set_remove_dots"} & set(kinds), kinds
        )
        self.assertEqual(self._run(), [])

    def test_two_adds_on_one_keyed_set_are_still_a_duplicate(self) -> None:
        """The exception is the pair, not the projection family. Two adds are two
        indistinguishable ops on one result."""

        def mutate(registry: dict) -> None:
            writes = test_result_write_target_uniqueness_gate_row_of(registry, "ak.agent.key.authorize")["state_writes"]
            add = next(
                write
                for write in writes
                if write["state_projection"]["kind"] == "keyed_set_add"
            )
            clone = copy.deepcopy(add)
            writes.append(clone)

        reported = self._newly_reported(mutate)
        self.assertTrue(
            any(
                "addresses the same (state_family, state_selector)" in error
                for error in reported
            ),
            reported,
        )

    def test_a_disjoint_condition_pair_stays_legal(self) -> None:
        """Complementary presence tests on one field can never both fire, so the
        two writes never race."""

        def mutate(registry: dict) -> None:
            row = any_covered_row(registry)
            first = row["state_writes"][0]
            clone = copy.deepcopy(first)
            first["condition"] = {"kind": "field_present", "field": "payload.probe"}
            clone["condition"] = {"kind": "field_absent", "field": "payload.probe"}
            row["state_writes"].append(clone)

        self.assertEqual(self._newly_reported(mutate), [])

    def test_a_merely_different_condition_pair_is_not_enough(self) -> None:
        """Two presence tests on two different fields can both hold, and a wrong
        guess here means two writes racing on one result."""

        def mutate(registry: dict) -> None:
            row = any_covered_row(registry)
            first = row["state_writes"][0]
            clone = copy.deepcopy(first)
            first["condition"] = {"kind": "field_present", "field": "payload.probe"}
            clone["condition"] = {"kind": "field_present", "field": "payload.other"}
            row["state_writes"].append(clone)

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("provably disjoint condition", reported[0])

    # ---- the coalesce agreement rule -------------------------------------

    def test_a_coalesce_selector_must_match_its_condition_fields(self) -> None:
        """event-and-patch.md 2.4.2: a mismatch means the result can be required
        on a payload shape whose key cannot be derived."""

        def mutate(registry: dict) -> None:
            write = any_covered_row(registry)[
                "state_writes"
            ][0]
            write["state_selector"] = {
                "kind": "coalesce",
                "fields": ["payload.a", "payload.b"],
            }
            write["condition"] = {
                "kind": "any_field_present",
                "fields": ["payload.b", "payload.a"],
            }

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("item-for-item and in order", reported[0])

    def test_an_agreeing_coalesce_selector_passes(self) -> None:
        def mutate(registry: dict) -> None:
            write = any_covered_row(registry)[
                "state_writes"
            ][0]
            write["state_selector"] = {
                "kind": "coalesce",
                "fields": ["payload.a", "payload.b"],
            }
            write["condition"] = {
                "kind": "any_field_present",
                "fields": ["payload.a", "payload.b"],
            }

        self.assertEqual(self._newly_reported(mutate), [])

    def test_an_unconditional_coalesce_selector_is_not_constrained(self) -> None:
        """The other legitimate use of `any_field_present` -- one result carrying
        several distinct fields under an unconditional selector -- is outside the
        rule, and pinning that keeps the rule from widening by accident."""

        def mutate(registry: dict) -> None:
            write = any_covered_row(registry)[
                "state_writes"
            ][0]
            write["condition"] = {
                "kind": "any_field_present",
                "fields": ["payload.a", "payload.b"],
            }

        self.assertEqual(self._newly_reported(mutate), [])


# --- Suite section: test_shared_result_closure ---
"""Mutation coverage for shared typed-current results."""


import copy
import json
import sys
import unittest

from pathlib import Path

TEST_SHARED_RESULT_CLOSURE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_SHARED_RESULT_CLOSURE_ROOT))

from tools.artifact_lint import proof_context_schemas as writes_gate
from tools.artifact_lint import bindings as owner_gate
from tools.artifact_lint.core import schema_validator
from tools.pipeline.event_admission_contract import selected_branches, schema_definitions


TARGETS = {
    "ak.agent.action_approve": ("agent_action_approval", "agent_action_request_decision"),
    "ak.sidecar.exchange.control": ("sidecar_exchange_controls",),
    "ak.applet.registration": ("applet_registration",),
    "ak.call.create": ("call_state",),
    "ak.key_backup.active_series": ("key_backup_active_series",),
    "ak.member.identity.update": ("member_identity_updates",),
    "ak.message.create": ("message_revision",),
    "ak.message.revise": ("message_revision",),
    "ak.actor_profile.realm_override": ("actor_profile_realm_override",),
    "ak.realm.organization": ("realm_organization",),
}


def test_shared_result_closure_row_of(document: dict, kind: str) -> dict:
    rows = document.get("event_kinds") or document["event_kind_registry"]["event_kinds"]
    return next(row for row in rows if row["event_kind"] == kind)


class SharedResultClosureTest(unittest.TestCase):
    def _owner_errors(self, mutate=None) -> list[str]:
        original = owner_gate.load_json
        document = copy.deepcopy(original(owner_gate.Lint(), owner_gate.EFFECT_OWNERSHIP_CONTRACT_REGISTRY))
        if mutate:
            mutate(document)

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            if Path(path).resolve() == owner_gate.EFFECT_OWNERSHIP_CONTRACT_REGISTRY.resolve():
                return document
            return original(lint, path)

        owner_gate.load_json = load_json
        try:
            lint = owner_gate.Lint()
            owner_gate.check_effect_ownership(lint)
            return lint.errors
        finally:
            owner_gate.load_json = original

    def _write_errors(self, mutate=None) -> list[str]:
        original = writes_gate.load_json
        contract = copy.deepcopy(
            original(writes_gate.Lint(), owner_gate.EFFECT_OWNERSHIP_CONTRACT_REGISTRY)
        )
        document = contract["event_kind_registry"]
        if mutate:
            mutate(document)

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            if Path(path).resolve() == writes_gate.EVENT_KIND_REGISTRY.resolve():
                return document
            if Path(path).resolve() == writes_gate.CURRENT_RESULT_REGISTRY.resolve():
                return contract["current_state_registry"]
            return original(lint, path)

        writes_gate.load_json = load_json
        try:
            lint = writes_gate.Lint()
            writes_gate.check_result_write_contracts(lint)
            return lint.errors
        finally:
            writes_gate.load_json = original

    def test_all_target_kinds_have_the_exact_owned_families(self) -> None:
        contract = owner_gate.load_json(owner_gate.Lint(), owner_gate.EFFECT_OWNERSHIP_CONTRACT_REGISTRY)
        for kind, families in TARGETS.items():
            with self.subTest(kind=kind):
                row = test_shared_result_closure_row_of(contract, kind)
                self.assertEqual(row["effect_ownership"], {"kind": "typed_state_writer"})
                self.assertEqual([write["state_family"] for write in row["state_writes"]], list(families))

    def test_each_target_loses_ownership_if_its_declared_writes_are_removed(self) -> None:
        baseline = set(self._owner_errors())
        for kind in TARGETS:
            with self.subTest(kind=kind):
                errors = self._owner_errors(lambda d, k=kind: test_shared_result_closure_row_of(d, k).pop("state_writes"))
                new = set(errors) - baseline
                self.assertTrue(any("non-empty state_writes" in error for error in new), new)

    def test_backup_admission_requires_account(self):
        contract = owner_gate.load_json(owner_gate.Lint(), owner_gate.EFFECT_OWNERSHIP_CONTRACT_REGISTRY)
        registry = contract["event_kind_registry"]
        row = test_shared_result_closure_row_of(registry, "ak.key_backup.active_series")
        artifacts = TEST_SHARED_RESULT_CLOSURE_ROOT / "spec/v1/artifacts"
        event_path = artifacts / "schemas/event-envelope.schema.json"
        event_schema = json.loads(event_path.read_text(encoding="utf-8"))
        base = schema_validator(event_path, "#")
        # Inline generated guards retain the actual Event resource's base URI.
        base = base.evolve(_resolver=base._resolver.lookup(event_schema["$id"]).resolver)
        branches = [(name, base.evolve(schema=guard)) for name, guard in selected_branches(row)]
        gate = base.evolve(schema=schema_definitions(registry)["registered_admission_shape"])
        fixture = json.loads((artifacts / "fixtures/managed-governance-fixture.json").read_text(encoding="utf-8"))
        identities = fixture["identities"]
        actors = schema_validator(artifacts / "schemas/common-ids.schema.json", "#/$defs/actor_id")
        for role in ("service", "bot", "alice"):
            self.assertTrue(actors.is_valid(identities[role]), role)
        candidate = {"kind": "ak.key_backup.active_series", "actor_id": copy.deepcopy(identities["service"]),
            "scope_ref": {"kind": "realm_control", "realm_id": identities["realm_id"]},
            "applet_id": identities["applet_id"], "payload": {"actor_id": copy.deepcopy(identities["bot"])}}
        self.assertFalse(gate.is_valid(candidate))
        account = {"kind": "ak.key_backup.active_series", "actor_id": copy.deepcopy(identities["alice"]),
                   "payload": {"actor_id": copy.deepcopy(identities["alice"])}}
        self.assertEqual([name for name, guard in branches if guard.is_valid(account)], ["self_authored_proof"])
        account.update({"executed_by": copy.deepcopy(identities["alice"]),
                        "authorization_ref": fixture["lineage"]["parent_id"]})
        self.assertEqual([name for name, guard in branches if guard.is_valid(account)], ["deny"])
        account["payload"]["actor_id"] = copy.deepcopy(identities["bot"])
        self.assertEqual([name for name, guard in branches if guard.is_valid(account)], ["deny"])

    def test_sidecar_selector_never_exposes_plaintext_exchange_identity(self) -> None:
        contract = owner_gate.load_json(owner_gate.Lint(), owner_gate.EFFECT_OWNERSHIP_CONTRACT_REGISTRY)
        write = test_shared_result_closure_row_of(contract, "ak.sidecar.exchange.control")["state_writes"][0]
        serialized = repr(write["state_selector"])
        self.assertNotIn("exchange_handle", serialized)
        self.assertNotIn("encrypted_payload", serialized)
        self.assertEqual(write["state_selector"]["components"],
                         ["envelope.scope_ref.realm_id", "payload.strand_id", "envelope.event_id"])
        self.assertEqual(write["state_projection"], {"kind": "set", "value": {"field": "payload.encrypted_payload"}})

    def test_all_new_families_resolve_to_closed_result_defs(self) -> None:
        contract = owner_gate.load_json(owner_gate.Lint(), owner_gate.EFFECT_OWNERSHIP_CONTRACT_REGISTRY)
        registered = {
            row["state_kind"]: row["schema_ref"]
            for row in contract["current_state_registry"]["state_kinds"]
        }
        schema = writes_gate.load_json(
            writes_gate.Lint(), TEST_SHARED_RESULT_CLOSURE_ROOT / "spec/v1/artifacts/schemas/current-state.schema.json"
        )
        for family in sorted({family for families in TARGETS.values() for family in families} - {"call_state"}):
            with self.subTest(family=family):
                self.assertIn(family, registered)
                definition = registered[family].rsplit("/", 1)[-1]
                self.assertIn(definition, schema["$defs"])


# --- Suite section: test_sidecar_access ---
"""Executable reference decisions for Sidecar authorization and isolated probe evidence."""
import base64
from functools import cache
import hashlib
import json
from pathlib import Path
import unittest

ART = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def _canonical_jcs_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _derive_event_id_from_envelope(envelope):
    unsigned = {k: v for k, v in envelope.items() if k not in {"event_id", "producer_proof"}}
    digest = hashlib.sha256(_canonical_jcs_bytes(unsigned)).digest()
    token = base64.urlsafe_b64encode(b"\x01" + digest).rstrip(b"=").decode("ascii")
    return "ak:event:" + token


def _accepted_envelope_digest_bytes(envelope):
    return hashlib.sha256(_canonical_jcs_bytes(envelope)).digest()


def _outer_critical_after_ids(envelope):
    refs = envelope.get("semantic_refs") or []
    return {
        ref["id"]
        for ref in refs
        if ref.get("role") == "after"
        and ref.get("critical") is True
        and isinstance(ref.get("id"), str)
    }


def fold_canonical_sibling_exchange(data):
    fail_closed = dict(
        cut_installed=False,
        status=None,
        winning_request_event_id=None,
        winning_terminal_event_id=None,
        failure_reason_code=None,
        coordinator_agent_id=None,
        ignored_event_ids=[],
        auto_close_permitted=False,
        explicit_takeover_permitted=False,
        sidecar_exchange_ref_valid=False,
        reexecutes_or_publishes=False,
    )
    if not data.get("cut_complete", False):
        return fail_closed

    deduped = {}
    for item in data.get("events", []):
        if not item.get("signature_and_aead_valid", False):
            return fail_closed
        envelope = item["envelope"]
        expected_id = _derive_event_id_from_envelope(envelope)
        if envelope.get("event_id") != expected_id:
            return fail_closed
        prior = deduped.get(expected_id)
        if prior is not None:
            if prior["envelope"] != envelope or prior["stream_position"] != item["stream_position"]:
                return fail_closed
            continue
        deduped[expected_id] = item

    events_by_id = dict(deduped)
    all_exchange_ids = set(events_by_id)
    ignored_ids = set()

    request_candidates = []
    for eid, item in events_by_id.items():
        if item["decrypted_role"] != "request":
            continue
        after_ids = _outer_critical_after_ids(item["envelope"])
        valid_req = (
            item.get("actor_is_controller", False)
            and not item.get("executed_by_or_applet", False)
            and bool(item.get("addressed_agent_ids"))
            and not (after_ids & (all_exchange_ids - {eid}))
        )
        if valid_req:
            request_candidates.append(item)
        else:
            ignored_ids.add(eid)

    if not request_candidates:
        return dict(
            cut_installed=True,
            status=None,
            winning_request_event_id=None,
            winning_terminal_event_id=None,
            failure_reason_code=None,
            coordinator_agent_id=None,
            ignored_event_ids=sorted(ignored_ids),
            auto_close_permitted=False,
            explicit_takeover_permitted=False,
            sidecar_exchange_ref_valid=False,
            reexecutes_or_publishes=False,
        )

    winning_request = max(request_candidates, key=lambda item: _accepted_envelope_digest_bytes(item["envelope"]))
    winning_req_id = winning_request["event_id"]
    for item in request_candidates:
        if item["event_id"] != winning_req_id:
            ignored_ids.add(item["event_id"])

    addressed_agents = list(winning_request["addressed_agent_ids"])
    coordinator = addressed_agents[0]
    assignment_id = winning_req_id
    contributing_parents = {winning_req_id: set()}
    valid_response_items = {}
    for eid, item in sorted(events_by_id.items(), key=lambda pair: pair[1]["stream_position"]):
        if item["decrypted_role"] != "user_facing_response":
            continue
        after_ids = _outer_critical_after_ids(item["envelope"])
        valid_resp = (
            item.get("request_event_id") == winning_req_id
            and not item.get("executed_by_or_applet", False)
            and item.get("actor_agent_id") in addressed_agents
            and item.get("actor_eligible_at_cut", False)
            and winning_req_id in after_ids
        )
        if valid_resp:
            valid_response_items[eid] = item
        else:
            ignored_ids.add(eid)

    control_items = [item for item in events_by_id.values() if item["decrypted_role"] == "control"]
    consumed_control_ids = set()
    winning_terminal_id = None
    failure_reason = None
    terminal_stream_position = None
    terminal_responses = None

    def active_contributing_parents(max_position=None):
        parents = dict(contributing_parents)
        for rid, ritem in sorted(valid_response_items.items(), key=lambda pair: pair[1]["stream_position"]):
            if max_position is not None and ritem["stream_position"] > max_position:
                continue
            after_ids = _outer_critical_after_ids(ritem["envelope"])
            if any(events_by_id.get(aid, {}).get("decrypted_role") == "control" and aid not in contributing_parents for aid in after_ids):
                continue
            parents[rid] = {aid for aid in after_ids if aid in parents}
        return parents

    def closure_of(basis_ids, parents):
        visited = set()
        stack = list(basis_ids)
        while stack:
            cur = stack.pop()
            if cur in visited or cur not in parents:
                continue
            visited.add(cur)
            stack.extend(parents[cur])
        return visited

    def maximal_heads(node_set, parents):
        dominated = set()
        for nid in node_set:
            dominated.update(parents[nid] & node_set)
        return sorted(node_set - dominated)

    while True:
        frontier_groups = {}
        for item in control_items:
            cid = item["event_id"]
            if cid in consumed_control_ids:
                continue
            basis = item.get("basis_event_ids") or []
            if not (
                item.get("actor_is_controller", False)
                and not item.get("executed_by_or_applet", False)
                and item.get("request_event_id") == winning_req_id
                and len(basis) >= 1
                and basis == sorted(set(basis))
            ):
                continue
            after_ids = _outer_critical_after_ids(item["envelope"])
            if not set(basis).issubset(after_ids):
                continue
            parents = active_contributing_parents(max_position=item["stream_position"])
            if not all(bid in parents for bid in basis):
                continue
            closed = closure_of(basis, parents)
            if winning_req_id not in closed or assignment_id not in closed:
                continue
            if maximal_heads(closed, parents) != basis:
                continue
            covered_responses = sorted(rid for rid in closed if rid in valid_response_items)
            action = item.get("action")
            if action == "close":
                if item.get("response_event_ids") != covered_responses:
                    continue
            elif action == "cancel":
                if covered_responses or item.get("response_event_ids") != []:
                    continue
            elif action == "fail":
                if covered_responses or item.get("response_event_ids") != [] or not item.get("failure_reason_code"):
                    continue
            elif action == "reassign_coordinator":
                if (
                    item.get("expected_coordinator_agent_id") != coordinator
                    or item.get("coordinator_agent_id") not in addressed_agents
                    or not item.get("target_coordinator_eligible", False)
                ):
                    continue
            else:
                continue
            frontier_groups.setdefault(tuple(basis), []).append((item, covered_responses))

        clean_groups = {}
        for basis_key, pairs in frontier_groups.items():
            group_ids = {pair[0]["event_id"] for pair in pairs}
            independent = [
                pair
                for pair in pairs
                if not (_outer_critical_after_ids(pair[0]["envelope"]) & (group_ids - {pair[0]["event_id"]}))
            ]
            if independent:
                clean_groups[basis_key] = independent

        if not clean_groups:
            break

        next_basis = min(
            clean_groups,
            key=lambda bkey: min(pair[0]["stream_position"] for pair in clean_groups[bkey]),
        )
        step_pairs = clean_groups[next_basis]
        step_controls = [pair[0] for pair in step_pairs]
        covered_responses = step_pairs[0][1]
        for ctrl in step_controls:
            consumed_control_ids.add(ctrl["event_id"])

        terminals = [ctrl for ctrl in step_controls if ctrl["action"] in {"close", "cancel", "fail"}]
        if terminals:
            winner = max(terminals, key=lambda ctrl: _accepted_envelope_digest_bytes(ctrl["envelope"]))
            winning_terminal_id = winner["event_id"]
            terminal_stream_position = min(ctrl["stream_position"] for ctrl in step_controls)
            terminal_responses = covered_responses
            for ctrl in step_controls:
                if ctrl["event_id"] != winning_terminal_id:
                    ignored_ids.add(ctrl["event_id"])
            if covered_responses:
                failure_reason = None
            elif winner["action"] == "close":
                failure_reason = "controller_closed_empty"
            elif winner["action"] == "cancel":
                failure_reason = "controller_cancelled"
            else:
                failure_reason = winner["failure_reason_code"]
            break

        winner = max(step_controls, key=lambda ctrl: _accepted_envelope_digest_bytes(ctrl["envelope"]))
        for ctrl in step_controls:
            if ctrl["event_id"] != winner["event_id"]:
                ignored_ids.add(ctrl["event_id"])
        coordinator = winner["coordinator_agent_id"]
        assignment_id = winner["event_id"]
        contributing_parents[assignment_id] = set(next_basis)

    for ctrl in control_items:
        cid = ctrl["event_id"]
        if cid != winning_terminal_id and cid not in contributing_parents:
            ignored_ids.add(cid)

    if winning_terminal_id is not None:
        for rid, ritem in valid_response_items.items():
            if rid not in terminal_responses and ritem["stream_position"] > terminal_stream_position:
                ignored_ids.add(rid)
        status = "complete" if terminal_responses else "failed"
    else:
        open_parents = active_contributing_parents()
        live_responses = [rid for rid in valid_response_items if rid in open_parents]
        status = "responding" if live_responses else "delivered"

    probe = data.get("takeover_probe") or {}
    completes_exchange = any(
        ritem.get("completes_exchange", False) and ritem.get("actor_agent_id") == coordinator
        for rid, ritem in valid_response_items.items()
        if rid not in ignored_ids
    )
    is_open_completable = winning_terminal_id is None and status == "responding" and completes_exchange
    candidate_ready = bool(
        probe.get("candidate_device_active_current_generation", False)
        and probe.get("candidate_device_effective", False)
    )
    explicit_takeover_permitted = bool(winning_terminal_id is None and candidate_ready)
    if probe.get("candidate_device_id") and probe.get("candidate_device_id") == probe.get("request_device_id"):
        auto_close_permitted = is_open_completable and candidate_ready
    elif probe.get("request_device_active_current_generation", True):
        auto_close_permitted = False
    else:
        auto_close_permitted = bool(
            is_open_completable and candidate_ready and probe.get("candidate_is_max_ready_device_id", False)
        )

    probed_ref = data.get("probed_ref_request_event_id")
    ref_valid = bool(
        probed_ref == winning_req_id and data.get("request_at_or_above_readable_floor", True)
    )

    return dict(
        cut_installed=True,
        status=status,
        winning_request_event_id=winning_req_id,
        winning_terminal_event_id=winning_terminal_id,
        failure_reason_code=failure_reason,
        coordinator_agent_id=coordinator,
        ignored_event_ids=sorted(ignored_ids),
        auto_close_permitted=auto_close_permitted,
        explicit_takeover_permitted=explicit_takeover_permitted,
        sidecar_exchange_ref_valid=ref_valid,
        reexecutes_or_publishes=False,
    )


@cache
def time_rule(name):
    registry = json.loads((ART / "registry/contract-registry.json").read_bytes())["protocol_time_tolerance_registry"]
    rule = next(row for row in registry["scenarios"] if row["scenario_id"] == f"ak.time_tolerance.{name}.v1")
    skew = next(row["value"] for row in registry["tolerances"] if row["tolerance_id"] == rule["tolerance_id"])
    return rule["window"], skew


def decide(vector, data):
    if vector == "ak.vector.sidecar.canonical_sibling_digest.v1":
        return fold_canonical_sibling_exchange(data)
    if vector == "ak.vector.sidecar.existence_privacy.v1":
        surfaces = {"account_event", "relation", "directory_realm", "directory_controller",
                    "notification", "source_commit"}
        return dict(conformant=data["caller"] == "outsider" and
                    data["observed"] == dict.fromkeys(surfaces, 0))
    if vector == "ak.vector.sidecar.revoke_fail_closed.v1":
        if "agent_welcome_stage" in data:
            gates_pass = (
                data["owner_devices"] >= 1
                and data["live_session"]
                and data["same_controller_and_sidecar"]
                and data["endpoint_and_key_current"]
                and data["admission_generation_current"]
                and data["project_and_policy_allowed"]
                and data["claim_add_welcome_matched"]
            )
            handshake_disclosed = (
                gates_pass
                and data["target"] in {"welcome_add", "position_zero_create"}
                and not data["batch_extra_non_handshake_slot"]
            )
            effective_ready = handshake_disclosed and data["durable_installed"] and data["consumed"]
            return dict(
                handshake_signer_disclosed=handshake_disclosed,
                snapshot_or_business_visible=effective_ready,
                cursor_advanced_before_consume=False,
                welcome_ack_allowed=effective_ready and not data["retry_attempt"],
            )
        if "owner_device_stage" in data:
            stage = data["owner_device_stage"]
            if stage == "agent_approval":
                allow = data["requester_effective"] and data["agent_confirmed"]
                return dict(
                    allow=allow,
                    sibling_auto_claimed=False,
                    history_recoverable=True,
                    live_write_ready=allow and data["paired_sibling_devices"] == 0,
                )
            if stage == "sibling_live_write":
                recoverable = (
                    data["same_home_station"]
                    and data["device_active"]
                    and data["device_generation_matches"]
                )
                ready = recoverable and data["leaf_consumed"]
                return dict(
                    allow=ready,
                    sibling_auto_claimed=False,
                    history_recoverable=recoverable and data["backup_unlocked"],
                    live_write_ready=ready,
                )
            recoverable = (
                data["same_home_station"]
                and data["same_controller_account"]
                and data["device_active"]
                and data["device_generation_matches"]
            )
            allow = (
                recoverable
                and data["surface"] == "self_claim"
                and data["carrier"] == "sidecar_device_allocation"
                and data["requester_effective"]
                and data["target_distinct"]
                and not data["target_already_in_tree"]
                and data["authorize_event_matches"]
                and data["group_state_matches"]
                and data["permission_cut_matches"]
                and data["prior_slot"] in {"empty", "exact_replay"}
            )
            return dict(
                allow=allow,
                sibling_auto_claimed=False,
                history_recoverable=recoverable,
                live_write_ready=allow and data["leaf_consumed"],
            )
        if "control_position" in data:
            visible = data["reader"] == "controller" or (
                data["active"] and data["consumed"] and data["cursor_generation"] == data["current_generation"]
                and data["control_position"] >= data["readable_floor"])
            return dict(visible=visible, exact="present" if visible else "not_found")
        allowed = data["accepted"] == "active"
        return dict(delivery=allowed, execution=allowed, write=allowed,
                    exchange_open=data["exchange_open"])
    if vector != "ak.vector.sidecar.media_authority.v1":
        raise ValueError(vector)
    project, project_skew = time_rule("project_head_freshness")
    lease, lease_skew = time_rule("call_media_lease")
    lifetime = data["project_expires_ms"] - data["evaluated_ms"]
    remaining = min(project["max_elapsed_ms"] - data["rtt_ms"], lifetime - data["rtt_ms"],
                    data["project_expires_ms"] - data["received_ms"])
    limit = min(data["project_expires_ms"], data["expires_ms"], data["session_end_ms"], data["key_end_ms"])
    live = (data["clock_known"] and data["effective"]
            and data["admitted_generation"] == data["current_generation"]
            and data["evaluated_ms"] <= data["received_ms"] + project_skew
            and 0 < lifetime <= project["max_lifetime_ms"]
            and data["rtt_ms"] >= 0 and 0 <= data["held_ms"] < remaining
            and data["issued_ms"] <= data["now_ms"] + lease_skew
            and 0 < data["expires_ms"] - data["issued_ms"] <= lease["max_lifetime_ms"]
            and data["now_ms"] < limit)
    return dict(media=live, renew=live, synthetic_leave=False)


def run_named_suite(fixture, catalog=None):
    errors = []
    results = {v: set() for v in fixture["covers_vectors"]}
    for case in fixture["cases"]:
        vector = case["vector"]
        decision = decide(vector, case["input"])
        results[vector].add(next(iter(decision.values())))
        if decision != case["expected"]:
            errors.append(case["case_id"])
    return errors + [v for v, observations in results.items() if observations != {False, True}]


def accept_evidence(probe, evidence, deployment):
    return (bool(deployment) and evidence.get("deployment") == deployment
            and evidence.get("probe_id") == probe["probe_id"]
            and all(evidence.get("results", {}).get(key) is True
                    for key in probe["probe"]["required_assertions"]))


class SidecarAccess(unittest.TestCase):
    def test_access(self):
        fixture = json.loads((ART / "fixtures/sidecar-access-fixture.json").read_bytes())
        self.assertEqual(len(fixture["cases"]), 66)
        self.assertEqual(run_named_suite(fixture), [])
        for case in fixture["cases"]:
            key = next(iter(case["expected"]))
            case["expected"][key] = not case["expected"][key]
            self.assertIn(case["case_id"], run_named_suite(fixture))
            case["expected"][key] = not case["expected"][key]

    def test_canonical_sibling_digest_invariants(self):
        from tools.checks.check_content_history_contract import ContentHistoryContractTest

        fixture = json.loads((ART / "fixtures/sidecar-access-fixture.json").read_bytes())
        sibling_cases = [
            case
            for case in fixture["cases"]
            if case["vector"] == "ak.vector.sidecar.canonical_sibling_digest.v1"
        ]
        self.assertEqual(len(sibling_cases), 14)
        validator = ContentHistoryContractTest()
        validator.setUpClass()

        for case in sibling_cases:
            events = list(case["input"].get("events", []))
            for item in events:
                validator.validate("event-envelope.schema.json#", item["envelope"])
                if item["decrypted_role"] == "control" and item.get("schema_valid_plaintext", True):
                    plaintext = {
                        "schema": "ak.schema.sidecar_exchange_control.v1",
                        "exchange_handle": "exchange-fixture-0000001",
                        "request_event_id": item["request_event_id"],
                        "basis_event_ids": item["basis_event_ids"],
                        "action": item["action"],
                    }
                    if item["action"] in {"close", "cancel", "fail"}:
                        plaintext["response_event_ids"] = item["response_event_ids"]
                        if item["action"] == "fail":
                            plaintext["failure_reason_code"] = item["failure_reason_code"]
                    else:
                        plaintext["expected_coordinator_agent_id"] = item["expected_coordinator_agent_id"]
                        plaintext["coordinator_agent_id"] = item["coordinator_agent_id"]
                    validator.validate("sidecar-exchange-control.schema.json#", plaintext)

            reordered_input = {**case["input"], "events": list(reversed(events))}
            self.assertEqual(
                fold_canonical_sibling_exchange(reordered_input),
                case["expected"],
                case["case_id"],
            )

            for field in (
                "winning_terminal_event_id",
                "winning_request_event_id",
                "status",
                "failure_reason_code",
                "auto_close_permitted",
                "explicit_takeover_permitted",
                "sidecar_exchange_ref_valid",
            ):
                if field not in case["expected"]:
                    continue
                original = case["expected"][field]
                mutated = (not original) if isinstance(original, bool) else "__drifted__"
                case["expected"][field] = mutated
                self.assertIn(case["case_id"], run_named_suite(fixture))
                case["expected"][field] = original

        late_win = next(
            c for c in sibling_cases if c["case_id"] == "same_frontier_dual_device_close_late_higher_digest_wins"
        )
        controls = [e for e in late_win["input"]["events"] if e["decrypted_role"] == "control"]
        self.assertEqual(len(controls), 2)
        early, late = sorted(controls, key=lambda e: e["stream_position"])
        self.assertLess(early["stream_position"], late["stream_position"])
        self.assertGreater(early["envelope"]["created_at"], late["envelope"]["created_at"])
        self.assertGreater(early["event_id"], late["event_id"])
        early_unsigned = {k: v for k, v in early["envelope"].items() if k not in {"event_id", "producer_proof"}}
        late_unsigned = {k: v for k, v in late["envelope"].items() if k not in {"event_id", "producer_proof"}}
        self.assertGreater(
            hashlib.sha256(_canonical_jcs_bytes(early_unsigned)).digest(),
            hashlib.sha256(_canonical_jcs_bytes(late_unsigned)).digest(),
        )
        self.assertGreater(
            _accepted_envelope_digest_bytes(late["envelope"]),
            _accepted_envelope_digest_bytes(early["envelope"]),
        )
        self.assertEqual(late_win["expected"]["winning_terminal_event_id"], late["event_id"])

    def test_control_snapshot(self):
        from tools.generators.lib.content_history import b64, jcs
        from tools.checks.check_content_history_contract import ContentHistoryContractTest
        from jsonschema.exceptions import ValidationError

        scenario = json.loads((ART / "fixtures/sidecar-access-fixture.json").read_bytes())["control_snapshot"]
        events = json.loads((ART / "fixtures/event-acceptance-fixture.json").read_bytes())["event_cases"]
        event = next(case["input"] for case in events if case["case_id"] == "sidecar_exchange_control")
        writer = next(row for row in json.loads((ART / "registry/contract-registry.json").read_bytes())["event_kind_registry"]["event_kinds"]
                      if row["event_kind"] == "ak.sidecar.exchange.control")["state_writes"]
        self.assertEqual(len(writer), 1)
        self.assertEqual(writer[0]["state_selector"], dict(kind="composite", components=[
            "envelope.scope_ref.realm_id", "payload.strand_id", "envelope.event_id"]))
        self.assertEqual(writer[0]["state_projection"], dict(kind="set", value=dict(field="payload.encrypted_payload")))
        validator = ContentHistoryContractTest()
        validator.setUpClass()
        stored, decrypted = {}, {}
        weight = 0

        def accept(row, budget):
            nonlocal weight
            key = jcs(row["selector"])
            if key in stored:
                return "retry" if row == stored[key] else "conflict"
            size = len(jcs(row))
            if size > 1048576 or weight + size > budget:
                return "full"
            weight += size
            stored[key] = row
            return "accepted"

        def make_row(i):
            token = b64(bytes([1]) + i.to_bytes(32, "little"))
            selector = dict(kind="sidecar_exchange_controls", realm_id=event["scope_ref"]["realm_id"],
                            strand_id=event["payload"]["strand_id"], control_event_id="ak:event:" + token)
            return dict(selector=selector, revision=dict(commit_id="ak:stream_commit:" + token, stream_position=i),
                        value={**event["payload"]["encrypted_payload"], "ciphertext": token * 8})

        def fold(rows):
            deduped_rows = {}
            for row in rows:
                deduped_rows[row["selector"]["control_event_id"]] = row
            by_exchange = {}
            for cid, row in deduped_rows.items():
                by_exchange.setdefault(decrypted[cid]["exchange_handle"], []).append(row)
            result = {}
            for exchange, ex_rows in by_exchange.items():
                frontiers = {}
                for row in ex_rows:
                    cid = row["selector"]["control_event_id"]
                    frontiers.setdefault(decrypted[cid]["frontier_seq"], []).append(row)
                state = None
                for seq in sorted(frontiers, key=lambda s: min(r["revision"]["stream_position"] for r in frontiers[s])):
                    candidates = frontiers[seq]
                    terminals = [
                        r for r in candidates
                        if decrypted[r["selector"]["control_event_id"]]["action"] in {"close", "cancel", "fail"}
                    ]
                    pool = terminals if terminals else candidates
                    winner = max(pool, key=lambda r: hashlib.sha256(jcs(r)).digest())
                    control = decrypted[winner["selector"]["control_event_id"]]
                    state = (
                        control["action"],
                        control["sidecar_exchange_ref"],
                        control["response_event_ids"],
                        winner["selector"]["control_event_id"],
                    )
                    if terminals:
                        break
                result[exchange] = state
            return result

        n = scenario["prior_controls"]
        for i, action in enumerate(["reassign_coordinator"] * n + scenario["tail_actions"], 1):
            row = make_row(i)
            self.assertEqual(accept(row, 1 << 30), "accepted")
            exchange = i % 3
            frontier_seq = i if i <= n else n + 1
            decrypted[row["selector"]["control_event_id"]] = dict(exchange_handle=exchange, action=action,
                frontier_seq=frontier_seq, sidecar_exchange_ref=("source", exchange),
                response_event_ids=[i] if action == "close" else [])
        self.assertEqual(len(stored), scenario["accepted_rows"])
        validator.validate("current-state.schema.json#/$defs/current_sidecar_exchange_controls", row)
        exact = "exact-current-state-read.schema.json#/$defs/sidecar_exact_selector"
        validator.validate(exact, row["selector"])
        never = "exact-current-state-read.schema.json#/$defs/exact_current_state_never_written/properties/selector"
        with self.assertRaises(ValidationError):
            validator.validate(never, row["selector"])
        for field in ["realm_id", "strand_id", "control_event_id"]:
            with self.assertRaises(ValidationError):
                validator.validate(exact, {k: v for k, v in row["selector"].items() if k != field})
        before = (weight, len(stored))
        self.assertEqual(accept(row, weight), "retry")
        self.assertEqual(accept({**row, "value": {}}, weight), "conflict")
        self.assertEqual(accept(make_row(i + 1), weight), "full")
        self.assertEqual((weight, len(stored)), before)
        stream = list(stored.values())
        pages, size = [[]], 2
        for item in sorted(stream[:n], key=lambda r: jcs(r["selector"])):
            length = len(jcs(item))
            if size + 1 + length > 4194304:
                pages.append([])
                size = 2
            size += int(bool(pages[-1])) + length
            pages[-1].append(item)
        self.assertGreaterEqual(len(pages), scenario["min_pages"])
        restored = fold([item for page in reversed(pages) for item in page] + stream[n:] + [stream[-1]])
        self.assertEqual(restored, fold(stream))
        self.assertEqual({v[0] for v in restored.values()}, {"close", "cancel", "fail"})

    def test_probe_requirements(self):
        probes = json.loads((ART / "deployment-probes.json").read_bytes())["probes"]
        isolated = [p for p in probes if p["probe"]["kind"] == "isolated_assertions"]
        self.assertEqual(len(isolated), 3)
        for probe in isolated:
            keys = probe["probe"]["required_assertions"]
            self.assertGreaterEqual(len(keys), 3)
            evidence = dict(deployment="build-a", probe_id=probe["probe_id"], results=dict.fromkeys(keys, True))
            self.assertTrue(accept_evidence(probe, evidence, "build-a"))
            self.assertFalse(accept_evidence(probe, evidence, "build-b"))
            for key in keys:
                for invalid in [False, "true", None]:
                    evidence["results"][key] = invalid
                    self.assertFalse(accept_evidence(probe, evidence, "build-a"))
                evidence["results"][key] = True


# --- Suite section: test_sidecar_history_floor_source ---
"""G02 carrier checks, not a simulation of Station issuance or delivery.

Native authority, accepted MLS lineage, current disclosure and floor computation
remain independently verified inputs. Fixture keys prove only signed bindings.
"""

from tools.checks.snapshot_pages import manifest_of, validate_checkpoint
import copy
import json
import unittest

from jsonschema.exceptions import ValidationError

from tools.artifact_lint import identity_and_authz as agent_session_content
from tools.artifact_lint.collaboration_and_mls import ARTIFACTS, verify_detached
from tools.generators.generate_reaction_current_fixture import sign_snapshot, typed_id
from tools.generators.regenerate_detached_object_signature_kat import KEY_A_SEED, make_signature, public_key

H, G = "ak:did_core:web:home.example", "ak:did_core:web:station.example"
AGENT = {"principal_id": "ak:did_core:web:agent.example", "station_id": H}
CONTROLLER = {"principal_id": "ak:did_core:web:controller.example", "station_id": H}
REALM = typed_id("realm", {"fixture": "realm"})
SIDECAR = typed_id("event", {"fixture": "sidecar_create"}).replace("ak:event:", "ak:realm:")
G_VM = "did:web:station.example#notary-fixture"
PARENT = {"kind": "realm", "realm_id": REALM}
STREAM = {"kind": "realm", "realm_id": SIDECAR}


def coordinate(label, position):
    return {"event_id": typed_id("event", {"fixture": label}),
            "commit_id": typed_id("stream_commit", {"fixture": label}),
            "stream_ref": PARENT, "stream_position": position}


JOIN, CREATE = coordinate("current_agent_join", 6), coordinate("sidecar_create", 8)
REQUEST = {"request_id": "ak:request:01964137-0000-7000-8000-000000000001", "realm_id": REALM,
           "member_account_id": AGENT, "membership_commit_id": JOIN["commit_id"]}


def sign_basis(value):
    value = sign_snapshot(value)
    del value["signature"]
    value["signature"], _ = make_signature("ak.realm_snapshot_signature.v1", manifest_of(value), G_VM, KEY_A_SEED)
    return value


def signed_basis():
    """An independently established G cut expressed in existing fields only."""
    anchor = typed_id("stream_commit", {"fixture": "accepted_project_head"})
    row = {"selector": {"kind": "member_state", "actor_id": {"kind": "account", "account_id": AGENT}},
           "revision": {key: JOIN[key] for key in ("commit_id","stream_position")},
           "value": {"membership": "join"}}
    return sign_basis({"realm_id": REALM, "governance_generation": "0",
        "visible_stream_heads": [{"stream_ref": PARENT, "stream_position": 8, "commit_id": anchor}],
        "current_state_entries": [row], "retention_and_history_floor": {"history_access": "since_join",
            "stream_floors": [{"stream_ref": PARENT, "oldest_position": 6}]},
        "created_at": "2026-11-18T00:00:00.000Z"})


def bound_floor(snapshot, request, current_join):
    """Check signed carrier bindings; never determine current read permission."""
    schema_validator(ARTIFACTS / "schemas/realm-join-intake.schema.json", "#/$defs/peer_bootstrap_request_body").validate(request)
    validate_checkpoint(snapshot, lambda ptr: schema_validator(ARTIFACTS / "schemas/realm-state-snapshot.schema.json", ptr))
    if snapshot["signature"]["verification_method"].split("#")[0] != "did:" + G.removeprefix("ak:did_core:"):
        raise ValueError("fixture G signing method")
    verify_detached(manifest_of(snapshot), "signature", public_key(KEY_A_SEED), "ak.realm_snapshot_signature.v1")
    unsigned = {k: v for k, v in manifest_of(snapshot).items() if k not in ("snapshot_id", "signature")}
    if (snapshot["snapshot_id"] != typed_id("realm_snapshot", unsigned)
            or snapshot["realm_id"] != request["realm_id"] or snapshot["governance_generation"] != "0"
            or current_join["commit_id"] != request["membership_commit_id"]
            or current_join["stream_ref"] != PARENT):
        raise ValueError("exact signed Account, join, target or tenure")
    member = {"kind": "member_state", "actor_id": {"kind": "account", "account_id": request["member_account_id"]}}
    matching = [r for r in snapshot["current_state_entries"] if r["selector"] == member]
    if (len(matching) != 1 or matching[0]["value"]["membership"] != "join"
            or matching[0]["revision"] != {k: current_join[k] for k in ("commit_id", "stream_position")}):
        raise ValueError("complete current membership dependency")
    target = current_join["stream_ref"]
    heads = [h for h in snapshot["visible_stream_heads"] if h["stream_ref"] == target]
    floors = [f for f in snapshot["retention_and_history_floor"]["stream_floors"] if f["stream_ref"] == target]
    if (len(heads) != 1 or len(floors) != 1 or heads[0]["stream_position"] < current_join["stream_position"]
            or (heads[0]["stream_position"] == current_join["stream_position"] and heads[0]["commit_id"] != current_join["commit_id"])
            or not 0 <= floors[0]["oldest_position"] <= heads[0]["stream_position"]):
        raise ValueError("same signed target head and floor")
    return floors[0]["oldest_position"]


class ProjectHistoryFloorSourceTest(unittest.TestCase):
    def test_distinct_stations_use_existing_signed_account_join_stream_and_floor(self):
        self.assertNotEqual(H, G)
        self.assertEqual(bound_floor(signed_basis(), REQUEST, JOIN), 6)

    def test_same_agent_rejoin_rejects_old_signed_basis(self):
        joined = coordinate("new_agent_join", 9)
        with self.assertRaises(ValueError):
            bound_floor(signed_basis(), REQUEST | {"membership_commit_id": joined["commit_id"]}, joined)

    def test_resigned_wrong_agent_stream_tenure_or_incomplete_membership_rejected(self):
        for change in (lambda q: q["current_state_entries"][0]["selector"]["actor_id"].update(account_id=CONTROLLER),
                       lambda q: q["visible_stream_heads"][0].update(stream_ref=STREAM),
                       lambda q: q.update(governance_generation="1"),
                       lambda q: q["current_state_entries"].pop(0),
                       lambda q: q["retention_and_history_floor"]["stream_floors"][0].update(oldest_position=9)):
            q = signed_basis()
            change(q)
            with self.assertRaises((ValueError, ValidationError)):
                bound_floor(sign_basis(q), REQUEST, JOIN)

    def test_floor_tampering_fails_the_existing_signature_verifier(self):
        from cryptography.exceptions import InvalidSignature
        q = signed_basis()
        q["retention_and_history_floor"]["stream_floors"][0]["oldest_position"] = 0
        with self.assertRaises((ValueError, InvalidSignature)):
            bound_floor(q, REQUEST, JOIN)

    def test_floor_is_not_pending_payload_authority_or_a_handshake_prerequisite(self):
        fixture = json.loads((ARTIFACTS / "fixtures/agent-vectors-fixture.json").read_text())["session_content_authority_contract"]
        for name, expected in (("bootstrap_desired_not_yet_effective", "allow"), ("desired_cannot_read_payload", "deny")):
            case = next(row for row in fixture["cases"] if row["case_id"] == name)
            inputs = copy.deepcopy(fixture["defaults"] | case["input"])
            self.assertNotIn("history_floor", inputs)
            self.assertEqual(agent_session_content.agent_session_content_decide(inputs), expected)
            inputs["history_floor"] = bound_floor(signed_basis(), REQUEST, JOIN)
            self.assertEqual(agent_session_content.agent_session_content_decide(inputs), expected)


class PersonalSidecarSnapshotSchemaTest(unittest.TestCase):
    def test_create_reference_and_interval_inventory(self):
        snapshot = signed_basis()
        snapshot["visible_stream_heads"][0]["stream_ref"] = STREAM
        floor = snapshot["retention_and_history_floor"]["stream_floors"][0]
        floor["stream_ref"] = STREAM
        snapshot["realm_id"] = SIDECAR
        snapshot["current_state_entries"] = [{
            "selector": {"kind": "sidecar", "realm_id": SIDECAR},
            "revision": {"commit_id": CREATE["commit_id"], "stream_position": 0},
            "value": {
                      "source_realm_id": typed_id("realm", {"fixture": "source_project"}),
                      "controller_account_id": CONTROLLER, "state": "active",
                      "created_at": snapshot["created_at"]},
        }]
        for account, first_position in ((AGENT, 6), (CONTROLLER, 0)):
            with self.subTest(account=account):
                floor["oldest_position"] = first_position
                validate_checkpoint(sign_basis(copy.deepcopy(snapshot)), lambda ptr: schema_validator(ARTIFACTS / "schemas/realm-state-snapshot.schema.json", ptr))


def content_exchange():
    request = dict(REQUEST)
    request["content_intent"] = {
        "controller_account_id": CONTROLLER,
        "controller_membership_commit_id": CREATE["commit_id"],
        "agent_key_authorization_event_id": CREATE["event_id"],
        "action": "ak.object.read_content",
        "effective_scope": PARENT,
        "request_digest": "sha256:" + "a" * 64,
    }
    response = {
        "request_id": request["request_id"], "content_intent": request["content_intent"],
        "membership_commit_id": JOIN["commit_id"],
        "scope_details": {
            "controller_principal_id": CONTROLLER["principal_id"],
            "agent_key_authorization_event_id": CREATE["event_id"],
            "realm_ids": [REALM], "strand_ids": [],
            "resources": {"realm_ids": [REALM], "strand_ids": []},
            "constraints": {"allowed_tracks": [], "allowed_data_labels": [], "allowed_endpoints": []},
            "capability_grant_ids": [], "policy_refs": [],
        },
    }
    return request, response


class OwnedAgentWireTest(unittest.TestCase):
    def test_all_realms_bind_backup_strategy_at_genesis(self):
        validator = schema_validator(ARTIFACTS / "schemas/mls-roster-authority.schema.json", "#/$defs/roster_manifest")
        fixture = json.loads((ARTIFACTS / "fixtures/mls-roster-client-roles-fixture.json").read_text(encoding="utf-8"))
        def manifest(tree):
            if isinstance(tree, dict):
                if "manifest" in tree:
                    yield tree["manifest"]
                for value in tree.values():
                    yield from manifest(value)
            elif isinstance(tree, list):
                for value in tree:
                    yield from manifest(value)
        example = next(manifest(fixture["schema_validation_cases"]))
        normal = dict(example, effective_scope=PARENT)
        private = dict(example, effective_scope=dict(STREAM))
        private.pop("realm_id", None)
        strategy = {"sidecar_backup_strategy": "ak.encryption_backup.epoch_content_roots.v1"}
        validator.validate(normal)
        self.assertFalse(validator.is_valid({**private, **strategy}))
        self.assertFalse(validator.is_valid({**normal, **strategy}))
        validator.validate(private)
        self.assertFalse(validator.is_valid({**private, "sidecar_backup_strategy": "unknown"}))

    def test_private_view_requires_a_live_mls_context(self):
        schema = json.loads((ARTIFACTS / "schemas/agent-operations.schema.json").read_text(encoding="utf-8"))
        self.assertIn("mls_context", schema["$defs"]["sidecar_view"]["required"])

    def test_owner_replaces_the_complete_agent_permission(self):
        check = schema_validator(ARTIFACTS / "schemas/event-payload.schema.json", "#/$defs/sidecar_permission_set_payload")
        check.validate({"agent_account_id": AGENT, "admission_generation": "1",
                        "controller_join_event_id": CREATE["event_id"], "agent_join_event_id": JOIN["event_id"],
                        "expected_commit_id": None, "reply_allowed": True, "call_initiate_allowed": False,
                        "allowed_call_media": {"audio_enabled": False, "video_enabled": False, "screen_share_enabled": False},
                        "recording_allowed": False, "transcription_allowed": False})

    def test_session_source_and_history_are_exclusive(self):
        validator = schema_validator(ARTIFACTS / "schemas/realm-join-intake.schema.json",
                                     "#/$defs/peer_bootstrap_request_body")
        request, single = content_exchange()
        validator.validate(request)
        self.assertFalse(validator.is_valid({**request, "unknown_selector": STREAM}))
        for member in request["content_intent"]:
            partial = copy.deepcopy(request)
            del partial["content_intent"][member]
            self.assertFalse(validator.is_valid(partial), member)

        response = schema_validator(ARTIFACTS / "schemas/realm-join-intake.schema.json",
                                    "#/$defs/peer_bootstrap_response_body")
        response.validate(single)
        from tools.generators.regenerate_agent_authority_evidence_fixture import CONTROLLER

        entry = CONTROLLER["endpoint"]
        self.assertFalse(validator.is_valid(dict(request, known_endpoint_bundle_refs=[entry["endpoint_bundle_ref"]])))
        self.assertFalse(response.is_valid(dict(single, endpoint_auth_bundles=[entry])))
        self.assertFalse(response.is_valid({**single, "visible_stream_heads": []}))

        scan = schema_validator(ARTIFACTS / "schemas/authority-commit-operations.schema.json",
                                "#/$defs/peer_stream_scan_request_body")
        page = {"stream_ref": PARENT, "after_position": None, "limit": 1}
        scan.validate(page)
        delivery = {k: v for k, v in request.items() if k != "realm_id"}
        delivery.update(session_grant_id="ak:session_grant:01964137-0000-7000-8000-000000000001", scan=page)
        scan.validate(delivery)
        self.assertFalse(scan.is_valid({**page, "content_intent": request["content_intent"]}))

    def test_project_authorities_cannot_request_personal_material(self):
        request, response = content_exchange()
        schema = ARTIFACTS / "schemas/realm-join-intake.schema.json"
        for branch, body in (("request", request), ("response", response)):
            validator = schema_validator(schema, f"#/$defs/peer_bootstrap_{branch}_body")
            validator.validate(body)
            def project_admits(value):
                return (validator.is_valid(value)
                        and value["content_intent"]["effective_scope"] == PARENT
                        and value["realm_id"] == PARENT["realm_id"])
            for overrides in ({"effective_scope": dict(STREAM)}, {"backup_root_context": {}}):
                self.assertFalse(project_admits(dict(body, content_intent=dict(body["content_intent"], **overrides))))
        schema_validator(schema, "#/$defs/peer_bootstrap_request_body").validate(REQUEST)

    def test_first_writer_sidecar_packet_is_single_root_and_agent_signed(self):
        packet = json.loads((ARTIFACTS / "fixtures/content-history-fixture.json").read_text("utf-8"))["root_backup"]["envelope"]
        del packet["source_commit_ref"]
        packet["actor_id"] = {"kind": "account", "account_id": CONTROLLER}
        proof = packet["signature_proof"]
        del proof["device_id"], proof["device_authorize_event_id"]
        proof["agent_authorization_event_id"] = JOIN["event_id"]
        item = packet["contents"][0]
        item["root_context"]["effective_scope"] = {"kind": "realm", "realm_id": SIDECAR}
        validator = schema_validator(ARTIFACTS / "schemas/key-backup.schema.json", "#")
        validator.validate(packet)
        self.assertFalse(validator.is_valid({**packet, "contents": [item, item]}))
        self.assertFalse(validator.is_valid({**packet, "expires_at": packet["created_at"]}))
        self.assertFalse(validator.is_valid({**packet, "device_id": "ak:device:01964137-0000-7000-8000-000000000001"}))

    def test_first_writer_preparation_selects_only_one_sidecar(self):
        validator = schema_validator(ARTIFACTS / "schemas/keys-operations.schema.json",
                                     "#/$defs/keys_backups_list_query")
        validator.validate({"realm_id": SIDECAR})
        self.assertFalse(validator.is_valid({"agent_id": AGENT["principal_id"]}))
        for extra in ({"cursor": "other"}, {"limit": 1}, {"agent_id": AGENT["principal_id"]}):
            self.assertFalse(validator.is_valid({"realm_id": SIDECAR, **extra}))

        histories = json.loads((ARTIFACTS / "fixtures/content-history-fixture.json").read_text("utf-8"))
        envelope = histories["root_backup"]["envelope"]
        backups = json.loads((ARTIFACTS / "fixtures/key-backup-fixture.json").read_text("utf-8"))
        policy = next(case["instance"] for case in backups["schema_validation_cases"]
                      if case["name"] == "recovery_policy_recovery_unlock_distinct_signing_and_hpke_keys_valid")
        context = dict(envelope["contents"][0]["root_context"],
                       effective_scope={"kind": "realm", "realm_id": SIDECAR})
        prepared = {
            "realm_id": SIDECAR, "root_context": context, "series_id": envelope["series_id"],
            "series_sequence": 0, "recovery_policy_ref": envelope["recovery_policy_ref"],
            "backup_hpke": policy["methods"][0]["keys"][0]["backup_hpke"],
        }
        response = schema_validator(ARTIFACTS / "schemas/keys-operations.schema.json",
                                    "#/$defs/keys_backups_list_response_body")
        response.validate(prepared)
        self.assertFalse(response.is_valid({**prepared, "provision_event": {}}))
        self.assertFalse(response.is_valid({**prepared, "custody_authorization_ref": CREATE["event_id"]}))

        previous = {"supersedes_id": envelope["backup_id"], "supersedes_digest": "sha256:" + "a" * 64}
        self.assertFalse(response.is_valid({**prepared, **previous}))
        self.assertFalse(response.is_valid({**prepared, "series_sequence": 1}))
        response.validate({**prepared, "series_sequence": 1, **previous})
        self.assertFalse(response.is_valid({**prepared, "backups": []}))


# --- Suite section: test_snapshot_pages ---
"""Boundary witnesses for manifest paging. Synthetic rows exercise arithmetic only."""
import unittest

from tools.checks import snapshot_pages as s
from tools.generators.lib.reference_json import jcs_bytes


def source(row):
    return {"kind": "realm"}


def row(index, size):
    value = {"selector": {"kind": "pin", "id": index}, "value": ""}
    value["value"] = "a" * (size - len(jcs_bytes(value)))
    return value


def transfer(parts):
    manifest = dict(page_digests=list(map(s.digest, parts)), total_entry_count=str(sum(map(len, parts))))
    packets = [dict(page_index=i, entries=entries) for i, entries in enumerate(parts)]
    for packet in packets[:-1]:
        packet["next_cursor"] = "opaque"
    return manifest, packets


class SnapshotPages(unittest.TestCase):
    def test_page_from_other_snapshot(self):
        manifest, packets = transfer([[row(1, 100)]])
        manifest["snapshot_id"] = "first"
        packets[0]["snapshot_id"] = "second"
        with self.assertRaisesRegex(ValueError, "snapshot identity"):
            s.verify(manifest, packets, source)

    def test_sidecar_call_charges(self):
        before = s.charged_weight(30, 0, private=True)
        live = s.charged_weight(30, 1, private=True)
        ended = s.charged_weight(30 + 500, 0, private=True)
        self.assertEqual(live - before, 9_428_579)
        self.assertEqual(live - ended, 9_428_579 - 500)
        self.assertEqual(s.charged_weight(0, 16, private=True), 150_857_264)
        with self.assertRaises(ValueError):
            s.charged_weight(0, 17, private=True)

    def test_capacity(self):
        self.assertTrue(s.admitted(0, s.NORMAL))
        self.assertFalse(s.admitted(s.NORMAL, s.NORMAL + 1))
        self.assertTrue(s.admitted(s.NORMAL, s.MAXIMUM, safety=True))
        self.assertTrue(s.admitted(s.MAXIMUM, s.MAXIMUM))
        self.assertFalse(s.admitted(s.MAXIMUM, s.MAXIMUM + 1, safety=True))
        self.assertEqual(s.charged_weight(0, 16) - s.charged_weight(0, 0), 150_857_264)
        self.assertEqual(s.charged_weight(1, 0, private=True), 1)
        with self.assertRaises(ValueError):
            s.charged_weight(0, 17)
        self.assertLessEqual(350_000 + 1000 * 3823 + 4500, s.CALL_ROW)

    def test_maximal_page(self):
        rows = [row(i, s.ROW - 1) for i in range(3)] + [row(3, s.ROW - 2), row(4, 100)]
        parts = list(s.pages(rows, source))
        self.assertEqual(len(jcs_bytes(parts[0])), s.PAGE)
        self.assertEqual(list(map(len, parts)), [4, 1])
        manifest, packets = transfer(parts)
        s.verify(manifest, packets, source)
        with self.assertRaisesRegex(ValueError, "missing"):
            s.verify(manifest, packets[:1], source)
        packets[-1]["entries"][0]["value"] = "changed"
        with self.assertRaisesRegex(ValueError, "bytes"):
            s.verify(manifest, packets, source)

    def test_empty_and_noncanonical(self):
        s.verify(*transfer(list(s.pages([], source))), source)
        a, b = row(1, 100), row(2, 100)
        for parts in ([[a], [b]], [[a, a]], [[b, a]], [[], []], [[a], []]):
            with self.assertRaises(ValueError):
                s.verify(*transfer(parts), source)
        a["selector"]["kind"] = "message_revision"
        with self.assertRaisesRegex(ValueError, "timeline"):
            s.verify(*transfer([[a]]), source)


class GenesisEndpointDeliveryTests(unittest.TestCase):
    def test_historical_anchor_and_atomic_install(self):
        from copy import deepcopy
        from datetime import datetime, timezone
        import hashlib
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from tools.generators import regenerate_agent_authority_evidence_fixture as ids
        from tools.generators.lib.session_grant_reference import strict_base64url
        from tools.tests.contracts.test_http_admission_and_continuation import EDGE, read, validator

        def parse_ms(ts: str) -> int:
            return int(datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp() * 1000)

        entry = ids.CONTROLLER["endpoint"]
        original = entry["bundle"]
        ref = entry["endpoint_bundle_ref"]
        generation = original["generation_entries"][0]["certificate"]
        actor = dict(kind="account", account_id=original["account_id"])
        method = ids.CONTROLLER_METHOD
        authorized_at = "2026-09-24T00:00:00.000Z"
        genesis_at = "2026-09-24T00:01:07.443Z"
        self.assertLess(parse_ms(authorized_at), parse_ms(genesis_at))
        genesis = read("fixtures/agent-authority-evidence-fixture.json")["cases"][0]["evidence"]["state"]
        template = genesis["pcr_genesis_event"]["payload"]["object"]
        obj = {k: template[k] for k in read("schemas/realm-genesis.schema.json")["required"]}
        obj.update(purpose="collaboration")
        validator("schemas/realm-genesis.schema.json").validate(obj)
        body = dict(kind="ak.realm.create", scope_ref=dict(kind="realm_genesis"), created_at=genesis_at,
                    actor_id=actor, payload=dict(object=obj))
        event = ids.sign_event(body, ids.CONTROLLER_SEED, method, genesis_at)
        authorization = ids.CONTROLLER["authorize_event"]
        authorized = ids.sign_commit(authorization["scope_ref"], 1, None, authorization["event_id"],
                                     authorization["event_id"], authorized_at, ids.STATION_SEED)
        anchor = dict(commit_id=authorized["commit_id"], stream_position=authorized["stream_position"])
        key = dict(public_key_base64url=generation["anchor_signing_key"], governance_generation="0",
                   revision_anchor=anchor, authorization_ref=dict(anchor, event_id=authorization["event_id"],
                                                               stream_ref=authorization["scope_ref"]))
        fact = dict(actor=actor, device_id=ids.CONTROLLER_DEVICE_ID, verification_method=method, key=key,
                    accepted_at=authorized_at, event_id=event["event_id"], endpoint_bundle_ref=ref)
        validator("schemas/authority-commit-operations.schema.json#/$defs/account_device_historical_signer_fact").validate(fact)

        agent_actor = dict(
            kind="account",
            account_id=dict(principal_id=ids.AGENT_CORE, station_id=ids.STATION_CORE),
        )
        agent_body = dict(kind="ak.realm.create", scope_ref=dict(kind="realm_genesis"), created_at=genesis_at,
                          actor_id=agent_actor, payload=dict(object=obj))
        agent_event = ids.sign_event(agent_body, ids.AGENT_RUNTIME_SEED, ids.AGENT_METHOD, genesis_at)
        agent_fact = dict(
            kind="agent_runtime",
            event_id=agent_event["event_id"],
            actor_id=agent_actor,
            verification_method=ids.AGENT_METHOD,
            public_key_base64url=ids.pub_b64u(ids.AGENT_RUNTIME_SEED),
            authorization_event_id=authorization["event_id"],
            accepted_at=genesis_at,
            endpoint_bundle_ref=ref,
        )
        validator("schemas/authority-commit-operations.schema.json#/$defs/agent_runtime_historical_signer_fact").validate(agent_fact)

        dictionary = validator("schemas/endpoint-auth-bundle.schema.json#/$defs/dictionary")
        dictionary.validate([entry])

        def deliver(frozen, known, available):
            if known != sorted(set(known)) or len(known) > 64:
                raise ValueError("schema_violation")
            target = frozen.get("endpoint_bundle_ref")
            if not target:
                return []
            if target not in available:
                raise LookupError("revision_unavailable")
            stored = available[target]
            digest = hashlib.sha256(ids.jcs(stored["bundle"])).digest()
            if (target != stored["endpoint_bundle_ref"]
                    or target != "ak:endpoint_bundle:" + ids.b64u(bytes([1]) + digest)):
                raise LookupError("revision_unavailable")
            return [] if target in known else [deepcopy(stored)]

        self.assertFalse(deliver({}, [], {ref: entry}))
        foreign = "ak:endpoint_bundle:" + ids.b64u(bytes([1]) + bytes(32))
        self.assertEqual(deliver(fact, [foreign], {ref: entry}), [entry])
        with self.assertRaisesRegex(ValueError, "schema_violation"):
            deliver(fact, sorted([ref, foreign], reverse=True), {ref: entry})
        with self.assertRaisesRegex(LookupError, "revision_unavailable"):
            deliver(fact, [], {ref: dict(entry, bundle={})})
        with self.assertRaisesRegex(LookupError, "revision_unavailable"):
            deliver(fact, [ref], {})

        def verify_bundle_at_cut(bundle, cut_ts: str, pinned_generations) -> bool:
            cut_ms = parse_ms(cut_ts)
            entries = bundle["generation_entries"]
            if not entries:
                return False
            # Common-prefix check against any already-pinned generation chain (older historical prefix or extension).
            common = min(len(entries), len(pinned_generations))
            if common == 0 or entries[:common] != pinned_generations[:common]:
                return False
            cert = entries[0]["certificate"]
            if parse_ms(cert["issued_at"]) > cut_ms:
                return False
            policy = cert["initial_recovery_policy"]
            if parse_ms(policy["not_before"]) > cut_ms:
                return False
            if policy["expires_at"] is not None and cut_ms >= parse_ms(policy["expires_at"]):
                return False
            return True

        def install(state, known, entries, source, commitment, signed, expected_body, commit_at, floor, pinned_generations,
                    *, same_station=True):
            if (ids.sha256_jcs(source) != commitment
                    or {k: v for k, v in signed.items() if k not in ("event_id", "producer_proof")} != expected_body
                    or signed["event_id"] != source["event_id"]
                    or source["event_id"] != ids.make_event_id(expected_body)
                    or floor != state["opening"]):
                return "reject"
            reference = source["endpoint_bundle_ref"]
            if len(entries) != int(reference not in known):
                return "reject"
            selected = entries[0] if entries else state["cache"].get(reference)
            if not selected or selected["endpoint_bundle_ref"] != reference or len(ids.jcs(selected)) > 262144:
                return "reject"
            bundle = selected["bundle"]
            digest = hashlib.sha256(ids.jcs(bundle)).digest()
            if reference != "ak:endpoint_bundle:" + ids.b64u(bytes([1]) + digest):
                return "reject"
            if bundle["did_webvh_control_proof"] != original["did_webvh_control_proof"]:
                return "reject"

            if source.get("kind") == "agent_runtime":
                if (source["actor_id"] != expected_body["actor_id"]
                        or source["verification_method"] != signed["producer_proof"]["verification_method"]
                        or source["accepted_at"] != commit_at):
                    return "reject"
                if (bundle["account_id"] != original["account_id"]
                        or not verify_bundle_at_cut(bundle, commit_at, pinned_generations)):
                    return "reject"
                public = Ed25519PublicKey.from_public_bytes(strict_base64url(source["public_key_base64url"], 32))
            else:
                if (source["actor"] != expected_body["actor_id"]
                        or source["verification_method"] != signed["producer_proof"]["verification_method"]
                        or bundle["account_id"] != source["actor"]["account_id"]):
                    return "reject"
                accepted_ms = parse_ms(source["accepted_at"])
                commit_ms = parse_ms(commit_at)
                if same_station:
                    if accepted_ms > commit_ms:
                        return "reject"
                elif accepted_ms - commit_ms > 30_000:
                    return "reject"
                # Dual-cut check: VerifyUserAuthBundle at F.accepted_at AND certificate validity at genesis_commit.committed_at.
                if (not verify_bundle_at_cut(bundle, source["accepted_at"], pinned_generations)
                        or not verify_bundle_at_cut(bundle, commit_at, pinned_generations)):
                    return "reject"
                cert = bundle["generation_entries"][0]["certificate"]
                if (cert["anchor_signing_key"] != source["key"]["public_key_base64url"]
                        or cert["anchor_device_id"] != source["device_id"]):
                    return "reject"
                public = Ed25519PublicKey.from_public_bytes(strict_base64url(cert["anchor_signing_key"], 32))
                pop = {k: v for k, v in cert.items() if k not in {"authority_proof", "anchor_device_pop_signature"}}
                try:
                    public.verify(strict_base64url(cert["anchor_device_pop_signature"], 64),
                                  b"ak.endpoint_auth.generation_anchor_pop.v1\n" + ids.jcs(pop))
                except InvalidSignature:
                    return "reject"

            proof = dict(context="ak.event_proof.v1", actor_id=expected_body["actor_id"],
                         event_digest=ids.sha256_jcs(expected_body),
                         verification_method=signed["producer_proof"]["verification_method"],
                         created_at=expected_body["created_at"])
            try:
                public.verify(strict_base64url(signed["producer_proof"]["signature"], 64),
                              b"ak.event_proof.v1\n" + ids.jcs(proof))
            except InvalidSignature:
                return "reject"
            merged_cache = dict(state["cache"])
            merged_cache[reference] = selected
            state.update(cache=merged_cache, event=signed, fact=source, floor=floor, pending=False)
            return "installed"

        state = dict(cache={}, pending=True, opening=42)
        self.assertEqual(install(state, [], [entry], fact, "sha256:" + "0" * 64, event, body, genesis_at, 42,
                                 original["generation_entries"]), "reject")
        self.assertEqual(state, dict(cache={}, pending=True, opening=42))

        newer_generation_chain = deepcopy(original["generation_entries"]) + [
            dict(certificate=dict(deepcopy(generation), device_generation=2), policy_updates=[])
        ]
        newer_bundle = deepcopy(original)
        newer_bundle["generation_entries"] = newer_generation_chain
        newer_ref = "ak:endpoint_bundle:" + ids.b64u(bytes([1]) + hashlib.sha256(ids.jcs(newer_bundle)).digest())
        newer_entry = dict(endpoint_bundle_ref=newer_ref, bundle=newer_bundle)

        for case in EDGE["genesis_endpoint_delivery"]:
            mutation = case["mutation"]
            with self.subTest(case=case):
                known = [ref] if case["cache"] else []
                initial_cache = {}
                if known and mutation != "lost":
                    initial_cache[ref] = entry
                if mutation == "newer_generation_already_pinned":
                    initial_cache[newer_ref] = newer_entry
                state = dict(cache=initial_cache, pending=True, opening=42,
                             revoked=mutation == "revoked_later",
                             generation=2 if mutation in ("generation_advanced", "newer_generation_already_pinned") else 1)
                before = deepcopy(state)
                if mutation in ("agent_runtime_valid", "agent_runtime_time_mismatch"):
                    source, signed, expected_body = deepcopy(agent_fact), deepcopy(agent_event), deepcopy(agent_body)
                    if mutation == "agent_runtime_time_mismatch":
                        source["accepted_at"] = authorized_at
                else:
                    source, signed, expected_body = deepcopy(fact), deepcopy(event), deepcopy(body)
                same_station = True
                available_entry = deepcopy(entry)
                if mutation == "fact_after_same_station_genesis":
                    source["accepted_at"] = "2026-09-24T00:01:15.000Z"
                elif mutation == "cross_station_direct_founding_within_skew":
                    same_station = False
                    source["accepted_at"] = "2026-09-24T00:01:22.000Z"
                elif mutation == "cross_station_direct_founding_beyond_skew":
                    same_station = False
                    source["accepted_at"] = "2026-09-24T00:01:38.000Z"
                elif mutation in ("expired_before_genesis_commit", "inactive_at_authorization_cut"):
                    mutated_bundle = deepcopy(original)
                    policy = mutated_bundle["generation_entries"][0]["certificate"]["initial_recovery_policy"]
                    if mutation == "expired_before_genesis_commit":
                        policy["expires_at"] = "2026-09-24T00:00:30.000Z"
                    else:
                        policy["not_before"] = "2026-09-24T00:00:10.000Z"
                    mutated_ref = "ak:endpoint_bundle:" + ids.b64u(
                        bytes([1]) + hashlib.sha256(ids.jcs(mutated_bundle)).digest()
                    )
                    available_entry = dict(endpoint_bundle_ref=mutated_ref, bundle=mutated_bundle)
                    source["endpoint_bundle_ref"] = mutated_ref
                active_ref = source["endpoint_bundle_ref"]
                try:
                    entries = deliver(source, known, {} if mutation == "unavailable" else {active_ref: available_entry})
                except LookupError as exc:
                    result = str(exc)
                else:
                    if mutation == "extra":
                        entries.append(available_entry)
                    elif mutation == "missing":
                        entries.clear()
                    elif mutation == "foreign":
                        entries[0]["endpoint_bundle_ref"] = "foreign"
                    elif mutation == "different_bytes":
                        entries[0]["bundle"]["generation_entries"][0]["certificate"]["device_generation"] = "7"
                    elif mutation == "bad_proof":
                        signed["producer_proof"]["signature"] = ids.b64u(bytes(64))
                    elif mutation == "wrong_key":
                        source["key"]["public_key_base64url"] = ids.b64u(bytes(32))
                    if mutation == "equivocation":
                        pinned = []
                    elif mutation == "newer_generation_already_pinned":
                        pinned = newer_generation_chain
                    else:
                        pinned = available_entry["bundle"]["generation_entries"]
                    result = install(state, known, entries, source, ids.sha256_jcs(source), signed, expected_body,
                                     genesis_at, 41 if mutation == "wrong_floor" else 42, pinned,
                                     same_station=same_station)
                self.assertEqual(result, case["result"])
                if result != "installed":
                    self.assertEqual(state, before)
                else:
                    expected_cache = dict(before["cache"])
                    expected_cache[active_ref] = available_entry
                    self.assertEqual((state["floor"], state["cache"], state["pending"]), (42, expected_cache, False))
                    self.assertEqual((state["revoked"], state["generation"]), (before["revoked"], before["generation"]))

    def test_signed_erasure_snapshot_pages(self):
        from copy import deepcopy
        from tools.tests.contracts import erasure_snapshot as s

        record = s.status_record()
        home = s.HomeIndex(record)
        self.assertEqual(s.DOMAIN, (s.VECTOR["proof_context"] + "\n").encode())
        self.assertEqual(s.MAX_RESPONSE_BYTES, 8_388_608)
        self.assertFalse(home.register(dict(home.account, station_id=s.ORIGIN), "unrelated"))
        peers = [f"ak:did_core:web:peer{i:05d}.example" for i in range(s.VECTOR["peer_count"])]
        for i, peer in enumerate(reversed(peers)):
            home.register(home.account, peer, ["blob_store"] if i == 0 else [])
        sealed = home.seal_internal(record)
        before = s.wire(sealed)
        home = deepcopy(home)
        self.assertFalse(home.register(home.account, "late"))
        self.assertEqual(s.wire(home.seal_internal(record)), before)
        self.assertEqual(set(home.outbox), set(peers))
        self.assertEqual(set(home.outbox.values()), {s.wire(record)})

        application = dict(
            account_id=home.account,
            request_id="ak:request:01970e58-0004-7000-8000-000000000001",
            recorded_at=record["issued_at"],
            retention_expires_at="2027-01-01T00:00:00.000Z",
        )
        issuers = sorted({s.HOME, s.ORIGIN, *peers})
        active_peer = peers[-1]
        receipts = [
            s.signed_result(
                record,
                issuer,
                ["blob_store"] if issuer in {s.HOME, s.ORIGIN, active_peer} else [],
                number=idx + 1,
            )
            for idx, issuer in enumerate(issuers)
        ]
        # Force deterministic multi-page 2D packing across peers-only, transition, and receipts-only pages.
        svc = s.HolderErasureStatusService(application, max_response_bytes=16_000, cursor_ttl=10)
        tok = svc.issue_token("jkt-holder-1", expires_at=15)
        self.assertEqual(svc.get_status(application["request_id"], "bad", "jkt-holder-1"), (401, "unauthenticated"))
        self.assertEqual(svc.get_status(application["request_id"], tok, "jkt-other"), (401, "unauthenticated"))
        svc.update_state("completed", sealed=sealed, receipts=receipts)

        first = svc.get_status(application["request_id"], tok, "jkt-holder-1", now=0)[1]
        self.assertTrue(first["has_more"])
        self.assertTrue(first["peers"])
        self.assertEqual(first["receipts"], [])

        # Token expires mid-pagination; holder rotates token via recover and continues with the same cursor.
        self.assertEqual(
            svc.get_status(application["request_id"], tok, "jkt-holder-1", cursor=first["next_cursor"], now=16),
            (401, "erasure_status_token_expired"),
        )
        self.assertEqual(svc.recover_token("jkt-other", now=5), (404, "not_found"))
        code, rotated = svc.recover_token("jkt-holder-1", now=5, ttl=50)
        self.assertEqual(code, 200)

        pages = [first]
        cursor = first["next_cursor"]
        while cursor is not None:
            code, page = svc.get_status(application["request_id"], rotated, "jkt-holder-1", cursor=cursor, now=5)
            self.assertEqual(code, 200)
            pages.append(page)
            cursor = page.get("next_cursor")
        self.assertGreaterEqual(len(pages), 4)
        self.assertFalse(s.STATUS.is_valid(dict(pages[-1], next_cursor=first["next_cursor"])))
        self.assertFalse(s.STATUS.is_valid({k: v for k, v in first.items() if k != "next_cursor"}))

        for bad_cursor, now, reason in (
            ("bad", 5, "cursor_invalid"),
            ("ak:cursor:" + ("Z" * 43), 5, "cursor_integrity_invalid"),
            (first["next_cursor"], 10, "cursor_expired"),
        ):
            self.assertEqual(
                svc.get_status(application["request_id"], rotated, "jkt-holder-1", cursor=bad_cursor, now=now),
                (s.VECTOR["cursor_errors"][reason], reason),
            )
        self.assertEqual(svc.recover_token("jkt-holder-1", now=100), (404, "not_found"))
        long_lived = svc.issue_token("jkt-holder-1", expires_at=120)
        self.assertEqual(svc.get_status(application["request_id"], long_lived, "jkt-holder-1", now=100), (404, "not_found"))

        keys = s.history(s.ORIGIN, s.HOME, *peers)
        self.assertTrue(s.offline_complete(pages, s.ORIGIN, keys))

        for mutation in s.VECTOR["mutations"]:
            mutated = deepcopy(pages)
            if mutation == "missing_page":
                mutated.pop()
            elif mutation == "duplicate_page":
                mutated[1] = mutated[0]
            elif mutation == "swapped_pages":
                mutated[0], mutated[1] = mutated[1], mutated[0]
            elif mutation == "substitution":
                mutated[0]["peers"][0]["service_id"] = "ak:did_core:web:substitute.example"
            elif mutation == "mixed_manifests":
                mutated[-1]["affected_peer_manifest"]["total_peer_count"] += 1
            elif mutation == "mixed_receipt_digests":
                mutated[-1]["receipts_digest"] = s.digest(["different-cut"])
            elif mutation == "wrong_record":
                mutated[0]["affected_peer_manifest"]["status_sequence"] += 1
            elif mutation == "changed_signature":
                for p in mutated:
                    p["affected_peer_manifest"]["proof"]["signature"] = s.b64u(bytes(64))
            elif mutation == "changed_lower_bound":
                for p in mutated:
                    for entry in p["peers"]:
                        if entry["mandatory_storage_boundaries"]:
                            entry["mandatory_storage_boundaries"] = []
            elif mutation == "intermediate_only":
                mutated = [mutated[0]]
            else:
                self.fail(mutation)
            with self.subTest(mutation=mutation):
                self.assertFalse(s.offline_complete(mutated, s.ORIGIN, keys))

    def test_page_references_preserve_dynamic_scope_and_error_paths(self):
        from tools.tests.contracts import erasure_snapshot as s

        page_validator = s._page_validator_class()
        for field in ("left", "right"):
            schema = {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": "https://example.org/outer",
                "$dynamicAnchor": "node",
                "required": [field],
                "$defs": {"tree": {
                    "$id": "tree",
                    "$dynamicAnchor": "node",
                    "properties": {"children": {"type": "array", "items": {"$dynamicRef": "#node"}}},
                }},
                "$ref": "tree",
            }
            original = s.Draft202012Validator(schema)
            cached = page_validator(schema)
            for child in ({field: 1}, {}, {field: 2, "children": [{}]}):
                instance = {field: 1, "children": [child, child]}

                def errors(check):
                    return [(list(e.path), list(e.schema_path), e.message) for e in check.iter_errors(instance)]

                self.assertEqual(errors(cached), errors(original))

    def test_erasure_page_uniqueness_matches_draft_for_collisions_and_fallbacks(self):
        from jsonschema import Draft202012Validator
        from tools.tests.contracts import erasure_snapshot as s

        for field in ("service_id", "receipt_id"):
            first = {field: "shared", "data": [1, {"a": False, "b": None}]}
            reordered = {"data": [1.0, {"b": None, "a": False}], field: "shared"}
            different = {field: "shared", "data": [True, {"a": False, "b": None}]}
            other = {**first, field: "other"}
            for items in (
                [first, different, other],
                [first, different, other, reordered],
                [first, {field: "shared", "data": list(reversed(first["data"]))}],
                [first, {}, {}, other],
                [{field: 1}, {field: 1.0}],
                [True, 1, False, 0],
                [first, None, reordered],
                [], [first], None,
            ):
                for enabled in (True, False):
                    schema = {"uniqueItems": enabled}
                    with self.subTest(field=field, items=items, enabled=enabled):
                        expected = Draft202012Validator(schema)
                        actual = s.STATUS.evolve(schema=schema)
                        self.assertEqual(
                            [e.message for e in actual.iter_errors(items)],
                            [e.message for e in expected.iter_errors(items)],
                        )

    def test_erasure_page_compares_only_items_sharing_an_id(self):
        from unittest.mock import patch
        from jsonschema import Draft202012Validator
        from tools.tests.contracts import erasure_snapshot as s

        standard = Draft202012Validator.VALIDATORS["uniqueItems"]
        compared = []

        def record_groups(validator, enabled, items, schema):
            compared.append(items)
            yield from standard(validator, enabled, items, schema)

        page = s.STATUS.evolve(schema={"uniqueItems": True})
        for field in ("service_id", "receipt_id"):
            rows = [{field: str(i), "data": 0} for i in range(128)]
            rows.append({field: "0", "data": 1})
            compared.clear()
            with patch.dict(Draft202012Validator.VALIDATORS, uniqueItems=record_groups):
                page.validate(rows)
            self.assertEqual(compared, [[rows[0], rows[-1]]])

    def test_holder_erasure_response_budget_boundaries_and_large_fanout(self):
        from tools.tests.contracts import erasure_snapshot as s

        record = s.status_record()
        application = dict(
            account_id=record["account_id"],
            request_id="ak:request:01970e58-0004-7000-8000-000000000002",
            recorded_at=record["issued_at"],
            retention_expires_at="2027-01-01T00:00:00.000Z",
        )
        home = s.HomeIndex(record)
        peer_a = "ak:did_core:web:alpha.example"
        peer_b = "ak:did_core:web:beta.example"
        home.register(home.account, peer_a, ["blob_store", "search_index"])
        home.register(home.account, peer_b, [])
        sealed = home.seal_internal(record)
        hold = s.signed_result(
            record, peer_a, ["blob_store", "search_index"], boundary="blob_store",
            outcome="blocked_by_legal_hold", number=1, legal_hold_ref="hold-01",
        )
        release = s.signed_result(
            record, peer_a, ["blob_store", "search_index"], boundary="blob_store",
            outcome="completed", number=2, supersedes=hold["receipt_id"],
        )
        idx_receipt = s.signed_result(
            record, peer_a, ["blob_store", "search_index"], boundary="search_index", number=3
        )
        receipts = [
            s.signed_result(record, s.HOME, ["account_private_store"], number=4),
            s.signed_result(record, s.ORIGIN, ["account_private_store"], number=5),
            hold,
            release,
            idx_receipt,
            s.signed_result(record, peer_b, [], number=6),
        ]
        probe_svc = s.HolderErasureStatusService(application)
        tok = probe_svc.issue_token("jkt-holder-1", expires_at=50)
        probe_svc.update_state("completed", sealed=sealed, receipts=receipts)
        single_page = probe_svc.get_status(application["request_id"], tok, "jkt-holder-1")[1]
        exact_bytes = len(s.wire(single_page))
        self.assertFalse(single_page["has_more"])
        self.assertNotIn(hold["receipt_id"], {r["receipt_id"] for r in single_page["receipts"]})
        self.assertIn(release["receipt_id"], {r["receipt_id"] for r in single_page["receipts"]})

        # Exact byte-budget fit stays single-page; reducing budget by 1 byte splits deterministically.
        exact_svc = s.HolderErasureStatusService(application, max_response_bytes=exact_bytes)
        tok_exact = exact_svc.issue_token("jkt-holder-1", expires_at=50)
        exact_svc.update_state("completed", sealed=sealed, receipts=receipts)
        p_exact = exact_svc.get_status(application["request_id"], tok_exact, "jkt-holder-1")[1]
        self.assertEqual((len(s.wire(p_exact)), p_exact["has_more"]), (exact_bytes, False))

        plus_one_svc = s.HolderErasureStatusService(application, max_response_bytes=exact_bytes - 1)
        tok_split = plus_one_svc.issue_token("jkt-holder-1", expires_at=50)
        plus_one_svc.update_state("completed", sealed=sealed, receipts=receipts)
        split_pages = []
        cur = None
        while True:
            _, pg = plus_one_svc.get_status(application["request_id"], tok_split, "jkt-holder-1", cursor=cur)
            self.assertLessEqual(len(s.wire(pg)), exact_bytes - 1)
            split_pages.append(pg)
            if not pg["has_more"]:
                break
            cur = pg["next_cursor"]
        self.assertGreaterEqual(len(split_pages), 2)
        keys = s.history(s.ORIGIN, s.HOME, peer_a, peer_b)
        self.assertTrue(s.offline_complete(split_pages, s.ORIGIN, keys))

        # Full 8 MiB budget with 14,000 external peers + 14,002 receipts (~10+ MB total) paginates cleanly.
        large_count = s.VECTOR["large_peer_count"]
        large_home = s.HomeIndex(record)
        large_peers = [f"ak:did_core:web:large-peer-{i:05d}.example" for i in range(large_count)]
        for p in large_peers:
            large_home.register(large_home.account, p, [])
        large_sealed = large_home.seal_internal(record)
        template_sig = [dict(verification_method=s.method(s.HOME), signature=s.b64u(bytes(64)))]
        large_receipts = [
            s.signed_result(record, s.HOME, ["account_private_store"], number=1),
            s.signed_result(record, s.ORIGIN, ["account_private_store"], number=2),
        ] + [
            dict(
                schema="ak.schema.erasure_receipt.v1",
                receipt_id=f"ak:receipt:01970e58-0004-7000-8000-{i + 10:012d}",
                trigger=dict(
                    kind="account_status_record",
                    account_status_record_id=record["account_status_record_id"],
                ),
                issuer_id=p,
                subject=dict(kind="principal", subject_ref=record["account_id"]["principal_id"]),
                applicable_storage_boundaries=[],
                outcome="no_applicable_boundaries",
                completed_at=s.NOW,
                proofs=template_sig,
            )
            for i, p in enumerate(large_peers)
        ]
        large_svc = s.HolderErasureStatusService(application, max_response_bytes=s.MAX_RESPONSE_BYTES)
        tok_large = large_svc.issue_token("jkt-holder-1", expires_at=50)
        large_svc.update_state("erasure_pending", sealed=large_sealed, receipts=large_receipts)
        large_pages = []
        cur = None
        total_wire = 0
        while True:
            code, pg = large_svc.get_status(application["request_id"], tok_large, "jkt-holder-1", cursor=cur)
            self.assertEqual(code, 200)
            size = len(s.wire(pg))
            self.assertLessEqual(size, s.MAX_RESPONSE_BYTES)
            total_wire += size
            large_pages.append(pg)
            if not pg["has_more"]:
                break
            cur = pg["next_cursor"]
        self.assertGreater(total_wire, s.MAX_RESPONSE_BYTES)
        self.assertGreaterEqual(len(large_pages), 2)
        assembled = s.assemble_holder_pages(large_pages)
        self.assertEqual(len(assembled["peers"]), large_count)
        self.assertEqual(len(assembled["receipts"]), large_count + 2)

    def test_account_erasure_inflight_and_historical_status_gap_resolution(self):
        from tools.tests.contracts import erasure_snapshot as s

        chain = s.status_chain()
        record = chain[-1]
        home = s.HomeIndex(record)
        peers = {
            kind: f"ak:did_core:web:{kind}.example"
            for kind in s.VECTOR["status_gap_recovery"]["authorized_histories"]
        }
        outsider = "ak:did_core:web:unlisted_outsider.example"
        other_station = "ak:did_core:web:same_principal_other_station.example"

        authority = s.AccountStatusAuthority(chain, retention_until=50)
        authority.grant_relationship(home.account, peers["active_custody"])
        authority.grant_relationship(home.account, peers["departed"])
        authority.revoke_relationship(home.account, peers["departed"])
        other_account = dict(home.account, station_id=other_station)
        authority.grant_relationship(other_account, other_station)

        for kind, service in peers.items():
            home.register(home.account, service, ["blob_store"] if kind == "active_custody" else [])

        # Before erasure sealing, in-flight (lost business packet) and departed peers cannot enumerate status.
        req_from_1 = dict(
            account_authority_id=s.ORIGIN,
            account_id=home.account,
            from_status_sequence=1,
            limit=10,
        )
        for denied in (peers["in_flight"], peers["departed"], peers["route_only"], outsider, other_station):
            self.assertEqual(authority.resolve(denied, req_from_1, now=0), (404, "not_found"))

        sealed = home.seal_internal(record)
        keys = s.history(s.ORIGIN, s.HOME, *peers.values())
        authority.seal_erasure(sealed, keys)

        # Unlisted outsiders, cross-station same-principal services, and post-retention calls stay 404 not_found.
        self.assertEqual(authority.resolve(outsider, req_from_1, now=1), (404, "not_found"))
        self.assertEqual(authority.resolve(other_station, req_from_1, now=1), (404, "not_found"))
        self.assertEqual(authority.resolve(peers["in_flight"], req_from_1, now=50), (404, "not_found"))

        # In-flight peer (genesis gap 1..3) and departed peer (middle gap 2..3) backfill contiguously and converge.
        primary = s.signed_result(record, s.ORIGIN, ["account_private_store"], number=1)
        replicas = {
            "in_flight": s.PeerStatusReplica(peers["in_flight"], home.account, s.ORIGIN, keys, admitted=()),
            "departed": s.PeerStatusReplica(peers["departed"], home.account, s.ORIGIN, keys, admitted=(chain[0],)),
            "route_only": s.PeerStatusReplica(peers["route_only"], home.account, s.ORIGIN, keys, admitted=()),
            "active_custody": s.PeerStatusReplica(
                peers["active_custody"], home.account, s.ORIGIN, keys,
                local_boundaries=("blob_store",), admitted=(chain[0], chain[1]),
            ),
        }
        # Receiving primary ErasureReceipt alone never triggers deletion or empty proof before status chain verification.
        self.assertEqual(replicas["in_flight"].receive_primary_receipt(primary), "accepted_evidence_only")
        self.assertFalse(replicas["in_flight"].fenced or replicas["in_flight"].feedback)

        all_receipts = [
            s.signed_result(record, s.HOME, ["account_private_store"], number=1),
            primary,
        ]
        for kind, replica in replicas.items():
            self.assertEqual(
                replica.receive_status_publication(record, authority, now=5, page_limit=1),
                (200, "converged"),
            )
            self.assertEqual(list(replica.ledger), [1, 2, 3])
            self.assertEqual(replica.deletions, 1 if kind == "active_custody" else 0)
            self.assertEqual(len(replica.feedback), 1)
            expected_outcome = "completed" if kind == "active_custody" else "no_applicable_boundaries"
            self.assertEqual(replica.feedback[0]["outcome"], expected_outcome)
            all_receipts.extend(replica.feedback)

        application = dict(
            account_id=home.account,
            request_id="ak:request:01970e58-0004-7000-8000-000000000003",
            recorded_at=record["issued_at"],
            retention_expires_at="2027-01-01T00:00:00.000Z",
        )
        holder_svc = s.HolderErasureStatusService(application)
        tok = holder_svc.issue_token("jkt-holder-1", expires_at=20)
        holder_svc.update_state("completed", sealed=sealed, receipts=all_receipts)
        code, final_page = holder_svc.get_status(application["request_id"], tok, "jkt-holder-1", now=5)
        self.assertEqual(code, 200)
        self.assertTrue(s.offline_complete([final_page], s.ORIGIN, keys))

    def test_offline_erasure_coverage(self):
        from copy import deepcopy
        from tools.tests.contracts import erasure_snapshot as s

        peer = "ak:did_core:web:remote.example"
        route = "ak:did_core:web:route.example"
        for origin, peers in ((s.ORIGIN, [peer, route]), (s.HOME, [])):
            record = s.status_record(origin)
            home = s.HomeIndex(record)
            for service in peers:
                home.register(home.account, service, ["blob_store"] if service == peer else [])
            sealed = home.seal_internal(record)
            keys = s.history(origin, s.HOME, *peers)
            application = dict(
                account_id=home.account,
                request_id="ak:request:01970e58-0004-7000-8000-000000000001",
                recorded_at=record["issued_at"],
                retention_expires_at="2027-01-01T00:00:00.000Z",
            )
            issuers = sorted({s.HOME, origin, *peers})
            receipts = s.winning_receipts([
                s.signed_result(record, issuer, [] if issuer == route else ["blob_store"])
                for issuer in issuers
            ])
            body = dict(
                application=application,
                erasure_state="completed",
                affected_peer_manifest=sealed["manifest"],
                peers=sealed["peers"],
                total_receipt_count=len(receipts),
                receipts_digest=s.digest(receipts),
                receipts=receipts,
                has_more=False,
            )
            s.STATUS.validate(body)
            for field in ("peers", "receipts"):
                if body[field]:
                    duplicate = dict(reversed(body[field][0].items()))
                    mixed = {**body, field: [*body[field], duplicate]}
                    errors = list(s.STATUS.iter_errors(mixed))
                    self.assertTrue(any(e.validator == "uniqueItems" and list(e.path) == [field] for e in errors))
            self.assertTrue(s.offline_complete(body, origin, keys))
            self.assertFalse(s.offline_complete(body, origin, {}))
            self.assertFalse(s.STATUS.is_valid(dict(body, total_receipt_count=0, receipts=[])))
            self.assertFalse(s.STATUS.is_valid({k: v for k, v in body.items() if k != "affected_peer_manifest"}))
            for state in ("accepted", "withdrawn"):
                self.assertFalse(s.STATUS.is_valid(dict(body, erasure_state=state)))
            for i, issuer in enumerate(issuers):
                for replacement in (
                    [],
                    [s.signed_result(record, issuer, ["blob_store"], outcome="partially_completed")],
                    [s.signed_result(record, issuer, ["blob_store", "search_index"])],
                    [s.signed_result(record, issuer, [], number=2), receipts[i]],
                ):
                    changed = s.winning_receipts(receipts[:i] + replacement + receipts[i + 1:])
                    candidate = dict(
                        body,
                        total_receipt_count=len(changed),
                        receipts_digest=s.digest(changed),
                        receipts=changed,
                    )
                    self.assertFalse(s.offline_complete(candidate, origin, keys))
                if issuer != route:
                    changed = receipts.copy()
                    changed[i] = s.signed_result(record, issuer, [])
                    changed = s.winning_receipts(changed)
                    candidate = dict(
                        body,
                        total_receipt_count=len(changed),
                        receipts_digest=s.digest(changed),
                        receipts=changed,
                    )
                    self.assertFalse(s.offline_complete(candidate, origin, keys))
            changed = deepcopy(body)
            changed["receipts"][0]["proofs"][0]["signature"] = s.b64u(bytes(64))
            changed["receipts_digest"] = s.digest(changed["receipts"])
            self.assertFalse(s.offline_complete(changed, origin, keys))
            if peers:
                changed = deepcopy(body)
                changed["peers"][0]["service_id"] = "ak:did_core:web:other.example"
                self.assertFalse(s.offline_complete(changed, origin, keys))
            else:
                self.assertEqual(sealed["manifest"]["peers_digest"], s.digest([]))
                self.assertEqual((body["peers"], body["has_more"]), ([], False))

    def test_signed_empty_manifest_is_private_evidence(self):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from tools.tests.contracts.test_event_behavior import erasure_receipt, jcs, unb64
        from tools.tests.contracts.test_http_admission_and_continuation import EDGE, read, validator

        fixture = EDGE["erasure_propagation"]["empty_manifest"]
        receipt = fixture["receipt"]
        row = read("fixtures/release-blocking-event-behavior-fixture.json")["cases"]["ak.audit.erasure_receipt"][0]
        shape = validator("schemas/erasure-receipt.schema.json")
        event = validator("schemas/event-payload.schema.json#/$defs/erasure_receipt_payload")
        original = row["payload"]
        shape.validate(receipt)
        event.validate(original)
        self.assertFalse(event.is_valid(receipt))
        self.assertNotEqual(erasure_receipt(row["pre_state"], receipt, row["input"])["decision"], "accept")
        unsigned = {k: v for k, v in receipt.items() if k != "proofs"}
        key = Ed25519PublicKey.from_public_bytes(unb64(fixture["public_key_base64url"]))
        proof = receipt["proofs"][0]
        self.assertEqual(proof["verification_method"], row["pre_state"]["verification_method"])
        signature = unb64(proof["signature"])
        domain = b"ak.erasure_receipt.payload.v1\n"
        key.verify(signature, domain + jcs(unsigned))
        with self.assertRaises(InvalidSignature):
            key.verify(signature, domain + jcs(dict(unsigned, receipt_id=original["receipt_id"])))
        allowed = dict(original, supersedes_receipt_id=original["receipt_id"], legal_hold_ref="sha256:" + "a" * 64)
        self.assertEqual(set(fixture["forbidden"]), {"scope", "erased_classes", "supersedes_receipt_id",
                                                    "legal_hold_ref", "verification_linkage"})
        for field in fixture["forbidden"]:
            for value in (None, [], {}, allowed[field]):
                with self.subTest(field=field, value=value):
                    self.assertFalse(shape.is_valid(dict(receipt, **{field: value})))
        for field in ("scope", "erased_classes"):
            self.assertFalse(shape.is_valid({k: v for k, v in original.items() if k != field}))
        for outcome in ("completed", "partially_completed", "blocked_by_legal_hold"):
            self.assertFalse(shape.is_valid(dict(receipt, outcome=outcome)))
        self.assertFalse(shape.is_valid(dict(original, outcome=receipt["outcome"])))
        self.assertFalse(shape.is_valid(dict(receipt, applicable_storage_boundaries=["search_index"])))

        def lookup(issuer, number, caller, grants=()):
            subject = receipt["subject"]["subject_ref"]
            if ((issuer, number) == (receipt["issuer_id"], receipt["receipt_id"])
                    and (caller in {issuer, "receiver", "verified_origin"} or (subject, "all") in grants)):
                return receipt
            return 404, "not_found"

        pair = receipt["issuer_id"], receipt["receipt_id"]
        for caller in (pair[0], "receiver", "verified_origin"):
            self.assertEqual(lookup(*pair, caller), receipt)
        subject = receipt["subject"]["subject_ref"]
        hidden = lookup("unknown", pair[1], "receiver")
        self.assertEqual(hidden, (404, "not_found"))
        for grants in ((), [(subject, "search_index")], [("other", "all")]):
            self.assertEqual(lookup(*pair, "auditor", grants), hidden)
        self.assertEqual(lookup(*pair, "auditor", [(subject, "all")]), receipt)

    def test_signed_erasure_manifest_and_audit_scope(self):
        import copy
        from tools.tests.contracts.test_event_behavior import erasure_receipt
        from tools.tests.contracts.test_http_admission_and_continuation import read, validator

        cases = read("fixtures/release-blocking-event-behavior-fixture.json")
        row = cases["cases"]["ak.audit.erasure_receipt"][0]
        payload, pre = row["payload"], row["pre_state"]
        shape = validator("schemas/erasure-receipt.schema.json")
        shape.validate(payload)
        for manifest in (None, [], ["blob_store", "blob_store"]):
            self.assertFalse(shape.is_valid(dict(payload, applicable_storage_boundaries=manifest)))
        held = dict(payload, outcome="blocked_by_legal_hold", legal_hold_ref="sha256:" + "a" * 64)
        shape.validate(held)
        self.assertFalse(shape.is_valid(dict(held, supersedes_receipt_id=payload["receipt_id"])))
        self.assertEqual(erasure_receipt(pre, payload, row["input"])["decision"], "accept")
        for updated in (dict(payload, applicable_storage_boundaries=["blob_store", pre["storage_boundary"]]),
                        dict(payload, supersedes_receipt_id=payload["receipt_id"][:-1] + "9")):
            self.assertNotEqual(erasure_receipt(pre, updated, row["input"])["decision"], "accept")

        def audit(receipt, grants):
            if receipt and (receipt["subject"]["subject_ref"], receipt["scope"]["storage_boundary"]) in grants:
                return receipt
            return 404, "not_found"

        grants = {(payload["subject"]["subject_ref"], "search_index")}
        self.assertEqual(audit(payload, grants), audit(None, grants))
        grants.add((payload["subject"]["subject_ref"], pre["storage_boundary"]))
        self.assertEqual(audit(payload, grants), payload)

        with_typed_targets = copy.deepcopy(payload)
        with_typed_targets["scope"]["target_refs"] = [
            "ak:did_core:webvh:z6mkfixture",
            "ak:space:ATB8eFsjx2SsBFehta_0LQT_Gm9Fe3YTrFRzNi9_ve_v",
            "blake3:" + "4" * 64,
        ]
        with_typed_targets["verification_linkage"] = {
            "retained_digests": ["blake3:" + "5" * 64],
            "commit_inclusion": {
                "event_id": payload["trigger"]["event_id"],
                "commit_id": pre["head_commit_id"],
                "stream_ref": row["input"]["stream_ref"],
                "stream_position": 0,
            },
            "redaction_authorization_ref": "ak:account_status_record:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g",
        }
        shape.validate(with_typed_targets)
        for bad_target in ("did:web:alice.example", "did:key:z6Mkfixture"):
            bad = copy.deepcopy(with_typed_targets)
            bad["scope"]["target_refs"] = [bad_target]
            self.assertFalse(shape.is_valid(bad), bad_target)
        for bad_auth in (
            "ak:blob:AVXhtV275ld1GsXBcgORhXkFjGv93zkTVrWlW10MSEqR",
            "ak:device:01964137-0000-7000-8000-000000000001",
            "ak:message:AVXhtV275ld1GsXBcgORhXkFjGv93zkTVrWlW10MSEqR",
            "sha256:" + "a" * 64,
            "did:web:alice.example",
        ):
            bad = copy.deepcopy(with_typed_targets)
            bad["verification_linkage"]["redaction_authorization_ref"] = bad_auth
            self.assertFalse(shape.is_valid(bad), bad_auth)
        for bad_inclusion in (
            {},
            {"commit_ref": payload["trigger"]["event_id"]},
            {"event_id": payload["trigger"]["event_id"], "commit_id": pre["head_commit_id"]},
        ):
            bad = copy.deepcopy(with_typed_targets)
            bad["verification_linkage"]["commit_inclusion"] = bad_inclusion
            self.assertFalse(shape.is_valid(bad), bad_inclusion)
        empty_linkage = copy.deepcopy(with_typed_targets)
        empty_linkage["verification_linkage"] = {}
        self.assertFalse(shape.is_valid(empty_linkage))


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(list(run_cases(json.loads(CONTRACT.read_bytes()), json.loads(SCHEMA.read_bytes())))))
    else:
        unittest.main()
