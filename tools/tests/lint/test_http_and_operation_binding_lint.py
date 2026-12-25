from __future__ import annotations

import sys
import unittest


# --- Suite section: test_conflict_recovery_allowlist_lint ---
"""Check the registered state-write members and projection kinds."""


import copy
import sys
import unittest
from pathlib import Path

TEST_CONFLICT_RECOVERY_ALLOWLIST_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_CONFLICT_RECOVERY_ALLOWLIST_LINT_ROOT))

from tools.artifact_lint import core, proof_context_schemas as gate

TEST_CONFLICT_RECOVERY_ALLOWLIST_LINT_REGISTRY = gate.EVENT_KIND_REGISTRY


class DynamicResetRejectionTest(unittest.TestCase):
    def _run(self, mutate=None) -> list[str]:
        original_load_json = gate.load_json
        documents = {}
        if mutate is not None:
            document = copy.deepcopy(original_load_json(core.Lint(), TEST_CONFLICT_RECOVERY_ALLOWLIST_LINT_REGISTRY))
            mutate(document)
            documents[TEST_CONFLICT_RECOVERY_ALLOWLIST_LINT_REGISTRY.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        gate.load_json = load_json_with_mutation
        try:
            lint = core.Lint()
            gate.check_result_write_contracts(lint)
            return lint.errors
        finally:
            gate.load_json = original_load_json

    def _newly_reported(self, mutate) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(mutate)) - baseline)

    @staticmethod
    def _first_write(registry: dict) -> dict:
        """Any registered write will do, except the one row whose whole shape is
        pinned byte for byte (`ak.agent.key.authorize` write 0): mutating that
        one reports the pin as well and stops these tests from saying which
        closure did the rejecting."""
        for row in registry["event_kinds"]:
            if row["event_kind"] == "ak.agent.key.authorize":
                continue
            for write in row.get("state_writes") or ():
                return write
        raise AssertionError("no state_writes[] row in the registry")

    def test_the_live_registry_is_clean(self) -> None:
        self.assertEqual(self._run(), [])

    def test_a_reset_projection_is_rejected(self) -> None:
        """The other half: even with a registered target, `reset` is not a
        projection any Event kind may declare."""

        def mutate(registry: dict) -> None:
            self._first_write(registry)["state_projection"] = {"kind": "reset"}

        reported = self._newly_reported(mutate)
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("state_projection.kind must be one of", reported[0])


# --- Suite section: test_event_log_signed_request_lint ---
"""Mutation tests for the event_log-operation signed-request gate.

The state this gate exists to make visible: an operation declares
`durable_effect.kind = "event_log"` — it writes a signed Event into the log — while
its request carries no Event to sign with, and the service is forbidden from
signing one itself. coland implements these operations through
`accept_local_operations`, which builds no wire Event at all; several of them went
on to mint the object id the missing Event would have derived.

The mutation tests deliberately use synthetic operation ids rather than whichever
real ones are still listed: the list is designed to shrink to empty, so a test
pinned to a real entry rots the moment that entry is closed.
"""


import copy
import sys
import unittest
from pathlib import Path

TEST_EVENT_LOG_SIGNED_REQUEST_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_EVENT_LOG_SIGNED_REQUEST_LINT_ROOT))

from tools.artifact_lint import prose as lint_artifacts

TEST_EVENT_LOG_SIGNED_REQUEST_LINT_REGISTRY = TEST_EVENT_LOG_SIGNED_REQUEST_LINT_ROOT / "spec" / "v1" / "artifacts" / "registry" / "operation-registry.json"


SYNTHETIC_OPERATION_ID = "ak.self.example.command.create.v1"


class EventLogSignedRequestLintTest(unittest.TestCase):
    def _lint(self, mutate=None, listed: dict[str, str] | None = None) -> list[str]:
        target = TEST_EVENT_LOG_SIGNED_REQUEST_LINT_REGISTRY.resolve()
        original = lint_artifacts.load_json
        document = original(lint_artifacts.Lint(), target)
        mutated = copy.deepcopy(document)
        if mutate is not None:
            mutate(mutated)

        def load_json_with_mutation(lint, path):
            if path.resolve() == target:
                return mutated
            return original(lint, path)

        recorded = lint_artifacts.EVENT_LOG_OPERATIONS_WITHOUT_A_SIGNED_REQUEST
        lint_artifacts.load_json = load_json_with_mutation
        if listed is not None:
            lint_artifacts.EVENT_LOG_OPERATIONS_WITHOUT_A_SIGNED_REQUEST = {
                **recorded,
                **listed,
            }
        try:
            lint = lint_artifacts.Lint()
            lint_artifacts.check_event_log_operations_carry_a_signed_event(lint)
            return lint.errors
        finally:
            lint_artifacts.load_json = original
            lint_artifacts.EVENT_LOG_OPERATIONS_WITHOUT_A_SIGNED_REQUEST = recorded

    def test_the_recorded_list_matches_the_registry(self) -> None:
        # Passes only when every unsigned event_log operation is recorded and every
        # recorded one is still unsigned.
        self.assertEqual(self._lint(), [])

    def test_a_new_unsigned_event_log_operation_fails(self) -> None:
        def mutate(registry):
            registry["operations"].append(
                {
                    "operation": SYNTHETIC_OPERATION_ID,
                    "http": "POST /_arkret/self/examples",
                    "idempotency_mechanism": "none",
                    "request_schema_ref": "schemas/realm-link-operations.schema.json#/$defs/realm_link_page",
                    "durable_effect": {"kind": "event_log", "event_kinds": ["ak.realm.link"]},
                }
            )

        errors = self._lint(mutate)
        self.assertTrue(
            any(SYNTHETIC_OPERATION_ID in error for error in errors),
            errors,
        )

    def test_an_operation_that_starts_carrying_an_event_must_be_delisted(self) -> None:
        # The list may only shrink. Pointing a recorded operation at a body that
        # carries `EventAdmissionSubmission` is what closing one looks like, and the
        # gate must then demand the entry be dropped.
        def mutate(registry):
            registry["operations"].append(
                {
                    "operation": SYNTHETIC_OPERATION_ID,
                    "http": "POST /_arkret/self/examples",
                    "idempotency_mechanism": "none",
                    "request_schema_ref": (
                        "schemas/service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission"
                    ),
                    "durable_effect": {"kind": "event_log", "event_kinds": ["ak.realm.link"]},
                }
            )

        errors = self._lint(mutate, listed={SYNTHETIC_OPERATION_ID: "synthetic entry under test"})
        self.assertTrue(
            any(
                SYNTHETIC_OPERATION_ID in error and "drop it from" in error
                for error in errors
            ),
            errors,
        )

    def test_the_envelope_shape_counts_too(self) -> None:
        # `applet.command.install` references the Event envelope directly rather than
        # the submission wrapper. Both are caller-signed Events, so both must pass.
        self.assertTrue(
            lint_artifacts._request_schema_reaches_signed_event(
                lint_artifacts.Lint(),
                "schemas/applet-install-operations.schema.json#/$defs/applet_install_request_body",
            )
        )


# --- Suite section: test_event_payload_binding_lint ---
"""Mutation tests for the explicit Event kind to payload schema binding lint."""


import copy
import sys
import unittest
from pathlib import Path

TEST_EVENT_PAYLOAD_BINDING_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_EVENT_PAYLOAD_BINDING_LINT_ROOT))

from tools.artifact_lint import core, schemas

TEST_EVENT_PAYLOAD_BINDING_LINT_ARTIFACTS = TEST_EVENT_PAYLOAD_BINDING_LINT_ROOT / "spec" / "v1" / "artifacts"
TEST_EVENT_PAYLOAD_BINDING_LINT_CONTRACT_REGISTRY = TEST_EVENT_PAYLOAD_BINDING_LINT_ARTIFACTS / "registry" / "contract-registry.json"
EVENT_ENVELOPE = TEST_EVENT_PAYLOAD_BINDING_LINT_ARTIFACTS / "schemas" / "event-envelope.schema.json"
EVENT_PAYLOAD = TEST_EVENT_PAYLOAD_BINDING_LINT_ARTIFACTS / "schemas" / "event-payload.schema.json"
APPROVAL_SIGNATURE_FIXTURE = TEST_EVENT_PAYLOAD_BINDING_LINT_ARTIFACTS / "fixtures" / "approval-signature-kat-fixture.json"
SDK_PRECHECK_FIXTURE = TEST_EVENT_PAYLOAD_BINDING_LINT_ARTIFACTS / "fixtures" / "sdk-precheck-fixture.json"


class EventPayloadBindingLintTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract_registry = core.parse_json_text(
            TEST_EVENT_PAYLOAD_BINDING_LINT_CONTRACT_REGISTRY.read_text(encoding="utf-8")
        )
        cls.event_envelope = core.parse_json_text(
            EVENT_ENVELOPE.read_text(encoding="utf-8")
        )
        cls.event_payload = core.parse_json_text(
            EVENT_PAYLOAD.read_text(encoding="utf-8")
        )
        rows = cls.contract_registry["event_kind_registry"]["event_kinds"]
        cls.known = {
            "event_kinds": {row["event_kind"] for row in rows},
            "active_durable_event_kinds": {
                row["event_kind"]
                for row in rows
                if row.get("status") == "active"
                and row.get("wire_scope") == "durable_event"
            },
            "active_event_wire_scopes": {
                row["event_kind"]: row["wire_scope"]
                for row in rows
                if row.get("status") == "active"
            },
        }

    def _lint(
        self,
        *,
        registry_mutation=None,
        envelope_mutation=None,
        payload_mutation=None,
    ) -> list[str]:
        registry = copy.deepcopy(self.contract_registry)
        envelope = copy.deepcopy(self.event_envelope)
        payload = copy.deepcopy(self.event_payload)
        if registry_mutation is not None:
            registry_mutation(registry)
        if envelope_mutation is not None:
            envelope_mutation(envelope)
        if payload_mutation is not None:
            payload_mutation(payload)

        original_load_json = schemas.load_json

        def load_json_with_mutation(lint, path):
            resolved = path.resolve()
            if resolved == TEST_EVENT_PAYLOAD_BINDING_LINT_CONTRACT_REGISTRY.resolve():
                return registry
            if resolved == EVENT_ENVELOPE.resolve():
                return envelope
            if resolved == EVENT_PAYLOAD.resolve():
                return payload
            return original_load_json(lint, path)

        schemas.load_json = load_json_with_mutation
        try:
            lint = schemas.Lint()
            schemas.check_event_schema_coverage(lint, self.known)
            return lint.errors
        finally:
            schemas.load_json = original_load_json

    @staticmethod
    def _row(registry, kind: str):
        return next(
            row
            for row in registry["event_kind_registry"]["event_kinds"]
            if row["event_kind"] == kind
        )

    def test_current_binding_is_closed(self) -> None:
        self.assertEqual(self._lint(), [])

    def test_sdk_precheck_payload_case_fails_the_complete_event_schema(self) -> None:
        """The payload case is one Event-schema decision, not a second gate."""

        fixture = core.parse_json_text(SDK_PRECHECK_FIXTURE.read_text(encoding="utf-8"))
        self.assertIn("schemas/event-envelope.schema.json", fixture["machine_contracts"])
        self.assertIn(
            "schemas/event-payload.schema.json#/$defs/strand_create_payload",
            fixture["machine_contracts"],
        )
        case = next(
            row
            for row in fixture["cases"]
            if row["name"]
            == "a_payload_that_fails_its_payload_class_never_reaches_the_reducer"
        )
        self.assertNotIn("satisfies ak.schema.event.v1", case["given"])
        self.assertEqual(
            case["expected"],
            {
                "decision": "reject",
                "reason": "schema_violation",
                "effect_consumed": False,
            },
        )

        approval_fixture = core.parse_json_text(
            APPROVAL_SIGNATURE_FIXTURE.read_text(encoding="utf-8")
        )
        legal_event = approval_fixture["event_id_invariance"]["submission_with_evidence"][
            "event"
        ]
        validator = core.schema_validator(EVENT_ENVELOPE.resolve(), "#")
        self.assertEqual(list(validator.iter_errors(legal_event)), [])

        malformed = copy.deepcopy(legal_event)
        malformed["payload"] = {}
        errors = list(validator.iter_errors(malformed))
        self.assertEqual(len(errors), 1, errors)
        self.assertEqual(errors[0].validator, "required")
        self.assertEqual(list(errors[0].absolute_path), ["payload"])
        self.assertIn("'object' is a required property", errors[0].message)

    def test_missing_active_binding_fails(self) -> None:
        def mutate(registry) -> None:
            self._row(registry, "ak.message.create").pop("payload_schema_ref")

        errors = self._lint(registry_mutation=mutate)
        self.assertTrue(
            any("must declare payload_schema_ref" in error for error in errors),
            errors,
        )

    def test_dangling_binding_fails(self) -> None:
        def mutate(registry) -> None:
            self._row(registry, "ak.message.create")["payload_schema_ref"] = (
                "schemas/event-payload.schema.json#/$defs/missing_payload"
            )

        errors = self._lint(registry_mutation=mutate)
        self.assertTrue(any("does not resolve" in error for error in errors), errors)

    def test_divergent_binding_fails(self) -> None:
        def mutate(registry) -> None:
            self._row(registry, "ak.message.create")["payload_schema_ref"] = (
                "schemas/event-payload.schema.json#/$defs/relation_update_payload"
            )

        errors = self._lint(registry_mutation=mutate)
        self.assertTrue(
            any("unique Event Envelope payload dispatch" in error for error in errors),
            errors,
        )

    def test_duplicate_dispatch_fails(self) -> None:
        def mutate(envelope) -> None:
            branch = next(
                branch
                for branch in envelope["allOf"]
                if branch.get("if", {})
                .get("properties", {})
                .get("kind", {})
                .get("const")
                == "ak.message.create"
            )
            envelope["allOf"].append(copy.deepcopy(branch))

        errors = self._lint(envelope_mutation=mutate)
        self.assertTrue(any("exactly one" in error for error in errors), errors)

    def test_orphan_payload_definition_fails(self) -> None:
        def mutate(payload) -> None:
            payload["$defs"]["orphan_probe_payload"] = {
                "type": "object",
                "additionalProperties": False,
            }

        errors = self._lint(payload_mutation=mutate)
        self.assertTrue(
            any("orphan Event payload definition" in error for error in errors),
            errors,
        )

    def test_stale_shared_dispatch_allowlist_fails(self) -> None:
        probe = ("ak.message.create", "stale_probe_payload")
        schemas.SHARED_PAYLOAD_DISPATCH.add(probe)
        try:
            errors = self._lint()
        finally:
            schemas.SHARED_PAYLOAD_DISPATCH.remove(probe)
        self.assertTrue(
            any("stale SHARED_PAYLOAD_DISPATCH" in error for error in errors),
            errors,
        )


# --- Suite section: test_fixture_content_addressed_sibling_digest_lint ---
"""Tests for the fixture-side `encoding.md` 4.0.1 sibling-digest gate.

The schema-side gate proves each registered sibling digest is gone from its
schema. This one covers the instances, including the case that motivated it: a
record carried as an embedded JSON *string* is opaque to both the schema walk and
`additionalProperties`, so it can keep shipping a sibling the schema deleted.
"""


import json
import sys
import unittest
from pathlib import Path

TEST_FIXTURE_CONTENT_ADDRESSED_SIBLING_DIGEST_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_FIXTURE_CONTENT_ADDRESSED_SIBLING_DIGEST_LINT_ROOT))

from tools.artifact_lint.fixtures import content_addressed_sibling_digest_violations

REMOVALS = (("file-transfer.schema.json", (), "blob_ref", "content_digest"),)
HEX64 = "0a864a277e1ab492e45fb633188b9a934afd51804b7ac22279bea9f117bc95f8"
CONTENT_ADDRESSED_REF = "ak:blob:AQqGSid-GrSS5F-2MxiLmpNK_VGAS3rCInm-qfEXvJX4"


class FixtureContentAddressedSiblingDigestLintTest(unittest.TestCase):
    def test_ref_without_sibling_passes(self) -> None:
        instance = {"kind": "file_transfer", "blob_ref": CONTENT_ADDRESSED_REF}
        self.assertEqual(content_addressed_sibling_digest_violations(instance, REMOVALS), [])

    def test_sibling_beside_content_addressed_ref_fails(self) -> None:
        instance = {
            "kind": "file_transfer",
            "blob_ref": CONTENT_ADDRESSED_REF,
            "content_digest": f"sha256:{HEX64}",
        }
        self.assertEqual(
            content_addressed_sibling_digest_violations(instance, REMOVALS),
            [("", "blob_ref", "content_digest")],
        )

    def test_sibling_inside_an_embedded_json_string_fails(self) -> None:
        record = {
            "kind": "file_transfer",
            "blob_ref": CONTENT_ADDRESSED_REF,
            "content_digest": f"sha256:{HEX64}",
        }
        fixture = {"kat": {"record_json": json.dumps(record, separators=(",", ":"))}}
        self.assertEqual(
            content_addressed_sibling_digest_violations(fixture, REMOVALS),
            [("/kat/record_json(decoded)", "blob_ref", "content_digest")],
        )

    def test_embedded_string_that_is_not_json_is_ignored(self) -> None:
        fixture = {"kat": {"record_json": "not json at all"}}
        self.assertEqual(content_addressed_sibling_digest_violations(fixture, REMOVALS), [])

    def test_union_ref_holding_a_uuid_is_not_a_mirror(self) -> None:
        # A union-shaped ref may hold a branch that carries no digest, so its
        # neighbour is not a mirror and this gate must stay silent about it.
        instance = {
            "object_ref": "ak:policy:01964137-0000-7000-8000-000000000000",
            "content_digest": f"sha256:{HEX64}",
        }
        self.assertEqual(content_addressed_sibling_digest_violations(instance, REMOVALS), [])

    def test_declared_negative_case_is_exempt(self) -> None:
        instance = {
            "expect_valid": False,
            "blob_ref": CONTENT_ADDRESSED_REF,
            "content_digest": f"sha256:{HEX64}",
        }
        self.assertEqual(content_addressed_sibling_digest_violations(instance, REMOVALS), [])

    def test_negative_named_subtree_is_exempt(self) -> None:
        instance = {
            "rejected_records": [
                {"blob_ref": CONTENT_ADDRESSED_REF, "content_digest": f"sha256:{HEX64}"}
            ]
        }
        self.assertEqual(content_addressed_sibling_digest_violations(instance, REMOVALS), [])

    def test_shipped_fixtures_are_clean(self) -> None:
        fixtures = TEST_FIXTURE_CONTENT_ADDRESSED_SIBLING_DIGEST_LINT_ROOT / "spec" / "v1" / "artifacts" / "fixtures"
        found: list[tuple[str, str, str, str]] = []
        for path in sorted(fixtures.glob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            for pointer, id_field, digest_field in content_addressed_sibling_digest_violations(data):
                found.append((path.name, pointer, id_field, digest_field))
        self.assertEqual(found, [])


# --- Suite section: test_fixture_operation_contract_lint ---
"""Regression tests for fixture-to-operation-schema contract closure."""


import copy
import json
import sys
import unittest
from pathlib import Path
from typing import Any

TEST_FIXTURE_OPERATION_CONTRACT_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_FIXTURE_OPERATION_CONTRACT_LINT_ROOT))

from tools.artifact_lint import fixtures

TEST_FIXTURE_OPERATION_CONTRACT_LINT_ARTIFACTS = TEST_FIXTURE_OPERATION_CONTRACT_LINT_ROOT / "spec" / "v1" / "artifacts"
TEST_FIXTURE_OPERATION_CONTRACT_LINT_CONTRACT_REGISTRY = TEST_FIXTURE_OPERATION_CONTRACT_LINT_ARTIFACTS / "registry" / "contract-registry.json"
SESSION_FIXTURE = TEST_FIXTURE_OPERATION_CONTRACT_LINT_ARTIFACTS / "fixtures" / "auth-session-proof-fixture.json"


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


class FixtureOperationContractLintTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        registry = load(TEST_FIXTURE_OPERATION_CONTRACT_LINT_CONTRACT_REGISTRY)
        cls.operations = {
            row["operation"]: row
            for row in registry["operation_registry"]["operations"]
        }

    def run_fixture(self, path: Path, data: Any) -> list[str]:
        lint = fixtures.Lint()
        fixtures.check_fixture_operation_contracts(
            lint,
            path,
            data,
            self.operations,
        )
        return list(lint.errors)

    def test_committed_contract_cases_pass(self) -> None:
        self.assertEqual(self.run_fixture(SESSION_FIXTURE, load(SESSION_FIXTURE)), [])

    def test_stale_required_fields_claim_fails(self) -> None:
        fixture = copy.deepcopy(load(SESSION_FIXTURE))
        fixture["cases"][0]["expected_required_fields"] = [
            "principal_id",
            "station_id",
            "resolution_projection",
        ]
        errors = self.run_fixture(SESSION_FIXTURE, fixture)
        self.assertTrue(
            any("expected_required_fields must exactly equal" in error for error in errors),
            errors,
        )

    def test_bare_principal_in_accepted_device_proof_fails(self) -> None:
        fixture = copy.deepcopy(load(SESSION_FIXTURE))
        proof = fixture["cases"][0]["request"]["accepted_device_possession_proof"]
        account_id = proof.pop("account_id")
        proof["principal_id"] = account_id["principal_id"]
        errors = self.run_fixture(SESSION_FIXTURE, fixture)
        self.assertTrue(
            any("cases[0].request fails" in error for error in errors),
            errors,
        )

    def test_request_digest_binding_cannot_drift_from_transcript(self) -> None:
        fixture = copy.deepcopy(load(SESSION_FIXTURE))
        fixture["cases"][0]["request"]["accepted_device_possession_proof"][
            "session_intent_digest"
        ] = "sha256:" + "6" * 64
        errors = self.run_fixture(SESSION_FIXTURE, fixture)
        self.assertTrue(
            any("target digest does not equal expected_digest" in error for error in errors),
            errors,
        )


# --- Suite section: test_fixture_schema_instance_binding_lint ---
"""Tests for the fixture schema-instance binding gate.

`check_declared_schema_fixture_instances` only claims fixture objects that name
their own schema. An object without that member has no schema landing point at
all, so it survives every field deletion its schema makes. This gate binds those
objects by exact JSON Pointer; these tests pin that a stale pointer, an embedded
JSON string, and a double-owned instance are all failures rather than skips.
"""


import json
import sys
import unittest
from pathlib import Path

TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_ROOT))

from tools.artifact_lint import fixtures as fixtures_module
from tools.artifact_lint.core import Lint

TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY = json.loads(
    (TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_ROOT / "tools" / "data/registries/fixture-schema-instance-binding-registry.json").read_text(encoding="utf-8")
)
FIXTURES = TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_ROOT / "spec" / "v1" / "artifacts" / "fixtures"


class FixtureSchemaInstanceBindingLintTest(unittest.TestCase):
    def run_with(self, registry: dict) -> list[str]:
        original = fixtures_module.load_json

        def fake_load_json(lint, path):
            if path == fixtures_module.FIXTURE_SCHEMA_INSTANCE_BINDING_PATH:
                return registry
            return original(lint, path)

        fixtures_module.load_json = fake_load_json
        try:
            lint = Lint()
            fixtures_module.check_fixture_schema_instance_bindings(lint)
            return [str(error) for error in lint.errors]
        finally:
            fixtures_module.load_json = original

    def test_shipped_registry_is_clean(self) -> None:
        self.assertEqual(self.run_with(TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY), [])

    def test_registry_is_not_empty(self) -> None:
        # An empty registry would pass every check while covering nothing.
        self.assertTrue(TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY["bindings"])

    def test_every_binding_targets_a_shipped_fixture(self) -> None:
        for row in TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY["bindings"]:
            self.assertTrue((FIXTURES / row["fixture"]).is_file(), row["fixture"])

    def test_stale_pointer_fails(self) -> None:
        registry = {
            **TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY,
            "bindings": [{**TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY["bindings"][0], "pointer": "/no_such_member"}],
        }
        errors = self.run_with(registry)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("no longer resolves", errors[0])

    def test_embedded_json_string_is_decoded_before_validating(self) -> None:
        row = next(r for r in TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY["bindings"] if r.get("decode") == "json_string")
        # Without the decode mode the raw string is not an object, so the gate
        # must not silently accept it.
        registry = {**TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY, "bindings": [{k: v for k, v in row.items() if k != "decode"}]}
        errors = self.run_with(registry)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("fails", errors[0])

    def test_non_string_value_declared_as_json_string_fails(self) -> None:
        row = next(r for r in TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY["bindings"] if r.get("decode") != "json_string")
        registry = {**TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY, "bindings": [{**row, "decode": "json_string"}]}
        errors = self.run_with(registry)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("not a string", errors[0])

    def test_unknown_decode_mode_fails(self) -> None:
        registry = {**TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY, "bindings": [{**TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY["bindings"][0], "decode": "base64"}]}
        errors = self.run_with(registry)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("unknown decode mode", errors[0])

    def test_duplicate_binding_fails(self) -> None:
        registry = {**TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY, "bindings": [TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY["bindings"][0], TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY["bindings"][0]]}
        errors = self.run_with(registry)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("duplicate binding", errors[0])

    def test_stub_rationale_fails(self) -> None:
        registry = {**TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY, "bindings": [{**TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY["bindings"][0], "why": "n/a"}]}
        errors = self.run_with(registry)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("why must say", errors[0])

    def test_instance_that_names_its_own_schema_is_rejected(self) -> None:
        # Already owned by check_declared_schema_fixture_instances; a second
        # owner lets the two disagree.
        fixture = json.loads((FIXTURES / "agent-vectors-fixture.json").read_text(encoding="utf-8"))
        index = next(i for i, case in enumerate(fixture["schema_validation_cases"])
                     if case["name"] == "agent_provision_payload_single_event_valid")
        registry = {
            **TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY,
            "bindings": [
                {
                    "fixture": "agent-vectors-fixture.json",
                    "pointer": f"/schema_validation_cases/{index}/instance",
                    "schema_ref": "schemas/agent-operations.schema.json",
                    "why": "synthetic row used only to prove the double-ownership guard fires",
                }
            ],
        }
        errors = self.run_with(registry)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("already owned", errors[0])

    def test_empty_bindings_list_fails(self) -> None:
        errors = self.run_with({**TEST_FIXTURE_SCHEMA_INSTANCE_BINDING_LINT_REGISTRY, "bindings": []})
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("non-empty list", errors[0])


# --- Suite section: test_openapi_session_grant_auth_lint ---
"""Mutation tests for recovery SessionGrant authentication semantics."""


import copy
import inspect
import sys
import unittest
from pathlib import Path
from typing import Callable

TEST_OPENAPI_SESSION_GRANT_AUTH_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_OPENAPI_SESSION_GRANT_AUTH_LINT_ROOT))

from tools.artifact_lint import bindings
from tools.artifact_lint import runner

OPENAPI = TEST_OPENAPI_SESSION_GRANT_AUTH_LINT_ROOT / "spec" / "v1" / "artifacts" / "openapi" / "arkret-service-api.openapi.yaml"
OPERATIONS = (
    "ak.gate.account.recovery_policy_approval.command.issue.v1",
    "ak.self.recovery_policy.resource.get.v1",
    "ak.self.recovery_session.command.create.v1",
    "ak.self.recovery_session.resource.get.v1",
    "ak.self.recovery_session.proof.command.submit.v1",
)


class OpenApiSessionGrantAuthLintTest(unittest.TestCase):
    def setUp(self) -> None:
        self.real_load_yaml = bindings.load_yaml
        lint = bindings.Lint()
        document = self.real_load_yaml(lint, OPENAPI)
        self.assertEqual(lint.errors, [])
        self.assertIsInstance(document, dict)
        self.document = document

    def tearDown(self) -> None:
        bindings.load_yaml = self.real_load_yaml

    def _run(self, mutate: Callable[[dict], None] | None = None) -> list[str]:
        document = copy.deepcopy(self.document)
        if mutate is not None:
            mutate(document)

        def load_yaml(lint: bindings.Lint, path: Path):
            if path == OPENAPI:
                return document
            return self.real_load_yaml(lint, path)

        bindings.load_yaml = load_yaml
        lint = bindings.Lint()
        bindings.check_openapi_auth_semantics(lint)
        return list(lint.errors)

    @staticmethod
    def _operation(document: dict, operation_id: str) -> dict:
        endpoint_id = bindings.endpoint_id_for_operation(operation_id)
        for path_item in document["paths"].values():
            if not isinstance(path_item, dict):
                continue
            for operation in path_item.values():
                if isinstance(operation, dict) and operation.get("operationId") == endpoint_id:
                    return operation
        raise AssertionError(f"operation missing: {operation_id}")

    def test_committed_contract_passes(self) -> None:
        self.assertEqual(self._run(), [])

    def test_gate_runs_from_artifact_lint_entry_point(self) -> None:
        self.assertIs(runner.check_openapi_auth_semantics, bindings.check_openapi_auth_semantics)
        self.assertIn("check_openapi_auth_semantics(lint)", inspect.getsource(runner.main))

    def test_global_default_and_undefined_schemes_are_rejected(self):
        self.assertFalse(self._run())
        for mutate in (
            lambda doc: doc.update(security=[{"BearerAuth": []}]),
            lambda doc: doc["components"]["securitySchemes"].update(BearerAuth={}),
            lambda doc: self._operation(doc, "ak.open.mimi.provider_directory.resource.get.v1").update(
                security=[{"Undeclared": []}]),
        ):
            self.assertTrue(self._run(mutate))

    def test_bearer_regression_is_rejected(self) -> None:
        def mutate(document: dict) -> None:
            operation = self._operation(document, OPERATIONS[2])
            operation["security"][0] = {"BearerAuth": []}

        failures = self._run(mutate)
        self.assertTrue(any("must require SessionGrantAuth" in failure for failure in failures), failures)
        self.assertTrue(any("must not use BearerAuth" in failure for failure in failures), failures)

    def test_session_grant_without_dpop_is_rejected(self) -> None:
        def mutate(document: dict) -> None:
            operation = self._operation(document, OPERATIONS[3])
            operation["security"][0] = {"SessionGrantAuth": []}

        failures = self._run(mutate)
        self.assertTrue(any("same security alternative" in failure for failure in failures), failures)

    def test_recovery_coordinator_service_alternative_is_rejected(self) -> None:
        def mutate(document: dict) -> None:
            operation = self._operation(document, OPERATIONS[4])
            operation["security"].append(
                {
                    "HttpMessageSignature": [],
                    "SourceServiceId": [],
                    "DestinationServiceId": [],
                }
            )

        failures = self._run(mutate)
        self.assertTrue(any("must not expose a recovery coordinator" in failure for failure in failures), failures)


# --- Suite section: test_operation_clause_registry ---
"""Check clause coverage against independent operation declarations."""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from tools.artifact_lint import schemas
from tools.artifact_lint.core import ARTIFACTS, Lint

WRITE = "ak.edge.push.device_registration.command.register.v1"
READ = "ak.find.directory.realm.read.resolve.v1"
STREAM = "ak.self.account.stream.subscribe.v1"


class OperationClauseTests(unittest.TestCase):
    def setUp(self):
        registry = ARTIFACTS / "registry"
        self.documents = {
            name: json.loads(((ARTIFACTS.parents[2] / "tools/data/registries" if name == "operation-clause-registry.json" else registry) / name).read_text(encoding="utf-8"))
            for name in ("operation-clause-registry.json", "operation-registry.json", "contract-registry.json")
        }
        clauses = self.documents["operation-clause-registry.json"]
        self.clauses = {row["clause_id"]: row for row in clauses["clauses"]}
        self.definitions = clauses["selector_definitions"]
        self.operations = self.documents["operation-registry.json"]["operations"]
        self.rows = {row["operation"]: row for row in self.operations}

    def errors(self):
        lint = Lint()
        with patch.object(schemas, "load_json", lambda _, path: self.documents[path.name]):
            schemas.check_operation_clause_registry(lint)
        return "\n".join(lint.errors)

    def test_current_registry_includes_non_retryable_writes(self):
        self.assertIs(self.rows["ak.gate.account.device_revoke_approval.command.issue.v1"]["retry_safe"], False)
        upload = self.rows["ak.self.keys.keypackages.command.upload.v1"]
        self.assertIs(upload["retry_safe"], True)
        self.assertEqual(upload["idempotency_mechanism"], "canonical_hash")
        self.assertEqual(upload["canonical_hash_input"], "full_body")
        self.assertNotIn("uncertain_outcome", upload)
        self.assertIs(self.rows[WRITE]["retry_safe"], True)
        self.assertEqual(self.rows[WRITE]["idempotency_mechanism"], "request_id")
        self.assertEqual(self.errors(), "")

    def test_swapped_valid_selectors(self):
        write = self.clauses["AK-OP-003"]
        stream = self.clauses["AK-OP-006"]
        write["selector"], stream["selector"] = stream["selector"], write["selector"]
        errors = self.errors()
        self.assertRegex(errors, rf"AK-OP-003 .*missing=.*{WRITE}")
        self.assertRegex(errors, rf"AK-OP-006 .*missing=.*{STREAM}")

    def test_equal_sets_do_not_make_selectors_interchangeable(self):
        self.clauses["AK-OP-004"]["selector"]["kind"] = "all_operations"
        self.assertIn("AK-OP-004 expected http_operations", self.errors())

    def test_missing_write_row(self):
        self.operations.remove(self.rows[WRITE])
        self.assertRegex(self.errors(), rf"AK-OP-003 .*missing=.*{WRITE}")

    def test_write_fields_moved_to_post_read(self):
        for key in ("idempotency_mechanism", "retry_safe"):
            self.rows[READ][key] = self.rows[WRITE].pop(key)
        self.assertRegex(self.errors(), rf"AK-OP-003 .*missing=.*{WRITE}.*extra=.*{READ}")

    def test_incomplete_write_declaration(self):
        del self.rows[WRITE]["retry_safe"]
        self.assertIn(f"AK-OP-003 {WRITE}", self.errors())

    def test_stream_shape_and_protection_drift(self):
        self.rows[STREAM]["success_shape_kind"] = "binary_stream"
        self.rows[WRITE]["http_binding"]["security"] = []
        errors = self.errors()
        self.assertRegex(errors, rf"AK-OP-006 .*missing=.*{STREAM}")
        self.assertRegex(errors, rf"AK-OP-002 .*missing=.*{WRITE}")

    def test_invalid_explicit_memberships(self):
        partial = self.definitions["partial_outcome_operations"]["operation_ids"]
        partial.append(partial[0])
        self.definitions["privacy_sensitive_operations"]["operation_ids"].append("unknown")
        errors = self.errors()
        self.assertIn("AK-OP-007 duplicate operation", errors)
        self.assertIn("AK-OP-008 unknown operation", errors)

    def test_inactive_and_malformed_selectors_fail_closed(self):
        self.clauses["AK-OP-001"]["status"] = "inactive"
        self.clauses["AK-OP-005"]["selector"]["kind"] = []
        errors = self.errors()
        self.assertIn("AK-OP-001 must be active", errors)
        self.assertIn("AK-OP-005 has unknown selector", errors)


# --- Suite section: test_request_material_supply_lint ---
"""Mutation tests for the service-http-binding.md 2.2.2 supply-closure gate.

The gate only helps if it keeps failing when reality regresses: a demanded
evidence field whose exemption row is deleted must fail, a supplied echo field
whose read surface disappears must fail, a stale exemption row must fail, and
a malformed registry row must fail. Each case below is one of those
properties.
"""


import copy
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

TEST_REQUEST_MATERIAL_SUPPLY_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_REQUEST_MATERIAL_SUPPLY_LINT_ROOT))

from tools.artifact_lint import bindings, core

TEST_REQUEST_MATERIAL_SUPPLY_LINT_ARTIFACTS = TEST_REQUEST_MATERIAL_SUPPLY_LINT_ROOT / "spec" / "v1" / "artifacts"
REGISTRY_PATH = (
    TEST_REQUEST_MATERIAL_SUPPLY_LINT_ROOT / "tools" / "data" / "registries" / "request-material-supply-exemption-registry.json"
).resolve()
AGENT_OPERATIONS_PATH = (TEST_REQUEST_MATERIAL_SUPPLY_LINT_ARTIFACTS / "schemas" / "agent-operations.schema.json").resolve()
SECURITY_TRANSACTION_PATH = (
    TEST_REQUEST_MATERIAL_SUPPLY_LINT_ARTIFACTS / "schemas" / "security-transaction.schema.json"
).resolve()

DID_OPERATION_ROW = "ak.exemption.request_material_supply.root_submit_did_operation.v1"


class RequestMaterialSupplyLintTest(unittest.TestCase):
    def _run(self, *, json_mutations=None) -> list[str]:
        json_mutations = json_mutations or {}
        original_binding_load_json = bindings.load_json
        original_core_load_json = core.load_json

        mutated_json: dict[Path, object] = {}
        for path, mutate in json_mutations.items():
            document = copy.deepcopy(original_core_load_json(core.Lint(), path))
            mutate(document)
            mutated_json[path.resolve()] = document

        def load_json_with_mutation(lint, path):
            resolved = path.resolve()
            if resolved in mutated_json:
                return mutated_json[resolved]
            return original_core_load_json(lint, path)

        bindings.load_json = load_json_with_mutation
        core.load_json = load_json_with_mutation
        try:
            lint = core.Lint()
            bindings.check_request_material_supply_closure(lint)
            return lint.errors
        finally:
            bindings.load_json = original_binding_load_json
            core.load_json = original_core_load_json

    def test_committed_tree_passes(self) -> None:
        self.assertEqual(self._run(), [])

    def test_deleting_an_exemption_row_resurfaces_the_demand(self) -> None:
        # An exemption is a live waiver, not a one-time blessing: removing the
        # row must make the underlying demand fail again immediately.
        def mutate(registry):
            registry["exemptions"] = [
                row
                for row in registry["exemptions"]
                if row["exemption_id"] != DID_OPERATION_ROW
            ]

        errors = self._run(json_mutations={REGISTRY_PATH: mutate})
        self.assertTrue(
            any(
                "ak.root.identity.did_operation.command.submit.v1" in error
                and "operation" in error
                for error in errors
            ),
            errors,
        )

    def test_caller_signed_subtree_is_client_local(self) -> None:
        # SUPPLY-005 regression: the recovery terminal receipt is signed by the
        # replacement device that is also the caller, so neither the object nor
        # anything nested inside it is owed by a read surface. Without subtree
        # propagation the evidence-shaped leaves under it fail.
        errors = self._run()
        self.assertFalse(
            [
                error
                for error in errors
                if "issue_recovery_completion_grant" in error
                and "terminal_receipt" in error
            ],
            errors,
        )

    def test_referenced_create_union_branches_retain_supply_requirements(self) -> None:
        # The live create union references Recovery's single signed R and the
        # independent Rotation create branch. A required server artifact in
        # one branch cannot be hidden by the other caller-authored branch.
        def mutate(schema):
            branch = schema["$defs"]["recovery_create_request_body"]
            branch["required"].append("unregistered_attestation")
            branch["properties"]["unregistered_attestation"] = {"type": "object"}

        errors = self._run(json_mutations={SECURITY_TRANSACTION_PATH: mutate})
        self.assertTrue(
            any(
                "ak.self.security_transaction.command.create.v1" in error
                and "unregistered_attestation" in error
                for error in errors
            ),
            errors,
        )

    def test_stale_exemption_row_fails(self) -> None:
        # A row that matches nothing is debt bookkeeping rot: the finding it
        # covered was fixed, so the row must be deleted in the same change.
        def mutate(registry):
            registry["exemptions"].append(
                {
                    "exemption_id": "ak.exemption.request_material_supply.stale_row_probe.v1",
                    "status": "active",
                    "kind": "request_input",
                    "operation": "ak.self.contact.command.respond.v1",
                    "json_path_prefix": "nonexistent_field",
                    "disposition": "external_form",
                    "rationale": "Probe row that matches no failing demand and must be reported stale.",
                    "review_anchor": None,
                }
            )

        errors = self._run(json_mutations={REGISTRY_PATH: mutate})
        self.assertTrue(any("stale exemption row" in e for e in errors), errors)

    def test_invalid_disposition_fails(self) -> None:
        def mutate(registry):
            registry["exemptions"][0]["disposition"] = "because_i_said_so"

        errors = self._run(json_mutations={REGISTRY_PATH: mutate})
        self.assertTrue(any("disposition" in e for e in errors), errors)

    def test_open_finding_requires_review_anchor(self) -> None:
        # An open finding must stay traceable to a live review entry, so that
        # closing the finding forces the row out in the same change.
        def mutate(registry):
            for row in registry["exemptions"]:
                if row["exemption_id"] == DID_OPERATION_ROW:
                    row["disposition"] = "open_finding"
                    row["review_anchor"] = None

        errors = self._run(json_mutations={REGISTRY_PATH: mutate})
        self.assertTrue(any("review_anchor" in error for error in errors), errors)

    def test_open_finding_anchor_must_resolve_to_a_live_review_entry(self) -> None:
        with TemporaryDirectory() as directory:
            workspace = Path(directory)
            review = workspace / "arkret/spec/v1/zh/probe.md"
            review.parent.mkdir(parents=True)
            review.write_text("# Current finding\n", encoding="utf-8")

            for file, heading, expected_error in (
                ("probe.md", "Current finding", None),
                ("probe.md", "Missing heading", "review_anchor must resolve within this specification checkout"),
                ("missing.md", "Current finding", "review_anchor must resolve within this specification checkout"),
            ):
                with self.subTest(file=file, heading=heading):
                    def mutate(registry):
                        for row in registry["exemptions"]:
                            if row["exemption_id"] == DID_OPERATION_ROW:
                                row["disposition"] = "open_finding"
                                row["review_anchor"] = {
                                    "file": f"spec/v1/zh/{file}",
                                    "heading": heading,
                                }

                    with patch.object(core, "ROOT", workspace / "arkret"):
                        errors = self._run(json_mutations={REGISTRY_PATH: mutate})
                    if expected_error is None:
                        self.assertEqual(errors, [])
                    else:
                        self.assertTrue(
                            any(expected_error in error for error in errors), errors
                        )


if __name__ == "__main__":
    unittest.main()
