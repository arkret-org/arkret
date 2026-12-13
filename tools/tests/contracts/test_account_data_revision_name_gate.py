"""Mutation tests for the canonical account-data CAS revision field."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint import account_data_revision_name as gate
from tools.artifact_lint.core import Lint


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class AccountDataRevisionNameGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.documents = {
            path.resolve(): read(path)
            for path in (
                gate.EVENT_SCHEMA,
                gate.OPERATIONS_SCHEMA,
                gate.SUBMIT_SCHEMA,
                gate.CONTRACT_REGISTRY,
                gate.KEY_REGISTRY,
                gate.ERROR_MAPPING,
                gate.VECTOR_REGISTRY,
                gate.FIXTURE,
            )
        }

    def run_gate(self, mutate=None) -> list[str]:
        documents = copy.deepcopy(self.documents)
        if mutate is not None:
            mutate(documents)
        original = gate.load_json

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            resolved = Path(path).resolve()
            return documents.get(resolved) if resolved in documents else original(lint, path)

        gate.load_json = load_json
        try:
            lint = Lint()
            gate.check_account_data_revision_name(lint)
            return lint.errors
        finally:
            gate.load_json = original

    def assert_red(self, mutate, marker: str) -> None:
        errors = self.run_gate(mutate)
        self.assertTrue(any(marker in error for error in errors), errors)

    def test_complete_contract_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_old_alias_cannot_replace_canonical_property(self) -> None:
        def mutate(documents: dict) -> None:
            payload = documents[gate.EVENT_SCHEMA.resolve()]["$defs"]["account_data_set_payload"]
            payload["properties"]["expected_commit_id"] = payload["properties"].pop("expected_server_revision")

        self.assert_red(mutate, "legacy expected_commit_id alias is forbidden")

    def test_dual_fields_cannot_be_accepted(self) -> None:
        def mutate(documents: dict) -> None:
            documents[gate.EVENT_SCHEMA.resolve()]["$defs"]["account_data_set_payload"]["additionalProperties"] = True

        self.assert_red(mutate, "must remain closed")

    def test_revision_type_cannot_be_weakened(self) -> None:
        def mutate(documents: dict) -> None:
            properties = documents[gate.EVENT_SCHEMA.resolve()]["$defs"]["account_data_set_payload"]["properties"]
            properties["expected_server_revision"] = {"type": "object"}

        self.assert_red(mutate, "non-negative integer")

    def test_operation_schema_description_is_guarded(self) -> None:
        def mutate(documents: dict) -> None:
            schema = documents[gate.OPERATIONS_SCHEMA.resolve()]
            schema["description"] = schema["description"].replace("expected_server_revision", "expected_commit_id")

        self.assert_red(mutate, "legacy field name")

    def test_private_effect_contract_is_guarded(self) -> None:
        def mutate(documents: dict) -> None:
            write = documents[gate.CONTRACT_REGISTRY.resolve()]["event_kind_registry"]["actor_private_contracts"]["event_writes"][gate.EVENT_KIND]
            write["concurrency"]["precondition"] = "payload.expected_commit_id equals current"

        self.assert_red(mutate, "private effect contract uses the shared revision field")

    def test_fixture_cannot_drop_alias_rejection(self) -> None:
        def mutate(documents: dict) -> None:
            fixture = documents[gate.FIXTURE.resolve()]
            fixture["schema_validation_cases"] = [
                case
                for case in fixture["schema_validation_cases"]
                if case["name"] != "account_data_set_expected_revision_alias_rejected"
            ]

        self.assert_red(mutate, "schema cases must be exactly")

    def test_fixture_dual_case_must_carry_both_names(self) -> None:
        def mutate(documents: dict) -> None:
            fixture = documents[gate.FIXTURE.resolve()]
            case = gate._find(
                fixture["schema_validation_cases"], "name", "account_data_set_dual_revision_fields_rejected"
            )
            case["instance"].pop("expected_commit_id")

        self.assert_red(mutate, "dual_revision_fields_rejected")

    def test_rewording_keeps_structural_evidence(self) -> None:
        def mutate(documents: dict) -> None:
            contract = documents[gate.CONTRACT_REGISTRY]
            event = gate._find(contract["event_kind_registry"]["event_kinds"], "event_kind", gate.EVENT_KIND)
            operation = gate._find(contract["operation_registry"]["operations"], "operation_id", gate.OPERATION)
            vector = gate._find(documents[gate.VECTOR_REGISTRY]["vectors"], "vector_id", gate.VECTOR_ID)
            payload = documents[gate.EVENT_SCHEMA]["$defs"]["account_data_set_payload"]
            text = "Only expected_server_revision is valid for server_revision_cas. See zh/models/account-data.md."
            event["payload"] = operation["notes"] = vector["description"] = payload["description"] = text
            documents[gate.KEY_REGISTRY]["registry_rules"] = [text]

        self.assertEqual(self.run_gate(mutate), [])

    def test_old_alias_added_alongside_canonical_property(self) -> None:
        def mutate(documents: dict) -> None:
            fields = documents[gate.EVENT_SCHEMA]["$defs"]["account_data_set_payload"]["properties"]
            fields["expected_commit_id"] = fields["expected_server_revision"]

        self.assert_red(mutate, "legacy expected_commit_id alias is forbidden")

    def test_request_cannot_accept_unsigned_revision(self) -> None:
        def mutate(documents: dict) -> None:
            request = documents[gate.SUBMIT_SCHEMA]["$defs"]["ActorPrivateEventSubmitRequestBody"]
            request["properties"]["expected_server_revision"] = {"type": "integer"}

        self.assert_red(mutate, "only through the signed Event")

    def test_projection_cannot_use_an_unrelated_source(self) -> None:
        def mutate(documents: dict) -> None:
            write = documents[gate.CONTRACT_REGISTRY]["event_kind_registry"]["actor_private_contracts"]["event_writes"][gate.EVENT_KIND]
            revision = gate._find(write["value_projection"]["members"], "target", "revision")
            revision["source"] = "checked_add(payload.other,1)"

        self.assert_red(mutate, "increment the signed server revision")

    def test_vector_cannot_detach_fixture(self) -> None:
        def mutate(documents: dict) -> None:
            vector = gate._find(documents[gate.VECTOR_REGISTRY]["vectors"], "vector_id", gate.VECTOR_ID)
            vector["applies_to_fixtures"] = []

        self.assert_red(mutate, "must exercise")

    def test_negative_case_cannot_pass_for_an_unrelated_reason(self) -> None:
        name = "account_data_set_missing_revision_rejected"
        for field, value in (("expect_valid", True), ("schema_ref", "wrong"), ("instance", {})):
            with self.subTest(field=field):
                def mutate(documents: dict) -> None:
                    case = gate._find(documents[gate.FIXTURE]["schema_validation_cases"], "name", name)
                    case[field] = value

                self.assert_red(mutate, name)

    def test_runner_invokes_gate(self) -> None:
        source = (ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8")
        self.assertIn("check_account_data_revision_name(lint)", source)


if __name__ == "__main__":
    unittest.main()
