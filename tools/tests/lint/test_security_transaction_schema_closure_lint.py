"""Mutation tests for canonical security-transaction intent and progress."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint import core, schemas

SCHEMA = (
    ROOT
    / "spec"
    / "v1"
    / "artifacts"
    / "schemas"
    / "security-transaction.schema.json"
)
FIXTURE = (
    ROOT
    / "spec"
    / "v1"
    / "artifacts"
    / "fixtures"
    / "security-transaction-resilience-fixture.json"
)


class SecurityTransactionSchemaClosureLintTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = core.parse_json_text(SCHEMA.read_text(encoding="utf-8"))
        cls.fixture = core.parse_json_text(FIXTURE.read_text(encoding="utf-8"))

    def _lint(self, mutation=None, fixture_mutation=None) -> list[str]:
        schema = copy.deepcopy(self.schema)
        fixture = copy.deepcopy(self.fixture)
        if mutation is not None:
            mutation(schema)
        if fixture_mutation is not None:
            fixture_mutation(fixture)
        original_load_json = schemas.load_json

        def load_json_with_mutation(lint, path):
            if path.resolve() == SCHEMA.resolve():
                return schema
            if path.resolve() == FIXTURE.resolve():
                return fixture
            return original_load_json(lint, path)

        schemas.load_json = load_json_with_mutation
        try:
            lint = schemas.Lint()
            schemas.check_security_transaction_schema_closure(lint)
            return lint.errors
        finally:
            schemas.load_json = original_load_json

    def test_current_schema_is_closed(self) -> None:
        self.assertEqual(self._lint(), [])

    def test_approval_requires_all_bindings(self):
        for field in ("revoke_event_id", "device_generation", "authorizing_device_id", "expires_at", "signature"):
            with self.subTest(field=field):
                errors = self._lint(lambda doc: doc["$defs"]["device_revoke_approval"]["required"].remove(field))
                self.assertTrue(any("device revoke approval" in error for error in errors))

    def test_closed_result(self):
        self.assertTrue(self._lint(lambda doc: doc["oneOf"].append({})))

    def test_recovery_create_cannot_drop_receipt(self) -> None:
        def mutate(schema):
            schema["$defs"]["recovery_create_request_body"]["required"].remove("recovery_receipt")
        self.assertTrue(any("sole signed recovery_receipt" in error for error in self._lint(mutate)))

    def test_recovery_result_cannot_be_partial(self) -> None:
        def mutate(schema):
            schema["$defs"]["recovery_transaction_completion"]["required"].remove("completion_attestation")
        self.assertTrue(any("real completion" in error for error in self._lint(mutate)))

    def test_missing_recovery_schema_case_fails(self) -> None:
        def mutate(fixture):
            fixture["schema_validation_cases"] = [row for row in fixture["schema_validation_cases"] if row["name"] != "single_submit_recovery_receipt"]
        self.assertTrue(any("schema cases are incomplete" in error for error in self._lint(fixture_mutation=mutate)))

    def test_bad_real_receipt_signature_fails(self) -> None:
        def mutate(fixture):
            fixture["single_submit_recovery_kat"]["receipt"]["signature_proof"]["signature"] = "A" * 86
        self.assertTrue(any("KAT invalid" in error for error in self._lint(fixture_mutation=mutate)))

    def test_changed_real_completion_bytes_fails(self) -> None:
        def mutate(fixture):
            fixture["single_submit_recovery_kat"]["expected_outcome"]["completion_attestation"]["new_device_generation"] += 1
        self.assertTrue(any("output mismatch" in error for error in self._lint(fixture_mutation=mutate)))

