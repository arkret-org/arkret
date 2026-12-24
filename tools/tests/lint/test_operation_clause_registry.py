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
        self.rows = {row["operation_id"]: row for row in self.operations}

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


if __name__ == "__main__":
    unittest.main()
