"""Exercise per-carrier cardinality independently of authority qualification."""
import json
import unittest

from tools.artifact_lint.fixtures import ARTIFACTS, Lint, check_json_instance_against_schema


class ApprovalSubmissionCapacity(unittest.TestCase):
    def accepts(self, ref, instance):
        errors = Lint()
        check_json_instance_against_schema(
            errors, ARTIFACTS / "fixtures/approval-signature-kat-fixture.json",
            "capacity", "schemas/" + ref, instance,
        )
        return not errors.errors

    def test_management_requirement_limits(self):
        ref = "policy.schema.json#/$defs/management_review_requirement"
        actors = [{"kind": "account", "account_id": {
            "principal_id": f"ak:did_core:web:approval{i}.example",
            "station_id": "ak:did_core:web:station.example",
        }} for i in range(9)]
        for roster, threshold, ok in [
            (actors[:8], 8, True), (actors, 8, False), (actors[:8], 9, False),
            (actors[:2] * 2, 1, False), (actors[:1], 0, False), ([], 1, False),
        ]:
            obj = dict(approver_actor_ids=roster, min_approver_count=threshold, max_age_ms=1000)
            self.assertEqual(self.accepts(ref, obj), ok)

    def test_event_and_narrow_submission_limits(self):
        fixture = json.loads((ARTIFACTS / "fixtures/approval-signature-kat-fixture.json").read_bytes())
        signature = fixture["vectors"][0]["approval_signature"]
        # Count only. Cryptographic admission and context bindings are checked
        # by the separate signature KAT and the Cotest multi-signer consumer.
        for ref, upper in [
            ("service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission", 64),
            ("mls-commit-submission.schema.json#", 16),
            ("authority-commit-operations.schema.json#/$defs/organization_genesis_signer_fact", 16),
        ]:
            ref += "/properties/approval_signatures"
            for count in (0, 16, 17, 64, 65):
                with self.subTest(ref=ref, count=count):
                    self.assertEqual(self.accepts(ref, [signature] * count), 1 <= count <= upper)
