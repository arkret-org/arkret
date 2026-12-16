"""Mutation tests for the target-bound Agent runtime claim."""

import json
import unittest
from pathlib import Path

from tools.artifact_lint import fixtures as fixture_lint

FIXTURE = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/fixtures/agent-vectors-fixture.json"


class AgentRuntimeKeyClaimTest(unittest.TestCase):
    def setUp(self):
        data = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.case = next(case for case in data["cases"] if case["name"] == "agent_runtime_key_authorization")

    def errors(self):
        lint = fixture_lint.Lint()
        fixture_lint.check_agent_runtime_key_claim(lint, FIXTURE, self.case)
        return lint.errors

    def test_runtime_endpoint_keeps_original_key_on_renewal(self):
        renewal = self.case["endpoint_renewal"]
        claim = self.case["claim"]
        self.assertEqual(renewal["agent_account_id"], claim["agent_account_id"])
        self.assertEqual(renewal["public_key"], claim["public_key"])
        birth = claim["agent_account_id"]["principal_id"].removeprefix("ak:did_core:key:")
        self.assertEqual(renewal["endpoint"], {
            "kind": "agent_runtime",
            "verification_method": "did:key:" + birth + "#" + renewal["key_id"],
        })

    def test_valid_claim_signature(self):
        self.assertEqual(self.errors(), [])

    def test_target_mutation_invalidates_signature(self):
        for field in ("agent_account_id", "controller_account_id", "principal_control_realm_id"):
            with self.subTest(field=field):
                original = self.case["claim"][field]
                self.case["claim"][field] = "different"
                self.assertTrue(any("invalid target-bound signature" in error for error in self.errors()))
                self.case["claim"][field] = original

    def test_raw_key_mutation_invalidates_signature(self):
        self.case["claim"]["public_key"]["key"] = "A" * 43
        self.assertTrue(any("invalid target-bound signature" in error for error in self.errors()))

class AgentScopeDisclosureTest(unittest.TestCase):
    def setUp(self):
        cases = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]
        self.disclosure = next(row["disclosure"] for row in cases if row["name"] == "agent_requested_scope_privacy")

    def errors(self):
        lint = fixture_lint.Lint()
        fixture_lint.check_agent_scope_disclosure(lint, FIXTURE, self.disclosure)
        return lint.errors

    def test_controller_signature(self):
        self.assertEqual(self.errors(), [])

    def test_scope_disclosure_tampering(self):
        for field in ("controller_principal_id", "challenge", "agent_id", "verifier_id"):
            with self.subTest(field=field):
                self.setUp()
                self.disclosure[field] += "x"
                self.assertTrue(self.errors())
        for field in ("created_at", "jws", "payload_digest", "audience", "verification_method"):
            with self.subTest(field=field):
                self.setUp()
                proof = self.disclosure["proofs"][0]
                proof[field] = proof[field].replace("..", "..x") if field == "jws" else proof[field] + "x"
                self.assertTrue(self.errors())
