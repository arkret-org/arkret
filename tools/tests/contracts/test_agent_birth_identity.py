"""Agent birth identity, service types and runtime key selection."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.checks.check_session_grant_kat import check_repository as check_session_grant_kat

ARTIFACTS = ROOT / "spec" / "v1" / "artifacts"


class AgentBirthIdentityTest(unittest.TestCase):
    def test_registered_service_types_and_subjects(self) -> None:
        contract = json.loads((ARTIFACTS / "registry" / "contract-registry.json").read_text(encoding="utf-8"))
        did_reg = contract["did_document_contract_registry"]
        service_types = {row["type"]: row for row in did_reg["arkret_service_types"]}
        self.assertEqual(set(service_types), {"ArkretService", "ArkretGovernanceService"})
        self.assertNotIn("agent", service_types["ArkretService"]["subjects"])
        for member in did_reg["known_members"]:
            self.assertNotIn("agent", member["subjects"], member["source_member"])

    def test_pcr_profile_binds_agent_provision(self) -> None:
        profiles = json.loads((ARTIFACTS / "profiles" / "conformance-profiles.json").read_text(encoding="utf-8"))
        pcr_invariants = "\n".join(
            profiles["profile_requirements"]["ak.profile.principal_control_realm.v1"]["binding_invariants"]
        )
        self.assertIn("ak.agent.provision", pcr_invariants)

    def test_agent_fixtures_use_birth_did_key_and_non_birth_runtime_selector(self) -> None:
        # 1. agent-mls-keypackage-authorization-fixture.json
        mls_auth = json.loads(
            (ARTIFACTS / "fixtures" / "agent-mls-keypackage-authorization-fixture.json").read_text(encoding="utf-8")
        )
        cases = {row["case_id"]: row for row in mls_auth["cases"]}
        pos = cases["current_agent_authorization_is_accepted"]
        self.assertTrue(pos["agent_id"].startswith("ak:did_core:key:"))
        self.assertTrue(pos["current_verification_method"].startswith("did:key:"))
        base, _, frag = pos["current_verification_method"].partition("#")
        self.assertNotEqual(frag, base.removeprefix("did:key:"))
        self.assertEqual(cases["birth_key_fragment_as_runtime_key_is_rejected"]["expected"]["decision"], "rejected")
        self.assertEqual(cases["retired_webvh_agent_identity_is_rejected"]["expected"]["decision"], "rejected")

        # 2. session-grant-issuance-fixture.json
        self.assertEqual(check_session_grant_kat(), [])
        sg = json.loads((ARTIFACTS / "fixtures" / "session-grant-issuance-fixture.json").read_text(encoding="utf-8"))
        agent_vec = next(v for v in sg["accepted_vectors"] if v["name"] == "agent_runtime")
        self.assertTrue(agent_vec["metadata"]["account_id"]["principal_id"].startswith("ak:did_core:key:"))
        self.assertTrue(agent_vec["metadata"]["holder_binding"]["verification_method"].startswith("did:key:"))
        self.assertTrue(sg["agent_initial_proof"]["request"]["principal_id"].startswith("ak:did_core:key:"))

        # 3. keypackage-lifecycle-fixture.json
        kl = json.loads((ARTIFACTS / "fixtures" / "keypackage-lifecycle-fixture.json").read_text(encoding="utf-8"))
        agent_sel = next(r for r in kl["unsigned_selector_transcripts"] if r["branch"] == "agent")
        self.assertTrue(agent_sel["unsigned_request"]["target_agent_id"].startswith("ak:did_core:key:"))
        self.assertTrue(agent_sel["unsigned_request"]["target_agent_verification_method"].startswith("did:key:"))

        # 4 & 5. keypackage-write-transcript-fixture.json & recovery-transcript-fixture.json
        for name in ("keypackage-write-transcript-fixture.json", "recovery-transcript-fixture.json"):
            doc = json.loads((ARTIFACTS / "fixtures" / name).read_text(encoding="utf-8"))
            self.assertTrue(doc["test_key"]["kid"].startswith("did:key:"), name)


if __name__ == "__main__":
    unittest.main()
