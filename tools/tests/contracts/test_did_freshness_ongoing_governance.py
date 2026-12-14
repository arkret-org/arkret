"""Verify ongoing_governance DID freshness is restricted to the 5 registered org/service operations."""

from __future__ import annotations

from pathlib import Path
import unittest

from tools.artifact_lint import core


ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
EXPECTED_ONGOING_GOVERNANCE_OPERATIONS = {
    "ak.root.identity.organization_registration.command.ensure.v1",
    "ak.root.identity.organization_registration.command.prepare.v1",
    "ak.root.identity.organization_registration.command.refresh.v1",
    "ak.root.identity.organization_registration.command.revoke.v1",
    "ak.root.identity.service_registration.command.ensure.v1",
}


def resolve_did_freshness_for_action(
    *,
    site_kind: str,
    site_id: str,
    subject_role: str,
    call_sites_by_key: dict[tuple[str, str], dict],
) -> tuple[str | None, str | None]:
    """Registered call sites are the sole source of DID freshness; subject_role never auto-enables it."""
    _ = subject_role
    row = call_sites_by_key.get((site_kind, site_id))
    if row is None:
        return (None, None)
    return (row["evidence_class"], row["freshness_profile_id"])


class DidFreshnessOngoingGovernanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.freshness = core.parse_json_file(ARTIFACTS / "registry/did-freshness-profile-registry.json")
        cls.catalog = core.parse_json_file(ARTIFACTS / "registry/contract-registry.json")
        cls.prose = (
            Path(__file__).resolve().parents[3]
            / "spec/v1/zh/identity/did-usage-and-verification.md"
        ).read_text(encoding="utf-8")

    def test_profile_and_prose_exclude_agent_from_ongoing_governance(self) -> None:
        profile = next(
            row
            for row in self.freshness["profiles"]
            if row["freshness_profile_id"] == "ak.did_freshness.ongoing_governance.v1"
        )
        self.assertIn("organization and service", profile["description"])
        self.assertIn("user-managed Agent", profile["description"])
        self.assertNotIn("organization, Agent and service", profile["description"])
        self.assertNotIn("organization、Agent 或 service", self.prose)

    def test_exact_four_organization_and_one_service_positive_call_sites(self) -> None:
        ongoing_sites = [
            row
            for row in self.freshness["call_sites"]
            if row["evidence_class"] == "ongoing_governance"
            or row["freshness_profile_id"] == "ak.did_freshness.ongoing_governance.v1"
        ]
        self.assertEqual(len(ongoing_sites), 5)
        for row in ongoing_sites:
            self.assertEqual(row["site_kind"], "operation")
            self.assertEqual(row["evidence_class"], "ongoing_governance")
            self.assertEqual(row["freshness_profile_id"], "ak.did_freshness.ongoing_governance.v1")
        self.assertEqual({row["site_id"] for row in ongoing_sites}, EXPECTED_ONGOING_GOVERNANCE_OPERATIONS)

        org_ops = [op for op in EXPECTED_ONGOING_GOVERNANCE_OPERATIONS if ".organization_registration." in op]
        svc_ops = [op for op in EXPECTED_ONGOING_GOVERNANCE_OPERATIONS if ".service_registration." in op]
        self.assertEqual(len(org_ops), 4)
        self.assertEqual(len(svc_ops), 1)

        catalog_ops = {
            row["operation_id"]: row
            for row in self.catalog["operation_registry"]["operations"]
        }
        for op_id in sorted(EXPECTED_ONGOING_GOVERNANCE_OPERATIONS):
            with self.subTest(operation_id=op_id):
                did_auth = catalog_ops[op_id]["did_authority"]
                self.assertEqual(did_auth["evidence_class"], "ongoing_governance")
                self.assertEqual(
                    did_auth["freshness_profile_id"],
                    "ak.did_freshness.ongoing_governance.v1",
                )

    def test_agent_live_and_historical_actions_never_trigger_ongoing_governance(self) -> None:
        by_key = {
            (row["site_kind"], row["site_id"]): row
            for row in self.freshness["call_sites"]
        }
        agent_live_and_historical_inputs = [
            ("event_kind", "ak.agent.provision"),
            ("event_kind", "ak.agent.key.authorize"),
            ("event_kind", "ak.agent.key.revoke"),
            ("event_kind", "ak.self.agent.pause"),
            ("event_kind", "ak.self.agent.resume"),
            ("event_kind", "ak.self.agent.deactivate"),
            ("operation", "ak.self.agent.resource.get.v1"),
            ("operation", "ak.gate.account.command.issue_session_grant.v1"),
            ("operation", "ak.peer.contacts.command.submit.v1"),
            ("verifier_action", "ak.verifier.mls.roster_attestor_at_signed_times.v1"),
        ]
        for site_kind, site_id in agent_live_and_historical_inputs:
            with self.subTest(site_kind=site_kind, site_id=site_id):
                evidence_class, profile_id = resolve_did_freshness_for_action(
                    site_kind=site_kind,
                    site_id=site_id,
                    subject_role="agent",
                    call_sites_by_key=by_key,
                )
                self.assertNotEqual(evidence_class, "ongoing_governance")
                self.assertNotEqual(profile_id, "ak.did_freshness.ongoing_governance.v1")
                if site_id == "ak.verifier.mls.roster_attestor_at_signed_times.v1":
                    self.assertEqual(evidence_class, "accepted_at_history")
                    self.assertIsNone(profile_id)


if __name__ == "__main__":
    unittest.main()
