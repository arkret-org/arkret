from __future__ import annotations

import json
import unittest

from tools.artifact_lint.core import ARTIFACTS


def expand_profile_operations(profiles: dict, profile_id: str) -> set[str]:
    ops: set[str] = set()
    row = profiles[profile_id]
    for parent in row.get("inherits", []):
        ops |= expand_profile_operations(profiles, parent)
    for req in row.get("operation_requirements", []):
        if req["direction"] == "provide":
            ops.add(req["operation_id"])
    return ops


def evaluate_startup_claim_guard(
    *,
    profiles: dict,
    provided_operations: set[str],
    supported_features: set[str],
    allows_runtime_access_to_issuer_projection: bool = False,
    revives_agent_pairing_endpoint: bool = False,
    introduces_agent_cold_backup_series: bool = False,
) -> tuple[bool, str | None]:
    required_ops = expand_profile_operations(profiles, "ak.profile.agent_provisioning.v1")
    missing_ops = required_ops - provided_operations
    if missing_ops:
        return (False, f"missing_operations:{sorted(missing_ops)[0]}")
    required_features = set(
        profiles["ak.profile.agent_provisioning.v1"]["feature_discovery"]["required"]
    ) | set(profiles["ak.profile.agent_runtime.v1"]["feature_discovery"]["required"])
    missing_features = required_features - supported_features
    if missing_features:
        return (False, f"missing_features:{sorted(missing_features)[0]}")
    if revives_agent_pairing_endpoint:
        return (False, "retired_agent_pairing_forbidden")
    if allows_runtime_access_to_issuer_projection:
        return (False, "issuer_projection_leaked_to_runtime")
    if introduces_agent_cold_backup_series:
        return (False, "agent_cold_backup_series_forbidden")
    return (True, None)


class AgentProvisioningDiscoveryContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.profiles = json.loads(
            (ARTIFACTS / "profiles" / "conformance-profiles.json").read_text(encoding="utf-8")
        )["profile_requirements"]
        cls.operations = {
            row["operation_id"]
            for row in json.loads(
                (ARTIFACTS / "registry" / "contract-registry.json").read_text(encoding="utf-8")
            )["operation_registry"]["operations"]
        }

    def test_retired_agent_pairing_and_did_commitment_removed_and_read_ops_required(self) -> None:
        prov = self.profiles["ak.profile.agent_provisioning.v1"]
        runtime = self.profiles["ak.profile.agent_runtime.v1"]
        features = set(prov["feature_discovery"]["required"])
        for retired in (
            "pairing_request",
            "pending_runtime_key_status",
            "agent_requested_scope_did_commitment",
        ):
            self.assertNotIn(retired, features)
        for required in (
            "agent_requested_scope_birth_commitment",
            "target_bound_runtime_key_pop",
            "same_key_renewal_omits_claim",
            "runtime_key_binding_conflict_cas",
            "runtime_key_missing_readiness",
            "role_scoped_agent_read_projections",
        ):
            self.assertIn(required, features)

        runtime_ops = {r["operation_id"] for r in runtime["operation_requirements"]}
        self.assertIn("ak.self.agent.resource.get.v1", runtime_ops)
        expanded_ops = expand_profile_operations(self.profiles, "ak.profile.agent_provisioning.v1")
        self.assertIn("ak.self.agent.read.list.v1", expanded_ops)
        self.assertIn("ak.self.agent.resource.get.v1", expanded_ops)
        # Human device pairing remains intact while no Agent pairing operation exists.
        self.assertTrue(any("device" in op and "pairing" in op for op in self.operations))
        self.assertFalse(any("agent" in op and "pairing" in op for op in self.operations))
        # KeyBackup operations remain solely for Human controller Sidecar deposits / recovery unlock, never Agent cold backup series.
        pcr_rules = self.profiles["ak.profile.principal_control_realm.v1"][
            "agent_control_event_placement"
        ]["rules"]
        self.assertTrue(any("Agent PCR has no KeyBackup series" in r for r in pcr_rules))

    def test_startup_claim_guard_positive_and_negative_provider_checks(self) -> None:
        full_ops = expand_profile_operations(self.profiles, "ak.profile.agent_provisioning.v1")
        full_features = set(
            self.profiles["ak.profile.agent_provisioning.v1"]["feature_discovery"]["required"]
        ) | set(self.profiles["ak.profile.agent_runtime.v1"]["feature_discovery"]["required"])

        self.assertEqual(
            evaluate_startup_claim_guard(
                profiles=self.profiles,
                provided_operations=full_ops,
                supported_features=full_features,
            ),
            (True, None),
        )

        # Removing list, GET, target-bound PoP, or leaking issuer projection / reviving pairing / adding Agent cold backup all fail.
        for missing_op in ("ak.self.agent.read.list.v1", "ak.self.agent.resource.get.v1"):
            ok, reason = evaluate_startup_claim_guard(
                profiles=self.profiles,
                provided_operations=full_ops - {missing_op},
                supported_features=full_features,
            )
            self.assertFalse(ok)
            self.assertIn(missing_op, reason or "")

        ok_pop, reason_pop = evaluate_startup_claim_guard(
            profiles=self.profiles,
            provided_operations=full_ops,
            supported_features=full_features - {"target_bound_runtime_key_pop"},
        )
        self.assertFalse(ok_pop)
        self.assertIn("target_bound_runtime_key_pop", reason_pop or "")

        self.assertFalse(
            evaluate_startup_claim_guard(
                profiles=self.profiles,
                provided_operations=full_ops,
                supported_features=full_features,
                allows_runtime_access_to_issuer_projection=True,
            )[0]
        )
        self.assertFalse(
            evaluate_startup_claim_guard(
                profiles=self.profiles,
                provided_operations=full_ops,
                supported_features=full_features,
                revives_agent_pairing_endpoint=True,
            )[0]
        )
        self.assertFalse(
            evaluate_startup_claim_guard(
                profiles=self.profiles,
                provided_operations=full_ops,
                supported_features=full_features,
                introduces_agent_cold_backup_series=True,
            )[0]
        )


if __name__ == "__main__":
    unittest.main()
