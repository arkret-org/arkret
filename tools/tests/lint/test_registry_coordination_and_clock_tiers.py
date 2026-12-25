"""Unit tests for canonical operation HTTP contracts, coordination relations, clock tiers, and certification tiers."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from tools.artifact_lint.core import ARTIFACTS, Lint
from tools.artifact_lint.foundation import (
    conformance_certification_tier_errors,
    coordination_relation_errors,
    deployment_errors,
    operation_http_contract_errors,
)
from tools.artifact_lint.time_tolerances import (
    EXPECTED_CLOCK_TIERS,
    EXPECTED_SCENARIOS,
    check_protocol_time_tolerance_closure,
    clock_tier_errors,
)
from tools.pipeline.operation_http_contract import (
    ALLOWED_BODY_CLASSES,
    validate_operation_http_contract,
)
from tools.release_gate import (
    check_stable_promotion_evidence,
    validate_certification_tiers,
)


class RegistryCoordinationAndClockTiersTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = json.loads(
            (ARTIFACTS / "registry" / "contract-registry.json").read_text(encoding="utf-8")
        )
        cls.profiles = json.loads(
            (ARTIFACTS / "profiles" / "conformance-profiles.json").read_text(encoding="utf-8")
        )
        cls.error_registry = json.loads(
            (ARTIFACTS / "registry" / "error-code-registry.json").read_text(encoding="utf-8")
        )
        cls.error_mapping = json.loads(
            (ARTIFACTS / "registry" / "operations-error-mapping.json").read_text(encoding="utf-8")
        )
        cls.service_kinds = json.loads(
            (ARTIFACTS / "registry" / "service-kind-registry.json").read_text(encoding="utf-8")
        )

    def test_operation_body_class_and_write_idempotency_contracts_pass_and_reject_bypass(self) -> None:
        operations = self.contract["operation_registry"]["operations"]
        self.assertEqual(operation_http_contract_errors(operations), [])
        by_id = {row["operation"]: row for row in operations}
        self.assertEqual(
            by_id["ak.peer.erasure_receipt.resource.get.v1"]["body_class"],
            "non_streaming_json",
        )
        self.assertEqual(
            by_id["ak.self.committed_event.delivery_status.resource.get.v1"]["body_class"],
            "non_streaming_json",
        )
        recover = by_id["ak.gate.account.erasure_request.command.recover.v1"]
        self.assertEqual(recover["idempotency_mechanism"], "canonical_hash")
        self.assertEqual(recover["canonical_hash_input"], "full_body")
        self.assertIs(recover["retry_safe"], True)

        for row in operations:
            validate_operation_http_contract(row)
            self.assertIn(row.get("body_class"), ALLOWED_BODY_CLASSES)

        missing_body = copy.deepcopy(by_id["ak.self.committed_event.delivery_status.resource.get.v1"])
        missing_body.pop("body_class", None)
        with self.assertRaises(ValueError):
            validate_operation_http_contract(missing_body)
        self.assertTrue(operation_http_contract_errors([missing_body]))

        none_body = copy.deepcopy(by_id["ak.peer.erasure_receipt.resource.get.v1"])
        none_body["body_class"] = "none"
        with self.assertRaises(ValueError):
            validate_operation_http_contract(none_body)
        self.assertTrue(operation_http_contract_errors([none_body]))

        contradictory_write = copy.deepcopy(recover)
        contradictory_write["idempotency_mechanism"] = "none"
        contradictory_write.pop("canonical_hash_input", None)
        contradictory_write["retry_safe"] = True
        with self.assertRaises(ValueError):
            validate_operation_http_contract(contradictory_write)
        self.assertTrue(operation_http_contract_errors([contradictory_write]))

    def test_authorized_plaintext_search_and_new_schemas_are_registered(self) -> None:
        operations = {
            row["operation"]: row
            for row in self.contract["operation_registry"]["operations"]
        }
        self.assertIn("ak.self.realm.content.read.search.v1", operations)
        search_op = operations["ak.self.realm.content.read.search.v1"]
        self.assertEqual(search_op["http"], "POST /_arkret/self/realms/{realm_id}/search")
        self.assertEqual(search_op["body_class"], "non_streaming_json")
        self.assertEqual(search_op["max_items"], 100)
        self.assertEqual(
            search_op["request_schema_ref"],
            "schemas/query.schema.json#/$defs/search_request_body",
        )
        self.assertEqual(
            search_op["response_schema_ref"],
            "schemas/query.schema.json#/$defs/search_response_body",
        )

        reasons = {
            row["code"]: row for row in self.error_registry.get("reason_codes", [])
        }
        self.assertIn("encrypted_scope_server_search_forbidden", reasons)
        reason = reasons["encrypted_scope_server_search_forbidden"]
        self.assertEqual(reason["problem_code"], "capability_denied")
        self.assertEqual(reason["response_status"], 403)
        self.assertEqual(reason["default_recovery_class"], "fail_terminal_no_retry")

        schemas = {
            row["schema"]: row
            for row in self.contract["schema_registry"]["schemas"]
        }
        self.assertIn("ak.schema.synthesis_collab_signal_plaintext.v1", schemas)
        self.assertIn("ak.schema.portable_export_archive.v1", schemas)

        self.assertEqual(
            list(deployment_errors(self.contract["operation_registry"], self.profiles)),
            [],
        )

    def test_coordination_relations_closure_and_negative_mutations(self) -> None:
        op_reg = self.contract["operation_registry"]
        relations = op_reg.get("coordination_relations")
        self.assertIsInstance(relations, list)
        self.assertGreaterEqual(len(relations), 10)
        self.assertEqual(
            coordination_relation_errors(
                op_reg,
                self.service_kinds,
                self.error_registry,
                self.error_mapping,
            ),
            [],
        )

        empty_reg = copy.deepcopy(op_reg)
        empty_reg["coordination_relations"] = []
        self.assertTrue(
            coordination_relation_errors(
                empty_reg, self.service_kinds, self.error_registry, self.error_mapping
            )
        )

        extra_key_reg = copy.deepcopy(op_reg)
        extra_key_reg["coordination_relations"][0]["tcb_internal_hook"] = "/internal/introspect"
        self.assertTrue(
            coordination_relation_errors(
                extra_key_reg, self.service_kinds, self.error_registry, self.error_mapping
            )
        )

        wrong_service_reg = copy.deepcopy(op_reg)
        wrong_service_reg["coordination_relations"][0]["target_service_kind"] = "push_gateway"
        self.assertTrue(
            coordination_relation_errors(
                wrong_service_reg, self.service_kinds, self.error_registry, self.error_mapping
            )
        )

        bad_error_reg = copy.deepcopy(op_reg)
        bad_error_reg["coordination_relations"][0]["error_translations"][0][
            "downstream_error_code"
        ] = "nonexistent_error_code"
        self.assertTrue(
            coordination_relation_errors(
                bad_error_reg, self.service_kinds, self.error_registry, self.error_mapping
            )
        )

    def test_clock_tiers_close_all_113_scenarios_losslessly(self) -> None:
        time_reg = self.contract["protocol_time_tolerance_registry"]
        self.assertEqual(set(time_reg.get("clock_tiers", {})), set(EXPECTED_CLOCK_TIERS))
        self.assertEqual(len(time_reg["scenarios"]), len(EXPECTED_SCENARIOS))
        self.assertEqual(len(time_reg["scenarios"]), 113)

        lint = Lint()
        check_protocol_time_tolerance_closure(lint)
        self.assertEqual(lint.errors, [])

        tolerances = {row["tolerance_id"]: row for row in time_reg["tolerances"]}
        self.assertEqual(clock_tier_errors(time_reg, tolerances), [])

        missing_tier = copy.deepcopy(time_reg)
        missing_tier["scenarios"][0].pop("clock_tier", None)
        self.assertTrue(clock_tier_errors(missing_tier, tolerances))

        mismatched_window = copy.deepcopy(time_reg)
        burst_scenario = next(
            row
            for row in mismatched_window["scenarios"]
            if row["clock_tier"] == "subsecond_handshake_burst"
        )
        burst_scenario["clock_tier"] = "standard_single_use_proof"
        self.assertTrue(clock_tier_errors(mismatched_window, tolerances))

    def test_strand_archive_and_restore_use_strand_state_transition_payload(self) -> None:
        events = {
            row["event_kind"]: row
            for row in self.contract["event_kind_registry"]["event_kinds"]
        }
        for kind in ("ak.strand.archive", "ak.strand.restore"):
            row = events[kind]
            self.assertEqual(
                row["payload_schema_ref"],
                "schemas/event-payload.schema.json#/$defs/strand_state_transition_payload",
            )
            selectors = [
                sw["state_selector"]["field"]
                for sw in row["state_writes"]
            ]
            self.assertEqual(selectors, ["payload.strand_id", "payload.strand_id"])

    def test_certification_tiers_decouple_tier_0_from_mimi_and_sovereign_single_sig(self) -> None:
        claimable = set(
            self.profiles["implementation_profiles"]
            + self.profiles["deployment_profiles"]
            + self.profiles["hardening_profiles"]
        )
        self.assertIn("ak.profile.search.authorized_plaintext.v1", claimable)
        self.assertIn("ak.profile.synthesis_realtime_collab.v1", claimable)
        self.assertEqual(
            conformance_certification_tier_errors(self.profiles, claimable), []
        )
        errors, tier_0 = validate_certification_tiers(self.profiles)
        self.assertEqual(errors, [])
        self.assertNotIn("ak.profile.mimi_interop.v1", tier_0["profiles"])
        self.assertNotIn("ak.profile.sovereign_deployment.v1", tier_0["profiles"])
        self.assertNotIn("ak.profile.high_security_organization.v1", tier_0["profiles"])

        passing_evidence = {
            "implementations": [
                {
                    "implementation_id": "impl_alpha",
                    "runner_result": "pass",
                    "artifact_digest": "sha256:" + "a" * 64,
                    "passed_suites": [
                        "core_event_store",
                        "sync",
                        "state",
                        "capability",
                        "security_negative",
                    ],
                },
                {
                    "implementation_id": "impl_beta",
                    "runner_result": "pass",
                    "artifact_digest": "sha256:" + "b" * 64,
                    "passed_suites": [
                        "core_event_store",
                        "sync",
                        "state",
                        "capability",
                        "security_negative",
                    ],
                },
            ]
        }
        self.assertIsNone(
            check_stable_promotion_evidence(
                release_tag_override="v1.0.0",
                evidence_override=passing_evidence,
                profiles_override=self.profiles,
            )
        )

        leaked_profiles = copy.deepcopy(self.profiles)
        leaked_profiles["certification_tiers"]["tiers"]["tier_2_bridge_and_sovereign"][
            "profiles"
        ].remove("ak.profile.mimi_interop.v1")
        leaked_profiles["certification_tiers"]["tiers"]["tier_0_core_interop"][
            "profiles"
        ].append("ak.profile.mimi_interop.v1")
        self.assertIsNotNone(
            check_stable_promotion_evidence(
                release_tag_override="v1.0.0",
                evidence_override=passing_evidence,
                profiles_override=leaked_profiles,
            )
        )


if __name__ == "__main__":
    unittest.main()
