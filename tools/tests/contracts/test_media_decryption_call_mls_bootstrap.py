"""Executable reference evaluator for decrypting media-service parent/Call MLS barriers and first-leg bootstrap."""

from __future__ import annotations

import unittest
from pathlib import Path

from tools.artifact_lint import core

ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def evaluate_parent_mls(parent_mls: str) -> str | None:
    if parent_mls in {"never_activated_plaintext_allowed", "covered"}:
        return None
    if parent_mls == "lagging":
        return "mls_governance_binding_stale"
    return "revision_unavailable"


def evaluate_matrix_row(row: dict) -> dict:
    phase = row["phase"]
    if phase == "first_leg_roster_join":
        admitted_request_id: str | None = None
        outcomes: list[str] = []
        for candidate in row["concurrent_candidates"]:
            req_id = candidate["request_id"]
            if admitted_request_id == req_id:
                outcomes.append("duplicate_first_leg")
            elif (
                admitted_request_id is None
                and candidate["is_creator_actor"]
                and candidate["is_originating_endpoint"]
                and candidate["binding_valid"]
            ):
                admitted_request_id = req_id
                outcomes.append("committed_first_leg")
            else:
                outcomes.append("rejected_stale_bootstrap")
        return {
            "outcomes": outcomes,
            "admitted_legs": 1 if admitted_request_id is not None else 0,
            "epoch_zero_eligible_request_id": admitted_request_id,
        }

    if not row.get("authorization_valid_at_cut", True):
        if phase == "service_capture_start":
            return {"decision": "reject", "error_code": "capability_denied", "writes": 0}
        return {
            "decision": "reject",
            "error_code": "capability_denied",
            "bootstrap_binding": False,
            "media_released": False,
        }

    if phase == "issue_token":
        if row["call_state"] not in {"ringing", "connecting", "active"}:
            return {
                "decision": "reject",
                "error_code": "failed_precondition",
                "bootstrap_binding": False,
                "media_released": False,
            }
        if row["join_context"] == "refresh" and (
            not row.get("active_exact_binding", False) or row.get("media_escalated", False)
        ):
            return {
                "decision": "reject",
                "error_code": "failed_precondition",
                "bootstrap_binding": False,
                "media_released": False,
            }
        parent_err = evaluate_parent_mls(row["parent_mls"])
        if parent_err is not None:
            return {
                "decision": "reject",
                "error_code": parent_err,
                "bootstrap_binding": False,
                "media_released": False,
            }
        is_first_leg_bootstrap = (
            row["call_state"] == "ringing"
            and row["roster_history"] == "never_admitted"
            and row["call_mls"] == "uncreated"
            and row["is_creator_actor"]
            and row["is_originating_endpoint"]
            and row["join_context"] == "voluntary"
        )
        if is_first_leg_bootstrap:
            return {
                "decision": "accept",
                "bootstrap_binding": True,
                "media_released": False,
            }
        if row["call_mls"] == "indeterminate":
            return {
                "decision": "reject",
                "error_code": "revision_unavailable",
                "bootstrap_binding": False,
                "media_released": False,
            }
        if row["call_mls"] != "covered":
            return {
                "decision": "reject",
                "error_code": "mls_governance_binding_stale",
                "bootstrap_binding": False,
                "media_released": False,
            }
        return {
            "decision": "accept",
            "bootstrap_binding": False,
            "media_released": False,
        }

    if phase == "release_media":
        parent_err = evaluate_parent_mls(row["parent_mls"])
        if parent_err is not None:
            return {"decision": "reject", "error_code": parent_err, "media_released": False}
        if not row["active_leg_and_lease"]:
            return {"decision": "reject", "error_code": "failed_precondition", "media_released": False}
        if row["call_mls"] != "covered":
            err = "revision_unavailable" if row["call_mls"] == "indeterminate" else "mls_governance_binding_stale"
            return {"decision": "reject", "error_code": err, "media_released": False}
        return {"decision": "accept", "media_released": True}

    if phase == "service_capture_start":
        if not row["active_roster_and_lease"] or row["key_ref_scope"] != "same_call":
            return {"decision": "reject", "error_code": "failed_precondition", "writes": 0}
        if row["call_mls"] == "uncreated":
            return {"decision": "reject", "error_code": "failed_precondition", "writes": 0}
        parent_err = evaluate_parent_mls(row["parent_mls"])
        if parent_err is not None:
            return {"decision": "reject", "error_code": parent_err, "writes": 0}
        if row["call_mls"] == "indeterminate":
            return {"decision": "reject", "error_code": "revision_unavailable", "writes": 0}
        if row["call_mls"] != "covered":
            return {"decision": "reject", "error_code": "mls_governance_binding_stale", "writes": 0}
        return {"decision": "accept", "writes": 1}

    raise AssertionError(f"unknown matrix phase: {phase}")


class MediaDecryptionCallMlsBootstrapTest(unittest.TestCase):
    def test_decryption_scope_and_bootstrap_matrix(self) -> None:
        fixture = core.parse_json_file(ARTIFACTS / "fixtures/webrtc-media-plaintext-fixture.json")
        matrix = fixture["decryption_scope_matrix"]
        summary_case = next(
            case
            for case in fixture["cases"]
            if case["name"] == "independent_parent_and_call_mls_bootstrap_media_and_capture_matrix"
        )
        self.assertEqual(len(matrix), summary_case["expected"]["matrix_case_count"])

        pre_genesis_media_releases = 0
        rejected_capture_writes = 0
        for row in matrix:
            with self.subTest(name=row["name"]):
                actual = evaluate_matrix_row(row)
                self.assertEqual(actual, row["expected"])
                if row.get("call_mls") == "uncreated" and actual.get("media_released"):
                    pre_genesis_media_releases += 1
                if row["phase"] == "service_capture_start" and actual.get("decision") == "reject":
                    rejected_capture_writes += actual["writes"]

        self.assertEqual(pre_genesis_media_releases, summary_case["expected"]["pre_genesis_media_releases"])
        self.assertEqual(rejected_capture_writes, summary_case["expected"]["rejected_capture_writes"])


if __name__ == "__main__":
    unittest.main()
