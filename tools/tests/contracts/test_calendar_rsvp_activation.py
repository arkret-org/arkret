"""Bind Calendar RSVP privacy, basis admission, and single-authority stream_position reduction."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from tools.artifact_lint import core


ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
IDENTITY_FIELDS = ("start", "timezone", "all_day", "recurrence")
RECONFIRM_FIELDS = ("end", "status", "location", "call_id")
EVENT_REF_RE = re.compile(r"^ak:event:[A-Za-z0-9_-]{44}$")


def canonical_key(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def evaluate_rsvp_basis_admission(case_input: dict) -> dict:
    """Evaluate §8.1 three-layer schedule_basis_event_ids admission without schedule decryption."""
    refs = case_input["schedule_basis_event_ids"]
    if not isinstance(refs, list) or len(refs) != 1 or len(set(refs)) != len(refs):
        return {
            "semantic_outcome": "reject",
            "reason_code": "rsvp_basis_malformed",
            "writes": 0,
        }
    ref = refs[0]
    if not isinstance(ref, str) or not EVENT_REF_RE.fullmatch(ref):
        return {
            "semantic_outcome": "reject",
            "reason_code": "rsvp_basis_malformed",
            "writes": 0,
        }
    known = set(case_input.get("known_same_realm_calendar_events", ()))
    if ref not in known:
        return {
            "semantic_outcome": "defer",
            "reason_code": "dependency_missing",
            "writes": 0,
        }
    # Layer 3 (whether the update touched the calendar subtree) is projection-only.
    return {
        "semantic_outcome": "accept",
        "writes": 1,
    }


def evaluate_rsvp_privacy_branch(case_input: dict) -> dict:
    """Evaluate §8.2 bidirectional MLS genesis branch exclusivity at the admission cut."""
    mode = case_input["evaluation_mode"]
    if mode == "client_authoring":
        if case_input["mls_genesis_state"] == "accepted" and not case_input.get("client_has_scope_key", False):
            return {
                "semantic_outcome": "reject",
                "reason_code": "unsupported_feature",
                "writes": 0,
            }
        raise ValueError(f"unsupported client_authoring input: {case_input}")

    cut_state = (
        case_input["original_cut_mls_genesis_state"]
        if mode == "historical_replay"
        else case_input["mls_genesis_state"]
    )
    if cut_state == "unknown":
        return {
            "semantic_outcome": "defer",
            "reason_code": "dependency_missing",
            "writes": 0,
        }

    branch = case_input["branch"]
    if cut_state == "unactivated":
        if branch == "encrypted_response":
            return {
                "semantic_outcome": "reject",
                "error_code": "failed_precondition",
                "reason_code": "pre_genesis_encrypted_rsvp_forbidden",
                "writes": 0,
            }
        if branch == "response":
            if case_input.get("realm_allows_rsvp_response") and case_input.get("service_allows_rsvp_response"):
                return {"semantic_outcome": "accept", "writes": 1}
            return {
                "semantic_outcome": "reject",
                "reason_code": "unsupported_feature",
                "writes": 0,
            }

    if cut_state == "accepted":
        if branch == "response":
            return {
                "semantic_outcome": "reject",
                "error_code": "failed_precondition",
                "reason_code": "mls_activation_required",
                "writes": 0,
            }
        if branch == "encrypted_response":
            if case_input.get("content_type") != "application/vnd.arkret.calendar-rsvp-response+json":
                return {
                    "semantic_outcome": "reject",
                    "reason_code": "schema_violation",
                    "writes": 0,
                }
            if not case_input.get("envelope_binds_target_scope_accepted_epoch", False):
                return {
                    "semantic_outcome": "reject",
                    "error_code": "failed_precondition",
                    "writes": 0,
                }
            return {"semantic_outcome": "accept", "writes": 1}

    raise ValueError(f"unexpected cut state or branch: {case_input}")


def classify_rsvp_basis(
    basis_event_id: str,
    occurrence: str | None,
    schedule_revisions: dict[str, dict],
    current_source_id: str,
) -> str:
    if basis_event_id not in schedule_revisions:
        return "unresolved_basis"
    if basis_event_id == current_source_id:
        return "current"
    basis_schedule = schedule_revisions[basis_event_id]["schedule"]
    current_schedule = schedule_revisions[current_source_id]["schedule"]
    if any(basis_schedule.get(field) != current_schedule.get(field) for field in IDENTITY_FIELDS):
        return "stale_orphaned" if occurrence is not None else "effective_needs_reconfirmation"
    if any(basis_schedule.get(field) != current_schedule.get(field) for field in RECONFIRM_FIELDS):
        return "effective_needs_reconfirmation"
    return "current"


def reduce_calendar_projection(case: dict, *, lift_quarantine: bool = False) -> dict:
    target_strand = case["target_strand_id"]
    target_scope = case["target_write_scope"]
    authoritative_stream = case["authoritative_stream_ref"]
    quarantined = set() if lift_quarantine else set(case["quarantined_event_ids"])

    scoped = [
        commit
        for commit in case["delivered_commits"]
        if commit["write_scope"] == target_scope
        and commit["target_strand_id"] == target_strand
        and commit["event_id"] not in quarantined
    ]

    if any(commit["stream_ref"] != authoritative_stream for commit in scoped):
        return {"decision": "reject", "reason_code": "cross_stream_ordering_forbidden"}

    ordered = sorted(scoped, key=lambda item: item["stream_position"])
    if len({item["stream_position"] for item in ordered}) != len(ordered):
        return {"decision": "reject", "reason_code": "duplicate_stream_position"}

    strand_writes = [
        item for item in ordered if item["kind"] in ("ak.strand.create", "ak.strand.update")
    ]
    schedule_writes = [item for item in strand_writes if item.get("writes_calendar_subtree")]
    if not schedule_writes:
        return {"decision": "reject", "reason_code": "calendar_schedule_unavailable"}

    current_schedule = schedule_writes[-1]
    schedule_by_id = {item["event_id"]: item for item in schedule_writes}

    partitions: dict[tuple[str, str], dict] = {}
    for item in ordered:
        if item["kind"] != "ak.rsvp.set":
            continue
        if len(item["schedule_basis_event_ids"]) != 1:
            return {"decision": "reject", "reason_code": "rsvp_basis_malformed"}
        key = (
            canonical_key(item["actor_id"]),
            "" if item["occurrence"] is None else item["occurrence"],
        )
        partitions[key] = item

    rendered_partitions = []
    for (_, _), winner in sorted(partitions.items(), key=lambda entry: entry[0]):
        basis_id = winner["schedule_basis_event_ids"][0]
        rendered_partitions.append(
            {
                "actor_id": winner["actor_id"],
                "occurrence": winner["occurrence"],
                "winner_event_id": winner["event_id"],
                "winner_stream_position": winner["stream_position"],
                "status": winner["status"],
                "basis_state": classify_rsvp_basis(
                    basis_id,
                    winner["occurrence"],
                    schedule_by_id,
                    current_schedule["event_id"],
                ),
            }
        )

    return {
        "decision": "ok",
        "schedule_revision_source": current_schedule["event_id"],
        "schedule_stream_position": current_schedule["stream_position"],
        "strand_stream_position": strand_writes[-1]["stream_position"],
        "rsvp_partitions": rendered_partitions,
    }


class CalendarRsvpActivationTest(unittest.TestCase):
    def test_bidirectional_mls_genesis_privacy_matrix_and_zero_write_rejections(self):
        calendar = core.parse_json_file(ARTIFACTS / "fixtures/calendar-rsvp-fixture.json")
        visibility = core.parse_json_file(ARTIFACTS / "fixtures/visibility-policy-fixture.json")
        cases = {case["name"]: case for case in calendar["semantic_cases"]}
        failures = {case["case_id"]: case for case in visibility["cases"]}
        examples = {case["name"]: case for case in calendar["schema_validation_cases"]}
        self.assertNotIn("rsvp_privacy_plaintext_branch_rejected_under_e2ee_floor", cases)

        plaintext = examples["rsvp_privacy_plaintext_response_instance_valid"]
        filename, pointer = plaintext["schema_ref"].split("#")
        validator = core.schema_validator(ARTIFACTS / filename, "#" + pointer)
        validator.validate({**plaintext["instance"], "occurrence": None})
        malformed = examples["rsvp_privacy_encrypted_response_wrong_content_type_rejected"]
        self.assertFalse(validator.is_valid(malformed["instance"]))
        self.assertEqual(malformed["expected_reason_code"], "schema_violation")

        rejected_after_genesis = cases["rsvp_privacy_plaintext_branch_rejected_after_mls_genesis"]
        observed = {
            "outcome": rejected_after_genesis["expected_error_code"],
            "reason": rejected_after_genesis["expected_reason_code"],
        }
        self.assertEqual(observed, failures["plaintext_write_after_activation_rejected"]["expected"])
        self.assertNotEqual(observed["reason"], failures["mls_activation_irreversible"]["expected"]["reason"])

        privacy_cases = [
            "rsvp_privacy_plaintext_branch_rejected_after_mls_genesis",
            "rsvp_privacy_encrypted_branch_rejected_before_mls_genesis",
            "rsvp_privacy_encrypted_branch_accepted_after_mls_genesis",
            "rsvp_privacy_foreign_scope_epoch_rejected",
            "rsvp_privacy_unknown_activation_state_defers",
            "rsvp_privacy_concurrent_genesis_revalidates_at_admission_cut",
            "rsvp_privacy_historical_pre_genesis_plaintext_replays_at_original_cut",
            "rsvp_privacy_no_silent_plaintext_downgrade",
            "rsvp_privacy_plaintext_branch_requires_dual_authorization",
            "rsvp_privacy_plaintext_branch_realm_only_rejected",
            "rsvp_privacy_plaintext_branch_service_only_rejected",
            "rsvp_privacy_plaintext_branch_undeclared_rejected",
        ]
        for name in privacy_cases:
            case = cases[name]
            with self.subTest(case=name):
                result = evaluate_rsvp_privacy_branch(case["input"])
                self.assertEqual(result["semantic_outcome"], case["semantic_outcome"])
                self.assertEqual(result["writes"], case["expected_writes"])
                if case["semantic_outcome"] != "accept":
                    self.assertEqual(result["writes"], 0)
                if "expected_error_code" in case:
                    self.assertEqual(result["error_code"], case["expected_error_code"])
                if "expected_reason_code" in case:
                    self.assertEqual(result["reason_code"], case["expected_reason_code"])
                if "forbid_reason_code" in case:
                    self.assertNotEqual(result.get("reason_code"), case["forbid_reason_code"])

    def test_schedule_basis_refs_single_typed_event_id_contract(self):
        calendar = core.parse_json_file(ARTIFACTS / "fixtures/calendar-rsvp-fixture.json")
        cases = {case["name"]: case for case in calendar["semantic_cases"]}
        examples = {case["name"]: case for case in calendar["schema_validation_cases"]}
        self.assertNotIn("rsvp_admission_basis_sorted_ascending_accepted", cases)

        # Verify schema-level rejections for empty, duplicate, and >1 schedule_basis_event_ids.
        sample = examples["rsvp_payload_empty_basis_rejected"]
        filename, pointer = sample["schema_ref"].split("#")
        validator = core.schema_validator(ARTIFACTS / filename, "#" + pointer)
        for schema_neg in (
            "rsvp_payload_empty_basis_rejected",
            "rsvp_payload_duplicate_basis_rejected",
            "rsvp_admission_basis_over_cap_rejected",
        ):
            with self.subTest(schema_case=schema_neg):
                self.assertFalse(validator.is_valid(examples[schema_neg]["instance"]))

        basis_cases = [
            "rsvp_admission_single_typed_basis_ref_accepted",
            "rsvp_admission_basis_multiple_refs_rejected",
            "rsvp_admission_basis_multiple_refs_descending_also_rejected",
            "rsvp_admission_basis_not_typed_event_id_rejected",
            "rsvp_admission_basis_pending_dependency",
            "rsvp_admission_basis_validity_is_projection_only",
        ]
        for name in basis_cases:
            case = cases[name]
            with self.subTest(case=name):
                result = evaluate_rsvp_basis_admission(case["input"])
                self.assertEqual(result["semantic_outcome"], case["semantic_outcome"])
                self.assertEqual(result["writes"], case["expected_writes"])
                if "expected_reason_code" in case:
                    self.assertEqual(result["reason_code"], case["expected_reason_code"])

    def test_executable_calendar_stream_position_reduction(self):
        calendar = core.parse_json_file(ARTIFACTS / "fixtures/calendar-rsvp-fixture.json")
        reduction_cases = calendar["executable_reduction_cases"]
        self.assertGreaterEqual(len(reduction_cases), 5)
        for case in reduction_cases:
            with self.subTest(case=case["name"]):
                self.assertEqual(reduce_calendar_projection(case), case["expected"])
                reversed_case = {**case, "delivered_commits": list(reversed(case["delivered_commits"]))}
                self.assertEqual(reduce_calendar_projection(reversed_case), case["expected"])
                if "expected_after_quarantine_lift" in case:
                    self.assertEqual(
                        reduce_calendar_projection(case, lift_quarantine=True),
                        case["expected_after_quarantine_lift"],
                    )


if __name__ == "__main__":
    unittest.main()
