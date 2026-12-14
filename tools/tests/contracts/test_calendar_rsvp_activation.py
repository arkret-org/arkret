"""Bind Calendar RSVP privacy and single-authority stream_position reduction cases."""

import json
import unittest
from pathlib import Path

from tools.artifact_lint import core


ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
IDENTITY_FIELDS = ("start", "timezone", "all_day", "recurrence")
RECONFIRM_FIELDS = ("end", "status", "location", "call_id")


def canonical_key(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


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

    # Filter by effective write scope and target Strand first.
    scoped = [
        commit
        for commit in case["delivered_commits"]
        if commit["write_scope"] == target_scope
        and commit["target_strand_id"] == target_strand
        and commit["event_id"] not in quarantined
    ]

    # Never sort or compare stream_position directly across distinct streams.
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

    # Partition RSVPs strictly by full responder ActorId and (target_strand, occurrence).
    partitions: dict[tuple[str, str], dict] = {}
    for item in ordered:
        if item["kind"] != "ak.rsvp.set":
            continue
        if len(item["schedule_basis_refs"]) != 1:
            return {"decision": "reject", "reason_code": "rsvp_basis_malformed"}
        key = (
            canonical_key(item["actor_id"]),
            "" if item["occurrence"] is None else item["occurrence"],
        )
        # Higher stream_position replaces prior entry in the same partition without merging
        # identical plaintexts or distinct ciphertexts.
        partitions[key] = item

    rendered_partitions = []
    for (_, _), winner in sorted(partitions.items(), key=lambda entry: entry[0]):
        basis_id = winner["schedule_basis_refs"][0]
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
    def test_schema_valid_plaintext_uses_the_content_write_rejection(self):
        calendar = core.parse_json_file(ARTIFACTS / "fixtures/calendar-rsvp-fixture.json")
        visibility = core.parse_json_file(ARTIFACTS / "fixtures/visibility-policy-fixture.json")
        cases = {case["name"]: case for case in calendar["semantic_cases"]}
        failures = {case["name"]: case for case in visibility["cases"]}
        examples = {case["name"]: case for case in calendar["schema_validation_cases"]}
        plaintext = examples["rsvp_privacy_plaintext_response_instance_valid"]
        filename, pointer = plaintext["schema_ref"].split("#")
        validator = core.schema_validator(ARTIFACTS / filename, "#" + pointer)
        validator.validate({**plaintext["instance"], "occurrence": None})
        malformed = examples["rsvp_privacy_encrypted_response_wrong_content_type_rejected"]
        self.assertFalse(validator.is_valid(malformed["instance"]))
        self.assertEqual(malformed["expected_reason_code"], "schema_violation")

        self.assertEqual(cases["rsvp_privacy_plaintext_branch_requires_dual_authorization"]["semantic_outcome"], "accept")
        rejected = cases["rsvp_privacy_plaintext_branch_rejected_under_e2ee_floor"]
        self.assertEqual(rejected["semantic_outcome"], "reject")
        observed = {"outcome": rejected["expected_error_code"], "reason": rejected["expected_reason_code"]}
        self.assertEqual(observed, failures["plaintext_write_after_activation_rejected"]["expected"])
        self.assertNotEqual(observed["reason"], failures["mls_activation_irreversible"]["expected"]["reason"])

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
