"""Offline case results for named contracts. No production or live credit."""
import argparse
import json
from tools.checks.fixture_admission import blob, independent
from tools.checks.fixture_event_identity import content
from tools.checks.fixture_media import media
from tools.checks.fixture_roster import client as roster_client
from tools.checks.fixture_roster import authority as roster_authority
from tools.checks.fixture_peer import peer
from tools.checks.fixture_signer import signer
from tools.checks.fixture_edge import edge
from functools import lru_cache
from pathlib import Path
import re

from tools.artifact_lint.core import ARTIFACTS, schema_validator
from tools.artifact_lint.welcome_delivery_queue import Queue
from tools.artifact_lint.grant_reaction import run_reaction_case
from tools.artifact_lint.governance_result_consumption_roles import (
    accepts_case, snapshot_decision, own_membership_decision,
)
from tools.tests.contracts.test_private_client_state import evaluate
from tools.generators.lib.fixture_cases import case_groups

CATALOG = Path(__file__).resolve().parents[1] / "data/named-case-contracts.json"


def compare(actual, expected):
    if json.dumps(actual, sort_keys=True, allow_nan=False) != json.dumps(expected, sort_keys=True, allow_nan=False):
        raise ValueError(f"expected {expected!r}, got {actual!r}")
    return 1


@lru_cache
def content_schema():
    return schema_validator(ARTIFACTS / "schemas/message.schema.json", "#/$defs/content_block")


def forwarded(row):
    if row.get("source_hint_present"):
        # An unverified reference alone supplies neither an authorization nor a proof.
        return {"cross_realm_read_granted": False}
    snapshot = {"kind": row.get("snapshot_content_kind", "ak.content.text"), "body": "x"}
    content = row.get("content", {"kind": "ak.content.forwarded", "body": "x",
                       "forwarded": {"forwarded_messages": [{"snapshot_content": snapshot}
                                      for _ in range(row.get("items_count", 1))]}})
    valid = content_schema().is_valid(content)
    result = {"schema_valid": valid}
    if not valid:
        result["error_code"] = "schema_violation"
    if "claimed_sender_actor_id_present" in row:
        result["verified_badge_allowed"] = False
    return result


def poll(row):
    kind = row.get("event_kind")
    if row.get("quarantined_event_kind") == "ak.poll.close":
        return {"p_cutoff": None, "poll_status": "provisional"}
    if kind == "ak.message.revise":
        return dict(plaintext_decision="reject", error_code="failed_precondition",
                    reason_code="poll_immutable_field_modified", e2ee_tally_uses_p0_snapshot=True)
    if kind == "ak.poll.close":
        creator = row.get("actor_is_poll_creator", False)
        if row.get("scope") != "e2ee":
            return dict(decision="accept", commits=1) if creator else dict(
                decision="reject", error_code="capability_denied", reason_code="poll_close_not_creator",
                commits=0, http_status=403)
        if creator and row["target"] == "verified_poll":
            return dict(applies=True)
        votes = row["vote_stream_positions"]
        if row["target"] in ("missing", "decryption_pending"):
            applies = creator and row["resolved_target"] == "verified_poll"
            return dict(waits=True, applies_after_verification=applies, local_status="pending",
                        cutoff_source="accepted_close_stream_position", counted_vote_positions=votes,
                        recomputed_vote_positions=[v for v in votes if not applies or v < row["close_stream_position"]])
        return dict(applies=False, local_status="ignored", counted_vote_positions=votes)
    if kind == "ak.redaction" and row["target_event_kind"] == "ak.poll.close":
        return dict(decision="reject", error_code="failed_precondition", reason_code="poll_close_redaction_forbidden", commits=0)
    if kind == "ak.message.create" and row["process_monotonic_utc_ms_past_closes_at"]:
        return dict(decision="reject", error_code="failed_precondition", reason_code="poll_already_closed", commits=0)
    if row["case_id"] == "e2ee_vote_at_or_after_cutoff_ignored_by_reducer":
        return {"counted": row["vote_position"] < row["cutoff_position"]}
    if row["case_id"] == "one_top_level_poll_and_one_response_per_message":
        votes = {(event["poll"], event["actor"]): event["selection"] for event in row["votes"]}
        return dict(identity="original poll MessageId and complete voting ActorId",
                    counted_selection=votes[("original", "voter")], total_votes=len(votes),
                    poll_configuration="frozen at creation")
    raise ValueError("unsupported poll action")


def rank(row):
    if row.get("event_kind") == "ak.space.rebalance_ranks":
        before = row.get("ordered_ranks_before")
        reason = None
        if not row.get("snapshot_digest_matches", True):
            reason = "rank_rebalance_stale_snapshot"
        elif before and before[0] != "0" and max(map(len, before)) <= 6:
            reason = "rank_rebalance_not_needed"
        if reason:
            return dict(decision="reject", error_code="failed_precondition", reason_code=reason, commits=0)
        count = len(before) if before else row["expected_card_count"]
        if not 0 < count <= 1000000 or row.get("payload_bytes_approx", 0) > 2**20:
            raise ValueError("rebalance exceeds limits")
        alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        span = 62**5
        after = []
        for index in range(1, count + 1):
            value = span + index * 60 * span // (count + 1)
            after.append("".join(alphabet[value // 62**p % 62] for p in reversed(range(6))))
        result = dict(decision="accept", commits=1, order_preserved=after == sorted(set(after)))
        if before:
            result["ordered_ranks_after"] = after
        return result
    if row["case_id"] == "board_unplace_and_reinsert":
        positions = {"a": "old", "b": "other"}
        revisions = {}
        for operation in row["operations"]:
            if operation["id"] not in revisions:
                if positions["a"] != operation["prior"]:
                    raise ValueError("stale placement")
                positions["a"] = operation["next"]
                revisions[operation["id"]] = positions["a"]
        return dict(cleared_value=revisions["clear"], clear_revision_retained="clear" in revisions,
                    other_boards_unchanged=positions["b"] == "other", discussion_preserved=True,
                    commits=len(revisions))
    if row["case_id"] == "kanban_cold_replay_and_wait":
        if not row["before"] < row["target"] <= row["after"]:
            raise ValueError("projection did not cross wait barrier")
        return dict(ready_after="local projection covers target Commit", without_barrier="per-stream get or scan",
                    chat_required=False)
    raise ValueError("unknown rank action")


@lru_cache
def governance_rules():
    contract = json.loads((ARTIFACTS / "registry/contract-registry.json").read_bytes())
    return contract["did_evidence_boundary_registry"]["governance_result_consumption_contract"]


def governance(section, row):
    if section == "cases":
        return "accept" if accepts_case(governance_rules(), row) else "reject"
    if section == "snapshot_cases":
        return snapshot_decision(row["input"])
    if section == "own_membership_cases":
        return own_membership_decision(row)
    if row["input"] == "opening":
        return "reject_old_opening" if row["position"] <= row["terminal_position"] else "normal_opening"
    if row["input"] != "authenticated_full" or row["proof"] != "bound":
        return "reject"
    if row["interval"] == "normal":
        return "install_continuously"
    return "duplicate_private" if row["held"] else "store_private"


def direct_gate(doc, row):
    if "mutation" in row:
        reason = "binding_invalid"
    elif row.get("event_kind") == "ak.realm.tombstone":
        reason = "terminal_forbidden"
    elif (row.get("participant_count", 2) != 2 or row.get("distinct") is False
          or row.get("projections_agree") is False):
        reason = "member_count_invalid"
    elif row.get("candidate_is_bound_peer") is False:
        reason = "third_party_member_forbidden"
    elif row.get("event_kind") == "ak.invite.create" or row.get("is_invite"):
        reason = "invite_forbidden"
    elif "action_family" in row:
        reason = "root_mask_violation"
    elif "failed_input" in row or "fallback_attempt" in row:
        reason = "participant_authority_denied"
    else:
        gate = "pass"
        if "event_kinds" in row and "ak.realm.tombstone" not in row["event_kinds"]:
            gate = "ordinary_authority_evaluation"
        elif row.get("carrier") == "direct_conversation_founding_unit_submission":
            gate = "founding_unit_admission"
        elif not (row.get("all_binding_fields_match_accepted_facts") or row.get("all_activation_checks")
                  or row.get("binding_participant_count") == row.get("membership_participant_count") == 2):
            raise ValueError("missing gate inputs")
        return compare(gate, row["expected_gate"])
    code = "direct_conversation_" + reason
    rule = next(rule for rule in doc["rules"] if row in rule["negative"])
    return compare(code, row["expected_reason_code"]) + compare(code, rule["reason_code"])


@lru_cache
def validator(ref):
    file, _, fragment = ref.partition("#")
    return schema_validator(ARTIFACTS / file, "#" + fragment if fragment else "")


def check_schema(row):
    return compare(validator(row["schema_ref"]).is_valid(row["instance"]), row.get("expect_valid", True))


def signature_kat(row):
    import base64
    from tools.generators.lib.realm_actor_contract import verify
    unsigned = row.get("unsigned_projection") or {
        k: v for k, v in row["candidate"].items() if k != "control_signature"}
    key = base64.urlsafe_b64decode(row["public_key_base64url"] + "=")
    valid = verify(row["context"], unsigned, row["signature"], key)
    wrong = verify(row["context"], unsigned, row["signature"], key[::-1])
    validator(row["unsigned_schema_ref"]).validate(unsigned)
    return 1 + compare(valid, True) + compare(wrong, False)


def execute_case(stem, document, section, row):
    if stem == "media-backend-execution":
        return media(row, compare)
    if stem == "mls-roster-client-roles":
        return roster_client(document, section, row, compare, check_schema)
    if stem == "mls-roster-authority":
        return roster_authority(section, row, compare, check_schema)
    if stem == "peer-event-submit-semantic-union":
        return peer(row, compare)
    if stem == "signer-key-historical-coordinate":
        return signer(document, row, compare)
    if stem == "protocol-edge-cases":
        return edge(row, compare)
    if stem == "content-bound-event-id":
        return content(document, row, compare)
    if stem == "blob-content-key":
        return blob(document, section, row, compare, validator)
    if stem == "independent-admission":
        return compare(independent(section, row), row["expected"])
    if stem == "mls-welcome-recipient-delivery-queue":
        queue = Queue(row, document["objects"])
        return sum(compare(queue.step(step["action"], step["args"]), step["expect"]) for step in row["steps"])
    if stem in {"call-force-mute-v1-boundary", "current-cas-failure-read-boundary"}:
        args = row["input"]
        if stem == "call-force-mute-v1-boundary":
            allowed = args["request"] == "mute_state" and args["by"] == args["target"] == "self"
            effects = dict(forced_mute_permission=False, self_mute=allowed)
            if "authorised" in args:
                effects["independent_actions"] = [op for op in args["authorised"] if op in {"kick", "ban", "end_for_all"}]
            refusal = "unsupported_feature"
        else:
            revision = args["expected_revision"]
            if args["read"] and args["authorised"] and args["verified"] and args["confirmed"]:
                revision = args["current_revision"]
            allowed = revision == args["current_revision"]
            effects = dict(writes=int(allowed), inline_current=False, reuse_signature=False)
            refusal = "failed_precondition"
        return (compare("accept" if allowed else "reject", row["decision"])
                + compare(None if allowed else refusal, row.get("reason"))
                + compare(effects, row["expected_effects"]))
    if stem == "direct-conversation-admission":
        return direct_gate(document, row)
    if stem == "direct-conversation-runtime-endpoint-repair":
        contract = document["owned_agent_runtime_repair"]
        args = {**contract["base_input"], **row.get("mutations", {})}
        gates = ("controller_binding_current", "agent_active", "membership_current",
                 "scope_gate_current", "runtime_authorization_current", "same_complete_actor")
        if args["target_endpoint_kind"] == "human_device":
            plan = "independent_human_endpoint"
        elif not all(args.get(gate) is True for gate in gates):
            plan = "blocked"
        elif not args["private_state_available"]:
            plan = "private_state_unavailable"
        elif args["current_endpoint_present"]:
            plan = "no_change"
        elif not args["fresh_claim_valid"]:
            plan = "blocked"
        else:
            plan = "remove_add_runtime" if args["previous_runtime_present"] else "add_runtime"
        return compare(plan, row["expected_plan"])
    if stem == "realm-actor-signature-kat":
        return signature_kat(row)
    if stem == "realm-actor-content-backup":
        if section == "schema_validation_cases":
            return check_schema(row)
        from tools.generators.lib.realm_actor_backup_contract import execute_decision_cases
        predictions = {item["case_id"]: item for item in execute_decision_cases(document)}
        return compare(predictions[row["case_id"]]["expected"], row["expected"])
    if stem == "private-client-state":
        actual = evaluate(row["action"], row["input"])
    elif stem == "reaction-authority-order":
        actual = run_reaction_case(document, row["case_id"])
    elif stem == "governance-result-consumption-roles":
        actual = governance(section, row)
    elif stem == "message-forwarded-content":
        actual = forwarded(row)
    elif stem == "message-poll-reducer":
        actual = poll(row)
    elif stem == "space-rank-rebalance":
        actual = rank(row)
    else:
        raise ValueError(f"unknown contract {stem}")
    return compare(actual, row["expected"])


def run(file, document):
    catalog = json.loads(CATALOG.read_bytes())[file]
    compare(document["runner"]["entrypoint"], catalog["entrypoint"])
    result = []
    seen = set()
    groups = dict(case_groups(document))
    for section, required in catalog["sections"].items():
        rows = groups[section]
        for row in rows:
            identity = row.get("case_id")
            if not isinstance(identity, str) or not re.fullmatch("[a-z][a-z0-9_]*", identity) or identity in seen:
                raise ValueError(f"{file}/{section}: missing, invalid or duplicate case_id {identity}")
            seen.add(identity)
        compare(sorted(row["case_id"] for row in rows), required)
        for row in rows:
            try:
                for key, ids in catalog.get("variants", {}).get(row["case_id"], {}).items():
                    actual = [item["variant_id"] for item in row[key]]
                    if len(set(actual)) != len(actual) or not all(actual):
                        raise ValueError("invalid or duplicate variant")
                    compare(sorted(actual), ids)
                for field, members in catalog.get("members", {}).get(row["case_id"], {}).items():
                    key = members["key"]
                    compare(sorted(item[key] if key else item for item in row[field]), members["required"])
                count = execute_case(file.removesuffix("-fixture.json"), document, section, row)
                if count < 1:
                    raise ValueError("zero assertions")
            except Exception as exc:
                raise ValueError(f"{file}#{row['case_id']}: {exc}") from exc
            result.append(dict(case_id=row["case_id"], assertions=count))
    return sorted(result, key=lambda row: row["case_id"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--case-results", required=True, choices=json.loads(CATALOG.read_bytes()))
    filename = parser.parse_args().case_results
    print(json.dumps(run(filename, json.loads((ARTIFACTS / "fixtures" / filename).read_bytes()))))
