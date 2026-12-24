"""Request, replay and evidence checks for peer Event submission branches."""


def replication(a):
    if "steps" in a:
        from tools.checks.fixture_replication import trace
        return trace(a["steps"])
    seq = a.get("sequences", [1])
    if sorted(set(seq)) != seq:
        return "whole_request_rejected_zero_replica_writes"
    if a.get("approvals"):
        return "schema_rejected_zero_replica_write"
    if not a.get("route_valid", True):
        return "cancelled_authority_lost_no_send"
    if not a.get("history", True):
        return "dependency_missing_zero_replica_write"
    if (a.get("destination", "local") != "local" or not a.get("commit", True)
            or a.get("event_ref", "E") != "E" or a.get("generation", 1) != 1
            or a.get("parent", "P") != "P" or a.get("redacted")
            or not a.get("member", True) or not a.get("visible", True)):
        return "rejected_zero_replica_write"
    # A pre-existing replica can come from bootstrap or scan.
    if a.get("previous"):
        if a.get("sign"):
            return "rejected_no_new_stream_commit"
        if a.get("fanout"):
            return "rejected_no_new_fanout"
        return "same_order_duplicate_replication_outcome_without_coordinate_echo"
    eligibility = a.get("eligible", [True] * len(seq))
    stored = [s for s, eligible in zip(seq, eligibility, strict=True) if eligible]
    if 0 < len(stored) < len(seq):
        return "retry_only_unconfirmed_authorized_items"
    return "same_order_stored_replication_outcome_without_coordinate_echo"


def direct(a):
    order = [1, 2, 3, 4, 5]
    branch = a.get("branch", "forward")
    agent = a.get("agent", False)
    event_ids = a.get("event_ids", order)
    if (a.get("proof", branch != "self") != (branch != "self")
            or a.get("dictionary", not agent) == agent or len(event_ids) != len(order)
            or len(set(event_ids)) != len(order) or a.get("index", 0) != 0
            or a.get("resolution_count", 1) != 1):
        return "schema_rejected_zero_writes"
    if not a.get("available", True):
        return "one_atomic_rejection_with_bounded_typed_missing_set"
    if a.get("order", order) != order or a.get("strand", 4) != order[3]:
        return "direct_conversation_founding_unit_invalid_zero_writes"
    if (a.get("leaf_count", 1) != 1 or not a.get("founder_leaf", True)
            or max(a.get("tree_bytes", 1), a.get("info_bytes", 1)) > 65536
            or (a.get("owned_agent") and a.get("binding_slot") != 1)
            or len(a.get("valid", order)) != len(order)
            or event_ids != order or not all(a.get("valid", [True] * 5))
            or len(set(a.get("revisions", [1]))) != 1
            or len(set(a.get("methods", ["K"]))) != 1 or a.get("owner", "local") != "local"):
        return "rejected_zero_writes"
    if a.get("retry"):
        if a.get("changed"):
            return "duplicate_conflict_zero_writes"
        if branch == "peer":
            return "same_five_byte_identical_source_commits_no_second_materialization"
        return "same_five_commits_and_fifth_timestamp"
    if a.get("revoked") or a.get("now_ms", 0) >= a.get("expires_ms", 30000):
        return "rejected_zero_writes"
    if a.get("pair_claimed"):
        return "direct_conversation_pair_materialization_conflict_zero_writes"
    if a.get("response_count", 5) != len(order):
        return "response_rejected"
    if "strand" in a:
        return "accepted"
    if branch == "peer":
        return "stored_all_five_or_none_without_resigning_or_fanout"
    return "five_consecutive_commits_without_second_finality"


def atomic_retry(a):
    from uuid import UUID

    key = a.get("key")
    kind = a["kind"]
    required = kind in {"mls", "direct", "bootstrap"}
    if kind == "bootstrap" and a["surface"] != "self":
        return "rejected_zero_writes"
    if required != bool(key) or not a.get("authorized", True):
        return "rejected_zero_writes"
    if required:
        try:
            if UUID(key).version != 7 or str(UUID(key)) != key:
                return "rejected_zero_writes"
        except ValueError:
            return "rejected_zero_writes"
        if key != a.get("signed_key") or a.get("original_key", key) != key:
            return "rejected_zero_writes"
    if a.get("saved") is not None:
        return "original_outcome_no_second_write" if a["saved"] == a["body"] else "duplicate_conflict_zero_writes"
    return "accepted_once"


def outcome(branch, a):
    if branch == "committed_replication":
        return replication(a)
    if branch == "direct_conversation_founding":
        return direct(a)
    if branch == "authority_forward":
        if "surface" in a:
            return atomic_retry(a)
        if a.get("local", "governor") != "governor":
            return "rejected_zero_writes"
        if "saved" in a:
            if a["saved"] == a["body"]:
                return "byte_identical_original_outcome_no_second_commit"
            return "duplicate_conflict_zero_writes"
        return "one_authority_signed_stream_commit" + ("_and_required_welcomes" if a["kind"] == "mls" else "")
    if branch == "founding_authoring_material_non_echo":
        if a.get("echo"):
            return "schema_rejected_zero_writes"
        if not a["branches"]:
            return "temporarily_unavailable"
        if a["branches"] != 1:
            return "schema_rejected"
        return "creation_required_with_next_founding_input_only"
    raise ValueError(branch)


def evidence(v, receiver):
    a = v.get("input", {})
    if receiver:
        if (a.get("digest", "E") != "E" or a.get("fragment", "D") != "D"
                or a.get("actor", "A") != "A" or a.get("governor", "current") != "current"
                or not all(a.get(k, True) for k in ("commit_signature", "producer_signature", "bound_key"))):
            return dict(decision="reject", rejected_as="signature_invalid", replica_writes=0)
        if v["producer"] == "receiver_hosted_account_device":
            return dict(decision="store", device_key_resolved=True,
                        resolution_source="local_pcr_device_authorization_and_device_generation")
        return dict(decision="continue_to_receive_policy" if v.get("receiver") == "invite_delivery_receiver" else "store",
                    device_key_resolved=True, current_directory_lookup=False)

    def reject(code, party="governance_station"):
        result = dict(decision="reject", error_code=code, rejected_by=party, durable_writes=0)
        if party == "account_station":
            result["forwarded"] = False
        return result

    if v.get("submission_kind") in {"committed_replication", "registered_atomic_unit"} and v["carries_producer_device_evidence"]:
        return reject("schema_violation", "schema")
    remote = v["topology"] == "cross_station"
    if "replay" in v:
        result = dict(decision="original_outcome", additional_stream_commits=0)
        if v["replay"] == "byte_identical_full_body":
            result["evidence_freshness_checked_after_duplicate_detection"] = True
        return result
    if "device_state" in v:
        return reject("device_" + v["device_state"], "account_station" if remote else "governance_station")
    if not a.get("material", True):
        return reject("temporarily_unavailable", "account_station")
    required = remote and v.get("producer", "human_device") == "human_device"
    if required != v.get("carries_producer_device_evidence", remote):
        return reject("schema_violation")
    if a.get("not_before", 1) > 2 or min(a.get("evidence_end", 5), a.get("expires", 5)) <= 4:
        return reject("device_unauthorized")
    if (a.get("fragment", "D") != "D" or not a.get("producer_signature", True)
            or a.get("source", "A") != "A" or a.get("signer", "A") != "A" or not a.get("method", True)):
        return reject("signature_invalid")
    result = dict(decision="accept", stream_commits=1)
    if not remote:
        result["resolution_source"] = "local_pcr_device_authorization_and_device_generation_at_acceptance_cut"
    elif v.get("submission") != "mls_submission":
        result.update(evidence_signed_fresh_for_this_attempt=True,
                      evidence_and_ref_persisted_by_a_before_send=True,
                      evidence_and_ref_persisted_by_b_in_acceptance_transaction=True)
    return result


def peer(row, compare):
    if "probes" in row:
        ids = sorted(item["variant_id"] for item in row["probes"])
        return (compare(ids, sorted(row["variants"])) + compare(ids, sorted(row["expected"]))
                + sum(compare(outcome(row["case_id"], item["input"]), row["expected"][item["variant_id"]])
                      for item in row["probes"]))
    receiver = row["case_id"] == "non_governance_receiver_trusts_governance_commit"
    return sum(compare(evidence(v, receiver), v["expected"]) for v in row["variants"])
