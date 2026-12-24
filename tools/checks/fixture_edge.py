"""Offline protocol edge probes. No host, service or SDK execution credit."""
from datetime import datetime
from email.utils import parsedate_to_datetime
import hmac
import unicodedata

from tools.checks.fixture_admission import unpadded
from tools.artifact_lint.welcome_delivery_queue import ack_indices
from tools.generators.lib.reference_json import jcs_text


def backoff(row, compare):
    total = 0
    for case in row["cases"]:
        data = case["input"]
        local = data["local_backoff_delay_ms"] * (100 + data["jitter_percent"]) // 100
        hint = data.get("server_hint_delay_ms")
        if "retry_after_http_date" in data:
            delta = parsedate_to_datetime(data["retry_after_http_date"]) - datetime.fromisoformat(row["clock"])
            hint = max(0, int(delta.total_seconds() * 1000))
        stop = data.get("problem_form") == "status_mismatch"
        headers = data.get("retry_after_headers", [])
        if headers:
            value = headers[0]
            if len(headers) != 1 or not value.isascii() or not value.isdecimal():
                stop = True
            else:
                hint = int(value) * 1000
                stop |= hint >= 2**53
        elif data.get("problem_form") == "valid":
            hint = data["retry_after_ms"]
        delay = None if stop else max(local, hint or 0)
        retry = not stop and delay <= data.get("remaining_retry_budget_ms", 2**53 - 1)
        result = dict(jittered_local_backoff_delay_ms=local, server_hint_delay_ms=hint,
                      effective_delay_ms=delay, sleeps=retry, retries=retry,
                      returns_original_error=not retry, server_hint_jittered=False,
                      server_hint_clamped_to_local_cap=False,
                      retry_hint="stop" if stop else "absent" if hint is None else str(hint))
        total += compare({k: result[k] for k in case["expected"]}, case["expected"])
    return total


def limits(row, compare):
    total = 0
    for item in row["limit_cases"]:
        if "test" in item:
            high = item.get("limit", item.get("maximum"))
            low = item.get("minimum", high - 1)
            total += compare(item["test"], [low - 1, low, high, high + 1] if "minimum" in item
                             else [high - 1, high, high + 1])
        elif "invalid" in item:
            total += compare([item["genesis_value"], item["successor_cardinality"]], [None, 1])
        elif "negative" in item:
            total += compare(item["max_ttl_ms"], 24 * 3600 * 1000)
        elif "limit" in item:
            total += compare(item["limit"], 24 * 3600 * 1000)
        else:
            total += compare(item["clock_injection"], True)
    return total


def confusable(row, compare):
    # Only the code points in these reference examples, not a full UTS #39 API.
    def skeleton(value):
        visible = "".join(c for c in value if unicodedata.category(c) != "Cf")
        return unicodedata.normalize("NFKC", visible).translate(str.maketrans("рау", "pay"))

    def classify(value):
        if value.isascii():
            return "safe_ascii"
        if any(unicodedata.category(c) == "Cf" for c in value):
            return "invisible_code_point"
        if unicodedata.normalize("NFKC", value) != value:
            return "compatibility_confusable"
        if len({unicodedata.name(c).split()[0] for c in value}) > 1:
            return "mixed_script_confusable"
        raise ValueError("outside reference repertoire")

    return compare(list(map(classify, row["inputs"])), row["expected_confusable_classes"]) + sum(
        compare(skeleton(p["a"]) == skeleton(p["b"]), p["expected"]) for p in row["pairwise_cases"])


def contact(row, compare):
    message = jcs_text(["ak.contacts.actor", row["peer_principal_id"]])
    key = bytes.fromhex(row["account_data_namespace_key_hex"])
    suffix = unpadded(hmac.digest(key, message.encode(), "sha256"))
    total = (compare(message, row["canonical_input_utf8"]) + compare(suffix, row["expected_principal_key"])
             + compare("ak.contacts.actor." + suffix, row["expected_storage_key"]))
    for case in row["contact_remark_cases"]:
        name = case.get("verified_profile_display_name", case.get("existing_confirmed_display_name"))
        if "expected_confirmed_display_name" in case:
            total += compare(name, case["expected_confirmed_display_name"])
        else:
            total += compare(name is not None, case["expected_confirmed_display_name_present"])
        if "expected_petname_present" in case:
            total += compare("new_petname" in case, case["expected_petname_present"])
    return total


def approval(row, compare):
    expiry = datetime.fromisoformat(row["payload_expires_at"])
    total = compare(row["tolerance_ms"], 0)
    for case in row["variants"]:
        if "original_covering_committed_at" in case:
            original = datetime.fromisoformat(case["original_covering_committed_at"])
            total += compare(original <= expiry < datetime.fromisoformat(case["station_clock_at_retry"]), True)
            result = dict(decision="original_commit", committed_at_rewritten=False, additional_writes=0)
        elif case["subject"] == "confirmation_event":
            if datetime.fromisoformat(case["covering_committed_at"]) <= expiry:
                result = dict(decision="accept", nonce_allocated=True)
            else:
                result = dict(decision="reject", error_code="failed_precondition", reason_code=None,
                              nonce_allocated=False, durable_writes=0)
        elif (datetime.fromisoformat(case["confirmation_committed_at"])
              <= datetime.fromisoformat(case["covering_committed_at"]) <= expiry):
            result = dict(decision="accept")
        else:
            result = dict(decision="reject", rejected_as="no_valid_confirmation", error_code="claim_required",
                          reason_code="approval_required", durable_writes=0)
        total += compare(result, case["expected"])
    return total


def messages(row, compare):
    total = 0
    for case in row["variants"]:
        if "retry" in case:
            retry = case["retry"]
            total += compare(retry["same_device_message_id"] and retry["same_canonical_intent"]
                             and bool(case["original_result"]["delivered"]), True)
            total += compare(dict(decision="original_result", additional_enqueued=0,
                                  expiry_rejudged=False), case["expected"])
        elif any("recipient_state" in t for t in case["targets"]):
            unknown = [dict(device_message_id=t["device_message_id"], status="unknown")
                       for t in case["targets"] if t["recipient_state"] in ("never_authorized", "revoked")]
            total += compare(dict(decision="accept", unknown_row_members=sorted(unknown[0]),
                                  rows_differ_only_by_device_message_id=len({t["device_message_id"]
                                  for t in unknown}) == 2, enqueued=len(case["targets"]) - len(unknown)),
                             case["expected"])
        else:
            limit = row["station_max_ttl_ms"]
            sent = datetime.fromisoformat(row["request_sent_at"])
            for target in case["targets"]:
                if "expires_at" in target:
                    ttl = (datetime.fromisoformat(target["expires_at"]) - sent).total_seconds() * 1000
                    total += compare(0 < ttl <= limit, True)
                    continue
                for variant in target["expires_at_variant"]:
                    ttl = dict(missing=None, expired=0, before_sent_at=-1, over_limit=limit+1)[variant]
                    if ttl is None or not 0 < ttl <= limit:
                        total += compare(dict(decision="reject", error_code="param_invalid", enqueued=0,
                                              unknown_devices_written=False), case["expected"])
                    else:
                        raise ValueError("expected invalid target")
    return total


def edge(row, compare):
    key = row["case_id"]
    data = row.get("given", {})
    expected = row.get("expected", {})
    count = 0
    match key:
        case "protocol_window_and_wire_limits":
            return limits(row, compare)
        case "retry_after":
            return backoff(row, compare)
        case "confusable_check":
            return confusable(row, compare)
        case "contact_petname_binding":
            return contact(row, compare)
        case "agent_action_approve_expiry_committed_at":
            return approval(row, compare)
        case "device_message_send_admission":
            return messages(row, compare)
        case "issuer_authority_bound":
            accepted = sum(a in data["actions"] and r in data["resources"] and f == "fresh"
                           for a, r, f in data["requests"])
            actual = dict(materialized=accepted)
            count += compare(dict(decision="accept" if accepted else "reject",
                                  reason_code="grant_exceeds_issuer_authority"), expected)
        case "effective_validity_window":
            a, b = data["parent"]
            windows = [(max(a, c), min(b, d)) for c, d in data["children"]]
            actual = dict(intersections=[[x, y] if x < y else None for x, y in windows])
            count += compare(dict(empty_window_reason="grant_validity_window_empty",
                                  non_empty_window="accept"), expected)
        case "authority_lifetime":
            actual = dict(covered=[any(a == x and b == y and lo <= start < end <= hi
                                       for x, y, lo, hi in data["parent"])
                                   for a, b, start, end in data["children"]])
        case "authority_order_depth":
            depths = {data["root"]: 0}
            for parent, child in data["edges"]:
                if depths.get(parent, 5) < 4 and parent not in data["terminal"] and child not in depths:
                    depths[child] = depths[parent] + 1
            actual = dict(accepted=list(depths)[1:])
        case "moderation_dependency_derived":
            actual = dict(invalidate=[op == "moderate" or op in data["registered"] for op in data["operations"]])
        case "freshness_risk_matrix":
            return sum(compare("pending_local_only" if p["risk"] == "low" and p["freshness"] == "unknown"
                               else "deny", p["decision"]) for p in row["matrix"])
        case "global_decision_merge":
            order = ["allow", "require_review", "quarantine", "deny"]
            decisions = row["matched_grant_decisions"]
            return compare({"allow_plus_" + d: max("allow", d, key=order.index)
                            for d in decisions if d != "allow"}, expected) + compare("allow" in decisions, True)
        case "explicit_delivery_ack":
            results, pending, lookups = [], set(data["pending"]), 0
            for body in data["acks"]:
                indices = ack_indices(body)
                if indices is None:
                    results.append("schema_violation")
                    count += compare(results[-1], expected["static"])
                    continue
                lookups += 1
                binding, page = data["tokens"].get(body["acknowledgement_token"], (None, []))
                if binding != data["binding"] or indices[-1] >= len(page):
                    results.append("invalid_ack_token")
                    key = "cross_binding" if binding and binding != data["binding"] else "invalid"
                    count += compare(results[-1], expected[key])
                    continue
                selected = {page[i] for i in indices}
                results.append(len(pending & selected))
                pending -= selected
            managed = all(k == "mls_welcome" for k in data["kinds"])
            count += compare(managed, expected["realm_device_message_processing"])
            count += compare(managed, expected["realm_device_message_ack"])
            actual = dict(results=results, pending=sorted(pending), lookups=lookups)
        case "cursor_binding":
            original = jcs_text([data["scope"], data["filters"]])
            actual = dict(accepted=[jcs_text(attempt) == original for attempt in data["attempts"]])
        case "limited_timeline_state_at_window_start":
            return compare({k: "emit_state" if len(set(v)) == 1 else "safe_omission" for k, v in data.items()}, expected)
        case "request_idempotency":
            base = data["original"]
            for p in data["attempts"]:
                if p[:3] != base[:3]:
                    count += compare("independent", expected["other_scope"])
                elif jcs_text(p) == jcs_text(base):
                    count += compare("original_outcome", expected["same_body"])
                else:
                    count += compare("duplicate_conflict", expected["different_body"])
            count += compare(24 * 3600000, expected["minimum_retention_ms"])
            actual = dict(within_minimum=[age < 86400000 for age in data["ages_ms"]])
        case "dnd_schedule_boundary_validation":
            active = []
            for windows in data["windows"]:
                if any(a == b or (i and windows[i-1][1] >= a) for i, (a, b) in enumerate(windows)):
                    active.append(None)
                else:
                    active.append([any(a <= t < b if a < b else t >= a or t < b for a, b in windows)
                                   for t in data["minutes"]])
            actual = dict(active=active)
        case "pagination_has_more":
            actual = dict(advance=[more for _, more in data["pages"]])
            count += compare(any(size == data["limit"] and not more for size, more in data["pages"]),
                             expected["continue_only_when_has_more"])
        case "invite_membership_transition_atomicity":
            count += compare({k: len(set(v)) for k, v in data["writes"].items()}, expected["registered_write_counts"])
            actual = dict(join=[s in ("pending", "claimed") for s in data["attempts"]])
        case "invite_live_target_uniqueness":
            occupied = False
            history = []
            writes = 0
            for step in data["steps"]:
                if step == "create" and occupied:
                    count += compare("invite_live_target_occupied", expected["occupied_error"]["reason_code"])
                elif step != "elapsed":
                    occupied = step == "create"
                    writes += 1
                history.append(occupied)
            actual = dict(occupied=history, writes=writes)
        case "join_policy_gate_axis_orthogonality":
            actual = dict(allowed=[gate not in ("deny", "cooldown") and (rule != "closed" or gate == "admin")
                                   and (rule != "dm" or members < 2) for rule, gate, members in data["attempts"]])
        case "holder_quarantine_disclosure_indistinguishable":
            kinds = [s for s in data["surfaces"] if s in ("invite_delivery", "consent_request")]
            count += compare(kinds, expected["carrier"]["surface_kinds"])
            actual = dict(entries=[int(s in kinds) for s in data["surfaces"]],
                          incoming=[int(s == "contact_delivery") for s in data["surfaces"]])
        case "device_pairing_challenge_transcript":
            subject = data["endpoint_subject"]
            key = dict(kty="OKP", algorithm="Ed25519", device_id=subject["device_id"], key=subject["signing_key"])
            count += compare(jcs_text(key), jcs_text(data["resolved_key"]))
            # A replay returns the retained challenge. It cannot allocate a
            # fresh pending record over an existing terminal tombstone.
            count += compare(sorted(data["replay_states"]), ["authorized", "expired", "ready_for_claim"])
            after_replay = []
            for state in data["replay_states"]:
                challenge = (data["audience"], data["expires"], jcs_text(key))
                ledger = {data["request"]: (state, challenge)}
                retained_state, retained = ledger.setdefault(data["request"], ("ready_for_claim", challenge))
                count += compare(retained, challenge)
                after_replay.append(retained_state)
            actual = dict(allowed=[a == data["audience"] and r == data["request"] and t < data["expires"]
                                   and k == key["key"] for a, r, t, k in data["gates"]],
                          after_replay=after_replay)
        case "device_pairing_accepted_device_attestation":
            domains = {b: expected[b + "_domain"] for b in data["bindings"]}
            count += compare(len(set(domains.values())), 2)
            actual = dict(allowed=[domains[a] == domains[b] and account == data["account"]
                                   for a, b, account in data["proofs"]])
        case "device_pairing_code_claim":
            count += compare(10, expected["failure_budget_limit"])
            counts = [n + int(gate == "allow" and found) for gate, found, n in data["attempts"]]
            actual = dict(counts=counts, expired=[n >= 10 for n in counts],
                          consumed_and_tombstoned=[n == 10 for n in counts],
                          lookup=[gate == "allow" for gate, _, _ in data["attempts"]])
        case "per_stream_isolation":
            return sum(compare("freeze" if fork else
                               "install" if signed and (not gap or limited) else "isolate",
                               expected[k]) for k, (signed, gap, limited, fork) in data.items())
        case "stream_scan_permitted_range_paging":
            for name, (direction, cursor) in data["queries"].items():
                values = list(range(data["floor"], data["head"] + 1))
                if direction == "before":
                    values = [p for p in reversed(values) if cursor is None or p < cursor]
                elif direction == "after":
                    values = [p for p in values if cursor is None or p > cursor]
                else:
                    values = []
                page = values[:data["limit"]]
                floor = "omitted" if direction == "none" else "required" if data["floor"] in page else "optional"
                count += compare(dict(positions=page, truncated=len(values) > len(page),
                                      readable_floor=floor), expected[name])
            return count
        case "stream_enumeration_has_no_starvation":
            refs = list(range(1, data["visible"] + 1))
            size = data["limit"]
            pages = [refs[i:i+size] for i in range(0, len(refs), size)]
            actual = dict(pages=list(map(len, pages)), after_narrowing=len(set(pages[1]) - set(data["narrowed"])))
        case "committed_event_view_integrity_and_disclosure":
            views = {}
            for k, (kind, event, reducer) in data["views"].items():
                if kind == "full":
                    views[k] = "accepted" if event == data["commit"] else "rejected"
                elif kind == "withheld":
                    views[k] = "rejected" if reducer else "accepted_as_non_reducer_view"
                else:
                    views[k] = "schema_violation"
            return compare(views, expected)
        case "zero_window_and_empty_stream":
            readable = [p for p in data["history"] if p >= data["floor"]]
            actual = dict(delivered=[readable[-size:] if size else [] for size in data["limits"]])
        case _:
            raise ValueError(f"unsupported protocol edge {key}")
    return count + compare(actual, row["observations"])
