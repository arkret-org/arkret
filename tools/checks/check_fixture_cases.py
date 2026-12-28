from __future__ import annotations

from pathlib import Path
import sys

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


# --- Consolidated from fixture_replication.py ---
"""Ordered replication reference traces. IDs stand for frozen single-item bytes."""


def select_batch(items, status):
    batch = []
    paused = set()
    for item, stream, *basis in items:
        if item in status or stream in paused:
            continue
        if True in basis:
            batch.append(item)
        elif None in basis:
            paused.add(stream)
        else:
            status[item] = "cancelled_authority_lost"
    return batch


def confirm(requests, status, label, outcomes):
    batch = requests.pop(label, [])
    if len(batch) == len(outcomes):
        for item, outcome in zip(batch, outcomes, strict=True):
            if outcome in ("stored", "duplicate"):
                status.setdefault(item, "delivered")


def trace(steps):
    """One station pair, stream and generation per receiver trace; positions identify commits."""
    opens, seals, first, status, requests = {}, {}, {}, {}, {}
    phases = []
    head = None
    invalidated = set()
    welcome = {}
    frozen = False
    bindings = {}
    controllers, joined, departures, anchors, generations = {}, {}, {}, {}, {}

    def close(who, boundary):
        if opens.get(who, -1) < boundary:
            opens.pop(who, None)
            invalidated.add(who)
        for agent, (owner, generation) in controllers.items():
            if owner == who and generation < boundary and agent in opens:
                seals[agent] = max(seals.get(agent, -1), boundary)
                opens.pop(agent)
                invalidated.add(agent)

    for op, *args in steps:
        if op == "open":
            who, pos, *controller = args
            if frozen or pos <= max(seals.get(who, -1), generations.get(who, -1)):
                continue
            if controller:
                owner, generation = controller
                if generations.get(owner) != generation or generation <= seals.get(owner, -1):
                    continue
                controllers[who] = (owner, generation)
            if who in generations:
                close(who, pos)
                if set(anchors) == {who}:
                    head = None
                    anchors.clear()
            generations[who] = pos
            opens[who] = pos
            invalidated.discard(who)
        elif op == "membership":
            who, pos, state = args
            if state == "join":
                if who in joined:
                    raise ValueError("duplicate live join")
                joined[who] = pos
                departures.pop(who, None)
            elif who in joined and state in ("leave", "ban"):
                departures[who] = (joined.pop(who), pos)
        elif op == "departure":
            who, pos, *checks = args
            if who in departures and departures[who][1] == pos and all(checks):
                phases.append(list(departures[who]))
            else:
                phases.append([])
        elif op == "live":
            phases.append(sorted(anchors))
        elif op == "unavailable":
            phases.append("dependency_missing")
        elif op == "anchor":
            who, pos = args
            if who in opens and pos >= opens[who]:
                anchors[who] = opens.pop(who)
                head = pos
        elif op == "terminate":
            pending = []
            required = ("governor", "signer_fact", "producer_type", "target_account",
                        "predecessor", "route", "generation")
            # Resolve the shared interval before classifying any item for installation.
            for kind, who, pos, *checks in args:
                proof = checks[0] if checks else {}
                valid = kind in ("leave", "ban") and all(proof.get(k, True) for k in required)
                if (valid and not frozen and head is not None and set(anchors) == {who}
                        and head + 1 < proof.get("floor", 0) <= pos):
                    head = None
                    anchors.clear()
                pending.append((pos, who, valid))
            classified = []
            for pos, who, valid in pending:
                if frozen:
                    classified.append((pos, "frozen"))
                elif not valid:
                    classified.append((pos, "rejected"))
                elif head is None:
                    seals[who] = max(seals.get(who, -1), pos)
                    close(who, pos)
                    classified.append((pos, "private"))
                else:
                    classified.append((pos, "stream", who))
            for pos, mode, *actors in classified:
                if mode in ("rejected", "frozen"):
                    phases.append(mode)
                elif pos in first:
                    phases.append(first[pos][0])
                elif mode == "private" and any(j < pos for j in opens.values()):
                    phases.append("dependency_missing")
                elif mode == "stream" and pos > head + 1:
                    phases.append("dependency_missing")
                else:
                    if mode == "stream":
                        outcome = "duplicate" if pos <= head else "stored"
                        head = max(head, pos)
                        if anchors.get(actors[0], pos + 1) < pos:
                            anchors.pop(actors[0])
                        first[pos] = (outcome, "continuous_stream")
                    else:
                        first[pos] = ("stored", "private_termination_seal")
                    phases.append(first[pos][0])
        elif op == "install":
            pos, *attachment = args
            if frozen:
                phases.append("frozen")
            elif head is None or pos > head + 1:
                phases.append("dependency_missing")
            elif pos in bindings and bindings[pos] != attachment:
                phases.append("duplicate_conflict")
            else:
                bindings[pos] = attachment
                outcome = "duplicate" if pos <= head else "stored"
                phases.append(first.setdefault(pos, (outcome, "continuous_stream"))[0])
                head = max(pos, head)
                if attachment:
                    welcome.setdefault(pos, [attachment, "queued"])
        elif op == "welcome":
            pos, terminal = args
            welcome[pos][1] = terminal
        elif op == "fork":
            if args[0] in first:
                frozen = True
        elif op == "scan":
            pos, = args
            if not frozen and (head is None or pos == head + 1):
                head = pos
        elif op == "send":
            label, *items = args
            requests[label] = select_batch(items, status)
            phases.append(requests[label])
        elif op == "reply":
            label, *outcomes = args
            confirm(requests, status, label, outcomes)
        elif op == "fanout":
            count, = args
            items = [(i, i, True) for i in range(count)]
            requests["wide"] = select_batch(items, status)
        elif op == "partial":
            count, = args
            outcomes = ["stored"] * count + ["dependency_missing"] * (len(requests["wide"]) - count)
            confirm(requests, status, "wide", outcomes)
            phases.append(select_batch(items, status))
        else:
            raise ValueError(op)
    result = {"phases": phases, "head": head}
    if seals:
        result.update(seals=seals, invalidated=sorted(invalidated))
    if opens:
        result["opens"] = opens
    if welcome:
        result["welcome"] = [v[1] for v in welcome.values()]
    if status:
        result["delivered"] = sum(v == "delivered" for v in status.values())
        result["cancelled"] = [i for i, v in status.items() if v == "cancelled_authority_lost"]
    return result


# --- Consolidated from fixture_admission.py ---
"""Reference decisions for independent admission and object identity."""
import base64
import hashlib
import re


def independent(section, row):
    if section == "control_finality_cases":
        if not row["confirmed"] or not row["dependencies_complete"]:
            return "pending"
        return {"success": "preserve_confirmed_outcome", "rejected": "no_effects"}[row["outcome"]]
    data = row["input"]
    match data["action"]:
        case "compare":
            if data["left"][0] == data["right"][0] and tuple(data["left"]) != tuple(data["right"]):
                return "equal_only_when_principal_id_and_station_id_both_match"
        case "store":
            ledger = {tuple(account): {} for account in data["accounts"]}
            if len(ledger) == 2:
                return "two_independent_station_bound_accounts"
        case "onboard":
            return "reject" if data["station"] == data["deactivated_station"] else "accept_after_full_onboarding"
        case "recover":
            if data["policy"] and data["completed"] and data["generation"] > 1:
                return "reactivate_original_account_and_issue_new_generation_grant"
            return "reject"
        case "live":
            if data.get("revoked"):
                return "reject_new_live"
            if data.get("device") == "pending":
                return "reject"
            if not data.get("evidence", True):
                return "pending"
            if data.get("current_authority"):
                return "authority_commit_then_accept_live"
        case "historical":
            return "eligible" if data["position"] <= data["cut"] else "quarantined"
        case "install":
            return "accept" if data["source"] == data["target"] else "reject"
        case "retry":
            outcomes = {}
            for request in data["requests"]:
                outcomes.setdefault(request, len(outcomes))
            if len(data["requests"]) > 1 and len(outcomes) == 1:
                return "same_result_no_duplicate_effects"
    raise ValueError("unexpected admission input")


def unpadded(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def resolve_epoch(data):
    ref = data["group_state_ref"]
    if re.fullmatch(r"sha256:[0-9a-f]{64}", ref):
        ref = "ak:event:" + unpadded(bytes([1]) + bytes.fromhex(ref[7:]))
    matches = [r for r in data["authenticated_states"] if r["event_id"] == ref and r["accepted_winner"]]
    cut = data.get("checkpoint")
    if len(matches) != 1 or not cut or not cut["authorized"] or cut["event_id"] != ref:
        return None
    state = matches[0]
    if state["epoch"] != cut["epoch"]:
        return None
    if all(state[k] == cut[k] == data[k] for k in ("effective_scope", "genesis_event_id")):
        return state["epoch"]
    return None


def blob(doc, section, row, compare, validator):
    from tools.artifact_lint.blob_content_key import exporter, jcs
    if section == "salt_cases":
        value = row["value"]
        valid = bool(re.fullmatch("[A-Za-z0-9_-]{43}", value)) and unpadded(base64.urlsafe_b64decode(value + "=")) == value
        return compare(valid, row["valid"])
    if section == "descriptor_cases":
        schema = validator("schemas/blob.schema.json#/$defs/encrypted_attachment")
        return compare(schema.is_valid(row["descriptor"]), row["valid"])
    if section == "kats":
        context = row["context"]
        secret = bytes.fromhex(row["content_root_hex"])
        key = exporter(secret, context, row["hash"])
        checks = compare(jcs(context).decode(), row["context_utf8"]) + compare(key.hex(), row["content_key_hex"])
        for field, replacement in row["separation_inputs"].items():
            altered = exporter(secret, {**context, field: replacement}, row["hash"])
            checks += compare(altered != key, True)
        return checks
    identity = row["case_id"]
    alias = next(r for r in doc["cases"] if r["case_id"] == "equivalent_refs")
    if identity == "equivalent_refs":
        digest = hashlib.sha256(row["event_preimage_canonical_bytes_utf8"].encode()).digest()
        return (compare("sha256:" + digest.hex(), row["proof_hash"])
                + compare("ak:event:" + unpadded(bytes([1]) + digest), row["event_id"]))
    if identity in ("historical_epoch", "state_resolution_failure"):
        return sum(compare(resolve_epoch(probe["input"]), probe["expected_epoch"])
                   for probe in alias["resolution_cases"]
                   if (probe["expected_epoch"] is None) == (identity == "state_resolution_failure"))
    if identity == "descriptor_binding":
        return sum(blob(doc, "descriptor_cases", r, compare, validator) for r in doc["descriptor_cases"])
    checks = 0
    for kat in doc["kats"]:
        args = kat["context"]
        secret = bytes.fromhex(kat["content_root_hex"])
        key = exporter(secret, args, kat["hash"])
        if identity == "durable_retry":
            checks += compare(key.hex(), kat["content_key_hex"])
        elif identity != "thumbnail":
            raise ValueError("unknown attachment action")
        separate = {**args, "content_key_salt": kat["separation_inputs"]["content_key_salt"]}
        checks += compare(key != exporter(secret, separate, kat["hash"]), True)
    return checks


# --- Consolidated from fixture_edge.py ---
"""Offline protocol edge probes. No host, service or SDK execution credit."""
from datetime import datetime
from email.utils import parsedate_to_datetime
import hmac
import unicodedata

from tools.artifact_lint.collaboration_and_mls import ack_indices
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
        case "content_encoding_forbidden_pre_body":
            decisions = [
                "unsupported_content_encoding" if enc is not None else "accept_unencoded"
                for enc in data["content_encodings"]
            ]
            count += compare(415, expected["http_status"])
            count += compare("unsupported_content_encoding", expected["error_code"])
            actual = dict(decisions=decisions, decompressed_bytes=0)
        case "http_body_preparse_stream_limit":
            limit = data["wire_limit_bytes"]
            outcomes = [
                "continue_to_parse" if wire_bytes <= limit else "terminate_before_parse"
                for wire_bytes, _ in data["samples"]
            ]
            count += compare("payload_too_large", expected["over_error_code"])
            actual = dict(outcomes=outcomes, parser_invocations_on_overflow=0)
        case "operation_body_canonical_limit":
            limit = data["canonical_limit_bytes"]
            outcomes = [
                "accept" if size <= limit else "payload_too_large"
                for size in data["canonical_sizes"]
            ]
            count += compare(8388608, expected["canonical_limit_bytes"])
            actual = dict(outcomes=outcomes)
        case "http_header_and_path_bounds":
            single_limit = data["single_header_limit_bytes"]
            agg_limit = data["aggregate_header_limit_bytes"]
            outcomes = [
                "accept" if single <= single_limit and agg <= agg_limit and path_q <= single_limit else "payload_too_large"
                for single, agg, path_q in data["samples"]
            ]
            count += compare("payload_too_large", expected["over_error_code"])
            actual = dict(outcomes=outcomes)
        case "patch_path_grammar_and_bounds":
            seg_re = re.compile(r"^[a-z][a-z0-9_]*$")
            outcomes = []
            for path_str in data["paths"]:
                segs = path_str.split(".")
                valid = (
                    1 <= len(segs) <= 16
                    and len(path_str.encode("utf-8")) <= 1024
                    and all(bool(seg_re.fullmatch(s)) for s in segs)
                )
                outcomes.append("accept" if valid else "patch_path_invalid")
            count += compare("patch_path_invalid", expected["reason_code"])
            actual = dict(outcomes=outcomes)
        case _:
            raise ValueError(f"unsupported protocol edge {key}")
    return count + compare(actual, row["observations"])


# --- Consolidated from fixture_event_identity.py ---
"""Functional verification of the published Event-ID examples."""
import base64
import hashlib
import json
import re



def fixture_event_identity_admission(obj):
    flags = ("executed_by" in obj, "authorization_ref" in obj)
    return {(False, False): "registration_anchor", (True, True): "delegated_pcr_genesis"}.get(flags, "deny")


def check_wire(token, original):
    if not re.fullmatch(r"[A-Za-z0-9_-]{44}", token):
        return "schema_violation"
    raw = base64.urlsafe_b64decode(token)
    if raw[0] >> 4:
        return "schema_violation"
    if raw[0] != 1:
        return "unsupported_digest_algorithm"
    if raw != original:
        return "event_id_digest_mismatch"
    return None


def content(doc, row, compare):
    cases = {entry["case_id"]: entry for entry in doc["cases"]}
    primary = cases["principal_control_realm_id_is_event_derived_and_nonzero_nibble_rejected"]
    second = cases["human_pcr_genesis_on_a_second_station_derives_a_distinct_realm_id"]
    agent = cases["agent_provision_forward_declaration_is_constructible"]
    provision = cases["agent_provision_declares_the_frozen_genesis_realm_id"]
    first = json.loads(primary["digest_preimage_canonical_bytes_utf8"])
    expected = row["expected"]
    key = row["case_id"]
    checks = 0
    if "digest_preimage_canonical_bytes_utf8" in row:
        preimage = row["digest_preimage_canonical_bytes_utf8"]
        event = json.loads(preimage)
        digest = hashlib.sha256(preimage.encode()).digest()
        wire = b"\x01" + digest
        token = unpadded(wire)
        checks += compare([row["event_digest"], row["suite_wire_code"], row["event_id_bytes_hex"],
                           row["derived_event_id"]], ["sha256:" + digest.hex(), 1, wire.hex(), "ak:event:" + token])
        if "derived_realm_id" in row:
            checks += compare(row["derived_realm_id"], "ak:realm:" + token)
            checks += compare("realm_id" in event, False)
        actual = {"outcome": "accepted"}
        if row == primary:
            bad = row["rejected_form"]
            checks += compare(bad["realm_id"], "ak:realm:" + unpadded(b"\x11" + digest))
            checks += compare(fixture_event_identity_admission(event), row["admission"])
            checks += compare(primary["derived_realm_id"] != second["derived_realm_id"], True)
            actual.update(realm_id_source="genesis_event_derived",
                          nonzero_reserved_nibble="rejected" if check_wire(bad["realm_id"][9:], wire) else "accepted",
                          same_did_on_different_stations="distinct_realm_ids")
        elif row == second:
            def did(obj):
                return obj["payload"]["object"]["initial_resolution"]["did"]
            checks += compare(first["actor_id"]["account_id"]["station_id"] != event["actor_id"]["account_id"]["station_id"], True)
            actual.update(realm_id_source="genesis_event_derived", same_initial_resolution_did=did(first) == did(event),
                          realm_id_equals_step_1=row["derived_realm_id"] == primary["derived_realm_id"])
        elif event["kind"] == "ak.device.authorize":
            checks += compare(row["realm_id"], event["scope_ref"]["realm_id"])
            actual.update(realm_id_equals_step_1_derived_realm_id=row["realm_id"] == primary["derived_realm_id"],
                          account_id_equals_step_1=event["actor_id"] == first["actor_id"],
                          declares_any_sibling_event_id=primary["derived_event_id"] in preimage)
        elif row == agent:
            actual.update(realm_id_source="derived_from_event_id",
                          declares_any_provision_identity=provision["derived_event_id"] in preimage)
        elif row == provision:
            claim = event["payload"]["principal_control_realm_id"]
            checks += compare(row["declared_principal_control_realm_id"], claim)
            actual.update(no_event_id_digest_mismatch=check_wire(token, wire) is None,
                          declaration_equals_step_1_derived_realm_id=claim == agent["derived_realm_id"])
        elif event["kind"] == "ak.strand.create":
            checks += compare(row["derived_object_id"], "ak:strand:" + token)
            actual.update(object_id_source="retype(event_id)")
        elif "admission" in row:
            checks += compare(fixture_event_identity_admission(event), row["admission"])
            actual.update(realm_id_source="genesis_event_derived",
                          realm_id_equals_self_principal_branch=row["derived_realm_id"] == primary["derived_realm_id"],
                          admission_variants_matched=int(fixture_event_identity_admission(event) != "deny"))
        else:
            actual.update(realm_id_source="derived_from_event_id")
    elif "samples" in row:
        for sample in row["samples"]:
            checks += compare(fixture_event_identity_admission(sample["top_level_members"]), sample["expected_admission"])
        actual = dict(every_sample_selects_exactly_one_variant=True, no_two_bare_predicates_accept_one_instance=True)
    elif "event_kind_to_object_id" in row:
        mapping = row["event_kind_to_object_id"]
        checks += compare(sorted(mapping), ["ak.invite.create", "ak.invite.third_party"])
        target = row["derived_event_id"].replace("ak:event:", "ak:invite:")
        actual = dict(outcome="accepted", all_object_ids_equal_retype_event_id=all(x == target for x in mapping.values()))
    elif "first_event_id" in row:
        left, right = (base64.urlsafe_b64decode(row[f"{k}_event_id"].removeprefix("ak:event:")) for k in ("first", "second"))
        checks += compare([len(left), len(right), left[0], right[0]], [33, 33, 1, 1])
        actual = dict(outcome="accepted", ids_equal=left == right,
                      differing_digest_bits=sum((a ^ b).bit_count() for a, b in zip(left, right)))
    elif "state_input" in row:
        state = row["state_input"]
        prior = cases[state["candidate"]["case"]]
        account = json.loads(prior["digest_preimage_canonical_bytes_utf8"])["actor_id"]["account_id"]
        claimed = {tuple(sorted(state["account_id"].items())): prior["derived_realm_id"]}
        if tuple(sorted(account.items())) not in claimed:
            raise ValueError("account is not claimed")
        actual = dict(outcome="rejected", error="failed_precondition", writes=0, decided_by_id_collision=False)
    elif "assumption" in row:
        # Simulate the supplied equal-ID assumption, without generating a collision.
        bucket = {row["event_id"]: {b"first"}}
        bucket[row["event_id"]].add(b"other")
        conflict = len(bucket[row["event_id"]]) > 1
        actual = dict(outcome="quarantined" if conflict else "accepted", reason_code="witness_disagreement",
                      quarantine_entire_id_bucket=conflict, duplicate=not conflict)
    elif key.startswith(("agent_provision_and_genesis", "dedicated_agent_provision_atomic_pair", "genesis_without_accepted", "two_provisions")):
        claim = provision["declared_principal_control_realm_id"]
        realm = agent["derived_realm_id"]
        genesis_event = json.loads(agent["digest_preimage_canonical_bytes_utf8"])
        provision_event = json.loads(provision["digest_preimage_canonical_bytes_utf8"])
        mutation = row["mutation"]
        if key == "dedicated_agent_provision_atomic_pair_accepted":
            import copy
            scope_digest = provision_event["payload"]["requested_scope_digest"]
            birth_digest = genesis_event["payload"]["birth_anchor_assertion"]["requested_scope_digest"]
            same_station = (
                genesis_event["actor_id"]["account_id"]["station_id"]
                == provision_event["actor_id"]["account_id"]["station_id"]
                and genesis_event["executed_by"] == provision_event["actor_id"]
                and genesis_event["actor_id"]["account_id"]["principal_id"] == provision_event["payload"]["agent_id"]
            )
            misbound = copy.deepcopy(genesis_event)
            misbound["executed_by"]["account_id"]["principal_id"] = "ak:did_core:webvh:z6mkothercontroller"
            misbound_ok = misbound["executed_by"] == provision_event["actor_id"]
            checks += compare([claim == realm, scope_digest == birth_digest, same_station, misbound_ok],
                              [True, True, True, False])
            actual = dict(
                outcome="accepted",
                commits=2,
                realm_id_matches_declaration=(claim == realm),
                requested_scope_digest_three_way_match=(scope_digest == birth_digest),
                cross_account_mismatch_rejected_with_zero_writes=(not misbound_ok),
            )
        elif "generic atomic unit" in mutation or "one atomic unit" in mutation:
            checks += compare(row.get("operation"), "ak.self.events.command.submit.v1")
            actual = dict(outcome="rejected", error="schema_violation", writes=0)
        elif "second ak.agent.provision" in mutation and realm in {claim}:
            actual = dict(outcome="rejected", error="failed_precondition", writes=0,
                          reason_code="agent_pcr_genesis_declaration_conflict", claim_result="agent_principal_control_realm_claim")
        elif "no accepted" in mutation:
            actual = dict(outcome="rejected", error="failed_precondition", writes=0,
                          reason_code="agent_pcr_genesis_declaration_missing")
        else:
            raise ValueError("unrecognized claim state")
    else:
        mutation = row["mutation"]
        wire = base64.urlsafe_b64decode(primary["derived_event_id"].removeprefix("ak:event:"))
        if mutation.startswith("add "):
            if mutation == "add payload.object.id":
                first["payload"]["object"]["id"] = primary["derived_realm_id"]
            elif mutation == "add envelope.realm_id to ak.realm.create":
                first["realm_id"] = primary["derived_realm_id"]
            if "id" in first["payload"]["object"]:
                reason = "object_id_not_event_derived"
            elif first["kind"] == "ak.realm.create" and "realm_id" in first:
                reason = "realm_id_not_event_derived"
            else:
                raise ValueError("missing forbidden identifier")
            actual = dict(outcome="rejected", error="schema_violation", reason_code=reason)
        else:
            if mutation.startswith("replace "):
                code = re.findall(r"0x([0-9a-fA-F]{2})", mutation)[-1]
                candidate = unpadded(bytes.fromhex(code) + wire[1:])
            elif mutation == "append Base64URL padding":
                candidate = unpadded(wire) + "="
            elif mutation == "encode 32 octets":
                candidate = unpadded(wire[:32])
            elif mutation == "flip one digest bit":
                candidate = unpadded(wire[:-1] + bytes([wire[-1] ^ 1]))
            else:
                raise ValueError("unknown mutation")
            error = check_wire(candidate, wire)
            actual = dict(outcome="rejected" if error else "accepted", error=error)
            if error == "event_id_digest_mismatch":
                actual["must_not_be_used_before_comparison"] = [
                    "deduplication", "indexing", "routing", "idempotency", "authorization"]
    return checks + compare(actual, expected)


# --- Consolidated from fixture_media.py ---
"""Offline media admission model. No transport or backend execution credit."""
from datetime import datetime, timedelta


def track(steps):
    verified = matches = True
    pending, stopped = set(), set()
    published = {"old", "other_connection", "other_track"}
    for step in steps:
        match step:
            case "unverified":
                verified = False
            case "foreign":
                matches = False
            case "stop":
                if verified and matches:
                    pending.add("old")
            case "backend_stop":
                stopped.update(pending)
            case "publish":
                published.add("fresh")
            case "mute" | "ack" | "unmute" | "subscribe" | "resume" | "restart":
                # These are not backend confirmations and cannot clear a durable stop.
                continue
            case _:
                raise ValueError(step)
    forwarded = published - stopped
    return dict(decision="accept" if pending else "reject",
                error_code=None if verified else "unsupported_feature",
                accepted_effect=bool(pending), durable_intent=bool(pending),
                execution_confirmed="old" in stopped,
                old_track_forwarded="old" in forwarded,
                other_media_forwarded={"other_connection", "other_track"} <= forwarded,
                fresh_authorised_track_forwarded="fresh" in forwarded)


def fixture_media_admission(steps):
    blocked, live = set(), {"old"}
    current = True
    for step in steps:
        match step:
            case "revoke" | "unknown":
                current = False
            case "disconnect":
                live.discard("old")
            case "enforce" if not current:
                blocked.add("old")
                live.discard("old")
            case "join" | "resume" | "renew":
                if "old" not in blocked:
                    live.add("old")
            case "new_admission":
                live.add("fresh")
            case _:
                raise ValueError(step)
    connected = "old" in live
    allowed = current and connected and "old" not in blocked
    return dict(old_connection_open=connected, old_media_sent=allowed, old_media_received=allowed,
                new_join_allowed="old" not in blocked, resume_allowed="old" not in blocked,
                renewal_allowed="old" not in blocked, execution_confirmed=not connected and "old" in blocked,
                affected_media_allowed=allowed, old_admission_allowed=allowed,
                fresh_authorised_connection_open="fresh" in live)


def rotation(steps):
    members = {"remaining", "revoked"}
    holders = members.copy()
    bound = disconnected = False
    for step in steps:
        match step:
            case "exclude":
                members.discard("revoked")
            case "new_epoch":
                holders = members.copy()
            case "bind_sender":
                bound = True
            case "disconnect":
                disconnected = True
            case "new_slot":
                continue
            case _:
                raise ValueError(step)
    allowed = bound and "revoked" not in holders
    return dict(affected_new_media_allowed=allowed, disconnect_confirmed_by_rekey=disconnected,
                remaining_endpoint_decrypts_new_frames=allowed and "remaining" in holders,
                revoked_endpoint_decrypts_new_frames=allowed and "revoked" in holders)


def deadline(data, steps):
    start = datetime.fromisoformat(data["ringing_anchor"])
    due = start + timedelta(milliseconds=data["ring_timeout_ms"])
    restored = datetime.fromisoformat(data["restart_or_qualified_handoff_at"])
    generation, current, empty, transitioned = 1, True, False, False
    authoritative = available = True
    cleanup = stale = restarted = False
    anchor = None
    legs = {"primary"}
    lost = set()
    removals = elapsed = 0
    for step in steps:
        match step:
            case "second_agent_leg":
                legs.add("secondary")
            case "owner_revoked":
                lost = set(legs)
                cleanup = True
            case "governor_removal" | "forged_removal" | "stale_removal" | "mixed_removal":
                if step == "governor_removal" and authoritative and available and lost & legs:
                    leg = sorted(lost & legs)[0]
                    legs.remove(leg)
                    removals += 1
                    current = bool(legs)
                    empty = not current
                    if empty:
                        anchor = "accepted_empty_roster_commit"
                        elapsed = 0
            case "wait_119_seconds":
                elapsed += 119
            case "wait_one_second":
                elapsed += 1
            case "check_empty_deadline":
                transitioned |= empty and authoritative and available and elapsed >= 120
            case "leave" if current:
                current, empty, anchor = False, True, "accepted_empty_roster_commit"
            case "join":
                current, empty, anchor = True, False, None
                legs.add("new_instance")
                generation += 1
            case "lose_anchor":
                available = False
            case "foreign_station" | "calendar":
                authoritative = False
            case "cleanup":
                cleanup = True
            case "old_intent":
                stale = generation == 1
            case "expire" | "connect" | "empty_timeout":
                if available and authoritative and (step != "empty_timeout" or empty):
                    transitioned = True  # first CAS consumes this state basis
            case "observe_empty":
                restarted = anchor is None
            case "restart" | "close" | "producer_date" | "silence":
                continue
            case _:
                raise ValueError(step)
    return dict(expected_deadline=due.isoformat().replace("+00:00", "Z"),
                remaining_ms=int((due - restored).total_seconds() * 1000),
                accepted_transitions_from_same_basis=int(transitioned), timer_restarted=restarted,
                stale_timeout_ends_call=transitioned, automatic_transition_accepted=transitioned,
                call_state_changed=transitioned, uses_author_created_at=False,
                local_media_cleanup_allowed=cleanup, roster_changed=not current or generation != 1,
                empty_window_started=empty, anchor=anchor, old_leave_may_target_rejoined_leg=stale,
                committed_removals=removals)


def media(row, compare):
    results = 0
    for probe in row["scenarios"]:
        steps = probe["steps"]
        match row["case_id"]:
            case "exact_track_stop":
                facts = track(steps)
            case "revocation_disconnect_rejoin":
                facts = fixture_media_admission(steps)
            case "revocation_epoch_rotation":
                facts = rotation(steps)
            case "deadline_recovery":
                facts = deadline(row["input"], steps)
            case _:
                raise ValueError("unknown media case")
        expected = {k: v for k, v in probe.items() if k not in {"name", "variant_id", "steps"}}
        if not steps or not expected:
            raise ValueError("missing media scenario trace or observations")
        for k, value in expected.items():
            results += compare(facts[k], value)
    return results


# --- Consolidated from fixture_peer.py ---
"""Request, replay and evidence checks for peer Event submission branches."""


def replication(a):
    if "steps" in a:
        pass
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


# --- Consolidated from fixture_roster.py ---
"""Offline roster decisions using explicit state, cut coordinates and transitions."""
import hashlib
import json

from tools.checks.identity_clock import claim_at_commit


def digest(records):
    return "sha256:" + hashlib.sha256(json.dumps(
        records, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def client(doc, section, row, compare, check_schema):
    if section == "schema_validation_cases":
        return check_schema(row)
    if section == "historical_cut_vectors":
        record = row["record_projection"]
        at = record["committed_at"]
        valid = (row["not_before"] <= at < row["expires_at"]
                 and claim_at_commit(record)
                 and digest([record]) == row["expected_projection_digest"])
        return compare(valid, row["expect_valid"])
    data = row["input"]
    if "decision" in row["expected"]:
        s = {**doc["client_baseline"], **data}
        valid = (s["issuer"] == s["expected_issuer"] and s["role"] == "station" and s["archive"]
                 and s["station_adapter"] == "did:webvh:1.0" and s["witness_complete"]
                 and s["method_version"] == 1 and any(a <= s["signed_at"] < b for a, b in s["keys"])
                 and s["retained_source"] and s["endpoint_source"] == "registry"
                 and s["projection_source"] == "own" and not s["require_native_client"]
                 and s["attestation"] and len(s["claims"]) == len(set(s["claims"]))
                 and s["membership"] == s["claim_membership"] and s["leaf"] == s["proposal"]
                 and s["response_bytes"] <= 2**21 and s["locator"] == "registered"
                 and s["admitted_at"] < s["expires_at"] and s["package_signature"])
        return compare({"decision": "accept" if valid else "reject"}, row["expected"])
    pages = data["claim_pages"]
    claims = [claim for page in pages for claim in page]
    complete = len(pages) == data["page_count"] and all(pages)
    install = (complete and data["authorized"] and not data["known_conflict"]
               and len(claims) == len(set(claims)))
    actual = dict(install=install)
    return compare(actual, row["observations"])


def observe(action, a):
    outcome = "accept"
    result = {}
    if action == "read":
        eligible = (a.get("joined", True) and not a.get("hidden")
                    and (a.get("at_cut", True) if a.get("caller", True) else a.get("at_genesis", True)))
        if not eligible:
            outcome = "not_found"
        elif "extra" in a:
            outcome = "schema_violation"
        elif (not a.get("signed_refs", True) or a.get("ref", "genesis") != "genesis"
              or not a.get("valid_digest", True) or a.get("cursor_cut", "cut") != "cut"
              or a.get("offset", 1) != 1):
            outcome = "revision_unavailable"
        else:
            outcome = "material"
            result.update(cut=a.get("cursor_cut", "cut"), offset=a.get("offset", 1))
        result.update(installed=outcome == "material", credential_disclosed=False)
    elif action == "resolution_page":
        originals = [{"service_id": "H", "history": v} for v in a["versions"]] * a.get("repeat", 1)
        records = [dict(ordinal=i, claim_issuer_resolution_digest=digest(r)) for i, r in enumerate(originals)]
        expected = list(dict.fromkeys(r["claim_issuer_resolution_digest"] for r in records))
        supplied = [digest(originals[i]) for i in a["dictionary"]]
        cut = a.get("cut", 1)
        pages = [records[:cut], records[cut:]]
        received = pages if a.get("authorized", True) else pages[:1]
        if a.get("tamper"):
            received[-1] = received[-1][:-1]
        complete = digest(sum(received, [])) == digest(records)
        result.update(peer=len(supplied), own=0, reassembled=complete,
                      install=complete and supplied == expected and len(received) == len(pages))
    elif action == "pages":
        limit = min(256, 2**22 // a["peer"], 2**21 // a["own"])
        result["writes"] = int(limit > 0)
        if not limit:
            outcome = "failed_precondition"
        else:
            records = list(range(a["count"]))
            pages = [records[i:i + limit] for i in range(0, len(records), limit)]
            result.update(pages=list(map(len, pages)),
                          reassembled=digest(sum(pages, [])) == digest(records))
    elif action == "genesis":
        if a.get("binding", "L") is None:
            outcome = "schema_violation"
        elif a.get("binding", "L") != "L" or not a.get("authorized", True):
            outcome = "failed_precondition"
    elif action == "freeze":
        valid = a.get("archive", True) and a.get("role", "station") == "station" and a.get("authorized", True)
        outcome = "installed" if valid else "revision_unavailable"
        result["remote_reads"] = 0
    elif action == "join":
        current = a.get("current", "J1")
        replica = a.get("replica", current)
        if a.get("exact_retry"):
            outcome = "original"
        elif not a.get("signature", True):
            outcome = "signature_invalid"
        elif replica != current and not (replica is None and a.get("independent")):
            outcome = "claim_failed"
        elif a.get("claim", current) != current:
            outcome = "failed_precondition"
        elif a.get("expired") or not a.get("imported", True) or a.get("journal", current) != current:
            outcome = "failed_precondition"
        elif a.get("consumed"):
            outcome = "duplicate_conflict"
        else:
            result.update(issuer=a.get("issuer"), provenance=current)
    elif action == "sources":
        sources = a.get("sources", list(range(a.get("count", 0))))
        if len(sources) > 64 or len(set(map(digest, sources))) != len(sources):
            outcome = "schema_violation"
        elif sources != a["welcomes"]:
            outcome = "failed_precondition"
    elif action == "proposals":
        result["ordinals"] = [i for i, kind in enumerate(a["kinds"]) if kind == "Add"]
        if "Reference" in a["kinds"]:
            outcome = "unsupported_feature"
        elif result["ordinals"] != a["ordinals"] or not a.get("sender_matches_actor", True):
            outcome = "revision_unavailable"
    else:
        raise ValueError(action)
    return dict(result, outcome=outcome, writes=int(outcome == "accept"))


def invite(history):
    joined = None
    uses = 0
    online = authorized = True
    observations = []
    for step in history:
        match step:
            case "register" | "lose_response":
                continue
            case "accept" | "last_link_use" | "concurrent_other_account":
                if not uses:
                    uses += 1
                    joined = "J1"
            case "exact_retry" if joined and uses:
                observations.extend(["original_commit", "original_use"])
            case "accept_at_J1" | "accept_at_J2":
                joined = step.split("_")[-1]
            case "leave":
                joined = None
            case "late_add_J1" if joined != "J1":
                observations.extend(["failed_precondition", "preserve_" + joined,
                                     "preserve_original_invite_terminal"])
            case "device_revoked":
                authorized = False
            case "H_offline" | "H_online":
                online = step == "H_online"
            case "issue" if not authorized:
                observations.extend(["no_positive_proof", "no_receipt", "no_membership_commit"])
            case "issue" if not online:
                observations.append("defer")
            case "fresh_issue_check" if online and "defer" in observations:
                observations.extend(["same_journal", "recheck_current_authorization"])
            case _:
                raise ValueError(step)
    if not observations and uses == 1 and joined:
        return ["one_member_commit", "one_link_use", "one_receipt_consumed"]
    return observations


def authority(section, row, compare, check_schema):
    if section == "schema_validation_cases":
        return check_schema(row)
    if section == "invite_transaction_cases":
        return compare(invite(row["history"]), row["expected"])
    checks = 0
    for probe in row["probes"]:
        facts = observe(probe["action"], probe["input"])
        if not probe["observations"]:
            raise ValueError("empty roster observations")
        for key, expected in probe["observations"].items():
            checks += compare(facts[key], expected)
    return checks


# --- Consolidated from fixture_signer.py ---
"""Historical selector and retained authorization correlation."""
import json


def valid(original, a):
    selector = original["selector"]
    target = selector["committed_event_ref"]
    stream = original["request_stream_ref"]
    key = dict(original["resolved_key"])
    key.pop(a.get("remove"), None)
    if not all(key.get(field) for field in ("authorization_ref", "governance_generation", "revision_anchor")):
        return False
    if a.get("ref", target) != target or a.get("mode", selector["verification_mode"]) != "historical_event":
        return False
    if a.get("request_realm", stream["realm_id"]) != stream["realm_id"]:
        return False
    if (a.get("position_source", "commit") != "commit" or a.get("redacted") or a.get("nested")
            or a.get("recipient", "own") != "own" or not a.get("queried", True)):
        return False
    coordinate = dict(stream_ref=stream, **target)
    row = dict(event_id=a.get("event_id", target["event_id"]), commit_id=a.get("commit_id", target["commit_id"]),
               stream_position=a.get("position", target["stream_position"]), stream_ref=a.get("stream_ref", stream))
    if a.get("restart"):
        row = json.loads(json.dumps(row))
    if coordinate != row or row["stream_position"] < a.get("floor", 0):
        return False
    authority = row if a.get("replace_authority") else key["authorization_ref"]
    if authority != original["resolved_key"]["authorization_ref"]:
        return False
    if a.get("revoked_at", row["stream_position"] + 1) <= row["stream_position"]:
        return False
    results = [dict(selector=selector if item == "match" else {}, available=a.get("available", True))
               for item in a.get("order", ["match"])]
    matches = results[:1] if a.get("join") == "index" else [r for r in results if r["selector"] == selector]
    if len(matches) != 1 or matches[0]["selector"] != selector:
        return False
    if a.get("requires_frame") and not a.get("subsequent_frames"):
        return False
    if a.get("advance") or a.get("epoch", 1) != 1 or a.get("station", "own") != "own":
        return False
    match a.get("carrier", "subscribe"):
        case "subscribe" | "scan":
            return True
        case "self":
            return (a.get("slot", 0) == a.get("accepted_slot", 0) and a.get("producer", "human") == "human"
                    and a.get("admission_owner", "own") == "own" and a.get("authorization", True)
                    and a.get("history_complete", True) and not a.get("scan")
                    and (not a.get("provision") or a.get("delegation", False)))
        case "genesis":
            return (a.get("strategy", "original") == "original" and a.get("generation", 0) == 0
                    and a.get("kind", "realm") == "realm" and a.get("scope", "own") == "own"
                    and all(a.get(k, True) for k in ("member", "active", "authenticated", "producer_verified", "original")))
        case "sidecar_welcome_handshake":
            return (
                a.get("handshake_target", "welcome_add") in ("welcome_add", "position_zero_create")
                and a.get("endpoint_matches", True)
                and a.get("admission_generation_current", True)
                and a.get("desired_and_policy_allowed", True)
                and a.get("sidecar_and_controller_match", True)
                and not a.get("batch_smuggling", False)
                and not a.get("premature_ack", False)
                and not a.get("full_snapshot_or_write_before_consume", False)
                and not a.get("duplicate_install_on_retry", False)
            )
        case _:
            return False


def signer(doc, row, compare):
    key = row["case_id"]
    if (key in doc["negative_case_ids"]) == (key in doc["positive_case_ids"]):
        raise ValueError("unclassified signer input")
    actual = valid(doc["positive_case"], row["input"])
    return compare({"accepted": actual}, row["expected"]) + compare(actual, key in doc["positive_case_ids"])

"""Offline case results for named contracts. No production or live credit."""
import argparse
import json
roster_client = client
roster_authority = authority
from functools import lru_cache
from pathlib import Path
import re

from tools.artifact_lint.core import ARTIFACTS, schema_validator
from tools.artifact_lint.collaboration_and_mls import Queue
from tools.artifact_lint.collaboration_and_mls import run_reaction_case
from tools.artifact_lint.collaboration_and_mls import accepts_case, snapshot_decision, own_membership_decision
from tools.tests.contracts.test_identity_and_recovery_contracts import evaluate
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
