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
