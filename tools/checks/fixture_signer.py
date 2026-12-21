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
        case _:
            return False


def signer(doc, row, compare):
    key = row["case_id"]
    if (key in doc["negative_case_ids"]) == (key in doc["positive_case_ids"]):
        raise ValueError("unclassified signer input")
    actual = valid(doc["positive_case"], row["input"])
    return compare({"accepted": actual}, row["expected"]) + compare(actual, key in doc["positive_case_ids"])
