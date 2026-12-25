"""Execute filter controls on an authenticated, already authorized self stream."""

import copy
import json

from cryptography.exceptions import InvalidSignature
from tools.generators.lib.native_proof import Ed25519PublicKey

from tools.generators.lib.recovery_commit_kat import digest, jcs, typed, unb64
from .core import jsonschema_errors


def verify_pair(pair, keys, fact):
    event = pair["event"].copy()
    commit = pair["commit"].copy()
    proof = event.pop("producer_proof")
    signature = commit.pop("signature")
    event_id = event.pop("event_id")
    commit_id = commit.pop("commit_id")
    if (typed("event", event) != event_id or commit["event_id"] != event_id
            or typed("stream_commit", commit) != commit_id or event["scope_ref"] != commit["stream_ref"]):
        raise ValueError("event or commit binding")
    method = proof["verification_method"]
    if (commit.get("producer_signer_fact_digest") != digest(fact)
            or fact["event_id"] != event_id or fact["actor"] != event["actor_id"]
            or fact["verification_method"] != method or fact["device_id"] != method.partition("#")[2]
            or fact["key"]["public_key_base64url"] != keys[method]):
        raise ValueError("historical account signer binding")
    producer = Ed25519PublicKey.from_public_bytes(unb64(keys[proof["verification_method"]]))
    producer.verify(unb64(proof["signature"]), b"ak.event_proof.v1\n" + jcs(dict(
        context="ak.event_proof.v1", event_digest=digest(event), actor_id=event["actor_id"],
        verification_method=proof["verification_method"], created_at=proof["created_at"])))
    authority = Ed25519PublicKey.from_public_bytes(unb64(keys[signature["verification_method"]]))
    raw = unb64(signature.pop("signature"))
    authority.verify(raw, b"ak.stream_commit_signature.v1\n" + jcs(dict(
        signature, context="ak.stream_commit_signature.v1", signature_algorithm="Ed25519",
        signed_digest=digest(commit))))


def replay(frames, frame):
    opened = frames["open_events"]
    selected = opened["parameters"]["stream_refs"]
    channel = opened["channel_key"]
    checkpoint = frames["events_checkpoint"]
    if checkpoint["channel_key"] != channel or checkpoint["payload"]["kind"] != "checkpoint":
        raise ValueError("checkpoint binding")
    cursor = checkpoint["payload"]["cursor"]
    live = {channel, frames["open_account"]["channel_key"]}
    trace = []
    if frame["channel_key"] != channel or frame["kind"] != "data" or frame["payload"]["kind"] != "committed_event":
        raise ValueError("channel operation")
    if frame["payload"]["payload"]["commit"]["stream_ref"] in selected:
        trace.append("delivered")
    else:
        trace.append("error")
        live.remove(channel)
        trace.append("closed")
    if frames["account_data"]["channel_key"] in live:
        trace.append("account_data")
    if channel not in live:
        trace.append((opened["operation"], selected, cursor))
    return trace


def check_event_filter(lint, path, data, negative):
    try:
        frames = {x["name"]: json.loads(x["wire_utf8"]) for x in data["frame_schema_cases"]}
        basis = data["event_filter_basis"]
        frame = json.loads(negative["wire_utf8"])
        if frame != frames["events_data"] or negative["wire_utf8"] != jcs(frame).decode():
            raise ValueError("different event on control path")
        ref = "schemas/committed-event-subscribe-frame.schema.json"
        if jsonschema_errors(lint, path, ref, frame["payload"]):
            raise ValueError("channel payload schema")
        fact = basis["verified_account_device_fact"]
        signer = "schemas/authority-commit-operations.schema.json#/$defs/account_device_historical_signer_fact"
        if jsonschema_errors(lint, path, signer, fact):
            raise ValueError("historical account signer schema")
        verify_pair(frame["payload"]["payload"], basis["verification_keys"], fact)
        for member in ("cursor", "context", "signature_algorithm", "signed_digest"):
            bad = copy.deepcopy(frame["payload"])
            if member == "cursor":
                bad[member] = frames["events_checkpoint"]["payload"]["cursor"]
            else:
                bad["payload"]["commit"]["signature"][member] = "forbidden"
            if not jsonschema_errors(lint, path, ref, bad):
                raise ValueError("accepted invalid wire member " + member)
        opened = frames["open_events"]
        selected = opened["parameters"]["stream_refs"]
        other = negative["stream_refs"]
        if not selected or not other or selected + other != basis["authorized_stream_refs"]:
            raise ValueError("authorization basis")
        if replay(frames, frame) != ["delivered", "account_data"]:
            raise ValueError("selected event not delivered")
        alternate = basis["other_subscription"]
        for key, direction in (("open_events", "client_frame"), ("events_checkpoint", "server_frame")):
            if jsonschema_errors(lint, path, "schemas/websocket-frame.schema.json#/$defs/" + direction, alternate[key]):
                raise ValueError("other subscription frame")
        expected_open = copy.deepcopy(opened)
        expected_open["parameters"]["stream_refs"] = other
        cursor = alternate["events_checkpoint"]["payload"]["cursor"]
        if alternate["open_events"] != expected_open or cursor == frames["events_checkpoint"]["payload"]["cursor"]:
            raise ValueError("independent subscription checkpoint")
        resume = (negative["channel_operation"], other, cursor)
        if replay(dict(frames, **alternate), frame) != ["error", "closed", "account_data", resume]:
            raise ValueError("filter isolation or checkpoint drift")
    except (KeyError, ValueError, TypeError, InvalidSignature) as exc:
        lint.fail(path, f"WebSocket event filter control failed: {exc}")
