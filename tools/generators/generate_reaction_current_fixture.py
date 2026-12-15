"""Generate real signature bytes for the active Reaction reference fixture."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.generators.regenerate_crypto_signature_fixture import refresh_jws_input
from tools.generators.regenerate_detached_object_signature_kat import (
    KEY_A_SEED, KEY_B_SEED, OLD_VM, b64u, jcs, make_signature, public_key,
)

DEST = ROOT / "spec/v1/artifacts/fixtures/reaction-authority-order-fixture.json"
VECTOR = "ak.vector.reaction.authority_order_current.v1"
ACTOR = {"kind": "account", "account_id": {
    "principal_id": "ak:did_core:web:alice.example", "station_id": "ak:did_core:web:station.example"}}
OTHER = copy.deepcopy(ACTOR)
OTHER["account_id"]["station_id"] = "ak:did_core:web:other-station.example"
DEVICE = "ak:device:01964137-0000-7000-8000-000000000001"
VM = "did:web:alice.example#" + DEVICE
T = "2026-11-14T00:00:00.000Z"


def typed_id(kind, value):
    return "ak:" + kind + ":" + b64u(b"\x01" + hashlib.sha256(jcs(value)).digest())


REALM = typed_id("realm", {"fixture": "reaction_current"})
TARGET = typed_id("message", {"fixture": "accepted_target"})
STREAM = {"kind": "realm", "realm_id": REALM}
ANCHOR = typed_id("stream_commit", {"fixture": "verified_prefix_0"})


def event(actor, action, position, *, realm=REALM, key="👍", created_at_override=None, extra_payload=None):
    created_at = created_at_override or (
        datetime.fromisoformat(T.replace("Z", "+00:00")) + timedelta(milliseconds=position)
    ).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    payload = {"target_ref": TARGET, "key": key}
    if extra_payload:
        payload.update(extra_payload)
    body = {"kind": "ak.reaction." + action, "scope_ref": {"kind": "realm", "realm_id": realm},
            "actor_id": actor, "created_at": created_at, "payload": payload}
    digest = "sha256:" + hashlib.sha256(jcs(body)).hexdigest()
    binding = {"context": "ak.event_proof.v1", "event_digest": digest, "actor_id": actor,
               "verification_method": VM, "created_at": created_at}
    signing_input = refresh_jws_input({"protected_header": {"alg": "Ed25519"}}, jcs(binding))
    jws = signing_input.decode().split(".")[0] + ".." + b64u(
        Ed25519PrivateKey.from_private_bytes(KEY_B_SEED).sign(signing_input))
    return {"event_id": typed_id("event", body), **body, "producer_proof": {
        "kind": "detached_jws", "verification_method": VM, "event_digest": digest,
        "created_at": created_at, "jws": jws}}


def source(row):
    commit = row["commit"]
    return {"event_id": row["event"]["event_id"], "commit_id": commit["commit_id"],
            "stream_ref": copy.deepcopy(commit["stream_ref"]), "stream_position": commit["stream_position"]}


def revision(commit):
    return {"commit_id": commit["commit_id"], "stream_position": commit["stream_position"]}


def apply(entries, row, *, capabilities=None):
    ev = row["event"]
    payload = ev["payload"]
    actor, key = ev["actor_id"], payload["key"]
    caps = {"ak.reaction.add", "ak.reaction.remove", "ak.reaction.remove.others"} if capabilities is None else set(capabilities)
    if ev["kind"] == "ak.reaction.add":
        if "ak.reaction.add" not in caps:
            raise ValueError("capability_denied")
        result = [copy.deepcopy(entry) for entry in entries
                  if (jcs(entry["actor_id"]), entry["key"]) != (jcs(actor), key)]
        result.append({"actor_id": copy.deepcopy(actor), "key": key, "source": source(row)})
        return sorted(result, key=lambda entry: (jcs(entry["actor_id"]), entry["key"].encode("utf-8")))

    has_target_actor = "reaction_actor_id" in payload
    has_expected_id = "expected_reaction_event_id" in payload
    if has_target_actor and not has_expected_id:
        raise ValueError("schema_violation")
    if has_expected_id and ("annotation" in payload or "encrypted_payload" in payload):
        raise ValueError("schema_violation")
    if has_target_actor:
        if "ak.reaction.remove.others" not in caps:
            raise ValueError("capability_denied")
        target_actor = payload["reaction_actor_id"]
    else:
        if "ak.reaction.remove" not in caps:
            raise ValueError("capability_denied")
        target_actor = actor

    if has_expected_id:
        expected_id = payload["expected_reaction_event_id"]
        matched = next(
            (
                entry for entry in entries
                if (jcs(entry["actor_id"]), entry["key"]) == (jcs(target_actor), key)
                and entry["source"]["event_id"] == expected_id
            ),
            None,
        )
        if matched is None:
            raise ValueError("revision_stale")

    result = [copy.deepcopy(entry) for entry in entries
              if (jcs(entry["actor_id"]), entry["key"]) != (jcs(target_actor), key)]
    return sorted(result, key=lambda entry: (jcs(entry["actor_id"]), entry["key"].encode("utf-8")))


def sign_snapshot(value):
    unsigned = {key: item for key, item in value.items() if key not in {"snapshot_id", "signature"}}
    snapshot = {"snapshot_id": typed_id("realm_snapshot", unsigned), **unsigned}
    snapshot["signature"], _ = make_signature("ak.realm_snapshot_signature.v1", snapshot, OLD_VM, KEY_A_SEED)
    return snapshot


def build_fixture():
    rows, checkpoints, entries = [], [], []
    previous = ANCHOR
    actions = [(ACTOR, "add"), (ACTOR, "remove"), (ACTOR, "add"),
               (OTHER, "add"), (ACTOR, "remove"), (OTHER, "remove")]
    for position, (actor, action) in enumerate(actions, 1):
        ev = event(actor, action, position)
        core = {"stream_ref": STREAM, "stream_position": position,
                "previous_commit_ref": previous, "event_ref": ev["event_id"], "governance_generation": "0",
                "authority_ref": typed_id("event", {"fixture": "accepted_realm_genesis"}),
                "committed_at": ev["created_at"]}
        commit = {"commit_id": typed_id("stream_commit", core), **core}
        commit["signature"], _ = make_signature("ak.stream_commit_signature.v1", commit, OLD_VM, KEY_A_SEED)
        row = {"event": ev, "commit": commit}
        rows.append(row)
        entries = apply(entries, row)
        current = {"selector": {"kind": "message_reactions", "target_ref": TARGET},
                   "source_stream_ref": STREAM, "revision": revision(commit),
                   "value": {"entries": copy.deepcopy(entries)}}
        checkpoints.append(sign_snapshot({
            "realm_id": REALM, "governance_generation": "0", "purpose": "full_recovery",
            "visible_stream_heads": [{"stream_ref": STREAM, **revision(commit)}],
            "current_state_entries": [current],
            "retention_and_history_floor": {"history_access": "since_join", "stream_floors": [
                {"stream_ref": STREAM, "oldest_position": min(4, position)}]}, "created_at": ev["created_at"]}))
        previous = commit["commit_id"]
    foreign_realm = typed_id("realm", {"fixture": "foreign_reaction_realm"})
    foreign_event = event(ACTOR, "add", 1, realm=foreign_realm)
    foreign_core = {k: v for k, v in rows[0]["commit"].items() if k not in {"commit_id", "signature"}}
    foreign_core.update(stream_ref=foreign_event["scope_ref"], event_ref=foreign_event["event_id"])
    foreign_commit = {"commit_id": typed_id("stream_commit", foreign_core), **foreign_core}
    foreign_commit["signature"], _ = make_signature("ak.stream_commit_signature.v1", foreign_commit, OLD_VM, KEY_A_SEED)
    authority_ref = typed_id("event", {"fixture": "accepted_realm_genesis"})
    tag_hour_0 = "QJbXmyFHddvO2pz8J0Rsbp1KpExIaMxA2lEW7C5TvGQ"
    tag_hour_1 = "Ov3F9TxbDox4_YRwKUuZKzei9MTbwH5JnPr1QpKcFCA"

    def make_committed_row(ev, pos, prev_ref):
        core = {"stream_ref": STREAM, "stream_position": pos, "previous_commit_ref": prev_ref,
                "event_ref": ev["event_id"], "governance_generation": "0",
                "authority_ref": authority_ref, "committed_at": ev["created_at"]}
        commit = {"commit_id": typed_id("stream_commit", core), **core}
        commit["signature"], _ = make_signature("ak.stream_commit_signature.v1", commit, OLD_VM, KEY_A_SEED)
        return {"event": ev, "commit": commit}

    # Build a signed exact-removal transcript continuation starting after checkpoint[5] (position 6):
    # pos 7: ACTOR encrypted-tag add in window 0 (tag_hour_0)
    # pos 8: ACTOR encrypted-tag add in window 1 / post-epoch-rotation (tag_hour_1)
    # pos 9: OTHER encrypted-tag add in window 0 (tag_hour_0)
    # pos 10: ACTOR exact self-remove of pos 7 across routing window & epoch (expected_reaction_event_id only, no ciphertext)
    # pos 11: ACTOR moderation remove of pos 9 (reaction_actor_id=OTHER + expected_reaction_event_id)
    exact_rows, exact_checkpoints = [], []
    exact_entries = []
    exact_prev = rows[-1]["commit"]["commit_id"]
    ev7 = event(ACTOR, "add", 7, key=tag_hour_0, created_at_override="2026-11-14T00:10:00.000Z")
    r7 = make_committed_row(ev7, 7, exact_prev)
    ev8 = event(ACTOR, "add", 8, key=tag_hour_1, created_at_override="2026-11-14T01:10:00.000Z")
    r8 = make_committed_row(ev8, 8, r7["commit"]["commit_id"])
    ev9 = event(OTHER, "add", 9, key=tag_hour_0, created_at_override="2026-11-14T01:10:00.001Z")
    r9 = make_committed_row(ev9, 9, r8["commit"]["commit_id"])
    ev10 = event(ACTOR, "remove", 10, key=tag_hour_0, created_at_override="2026-11-14T02:15:00.000Z",
                 extra_payload={"expected_reaction_event_id": ev7["event_id"]})
    r10 = make_committed_row(ev10, 10, r9["commit"]["commit_id"])
    ev11 = event(ACTOR, "remove", 11, key=tag_hour_0, created_at_override="2026-11-14T02:15:00.001Z",
                 extra_payload={"reaction_actor_id": OTHER, "expected_reaction_event_id": ev9["event_id"]})
    r11 = make_committed_row(ev11, 11, r10["commit"]["commit_id"])
    for r in (r7, r8, r9, r10, r11):
        exact_rows.append(r)
        exact_entries = apply(exact_entries, r)
        cur = {"selector": {"kind": "message_reactions", "target_ref": TARGET},
               "source_stream_ref": STREAM, "revision": revision(r["commit"]),
               "value": {"entries": copy.deepcopy(exact_entries)}}
        exact_checkpoints.append(sign_snapshot({
            "realm_id": REALM, "governance_generation": "0", "purpose": "full_recovery",
            "visible_stream_heads": [{"stream_ref": STREAM, **revision(r["commit"])}],
            "current_state_entries": [cur],
            "retention_and_history_floor": {"history_access": "since_join", "stream_floors": [
                {"stream_ref": STREAM, "oldest_position": 4}]}, "created_at": r["event"]["created_at"]}))

    cases = [
        ("resigned_reaction_wrong_target_realm", "scope_ref_mismatch"),
        ("complete_ordered_tail", "accept"), ("remove_keeps_empty_row", "accept"),
        ("snapshot_then_tail", "accept"), ("old_add_after_empty_cut", "ignore"),
        ("gap_before_remove", "buffer"), ("same_position_equivocation", "reject"),
        ("producer_signature_tampered", "reject"), ("commit_signature_tampered", "reject"),
        ("snapshot_value_tampered", "reject"), ("duplicate_actor_key", "reject"),
        ("source_from_other_stream", "reject"), ("source_after_row_revision", "reject"),
        ("partial_snapshot_not_installed", "reject"), ("history_scan_read_only", "accept"),
        ("same_principal_other_station", "accept"), ("no_tombstone_or_payload_in_current", "accept"),
        ("floor_does_not_require_old_event", "accept"), ("nested_source_is_not_read_permission", "accept"),
        ("exact_self_remove_across_window_and_epoch_keeps_other_entries", "accept"),
        ("exact_self_remove_wrong_station_or_other_author_source_stale", "revision_stale"),
        ("exact_self_remove_concurrent_readd_stale", "revision_stale"),
        ("explicit_reaction_actor_id_even_self_requires_remove_others", "capability_denied"),
        ("exact_moderation_remove_deletes_only_targeted_entry", "accept"),
    ]
    return {"runner": {"kind": "named_suite", "entrypoint": "ak.suite.reaction.authority_order.v1"},
            "covers_vectors": [VECTOR], "generated_by": "tools/generators/generate_reaction_current_fixture.py",
            "description": "Executable active-only Reaction current with actual Ed25519 producer/Commit/Snapshot signatures. Native DID authority, target existence and business authorization are independently validated inputs, not proven by fixture keys. Historical scans are read-only and no old Event is required to consume Snapshot metadata.",
            "test_keys": {"producer_public_key_b64u": public_key(KEY_B_SEED), "governance_public_key_b64u": public_key(KEY_A_SEED)},
            "trusted_basis": {"stream_ref": STREAM, "target_ref": TARGET, "position": 0, "commit_id": ANCHOR},
            "wrong_target_realm": {"event": foreign_event, "commit": foreign_commit},
            "original_rows": rows, "checkpoints": checkpoints,
            "exact_removal_rows": exact_rows, "exact_removal_checkpoints": exact_checkpoints,
            "cases": [{"name": name, "expected": expected} for name, expected in cases]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    expected = json.dumps(build_fixture(), ensure_ascii=False, indent=2) + "\n"
    if args.check:
        if DEST.read_text(encoding="utf-8") != expected:
            raise SystemExit("Reaction fixture differs from deterministic output")
    else:
        DEST.write_text(expected, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
