#!/usr/bin/env python3
"""Generate signed Agent portable authority-evidence KATs for 1429 vector activation.

Covers:
- ak.vector.agent.signer_evidence_binding.v1
- ak.vector.agent.historical_evidence_materialization.v1

All keys are public deterministic conformance test seeds registered in
spec/v1/artifacts/registry/test-material-registry.json.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.generators.regenerate_crypto_signature_fixture import b64u, refresh_jws_input  # noqa: E402
from tools.generators.regenerate_detached_object_signature_kat import KEY_A_SEED, KEY_B_SEED, jcs  # noqa: E402

FIXTURE = ROOT / "spec/v1/artifacts/fixtures/agent-authority-evidence-fixture.json"
DETACHED_FIXTURE = ROOT / "spec/v1/artifacts/fixtures/detached-object-signature-kat-fixture.json"
CONTENT_BOUND_FIXTURE = ROOT / "spec/v1/artifacts/fixtures/content-bound-event-id-fixture.json"

STATION_CORE = "ak:did_core:web:successor-station.example"
STATION_DID = "did:web:successor-station.example"
STATION_METHOD = f"{STATION_DID}#assertion-1"
CONTROLLER_CORE = "ak:did_core:webvh:z6mkfixture"
CONTROLLER_DID = "did:webvh:z6mkfixture:alice.example"
CONTROLLER_DEVICE_ID = "ak:device:019a0000-0000-7000-8000-0000000000aa"
CONTROLLER_METHOD = f"{CONTROLLER_DID}#device-key-1"
AGENT_CORE = "ak:did_core:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
AGENT_DID = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
AGENT_KEY_ID = "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
AGENT_METHOD = f"{AGENT_DID}#{AGENT_KEY_ID}"
AGENT_RUNTIME_SEED = bytes(range(0, 32))
GENESIS_SALT = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


def sha256_jcs(value: object) -> str:
    return "sha256:" + hashlib.sha256(jcs(value)).hexdigest()


def pub_b64u(seed: bytes) -> str:
    raw = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    return b64u(raw)


def sign_detached_jws(seed: bytes, message: bytes) -> str:
    v = {"protected_header": {"alg": "Ed25519"}}
    signing_input = refresh_jws_input(v, message)
    header = signing_input.decode("ascii").split(".")[0]
    sig = b64u(Ed25519PrivateKey.from_private_bytes(seed).sign(signing_input))
    return f"{header}..{sig}"


def make_event_id(unsigned_event: dict) -> str:
    digest = hashlib.sha256(jcs(unsigned_event)).digest()
    return "ak:event:" + b64u(b"\x01" + digest)


def make_commit_id(unsigned_commit: dict) -> str:
    digest = hashlib.sha256(jcs(unsigned_commit)).digest()
    return "ak:stream_commit:" + b64u(b"\x01" + digest)


def sign_event(unsigned_without_id: dict, seed: bytes, verification_method: str, created_at: str) -> dict:
    event_id = make_event_id(unsigned_without_id)
    event_digest = sha256_jcs(unsigned_without_id)
    binding = {
        "context": "ak.event_proof.v1",
        "event_id": event_id,
        "event_digest": event_digest,
        "verification_method": verification_method,
        "created_at": created_at,
    }
    proof = {
        "kind": "detached_jws",
        "verification_method": verification_method,
        "event_digest": event_digest,
        "created_at": created_at,
        "jws": sign_detached_jws(seed, jcs(binding)),
    }
    event = copy.deepcopy(unsigned_without_id)
    event["event_id"] = event_id
    event["producer_proof"] = proof
    return event


def sign_commit(
    stream_ref: dict,
    position: int,
    previous_commit_ref: str | None,
    event_ref: str,
    authority_ref: str,
    committed_at: str,
    station_seed: bytes,
) -> dict:
    core = {
        "stream_ref": stream_ref,
        "stream_position": position,
        "previous_commit_ref": previous_commit_ref,
        "event_ref": event_ref,
        "governance_generation": "0",
        "authority_ref": authority_ref,
        "committed_at": committed_at,
    }
    commit_id = make_commit_id(core)
    unsigned_for_sig = dict(core, commit_id=commit_id)
    signed_digest = sha256_jcs(unsigned_for_sig)
    sig_obj = {
        "context": "ak.stream_commit_signature.v1",
        "signature_algorithm": "Ed25519",
        "verification_method": STATION_METHOD,
        "signed_digest": signed_digest,
        "created_at": committed_at,
    }
    sig_input = b"ak.stream_commit_signature.v1\n" + jcs(sig_obj)
    sig_obj["signature"] = b64u(Ed25519PrivateKey.from_private_bytes(station_seed).sign(sig_input))
    return dict(unsigned_for_sig, signature=sig_obj)


def sign_state_attestation(state: dict, station_seed: bytes, issued_at: str, expires_at: str) -> dict:
    state_digest = sha256_jcs(state)
    att = {
        "authority_id": STATION_CORE,
        "verification_method": STATION_METHOD,
        "state_digest": state_digest,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "proof": {"kind": "detached_jws", "jws": ""},
    }
    unsigned = copy.deepcopy(att)
    del unsigned["proof"]["jws"]
    sig_input = b"ak.agent_authority_state_evidence.v1\n" + jcs(unsigned)
    att["proof"]["jws"] = sign_detached_jws(station_seed, sig_input)
    return {
        "schema": "ak.schema.agent_authority_state_evidence.v1",
        "state": state,
        "state_digest": state_digest,
        "attestation": att,
    }


def _find_service_resolution(node: object) -> dict:
    if isinstance(node, dict):
        if "method_history_evidence" in node and "normalized_did_document" in node:
            return copy.deepcopy(node)
        for v in node.values():
            found = _find_service_resolution(v)
            if found is not None:
                return found
    elif isinstance(node, list):
        for v in node:
            found = _find_service_resolution(v)
            if found is not None:
                return found
    return None


def build_fixture() -> dict:
    station_seed = KEY_A_SEED
    controller_seed = KEY_B_SEED
    runtime_pub_raw = Ed25519PrivateKey.from_private_bytes(AGENT_RUNTIME_SEED).public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    runtime_pub_b64 = b64u(runtime_pub_raw)
    runtime_pub_digest = "sha256:" + hashlib.sha256(runtime_pub_raw).hexdigest()

    agent_actor = {
        "kind": "account",
        "account_id": {"principal_id": AGENT_CORE, "station_id": STATION_CORE},
    }
    controller_actor = {
        "kind": "account",
        "account_id": {"principal_id": CONTROLLER_CORE, "station_id": STATION_CORE},
    }

    pcr_initial_res = copy.deepcopy(
        json.loads(CONTENT_BOUND_FIXTURE.read_text(encoding="utf-8"))["cases"][0]["complete_wire_event"]["payload"]["object"]["initial_resolution"]
    )
    t0 = "2026-08-20T00:00:00.000Z"
    genesis_payload = {
        "object": {
            "schema": "ak.schema.realm_genesis.v1",
            "purpose": "principal_control",
            "genesis_salt": GENESIS_SALT,
            "trust_domain": "ak:trust_domain:station.example",
            "security_class": "standard",
            "governance_station_id": STATION_CORE,
            "initial_join_rule": "closed",
            "initial_history_access": "since_join",
            "initial_encryption_backup_strategy": "ak.encryption_backup.epoch_content_roots.v1",
            "initial_discoverability": "secret",
            "initial_resolution": pcr_initial_res,
        }
    }
    genesis_unsigned = {
        "kind": "ak.realm.create",
        "scope_ref": {"kind": "realm_genesis"},
        "actor_id": agent_actor,
        "executed_by": controller_actor,
        "authorization_ref": "ak.authority.owned_agent_birth_anchor.v1",
        "created_at": t0,
        "payload": genesis_payload,
    }
    genesis_event = sign_event(genesis_unsigned, controller_seed, CONTROLLER_METHOD, t0)
    genesis_event_id = genesis_event["event_id"]
    pcr_realm_id = "ak:realm:" + genesis_event_id.split("ak:event:")[1]
    pcr_stream_ref = {"kind": "realm", "realm_id": pcr_realm_id}

    commit_0 = sign_commit(pcr_stream_ref, 0, None, genesis_event_id, genesis_event_id, t0, station_seed)

    t1 = "2026-08-20T00:01:00.000Z"
    auth_payload = {
        "agent_id": AGENT_CORE,
        "key_id": AGENT_KEY_ID,
        "verification_method": AGENT_METHOD,
        "public_key": {
            "kty": "OKP",
            "kid": AGENT_METHOD,
            "algorithm": "Ed25519",
            "key": runtime_pub_b64,
        },
        "accountable_principal_id": CONTROLLER_CORE,
        "agent_key_scope": {
            "actions": ["ak.self.account.read.viewer.v1", "ak.self.committed_event.read.scan.v1"],
            "resources": [{"kind": "realm", "realm_id": pcr_realm_id}],
            "constraints": [],
        },
        "audience": [STATION_CORE],
        "issued_at": t1,
        "expected_control_commit_id": commit_0["commit_id"],
    }
    auth_unsigned = {
        "kind": "ak.agent.key.authorize",
        "scope_ref": {"kind": "realm", "realm_id": pcr_realm_id},
        "actor_id": agent_actor,
        "executed_by": controller_actor,
        "authorization_ref": genesis_event_id,
        "created_at": t1,
        "payload": auth_payload,
    }
    auth_event = sign_event(auth_unsigned, controller_seed, CONTROLLER_METHOD, t1)
    commit_1 = sign_commit(
        pcr_stream_ref, 1, commit_0["commit_id"], auth_event["event_id"], genesis_event_id, t1, station_seed
    )

    t2 = "2026-08-20T00:02:00.000Z"
    pause_unsigned = {
        "kind": "ak.self.agent.pause",
        "scope_ref": {"kind": "realm", "realm_id": pcr_realm_id},
        "actor_id": agent_actor,
        "executed_by": controller_actor,
        "authorization_ref": genesis_event_id,
        "created_at": t2,
        "payload": {
            "transition": "pause",
            "expected_status": "active",
            "status_changed_at": t2,
            "reason": "maintenance",
        },
    }
    pause_event = sign_event(pause_unsigned, controller_seed, CONTROLLER_METHOD, t2)
    commit_2 = sign_commit(
        pcr_stream_ref, 2, commit_1["commit_id"], pause_event["event_id"], genesis_event_id, t2, station_seed
    )

    t3 = "2026-08-20T00:03:00.000Z"
    resume_unsigned = {
        "kind": "ak.self.agent.resume",
        "scope_ref": {"kind": "realm", "realm_id": pcr_realm_id},
        "actor_id": agent_actor,
        "executed_by": controller_actor,
        "authorization_ref": genesis_event_id,
        "created_at": t3,
        "payload": {
            "transition": "resume",
            "expected_status": "paused",
            "status_changed_at": t3,
        },
    }
    resume_event = sign_event(resume_unsigned, controller_seed, CONTROLLER_METHOD, t3)
    commit_3 = sign_commit(
        pcr_stream_ref, 3, commit_2["commit_id"], resume_event["event_id"], genesis_event_id, t3, station_seed
    )

    authorization = {
        "agent_id": AGENT_CORE,
        "agent_key_id": AGENT_KEY_ID,
        "verification_method": AGENT_METHOD,
        "public_key": {
            "kty": "OKP",
            "kid": AGENT_METHOD,
            "algorithm": "Ed25519",
            "key": runtime_pub_b64,
        },
        "public_key_digest": runtime_pub_digest,
        "controller_principal_id": CONTROLLER_CORE,
        "accepted_commit_id": commit_1["commit_id"],
        "accepted_at": t1,
        "issued_at": t1,
    }
    key_state_witness = {
        "commit_id": commit_1["commit_id"],
        "current_state": {
            "selector": {
                "kind": "agent_key",
                "agent_id": AGENT_CORE,
                "agent_key_id": AGENT_KEY_ID,
            },
            "source_stream_ref": pcr_stream_ref,
            "revision": {
                "commit_id": commit_1["commit_id"],
                "stream_position": 1,
            },
            "value": {
                "authorizations": [
                    {
                        "tag_id": f"{auth_event['event_id']}:0",
                        "value": auth_payload,
                    }
                ]
            },
        },
    }

    service_res = _find_service_resolution(json.loads(DETACHED_FIXTURE.read_text(encoding="utf-8")))
    assert service_res is not None
    authority_bundle = {
        "realm_id": pcr_realm_id,
        "signer_histories": [service_res],
    }

    controller_signer_ref = "ak:signer_evidence:sha256:" + hashlib.sha256(
        jcs({"kind": "account_device", "method": CONTROLLER_METHOD})
    ).hexdigest()

    def make_bindings(events_and_commits: list[tuple[dict, dict]]) -> list[dict]:
        rows = [
            {
                "event_ref": ev["event_id"],
                "accepted_commit_id": cm["commit_id"],
                "signer_resolution_evidence_ref": controller_signer_ref,
            }
            for ev, cm in events_and_commits
        ]
        rows.sort(key=lambda r: r["event_ref"].encode("utf-8"))
        return rows

    genesis_state = {
        "authority_id": STATION_CORE,
        "agent_id": AGENT_CORE,
        "source_commit_id": commit_1["commit_id"],
        "pcr_genesis_event": genesis_event,
        "key_authorization_event": auth_event,
        "authorization": authorization,
        "key_state_witness": key_state_witness,
        "agent_lifecycle_witness": {
            "commit_id": commit_0["commit_id"],
            "current_state": {
                "selector": {"kind": "agent_status", "agent_id": AGENT_CORE},
                "source_stream_ref": pcr_stream_ref,
                "revision": {"commit_id": commit_0["commit_id"], "stream_position": 0},
                "value": "active",
            },
            "provenance": {"kind": "genesis", "realm_create_event_id": genesis_event_id},
        },
        "commits": [commit_0, commit_1],
        "authority_bundle": authority_bundle,
        "signer_dependencies": [],
        "producer_bindings": make_bindings([(genesis_event, commit_0), (auth_event, commit_1)]),
    }
    genesis_evidence = sign_state_attestation(
        genesis_state, station_seed, "2026-08-20T00:01:30.000Z", "2026-08-20T00:06:30.000Z"
    )

    resume_state = {
        "authority_id": STATION_CORE,
        "agent_id": AGENT_CORE,
        "source_commit_id": commit_3["commit_id"],
        "pcr_genesis_event": genesis_event,
        "key_authorization_event": auth_event,
        "authorization": authorization,
        "key_state_witness": key_state_witness,
        "agent_lifecycle_witness": {
            "commit_id": commit_3["commit_id"],
            "current_state": {
                "selector": {"kind": "agent_status", "agent_id": AGENT_CORE},
                "source_stream_ref": pcr_stream_ref,
                "revision": {"commit_id": commit_3["commit_id"], "stream_position": 3},
                "value": "active",
            },
            "accepted_status_event": resume_event,
            "provenance": {"kind": "resume", "resume_event_id": resume_event["event_id"]},
        },
        "commits": [commit_0, commit_1, commit_2, commit_3],
        "authority_bundle": authority_bundle,
        "signer_dependencies": [],
        "producer_bindings": make_bindings(
            [(genesis_event, commit_0), (auth_event, commit_1), (resume_event, commit_3)]
        ),
    }
    resume_evidence = sign_state_attestation(
        resume_state, station_seed, "2026-08-20T00:03:30.000Z", "2026-08-20T00:08:30.000Z"
    )

    historical_case = {
        "name": "historical_materialization_accept",
        "vector_id": "ak.vector.agent.historical_evidence_materialization.v1",
        "verification_mode": "historical_event",
        "target_event_id": auth_event["event_id"],
        "verifier_now": "2026-12-15T00:00:00.000Z",
        "evidence": resume_evidence,
        "expected": {
            "accepted": True,
            "state_digest": resume_evidence["state_digest"],
            "replay_same_root": "idempotent_noop",
            "replay_conflicting_root": "conflict_rejected",
        },
    }

    genesis_with_status_event = copy.deepcopy(genesis_evidence)
    genesis_with_status_event["state"]["agent_lifecycle_witness"]["accepted_status_event"] = genesis_event

    resume_missing_status_event = copy.deepcopy(resume_evidence)
    del resume_missing_status_event["state"]["agent_lifecycle_witness"]["accepted_status_event"]

    witness_with_commit = copy.deepcopy(genesis_evidence)
    witness_with_commit["state"]["key_state_witness"]["commit"] = commit_1

    state_with_lineages = copy.deepcopy(genesis_evidence)
    state_with_lineages["state"]["commit_lineages"] = [
        {"witness_commit_id": commit_1["commit_id"], "predecessor_commit_ids": [commit_1["commit_id"]]}
    ]

    bundle_with_genesis_dup = copy.deepcopy(genesis_evidence)
    bundle_with_genesis_dup["state"]["authority_bundle"]["genesis_event"] = genesis_event
    bundle_with_genesis_dup["state"]["authority_bundle"]["genesis_commit"] = commit_0

    historical_compact = copy.deepcopy(resume_evidence)
    del historical_compact["state"]

    tampered_digest = copy.deepcopy(genesis_evidence)
    tampered_digest["state"]["source_commit_id"] = commit_0["commit_id"]

    return {
        "runner": {
            "kind": "named_suite",
            "entrypoint": "ak.suite.agent.authority_evidence.v1",
        },
        "covers_vectors": [
            "ak.vector.agent.signer_evidence_binding.v1",
            "ak.vector.agent.historical_evidence_materialization.v1",
        ],
        "generated_by": "tools/generators/regenerate_agent_authority_evidence_fixture.py",
        "station_test_key": {
            "kid": STATION_METHOD,
            "private_key_seed": b64u(station_seed),
            "public_key": pub_b64u(station_seed),
            "algorithm": "Ed25519",
        },
        "controller_test_key": {
            "kid": CONTROLLER_METHOD,
            "private_key_seed": b64u(controller_seed),
            "public_key": pub_b64u(controller_seed),
            "algorithm": "Ed25519",
        },
        "cases": [
            {
                "name": "genesis_lifecycle_accept",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": genesis_evidence,
                "expected": {"accepted": True, "derived_lifecycle_commit_position": 0},
            },
            {
                "name": "pause_resume_lifecycle_accept",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": resume_evidence,
                "expected": {"accepted": True, "derived_lifecycle_commit_position": 3},
            },
            historical_case,
        ],
        "negative_cases": [
            {
                "name": "genesis_with_accepted_status_event_rejected",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": genesis_with_status_event,
                "expected": "schema_violation",
            },
            {
                "name": "non_genesis_missing_accepted_status_event_rejected",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": resume_missing_status_event,
                "expected": "schema_violation",
            },
            {
                "name": "witness_embedded_commit_rejected",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": witness_with_commit,
                "expected": "schema_violation",
            },
            {
                "name": "state_commit_lineages_rejected",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": state_with_lineages,
                "expected": "schema_violation",
            },
            {
                "name": "bundle_genesis_duplicate_rejected",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": bundle_with_genesis_dup,
                "expected": "schema_violation",
            },
            {
                "name": "historical_compact_omission_rejected",
                "vector_id": "ak.vector.agent.historical_evidence_materialization.v1",
                "verification_mode": "historical_event",
                "evidence": historical_compact,
                "expected": "historical_full_state_required",
            },
            {
                "name": "tampered_state_digest_rejected",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": tampered_digest,
                "expected": "state_digest_mismatch",
            },
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    expected = json.dumps(build_fixture(), ensure_ascii=False, indent=2) + "\n"
    if args.check:
        if not FIXTURE.exists() or FIXTURE.read_text(encoding="utf-8") != expected:
            raise SystemExit("agent-authority-evidence-fixture.json is stale")
        print("agent-authority-evidence-fixture.json: deterministic regeneration verified")
        return 0
    FIXTURE.write_text(expected, encoding="utf-8", newline="\n")
    print(f"wrote {FIXTURE.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
