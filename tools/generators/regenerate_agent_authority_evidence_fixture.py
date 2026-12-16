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
import base64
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

from tools.artifact_lint.fixtures import base58btc_encode  # noqa: E402
from tools.generators.regenerate_crypto_signature_fixture import b64u, refresh_jws_input  # noqa: E402
from tools.generators.regenerate_detached_object_signature_kat import KEY_A_SEED, KEY_B_SEED, jcs  # noqa: E402

FIXTURE = ROOT / "spec/v1/artifacts/fixtures/agent-authority-evidence-fixture.json"
# Frozen public WebVH inception, reproducible with the identity SDK's
# ChaCha20Rng [74;32] Station fixture. The SDK test replays this exact history.
HISTORY = Path(__file__).parent / "lib/agent-station-history.json"
STATION_RESOLUTION = json.loads(HISTORY.read_text(encoding="utf-8"))
STATION_CORE = STATION_RESOLUTION["service_id"]
STATION_METHOD = STATION_RESOLUTION["normalized_did_document"]["verification_methods"][0]["verification_method"]
STATION_SEED = base64.urlsafe_b64decode("0kQ0MebVxUospKvea9igT2z1oEcqFiQ6LOsxXWRiTmk=")
CONTROLLER_CORE = "ak:did_core:webvh:z6mkfixture"
CONTROLLER_DID = "did:webvh:z6mkfixture:alice.example"
CONTROLLER_DEVICE_ID = "ak:device:019a0000-0000-7000-8000-0000000000aa"
CONTROLLER_METHOD = f"{CONTROLLER_DID}#{CONTROLLER_DEVICE_ID}"
# Independent, published conformance keys for birth, runtime, controller and Station.
BIRTH_KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"arkret 0215 birth fixture").digest())
BIRTH_PUBLIC = BIRTH_KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
BIRTH_MULTIBASE = "z" + base58btc_encode(bytes((0xed, 1)) + BIRTH_PUBLIC)
AGENT_CORE = "ak:did_core:key:" + BIRTH_MULTIBASE
AGENT_DID = "did:key:" + BIRTH_MULTIBASE
BIRTH_DOMAIN = "ak.agent.birth_anchor_binding.v1"
AGENT_KEY_ID = "runtime-key"
AGENT_METHOD = f"{AGENT_DID}#{AGENT_KEY_ID}"
AGENT_RUNTIME_SEED = KEY_A_SEED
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
        "actor_id": unsigned_without_id["actor_id"],
        "event_digest": event_digest,
        "verification_method": verification_method,
        "created_at": created_at,
    }
    proof = {
        "verification_method": verification_method,
        "created_at": created_at,
        "signature": sign_detached_jws(seed, jcs(binding)).split("..", 1)[1],
    }
    event = copy.deepcopy(unsigned_without_id)
    event["event_id"] = event_id
    event["producer_proof"] = proof
    return event


def sign_commit(
    stream_ref: dict,
    position: int,
    previous_commit_id: str | None,
    event_id: str,
    authority_ref: str,
    committed_at: str,
    station_seed: bytes,
) -> dict:
    core = {
        "stream_ref": stream_ref,
        "stream_position": position,
        "previous_commit_id": previous_commit_id,
        "event_id": event_id,
        "governance_generation": "0",
        "authority_ref": authority_ref,
        "committed_at": committed_at,
    }
    commit_id = make_commit_id(core)
    signed_digest = sha256_jcs(core)
    sig_envelope = {
        "context": "ak.stream_commit_signature.v1",
        "signature_algorithm": "Ed25519",
        "verification_method": STATION_METHOD,
        "signed_digest": signed_digest,
        "created_at": committed_at,
    }
    sig_input = b"ak.stream_commit_signature.v1\n" + jcs(sig_envelope)
    sig_obj = {
        "verification_method": STATION_METHOD,
        "created_at": committed_at,
        "signature": b64u(Ed25519PrivateKey.from_private_bytes(station_seed).sign(sig_input)),
    }
    return dict(core, commit_id=commit_id, signature=sig_obj)


def sign_state_attestation(state: dict, station_seed: bytes, issued_at: str, expires_at: str) -> dict:
    state_digest = sha256_jcs(state)
    att = {
        "authority_id": STATION_CORE,
        "verification_method": STATION_METHOD,
        "state_digest": state_digest,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "proof": {"jws": ""},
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


def controller_evidence() -> dict:
    from tools.artifact_lint.fixtures import base58btc_encode
    raw = Ed25519PrivateKey.from_private_bytes(KEY_B_SEED).public_key().public_bytes_raw()
    at = "2026-09-24T00:00:10.000Z"
    core = {
        "account_id": {"principal_id": CONTROLLER_CORE, "station_id": STATION_CORE},
        "device_id": CONTROLLER_DEVICE_ID,
        "device_signing_key_did": "did:key:z" + base58btc_encode(b"\xed\x01" + raw),
        "hpke_key": "z" + base58btc_encode(b"\xec\x01" + hashlib.sha256(b"hpke-test").digest()),
        "device_authorize_event_id": "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e",
        "authorized_device_generation": 1,
        "device_status": "active",
        "authorization_window": {"not_before": "2026-09-24T00:00:00.000Z", "expires_at": None},
        "attested_at": at,
        "expires_at": "2026-09-24T00:05:10.000Z",
    }
    core["endpoint_auth_bundle_id"] = "ak:endpoint_bundle:" + sha256_jcs({"fixture_endpoint": CONTROLLER_DEVICE_ID})
    binding = {k: v for k, v in core.items() if k not in ("authorization_window", "endpoint_auth_bundle_id")}
    binding.update(context="ak.device_projection_attestation_proof.v1",
                   payload_digest=sha256_jcs({"attestation": core}),
                   verification_method=STATION_METHOD, created_at=at)
    proof = {"verification_method": STATION_METHOD, "created_at": at,
             "jws": sign_detached_jws(STATION_SEED, jcs(binding))}
    return {"device_projection_attestation": {"attestation": core, "proof": proof},
            "service_resolution": STATION_RESOLUTION}


def signed_producer(evidence: dict) -> dict:
    issued = evidence["attestation"]["issued_at"]
    state = evidence["state"]
    authorization = state["authorization"]
    method = authorization["verification_method"]
    gate = {
        "schema": "ak.schema.controller_account_gate_attestation.v1",
        "principal_id": CONTROLLER_CORE,
        "eligibility": "active", "status": "active",
        "basis": {"kind": "account_binding_default", "binding_version": 1,
                  "binding_receipt_digest": sha256_jcs({"controller": CONTROLLER_CORE, "station": STATION_CORE})},
        "authority_id": STATION_CORE, "verification_method": STATION_METHOD,
        "issued_at": issued, "expires_at": evidence["attestation"]["expires_at"],
        "proof": {},
    }
    gate["basis_digest"] = sha256_jcs({"principal_id": CONTROLLER_CORE, "accepted_id": STATION_CORE,
                                       "status": gate["status"], "basis": gate["basis"]})
    gate["proof"]["jws"] = sign_detached_jws(STATION_SEED, b"ak.controller_account_gate.v1\n" + jcs(gate))
    signer = {
        "signer_kind": "agent", "subject_id": AGENT_CORE, "verification_method": method,
        "public_key_jwk": {"kty": "OKP", "crv": "Ed25519", "x": authorization["public_key"]["key"]},
        "authority_commit_id": state["source_commit_id"], "resolved_at": issued,
    }
    event = sign_event({
        "kind": "ak.message.create",
        "scope_ref": state["commits"][0]["stream_ref"],
        "actor_id": state["key_authorization_event"]["actor_id"],
        "created_at": issued,
        "payload": {"body": "Agent producer proof conformance"},
    }, AGENT_RUNTIME_SEED, method, issued)
    return {"producer_event": event, "authenticated_signer_evidence": signer,
            "controller_account_gate_attestation": gate, "accepted_at": issued,
            "target_event_id": event["event_id"]}


def birth_context(genesis: dict) -> dict:
    actor = genesis["actor_id"]["account_id"]
    return {"agent_id": actor["principal_id"], "controller_account_id": genesis["executed_by"]["account_id"],
            "station_id": actor["station_id"], "genesis_salt": genesis["payload"]["object"]["genesis_salt"]}


def birth_bytes(context: dict, digest: str) -> bytes:
    return (BIRTH_DOMAIN + "\n").encode() + jcs(dict(context, signature_algorithm="Ed25519", requested_scope_digest=digest))


def sign_birth(genesis: dict, digest: str) -> dict:
    signature = BIRTH_KEY.sign(birth_bytes(birth_context(genesis), digest))
    return {"signature_algorithm": "Ed25519", "requested_scope_digest": digest, "signature": b64u(signature)}


def birth_kat(fixture: dict) -> dict:
    genesis = fixture["cases"][0]["evidence"]["state"]["pcr_genesis_event"]
    context = birth_context(genesis)
    proof = genesis["payload"]["birth_anchor_assertion"]
    message = birth_bytes(context, proof["requested_scope_digest"])
    return {"context": context, "input_sha256": hashlib.sha256(message).hexdigest(),
            "public_key_hex": BIRTH_PUBLIC.hex(), "signature_hex": BIRTH_KEY.sign(message).hex(),
            "reject": ["bit_flip", "domain_swap", "wrong_key"] + ["missing:" + k for k in context],
            "source_carrier": "fixtures/agent-authority-evidence-fixture.json#/cases/0/evidence/state/pcr_genesis_event/payload/birth_anchor_assertion"}


def build_states(key_id: str) -> dict:
    method = f"{AGENT_DID}#{key_id}"
    station_seed = STATION_SEED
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

    head = "sha256:" + hashlib.sha256(AGENT_DID.encode()).hexdigest()
    pcr_initial_res = {"did": AGENT_DID, "method_history_head": head,
                       "version_id": "synthetic-did-" + head}
    t0 = "2026-09-24T00:00:20.000Z"
    genesis_payload = {
        "object": {
            "schema": "ak.schema.realm_genesis.v1",
            "purpose": "agent_control",
            "genesis_salt": GENESIS_SALT,
            "trust_domain": "ak:trust_domain:station.example",
            "security_class": "high_assurance",
            "governance_station_id": STATION_CORE,
            "initial_join_rule": "closed",
            "initial_history_access": "since_join",
            "initial_encryption_backup_policy": "ak.encryption_backup.epoch_content_roots.v1",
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
    # The private request is deliberately absent from the portable evidence.
    # The later authorization adds message creation and has a different scope.
    initial_scope = {"actions": ["ak.event.read"], "resources": [
        {"kind": "operation", "operation": "ak.self.committed_event.stream.subscribe.v1"}]}
    initial = sha256_jcs({"agent_id": AGENT_CORE, "controller_principal_id": CONTROLLER_CORE,
                          "kind": "ak.agent.requested_scope_commitment.v1", "requested_scope": initial_scope})
    genesis_payload["birth_anchor_assertion"] = sign_birth(genesis_unsigned, initial)
    genesis_event = sign_event(genesis_unsigned, controller_seed, CONTROLLER_METHOD, t0)
    genesis_event_id = genesis_event["event_id"]
    pcr_realm_id = "ak:realm:" + genesis_event_id.split("ak:event:")[1]
    pcr_stream_ref = {"kind": "realm", "realm_id": pcr_realm_id}

    commit_0 = sign_commit(pcr_stream_ref, 0, None, genesis_event_id, genesis_event_id, t0, station_seed)

    t1 = "2026-09-24T00:00:30.000Z"
    auth_payload = {
        "agent_id": AGENT_CORE,
        "key_id": key_id,
        "verification_method": method,
        "public_key": {
            "kty": "OKP",
            "verification_method": method,
            "algorithm": "Ed25519",
            "key": runtime_pub_b64,
        },
        "accountable_principal_id": CONTROLLER_CORE,
        "agent_key_scope": {
            "actions": ["ak.event.read", "ak.message.create"],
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

    t2 = "2026-09-24T00:00:40.000Z"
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

    t3 = "2026-09-24T00:00:50.000Z"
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
        "agent_key_id": key_id,
        "verification_method": method,
        "public_key": {
            "kty": "OKP",
            "verification_method": method,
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
                "agent_key_id": key_id,
            },
            "revision": {
                "commit_id": commit_1["commit_id"],
                "stream_position": 1,
            },
            "value": {
                "authorizations": [
                    {
                        "tag_id": f"{auth_event['event_id']}:1",
                        "value": auth_payload,
                    }
                ]
            },
        },
    }

    authority_bundle = {"realm_id": pcr_realm_id, "signer_histories": [STATION_RESOLUTION]}
    device = controller_evidence()
    controller_signer_ref = "ak:signer_evidence:" + sha256_jcs(device)
    dependencies = [{"signer_resolution_evidence_id": controller_signer_ref,
                     "account_device_signer_evidence": device}]

    def make_bindings(events_and_commits: list[tuple[dict, dict]]) -> list[dict]:
        rows = [
            {
                "event_id": ev["event_id"],
                "accepted_commit_id": cm["commit_id"],
                "signer_resolution_evidence_id": controller_signer_ref,
            }
            for ev, cm in events_and_commits
        ]
        rows.sort(key=lambda r: r["event_id"].encode("utf-8"))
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
                "revision": {"commit_id": commit_0["commit_id"], "stream_position": 0},
                "value": "active",
            },
            "provenance": {"kind": "genesis", "realm_create_event_id": genesis_event_id},
        },
        "commits": [commit_0, commit_1],
        "authority_bundle": authority_bundle,
        "signer_dependencies": dependencies,
        "producer_bindings": make_bindings([(genesis_event, commit_0), (auth_event, commit_1)]),
    }
    genesis_evidence = sign_state_attestation(
        genesis_state, station_seed, "2026-09-24T00:00:35.000Z", "2026-09-24T00:03:35.000Z"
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
                "revision": {"commit_id": commit_3["commit_id"], "stream_position": 3},
                "value": "active",
            },
            "accepted_status_event": resume_event,
            "provenance": {"kind": "resume", "resume_event_id": resume_event["event_id"]},
        },
        "commits": [commit_0, commit_1, commit_2, commit_3],
        "authority_bundle": authority_bundle,
        "signer_dependencies": dependencies,
        "producer_bindings": make_bindings(
            [(genesis_event, commit_0), (auth_event, commit_1), (resume_event, commit_3)]
        ),
    }
    resume_evidence = sign_state_attestation(
        resume_state, station_seed, "2026-09-24T00:01:00.000Z", "2026-09-24T00:04:00.000Z"
    )

    def inactive(kind: str, value: str) -> dict:
        state = copy.deepcopy(resume_state)
        event = pause_event
        accepted = commit_2
        if kind == "deactivate":
            unsigned = copy.deepcopy(pause_unsigned)
            unsigned["kind"] = "ak.self.agent.deactivate"
            unsigned["payload"]["transition"] = kind
            event = sign_event(unsigned, controller_seed, CONTROLLER_METHOD, t2)
            accepted = sign_commit(pcr_stream_ref, 2, commit_1["commit_id"], event["event_id"],
                                   genesis_event_id, t2, station_seed)
        state["source_commit_id"] = accepted["commit_id"]
        state["commits"] = [commit_0, commit_1, accepted]
        witness = state["agent_lifecycle_witness"]
        witness.update(commit_id=accepted["commit_id"], accepted_status_event=event,
                       provenance={"kind": kind, kind + "_event_id": event["event_id"]})
        witness["current_state"].update(value=value, revision={
            "commit_id": accepted["commit_id"], "stream_position": 2})
        state["producer_bindings"] = make_bindings(
            [(genesis_event, commit_0), (auth_event, commit_1), (event, accepted)])
        return sign_state_attestation(state, station_seed, "2026-09-24T00:01:00.000Z", "2026-09-24T00:04:00.000Z")

    return {"genesis": genesis_evidence, "resume": resume_evidence,
            "pause": inactive("pause", "paused"), "deactivate": inactive("deactivate", "deactivated")}


def build_fixture() -> dict:
    states = build_states(AGENT_KEY_ID)
    genesis_evidence, resume_evidence = states["genesis"], states["resume"]
    genesis_event = genesis_evidence["state"]["pcr_genesis_event"]
    commit_0, commit_1 = genesis_evidence["state"]["commits"]
    station_seed, controller_seed = STATION_SEED, KEY_B_SEED

    def reseal(evidence: dict) -> dict:
        attestation = evidence["attestation"]
        return sign_state_attestation(evidence["state"], station_seed,
                                      attestation["issued_at"], attestation["expires_at"])

    def rejected(name: str, evidence: dict, reason: str) -> dict:
        return {"name": name, "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": reseal(evidence), "expected": reason, **signed_producer(evidence)}

    empty = copy.deepcopy(genesis_evidence)
    empty["state"]["signer_dependencies"] = []
    wrong = copy.deepcopy(genesis_evidence)
    wrong["state"]["producer_bindings"][0]["signer_resolution_evidence_id"] = (
        "ak:signer_evidence:sha256:" + "0" * 64)
    default_fragment = build_states(AGENT_DID.removeprefix("did:key:"))["genesis"]
    bad_event = copy.deepcopy(genesis_evidence)
    proof = bad_event["state"]["key_authorization_event"]["producer_proof"]
    proof["signature"] = genesis_event["producer_proof"]["signature"]

    historical_case = {
        "name": "historical_materialization_accept",
        "vector_id": "ak.vector.agent.historical_evidence_materialization.v1",
        "verification_mode": "historical_event",
        **signed_producer(resume_evidence),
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
        "runtime_test_key": {
            "kid": AGENT_METHOD,
            "private_key_seed": b64u(AGENT_RUNTIME_SEED),
            "public_key": pub_b64u(AGENT_RUNTIME_SEED),
            "algorithm": "Ed25519",
        },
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
        "birth_anchor_cases": [
            {"mutation": mutation, "expected": "accept" if mutation == "expanded_scope" else "reject"}
            for mutation in ("expanded_scope", "missing_digest", "altered_digest", "wrong_agent", "wrong_owner",
                             "wrong_station", "wrong_salt", "current_scope_substitution", "altered_signature")
        ],
        "cases": [
            {
                "name": "genesis_lifecycle_accept",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": genesis_evidence,
                **signed_producer(genesis_evidence),
                "expected": {"accepted": True, "derived_lifecycle_commit_position": 0},
            },
            {
                "name": "pause_resume_lifecycle_accept",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": resume_evidence,
                **signed_producer(resume_evidence),
                "expected": {"accepted": True, "derived_lifecycle_commit_position": 3},
            },
            historical_case,
        ],
        "negative_cases": [
            rejected("empty_controller_dependencies", empty, "missing_dependency"),
            rejected("wrong_controller_reference", wrong, "unbound_dependency"),
            rejected("default_birth_fragment", default_fragment, "invalid_runtime_method"),
            rejected("substituted_controller_proof", bad_event, "producer_signature_invalid"),
            rejected("paused_cannot_sign", states["pause"], "inactive"),
            rejected("deactivated_cannot_sign", states["deactivate"], "inactive"),
            {
                "name": "genesis_with_accepted_status_event_rejected",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": reseal(genesis_with_status_event),
                "expected": "schema_violation",
            },
            {
                "name": "non_genesis_missing_accepted_status_event_rejected",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": reseal(resume_missing_status_event),
                "expected": "schema_violation",
            },
            {
                "name": "witness_embedded_commit_rejected",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": reseal(witness_with_commit),
                "expected": "schema_violation",
            },
            {
                "name": "state_commit_lineages_rejected",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": reseal(state_with_lineages),
                "expected": "schema_violation",
            },
            {
                "name": "bundle_genesis_duplicate_rejected",
                "vector_id": "ak.vector.agent.signer_evidence_binding.v1",
                "evidence": reseal(bundle_with_genesis_dup),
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
    fixture = build_fixture()
    signatures = FIXTURE.with_name("crypto-signature-fixture.json")
    crypto = json.loads(signatures.read_text(encoding="utf-8"))
    crypto["transcript_kats"][BIRTH_DOMAIN] = birth_kat(fixture)
    # Both registered KATs use content-addressed projections of this same evidence.
    from tools.generators.lib.transcript import pointer, preimage
    registry = json.loads((FIXTURE.parent.parent / "registry/proof-context-registry.json").read_text(encoding="utf-8"))
    for row in registry["domain_separations"]:
        if row["domain"] not in {"ak.agent_authority_state_evidence.v1", "ak.stream_commit_signature.v1"}:
            continue
        kat = crypto["transcript_kats"][row["domain"]]
        carrier = pointer(fixture, kat["source_carrier"].split("#")[1])
        message = preimage(row["transcript_descriptor"], carrier, kat["context"])
        station_key = Ed25519PrivateKey.from_private_bytes(STATION_SEED)
        kat.update(input_sha256=hashlib.sha256(message).hexdigest(),
                   public_key_hex=station_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
                   signature_hex=station_key.sign(message).hex())
    rendered = json.dumps(crypto, ensure_ascii=False, indent=2) + "\n"
    if signatures.read_text(encoding="utf-8") != rendered:
        if args.check:
            raise SystemExit("crypto-signature-fixture.json Agent birth KAT is stale")
        signatures.write_text(rendered, encoding="utf-8", newline="\n")
    expected = json.dumps(fixture, ensure_ascii=False, indent=2) + "\n"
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
