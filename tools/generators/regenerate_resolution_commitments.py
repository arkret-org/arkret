#!/usr/bin/env python3
"""Regenerate adapter-derived fixture resolution commitments and their evidence."""

from __future__ import annotations

import base64
import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.generators.regenerate_agent_authority_evidence_fixture import BIRTH_MULTIBASE, sign_birth, sign_detached_jws, KEY_B_SEED

ARTIFACTS = ROOT / "spec/v1/artifacts"
FIXTURES = ARTIFACTS / "fixtures"
REGISTRY = ROOT / "tools/data/registries/resolution-commitment-pointer-registry.json"
OUTPUT = FIXTURES / "resolution-commitment-fixture.json"
PCR = FIXTURES / "pcr-genesis-fixture.json"
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def b58(payload: bytes) -> str:
    number = int.from_bytes(payload, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = ALPHABET[remainder] + encoded
    return "1" * (len(payload) - len(payload.lstrip(b"\x00"))) + encoded


def multihash(payload: bytes) -> str:
    return b58(b"\x12\x20" + hashlib.sha256(payload).digest())


def replace(value: Any, old: str, new: str) -> Any:
    if isinstance(value, str):
        return value.replace(old, new)
    if isinstance(value, list):
        return [replace(item, old, new) for item in value]
    if isinstance(value, dict):
        return {key: replace(item, old, new) for key, item in value.items()}
    return value


def substitute_scid(value: Any, scid: str) -> Any:
    return replace(value, "{SCID}", scid)


def build_vector(evidence_id: str, host: str, version_time: str) -> dict[str, Any]:
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    public = key.public_key().public_bytes_raw()
    multikey = "z" + b58(b"\xed\x01" + public)
    # Commit a distinct future key, never the already active controller key.
    future_seed = hashlib.sha256(SEED + host.encode("utf-8")).digest()
    future_public = Ed25519PrivateKey.from_private_bytes(future_seed).public_key().public_bytes_raw()
    future_multikey = "z" + b58(b"\xed\x01" + future_public)
    preliminary = {
        "versionId": "{SCID}",
        "versionTime": version_time,
        "parameters": {
            "method": "did:webvh:1.0",
            "scid": "{SCID}",
            "updateKeys": [multikey],
            "nextKeyHashes": [multihash(future_multikey.encode("utf-8"))],
        },
        "state": {
            "id": f"did:webvh:{{SCID}}:{host}",
            "verificationMethod": [
                {
                    "id": f"did:webvh:{{SCID}}:{host}#update-key-1",
                    "controller": f"did:webvh:{{SCID}}:{host}",
                    "type": "Multikey",
                    "publicKeyMultibase": multikey,
                }
            ],
        },
    }
    scid = multihash(canonical(preliminary).encode("utf-8"))
    entry = substitute_scid(preliminary, scid)
    entry_hash_input = dict(entry)
    entry_hash_input["versionId"] = scid
    version_id = "1-" + multihash(canonical(entry_hash_input).encode("utf-8"))
    entry["versionId"] = version_id
    proof = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": f"did:key:{multikey}#{multikey}",
        "proofPurpose": "assertionMethod",
    }
    # eddsa-jcs-2022 signs the proof configuration and the finalized log entry.
    signing_input = hashlib.sha256(canonical(proof).encode("utf-8")).digest() + hashlib.sha256(
        canonical(entry).encode("utf-8")
    ).digest()
    proof["proofValue"] = "z" + b58(key.sign(signing_input))
    entry["proof"] = [proof]
    did = entry["state"]["id"]
    return {
        "evidence_id": evidence_id,
        "adapter_version": "did:webvh:1.0",
        "preliminary_entry": preliminary,
        "verified_entry": entry,
        "commitment": {
            "did": did,
            "method_history_head": "sha256:" + hashlib.sha256(canonical(entry).encode("utf-8")).hexdigest(),
            "version_id": version_id,
        },
        "projected_core_id": "ak:did_core:webvh:" + scid,
    }


def human_vector() -> dict[str, Any]:
    pcr = json.loads(PCR.read_text(encoding="utf-8"))
    evidence = pcr["principal_registration_anchor_evidence"]
    entry = evidence["anchor"]["log_entries"][-1]
    did = entry["state"]["id"]
    commitment = {
        "did": did,
        "method_history_head": "sha256:" + hashlib.sha256(canonical(entry).encode("utf-8")).hexdigest(),
        "version_id": entry["versionId"],
    }
    return {
        "evidence_id": "human_pcr",
        "adapter_version": "did:webvh:1.0",
        "verified_entry": entry,
        "commitment": commitment,
        "projected_core_id": "ak:did_core:webvh:" + did.split(":", 3)[2],
        "external_scid_derivation_ref": "pcr-genesis-fixture.json#/principal_registration_anchor_evidence/scid_derivation",
    }


def native_vector(evidence_id: str, entry_index: int) -> dict[str, Any]:
    from tools.generators.lib.realm_actor_contract import verify_native_recovery
    source = "realm-actor-content-backup-fixture.json#/native_history"
    document = json.loads((FIXTURES / source.split("#")[0]).read_text(encoding="utf-8"))
    history = document["native_history"]
    verify_native_recovery(history)
    entry = history["log_entries"][entry_index]
    did = entry["state"]["id"]
    return {"evidence_id": evidence_id, "adapter_version": "did:webvh:1.0",
            "native_history_ref": source, "native_entry_index": entry_index,
            "verified_entry": entry,
            "commitment": {"did": did, "method_history_head": "sha256:" + hashlib.sha256(canonical(entry).encode("utf-8")).hexdigest(),
                           "version_id": entry["versionId"]},
            "projected_core_id": "ak:did_core:webvh:" + did.split(":", 3)[2]}


def resolve(document: Any, pointer: str) -> Any:
    node = document
    for raw in pointer.strip("/").split("/") if pointer else []:
        token = raw.replace("~1", "/").replace("~0", "~")
        node = node[int(token)] if isinstance(node, list) else node[token]
    return node


def assign(document: Any, pointer: str, value: Any) -> None:
    parts = pointer.strip("/").split("/")
    parent = resolve(document, "/".join(parts[:-1]))
    token = parts[-1].replace("~1", "/").replace("~0", "~")
    if isinstance(parent, list):
        parent[int(token)] = value
    else:
        parent[token] = value


def apply_pointer(document: Any, pointer: str, value: Any) -> None:
    if "::" not in pointer:
        assign(document, pointer, value)
        return
    outer, inner = pointer.split("::", 1)
    embedded = json.loads(resolve(document, outer))
    assign(embedded, inner, value)
    assign(document, outer, canonical(embedded))


def recalc_event_case(case: dict[str, Any]) -> None:
    preimage = case["digest_preimage_canonical_bytes_utf8"]
    digest = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
    case["event_digest"] = "sha256:" + digest
    body = bytes((case["suite_wire_code"],)) + bytes.fromhex(digest)
    token = base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii")
    case["event_id_bytes_hex"] = body.hex()
    case["derived_event_id"] = "ak:event:" + token
    if "derived_realm_id" in case:
        case["derived_realm_id"] = "ak:realm:" + token


def agent_vector() -> dict[str, Any]:
    # Identity DID §6: did:key has a synthetic position and no version log.
    multikey = BIRTH_MULTIBASE
    did = "did:key:" + multikey
    digest = hashlib.sha256(did.encode("utf-8")).hexdigest()
    return {
        "evidence_id": "agent_inception", "adapter_version": "did:key:1",
        "commitment": {"did": did, "method_history_head": "sha256:" + digest,
                       "version_id": "synthetic-did-sha256:" + digest},
        "projected_core_id": "ak:did_core:key:" + multikey,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rows = json.loads(REGISTRY.read_text(encoding="utf-8"))["pointers"]
    vectors = {
        row["evidence_id"]: row
        for row in [
            human_vector(),
            agent_vector(),
            build_vector("calendar_service", "server-alpha.example", "2026-09-19T10:20:00Z"),
            build_vector("schema_service", "alice.example.net", "2026-09-19T10:30:00Z"),
            build_vector("websocket_service", "server.example", "2026-09-19T10:40:00Z"),
            native_vector("native_realm_actor_inception", 0),
            native_vector("native_realm_actor_manager_transition", 2),
        ]
    }
    documents = {
        name: json.loads((FIXTURES / name).read_text(encoding="utf-8"))
        for name in sorted({row["fixture"] for row in rows})
    }
    native_sources = {"realm-actor-signature-kat-fixture.json", "realm-actor-content-backup-fixture.json",
                      "agent-authority-evidence-fixture.json"}
    for row in rows:
        commitment = vectors[row["evidence_id"]]["commitment"]
        if row["fixture"] in native_sources:
            if resolve(documents[row["fixture"]], row["pointer"]) != commitment:
                raise ValueError("signed native fixture differs from its actual native DID evidence; regenerate its owning fixture")
        else:
            apply_pointer(documents[row["fixture"]], row["pointer"], commitment)

    agent = documents["agent-vectors-fixture.json"]
    outcome = agent["schema_validation_cases"][0]["instance"]
    old_agent_did = outcome["did"]
    old_agent_core = outcome["agent_id"]
    agent = replace(agent, old_agent_did, vectors["agent_inception"]["commitment"]["did"])
    agent = replace(agent, old_agent_core, vectors["agent_inception"]["projected_core_id"])
    for case in agent["schema_validation_cases"]:
        outcome = case["instance"]
        if "initial_resolution" in outcome:
            outcome["did"] = outcome["initial_resolution"]["did"]
            if "agent_account_id" in outcome:
                outcome["agent_account_id"]["principal_id"] = outcome["agent_id"]
    provision = next(case for case in agent["cases"] if case.get("name") == "agent_provision")
    requested = provision["requested_scope_commitment"]
    requested_preimage = {
        "agent_id": requested["agent_id"],
        "controller_principal_id": requested["controller_principal_id"],
        "kind": "ak.agent.requested_scope_commitment.v1",
        "requested_scope": requested["requested_scope"],
    }
    old_requested_digest = requested["expected_digest"]
    new_requested_digest = "sha256:" + hashlib.sha256(canonical(requested_preimage).encode("utf-8")).hexdigest()
    agent = replace(agent, old_requested_digest, new_requested_digest)
    # Runtime PoP is signed over the complete target including the Agent DID.
    # This fixed conformance seed is separate from the immutable birth key.
    claim = next(case for case in agent["cases"] if "claim" in case)
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    if key.public_key().public_bytes_raw() != base64.urlsafe_b64decode(claim["claim"]["public_key"]["key"] + "="):
        raise ValueError("runtime PoP conformance key changed")
    signed = key.sign(claim["canonical_transcript_json"].encode("utf-8"))
    agent = replace(agent, claim["claim"]["proof_of_possession"]["signature"],
                    base64.urlsafe_b64encode(signed).decode("ascii").rstrip("="))
    for case in agent["schema_validation_cases"]:
        if case["name"] == "runtime_claim_rejects_key_id":
            case["instance"]["public_key"]["verification_method"] = (
                vectors["agent_inception"]["commitment"]["did"] + "#" + BIRTH_MULTIBASE)
    disclosure = next(case["disclosure"] for case in agent["cases"] if case["name"] == "agent_requested_scope_privacy")
    unsigned = {k: v for k, v in disclosure.items() if k != "proofs"}
    proof, = disclosure["proofs"]
    payload_digest = "sha256:" + hashlib.sha256(canonical(unsigned).encode()).hexdigest()
    binding = {
        "context": "ak.agent_requested_scope_disclosure_proof.v1",
        **{k: disclosure[k] for k in ("agent_id", "controller_principal_id", "verifier_id", "audience", "challenge")},
        "payload_digest": payload_digest,
        **{k: proof[k] for k in ("verification_method", "created_at")},
    }
    disclosure["proofs"] = [{
        "verification_method": proof["verification_method"],
        "created_at": proof["created_at"],
        "jws": sign_detached_jws(KEY_B_SEED, canonical(binding).encode()),
    }]
    documents["agent-vectors-fixture.json"] = agent
    # Rebuild independently of the descriptor interpreter. This KAT refers to the
    # actual disclosure and locks its original JWS, not an unrelated raw signature.
    protected, _, signature = disclosure["proofs"][0]["jws"].split(".")
    message = protected.encode("ascii") + b"." + base64.urlsafe_b64encode(canonical(binding).encode()).rstrip(b"=")
    public = Ed25519PrivateKey.from_private_bytes(KEY_B_SEED).public_key()
    raw = base64.urlsafe_b64decode(signature + "==")
    public.verify(raw, message)
    filename = "crypto-signature-fixture.json"
    crypto = json.loads((FIXTURES / filename).read_text(encoding="utf-8"))
    index = next(i for i, case in enumerate(agent["cases"]) if case.get("disclosure") is disclosure)
    crypto["transcript_kats"][binding["context"]] = {
        "source_carrier": f"fixtures/agent-vectors-fixture.json#/cases/{index}/disclosure",
        "context": {},
        "input_sha256": hashlib.sha256(message).hexdigest(),
        "public_key_hex": public.public_bytes_raw().hex(),
        "signature_hex": raw.hex(),
        "reject": ["bit_flip", "domain_swap", "wrong_key"],
    }
    documents[filename] = crypto

    content = documents["content-bound-event-id-fixture.json"]
    by_name = {case.get("name"): case for case in content["cases"] if isinstance(case, dict)}
    first = by_name["agent_provision_forward_declaration_is_constructible"]
    first["digest_preimage_canonical_bytes_utf8"] = first["digest_preimage_canonical_bytes_utf8"].replace(
        old_agent_did, vectors["agent_inception"]["commitment"]["did"]
    ).replace(old_agent_core, vectors["agent_inception"]["projected_core_id"])
    genesis = json.loads(first["digest_preimage_canonical_bytes_utf8"])
    genesis["authorization_ref"] = "ak.authority.owned_agent_birth_anchor.v1"
    genesis["payload"]["birth_anchor_assertion"] = sign_birth(genesis, new_requested_digest)
    first["digest_preimage_canonical_bytes_utf8"] = canonical(genesis)
    recalc_event_case(first)
    second = by_name["agent_provision_declares_the_frozen_genesis_realm_id"]
    second["digest_preimage_canonical_bytes_utf8"] = second["digest_preimage_canonical_bytes_utf8"].replace(
        old_agent_did, vectors["agent_inception"]["commitment"]["did"]
    ).replace(old_agent_core, vectors["agent_inception"]["projected_core_id"])
    declaration = json.loads(second["digest_preimage_canonical_bytes_utf8"])
    declaration["payload"]["requested_scope_digest"] = new_requested_digest
    second["digest_preimage_canonical_bytes_utf8"] = canonical(declaration)
    old_declared = second["declared_principal_control_realm_id"]
    second["digest_preimage_canonical_bytes_utf8"] = second["digest_preimage_canonical_bytes_utf8"].replace(
        old_declared, first["derived_realm_id"]
    )
    second["declared_principal_control_realm_id"] = first["derived_realm_id"]
    recalc_event_case(second)
    agent = documents["agent-vectors-fixture.json"]
    for case in agent["schema_validation_cases"]:
        instance = case["instance"]
        if "agent_provision" in case["name"] and "principal_control_realm_id" in instance:
            instance["principal_control_realm_id"] = first["derived_realm_id"]
    by_case = {case["name"]: case for case in agent["cases"]}
    by_case["agent_provision"]["verified_birth_commitment"]["principal_control_realm_id"] = first["derived_realm_id"]
    link = by_case["agent_pcr_genesis_forward_declaration"]
    link["frozen_genesis"].update(derived_event_id=first["derived_event_id"], derived_realm_id=first["derived_realm_id"])
    link["declared_in_provision"].update(principal_control_realm_id=first["derived_realm_id"], derived_event_id=second["derived_event_id"])

    for filename, vector_id, container in (
        ("calendar-notification-fixture.json", "calendar_service", documents["calendar-notification-fixture.json"]["schema_validation_cases"][0]["instance"]),
        ("schema-validation-fixture.json", "schema_service", documents["schema-validation-fixture.json"]["schema_validation_cases"][0]["instance"]),
        ("websocket-binding-fixture.json", "websocket_service", documents["websocket-binding-fixture.json"]["bundle_closure_cases"][0]["instance"]),
    ):
        container["service_id"] = vectors[vector_id]["projected_core_id"]

    for case in documents["push-target-boundary-fixture.json"]["schema_validation_cases"]:
        instance = case["instance"]
        if instance.get("service_resolution") == vectors["schema_service"]["commitment"]:
            instance["service_id"] = vectors["schema_service"]["projected_core_id"]

    def publish(path: Path, document: Any) -> None:
        expected = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
        if args.check:
            if path.read_text(encoding="utf-8") != expected:
                raise ValueError(f"resolution commitment artifact drift: {path.relative_to(ROOT)}")
        elif path.read_text(encoding="utf-8") != expected:
            path.write_text(expected, encoding="utf-8", newline="\n")

    for name, document in documents.items():
        if name not in native_sources:
            publish(FIXTURES / name, document)
    output = {

        "generated_by": "tools/generators/regenerate_resolution_commitments.py",
        "description": "Adapter evidence for every fixture resolution commitment covered by tools/data/registries/resolution-commitment-pointer-registry.json.",
        "runner": {"kind": "known_answer_tests", "entrypoint": "ak.suite.identity.resolution_commitment.v1"},
        "vectors": list(vectors.values()),
    }
    publish(OUTPUT, output)


if __name__ == "__main__":
    main()
