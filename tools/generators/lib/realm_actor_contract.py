"""Executable Realm actor contract helpers; not a production implementation."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.generators.lib.native_proof import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[3]
ART = ROOT / "spec/v1/artifacts"
FAMILIES = ["realm_actor_state"]
CONTEXTS = ["ak.realm_actor_manager_acceptance_signature.v1", "ak.realm_actor_material_signature.v1"]


from tools.generators.lib.reference_json import jcs_bytes as canonical


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def token(kind, byte=1):
    return "ak:" + kind + ":" + b64(bytes([1]) + bytes([byte]) * 32)


def actor(byte=1):
    return {"kind": "realm", "realm_actor_id": {"realm_id": token("realm", byte), "bot_id": token("bot", byte)}}


def committed(byte=2, position=0):
    return {"event_id": token("event", byte), "commit_id": token("stream_commit", byte + 1), "stream_ref": {"kind": "realm_control", "realm_id": token("realm")}, "stream_position": position}


def revision(byte=3, position=0):
    return {"commit_id": token("stream_commit", byte), "stream_position": position}


FOUR_WIRE_OMITTED = {
    "ak.stream_commit_signature.v1": "commit_id",
    "ak.realm_authority_handoff_old_signature.v1": "handoff_id",
    "ak.realm_authority_handoff_new_acceptance_signature.v1": "handoff_id",
    "ak.realm_snapshot_signature.v1": "snapshot_id",
}


def sign(context, unsigned, seed, method, created_at):
    if context in FOUR_WIRE_OMITTED:
        id_field = FOUR_WIRE_OMITTED[context]
        unsigned = {k: v for k, v in unsigned.items() if k != id_field}
    envelope = {"context": context, "signature_algorithm": "Ed25519", "verification_method": method, "signed_digest": digest(unsigned), "created_at": created_at}
    message = (context + "\n").encode() + canonical(envelope)
    key = Ed25519PrivateKey.from_private_bytes(seed)
    wire = {"verification_method": method, "created_at": created_at}
    return {**wire, "signature": b64(key.sign(message))}, message, key.public_key().public_bytes_raw()


def verify(context, unsigned, signature, public_key):
    if context in FOUR_WIRE_OMITTED:
        id_field = FOUR_WIRE_OMITTED[context]
        unsigned = {k: v for k, v in unsigned.items() if k != id_field}
    expected_keys = {"verification_method", "created_at", "signature"}
    if set(signature) != expected_keys:
        return False
    try:
        raw = base64.urlsafe_b64decode(signature["signature"] + "==")
        if len(raw) != 64 or b64(raw) != signature["signature"]:
            return False
        envelope = {
            "context": context,
            "signature_algorithm": "Ed25519",
            "verification_method": signature["verification_method"],
            "signed_digest": digest(unsigned),
            "created_at": signature["created_at"],
        }
        Ed25519PublicKey.from_public_bytes(public_key).verify(raw, (context + "\n").encode() + canonical(envelope))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def signature_fixture():
    from tools.generators.lib.realm_actor_mls_contract import handoff_fixture

    event = next(x["input"] for x in json.loads((ART / "fixtures/event-acceptance-fixture.json").read_bytes())["event_cases"]
                 if x["input"]["kind"] == "ak.realm.actor.create")
    params = event["payload"]
    ref = committed()
    ref.update(stream_ref=event["scope_ref"], event_id=event["event_id"])
    realm = ref["stream_ref"]["realm_id"]
    bot = event["event_id"].replace("ak:event:", "ak:bot:")
    subject = {"kind": "realm", "realm_actor_id": {"realm_id": realm, "bot_id": bot}}
    acceptance = dict(expected_commit_id=ref["commit_id"], bot_id=bot,
                      new_service_id="ak:did_core:webvh:zAppletSuccessor", new_registration_event_id=token("event", 5),
                      next_control_generation="1", active_endpoint_keys=params["active_endpoint_keys"])
    state = {key: params[key] for key in ("applet_id", "service_id", "registration_ref", "active_endpoint_keys", "profile")}
    state.update(control_generation="0", owner_status="active", governance_status="active")
    selector = dict(kind="realm_actor_state", actor_id=subject)
    current = dict(selector=selector, revision=revision(), value=state)
    nonce = "B" * 22
    issued = "2026-11-08T00:00:00.000Z"
    request = dict(actor_id=subject, material_kind="current", selectors=[selector], request_nonce=nonce)
    material = dict(realm_id=realm, actor_id=subject, material_kind="current", request_digest=digest(request),
                    request_nonce=nonce, requester_actor_id=event["actor_id"], governance_generation="0",
                    authority_ref=token("event"), control_stream_head=dict(stream_ref=ref["stream_ref"], **revision()),
                    issued_at=issued, expires_at="2026-11-08T00:01:00.000Z",
                    material=dict(entries=[dict(status="present", current_state=current, source_ref=ref)]))
    cases = []
    refs = ["realm-actor.schema.json#/$defs/manager_acceptance_transcript",
            "realm-actor-material.schema.json#/$defs/realm_actor_material_signature_input"]
    for i, (context, host, schema_ref) in enumerate(zip(CONTEXTS, [acceptance, material], refs, strict=True)):
        seed = bytes([i + 3]) * 32
        method = ["did:webvh:zAppletSuccessor:next.example#key", "did:webvh:z6mkfixturegovernor:governor.example#fixture"][i]
        signature, message, pub = sign(context, host, seed, method, issued)
        cases.append({"case_id": context.replace(".", "_"), "context": context, "unsigned_schema_ref": "schemas/" + schema_ref,
                      "test_seed_hex": seed.hex(), "public_key_base64url": b64(pub), "unsigned_projection": host,
                      "canonical_hex": canonical(host).hex(), "signature_input_hex": message.hex(), "signature": signature})
    return {"runner": {"kind": "named_suite", "entrypoint": "ak.suite.realm_actor.contract.v1"},
            "covers_vectors": ["ak.vector.realm_actor.contract.v1"], "generated_by": "regenerate_realm_actor_fixture",
            "description": "Public test-only signing keys for successor acceptance and exact current material.",
            "cases": cases, "mls_claim_handoff": handoff_fixture()}


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58(raw):
    number, text = int.from_bytes(raw, "big"), ""
    while number:
        number, remainder = divmod(number, 58)
        text = B58[remainder] + text
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + text


def unbase58(text):
    number = 0
    for char in text:
        number = number * 58 + B58.index(char)
    return b"\0" * (len(text) - len(text.lstrip("1"))) + number.to_bytes((number.bit_length() + 7) // 8, "big")


def multihash(raw):
    return base58(b"\x12\x20" + hashlib.sha256(raw).digest())


def multikey(key):
    return "z" + base58(b"\xed\x01" + key.public_key().public_bytes_raw())


def native_sign(document, key, created):
    public = multikey(key)
    options = {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": created, "verificationMethod": f"did:key:{public}#{public}", "proofPurpose": "assertionMethod"}
    raw = hashlib.sha256(canonical(options)).digest() + hashlib.sha256(canonical(document)).digest()
    return {**options, "proofValue": "z" + base58(key.sign(raw))}


def native_verify(document, proof, public):
    options = {k: v for k, v in proof.items() if k != "proofValue"}
    if proof.get("type") != "DataIntegrityProof" or proof.get("cryptosuite") != "eddsa-jcs-2022" or proof.get("proofPurpose") != "assertionMethod" or proof.get("verificationMethod") != f"did:key:{public}#{public}":
        raise ValueError("invalid native proof authority")
    raw_key = unbase58(public[1:])
    if public[:1] != "z" or raw_key[:2] != b"\xed\x01" or len(raw_key) != 34 or proof["proofValue"][:1] != "z":
        raise ValueError("invalid multibase key or signature")
    data = hashlib.sha256(canonical(options)).digest() + hashlib.sha256(canonical(document)).digest()
    Ed25519PublicKey.from_public_bytes(raw_key[2:]).verify(unbase58(proof["proofValue"][1:]), data)


def native_recovery_fixture(*, relocate=False, portable=True, seed_offset=0, station_endpoint=None):
    """Construct a bounded native chain; public test seeds, no live resolver."""
    roots = [Ed25519PrivateKey.from_private_bytes(bytes([70 + seed_offset + i]) * 32) for i in range(5)]
    controls = [Ed25519PrivateKey.from_private_bytes(bytes([80 + seed_offset + i]) * 32) for i in range(3)]
    witness = Ed25519PrivateKey.from_private_bytes(bytes([90 + seed_offset]) * 32)
    placeholder = "did:webvh:{SCID}:applet.example:actors:bot"
    document = lambda did, i: {"@context": ["https://www.w3.org/ns/did/v1"], "id": did, "verificationMethod": [{"id": did + f"#control-{i}", "controller": did, "type": "Multikey", "publicKeyMultibase": multikey(controls[i])}], "authentication": [did + f"#control-{i}"]}
    if station_endpoint is not None:
        actor_document = document
        def document(did, i):
            value = actor_document(did, i)
            value["service"] = [{"id": did + "#arkret", "type": "ArkretService",
                "service_kind": "station", "serviceEndpoint": station_endpoint}]
            return value
    first = {"versionId": "{SCID}", "versionTime": "2026-10-20T00:00:00Z", "parameters": {"method": "did:webvh:1.0", "scid": "{SCID}", "portable": portable, "updateKeys": [multikey(roots[0])], "nextKeyHashes": [multihash(multikey(roots[1]).encode())], "witness": {"threshold": 1, "witnesses": [{"id": "did:key:" + multikey(witness)}]}}, "state": document(placeholder, 0)}
    scid = multihash(canonical(first))
    first = json.loads(json.dumps(first).replace("{SCID}", scid))
    did = placeholder.replace("{SCID}", scid)
    entries, witnesses = [], []
    previous = scid
    for i in range(4):
        entry = first if i == 0 else {"versionId": previous, "versionTime": f"2026-10-20T00:0{i}:00Z", "parameters": {"updateKeys": [multikey(roots[i])], "nextKeyHashes": [multihash(multikey(roots[i + 1]).encode())]}, "state": document(did.replace(":applet.example:", ":hosting.example:") if relocate and i >= 2 else did, min(i, 2))}
        entry["versionId"] = f"{i+1}-" + multihash(canonical(entry))
        entry["proof"] = [native_sign(entry, roots[i], entry["versionTime"])]
        entries.append(entry)
        witnesses.append({"versionId": entry["versionId"], "proof": [native_sign({"versionId": entry["versionId"]}, witness, entry["versionTime"])]})
        previous = entry["versionId"]
    return {"description": "Native inception, lost-control reset, manager transition and new-manager successor. W3C eddsa-jcs-2022 proofs sign the final unsigned log entry; entry hashes separately replace versionId with its predecessor. Each entry consumes a fresh committed key. This bounded reference verifier is not a network resolver or production admission.", "root_test_seeds_hex": [(bytes([70+seed_offset+i])*32).hex() for i in range(5)], "control_test_seeds_hex": [(bytes([80+seed_offset+i])*32).hex() for i in range(3)], "witness_test_seed_hex": (bytes([90 + seed_offset])*32).hex(), "did": did, "scid": scid, "log_entries": entries, "witness_records": witnesses}


def verify_native_recovery(vector, accepted_prefix=None, require_witness=True):
    """Independently verify the fixture's native cryptographic relations."""
    entries = vector["log_entries"]
    if not entries or len(entries) > 4096 or len(canonical(entries)) > 1048576:
        raise ValueError("invalid history size")
    if accepted_prefix is not None and entries[:len(accepted_prefix)] != accepted_prefix:
        raise ValueError("accepted history rollback or sibling")
    scid = entries[0]["parameters"]["scid"]
    initial = {k: v for k, v in entries[0].items() if k != "proof"}
    initial["versionId"] = scid
    preliminary = json.loads(json.dumps(initial).replace(scid, "{SCID}"))
    if multihash(canonical(preliminary)) != scid or vector["scid"] != scid:
        raise ValueError("invalid SCID")
    previous, next_hashes, spent = scid, None, set()
    portable = entries[0]["parameters"].get("portable", False)
    previous_did = vector["did"]
    witness_id = entries[0]["parameters"]["witness"]["witnesses"][0]["id"]
    for i, entry in enumerate(entries):
        unsigned = {k: v for k, v in entry.items() if k != "proof"}
        preimage = {**unsigned, "versionId": previous}
        if entry["versionId"] != f"{i+1}-" + multihash(canonical(preimage)):
            raise ValueError("invalid entry hash")
        parameters = entry["parameters"]
        if len(parameters["updateKeys"]) != 1 or len(parameters["nextKeyHashes"]) != 1:
            raise ValueError("invalid recovery key profile")
        key = parameters["updateKeys"][0]
        if key in spent or (next_hashes is not None and multihash(key.encode()) not in next_hashes):
            raise ValueError("invalid pre-rotation")
        if any(multihash(k.encode()) == parameters["nextKeyHashes"][0] for k in spent | {key}):
            raise ValueError("spent next key")
        state = entry["state"]
        if not state["id"].startswith(f"did:webvh:{scid}:") or (i == 0 and state["id"] != vector["did"]):
            raise ValueError("DID/core/locator mismatch")
        if state["id"] != previous_did and not portable:
            raise ValueError("relocation lacks predecessor portability")
        portable = parameters.get("portable", portable)
        if portable is not True:
            raise ValueError("managed DID must retain portability")
        previous_did = state["id"]
        control = state["verificationMethod"][0]
        if control["controller"] != state["id"] or control["id"] not in state["authentication"] or control["publicKeyMultibase"] == key or multihash(control["publicKeyMultibase"].encode()) in parameters["nextKeyHashes"]:
            raise ValueError("control/update key confusion")
        native_verify(unsigned, entry["proof"][0], key)
        if require_witness:
            records = [x for x in vector["witness_records"] if x["versionId"] == entry["versionId"]]
            if len(records) != 1:
                raise ValueError("missing/duplicate witness")
            native_verify({"versionId": entry["versionId"]}, records[0]["proof"][0], witness_id.removeprefix("did:key:"))
        spent.add(key)
        previous, next_hashes = entry["versionId"], parameters["nextKeyHashes"]
    return {"did": previous_did, "method_history_head": digest(entries[-1]), "version_id": previous}


def station_resolution(history):
    """Exact normalized projection of this fixture's actually verified native log."""
    verify_native_recovery(history)
    state = history["log_entries"][-1]["state"]
    normalized = {"did": state["id"], "contexts": state["@context"], "controller_dids": [], "also_known_as": [],
        "verification_methods": [{"verification_method": row["id"], "controller_did": row["controller"],
            "verification_method_suite": row["type"], "public_key_material": {"publicKeyMultibase": row["publicKeyMultibase"]},
            "extensions": []} for row in state["verificationMethod"]],
        "authentication": [{"verification_method": value} for value in state["authentication"]],
        "assertion_methods": [], "key_agreements": [], "capability_invocations": [], "capability_delegations": [],
        "services": [{"uri": row["id"], "protocol_names": [row["type"]], "endpoint": row["serviceEndpoint"],
            "extensions": [{"name": "service_kind", "value": row["service_kind"]}]} for row in state["service"]],
        "metadata": {}, "extensions": []}
    head = history["log_entries"][-1]
    version = head["versionId"]
    proof = {"kind": "webvh_log", "history_head": version, "witnesses": [],
        "witness_proofs_digest": digest(history["witness_records"])}
    return {"service_id": "ak:did_core:webvh:" + history["scid"], "service_kind": "station",
        "normalized_did_document": normalized, "method_history_evidence": {"evidence_kind": "webvh_log",
            "boundary": {"from_method_history_head": digest(head), "from_version_id": version,
                "to_method_history_head": digest(head), "to_version_id": version},
            "evidence": {"kind": "ak.did.binding_evidence.v1", "method": "webvh", "document_digest": digest(normalized), "method_proofs": [proof]},
            "log_entries": history["log_entries"], "witness_records": history["witness_records"]}}
