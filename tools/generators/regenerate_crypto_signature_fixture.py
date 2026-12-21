#!/usr/bin/env python3
"""Regenerate the canonical binding bytes and signatures of crypto-signature-fixture.json.

The fixture holds three detached-signature KATs (raw Ed25519, ES256 detached
JWS, raw ML-DSA-65) over canonical proof binding objects, plus nine
algorithm-specific negatives. Edit a vector's ``binding_object`` (or its
protected header), then run this script: it recomputes the RFC 8785 binding
payload, its SHA-256 digest, the detached payload / JWS signing input, and every
signature from the published conformance keys, then refreshes the negatives.

Every signature is deterministic -- Ed25519, RFC 6979 ES256 and
``openssl pkeyutl -pkeyopt deterministic:1`` ML-DSA-65 from the recorded FIPS 204
seed -- so an unchanged fixture regenerates byte for byte. ``--check`` reports
drift without writing. Requires ``cryptography`` and an ``openssl`` (3.5+) with
ML-DSA-65.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "spec" / "v1" / "artifacts" / "fixtures" / "crypto-signature-fixture.json"
ED25519 = "ak.vector.encoding.crypto.ed25519_raw.v1"
ES256 = "ak.vector.encoding.crypto.es256_detached_jws.v1"
MLDSA65 = "ak.vector.encoding.crypto.mldsa65_raw_detached_signature.v1"


if __package__:
    from tools.generators.lib.reference_json import jcs_bytes as canonical
else:
    from lib.reference_json import jcs_bytes as canonical


def b64u(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def unb64u(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def digest(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def refresh_binding(vector: dict[str, Any]) -> bytes:
    binding = canonical(vector["binding_object"])
    vector["canonical_binding_payload"] = binding.decode()
    vector["binding_digest"] = digest(binding)
    vector["detached_payload_b64u"] = b64u(binding)
    return binding


def refresh_jws_input(vector: dict[str, Any], binding: bytes) -> bytes:
    header = canonical(vector["protected_header"])
    vector["protected_header_canonical"] = header.decode()
    if vector["protected_header"] != {"alg": "ES256", "b64": False, "crit": ["b64"]}:
        raise ValueError("native ES256 header")
    signing_input = b64u(header).encode() + b"." + binding
    vector["jws_signing_input"] = signing_input.decode()
    return signing_input


def sign_ed25519(seed_b64u: str, message: bytes) -> bytes:
    return ed25519.Ed25519PrivateKey.from_private_bytes(unb64u(seed_b64u)).sign(message)


def sign_es256(d_b64u: str, message: bytes) -> bytes:
    key = ec.derive_private_key(int.from_bytes(unb64u(d_b64u), "big"), ec.SECP256R1())
    der = key.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = utils.decode_dss_signature(der)
    order = ec.SECP256R1().group_order
    s = min(s, order - s)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def sign_mldsa65(vector: dict[str, Any], binding: bytes) -> tuple[bytes, bytes]:
    seed_hex = unb64u(vector["keygen_seed_b64u"]).hex()
    with tempfile.TemporaryDirectory(prefix="arkret-mldsa-") as directory:
        temp = Path(directory)
        key, public, message, signature = (temp / name for name in ("key.pem", "pub.der", "msg", "signature"))
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt", f"hexseed:{seed_hex}", "-out", str(key)],
            check=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER", "-out", str(public)],
            check=True,
        )
        message.write_bytes(binding)
        subprocess.run(
            [
                "openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(message),
                "-out", str(signature), "-pkeyopt", "deterministic:1",
            ],
            check=True,
        )
        public_raw = public.read_bytes()[-1952:]
        signature_raw = signature.read_bytes()
    if len(public_raw) != 1952 or len(signature_raw) != 3309:
        raise ValueError("unexpected ML-DSA-65 public key or signature length")
    vector["public_key_base64url"] = b64u(public_raw)
    vector["signature_b64u"] = b64u(signature_raw)
    return public_raw, signature_raw


def refresh_event_proofs(cases: list[dict[str, Any]]) -> None:
    """Reproduce registered Event proofs from the published test seeds only."""
    from tools.generators.lib.transcript import pointer
    from tools.generators.regenerate_detached_object_signature_kat import KEY_A_SEED, KEY_B_SEED

    keys = [ed25519.Ed25519PrivateKey.from_private_bytes(seed)
            for seed in (KEY_A_SEED, KEY_B_SEED, bytes([3]) * 32)]
    by_public = {key.public_key().public_bytes_raw().hex(): key for key in keys}
    for row in cases:
        if "source" in row:
            source, fragment = row["source"].split("#")
            obj = pointer(json.loads((FIXTURE.parent.parent / source).read_text(encoding="utf-8")), fragment)
            actor = obj.get("actor_id") or {"kind": "account", "account_id": obj["account_id"]}
            body = dict(actor_id=actor, kind=row["event_kind"], scope_ref=row["scope_ref"],
                        created_at=row["created_at"], payload=obj.get("payload", obj))
            proof = row
        else:
            event = row["input"]
            body = {k: v for k, v in event.items() if k not in ("event_id", "producer_proof", "unsigned")}
            proof = event["producer_proof"]
        digest = hashlib.sha256(canonical(body)).digest()
        if row["expected_event_id"] != "ak:event:" + b64u(b"\x01" + digest):
            raise ValueError(f"Event body drift in {body['kind']}")
        binding = dict(context="ak.event_proof.v1", actor_id=body["actor_id"],
                       event_digest="sha256:" + digest.hex(), verification_method=proof["verification_method"],
                       created_at=proof["created_at"])
        row["expected_signature"] = b64u(by_public[row["public_key_hex"]].sign(canonical(binding)))
        if "input" in row:
            proof["signature"] = row["expected_signature"]


def regenerate(data: dict[str, Any]) -> None:
    refresh_event_proofs(data["event_cases"])
    vectors = {vector["name"]: vector for vector in data["vectors"]}
    ed, es, ml = vectors[ED25519], vectors[ES256], vectors[MLDSA65]

    ed_binding = refresh_binding(ed)
    ed_signature = sign_ed25519(ed["test_private_key_jwk"]["d"], ed_binding)
    ed["proof"]["signature"] = b64u(ed_signature)
    es["protected_header"] = {"alg": "ES256", "b64": False, "crit": ["b64"]}

    es_binding = refresh_binding(es)
    es_input = refresh_jws_input(es, es_binding)
    es_signature = sign_es256(es["test_private_key_jwk"]["d"], es_input)
    es_header = es_input.decode().split(".", 1)[0]
    es["proof"]["jws"] = f"{es_header}..{b64u(es_signature)}"

    ml_public, ml_signature = sign_mldsa65(ml, refresh_binding(ml))
    from tools.generators.lib.domain_signature_kats import build as domain_signature_kats
    from tools.generators.lib.recovery_commit_kat import SEED as recovery_test_seed
    from tools.generators.lib.transcript import pointer, preimage

    data["domain_separation_kats"] = domain_signature_kats()

    # The receipt contains complete signed Events. Refresh its independent
    # transcript whenever either embedded signature changes.
    domain = "ak.identity.recovery_receipt.signature.v1"
    kat = data["transcript_kats"][domain]
    registry = json.loads((FIXTURE.parent.parent / "registry/proof-context-registry.json").read_text(encoding="utf-8"))
    descriptor, = (row["transcript_descriptor"] for row in registry["domain_separations"] if row["domain"] == domain)
    source, fragment = kat["source_carrier"].split("#")
    carrier = pointer(json.loads((FIXTURE.parent.parent / source).read_text(encoding="utf-8")), fragment)
    message = preimage(descriptor, carrier, kat["context"])
    key = ed25519.Ed25519PrivateKey.from_private_bytes(recovery_test_seed)
    if key.public_key().public_bytes_raw().hex() != kat["public_key_hex"]:
        raise ValueError("unexpected recovery transcript test key")
    kat.update(input_sha256=hashlib.sha256(message).hexdigest(), signature_hex=key.sign(message).hex())

    fixture_key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    backup = json.loads(FIXTURE.with_name("realm-actor-content-backup-fixture.json").read_bytes())
    manager_key = ed25519.Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(backup["test_material"]["manager_seed_hex"])
    )
    manager_domains = {
        "ak.realm_actor_manager_acceptance_signature.v1",
        "ak.realm_actor_content_backup_offer_signature.v1",
        "ak.realm_actor_content_backup_confirmation_signature.v1",
    }
    claim_keys = {
        "ak.mls_claim_finality.v1": ed25519.Ed25519PrivateKey.from_private_bytes(bytes([4])*32),
        "ak.keypackage.peer_claim_receipt.v1": ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64))),
    }
    linked_domains = manager_domains | set(claim_keys) | {
        "ak.account_registration_control_proof.v1", "ak.recovery_policy_approval.signature.v1",
        "ak.keypackage.claim_terminal_receipt.v1", "ak.keypackage.consume_receipt.v1",
        "ak.mls.recipient_durable_receipt.v1", "ak.keypackage_claim_attestation.v1",
        "ak.keypackage.peer_claim_authorization.v1",
        "ak.realm_actor_content_backup_admission_signature.v1",
        "ak.key_backup_signature.v1", "ak.key_backup_active_series_signature.v1",
        "ak.key_backup_unlock_proof_signature.v1", "ak.agent_session_grant_request_signature.v1",
        "ak.completion_attestation_signature.v1", "ak.media.participant_binding.v1",
        "ak.media.backend_token.v1", "ak.media.sfu_answer.v1",
        "ak.realm_snapshot_signature.v1", "ak.realm_authority_current_assertion_signature.v1",
        "ak.mls_join_reservation.v1", "ak.mls_join_commitment.v1", "ak.mls_join_admission_receipt.v1",
        "ak.mls_join_device_check.v1", "ak.mls_join_claim_terminal_receipt.v1",
        "ak.realm_authority_handoff_new_acceptance_signature.v1", "ak.realm_authority_handoff_old_signature.v1",
    }
    for entry in registry["domain_separations"]:
        domain = entry["domain"]
        if not (domain.startswith("ak.contact.") or domain in linked_domains):
            continue
        signing_key = manager_key if domain in manager_domains else claim_keys.get(domain, fixture_key)
        if "transcript_descriptor" not in entry:
            continue
        kat = data["transcript_kats"][domain]
        if "source_carrier" in kat:
            source, fragment = kat["source_carrier"].split("#")
            carrier = pointer(json.loads((FIXTURE.parent.parent / source).read_bytes()), fragment)
        else:
            carrier = kat["carrier"]
        if signing_key.public_key().public_bytes_raw().hex() != kat["public_key_hex"]:
            raise ValueError(f"unexpected test key for {domain}")
        message = preimage(entry["transcript_descriptor"], carrier, kat["context"])
        kat.update(input_sha256=hashlib.sha256(message).hexdigest(), signature_hex=signing_key.sign(message).hex())
        if domain == "ak.recovery_policy_approval.signature.v1":
            carrier["signature"] = b64u(bytes.fromhex(kat["signature_hex"]))

    cases = {case["name"]: case for case in data["negative_cases"]}
    flipped = bytes([ed_signature[0] ^ 1]) + ed_signature[1:]
    cases["reject_flipped_signature_bit"]["signature"] = b64u(flipped)
    cases["reject_truncated_public_key"]["signature"] = ed["proof"]["signature"]
    cases["reject_non_empty_payload_segment"]["proof_jws"] = f"{es_header}.e30.{b64u(es_signature)}"
    header = b64u(canonical(cases["reject_alg_none"]["protected_header"]))
    cases["reject_alg_none"]["proof_jws"] = f"{header}..{b64u(ed_signature)}"
    cases["reject_alg_key_type_mismatch"]["proof_jws"] = es["proof"]["jws"]
    cases["reject_es256_truncated_signature"]["proof_jws"] = f"{es_header}..{b64u(es_signature[:-1])}"
    cases["reject_es256_truncated_public_key"]["proof_jws"] = es["proof"]["jws"]
    cases["reject_mldsa65_truncated_signature"]["signature_b64u"] = b64u(ml_signature[:-1])
    cases["reject_mldsa65_truncated_signature"]["public_key_base64url"] = b64u(ml_public)
    cases["reject_mldsa65_truncated_public_key"]["signature_b64u"] = b64u(ml_signature)
    cases["reject_mldsa65_truncated_public_key"]["public_key_base64url"] = b64u(ml_public[:-1])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="report drift without writing")
    args = parser.parse_args(argv)
    events_file = FIXTURE.with_name("event-acceptance-fixture.json")
    events = json.loads(events_file.read_text(encoding="utf-8"))
    refresh_event_proofs(events["event_cases"])
    encoded = json.dumps(events, ensure_ascii=False, indent=2) + "\n"
    if encoded != events_file.read_text(encoding="utf-8"):
        if args.check:
            raise SystemExit("Event acceptance signature drift")
        events_file.write_text(encoded, encoding="utf-8", newline="\n")
    original = FIXTURE.read_text(encoding="utf-8")
    data = json.loads(original)
    regenerate(data)
    rendered = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    if args.check:
        if rendered != original:
            print(f"{FIXTURE.relative_to(ROOT)}: regenerated bytes differ; run without --check")
            return 1
        print(f"{FIXTURE.relative_to(ROOT)}: up to date")
        return 0
    FIXTURE.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"{FIXTURE.relative_to(ROOT)}: regenerated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
