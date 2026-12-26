"""Regenerate canonical Arkret Ed25519 signature vectors."""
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
    return b"ak.event_proof.v1\n" + binding


def sign_ed25519(seed_b64u: str, message: bytes) -> bytes:
    return ed25519.Ed25519PrivateKey.from_private_bytes(unb64u(seed_b64u)).sign(message)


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
        event_id = "ak:event:" + b64u(b"\x01" + digest)
        if "input" in row and body["kind"] == "ak.agent.key.authorize":
            row["input"]["event_id"] = row["expected_event_id"] = event_id
            row["prestate"]["confirmed_event_id"] = event_id
            row["expected_state"]["accepted_event_id"] = event_id
            write, = row["expected_state"]["writes"]
            write["value_digest"] = "sha256:" + hashlib.sha256(canonical(body["payload"])).hexdigest()
        elif body["kind"] == "ak.mls.commit" and "source" in row:
            row["expected_event_id"] = event_id
        elif row["expected_event_id"] != event_id:
            raise ValueError(f"Event body drift in {body['kind']}")
        binding = dict(context="ak.event_proof.v1", actor_id=body["actor_id"],
                       event_digest="sha256:" + digest.hex(), verification_method=proof["verification_method"],
                       created_at=proof["created_at"])
        row["expected_signature"] = b64u(by_public[row["public_key_hex"]].sign(b"ak.event_proof.v1\n" + canonical(binding)))
        if "input" in row:
            proof["signature"] = row["expected_signature"]


def regenerate(data: dict[str, Any]) -> None:
    refresh_event_proofs(data["event_cases"])
    vectors = {vector["name"]: vector for vector in data["vectors"]}
    ed = vectors[ED25519]
    ed_binding = refresh_binding(ed)
    ed_signature = sign_ed25519(ed["test_private_key_jwk"]["d"], ed_binding)
    ed["proof"]["signature"] = b64u(ed_signature)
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
    manager_key = ed25519.Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex('9797979797979797979797979797979797979797979797979797979797979797')
    )
    manager_domains = {
        "ak.realm_actor_manager_acceptance_signature.v1",
    }
    from tools.generators.regenerate_resolution_commitments import KEY_B_SEED
    claim_keys = {
        "ak.agent_requested_scope_disclosure_proof.v1": ed25519.Ed25519PrivateKey.from_private_bytes(KEY_B_SEED),
        "ak.mls_claim_finality.v1": ed25519.Ed25519PrivateKey.from_private_bytes(bytes([4])*32),
        "ak.keypackage.peer_claim_receipt.v1": ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64))),
    }
    linked_domains = manager_domains | set(claim_keys) | {
        "ak.approval.signature.v1",
        "ak.realm_actor_material_signature.v1",
        "ak.realm_owner_transfer_acceptance_signature.v1", "ak.applet.configuration_outcome.v1",
        "ak.device_revoke_approval.v1", "ak.controller_account_gate.v1",
        "ak.account_registration_control_proof.v1", "ak.recovery_policy_approval.signature.v1",
        "ak.identity_creation_control_proof.v1",
        "ak.keypackage.claim_terminal_receipt.v1", "ak.keypackage.consume_receipt.v1",
        "ak.mls.recipient_durable_receipt.v1", "ak.keypackage_claim_attestation.v1",
        "ak.keypackage.peer_claim_authorization.v1",
        "ak.key_backup_signature.v1", "ak.key_backup_active_series_signature.v1",
        "ak.key_backup_unlock_proof_signature.v1", "ak.agent_session_grant_request_signature.v1",
        "ak.completion_attestation_signature.v1", "ak.media.participant_binding.v1",
        "ak.media.backend_token.v1", "ak.media.sfu_answer.v1",
        "ak.realm_snapshot_signature.v1", "ak.realm_authority_current_assertion_signature.v1",
        "ak.mls_join_keypackage_grant.v1", "ak.mls_leaf_allocation.v1",
        "ak.realm_authority_handoff_new_acceptance_signature.v1", "ak.realm_authority_handoff_old_signature.v1",
        "ak.call.voluntary_join.v1", "ak.mls_roster_authority_manifest.v1",
        "ak.endpoint_liveness_attestation.v1", "ak.realm.organization.statement.v1",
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
        if domain == "ak.device_revoke_approval.v1":
            carrier["expires_at"] = "2026-08-06T00:05:00.000Z"
        if signing_key.public_key().public_bytes_raw().hex() != kat["public_key_hex"]:
            raise ValueError(f"unexpected test key for {domain}")
        message = preimage(entry["transcript_descriptor"], carrier, kat["context"])
        kat.update(input_sha256=hashlib.sha256(message).hexdigest(), signature_hex=signing_key.sign(message).hex(), reject=['bit_flip', 'domain_swap', 'wrong_key'] + ['missing:' + k for k in kat['context']])
        if domain in ("ak.recovery_policy_approval.signature.v1", "ak.device_revoke_approval.v1"):
            carrier["signature"] = b64u(bytes.fromhex(kat["signature_hex"]))

    cases = {case["name"]: case for case in data["negative_cases"]}
    flipped = bytes([ed_signature[0] ^ 1]) + ed_signature[1:]
    cases["reject_flipped_signature_bit"]["signature"] = b64u(flipped)
    cases["reject_truncated_public_key"]["signature"] = ed["proof"]["signature"]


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
