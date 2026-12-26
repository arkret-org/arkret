"""Refresh the signed Event, its dependent approvals and their negative controls."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.checks.check_approval_signature_kat import (
    FIXTURE_PATH, PUBLISHED_SEED, b64u, b64u_decode, jcs_text,
    producer_signing_bytes, sha256_digest, signing_bytes,
)


def regenerate(fixture: dict) -> None:
    key = Ed25519PrivateKey.from_private_bytes(PUBLISHED_SEED)
    block = fixture["event_id_invariance"]
    submission = block["submission_with_evidence"]
    event = submission["event"]
    producer = producer_signing_bytes(event, block["event_digest"])
    event["producer_proof"]["signature"] = b64u(key.sign(producer))
    block["complete_event_canonical_utf8"] = jcs_text(event)
    digest = sha256_digest(jcs_text(event).encode())
    block["request_canonical_digest"] = digest
    block["submission_without_evidence_canonical_utf8"] = jcs_text({"event": event})
    block["submission_without_evidence_content_digest"] = sha256_digest(
        block["submission_without_evidence_canonical_utf8"].encode()
    )
    approvals = {}
    for vector in fixture["vectors"]:
        approval = vector["approval_signature"]
        approvals[vector["name"]] = approval
        fields = approval["input"]
        if fields["approval_target"].get("event_id") != event["event_id"]:
            continue
        fields["request_canonical_digest"] = digest
        message = signing_bytes(fields)
        approval["proof"]["signature"] = b64u(key.sign(message))
        vector.update(canonical_input_utf8=jcs_text(fields), signing_bytes_hex=message.hex(),
                      signing_bytes_sha256=sha256_digest(message), detached_payload_b64u=b64u(message))

    by_nonce = {a["input"]["nonce"]: a for a in approvals.values()}
    submission["approval_signatures"] = [
        copy.deepcopy(by_nonce[old["input"]["nonce"]]) for old in submission["approval_signatures"]
    ]
    block["submission_with_evidence_content_digest"] = sha256_digest(jcs_text(submission).encode())
    for case in fixture["negative_cases"]:
        base = approvals[case["base_vector"]]
        name = case["name"]
        signature = base["proof"]["signature"]
        if "mutated_signing_bytes_hex" in case:
            fields = case["mutated_input"]
            if (base["input"]["approval_target"]["target_kind"] == "event"
                    and name != "reject_substituted_request_canonical_digest"):
                fields["request_canonical_digest"] = digest
            case.update(mutated_canonical_input_utf8=jcs_text(fields),
                        mutated_signing_bytes_hex=signing_bytes(fields).hex(), signature=signature)
        elif name == "reject_present_and_empty_approval_signatures":
            case["mutated_submission"]["event"] = copy.deepcopy(event)
        elif name == "reject_substituted_verification_method":
            case["signature"] = signature
        elif name == "reject_flipped_signature_bit":
            flipped = bytearray(b64u_decode(signature))
            flipped[0] ^= 1
            case["signature"] = b64u(flipped)
        elif name == "reject_non_empty_jws_payload_segment":
            header = case["proof_jws"].split(".")[0]
            message = f"{header}.{b64u(signing_bytes(base['input']))}"
            case["proof_jws"] = f"{message}.{b64u(key.sign(message.encode()))}"
        elif "wrong_signing_bytes_hex" in case:
            canonical = jcs_text(base["input"]).encode()
            wrong = {
                "reject_signature_over_input_without_domain_prefix": canonical,
                "reject_signature_over_a_digest_of_the_input": hashlib.sha256(canonical).digest(),
                "reject_producer_proof_jws_presented_as_approval_proof": producer,
            }[name]
            case.pop("producer_protected_header", None)
            case.update(wrong_signing_bytes_hex=wrong.hex(), signature=b64u(key.sign(wrong)))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    fixture = json.loads(FIXTURE_PATH.read_bytes())
    regenerate(fixture)
    if args.check:
        if fixture != json.loads(FIXTURE_PATH.read_bytes()):
            raise SystemExit("Approval signature KAT drift")
    else:
        FIXTURE_PATH.write_text(json.dumps(fixture, ensure_ascii=False, indent=2) + "\n",
                                encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
