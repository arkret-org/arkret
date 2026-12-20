"""Refresh the RFC 9420 Remove escrow and the dependent governor commitments."""

import argparse
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.generators.generate_mimi_key_material_fixture import ART, b64, digest, jcs
from tools.generators.lib.recovery_commit_kat import typed

DOMAIN = "ak.mls_join_timeout_compensation.v1"
JOINER = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
GOVERNOR = Ed25519PrivateKey.from_private_bytes(bytes([4]) * 32)


def without(obj, *fields):
    return {k: v for k, v in obj.items() if k not in fields}


def refresh_escrow(escrow):
    proposal = b"\x00\x03" + escrow["allocated_leaf_index"].to_bytes(4, "big")
    escrow["remove_proposal_or_commit_digest"] = "sha256:" + hashlib.sha256(proposal).hexdigest()
    message = DOMAIN.encode() + b"\n" + jcs(without(escrow, "signature"))
    signature = JOINER.sign(message)
    escrow["signature"] = b64(signature)
    return message, signature


def refresh_roster(data):
    for invite in data["invite_admissions"]:
        refresh_escrow(invite["timeout_compensation"])
    refresh_escrow(data["reserved_timeout_compensation"])
    allocation = data["post_join_allocation"]
    escrow = allocation["timeout_compensation"]
    refresh_escrow(escrow)
    unit = allocation["compensation_forward"]["atomic_submission"]
    unit["membership_compensation_evidence"]["mls_join_timeout_compensation"] = escrow

    case = data["compensation_replica"]
    item = case["replica"]["committed_event"]
    if item["event_submission"] != unit["event_submission"]:
        raise ValueError("replica must carry the exact executor-signed leave")
    opening = dict(nonce=case["private_nonce"], join_commit_id=allocation["accepted_join_ref"],
                   member_event=data["reserved_member_event"],
                   mls_join_admission_receipt=allocation["claim"]["mls_join_admission_receipt"],
                   compensation_submission=unit)
    fact = item["producer_signer_fact"]
    fact["compensation_basis_digest"] = digest(opening)
    commit = item["source_commit"]
    commit["producer_signer_fact_digest"] = digest(fact)
    core = without(commit, "commit_id", "signature")
    commit["commit_id"] = typed("stream_commit", core)
    proof = commit["signature"]
    envelope = dict(without(proof, "signature"), context="ak.stream_commit_signature.v1",
                    signature_algorithm="Ed25519", signed_digest=digest(core))
    proof["signature"] = b64(GOVERNOR.sign(b"ak.stream_commit_signature.v1\n" + jcs(envelope)))

    service = case["client_results"]["service"]
    service["request"]["queries"][0]["committed_event_ref"]["commit_id"] = commit["commit_id"]
    service["response"]["resolutions"][0]["compensation_basis_digest"] = digest(opening)
    terminal = allocation["join_claim_terminal_receipts"]["compensated_timeout_remove"]
    terminal["winning_terminal_commit_id"] = commit["commit_id"]
    message = b"ak.mls_join_claim_terminal_receipt.v1\n" + jcs(without(terminal, "signature"))
    terminal["signature"] = b64(GOVERNOR.sign(message))


def refresh_transcript(data):
    kat = data["transcript_kats"][DOMAIN]
    message, signature = refresh_escrow(kat["carrier"])
    kat.update(input_sha256=hashlib.sha256(message).hexdigest(), signature_hex=signature.hex())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for name, refresh in [("mls-roster-authority", refresh_roster), ("crypto-signature", refresh_transcript)]:
        path = ART / "fixtures" / f"{name}-fixture.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        refresh(document)
        rendered = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
        if args.check:
            if rendered != path.read_text(encoding="utf-8"):
                raise SystemExit(f"{path.name}: MLS timeout compensation drift")
        else:
            path.write_text(rendered, encoding="utf-8", newline="\n")
