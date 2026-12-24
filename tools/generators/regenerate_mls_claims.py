"""Refresh join grants, exact claim evidence and terminal receipts."""

import argparse
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.generators.generate_mimi_key_material_fixture import ART, b64, digest, jcs
from tools.generators.lib.recovery_commit_kat import typed

JOINER = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
GOVERNOR = Ed25519PrivateKey.from_private_bytes(bytes([4]) * 32)


def without(obj, *fields):
    return {k: v for k, v in obj.items() if k not in fields}


def refresh_grants(data):
    def sign(grant, domain):
        body = (domain + chr(10)).encode() + jcs(without(grant, "signature"))
        grant["signature"]["signature"] = b64(JOINER.sign(body))
    for row in data["schema_validation_cases"]:
        if row["schema_ref"].endswith("/mls_join_keypackage_grant"):
            sign(row["instance"], "ak.mls_join_keypackage_grant.v1")
    for row in data["invite_admissions"]:
        sign(row["grant"], "ak.mls_join_keypackage_grant.v1")
    allocation = data["post_join_allocation"]
    sign(allocation["grant"], "ak.mls_join_keypackage_grant.v1")
    allocation["recipient_grant_digest"] = digest(allocation["grant"])
    existing = data["existing_member_leaf_allocation"]
    leaf = existing["first_claim"]["leaf_allocation"]
    sign(leaf, "ak.mls_leaf_allocation.v1")
    existing["first_outcome"]["claims"][0]["claim_attestation"]["leaf_allocation_digest"] = digest(leaf)


def refresh_claims(data):
    """Resolve request, claim, receipt and finality dependencies in that order."""
    participant = Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)
    issuer = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))

    def sign(row, domain, signer=issuer):
        message = (domain + chr(10)).encode() + jcs(without(row, "signature"))
        row["signature"]["signature"] = b64(signer.sign(message))

    def bind(request, outcome=None):
        auth = request["requester_authorization"]
        body = dict(authorization=without(auth, "kind", "signature"),
                    request=without(request, "service_binding", "requester_authorization"),
                    service_binding=request["service_binding"])
        prefix = b"ak.keypackage.peer_claim_authorization.v1" + bytes([10])
        auth["signature"]["signature"] = b64(participant.sign(prefix + jcs(body)))
        if outcome:
            for item in outcome["claims"]:
                claim = item["claim_attestation"]
                claim["request_digest"] = digest(request)
                sign(claim, "ak.keypackage_claim_attestation.v1")
            receipt = outcome["claim_receipt"]
            receipt.update(request_digest=digest(request), claims_digest=digest(outcome["claims"]))
            sign(receipt, "ak.keypackage.peer_claim_receipt.v1")

    allocation = data["post_join_allocation"]
    bind(allocation["claim"], allocation["claim_outcome"])
    existing = data["existing_member_leaf_allocation"]
    bind(existing["first_claim"], existing["first_outcome"])
    recovery = existing["unaccepted_recovery"]
    proof = recovery["governance_proof"]
    proof["claim_attestation"] = existing["first_outcome"]["claims"][0]["claim_attestation"]
    sign(proof, "ak.mls_claim_finality.v1", GOVERNOR)
    terminal = recovery["peer_response"]["terminal_receipt"]
    terminal["request_digest"] = digest(existing["first_claim"])
    sign(terminal, "ak.keypackage.claim_terminal_receipt.v1")
    batch = data["closed_batch_recovery"]
    bind(batch["mixed_request"])
    for response in batch["signed_responses"]:
        request = batch["mixed_request"] if response["state"] == "closed_mixed" else allocation["claim"]
        receipt = response["terminal_receipt"]
        receipt["request_digest"] = digest(request)
        sign(receipt, receipt["domain"])

    mimi = json.loads((ART / "fixtures/mimi-key-material-claim-fixture.json").read_bytes())
    for row in data["schema_validation_cases"]:
        if row["name"] in ("verified_finality_accepted", "verified_finality_unaccepted_expired"):
            proof = row["instance"]["proof"]
            proof["claim_attestation"] = mimi["outcome"]["claim_outcome"]["claims"][0]["claim_attestation"]
            sign(proof, "ak.mls_claim_finality.v1", GOVERNOR)


def refresh_roster(data):
    refresh_grants(data)
    refresh_claims(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for name, refresh in [("mls-roster-authority", refresh_roster)]:
        path = ART / "fixtures" / f"{name}-fixture.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        refresh(document)
        rendered = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
        if args.check:
            if rendered != path.read_text(encoding="utf-8"):
                raise SystemExit(f"{path.name}: MLS grant and claim drift")
        else:
            path.write_text(rendered, encoding="utf-8", newline="\n")
