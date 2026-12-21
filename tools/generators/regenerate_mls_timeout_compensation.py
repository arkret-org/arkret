"""Refresh reservation authority, exact claim evidence and governor commitments."""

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


def refresh_reservations(data):
    committer = Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)
    issuing_station = Ed25519PrivateKey.from_private_bytes(bytes([3]) * 32)
    home = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))

    def sign(obj, context, signer):
        payload = ("ak." + context + ".v1" + chr(10)).encode() + jcs(without(obj, "signature"))
        obj["signature"]["signature"] = b64(signer.sign(payload))

    def visit(obj):
        if isinstance(obj, list):
            for child in obj:
                visit(child)
        if not isinstance(obj, dict):
            return
        for child in obj.values():
            visit(child)
        if "post_join_claim_max_count" in obj:
            obj["timeout_authorization"] = "leave_if_no_admitted_add_and_no_active_leaf"
            sign(obj, "mls_join_reservation", JOINER)
        if "post_join_claim_max_count" in obj.get("reservation", {}) and "commitment" in obj:
            commitment = obj["commitment"]
            commitment["reservation_digest"] = digest(obj["reservation"])
            sign(commitment, "mls_join_commitment", committer)
            if "receipt" in obj:
                obj["receipt"]["commitment_digest"] = digest(commitment)
                sign(obj["receipt"], "mls_join_admission_receipt", issuing_station)

    visit(data)
    lookup = data["reservation_lookup"]
    proof = lookup["response"]["reservation_check"]
    proof["request_digest"] = digest(lookup["request"])
    sign(proof, "mls_join_device_check", home)
    allocation = data["post_join_allocation"]
    allocation["recipient_receipt_digest"] = digest(allocation["claim"]["mls_join_admission_receipt"])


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
    from tools.generators.regenerate_human_pcr_registration_anchor import canonical, event_identity
    refresh_reservations(data)
    refresh_claims(data)
    allocation = data["post_join_allocation"]
    unit = allocation["compensation_forward"]["atomic_submission"]
    case = data["compensation_replica"]
    item = case["replica"]["committed_event"]
    commit = item["source_commit"]
    event = unit["event_submission"]["event"]
    proof = event["producer_proof"]
    reservation = allocation["claim"]["mls_join_admission_receipt"]["reservation"]
    terminal = allocation["join_claim_terminal_receipts"]["compensated_timeout_remove"]
    event["executed_by"]["service_id"] = terminal["governor_service_id"]
    proof["verification_method"] = commit["signature"]["verification_method"]
    content = without(event, "producer_proof", "event_id")
    event["event_id"], event_digest, _ = event_identity(canonical(content), 1)
    proof_input = dict(context="ak.event_proof.v1", event_digest=event_digest, actor_id=event["actor_id"],
                       verification_method=proof["verification_method"], created_at=proof["created_at"])
    proof["signature"] = b64(GOVERNOR.sign(jcs(proof_input)))
    item["event_submission"] = unit["event_submission"]
    commit["event_id"] = event["event_id"]
    executor = item["producer_signer_fact"]["executor_signer_fact"]
    executor.update(actor=event["executed_by"], event_id=event["event_id"],
                    verification_method=proof["verification_method"], public_key_base64url=case["source_governor_public_key"])
    service = case["client_results"]["service"]
    query = service["request"]["queries"][0]
    query.update(actor=event["executed_by"], verification_method=proof["verification_method"])
    query["committed_event_ref"]["event_id"] = event["event_id"]
    service["response"]["resolutions"][0]["key"]["public_key_base64url"] = case["source_governor_public_key"]
    cut = dict(join_commit_id=allocation["accepted_join_ref"], governance_generation=commit["governance_generation"],
               group_state_event_id=reservation["base_group_state_event_id"], checked_at=event["created_at"],
               admitted_add_count=0, active_leaf_count=0)
    unit["membership_compensation_evidence"]["mls_join_timeout_compensation"] = cut
    allocation["timeout_compensation"] = cut
    data.pop("reserved_timeout_compensation", None)
    for invite in data["invite_admissions"]:
        invite.pop("timeout_compensation", None)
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

    device = case["client_results"]["device_committed_event"]
    device_commit = device["source_commit"]
    device_commit["producer_signer_fact_digest"] = digest(device["producer_signer_fact"])
    device_core = without(device_commit, "commit_id", "signature")
    device_commit["commit_id"] = typed("stream_commit", device_core)
    device_proof = device_commit["signature"]
    device_envelope = dict(without(device_proof, "signature"), context="ak.stream_commit_signature.v1",
                           signature_algorithm="Ed25519", signed_digest=digest(device_core))
    device_proof["signature"] = b64(GOVERNOR.sign(b"ak.stream_commit_signature.v1\n" + jcs(device_envelope)))
    request = case["client_results"]["account_device"]["request"]
    request["queries"][0]["committed_event_ref"]["commit_id"] = device_commit["commit_id"]

    service = case["client_results"]["service"]
    service["request"]["queries"][0]["committed_event_ref"]["commit_id"] = commit["commit_id"]
    service["response"]["resolutions"][0]["compensation_basis_digest"] = digest(opening)
    terminal = allocation["join_claim_terminal_receipts"]["compensated_timeout_remove"]
    terminal["winning_terminal_commit_id"] = commit["commit_id"]
    message = b"ak.mls_join_claim_terminal_receipt.v1\n" + jcs(without(terminal, "signature"))
    terminal["signature"] = b64(GOVERNOR.sign(message))


    superseded = dict(terminal, terminal_outcome="superseded",
                      winning_terminal_commit_id=typed("stream_commit", {"fixture": "replacement-membership"}))
    message = b"ak.mls_join_claim_terminal_receipt.v1" + bytes([10]) + jcs(without(superseded, "signature"))
    superseded["signature"] = b64(GOVERNOR.sign(message))
    allocation["join_claim_terminal_receipts"]["superseded"] = superseded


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
                raise SystemExit(f"{path.name}: MLS timeout compensation drift")
        else:
            path.write_text(rendered, encoding="utf-8", newline="\n")
