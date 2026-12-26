from __future__ import annotations

#!/usr/bin/env python3
"""Recompute the normative Contact round-id known-answer vectors."""


import argparse
import base64
import hashlib
import json
import re
from copy import deepcopy
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "spec" / "v1" / "artifacts" / "fixtures" / "contact-round-kat.json"
REQUEST = "request_acceptance_receipt"


def fact_bytes(family, body):
    return ("ak.contact." + family + ".v1\n" + canonical_json(body)).encode("utf-8")
TEST_PUBLIC_KEY = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
TEST_DIDS = {
    "ak:did_core:webvh:z6mkfixturealice": "did:webvh:z6mkfixturealice:alice.example",
    "ak:did_core:webvh:z6mkfixturebob": "did:webvh:z6mkfixturebob:bob.example",
    "ak:did_core:webvh:z6mkfixturestationa": "did:webvh:z6mkfixturestationa:station-a.example",
    "ak:did_core:webvh:z6mkfixturestationb": "did:webvh:z6mkfixturestationb:station-b.example",
}


def b64u(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def unb64u(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def digest(value: object, domain: str | None = None) -> str:
    prefix = "" if domain is None else domain + "\n"
    return "sha256:" + hashlib.sha256((prefix + canonical_json(value)).encode()).hexdigest()


def signed_fact(body: dict, method: str, created_at: str, family: str) -> dict:
    # Published conformance seed 00..1f; never a production authority input.
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    return {**body, "signature": {
        "verification_method": method,
        "created_at": created_at,
        "signature": b64u(key.sign(fact_bytes(family, body))),
    }}


def rebuild_producer_vectors(fixture: dict) -> None:
    """Derive every dependent byte from fixed public conformance inputs."""
    cases = {case["case_id"]: case for case in fixture["cases"]}
    pair = cases["normal"]["contact_round"]["sorted_pair_member_ids"]
    peers = [{"kind": "human", "account_id": member["account_id"]} for member in pair]
    request_refs = [cases["normal"]["contact_round"]["request_event_id"], "ak:event:" + b64u(bytes([1]) + bytes([0x44]) * 32)]
    at = "2026-08-31T03:59:00.000Z"
    receipts = []
    vectors = []
    for index, event_id in enumerate(request_refs):
        # Complete DID locators are explicit fixture inputs, never reconstructed
        # from the deliberately location-free core identifier.
        station = TEST_DIDS[pair[index]["account_id"]["station_id"]]
        principal = TEST_DIDS[pair[index]["account_id"]["principal_id"]]
        core = {
            "trust_domain_id": "ak:trust_domain:fixture", "holder": peers[index], "peer": peers[1-index], "revision": 1,
            "request_event_id": event_id,
            "producer_signer": {"verification_method": principal + "#device-fixture", "public_key_base64url": TEST_PUBLIC_KEY},
            "accepted_at": at, "issuer_id": pair[index]["account_id"]["station_id"],
        }
        receipt = signed_fact({"core": core}, station + "#assertion-fixture", at, REQUEST)
        receipts.append(receipt)
        vectors.append({"name": "request_" + str(index), "schema_def": "request_acceptance_receipt", "signed_object": receipt,
                        "canonical_unsigned": canonical_json({k:v for k,v in receipt.items() if k != "signature"}),
                        "expected_signed_digest": digest(receipt)})
    cases["normal"]["contact_round"]["request_acceptance_receipt_digest"] = digest(receipts[0])
    for case in fixture["cases"]:
        case["canonical_contact_round"] = canonical_json(case["contact_round"])
        case["expected_contact_round_id"] = digest(case["contact_round"], fixture["domain"])
    round_id = cases["normal"]["expected_contact_round_id"]
    producer = receipts[1]["core"]["producer_signer"]
    response_ref = "ak:event:" + b64u(bytes([1]) + bytes([0x42]) * 32)
    reject_ref = "ak:event:" + b64u(bytes([1]) + bytes([0x43]) * 32)
    method = receipts[1]["signature"]["verification_method"]
    bodies = [
        ("normal_response_acceptance_receipt", {
            "trust_domain_id": "ak:trust_domain:fixture", "revision": 2, "predecessor_event_id": reject_ref,
            "contact_round_digest": round_id, "request_receipt": receipts[0], "response_event_id": response_ref,
            "producer_signer": producer,
            "accepted_at": at, "issuer_id": receipts[1]["core"]["issuer_id"],
        }),
        ("reject_acceptance_receipt", {
            "trust_domain_id": "ak:trust_domain:fixture", "revision": 1,
            "request_receipt": receipts[0], "reject_event_id": reject_ref, "producer_signer": producer,
            "accepted_at": at, "issuer_id": receipts[1]["core"]["issuer_id"],
        }),
        ("contact_lineage", {
            "trust_domain_id": "ak:trust_domain:fixture", "accepted_at": at,
            "contact_round_digest": round_id, "issuer": peers[1], "peer": peers[0], "revision": 2, "predecessor_event_id": reject_ref,
            "event_id": response_ref, "producer_signer": producer, "granted_to_peer_scopes": ["direct_message"],
        }),
    ]
    for definition, body in bodies:
        signed = signed_fact(body, method, at, definition)
        vectors.append({"name": definition, "schema_def": definition, "signed_object": signed,
                        "canonical_unsigned": canonical_json(body), "expected_signed_digest": digest(signed)})
    fixture["producer_signer_kat"] = {
        "scope": "Source signature, closed producer descriptor, and complete receipt-to-round digest chain only. Event holder proof and historical Station authority validation require the separate production verifier; these vectors do not claim either.",
        "source_public_key_b64u": TEST_PUBLIC_KEY,
        "source_private_seed_b64u": b64u(bytes(range(32))),
        "linked_round_cases": ["normal"],
        "hash_only_round_cases": [],
        "cases": vectors,
        "negative_cases": ["missing_producer_signer", "null_producer_signer", "unknown_member", "short_key", "long_key", "padded_key", "noncanonical_key", "substituted_method", "substituted_key"],
    }


def check_producer_vectors(fixture: dict) -> None:
    section = fixture["producer_signer_kat"]
    documents = [json.loads(path.read_text(encoding="utf-8")) for path in (ROOT / "spec/v1/artifacts/schemas").glob("*.json")]
    registry = Registry().with_resources((doc["$id"], Resource.from_contents(doc)) for doc in documents)
    base = "https://arkret.org/v1/schemas/contact-operations.schema.json"
    source_key = Ed25519PublicKey.from_public_bytes(unb64u(section["source_public_key_b64u"]))
    rebuilt = deepcopy(fixture)
    rebuild_producer_vectors(rebuilt)
    if rebuilt["producer_signer_kat"] != section:
        raise SystemExit("Contact producer KAT differs from fixed conformance source inputs")
    for case in section["cases"]:
        signed = case["signed_object"]
        validator = Draft202012Validator({"$ref": base + "#/$defs/" + case["schema_def"]}, registry=registry)
        validator.validate(signed)
        unsigned = {k: v for k, v in signed.items() if k != "signature"}
        canonical = canonical_json(unsigned)
        if canonical != case["canonical_unsigned"] or digest(signed) != case["expected_signed_digest"]:
            raise SystemExit(case["name"] + ": signed object canonical bytes/digest drifted")
        source_key.verify(unb64u(signed["signature"]["signature"]), fact_bytes(case["schema_def"], unsigned))
        for mutation in section["negative_cases"]:
            tampered = deepcopy(signed)
            body = tampered.get("core", tampered)
            descriptor = body["producer_signer"]
            if mutation == "missing_producer_signer": del body["producer_signer"]
            elif mutation == "null_producer_signer": body["producer_signer"] = None
            elif mutation == "unknown_member": descriptor["algorithm"] = "Ed25519"
            elif mutation == "short_key": descriptor["public_key_base64url"] = b64u(bytes(31))
            elif mutation == "long_key": descriptor["public_key_base64url"] = b64u(bytes(33))
            elif mutation == "padded_key": descriptor["public_key_base64url"] += "="
            elif mutation == "noncanonical_key": descriptor["public_key_base64url"] = descriptor["public_key_base64url"][:-1] + "B"
            elif mutation == "substituted_method": descriptor["verification_method"] += "-other"
            elif mutation == "substituted_key": descriptor["public_key_base64url"] = b64u(bytes(32))
            else: raise SystemExit("unknown producer mutation")
            if mutation not in {"substituted_method", "substituted_key"} and validator.is_valid(tampered):
                raise SystemExit(case["name"] + ": schema accepted " + mutation)
            transcript = canonical_json({k:v for k,v in tampered.items() if k != "signature"}).encode()
            try:
                source_key.verify(unb64u(signed["signature"]["signature"]), fact_bytes(case["schema_def"], json.loads(transcript)))
            except InvalidSignature:
                pass
            else:
                raise SystemExit(case["name"] + ": source signature accepted " + mutation)
    receipts = [case["signed_object"] for case in section["cases"] if case["schema_def"] == "request_acceptance_receipt"]
    by_ref = {receipt["core"]["request_event_id"]: receipt for receipt in receipts}
    for case in fixture["cases"]:
        if case["name"] not in section["linked_round_cases"]: continue
        rows = case["contact_round"].get("requests", [case["contact_round"]])
        for row in rows:
            if row["request_acceptance_receipt_digest"] != digest(by_ref[row["request_event_id"]]):
                raise SystemExit(case["name"] + ": round does not bind complete signed receipt")


B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58_decode(text: str) -> bytes:
    number = 0
    for ch in text:
        idx = B58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError(f"invalid base58 character: {ch!r}")
        number = number * 58 + idx
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading = len(text) - len(text.lstrip("1"))
    return b"\x00" * leading + raw


def decode_did_key_ed25519_raw32(did: str) -> tuple[str, bytes]:
    if not did.startswith("did:key:z"):
        raise ValueError(f"not a did:key multibase Ed25519 DID: {did}")
    multikey = did.removeprefix("did:key:")
    decoded = b58_decode(multikey[1:])
    if len(decoded) != 34 or decoded[:2] != b"\xed\x01":
        raise ValueError(f"did:key multicodec prefix is not Ed25519 raw32: {did}")
    return ("ak:did_core:key:" + multikey, decoded[2:])


def project_did_core(did: str) -> str:
    if did.startswith("did:key:z"):
        core_id, _ = decode_did_key_ed25519_raw32(did)
        return core_id
    parts = did.split(":")
    if len(parts) >= 4 and parts[:2] == ["did", "webvh"] and parts[2]:
        return "ak:did_core:webvh:" + parts[2]
    raise ValueError(f"unsupported DID locator in Contact KAT: {did}")


def rebuild_delegated_actor_vectors(fixture: dict) -> None:
    """Add independent source-transcript vectors without rewriting round inputs."""
    direct = fixture["producer_signer_kat"]["cases"][0]["signed_object"]
    core = direct["core"]
    account = core["holder"]["account_id"]
    agent_did = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
    agent_core_id, _ = decode_did_key_ed25519_raw32(agent_did)
    agent_account = {"principal_id": agent_core_id, "station_id": account["station_id"]}
    agent = {"kind": "agent", "actor_id": {"kind": "account", "account_id": agent_account}, "controller_account_id": account}
    rows = []
    for branch in ("human", "agent_runtime", "agent_controller_device"):
        body = deepcopy(core)
        identity = {"actor_id": {"kind": "account", "account_id": deepcopy(account)}}
        if branch != "human":
            body["holder"] = deepcopy(agent)
            identity["actor_id"] = deepcopy(agent["actor_id"])
        if branch == "agent_runtime":
            body["producer_signer"]["verification_method"] = agent_did + "#runtime-key"
        if branch == "agent_controller_device":
            identity["executed_by"] = {"kind": "account", "account_id": deepcopy(account)}
            body["producer_signer"]["delegated_actor_did"] = agent_did
        signed = signed_fact({"core": body}, direct["signature"]["verification_method"], core["accepted_at"], REQUEST)
        rows.append({"name": branch, "event_identity": identity, "signed_request_receipt": signed,
                     "canonical_unsigned": canonical_json({k:v for k,v in signed.items() if k != "signature"})})
    fixture["delegated_actor_locator_kat"] = {
        "scope": "Closed producer branches, actual five-carrier conditional schema, did:key birth identity projection, birth-key substitution prohibition, and original source Station exact-Event signature coverage without public Agent DID history or private PCR reads. Event identity inputs are synthetic conformance projections; live HTTP/PG source admission custody, cross-event reuse rejection, revocation checks, and offline direction recovery are covered by SDK/server tests.",
        "cases": rows,
        "negative_cases": [
            "controller_missing_locator",
            "human_with_locator",
            "runtime_with_locator",
            "human_with_executor",
            "runtime_birth_key_substituted_for_runtime_key",
            "runtime_default_birth_fragment_rejected",
            "runtime_wrong_method_base_did",
            "null_locator",
            "core_instead_of_did",
            "wrong_agent_principal",
            "changed_locator_with_original_signature",
            "unregistered_descriptor_member",
            "wrong_controller_station",
            "wrong_executor_account",
            "wrong_actor_account",
        ],
    }


def check_delegated_actor_vectors(fixture: dict) -> None:
    section = fixture["delegated_actor_locator_kat"]
    rebuilt = deepcopy(fixture)
    rebuild_delegated_actor_vectors(rebuilt)
    if rebuilt["delegated_actor_locator_kat"] != section:
        raise SystemExit("delegated Actor locator KAT drifted")
    documents = [json.loads(path.read_text(encoding="utf-8")) for path in (ROOT / "spec/v1/artifacts/schemas").glob("*.json")]
    registry = Registry().with_resources((doc["$id"], Resource.from_contents(doc)) for doc in documents)
    base = "https://arkret.org/v1/schemas/contact-operations.schema.json"
    schema = next(doc for doc in documents if doc["$id"] == base)
    # Use all five actual carrier conditionals, not a second copy of their iff rules.
    conditionals = {branch["properties"]["kind"]["const"]: Draft202012Validator(
        {"$id": base, "$defs": schema["$defs"], "allOf": branch["allOf"]}, registry=registry)
        for branch in schema["$defs"]["peer_contact_submit_request_body"]["oneOf"][:5]}
    receipt_schema = Draft202012Validator({"$ref": base + "#/$defs/request_acceptance_receipt"}, registry=registry)
    source_key = Ed25519PublicKey.from_public_bytes(unb64u(TEST_PUBLIC_KEY))

    def valid(row: dict, carrier_kind: str | None = None) -> bool:
        signed = row["signed_request_receipt"]
        identity = row["event_identity"]
        receipt_schema.validate(signed)
        core = signed["core"]
        holder = core["holder"]
        expected_actor = ({"kind": "account", "account_id": holder["account_id"]}
                          if holder["kind"] == "human" else holder["actor_id"])
        if identity["actor_id"] != expected_actor:
            raise ValueError("source fact does not bind the exact Event actor")
        if holder["kind"] == "agent":
            controller = holder["controller_account_id"]
            if controller["station_id"] != expected_actor["account_id"]["station_id"]:
                raise ValueError("Agent and controller are different Station accounts")
            if "executed_by" in identity and identity["executed_by"] != {"kind": "account", "account_id": controller}:
                raise ValueError("Event executor is not the exact controller account")
        for kind, conditional in conditionals.items():
            if carrier_kind is not None and kind != carrier_kind: continue
            partial = {"signed_event": identity}
            if kind == "request": partial["request_receipt"] = signed
            elif kind in {"response", "reject"}:
                partial[kind + "_receipt"] = {"producer_signer": core["producer_signer"], "request_receipt": {"core": {"peer": core["holder"]}}}
            else: partial["lineage"] = {"issuer": core["holder"], "producer_signer": core["producer_signer"]}
            conditional.validate(partial)
        producer_signer = core["producer_signer"]
        method_did, sep, fragment = producer_signer["verification_method"].partition("#")
        if not sep or not fragment or "#" in fragment:
            raise ValueError("producer verification_method must carry a single local key fragment")
        locator = producer_signer.get("delegated_actor_did")
        if "executed_by" in identity:
            if locator is None:
                raise ValueError("delegated branch requires delegated_actor_did")
            if project_did_core(locator) != identity["actor_id"]["account_id"]["principal_id"]:
                raise ValueError("delegated_actor_did does not project to the exact Agent actor")
            if project_did_core(method_did) != identity["executed_by"]["account_id"]["principal_id"]:
                raise ValueError("controller-device verification_method does not project to executed_by")
        else:
            if locator is not None:
                raise ValueError("direct branch forbids delegated_actor_did")
            if project_did_core(method_did) != identity["actor_id"]["account_id"]["principal_id"]:
                raise ValueError("direct verification_method base DID does not project to Event.actor_id")
            if holder["kind"] == "agent":
                _, birth_raw32 = decode_did_key_ed25519_raw32(method_did)
                multikey = method_did.removeprefix("did:key:")
                if fragment == multikey:
                    raise ValueError("Agent runtime forbids repeating the default birth multibase fragment")
                if unb64u(producer_signer["public_key_base64url"]) == birth_raw32:
                    raise ValueError("Agent runtime forbids substituting the did:key birth key for the runtime key")
        transcript = canonical_json({k:v for k,v in signed.items() if k != "signature"}).encode()
        source_key.verify(unb64u(signed["signature"]["signature"]), fact_bytes(REQUEST, json.loads(transcript)))
        return True

    rows = {row["name"]: row for row in section["cases"]}
    for row in rows.values():
        valid(row)
        if row["canonical_unsigned"] != canonical_json({k:v for k,v in row["signed_request_receipt"].items() if k != "signature"}):
            raise SystemExit("delegated locator canonical bytes drifted")
    from jsonschema.exceptions import ValidationError
    for name in section["negative_cases"]:
        branch = "human" if name.startswith("human_") else "agent_runtime" if name.startswith("runtime_") else "agent_controller_device"
        row = deepcopy(rows[branch])
        descriptor = row["signed_request_receipt"]["core"]["producer_signer"]
        locator = rows["agent_controller_device"]["signed_request_receipt"]["core"]["producer_signer"]["delegated_actor_did"]
        _, birth_raw32 = decode_did_key_ed25519_raw32(locator)
        if name == "controller_missing_locator": del descriptor["delegated_actor_did"]
        elif name in {"human_with_locator", "runtime_with_locator"}: descriptor["delegated_actor_did"] = locator
        elif name == "human_with_executor": row["event_identity"]["executed_by"] = row["event_identity"]["actor_id"]
        elif name == "runtime_birth_key_substituted_for_runtime_key": descriptor["public_key_base64url"] = b64u(birth_raw32)
        elif name == "runtime_default_birth_fragment_rejected": descriptor["verification_method"] = locator + "#" + locator.removeprefix("did:key:")
        elif name == "runtime_wrong_method_base_did": descriptor["verification_method"] = "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#runtime-key"
        elif name == "null_locator": descriptor["delegated_actor_did"] = None
        elif name == "core_instead_of_did": descriptor["delegated_actor_did"] = "ak:did_core:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
        elif name == "wrong_agent_principal": descriptor["delegated_actor_did"] = "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
        elif name == "changed_locator_with_original_signature": descriptor["delegated_actor_did"] = "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
        elif name == "unregistered_descriptor_member": descriptor["actor_did"] = locator
        elif name == "wrong_controller_station": row["signed_request_receipt"]["core"]["holder"]["controller_account_id"]["station_id"] = "ak:did_core:webvh:z6mkotherstation"
        elif name == "wrong_executor_account": row["event_identity"]["executed_by"]["account_id"]["principal_id"] = "ak:did_core:webvh:z6mkothercontroller"
        elif name == "wrong_actor_account": row["event_identity"]["actor_id"]["account_id"]["station_id"] = "ak:did_core:webvh:z6mkotherstation"
        else: raise SystemExit("unknown delegated Actor mutation")
        # Re-sign every structural mutation so a failure proves the relevant
        # branch/core predicate rather than merely a stale signature/digest.
        if name != "changed_locator_with_original_signature":
            signed = row["signed_request_receipt"]
            row["signed_request_receipt"] = signed_fact({"core": signed["core"]}, signed["signature"]["verification_method"], signed["signature"]["created_at"], REQUEST)
        for carrier_kind in conditionals:
            try:
                valid(row, carrier_kind)
            except (ValidationError, ValueError, InvalidSignature):
                pass
            else:
                raise SystemExit("delegated Actor KAT accepted " + carrier_kind + ":" + name)
    print(f"Contact delegated Actor locator KAT: {len(rows)} signed branches and {len(section['negative_cases'])} negative mutations across {len(conditionals)} carrier conditionals OK")


def canonical_json(value: object) -> str:
    # The KAT deliberately uses only strings, arrays and objects, so this is
    # byte-identical to RFC 8785 without relying on number formatting behavior.
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def check_contact_round_kat_main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="regenerate linked producer/receipt/round vectors")
    args = parser.parse_args()
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    if args.write:
        rebuild_producer_vectors(fixture)
        rebuild_delegated_actor_vectors(fixture)
        FIXTURE.write_text(json.dumps(fixture, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    check_producer_vectors(fixture)
    check_delegated_actor_vectors(fixture)
    domain = fixture.get("domain")
    if domain != "ak.contact.round.v1":
        raise SystemExit(f"unexpected Contact round domain: {domain!r}")
    if fixture.get("minimum_independent_runners") != 2:
        raise SystemExit("Contact round KAT must require exactly two independent runners")

    round_ids: dict[str, str] = {}
    round_members: dict[str, list[object]] = {}
    for case in fixture.get("cases", []):
        name = case["name"]
        contact_round = case["contact_round"]
        members = contact_round.get("sorted_pair_member_ids")
        member_bytes = [canonical_json(member).encode() for member in members or []]
        if (
            not isinstance(members, list)
            or len(members) != 2
            or member_bytes != sorted(set(member_bytes))
        ):
            raise SystemExit(f"{name}: sorted_pair_member_ids is not canonical and distinct")
        if contact_round.get("kind") != "normal":
            raise SystemExit(f"{name}: only one signed request may establish a round")
        canonical = canonical_json(contact_round)
        if canonical != case["canonical_contact_round"]:
            raise SystemExit(f"{name}: canonical Contact round bytes drifted")
        preimage = f"{domain}\n{canonical}".encode()
        actual = f"sha256:{hashlib.sha256(preimage).hexdigest()}"
        if actual != case["expected_contact_round_id"]:
            raise SystemExit(f"{name}: expected {case['expected_contact_round_id']}, got {actual}")
        round_ids[name] = actual
        round_members[name] = members

    if not round_ids or round_ids != {case["name"]:case["expected_contact_round_id"] for case in fixture["cases"]}:
        raise SystemExit("missing or inconsistent Contact round")
    print("Contact round and signed producer vectors OK")
    return 0


# --- Consolidated from check_opaque_session_grant.py ---
"""Recompute opaque credentials and execute issuer-ledger conformance cases."""


import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import jsonschema
from cryptography.exceptions import InvalidSignature
if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from referencing import Registry, Resource

from tools.generators.lib.session_grant_reference import (
    GrantError, IssuerLedger, ath, canonical_public_jwk, canonical_scopes, credential_digest,
    grant_ref, jcs_text, secret_from_random, sign_dpop, strict_base64url,
    validate_metadata, validate_response_scopes, verify_dpop,
)


CHECK_OPAQUE_SESSION_GRANT_ROOT = Path(__file__).resolve().parents[2]
CHECK_OPAQUE_SESSION_GRANT_ARTIFACTS = CHECK_OPAQUE_SESSION_GRANT_ROOT / "spec/v1/artifacts"
CHECK_OPAQUE_SESSION_GRANT_FIXTURE_PATH = CHECK_OPAQUE_SESSION_GRANT_ARTIFACTS / "fixtures/session-grant-issuance-fixture.json"
CHECK_OPAQUE_SESSION_GRANT_CONTRACT_PATH = CHECK_OPAQUE_SESSION_GRANT_ARTIFACTS / "registry/contract-registry.json"
CLAIMS_SCHEMA_PATH = CHECK_OPAQUE_SESSION_GRANT_ARTIFACTS / "schemas/service-operation-dtos.schema.json"
COMMON_IDS_PATH = CHECK_OPAQUE_SESSION_GRANT_ARTIFACTS / "schemas/common-ids.schema.json"
REQUIRED_CASES = {
    "issue_response_loss_restart_exact_replay", "same_identity_different_intent",
    "replay_revalidates_current_holder", "replay_after_expiry", "replay_after_revoke",
    "refresh_response_loss_restart_exact_replay", "refresh_changed_intent_cannot_fork",
    "recovery_cannot_refresh", "cross_issuer_same_id_isolated", "cross_audience_rejected",
    "known_request_result_gc_fails_closed", "superseded_credential_not_normal_authority",
    "recovery_scope_projection_and_replay", "refresh_uses_narrowed_successor_scope_and_replays_it",
}
REQUIRED_METADATA = {
    "id", "issuer_id", "account_id", "audience_id", "scopes", "not_before", "expires_at",
    "session_anchor_at", "session_chain_handle", "session_public_key", "cnf_jkt", "credential_class", "holder_binding",
}


def check_opaque_session_grant_load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def validator(definition: str, metadata_schema: dict[str, Any], common_ids: dict[str, Any]) -> jsonschema.Draft202012Validator:
    resources = {
        path.resolve().as_uri(): Resource.from_contents(check_opaque_session_grant_load_json(path))
        for path in (CHECK_OPAQUE_SESSION_GRANT_ARTIFACTS / "schemas").glob("*.schema.json")
    }
    resources[CLAIMS_SCHEMA_PATH.resolve().as_uri()] = Resource.from_contents(metadata_schema)
    resources[COMMON_IDS_PATH.resolve().as_uri()] = Resource.from_contents(common_ids)
    registry = Registry().with_resources(resources.items())
    source, fragment = definition.split("#", 1)
    return jsonschema.Draft202012Validator({"$ref": (CHECK_OPAQUE_SESSION_GRANT_ARTIFACTS / source).resolve().as_uri() + "#" + fragment}, registry=registry)


def _contract_errors(registry: dict[str, Any], schema: dict[str, Any], common: dict[str, Any]) -> list[str]:
    errors = []
    section = registry.get("id_kind_registry", {})
    contract = section.get("issuer_record_identity_contract", {})
    expected = {
        "id_form": "issuer_allocated", "identity_authority": "issuer_record",
        "record_identity_fields": ["issuer_id", "id"], "secret_bytes": 32,
        "secret_encoding": "base64url_no_padding",
        "secret_schema_ref": "schemas/common-ids.schema.json#/$defs/session_grant_secret",
        "reference_schema_ref": "schemas/common-ids.schema.json#/$defs/session_grant_ref",
        "metadata_schema_ref": "schemas/service-operation-dtos.schema.json#/$defs/SessionGrantMetadata",
    }
    for name, value in expected.items():
        if contract.get(name) != value:
            errors.append(f"issuer contract {name} must be {value!r}")
    rows = [row for row in section.get("id_kinds", []) if row.get("kind") == "session_grant"]
    if len(rows) != 1 or rows[0].get("id_form") != "issuer_allocated" or rows[0].get("identity_authority") != "issuer_record":
        errors.append("session_grant row must have one issuer-allocated issuer-record identity")
    defs = schema.get("$defs", {})
    metadata = defs.get("SessionGrantMetadata", {})
    if not REQUIRED_METADATA <= set(metadata.get("required", [])):
        errors.append("SessionGrantMetadata omits required authority material")
    if metadata.get("additionalProperties") is not False:
        errors.append("SessionGrantMetadata must be closed")
    reference = common.get("$defs", {}).get("session_grant_ref", {})
    if set(reference.get("required", [])) != {"issuer_id", "id"} or reference.get("additionalProperties") is not False:
        errors.append("portable SessionGrantRef must close issuer_id and id")
    return errors


def run_ledger_cases(fixture: dict[str, Any], response_schema: jsonschema.Draft202012Validator | None = None) -> list[str]:
    errors = []
    vectors = {row["name"]: row for row in fixture["accepted_vectors"]}
    cases = fixture.get("ledger_cases")
    if not isinstance(cases, list) or not cases:
        return ["ledger_cases must execute non-empty state transitions"]
    names = [case.get("name") for case in cases if isinstance(case, dict)]
    if len(names) != len(set(names)) or not REQUIRED_CASES <= set(names):
        errors.append("ledger_cases must cover every required replay/refresh/issuer transition once")
    for case in cases:
        ledger = IssuerLedger()
        outcomes: dict[int, dict[str, Any]] = {}
        steps = case.get("steps")
        if not isinstance(steps, list) or not steps:
            errors.append(f"{case.get('name')}: empty steps")
            continue
        for index, step in enumerate(steps):
            label = f"{case.get('name')}[{index}]"
            if step.get("op") == "restart":
                ledger = IssuerLedger.restore(json.loads(json.dumps(ledger.export())))
                continue
            if step.get("op") == "forget_outcome":
                ledger.operations[(step["issuer_id"], "issue", step["request_id"])] = None
                continue
            expected = step.get("expect")
            if not isinstance(expected, str) or not expected:
                errors.append(f"{label}: missing executable expected result")
                continue
            result = None
            try:
                row = vectors[step["vector"]]
                metadata = copy.deepcopy(row["metadata"])
                random_source = lambda size, row=row: bytes.fromhex(row["random_bytes_hex"])
                if step["op"] == "issue":
                    if "source_scopes" in step:
                        source = step["source_scopes"]
                        if source == metadata["scopes"]:
                            errors.append(f"{label}: source scopes must exercise canonicalization")
                        metadata["scopes"] = canonical_scopes(source)
                    result = ledger.issue(metadata, step["request_id"], step["intent"], step["now"], holder_current=step["holder_current"], random_source=random_source)
                elif step["op"] == "refresh":
                    predecessor = vectors[step["predecessor"]]
                    result = ledger.refresh(predecessor["metadata"]["issuer_id"], predecessor["session_grant"], metadata, step["intent"], step["now"], holder_current=step["holder_current"], random_source=random_source)
                elif step["op"] == "revoke":
                    ledger.revoke(row["session_grant_ref"], caller_current=True)
                elif step["op"] == "introspect":
                    result = ledger.introspect(step.get("issuer_id", metadata["issuer_id"]), row["session_grant"], step.get("audience_id", metadata["audience_id"]), step.get("now", "2026-08-08T12:00:00.000Z"))
                else:
                    raise GrantError("unknown_operation")
                actual = "success"
            except GrantError as exc:
                actual = str(exc)
            except (KeyError, ValueError, TypeError) as exc:
                errors.append(f"{label}: malformed case: {exc}")
                continue
            if actual != expected:
                errors.append(f"{label}: expected {expected}, got {actual}")
            if isinstance(result, dict):
                outcomes[index] = result
                if step["op"] in {"issue", "refresh"}:
                    response = result["response"]
                    try:
                        validate_response_scopes(response, row["metadata"])
                    except GrantError as exc:
                        errors.append(f"{label}: {exc}")
                    if response_schema is not None:
                        errors.extend(f"{label} response schema: {error.message}" for error in response_schema.iter_errors(response))
            if "same_outcome_as" in step and result != outcomes.get(step["same_outcome_as"]):
                errors.append(f"{label}: replay changed the exact persisted outcome")
            if "expect_records" in step and len(ledger.records) != step["expect_records"]:
                errors.append(f"{label}: unexpected durable record count")
            if "expect_draws" in step and ledger.draws != step["expect_draws"]:
                errors.append(f"{label}: replay consumed fresh randomness")
    if response_schema is not None:
        recovery = vectors["recovery_candidate"]
        metadata = recovery["metadata"]
        response = IssuerLedger().issue(
            metadata, "scope-response", {}, metadata["not_before"], holder_current=True,
            random_source=lambda size: bytes.fromhex(recovery["random_bytes_hex"]),
        )["response"]
        negatives = fixture.get("scope_response_negative_cases", [])
        if {case["name"] for case in negatives} != {"reversed", "duplicate", "missing", "extra"} or len(negatives) != 4:
            errors.append("scope response negatives must cover reverse order, duplicate, missing and extra")
        for case in negatives:
            changed = {**response, "granted_scope": case["granted_scope"]}
            if response_schema.is_valid(changed) != case["schema_valid"]:
                errors.append(f"{case['name']}: mismatched response schema result")
            try:
                validate_response_scopes(changed, metadata)
            except GrantError as exc:
                if str(exc) != "response_scope_mismatch":
                    errors.append(f"{case['name']}: incorrect response rejection: {exc}")
            else:
                errors.append(f"{case['name']}: mismatched scope response was accepted")
            if case["name"] in {"reversed", "duplicate"}:
                try:
                    validate_metadata({**metadata, "scopes": changed["granted_scope"]})
                except GrantError as exc:
                    if str(exc) != "noncanonical_scopes":
                        errors.append(f"{case['name']}: incorrect metadata rejection: {exc}")
                else:
                    errors.append(f"{case['name']}: metadata accepted a noncanonical scope list")
    return errors


def check_proofs(fixture: dict[str, Any], schema: dict[str, Any], common: dict[str, Any]) -> list[str]:
    errors = []
    row = fixture["dpop_kat"]
    expected = sign_dpop(bytes.fromhex(row["public_test_seed_hex"]), row["session_grant"], row["method"], row["uri"], row["iat"], row["jti"], row["nonce"])
    if row["proof_jwt"] != expected or row["expected_ath"] != ath(row["session_grant"]):
        errors.append("DPoP signing input/signature/ASCII ath KAT drift")
    metadata = fixture["accepted_vectors"][0]["metadata"]
    try:
        verify_dpop(row["proof_jwt"], row["session_grant"], metadata, row["method"], row["uri"], row["iat"], set(), row["nonce"])
    except GrantError as exc:
        errors.append(f"DPoP positive: {exc}")
    possession = fixture["accepted_device_possession"]
    proof = copy.deepcopy(possession["proof"])
    signature = strict_base64url(proof.pop("signature"), 64)
    signing = (proof["context"] + "\n" + jcs_text(proof)).encode()
    if signing.decode() != possession["signing_input_utf8"]:
        errors.append("accepted-device signing input drift")
    expected_digest = "sha256:" + hashlib.sha256(jcs_text(possession["intent"]).encode()).hexdigest()
    if proof["session_intent_digest"] != expected_digest:
        errors.append("accepted-device complete issue intent digest mismatch")
    try:
        Ed25519PublicKey.from_public_bytes(strict_base64url(possession["public_key_b64u"], 32)).verify(signature, signing)
    except InvalidSignature:
        errors.append("accepted-device signature invalid")
    if proof["holder_jkt"] != metadata["cnf_jkt"] or proof["account_id"] != metadata["account_id"]:
        errors.append("accepted-device authority/transport holder mismatch")
    validator_ = validator("schemas/service-operation-dtos.schema.json#/$defs/AcceptedDevicePossessionProof", schema, common)
    errors.extend("accepted-device schema: " + error.message for error in validator_.iter_errors(possession["proof"]))
    return errors


def check_documents(fixture: dict[str, Any], contract_registry: dict[str, Any],
                    metadata_schema: dict[str, Any], common_ids: dict[str, Any]) -> list[str]:
    errors = _contract_errors(contract_registry, metadata_schema, common_ids)
    if fixture.get("identity_contract_ref") != "registry/id-kind-registry.json#/issuer_record_identity_contract":
        errors.append("fixture identity_contract_ref drift")
    canonical_jwk = fixture.get("canonical_public_jwk")
    try:
        parsed, canonical = canonical_public_jwk(canonical_jwk)
        if canonical != canonical_jwk:
            errors.append("canonical_public_jwk is not exact JCS")
        inputs = fixture.get("equivalent_non_canonical_jwk_inputs")
        if not isinstance(inputs, list) or len(inputs) < 2:
            errors.append("equivalent public JWK inputs must be exercised")
        else:
            for item in inputs:
                candidate, normalized = canonical_public_jwk(item)
                if candidate != parsed or normalized != canonical:
                    errors.append("equivalent JWK input changes the parsed public key")
    except (GrantError, TypeError) as exc:
        errors.append(f"canonical_public_jwk: {exc}")
    validators = {
        "metadata": validator("schemas/service-operation-dtos.schema.json#/$defs/SessionGrantMetadata", metadata_schema, common_ids),
        "secret": validator("schemas/common-ids.schema.json#/$defs/session_grant_secret", metadata_schema, common_ids),
        "ref": validator("schemas/common-ids.schema.json#/$defs/session_grant_ref", metadata_schema, common_ids),
    }
    rows = fixture.get("accepted_vectors")
    if not isinstance(rows, list) or len(rows) < 4:
        return errors + ["accepted_vectors must exercise independent human/Agent/recovery/issuer records"]
    by_name = {}
    seen_refs = set()
    for row in rows:
        try:
            name = row["name"]
            if name in by_name:
                errors.append(f"duplicate accepted vector {name}")
            by_name[name] = row
            metadata = row["metadata"]
            validate_metadata(metadata)
            secret = secret_from_random(bytes.fromhex(row["random_bytes_hex"]))
            ref = grant_ref(metadata["issuer_id"], metadata["id"])
            expected = {
                "canonical_metadata_utf8": jcs_text(metadata), "session_grant": secret,
                "session_grant_ref": ref, "credential_digest": credential_digest(secret), "dpop_ath": ath(secret),
            }
            for field, value in expected.items():
                if row.get(field) != value:
                    errors.append(f"{name}: {field} mismatch")
            for kind, document in (("metadata", metadata), ("secret", secret), ("ref", ref)):
                errors.extend(f"{name} {kind} schema: {error.message}" for error in validators[kind].iter_errors(document))
            if (metadata["issuer_id"], metadata["id"]) in seen_refs:
                errors.append(f"{name}: duplicate issuer-scoped identity")
            seen_refs.add((metadata["issuer_id"], metadata["id"]))
        except (KeyError, TypeError, ValueError) as exc:
            errors.append(f"accepted vector invalid: {exc}")
    negatives = fixture.get("credential_binding_negative_cases")
    if not isinstance(negatives, list) or len(negatives) < 6:
        errors.append("credential binding negatives must execute all holder/class closures")
    else:
        for case in negatives:
            try:
                candidate = copy.deepcopy(by_name[case["base_vector"]]["metadata"])
                for field in case.get("omit", []):
                    candidate.pop(field, None)
                candidate.update(copy.deepcopy(case.get("set", {})))
                if validators["metadata"].is_valid(candidate):
                    errors.append(f"{case['name']}: invalid credential binding passed actual schema")
            except (KeyError, TypeError) as exc:
                errors.append(f"malformed binding negative: {exc}")
    response_schema = validator("schemas/service-operation-dtos.schema.json#/$defs/SessionGrantResponseBody", metadata_schema, common_ids)
    errors.extend(run_ledger_cases(fixture, response_schema))
    errors.extend(check_proofs(fixture, metadata_schema, common_ids))
    return errors


# --- Consolidated from check_session_grant_kat.py ---
#!/usr/bin/env python3
"""Recompute opaque SessionGrant KATs and retained independent holder proofs."""


import copy
import hashlib
import json
import sys
from pathlib import Path

CHECK_SESSION_GRANT_KAT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CHECK_SESSION_GRANT_KAT_ROOT))

ARTIFACTS = CHECK_OPAQUE_SESSION_GRANT_ARTIFACTS
CONTRACT_PATH = CHECK_OPAQUE_SESSION_GRANT_CONTRACT_PATH
FIXTURE_PATH = CHECK_OPAQUE_SESSION_GRANT_FIXTURE_PATH
load_json = check_opaque_session_grant_load_json
from tools.generators.lib.session_grant_reference import jcs_text, strict_base64url as _strict_base64url


def check_repository() -> list[str]:
    errors = check_documents(
        load_json(FIXTURE_PATH), load_json(CONTRACT_PATH),
        load_json(CLAIMS_SCHEMA_PATH), load_json(COMMON_IDS_PATH),
    )
    errors.extend(check_agent_initial_proof())
    return errors


def check_agent_initial_proof() -> list[str]:
    from datetime import datetime, timedelta
    import jsonschema
    from referencing import Registry, Resource
    from tools.generators.lib.native_proof import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature

    row = load_json(FIXTURE_PATH)["agent_initial_proof"]
    request = copy.deepcopy(row["request"])
    schemas = CLAIMS_SCHEMA_PATH.parent
    registry = Registry().with_resources(
        (path.as_uri(), Resource.from_contents(load_json(path)))
        for path in schemas.glob("*.json")
    )
    validator = jsonschema.Draft202012Validator(
        {"$ref": CLAIMS_SCHEMA_PATH.as_uri() + "#/$defs/AgentSessionGrantRequestBody"},
        registry=registry,
    )
    errors = [f"agent request schema: {e.message}" for e in validator.iter_errors(request)]
    forbidden_device_request = copy.deepcopy(request)
    forbidden_device_request["device_id"] = "ak:device:0196419b-0000-7000-8000-000000000001"
    if validator.is_valid(forbidden_device_request):
        errors.append("agent request accepts forbidden synthetic device_id")
    holder_validator = jsonschema.Draft202012Validator(
        {"$ref": (schemas / "principal-operations.schema.json").as_uri() + "#/$defs/session_grant_holder_binding"},
        registry=registry,
    )
    agent_holder = {
        "kind": "agent_runtime",
        "agent_id": request["agent_account_id"]["principal_id"],
        "agent_key_authorization_event_id": request["agent_key_authorization_event_id"],
        "verification_method": request["proof"]["verification_method"],
    }
    if not holder_validator.is_valid(agent_holder):
        errors.append("agent holder binding rejects the canonical three-field endpoint")
    if holder_validator.is_valid(dict(agent_holder, device_id=forbidden_device_request["device_id"])):
        errors.append("agent holder binding accepts forbidden synthetic device_id")
    proof = request["proof"]
    signature = _strict_base64url(proof.pop("signature"), 64)
    digest = proof.pop("request_canonical_digest")
    canonical_request = jcs_text(request)
    if canonical_request != row["request_canonical_bytes_utf8"]:
        errors.append("agent request canonical bytes mismatch")
    if digest != row["request_digest"] or digest != "sha256:" + hashlib.sha256(canonical_request.encode()).hexdigest():
        errors.append("agent request digest mismatch")
    proof["request_canonical_digest"] = digest
    prefix = b"ak.agent_session_grant_request_signature.v1\n"
    proof_bytes = jcs_text(proof).encode()
    if proof_bytes.decode() != row["proof_canonical_bytes_utf8"]:
        errors.append("agent proof canonical bytes mismatch")
    public = Ed25519PublicKey.from_public_bytes(_strict_base64url(row["runtime_public_key_b64u"], 32))
    try:
        public.verify(signature, prefix + proof_bytes)
    except InvalidSignature:
        errors.append("agent proof signature invalid")
    import base64
    thumbprint = hashlib.sha256(jcs_text(row["holder_public_jwk"]).encode()).digest()
    if proof["holder_jkt"] != base64.urlsafe_b64encode(thumbprint).decode().rstrip("="):
        errors.append("long-term Agent proof must bind the HTTP holder")
    for field in ("holder_jkt", "operation", "http_method", "canonical_target_uri", "issuer_id", "audience_id"):
        changed = dict(proof, **{field: proof[field] + "x"})
        try:
            public.verify(signature, prefix + jcs_text(changed).encode())
            errors.append(f"Agent proof accepted a changed {field}")
        except InvalidSignature:
            pass
    changed = dict(proof, issued_at="2026-09-09T00:00:00.001Z")
    try:
        public.verify(signature, prefix + jcs_text(changed).encode())
        errors.append("agent proof accepted a changed signed time")
    except InvalidSignature:
        pass
    for field in ("issued_at", "expires_at"):
        invalid = copy.deepcopy(row["request"])
        del invalid["proof"][field]
        if validator.is_valid(invalid):
            errors.append(f"agent schema accepts missing {field}")
    invalid = copy.deepcopy(row["request"])
    invalid["proof"]["nonce"] = "forbidden"
    if validator.is_valid(invalid):
        errors.append("agent schema accepts extra nonce")
    for case in row["time_cases"]:
        issued = datetime.fromisoformat(case.get("issued_at", proof["issued_at"]))
        expires = datetime.fromisoformat(case.get("expires_at", proof["expires_at"]))
        now = datetime.fromisoformat(case["now"])
        accepted = timedelta(0) < expires-issued <= timedelta(seconds=300) and issued <= now+timedelta(seconds=30) and now < expires
        if accepted != case["accepted"]:
            errors.append(f"agent time case {case['name']} mismatch")
    return errors


def check_session_grant_kat_main() -> int:
    try:
        errors = check_repository()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"session-grant KAT checker failed to load inputs: {exc}", file=sys.stderr)
        return 1
    for error in errors:
        print(f"session-grant KAT: {error}", file=sys.stderr)
    if errors:
        print(f"session-grant KAT: {len(errors)} error(s)", file=sys.stderr)
        return 1
    print("session-grant KAT: opaque bytes, issuer ledger transitions, schemas and holder proofs verified")
    return 0


# --- Consolidated from check_applet_delivery_authentication_kat.py ---
#!/usr/bin/env python3
"""Recompute the Applet delivery-authentication record KAT.

`applet-integration.md` §7.3.1 fixes a closed 14-member record that the receiver
derives from the verified HTTP message, and pins its digest to

    "sha256:" + lowerhex(SHA256(UTF8(domain + LF) || RFC8785_JCS(record without only created/expires)))

The conformance vector asserted `delivery_authentication_record_digest_is_domain_separated`
while carrying only a digest string: no record, no preimage, and nothing that
recomputes either.  A digest nobody can derive proves domain separation the way
a comment proves a lock.  This checker derives the record from the fixture's own
verified-request fields, rebuilds the preimage bytes, and requires the pinned
digest to be the one that falls out.

It lives outside the artifact lint for the same reason the SessionGrant KAT does:
it owns byte-level cryptographic construction, not registry shape.
"""


import hashlib
import json
import sys
from pathlib import Path
from typing import Any

CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_ROOT))

from tools.generators.lib.reference_json import jcs_text

SPEC = CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_ROOT / "spec" / "v1"
CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_ARTIFACTS = SPEC / "artifacts"
CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_CONTRACT_PATH = CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_ARTIFACTS / "registry" / "contract-registry.json"
GENERATED_OPERATION_PATH = CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_ARTIFACTS / "registry" / "operation-registry.json"
SIGNATURE_ALG_PATH = CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_ARTIFACTS / "registry" / "signature-alg-registry.json"
CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_FIXTURE_PATH = CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_ARTIFACTS / "fixtures" / "final-conformance-closure-fixture.json"
PROSE_PATH = SPEC / "zh" / "extensions" / "applet-integration.md"

OPERATION_ID = "ak.edge.applet.transaction.command.submit.v1"
CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_VECTOR_ID = "ak.vector.applet.transaction_delivery_authentication_record_digest.v1"
DIRECTIONS = {"node_to_applet", "applet_to_arkret_inbound"}

# `applet-integration.md` §7.3.1: MUST NOT append Signature bytes, raw
# Signature-Input strings, webhook auth config, request digests, or any other
# unlisted members.  The closed member set already excludes them; naming them
# makes the failure say which prohibition was broken.
FORBIDDEN_MEMBERS = {
    "signature",
    "signature_bytes",
    "signature_input",
    "webhook_signature_policy",
    "request_digest",
    "domain",
    "profile",
}

RECORD_KEY = "delivery_authentication_record"
PREIMAGE_KEY = "delivery_authentication_record_canonical_bytes_utf8"
DIGEST_KEY = "delivery_authentication_record_digest"


def check_applet_delivery_authentication_kat_load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def record_digest(domain: str, record: dict[str, Any]) -> tuple[str, str]:
    """Return (canonical record bytes, "sha256:" digest) for one record.

    The returned text is JCS(record without only created/expires). The domain is a prefix of the hash
    input, never a member of the record, so the fixture states the two halves
    separately and the artifact lint's stated-preimage pair re-checks the
    separator independently of this KAT.
    """
    canonical = jcs_text({key: value for key, value in record.items()
                          if key not in {"created", "expires"}})
    digest = hashlib.sha256((domain + "\n" + canonical).encode("utf-8")).hexdigest()
    return canonical, f"sha256:{digest}"


def _service_signature(contract: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    operations = contract.get("operation_registry", {}).get("operations", [])
    matches = [
        operation
        for operation in operations
        if isinstance(operation, dict) and operation.get("operation") == OPERATION_ID
    ]
    if len(matches) != 1:
        errors.append(
            f"contract-registry.json must declare exactly one {OPERATION_ID}, found {len(matches)}"
        )
        return {}, errors
    signature = matches[0].get("auth_requirements", {}).get("service_signature")
    if not isinstance(signature, dict):
        errors.append(f"{OPERATION_ID} declares no service_signature contract")
        return {}, errors
    return signature, errors


def _record_contract(contract: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    signature, errors = _service_signature(contract)
    if not signature:
        return {}, errors
    record = signature.get(RECORD_KEY)
    if not isinstance(record, dict):
        errors.append(f"{OPERATION_ID} declares no {RECORD_KEY} contract")
        return {}, errors
    return record, errors


def check_projection(contract: dict[str, Any], generated: dict[str, Any]) -> list[str]:
    """The generated operation registry is a projection, not a second source."""
    errors: list[str] = []
    source, source_errors = _record_contract(contract)
    errors.extend(source_errors)
    if not source:
        return errors
    matches = [
        operation
        for operation in generated.get("operations", [])
        if isinstance(operation, dict) and operation.get("operation") == OPERATION_ID
    ]
    if len(matches) != 1:
        errors.append(
            f"operation-registry.json must project exactly one {OPERATION_ID}, found {len(matches)}"
        )
        return errors
    projected = (
        matches[0]
        .get("auth_requirements", {})
        .get("service_signature", {})
        .get(RECORD_KEY)
    )
    if projected != source:
        errors.append(
            f"operation-registry.json {RECORD_KEY} projection differs from contract-registry.json"
        )
    return errors


def check_prose(contract: dict[str, Any], prose: str) -> list[str]:
    """The prose owns the obligation; the contract must quote, not paraphrase."""
    errors: list[str] = []
    source, source_errors = _record_contract(contract)
    errors.extend(source_errors)
    if not source:
        return errors
    domain = source.get("digest_domain")
    if not isinstance(domain, str) or domain not in prose:
        errors.append(f"applet-integration.md does not carry digest domain {domain!r}")
    for field in source.get("closed_fields", []):
        if field not in prose:
            errors.append(f"applet-integration.md never names closed field {field!r}")
    # The domain separates only as a UTF-8 prefix: §7.3.1 forbids inserting it
    # into the record as a `domain` / `profile` member and hashing JCS(record).
    if f'UTF8("{domain}' not in prose:
        errors.append(
            "applet-integration.md does not state the UTF8(domain || LF) prefix construction"
        )
    return errors


def _derived_expectations(transaction: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """The record members the fixture's verified request already determines.

    Only members whose value the request itself fixes are returned; the fixture
    is the authority for the rest (key digest, epoch, label).
    """
    install = case.get("active_install", {})
    expected = {
        "operation": OPERATION_ID if (transaction.get("method"), transaction.get("path"))
        == ("POST", "/_arkret/edge/applets/transactions") else None,
        "source_id": transaction.get("source_id_header"),
        "destination_id": transaction.get("destination_id_header"),
        "verification_method": transaction.get("keyid"),
        "idempotency_key": transaction.get("idempotency_key"),
        "content_digest": transaction.get("content_digest"),
        "covered_components": transaction.get("covered_components"),
        "created": transaction.get("created"),
        "expires": transaction.get("expires"),
        "registration_epoch": transaction.get("registration_epoch")
        or install.get("registration_epoch"),
    }
    return {key: value for key, value in expected.items() if value is not None}


def check_record(
    name: str,
    record: Any,
    declared_digest: Any,
    declared_preimage: Any,
    contract: dict[str, Any],
    required_components: list[str],
    transaction: dict[str, Any],
    case: dict[str, Any],
    algorithms: set[str],
) -> list[str]:
    errors: list[str] = []
    if not isinstance(record, dict):
        return [f"{name}: {RECORD_KEY} must be an object"]

    closed = contract.get("closed_fields", [])
    present = set(record)
    missing = [field for field in closed if field not in present]
    extra = sorted(present - set(closed))
    if missing:
        errors.append(f"{name}: record omits closed member(s) {missing}")
    if extra:
        errors.append(f"{name}: record carries member(s) outside the closed set: {extra}")
    for member in sorted(present & FORBIDDEN_MEMBERS):
        errors.append(f"{name}: record carries forbidden member {member!r}")

    if record.get("direction") not in DIRECTIONS:
        errors.append(f"{name}: direction {record.get('direction')!r} is not one of {sorted(DIRECTIONS)}")
    if record.get("signature_algorithm") not in algorithms:
        errors.append(
            f"{name}: signature_algorithm {record.get('signature_algorithm')!r} "
            "is not an active http_message_signature_algorithm"
        )

    for key, value in _derived_expectations(transaction, case).items():
        if key in record and record[key] != value:
            errors.append(
                f"{name}: record {key}={record[key]!r} does not match the verified request {value!r}"
            )

    # The required set lives on the service_signature contract, one level above
    # the record: the record states what the receiver actually verified, and the
    # contract states the floor it may not fall below.
    required = required_components
    covered = record.get("covered_components")
    if isinstance(covered, list):
        absent = [component for component in required if component not in covered]
        if absent:
            errors.append(f"{name}: covered_components omits required component(s) {absent}")
    elif "covered_components" in closed:
        errors.append(f"{name}: covered_components must be an ordered list")

    domain = contract.get("digest_domain")
    if not isinstance(domain, str):
        return errors + [f"{name}: contract declares no digest_domain"]
    preimage, digest = record_digest(domain, record)
    if declared_digest != digest:
        errors.append(
            f"{name}: pinned digest {declared_digest!r} is not the recomputed {digest!r}"
        )
    if declared_preimage is not None and declared_preimage != preimage:
        errors.append(f"{name}: pinned canonical bytes do not match the recomputed JCS bytes")
    return errors


def _scenario_components(
    contract_registry: dict[str, Any],
    signature: dict[str, Any],
) -> tuple[list[str], list[str]]:
    """Resolve the required covered set through the canonical signature contract.

    The operation names a scenario
    and the scenario owns the components, so this checker resolves the same way a
    receiver does instead of reading a copy that no longer exists.
    """
    scenario_id = signature.get("signature_scenario_id")
    if not isinstance(scenario_id, str):
        return [], [f"{OPERATION_ID} service_signature names no signature_scenario_id"]
    registry = contract_registry.get("http_signature_contract_registry")
    if not isinstance(registry, dict):
        return [], ["contract-registry.json carries no http_signature_contract_registry"]
    scenario = next(
        (
            row
            for row in registry.get("scenarios", [])
            if isinstance(row, dict) and row.get("scenario_id") == scenario_id
        ),
        None,
    )
    if scenario is None:
        return [], [f"{OPERATION_ID} names unregistered signature scenario {scenario_id}"]
    components = set(registry.get("common_contract", {}).get("covered_components", []))
    components.update(scenario.get("additional_covered_components", []))
    components.update(
        row.get("component")
        for row in scenario.get("conditional_covered_components", [])
        if isinstance(row, dict)
    )
    # Both registered delivery KATs are same-domain Applet POSTs.
    # The service scenario also covers cross-domain and provider requests.
    components.difference_update({
        "source-trust-domain", "destination-trust-domain", "provider-id", "mimi-room-uri", "@query",
    })
    components.discard(None)
    if not components:
        return [], [f"{scenario_id} resolves to an empty covered set"]
    return sorted(components), []


def check_fixture(
    contract: dict[str, Any],
    fixture: dict[str, Any],
    signature_algorithms: dict[str, Any],
) -> list[str]:
    errors: list[str] = []
    signature, signature_errors = _service_signature(contract)
    errors.extend(signature_errors)
    source = signature.get(RECORD_KEY) if signature else None
    if not isinstance(source, dict):
        if signature:
            errors.append(f"{OPERATION_ID} declares no {RECORD_KEY} contract")
        return errors
    required_components, resolve_errors = _scenario_components(contract, signature)
    errors.extend(resolve_errors)

    algorithms = {
        row.get("http_message_signature_algorithm")
        for row in signature_algorithms.get("algorithms", [])
        if isinstance(row, dict) and row.get("status") == "active"
    }
    algorithms.discard(None)

    cases = [
        case
        for case in fixture.get("cases", [])
        if isinstance(case, dict) and case.get("vector") == CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_VECTOR_ID
    ]
    if len(cases) != 1:
        return errors + [f"{CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_FIXTURE_PATH.name} must carry exactly one {CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_VECTOR_ID} case"]
    case = cases[0]
    transactions = {
        transaction.get("name"): transaction
        for transaction in case.get("transactions", [])
        if isinstance(transaction, dict)
    }
    valid = transactions.get("valid_inbound", {})
    if _derived_expectations(valid, case).get("operation") != OPERATION_ID:
        errors.append("valid_inbound: method and path must identify the registered Applet operation")
    unsigned_target = transactions.get("target_uri_not_covered", {})
    if (
        _derived_expectations(unsigned_target, case).get("operation") != OPERATION_ID
        or "@target-uri" in unsigned_target.get("covered_components", [])
        or unsigned_target.get("expected", {}).get("reason") != "http_signature_invalid"
    ):
        errors.append("target_uri_not_covered: the registered route must require target URI coverage")

    digests: dict[str, Any] = {}
    carriers = 0
    for name, transaction in transactions.items():
        for holder in (transaction.get("expected", {}), transaction):
            if not isinstance(holder, dict) or RECORD_KEY not in holder:
                continue
            carriers += 1
            digests[name] = holder.get(DIGEST_KEY)
            errors.extend(
                check_record(
                    name,
                    holder.get(RECORD_KEY),
                    holder.get(DIGEST_KEY),
                    holder.get(PREIMAGE_KEY),
                    source,
                    required_components,
                    transaction,
                    case,
                    algorithms,
                )
            )
            break
    if carriers == 0:
        errors.append(
            f"{CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_FIXTURE_PATH.name}: the vector asserts a domain-separated digest but "
            f"carries no {RECORD_KEY} to recompute it from"
        )

    # Replay equality is digest equality (§7.3.1): the cached delivery and the
    # byte-identical replay must agree, and the body-drift delivery must not.
    accepted = digests.get("valid_inbound")
    replay = transactions.get("exact_replay", {}).get(DIGEST_KEY)
    if accepted is not None and replay is not None and replay != accepted:
        errors.append("exact_replay: cached digest differs from the accepted delivery")
    drift = digests.get("idempotency_body_drift")
    if accepted is not None and drift is not None and drift == accepted:
        errors.append(
            "idempotency_body_drift: recomputed digest equals the cached one, so "
            "duplicate_conflict could not be detected"
        )
    return errors


def check_applet_delivery_authentication_kat_check_documents(
    contract: dict[str, Any],
    generated: dict[str, Any],
    prose: str,
    fixture: dict[str, Any],
    signature_algorithms: dict[str, Any],
) -> list[str]:
    return (
        check_projection(contract, generated)
        + check_prose(contract, prose)
        + check_fixture(contract, fixture, signature_algorithms)
    )


def check_applet_delivery_authentication_kat_main() -> int:
    errors = check_applet_delivery_authentication_kat_check_documents(
        check_applet_delivery_authentication_kat_load_json(CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_CONTRACT_PATH),
        check_applet_delivery_authentication_kat_load_json(GENERATED_OPERATION_PATH),
        PROSE_PATH.read_text(encoding="utf-8"),
        check_applet_delivery_authentication_kat_load_json(CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_FIXTURE_PATH),
        check_applet_delivery_authentication_kat_load_json(SIGNATURE_ALG_PATH),
    )
    for error in errors:
        print(f"applet-delivery-authentication-kat: {error}")
    if errors:
        return 1
    print(
        "applet-delivery-authentication-kat: record closed, projection consistent, "
        "digests recomputed from the pinned preimage"
    )
    return 0


# --- Consolidated from check_handle_claim_kat.py ---
#!/usr/bin/env python3
"""Check the closed HandleClaim core/status/revocation transcripts."""


import hashlib
import json
from pathlib import Path


CHECK_HANDLE_CLAIM_KAT_ROOT = Path(__file__).resolve().parents[2]
CHECK_HANDLE_CLAIM_KAT_FIXTURE = CHECK_HANDLE_CLAIM_KAT_ROOT / "spec" / "v1" / "artifacts" / "fixtures" / "handle-claim-kat.json"


def canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def check_handle_claim_kat_digest(domain: str, value: object) -> str:
    preimage = f"{domain}\n{canonical(value)}".encode()
    return f"sha256:{hashlib.sha256(preimage).hexdigest()}"


def check_handle_claim_kat_main() -> int:
    fixture = json.loads(CHECK_HANDLE_CLAIM_KAT_FIXTURE.read_text(encoding="utf-8"))
    core = fixture["core"]
    core_projection = {
        key: value for key, value in core["preimage"].items() if key != "proofs"
    }
    core_digest = check_handle_claim_kat_digest(core["domain"], core_projection)
    if core_digest != core["expected_digest"]:
        raise SystemExit("HandleClaim core digest drifted")
    if hashlib.sha256(canonical(core_projection).encode()).hexdigest() == core_digest.removeprefix("sha256:"):
        raise SystemExit("HandleClaim core KAT accidentally accepts the bare JCS hash")

    revocation = fixture["revocation"]
    if revocation["preimage"]["claim_digest"] != core_digest:
        raise SystemExit("HandleClaim revocation does not bind the exact core")
    revocation_projection = {
        key: value for key, value in revocation["preimage"].items() if key != "proof"
    }
    if check_handle_claim_kat_digest(revocation["domain"], revocation_projection) != revocation["expected_digest"]:
        raise SystemExit("HandleClaim revocation digest drifted")

    status = fixture["status"]
    status_claim = status["preimage"]["claim"]
    if status_claim != core["preimage"]:
        raise SystemExit("HandleClaim status does not carry the exact core")
    status_claim_projection = {
        key: value for key, value in status_claim.items() if key != "proofs"
    }
    if check_handle_claim_kat_digest(core["domain"], status_claim_projection) != core_digest:
        raise SystemExit("HandleClaim status does not bind the exact core")
    status_projection = {
        key: value for key, value in status["preimage"].items() if key != "status_proof"
    }
    if check_handle_claim_kat_digest(status["domain"], status_projection) != status["expected_digest"]:
        raise SystemExit("HandleClaim status digest drifted")
    if set(status["preimage"]) != {
        "schema", "claim", "status", "evaluated_at", "verifier_id", "verified_at",
        "revocation", "cache_expires_at", "status_proof",
    }:
        raise SystemExit("HandleClaim status preimage is not closed")
    status_proof = status["preimage"]["status_proof"]
    if (
        status_proof["payload_digest"] != status["expected_digest"]
        or status_proof["domain"] != status["domain"]
        or status_proof["proof_purpose"] != "status_attestation"
    ):
        raise SystemExit("HandleClaim status proof does not bind the exact status transcript")
    if status["preimage"]["revocation"] is not None:
        raise SystemExit("HandleClaim verified status must carry revocation=null")

    proof = fixture["proof_signing_input"]
    if proof["payload_digest"] != core_digest or proof["domain"] != core["domain"]:
        raise SystemExit("HandleClaim proof input does not bind core/domain")
    issuer = core["preimage"]["proofs"][0]
    if proof != {"audience": None,
                 **{k: v for k, v in issuer.items() if k != "signature"}}:
        raise SystemExit("HandleClaim proof input does not match issuer attestation")
    if set(proof) != {
        "verification_method", "payload_digest", "created_at",
        "domain", "audience", "proof_purpose",
    }:
        raise SystemExit("HandleClaim proof signing input is not closed")

    expected_negatives = {
        "bare_core_hash", "omitted_nullable_audience", "swapped_proof_role",
        "stale_status", "expired_core", "revoker_account_station_mismatch",
        "revocation_digest_mismatch", "unknown_extension",
    }
    rows = fixture["negative_cases"]
    if (len(rows) != len(expected_negatives) or {r["case_id"] for r in rows} != expected_negatives
            or any(r["input"]["base"] not in {"core", "revocation", "status"}
                   or not r["input"]["mutation"]
                   or r["expected"] not in {"invalid", "decode_error", "digest_mismatch"} for r in rows)):
        raise SystemExit("HandleClaim negative coverage drifted")
    print("handle claim KAT: core/status/revocation/proof transcripts OK")
    return 0


# --- Consolidated from check_realm_invite_link_contract.py ---
"""Verify link proof KATs, closed secret boundaries and complete IVS withdrawal."""

import base64
import copy
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

CHECK_REALM_INVITE_LINK_CONTRACT_ROOT=Path(__file__).resolve().parents[2]
ART=CHECK_REALM_INVITE_LINK_CONTRACT_ROOT/'spec/v1/artifacts'
CHECK_REALM_INVITE_LINK_CONTRACT_PREFIX='ak.realm_invite_link.'

def read(path):return json.loads(path.read_text(encoding='utf-8'))
def jcs(value):return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
def b64(value):return base64.urlsafe_b64encode(value).decode().rstrip('=')
def decode(value):
    raw=base64.urlsafe_b64decode(value+'='*((-len(value))%4))
    assert b64(raw)==value,'noncanonical base64url'
    return raw

def sha256(value):
    return 'sha256:' + hashlib.sha256(jcs(value)).hexdigest()


def verify_binding(proof, public_key, binding):
    signature = proof['signature']
    assert 'jws' not in proof and len(decode(signature)) == 64
    public_key.verify(decode(signature), (binding["context"] + "\n").encode() + jcs(binding))


def matches_claim_gate(policy, event, gates):
    rule, = policy['gates']
    return (len(gates) == 1 and gates[0]['gate_key'] == rule['gate_key']
            and gates[0]['kind'] == rule['kind'] and gates[0]['realm_id'] == event['scope_ref']['realm_id']
            and gates[0]['policy_digest'] == sha256(policy)
            and gates[0]['applicant_actor_id'] == event['actor_id']
            and gates[0]['issuer_id'] in rule['trusted_issuer_ids']
            and set(rule['required_claims']) <= set(gates[0]['claims']))


def check_restricted_acceptance(case, registry, link_key):
    event = case['event']
    payload = event['payload']
    validator = Draft202012Validator(
        {'$ref': 'https://arkret.org/v1/schemas/realm-invite-link.schema.json#/$defs/accept_payload'},
        registry=registry)
    validator.validate(payload)
    for proofs in (None, [{}], payload['gate_proofs'] * 17):
        assert not validator.is_valid(dict(payload, gate_proofs=proofs))
    validator.validate({k: v for k, v in payload.items() if k != 'gate_proofs'})

    link_binding = dict(subject_account_id=event['actor_id']['account_id'], **{k: payload[k] for k in ('realm_invite_link_id', 'request_id')})
    link_binding.update(realm_id=event['scope_ref']['realm_id'], audience='arkret.realm_invite_link.accept')
    link_bytes = b'ak.realm_invite_link.accept_proof.v1\n' + jcs(link_binding)
    assert 'transcript_digest' not in payload['link_proof']
    link_key.verify(decode(payload['link_proof']['signature']), link_bytes)

    gate, = payload['gate_proofs']
    rule, = case['policy']['gates']
    assert gate['gate_key'] == rule['gate_key'] and gate['kind'] == rule['kind']
    assert set(rule['required_claims']) <= set(gate['claims'])
    assert gate['issuer_id'] in rule['trusted_issuer_ids']
    assert gate['policy_digest'] == sha256(case['policy']) and gate['realm_id'] == event['scope_ref']['realm_id']
    assert gate['applicant_actor_id'] == event['actor_id'] == dict(kind='account', account_id=link_binding['subject_account_id'])
    variants = {
        'original': [gate], 'missing': [], 'duplicate_gate_id': [gate, gate],
        'wrong_realm': [dict(gate, realm_id='ak:realm:' + 'B' * 44)],
        'wrong_applicant_station': [dict(gate, applicant_actor_id=dict(
            kind='account', account_id=dict(link_binding['subject_account_id'], station_id=gate['issuer_id'])))],
        'wrong_policy': [dict(gate, policy_digest=sha256({}))],
        'wrong_issuer': [dict(gate, issuer_id=link_binding['subject_account_id']['principal_id'])],
        'missing_claim': [dict(gate, claims=['guest'])],
    }
    assert set(variants) == {c['mutation'] for c in case['binding_cases']}
    for item in case['binding_cases']:
        assert matches_claim_gate(case['policy'], event, variants[item['mutation']]) == item['valid']
    proof, = gate['proofs']
    assert proof['verification_method'] == case['issuer_verification_method']
    assert proof['payload_digest'] == sha256({k: v for k, v in gate.items() if k != 'proofs'})
    gate_binding = {k: gate[k] for k in ('gate_key', 'realm_id', 'applicant_actor_id', 'policy_digest')}
    gate_binding.update(context='ak.join_gate_proof.v1', **{k: proof[k] for k in
                        ('payload_digest', 'verification_method', 'created_at')})
    verify_binding(proof, Ed25519PublicKey.from_public_bytes(decode(case['issuer_public_key'])), gate_binding)

    body = {k: v for k, v in event.items() if k not in ('event_id', 'producer_proof')}
    digest = hashlib.sha256(jcs(body)).digest()
    assert event['event_id'] == 'ak:event:' + b64(bytes([1]) + digest)
    producer = event['producer_proof']
    assert 'event_digest' not in producer
    event_binding = {'event_digest': 'sha256:' + digest.hex(), 'created_at': producer['created_at'], 'verification_method': producer['verification_method']}
    event_binding.update(context='ak.event_proof.v1', actor_id=event['actor_id'])
    verify_binding(producer, Ed25519PublicKey.from_public_bytes(decode(case['applicant_public_key'])), event_binding)
    assert sha256(event) == case['join_event_envelope_digest']
    changed = copy.deepcopy(event)
    del changed['payload']['gate_proofs']
    assert sha256(changed) != case['join_event_envelope_digest']

    directed = case['directed_event']
    directed_validator = Draft202012Validator(
        {'$ref': 'https://arkret.org/v1/schemas/event-payload.schema.json#/$defs/invite_accept_payload'},
        registry=registry)
    directed_validator.validate(directed['payload'])
    assert directed['payload']['gate_proofs'] == payload['gate_proofs']
    assert directed['actor_id'] == event['actor_id']
    assert not directed_validator.is_valid(dict(directed['payload'], invitee_account_id=event['actor_id']['account_id']))
    assert matches_claim_gate(case['policy'], directed, directed['payload']['gate_proofs'])
    assert not directed_validator.is_valid(dict(directed['payload'], gate_proofs=None))
    directed_body = {k: v for k, v in directed.items() if k not in ('event_id', 'producer_proof')}
    directed_proof = directed['producer_proof']
    directed_hash = hashlib.sha256(jcs(directed_body)).digest()
    assert directed['event_id'] == 'ak:event:' + b64(bytes([1]) + directed_hash)
    assert 'event_digest' not in directed_proof
    fields = {'event_digest': 'sha256:' + directed_hash.hex(), 'created_at': directed_proof['created_at'], 'verification_method': directed_proof['verification_method']}
    verify_binding(directed_proof, Ed25519PublicKey.from_public_bytes(decode(case['applicant_public_key'])),
                   dict(context='ak.event_proof.v1', actor_id=directed['actor_id'], **fields))

    for cut in case['cuts']:
        used = cut['prior_uses']
        admitted = cut['replay']
        if not admitted and cut['member_check'] == 'valid' and used < 1:
            used += 1
            admitted = True
        assert (admitted, used) == (cut['expected_join'], cut['expected_uses']), cut['name']


def check_invitation_membership(case):
    def eligible(event, rule, state):
        actor = event['actor_id']
        realm = event['scope_ref']['realm_id']
        row_actor = copy.deepcopy(actor)
        row_realm = realm
        if state == 'foreign_account':
            row_actor['account_id']['station_id'] = case['issuer_verification_method']
        if state == 'foreign_realm':
            row_realm = 'other'
        rows = {}
        if state != 'uncommitted':
            rows[(row_realm, jcs(row_actor))] = state if state in ('leave', 'ban') else 'knock'
        current = rows.get((realm, jcs(actor)), 'leave')
        required = 'knock' if rule == 'knock_restricted' else 'leave'
        return current == required and state not in ('revoked', 'proof_no_longer_valid')

    assert case['directed_event']['payload']['expected_state'] == 'pending'
    for event in (case['event'], case['directed_event']):
        link = event['kind'] == CHECK_REALM_INVITE_LINK_CONTRACT_PREFIX + 'accept'
        for row in case['membership_cases']:
            accepted = {}
            uses = set()
            writes = []

            def submit(state):
                key = sha256(event)
                if key in accepted:
                    return 'restore'
                if not eligible(event, row['rule'], state):
                    return 'reject'
                accepted[key] = event['event_id']
                writes.append('join')
                if link:
                    uses.add(jcs(event['actor_id']))
                else:
                    writes.extend(('accepted', 'release_slot'))
                return 'accept'

            if row['expected_result'] == 'restore':
                assert submit(row['original_member_cut']) == 'accept'
            assert submit(row['member_cut']) == row['expected_result'], row['name']
            success = row['expected_result'] != 'reject'
            assert writes == ((['join'] if link else ['join', 'accepted', 'release_slot']) if success else [])
            assert len(uses) == int(link and success)


def preflight(cut, source, intent, rule="knock_restricted"):
    state = cut["state"] or "leave"
    hidden = (404, "opaque")
    if state == "ban" or not cut.get("principal_allowed", True):
        return hidden
    if source == "directory" and rule not in ("public", "knock", "restricted", "knock_restricted"):
        return hidden
    if cut.get("credential", "live") != "live":
        return hidden
    if intent is None:
        return (200, "minimal")
    required = "leave"
    if intent == "member_join":
        if rule not in ("public", "restricted") or source != "directory":
            return hidden
    elif intent == "knock":
        if rule not in ("knock", "knock_restricted"):
            return hidden
    else:
        if rule == "closed" or not cut.get("creator_allowed", True):
            return hidden
        if intent == "invite_link_accept" and cut.get("consumed"):
            return hidden
        if rule == "knock_restricted":
            required = "knock"
    if state != required or cut.get("cooldown"):
        return (409, "failed_precondition")
    return (200, "minimal")


def check_preflight(fixture, resources):
    token = fixture["token"]
    case = fixture["accepted_proof_cases"][1]
    invite_id = fixture["restricted_link_acceptance"]["directed_event"]["payload"]["invite_id"]
    base = "https://arkret.org/v1/schemas/realm-join-intake.schema.json#/$defs/"
    validators = {name: Draft202012Validator({"$ref": base + name + "_request_body"}, registry=resources)
                  for name in ("self_preview", "self_prepare", "peer_preview")}
    sources = {"directory": {}, "invite": {"invite_id": invite_id},
               "link": {"realm_invite_link_id": token["realm_invite_link_id"]}}
    accepts = {"invite": "invite_accept", "link": "invite_link_accept"}
    for source, ids in sources.items():
        common = {"request_id": case["binding"]["request_id"]}
        if source == "link":
            common["link_proof"] = case["proof"]
        target = dict(ids, realm_id=token["realm_id"], authority_locator_hints=token["authority_locator_hints"])
        for intent in (None, "knock", "member_join", "invite_accept", "invite_link_accept"):
            own = dict(common, target=target)
            remote = dict(common, **ids, realm_id=token["realm_id"],
                          requester_account_id=case["binding"]["subject_account_id"])
            if intent:
                action = dict(kind=intent)
                if intent in accepts.values():
                    action.update(sources[next(k for k, v in accepts.items() if v == intent)])
                own["intent"] = remote["intent"] = action
            allowed = intent in (None, "knock", accepts.get(source, "member_join"))
            assert validators["self_prepare" if intent else "self_preview"].is_valid(own) == allowed
            assert validators["peer_preview"].is_valid(remote) == allowed
            if not allowed or intent == "member_join":
                continue
            for cut in fixture["preflight"]["scenarios"]:
                if cut.get("source", source) != source:
                    continue
                expected = cut["expect_preview" if not intent else "expect_knock" if intent == "knock" else "expect_accept"]
                local = preflight(cut, source, intent)
                forwarded = remote.get("intent", {}).get("kind")
                peer = preflight(cut, source, forwarded)
                assert local == peer and local[0] == expected, (source, intent, cut["scenario"])
                if expected == 404:
                    assert local[1] == "opaque"
                if intent == "invite_link_accept" and "submit_state" in cut:
                    assert expected == 200
                    final = preflight(dict(cut, state=cut["submit_state"]), source, intent)
                    accepted = int(final[0] == 200)
                    assert (accepted, accepted) == (cut["expect_writes"], cut["expect_uses"])
    for rule, expected in fixture["preflight"]["directory_rules"].items():
        assert [preflight({"state": "leave"}, "directory", intent, rule)[0]
                for intent in (None, "member_join", "knock")] == expected


def check_realm_invite_link_contract_main():
    fixture=read(ART/'fixtures/realm-invite-link-proof-kat-fixture.json')
    schemas={p.name:read(p) for p in (ART/'schemas').glob('*.json')}
    resources=Registry().with_resources((v['$id'],Resource.from_contents(v)) for v in schemas.values() if '$id' in v)
    check_preflight(fixture,resources)
    proof_schema={'$ref':'https://arkret.org/v1/schemas/realm-invite-link.schema.json#/$defs/proof'}
    proof_validator=Draft202012Validator(proof_schema,registry=resources)
    token_validator=Draft202012Validator(schemas['realm-invite-link-token.schema.json'],registry=resources)
    link_defs=schemas['realm-invite-link.schema.json']['$defs']
    for name,field,legacy in [
        ('limits','max_use_count_per_link','max_uses_per_link'),
        ('create_payload','max_use_count','max_uses'),
        ('definition_value','max_use_count','max_uses'),
        ('view','max_use_count','max_uses'),
    ]:
        shape=link_defs[name]
        assert field in shape['required'] and legacy not in shape['properties']
        assert shape['properties'][field]['x-arkret-member-role']=='count'
    projection=next(r for r in read(ART/'registry/contract-registry.json')['event_kind_registry']['event_kinds']
                    if r['event_kind']==CHECK_REALM_INVITE_LINK_CONTRACT_PREFIX+'create')['state_writes'][0]['state_projection']['value_projection']['members']
    assert {'name':'max_use_count','field':'payload.max_use_count'} in projection
    payload={
        'public_key':fixture['public_key'],
        'expires_at':'2026-09-13T00:00:00.000Z',
        'max_use_count':1,
    }
    create_validator=Draft202012Validator({'$ref':schemas['realm-invite-link.schema.json']['$id']+'#/$defs/create_payload'},registry=resources)
    create_validator.validate(payload)
    for changed in [
        {**{k:v for k,v in payload.items() if k!='max_use_count'},'max_uses':1},
        {**payload,'max_uses':1},
        {**payload,'max_use_count':0},
        {**payload,'max_use_count':None},
    ]:
        assert list(create_validator.iter_errors(changed)),'create accepted old, duplicate or invalid count field'
    limits_validator=Draft202012Validator({'$ref':schemas['realm-invite-link.schema.json']['$id']+'#/$defs/limits'},registry=resources)
    limits={'max_lifetime_ms':2592000000,'max_use_count_per_link':1000}
    limits_validator.validate(limits)
    for changed in [
        {'max_lifetime_seconds':2592000,'max_use_count_per_link':1000},
        {'max_lifetime_ms':2592000000,'max_uses_per_link':1000},
        {**limits,'max_uses_per_link':1000},
    ]:
        assert list(limits_validator.iter_errors(changed)),'limits accepted old or duplicate field'
    view={
        'realm_invite_link_id':fixture['accepted_proof_cases'][0]['binding']['realm_invite_link_id'],
        'realm_id':fixture['accepted_proof_cases'][0]['binding']['realm_id'],
        'inviter_account_id':fixture['accepted_proof_cases'][0]['binding']['subject_account_id'],
        'expires_at':payload['expires_at'],
        'max_use_count':1,
        'use_count':0,
        'status':'active',
        'create_event_id':fixture['accepted_proof_cases'][0]['binding']['realm_invite_link_id'].replace('ak:realm_invite_link:','ak:event:'),
        'evaluated_at':'2026-09-12T00:00:00.000Z',
    }
    view_validator=Draft202012Validator({'$ref':schemas['realm-invite-link.schema.json']['$id']+'#/$defs/view'},registry=resources)
    view_validator.validate(view)
    for changed in [
        {**{k:v for k,v in view.items() if k!='evaluated_at'},'as_of':view['evaluated_at']},
        {**view,'as_of':view['evaluated_at']},
    ]:
        assert list(view_validator.iter_errors(changed)),'view accepted old or duplicate instant field'
    key=Ed25519PrivateKey.from_private_bytes(decode(fixture['private_key_seed']))
    public=Ed25519PublicKey.from_public_bytes(decode(fixture['public_key']))
    assert b64(key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))==fixture['public_key']
    check_restricted_acceptance(fixture["restricted_link_acceptance"], resources, public)
    check_invitation_membership(fixture["restricted_link_acceptance"])
    bindings=[]
    for case in fixture['accepted_proof_cases']:
        body=case['binding'];proof=case['proof'];bindings.append(body)
        data=case['context'].encode()+b'\n'+jcs(body)
        assert data.decode()==case['signing_bytes_utf8']
        assert 'transcript_digest' not in proof
        assert b64(key.sign(data))==proof['signature']
        proof_validator.validate(proof);public.verify(decode(proof['signature']),data)
        for path in ['realm_id','realm_invite_link_id','request_id','audience','principal_id','station_id']:
            changed=copy.deepcopy(body)
            target=changed['subject_account_id'] if path in {'principal_id','station_id'} else changed
            target[path]+='x'
            try:public.verify(decode(proof['signature']),case['context'].encode()+b'\n'+jcs(changed))
            except InvalidSignature:pass
            else:raise AssertionError('proof accepted changed '+path)
        changed=copy.deepcopy(proof);changed['unexpected']=True
        assert list(proof_validator.iter_errors(changed)),'proof admits unknown fields'
        changed=copy.deepcopy(proof);changed['signature']+='='
        assert list(proof_validator.iter_errors(changed)),'proof admits padded encoding'
    assert bindings[0]['audience']!=bindings[1]['audience']
    accept,preview=fixture['accepted_proof_cases']
    try:public.verify(decode(accept['proof']['signature']),preview['signing_bytes_utf8'].encode())
    except InvalidSignature:pass
    else:raise AssertionError('accept proof became preview proof')
    token=fixture['token'];token_validator.validate(token)
    changed=copy.deepcopy(token);changed['unexpected']=True
    assert list(token_validator.iter_errors(changed)),'token admits unknown fields'
    changed=copy.deepcopy(token);changed['secret_seed']+='='
    assert list(token_validator.iter_errors(changed)),'token admits padded seed'
    # This declared client fragment must have no network, Event or current consumer.
    needle='realm-invite-link-token.schema.json'
    for name,document in schemas.items():
        if name!=needle:assert needle not in json.dumps(document),f'private credential referenced by {name}'
    openapi=(ART/'openapi/arkret-service-api.openapi.yaml').read_text(encoding='utf-8')
    assert needle not in openapi,'private credential exposed by OpenAPI'
    contract=read(ART/'registry/contract-registry.json')
    events={r['event_kind']:r for r in contract['event_kind_registry']['event_kinds']}
    for suffix in ['create','revoke','accept']:
        row=events[CHECK_REALM_INVITE_LINK_CONTRACT_PREFIX+suffix]
        assert row['effect_ownership']=={'kind':'typed_state_writer'}
        assert 'realm-invite-link.schema.json' in row['payload_schema_ref']
    assert {w['state_family'] for w in events[CHECK_REALM_INVITE_LINK_CONTRACT_PREFIX+'accept']['state_writes']}=={'realm_invite_link_use','member_state'}
    assert contract['event_kind_registry']['transition_contracts']['invite_lifecycle']['states']==['pending','accepted','rejected','revoked','expired']
    for family in ['definition','lifecycle','use']:
        assert 'current_realm_invite_link_'+family in schemas['current-state.schema.json']['$defs']
    print('Realm invite link contract: same-cut entry checks, two purpose KATs, exact account binding and closed private fragment verified; native admission is a separate gate')
    return 0


# --- Consolidated from check_cursor_negative_fixture.py ---
#!/usr/bin/env python3
"""Validate the cursor negative fixture's pre-decode size vector.

The production Rust decoder uses the exact unpadded base64url length ceiling
before attempting base64url decode. This gate mirrors that calculation and
requires the shipped oversized vector to cross it with syntactically valid
unpadded base64url.
"""


import base64
import json
import re
import sys
from pathlib import Path
from typing import Any

CHECK_CURSOR_NEGATIVE_FIXTURE_ROOT = Path(__file__).resolve().parents[2]
if str(CHECK_CURSOR_NEGATIVE_FIXTURE_ROOT) not in sys.path:
    sys.path.insert(0, str(CHECK_CURSOR_NEGATIVE_FIXTURE_ROOT))

from tools.artifact_lint.core import resolve_json_pointer
CHECK_CURSOR_NEGATIVE_FIXTURE_FIXTURE = CHECK_CURSOR_NEGATIVE_FIXTURE_ROOT / "spec" / "v1" / "artifacts" / "fixtures" / "cursor-negative-fixture.json"
PREFIX = "ak:cursor:"
SCHEMAS_DIR = CHECK_CURSOR_NEGATIVE_FIXTURE_ROOT / "spec/v1/artifacts/schemas"
CURSOR_SCHEMA = SCHEMAS_DIR / "cursor.schema.json"
MAX_DECODED_BODY_BYTES = json.loads(CURSOR_SCHEMA.read_text(encoding="utf-8"))["x-arkret-max-canonical-bytes"]
MAX_ENCODED_BODY_CHARS = (MAX_DECODED_BODY_BYTES * 8 + 5) // 6
MAX_WIRE_CHARS = len(PREFIX) + MAX_ENCODED_BODY_CHARS
CHECK_CURSOR_NEGATIVE_FIXTURE_VECTOR_ID = "ak.vector.encoding.reject_invalid_cursor.core.v1"
CASE_ID = "oversized_token"
BASE64URL_RE = re.compile(r"[A-Za-z0-9_-]+")


def resolve_schema_ref(ref: str) -> tuple[dict[str, Any], Any]:
    if not isinstance(ref, str) or "#" not in ref:
        raise ValueError(f"schema reference must contain '#': {ref!r}")
    file_name, fragment = ref.split("#", 1)
    if not file_name or "/" in file_name or not fragment.startswith("/"):
        raise ValueError(f"invalid schema reference: {ref!r}")
    schema_path = SCHEMAS_DIR / file_name
    if not schema_path.is_file():
        raise ValueError(f"missing referenced schema file: {file_name}")
    schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
    target = resolve_json_pointer(schema_doc, "#" + fragment)
    return schema_doc, target


def validation_errors(document: Any) -> list[str]:
    errors: list[str] = []
    vectors = document.get("vectors") if isinstance(document, dict) else None
    vector = next(
        (
            row
            for row in vectors or []
            if isinstance(row, dict) and row.get("vector") == CHECK_CURSOR_NEGATIVE_FIXTURE_VECTOR_ID
        ),
        None,
    )
    if vector is None or len(vectors) != 1:
        return [f"missing vector {CHECK_CURSOR_NEGATIVE_FIXTURE_VECTOR_ID}"]
    ids = [row.get("case_id") for row in vector["cases"]]
    if not all(ids) or len(set(ids)) != len(ids):
        return ["missing or duplicate cursor case_id"]
    controls = vector.get("decoded_body_size_controls")
    if not isinstance(controls, dict):
        errors.append("missing decoded_body_size_controls")
    else:
        cursor_ref = controls.get("cursor_schema_ref")
        try:
            _, cursor_target = resolve_schema_ref(cursor_ref)
        except (KeyError, IndexError, TypeError, ValueError) as error:
            errors.append(f"invalid cursor_schema_ref {cursor_ref!r}: {error}")
            cursor_target = None
        else:
            if not isinstance(cursor_target, dict) or cursor_target.get("maxLength") != MAX_WIRE_CHARS:
                errors.append(
                    f"cursor_schema_ref {cursor_ref!r} must resolve to maxLength={MAX_WIRE_CHARS}"
                )
        frame_refs = controls.get("subscribe_frame_schema_refs")
        if not isinstance(frame_refs, list) or len(frame_refs) < 2:
            errors.append("subscribe_frame_schema_refs must list both subscribe frame cursor properties")
        else:
            expected_local_ref = f"./{cursor_ref}" if isinstance(cursor_ref, str) else None
            for frame_ref in frame_refs:
                try:
                    _, frame_target = resolve_schema_ref(frame_ref)
                except (KeyError, IndexError, TypeError, ValueError) as error:
                    errors.append(f"invalid subscribe_frame_schema_refs entry {frame_ref!r}: {error}")
                else:
                    if not isinstance(frame_target, dict) or frame_target.get("$ref") != expected_local_ref:
                        errors.append(
                            f"subscribe_frame_schema_refs entry {frame_ref!r} must $ref {expected_local_ref!r}"
                        )
    cases = vector.get("cases")
    for row in cases or []:
        if not isinstance(row, dict) or row.get("case_id") in {
            CASE_ID, "invalid_base64url", "malformed_json",
        }:
            continue
        token = row.get("input_cursor", "")
        if not isinstance(token, str) or not token.startswith(PREFIX):
            errors.append(f"{row.get('case_id')}: invalid cursor prefix")
            continue
        encoded = token[len(PREFIX):]
        try:
            raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True).decode("utf-8")
            pairs = json.loads(raw, object_pairs_hook=list)
        except ValueError as error:
            errors.append(f"{row.get('case_id')}: invalid cursor body: {error}")
            continue
        if row.get("decoded_body_utf8") is not None and row["decoded_body_utf8"] != raw:
            errors.append(f"{row.get('case_id')}: decoded_body_utf8 disagrees with input_cursor")
        if not isinstance(pairs, list) or not all(isinstance(item, tuple) for item in pairs):
            errors.append(f"{row.get('case_id')}: cursor must be an object")
            continue
        keys = [k for k, _ in pairs]
        if "cursor_kind" not in keys or "purpose" in keys:
            errors.append(f"{row.get('case_id')}: cursor must carry cursor_kind")
        if (len(keys) != len(set(keys))) != (row.get("case_id") == "duplicate_json_key"):
            errors.append(f"{row.get('case_id')}: incorrect duplicate-key coverage")
    case = next(
        (
            row
            for row in cases or []
            if isinstance(row, dict) and row.get("case_id") == CASE_ID
        ),
        None,
    )
    if case is None:
        return [f"missing case {CASE_ID}"]

    token = case.get("input_cursor")
    if not isinstance(token, str) or not token.startswith(PREFIX):
        return [f"{CASE_ID}.input_cursor must start with {PREFIX!r}"]
    encoded = token[len(PREFIX) :]
    if BASE64URL_RE.fullmatch(encoded) is None:
        errors.append(f"{CASE_ID} must use only the unpadded base64url alphabet")
    if len(encoded) <= MAX_ENCODED_BODY_CHARS:
        errors.append(
            f"{CASE_ID} encoded body is {len(encoded)} chars; production pre-decode "
            f"size branch requires > {MAX_ENCODED_BODY_CHARS}"
        )
    try:
        decoded = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
    except ValueError as error:
        errors.append(f"{CASE_ID} is not valid base64url: {error}")
    else:
        if len(decoded) <= MAX_DECODED_BODY_BYTES:
            errors.append(
                f"{CASE_ID} decodes to {len(decoded)} bytes, not more than "
                f"{MAX_DECODED_BODY_BYTES}"
            )
    if case.get("expected_reason_code") != "cursor_invalid":
        errors.append(f"{CASE_ID} must retain expected_reason_code=cursor_invalid")
    violation = case.get("violation")
    if not isinstance(violation, str) or "before any decode work" not in violation:
        errors.append(f"{CASE_ID} must retain the pre-decode rejection contract")
    return errors


def check_cursor_negative_fixture_main() -> int:
    document = json.loads(CHECK_CURSOR_NEGATIVE_FIXTURE_FIXTURE.read_text(encoding="utf-8"))
    errors = validation_errors(document)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    vector, = document["vectors"]
    oversized, = (row for row in vector["cases"] if row["case_id"] == CASE_ID)
    encoded_len = len(oversized["input_cursor"]) - len(PREFIX)
    print(
        "cursor negative oversized vector: "
        f"PASS ({encoded_len} valid base64url chars > {MAX_ENCODED_BODY_CHARS} pre-decode cap)"
    )
    return 0

def run_all_cryptographic_kats() -> int:
    from tools.checks.check_approval_signature_kat import main as check_approval_signature_kat_main

    for step_fn in (
        check_approval_signature_kat_main,
        check_contact_round_kat_main,
        check_session_grant_kat_main,
        check_applet_delivery_authentication_kat_main,
        check_handle_claim_kat_main,
        check_realm_invite_link_contract_main,
        check_cursor_negative_fixture_main,
    ):
        rc = step_fn()
        if rc:
            return int(rc)
    return 0


if __name__ == "__main__":
    raise SystemExit(run_all_cryptographic_kats())
