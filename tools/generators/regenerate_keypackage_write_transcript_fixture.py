"""Recompute the signed KeyPackage write-transcript fixture from its test key.

The fixture's signing input is ``domain || JCS(unsigned_request)``, so any rename
that touches a field name inside ``unsigned_request`` changes the canonical bytes
and invalidates every stored signature. That is not fixture rot to be patched by
hand: the transcript must be re-derived from the published conformance seed so the
stored ``canonical_jcs``, ``signing_input_base64url`` and ``signature`` stay
mutually consistent and independently verifiable.

Usage::

    python tools/generators/regenerate_keypackage_write_transcript_fixture.py
    python tools/generators/regenerate_keypackage_write_transcript_fixture.py --check
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from tools.artifact_lint.core import canonical_json  # noqa: E402

FIXTURE = ROOT / "spec" / "v1" / "artifacts" / "fixtures" / "keypackage-write-transcript-fixture.json"


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64u_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def key_for_role(document: dict, role: str) -> tuple[str, Ed25519PrivateKey]:
    if role == "human_device":
        entry = document["test_key"]
    elif role == "agent_runtime":
        entry = document["agent_upload_test_key"]
    elif role == "endpoint":
        entry = document["test_key"]
    elif role == "station":
        entry = document["station_test_key"]
    else:
        raise ValueError(f"unknown signer_role: {role!r}")
    return entry["kid"], Ed25519PrivateKey.from_private_bytes(b64u_decode(entry["private_key_seed"]))


def second_human_package(entry: dict, signing_key: Ed25519PrivateKey) -> dict:
    """RFC 9420 sections 5.1.2 and 10. Preserve the signed Human LeafNode."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    raw = b64u_decode(entry["keypackage"])
    if raw[:5] != bytes.fromhex("0001000120") or raw[-66:-64] != bytes.fromhex("4040"):
        raise ValueError("expected the AES-128 X25519/Ed25519 endpoint KAT")
    label = b"MLS 1.0 KeyPackageTBS"
    prefix = bytes([len(label)]) + label + (0x4000 | (len(raw) - 66)).to_bytes(2, "big")
    signing_key.public_key().verify(raw[-64:], prefix + raw[:-66])
    seed = hashlib.sha256(b"Arkret public second KeyPackage init test input").digest()
    init_key = X25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    tbs = raw[:5] + init_key + raw[37:-66]
    encoded = tbs + raw[-66:-64] + signing_key.sign(prefix + tbs)
    return dict(entry, keypackage_id="ak:mls:kp:01a039fb-9048-74f3-822e-98ca3a6be75b",
                keypackage_ref="sha256:" + hashlib.sha256(encoded).hexdigest(), keypackage=b64u(encoded))


def batch_negatives(case: dict) -> list[dict]:
    import copy
    output = []
    for reason in ["signature", "reference", "suite", "capability", "tls"]:
        request = copy.deepcopy(case["unsigned_request"])
        entries = request["keypackages"]
        if reason == "signature":
            raw = bytearray(b64u_decode(entries[1]["keypackage"]))
            raw[-1] ^= 1
            entries[1].update(keypackage=b64u(raw), keypackage_ref="sha256:" + hashlib.sha256(raw).hexdigest())
        elif reason == "reference":
            entries[1]["keypackage_ref"] = "sha256:" + "0" * 64
        elif reason == "suite":
            entries[1]["cipher_suites"] = ["MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519"]
        elif reason == "capability":
            entries[1]["capabilities"] = ["ak.content.v1"]
        else:
            entries[1].update(keypackage="AA", keypackage_ref="sha256:" + hashlib.sha256(bytes(1)).hexdigest())
        output.append(dict(check=reason, unsigned_request=request,
                           expected="signature_invalid" if reason == "signature" else "param_invalid",
                           inventory_delta=0, projection_delta=0))
    return output


def rebuild(document: dict) -> tuple[dict, list[str]]:
    changed: list[str] = []
    human = next(c for c in document["cases"] if c["case_id"] == "upload_batch_required_fields")
    entries = human["unsigned_request"]["keypackages"]
    key = key_for_role(document, "human_device")[1]
    second = second_human_package(entries[0], key)
    if entries[1:] != [second]:
        entries[1:] = [second]
        changed.append("second_human_package")
    consume_request_digest: str | None = None
    consume_signed_request: dict | None = None

    for group in ("cases", "negative_cases"):
        for case in document.get(group, []):
            if not isinstance(case, dict) or "unsigned_request" not in case:
                continue
            role = case.get("signer_role", "endpoint")
            _, signing_key = key_for_role(document, role)
            if group == "cases" and case.get("operation_id") == "ak.self.keys.keypackages.command.upload.v1":
                for entry in case["unsigned_request"].get("keypackages", []):
                    raw = b64u_decode(entry["keypackage"])
                    expected_ref = "sha256:" + hashlib.sha256(raw).hexdigest()
                    if entry.get("keypackage_ref") != expected_ref:
                        raise ValueError(
                            f"{case.get('name')}: keypackage_ref {entry.get('keypackage_ref')} != {expected_ref}"
                        )
            if case.get("operation_id", "").endswith((".upload.v1", ".revoke.v1")):
                continue
            # Intentionally invalid cases still need current canonical bytes and
            # signing input after a field rename. Preserve only their broken
            # signature so regeneration cannot erase the negative condition.
            preserve_invalid_signature = (
                group == "negative_cases" and case.get("expect_invalid_signature")
            )
            canonical = canonical_json(case["unsigned_request"])
            signing_input = case["domain"].encode("utf-8") + canonical.encode("utf-8")
            signature = b64u(signing_key.sign(signing_input))
            if case.get("name") == "consume_single_claim":
                request = dict(case["unsigned_request"])
                request["signature"] = {
                    "verification_method": request["recipient_agent_verification_method"],
                    "signature": signature,
                }
                consume_signed_request = request
                consume_request_digest = "sha256:" + hashlib.sha256(
                    canonical_json(request).encode("utf-8")
                ).hexdigest()
            before = (
                case.get("canonical_jcs"),
                case.get("signing_input_base64url"),
                case.get("signature"),
            )
            after = (
                canonical,
                b64u(signing_input),
                case.get("signature") if preserve_invalid_signature else signature,
            )
            if before != after:
                changed.append(case.get("name", "<unnamed>"))
            if "canonical_jcs" in case:
                case["canonical_jcs"] = canonical
            if "signing_input_base64url" in case:
                case["signing_input_base64url"] = b64u(signing_input)
            if "signature" in case and not preserve_invalid_signature:
                case["signature"] = signature

    for case in document.get("cases", []):
        if not isinstance(case, dict) or "signed_receipt" not in case:
            continue
        receipt = case["signed_receipt"]
        if consume_request_digest is not None and consume_signed_request is not None:
            receipt["request_digest"] = consume_request_digest
            receipt["recipient_durable_receipt"] = consume_signed_request
        unsigned_receipt = dict(receipt)
        unsigned_receipt.pop("signature", None)
        canonical = canonical_json(unsigned_receipt)
        signing_input = case["domain"].encode("utf-8") + canonical.encode("utf-8")
        station_kid, station = key_for_role(document, case.get("signer_role", "station"))
        signature = b64u(station.sign(signing_input))
        projected_response = {
            "consume_receipt": {
                "domain": receipt["domain"],
                "request_digest": receipt["request_digest"],
                "consumed_at": receipt["consumed_at"],
                "signature": {
                    "verification_method": station_kid,
                    "signature": signature,
                },
            },
            "consume_signing_key": {
                "verification_method": station_kid,
                "public_key_base64url": document["station_test_key"]["public_key"],
            },
        }
        before = (
            case.get("canonical_jcs"),
            case.get("signing_input_base64url"),
            case.get("signature"),
            receipt.get("signature", {}).get("signature"),
            case.get("self_consume_response"),
        )
        after = (canonical, b64u(signing_input), signature, signature, projected_response)
        if before != after:
            changed.append(case.get("name", "<unnamed>"))
        case["canonical_jcs"] = canonical
        case["signing_input_base64url"] = b64u(signing_input)
        case["signature"] = signature
        receipt["signature"]["verification_method"] = station_kid
        receipt["signature"]["signature"] = signature
        case["self_consume_response"] = projected_response
    negatives = batch_negatives(human)
    if document.get("batch_negatives") != negatives:
        document["batch_negatives"] = negatives
        changed.append("batch_negatives")
    return document, changed


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail instead of writing")
    args = parser.parse_args(argv)

    document = json.loads(FIXTURE.read_text(encoding="utf-8"))
    document, changed = rebuild(document)

    if args.check:
        if changed:
            print(f"transcript fixture is stale: {changed}", file=sys.stderr)
            return 1
        print("transcript fixture is current")
        return 0

    FIXTURE.write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"regenerated {len(changed)} case(s): {changed}" if changed else "no change")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
