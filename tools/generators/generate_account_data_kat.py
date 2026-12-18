"""Reproduce the holder-only account data encryption vector using PyNaCl."""

import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path

from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt

FIXTURE = Path(__file__).resolve().parents[2] / "spec/v1/artifacts/fixtures/account-data-cas-convergence-fixture.json"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def jcs(value: object) -> bytes:
    # The transcript only contains ASCII strings and no numbers.
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def vector() -> dict:
    secret = bytes(range(32))
    nonce = bytes(range(32, 56))
    account = {"principal_id": "ak:did_core:web:alice.example", "station_id": "ak:did_core:web:station.example"}
    context = {"actor_id": {"kind": "account", "account_id": account}, "account_data_key": "ak.push_rules"}
    info = {**context, "schema": "ak.schema.account_data_encrypted_value.v1"}
    aad = {**info, "version": "1.0"}
    prk = hmac.digest(b"arkret-account-data-value-hkdf-v1", secret, "sha256")
    key = hmac.digest(prk, jcs(info) + bytes([1]), "sha256")
    plaintext = {"rules": []}
    ciphertext = crypto_aead_xchacha20poly1305_ietf_encrypt(jcs(plaintext), jcs(aad), nonce, key)
    commit_prk = hmac.digest(b"arkret-core-secret-commitment-v1", secret, "sha256")
    commit_key = hmac.digest(commit_prk, b"ak.key_ref.secret_storage.mls_account_secret.v1" + bytes([1]), "sha256")
    envelope = {
        "schema": info["schema"],
        "version": aad["version"],
        "aead_profile": "ak.aead.xchacha20_poly1305.v1",
        "key_ref": "sha256:" + hashlib.sha256(commit_key).hexdigest(),
        "nonce": b64u(nonce),
        "ciphertext": b64u(ciphertext),
    }
    other = {**account, "station_id": "ak:did_core:web:other.example"}
    digest = "sha256:" + hashlib.sha256(jcs(aad)).hexdigest()
    cases = [
        ("other_account", {"actor_id": {"kind": "account", "account_id": other}}, {}),
        ("other_key", {"account_data_key": "ak.dnd_schedule"}, {}),
        ("unregistered_key", {"account_data_key": "ak.unregistered.account_data"}, {}),
        ("wrong_version", {}, {"version": "1.1"}),
        ("wrong_key_ref", {}, {"key_ref": "sha256:" + "0" * 64}),
        ("bare_hex_key_ref", {}, {"key_ref": envelope["key_ref"].split(":", 1)[1]}),
        ("blake3_key_ref", {}, {"key_ref": "blake3:" + "0" * 64}),
        ("inline_aad", {}, {"aad": aad}),
        ("inline_aad_digest", {}, {"aad_digest": digest}),
        ("inline_ciphertext_digest", {}, {"ciphertext_digest": "sha256:" + hashlib.sha256(ciphertext).hexdigest()}),
        ("substituted_ciphertext", {}, {"ciphertext": b64u(bytes([ciphertext[0] ^ 1]) + ciphertext[1:])}),
    ]
    return {
        "account_secret": b64u(secret),
        "context": context,
        "plaintext": plaintext,
        "aad_utf8": jcs(aad).decode("utf-8"),
        "envelope": envelope,
        "negative_cases": [
            {
                "name": name,
                "context": {**context, **ctx},
                "envelope": {**envelope, **patch},
                "reject_at": "authentication" if name in {"substituted_ciphertext", "other_account", "other_key"} else "before_open",
                "preserve_verified_state": True,
            }
            for name, ctx, patch in cases
        ],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    if args.check:
        if fixture.get("encrypted_value_kat") != vector():
            raise SystemExit("Account Data encrypted value vector is stale")
    else:
        fixture["encrypted_value_kat"] = vector()
        FIXTURE.write_text(json.dumps(fixture, indent=2, ensure_ascii=False) + chr(10), encoding="utf-8", newline=chr(10))
