"""Interoperability gates for the native proof and content key contracts."""

import json
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec

from tools.artifact_lint.core import ARTIFACTS, canonical_json, parse_json_text
from tools.generators.lib.call_recording_codec import key_commitment
from tools.generators.lib.content_history import b64, unb64
from tools.generators.lib.native_proof import Ed25519PublicKey


def fixture(name):
    return json.loads((ARTIFACTS / "fixtures" / (name + "-fixture.json")).read_bytes())


class NativeEncodingTest(unittest.TestCase):
    def test_unicode(self):
        rows = fixture("encoding")["unicode_cases"]
        self.assertEqual(len(rows), 4)
        for row in rows:
            with self.subTest(row["case_id"]):
                raw = bytes.fromhex(row["input_hex"]).decode()
                if row["expected"] == "reject":
                    with self.assertRaises(ValueError):
                        parse_json_text(raw)
                else:
                    self.assertEqual(canonical_json(parse_json_text(raw)), row["expected"])

    def test_native_ed25519(self):
        row = fixture("crypto-signature")["vectors"][0]
        key = Ed25519PublicKey.from_public_bytes(unb64(row["did_document_fragment"]["publicKeyJwk"]["x"]))
        self.assertNotIn("jws", row["proof"])
        payload = b"ak.event_proof.v1\n" + canonical_json(row["binding_object"]).encode()
        sig = unb64(row["proof"]["signature"])
        key.verify(sig, payload)
        for public in (bytes(32), bytes([1]) + bytes(31), bytes([255]) * 32):
            with self.assertRaises(InvalidSignature):
                Ed25519PublicKey.from_public_bytes(public)
        with self.assertRaises(InvalidSignature):
            key.verify(sig, b"other-domain\n" + payload)
        for raw in (sig[:-1], bytes(32) + sig[32:], sig[:32] + bytes([255]) * 32):
            with self.assertRaises(InvalidSignature):
                key.verify(raw, payload)

        with self.assertRaises(InvalidSignature):
            key.verify(sig, canonical_json(row["binding_object"]).encode())

    def test_device_bound_key(self):
        kat = fixture("file-transfer-stream-aead")["kat"]
        record = json.loads(kat["record_json"])
        context = {k: record[k] for k in ("transfer_handle", "blob_ref")}
        key = unb64(kat["content_key_b64u"])
        expected = kat["device_bound_commitment"]
        self.assertEqual(key_commitment("file_transfer", context, key), expected)
        for purpose in ("call.recording", "call.transcript"):
            self.assertNotEqual(key_commitment(purpose, context, key), expected)
        for k in context:
            self.assertNotEqual(key_commitment("file_transfer", dict(context, **{k: "changed"}), key), expected)
        self.assertNotEqual(key_commitment("file_transfer", context, bytes(32)), expected)

    def test_offline_error_order(self):
        from tools.generators.lib.native_proof import offline_result

        row = fixture("crypto-signature")["vectors"][0]
        payload = b"ak.event_proof.v1\n" + canonical_json(row["binding_object"]).encode()
        proof = {"signature": row["proof"]["signature"]}
        raw = unb64(row["did_document_fragment"]["publicKeyJwk"]["x"])
        for key in (raw, Ed25519PublicKey.from_public_bytes(raw), bytes(32)):
            def result(carrier, algorithm, purposes):
                return offline_result(carrier, payload, algorithm, key,
                                      required_purpose="event", authorized_purposes=purposes)

            self.assertEqual(result({}, "unknown", set()), "schema_violation")
            self.assertEqual(result(proof, "unknown", set()), "unsupported_signature_algorithm")
            self.assertEqual(result(proof, "ES256", set()), "unsupported_signature_algorithm")
            self.assertEqual(result(proof, "Ed25519", set()), "key_purpose_mismatch")
            expected = "signature_verification_failed" if key == bytes(32) else None
            self.assertEqual(result(proof, "Ed25519", {"event"}), expected)
