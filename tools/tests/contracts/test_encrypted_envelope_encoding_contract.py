from __future__ import annotations

import base64
import copy
import hashlib
import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry, canonical_json


def compute_envelope_digest(envelope: dict) -> str:
    metadata = {k: v for k, v in envelope.items() if k != "ciphertext"}
    padded = envelope["ciphertext"] + "=" * (-len(envelope["ciphertext"]) % 4)
    raw_ct = base64.urlsafe_b64decode(padded)
    return "sha256:" + hashlib.sha256(canonical_json(metadata).encode("utf-8") + raw_ct).hexdigest()


def build_content_aad(full_event: dict, envelope: dict, historical_c_item: dict) -> bytes:
    outer_event = {
        k: v
        for k, v in full_event.items()
        if k not in {"event_id", "payload", "producer_proof"}
    }
    envelope_m = {k: v for k, v in envelope.items() if k != "ciphertext"}
    return canonical_json(
        {
            "outer_event": outer_event,
            "envelope": envelope_m,
            "content_context": historical_c_item,
        }
    ).encode("utf-8")


class EncryptedEnvelopeEncodingContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.envelope_schema = json.loads(
            (ARTIFACTS / "schemas" / "encrypted-envelope.schema.json").read_text(encoding="utf-8")
        )
        cls.validator = Draft202012Validator(cls.envelope_schema, registry=cls.registry)
        cls.fixture = json.loads(
            (ARTIFACTS / "fixtures" / "encoding-fixture.json").read_text(encoding="utf-8")
        )
        cls.vector = next(
            v
            for v in cls.fixture["vectors"]
            if v["vector_id"] == "ak.vector.encoding.encrypted_envelope_digest.v1"
        )

    def valid_envelope(self) -> dict:
        return {
            **copy.deepcopy(self.vector["payload_metadata"]),
            "ciphertext": self.vector["ciphertext_base64url"],
        }

    def test_five_field_envelope_and_six_field_context_digest_kat(self) -> None:
        envelope = self.valid_envelope()
        self.assertTrue(self.validator.is_valid(envelope))
        self.assertEqual(
            compute_envelope_digest(envelope),
            self.vector["expected_digest"],
        )

        # Missing encryption_profile, extra 6th member, missing protection, or inner duplicate scheme all fail.
        missing_scheme = copy.deepcopy(envelope)
        del missing_scheme["encryption_profile"]
        self.assertFalse(self.validator.is_valid(missing_scheme))

        sixth_member = {**copy.deepcopy(envelope), "reconstructed_header": {}}
        self.assertFalse(self.validator.is_valid(sixth_member))

        missing_protection = copy.deepcopy(envelope)
        del missing_protection["encryption_context"]["protection"]
        self.assertFalse(self.validator.is_valid(missing_protection))

        inner_dup_scheme = copy.deepcopy(envelope)
        inner_dup_scheme["encryption_context"]["encryption_profile"] = (
            "ak.encryption.epoch_content_aead.v1"
        )
        self.assertFalse(self.validator.is_valid(inner_dup_scheme))

    def test_aad_jcs_member_permutation_invariance_and_historical_replay_isolation(self) -> None:
        envelope = self.valid_envelope()
        event_a = {
            "event_id": "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO",
            "kind": "ak.message.create",
            "realm_id": "ak:realm:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
            "scope_ref": {
                "kind": "realm",
                "realm_id": "ak:realm:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
            },
            "actor_id": {
                "kind": "account",
                "account_id": {
                    "principal_id": "ak:did_core:webvh:z6mkholder:station.example",
                    "station_id": "ak:did_core:webvh:z6mkstation:station.example",
                },
            },
            "created_at": "2026-09-20T00:00:00.000Z",
            "payload": {"encrypted": envelope},
            "producer_proof": {"signature": "stub"},
        }
        historical_c_item = {
            "purpose": "event_body",
            "aead": "aes128_gcm",
            "root_ref": envelope["encryption_context"]["root_ref"],
            "content_key_salt": envelope["encryption_context"]["content_key_salt"],
            "producer_endpoint": "ak:device:019a0000-0000-7000-8000-000000000002",
        }
        aad_original = build_content_aad(event_a, envelope, historical_c_item)

        # Permuting JSON object key insertion order must yield byte-identical AAD under RFC 8785 JCS.
        permuted_event = dict(reversed(list(event_a.items())))
        permuted_env = dict(reversed(list(envelope.items())))
        permuted_env["encryption_context"] = dict(
            reversed(list(envelope["encryption_context"].items()))
        )
        permuted_c_item = dict(reversed(list(historical_c_item.items())))
        self.assertEqual(
            build_content_aad(permuted_event, permuted_env, permuted_c_item),
            aad_original,
        )

        # Historical replay after later group key rotation keeps original historical C_item;
        # substituting today's rotated epoch/root or wrong outer Event produces a distinct AAD (tamper / mismatch).
        rotated_today_c_item = {
            **historical_c_item,
            "root_ref": "sha256:9999999999999999999999999999999999999999999999999999999999999999",
        }
        self.assertNotEqual(
            build_content_aad(event_a, envelope, rotated_today_c_item),
            aad_original,
        )
        wrong_outer_event = {**event_a, "kind": "ak.message.revise"}
        self.assertNotEqual(
            build_content_aad(wrong_outer_event, envelope, historical_c_item),
            aad_original,
        )

        # Corrupted ciphertext bytes produce a digest mismatch before AEAD open.
        corrupted = {
            **copy.deepcopy(envelope),
            "ciphertext": base64.urlsafe_b64encode(b"tampered-ciphertext").rstrip(b"=").decode("ascii"),
        }
        self.assertNotEqual(compute_envelope_digest(corrupted), self.vector["expected_digest"])


if __name__ == "__main__":
    unittest.main()
