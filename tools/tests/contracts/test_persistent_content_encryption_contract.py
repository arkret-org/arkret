from __future__ import annotations

import copy
import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry


class PersistentContentEncryptionContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.envelope_schema = json.loads(
            (ARTIFACTS / "schemas" / "encrypted-envelope.schema.json").read_text(encoding="utf-8")
        )
        cls.content_enc_schema = json.loads(
            (ARTIFACTS / "schemas" / "content-encryption.schema.json").read_text(encoding="utf-8")
        )
        cls.space_schema = json.loads(
            (ARTIFACTS / "schemas" / "space.schema.json").read_text(encoding="utf-8")
        )
        cls.envelope_validator = Draft202012Validator(cls.envelope_schema, registry=cls.registry)
        cls.content_ctx_validator = Draft202012Validator(
            {"$ref": cls.content_enc_schema["$id"] + "#/$defs/content_context"},
            registry=cls.registry,
        )
        cls.space_meta_validator = Draft202012Validator(
            {"$ref": cls.space_schema["$id"] + "#/$defs/space_metadata"},
            registry=cls.registry,
        )

    def sample_envelope(self, content_type: str = "application/json", salt_char: str = "A") -> dict:
        return {
            "version": "1.0",
            "content_type": content_type,
            "encryption_scheme": "ak.encryption.epoch_content_aead.v1",
            "encryption_context": {
                "epoch": "1",
                "group_state_ref": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix",
                "content_key_salt": salt_char * 43,
                "root_ref": "sha256:" + "1" * 64,
                "key_commitment": "sha256:" + "2" * 64,
                "protection": {
                    "root_refs": ["sha256:" + "1" * 64],
                    "blob_refs": [],
                    "backup_refs": ["ak:backup:019a0000-0000-7000-8000-000000000001"],
                },
            },
            "ciphertext": "Y2lwaGVydGV4dC1leGFtcGxlLTAwMQ",
        }

    def test_persistent_content_and_space_metadata_require_epoch_content_aead_and_event_body_purpose(self) -> None:
        # Valid persistent envelope for ordinary Realm, Direct Conversation, and Space encrypted_metadata.
        msg_env = self.sample_envelope(content_type="application/json", salt_char="A")
        space_env = self.sample_envelope(content_type="application/json", salt_char="B")
        self.assertTrue(self.envelope_validator.is_valid(msg_env))
        self.assertTrue(self.envelope_validator.is_valid(space_env))
        self.assertNotEqual(
            msg_env["encryption_context"]["content_key_salt"],
            space_env["encryption_context"]["content_key_salt"],
        )
        self.assertTrue(self.space_meta_validator.is_valid({"title": "Design Board"}))

        # Raw MLS PrivateMessage or retired mls_application scheme is rejected.
        for bad_scheme in ("mls_application", "ak.encryption.mls_private_message.v1", "plaintext"):
            bad = copy.deepcopy(msg_env)
            bad["encryption_scheme"] = bad_scheme
            self.assertFalse(self.envelope_validator.is_valid(bad))
        self.assertFalse(
            self.envelope_validator.is_valid(
                {"wire_format": "mls_private_message", "ciphertext": "YWJj"}
            )
        )

        # Space metadata content_context MUST use purpose="event_body" (never "metadata") and carries no self EventId.
        c_item = {
            "root_context": {
                "effective_scope": {
                    "kind": "realm",
                    "realm_id": "ak:realm:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
                },
                "genesis_event_ref": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix",
                "epoch": "1",
                "group_state_ref": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix",
                "cipher_suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
                "encryption_backup_strategy": "ak.encryption_backup.epoch_content_roots.v1",
                "backup_strategy_ref": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix",
            },
            "root_ref": "sha256:" + "1" * 64,
            "purpose": "event_body",
            "encryption_scheme": "ak.encryption.epoch_content_aead.v1",
            "encryption_algorithm": "aes128_gcm",
            "content_key_salt": "B" * 43,
            "producer": {
                "actor_id": {
                    "kind": "account",
                    "account_id": {
                        "principal_id": "ak:did_core:webvh:z6mkholder",
                        "station_id": "ak:did_core:webvh:z6mkstation",
                    },
                },
                "endpoint": {
                    "kind": "device",
                    "device_id": "ak:device:019a0000-0000-7000-8000-000000000002",
                },
                "authorization_event_ref": "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO",
                "signature_key_base64url": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            },
        }
        self.assertTrue(self.content_ctx_validator.is_valid(c_item))

        bad_purpose = {**copy.deepcopy(c_item), "purpose": "metadata"}
        self.assertFalse(self.content_ctx_validator.is_valid(bad_purpose))

        with_self_event_id = {
            **copy.deepcopy(c_item),
            "event_id": "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO",
        }
        self.assertFalse(self.content_ctx_validator.is_valid(with_self_event_id))

    def test_prose_profile_and_visibility_fixture_exclude_raw_mls_application_ciphertext_claim(self) -> None:
        profiles = json.loads(
            (ARTIFACTS / "profiles" / "conformance-profiles.json").read_text(encoding="utf-8")
        )["profile_requirements"]
        direct_inv = profiles["ak.profile.direct_conversation_realm.v1"]["binding_invariants"][1]
        self.assertIn("ak.encryption.epoch_content_aead.v1", direct_inv)
        self.assertIn("no pre-genesis ordinary plaintext message window", direct_inv)

        vis = json.loads(
            (ARTIFACTS / "fixtures" / "visibility-policy-fixture.json").read_text(encoding="utf-8")
        )
        dp_ids = {
            dp["id"]
            for entry in vis["security_evidence"]
            for dp in entry["decision_points"]
        }
        self.assertIn("activated_scope_accepts_only_epoch_content_aead_envelopes", dp_ids)
        self.assertNotIn("activated_scope_accepts_only_rfc9420_ciphertext", dp_ids)

        space_prose = (ARTIFACTS.parent / "zh" / "models" / "realm-and-space.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("`content_context.purpose` 固定为 `event_body`", space_prose)
        self.assertNotIn("复用同一 Realm 的 RFC 9420 application message", space_prose)


if __name__ == "__main__":
    unittest.main()
