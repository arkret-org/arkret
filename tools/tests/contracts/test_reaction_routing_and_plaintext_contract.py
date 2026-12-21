from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import struct
import unicodedata
import unittest
from datetime import datetime

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry, canonical_json


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        out += prev
        counter += 1
    return out[:length]


def tls_opaque_varint(data: bytes) -> bytes:
    n = len(data)
    if n < 64:
        return bytes([n]) + data
    if n < 16384:
        return struct.pack(">H", 0x4000 | n) + data
    return struct.pack(">I", 0x80000000 | n) + data


def expand_with_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    full_label = ("MLS 1.0 " + label).encode("utf-8")
    kdf_label = (
        struct.pack(">H", length)
        + tls_opaque_varint(full_label)
        + tls_opaque_varint(context)
    )
    return hkdf_expand(secret, kdf_label, length)


def derive_routing_tag_b64u(
    routing_root: bytes,
    effective_scope: dict,
    target_ref: str,
    created_at_iso: str,
    raw_emoji: str,
    actor_id: dict,
) -> tuple[int, str]:
    dt = datetime.fromisoformat(created_at_iso.replace("Z", "+00:00"))
    window = int(dt.timestamp() * 1000) // 3_600_000
    ctx = canonical_json(
        {
            "effective_scope": effective_scope,
            "target_ref": target_ref,
            "routing_window": window,
            "actor_id": actor_id,
        }
    ).encode("utf-8")
    key = expand_with_label(routing_root, "ak.reaction-routing-v1", ctx, 32)
    nfc = unicodedata.normalize("NFC", raw_emoji).encode("utf-8")
    tag = hmac.new(key, nfc, hashlib.sha256).digest()
    return window, base64.urlsafe_b64encode(tag).rstrip(b"=").decode("ascii")


def validate_encrypted_reaction_bundle(
    *,
    event_kind: str,
    actor_id: dict,
    created_at: str,
    effective_scope: dict,
    outer_payload: dict,
    decrypted_plaintext: dict | None,
    routing_root: bytes | None,
    add_validator: Draft202012Validator,
    remove_validator: Draft202012Validator,
    plaintext_validator: Draft202012Validator,
) -> tuple[str, str | None]:
    validator = add_validator if event_kind == "ak.reaction.add" else remove_validator
    if not validator.is_valid(outer_payload):
        return ("reject", "schema_violation")
    if "encrypted_payload" not in outer_payload:
        # Exact self-remove or moderation remove without ciphertext (projection-only / no historical keys required).
        return ("accept_metadata_only", None)
    rc = outer_payload["encrypted_payload"]["encryption_context"]["routing_context"]
    if rc["target_ref"] != outer_payload["target_ref"] or rc["routing_tag"] != outer_payload["key"]:
        return ("reject", "routing_context_mismatch")
    if routing_root is None or decrypted_plaintext is None:
        return ("accept_readonly_opaque_projection", None)
    if not plaintext_validator.is_valid(decrypted_plaintext):
        return ("reject", "plaintext_schema_violation")
    if event_kind == "ak.reaction.add" and "remove_add_event_ids" in decrypted_plaintext:
        return ("reject", "remove_hint_forbidden_on_add")
    if decrypted_plaintext["key"] == outer_payload["key"]:
        return ("reject", "plaintext_key_repeats_routing_tag")
    _, expected_tag = derive_routing_tag_b64u(
        routing_root,
        effective_scope,
        outer_payload["target_ref"],
        created_at,
        decrypted_plaintext["key"],
        actor_id,
    )
    if expected_tag != outer_payload["key"]:
        return ("reject", "routing_tag_verification_failed")
    return ("accept_verified_plaintext", expected_tag)


class ReactionRoutingAndPlaintextContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.payload_schema = json.loads(
            (ARTIFACTS / "schemas" / "event-payload.schema.json").read_text(encoding="utf-8")
        )
        cls.add_validator = Draft202012Validator(
            {"$ref": cls.payload_schema["$id"] + "#/$defs/reaction_payload"},
            registry=cls.registry,
        )
        cls.remove_validator = Draft202012Validator(
            {"$ref": cls.payload_schema["$id"] + "#/$defs/reaction_remove_payload"},
            registry=cls.registry,
        )
        cls.plaintext_validator = Draft202012Validator(
            {
                "$ref": cls.payload_schema["$id"]
                + "#/$defs/reaction_remove_encrypted_payload_plaintext"
            },
            registry=cls.registry,
        )
        cls.kdf_fixture = json.loads(
            (ARTIFACTS / "fixtures" / "arkret-private-kdf-fixture.json").read_text(encoding="utf-8")
        )

    def base_envelope(self, target_ref: str, routing_tag: str) -> dict:
        return {
            "version": "1.0",
            "content_type": "application/json",
            "encryption_profile": "ak.encryption.epoch_content_aead.v1",
            "encryption_context": {
                "epoch": "3",
                "group_state_event_id": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix",
                "routing_context": {
                    "target_ref": target_ref,
                    "routing_tag": routing_tag,
                },
                "content_key_salt": "A" * 43,
                "root_ref": "sha256:" + "1" * 64,
                "key_commitment": "sha256:" + "2" * 64,
                "protection": {
                    "root_refs": ["sha256:" + "1" * 64],
                    "blob_refs": [],
                    "backup_ids": ["ak:backup:019a0000-0000-7000-8000-000000000001"],
                },
            },
            "ciphertext": "Y2lwaGVydGV4dA",
        }

    def test_kdf_kat_uses_message_id_and_binds_the_complete_actor(self) -> None:
        case = next(
            c for c in self.kdf_fixture["cases"] if c["case_id"] == "reaction_routing_hmac_nfc"
        )
        inp = case["input"]
        exp = case["expected"]
        self.assertTrue(inp["target_ref"].startswith("ak:message:"))
        root = bytes.fromhex(inp["routing_root_hex"])
        ctx_bytes = canonical_json(
            {
                "effective_scope": inp["effective_scope"],
                "target_ref": inp["target_ref"],
                "routing_window": inp["routing_window"],
                "actor_id": inp["actor_id"],
            }
        ).encode("utf-8")
        self.assertEqual(ctx_bytes.decode("utf-8"), inp["routing_context_canonical_json"])
        derived_key = expand_with_label(root, inp["expand_with_label"], ctx_bytes, 32)
        self.assertEqual(derived_key.hex(), exp["routing_hmac_key_hex"])
        for idx, emoji_case in enumerate(inp["emoji_cases"]):
            raw = "".join(chr(int(cp[2:], 16)) for cp in emoji_case["source_codepoints"])
            nfc = unicodedata.normalize("NFC", raw).encode("utf-8")
            self.assertEqual(nfc.hex(), emoji_case["nfc_utf8_hex"])
            self.assertEqual(
                hmac.new(derived_key, nfc, hashlib.sha256).hexdigest(),
                exp["tags_hex"][idx],
            )
        second = exp["cross_sender_isolation"]
        context = json.loads(ctx_bytes)
        context["actor_id"] = second["other_actor_id"]
        other_key = expand_with_label(root, inp["expand_with_label"], canonical_json(context).encode(), 32)
        tag = hmac.new(other_key, bytes.fromhex(inp["emoji_cases"][2]["nfc_utf8_hex"]), hashlib.sha256).hexdigest()
        self.assertEqual(tag, second["other_tag_hex"])
        self.assertNotEqual(tag, exp["tags_hex"][2])

    def test_outer_payload_envelope_and_decrypted_plaintext_end_to_end(self) -> None:
        scope = {
            "kind": "realm",
            "realm_id": "ak:realm:AQpwDm7ZXVTjUWCnaqcmxxZ49Y8CpzFJ-vLzmvCjBXfw",
        }
        target_msg = "ak:message:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix"
        other_msg = "ak:message:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        root = bytes.fromhex("d499f8c5c470770810b6e7f9448b372c355e9e0230db3e7613757d1d3cbfb572")
        created_at = "2026-09-20T16:15:00.000Z"
        actor = next(c for c in self.kdf_fixture["cases"] if c["case_id"] == "reaction_routing_hmac_nfc")["input"]["actor_id"]
        _, tag = derive_routing_tag_b64u(root, scope, target_msg, created_at, "👍🏽", actor)

        outer_add = {
            "target_ref": target_msg,
            "key": tag,
            "encrypted_payload": self.base_envelope(target_msg, tag),
        }
        plaintext_add = {"key": "👍🏽", "annotation": "ship it"}
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=outer_add,
                decrypted_plaintext=plaintext_add,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("accept_verified_plaintext", tag),
        )

        # EventId substitution on outer target_ref or routing_context.target_ref -> schema_violation.
        event_substituted = copy.deepcopy(outer_add)
        event_substituted["encrypted_payload"]["encryption_context"]["routing_context"][
            "target_ref"
        ] = "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix"
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=event_substituted,
                decrypted_plaintext=plaintext_add,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("reject", "schema_violation"),
        )

        # Missing routing_context on encrypted add -> schema_violation.
        missing_routing = copy.deepcopy(outer_add)
        del missing_routing["encrypted_payload"]["encryption_context"]["routing_context"]
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=missing_routing,
                decrypted_plaintext=plaintext_add,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("reject", "schema_violation"),
        )

        # Cross-target mismatch between outer target_ref and routing_context.target_ref.
        cross_target = copy.deepcopy(outer_add)
        cross_target["encrypted_payload"]["encryption_context"]["routing_context"][
            "target_ref"
        ] = other_msg
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=cross_target,
                decrypted_plaintext=plaintext_add,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("reject", "routing_context_mismatch"),
        )

        # Wrong hour window or wrong tag fails receiver tag verification.
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at="2026-09-20T17:15:00.000Z",
                effective_scope=scope,
                outer_payload=outer_add,
                decrypted_plaintext=plaintext_add,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("reject", "routing_tag_verification_failed"),
        )
        wrong_tag_outer = copy.deepcopy(outer_add)
        wrong_tag_outer["key"] = "Z" * 43
        wrong_tag_outer["encrypted_payload"]["encryption_context"]["routing_context"][
            "routing_tag"
        ] = "Z" * 43
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=wrong_tag_outer,
                decrypted_plaintext=plaintext_add,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("reject", "routing_tag_verification_failed"),
        )

        # ak.reaction.add smuggling remove_add_event_ids is rejected; ak.reaction.remove allows it.
        with_remove_hint = {
            "key": "👍🏽",
            "remove_add_event_ids": [
                "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix"
            ],
        }
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=outer_add,
                decrypted_plaintext=with_remove_hint,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("reject", "remove_hint_forbidden_on_add"),
        )
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.remove",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=outer_add,
                decrypted_plaintext=with_remove_hint,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("accept_verified_plaintext", tag),
        )

        # Moderation remove and read-only projection without historical keys succeed without ciphertext.
        mod_remove = {
            "target_ref": target_msg,
            "key": tag,
            "reaction_actor_id": {
                "kind": "account",
                "account_id": {
                    "principal_id": "ak:did_core:webvh:z6mkholder:station.example",
                    "station_id": "ak:did_core:webvh:z6mkstation:station.example",
                },
            },
            "expected_reaction_event_id": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix",
        }
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.remove",
                created_at="2026-09-20T19:00:00.000Z",
                effective_scope=scope,
                outer_payload=mod_remove,
                decrypted_plaintext=None,
                routing_root=None,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("accept_metadata_only", None),
        )
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=outer_add,
                decrypted_plaintext=None,
                routing_root=None,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("accept_readonly_opaque_projection", None),
        )


if __name__ == "__main__":
    unittest.main()
