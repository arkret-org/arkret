"""Independently verify ak.rtc.frame_key.v1 exporter and participant_binding KATs."""

from __future__ import annotations

import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from tools.artifact_lint import core


ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
CONTEXT_SCHEMA_REF = "schemas/media-service-binding-operations.schema.json#/$defs/rtc_frame_key_context"
PARTICIPANT_BINDING_SCHEMA_REF = "schemas/event-payload.schema.json#/$defs/participant_binding"


def unb64u(text: str) -> bytes:
    padding = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + padding)


def canonical_jcs(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def expand_with_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    def varint(size: int) -> bytes:
        if size < 64:
            return bytes([size])
        if size < 16384:
            return (0x4000 | size).to_bytes(2, "big")
        return (0x80000000 | size).to_bytes(4, "big")

    full_label = ("MLS 1.0 " + label).encode("ascii")
    info = (
        length.to_bytes(2, "big")
        + varint(len(full_label))
        + full_label
        + varint(len(context))
        + context
    )
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(secret)


def mls_exporter_sha256(exporter_secret: bytes, label: str, context: bytes, length: int = 32) -> bytes:
    derived_secret = expand_with_label(exporter_secret, label, b"", 32)
    return expand_with_label(derived_secret, "exported", hashlib.sha256(context).digest(), length)


def evaluate_frame_key_source(
    *,
    validator,
    context: object,
    exporter_secret: bytes,
    call_scope_ref: dict,
    call_id: str,
    winning_call_epoch: str,
    committed_focus_id: str | None,
    locked_epoch_branches: dict[str, str],
    roster_entry: dict | None,
    key_origin: str = "winning_call_mls_exporter",
) -> tuple[str, str]:
    """Evaluate both schema closure and semantic Call/epoch/source rules."""
    if key_origin != "winning_call_mls_exporter":
        return ("reject", "e2ee_key_source_unauthorised")
    if not validator.is_valid(context) or not isinstance(context, dict):
        return ("reject", "e2ee_key_source_unauthorised")
    if context["scope_ref"] != call_scope_ref or context["call_id"] != call_id:
        return ("reject", "e2ee_key_source_unauthorised")
    if context["epoch_id"] != winning_call_epoch:
        return ("reject", "e2ee_key_source_unauthorised")

    branch = context["frame_key_kind"]
    expected_branch = "focus" if committed_focus_id is not None else "direct"
    if branch != expected_branch:
        return ("reject", "e2ee_key_source_unauthorised")

    prior_branch = locked_epoch_branches.get(context["epoch_id"])
    if prior_branch is not None and prior_branch != branch:
        return ("reject", "e2ee_key_source_unauthorised")
    locked_epoch_branches[context["epoch_id"]] = branch

    if branch == "focus":
        if (
            roster_entry is None
            or context["focus_handle"] != committed_focus_id
            or context["participant_id"] != roster_entry["participant_id"]
            or context["endpoint"] != roster_entry["endpoint"]
        ):
            return ("reject", "e2ee_key_source_unauthorised")

    derived = mls_exporter_sha256(
        exporter_secret,
        "ak.rtc.frame_key.v1",
        canonical_jcs(context).encode("utf-8"),
        32,
    )
    return ("ok", derived.hex())


class MediaFrameKeyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = core.parse_json_file(ARTIFACTS / "registry/exporter-label-registry.json")
        cls.vectors = core.parse_json_file(ARTIFACTS / "registry/vector-registry.json")
        cls.fixture = core.parse_json_file(ARTIFACTS / "fixtures/media-binding-fixture.json")
        schema_file, pointer = CONTEXT_SCHEMA_REF.split("#")
        cls.context_validator = core.schema_validator(ARTIFACTS / schema_file, "#" + pointer)
        pb_file, pb_pointer = PARTICIPANT_BINDING_SCHEMA_REF.split("#")
        cls.pb_validator = core.schema_validator(ARTIFACTS / pb_file, "#" + pb_pointer)

    def test_exporter_registry_binds_closed_rtc_frame_key_context_schema(self) -> None:
        entry = next(row for row in self.registry["labels"] if row["label"] == "ak.rtc.frame_key.v1")
        self.assertEqual(entry["primitive"], "MLS-Exporter")
        self.assertEqual(entry["output_bytes"], 32)
        self.assertEqual(entry["context_schema_ref"], CONTEXT_SCHEMA_REF)
        self.assertTrue(entry["empty_context_forbidden"])
        self.assertEqual(entry["empty_context_error"], "e2ee_key_source_unauthorised")

    def test_participant_binding_three_field_wire_and_nine_field_signing_kat(self) -> None:
        case = next(row for row in self.fixture["cases"] if row["case_id"] == "participant_binding_required")
        self.assertEqual(case["wire_schema_ref"], PARTICIPANT_BINDING_SCHEMA_REF)
        kat = case["kat"]
        wire = kat["wire_participant_binding"]
        self.assertEqual(sorted(wire.keys()), ["expires_at", "issuer_kid", "signature"])
        self.pb_validator.validate(wire)
        self.assertFalse(self.pb_validator.is_valid({**wire, "focus_handle": "fra-1"}))

        reconstructed = {
            **kat["reconstructed_context"],
            "expires_at": wire["expires_at"],
            "issuer_kid": wire["issuer_kid"],
        }
        self.assertEqual(len(reconstructed), 9)
        jcs_utf8 = canonical_jcs(reconstructed)
        self.assertEqual(jcs_utf8, kat["canonical_nine_field_jcs_utf8"])
        signing_input = kat["domain_label"].encode("ascii") + b"\n" + jcs_utf8.encode("utf-8")
        self.assertEqual(signing_input.hex(), kat["signing_input_hex"])

        public_key = Ed25519PublicKey.from_public_bytes(unb64u(kat["issuer_public_key_base64url"]))
        signature = unb64u(wire["signature"])
        public_key.verify(signature, signing_input)

        with self.assertRaises(InvalidSignature):
            public_key.verify(signature, b"ak.media.backend_token.v1\n" + jcs_utf8.encode("utf-8"))

        substitutions = {
            "scope_ref": {"kind": "realm", "realm_id": "ak:realm:AU9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09P"},
            "call_id": "ak:call:AU9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09P",
            "focus_handle": "us-east-2",
            "actor_id": {
                "kind": "account",
                "account_id": {
                    "principal_id": "ak:did_core:webvh:z6mkotheractor",
                    "station_id": "ak:did_core:webvh:z6mkfixturestationexample",
                },
            },
            "endpoint": {"kind": "device", "device_id": "ak:device:0198c2f4-0000-7000-8000-000000000099"},
            "participant_id": "ak:rtc_participant:0198c2f4-0000-7000-8000-000000000099",
            "expires_at": "2026-05-27T12:35:00.000Z",
            "media": {"audio_enabled": True, "video_enabled": False, "screen_share_enabled": False},
            "issuer_kid": "did:webvh:z6mkfixturemedia:media.example#key-2",
        }
        self.assertEqual(set(substitutions.keys()), set(reconstructed.keys()))
        for field, replacement in substitutions.items():
            with self.subTest(field=field):
                mutated = deepcopy(reconstructed)
                mutated[field] = replacement
                bad_input = b"ak.media.participant_binding.v1\n" + canonical_jcs(mutated).encode("utf-8")
                with self.assertRaises(InvalidSignature):
                    public_key.verify(signature, bad_input)

    def test_dual_branch_rtc_frame_key_kats_and_schema_semantic_negatives(self) -> None:
        case = next(row for row in self.fixture["cases"] if row["case_id"] == "e2ee_key_source")
        self.assertEqual(case["context_schema_ref"], CONTEXT_SCHEMA_REF)
        kat = case["exporter_kat"]
        secret = bytes.fromhex(kat["exporter_secret_hex"])
        self.assertEqual(len(secret), 32)
        vectors = {row["name"]: row for row in kat["vectors"]}
        self.assertEqual(
            set(vectors.keys()),
            {
                "direct_epoch_zero",
                "focus_epoch_zero",
                "direct_epoch_above_ieee754_safe_integer",
                "focus_epoch_above_ieee754_safe_integer",
                "direct_epoch_uint64_max",
                "focus_epoch_uint64_max",
                "focus_epoch_zero_distinct_endpoint",
            },
        )

        derived_keys = set()
        for name, row in vectors.items():
            with self.subTest(vector=name):
                ctx = row["context"]
                self.context_validator.validate(ctx)
                expected_len = 6 if row["branch"] == "direct" else 7
                self.assertEqual(len(ctx), expected_len)
                jcs_utf8 = canonical_jcs(ctx)
                self.assertEqual(jcs_utf8, row["context_jcs_utf8"])
                self.assertEqual(jcs_utf8.encode("utf-8").hex(), row["context_jcs_hex"])
                recomputed = mls_exporter_sha256(secret, "ak.rtc.frame_key.v1", jcs_utf8.encode("utf-8"), 32).hex()
                self.assertEqual(recomputed, row["expected_frame_key_hex"])
                derived_keys.add(recomputed)
        self.assertEqual(len(derived_keys), len(vectors))

        base_direct = deepcopy(vectors["direct_epoch_zero"]["context"])
        base_focus = deepcopy(vectors["focus_epoch_zero"]["context"])
        schema_negatives = {
            "epoch_json_integer_rejected": {**base_direct, "epoch_id": 7},
            "epoch_leading_zero_rejected": {**base_direct, "epoch_id": "00"},
            "epoch_prefixed_string_rejected": {**base_focus, "epoch_id": "ak:mls_epoch:7"},
            "epoch_above_uint64_max_rejected": {**base_direct, "epoch_id": "18446744073709551616"},
            "epoch_negative_rejected": {**base_direct, "epoch_id": "-1"},
            "shared_five_field_partial_context_rejected": {
                k: v for k, v in base_direct.items() if k != "actor_id"
            },
            "direct_with_focus_id_or_participant_id_rejected": {
                **base_direct,
                "focus_handle": "fra-1",
            },
            "focus_with_actor_id_rejected": {
                **base_focus,
                "actor_id": base_direct["actor_id"],
            },
            "focus_missing_participant_id_or_focus_id_rejected": {
                k: v for k, v in base_focus.items() if k != "participant_id"
            },
        }
        for name, bad_ctx in schema_negatives.items():
            with self.subTest(schema_negative=name):
                self.assertFalse(self.context_validator.is_valid(bad_ctx))

        roster_entry = {
            "participant_id": base_focus["participant_id"],
            "endpoint": base_focus["endpoint"],
        }
        locked_branches: dict[str, str] = {}
        ok_status, ok_key = evaluate_frame_key_source(
            validator=self.context_validator,
            context=base_direct,
            exporter_secret=secret,
            call_scope_ref=base_direct["scope_ref"],
            call_id=base_direct["call_id"],
            winning_call_epoch="0",
            committed_focus_id=None,
            locked_epoch_branches=locked_branches,
            roster_entry=None,
        )
        self.assertEqual((ok_status, ok_key), ("ok", vectors["direct_epoch_zero"]["expected_frame_key_hex"]))

        # Switching direct -> focus inside epoch "0" without advancing the Call MLS epoch fails closed.
        self.assertEqual(
            evaluate_frame_key_source(
                validator=self.context_validator,
                context=base_focus,
                exporter_secret=secret,
                call_scope_ref=base_focus["scope_ref"],
                call_id=base_focus["call_id"],
                winning_call_epoch="0",
                committed_focus_id="fra-1",
                locked_epoch_branches=locked_branches,
                roster_entry=roster_entry,
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )

        # Wrong endpoint relative to frozen call_roster entry fails closed.
        self.assertEqual(
            evaluate_frame_key_source(
                validator=self.context_validator,
                context=vectors["focus_epoch_zero_distinct_endpoint"]["context"],
                exporter_secret=secret,
                call_scope_ref=base_focus["scope_ref"],
                call_id=base_focus["call_id"],
                winning_call_epoch="0",
                committed_focus_id="fra-1",
                locked_epoch_branches={},
                roster_entry=roster_entry,
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )

        # Non-winning or foreign-scope epoch and backend cloud key escrow fail closed.
        self.assertEqual(
            evaluate_frame_key_source(
                validator=self.context_validator,
                context=base_focus,
                exporter_secret=secret,
                call_scope_ref=base_focus["scope_ref"],
                call_id=base_focus["call_id"],
                winning_call_epoch="1",
                committed_focus_id="fra-1",
                locked_epoch_branches={},
                roster_entry=roster_entry,
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        self.assertEqual(
            evaluate_frame_key_source(
                validator=self.context_validator,
                context=base_focus,
                exporter_secret=secret,
                call_scope_ref=base_focus["scope_ref"],
                call_id=base_focus["call_id"],
                winning_call_epoch="0",
                committed_focus_id="fra-1",
                locked_epoch_branches={},
                roster_entry=roster_entry,
                key_origin="backend_cloud_kms",
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )


if __name__ == "__main__":
    unittest.main()
