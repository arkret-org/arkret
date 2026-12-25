from __future__ import annotations

import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry, canonical_json


def evaluate_recording_key_admission(
    *,
    validator: Draft202012Validator,
    context: object,
    exporter_label: str = "ak.rtc.recording_key.v1",
    key_origin: str = "mls_exporter",
    is_personal_sidecar: bool = False,
    assigned_media_service_id: str = "ak:did_core:webvh:z6mkmediasvc:media.example",
    assigned_focus_id: str = "focus-call-1",
    start_call_id: str = "ak:call:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
    start_event_id: str = "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO",
    start_winning_epoch: str = "4",
    authorized_participants: set[tuple[str, str]] | None = None,
) -> tuple[str, str | None]:
    if key_origin != "mls_exporter" or exporter_label != "ak.rtc.recording_key.v1" or context == {}:
        return ("reject", "e2ee_key_source_unauthorised")
    if not validator.is_valid(context):
        return ("reject", "schema_violation")
    assert isinstance(context, dict)
    if (
        context["call_id"] != start_call_id
        or context["recording_start_event_id"] != start_event_id
    ):
        return ("reject", "e2ee_key_source_unauthorised")
    if "media_service_id" in context:
        if is_personal_sidecar:
            return ("reject", "e2ee_key_source_unauthorised")
        if (
            context["media_service_id"] != assigned_media_service_id
            or context["focus_handle"] != assigned_focus_id
        ):
            return ("reject", "e2ee_key_source_unauthorised")
        return ("accept", canonical_json(context))
    participants = authorized_participants or set()
    actor_key = canonical_json(context["producer_actor_id"])
    endpoint_key = canonical_json(context["producer_endpoint"])
    if (
        context["epoch_id"] != start_winning_epoch
        or (actor_key, endpoint_key) not in participants
    ):
        return ("reject", "e2ee_key_source_unauthorised")
    return ("accept", canonical_json(context))


class RecordingExporterContextContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.profiles = json.loads(
            (ARTIFACTS / "profiles" / "conformance-profiles.json").read_text(encoding="utf-8")
        )
        cls.exporter_registry = json.loads(
            (ARTIFACTS / "registry" / "exporter-label-registry.json").read_text(encoding="utf-8")
        )
        cls.artifact_schema = json.loads(
            (ARTIFACTS / "schemas" / "call-recording-artifact.schema.json").read_text(encoding="utf-8")
        )
        cls.context_validator = Draft202012Validator(
            {
                "$ref": cls.artifact_schema["$id"]
                + "#/$defs/recording_encryption/properties/context"
            },
            registry=cls.registry,
        )

    def test_profile_exporter_registry_and_schema_align_on_two_branch_scope_ref_context(self) -> None:
        clause = self.profiles["profile_requirements"]["ak.profile.media_service_binding.v1"][
            "additional_requirements"
        ]["recording_key_source_must"]
        self.assertIn(
            "schemas/call-recording-artifact.schema.json#/$defs/recording_encryption/properties/context",
            clause,
        )
        self.assertIn("scope_ref", clause)
        self.assertIn("producer_actor_id", clause)
        self.assertIn("producer_endpoint", clause)
        self.assertIn("uint64_decimal", clause)
        self.assertIn("Sidecar", clause)
        self.assertNotIn("{realm_id,", clause)

        row = next(
            r for r in self.exporter_registry["labels"] if r["label"] == "ak.rtc.recording_key.v1"
        )
        self.assertEqual(row["output_bytes"], 32)
        self.assertEqual(
            row["context_schema_ref"],
            "call-recording-artifact.schema.json#/$defs/recording_encryption/properties/context",
        )

    def test_service_and_participant_branches_and_negative_rejections(self) -> None:
        scope_ref = {
            "kind": "realm",
            "realm_id": "ak:realm:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
        }
        call_id = "ak:call:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI"
        recording_id = "rec_019a0000-0000-7000-8000-000000000001"
        start_id = "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO"

        service_ctx = {
            "scope_ref": scope_ref,
            "call_id": call_id,
            "focus_handle": "focus-call-1",
            "recording_id": recording_id,
            "media_service_id": "ak:did_core:webvh:z6mkmediasvc:media.example",
            "recording_start_event_id": start_id,
        }
        outcome, jcs_svc = evaluate_recording_key_admission(
            validator=self.context_validator, context=service_ctx
        )
        self.assertEqual(outcome, "accept")
        self.assertTrue(jcs_svc and '"scope_ref":' in jcs_svc)

        actor = {
            "kind": "account",
            "account_id": {
                "principal_id": "ak:did_core:webvh:z6mkholder:station.example",
                "station_id": "ak:did_core:webvh:z6mkstation:station.example",
            },
        }
        endpoint = {
            "kind": "device",
            "device_id": "ak:device:019a0000-0000-7000-8000-000000000002",
        }
        participant_ctx = {
            "scope_ref": scope_ref,
            "call_id": call_id,
            "epoch_id": "4",
            "recording_id": recording_id,
            "producer_actor_id": actor,
            "producer_endpoint": endpoint,
            "recording_start_event_id": start_id,
        }
        participants = {(canonical_json(actor), canonical_json(endpoint))}
        outcome_p, jcs_p = evaluate_recording_key_admission(
            validator=self.context_validator,
            context=participant_ctx,
            authorized_participants=participants,
        )
        self.assertEqual(outcome_p, "accept")
        self.assertNotEqual(jcs_svc, jcs_p)

        # Retired realm_id, mixed branches, missing field, or integer epoch_id -> schema_violation.
        legacy_realm_id = {**service_ctx, "realm_id": scope_ref["realm_id"]}
        del legacy_realm_id["scope_ref"]
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator, context=legacy_realm_id
            ),
            ("reject", "schema_violation"),
        )
        mixed_ctx = {**service_ctx, "epoch_id": "4"}
        self.assertEqual(
            evaluate_recording_key_admission(validator=self.context_validator, context=mixed_ctx),
            ("reject", "schema_violation"),
        )
        missing_field = {k: v for k, v in service_ctx.items() if k != "focus_handle"}
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator, context=missing_field
            ),
            ("reject", "schema_violation"),
        )
        int_epoch = {**participant_ctx, "epoch_id": 4}
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator,
                context=int_epoch,
                authorized_participants=participants,
            ),
            ("reject", "schema_violation"),
        )

        # Wrong endpoint, latest-epoch drift instead of Start epoch, cross-Call, wrong Start,
        # wrong label, KMS key, empty context, and Sidecar service capture -> e2ee_key_source_unauthorised.
        wrong_endpoint = {
            **participant_ctx,
            "producer_endpoint": {
                "kind": "device",
                "device_id": "ak:device:019a0000-0000-7000-8000-000000000099",
            },
        }
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator,
                context=wrong_endpoint,
                authorized_participants=participants,
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        latest_epoch_drift = {**participant_ctx, "epoch_id": "5"}
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator,
                context=latest_epoch_drift,
                authorized_participants=participants,
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        wrong_call = {
            **service_ctx,
            "call_id": "ak:call:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        }
        self.assertEqual(
            evaluate_recording_key_admission(validator=self.context_validator, context=wrong_call),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        wrong_start = {
            **service_ctx,
            "recording_start_event_id": "ak:event:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
        }
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator, context=wrong_start
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        for bad_label in ("ak.rtc.frame_key.v1", "ak.rtc.transcript_key.v1"):
            self.assertEqual(
                evaluate_recording_key_admission(
                    validator=self.context_validator,
                    context=service_ctx,
                    exporter_label=bad_label,
                ),
                ("reject", "e2ee_key_source_unauthorised"),
            )
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator, context=service_ctx, key_origin="backend_kms"
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        self.assertEqual(
            evaluate_recording_key_admission(validator=self.context_validator, context={}),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator,
                context=service_ctx,
                is_personal_sidecar=True,
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )


if __name__ == "__main__":
    unittest.main()
