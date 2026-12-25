"""The existing Call lifecycle carrier separates genesis from later deltas."""
import json
import copy
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

SCHEMAS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/schemas"


def validator(document, subschema):
    resources = []
    for path in SCHEMAS.glob("*.json"):
        content = json.loads(path.read_text(encoding="utf-8"))
        if "$id" in content:
            resources.append((content["$id"], Resource.from_contents(content)))
    return Draft202012Validator(
        {"$schema": document["$schema"], "$id": document["$id"], "$defs": document.get("$defs", {}), **subschema},
        registry=Registry().with_resources(resources),
    )


CALL_COMMITTED_REF = {
    "event_id": "ak:event:" + "A" * 44,
    "commit_id": "ak:stream_commit:" + "A" * 44,
    "stream_ref": {"kind": "realm", "realm_id": "ak:realm:" + "A" * 44},
    "stream_position": 1,
}
CALL_CLOCK = "2026-12-11T00:02:00.000Z"


class CallCurrentGenesisSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        current = json.loads((SCHEMAS / "current-state.schema.json").read_text(encoding="utf-8"))
        events = json.loads((SCHEMAS / "event-payload.schema.json").read_text(encoding="utf-8"))
        cls.current = validator(current, current["$defs"]["current_call_state"]["properties"]["value"])
        cls.create = validator(events, events["$defs"]["call_create_payload"])
        cls.delta = validator(events, events["$defs"]["call_state_payload"]["properties"]["state_transition"])

    def test_creation_current_allows_only_explicit_null_and_the_two_initial_states(self):
        for state in ["ringing", "connecting"]:
            self.current.validate({"from": None, "to": state})
        for state in ["scheduled", "active", "ended", "missed", "failed", "cancelled"]:
            self.assertFalse(self.current.is_valid({"from": None, "to": state}))
        for value in [{"to": "ringing"}, {"from": None, "to": "ringing", "call_id": "extra"}]:
            self.assertFalse(self.current.is_valid(value))

    def test_creation_allows_no_calendar_dependency(self):
        retired = {"strand_id": "ak:strand:" + "A" * 44,
                   "schedule_source_ref": CALL_COMMITTED_REF,
                   "occurrence": "2026-12-11T00:00:00[Etc/UTC]"}
        for state in ["ringing", "connecting"]:
            self.create.validate({"initial_state": state})
            self.assertFalse(self.create.is_valid({"initial_state": state, "schedule_binding": retired}))
        for state in ["scheduled", "active", "ended", "missed", "failed", "cancelled", "unknown"]:
            self.assertFalse(self.create.is_valid({"initial_state": state}))
        self.assertFalse(self.create.is_valid({"initial_state": "ringing", "call_id": "extra"}))

    def test_later_event_deltas_still_require_a_nonnull_predecessor(self):
        self.delta.validate({"from": "connecting", "to": "active"})
        self.current.validate({"from": "connecting", "to": "active"})
        self.assertFalse(self.delta.is_valid({"from": None, "to": "ringing"}))

    def test_native_timeout_cas_has_only_the_applicable_coordinates(self):
        revision = CALL_COMMITTED_REF["commit_id"]
        basis = {"expected_commit_id": revision, "governance_generation": "0"}
        self.delta.validate({"from": "ringing", "to": "missed", "timeout_basis": basis})
        self.assertFalse(self.delta.is_valid({"from": "scheduled", "to": "missed", "timeout_basis": basis}))
        self.assertFalse(self.delta.is_valid({"from": "ringing", "to": "scheduled"}))
        self.assertFalse(self.current.is_valid({"from": "scheduled", "to": "missed"}))
        for extra in ({"expected_roster_commit_id": revision}, {"deadline_at": CALL_CLOCK}):
            self.assertFalse(self.delta.is_valid({"from": "ringing", "to": "missed",
                                                "timeout_basis": {**basis, **extra}}))
        self.assertFalse(self.delta.is_valid({"from": "active", "to": "ended", "timeout_basis": basis}))
        self.delta.validate({"from": "active", "to": "ended", "timeout_basis":
                             {**basis, "expected_roster_commit_id": revision}})
        self.assertFalse(self.delta.is_valid({"from": "connecting", "to": "active", "timeout_basis": basis}))

    def test_transcript_reference_bytes_match_and_reject_wrong_binding(self):
        from tools.generators.lib.call_recording_codec import LABEL, open_recording, unb64u

        fixture = json.loads((SCHEMAS.parent / "fixtures/call-current-fixture.json").read_text(encoding="utf-8"))
        kat = fixture["capture_transcripts"]["transcript_codec_kat"]
        artifact, start, source = kat["artifact"], kat["start_event"], kat["qualified_source"]
        schema = json.loads((SCHEMAS / "call-transcript-artifact.schema.json").read_text(encoding="utf-8"))
        validator(schema, schema).validate(artifact)
        ciphertext = unb64u(kat["expected"]["ciphertext"])
        self.assertEqual(open_recording(ciphertext, artifact, start, source), unb64u(kat["plaintext"]))
        for member, value in [("exporter_label", LABEL), ("key_ref",
                                 {"algorithm": "MLS", "group_state_ref": CALL_COMMITTED_REF["event_id"]})]:
            wrong = copy.deepcopy(artifact)
            wrong["encryption"][member] = value
            with self.subTest(member=member), self.assertRaises(ValueError):
                open_recording(ciphertext, wrong, start, source)
        with self.assertRaises(ValueError):
            open_recording(ciphertext, {**artifact, "blob_ref": "ak:blob:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, start, source)

    def test_call_service_fact_is_not_an_applet_installation_fact(self):
        schema = json.loads((SCHEMAS / "authority-commit-operations.schema.json").read_text(encoding="utf-8"))
        check = validator(schema, schema["$defs"]["historical_producer_signer_fact"])
        base = {"kind": "call_service", "event_id": CALL_COMMITTED_REF["event_id"], "actor": {
            "kind": "service", "service_id": "ak:did_core:web:media.example"},
            "verification_method": "did:web:media.example#producer",
            "accepted_at": CALL_CLOCK}
        key = {"public_key_base64url": "A" * 43, "governance_generation": "0"}
        check.validate({**base, "key": key})
        check.validate({**base, "key": {**key, "media_assignment_ref": CALL_COMMITTED_REF}})
        self.assertFalse(check.is_valid({**base, "key": {"public_key_base64url": "A" * 43}}))
        self.assertFalse(check.is_valid({**base, "key": {**key, "registration_ref": CALL_COMMITTED_REF}}))

    def test_creation_writer_registry_points_at_the_genesis_aware_current(self):
        artifacts = SCHEMAS.parent
        for name in ["contract-registry.json", "event-kind-registry.json"]:
            registry = json.loads((artifacts / "registry" / name).read_text(encoding="utf-8"))
            def find_create(value):
                if isinstance(value, dict):
                    if value.get("event_kind") == "ak.call.create":
                        return value
                    for child in value.values():
                        found = find_create(child)
                        if found is not None:
                            return found
                elif isinstance(value, list):
                    for child in value:
                        found = find_create(child)
                        if found is not None:
                            return found
                return None
            writer = find_create(registry)["state_writes"][0]
            self.assertEqual(writer["value_schema_ref"],
                             "schemas/current-state.schema.json#/$defs/current_call_state/properties/value")


class CallActorIdentitySchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        events = json.loads((SCHEMAS / "event-payload.schema.json").read_text(encoding="utf-8"))
        operations = json.loads((SCHEMAS / "call-invitation-operations.schema.json").read_text(encoding="utf-8"))
        cls.roster = validator(events, events["$defs"]["call_state_payload"]["properties"]["roster_delta"])
        cls.binding = validator(events, events["$defs"]["participant_binding"])
        cls.refresh = validator(operations, operations["$defs"]["refresh_join_context"])
        signal = json.loads((SCHEMAS / "call-signal-plaintext.schema.json").read_text(encoding="utf-8"))
        cls.signal = validator(signal, signal)
        cls.actor = {"kind": "account", "account_id": {
            "principal_id": "ak:did_core:web:alice.example",
            "station_id": "ak:did_core:web:station.example",
        }}
        cls.device = "ak:device:01964137-0000-7000-8000-000000000001"

    def test_direct_answer_binds_signed_invitation_and_complete_media(self):
        binding = {"invitation_digest": "sha256:" + "a" * 64, "expires_at": "2026-11-29T00:01:00.000Z"}
        participant = {"actor_id": self.actor, "endpoint": {"kind": "device", "device_id": self.device}, "answer_invitation": binding,
                       "media": {"audio_enabled": True, "video_enabled": False, "screen_share_enabled": False}}

        def valid(p):
            return self.roster.is_valid({"operation": "join", "participant": p})

        self.assertTrue(valid(participant))
        self.assertTrue(valid({**participant, "media": {**participant["media"], "video_enabled": True}}))
        for wrong in [None, {}, {**binding, "signature": "other"},
                      {**binding, "invitation_digest": "sha256:" + "A" * 64}]:
            self.assertFalse(valid({**participant, "answer_invitation": wrong}))
        self.assertFalse(valid({**participant, "media": {"audio_enabled": True}}))
        self.assertFalse(valid({**participant, "focus_handle": "sfu"}))

    def test_join_and_leave_use_complete_actor_and_real_device(self):
        join = {"operation": "join", "participant": {"actor_id": self.actor, "endpoint": {"kind": "device", "device_id": self.device}}}
        leave = {"operation": "leave", "actor_id": self.actor, "endpoint": {"kind": "device", "device_id": self.device},
                 "expected_commit_id": "ak:stream_commit:" + "A" * 44}
        self.roster.validate(join)
        self.roster.validate(leave)
        legacy = copy.deepcopy(leave)
        legacy["expected_commit_id"] = {"commit_id": leave["expected_commit_id"], "stream_position": 3}
        self.assertFalse(self.roster.is_valid(legacy))
        for value, owner in [(join, "participant"), (leave, None)]:
            invalid = copy.deepcopy(value)
            target = invalid[owner] if owner else invalid
            target["actor_id"] = self.actor["account_id"]["principal_id"]
            self.assertFalse(self.roster.is_valid(invalid))
            target["actor_id"] = {"kind": "account", "account_id": {
                "principal_id": self.actor["account_id"]["principal_id"]}}
            self.assertFalse(self.roster.is_valid(invalid))

    def test_liveness_has_no_member_visible_or_private_wire_carrier(self):
        join = {"operation": "join", "participant": {"actor_id": self.actor, "endpoint": {"kind": "device", "device_id": self.device}}}
        self.roster.validate(join)
        for field, value in (("lease_expires_at", CALL_CLOCK), ("transient_left_at", CALL_CLOCK),
                             ("last_observed_at", CALL_CLOCK)):
            with self.subTest(field=field):
                self.assertFalse(self.roster.is_valid({**join, "participant": {**join["participant"], field: value}}))
        for operation in ("heartbeat", "renew", "lease_expired", "transient_leave"):
            with self.subTest(operation=operation):
                self.assertFalse(self.roster.is_valid({**join, "operation": operation}))

    def test_refresh_uses_accepted_participant_without_private_receipt(self):
        refresh = {"kind": "refresh", "participant_id": "ak:rtc_participant:01964137-0000-7000-8000-000000000001"}
        self.refresh.validate(refresh)
        refresh["subject_binding"] = {}
        self.assertFalse(self.refresh.is_valid(refresh))
        self.assertFalse(self.refresh.is_valid({"kind": "refresh"}))

    def test_moderation_targets_the_same_full_actor_namespace(self):
        signal = {"kind": "ak.call.signal", "payload_sequence": "1",
                  "call_id": "ak:call:" + "A" * 44, "signal_kind": "moderation", "sequence": "1",
                  "data": {"action": "kick", "target_actor_id": self.actor, "target_endpoint": {"kind": "device", "device_id": self.device}}}
        self.signal.validate(signal)
        signal["data"]["target_actor_id"] = self.actor["account_id"]["principal_id"]
        self.assertFalse(self.signal.is_valid(signal))

    def test_all_call_signal_data_branches_are_closed(self):
        offer = {"type": "offer", "sdp": "v=0"}
        answer = {"type": "answer", "sdp": "v=0"}
        media = {"audio_enabled": True, "video_enabled": False}
        selection = {
            "invite": {"lifetime_ms": 120000, "media": media},
            "offer": {"offer": offer, "media": media},
            "answer": {"answer": answer, "accepted_media": media},
            "candidate": {"candidates": [{"candidate": "candidate:example"}]},
            "reject": {"reason": "declined"},
            "hangup": {},
            "renegotiate": {"reason_code": "add_track", "ice_restart_requested": False, "offer": offer},
            "mute_state": {"audio_muted": True, "video_muted": False, "by": "self"},
            "media_state": {"screen": {"enabled": True}},
            "speaking": {"speaking": True, "audio_level": 0.4},
            "focus_join": {"focus_handle": "fra-1"},
            "focus_leave": {"focus_handle": "fra-1"},
            "moderation": {"action": "end_for_all"},
            "error": {"code": "turn_credential_expired"},
        }
        for kind, data in selection.items():
            with self.subTest(kind=kind):
                signal = {"kind": "ak.call.signal", "call_id": "ak:call:" + "A" * 44,
                          "payload_sequence": "2", "sequence": "1", "signal_kind": kind, "data": data}
                self.signal.validate(signal)
                self.assertFalse(self.signal.is_valid({**signal, "data": {**data, "extra": True}}))
                self.assertFalse(self.signal.is_valid({**signal, "sequence": 1}))
        bad_data = {"reject": {}, "ack": {"acknowledged_sequence": "1"},
                    "renegotiate": {**selection["renegotiate"], "answer": answer},
                    "mute_state": {**selection["mute_state"], "target_actor_id": self.actor}}
        for kind, data in bad_data.items():
            with self.subTest(kind=kind):
                self.assertFalse(self.signal.is_valid({"kind": "ak.call.signal",
                    "call_id": "ak:call:" + "A" * 44, "payload_sequence": "2",
                    "sequence": "1", "signal_kind": kind, "data": data}))

    def test_public_binding_rejects_retired_private_commitment(self):
        binding = {"expires_at": "2026-10-17T00:05:00.000Z", "issuer_kid": "did:web:media.example#key", "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
        self.binding.validate(binding)
        binding["subject_binding_digest"] = "sha256:" + "00" * 32
        self.assertFalse(self.binding.is_valid(binding))

    def test_participant_signature_binds_full_station_and_device(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.exceptions import InvalidSignature

        fields = {"actor_id": self.actor, "endpoint": {"kind": "device", "device_id": self.device},
                  "scope_ref": {"kind": "realm", "realm_id": "ak:realm:" + "A" * 44}, "call_id": "ak:call:" + "A" * 44,
                  "focus_handle": "fra-1", "participant_id": "ak:rtc_participant:01964137-0000-7000-8000-000000000001",
                  "expires_at": "2026-10-17T00:05:00.000Z", "issuer_kid": "did:web:media.example#key",
                  "media": {"audio_enabled": True, "video_enabled": False, "screen_share_enabled": False}}
        def transcript(value):
            return b"ak.media.participant_binding.v1\n" + json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        key = Ed25519PrivateKey.from_private_bytes(bytes([11]) * 32)
        signature = key.sign(transcript(fields))
        key.public_key().verify(signature, transcript(fields))
        for mutation in ["station", "device", "media"]:
            changed = copy.deepcopy(fields)
            if mutation == "station":
                changed["actor_id"]["account_id"]["station_id"] = "ak:did_core:web:other.example"
            elif mutation == "device":
                changed["endpoint"]["device_id"] = "ak:device:01964137-0000-7000-8000-000000000002"
            else:
                changed["media"]["screen_share_enabled"] = True
            with self.assertRaises(InvalidSignature):
                key.public_key().verify(signature, transcript(changed))


if __name__ == "__main__":
    unittest.main()
