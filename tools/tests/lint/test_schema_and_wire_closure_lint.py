from __future__ import annotations

import sys
import unittest


# --- Suite section: test_call_current_genesis_schema ---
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


class OperationDtoClosureTests(unittest.TestCase):
    def test_ref_with_sibling_restrictions_uses_target_closure(self):
        from unittest.mock import patch
        from tools.artifact_lint import bindings

        owner = SCHEMAS / "example.json"
        schema = {"$ref": "./event.json", "properties": {"kind": {"const": "submit"}}}
        lint = bindings.Lint()
        with patch.object(bindings, "load_artifact_schema_from_ref") as resolve:
            resolve.return_value = {"type": "object", "additionalProperties": False}
            bindings._check_dto_schema(lint, owner, "submit request", "schemas/example.json", schema, set())
            resolve.assert_called_once_with(lint, owner, "schemas/event.json")
            self.assertFalse(lint.errors)
            resolve.return_value = {"type": "object"}
            bindings._check_dto_schema(lint, owner, "submit request", "schemas/example.json", schema, set())
            self.assertEqual(len(lint.errors), 1)

    def test_tagged_response_requires_every_object_branch_to_be_closed(self):
        from tools.artifact_lint.bindings import _check_dto_schema, Lint

        branch = {"properties": {"state": {"const": "ready"}}, "additionalProperties": False}
        schema = {"type": "object", "oneOf": [branch, {"type": "string"}]}
        lint = Lint()
        args = (lint, SCHEMAS / "example.json", "resolve response", "schemas/example.json", schema, set())
        _check_dto_schema(*args)
        self.assertFalse(lint.errors)
        del branch["additionalProperties"]
        _check_dto_schema(*args)
        self.assertEqual(len(lint.errors), 1)
        self.assertIn("resolve response DTO is not closed", lint.errors[0])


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


# --- Suite section: test_signal_envelope_schema ---
"""Signal carrier closure and class-independent ciphertext size regression checks."""

import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


TEST_SIGNAL_ENVELOPE_SCHEMA_SCHEMAS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/schemas"


class SignalEnvelopeSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        resources = []
        for path in TEST_SIGNAL_ENVELOPE_SCHEMA_SCHEMAS.glob("*.json"):
            document = json.loads(path.read_text(encoding="utf-8"))
            resources.append((document["$id"], Resource.from_contents(document)))
        cls.validator = Draft202012Validator(
            {"$ref": "https://arkret.org/v1/schemas/signal-envelope.schema.json"},
            registry=Registry().with_resources(resources),
        )

    def envelope(self):
        realm = "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
        device = "ak:device:01964137-1000-7000-8000-000000000011"
        return {
            "scope_ref": {"kind": "realm", "realm_id": realm},
            "sender_actor_id": {
                "kind": "account",
                "account_id": {
                    "principal_id": "ak:did_core:webvh:z6mkfixture",
                    "station_id": "ak:did_core:webvh:z6mkfixturestation",
                },
            },
            "sender_endpoint": {"kind": "device", "device_id": device},
            "authority_commit_id": "ak:stream_commit:" + "A" * 44,
            "signal_class": "session",
            "sent_at": "2026-08-31T00:00:00.000Z",
            "expires_at": "2026-08-31T00:00:30.000Z",
            "encrypted_payload": {
                "encryption_profile": "ak.signal_exporter_aead.v1",
                "key_ref": {
                    "group_state_ref": "sha256:" + "b" * 64,
                },
                "purpose": "ak.signal.v1",
                "aead_profile": "ak.aead.aes128_gcm.v1",
                "epoch": "1",
                "nonce": "A" * 16,
                "ciphertext": "A" * 22,
            },
            "proof": {
                "verification_method": "did:webvh:z6mkfixture:alice.example#" + device,
                "signature": "A" * 86,
            },
        }

    def test_rebuilt_aad_and_injected_created_at_never_travel_on_the_wire(self):
        envelope = self.envelope()
        self.validator.validate(envelope)
        redundant = copy.deepcopy(envelope)
        redundant["proof"]["envelope_digest"] = "sha256:" + "d" * 64
        self.assertFalse(self.validator.is_valid(redundant))
        with_aad_digest = copy.deepcopy(envelope)
        with_aad_digest["encrypted_payload"]["aad_digest"] = "sha256:" + "c" * 64
        self.assertFalse(self.validator.is_valid(with_aad_digest))
        with_algorithm = copy.deepcopy(envelope)
        with_algorithm["encrypted_payload"]["key_ref"]["algorithm"] = "MLS-EXPORTER-AEAD"
        self.assertFalse(self.validator.is_valid(with_algorithm))
        with_created_at = copy.deepcopy(envelope)
        with_created_at["proof"]["created_at"] = envelope["sent_at"]
        self.assertFalse(self.validator.is_valid(with_created_at))

    def test_ciphertext_limit_matches_46_kib_plaintext_plus_tag(self):
        maximum = ((46 * 1024 + 16) * 8 + 5) // 6
        self.assertEqual(maximum, 62827)
        for size in (22, maximum - 1, maximum):
            envelope = self.envelope()
            envelope["encrypted_payload"]["ciphertext"] = "A" * size
            self.validator.validate(envelope)
        for size in (21, maximum + 1, 65558):
            envelope = self.envelope()
            envelope["encrypted_payload"]["ciphertext"] = "A" * size
            self.assertFalse(self.validator.is_valid(envelope))

    def test_proof_schema_is_required_and_closed(self):
        envelope = self.envelope()
        self.validator.validate(envelope)
        for member in envelope["proof"]:
            mutated = copy.deepcopy(envelope)
            del mutated["proof"][member]
            self.assertFalse(self.validator.is_valid(mutated))
        for value in (
            None,
            {},
            {**envelope["proof"], "device_evidence": {}},
            {**envelope["proof"], "kind": "detached_jws"},
            {**envelope["proof"], "jws": "eyJhbGciOiJFUzI1NiJ9.." + "A" * 86},
        ):
            self.assertFalse(self.validator.is_valid({**envelope, "proof": value}))

    def test_closed_ordinary_and_agent_sender_branches(self):
        envelope = self.envelope()
        for member in ("device_projection_attestation", "authorization_chain", "sender_agent_id"):
            self.assertFalse(self.validator.is_valid({**envelope, member: {}}))
        agent = copy.deepcopy(envelope)
        del agent["sender_endpoint"]
        self.assertFalse(self.validator.is_valid(agent))
        method = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#runtime-1"
        agent["proof"]["verification_method"] = method
        agent["sender_actor_id"]["account_id"]["principal_id"] = "ak:did_core:" + method[4:].split("#")[0]
        agent["sender_endpoint"] = {"kind": "agent_runtime", "verification_method": method}
        self.validator.validate(agent)
        for invalid in (None, "", "agent", {}, {**agent["sender_endpoint"], "device_id": "invalid"}):
            self.assertFalse(self.validator.is_valid({**agent, "sender_endpoint": invalid}))
        realm = envelope["scope_ref"]["realm_id"]
        bot = {"kind": "realm", "realm_actor_id": {"realm_id": realm, "bot_id": "ak:bot:" + "A" * 44}}
        self.validator.validate({**envelope, "sender_actor_id": bot})
        self.assertFalse(self.validator.is_valid({**agent, "sender_actor_id": bot}))
        for actor in ({"kind": "service", "service_id": "ak:did_core:webvh:z6mkfixturestation"},
                      {"kind": "ghost", "realm_ghost_id": {"realm_id": realm, "ghost_id": "ak:ghost:" + "A" * 44}}):
            self.assertFalse(self.validator.is_valid({**envelope, "sender_actor_id": actor}))

    def test_schema_acceptance_does_not_assert_signature_authenticity(self):
        envelope = self.envelope()
        self.validator.validate(envelope)
        envelope["proof"]["signature"] = "B" * 85 + "A"
        self.validator.validate(envelope)

    def test_realm_signal_forbids_parent_authority_cut(self):
        envelope = self.envelope()
        parent = "ak:stream_commit:" + "B" * 44
        self.assertFalse(self.validator.is_valid({**envelope, "parent_realm_authority_commit_id": parent}))


# --- Suite section: check_public_type_duplicates_suite ---
import copy
import unittest

from tools.checks.check_public_type_duplicates import object_duplicates


class PublicTypeDuplicateTests(unittest.TestCase):
    def test_object_order_is_ignored_but_json_values_remain_distinct(self):
        values = [True, 1, 1.0, '1', False, 0, 0.0, -0.0, None, 'null',
                  {}, [], [1, 2], [2, 1], {'x': True}, {'x': 1}]
        definitions = {}
        expected = set()
        for index, value in enumerate(values):
            fields = {'data': {'const': value}, 'id': {'type': 'string'}}
            definitions[f'a{index}'] = {'type': 'object', 'properties': fields}
            definitions[f'b{index}'] = {'properties': dict(reversed(fields.items())), 'type': 'object'}
            expected.add(frozenset(f'one.schema.json#/$defs/{prefix}{index}' for prefix in ('a', 'b')))
        self.assertEqual(object_duplicates({'one.schema.json': {'$defs': definitions}}), expected)

    def test_shared_reference_paths_do_not_require_expanded_json(self):
        from unittest.mock import patch

        definitions = {'leaf': {'type': 'string', 'minLength': 1}}
        previous = 'leaf'
        for depth in range(10):
            name = f'branch{depth}'
            definitions[name] = {'allOf': [{'$ref': f'#/$defs/{previous}'} for _ in range(2)]}
            previous = name
        for name in ('first', 'second'):
            definitions[name] = {'type': 'object', 'properties': {'item': {'$ref': f'#/$defs/{previous}'}}}
        documents = {'one.schema.json': {'$defs': definitions}}
        expected = frozenset({'one.schema.json#/$defs/first', 'one.schema.json#/$defs/second'})
        dumps = json.dumps
        leaf_visits = 0

        def scalar_dumps(value, **kwargs):
            nonlocal leaf_visits
            if isinstance(value, (dict, list)):
                self.fail('duplicate checking must not serialize expanded containers')
            if value == 'string':
                leaf_visits += 1
            return dumps(value, **kwargs)

        with patch.object(json, 'dumps', scalar_dumps):
            self.assertEqual(object_duplicates(documents), {expected})
            self.assertLessEqual(leaf_visits, 2)
            definitions['second']['properties']['item']['maxLength'] = 5
            self.assertFalse(object_duplicates(documents))

    def test_empty_and_nonempty_strings_remain_distinct_through_shared_refs(self):
        documents = {'one.schema.json': {'$defs': {
            'text': {'type': 'string'},
            'first': {'type': 'object', 'properties': {'value': {'$ref': '#/$defs/text'}}},
            'second': {'type': 'object', 'properties': {
                'value': {'$ref': '#/$defs/text', 'minLength': 1}}},
        }}}
        self.assertFalse(object_duplicates(documents))

    def test_cycle_context_does_not_depend_on_unrelated_ancestor(self):
        documents = {'one.schema.json': {'$defs': {
            'node': {'type': 'object', 'properties': {'next': {'$ref': '#/$defs/node'}}},
            'first': {'type': 'object', 'properties': {'value': {'$ref': '#/$defs/node'}}},
            'second': {'type': 'object', 'properties': {'value': {'$ref': '#/$defs/node'}}},
        }}}
        expected = frozenset({'one.schema.json#/$defs/first', 'one.schema.json#/$defs/second'})
        self.assertIn(expected, object_duplicates(documents))

    def test_reference_siblings_are_conjunctions_not_overrides(self):
        documents = {'one.schema.json': {'$defs': {
            'strict': {'type': 'integer', 'minimum': 2},
            'first': {'type': 'object', 'properties': {
                'count': {'$ref': '#/$defs/strict', 'minimum': 1}}},
            'second': {'type': 'object', 'properties': {
                'count': {'type': 'integer', 'minimum': 1}}},
        }}}
        self.assertFalse(object_duplicates(documents))
        documents['one.schema.json']['$defs']['second']['properties']['count'] = {
            '$ref': '#/$defs/strict', 'minimum': 1}
        self.assertTrue(object_duplicates(documents))

    def test_annotations_and_imported_scalars_cannot_hide_a_duplicate(self):
        documents = {
            'one.schema.json': {'$defs': {
                'id': {'type': 'string', 'minLength': 1},
                'entity_view': {'type': 'object', 'properties': {'id': {'$ref': '#/$defs/id'}},
                                'required': ['id'], 'additionalProperties': False},
            }},
            'two.schema.json': {'$defs': {
                'entity_record': {'type': 'object', 'properties': {'id': {'type': 'string', 'minLength': 1}},
                                  'required': ['id'], 'additionalProperties': False,
                                  'description': 'A different label is not a different domain identity.'},
            }},
        }
        expected = {frozenset({'one.schema.json#/$defs/entity_view',
                               'two.schema.json#/$defs/entity_record'})}
        self.assertEqual(object_duplicates(documents), expected)
        changed = copy.deepcopy(documents)
        changed['two.schema.json']['$defs']['entity_record']['required'] = []
        self.assertFalse(object_duplicates(changed))

    def test_a_third_owner_does_not_inherit_a_two_owner_purpose_review(self):
        node = {'type': 'object', 'properties': {'id': {'type': 'string'}}}
        documents = {'one.schema.json': {'$defs': {name: node for name in ('first', 'second', 'third')}}}
        group, = object_duplicates(documents)
        self.assertEqual(len(group), 3)
        self.assertNotEqual(group, frozenset({'one.schema.json#/$defs/first', 'one.schema.json#/$defs/second'}))


# --- Suite section: check_schema_constructability_lint ---
"""Mutation tests for graph-wide JSON Schema constructability analysis."""


import json
import sys
import unittest
from pathlib import Path

CHECK_SCHEMA_CONSTRUCTABILITY_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(CHECK_SCHEMA_CONSTRUCTABILITY_LINT_ROOT))

from tools.artifact_lint.schemas import constructability_errors


CHECK_SCHEMA_CONSTRUCTABILITY_LINT_SCHEMAS = CHECK_SCHEMA_CONSTRUCTABILITY_LINT_ROOT / "spec" / "v1" / "artifacts" / "schemas"


class SchemaConstructabilityLintTest(unittest.TestCase):
    @staticmethod
    def _messages(documents: dict[str, object]) -> list[str]:
        return [message for _document, message in constructability_errors(documents)]

    def test_current_schema_graph_has_no_empty_language(self) -> None:
        documents = {
            path.name: json.loads(path.read_text(encoding="utf-8"))
            for path in sorted(CHECK_SCHEMA_CONSTRUCTABILITY_LINT_SCHEMAS.glob("*.schema.json"))
        }
        self.assertEqual(self._messages(documents), [])

    def test_nested_ref_closed_object_overlay_is_rejected_with_sources(self) -> None:
        documents = {
            "base.schema.json": {
                "$defs": {
                    "closed": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {"id": {"type": "string"}},
                        "additionalProperties": False,
                    }
                }
            },
            "probe.schema.json": {
                "$defs": {"hop": {"$ref": "./base.schema.json#/$defs/closed"}},
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "payload": {
                        "allOf": [
                            {"$ref": "#/$defs/hop"},
                            {
                                "required": ["extra"],
                                "properties": {"extra": {"type": "string"}},
                            },
                        ]
                    }
                },
                "additionalProperties": False,
            },
        }
        messages = self._messages(documents)
        self.assertTrue(any("required property 'extra'" in message for message in messages), messages)
        self.assertTrue(any("base.schema.json#['$defs'].closed" in message for message in messages), messages)
        self.assertTrue(any("properties.payload" in message for message in messages), messages)

    def test_unevaluated_properties_overlay_accepts_ref_declared_members(self) -> None:
        documents = {
            "probe.schema.json": {
                "$defs": {
                    "base": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {"id": {"type": "string"}},
                    }
                },
                "allOf": [
                    {"$ref": "#/$defs/base"},
                    {
                        "type": "object",
                        "required": ["label"],
                        "properties": {"label": {"type": "string"}},
                    },
                ],
                "unevaluatedProperties": False,
            }
        }
        self.assertEqual(self._messages(documents), [])

    def test_nested_required_property_type_intersection_is_rejected(self) -> None:
        documents = {
            "probe.schema.json": {
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "payload": {
                        "allOf": [
                            {"type": "string"},
                            {"$ref": "#/$defs/object_value"},
                        ]
                    }
                },
                "additionalProperties": False,
                "$defs": {"object_value": {"type": "object"}},
            }
        }
        messages = self._messages(documents)
        self.assertTrue(any("no common JSON type" in message for message in messages), messages)

    def test_any_of_with_one_constructible_branch_remains_constructible(self) -> None:
        documents = {
            "probe.schema.json": {
                "anyOf": [
                    {"allOf": [{"type": "string"}, {"type": "object"}]},
                    {"type": "integer", "minimum": 1},
                ]
            }
        }
        messages = self._messages(documents)
        self.assertFalse(any(message.startswith("$ is unconstructible") for message in messages), messages)

    def test_literal_objects_are_not_misread_as_subschemas(self) -> None:
        documents = {
            "probe.schema.json": {
                "type": "object",
                "const": {"type": "not-a-schema", "allOf": False},
                "examples": [{"type": "also-not-a-schema"}],
            }
        }
        self.assertEqual(self._messages(documents), [])


# --- Suite section: test_applet_authoring_proof_schema ---
"""Managed-actor proofs bind one typed audience identity."""

import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

TEST_APPLET_AUTHORING_PROOF_SCHEMA_ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


class AppletAuthoringProofSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        documents = [json.loads(path.read_text(encoding="utf-8"))
                     for path in (TEST_APPLET_AUTHORING_PROOF_SCHEMA_ARTIFACTS / "schemas").glob("*.json")]
        registry = Registry().with_resources(
            (document["$id"], Resource.from_contents(document)) for document in documents
        )
        cls.schema = next(document for document in documents
                          if document["$id"].endswith("/applet-install-authoring.schema.json"))
        cls.validator = Draft202012Validator(
            {"$ref": cls.schema["$id"] + "#/$defs/managed_actor_proof"}, registry=registry
        )
        cls.proof = {
            "verification_method": "did:web:station.example#notary-key",
            "created_at": "2026-09-07T00:00:00.000Z",
            "audience_id": "ak:did_core:web:service.example",
            "signature": "A" * 86,
        }

    def test_typed_audience_and_closed_shape(self):
        self.validator.validate(self.proof)
        legacy = dict(self.proof, kind="detached_jws", jws="eyJhbGciOiJFZDI1NTE5In0..c2lnbmF0dXJl")
        self.assertFalse(self.validator.is_valid(legacy))
        del legacy["signature"]
        self.assertFalse(self.validator.is_valid(legacy))
        for audience in (None, [], [self.proof["audience_id"]],
                         "did:web:service.example", "https://service.example"):
            with self.subTest(audience=audience):
                self.assertFalse(self.validator.is_valid({**self.proof, "audience_id": audience}))
        legacy = dict(self.proof)
        legacy["audience"] = legacy.pop("audience_id")
        self.assertFalse(self.validator.is_valid(legacy))
        self.assertFalse(self.validator.is_valid({**self.proof, "audience": "service"}))
        self.assertFalse(self.validator.is_valid({**self.proof, "domain": "service"}))

    def test_request_and_bundle_share_the_registered_identity_binding(self):
        contexts = json.loads((TEST_APPLET_AUTHORING_PROOF_SCHEMA_ARTIFACTS / "registry/proof-context-registry.json")
                              .read_text(encoding="utf-8"))["domain_separations"]
        for definition in ("authoring_request",):
            schema = self.schema["$defs"][definition]
            self.assertEqual(schema["properties"]["proof"]["$ref"], "#/$defs/managed_actor_proof")
            context = next(row for row in contexts if row["domain"] == schema["x-arkret-signature-domain"])
            self.assertEqual(context["binding_fields"], [
                "context", "payload_digest", "verification_method", "created_at", "audience_id"
            ])


# --- Suite section: test_applet_install_epoch_evidence_carrier_lint ---
"""Mutation tests for the Applet install epoch-evidence carrier boundary."""


import copy
import sys
import unittest
from pathlib import Path

TEST_APPLET_INSTALL_EPOCH_EVIDENCE_CARRIER_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_APPLET_INSTALL_EPOCH_EVIDENCE_CARRIER_LINT_ROOT))

from tools.artifact_lint import safety

TEST_APPLET_INSTALL_EPOCH_EVIDENCE_CARRIER_LINT_ARTIFACTS = TEST_APPLET_INSTALL_EPOCH_EVIDENCE_CARRIER_LINT_ROOT / "spec" / "v1" / "artifacts"
PACKAGE_PATH = (TEST_APPLET_INSTALL_EPOCH_EVIDENCE_CARRIER_LINT_ARTIFACTS / "schemas" / "applet-package.schema.json").resolve()
INSTALL_PATH = (
    TEST_APPLET_INSTALL_EPOCH_EVIDENCE_CARRIER_LINT_ARTIFACTS / "schemas" / "applet-install-operations.schema.json"
).resolve()
AUTHORING_PATH = (
    TEST_APPLET_INSTALL_EPOCH_EVIDENCE_CARRIER_LINT_ARTIFACTS / "schemas" / "applet-install-authoring.schema.json"
).resolve()


class AppletInstallEpochEvidenceCarrierLintTest(unittest.TestCase):
    def _run(self, mutations=None) -> list[str]:
        mutations = mutations or {}
        original_load_json = safety.load_json
        documents = {}
        for path, mutate in mutations.items():
            document = copy.deepcopy(original_load_json(safety.Lint(), path))
            mutate(document)
            documents[path.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        safety.load_json = load_json_with_mutation
        try:
            lint = safety.Lint()
            safety.check_applet_install_epoch_evidence_carrier(lint)
            return lint.errors
        finally:
            safety.load_json = original_load_json

    def test_committed_carrier_boundary_passes(self) -> None:
        self.assertEqual(self._run(), [])

    def test_package_evidence_member_fails(self) -> None:
        def mutate(schema):
            schema["properties"]["registration_epoch_evidence"] = {"type": "object"}

        errors = self._run({PACKAGE_PATH: mutate})
        self.assertTrue(any("must not enter" in error for error in errors), errors)

    def test_preview_evidence_mirror_fails(self) -> None:
        def mutate(schema):
            schema["$defs"]["applet_install_prepare_request_body"]["properties"][
                "registration_epoch_evidence"
            ] = {"type": "object"}

        errors = self._run({INSTALL_PATH: mutate})
        self.assertTrue(any("must not mirror" in error for error in errors), errors)

    def test_basis_evidence_mirror_fails(self) -> None:
        def mutate(schema):
            schema["$defs"]["install_authoring_request_basis"]["properties"][
                "registration_epoch_evidence"
            ] = {"type": "object"}

        errors = self._run({AUTHORING_PATH: mutate})
        self.assertTrue(any("must not mirror" in error for error in errors), errors)


# --- Suite section: test_blob_identifier_form_lint ---
"""Mutation tests for content-addressed-only BlobRef closure and retired UUID Blob metadata."""


import copy
import sys
import unittest
from pathlib import Path

TEST_BLOB_IDENTIFIER_FORM_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_BLOB_IDENTIFIER_FORM_LINT_ROOT))

from tools.artifact_lint import core, schemas

TEST_BLOB_IDENTIFIER_FORM_LINT_SCHEMA_DIR = TEST_BLOB_IDENTIFIER_FORM_LINT_ROOT / "spec" / "v1" / "artifacts" / "schemas"
TEST_BLOB_IDENTIFIER_FORM_LINT_SCHEMA_NAMES = (
    "common-ids.schema.json",
    "blob.schema.json",
    "call-recording-artifact.schema.json",
    "string-profiles.schema.json",
    "realm-genesis.schema.json",
)


class BlobIdentifierFormLintTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.documents = {
            name: core.parse_json_text((TEST_BLOB_IDENTIFIER_FORM_LINT_SCHEMA_DIR / name).read_text(encoding="utf-8"))
            for name in TEST_BLOB_IDENTIFIER_FORM_LINT_SCHEMA_NAMES
        }

    def _lint(self, schema_name=None, mutation=None) -> list[str]:
        documents = copy.deepcopy(self.documents)
        if schema_name is not None and mutation is not None:
            mutation(documents[schema_name])
        original_load_json = schemas.load_json

        def load_json_with_mutation(lint, path):
            if path.parent.resolve() == TEST_BLOB_IDENTIFIER_FORM_LINT_SCHEMA_DIR.resolve() and path.name in documents:
                return documents[path.name]
            return original_load_json(lint, path)

        schemas.load_json = load_json_with_mutation
        try:
            lint = schemas.Lint()
            schemas.check_blob_identifier_form_closure(lint)
            return lint.errors
        finally:
            schemas.load_json = original_load_json

    def test_current_forms_are_closed(self) -> None:
        self.assertEqual(self._lint(), [])

    def test_blob_ref_uuid_union_fails(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["blob_ref"]["pattern"] = (
                r"^ak:blob:(?:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|[A-Za-z0-9_-]{44})$"
            )

        errors = self._lint("common-ids.schema.json", mutate)
        self.assertTrue(any("content-addressed form only" in error for error in errors), errors)

    def test_uuid_blob_record_id_restore_fails(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["blob_record_id"] = {
                "type": "string",
                "pattern": r"^ak:blob_record:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
            }

        errors = self._lint("common-ids.schema.json", mutate)
        self.assertTrue(any("blob_record_id" in error for error in errors), errors)

    def test_blob_metadata_top_level_restore_fails(self) -> None:
        def mutate(schema) -> None:
            schema.pop("maxProperties", None)
            schema["required"] = ["blob_ref"]
            schema["properties"] = {
                "blob_ref": {
                    "$ref": "./common-ids.schema.json#/$defs/blob_ref"
                }
            }

        errors = self._lint("blob.schema.json", mutate)
        self.assertTrue(any("defs-only" in error for error in errors), errors)

    def test_unconstrained_fixed_length_base64url_fails(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["leaky_key"] = {
                "type": "string",
                "pattern": r"^[A-Za-z0-9_-]{43}$",
            }

        errors = self._lint("common-ids.schema.json", mutate)
        self.assertTrue(any("non-zero pad bits" in error for error in errors), errors)

    def test_nested_recording_digest_restore_fails(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["recording_encryption"]["properties"]["ciphertext_digest"] = {
                "$ref": "#/$defs/digest"
            }

        errors = self._lint("call-recording-artifact.schema.json", mutate)
        self.assertTrue(any("derive the ciphertext commitment" in error for error in errors), errors)


# --- Suite section: test_call_effective_scope_schema ---
"""Call parent streams and authenticated real-time delivery."""
import copy
import json
import unittest

signal_tests = sys.modules[__name__]


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def objects(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from objects(child)
    elif isinstance(value, list):
        for child in value:
            yield from objects(child)


def other_scopes(realm_id):
    yield {"kind": "sidecar", "realm_id": realm_id, "sidecar_id": "ak:sidecar:" + "A" * 44}
    yield {"kind": "realm_genesis"}
    yield {"kind": "realm_control", "realm_id": realm_id}
    yield {"kind": "realm", "realm_id": realm_id, "sidecar_id": "ak:sidecar:" + "A" * 44}


class CallEffectiveScopeSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ev = read(SCHEMAS / "event-envelope.schema.json")
        cls.events = validator(ev, ev)
        inv = read(SCHEMAS / "call-invitation-operations.schema.json")
        cls.invites = validator(inv, inv["$defs"]["invitation_envelope"])
        signal = read(SCHEMAS / "signal-envelope.schema.json")
        cls.signal = validator(signal, signal)
        cls.fixture = read(SCHEMAS.parent / "fixtures/call-current-fixture.json")
        kats = read(SCHEMAS.parent / "fixtures/crypto-signature-fixture.json")["domain_separation_kats"]
        cls.invitation = next(row["signed_object"] for row in kats if row["domain"] == "ak.call.invitation.v1")

    def test_all_three_durable_event_envelopes_restrict_call_scope(self):
        for kind in ("ak.call.create", "ak.call.state", "ak.call.recording.start"):
            event = next(row for row in objects(self.fixture)
                         if row.get("kind") == kind and self.events.is_valid(row))
            self.assertEqual(event["scope_ref"], {"kind": "realm", "realm_id": event["scope_ref"]["realm_id"]})
            for rejected in other_scopes(event["scope_ref"]["realm_id"]):
                with self.subTest(kind=kind, scope=rejected["kind"]):
                    self.assertFalse(self.events.is_valid({**event, "scope_ref": rejected}))

    def test_private_call_parent_and_runtime_lease(self):
        scope = {"kind": "realm", "realm_id": "ak:realm:" + "A" * 44}
        for kind in ("ak.call.create", "ak.call.state", "ak.call.recording.start"):
            event = next(row for row in objects(self.fixture)
                         if row.get("kind") == kind and self.events.is_valid(row))
            private = dict(event, scope_ref=scope)
            if kind == "ak.call.recording.start":
                private.pop("authorization_ref", None)
                private["payload"] = dict(event["payload"], capture_producer={
                    "kind": "participant_endpoint", "actor_id": event["actor_id"],
                    "endpoint": {"kind": "device", "device_id": "ak:device:01964137-0000-7000-8000-000000000001"},
                })
            self.events.validate(private)
        self.invites.validate(dict(self.invitation, scope_ref=scope, holder_admission_generation="3"))
        frame = read(SCHEMAS / "signal-stream-frame.schema.json")
        validator(frame, frame).validate({
            "kind": "call_media_lease", "scope_ref": scope,
            "call_id": self.invitation["call_id"], "actor_id": self.invitation["inviter_actor_id"],
            "endpoint": {"kind": "agent_runtime", "verification_method": "did:web:runtime.example#agent"},
            "authorization_event_id": "ak:event:" + "A" * 44,
            "roster_join_commit_id": "ak:stream_commit:" + "A" * 44,
            "granted_media": self.invitation["media"], "call_key_access_revision": "0",
            "issued_at": "2026-12-12T12:00:00.000Z",
            "authority_expires_at": "2026-12-12T12:01:00.000Z",
        })

    def test_closed_invitation_reuses_signed_realm_fixture(self):
        self.invites.validate(self.invitation)
        for rejected in other_scopes(self.invitation["scope_ref"]["realm_id"]):
            with self.subTest(scope=rejected["kind"]):
                self.assertFalse(self.invites.is_valid({**self.invitation, "scope_ref": rejected}))

    def test_generic_signal_scope_is_not_narrowed_by_hidden_call_kind(self):
        env = signal_tests.SignalEnvelopeSchemaTest().envelope()
        sidecar = copy.deepcopy(env)
        sidecar["scope_ref"] = {"kind": "realm", "realm_id": "ak:realm:" + "A" * 44}
        self.signal.validate(env)
        self.signal.validate(sidecar)
        self.assertFalse(self.signal.is_valid({**env, "kind": "ak.call.signal"}))


# --- Suite section: test_canonical_wire_source_lint ---
"""Mutation tests for canonical prepared-draft and device-pairing sources."""


import copy
import sys
import unittest
from pathlib import Path

TEST_CANONICAL_WIRE_SOURCE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_CANONICAL_WIRE_SOURCE_LINT_ROOT))

from tools.artifact_lint import core, schemas

TEST_CANONICAL_WIRE_SOURCE_LINT_SCHEMA_DIR = TEST_CANONICAL_WIRE_SOURCE_LINT_ROOT / "spec" / "v1" / "artifacts" / "schemas"
TEST_CANONICAL_WIRE_SOURCE_LINT_SCHEMA_NAMES = (
    "principal-operations.schema.json",
    "contact-operations.schema.json",
    "agent-operations.schema.json",
    "device-pairing.schema.json",
    "agent-membership-cascade.schema.json",
    "account-data-encrypted-value.schema.json",
    "key-backup.schema.json",
    "key-backup-active-series.schema.json",
)


class CanonicalWireSourceLintTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.documents = {
            name: core.parse_json_text((TEST_CANONICAL_WIRE_SOURCE_LINT_SCHEMA_DIR / name).read_text(encoding="utf-8"))
            for name in TEST_CANONICAL_WIRE_SOURCE_LINT_SCHEMA_NAMES
        }

    def _lint(self, schema_name=None, mutation=None) -> list[str]:
        documents = copy.deepcopy(self.documents)
        if schema_name is not None and mutation is not None:
            mutation(documents[schema_name])
        original_load_json = schemas.load_json

        def load_json_with_mutation(lint, path):
            if path.name in documents and path.parent.resolve() == TEST_CANONICAL_WIRE_SOURCE_LINT_SCHEMA_DIR.resolve():
                return documents[path.name]
            return original_load_json(lint, path)

        schemas.load_json = load_json_with_mutation
        try:
            lint = schemas.Lint()
            schemas.check_canonical_wire_source_closure(lint)
            return lint.errors
        finally:
            schemas.load_json = original_load_json

    def test_current_schemas_use_canonical_sources(self) -> None:
        self.assertEqual(self._lint(), [])

    def test_signed_event_must_use_envelope(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["signed_event"] = {"type": "object"}

        errors = self._lint("principal-operations.schema.json", mutate)
        self.assertTrue(any("signed_event must reference" in error for error in errors), errors)

    def test_new_sidecar_id_mirror_fails(self) -> None:
        def mutate(schema) -> None:
            branch = schema["$defs"]["sidecar_ensure_response_body"]["oneOf"][0]
            branch["properties"]["sidecar_id"] = {"type": "string"}

        errors = self._lint("principal-operations.schema.json", mutate)
        self.assertTrue(any("Sidecar outcome duplicates" in error for error in errors), errors)

    def test_device_signature_mirror_fails(self) -> None:
        def mutate(schema) -> None:
            pair = schema["$defs"]["account_device_pair_request_body"]
            pair["properties"]["device_signature"] = {"type": "object"}

        errors = self._lint("device-pairing.schema.json", mutate)
        self.assertTrue(any("device pair commit duplicates" in error for error in errors), errors)

    def test_contact_response_cannot_add_an_outcome(self) -> None:
        def mutate(schema) -> None:
            branches = schema["$defs"]["contact_request_response_body"]["oneOf"]
            branches.append({"properties": {"status": {"const": "other"}}})

        errors = self._lint("contact-operations.schema.json", mutate)
        self.assertTrue(any("accepted projection and failed outcome" in error for error in errors), errors)

    def test_cleanup_status_mirror_fails(self) -> None:
        def mutate(schema) -> None:
            record = schema["$defs"]["agent_cleanup_record"]
            record["properties"]["status"] = {"type": "string"}

        errors = self._lint("agent-membership-cascade.schema.json", mutate)
        self.assertTrue(any("derive status" in error for error in errors), errors)

    def test_account_data_digest_mirror_fails(self) -> None:
        def mutate(schema) -> None:
            schema["properties"]["ciphertext_digest"] = {"type": "object"}

        errors = self._lint("account-data-encrypted-value.schema.json", mutate)
        self.assertTrue(any("duplicates local digests" in error for error in errors), errors)

    def test_committed_replication_item_digest_mirror_fails(self) -> None:
        from jsonschema import Draft202012Validator
        from tools.generators.generate_content_bound_event_id_fixture import schema_registry
        fixture = core.parse_json_text((TEST_CANONICAL_WIRE_SOURCE_LINT_ROOT / "spec/v1/artifacts/fixtures/signer-key-historical-coordinate-fixture.json").read_text())
        row = copy.deepcopy(fixture["foreign_human_historical_signer_delivery"]["crypto_transcript"]["replication"])
        schema = core.parse_json_text((TEST_CANONICAL_WIRE_SOURCE_LINT_SCHEMA_DIR / "authority-commit-operations.schema.json").read_text())
        validator = Draft202012Validator({"$ref": schema["$id"] + "#/$defs/committed_event_submission"}, registry=schema_registry())
        self.assertEqual(list(validator.iter_errors(row)), [])
        row["event_digest"] = {"type": "object"}
        self.assertTrue(list(validator.iter_errors(row)))


    def test_committed_replication_frontier_mirror_fails(self) -> None:
        from jsonschema import Draft202012Validator
        from tools.generators.generate_content_bound_event_id_fixture import schema_registry
        fixture = core.parse_json_text((TEST_CANONICAL_WIRE_SOURCE_LINT_ROOT / "spec/v1/artifacts/fixtures/signer-key-historical-coordinate-fixture.json").read_text())
        row = copy.deepcopy(fixture["foreign_human_historical_signer_delivery"]["crypto_transcript"]["replication"])
        schema = core.parse_json_text((TEST_CANONICAL_WIRE_SOURCE_LINT_SCHEMA_DIR / "authority-commit-operations.schema.json").read_text())
        validator = Draft202012Validator({"$ref": schema["$id"] + "#/$defs/committed_event_submission"}, registry=schema_registry())
        self.assertEqual(list(validator.iter_errors(row)), [])
        row["frontier"] = {"type": "object"}
        self.assertTrue(list(validator.iter_errors(row)))


    def test_special_scope_digest_mirror_fails(self) -> None:
        from jsonschema import Draft202012Validator
        from tools.generators.generate_content_bound_event_id_fixture import schema_registry
        fixture = core.parse_json_text((TEST_CANONICAL_WIRE_SOURCE_LINT_ROOT / "spec/v1/artifacts/fixtures/signer-key-historical-coordinate-fixture.json").read_text())
        row = copy.deepcopy(fixture["foreign_human_historical_signer_delivery"]["crypto_transcript"]["replication"])
        schema = core.parse_json_text((TEST_CANONICAL_WIRE_SOURCE_LINT_SCHEMA_DIR / "authority-commit-operations.schema.json").read_text())
        validator = Draft202012Validator({"$ref": schema["$id"] + "#/$defs/committed_event_submission"}, registry=schema_registry())
        self.assertEqual(list(validator.iter_errors(row)), [])
        row["reanchor_digest"] = {"type": "object"}
        self.assertTrue(list(validator.iter_errors(row)))


    def test_key_backup_generation_string_fails(self) -> None:
        def mutate(schema) -> None:
            schema["properties"]["source_commit_ref"]["properties"]["device_generation"] = {
                "type": "string",
            }

        errors = self._lint("key-backup.schema.json", mutate)
        self.assertTrue(any("canonical PCR generation integer" in error for error in errors), errors)


# --- Suite section: test_constraint_evaluation ---
"""Mutation guards for the retained core scope and unknown refusal semantics."""

import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from tools.artifact_lint import identity_and_authz as gate


class ConstraintEvaluationTest(unittest.TestCase):
    def check(self, name=None, mutate=None):
        original = gate.load_json

        def load(lint, path):
            data = copy.deepcopy(original(lint, path))
            if path.name == name:
                mutate(data)
            return data

        with patch.object(gate, "load_json", load):
            lint = gate.Lint()
            gate.check_constraint_evaluation(lint)
            return lint.errors

    def test_current_contract_and_all_schema_cases(self):
        self.assertEqual(self.check(), [])

    def test_unknown_cannot_disappear_from_refusal_fold(self):
        self.assertTrue(self.check("contract-registry.json", lambda value: value[
            "capability_action_registry"]["constraint_evaluation_contract"].update(refusal_applies_on=["match"])))

    def test_parser_only_support_cannot_replace_positive_consumer(self):
        self.assertTrue(self.check("contract-registry.json", lambda value: value[
            "capability_action_registry"]["constraint_evaluation_contract"].update(support_evidence=["decoder"])))

    def test_session_cannot_be_removed_from_the_core_floor(self):
        self.assertTrue(self.check("conformance-profiles.json", lambda value: value[
            "profile_requirements"]["ak.profile.core_event_store.v1"].update(required_constraint_subkinds=["window", "rate"])))

    def test_an_unknown_deny_cannot_expect_allowed(self):
        self.assertTrue(self.check("constraint-evaluation-fixture.json", lambda value: value[
            "schema_validation_cases"][1].update(expected_with_unrestricted_grant="Allowed")))

    def test_missing_matrix_case_is_not_coverage(self):
        self.assertTrue(self.check("constraint-evaluation-fixture.json", lambda value: value[
            "schema_validation_cases"].pop()))


# --- Suite section: test_content_addressed_ref_mirror_lint ---
"""encoding.md 4.0.1 gates: the mirror-removal lock and the pattern-driven sibling digest check.

The lock pins that a deleted sibling digest never returns under its old name. The
sibling digest check is what actually finds new ones: it pairs any content-addressed
ref pattern with any bare `<suite>:<hex>` pattern in the same closed object, whatever
the two fields are called, and only the closed exemption registry can let one stand.
"""


import copy
import sys
import unittest
from pathlib import Path

TEST_CONTENT_ADDRESSED_REF_MIRROR_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_CONTENT_ADDRESSED_REF_MIRROR_LINT_ROOT))

from tools.artifact_lint import core, schemas


TEST_CONTENT_ADDRESSED_REF_MIRROR_LINT_SCHEMA_DIR = TEST_CONTENT_ADDRESSED_REF_MIRROR_LINT_ROOT / "spec" / "v1" / "artifacts" / "schemas"
REGISTRY_DIR = TEST_CONTENT_ADDRESSED_REF_MIRROR_LINT_ROOT / "tools" / "data" / "registries"
EXEMPTION_REGISTRY = "content-addressed-ref-digest-exemption-registry.json"
TEST_CONTENT_ADDRESSED_REF_MIRROR_LINT_SCHEMA_NAMES = (
    "contact-operations.schema.json",
    "event-payload.schema.json",
    "direct-conversation-operations.schema.json",
    "service-operation-dtos.schema.json",
    "blob.schema.json",
    "event-envelope.schema.json",
)
DIGEST = {"type": "string", "pattern": "^(sha256|blake3):[0-9a-f]{64}$"}
BLOB_REF = {"type": "string", "pattern": "^ak:blob:(?:sha256|blake3):[0-9a-f]{64}$"}


class _MutatingLint(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.documents = {
            name: core.parse_json_text((TEST_CONTENT_ADDRESSED_REF_MIRROR_LINT_SCHEMA_DIR / name).read_text(encoding="utf-8"))
            for name in TEST_CONTENT_ADDRESSED_REF_MIRROR_LINT_SCHEMA_NAMES
        }
        cls.registry = core.parse_json_text((REGISTRY_DIR / EXEMPTION_REGISTRY).read_text(encoding="utf-8"))

    def _run(self, check, name: str | None = None, mutation=None, registry_mutation=None) -> list[str]:
        documents = copy.deepcopy(self.documents)
        registry = copy.deepcopy(self.registry)
        if name is not None and mutation is not None:
            mutation(documents[name])
        if registry_mutation is not None:
            registry_mutation(registry)
        original_load_json = schemas.load_json

        def load_json_with_mutation(lint, path):
            if path.parent.resolve() == TEST_CONTENT_ADDRESSED_REF_MIRROR_LINT_SCHEMA_DIR.resolve() and path.name in documents:
                return documents[path.name]
            if path.resolve() == (REGISTRY_DIR / EXEMPTION_REGISTRY).resolve():
                return registry
            return original_load_json(lint, path)

        schemas.load_json = load_json_with_mutation
        try:
            lint = schemas.Lint()
            check(lint)
            return lint.errors
        finally:
            schemas.load_json = original_load_json

    def _lock(self, name=None, mutation=None) -> list[str]:
        return self._run(schemas.check_content_addressed_ref_mirror_removals, name, mutation)

    def _sibling(self, name=None, mutation=None, registry_mutation=None) -> list[str]:
        return self._run(schemas.check_content_addressed_ref_sibling_digests, name, mutation, registry_mutation)


class MirrorRemovalLockTest(_MutatingLint):
    def test_current_contract_is_closed(self) -> None:
        self.assertEqual(self._lock(), [])

    def test_request_digest_mirror_reintroduction_fails(self) -> None:
        def mutate(schema) -> None:
            core_def = schema["$defs"]["request_acceptance_receipt_core"]
            core_def["properties"]["request_digest"] = {
                "$ref": "./string-profiles.schema.json#/$defs/prefixed_digest"
            }

        errors = self._lock("contact-operations.schema.json", mutate)
        self.assertTrue(any("request_digest must be derived" in error for error in errors), errors)

    def test_group_info_digest_reintroduction_fails(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["mls_genesis_payload"]["properties"]["group_info_digest"] = dict(DIGEST)

        errors = self._lock("event-payload.schema.json", mutate)
        self.assertTrue(any("group_info_digest must be derived from group_info_ref" in error for error in errors), errors)


class SiblingDigestPatternGateTest(_MutatingLint):
    def test_current_schemas_and_registry_are_closed(self) -> None:
        self.assertEqual(self._sibling(), [])

    def test_arbitrary_names_are_still_caught(self) -> None:
        """The gate pairs patterns, not name stems: bar_ref + baz_digest is a hit."""

        def mutate(schema) -> None:
            schema["$defs"]["arbitrary_material_carrier"] = {
                "type": "object",
                "properties": {"bar_ref": dict(BLOB_REF), "baz_digest": dict(DIGEST)},
                "additionalProperties": False,
            }

        errors = self._sibling("service-operation-dtos.schema.json", mutate)
        self.assertTrue(
            any("$.$defs.arbitrary_material_carrier.properties.baz_digest is a bare digest next to content-addressed ref(s) bar_ref" in error for error in errors),
            errors,
        )

    def test_reintroduced_genesis_digest_is_caught_without_a_lock_row(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["mls_genesis_payload"]["properties"]["group_info_digest"] = dict(DIGEST)

        errors = self._sibling("event-payload.schema.json", mutate)
        self.assertTrue(
            any("mls_genesis_payload.properties.group_info_digest is a bare digest" in error for error in errors),
            errors,
        )

    def test_digest_reached_through_ref_chain_is_caught(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["MlsGroupStateMaterialResponseBody"]["properties"]["material_digest"] = {
                "$ref": "./string-profiles.schema.json#/$defs/prefixed_digest"
            }

        errors = self._sibling("service-operation-dtos.schema.json", mutate)
        self.assertTrue(any("MlsGroupStateMaterialResponseBody.properties.material_digest is a bare digest" in error for error in errors), errors)

    def test_digest_without_any_content_addressed_sibling_is_not_a_candidate(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["plain_digest_carrier"] = {
                "type": "object",
                "properties": {"note": {"type": "string"}, "payload_digest": dict(DIGEST)},
                "additionalProperties": False,
            }

        self.assertEqual(self._sibling("service-operation-dtos.schema.json", mutate), [])

    def test_stale_exemption_row_fails(self) -> None:
        def mutate(schema) -> None:
            del schema["$defs"]["encrypted_attachment"]["properties"]["key_commitment"]

        errors = self._sibling("blob.schema.json", mutate)
        self.assertTrue(
            any("exempts blob.schema.json $.$defs.encrypted_attachment.properties.key_commitment, which no longer exists" in error for error in errors),
            errors,
        )

    def test_changed_ref_set_requires_explicit_exemption_registration(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["encrypted_attachment"]["properties"]["preview_blob_ref"] = {
                "$ref": "./common-ids.schema.json#/$defs/blob_ref"
            }

        errors = self._sibling("blob.schema.json", mutate)
        self.assertTrue(any("key_commitment is exempted as" in error and "fresh ruling" in error for error in errors), errors)

    def test_union_ref_pattern_is_outside_the_gate(self) -> None:
        """A ref that may also hold a UUID, Event or DID form is not judged from the schema."""

        def mutate(schema) -> None:
            schema["$defs"]["dual_form_carrier"] = {
                "type": "object",
                "properties": {
                    "blob_ref": {
                        "type": "string",
                        "pattern": "^ak:blob:(?:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|(?:sha256|blake3):[0-9a-f]{64})$",
                    },
                    "content_digest": dict(DIGEST),
                },
                "additionalProperties": False,
            }

        self.assertEqual(self._sibling("service-operation-dtos.schema.json", mutate), [])

    def test_open_question_is_not_a_registrable_kind(self) -> None:
        def mutate_registry(registry) -> None:
            row = next(r for r in registry["exemptions"] if r["kind"] == "distinct_preimage")
            row["kind"] = "open_finding"
            row["spec_anchor"] = "external/reports/unregistered-owner.md"

        errors = self._sibling(registry_mutation=mutate_registry)
        self.assertTrue(any("kind must be distinct_preimage; an open question is not a ruling" in error for error in errors), errors)

    def test_distinct_preimage_anchor_must_exist(self) -> None:
        def mutate_registry(registry) -> None:
            row = next(r for r in registry["exemptions"] if r["kind"] == "distinct_preimage")
            row["spec_anchor"] = "spec/v1/zh/conformance/encoding.md#no-such-heading"

        errors = self._sibling(registry_mutation=mutate_registry)
        self.assertTrue(any("heading #no-such-heading does not exist" in error for error in errors), errors)

    def test_unknown_kind_row_is_dropped_and_its_field_is_then_caught(self) -> None:
        def mutate_registry(registry) -> None:
            row = next(r for r in registry["exemptions"] if r["subject"]["digest_field"] == "key_commitment" and r["subject"]["schema_file"] == "schemas/blob.schema.json")
            row["kind"] = "just_trust_me"

        errors = self._sibling(registry_mutation=mutate_registry)
        self.assertTrue(any("kind must be distinct_preimage; an open question is not a ruling" in error for error in errors), errors)
        self.assertTrue(any("blob.schema.json" in error and "$.$defs.encrypted_attachment.properties.key_commitment is a bare digest" in error for error in errors), errors)


# --- Suite section: test_derived_signature_projection_lint ---
"""Mutation gates for derived signature projections and PCR generation refs."""


import copy
import sys
import unittest
from pathlib import Path

TEST_DERIVED_SIGNATURE_PROJECTION_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_DERIVED_SIGNATURE_PROJECTION_LINT_ROOT))

from tools.artifact_lint import core, schemas


TEST_DERIVED_SIGNATURE_PROJECTION_LINT_SCHEMA_DIR = TEST_DERIVED_SIGNATURE_PROJECTION_LINT_ROOT / "spec" / "v1" / "artifacts" / "schemas"
TEST_DERIVED_SIGNATURE_PROJECTION_LINT_SCHEMA_NAMES = (
    "key-backup.schema.json",
    "key-backup-active-series.schema.json",
    "key-backup-unlock-proof.schema.json",
    "recovery-policy.schema.json",
    "recovery-receipt.schema.json",
    "recovery-authority.schema.json",
    "security-transaction.schema.json",
)


class DerivedSignatureProjectionLintTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.documents = {
            name: core.parse_json_text((TEST_DERIVED_SIGNATURE_PROJECTION_LINT_SCHEMA_DIR / name).read_text(encoding="utf-8"))
            for name in TEST_DERIVED_SIGNATURE_PROJECTION_LINT_SCHEMA_NAMES
        }

    def _lint(self, name: str | None = None, mutation=None) -> list[str]:
        documents = copy.deepcopy(self.documents)
        if name is not None and mutation is not None:
            mutation(documents[name])
        original_load_json = schemas.load_json

        def load_json_with_mutation(lint, path):
            if path.parent.resolve() == TEST_DERIVED_SIGNATURE_PROJECTION_LINT_SCHEMA_DIR.resolve() and path.name in documents:
                return documents[path.name]
            return original_load_json(lint, path)

        schemas.load_json = load_json_with_mutation
        try:
            lint = schemas.Lint()
            schemas.check_derived_signature_projection_closure(lint)
            return lint.errors
        finally:
            schemas.load_json = original_load_json

    def test_current_projection_contract_is_closed(self) -> None:
        self.assertEqual(self._lint(), [])

    def test_signed_fields_reintroduction_fails(self) -> None:
        def mutate(schema) -> None:
            schema["properties"]["signature_proof"]["properties"]["signed_fields"] = {
                "type": "array"
            }

        errors = self._lint("key-backup.schema.json", mutate)
        self.assertTrue(any("must not reintroduce" in error for error in errors), errors)

    def test_compound_generation_string_reintroduction_fails(self) -> None:
        def mutate(schema) -> None:
            schema["properties"]["source_commit_ref"]["properties"]["device_generation"] = {
                "type": "string",
                "pattern": "^[1-9][0-9]*-[^\\s]+$",
            }

        errors = self._lint("key-backup.schema.json", mutate)
        self.assertTrue(any("must reuse recovery-session" in error for error in errors), errors)

    def test_completion_event_digest_mirror_reintroduction_fails(self) -> None:
        def mutate(schema) -> None:
            completion = schema["$defs"]["recovery_completion_attestation"]
            completion["properties"]["device_authorization_event_digest"] = {
                "$ref": "#/$defs/digest"
            }

        errors = self._lint("recovery-authority.schema.json", mutate)
        self.assertTrue(
            any("must not restore removed field device_authorization_event_digest" in error for error in errors),
            errors,
        )

    def test_completion_event_id_omission_from_projection_fails(self) -> None:
        def mutate(schema) -> None:
            signature = schema["$defs"]["recovery_completion_attestation"]["properties"][
                "signature_proof"
            ]["properties"]["signature"]
            signature["description"] = "base64url signature over an incomplete projection"

        errors = self._lint("recovery-authority.schema.json", mutate)
        self.assertTrue(
            any("must bind device_authorization_event_ref" in error for error in errors), errors
        )

    def test_completion_reference_must_be_required_and_complete(self) -> None:
        for mode in ('optional', 'event_id_only'):
            with self.subTest(mode=mode):
                def mutate(schema) -> None:
                    completion = schema['$defs']['recovery_completion_attestation']
                    if mode == 'optional':
                        completion['required'].remove('reanchor_event_ref')
                    else:
                        completion['properties']['reanchor_event_ref'] = {
                            '$ref': './common-ids.schema.json#/$defs/event_id'
                        }
                errors = self._lint('recovery-authority.schema.json', mutate)
                self.assertTrue(any('must bind reanchor_event_ref' in error for error in errors), errors)


# --- Suite section: test_device_history_evidence_schema ---
"""Device key rows keep the retained signer-evidence coordinate and no digest mirror."""

import json
import unittest
from pathlib import Path


TEST_DEVICE_HISTORY_EVIDENCE_SCHEMA_SCHEMAS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/schemas"
DEVICE_RECORDS = ("device_key_view", "peer_device_key_view")


class DeviceHistoryEvidenceSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = json.loads(
            (TEST_DEVICE_HISTORY_EVIDENCE_SCHEMA_SCHEMAS / "keys-operations.schema.json").read_text(encoding="utf-8")
        )

    def test_peer_rows_require_the_retained_signer_evidence_ref(self):
        for name in DEVICE_RECORDS:
            record = self.keys["$defs"][name]
            if name == "peer_device_key_view":
                self.assertIn("signer_evidence_ref", record["required"], name)
            self.assertEqual(
                record["properties"]["signer_evidence_ref"]["$ref"],
                "./authenticated-signer-resolution-evidence.schema.json#/$defs/signer_evidence_ref",
                name,
            )

    def test_device_rows_are_closed_against_a_sibling_digest_mirror(self):
        for name in DEVICE_RECORDS:
            record = self.keys["$defs"][name]
            self.assertIs(record["additionalProperties"], False, name)
            self.assertNotIn("signer_evidence_digest", record["properties"], name)

    def test_client_and_station_rows_stay_distinct_carriers(self):
        client = self.keys["$defs"]["device_key_view"]
        station = self.keys["$defs"]["peer_device_key_view"]
        self.assertIn("device_projection", client["required"])
        self.assertNotIn("endpoint_liveness_attestation", client["properties"])
        self.assertIn("endpoint_liveness_attestation", station["required"])
        self.assertNotIn("device_projection", station["properties"])


# --- Suite section: schema_equivalence_projection_lint ---
"""Mutation coverage for the three equivalence-simplification regression gates."""


import copy
import sys
import unittest
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

SCHEMA_EQUIVALENCE_PROJECTION_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(SCHEMA_EQUIVALENCE_PROJECTION_ROOT))

from tools.artifact_lint import naming_contracts as derived_wire_removals, schemas as expanded_projections, schemas as ref_overlay_closure
from tools.artifact_lint.core import Lint


class RefOverlayClosureMutationTest(unittest.TestCase):
    def test_current_schemas_are_closed(self) -> None:
        lint = Lint()
        ref_overlay_closure.check_schema_ref_overlay_closure(lint)
        self.assertEqual(lint.errors, [])

    def test_closed_ref_rejects_an_undeclared_required_overlay(self) -> None:
        docs = {
            "test.schema.json": {
                "$defs": {
                    "base": {
                        "type": "object",
                        "required": ["kept"],
                        "properties": {"kept": {"type": "string"}},
                        "additionalProperties": False,
                    },
                    "overlay": {"$ref": "#/$defs/base", "required": ["invented"]},
                }
            }
        }
        lint = Lint()
        with patch.object(ref_overlay_closure, "load_schema_documents", return_value=docs):
            ref_overlay_closure.check_schema_ref_overlay_closure(lint)
        self.assertTrue(any("requires 'invented' through an overlay" in error for error in lint.errors), lint.errors)

    def test_closed_ref_accepts_a_declared_required_overlay(self) -> None:
        docs = {
            "test.schema.json": {
                "$defs": {
                    "base": {
                        "type": "object",
                        "properties": {"kept": {"type": "string"}},
                        "additionalProperties": False,
                    },
                    "overlay": {"$ref": "#/$defs/base", "required": ["kept"]},
                }
            }
        }
        lint = Lint()
        with patch.object(ref_overlay_closure, "load_schema_documents", return_value=docs):
            ref_overlay_closure.check_schema_ref_overlay_closure(lint)
        self.assertEqual(lint.errors, [])


class ExpandedProjectionMutationTest(unittest.TestCase):
    @staticmethod
    def _mutated_registry(mutate) -> list[str]:
        original = expanded_projections.load_json

        def load(lint, path):
            value = copy.deepcopy(original(lint, path))
            if path == expanded_projections.EXPANDED_PROJECTIONS_REGISTRY_PATH:
                mutate(value)
            return value

        lint = Lint()
        with patch.object(expanded_projections, "load_json", load):
            expanded_projections.check_expanded_projection_registry(lint)
        return lint.errors

    def test_current_projection_registry_is_closed(self) -> None:
        lint = Lint()
        expanded_projections.check_expanded_projection_registry(lint)
        self.assertEqual(lint.errors, [])

    def test_missing_injected_source_fails(self) -> None:
        def mutate(registry) -> None:
            row = next(row for row in registry["contexts"] if row["context"] == "ak.agent_runtime_key_claim_proof.v1")
            row.pop("injected_fields")

        errors = self._mutated_registry(mutate)
        self.assertTrue(any("public_key_digest" in error and "declare each" in error for error in errors), errors)

    def test_stale_injected_source_fails(self) -> None:
        def mutate(registry) -> None:
            row = next(row for row in registry["contexts"] if row["context"] == "ak.agent_runtime_key_claim_proof.v1")
            row["injected_fields"].append({"field": "agent_account_id", "source": "claim.agent_account_id"})

        errors = self._mutated_registry(mutate)
        self.assertTrue(any("agent_account_id" in error and "already carries" in error for error in errors), errors)


class DerivedWireRemovalMutationTest(unittest.TestCase):
    ROW: ClassVar[dict] = {
        "rule_id": "ak.naming.local_derivation.example.v1",
        "schema": "schemas/example.schema.json",
        "path": "/$defs/carrier",
        "forbidden": "derived_digest",
        "authoritative_source": {"field": "source_bytes"},
        "derivation": "sha256(source_bytes)",
        "spec_anchor": "spec/v1/zh/conformance/encoding.md",
    }

    @classmethod
    def _check(cls, properties: dict) -> list[str]:
        docs = {
            "example.schema.json": {
                "$defs": {
                    "carrier": {
                        "type": "object",
                        "properties": properties,
                        "required": ["source_bytes"],
                        "additionalProperties": False,
                    }
                }
            }
        }
        lint = Lint()
        with (
            patch.object(derived_wire_removals, "load_derived_wire_field_removals", return_value=[copy.deepcopy(cls.ROW)]),
            patch.object(derived_wire_removals, "load_schema_documents", return_value=docs),
        ):
            derived_wire_removals.check_derived_wire_field_removals(lint)
        return lint.errors

    def test_current_removal_lock_is_closed(self) -> None:
        lint = Lint()
        derived_wire_removals.check_derived_wire_field_removals(lint)
        self.assertEqual(lint.errors, [])

    def test_removed_member_cannot_reappear(self) -> None:
        errors = self._check({"source_bytes": {"type": "string"}, "derived_digest": {"type": "string"}})
        self.assertTrue(any("carries forbidden local projection derived_digest" in error for error in errors), errors)

    def test_derivation_source_cannot_disappear(self) -> None:
        errors = self._check({"other": {"type": "string"}})
        self.assertTrue(any("must keep declaring source_bytes" in error for error in errors), errors)


# --- Suite section: test_expanded_projection_registry_lint ---
"""Tests for the expanded-projection gate.

A binding field that is not in the transcript's own wire leaf has to come from
somewhere; the registry must name that source. The gate is a bijection, not a
one-way check: an undeclared expansion is a hidden field, and a declaration for a
field that is already on the wire (or is not a binding field at all) is stale.
"""


import sys
import unittest
from pathlib import Path

TEST_EXPANDED_PROJECTION_REGISTRY_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_EXPANDED_PROJECTION_REGISTRY_LINT_ROOT))

from tools.artifact_lint.core import Lint
from tools.artifact_lint.schemas import _compare, _declared_injections

PATH = Path("registry/proof-context-registry.json")
LABEL = "contexts[0] ak.example_proof.v1"
KEY = "injected_fields"


def compare(binding: set[str], wire: set[str], declared: dict[str, str]) -> list[str]:
    lint = Lint()
    _compare(lint, PATH, LABEL, KEY, binding, wire, declared)
    return [str(error) for error in lint.errors]


class ExpandedProjectionRegistryLintTest(unittest.TestCase):
    def test_binding_fields_all_on_the_wire_pass(self) -> None:
        self.assertEqual(compare({"issuer", "created_at"}, {"issuer", "created_at"}, {}), [])

    def test_declared_expansion_covers_an_off_wire_field(self) -> None:
        self.assertEqual(
            compare(
                {"issuer", "operation"},
                {"issuer"},
                {"operation": "constant ak.find.directory.read.v1"},
            ),
            [],
        )

    def test_undeclared_expansion_fails(self) -> None:
        errors = compare({"issuer", "operation"}, {"issuer"}, {})
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("operation", errors[0])
        self.assertIn("never declares", errors[0])

    def test_declaration_for_a_field_already_on_the_wire_is_stale(self) -> None:
        errors = compare({"issuer"}, {"issuer"}, {"issuer": "request.issuer"})
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("already carries", errors[0])

    def test_declaration_for_a_non_binding_field_is_foreign(self) -> None:
        errors = compare({"issuer"}, {"issuer"}, {"unrelated": "request.unrelated"})
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("not binding fields", errors[0])

    def test_injection_entries_must_be_field_source_pairs(self) -> None:
        lint = Lint()
        self.assertEqual(
            _declared_injections(
                lint, PATH, LABEL, [{"field": "operation", "source": "constant ak.x.v1"}], KEY
            ),
            {"operation": "constant ak.x.v1"},
        )
        self.assertEqual(lint.errors, [])

    def test_injection_entry_with_extra_members_fails(self) -> None:
        lint = Lint()
        self.assertIsNone(
            _declared_injections(
                lint,
                PATH,
                LABEL,
                [{"field": "operation", "source": "constant ak.x.v1", "note": "why"}],
                KEY,
            )
        )
        self.assertEqual(len(lint.errors), 1)

    def test_injection_entry_with_a_stub_source_fails(self) -> None:
        lint = Lint()
        self.assertIsNone(
            _declared_injections(lint, PATH, LABEL, [{"field": "x", "source": "n/a"}], KEY)
        )
        self.assertEqual(len(lint.errors), 1)

    def test_duplicate_field_declaration_fails(self) -> None:
        lint = Lint()
        self.assertIsNone(
            _declared_injections(
                lint,
                PATH,
                LABEL,
                [
                    {"field": "operation", "source": "constant ak.x.v1"},
                    {"field": "operation", "source": "request.operation_id"},
                ],
                KEY,
            )
        )
        self.assertEqual(len(lint.errors), 1)

    def test_shipped_registry_is_clean(self) -> None:
        from tools.artifact_lint.schemas import check_expanded_projection_registry

        lint = Lint()
        check_expanded_projection_registry(lint)
        self.assertEqual(lint.errors, [])


# --- Suite section: test_preimage_identity_exemption_lint ---
"""Mutation tests for the structural encoding.md §3.1 preimage gate."""


import copy
import sys
import unittest
from pathlib import Path

TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ROOT))

from tools.artifact_lint import schemas as lint_artifacts
from tools.artifact_lint.core import (
    Lint,
    PREIMAGE_COMMITMENT_KEYWORD,
    PREIMAGE_EXEMPTION_SECTION_CITATION,
    PREIMAGE_EXEMPTION_SECTION_NUMBER,
)

TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ARTIFACTS = TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ROOT / "spec" / "v1" / "artifacts"
REGISTRY_PATH = (TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ROOT / "tools" / "data" / "registries" / "preimage-identity-exemption-registry.json").resolve()
PROVISION_SCHEMA_PATH = (TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ARTIFACTS / "schemas" / "agent-provision.schema.json").resolve()
APPROVAL_SCHEMA_PATH = (TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ARTIFACTS / "schemas" / "approval-signature.schema.json").resolve()
ENVELOPE_SCHEMA_PATH = (TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ARTIFACTS / "schemas" / "event-envelope.schema.json").resolve()
EVENT_PAYLOAD_PATH = (TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ARTIFACTS / "schemas" / "event-payload.schema.json").resolve()
RECOVERY_POLICY_PATH = (TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ARTIFACTS / "schemas" / "recovery-policy.schema.json").resolve()
SERVICE_DTO_PATH = (TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ARTIFACTS / "schemas" / "service-operation-dtos.schema.json").resolve()
ENCODING_PATH = (TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ROOT / "spec" / "v1" / "zh" / "conformance" / "encoding.md").resolve()

REGISTERED_EXEMPTION = "ak.exemption.preimage_identity.agent_provision_principal_control_realm_id.v1"


class PreimageIdentityExemptionLintTest(unittest.TestCase):
    def _run(self, *, json_mutations=None, text_mutations=None) -> list[str]:
        json_mutations = json_mutations or {}
        text_mutations = text_mutations or {}
        original_load_json = lint_artifacts.load_json
        original_read_text = lint_artifacts.read_text

        mutated_json: dict[Path, object] = {}
        for path, mutate in json_mutations.items():
            document = copy.deepcopy(original_load_json(Lint(), path))
            mutate(document)
            mutated_json[path] = document
        mutated_text = {
            path: mutate(original_read_text(path)) for path, mutate in text_mutations.items()
        }

        def load_json_with_mutation(lint, path):
            resolved = path.resolve()
            if resolved in mutated_json:
                return mutated_json[resolved]
            return original_load_json(lint, path)

        def read_text_with_mutation(path):
            resolved = path.resolve()
            if resolved in mutated_text:
                return mutated_text[resolved]
            return original_read_text(path)

        lint_artifacts.load_json = load_json_with_mutation
        lint_artifacts.read_text = read_text_with_mutation
        try:
            lint = Lint()
            lint_artifacts.check_preimage_event_identity_commitments(lint)
            return lint.errors
        finally:
            lint_artifacts.load_json = original_load_json
            lint_artifacts.read_text = original_read_text

    @staticmethod
    def _registered_row(registry: dict) -> dict:
        return next(
            row for row in registry["exemptions"] if row["exemption_id"] == REGISTERED_EXEMPTION
        )

    @staticmethod
    def _declared_field(schema: dict) -> dict:
        return schema["properties"]["principal_control_realm_id"]

    def test_a_committed_tree_passes(self) -> None:
        self.assertEqual(self._run(), [])

    def test_b_non_event_honest_wording_is_outside_scope(self) -> None:
        def mutate(schema):
            field = schema["$defs"]["approval_target"]["oneOf"][0]["properties"]["event_id"]
            field["description"] = (
                "The target Event is already frozen but not yet submitted when this approval is signed."
            )

        self.assertEqual(self._run(json_mutations={APPROVAL_SCHEMA_PATH: mutate}), [])

    def test_c_unregistered_later_submission_is_red(self) -> None:
        def mutate(schema):
            schema["properties"]["companion_event_id"] = {
                "type": "string",
                PREIMAGE_COMMITMENT_KEYWORD: "later_submission",
                "description": "Event from another submission.",
            }

        errors = self._run(json_mutations={ENVELOPE_SCHEMA_PATH: mutate})
        self.assertTrue(any("carries no row" in error for error in errors), errors)

    def test_d_rewording_cannot_hide_later_submission(self) -> None:
        def mutate(schema):
            schema["properties"]["companion_event_id"] = {
                "type": "string",
                PREIMAGE_COMMITMENT_KEYWORD: "later_submission",
                "description": "The author froze the other bytes first and will hand them in afterwards.",
            }

        errors = self._run(json_mutations={ENVELOPE_SCHEMA_PATH: mutate})
        self.assertTrue(any("carries no row" in error for error in errors), errors)

    def test_candidate_requires_structured_declaration(self) -> None:
        def mutate(schema):
            del schema["properties"]["event_id"][PREIMAGE_COMMITMENT_KEYWORD]

        errors = self._run(json_mutations={ENVELOPE_SCHEMA_PATH: mutate})
        self.assertTrue(any("must declare x-arkret-preimage-commitment" in error for error in errors), errors)

    def test_unknown_declaration_is_red(self) -> None:
        def mutate(schema):
            schema["properties"]["event_id"][PREIMAGE_COMMITMENT_KEYWORD] = "wording_decides"

        errors = self._run(json_mutations={ENVELOPE_SCHEMA_PATH: mutate})
        self.assertTrue(any("must declare x-arkret-preimage-commitment" in error for error in errors), errors)

    def test_self_and_same_unit_are_unconditionally_red(self) -> None:
        for declaration in ("self_identity", "same_unit_sibling"):
            with self.subTest(declaration=declaration):
                def mutate(schema, value=declaration):
                    schema["properties"]["event_id"][PREIMAGE_COMMITMENT_KEYWORD] = value

                errors = self._run(json_mutations={ENVELOPE_SCHEMA_PATH: mutate})
                self.assertTrue(any("No registry row can exempt it" in error for error in errors), errors)

    def test_no_event_identity_cannot_mask_a_named_event_field(self) -> None:
        def mutate(schema):
            schema["properties"]["event_id"][PREIMAGE_COMMITMENT_KEYWORD] = "no_event_identity"

        errors = self._run(json_mutations={ENVELOPE_SCHEMA_PATH: mutate})
        self.assertTrue(any("cannot declare no_event_identity" in error for error in errors), errors)

    def test_pointer_closure_includes_recovery_committed_event_refs(self) -> None:
        lint = Lint()
        candidates = lint_artifacts.preimage_reachable_properties(lint)
        self.assertEqual(lint.errors, [])
        # Owned authority, controller membership and other accepted payload
        # references remain in the closure. Withdrawn invocation references are absent;
        # Policy CAS and the private review request add no producer Event ID.
        # Recovery binds already accepted manager/policy/begin Event coordinates.
        self.assertIn(("authority-commit-operations.schema.json", "$.$defs.committed_event_ref.properties", "event_id"), candidates)
        for candidate in (
            ("content-encryption.schema.json", "$.$defs.history_grant.properties", "recipient_key_event_id"),
            ("content-encryption.schema.json", "$.$defs.endpoint.properties", "authorization_event_id"),
        ):
            self.assertIn(candidate, candidates)
        self.assertNotIn(("key-backup-active-series.schema.json", "$.properties", "custody_authorization_ref"), candidates)
        for name in ("contact_requested_payload", "contact_accepted_payload", "contact_rejected_payload"):
            self.assertIn(("event-payload.schema.json", f"$.$defs.{name}.properties", "predecessor_event_id"), candidates)
        self.assertFalse(any(key[0] == "approval-signature.schema.json" for key in candidates))

    def test_unreferenced_defs_sibling_is_not_walked(self) -> None:
        def mutate(schema):
            schema["$defs"]["unused_probe"] = {
                "type": "object",
                "properties": {"unregistered_event_id": {"type": "string"}},
            }

        self.assertEqual(self._run(json_mutations={ENVELOPE_SCHEMA_PATH: mutate}), [])

    def test_known_four_hop_defs_leak_path_stays_outside_scope(self) -> None:
        event_payload = lint_artifacts.load_json(Lint(), EVENT_PAYLOAD_PATH)
        recovery = lint_artifacts.load_json(Lint(), RECOVERY_POLICY_PATH)
        service = lint_artifacts.load_json(Lint(), SERVICE_DTO_PATH)
        refs = event_payload["$defs"]["policy_set_state_payload"]["properties"]["value"]["oneOf"]
        self.assertIn({"$ref": "./recovery-policy.schema.json"}, refs)
        self.assertEqual(
            service["$defs"]["EventAdmissionSubmission"]["properties"]["recovery_policy_approval"]["$ref"],
            "./recovery-policy.schema.json#/$defs/recovery_policy_approval",
        )
        self.assertEqual(
            service["$defs"]["EventAdmissionSubmission"]["properties"]["approval_signatures"]["items"]["$ref"],
            "./approval-signature.schema.json",
        )
        candidates = lint_artifacts.preimage_reachable_properties(Lint())
        self.assertFalse(any(key[0] == "approval-signature.schema.json" for key in candidates))

    def test_registered_field_must_keep_later_submission_declaration(self) -> None:
        def mutate(schema):
            self._declared_field(schema)[PREIMAGE_COMMITMENT_KEYWORD] = "fixed_event"

        errors = self._run(json_mutations={PROVISION_SCHEMA_PATH: mutate})
        self.assertTrue(any("instead of later_submission" in error for error in errors), errors)

    def test_registered_field_must_cite_canonical_section(self) -> None:
        def mutate(schema):
            field = self._declared_field(schema)
            field["description"] = field["description"].replace(
                PREIMAGE_EXEMPTION_SECTION_CITATION, "the encoding rules"
            )

        errors = self._run(json_mutations={PROVISION_SCHEMA_PATH: mutate})
        self.assertTrue(any("does not cite encoding.md §3.1" in error for error in errors), errors)

    def test_gate_derives_the_real_section_number_from_core(self) -> None:
        self.assertEqual(PREIMAGE_EXEMPTION_SECTION_NUMBER, "3.1")
        source = (TEST_PREIMAGE_IDENTITY_EXEMPTION_LINT_ROOT / "tools" / "artifact_lint" / "schemas.py").read_text(encoding="utf-8")
        self.assertNotIn('"6.0.1"', source)
        self.assertNotIn('"3.1"', source)

    def test_registry_rejects_forbidden_direction(self) -> None:
        for direction in ("self_identity", "same_unit_sibling"):
            with self.subTest(direction=direction):
                def mutate(registry, value=direction):
                    self._registered_row(registry)["commitment_direction"] = value

                errors = self._run(json_mutations={REGISTRY_PATH: mutate})
                self.assertTrue(any("is a class A/B shape" in error for error in errors), errors)

    def test_stale_subject_fails(self) -> None:
        def mutate(registry):
            self._registered_row(registry)["subject"]["field"] = "principal_control_realm_id_renamed"

        errors = self._run(json_mutations={REGISTRY_PATH: mutate})
        self.assertTrue(any("which does not exist" in error for error in errors), errors)

    def test_prose_and_registry_are_bound_both_ways(self) -> None:
        def remove(text):
            return text.replace(REGISTERED_EXEMPTION, "ak.exemption.preimage_identity.unlisted.v1")

        errors = self._run(text_mutations={ENCODING_PATH: remove})
        self.assertTrue(any("does not appear in encoding.md §3.1" in error for error in errors), errors)

        def invent(text):
            return text.replace(
                "**封闭例外清单**：",
                "**封闭例外清单**：`ak.exemption.preimage_identity.invented.v1`",
            )

        errors = self._run(text_mutations={ENCODING_PATH: invent})
        self.assertTrue(any("which has no row here" in error for error in errors), errors)

    def test_evidence_must_be_an_active_vector(self) -> None:
        def mutate(registry):
            self._registered_row(registry)["conformance_vector_ids"] = ["ak.vector.does.not.exist.v1"]

        errors = self._run(json_mutations={REGISTRY_PATH: mutate})
        self.assertTrue(any("is not an active" in error for error in errors), errors)

    def test_registry_keyword_vocabulary_is_closed(self) -> None:
        def mutate(registry):
            registry["registry_rules"]["allowed_commitment_declarations"].append("free_text")

        errors = self._run(json_mutations={REGISTRY_PATH: mutate})
        self.assertTrue(any("must equal the closed gate vocabulary" in error for error in errors), errors)


# --- Suite section: test_redactable_field_lint ---
"""Mutation tests for the redactable content-carrier slot gate.

Before the registry existed, the protected path set lived only in
zh/models/event-and-patch.md section 4.2.4, and the Strand row silently omitted
the plaintext `content` slot for months. Each case below reproduces the shape a
regression would actually take -- a dropped row, a one-sided pair, a metadata
path smuggled into the ban, a row with no non-terminal clear path -- and asserts
the gate rejects it.
"""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_REDACTABLE_FIELD_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_REDACTABLE_FIELD_LINT_ROOT))

from tools.artifact_lint import schemas as lint_module

TEST_REDACTABLE_FIELD_LINT_REGISTRY = lint_module.REDACTABLE_FIELDS_REGISTRY_PATH


def _test_redactable_field_lint_load(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


class RedactableFieldLintTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = _test_redactable_field_lint_load(TEST_REDACTABLE_FIELD_LINT_REGISTRY)
        self.real_load_json = lint_module.load_json

    def tearDown(self) -> None:
        lint_module.load_json = self.real_load_json

    def _run(self, registry: object) -> list[str]:
        def fake_load_json(lint: object, path: Path) -> object:
            if path == TEST_REDACTABLE_FIELD_LINT_REGISTRY:
                return registry
            return self.real_load_json(lint, path)

        lint_module.load_json = fake_load_json
        lint = lint_module.Lint()
        lint_module.check_redactable_field_registry(lint)
        return list(lint.errors)

    def _mutate(self) -> dict:
        return copy.deepcopy(self.registry)

    def _row(self, registry: dict, object_kind: str, path: str) -> dict:
        for row in registry["redactable_fields"]:
            if row["object_kind"] == object_kind and row["path"] == path:
                return row
        raise AssertionError(f"missing row ({object_kind}, {path})")

    def test_target_classes_are_disjoint_and_complete(self):
        for path in ["content", "id", "encrypted_metadata", "secret"]:
            registry = copy.deepcopy(self.registry)
            policy = registry["target_redaction_policies"]["message"]
            policy["caller_preservable_paths"] = sorted(policy["caller_preservable_paths"] + [path])
            self.assertTrue(self._run(registry))

    def test_preserve_vectors_and_maximal_chain(self):
        fixture = _test_redactable_field_lint_load(TEST_REDACTABLE_FIELD_LINT_REGISTRY.parent.parent / "fixtures/redaction-fixture.json")
        policies = self.registry["target_redaction_policies"]
        for case in fixture["policy_vectors"]:
            policy = policies[case["target"]]
            allowed = set(policy["caller_preservable_paths"])
            if case.get("status") == 422:
                self.assertFalse(set(case["preserve"]) <= allowed)
                self.assertEqual(case["reason_code"], "redaction_preserve_invalid_path")
                self.assertEqual(case["writes"], 0)
            elif case["target"] == "event":
                self.assertEqual(case["retained"], policy["mandatory_retained_system_paths"])
                self.assertFalse(case.get("preserve", []))
                self.assertFalse(case["further_tightening"])
            else:
                n = case["initial_count"]
                fields = sorted([*allowed, *(f"metadata.fields.f{i:02}" + "a"*61 for i in range(n-4))])
                subject = "ak:strand:" + "A"*44
                rows = []
                effective = None
                for count in range(n, -1, -1):
                    paths = fields[:count]
                    kept = set(paths) if effective is None else effective.intersection(paths)
                    self.assertTrue(effective is None or kept < effective)
                    effective = kept
                    rows.append({"tag_id": f"ak:event:{count:044d}:0",
                                 "value": {"target_ref": subject, "reason": "😀"*1024, "preserve": paths}})
                self.assertEqual(len(rows), case["accepted_count"])
                self.assertFalse(effective)
                row = {"selector": {"kind": "object_redaction", "target_ref": subject},
                       "revision": {"stream_position": 9007199254740991, "commit_id": "ak:stream_commit:"+"A"*44},
                       "value": {"assertions": list(reversed(rows))}}
                self.assertLess(len(json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode()), 451 * 1024)

    def test_complete_redaction_rows_keep_maximum_account_attribution(self):
        from tools.artifact_lint.fixtures import Lint, check_json_instance_against_schema

        path = TEST_REDACTABLE_FIELD_LINT_REGISTRY.parent.parent / "fixtures/exact-current-state-read-fixture.json"
        cases = _test_redactable_field_lint_load(path)["schema_validation_cases"]

        def size(value):
            return len(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode())

        actor = {"kind": "account", "account_id": {
            "principal_id": "ak:did_core:web:alice.example:".ljust(512, "a"),
            "station_id": "ak:did_core:web:station.example:".ljust(512, "b"),
        }}
        self.assertEqual(size(actor), 1091)
        for family, fields, stub_bytes, row_bytes in (
            ("message", ["created_at", "updated_at", "created_by", "updated_by"],
             [2776, 2736, 2696, 1591, 486], [7405, 11701, 15984, 19189, 22368]),
            ("event", ["created_at", "actor_id"], [1581, 1541, 438], [6155, 10395, 13548]),
        ):
            case = next(c for c in cases if c["case_id"] == f"redaction_{family}_present")
            response = case["instance"]
            row = response["current_state"]
            response["effective_stream_head"]["stream_position"] = row["revision"]["stream_position"] = 9007199254740991
            value = row["value"]
            source = value["assertions"][1]
            value["assertions"] = []
            if family == "message":
                stub = value["redacted_message"]
                stub.update(created_by=actor, updated_by=actor, updated_at=stub["created_at"])
                source["value"]["track_name"] = "discussion"
            else:
                stub = value["redacted_event_stub"]
                scope = stub["scope_ref"]
                stub.update(kind="ak.realm.governance_station.change", actor_id=actor,
                            redaction_revision=row["revision"], scope_ref={
                                "kind": "call", "parent_scope": scope,
                                "call_id": scope["realm_id"].replace(":realm:", ":call:"),
                            })
                self.assertEqual(size(stub["scope_ref"]), 179)
            for index, expected in enumerate(row_bytes):
                if index:
                    del stub[fields[index - 1]]
                payload = dict(source["value"], reason="😀" * 1024, preserve=sorted(fields[index:]))
                if not payload["preserve"]:
                    del payload["preserve"]
                dot = source["tag_id"][:-3] + chr(ord("A") + index) + ":0"
                if not index and family == "message":
                    stub["redaction_event_id"] = dot[:-2]
                value["assertions"].append({"tag_id": dot, "value": payload})
                self.assertEqual(size(stub), stub_bytes[index])
                self.assertEqual(size(row), expected)
                lint = Lint()
                check_json_instance_against_schema(lint, path, family, case["schema_ref"], response)
                self.assertFalse(lint.errors, lint.errors[:1])
            payload["preserve"] = []
            self.assertEqual(size(row), row_bytes[-1] + 14)
            lint = Lint()
            check_json_instance_against_schema(lint, path, family, case["schema_ref"], response)
            self.assertFalse(lint.errors, lint.errors[:1])

    def test_empty_preserve_budget_by_target(self):
        from tools.artifact_lint.fixtures import Lint, check_json_instance_against_schema

        base = ["created_at", "created_by", "updated_at", "updated_by"]
        did = "did:web:".ljust(512, "a")
        extensions = [f"metadata.fields.f{i:02}" + "a" * 61 for i in range(60)]
        envelope = [f"f{i:02}" + "a" * 61 + "." + "b" * 63 for i in range(64)]
        for target, fields, dot, omitted, explicit in (
            (did, [], 0, 5432, 5446),
            ("ak:actor_profile:" + "A" * 44, base, 0, 21768, 21782),
            ("ak:strand:" + "A" * 44, base + extensions, 0, 449736, 449750),
            (did, envelope, 999, 580634, 580648),
        ):
            assertions = [
                {"tag_id": f"ak:event:{i:044d}:{dot}",
                 "value": {"target_ref": target, "reason": "😀" * 1024,
                           "preserve": sorted(fields[i:])}}
                for i in range(len(fields) + 1)
            ]
            row = {"selector": {"kind": "object_redaction", "target_ref": target},
                   "revision": {"stream_position": 9007199254740991,
                                "commit_id": "ak:stream_commit:" + "A" * 44},
                   "value": {"assertions": assertions}}
            for expected in (explicit, omitted):
                if expected == omitted:
                    del assertions[-1]["value"]["preserve"]
                self.assertEqual(len(json.dumps(row, ensure_ascii=False, sort_keys=True,
                                                separators=(",", ":")).encode()), expected)
                lint = Lint()
                check_json_instance_against_schema(
                    lint, TEST_REDACTABLE_FIELD_LINT_REGISTRY, target[:20],
                    "schemas/current-state.schema.json#/$defs/current_object_redaction", row)
                self.assertFalse(lint.errors, lint.errors[:1])

    def test_closed_erasure_views_and_compact_values(self):
        from tools.artifact_lint.fixtures import Lint, check_json_instance_against_schema
        path = TEST_REDACTABLE_FIELD_LINT_REGISTRY.parent.parent / "fixtures/redaction-fixture.json"
        sample = _test_redactable_field_lint_load(path)["schema_validation_cases"][0]["instance"]
        realm, strand = sample["realm_id"], sample["id"]
        scope = {"kind": "realm", "realm_id": realm}
        event = strand.replace(":strand:", ":event:")
        compact = _test_redactable_field_lint_load(TEST_REDACTABLE_FIELD_LINT_REGISTRY.parent.parent / "schemas/current-state.schema.json")["$defs"]
        def check(ref, obj, valid=True):
            lint = Lint()
            check_json_instance_against_schema(lint, path, "erasure", "schemas/" + ref, obj)
            self.assertEqual(not lint.errors, valid, (ref, lint.errors[:1]))
        for family, attrs, forbidden in [
            ("message", dict(effective_scope=scope, strand_id=strand, redaction_event_id=event), "metadata"),
            ("strand", dict(realm_id=realm, tracks=sample["tracks"]), "content"),
            ("space", dict(realm_id=realm, kind="space"), "title"),
            ("relation", dict(realm_id=realm, relation_kind="references", from_ref=strand,
                              to_ref=realm.replace(":realm:", ":strand:")), "fields"),
            ("actor_profile", dict(actor_kind="bot"), "display_name"),
            ("event", dict(event_id=event, scope_ref=scope, kind="ak.strand.create",
                           redaction_revision=dict(commit_id=event.replace(":event:", ":stream_commit:"), stream_position=7)), "payload"),
        ]:
            ref = family.replace("_", "-") + ".schema.json"
            if family == "event":
                ref = "current-state.schema.json#/$defs/redacted_event_stub_view"
            else:
                attrs.update(id=strand.replace(":strand:", ":" + family + ":"), schema="ak.schema." + family + ".v1",
                             state_changed_at=sample["state_changed_at"],
                             state="tombstoned" if family in ("space", "relation") else "redacted")
            for preserve in [None, [], ["created_at"], []]:
                obj = attrs.copy()
                if preserve:
                    obj["created_at"] = sample["created_at"]
                check(ref, obj)
                if family not in ("event", "message"):
                    name = family + "_state_value"
                    check("current-state.schema.json#/$defs/" + name,
                          {k: v for k, v in obj.items() if k in compact[name]["properties"]})
            check(ref, dict(attrs, **{forbidden: {} if forbidden in ("metadata", "fields", "payload") else "leak"}), False)

    def test_reserved_profile_bindings_and_relation_instance_id(self):
        from tools.artifact_lint.fixtures import Lint, check_json_instance_against_schema
        base = TEST_REDACTABLE_FIELD_LINT_REGISTRY.parent.parent
        path = base / "fixtures/redaction-fixture.json"
        sample = _test_redactable_field_lint_load(path)["schema_validation_cases"][0]["instance"]
        def check(ref, obj, valid):
            lint = Lint()
            check_json_instance_against_schema(lint, path, "binding", "schemas/" + ref, obj)
            self.assertEqual(not lint.errors, valid, (ref, lint.errors[:1]))

        payload = "event-payload.schema.json#/$defs/schema_define_state_payload"
        reserved = _test_redactable_field_lint_load(base / "schemas/event-payload.schema.json")["$defs"]["schema_define_state_payload"]["properties"]["value"]["properties"]["$id"]["not"]["enum"]
        self.assertEqual(reserved, sorted(x["schema"] for x in _test_redactable_field_lint_load(base / "registry/schema-registry.json")["schemas"]))
        calendar = "ak.schema.calendar_event.v1"
        custom = "ak.schema.test_custom.v1"
        for schema_id, valid in [(calendar, False), ("ak.schema.strand.v1", False), (custom, True)]:
            check(payload, {"value":{"$id":schema_id,"$schema":"https://json-schema.org/draft/2020-12/schema"}}, valid)
            check("space.schema.json#/properties/schema_refs", [schema_id], valid)
            check("strand.schema.json#/properties/schema_refs", [schema_id], valid or schema_id == calendar)
        for refs in ([calendar,custom],[custom,calendar]):
            check("strand.schema.json#/properties/schema_refs", refs, True)

        subject = "current-state.schema.json#/$defs/relation_state_value"
        active = dict(to_ref=sample["id"],created_at=sample["created_at"],created_by=sample["created_by"])
        terminal = dict(state="tombstoned",state_changed_at=sample["state_changed_at"])
        for value in (active,dict(active,**terminal),dict(to_ref=sample["id"],**terminal)):
            check(subject, value, False)
            check(subject, dict(value,id=sample["id"].replace(":strand:",":relation:")), True)

    def test_direct_subset_and_ascii_target(self):
        import re
        fixture = _test_redactable_field_lint_load(TEST_REDACTABLE_FIELD_LINT_REGISTRY.parent.parent / "fixtures/redaction-fixture.json")
        case = fixture["strict_subset_vector"]
        previous = set(case["initial"])
        for request in [case["next"], case["rejected"], *case["accepted"]]:
            if request == case["rejected"]:
                self.assertFalse(set(request) < previous)
                self.assertLess(previous.intersection(request), previous)
            else:
                self.assertLess(set(request), previous)
                previous = set(request)
        self.assertEqual(previous, set())
        for name, key in [("common-ids", "did"), ("common-ids", "event_payload_object_ref"),
                          ("event-payload", "cross_object_redaction_target_ref")]:
            schema = _test_redactable_field_lint_load(TEST_REDACTABLE_FIELD_LINT_REGISTRY.parent.parent / f"schemas/{name}.schema.json")["$defs"][key]
            self.assertEqual(schema["maxLength"], 512)
            self.assertIsNone(re.fullmatch(schema["pattern"], "did:web:例"))
            self.assertIsNotNone(re.fullmatch(schema["pattern"], "did:web:example.org"))

    def test_committed_registry_passes(self) -> None:
        self.assertEqual(self._run(self.registry), [])

    def test_strand_plaintext_slot_is_registered(self) -> None:
        # Regression: Strand listed only encrypted_content.
        self.assertIsNotNone(self._row(self.registry, "strand", "content"))

    def test_dropping_a_prose_listed_slot_is_rejected(self) -> None:
        registry = self._mutate()
        registry["redactable_fields"] = [
            row
            for row in registry["redactable_fields"]
            if not (row["object_kind"] == "strand" and row["path"] == "content")
        ]
        errors = self._run(registry)
        self.assertTrue(any("section 4.2.4 lists strand.content" in error for error in errors), errors)

    def test_registering_a_slot_absent_from_prose_is_rejected(self) -> None:
        registry = self._mutate()
        extra = copy.deepcopy(self._row(registry, "strand", "content"))
        extra["path"] = "tracks"
        extra["paired_path"] = "tracks"
        registry["redactable_fields"].append(extra)
        errors = self._run(registry)
        self.assertTrue(any("section 4.2.4 does not list it" in error for error in errors), errors)

    def test_unpaired_slot_is_rejected(self) -> None:
        registry = self._mutate()
        self._row(registry, "strand", "content")["paired_path"] = "encrypted_metadata"
        errors = self._run(registry)
        self.assertTrue(any("is not registered for the same object kind" in error for error in errors), errors)

    def test_asymmetric_pairing_is_rejected(self) -> None:
        registry = self._mutate()
        self._row(registry, "strand", "encrypted_content")["paired_path"] = "content"
        self._row(registry, "strand", "content")["paired_path"] = "encrypted_content"
        registry["redactable_fields"].append(
            {
                "object_kind": "strand",
                "schema_ref": "schemas/strand.schema.json",
                "path": "metadata",
                "paired_path": "encrypted_metadata",
                "non_terminal_clear_op": "set",
                "non_terminal_clear_contract": "irrelevant",
                "terminal_clear_event_kinds": ["ak.redaction"],
                "description": "irrelevant",
            }
        )
        errors = self._run(registry)
        self.assertTrue(any("not a content-carrier slot" in error for error in errors), errors)

    def test_metadata_path_cannot_be_registered(self) -> None:
        registry = self._mutate()
        self._row(registry, "strand", "content")["path"] = "metadata.summary"
        errors = self._run(registry)
        self.assertTrue(any("write-once" in error for error in errors), errors)

    def test_unset_as_clear_path_is_rejected(self) -> None:
        registry = self._mutate()
        self._row(registry, "strand", "content")["non_terminal_clear_op"] = "unset"
        errors = self._run(registry)
        self.assertTrue(
            any("MUST keep a non-terminal clear path" in error for error in errors), errors
        )

    def test_unknown_terminal_clear_event_kind_is_rejected(self) -> None:
        registry = self._mutate()
        self._row(registry, "strand", "content")["terminal_clear_event_kinds"] = ["ak.strand.redact"]
        errors = self._run(registry)
        self.assertTrue(
            any("unknown or inactive event kind" in error for error in errors), errors
        )

    def test_path_absent_from_the_declared_schema_is_rejected(self) -> None:
        registry = self._mutate()
        self._row(registry, "message", "content")["schema_ref"] = "schemas/strand.schema.json"
        self._row(registry, "message", "content")["path"] = "strand_id"
        errors = self._run(registry)
        self.assertTrue(any("is not a declared property" in error for error in errors), errors)

    def test_duplicate_row_is_rejected(self) -> None:
        registry = self._mutate()
        registry["redactable_fields"].append(copy.deepcopy(self._row(registry, "strand", "content")))
        errors = self._run(registry)
        self.assertTrue(any("duplicates (strand, content)" in error for error in errors), errors)


class RedactableFieldErrorCodeBindingTest(unittest.TestCase):
    """The reason code description must delegate to the registry, not restate it."""

    def setUp(self) -> None:
        self.real_load_json = lint_module.load_json
        self.error_codes = _test_redactable_field_lint_load(lint_module.ERROR_CODE_PATH)

    def tearDown(self) -> None:
        lint_module.load_json = self.real_load_json

    def _run(self, error_codes: object) -> list[str]:
        def fake_load_json(lint: object, path: Path) -> object:
            if path == lint_module.ERROR_CODE_PATH:
                return error_codes
            return self.real_load_json(lint, path)

        lint_module.load_json = fake_load_json
        lint = lint_module.Lint()
        lint_module.check_redactable_field_registry(lint)
        return list(lint.errors)

    def test_description_without_registry_pointer_is_rejected(self) -> None:
        codes = copy.deepcopy(self.error_codes)
        for row in codes["reason_codes"]:
            if row.get("code") == lint_module.REASON_CODE:
                row["description"] = "An unset was used on a redactable content field."
        errors = self._run(codes)
        self.assertTrue(
            any("redactable-field-registry.json" in error for error in errors), errors
        )

    def test_description_naming_a_metadata_path_is_rejected(self) -> None:
        codes = copy.deepcopy(self.error_codes)
        for row in codes["reason_codes"]:
            if row.get("code") == lint_module.REASON_CODE:
                row["description"] = (
                    "See registry/redactable-field-registry.json; e.g. strand.metadata.summary."
                )
        errors = self._run(codes)
        self.assertTrue(
            any("still names metadata.summary" in error for error in errors), errors
        )


# --- Suite section: test_reducer_managed_path_lint ---
"""Mutation tests for the reducer-managed patch-path gate.

Before the registry existed, the section 4.2.5 path set lived only in prose and
every implementation carried its own copy: the SDK and the server each spelled
an object-agnostic list that had drifted apart from the spec and from each
other. Each case below reproduces the shape a regression would actually take --
a dropped universal path, an unclassified new patch surface, a payload guard
that forbids something nobody registered, a registry row that claims a guard it
does not have, an object-specific ban that silently generalises to every object
-- and asserts the gate rejects it.
"""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_REDUCER_MANAGED_PATH_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_REDUCER_MANAGED_PATH_LINT_ROOT))

from tools.artifact_lint import schemas as lint_module

TEST_REDUCER_MANAGED_PATH_LINT_REGISTRY = lint_module.REDUCER_MANAGED_REGISTRY_PATH

EVENT_PAYLOAD = lint_module.EVENT_PAYLOAD_PATH


def _test_reducer_managed_path_lint_load(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


class ReducerManagedPathLintTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = _test_reducer_managed_path_lint_load(TEST_REDUCER_MANAGED_PATH_LINT_REGISTRY)
        self.payloads = _test_reducer_managed_path_lint_load(EVENT_PAYLOAD)
        self.real_load_json = lint_module.load_json

    def tearDown(self) -> None:
        lint_module.load_json = self.real_load_json

    def _run(self, registry: object | None = None, payloads: object | None = None) -> list[str]:
        registry = self.registry if registry is None else registry
        payloads = self.payloads if payloads is None else payloads

        def fake_load_json(lint: object, path: Path) -> object:
            if path == TEST_REDUCER_MANAGED_PATH_LINT_REGISTRY:
                return registry
            if path == EVENT_PAYLOAD:
                return payloads
            return self.real_load_json(lint, path)

        lint_module.load_json = fake_load_json
        lint = lint_module.Lint()
        lint_module.check_reducer_managed_path_registry(lint)
        return list(lint.errors)

    def _mutate(self) -> dict:
        return copy.deepcopy(self.registry)

    def _object(self, registry: dict, object_kind: str) -> dict:
        for row in registry["objects"]:
            if row["object_kind"] == object_kind:
                return row
        raise AssertionError(f"missing object row {object_kind}")

    def test_committed_registry_passes(self) -> None:
        self.assertEqual(self._run(), [])

    def test_relation_effective_scope_is_registered(self) -> None:
        # Validation gap: the ban existed only inside each implementation.
        row = self._object(self.registry, "relation")
        paths = {entry["path"]: entry for entry in row["forbidden_patch_paths"]}
        self.assertIn("effective_scope", paths)
        self.assertEqual(paths["effective_scope"]["reason_code"], "effective_scope_reducer_managed")
        self.assertTrue(paths["effective_scope"]["schema_enforced"])

    def test_dropping_a_prose_listed_universal_path_is_rejected(self) -> None:
        registry = self._mutate()
        registry["universal_forbidden_patch_paths"] = [
            row for row in registry["universal_forbidden_patch_paths"] if row["path"] != "updated_at"
        ]
        errors = self._run(registry)
        self.assertTrue(any("section 4.2.5 lists 'updated_at'" in error for error in errors), errors)

    def test_universal_path_absent_from_prose_is_rejected(self) -> None:
        registry = self._mutate()
        extra = copy.deepcopy(registry["universal_forbidden_patch_paths"][0])
        extra["path"] = "labels"
        registry["universal_forbidden_patch_paths"].append(extra)
        errors = self._run(registry)
        self.assertTrue(any("section 4.2.5 does not list it" in error for error in errors), errors)

    def test_object_specific_path_restated_as_universal_is_rejected(self) -> None:
        registry = self._mutate()
        relation = self._object(registry, "relation")
        relation["forbidden_patch_paths"][0]["path"] = "state_changed_at"
        errors = self._run(registry)
        self.assertTrue(
            any("already in the universal minimum set" in error for error in errors), errors
        )

    def test_unclassified_patch_surface_is_rejected(self) -> None:
        payloads = copy.deepcopy(self.payloads)
        payloads["$defs"]["invented_update_payload"] = {
            "type": "object",
            "required": ["patch"],
            "properties": {"patch": {"$ref": "#/$defs/patch"}},
            "additionalProperties": False,
        }
        errors = self._run(payloads=payloads)
        self.assertTrue(
            any("invented_update_payload" in error and "no object row classifies" in error for error in errors),
            errors,
        )

    def test_payload_guard_without_a_registry_row_is_rejected(self) -> None:
        payloads = copy.deepcopy(self.payloads)
        payloads["$defs"]["space_patch_payload"]["properties"]["patch"] = {
            "allOf": [
                {"$ref": "#/$defs/patch"},
                {"propertyNames": {"not": {"pattern": "^title(?:\\.|$)"}}},
            ]
        }
        errors = self._run(payloads=payloads)
        self.assertTrue(
            any("forbids patch path 'title'" in error for error in errors), errors
        )

    def test_schema_enforced_claim_without_a_guard_is_rejected(self) -> None:
        registry = self._mutate()
        strand = self._object(registry, "strand")
        for entry in strand["forbidden_patch_paths"]:
            entry["schema_enforced"] = True
        errors = self._run(registry)
        self.assertTrue(any("claims schema_enforced but" in error for error in errors), errors)

    def test_guarded_path_declared_unenforced_is_rejected(self) -> None:
        registry = self._mutate()
        relation = self._object(registry, "relation")
        relation["forbidden_patch_paths"][0]["schema_enforced"] = False
        errors = self._run(registry)
        self.assertTrue(
            any("declares schema_enforced=false but" in error for error in errors), errors
        )

    def test_path_absent_from_the_object_schema_is_rejected(self) -> None:
        registry = self._mutate()
        relation = self._object(registry, "relation")
        relation["forbidden_patch_paths"][0]["path"] = "mls_group_ref"
        errors = self._run(registry)
        self.assertTrue(
            any("is not a declared property of this object schema" in error for error in errors), errors
        )

    def test_unknown_event_kind_owner_is_rejected(self) -> None:
        registry = self._mutate()
        strand = self._object(registry, "strand")
        strand["forbidden_patch_paths"][0]["owner"] = "ak.strand.retype"
        errors = self._run(registry)
        self.assertTrue(
            any("unknown or inactive event kind" in error for error in errors), errors
        )

    def test_two_object_kinds_claiming_one_payload_is_rejected(self) -> None:
        registry = self._mutate()
        space = self._object(registry, "space")
        space["update_payload_refs"].append(
            "schemas/event-payload.schema.json#/$defs/strand_patch_payload"
        )
        errors = self._run(registry)
        self.assertTrue(any("already classified by object kind" in error for error in errors), errors)

    def test_non_machine_readable_guard_pattern_is_rejected(self) -> None:
        payloads = copy.deepcopy(self.payloads)
        payloads["$defs"]["relation_update_payload"]["properties"]["patch"]["allOf"][1] = {
            "propertyNames": {"not": {"pattern": "effective"}}
        }
        errors = self._run(payloads=payloads)
        self.assertTrue(
            any("prefix-ban form" in error for error in errors), errors
        )


class ReducerManagedErrorCodeBindingTest(unittest.TestCase):
    """The reason code description must delegate to the registry, not restate it."""

    def setUp(self) -> None:
        self.real_load_json = lint_module.load_json
        self.error_codes = _test_reducer_managed_path_lint_load(lint_module.ERROR_CODE_PATH)

    def tearDown(self) -> None:
        lint_module.load_json = self.real_load_json

    def _run(self, error_codes: object) -> list[str]:
        def fake_load_json(lint: object, path: Path) -> object:
            if path == lint_module.ERROR_CODE_PATH:
                return error_codes
            return self.real_load_json(lint, path)

        lint_module.load_json = fake_load_json
        lint = lint_module.Lint()
        lint_module._check_reducer_managed_error_code_description(lint)
        return list(lint.errors)

    def test_description_without_registry_pointer_is_rejected(self) -> None:
        codes = copy.deepcopy(self.error_codes)
        for row in codes["reason_codes"]:
            if row.get("code") == lint_module.REDUCER_MANAGED_REASON_CODE:
                row["description"] = (
                    "A patch path touched id / schema / realm_id / created_by / created_at."
                )
        errors = self._run(codes)
        self.assertTrue(
            any("reducer-managed-path-registry.json" in error for error in errors), errors
        )

    def test_missing_reason_code_row_is_rejected(self) -> None:
        codes = copy.deepcopy(self.error_codes)
        codes["reason_codes"] = [
            row
            for row in codes["reason_codes"]
            if row.get("code") != lint_module.REDUCER_MANAGED_REASON_CODE
        ]
        errors = self._run(codes)
        self.assertTrue(any("missing error code row" in error for error in errors), errors)


# --- Suite section: test_required_constant_family_schema ---
"""Focused locks for the accepted required-constant family cleanup."""


import json
import unittest
from pathlib import Path


TEST_REQUIRED_CONSTANT_FAMILY_SCHEMA_ROOT = Path(__file__).resolve().parents[3]
TEST_REQUIRED_CONSTANT_FAMILY_SCHEMA_SCHEMAS = TEST_REQUIRED_CONSTANT_FAMILY_SCHEMA_ROOT / "spec" / "v1" / "artifacts" / "schemas"
TEST_REQUIRED_CONSTANT_FAMILY_SCHEMA_REGISTRY = TEST_REQUIRED_CONSTANT_FAMILY_SCHEMA_ROOT / "spec" / "v1" / "artifacts" / "registry" / "contract-registry.json"


def load(name: str) -> dict:
    return json.loads((TEST_REQUIRED_CONSTANT_FAMILY_SCHEMA_SCHEMAS / name).read_text(encoding="utf-8"))


class RequiredConstantFamilySchemaTest(unittest.TestCase):
    def assert_members_absent(self, schema: dict, *members: str) -> None:
        required = schema.get("required", [])
        properties = schema.get("properties", {})
        for member in members:
            self.assertNotIn(member, required)
            self.assertNotIn(member, properties)

    def test_success_only_members_are_not_carried(self) -> None:
        cases = [
            ("account-operations.schema.json", "identity_abandonment_response_body", ("status",)),
            ("account-operations.schema.json", "account_request_erasure_response_body", ("status",)),
            ("directory-operations.schema.json", "public_realm_directory_entry", ("verified",)),
            ("holder-quarantine.schema.json", "quarantine_entry", ("status",)),
            ("mimi-operations.schema.json", "mimi_request_consent_response_body", ("status",)),
            ("mimi-operations.schema.json", "mimi_update_consent_response_body", ("status",)),
            ("principal-locator.schema.json", "invite_locator_revoke_response_body", ("status",)),
            ("recovery-session.schema.json", "recovery_session_proof_submit_response_body", ("state", "verification")),
        ]
        for file_name, definition, members in cases:
            with self.subTest(file_name=file_name, definition=definition):
                self.assert_members_absent(load(file_name)["$defs"][definition], *members)

    def test_failure_and_position_discriminators_are_retained(self) -> None:
        definitions = load("service-operation-dtos.schema.json")["$defs"]
        retained = [
            ("SessionGrantReplayExpiredProblemExtensions", "state", "expired"),
            ("DeviceMessageDeliveredEntry", "status", "delivered"),
            ("DeviceMessageUnknownEntry", "status", "unknown"),
        ]
        for definition, member, expected in retained:
            with self.subTest(definition=definition, member=member):
                self.assertEqual(
                    definitions[definition]["properties"][member]["const"],
                    expected,
                )

    def test_empty_success_operations_have_no_response_schema(self) -> None:
        keys = load("keys-operations.schema.json")
        signal = load("signal-relay.schema.json")
        principal = load("principal-operations.schema.json")
        self.assertNotIn("keys_backups_delete_outcome", keys["$defs"])
        self.assertNotIn("signal_relay_outcome", signal.get("$defs", {}))
        self.assertNotIn("keypackage_terminal_command", principal["$defs"])

        entries = {
            item["operation"]: item
            for item in json.loads(TEST_REQUIRED_CONSTANT_FAMILY_SCHEMA_REGISTRY.read_text(encoding="utf-8"))["operation_registry"]["operations"]
            if isinstance(item, dict) and "operation" in item
        }
        for operation_id in (
            "ak.self.keys.backup.command.erase.v1",
            "ak.peer.signal.command.relay.v1",
        ):
            with self.subTest(operation_id=operation_id):
                entry = entries[operation_id]
                self.assertEqual(entry["success_shape_kind"], "empty_response")
                self.assertNotIn("response_schema_ref", entry)

    def test_profile_fixed_members_are_injected_by_identity(self) -> None:
        cases = [
            ("sidecar-exchange-projection.schema.json", None, ("origin", "completion_policy")),
            ("sidecar-event-exchange-binding.schema.json", "request_context", ("completion_policy",)),
            ("sidecar.schema.json", None, ("encryption_profile",)),
            ("call-recording-artifact.schema.json", None, ("artifact_kind",)),
            ("message.schema.json", None, ("track_name",)),
            ("signal-typing.schema.json", None, ("track_name",)),
            ("recovery-session.schema.json", "publication_authority_context", ("identity_model",)),
            (
                "service-describe.schema.json",
                "transport_binding_websocket",
                ("extension_profile_required", "subprotocol", "authentication"),
            ),
        ]
        for file_name, definition, members in cases:
            with self.subTest(file_name=file_name, definition=definition):
                document = load(file_name)
                schema = document if definition is None else document["$defs"][definition]
                self.assert_members_absent(schema, *members)

        stream = load("signal-message-stream.schema.json")["$defs"]
        for definition in ("common_properties", "keyframe", "delta", "abort"):
            with self.subTest(definition=definition):
                text = json.dumps(stream[definition], sort_keys=True)
                self.assertNotIn('"track_name"', text)

    def test_signed_profile_constants_are_retained(self) -> None:
        self.assertEqual(
            load("agent-provision.schema.json")["properties"]["accountability_scope"]["const"],
            "agent_operator",
        )
        self.assertEqual(
            load("recovery-receipt.schema.json")["properties"]["identity_model"]["const"],
            "pcr_policy",
        )
        self.assertEqual(
            load("recovery-authority.schema.json")["$defs"]
            ["recovery_completion_attestation"]["properties"]["schema"]["const"],
            "ak.schema.recovery_completion_attestation.v1",
        )

    def test_withheld_disclosure_has_only_its_status(self) -> None:
        withheld = load("service-operation-dtos.schema.json")["$defs"]["EventDisclosure"]
        self.assertEqual(withheld["required"], ["status"])
        self.assertEqual({key: {"const": value.get("const")} for key,value in withheld["properties"].items()}, {"status": {"const": "withheld"}})
        self.assertFalse(withheld["additionalProperties"])


# --- Suite section: test_required_member_uniqueness_lint ---
"""Regression tests for duplicate JSON Schema ``required`` members."""


import json
import sys
import tempfile
import unittest
from pathlib import Path

TEST_REQUIRED_MEMBER_UNIQUENESS_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_REQUIRED_MEMBER_UNIQUENESS_LINT_ROOT))

from tools.artifact_lint import safety


class RequiredMemberUniquenessLintTest(unittest.TestCase):
    def _run(self, required: list[str]) -> list[str]:
        with tempfile.TemporaryDirectory() as temp_dir:
            artifacts = Path(temp_dir)
            schema_root = artifacts / "schemas"
            schema_root.mkdir()
            (schema_root / "test.schema.json").write_text(
                json.dumps(
                    {
                        "type": "object",
                        "required": required,
                        "properties": {
                            "principal_id": {"type": "string"},
                            "station_id": {"type": "string"},
                        },
                        "additionalProperties": False,
                    }
                ),
                encoding="utf-8",
            )

            original_artifacts = safety.ARTIFACTS
            safety.ARTIFACTS = artifacts
            try:
                lint = safety.Lint()
                safety.check_field_order(lint)
                return lint.errors
            finally:
                safety.ARTIFACTS = original_artifacts

    def test_unique_required_members_pass(self) -> None:
        self.assertEqual(
            self._run(["principal_id", "station_id"]),
            [],
        )

    def test_duplicate_required_member_fails(self) -> None:
        errors = self._run(
            ["principal_id", "station_id", "station_id"]
        )
        self.assertTrue(
            any("duplicate member(s): ['station_id']" in error for error in errors),
            errors,
        )


# --- Suite section: test_required_properties_order_lint ---
"""Regression tests for required-member order relative to local properties."""


import json
import sys
import tempfile
import unittest
from pathlib import Path

TEST_REQUIRED_PROPERTIES_ORDER_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_REQUIRED_PROPERTIES_ORDER_LINT_ROOT))

from tools.artifact_lint import safety


class RequiredPropertiesOrderLintTest(unittest.TestCase):
    def _run(self, required: list[str]) -> list[str]:
        with tempfile.TemporaryDirectory() as temp_dir:
            artifacts = Path(temp_dir)
            schema_root = artifacts / "schemas"
            schema_root.mkdir()
            (schema_root / "test.schema.json").write_text(
                json.dumps(
                    {
                        "$defs": {
                            "nested_array": {
                                "type": "array",
                                "items": {
                                    "allOf": [
                                        {
                                            "then": {
                                                "type": "object",
                                                "required": required,
                                                "properties": {
                                                    "alpha": {"type": "string"},
                                                    "optional": {"type": "string"},
                                                    "beta": {"type": "string"},
                                                },
                                                "additionalProperties": False,
                                            }
                                        }
                                    ]
                                },
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            original_artifacts = safety.ARTIFACTS
            safety.ARTIFACTS = artifacts
            try:
                lint = safety.Lint()
                safety.check_field_order(lint)
                return lint.errors
            finally:
                safety.ARTIFACTS = original_artifacts

    def test_required_members_in_properties_order_pass(self) -> None:
        self.assertEqual(self._run(["alpha", "beta"]), [])

    def test_required_members_out_of_properties_order_fail(self) -> None:
        errors = self._run(["beta", "alpha"])
        self.assertTrue(
            any(
                "locally declared members MUST follow properties order" in error
                for error in errors
            ),
            errors,
        )


# --- Suite section: test_schema_position_boundaries ---
"""Independent regressions for declaration, reference and example boundaries."""

import copy
import unittest
from unittest.mock import patch

from tools.artifact_lint.core import ARTIFACTS, Lint, load_yaml
from tools.artifact_lint import naming_contracts
from tools.artifact_lint.naming_contracts import enum_errors


class SchemaPositionBoundariesTests(unittest.TestCase):
    @staticmethod
    def malformed_schema():
        return {"type": "object", "properties": {"camelCase": {"type": "string"}}}

    def openapi_errors(self, document):
        lint = Lint()
        with patch.object(naming_contracts, "load_yaml", return_value=document):
            naming_contracts.check_openapi_wire_property_name_case(lint)
        return lint.errors

    def schema_errors(self, document):
        lint = Lint()
        naming_contracts.check_wire_property_name_case(lint, {"example.schema.json": document})
        return lint.errors

    def test_reusable_media_schema_is_a_real_declaration(self):
        document = {"openapi": "3.2.0", "components": {
            "mediaTypes": {"Payload": {"schema": self.malformed_schema()}}}}
        errors = self.openapi_errors(document)
        self.assertTrue(any("/components/mediaTypes/Payload/schema/properties/camelCase" in error
                            for error in errors), errors)

    def test_native_subscription_body_schema_is_a_real_declaration(self):
        lint = Lint()
        document = copy.deepcopy(load_yaml(lint, ARTIFACTS / "openapi/arkret-service-api.openapi.yaml"))
        media = document["paths"]["/_arkret/self/committed-events/subscribe"]["post"]["requestBody"]["content"]["application/json"]
        pointer = "/paths/~1_arkret~1self~1committed-events~1subscribe/post/requestBody/content/application~1json/schema"
        self.assertEqual(dict(naming_contracts.openapi_schema_positions(document))[pointer], media["schema"])
        media["schema"] = self.malformed_schema()
        errors = self.openapi_errors(document)
        self.assertTrue(any(pointer + "/properties/camelCase" in error for error in errors), errors)

    def test_media_reference_siblings_are_not_inline_schemas(self):
        document = {"components": {"mediaTypes": {"Payload": {"schema": {"type": "string"}}}},
                    "paths": {"/one": {"post": {"requestBody": {"content": {
                        "application/json": {"$ref": "#/components/mediaTypes/Payload",
                                             "schema": self.malformed_schema()}}}}}}}
        self.assertEqual(self.openapi_errors(document), [])

    def test_referenced_extension_target_is_checked_at_its_actual_pointer(self):
        document = {"components": {"schemas": {"Payload": {"$ref": "#/x-schema"}}},
                    "x-schema": self.malformed_schema()}
        errors = self.openapi_errors(document)
        self.assertTrue(any("/x-schema/properties/camelCase" in error for error in errors), errors)

    def test_reference_marker_does_not_exempt_the_referenced_owner(self):
        document = {"components": {"schemas": {"Payload": {
            "$ref": "#/x-schema", "x-arkret-external-literal-object": {
                "specification": "Example", "anchor": "https://example.org/spec#object"}}}},
                    "x-schema": self.malformed_schema()}
        self.assertTrue(any("/x-schema/properties/camelCase" in error
                            for error in self.openapi_errors(document)))

    def test_json_schema_examples_and_annotations_are_not_declarations(self):
        document = {"type": "object", "properties": {"actual_name": {"type": "string"}},
                    "examples": [self.malformed_schema()], "default": self.malformed_schema(),
                    "x-diagnostic": self.malformed_schema()}
        self.assertEqual(self.schema_errors(document), [])

    def test_json_schema_dynamic_key_pattern_is_not_a_fixed_property(self):
        document = {"type": "object", "patternProperties": {
            "^[A-Z].*$": {"type": "object", "properties": {"actual_name": {"type": "string"}}}}}
        self.assertEqual(self.schema_errors(document), [])
        document["patternProperties"]["^[A-Z].*$"] = self.malformed_schema()
        self.assertTrue(self.schema_errors(document))

    def test_external_marker_requires_an_actual_https_authority(self):
        for anchor in ("https://?q#part", "https://example.org/\x00#part", "https://example.org:bad/#part"):
            document = {**self.malformed_schema(), "x-arkret-external-literal-object": {
                "specification": "Example", "anchor": anchor}}
            with self.subTest(anchor=anchor):
                self.assertTrue(self.schema_errors(document))

    def test_external_enum_authority_obeys_the_same_url_contract(self):
        for anchor in ("https://?q#part", "https://example.org/\x00#part"):
            node = {"const": "ExternalName", "x-arkret-value-ownership": {
                "class": "external_literal", "authority": anchor,
                "owner": "one.schema.json#/$defs/word", "values": ["ExternalName"]}}
            with self.subTest(anchor=anchor):
                self.assertTrue(enum_errors(node, "one.schema.json#/$defs/word"))

    def test_schema_anchor_ignores_example_anchor_lookalikes(self):
        document = {"$defs": {"Payload": {"$anchor": "payload", "type": "string"}},
                    "$ref": "#payload", "examples": [{"$anchor": "payload"}]}
        self.assertEqual(self.schema_errors(document), [])

    def test_openapi_schema_anchor_resolves_from_schema_declarations(self):
        document = {"components": {"schemas": {
            "Payload": {"$anchor": "payload", "type": "string"},
            "Alias": {"$ref": "#payload"}}}}
        self.assertEqual(self.openapi_errors(document), [])

    def test_valid_international_https_authority_is_accepted(self):
        marker = {"specification": "Example", "anchor": "https://例子.测试/spec#object",
                  "external_properties": ["camelCase"]}
        self.assertEqual(self.schema_errors({**self.malformed_schema(),
                         "x-arkret-external-literal-object": marker}), [])

    def test_missing_local_reference_is_a_readable_gate_failure(self):
        errors = self.openapi_errors({"components": {"schemas": {
            "Alias": {"$ref": "#/components/schemas/Missing"}}}})
        self.assertTrue(any("does not resolve" in error for error in errors), errors)

    def test_dynamic_schema_reference_activates_its_local_target(self):
        document = {"$dynamicRef": "#/x-schema", "x-schema": self.malformed_schema()}
        self.assertTrue(any("/x-schema/properties/camelCase" in error
                            for error in self.schema_errors(document)))

    def test_nested_resource_pointer_resolves_within_its_own_resource(self):
        document = {"$id": "https://example.org/root", "$defs": {"nested": {
            "$id": "https://example.org/nested", "$defs": {"payload": {"type": "string"}},
            "$ref": "#/$defs/payload"}}}
        self.assertEqual(self.schema_errors(document), [])

    def test_schema_reference_target_cannot_be_an_arbitrary_scalar(self):
        errors = self.openapi_errors({"components": {"schemas": {
            "Alias": {"$ref": "#/x-not-schema"}}}, "x-not-schema": "text"})
        self.assertTrue(errors)


# --- Suite section: test_schema_ref_overlay_closure_lint ---
"""Tests for the overlay-closure gate.

`additionalProperties: false` only sees the schema object it sits in. An overlay
that reaches a closed base through `$ref` or `allOf` and then requires a member
the base never declares is dead in both directions: an instance carrying the
member is rejected by the base, and one omitting it is rejected by the overlay.
"""


import sys
import unittest
from pathlib import Path

TEST_SCHEMA_REF_OVERLAY_CLOSURE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_SCHEMA_REF_OVERLAY_CLOSURE_LINT_ROOT))

from tools.artifact_lint.schemas import overlay_closure_violations


def docs(overlay: dict, base: dict | None = None) -> dict[str, dict]:
    base = base if base is not None else {
        "type": "object",
        "additionalProperties": False,
        "properties": {"declared": {"type": "string"}},
    }
    return {
        "overlay.schema.json": {"$defs": {"overlay": overlay}},
        "base.schema.json": {"$defs": {"base": base}},
    }


BASE_REF = "./base.schema.json#/$defs/base"


class SchemaRefOverlayClosureLintTest(unittest.TestCase):
    def test_overlay_requiring_a_declared_member_passes(self) -> None:
        overlay = {"$ref": BASE_REF, "required": ["declared"]}
        self.assertEqual(overlay_closure_violations(docs(overlay), "overlay.schema.json"), [])

    def test_overlay_requiring_an_undeclared_member_through_ref_fails(self) -> None:
        overlay = {"$ref": BASE_REF, "required": ["absent"]}
        violations = overlay_closure_violations(docs(overlay), "overlay.schema.json")
        self.assertEqual(len(violations), 1, violations)
        json_path, name, label = violations[0]
        self.assertEqual(name, "absent")
        self.assertIn("$defs.overlay", json_path)
        self.assertIn("base.schema.json", label)

    def test_overlay_requiring_an_undeclared_member_through_allof_fails(self) -> None:
        overlay = {"allOf": [{"$ref": BASE_REF}], "required": ["absent"]}
        violations = overlay_closure_violations(docs(overlay), "overlay.schema.json")
        self.assertEqual([name for _, name, _ in violations], ["absent"])

    def test_pattern_properties_on_the_base_admit_the_member(self) -> None:
        base = {
            "type": "object",
            "additionalProperties": False,
            "properties": {},
            "patternProperties": {"^ak_": {"type": "string"}},
        }
        overlay = {"$ref": BASE_REF, "required": ["ak_extra"]}
        self.assertEqual(
            overlay_closure_violations(docs(overlay, base), "overlay.schema.json"), []
        )

    def test_an_open_base_is_not_a_closure(self) -> None:
        base = {"type": "object", "properties": {"declared": {"type": "string"}}}
        overlay = {"$ref": BASE_REF, "required": ["absent"]}
        self.assertEqual(
            overlay_closure_violations(docs(overlay, base), "overlay.schema.json"), []
        )

    def test_unevaluated_properties_base_is_also_a_closure(self) -> None:
        base = {
            "type": "object",
            "unevaluatedProperties": False,
            "properties": {"declared": {"type": "string"}},
        }
        overlay = {"$ref": BASE_REF, "required": ["absent"]}
        violations = overlay_closure_violations(docs(overlay, base), "overlay.schema.json")
        self.assertEqual([name for _, name, _ in violations], ["absent"])

    def test_shipped_schemas_are_clean(self) -> None:
        from tools.artifact_lint.core import Lint
        from tools.artifact_lint.schemas import check_schema_ref_overlay_closure

        lint = Lint()
        check_schema_ref_overlay_closure(lint)
        self.assertEqual(lint.errors, [])


# --- Suite section: test_schema_ref_pointer_lint ---
"""Mutation tests for complete JSON Schema `$ref` pointer resolution."""


import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TEST_SCHEMA_REF_POINTER_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_SCHEMA_REF_POINTER_LINT_ROOT))

from tools.artifact_lint.core import Lint
from tools.artifact_lint import schemas
from tools.artifact_lint.schemas import ensure_relative_file, ensure_schema_annotation_pointers


TEST_SCHEMA_REF_POINTER_LINT_TARGET = TEST_SCHEMA_REF_POINTER_LINT_ROOT / "spec" / "v1" / "artifacts" / "schemas" / "event-payload.schema.json"


class SchemaRefPointerLintTest(unittest.TestCase):
    def test_repeated_pointers_keep_each_diagnostic_and_reload_on_next_check(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            owner = root / "owner.schema.json"
            target = root / "target.schema.json"
            document = {"allOf": [{"$ref": "target.schema.json#/x"}] * 2}
            known = {"schema_ids": set(), "profiles": set()}
            with (
                patch.object(schemas, "ROOT", root),
                patch.object(schemas, "ARTIFACTS", root),
                patch.object(schemas, "all_json_files", return_value=[owner]),
                patch.object(schemas, "load_json", return_value=document),
            ):
                target.write_text("{}", encoding="utf-8")
                lint = Lint()
                schemas.check_schema_refs(lint, known)
                self.assertEqual(len(lint.errors), 2, lint.errors)
                for i in range(2):
                    self.assertIn(f"$.allOf[{i}].$ref", lint.errors[i])
                target.write_text('{"x": 1}', encoding="utf-8")
                lint = Lint()
                schemas.check_schema_refs(lint, known)
                self.assertEqual(lint.errors, [])

    def test_existing_local_pointer_passes(self) -> None:
        lint = Lint()
        ensure_relative_file(lint, TEST_SCHEMA_REF_POINTER_LINT_TARGET, TEST_SCHEMA_REF_POINTER_LINT_TARGET.parent, "#/$defs/actor_profile_update_payload", "probe")
        self.assertEqual(lint.errors, [])

    def test_missing_local_pointer_fails(self) -> None:
        lint = Lint()
        ensure_relative_file(lint, TEST_SCHEMA_REF_POINTER_LINT_TARGET, TEST_SCHEMA_REF_POINTER_LINT_TARGET.parent, "#/$defs/absent_probe", "probe")
        self.assertTrue(any("missing location" in error for error in lint.errors), lint.errors)

    def test_missing_cross_file_pointer_fails(self) -> None:
        lint = Lint()
        ensure_relative_file(
            lint,
            TEST_SCHEMA_REF_POINTER_LINT_TARGET,
            TEST_SCHEMA_REF_POINTER_LINT_TARGET.parent,
            "./account-operations.schema.json#/$defs/absent_probe",
            "probe",
        )
        self.assertTrue(any("missing location" in error for error in lint.errors), lint.errors)

    def test_annotation_pointer_resolves_escaped_object_and_array_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            owner = root / "owner.schema.json"
            target = root / "target.schema.json"
            owner.write_text("{}", encoding="utf-8")
            target.write_text(
                json.dumps({"$defs": {"a/b": {"items": [{"type": "string"}]}}}),
                encoding="utf-8",
            )
            lint = Lint()
            with patch.object(schemas, "ROOT", root):
                ensure_schema_annotation_pointers(
                    lint,
                    owner,
                    "See target.schema.json#/$defs/a~1b/items/0 for the canonical shape.",
                    "probe",
                )
            self.assertEqual(lint.errors, [])

    def test_annotation_pointer_rejects_missing_array_location(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            owner = root / "owner.schema.json"
            target = root / "target.schema.json"
            owner.write_text("{}", encoding="utf-8")
            target.write_text(
                json.dumps({"$defs": {"items": [{"type": "string"}]}}),
                encoding="utf-8",
            )
            lint = Lint()
            with patch.object(schemas, "ROOT", root):
                ensure_schema_annotation_pointers(
                    lint,
                    owner,
                    "See target.schema.json#/$defs/items/1.",
                    "probe",
                )
            self.assertTrue(any("missing location" in error for error in lint.errors), lint.errors)

    def test_annotation_pointer_keeps_dots_inside_tokens_but_not_sentence_period(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            owner = root / "owner.schema.json"
            target = root / "target.schema.json"
            owner.write_text("{}", encoding="utf-8")
            target.write_text(
                json.dumps({"properties": {"field.name": {"type": "string"}}}),
                encoding="utf-8",
            )
            lint = Lint()
            with patch.object(schemas, "ROOT", root):
                ensure_schema_annotation_pointers(
                    lint,
                    owner,
                    "See target.schema.json#/properties/field.name.",
                    "probe",
                )
            self.assertEqual(lint.errors, [])


# --- Suite section: test_schema_registry_reverse_coverage_lint ---
"""Reverse closure between artifacts/schemas and the schema registry.

The forward check proves every registry row points at an existing file. A
renamed or newly added schema file that no row names still has a `$id` and a
`$ref` audience, but no `schema_id`, so registry-walking consumers never see
it; three such files shipped before this gate existed. The test pins that an
unregistered file fails and that the shipped tree is clean.
"""


import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TEST_SCHEMA_REGISTRY_REVERSE_COVERAGE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_SCHEMA_REGISTRY_REVERSE_COVERAGE_LINT_ROOT))

from tools.artifact_lint import foundation
from tools.artifact_lint.core import Lint, resolve_json_pointer

TEST_SCHEMA_REGISTRY_REVERSE_COVERAGE_LINT_SCHEMAS = TEST_SCHEMA_REGISTRY_REVERSE_COVERAGE_LINT_ROOT / "spec" / "v1" / "artifacts" / "schemas"
SCHEMA_REGISTRY = TEST_SCHEMA_REGISTRY_REVERSE_COVERAGE_LINT_ROOT / "spec" / "v1" / "artifacts" / "registry" / "schema-registry.json"


def _registered_files() -> set[str]:
    registry = json.loads(SCHEMA_REGISTRY.read_text(encoding="utf-8"))
    return {row["file"] for row in registry["schemas"]}


class SchemaRegistryReverseCoverageTest(unittest.TestCase):
    def test_every_schema_file_has_a_registry_row(self) -> None:
        registered = _registered_files()
        missing = sorted(
            f"schemas/{path.name}"
            for path in TEST_SCHEMA_REGISTRY_REVERSE_COVERAGE_LINT_SCHEMAS.glob("*.schema.json")
            if f"schemas/{path.name}" not in registered
        )
        self.assertEqual(missing, [])

    def test_previously_unregistered_files_now_have_rows(self) -> None:
        registered = _registered_files()
        for name in (
            "schemas/presence-preference.schema.json",
            "schemas/presence-visibility.schema.json",
        ):
            self.assertIn(name, registered)

    def test_unregistered_schema_file_fails_the_gate(self) -> None:
        # Preserve the entire live inventory. Only this test process sees the
        # additional file, so concurrent registry readers never see a partial tree.
        with tempfile.TemporaryDirectory() as directory:
            probe_dir = Path(directory)
            stray = probe_dir / "zz-reverse-coverage-probe.schema.json"
            stray.write_text(
                '{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object"}\n',
                encoding="utf-8",
            )
            glob = Path.glob

            def with_probe(path, pattern, **kwargs):
                yield from glob(path, pattern, **kwargs)
                if path == TEST_SCHEMA_REGISTRY_REVERSE_COVERAGE_LINT_SCHEMAS:
                    yield from glob(probe_dir, pattern, **kwargs)

            lint = Lint()
            with patch.object(Path, "glob", with_probe):
                foundation.check_registries(lint)
            errors = [str(error) for error in lint.errors]
        self.assertTrue(
            any("zz-reverse-coverage-probe.schema.json" in error and "no schema-registry row" in error for error in errors),
            errors,
        )

    def test_generated_bindings_match_the_canonical_table(self) -> None:
        source = json.loads((SCHEMA_REGISTRY.parent / "contract-registry.json").read_text(encoding="utf-8"))
        rows = json.loads(SCHEMA_REGISTRY.read_text(encoding="utf-8"))["schemas"]
        self.assertEqual(source["schema_registry"]["schemas"], rows)
        by_id = {row["schema"]: row for row in rows}
        self.assertEqual(len(by_id), len(rows))
        for name, stem in (("device_pairing_operations", "device-pairing"),
                           ("realm_actor_create", "realm-actor")):
            binding = by_id[f"ak.schema.{name}.v1"]
            self.assertEqual(binding["file"], f"schemas/{stem}.schema.json")
            self.assertNotIn("fragment", binding)

    def test_duplicate_roots_and_missing_fragments_are_rejected(self) -> None:
        registry = json.loads(SCHEMA_REGISTRY.read_text(encoding="utf-8"))
        root = next(row for row in registry["schemas"] if "fragment" not in row)
        registry["schemas"].extend([
            dict(root, schema="ak.schema.duplicate_root.v1"),
            dict(root, schema="ak.schema.null_fragment.v1", fragment=None),
            dict(root, schema="ak.schema.missing_fragment.v1", fragment="#/$defs/missing_fragment_probe"),
        ])
        original = foundation.load_json

        def load(lint, path, *args, **kwargs):
            if path == SCHEMA_REGISTRY:
                return registry
            return original(lint, path, *args, **kwargs)

        lint = Lint()
        with patch.object(foundation, "load_json", load):
            foundation.check_registries(lint)
        self.assertTrue(any("duplicate_root.v1 duplicates effective schema reference" in str(e) for e in lint.errors))
        self.assertTrue(any("null_fragment.v1 fragment must start" in str(e) for e in lint.errors))
        self.assertTrue(any("missing_fragment.v1 fragment does not resolve" in str(e) for e in lint.errors))

    def test_pointer_array_indices_are_canonical_and_in_range(self) -> None:
        document = {"a/b~": [False, True], "bad~2": True}
        self.assertIs(resolve_json_pointer(document, "#/a~1b~0/0"), False)
        for index in ("-1", "+1", "01", " 1", "2", "9999999999999999999999"):
            with self.subTest(index=index), self.assertRaises((KeyError, ValueError)):
                resolve_json_pointer(document, f"#/a~1b~0/{index}")
        with self.assertRaises(ValueError):
            resolve_json_pointer(document, "#/bad~2")

    def test_shipped_registry_passes_the_gate(self) -> None:
        lint = Lint()
        foundation.check_registries(lint)
        errors = [str(error) for error in lint.errors if "no schema-registry row" in str(error)]
        self.assertEqual(errors, [])


# --- Suite section: test_schema_root_reachability_lint ---
"""Mutation tests for formal non-wire roots and orphan `$defs` reachability."""


import copy
import sys
import unittest
from pathlib import Path

TEST_SCHEMA_ROOT_REACHABILITY_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_SCHEMA_ROOT_REACHABILITY_LINT_ROOT))

from tools.artifact_lint import schemas as schema_roots
from tools.artifact_lint.core import Lint


TEST_SCHEMA_ROOT_REACHABILITY_LINT_TARGET = TEST_SCHEMA_ROOT_REACHABILITY_LINT_ROOT / "spec" / "v1" / "artifacts" / "schemas" / "principal-operations.schema.json"


class SchemaRootReachabilityLintTest(unittest.TestCase):
    def _lint(self, definition: dict | None = None) -> list[str]:
        original = schema_roots.load_json
        target = TEST_SCHEMA_ROOT_REACHABILITY_LINT_TARGET.resolve()

        def mutated_load(lint, path):
            value = original(lint, path)
            if definition is not None and path.resolve() == target:
                value = copy.deepcopy(value)
                value["$defs"]["orphan_probe"] = definition
            return value

        schema_roots.load_json = mutated_load
        try:
            lint = Lint()
            schema_roots.check_schema_root_reachability(lint)
            return lint.errors
        finally:
            schema_roots.load_json = original

    def test_current_roots_are_closed(self) -> None:
        self.assertEqual(self._lint(), [])

    def test_new_orphan_definition_fails(self) -> None:
        errors = self._lint({"type": "object", "additionalProperties": False})
        self.assertTrue(any("orphan_probe" in error for error in errors), errors)

    def test_self_reference_cannot_hide_an_orphan(self) -> None:
        errors = self._lint({"$ref": "#/$defs/orphan_probe"})
        self.assertTrue(any("orphan_probe" in error for error in errors), errors)

    def test_root_catalog_reference_cannot_own_definition(self) -> None:
        documents = {
            "catalog-only.schema.json": {
                "oneOf": [{"$ref": "#/$defs/orphan_probe"}],
                "$defs": {
                    "orphan_probe": {
                        "type": "object",
                        "additionalProperties": False,
                    }
                },
            }
        }
        roots = schema_roots._machine_roots(documents)
        self.assertNotIn(("catalog-only.schema.json", ""), roots)
        reached = schema_roots._reachable(documents, roots)
        self.assertNotIn(("catalog-only.schema.json", "/$defs/orphan_probe"), reached)


# --- Suite section: test_schema_validation_cache ---
"""Cache reuse must preserve reference versions and checkout-local bases."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.artifact_lint import core


class SchemaValidationCacheTest(unittest.TestCase):
    def make_graph(self, directory, constant):
        artifacts = Path(directory) / 'artifacts'
        schemas = artifacts / 'schemas'
        schemas.mkdir(parents=True)
        for name, body in {
            'request.schema.json': {'$ref': './value.schema.json'},
            'value.schema.json': {'const': constant},
        }.items():
            (schemas / name).write_text(json.dumps({
                '$schema': 'https://json-schema.org/draft/2020-12/schema',
                '$id': 'https://arkret.org/v1/schemas/' + name, **body,
            }), encoding='utf-8')
        return artifacts, schemas / 'request.schema.json'

    def test_unchanged_graph_reuses_validator_and_registry(self):
        with tempfile.TemporaryDirectory() as directory:
            artifacts, request = self.make_graph(directory, 'first')
            with patch.object(core, 'ARTIFACTS', artifacts):
                first = core.schema_validator(request, '')
                self.assertIs(first, core.schema_validator(request, ''))
                self.assertIs(core.build_schema_registry(), core.build_schema_registry())
                self.assertTrue(first.is_valid('first'))
                self.assertFalse(first.is_valid('other'))

    def test_referenced_schema_mutation_invalidates_cached_graph(self):
        with tempfile.TemporaryDirectory() as directory:
            artifacts, request = self.make_graph(directory, 'first')
            with patch.object(core, 'ARTIFACTS', artifacts):
                first = core.schema_validator(request, '')
                value = artifacts / 'schemas/value.schema.json'
                body = json.loads(value.read_text(encoding='utf-8'))
                body['const'] = 'second-value'
                value.write_text(json.dumps(body), encoding='utf-8')
                second = core.schema_validator(request, '')
                self.assertIsNot(first, second)
                self.assertTrue(second.is_valid('second-value'))
                self.assertFalse(second.is_valid('first'))
                self.assertTrue(first.is_valid('first'))

    def test_mounted_validator_rechecks_instances_and_tracks_registry_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            artifacts, request = self.make_graph(directory, 'first')
            with patch.object(core, 'ARTIFACTS', artifacts):
                lint = core.Lint(schema_registry=core.build_schema_registry())
                ref = 'schemas/request.schema.json'
                with patch.object(core, 'schema_validator', wraps=core.schema_validator) as factory:
                    self.assertEqual(core.jsonschema_errors(lint, request, ref, 'first'), [])
                    self.assertTrue(core.jsonschema_errors(lint, request, ref, 'other'))
                    self.assertEqual(factory.call_count, 1)
                    value = artifacts / 'schemas/value.schema.json'
                    body = json.loads(value.read_text(encoding='utf-8'))
                    body['const'] = 'replacement'
                    value.write_text(json.dumps(body), encoding='utf-8')
                    lint.schema_registry = core.build_schema_registry()
                    self.assertTrue(core.jsonschema_errors(lint, request, ref, 'first'))
                    self.assertEqual(core.jsonschema_errors(lint, request, ref, 'replacement'), [])
                    self.assertEqual(factory.call_count, 2)
                self.assertEqual(lint.errors, [])


    def test_relative_artifacts_root_mounts_only_canonical_paths(self):
        import os

        with tempfile.TemporaryDirectory() as directory:
            artifacts, request = self.make_graph(directory, 'first')
            root = Path(os.path.relpath(artifacts))
            with patch.object(core, 'ARTIFACTS', root):
                lint = core.Lint(schema_registry=core.build_schema_registry())
                canonical = 'schemas/request.schema.json'
                for ref in (canonical, 'schemas/./request.schema.json'):
                    self.assertEqual(core.jsonschema_errors(lint, request, ref, 'first'), [])
                self.assertEqual(list(lint._mounted_validators), [(root, canonical)])
                self.assertEqual(lint.errors, [])

    def test_same_schema_id_in_another_checkout_keeps_its_own_base(self):
        with tempfile.TemporaryDirectory() as left, tempfile.TemporaryDirectory() as right:
            artifacts_a, request_a = self.make_graph(left, 'left')
            artifacts_b, request_b = self.make_graph(right, 'right')
            with patch.object(core, 'ARTIFACTS', artifacts_a):
                a = core.schema_validator(request_a, '')
            with patch.object(core, 'ARTIFACTS', artifacts_b):
                b = core.schema_validator(request_b, '')
            self.assertTrue(a.is_valid('left'))
            self.assertFalse(a.is_valid('right'))
            self.assertTrue(b.is_valid('right'))
            self.assertFalse(b.is_valid('left'))


# --- Suite section: test_security_transaction_schema_closure_lint ---
"""Mutation tests for canonical security-transaction intent and progress."""


import copy
import sys
import unittest
from pathlib import Path

TEST_SECURITY_TRANSACTION_SCHEMA_CLOSURE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_SECURITY_TRANSACTION_SCHEMA_CLOSURE_LINT_ROOT))

from tools.artifact_lint import core, schemas

SCHEMA = (
    TEST_SECURITY_TRANSACTION_SCHEMA_CLOSURE_LINT_ROOT
    / "spec"
    / "v1"
    / "artifacts"
    / "schemas"
    / "security-transaction.schema.json"
)
FIXTURE = (
    TEST_SECURITY_TRANSACTION_SCHEMA_CLOSURE_LINT_ROOT
    / "spec"
    / "v1"
    / "artifacts"
    / "fixtures"
    / "security-transaction-resilience-fixture.json"
)


class SecurityTransactionSchemaClosureLintTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = core.parse_json_text(SCHEMA.read_text(encoding="utf-8"))
        cls.fixture = core.parse_json_text(FIXTURE.read_text(encoding="utf-8"))

    def _lint(self, mutation=None, fixture_mutation=None) -> list[str]:
        schema = copy.deepcopy(self.schema)
        fixture = copy.deepcopy(self.fixture)
        if mutation is not None:
            mutation(schema)
        if fixture_mutation is not None:
            fixture_mutation(fixture)
        original_load_json = schemas.load_json

        def load_json_with_mutation(lint, path):
            if path.resolve() == SCHEMA.resolve():
                return schema
            if path.resolve() == FIXTURE.resolve():
                return fixture
            return original_load_json(lint, path)

        schemas.load_json = load_json_with_mutation
        try:
            lint = schemas.Lint()
            schemas.check_security_transaction_schema_closure(lint)
            return lint.errors
        finally:
            schemas.load_json = original_load_json

    def test_current_schema_is_closed(self) -> None:
        self.assertEqual(self._lint(), [])

    def test_approval_requires_all_bindings(self):
        for field in ("revoke_event_id", "device_generation", "authorizing_device_id", "expires_at", "signature"):
            with self.subTest(field=field):
                errors = self._lint(lambda doc: doc["$defs"]["device_revoke_approval"]["required"].remove(field))
                self.assertTrue(any("device revoke approval" in error for error in errors))

    def test_closed_result(self):
        self.assertTrue(self._lint(lambda doc: doc["oneOf"].append({})))

    def test_recovery_create_cannot_drop_receipt(self) -> None:
        def mutate(schema):
            schema["$defs"]["recovery_create_request_body"]["required"].remove("recovery_receipt")
        self.assertTrue(any("sole signed recovery_receipt" in error for error in self._lint(mutate)))

    def test_recovery_result_cannot_be_partial(self) -> None:
        def mutate(schema):
            schema["$defs"]["recovery_transaction_completion"]["required"].remove("completion_attestation")
        self.assertTrue(any("real completion" in error for error in self._lint(mutate)))

    def test_missing_recovery_schema_case_fails(self) -> None:
        def mutate(fixture):
            fixture["schema_validation_cases"] = [row for row in fixture["schema_validation_cases"] if row["name"] != "single_submit_recovery_receipt"]
        self.assertTrue(any("schema cases are incomplete" in error for error in self._lint(fixture_mutation=mutate)))

    def test_bad_real_receipt_signature_fails(self) -> None:
        def mutate(fixture):
            fixture["single_submit_recovery_kat"]["receipt"]["signature_proof"]["signature"] = "A" * 86
        self.assertTrue(any("KAT invalid" in error for error in self._lint(fixture_mutation=mutate)))

    def test_changed_real_completion_bytes_fails(self) -> None:
        def mutate(fixture):
            fixture["single_submit_recovery_kat"]["expected_outcome"]["completion_attestation"]["new_device_generation"] += 1
        self.assertTrue(any("output mismatch" in error for error in self._lint(fixture_mutation=mutate)))


# --- Suite section: test_service_binding_result_schema ---
"""Own-Station service binding results stay closed, purpose-bound and evidence-free."""
import copy
import json
import unittest
from pathlib import Path
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

TEST_SERVICE_BINDING_RESULT_SCHEMA_ROOT = Path(__file__).resolve().parents[3]

class ServiceBindingResultSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        documents = [json.loads(p.read_text(encoding="utf-8")) for p in (TEST_SERVICE_BINDING_RESULT_SCHEMA_ROOT / "spec/v1/artifacts/schemas").glob("*.json")]
        cls.registry = Registry().with_resources((x["$id"], Resource.from_contents(x)) for x in documents)

    def validator(self, file_name, name):
        return Draft202012Validator({"$ref": f"https://arkret.org/v1/schemas/{file_name}#/$defs/{name}"}, registry=self.registry)

    def account(self):
        return {"principal_id": "ak:did_core:web:alice.example", "station_id": "ak:did_core:web:station.example"}

    def signer(self):
        return {"actor_id": {"kind": "service", "service_id": "ak:did_core:web:station.example"}, "verification_method": "did:web:station.example#seal-key-1", "key_kind": "ed25519_raw32", "jose_algorithm": "Ed25519", "frozen_public_key_b64u": "a" * 43}

    def media_request(self):
        return {"request_id": "ak:request:01964137-0000-7000-8000-000000000011", "scope_ref": {"kind": "realm", "realm_id": "ak:realm:AZocxLUuB-7lfxVbVJzNCcxSEn-aDa07Di6MnigFwGfd"}}

    def media_outcome(self):
        return {**self.media_request(), "route": {"service_id": "ak:did_core:web:media.example", "service_kind": "media_service", "did": "did:web:media.example", "method_history_head": "sha256:" + "c" * 64, "version_id": "synthetic-jcs-sha256:" + "c" * 64, "resolution_event_ref": "did-web-document-sha256:" + "c" * 64, "base_url": "https://media.example/"}, "signing_keys": [{"verification_method": "did:web:media.example#key-1", "public_key_base64url": "d" * 42 + "A"}], "observed_at": "2026-09-10T00:00:00.000Z", "expires_at": "2026-09-10T00:05:00.000Z"}

    def assert_every_member_required(self, validator, instance):
        validator.validate(instance)
        for key in instance:
            changed = copy.deepcopy(instance)
            del changed[key]
            self.assertFalse(validator.is_valid(changed), key)

    def test_media_request_carries_no_caller_supplied_service_identity(self):
        validator = self.validator("media-service-binding-operations.schema.json", "media_service_binding_request_body")
        self.assert_every_member_required(validator, self.media_request())
        for key in ["service_id", "did", "base_url", "candidate_origins", "method_history_evidence"]:
            changed = self.media_request()
            changed[key] = None
            self.assertFalse(validator.is_valid(changed), key)

    def test_media_outcome_binds_route_keys_and_reuse_window(self):
        validator = self.validator("media-service-binding-operations.schema.json", "media_service_binding_response_body")
        self.assert_every_member_required(validator, self.media_outcome())
        for key in self.media_outcome()["route"]:
            changed = self.media_outcome()
            del changed["route"][key]
            self.assertFalse(validator.is_valid(changed), key)
        for keys in ([], [{"verification_method": "did:web:media.example#key-%d" % index, "public_key_base64url": "d" * 42 + "A"} for index in range(17)]):
            changed = self.media_outcome()
            changed["signing_keys"] = keys
            self.assertFalse(validator.is_valid(changed), len(keys))
        changed = self.media_outcome()
        changed["signing_keys"] = [changed["signing_keys"][0], copy.deepcopy(changed["signing_keys"][0])]
        self.assertFalse(validator.is_valid(changed))
        changed = self.media_outcome()
        changed["signing_keys"][0]["authorization_ref"] = "ak:event:ARf0hBMoVkQqflOWgdkxNzM3DDLeIZcTJgfcuk16MrSh"
        self.assertFalse(validator.is_valid(changed))
        for key in ["method_history_evidence", "normalized_did_document", "describe", "backend_token", "media_key"]:
            changed = self.media_outcome()
            changed[key] = None
            self.assertFalse(validator.is_valid(changed), key)

    def test_route_projection_rejects_unnormalized_entry_and_event_handle(self):
        validator = self.validator("media-service-binding-operations.schema.json", "media_service_binding_response_body")
        for base_url in ["https://media.example", "https://media.example/path", "http://media.example/", "https://media.example/?a=1"]:
            changed = self.media_outcome()
            changed["route"]["base_url"] = base_url
            self.assertFalse(validator.is_valid(changed), base_url)
        for ref in ["ak:event:ARf0hBMoVkQqflOWgdkxNzM3DDLeIZcTJgfcuk16MrSh", "sha256:" + "c" * 64, "did-web-document-sha256:" + "C" * 64]:
            changed = self.media_outcome()
            changed["route"]["resolution_event_ref"] = ref
            self.assertFalse(validator.is_valid(changed), ref)


if __name__ == "__main__":
    unittest.main()
