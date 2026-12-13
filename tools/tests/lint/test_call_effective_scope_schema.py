"""Call parent streams and authenticated real-time delivery."""
import copy
import json
import unittest

from tools.tests.lint.test_call_current_genesis_schema import SCHEMAS, validator
from . import test_signal_envelope_schema as signal_tests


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
            "authorization_event_ref": "ak:event:" + "A" * 44,
            "roster_join_commit_id": "ak:stream_commit:" + "A" * 44,
            "granted_media": self.invitation["media"], "call_key_access_revision": "0",
            "issued_at": "2026-12-12T12:00:00.000Z",
            "authority_valid_until": "2026-12-12T12:01:00.000Z",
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


if __name__ == "__main__":
    unittest.main()
