"""Run the artifact-bound transition systems in the ordinary test suite."""
import base64
import copy
import unittest

from tools.artifact_lint.core import schema_validator
from tools.formal import ARTIFACTS, artifact, authority, push, rotation, status, subscribe


def realm(n):
    return "ak:realm:" + base64.urlsafe_b64encode(b"\x01" + n.to_bytes(32)).decode()


class BoundModels(unittest.TestCase):
    def test_invite_snapshot_retains_deadline(self):
        validator = schema_validator(ARTIFACTS / "schemas/current-state.schema.json",
                                     "#/$defs/invite_live_target_value")
        occupied = dict(create_event_id=realm(1).replace(":realm:", ":event:"),
                        expires_at="2026-12-16T00:00:00.000Z")
        validator.validate(occupied)
        validator.validate(None)
        self.assertFalse(validator.is_valid({"create_event_id": occupied["create_event_id"]}))

    def test_disabled_sidecar_call_has_no_active_media(self):
        validator = schema_validator(ARTIFACTS / "schemas/event-payload.schema.json",
                                     "#/$defs/sidecar_permission_set_payload")
        media = dict(audio_enabled=False, video_enabled=False, screen_share_enabled=False)
        permission = dict(
            agent_account_id=dict(principal_id="ak:did_core:web:agent.example",
                                  station_id="ak:did_core:web:home.example"),
            controller_join_event_id=realm(1).replace(":realm:", ":event:"),
            agent_join_event_id=realm(2).replace(":realm:", ":event:"),
            admission_generation="1", expected_commit_id=None, reply_allowed=False,
            call_initiate_allowed=False, allowed_call_media=media, recording_allowed=False,
            transcription_allowed=False,
        )
        validator.validate(permission)
        for field in media:
            changed = dict(permission, allowed_call_media={**media, field: True})
            self.assertFalse(validator.is_valid(changed))
            validator.validate(dict(changed, call_initiate_allowed=True))

    def test_recovery_quorum_and_inline(self):
        for quorum in (1, 2):
            states = authority.recovery(quorum)
            self.assertTrue(any(generation == 2 for generation, _, _ in states))
            self.assertTrue(any(phase == "verified" for _, phase, _ in states))

    def test_handoff(self):
        states = authority.handoff()
        self.assertIn((2, True, False, 2), states)

    def test_resource_delegation(self):
        states = authority.grants()
        self.assertIn((("*", "*", "a", "a"), 1), states)

    def test_concurrent_requests(self):
        cases = authority.concurrent_requests()
        self.assertGreaterEqual(len(cases), 2)
        for index, states in enumerate(cases):
            winners = {winner for _, _, winner in states if winner}
            self.assertEqual(2 if index % 2 == 0 else 1, len(winners))

    def test_claim(self):
        states = authority.keypackage()
        self.assertEqual({"A", "B", "disposed"}, {s[3] for s in states if s[3]})

    def test_rotation(self):
        paths = rotation.run()
        self.assertTrue(any(s.revoked and s.erased for s in paths))

    def test_replica(self):
        status.safety()
        status.liveness()

    def test_replica_mutations(self):
        for name in ["binding_revision_rollback", "fork_same_sequence", "sequence_gap", "genesis_gap"]:
            table = copy.deepcopy(status.TABLE)
            next(r for r in table if r["name"] == name)["replica_writes"] = "advance"
            with self.subTest(name=name), self.assertRaisesRegex(AssertionError, "counterexample"):
                status.safety(table)

    def test_push(self):
        for fault in ("", "collision", "missing"):
            paths = push.run(fault)
            self.assertTrue(any(s.revision == 3 and not s.pending for s in paths))
            if not fault:
                self.assertTrue(any(s.pointer == 2 and any(
                    step[0] == 1 and kind == "ok" for step, kind in s.network
                ) for s in paths))

    def test_late_receipt_and_missing_fence_mutations(self):
        for fault, action_kind in (("", "late"), ("missing", "fence")):
            found = False
            for s in push.run(fault):
                for action, t in push.edges(s, fault):
                    if action_kind == "late" and s.pointer == 2 and isinstance(action, tuple) and (
                        action[0] == "late" and action[1][0] == 1
                    ):
                        bad = t._replace(pointer=1)
                    elif action_kind == action == "fence" and t.pending and t.failure == "missing":
                        bad = t._replace(pointer=0)
                    else:
                        continue
                    with self.assertRaises(AssertionError):
                        push.check(s, action, bad)
                    found = True
            self.assertTrue(found)

    def test_subscribe(self):
        paths = subscribe.run()
        self.assertTrue(any(a == "overflow" for s in paths for a, _ in subscribe.edges(s)))

    def test_subscription_boundary(self):
        refs = [({"kind": "realm", "realm_id": realm(n)}, "a", False) for n in range(65)]
        private = {"kind": "realm", "realm_id": realm(66)}
        refs.append((private, "b", True))
        groups = subscribe.groups(refs, [], {"a", "b"})
        validate = schema_validator(
            ARTIFACTS / "schemas/committed-event-subscribe-frame.schema.json",
            "#/$defs/events_subscribe_parameters",
        )
        self.assertEqual([64, 1], list(map(len, groups)))
        for group in groups:
            validate.validate({"stream_refs": group})
        self.assertFalse(validate.is_valid({"stream_refs": groups[0] + groups[1]}))
        self.assertEqual([], subscribe.groups(refs, [private], {"a"}))
        self.assertEqual([[private]], subscribe.groups(refs, [private], set()))

    def test_freeze_exact_head_and_shared_live_budget(self):
        prior = {i: str(i) for i in range(101)}
        page = [(101, "101"), (102, "102")]
        options = dict(durable=True, complete_scan=True)
        for target in [(100, "100"), (101, "101")]:
            for flag in options:
                self.assertEqual(subscribe.advance(prior, target, page, **{**options, flag: False}), prior)
            applied = subscribe.advance(prior, target, page, **options)
            self.assertEqual(applied[target[0]], target[1])
            self.assertEqual(subscribe.advance(applied, target, page, **options), applied)
            for bad in [[(100, "fork")], page[1:]]:
                with self.assertRaises(ValueError):
                    subscribe.advance(prior, target, bad, **options)
            with self.assertRaises(ValueError):
                subscribe.advance(prior, (target[0], "fork"), page, **options)
        for frames, size in [(2, 100), (100, 5)]:
            buffers = {"other": (b"abc",)}
            full, ok = subscribe.stage(buffers, "slow", b"de", frames, size)
            self.assertTrue(ok)
            kept, ok = subscribe.stage(full, "slow", b"f", frames, size)
            self.assertFalse(ok)
            self.assertEqual(buffers, kept)

    def test_management_vote_binds_specific_policy_commit_and_time(self):
        validator = schema_validator(ARTIFACTS / "schemas/approval-signature.schema.json",
                                     "#/$defs/approval_context")
        context = dict(context_kind="management", management_operation="create_bot",
                       effective_scope=dict(kind="realm", realm_id=realm(1)),
                       expected_commit_id=realm(2).replace(":realm:", ":stream_commit:"),
                       issued_at="2026-12-16T00:00:00.000Z", expires_at="2026-12-16T01:00:00.000Z")
        validator.validate(context)
        for key in context:
            self.assertFalse(validator.is_valid({k: v for k, v in context.items() if k != key}))
        self.assertFalse(validator.is_valid(dict(context, effective_scope={"kind": "realm_genesis"})))

        signed = schema_validator(ARTIFACTS / "schemas/approval-signature.schema.json",
                                  "#/$defs/approval_signature_input")
        fixture = artifact("fixtures/approval-signature-kat-fixture.json")
        vote = fixture["vectors"][0]["approval_signature"]["input"]
        for operation, action in (("join", "ak.applet.join"), ("publish", "ak.agent.publish"),
                                  ("create_bot", "ak.applet.bot.provision"),
                                  ("map_ghost", "ak.realm.ghost.create")):
            management = dict(context, management_operation=operation)
            candidate = dict(vote, approval_context=management, action=action,
                             realm_id=management["effective_scope"]["realm_id"],
                             approved_at="2026-12-16T00:30:00.000Z")
            signed.validate(candidate)
            self.assertFalse(signed.is_valid(dict(candidate, action="ak.strand.create")))
            self.assertFalse(signed.is_valid(dict(candidate, approval_target={"target_kind": "operation"})))
