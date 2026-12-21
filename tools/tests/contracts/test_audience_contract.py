"""Wire and decision regressions. Native MLS operations remain implementation tests."""
import json
import unittest

from tools.artifact_lint.core import schema_validator
from tools.generators.lib.realm_actor_contract import ART, token


def validator(name, path=""):
    return schema_validator(ART / "schemas" / (name + ".schema.json"), path)


class AudienceContractTest(unittest.TestCase):
    def setUp(self):
        self.source = json.loads((ART / "fixtures/content-history-fixture.json").read_text(
            encoding="utf-8"))["scope_retirement"]["authorization"]
        self.endpoint = self.source["replacement"]
        self.fields = dict(participant_authority_digest="sha256:" + "a" * 64, audience_revision="17")
        self.scope = dict(kind="realm", realm_id=token("realm", 2))

    def test_private_genesis_requires_backup_and_closed_policy(self):
        fixture = json.loads((ART / "fixtures/realm-actor-content-backup-fixture.json").read_text(
            encoding="utf-8"))
        base = fixture["native_source"]["governance_history"]["genesis"]["event"]["payload"]["object"]
        validate = validator("realm-genesis")
        validate.validate(base)
        for mode in ("plaintext_allowed", "mls_required"):
            private = dict(base, purpose="sidecar", initial_join_rule="closed",
                           initial_discoverability="invite_only", source_realm_id=token("realm"),
                           encryption_mode=mode)
            validate.validate(private)
            for key in ("initial_encryption_backup_policy", "source_realm_id", "encryption_mode"):
                self.assertFalse(validate.is_valid({k: v for k, v in private.items() if k != key}))
            for changed in (dict(initial_join_rule="invite"), dict(initial_discoverability="listed"),
                            dict(purpose="collaboration"), dict(sidecar_id=token("realm"))):
                self.assertFalse(validate.is_valid({**private, **changed}))

    def test_ensure_is_a_closed_pair_with_one_primary_discussion(self):
        fixture = json.loads((ART / "fixtures/realm-actor-content-backup-fixture.json").read_text(
            encoding="utf-8"))
        create = fixture["native_source"]["governance_history"]["genesis"]["event"]
        create["payload"]["object"].update(purpose="sidecar", initial_join_rule="closed",
            initial_discoverability="invite_only", source_realm_id=token("realm"),
            encryption_mode="mls_required")
        realm = create["event_id"].replace("ak:event:", "ak:realm:")
        discussion = dict(primary=True)
        obj = dict(schema="ak.schema.strand.v1", realm_id=realm, created_by=create["actor_id"],
                   created_at=create["created_at"], tracks=dict(discussion=discussion))
        main = dict(create, event_id=token("event", 8), kind="ak.strand.create",
                    scope_ref=dict(kind="realm", realm_id=realm), payload=dict(object=obj))
        request = dict(create_event=create, main_strand_event=main)
        check = validator("principal-operations", "#/$defs/sidecar_ensure_request_body")
        check.validate(request)
        for key in request:
            self.assertFalse(check.is_valid({k: v for k, v in request.items() if k != key}))
        self.assertFalse(check.is_valid(dict(request, join_event=create)))
        self.assertFalse(check.is_valid(dict(request, main_strand_event=create)))
        for track in ({}, dict(primary=True, enabled=False), dict(primary=True, metadata={})):
            obj["tracks"]["discussion"] = track
            self.assertFalse(check.is_valid(request))

    def test_local_request_distinguishes_native_and_anchored(self):
        check = validator("message-authoring", "#/$defs/message_authoring_intent")
        content = dict(kind="plaintext", content=dict(kind="ak.content.text", body="hello"))
        intent = dict(strand_id=token("strand"), track_name="discussion", content=content)
        check.validate(intent)
        digest = "sha256:" + "a" * 64
        bound = dict(intent, participant_authority_digest=digest, audience_revision="0")
        check.validate(bound)
        for field in ("participant_authority_digest", "audience_revision"):
            self.assertFalse(check.is_valid({k: v for k, v in bound.items() if k != field}))
        for value in (None, 1, "01", str(2 ** 64)):
            self.assertFalse(check.is_valid(dict(bound, audience_revision=value)))
        context = dict(source_hlc="000000000000-0000-00000000", client_order_key="request",
                       addressed_agent_ids=["ak:did_core:web:agent.example"])
        binding = dict(schema="ak.schema.sidecar_event_exchange_binding.v1", role="request",
                       exchange_id="a" * 22, request_context=context)
        request = dict(intent, sidecar_exchange_binding=binding)
        check.validate(request)
        context["source_event_id"] = token("event")
        self.assertFalse(check.is_valid(request))
        context["source_track_ref"] = dict(realm_id=token("realm", 2), strand_id=token("strand", 2),
                                           track_name="discussion")
        check.validate(request)
        context["source_checkpoint_anchor_id"] = context.pop("source_event_id")
        self.assertFalse(check.is_valid(request))
        context["source_event_id"] = context.pop("source_checkpoint_anchor_id")
        ref = dict(request_event_id=token("event"))
        check.validate(dict(intent, sidecar_exchange_ref=ref))
        self.assertFalse(check.is_valid(dict(request, sidecar_exchange_ref=ref)))
        self.assertFalse(check.is_valid(dict(intent, sidecar_exchange_ref=ref, reply_to_id=token("message"))))
        content["metadata"] = dict(sidecar_exchange_binding=binding)
        self.assertFalse(check.is_valid(request))

    def test_private_control_selects_real_strand(self):
        check = validator("exact-current-state-read", "#/$defs/sidecar_exact_selector")
        selector = dict(kind="sidecar_exchange_controls", strand_id=token("strand"))
        check.validate(selector)
        source = dict(kind="strand", strand_id=token("strand", 2))
        self.assertFalse(check.is_valid(dict(selector, source_context_ref=source)))
        self.assertFalse(check.is_valid(dict(kind=selector["kind"], source_context_ref=source)))
        solo = validator("event-payload", "#/$defs/sidecar_solo_begin_payload")
        solo.validate(dict(expected_audience_revision="1"))
        self.assertFalse(solo.is_valid(dict(expected_audience_revision="1", desired_agents=[])))

    def test_ghost_lookup_discloses_status_only_on_hit(self):
        check = validator("applet-edge-operations", "#/$defs/applet_ghost_lookup_response_body")
        ref = dict(protocol="chat", instance_id="west", external_id="user")
        actor = dict(kind="ghost", realm_ghost_id=dict(realm_id=token("realm"), ghost_id=token("ghost")))
        hit = dict(exists=True, actor_id=actor, external_ref=ref)
        check.validate(dict(exists=False))
        self.assertFalse(check.is_valid(hit))
        for status in ("active", "paused", "retired"):
            check.validate(dict(hit, status=status))
            self.assertFalse(check.is_valid(dict(exists=False, status=status)))

    def test_channel_bindings_are_closed_tuples(self):
        check = validator("grant-constraint", "#/properties/allowed_channel_bindings")
        row = dict(protocol="chat", instance_id="west", location_id="news", strand_id=token("strand"))
        check.validate([row])
        for key in row:
            self.assertFalse(check.is_valid([{k: v for k, v in row.items() if k != key}]))
        self.assertFalse(check.is_valid([row, row]))

    def test_display_name_is_already_prepared(self):
        check = validator("string-profiles", "#/$defs/display_text_256")
        check.validate("é" * 256)
        for invalid in ("e\u0301", " ", "a\n", "a\u2028b", "a" * 257):
            self.assertFalse(check.is_valid(invalid))

    def test_admission_and_business_are_separate(self):
        hints = validator("account-subscribe-frame", "#/properties/sidecar_admissions")
        row = dict(realm_id=token("realm", 2), source_realm_id=token("realm"),
                   admission_generation="1", audience_event_id=token("event"))
        hints.validate([row])
        for k in row:
            self.assertFalse(hints.is_valid([{name: value for name, value in row.items() if name != k}]))
        self.assertFalse(hints.is_valid([{**row, **self.fields}]))

    def test_author_signed_sidecar_branches(self):
        check = validator("event-envelope")
        now = "2026-11-09T00:00:01.000Z"
        proof = dict(verification_method="did:web:origin.example#key",
                     created_at=now, signature="A" * 86)
        content = dict(kind="ak.content.text", body="test")
        control = dict(schema="ak.schema.sidecar_exchange_control.v1", action="close",
                       exchange_id="b" * 22, request_event_id=token("event", 8),
                       basis_event_ids=[token("event", 8)], response_event_ids=[])
        for kind, payload in [
            ("ak.message.create", dict(content=content, strand_id=token("strand"), track_name="discussion")),
            ("ak.message.revise", dict(content=content, message_id=token("message"),
                                       creation_context=dict(strand_id=token("strand"),
                                                             created_by=self.endpoint["actor_id"], created_at=now))),
            ("ak.sidecar.exchange.control", dict(plaintext_control=control,
             strand_id=token("strand"))),
        ]:
            event = dict(event_id=token("event"), kind=kind, actor_id=self.endpoint["actor_id"],
                         scope_ref=self.scope, created_at=now, producer_proof=proof,
                         payload={**payload, **self.fields})
            check.validate(event)
            for key in self.fields:
                bad = event["payload"].copy()
                del bad[key]
                self.assertFalse(check.is_valid({**event, "payload": bad}))
            if kind == "ak.message.create":
                realm = {**event, "scope_ref": dict(kind="realm", realm_id=token("realm"))}
                regular = dict(payload)
                check.validate({**realm, "payload": regular})
                self.assertFalse(check.is_valid({**realm, "payload": dict(content=content)}))

    def test_projection_closed_and_call_never_uses_recovery(self):
        request = validator("mls-roster-authority", "#/$defs/mls_removal_targets_read_request_body")
        response = validator("mls-roster-authority", "#/$defs/mls_removal_targets_read_response_body")
        req = dict(effective_scope=self.scope, genesis_event_id=token("event"),
                   current_mls_commit_event_id=token("event", 2), caller_actor_id=self.endpoint["actor_id"],
                   endpoint=self.endpoint["endpoint"], authorization_event_id=self.endpoint["authorization_event_id"])
        request.validate(req)
        recovery = dict(recovery_authorization_event_id=req["authorization_event_id"])
        request.validate({**req, **recovery})
        call = {**req, "effective_scope": dict(kind="call", parent_scope=self.scope, call_id=token("call"))}
        request.validate(call)
        self.assertFalse(request.is_valid({**call, **recovery}))
        data = dict(**req, epoch="7", public_tree_ref="ak:blob:sha256:" + "1" * 64, current_key_access_revision="3",
                    covered_key_access_revision="2", removal_leaf_indices=[1, 4],
                    governance_station_id=self.source["destination_service_id"], governance_generation="0")
        response.validate(data)
        self.assertFalse(response.is_valid({**data, "signature": self.source["signature"]}))
        for bad in ([1, 1], [-1], [2**32], ["2"]):
            self.assertFalse(response.is_valid({**data, "removal_leaf_indices": bad}))
        for key in ("superseded_endpoints", "predecessor_authorization_event_ids"):
            self.assertFalse(response.is_valid({**data, key: []}))
            self.assertNotIn(key, json.loads((ART / "schemas/content-encryption.schema.json").read_text(
                encoding="utf-8"))["$defs"]["recovery_source_attestation"]["properties"])

    def test_frozen_plaintext_intent_cannot_follow_aba_or_permission_loss(self):
        def eligible(intent, state, allowed):
            return (allowed and state["encryption_mode"] == "plaintext_allowed"
                    and not state["confirmation_pending"]
                    and all(intent[k] == state[k] for k in self.fields))

        original = dict(**self.fields, encryption_mode="plaintext_allowed", confirmation_pending=False)
        expanded = dict(original, audience_revision="18", participant_authority_digest="sha256:" + "b" * 64)
        restored = dict(original, audience_revision="19")
        self.assertTrue(eligible(self.fields, original, True))
        self.assertFalse(eligible(self.fields, expanded, True))
        self.assertFalse(eligible(self.fields, restored, True))
        self.assertFalse(eligible(self.fields, original, False))
        self.assertFalse(eligible(self.fields, dict(original, confirmation_pending=True), True))
        self.assertFalse(eligible(self.fields, dict(original, encryption_mode="mls_required"), True))

    def test_member_removal_proposal_contract(self):
        rules = json.loads((ART / "schemas/event-payload.schema.json").read_text(
            encoding="utf-8"))["$defs"]["mls_commit_payload"]["x-arkret-removal-only"]
        self.assertEqual(rules["remove_set"], "exact_nonempty_authorized_leaf_set")
        self.assertFalse(rules["applies_to_external_commit"])
        self.assertTrue(rules["update_path_required"])
        self.assertFalse(rules["additional_proposals"])
        self.assertFalse(rules["duplicate_remove"])
        self.assertEqual(rules["replace_extension"], "0xF1C0")
        self.assertTrue(rules["preserve_other_extensions_in_order"])
        self.assertEqual(rules["group_context_extensions_count"], 1)
