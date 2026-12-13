"""Wire and decision regressions. Native MLS operations remain implementation tests."""
import json
import unittest

from tools.artifact_lint.core import schema_validator
from tools.realm_actor_contract import ART, token


def validator(name, path=""):
    return schema_validator(ART / "schemas" / (name + ".schema.json"), path)


class AudienceContractTest(unittest.TestCase):
    def setUp(self):
        self.source = json.loads((ART / "fixtures/content-history-fixture.json").read_text(
            encoding="utf-8"))["scope_retirement"]["authorization"]
        self.endpoint = self.source["replacement"]
        self.fields = dict(participant_authority_digest="sha256:" + "a" * 64, audience_revision="17")
        self.scope = dict(kind="sidecar", sidecar_id=token("sidecar"))

    def test_admission_and_business_are_separate(self):
        hints = validator("account-subscribe-frame", "#/properties/sidecar_admissions")
        row = dict(sidecar_id=token("sidecar"), source_realm_id=token("realm"),
                   admission_generation="1", audience_event_ref=token("event"))
        hints.validate([row])
        for k in row:
            self.assertFalse(hints.is_valid([{name: value for name, value in row.items() if name != k}]))
        self.assertFalse(hints.is_valid([{**row, **self.fields}]))

    def test_author_signed_sidecar_branches(self):
        check = validator("event-envelope")
        now = "2026-11-09T00:00:01.000Z"
        proof = dict(kind="detached_jws", verification_method="did:web:origin.example#key",
                     event_digest="sha256:" + "1" * 64, created_at=now, jws="YQ..Yg")
        content = dict(kind="ak.content.text", body="test")
        control = dict(schema="ak.schema.sidecar_exchange_control.v1", action="close",
                       exchange_id="b" * 22, request_event_id=token("event", 8),
                       basis_event_ids=[token("event", 8)], response_event_ids=[])
        for kind, payload in [
            ("ak.message.create", dict(content=content)),
            ("ak.message.revise", dict(content=content, message_id=token("message"))),
            ("ak.sidecar.exchange.control", dict(plaintext_control=control,
             source_context_ref=dict(kind="strand", strand_id=token("strand")))),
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
                regular = dict(**payload, strand_id=token("strand"), track_name="discussion")
                check.validate({**realm, "payload": regular})
                self.assertFalse(check.is_valid({**realm, "payload": {**regular, **self.fields}}))

    def test_projection_closed_and_call_never_uses_recovery(self):
        request = validator("mls-roster-authority", "#/$defs/mls_removal_targets_read_request_body")
        response = validator("mls-roster-authority", "#/$defs/mls_removal_targets_read_response_body")
        req = dict(effective_scope=self.scope, genesis_event_ref=token("event"),
                   current_mls_commit_event_ref=token("event", 2), caller_actor_id=self.endpoint["actor_id"],
                   endpoint=self.endpoint["endpoint"], authorization_event_ref=self.endpoint["authorization_event_ref"])
        request.validate(req)
        recovery = dict(recovery_authorization_event_ref=req["authorization_event_ref"])
        request.validate({**req, **recovery})
        call = {**req, "effective_scope": dict(kind="call", parent_scope=self.scope, call_id=token("call"))}
        request.validate(call)
        self.assertFalse(request.is_valid({**call, **recovery}))
        data = dict(**req, epoch="7", public_tree_ref="ak:blob:sha256:" + "1" * 64, current_key_access_revision="3",
                    covered_key_access_revision="2", removal_leaf_indices=[1, 4],
                    governance_station_id=self.source["destination_service_id"], governance_generation="0",
                    issued_at=self.source["attested_at"], expires_at="2026-11-09T00:00:45.000Z",
                    signature=self.source["signature"])
        response.validate(data)
        for bad in ([1, 1], [-1], [2**32], ["2"]):
            self.assertFalse(response.is_valid({**data, "removal_leaf_indices": bad}))
        for key in ("superseded_endpoints", "predecessor_authorization_event_refs"):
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
