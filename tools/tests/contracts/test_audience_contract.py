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
        self.scope = dict(kind="realm", realm_id=token("realm", 2))

    def test_creation_is_atomic_and_resume_is_distinct(self):
        from jsonschema import Draft202012Validator
        schema = json.loads((ART / "schemas/principal-operations.schema.json").read_bytes())
        ensure = schema["$defs"]["sidecar_ensure_request_body"]
        branch = Draft202012Validator({"oneOf": ensure["oneOf"]})
        creation = dict(create_event={}, main_strand_event={}, mls_genesis_submission={})
        branch.validate(creation)
        for key in creation:
            self.assertFalse(branch.is_valid({k: v for k, v in creation.items() if k != key}))
        resume = dict(realm_id=token("realm"), context_attach_event={})
        branch.validate(resume)
        self.assertFalse(branch.is_valid({**resume, **creation}))
        self.assertEqual(set(ensure["properties"]["mls_genesis_submission"]["required"]),
                         {"event", "mls_group_state_material"})

    def test_exchange_requires_encrypted_control(self):
        check = validator("event-payload", "#/$defs/sidecar_exchange_control_payload")
        cases = json.loads((ART / "fixtures/event-acceptance-fixture.json").read_bytes())["event_cases"]
        payload = next(row["input"]["payload"] for row in cases if row["input"]["kind"] == "ak.sidecar.exchange.control")
        check.validate(payload)
        self.assertEqual(set(payload), {"strand_id", "encrypted_payload"})
        for key in payload:
            self.assertFalse(check.is_valid({k: v for k, v in payload.items() if k != key}))
        self.assertFalse(check.is_valid(dict(payload, control={})))

    def test_local_request_distinguishes_native_and_anchored(self):
        check = validator("message-authoring", "#/$defs/message_authoring_intent")
        content = dict(kind="plaintext", content=dict(kind="ak.content.text", body="hello"))
        intent = dict(strand_id=token("strand"), track_name="discussion", content=content)
        check.validate(intent)
        context = dict(source_hlc="000000000000-0000-00000000", client_order_key="request",
                       addressed_agent_ids=["ak:did_core:web:agent.example"])
        binding = dict(schema="ak.schema.sidecar_event_exchange_binding.v1", role="request",
                       exchange_handle="a" * 22, request_context=context)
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
        selector = dict(kind="sidecar_exchange_controls", realm_id=token("realm"),
                        strand_id=token("strand"), control_event_id=token("event"))
        for key in selector:
            self.assertFalse(check.is_valid({k: v for k, v in selector.items() if k != key}))
        check.validate(selector)
        source = dict(kind="strand", strand_id=token("strand", 2))
        self.assertFalse(check.is_valid(dict(selector, source_context_ref=source)))
        self.assertFalse(check.is_valid(dict(kind=selector["kind"], source_context_ref=source)))

    def test_ghost_lookup_discloses_status_only_on_hit(self):
        check = validator("applet-edge-operations", "#/$defs/applet_ghost_lookup_response_body")
        ref = dict(protocol="chat", external_instance_id="west", external_id="user")
        actor = dict(kind="ghost", realm_ghost_id=dict(realm_id=token("realm"), ghost_id=token("ghost")))
        hit = dict(exists=True, actor_id=actor, external_ref=ref)
        check.validate(dict(exists=False))
        self.assertFalse(check.is_valid(hit))
        for status in ("active", "paused", "retired"):
            check.validate(dict(hit, status=status))
            self.assertFalse(check.is_valid(dict(exists=False, status=status)))

    def test_channel_bindings_are_closed_tuples(self):
        check = validator("grant-constraint", "#/properties/allowed_channel_bindings")
        row = dict(protocol="chat", external_instance_id="west", external_location_id="news", strand_id=token("strand"))
        check.validate([row])
        for key in row:
            self.assertFalse(check.is_valid([{k: v for k, v in row.items() if k != key}]))
        self.assertFalse(check.is_valid([row, row]))

    def test_display_name_is_already_prepared(self):
        check = validator("string-profiles", "#/$defs/display_text_256")
        check.validate("é" * 256)
        for invalid in ("e\u0301", " ", "a\n", "a\u2028b", "a" * 257):
            self.assertFalse(check.is_valid(invalid))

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
        data = dict(**req, epoch="7", public_tree_ref="ak:blob:ARERERERERERERERERERERERERERERERERERERERERER", current_key_access_revision="3",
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
