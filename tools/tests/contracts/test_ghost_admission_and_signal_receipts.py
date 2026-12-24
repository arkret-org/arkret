"""Execute the published Ghost and Signal reference vectors against the wire schemas."""

import copy
import json
import unittest

from tools.artifact_lint.core import schema_validator
from tools.generators.lib.realm_actor_contract import ART, committed, digest, verify


CREATE = "ak.realm.ghost.create"
AUDIT = "ak.realm.ghost.audit"
MATERIAL = "realm-actor-material"


def load(path):
    return json.loads((ART / path).read_text(encoding="utf-8"))


def validator(schema, definition=None):
    path = ART / "schemas" / f"{schema}.schema.json"
    return schema_validator(path, f"#/$defs/{definition}" if definition else "#")


def create_decision(input_, action, rule):
    grant = input_["grant"]
    registration = input_["registration"]
    if input_["issuer_action"] != rule["issuer_action"]:
        return "grant_exceeds_issuer_authority"
    if registration["profile"] != rule["required_claimed_profile"]:
        return "grant_exceeds_issuer_authority"
    if not registration["active"]:
        return "applet_revoked"
    if not input_["installation_matches"]:
        return "applet_registration_unauthorized"
    constraint = grant["constraint"]
    if (
        grant["action"] not in registration["requested_actions"]
        or grant["action"] != action["action"]
        or any(field not in constraint for field in action["required_constraints"])
    ):
        return "capability_denied"
    external = input_["payload"]["external_ref"]
    namespace = constraint["ghost_external_namespace"]
    if (
        not input_["grant_current"]
        or not input_["producer_proof_valid"]
        or grant["subject"] != registration["service"]
        or input_["producer"] != registration["service"]
        or constraint["executed_by"] != registration["service"]
        or constraint["applet_id"] != registration["applet_id"]
        or input_["payload"]["applet_id"] != registration["applet_id"]
        or input_["payload"]["authorization_ref"] != grant["grant_id"]
        or constraint["registration_epoch"] != registration["epoch"]
        or input_["scope"] != {"kind": "realm_control", "realm_id": grant["realm_id"]}
        or any(namespace[field] != external[field] for field in namespace)
    ):
        return "capability_denied"
    if input_["approval_required"] and (
        input_["ingress"] != "self" or input_["approved_event_id"] != input_["event_id"]
    ):
        return "approval_required"
    if input_["existing_event_id"] == input_["event_id"]:
        return "replay"
    if input_["existing_event_id"] is not None:
        return "duplicate_conflict"
    if not input_["quota_available"]:
        return "quota_exceeded"
    return "accept"


def audit_decision(request, context):
    target = request["realm_ghost_id"]
    if (
        context["requester"]["kind"] != "account"
        or context["requester"]["account_id"]["station_id"] != context["authenticated_source"]
        or context["grant_action"] != AUDIT
        or context["grant_resource"] != {"kind": "realm_ghost", "realm_ghost_id": target}
        or context["observed_revoke"]
        or not context["session_current"]
        or not context["governor_current"]
    ):
        return "not_found"
    if request["material_kind"] == "current":
        if request["selectors"][0]["realm_ghost_id"] != target:
            return "not_found"
    elif context["event_ghost_id"] != target:
        return "not_found"
    if not context["source_complete"]:
        return "unavailable"
    return "accept"


def with_replacements(base, changes):
    value = copy.deepcopy(base)
    for path, member in changes.items():
        *parents, key = path.split(".")
        obj = value
        for part in parents:
            obj = obj[part]
        obj[key] = member
    return value


class GhostAdmissionAndAuditVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = load("fixtures/lightweight-ghost-admission-audit-fixture.json")

    def test_exact_installation_grant_and_event_admission(self):
        registry = load("registry/capability-action-registry.json")
        actions = {row["action"]: row for row in registry["actions"]}
        profile = load("profiles/conformance-profiles.json")["profile_requirements"]["ak.profile.applet_bridge.v1"]
        rule, = profile["event_grant_authority_rules"]
        self.assertEqual(rule["grantable_action"], CREATE)
        self.assertFalse(rule["issuer_owner_authority_allowed"])
        self.assertNotIn("ak.applet.ghost.provision", actions)
        self.assertNotIn(CREATE, actions["ak.realm.owner"]["grant_authority_actions"])
        self.assertEqual(actions[CREATE]["target_event_kinds"], [CREATE])
        self.assertEqual(actions[AUDIT]["target_event_kinds"], [])
        baseline = self.fixture["create_input"]
        validator("realm-ghost", "realm_ghost_create_payload").validate(baseline["payload"])
        validator("grant-constraint").validate(baseline["grant"]["constraint"])
        for case in self.fixture["create_cases"]:
            with self.subTest(case=case["name"]):
                candidate = with_replacements(baseline, case["changes"])
                self.assertEqual(create_decision(candidate, actions[CREATE], rule), case["decision"])
        transaction = validator("applet-edge-operations", "applet_transaction_response_body")
        response = self.fixture["transaction_response"]
        transaction.validate(response)
        actual, = response["committed_event_refs"]
        self.assertEqual(actual["event_id"], baseline["event_id"])
        self.assertEqual(actual["stream_ref"], baseline["scope"])
        self.assertEqual(actual["stream_position"], 0)

    def test_audit_resource_and_carriers_are_closed(self):
        resource = validator("resource-selector")
        request = validator(MATERIAL, "realm_actor_material_request_body")
        peer = validator(MATERIAL, "peer_realm_actor_material_request_body")
        baseline = self.fixture["audit_context"]
        resource.validate(baseline["grant_resource"])
        self.assertFalse(resource.is_valid({"kind": "realm_ghost", "realm_ghost_id": baseline["event_ghost_id"]["ghost_id"]}))
        self.assertFalse(resource.is_valid({**baseline["grant_resource"], "match_kind": "realm_wide"}))
        for case in self.fixture["audit_cases"]:
            with self.subTest(case=case["name"]):
                inner = self.fixture["audit_requests"][case["material_kind"]]
                request.validate(inner)
                context = with_replacements(baseline, case["changes"])
                if case["transport"] == "peer":
                    peer.validate({"requester_account_id": baseline["requester"]["account_id"], "request": inner})
                self.assertEqual(audit_decision(inner, context), case["decision"])
        current = self.fixture["audit_requests"]["current"]
        self.assertFalse(request.is_valid({**current, "selectors": []}))
        self.assertFalse(request.is_valid({**current, "selectors": current["selectors"] * 2}))
        self.assertFalse(request.is_valid({**current, "material_kind": "request_status"}))

    def test_create_wire_and_management_approval_target_use_the_same_event(self):
        envelope = validator("event-envelope")
        review = validator("approval-signature", "approval_context")
        request = self.fixture["management_approval"]
        event = request["target"]["event"]
        envelope.validate(event)
        context = {"context_kind": "management", "management_operation": "map_ghost",
                   "expected_commit_id": committed()["commit_id"], "effective_scope": request["effective_scope"],
                   "issued_at": "2026-12-16T00:00:00.000Z", "expires_at": "2026-12-16T01:00:00.000Z"}
        review.validate(context)
        self.assertFalse(review.is_valid(request))
        for invalid in (
            {**event, "actor_id": self.fixture["audit_context"]["requester"]},
            {**event, "scope_ref": request["effective_scope"]},
            {**event, "executed_by": event["actor_id"]},
            {key: value for key, value in event.items() if key != "authorization_ref"},
        ):
            self.assertFalse(envelope.is_valid(invalid))
        for kind in ("ak.realm.actor.create", "ak.realm.ghost.status.set"):
            invalid = {**request, "target": {"kind": "event", "event": {**event, "kind": kind}}}
            self.assertFalse(envelope.is_valid(invalid["target"]["event"]))

    def test_current_source_is_bound_to_the_signed_material(self):
        response = self.fixture["signed_current"]
        host = {key: value for key, value in response.items() if key != "signature"}
        signed = validator(MATERIAL, "realm_actor_material_response_body")
        signed.validate(response)
        validator(MATERIAL, "realm_actor_material_signature_input").validate(host)
        entry, = host["material"]["entries"]
        self.assertEqual(entry["source_ref"], committed(4, position=1))
        self.assertEqual(entry["current_state"]["revision"]["commit_id"], entry["source_ref"]["commit_id"])
        self.assertNotIn("source_stream_ref", entry["current_state"])
        self.assertEqual(entry["source_ref"]["stream_ref"], host["control_stream_head"]["stream_ref"])
        self.assertNotEqual(entry["source_ref"], self.fixture["transaction_response"]["committed_event_refs"][0])
        self.assertEqual(host["request_digest"], digest(self.fixture["audit_requests"]["current"]))
        context = "ak.realm_actor_material_signature.v1"
        key = bytes.fromhex(self.fixture["governor_public_key_hex"])
        self.assertTrue(verify(context, host, response["signature"], key))
        entry["source_ref"] = committed()
        self.assertFalse(verify(context, host, response["signature"], key))
        del entry["source_ref"]
        self.assertFalse(signed.is_valid(response))


class SignalBatchResultVectors(unittest.TestCase):
    def test_results_match_input_order_and_shape(self):
        fixture = load("fixtures/signal-batch-results-fixture.json")
        validator("service-operation-dtos", "SignalBatchSubmitRequestBody").validate(fixture["request"])
        schema = validator("service-operation-dtos", "SignalBatchSubmitResponseBody")
        inputs = [
            (item["scope_ref"], digest({k: v for k, v in item.items() if k != "proof"}))
            for item in fixture["request"]["signals"]
        ]
        for case in fixture["cases"]:
            with self.subTest(case=case["name"]):
                response = case["response"]
                schema_valid = schema.is_valid(response)
                self.assertEqual(schema_valid, case["schema_valid"])
                if schema_valid:
                    actual = [(item["scope_ref"], item["envelope_digest"]) for item in response["outcomes"]]
                    self.assertEqual(actual == inputs, case["binding_valid"])
        mixed = fixture["cases"][0]["response"]["outcomes"]
        self.assertEqual([item["accepted"] for item in mixed], [True, False, True])

    def test_outer_failure_and_opaque_peer_results(self):
        fixture = load("fixtures/signal-batch-results-fixture.json")
        ops = {row["operation_id"]: row["http_binding"]["responses"]
               for row in load("registry/operation-registry.json")["operations"]}
        submit = ops["ak.self.signal.command.send.v1"]
        relay = ops["ak.peer.signal.command.relay.v1"]
        for case in fixture["admission_vectors"]:
            self.assertIn(str(case["status"]), submit)
            self.assertEqual(case["dispatches"], 0)
        for case in fixture["relay_vectors"]:
            self.assertEqual((case["status"], case["body_bytes"]), (204, 0))
            self.assertNotIn("content", relay[str(case["status"])])
        self.assertNotIn("200", relay)
        denied = next(row for row in fixture["cases"] if row["name"] == "all_rejected_with_opaque_scopes")
        self.assertEqual({(item["accepted"], item["error_code"], item.get("reason_code"))
                          for item in denied["response"]["outcomes"]}, {(False, "capability_denied", None)})
