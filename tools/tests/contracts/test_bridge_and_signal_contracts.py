from __future__ import annotations

import sys
import unittest


# --- Suite section: test_ghost_admission_and_signal_receipts ---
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
        if request["selector"]["realm_ghost_id"] != target:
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
        self.assertFalse(request.is_valid({**current, "selector": [current["selector"]]}))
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
        entry = host["material"]["entry"]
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

    def test_batch_gate_before_ordered_item_dispatch(self):
        from copy import deepcopy
        fixture = load("fixtures/signal-batch-results-fixture.json")
        request = fixture["request"]
        closed = validator("service-operation-dtos", "SignalBatchSubmitRequestBody")
        response = validator("service-operation-dtos", "SignalBatchSubmitResponseBody")
        pairs = {
            "hidden": ("capability_denied", "signal_class_denied"),
            "signature": ("signature_invalid", "proof_invalid"),
            "ttl": ("invalid_request", "signal_ttl_out_of_range"),
            "expired": ("invalid_request", "param_invalid"),
            "plaintext": ("failed_precondition", "signal_plaintext_forbidden"),
            "stale": ("failed_precondition", "mls_governance_binding_stale"),
            "throttled": ("rate_limited", "signal_scope_rate_limited"),
            "bus_unavailable": ("temporarily_unavailable", "signal_delivery_unavailable"),
        }
        self.assertEqual(pairs, {v["condition"]: (v["error_code"], v["reason_code"]) for v in fixture["item_results"]})
        sent = []

        def submit(batch, gates, *, rail=True):
            if not closed.is_valid(batch):
                return 422, None
            if not rail:
                return 503, None
            outcomes = []
            for index, env in enumerate(batch["signals"]):
                hint = next((reason for reason in pairs if reason in gates[index]), None)
                if env["sender_actor_id"]["kind"] == "realm":
                    hint = "hidden"
                item = dict(accepted=hint is None, scope_ref=env["scope_ref"],
                            envelope_digest=digest({k: v for k, v in env.items() if k != "proof"}))
                if hint:
                    item["error_code"], item["reason_code"] = pairs[hint]
                else:
                    sent.append(index)
                outcomes.append(item)
            result = dict(outcomes=outcomes, server_received_at=fixture["cases"][0]["response"]["server_received_at"])
            response.validate(result)
            return 200, result

        for mutation in ("encrypted_payload", "plaintext", "sender_endpoint"):
            bad = deepcopy(request)
            last = bad["signals"][-1]
            if mutation == "plaintext":
                last[mutation] = {}
            else:
                del last[mutation]
            self.assertEqual(submit(bad, []), (422, None))
        self.assertEqual(submit(request, [], rail=False), (503, None))
        self.assertEqual(sent, [])
        for hint, pair in pairs.items():
            status, result = submit(request, [{hint}] * 3)
            self.assertEqual(status, 200)
            item = result["outcomes"][0]
            self.assertEqual((item["error_code"], item["reason_code"]), pair)
            for change in (dict(reason_code="unknown"), dict(error_code="param_invalid"), dict(reason_code=None)):
                self.assertFalse(response.is_valid(dict(result, outcomes=[dict(item, **change)])))
            del item["reason_code"]
            self.assertFalse(response.is_valid(result))
        self.assertEqual(sent, [])
        status, result = submit(request, [{"hidden", "plaintext", "stale"}, set(), {"signature", "ttl"}])
        self.assertEqual((status, sent), (200, [1]))
        self.assertEqual([v.get("reason_code") for v in result["outcomes"]], ["signal_class_denied", None, "proof_invalid"])

    def test_outer_failure_and_opaque_peer_results(self):
        fixture = load("fixtures/signal-batch-results-fixture.json")
        ops = {row["operation"]: row["http_binding"]["responses"]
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
                          for item in denied["response"]["outcomes"]}, {(False, "capability_denied", "signal_class_denied")})


# --- Suite section: test_lightweight_ghost_execution ---
"""Check attribution, gateway roster membership and terminal ghost states."""
import json
import sys
import unittest
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/fixtures"


def observe(case, given):
    leaves = given["leaves"]
    if leaves != ["gateway"]:
        raise ValueError("only the gateway may have an MLS leaf")
    if "message_attribution" in case:
        attribution = case["message_attribution"]
        actor = attribution["actor_id"]
        gateway = attribution["executed_by"]
        if "creation_input" in case:
            if case["creation_input"] != "lightweight-ghost-admission-audit-fixture.json#/create_input":
                raise ValueError("unregistered creation source")
            creation = json.loads((FIXTURES / "lightweight-ghost-admission-audit-fixture.json").read_bytes())["create_input"]
            event = creation["event_id"]
            external = creation["payload"]["external_ref"]
            query = case["user_query"]
            if (query["applet_id"] != creation["payload"]["applet_id"] or query["applet_id"] != attribution["applet_id"]
                    or query["realm_id"] != creation["scope"]["realm_id"]
                    or case["event_kinds"] != ["ak.realm.ghost.create", "ak.message.create"]
                    or case["mls_epoch_advanced"]):
                raise ValueError("invalid creation binding")
            ref = {"protocol": external["protocol"], "external_instance_id": external["external_instance_id"],
                   "external_id": external["external_user_id"]}
            if any(query[key] != value for key, value in ref.items()):
                raise ValueError("lookup tuple mismatch")
            result = {"actor_id_kind": actor["kind"], "executed_by_kind": gateway["kind"],
                      "lookup_response": {"exists": True, "actor_id": actor, "external_ref": ref}}
        else:
            event = case["create_event_id"]
            if case["ghost_status"] != "active":
                return {"decision": "reject", "commits": 0}
            result = {"commits": 1, "mls_epoch_advanced": False}
        if (actor["realm_ghost_id"]["ghost_id"] != event.replace("ak:event:", "ak:ghost:")
                or actor["realm_ghost_id"]["realm_id"] != gateway["realm_actor_id"]["realm_id"]):
            raise ValueError("incorrect ghost attribution")
        return dict(result, decision="accept", gateway_leaves=leaves.count("gateway"),
                    ghost_leaves=leaves.count("ghost"), producer_device_id=given["gateway_device_id"])
    if "remove" in case:
        remaining = [leaf for leaf in leaves if leaf != case["remove"]]
        return {"gateway_leaves_removed": leaves.count("gateway") - remaining.count("gateway"),
                "ghost_leaves_removed": leaves.count("ghost") - remaining.count("ghost"),
                "mls_epoch_advanced": leaves != remaining,
                "historical_attribution_preserved": len(set(case["history"])) == 2}
    if "mapping_key" in case:
        same = case["replacement"]["same_external_user"] and case["mapping_key"] == [
            "realm_id", "protocol", "external_instance_id", "external_user_id"]
        return {"ghost_id_preserved": same, "ban_status_inherited": same and case["previous"]["ghost_status"] == "paused",
                "old_gateway_authority_inherited": case["previous"]["applet"] == case["replacement"]["applet"]}
    if "current_status" in case:
        allowed = case["current_status"] != "retired" and case["requested_status"] == "active"
    else:
        allowed = case["ghost_status"] == "active" and case["event_kind"] == "ak.message.create"
    return {"decision": "accept" if allowed else "reject", "commits": int(allowed)}


def results():
    doc = json.loads((FIXTURES / "bridge-lightweight-ghost-fixture.json").read_bytes())
    rows = []
    for case in doc["cases"]:
        actual = observe(case, doc["given"])
        if actual != case["expected"]:
            raise ValueError(f"{case['case_id']}: {actual}")
        rows.append({"case_id": case["case_id"], "assertions": 1})
    return rows


class GhostTests(unittest.TestCase):
    def test_attribution(self):
        self.assertEqual(len(results()), 6)


# --- Suite section: test_push_target_boundary ---
"""Mutation checks for push context binding and retired Describe fields."""

import copy
import hashlib
import json
import unittest
from unittest.mock import patch

from tools.artifact_lint import identity_and_authz as gate


class PushTargetBoundaryTest(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads(gate.PUSH_TARGET_BOUNDARY_FIXTURE.read_text(encoding="utf-8"))
        self.outcome = json.loads(gate.PUSH_NOTIFY_OUTCOME_FIXTURE.read_text(encoding="utf-8"))
        self.describe = json.loads(gate.DESCRIBE.read_text(encoding="utf-8"))

    def run_gate(self, fixture=None, describe=None):
        original = gate.load_json

        def load(lint, path):
            if path == gate.PUSH_TARGET_BOUNDARY_FIXTURE:
                return self.fixture if fixture is None else fixture
            if path == gate.PUSH_NOTIFY_OUTCOME_FIXTURE:
                return self.outcome
            if path == gate.DESCRIBE:
                return self.describe if describe is None else describe
            return original(lint, path)

        lint = gate.Lint()
        with patch.object(gate, "load_json", side_effect=load):
            gate.check_push_target_boundary(lint)
        return lint.errors

    def test_signed_registration_intent_matches_sdk_vector(self):
        from tools.artifact_lint.fixtures import ARTIFACTS

        schema = json.loads((ARTIFACTS / "schemas/push-operations.schema.json").read_text(encoding="utf-8"))
        request = schema["$defs"]["push_register_device_request_body"]
        intent = {
            "request_id": "ak:request:01964137-0000-7000-8000-000000000001",
            "push_gateway_url": "https://push.example",
            "push_key": "provider-token",
        }
        self.assertFalse(request["additionalProperties"])
        self.assertEqual(set(request["required"]), set(intent) | {"event"})
        self.assertEqual(set(request["properties"]) - set(intent),
                         {"event", "platform", "app_id", "visible_notification_opted_in"})

        def digest(body):
            envelope = {"body": body, "operation": "ak.edge.push.device_registration.command.register.v1"}
            return hashlib.sha256(json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

        expected = "b9a168f5d9e5ebf8545e42c1c3630abd80e0beef181fa1a3797b9cbff7157739"
        self.assertEqual(digest(intent), expected)
        for mutation in [{"push_key": "new-token"}, {"visible_notification_opted_in": False},
                         {"display_name": "phone"}, {"device_id": "ak:device:01904100-0000-7000-8000-000000000001"}]:
            self.assertNotEqual(digest(intent | mutation), expected)

    def test_committed_material(self):
        self.assertEqual(self.run_gate(), [])

    def test_context_and_full_hmac_mutations_fail(self):
        for mutation in ("omit_station", "bare_principal", "omit_route", "add_realm", "short_tag", "wrong_secret", "wrong_canonical", "copy_target", "omit_case"):
            with self.subTest(mutation=mutation):
                data = copy.deepcopy(self.fixture)
                row = data["derivations"][0]
                if mutation == "omit_station":
                    del row["context"]["account_id"]["station_id"]
                elif mutation == "bare_principal":
                    row["context"]["account_id"] = row["context"]["account_id"]["principal_id"]
                elif mutation == "omit_route":
                    del row["context"]["push_route"]
                elif mutation == "add_realm":
                    row["context"]["realm_id"] = "realm"
                elif mutation == "short_tag":
                    row["expected_push_target_id"] = row["expected_push_target_id"][:-1]
                elif mutation == "wrong_secret":
                    row["test_secret_hex"] = "00" * 32
                elif mutation == "wrong_canonical":
                    row["expected_canonical_input"] += " "
                elif mutation == "copy_target":
                    data["derivations"][2]["expected_push_target_id"] = row["expected_push_target_id"]
                else:
                    data["derivations"].pop()
                self.assertTrue(self.run_gate(fixture=data))

    def test_device_routes_require_the_referenced_hmac_at_every_stage(self):
        routes = self.outcome["device_route_cases"]
        for row, other in (routes, routes[::-1]):
            for field in ("active_registration", "request", "first_response", "exact_retry_response"):
                with self.subTest(case=row["case_id"], field=field), patch.dict(
                    row[field], push_target_id=other[field]["push_target_id"]
                ):
                    self.assertIn(f"{field} does not match the derived HMAC target", str(self.run_gate()))
            with patch.dict(row, derivation=other["derivation"]):
                self.assertIn("incorrect device target derivation reference", str(self.run_gate()))
        with patch.dict(self.outcome, device_route_cases=routes[:1]):
            self.assertTrue(self.run_gate())

    def test_device_route_preserves_handle_and_retry_outcome(self):
        route, other = self.outcome["device_route_cases"]
        with patch.dict(route["request"]["devices"][0], push_registration_handle=other["active_registration"]["push_registration_handle"]):
            self.assertTrue(self.run_gate())
        with patch.dict(route["first_response"]["outcomes"][0], push_registration_handle=other["active_registration"]["push_registration_handle"]):
            self.assertTrue(self.run_gate())
        with patch.dict(other, idempotency_key=route["idempotency_key"]):
            self.assertTrue(self.run_gate())
        with patch.dict(route["first_response"]["outcomes"][0], gateway_status="duplicate"), patch.dict(
            route["exact_retry_response"]["outcomes"][0], gateway_status="duplicate"
        ):
            self.assertTrue(self.run_gate())
        with patch.dict(route["exact_retry_response"]["outcomes"][0], gateway_status="duplicate"):
            self.assertTrue(self.run_gate())
        with patch.dict(route, additional_takeovers=1):
            self.assertTrue(self.run_gate())

    def test_describe_cannot_restore_claims(self):
        for mutation in ("property", "gateway_required", "open"):
            with self.subTest(mutation=mutation):
                describe = copy.deepcopy(self.describe)
                if mutation == "property":
                    describe["properties"]["privacy_derivation"] = {}
                elif mutation == "gateway_required":
                    describe["allOf"].append({"then": {"required": ["privacy_derivation"]}})
                else:
                    describe["additionalProperties"] = True
                self.assertTrue(self.run_gate(describe=describe))

    def test_legacy_claims_are_rejected_for_both_roles(self):
        for row in self.fixture["schema_validation_cases"]:
            with self.subTest(name=row["name"]):
                validator = gate.schema_validator(gate.DESCRIBE, "#")
                errors = list(validator.iter_errors(row["instance"]))
                self.assertEqual(not errors, row["expect_valid"])
                if not row["expect_valid"]:
                    self.assertTrue(any(error.validator == "additionalProperties" and "privacy_derivation" in error.message for error in errors))


# --- Suite section: test_signal_endpoint_contract ---
"""Signal endpoint KDF, AEAD, authority-input and lifecycle regression tests."""

import copy
import hashlib
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from jsonschema import ValidationError

from tools.artifact_lint.core import Lint
from tools.artifact_lint.bindings import check_signal_endpoint_contract, derive, verify_fixture
from tools.generators.lib.content_history import jcs
from tools.generators.generate_signal_endpoint_fixture import build
from tools.generators.lib.signal_endpoint import (FIELDS, MAX_COUNTER, accept_nonce, nonce_scope, reserve_nonce,
                                   resume_nonce, sender_domain, verified_sender_domain)

ROOT = Path(__file__).resolve().parents[3]
ART = ROOT / "spec/v1/artifacts"


class SignalEndpointContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ART / "fixtures/arkret-private-kdf-fixture.json").read_text(encoding="utf-8"))
        cls.registry = json.loads((ART / "registry/exporter-label-registry.json").read_text(encoding="utf-8"))
        cls.kat = next(row for row in cls.fixture["cases"] if row["case_id"] == "signal_exporter_key_sha256_aes128gcm")
        cls.rows = {row["name"]: row for row in cls.fixture["signal_endpoint_contract"]["domains"]}

    def endpoint(self, name="human_phone"):
        return copy.deepcopy(self.rows[name]["verified_endpoint"])

    def test_frozen_kdf_and_aead_recomputed_with_independent_hkdf(self):
        verify_fixture(self.fixture)
        self.assertEqual(build(self.fixture), self.fixture)

    def test_same_actor_devices_keep_credential_identity_but_separate_signal_keys(self):
        phone, laptop = self.endpoint(), self.endpoint("human_laptop")
        self.assertEqual(jcs(phone["actor_id"]), jcs(laptop["actor_id"]))
        self.assertNotEqual(phone["endpoint"], laptop["endpoint"])
        self.assertNotEqual(self.rows["human_phone"]["signal_key_hex"], self.rows["human_laptop"]["signal_key_hex"])

    def test_each_endpoint_field_independently_separates_keys(self):
        cases = [("human_phone", "human_other_actor", "actor_id"),
                 ("human_phone", "human_other_station", "actor_id"),
                 ("human_phone", "human_reauthorized", "authorization_event_id"),
                 ("human_phone", "human_new_leaf_key", "signature_key_base64url"),
                 ("agent_old", "agent_new_key", "signature_key_base64url"),
                 ("agent_old", "agent_new_method", "endpoint"),
                 ("agent_old", "agent_reauthorized", "authorization_event_id")]
        for left, right, changed in cases:
            with self.subTest(case=right):
                a, b = self.endpoint(left), self.endpoint(right)
                self.assertEqual({key for key in FIELDS if a[key] != b[key]}, {changed})
                self.assertNotEqual(self.rows[left]["signal_key_hex"], self.rows[right]["signal_key_hex"])
        a, b = self.endpoint(), self.endpoint("human_other_station")
        self.assertEqual(a["actor_id"]["account_id"]["principal_id"], b["actor_id"]["account_id"]["principal_id"])

    def test_agent_endpoint_is_a_real_method_without_device(self):
        agent = self.endpoint("agent_old")
        self.assertEqual(set(agent["endpoint"]), {"kind", "verification_method"})
        self.assertEqual(verified_sender_domain(agent, agent), jcs(agent))
        agent["endpoint"]["device_id"] = self.endpoint()["endpoint"]["device_id"]
        with self.assertRaises(ValidationError):
            sender_domain(agent)

    def test_closed_schema_rejects_missing_extra_null_and_bad_key(self):
        for field in FIELDS:
            for value in ("missing", None):
                domain = self.endpoint()
                if value == "missing":
                    del domain[field]
                else:
                    domain[field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValidationError):
                    sender_domain(domain)
        for field in ("leaf_index", "payload_sequence", "authority_commit_id", "sender_endpoint"):
            domain = self.endpoint()
            domain[field] = 0
            with self.subTest(field=field), self.assertRaises(ValidationError):
                sender_domain(domain)
        domain = self.endpoint()
        domain["signature_key_base64url"] = "A" * 42 + "B"
        with self.assertRaises(ValidationError):
            sender_domain(domain)

    def test_legacy_actor_only_bare_device_and_wrapped_contexts_rejected(self):
        endpoint = self.endpoint()
        for candidate in (endpoint["actor_id"], endpoint["endpoint"]["device_id"],
                          jcs(endpoint).decode(), hashlib.sha256(jcs(endpoint)).hexdigest()):
            with self.subTest(candidate=candidate), self.assertRaises(ValidationError):
                sender_domain(candidate)

    def test_authority_mismatch_is_rejected_before_state_changes(self):
        for name in self.rows:
            if name == "human_phone":
                continue
            seen = set()
            with self.subTest(name=name), self.assertRaises(ValueError):
                domain = verified_sender_domain(self.endpoint(name), self.endpoint())
                accept_nonce(seen, ("group", 1, domain), 0)
            self.assertEqual(seen, set())
        for kwargs in ({"active": False}, {"matching_leaves": 0}, {"matching_leaves": 2}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                verified_sender_domain(self.endpoint(), self.endpoint(), **kwargs)

    def test_equal_nonce_devices_decrypt_independently_and_wrong_key_fails(self):
        kat = self.fixture["signal_endpoint_contract"]["same_actor_equal_nonce_aead"]
        first_key = bytes.fromhex(self.rows["human_phone"]["signal_key_hex"])
        second_key = bytes.fromhex(self.rows["human_laptop"]["signal_key_hex"])
        nonce = bytes.fromhex(kat["nonce_hex"])
        for prefix, key, wrong_key in (("first", first_key, second_key), ("second", second_key, first_key)):
            ciphertext, aad = bytes.fromhex(kat[prefix + "_ciphertext_hex"]), bytes.fromhex(kat[prefix + "_aad_hex"])
            self.assertEqual(AESGCM(key).decrypt(nonce, ciphertext, aad).hex(), kat[prefix + "_plaintext_hex"])
            with self.assertRaises(InvalidTag):
                AESGCM(wrong_key).decrypt(nonce, ciphertext, aad)

    def test_cross_device_counters_do_not_collide_in_replay_domain(self):
        seen = set()
        for name in ("human_phone", "human_laptop", "human_other_station", "agent_old", "agent_new_key"):
            accept_nonce(seen, nonce_scope("same-group", 7, self.endpoint(name)), 0)
        self.assertEqual(len(seen), 5)
        original = seen.copy()
        with self.assertRaises(ValueError):
            accept_nonce(seen, nonce_scope("same-group", 7, self.endpoint()), 0)
        self.assertEqual(seen, original)

    def test_leaf_index_is_not_an_identity_or_replay_namespace(self):
        endpoint = self.endpoint()
        first = {"leaf_index": 0, "endpoint": endpoint}
        moved = {"leaf_index": 99, "endpoint": endpoint}
        reused = {"leaf_index": 0, "endpoint": self.endpoint("human_laptop")}
        self.assertEqual(nonce_scope("g", 1, first["endpoint"]), nonce_scope("g", 1, moved["endpoint"]))
        self.assertNotEqual(nonce_scope("g", 1, first["endpoint"]), nonce_scope("g", 1, reused["endpoint"]))
        seen = set()
        accept_nonce(seen, nonce_scope("g", 1, first["endpoint"]), 0)
        with self.assertRaises(ValueError):
            accept_nonce(seen, nonce_scope("g", 1, moved["endpoint"]), 0)
        accept_nonce(seen, nonce_scope("g", 1, reused["endpoint"]), 0)

    def test_jcs_reordering_does_not_reset_domain(self):
        endpoint = self.endpoint()
        reordered = dict(reversed(list(endpoint.items())))
        self.assertEqual(sender_domain(endpoint), sender_domain(reordered))

    def test_scope_epoch_label_hashing_and_string_wrapping_separate_keys(self):
        given, expected = self.kat["input"], self.kat["expected"]
        secret, root = bytes.fromhex(given["exporter_secret_hex"]), bytes.fromhex(expected["signal_root_hex"])
        domain = sender_domain(self.endpoint())
        accepted = bytes.fromhex(expected["signal_key_hex"])
        for label, context in (("ak.content.key.v1", domain), ("ak.signal.key.v1", b""),
                               ("ak.signal.key.v1", hashlib.sha256(domain).digest()),
                               ("ak.signal.key.v1", jcs(domain.decode()))):
            self.assertNotEqual(derive(root, label, context, 16), accepted)
        for epoch_secret, scope in ((bytes([secret[0] ^ 1]) + secret[1:], given["realm_id_utf8"].encode()),
                                    (secret, (given["realm_id_utf8"] + "/different-scope").encode())):
            altered_root = derive(derive(epoch_secret, "ak.signal.root.v1", b"", 32), "exported", hashlib.sha256(scope).digest(), 32)
            self.assertNotEqual(derive(altered_root, "ak.signal.key.v1", domain, 16), accepted)
        self.assertNotEqual(nonce_scope("g", 1, self.endpoint()), nonce_scope("g", 2, self.endpoint()))

    def test_reservations_burn_gaps_and_restart_uses_durable_highwater(self):
        first, durable_next = reserve_nonce(0, 8)
        self.assertEqual((first, durable_next), (0, 8))
        restored = resume_nonce(1, durable_next)
        second, durable_next = reserve_nonce(restored, 8)
        self.assertEqual((second, durable_next), (8, 16))
        self.assertGreater(second, first + 1)

    def test_missing_rollback_and_overflow_fail_closed(self):
        for snapshot, durable in ((0, None), (8, 7), (-1, 7)):
            with self.subTest(snapshot=snapshot, durable=durable), self.assertRaises(ValueError):
                resume_nonce(snapshot, durable)
        for next_value, count in ((None, 1), (-1, 1), (MAX_COUNTER, 1), (MAX_COUNTER - 1, 2), (0, 0)):
            with self.subTest(next_value=next_value, count=count), self.assertRaises(ValueError):
                reserve_nonce(next_value, count)

    def test_two_writers_reserve_disjoint_blocks_from_the_same_atomic_state(self):
        # Sequential committed transitions model a serializable store/CAS;
        # this is not a test of a production database or multi-process runtime.
        state = 0
        a, state = reserve_nonce(state, 16)
        b, state = reserve_nonce(state, 16)
        self.assertTrue(set(range(a, a + 16)).isdisjoint(range(b, b + 16)))
        self.assertEqual(resume_nonce(0, state), 32)

    def test_reauthorization_separates_nonce_without_resetting_human_business_identity(self):
        old, new = self.endpoint(), self.endpoint("human_reauthorized")
        business_scope = lambda endpoint: (jcs(endpoint["actor_id"]), jcs(endpoint["endpoint"]), "scope")
        self.assertEqual(business_scope(old), business_scope(new))
        self.assertNotEqual(nonce_scope("g", 1, old), nonce_scope("g", 1, new))
        agent_old, agent_new = self.endpoint("agent_old"), self.endpoint("agent_reauthorized")
        self.assertEqual(agent_old["signature_key_base64url"], agent_new["signature_key_base64url"])
        self.assertNotEqual(sender_domain(agent_old), sender_domain(agent_new))

    def test_lint_accepts_current_contract_and_rejects_registry_and_kat_mutations(self):
        lint = Lint()
        check_signal_endpoint_contract(lint)
        self.assertEqual(lint.errors, [])
        for mutation in ("actor_only_registry", "wrong_encoding", "wrong_schema", "key", "context", "missing_case", "aead"):
            registry, fixture = copy.deepcopy(self.registry), copy.deepcopy(self.fixture)
            entry = next(row for row in registry["labels"] if row["label"] == "ak.signal.key.v1")
            if mutation == "actor_only_registry":
                entry["context_fields"] = ["sender_domain"]
            elif mutation == "wrong_encoding":
                entry["context_encoding"] = "exact active LeafNode BasicCredential identity bytes"
            elif mutation == "wrong_schema":
                entry["context_schema_ref"] = "schemas/common-ids.schema.json#/$defs/actor_id"
            elif mutation == "key":
                fixture["signal_endpoint_contract"]["domains"][0]["signal_key_hex"] = "00" * 16
            elif mutation == "context":
                fixture["signal_endpoint_contract"]["domains"][0]["sender_domain_utf8"] = "bare-device"
            elif mutation == "missing_case":
                fixture["signal_endpoint_contract"]["domains"].pop()
            else:
                fixture["signal_endpoint_contract"]["same_actor_equal_nonce_aead"]["first_ciphertext_hex"] = "00" * 48
            with self.subTest(mutation=mutation), patch("tools.artifact_lint.bindings.load_json", side_effect=lambda _lint, path: registry if path.name == "exporter-label-registry.json" else fixture):
                lint = Lint()
                check_signal_endpoint_contract(lint)
                self.assertTrue(lint.errors)


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
