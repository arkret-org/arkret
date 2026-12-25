from __future__ import annotations

import sys
import unittest


# --- Suite section: check_applet_managed_actor_authority_fixture ---
"""Validate Realm actor creation ownership and execute its replacement contract suite."""
import json
from pathlib import Path
CHECK_APPLET_MANAGED_ACTOR_AUTHORITY_FIXTURE_ROOT = Path(__file__).resolve().parents[3]
FIXTURE = CHECK_APPLET_MANAGED_ACTOR_AUTHORITY_FIXTURE_ROOT / 'spec/v1/artifacts/fixtures/applet-managed-actor-fixture.json'
CONTRACT = CHECK_APPLET_MANAGED_ACTOR_AUTHORITY_FIXTURE_ROOT / 'spec/v1/artifacts/registry/contract-registry.json'
ENTRYPOINT = 'ak.suite.applet.managed_actor_authority.v1'
GROUPS = ['RA-ID','RA-STREAM','RA-CREATE','RA-CONTROL','RA-DEVICE','RA-CURRENT','RA-GATE','RA-MANAGER','RA-HANDOFF','RA-PRIVACY']

def run_named_suite(fixture, catalog=None):
    errors=[]
    if catalog is None: catalog=json.loads(CONTRACT.read_text(encoding='utf-8'))
    if fixture.get('runner') != {'kind':'named_suite','entrypoint':ENTRYPOINT}: errors.append('wrong runner')
    if fixture.get('creation_event_kinds') != ['ak.realm.actor.create']: errors.append('creation must be one Event')
    if fixture.get('acceptance_groups') != GROUPS: errors.append('incomplete acceptance groups')
    events={x['event_kind']:x for x in catalog['event_kind_registry']['event_kinds']}
    cases = fixture.get("cases")
    if not isinstance(cases, list) or len(cases) != 1 or cases[0].get("case_id") != "create_initializes_control_generation":
        return errors + ["missing creation initializer case"]
    case = cases[0]
    if case.get("input") != {"event_kind": "ak.realm.actor.create"}:
        return errors + ["incorrect creation event"]
    writes = events[case["input"]["event_kind"]]["state_writes"]
    contract = catalog["realm_actor_contract"]
    if contract.get("generation_initializer") != 0 or case.get("expected") != {"control_generation": 0}:
        errors.append("creation must initialize control generation zero")
    if contract["current_families"] != ["realm_actor_state"]:
        errors.append("Bot state requires one current family")
    lifecycle = {"ak.realm.actor.create", "ak.realm.actor.update", "ak.realm.actor.status.set"}
    if {name for name in events if name.startswith("ak.realm.actor.")} != lifecycle:
        errors.append("incorrect lifecycle events")
    for name, row in events.items():
        families = [x["state_family"] for x in row.get("state_writes", [])]
        if name in lifecycle and families != ["realm_actor_state"]:
            errors.append(name + " must write one Bot state")
        if name not in lifecycle and "realm_actor_state" in families:
            errors.append(name + " cannot change Bot state")
    return errors


# --- Suite section: test_applet_device_delivery_contract ---
"""Lock the original device evidence closure on accepted Applet delivery."""

import json
import unittest
from pathlib import Path


TEST_APPLET_DEVICE_DELIVERY_CONTRACT_ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = TEST_APPLET_DEVICE_DELIVERY_CONTRACT_ROOT / 'spec/v1/artifacts/schemas'


class AppletDeviceDeliveryContractTest(unittest.TestCase):
    def test_delivery_uses_the_existing_closed_device_root(self):
        schema = json.loads((SCHEMAS / 'applet-edge-operations.schema.json').read_text(encoding='utf-8'))
        pair = schema['$defs']['applet_committed_event']
        self.assertFalse(pair['additionalProperties'])
        self.assertEqual(pair['required'], ['commit', 'event'])
        self.assertEqual(set(pair['properties']), {'commit', 'event', 'producer_device_evidence', 'producer_signer_fact'})
        evidence = pair['properties']['producer_device_evidence']
        self.assertEqual(evidence['$ref'], './account-device-signer-evidence.schema.json')
        root = json.loads((SCHEMAS / 'account-device-signer-evidence.schema.json').read_text(encoding='utf-8'))
        self.assertFalse(root['additionalProperties'])
        self.assertEqual(set(root['required']), {'endpoint_liveness_attestation', 'service_resolution'})
        self.assertEqual(set(root['properties']), set(root['required']))

    def test_historical_cut_and_device_determined_presence_are_explicit(self):
        schema = json.loads((SCHEMAS / 'applet-edge-operations.schema.json').read_text(encoding='utf-8'))
        description = schema['$defs']['applet_committed_event']['properties']['producer_device_evidence']['description']
        for requirement in ['Required exactly', 'ak:device:', 'forbidden otherwise', 'original admission', 'committed_at', 'never receiver current time']:
            self.assertIn(requirement, description)

    def test_realm_delivery_and_control_have_distinct_authority(self):
        schema = json.loads((SCHEMAS / 'applet-edge-operations.schema.json').read_text(encoding='utf-8'))
        fact = schema['$defs']['applet_committed_event']['properties']['producer_signer_fact']
        self.assertEqual(fact['$ref'], './authority-commit-operations.schema.json#/$defs/realm_device_historical_signer_fact')
        context = schema['$defs']['applet_managed_actor_authoring_context']
        self.assertEqual(context['required'], ['material'])
        self.assertEqual(context['properties']['material']['$ref'], './realm-actor-material.schema.json#/$defs/realm_actor_material_response_body')
        self.assertNotIn('managed_actor_resolution_update_evidence', schema['$defs'])


# --- Suite section: test_applet_install_intent ---
"""Conformance vectors for closed unsigned installation and registration CAS."""
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ART = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
TOKEN = "AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"


class AppletInstallIntent(unittest.TestCase):
    def test_preview_carries_only_the_closed_plan(self):
        def schema(name):
            return json.loads((ART / "schemas" / (name + ".schema.json")).read_text(encoding="utf-8"))
        plan = schema("applet-install-plan")
        self.assertFalse(plan["additionalProperties"])
        for field in ("plan_id", "plan_digest"):
            self.assertNotIn(field, plan["properties"])
            self.assertNotIn(field, plan["required"])
        preview = schema("applet-install-authoring")["$defs"]["install_prepare_response_body"]
        self.assertFalse(preview["additionalProperties"])
        self.assertEqual(set(preview["properties"]), {"plan"})
        self.assertEqual(preview["required"], ["plan"])
        self.assertIn("plan_digest", schema("applet-install-operations")["$defs"]["applet_install_request_body"]["required"])

    @classmethod
    def setUpClass(cls):
        docs = [json.loads(p.read_text(encoding="utf-8"))
                for p in (ART / "schemas").glob("*.schema.json")]
        registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)
        cls.registry = registry
        cls.schema = Draft202012Validator(
            {"$ref": "https://arkret.org/v1/schemas/applet-install-authoring.schema.json#/$defs/install_intent"},
            registry=registry,
        )

    def test_protocol_domain_across_registration_and_edge(self):
        base = "https://arkret.org/v1/schemas/"
        paths = [
            "applet-package.schema.json#/properties/protocols",
            "applet-install-plan.schema.json#/$defs/planned_registration_projection/properties/protocols",
            "applet-registration-epoch-transcript.schema.json#/$defs/derived_registration/properties/protocols",
            "event-payload.schema.json#/$defs/applet_registration_payload/properties/protocols",
        ]
        edge = Draft202012Validator(
            {"$ref": base + "applet-edge-operations.schema.json#/$defs/protocol"}, registry=self.registry)
        for path in paths:
            schema = Draft202012Validator({"$ref": base + path}, registry=self.registry)
            for token in ("slack", "a", "b._-2", "z" * 64):
                edge.validate(token)
                schema.validate([token])
            for token in ("Slack", "a/b", "slack\n", " a", "a" * 65, "", "0slack"):
                self.assertFalse(edge.is_valid(token))
                self.assertFalse(schema.is_valid([token]), path)
            self.assertFalse(schema.is_valid([]))
            self.assertFalse(schema.is_valid(["a", "a"]))

    def test_actor_lookup_requires_realm_identity(self):
        schema = Draft202012Validator(
            {"$ref": "https://arkret.org/v1/schemas/applet-edge-operations.schema.json"
                     "#/$defs/applet_actor_resolve_request_body"}, registry=self.registry)
        account = self.intent["install_actor_id"]
        principal = account["account_id"]["principal_id"]
        actor = dict(kind="realm", realm_actor_id=dict(realm_id="ak:realm:" + TOKEN, bot_id="ak:bot:" + TOKEN))
        schema.validate({"actor_id": actor})
        for value in (account, principal, actor["realm_actor_id"], dict(kind="ghost")):
            self.assertFalse(schema.is_valid({"actor_id": value}))

    def setUp(self):
        fixture = json.loads((ART / "fixtures/applet-registration-epoch-fixture.json").read_text(encoding="utf-8"))["positive"]
        reg = fixture["transcript"]["derived_registration"]
        station = "ak:did_core:web:station.example"
        actions = reg["requested_scopes"]
        self.intent = dict(
            schema="ak.schema.applet_install_intent.v1",
            target_station_id=station,
            install_actor_id=dict(kind="account", account_id=dict(
                principal_id=reg["controller_principal_id"], station_id=station)),
            service_id=reg["service_id"], applet_id=reg["applet_id"],
            package_digest="sha256:" + "a" * 64,
            effective_scope=dict(kind="realm", realm_id="ak:realm:" + TOKEN),
            approval_request=dict(approve_actions=actions, ghost_actor_mode="disallowed",
                                  delegated_native_actors_allowed=False, e2ee_join_allowed=False,
                                  widget_allowed=False),
            expected_registration_epoch=fixture["expected_registration_epoch"],
            expected_commit_id=None, issued_at=reg["created_at"], authority_ref="ak:event:" + TOKEN,
            capability_grants=[dict(actions=actions[:1]), dict(actions=actions[1:], constraints=[])],
        )

    def test_initial_and_update_are_distinct(self):
        self.schema.validate(self.intent)
        self.schema.validate(dict(self.intent, expected_commit_id="ak:stream_commit:" + TOKEN))
        self.intent.pop("expected_commit_id")
        self.assertFalse(self.schema.is_valid(self.intent))

    def test_closed_grant_and_epoch(self):
        for epoch in ["0", 1, None, "sha256:123"]:
            self.assertFalse(self.schema.is_valid(dict(self.intent, expected_registration_epoch=epoch)))
        grant = self.intent["capability_grants"][0]
        for wrong in [dict(resource="*"), dict(subject_actor_id="*"), dict(constraints={}),
                      dict(constraints=[{}]), dict(actions=[])]:
            self.assertFalse(self.schema.is_valid(dict(self.intent, capability_grants=[grant | wrong])))

    def test_projection_inputs_allow_repeated_identical_bindings(self):
        binding = dict(constraint_kind="authority_control", constraint_subkind="applet_authority",
                       effect="allow", applet_id=self.intent["applet_id"],
                       executed_by=dict(kind="service", service_id=self.intent["service_id"]),
                       registration_epoch=self.intent["expected_registration_epoch"])
        grant = self.intent["capability_grants"][0]
        grant["actions"] *= 2
        grant["constraints"] = [binding, binding]
        self.schema.validate(self.intent)
        self.intent["capability_grants"].append(grant)
        self.assertFalse(self.schema.is_valid(self.intent))


# --- Suite section: test_applet_managed_actor_authority_fixture ---
"""Mutations of the single-Event Realm actor creation effect contract."""
import copy
import json
import unittest
runner = sys.modules[__name__]
class AppletManagedActorAuthorityFixtureTest(unittest.TestCase):
    def setUp(self):
        self.f=json.loads(runner.FIXTURE.read_text(encoding='utf-8'))
        self.c=json.loads(runner.CONTRACT.read_text(encoding='utf-8'))
    def create(self): return next(x for x in self.c['event_kind_registry']['event_kinds'] if x['event_kind']=='ak.realm.actor.create')
    def test_complete(self): self.assertEqual(runner.run_named_suite(self.f,self.c),[])
    def test_missing_group(self):
        self.f['acceptance_groups'].pop();self.assertTrue(runner.run_named_suite(self.f,self.c))
    def test_no_install_or_pcr_aggregate(self):
        self.f['creation_event_kinds'].append('ak.realm.create');self.assertTrue(runner.run_named_suite(self.f,self.c))
    def test_missing_initializer(self):
        self.create()['state_writes'].pop();self.assertTrue(runner.run_named_suite(self.f,self.c))
    def test_wrong_initializer(self):
        self.c["realm_actor_contract"]["generation_initializer"] = 7
        self.assertTrue(runner.run_named_suite(self.f,self.c))

    def test_authorize_cannot_reset_generation(self):
        row = next(x for x in self.c["event_kind_registry"]["event_kinds"] if x["event_kind"] == "ak.device.authorize")
        row["state_writes"].extend(copy.deepcopy(self.create()["state_writes"]))
        self.assertTrue(runner.run_named_suite(self.f,self.c))


# --- Suite section: test_applet_portal ---
"""The Applet lookup examples must satisfy the registered response contracts."""
import json
import re
import unittest

from tools.tests.contracts.test_event_acceptance import ART, document, validator


def response(name):
    op = next(row for row in document("registry/operation-registry.json")["operations"]
              if row["operation"] == f"ak.edge.applet.{name}.read.resolve.v1")
    path, pointer = op["response_schema_ref"].split("#")
    schema = document(path)
    return validator().evolve(schema={"$ref": schema["$id"] + "#" + pointer})


class PortalContracts(unittest.TestCase):
    def test_lookup_examples_and_absence(self):
        for name in ["applet-schema", "applet-integration"]:
            text = (ART.parent / "zh" / "extensions" / f"{name}.md").read_text(encoding="utf-8")
            blocks = re.findall(r"```json(?: fragment)?\n(.*?)\n```", text, re.S)
            examples = [json.loads(block) for block in blocks if '"exists"' in block]
            self.assertEqual(len(examples), 2)
            for kind, example in zip(("actor", "realm"), examples):
                with self.subTest(document=name, kind=kind):
                    schema = response(kind)
                    schema.validate(example)
                    schema.validate({"exists": False})
                    self.assertFalse(schema.is_valid({"exists": True}))
                    for key, value in example.items():
                        if key != "exists":
                            self.assertFalse(schema.is_valid({"exists": False, key: value}))
                    if kind == "realm":
                        response("third_party_location").validate(example)
                        self.assertFalse(response("third_party_location").is_valid(
                            {"exists": True, "realm_id": example["realm_id"]}))
                        schema.validate({"realm_id": example["realm_id"], "exists": True})
                        del example["external_ref"]["external_instance_id"]
                        self.assertFalse(schema.is_valid(example))

    def test_portal_envelope_has_exact_signed_channel(self):
        events = document("fixtures/event-acceptance-fixture.json")["event_cases"]
        event = next(row["input"] for row in events if row["case_id"] == "strand_create")
        origin = {"protocol": "slack", "external_instance_id": "T1", "external_location_id": "C1"}
        event.update(applet_id="ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb",
                     authorization_ref="ak:grant:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM",
                     external_ref=origin)
        schema = validator()
        schema.validate(event)
        for field in origin:
            missing = {key: value for key, value in origin.items() if key != field}
            self.assertFalse(schema.is_valid(dict(event, external_ref=missing)))
        for extra in ["external_id", "event_id", "user_id", "schema"]:
            self.assertFalse(schema.is_valid(dict(event, external_ref={**origin, extra: "extra"})))


# --- Suite section: test_realm_actor_mls_contract ---
"""Schema, real signature and explicit ledger-model checks; not production evidence."""
import copy
import json
import unittest

from tools.artifact_lint import core
from tools.artifact_lint.mls_roster_client_roles import verify_signature
from tools.artifact_lint.mls_roster_client_roles import same_claim_authority
from tools.generators.lib.realm_actor_mls_contract import ART, CLAIM_ATTESTATION_DOMAIN, CLAIM_DOMAIN, MANIFEST_DOMAIN, ClaimContinuationModel, handoff_fixture

class RealmActorMlsTests(unittest.TestCase):
    def validator(self, schema, definition):
        return core.schema_validator(ART / "schemas" / f"{schema}.schema.json", f"#/$defs/{definition}")

    def request(self, target=True, requester=False):
        fixture = json.loads((ART / "fixtures/keypackage-lifecycle-fixture.json").read_text(encoding="utf-8"))
        req = copy.deepcopy(fixture["schema_validation_cases"][0]["instance"])
        actor = {"kind": "realm", "realm_actor_id": {"realm_id": req["intended_scope"]["realm_id"], "bot_id": "ak:bot:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"}}
        if target:
            del req["target_account_id"]
            req["target_actor_id"] = actor
        if requester:
            del req["requester_account_id"]
            req["requester_actor_id"] = actor
            req["requester_authorization"]["kind"] = "realm_device"
        return req

    def test_claim_full_and_unsigned_positive_branches(self):
        for target, requester in ((False, False), (True, False), (False, True), (True, True)):
            req = self.request(target, requester)
            self.validator("keypackage-operations", "keypackages_claim_request_body").validate(req)
            unsigned = {k: v for k, v in req.items() if k not in ("service_binding", "requester_authorization")}
            self.validator("keypackage-operations", "peer_keypackages_claim_fields").validate(unsigned)

    def test_claim_mixed_missing_or_fake_account_rejected(self):
        valid = self.request(True, True)
        validator = self.validator("keypackage-operations", "keypackages_claim_request_body")
        for field in ("target_actor_id", "requester_actor_id"):
            bad = copy.deepcopy(valid); del bad[field]
            self.assertFalse(validator.is_valid(bad), field)
        for field in ("target_account_id", "requester_account_id"):
            bad = copy.deepcopy(valid); bad[field] = self.request(False, False)[field]
            self.assertFalse(validator.is_valid(bad), field)
        bad = copy.deepcopy(valid); bad["requester_authorization"]["kind"] = "device"
        self.assertFalse(validator.is_valid(bad))
        bad = copy.deepcopy(valid); bad["target_actor_id"]["realm_actor_id"]["station_id"] = "ak:did_core:web:fake.example"
        self.assertFalse(validator.is_valid(bad))

    def test_realm_claim_cannot_enter_direct_conversation(self):
        req = self.request(); req["claim_kind"] = "direct_conversation"
        self.assertFalse(self.validator("keypackage-operations", "keypackages_claim_request_body").is_valid(req))

    def test_claim_and_add_authority_fields_are_required_for_realm(self):
        f = handoff_fixture()
        for field, definition, schema in (
            ("claim_receipt", "peer_keypackage_claim_receipt", "keypackage-operations"),
            ("claim_attestation", "keypackage_claim_attestation", "keypackage-operations"),
        ):
            value = copy.deepcopy(f[field]); validator = self.validator(schema, definition)
            validator.validate(value)
            del value["claim_authority_ref"]
            if field == "claim_receipt":
                self.assertFalse(same_claim_authority(value, f["claim_attestation"]))
            else:
                self.assertFalse(validator.is_valid(value))

    def test_ordinary_claim_and_add_forbid_realm_authority_fields(self):
        f = json.loads((ART / "fixtures/mls-roster-client-roles-fixture.json").read_text(encoding="utf-8"))["signature_binding_kat"]
        for field, definition, schema in (
            ("claim_receipt", "peer_keypackage_claim_receipt", "keypackage-operations"),
            ("claim_attestation", "keypackage_claim_attestation", "keypackage-operations"),
        ):
            value = copy.deepcopy(f[field]); validator = self.validator(schema, definition)
            validator.validate(value)
            value["claim_authority_ref"] = f["manifest"]["genesis_event_id"]
            if field == "claim_receipt":
                self.assertFalse(same_claim_authority(value, f["claim_attestation"]))
            else:
                self.assertFalse(validator.is_valid(value))

    def test_independent_real_signatures_bind_predecessor_claim_and_successor_manifest(self):
        f = handoff_fixture()
        self.assertEqual(f["claim_receipt"]["destination_id"], f["claim_attestation"]["issuer_station_id"])
        self.assertNotEqual(f["claim_attestation"]["issuer_station_id"], f["manifest"]["governance_station_id"])
        for name, key, other, domain in (
            ("claim_receipt", "claim_attestation_signing_key", "manifest_signing_key", CLAIM_DOMAIN),
            ("claim_attestation", "claim_attestation_signing_key", "manifest_signing_key", CLAIM_ATTESTATION_DOMAIN),
            ("manifest", "manifest_signing_key", "claim_attestation_signing_key", MANIFEST_DOMAIN),
        ):
            self.assertTrue(verify_signature(f[name], f[key], domain))
            self.assertFalse(verify_signature(f[name], f[other], domain))
            for field in f[name]:
                if field == "signature": continue
                bad = copy.deepcopy(f[name]); del bad[field]
                self.assertFalse(verify_signature(bad, f[key], domain), field)

    def test_claim_attestation_binds_authority_ref_and_membership_commit(self):
        f = handoff_fixture()
        bad = copy.deepcopy(f["claim_attestation"])
        bad["claim_authority_ref"] = "ak:event:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        self.assertFalse(verify_signature(bad, f["claim_attestation_signing_key"], CLAIM_ATTESTATION_DOMAIN))
        bad_commit = copy.deepcopy(f["claim_attestation"])
        bad_commit["target_membership_commit_id"] = "ak:stream_commit:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        self.assertFalse(verify_signature(bad_commit, f["claim_attestation_signing_key"], CLAIM_ATTESTATION_DOMAIN))

    def model(self):
        f = handoff_fixture(); c = f["claim_receipt"]
        return ClaimContinuationModel(f["claim_attestation"]["actor_id"], c["destination_id"], c["claim_authority_ref"], 100)

    def consume(self, model, **changes):
        args = dict(destination=model.governor, actor=model.actor, generation=1, historical_recipient=model.issuer, now=50, request=b"original request", receipt=b"original receipt")
        args.update(changes)
        return model.consume(**args)

    def test_model_multiple_transfers_preserve_historical_issuer_and_outcome(self):
        m = self.model(); m.inventory["welcome"] = "original Welcome"
        original = copy.deepcopy(m.inventory)
        for next_governor in ("new", "third"):
            m.frozen = True
            self.assertTrue(m.transfer(next_governor, m.governor, copy.deepcopy(m.inventory)))
        self.assertEqual(m.inventory, original)
        self.assertFalse(self.consume(m, historical_recipient=m.governor))
        self.assertEqual(self.consume(m), b"original receipt")
        self.assertEqual(self.consume(m, now=101, receipt=b"must not replace"), b"original receipt")

    def test_model_exact_replay_after_transfer_and_authentication(self):
        m = self.model(); m.inventory["welcome"] = "Welcome"
        self.assertTrue(self.consume(m))
        m.frozen = True
        self.assertTrue(m.transfer("new", m.governor, copy.deepcopy(m.inventory)))
        self.assertEqual(self.consume(m, now=101), b"original receipt")
        self.assertFalse(self.consume(m, authenticated=False))
        self.assertFalse(self.consume(m, request=b"different request"))

    def test_model_fences_and_failed_imports_leave_zero_effects(self):
        for field in ("claim", "method_history", "welcome", "outcome"):
            m = self.model(); m.frozen = True; original = copy.deepcopy(m.__dict__)
            imported = copy.deepcopy(m.inventory); del imported[field]
            self.assertFalse(m.transfer("new", m.governor, imported))
            self.assertEqual(m.__dict__, original)
        for changes in ({"destination": "wrong"}, {"generation": 2}, {"actor": {}}, {"now": 101}, {"authorized": False}):
            m = self.model(); m.inventory["welcome"] = "Welcome"; original = copy.deepcopy(m.__dict__)
            self.assertFalse(self.consume(m, **changes)); self.assertEqual(m.__dict__, original)
        m = self.model(); m.frozen = True
        self.assertFalse(self.consume(m))

    def test_registry_pins_scope_and_non_disclosure(self):
        d = json.loads((ART / "registry/contract-registry.json").read_text(encoding="utf-8"))
        rules = d["realm_actor_contract"]["mls_claim_handoff_contract"]
        for key in ("original_receipt_rewrite", "authority_ref_alone_suffices", "ordinary_account_agent_rules_changed", "claim_private_inventory_public"):
            self.assertIs(rules[key], False)
        self.assertEqual(rules["scenarios"], handoff_fixture()["required_scenarios"])


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        _errs = run_named_suite(json.loads(FIXTURE.read_text(encoding='utf-8')))
        if _errs:
            raise SystemExit('\n'.join(_errs))
        print(json.dumps([{"case_id": "create_initializes_control_generation", "assertions": 1}]))
    else:
        unittest.main()
