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
