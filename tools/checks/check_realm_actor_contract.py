"""Realm actor wire, signature and acceptance-model regression tests; no SUT claim."""
import base64
import copy
import json
from pathlib import Path
import sys
import unittest

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from tools.artifact_lint import core
from tools.tests.contracts.test_applet_managed_actor_contracts import RealmActorMlsTests
from tools.generators.lib.realm_actor_contract import ART, CONTEXTS, FAMILIES, actor, canonical, committed, digest, signature_fixture, token, verify, native_recovery_fixture, verify_native_recovery, native_verify


class RealmActorContractTests(unittest.TestCase):
    def test_service_registration_keys_keep_independent_current_instances(self):
        catalog = json.loads((ART / "registry/contract-registry.json").read_text(encoding="utf-8"))
        event = next(r for r in catalog["event_kind_registry"]["event_kinds"] if r["event_kind"] == "ak.applet.registration")
        selector = event["state_writes"][0]["state_selector"]
        self.assertEqual("typed_pair", selector["kind"])
        self.assertEqual(["payload.applet_id", "payload.service_id"], [x["field"] for x in selector["components"]])
        self.assertEqual(["id:applet", "id:did_core"], [x["kind"] for x in selector["components"]])
        fields = [x["field"].removeprefix("payload.") for x in selector["components"]]
        applet = "ak:applet:0195be74-0000-7000-8000-000000000001"
        current = {}
        position = 0

        def accept(payload):
            nonlocal position
            key = canonical([payload[f] for f in fields])
            prior = current.get(key)
            if payload["expected_commit_id"] != (prior[0] if prior else None):
                return False
            position += 1
            revision = token("stream_commit", position)
            instance = prior[2] if prior and prior[1] == payload["registration_epoch"] else revision
            current[key] = (revision, payload["registration_epoch"], instance)
            return True

        old = dict(applet_id=applet, service_id="ak:did_core:webvh:zOld", expected_commit_id=None, registration_epoch="old")
        new = dict(old, service_id="ak:did_core:webvh:zNew", registration_epoch="new")
        self.assertTrue(accept(old))
        saved = dict(current)
        self.assertTrue(accept(new))
        self.assertTrue(all(current[k][1:] == v[1:] for k, v in saved.items()))
        self.assertFalse(accept(dict(new, registration_epoch="racing-writer")))
        self.assertTrue(accept(dict(old, expected_commit_id=token("stream_commit", 1))))
        self.assertEqual(2, len(current))
        self.assertTrue(all(current[k][1:] == v[1:] for k, v in saved.items()))
        self.assertFalse(accept(dict(old, expected_commit_id=token("stream_commit", 1))))

    def test_registration_current_uses_the_realm_stream(self):
        from jsonschema import Draft202012Validator
        envelope = json.loads((ART / "schemas/event-envelope.schema.json").read_text(encoding="utf-8"))
        guard = next(r for r in envelope["allOf"] if r.get("if", {}).get("properties", {}).get("kind", {}).get("const") == "ak.applet.registration" and "scope_ref" in r.get("then", {}).get("properties", {}))
        validator = Draft202012Validator(guard)
        validator.validate({"kind": "ak.applet.registration", "scope_ref": {"kind": "realm", "realm_id": token("realm")}})
        self.assertFalse(validator.is_valid({"kind": "ak.applet.registration", "scope_ref": {"kind": "sidecar", "realm_id": token("realm"), "sidecar_id": token("sidecar")}}))
        registration = json.loads((ART / "schemas/current-state.schema.json").read_text(encoding="utf-8"))["$defs"]["current_applet_registration"]
        self.assertNotIn("source_stream_ref", registration["properties"])
        self.assertIn("revision", registration["required"])

    def test_service_selectors_are_required_and_cannot_widen_revoke(self):
        applet = "ak:applet:0195be74-0000-7000-8000-000000000001"
        service = "ak:did_core:webvh:zRuntime"
        scope = {"kind": "realm", "realm_id": token("realm")}
        selector = {"kind": "applet_registration", "applet_id": applet, "service_id": service}
        self.validator("current-state", "#/$defs/current_applet_registration/properties/selector").validate(selector)
        self.validator("exact-current-state-read", "#/$defs/exact_current_state_selector").validate(selector)
        missing = {k: v for k, v in selector.items() if k != "service_id"}
        self.assertFalse(self.validator("exact-current-state-read", "#/$defs/exact_current_state_selector").is_valid(missing))
        policy = self.validator("policy", "#/$defs/applet_target")
        policy.validate({"kind": "applet", "applet_id": applet})
        policy.validate({"kind": "installation", "applet_id": applet, "service_id": service, "effective_scope": scope})
        self.assertFalse(policy.is_valid({"kind": "installation", "applet_id": applet, "effective_scope": scope}))
        plan = json.loads((ART / "fixtures/applet-revoke-atomic-fixture.json").read_text(encoding="utf-8"))["preview_plan_digest_kat"]
        changed = dict(plan["revoke_plan"], service_id="ak:did_core:webvh:zOther")
        self.assertNotEqual(plan["expected_revoke_plan_digest"], digest(changed))
        for name, definition in [("applet-install-operations", "applet_revoke_request_body"), ("applet-install-operations", "applet_revoke_preview_request_body"), ("applet-configuration-operations", "intent")]:
            schema = json.loads((ART / f"schemas/{name}.schema.json").read_text(encoding="utf-8"))["$defs"][definition]
            self.assertIn("service_id", schema["required"])

    def test_registration_cas_is_signed_event_material_not_package_epoch(self):
        event = json.loads((ART / "schemas/event-payload.schema.json").read_text(encoding="utf-8"))["$defs"]["applet_registration_payload"]
        self.assertIn("expected_commit_id", event["required"])
        v = self.validator("event-payload", "#/$defs/applet_registration_payload/properties/expected_commit_id")
        v.validate(None)
        v.validate(token("stream_commit"))
        self.assertFalse(v.is_valid(1))
        self.assertFalse(v.is_valid({"commit_id": token("stream_commit"), "stream_position": 1}))
        package = json.loads((ART / "schemas/applet-package.schema.json").read_text(encoding="utf-8"))
        epoch = json.loads((ART / "schemas/applet-registration-epoch-transcript.schema.json").read_text(encoding="utf-8"))
        self.assertNotIn("expected_commit_id", package["properties"])
        self.assertNotIn("expected_commit_id", epoch["$defs"]["derived_registration"]["properties"])
        self.assertNotEqual(digest({"expected_commit_id": None}), digest({"expected_commit_id": token("stream_commit")}))

    def test_managed_namespaces_cannot_reintroduce_host_ownership(self):
        validator = self.validator("applet-package", "#/$defs/applet_namespaces")
        validator.validate({"realms": [], "handles": []})
        self.assertFalse(validator.is_valid({"realms": [], "handles": [], "actors": []}))
        self.assertFalse(validator.is_valid({"realms": [], "handles": [], "actors": [{"exclusive": True, "pattern": "did:webvh:*:host.example:actor:*"}]}))
        schema = json.loads((ART / "schemas/applet-package.schema.json").read_text(encoding="utf-8"))
        self.assertNotIn("actor_namespace_pattern", schema["$defs"])
        self.assertNotIn("actor_namespace_entry", schema["$defs"])
        catalog = json.loads((ART / "registry/contract-registry.json").read_text(encoding="utf-8"))
        ghost = next(r for r in catalog["capability_action_registry"]["actions"] if r["action"] == "ak.realm.ghost.create")
        self.assertNotIn("ghost_actor_namespace_match", ghost["required_evaluator_checks"])
        self.assertIn("active_applet_registration_exact", ghost["required_evaluator_checks"])

    def validator(self, name, fragment=""):
        return core.schema_validator(ART / "schemas" / (name + ".schema.json"), fragment)

    def test_event_derived_identity(self):
        v = self.validator("common-ids", "#/$defs/actor_id")
        v.validate(actor())
        for key in ("bot_id", "realm_id"):
            invalid = actor()
            del invalid["realm_actor_id"][key]
            self.assertFalse(v.is_valid(invalid))
        invalid = actor()
        invalid["realm_actor_id"]["principal_id"] = "ak:did_core:webvh:test"
        self.assertFalse(v.is_valid(invalid))

    def test_signed_projections(self):
        fixture = signature_fixture()
        self.assertEqual(fixture, json.loads((ART / "fixtures/realm-actor-signature-kat-fixture.json").read_bytes()))
        for context, case in zip(CONTEXTS, fixture["cases"], strict=True):
            payload = case["unsigned_projection"]
            pub = base64.urlsafe_b64decode(case["public_key_base64url"] + "==")
            sig = case["signature"]
            self.assertTrue(verify(context, payload, sig, pub))
            self.assertFalse(verify(context, payload, sig, bytes(32)))
            self.assertFalse(verify(context + "x", payload, sig, pub))
            for key in payload:
                with self.subTest(field=key):
                    self.assertFalse(verify(context, {**payload, key: None}, sig, pub))
            name, fragment = case["unsigned_schema_ref"].split("#")
            core.schema_validator(ART / name, "#" + fragment).validate(payload)


if __name__ == "__main__":
    unittest.main()
