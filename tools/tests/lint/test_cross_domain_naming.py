"""Mutation tests for the additional semantic naming gates."""
import copy
import json
import unittest

from tools.artifact_lint import cross_domain_naming as checks


class SemanticOwnerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vocab = json.loads(checks.VOCABULARY.read_text(encoding="utf-8"))

    def test_unreviewed_axes_and_incompatible_types(self):
        for name, typ, clause in (
            ("exportable", "boolean", "BOOL"), ("include_authority_signatures", "boolean", "BOOL"),
            ("secret_present", "boolean", "BOOL"), ("limit_rows", "integer", "COUNT"),
            ("total_bytes", "string", "SIZE"), ("value_count", "boolean", "COUNT"),
            ("internal_code", "string", "CODE"), ("body_digest", "string", "HASH"),
            ("expires_at", "string", "TIMEBOUND"), ("signature_key_id", "string", "SIGNER"),
            ("scope", "object", "SCOPE"), ("updated_by", "string", "AUDIT"),
            ("agent_slug", "array", "SLUG"), ("retention_policy_id", "object", "POLICYFIELD"),
            ("actor_ids", "object", "COLLECTION"), ("realm_id", "array", "IDROLE"),
            ("supported_actions", "array", "SET"), ("status", "integer", "LIFECYCLE"),
            ("approval_evidence", "string", "EVIDENCE"), ("value_kind", "integer", "CLASSIFICATION"),
        ):
            with self.subTest(field=name):
                props = {name: {"type": typ, "items": {"type": "string"}}}
                used = {key: set() for key in self.vocab}
                errors = list(checks.semantic_field_errors({}, "probe", "", props, self.vocab, used))
                errors.extend(checks.owner_errors({}, "probe", "", props, set()))
                self.assertTrue(any("NC-" + clause + "-001" in s for s in errors), errors)

    def test_identity_conflict_and_extension_order(self):
        props = {"realm_id": {"type": "string", "pattern": "^ak:strand:.*$"},
                 "created_at": {"type": "string"}, "metadata": {"type": "object"}}
        errors = list(checks.owner_errors({}, "probe", "", props, {"realm", "strand"}))
        self.assertEqual(len(errors), 2)

    def test_mls_extension_has_one_spelling_and_codepoint(self):
        data = json.loads((checks.REGISTRY / "mls-extension-registry.json").read_text(encoding="utf-8"))
        self.assertFalse(list(checks.extension_errors(data)))
        row = next(x for x in data["extensions"] if x["name"] == "mls_governance_binding")
        for key, value in (("name", "arkret_governance_binding"), ("messages", ["KP"]),
                           ("codepoint", "0xF1C1"), ("binding_schema_ref", "unrelated")):
            self.assertTrue(list(checks.extension_errors({"extensions": [dict(row, **{key: value})]})))
        self.assertTrue(list(checks.extension_errors({"extensions": [row, dict(row, name="alias")]})))

    def test_event_boundary_and_morphology(self):
        events = json.loads((checks.REGISTRY / "event-kind-registry.json").read_text(encoding="utf-8"))["event_kinds"]
        actions = json.loads((checks.REGISTRY / "capability-action-registry.json").read_text(encoding="utf-8"))["actions"]
        self.assertFalse(list(checks.event_role_errors(events, actions, self.vocab)))
        changed = copy.deepcopy(events)
        next(x for x in changed if x["event_kind"] == "ak.contact.accepted")["verb_form"] = "base"
        next(x for x in changed if x["event_kind"] == "ak.account_data.set")["wire_scope"] = "durable_event"
        next(x for x in actions if x["action"] == "ak.policy.set")["target_event_kinds"] = []
        errors = list(checks.event_role_errors(changed, actions, self.vocab))
        for clause in ("EVENTVERB", "FACETEVENT", "ACTION"):
            self.assertTrue(any("NC-" + clause + "-001" in s for s in errors), errors)

    def test_artifact_and_namespace(self):
        registry = {"contract-registry.json": {"badKey": None, "derived_registry_views": [],
                    "id_kind_registry": {"id_kinds": [{"kind": "org", "wire_form": "ak:other:"}]}}}
        errors = list(checks.catalog_errors(registry, {"one": {"$id": "two"}}, {"org"}))
        self.assertEqual(len(errors), 4)

    def test_schema_roles_and_binding_collisions(self):
        props = {
            "device_public_key_did": {"type": "string"},
            "status": {"enum": ["active", "ACTIVE"]},
            "title": {"type": ["string", "null"]},
            "display_name": {"type": "string"},
            "recipient_id": {"type": "string"},
            "audience": {"type": "string"},
        }
        errors = list(checks.owner_errors({}, "probe", "", props, set()))
        for clause in ("TYPEDID", "ENUM", "TEXTFIELD", "ALIAS", "AUDIENCE"):
            self.assertTrue(any("NC-" + clause + "-001" in s for s in errors), errors)
        doc = {"$id": "probe", "$defs": {"SessionChainHandle": {}, "session_chain_handle": {}}}
        catalog = {"contract-registry.json": {"derived_registry_views": [],
                                              "id_kind_registry": {"id_kinds": []}}}
        self.assertIn("NC-TYPE-001", next(checks.catalog_errors(catalog, {"probe": doc}, set())))
        for location, count in (("header", 1), ("query", 0)):
            params = [{"in": location, "name": name} for name in ("Source-ID", "source-id")]
            api = {"paths": {"/example": {"get": {"parameters": params}}}}
            self.assertEqual(len(list(checks.api_errors(api))), count)
