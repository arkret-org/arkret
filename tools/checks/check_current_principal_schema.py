"""Authenticated current principal results exclude audit and authorization carriers."""
import copy
import json
import unittest
from pathlib import Path
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]

class CurrentPrincipalSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        documents = [json.loads(p.read_text(encoding="utf-8")) for p in (ROOT / "spec/v1/artifacts/schemas").glob("*.json")]
        cls.registry = Registry().with_resources((x["$id"], Resource.from_contents(x)) for x in documents)

    def validator(self, name):
        return Draft202012Validator({"$ref": "https://arkret.org/v1/schemas/identity-resolution.schema.json#/$defs/" + name}, registry=self.registry)

    def outcome(self):
        return {"principal_control_realm_id": "ak:realm:AZocxLUuB-7lfxVbVJzNCcxSEn-aDa07Di6MnigFwGfd", "resolution_projection": {"did": "did:web:alice.example", "method_history_head": "sha256:" + "a" * 64, "version_id": "synthetic-jcs-sha256:" + "a" * 64, "resolution_event_ref": "ak:event:ARf0hBMoVkQqflOWgdkxNzM3DDLeIZcTJgfcuk16MrSh", "updated_at": "2026-09-10T00:00:00.000Z"}}

    def test_only_the_authenticated_session_selects_the_account(self):
        catalog = json.loads((ROOT / "spec/v1/artifacts/registry/contract-registry.json").read_text(encoding="utf-8"))
        operation = next(o for o in catalog["operation_registry"]["operations"]
                         if o["http"] == "GET /_arkret/self/account/current-principal")
        self.assertNotIn("request_schema_ref", operation)
        self.assertNotIn("requestBody", operation["http_binding"])
        self.assertFalse(operation["http_binding"]["parameters"])
        for name in ("request_id", "account_id"):
            self.assertFalse(self.validator("current_principal_response_body").is_valid(
                dict(self.outcome(), **{name: "unsolicited"})))

    def test_success_requires_pcr_and_complete_projection(self):
        validator = self.validator("current_principal_response_body")
        outcome = self.outcome()
        validator.validate(outcome)
        for key in outcome:
            changed = copy.deepcopy(outcome)
            del changed[key]
            self.assertFalse(validator.is_valid(changed))
        for key in outcome["resolution_projection"]:
            changed = copy.deepcopy(outcome)
            del changed["resolution_projection"][key]
            self.assertFalse(validator.is_valid(changed))

    def test_result_rejects_closure_and_lease(self):
        validator = self.validator("current_principal_response_body")
        for key in ["method_history_evidence", "projection_attestation", "accepted_seal", "expires_at", "profile", "observed_at"]:
            changed = self.outcome()
            changed[key] = None
            self.assertFalse(validator.is_valid(changed))

if __name__ == "__main__":
    unittest.main()
