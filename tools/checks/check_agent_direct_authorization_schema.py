"""Guard Agent admission claim shape and retirement of anonymous pairing."""

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "spec/v1/artifacts"


def read(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


class AgentDirectAuthorizationSchemaTest(unittest.TestCase):
    def test_submissions_use_separate_claim_and_signed_control_cas(self):
        dto = read("schemas/service-operation-dtos.schema.json")["$defs"]["EventAdmissionSubmission"]
        authorize = read("schemas/event-payload.schema.json")["$defs"]["agent_key_authorize_payload"]
        self.assertIn("agent_runtime_key_claim", dto["properties"])
        self.assertIn("expected_control_commit_id", authorize["required"])
        self.assertNotIn("agent_runtime_key_claim", authorize["properties"])
        self.assertNotIn("approval_evidence", authorize["properties"])
        self.assertFalse(dto["additionalProperties"])
        self.assertNotIn("expected_commit_id", dto["properties"])

    def test_read_projections_have_exact_discriminators(self):
        defs = read("schemas/agent-operations.schema.json")["$defs"]
        branches = defs["agent_get_response_body"]["oneOf"]
        projected = [defs[branch["$ref"].split("/")[-1]] for branch in branches]
        self.assertEqual([branch["properties"]["projection_kind"]["const"] for branch in projected],
                         ["controller", "issuer", "runtime_self"])
        for branch in projected:
            self.assertIn("projection_kind", branch["required"])
            self.assertFalse(branch["additionalProperties"])

    def test_runtime_requires_one_uncached_owner_chain_and_full_source(self):
        defs = read("schemas/agent-operations.schema.json")["$defs"]
        runtime = defs["agent_runtime_self_view"]
        fields = runtime["properties"]
        self.assertEqual(set(runtime["required"]), set(fields))
        self.assertEqual(fields["current_key_authorization"]["$ref"],
                         defs["agent_issuer_view"]["properties"]["current_key_authorization"]["$ref"])
        self.assertEqual(fields["endpoint_auth_bundle_id"]["$ref"],
                         "./common-ids.schema.json#/$defs/endpoint_auth_bundle_id")
        bundles = fields["endpoint_auth_bundles"]
        self.assertEqual(bundles["$ref"], "./endpoint-auth-bundle.schema.json#/$defs/dictionary")
        self.assertEqual(bundles["maxItems"], 1)
        self.assertEqual(read("schemas/endpoint-auth-bundle.schema.json")["$defs"]["dictionary"]["minItems"], 1)
        delivery = defs["agent_runtime_connection_config"]
        self.assertEqual(len(delivery["required"]), 8)
        self.assertEqual(set(delivery["properties"]), set(delivery["required"]))
        self.assertFalse(delivery["additionalProperties"])

    def test_no_agent_pairing_operations_remain(self):
        registry = read("registry/contract-registry.json")["operation_registry"]
        for row in registry["operations"]:
            with self.subTest(operation_id=row["operation_id"]):
                self.assertNotRegex(row["operation_id"], r"agent_pairing|pair_agent_key|agent\.command\.renew_pairing")
