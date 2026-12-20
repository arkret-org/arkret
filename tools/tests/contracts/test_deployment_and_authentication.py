"""Exercise role multiplicity, transport alternatives and same-instance proof aliases."""
import unittest

from tools.artifact_lint.authentication_branches import authentication_errors
from tools.artifact_lint.core import TOOLS_ROOT
from tools.artifact_lint.foundation import deployment_errors
from tools.tests.contracts.test_transcript_descriptors import document


class DeploymentAndAuthentication(unittest.TestCase):
    def test_minimum_roles_and_overlap(self):
        registry = document("registry/operation-registry.json")
        for mutation in ("duplicate", "wrong direction", "missing MIMI", "capture leak"):
            profiles = document("profiles/conformance-profiles.json")
            rows = profiles["profile_requirements"]
            station = rows["ak.profile.station.v1"]["conditional_operation_requirements"]
            with self.subTest(mutation=mutation):
                self.assertFalse(list(deployment_errors(registry, profiles)))
                if mutation == "duplicate":
                    station["ice"]["provide"] *= 2
                elif mutation == "wrong direction":
                    rows["ak.profile.agent_runtime.v1"]["operation_requirements"][1]["direction"] = "provide"
                elif mutation == "missing MIMI":
                    rows["ak.profile.mimi_interop.v1"]["operation_requirements"].pop()
                else:
                    row = rows["ak.profile.media_service_binding.v1"]
                    row["operation_requirements"].extend(row["conditional_operation_requirements"]["capture"]["operations"])
                self.assertTrue(list(deployment_errors(registry, profiles)))

    def test_reject_lost_transport_or_copy_cycle(self):
        import json
        inventory = json.loads((TOOLS_ROOT / "data/registries/authentication-branches.json").read_text())
        ops = document("registry/operation-registry.json")["operations"]
        schemes = document("registry/contract-registry.json")["http_openapi"]["document"]["components"]["securitySchemes"]
        domains = document("registry/proof-context-registry.json")["domain_separations"]
        payload = document("schemas/event-payload.schema.json")["$defs"]["device_authorize_payload"]
        cert = document("schemas/endpoint-auth-bundle.schema.json")["$defs"]["endpoint_capability_certificate"]

        def errors():
            return list(authentication_errors(ops, schemes, domains, payload, cert, inventory))

        self.assertFalse(errors())
        status = next(op for op in ops if op["operation_id"].endswith("erasure_request.resource.get.v1"))
        security = status["http_binding"]["security"][0]
        security.pop("DpopProof")
        self.assertTrue(errors())
        security["DpopProof"] = []
        self.assertFalse(errors())
        branches = inventory["device_authorize_payload"]
        target = branches["reconfirmation"]["./device_signature"]["copied_signature_source"]
        branches["reconfirmation"][target] = {"copied_signature_source": "./device_signature"}
        self.assertTrue(any("cyclic" in error for error in errors()))
