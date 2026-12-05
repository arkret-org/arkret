#!/usr/bin/env python3
from __future__ import annotations

import unittest

import yaml

from tools import artifact_pipeline


class OpenApiPolicyProjectionTests(unittest.TestCase):
    def test_projection_uses_canonical_binding_and_policy(self) -> None:
        catalog = {
            "operation_registry": {
                "high_security_session_authentication_policy": {
                    "applies_to_operation_id_prefix": "ak.self.",
                    "protected_operation_default": "rfc9421_session_public_key_required",
                },
                "operations": [
                    {"operation_id": "ak.self.example.read.list.v1", "http": "GET /_arkret/self/examples"}
                ],
            },
            "http_openapi": {
                "document": {"openapi": "3.2.0", "info": {"title": "Arkret Service API"}},
                "path_items": {},
                "operations": {
                    "ak.self.example.read.list": {
                        "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer"}}],
                        "responses": {"200": {"openapi_reference": "#/components/responses/Result"}},
                    }
                },
            },
        }
        result = yaml.safe_load(artifact_pipeline.projected_openapi_text(catalog))
        self.assertEqual(result["info"]["version"], artifact_pipeline.current_release_tag()[1:])
        self.assertEqual(result["x-arkret-high-security-session-authentication-policy"], {
            "applies_to_operation_id_prefix": "ak.self.",
            "protected_operation_default": "rfc9421_session_public_key_required",
            "new_operations_fail_closed": True,
        })
        operation = result["paths"]["/_arkret/self/examples"]["get"]
        self.assertEqual(operation["operationId"], "ak.self.example.read.list")
        self.assertEqual(operation["parameters"][0]["schema"]["const"], "ak.self.example.read.list.v1")
        self.assertEqual(operation["parameters"][1]["name"], "limit")
        self.assertEqual(operation["responses"]["200"]["$ref"], "#/components/responses/Result")


if __name__ == "__main__":
    unittest.main()
