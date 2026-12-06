#!/usr/bin/env python3
from __future__ import annotations

import unittest
import copy

import yaml

from tools import artifact_pipeline
from tools.openapi_projection import project


class OpenApiPolicyProjectionTests(unittest.TestCase):
    def test_body_schema_tracks_the_operation_source_and_rejects_parallel_http_catalog(self):
        catalog = {
            'operation_registry': {
                'high_security_session_authentication_policy': {
                    'applies_to_operation_id_prefix': 'ak.self.', 'protected_operation_default': 'required'},
                'operations': [{
                    'operation_id': 'ak.self.example.command.submit.v1', 'http': 'POST /example',
                    'request_schema_ref': 'schemas/example.schema.json#/$defs/first',
                    'http_binding': {'requestBody': {'content': {
                        'application/json': {'operation_schema': 'request'}}}, 'responses': {'204': {'description': 'Done'}}},
                }],
            },
            'http_openapi': {'document': {'info': {}}, 'path_items': {}},
        }
        def request_ref(source):
            operation = yaml.safe_load(project(source, '1.0.0-candidate'))['paths']['/example']['post']
            return operation['requestBody']['content']['application/json']['schema']['$ref']
        self.assertEqual(request_ref(catalog), '../schemas/example.schema.json#/$defs/first')
        catalog['operation_registry']['operations'][0]['request_schema_ref'] = 'schemas/example.schema.json#/$defs/second'
        self.assertEqual(request_ref(catalog), '../schemas/example.schema.json#/$defs/second')
        stale = copy.deepcopy(catalog)
        stale['http_openapi']['operations'] = {}
        with self.assertRaisesRegex(ValueError, 'canonical operation rows'):
            project(stale, '1.0.0-candidate')

    def test_projection_uses_canonical_binding_and_policy(self) -> None:
        catalog = {
            "operation_registry": {
                "high_security_session_authentication_policy": {
                    "applies_to_operation_id_prefix": "ak.self.",
                    "protected_operation_default": "rfc9421_session_public_key_required",
                },
                "operations": [
                    {"operation_id": "ak.self.example.read.list.v1", "http": "GET /_arkret/self/examples",
                     "http_binding": {
                         "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer"}}],
                         "responses": {"200": {"openapi_reference": "#/components/responses/Result"}},
                     }}
                ],
            },
            "http_openapi": {
                "document": {"openapi": "3.2.0", "info": {"title": "Arkret Service API"}},
                "path_items": {},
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
