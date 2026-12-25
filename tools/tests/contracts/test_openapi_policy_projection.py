#!/usr/bin/env python3
from __future__ import annotations

import unittest
import copy

import yaml

from tools import artifact_pipeline
from tools.pipeline.openapi_projection import project


class OpenApiPolicyProjectionTests(unittest.TestCase):
    def test_body_schema_tracks_the_operation_source_and_rejects_parallel_http_catalog(self):
        catalog = {
            'operation_registry': {
                'high_security_session_authentication_policy': {
                    'applies_to_operation_id_prefix': 'ak.self.', 'protected_operation_default': 'required'},
                'operations': [{
                    'operation': 'ak.self.example.command.submit.v1', 'http': 'POST /example',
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

        for duplicate_path in ('/example/{item_id}', '/example/{other_id}'):
            with self.subTest(duplicate_path=duplicate_path):
                ambiguous = copy.deepcopy(catalog)
                operations = ambiguous['operation_registry']['operations']
                operations[0]['http'] = 'POST /example/{item_id}'
                operations.append({
                    **operations[0],
                    'operation': 'ak.self.example.command.replace.v1',
                    'http': 'POST ' + duplicate_path,
                })
                with self.assertRaisesRegex(ValueError, 'ambiguous HTTP binding'):
                    project(ambiguous, '1.0.0-candidate')

    def test_projection_uses_canonical_binding_and_policy(self) -> None:
        catalog = {
            "operation_registry": {
                "high_security_session_authentication_policy": {
                    "applies_to_operation_id_prefix": "ak.self.",
                    "protected_operation_default": "rfc9421_session_public_key_required",
                },
                "operations": [
                    {"operation": "ak.self.example.read.list.v1", "http": "GET /_arkret/self/examples", "body_class": "non_streaming_json", "body_class": "non_streaming_json",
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
        error_mapping = {
            "http_projection": {"all_bindings": [], "issuance_operations": []},
            "operations": [{"operation": "ak.self.example.read.list.v1",
                            "operation_specific": ["not_found", "audit_reason", "service_failure"]}],
        }
        error_registry = {"reason_codes": [], "codes": [
            {"code": "query_invalid", "http_status": 400, "status": "active", "scope": "both"},
            {"code": "not_found", "http_status": 404, "status": "active", "scope": "both"},
            {"code": "service_failure", "http_status": 502, "status": "active", "scope": "service_call"},
        ]}
        result = yaml.safe_load(project(catalog, artifact_pipeline.current_release_tag()[1:],
                                        error_mapping=error_mapping, error_registry=error_registry))
        self.assertEqual(result["info"]["version"], artifact_pipeline.current_release_tag()[1:])
        self.assertEqual(result["x-arkret-high-security-session-authentication-policy"], {
            "applies_to_operation_id_prefix": "ak.self.",
            "protected_operation_default": "rfc9421_session_public_key_required",
            "new_operations_fail_closed": True,
        })
        operation = result["paths"]["/_arkret/self/examples"]["get"]
        self.assertEqual(operation["operationId"], "ak.self.example.read.list.v1")
        self.assertEqual([p["name"] for p in operation["parameters"]], ["limit"])
        self.assertEqual(operation["responses"]["200"]["$ref"], "#/components/responses/Result")
        self.assertEqual(set(operation["responses"]), {"200", "400", "404", "502"})
        self.assertIn("application/problem+json", operation["responses"]["404"]["content"])


if __name__ == "__main__":
    unittest.main()
