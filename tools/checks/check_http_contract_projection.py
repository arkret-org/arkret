"""Check the published HTTP responses and operation idempotency carriers."""

import copy
import json
import unittest

import yaml

from tools.pipeline.operation_http_contract import idempotency_carrier, schema_documents
from tools.pipeline.openapi_projection import decode_openapi
from tools.checks.check_mls_claim_finality_contract import ART, fixture


class HttpContractProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = fixture('protocol-edge-cases')
        catalog = json.loads((ART / 'registry/contract-registry.json').read_text(encoding='utf-8'))
        cls.canonical = {row['operation_id']: row for row in catalog['operation_registry']['operations']}
        cls.shared = decode_openapi(catalog['http_openapi']['path_items'])
        registry = json.loads((ART / 'registry/operation-registry.json').read_text(encoding='utf-8'))
        cls.registry = {row['operation_id']: row for row in registry['operations']}
        cls.openapi = yaml.safe_load((ART / 'openapi/arkret-service-api.openapi.yaml').read_text(encoding='utf-8'))
        cls.paths = cls.openapi['paths']

    def operation(self, operation_id):
        method, path = self.canonical[operation_id]['http'].split()
        return self.paths[path][method.lower()]

    def test_http_errors_blob_download_and_head_metadata(self):
        for case in self.vectors['http_error_projection']:
            with self.subTest(operation=case['operation_id']):
                operation = self.operation(case['operation_id'])
                responses = operation['responses']
                for status in case.get('expected_problem_statuses', []):
                    self.assertIn('application/problem+json', responses[status]['content'])
                if success := case.get('expected_success_statuses'):
                    self.assertEqual(set(success), {status for status in responses if status.startswith('2')})
                if media_type := case.get('success_media_type'):
                    for status in case['expected_success_statuses']:
                        self.assertEqual(responses[status]['content'][media_type]['schema'],
                                         {'type': 'string', 'format': 'binary'})
                if case.get('direct_blob_delivery'):
                    self.assertFalse(any(status.startswith('3') for status in responses))
                    for response in responses.values():
                        self.assertNotIn('location', {name.lower() for name in response.get('headers', {})})
                    self.assertNotIn('Content-Range', responses['200']['headers'])
                    if '206' in responses:
                        self.assertTrue(responses['206']['headers']['Content-Range']['required'])
                for status in case.get('excluded_statuses', []):
                    self.assertNotIn(status, responses)
                if bodyless := case.get('expected_bodyless_statuses'):
                    self.assertTrue(set(bodyless) <= responses.keys())
                    self.assertTrue(all('content' not in response for response in responses.values()))
                    self.assertIn('Retry-After', responses['429']['headers'])
                    for header in case['expected_metadata_headers']:
                        self.assertTrue(responses['200']['headers'][header]['required'])
                    self.assertFalse(responses['404'].get('headers'))

    def test_http_429_always_requires_retry_after(self):
        for operation_id in self.canonical:
            with self.subTest(operation=operation_id):
                responses = self.operation(operation_id)['responses']
                if '503' in responses:
                    unavailable = responses['503']
                    if '$ref' in unavailable:
                        unavailable = self.openapi['components']['responses'][unavailable['$ref'].split('/')[-1]]
                    self.assertEqual(unavailable['headers']['Retry-After'], {'$ref': '#/components/headers/RetryAfter'})
                if '429' not in responses:
                    continue
                response = responses['429']
                if ref := response.get('$ref'):
                    prefix = '#/components/responses/'
                    self.assertTrue(ref.startswith(prefix))
                    response = self.openapi['components']['responses'][ref.removeprefix(prefix)]
                self.assertTrue(response['headers']['Retry-After']['required'])

    def test_carriers_cover_exact_active_set_and_reject_invalid_catalogs(self):
        documents = schema_documents(ART / 'schemas')
        self.assertEqual(self.canonical.keys(), self.registry.keys())
        for operation_id, row in self.canonical.items():
            with self.subTest(operation=operation_id):
                path = row['http'].split()[1]
                carrier = idempotency_carrier(row, self.shared.get(path, {}), documents)
                self.assertEqual(self.registry[operation_id].get('idempotency_carrier'), carrier)
                self.assertEqual(self.operation(operation_id).get('x-arkret-idempotency-carrier'), carrier)
                self.assertEqual(carrier is not None, row.get('idempotency_mechanism') == 'idempotency_key')
        for case in self.vectors['idempotency_carrier_projection']:
            with self.subTest(case=case):
                row = copy.deepcopy(self.canonical[case['operation_id']])
                path = row['http'].split()[1]
                if mutation := case.get('binding_mutation'):
                    parameters = row['http_binding'].setdefault('parameters', [])
                    if mutation == 'add_header':
                        parameters.append({'in': 'header', 'name': 'Idempotency-Key'})
                    else:
                        self.assertEqual(mutation, 'remove_header')
                        parameters[:] = [item for item in parameters if item.get('name') != 'Idempotency-Key']
                    with self.assertRaisesRegex(ValueError, case['expected_error']):
                        idempotency_carrier(row, self.shared.get(path, {}), documents)
                else:
                    self.assertEqual(case['expected_carrier'], self.registry[case['operation_id']].get('idempotency_carrier'))
