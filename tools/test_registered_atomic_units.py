"""Reject widening the surviving registered atomic boundaries."""
import copy
import json
import unittest
from tools.artifact_lint.registered_atomic_units import CONTRACT, SCHEMA, contract_errors

class RegisteredAtomicUnitsTest(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads(CONTRACT.read_text(encoding='utf-8'))
        self.schema = json.loads(SCHEMA.read_text(encoding='utf-8'))
    def test_registered_units_are_closed(self):
        self.assertEqual([], contract_errors(self.catalog, self.schema))
    def test_unregistered_unit_is_rejected(self):
        row = copy.deepcopy(self.catalog['atomic_unit_registry']['units'][0])
        row['unit_kind'] = 'arbitrary_event_batch'
        self.catalog['atomic_unit_registry']['units'].append(row)
        self.assertTrue(contract_errors(self.catalog, self.schema))
    def test_cross_stream_claim_is_rejected(self):
        self.catalog['atomic_unit_registry']['units'][-1]['same_realm_stream'] = False
        self.assertTrue(contract_errors(self.catalog, self.schema))
    def test_replication_cannot_introduce_first_admission(self):
        self.schema['$defs']['peer_registered_atomic_unit']['oneOf'].append({'$ref': '#/$defs/ordinary_realm_bootstrap_unit_submission'})
        self.assertTrue(contract_errors(self.catalog, self.schema))

    def test_registered_boundary_fixture_mutations(self):
        fixture = json.loads((CONTRACT.parent.parent / 'fixtures/registered-atomic-units-fixture.json').read_text(encoding='utf-8'))
        for case in fixture['cases']:
            with self.subTest(case=case['name']):
                catalog, schema = copy.deepcopy(self.catalog), copy.deepcopy(self.schema)
                mutation = case['mutation']
                if mutation == 'unregistered_unit':
                    row = copy.deepcopy(catalog['atomic_unit_registry']['units'][0])
                    row['unit_kind'] = 'arbitrary_batch'
                    catalog['atomic_unit_registry']['units'].append(row)
                elif mutation == 'cross_stream':
                    catalog['atomic_unit_registry']['units'][-1]['same_realm_stream'] = False
                elif mutation == 'partial_acceptance':
                    catalog['atomic_unit_registry']['units'][-1]['all_or_nothing'] = False
                elif mutation == 'wrong_retry_identity':
                    catalog['atomic_unit_registry']['units'][-1]['replay_fence'] = 'transport_retry_only'
                elif mutation == 'first_admission_replica':
                    schema['$defs']['peer_registered_atomic_unit']['oneOf'].append({'$ref': '#/$defs/ordinary_realm_bootstrap_unit_submission'})
                elif mutation != 'none':
                    self.fail('unregistered fixture mutation: ' + mutation)
                self.assertEqual(case['expect_valid'], not contract_errors(catalog, schema))
