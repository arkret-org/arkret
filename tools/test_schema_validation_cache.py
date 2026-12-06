"""Cache reuse must preserve reference versions and checkout-local bases."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.artifact_lint import core


class SchemaValidationCacheTest(unittest.TestCase):
    def make_graph(self, directory, constant):
        artifacts = Path(directory) / 'artifacts'
        schemas = artifacts / 'schemas'
        schemas.mkdir(parents=True)
        for name, body in {
            'request.schema.json': {'$ref': './value.schema.json'},
            'value.schema.json': {'const': constant},
        }.items():
            (schemas / name).write_text(json.dumps({
                '$schema': 'https://json-schema.org/draft/2020-12/schema',
                '$id': 'https://arkret.org/v1/schemas/' + name, **body,
            }), encoding='utf-8')
        return artifacts, schemas / 'request.schema.json'

    def test_unchanged_graph_reuses_validator_and_registry(self):
        with tempfile.TemporaryDirectory() as directory:
            artifacts, request = self.make_graph(directory, 'first')
            with patch.object(core, 'ARTIFACTS', artifacts):
                first = core.schema_validator(request, '')
                self.assertIs(first, core.schema_validator(request, ''))
                self.assertIs(core.build_schema_registry(), core.build_schema_registry())
                self.assertTrue(first.is_valid('first'))
                self.assertFalse(first.is_valid('other'))

    def test_referenced_schema_mutation_invalidates_cached_graph(self):
        with tempfile.TemporaryDirectory() as directory:
            artifacts, request = self.make_graph(directory, 'first')
            with patch.object(core, 'ARTIFACTS', artifacts):
                first = core.schema_validator(request, '')
                value = artifacts / 'schemas/value.schema.json'
                body = json.loads(value.read_text(encoding='utf-8'))
                body['const'] = 'second-value'
                value.write_text(json.dumps(body), encoding='utf-8')
                second = core.schema_validator(request, '')
                self.assertIsNot(first, second)
                self.assertTrue(second.is_valid('second-value'))
                self.assertFalse(second.is_valid('first'))
                self.assertTrue(first.is_valid('first'))

    def test_same_schema_id_in_another_checkout_keeps_its_own_base(self):
        with tempfile.TemporaryDirectory() as left, tempfile.TemporaryDirectory() as right:
            artifacts_a, request_a = self.make_graph(left, 'left')
            artifacts_b, request_b = self.make_graph(right, 'right')
            with patch.object(core, 'ARTIFACTS', artifacts_a):
                a = core.schema_validator(request_a, '')
            with patch.object(core, 'ARTIFACTS', artifacts_b):
                b = core.schema_validator(request_b, '')
            self.assertTrue(a.is_valid('left'))
            self.assertFalse(a.is_valid('right'))
            self.assertTrue(b.is_valid('right'))
            self.assertFalse(b.is_valid('left'))
