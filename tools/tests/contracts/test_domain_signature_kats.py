"""Verify LF vectors, original projections and rejection of old NUL bytes."""
import base64
import copy
import json
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.lib.domain_signature_kats import ROOT, b64, build, canonical, unsigned


class DomainSignatureKatTest(unittest.TestCase):
    def test_six_registered_domains_bind_the_exact_lf_projection(self):
        artifacts = ROOT / 'spec/v1/artifacts'
        fixture = json.loads((artifacts / 'fixtures/crypto-signature-fixture.json').read_text(encoding='utf-8'))
        rows = fixture['domain_separation_kats']
        self.assertEqual(build(), rows)
        self.assertEqual(6, len(rows))
        documents = [json.loads(path.read_text(encoding='utf-8')) for path in (artifacts / 'schemas').glob('*.json')]
        registry = Registry().with_resources((doc['$id'], Resource.from_contents(doc)) for doc in documents)
        contexts = json.loads((artifacts / 'registry/proof-context-registry.json').read_text(encoding='utf-8'))
        domains = {row['domain']: row for row in contexts['domain_separations']}
        for row in rows:
            with self.subTest(domain=row['domain']):
                schema, _, fragment = row['schema_ref'].partition('#')
                validator = Draft202012Validator({'$ref': 'https://arkret.org/v1/schemas/' + schema.rsplit('/', 1)[-1] + '#' + fragment}, registry=registry)
                self.assertEqual([], list(validator.iter_errors(row['signed_object'])))
                host = unsigned(row['signed_object'], row['nested_join_proof'])
                self.assertEqual(canonical(host).hex(), row['unsigned_canonical_hex'])
                self.assertEqual(domains[row['domain']]['prefix_bytes_hex'], row['prefix_hex'])
                proof = (row['signed_object']['join_context'] if row['nested_join_proof'] else row['signed_object'])['proof']
                header, empty, encoded = proof['jws'].split('.')
                self.assertEqual('', empty)
                signature = base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4))
                key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(row['public_key_hex']))
                key.verify(signature, bytes.fromhex(row['jws_signing_input_hex']))
                old_input = (header + '.' + b64(row['domain'].encode('ascii') + b'\0' + canonical(host))).encode('ascii')
                with self.assertRaises(InvalidSignature):
                    key.verify(signature, old_input)
                changed = copy.deepcopy(host)
                changed['unbound_extra'] = True
                with self.assertRaises(InvalidSignature):
                    key.verify(signature, (header + '.' + b64(row['domain'].encode('ascii') + b'\n' + canonical(changed))).encode('ascii'))
