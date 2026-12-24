"""Check the MIMI evidence projection and the signed receipt response contract."""

from copy import deepcopy
import json
import unittest

from cryptography.exceptions import InvalidSignature
if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.regenerate_foreign_human_signer_transcript import (
    KEY_A_SEED, ORIGIN_VM, ROOT, T, b64u, build_transcript, jcs, sign_ed25519,
    origin_signed, public_key, sha, unb64u,
)


ART = ROOT / 'spec/v1/artifacts'
GUARDS = ART / 'fixtures/mimi-admission-guards-fixture.json'
OUTCOME = 'https://arkret.org/v1/schemas/mimi-operations.schema.json#/$defs/mimi_submit_message_response_body'


def verify_signature(key, signature, payload):
    key.verify(unb64u(signature), jcs(payload))


def verify_liveness(key, attestation):
    unsigned = {k: v for k, v in attestation.items() if k != 'signature'}
    key.verify(unb64u(attestation['signature']), b'ak.endpoint_liveness_attestation.v1\n' + jcs(unsigned))


class MimiSubmitContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = json.loads(GUARDS.read_text(encoding='utf-8'))
        cls.vectors = fixture['account_device_projection_vectors']
        cls.transcript = build_transcript()
        cls.public_key = Ed25519PublicKey.from_public_bytes(unb64u(public_key(KEY_A_SEED)))
        schemas = (json.loads(path.read_text(encoding='utf-8')) for path in (ART / 'schemas').glob('*.schema.json'))
        cls.registry = Registry().with_resources((doc['$id'], Resource.from_contents(doc)) for doc in schemas)

    def projection(self, vector):
        # KAT for the projected request bytes. Independent authority and slot
        # verifiers supply the expected keys, never the received indices.
        transport = json.loads((ART / 'fixtures/detached-object-signature-kat-fixture.json').read_text(
            encoding='utf-8'))['owner_transfer']['transport']
        table = [transport[name]['service_resolution'] for name in vector['versions']]
        return {
            'event_submission': {'event': self.transcript['event']},
            **vector['additional_projected_members'],
            'service_resolutions': table,
        }

    def test_user_endpoint_dictionary_and_signed_reference(self):
        contract = json.loads((ART / 'schemas/mimi-operations.schema.json').read_text(
            encoding='utf-8'))['$defs']['mimi_submit_message_request_body']
        self.assertEqual(contract['properties']['endpoint_auth_bundles']['$ref'],
                         './endpoint-auth-bundle.schema.json#/$defs/dictionary')
        agent = json.loads((ART / 'schemas/agent-authority-evidence.schema.json').read_text(
            encoding='utf-8'))['$defs']['agent_producer_evidence']
        self.assertIn('endpoint_bundle_id', agent['required'])
        rules = [r for r in contract['allOf'] if 'endpoint_auth_bundles' in str(r)]
        self.assertTrue(rules)
        validator = Draft202012Validator({'allOf': rules})
        kat = json.loads((ART / 'fixtures/crypto-signature-fixture.json').read_text(
            encoding='utf-8'))['transcript_kats']
        anchor = deepcopy(kat['ak.endpoint_auth.account_generation_cert.v1']['carrier'])
        # Byte-projection vectors. Cryptographic chain and history replay
        # are exercised separately in test_endpoint_auth.
        bundle = {'account_id': anchor['account_id'], 'generation_entries': [
            {'certificate': anchor, 'policy_updates': []}], 'capability_certificates': []}
        identity = 'ak:endpoint_bundle:' + sha(bundle)
        entry = {'endpoint_bundle_id': identity, 'bundle': bundle}
        projection = dict(self.projection(self.vectors[0]), endpoint_auth_bundles=[entry])
        auth_event_id = self.transcript['origin_attestation']['device_authorize_event_id']
        attestation, _ = origin_signed(identity, auth_event_id)
        verify_liveness(self.public_key, attestation)
        evidence = {
            'endpoint_liveness_attestation': attestation,
            'service_resolution_index': 0,
        }
        original = dict(projection, producer_device_evidence=evidence)
        self.assertTrue(validator.is_valid(original))
        self.assertTrue(validator.is_valid({'producer_agent_evidence': {'endpoint_bundle_id': identity},
                                            'endpoint_auth_bundles': [entry]}))
        self.assertFalse(validator.is_valid(projection))
        self.assertFalse(validator.is_valid(dict(original, endpoint_auth_bundles=[entry, entry])))

        def resolve(rows, cache, minimum):
            if not rows and identity not in cache:
                return 'dependency_missing'
            if rows and len(rows) != 1:
                return 'schema_violation'
            row = rows[0] if rows else cache[identity]
            item = row['bundle']
            if (row['endpoint_bundle_id'] != identity or
                    'ak:endpoint_bundle:' + sha(item) != identity or
                    item['account_id'] != bundle['account_id'] or
                    item['generation_entries'][-1]['certificate']['device_generation'] < minimum):
                return 'invalid'
            return 'accepted'

        generation = anchor['device_generation']
        self.assertEqual(resolve([entry], {}, generation), 'accepted')
        self.assertEqual(resolve([], {identity: entry}, generation), 'accepted')
        self.assertEqual(resolve([], {}, generation), 'dependency_missing')
        self.assertEqual(resolve([entry], {}, generation + 1), 'invalid')
        for change in ('id', 'account', 'certificate'):
            altered = deepcopy(entry)
            if change == 'id':
                altered['endpoint_bundle_id'] = 'ak:endpoint_bundle:' + sha({})
            elif change == 'account':
                altered['bundle']['account_id'] = {}
            else:
                altered['bundle']['generation_entries'][0]['certificate']['anchor_signing_key'] = 'changed'
            self.assertEqual(resolve([altered], {}, generation), 'invalid')
            changed = dict(projection, endpoint_auth_bundles=[altered])
            self.assertNotEqual(sha(changed), sha(projection))
            self.assertNotEqual(sha(dict(original, endpoint_auth_bundles=[altered])), sha(original))

    def test_signed_projection_binds_both_mimi_branches(self):
        contract = json.loads((ART / 'schemas/mimi-operations.schema.json').read_text(
            encoding='utf-8'))['$defs']['mimi_submit_message_request_body']
        # Check the table schema and the cross-field clauses separately from
        # the original event/attestation schemas. These are byte-projection KATs.
        table = deepcopy(contract['properties']['service_resolutions'])
        table['items']['$ref'] = table['items']['$ref'].replace('./', 'https://arkret.org/v1/schemas/')
        evidence = json.loads((ART / 'schemas/account-device-signer-evidence.schema.json').read_text(
            encoding='utf-8'))['$defs']['forward_account_device_signer_evidence']
        index_schema = evidence['properties']['service_resolution_index']
        validator = Draft202012Validator({
            'properties': {'service_resolutions': table,
                           'producer_device_evidence': {'properties': {'service_resolution_index': index_schema}}},
            'allOf': [rule for rule in contract['allOf'] if 'service_resolutions' in str(rule)],
        }, registry=self.registry)
        self.assertTrue(validator.is_valid({}))
        self.assertEqual({v['id'] for v in self.vectors}, {
            'without_encrypted_slots', 'with_encrypted_slots', 'alternate_device_version'})
        for vector in self.vectors:
            with self.subTest(vector['id']):
                projection = self.projection(vector)
                rows = projection['service_resolutions']
                versions = [r['method_history_evidence']['boundary']['to_version_id'] for r in rows]
                self.assertEqual(len(set(versions)), len(versions))
                self.assertEqual(len({r['service_id'] for r in rows}), 1)
                index = vector['device_index']
                self.assertEqual(index, len(rows) - 1)
                device = {'service_resolution_index': index}
                body = dict(projection, producer_device_evidence=device)
                validator.validate(body)
                self.assertFalse(validator.is_valid(projection))
                self.assertFalse(validator.is_valid({'producer_device_evidence': device}))
                self.assertFalse(validator.is_valid(dict(body, service_resolutions=rows + [rows[0]])))
                for bad_index in [1 - index, 2]:
                    changed = dict(body, producer_device_evidence={'service_resolution_index': bad_index})
                    self.assertFalse(validator.is_valid(changed))
                    del changed['producer_device_evidence']
                    self.assertEqual(sha(changed), vector['forward_body_digest'])
                self.assertEqual(sha(projection), vector['forward_body_digest'])
                attestation = deepcopy(self.transcript['origin_attestation'])
                self.assertEqual(attestation['signature'], vector['origin_signature'])
                verify_liveness(self.public_key, attestation)
                mutations = [{k: v for k, v in projection.items() if k != name} for name in projection]
                if len(rows) > 1:
                    mutations.append(dict(projection, service_resolutions=rows[::-1]))
                for name in ['service_id', 'version']:
                    altered = deepcopy(projection)
                    row = altered['service_resolutions'][0]
                    if name == 'service_id':
                        row['service_id'] = 'ak:did_core:web:wrong.example'
                    else:
                        row['method_history_evidence']['boundary']['to_version_id'] = 'substituted'
                    mutations.append(altered)
                for changed in mutations:
                    self.assertNotEqual(sha(changed), vector['forward_body_digest'])
                for field, value in [
                    ('endpoint_bundle_id', 'ak:endpoint_bundle:' + sha({})),
                    ('device_authorize_event_id', self.transcript['alternate_authentic_origin_attestation']['device_authorize_event_id']),
                ]:
                    wrong_attestation = dict(attestation, **{field: value})
                    with self.assertRaises(InvalidSignature):
                        verify_liveness(self.public_key, wrong_attestation)

    def test_delivery_requires_one_original_signed_receipt(self):
        event = self.transcript['event']
        receipt = {
            'receipt_kind': 'content_mapping_receipt',
            'profile': 'ak.profile.mimi_interop.v1',
            'mimi_room_uri': 'mimi://example.com/rooms/example',
            'source_format': 'application/vnd.arkret.content+json',
            'target_format': 'ak.message.create',
            'original_envelope_digest': sha({'event_submission': {'event': event}}),
            'mapped_operation_id': 'example',
            'mapped_event_id': event['event_id'],
        }
        binding = {'context': 'ak.mimi_content_mapping_receipt_proof.v1', **receipt}
        proof = {
            'verification_method': ORIGIN_VM, 'created_at': T,
            'payload_digest': sha(binding), 'signature': b64u(sign_ed25519(b64u(KEY_A_SEED), jcs(binding))),
        }
        verify_signature(self.public_key, proof['signature'], binding)
        validator = Draft202012Validator({'$ref': OUTCOME}, registry=self.registry)
        for status in ['accepted', 'partial', 'rejected']:
            body = {'delivery': {'status': status}}
            signed = dict(receipt, proof=proof)
            self.assertEqual(validator.is_valid(body), status == 'rejected', status)
            self.assertEqual(validator.is_valid(dict(body, content_mapping_receipt=signed)), status != 'rejected', status)
            self.assertFalse(validator.is_valid(dict(body, content_mapping_receipt=receipt)), status)
        with self.assertRaises(InvalidSignature):
            verify_signature(self.public_key, proof['signature'],
                             {'context': binding['context'], 'receipt': receipt})
        changed = dict(receipt, mapped_operation_id='substitute')
        with self.assertRaises(InvalidSignature):
            verify_signature(self.public_key, proof['signature'], dict(binding, mapped_operation_id=changed['mapped_operation_id']))
