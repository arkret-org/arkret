"""Check the MIMI evidence projection and the signed receipt response contract."""

from copy import deepcopy
import json
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.regenerate_foreign_human_signer_transcript import (
    DEVICE, KEY_A_SEED, ORIGIN_VM, ROOT, T, b64u, build_transcript, jcs, jws,
    origin_signed, public_key, sha, unb64u,
)


ART = ROOT / 'spec/v1/artifacts'
GUARDS = ART / 'fixtures/mimi-admission-guards-fixture.json'
OUTCOME = 'https://arkret.org/v1/schemas/mimi-operations.schema.json#/$defs/mimi_submit_message_response_body'


def verify_signature(key, signature, payload):
    header, _, signature = signature.split('.')
    key.verify(unb64u(signature), f'{header}.{b64u(jcs(payload))}'.encode('ascii'))


class MimiSubmitContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = json.loads(GUARDS.read_text(encoding='utf-8'))
        cls.vectors = fixture['account_device_projection_vectors']
        cls.transcript = build_transcript()
        cls.public_key = Ed25519PublicKey.from_public_bytes(unb64u(public_key(KEY_A_SEED)))
        schemas = (json.loads(path.read_text(encoding='utf-8')) for path in (ART / 'schemas').glob('*.schema.json'))
        cls.registry = Registry().with_resources((doc['$id'], Resource.from_contents(doc)) for doc in schemas)

    def test_signed_projection_binds_both_mimi_branches(self):
        event = self.transcript['event']
        for vector in self.vectors:
            with self.subTest(vector['id']):
                projection = {
                    'sender_actor_id': event['actor_id'],
                    'sender_endpoint': {'kind': 'device', 'device_id': DEVICE},
                    'event_submission': {'event': event},
                    **vector['additional_projected_members'],
                }
                self.assertEqual(sha(projection), vector['forward_body_digest'])
                core = deepcopy(self.transcript['origin_attestation']['attestation'])
                core['event_authorization']['forward_body_digest'] = vector['forward_body_digest']
                evidence, binding = origin_signed(core)
                self.assertEqual(evidence['proof']['jws'], vector['origin_jws'])
                verify_signature(self.public_key, vector['origin_jws'], binding)
                for field in projection:
                    changed = {key: value for key, value in projection.items() if key != field}
                    wrong_core = deepcopy(core)
                    wrong_core['event_authorization']['forward_body_digest'] = sha(changed)
                    _, wrong_binding = origin_signed(wrong_core)
                    with self.assertRaises(InvalidSignature):
                        verify_signature(self.public_key, vector['origin_jws'], wrong_binding)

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
        binding = {'context': 'ak.mimi_content_mapping_receipt_proof.v1', 'receipt': receipt}
        proof = {
            'verification_method': ORIGIN_VM, 'created_at': T,
            'payload_digest': sha(binding), 'signature': jws(binding, KEY_A_SEED).split('..')[1],
        }
        verify_signature(self.public_key, 'eyJhbGciOiJFZDI1NTE5In0..'+proof['signature'], binding)
        validator = Draft202012Validator({'$ref': OUTCOME}, registry=self.registry)
        for status in ['accepted', 'partial', 'rejected']:
            body = {'delivery': {'status': status}}
            signed = dict(receipt, proof=proof)
            self.assertEqual(validator.is_valid(body), status == 'rejected', status)
            self.assertEqual(validator.is_valid(dict(body, content_mapping_receipt=signed)), status != 'rejected', status)
            self.assertFalse(validator.is_valid(dict(body, content_mapping_receipt=receipt)), status)
        changed = dict(receipt, mapped_operation_id='substitute')
        with self.assertRaises(InvalidSignature):
            verify_signature(self.public_key, 'eyJhbGciOiJFZDI1NTE5In0..'+proof['signature'], dict(binding, receipt=changed))
