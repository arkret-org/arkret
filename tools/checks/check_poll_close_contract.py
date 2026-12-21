"""Execute the Poll close envelope known answers and local reduction cases."""

import json
import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.lib.content_history import aad, content_key, content_root, jcs, key_commitment, root_ref, unb64
from tools.generators.regenerate_human_pcr_registration_anchor import canonical, b64u, sign_raw, event_identity
from tools.checks.check_mls_join_finality_contract import ART, fixture


class PollCloseContractTests(unittest.TestCase):
    def test_local_close_uses_verified_target_and_accepted_position(self):
        def reduce_close(target, own_poll, close_position, votes):
            if target in ('missing', 'decryption_pending'):
                return 'pending', votes
            if target != 'verified_poll' or not own_poll:
                return 'ignored', votes
            return 'applied', [vote for vote in votes if vote < close_position]

        for case in fixture('message-poll-reducer')['cases']:
            if 'close_stream_position' not in case:
                continue
            with self.subTest(case=case['case']):
                position, votes = case['close_stream_position'], case['vote_stream_positions']
                own_poll = case.get('actor_is_poll_creator', True)
                result, counted = reduce_close(case['target'], own_poll, position, votes)
                self.assertEqual(result, case['expected']['local_status'])
                self.assertEqual(counted, case['expected']['counted_vote_positions'])
                if resolved := case.get('resolved_target'):
                    result, counted = reduce_close(resolved, own_poll, position, votes)
                    self.assertEqual(result, 'applied')
                    self.assertEqual(counted, case['expected']['recomputed_vote_positions'])

    def test_encrypted_close_known_answers(self):
        documents = [json.loads(path.read_text(encoding='utf-8')) for path in (ART / 'schemas').glob('*.json')]
        registry = Registry().with_resources((doc['$id'], Resource.from_contents(doc)) for doc in documents)

        def validator(definition):
            return Draft202012Validator({'$ref': 'https://arkret.org/v1/schemas/event-payload.schema.json#/$defs/'
                                         + definition}, registry=registry)

        vector = fixture('message-poll-reducer')['encrypted_close_kat']
        source = fixture('content-history')['kat']
        event = vector['event_input']
        envelope = event['payload']['encrypted_content']
        self.assertTrue(validator('poll_close_payload').is_valid(event['payload']))
        self.assertEqual(set(event['payload']), {'strand_id', 'encrypted_content'})
        event_id, digest, _ = event_identity(canonical(event), 1)
        self.assertEqual(event_id, vector['event_id'])
        self.assertEqual(digest, vector['signature_input']['event_digest'])
        self.assertEqual(event['actor_id'], vector['signature_input']['actor_id'])
        self.assertEqual(b64u(sign_raw(bytes.fromhex(source['signing_seed_hex']), jcs(vector['signature_input']))),
                         vector['producer_signature'])
        context = vector['content_context']
        root = content_root(bytes.fromhex(source['exporter_secret_hex']), vector['root_context'])
        expected_root = root_ref(root, vector['root_context'])
        self.assertEqual(context['root_ref'], expected_root)
        self.assertEqual(envelope['encryption_context']['root_ref'], expected_root)
        self.assertEqual(envelope['encryption_context']['protection']['root_refs'], [expected_root])
        key = content_key(root, context)
        self.assertEqual(key.hex(), vector['key_hex'])
        self.assertEqual(key_commitment(key, context), envelope['encryption_context']['key_commitment'])
        associated = aad(event, envelope)
        self.assertEqual(associated.hex(), vector['aad_hex'])
        aead = AESGCM(key)
        ciphertext = unb64(envelope['ciphertext'])
        plaintext = aead.decrypt(bytes(12), ciphertext, associated)
        self.assertEqual(plaintext.hex(), vector['plaintext_hex'])
        self.assertEqual(jcs(json.loads(plaintext)), plaintext)
        self.assertTrue(validator('poll_close_plaintext').is_valid(json.loads(plaintext)))
        wrong_type = dict(envelope, content_type=vector['wrong_content_type'])
        self.assertFalse(validator('poll_close_payload').is_valid(dict(event['payload'], encrypted_content=wrong_type)))
        wrong_kind = dict(event, kind=vector['wrong_outer_kind'])
        for bad_aad in (aad(event, wrong_type), aad(wrong_kind, envelope)):
            with self.assertRaises(InvalidTag):
                aead.decrypt(bytes(12), ciphertext, bad_aad)
        invalid = aead.decrypt(bytes(12), unb64(vector['invalid_plaintext_ciphertext']), associated)
        self.assertFalse(validator('poll_close_plaintext').is_valid(json.loads(invalid)))
