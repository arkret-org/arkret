"""Check J-bound admission receipts, one-use claims, leaf allocation and batch closure."""
import base64
from copy import deepcopy
import hashlib
import json
import struct
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.artifact_lint.mls_roster_client_roles import verify_signature
from tools.generators.generate_mimi_key_material_fixture import ART, digest, jcs
from tools.checks.check_mls_claim_finality_contract import fixture, verifier_key


class PostJoinAllocationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = [json.loads(path.read_text()) for path in (ART / 'schemas').glob('*.json')]
        cls.registry = Registry().with_resources((doc['$id'], Resource.from_contents(doc)) for doc in docs)
        cls.vector = fixture('mls-roster-authority')['post_join_allocation']

    def accepts(self, schema, definition, value):
        url = f'https://arkret.org/v1/schemas/{schema}.schema.json#/$defs/{definition}'
        return Draft202012Validator({'$ref': url}, registry=self.registry).is_valid(value)

    def test_post_join_claim_and_receipts(self):
        v = self.vector
        req = v['claim']
        self.assertTrue(self.accepts('keypackage-operations', 'keypackages_claim_request_body', req))
        self.assertEqual(req['target_membership_commit_id'], v['accepted_join_ref'])
        out = v['claim_outcome']
        batch = out['claim_receipt']
        record, = out['claims']
        claim = record['claim_attestation']
        self.assertEqual(claim['target_membership_commit_id'], v['accepted_join_ref'])
        self.assertEqual(digest(out['claims']), batch['claims_digest'])
        self.assertEqual(digest(req), batch['request_digest'])
        self.assertEqual(digest(req), claim['request_digest'])
        unsigned = {k: val for k, val in req.items() if k not in (
            'service_binding', 'requester_authorization')}
        self.assertNotIn('request', batch)
        auth = req['requester_authorization']
        transcript = dict(authorization={k: val for k, val in auth.items() if k not in ('kind', 'signature')},
                          request=unsigned, service_binding=req['service_binding'])
        from cryptography.exceptions import InvalidSignature
        missing = dict(transcript, request={k: v for k, v in transcript['request'].items()
                                            if k not in ('target_membership_commit_id', 'leaf_allocation')})
        with self.assertRaises(InvalidSignature):
            Ed25519PrivateKey.from_private_bytes(bytes([2])*32).public_key().verify(
                base64.urlsafe_b64decode(auth['signature']['signature']+'=='),
                b'ak.keypackage.peer_claim_authorization.v1\n'+jcs(missing))
        Ed25519PrivateKey.from_private_bytes(bytes([2])*32).public_key().verify(
            base64.urlsafe_b64decode(auth['signature']['signature']+'=='),
            b'ak.keypackage.peer_claim_authorization.v1\n'+jcs(transcript))
        for obj, domain in ((batch, 'ak.keypackage.peer_claim_receipt.v1'),
                            (claim, 'ak.keypackage_claim_attestation.v1')):
            self.assertTrue(verify_signature(obj, verifier_key(obj['signature']['verification_method'], bytes(range(32,64))), domain+'\n'))
        package = base64.urlsafe_b64decode(record['keypackage']+'==')
        self.assertEqual('sha256:'+hashlib.sha256(package).hexdigest(), claim['keypackage_ref'])
        self.assertEqual(claim['authorization_event_id'], v['grant']['target']['authorization_event_id'])

    def test_existing_member_first_leaf_transcripts(self):
        case = fixture('mls-roster-authority')['existing_member_leaf_allocation']
        req, outcome = case['first_claim'], case['first_outcome']
        grant = req['leaf_allocation']
        self.assertTrue(self.accepts('keypackage-operations', 'keypackages_claim_request_body', req))
        target_key = verifier_key(grant['target']['verification_method'], bytes(range(32)))
        self.assertTrue(verify_signature(grant, target_key, 'ak.mls_leaf_allocation.v1\n'))
        self.assertFalse(verify_signature(dict(grant, committer=grant['target']),
                                          target_key, 'ak.mls_leaf_allocation.v1\n'))
        batch = outcome['claim_receipt']
        record, = outcome['claims']
        att = record['claim_attestation']
        self.assertEqual(att['leaf_allocation_digest'], digest(grant))
        for obj in (req, att):
            self.assertEqual(obj['target_membership_commit_id'], grant['target_membership_commit_id'])
        expected = {k: v for k, v in req.items() if k not in
                    ('service_binding', 'requester_authorization')}
        self.assertNotIn('request', batch)
        auth = req['requester_authorization']
        transcript = dict(request=expected, service_binding=req['service_binding'],
                          authorization={k: v for k, v in auth.items() if k not in ('kind', 'signature')})
        from cryptography.exceptions import InvalidSignature
        missing = dict(transcript, request={k: v for k, v in transcript['request'].items()
                                            if k not in ('target_membership_commit_id', 'leaf_allocation')})
        with self.assertRaises(InvalidSignature):
            Ed25519PrivateKey.from_private_bytes(bytes([2])*32).public_key().verify(
                base64.urlsafe_b64decode(auth['signature']['signature']+'=='),
                b'ak.keypackage.peer_claim_authorization.v1\n'+jcs(missing))
        Ed25519PrivateKey.from_private_bytes(bytes([2])*32).public_key().verify(
            base64.urlsafe_b64decode(auth['signature']['signature']+'=='),
            b'ak.keypackage.peer_claim_authorization.v1\n'+jcs(transcript))
        for obj, domain in ((att, 'ak.keypackage_claim_attestation.v1'),
                            (batch, 'ak.keypackage.peer_claim_receipt.v1')):
            self.assertEqual(obj['request_digest'], digest(req))
            self.assertTrue(verify_signature(obj, verifier_key(obj['signature']['verification_method'],
                                           bytes(range(32,64))), domain+'\n'))
        self.assertNotIn('claim_request_token', outcome)
        self.assertEqual(att['claim_request_token'], batch['claim_request_token'])
        self.assertEqual(batch['claim_request_token'], req['claim_request_token'])
        self.assertEqual(batch['claims_digest'], digest(outcome['claims']))
        self.assertEqual(att['expires_at'], min(req['expires_at'], grant['expires_at'],
                                               record['expires_at'], batch['expires_at']))
        for missing in ('target_membership_commit_id',):
            self.assertFalse(self.accepts('keypackage-operations','keypackages_claim_request_body',
                                          {k: v for k, v in req.items() if k != missing}))

    def test_compact_negative_after_lost_first_response(self):
        case = fixture('mls-roster-authority')['existing_member_leaf_allocation']
        recovery = case['unaccepted_recovery']
        proof, response = recovery['governance_proof'], recovery['peer_response']
        request, outcome = case['first_claim'], case['first_outcome']
        attestation, = [record['claim_attestation'] for record in outcome['claims']]
        self.assertEqual(proof['claim_attestation'], attestation)
        self.assertNotIn('commit_event_id', proof)
        self.assertGreaterEqual(proof['checked_at'], attestation['expires_at'])
        self.assertTrue(verify_signature(proof, verifier_key(proof['signature']['verification_method'], bytes([4])*32),
                                         'ak.mls_claim_finality.v1\n'))
        self.assertTrue(self.accepts('keypackage-operations', 'mls_claim_finality_response_body', {'proof': proof}))
        terminal = response['terminal_receipt']
        key = verifier_key(outcome['claim_receipt']['signature']['verification_method'], bytes(range(32,64)))
        domain = 'ak.keypackage.claim_terminal_receipt.v1\n'
        self.assertEqual(terminal['terminal_state'], 'unaccepted_expired')
        self.assertEqual(terminal['request_digest'], digest(request))
        self.assertEqual(terminal['claim_request_token'], request['claim_request_token'])
        self.assertEqual(response['claim_request_token'], terminal['claim_request_token'])
        for field in ('source_id','destination_id'):
            self.assertEqual(terminal[field], request['service_binding'][field])
        self.assertTrue(verify_signature(terminal, key, domain))
        for field in ('terminal_state','claim_request_token','request_digest','source_id','destination_id','terminal_at'):
            self.assertFalse(verify_signature(dict(terminal, **{field: 'altered'}), key, domain), field)
        for operation in ('command','query'):
            definition = f'peer_keypackages_claim_{operation}_response_body'
            self.assertTrue(self.accepts('keypackage-operations', definition, response))
            for bad in (dict(response, claim_outcome=outcome), dict(response, claim_finality_proof=proof),
                        dict(response, terminal_receipt=dict(terminal, terminal_state='never_claimed')),
                        dict(response, terminal_receipt=dict(terminal, keypackage_refs=[attestation['keypackage_ref']])),
                        dict(response, state='claim_failed', error_code='claim_failed'),
                        {k:v for k,v in response.items() if k != 'terminal_receipt'}):
                self.assertFalse(self.accepts('keypackage-operations', definition, bad))

    def test_recovery_and_new_allocation_are_separate_decisions(self):
        recovery = fixture('mls-roster-authority')['existing_member_leaf_allocation']['unaccepted_recovery']
        for case in recovery['recovery_cases']:
            with self.subTest(case=case['name']):
                entries = case['entries']
                if entries and all(entry == 'unaccepted_expired' for entry in entries):
                    reply = 'unaccepted_expired'
                elif entries == ['consumed']:
                    reply = 'consumed'
                else:
                    reply = 'original'
                self.assertEqual(reply, case['reply'])
                eligible = (reply == 'unaccepted_expired' and case['attempt'] == 'existing_member'
                            and case['authorization'] == 'current')
                self.assertEqual(eligible, case['fresh_attempt'])

    def test_closed_batch_only_ends_waiting(self):
        vectors = fixture('mls-roster-authority')['closed_batch_recovery']
        for case in vectors['cases']:
            entries = set(case['entries'])
            if not case['retention_elapsed'] or not case['queue_complete'] or 'pending' in entries:
                result = 'original'
            elif len(entries) == 1:
                result = {'consumed': 'closed_consumed', 'invalidated': 'closed_invalidated',
                          'negative': 'unaccepted_expired'}[entries.pop()]
            else:
                result = 'closed_mixed'
            self.assertEqual(result, case['result'])
        for response in vectors['signed_responses']:
            receipt = response['terminal_receipt']
            request = vectors['mixed_request'] if response['state'] == 'closed_mixed' else self.vector['claim']
            self.assertTrue(self.accepts('keypackage-operations','keypackages_claim_request_body',request))
            self.assertEqual(receipt['request_digest'], digest(request))
            self.assertEqual(receipt['claim_request_token'], request['claim_request_token'])
            self.assertEqual(receipt['source_id'],request['service_binding']['source_id'])
            self.assertEqual(receipt['destination_id'],request['service_binding']['destination_id'])
            key = verifier_key(receipt['signature']['verification_method'], bytes(range(32,64)))
            self.assertTrue(verify_signature(receipt, key, receipt['domain']+'\n'))
            self.assertFalse(verify_signature(dict(receipt, terminal_state='unaccepted_expired'),key,receipt['domain']+'\n'))
            for op in ('query', 'command'):
                definition = 'peer_keypackages_claim_'+op+'_response_body'
                self.assertTrue(self.accepts('keypackage-operations',definition,response))
                for bad in (dict(response,state='unaccepted_expired'),dict(response,claim_outcome=self.vector['claim_outcome']),
                            dict(response, terminal_receipt=dict(receipt,keypackage_refs=['test'])),
                            {k:v for k,v in response.items() if k != 'terminal_receipt'}):
                    self.assertFalse(self.accepts('keypackage-operations',definition,bad))

    def test_existing_member_allocation_decisions(self):
        cases = fixture('mls-roster-authority')['existing_member_leaf_allocation']['allocation_cases']
        for c in cases:
            with self.subTest(case=c['name']):
                eligible = (c.get('anchored', True) and c.get('same_generation', True)
                            and c.get('within_deadline', True))
                if c.get('replacement', False):
                    eligible &= c.get('exact_origin', True) and c.get('authority') != 'unresolved'
                if c['prior'] == 'exact':
                    result = 'original'
                elif eligible and c['prior'] in ('empty', 'never_claimed', 'unaccepted_expired'):
                    result = 'allocate'
                else:
                    result = 'reject'
                self.assertEqual(result, c['expected'])

    def test_leaf_replacement_sources_and_authority(self):
        case = fixture('mls-roster-authority')['existing_member_leaf_allocation']
        first = case['first_claim']['leaf_allocation']
        signed, native, genesis, recovery = case['replacements']
        key = verifier_key(first['target']['verification_method'], bytes(range(32)))
        for obj in (first, signed, genesis, recovery):
            self.assertTrue(self.accepts('keypackage-operations', 'mls_leaf_allocation', obj))
            self.assertTrue(verify_signature(obj, key, 'ak.mls_leaf_allocation.v1\n'))
        old = signed['replaced_leaf']
        for changed in (dict(old, consumed_proposal_ordinal=1), genesis['replaced_leaf'],
                        recovery['replaced_leaf']):
            self.assertFalse(verify_signature(dict(signed, replaced_leaf=changed), key,
                                              'ak.mls_leaf_allocation.v1\n'))
        self.assertEqual(native['replaced_leaf'], old)
        self.assertTrue(self.accepts('keypackage-operations', 'mls_leaf_allocation', native))
        for bad in (dict(native, signature=signed['signature']),
                    {k: v for k, v in native.items() if k != 'replaced_leaf'},
                    {k: v for k, v in first.items() if k != 'signature'},
                    dict(signed, replaced_leaf=dict(old, leaf_index=2))):
            self.assertFalse(self.accepts('keypackage-operations','mls_leaf_allocation',bad))

    def test_allocation_decisions(self):
        for case in self.vector['decisions']:
            with self.subTest(case=case['name']):
                if case['prior'] in ('exact', 'other_request') and case['membership'] == 'current' and case['anchored'] and case['grant'] == 'winning':
                    result = 'original'
                elif (case['anchored'] and case['grant'] == 'winning'
                      and case['membership'] == 'current' and case['prior'] == 'none'):
                    result = 'allocated_once'
                else:
                    result = 'zero_allocation'
                self.assertEqual(result, case['result'])

    def test_selected_recipient_replication(self):
        pair = deepcopy(fixture('mls-cross-station-welcome-replication')['schema_validation_cases'][1]['instance'])
        pair['event_submission'] = dict(event=fixture('mls-roster-authority')['signed_member_event'])
        pair['join_grant'] = self.vector['grant']
        self.assertTrue(self.accepts('authority-commit-operations', 'committed_event_submission', pair))
        pair['event_submission']['mls_join_keypackage_grant'] = self.vector['grant']
        self.assertFalse(self.accepts('authority-commit-operations', 'committed_event_submission', pair))

    def test_new_request_after_bootstrap(self):
        for case in self.vector['bootstrap_retry_cases']:
            with self.subTest(case=case):
                delay = max(60000 * 2 ** (case.get('consecutive_zero_results', 1) - 1),
                            case.get('server_retry_after_ms', 0))
                elapsed = case['elapsed_ms']
                remaining = case.get('grant_remaining_at_failure_ms')
                self.assertEqual(case['new_number'],
                                 case['state'] == 'verified_zero' and elapsed >= delay
                                 and (remaining is None or elapsed < remaining))

    def test_current_agent_and_mixed_signer_wire(self):
        # Schema vectors only. Runtime consumers independently verify the certificate chain.
        pair = fixture('mls-roster-authority')['ordinary_account_history']
        historical, = pair['request']['queries']
        answer, = pair['response']['resolutions']
        device = {k: v for k, v in historical.items() if k != 'committed_event_ref'}
        device['verification_mode'] = 'current_admission'
        agent = dict(verification_mode='current_admission', sender_kind='agent',
                     actor=device['actor'], verification_method='did:web:agent.example#runtime')
        current = dict(status='resolved', principal_kind='current_agent', key=answer['key'],
                       endpoint_bundle_ref=answer['endpoint_bundle_ref'])
        missing = {'status': 'unavailable'}
        realm = dict(verification_mode='current', sender_kind='realm_device',
                     device_id=device['device_id'], verification_method=device['verification_method'],
                     actor_id=dict(kind='realm', realm_actor_id=dict(
                         realm_id=pair['request']['stream_ref']['realm_id'],
                         bot_id='ak:bot:' + 'A' * 44)))
        native = dict(status='resolved', principal_kind='current_realm_device',
                      key=dict(public_key_base64url=answer['key']['public_key_base64url']))
        for extra in [dict(accepted_at=answer['accepted_at']), dict(endpoint_bundle_ref=current['endpoint_bundle_ref']),
                      dict(principal_kind='current_device'), dict(principal_kind='current_agent')]:
            self.assertFalse(self.accepts('signer-key-operations', 'current_realm_device_signer_key_resolution', native | extra))
        queries = [device, agent, realm, historical, dict(agent, verification_method='did:web:agent.example#other')]
        request = dict(pair['request'], queries=queries)
        response = dict(pair['response'], resolutions=[missing, current, native, answer, missing])
        self.assertTrue(self.accepts('signer-key-operations', 'query_request_body', request))
        self.assertTrue(self.accepts('signer-key-operations', 'query_response_body', response))
        for wrong in [dict(current, accepted_at=answer['accepted_at']), dict(current, selector=agent),
                      dict(current, principal_kind='current_device'), dict(current, principal_kind='agent'),
                      {k:v for k,v in current.items() if k != 'endpoint_bundle_ref'}]:
            self.assertFalse(self.accepts('signer-key-operations', 'query_response_body',
                                          dict(response, resolutions=[missing, wrong, native, answer, missing])))

