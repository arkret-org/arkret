"""Check J-bound admission receipts, one-use claims, G-escrowed timeout compensation, and G->C disposal."""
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
from tools.checks.check_mls_join_finality_contract import fixture, verifier_key


class PostJoinAllocationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = [json.loads(path.read_text()) for path in (ART / 'schemas').glob('*.json')]
        cls.registry = Registry().with_resources((doc['$id'], Resource.from_contents(doc)) for doc in docs)
        cls.vector = fixture('mls-roster-authority')['post_join_allocation']

    def accepts(self, schema, definition, value):
        url = f'https://arkret.org/v1/schemas/{schema}.schema.json#/$defs/{definition}'
        return Draft202012Validator({'$ref': url}, registry=self.registry).is_valid(value)

    def test_retired_claim_count_spelling_is_absent_from_live_schema_and_fixtures(self):
        for family in ('schemas', 'fixtures'):
            for path in (ART / family).glob('*.json'):
                self.assertNotRegex(path.read_text(encoding='utf-8'), r'"post_join_claim_limit"\s*:', path.name)

    def test_post_join_claim_and_receipts(self):
        v = self.vector
        req = v['claim']
        self.assertTrue(self.accepts('keypackage-operations', 'keypackages_claim_request_body', req))
        for required in ('target_membership_commit_id',):
            self.assertFalse(self.accepts('keypackage-operations', 'keypackages_claim_request_body',
                                          {k: val for k, val in req.items() if k != required}))
        receipt = req['mls_join_admission_receipt']
        reservation = receipt['reservation']
        self.assertEqual(reservation['post_join_claim_max_count'], 1)
        missing_count = {key: value for key, value in reservation.items() if key != 'post_join_claim_max_count'}
        self.assertTrue(self.accepts('keypackage-operations', 'mls_join_reservation', missing_count))
        for invalid in (dict(reservation, post_join_claim_max_count=2), dict(missing_count, post_join_claim_limit=1)):
            self.assertFalse(self.accepts('keypackage-operations', 'mls_join_reservation', invalid))
        without_consent = dict(receipt, reservation=missing_count)
        self.assertFalse(self.accepts('keypackage-operations', 'keypackages_claim_request_body',
                                      dict(req, mls_join_admission_receipt=without_consent)))
        self.assertNotIn('claim_attestation', receipt['commitment'])
        self.assertEqual(digest(receipt), v['recipient_receipt_digest'])
        self.assertNotIn('join_admission_receipt_digest', req)
        self.assertEqual(req['target_membership_commit_id'], v['accepted_join_ref'])
        self.assertFalse(self.accepts('keypackage-operations', 'mls_join_commitment',
                                     dict(receipt['commitment'], claim_attestation={})))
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
                                            if k not in ('mls_join_admission_receipt', 'leaf_allocation')})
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
        self.assertEqual(claim['authorization_event_id'], receipt['reservation']['target']['authorization_event_id'])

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
                                            if k not in ('mls_join_admission_receipt', 'leaf_allocation')})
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
        self.assertEqual(terminal['claim_request_id'], request['claim_request_id'])
        self.assertEqual(response['claim_request_id'], terminal['claim_request_id'])
        for field in ('source_id','destination_id'):
            self.assertEqual(terminal[field], request['service_binding'][field])
        self.assertTrue(verify_signature(terminal, key, domain))
        for field in ('terminal_state','claim_request_id','request_digest','source_id','destination_id','terminal_at'):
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
            self.assertEqual(receipt['claim_request_id'], request['claim_request_id'])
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
                else:
                    eligible &= c.get('join_position', 10) < c.get('genesis_position', 12)
                if c['prior'] == 'exact':
                    result = 'original'
                elif eligible and c['prior'] in ('empty', 'unaccepted_expired'):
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

    def test_single_use_reservation_handle_survives_signed_compensation(self):
        reservation = self.vector['claim']['mls_join_admission_receipt']['reservation']
        self.assertTrue(self.accepts('keypackage-operations', 'mls_join_reservation', reservation))
        for handle in ('private-reservation', reservation['admission_id'].upper()):
            self.assertFalse(self.accepts('keypackage-operations', 'mls_join_reservation',
                                          dict(reservation, admission_id=handle)))
        separate = dict(reservation, admission_id='private-reservation')
        del separate['post_join_claim_max_count']
        self.assertTrue(self.accepts('keypackage-operations', 'mls_join_reservation', separate))

    def test_escrow_uses_the_remove_proposal_for_its_exact_leaf(self):
        data = fixture('mls-roster-authority')
        domain = 'ak.mls_join_timeout_compensation.v1'
        transcript = fixture('crypto-signature')['transcript_kats'][domain]
        escrows = [self.vector['timeout_compensation'], data['reserved_timeout_compensation'],
                   transcript['carrier'], *(case['timeout_compensation'] for case in data['invite_admissions'])]
        signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32))).public_key()
        for comp in escrows:
            with self.subTest(claim=comp['claim_id']):
                proposal = struct.pack('!HI', 3, comp['allocated_leaf_index'])
                self.assertEqual(comp['remove_proposal_or_commit_digest'],
                                 'sha256:' + hashlib.sha256(proposal).hexdigest())
                unsigned = {k: v for k, v in comp.items() if k != 'signature'}
                message = domain.encode() + b'\n' + jcs(unsigned)
                signature = base64.urlsafe_b64decode(comp['signature'] + '==')
                signer.verify(signature, message)
                if comp is transcript['carrier']:
                    self.assertEqual(transcript['input_sha256'], hashlib.sha256(message).hexdigest())
                    self.assertEqual(transcript['signature_hex'], signature.hex())

    def test_timeout_compensation_escrow_and_g_to_c_terminal_disposal(self):
        from cryptography.exceptions import InvalidSignature
        v = self.vector
        timeout_comp = v['timeout_compensation']
        self.assertTrue(self.accepts('authority-commit-operations', 'mls_join_timeout_compensation', timeout_comp))
        self.assertEqual(timeout_comp['join_commit_id'], v['accepted_join_ref'])
        record, = v['claim_outcome']['claims']
        self.assertEqual(timeout_comp['claim_id'], record['claim_id'])
        self.assertEqual(timeout_comp['keypackage_ref'], record['keypackage_ref'])
        unsigned_comp = {k: val for k, val in timeout_comp.items() if k != 'signature'}
        target_pub = Ed25519PrivateKey.from_private_bytes(bytes(range(32))).public_key()
        target_pub.verify(
            base64.urlsafe_b64decode(timeout_comp['signature'] + '=='),
            b'ak.mls_join_timeout_compensation.v1\n' + jcs(unsigned_comp),
        )
        with self.assertRaises(InvalidSignature):
            target_pub.verify(
                base64.urlsafe_b64decode(timeout_comp['signature'] + '=='),
                b'ak.mls_join_timeout_compensation.v1\n' + jcs(dict(unsigned_comp, allocated_leaf_index=99)),
            )
        msg = dict(
            event=fixture('mls-roster-authority')['reserved_member_event'],
            mls_join_admission_receipt=v['claim']['mls_join_admission_receipt'],
            mls_join_timeout_compensation=timeout_comp,
            post_join_claim_attestation=record["claim_attestation"],
        )
        self.assertTrue(self.accepts('service-operation-dtos', 'EventAdmissionSubmission', msg))
        self.assertTrue(
            self.accepts(
                'service-operation-dtos',
                'EventAdmissionSubmission',
                {k: val for k, val in msg.items() if k not in ('mls_join_timeout_compensation', 'post_join_claim_attestation')},
            )
        )
        for missing in ("mls_join_timeout_compensation", "post_join_claim_attestation"):
            partial = {k: v for k, v in msg.items() if k != missing}
            self.assertFalse(self.accepts("service-operation-dtos", "EventAdmissionSubmission", partial))
        att = record["claim_attestation"]
        issuer = att["issuer_station_id"]
        key = verifier_key(att["signature"]["verification_method"], bytes(range(32, 64)))

        def escrow(proof, home, governor, historical_issuer, phase="escrow"):
            if phase != "escrow":
                return False
            if home != governor and historical_issuer != issuer:
                return False
            return (proof["issuer_station_id"] == issuer
                    and proof["target_membership_commit_id"] == timeout_comp["join_commit_id"]
                    and proof["claim_id"] == timeout_comp["claim_id"]
                    and proof["keypackage_ref"] == timeout_comp["keypackage_ref"]
                    and verify_signature(proof, key, "ak.keypackage_claim_attestation.v1\n"))

        self.assertTrue(escrow(att, "G", "G", None))
        self.assertTrue(escrow(att, "H", "G", issuer))
        for wrong in (None, "H"):
            self.assertFalse(escrow(att, "H", "G", wrong))
        for field in ("issuer_station_id", "target_membership_commit_id", "claim_id"):
            self.assertFalse(escrow(dict(att, **{field: "other"}), "H", "G", issuer))
        for phase in ("first", "committed_replication"):
            self.assertFalse(escrow(att, "H", "G", issuer, phase))
        forward = dict(submission_kind="authority_forward", event_submission=msg)
        self.assertFalse(self.accepts("authority-commit-operations", "peer_submit_request_body", forward))
        gov_pub = Ed25519PrivateKey.from_private_bytes(bytes([4]) * 32).public_key()
        for outcome_kind, receipt in v['join_claim_terminal_receipts'].items():
            self.assertEqual(receipt['terminal_outcome'], outcome_kind)
            self.assertEqual(receipt['join_commit_id'], v['accepted_join_ref'])
            self.assertEqual(receipt['claim_id'], record['claim_id'])
            self.assertEqual(receipt['keypackage_ref'], record['keypackage_ref'])
            self.assertTrue(self.accepts('keypackage-operations', 'mls_join_claim_terminal_receipt', receipt))
            self.assertTrue(
                self.accepts('keypackage-operations', 'mls_claim_finality_response_body', {'terminal_receipt': receipt})
            )
            unsigned_receipt = {k: val for k, val in receipt.items() if k != 'signature'}
            gov_pub.verify(
                base64.urlsafe_b64decode(receipt['signature'] + '=='),
                b'ak.mls_join_claim_terminal_receipt.v1\n' + jcs(unsigned_receipt),
            )
            with self.assertRaises(InvalidSignature):
                gov_pub.verify(
                    base64.urlsafe_b64decode(receipt['signature'] + '=='),
                    b'ak.mls_join_claim_terminal_receipt.v1\n'
                    + jcs(dict(unsigned_receipt, terminal_outcome='admitted_add' if outcome_kind != 'admitted_add' else 'compensated_timeout_remove')),
                )

    def test_allocation_decisions(self):
        for case in self.vector['decisions']:
            with self.subTest(case=case['name']):
                if case['prior'] == 'exact':
                    result = 'original'
                elif (case['anchored'] and case['receipt'] == 'winning'
                      and case['membership'] == 'current' and case['prior'] == 'none'):
                    result = 'allocated_once'
                else:
                    result = 'zero_allocation'
                self.assertEqual(result, case['result'])

    def test_remote_compensation_first_admission(self):
        v = self.vector
        forward = v['compensation_forward']
        unit = forward['atomic_submission']
        evidence = unit['membership_compensation_evidence']
        catalog = 'authority-commit-operations'
        self.assertTrue(self.accepts(catalog, 'peer_submit_request_body', forward))
        self.assertFalse(self.accepts(catalog, 'peer_submit_request_body',
                                     dict(submission_kind='registered_atomic_unit', unit=unit)))
        self.assertFalse(self.accepts(catalog, 'peer_submit_request_body',
                                     dict(forward, atomic_producer_evidence=[])))
        self.assertEqual(evidence['mls_join_timeout_compensation'], v['timeout_compensation'])
        self.assertNotIn('delegation', evidence)
        self.assertNotIn('terminal_certificate', evidence)
        event = unit['event_submission']['event']
        proof = event['producer_proof']
        content = {k: val for k, val in event.items() if k not in ('event_id', 'producer_proof')}
        self.assertNotIn('event_digest', proof)
        transcript = dict(context='ak.event_proof.v1', event_digest=digest(content),
                          actor_id=event['actor_id'], verification_method=proof['verification_method'],
                          created_at=proof['created_at'])
        self.assertEqual(base64.urlsafe_b64decode(proof['signature']+'=='), Ed25519PrivateKey.from_private_bytes(bytes([3])*32).sign(jcs(transcript)))
        self.assertEqual(event['authorization_ref'], 'ak.authority.mls_join_timeout_compensation.v1')
        self.assertEqual(event['payload']['membership'], 'leave')
        self.assertNotEqual(v['timeout_compensation']['remove_proposal_or_commit_digest'], digest(event))

    def test_selected_recipient_replication(self):
        pair = deepcopy(fixture('mls-cross-station-welcome-replication')['schema_validation_cases'][1]['instance'])
        pair['event_submission'] = dict(event=fixture('mls-roster-authority')['reserved_member_event'])
        pair['join_admission_receipt_digest'] = self.vector['recipient_receipt_digest']
        self.assertTrue(self.accepts('authority-commit-operations', 'committed_event_submission', pair))
        pair['event_submission']['mls_join_admission_receipt'] = self.vector['claim']['mls_join_admission_receipt']
        self.assertFalse(self.accepts('authority-commit-operations', 'committed_event_submission', pair))

    def test_private_opening_and_governor_signed_replica(self):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from tools.generators.lib.recovery_commit_kat import typed
        data = fixture('mls-roster-authority')
        case = data['compensation_replica']
        replica = case['replica']
        item = replica['committed_event']
        unit = self.vector['compensation_forward']['atomic_submission']
        event = unit['event_submission']['event']
        fact = item['producer_signer_fact']
        commit = item['source_commit']
        private = dict(nonce=case['private_nonce'], join_commit_id=self.vector['accepted_join_ref'],
                       member_event=data['reserved_member_event'],
                       mls_join_admission_receipt=self.vector['claim']['mls_join_admission_receipt'],
                       compensation_submission=unit)
        member = private['member_event']
        reservation = private['mls_join_admission_receipt']['reservation']
        timeout_comp = unit['membership_compensation_evidence']['mls_join_timeout_compensation']
        self.assertEqual(reservation['join_event_id'], member['event_id'])
        self.assertEqual(reservation['join_event_envelope_digest'], digest(member))
        self.assertEqual(timeout_comp['join_commit_id'], self.vector['accepted_join_ref'])
        self.assertEqual(timeout_comp, self.vector['timeout_compensation'])
        self.assertEqual(event['payload']['member_actor_id'], reservation['target']['actor_id'])
        self.assertEqual(event['actor_id'], member['actor_id'])
        self.assertEqual(event['scope_ref'], member['scope_ref'])
        changed = deepcopy(private)
        changed['compensation_submission']['event_submission']['event']['producer_proof']['signature'] = timeout_comp['signature']
        self.assertNotEqual(fact['compensation_basis_digest'], digest(changed))
        terminal = self.vector['join_claim_terminal_receipts']['compensated_timeout_remove']
        self.assertEqual(terminal['winning_terminal_commit_id'], commit['commit_id'])
        other = data['invite_admissions'][0]['event']
        self.assertNotEqual(reservation['join_event_id'], other['event_id'])
        self.assertNotEqual(reservation['join_event_envelope_digest'], digest(other))
        self.assertEqual(fact['compensation_basis_digest'], digest(private))
        for name in private:
            self.assertNotEqual(fact['compensation_basis_digest'], digest(dict(private, **{name: None})))
        self.assertLess(case['original_join_position'], case['replica_floor'])
        self.assertLess(case['replica_floor'], commit['stream_position'])
        schema = 'authority-commit-operations'
        definition = 'membership_compensation_federation_submission'
        self.assertTrue(self.accepts(schema, definition, replica))
        for name in ('membership_compensation_evidence', 'join_commit_id', 'nonce'):
            self.assertFalse(self.accepts(schema, definition, dict(replica, **{name: private})))
        missing = deepcopy(replica)
        del missing['committed_event']['producer_signer_fact']
        self.assertFalse(self.accepts(schema, definition, missing))
        self.assertEqual(item['event_submission']['event'], event)
        self.assertNotIn(self.vector['accepted_join_ref'], json.dumps(replica))
        self.assertEqual(commit['event_id'], event['event_id'])
        self.assertEqual(commit['producer_signer_fact_digest'], digest(fact))
        self.assertNotEqual(commit['producer_signer_fact_digest'], digest(dict(fact, compensation_basis_digest=digest({}))))
        body = {k:v for k,v in commit.items() if k != 'signature'}
        core = {k:v for k,v in body.items() if k != 'commit_id'}
        self.assertEqual(commit['commit_id'], typed('stream_commit', core))
        proof = commit['signature']
        self.assertNotIn('signed_digest', proof)
        decode = lambda s: base64.urlsafe_b64decode(s + '==')
        governor = Ed25519PublicKey.from_public_bytes(decode(case['source_governor_public_key']))
        env = {k:v for k,v in proof.items() if k != 'signature'}
        env.update(context='ak.stream_commit_signature.v1', signature_algorithm='Ed25519'); env['signed_digest'] = digest(core)
        governor.verify(decode(proof['signature']), b'ak.stream_commit_signature.v1\n' + jcs(env))
        signer = fact['executor_signer_fact']
        self.assertEqual(signer['event_id'], event['event_id'])
        self.assertEqual(signer['actor'], event['executed_by'])
        self.assertEqual(signer['accepted_at'], commit['committed_at'])
        proof = event['producer_proof']
        self.assertEqual(signer['verification_method'], proof['verification_method'])
        content = {k:v for k,v in event.items() if k not in ('producer_proof','event_id')}
        self.assertNotIn('event_digest', proof)
        binding = dict(context='ak.event_proof.v1', event_digest=digest(content), actor_id=event['actor_id'],
                       verification_method=proof['verification_method'], created_at=proof['created_at'])
        signature = proof['signature']
        signed = jcs(binding)

        executor = Ed25519PublicKey.from_public_bytes(decode(signer['public_key_base64url']))
        executor.verify(decode(signature), signed)
        with self.assertRaises(InvalidSignature):
            governor.verify(decode(signature), signed)

    def test_new_request_after_bootstrap(self):
        for case in self.vector['bootstrap_retry_cases']:
            with self.subTest(case=case):
                delay = max(60000 * 2 ** (case.get('consecutive_zero_results', 1) - 1),
                            case.get('server_retry_after_ms', 0))
                elapsed = case['elapsed_ms']
                remaining = case.get('reservation_remaining_at_failure_ms')
                self.assertEqual(case['new_number'],
                                 case['state'] == 'verified_zero' and elapsed >= delay
                                 and (remaining is None or elapsed < remaining))

    def test_current_agent_and_mixed_signer_wire(self):
        # Schema vectors only. Runtime consumers independently verify the certificate chain.
        pair = fixture('mls-roster-authority')['compensation_replica']['client_results']['account_device']
        historical, = pair['request']['queries']
        answer, = pair['response']['resolutions']
        device = {k: v for k, v in historical.items() if k != 'committed_event_ref'}
        device['verification_mode'] = 'current_admission'
        agent = dict(verification_mode='current_admission', sender_kind='agent',
                     actor=device['actor'], verification_method='did:web:agent.example#runtime')
        current = dict(status='resolved', principal_kind='current_agent', key=answer['key'],
                       endpoint_bundle_id=answer['endpoint_bundle_id'])
        missing = {'status': 'unavailable'}
        realm = dict(verification_mode='current', sender_kind='realm_device',
                     device_id=device['device_id'], verification_method=device['verification_method'],
                     actor_id=dict(kind='realm', realm_actor_id=dict(
                         realm_id=pair['request']['stream_ref']['realm_id'],
                         principal_id='ak:did_core:webvh:z6mkfixturebot')))
        native = dict(status='resolved', principal_kind='current_realm_device',
                      key=dict(public_key_base64url=answer['key']['public_key_base64url']))
        for extra in [dict(accepted_at=answer['accepted_at']), dict(endpoint_bundle_id=current['endpoint_bundle_id']),
                      dict(principal_kind='current_device'), dict(principal_kind='current_agent')]:
            self.assertFalse(self.accepts('signer-key-operations', 'current_realm_device_signer_key_resolution', native | extra))
        queries = [device, agent, realm, historical, dict(agent, verification_method='did:web:agent.example#other')]
        request = dict(pair['request'], queries=queries)
        response = dict(pair['response'], resolutions=[missing, current, native, answer, missing])
        self.assertTrue(self.accepts('signer-key-operations', 'query_request_body', request))
        self.assertTrue(self.accepts('signer-key-operations', 'query_response_body', response))
        for wrong in [dict(current, accepted_at=answer['accepted_at']), dict(current, selector=agent),
                      dict(current, principal_kind='current_device'), dict(current, principal_kind='agent'),
                      {k:v for k,v in current.items() if k != 'endpoint_bundle_id'}]:
            self.assertFalse(self.accepts('signer-key-operations', 'query_response_body',
                                          dict(response, resolutions=[missing, wrong, native, answer, missing])))

    def test_compensation_client_resolutions(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from tools.generators.lib.recovery_commit_kat import typed
        case = fixture('mls-roster-authority')['compensation_replica']
        cases = case['client_results']
        decode = lambda value: base64.urlsafe_b64decode(value + '==')
        for kind, item in [('account_device', cases['device_committed_event']),
                           ('service', case['replica']['committed_event'])]:
            with self.subTest(kind=kind):
                request, response = cases[kind]['request'], cases[kind]['response']
                self.assertTrue(self.accepts('signer-key-operations', 'query_request_body', request))
                self.assertTrue(self.accepts('signer-key-operations', 'query_response_body', response))
                for field in ('request_id', 'stream_ref'):
                    self.assertEqual(request[field], response[field])
                self.assertEqual(request['stream_ref'], item['source_commit']['stream_ref'])
                sel, = request['queries']
                answer, = response['resolutions']
                self.assertNotIn('selector', answer)
                defn = 'compensation_' + kind + '_signer_key_resolution'
                projection = answer
                self.assertTrue(self.accepts('signer-key-operations', defn, projection))
                other = 'service' if kind == 'account_device' else 'account_device'
                self.assertFalse(self.accepts('signer-key-operations', defn, cases[other]['response']['resolutions'][0]))
                for field in ('nonce', 'join_commit_id', 'delegation', 'terminal_certificate'):
                    self.assertFalse(self.accepts('signer-key-operations', defn, dict(projection, **{field: 'private'})))
                c = item['source_commit']
                event = item['event_submission']['event']
                self.assertEqual(sel['committed_event_ref'], dict(event_id=event['event_id'], **{
                    k: c[k] for k in ('commit_id','stream_position')}))
                self.assertEqual(event['executed_by'], sel['actor'])
                ex = dict(event_id=event['event_id'], actor=sel['actor'],
                          verification_method=sel['verification_method'], accepted_at=answer['accepted_at'])
                if kind == 'account_device':
                    ex.update(device_id=sel['device_id'], key=answer['key'], endpoint_bundle_id=answer['endpoint_bundle_id'])
                    self.assertLess(ex['accepted_at'], c['committed_at'])
                else:
                    ex.update(answer['key'])
                    self.assertEqual(ex['accepted_at'], c['committed_at'])
                fact = dict(compensation_basis_digest=answer['compensation_basis_digest'], executor_signer_fact=ex)
                self.assertEqual(c['producer_signer_fact_digest'], digest(fact))
                self.assertNotEqual(c['producer_signer_fact_digest'], digest(ex))
                if kind == 'account_device':
                    wrong = dict(fact, executor_signer_fact=dict(ex, accepted_at=c['committed_at']))
                    self.assertNotEqual(c['producer_signer_fact_digest'], digest(wrong))
                public = Ed25519PublicKey.from_public_bytes(decode(answer['key']['public_key_base64url']))
                proof = event['producer_proof']
                content = {k:v for k,v in event.items() if k not in ('event_id','producer_proof')}
                self.assertEqual(typed('event',content), c['event_id'])
                self.assertNotIn('event_digest', proof)
                transcript = dict(context='ak.event_proof.v1',event_digest=digest(content),actor_id=event['actor_id'],
                                  verification_method=sel['verification_method'],created_at=proof['created_at'])
                public.verify(decode(proof['signature']), jcs(transcript))

                gov = Ed25519PublicKey.from_public_bytes(decode(case['source_governor_public_key']))
                signed = c['signature']
                c_core = {k:v for k,v in c.items() if k not in ('commit_id','signature')}
                self.assertEqual(c['commit_id'], typed('stream_commit', c_core))
                self.assertNotIn('signed_digest', signed)
                c_env = {k:v for k,v in signed.items() if k != 'signature'}
                c_env.update(context='ak.stream_commit_signature.v1', signature_algorithm='Ed25519'); c_env['signed_digest'] = digest(c_core)
                gov.verify(decode(signed['signature']), b'ak.stream_commit_signature.v1\n'+jcs(c_env))
