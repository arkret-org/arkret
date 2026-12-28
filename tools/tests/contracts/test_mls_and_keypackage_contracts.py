from __future__ import annotations

import sys
import unittest


# --- Suite section: check_mls_claim_finality_contract ---
"""Check signed join, GC and disposal carriers against independent authority facts."""
import base64
import hashlib
import json
import unittest
from copy import deepcopy

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.artifact_lint.mls_roster_client_roles import verify_signature
from tools.generators.regenerate_human_pcr_registration_anchor import canonical, event_identity
from tools.generators.generate_mimi_key_material_fixture import ART, b64, digest as jcs_digest, jcs


def fixture(name):
    return json.loads((ART / 'fixtures' / (name + '-fixture.json')).read_text())


def verifier_key(method, seed):
    public = Ed25519PrivateKey.from_private_bytes(seed).public_key()
    return {'verification_method': method, 'public_key_base64url': b64(public.public_bytes_raw())}


def claim_source(mimi):
    """Re-sign one selected claim with the method from a complete historical closure."""
    original = mimi['outcome']['claim_outcome']['claims'][0]['claim_attestation']
    claim = deepcopy(original)
    closure = fixture('detached-object-signature-kat')['owner_transfer']['transport']['origin_wrapper']['service_resolution']
    method = closure['normalized_did_document']['verification_methods'][0]
    claim['issuer_station_id'] = closure['service_id']
    claim['actor_id']['account_id']['station_id'] = closure['service_id']
    claim.pop('signature')
    signed = Ed25519PrivateKey.from_private_bytes(bytes(range(32))).sign(b'ak.keypackage_claim_attestation.v1\n'+jcs(claim))
    claim['signature'] = dict(verification_method=method['verification_method'],signature=b64(signed))
    return dict(claim_attestation=claim,claim_issuer_resolution=closure)


def page_bounds(page, reserves, resolution):
    roster = page['roster']
    difference = sum(reserves[prop + '_value_bytes'] - len(jcs(roster[prop]))
                     for prop in ('manifest', 'next_cursor', 'page_index'))
    method = page['manifest_signing_key']['verification_method']
    return (len(jcs(dict(roster, service_resolutions=[resolution]))) + difference, len(jcs(page)) + difference
            + reserves['manifest_verification_method_value_bytes'] - len(jcs(method)))


class AdmissionAndFinalityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        documents = [json.loads(path.read_text()) for path in (ART / 'schemas').glob('*.json')]
        cls.registry = Registry().with_resources((d['$id'], Resource.from_contents(d)) for d in documents)
        cls.cases = {v['name']: v for v in fixture('mls-roster-authority')['schema_validation_cases']}
        cls.claims = fixture('mimi-key-material-claim')
        cls.lifetime = fixture('keypackage-recipient-claim-read')

    def test_schema_vectors(self):
        for name, case in self.cases.items():
            with self.subTest(name):
                validator = Draft202012Validator({'$ref': 'https://arkret.org/v1/' + case['schema_ref']},
                                                 registry=self.registry)
                self.assertEqual(case['expect_valid'], validator.is_valid(case['instance']))

    def test_member_grants(self):
        vector = fixture('mls-roster-authority')
        entries = [(vector['signed_member_event'], self.cases[name]['instance'])
                   for name in ('first_join_signed_grant', 'rejoin_join_signed_grant')]
        entries.extend((case['event'], case['grant']) for case in vector['invite_admissions'])
        for event, grant in entries:
            self.assertEqual(grant['join_event_id'], event['event_id'])
            self.assertEqual(grant['join_event_envelope_digest'], jcs_digest(event))
            key = verifier_key(grant['target']['verification_method'], bytes(range(32)))
            self.assertTrue(verify_signature(grant, key, 'ak.mls_join_keypackage_grant.v1' + chr(10)))
            body = dict(event=event, mls_join_keypackage_grant=grant)
            ref = 'https://arkret.org/v1/schemas/service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission'
            self.assertTrue(Draft202012Validator({'$ref': ref}, registry=self.registry).is_valid(body))

    def test_knock_grant_reaches_eligibility_gate_but_cannot_be_replicated(self):
        event = fixture("mls-roster-authority")["signed_member_event"]
        event["payload"]["membership"] = "knock"
        grant = self.cases["first_join_signed_grant"]["instance"]
        refs = "https://arkret.org/v1/schemas/"
        admission = Draft202012Validator(
            {"$ref": refs + "service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission"},
            registry=self.registry)
        body = dict(event=event, mls_join_keypackage_grant=grant)
        admission.validate(body)
        admission.validate(dict(body, authority_locator_hints=fixture("realm-invite-link-proof-kat")["token"]["authority_locator_hints"]))
        member = Draft202012Validator(
            {"$ref": refs + "keypackage-operations.schema.json#/$defs/mls_join_member_event"},
            registry=self.registry)
        self.assertFalse(member.is_valid(event))
        event["payload"]["membership"] = "leave"
        self.assertFalse(admission.is_valid(body))

    def test_preview_and_prepare_bind_link_proof_shape(self):
        vector = fixture("realm-invite-link-proof-kat")
        preview = next(c for c in vector["accepted_proof_cases"] if c["case"] == "preview_purpose")
        target = {k: vector["token"][k] for k in ("realm_id", "realm_invite_link_id", "authority_locator_hints")}
        link = target["realm_invite_link_id"]
        common = dict(request_id=preview["binding"]["request_id"], link_proof=preview["proof"])
        own = dict(common, target=target)
        peer = dict(common, realm_id=target["realm_id"], realm_invite_link_id=link,
                    requester_account_id=preview["binding"]["subject_account_id"])
        prepare = dict(own, intent=dict(kind="invite_link_accept", realm_invite_link_id=link))
        for name, request in (("self_preview", own), ("peer_preview", peer), ("self_prepare", prepare)):
            ref = "https://arkret.org/v1/schemas/realm-join-intake.schema.json#/$defs/" + name + "_request_body"
            validator = Draft202012Validator({"$ref": ref}, registry=self.registry)
            validator.validate(request)
            bad = deepcopy(request)
            del bad["link_proof"]
            self.assertFalse(validator.is_valid(bad))
            bad = deepcopy(request)
            del bad.get("target", bad)["realm_invite_link_id"]
            self.assertFalse(validator.is_valid(bad))
            del bad["link_proof"]
            if name == "self_prepare":
                self.assertFalse(validator.is_valid(bad))
                bad["intent"] = dict(kind="knock")
            validator.validate(bad)

    def test_correctly_signed_wrong_target_rejected(self):
        record = self.claims['outcome']['claim_outcome']['claims'][0]
        projection = self.claims['world']['target_device_projection']
        self.assertEqual(set(projection), {"endpoint_bundle_ref", "device_authorize_event_id",
                                           "attested_at", "expires_at", "verification_method", "signature"})
        unsigned_liveness = {k: v for k, v in projection.items() if k != 'signature'}
        sig_bytes = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64))).sign(
            b'ak.endpoint_liveness_attestation.v1\n' + jcs(unsigned_liveness)
        )
        self.assertEqual(projection['signature'], b64(sig_bytes))
        self.assertEqual(projection['endpoint_bundle_ref'], record['claim_attestation']['endpoint_bundle_ref'])
        native_auth = projection['device_authorize_event_id']
        self.assertNotEqual(native_auth, self.claims['request']['requester_authorization']['device_authorize_event_id'])
        for value, matches in [(record['claim_attestation'], True),
                               (self.claims['wrong_target_signed_attestation'], False)]:
            key = {'verification_method': record['claim_attestation']['signature']['verification_method'],
                   'public_key_base64url': self.claims['destination_public_key']}
            self.assertTrue(verify_signature(value, key, 'ak.keypackage_claim_attestation.v1\n'))
            self.assertEqual(value['authorization_event_id'] == record['authorization_event_id'] == native_auth, matches)

    def test_finality_and_disposal_proofs(self):
        for name in ('verified_finality_accepted', 'verified_finality_unaccepted_expired', 'exact_owner_package_disposal'):
            if name == 'exact_owner_package_disposal':
                self.assertEqual(set(self.cases[name]['instance']), {'disposable', 'keypackage_ref', 'closed_at'})
                continue
            proof = self.cases[name]['instance']['proof']
            if name.startswith('verified_finality'):
                domain = 'ak.mls_claim_finality.v1'
                key = verifier_key('did:web:governance.example#assertion', bytes([4])*32)
                self.assertEqual(proof['claim_attestation'], self.claims['outcome']['claim_outcome']['claims'][0]['claim_attestation'])
                self.assertEqual('commit_event_id' in proof, name=='verified_finality_accepted')
            self.assertTrue(verify_signature(proof, key, domain+'\n'))
            altered = deepcopy(proof)
            altered['issued_at' if 'owner' in proof else 'checked_at'] = '2020-01-01T00:00:00.000Z'
            self.assertFalse(verify_signature(altered, key, domain+'\n'))

    def test_immutable_governance_finality(self):
        for row in self.lifetime['finality_cases']:
            with self.subTest(row['name']):
                floor = row['floor']
                writes, checked = 0, None
                result = 'pending'
                if not row.get('query', True):
                    result = 'idle'
                elif row['authoritative'] and row['complete'] and row['issuer_matches']:
                    effective = max(floor, row['now'])
                    if row['winner']:
                        result = 'accepted'
                    elif effective >= row['deadline']:
                        if floor < effective and row.get('durable', True):
                            floor, writes = effective, 1
                        if floor == effective:
                            result, checked = 'unaccepted_expired', floor
                self.assertEqual((result, writes, checked), (row['expected'], row['expected_floor_writes'],
                                                             row['expected_checked_at']))
                if result == 'unaccepted_expired':
                    self.assertGreaterEqual(max(floor, row['now'] - 1000), row['deadline'])

    def test_physical_slot_and_unique_claim_selection(self):
        slot = self.lifetime['physical_slot']
        for case in slot['limits']:
            self.assertEqual(case['issued_in_minute'] < 5 and case['outstanding'] < 16, case['allow'])
        tokens, claims, debits = {}, {}, set()
        for request in slot['requests']:
            key = request['requester'], request['token']
            if key not in tokens:
                claim = len(tokens) + 1
                tokens[key] = claim
                debits.add('original')
                claims[claim] = dict(package='original', expires=slot['deadline'], digest=request['digest'])
            claim = tokens[key]
            result = claim if claims[claim]['digest'] == request['digest'] else 'duplicate_conflict'
            self.assertEqual(result, request['expected'])
        self.assertEqual(len(debits), slot['expected_debits'])
        self.assertEqual(len({c['expires'] for c in claims.values()}), 1)
        winner = None
        for attempt in slot['attempts']:
            allowed = (winner is None and attempt['claim'] in claims
                       and attempt['package'] == claims[attempt['claim']]['package']
                       and attempt['committed_at'] < claims[attempt['claim']]['expires'])
            self.assertEqual(allowed, attempt['accepted'])
            if allowed:
                winner = attempt['claim']
        self.assertEqual(winner, slot['winner'])
        for read in slot['reads']:
            self.assertGreater(read['now'], slot['deadline'])
            visible = read['claim'] == winner and read['authorized']
            self.assertEqual(claims[winner]['digest'] if visible else None, read['expected'])

    def test_bounded_replenishment(self):
        registry = json.loads((ART / 'registry/operation-registry.json').read_text())['operations']
        upload = next(op for op in registry if op['operation'] == 'ak.self.keys.keypackages.command.upload.v1')
        self.assertEqual((upload['idempotency_mechanism'], upload['canonical_hash_input'], upload['retry_safe']),
                         ('canonical_hash', 'full_body', True))
        defs = json.loads((ART / 'schemas/keypackage-operations.schema.json').read_text())['$defs']
        self.assertTrue({'expires_at', 'strand_id', 'mls_group_id'}.isdisjoint(
            defs['keypackages_upload_request_body']['properties']))
        self.assertNotIn('rejections', defs['keypackages_upload_response_body']['properties'])
        self.assertEqual(defs['keypackages_revoke_response_body']['properties']['failures']['items']['$ref'],
                         '#/$defs/failure')
        inventory, receipts = {}, {}
        for row in fixture('keypackage-lifecycle')['upload_replay_cases']:
            with self.subTest(row['case_id']):
                body = row['body']
                before = inventory.copy()
                key = jcs_digest(body)
                if not row['active']:
                    result = 'denied'
                elif key in receipts and row['elapsed'] < 86400:
                    result = receipts[key]
                elif not all(body):
                    result = 'invalid'
                elif set(body).intersection(inventory):
                    result = 'duplicate'
                else:
                    inventory.update(dict.fromkeys(body, 'published'))
                    result = receipts[key] = len(body)
                self.assertEqual(result, row['expected'])
                self.assertEqual(len(inventory) - len(before), row['new_packages'])
                if row['new_packages']:
                    inventory.update(zip(body, ('claimed', 'consumed', 'revoked', 'expired_locally')))
                else:
                    self.assertEqual(inventory, before)

    def test_dispose_only_exact_closed_package(self):
        for row in self.lifetime['disposal_cases']:
            with self.subTest(row['name']):
                closed = all(status in {'invalidated','consumed','unaccepted_expired'} for status in row['claims'])
                self.assertEqual(row['publication_closed'] and row['owner_matches'] and row['upload_known']
                                 and closed, row['expected'])

    def test_equal_json_sources_and_distinct_signed_claim_reuse(self):
        original = claim_source(self.claims)
        source = original['claim_attestation']
        method = original['claim_issuer_resolution']['normalized_did_document']['verification_methods'][0]
        schema = Draft202012Validator({'$ref':'https://arkret.org/v1/schemas/authority-commit-operations.schema.json#/$defs/peer_submit_request_body/properties/mls_add_claim_sources'}, registry=self.registry)
        self.assertTrue(schema.is_valid([original]))
        self.assertFalse(schema.is_valid([original,dict(reversed(list(original.items())))]))
        second = deepcopy(original)
        # A second valid signature over a different request must not reuse this claim slot.
        modified = second['claim_attestation']
        signature = modified.pop('signature')
        modified['claim_request_token'] = 'B' * 32
        key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        signature['signature'] = b64(key.sign(b'ak.keypackage_claim_attestation.v1\n' + jcs(modified)))
        modified['signature'] = signature
        self.assertTrue(schema.is_valid([original,second]))
        key = dict(verification_method=method['verification_method'],public_key_base64url=method['public_key_material']['publicKeyJwk']['x'])
        claimed = set()
        for item, duplicate in [(original,False),(second,True)]:
            attestation = item['claim_attestation']
            self.assertTrue(verify_signature(attestation,key,'ak.keypackage_claim_attestation.v1\n'))
            slot = (jcs(attestation['intended_scope']), attestation['claim_id'])
            self.assertEqual(slot in claimed,duplicate)
            claimed.add(slot)
        distinct = []
        for index in range(1001):
            item = deepcopy(original)
            item['claim_attestation']['claim_request_token'] = f'{index:032d}'
            distinct.append(item)
        self.assertTrue(schema.is_valid(distinct[:1000]))
        self.assertFalse(schema.is_valid(distinct))

    def test_commit_has_one_inline_handshake_carrier(self):
        case = fixture("mls-cross-station-welcome-replication")["schema_validation_cases"][0]
        payload = case["instance"]["event_submission"]["event"]["payload"]
        validator = Draft202012Validator(
            {"$ref": "https://arkret.org/v1/schemas/event-payload.schema.json#/$defs/mls_commit_payload"},
            registry=self.registry,
        )
        self.assertTrue(validator.is_valid(payload))
        reference = {"_".join(("commit", "message", "ref")): payload["group_info_ref"]}
        missing = {k: v for k, v in payload.items() if k != "commit_base64url"}
        for invalid in (missing, missing | reference, payload | reference):
            self.assertFalse(validator.is_valid(invalid))

    def test_complete_peer_and_self_byte_limit(self):
        doc = json.loads((ART/'schemas/mls-roster-authority.schema.json').read_text())
        reserves = doc['$defs']['roster_add_record']['x-arkret-admission-page-budget']
        page = deepcopy(fixture('mls-roster-client-roles')['schema_validation_cases'][0]['instance'])
        source = claim_source(self.claims)
        attestation = source['claim_attestation']
        # Size calculation is subsequent to historical-method and MLS validation.
        record = dict(kind='add', commit_event_id=page['roster']['manifest']['target_commit_event_id'],
                      committed_at=attestation["claimed_at"],commit_stream_position=2,epoch='1',consumed_proposal_ordinal=0,
                      sender_actor_id=attestation['requester_actor_id'],proposal_wire_base64url='AA',
                      claim_attestation=attestation, claim_issuer_resolution_digest="sha256:"+hashlib.sha256(jcs(source["claim_issuer_resolution"])).hexdigest())
        page['roster'].update(records=[record],next_cursor='界'*1024)
        projected = verifier_key(attestation['signature']['verification_method'], bytes(range(32)))
        entry = dict(record_digest='sha256:'+hashlib.sha256(jcs(record)).hexdigest(),claim_attestation_signing_key=projected)
        page['add_signing_keys']=[entry]
        limit = 2097152
        self.assertEqual(reserves['self_page_limit_bytes'],limit)
        record['proposal_wire_base64url'] += 'A' * (limit - page_bounds(page,reserves,source['claim_issuer_resolution'])[1])
        self.assertEqual(page_bounds(page,reserves,source['claim_issuer_resolution'])[1],limit)
        initial = page_bounds(page,reserves,source['claim_issuer_resolution'])
        page['roster']['next_cursor']='\x00'*1024
        page['roster']['manifest']['caller_actor_id']['account_id']['principal_id'] += 'z'*20
        page['manifest_signing_key']['verification_method']='did:web:other.example#rotated'
        self.assertEqual(page_bounds(page,reserves,source['claim_issuer_resolution']),initial)
        self.assertEqual(len(jcs(page['roster']['next_cursor'])),reserves['next_cursor_value_bytes'])
        record['proposal_wire_base64url']+='A'
        peer, owner=page_bounds(page,reserves,source['claim_issuer_resolution'])
        self.assertLess(peer,limit)
        self.assertEqual(owner,limit+1)
        limit=reserves['peer_page_limit_bytes']
        self.assertEqual(limit,4194304)
        record['proposal_wire_base64url'] += 'A' * (limit-peer)
        self.assertEqual(page_bounds(page,reserves,source['claim_issuer_resolution'])[0],limit)
        record['proposal_wire_base64url'] += 'A'
        self.assertEqual(page_bounds(page,reserves,source['claim_issuer_resolution'])[0],limit+1)


# --- Suite section: check_mls_first_join_claim ---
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

    def test_sidecar_owner_device_allocation_closes_selector_and_transcript(self):
        case = fixture("mls-roster-authority")["existing_member_leaf_allocation"]
        base_req = deepcopy(case["first_claim"])
        base_req.pop("target_membership_commit_id", None)
        base_req.pop("leaf_allocation", None)
        allocation = dict(
            device_generation=2,
            device_authorize_event_id=base_req["requester_authorization"]["device_authorize_event_id"],
            genesis_event_id=case["first_claim"]["leaf_allocation"]["genesis_event_id"],
            base_group_state_event_id=case["first_claim"]["leaf_allocation"]["genesis_event_id"],
            epoch="1",
            permission_commit_id=case["first_claim"]["target_membership_commit_id"],
        )
        req = dict(base_req, target_account_id=base_req["requester_account_id"], sidecar_device_allocation=allocation)
        signer = Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)
        unsigned = {k: v for k, v in req.items() if k not in ("service_binding", "requester_authorization")}
        auth = deepcopy(req["requester_authorization"])
        transcript = dict(
            authorization={k: v for k, v in auth.items() if k not in ("kind", "signature")},
            request=unsigned,
            service_binding=req["service_binding"],
        )
        sig = base64.urlsafe_b64encode(
            signer.sign(b"ak.keypackage.peer_claim_authorization.v1\n" + jcs(transcript))
        ).decode("ascii").rstrip("=")
        auth["signature"]["signature"] = sig
        req["requester_authorization"] = auth
        self.assertTrue(self.accepts("keypackage-operations", "sidecar_device_allocation", allocation))
        self.assertTrue(self.accepts("keypackage-operations", "peer_keypackages_claim_fields", unsigned))
        self.assertTrue(self.accepts("keypackage-operations", "keypackages_claim_request_body", req))
        no_perm = dict(allocation)
        no_perm.pop("permission_commit_id")
        self.assertTrue(
            self.accepts("keypackage-operations", "keypackages_claim_request_body", dict(req, sidecar_device_allocation=no_perm))
        )
        from cryptography.exceptions import InvalidSignature
        tampered = deepcopy(transcript)
        tampered["request"]["sidecar_device_allocation"]["device_generation"] = 3
        with self.assertRaises(InvalidSignature):
            signer.public_key().verify(
                base64.urlsafe_b64decode(sig + "=="),
                b"ak.keypackage.peer_claim_authorization.v1\n" + jcs(tampered),
            )
        for bad in (
            dict(req, target_device_ids=[req["target_device_ids"][0], "ak:device:01904100-0000-7000-8000-0000000000ff"]),
            dict(req, last_resort_allowed=True),
            dict(req, target_membership_commit_id=case["first_claim"]["target_membership_commit_id"]),
            dict(req, leaf_allocation=case["first_claim"]["leaf_allocation"]),
            dict(req, claim_kind="direct_conversation", strand_id="ak:strand:" + "A" * 44, pair_key="sha256:" + "11" * 32),
            dict(req, sidecar_device_allocation=dict(allocation, extra=True)),
            dict(req, sidecar_device_allocation={k: v for k, v in allocation.items() if k != "device_generation"}),
            dict(req, sidecar_device_allocation={k: v for k, v in allocation.items() if k != "base_group_state_event_id"}),
        ):
            self.assertFalse(self.accepts("keypackage-operations", "keypackages_claim_request_body", bad))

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


# --- Suite section: test_blind_index_mls_epoch_contract ---
import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry


class BlindIndexMlsEpochContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.search_schema = json.loads(
            (ARTIFACTS / "schemas" / "search-service.schema.json").read_text(encoding="utf-8")
        )
        cls.validator = Draft202012Validator(
            {"$ref": cls.search_schema["$id"]},
            registry=cls.registry,
        )

    @staticmethod
    def base_query(epoch: object = "7", scope: dict | None = None, index_generation: object = 3) -> dict:
        return {
            "effective_scope": scope
            if scope is not None
            else {
                "kind": "realm",
                "realm_id": "ak:realm:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
            },
            "epoch": epoch,
            "index_generation": index_generation,
            "blind_tokens": ["0123456789abcdef0123456789abcdef"],
        }

    def test_candidate_query_never_enters_active_wire(self):
        for epoch in ("0", "7", "9007199254740992", "18446744073709551615", -1, "01", None):
            with self.subTest(epoch=epoch):
                self.assertFalse(self.validator.is_valid(self.base_query(epoch)))
        for kind in ("realm_control", "pcr", "call"):
            self.assertFalse(self.validator.is_valid(self.base_query(scope={"kind": kind})))

    def test_candidate_rejection_and_opaque_client_storage(self) -> None:
        fixture = json.loads(
            (ARTIFACTS / "fixtures" / "privacy-security-fixture.json").read_text(encoding="utf-8")
        )
        vectors = {row["vector"]: row for row in fixture["cases"] if "vector" in row}
        stale = vectors["ak.vector.search.blind_index_stale_posting_fail_closed.v1"]
        self.assertTrue(
            any(item["state_change"] == "mls_epoch_rotate" for item in stale["inputs"])
        )
        self.assertTrue(stale["expected"]["must_not_return_unauthorized_hit"])
        self.assertTrue(stale["expected"]["stale_posting_rejected_or_filtered"])

        sep = vectors["ak.vector.search.surface_separation_no_plaintext_leakage.v1"]
        search_surface = next(
            s for s in sep["input"]["surfaces"] if s["surface"] == "privacy_preserving_search"
        )
        self.assertEqual(stale["expected"]["error_code"], "unsupported_feature")
        self.assertEqual(search_surface["profile"], "ak.profile.search.client_index.v1")
        self.assertEqual(set(search_surface["payload"]), {"blob_ref", "storage_encryption"})
        manifest = fixture["search_shard_kat"]["decrypted_manifest"]
        self.assertEqual(manifest["index_generation"], 7)
        self.assertEqual(manifest["shards"][0]["blob_ref"], search_surface["payload"]["blob_ref"])
        self.assertNotIn({"$ref": "#/$defs/blind_index_query"}, self.search_schema["oneOf"])


# --- Suite section: test_carrier_and_leave ---
"""Verified projection tests for message carriers and governing Station leaves."""

import json
import unittest
from copy import deepcopy

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.artifact_lint.core import ARTIFACTS, schema_validator
from tools.generators.lib.native_proof import Ed25519PublicKey
from tools.generators.lib.realm_actor_contract import token
from tools.generators.lib.recovery_commit_kat import SERVICE_VM, b64u, digest, jcs, typed, unb64


def test_carrier_and_leave_fixture(name):
    return json.loads((ARTIFACTS / "fixtures" / f"{name}-fixture.json").read_text(encoding="utf-8"))


def validator(name, fragment=""):
    return schema_validator(ARTIFACTS / "schemas" / f"{name}.schema.json", fragment)


def project(head, carrier, *, floor, eligible=True, disclosed=True, retained=True,
            redacted=False, first_seen=None, proof=True, predecessor=True):
    if not (eligible and disclosed and retained) or redacted or not head:
        return "not_found"
    if carrier["stream"] != head["stream"] or carrier["position"] < floor:
        return "not_found"
    if not (proof and predecessor) or carrier != head:
        return "pending"
    if first_seen is not None and first_seen != carrier["payload"]["creation_context"]:
        return "reject"
    return "present"


class CarrierFloor(unittest.TestCase):
    def test_current_row_and_signed_event(self):
        cases = {c["case_id"]: c["input"] for c in test_carrier_and_leave_fixture("event-acceptance")["event_cases"]}
        revise = cases["message_revise"]["payload"]
        cipher = cases["message_create"]["payload"]["encrypted_content"]
        row = validator("current-state", "#/$defs/current_message_revision")
        for key, body in (("content", revise["content"]), ("encrypted_content", cipher)):
            for strand in (token("strand", 1), token("strand", 2)):
                context = dict(revise["creation_context"], strand_id=strand)
                payload = dict(
                    message_id=revise["message_id"],
                    expected_commit_id=revise["expected_commit_id"],
                    creation_context=context,
                )
                payload[key] = body
                current = dict(selector=dict(kind="message_revision", message_id=payload["message_id"]),
                               revision=dict(commit_id=token("stream_commit"), stream_position=7),
                               value=payload)
                row.validate(current)
                for field in context:
                    bad = deepcopy(current)
                    del bad["value"]["creation_context"][field]
                    self.assertFalse(row.is_valid(bad))
                head = dict(stream="realm", position=7, event_id=token("event", 2),
                            commit_id=current["revision"]["commit_id"], payload=payload)
                self.assertEqual(project(head, head, floor=7), "present")
                self.assertEqual(project(head, head, floor=7, first_seen=context), "present")
                for field, value in (("strand_id", token("strand", 3)), ("created_by", {}),
                                     ("created_at", "2026-11-09T00:00:00.000Z")):
                    forged = dict(context, **{field: value})
                    self.assertEqual(project(head, head, floor=7, first_seen=forged), "reject")
                for gate in ("predecessor", "proof"):
                    self.assertEqual(project(head, head, floor=7, **{gate: False}), "pending")
                for gate in ("eligible", "disclosed", "retained", "redacted"):
                    self.assertEqual(project(head, head, floor=7, **{gate: gate == "redacted"}),
                                     "not_found")
                for field in ("event_id", "commit_id"):
                    self.assertEqual(project(head, dict(head, **{field: "other"}), floor=7), "pending")
                self.assertEqual(project(head, dict(head, stream="other"), floor=7), "not_found")
                self.assertEqual(project(head, head, floor=8), "not_found")
                creation = dict(head, position=2, event_id=token("event", 1))
                self.assertEqual(project(creation, creation, floor=7), "not_found")
                self.assertEqual(project(head, creation, floor=7), "not_found")
                self.assertEqual(project(creation, creation, floor=1), "present")
                self.assertEqual(project(head, creation, floor=1), "pending")

    def test_reaction_page_precedes_authorized_carrier(self):
        page = {"original_tag": 3}
        floor = 7
        carrier = dict(stream="realm", position=7)
        downloaded = set()

        def visible(**gates):
            if 7 in downloaded and project(carrier, carrier, floor=floor, **gates) == "present":
                return set(page)
            return set()

        self.assertFalse(visible())
        downloaded.add(7)
        self.assertEqual(visible(), {"original_tag"})
        self.assertNotIn(page["original_tag"], downloaded)
        self.assertFalse(visible(redacted=True))
        self.assertFalse(visible(eligible=False))
        del page["original_tag"]
        self.assertFalse(visible())


class GovernorLeave(unittest.TestCase):
    def test_native_signer_at_original_cut(self):
        row = next(r for r in test_carrier_and_leave_fixture("call-current")["original_rows"]
                   if r["event"]["payload"].get("roster_delta", {}).get("operation") == "leave")
        body = {k: v for k, v in row["event"].items() if k not in ("event_id", "producer_proof")}
        governor = dict(kind="service", service_id="ak:did_core:web:station.example")
        body["actor_id"] = governor
        event_id = typed("event", body)
        signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        public = b64u(signer.public_key().public_bytes_raw())
        key = dict(public_key_base64url=public, governance_generation="1")
        accepted = row["commit"]["committed_at"]
        fact = dict(kind="call_service", event_id=event_id, actor=governor,
                    verification_method=SERVICE_VM, key=key, accepted_at=accepted)
        check = validator("authority-commit-operations", "#/$defs/call_service_historical_signer_fact")
        check.validate(fact)
        transcript = dict(context="ak.event_proof.v1", event_digest=digest(body),
                          actor_id=governor, verification_method=SERVICE_VM, created_at=body["created_at"])
        signature = signer.sign(b"ak.event_proof.v1\n" + jcs(transcript))
        proof = dict(verification_method=SERVICE_VM, created_at=body["created_at"],
                     signature=b64u(signature))
        validator("event-envelope").validate(dict(body, event_id=event_id, producer_proof=proof))

        def install(candidate, *, station=governor, generation="1", at=accepted, raw=signature,
                    expected=digest(fact), event=body):
            if not candidate or not check.is_valid(candidate) or digest(candidate) != expected:
                return False
            source = candidate["key"]
            if (candidate["actor"] != station or candidate["accepted_at"] != at or
                    source.get("governance_generation") != generation or "media_assignment_ref" in source or
                    candidate["verification_method"] != SERVICE_VM or source["public_key_base64url"] != public or
                    candidate["event_id"] != typed("event", event) or event["actor_id"] != station or
                    set(event["payload"]) != {"call_id", "roster_delta"}):
                return False
            try:
                Ed25519PublicKey.from_public_bytes(unb64(public)).verify(raw, b"ak.event_proof.v1\n" + jcs(transcript))
            except InvalidSignature:
                return False
            return True

        self.assertTrue(install(fact))
        self.assertFalse(install(None))
        for changes in (dict(station=dict(kind="service", service_id="ak:did_core:web:source.example")),
                        dict(generation="2"), dict(at="2026-09-21T00:00:00.000Z"),
                        dict(expected=digest(key)), dict(raw=bytes(64))):
            self.assertFalse(install(fact, **changes))
        assignment = dict(event_id=token("event"), commit_id=token("stream_commit"),
                          stream_ref=body["scope_ref"], stream_position=2)
        for patch in (dict(media_assignment_ref=assignment), dict(public_key_base64url=b64u(bytes(32)))):
            forged = dict(fact, key=dict(key, **patch))
            check.validate(forged)
            self.assertFalse(install(forged, expected=digest(forged)))
        modified = dict(body, payload=dict(body["payload"], recording={}))
        mixed = dict(fact, event_id=typed("event", modified))
        self.assertFalse(install(mixed, expected=digest(mixed), event=modified))


# --- Suite section: test_founding_and_welcome ---
"""Founding, signed Welcome lookup and receiver-side disclosure boundaries."""
import base64
import hashlib
import unittest

from jsonschema import Draft202012Validator

from tools.formal import artifact
from tools.generators.lib.reference_json import jcs_bytes


def test_founding_and_welcome_fixture(name):
    return artifact(f"fixtures/{name}-fixture.json")


def lookup(row, maximum):
    if row.get("second_signed_commit"):
        return "freeze"
    if row.get("position", 7) < row.get("floor", 0) or not all(
        row.get(key, True) for key in ("full", "signed", "endpoint", "scan", "can_release", "same_session")
    ):
        return "stop"
    if not all(row.get(key, True) for key in ("baseline", "continuous", "roster")):
        position = row.get("position", 7)
        if "before_position" in row:
            if row["before_position"] != (None if position == maximum else position + 1) or row["limit"] != 1:
                return "stop"
        return "scan"
    return "install"


class FoundingAndWelcome(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.defs = artifact("schemas/authority-commit-operations.schema.json")["$defs"]

    def test_direct_founding_transcript(self):
        given = test_founding_and_welcome_fixture("registered-atomic-units")["given"]["direct_founding"]
        ids = given["event_ids"]
        self.assertEqual(given["positions"], list(range(5)))
        self.assertEqual(len(set(ids)), 5)
        self.assertEqual(ids[3].replace("ak:event:", "ak:strand:"), given["main_strand_id"])

        def commitment(events):
            data = b"ak.direct_conversation.founding_unit.v1\n" + jcs_bytes({"event_ids": events})
            return "sha256:" + hashlib.sha256(data).hexdigest()

        self.assertEqual(commitment(ids), given["founding_unit_digest"])
        for i in range(5):
            self.assertNotEqual(commitment(ids[:i] + ids[i+1:]), given["founding_unit_digest"])
        slots = artifact("registry/contract-registry.json")["realm_bootstrap_registry"]["direct_conversation"]["ordered_slots"]
        kinds = [s["event_kind"] for s in slots]
        self.assertEqual(kinds, ["ak.realm.create", "ak.member.state", "ak.member.state",
                                 "ak.strand.create", "ak.mls.genesis"])
        rules = artifact("registry/operation-registry.json")["direct_conversation_admission_mappings"]["rules"]
        mask = next(rule["masked_actions"] for rule in rules if "masked_actions" in rule)
        self.assertEqual(set(mask["founding"]), set(kinds))
        self.assertEqual(mask["materialization"], ["ak.mls.commit"])
        for rule in test_founding_and_welcome_fixture("direct-conversation-admission")["rules"]:
            row = rule["positive"]
            if row.get("carrier") == "direct_conversation_founding_unit_submission":
                self.assertEqual(row["ordered_kinds"], kinds)
                self.assertEqual(row["founder_leaves"], 1)

    def test_inline_only_on_final_slot(self):
        bounds = test_founding_and_welcome_fixture("federation-authority-forward-mls-material")["world"]["direct_founding_material"]
        self.assertEqual(bounds["slot"], 4)
        self.assertFalse(bounds["replicate_inline"])
        self.assertEqual(bounds["max_decoded_bytes"], 65536)
        unit = self.defs["direct_conversation_founding_unit_submission"]
        rows = unit["properties"]["events"]["prefixItems"]
        for row in rows[:4]:
            schema = self.defs[row["$ref"].split("/")[-1]]
            self.assertIn({"not": {"required": ["mls_group_state_material"]}}, schema["allOf"])
        last = self.defs[rows[4]["$ref"].split("/")[-1]]
        self.assertEqual(set(last["required"]), {"event", "mls_group_state_material"})
        material = last["properties"]["mls_group_state_material"]
        for field in ("group_info_base64url", "ratchet_tree_base64url"):
            limit = material["properties"][field]["maxLength"]
            self.assertEqual(bounds["max_encoded_chars"], limit)
            for size in (65536, 65537):
                encoded = base64.urlsafe_b64encode(bytes(size)).rstrip(b"=")
                self.assertEqual(len(encoded) <= limit, size == 65536)
        replica = self.defs["committed_direct_conversation_mls_genesis"]["allOf"][1]
        self.assertIn("mls_group_state_material", replica["properties"]["event_submission"]["not"]["required"])

    def test_signed_lookup(self):
        operations = artifact("registry/operation-registry.json")["operations"]
        get = next(op for op in operations if op["operation"] == "ak.self.committed_event.resource.get.v1")
        query = {p["name"] for p in get["http_binding"]["parameters"] if p["in"] == "query"}
        self.assertTrue({"include_payload", "include_authority_signatures"} <= query)
        before = self.defs["stream_scan_request_body"]["properties"]["before_position"]
        validator = Draft202012Validator(before)
        maximum = 2**53 - 1
        self.assertTrue(validator.is_valid(None))
        self.assertFalse(validator.is_valid(maximum + 1))
        for row in test_founding_and_welcome_fixture("mls-cross-station-welcome-replication")["welcome_lookup"]:
            with self.subTest(row["scenario"]):
                self.assertEqual(lookup(row, maximum), row["expect"])

    def test_join_cut_and_disclosure_precede_grant_diagnostics(self):
        intake = artifact("schemas/realm-join-intake.schema.json")["$defs"]
        for shape in ("public_preview", "self_prepare_response_body"):
            self.assertIn("mls_activated", intake[shape]["required"])
            self.assertEqual(intake[shape]["properties"]["mls_activated"]["type"], "boolean")
        self.assertEqual(set(intake["public_preview"]["required"]), {
            "realm_id", "join_rule", "history_access", "governance_generation", "mls_activated"
        })
        roster = test_founding_and_welcome_fixture("mls-roster-authority")
        kinds = {row["event"]["kind"] for row in roster["invite_admissions"]}
        kinds.add(roster["signed_member_event"]["kind"])
        self.assertEqual(kinds, {"ak.member.state", "ak.invite.accept", "ak.realm_invite_link.accept"})
        reasons = {row["code"]: row for row in artifact("registry/error-code-registry.json")["reason_codes"]}
        mappings = artifact("registry/operations-error-mapping.json")["operations"]
        for op in ("ak.self.events.command.submit.v1", "ak.peer.events.command.submit.v1"):
            allowed = next(row["operation_specific"] for row in mappings if row["operation"] == op)
            for reason in ("mls_join_grant_required", "mls_join_grant_not_applicable"):
                self.assertIn(reason, allowed)
                self.assertEqual(reasons[reason]["problem_code"], "failed_precondition")
                self.assertEqual(reasons[reason]["response_status"], 409)

        def submit(visible, eligible, joined, active, grant):
            if not visible or not eligible:
                return "not_found", 0
            if grant != (active and joined):
                return ("mls_join_grant_not_applicable" if grant else "mls_join_grant_required"), 0
            return "accepted", int(joined)

        for kind in kinds:
            with self.subTest(kind):
                self.assertEqual(submit(True, True, True, True, True), ("accepted", 1))
                self.assertEqual(submit(True, True, True, True, False), ("mls_join_grant_required", 0))
                self.assertEqual(submit(True, True, True, False, True), ("mls_join_grant_not_applicable", 0))
                for grant in (False, True):
                    self.assertEqual(submit(False, True, True, True, grant), ("not_found", 0))
                    self.assertEqual(submit(True, False, True, True, grant), ("not_found", 0))
        self.assertEqual(submit(True, True, False, True, False), ("accepted", 0))
        self.assertEqual(submit(True, True, False, True, True), ("mls_join_grant_not_applicable", 0))

    def test_routing_hints_are_local_to_self(self):
        peer = self.defs["peer_submit_request_body"]["properties"]["event_submission"]["allOf"][0]
        replica = self.defs["committed_event_submission"]["properties"]["event_submission"]
        for carrier in (peer, replica):
            self.assertIn({"not": {"required": ["authority_locator_hints"]}}, carrier["allOf"])
        upload = artifact("schemas/keypackage-operations.schema.json")["$defs"]
        self.assertNotIn("rejections", upload["keypackages_upload_response_body"]["properties"])
        self.assertFalse({"expires_at", "strand_id", "mls_group_id"} &
                         upload["keypackages_upload_request_body"]["properties"].keys())
        revoke_failure = upload["keypackages_revoke_response_body"]["properties"]["failures"]["items"]
        self.assertIn(revoke_failure["$ref"].split("/")[-1], upload)


# --- Suite section: test_invite_locator_and_signer_binding ---
"""Independent locator transcripts and authenticated self-query slot vectors."""
import base64
import hashlib
import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ART = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def canonical(value):
    # The vectors contain only ASCII keys, strings, integers and booleans.
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class InviteAndSigner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = [read(p) for p in (ART / "schemas").glob("*.schema.json")]
        cls.registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)
        cls.loc = read(ART / "fixtures/invite-new-source-quota-fixture.json")["locator_delivery"]
        cls.batch = read(ART / "fixtures/signer-key-historical-coordinate-fixture.json")

    def schema(self, name, part):
        return Draft202012Validator(
            {"$ref": f"https://arkret.org/v1/schemas/{name}.schema.json#/$defs/{part}"},
            registry=self.registry)

    def test_original_and_peer_projection(self):
        station = Ed25519PublicKey.from_public_bytes(decode(self.loc["station_public_key"]))
        peer = self.schema("invite-delivery-request", "introduction_evidence")
        own = self.schema("invite-delivery-request", "self_invite_dispatch_request_body")
        a, b = self.loc["same_account"]
        self.assertEqual(a["original"]["account_id"], b["original"]["account_id"])
        self.assertNotEqual(a["introduction_evidence_digest"], b["introduction_evidence_digest"])
        for case in (a, b):
            body = case["original"].copy()
            proof = body.pop("proofs")[0]["proof"].copy()
            signature = decode(proof.pop("signature"))
            self.assertEqual(proof["payload_digest"], digest(body))
            binding = dict(context="ak.principal_locator_proof.v1", account_id=body["account_id"], **proof)
            self.assertEqual(binding, case["transcript"])
            station.verify(signature, canonical(binding))
            with self.assertRaises(InvalidSignature):
                station.verify(signature, canonical(body))
            evidence = dict(kind="locator_ref", principal_locator_digest=digest(case["original"]))
            self.assertEqual(evidence, case["delivery"])
            self.assertNotEqual(evidence["principal_locator_digest"], body["locator_ref_digest"])
            self.assertNotEqual(digest(body), evidence["principal_locator_digest"])
            self.assertEqual(digest(evidence), case["introduction_evidence_digest"])
            source = dict(kind="locator_ref", principal_locator=case["original"])
            retry = dict(schema="ak.schema.invite_delivery_request.v1",
                         invite_address=dict(account_id=body["account_id"]),
                         introduction_evidence=source, invite_id="ak:invite:AQ" + "A" * 42)
            own.validate(retry)
            peer.validate(evidence)
            for bad in (source, dict(kind="locator_ref"), dict(evidence, **{"principal_locator": case["original"]}),
                        dict(evidence, locator_ref_digest=body["locator_ref_digest"])):
                self.assertFalse(peer.is_valid(bad))
            self.assertFalse(own.is_valid(dict(retry, introduction_evidence=evidence)))
            self.assertFalse(own.is_valid(dict(retry, service_resolution=body["service_resolution"])))

    def test_token_floor(self):
        resolve = self.schema("principal-locator", "principal_locator_resolve_request_body")
        self.assertFalse(resolve.is_valid(dict(locator_token="a" * 31)))
        resolve.validate(dict(locator_token="a" * 32))

    def test_manageable_locator_pages(self):
        fixture = read(ART / "fixtures/invite-locator-list-fixture.json")
        validator = self.schema("principal-locator", "invite_locator_list_response_body")
        for case in fixture["schema_validation_cases"]:
            self.assertEqual(case["expect_valid"], validator.is_valid(case["instance"]), case["case_id"])
        sample = fixture["schema_validation_cases"][0]["instance"]["locators"][0]
        rows = [dict(sample, locator_id=sample["locator_id"][:-3] + f"{i:03x}") for i in range(65)]
        validator.validate(dict(locators=rows[:64], has_more=True, next_cursor="ak:cursor:QQ"))
        self.assertFalse(validator.is_valid(dict(locators=rows, has_more=False)))

    def test_locator_continuation_rechecks_current_eligibility(self):
        fixture = read(ART / "fixtures/invite-locator-list-fixture.json")
        owner = ("alice", "home")
        # Two equal deadlines, a later deadline, an expired row and two foreign accounts.
        rows = [(10, "a", owner), (10, "b", owner), (11, "c", owner),
                (9, "d", owner), (11, "e", ("alice", "other")), (11, "f", ("bob", "home"))]
        for case in fixture["continuation_cases"]:
            boundary = (10, case["after"])
            visible = [(expiry, key) for expiry, key, account in rows
                       if account == owner and expiry > 9 and (expiry, key) > boundary
                       and key not in case["revoked"] and key not in case["bound"]]
            self.assertEqual(case["expected"], [key for _, key in sorted(visible)], case["case_id"])

    def test_rotation(self):
        issue = self.schema("principal-locator", "invite_locator_issue_request_body")
        issue.validate({})
        self.assertFalse(issue.is_valid(dict(display_hint=None)))
        issue.validate(dict(replaces_locator_id="ak:invite_locator:01964137-0000-7000-8000-000000000001",
                            display_hint=None))

    def test_one_time_durable_binding(self):
        for trace in self.loc["single_use_traces"]:
            issued = revoked = denied = False
            owner = None
            writes = quota = 0
            for step in trace["steps"]:
                if step == "resolve":
                    self.assertFalse(issued or revoked)
                    issued = True
                elif step == "revoke":
                    revoked = True
                elif step.startswith("bind_"):
                    if issued and not revoked and owner is None:
                        owner = step[-1]
                elif step == "policy_deny":
                    denied = True
                elif step.startswith("commit_"):
                    if owner == step[-1] and not denied and not writes:
                        quota += 1
                        writes += 1
                else:
                    self.assertIn(step, {"sign_failure", "resolve_loser", "token_digest_as_D",
                                        "wrong_station", "no_route", "cold_verified_route",
                                        "crash", "retry_A", "stale_proxy", "expired_proxy",
                                        "lost_receipt", "reconcile_A", "new_nonce_A", "new_key_A"})
            self.assertEqual((writes, quota), (trace["writes"], trace["quota"]), trace)

    def test_authenticated_slots(self):
        v = self.batch["self_query_correlation"]
        request, response = v["request"], v["response"]
        self.schema("signer-key-operations", "query_request_body").validate(request)
        check = self.schema("signer-key-operations", "query_response_body")
        check.validate(response)
        results = response["resolutions"]
        selectors = request["queries"]
        self.assertNotEqual(results[0], results[2])
        self.assertEqual(results[1], results[3])
        self.assertNotEqual(selectors[1], selectors[3])
        for case in v["permutations"]:
            slots = [results[i] for i in case["order"]]
            check.validate(dict(response, resolutions=slots))
            # Independently frozen prior endpoint facts, never supplied by a response.
            matches = len(slots) == len(selectors)
            for index, row in enumerate(slots[:len(selectors)]):
                if row["status"] == "resolved":
                    device = int(selectors[index]["device_id"][-1])
                    matches &= row["endpoint_bundle_ref"] == "ak:endpoint_bundle:" + base64.urlsafe_b64encode(b"\x01" + bytes.fromhex(str(device)*64)).rstrip(b"=").decode("ascii")
            self.assertEqual(matches, case["accept"])
        for i in range(len(results)):
            slots = results.copy()
            slots[i] = dict(results[i], selector=selectors[i])
            self.assertFalse(check.is_valid(dict(response, resolutions=slots)))


# --- Suite section: test_mls_keypackage_actor_ciphersuite_closure ---
import sys
import base64
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint import fixtures
from tools.artifact_lint.core import ARTIFACTS, Lint


REQUIRED_FILES = (
    "fixtures/mls-keypackage-endpoint-kat-fixture.json",
    "fixtures/keypackage-lifecycle-fixture.json",
    "registry/mls-ciphersuite-registry.json",
    "schemas/keypackage-operations.schema.json",
)


class MlsKeypackageActorCiphersuiteClosureTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.artifacts = Path(self.temporary.name) / "artifacts"
        for relative in REQUIRED_FILES:
            source = ARTIFACTS / relative
            target = self.artifacts / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def read(self, relative: str) -> dict:
        return json.loads((self.artifacts / relative).read_text(encoding="utf-8"))

    def write(self, relative: str, value: dict) -> None:
        (self.artifacts / relative).write_text(
            json.dumps(value, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    def run_gate(self) -> list[str]:
        lint = Lint()
        with patch.object(fixtures, "ARTIFACTS", self.artifacts):
            fixtures.check_mls_keypackage_actor_ciphersuite_closure(lint)
        return lint.errors

    def assert_rejected(self, errors: list[str], phrase: str) -> None:
        self.assertTrue(errors, "mutation unexpectedly passed")
        self.assertTrue(any(phrase in error for error in errors), "\n".join(errors))

    def test_shipped_closure_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_claim_scope_is_required_in_both_signed_carriers(self) -> None:
        relative = "schemas/keypackage-operations.schema.json"
        for name in ["keypackages_claim_request_body", "peer_keypackages_claim_fields"]:
            with self.subTest(name=name):
                original = self.read(relative)
                changed = json.loads(json.dumps(original))
                changed["$defs"][name]["required"].remove("intended_scope")
                self.write(relative, changed)
                self.assert_rejected(self.run_gate(), "must bind the complete executable target scope")
                self.write(relative, original)

    def test_wrong_claim_scope_group_binding_fails_artifact_gate(self) -> None:
        relative = "fixtures/keypackage-lifecycle-fixture.json"
        value = self.read(relative)
        request = value["schema_validation_cases"][0]["instance"]
        request["mls_group_id"] = "A" * 43
        self.write(relative, value)
        self.assert_rejected(self.run_gate(), "claim target scope")

    def test_complete_actor_id_cannot_collapse_to_principal(self) -> None:
        relative = "fixtures/mls-keypackage-endpoint-kat-fixture.json"
        data = self.read(relative)
        data["cases"][0]["endpoint"]["actor_id"] = "ak:did_core:webvh:z6mkkatordinary"
        self.write(relative, data)
        self.assert_rejected(self.run_gate(), "complete ActorId object")

    def test_basic_credential_bytes_must_equal_actor_jcs(self) -> None:
        relative = "fixtures/mls-keypackage-endpoint-kat-fixture.json"
        data = self.read(relative)
        data["cases"][0]["leaf_credential"] = base64.urlsafe_b64encode(b"collapsed").rstrip(b"=").decode()
        self.write(relative, data)
        self.assert_rejected(self.run_gate(), "UTF8(RFC8785_JCS(complete ActorId))")

    def test_numeric_suite_must_match_active_registry_row(self) -> None:
        relative = "fixtures/mls-keypackage-endpoint-kat-fixture.json"
        data = self.read(relative)
        data["cases"][0]["cipher_suite"] = 3
        self.write(relative, data)
        self.assert_rejected(self.run_gate(), "sole active registry ciphersuite")

    def test_keypackage_signature_mutation_is_rejected(self) -> None:
        relative = "fixtures/mls-keypackage-endpoint-kat-fixture.json"
        data = self.read(relative)
        encoded = data["cases"][0]["keypackage"]
        raw = bytearray(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
        raw[-1] ^= 1
        data["cases"][0]["keypackage"] = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        self.write(relative, data)
        self.assert_rejected(self.run_gate(), "KeyPackageTBS signature does not verify")

    def test_leaf_digest_cannot_be_stale(self) -> None:
        relative = "fixtures/mls-keypackage-endpoint-kat-fixture.json"
        data = self.read(relative)
        data["cases"][0]["leaf_node_sha256"] = "sha256:" + "0" * 64
        self.write(relative, data)
        self.assert_rejected(self.run_gate(), "leaf_node_sha256")

    def test_claim_and_upload_schemas_must_require_actor_id(self) -> None:
        relative = "schemas/keypackage-operations.schema.json"
        data = self.read(relative)
        data["$defs"]["keypackage_claim_record"]["required"].remove("actor_id")
        self.write(relative, data)
        self.assert_rejected(self.run_gate(), "must require the complete common ActorId")

    def test_publish_rejection_case_cannot_be_removed(self) -> None:
        relative = "fixtures/keypackage-lifecycle-fixture.json"
        data = self.read(relative)
        case = next(row for row in data["cases"] if row.get("name") == "mls_keypackage_actor_and_ciphersuite_closure")
        case["rejection_cases"] = [
            row for row in case["rejection_cases"] if row["name"] != "publish_rejects_unregistered_suite"
        ]
        self.write(relative, data)
        self.assert_rejected(self.run_gate(), "rejection matrix drifted")

    def test_try_many_cannot_fall_through_to_active_suite(self) -> None:
        relative = "fixtures/keypackage-lifecycle-fixture.json"
        data = self.read(relative)
        case = next(row for row in data["cases"] if row.get("name") == "mls_keypackage_actor_and_ciphersuite_closure")
        row = next(row for row in case["rejection_cases"] if row["name"] == "try_many_is_not_a_fallback")
        row["accepted_later_suite"] = True
        self.write(relative, data)
        self.assert_rejected(self.run_gate(), "must stop at the reserved selector")

    def test_foreign_suite_cannot_be_rewritten(self) -> None:
        relative = "fixtures/keypackage-lifecycle-fixture.json"
        data = self.read(relative)
        case = next(row for row in data["cases"] if row.get("name") == "mls_keypackage_actor_and_ciphersuite_closure")
        row = next(
            row for row in case["rejection_cases"] if row["name"] == "foreign_suite_identifier_is_not_rewritten"
        )
        row["rewrite_performed"] = True
        self.write(relative, data)
        self.assert_rejected(self.run_gate(), "must refuse local rewrite")

    def test_reserved_suite_must_really_be_reserved(self) -> None:
        relative = "registry/mls-ciphersuite-registry.json"
        data = self.read(relative)
        data["ciphersuites"][1]["status"] = "active"
        self.write(relative, data)
        self.assert_rejected(self.run_gate(), "exactly one active MLS ciphersuite")

    def test_runner_invokes_gate(self) -> None:
        source = (Path(__file__).resolve().parents[2] / "artifact_lint" / "runner.py").read_text(encoding="utf-8")
        self.assertIn("check_mls_keypackage_actor_ciphersuite_closure(lint)", source)


# --- Suite section: test_mls_roster_client_roles ---
"""Single-boundary mutations for ordinary-client MLS verification responsibilities."""

import copy
import base64
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.artifact_lint import mls_roster_client_roles as gate
from tools.artifact_lint.core import Lint


class RosterClientRoleTests(unittest.TestCase):
    def run_gate(self, mutate=None):
        original = gate.load_json
        def load(lint, path):
            data = copy.deepcopy(original(lint, path))
            if mutate:
                mutate(path.name, data)
            return data
        with patch.object(gate, "load_json", load):
            lint = Lint()
            gate.check_mls_roster_client_roles(lint)
            return lint.errors

    def test_partial_roster_cannot_enable_installation(self):
        def mutate(name, data):
            if name == "contract-registry.json":
                roles = data["did_evidence_boundary_registry"]["mls_roster_verification_contract"]["roles"]
                roles["ordinary_client"]["installation_policy"] = "partial"
        self.assertTrue(any("follow complete verification" in error for error in self.run_gate(mutate)))

    def test_signed_full_manifest(self):
        fixture = gate.load_json(Lint(), gate.ARTIFACTS / "fixtures/mls-roster-client-roles-fixture.json")
        case = next(row for row in fixture["schema_validation_cases"] if row["name"] == "signed_roster_genesis")
        page = case["instance"]["roster"]
        key = case["instance"]["manifest_signing_key"]
        self.assertTrue(gate.verify_signature(page["manifest"], key, "ak.mls_roster_authority_manifest.v1\n"))

    def test_admission_time_is_covered_by_the_signed_manifest(self):
        def mutate(name, data):
            if name == "mls-roster-client-roles-fixture.json":
                page = next(row["instance"]["roster"] for row in data["schema_validation_cases"]
                            if row["name"] == "signed_roster_genesis")
                page["records"][0]["committed_at"] = page["manifest"]["issued_at"]
        self.assertTrue(any("committed_at" in message for message in self.run_gate(mutate)))

    def test_committed_contract_and_signature_kat(self):
        self.assertEqual(self.run_gate(), [])

    def test_valid_manifest_cannot_replace_tampered_claim_attestation(self):
        def mutate(name, data):
            if name == "mls-roster-client-roles-fixture.json":
                kat = data["signature_binding_kat"]
                kat["claim_attestation"]["target_membership_commit_id"] = "ak:stream_commit:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        errors = self.run_gate(mutate)
        self.assertTrue(any("target_membership_commit_id" in error or "claim_attestation original signature KAT failed" in error for error in errors), errors)

    def test_ordinary_profile_cannot_require_history_or_network(self):
        for field in ("method_history_verifier", "live_did_discovery"):
            with self.subTest(field=field):
                def mutate(name, data):
                    if name == "contract-registry.json":
                        data["did_evidence_boundary_registry"]["mls_roster_verification_contract"]["roles"]["ordinary_client"][field] = True
                self.assertTrue(self.run_gate(mutate))

    def test_manifest_cannot_replace_recipient_signature_uniqueness_or_leaf(self):
        for field in ("recipient_claim_attestation_signature", "roster_claim_id_uniqueness", "rfc9420_credential_leaf_and_proposal_binding"):
            with self.subTest(field=field):
                def mutate(name, data):
                    if name == "contract-registry.json":
                        data["did_evidence_boundary_registry"]["mls_roster_verification_contract"]["roles"]["ordinary_client"]["checks"].remove(field)
                self.assertTrue(self.run_gate(mutate))

    def test_recovery_origin_and_original_endpoint_checks_cannot_disappear(self):
        for role, check in (("ordinary_client", "recovery_original_endpoint_signature_origin_binding_and_rfc_path_leaf"), ("account_station", "recovery_origin_station_exact_native_history_and_original_source_signature"), ("governance_station", "recovery_origin_station_exact_native_history_and_original_source_signature"), ("independent_auditor", "recovery_origin_station_exact_native_history_and_original_source_signature")):
            def mutate(name, data):
                if name == "contract-registry.json":
                    data["did_evidence_boundary_registry"]["mls_roster_verification_contract"]["roles"][role]["checks"].remove(check)
            self.assertTrue(self.run_gate(mutate))

    def test_commit_signer_and_history_cannot_become_route_sources(self):
        for field in ("self_result_portable", "network_from_retained_commit_signer", "historical_closure_is_current_route"):
            with self.subTest(field=field):
                def mutate(name, data):
                    if name == "contract-registry.json":
                        data["did_evidence_boundary_registry"]["mls_roster_verification_contract"][field] = True
                self.assertTrue(self.run_gate(mutate))

    def test_self_cannot_use_unprojected_peer_result(self):
        def mutate(name, data):
            if name == "contract-registry.json":
                row = next(x for x in data["operation_registry"]["operations"] if x["operation"] == "ak.self.mls.roster_authority.read.resolve.v1")
                row["response_schema_ref"] = "schemas/mls-roster-authority.schema.json#/$defs/roster_read_response_body"
        self.assertTrue(self.run_gate(mutate))

    def test_member_selector_cannot_require_prejoin_genesis_or_open_shape(self):
        for field in ("genesis_event_id", "additionalProperties"):
            def mutate(name, data):
                if name == "mls-roster-authority.schema.json":
                    row = data["$defs"]["mls_member_roster_authority_read_request_body"]
                    if field == "genesis_event_id":
                        row["required"].append(field)
                        row["properties"][field] = {"type": "string"}
                    else:
                        row[field] = True
            self.assertTrue(self.run_gate(mutate))

    def test_self_cannot_use_peer_selector(self):
        def mutate(name, data):
            if name == "contract-registry.json":
                row = next(x for x in data["operation_registry"]["operations"] if x["operation"] == "ak.self.mls.roster_authority.read.resolve.v1")
                row["request_schema_ref"] = "schemas/mls-roster-authority.schema.json#/$defs/mls_roster_authority_read_request_body"
        self.assertTrue(self.run_gate(mutate))

    def test_roster_continuations_use_the_same_wire_contract_in_both_directions(self):
        for definition, field in (
            ("mls_member_roster_authority_read_request_body", "cursor"),
            ("mls_roster_authority_read_request_body", "cursor"),
            ("roster_read_response_body", "next_cursor"),
        ):
            with self.subTest(definition=definition, field=field):
                def mutate(name, data):
                    if name == "mls-roster-authority.schema.json":
                        data["$defs"][definition]["properties"][field] = {"type": "string", "maxLength": 1024}
                self.assertTrue(any("common Cursor" in error for error in self.run_gate(mutate)))

    def test_signature_tampering_and_wrong_historical_key_rejected(self):
        for field in ("claim_receipt", "claim_attestation", "manifest"):
            with self.subTest(field=field):
                def mutate(name, data):
                    if name == "mls-roster-client-roles-fixture.json":
                        data["signature_binding_kat"][field]["signature"]["signature"] = "A" * 86
                self.assertTrue(self.run_gate(mutate))

    def test_key_binding_cannot_be_open_or_optional(self):
        for definition in ("self_roster_read_response_body", "roster_add_signing_keys", "roster_signing_key"):
            with self.subTest(definition=definition):
                def mutate(name, data):
                    if name == "mls-roster-authority.schema.json":
                        data["$defs"][definition]["additionalProperties"] = True
                self.assertTrue(self.run_gate(mutate))

    def test_native_and_role_cases_cannot_disappear(self):
        def mutate(name, data):
            if name == "mls-roster-client-roles-fixture.json":
                data["cases"] = [row for row in data["cases"] if row["case_id"] != "wrong_station_core"]
        self.assertTrue(self.run_gate(mutate))

    def test_recovery_cannot_drop_original_event_or_authorization_binding(self):
        for field in ("original_event", "binding", "record_branch"):
            def mutate(name, data):
                if name != "mls-roster-authority.schema.json":
                    return
                definitions = data["$defs"]
                if field == "record_branch":
                    definitions["roster_record"]["oneOf"] = [row for row in definitions["roster_record"]["oneOf"] if row.get("$ref") != "#/$defs/roster_recovery_record"]
                elif field == "binding":
                    definitions["roster_recovery_record"]["properties"]["commit_event"]["allOf"][1]["properties"]["payload"]["required"] = []
                else:
                    definitions["roster_recovery_record"]["properties"]["commit_event"]["allOf"] = []
            self.assertTrue(self.run_gate(mutate))

    def test_agent_recovery_fact_cannot_become_a_boolean_or_open_claim(self):
        for field in ("event_id", "authorization_event_id", "verification_method"):
            def mutate(name, data):
                if name == "authority-commit-operations.schema.json":
                    data["$defs"]["agent_runtime_historical_signer_fact"]["required"].remove(field)
            self.assertTrue(self.run_gate(mutate))


if __name__ == "__main__":
    unittest.main()
