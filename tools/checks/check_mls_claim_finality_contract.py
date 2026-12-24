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
        self.assertEqual(set(projection), {"endpoint_bundle_id", "device_authorize_event_id",
                                           "attested_at", "expires_at", "verification_method", "signature"})
        unsigned_liveness = {k: v for k, v in projection.items() if k != 'signature'}
        sig_bytes = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64))).sign(
            b'ak.endpoint_liveness_attestation.v1\n' + jcs(unsigned_liveness)
        )
        self.assertEqual(projection['signature'], b64(sig_bytes))
        self.assertEqual(projection['endpoint_bundle_id'], record['claim_attestation']['endpoint_bundle_id'])
        native_auth = projection['device_authorize_event_id']
        self.assertNotEqual(native_auth, self.claims['request']['requester_authorization']['device_authorize_event_id'])
        for value, matches in [(record['claim_attestation'], True),
                               (self.claims['wrong_target_signed_attestation'], False)]:
            key = {'verification_method': record['claim_attestation']['signature']['verification_method'],
                   'public_key_base64url': self.claims['destination_public_key']}
            self.assertTrue(verify_signature(value, key, 'ak.keypackage_claim_attestation.v1\n'))
            self.assertEqual(value['authorization_event_id'] == record['device_authorize_event_id'] == native_auth, matches)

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
        upload = next(op for op in registry if op['operation_id'] == 'ak.self.keys.keypackages.command.upload.v1')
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
