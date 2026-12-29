from __future__ import annotations

import sys
import unittest


# --- Suite section: check_applet_device_scope_contract ---
"""Canonical paired Device scopes and complete operation mapping vectors."""
import json
import unittest
from pathlib import Path
from tools.artifact_lint import core

CHECK_APPLET_DEVICE_SCOPE_CONTRACT_ROOT = Path(__file__).resolve().parents[3]
CHECK_APPLET_DEVICE_SCOPE_CONTRACT_ART = CHECK_APPLET_DEVICE_SCOPE_CONTRACT_ROOT / 'spec/v1/artifacts'


class AppletDeviceScopeContractTest(unittest.TestCase):
    def test_scope_vectors_and_registered_actions(self):
        validator = core.schema_validator(CHECK_APPLET_DEVICE_SCOPE_CONTRACT_ART / 'schemas/event-payload.schema.json', '#/$defs/applet_managed_device_scopes')
        actions = {r['action'] for r in json.loads((CHECK_APPLET_DEVICE_SCOPE_CONTRACT_ART / 'registry/capability-action-registry.json').read_text(encoding='utf-8'))['actions']}
        cases = json.loads((CHECK_APPLET_DEVICE_SCOPE_CONTRACT_ART / 'fixtures/applet-device-scope-fixture.json').read_text(encoding='utf-8'))['cases']
        for case in cases:
            with self.subTest(case=case['name']):
                entries = case['scopes']
                valid = not list(validator.iter_errors(entries))
                if valid:
                    keys = [core.canonical_json(e['effective_scope']).encode() for e in entries]
                    valid = all(x < y for x, y in zip(keys, keys[1:])) and all(
                        all(a in actions for a in e['actions']) and
                        all(x < y for x, y in zip(e['actions'], e['actions'][1:])) for e in entries)
                self.assertEqual(valid, case['valid'])
                permits = valid and bool(case['actions']) and any(
                    e['effective_scope'] == case['scope'] and all(a in e['actions'] for a in case['actions']) for e in entries)
                self.assertEqual(permits, case['permits'])

    def test_operation_rules_are_complete_and_closed(self):
        contract = json.loads((CHECK_APPLET_DEVICE_SCOPE_CONTRACT_ART / 'registry/applet-managed-authority-registry.json').read_text(encoding='utf-8'))['device_authentication']
        rules = contract['operation_scope_rules']
        self.assertEqual([r['operation'] for r in rules], contract['operations'])
        self.assertEqual(len(rules), 23)
        operations = json.loads((CHECK_APPLET_DEVICE_SCOPE_CONTRACT_ART / "registry/operation-registry.json").read_text(encoding="utf-8"))["operations"]
        self.assertEqual(set(contract["operations"]), {v["operation"] for v in operations
                         if "managed_device_signature" in v.get("auth_requirements", {})})
        self.assertEqual(set(contract["operations"]), {v["operation"] for v in operations
                         if any("ManagedDeviceMetadata" in option for option in v["http_binding"]["security"])})
        repair = next(r for r in rules if r['operation'] == 'ak.self.mls.removal_target.read.resolve.v1')
        self.assertEqual(repair['actions'], ['ak.event.read'])
        self.assertEqual(repair['mode'], 'all_actions')
        self.assertFalse(any(op.startswith("ak.self.keys.backup.") for op in contract["operations"]))
        actions = {r['action'] for r in json.loads((CHECK_APPLET_DEVICE_SCOPE_CONTRACT_ART / 'registry/capability-action-registry.json').read_text(encoding='utf-8'))['actions']}
        for r in rules:
            self.assertTrue(set(r['actions']) <= actions)
            self.assertIn(r['mode'], ['all_actions', 'device_control', 'submitted_business_actions'])
            self.assertEqual(bool(r['actions']), r['mode'] == 'all_actions')
            self.assertEqual("control_rule" in r, r["mode"] == "device_control")
        self.assertEqual(sum(r["mode"] == "device_control" for r in rules), 5)
        disposal = next(r for r in rules if r['operation'] == 'ak.self.keys.keypackage_disposal.read.resolve.v1')
        self.assertEqual(disposal['control_rule'], 'own_exact_keypackage_disposal')

    def test_bot_endpoint_possession_is_required(self):
        defs = json.loads((CHECK_APPLET_DEVICE_SCOPE_CONTRACT_ART / "schemas/realm-actor.schema.json").read_bytes())["$defs"]
        self.assertIn("possession_signature", defs["endpoint_key"]["required"])
        self.assertIn("active_endpoint_keys", defs["create_payload"]["required"])
        self.assertEqual(defs["active_endpoint_keys"]["minItems"], 1)

    def test_blob_creation_target_is_not_content_authority(self):
        contract = json.loads((CHECK_APPLET_DEVICE_SCOPE_CONTRACT_ART / 'registry/applet-managed-authority-registry.json').read_text(encoding='utf-8'))['device_authentication']
        binding = contract['blob_upload_binding']
        self.assertEqual(binding['creation_target'], 'signed_metadata_effective_scope')
        self.assertEqual(binding['target_validation'], 'accepted_realm_matching_body_owning_realm')
        self.assertEqual(binding['current_gates'], [
            'membership', 'original_device_scope_and_upload_action',
            'device_authorization_generation_and_expiry', 'installation',
            'e2ee_consent', 'management_policy', 'quota'])
        self.assertEqual(binding['immutable_private_fields'], [
            'blob_ref', 'effective_scope', 'actor_id', 'device_id', 'authorization_ref', 'accepted_at'])
        self.assertEqual(binding['atomic_with'], ['blob_metadata', 'quota'])
        self.assertEqual(binding['retry'], 'preserve_exact_original_binding')
        self.assertEqual(binding['missing_binding'], 'reject_without_default_or_overwrite')
        self.assertFalse(binding['grants_publication_or_read'])
        self.assertEqual(binding['publication_requires'], 'existing_content_action')
        self.assertEqual(binding['read_requires'], 'accepted_content_source_history_and_current_gates')
        self.assertEqual(binding['governance_handoff'], 'complete_private_inventory_import')
        for key in ['new_wire_fields', 'new_permissions', 'new_approvals']:
            self.assertEqual(binding[key], [])
        rule = next(r for r in contract['operation_scope_rules'] if r['operation'] == binding['operation'])
        self.assertEqual(rule['actions'], [binding['operation']])


# --- Suite section: check_applet_management_source ---
"""Executable Applet protocol models and transcript/schema checks; not a SUT."""
import base64
import copy
import hashlib
import json
import unittest
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Lock
from cryptography.exceptions import InvalidSignature
if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry,Resource
from tools.generators.regenerate_applet_management_source_fixture import build,canonical,digest
CHECK_APPLET_MANAGEMENT_SOURCE_ROOT=Path(__file__).resolve().parents[3]
CHECK_APPLET_MANAGEMENT_SOURCE_ART=CHECK_APPLET_MANAGEMENT_SOURCE_ROOT/'spec/v1/artifacts'
ART = CHECK_APPLET_MANAGEMENT_SOURCE_ART
STRIPPED={'approval_signatures'}
def projection(request):return {k:v for k,v in request.items() if k not in STRIPPED}
def decode(s):return base64.urlsafe_b64decode(s+'='*(-len(s)%4))
def verify(domain, host, signature, key):
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(decode(signature), domain.encode() + b'\n' + canonical(host))
        return True
    except (InvalidSignature,ValueError):return False


class Ledger:
    """Reference transaction and immutable intent fence, independent of storage code."""
    def __init__(self,intent,basis):
        self.governor='G0';self.outcomes={}
        self.source_response_body = None
        self.required = ('a', 'b')
        self.consumed = []
        self.current = {"realm_actor_state": 0}
        self.intent,self.basis=copy.deepcopy(intent),copy.deepcopy(basis)
        self.status='pending';self.effects=0;self.quota=0;self.ttl=1000;self.source_time=0;self.lock=Lock()
    def refresh(self,intent,source_time):
        if intent!=self.intent:return 'duplicate_conflict'
        self.source_time=source_time;return self.status
    def admit(self, basis, now=999, *, actor='admin', forbidden=(), crash=False,
              intent=None, authenticated=True, visible=True, votes=('a','b'), direct=False):
        with self.lock:
            if not authenticated:return 'unauthorized'
            if not visible:return 'capability_denied'
            if intent is not None and intent != self.intent:return 'duplicate_conflict'
            if self.status=='accepted':
                if votes and votes != self.votes:return 'invalid_approval'
                return self.commit
            if self.status=='cancelled':return 'cancelled'
            if now>=self.ttl or self.status=='denied':
                self.status='denied'
                return 'failed_precondition' if direct else 'denied'
            if basis!=self.basis or actor in forbidden or votes!=self.required or crash:return False
            self.status='accepted'
            self.effects+=1
            self.quota+=1
            self.consumed.extend(votes)
            for key in self.current:
                self.current[key] += 1
            self.votes=votes
            self.commit=(self.governor, now)
            self.outcomes[votes]=self.commit
            return self.commit

    def restore(self, governor):
        restored=Ledger(self.intent,self.basis)
        for k,v in vars(self).items():
            if k!='lock':setattr(restored,k,copy.deepcopy(v))
        restored.governor=governor
        return restored

    def status_for(self,actor,requester,authenticated=True):
        return self.status if authenticated and actor==requester else 'not_found'
class Configuration:
    def __init__(self):self.lock=Lock();self.intents={};self.source_outcomes={};self.ghosts={};self.source_count=0;self.admissions=0
    def configure(self,key,intent,source_allowed=True,known=True,ghost=None):
        with self.lock:
            if key in self.intents:
                old,out=self.intents[key]
                if old!=intent:return 'duplicate_conflict'
                if out!='pending' or not known:return out
            self.intents[key]=(copy.deepcopy(intent),'pending')
            if not source_allowed:return 'source_denied'
            if key in self.source_outcomes:
                out=self.source_outcomes[key]
                self.intents[key]=(copy.deepcopy(intent),out)
                return out
            account=self.ghosts.get(ghost) if ghost else None
            reused=account is not None
            if account is None:
                self.source_count+=1;account='realm-actor-'+str(self.source_count)
                if ghost:self.ghosts[ghost]=account
            out=(account,'reused' if reused else 'created')
            self.source_outcomes[key]=out
            if not known:return 'pending'
            self.intents[key]=(copy.deepcopy(intent),out);return out

def gate(policy,has_source,has_business):
    if policy=='deny' or not has_source or not has_business:return 'denied'
    return 'pending' if policy=='require_review' else 'accepted'

class AppletManagementSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f=json.loads((CHECK_APPLET_MANAGEMENT_SOURCE_ART/'fixtures/applet-management-source-fixture.json').read_text(encoding='utf-8'))
        docs=[json.loads(p.read_text(encoding='utf-8')) for p in (CHECK_APPLET_MANAGEMENT_SOURCE_ART/'schemas').glob('*.json')]
        cls.registry=Registry().with_resources((d['$id'],Resource.from_contents(d)) for d in docs)
    def schema(self,ref):return Draft202012Validator({'$ref':'https://arkret.org/v1/'+ref},registry=self.registry)
    def test_applet_provision_approval_uses_the_registered_event_carrier(self):
        registry = json.loads((CHECK_APPLET_MANAGEMENT_SOURCE_ART / 'registry/capability-action-registry.json').read_text(encoding='utf-8'))
        eligibility = registry['approval_requirement_eligibility']
        operations = {row['operation'] for row in eligibility['carriers'] if 'operation' in row['allowed_target_kinds']}
        self.assertEqual(operations, {'ak.self.events.command.submit.v1', 'ak.self.applet.configuration.command.submit.v1'})
        operation_schema = self.schema('schemas/approval-signature.schema.json#/$defs/approval_signature_input/allOf/0/then/properties/operation')
        for operation in operations:
            operation_schema.validate(operation)
        for actor, action in (('bot', 'ak.applet.bot.provision'), ('ghost', 'ak.realm.ghost.create')):
            row, = [row for row in eligibility['action_overrides'] if row['action'] == action]
            self.assertEqual(row['carrier_id'], 'event_admission_submission.approval_signatures')
            self.assertEqual(row['eligibility_kind'], 'event_submission_carrier')
            self.assertFalse(operation_schema.is_valid(f'ak.self.applet.{actor}.command.provision.v1'))

    def test_transaction_shape_depends_on_authenticated_direction(self):
        base = 'schemas/applet-edge-operations.schema.json'
        definitions = json.loads((CHECK_APPLET_MANAGEMENT_SOURCE_ART / base).read_text(encoding='utf-8'))['$defs']
        directions = definitions['applet_transaction_request_body']['x-arkret-request-schema-by-direction']
        outbound = self.schema(base + directions['node_to_applet'])
        inbound = self.schema(base + directions['applet_to_arkret_inbound'])
        business = self.f['governance_delivery_kats']['first_current_key_revoke']['body']
        inbound.validate(business)
        self.assertFalse(outbound.is_valid(business))
        header = {key: business[key] for key in ['applet_id', 'source_id']}
        rejected = {**header, 'committed_events': self.f['governance_delivery_kats']['source_rows']}
        self.assertFalse(self.schema(base + '#/$defs/applet_transaction_request_body').is_valid(rejected))
        materials = json.loads((CHECK_APPLET_MANAGEMENT_SOURCE_ART / 'fixtures/realm-actor-signature-kat-fixture.json').read_text(encoding='utf-8'))
        kat = next(case for case in materials['cases'] if case['context'] == 'ak.realm_actor_material_signature.v1')
        management = {**header, 'authoring_context': {'material': {**kat['unsigned_projection'], 'signature': kat['signature']}}}
        outbound.validate(management)
        self.assertFalse(inbound.is_valid(management))

    def test_self_submit_accepts_single_event_and_rejects_generic_batch_and_unsigned(self):
        event = self.f['governance_delivery_kats']['first_current_key_revoke']['event']
        request = self.schema('schemas/authority-commit-operations.schema.json#/$defs/self_submit_request_body')
        request.validate({'event': event})
        self.assertFalse(request.is_valid({'events': [event, event]}))
        self.assertFalse(request.is_valid({'event': {**event, 'unsigned': {}}}))

    def test_current_installation_binding_is_closed_and_history_is_separate(self):
        validator = self.schema('schemas/applet-authority-material.schema.json#/$defs/current_binding')
        self.assertTrue(validator.is_valid({'status': 'inactive'}))
        for extra in ('registration_ref', 'registration_epoch', 'service_id'):
            self.assertFalse(validator.is_valid({'status': 'inactive', extra: None}))
        self.assertFalse(validator.is_valid({'status': 'unknown'}))
        self.assertFalse(validator.is_valid({'status': 'active'}))
        schema = json.loads((CHECK_APPLET_MANAGEMENT_SOURCE_ART/'schemas/applet-authority-material.schema.json').read_text(encoding='utf-8'))
        self.assertIn('current_binding', schema['$defs']['applet_authority_material_response_body']['required'])
        self.assertIn('registration', schema['$defs']['applet_authority_material_response_body']['required'])

    def test_governance_originals_bind_actual_event_ids_proofs_and_stream_commits(self):
        case=self.f['governance_delivery_kats']; public=decode(case['deliveries'][0]['public_key_base64url'])
        previous=None
        for row in case['source_rows']:
            event=row['event'];commit=row['commit']
            self.schema('schemas/event-envelope.schema.json').validate(event)
            self.schema('schemas/stream-commit.schema.json').validate(commit)
            self.schema('schemas/authority-commit-operations.schema.json#/$defs/historical_producer_signer_fact').validate(row['producer_signer_fact'])
            self.assertEqual(commit['producer_signer_fact_digest'],'sha256:'+hashlib.sha256(canonical(row['producer_signer_fact'])).hexdigest())
            self.assertEqual(row['producer_signer_fact']['event_id'],event['event_id'])
            self.assertEqual(row['producer_signer_fact']['actor'],event['actor_id'])
            self.assertEqual(row['producer_signer_fact']['verification_method'],event['producer_proof']['verification_method'])
            self.schema('schemas/event-payload.schema.json#/$defs/capability_grant_payload').validate(event['payload'])
            unsigned={k:v for k,v in event.items() if k not in {'event_id','producer_proof'}}
            event_digest='sha256:'+hashlib.sha256(canonical(unsigned)).hexdigest()
            self.assertEqual(event['event_id'],'ak:event:'+base64.urlsafe_b64encode(b'\x01'+hashlib.sha256(canonical(unsigned)).digest()).rstrip(b'=').decode())
            proof=event['producer_proof'];sig=proof['signature']
            self.assertNotIn('event_digest',proof)
            binding={'context':'ak.event_proof.v1','event_digest':event_digest,'actor_id':event['actor_id'],'verification_method':proof['verification_method'],'created_at':event['created_at']}
            Ed25519PublicKey.from_public_bytes(public).verify(decode(sig),b"ak.event_proof.v1\n" + canonical(binding))
            self.assertEqual(event['scope_ref'],{'kind':'realm','realm_id':event['scope_ref']['realm_id']})
            self.assertEqual(commit['stream_ref'],event['scope_ref']);self.assertEqual(commit['event_id'],event['event_id'])
            body={k:v for k,v in commit.items() if k not in {'commit_id','signature'}}
            self.assertEqual(commit['commit_id'],'ak:stream_commit:'+base64.urlsafe_b64encode(b'\x01'+hashlib.sha256(canonical(body)).digest()).rstrip(b'=').decode())
            signature=commit['signature'];self.assertNotIn('signed_digest',signature)
            envelope={k:v for k,v in signature.items() if k!='signature'}
            envelope.update(context='ak.stream_commit_signature.v1', signature_algorithm='Ed25519')
            envelope['signed_digest']='sha256:'+hashlib.sha256(canonical(body)).hexdigest()
            Ed25519PublicKey.from_public_bytes(decode(case['authority_public_key_base64url'])).verify(decode(signature['signature']),b'ak.stream_commit_signature.v1\n'+canonical(envelope))
            if previous is not None:self.assertEqual(commit['previous_commit_id'],previous)
            previous=commit['commit_id']
        parent,child=(x['event'] for x in case['source_rows'])
        self.assertEqual(child['authorization_ref'],'ak:grant:'+parent['event_id'].split(':')[-1])
        self.assertEqual(child['payload']['grant']['issuer_authority_refs'],[{'kind':'grant','grant_id':child['authorization_ref']}])
        self.assertEqual(parent['payload']['grant']['resources'],[case['effect_scope']])
        self.assertEqual(child['payload']['grant']['resources'],[case['effect_scope']])
        self.assertEqual(child['payload']['grant']['issuer_actor_id'],parent['payload']['grant']['subject'])

    def test_governance_authoring_requires_realm_scope(self):
        case=self.f['governance_delivery_kats']
        grant_validator=self.schema('schemas/applet-install-authoring.schema.json#/$defs/capability_grant_event')
        for row in case['source_rows']:
            event=row['event']
            grant_validator.validate(event)
            self.assertEqual(event['payload']['grant']['resources'],[case['effect_scope']])
            wrong=copy.deepcopy(event);wrong['scope_ref']={'kind':'realm_genesis'}
            self.assertFalse(grant_validator.is_valid(wrong),'Realm genesis cannot authorize an ordinary grant')
        revoke=case['body']['events'][0]
        submission=self.schema('schemas/applet-install-operations.schema.json#/$defs/applet_revoke_request_body/properties/capability_revoke_events/items')
        self.assertFalse(submission.is_valid({'event':revoke}), 'service authoring cannot enter account revoke')
        revoke=copy.deepcopy(revoke)
        revoke.pop('applet_id')
        revoke['actor_id']=case['source_rows'][0]['event']['actor_id']
        revoke['payload']['reason']='user_request'
        submission.validate({'event':revoke})
        wrong=copy.deepcopy(revoke);wrong['scope_ref']={'kind':'realm_genesis'}
        self.assertFalse(submission.is_valid({'event':wrong}))
        body=copy.deepcopy(case['body']);body['effective_scope']=case['effect_scope']
        request=self.schema('schemas/applet-edge-operations.schema.json#/$defs/applet_event_transaction_request_body')
        self.assertFalse(request.is_valid(body),'no redundant routing selector is added')


    def test_first_new_revoke_uses_current_inner_and_http_key_with_old_target_source(self):
        case=self.f['governance_delivery_kats'];fresh=case['first_current_key_revoke']
        event=fresh['event'];delivery=fresh['delivery'];record=delivery['record']
        self.schema('schemas/event-envelope.schema.json').validate(event)
        self.schema('schemas/event-payload.schema.json#/$defs/capability_revoke_payload').validate(event['payload'])
        self.schema('schemas/applet-edge-operations.schema.json#/$defs/applet_event_transaction_request_body').validate(fresh['body'])
        original_child=case['source_rows'][1]
        self.assertEqual(event['payload']['grant_id'],'ak:grant:'+original_child['event']['event_id'].split(':')[-1])
        self.assertEqual(event['payload']['expected_commit_id'],original_child['commit']['commit_id'])
        self.assertEqual(event['authorization_ref'],original_child['event']['authorization_ref'])
        self.assertEqual(event['actor_id'],original_child['event']['actor_id'])
        self.assertNotIn('executed_by',event)
        proof=event['producer_proof']
        self.assertEqual(proof['verification_method'],record['verification_method'])
        self.assertNotEqual(proof['verification_method'],case['body']['events'][0]['producer_proof']['verification_method'])
        self.assertNotEqual(record['registration_epoch'],case['source_epoch'])
        unsigned={k:v for k,v in event.items() if k not in {'event_id','producer_proof'}}
        content_hash=hashlib.sha256(canonical(unsigned)).digest()
        self.assertEqual(event['event_id'],'ak:event:'+base64.urlsafe_b64encode(b'\x01'+content_hash).rstrip(b'=').decode())
        self.assertNotEqual(event['event_id'],case['body']['events'][0]['event_id'])
        self.assertNotIn('event_digest',proof)
        binding={'context':'ak.event_proof.v1','event_digest':'sha256:'+content_hash.hex(),'actor_id':event['actor_id'],'verification_method':proof['verification_method'],'created_at':event['created_at']}
        sig=proof['signature']
        signing=b"ak.event_proof.v1\n" + canonical(binding)
        current=Ed25519PublicKey.from_public_bytes(decode(delivery['public_key_base64url']))
        current.verify(decode(sig),signing)
        old=Ed25519PublicKey.from_public_bytes(decode(case['deliveries'][0]['public_key_base64url']))
        with self.assertRaises(InvalidSignature):old.verify(decode(sig),signing)
        body=canonical(fresh['body'])
        self.assertEqual(record['content_digest'],'sha-256=:'+base64.b64encode(hashlib.sha256(body).digest()).decode()+':')
        components=delivery['components']
        base='\n'.join('"'+key+'": '+components[key] for key in record['covered_components'])+'\n"@signature-params": '+delivery['signature_params']
        self.assertEqual(base,delivery['signature_base_utf8'])
        current.verify(decode(delivery['signature_base64url']),base.encode())
        self.assertEqual(components['source-service-id'],event['actor_id']['service_id'])
        # This proves both new signatures/immutable old target coordinates.
        # Native current-pair qualification and first-accept fact persistence
        # remain the existing issuer/Station consumer's independent duty.

    def test_actual_http_signatures_have_stable_time_retry_but_not_key_rotation_identity(self):
        from tools.checks.check_contact_round_kat import record_digest
        case=self.f['governance_delivery_kats'];body=canonical(case['body'])
        self.assertEqual(case['canonical_body_utf8'],body.decode())
        self.schema('schemas/applet-edge-operations.schema.json#/$defs/applet_event_transaction_request_body').validate(case['body'])
        observed=[]
        for delivery in case['deliveries']:
            record=delivery['record'];components=delivery['components']
            self.assertEqual(record['content_digest'],'sha-256=:'+base64.b64encode(hashlib.sha256(body).digest()).decode()+':')
            base='\n'.join('"'+key+'": '+components[key] for key in record['covered_components'])+'\n"@signature-params": '+delivery['signature_params']
            self.assertEqual(base,delivery['signature_base_utf8'])
            key=Ed25519PublicKey.from_public_bytes(decode(delivery['public_key_base64url']))
            key.verify(decode(delivery['signature_base64url']),base.encode())
            self.assertEqual(record['verification_key_digest'],'sha256:'+hashlib.sha256(decode(delivery['public_key_base64url'])).hexdigest())
            stable={k:v for k,v in record.items() if k not in {'created','expires'}}
            self.assertEqual(delivery['stable_canonical_utf8'],canonical(stable).decode())
            expected='sha256:'+hashlib.sha256(b'ak.applet.delivery_authentication_record.v1\n'+canonical(stable)).hexdigest()
            self.assertEqual(delivery['stable_digest'],expected)
            self.assertEqual(record_digest('ak.applet.delivery_authentication_record.v1',record),(canonical(stable).decode(),expected))
            observed.append(expected)
            changed=dict(components);changed['content-digest']='sha-256=:'+base64.b64encode(bytes(32)).decode()+':'
            changed_base='\n'.join('"'+name+'": '+changed[name] for name in record['covered_components'])+'\n"@signature-params": '+delivery['signature_params']
            with self.assertRaises(InvalidSignature):key.verify(decode(delivery['signature_base64url']),changed_base.encode())
        self.assertNotEqual(case['deliveries'][0]['signature_base64url'],case['deliveries'][1]['signature_base64url'])
        self.assertEqual(observed[0],observed[1])
        self.assertNotEqual(observed[0],observed[2])
        self.assertEqual(case['deliveries'][2]['record']['idempotency_key'],case['deliveries'][0]['record']['idempotency_key'])
        self.assertNotEqual(observed[2],observed[3])
        self.assertNotEqual(case['source_epoch'],case['deliveries'][2]['record']['registration_epoch'])
        # Original Event/producer proof are exactly the same body in all four
        # signed deliveries. This is a cryptographic reference, not a native
        # storage once-effect or current-key/DID qualification assertion.

    def test_fixture_reconstruction_and_closed_coverage(self):
        expected = build()
        self.assertEqual(index_cases(self.f), index_cases(expected))
        for field in self.f.keys() | expected.keys():
            if field != "cases":
                self.assertEqual(self.f[field], expected[field])
    def test_actual_signature_bytes_domains_and_every_host_member_mutation(self):
        key=bytes.fromhex(self.f['test_key']['public_key_hex'])
        for kat in self.f['signature_kats']:
            with self.subTest(domain=kat['domain']):
                host=kat['unsigned_host'];domain=kat['domain']
                self.assertEqual(canonical(host).hex(),kat['canonical_hex'])
                self.assertEqual((domain.encode()+b'\n'+canonical(host)).hex(),kat['payload_hex'])
                self.assertTrue(verify(domain,host,kat['signature'],key))
                for member in host:
                    changed=copy.deepcopy(host);changed.pop(member)
                    self.assertFalse(verify(domain,changed,kat['signature'],key),member)
                self.assertFalse(verify(domain+'.wrong',host,kat['signature'],key))
                self.assertFalse(verify(domain,host,kat['signature'],bytes(reversed(key))))
                broken=kat['signature'][:-8]+'AAAAAAAA'
                self.assertFalse(verify(domain,host,broken,key))
    def test_wire_positive_and_closed_mutations(self):
        for k in self.f['signature_kats']:
            obj=copy.deepcopy(k['unsigned_host']);obj['proof']={'verification_method':k['verification_method'],'signature':k['signature']}
            v=self.schema(k['schema_ref']);v.validate(obj)
            bad=copy.deepcopy(obj);bad['unknown']=True;self.assertFalse(v.is_valid(bad))
            for field in obj:
                if field in {'proof','effective_scope','intent','nonce','subject_account_id','registration_ref','request_digest'}:
                    bad=copy.deepcopy(obj);bad.pop(field)
                    self.assertFalse(v.is_valid(bad),field)
    def test_registered_event_carrier_and_configuration_domains(self):
        d=json.loads((CHECK_APPLET_MANAGEMENT_SOURCE_ART/'schemas/service-operation-dtos.schema.json').read_text(encoding='utf-8'))['$defs']['EventAdmissionSubmission']
        self.assertEqual(set(d['properties']), {
            'event', 'approval_signatures', 'mls_join_keypackage_grant', 'authority_locator_hints',
            'mls_group_state_material',
            'recovery_policy_approval', 'agent_runtime_key_claim', 'request_attestation', 'request_descriptor', 'device_revoke_approval',
        })
        self.assertEqual(
            d['properties']['recovery_policy_approval']['$ref'],
            './recovery-policy.schema.json#/$defs/recovery_policy_approval',
        )
        domains=json.loads((CHECK_APPLET_MANAGEMENT_SOURCE_ART/'registry/proof-context-registry.json').read_text(encoding='utf-8'))['domain_separations']
        self.assertNotIn('ak.applet.configuration_command.v1',{r['domain'] for r in domains})
        for domain in ['ak.applet.configuration_outcome.v1']:
            row=next(x for x in domains if x['domain']==domain)
            self.assertEqual(row['prefix_bytes_hex'],(domain.encode()+b'\n').hex())
            self.assertEqual(row['signature_algorithm'],'Ed25519')

    def test_source_and_approval_dependencies_are_acyclic(self):
        request={'event':{'producer_proof':'original','candidate_control_signature':'original'}}
        target=digest(request['event'])
        request['approval_signatures']=[{'target_digest':target}]
        self.assertEqual(digest(projection(request)['event']),target)
        request['event']['candidate_control_signature']='tampered'
        self.assertNotEqual(digest(projection(request)['event']),target)

    def test_handoff_recovery_preserves_intent_but_uses_current_governor(self):
        command=copy.deepcopy(self.f['command'])
        validator=self.schema('schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_execution_request_body')
        validator.validate(command)
        context = command.pop('authoring_request')
        self.assertFalse(validator.is_valid(command))
        self.assertFalse(validator.is_valid(dict(command,command='recover',authoring_request=context)))
        for name in ('request_id', 'applet_id', 'service_id', 'effective_scope'):
            self.assertEqual(context['basis'][name],command['intent'][name])
        self.assertNotIn('payload_digest', context['proof'])
        proof = context['proof']
        self.assertEqual(proof['audience_id'], context['basis']['service_id'])
        self.assertEqual(proof['created_at'], context['issued_at'])
        domain = 'ak.applet_managed_actor_authoring_request_proof.v1'
        binding = dict(context=domain, payload_digest=digest({k:v for k,v in context.items() if k!='proof'}), **{k:v for k,v in proof.items() if k!='signature'})
        public = bytes.fromhex(self.f['test_key']['public_key_hex'])
        self.assertTrue(verify(domain, binding, proof['signature'], public))
        for member in binding:
            altered = dict(binding)
            del altered[member]
            self.assertFalse(verify(domain, altered, proof['signature'], public))
        self.assertFalse(verify(domain+'.other', binding, proof['signature'], public))
        validator.validate(dict(command,command='recover'))
        self.assertFalse(validator.is_valid(dict(command, authoring_request=context, proof={})))
        old_intent=digest(command['intent'])
        command['command']='recover';command['governance_station_id']='ak:did_core:webvh:z6mkfixturenewgovernor';command['governance_generation']='3'
        self.assertEqual(digest(command['intent']),old_intent)
        self.assertNotEqual(command['governance_generation'],command['intent']['governance_generation'])
        self.assertEqual(command['command'],'recover')
        # New creation still demands the current tenure equal the frozen intent.
        new_allowed=lambda c:c['command']=='configure' and c['governance_generation']==c['intent']['governance_generation'] and c['governance_station_id']==c['intent']['governance_station_id']
        self.assertFalse(new_allowed(command));command['command']='configure';self.assertFalse(new_allowed(command))
    def test_scenarios(self):
        for name, case in index_cases(self.f).items():
            with self.subTest(case_id=name):
                self.execute(case)

    def execute(self, case):
        given = case["given"]

        def fresh():
            ledger = Ledger(given["candidate"], given["basis"])
            ledger.governor = given["governor"]
            ledger.ttl = given["candidate"]["expires_at"]
            ledger.required = tuple(given["approval_nonces"])
            return ledger

        ledger = fresh()
        config = Configuration()
        source = self.f["signature_kats"][0]
        key = bytes.fromhex(self.f["test_key"]["public_key_hex"])
        self.assertTrue(verify(source["domain"], source["unsigned_host"], source["signature"], key))
        self.assertTrue(case["steps"])
        observations = 0
        for step in case["steps"]:
            op = step["action"]
            if op == "check_policy":
                result = gate(step["policy"], step["source"], step["business"])
            elif op == "author":
                window = given["authoring_request"]
                result = (window["issued_at"] <= step["at"] < window["expires_at"]
                          and step["at"] < ledger.ttl <= step["at"] + min(86400000, given["max_age_ms"]))
                self.assertLess(step["at"], given["approved_at"])
            elif op == "retain_configuration_source":
                self.assertLess(step["at"], ledger.ttl)
                ledger.source_response_body = copy.deepcopy(source)
                result = ledger.refresh(ledger.intent, step["at"])
            elif op == "recover":
                restored = ledger.restore(ledger.governor)
                self.assertEqual(restored.source_response_body, source)
                result = {"http": 200, "admission_status": restored.status, "source_response_body": "unchanged"}
            elif op in ("restart", "transfer"):
                self.assertEqual(op == "restart", ledger.governor == step["governor"])
                ledger = ledger.restore(step["governor"])
                result = ledger.governor
            elif op == "reset":
                self.assertEqual(ledger.status, "denied")
                self.assertEqual((ledger.effects, ledger.quota, ledger.consumed), (0, 0, []))
                ledger = fresh()
                result = "fresh"
            elif op in ("admit", "fresh_submission"):
                if op == "fresh_submission":
                    ledger = fresh()
                    self.assertIsNone(ledger.source_response_body)
                elif step.get("route") == "configure":
                    self.assertEqual(ledger.source_response_body, source)
                    self.assertEqual(ledger.status, "pending")
                now = step["committed_at"]
                self.assertLessEqual(given["approved_at"], now)
                arguments = {k: step[k] for k in ("actor", "forbidden", "crash", "visible", "authenticated") if k in step}
                count = step.get("parallel", 1)

                def submit(_):
                    return ledger.admit(step.get("basis", ledger.basis), now,
                                        direct=step.get("route") == "self/events",
                                        votes=tuple(step.get("votes", ledger.required)), **arguments)

                with ThreadPoolExecutor(max_workers=4) as pool:
                    results = list(pool.map(submit, range(count)))
                result = results[0]
                self.assertEqual(results, [result] * count)
                if isinstance(result, tuple):
                    result = list(result)
                elif result == "denied":
                    self.assertEqual(ledger.status, "denied")
                    result = {"http": 200, "admission_status": ledger.status}
                elif result in ("failed_precondition", "capability_denied"):
                    result = {"http": 409 if result == "failed_precondition" else 403, "error": result}
                if op == "fresh_submission" or step.get("crash"):
                    self.assertEqual((ledger.effects, ledger.quota, ledger.consumed, ledger.outcomes), (0, 0, [], {}))
            elif op == "submit_wrapper":
                self.assertEqual(ledger.status, "accepted")
                self.assertEqual(step["mutate"], "flip_signature_bit")
                vectors = json.loads((CHECK_APPLET_MANAGEMENT_SOURCE_ART / "fixtures" / step["approval_signatures_ref"]).read_bytes())["vectors"]
                from tools.tests.contracts.test_event_acceptance import verify_event
                from tools.artifact_lint.core import schema_validator
                events = json.loads((CHECK_APPLET_MANAGEMENT_SOURCE_ART / "fixtures" / step["event_fixture"]).read_bytes())["event_cases"]
                original, = (row for row in events if row["case_id"] == step["event_case_id"])
                event = original["input"]
                producer = Ed25519PublicKey.from_public_bytes(bytes.fromhex(original["public_key_hex"]))
                self.assertEqual(verify_event(event, producer), original["expected_event_id"])
                self.assertEqual(event["kind"], step["event_kind"])
                kat, = (v for v in vectors if v["name"] == step["approval_vector"])
                approval = copy.deepcopy(step["signed_approval"])
                host = approval["input"]
                self.assertEqual(host["operation"], "ak.self.events.command.submit.v1")
                self.assertEqual(host["action"], "ak.applet.bot.provision")
                self.assertEqual(host["approval_target"], {"target_kind": "event", "event_id": event["event_id"]})
                self.assertEqual(host["request_canonical_digest"], digest(event))
                self.assertEqual(host["initiating_actor_id"], event["actor_id"])
                self.assertEqual(host["realm_id"], event["scope_ref"]["realm_id"])
                self.assertEqual(host["approval_context"]["grant_id"], event["authorization_ref"])
                key_bytes = decode(kat["did_document_fragment"]["publicKeyJwk"]["x"])
                proof = approval["proof"]
                self.assertTrue(verify(kat["signing_domain"], approval["input"], proof["signature"], key_bytes))
                raw = bytearray(decode(proof["signature"]))
                raw[0] ^= 1
                proof["signature"] = base64.urlsafe_b64encode(raw).decode().rstrip("=")
                wrapper = {"event": event, "approval_signatures": [approval]}
                schema_validator(CHECK_APPLET_MANAGEMENT_SOURCE_ART / "schemas/authority-commit-operations.schema.json",
                                 "#/$defs/self_submit_request_body").validate(wrapper)
                request_digest = digest(wrapper)
                before = copy.deepcopy(ledger.outcomes)
                valid = verify(kat["signing_domain"], approval["input"], proof["signature"], key_bytes)
                outcome = ledger.admit({}, 1001, votes=ledger.required if valid else (request_digest,))
                self.assertEqual(ledger.outcomes, before)
                result = {"rejected": outcome == "invalid_approval",
                          "request_status": ledger.outcomes.get(request_digest, "unknown")}
            elif op == "conflict":
                ledger.status = step["state"]
                changed = dict(ledger.intent, expires_at=step["expires_at"])
                error = ledger.admit(ledger.basis, step["committed_at"], intent=changed)
                self.assertEqual(ledger.status, step["state"])
                self.assertEqual(ledger.intent, given["candidate"])
                result = {"http": 409, "error": error}
            elif op in ("status", "material/resolve"):
                result = ledger.status_for(step["actor"], "C", step.get("authenticated", True))
                if op == "material/resolve":
                    result = {"http": 404, "error": result}
            elif op == "refresh":
                result = ledger.refresh(dict(ledger.intent, subject=step["subject"]), step["at"])
                self.assertEqual(ledger.ttl, given["candidate"]["expires_at"])
            elif op == "publish":
                result = {k: step[k] for k in ("event_id", "signer_fact")}
                self.assertTrue(set(result).isdisjoint(step["private"]))
            elif op == "bootstrap":
                result = [step["initial"], "minimal_child", "controller_authorize_device", "join", "MLS"]
            elif op == "ready":
                result = {"device", "membership", "MLS", "business_current"}.issubset(step["current"])
            elif op == "configure":
                def configure(i):
                    return config.configure(step["key"] + str(i), step["intent"],
                                            step.get("source_allowed", True), step.get("known", True),
                                            tuple(step.get("ghost", [])))
                if "parallel" in step:
                    with ThreadPoolExecutor(max_workers=4) as pool:
                        rows = list(pool.map(configure, range(step["parallel"])))
                    result = {k: sum(row[1] == k for row in rows) for k in ("created", "reused")}
                    result["accounts"] = len({row[0] for row in rows})
                else:
                    row = configure(0)
                    result = row[1] if isinstance(row, tuple) else row
            else:
                self.fail(f"unknown action {op}")
            self.assertEqual(result, step["expect"], f"{case['case_id']} {op}")
            observations += 1
        self.assertEqual({
            "realm_control_events": ledger.effects, "realm_control_commits": len(ledger.outcomes),
            "current_rows": ledger.current, "quota": ledger.quota,
            "consumed_nonces": ledger.consumed, "source_creations": config.source_count,
        }, case["expect"], case["case_id"])
        return observations + 1


def index_cases(document):
    result = {}
    for case in document["cases"]:
        name = case.get("case_id")
        if not isinstance(name, str) or not re.fullmatch("[a-z][a-z0-9_]*", name) or name in result:
            raise ValueError(f"applet-management-source-fixture.json: invalid or duplicate case_id {name!r}")
        if set(case) != {"case_id", "given", "steps", "expect"} or not case["steps"]:
            raise ValueError(f"applet-management-source-fixture.json: invalid scenario {name}")
        result[name] = case
    return result


# --- Suite section: check_mimi_key_material_claim_contract ---
"""Verify reuse, cryptographic bindings and rejection at the MIMI claim boundary."""
from copy import deepcopy
import base64
import json
import unittest

from cryptography.exceptions import InvalidSignature
if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

import tools.generators.generate_mimi_key_material_fixture as _mimi_claim_gen
from tools.generators.lib.mls_scope import verify_claim_scope


def unb64(value):
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


def adapter_accepts(request, world):
    try:
        verify_claim_scope(request)
    except (ValueError, TypeError):
        return False
    binding = request['service_binding']
    return (world['provider_id'] == world['source_id'] == binding['source_id']
        and world['destination_id'] == binding['destination_id']
        and world['idempotency_key'] == request['claim_request_token']
        and world['room_uri'] == world['binding_room_uri']
        and world['binding_realm_id'] == request['intended_scope']['realm_id']
        and world['binding_group_id'] == request['mls_group_id']
        and world['binding_effective_scope'] == request['intended_scope']
        and world['binding_active'] and world['native_authorized']
        and 'mimi.content.v1' in request['required_capabilities']
        and not request.get('last_resort_allowed', False))


class MimiKeyMaterialClaimContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads(_mimi_claim_gen.OUT.read_text(encoding='utf-8'))
        docs = [json.loads(p.read_text(encoding='utf-8')) for p in (_mimi_claim_gen.ART / 'schemas').glob('*.json')]
        cls.registry = Registry().with_resources((d['$id'], Resource.from_contents(d)) for d in docs)
        cls.catalog = json.loads((_mimi_claim_gen.ART / 'registry/contract-registry.json').read_text(encoding='utf-8'))

    def test_fixture_is_deterministic(self):
        self.assertEqual(self.fixture, _mimi_claim_gen.build())

    def test_operation_uses_native_carriers_and_recovery(self):
        op = next(x for x in self.catalog['operation_registry']['operations'] if x['operation'] == _mimi_claim_gen.OP)
        self.assertEqual(op['request_schema_ref'], _mimi_claim_gen.REQUEST)
        self.assertEqual(op['response_schema_ref'], _mimi_claim_gen.OUTCOME)
        self.assertEqual(op['idempotency_mechanism'], 'idempotency_key')
        self.assertTrue(op['retry_safe'])
        self.assertEqual(op['uncertain_outcome']['strategy'], 'replay_same_operation')
        self.assertEqual(op['uncertain_outcome']['operation'], _mimi_claim_gen.OP)
        self.assertEqual(op['outward_disclosure_policy_id'], 'ak.outward_disclosure.target_private_claim.v1')

    def test_all_positive_and_negative_schema_cases(self):
        for row in self.fixture['schema_validation_cases']:
            with self.subTest(row['name']):
                validator = Draft202012Validator({'$ref': 'https://arkret.org/v1/' + row['schema_ref']}, registry=self.registry)
                errors = list(validator.iter_errors(row['instance']))
                self.assertEqual(not errors, row['expect_valid'], [x.message for x in errors])

    def test_provider_scope_and_authorization_boundaries(self):
        for row in self.fixture['decision_cases']:
            with self.subTest(row['name']):
                world = dict(self.fixture['world'], **row['overrides'])
                self.assertEqual(adapter_accepts(self.fixture['request'], world), row['expect_valid'])
        for field, value in [('last_resort_allowed', True), ('required_capabilities', ['ak.content.v1'])]:
            changed = dict(self.fixture['request'], **{field: value})
            self.assertFalse(adapter_accepts(changed, self.fixture['world']))

    def test_participant_signature_binds_request_and_station_pair(self):
        request = self.fixture['request']
        auth = request['requester_authorization']
        transcript = {
            'authorization': {k: v for k, v in auth.items() if k not in ('kind', 'signature')},
            'request': {k: v for k, v in request.items() if k not in ('requester_authorization', 'service_binding')},
            'service_binding': request['service_binding'],
        }
        key = Ed25519PublicKey.from_public_bytes(unb64(self.fixture['participant_public_key']))
        signature = unb64(auth['signature']['signature'])
        prefix = b'ak.keypackage.peer_claim_authorization.v1\n'
        key.verify(signature, prefix + _mimi_claim_gen.jcs(transcript))
        for branch in transcript:
            for field in transcript[branch]:
                with self.subTest(branch=branch, field=field):
                    changed = deepcopy(transcript)
                    del changed[branch][field]
                    with self.assertRaises(InvalidSignature):
                        key.verify(signature, prefix + _mimi_claim_gen.jcs(changed))

    def test_receipt_covers_original_claim_and_request(self):
        outcome = self.fixture['outcome']['claim_outcome']
        receipt = outcome['claim_receipt']
        self.assertEqual(receipt['request_digest'], _mimi_claim_gen.digest(self.fixture['request']))
        self.assertEqual(receipt['claims_digest'], _mimi_claim_gen.digest(outcome['claims']))
        self.assertNotIn('claim_request_token', outcome)
        self.assertEqual(self.fixture['request']['claim_request_token'], receipt['claim_request_token'])
        for claim in outcome['claims']:
            for key in ('claim_request_token', 'request_digest'):
                self.assertEqual(claim['claim_attestation'][key], receipt[key])
        kat = json.loads((_mimi_claim_gen.ART / 'fixtures/mls-keypackage-endpoint-kat-fixture.json').read_text(encoding='utf-8'))['cases'][0]
        publication = json.loads(kat['upload_entry_jcs'])
        self.assertEqual(outcome['claims'][0]['capabilities'], publication['capabilities'])
        self.assertLessEqual(publication['created_at'], receipt['claimed_at'])
        self.assertLessEqual(receipt['expires_at'], publication['expires_at'])
        key = Ed25519PublicKey.from_public_bytes(unb64(self.fixture['destination_public_key']))
        body = {k: v for k, v in receipt.items() if k != 'signature'}
        signature = unb64(receipt['signature']['signature'])
        prefix = b'ak.keypackage.peer_claim_receipt.v1\n'
        key.verify(signature, prefix + _mimi_claim_gen.jcs(body))
        for field in body:
            changed = deepcopy(body)
            del changed[field]
            with self.subTest(field=field), self.assertRaises(InvalidSignature):
                key.verify(signature, prefix + _mimi_claim_gen.jcs(changed))
        for field in outcome['claims'][0]:
            changed = deepcopy(outcome['claims'])
            del changed[0][field]
            self.assertNotEqual(_mimi_claim_gen.digest(changed), receipt['claims_digest'])

    def test_transport_covers_idempotency_and_cross_domain_binding(self):
        scenario = next(x for x in self.catalog['http_signature_contract_registry']['scenarios'] if x['scenario_id'] == 'ak.http_signature.scenario.service_to_service.v1')
        conditions = {x['component']: x['condition'] for x in scenario['conditional_covered_components']}
        for field in ('idempotency-key', 'source-trust-domain', 'destination-trust-domain'):
            self.assertIn(_mimi_claim_gen.OP, conditions[field])

    def test_native_lifecycle_obligations_keep_their_original_cases(self):
        for reference in self.fixture['native_lifecycle_cases']:
            fixture = json.loads((_mimi_claim_gen.ART / 'fixtures' / reference['fixture']).read_text(encoding='utf-8'))
            case = next(x for x in fixture['cases'] if x['case_id'] == reference['case'])
            self.assertTrue(case['expected'])
            self.assertTrue(case.get('negative_mutations') or case.get('negative_cases') or case.get('assertions'))


# --- Suite section: check_mimi_submit_contract ---
"""Check the MIMI evidence projection and the signed receipt response contract."""

from copy import deepcopy
import json
import unittest

from cryptography.exceptions import InvalidSignature
if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.regenerate_foreign_human_signer_transcript import (
    KEY_A_SEED, ORIGIN_VM, ROOT, T, b64u, build_transcript, jcs, sign_ed25519,
    origin_signed, public_key, sha, unb64u,
)


CHECK_MIMI_SUBMIT_CONTRACT_ART = ROOT / 'spec/v1/artifacts'
GUARDS = CHECK_MIMI_SUBMIT_CONTRACT_ART / 'fixtures/mimi-admission-guards-fixture.json'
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
        schemas = (json.loads(path.read_text(encoding='utf-8')) for path in (CHECK_MIMI_SUBMIT_CONTRACT_ART / 'schemas').glob('*.schema.json'))
        cls.registry = Registry().with_resources((doc['$id'], Resource.from_contents(doc)) for doc in schemas)

    def projection(self, vector):
        # KAT for the projected request bytes. Independent authority and slot
        # verifiers supply the expected keys, never the received fields.
        transport = json.loads((CHECK_MIMI_SUBMIT_CONTRACT_ART / 'fixtures/detached-object-signature-kat-fixture.json').read_text(
            encoding='utf-8'))['owner_transfer']['transport']
        resolution = transport[vector['version']]['service_resolution']
        return {
            'event_submission': {'event': self.transcript['event']},
            **vector['additional_projected_members'],
            'producer_service_resolution': resolution,
        }

    def test_user_endpoint_dictionary_and_signed_reference(self):
        contract = json.loads((CHECK_MIMI_SUBMIT_CONTRACT_ART / 'schemas/mimi-operations.schema.json').read_text(
            encoding='utf-8'))['$defs']['mimi_submit_message_request_body']
        self.assertEqual(contract['properties']['endpoint_auth_bundles']['$ref'],
                         './endpoint-auth-bundle.schema.json#/$defs/dictionary')
        agent = json.loads((CHECK_MIMI_SUBMIT_CONTRACT_ART / 'schemas/agent-authority-evidence.schema.json').read_text(
            encoding='utf-8'))['$defs']['agent_producer_evidence']
        self.assertIn('endpoint_bundle_ref', agent['required'])
        rules = [r for r in contract['allOf'] if 'endpoint_auth_bundles' in str(r)]
        self.assertTrue(rules)
        validator = Draft202012Validator({'allOf': rules})
        kat = json.loads((CHECK_MIMI_SUBMIT_CONTRACT_ART / 'fixtures/crypto-signature-fixture.json').read_text(
            encoding='utf-8'))['transcript_kats']
        anchor = deepcopy(kat['ak.endpoint_auth.account_generation_cert.v1']['carrier'])
        # Byte-projection vectors. Cryptographic chain and history replay
        # are exercised separately in test_endpoint_auth.
        bundle = {'account_id': anchor['account_id'], 'generation_entries': [
            {'certificate': anchor, 'policy_updates': []}], 'capability_certificates': []}
        identity = 'ak:endpoint_bundle:' + b64u(b'\x01' + bytes.fromhex(sha(bundle)[7:]))
        entry = {'endpoint_bundle_ref': identity, 'bundle': bundle}
        projection = dict(self.projection(self.vectors[0]), endpoint_auth_bundles=[entry])
        auth_event_id = self.transcript['origin_attestation']['device_authorize_event_id']
        attestation, _ = origin_signed(identity, auth_event_id)
        verify_liveness(self.public_key, attestation)
        evidence = {
            'endpoint_liveness_attestation': attestation,
        }
        original = dict(projection, producer_device_evidence=evidence)
        self.assertTrue(validator.is_valid(original))
        self.assertTrue(validator.is_valid({'producer_agent_evidence': {'endpoint_bundle_ref': identity},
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
            if (row['endpoint_bundle_ref'] != identity or
                    'ak:endpoint_bundle:' + b64u(b'\x01' + bytes.fromhex(sha(item)[7:])) != identity or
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
                altered['endpoint_bundle_ref'] = 'ak:endpoint_bundle:' + b64u(b'\x01' + bytes.fromhex(sha({})[7:]))
            elif change == 'account':
                altered['bundle']['account_id'] = {}
            else:
                altered['bundle']['generation_entries'][0]['certificate']['anchor_signing_key'] = 'changed'
            self.assertEqual(resolve([altered], {}, generation), 'invalid')
            changed = dict(projection, endpoint_auth_bundles=[altered])
            self.assertNotEqual(sha(changed), sha(projection))
            self.assertNotEqual(sha(dict(original, endpoint_auth_bundles=[altered])), sha(original))

    def test_signed_projection_binds_both_mimi_branches(self):
        contract = json.loads((CHECK_MIMI_SUBMIT_CONTRACT_ART / 'schemas/mimi-operations.schema.json').read_text(
            encoding='utf-8'))['$defs']['mimi_submit_message_request_body']
        # Check the table schema and the cross-field clauses separately from
        # the original event/attestation schemas. These are byte-projection KATs.
        resolution = deepcopy(contract['properties']['producer_service_resolution'])
        resolution['$ref'] = resolution['$ref'].replace('./', 'https://arkret.org/v1/schemas/')
        validator = Draft202012Validator({
            'properties': {'producer_service_resolution': resolution,
                           'producer_device_evidence': {'type': 'object'}},
            'allOf': [rule for rule in contract['allOf'] if 'producer_service_resolution' in str(rule)],
        }, registry=self.registry)
        self.assertTrue(validator.is_valid({}))
        self.assertEqual({v['id'] for v in self.vectors}, {
            'without_encrypted_slots', 'with_encrypted_slots', 'alternate_device_version'})
        for vector in self.vectors:
            with self.subTest(vector['id']):
                projection = self.projection(vector)
                device = {}
                body = dict(projection, producer_device_evidence=device)
                validator.validate(body)
                self.assertFalse(validator.is_valid(projection))
                self.assertFalse(validator.is_valid({'producer_device_evidence': device}))
                self.assertFalse(validator.is_valid(dict(body, producer_service_resolution=[projection['producer_service_resolution']])))
                self.assertEqual(sha(projection), vector['forward_body_digest'])
                attestation = deepcopy(self.transcript['origin_attestation'])
                self.assertEqual(attestation['signature'], vector['origin_signature'])
                verify_liveness(self.public_key, attestation)
                mutations = [{k: v for k, v in projection.items() if k != name} for name in projection]
                for name in ['service_id', 'version']:
                    altered = deepcopy(projection)
                    row = altered['producer_service_resolution']
                    if name == 'service_id':
                        row['service_id'] = 'ak:did_core:web:wrong.example'
                    else:
                        row['method_history_evidence']['boundary']['to_version_id'] = 'substituted'
                    mutations.append(altered)
                for changed in mutations:
                    self.assertNotEqual(sha(changed), vector['forward_body_digest'])
                for field, value in [
                    ('endpoint_bundle_ref', 'ak:endpoint_bundle:' + b64u(b'\x01' + bytes.fromhex(sha({})[7:]))),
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
            'mapped_operation': 'example',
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
            outcome = body if status == 'rejected' else dict(body, content_mapping_receipt=signed)
            self.assertFalse(validator.is_valid(dict(outcome, event_id=event['event_id'])), status)
            self.assertEqual(validator.is_valid(body), status == 'rejected', status)
            self.assertEqual(validator.is_valid(dict(body, content_mapping_receipt=signed)), status != 'rejected', status)
            self.assertFalse(validator.is_valid(dict(body, content_mapping_receipt=receipt)), status)
        with self.assertRaises(InvalidSignature):
            verify_signature(self.public_key, proof['signature'],
                             {'context': binding['context'], 'receipt': receipt})
        changed = dict(receipt, mapped_operation='substitute')
        with self.assertRaises(InvalidSignature):
            verify_signature(self.public_key, proof['signature'], dict(binding, mapped_operation_id=changed['mapped_operation']))


# --- Suite section: test_applet_delivery_authentication_kat ---
"""Mutation tests for the Applet delivery-authentication record KAT.

The vector this checker guards spent its whole life asserting
`delivery_authentication_record_digest_is_domain_separated` while carrying a
digest nobody could recompute: no record, no preimage, no derivation. A green
run proved only that a hex string was still spelled the same way.

So every test here breaks one obligation of `applet-integration.md` §7.3.1 and
requires the checker to notice. A KAT that cannot be made red by inserting the
domain into the record is the same kind of decoration the old digest was.
"""


import copy
import sys
import unittest
from pathlib import Path

TEST_APPLET_DELIVERY_AUTHENTICATION_KAT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_APPLET_DELIVERY_AUTHENTICATION_KAT_ROOT))

import tools.checks.check_contact_round_kat as kat
class AppletDeliveryAuthenticationKatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = kat.check_applet_delivery_authentication_kat_load_json(kat.CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_CONTRACT_PATH)
        cls.generated = kat.check_applet_delivery_authentication_kat_load_json(kat.GENERATED_OPERATION_PATH)
        cls.prose = kat.PROSE_PATH.read_text(encoding="utf-8")
        cls.fixture = kat.check_applet_delivery_authentication_kat_load_json(kat.CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_FIXTURE_PATH)
        cls.algorithms = kat.check_applet_delivery_authentication_kat_load_json(kat.SIGNATURE_ALG_PATH)

    def _check(
        self,
        *,
        contract=None,
        generated=None,
        prose=None,
        fixture=None,
        algorithms=None,
    ) -> list[str]:
        return kat.check_applet_delivery_authentication_kat_check_documents(
            copy.deepcopy(self.contract if contract is None else contract),
            copy.deepcopy(self.generated if generated is None else generated),
            self.prose if prose is None else prose,
            copy.deepcopy(self.fixture if fixture is None else fixture),
            copy.deepcopy(self.algorithms if algorithms is None else algorithms),
        )

    def _fixture_case(self, fixture: dict) -> dict:
        cases = [
            case
            for case in fixture["cases"]
            if case.get("vector") == kat.CHECK_APPLET_DELIVERY_AUTHENTICATION_KAT_VECTOR_ID
        ]
        self.assertEqual(1, len(cases))
        return cases[0]

    def _transaction(self, fixture: dict, name: str) -> dict:
        case = self._fixture_case(fixture)
        for transaction in case["transactions"]:
            if transaction.get("name") == name:
                return transaction
        raise AssertionError(f"fixture has no {name!r} transaction")

    def _record_holder(self, fixture: dict, name: str) -> dict:
        transaction = self._transaction(fixture, name)
        for holder in (transaction.get("expected", {}), transaction):
            if kat.RECORD_KEY in holder:
                return holder
        raise AssertionError(f"{name!r} carries no {kat.RECORD_KEY}")

    def assertRedWith(self, errors: list[str], needle: str) -> None:
        self.assertTrue(errors, f"expected a failure mentioning {needle!r}")
        self.assertTrue(
            any(needle in error for error in errors),
            f"{needle!r} not in {errors}",
        )

    # ---------------------------------------------------------------- baseline

    def test_the_checked_in_artifacts_pass(self) -> None:
        self.assertEqual([], self._check())

    def test_the_pinned_digest_is_the_one_the_formula_produces(self) -> None:
        """Recompute the accepted delivery's digest here, not only inside the KAT."""
        holder = self._record_holder(self.fixture, "valid_inbound")
        preimage, digest = kat.record_digest(
            "ak.applet.delivery_authentication_record.v1", holder[kat.RECORD_KEY]
        )
        self.assertEqual(holder[kat.DIGEST_KEY], digest)
        self.assertEqual(holder[kat.PREIMAGE_KEY], preimage)

    def test_fresh_verified_times_change_audit_but_not_stable_digest(self) -> None:
        record=copy.deepcopy(self._record_holder(self.fixture,"valid_inbound")[kat.RECORD_KEY])
        before=kat.record_digest("ak.applet.delivery_authentication_record.v1",record)
        record["created"]+=60
        record["expires"]+=60
        after=kat.record_digest("ak.applet.delivery_authentication_record.v1",record)
        self.assertEqual(before,after)
        self.assertNotIn('"created":',after[0])
        self.assertNotIn('"expires":',after[0])

    def test_every_non_time_record_member_remains_in_stable_identity(self) -> None:
        record=self._record_holder(self.fixture,"valid_inbound")[kat.RECORD_KEY]
        baseline=kat.record_digest("ak.applet.delivery_authentication_record.v1",record)[1]
        for field in record:
            if field in {"created","expires"}:continue
            changed=copy.deepcopy(record)
            changed[field]=["different"] if isinstance(record[field],list) else str(record[field])+"-different"
            self.assertNotEqual(baseline,kat.record_digest("ak.applet.delivery_authentication_record.v1",changed)[1],field)

    # ------------------------------------------------- the record is derivable

    def test_a_member_edited_without_the_digest_turns_the_kat_red(self) -> None:
        fixture = copy.deepcopy(self.fixture)
        holder = self._record_holder(fixture, "valid_inbound")
        holder[kat.RECORD_KEY]["idempotency_key"] = "tx-002"
        self.assertRedWith(self._check(fixture=fixture), "is not the recomputed")

    def test_a_digest_edited_without_the_record_turns_the_kat_red(self) -> None:
        fixture = copy.deepcopy(self.fixture)
        holder = self._record_holder(fixture, "valid_inbound")
        holder[kat.DIGEST_KEY] = "sha256:" + "0" * 64
        self.assertRedWith(self._check(fixture=fixture), "is not the recomputed")

    def test_stale_canonical_bytes_turn_the_kat_red(self) -> None:
        """The stated preimage must be the JCS of the record beside it."""
        fixture = copy.deepcopy(self.fixture)
        holder = self._record_holder(fixture, "valid_inbound")
        holder[kat.PREIMAGE_KEY] = holder[kat.PREIMAGE_KEY].replace("tx-001", "tx-002")
        self.assertRedWith(self._check(fixture=fixture), "pinned canonical bytes")

    def test_dropping_the_record_entirely_turns_the_kat_red(self) -> None:
        """The failure the original fixture should have had from the first day."""
        fixture = copy.deepcopy(self.fixture)
        for transaction in self._fixture_case(fixture)["transactions"]:
            for holder in (transaction.get("expected", {}), transaction):
                holder.pop(kat.RECORD_KEY, None)
        self.assertRedWith(self._check(fixture=fixture), "carries no")

    # ------------------------------------------------- the record set is closed

    def test_inserting_the_domain_as_a_member_turns_the_kat_red(self) -> None:
        """§7.3.1: the domain label is a UTF-8 prefix, never a record member."""
        fixture = copy.deepcopy(self.fixture)
        holder = self._record_holder(fixture, "valid_inbound")
        record = holder[kat.RECORD_KEY]
        record["domain"] = "ak.applet.delivery_authentication_record.v1"
        errors = self._check(fixture=fixture)
        self.assertRedWith(errors, "forbidden member 'domain'")
        self.assertRedWith(errors, "outside the closed set")

    def test_inserting_a_profile_member_turns_the_kat_red(self) -> None:
        fixture = copy.deepcopy(self.fixture)
        holder = self._record_holder(fixture, "valid_inbound")
        holder[kat.RECORD_KEY]["profile"] = "ak.applet.transaction.v1"
        self.assertRedWith(self._check(fixture=fixture), "forbidden member 'profile'")

    def test_copying_the_signature_bytes_in_turns_the_kat_red(self) -> None:
        """Section 7.3.1: record must not copy random or variable-length signature bytes."""
        fixture = copy.deepcopy(self.fixture)
        holder = self._record_holder(fixture, "valid_inbound")
        holder[kat.RECORD_KEY]["signature"] = "sig1=:YmFzZTY0:"
        self.assertRedWith(self._check(fixture=fixture), "forbidden member 'signature'")

    def test_dropping_a_closed_member_turns_the_kat_red(self) -> None:
        fixture = copy.deepcopy(self.fixture)
        holder = self._record_holder(fixture, "valid_inbound")
        holder[kat.RECORD_KEY].pop("registration_epoch")
        self.assertRedWith(self._check(fixture=fixture), "omits closed member")

    def test_an_unregistered_direction_turns_the_kat_red(self) -> None:
        fixture = copy.deepcopy(self.fixture)
        holder = self._record_holder(fixture, "valid_inbound")
        holder[kat.RECORD_KEY]["direction"] = "inbound"
        self.assertRedWith(self._check(fixture=fixture), "is not one of")

    def test_an_unregistered_signature_algorithm_turns_the_kat_red(self) -> None:
        fixture = copy.deepcopy(self.fixture)
        holder = self._record_holder(fixture, "valid_inbound")
        holder[kat.RECORD_KEY]["signature_algorithm"] = "ed25519-ph"
        self.assertRedWith(
            self._check(fixture=fixture), "active http_message_signature_algorithm"
        )

    # ------------------------------------ the record answers to the real request

    def test_a_record_that_contradicts_the_verified_request_turns_the_kat_red(self) -> None:
        """`source_id` is cross-verified, not copied from whatever the record says."""
        fixture = copy.deepcopy(self.fixture)
        holder = self._record_holder(fixture, "valid_inbound")
        holder[kat.RECORD_KEY]["source_id"] = "ak:did_core:webvh:z6mkfixturemalloryexample"
        self.assertRedWith(
            self._check(fixture=fixture), "does not match the verified request"
        )

    def test_dropping_the_target_uri_from_coverage_turns_the_kat_red(self) -> None:
        """api-conventions.md §2.4.1 puts `@target-uri` in the signature base."""
        fixture = copy.deepcopy(self.fixture)
        transaction = self._transaction(fixture, "valid_inbound")
        holder = self._record_holder(fixture, "valid_inbound")
        record = holder[kat.RECORD_KEY]
        # A receiver that never covered the target would report exactly that,
        # so the request and the record are dropped together: what must still
        # fail is the contract's required set, not the cross-check.
        for covered in (transaction["covered_components"], record["covered_components"]):
            self.assertIn("@target-uri", covered)
            covered.remove("@target-uri")
        preimage, digest = kat.record_digest(
            "ak.applet.delivery_authentication_record.v1", record
        )
        holder[kat.PREIMAGE_KEY] = preimage
        holder[kat.DIGEST_KEY] = digest
        self._transaction(fixture, "exact_replay")[kat.DIGEST_KEY] = digest
        self.assertEqual(
            ["valid_inbound: covered_components omits required component(s) "
             "['@target-uri']"],
            self._check(fixture=fixture),
        )

    def _service_signature(self, contract: dict) -> dict:
        return next(
            operation
            for operation in contract["operation_registry"]["operations"]
            if operation.get("operation") == kat.OPERATION_ID
        )["auth_requirements"]["service_signature"]

    def test_an_operation_that_names_no_signature_scenario_turns_the_kat_red(self) -> None:
        """The required floor is resolved through the canonical signature contract.

        The scenario owns the covered set. If the binding is
        gone the floor is empty, and every covered_components list would pass
        for free.
        """
        contract = copy.deepcopy(self.contract)
        self._service_signature(contract).pop("signature_scenario_id")
        self.assertRedWith(
            self._check(contract=contract), "names no signature_scenario_id"
        )

    def test_an_unregistered_signature_scenario_turns_the_kat_red(self) -> None:
        contract = copy.deepcopy(self.contract)
        self._service_signature(contract)["signature_scenario_id"] = (
            "ak.http_signature.scenario.does_not_exist.v1"
        )
        self.assertRedWith(
            self._check(contract=contract), "names unregistered signature scenario"
        )

    def test_a_component_added_to_the_scenario_turns_the_kat_red(self) -> None:
        """The floor follows the contract, so widening it must fail the fixture."""
        contract = copy.deepcopy(self.contract)
        scenario_id = self._service_signature(contract)["signature_scenario_id"]
        for scenario in contract["http_signature_contract_registry"]["scenarios"]:
            if scenario.get("scenario_id") == scenario_id:
                scenario["additional_covered_components"].append("x-arkret-wait-for")
        self.assertRedWith(
            self._check(contract=contract), "omits required component(s)"
        )

    # -------------------------------------------------- replay equality is digest

    def test_a_replay_that_caches_a_different_digest_turns_the_kat_red(self) -> None:
        fixture = copy.deepcopy(self.fixture)
        replay = self._transaction(fixture, "exact_replay")
        replay[kat.DIGEST_KEY] = "sha256:" + "1" * 64
        self.assertRedWith(
            self._check(fixture=fixture), "cached digest differs from the accepted"
        )

    def test_a_body_drift_delivery_with_the_accepted_digest_turns_the_kat_red(self) -> None:
        """If drift recomputed to the cached digest, duplicate_conflict is unreachable."""
        fixture = copy.deepcopy(self.fixture)
        accepted = self._record_holder(fixture, "valid_inbound")
        drift = self._record_holder(fixture, "idempotency_body_drift")
        drift[kat.RECORD_KEY] = copy.deepcopy(accepted[kat.RECORD_KEY])
        drift[kat.PREIMAGE_KEY] = accepted[kat.PREIMAGE_KEY]
        drift[kat.DIGEST_KEY] = accepted[kat.DIGEST_KEY]
        self.assertRedWith(
            self._check(fixture=fixture), "duplicate_conflict could not be detected"
        )

    # ------------------------------------------- one source, prose and projection

    def test_a_diverging_projection_turns_the_kat_red(self) -> None:
        generated = copy.deepcopy(self.generated)
        for operation in generated["operations"]:
            if operation.get("operation") == kat.OPERATION_ID:
                record = operation["auth_requirements"]["service_signature"][kat.RECORD_KEY]
                record["digest_domain"] = "ak.applet.delivery_authentication_record.v2"
        self.assertRedWith(self._check(generated=generated), "projection differs")

    def test_a_contract_domain_the_prose_never_states_turns_the_kat_red(self) -> None:
        contract = copy.deepcopy(self.contract)
        for operation in contract["operation_registry"]["operations"]:
            if operation.get("operation") == kat.OPERATION_ID:
                record = operation["auth_requirements"]["service_signature"][kat.RECORD_KEY]
                record["digest_domain"] = "ak.applet.delivery_authentication_record.v2"
        errors = self._check(contract=contract)
        self.assertRedWith(errors, "does not carry digest domain")

    def test_prose_that_hashes_jcs_without_the_prefix_turns_the_kat_red(self) -> None:
        """Deleting the UTF8(domain || LF) construction is exactly the misreading
        §7.3.1 forbids: SHA256(JCS(record)) with the domain stuffed inside."""
        prose = self.prose.replace(
            'UTF8("ak.applet.delivery_authentication_record.v1\\n") ||', "", 1
        )
        self.assertNotEqual(prose, self.prose)
        self.assertRedWith(
            self._check(prose=prose), "UTF8(domain || LF) prefix construction"
        )

    def test_a_closed_field_the_prose_never_names_turns_the_kat_red(self) -> None:
        contract = copy.deepcopy(self.contract)
        for operation in contract["operation_registry"]["operations"]:
            if operation.get("operation") == kat.OPERATION_ID:
                record = operation["auth_requirements"]["service_signature"][kat.RECORD_KEY]
                record["closed_fields"].append("verification_nonce")
        self.assertRedWith(self._check(contract=contract), "never names closed field")


class JcsTests(unittest.TestCase):
    """RFC 8785 orders by UTF-16 code unit, which is not Python's str order."""

    def test_array_stream_preserves_bytes_and_validates_late_values(self):
        from tools.generators.lib.reference_json import jcs_bytes, jcs_chunks

        for count in (0, 1, 1024, 1025, 2048, 2049):
            rows = [{"\ufffd": i, "\U00010000": ["\n", True, None]} for i in range(count)]
            self.assertEqual(b"".join(jcs_chunks(rows)), jcs_bytes(rows))
        for bad in (2 ** 53, -(2 ** 53), 0.25, "\ud800", {"\udfff": 1}, {3: True}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                list(jcs_chunks([None] * 1024 + [bad]))

    def test_property_names_sort_by_utf16_code_unit(self) -> None:
        # U+FFFD is below U+10000 by code point, but its UTF-16 encoding
        # (FFFD) is above the high surrogate (D800) that starts U+10000.
        # Python's own `sorted` would emit these the other way round.
        members = {"�": 2, "𐀀": 1}
        self.assertEqual(
            '{"𐀀":1,"�":2}', kat.jcs_text(members)
        )
        self.assertEqual(["�", "𐀀"], sorted(members))

    def test_integers_keep_their_bare_form(self) -> None:
        self.assertEqual('{"created":1786550400}', kat.jcs_text({"created": 1786550400}))


class AppletInboundSignalTransactionContractTests(unittest.TestCase):
    """Contract coverage for Applet inbound managed Realm Device Signals and rejections."""

    @classmethod
    def setUpClass(cls) -> None:
        docs = [json.loads(p.read_text(encoding="utf-8")) for p in (CHECK_APPLET_MANAGEMENT_SOURCE_ART / "schemas").glob("*.json")]
        cls.registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)
        cls.fixture = json.loads((CHECK_APPLET_MANAGEMENT_SOURCE_ART / "fixtures/applet-management-source-fixture.json").read_text(encoding="utf-8"))
        cls.signal_fixture = json.loads((CHECK_APPLET_MANAGEMENT_SOURCE_ART / "fixtures/signal-batch-results-fixture.json").read_text(encoding="utf-8"))

    def schema(self, ref: str) -> Draft202012Validator:
        return Draft202012Validator({"$ref": "https://arkret.org/v1/" + ref}, registry=self.registry)

    def _base_managed_signal(self, realm_id: str) -> dict:
        base = copy.deepcopy(self.signal_fixture["request"]["signals"][0])
        base["scope_ref"] = {"kind": "realm", "realm_id": realm_id}
        base["sender_actor_id"] = {
            "kind": "realm",
            "realm_actor_id": {
                "realm_id": realm_id,
                "bot_id": "ak:bot:AWtGn0YZ0jaVJfj6d5os50OlpvNe8GIjZnyw04m4N4kS",
            },
        }
        base["sender_endpoint"] = {
            "kind": "device",
            "device_id": "ak:device:01964137-1000-7000-8000-000000000088",
        }
        base["proof"] = {
            "verification_method": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#ak:device:01964137-1000-7000-8000-000000000088",
            "signature": base["proof"]["signature"],
        }
        return base

    def test_inbound_request_schema_restricts_signals_to_managed_realm_device_and_bounds(self) -> None:
        inbound = self.schema("schemas/applet-edge-operations.schema.json#/$defs/applet_event_transaction_request_body")
        business = self.fixture["governance_delivery_kats"]["first_current_key_revoke"]["body"]
        realm_id = business["events"][0]["scope_ref"]["realm_id"]
        header = {"applet_id": business["applet_id"], "source_id": business["source_id"]}
        managed_sig = self._base_managed_signal(realm_id)

        inbound.validate({**header, "signals": [managed_sig]})
        inbound.validate({**header, "signals": [managed_sig] * 64})
        inbound.validate({**header, "events": business["events"], "signals": [managed_sig]})

        self.assertFalse(inbound.is_valid({**header, "signals": []}))
        self.assertFalse(inbound.is_valid({**header, "signals": [managed_sig] * 65}))

        for bad_actor in (
            self.signal_fixture["request"]["signals"][0]["sender_actor_id"],
            {
                "kind": "account",
                "account_id": {
                    "principal_id": "ak:did_core:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
                    "station_id": header["source_id"],
                },
            },
            {"kind": "service", "service_id": header["source_id"]},
            {
                "kind": "ghost",
                "realm_ghost_id": {
                    "realm_id": realm_id,
                    "ghost_id": "ak:ghost:AWtGn0YZ0jaVJfj6d5os50OlpvNe8GIjZnyw04m4N4kS",
                },
            },
        ):
            candidate = copy.deepcopy(managed_sig)
            candidate["sender_actor_id"] = bad_actor
            self.assertFalse(inbound.is_valid({**header, "signals": [candidate]}), bad_actor)

        agent_ep = copy.deepcopy(managed_sig)
        agent_ep["sender_endpoint"] = {
            "kind": "agent_runtime",
            "verification_method": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#runtime-1",
        }
        self.assertFalse(inbound.is_valid({**header, "signals": [agent_ep]}))

        call_scope = copy.deepcopy(managed_sig)
        call_scope["scope_ref"] = {
            "kind": "call",
            "parent_scope": {"kind": "realm", "realm_id": realm_id},
            "call_id": "ak:call:01964137-1000-7000-8000-000000000099",
        }
        self.assertFalse(inbound.is_valid({**header, "signals": [call_scope]}))

    def test_response_and_rejection_schema_close_event_xor_signal_branches(self) -> None:
        resp_schema = self.schema("schemas/applet-edge-operations.schema.json#/$defs/applet_transaction_response_body")
        rej_schema = self.schema("schemas/applet-edge-operations.schema.json#/$defs/applet_event_rejection")
        committed_ref = {
            "event_id": self.fixture["governance_delivery_kats"]["source_rows"][0]["event"]["event_id"],
            "commit_id": self.fixture["governance_delivery_kats"]["source_rows"][0]["commit"]["commit_id"],
            "stream_ref": self.fixture["governance_delivery_kats"]["source_rows"][0]["commit"]["stream_ref"],
            "stream_position": 0,
        }
        event_id = committed_ref["event_id"]
        env_digest = "sha256:" + "a" * 64

        # Signal-only accepted response carries empty committed_event_refs and forbids rejections.
        resp_schema.validate({"status": "accepted", "committed_event_refs": []})
        self.assertFalse(resp_schema.is_valid({
            "status": "accepted",
            "committed_event_refs": [],
            "rejections": [{"envelope_digest": env_digest, "reason_code": "proof_invalid"}],
        }))

        # Partial and rejected require non-empty rejections; rejected forbids committed_event_refs.
        resp_schema.validate({
            "status": "partial",
            "committed_event_refs": [committed_ref],
            "rejections": [{"envelope_digest": env_digest, "reason_code": "signal_class_denied"}],
        })
        resp_schema.validate({
            "status": "rejected",
            "rejections": [
                {"event_id": event_id, "reason_code": "invalid_membership_transition"},
                {"envelope_digest": env_digest, "reason_code": "mls_governance_binding_stale"},
            ],
        })
        self.assertFalse(resp_schema.is_valid({"status": "partial", "committed_event_refs": [], "rejections": []}))
        self.assertFalse(resp_schema.is_valid({"status": "rejected", "rejections": []}))
        self.assertFalse(resp_schema.is_valid({
            "status": "rejected",
            "committed_event_refs": [],
            "rejections": [{"envelope_digest": env_digest, "reason_code": "proof_invalid"}],
        }))

        # XOR and branch-specific reason_code sets.
        self.assertFalse(rej_schema.is_valid({
            "event_id": event_id,
            "envelope_digest": env_digest,
            "reason_code": "queue_full",
            "retry_after_ms": 500,
        }))
        self.assertFalse(rej_schema.is_valid({"reason_code": "queue_full", "retry_after_ms": 500}))

        event_reasons = {"queue_full", "external_rate_limited", "invalid_membership_transition"}
        signal_reasons = {
            "queue_full",
            "signal_class_denied",
            "proof_invalid",
            "signal_ttl_out_of_range",
            "param_invalid",
            "signal_plaintext_forbidden",
            "mls_governance_binding_stale",
            "signal_scope_rate_limited",
            "signal_delivery_unavailable",
        }
        terminal_no_retry = {
            "invalid_membership_transition",
            "signal_class_denied",
            "proof_invalid",
            "signal_ttl_out_of_range",
            "param_invalid",
            "signal_plaintext_forbidden",
            "mls_governance_binding_stale",
        }
        for code in event_reasons | signal_reasons:
            ev_obj = {"event_id": event_id, "reason_code": code}
            sig_obj = {"envelope_digest": env_digest, "reason_code": code}
            if code == "queue_full":
                self.assertFalse(rej_schema.is_valid(ev_obj))
                self.assertFalse(rej_schema.is_valid(sig_obj))
                ev_obj["retry_after_ms"] = 250
                sig_obj["retry_after_ms"] = 250
            self.assertEqual(rej_schema.is_valid(ev_obj), code in event_reasons, code)
            self.assertEqual(rej_schema.is_valid(sig_obj), code in signal_reasons, code)
            if code in terminal_no_retry:
                target = {"event_id": event_id} if code in event_reasons else {"envelope_digest": env_digest}
                self.assertFalse(rej_schema.is_valid({**target, "reason_code": code, "retry_after_ms": 100}), code)

    def test_layer_one_install_gate_and_ordered_managed_signal_evaluation(self) -> None:
        resp_schema = self.schema("schemas/applet-edge-operations.schema.json#/$defs/applet_transaction_response_body")
        ordered_gates = [
            ("managed_actor_inactive_or_foreign", "signal_class_denied"),
            ("device_proof_or_generation_invalid", "proof_invalid"),
            ("ttl_out_of_range", "signal_ttl_out_of_range"),
            ("clock_or_commit_invalid", "param_invalid"),
            ("epoch_or_policy_or_membership_denied", "signal_class_denied"),
            ("plaintext_realm", "signal_plaintext_forbidden"),
            ("mls_leaf_or_revision_stale", "mls_governance_binding_stale"),
            ("rate_limited", "signal_scope_rate_limited"),
            ("fanout_unavailable", "signal_delivery_unavailable"),
        ]

        def evaluate_transaction(install_state: str, signal_failures: list[set[str]], event_count: int = 0):
            if signal_failures is not None and len(signal_failures) > 0:
                if install_state == "missing":
                    return 403, {"code": "capability_denied", "reason_code": "applet_registration_unauthorized"}
                if install_state == "revoked":
                    return 403, {"code": "capability_denied", "reason_code": "applet_revoked"}
            committed = [
                {
                    "event_id": self.fixture["governance_delivery_kats"]["source_rows"][0]["event"]["event_id"],
                    "commit_id": self.fixture["governance_delivery_kats"]["source_rows"][0]["commit"]["commit_id"],
                    "stream_ref": self.fixture["governance_delivery_kats"]["source_rows"][0]["commit"]["stream_ref"],
                    "stream_position": i,
                }
                for i in range(event_count)
            ]
            rejections = []
            accepted_signals = 0
            for idx, failures in enumerate(signal_failures):
                reason = next((code for gate_name, code in ordered_gates if gate_name in failures), None)
                if reason is None:
                    accepted_signals += 1
                else:
                    rejections.append({
                        "envelope_digest": f"sha256:{idx + 1:064x}",
                        "reason_code": reason,
                    })
            total_accepted = len(committed) + accepted_signals
            if not rejections:
                body = {"status": "accepted", "committed_event_refs": committed}
            elif total_accepted > 0:
                body = {"status": "partial", "committed_event_refs": committed, "rejections": rejections}
            else:
                body = {"status": "rejected", "rejections": rejections}
            resp_schema.validate(body)
            return 200, body

        self.assertEqual(
            evaluate_transaction("missing", [set()], event_count=1),
            (403, {"code": "capability_denied", "reason_code": "applet_registration_unauthorized"}),
        )
        self.assertEqual(
            evaluate_transaction("revoked", [set()], event_count=1),
            (403, {"code": "capability_denied", "reason_code": "applet_revoked"}),
        )
        status, ok_only = evaluate_transaction("active", [set(), set()], event_count=0)
        self.assertEqual((status, ok_only), (200, {"status": "accepted", "committed_event_refs": []}))

        # Earlier failure in 1 -> 8 order dominates later failures on the same Signal envelope.
        status, mixed = evaluate_transaction(
            "active",
            [
                {"managed_actor_inactive_or_foreign", "device_proof_or_generation_invalid", "mls_leaf_or_revision_stale"},
                {"device_proof_or_generation_invalid", "ttl_out_of_range"},
                {"epoch_or_policy_or_membership_denied", "mls_leaf_or_revision_stale"},
                set(),
            ],
            event_count=1,
        )
        self.assertEqual(status, 200)
        self.assertEqual(mixed["status"], "partial")
        self.assertEqual(
            [r["reason_code"] for r in mixed["rejections"]],
            ["signal_class_denied", "proof_invalid", "signal_class_denied"],
        )


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        AppletManagementSourceTests.setUpClass()
        suite = AppletManagementSourceTests()
        suite.test_fixture_reconstruction_and_closed_coverage()
        print(json.dumps([
            {"case_id": name, "assertions": suite.execute(case)}
            for name, case in index_cases(suite.f).items()
        ]))
    else:
        unittest.main()
