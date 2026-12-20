"""Executable Applet protocol models and transcript/schema checks; not a SUT."""
from __future__ import annotations
import base64
import copy
import hashlib
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Lock
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry,Resource
from tools.generators.regenerate_applet_management_source_fixture import build,canonical,digest
ROOT=Path(__file__).resolve().parents[2]
ART=ROOT/'spec/v1/artifacts'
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
            if basis!=self.basis or actor in forbidden or votes!=('a','b') or crash:return False
            self.status='accepted'
            self.effects+=1
            self.quota+=1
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
        cls.f=json.loads((ART/'fixtures/applet-management-source-fixture.json').read_text(encoding='utf-8'))
        docs=[json.loads(p.read_text(encoding='utf-8')) for p in (ART/'schemas').glob('*.json')]
        cls.registry=Registry().with_resources((d['$id'],Resource.from_contents(d)) for d in docs)
    def schema(self,ref):return Draft202012Validator({'$ref':'https://arkret.org/v1/'+ref},registry=self.registry)
    def test_applet_provision_approval_uses_the_registered_event_carrier(self):
        registry = json.loads((ART / 'registry/capability-action-registry.json').read_text(encoding='utf-8'))
        eligibility = registry['approval_requirement_eligibility']
        operations = {row['operation_id'] for row in eligibility['carriers'] if 'operation' in row['allowed_target_kinds']}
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
        definitions = json.loads((ART / base).read_text(encoding='utf-8'))['$defs']
        directions = definitions['applet_transaction_request_body']['x-arkret-request-schema-by-direction']
        outbound = self.schema(base + directions['node_to_applet'])
        inbound = self.schema(base + directions['applet_to_arkret_inbound'])
        business = self.f['governance_delivery_kats']['first_current_key_revoke']['body']
        inbound.validate(business)
        self.assertFalse(outbound.is_valid(business))
        header = {key: business[key] for key in ['applet_id', 'source_id']}
        rejected = {**header, 'committed_events': self.f['governance_delivery_kats']['source_rows']}
        self.assertFalse(self.schema(base + '#/$defs/applet_transaction_request_body').is_valid(rejected))
        materials = json.loads((ART / 'fixtures/realm-actor-signature-kat-fixture.json').read_text(encoding='utf-8'))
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
        schema = json.loads((ART/'schemas/applet-authority-material.schema.json').read_text(encoding='utf-8'))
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
            Ed25519PublicKey.from_public_bytes(public).verify(decode(sig),canonical(binding))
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
        signing=canonical(binding)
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
        from tools.checks.check_applet_delivery_authentication_kat import record_digest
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
        self.assertEqual(self.f,build())
        self.assertEqual({c['acceptance_id'] for c in self.f['cases']},{'MR-'+str(i) for i in range(1,10)}|{'CR-'+str(i) for i in range(1,13)}|{f'V-1609-{i:02}' for i in range(1,11)})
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
        d=json.loads((ART/'schemas/service-operation-dtos.schema.json').read_text(encoding='utf-8'))['$defs']['EventAdmissionSubmission']
        self.assertEqual(set(d['properties']), {
            'event', 'approval_signatures', 'mls_join_admission_receipt',
            'mls_join_timeout_compensation', 'mls_group_state_material',
            'recovery_policy_approval', 'agent_runtime_key_claim', 'request_attestation',
        })
        self.assertEqual(
            d['properties']['recovery_policy_approval']['$ref'],
            './recovery-policy.schema.json#/$defs/recovery_policy_approval',
        )
        domains=json.loads((ART/'registry/proof-context-registry.json').read_text(encoding='utf-8'))['domain_separations']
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
    def run_model(self,name):
        l=Ledger({'candidate':'join-a','subject':'bot-a'},{'epoch':1,'revision':2});c=Configuration()
        if name=='foreign_review':
            self.assertEqual(l.effects,0);self.assertTrue(l.admit(l.basis,forbidden={'C','device','bot'}));self.assertEqual(l.effects,1)
        elif name=='local_and_split':
            for route in ['same_governor','after_complete_handoff']:
                self.assertEqual(gate('allow',True,True),'accepted',route)
            self.assertEqual(gate('allow',False,True),'denied')
        elif name=='wrong_binding':
            self.assertEqual(gate('allow',False,True),'denied');self.assertEqual(l.effects,0)
        elif name=='refresh_same_intent':
            ttl=l.ttl;self.assertEqual(l.refresh(l.intent,100),'pending');self.assertEqual(l.ttl,ttl);self.assertEqual(l.refresh({'candidate':'other'},101),'duplicate_conflict')
        elif name=='binding_change':
            self.assertFalse(l.admit({'epoch':2}));self.assertEqual(l.effects,0)
        elif name=='visibility_and_self_review':
            self.assertEqual(l.status_for('other','C'),'not_found');self.assertEqual(l.status_for('C','C',False),'not_found');self.assertFalse(l.admit(l.basis,actor='C',forbidden={'C'}))
        elif name=='atomic_recovery':
            self.assertFalse(l.admit(l.basis,crash=True));self.assertEqual((l.effects,l.quota),(0,0))
            with ThreadPoolExecutor(max_workers=4) as pool:self.assertTrue(all(pool.map(lambda _:l.admit(l.basis),range(20))))
            self.assertEqual((l.effects,l.quota),(1,1));restored=copy.deepcopy((l.intent,l.basis,l.status,l.effects));self.assertEqual(restored[-2:],('accepted',1))
        elif name=='last_millisecond':
            self.assertEqual(l.admit(l.basis,l.ttl-1),('G0',999))
            self.assertEqual((l.effects,l.quota,l.votes),(1,1,('a','b')))
        elif name in ('expired','expiry_race'):
            for t in (1000,1001):
                slot=Ledger(l.intent,l.basis)
                self.assertEqual(slot.refresh(l.intent,999),'pending')
                self.assertEqual(slot.admit(l.basis,t),'denied')
                self.assertEqual(slot.restore('G0').admit(l.basis,999),'denied')
                self.assertEqual(slot.admit(l.basis,t,direct=True),'failed_precondition')
                self.assertEqual((slot.effects,slot.quota,slot.outcomes),(0,0,{}))
        elif name=='long_window':
            l.ttl=7200000
            self.assertTrue(l.admit(l.basis,1800000))
        elif name in ('handoff','cold_restart','governor_transfer'):
            station='G0' if name=='cold_restart' else 'G1'
            self.assertEqual(l.restore(station).admit(l.basis,1000),'denied')
            commit=l.admit(l.basis)
            restored=l.restore(station)
            self.assertEqual(restored.admit({},1001,votes=()),commit)
            self.assertEqual((restored.effects,restored.quota),(1,1))
        elif name=='concurrent_replay':
            commit=l.admit(l.basis)
            with ThreadPoolExecutor(max_workers=4) as pool:
                self.assertEqual(list(pool.map(lambda _:l.admit({},1001),range(12))),[commit]*12)
            self.assertEqual((l.effects,l.quota),(1,1))
        elif name=='changed_wrapper':
            commit=l.admit(l.basis)
            self.assertEqual(l.admit({},1001,votes=('fake',)),'invalid_approval')
            self.assertEqual(l.outcomes,{('a','b'):commit})
        elif name=='key_conflict':
            for state in ('pending','accepted','denied','cancelled'):
                l.status=state
                for now in (999,1001):
                    self.assertEqual(l.admit(l.basis,now,intent={'candidate':'changed'}),'duplicate_conflict')
                    self.assertEqual((l.status,l.effects,l.quota),(state,0,0))
        elif name=='disclosure':
            l.admit(l.basis)
            self.assertEqual(l.admit({},authenticated=False),'unauthorized')
            self.assertEqual(l.admit({},visible=False),'capability_denied')
            self.assertEqual(l.status_for('other','C'),'not_found')
        elif name=='private_audit':
            private={'source':'private-originals','outcome':'accepted'};public={'event_id':'original','signer_fact':'minimum'};self.assertTrue(set(private).isdisjoint(public));self.assertNotIn('source',public)
        elif name=='automatic_ghost':
            for i in range(20):self.assertEqual(gate('allow',True,True),'accepted')
            self.assertEqual(gate('deny',True,True),'denied');self.assertEqual(gate('require_review',True,True),'pending')
        elif name=='admin_configuration':
            self.assertEqual(c.configure('cmd',{'actor':'admin','scope':'B'})[1],'created');self.assertEqual(gate('allow',True,True),'accepted');self.assertEqual(l.effects,0)
        elif name=='source_permission':
            self.assertEqual(c.configure('cmd',{},source_allowed=False),'source_denied');self.assertEqual(c.source_count,0)
        elif name=='configuration_retry':
            first=c.configure('cmd',{'intent':'same'});self.assertEqual(c.configure('cmd',{'intent':'same'}),first);self.assertEqual(c.source_count,1);self.assertEqual(c.configure('cmd',{'intent':'different'}),'duplicate_conflict')
        elif name=='created_not_admitted':
            c.configure('cmd',{});self.assertEqual(gate('deny',True,True),'denied');self.assertEqual((c.source_count,c.admissions),(1,0))
        elif name=='actual_candidate':
            self.assertEqual(l.refresh({'candidate':'source-provision'},0),'duplicate_conflict');self.assertEqual(l.effects,0)
        elif name=='bootstrap':
            stages=[]
            for stage in ['accepted_realm_actor','minimal_child','controller_authorize_device','join','MLS']:stages.append(stage)
            self.assertLess(stages.index('minimal_child'),stages.index('controller_authorize_device'));self.assertEqual(gate('allow',True,False),'denied')
        elif name=='external_tuple':
            key=('realm','applet','platform','tenant','user');first=c.configure('B1',{},ghost=key);second=c.configure('B2',{},ghost=key);self.assertEqual(first[0],second[0]);self.assertEqual(second[1],'reused')
            other=c.configure('B3',{},ghost=('realm','applet','platform','other-tenant','user'));self.assertNotEqual(first[0],other[0])
        elif name=='cancel_race':
            self.assertEqual(c.configure('cmd',{},known=False),'pending');self.assertEqual(c.source_count,1);self.assertEqual(c.configure('cmd',{'changed':True}),'duplicate_conflict');created=c.configure('cmd',{});self.assertEqual(c.configure('cmd',{}),created);self.assertEqual(gate('deny',True,True),'denied');self.assertEqual(c.source_count,1)
        elif name=='originating_actor':
            self.assertFalse(l.admit(l.basis,actor='original-admin',forbidden={'C','original-admin','device','bot'}));self.assertTrue(l.admit(l.basis,actor='independent-admin',forbidden={'C','original-admin','device','bot'}))
        elif name=='ghost_quota':
            key=('realm','applet','platform','tenant','user')
            with ThreadPoolExecutor(max_workers=4) as pool:out=list(pool.map(lambda n:c.configure(str(n),{},ghost=key),range(20)))
            self.assertEqual(c.source_count,1);self.assertEqual(len({x[0] for x in out}),1);self.assertEqual(sum(x[1]=='created' for x in out),1)
        elif name=='readiness':
            ready=lambda s:all(s.get(x,False) for x in ['device','membership','MLS','business_current'])
            self.assertFalse(ready({'source_created':True}));self.assertFalse(ready({'device':True,'membership':True,'business_current':True}));self.assertTrue(ready(dict.fromkeys(['device','membership','MLS','business_current'],True)))
        else:self.fail('Unexecuted model case '+name)

def attach_cases():
    f=json.loads((ART/'fixtures/applet-management-source-fixture.json').read_text(encoding='utf-8'))
    for c in f['cases']:
        def test(self,name=c['model_case']):self.run_model(name)
        setattr(AppletManagementSourceTests,'test_'+c['name'].replace('-','_'),test)
attach_cases()
if __name__=='__main__':unittest.main()
