"""Generate closed registration carriers and a reproducible control signature."""
from copy import deepcopy
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ART = Path(__file__).resolve().parents[2] / 'spec/v1/artifacts'
OUT = ART / 'fixtures/published-did-registration-fixture.json'
SEED = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
DOMAIN = b'ak.account_registration_control_proof.v1\n'


if __package__:
    from tools.generators.lib.reference_json import jcs_bytes as jcs
else:
    from lib.reference_json import jcs_bytes as jcs


def digest(value):
    return 'sha256:' + hashlib.sha256(jcs(value)).hexdigest()


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip('=')


def request_digest(request):
    value = deepcopy(request)
    value['proof'].pop('signature', None)
    value['proof'].pop('request_canonical_digest', None)
    return digest(value)


def build():
    from tools.generators.lib.fixture_cases import name_generated_cases
    return name_generated_cases(_build_inputs())


def _build_inputs():
    genesis = json.loads((ART / 'fixtures/pcr-genesis-fixture.json').read_text(encoding='utf-8'))
    content = json.loads((ART / 'fixtures/content-bound-event-id-fixture.json').read_text(encoding='utf-8'))
    root = genesis['identity_creation_control_transcript']['signed_object']
    anchor = deepcopy(genesis['principal_registration_anchor_evidence']['anchor'])
    create_case = next(x for x in content['cases'] if x['case_id'].startswith('principal_control_realm_id_is_event_derived'))
    create = deepcopy(create_case['complete_wire_event'])
    from tools.generators.regenerate_human_pcr_registration_anchor import (
        CONFORMANCE_ED25519_SEED, recompute_case, resign,
    )
    initial = genesis['initial_recovery_policy']
    def device_event(kind, payload):
        wire = dict(create, kind=kind, payload=payload,
                    scope_ref=dict(kind='realm', realm_id=root['pcr_realm_id']),
                    producer_proof=dict(created_at=create['created_at']))
        entry = dict(complete_wire_event=wire, suite_wire_code=create_case['suite_wire_code'])
        recompute_case(entry)
        resign(entry, CONFORMANCE_ED25519_SEED, initial['signature_proof']['verification_method'])
        return wire
    authorize = device_event('ak.device.authorize', genesis['founding_authorize']['payload'])
    policy = device_event('ak.policy.set', dict(policy_id=initial['policy_id'], value=initial))
    session = {
        'device_id': genesis['founding_device_descriptor']['device_id'],
        'session_public_key': genesis['initial_session_request']['value']['session_public_key'],
        'audience_id': root['audience_id'],
    }
    evidence = {
        'principal_id': root['principal_id'], 'did': root['did'],
        'adapter_version': 'did:webvh:1.0',
        'method_history_head': anchor and genesis['principal_registration_anchor_evidence']['derivations']['method_history_head'],
        'version_id': root['did_version_id'], 'control_key_digest': root['control_key_digest'],
        'method_evidence': {'kind': 'ak.did.binding_evidence.v1', 'method': 'webvh',
            'document_digest': digest(anchor['normalized_did_document']), 'method_proofs': []},
        'control_proof': {'verification_method': genesis['principal_registration_anchor_evidence']['derivations']['root_verification_method'],
            'created_at': '2026-08-09T00:00:00.000Z'},
    }
    evidence_transcript = {key: evidence[key] for key in ('principal_id', 'did', 'adapter_version', 'method_history_head', 'version_id', 'control_key_digest')}
    evidence_transcript.update(context='ak.registration_did_evidence_control_proof.v1', method_evidence_digest=digest(evidence['method_evidence']), **evidence['control_proof'])
    signing_input = b'ak.registration_did_evidence_control_proof.v1\n' + jcs(evidence_transcript)
    evidence['control_proof']['signature'] = b64(Ed25519PrivateKey.from_private_bytes(SEED).sign(signing_input))
    published = {
        'identity_creation_lease_handle': root['identity_creation_lease_handle'], 'lease_fence': root['lease_fence'],
        'principal_registration_anchor': anchor,
        'registration_did_evidence_draft': evidence,
        'pcr_genesis_unit': {'events': [create, authorize, policy]}, 'initial_session': session,
    }
    proof = {key: deepcopy(root[key]) for key in ('account_subject', 'principal_id', 'did', 'did_version_id', 'control_key_digest', 'registration_anchor_digest', 'pcr_realm_id', 'genesis_unit_kinds', 'identity_creation_lease_handle', 'lease_fence', 'dpop_jkt', 'audience_id', 'origin', 'trust_domain')}
    proof.update(proof_kind='did_bound_signature', purpose='account_binding_for_published_did',
        realm_create_payload_digest=digest(create['payload']),
        founding_authorize_payload_digest=digest(authorize['payload']),
        initial_session_request_digest=digest(session),
        verification_method=evidence['control_proof']['verification_method'], signature_algorithm='Ed25519')
    request = {'proof': proof, 'published_identity': published}
    proof['request_canonical_digest'] = request_digest(request)
    proof['signature'] = b64(Ed25519PrivateKey.from_private_bytes(SEED).sign(DOMAIN + jcs(proof)))
    creation = deepcopy(published)
    creation['control_proof'] = deepcopy(root)
    new_request = {'identity_creation': creation}
    complete_external = dict(evidence, validated_at='2026-08-09T00:00:01.000Z')
    complete_new = dict(evidence, accepted_at='2026-08-08T00:00:00.000Z')
    cases = []
    def case(name, definition, instance, valid):
        cases.append({'name': name, 'schema_ref': 'schemas/' + definition, 'instance': instance, 'expect_valid': valid})
        if not valid:
            if name.startswith('published_missing_'):
                expected = repr(name.removeprefix('published_missing_')) + ' is a required property'
            elif name == 'partial_genesis':
                expected = 'is too short'
            elif name == 'reversed_genesis':
                expected = "'ak.realm.create' was expected"
            elif name.startswith(('forbidden_outer_did', 'forbidden_outer_principal_id', 'forbidden_outer_device_id', 'forbidden_branch_did')) or name.startswith('forbidden_legacy_'):
                expected = 'Additional properties are not allowed'
            else:
                expected = 'is not valid under any of the given schemas'
            cases[-1]['first_expected_error'] = 'contains:' + expected
    register = 'account-operations.schema.json#/$defs/account_register_request_body'
    case('complete_published_registration', register, request, True)
    case('existing_new_did_request_shape_preserved', register, new_request, True)
    for member in ('published_identity', 'proof'):
        bad = deepcopy(request)
        del bad[member]
        case('missing_' + member, register, bad, False)
    for member in published:
        bad = deepcopy(request)
        del bad['published_identity'][member]
        case('published_missing_' + member, register, bad, False)
    for member, value in [('identity_creation', creation), ('device_id', session['device_id'])]:
        case('forbidden_outer_' + member, register, dict(request, **{member: value}), False)
    for member in ('principal_id', 'did'):
        case('forbidden_outer_' + member, register, dict(request, **{member: root[member]}), False)
    for branch, source in [('published_identity', request), ('identity_creation', new_request)]:
        bad = deepcopy(source)
        bad[branch]['did'] = root['did']
        case('forbidden_branch_did_' + branch, register, bad, False)
    bad = deepcopy(request)
    bad['published_identity']['pcr_genesis_unit']['events'].pop()
    case('partial_genesis', register, bad, False)
    bad = deepcopy(request)
    bad['published_identity']['pcr_genesis_unit']['events'][0:2] = reversed(bad['published_identity']['pcr_genesis_unit']['events'][0:2])
    case('reversed_genesis', register, bad, False)
    bad = deepcopy(request)
    bad['proof']['challenge_id'] = 'genesis-challenge-000001'
    case('forbidden_legacy_proof_challenge_id', register, bad, False)
    for name, value, valid in [('external_validation', complete_external, True), ('new_registry_acceptance', complete_new, True), ('mixed_time_roles', dict(complete_external, accepted_at=complete_new['accepted_at']), False)]:
        case(name, 'registration-did-evidence.schema.json', value, valid)
    return {
          'generated_by': 'generate_published_did_registration_fixture',
        'covers_vectors': ['ak.vector.identity.published_did_registration.v1'],
        'runner': {'kind': 'json_schema_and_semantic_cases'},
        'description': 'Schema-only genesis/draft objects include placeholder signatures and do not prove method, witness or Event verification. The outer account-control Ed25519 signature is real and reproducible under a published test key. Existing method/rotation/witness and genesis vectors remain independent prerequisites; this is not live external hosting, database atomicity or product acceptance.',
        'control_public_key': b64(Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
        'request': request,
        'method_and_genesis_prerequisites': ['did-webvh-v1-fixture.json', 'did-webvh-witness-fixture.json', 'pcr-genesis-fixture.json'],
        'schema_validation_cases': cases,
    }


if __name__ == '__main__':
    OUT.write_text(json.dumps(build(), ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')
    print(OUT.name)
