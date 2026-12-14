"""Run state-transition and disclosure vectors from verified admission pre-state."""

import json
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.checks.check_payload_validator_profiles import validate_schema_definition
from tools.generators.lib.content_history import unb64
from tools.generators.generate_mimi_key_material_fixture import digest, jcs
from tools.checks.check_mls_join_finality_contract import ART, fixture


def accepted(**observed):
    return dict(decision='accept', commits=1, **observed)


def rejected(stage, error_code=None, **observed):
    result = dict(decision='reject', stage=stage, commits=0, **observed)
    if error_code:
        result['error_code'] = error_code
    return result


def plaintext_services(pre, payload, checks):
    before = dict(current=dict(services=pre['services']), search_forwarded=False, media_key_published=False)
    if pre['admitting_station_id'] != pre['authority_id'] or pre['signer_id'] not in pre['authorized_signers']:
        return rejected('authority', 'capability_denied', **before)
    if checks.get('expected_commit_id', pre['head_commit_id']) != pre['head_commit_id']:
        return rejected('precondition', 'cas_conflict', **before)

    def declared(service_id, data_class):
        return any(entry['service_id'] == service_id and data_class in entry['data_classes']
                   for entry in payload['services'])

    authorized = pre['exact_scope_authorized'] and pre['registered_delivery']
    return accepted(current=payload,
                    search_forwarded=authorized and declared(checks['search_service_id'], 'message_content'),
                    media_key_published=(authorized and pre['realm_media_decryption_allowed'] and pre['warning_shown']
                                         and declared(checks['media_service_id'], 'media_plaintext')))


def erasure_receipt(pre, payload, checks):
    observed = dict(current_writes=0)
    if checks['stream_ref'] != dict(kind='realm', realm_id=pre['realm_id']):
        return rejected('stream_binding', **observed)
    stub = payload['retained_stub']
    if digest(stub) != payload['retained_stub_digest']:
        return rejected('receipt_verification', 'erasure_receipt_stub_digest_mismatch', **observed)
    if (payload['issuer_id'] != pre['issuer_id'] or payload['trigger'] != pre['trigger']
            or payload['scope']['storage_boundary'] != pre['storage_boundary']
            or payload['scope']['realm_id'] != pre['realm_id']
            or any(payload[key] != stub[key] for key in ('receipt_id', 'subject', 'trigger', 'completed_at'))
            or any(payload['scope'][key] != stub['scope'][key] for key in ('storage_boundary', 'realm_id'))):
        return rejected('receipt_binding', **observed)
    unsigned = {key: value for key, value in payload.items() if key != 'proofs'}
    public_key = Ed25519PublicKey.from_public_bytes(unb64(pre['public_key_base64url']))
    for proof in payload['proofs']:
        if proof['verification_method'] != pre['verification_method'] or proof['payload_digest'] != digest(unsigned):
            continue
        try:
            public_key.verify(unb64(proof['signature']), jcs(unsigned))
        except InvalidSignature:
            continue
        return accepted(stream_ref=checks['stream_ref'], **observed)
    return rejected('receipt_proof', 'signature_invalid', **observed)


def moderation(kind, pre, payload, checks):
    decisions = pre['active_decisions'].copy()
    precedence = ('hard_deny', 'quarantine', 'require_review')

    def state():
        return dict(active_decisions=decisions,
                    effective=next((verb for verb in precedence if verb in decisions.values()), 'none'))

    if pre['signer_id'] not in pre['authorized_signers']:
        return rejected('authority', 'capability_denied', **state())
    if kind == 'ak.moderation.review.resolve':
        if payload['expected_commit_id'] != pre['head_commit_id']:
            return rejected('precondition', 'cas_conflict', **state())
        refs = sorted(ref for ref, decision in decisions.items()
                      if decision == 'require_review'
                      and pre['candidate_digests'][ref] == payload['request_canonical_digest'])
        if payload['target_ref'] != pre['target_ref'] or payload['decision_refs'] != refs:
            return rejected('decision_binding', **state())
        replace = payload['resolution'] != 'allow'
        if (payload['issuer_id'] != pre['signer_id']
                or not set(refs).issubset(pre['lift_authorized_refs'])
                or (replace and not pre['replacement_authorized'])):
            return rejected('authority', 'capability_denied', **state())
        for ref in refs:
            del decisions[ref]
        if replace:
            decisions[checks['event_ref']] = payload['resolution']
    elif kind == 'ak.moderation.decision':
        decisions[checks['event_ref']] = payload['decision']
    else:
        if payload['target_ref'] != pre['target_ref'] or decisions.get(payload['decision_ref']) not in ('quarantine', 'hard_deny'):
            return rejected('decision_binding', **state())
        if payload['expected_commit_id'] != pre['head_commit_id']:
            return rejected('precondition', 'cas_conflict', **state())
        del decisions[payload['decision_ref']]
    return accepted(**state())


def preview_policy(payload, checks):
    policy = payload['value']
    fields = checks['available_fields']
    disclosed = {field: fields[field] for field in policy['fields'] if field in fields}
    return accepted(current=policy, preview_fields=disclosed if checks['audience'] in policy['audiences'] else {})


def schema_definition(pre, payload, checks):
    unavailable = dict(selected_schema_id=None, instance_valid=None)
    if not validate_schema_definition(payload):
        return rejected('definition_validator', 'schema_violation', **unavailable)
    definitions = pre.get('accepted_definitions', {}).copy()
    document = payload['value']
    if document['$id'] in definitions:
        return rejected('definition_binding', 'schema_violation', **unavailable)
    definitions[document['$id']] = document
    selector = checks['requested_schema_id']
    if selector not in definitions:
        return accepted(**unavailable)
    return accepted(selected_schema_id=selector,
                    instance_valid=Draft202012Validator(definitions[selector]).is_valid(checks['instance']))


def realm_set_default_strand(pre, payload):
    pointer = pre.get('default_strand_id')
    projected = pre['projected_strands']
    active_ids = sorted(sid for sid, status in projected.items() if status != 'redacted')

    def observed(default_id):
        return dict(
            current=dict(default_strand_id=default_id),
            derived_is_default={sid: sid == default_id for sid in active_ids},
        )

    if pre['admitting_station_id'] != pre['authority_id'] or pre['signer_id'] not in pre['authorized_signers']:
        return rejected('authority', 'capability_denied', **observed(pointer))
    if payload['realm_id'] != pre['realm_id']:
        return rejected('precondition', 'failed_precondition', **observed(pointer))
    expected_pointer = payload.get('expected_default_strand_id')
    if expected_pointer != pointer or (pre.get('cleared') and 'expected_default_strand_id' not in payload):
        return rejected('precondition', 'failed_precondition', **observed(pointer))
    target = payload['strand_id']
    if target not in projected or projected[target] != 'active':
        return rejected('precondition', 'failed_precondition', **observed(pointer))
    return accepted(**observed(target))


def strand_stage_snapshot(pre):
    current = dict(state=pre['state'])
    if 'stage' in pre:
        current.update(stage=pre['stage'], stage_changed_at=pre['stage_changed_at'])
    return dict(
        current=current,
        audit_change_count=pre['audit_change_count'],
        audit_recorded=False,
    )


def strand_stage_set(pre, payload, checks):
    before = strand_stage_snapshot(pre)
    if pre['admitting_station_id'] != pre['authority_id'] or pre['signer_id'] not in pre['authorized_signers']:
        return rejected('authority', 'capability_denied', **before)
    if payload['strand_id'] != pre['strand_id']:
        return rejected('precondition', 'failed_precondition', **before)
    if pre['state'] == 'redacted':
        return rejected('precondition', 'failed_precondition', reason_code='strand_already_terminal', **before)
    if pre['state'] != 'active':
        return rejected('precondition', 'failed_precondition', reason_code='strand_not_active', **before)
    if payload.get('expected_stage') != pre.get('stage'):
        return rejected('precondition', 'failed_precondition', **before)
    if payload['stage'] == pre.get('stage'):
        return accepted(**before)
    return accepted(
        current=dict(state=pre['state'], stage=payload['stage'], stage_changed_at=checks['event_created_at']),
        audit_change_count=pre['audit_change_count'] + 1,
        audit_recorded=True,
    )


def schema_rejected(kind, pre):
    if kind == 'ak.strand.stage.set':
        return rejected('payload_schema', 'schema_violation', **strand_stage_snapshot(pre))
    return rejected('payload_schema', 'schema_violation', current=None, preview_fields={})


class ReleaseBlockingEventBehaviorTests(unittest.TestCase):
    def test_default_redaction_sequences(self):
        rows = json.loads((ART / 'registry/event-kind-registry.json').read_text())['event_kinds']
        writes = next(r['state_writes'] for r in rows if r['event_kind'] == 'ak.redaction')
        clear = next(w for w in writes if w['state_family'] == 'realm_set_default_strand')
        self.assertEqual(clear['condition'], {'kind': 'matches_default_strand', 'field': 'payload.target_ref'})
        self.assertEqual(clear['state_projection']['value_projection']['members'],
                         [{'name': 'default_strand_id', 'literal': None}])
        for case in fixture('release-blocking-event-behavior')['default_redaction_sequences']:
            pointer, revision = case['initial'], 1
            if pointer is not None and case['target'] == pointer:
                pointer, revision = None, 2
            self.assertEqual((pointer, revision), (case['expected'], case['revision']))

    def test_event_behavior(self):
        vectors = fixture('release-blocking-event-behavior')['cases']
        defs = {row['event_kind']: row['payload_schema_ref'] for row in
                json.loads((ART / 'registry/event-kind-registry.json').read_text())['event_kinds']}
        documents = [json.loads(path.read_text(encoding='utf-8')) for path in (ART / 'schemas').glob('*.json')]
        registry = Registry().with_resources((doc['$id'], Resource.from_contents(doc)) for doc in documents)
        default_strand_value_validator = Draft202012Validator(
            {'$ref': 'https://arkret.org/v1/schemas/current-state.schema.json#/$defs/realm_set_default_strand_value'},
            registry=registry,
        )
        schema_kat = json.loads((ART / 'fixtures/schema-definition-validator-kat.json').read_text())
        definitions = {case['name']: case['payload'] for case in schema_kat['cases']}
        vectors['ak.schema.define'] = schema_kat['admission_cases']

        def read_source(name, case_name):
            return next(row for row in fixture(name)['cases'] if row.get('name') == case_name)

        for kind, cases in vectors.items():
            self.assertEqual({case['expected']['decision'] for case in cases}, {'accept', 'reject'})
            validator = Draft202012Validator({'$ref': 'https://arkret.org/v1/' + defs[kind]}, registry=registry)
            for index, case in enumerate(cases):
                with self.subTest(kind=kind, index=index):
                    pre, payload, checks = case['pre_state'], case['payload'], case['input']
                    if kind == 'ak.schema.define':
                        payload = definitions[checks['definition_case']]
                    if not validator.is_valid(payload):
                        result = schema_rejected(kind, pre)
                    elif kind == 'ak.realm.plaintext_visible_services':
                        result = plaintext_services(pre, payload, checks)
                        if checks.get('media_rejection_case'):
                            media = read_source('webrtc-media-plaintext', checks['media_rejection_case'])
                            self.assertEqual(result['media_key_published'], media['expected']['media_key_published'])
                        if checks.get('private_rejection'):
                            private = read_source('privacy-security',
                                                  'plaintext_visible_service_required_for_private_body_processing')
                            self.assertEqual(result['search_forwarded'], not private['expected']['must_not_forward_plaintext'])
                    elif kind == 'ak.audit.erasure_receipt':
                        result = erasure_receipt(pre, payload, checks)
                    elif kind in ('ak.moderation.decision', 'ak.moderation.decision.lift', 'ak.moderation.review.resolve'):
                        result = moderation(kind, pre, payload, checks)
                    elif kind == 'ak.realm.preview_policy':
                        result = preview_policy(payload, checks)
                    elif kind == 'ak.realm.set_default_strand':
                        result = realm_set_default_strand(pre, payload)
                        self.assertTrue(default_strand_value_validator.is_valid(result['current']))
                    elif kind == 'ak.strand.stage.set':
                        result = strand_stage_set(pre, payload, checks)
                    else:
                        self.assertEqual(kind, 'ak.schema.define')
                        result = schema_definition(pre, payload, checks)
                    self.assertEqual(result, case['expected'])

        default_cases = vectors['ak.realm.set_default_strand']
        self.assertIsNone(default_cases[0]['pre_state']['default_strand_id'])
        self.assertEqual(default_cases[1]['pre_state']['default_strand_id'],
                         default_cases[0]['expected']['current']['default_strand_id'])
        self.assertEqual(default_cases[2]['pre_state']['default_strand_id'],
                         default_cases[1]['expected']['current']['default_strand_id'])
        self.assertEqual(default_cases[3]['pre_state']['default_strand_id'],
                         default_cases[1]['expected']['current']['default_strand_id'])

        stage_cases = vectors['ak.strand.stage.set']
        self.assertEqual(stage_cases[1]['pre_state']['stage'], stage_cases[0]['expected']['current']['stage'])
        self.assertEqual(stage_cases[1]['pre_state']['stage_changed_at'],
                         stage_cases[0]['expected']['current']['stage_changed_at'])
        self.assertEqual(stage_cases[1]['pre_state']['audit_change_count'],
                         stage_cases[0]['expected']['audit_change_count'])

        initial = next(case for case in stage_cases if 'stage' not in case['pre_state'])
        self.assertNotIn('stage_changed_at', initial['pre_state'])
        self.assertNotIn('expected_stage', initial['payload'])
        for key, value in initial['expected']['current'].items():
            self.assertEqual(stage_cases[0]['pre_state'][key], value)
        self.assertEqual(stage_cases[0]['pre_state']['audit_change_count'], initial['expected']['audit_change_count'])
        missing_guards = {
            case['payload']['stage'] == case['pre_state']['stage']
            for case in stage_cases
            if 'stage' in case['pre_state'] and 'expected_stage' not in case['payload']
            and case['expected'].get('error_code') == 'failed_precondition'
            and case['pre_state']['state'] == 'active'
        }
        self.assertEqual(missing_guards, {True, False})
