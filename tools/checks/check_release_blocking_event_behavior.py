"""Run state-transition and disclosure vectors from verified admission pre-state."""

import copy
import json
import unittest

from cryptography.exceptions import InvalidSignature
if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.checks.check_payload_validator_profiles import validate_schema_definition
from tools.generators.generate_mimi_key_material_fixture import ART, digest, jcs
from tools.generators.lib.content_history import unb64


def fixture(name: str):
    return json.loads((ART / "fixtures" / f"{name}-fixture.json").read_text(encoding="utf-8"))


def accepted(**observed):
    return dict(decision='accept', commits=1, **observed)


def duplicated(**observed):
    return dict(decision='duplicate', commits=0, **observed)


def rejected(stage, error_code=None, **observed):
    result = dict(decision='reject', stage=stage, commits=0, **observed)
    if error_code:
        result['error_code'] = error_code
    return result


def revision_rejection(reason="commit_revision_mismatch", **state):
    if reason == "revision_unavailable":
        return rejected("precondition", "temporarily_unavailable", reason_code=reason,
                        http_status=503, recovery_class="retry_exact_backoff", **state)
    recovery = "resync_state_and_rebase" if reason == "commit_revision_mismatch" else "fail_terminal_no_retry"
    return rejected("precondition", "failed_precondition", reason_code=reason,
                    http_status=409, recovery_class=recovery, **state)


def plaintext_services(pre, payload, checks):
    before = dict(current=dict(services=pre['services']), search_forwarded=False, media_key_published=False)
    if pre['admitting_station_id'] != pre['authority_id'] or pre['signer_id'] not in pre['authorized_signers']:
        return rejected('authority', 'capability_denied', **before)
    if checks.get('expected_commit_id', pre['head_commit_id']) != pre['head_commit_id']:
        return revision_rejection(**before)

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
    if (not payload.get('scope') or 'erased_classes' not in payload
            or payload['outcome'] == 'no_applicable_boundaries'
            or payload['issuer_id'] != pre['issuer_id'] or payload['trigger'] != pre['trigger']
            or payload['scope']['storage_boundary'] != pre['storage_boundary']
            or payload['scope'].get('realm_id') != pre['realm_id']):
        return rejected('receipt_binding', **observed)
    boundaries = payload["applicable_storage_boundaries"]
    if (boundaries != sorted(set(boundaries)) or pre["storage_boundary"] not in boundaries
            or payload.get("supersedes_receipt_id") == payload["receipt_id"]):
        return rejected('receipt_binding', **observed)
    unsigned = {key: value for key, value in payload.items() if key != 'proofs'}
    public_key = Ed25519PublicKey.from_public_bytes(unb64(pre['public_key_base64url']))
    for proof in payload['proofs']:
        if proof['verification_method'] != pre['verification_method'] or set(proof) != {'verification_method', 'signature'}:
            continue
        try:
            public_key.verify(unb64(proof['signature']), b'ak.erasure_receipt.payload.v1\n' + jcs(unsigned))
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
            return revision_rejection("moderation_state_conflict", **state())
        refs = sorted(ref for ref, decision in decisions.items()
                      if decision == 'require_review'
                      and pre['candidate_digests'][ref] == payload['request_canonical_digest'])
        if payload['target_ref'] != pre['target_ref'] or payload['decision_event_ids'] != refs:
            return rejected('decision_binding', **state())
        replace = payload['resolution'] != 'allow'
        if (payload['issuer_id'] != pre['signer_id']
                or not set(refs).issubset(pre['lift_authorized_refs'])
                or (replace and not pre['replacement_authorized'])):
            return rejected('authority', 'capability_denied', **state())
        for ref in refs:
            del decisions[ref]
        if replace:
            decisions[checks['event_id']] = payload['resolution']
    elif kind == 'ak.moderation.decision':
        decisions[checks['event_id']] = payload['decision']
    else:
        if payload['target_ref'] != pre['target_ref'] or decisions.get(payload['decision_event_id']) not in ('quarantine', 'hard_deny'):
            return rejected('decision_binding', **state())
        if payload['expected_commit_id'] != pre['head_commit_id']:
            return revision_rejection("moderation_state_conflict", **state())
        del decisions[payload['decision_event_id']]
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


def default_strand_snapshot(pre, default_id=None, covering_commit_id=None):
    pointer = pre.get('default_strand_id') if default_id is ... else default_id
    commit_id = pre.get('covering_commit_id') if covering_commit_id is ... else covering_commit_id
    projected = pre['projected_strands']
    active_ids = sorted(sid for sid, status in projected.items() if status != 'redacted')
    return dict(
        covering_commit_id=commit_id,
        current=dict(default_strand_id=pointer),
        derived_is_default={sid: sid == pointer for sid in active_ids},
    )


def realm_settings_update(pre, payload, checks):
    pointer = pre.get('default_strand_id')
    covering = pre.get('covering_commit_id')
    projected = pre['projected_strands']
    before = default_strand_snapshot(pre, pointer, covering)

    if checks.get('event_id') and checks['event_id'] in pre.get('accepted_event_ids', ()):
        return duplicated(**before)
    if pre['admitting_station_id'] != pre['authority_id'] or pre['signer_id'] not in pre['authorized_signers']:
        return rejected('authority', 'capability_denied', **before)
    if not pre.get('pre_state_confirmed', True):
        return revision_rejection("revision_unavailable", **before)
    if checks['scope_realm_id'] != pre['realm_id']:
        return rejected('precondition', 'failed_precondition', **before)

    if payload["expected_commit_id"] != covering:
        return revision_rejection(**before)
    target = payload["settings"]["default_strand_id"]
    if target is not None and (target not in projected or projected[target] != 'active'):
        return rejected('precondition', 'failed_precondition', **before)

    next_commit = checks['next_commit_id']
    if next_commit == covering:
        raise AssertionError('accepted new event must advance covering_commit_id')
    return accepted(**default_strand_snapshot(pre, target, next_commit))


def strand_stage_snapshot(pre):
    current = dict(state=pre['state'])
    if 'stage' in pre:
        current.update(stage=pre['stage'], stage_changed_at=pre['stage_changed_at'])
    return dict(
        covering_commit_id=pre['covering_commit_id'],
        current=current,
        audit_change_count=pre['audit_change_count'],
        audit_recorded=False,
    )


def strand_stage_set(pre, payload, checks):
    before = strand_stage_snapshot(pre)
    if checks.get('event_id') and checks['event_id'] in pre.get('accepted_event_ids', ()):
        return duplicated(**before)
    if pre['admitting_station_id'] != pre['authority_id'] or pre['signer_id'] not in pre['authorized_signers']:
        return rejected('authority', 'capability_denied', **before)
    if not pre.get('pre_state_confirmed', True):
        return revision_rejection("revision_unavailable", **before)
    if payload['strand_id'] != pre['strand_id']:
        return rejected('precondition', 'failed_precondition', **before)
    if pre['state'] == 'redacted':
        return rejected('precondition', 'failed_precondition', reason_code='strand_already_terminal', **before)
    if pre['state'] != 'active':
        return rejected('precondition', 'failed_precondition', reason_code='strand_not_active', **before)
    if payload["expected_commit_id"] != pre["covering_commit_id"]:
        return revision_rejection(**before)

    next_commit = checks['next_commit_id']
    if next_commit == pre['covering_commit_id']:
        raise AssertionError('accepted new stage event must advance covering_commit_id')
    changed_at = pre['stage_changed_at'] if payload['stage'] == pre.get('stage') else checks['event_created_at']
    return accepted(
        covering_commit_id=next_commit,
        current=dict(state=pre['state'], stage=payload['stage'], stage_changed_at=changed_at),
        audit_change_count=pre['audit_change_count'] + 1,
        audit_recorded=True,
    )


def strand_watch_snapshot(covering_commit_id, watch_value):
    return dict(
        covering_commit_id=covering_commit_id,
        current=dict(
            status='never_written' if covering_commit_id is None else 'current',
            value=copy.deepcopy(watch_value),
        ),
    )


def strand_watch_set(pre, payload, checks):
    covering = pre.get('covering_commit_id')
    current_value = pre.get('watch_value')
    before = strand_watch_snapshot(covering, current_value)

    if checks.get('event_id') and checks['event_id'] in pre.get('accepted_event_ids', ()):
        return duplicated(**before)
    if (pre['admitting_station_id'] != pre['authority_id']
            or checks['actor_id'] != pre['actor_id']
            or not pre.get('scope_readable', True)):
        return rejected('authority', 'capability_denied', **before)
    if not pre.get('pre_state_confirmed', True):
        return revision_rejection("revision_unavailable", **before)
    if payload['strand_id'] != pre['strand_id']:
        return rejected('precondition', 'failed_precondition', **before)

    if payload["expected_commit_id"] != covering:
        return revision_rejection(**before)

    next_commit = checks['next_commit_id']
    if next_commit == covering:
        raise AssertionError('accepted new watch event must advance covering_commit_id')
    if payload['level'] is None:
        new_value = None
    else:
        new_value = dict(level=payload['level'])
        if 'level_public' in payload:
            new_value['level_public'] = payload['level_public']
    return accepted(**strand_watch_snapshot(next_commit, new_value))


def schema_rejected(kind, pre):
    if kind == 'ak.realm.settings.update':
        return rejected('payload_schema', 'schema_violation', **default_strand_snapshot(pre, ..., ...))
    if kind == 'ak.strand.stage.set':
        return rejected('payload_schema', 'schema_violation', **strand_stage_snapshot(pre))
    if kind == 'ak.strand.watch.set':
        return rejected('payload_schema', 'schema_violation',
                        **strand_watch_snapshot(pre.get('covering_commit_id'), pre.get('watch_value')))
    return rejected('payload_schema', 'schema_violation', current=None, preview_fields={})


class ReleaseBlockingEventBehaviorTests(unittest.TestCase):
    def test_default_redaction_sequences(self):
        rows = json.loads((ART / 'registry/event-kind-registry.json').read_text(encoding='utf-8'))['event_kinds']
        writes = next(r['state_writes'] for r in rows if r['event_kind'] == 'ak.redaction')
        clear = next(w for w in writes if w['state_family'] == 'realm_settings')
        self.assertEqual(clear['condition'], {'kind': 'matches_default_strand', 'field': 'payload.target_ref'})
        self.assertEqual(clear['state_projection']['value_projection']['members'],
                         [{'name': 'default_strand_id', 'literal': None}])
        for case in fixture('release-blocking-event-behavior')['default_redaction_sequences']:
            pointer, revision = case['initial'], 1
            if pointer is not None and case['target'] == pointer:
                pointer, revision = None, 2
            self.assertEqual((pointer, revision), (case['expected'], case['revision']))

    def test_supplemental_race_and_revision_isolation_sequences(self):
        supplemental = fixture('release-blocking-event-behavior')['strand_supplemental_sequences']

        for seq in supplemental['default_strand_race_sequences']:
            with self.subTest(sequence=seq['name']):
                pointer = seq['initial']['default_strand_id']
                pointer_commit = seq['initial']['pointer_covering_commit_id']
                projected = copy.deepcopy(seq['initial']['projected_strands'])
                for step in seq['steps']:
                    if step['kind'] == 'ak.realm.settings.update':
                        pre = dict(
                            authority_id='ak:did_core:webvh:z6mkfixturecolandexample',
                            signer_id='ak:did_core:webvh:z6mkfixturecolandexample',
                            admitting_station_id='ak:did_core:webvh:z6mkfixturecolandexample',
                            authorized_signers=['ak:did_core:webvh:z6mkfixturecolandexample'],
                            realm_id='ak:realm:AU9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09P',
                            default_strand_id=pointer,
                            covering_commit_id=pointer_commit,
                            projected_strands=copy.deepcopy(projected),
                            cleared=pointer is None and pointer_commit is not None,
                        )
                        payload = dict(settings=dict(default_strand_id=step["strand_id"]),
                                       expected_commit_id=step["expected_commit_id"])
                        outcome = realm_settings_update(
                            pre, payload, dict(scope_realm_id=pre['realm_id'], event_id=step['event_id'], next_commit_id=step['next_commit_id'])
                        )
                        pointer = outcome['current']['default_strand_id']
                        pointer_commit = outcome['covering_commit_id']
                        observed = dict(
                            decision=outcome['decision'],
                            commits=outcome['commits'],
                            default_strand_id=pointer,
                            pointer_covering_commit_id=pointer_commit,
                            projected_strands=copy.deepcopy(projected),
                        )
                        if 'error_code' in outcome:
                            for field in ("error_code", "reason_code", "http_status", "recovery_class"):
                                if field in outcome:
                                    observed[field] = outcome[field]
                    else:
                        self.assertEqual(step['kind'], 'ak.redaction')
                        target_ref = step['target_ref']
                        projected[target_ref] = 'redacted'
                        if pointer is not None and pointer == target_ref:
                            pointer = None
                            pointer_commit = step['next_commit_id']
                        observed = dict(
                            decision='accept',
                            commits=1,
                            default_strand_id=pointer,
                            pointer_covering_commit_id=pointer_commit,
                            projected_strands=copy.deepcopy(projected),
                        )
                    self.assertEqual(observed, step['expected'])

        for seq in supplemental['strand_revision_isolation_sequences']:
            with self.subTest(sequence=seq['name']):
                state = copy.deepcopy(seq['initial'])
                for step in seq['steps']:
                    if step['kind'] == 'ak.strand.stage.set':
                        pre = dict(
                            authority_id='ak:did_core:webvh:z6mkfixturecolandexample',
                            signer_id='ak:did_core:webvh:z6mkfixturecolandexample',
                            admitting_station_id='ak:did_core:webvh:z6mkfixturecolandexample',
                            authorized_signers=['ak:did_core:webvh:z6mkfixturecolandexample'],
                            realm_id='ak:realm:AU9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09P',
                            strand_id='ak:strand:AVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR',
                            covering_commit_id=state['strand_covering_commit_id'],
                            state='active',
                            stage=state['stage'],
                            stage_changed_at=state['stage_changed_at'],
                            audit_change_count=state['audit_change_count'],
                        )
                        payload = dict(
                            strand_id='ak:strand:AVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR',
                            stage=step['stage'],
                            expected_commit_id=step['expected_commit_id'],
                        )
                        res = strand_stage_set(
                            pre,
                            payload,
                            dict(
                                event_id=step['event_id'],
                                next_commit_id=step['next_commit_id'],
                                event_created_at=step['event_created_at'],
                            ),
                        )
                        if res['decision'] == 'accept':
                            state['strand_covering_commit_id'] = res['covering_commit_id']
                            state['stage'] = res['current']['stage']
                            state['stage_changed_at'] = res['current']['stage_changed_at']
                            state['audit_change_count'] = res['audit_change_count']
                        observed = dict(decision=res['decision'], commits=res['commits'], **copy.deepcopy(state))
                    elif step['kind'] == 'ak.strand.update.title_only':
                        state['strand_covering_commit_id'] = step['next_commit_id']
                        state['audit_change_count'] += 1
                        observed = dict(decision='accept', commits=1, **copy.deepcopy(state))
                    else:
                        self.assertEqual(step['kind'], 'ak.strand.synthesis.set')
                        if step['expected_synthesis_commit_id'] != state['synthesis_commit_id']:
                            observed = dict(
                                decision='reject',
                                error_code='failed_precondition', reason_code='commit_revision_mismatch',
                                http_status=409, recovery_class='resync_state_and_rebase',
                                commits=0,
                                **copy.deepcopy(state),
                            )
                        else:
                            state['strand_covering_commit_id'] = step['next_commit_id']
                            state['synthesis_commit_id'] = step['next_commit_id']
                            state['audit_change_count'] += 1
                            observed = dict(decision='accept', commits=1, **copy.deepcopy(state))
                    self.assertEqual(observed, step['expected'])

    def test_event_behavior(self):
        vectors = copy.deepcopy(fixture('release-blocking-event-behavior')['cases'])
        defs = {row['event_kind']: row['payload_schema_ref'] for row in
                json.loads((ART / 'registry/event-kind-registry.json').read_text(encoding='utf-8'))['event_kinds']}
        documents = [json.loads(path.read_text(encoding='utf-8')) for path in (ART / 'schemas').glob('*.json')]
        registry = Registry().with_resources((doc['$id'], Resource.from_contents(doc)) for doc in documents)
        settings_ref = "https://arkret.org/v1/schemas/event-payload.schema.json#/$defs/realm_settings/properties/"
        member_probes = {"preview_policy": ("value", "preview_policy"),
                         "plaintext_visible_services": ("services", "plaintext_visible_services")}
        schema_kat = json.loads((ART / 'fixtures/schema-definition-validator-kat.json').read_text(encoding='utf-8'))
        definitions = {case['case_id']: case['payload'] for case in schema_kat['cases']}
        vectors['ak.schema.define'] = schema_kat['admission_cases']

        def read_source(name, case_name):
            return next(row for row in fixture(name)['cases'] if row.get('name') == case_name)

        for kind, cases in vectors.items():
            decisions = {case['expected']['decision'] for case in cases}
            self.assertTrue({'accept', 'reject'}.issubset(decisions))
            self.assertTrue(decisions.issubset({'accept', 'reject', 'duplicate'}))
            if kind in member_probes:
                key, field = member_probes[kind]
                rule = {"type": "object", "required": [key], "properties": {key: {"$ref": settings_ref + field}}}
            else:
                rule = {"$ref": "https://arkret.org/v1/" + defs[kind]}
            validator = Draft202012Validator(rule, registry=registry)
            for index, case in enumerate(cases):
                with self.subTest(kind=kind, index=index):
                    pre, payload, checks = case['pre_state'], case['payload'], case['input']
                    pre_before = copy.deepcopy(pre)
                    if kind == 'ak.schema.define':
                        payload = definitions[checks['definition_case']]
                    if not validator.is_valid(payload):
                        result = schema_rejected(kind, pre)
                    elif kind == 'plaintext_visible_services':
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
                    elif kind == 'preview_policy':
                        result = preview_policy(payload, checks)
                    elif kind == 'ak.realm.settings.update':
                        result = realm_settings_update(pre, payload, checks)
                        self.assertEqual(set(result['current']), {'default_strand_id'})
                        self.assertEqual(pre['projected_strands'], pre_before['projected_strands'])
                    elif kind == 'ak.strand.stage.set':
                        result = strand_stage_set(pre, payload, checks)
                    elif kind == 'ak.strand.watch.set':
                        result = strand_watch_set(pre, payload, checks)
                    else:
                        self.assertEqual(kind, 'ak.schema.define')
                        result = schema_definition(pre, payload, checks)
                    self.assertEqual(result, case['expected'])
                    if result['decision'] in ('reject', 'duplicate'):
                        self.assertEqual(result['commits'], 0)
                        if 'covering_commit_id' in pre_before:
                            self.assertEqual(result.get('covering_commit_id'), pre_before['covering_commit_id'])

        default_cases = vectors['ak.realm.settings.update']
        self.assertIsNone(default_cases[0]['pre_state']['default_strand_id'])
        self.assertIsNone(default_cases[0]['pre_state']['covering_commit_id'])
        self.assertEqual(default_cases[1]['pre_state']['default_strand_id'],
                         default_cases[0]['expected']['current']['default_strand_id'])
        self.assertEqual(default_cases[1]['pre_state']['covering_commit_id'],
                         default_cases[0]['expected']['covering_commit_id'])
        self.assertTrue(any(
            case['payload']['settings'].get('default_strand_id', ...) is None and case['expected']['decision'] == 'accept'
            for case in default_cases
        ))
        self.assertTrue(any(
            case['expected'].get('reason_code') == 'revision_unavailable'
            for case in default_cases
        ))
        self.assertTrue(any(case['expected']['decision'] == 'duplicate' for case in default_cases))

        stage_cases = vectors['ak.strand.stage.set']
        self.assertEqual(stage_cases[1]['pre_state']['stage'], stage_cases[0]['expected']['current']['stage'])
        self.assertEqual(stage_cases[1]['pre_state']['stage_changed_at'],
                         stage_cases[0]['expected']['current']['stage_changed_at'])
        self.assertEqual(stage_cases[1]['expected']['current']['stage_changed_at'],
                         stage_cases[1]['pre_state']['stage_changed_at'])
        self.assertEqual(stage_cases[1]['expected']['audit_change_count'],
                         stage_cases[1]['pre_state']['audit_change_count'] + 1)
        self.assertNotEqual(stage_cases[1]['expected']['covering_commit_id'],
                            stage_cases[1]['pre_state']['covering_commit_id'])

        initial = next(case for case in stage_cases if 'stage' not in case['pre_state'] and case['expected']['decision'] == 'accept')
        self.assertNotIn('stage_changed_at', initial['pre_state'])
        for key, value in initial['expected']['current'].items():
            self.assertEqual(stage_cases[0]['pre_state'][key], value)
        self.assertEqual(stage_cases[0]['pre_state']['audit_change_count'], initial['expected']['audit_change_count'])
        missing_guards = {
            case['payload']['stage'] == case['pre_state']['stage']
            for case in stage_cases
            if 'stage' in case['pre_state'] and 'expected_commit_id' not in case['payload']
            and case['expected'].get('error_code') == 'schema_violation'
            and case['pre_state']['state'] == 'active'
        }
        self.assertEqual(missing_guards, {True, False})

        watch_cases = vectors['ak.strand.watch.set']
        self.assertTrue(any(case['expected'].get('reason_code') == 'revision_unavailable' for case in watch_cases))
        self.assertTrue(any(case['expected']['decision'] == 'duplicate' for case in watch_cases))


if __name__ == '__main__':
    unittest.main()
