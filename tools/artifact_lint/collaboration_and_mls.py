from __future__ import annotations


# --- Consolidated from call_current.py ---
"""Executable Call current projection, source and signature conformance."""


from tools.checks.snapshot_pages import manifest_of, validate_checkpoint
import base64
import copy
import hashlib
import json
from functools import lru_cache

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.lib.native_proof import Ed25519PublicKey

from .core import ARTIFACTS, Lint, load_contract_json as load_json
from tools.generators.lib.call_recording_codec import b64u, open_recording, run_codec_case, seal, unb64u
from tools.generators.generate_call_current_fixture import (
    ACTOR, OTHER, VECTOR as CALL_CURRENT_VECTOR, build_fixture as build_call_current_fixture, call_write_indices, jcs, project, revision,
    sign_snapshot, source, target, typed_id,
)

CALL_CURRENT_FIXTURE = ARTIFACTS / 'fixtures/call-current-fixture.json'


@lru_cache(maxsize=1)
def schema_registry():
    resources = []
    for path in sorted((ARTIFACTS / 'schemas').glob('*.schema.json')):
        document = json.loads(path.read_text(encoding='utf-8'))
        if '$id' in document:
            resources.append((document['$id'], Resource.from_contents(document)))
    return Registry().with_resources(resources)


@lru_cache(maxsize=None)
def schema_validator(path, fragment):
    document = json.loads(path.read_text(encoding='utf-8'))
    return Draft202012Validator({'$ref': document['$id'] + fragment}, registry=schema_registry())


def unb64(value):
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


def verify_detached(value, member, key, domain):
    signature = value[member]
    core = {k: v for k, v in value.items() if k != member}
    for omitted in ('context', 'signature_algorithm', 'signed_digest'):
        if omitted in signature:
            raise ValueError(f'wire {omitted} forbidden')
    four_omitted = {
        'ak.stream_commit_signature.v1': 'commit_id',
        'ak.realm_authority_handoff_old_signature.v1': 'handoff_id',
        'ak.realm_authority_handoff_new_acceptance_signature.v1': 'handoff_id',
        'ak.realm_snapshot_signature.v1': 'snapshot_id',
    }
    if domain in four_omitted:
        core = {k: v for k, v in core.items() if k != four_omitted[domain]}
    computed = 'sha256:' + hashlib.sha256(jcs(core)).hexdigest()
    envelope = {
        'context': domain,
        'signature_algorithm': 'Ed25519',
        'verification_method': signature['verification_method'],
        'signed_digest': computed,
        'created_at': signature['created_at'],
    }
    Ed25519PublicKey.from_public_bytes(unb64(key)).verify(
        unb64(signature['signature']), domain.encode() + b'\n' + jcs(envelope))


def verify_producer(event, key):
    body = {k: v for k, v in event.items() if k not in ('event_id', 'producer_proof')}
    if typed_id('event', body) != event['event_id']:
        raise ValueError('Event ID')
    proof = event['producer_proof']
    digest = 'sha256:' + hashlib.sha256(jcs(body)).hexdigest()
    if 'event_digest' in proof or 'kind' in proof:
        raise ValueError('wire event_digest/kind forbidden')
    binding = {'context': 'ak.event_proof.v1', 'event_digest': digest,
               'actor_id': event['actor_id'], 'verification_method': proof['verification_method'],
               'created_at': proof['created_at']}
    if 'jws' in proof or 'signature' not in proof:
        raise ValueError('Ed25519 producer requires a raw signature')
    signature = unb64(proof['signature'])
    if len(signature) != 64 or base64.urlsafe_b64encode(signature).rstrip(b'=').decode() != proof['signature']:
        raise ValueError('noncanonical Ed25519 signature')
    Ed25519PublicKey.from_public_bytes(unb64(key)).verify(signature, b"ak.event_proof.v1\n" + jcs(binding))


def verify_binding(entry, realm_id, call_id):
    participant = entry['value']['participant']
    if 'participant_binding' not in participant:
        if 'participant_signing_key' in entry:
            raise ValueError('P2P key')
        return
    binding = participant['participant_binding']
    fields = {k: participant[k] for k in ('actor_id', 'endpoint', 'participant_id', 'focus_handle', 'media')}
    fields.update(scope_ref={'kind': 'realm', 'realm_id': realm_id}, call_id=call_id,
                  expires_at=binding['expires_at'], issuer_kid=binding['issuer_kid'])
    key = entry['participant_signing_key']['public_key_base64url']
    Ed25519PublicKey.from_public_bytes(unb64(key)).verify(
        unb64(binding['signature']), b'ak.media.participant_binding.v1\n' + jcs(fields))


def axis_row(snapshot, axis):
    return next(r for r in snapshot['current_state_entries'] if r['selector']['kind'] == 'call_' + axis)


def validate_snapshot(snapshot, request, response, keys, *, known_rows=(), historical_ref=None,
                      permitted=True, source_available=True, reference_rows=None):
    """Conformance policy with explicit test authority keys, not native DID verification."""
    indices = call_write_indices()
    for key in ('account_id', 'station_base_url', 'session_epoch', 'realm_id', 'stream_ref', 'call_id'):
        if request[key] != response[key]:
            raise ValueError('authenticated local context')
    if not permitted or not source_available:
        return 'unavailable'
    validate_checkpoint(snapshot, lambda ptr: schema_validator(ARTIFACTS / "schemas/realm-state-snapshot.schema.json", ptr))
    verify_detached(manifest_of(snapshot), 'signature', keys['governance_public_key_b64u'], 'ak.realm_snapshot_signature.v1')
    unsigned = {k: v for k, v in manifest_of(snapshot).items() if k not in ('signature', 'snapshot_id')}
    if snapshot['snapshot_id'] != typed_id('realm_snapshot', unsigned):
        raise ValueError('Snapshot ID')
    if snapshot['realm_id'] != request['realm_id']:
        raise ValueError('Realm')
    generation = int(snapshot['governance_generation'])
    if historical_ref is None:
        if generation != int(request['current_generation']):
            raise ValueError('current authority generation')
    elif historical_ref != snapshot['snapshot_id'] or generation > int(request['current_generation']):
        raise ValueError('exact historical basis')
    heads = snapshot['visible_stream_heads']
    if len(heads) != 1 or heads[0]['stream_ref'] != request['stream_ref']:
        raise ValueError('scope or cut')
    head = heads[0]
    known = request['known_head']
    if historical_ref is None and (head['stream_position'] < known['stream_position'] or (
        head['stream_position'] == known['stream_position'] and head['commit_id'] != known['commit_id'])):
        raise ValueError('head rollback or equivocation')
    provided = {jcs(row['selector']) for row in snapshot['current_state_entries']}
    if historical_ref is None and any(jcs(row['selector']) not in provided for row in known_rows):
        raise ValueError('missing previously known axis')
    if reference_rows is not None and provided != {jcs(row['selector']) for row in reference_rows}:
        raise ValueError('complete replica/materializer missing axis')
    seen = set()
    for row in snapshot['current_state_entries']:
        selector = row['selector']
        selector_key = jcs(selector)
        if selector_key in seen or selector['call_id'] != request['call_id']:
            raise ValueError('duplicate selector or Call')
        seen.add(selector_key)
        if row['revision']['stream_position'] > head['stream_position']:
            raise ValueError('row source/cut')
        for old in known_rows:
            if old['selector'] == selector and historical_ref is None:
                if row['revision']['stream_position'] < old['revision']['stream_position']:
                    raise ValueError('axis rollback')
                if row['revision'] == old['revision'] and row != old:
                    raise ValueError('same revision different bytes')
        if selector['kind'] not in ('call_roster', 'call_moderation'):
            continue
        axis = selector['kind'][5:]
        entries = row['value']['entries']
        last = row['value']['last_source']
        if row['revision'] != revision(last['source_commit']):
            raise ValueError('last source revision')
        if entries != sorted(entries, key=lambda e: e['tag_id']):
            raise ValueError('canonical entry order')
        dots, targets, positions = set(), set(), set()
        for entry in entries:
            dot, identity, position = entry['tag_id'], target(entry['value'], axis), entry['source_commit']['stream_position']
            if dot in dots or identity in targets or position in positions:
                raise ValueError('duplicate source or target')
            dots.add(dot)
            targets.add(identity)
            positions.add(position)
            if dot == last['tag_id'] and {k: entry[k] for k in ('tag_id', 'source_commit', 'value')} != last:
                raise ValueError('conflicting repeated last source')
        for entry in [*entries, last]:
            commit = entry['source_commit']
            verify_detached(commit, 'signature', keys['governance_public_key_b64u'], 'ak.stream_commit_signature.v1')
            core = {k: v for k, v in commit.items() if k not in ('commit_id', 'signature')}
            if typed_id('stream_commit', core) != commit['commit_id']:
                raise ValueError('Commit ID')
            index = indices[axis]
            if entry['tag_id'] != commit['event_id'] + ':' + str(index):
                raise ValueError('source dot Event/index')
            if commit['stream_ref']['realm_id'] != request['realm_id']:
                raise ValueError('source scope')
            if int(commit['governance_generation']) > generation or commit['stream_position'] > row['revision']['stream_position']:
                raise ValueError('source beyond accepted axis')
        if last['value']['operation'] in ('join', 'remove_participant'):
            if not any(entry['tag_id'] == last['tag_id'] for entry in entries):
                raise ValueError('observable latest source omitted')
        elif any(entry['source_commit']['stream_position'] >= last['source_commit']['stream_position'] for entry in entries):
            raise ValueError('leave/restore must follow every retained entry')
        if axis == 'roster':
            for entry in entries:
                verify_binding(entry, snapshot['realm_id'], selector['call_id'])
        if reference_rows is not None:
            expected = next(r for r in reference_rows if r['selector'] == selector)
            if row != expected:
                raise ValueError('complete replica/materializer mismatch')
    return 'accept' if historical_ref is None else 'accept_historical'


def refresh_allowed(roster, moderation, actor, device):
    join = next((e for e in roster['entries'] if e['value']['participant']['actor_id'] == actor
                 and e['value']['participant']['endpoint'] == device), None)
    if join is None:
        return False
    for entry in moderation['entries']:
        removal = entry['value']['removal']
        if removal['actor_id'] != actor:
            continue
        if removal['action'] == 'ban':
            return False
        if removal['endpoint'] == device:
            if entry['source_commit']['stream_ref'] != join['source_commit']['stream_ref']:
                return False
            if entry['source_commit']['stream_position'] > join['source_commit']['stream_position']:
                return False
    return True


def run_case(fixture, name):
    if name.startswith('recording_codec_'):
        return run_codec_case(fixture['capture_transcripts']['recording_codec_kat'], name)
    case = next((case for case in fixture['cases'] if case['case_id'] == name), {})
    snapshot = copy.deepcopy(fixture['checkpoints'][case.get('checkpoint', -1)])
    request, response = copy.deepcopy(fixture['request_context']), copy.deepcopy(fixture['response_context'])
    keys = fixture['test_keys']
    indices = fixture['write_indices']
    kwargs = {}
    resign = True
    if name in ('empty_roster_latest_leave', 'empty_moderation_latest_restore', 'unwritten_axis_absent',
                'kick_old_leg', 'kick_later_legal_join', 'restore_preserves_kick', 'full_actor_station_isolation'):
        if name == 'empty_roster_latest_leave':
            row = axis_row(fixture['checkpoints'][9], 'roster')
            return 'accept' if row['value']['entries'] == [] and row['value']['last_source']['value']['operation'] == 'leave' and row['revision'] == revision(fixture['original_rows'][9]['commit']) else 'reject'
        if name == 'empty_moderation_latest_restore':
            row = axis_row(fixture['checkpoints'][5], 'moderation')
            return 'accept' if row['value']['entries'] == [] and row['value']['last_source']['value']['operation'] == 'restore_participant' and row['revision'] == revision(fixture['original_rows'][5]['commit']) else 'reject'
        if name == 'unwritten_axis_absent':
            return 'accept' if not any(r['selector']['kind'] in ('call_roster', 'call_moderation') for r in fixture['checkpoints'][0]['current_state_entries']) else 'reject'
        if name == 'full_actor_station_isolation':
            entries = axis_row(fixture['checkpoints'][3], 'roster')['value']['entries']
            return 'accept' if len(entries) == 2 and {jcs(e['value']['participant']['actor_id']) for e in entries} == {jcs(ACTOR), jcs(OTHER)} else 'reject'
        if name == 'restore_preserves_kick':
            prior = axis_row(snapshot, 'moderation')['value']
            fake = copy.deepcopy(fixture['followup_rows']['restore_preserves_kick'])
            result = project(prior, fake, 'moderation', indices['moderation'], keys['issuer_public_key_b64u'])
            return 'accept' if len(result['entries']) == 1 and result['entries'][0]['value']['removal']['action'] == 'kick' else 'reject'
        checkpoint = fixture['checkpoints'][6 if name == 'kick_old_leg' else 7]
        allowed = refresh_allowed(axis_row(checkpoint, 'roster')['value'], axis_row(checkpoint, 'moderation')['value'], ACTOR,
                                  fixture['original_rows'][2]['event']['payload']['roster_delta']['participant']['endpoint'])
        return 'accept' if allowed else 'reject'
    if name in ('stale_leave_revision', 'stale_restore_revision'):
        axis, pos = ('roster', 8) if name == 'stale_leave_revision' else ('moderation', 5)
        prior = axis_row(fixture['checkpoints'][pos - 1], axis)['value']
        event_row = copy.deepcopy(fixture['original_rows'][pos])
        event_row['event']['payload'][axis + '_delta']['expected_commit_id'] = typed_id(
            'stream_commit', {'fixture': 'wrong_call_axis_commit'})
        project(prior, event_row, axis, indices[axis], keys['issuer_public_key_b64u'])
        return 'accept'
    row = axis_row(snapshot, 'roster')
    entry = row['value']['entries'][0]
    if name == 'partial_value':
        row['value']['partial'] = True
    elif name == 'accumulated_assertions':
        row['value'] = {'assertions': [row['value']['last_source']]}
    elif name == 'missing_last_source':
        del row['value']['last_source']
    elif name == 'missing_issuer_key':
        del entry['participant_signing_key']
    elif name == 'wrong_historical_issuer_key':
        entry['participant_signing_key']['public_key_base64url'] = keys['governance_public_key_b64u']
    elif name.startswith('wrong_binding_'):
        participant = entry['value']['participant']
        field = name[len('wrong_binding_'):]
        if field == 'actor_station':
            participant['actor_id'] = OTHER
        elif field == 'device':
            participant['endpoint']['device_id'] = participant['endpoint']['device_id'][:-1] + '2'
        elif field == 'participant':
            participant['participant_id'] = participant['participant_id'][:-1] + '9'
        elif field == 'media':
            participant['media']['screen_share_enabled'] = True
    elif name == 'wrong_scope':
        snapshot['visible_stream_heads'][0]['stream_ref'] = {'kind': 'realm_control', 'realm_id': request['realm_id']}
    elif name == 'wrong_call':
        row['selector']['call_id'] = typed_id('call', {})
    elif name in ('wrong_source_position', 'wrong_source_event'):
        commit = entry['source_commit']
        commit['stream_position' if name == 'wrong_source_position' else 'event_id'] = 1 if name == 'wrong_source_position' else typed_id('event', {})
    elif name == 'wrong_dot_index':
        entry['tag_id'] = entry['tag_id'][:-1] + '6'
    elif name in ('duplicate_target', 'duplicate_position'):
        duplicate = copy.deepcopy(entry)
        duplicate['tag_id'] = typed_id('event', {}) + ':7'
        if name == 'duplicate_position':
            duplicate['value']['participant']['actor_id'] = OTHER
        row['value']['entries'].append(duplicate)
        row['value']['entries'].sort(key=lambda e: e['tag_id'])
    elif name == 'source_after_axis_revision':
        row['revision'] = revision(fixture['original_rows'][2]['commit'])
        row['value']['last_source'] = source(fixture['original_rows'][2], 'roster', indices['roster'])
    elif name == 'revision_not_last_source':
        row['revision']['stream_position'] -= 1
    elif name == 'rollback_head':
        request['known_head'] = revision(snapshot['visible_stream_heads'][0])
        snapshot = copy.deepcopy(fixture['checkpoints'][3])
    elif name in ('same_revision_same_bytes', 'same_revision_different_value'):
        kwargs['known_rows'] = copy.deepcopy(snapshot['current_state_entries'])
        if name.endswith('different_value'):
            row['value']['entries'] = []
    elif name == 'old_tenure_as_current':
        request['current_generation'] = '2'
    elif name in ('historical_exact_basis', 'wrong_historical_ref'):
        request['current_generation'] = '2'
        kwargs['historical_ref'] = snapshot['snapshot_id'] if name == 'historical_exact_basis' else typed_id('realm_snapshot', {})
    elif name == 'wrong_authenticated_account':
        response['account_id'] = OTHER['account_id']
    elif name == 'wrong_local_session':
        response['session_epoch'] += 1
    elif name == 'revoked_current_permission':
        kwargs['permitted'] = False
    elif name == 'missing_source_material':
        kwargs['source_available'] = False
    elif name == 'exact_history_below_floor':
        position = fixture['original_rows'][0]['commit']['stream_position']
        floor = snapshot['retention_and_history_floor']['stream_floors'][0]['oldest_position']
        return 'unavailable' if position < floor else 'accept'
    elif name == 'producer_signature_tampered':
        ev = copy.deepcopy(fixture['original_rows'][2]['event'])
        proof = ev['producer_proof']
        raw = unb64(proof['signature'])
        proof['signature'] = base64.urlsafe_b64encode(bytes([raw[0] ^ 1]) + raw[1:]).rstrip(b'=').decode()
        verify_producer(ev, keys['producer_public_key_b64u'])
        return 'accept'
    elif name == 'commit_signature_tampered':
        entry['source_commit']['signature']['signature'] = 'A' * 86
    elif name in ('snapshot_signature_tampered', 'omission_unsigned'):
        resign = False
        if name == 'snapshot_signature_tampered':
            snapshot['signature']['signature'] = 'A' * 86
        else:
            row['value']['entries'] = [entry for entry in row['value']['entries'] if entry['tag_id'] == row['value']['last_source']['tag_id']]
    elif name.startswith('omission_resigned_') or name == 'wrong_member_complete_replica':
        if name == 'wrong_member_complete_replica':
            older = copy.deepcopy(axis_row(fixture['checkpoints'][3], 'roster')['value']['entries'])
            row['value']['entries'] = older
        else:
            row['value']['entries'] = [entry for entry in row['value']['entries'] if entry['tag_id'] == row['value']['last_source']['tag_id']]
        if name.endswith('complete_replica'):
            kwargs['reference_rows'] = fixture['checkpoints'][case.get('checkpoint', -1)]['current_state_entries']
    elif name == 'two_axes_one_commit_distinct_dots':
        mod = axis_row(snapshot, 'moderation')
        if row['revision'] != mod['revision'] or row['value']['last_source']['tag_id'] == mod['value']['last_source']['tag_id']:
            raise ValueError('two-axis atomic source')
    elif name == 'below_floor_current_binding_key':
        snapshot = copy.deepcopy(fixture['checkpoints'][7])
        snapshot['retention_and_history_floor']['stream_floors'][0]['oldest_position'] = 8
        entries = axis_row(snapshot, 'roster')['value']['entries']
        if not any(e['source_commit']['stream_position'] < 8 and 'participant_signing_key' in e for e in entries):
            raise AssertionError('below-floor binding case lacks an actual retained source/key')
    elif name != 'complete_cold_recovery':
        raise NotImplementedError('unknown fixture case: ' + name)
    if resign:
        snapshot = sign_snapshot(snapshot)
    return validate_snapshot(snapshot, request, response, keys, **kwargs)


def validate_capture_transcripts(fixture):
    """Verify signed capture originals and independently fold the two axes."""
    transcript = fixture['capture_transcripts']
    kat = transcript['recording_codec_kat']
    if kat['start_event'] != transcript['original_rows'][0]['event']:
        raise ValueError('recording KAT must use the original signed Start')
    for vector in kat['vectors']:
        artifact, expected = seal(unb64u(vector['plaintext']), vector['artifact'], kat['start_event'], kat['qualified_source'])
        if artifact != vector['artifact'] or expected != vector['expected']:
            raise ValueError('recording RFC 9420 or XChaCha byte KAT drift')
        if b64u(open_recording(unb64u(expected['ciphertext']), artifact, kat['start_event'], kat['qualified_source'])) != vector['plaintext']:
            raise ValueError('recording decoded bytes')
    if kat['vectors'][0]['artifact'] != transcript['original_rows'][2]['event']['payload']['recording_transition']['capture_metadata']['artifact']:
        raise ValueError('recording ready must bind the actual ciphertext KAT')
    states, results, starts, stops = {}, {}, {}, {}
    grant = transcript['initiator_grant_source']
    originals = [grant, *transcript['original_rows']]
    for original in originals:
        event, commit = original['event'], original['commit']
        schema_validator(ARTIFACTS / 'schemas/event-envelope.schema.json', '').validate(event)
        schema_validator(ARTIFACTS / 'schemas/stream-commit.schema.json', '').validate(commit)
        kind = event['kind']
        fragment = {'ak.capability.grant': 'capability_grant_payload',
                    'ak.call.recording.start': 'call_recording_start_payload',
                    'ak.call.state': 'call_state_payload'}[kind]
        schema_validator(ARTIFACTS / 'schemas/event-payload.schema.json', '#/$defs/' + fragment).validate(event['payload'])
        verify_producer(event, fixture['test_keys']['producer_public_key_b64u'])
        verify_detached(commit, 'signature', fixture['test_keys']['governance_public_key_b64u'], 'ak.stream_commit_signature.v1')
        if commit['event_id'] != event['event_id'] or commit['stream_ref'] != event['scope_ref']:
            raise ValueError('capture original scope or commit')
    for index, original in enumerate(transcript['original_rows']):
        event, commit = original['event'], original['commit']
        payload = event['payload']
        if event['kind'] == 'ak.call.recording.start':
            kind, segment = payload['capture_kind'], payload['recording_id']
            if any(key[1] == segment for key in states):
                raise ValueError('capture segment reused')
            key = (kind, segment)
            starts[key] = event['event_id']
            states[key] = ('recording' if kind == 'recording' else 'transcribing', commit)
            details = copy.deepcopy(payload['capture_metadata'])
            details[kind + '_start_event_id'] = event['event_id']
            results[key] = ({'status': 'pending', 'details': details}, commit)
        else:
            kind = 'recording' if 'recording_transition' in payload else 'transcript'
            transition = payload[kind + '_transition']
            key = (kind, transition['recording_id'])
            if transition['from'] != states[key][0]:
                raise ValueError('capture permission predecessor')
            if transition['to'] == 'stopped':
                states[key] = ('stopped', commit)
                stops[key] = event['event_id']
            else:
                if states[key][0] != 'stopped' or transition['expected_commit_id'] != results[key][1]['commit_id']:
                    raise ValueError('capture result guard or stop')
                details = transition['capture_metadata']
                if transition['to'] == 'ready':
                    if details['artifact'][kind + '_start_event_id'] != starts[key] or details['artifact']['recording_id'] != key[1]:
                        raise ValueError('recording artifact original start')
                    if details['artifact'][kind + '_initiator_capability_grant_id'] != grant['event']['event_id'].replace('ak:event:', 'ak:grant:'):
                        raise ValueError('recording initiator accepted grant')
                elif details[kind + '_stop_event_id'] != stops[key]:
                    raise ValueError('capture failure stop source')
                results[key] = ({'status': transition['to'], 'details': details}, commit)
        expected = []
        for key in sorted(states):
            kind, segment = key
            for suffix, (value, source_commit) in (('state', states[key]), ('artifact', results[key])):
                expected.append({'selector': {'kind': 'call_' + kind + '_' + suffix,
                    'call_id': payload['call_id'], 'recording_id': segment},
                    'revision': revision(source_commit), 'value': value})
        actual = transcript['checkpoints'][index]['current_state_entries']
        if sorted(actual, key=lambda row: jcs(row['selector'])) != sorted(expected, key=lambda row: jcs(row['selector'])):
            raise ValueError('capture two-axis current differs from signed originals')
        for row in actual:
            schema_validator(ARTIFACTS / 'schemas/current-state.schema.json', '').validate(row)


def check_call_current(lint: Lint) -> None:
    fixture = load_json(lint, CALL_CURRENT_FIXTURE)
    try:
        if fixture != build_call_current_fixture():
            raise ValueError('fixture differs from deterministic generator')
        contract = load_json(lint, ARTIFACTS / 'registry/contract-registry.json')
        policy = contract['current_state_registry']['call_current_contract']
        if fixture['write_indices'] != call_write_indices():
            raise ValueError('canonical registry Call write indices')
        writer = next(row for row in contract['event_kind_registry']['event_kinds'] if row['event_kind'] == 'ak.call.state')
        for axis, index in fixture['write_indices'].items():
            write = writer['state_writes'][index]
            if write['condition'] != {'kind': 'field_present', 'field': 'payload.' + axis + '_delta'} or write['state_selector'] != {'kind': 'composite', 'components': ['payload.call_id']}:
                raise ValueError('Call axis conditional selector')
        if policy['value_members'] != ['entries', 'last_source'] or policy['partial_allowed'] is not False:
            raise ValueError('closed complete Call value contract')
        for key in ('independent_omission_proof', 'new_operations', 'history_floor_bypass', 'reusable_allow',
                    'moderation_bounded_by_roster_count', 'kick_expiry', 'private_receipt'):
            if policy[key] is not False:
                raise ValueError('Call boundary drift: ' + key)
        for original in [*fixture['original_rows'], *fixture.get('followup_rows', {}).values()]:
            schema_validator(ARTIFACTS / 'schemas/event-envelope.schema.json', '').validate(original['event'])
            kind = original['event']['kind']
            schema_validator(ARTIFACTS / 'schemas/event-payload.schema.json',
                             '#/$defs/' + ('call_create_payload' if kind == 'ak.call.create' else 'call_state_payload')).validate(original['event']['payload'])
            schema_validator(ARTIFACTS / 'schemas/stream-commit.schema.json', '').validate(original['commit'])
            verify_producer(original['event'], fixture['test_keys']['producer_public_key_b64u'])
            verify_detached(original['commit'], 'signature', fixture['test_keys']['governance_public_key_b64u'], 'ak.stream_commit_signature.v1')
        for snapshot in fixture['checkpoints']:
            validate_checkpoint(snapshot, lambda ptr: schema_validator(ARTIFACTS / "schemas/realm-state-snapshot.schema.json", ptr))
        validate_capture_transcripts(fixture)
        for case in fixture['cases']:
            try:
                actual = run_case(fixture, case['name'])
            except (ValueError, KeyError) as exc:
                actual = 'reject'
            except Exception as exc:
                from cryptography.exceptions import InvalidSignature
                from jsonschema.exceptions import ValidationError
                if not isinstance(exc, (InvalidSignature, ValidationError)):
                    raise
                actual = 'reject'
            if actual != case['expected']:
                lint.fail(CALL_CURRENT_FIXTURE, f"{case['name']}: expected {case['expected']}, got {actual}")
        if fixture['covers_vectors'] != [CALL_CURRENT_VECTOR]:
            raise ValueError('Call vector registration')
    except Exception as exc:
        lint.fail(CALL_CURRENT_FIXTURE, f'Call current contract: {getattr(exc, "message", str(exc))}')


# --- Consolidated from direct_conversation_admission.py ---
"""Close every active Direct Conversation admission reason over a real producer."""


from typing import Any

from .core import ARTIFACTS, ROOT, SPEC_ROOT, Lint, load_contract_json as load_json, read_text


DIRECT_CONVERSATION_ADMISSION_CONTRACT = ARTIFACTS / "registry" / "contract-registry.json"
OPERATIONS = ARTIFACTS / "registry" / "operation-registry.json"
DIRECT_CONVERSATION_ADMISSION_ERRORS = ARTIFACTS / "registry" / "error-code-registry.json"
EVENTS = ARTIFACTS / "registry" / "event-kind-registry.json"
AUTHORITY = ARTIFACTS / "registry" / "contract-registry.json"
ACTIONS = ARTIFACTS / "registry" / "capability-action-registry.json"
DIRECT_CONVERSATION_ADMISSION_VECTORS = ARTIFACTS / "registry" / "vector-registry.json"
DIRECT_CONVERSATION_ADMISSION_SCHEMA = ARTIFACTS / "schemas" / "authority-commit-operations.schema.json"
RESOLVER_SCHEMA = ARTIFACTS / "schemas" / "direct-conversation-operations.schema.json"
DIRECT_CONVERSATION_ADMISSION_FIXTURE = ARTIFACTS / "fixtures" / "direct-conversation-admission-fixture.json"
RUNTIME_FIXTURE = ARTIFACTS / "fixtures" / "direct-conversation-runtime-endpoint-repair-fixture.json"
SIGNAL_FIXTURE = ARTIFACTS / "fixtures" / "direct-conversation-signal-admission-fixture.json"
SIGNAL_SCHEMA = ARTIFACTS / "schemas" / "signal-envelope.schema.json"
SIGNAL_PROSE = SPEC_ROOT / "zh" / "sync" / "signal.md"
DIRECT_CONVERSATION_ADMISSION_PROSE = SPEC_ROOT / "zh" / "identity" / "contact-and-direct-conversation.md"
VECTOR_PROSE = SPEC_ROOT / "zh" / "conformance" / "conformance-vectors.md"
REALM_PROSE = SPEC_ROOT / "zh" / "models" / "realm-and-space.md"
DIRECT_CONVERSATION_ADMISSION_RUNNER = ROOT / "tools" / "artifact_lint" / "runner.py"

OPERATION_ID = "ak.self.events.command.submit.v1"
RESOLVE_OPERATION_ID = "ak.self.direct_conversation.read.resolve.v1"
REJECTION_SCHEMA_REF = "schemas/authority-commit-operations.schema.json#/$defs/submit_response_body"
REASONS = (
    "direct_conversation_binding_invalid",
    "direct_conversation_terminal_forbidden",
    "direct_conversation_member_count_invalid",
    "direct_conversation_third_party_member_forbidden",
    "direct_conversation_invite_forbidden",
    "direct_conversation_root_mask_violation",
    "direct_conversation_participant_authority_denied",
)
PATH_IDS = {
    "direct_conversation_binding_invalid": "ak.direct_conversation.admission.binding_integrity.v1",
    "direct_conversation_terminal_forbidden": "ak.direct_conversation.admission.terminal_guard.v1",
    "direct_conversation_member_count_invalid": "ak.direct_conversation.admission.exact_two_projection.v1",
    "direct_conversation_third_party_member_forbidden": "ak.direct_conversation.admission.third_party_member_guard.v1",
    "direct_conversation_invite_forbidden": "ak.direct_conversation.admission.invite_guard.v1",
    "direct_conversation_root_mask_violation": "ak.direct_conversation.admission.root_phase_mask.v1",
    "direct_conversation_participant_authority_denied": "ak.direct_conversation.admission.participant_authority.v1",
}
VECTOR_IDS = {
    reason: f"ak.vector.direct_conversation.admission.{reason.removeprefix('direct_conversation_')}.v1"
    for reason in REASONS
}
NEGATIVE_CASES = {
    "direct_conversation_binding_invalid": {
        "binding_wrong_pair_key_rejects",
        "binding_wrong_group_state_rejects",
    },
    "direct_conversation_terminal_forbidden": {"tombstone_rejects"},
    "direct_conversation_member_count_invalid": {
        "zero_participants_rejects",
        "one_participant_rejects",
        "duplicate_participant_rejects",
        "three_participants_rejects",
        "binding_membership_disagreement_rejects",
    },
    "direct_conversation_third_party_member_forbidden": {
        "third_party_invite_rejects",
        "third_party_direct_join_rejects",
        "third_party_invite_dual_match_uses_third_party_reason",
    },
    "direct_conversation_invite_forbidden": {"pair_member_invite_rejects"},
    "direct_conversation_root_mask_violation": {
        "root_operational_action_rejects",
        "root_grant_action_rejects",
        "root_member_governance_action_rejects",
        "root_policy_action_rejects",
        "root_terminal_action_rejects",
    },
    "direct_conversation_participant_authority_denied": {
        "binding_input_missing_denies",
        "membership_input_missing_denies",
        "mls_cross_binding_missing_denies",
        "contact_input_missing_denies",
        "device_gate_missing_denies",
        "agent_gate_missing_denies",
        "consent_does_not_authorize",
        "owner_aggregation_does_not_authorize",
        "local_projection_does_not_authorize",
    },
}


def _direct_conversation_admission_find(rows: Any, field: str, value: str) -> dict[str, Any] | None:
    if not isinstance(rows, list):
        return None
    matches = [row for row in rows if isinstance(row, dict) and row.get(field) == value]
    return matches[0] if len(matches) == 1 else None


def _defs(document: Any) -> dict[str, Any]:
    return document.get("$defs", {}) if isinstance(document, dict) else {}


def _check_owned_agent_runtime_repair(lint: Lint, fixture: dict[str, Any]) -> None:
    contract = fixture.get("owned_agent_runtime_repair", {})
    invariants = {
        "membership_event_count": 0,
        "key_access_revision_delta": 0,
        "group_id_unchanged": True,
        "lifetime_binding_unchanged": True,
        "epoch_reset_allowed": False,
        "human_devices_collapsed_by_actor": False,
    }
    if contract.get("invariants") != invariants or contract.get("classification_only") is not True:
        lint.fail(RUNTIME_FIXTURE, "runtime repair must retain the same-group invariants and classification-only boundary")
    required_cases = {
        "rotated_runtime_without_membership_change", "same_key_new_authorization",
        "current_endpoint_already_present", "previous_leaf_already_removed", "paused_agent",
        "missing_current_authorization", "missing_fresh_claim", "controller_binding_revoked",
        "membership_inactive", "scope_gate_denies", "different_actor", "all_private_state_lost",
        "second_human_device",
    }
    cases = contract.get("cases", [])
    if {case.get("case_id") for case in cases} != required_cases or len(cases) != len(required_cases):
        lint.fail(RUNTIME_FIXTURE, "runtime repair must retain every scheduling and fail-closed case")
    base = contract.get("base_input", {})
    gates = ("controller_binding_current", "agent_active", "membership_current", "scope_gate_current",
             "runtime_authorization_current", "same_complete_actor")
    for case in cases:
        inputs = {**base, **case.get("mutations", {})}
        if inputs.get("target_endpoint_kind") == "human_device":
            plan = "independent_human_endpoint"
        elif not all(inputs.get(gate) is True for gate in gates):
            plan = "blocked"
        elif not inputs.get("private_state_available"):
            plan = "private_state_unavailable"
        elif inputs.get("current_endpoint_present"):
            plan = "no_change"
        elif not inputs.get("fresh_claim_valid"):
            plan = "blocked"
        else:
            plan = "remove_add_runtime" if inputs.get("previous_runtime_present") else "add_runtime"
        if case.get("expected_plan") != plan:
            lint.fail(RUNTIME_FIXTURE, f"runtime repair {case.get('case_id')} violates current endpoint/gate classification")
    source = read_text(DIRECT_CONVERSATION_ADMISSION_PROSE)
    for marker in ("自有 Agent runtime 端点收敛（normative）", "不推进 `key_access_revision`",
                   "同一 human Actor 的不同 device 是独立 leaf", "owned_agent_runtime_repair"):
        if marker not in source:
            lint.fail(DIRECT_CONVERSATION_ADMISSION_PROSE, f"runtime repair prose missing {marker!r}")


def check_direct_conversation_admission_producers(lint: Lint) -> None:
    contract = load_json(lint, DIRECT_CONVERSATION_ADMISSION_CONTRACT)
    operation_registry = contract.get("operation_registry") if isinstance(contract, dict) else None
    mapping = operation_registry.get("direct_conversation_admission_mappings") if isinstance(operation_registry, dict) else None
    if not isinstance(mapping, dict):
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "Direct Conversation admission mappings must be structured in operation_registry")
        return

    if mapping.get("profile") != "ak.profile.direct_conversation_realm.v1":
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "Direct Conversation admission mapping must bind the canonical profile")
    if mapping.get("write_operation_id") != OPERATION_ID or mapping.get("write_request_event_path") != "/event":
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "Direct Conversation rejection producer must be the ordinary single-Event submit path")
    if mapping.get("write_rejection_schema_ref") != REJECTION_SCHEMA_REF:
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "Direct Conversation rejection mapping must use the existing submit_response_body carrier")
    expected_owner = {
        "semantic_owner": "current_governance_station",
        "self_ingress_role": "authenticate_producer_and_forward_exact_bytes_without_profile_admission",
        "authority_forward_branch": "ak.peer.events.command.submit.v1#authority_forward",
        "authority_outcome_relay": "return_exact_authority_outcome_without_second_admission",
        "committed_replica_role": "verify_source_commit_and_materialize_without_profile_admission_or_resigning",
    }
    for field, expected in expected_owner.items():
        if mapping.get(field) != expected:
            lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, f"Direct Conversation single-authority mapping drift: {field}")
    if mapping.get("precedence") != list(REASONS):
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "Direct Conversation rejection precedence must be complete and deterministic")
    for marker in ("zero", "StreamCommit", "outbox", "durable"):
        if marker not in str(mapping.get("transaction_rule", "")):
            lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, f"Direct Conversation zero-write transaction rule is missing {marker!r}")
    for marker in ("reevaluated", "cached"):
        if marker not in str(mapping.get("retry_rule", "")):
            lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, f"Direct Conversation retry rule is missing {marker!r}")

    operation = _direct_conversation_admission_find(operation_registry.get("operations"), "operation", OPERATION_ID)
    if not isinstance(operation, dict) or operation.get("response_schema_ref") != "schemas/authority-commit-operations.schema.json#/$defs/self_submit_response_body":
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "ordinary self Event submit operation must retain its canonical response carrier")
    resolve_operation = _direct_conversation_admission_find(operation_registry.get("operations"), "operation", RESOLVE_OPERATION_ID)
    if not isinstance(resolve_operation, dict) or resolve_operation.get("response_schema_ref") != "schemas/direct-conversation-operations.schema.json#/$defs/direct_conversation_resolve_response_body":
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "member-count read-side suspension must use the existing resolver")

    rules = mapping.get("rules")
    if not isinstance(rules, list) or len(rules) != len(REASONS):
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "Direct Conversation admission mapping must contain exactly seven rules")
        rules = []
    rule_by_reason = {row.get("reason_code"): row for row in rules if isinstance(row, dict)}
    if set(rule_by_reason) != set(REASONS):
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "Direct Conversation admission rules must cover each activated reason exactly once")

    events = load_json(lint, EVENTS)
    event_kinds = {
        row.get("event_kind") for row in events.get("event_kinds", []) if isinstance(row, dict)
    } if isinstance(events, dict) else set()
    for reason in REASONS:
        rule = rule_by_reason.get(reason)
        if not isinstance(rule, dict):
            continue
        if rule.get("producer_path_id") != PATH_IDS[reason]:
            lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, f"{reason} must retain its unique producer_path_id")
        if rule.get("producer_role") != "current_governance_station":
            lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, f"{reason} must run only at current governance Station")
        if not isinstance(rule.get("stage"), str) or not rule.get("stage"):
            lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, f"{reason} must name an admission/evaluator stage")
        if not isinstance(rule.get("predicate"), str) or not rule.get("predicate"):
            lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, f"{reason} must carry a closed producer predicate")
        if not isinstance(rule.get("positive_case"), str) or not rule.get("positive_case"):
            lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, f"{reason} must name its positive fixture case")
        if set(rule.get("negative_cases", [])) != NEGATIVE_CASES[reason]:
            lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, f"{reason} must name every dedicated negative fixture case")
        for event_kind in rule.get("event_kinds", []):
            if event_kind != "*" and event_kind not in event_kinds:
                lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, f"{reason} names unknown Event kind {event_kind}")

    member_rule = rule_by_reason.get("direct_conversation_member_count_invalid", {})
    read_projection = member_rule.get("read_projection") if isinstance(member_rule, dict) else None
    if not isinstance(read_projection, dict) or read_projection.get("operation") != RESOLVE_OPERATION_ID or read_projection.get("state") != "suspended" or read_projection.get("blocker") != "member_count_invalid" or "no durable write" not in str(read_projection.get("rule", "")):
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "member_count_invalid must separate read-only suspended projection from write rejection")

    participant_rule = rule_by_reason.get("direct_conversation_participant_authority_denied", {})
    if participant_rule.get("authority_source_id") != "ak.authority.direct_conversation_participant.v1" or "never identifies" not in str(participant_rule.get("privacy_rule", "")):
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "participant denial must bind the registered evaluator and remain non-enumerating")
    if participant_rule.get("action_surface") != "event_mapped_only":
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "Event participant reason must exclude encrypted Signal product actions")

    authority = (load_json(lint, AUTHORITY) or {}).get("authority_source_registry", {})
    participant_source = _direct_conversation_admission_find(authority.get("sources") if isinstance(authority, dict) else None, "authority_source_id", "ak.authority.direct_conversation_participant.v1")
    if not isinstance(participant_source, dict) or participant_source.get("denial_reason_code") != "direct_conversation_participant_authority_denied" or participant_source.get("denial_privacy") != "collapse_all_failed_activation_checks_without_naming_the_failed_input":
        lint.fail(AUTHORITY, "participant authority projection must carry its closed non-enumerating denial mapping")

    errors = load_json(lint, DIRECT_CONVERSATION_ADMISSION_ERRORS)
    error_rows = errors.get("reason_codes", []) if isinstance(errors, dict) else []
    for reason in REASONS:
        row = _direct_conversation_admission_find(error_rows, "code", reason)
        if not isinstance(row, dict) or row.get("status") != "active" or "activation_condition" in row:
            lint.fail(DIRECT_CONVERSATION_ADMISSION_ERRORS, f"{reason} must be active only after its producer closure lands")

    schema = load_json(lint, DIRECT_CONVERSATION_ADMISSION_SCHEMA)
    submit_response_body = _defs(schema).get("submit_response_body")
    variants = submit_response_body.get("oneOf") if isinstance(submit_response_body, dict) else None
    rejection = next((row for row in variants or [] if row.get("properties", {}).get("status", {}).get("enum") == ["rejected", "retryable_unavailable"]), None)
    if not isinstance(rejection, dict) or rejection.get("required") != ["status", "reason_code"] or rejection.get("additionalProperties") is not False:
        lint.fail(DIRECT_CONVERSATION_ADMISSION_SCHEMA, "submit_response_body must retain the closed rejection carrier")
    resolver = load_json(lint, RESOLVER_SCHEMA)
    blockers = _defs(resolver).get("direct_conversation_send_blocker", {}).get("enum", [])
    if "member_count_invalid" not in blockers:
        lint.fail(RESOLVER_SCHEMA, "resolver blocker enum must carry member_count_invalid")

    fixture = load_json(lint, DIRECT_CONVERSATION_ADMISSION_FIXTURE)
    if not isinstance(fixture, dict) or fixture.get("write_operation_id") != OPERATION_ID or fixture.get("write_outcome_schema_ref") != REJECTION_SCHEMA_REF:
        lint.fail(DIRECT_CONVERSATION_ADMISSION_FIXTURE, "Direct Conversation fixture must bind the real write operation and carrier")
        fixture = {}
    fixture_rules = fixture.get("rules", []) if isinstance(fixture, dict) else []
    fixture_by_reason = {row.get("reason_code"): row for row in fixture_rules if isinstance(row, dict)}
    if set(fixture_by_reason) != set(REASONS):
        lint.fail(DIRECT_CONVERSATION_ADMISSION_FIXTURE, "Direct Conversation fixture must contain seven independent rule groups")
    for reason in REASONS:
        row = fixture_by_reason.get(reason)
        if not isinstance(row, dict) or row.get("producer_path_id") != PATH_IDS[reason]:
            lint.fail(DIRECT_CONVERSATION_ADMISSION_FIXTURE, f"{reason} fixture must bind its unique producer path")
            continue
        positive = row.get("positive")
        if not isinstance(positive, dict) or positive.get("case_id") != rule_by_reason.get(reason, {}).get("positive_case"):
            lint.fail(DIRECT_CONVERSATION_ADMISSION_FIXTURE, f"{reason} fixture must retain its dedicated positive case")
        negatives = row.get("negative")
        case_ids = {case.get("case_id") for case in negatives or [] if isinstance(case, dict)}
        if case_ids != NEGATIVE_CASES[reason]:
            lint.fail(DIRECT_CONVERSATION_ADMISSION_FIXTURE, f"{reason} fixture must retain every exact-reason negative case")
        for case in negatives or []:
            if not isinstance(case, dict) or case.get("expected_reason_code") != reason:
                lint.fail(DIRECT_CONVERSATION_ADMISSION_FIXTURE, f"{reason} negative cases must emit the exact reason")
    zero = fixture.get("all_rejections", {}) if isinstance(fixture, dict) else {}
    for field in ("stream_commit_count", "event_write_count", "projection_write_count", "outbox_write_count", "durable_effect_count"):
        if zero.get(field) != 0:
            lint.fail(DIRECT_CONVERSATION_ADMISSION_FIXTURE, f"all Direct Conversation rejections must keep {field}=0")
    _check_owned_agent_runtime_repair(lint, load_json(lint, RUNTIME_FIXTURE) or {})
    if fixture.get("precedence") != list(REASONS):
        lint.fail(DIRECT_CONVERSATION_ADMISSION_FIXTURE, "fixture precedence must match the canonical mapping")

    vectors = load_json(lint, DIRECT_CONVERSATION_ADMISSION_VECTORS)
    vector_rows = vectors.get("vectors", []) if isinstance(vectors, dict) else []
    for reason, vector_id in VECTOR_IDS.items():
        row = _direct_conversation_admission_find(vector_rows, "vector", vector_id)
        if not isinstance(row, dict) or row.get("status") != "active" or row.get("applies_to_fixtures") != [DIRECT_CONVERSATION_ADMISSION_FIXTURE.name]:
            lint.fail(DIRECT_CONVERSATION_ADMISSION_VECTORS, f"{reason} must have one active dedicated vector bound to the fixture")
    participant_vector = _direct_conversation_admission_find(vector_rows, "vector", VECTOR_IDS["direct_conversation_participant_authority_denied"])
    if not isinstance(participant_vector, dict) or "spec/v1/artifacts/fixtures/" + RUNTIME_FIXTURE.name not in participant_vector.get("source_refs", []):
        lint.fail(DIRECT_CONVERSATION_ADMISSION_VECTORS, "participant authority vector must retain the runtime endpoint repair fixture")

    for path, markers in {
        DIRECT_CONVERSATION_ADMISSION_PROSE: ("8.4 admission reason producer", "direct_conversation_third_party_member_forbidden", "全部保持零写入"),
        VECTOR_PROSE: ("ak.vector.direct_conversation.admission.", "逐项执行", "双重命中"),
        REALM_PROSE: ("这里必须区分三件事", "pair 外 invite/join", "pair 内 active-DM invite", "direct_conversation_third_party_member_forbidden", "direct_conversation_invite_forbidden"),
    }.items():
        source = read_text(path)
        for marker in markers:
            if marker not in source:
                lint.fail(path, f"Direct Conversation producer prose is missing {marker!r}")

    operations = load_json(lint, OPERATIONS)
    projected = operations.get("direct_conversation_admission_mappings") if isinstance(operations, dict) else None
    if projected != mapping:
        lint.fail(OPERATIONS, "generated operation registry must project the canonical admission mappings")
    if "check_direct_conversation_admission_producers(lint)" not in read_text(DIRECT_CONVERSATION_ADMISSION_RUNNER):
        lint.fail(DIRECT_CONVERSATION_ADMISSION_RUNNER, "runner must invoke the Direct Conversation admission producer gate")


def check_direct_conversation_signal_admission(lint: Lint) -> None:
    contract = load_json(lint, DIRECT_CONVERSATION_ADMISSION_CONTRACT)
    operation_registry = contract.get("operation_registry", {}) if isinstance(contract, dict) else {}
    mapping = operation_registry.get("direct_conversation_signal_admission_mappings", {})
    expected_actions = {"ak.call.signal.send", "ak.message.stream.send", "ak.receipt.broadcast", "ak.typing.broadcast"}
    expected_stages = [
        ("source_local_ingress", "sender_account_station", "read_only_verified_governance_projection_plus_current_sender_device", "self_problem_or_eligible_enqueue"),
        ("source_outbound_recheck", "sender_account_station", "read_only_refreshed_governance_projection_plus_current_sender_device", "send_or_drop"),
        ("destination_peer_ingress", "recipient_account_station", "read_only_verified_governance_projection", "opaque_per_item_relay_or_drop"),
        ("recipient_delivery", "recipient_account_station", "read_only_refreshed_governance_projection_plus_current_recipient_and_sender_gate", "authenticated_frame_or_no_frame"),
    ]
    if mapping.get("profile") != "ak.profile.direct_conversation_realm.v1" or mapping.get("operation") != "ak.self.signal.command.send.v1":
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "Signal admission must bind the Direct Conversation profile and self Signal operation")
    for field, expected in {
        "governance_writer": "current_governance_station_only",
        "governance_input": "verified_current_governance_station_committed_projection",
        "product_policy_owner": "recipient_after_decryption",
        "self_denial_carrier": "outcomes[i].reason_code#signal_class_denied",
        "peer_denial_carrier": "opaque_per_item_drop",
        "delivery_denial_carrier": "no_authenticated_data_frame",
        "unknown_or_stale_rule": "fail_closed_bounded_pending_within_signal_ttl_then_drop_without_governance_write",
    }.items():
        if mapping.get(field) != expected:
            lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, f"Signal admission boundary drift: {field}")
    if set(mapping.get("encrypted_product_actions", [])) != expected_actions:
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "Signal encrypted product action set must be complete")
    stages = mapping.get("freshness_stages", [])
    if [(x.get("stage"), x.get("owner"), x.get("state"), x.get("result")) for x in stages if isinstance(x, dict)] != expected_stages:
        lint.fail(DIRECT_CONVERSATION_ADMISSION_CONTRACT, "Signal four read-only freshness stages must be exact")

    authority = (load_json(lint, AUTHORITY) or {}).get("authority_source_registry", {})
    source = _direct_conversation_admission_find(authority.get("sources") if isinstance(authority, dict) else None, "authority_source_id", "ak.authority.direct_conversation_participant.v1") or {}
    actions_doc = load_json(lint, ACTIONS)
    action_rows = actions_doc.get("actions", []) if isinstance(actions_doc, dict) else []
    action_map = {row.get("action"): row.get("event_mapping_kind") for row in action_rows if isinstance(row, dict)}
    event_actions = set(source.get("event_action_allowlist", []))
    encrypted_actions = set(source.get("encrypted_signal_product_actions", []))
    if encrypted_actions != expected_actions or event_actions | encrypted_actions != set(source.get("action_allowlist", [])) or event_actions & encrypted_actions:
        lint.fail(AUTHORITY, "participant Event and encrypted Signal action partitions must cover the allowlist exactly")
    if any(action_map.get(action) == "non_event_surface" for action in event_actions) or any(action_map.get(action) != "non_event_surface" for action in encrypted_actions):
        lint.fail(ACTIONS, "participant action partitions must match capability action mapping kinds")
    if source.get("event_denial_operation_id") != OPERATION_ID or source.get("signal_product_evaluator") != "recipient_after_decryption_only":
        lint.fail(AUTHORITY, "participant denial and encrypted product owner must be separate")

    schema = load_json(lint, SIGNAL_SCHEMA)
    outer = set(schema.get("properties", {})) if isinstance(schema, dict) else set()
    if not set(mapping.get("outer_selectors", [])) or any(selector.split(".")[0] not in outer for selector in mapping.get("outer_selectors", [])):
        lint.fail(SIGNAL_SCHEMA, "Signal selectors must exist in outer envelope")
    if {"kind", "signal_kind", "target", "product_action"} & outer or schema.get("additionalProperties") is not False:
        lint.fail(SIGNAL_SCHEMA, "Signal exact product kind/target must remain encrypted and outer schema closed")
    errors = load_json(lint, DIRECT_CONVERSATION_ADMISSION_ERRORS)
    code = _direct_conversation_admission_find(errors.get("reason_codes") if isinstance(errors, dict) else None, "code", "signal_class_denied") or {}
    description = str(code.get("description", ""))
    if code.get("applies_to") != ["response_body"] or "problem_code" in code or "non-enumerating" not in description or "cannot inspect encrypted product kind" not in description:
        lint.fail(DIRECT_CONVERSATION_ADMISSION_ERRORS, "signal_class_denied must describe only outer-visible non-enumerating failure")

    fixture = load_json(lint, SIGNAL_FIXTURE)
    cases = {row.get("case_id"): row for row in fixture.get("cases", []) if isinstance(row, dict)} if isinstance(fixture, dict) else {}
    authority_cases = {row.get("case_id"): row for row in fixture.get("event_authority_role_cases", []) if isinstance(row, dict)}
    if fixture.get("event_semantic_owner") != "current_governance_station" or authority_cases.get("edge_forwards_without_profile_admission", {}).get("profile_admission_count") != 0 or authority_cases.get("authority_evaluates_once", {}).get("profile_admission_count") != 1 or authority_cases.get("replica_materializes_without_readmission", {}).get("profile_admission_count") != 0 or authority_cases.get("replica_materializes_without_readmission", {}).get("stream_commit_sign_count") != 0:
        lint.fail(SIGNAL_FIXTURE, "self edge and replica must not repeat current-governance admission")
    if fixture.get("operation") != mapping.get("operation") or set(fixture.get("encrypted_product_actions", [])) != expected_actions:
        lint.fail(SIGNAL_FIXTURE, "Signal fixture must bind the operation and all encrypted product actions")
    for product, prefix in (("ak.typing.broadcast", "typing"), ("ak.receipt.broadcast", "receipt"), ("ak.call.signal.send", "call")):
        positive = cases.get(f"{prefix}_outer_valid", {})
        negative = cases.get(f"{prefix}_participant_revoked", {})
        if positive.get("product_action") != product or positive.get("expected") != "eligible_for_recipient_decryption" or negative.get("product_action") != product or negative.get("expected_self_outcome") != dict(accepted=False, error_code="capability_denied", reason_code="signal_class_denied") or negative.get("expected_peer") != "opaque_per_item_drop" or negative.get("expected_delivery") != "no_authenticated_data_frame":
            lint.fail(SIGNAL_FIXTURE, f"{product} requires positive and outer participant-failure cases")
    if cases.get("ciphertext_kind_invisible", {}).get("station_may_infer_product_action") is not False:
        lint.fail(SIGNAL_FIXTURE, "encrypted product kind must be invisible to Station")
    for case_id in ("queued_sender_revoked", "peer_projection_stale", "sender_revoked_before_delivery", "no_second_governance_ledger"):
        if case_id not in cases:
            lint.fail(SIGNAL_FIXTURE, f"Signal freshness case missing: {case_id}")
    vectors = load_json(lint, DIRECT_CONVERSATION_ADMISSION_VECTORS)
    vector = _direct_conversation_admission_find(vectors.get("vectors") if isinstance(vectors, dict) else None, "vector", "ak.vector.direct_conversation.signal_admission.v1") or {}
    if vector.get("status") != "active" or vector.get("applies_to_fixtures") != [SIGNAL_FIXTURE.name]:
        lint.fail(DIRECT_CONVERSATION_ADMISSION_VECTORS, "Signal admission vector must bind its fixture")
    if "四个 Station 时间边界" not in read_text(SIGNAL_PROSE) or "recipient_after_decryption" not in str(mapping):
        lint.fail(SIGNAL_PROSE, "Signal freshness and product-policy prose must be present")
    projected = load_json(lint, OPERATIONS)
    if projected.get("direct_conversation_signal_admission_mappings") != mapping:
        lint.fail(OPERATIONS, "generated operation registry must project Signal admission mappings")
    if "check_direct_conversation_signal_admission(lint)" not in read_text(DIRECT_CONVERSATION_ADMISSION_RUNNER):
        lint.fail(DIRECT_CONVERSATION_ADMISSION_RUNNER, "runner must invoke Direct Conversation Signal admission gate")


# --- Consolidated from direct_conversation_structure.py ---
"""Execute the closed Chat/Topic wire vectors and pin participant boundaries."""


import jsonschema
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from .core import ARTIFACTS, Lint, load_contract_json as load_json


DIRECT_CONVERSATION_STRUCTURE_CONTRACT = ARTIFACTS / "registry/contract-registry.json"
PROFILE = ARTIFACTS / "profiles/conformance-profiles.json"
DIRECT_CONVERSATION_STRUCTURE_FIXTURE = ARTIFACTS / "fixtures/direct-conversation-structure-fixture.json"
STRUCTURAL_ACTIONS = {
    "ak.strand.create", "ak.strand.update", "ak.strand.archive", "ak.strand.restore",
    "ak.space.create", "ak.space.update",
    "ak.space.archive", "ak.space.restore", "ak.space.tombstone",
}


def check_direct_conversation_structure(lint: Lint, observations: list | None = None) -> None:
    contract = load_json(lint, DIRECT_CONVERSATION_STRUCTURE_CONTRACT)
    profile = load_json(lint, PROFILE)
    fixture = load_json(lint, DIRECT_CONVERSATION_STRUCTURE_FIXTURE)
    source = next(row for row in contract["authority_source_registry"]["sources"]
                  if row["authority_source_id"] == "ak.authority.direct_conversation_participant.v1")
    scope = source.get("structural_contract", {})
    expected = {
        "chat_update_paths": ["encrypted_metadata", "topic", "chat_rank"],
        "space_update_paths": ["rank", "encrypted_metadata"],
        "space_kinds": ["topic"],
        "topic_parent": "root_in_same_realm",
        "scope": "realm_default_only",
        "main_archive": "forbidden",
        "bootstrap": "no_structural_extension_before_stable_binding",
        "revocation": "current_contact_or_owned_agent_controller_gate_for_all_structural_actions",
        "topic": "strand_topic_whole_set_or_unset_with_required_expected_commit_id",
        "topic_current": "strand_current_only_no_board_position_or_relation",
        "chat_rank": "strand_chat_rank_whole_set_or_unset_with_required_expected_commit_id",
        "update_metadata": "whole_envelope_set_only_no_ciphertext_subpaths",
        "denial": "direct_conversation_participant_authority_denied",
    }
    for key, value in expected.items():
        if scope.get(key) != value:
            lint.fail(DIRECT_CONVERSATION_STRUCTURE_CONTRACT, f"DM structural boundary drift: {key}")
    if set(source.get("structural_actions", [])) != STRUCTURAL_ACTIONS:
        lint.fail(DIRECT_CONVERSATION_STRUCTURE_CONTRACT, "DM structure actions must be the exact closed nine-action set")
    for key in ("action_allowlist", "event_action_allowlist"):
        if not STRUCTURAL_ACTIONS <= set(source.get(key, [])):
            lint.fail(DIRECT_CONVERSATION_STRUCTURE_CONTRACT, f"DM structure actions missing from {key}")
    requirement = profile["profile_requirements"]["ak.profile.direct_conversation_realm.v1"]
    watch = {
        "action": "ak.strand.watch.set",
        "watcher": "watcher_from_envelope_actor_id",
        "target": "actual_chat_strand_in_same_direct_realm",
        "authority": "stable_participant_and_unique_binding_confirmation_only",
        "bootstrap": "forbidden",
        "others": "forbidden_including_the_other_stable_participant",
        "preimage": "existing_whole_value_cas",
        "default": "mentions_only_when_never_written",
        "disclosure": "existing_actor_private_watch_current_rules",
        "denial": "direct_conversation_participant_authority_denied",
    }
    if source.get("personal_watch_contract") != watch or requirement["participant_authority"].get("personal_watch_contract") != watch:
        lint.fail(DIRECT_CONVERSATION_STRUCTURE_CONTRACT, "DM personal watch must retain its exact self-only stable binding contract")
    for key in ("action_allowlist", "event_action_allowlist"):
        actions = set(source.get(key, []))
        if "ak.strand.watch.set" not in actions or "ak.strand.watch.set.others" in actions:
            lint.fail(DIRECT_CONVERSATION_STRUCTURE_CONTRACT, "DM watch requires the self action and forbids others")
    bootstrap = next(row for row in contract["authority_source_registry"]["sources"]
                     if row["authority_source_id"] == "ak.authority.direct_conversation_bootstrap_participant.v1")
    if any(action.startswith("ak.strand.watch.set") for action in bootstrap["action_allowlist"]):
        lint.fail(DIRECT_CONVERSATION_STRUCTURE_CONTRACT, "DM bootstrap cannot authorize watch")
    if requirement["participant_authority"].get("structural_contract") != scope:
        lint.fail(PROFILE, "DM profile must carry the exact canonical structure contract")
    if not STRUCTURAL_ACTIONS <= set(requirement["required_event_kinds"]):
        lint.fail(PROFILE, "DM profile must require every structural writer")
    if STRUCTURAL_ACTIONS & set(requirement["rejected_event_kinds"]):
        lint.fail(PROFILE, "DM structural kinds cannot remain unconditionally rejected")
    cases = fixture.get("cases", [])
    resources = []
    for path in (ARTIFACTS / "schemas").glob("*.json"):
        document = load_json(lint, path)
        resource = Resource.from_contents(document, default_specification=DRAFT202012)
        resources.append((path.as_uri(), resource))
        if "$id" in document:
            resources.append((document["$id"], resource))
    registry = Registry().with_resources(resources)
    if len(cases) < 20 or len({row.get("case_id") for row in cases}) != len(cases):
        lint.fail(DIRECT_CONVERSATION_STRUCTURE_FIXTURE, "structure fixture requires unique executed positive and negative cases")
    for case in cases:
        file_name, _, fragment = case["schema_ref"].partition("#")
        document = load_json(lint, ARTIFACTS / file_name)
        reference = document.get("$id", (ARTIFACTS / file_name).as_uri()) + ("#" + fragment if fragment else "")
        valid = jsonschema.Draft202012Validator({"$ref": reference}, registry=registry).is_valid(case["value"])
        if valid != case["expect_valid"]:
            lint.fail(DIRECT_CONVERSATION_STRUCTURE_FIXTURE, f"structure wire vector failed: {case['case_id']}")
        elif observations is not None:
            observations.append({"case_id": case["case_id"], "assertions": 1})


# --- Consolidated from governance_result_consumption_roles.py ---
"""Execute the role policy without pretending it verifies a wire artifact."""

from .core import ARTIFACTS, Lint, load_contract_json as load_json


def snapshot_decision(case: dict) -> str:
    """Evaluate policy facts, never a signature or a wire trust boolean."""
    if case.get("role") not in {"ordinary_client", "account_station", "independent_auditor"}:
        return "reject"
    if case.get("operation") not in {"head", "by_ref"}:
        return "reject"
    if not all(case.get(key) is True for key in (
        "known_tenure", "native_governance_verified", "context_ids_cut_and_continuity_valid",
    )):
        return "reject"
    if any(case.get(key) is not False for key in (
        "ordinary_method_history_required", "replaces_newer_current",
        "substitutes_current_head", "rewrites_original",
    )):
        return "reject"
    generation = case.get("snapshot_generation")
    current = case.get("current_generation")
    if type(generation) is not int or type(current) is not int or not 0 <= generation <= current:
        return "reject"
    if case.get("history_coverage_matches", True) is not True or case.get("selector_closure_complete", True) is not True:
        return "reject"
    if case["operation"] == "head":
        if generation != current:
            return "reject"
    elif case.get("exact_ref_matches") is not True or generation != case.get("basis_generation"):
        return "reject"
    if not all(case.get(key) is True for key in (
        "original_available", "all_original_components_disclosable", "target_stream_disclosable",
    )):
        return "unavailable"
    return "accept_current" if case["operation"] == "head" else "accept_historical"


def accepts_case(rules: dict, case: dict) -> bool:
    policy = rules.get("roles", {}).get(case.get("role"))
    if policy is None:
        return False
    return (
        case.get("source") == policy.get("input")
        and case.get("method_history_verifier") is policy.get("method_history_verifier")
        and case.get("live_did_discovery") is False
        and case.get("portable") is False
        and set(case.get("checks", [])) == set(policy.get("checks", []))
    )


def check_governance_result_consumption_roles(lint: Lint) -> None:
    path = ARTIFACTS / "registry/contract-registry.json"
    contract = load_json(lint, path)
    rules = contract["did_evidence_boundary_registry"].get("governance_result_consumption_contract", {})
    roles = rules.get("roles", {})
    client = roles.get("ordinary_client", {})
    if client.get("method_history_verifier") is not False or client.get("live_did_discovery") is not False:
        lint.fail(path, "ordinary governance result consumer must not verify method history or discover retained signers")
    required = {"full_account_and_station_binding", "original_closed_shapes_and_content_ids", "exact_realm_scope_selectors_and_coordinates", "independent_stream_continuity_and_no_rollback", "exact_snapshot_floor_and_same_cut", "producer_proof_self_consistency", "independent_mls_and_attachment_authentication"}
    if set(client.get("checks", [])) != required or client.get("portable") is not False:
        lint.fail(path, "ordinary result consumption must retain closed context, cuts and independent producer/MLS checks")
    for role in ("account_station", "independent_auditor"):
        policy = roles.get(role, {})
        if policy.get("method_history_verifier") is not True or set(policy.get("checks", [])) != {"genesis_and_continuous_handoff_chain", "historical_governance_signature_and_content_id", "nonce_audience_generation_and_freshness", "independent_stream_continuity", "selector_visibility_and_original_bytes"}:
            lint.fail(path, f"{role} must retain complete native governance verification")
    for name in ("network_from_retained_commit_signer", "boolean_only_success", "new_wire_carriers", "new_operations"):
        if rules.get(name) is not False:
            lint.fail(path, f"governance consumption cannot enable {name}")
    profile_path = ARTIFACTS / "profiles/conformance-profiles.json"
    profiles = load_json(lint, profile_path)["profile_requirements"]
    vector = "ak.vector.authority_commit_projection.result_consumption_roles.v1"
    for profile, role in (("full_client", "ordinary_client"), ("e2ee_client", "ordinary_client"), ("station", "account_station"), ("core_event_store", "account_station")):
        row = profiles[f"ak.profile.{profile}.v1"]
        if row.get("governance_result_consumption") != roles.get(role) or vector not in row.get("required_vectors", []):
            lint.fail(profile_path, f"{profile} must match canonical governance consumption responsibilities")
    fixture_path = ARTIFACTS / "fixtures/governance-result-consumption-roles-fixture.json"
    cases = load_json(lint, fixture_path)["cases"]
    required_names = {"legal_cross_station_original_self_result", "wrong_station", "boolean_only", "ordinary_forced_history", "retained_signer_discovery", "self_result_portability"}
    required_names.update("missing_" + check for check in required)
    for role in ("account_station", "independent_auditor"):
        required_names.update({role + "_complete_verification", role + "_missing_native_verifier"})
        required_names.update(role + "_missing_" + check for check in roles[role]["checks"])
    names = [case["name"] for case in cases]
    if len(names) != len(set(names)) or set(names) != required_names:
        lint.fail(fixture_path, "role policy cases must cover every mandatory check and forbidden source exactly once")
    for case in cases:
        actual = "accept" if accepts_case(rules, case) else "reject"
        if actual != case["expected"]:
            lint.fail(fixture_path, f"{case['name']}: expected {case['expected']}, got {actual}")
    check_own_membership(lint, path, rules, fixture_path)
    check_snapshot_consumption(lint, path, rules, fixture_path)


def check_snapshot_consumption(lint: Lint, path, rules: dict, fixture_path) -> None:
    expected = {
        "current_head_generation": "fresh_current_authority_generation",
        "historical_by_ref_generation": "exact_basis_generation_in_fresh_current_chain",
        "native_governance_verification_roles": ["account_station", "independent_auditor"],
        "ordinary_client_contract": "authenticated_bound_own_station_original_with_exact_context_and_independent_producer_mls_checks",
        "current_disclosure_recheck": "every_covered_row_head_floor_and_exact_dependency",
        "unrelated_scope_revocation": "uncovered_unrelated_scope_does_not_invalidate_basis",
        "missing_basis_at_consumption": "isolate_stream_and_advance_aggregate_cursor",
        "historical_may_replace_newer_current": False,
        "current_head_may_replace_exact_basis": False,
        "partial_snapshot_rewrite": False,
        "capacity_contract": "scalability_constraints_section_4_1_complete_inline_maximal_disclosure_admission_budget",
    }
    if rules.get("snapshot_consumption") != expected:
        lint.fail(path, "Snapshot role, tenure, exact-original, disclosure and capacity policy drift")
    cases = load_json(lint, fixture_path).get("snapshot_cases", [])
    required_names = {
        "required_dependency_revoked", "history_coverage_account_or_anchor_mismatch", "missing_selector_dependency",
        "historical_after_handoff", "current_head", "old_tenure_as_head", "future_tenure",
        "unknown_historical_tenure", "wrong_signer_or_signing_time_key",
        "auditor_historical_after_handoff", "auditor_missing_native_verification",
        "ordinary_client_forced_method_history", "exact_ref_mismatch", "basis_generation_mismatch",
        "wrong_account_session_or_mixed_cut", "unrelated_scope_revoked_target_still_readable",
        "target_scope_revoked", "original_missing_or_expired", "head_substituted_for_exact_basis",
        "unauthorized_components_trimmed", "historical_replaces_newer_current",
        "current_rows_advanced_original_still_disclosable", "new_visible_stream_does_not_change_exact_original",
    }
    names = [case.get("name") for case in cases]
    if len(names) != len(set(names)) or set(names) != required_names:
        lint.fail(fixture_path, "Snapshot policy cases must cover all role, tenure and whole-original boundaries")
    for case in cases:
        actual = snapshot_decision(case.get("input", {}))
        if actual != case.get("expected"):
            lint.fail(fixture_path, f"{case.get('name')}: expected {case.get('expected')}, got {actual}")
    schema_path = ARTIFACTS / "schemas/realm-state-snapshot.schema.json"
    description = load_json(lint, schema_path)["properties"]["governance_generation"]["description"]
    for phrase in ("Current /head", "Exact historical by-ref", "ordinary clients"):
        if phrase.lower() not in description.lower():
            lint.fail(schema_path, f"Snapshot generation description must distinguish {phrase}")

def own_membership_decision(case: dict) -> str:
    if case["source"] == "admin" or case["action"] not in {"knock", "leave"}:
        return "ordinary"
    if case["source"] != "own" or case["governing_result"] == "fork":
        return "reject"
    if case["governing_result"] == "unknown_expired":
        return "refresh_evidence"
    if case["governing_result"] not in {"verified", "verified_historical"} or not case["original_key"]:
        return "unavailable"
    if case["action"] == "knock":
        return "confirm"
    return {"none": "confirm", "other": "confirm", "own_join": "install",
            "own_terminal": "verify_installed", "own_pending": "close_pending"}.get(case["local_interval"], "unavailable")


def check_own_membership(lint: Lint, path, rules: dict, fixture_path) -> None:
    policy = {"realm_purpose": "collaboration", "source": "original_authenticated_human_device_forward",
              "membership_values": ["knock", "leave"], "anchored_own_leave": "install_terminal_and_invalidate_before_return",
              "pending_own_leave": "authenticated_terminal_custody_before_confirmation",
              "outcome": "exact_original_commit_only", "advances_stream": False, "grants_historical_key_lookup": False}
    if rules.get("own_membership_submit_confirmation") != policy:
        lint.fail(path, "own membership confirmation must stay bound to the original actor, scope and result")
    cases = load_json(lint, fixture_path).get("own_membership_cases", [])
    required = {"knock_no_replica", "knock_other_member", "withdraw_no_replica", "anchored_own_leave",
                "terminal_already_installed", "pending_own_join", "unknown_basis", "other_target", "wrong_device",
                "position_conflict", "historical_key_absent", "expired_new_attempt", "lost_reply_after_handoff",
                "no_governing_result", "admin_leave", "join_requires_bootstrap"}
    if len(cases) != len(required) or {case["name"] for case in cases} != required:
        lint.fail(fixture_path, "missing or duplicated own membership confirmation cases")
    for case in cases:
        if own_membership_decision(case) != case["expected"]:
            lint.fail(fixture_path, f"{case['name']}: incorrect membership result")

    items = load_json(lint, fixture_path).get("terminal_custody_cases", [])
    expected_names = {"before_opening", "pending_opening", "first_response_lost", "other_member_interval",
                      "anchored_own_interval", "only_self_ack", "wrong_original", "fork", "missing_fact",
                      "late_opening", "new_opening", "covered_by_other_after_custody"}
    if len(items) != len(expected_names) or {item["name"] for item in items} != expected_names:
        lint.fail(fixture_path, "incomplete terminal custody cases")
    for item in items:
        if item["input"] == "opening":
            result = "reject_old_opening" if item["position"] <= item["terminal_position"] else "normal_opening"
        elif item["input"] != "authenticated_full" or item["proof"] != "bound":
            result = "reject"
        elif item["interval"] == "normal":
            result = "install_continuously"
        elif item["held"]:
            result = "duplicate_private"
        else:
            result = "store_private"
        if result != item["expected"]:
            lint.fail(fixture_path, f"{item['name']}: incorrect peer terminal custody decision")


# --- Consolidated from grant_reaction.py ---
"""Executable grant-lineage and active Reaction state conformance."""


from tools.checks.snapshot_pages import manifest_of, validate_checkpoint
import copy
import json

from tools.generators.generate_reaction_current_fixture import (
    ACTOR, ANCHOR, OTHER, REALM, STREAM, TARGET, VECTOR as REACTION_VECTOR, apply, build_fixture as build_reaction_fixture, event, jcs, revision,
    sign_snapshot, typed_id,
)
from tools.generators.lib.grant_lineage import run_case as run_grant_case
from tools.generators.regenerate_detached_object_signature_kat import KEY_A_SEED, OLD_VM, make_signature
from .core import ARTIFACTS, Lint, load_contract_json, load_contract_json as load_json

GRANT_FIXTURE = ARTIFACTS / "fixtures/grant-lineage-lifetime-fixture.json"
REACTION_FIXTURE = ARTIFACTS / "fixtures/reaction-authority-order-fixture.json"
PROJECTION = {"kind": "set", "value_projection": {"kind": "object", "members": [
    {"name": "entries", "derivation": "reaction_effective_entries"}]}}


def verified_row(row, keys):
    """Cryptographic checks complement the caller's native authority gates."""
    event, commit = row["event"], row["commit"]
    verify_producer(event, keys["producer_public_key_b64u"])
    verify_detached(commit, "signature", keys["governance_public_key_b64u"], "ak.stream_commit_signature.v1")
    core = {key: value for key, value in commit.items() if key not in {"commit_id", "signature"}}
    if typed_id("stream_commit", core) != commit["commit_id"]:
        raise ValueError("Commit content identity")
    if event["scope_ref"] != STREAM:
        raise ValueError("scope_ref_mismatch")
    if (commit["event_id"] != event["event_id"] or commit["stream_ref"] != STREAM
            or event["scope_ref"]["realm_id"] != REALM
            or commit["stream_ref"]["realm_id"] != REALM or event["payload"]["target_ref"] != TARGET
            or event["kind"] not in {"ak.reaction.add", "ak.reaction.remove"}):
        raise ValueError("exact source and target")


class ReactionReference:
    """Station-side ordered current; this is not a client history reducer."""

    def __init__(self, keys, *, complete=True):
        self.keys = keys
        self.complete = complete
        self.checkpoint, self.head = 0, ANCHOR
        self.entries, self.current_revision, self.pending = [], None, {}
        self.known = {0: ANCHOR}

    def receive(self, row):
        verified_row(row, self.keys)
        commit = row["commit"]
        position = commit["stream_position"]
        if position in self.known and self.known[position] != commit["commit_id"]:
            raise ValueError("known position equivocation")
        if position <= self.checkpoint:
            return "ignore"
        if not self.complete:
            raise ValueError("partial baseline")
        if position > self.checkpoint + 1:
            if position in self.pending and self.pending[position] != row:
                raise ValueError("buffered equivocation")
            self.pending[position] = copy.deepcopy(row)
            return "buffer"
        self._next(row)
        while self.checkpoint + 1 in self.pending:
            self._next(self.pending.pop(self.checkpoint + 1))
        return "accept"

    def _next(self, row):
        commit = row["commit"]
        if commit["stream_position"] != self.checkpoint + 1 or commit["previous_commit_id"] != self.head:
            raise ValueError("stream continuity")
        self.entries = apply(self.entries, row)
        self.current_revision = revision(commit)
        self.checkpoint, self.head = commit["stream_position"], commit["commit_id"]
        self.known[self.checkpoint] = self.head

    def historical_read(self, row, readable_floor):
        verified_row(row, self.keys)
        if row["commit"]["stream_position"] < readable_floor:
            raise ValueError("history floor")
        return copy.deepcopy(row)

    def install(self, snapshot):
        validate_checkpoint(snapshot, lambda ptr: schema_validator(ARTIFACTS / "schemas/realm-state-snapshot.schema.json", ptr))
        verify_detached(manifest_of(snapshot), "signature", self.keys["governance_public_key_b64u"], "ak.realm_snapshot_signature.v1")
        unsigned = {key: value for key, value in manifest_of(snapshot).items() if key not in {"snapshot_id", "signature"}}
        if typed_id("realm_snapshot", unsigned) != snapshot["snapshot_id"]:
            raise ValueError("Snapshot content identity")
        if snapshot["realm_id"] != REALM:
            raise ValueError("complete scoped baseline required")
        heads = [head for head in snapshot["visible_stream_heads"] if head["stream_ref"] == STREAM]
        rows = [row for row in snapshot["current_state_entries"]
                if row["selector"] == {"kind": "message_reactions", "target_ref": TARGET}]
        if len(heads) != 1 or len(rows) != 1:
            raise ValueError("complete exact target current")
        head, current = heads[0], rows[0]
        if head["stream_position"] < self.checkpoint:
            raise ValueError("checkpoint rollback")
        if head["stream_position"] == self.checkpoint and head["commit_id"] != self.head:
            raise ValueError("checkpoint equivocation")
        if current["revision"]["stream_position"] > head["stream_position"]:
            raise ValueError("row source bounds")
        entries = current["value"]["entries"]
        if set(current["value"]) != {"entries"}:
            raise ValueError("closed active value")
        seen, order = set(), []
        for entry in entries:
            if set(entry) != {"actor_id", "key", "source"}:
                raise ValueError("closed active entry")
            key = (jcs(entry["actor_id"]), entry["key"].encode("utf-8"))
            source = entry["source"]
            if key in seen or source["stream_ref"] != STREAM or source["stream_position"] > current["revision"]["stream_position"]:
                raise ValueError("unique actor/key and qualified source")
            seen.add(key)
            order.append(key)
        if order != sorted(order):
            raise ValueError("canonical entry order")
        if self.current_revision is not None:
            prior, incoming = self.current_revision, current["revision"]
            if incoming["stream_position"] < prior["stream_position"]:
                raise ValueError("current revision rollback")
            if ((incoming["stream_position"] == prior["stream_position"])
                    != (incoming["commit_id"] == prior["commit_id"])):
                raise ValueError("current revision equivocation")
            if incoming == prior and self.entries != entries:
                raise ValueError("same revision different value")
        self.entries = copy.deepcopy(entries)
        self.current_revision = copy.deepcopy(current["revision"])
        self.checkpoint, self.head = head["stream_position"], head["commit_id"]
        self.known[self.checkpoint] = self.head
        self.complete, self.pending = True, {}


def run_reaction_case(fixture, name):
    rows = copy.deepcopy(fixture["original_rows"])
    keys = fixture["test_keys"]
    model = ReactionReference(keys)
    snapshot = copy.deepcopy(fixture["checkpoints"][-1])
    try:
        if name == "resigned_reaction_wrong_target_realm":
            try:
                return model.receive(fixture["wrong_target_realm"])
            except ValueError as error:
                return str(error)
        if name == "complete_ordered_tail":
            for row in rows:
                model.receive(row)
            return "accept" if model.entries == [] and model.checkpoint == 6 else "reject"
        if name == "remove_keeps_empty_row":
            model.install(snapshot)
            return "accept" if not model.entries and model.current_revision == revision(rows[-1]["commit"]) else "reject"
        if name == "snapshot_then_tail":
            model.install(fixture["checkpoints"][3])
            for row in rows[4:]:
                model.receive(row)
            return "accept" if not model.entries else "reject"
        if name == "old_add_after_empty_cut":
            model.install(snapshot)
            return model.receive(rows[3])
        if name == "gap_before_remove":
            model.install(fixture["checkpoints"][3])
            outcome = model.receive(rows[5])
            if model.checkpoint != 4 or len(model.entries) != 2:
                return "reject"
            model.receive(rows[4])
            return outcome if model.checkpoint == 6 and not model.entries else "reject"
        if name == "same_position_equivocation":
            model.install(snapshot)
            core = {key: value for key, value in rows[-1]["commit"].items() if key not in {"commit_id", "signature"}}
            core["committed_at"] = "2026-11-14T00:00:01.000Z"
            commit = {"commit_id": typed_id("stream_commit", core), **core}
            commit["signature"], _ = make_signature("ak.stream_commit_signature.v1", commit, OLD_VM, KEY_A_SEED)
            return model.receive({"event": rows[-1]["event"], "commit": commit})
        if name == "producer_signature_tampered":
            rows[0]["event"]["payload"]["key"] = "wrong"
            return model.receive(rows[0])
        if name == "commit_signature_tampered":
            rows[0]["commit"]["committed_at"] = "2026-11-14T00:00:01.000Z"
            return model.receive(rows[0])
        if name == "snapshot_value_tampered":
            snapshot["current_state_entries"][0]["value"]["entries"] = fixture["checkpoints"][0]["current_state_entries"][0]["value"]["entries"]
            model.install(snapshot)
        elif name in {"duplicate_actor_key", "source_from_other_stream", "source_after_row_revision"}:
            snapshot = copy.deepcopy(fixture["checkpoints"][3])
            entries = snapshot["current_state_entries"][0]["value"]["entries"]
            if name == "duplicate_actor_key":
                entries[1]["actor_id"] = copy.deepcopy(entries[0]["actor_id"])
            elif name == "source_from_other_stream":
                entries[0]["source"]["stream_ref"]["realm_id"] = typed_id("realm", {"fixture": "wrong"})
            else:
                entries[0]["source"]["stream_position"] = 99
            model.install(sign_snapshot(snapshot))
        elif name == "partial_snapshot_not_installed":
            snapshot["current_state_entries"] = []
            model.install(sign_snapshot(snapshot))
        elif name == "history_scan_read_only":
            model.install(snapshot)
            before = copy.deepcopy(model.__dict__)
            model.historical_read(rows[3], 4)
            return "accept" if model.__dict__ == before else "reject"
        elif name == "same_principal_other_station":
            model.install(fixture["checkpoints"][3])
            return "accept" if len(model.entries) == 2 else "reject"
        elif name == "no_tombstone_or_payload_in_current":
            for current in fixture["checkpoints"]:
                model.install(current)
            return "accept" if model.entries == [] else "reject"
        elif name in {"floor_does_not_require_old_event", "nested_source_is_not_read_permission"}:
            model.install(fixture["checkpoints"][3])
            sources = [entry["source"]["stream_position"] for entry in model.entries]
            return "accept" if min(sources) < 4 and all(set(entry) == {"actor_id", "key", "source"} for entry in model.entries) else "reject"
        elif name == "exact_self_remove_across_window_and_epoch_keeps_other_entries":
            model.install(snapshot)
            exact_rows = copy.deepcopy(fixture["exact_removal_rows"])
            for r in exact_rows[:4]:
                model.receive(r)
            remaining_pairs = [(entry["actor_id"], entry["key"]) for entry in model.entries]
            expected_pairs = [
                (OTHER, exact_rows[2]["event"]["payload"]["key"]),
                (ACTOR, exact_rows[1]["event"]["payload"]["key"]),
            ]
            return "accept" if (
                remaining_pairs == expected_pairs
                and model.current_revision == revision(exact_rows[3]["commit"])
            ) else "reject"
        elif name == "exact_self_remove_wrong_station_or_other_author_source_stale":
            exact_rows = copy.deepcopy(fixture["exact_removal_rows"])
            entries = []
            for r in exact_rows[:3]:
                entries = apply(entries, r)
            # ACTOR attempts exact self-remove (no reaction_actor_id) referencing OTHER's source EventId -> failed_precondition, zero writes.
            bad_ev = event(
                ACTOR,
                "remove",
                99,
                key=exact_rows[2]["event"]["payload"]["key"],
                extra_payload={"expected_reaction_event_id": exact_rows[2]["event"]["event_id"]},
            )
            before = copy.deepcopy(entries)
            try:
                apply(entries, {"event": bad_ev}, capabilities={"ak.reaction.remove"})
            except ValueError as err:
                return str(err) if entries == before else "reject"
            return "reject"
        elif name == "exact_self_remove_concurrent_readd_stale":
            exact_rows = copy.deepcopy(fixture["exact_removal_rows"])
            entries = []
            for r in exact_rows[:3]:
                entries = apply(entries, r)
            # Concurrent re-add replaces ACTOR's tag_hour_0 source EventId before stale exact self-remove arrives.
            readd_ev = event(ACTOR, "add", 50, key=exact_rows[0]["event"]["payload"]["key"])
            readd_core = {
                "stream_ref": STREAM,
                "stream_position": 50,
                "previous_commit_id": exact_rows[2]["commit"]["commit_id"],
                "event_id": readd_ev["event_id"],
                "governance_generation": "0",
                "authority_ref": exact_rows[0]["commit"]["authority_ref"],
                "committed_at": readd_ev["created_at"],
            }
            readd_commit = {"commit_id": typed_id("stream_commit", readd_core), **readd_core}
            entries = apply(entries, {"event": readd_ev, "commit": readd_commit})
            before = copy.deepcopy(entries)
            try:
                apply(entries, exact_rows[3], capabilities={"ak.reaction.remove"})
            except ValueError as err:
                return str(err) if entries == before else "reject"
            return "reject"
        elif name == "explicit_reaction_actor_id_even_self_requires_remove_others":
            exact_rows = copy.deepcopy(fixture["exact_removal_rows"])
            entries = apply([], exact_rows[0])
            explicit_self_ev = event(
                ACTOR,
                "remove",
                60,
                key=exact_rows[0]["event"]["payload"]["key"],
                extra_payload={
                    "reaction_actor_id": ACTOR,
                    "expected_reaction_event_id": exact_rows[0]["event"]["event_id"],
                },
            )
            before = copy.deepcopy(entries)
            try:
                apply(
                    entries,
                    {"event": explicit_self_ev},
                    capabilities={"ak.reaction.remove"},
                )
            except ValueError as err:
                return str(err) if entries == before else "reject"
            return "reject"
        elif name == "exact_moderation_remove_deletes_only_targeted_entry":
            model.install(snapshot)
            exact_rows = copy.deepcopy(fixture["exact_removal_rows"])
            for r in exact_rows:
                model.receive(r)
            return "accept" if (
                len(model.entries) == 1
                and model.entries[0]["actor_id"] == ACTOR
                and model.entries[0]["key"] == exact_rows[1]["event"]["payload"]["key"]
                and model.current_revision == revision(exact_rows[-1]["commit"])
            ) else "reject"
        else:
            raise ValueError("unknown reference case")
    except Exception as exc:
        from cryptography.exceptions import InvalidSignature
        from jsonschema.exceptions import ValidationError
        if isinstance(exc, (ValueError, KeyError, TypeError, InvalidSignature, ValidationError)):
            return "reject"
        raise
    return "reject"


def check_grant_reaction(lint: Lint):
    try:
        grant = load_json(lint, GRANT_FIXTURE)
        for case in grant["cases"]:
            actual = run_grant_case(case, grant["path_basis"])
            if actual != case["expected"]:
                lint.fail(GRANT_FIXTURE, f"{case['name']}: expected {case['expected']}, got {actual}")
        fixture = load_json(lint, REACTION_FIXTURE)
        if fixture != build_reaction_fixture():
            raise ValueError("Reaction fixture differs from deterministic crypto output")
        for row in fixture["original_rows"] + fixture["exact_removal_rows"]:
            schema_validator(ARTIFACTS / "schemas/event-envelope.schema.json", "").validate(row["event"])
            payload_def = (
                "#/$defs/reaction_remove_payload"
                if row["event"]["kind"] == "ak.reaction.remove"
                else "#/$defs/reaction_payload"
            )
            schema_validator(ARTIFACTS / "schemas/event-payload.schema.json", payload_def).validate(row["event"]["payload"])
            schema_validator(ARTIFACTS / "schemas/stream-commit.schema.json", "").validate(row["commit"])
            verified_row(row, fixture["test_keys"])
        for snapshot in fixture["checkpoints"] + fixture["exact_removal_checkpoints"]:
            validate_checkpoint(snapshot, lambda ptr: schema_validator(ARTIFACTS / "schemas/realm-state-snapshot.schema.json", ptr))
            ReactionReference(fixture["test_keys"]).install(snapshot)
        for case in fixture["cases"]:
            actual = run_reaction_case(fixture, case["name"])
            if actual != case["expected"]:
                lint.fail(REACTION_FIXTURE, f"{case['name']}: expected {case['expected']}, got {actual}")
        contract = load_contract_json(lint, ARTIFACTS / "registry/contract-registry.json")
        writers = []
        for event in contract["event_kind_registry"]["event_kinds"]:
            for write in event.get("state_writes", []):
                if write["state_family"] == "message_reactions":
                    writers.append(event["event_kind"])
                    if write["state_projection"] != PROJECTION:
                        raise ValueError("Reaction writer is not the registered complete active receiver derivation")
        if sorted(writers) != ["ak.reaction.add", "ak.reaction.remove"]:
            raise ValueError("Reaction writer set")
        if fixture["covers_vectors"] != [REACTION_VECTOR]:
            raise ValueError("Reaction vector owner")
    except Exception as exc:
        lint.fail(REACTION_FIXTURE, f"grant/Reaction conformance: {getattr(exc, 'message', str(exc))}")


# --- Consolidated from ice_credentials.py ---
"""Executable ICE issuance KAT and closed-request lifecycle checks."""


import base64
import hashlib
import hmac
from datetime import datetime, timezone

from .core import ARTIFACTS, SPEC_ROOT, Lint, canonical_json, load_contract_json as load_json, read_text, schema_validator

ICE_CREDENTIALS_FIXTURE = ARTIFACTS / "fixtures/ice-credential-lifecycle-fixture.json"
ICE_CREDENTIALS_SCHEMA = ARTIFACTS / "schemas/media-operations.schema.json"
ICE_CREDENTIALS_PROSE = SPEC_ROOT / "zh/crypto-media/webrtc-signaling.md"
FIELDS = {"scope_ref", "call_id", "actor_id", "endpoint", "ice_transport_kind"}
PHASES = {"first", "refresh", "parallel", "ice_restart_requested", "cold_recovery", "expired_recovery", "new_device", "new_account", "new_station", "new_call", "new_realm", "new_issuer"}
TRANSITIONS = {
    "new_configuration": ["allocate_with_new_username", "ice_restart_requested", "select_new_pair", "migrate_rtp", "delete_old_allocation_with_old_auth_refresh_lifetime_zero"],
    "stale_nonce": ["retry_turn_request_with_challenge_nonce"],
    "old_path_expired": ["do_not_extend_expiry", "recover_or_graceful_hangup"],
    "identity_or_membership_revoked": ["deny_configuration", "deny_media"],
    "call_participation_revoked": ["deny_media_refresh", "deny_final_media_delivery", "do_not_treat_turn_bearer_as_authority"],
    "secret_rotation": ["sign_new_with_current_secret", "verify_old_until_original_expiry", "do_not_extend_expiry"],
}


def derive(request, service_id, bucket, nonce_hex, secret_hex):
    nonce = bytes.fromhex(nonce_hex)
    if len(nonce) < 16:
        raise ValueError("issuance nonce must have at least 128 bits")
    context = {key: request[key] for key in FIELDS - {"ice_transport_kind"}}
    bucket_at = datetime.fromtimestamp(bucket, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    context.update(media_service_id=service_id, ice_bucket=bucket_at, nonce=nonce_hex)
    tag = hmac.new(bytes.fromhex(secret_hex), canonical_json(context).encode(), hashlib.sha256).digest()[:16]
    return "ak_pseudonym_call_" + base64.urlsafe_b64encode(tag).rstrip(b"=").decode()


def check_ice_credentials(lint: Lint) -> None:
    data = load_json(lint, ICE_CREDENTIALS_FIXTURE)
    schema = load_json(lint, ICE_CREDENTIALS_SCHEMA)
    if not isinstance(data, dict) or not isinstance(schema, dict):
        return
    try:
        body = schema["$defs"]["media_ice_configuration_request_body"]
        if set(body["properties"]) != FIELDS or set(body["required"]) != FIELDS or body["additionalProperties"] is not False:
            raise ValueError("ICE request must remain the closed five-field body")
        validator = schema_validator(ICE_CREDENTIALS_SCHEMA, "#/$defs/media_ice_configuration_request_body")
        cases = data["issuances"]
        if {case["name"] for case in cases} != PHASES or len(cases) != len(PHASES):
            raise ValueError("issuance phases are incomplete or duplicated")
        seen_nonces, seen_tags = set(), set()
        for case in cases:
            if list(validator.iter_errors(case["request_body"])):
                raise ValueError("issuance request violates the closed schema: " + case["name"])
            nonce = case["test_nonce_hex"]
            if nonce in seen_nonces:
                raise ValueError("issuances reuse a nonce")
            seen_nonces.add(nonce)
            issued = case["issued_at_unix"]
            bucket = issued // 300 * 300
            tag = derive(case["request_body"], case["media_service_id"], bucket, nonce, data["test_pseudonym_secret_hex"])
            username = str(issued + case["ttl_ms"] // 1000) + ":" + tag
            credential = base64.b64encode(hmac.new(bytes.fromhex(data["test_turn_secret_hex"]), username.encode(), hashlib.sha256).digest()).decode()
            if tag in seen_tags or case["expected_username"] != username or case["expected_credential"] != credential:
                raise ValueError("fresh issuance or HMAC KAT mismatch: " + case["name"])
            seen_tags.add(tag)
        probes = data["request_cases"]
        if {case["name"] for case in probes} != {"closed", "pseudonym_echo", "username_echo", "credential_echo", "participant_echo", "recovery_ticket", "bare_actor"} or len(probes) != 7:
            raise ValueError("closed request probes are incomplete or duplicated")
        for case in probes:
            valid = not list(validator.iter_errors(case["request_body"]))
            if valid != case["valid"]:
                raise ValueError("closed request probe mismatch: " + case["name"])
        transitions = {case["name"]: case["actions"] for case in data["transitions"]}
        if transitions != TRANSITIONS or len(data["transitions"]) != len(TRANSITIONS):
            raise ValueError("allocation/authorization lifecycle drift")
    except (KeyError, TypeError, ValueError) as exc:
        lint.fail(ICE_CREDENTIALS_FIXTURE, str(exc))
    prose = read_text(ICE_CREDENTIALS_PROSE)
    for forbidden in ("Refresh 请求 MUST 与原 ICE config 请求一致地携带", "同一 active call leg MAY 复用 pseudonym", "然后再 `CREATE-PERMISSION` 释放"):
        if forbidden in prose:
            lint.fail(ICE_CREDENTIALS_PROSE, "retired pseudonym echo/reuse or allocation deletion rule")
    for required in ("每次 ICE config 签发", "至少 128 bit CSPRNG fresh nonce", "Refresh(LIFETIME=0)", "438 Stale Nonce", "不建立或恢复 accepted leg", "ice-credential-lifecycle-fixture.json"):
        if required not in prose:
            lint.fail(ICE_CREDENTIALS_PROSE, "missing ICE lifecycle rule: " + required)


# --- Consolidated from peer_event_submit.py ---
"""Close peer Event-submit semantic branches and their aggregate carriers."""


from pathlib import Path
from typing import Any

from .core import ARTIFACTS, SPEC_ROOT, Lint, load_contract_json as load_json, read_text


PEER_EVENT_SUBMIT_SCHEMA = ARTIFACTS / "schemas" / "authority-commit-operations.schema.json"
DTO_SCHEMA = ARTIFACTS / "schemas" / "service-operation-dtos.schema.json"
PEER_EVENT_SUBMIT_CONTRACT = ARTIFACTS / "registry" / "contract-registry.json"
PEER_EVENT_SUBMIT_ERRORS = ARTIFACTS / "registry" / "error-code-registry.json"
ERROR_MAPPING = ARTIFACTS / "registry" / "operations-error-mapping.json"
PROFILES = ARTIFACTS / "profiles" / "conformance-profiles.json"
PEER_EVENT_SUBMIT_VECTORS = ARTIFACTS / "registry" / "vector-registry.json"
PEER_EVENT_SUBMIT_FIXTURE = ARTIFACTS / "fixtures" / "peer-event-submit-semantic-union-fixture.json"
OPENAPI = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
PEER_EVENT_SUBMIT_RUNNER = Path(__file__).with_name("runner.py")
PRODUCER_EVIDENCE_VECTOR = "ak.vector.federation.authority_forward_producer_device_evidence.v1"
LIVE_DEVICE_SOURCE_CONTRACT = {'evidence_schema_ref': 'schemas/account-device-signer-evidence.schema.json#/$defs/forward_account_device_signer_evidence', 'eligible_producer_sources': ['human_device'], 'role_resolution': 'accepted_regular_pcr_and_original_authorization_provenance', 'human_source': 'accepted_regular_or_accepted_device_authorization_in_original_human_pcr', 'origin_cut': 'same_locked_pcr_current_and_original_authorization_cut', 'origin_event_verification': 'actual_complete_producer_event_and_device_signature', 'event_binding': ['event_id', 'verification_method', 'destination_service_id', 'forward_body_digest', 'authorization_ref', 'revision', 'governance_generation', 'accepted_at'], 'source_accepted_time': 'original_authorization_commit.committed_at', 'unsigned_projection': 'complete_wrapper_remove_only_proof', 'governor_business_gate': 'independent_current_membership_capability_policy_approval_quota_and_domain_revision', 'missing_or_conflicting_source': 'reject_zero_writes_without_human_service_or_current_key_fallback', 'exact_accepted_retry': 'original_outcome_before_source_freshness', 'new_attempt': 'fresh_source_persist_before_send', 'lost_response': 'byte_identical_complete_body_only', 'private_original': 'accepted_at_audit_only', 'member_delivery': 'existing_full_disclosure_minimal_historical_fact_only', 'directory_or_current_query_expanded': False, 'new_wire_role_session_pcr_read_or_authority_token': False}

PRODUCER_DEVICE_CODES = (
    "device_unauthorized",
    "device_revoked",
    "device_generation_fenced",
)

PROSE_MARKERS = {
    SPEC_ROOT / "zh" / "sync" / "service-http-binding.md": (
        "`authority_forward`",
        "`committed_replication`",
        "`registered_atomic_unit`",
        "不得重做首次 admission",
        "`replication_outcomes[]`",
        "`producer_device_evidence`",
    ),
    SPEC_ROOT / "zh" / "sync" / "federation.md": (
        "`EventAdmissionSubmission` 与 source-signed",
        "`status=\"stored\"|\"duplicate\"`",
        "`fanout_authorization_basis`",
        "不得把 replica persistence 称为新的 accepted finality",
        "**跨站真实 Account Device producer（normative）**",
        "**非治理接收方验证治理排序与用户原签（normative）**",
        "`producer_device_evidence`",
    ),
    SPEC_ROOT / "zh" / "identity" / "contact-and-direct-conversation.md": (
        "`direct_conversation_founding_unit_submission`",
        "`direct_conversation_founding_federation_submission`",
        "main_strand_id",
        "第四条",
        "不携带 `founding_authority_evidence`",
        "重签第二套 Commit",
        "第二轮 fanout",
        "第五个 Commit 的 `committed_at` 是唯一 founding acceptance time",
    ),
    SPEC_ROOT / "zh" / "crypto-media" / "device-key-directory.md": (
        "#### 1.2.2 真实 Account Device producer 解析（normative）",
        "`producer_device_evidence`",
        "不按 Control／Data／actor-private 或 event kind 分流",
    ),
}


def _fail(lint: Lint, path: Any, message: str) -> None:
    lint.fail(path, f"peer Event-submit semantic union: {message}")


def _peer_event_submit_find(rows: Any, key: str, value: str) -> dict[str, Any] | None:
    if not isinstance(rows, list):
        return None
    return next((row for row in rows if isinstance(row, dict) and row.get(key) == value), None)


def _ref_name(node: Any) -> str | None:
    if not isinstance(node, dict):
        return None
    value = node.get("$ref")
    return value if isinstance(value, str) else None


def _required(node: Any) -> set[str]:
    if not isinstance(node, dict) or not isinstance(node.get("required"), list):
        return set()
    return {item for item in node["required"] if isinstance(item, str)}


def _section(text: str, start: str, end: str) -> str:
    """Return one named prose section without inspecting adjacent receipt vocabularies."""

    start_at = text.find(start)
    if start_at < 0:
        return ""
    end_at = text.find(end, start_at + len(start))
    return text[start_at:] if end_at < 0 else text[start_at:end_at]


def _check_founding_commit_only_surface(
    lint: Lint,
    path: Path,
    label: str,
    text: str,
    required_markers: tuple[str, ...],
) -> None:
    """Check the founding commit and replay requirements for this surface."""

    for marker in required_markers:
        if marker not in text:
            _fail(lint, path, f"{label} omits commit-only marker {marker!r}")


def _resolve_pointer(document: Any, fragment: str) -> Any:
    if fragment == "#":
        return document
    if not fragment.startswith("#/"):
        return None
    node = document
    for raw in fragment[2:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or token not in node:
            return None
        node = node[token]
    return node


def check_profile_wire_contract_refs(lint: Lint) -> None:
    """Resolve every profile wire_contract_refs file and JSON Pointer fragment."""

    data = load_json(lint, PROFILES)
    if not isinstance(data, dict):
        return
    profiles = data.get("profile_requirements")
    if not isinstance(profiles, dict):
        _fail(lint, PROFILES, "profile_requirements object is missing")
        return
    for profile_id, profile in profiles.items():
        if not isinstance(profile, dict):
            continue
        refs = profile.get("wire_contract_refs", [])
        if not isinstance(refs, list):
            _fail(lint, PROFILES, f"{profile_id}.wire_contract_refs must be an array")
            continue
        for index, ref in enumerate(refs):
            if not isinstance(ref, str) or "#/$defs/" not in ref:
                _fail(lint, PROFILES, f"{profile_id}.wire_contract_refs[{index}] must target one named $defs fragment")
                continue
            file_part, fragment = ref.split("#", 1)
            target = ARTIFACTS / file_part
            document = load_json(lint, target) if target.is_file() else None
            if document is None:
                _fail(lint, PROFILES, f"{profile_id}.wire_contract_refs[{index}] file does not resolve: {file_part}")
                continue
            if _resolve_pointer(document, f"#{fragment}") is None:
                _fail(lint, PROFILES, f"{profile_id}.wire_contract_refs[{index}] fragment does not resolve: {ref}")


def check_peer_event_submit_semantic_union(lint: Lint) -> None:
    schema = load_json(lint, PEER_EVENT_SUBMIT_SCHEMA)
    dto_schema = load_json(lint, DTO_SCHEMA)
    contract = load_json(lint, PEER_EVENT_SUBMIT_CONTRACT)
    errors = load_json(lint, PEER_EVENT_SUBMIT_ERRORS)
    mapping = load_json(lint, ERROR_MAPPING)
    profiles = load_json(lint, PROFILES)
    vectors = load_json(lint, PEER_EVENT_SUBMIT_VECTORS)
    fixture = load_json(lint, PEER_EVENT_SUBMIT_FIXTURE)
    if not all(isinstance(item, dict) for item in (schema, dto_schema, contract, errors, mapping, profiles, vectors, fixture)):
        return

    defs = schema.get("$defs", {})
    dto_defs = dto_schema.get("$defs", {})
    if "EventAdmissionSubmission" not in dto_defs:
        _fail(lint, DTO_SCHEMA, "EventAdmissionSubmission is required")
    required_defs = {
        "self_submit_request_body",
        "self_submit_response_body",
        "peer_submit_request_body",
        "peer_submit_response_body",
        "committed_event_submission",
        "committed_event_replication_outcome",
        "direct_conversation_founding_unit_submission",
        "direct_conversation_founding_federation_submission",
        "direct_conversation_founding_acceptance_outcome",
        "direct_conversation_founding_missing_dependency_list",
    }
    missing_defs = sorted(required_defs - set(defs) if isinstance(defs, dict) else required_defs)
    if missing_defs:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, f"missing canonical definitions: {missing_defs}")
        return

    for kind, field in (("authority_forward", "response_body"),
                        ("committed_replication", "replication_outcomes"),
                        ("registered_atomic_unit", "outcome")):
        reply = defs.get(f"peer_{kind}_response_body", {})
        if (_required(reply) != {field} or reply.get("additionalProperties") is not False
                or set(reply.get("properties", {})) != {field}):
            _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, f"{kind} response must be closed and identified by {field}")
    peer = defs["peer_submit_request_body"]
    branch = peer.get("properties", {}).get("submission_kind", {}) if isinstance(peer, dict) else {}
    if branch.get("enum") != ["authority_forward", "committed_replication", "registered_atomic_unit"]:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "peer_submit_request_body branch enum must be the exact closed three-value list")
    if peer.get("additionalProperties") is not False or _required(peer) != {"submission_kind"}:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "peer_submit_request_body must be closed with branch as its common required field")
    branches = peer.get("oneOf") if isinstance(peer, dict) else None
    if not isinstance(branches, list) or len(branches) != 5:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "peer_submit_request_body must have three authority-forward alternatives plus replication and atomic-unit alternatives")
    else:
        constants = [item.get("properties", {}).get("submission_kind", {}).get("const") for item in branches if isinstance(item, dict)]
        if constants != ["authority_forward", "authority_forward", "committed_replication", "registered_atomic_unit", "authority_forward"]:
            _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "peer_submit_request_body alternatives drift from the registered branch partition")
        allowed_fields = (
            {"submission_kind", "producer_service_resolution", "event_submission", "mls_group_state_material", "producer_device_evidence", "producer_agent_evidence", "successor_device_evidence"},
            {"submission_kind", "producer_service_resolution", "mls_submission", "mls_group_state_material", "mls_add_claim_sources", "producer_device_evidence", "producer_agent_evidence"},
            {"submission_kind", "replications"},
            {"submission_kind", "unit"},
            {"submission_kind", "direct_conversation_founding_forward", "producer_service_resolution"},
        )
        all_branch_fields = {"producer_service_resolution", "event_submission", "mls_group_state_material", "mls_add_claim_sources", "mls_submission", "producer_device_evidence", "producer_agent_evidence", "replications", "unit", "successor_device_evidence", "direct_conversation_founding_forward"}
        for index, (item, allowed) in enumerate(zip(branches, allowed_fields, strict=True)):
            forbidden = {
                next(iter(_required(candidate)))
                for candidate in item.get("not", {}).get("anyOf", [])
                if len(_required(candidate)) == 1
            }
            if forbidden != all_branch_fields - allowed:
                _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, f"peer_submit_request_body alternative {index} must reject every cross-branch field")

    peer_properties = peer.get("properties", {})
    if set(peer_properties) != {"session_anchor_at", "endpoint_auth_bundles", "submission_kind", "producer_service_resolution", "event_submission", "mls_group_state_material", "mls_add_claim_sources", "mls_submission", "producer_device_evidence", "producer_agent_evidence", "replications", "unit", "successor_device_evidence", "direct_conversation_founding_forward"}:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "peer_submit_request_body properties must be the exact branch field set")
    add_claim_sources = peer_properties.get("mls_add_claim_sources", {})
    if add_claim_sources.get("minItems") != 1 or add_claim_sources.get("maxItems") != 1000 or add_claim_sources.get("uniqueItems") is not True or _ref_name(add_claim_sources.get("items")) != "#/$defs/mls_add_claim_source":
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "authority_forward mls_add_claim_sources must be a bounded unique array of closed mls_add_claim_source objects")
    add_claim_source = defs.get("mls_add_claim_source", {})
    if (
        add_claim_source.get("additionalProperties") is not False
        or _required(add_claim_source) != {"claim_attestation", "claim_issuer_resolution"}
        or set(add_claim_source.get("properties", {})) != {"claim_attestation", "claim_issuer_resolution", "leaf_allocation"}
        or _ref_name(add_claim_source.get("properties", {}).get("leaf_allocation")) != "./keypackage-operations.schema.json#/$defs/mls_leaf_allocation"
        or _ref_name(add_claim_source.get("properties", {}).get("claim_attestation")) != "./keypackage-operations.schema.json#/$defs/keypackage_claim_attestation"
        or _ref_name(add_claim_source.get("properties", {}).get("claim_issuer_resolution")) != "./identity-resolution.schema.json#/$defs/authenticated_service_resolution"
    ):
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "mls_add_claim_source must bind only claim_attestation, claim_issuer_resolution and the conditional private leaf_allocation")
    if _ref_name(peer_properties.get("successor_device_evidence")) != "./account-device-signer-evidence.schema.json":
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "successor_device_evidence must reuse the closed independent Account Device evidence")
    successor_rules=[rule for rule in peer.get("allOf",[]) if _required(rule.get("then",{}))=={"successor_device_evidence"}]
    if len(successor_rules)!=1:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "only owner transfer must decide required successor_device_evidence")
    else:
        rule=successor_rules[0]
        condition=rule.get("if",{})
        event_kind=condition.get("properties",{}).get("event_submission",{}).get("properties",{}).get("event",{}).get("properties",{}).get("kind",{}).get("const")
        branch_kind=condition.get("properties",{}).get("submission_kind",{}).get("const")
        if (event_kind!="ak.realm.owner.transfer" or branch_kind!="authority_forward"
                or _required(condition)!={"submission_kind","event_submission"}
                or _required(rule.get("else",{}).get("not",{}))!={"successor_device_evidence"}):
            _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "successor_device_evidence is required for only owner-transfer single forward and forbidden elsewhere")
    if _ref_name(peer_properties.get("mls_group_state_material")) != "#/$defs/mls_group_state_material":
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "authority_forward mls_group_state_material must use the closed mls_group_state_material definition")
    genesis_material = defs.get("mls_group_state_material", {})
    if genesis_material.get("additionalProperties") is not False or _required(genesis_material) != {"group_info_base64url", "ratchet_tree_base64url"} or set(genesis_material.get("properties", {})) != {"group_info_base64url", "ratchet_tree_base64url"}:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "mls_group_state_material must be exactly the two raw Blob byte members with no ref or digest echo")
    if isinstance(branches, list) and branches:
        genesis_rule = branches[0]
        kind_const = (
            genesis_rule.get("if", {}).get("properties", {}).get("event_submission", {}).get("properties", {})
            .get("event", {}).get("properties", {}).get("kind", {}).get("const")
        )
        if kind_const != "ak.mls.genesis" or _required(genesis_rule.get("then", {})) != {"mls_group_state_material"} or _required(genesis_rule.get("else", {}).get("not", {})) != {"mls_group_state_material"}:
            _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "the Event kind alone must decide mls_group_state_material: required for ak.mls.genesis, forbidden otherwise")
        if len(branches) > 1:
            if _required(branches[1]) != {"submission_kind", "mls_submission", "mls_group_state_material"}:
                _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "every forwarded MLS Commit requires exact mls_group_state_material")
            nested_mls_forbid = branches[1].get("properties", {}).get("mls_submission", {}).get("not", {})
            if _required(nested_mls_forbid) != {"mls_group_state_material"}:
                _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "forwarded MLS Commit forbids nested mls_submission.mls_group_state_material")
    client_mls = defs.get("client_mls_commit_submission", {}).get("allOf", [])
    if not any(isinstance(rule, dict) and _required(rule) == {"mls_group_state_material"} and _required(rule.get("not", {})) == {"recovery_source"} for rule in client_mls):
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "client_mls_commit_submission must require inline mls_group_state_material and forbid recovery_source")
    self_single = (defs.get("self_submit_request_body", {}).get("oneOf") or [{}])[0].get("allOf", [])
    if not any(
        isinstance(rule, dict)
        and rule.get("if", {}).get("properties", {}).get("event", {}).get("properties", {}).get("kind", {}).get("const") == "ak.mls.genesis"
        and _required(rule.get("then", {})) == {"mls_group_state_material"}
        and _required(rule.get("else", {}).get("not", {})) == {"mls_group_state_material"}
        for rule in self_single
    ):
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "self_submit_request_body single-Event branch must require inline mls_group_state_material iff ak.mls.genesis")
    if _ref_name(peer_properties.get("producer_device_evidence")) != "./account-device-signer-evidence.schema.json#/$defs/forward_account_device_signer_evidence":
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "authority_forward producer_device_evidence must directly reuse closed forward account-device-signer-evidence")
    if isinstance(branches, list):
        for item in branches:
            if isinstance(item, dict) and "producer_device_evidence" in _required(item):
                _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "producer_device_evidence presence is decided by the Event and must not be schema-required")
    replications = peer_properties.get("replications", {})
    if replications.get("minItems") != 1 or replications.get("maxItems") != 100:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "committed replication must remain bounded to 1..100 replications")
    if _ref_name(replications.get("items")) != "#/$defs/committed_event_submission":
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "replication items must directly use the committed Event pair")
    committed = defs["committed_event_submission"]
    if _required(committed) != {"event_submission", "source_commit"} or committed.get("additionalProperties") is not False:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "committed_event_submission must be closed EventAdmissionSubmission + source_commit")
    if set(committed.get("properties", {})) != {"event_submission", "source_commit", "genesis_event_id", "welcomes", "producer_signer_fact", "join_grant"}:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "committed_event_submission properties must be the Event pair plus the MLS Commit Genesis ref, welcomes and original Human fact carriers, with no echoes or hints")
    if _ref_name(committed.get("properties", {}).get("genesis_event_id")) != "./common-ids.schema.json#/$defs/event_id":
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "committed_event_submission.genesis_event_id must be a canonical EventId")
    genesis_rules = [
        rule for rule in committed.get("allOf", [])
        if isinstance(rule, dict) and _required(rule.get("then", {})) == {"genesis_event_id"}
    ]
    if len(genesis_rules) != 1 or _required(genesis_rules[0].get("else", {}).get("not", {})) != {"genesis_event_id"}:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "only an MLS Commit may carry required immutable genesis_event_id")
    else:
        kind = genesis_rules[0].get("if", {}).get("properties", {}).get("event_submission", {}).get("properties", {}).get("event", {}).get("properties", {}).get("kind", {}).get("const")
        if kind != "ak.mls.commit":
            _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "genesis_event_id presence must be decided by ak.mls.commit Event kind")
    welcomes = committed.get("properties", {}).get("welcomes", {})
    if welcomes.get("minItems") != 1 or _ref_name(welcomes.get("items")) != "./mls-welcome-delivery.schema.json":
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "committed_event_submission.welcomes must be a non-empty array of exact MlsWelcomeDelivery objects")
    welcome_kind = next(
        (
            rule.get("then", {}).get("properties", {}).get("event_submission", {}).get("properties", {})
            .get("event", {}).get("properties", {}).get("kind", {}).get("const")
            for rule in committed.get("allOf", [])
            if isinstance(rule, dict) and _required(rule.get("if", {})) == {"welcomes"}
        ),
        None,
    )
    if welcome_kind != "ak.mls.commit":
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "committed_event_submission.welcomes must be allowed only for an ak.mls.commit source Event")
    if _ref_name(committed.get("properties", {}).get("event_submission")) != "./service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission":
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "committed_event_submission.event_submission must use the canonical admission submission")

    replication_outcome = defs["peer_committed_replication_response_body"]
    outcome_properties = replication_outcome.get("properties", {})
    if set(outcome_properties) != {"replication_outcomes"}:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "replication outcome properties must be exactly replication_outcomes")
    outcomes = outcome_properties.get("replication_outcomes", {})
    if _required(replication_outcome) != {"replication_outcomes"}:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "replication outcome must require only replication_outcomes")
    if outcomes.get("minItems") != 1 or outcomes.get("maxItems") != 100 or _ref_name(outcomes.get("items")) != "#/$defs/committed_event_replication_outcome":
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "replication outcome must return 1..100 same-order typed replication_outcomes")
    result_branches = defs.get("committed_event_replication_outcome", {}).get("oneOf", [])
    statuses: list[Any] = []
    for index, item in enumerate(result_branches if isinstance(result_branches, list) else []):
        properties = item.get("properties", {}) if isinstance(item, dict) else {}
        if "index" in properties or "committed_ref" in properties:
            _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "replication result must not echo redundant index or committed_ref")
        expected_properties = {"status"} if index == 0 else {"status", "reason_code"}
        if set(properties) != expected_properties:
            _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "replication outcome record properties must be the exact minimal set")
        status = item.get("properties", {}).get("status", {}) if isinstance(item, dict) else {}
        statuses.extend(status.get("enum", []))
        if "const" in status:
            statuses.append(status["const"])
    if statuses != ["stored", "duplicate", "rejected"]:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "replication result status vocabulary must be stored|duplicate|rejected")
    if len(result_branches) == 2:
        if _required(result_branches[0]) != {"status"} or _required(result_branches[1]) != {"status", "reason_code"}:
            _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "replication result rows must contain only status and rejection reason_code")

    self_founding = defs["direct_conversation_founding_unit_submission"]
    events = self_founding.get("properties", {}).get("events", {})
    expected_order = [
        "#/$defs/direct_conversation_realm_create_submission",
        "#/$defs/direct_conversation_member_join_submission",
        "#/$defs/direct_conversation_member_join_submission",
        "#/$defs/direct_conversation_strand_create_submission",
        "#/$defs/direct_conversation_mls_genesis_submission",
    ]
    actual_order = [_ref_name(item) for item in events.get("prefixItems", [])]
    if events.get("minItems") != 5 or events.get("maxItems") != 5 or events.get("items") is not False or actual_order != expected_order:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "self founding unit must be exactly realm/create, founder/join, peer/join, strand/create, MLS Genesis")
    if "founding_authority_evidence" in self_founding.get("properties", {}):
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "self founding unit must reject founding_authority_evidence echo")

    peer_founding = defs["direct_conversation_founding_federation_submission"]
    if _required(peer_founding) != {"unit_kind", "committed_events", "founding_authority_evidence"} or set(peer_founding.get("properties", {})) != _required(peer_founding):
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "peer founding unit must require only five source rows and authority evidence")
    if peer_founding.get("additionalProperties") is not False:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "peer founding unit must be closed")
    founding_rows = peer_founding.get("properties", {}).get("committed_events", {})
    if founding_rows.get("minItems") != 5 or founding_rows.get("maxItems") != 5 or founding_rows.get("items") is not False:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "peer founding committed row count must be exactly five")
    founding_outcome = defs.get("direct_conversation_founding_acceptance_outcome", {})
    if _required(founding_outcome) != {"unit_kind", "status", "commits"} or set(founding_outcome.get("properties", {})) != _required(founding_outcome):
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "founding outcome must return only the five source commits")

    direct_key = "direct_conversation_founding_forward"
    direct = defs.get(direct_key, {})
    device_key = "producer_device_evidence"
    agent_key = "producer_agent_evidence"
    proofs = direct.get("properties", {}).get(device_key, {})
    evidence = defs.get("founding_unit_device_evidence", {})
    auth = defs.get("founding_unit_device_authorization", {})
    ids = auth.get("properties", {}).get("event_ids", {})
    if (
        direct.get("additionalProperties") is not False
        or _required(direct) != {"unit", "founding_authority_evidence"}
        or set(direct.get("properties", {})) != {"unit", "founding_authority_evidence", device_key, agent_key}
        or direct.get("oneOf") != [
            {"required": [device_key], "not": {"required": [agent_key]}},
            {"required": [agent_key], "not": {"required": [device_key]}},
        ]
        or _ref_name(proofs) != "#/$defs/founding_unit_device_evidence"
        or evidence.get("additionalProperties") is not False
        or _required(evidence) != {"endpoint_liveness_attestation", "founding_unit_device_authorization"}
        or _ref_name(evidence.get("properties", {}).get("founding_unit_device_authorization")) != "#/$defs/founding_unit_device_authorization"
        or auth.get("additionalProperties") is not False
        or _required(auth) != {"event_ids", "verification_method", "destination_service_id", "forward_body_digest",
                               "authorization_ref", "revision", "governance_generation", "accepted_at"}
        or ids.get("type") != "array" or ids.get("minItems") != 5 or ids.get("maxItems") != 5
        or ids.get("uniqueItems") is not True
        or _ref_name(ids.get("items")) != "./common-ids.schema.json#/$defs/event_id"
        or _ref_name(direct.get("properties", {}).get(agent_key)) != "./agent-authority-evidence.schema.json#/$defs/agent_producer_evidence"
    ):
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "Direct forwarding requires one Device proof with five ordered Event IDs or one Agent proof")

    condition = {"required": [direct_key], "properties": {direct_key: {"required": [device_key]}}}
    resolutions = peer_properties.get("producer_service_resolution", {})
    if (
        resolutions != {"$ref": "./identity-resolution.schema.json#/$defs/authenticated_service_resolution"}
        or not any(
            condition in rule.get("if", {}).get("anyOf", [])
            and rule.get("then") == {"required": ["producer_service_resolution"]}
            and rule.get("else") == {"not": {"required": ["producer_service_resolution"]}}
            for rule in peer.get("allOf", [])
        )
    ):
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "Direct Device forwarding requires exactly one producer service resolution")
    outcomes = defs.get("peer_authority_forward_response_body", {}).get("properties", {}).get("response_body", {})
    commits = founding_outcome.get("properties", {}).get("commits", {})
    if (
        [_ref_name(row) for row in outcomes.get("oneOf", [])] != [
            "#/$defs/submit_response_body",
            "#/$defs/direct_conversation_founding_acceptance_outcome",
        ]
        or commits.get("minItems") != 5 or commits.get("maxItems") != 5
        or _ref_name(commits.get("items")) != "./stream-commit.schema.json"
    ):
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "Direct forward acceptance must return exactly five source Commits")

    atomic = defs.get("peer_registered_atomic_unit", {}).get("oneOf", [])
    atomic_refs = [_ref_name(item) for item in atomic if isinstance(item, dict)]
    if atomic_refs != ["#/$defs/direct_conversation_founding_federation_submission"]:
        _fail(lint, PEER_EVENT_SUBMIT_SCHEMA, "registered atomic unit registry must contain exactly founding source unit")

    operations = contract.get("operation_registry", {}).get("operations")
    self_row = _peer_event_submit_find(operations, "operation", "ak.self.events.command.submit.v1")
    peer_row = _peer_event_submit_find(operations, "operation", "ak.peer.events.command.submit.v1")
    if not isinstance(self_row, dict) or not isinstance(peer_row, dict):
        _fail(lint, PEER_EVENT_SUBMIT_CONTRACT, "self or peer submit operation row is missing")
    else:
        if self_row.get("request_schema_ref") != "schemas/authority-commit-operations.schema.json#/$defs/self_submit_request_body" or self_row.get("response_schema_ref") != "schemas/authority-commit-operations.schema.json#/$defs/self_submit_response_body":
            _fail(lint, PEER_EVENT_SUBMIT_CONTRACT, "self submit must use endpoint-specific request/outcome refs")
        if peer_row.get("request_schema_ref") != "schemas/authority-commit-operations.schema.json#/$defs/peer_submit_request_body" or peer_row.get("response_schema_ref") != "schemas/authority-commit-operations.schema.json#/$defs/peer_submit_response_body":
            _fail(lint, PEER_EVENT_SUBMIT_CONTRACT, "peer submit must use endpoint-specific request/outcome refs")
        effect = peer_row.get("durable_effect", {})
        effect_branches = effect.get("effect_branches", []) if isinstance(effect, dict) else []
        if effect.get("kind") != "branched" or effect.get("discriminator", {}).get("request_path") != "/submission_kind" or len(effect_branches) != 3:
            _fail(lint, PEER_EVENT_SUBMIT_CONTRACT, "peer durable effect must branch exactly on /submission_kind")
        else:
            if effect_branches[0].get("equals") != "authority_forward" or effect_branches[0].get("effect", {}).get("kind") != "event_log":
                _fail(lint, PEER_EVENT_SUBMIT_CONTRACT, "authority_forward must be the only event_log branch")
            if effect_branches[1].get("equals") != "committed_replication" or effect_branches[1].get("effect", {}).get("kind") != "none":
                _fail(lint, PEER_EVENT_SUBMIT_CONTRACT, "committed_replication durable effect must be none")
            if effect_branches[2].get("otherwise") is not True or effect_branches[2].get("effect", {}).get("kind") != "none":
                _fail(lint, PEER_EVENT_SUBMIT_CONTRACT, "registered_atomic_unit durable effect must be final none branch")
            for index, branch_row in enumerate(effect_branches[1:], start=1):
                rationale = str(branch_row.get("effect", {}).get("rationale", ""))
                for marker in ("without_new_event_finality", "resigning", "second_fanout"):
                    if marker not in rationale:
                        _fail(lint, PEER_EVENT_SUBMIT_CONTRACT, f"none-effect branch {index} rationale omits {marker}")

    direct_schema_row = _peer_event_submit_find(
        contract.get("schema_registry", {}).get("schemas"),
        "schema",
        "ak.schema.direct_conversation_operations.v1",
    )
    if not isinstance(direct_schema_row, dict):
        _fail(lint, PEER_EVENT_SUBMIT_CONTRACT, "Direct Conversation schema registry row is missing")
    else:
        _check_founding_commit_only_surface(
            lint,
            PEER_EVENT_SUBMIT_CONTRACT,
            "Direct Conversation schema description",
            str(direct_schema_row.get("description", "")),
            ("verified founding-authority evidence",),
        )
    if isinstance(self_row, dict):
        _check_founding_commit_only_surface(
            lint,
            PEER_EVENT_SUBMIT_CONTRACT,
            "self Event-submit notes",
            str(self_row.get("notes", "")),
            ("same five consecutive source StreamCommits", "fifth committed_at is the sole acceptance time"),
        )

    code_rows = [
        *errors.get("codes", []),
        *errors.get("reason_codes", []),
    ]
    required_active = {
        "direct_conversation_founding_unit_invalid",
    }
    for code in sorted(required_active):
        row = _peer_event_submit_find(code_rows, "code", code)
        if not isinstance(row, dict) or row.get("status") != "active" or "activation_condition" in row:
            _fail(lint, PEER_EVENT_SUBMIT_ERRORS, f"{code} must be active after its machine producer path exists")
    independently_closed_active = {
        "direct_conversation_binding_invalid",
        "direct_conversation_invite_forbidden",
        "direct_conversation_member_count_invalid",
        "direct_conversation_participant_authority_denied",
        "direct_conversation_root_mask_violation",
        "direct_conversation_terminal_forbidden",
        "direct_conversation_third_party_member_forbidden",
    }
    for code in sorted(independently_closed_active):
        row = _peer_event_submit_find(code_rows, "code", code)
        if not isinstance(row, dict) or row.get("status") != "active" or "activation_condition" in row:
            _fail(lint, PEER_EVENT_SUBMIT_ERRORS, f"{code} must be active after its independent machine producer path is registered")

    materialization_conflict = _peer_event_submit_find(code_rows, "code", "direct_conversation_pair_materialization_conflict")
    if not isinstance(materialization_conflict, dict):
        _fail(lint, PEER_EVENT_SUBMIT_ERRORS, "direct_conversation_pair_materialization_conflict is missing")
    else:
        _check_founding_commit_only_surface(
            lint,
            PEER_EVENT_SUBMIT_ERRORS,
            "Direct Conversation materialization-conflict code",
            str(materialization_conflict.get("description", "")),
            ("five exact Events", "five consecutive source StreamCommits", "founding-authority evidence"),
        )
    slot_committed = _peer_event_submit_find(code_rows, "code", "direct_conversation_slot_already_committed")
    if not isinstance(slot_committed, dict):
        _fail(lint, PEER_EVENT_SUBMIT_ERRORS, "direct_conversation_slot_already_committed is missing")
    else:
        _check_founding_commit_only_surface(
            lint,
            PEER_EVENT_SUBMIT_ERRORS,
            "Direct Conversation slot-committed code",
            str(slot_committed.get("description", "")),
            ("same five byte-identical source StreamCommits", "without changing the fifth committed_at"),
        )

    mapping_row = _peer_event_submit_find(mapping.get("operations"), "operation", "ak.peer.events.command.submit.v1")
    required_codes = {"dependency_missing", "source_refs_unverifiable", "history_not_visible", "direct_conversation_founding_unit_invalid", "direct_conversation_pair_materialization_conflict"}
    if not isinstance(mapping_row, dict) or not required_codes.issubset(set(mapping_row.get("operation_specific", []))):
        _fail(lint, ERROR_MAPPING, "peer submit error map omits branch-specific rejection codes")

    self_mapping_row = _peer_event_submit_find(mapping.get("operations"), "operation", "ak.self.events.command.submit.v1")
    if not isinstance(self_mapping_row, dict):
        _fail(lint, ERROR_MAPPING, "self submit error-map row is missing")
    else:
        _check_founding_commit_only_surface(
            lint,
            ERROR_MAPPING,
            "self Event-submit error-map description",
            str(self_mapping_row.get("description", "")),
            ("five consecutive StreamCommits",),
        )

    units = contract.get("atomic_unit_registry", {}).get("units", [])
    direct = _peer_event_submit_find(units, "unit_kind", "direct_conversation_founding") or {}
    if direct.get("authority_forward_path") != "/direct_conversation_founding_forward":
        _fail(lint, PEER_EVENT_SUBMIT_CONTRACT, "Direct founding must have its dedicated forwarding path")

    direct_profile = profiles.get("profile_requirements", {}).get("ak.profile.direct_conversation_realm.v1", {})
    direct_invariants = direct_profile.get("binding_invariants", []) if isinstance(direct_profile, dict) else []
    slot_invariant = next(
        (item for item in direct_invariants if isinstance(item, str) and item.startswith("The founding slot admits")),
        "",
    )
    _check_founding_commit_only_surface(
        lint,
        PROFILES,
        "Direct Conversation founding-slot invariant",
        slot_invariant,
        ("same five byte-identical source StreamCommits", "without changing the fifth committed_at"),
    )

    founding_slot_description = str(
        defs["direct_conversation_founding_unit_submission"].get("description", "")
    )
    _check_founding_commit_only_surface(
        lint,
        PEER_EVENT_SUBMIT_SCHEMA,
        "authority schema founding-slot description",
        founding_slot_description,
        ("same five byte-identical source StreamCommits", "without changing the fifth committed_at"),
    )

    vector_rows = vectors.get("vectors")
    peer_vector = _peer_event_submit_find(vector_rows, "vector", "ak.vector.peer.event_submit.semantic_union.v1")
    if not isinstance(peer_vector, dict) or peer_vector.get("applies_to_fixtures") != [PEER_EVENT_SUBMIT_FIXTURE.name]:
        _fail(lint, PEER_EVENT_SUBMIT_VECTORS, "peer semantic-union vector must bind the executable fixture")
    forward_vector = _peer_event_submit_find(vector_rows, "vector", PRODUCER_EVIDENCE_VECTOR)
    if (
        not isinstance(forward_vector, dict)
        or forward_vector.get("status") != "active"
        or forward_vector.get("applies_to_fixtures") != [PEER_EVENT_SUBMIT_FIXTURE.name]
    ):
        _fail(lint, PEER_EVENT_SUBMIT_VECTORS, "authority-forward producer-evidence vector must be active and bind the executable fixture")
    forward_case = _peer_event_submit_find(fixture.get("cases"), "name", "authority_forward_producer_device_evidence")
    if not isinstance(forward_case, dict) or forward_case.get("vector") != PRODUCER_EVIDENCE_VECTOR:
        _fail(lint, PEER_EVENT_SUBMIT_FIXTURE, "authority-forward producer-evidence case must carry its vector_id")
    live_source = contract.get("did_evidence_boundary_registry", {}).get("governance_result_consumption_contract", {}).get("account_device_live_forward_source")
    if live_source != LIVE_DEVICE_SOURCE_CONTRACT:
        _fail(lint, PEER_EVENT_SUBMIT_CONTRACT, "live Device forward source must retain independent native provenance, pair checks, business gates and disclosure limits")
    if isinstance(forward_case, dict):
        if forward_case.get("source_contract") != live_source:
            _fail(lint, PEER_EVENT_SUBMIT_FIXTURE, "live Device fixture must match its canonical source contract")
        source_cases = forward_case.get("source_cases", [])
        expected_cases = {"human_original_source", "realm_bot_not_account", "realm_ghost_not_account", "missing_original_source", "wrong_scope", "governor_business_lost", "agent_not_device", "service_not_device"}
        if not isinstance(source_cases, list) or len(source_cases) != len(expected_cases) or {case.get("name") for case in source_cases if isinstance(case, dict)} != expected_cases:
            _fail(lint, PEER_EVENT_SUBMIT_FIXTURE, "live Device fixture must cover both native sources and independent denial gates")
        else:
            for case in source_cases:
                allowed = case.get("source") in ("human_device",) and all(case.get(key) is True for key in ("native_provenance", "pairs_match", "business_current"))
                decision = "accept" if allowed else "reject_zero_writes"
                if case.get("expected") != decision:
                    _fail(lint, PEER_EVENT_SUBMIT_FIXTURE, "live Device source case disagrees with independent source, pair and business checks")
    forward_evidence_ref = "schemas/account-device-signer-evidence.schema.json#/$defs/forward_account_device_signer_evidence"
    if not isinstance(forward_case, dict) or forward_case.get("evidence_schema_ref") != forward_evidence_ref:
        _fail(lint, PEER_EVENT_SUBMIT_FIXTURE, "authority-forward fixture must reference the closed forward evidence definition")
    required_refs = fixture.get("required_schema_refs")
    if not isinstance(required_refs, list) or forward_evidence_ref not in required_refs:
        _fail(lint, PEER_EVENT_SUBMIT_FIXTURE, "authority-forward fixture required_schema_refs must include the closed forward evidence definition")
    for operation_id in ("ak.peer.events.command.submit.v1", "ak.self.events.command.submit.v1"):
        row = _peer_event_submit_find(mapping.get("operations"), "operation", operation_id)
        codes = set(row.get("operation_specific", [])) if isinstance(row, dict) else set()
        missing_device_codes = sorted(set(PRODUCER_DEVICE_CODES) - codes)
        if missing_device_codes:
            _fail(lint, ERROR_MAPPING, f"{operation_id} error map omits human producer device codes {missing_device_codes}")
    descriptions = {row.get("vector"): row.get("description", "") for row in vector_rows if isinstance(row, dict)} if isinstance(vector_rows, list) else {}
    if "first and fourth Event IDs" not in descriptions.get("ak.vector.direct_conversation.founding_unit.v1", ""):
        _fail(lint, PEER_EVENT_SUBMIT_VECTORS, "founding-unit vector must derive main Strand from the fourth Event")
    authoring = descriptions.get("ak.vector.direct_conversation.founding_authoring_material.v1", "")
    if "sole member is founding_authority_evidence" not in authoring or "rejects any echo" not in authoring:
        _fail(lint, PEER_EVENT_SUBMIT_VECTORS, "authoring-material vector must pin the evidence/submission non-echo boundary")
    admission = descriptions.get("ak.vector.direct_conversation.founding_admission.v1", "")
    if "same five byte-identical source StreamCommits" not in admission or "fifth committed_at" not in admission:
        _fail(lint, PEER_EVENT_SUBMIT_VECTORS, "founding-admission vector must pin commit-only finality")

    required_cases = {
        "authority_forward",
        "authority_forward_producer_device_evidence",
        "committed_replication",
        "non_governance_receiver_trusts_governance_commit",
        "direct_conversation_founding",
        "founding_authoring_material_non_echo",
    }
    actual_cases = {row.get("name") for row in fixture.get("cases", []) if isinstance(row, dict)}
    if actual_cases != required_cases:
        _fail(lint, PEER_EVENT_SUBMIT_FIXTURE, f"fixture cases drift: expected {sorted(required_cases)}, got {sorted(actual_cases)}")
    direct_case = _peer_event_submit_find(fixture.get("cases"), "name", "direct_conversation_founding") or {}
    required_direct = {
        "direct_forward_device_one_proof_five_ordered_ids": "five_consecutive_commits_without_second_finality",
        "direct_forward_agent_same_method_five_originals": "five_consecutive_commits_without_second_finality",
        "direct_forward_exact_retry": "same_five_commits_and_fifth_timestamp",
        "direct_forward_key_reuse_changed_body": "duplicate_conflict_zero_writes",
        "direct_forward_device_missing_dictionary": "schema_rejected_zero_writes",
        "direct_forward_device_resolution_index_mismatch": "schema_rejected_zero_writes",
        "direct_forward_device_third_proof_tampered": "rejected_zero_writes",
        "direct_forward_device_first_replayed_for_third": "schema_rejected_zero_writes",
        "direct_forward_device_ids_swapped": "rejected_zero_writes",
        "direct_forward_device_missing_fifth": "schema_rejected_zero_writes",
        "direct_forward_agent_mixed_methods": "rejected_zero_writes",
        "direct_forward_single_commit_success": "response_rejected",
        "direct_forward_agent_resolution_dictionary": "schema_rejected_zero_writes",
        "direct_forward_device_mixed_methods": "rejected_zero_writes",
        "self_device_mixed_methods": "rejected_zero_writes",
        "direct_forward_device_mixed_revisions": "rejected_zero_writes",
        "self_device_mixed_revisions": "rejected_zero_writes",
        "direct_forward_device_extra_resolution": "schema_rejected_zero_writes",
        "direct_forward_device_revoked": "rejected_zero_writes",
        "direct_forward_device_expired": "rejected_zero_writes",
        "direct_forward_device_expired_retry": "same_five_commits_and_fifth_timestamp",
        "direct_forward_device_foreign_bundle": "rejected_zero_writes",
    }
    for name, outcome in required_direct.items():
        if direct_case.get("variants", []).count(name) != 1 or direct_case.get("expected", {}).get(name) != outcome:
            _fail(lint, PEER_EVENT_SUBMIT_FIXTURE, f"Direct forwarding variant missing or misclassified: {name}")
    fixture_text = read_text(PEER_EVENT_SUBMIT_FIXTURE) if PEER_EVENT_SUBMIT_FIXTURE.is_file() else ""
    for marker in (
        "missing_source_commit",
        "wrong_authenticated_destination",
        "wrong_authority_generation",
        "broken_previous_commit_chain",
        "no_eligible_local_member",
        "membership_history_dependency_missing",
        "duplicate_source_coordinates_in_batch",
        "same_stream_out_of_order",
        "member_exit_or_route_change_cancels_outbox",
        "response_lost_exact_full_body_replay",
        "main_strand_from_fourth_event",
        "main_strand_from_third_event",
        "self_submission_echoes_evidence",
        "duplicate_attempts_second_fanout",
        "same_station_control_event_accepted",
        "cross_station_forward_with_fresh_evidence_accepted",
        "exact_replay_after_evidence_expiry_returns_original_outcome",
        "source_station_differs_from_attested_account_station",
        "service_history_lacks_method_at_attested_at",
        "agent_producer_carries_evidence",
        "human_producer_without_evidence",
        "foreign_human_producer_replica_stored",
        "commit_signed_by_non_current_governance_station",
        "local_account_producer_key_mismatch",
    ):
        if marker not in fixture_text:
            _fail(lint, PEER_EVENT_SUBMIT_FIXTURE, f"fixture omits mutation case {marker}")

    openapi = read_text(OPENAPI) if OPENAPI.is_file() else ""
    for marker in (
        "../schemas/authority-commit-operations.schema.json#/$defs/self_submit_request_body",
        "../schemas/authority-commit-operations.schema.json#/$defs/self_submit_response_body",
        "../schemas/authority-commit-operations.schema.json#/$defs/peer_submit_request_body",
        "../schemas/authority-commit-operations.schema.json#/$defs/peer_submit_response_body",
        "../schemas/authority-commit-operations.schema.json#/$defs/direct_conversation_founding_dependency_missing_problem",
        "application/problem+json",
    ):
        if marker not in openapi:
            _fail(lint, OPENAPI, f"OpenAPI binding omits {marker!r}")

    for path, markers in PROSE_MARKERS.items():
        prose = read_text(path) if path.is_file() else ""
        for marker in markers:
            if marker not in prose:
                _fail(lint, path, f"normative prose omits {marker!r}")

    service_surface = SPEC_ROOT / "zh" / "sync" / "service-surface.md"
    service_submit_section = _section(
        read_text(service_surface) if service_surface.is_file() else "",
        "### 4.2 提交 Event",
        "### 4.3 获取单个 Event",
    )
    _check_founding_commit_only_surface(
        lint,
        service_surface,
        "service-surface Event-submit section",
        service_submit_section,
        ("founding success 只返回五个连续 source Commit", "第五个 Commit 的 `committed_at` 是唯一接受时间"),
    )

    mls_keypackage_claim = SPEC_ROOT / "zh" / "crypto-media" / "mls-keypackage-claim.md"
    device_founding_section = _section(
        read_text(mls_keypackage_claim) if mls_keypackage_claim.is_file() else "",
        "#### 1.2.4 Welcome、consume 与已接受的 founding unit",
        "\n### 1.3 ",
    )
    _check_founding_commit_only_surface(
        lint,
        mls_keypackage_claim,
        "mls-keypackage-claim accepted-founding section",
        device_founding_section,
        ("五笔连续 source `StreamCommit`", "`founding_authority_evidence` 与本地唯一 slot"),
    )


# --- Consolidated from read_receipt_scope_policy.py ---
"""Execute the unified scope receipt policy contract and its negative probes."""


from .core import ARTIFACTS, Lint, load_contract_json as load_json, schema_validator

READ_RECEIPT_SCOPE_POLICY_FIXTURE = ARTIFACTS / "fixtures/read-receipt-scope-policy-fixture.json"
KIND = "ak.realm.settings.update"
FAMILY = "realm_settings"


def decide(value: dict) -> dict:
    """Evaluate already authenticated inputs; this does not verify signatures."""
    denied = {"send": False, "display": False}
    scope = value["scope_ref"]
    if scope.get("kind") != "realm":
        return denied
    if not all(value[key] for key in (
        "basis_verified", "complete", "scope_authorized", "target_verified"
    )) or any(value[key] != scope for key in (
        "signal_scope_ref", "target_scope_ref", "basis_scope_ref"
    )):
        return denied
    rows = [row for row in value["policies"] if row["owner_realm_id"] == scope["realm_id"]]
    if value["current_status"] == "never_written" and not rows:
        policy = {}
    elif value["current_status"] == "present" and len(rows) == 1:
        row = rows[0]
        if "source_stream_ref" in row:
            return denied
        validator = schema_validator(
            ARTIFACTS / "schemas/current-state.schema.json",
            "#/$defs/current_realm_settings",
        )
        if list(validator.iter_errors({k: v for k, v in row.items() if k != "owner_realm_id"})):
            return denied
        policy = row["value"]["read_receipt_policy"]
    else:
        return denied
    disclosure = policy.get("disclosure", "optional")
    visibility = policy.get("visibility", "members")
    if disclosure == "disabled":
        return denied
    return {
        "send": disclosure == "required" or value["sender_preference"],
        "display": value["display_preference"] and value["viewer_observer"] and (
            visibility == "public"
            or visibility == "members" and value["viewer_member"]
            or visibility == "private" and value["viewer"] == value["target_author"]
        ),
    }


def check_read_receipt_scope_policy(lint: Lint) -> None:
    fixture = load_json(lint, READ_RECEIPT_SCOPE_POLICY_FIXTURE)
    catalog = load_json(lint, ARTIFACTS / "registry/contract-registry.json")
    envelope = load_json(lint, ARTIFACTS / "schemas/event-envelope.schema.json")
    if not all(isinstance(value, dict) for value in (fixture, catalog, envelope)):
        return
    try:
        events = catalog["event_kind_registry"]["event_kinds"]
        writers = [(event, write) for event in events for write in event.get("state_writes", [])
                   if write["state_family"] == FAMILY and write["state_projection"]["kind"] == "set"]
        if len(writers) != 1 or writers[0][0]["event_kind"] != KIND:
            raise ValueError("one scope policy Event must be the sole current writer")
        event, write = writers[0]
        if write["state_selector"] is not None or write["state_projection"] != {"kind": "set", "value": {"field": "payload.settings"}}:
            raise ValueError("scope selector and complete payload replacement are mandatory")
        if event["payload_schema_ref"] != "schemas/event-payload.schema.json#/$defs/realm_settings_update_payload":
            raise ValueError("the shared closed payload is required")
        if any(row["event_kind"] == "ak.realm.read_receipt_policy" for row in events):
            raise ValueError("legacy Realm-only writer must not remain registered")
        families = catalog["current_state_registry"]["state_kinds"]
        if sum(row["state_kind"] == FAMILY for row in families) != 1 or any(
            row["state_kind"] == "realm_read_receipt_policy" for row in families
        ):
            raise ValueError("only the unified scope family may be registered")
        branch = next(row["then"] for row in envelope["allOf"]
                      if row.get("if", {}).get("properties", {}).get("kind", {}).get("const") == KIND)
        if (branch["properties"]["payload"]["$ref"] != "./" + event["payload_schema_ref"].removeprefix("schemas/")
                or branch["properties"]["scope_ref"]["$ref"] != "#/$defs/read_receipt_policy_scope_ref"):
            raise ValueError("policy Event must restrict its signed scope to the signed Realm")
        names = set()
        for row in fixture["schema_cases"]:
            name = row["name"]
            if name in names:
                raise ValueError("duplicate schema probe: " + name)
            names.add(name)
            path, fragment = row["schema_ref"].split("#", 1)
            validator = schema_validator(ARTIFACTS / path, "#" + fragment)
            if (not list(validator.iter_errors(row["instance"]))) != row["expected_valid"]:
                raise ValueError("schema decision mismatch: " + name)
        if len(names) < 23:
            raise ValueError("missing closed schema probes")
        required = {
            "foreign_disabled_does_not_disable_target", "foreign_required_does_not_override_disabled",
            "disabled_policy_is_local_to_its_realm", "third_realm_policy_is_isolated",
            "foreign_policy_does_not_fill_verified_absence", "unverified_absence", "incomplete_absence",
            "wrong_signal_scope", "wrong_target_scope", "unauthorized_reader",
            "private_same_principal_other_station",  "missing_current",
        }
        names = [row["name"] for row in fixture["decision_cases"]]
        if len(names) != len(set(names)) or not required.issubset(names):
            raise ValueError("missing or duplicate independent/isolation cases")
        for row in fixture["decision_cases"]:
            if decide(row["input"]) != row["expected"]:
                raise ValueError("scope policy decision mismatch: " + row["name"])
        baseline = fixture["decision_cases"][0]["input"]
        for row in fixture["update_cases"]:
            seen = True
            decisions = []
            for index, policy in enumerate(row["writes"]):
                value = {**baseline, "scope_ref": row["scope_ref"], "viewer": row["viewer"],
                         "target_author": row["target_author"], "policies": [{
                             **baseline["policies"][0], "value": {**baseline["policies"][0]["value"], "read_receipt_policy": policy}
                         }]}
                allowed = decide(value)["display"]
                if row.get("fresh_receipt_each_step", False):
                    seen = True
                seen = seen and allowed
                decisions.append(seen)
            if decisions != row["expected_display"]:
                raise ValueError("existing display transition mismatch: " + row["name"])
    except (KeyError, TypeError, ValueError, StopIteration) as exc:
        lint.fail(READ_RECEIPT_SCOPE_POLICY_FIXTURE, str(exc))


# --- Consolidated from registered_atomic_units.py ---
"""Verify the closed surviving atomic admission and replication branches."""
from .core import ARTIFACTS, Lint, load_contract_json as load_json
REGISTERED_ATOMIC_UNITS_CONTRACT = ARTIFACTS / 'registry/contract-registry.json'
REGISTERED_ATOMIC_UNITS_SCHEMA = ARTIFACTS / 'schemas/authority-commit-operations.schema.json'
UNIT_KINDS = {'call_founder_join_and_mls_genesis', 'ordinary_realm_bootstrap', 'direct_conversation_founding'}
REPLAY_FENCES = {
    'call_founder_join_and_mls_genesis': 'founder_join_event_id_and_full_canonical_unit',
    'ordinary_realm_bootstrap': 'uuidv7_unit_key_and_full_canonical_unit',
    'direct_conversation_founding': 'uuidv7_founding_slot_and_full_canonical_unit',
}

def contract_errors(catalog: dict, schema: dict) -> list[str]:
    errors = []
    rows = catalog.get('atomic_unit_registry', {}).get('units', [])
    if len(rows) != len(UNIT_KINDS) or {row.get('unit_kind') for row in rows} != UNIT_KINDS:
        errors.append('atomic admission must contain exactly the registered domain units')
    definitions = schema.get('$defs', {})
    for row in rows:
        kind = row.get('unit_kind')
        if any(row.get(field) is not True for field in ('same_governor', 'same_realm_stream', 'all_or_nothing', 'one_commit_per_event', 'consecutive_commits')):
            errors.append(f'{kind}: atomic admission requires one governor, one stream and complete consecutive commits')
        reference = f'schemas/authority-commit-operations.schema.json#/$defs/{kind}_unit_submission'
        if row.get('request_schema_ref') != reference or reference.rsplit('/', 1)[-1] not in definitions:
            errors.append(f'{kind}: missing exact closed submission schema')
        if row.get('replay_fence') != REPLAY_FENCES.get(kind):
            errors.append(f'{kind}: the stable domain-specific whole-unit retry identity must remain exact')
    replicas = definitions.get('peer_registered_atomic_unit', {}).get('oneOf', [])
    expected = [{'$ref': '#/$defs/direct_conversation_founding_federation_submission'}]
    if replicas != expected:
        errors.append('source-committed replication must contain exactly founding units')
    return errors

def check_registered_atomic_units(lint: Lint) -> None:
    catalog = load_json(lint, REGISTERED_ATOMIC_UNITS_CONTRACT)
    schema = load_json(lint, REGISTERED_ATOMIC_UNITS_SCHEMA)
    if not isinstance(catalog, dict) or not isinstance(schema, dict):
        return
    for error in contract_errors(catalog, schema):
        lint.fail(REGISTERED_ATOMIC_UNITS_CONTRACT, error)


# --- Consolidated from welcome_delivery_queue.py ---
"""Execute the recipient queue's ordered transition transcripts on symbolic signed objects."""

import json

from .core import ARTIFACTS, Lint, load_contract_json as load_json


WELCOME_QUEUE_VECTOR = "ak.vector.mls.welcome_recipient_delivery_queue.v1"
WELCOME_DELIVERY_QUEUE_FIXTURE = ARTIFACTS / "fixtures/mls-welcome-recipient-delivery-queue-fixture.json"
SCENARIOS = {
    "human_mixed_pages", "parallel_response_loss", "terminal_and_late_replica",
    "agent_policy_and_controller", "agent_endpoint_replacement", "capacity_and_replay",
    "realm_order_and_missing_material", "human_generation_and_revocation",
    "bound_welcome_survives_expiry_offline_restart",
    "page_isolation", "page_expiry_remap", "managed_transfer", "claim_isolation",
}
TERMINAL = {"delivered", "invalidated"}
ACK_WINDOW_MS = 86_400_000


def ack_indices(body):
    """Static validation only. No authority or token lookup is permitted here."""
    if type(body) is not dict or set(body) != {"acknowledgement_token", "acknowledged_indices"}:
        return None
    token, indices = body["acknowledgement_token"], body["acknowledged_indices"]
    if (type(token) is not str or not 1 <= len(token) <= 1024 or
            type(indices) is not list or not 1 <= len(indices) <= 100 or
            any(type(i) is not int or not 0 <= i <= 99 for i in indices) or
            any(left >= right for left, right in zip(indices, indices[1:]))):
        return None
    return indices


class Queue:
    def __init__(self, case, objects):
        self.objects = objects
        self.profile = case["recipient"]
        self.capacity = case["capacity"]
        self.messages = case.get("message_capacity", self.capacity)
        self.headroom = case.get("healthy_headroom", 1)
        self.claims = {}
        self.now = self.lookups = 0
        self.isolated = False
        self.cursors = {}
        self.rows = {}
        self.realm = {}
        self.pages = {}
        self.consumed = {}
        self.auth = "current"
        self.endpoint_active = True
        self.frontier = 0
        self.last_position = 0
        self.online = True

    def cut(self, realm):
        return self.realm.setdefault(realm, {
            "generation": 1, "joined": True, "binding": True,
            "anchored": True, "allowed": True, "revision": 0,
        })

    def occupancy(self):
        return sum(row["state"] not in TERMINAL for row in self.rows.values())

    def quota(self, pending, claims):
        rows = [row for row in self.rows.values() if row["state"] not in TERMINAL] + pending
        realms = list(claims.values()) + [r["realm"] for r in rows if r["kind"] == "mls_welcome"]
        return (sum(r["kind"] == "device_message" for r in rows) <= self.messages and
                len(realms) <= self.capacity and
                all(realms.count(scope) <= self.capacity - self.headroom for scope in set(realms)))

    def gate(self, row):
        if row["kind"] == "device_message":
            return "queued"
        if row["binding"] != self.auth:
            return "invalidated"
        cut = self.cut(row["realm"])
        if (not cut["joined"] or not cut["binding"] or row["generation"] != cut["generation"]
                or row.get("controller_generation", 1) != cut.get("controller_generation", 1)):
            return "invalidated"
        if not (cut["anchored"] and row["material"] and cut["allowed"]):
            return "deferred"
        return "queued"

    def reconcile(self):
        blocked = set()
        last_in_realm = {}
        for row in self.rows.values():  # Immutable insertion order within each Realm.
            if row["state"] in TERMINAL:
                continue
            state = self.gate(row)
            if row["kind"] == "mls_welcome":
                if state == "queued" and row["realm"] in blocked:
                    state = "deferred"
                if state == "deferred":
                    blocked.add(row["realm"])
            if state == "queued" and row["kind"] == "mls_welcome":
                previous = last_in_realm.get(row["realm"], 0)
                if row["position"] <= previous or (row["state"] == "deferred" and row["position"] <= self.frontier):
                    self.last_position += 1
                    row["position"] = self.last_position
                last_in_realm[row["realm"]] = row["position"]
            row["state"] = state

    def enqueue(self, source, names):
        pending = {}
        for name in names:
            obj = self.objects[name]
            if (obj["kind"] not in {"mls_welcome", "device_message"} or
                    self.profile == "managed" and obj["kind"] != "mls_welcome"):
                return "wrong_branch"
            key = obj["identity"]
            previous = self.rows.get(key) or pending.get(key)
            if previous and previous["object"] != name:
                return "duplicate_conflict"
            if not previous:
                pending[key] = dict(obj, object=name, state="queued", material=True)
        if not pending:
            return "duplicate"
        claims = self.claims.copy()
        for key, row in pending.items():
            if row["kind"] == "mls_welcome":
                if source == "replica" and claims.get(key) != row["realm"]:
                    return "missing_reservation"
                claims.pop(key, None)
        if not self.quota(list(pending.values()), claims):
            return "quota_exceeded"
        self.claims = claims
        for key, row in pending.items():
            self.last_position += 1
            row["position"] = self.last_position
            self.rows[key] = row
        self.reconcile()
        return "accepted"

    def read(self, surface, binding, after, limit, page):
        if not self.endpoint_active or binding != self.auth or (surface == "subscribe" and self.profile != "human"):
            return "denied"
        parent = self.cursors.get(after) if after else None
        if after and (not parent or self.now >= parent["expires_at"]):
            return "denied"
        if self.isolated or parent and parent["binding"] != binding:
            return "denied"
        start = parent["end"] if parent else 0
        rows = sorted(self.rows.values(), key=lambda row: row["position"])
        visible = [r for r in rows if r["position"] > start and r["state"] == "queued"
                   and r["binding"] == binding]
        batch = visible[:limit]
        if batch:
            end = batch[-1]["position"]
            self.frontier = max(self.frontier, end)
            if len(batch) < len(visible):
                self.cursors[page] = {"end": end, "binding": binding, "expires_at": self.now + 3_600_000}
            frozen = {"issued_at": self.now, "expires_at": self.now + ACK_WINDOW_MS,
                      "binding": binding, "items": [[r["identity"], r["object"]] for r in batch]}
            if page in self.cursors and frozen["expires_at"] < self.cursors[page]["expires_at"]:
                raise ValueError("acknowledgement expired before continuation")
            if self.pages.setdefault(page, frozen) != frozen:
                raise ValueError("token reuse changed page mapping")
        return {"objects": [r["object"] for r in batch], "more": len(batch) < len(visible)}

    def acknowledge(self, body, binding, durable):
        if self.isolated or not self.endpoint_active:
            return "denied"
        indices = ack_indices(body)
        if indices is None:
            return "schema_violation"
        self.lookups += 1
        token = self.pages.get(body["acknowledgement_token"])
        if (not token or binding != self.auth or token["binding"] != binding or
                self.now >= token["expires_at"] or indices[-1] >= len(token["items"])):
            return "invalid_ack_token"
        selected = [token["items"][i] for i in indices]
        if any(self.rows.get(key, {}).get("object") != obj for key, obj in selected):
            return "temporarily_unavailable"
        if any(key not in durable for key, _ in selected):
            return "client_withholds_ack"
        count = 0
        for key, _ in selected:
            if self.rows[key]["state"] not in TERMINAL:
                self.rows[key]["state"] = "delivered"
                count += 1
        return count

    def change(self, realm, fact):
        cut = self.cut(realm)
        if fact in {"leave_with_leaf", "ban_with_leaf"}:
            if cut["joined"]:
                cut["revision"] += 1
            cut["joined"] = False
        elif fact == "new_join":
            cut["generation"] += 1
            cut["joined"] = True
        else:
            field, value = {
                "controller_left": ("binding", False), "controller_joined": ("binding", True),
                "unanchored": ("anchored", False), "anchored": ("anchored", True),
                "policy_deny": ("allowed", False), "policy_allow": ("allowed", True),
            }[fact]
            cut[field] = value
            if fact == "controller_joined":
                cut["controller_generation"] = cut.get("controller_generation", 1) + 1
        self.reconcile()
        return cut["revision"]

    def step(self, action, args):
        if action == "reserve":
            obj = self.objects[args[0]]
            key = obj["identity"]
            if key in self.rows or key in self.claims:
                return "duplicate"
            claims = {**self.claims, key: obj["realm"]}
            if not self.quota([], claims):
                return "quota_exceeded"
            self.claims = claims
            return "reserved"
        if action == "claim_lost":
            return self.claims.pop(args[0])
        if action == "advance":
            self.now += args[0]
            return self.now
        if action == "lookups":
            return self.lookups
        if action == "managed_page":
            if self.profile == "managed" and any(branch != "mls_welcome" for branch in args):
                self.isolated = True
                return "alert_and_isolate"
            return "accepted"
        if action == "transfer":
            if not args[0]:
                return "activation_refused"
            self.__dict__ = json.loads(json.dumps(vars(self)))
            return "activated"
        if action == "enqueue":
            return self.enqueue(*args)
        if action == "read":
            return self.read(*args)
        if action == "ack":
            return self.acknowledge(*args)
        if action == "change":
            return self.change(*args)
        if action == "inspect":
            return {"states": {k: r["state"] for k, r in self.rows.items()}, "capacity_used": self.occupancy()}
        if action == "material":
            key, available = args
            self.rows[key]["material"] = available
            self.reconcile()
            return self.rows[key]["state"]
        if action == "replace_endpoint":
            self.auth, = args
            self.endpoint_active = True
            self.reconcile()
            return self.occupancy()
        if action == "endpoint_active":
            self.endpoint_active, = args
            return self.occupancy()
        if action == "restart":
            # Restore frozen page order, expiry, reservations and terminal records.
            self.__dict__ = json.loads(json.dumps(vars(self)))
            self.reconcile()
            return self.occupancy()
        if action == "disconnect_governor":
            self.online = False
            return self.occupancy()
        if action == "content_expiry":
            return self.occupancy()
        if action == "consume":
            key, binding, receipt = args
            row = self.rows[key]
            if (self.auth != binding or row["binding"] != binding or not self.endpoint_active
                    or row["kind"] != "mls_welcome" or receipt != row["object"]):
                return "receipt_rejected"
            if key not in self.consumed:
                self.consumed[key] = {"receipt": receipt, "objects": []}
            return self.consumed[key]
        raise ValueError(f"unknown queue action {action}")


def check_welcome_delivery_queue(lint: Lint):
    data = load_json(lint, WELCOME_DELIVERY_QUEUE_FIXTURE)
    if not isinstance(data, dict):
        lint.fail(WELCOME_DELIVERY_QUEUE_FIXTURE, "queue fixture must be an object")
        return
    cases = data.get("cases", [])
    names = [c["case_id"] for c in cases]
    if data.get("covers_vectors") != [WELCOME_QUEUE_VECTOR] or sorted(names) != sorted(SCENARIOS):
        lint.fail(WELCOME_DELIVERY_QUEUE_FIXTURE, "missing or duplicate recipient queue scenario or vector binding")
    for case in cases:
        if not case.get("steps"):
            lint.fail(WELCOME_DELIVERY_QUEUE_FIXTURE, f"{case['case_id']}: missing transition transcript")
            continue
        queue = Queue(case, data["objects"])
        for index, step in enumerate(case["steps"], 1):
            try:
                actual = queue.step(step["action"], step["args"])
                if actual != step["expect"]:
                    raise ValueError(f"expected {step['expect']!r}, got {actual!r}")
            except (KeyError, IndexError, ValueError, TypeError) as exc:
                lint.fail(WELCOME_DELIVERY_QUEUE_FIXTURE, f"{case['case_id']} step {index} ({step['action']}): {exc}")
                break
