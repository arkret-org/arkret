"""Generate deterministic Call current conformance bytes, never live admission."""

from __future__ import annotations

from tools.checks.snapshot_pages import checkpoint_core
import argparse
import copy
import hashlib
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.generators.lib.call_recording_codec import ALGORITHM, CODEC_CASES, LABEL, TRANSCRIPT_LABEL, seal
from tools.generators.regenerate_detached_object_signature_kat import (
    KEY_A_SEED, KEY_B_SEED, OLD_VM, b64u, jcs, make_signature, public_key,
)

ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / 'spec/v1/artifacts/fixtures/call-current-fixture.json'
VECTOR = 'ak.vector.call_state.compact_current.v1'
T = '2026-09-20T00:00:00.000Z'
DEVICE = 'ak:device:01964137-0000-7000-8000-000000000001'
ISSUER_VM = 'did:web:media.example#issuer-1'
PRODUCER_VM = 'did:web:alice.example#' + DEVICE
ACTOR = {'kind': 'account', 'account_id': {
    'principal_id': 'ak:did_core:web:alice.example',
    'station_id': 'ak:did_core:web:station.example',
}}
OTHER = copy.deepcopy(ACTOR)
OTHER['account_id']['station_id'] = 'ak:did_core:web:other-station.example'


def call_write_indices():
    registry = json.loads((ROOT / 'spec/v1/artifacts/registry/contract-registry.json').read_text(encoding='utf-8'))
    event_row = next(row for row in registry['event_kind_registry']['event_kinds'] if row['event_kind'] == 'ak.call.state')
    return {row['state_family'][5:]: index for index, row in enumerate(event_row['state_writes'])
            if row['state_family'] in ('call_roster', 'call_moderation')}


def typed_id(kind, unsigned):
    return 'ak:' + kind + ':' + b64u(b'\x01' + hashlib.sha256(jcs(unsigned)).digest())


def revision(commit):
    return {k: commit[k] for k in ('commit_id', 'stream_position')}


def source(row, axis, index):
    return {'tag_id': row['event']['event_id'] + ':' + str(index),
            'source_commit': copy.deepcopy(row['commit']),
            'value': copy.deepcopy(row['event']['payload'][axis + '_delta'])}


def target(delta, axis):
    if axis == 'roster':
        value = delta['participant'] if delta['operation'] == 'join' else delta
        return jcs([value['actor_id'], value['endpoint']])
    value = delta['removal'] if delta['operation'] == 'remove_participant' else delta
    action = value.get('action', 'ban')
    return jcs([action, value['actor_id'], value.get('endpoint')])


def project(prior, row, axis, index, issuer_key):
    """Reference reducer used only by the specification fixture and lint."""
    entries = copy.deepcopy(prior['entries']) if prior else []
    current = source(row, axis, index)
    delta = current['value']
    key = target(delta, axis)
    if delta['operation'] in ('leave', 'restore_participant'):
        if prior is None or delta['expected_commit_id'] != prior['last_source']['source_commit']['commit_id']:
            raise ValueError('stale axis revision')
        if not any(target(e['value'], axis) == key for e in entries):
            raise ValueError('unknown target')
    entries = [e for e in entries if target(e['value'], axis) != key]
    if delta['operation'] in ('join', 'remove_participant'):
        entry = copy.deepcopy(current)
        if axis == 'roster' and 'participant_binding' in delta['participant']:
            entry['participant_signing_key'] = {'public_key_base64url': issuer_key}
        entries.append(entry)
    return {'entries': sorted(entries, key=lambda e: e['tag_id']), 'last_source': current}


def participant(call_id, actor, serial):
    value = {'actor_id': copy.deepcopy(actor), 'endpoint': {'kind': 'device', 'device_id': DEVICE}, 'joined_at': T,
             'participant_id': 'ak:rtc_participant:01964137-0000-7000-8000-' + f'{serial:012d}',
             'focus_handle': 'fra-1', 'media': {'audio_enabled': True, 'video_enabled': False, 'screen_share_enabled': False}}
    binding = {'expires_at': '2026-09-20T00:10:00.000Z', 'issuer_kid': ISSUER_VM}
    fields = {k: value[k] for k in ('actor_id', 'endpoint', 'participant_id', 'focus_handle', 'media')}
    fields.update(scope_ref=STREAM, call_id=call_id, **binding)
    binding['signature'] = b64u(Ed25519PrivateKey.from_private_bytes(KEY_B_SEED).sign(
        b'ak.media.participant_binding.v1\n' + jcs(fields)))
    value['participant_binding'] = binding
    return value


REALM = typed_id('realm', {'fixture': 'call_current_realm'})
STREAM = {'kind': 'realm', 'realm_id': REALM}


def event(payload, position, kind='ak.call.state', authorization_ref=None, service_producer=False, *, participant=None):
    created_at = (datetime.fromisoformat(T.replace('Z', '+00:00')) + timedelta(milliseconds=position)).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
    body = {'kind': kind, 'scope_ref': STREAM,
            'actor_id': ACTOR, 'created_at': created_at, 'payload': payload}
    producer_vm = PRODUCER_VM
    signer = Ed25519PrivateKey.from_private_bytes(KEY_B_SEED)
    if participant:
        scope, actor, producer_vm, signer = participant
        body = {'kind': kind, 'scope_ref': scope, 'actor_id': actor, 'created_at': created_at, 'payload': payload}
    if service_producer:
        body['executed_by'] = {'kind': 'service', 'service_id': 'ak:did_core:web:media.example'}
        body['applet_id'] = 'ak:applet:01964137-0000-7000-8000-000000000007'
        producer_vm = 'did:web:media.example#recording-key'
    if authorization_ref is not None:
        body['authorization_ref'] = authorization_ref
    digest = 'sha256:' + hashlib.sha256(jcs(body)).hexdigest()
    binding = {'context': 'ak.event_proof.v1', 'event_digest': digest, 'actor_id': body['actor_id'],
               'verification_method': producer_vm, 'created_at': created_at}
    sig = b64u(signer.sign(b"ak.event_proof.v1\n" + jcs(binding)))
    return {**body, 'event_id': typed_id('event', body), 'producer_proof': {
        'verification_method': producer_vm,
        'created_at': created_at, 'signature': sig}}


def sign_snapshot(snapshot):
    unsigned = checkpoint_core(snapshot)
    value = {'snapshot_id': typed_id('realm_snapshot', unsigned), **unsigned}
    signature, _ = make_signature('ak.realm_snapshot_signature.v1', value, OLD_VM, KEY_A_SEED)
    return {**value, 'signature': signature, 'current_state_entries': snapshot['current_state_entries']}


def capture_fixture(call_id, previous):
    """Signed capture sources and whole currents, separate from roster fixtures."""
    rows, checkpoints = [], []
    axes = {}
    start = None
    call_scope = {'kind': 'call', 'parent_scope': copy.deepcopy(STREAM), 'call_id': call_id}
    recording_source = {
        'boundary': 'Qualified public winning MLS state and public exporter secret for reference bytes; not native MLS, authority, storage or HTTP proof.',
        'effective_scope': call_scope,
        'genesis_event_id': typed_id('event', {'fixture': 'recording_mls_genesis', 'scope_ref': call_scope}),
        'group_state_event_ref': typed_id('event', {'fixture': 'recording_winning_mls_state', 'scope_ref': call_scope, 'epoch': '7'}),
        'epoch': '7', 'focus_handle': 'fra-1', 'exporter_secret': b64u(bytes(range(80, 112))),
    }
    key_ref = {'algorithm': 'MLS', 'group_state_ref': recording_source['group_state_event_ref']}
    recording_kat = None
    transcript_kat = None
    root_ref = {'kind': 'realm_root', 'realm_id': REALM,
                'authority_event_id': typed_id('event', {'fixture': 'capture_authority'}),
                'authority_generation': '1'}
    grant_body = {'schema': 'ak.schema.capability.v1', 'realm_id': REALM,
                  'issuer_actor_id': ACTOR, 'subject': ACTOR,
                  'actions': ['ak.call.record', 'ak.call.transcribe'],
                  'resources': [{'kind': 'realm', 'realm_id': REALM}], 'constraints': [],
                  'issued_at': T, 'issuer_authority_refs': [root_ref]}
    grant_event = event({'grant': grant_body}, 19, 'ak.capability.grant')
    grant_id = grant_event['event_id'].replace('ak:event:', 'ak:grant:')
    grant_core = {'stream_ref': STREAM, 'stream_position': 19,
                  'previous_commit_id': previous, 'event_id': grant_event['event_id'],
                  'governance_generation': '1', 'authority_ref': root_ref['authority_event_id'],
                  'committed_at': grant_event['created_at']}
    grant_commit = {'commit_id': typed_id('stream_commit', grant_core), **grant_core}
    grant_commit['signature'], _ = make_signature('ak.stream_commit_signature.v1', grant_commit, OLD_VM, KEY_A_SEED)
    previous = grant_commit['commit_id']
    grant_current = {**copy.deepcopy(grant_body), 'id': grant_id, 'authority_depth': 1,
                     'authority_root_ref': root_ref, 'status': 'active'}
    def append(payload, kind='ak.call.state'):
        nonlocal previous, start
        position = 20 + len(rows)
        service_producer = any(payload.get(capture + '_transition', {}).get('to') in ('ready', 'failed')
                               for capture in ('recording', 'transcript'))
        ev = event({'call_id': call_id, **payload}, position, kind, authorization_ref=grant_id if kind == 'ak.call.recording.start' or service_producer else None, service_producer=service_producer)
        core = {'stream_ref': STREAM, 'stream_position': position,
                'previous_commit_id': previous, 'event_id': ev['event_id'],
                'governance_generation': "1", 'authority_ref': typed_id('event', {'fixture': 'capture_authority'}),
                'committed_at': ev['created_at']}
        commit = {'commit_id': typed_id('stream_commit', core), **core}
        commit['signature'], _ = make_signature('ak.stream_commit_signature.v1', commit, OLD_VM, KEY_A_SEED)
        previous = commit['commit_id']
        row = {'event': ev, 'commit': commit}
        rows.append(row)
        if kind == 'ak.call.recording.start':
            start = ev['event_id']
            capture = payload['capture_kind']
            segment = payload['recording_id']
            details = copy.deepcopy(payload['capture_metadata'])
            details[capture + '_start_event_id'] = start
            axes[(capture + '_state', segment)] = ('transcribing' if capture == 'transcript' else 'recording', commit)
            axes[(capture + '_artifact', segment)] = ({'status': 'pending', 'details': details}, commit)
        else:
            capture = 'recording' if 'recording_transition' in payload else 'transcript'
            transition = payload[capture + '_transition']
            segment = transition['recording_id']
            if transition['to'] == 'stopped':
                axes[(capture + '_state', segment)] = ('stopped', commit)
            else:
                axes[(capture + '_artifact', segment)] = ({'status': transition['to'], 'details': copy.deepcopy(transition['capture_metadata'])}, commit)
        currents = [{'selector': {'kind': 'call_' + family, 'call_id': call_id, 'recording_id': segment},
                     'revision': revision(c), 'value': copy.deepcopy(value)}
                    for (family, segment), (value, c) in sorted(axes.items())]
        checkpoints.append({'current_state_entries': currents, 'source_head': {'stream_ref': STREAM, **revision(commit)}})
        return row
    producer = {'kind': 'media_service', 'service_id': 'ak:did_core:web:media.example'}
    for capture, failed in [('recording', False), ('transcript', False), ('recording', True), ('transcript', True)]:
        segment = capture + ('-failed' if failed else '-segment')
        metadata = {'retention': {'consent_confirmed': True, 'retention_expires_at': '2027-09-20T00:00:00.000Z'}}
        metadata = {'key_ref': copy.deepcopy(key_ref), **metadata}
        opening = append({'recording_id': segment, 'capture_producer': producer,
                          'capture_kind': capture, 'recording_media_kind': 'audio', 'visible_notice': True,
                          'capture_metadata': metadata},
                         'ak.call.recording.start')
        stopped = append({capture + '_transition': {'recording_id': segment, 'from': 'recording' if capture == 'recording' else 'transcribing', 'to': 'stopped'}})
        if failed:
            details = {capture + '_start_event_id': opening['event']['event_id'], capture + '_stop_event_id': stopped['event']['event_id'],
                       'failure_reason_code': 'storage_failed'}
            append({capture + '_transition': {'recording_id': segment, 'from': 'stopped', 'to': 'failed',
                    'expected_commit_id': opening['commit']['commit_id'], 'capture_metadata': details}})
            continue
        if capture == 'recording':
            artifact = {'schema': 'ak.schema.call_recording_artifact.v1', 'scope_ref': STREAM, 'call_id': call_id,
                'recording_id': segment, 'recording_start_event_id': opening['event']['event_id'],
                'blob_ref': 'ak:blob:' + b64u(b'\x01' + hashlib.sha256(b'encrypted capture fixture').digest()),
                'size_bytes': len(b'encrypted capture fixture'), 'duration_ms': 12, 'media_type': 'audio/ogg',
                'encryption': {'encryption_algorithm': ALGORITHM,
                    'exporter_label': LABEL, 'context': {'scope_ref': STREAM, 'call_id': call_id,
                    'focus_handle': 'fra-1', 'recording_id': segment, 'media_service_id': 'ak:did_core:web:media.example',
                    'recording_start_event_id': opening['event']['event_id']},
                    'key_ref': copy.deepcopy(key_ref), 'nonce_prefix': b64u(bytes(range(19))), 'segment_bytes': 1024},
                'retention': copy.deepcopy(opening['event']['payload']['capture_metadata']['retention']),
                'produced_by': producer, 'recording_initiator_capability_grant_id': grant_id,
                'created_at': rows[-1]['event']['created_at']}
            plaintext = bytes(index % 251 for index in range(1041))
            artifact, expected = seal(plaintext, artifact, opening['event'], recording_source)
            vectors = [{'name': 'multi_segment', 'plaintext': b64u(plaintext), 'artifact': copy.deepcopy(artifact), 'expected': expected}]
            for name, length in [('empty', 0), ('single_octet', 1), ('exact_segment', 1024)]:
                varied = copy.deepcopy(artifact)
                varied['encryption']['nonce_prefix'] = b64u(hashlib.sha256(('public test prefix: ' + name).encode()).digest()[:19])
                raw = bytes(index % 251 for index in range(length))
                varied, expected = seal(raw, varied, opening['event'], recording_source)
                vectors.append({'name': name, 'plaintext': b64u(raw), 'artifact': varied, 'expected': expected})
            recording_kat = {'boundary': 'Real RFC 9420 MLS-Exporter and XChaCha20-Poly1305 STREAM bytes over explicit qualified source inputs. Alternate unpublished codec vectors, not native admission or cryptographic consent.',
                'qualified_source': recording_source, 'start_event': copy.deepcopy(opening['event']), 'vectors': vectors}
            append({'recording_transition': {'recording_id': segment, 'from': 'stopped', 'to': 'ready',
                    'expected_commit_id': opening['commit']['commit_id'], 'capture_metadata': {'artifact': artifact}}})
        else:
            start_id = opening['event']['event_id']
            artifact = {
                'schema': 'ak.schema.call_transcript_artifact.v1', 'scope_ref': STREAM,
                'call_id': call_id, 'recording_id': segment, 'transcript_start_event_id': start_id,
                'media_type': 'text/plain', 'language': 'en',
                'encryption': {'encryption_algorithm': ALGORITHM, 'exporter_label': TRANSCRIPT_LABEL,
                    'context': {'scope_ref': STREAM, 'call_id': call_id, 'focus_handle': 'fra-1',
                           'recording_id': segment, 'media_service_id': 'ak:did_core:web:media.example',
                           'transcript_start_event_id': start_id},
                    'key_ref': copy.deepcopy(key_ref),
                    'nonce_prefix': b64u(hashlib.sha256(b'public transcript fixture prefix').digest()[:19]),
                    'segment_bytes': 1024},
                'retention': copy.deepcopy(metadata['retention']),
                'produced_by': producer,
                'transcript_initiator_capability_grant_id': grant_id, 'created_at': rows[-1]['event']['created_at'],
            }
            plaintext = b'Transcript STREAM conformance. ' * 40
            artifact, expected = seal(plaintext, artifact, opening['event'], recording_source)
            transcript_kat = {'qualified_source': recording_source, 'start_event': copy.deepcopy(opening['event']),
                              'plaintext': b64u(plaintext), 'artifact': artifact, 'expected': expected}
            append({'transcript_transition': {'recording_id': segment, 'from': 'stopped', 'to': 'ready',
                    'expected_commit_id': opening['commit']['commit_id'], 'capture_metadata': {'artifact': artifact}}})
    return {'original_rows': rows, 'checkpoints': checkpoints,
            'initiator_grant_source': {'event': grant_event, 'commit': grant_commit, 'current': grant_current},
            'recording_codec_kat': recording_kat,
            'transcript_codec_kat': transcript_kat,
            'cases': ['start_atomic_pending', 'stop_does_not_publish_result', 'result_cas_uses_artifact_revision',
                      'terminal_result_keeps_stopped', 'stale_result_guard_rejected', 'stop_guard_forbidden',
                      'ready_metadata_is_artifact_only', 'no_result_guard_in_current', 'transcript_kind_isolation']}


def build_fixture():
    indices = call_write_indices()
    create = event({'initial_state': 'ringing'}, 1, 'ak.call.create')
    call_id = create['event_id'].replace('ak:event:', 'ak:call:')
    rows, checkpoints, axes = [], [], {}
    previous = typed_id('stream_commit', {'fixture': 'known_genesis_anchor'})
    def append(payload, kind='ak.call.state'):
        nonlocal previous
        pos = len(rows) + 1
        ev = create if kind == 'ak.call.create' else event({'call_id': call_id, **payload}, pos)
        core = {'stream_ref': STREAM, 'stream_position': pos,
                'previous_commit_id': previous, 'event_id': ev['event_id'],
                'governance_generation': "1", 'authority_ref': create['event_id'], 'committed_at': ev['created_at']}
        commit = {'commit_id': typed_id('stream_commit', core), **core}
        signature, _ = make_signature('ak.stream_commit_signature.v1', commit, OLD_VM, KEY_A_SEED)
        commit['signature'] = signature
        previous = commit['commit_id']
        row = {'commit': commit, 'event': ev}
        rows.append(row)
        if kind == 'ak.call.state':
            for axis, index in indices.items():
                if axis + '_delta' in payload:
                    axes[axis] = project(axes.get(axis), row, axis, index, public_key(KEY_B_SEED))
        entries = [{
            'selector': {'kind': 'call_state', 'call_id': call_id}, 'revision': revision(rows[0]['commit']), 'value': {'from': None, 'to': 'ringing'},
        }]
        if len(rows) >= 2:
            entries.append({'selector': {'kind': 'call_focus', 'call_id': call_id},
                            'revision': revision(rows[1]['commit']),
                            'value': {'call_topology_kind': 'sfu', 'session_focus': 'fra-1'}})
        for axis in ('roster', 'moderation'):
            if axis in axes:
                entries.append({'selector': {'kind': 'call_' + axis, 'call_id': call_id},
                                'revision': revision(axes[axis]['last_source']['source_commit']),
                                'value': copy.deepcopy(axes[axis])})
        snapshot = sign_snapshot({
            'realm_id': REALM, 'governance_generation': "1",
            'visible_stream_heads': [{'stream_ref': STREAM, **revision(commit)}],
            'current_state_entries': entries,
            'retention_and_history_floor': {'history_access': 'since_join', 'stream_floors': [
                {'stream_ref': STREAM, 'oldest_position': min(3, pos)}]}, 'created_at': ev['created_at'],
        })
        checkpoints.append(snapshot)
    def remove(actor, action):
        removal = {'actor_id': actor, 'action': action,
                   'removed_by': ACTOR['account_id']['principal_id'], 'removed_at': T}
        if action == 'kick':
            removal['endpoint'] = {'kind': 'device', 'device_id': DEVICE}
        return {'operation': 'remove_participant', 'removal': removal}
    append({}, 'ak.call.create')
    append({'focus': {'call_topology_kind': 'sfu', 'session_focus': 'fra-1'}})
    append({'roster_delta': {'operation': 'join', 'participant': participant(call_id, ACTOR, 1)}})
    append({'roster_delta': {'operation': 'join', 'participant': participant(call_id, OTHER, 2)}})
    append({'moderation_delta': remove(OTHER, 'ban')})
    append({'moderation_delta': {'operation': 'restore_participant', 'actor_id': OTHER,
            'restored_by': ACTOR['account_id']['principal_id'], 'restored_at': T,
            'expected_commit_id': revision(axes['moderation']['last_source']['source_commit'])['commit_id']}})
    append({'moderation_delta': remove(ACTOR, 'kick')})
    append({'roster_delta': {'operation': 'join', 'participant': participant(call_id, ACTOR, 3)}})
    for actor in (OTHER, ACTOR):
        append({'roster_delta': {'operation': 'leave', 'actor_id': actor, 'endpoint': {'kind': 'device', 'device_id': DEVICE},
                                'expected_commit_id': revision(axes['roster']['last_source']['source_commit'])['commit_id']}})
    append({'moderation_delta': remove(OTHER, 'ban'),
            'roster_delta': {'operation': 'join', 'participant': participant(call_id, ACTOR, 4)}})
    restore_event = event({'call_id': call_id, 'moderation_delta': {
        'operation': 'restore_participant', 'actor_id': OTHER,
        'restored_by': ACTOR['account_id']['principal_id'], 'restored_at': T,
        'expected_commit_id': revision(axes['moderation']['last_source']['source_commit'])['commit_id'],
    }}, 12)
    restore_core = {'stream_ref': STREAM, 'stream_position': 12,
                    'previous_commit_id': rows[-1]['commit']['commit_id'],
                    'event_id': restore_event['event_id'], 'governance_generation': "1",
                    'authority_ref': create['event_id'], 'committed_at': restore_event['created_at']}
    restore_commit = {'commit_id': typed_id('stream_commit', restore_core), **restore_core}
    restore_commit['signature'], _ = make_signature('ak.stream_commit_signature.v1', restore_commit, OLD_VM, KEY_A_SEED)
    followup_rows = {'restore_preserves_kick': {'event': restore_event, 'commit': restore_commit}}
    context = {'account_id': ACTOR['account_id'], 'station_base_url': 'https://station.example',
               'session_epoch': 1, 'realm_id': REALM, 'stream_ref': STREAM, 'call_id': call_id,
               'current_generation': 1, 'known_head': revision(rows[2]['commit'])}
    return {
          'runner': {'kind': 'named_suite', 'entrypoint': 'ak.suite.call_state.compact_current.v1'},
        'generated_by': 'generate_call_current_fixture', 'covers_vectors': [VECTOR],
        'security_evidence': [
            {
                'vector': VECTOR,
                'clause_id': 'AK-NC-021',
                'decision_points': [
                    {
                        'id': 'whole_axis_roster_and_moderation_current_cas',
                        'requirement': 'Roster and moderation currents hold complete effective entries plus last_source, advance whole-axis revision on empty leave/restore, preserve kick across restore, and isolate full ActorId Station targets.',
                        'evidence': [
                            '/cases/@case_id=empty_roster_latest_leave/expected',
                            '/cases/@case_id=empty_moderation_latest_restore/expected',
                            '/cases/@case_id=restore_preserves_kick/expected',
                            '/cases/@case_id=full_actor_station_isolation/expected',
                            '/cases/@case_id=stale_leave_revision/expected',
                            '/cases/@case_id=stale_restore_revision/expected',
                        ],
                    },
                    {
                        'id': 'participant_issuer_key_and_snapshot_trust_boundary',
                        'requirement': 'Each effective SFU participant binding retains its historical issuer key while ordinary Snapshot reads enforce complete context and omission trust boundaries.',
                        'evidence': [
                            '/cases/@case_id=below_floor_current_binding_key/expected',
                            '/cases/@case_id=wrong_historical_issuer_key/expected',
                            '/cases/@case_id=omission_unsigned/expected',
                            '/cases/@case_id=omission_resigned_ordinary_trust_boundary/expected',
                            '/cases/@case_id=omission_resigned_complete_replica/expected',
                        ],
                    },
                    {
                        'id': 'capture_lifecycle_and_artifact_axis_cas',
                        'requirement': 'Capture start atomically initializes pending state, stop is one-way without guard, and ready/failed transitions check expected_commit_id against the artifact axis with signed recording/transcript artifacts.',
                        'evidence': [
                            '/capture_transcripts/cases',
                            '/capture_transcripts/initiator_grant_source',
                            '/capture_transcripts/recording_codec_kat',
                            '/capture_transcripts/transcript_codec_kat',
                        ],
                    },
                ],
            }
        ],
        'description': 'Synthetic full ActorId conformance transcripts. Actual Ed25519 Event, Commit, Snapshot and participant signatures; no live native DID authority, admission transaction, production performance or joint acceptance is claimed. The known genesis anchor and issuer authority keys are explicit fixture inputs. A below-floor current source does not authorize historical Event disclosure.',
        'test_keys': {'governance_public_key_b64u': public_key(KEY_A_SEED),
                      'producer_public_key_b64u': public_key(KEY_B_SEED),
                      'issuer_public_key_b64u': public_key(KEY_B_SEED)},
        'issuer_authority_input': {'verification_method': ISSUER_VM, 'accepted_at': T,
                                   'public_key_base64url': public_key(KEY_B_SEED)},
        'request_context': context, 'response_context': copy.deepcopy(context), 'write_indices': indices,
        'original_rows': rows, 'checkpoints': checkpoints, 'followup_rows': followup_rows,
        'capture_transcripts': capture_fixture(call_id, rows[-1]['commit']['commit_id']),
        'cases': [
            {'case_id': name, 'name': name, 'vector': VECTOR, 'expected': outcome, **({'checkpoint': 7, 'omit_entry': 'non_last_source'} if name in ('omission_unsigned', 'omission_resigned_ordinary_trust_boundary', 'omission_resigned_complete_replica') else {})}
            for name, outcome in [
                ('complete_cold_recovery', 'accept'), ('empty_roster_latest_leave', 'accept'),
                ('empty_moderation_latest_restore', 'accept'), ('unwritten_axis_absent', 'accept'),
                ('two_axes_one_commit_distinct_dots', 'accept'), ('same_revision_same_bytes', 'accept'),
                ('below_floor_current_binding_key', 'accept'), ('kick_old_leg', 'reject'),
                ('kick_later_legal_join', 'accept'), ('restore_preserves_kick', 'accept'),
                ('full_actor_station_isolation', 'accept'), ('stale_leave_revision', 'reject'),
                ('stale_restore_revision', 'reject'), ('partial_value', 'reject'),
                ('accumulated_assertions', 'reject'), ('missing_last_source', 'reject'),
                ('missing_issuer_key', 'reject'), ('wrong_historical_issuer_key', 'reject'),
                ('wrong_binding_actor_station', 'reject'), ('wrong_binding_device', 'reject'),
                ('wrong_binding_participant', 'reject'), ('wrong_binding_media', 'reject'),
                ('wrong_scope', 'reject'), ('wrong_call', 'reject'), ('wrong_source_position', 'reject'),
                ('wrong_source_event', 'reject'), ('wrong_dot_index', 'reject'),
                ('duplicate_target', 'reject'), ('duplicate_position', 'reject'),
                ('source_after_axis_revision', 'reject'), ('revision_not_last_source', 'reject'),
                ('rollback_head', 'reject'), ('same_revision_different_value', 'reject'),
                ('old_tenure_as_current', 'reject'), ('historical_exact_basis', 'accept_historical'),
                ('wrong_historical_ref', 'reject'), ('wrong_authenticated_account', 'reject'),
                ('wrong_local_session', 'reject'), ('revoked_current_permission', 'unavailable'),
                ('missing_source_material', 'unavailable'), ('exact_history_below_floor', 'unavailable'),
                ('producer_signature_tampered', 'reject'), ('commit_signature_tampered', 'reject'),
                ('snapshot_signature_tampered', 'reject'), ('omission_unsigned', 'reject'),
                ('omission_resigned_ordinary_trust_boundary', 'accept'),
                ('omission_resigned_complete_replica', 'reject'), ('wrong_member_complete_replica', 'reject'),
            ] + CODEC_CASES
        ],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    fixture = build_fixture()
    if args.check:
        if json.loads(DEST.read_text(encoding='utf-8')) != fixture:
            raise SystemExit('Call current fixture drift')
        print('Call current deterministic fixture matches')
    else:
        DEST.write_text(json.dumps(fixture, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')
        print('Generated Call current cryptographic transcripts')


if __name__ == '__main__':
    main()
