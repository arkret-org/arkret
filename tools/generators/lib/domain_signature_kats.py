"""Deterministic vectors for the six LF-separated v1 detached JWS domains."""
from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[3]
SEED = bytes(range(32))
VM = 'did:web:alice.example#device'


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode('ascii')


def unsigned(host, nested=False):
    value = copy.deepcopy(host)
    (value['join_context'] if nested else value).pop('proof', None)
    return value


def build():
    artifacts = ROOT / 'spec/v1/artifacts'
    exact = json.loads((artifacts / 'fixtures/exact-current-state-read-fixture.json').read_text(encoding='utf-8'))
    realm = exact['request']['stream_ref']['realm_id']
    actor = exact['request']['selector']['primary_conflict_domain']['to_ref']
    account = actor['account_id']
    head = exact['valid_outcomes'][0]['value']['effective_stream_head']
    call = 'ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL'
    start, end = '2026-12-06T00:00:00.000Z', '2026-12-06T00:00:30.000Z'
    hosts = [
        ('ak.call.invitation.v1', 'schemas/call-invitation-operations.schema.json#/$defs/invitation_envelope', {
            'inviter_actor_id': actor, 'holder_account_id': account,
            'scope_ref': {'kind': 'realm', 'realm_id': realm}, 'call_id': call,
            'media': {'audio': True, 'video': False, 'screen': False},
            'envelope_digest': 'sha256:' + '1' * 64, 'expires_at': end,
        }, False),
        ('ak.call.invitation.admission.v1', 'schemas/call-invitation-operations.schema.json#/$defs/admission_decision', {
            'request_digest': 'sha256:' + '2' * 64, 'admitted': False,
            'authority_generation': '0', 'evaluated_at': start, 'expires_at': end,
        }, False),
        ('ak.call.voluntary_join.v1', 'schemas/service-operation-dtos.schema.json#/$defs/CallMediaTokenExchangeRequestBody', {
            'scope_ref': {'kind': 'realm', 'realm_id': realm}, 'call_id': call, 'actor_id': actor,
            'endpoint': {'kind':'device', 'device_id': 'ak:device:01964137-0000-7000-8000-000000000000'},
            'focus_id': 'fra-1', 'capability_refs': [],
            'desired_media': {'audio': True, 'video': False, 'screen': False},
            'join_context': {'kind': 'voluntary', 'created_at': start, 'expires_at': end, 'nonce': 'A' * 22},
        }, True),
        ('ak.consent.current_read.v1', 'schemas/consent-operations.schema.json#/$defs/consent_current_read_response_body', {
            'request_digest': 'sha256:' + '3' * 64, 'realm_id': realm,
            'governance_generation': '0', 'effective_stream_head': head,
            'current': {'state': 'never_written'}, 'evaluated_at': start, 'expires_at': end,
        }, False),
    ]
    applet = json.loads((artifacts / 'fixtures/applet-management-source-fixture.json').read_text(encoding='utf-8'))
    hosts.extend((row['domain'], row['schema_ref'], row['unsigned_host'], False) for row in applet['signature_kats'])
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    header = b64(b'{"alg":"Ed25519"}')
    rows = []
    for domain, schema, host, nested in hosts:
        payload = domain.encode('ascii') + b'\n' + canonical(host)
        signing_input = (header + '.' + b64(payload)).encode('ascii')
        proof = {'verification_method': VM, 'jws': header + '..' + b64(key.sign(signing_input))}
        signed = copy.deepcopy(host)
        (signed['join_context'] if nested else signed)['proof'] = proof
        rows.append({'domain': domain, 'schema_ref': schema, 'signed_object': signed,
                     'nested_join_proof': nested, 'prefix_hex': (domain.encode('ascii') + b'\n').hex(),
                     'unsigned_canonical_hex': canonical(host).hex(), 'jws_signing_input_hex': signing_input.hex(),
                     'public_key_hex': public})
    return rows
