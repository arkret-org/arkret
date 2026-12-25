"""Regenerate named JSON primitive KATs from their explicit unsigned inputs."""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'spec/v1/artifacts/fixtures'
NAMES = ['applet-registration-epoch-fixture.json', 'handle-claim-kat.json',
         'encoding-fixture.json', 'blob-content-key-fixture.json', 'mls-roster-client-roles-fixture.json',
         'websocket-binding-fixture.json', 
         'did-binding-digest-fixture.json']


if __package__:
    from tools.generators.lib.reference_json import jcs_text as canonical
else:
    from lib.reference_json import jcs_text as canonical


def sha(value):
    return 'sha256:' + hashlib.sha256(value.encode()).hexdigest()


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip('=')


def nodes(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from nodes(child)
    elif isinstance(value, list):
        for child in value:
            yield from nodes(child)


def replace_values(value, replacements):
    if isinstance(value, dict):
        return {key: replace_values(child, replacements) for key, child in value.items()}
    if isinstance(value, list):
        return [replace_values(child, replacements) for child in value]
    return replacements.get(value, value) if isinstance(value, str) else value


def build(name, source):
    result = copy.deepcopy(source)
    if name == 'applet-registration-epoch-fixture.json':
        positive = result['positive']
        positive['canonical_bytes_utf8'] = canonical(positive['transcript'])
        positive['expected_registration_epoch'] = sha(result['domain_separator_utf8'] + positive['canonical_bytes_utf8'])
    elif name == 'handle-claim-kat.json':
        status = result['status']
        unsigned = {key: value for key, value in status['preimage'].items() if key != 'status_proof'}
        status['expected_digest'] = sha(status['domain'] + '\n' + canonical(unsigned))
        status['preimage']['status_proof']['payload_digest'] = status['expected_digest']
    elif name == 'did-binding-digest-fixture.json':
        result['generated_by'] = 'regenerate_named_primitive_fixtures'
        digest_fields = {
            'normalized_document': 'document_digest',
            'evidence_receipt': 'evidence_digest',
            'policy_snapshot': 'policy_digest',
        }
        for case in result['cases']:
            source_fields = set(case['input'])
            if len(source_fields) != 1 or not source_fields <= digest_fields.keys():
                raise ValueError('DID binding KAT requires one registered canonical input object')
            source_field = next(iter(source_fields))
            encoded = canonical(case['input'][source_field])
            expected = case['expected']
            expected[digest_fields[source_field]] = sha(encoded)
            if 'jcs_utf8' in expected:
                expected['jcs_utf8'] = encoded
            if source_field == 'normalized_document':
                without_aliases = copy.deepcopy(case['input'][source_field])
                del without_aliases['also_known_as']
                without_aliases_and_handle = copy.deepcopy(without_aliases)
                del without_aliases_and_handle['metadata']['primary_handle']
                mutations = (
                    ('removing also_known_as MUST change the digest to ', without_aliases),
                    ('removing both also_known_as and metadata.primary_handle MUST change the digest to ',
                     without_aliases_and_handle),
                )
                for prefix, preimage in mutations:
                    matches = [index for index, assertion in enumerate(case['assertions'])
                               if assertion.startswith(prefix)]
                    if len(matches) != 1:
                        raise ValueError('DID document KAT requires exactly one assertion for each deletion preimage')
                    case['assertions'][matches[0]] = prefix + sha(canonical(preimage))
    elif name == 'encoding-fixture.json':
        for node in nodes(result):
            if 'expected_canonical_bytes_utf8' in node and 'expected_digest' in node:
                node['expected_digest'] = sha(node.get('domain_separator_utf8', '') + node['expected_canonical_bytes_utf8'])
        for node in nodes(result):
            if 'payload_metadata' in node:
                wire = canonical(node['payload_metadata'])
                node['expected_metadata_canonical_bytes_utf8'] = wire
                ciphertext = base64.urlsafe_b64decode(node['ciphertext_base64url'] + '===')
                node['expected_digest'] = 'sha256:' + hashlib.sha256(wire.encode() + ciphertext).hexdigest()
    elif name == 'blob-content-key-fixture.json':
        alias = next(row for row in result['cases'] if row['case_id'] == 'equivalent_refs')
        replacements = {}
        for field, digest_field in [('event_preimage_canonical_bytes_utf8', 'proof_hash'), ('wrong_preimage_utf8', 'wrong_proof_hash')]:
            event = json.loads(alias[field])
            if event.get("kind") == "ak.mls.commit":
                payload = event["payload"]
                for key in ("base_group_state_event_id", "previous_epoch", "next_epoch", "covered_key_access_revision"):
                    if key in payload:
                        source = key.removeprefix("covered_")
                        if str(payload.pop(key)) != str(payload["governance_binding"][source]):
                            raise ValueError(f"MLS Commit coordinate mismatch: {key}")
            event.pop('realm_id', None)
            for node in nodes(event):
                for key in ('governance_generation', 'covered_key_access_revision', 'key_access_revision', 'previous_epoch', 'next_epoch'):
                    if isinstance(node.get(key), int):
                        node[key] = str(node[key])
            preimage = canonical(event)
            digest = sha(preimage)
            replacements[alias[digest_field]] = digest
            alias[field] = preimage
            if field == 'event_preimage_canonical_bytes_utf8':
                replacements[alias['event_id']] = 'ak:event:' + b64(b'\x01' + bytes.fromhex(digest[7:]))
        result = replace_values(result, replacements)
        # The exporter context is JSON; its epoch uses the canonical full-width representation.
        try:
            from tools.artifact_lint.blob_content_key import exporter
        except ImportError:
            from artifact_lint.blob_content_key import exporter
        for kat in result['kats']:
            kat['context']['epoch'] = str(kat['context']['epoch'])
            kat['context_utf8'] = canonical(kat['context'])
            kat['content_key_hex'] = exporter(bytes.fromhex(kat['content_root_hex']), kat['context'], kat['hash']).hex()
    elif name == 'mls-roster-client-roles-fixture.json':
        kat = result['signature_binding_kat']
        for object_name, key_name, domain, seed in [
            ('claim_receipt', 'claim_attestation_signing_key', 'ak.keypackage.peer_claim_receipt.v1\n', bytes(range(32))),
            ('claim_attestation', 'claim_attestation_signing_key', 'ak.keypackage_claim_attestation.v1\n', bytes(range(32))),
            ('manifest', 'manifest_signing_key', 'ak.mls_roster_authority_manifest.v1\n', bytes(range(32, 64))),
        ]:
            key = Ed25519PrivateKey.from_private_bytes(seed)
            kat[key_name]['public_key_base64url'] = b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
            value = kat[object_name]
            unsigned = {key: item for key, item in value.items() if key != 'signature'}
            value['signature']['signature'] = b64(key.sign(domain.encode() + canonical(unsigned).encode()))
        original = next(row["instance"] for row in result["schema_validation_cases"]
                        if row["name"] == "signed_roster_genesis")
        page = original["roster"]
        original["manifest_signing_key"]["public_key_base64url"] = kat["manifest_signing_key"]["public_key_base64url"]
        key = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
        manifest = page["manifest"]
        domain = "ak.mls_roster_authority_manifest.v1"
        unsigned = {k: v for k, v in manifest.items() if k != "signature"}
        manifest["signature"]["signature"] = b64(key.sign((domain + "\n" + canonical(unsigned)).encode()))
    elif name == 'websocket-binding-fixture.json':
        case = next(row for row in result['frame_schema_cases'] if row['name'] == 'signal_data')
        frame = json.loads(case['wire_utf8'])
        envelope = frame['payload']
        proof = envelope['proof']
        proof.pop('envelope_digest', None)
        unsigned = {k:v for k,v in envelope.items() if k != 'proof'}
        transcript = dict(context='ak.signal_proof.v1', envelope_digest=sha(canonical(unsigned)),
                          created_at=envelope['sent_at'], verification_method=proof['verification_method'])
        transcript.update({k: envelope[k] for k in ('sender_actor_id', 'sender_device_id') if k in envelope})
        transcript.update({k: proof[k] for k in ('domain','audience') if k in proof})
        signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        frame['delivery_authority']['key']['public_key_base64url'] = b64(signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        proof['signature'] = b64(signer.sign(b'ak.signal_proof.v1\n' + canonical(transcript).encode()))
        case['wire_utf8'] = canonical(frame)
        from tools.generators.lib.recovery_commit_kat import SEED, digest, jcs, sign_commit, typed
        row = next(r for r in result['frame_schema_cases'] if r['name'] == 'events_data')
        original = row['wire_utf8']
        frame = json.loads(original)
        event = frame['payload']['payload']['event']
        proof = event['producer_proof']
        key = Ed25519PrivateKey.from_private_bytes(SEED)
        if b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)) != result['event_filter_basis']['verification_keys'][proof['verification_method']]:
            raise ValueError("wrong WebSocket test key")
        body = {k:v for k,v in event.items() if k not in ('producer_proof','event_id')}
        binding = dict(context="ak.event_proof.v1", event_digest=digest(body),
                       actor_id=body['actor_id'], verification_method=proof['verification_method'],
                       created_at=proof['created_at'])
        proof['signature'] = b64(key.sign(b'ak.event_proof.v1\n' + jcs(binding)))
        event['event_id'] = typed('event', body)
        fact = result['event_filter_basis']['verified_account_device_fact']
        fact['event_id'] = event['event_id']
        commit = frame['payload']['payload']['commit']
        commit['event_id'] = event['event_id']
        commit['producer_signer_fact_digest'] = digest(fact)
        commit['signature'] = sign_commit(commit)
        commit['commit_id'] = typed('stream_commit', {k: v for k, v in commit.items() if k not in ('commit_id', 'signature')})
        row['wire_utf8'] = canonical(frame)
        for negative in result['wire_negative_cases']:
            if negative.get('wire_utf8') == original or negative.get('name') == 'events_data_unselected_stream_rejected':
                negative['wire_utf8'] = row['wire_utf8']
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    drift = []
    for name in NAMES:
        path = FIXTURES / name
        source = json.loads(path.read_text(encoding='utf-8'))
        expected = build(name, source)
        if expected != source:
            if args.check:
                drift.append(name)
            else:
                path.write_text(json.dumps(expected, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')
    if drift:
        print('Named primitive KAT drift: ' + ', '.join(drift))
        return 1
    print('Named primitive KATs: canonical inputs, digests, exporter keys and real Ed25519 signatures regenerated')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
