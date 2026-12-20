"""Backup-source byte checks after independent native role and storage validation."""
import datetime
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tools.generators.lib.content_history import jcs, unb64

DOMAIN = b'ak.content.backup_source.v1\n'


def protections_digest(registered_slots):
    """The caller projects actual registered typed slots, never arbitrary JSON."""
    if not registered_slots:
        raise ValueError('a backup source requires registered encrypted content')
    paths = []
    for slot in registered_slots:
        if (set(slot) != {'content_path', 'protection'}
                or not slot['content_path'].startswith('/payload/')
                or not slot['protection']['root_refs'] or not slot['protection']['backup_ids']):
            raise ValueError('incomplete registered protection slot')
        paths.append(slot['content_path'])
    if len(set(paths)) != len(paths):
        raise ValueError('duplicate registered content path')
    ordered = sorted(registered_slots, key=lambda row: row['content_path'].encode('utf-8'))
    return 'sha256:' + hashlib.sha256(jcs(ordered)).hexdigest()


def signing_bytes(attestation):
    return DOMAIN + jcs({k: v for k, v in attestation.items() if k != 'signature'})


def verify_backup_source_bytes(attestation, original_event, actual_producer,
                               registered_slots, origin_key, destination, evaluated_at):
    """No storage access, service-history validation or writer authority is implied.

    actual_producer, registered_slots and origin_key must come from independent
    original-event, typed-slot and method-native service qualification.
    """
    if actual_producer['endpoint']['kind'] != 'device':
        raise ValueError('only a Human Account Device supplies an origin backup source')
    actor = actual_producer['actor_id']
    if (actor.get('kind') != 'account'
            or origin_key['station_id'] != actor['account_id']['station_id']
            or origin_key['verification_method'] != attestation['verification_method']
            or attestation['signature']['verification_method'] != attestation['verification_method']
            or set(attestation['signature']) != {'verification_method', 'signature'}):
        raise ValueError('backup source is not the exact owning Station method')
    public = unb64(origin_key['public_key_base64url'])
    signature = unb64(attestation['signature']['signature'])
    if len(signature) != 64:
        raise ValueError('invalid backup source signature width')
    Ed25519PublicKey.from_public_bytes(public).verify(signature, signing_bytes(attestation))
    # This fixture suite uses the SHA-256 Event token. Never accept unsigned
    # annotations as part of the authenticated original.
    from cryptography.exceptions import InvalidSignature
    from tools.generators.lib.content_history import b64
    if 'unsigned' in original_event:
        raise ValueError('unsigned projection cannot establish a backup source')
    proof = original_event['producer_proof']
    body = {k: v for k, v in original_event.items() if k not in ('producer_proof', 'event_id')}
    digest = hashlib.sha256(jcs(body)).digest()
    if original_event['event_id'] != 'ak:event:' + b64(b'\x01' + digest):
        raise ValueError('Event ID does not match the original')
    binding = dict(context='ak.event_proof.v1', actor_id=body['actor_id'],
                   event_digest='sha256:' + digest.hex(),
                   **{k: proof[k] for k in ('verification_method', 'created_at', 'domain', 'audience') if k in proof})
    try:
        Ed25519PublicKey.from_public_bytes(unb64(actual_producer['signature_key_base64url'])).verify(
            unb64(proof['signature']), jcs(binding))
    except (InvalidSignature, KeyError, ValueError) as exc:
        raise ValueError('invalid original producer signature') from exc
    expected = {
        'event_id': original_event['event_id'],
        'producer_verification_method': proof['verification_method'],
        'producer_signature': proof['signature'],
        'producer': actual_producer,
        'effective_scope': original_event['scope_ref'],
        'destination_service_id': destination,
        'protections_digest': protections_digest(registered_slots),
    }
    if (any(attestation[key] != value for key, value in expected.items())
            or actor != original_event.get('executed_by', original_event['actor_id'])):
        raise ValueError('backup source differs from original Event, producer or destination')
    parse = datetime.datetime.fromisoformat
    created, expires, now = map(parse, [attestation['attested_at'], attestation['expires_at'], evaluated_at])
    if not (datetime.timedelta(0) < expires - created <= datetime.timedelta(seconds=300)
            and created <= now < expires):
        raise ValueError('backup source is outside its bounded observation window')


def expand_forward_sources(request, authenticate_version, authorize_use):
    """Expand a schema-validated body. The callbacks must validate native history and each role."""
    result = dict(request)
    table = result.pop('service_resolutions', [])
    backups = request.get('content_backup_sources', [])
    producer = request.get('producer_device_evidence')
    direct = request.get('direct_conversation_founding_forward')
    if (len(table) > (4 if direct is not None else 3) or len(backups) > 2
            or ('service_resolutions' in request and not table)
            or (table and request['submission_kind'] != 'authority_forward')):
        raise ValueError('invalid resolution table')
    used = set()

    def expand(row, field):
        index = row.get('service_resolution_index')
        if type(index) is not int or not 0 <= index < len(table) or index > len(used) or field in row:
            raise ValueError('invalid resolution reference')
        entry = table[index]
        if index == len(used):
            service, version = authenticate_version(entry)
            if not service or service != entry['service_id'] or not version or (service, version) in used:
                raise ValueError('duplicate or unauthenticated service version')
            used.add((service, version))
        if not authorize_use(row, field, entry):
            raise ValueError('service not authorized for this use')
        expanded = dict(row)
        del expanded['service_resolution_index']
        expanded[field] = entry
        return expanded

    if direct is not None:
        if request['submission_kind'] != 'authority_forward' or backups or producer is not None:
            raise ValueError('mixed Direct and ordinary forward')
        devices = direct.get('producer_device_evidences')
        agent = direct.get('producer_agent_evidence')
        if (devices is None) == (agent is None):
            raise ValueError('Direct forwarding requires exactly one producer class')
        if devices is not None:
            if len(devices) != 4:
                raise ValueError('Direct Device proof count must equal four')
            result['direct_conversation_founding_forward'] = dict(
                direct, producer_device_evidences=[expand(row, 'service_resolution') for row in devices])
    if backups:
        result['content_backup_sources'] = [expand(row, 'origin_resolution') for row in backups]
    if producer is not None:
        result['producer_device_evidence'] = expand(producer, 'service_resolution')
    if len(used) != len(table):
        raise ValueError('unused resolution')
    return result


def direct_device_forward_digest(request):
    """Hash the original compact request, never the expanded verification view."""
    name = 'direct_conversation_founding_forward'
    direct = dict(request[name])
    proofs = direct.pop('producer_device_evidences')
    if len(proofs) != 4 or 'producer_agent_evidence' in direct:
        raise ValueError('invalid Direct Device producer')
    return 'sha256:' + hashlib.sha256(jcs({**request, name: direct})).hexdigest()


def verify_direct_forward(request, destination, authenticate_version, authorize_use, verify_original):
    """Check ordered bindings after schema validation. Callers verify each original and historical authority."""
    key = 'direct_conversation_founding_forward'
    view = expand_forward_sources(request, authenticate_version, authorize_use)[key]
    events = [row['event'] for row in view['unit']['events']]
    if len(events) != 4 or len({row['event_id'] for row in events}) != 4:
        raise ValueError('expected four distinct original Events')
    if 'producer_device_evidences' in view:
        digest = direct_device_forward_digest(request)
        for event, proof in zip(events, view['producer_device_evidences'], strict=True):
            auth = proof['event_authorization']
            liveness = proof['endpoint_liveness_attestation']
            if (auth['event_id'] != event['event_id']
                    or auth['verification_method'] != event['producer_proof']['verification_method']
                    or auth['authorization_ref']['event_id'] != liveness['device_authorize_event_id']
                    or auth['destination_service_id'] != destination or auth['forward_body_digest'] != digest
                    or not verify_original(event, proof)):
                raise ValueError('Direct Device authorization mismatch')
    else:
        proof = view['producer_agent_evidence']
        signer = proof['authenticated_signer_evidence']
        for event in events:
            actual = event.get('executed_by', event['actor_id'])
            if (actual['account_id']['principal_id'] != signer['subject_id']
                    or event['producer_proof']['verification_method'] != signer['verification_method']
                    or not verify_original(event, proof)):
                raise ValueError('Direct Agent authorization mismatch')
