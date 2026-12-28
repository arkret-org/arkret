import hashlib

from tools.generators.lib.content_history import jcs, unb64

def expand_forward_sources(request, authenticate_version, authorize_use):
    """Expand a schema-validated body. The callbacks must validate native history and each role."""
    result = dict(request)
    resolution = result.pop('producer_service_resolution', None)
    producer = request.get('producer_device_evidence')
    direct = request.get('direct_conversation_founding_forward')
    if 'producer_service_resolution' in request and not isinstance(resolution, dict):
        raise ValueError('invalid producer resolution')
    used = False

    def expand(row, field):
        nonlocal used
        entry = resolution
        if used or entry is None or field in row or request['submission_kind'] != 'authority_forward':
            raise ValueError('missing or misplaced producer resolution')
        service, version = authenticate_version(entry)
        if not service or service != entry['service_id'] or not version:
            raise ValueError('unauthenticated service version')
        used = True
        if not authorize_use(row, field, entry):
            raise ValueError('service not authorized for this use')
        expanded = dict(row)
        expanded[field] = entry
        return expanded

    if direct is not None:
        if request['submission_kind'] != 'authority_forward' or producer is not None:
            raise ValueError('mixed Direct and ordinary forward')
        device = direct.get('producer_device_evidence')
        agent = direct.get('producer_agent_evidence')
        if (device is None) == (agent is None):
            raise ValueError('Direct forwarding requires exactly one producer class')
        if device is not None:
            result['direct_conversation_founding_forward'] = dict(
                direct, producer_device_evidence=expand(device, 'service_resolution'))
    if producer is not None:
        result['producer_device_evidence'] = expand(producer, 'service_resolution')
    if used != (resolution is not None):
        raise ValueError('unused resolution')
    return result


def direct_device_forward_digest(request):
    """Hash the original compact request, never the expanded verification view."""
    name = 'direct_conversation_founding_forward'
    direct = dict(request[name])
    proof = direct.pop('producer_device_evidence')
    if not isinstance(proof, dict) or 'producer_agent_evidence' in direct:
        raise ValueError('invalid Direct Device producer')
    return 'sha256:' + hashlib.sha256(jcs({**request, name: direct})).hexdigest()


def verify_direct_forward(request, destination, authenticate_version, authorize_use, verify_original):
    """Check ordered bindings after schema validation. Callers verify each original and historical authority."""
    key = 'direct_conversation_founding_forward'
    view = expand_forward_sources(request, authenticate_version, authorize_use)[key]
    events = [row['event'] for row in view['unit']['events']]
    if len(events) != 5 or len({row['event_id'] for row in events}) != 5:
        raise ValueError('expected five distinct original Events')
    if 'producer_device_evidence' in view:
        digest = direct_device_forward_digest(request)
        proof = view['producer_device_evidence']
        auth = proof['founding_unit_device_authorization']
        liveness = proof['endpoint_liveness_attestation']
        if auth['event_ids'] != [event['event_id'] for event in events]:
            raise ValueError('Direct Device event order mismatch')
        for event in events:
            if (auth['verification_method'] != event['producer_proof']['verification_method']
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
