"""Verify the closed surviving atomic admission and replication branches."""
from __future__ import annotations
from .core import ARTIFACTS, Lint, load_json
CONTRACT = ARTIFACTS / 'registry/contract-registry.json'
SCHEMA = ARTIFACTS / 'schemas/authority-commit-operations.schema.json'
UNIT_KINDS = {'call_founder_join_and_mls_genesis', 'ordinary_realm_bootstrap', 'direct_conversation_founding', 'membership_compensation'}
REPLAY_FENCES = {
    'call_founder_join_and_mls_genesis': 'founder_join_event_id_and_full_canonical_unit',
    'ordinary_realm_bootstrap': 'uuidv7_unit_key_and_full_canonical_unit',
    'direct_conversation_founding': 'uuidv7_founding_slot_and_full_canonical_unit',
    'membership_compensation': 'event_id_full_unit_and_single_use_reservation',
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
    expected = [{'$ref': '#/$defs/direct_conversation_founding_federation_submission'}, {'$ref': '#/$defs/membership_compensation_federation_submission'}]
    if replicas != expected:
        errors.append('source-committed replication must contain exactly founding and compensation units')
    return errors

def check_registered_atomic_units(lint: Lint) -> None:
    catalog = load_json(lint, CONTRACT)
    schema = load_json(lint, SCHEMA)
    if not isinstance(catalog, dict) or not isinstance(schema, dict):
        return
    for error in contract_errors(catalog, schema):
        lint.fail(CONTRACT, error)
