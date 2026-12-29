"""Find equivalent object assertions without merging distinct protocol purposes."""
from __future__ import annotations

import json
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ANNOTATIONS = {'$schema', '$id', '$comment', 'title', 'description', 'examples'}

# Exact reviewed owner sets, never shape-wide or suffix-wide exceptions.
# A third use of the same shape requires an explicit new semantic review.
DISTINCT_PURPOSES = {
    frozenset({
        'event-payload.schema.json#/$defs/agent_pause_payload',
        'event-payload.schema.json#/$defs/agent_resume_payload',
    }): 'Signed pause and resume have opposite source states, target states and capability actions. Their equal payloads do not authorize the other Event kind.',
    frozenset({
        'account-operations.schema.json#/$defs/account_request_erasure_request_body',
        'keys-operations.schema.json#/$defs/keys_backups_issue_delete_challenge_request_body',
    }): 'Erasure intent and a backup-specific delete challenge bind distinct operation contracts.',
    frozenset({
        'account-subscribe-frame.schema.json#/$defs/realm_list_removal',
        'account-subscribe-frame.schema.json#/$defs/realm_invalidation',
    }): 'List membership removal and invalidation of a retained Realm are different frame actions.',
    frozenset({
        'applet-configuration-operations.schema.json#/$defs/signature',
        'consent-operations.schema.json#/$defs/consent_current_read_proof',
        'call-invitation-operations.schema.json#/$defs/invitation_proof',
        'call-invitation-operations.schema.json#/$defs/admission_proof',
        'call-invitation-operations.schema.json#/$defs/voluntary_join_proof',
        'approval-signature.schema.json#/$defs/approval_signature_proof',
    }): 'Approval, configuration, Consent read, invitation, holder admission and voluntary join select distinct signers and registered transcripts. Equal Ed25519 shapes never imply interchangeable authority.',
    frozenset({
        'event-payload.schema.json#/$defs/capability_relinquish_payload',
        'event-payload.schema.json#/$defs/capability_revoke_payload',
    }): 'Subject relinquishment and issuer revocation require different authority.',
    frozenset({
        'agent-requested-scope-disclosure.schema.json#/$defs/disclosure_proof',
        'detached-object-signature.schema.json#',
        'principal-operations.schema.json#/$defs/signature',
    }): 'Agent requested-scope disclosure proofs, generic detached object signatures and principal resolution detached signatures bind distinct signers and registered domain-prefixed JCS transcripts.',
    frozenset({
        'contact-operations.schema.json#/$defs/contact_direct_producer_signer',
        'media-service-binding-operations.schema.json#/$defs/service_signing_key',
        'mls-roster-authority.schema.json#/$defs/roster_signing_key',
    }): 'Contact direct-producer signers, media-service binding signers and MLS roster signers bind distinct protocol domains, key roles and trust roots.',
    frozenset({
        'current-state.schema.json#/$defs/call_participant_signing_key',
        'signer-key-operations.schema.json#/$defs/current_device_signing_key',
    }): 'Call participant signing keys in materialized Call state and resolved current device signing keys in signer-key operations describe distinct protocol carriers and lifecycle scopes.',
}


def object_duplicates(documents: dict[str, dict]) -> set[frozenset[str]]:
    @lru_cache(maxsize=None)
    def resolve(reference: str, owner: str):
        if '://' in reference and not reference.startswith('https://arkret.org/v1/schemas/'):
            return None
        file_name, _, pointer = reference.partition('#')
        file_name = file_name.rsplit('/', 1)[-1] if file_name else owner
        if file_name not in documents:
            return None
        node = documents[file_name]
        for part in pointer.lstrip('/').split('/') if pointer else []:
            part = part.replace('~1', '/').replace('~0', '~')
            node = node[int(part)] if isinstance(node, list) else node[part]
        return file_name, node

    resolved_shapes = {}

    @lru_cache(maxsize=None)
    def reachable_references(owner, node_id):
        pending = [(owner, nodes[node_id])]
        visited = set()
        references = set()
        while pending:
            base, value = pending.pop()
            if isinstance(value, list):
                pending.extend((base, child) for child in value)
            elif isinstance(value, dict):
                identity = (base, id(value))
                if identity in visited:
                    continue
                visited.add(identity)
                reference = value.get('$ref')
                if reference:
                    references.add((base, reference))
                    target = resolve(reference, base)
                    if target is not None:
                        pending.append(target)
                pending.extend((base, child) for key, child in value.items()
                               if key not in ANNOTATIONS and not key.startswith('x-arkret-') and key != '$defs')
        return frozenset(references)

    nodes = {}

    def shape(value, owner, seen):
        if isinstance(value, list):
            return [shape(child, owner, seen) for child in value]
        if not isinstance(value, dict):
            return value
        result = {key: shape(child, owner, seen) for key, child in value.items()
                  if key not in ANNOTATIONS and not key.startswith('x-arkret-') and key != '$defs'}
        reference = value.get('$ref')
        if not reference:
            return result
        identity = (owner, reference)
        target = resolve(reference, owner)
        if target is None or identity in seen:
            return result
        base = referenced_shape(target[0], target[1], seen | {identity})
        result.pop('$ref', None)
        if isinstance(base, dict):
            # A sibling constrains the referenced schema as well.
            return {'allOf': [base, result]} if result else base
        return result

    def referenced_shape(owner, node, seen):
        # Preserve each reference at a cycle boundary. A shape computed on a
        # different path may have cut the cycle at a different edge.
        nodes[id(node)] = node
        key = (owner, id(node), seen & reachable_references(owner, id(node)))
        if key not in resolved_shapes:
            resolved_shapes[key] = shape(node, owner, seen)
        return resolved_shapes[key]

    # Referenced shapes form a DAG. Serializing each root would expand every
    # shared subtree once per path. Intern exact child keys once per check.
    structure_ids: dict[tuple, int] = {}
    node_ids: dict[int, tuple[dict | list, int]] = {}

    def structure_key(value) -> int | str:
        if not isinstance(value, (dict, list)):
            # JSON spelling separates true, 1 and 1.0; container IDs are integers.
            return json.dumps(value, ensure_ascii=False)
        identity = id(value)
        if identity in node_ids:
            return node_ids[identity][1]
        if isinstance(value, dict):
            key = ('object', tuple((name, structure_key(value[name])) for name in sorted(value)))
        else:
            key = ('array', tuple(structure_key(child) for child in value))
        number = structure_ids.setdefault(key, len(structure_ids))
        # Retain the normalized node so its identity cannot be reused.
        node_ids[identity] = (value, number)
        return number

    groups = defaultdict(list)
    for file_name, document in documents.items():
        declarations = [('', document), *[('/$defs/' + name, node)
                                         for name, node in document.get('$defs', {}).items()]]
        for pointer, node in declarations:
            if not isinstance(node, dict) or node.get('type') != 'object' or not node.get('properties'):
                continue
            normalized = shape(node, file_name, frozenset())
            groups[structure_key(normalized)].append(file_name + '#' + pointer)
    return {frozenset(owners) for owners in groups.values() if len(owners) > 1}


def check(root: Path = ROOT) -> list[str]:
    documents = {path.name: json.loads(path.read_text(encoding='utf-8'))
                 for path in (root / 'spec/v1/artifacts/schemas').glob('*.json')}
    try:
        actual = object_duplicates(documents)
    except (KeyError, IndexError, TypeError, ValueError) as error:
        return [f'cannot resolve duplicate-review assertions: {error}']
    errors = ['unreviewed equivalent object declarations: ' + ', '.join(sorted(group))
              for group in actual - DISTINCT_PURPOSES.keys()]
    errors += ['stale distinct-purpose review: ' + ', '.join(sorted(group))
               for group in DISTINCT_PURPOSES.keys() - actual]
    return sorted(errors)


if __name__ == '__main__':
    errors = check()
    for error in errors:
        print(error)
    if not errors:
        print('Equivalent object declarations: canonical sharing or exact distinct-purpose review')
    raise SystemExit(bool(errors))
