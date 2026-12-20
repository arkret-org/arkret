"""Guard the independent portable authority and participation contracts."""
from .core import ARTIFACTS, Lint, jsonschema_errors, load_json


def participation_allows(case: dict) -> bool:
    return (
        case.get('role') == 'target'
        and case.get('selection_source') == 'authenticated_owner_current'
        and case.get('same_station') is True
        and case.get('current_selection') is True
        and case.get('complete_governance_cut') is True
        and case.get('exact_binding') is True
        and case.get('selection_bit') is True
        and case.get('ceiling_bit') is True
    )


REPLY_READINESS_GATES = (
    'actor_binding', 'public_mode', 'message_authority', 'content_service_scope',
    'membership_lifecycle', 'participation_ceiling', 'runtime_session_key', 'scope_mls',
)


def reply_configuration_decision(table: str, case: dict):
    """Evaluate local product decisions; these outputs are never wire authority."""
    if table == 'authorization_cases':
        return (
            all(case.get(key) is True for key in (
                'exact_account_scope_binding', 'joined', 'other_action_gates',
            ))
            and (case.get('actor_root_authority') is True or case.get('effective_message_grant') is True)
        )
    if table == 'setup_cases':
        if case.get('intent') in {'preference_only', 'mode_only'}:
            return 'no_grant'
        if case.get('intent') != 'shared_reply':
            return 'invalid'
        if not all(case.get(key) is True for key in ('exact_account_scope_binding', 'global_scope_allows')):
            return 'blocked'
        state = case.get('grant_state')
        if state == 'unknown':
            return 'pending'
        if state == 'accepted':
            return 'reuse_grant'
        if state == 'refused':
            return 'refused'
        if state != 'missing':
            return 'invalid'
        if case.get('confirmation_is_explicit') is not True:
            return 'needs_confirmation'
        if case.get('verified_owned_source') is True:
            return 'publish_grant' if case.get('current_controller_authority') is True and case.get('management_allows') is True else 'blocked'
        return 'publish_grant' if case.get('issuer_can_grant') is True else 'requires_issuer'
    if table == 'readiness_cases':
        configured = case.get('configuration_accepted')
        if configured is not True:
            return 'pending' if configured is None else 'not_configured'
        if any(case.get(key) is False for key in REPLY_READINESS_GATES):
            return 'blocked'
        if any(case.get(key) is not True for key in REPLY_READINESS_GATES):
            return 'pending'
        return 'ready'
    if table == 'recovery_cases':
        kind = case.get('kind')
        if kind == 'unknown_submission':
            return 'retain_exact_pending_submission'
        if kind == 'refused_submission':
            return 'new_request_after_authority_repair'
        if kind == 'reset' or not all(case.get(key) is True for key in (
            'same_account_scope_binding', 'active_message_grant',
        )):
            return 'needs_new_confirmation'
        if kind == 'restart':
            return 'reuse_grant'
        if kind == 'endpoint_replacement':
            return 'reuse_grant_restore_endpoint'
    return 'invalid'


def check_reply_configuration_contract(lint: Lint, runtime: dict, fixture: dict, path) -> None:
    product = runtime.get('product_configuration', {})
    true_fields = {
        'explicit_account_scope_action_confirmation', 'separate_authorized_grant_submission',
        'default_scope_is_narrowest_applicable', 'extra_actions_or_realm_expansion_require_confirmation',
        'reuse_active_bound_grant', 'selected_configured_and_effective_are_distinct',
        'inline_progress_and_result', 'pending_intent_blocks_duplicate_clicks',
        'unknown_submission_reuses_exact_signed_bytes', 'cold_setup_and_retained_restart_require_live_reply',
    }
    false_fields = {
        'membership_grants_message_create', 'agent_inherits_controller_authority',
        'normal_entry_requires_raw_did_or_action', 'preference_or_mode_write_materializes_grant',
        'cross_service_atomic_success', 'unknown_is_effective', 'effective_state_is_new_wire_or_authority',
        'definitive_refusal_replays_ciphertext', 'reset_or_new_binding_inherits_old_authority',
        'private_selection_disclosed_to_third_party',
    }
    expected = dict.fromkeys(true_fields, True) | dict.fromkeys(false_fields, False) | {
        'vector_id': 'ak.vector.agent.interaction_mode.v1',
        'fixture_ref': 'fixtures/agent-participation-fixture.json#/reply_configuration_contract',
        'default_message_action': 'ak.message.create',
    }
    if set(product) != set(expected) or any(
        product.get(key) is not value if isinstance(value, bool) else product.get(key) != value
        for key, value in expected.items()
    ):
        lint.fail(path, 'canonical reply configuration must retain explicit scope, separate authority and recovery boundaries')
    matrix = fixture.get('reply_configuration_contract', {})
    if matrix.get('registry_ref') != 'registry/contract-registry.json#/did_evidence_boundary_registry/agent_participation_runtime_contract/product_configuration' or matrix.get('vector_id') != expected['vector_id']:
        lint.fail(path, 'reply configuration fixture must bind its canonical contract and existing vector')
    required = {
        'authorization_cases': {
            'human_joined_without_write_authority', 'human_realm_root_controller',
            'human_with_effective_message_grant', 'agent_does_not_inherit_owner_controller',
            'agent_joined_without_write_authority', 'agent_with_effective_message_grant',
            'grant_wrong_station_or_scope', 'grant_cannot_replace_membership',
            'grant_cannot_bypass_independent_action_gates',
        },
        'setup_cases': {
            'preference_alone_never_grants', 'public_mode_alone_never_grants',
            'missing_grant_requires_scope_confirmation', 'confirmed_normal_entry_authors_separate_grant',
            'unverified_controller_without_issuer_authority', 'accepted_matching_grant_is_reused',
            'owned_controller_without_general_grant_authority', 'owned_controller_management_denied',
            'unknown_grant_is_not_absence', 'wrong_account_or_scope_confirmation',
            'realm_grant_cannot_expand_global_ceiling', 'refused_grant_is_not_configuration_success',
        },
        'readiness_cases': {
            'accepted_configuration_and_current_gates', 'selected_preference_is_not_accepted_configuration',
            'partial_or_unknown_configuration',
        } | {prefix + key for prefix in ('missing_', 'unknown_') for key in REPLY_READINESS_GATES},
        'recovery_cases': {
            'retained_restart_reuses_grant', 'same_agent_repairing_reuses_grant_but_restores_endpoint',
            'cleared_database_requires_new_confirmation', 'new_account_station_or_realm_cannot_reuse_grant',
            'expired_or_revoked_grant_requires_new_confirmation', 'response_loss_retains_exact_grant_submission',
            'definitive_message_refusal_requires_new_request',
        },
    }
    for table, names in required.items():
        cases = matrix.get(table, [])
        if not isinstance(cases, list) or len(cases) != len(names) or {case.get('name') for case in cases if isinstance(case, dict)} != names:
            lint.fail(path, f'reply configuration {table} omits or duplicates a required boundary')
            continue
        for case in cases:
            actual = reply_configuration_decision(table, case)
            if (case.get('expected') is not actual if isinstance(actual, bool) else case.get('expected') != actual):
                lint.fail(path, f"reply configuration {table}: {case['name']} expected {case.get('expected')}, got {actual}")


def check_membership_discovery(lint: Lint) -> None:
    path = ARTIFACTS / 'fixtures/client-sync-fixture.json'
    fixture = load_json(lint, path)
    discovery = fixture.get('agent_membership_discovery', {})
    if (discovery.get('operation_id') != fixture['subscription']['operation_id']
            or discovery.get('filter') != {'realm_ids': []}):
        lint.fail(path, 'Membership discovery must use account sync with no known Realm')
    coverage = set()
    for case in discovery.get('cases', []):
        changes = case.get('realm_list_changes', {})
        for error in jsonschema_errors(lint, path, 'schemas/account-subscribe-frame.schema.json#/$defs/realm_list_changes', changes):
            lint.fail(path, f"{case['name']}: {error}")
        owner = case['member_account_id'] == discovery['holder_account_id']
        joined = case['membership_at_cut'] == case['current_membership'] == 'join'
        disclosed = case['previously_disclosed']
        coverage.add((owner, joined, disclosed))
        upserts = changes.get('upserts', [])
        removals = changes.get('removals', [])
        if len(upserts) != int(owner and joined) or len(removals) != int(owner and disclosed and not joined):
            lint.fail(path, f"{case['name']}: incorrect disclosure of a membership change")
        for row in upserts:
            if set(row) != {'realm_id', 'membership', 'revision', 'activity_position'} or row.get('membership') != 'join':
                lint.fail(path, f"{case['name']}: membership discovery disclosed extra Realm data")
    if not {(True, True, False), (True, False, False), (True, False, True), (False, True, False)} <= coverage:
        lint.fail(path, 'Missing offline join, withdrawal, or cross-account membership case')


def check_agent_runtime_contract(lint: Lint) -> None:
    check_membership_discovery(lint)
    path = ARTIFACTS / 'schemas/agent-authority-evidence.schema.json'
    schema = load_json(lint, path)
    defs = schema['$defs']
    state = defs['agent_authority_state']
    required = {'authority_id', 'agent_id', 'source_commit_id', 'pcr_genesis_event',
                'key_authorization_event', 'authorization', 'key_state_witness',
                'agent_lifecycle_witness', 'commits',
                'authority_bundle', 'signer_dependencies', 'producer_bindings'}
    if set(state.get('required', [])) != required or set(state['properties']) != required:
        lint.fail(path, 'Agent state must carry the exact complete authority closure')
    if state.get('additionalProperties') is not False:
        lint.fail(path, 'Agent authority state must remain closed')
    if defs['agent_authority_state_evidence'].get('x-arkret-max-canonical-bytes') != 262144 or 'x-arkret-max-canonical-bytes' in state:
        lint.fail(path, 'complete evidence must have one 262144-byte canonical limit')
    bundle = defs['agent_accepted_authority_bundle']
    if set(bundle['required']) != {'realm_id', 'signer_histories'}:
        lint.fail(path, 'fixed Agent authority bundle must be genesis-only without handoff or online assertion')
    if defs['agent_signer_dependency'].get('oneOf') is None or len(defs['agent_signer_dependency']['oneOf']) != 3:
        lint.fail(path, 'signer dependencies must retain the three closed sibling branches')
    carrier = defs['agent_producer_evidence']
    if set(carrier['required']) != {'endpoint_bundle_id', 'authenticated_signer_evidence', 'agent_authority_state_evidence', 'controller_account_gate_attestation', 'authority_resolution'}:
        lint.fail(path, 'producer carrier must preserve ASRE/state/gate/history siblings')
    peer_path = ARTIFACTS / 'schemas/authority-commit-operations.schema.json'
    peer = load_json(lint, peer_path)['$defs']['peer_submit_request_body']
    if peer['properties'].get('producer_agent_evidence', {}).get('$ref') != './agent-authority-evidence.schema.json#/$defs/agent_producer_evidence':
        lint.fail(peer_path, 'formal peer ingress must reference Agent carrier')
    for branch in peer['oneOf']:
        if branch.get('properties', {}).get('submission_kind', {}).get('const') == 'authority_forward':
            continue
        if {'required': ['producer_agent_evidence']} not in branch['not']['anyOf']:
            lint.fail(peer_path, 'non-forwarding peer branches must forbid Agent evidence')
    asre_path = ARTIFACTS / 'schemas/authenticated-signer-resolution-evidence.schema.json'
    asre = load_json(lint, asre_path)['$defs']['base']
    if len(asre['properties']) != 6 or asre['additionalProperties'] is not False:
        lint.fail(asre_path, 'ASRE must remain six-member and closed')
    rules_path = ARTIFACTS / 'registry/contract-registry.json'
    rules = load_json(lint, rules_path)['did_evidence_boundary_registry']
    authority = rules['agent_authority_evidence_contract']
    if authority['state_fields'] != list(state['properties']) or authority['participation_in_state'] is not False:
        lint.fail(rules_path, 'Agent authority registry must match exact state order and exclude selection')
    runtime = rules['agent_participation_runtime_contract']
    if runtime['get_replace_role'] != 'controller' or runtime['runtime_selection_source'] != 'authenticated_session_overlay' or runtime['missing_current_selection'] != 'deny':
        lint.fail(rules_path, 'runtime selection role and current failure must remain explicit')
    for key in ('owner_direct_submission_requires_runtime_overlay', 'revocation_requires_notification', 'known_revocation_allows_unknown_write_replay', 'overlay_is_action_time_current', 'internal_channel_crosses_station_boundary', 'remote_selection_carrier', 'authority_evidence_grants_participation'):
        if runtime[key] is not False:
            lint.fail(rules_path, f'participation must not enable {key}')
    fixture_path = ARTIFACTS / 'fixtures/agent-participation-fixture.json'
    fixture = load_json(lint, fixture_path)
    cases = fixture['runtime_access_cases']
    for case in cases:
        actual = 'allow' if participation_allows(case) else 'deny'
        if case['expected'] != actual:
            lint.fail(fixture_path, f"{case['name']}: expected {case['expected']}, got {actual}")
    check_reply_configuration_contract(lint, runtime, fixture, fixture_path)
    check_agent_authority_evidence_fixture(lint)


def check_agent_authority_evidence_fixture(lint: Lint, observations: list | None = None) -> None:
    """Verify the known-answer transcripts independently of the SDK receiver."""
    import base64
    import copy
    import re
    import hashlib
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from .core import canonical_json, check_json_instance_against_schema
    from .fixtures import base58btc_decode, base58btc_encode
    from tools.generators.regenerate_agent_authority_evidence_fixture import build_fixture

    path = ARTIFACTS / 'fixtures/agent-authority-evidence-fixture.json'
    fixture = load_json(lint, path)
    if not isinstance(fixture, dict):
        return
    def by_identity(document):
        result = document.copy()
        for key in ("cases", "negative_cases", "birth_anchor_cases"):
            result[key] = sorted(document[key], key=lambda row: row.get("case_id", ""))
        return result

    if by_identity(fixture) != by_identity(build_fixture()):
        lint.fail(path, "Agent KAT differs from the frozen Station history or signed transcripts")
    schema = 'schemas/agent-authority-evidence.schema.json#/$defs/agent_authority_state_evidence'

    def jcs(obj):
        return canonical_json(obj).encode()

    def digest(obj):
        return "sha256:" + hashlib.sha256(jcs(obj)).hexdigest()

    def decode(s):
        return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))

    def encode(b):
        return base64.urlsafe_b64encode(b).decode().rstrip('=')

    def address(kind, obj):
        return "ak:" + kind + ":" + encode(b"\x01" + hashlib.sha256(jcs(obj)).digest())

    def require(condition, reason):
        if not condition:
            raise ValueError(reason)

    def verify_jws(role, signature, payload):
        header, detached, sig = signature.split(".")
        require(not detached and decode(header) == b'{"alg":"Ed25519"}', "detached_header")
        key = Ed25519PublicKey.from_public_bytes(decode(fixture[role]["public_key"]))
        key.verify(decode(sig), (header + "." + encode(payload)).encode())

    def verify_attestation(att, domain):
        signed = copy.deepcopy(att)
        signature = signed["proof"].pop("jws")
        require(signed["verification_method"] == fixture["station_test_key"]["kid"], "station_method")
        verify_jws("station_test_key", signature, domain.encode() + b"\n" + jcs(signed))

    def event_proof(event, role):
        original = dict(event)
        proof = original.pop("producer_proof")
        require(original.pop("event_id") == address("event", original), "event_content_address")
        require("event_digest" not in proof, "wire_event_digest_forbidden")
        recomputed = digest(original)
        require(proof["verification_method"] == fixture[role]["kid"], "event_method")
        message = {"context": "ak.event_proof.v1", "actor_id": event["actor_id"],
                   "event_digest": recomputed, "verification_method": proof["verification_method"],
                   "created_at": proof["created_at"]}
        try:
            require("jws" not in proof and "signature" in proof, "illegal_event_proof_carrier")
            key = Ed25519PublicKey.from_public_bytes(decode(fixture[role]["public_key"]))
            key.verify(decode(proof["signature"]), jcs(message))
        except InvalidSignature as error:
            raise ValueError("producer_signature_invalid") from error

    def verify_birth(genesis):
        # Only the original event (never the current grant or private PCR) supplies the six inputs.
        account = genesis["actor_id"]["account_id"]
        controller = genesis["executed_by"]["account_id"]
        origin = genesis["payload"]["object"]
        proof = genesis["payload"]["birth_anchor_assertion"]
        require(set(proof) == {"signature_algorithm", "requested_scope_digest", "signature"}, "closed_birth")
        require(proof["signature_algorithm"] == "Ed25519" and
                re.fullmatch(r"sha256:[0-9a-f]{64}", proof["requested_scope_digest"]), "birth_digest")
        did = origin["initial_resolution"]["did"]
        require(did.startswith("did:key:z") and account["principal_id"] == "ak:did_core:" + did[4:]
                and origin["governance_station_id"] == account["station_id"] == controller["station_id"], "birth_subject")
        key = base58btc_decode(did[len("did:key:z"):])
        require(len(key) == 34 and key[:2] == bytes([237, 1]), "birth_ed25519")
        signature = decode(proof["signature"])
        require(len(signature) == 64 and encode(signature) == proof["signature"], "birth_signature")
        context = dict(agent_id=account["principal_id"], controller_account_id=controller,
                       station_id=account["station_id"], signature_algorithm=proof["signature_algorithm"],
                       requested_scope_digest=proof["requested_scope_digest"], genesis_salt=origin["genesis_salt"])
        Ed25519PublicKey.from_public_bytes(key[2:]).verify(signature, b"ak.agent.birth_anchor_binding.v1\n" + jcs(context))

    def check_birth_matrix():
        state = next(c for c in fixture["cases"] if c["case_id"] == "genesis_lifecycle_accept")["evidence"]["state"]
        original = state["pcr_genesis_event"]
        grant = state["key_authorization_event"]["payload"]["agent_key_scope"]
        account = original["actor_id"]["account_id"]
        owner = original["executed_by"]["account_id"]
        current = digest(dict(agent_id=account["principal_id"], controller_principal_id=owner["principal_id"],
                              kind="ak.agent.requested_scope_commitment.v1", requested_scope=grant))
        require("ak.message.create" in grant["actions"] and "ak.event.read" in grant["actions"] and
                current != original["payload"]["birth_anchor_assertion"]["requested_scope_digest"], "scope_expansion")
        for case in fixture["birth_anchor_cases"]:
            genesis = copy.deepcopy(original)
            proof = genesis["payload"]["birth_anchor_assertion"]
            mutation = case["mutation"]
            if mutation == "expanded_scope":
                verify_birth(genesis)
                require(case["expected"] == "accept", "valid_birth")
                if observations is not None:
                    observations.append({"case_id": case["case_id"], "assertions": 1})
                continue
            if mutation == "missing_digest":
                del proof["requested_scope_digest"]
            elif mutation == "altered_digest":
                proof["requested_scope_digest"] = "sha256:" + "00" * 32
            elif mutation == "wrong_agent":
                multikey = "z" + base58btc_encode(bytes([237, 1]) + decode(fixture["runtime_test_key"]["public_key"]))
                genesis["actor_id"]["account_id"]["principal_id"] = "ak:did_core:key:" + multikey
                genesis["payload"]["object"]["initial_resolution"]["did"] = "did:key:" + multikey
            elif mutation == "wrong_owner":
                genesis["executed_by"]["account_id"]["principal_id"] = "ak:did_core:web:other.example"
            elif mutation == "wrong_station":
                station = "ak:did_core:web:other.example"
                for field in ("actor_id", "executed_by"):
                    genesis[field]["account_id"]["station_id"] = station
                genesis["payload"]["object"]["governance_station_id"] = station
            elif mutation == "wrong_salt":
                genesis["payload"]["object"]["genesis_salt"] = encode(bytes([1]) * 32)
            elif mutation == "current_scope_substitution":
                proof["requested_scope_digest"] = current
            elif mutation == "altered_signature":
                proof["signature"] = encode(bytes(64))
            else:
                raise ValueError("unknown_birth_mutation")
            require(case["expected"] == "reject", "negative_birth")
            try:
                verify_birth(genesis)
            except InvalidSignature:
                require(mutation != "missing_digest", "missing_digest")
            except ValueError as error:
                require(mutation == "missing_digest" and str(error) == "closed_birth", "birth_failure_boundary")
            else:
                raise ValueError("accepted_birth_mutation:" + mutation)
            if observations is not None:
                observations.append({"case_id": case["case_id"], "assertions": 1})

    try:
        check_birth_matrix()
    except (InvalidSignature, ValueError, KeyError, TypeError, IndexError) as error:
        lint.fail(path, f"Agent birth matrix: {type(error).__name__}: {error}")

    def check_portable(case):
        ev = case["evidence"]
        state = ev["state"]
        att = ev["attestation"]
        require(digest(state) == ev["state_digest"] == att["state_digest"], "state_digest_mismatch")
        require(len(jcs(ev)) <= 262144, "canonical_size")
        accepted = case["accepted_at"]
        require(att["issued_at"] <= accepted < att["expires_at"], "attestation_window")
        auth = state["authorization"]
        method = auth["verification_method"]
        genesis = state["pcr_genesis_event"]
        verify_birth(genesis)
        origin = genesis["payload"]["object"]
        did = origin["initial_resolution"]["did"]
        require(origin["purpose"] == "agent_control" and origin["security_class"] == "high_assurance",
                "agent_genesis")
        require(method == did + "#" + auth["agent_key_id"] and
                auth["agent_key_id"] != did.removeprefix("did:key:"), "invalid_runtime_method")
        require(method == fixture["runtime_test_key"]["kid"] and
                auth["public_key"]["key"] == fixture["runtime_test_key"]["public_key"], "runtime_key")
        station = fixture["station_test_key"]
        history, = state["authority_bundle"]["signer_histories"]
        require(history["service_id"] == state["authority_id"] == att["authority_id"], "authority")
        stream = {"kind": "realm", "realm_id": genesis["event_id"].replace("ak:event:", "ak:realm:")}
        commits = state["commits"]
        previous = None
        for position, commit in enumerate(commits):
            unsigned = dict(commit)
            sig = dict(unsigned.pop("signature"))
            require("signed_digest" not in sig and sig["verification_method"] == station["kid"],
                    "commit_method_or_digest")
            require(unsigned.pop("commit_id") == address("stream_commit", unsigned), "commit_content_address")
            signature = decode(sig.pop("signature"))
            sig["context"] = "ak.stream_commit_signature.v1"
            sig["signature_algorithm"] = "Ed25519"
            sig["signed_digest"] = digest(unsigned)
            Ed25519PublicKey.from_public_bytes(decode(station["public_key"])).verify(
                signature, b"ak.stream_commit_signature.v1\n" + jcs(sig))
            require(commit["stream_ref"] == stream and commit["previous_commit_id"] == previous
                    and commit["stream_position"] == position and commit["governance_generation"] == "0"
                    and commit["authority_ref"] == genesis["event_id"], "commit_continuity")
            previous = commit["commit_id"]
        require(previous == state["source_commit_id"], "source_cut")
        lifecycle = state["agent_lifecycle_witness"]
        status = lifecycle.get("accepted_status_event", genesis)
        key_event = state["key_authorization_event"]
        require(key_event["payload"]["expected_control_commit_id"] == commits[0]["commit_id"], "control_revision")
        expected_dot = {"tag_id": key_event["event_id"] + ":1", "value": key_event["payload"]}
        require(state["key_state_witness"]["current_state"]["value"] == {"authorizations": [expected_dot]},
                "authorization_dot")
        for witness, event in [(state["key_state_witness"], key_event), (lifecycle, status)]:
            current = witness["current_state"]
            revision = current["revision"]
            commit = commits[revision["stream_position"]]
            require(commit["event_id"] == event["event_id"]
                    and commit["commit_id"] == revision["commit_id"] == witness["commit_id"], "witness")
        events = {e["event_id"]: e for e in [genesis, key_event, status]}
        require([row["event_id"] for row in state["producer_bindings"]] == sorted(events), "event_set")
        require(state["signer_dependencies"], "missing_dependency")
        dependency, = state["signer_dependencies"]
        device = dependency["account_device_signer_evidence"]
        ref = "ak:signer_evidence:" + digest(device)
        require(dependency["signer_resolution_evidence_id"] == ref and
                device["service_resolution"] == history, "dependency_digest")
        liveness = device["endpoint_liveness_attestation"]
        require(liveness["verification_method"] == station["kid"], "station_method")
        liveness_unsigned = {k: v for k, v in liveness.items() if k != "signature"}
        Ed25519PublicKey.from_public_bytes(decode(station["public_key"])).verify(
            decode(liveness["signature"]),
            b"ak.endpoint_liveness_attestation.v1\n" + jcs(liveness_unsigned),
        )
        expected_controller_account = {
            "principal_id": state["authorization"]["controller_principal_id"],
            "station_id": state["authority_id"],
        }
        for row in state["producer_bindings"]:
            require(row["signer_resolution_evidence_id"] == ref, "unbound_dependency")
            event = events[row["event_id"]]
            commit, = [c for c in commits if c["commit_id"] == row["accepted_commit_id"]]
            require(event["executed_by"]["account_id"] == expected_controller_account
                    and event["event_id"] == commit["event_id"]
                    and liveness["attested_at"] <= commit["committed_at"] < liveness["expires_at"],
                    "controller_at_acceptance")
            event_proof(event, "controller_test_key")
        gate = case["controller_account_gate_attestation"]
        verify_attestation(gate, "ak.controller_account_gate.v1")
        require(gate["issued_at"] <= accepted < gate["expires_at"]
                and gate["principal_id"] == expected_controller_account["principal_id"], "controller_gate")
        asre = case["authenticated_signer_evidence"]
        require(asre["authority_commit_id"] == previous and asre["verification_method"] == method
                and asre["subject_id"] == state["agent_id"] and asre["signer_kind"] == "agent",
                "signer_binding")
        require(lifecycle["current_state"]["value"] == "active", "inactive")
        require(case["target_event_id"] == case["producer_event"]["event_id"], "target")
        event_proof(case["producer_event"], "runtime_test_key")

    for case in fixture["cases"] + fixture["negative_cases"]:
        ev = case["evidence"]
        name = case["case_id"]
        expected = case["expected"]
        before = len(lint.errors)
        try:
            verify_attestation(ev["attestation"], "ak.agent_authority_state_evidence.v1")
            probe = Lint()
            check_json_instance_against_schema(probe, path, name, schema, ev)
            if expected == "schema_violation":
                require(probe.errors, "negative_schema_accepted")
                continue
            require(not probe.errors, "schema_violation")
            if expected == "historical_full_state_required":
                require("state" not in ev and case["verification_mode"] == "historical_event", "historical_omission")
                continue
            if expected == "state_digest_mismatch":
                require(digest(ev["state"]) != ev["state_digest"], "negative_digest_accepted")
                continue
            check_portable(case)
            require(isinstance(expected, dict) and expected["accepted"], "negative_case_accepted")
            if case.get("verification_mode") == "historical_event":
                require(ev["state_digest"] == expected["state_digest"] and
                        case["verifier_now"] >= ev["attestation"]["expires_at"], "historical_cut")
        except (InvalidSignature, ValueError, KeyError, TypeError, IndexError) as error:
            if not isinstance(error, ValueError) or str(error) != expected:
                lint.fail(path, f"{name}: {type(error).__name__}: {error}")
        finally:
            if observations is not None and len(lint.errors) == before:
                observations.append({"case_id": name, "assertions": 1})
