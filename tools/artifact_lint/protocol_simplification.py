"""Artifact checks and a CAS/replay reference model, not production acceptance."""

import copy
import re
import json

from .core import ARTIFACTS, load_contract_json as load_json, schema_assertions

SCOPES = ["invite", "voice_call", "video_call", "presence"]


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def valid_permissions(value):
    scopes = [entry.get("consent_scope") for entry in value]
    return (all(scope in SCOPES for scope in scopes) and len(set(scopes)) == len(scopes)
            and scopes == sorted(scopes, key=SCOPES.index))


def mimi_diff(before, after, scope, decision):
    """Compare complete signed values without filling, filtering or merging."""
    if scope not in SCOPES or not valid_permissions(before) or not valid_permissions(after):
        return False
    left = {entry["consent_scope"]: entry for entry in before}
    right = {entry["consent_scope"]: entry for entry in after}
    if canonical({k: v for k, v in left.items() if k != scope}) != canonical(
            {k: v for k, v in right.items() if k != scope}):
        return False
    if decision == "accept":
        return scope in right
    return decision in {"deny", "revoke"} and scope in left and scope not in right


class ConsentModel:
    """Authority validation is an input gate; real SQL/signatures are not modeled."""

    def __init__(self):
        self.current, self.accepted, self.position = {}, {}, 0

    def submit(self, event_id, payload, *, authorized=True, correlation=None):
        if not authorized:
            return "denied", None
        identity = canonical(payload)
        if event_id in self.accepted:
            old_identity, old_correlation, result = self.accepted[event_id]
            return ("replay", copy.deepcopy(result)) if (identity, correlation) == (
                old_identity, old_correlation) else ("conflict", None)
        peer = canonical(payload["peer"])
        old = self.current.get(peer)
        expected = None if old is None else old["revision"]["commit_id"]
        if payload["expected_commit_id"] != expected:
            return "stale", None
        if not valid_permissions(payload["permissions"]):
            return "invalid", None
        if correlation is not None and (canonical(correlation["peer"]) != peer or not mimi_diff(
                [] if old is None else old["permissions"], payload["permissions"],
                correlation["scope"], correlation["decision"])):
            return "not_found", None
        self.position += 1
        result = {"revision": {"commit_id": event_id, "stream_position": self.position},
                  "permissions": copy.deepcopy(payload["permissions"])}
        self.current[peer] = result
        self.accepted[event_id] = (identity, copy.deepcopy(correlation), copy.deepcopy(result))
        return "accepted", copy.deepcopy(result)


def contract_errors(contract, operations, typed):
    errors = []
    events = contract["event_kind_registry"]["event_kinds"]
    kinds = {row["event_kind"] for row in events}
    if {"ak.consent.grant", "ak.consent.revoke"} & kinds or "ak.consent.replace" not in kinds:
        errors.append("Consent must have one replace writer")
    writers = [write for row in events for write in row.get("state_writes", [])
               if write["state_family"] == "consent"]
    if len(writers) != 1 or writers[0]["state_selector"] != {
            "kind": "composite", "components": [{"kind": "canonical_json", "field": "payload.peer.actor_id"}]}:
        errors.append("Consent selector must be one canonical exact ActorId in holder PCR")
    if set(typed["$defs"]["consent_value"]["properties"]) != {"permissions"}:
        errors.append("Consent value must be the whole permission set")
    if set(operations["$defs"]["consent_view"]["required"]) != {
            "peer", "permission_scopes", "updated_at", "revision"}:
        errors.append("Consent summary must keep exact peer and revision without stable ID/status")
    request = operations["$defs"]["consent_current_read_request_body"]
    if "consent_scope" in request["properties"]:
        errors.append("Consent editing read cannot filter scope")
    current_prop = operations["$defs"]["consent_current_read_response_body"]["properties"].get("current", {})
    if "$ref" in current_prop and current_prop["$ref"].startswith("#/$defs/"):
        current_prop = operations["$defs"].get(current_prop["$ref"].split("/")[-1], {})
    branches = current_prop.get("oneOf", [])
    if [x.get("properties", {}).get("state", {}).get("const") for x in branches] != ["present", "never_written"]:
        errors.append("Consent read must distinguish complete present from never_written")
    elif branches[0]["properties"].get("current_state", {}).get("$ref") != "./current-state.schema.json#/$defs/current_consent":
        errors.append("Present read must supply the full typed current")
    commit = next(row for row in events if row["event_kind"] == "ak.mls.commit")
    bindings = [w for w in commit["state_writes"] if w["state_family"] == "direct_conversation_binding"]
    if (len(bindings) != 1 or bindings[0].get("condition") != {"kind": "first_authorized_direct_pair_commit"}
            or bindings[0].get("state_selector") != {"kind": "composite", "components": [
                {"kind": "derivation", "derivation": "direct_founding_pair_key"}]}
            or bindings[0].get("value_schema_ref") != "schemas/event-payload.schema.json#/$defs/direct_conversation_binding_facts"
            or bindings[0].get("state_projection") != {"kind": "set", "value": {
                "derivation": "direct_conversation_binding_facts"}}):
        errors.append("The first winning exact-pair Commit must establish its immutable binding")
    if typed["$defs"]["current_direct_conversation_binding"]["properties"]["value"] != {
            "$ref": "./event-payload.schema.json#/$defs/direct_conversation_binding_facts"}:
        errors.append("Binding must directly store founding facts")
    guard = contract["event_kind_registry"].get("direct_conversation_binding_contract", {})
    if (guard.get("first_write_predicate") != "never_written" or guard.get("replacement_allowed") is not False
            or guard.get("source_ref") != "first_exact_pair_commit_event_id"
            or guard.get("reset_on_withdrawal_leaf_removal_or_restart") is not False):
        errors.append("Binding must be write-once with permanent bootstrap exit")
    policy = guard.get("governance_station_policy", {})
    if (policy.get("binding_source") != "verified_accepted_direct_genesis"
            or policy.get("purpose") != "direct_conversation"
            or policy.get("governor") != "genesis_governance_station_id"
            or policy.get("governance_generation") != 0
            or policy.get("mutable") is not False
            or policy.get("rejected_event_kinds") != ["ak.realm.governance_station.change"]
            or policy.get("rejected_stages") != ["change_admission", "freeze", "handoff_export",
                "handoff_import", "acceptance", "activation", "foreign_current_authority",
                "handoff_chain_verification"]
            or policy.get("rejection") != "failed_precondition_zero_effects"
            or policy.get("public_generation_zero_authority_bundle") != "permitted_under_existing_disclosure"
            or policy.get("per_message_online_probe_required") is not False):
        errors.append("Direct governance must remain at its accepted genesis Station for life")
    if contract["operation_registry"]["direct_conversation_admission_mappings"].get("governance_station_qualification") != {
            "source_contract_ref": "#/event_kind_registry/direct_conversation_binding_contract/governance_station_policy",
            "stage": "before_profile_admission_and_handoff_effects",
            "event_kind": "ak.realm.governance_station.change", "error_code": "failed_precondition",
            "effect": "zero_writes_and_no_freeze"}:
        errors.append("Direct immutable governance qualification must precede profile admission")
    op_ids = {row["operation_id"] for row in contract["operation_registry"]["operations"]}
    if "ak.self.messages.command.prepare.v1" in op_ids:
        errors.append("Ordinary message prepare is retired")
    message = contract.get("message_authoring_contract", {})
    for supply in message.get("input_supply", []):
        if not set(supply.get("source_operations", [])) <= op_ids:
            errors.append("Local authoring supply names an unregistered read")
    if {item.get("input") for item in message.get("input_supply", [])} != {
            "actor_account_device", "realm_strand_effective_scope_and_config", "direct_conversation_ref",
            "delegated_sidecar_refs", "payload_time_ciphertext_aad", "sidecar_mls_and_target"}:
        errors.append("Local authoring must close all six input groups")
    branches = message.get("branches", [])
    if {row.get("kind") for row in branches} != {
            "realm_default", "sidecar", "direct_participant", "delegated_or_agent"}:
        errors.append("Local authoring must cover every registered message branch")
    for branch in branches:
        if not set(branch.get("source_operations", [])) <= op_ids:
            errors.append("Message branch supply names an unregistered operation")
    if contract.get("consent_current_contract", {}).get("permission_scopes") != SCOPES:
        errors.append("Consent scopes must be concrete and closed")
    return errors


def check_protocol_simplification(lint):
    path = ARTIFACTS / "registry/contract-registry.json"
    boundary = load_json(lint, path).get("security_boundary_contract", {})
    source = ARTIFACTS.parent / "zh/security/guarantees.md"
    text = source.read_text(encoding="utf-8")
    invariants = [f"AK-INV-{n:03d}" for n in range(1, 7)]
    isolation = [f"B{n}" for n in range(1, 5)]
    if boundary != {"source": "zh/security/guarantees.md", "invariants": invariants,
                    "isolation": isolation, "stopping_boundaries": 5}:
        lint.fail(path, "Security boundary registry must cover all invariants, stops and isolation rules")
    if re.findall(r"^\d+\. \*\*(AK-INV-\d+)　", text, re.M) != invariants:
        lint.fail(source, "Missing, repeated or reordered security invariant")
    if re.findall(r"^- \*\*(B\d+)　", text, re.M) != isolation:
        lint.fail(source, "Missing, repeated or reordered isolation boundary")
    stops = text.partition("## 2. 协议停止边界")[2].partition("## 3. 故障隔离")[0]
    if re.findall(r"^(\d+)\. ", stops, re.M) != list("12345"):
        lint.fail(source, "Protocol must explicitly enumerate five stopping boundaries")
    for error in contract_errors(load_json(lint, path), load_json(lint, ARTIFACTS / "schemas/consent-operations.schema.json"),
                                 load_json(lint, ARTIFACTS / "schemas/current-state.schema.json")):
        lint.fail(path, error)
    bundle = load_json(lint, ARTIFACTS / "schemas/realm-authority-bundle.schema.json")
    handoff = load_json(lint, ARTIFACTS / "schemas/authority-commit-operations.schema.json")
    profiles = load_json(lint, ARTIFACTS / "profiles/conformance-profiles.json")
    for error in direct_governance_errors(bundle, handoff, profiles):
        lint.fail(path, error)


def direct_governance_errors(bundle, handoff, profiles):
    bundle, handoff = schema_assertions(bundle), schema_assertions(handoff)
    errors = []
    condition = {"required": ["genesis_event"], "properties": {"genesis_event": {
        "type": "object", "required": ["payload"], "properties": {"payload": {
            "type": "object", "required": ["object"], "properties": {"object": {
                "type": "object", "required": ["purpose"], "properties": {
                    "purpose": {"const": "direct_conversation"}}}}}}}}}
    rules = [rule for rule in bundle.get("allOf", []) if rule.get("if") == condition]
    expected = {"authority_transitions": {"maxItems": 0},
                "genesis_commit": {"properties": {"governance_generation": {"const": "0"}}},
                "current_assertion": {"properties": {"current_generation": {"const": "0"},
                                                     "last_handoff_id": {"type": "null"}}}}
    if len(rules) != 1 or rules[0].get("then", {}).get("properties") != expected:
        errors.append("Direct authority bundles must close generation zero and empty transitions")
    request = handoff["$defs"]["realm_authority_handoff_request_body"]
    if {"not": {"required": ["authority_bundle"], "properties": {
            "authority_bundle": condition}}} not in request.get("allOf", []):
        errors.append("Direct handoff requests must be forbidden from the original genesis")
    profile = profiles["profile_requirements"]["ak.profile.direct_conversation_realm.v1"]
    if "ak.realm.governance_station.change" not in profile.get("rejected_event_kinds", []):
        errors.append("Direct profile must explicitly reject governance Station changes")
    if profile.get("governance_station_policy_ref") != (
            "registry/contract-registry.json#/event_kind_registry/direct_conversation_binding_contract/governance_station_policy"):
        errors.append("Direct profile must consume the canonical immutable governance policy")
    if any("ak.realm.governance_station.change" in phase.get("allowed_root_control_actions", [])
           for phase in profile["root_owner_mask"].values() if isinstance(phase, dict)):
        errors.append("Direct root masks cannot authorize a governance transfer")
    return errors
