from __future__ import annotations

"""Artifact lint phase 6: safety."""


from .core import ALLOWED_PROSE_ACTIONS, ARTIFACTS, Any, FIELD_ORDER_RULES_PATH, FIXTURE_REJECT_DECISION_KEYS, Iterable, Lint, Path, ROOT, SPEC_ROOT, _ACTION_TOKEN_RE, _PROSE_ACTION_BULLET_RE, _PROSE_ACTION_TARGET_RE, _REJECT_REASON_CODE_RE, base64, binascii, json, load_contract_json as load_json, load_schema_document, load_yaml, markdown_files, re, walk_json


def check_error_code_closure(lint: Lint) -> None:
    """T4-3: error code closure.

    All `error_code` / `reason_code` literals used in spec markdown MUST be
    registered in `artifacts/registry/error-code-registry.json`. Prevents
    the drift where spec text invents a reason code that no implementation
    can resolve.
    """
    registry_path = ARTIFACTS / "registry" / "error-code-registry.json"
    data = load_json(lint, registry_path)
    if not isinstance(data, dict):
        return
    known_codes: set[str] = set()
    for entry in data.get("codes", []):
        if isinstance(entry, dict) and isinstance(entry.get("code"), str):
            known_codes.add(entry["code"])
    for entry in data.get("reason_codes", []):
        if isinstance(entry, dict) and isinstance(entry.get("code"), str):
            known_codes.add(entry["code"])

    if not known_codes:
        return

    # Look for canonical normative usage forms:
    #   reason_code="..." / reason="..." / reason=`...`
    #   reason == "..."
    #   `error_code=...`
    #   return `...` / reject `...` / audit log records reason_code such as `...`
    # We still avoid scanning every freeform backtick token because prose also
    # quotes ordinary schema fields and enum values.
    #
    # Patterns covered (single + double quotes + backticks):
    patterns = [
        re.compile(r'reason_code\s*[=:]\s*["`]([a-z_][a-z0-9_]+)["`]'),
        re.compile(r'reason\s*[=:]\s*["`]([a-z_][a-z0-9_]+)["`]'),
        re.compile(r'reason\s*==\s*["`]([a-z_][a-z0-9_]+)["`]'),
        re.compile(r'error_code\s*[=:]\s*["`]([a-z_][a-z0-9_]+)["`]'),
        re.compile(r'`reason\s*=\s*["\']?([a-z_][a-z0-9_]+)["\']?`'),
        re.compile(r'reason_code[^`\n]*(?:如|such as)\s+`([a-z_][a-z0-9_]+)`', re.IGNORECASE),
    ]
    code_like_re = re.compile(
        r"(_invalid|_mismatch|_required|_forbidden|_denied|_expired|_stale|"
        r"_conflict|_unavailable|_missing|_not_allowed|_too_stale|"
        r"_rate_limited|_failed|_violation|_rejected|_redacted|"
        r"_unknown|_incomplete)$"
    )
    non_error_code_tokens = {
        "on_conflict",
        # Sync stream frame.kind tokens, not reason codes. Their endpoint-layer
        # error codes are stream_dropped / stream_resync_required (client-sync.md
        # §5, service-http-binding.md §1015); the bare frame.kind ends in
        # _required and would otherwise trip the code-shape heuristic.
        "resync_required",
        # Direct Conversation resolver outcome state, not a reason code
        # (direct-conversation-operations.schema.json#/$defs/
        # direct_conversation_resolve_response_body, contact-and-direct-conversation
        # .md §9.1). It ends in _required and appears on sentences about what
        # the resolver returns, so it would otherwise trip the heuristic.
        "creation_required",
        # Current occupied peer leaf admission result, not a reason code
        # (direct-conversation-operations.schema.json provisional branch).
        "repair_required",
        # Closed decision values of the device-revocation gate receipt
        # (device-revocation-state.schema.json#/$defs/
        # device_revocation_gate_decision_receipt.decision,
        # device-lifecycle.md §2.2). A validated gate request always returns a
        # typed 200 receipt carrying one of them, so they appear on sentences
        # about what the gate returns; the corresponding endpoint error codes
        # are device_revoked on the blocked
        # business operation. Both end in _mismatch and would otherwise trip
        # the code-shape heuristic.
        "authority_mismatch",
        "generation_mismatch",
        # Source-local durable attempt status of the history-key response
        # outbox (history-visibility.md 6/6.2), never a wire reason code: it is
        # the state an attempt enters once its exact bytes are permanently
        # unacceptable, so the source stops retrying without claiming delivery.
        # It ends in _rejected and appears on sentences about rejected chunks,
        # so it would otherwise trip the code-shape heuristic.
        "permanently_rejected",
        # Closed device-revocation result status, authenticated by its deciding
        # Seal. It is not a reason_code (device-revocation-state.schema.json).
        "revocation_rejected",
        # 200 OK / in-event status enum tokens moved out of reason_codes[] under
        # the current contract because they are normal typed status fields rather than
        # HTTP Problem reason_code values.
        "device_directory_unavailable",
        "device_result_unavailable",
        "runtime_key_missing",
        "session_missing",
        "backend_unavailable",
        "closed_expired",
        "integrity_failed",
        "media_source_unavailable",
        "permission_denied",
        "storage_failed",
    }

    for path in markdown_files():
        text = path.read_text(encoding="utf-8")
        unresolved: set[str] = set()
        for pat in patterns:
            for match in pat.finditer(text):
                code = match.group(1)
                if code in non_error_code_tokens:
                    continue
                if code in known_codes:
                    continue
                # Filter common false positives (English words used elsewhere)
                if code in {"true", "false", "null", "ok", "yes", "no", "n_a"}:
                    continue
                unresolved.add(code)
        for line in text.splitlines():
            reason_examples = re.search(r"reason_code[^`\n]*(?:如|例如|such as)(?P<tail>.*)$", line, re.IGNORECASE)
            if reason_examples:
                candidate_text = reason_examples.group("tail")
                require_code_shape = False
            elif re.search(r"(返回|return|reject|拒绝)", line, re.IGNORECASE):
                candidate_text = line
                require_code_shape = True
            else:
                continue
            for code in re.findall(r"`([a-z_][a-z0-9_]+)`", candidate_text):
                if code in non_error_code_tokens:
                    continue
                if require_code_shape and not code_like_re.search(code):
                    continue
                if code in known_codes:
                    continue
                if code in {"true", "false", "null", "ok", "yes", "no", "n_a"}:
                    continue
                unresolved.add(code)
        for code in sorted(unresolved):
            lint.fail(path, f"reason_code referenced but not in error-code-registry.json: {code!r}")

    json_reason_keys = {"reason_code", "reject_reason", "expected_audit_reason"}
    for path in [ARTIFACTS / "profiles" / "conformance-profiles.json"]:
        data = load_json(lint, path)
        if data is None:
            continue
        unresolved: set[str] = set()
        for _, value, key in walk_json(data):
            if key in json_reason_keys and isinstance(value, str):
                if value not in known_codes:
                    unresolved.add(value)
        for code in sorted(unresolved):
            lint.fail(path, f"reason_code referenced but not in error-code-registry.json: {code!r}")


def check_error_code_registry_uniqueness(lint: Lint) -> None:
    """Reject duplicates within and across the two disjoint code namespaces."""
    path = ARTIFACTS / "registry" / "error-code-registry.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return

    rows_by_section: dict[str, dict[str, dict[str, Any]]] = {}
    for section in ("codes", "reason_codes"):
        rows = data.get(section, [])
        if not isinstance(rows, list):
            lint.fail(path, f"{section} must be a list")
            continue
        seen: dict[str, int] = {}
        rows_by_section[section] = {}
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                lint.fail(path, f"{section}[{index}] must be an object")
                continue
            code = row.get("code")
            if not isinstance(code, str) or not code:
                lint.fail(path, f"{section}[{index}] missing non-empty code")
                continue
            previous = seen.get(code)
            if previous is not None:
                lint.fail(
                    path,
                    f"duplicate error code {code!r} inside {section} at rows {previous} and {index}",
                )
            seen[code] = index
            rows_by_section[section][code] = row
            # A top-level code is an HTTP-mapped protocol error; a reason code is
            # a sub-reason carried inside one. Putting a row in the wrong section
            # is invisible here but breaks every consumer that generates HTTP
            # status mappings from codes[].
            if section == "codes":
                if not isinstance(row.get("http_status"), int) or isinstance(
                    row.get("http_status"), bool
                ):
                    lint.fail(path, f"codes[{index}] {code!r} must declare an integer http_status")
                if not isinstance(row.get("scope"), str) or not row.get("scope"):
                    lint.fail(path, f"codes[{index}] {code!r} must declare a scope")
            elif "http_status" in row:
                lint.fail(
                    path,
                    f"reason_codes[{index}] {code!r} must not declare http_status; "
                    "a sub-reason inherits the status of the code it qualifies",
                )
            if not isinstance(row.get("description"), str) or not row.get("description").strip():
                lint.fail(path, f"{section}[{index}] {code!r} must carry a description")

    top_level_rows = rows_by_section.get("codes", {})
    reason_rows = rows_by_section.get("reason_codes", {})
    classes = {"retry_exact_backoff", "refresh_auth_and_retry", "resync_state_and_rebase",
               "await_external_gate", "isolate_scope_degrade", "reauthenticate_or_recover", "fail_terminal_no_retry"}
    if not 1 <= len(top_level_rows) <= 20:
        lint.fail(path, "Problem category budget exceeded")
    for code, row in {**top_level_rows, **reason_rows}.items():
        if code in top_level_rows or "problem_code" in row:
            if row.get("default_recovery_class") not in classes or row.get("problem_code", code) not in top_level_rows:
                lint.fail(path, f"invalid problem projection for {code}")
    if set(load_json(lint, ARTIFACTS / "schemas/http-problem-details.schema.json")["properties"]["recovery_class"]["enum"]) != classes:
        lint.fail(path, "Problem recovery enum drift")
    overlap = sorted(set(top_level_rows) & set(reason_rows))
    if overlap:
        lint.fail(
            path,
            f"codes[] and reason_codes[] namespaces must be disjoint (codes & reason_codes == empty); overlap: {overlap}",
        )


def check_consent_current_clean_break(lint: Lint) -> None:
    """Enforce complete peer sets and reject retired parallel authorization."""
    check_direct_and_consent_surface_boundaries(lint)


def check_direct_conversation_local_blocker_clean_break(lint: Lint) -> None:
    profiles_path = ARTIFACTS / "profiles" / "conformance-profiles.json"
    vectors_path = ARTIFACTS / "registry" / "vector-registry.json"
    profiles = load_json(lint, profiles_path)
    vectors = load_json(lint, vectors_path)
    if not isinstance(profiles, dict) or not isinstance(vectors, dict):
        return
    role = profiles.get("profile_requirements", {}).get("ak.profile.direct_conversation_realm.v1", {})
    values = role.get("client_local_send_blockers", {}).get("values")
    if values != ["personal_blocked"]:
        lint.fail(profiles_path, "Direct Conversation client-local blockers must be exactly personal_blocked")
    rows = [row for row in vectors.get("vectors", []) if isinstance(row, dict) and row.get("vector") == "ak.vector.direct_conversation.send_blocker_authority.v1"]
    if len(rows) != 1 or "history_key_unavailable" in rows[0].get("description", ""):
        lint.fail(vectors_path, "send blocker vector must not restore retired history_key_unavailable")


def description_reference_errors(mapping: dict, operations: dict, documents: dict, events: set[str],
                                 codes: set[str]) -> list[str]:
    """Resolve marked symbols from each binding, following only reachable schema edges."""
    from tools.pipeline.operation_http_contract import resolve_schema_reference

    errors = []
    for row in mapping["operations"]:
        name = row["operation"]
        text = row.get("description", "")
        tokens = set(re.findall(r"`([^`]+)`", text))
        if name.startswith("ak.self.contact.") and ".command." in name:
            # Contact descriptions also use plain identifiers for wire fields.
            tokens.update(re.findall(r"(?<![.\w])[a-z]+(?:_[a-z]+)+(?![.\w])", text))
            if "`signed_event`" not in text or "Idempotency-Key" not in text:
                errors.append(f"{name} must describe its signed request and idempotency header")
        if not tokens:
            continue
        operation = operations.get(name, {})
        names = set()
        definitions = set()
        visited = set()

        def visit(node, file):
            if not isinstance(node, dict) or (file, id(node)) in visited:
                return
            visited.add((file, id(node)))
            if ref := node.get("$ref"):
                follow(ref, file)
            for key, child in node.get("properties", {}).items():
                names.add(key)
                visit(child, file)
            for keyword in ("anyOf", "oneOf", "allOf", "prefixItems"):
                for child in node.get(keyword, []):
                    visit(child, file)
            for keyword in ("items", "additionalProperties", "then", "else"):
                visit(node.get(keyword), file)

        def follow(ref, file=""):
            node, file = resolve_schema_reference(documents, ref, file)
            if node is None:
                return
            if "#/$defs/" in ref:
                definition = ref.split("#/$defs/")[1].split("/")[0]
                definitions.update({definition, "$defs/" + definition, "#/$defs/" + definition,
                                    file + "#/$defs/" + definition})
            visit(node, file)

        for key in ("request_schema_ref", "response_schema_ref"):
            if ref := operation.get(key):
                follow(ref)
        follow("http-problem-details.schema.json")
        for response in operation.get("http_binding", {}).get("responses", {}).values():
            schema = response.get("content", {}).get("application/problem+json", {}).get("schema", {})
            for _, ref, key in walk_json(schema):
                if key == "openapi_reference" and isinstance(ref, str) and ".schema.json" in ref:
                    follow(ref)
        for token in tokens:
            category, sep, symbol = token.partition(":")
            if not sep:
                symbol = category
                if symbol.startswith("ak."):
                    category = "event"
                elif symbol in codes:
                    category = "code"
                else:
                    category = "schema" if symbol in definitions else "field"
            if symbol not in {"event": events, "code": codes, "field": names, "schema": definitions}.get(category, set()):
                errors.append(f"{name} has unresolved description reference {token!r}")
    return errors


CURSOR_REASONS = {"cursor_invalid", "cursor_expired", "cursor_integrity_invalid"}
RECOVERY_CREATE = "ak.self.recovery_session.command.create.v1"
APPROVAL_FIELDS = ["action", "effective_min_approver_count", "counted_approver_count"]


def reachable_schema_nodes(documents, roots):
    """Walk only input or output schema edges, never sibling definitions or examples."""
    from tools.pipeline.operation_http_contract import resolve_schema_reference

    pending = [(node, "") for node in roots]
    seen = set()
    while pending:
        node, file = pending.pop()
        if not isinstance(node, dict) or id(node) in seen:
            continue
        seen.add(id(node))
        yield node
        ref = node.get("$ref") or node.get("openapi_reference")
        if ref:
            target, name = resolve_schema_reference(documents, ref, file)
            if target is None:
                raise ValueError(f"unresolved HTTP schema {file}: {ref}")
            pending.append((target, name))
        for key in ("properties", "patternProperties", "dependentSchemas"):
            pending.extend((value, file) for value in node.get(key, {}).values())
        for key in ("allOf", "anyOf", "oneOf", "prefixItems"):
            pending.extend((value, file) for value in node.get(key, []))
        for key in ("items", "additionalProperties", "contains", "if", "then", "else", "not"):
            if isinstance(node.get(key), dict):
                pending.append((node[key], file))


def _closed_enum_domain(docs, node, current_file=""):
    """Resolve the closed enum/const domain of a schema node if it defines one."""
    from tools.pipeline.operation_http_contract import resolve_schema_reference

    seen = set()
    while isinstance(node, dict):
        if id(node) in seen:
            return None
        seen.add(id(node))
        ref = node.get("$ref") or node.get("openapi_reference")
        if ref:
            node, current_file = resolve_schema_reference(docs, ref, current_file)
            if node is None:
                raise ValueError(f"unresolved schema reference {current_file}: {ref}")
            continue
        if "enum" in node and isinstance(node["enum"], list):
            return set(node["enum"])
        if "const" in node:
            return {node["const"]}
        for combiner in ("oneOf", "anyOf"):
            if isinstance(node.get(combiner), list) and node[combiner]:
                branch_sets = [_closed_enum_domain(docs, item, current_file) for item in node[combiner]]
                if all(item is not None for item in branch_sets):
                    merged = set()
                    for item in branch_sets:
                        merged.update(item)
                    return merged
        return None
    return None


def verify_query_parameter_projection(catalog, documents, openapi):
    """Ensure every query_schema_ref matches HTTP and OpenAPI query parameter names and enums."""
    from tools.pipeline.operation_http_contract import resolve_schema_reference

    docs = {**documents, "": openapi}
    for op in catalog.get("operations", []):
        query_ref = op.get("query_schema_ref")
        if not query_ref:
            continue
        op_id = op["operation"]
        q_node, q_file = resolve_schema_reference(docs, query_ref, "")
        if not isinstance(q_node, dict):
            raise ValueError(f"{op_id}: unresolved query_schema_ref {query_ref}")
        raw_branches = q_node.get("oneOf") or q_node.get("anyOf") or [q_node]
        branch_props = {}
        for branch in raw_branches:
            b_node, b_file = branch, q_file
            while isinstance(b_node, dict) and (b_node.get("$ref") or b_node.get("openapi_reference")):
                ref = b_node.get("$ref") or b_node.get("openapi_reference")
                b_node, b_file = resolve_schema_reference(docs, ref, b_file)
            if not isinstance(b_node, dict):
                raise ValueError(f"{op_id}: invalid query branch in {query_ref}")
            for pname, pschema in (b_node.get("properties") or {}).items():
                branch_props.setdefault(pname, []).append((pschema, b_file))
        if not branch_props:
            raise ValueError(f"{op_id}: query_schema_ref {query_ref} declares no query properties")

        reg_params = [p for p in op.get("http_binding", {}).get("parameters", []) if p.get("in") == "query"]
        reg_by_name = {p["name"]: p for p in reg_params}
        if len(reg_by_name) != len(reg_params):
            raise ValueError(f"{op_id}: duplicate HTTP query parameter definitions")

        method, path = op["http"].split(" ", 1)
        path_item = openapi.get("paths", {}).get(path, {})
        oa_params = [
            p for p in (path_item.get("parameters", []) + path_item.get(method.lower(), {}).get("parameters", []))
            if p.get("in") == "query"
        ]
        oa_by_name = {p["name"]: p for p in oa_params}

        expected_names = set(branch_props)
        if set(reg_by_name) != expected_names:
            raise ValueError(
                f"{op_id}: HTTP query parameters {sorted(reg_by_name)} disagree with query_schema_ref {sorted(expected_names)}"
            )
        if set(oa_by_name) != expected_names:
            raise ValueError(
                f"{op_id}: OpenAPI query parameters {sorted(oa_by_name)} disagree with query_schema_ref {sorted(expected_names)}"
            )

        for pname, entries in branch_props.items():
            domains = [_closed_enum_domain(docs, schema, bfile) for schema, bfile in entries]
            if any(d is not None for d in domains):
                if not all(d is not None for d in domains):
                    raise ValueError(f"{op_id}: inconsistent enum domain across query branches for {pname}")
                expected_enum = set()
                for d in domains:
                    expected_enum.update(d)
            else:
                expected_enum = None
            reg_enum = _closed_enum_domain(docs, reg_by_name[pname].get("schema", {}), "")
            oa_enum = _closed_enum_domain(docs, oa_by_name[pname].get("schema", {}), "")
            if reg_enum != expected_enum:
                raise ValueError(
                    f"{op_id}: HTTP query parameter {pname} enum {reg_enum} disagrees with query_schema_ref {expected_enum}"
                )
            if oa_enum != expected_enum:
                raise ValueError(
                    f"{op_id}: OpenAPI query parameter {pname} enum {oa_enum} disagrees with query_schema_ref {expected_enum}"
                )


def cursor_consumers(catalog, documents, openapi):
    docs = {**documents, "": openapi}
    cursor = docs["common-ids.schema.json"]["$defs"]["cursor"]
    consumers = {entry["operation"] for entry in catalog["wait_for_bindings"]
                 if entry["binding_kind"] == "http_json"}
    for op in catalog["operations"]:
        roots = []
        if ref := op.get("request_schema_ref"):
            roots.append({"$ref": ref})
        path = op["http"].split(" ", 1)[1]
        shared = openapi["paths"].get(path, {}).get("parameters", [])
        for param in shared + op["http_binding"].get("parameters", []):
            if param.get("in") in {"query", "header"}:
                roots.append(param.get("schema"))
        if any(node is cursor for node in reachable_schema_nodes(docs, roots)):
            consumers.add(op["operation"])
    return consumers


def check_websocket_errors(registry, mapping, documents):
    base = {r["code"] for r in registry["codes"] if r["status"] == "active"}
    reasons = {r["code"]: r for r in registry["reason_codes"] if r["status"] == "active"}
    extra = ["operation_selector_required", "unsupported_operation_version", "channel_key_reused",
             "param_invalid", "cursor_invalid", "cursor_expired", "cursor_integrity_invalid"]
    reuse = reasons.get("channel_key_reused", {})
    if (mapping["websocket_open_errors"] != extra or not set(extra) <= reasons.keys()
            or reuse.get("applies_to") != ["client_sync"] or {"problem_code", "response_status"} & reuse.keys()):
        raise ValueError("invalid WebSocket open errors")
    defs = documents["websocket-frame.schema.json"]["$defs"]
    for level, expected in (("connection_error", base), ("channel_error", base.union(extra))):
        ref = defs[level]["properties"]["error"]["$ref"]
        if ref != f"#/$defs/{level}_body":
            raise ValueError(f"incorrect error carrier for {level}")
        values = defs[level + "_body"]["properties"]["error_code"]["enum"]
        if len(values) != len(expected) or set(values) != expected:
            raise ValueError(f"{level} error codes disagree with transport registry")


def verify_endpoint_projection(registry, mapping, catalog, openapi):
    expiry = "agent_key_authorization_expired"
    shared = ["device_unauthorized", "agent_paused", "agent_deactivated", expiry]
    reasons = {r["code"]: r for r in registry["reason_codes"]}
    reason = reasons[expiry]
    if (mapping["http_projection"]["self_session_endpoint_bindings"] != shared
            or reason["problem_code"] != "endpoint_revoked_or_fenced"
            or reason["response_status"] != 403
            or reason["default_recovery_class"] != "reauthenticate_or_recover"
            or reason["applies_to"] != ["auth_decision", "service_call", "event_envelope", "http"]
            or any(row["reason_code"] == expiry for row in mapping["error_outcomes"])):
        raise ValueError("invalid global runtime authorization expiry dispatch")
    gates = {"ak.gate.account.session_grant.command." + suffix + ".v1" for suffix in ("issue", "refresh")}
    specific = {r["operation"]: set(r["operation_specific"]) for r in mapping["operations"]}
    if {name for name, values in specific.items() if expiry in values} != gates:
        raise ValueError("only session issuance and refresh declare explicit runtime expiry")
    for row in catalog["operations"]:
        name = row["operation"]
        if name in gates and not set(shared) <= specific[name]:
            raise ValueError(f"{name}: incomplete endpoint admission")
        method, path = row["http"].split()
        responses = openapi["paths"][path][method.lower()]["responses"]
        standard = (name.startswith("ak.self.") and not name.startswith("ak.self.recovery_session.")
                    and any("SessionGrantAuth" in b for b in row["http_binding"]["security"]))
        statuses = {s for s, response in responses.items() if expiry in response.get("description", "")}
        if statuses != ({"403"} if standard or name in gates else set()):
            raise ValueError(f"{name}: runtime expiry leaked or missing")
        if standard or name in gates:
            description = responses["403"]["description"]
            for token in shared:
                if f"{reasons[token]['problem_code']} ({token})" not in description:
                    raise ValueError(f"{name}: missing endpoint rejection {token}")


def verify_signature_projection(mapping, catalog, scenarios, openapi):
    from tools.pipeline.operation_http_contract import signature_modes

    shared = mapping["http_projection"]["http_message_signature_bindings"]
    if shared != ["http_signature_required", "http_signature_invalid", "signature_window_invalid"]:
        raise ValueError("incomplete signature error bucket")
    prefix = catalog["high_security_session_authentication_policy"]["applies_to_operation_id_prefix"]
    explicit = {op for scenario in scenarios for op in scenario.get("operations", [])}
    expected = set()
    signed = set()
    for op in catalog["operations"]:
        name = op["operation"]
        schemes = {k for branch in op["http_binding"]["security"] for k in branch}
        modes = signature_modes(name, schemes, prefix)
        if "http_signature" in modes:
            signed.add(name)
        method, path = op["http"].split()
        unauthorized = openapi["paths"][path][method.lower()]["responses"].get("401", {})
        description = unauthorized.get("description", "")
        if any((reason in description) != bool(modes) for reason in shared):
            raise ValueError(f"{name}: shared signature projection disagrees with security")
        if method != "HEAD":
            expected.update((name, mode) for mode in modes)
        elif "content" in unauthorized:
            raise ValueError(f"{name}: HEAD must be bodyless")
    if explicit != signed or prefix != "ak.self.":
        raise ValueError("signature scenarios disagree with operation security")
    if any(set(shared).intersection(row["operation_specific"]) for row in mapping["operations"]):
        raise ValueError("operation duplicates the shared signature projection")
    actual = set()
    for row in mapping["error_outcomes"]:
        if "service_signature" in (row["auth_branch"], row["client_selected_auth_mode"]):
            raise ValueError("unknown signature mode")
        if row["reason_code"] not in shared:
            continue
        pair = row["operation"], row["client_selected_auth_mode"]
        if (pair not in expected or pair in actual or row["auth_branch"] != pair[1]
                or row["reason_code"] != "signature_window_invalid" or row["max_automatic_resubmissions"] != 1
                or row["error_code"] != "auth_expired" or row["recovery_class"] != "refresh_auth_and_retry"
                or row["request_inputs"] or row["visible_discriminator_fields"] or row["response_required"]):
            raise ValueError(f"{pair}: invalid signature retry")
        actual.add(pair)
    if actual != expected:
        raise ValueError("signature retry coverage mismatch")


def check_problem_carriers(registry, mapping, catalog, documents, openapi):
    from jsonschema import Draft202012Validator
    from tools.pipeline.operation_http_contract import problem_codes, resolve_schema_reference

    check_websocket_errors(registry, mapping, documents)
    codes = problem_codes(registry, mapping)
    schema = Draft202012Validator(documents["http-problem-details.schema.json"])
    denial = dict(type="https://arkret.org/problems/capability_denied", title="Denied", status=403,
                  detail="Denied", recovery_class="fail_terminal_no_retry")
    approval = dict(denial, type="https://arkret.org/problems/claim_required", reason_code="approval_required",
                    recovery_class="await_external_gate", action="ak.space.update",
                    effective_min_approver_count=2, counted_approver_count=1)
    if (not schema.is_valid(denial) or not schema.is_valid(approval)
            or schema.is_valid(dict(approval, counted_approver_count=2))
            or schema.is_valid(dict(approval, policy_id="private"))
            or any(schema.is_valid({k: v for k, v in approval.items() if k != field}) for field in APPROVAL_FIELDS)):
        raise ValueError("approval_required must be closed and preserve other HTTP 403 branches")
    operations = {op["operation"]: op for op in catalog["operations"]}
    consumers = cursor_consumers(catalog, documents, openapi)
    if any(CURSOR_REASONS.intersection(values) for values in mapping["http_projection"].values()):
        raise ValueError("cursor rejection reasons require an input carrier")
    if not consumers <= operations.keys():
        raise ValueError("unregistered HTTP cursor consumer")
    outcomes = mapping["error_outcomes"]
    for op, reason, parent in (
        ("ak.gate.account.recovery_completion_grant.command.issue.v1", "proof_invalid", "unauthenticated"),
        (RECOVERY_CREATE, None, "auth_expired"),
        ("ak.gate.account.session_grant.command.refresh.v1", None, "auth_expired"),
    ):
        matches = [r for r in outcomes if r["operation"] == op and r["reason_code"] == reason]
        if (len(matches) != 1 or matches[0]["error_code"] != parent
                or matches[0]["recovery_class"] != "reauthenticate_or_recover"
                or matches[0]["max_automatic_resubmissions"] != 0):
            raise ValueError(f"invalid contextual recovery outcome for {op}")
    extensions = {"invite_live_target_occupied": ["invite_id", "create_event_id"],
                  "approval_required": APPROVAL_FIELDS, "human_approval_required": ["approval_request_handle"],
                  "agent_request_not_expired": ["retry_after_ms"]}
    carrier_ops = {"ak.self.signal.command.send.v1", "ak.edge.push.command.notify.v1", "ak.edge.applet.transaction.command.submit.v1",
                   "ak.self.actor_profile.read.resolve.v1", "ak.peer.erasure_receipt.command.submit.v1"}
    audit_only = {"keypackage_claim_rate_limited", "push_route_registration_rate_limited",
                  "presign_expired", "presign_invalid", "presign_scope_mismatch"}
    if {r["code"] for r in registry["reason_codes"] if r["applies_to"] == ["audit_log"]} != audit_only:
        raise ValueError("private audit reason domain mismatch")
    for reason in registry["reason_codes"]:
        producer = reason.get("producer_contract")
        if producer and "problem_code" in reason and (
                not producer["operation_ids"] or producer["parent_code"] != reason["problem_code"]):
            raise ValueError(f"HTTP reason disagrees with producer: {reason['code']}")
    registered = {r["code"] for r in registry["reason_codes"] if r["status"] == "active"}
    active_base = {r["code"] for r in registry["codes"] if r["status"] == "active"}
    for row in mapping["operations"]:
        name = row["operation"]
        op = operations[name]
        selected = set(row["operation_specific"])
        expected = CURSOR_REASONS if name in consumers else set()
        if selected & CURSOR_REASONS != expected:
            raise ValueError(f"{name}: cursor recovery errors missing or extraneous: {expected ^ (selected & CURSOR_REASONS)}")
        if name in {"ak.self.blob.resource.get.v1", "ak.self.blob.resource.head.v1"}:
            if "not_found" not in selected or "blob_presign_invalid" in selected:
                raise ValueError(f"{name}: bearer rejection must be non-enumerating")
        if name.endswith(".keys.keypackages.command.claim.v1"):
            if "claim_failed" not in selected or selected & {
                "principal_deactivated", "last_resort_realm_affinity_violation", "last_resort_rotation_required"
            }:
                raise ValueError(f"{name}: target-private claim result exposed")
        if name == "ak.edge.push.command.notify.v1" and selected != {"duplicate_conflict"}:
            raise ValueError(f"{name}: notify failures must preserve device outcomes")
        if name == RECOVERY_CREATE:
            method, path = op["http"].split(" ", 1)
            for binding in (op["http_binding"], openapi["paths"][path][method.lower()]):
                if {k for k in binding["responses"] if k.startswith("2")} != {"200"}:
                    raise ValueError(f"{name}: only HTTP 200 may return the creation snapshot")
            if not {"duplicate_conflict", "recovery_principal_isolation", "recovery_evidence_unbound",
                    "recovery_policy_mismatch", "recovery_publication_authority_invalid"} <= selected:
                raise ValueError(f"{name}: incomplete creation conflicts")
        if name in {"ak.self.events.command.submit.v1", "ak.peer.events.command.submit.v1"}:
            if not {"approval_required", "approval_quorum_unsatisfiable", "revision_unavailable"} <= selected:
                raise ValueError(f"{name}: missing approval outcome")
        for reason in selected & extensions.keys():
            matches = [r for r in outcomes if r["operation"] == name and r["reason_code"] == reason]
            if len(matches) != 1 or matches[0]["response_required"] != extensions[reason]:
                raise ValueError(f"{name}: incomplete extension outcome for {reason}")
            if reason == "approval_required" and matches[0]["max_automatic_resubmissions"]:
                raise ValueError(f"{name}: approval must not auto-retry")
        for reason in selected & {"session_grant_replay_expired",
                                  "session_grant_replay_terminal"}:
            modes = (
                {"agent_key_proof", "account_handoff"} if name.endswith(".issue.v1") else {"session_grant"})
            rows = [r for r in outcomes if r["operation"] == name and r["reason_code"] == reason]
            fields = ["session_grant_id", "state"]
            if (len(rows) != len(modes) or {r["auth_branch"] for r in rows} != modes
                    or any(r["max_automatic_resubmissions"] != 0 or r["response_required"] != fields
                           or r["client_selected_auth_mode"] != r["auth_branch"] for r in rows)):
                raise ValueError(f"{name}: invalid recovery dispatch for {reason}")
        if name in carrier_ops or "response_carrier_reasons" in row:
            nodes = reachable_schema_nodes(documents, [{"$ref": op["response_schema_ref"]}])
            fields = [n["properties"]["reason_code"] for n in nodes if "reason_code" in n.get("properties", {})]
            declared = set()
            for item in row.get("response_carrier_reasons", []):
                reason, pointer = item["reason_code"], item["schema_pointer"]
                target, _ = resolve_schema_reference(documents, pointer, "")
                batch_limit = (name == "ak.edge.push.command.notify.v1" and reason == "rate_limited"
                               and reason in active_base)
                if ((reason not in registered and not batch_limit) or reason in selected or reason in declared or not any(target is field for field in fields)
                        or reason not in target.get("enum", [target.get("const")])):
                    raise ValueError(f"{name}: invalid response carrier {reason} at {pointer}")
                declared.add(reason)
            expected = {value for field in fields if "enum" in field or "const" in field
                        for value in field.get("enum", [field.get("const")])}
            if not declared or declared != expected:
                raise ValueError(f"{name}: incomplete response carrier enum: {declared ^ expected}")
    for reason, parent, status, recovery in (
        ("cursor_invalid", "invalid_request", 400, "fail_terminal_no_retry"),
        ("cursor_expired", "stream_resync_required", 409, "resync_state_and_rebase"),
        ("cursor_integrity_invalid", "stream_resync_required", 400, "resync_state_and_rebase"),
        ("approval_required", "claim_required", 403, "await_external_gate"),
        ("approval_quorum_unsatisfiable", "failed_precondition", 409, "fail_terminal_no_retry"),
        ("http_signature_required", "unauthenticated", 401, "reauthenticate_or_recover"),
        ("http_signature_invalid", "signature_invalid", 401, "fail_terminal_no_retry"),
        ("signature_window_invalid", "auth_expired", 401, "refresh_auth_and_retry"),
        ("blob_digest_mismatch", "schema_violation", 422, "fail_terminal_no_retry"),
        ("state_entry_limit_exceeded", "failed_precondition", 409, "fail_terminal_no_retry"),
        ("snapshot_capacity_exceeded", "failed_precondition", 409, "fail_terminal_no_retry"),
        ("proof_invalid", "signature_invalid", 401, "fail_terminal_no_retry"),
        ("recovery_evidence_unbound", "failed_precondition", 409, "fail_terminal_no_retry"),
        ("recovery_principal_isolation", "capability_denied", 403, "fail_terminal_no_retry"),
    ):
        detail = codes[reason]
        if (detail["problem_code"], detail["response_status"], detail["default_recovery_class"]) != (parent, status, recovery):
            raise ValueError(f"incorrect Problem dispatch for {reason}")


def check_operations_error_mapping_closure(lint: Lint) -> None:
    """Registered active HTTP Problems and their producers must agree."""
    registry_path = ARTIFACTS / "registry" / "error-code-registry.json"
    mapping_path = ARTIFACTS / "registry" / "operations-error-mapping.json"
    registry = load_json(lint, registry_path)
    mapping = load_json(lint, mapping_path)
    if not isinstance(registry, dict) or not isinstance(mapping, dict):
        return

    # Route failures happen before an operation_id exists. Keep their producer
    # path machine-readable and tied to active typed error codes and OpenAPI.
    route_rows = mapping.get("pre_dispatch_route_errors")
    body_rows = mapping.get("pre_dispatch_body_errors")
    active_codes = {row["code"]: row["http_status"] for row in registry["codes"] if row["status"] == "active"}
    reasons = {row["code"]: row for row in registry["reason_codes"] if row["status"] == "active"}
    for rows, stage, expected in (
        (route_rows, "router_before_operation_dispatch",
         {"unrecognized_endpoint": ("not_found", 404), "method_not_allowed": ("invalid_request", 405)}),
        (body_rows, "body_validation_before_operation_dispatch",
         {"unsupported_content_encoding": ("invalid_request", 415), "unknown_field": ("schema_violation", 422)}),
    ):
        if not isinstance(rows, list) or len(rows) != len(expected) or not all(isinstance(r, dict) for r in rows):
            lint.fail(mapping_path, f"invalid producer set for {stage}")
            continue
        actual = {row.get("reason_code"): (row.get("code"), row.get("http_status")) for row in rows}
        if actual != expected:
            lint.fail(mapping_path, f"incorrect pre-dispatch Problem projection for {stage}")
        for row in rows:
            code, reason = row.get("code"), row.get("reason_code")
            detail = reasons.get(reason, {})
            if (code not in active_codes or not detail or detail.get("problem_code", code) != code
                    or detail.get("response_status", active_codes.get(code)) != row.get("http_status")
                    or row.get("producer_stage") != stage or row.get("side_effects") != "none"
                    or row.get("problem_content_type") != "application/problem+json"):
                lint.fail(mapping_path, f"invalid pre-dispatch producer for {reason!r}")
    active_codes.update({k: v["response_status"] for k, v in reasons.items() if "response_status" in v})

    openapi_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
    openapi = load_yaml(lint, openapi_path)
    responses = (openapi or {}).get("components", {}).get("responses", {}) if isinstance(openapi, dict) else {}
    for response_name, code in (("UnrecognizedEndpoint", "unrecognized_endpoint"), ("MethodNotAllowed", "method_not_allowed")):
        response = responses.get(response_name, {})
        if (response.get("x-arkret-route-error-code") != code
                or reasons.get(code, {}).get("problem_code") not in response.get("description", "").split()
                or "application/problem+json" not in response.get("content", {})):
            lint.fail(openapi_path, f"{response_name} must expose canonical route Problem code {code!r}")

    from .prose import unknown_problem_types

    for path in [ARTIFACTS / "registry/contract-registry.json", openapi_path,
                 *(ARTIFACTS / "schemas").rglob("*.json"), *(ARTIFACTS / "fixtures").rglob("*.json")]:
        for slug in sorted(unknown_problem_types(path.read_text(encoding="utf-8"), set(active_codes))):
            lint.fail(path, f"unregistered Problem type: {slug}")

    known_codes = {
        row.get("code")
        for section in ("codes", "reason_codes")
        for row in registry.get(section, [])
        if isinstance(row, dict) and isinstance(row.get("code"), str)
    }
    from tools.pipeline.operation_http_contract import schema_documents

    catalog = load_json(lint, ARTIFACTS / "registry" / "operation-registry.json") or {}
    events = load_json(lint, ARTIFACTS / "registry" / "event-kind-registry.json") or {}
    try:
        contract = load_json(lint, ARTIFACTS / "registry/contract-registry.json")
        docs = schema_documents(ARTIFACTS / "schemas")
        verify_endpoint_projection(registry, mapping, catalog, openapi)
        verify_signature_projection(mapping, catalog, contract["http_signature_contract_registry"]["scenarios"], openapi)
        verify_query_parameter_projection(catalog, docs, openapi)
        check_problem_carriers(registry, mapping, catalog, docs, openapi)
    except (KeyError, ValueError, TypeError) as exc:
        lint.fail(mapping_path, f"HTTP error carriers: {exc}")
    for error in description_reference_errors(
        mapping, {op["operation"]: op for op in catalog.get("operations", [])},
        schema_documents(ARTIFACTS / "schemas"),
        {row["event_kind"] for row in events.get("event_kinds", [])}, known_codes,
    ):
        lint.fail(mapping_path, error)
    unresolved: set[str] = set()
    mapped: set[str] = set()
    pre_dispatch_codes: set[str] = set()
    for rows in (route_rows, body_rows):
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                for field in ("code", "reason_code"):
                    val = row.get(field)
                    if isinstance(val, str):
                        mapped.add(val)
                        pre_dispatch_codes.add(val)

    universal_set: set[str] = set()
    rules = mapping.get("rules")
    if isinstance(rules, dict):
        universal = rules.get("universal_codes")
        if isinstance(universal, str):
            match = re.search(r"any of:\s*(?P<codes>.*?)(?:\.|$)", universal)
            code_text = match.group("codes") if match else universal
            for raw_code in code_text.split(","):
                code = raw_code.strip().strip(".")
                if not re.fullmatch(r"[a-z][a-z0-9_]+", code):
                    continue
                mapped.add(code)
                universal_set.add(code)
                if code not in known_codes:
                    unresolved.add(code)
    for bucket in (mapping.get("http_projection") or {}).values():
        if isinstance(bucket, list):
            for item in bucket:
                if isinstance(item, str):
                    universal_set.add(item)
                    mapped.add(item)

    per_operation_codes: dict[str, set[str]] = {}
    operations = mapping.get("operations")
    if isinstance(operations, list):
        for index, row in enumerate(operations):
            if not isinstance(row, dict):
                lint.fail(mapping_path, f"operations[{index}] must be an object")
                continue
            op_name = row.get("operation")
            if isinstance(op_name, str):
                per_operation_codes.setdefault(op_name, set()).update(
                    code for code in row.get("operation_specific", []) if isinstance(code, str)
                )
            if row.get("operation") == "ak.self.keys.keypackages.command.consume.v1":
                if "device_unauthorized" not in row.get("operation_specific", []):
                    lint.fail(mapping_path, "KeyPackage consume current Device authorization error missing: device_unauthorized")
            for code in row.get("operation_specific", []):
                if not isinstance(code, str):
                    lint.fail(mapping_path, f"operations[{index}].operation_specific contains non-string code")
                    continue
                mapped.add(code)
                if code not in known_codes:
                    unresolved.add(code)

    for row in mapping["operations"]:
        mapped.update(item["reason_code"] for item in row.get("response_carrier_reasons", []))
    websocket_open_codes = mapping.get("websocket_open_errors")
    if isinstance(websocket_open_codes, list):
        mapped.update(websocket_open_codes)
        unresolved.update(set(websocket_open_codes) - known_codes)

    for code in sorted(unresolved):
        lint.fail(mapping_path, f"error code referenced but not in error-code-registry.json: {code!r}")
    mapped.update(row["problem_code"] for row in registry["reason_codes"]
                  if "problem_code" in row and row["code"] in mapped)
    for code in sorted(active_codes.keys() - mapped):
        lint.fail(registry_path, f"active HTTP Problem has no operation or pre-dispatch producer: {code!r}")

    # Zero-orphan active HTTP reason_code gate: every active reason_code whose applies_to
    # is not purely local/offline/wire-status must be mapped to at least one operation or
    # pre-dispatch producer in operations-error-mapping.json.
    non_http_only_domains = {
        "audit_log",
        "wire_status",
        "namespace_registration",
        "client_validation",
        "crypto",
        "local_clock",
        "client_sync",
        "view_projection",
        "keypackage_lifecycle",
        "device_recovery",
        "recovery_transaction",
        "encoding",
        "identity_resolution",
    }
    non_http_wire_or_internal_tokens = {
        "ok",
        "consent_revoke",
        "operator_rejected",
        "proof_failed",
        "risk_policy",
    }
    for row in registry.get("reason_codes", []):
        if not isinstance(row, dict) or row.get("status") != "active":
            continue
        rcode = row.get("code")
        if not isinstance(rcode, str) or rcode in mapped or rcode in non_http_wire_or_internal_tokens:
            continue
        applies = set(row.get("applies_to") or [])
        if applies and applies <= non_http_only_domains:
            continue
        lint.fail(
            mapping_path,
            f"active HTTP reason_code in error-code-registry.json has no operation or pre-dispatch mapping: {rcode!r}",
        )

    # Operation-bound fixture (error_code, reason_code) closure against operations-error-mapping.json
    if per_operation_codes:
        global_http_codes = universal_set | pre_dispatch_codes

        def check_fixture_op_errors(
            node: Any, path_str: str, fixture_file: Path, inherited_op: str | None = None
        ) -> None:
            if isinstance(node, dict):
                local_op = node.get("operation")
                cur_op = (
                    local_op
                    if isinstance(local_op, str) and local_op in per_operation_codes
                    else inherited_op
                )
                is_expectation_node = path_str.endswith((".expected", ".expected_error", ".error")) or any(
                    k in node for k in ("expected_error_code", "expected_reason_code")
                )
                if is_expectation_node and node.get("expected_reason_code") in reasons:
                    parent = reasons[node["expected_reason_code"]].get("problem_code")
                    if parent and "expected_error_code" in node and node["expected_error_code"] != parent:
                        lint.fail(fixture_file, f"{path_str}: expected error and reason disagree")
                if cur_op and is_expectation_node:
                    allowed_for_op = per_operation_codes[cur_op] | global_http_codes
                    parents = {reasons[c]["problem_code"] for c in allowed_for_op
                               if c in reasons and "problem_code" in reasons[c]}
                    for field in ("error_code", "expected_error_code", "reason_code", "expected_reason_code"):
                        val = node.get(field)
                        if field == "expected_error_code" and isinstance(val, str):
                            if val not in active_codes or val not in allowed_for_op | parents:
                                lint.fail(fixture_file, f"{path_str}.{field}: invalid Problem parent {val!r}")
                            continue
                        if field == "expected_reason_code" and isinstance(val, str) and val not in reasons:
                            lint.fail(fixture_file, f"{path_str}.{field}: unregistered reason {val!r}")
                        if isinstance(val, str) and val in known_codes and val not in allowed_for_op | parents:
                            lint.fail(
                                fixture_file,
                                f"{path_str}.{field} asserts {val!r} on {cur_op}, which is missing from operations-error-mapping.json",
                            )
                for key, child in node.items():
                    if key in ("revoke_plan", "input", "request", "payload", "mutated_input"):
                        continue
                    check_fixture_op_errors(child, f"{path_str}.{key}", fixture_file, cur_op)
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    check_fixture_op_errors(item, f"{path_str}[{idx}]", fixture_file, inherited_op)

        for fixture_file in sorted((ARTIFACTS / "fixtures").rglob("*.json")):
            fdoc = load_json(lint, fixture_file)
            if fdoc is not None:
                check_fixture_op_errors(fdoc, "$", fixture_file)

    # Coverage invariant (rules.operation_coverage): every operation_id in
    # operation-registry.json MUST appear in operations[] exactly once, and
    # operations[] MUST NOT reference an operation_id absent from the registry.
    op_registry_path = ARTIFACTS / "registry" / "operation-registry.json"
    op_registry = load_json(lint, op_registry_path)
    if isinstance(op_registry, dict) and isinstance(operations, list):
        registry_http = {
            row["operation"]: row.get("http")
            for row in op_registry.get("operations", [])
            if isinstance(row, dict) and isinstance(row.get("operation"), str)
        }
        registry_notes = {row["operation"]: row.get("notes", "") for row in op_registry.get("operations", []) if isinstance(row, dict) and "operation" in row}
        for row in operations:
            if not isinstance(row, dict):
                continue
            prose = registry_notes.get(row.get("operation"), "") + " " + row.get("description", "")
            for required_code in ("not_found", "revision_unavailable"):
                if re.search(rf"(?<![a-z_]){required_code}(?![a-z_])", prose) and required_code not in row.get("operation_specific", []):
                    lint.fail(mapping_path, f"explicit domain error mapping missing: {required_code} for {row.get('operation')}")
        registry_ids = set(registry_http)
        mapping_counts: dict[str, int] = {}
        for row in operations:
            if isinstance(row, dict) and isinstance(row.get("operation"), str):
                op_id = row["operation"]
                mapping_counts[op_id] = mapping_counts.get(op_id, 0) + 1
                if op_id in registry_http and row.get("http_alias") != registry_http[op_id]:
                    lint.fail(mapping_path, f"operations[] http_alias differs from operation-registry.json for {op_id!r}")
        for op_id in sorted(registry_ids):
            count = mapping_counts.get(op_id, 0)
            if count == 0:
                lint.fail(mapping_path, f"operation_id in operation-registry.json missing from operations[]: {op_id!r}")
            elif count > 1:
                lint.fail(mapping_path, f"operation_id appears {count} times in operations[] (must be exactly once): {op_id!r}")
        for op_id in sorted(mapping_counts):
            if op_id not in registry_ids:
                lint.fail(mapping_path, f"operations[] references operation_id absent from operation-registry.json: {op_id!r}")


def check_fixture_reject_reason_closure(lint: Lint) -> None:
    """Fixture reject `reason` codes must resolve in error-code-registry.json.

    Only enumerable reason_code-style values (snake_case identifiers) sitting in
    a reject / deny decision context (or a rollback object) are gated; free-text
    `reason` prose is ignored per the models/common-fields.md reason vs
    reason_code convention.
    """
    registry_path = ARTIFACTS / "registry" / "error-code-registry.json"
    registry = load_json(lint, registry_path)
    if not isinstance(registry, dict):
        return
    known_codes = {
        row.get("code")
        for section in ("codes", "reason_codes")
        for row in registry.get(section, [])
        if isinstance(row, dict) and isinstance(row.get("code"), str)
    }

    def is_reject(value: Any) -> bool:
        return isinstance(value, str) and ("reject" in value or value == "deny")

    def walk(node: Any, parent_key: str | None, json_path: str, path: Path) -> None:
        if isinstance(node, dict):
            reason = node.get("reason")
            if isinstance(reason, str) and _REJECT_REASON_CODE_RE.fullmatch(reason):
                reject_ctx = parent_key == "rollback" or any(
                    is_reject(node.get(key)) for key in FIXTURE_REJECT_DECISION_KEYS
                )
                if reject_ctx and reason not in known_codes:
                    lint.fail(
                        path,
                        f"{json_path}.reason reject code not in error-code-registry.json: {reason!r}",
                    )
            for key, value in node.items():
                walk(value, key, f"{json_path}/{key}", path)
        elif isinstance(node, list):
            for index, value in enumerate(node):
                walk(value, parent_key, f"{json_path}[{index}]", path)

    for path in sorted((ARTIFACTS / "fixtures").glob("**/*.json")):
        data = load_json(lint, path)
        if data is not None:
            walk(data, None, "$", path)


def check_openapi_no_floating_number(lint: Lint) -> None:
    """T4-5: forbid `type: number` in OpenAPI.

    v1 wire mandates integer-only JSON numbers (see encoding.md §2). Any
    `type: number` in OpenAPI would generate float/double SDK fields and
    break canonical-bytes interop. The forbidden-fields list below carries
    explicit waivers for known non-canonical surfaces.
    """
    openapi_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
    if not openapi_path.exists():
        return
    lines = openapi_path.read_text(encoding="utf-8").splitlines()

    # Walk line-by-line; a waiver comment makes the next few lines'
    # `type: number` legal. Window of 8 lines is generous enough for
    # any reasonable YAML block while keeping the scan O(n).
    waiver_re = re.compile(r"#\s*lint-waiver\(type:number\)\s*:")
    type_number_re = re.compile(r"^\s*-?\s*type:\s*number\s*(?:#.*)?$")

    waiver_window = 0
    for line_no, line in enumerate(lines, start=1):
        if waiver_re.search(line):
            # next ≤ 8 lines may carry the waivered `type: number`
            waiver_window = 8
            continue
        if type_number_re.match(line):
            if waiver_window > 0:
                waiver_window = 0  # consume the waiver
                continue
            lint.fail(
                openapi_path,
                f"line {line_no}: `type: number` is forbidden in v1 wire; "
                "use integer + scale, or add a `# lint-waiver(type:number): <reason>` "
                "comment within 8 lines for non-canonical surfaces",
            )
        elif waiver_window > 0:
            waiver_window -= 1


def _load_field_order_rules(lint: Lint) -> dict[str, Any]:
    """Load the declarative field-ordering rule config (C-BET-03).

    Falls back to the historical hard-coded rule set if the config is missing or
    malformed, so the gate never silently stops enforcing ordering.
    """
    default = {
        "hard_precedence": [
            {"earlier": "created_by", "later": "created_at"},
            {"earlier": "created_at", "later": "updated_at"},
            {"earlier": "updated_by", "later": "updated_at"},
        ],
        "hard_immediate_follow": [
            {"anchor": "state", "marker": "state_changed_at"},
            {"anchor": "stage", "marker": "stage_changed_at"},
        ],
        "ordered_groups": {},
        "role_after_subject": {},
    }
    if not FIELD_ORDER_RULES_PATH.exists():
        return default
    try:
        data = json.loads(FIELD_ORDER_RULES_PATH.read_text(encoding="utf-8"))
    except Exception as exc:  # pragma: no cover - config corruption
        lint.fail(FIELD_ORDER_RULES_PATH, f"invalid field-order rule config: {exc}")
        return default
    if not isinstance(data, dict):
        lint.fail(FIELD_ORDER_RULES_PATH, "field-order rule config must be a JSON object")
        return default
    return {**default, **data}


def check_field_order(lint: Lint) -> None:
    """Canonical field ordering gate (models/common-fields.md §3.2; C-BET-03).

    Rules are loaded from the declarative ``tools/data/naming/field-order-rules.json`` config
    and applied recursively to every object's ``properties`` in all schema files
    (and to the relative order of ``required`` entries against ``properties``).

    Two enforcement tiers:

    * Hard rules (errors) — wire-stable leading-group, precedence and
      immediate-follow rules
      that already hold across every current schema:
        - created_by MUST precede created_at; created_at MUST precede updated_at;
          updated_by MUST precede updated_at.
        - state_changed_at MUST immediately follow state; stage_changed_at MUST
          immediately follow stage.

    * Ordered-group rules (errors) — coverage for validity / issuance /
      audit-tail member fields (issued_at, not_before, effective_at,
      expires_at, revoked_*, updated_*) and ``role`` placement. These rules are
      presence-conditional and currently hold across the registered schemas, so
      drift is a lint error rather than an advisory warning.

    All checks are presence-conditional, so intended exceptions (Read Cursor has
    no created_at, Capability Grant uses issued_at) never trigger.
    """

    rules = _load_field_order_rules(lint)
    leading_group = rules.get("leading_group") or []
    hard_precedence = rules.get("hard_precedence") or []
    hard_immediate = rules.get("hard_immediate_follow") or []
    ordered_groups = rules.get("ordered_groups") or {}
    cluster_precedence = rules.get("cluster_precedence") or []
    role_rule = rules.get("role_after_subject") or {}
    subject_anchors = set(role_rule.get("subject_anchors") or [])
    role_field = role_rule.get("role_field")

    def check_order_of_keys(
        path: Path,
        json_path: str,
        keys: list[str],
        where: str,
        enforce_leading_group: bool,
    ) -> None:
        index = {key: position for position, key in enumerate(keys)}

        # Optional leaders still precede business fields. A lone scope in a DTO is not a prefix.
        for field in ("status", "deletion_audit"):
            if field in index and any(index.get(stamp, len(keys)) < index[field]
                                      for stamp in ("created_at", "updated_at")):
                lint.fail(path, f"{json_path}.{where}: {field} follows an audit timestamp")
        if enforce_leading_group:
            present_leaders = [member for member in leading_group if member in index]
            if keys[:len(present_leaders)] != present_leaders:
                lint.fail(
                    path,
                    f"{json_path}.{where}: leading group {present_leaders} MUST occupy "
                    "the first declared slots in that order",
                )

        # Hard precedence (errors).
        for rule in hard_precedence:
            earlier = rule.get("earlier")
            later = rule.get("later")
            if earlier in index and later in index and index[earlier] > index[later]:
                lint.fail(
                    path,
                    f"{json_path}.{where}: field order: '{earlier}' MUST precede '{later}'",
                )

        # Hard immediate-follow (errors). Only meaningful for properties ordering.
        if where == "properties":
            for rule in hard_immediate:
                anchor = rule.get("anchor")
                marker = rule.get("marker")
                if anchor in index and marker in index and index[marker] != index[anchor] + 1:
                    lint.fail(
                        path,
                        f"{json_path}.{where}: '{marker}' MUST immediately follow '{anchor}'",
                    )

        # Ordered-group relative ordering (errors).
        for group_name, members in ordered_groups.items():
            if group_name.startswith("$") or not isinstance(members, list):
                continue
            present = [m for m in members if m in index]
            for i in range(len(present)):
                for j in range(i + 1, len(present)):
                    earlier, later = present[i], present[j]
                    if index[earlier] > index[later]:
                        lint.fail(
                            path,
                            f"{json_path}.{where}: group '{group_name}' ordering: "
                            f"'{earlier}' MUST precede '{later}'",
                        )

        # Cluster precedence (errors): every present member of the earlier
        # cluster MUST precede every present member of the later cluster.
        for rule in cluster_precedence:
            if not isinstance(rule, dict):
                continue
            earlier_present = [m for m in (rule.get("earlier") or []) if m in index]
            later_present = [m for m in (rule.get("later") or []) if m in index]
            if earlier_present and later_present:
                latest_earlier = max(index[m] for m in earlier_present)
                earliest_later = min(index[m] for m in later_present)
                if latest_earlier > earliest_later:
                    offending_earlier = max(earlier_present, key=lambda m: index[m])
                    offending_later = min(later_present, key=lambda m: index[m])
                    lint.fail(
                        path,
                        f"{json_path}.{where}: validity cluster MUST precede creation/audit cluster: "
                        f"'{offending_earlier}' MUST precede '{offending_later}'",
                    )

        # role placement relative to subject/issuer anchor (error).
        if role_field and role_field in index:
            anchors_present = [a for a in subject_anchors if a in index]
            if anchors_present:
                earliest_anchor = min(index[a] for a in anchors_present)
                if index[role_field] < earliest_anchor:
                    lint.fail(
                        path,
                        f"{json_path}.{where}: '{role_field}' MUST follow its "
                        f"subject/issuer identity field",
                    )

    def check_node(path: Path, json_path: str, node: dict) -> None:
        required = node.get("required")
        if isinstance(required, list):
            seen_required: set[str] = set()
            duplicate_required: list[str] = []
            for member in required:
                if not isinstance(member, str):
                    continue
                if member in seen_required and member not in duplicate_required:
                    duplicate_required.append(member)
                seen_required.add(member)
            if duplicate_required:
                lint.fail(
                    path,
                    f"{json_path}.required: duplicate member(s): {duplicate_required}",
                )
        props = node.get("properties")
        if isinstance(props, dict):
            from .schemas import check_presence_contract
            check_presence_contract(lint, path, json_path, node)
            seen_proof = False
            for name in props:
                if name in {"proof", "proofs", "signature", "signatures"}:
                    seen_proof = True
                elif seen_proof:
                    lint.fail(path, f"{json_path}.properties.{name}: business field follows proof or signature")
            present_leaders = [member for member in leading_group if member in props]
            enforce_leading_group = len(present_leaders) >= 2 or (
                present_leaders == ["schema"] and isinstance(required, list) and required[:1] == ["schema"]
            )
            check_order_of_keys(
                path,
                json_path,
                list(props.keys()),
                "properties",
                enforce_leading_group,
            )
            if isinstance(required, list):
                required_set = {
                    member for member in required if isinstance(member, str)
                }
                local_required = [
                    member
                    for member in required
                    if isinstance(member, str) and member in props
                ]
                expected_local_required = [
                    member for member in props if member in required_set
                ]
                if local_required != expected_local_required:
                    lint.fail(
                        path,
                        f"{json_path}.required: locally declared members MUST follow "
                        f"properties order; expected {expected_local_required}, "
                        f"got {local_required}",
                    )

                # Check required entries in the order they are declared. A field
                # listed in required but absent from properties is left to the
                # existing schema-shape checks; we only order known property keys.
                req_keys = [r for r in required if isinstance(r, str)]
                check_order_of_keys(
                    path,
                    json_path,
                    req_keys,
                    "required",
                    enforce_leading_group,
                )

    def recurse(path: Path, json_path: str, node: Any) -> None:
        if isinstance(node, dict):
            check_node(path, json_path, node)
            for key, child in node.items():
                recurse(path, f"{json_path}.{key}", child)
        elif isinstance(node, list):
            for position, child in enumerate(node):
                recurse(path, f"{json_path}[{position}]", child)

    for schema_path in sorted((ARTIFACTS / "schemas").glob("*.schema.json")):
        data = load_json(lint, schema_path)
        if data is not None:
            recurse(schema_path, "$", data)


def check_model_required_field_table_coverage(lint: Lint) -> None:
    """Ensure core model field tables list every schema-required top-level field."""

    model_tables = [
        (
            "spec/v1/zh/models/realm-and-space.md",
            "spec/v1/artifacts/schemas/realm.schema.json",
            "ak.schema.realm.v1",
        ),
        (
            "spec/v1/zh/models/realm-and-space.md",
            "spec/v1/artifacts/schemas/space.schema.json",
            "ak.schema.space.v1",
        ),
        (
            "spec/v1/zh/models/strand-and-message.md",
            "spec/v1/artifacts/schemas/strand.schema.json",
            "ak.schema.strand.v1",
        ),
        (
            "spec/v1/zh/models/strand-and-message.md",
            "spec/v1/artifacts/schemas/message.schema.json",
            "ak.schema.message.v1",
        ),
        (
            "spec/v1/zh/models/relation.md",
            "spec/v1/artifacts/schemas/relation.schema.json",
            "ak.schema.relation.v1",
        ),
        (
            "spec/v1/zh/models/actor.md",
            "spec/v1/artifacts/schemas/actor-profile.schema.json",
            "ak.schema.actor_profile.v1",
        ),
    ]

    row_field_re = re.compile(r"^\|\s*`([^`]+)`\s*\|", re.MULTILINE)
    next_heading_re = re.compile(r"^#{2,6}\s+", re.MULTILINE)

    for doc_rel, schema_rel, schema_id in model_tables:
        doc_path = ROOT / doc_rel
        schema_path = ROOT / schema_rel
        schema = load_json(lint, schema_path)
        if not isinstance(schema, dict):
            continue
        required = schema.get("required")
        if not isinstance(required, list):
            continue
        try:
            text = doc_path.read_text(encoding="utf-8")
        except Exception as exc:
            lint.fail(doc_path, f"cannot read model field table: {exc}")
            continue

        marker = f"Schema id: `{schema_id}`"
        marker_index = text.find(marker)
        if marker_index < 0:
            lint.fail(doc_path, f"missing model field table marker for {schema_id}")
            continue

        table_region = text[marker_index + len(marker) :]
        next_heading = next_heading_re.search(table_region)
        if next_heading:
            table_region = table_region[: next_heading.start()]
        table_fields = {match.group(1) for match in row_field_re.finditer(table_region)}
        missing = [field for field in required if isinstance(field, str) and field not in table_fields]
        if missing:
            lint.fail(
                doc_path,
                f"{schema_id} field table missing schema-required field(s): {', '.join(missing)}",
            )


def check_exporter_label_registry(lint: Lint) -> None:
    """Validate the media exporter-label registry.

    Each label is a wire-breaking key-derivation domain separation parameter;
    the registry is the single source of truth for label string, Context field
    shape, output length, and applicable profiles.
    """
    path = ARTIFACTS / "registry" / "exporter-label-registry.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        lint.fail(path, "exporter-label-registry.json must be a JSON object")
        return
    labels = data.get("labels")
    if not isinstance(labels, list) or not labels:
        lint.fail(path, "exporter-label-registry.json: labels MUST be a non-empty list")
        return
    from .blob_content_key import check as check_blob_content_key
    check_blob_content_key(lint, data)
    required = {"label", "context_fields", "output_bytes", "applies_to_profiles"}
    seen: set[str] = set()
    for index, entry in enumerate(labels):
        if not isinstance(entry, dict):
            lint.fail(path, f"labels[{index}] must be an object")
            continue
        for missing in sorted(required - set(entry.keys())):
            lint.fail(path, f"labels[{index}] missing required key: {missing}")
        label = entry.get("label")
        if isinstance(label, str):
            if label in seen:
                lint.fail(path, f"duplicate exporter label: {label}")
            seen.add(label)
        context_fields = entry.get("context_fields")
        if not isinstance(context_fields, list):
            lint.fail(path, f"labels[{index}] context_fields MUST be a list")
        elif not context_fields:
            if entry.get("primitive") != "ExpandWithLabel" or entry.get("empty_context_forbidden") is not False:
                lint.fail(
                    path,
                    f"labels[{index}] empty context_fields is allowed only for an explicitly empty-context ExpandWithLabel entry",
                )
            if not isinstance(entry.get("context_encoding"), str) or "empty" not in entry["context_encoding"]:
                lint.fail(path, f"labels[{index}] empty-context entry must define context_encoding")


def json_pointer_get(data: Any, pointer: str) -> Any:
    current = data
    for token in pointer.removeprefix("/").split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and token in current:
            current = current[token]
            continue
        return None
    return current


def check_alg_registry(lint: Lint) -> None:
    path = ARTIFACTS / "registry" / "signature-alg-registry.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return
    algorithms = data.get("algorithms")
    if not isinstance(algorithms, list) or not algorithms:
        lint.fail(path, "algorithms must be a non-empty array")
        return

    algs_by_proof_kind: dict[str, set[str]] = {
        "raw_detached_signature": set(),
    }
    http_message_signature_algorithms: set[str] = set(data.get("external_http_signature_algorithms", []))
    canonical_ids: set[str] = set()
    for index, row in enumerate(algorithms):
        label = f"algorithms[{index}]"
        if not isinstance(row, dict):
            lint.fail(path, f"{label} must be an object")
            continue
        canonical_id = row.get("canonical_id")
        jose_algorithm = row.get("jose_algorithm")
        raw_signature_algorithm = row.get("raw_signature_algorithm")
        http_message_signature_algorithm = row.get("http_message_signature_algorithm")
        proof_kinds = row.get("proof_kinds")
        status = row.get("status")
        if not isinstance(canonical_id, str) or not canonical_id:
            lint.fail(path, f"{label}.canonical_id must be a non-empty string")
            continue
        if canonical_id in canonical_ids:
            lint.fail(path, f"duplicate canonical_id: {canonical_id}")
        canonical_ids.add(canonical_id)
        if status == "active":
            if not isinstance(proof_kinds, list) or not proof_kinds:
                lint.fail(path, f"{label}.proof_kinds must be a non-empty array")
                continue
            for proof_kind in proof_kinds:
                if proof_kind not in algs_by_proof_kind:
                    lint.fail(path, f"{label}.proof_kinds contains unsupported kind {proof_kind!r}")
                    continue
                algorithm = raw_signature_algorithm
                if algorithm != "Ed25519":
                    lint.fail(path, f"{label} must use Ed25519")
                if not isinstance(algorithm, str) or not algorithm:
                    lint.fail(path, f"{label} lacks an algorithm mapping for {proof_kind}")
                    continue
                algs_by_proof_kind[proof_kind].add(algorithm)
            if isinstance(http_message_signature_algorithm, str) and http_message_signature_algorithm:
                http_message_signature_algorithms.add(http_message_signature_algorithm)

    if data.get("external_http_signature_algorithms") != ["ecdsa-p256-sha256"]:
        lint.fail(path, "unexpected external HTTP signature algorithm")
    expected_raw = sorted(algs_by_proof_kind["raw_detached_signature"])
    allowed_alg_property = (
        "websocket-dpop-proof.schema.json",
        "/$defs/protected_header/properties/alg",
    )

    def algorithm_properties(value: Any, pointer: str = "") -> Iterable[tuple[str, str, Any]]:
        if isinstance(value, dict):
            properties = value.get("properties")
            if isinstance(properties, dict):
                for name, property_schema in properties.items():
                    yield name, f"{pointer}/properties/{name}", property_schema
            for key, child in value.items():
                yield from algorithm_properties(child, f"{pointer}/{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                yield from algorithm_properties(child, f"{pointer}/{index}")

    for schema_path in sorted((ARTIFACTS / "schemas").glob("*.json")):
        schema = load_json(lint, schema_path)
        if not isinstance(schema, dict):
            continue
        for name, pointer, property_schema in algorithm_properties(schema):
            if name == "alg" and (schema_path.name, pointer) != allowed_alg_property:
                lint.fail(
                    schema_path,
                    f"{pointer} uses JOSE-only shorthand alg in an Arkret-owned object",
                )
            if name == "accepted_algs" or name.endswith("_alg"):
                lint.fail(schema_path, f"{pointer} uses forbidden abbreviated algorithm field {name}")
            if name == "jws":
                lint.fail(schema_path, f"{pointer} unexpected native proof carrier")
            if name != "signature_algorithm" or not isinstance(property_schema, dict):
                continue
            resolved = property_schema
            ref = resolved.get("$ref")
            if isinstance(ref, str) and ref.startswith("#/"):
                resolved = json_pointer_get(schema, ref.removeprefix("#"))
            values: list[str] = []
            if isinstance(resolved, dict) and isinstance(resolved.get("const"), str):
                values = [resolved["const"]]
            elif isinstance(resolved, dict) and isinstance(resolved.get("enum"), list):
                values = [item for item in resolved["enum"] if isinstance(item, str)]
            if not values:
                lint.fail(
                    schema_path,
                    f"{pointer} must fail closed with an explicit const/enum from raw_signature_algorithm mappings",
                )
            elif not set(values).issubset(set(expected_raw)):
                lint.fail(
                    schema_path,
                    f"{pointer} contains values outside active raw_signature_algorithm mappings: {values!r}; allowed={expected_raw!r}",
                )

    def check_fixture_algorithm_names(value: Any, fixture_path: Path, pointer: str = "") -> None:
        if isinstance(value, dict):
            for short_name in (
                name for name in value if name == "accepted_algs" or name.endswith("_alg")
            ):
                lint.fail(
                    fixture_path,
                    f"{pointer}/{short_name} uses forbidden abbreviated algorithm field {short_name}",
                )
            if "alg" in value:
                path_tokens = {token for token in pointer.split("/") if token}
                is_protected_header = bool(path_tokens & {"protected_header", "protected"})
                is_jwk = value.get("kty") in {"OKP", "EC", "RSA", "AKP"} and (
                    "crv" in value or "x" in value or "n" in value or "pub" in value
                )
                if not is_protected_header and not is_jwk:
                    lint.fail(
                        fixture_path,
                        f"{pointer}/alg uses JOSE-only shorthand outside a protected header or JWK",
                    )
            for key, child in value.items():
                if key == "jws":
                    lint.fail(fixture_path, f"{pointer}: unexpected native proof carrier")
                check_fixture_algorithm_names(child, fixture_path, f"{pointer}/{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                check_fixture_algorithm_names(child, fixture_path, f"{pointer}/{index}")

    for fixture_path in sorted((ARTIFACTS / "fixtures").glob("*.json")):
        fixture = load_json(lint, fixture_path)
        if fixture is not None:
            check_fixture_algorithm_names(fixture, fixture_path)

    dpop_alg = load_json(lint, ARTIFACTS / "schemas" / allowed_alg_property[0])
    dpop_value = json_pointer_get(dpop_alg, allowed_alg_property[1]) if isinstance(dpop_alg, dict) else None
    dpop_const = dpop_value.get("const") if isinstance(dpop_value, dict) else None
    # DPoP uses its JOSE mapping independently of native detached carriers.
    active_jose = {row.get("jose_algorithm") for row in algorithms
                   if isinstance(row, dict) and row.get("status") == "active" and row.get("jose_algorithm")}
    if dpop_const not in active_jose:
        lint.fail(
            ARTIFACTS / "schemas" / allowed_alg_property[0],
            f"{allowed_alg_property[1]} must use an active jose_algorithm; got {dpop_const!r}",
        )

    applet_path = ARTIFACTS / "schemas" / "applet-package.schema.json"
    applet_schema = load_json(lint, applet_path)
    accepted_http_algorithms = json_pointer_get(
        applet_schema,
        "/$defs/http_message_signature_algorithm/enum",
    ) if isinstance(applet_schema, dict) else None
    if set(accepted_http_algorithms or []) != http_message_signature_algorithms:
        lint.fail(
            applet_path,
            "webhook_signature_policy.accepted_signature_algorithms must exactly match active "
            f"http_message_signature_algorithm mappings: {sorted(http_message_signature_algorithms)!r}",
        )


def check_applet_install_epoch_evidence_carrier(lint: Lint) -> None:
    package_path = ARTIFACTS / "schemas" / "applet-package.schema.json"
    install_path = ARTIFACTS / "schemas" / "applet-install-operations.schema.json"
    authoring_path = ARTIFACTS / "schemas" / "applet-install-authoring.schema.json"
    package = load_json(lint, package_path)
    install = load_json(lint, install_path)
    authoring = load_json(lint, authoring_path)
    if not isinstance(package, dict) or not isinstance(install, dict) or not isinstance(authoring, dict):
        return

    package_properties = package.get("properties")
    if not isinstance(package_properties, dict):
        lint.fail(package_path, "AppletPackage properties must be an object")
    elif "registration_epoch_evidence" in package_properties:
        lint.fail(
            package_path,
            "registration_epoch_evidence must not enter the controller-signed AppletPackage",
        )
    if package.get("additionalProperties") is not False:
        lint.fail(package_path, "AppletPackage must reject unknown evidence placement")
    if "patternProperties" in package:
        lint.fail(package_path, "AppletPackage must not retain a top-level extension escape hatch")

    definitions = install.get("$defs")
    if not isinstance(definitions, dict):
        lint.fail(install_path, "install operation $defs must be an object")
        return
    authoring_defs = authoring.get("$defs")
    if not isinstance(authoring_defs, dict):
        lint.fail(authoring_path, "install authoring $defs must be an object")
        return
    evidence = authoring_defs.get("registration_epoch_evidence")
    if evidence != {"$ref": "./applet-registration-epoch-evidence.schema.json"}:
        lint.fail(
            authoring_path,
            "registration_epoch_evidence must reference the canonical closed evidence schema",
        )

    registration_all_of = authoring_defs.get("registration_event", {}).get("allOf", [])
    registration_overlay = registration_all_of[1] if len(registration_all_of) == 2 else {}
    manifest_evidence_ref = json_pointer_get(
        registration_overlay,
        "/properties/payload/properties/manifest/properties/registration_epoch_evidence/$ref",
    )
    if manifest_evidence_ref != "#/$defs/registration_epoch_evidence":
        lint.fail(
            authoring_path,
            "caller-signed registration Event manifest must be the sole registration_epoch_evidence carrier",
        )

    for definition_name in (
        "applet_install_prepare_request_body",
        "applet_install_request_body",
    ):
        request = definitions.get(definition_name)
        properties = request.get("properties") if isinstance(request, dict) else None
        if not isinstance(properties, dict):
            lint.fail(install_path, f"{definition_name} properties must be an object")
            continue
        forbidden = {
            "registration_epoch_evidence",
            "registration_event",
            "capability_grant_events",
            "effective_scope",
            "bot_actor_provision_event",
            "bot_pcr_genesis_event",
            "bot_accountability_grant_event",
            "bot_profile_event",
            "ghost_actor_provision_event",
            "ghost_pcr_genesis_event",
            "ghost_accountability_grant_event",
            "ghost_profile_event",
            "authoring_request_id",
            "requested_at",
            "requested_expires_at",
        }
        if definition_name == "applet_install_prepare_request_body":
            forbidden.add("plan_digest")
        mirrored = sorted(forbidden.intersection(properties))
        if mirrored:
            lint.fail(
                install_path,
                f"{definition_name} must not mirror authoring carriers: {mirrored}",
            )

    basis_properties = json_pointer_get(authoring, "/$defs/install_authoring_request_basis/properties")
    if not isinstance(basis_properties, dict):
        lint.fail(authoring_path, "install_authoring_request_basis properties must be an object")
    else:
        if "registration_epoch_evidence" in basis_properties:
            lint.fail(authoring_path, "install_authoring_request_basis must not mirror registration evidence")
        for forbidden_time in ("requested_at", "requested_expires_at"):
            if forbidden_time in basis_properties:
                lint.fail(authoring_path, f"install_authoring_request_basis retains {forbidden_time}")
        for event_field in ("registration_event", "capability_grant_events"):
            if event_field not in basis_properties:
                lint.fail(authoring_path, f"install_authoring_request_basis must uniquely carry {event_field}")

    if "authoring_request_id" in json.dumps(authoring, sort_keys=True):
        lint.fail(authoring_path, "derived authoring_request_id must not exist")

    if json_pointer_get(authoring, "/$defs/author_request_body") is not None or json_pointer_get(authoring, "/$defs/author_response_body") is not None:
        lint.fail(authoring_path, "retired public managed_actor author_request_body and author_response_body MUST remain absent")
    if json_pointer_get(authoring, "/$defs/managed_actor_bundle") is not None:
        lint.fail(authoring_path, "Realm actor authoring must not restore the removed Account/PCR creation bundle")


def check_service_kind_registry(lint: Lint) -> None:
    path = ARTIFACTS / "registry" / "service-kind-registry.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return

    contexts = data.get("contexts")
    rows = data.get("service_kinds")
    if not isinstance(contexts, list) or not contexts:
        lint.fail(path, "contexts must be a non-empty array")
        return
    if not isinstance(rows, list) or not rows:
        lint.fail(path, "service_kinds must be a non-empty array")
        return

    historical_description_markers = (
        "before this registry",
        "was absent",
        "registered from",
        "unconstrained string",
        "inline enum",
        "prose list",
        "arkret-rust-sdk",
        "tools/artifact_lint/safety.py",
    )
    description_sources: list[tuple[Path, Any]] = [(path, data)]
    service_describe_path = ARTIFACTS / "schemas" / "service-describe.schema.json"
    service_describe = load_json(lint, service_describe_path)
    if isinstance(service_describe, dict):
        description_sources.append((service_describe_path, service_describe))
    for owner, source in description_sources:
        for json_path, value, key in walk_json(source):
            if key != "description" or not isinstance(value, str):
                continue
            lowered = value.lower()
            for marker in historical_description_markers:
                if marker in lowered:
                    lint.fail(
                        owner,
                        f"{json_path} contains implementation history marker {marker!r}",
                    )

    context_ids: set[str] = set()
    for index, context in enumerate(contexts):
        if not isinstance(context, dict):
            lint.fail(path, f"contexts[{index}] must be an object")
            continue
        context_id = context.get("id")
        if not isinstance(context_id, str) or not context_id:
            lint.fail(path, f"contexts[{index}].id must be a non-empty string")
            continue
        if context_id in context_ids:
            lint.fail(path, f"duplicate context id: {context_id}")
        context_ids.add(context_id)

    # Active canonical ids per context, derived from the rows.
    by_context: dict[str, set[str]] = {context_id: set() for context_id in context_ids}
    canonical_ids: set[str] = set()
    for index, row in enumerate(rows):
        label = f"service_kinds[{index}]"
        if not isinstance(row, dict):
            lint.fail(path, f"{label} must be an object")
            continue
        canonical_id = row.get("canonical_id")
        status = row.get("status")
        valid_in = row.get("valid_in")
        if not isinstance(canonical_id, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", canonical_id or ""):
            lint.fail(path, f"{label}.canonical_id must be lowercase snake_case matching [a-z][a-z0-9_]*")
            continue
        if canonical_id in canonical_ids:
            lint.fail(path, f"duplicate canonical_id: {canonical_id}")
        canonical_ids.add(canonical_id)
        if status not in {"active", "reserved"}:
            lint.fail(path, f"{label}.status must be active or reserved")
            continue
        if not isinstance(valid_in, list) or not valid_in:
            lint.fail(path, f"{label}.valid_in must be a non-empty array")
            continue
        for context_id in valid_in:
            if context_id not in context_ids:
                lint.fail(path, f"{label}.valid_in references unknown context {context_id!r}")
                continue
            if status == "active":
                by_context[context_id].add(context_id and canonical_id)

    # Every declared consumer pointer must match the derived value set exactly.
    for context in contexts:
        if not isinstance(context, dict):
            continue
        context_id = context.get("id")
        if context_id not in by_context:
            continue
        expected = sorted(by_context[context_id])
        if not expected:
            lint.fail(path, f"context {context_id} has no active service_kinds")
            continue
        for consumer in context.get("consumers") or []:
            if not isinstance(consumer, dict):
                lint.fail(path, f"context {context_id} consumers[] entries must be objects")
                continue
            file_ref = consumer.get("file")
            pointer = consumer.get("pointer")
            if not isinstance(file_ref, str) or not isinstance(pointer, str):
                lint.fail(path, f"context {context_id} consumer must declare file and pointer")
                continue
            schema_path = ARTIFACTS / file_ref
            schema = load_schema_document(lint, schema_path)
            actual = json_pointer_get(schema, pointer) if isinstance(schema, dict) else None
            if pointer.endswith("/const"):
                # A const pins a single-value context; it must still be a registered id.
                if len(expected) != 1:
                    lint.fail(
                        schema_path,
                        f"{pointer} is a const but context {context_id} has {len(expected)} active service_kinds",
                    )
                elif actual != expected[0]:
                    lint.fail(
                        schema_path,
                        f"{pointer} must match service-kind-registry {context_id} value {expected[0]!r}",
                    )
                continue
            if sorted(actual or []) != expected:
                lint.fail(
                    schema_path,
                    f"{pointer} must match service-kind-registry {context_id} values {expected}",
                )


def check_mls_pq_suite_registration(lint: Lint) -> None:
    """Every reserved PQ-MLS row must track the current MLS WG suite mapping.

    MLS derives keys with the two-stage Extract/Expand pair, which
    draft-ietf-hpke-pq does not define for single-stage SHAKE KDFs. The MLS WG
    therefore pins HKDF-SHA256 (0x0001) / HKDF-SHA384 (0x0002) as the MLS KDF,
    never the HPKE PQ SHAKE256 KDF 0x0011.
    """
    path = ARTIFACTS / "registry" / "mls-ciphersuite-registry.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return
    rows = data.get("ciphersuites")
    if not isinstance(rows, list):
        lint.fail(path, "ciphersuites must be an array")
        return
    mls_draft = "draft-ietf-mls-pq-ciphersuites-06"
    mls_reference_url = f"https://datatracker.ietf.org/doc/html/{mls_draft}"
    expected_rows = {
        "reserved_pqc_hybrid": {
            "canonical_id": "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519",
            "rfc9420_id": None,
            "mls_draft": mls_draft,
            "mls_reference_url": mls_reference_url,
            "kem_draft": "draft-ietf-hpke-pq-05",
            "kem_hpke_id": "0x647A",
            "kem_reference_url": "https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05",
            "kdf_hpke_id": "0x0001",
            "aead_hpke_id": "0x0001",
            "transcript_hash": "SHA256",
            "signature_scheme": "ed25519",
            "ietf_recommended": True,
            "construction_draft": "draft-irtf-cfrg-concrete-hybrid-kems-04",
            "construction_reference_url": "https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-04",
            "status": "reserved",
        },
        "reserved_pqc_hybrid_authentication": {
            "canonical_id": "MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44",
            "rfc9420_id": None,
            "mls_draft": mls_draft,
            "mls_reference_url": mls_reference_url,
            "kem_draft": "draft-ietf-hpke-pq-05",
            "kem_hpke_id": "0x647A",
            "kem_reference_url": "https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05",
            "kdf_hpke_id": "0x0002",
            "aead_hpke_id": "0x0003",
            "transcript_hash": "SHA384",
            "signature_scheme": "mldsa44",
            "signature_draft": "draft-ietf-tls-mldsa-05",
            "signature_reference_url": "https://datatracker.ietf.org/doc/html/draft-ietf-tls-mldsa-05",
            "ietf_recommended": True,
            "status": "reserved",
        },
    }
    for role, expected in expected_rows.items():
        matched = [item for item in rows if isinstance(item, dict) and item.get("role") == role]
        if len(matched) != 1:
            lint.fail(path, f"expected exactly one {role} row, found {len(matched)}")
            continue
        row = matched[0]
        for field, value in expected.items():
            if row.get(field) != value:
                lint.fail(path, f"{role} row {field} must be {value!r}, got {row.get(field)!r}")
        requirements = row.get("activation_requirements")
        requirements = requirements if isinstance(requirements, list) else []
        if not any(
            isinstance(entry, str)
            and mls_draft in entry
            and f"KDF {expected['kdf_hpke_id']}" in entry
            and "0x0011 MUST NOT be used as the MLS KDF" in entry
            for entry in requirements
        ):
            lint.fail(
                path,
                f"{role} activation_requirements must pin the {mls_draft} tuple and forbid the single-stage SHAKE KDF 0x0011",
            )
    if any(isinstance(item, dict) and item.get("canonical_id") == "MLS_128_XWING_AES128GCM_SHA256_Ed25519" for item in rows):
        lint.fail(path, "private MLS_128_XWING_AES128GCM_SHA256_Ed25519 alias is forbidden")


def check_action_reference_closure(lint: Lint) -> None:
    """Every action declared in capabilities.md §5 (action catalog)
    bullet lists MUST resolve in capability-action-registry.json (the canonical
    action set generated from contract-registry.json). Scope is deliberately
    restricted to the §5 action-declaration bullets (`- `ak.<...>``) so that
    event kinds, grandfathered old names in the §5.0 deviation table, and prose
    `ak.*` tokens elsewhere cannot produce false positives — closing the
    hand-maintained-list drift (e.g. ak.object.read_history) at its root."""
    registry_path = ARTIFACTS / "registry" / "capability-action-registry.json"
    data = load_json(lint, registry_path)
    if not isinstance(data, dict):
        return
    known = {
        a.get("action")
        for a in data.get("actions", [])
        if isinstance(a, dict) and isinstance(a.get("action"), str)
    }
    rows_by_action = {
        a.get("action"): a
        for a in data.get("actions", [])
        if isinstance(a, dict) and isinstance(a.get("action"), str)
    }
    path = SPEC_ROOT / "zh" / "authz" / "capabilities.md"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        lint.fail(path, "capabilities.md not readable for action-reference closure")
        return
    in_section = False
    in_code = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        if stripped.startswith("## "):
            # Enter the action catalogue on "## 5." and leave on the next H2.
            in_section = stripped.startswith("## 5.") or stripped.startswith("## 5 ")
            continue
        if not in_section:
            continue
        match = _PROSE_ACTION_BULLET_RE.match(line)
        if not match:
            continue
        action = match.group(1)
        if not _ACTION_TOKEN_RE.match(action):
            continue
        if action in known or action in ALLOWED_PROSE_ACTIONS:
            target_match = _PROSE_ACTION_TARGET_RE.search(line)
            if target_match and action in rows_by_action:
                raw_targets = target_match.group(1).strip().strip("{}")
                prose_targets = sorted(
                    target.strip() for target in raw_targets.split(",") if target.strip()
                )
                registry_targets = sorted(rows_by_action[action].get("target_event_kinds") or [])
                if prose_targets != registry_targets:
                    lint.fail(
                        path,
                        f"capabilities.md §5 action {action!r} declares target={prose_targets} "
                        f"but capability-action-registry.json declares {registry_targets}",
                    )
            continue
        lint.fail(
            path,
            f"capabilities.md §5 declares action {action!r} not present in "
            f"capability-action-registry.json (hand-list drift)",
        )


def check_device_messages_cursor_binding(lint: Lint) -> None:
    """Keep the to-device queue continuation parameter canonical across surfaces."""
    openapi_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
    openapi = load_yaml(lint, openapi_path)
    operation = (
        openapi.get("paths", {}).get("/_arkret/self/device-messages", {}).get("get", {})
        if isinstance(openapi, dict)
        else {}
    )
    parameters = operation.get("parameters", []) if isinstance(operation, dict) else []
    query_names = {
        row.get("name")
        for row in parameters
        if isinstance(row, dict) and row.get("in") == "query" and isinstance(row.get("name"), str)
    }
    for required in ("cursor", "limit"):
        if required not in query_names:
            lint.fail(openapi_path, f"device_messages GET missing canonical query parameter {required!r}")
    for forbidden in ("after", "from", "start_at"):
        if forbidden in query_names:
            lint.fail(openapi_path, f"device_messages GET exposes forbidden cursor alias {forbidden!r}")

    legacy_patterns = (
        re.compile(r"self/device_messages\?from="),
        re.compile(r"device_messages(?:\.query\.list)?\?from="),
        re.compile(r"query\.from"),
        re.compile(r"device_messages from="),
    )
    for root in (SPEC_ROOT / "zh", ARTIFACTS):
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in {".json", ".md", ".yaml", ".yml"}:
                continue
            text = path.read_text(encoding="utf-8")
            for pattern in legacy_patterns:
                if pattern.search(text):
                    lint.fail(path, f"device_messages uses forbidden cursor alias: {pattern.pattern}")


def _registered_enum_values(node: Any) -> list[Any] | None:
    """Return the enum a registered location carries, or None.

    A nullable site spells the enum inside a ``oneOf`` whose other branch is
    ``{"type": "null"}`` (the convention the projection row DTOs already use for
    ``title`` and ``summary``). Resolving that here keeps the registry pointing
    at the property itself, so the registry stays readable and does not have to
    encode branch indices that shift when a schema is edited.
    """

    if not isinstance(node, dict):
        return None
    if isinstance(node.get("enum"), list):
        return node["enum"]
    branches = node.get("oneOf")
    if not isinstance(branches, list):
        return None
    carrying = [b for b in branches if isinstance(b, dict) and isinstance(b.get("enum"), list)]
    if len(carrying) != 1:
        return None
    return carrying[0]["enum"]


def check_repeated_enum_drift(lint: Lint) -> None:
    """Pin enums that v1 spells out at more than one schema location.

    There is no shared enum ``$def`` anywhere under ``artifacts/schemas``: every
    enum is repeated literally at each site, which is the established
    convention. The failure mode that convention has is silent divergence -- a
    value added to the object schema and forgotten in the payload schema yields
    two implementations that disagree while both still validate.

    ``registry/repeated-enum-registry.json`` names the enums that are genuinely
    one enum and every location that must spell them identically. Value set and
    order are both enforced: a reordered copy is drift too, because the registry
    is what a generator would read. A location that no longer carries an enum is
    an error rather than a silent pass, so moving or renaming a property has to
    update the registry instead of quietly dropping coverage.

    A nullable site registers the non-null branch of its ``oneOf`` rather than
    the property itself, so every registered pointer resolves to a bare value
    list. That is also what ``check_naming_conventions`` requires of ``stage``:
    a null inside the enum itself would read as a ninth value on the axis.
    """

    path = ROOT / "tools" / "data" / "registries" / "repeated-enum-registry.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        lint.fail(path, "repeated-enum-registry.json must be a JSON object")
        return
    entries = data.get("enums")
    if not isinstance(entries, list) or not entries:
        lint.fail(path, "repeated-enum-registry.json: enums MUST be a non-empty list")
        return

    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            lint.fail(path, f"enums[{index}] must be an object")
            continue
        name = entry.get("name")
        values = entry.get("values")
        locations = entry.get("locations")
        if not isinstance(name, str) or not name:
            lint.fail(path, f"enums[{index}] missing name")
            continue
        if not isinstance(values, list) or not values:
            lint.fail(path, f"{name}: values MUST be a non-empty list")
            continue
        if not isinstance(locations, list) or len(locations) < 2:
            lint.fail(
                path,
                f"{name}: locations MUST list at least two sites; a single-site enum needs no registry entry",
            )
            continue
        for location in locations:
            if not isinstance(location, str) or "#" not in location:
                lint.fail(path, f"{name}: location MUST be '<artifact path>#<json pointer>': {location!r}")
                continue
            relative, _, pointer = location.partition("#")
            target = ARTIFACTS / relative
            if not target.is_file():
                lint.fail(path, f"{name}: location file does not exist: {relative}")
                continue
            document = load_json(lint, target)
            node = json_pointer_get(document, pointer)
            if node is None:
                lint.fail(target, f"{name}: registered location no longer resolves: {pointer}")
                continue
            found = _registered_enum_values(node)
            if found is None:
                lint.fail(target, f"{name}: registered location carries no enum: {pointer}")
                continue
            if found != values:
                lint.fail(
                    target,
                    f"{name}: {pointer} enum drifted from the registry; expected {values} got {found}",
                )


# --- Consolidated from protocol_simplification.py ---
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
    op_ids = {row["operation"] for row in contract["operation_registry"]["operations"]}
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


def check_direct_and_consent_surface_boundaries(lint):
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
