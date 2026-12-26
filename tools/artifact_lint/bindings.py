from __future__ import annotations

"""Artifact lint phase 3: bindings."""


from .core import ARTIFACTS, Any, GENERIC_OPERATION_REQUEST_REF, GENERIC_OPERATION_RESULT_REF, Lint, OPENAPI_OPERATION_ID_RE, Path, ROOT, SPEC_ROOT, SUPPLY_EXEMPTION_REGISTRY_PATH, _SUPPLY_CALLER_SIGNED_SCHEMAS, _SUPPLY_CAS_ECHO_RE, _SUPPLY_CLIENT_LOCAL_RE, _SUPPLY_EVIDENCE_RE, _SUPPLY_PAYLOAD_SUPPLY_FILES, _SUPPLY_STRUCTURAL_SURFACES, _supply_load_exemptions, _supply_resolve_ref, _supply_schema_files, json, load_contract_json as load_json, load_yaml, parse_json_file, re, resolve_json_pointer


def endpoint_id_for_operation(operation_id: str) -> str:
    return operation_id



def load_artifact_schema_from_ref(lint: Lint, owner: Path, ref: str) -> Any:
    normalized = normalize_artifact_schema_ref(ref)
    if not isinstance(normalized, str) or not normalized.startswith("schemas/"):
        lint.fail(owner, f"schema ref must point to artifacts/schemas: {ref}")
        return None
    file_ref, _, fragment = normalized.partition("#")
    schema_path = ARTIFACTS / file_ref
    document = load_json(lint, schema_path)
    if document is None:
        return None
    try:
        return resolve_json_pointer(document, f"#{fragment}" if fragment else "#")
    except KeyError:
        lint.fail(owner, f"schema ref fragment not found: {ref}")
        return None



def resolve_openapi_component_schema(
    lint: Lint,
    openapi_path: Path,
    components: dict[str, Any],
    component_name: str,
) -> Any:
    schema = components.get(component_name)
    seen: set[str] = set()
    while isinstance(schema, dict):
        ref = schema.get("$ref")
        if not isinstance(ref, str):
            return schema
        if ref.startswith("#/components/schemas/"):
            next_name = ref.rsplit("/", 1)[-1]
            if next_name in seen:
                lint.fail(openapi_path, f"cyclic OpenAPI component ref: {component_name}")
                return None
            seen.add(next_name)
            schema = components.get(next_name)
            continue
        return load_artifact_schema_from_ref(lint, openapi_path, ref)
    return schema



def resolve_openapi_schema_node(
    lint: Lint,
    openapi_path: Path,
    components: dict[str, Any],
    schema: Any,
) -> Any:
    if not isinstance(schema, dict):
        return schema
    ref = schema.get("$ref")
    if not isinstance(ref, str):
        return schema
    if ref.startswith("#/components/schemas/"):
        return resolve_openapi_component_schema(lint, openapi_path, components, ref.rsplit("/", 1)[-1])
    return load_artifact_schema_from_ref(lint, openapi_path, ref)



def schema_ref_targets(ref_schema: Any, component_name: str) -> bool:
    if not isinstance(ref_schema, dict):
        return False
    ref = ref_schema.get("$ref")
    return ref in {
        f"#/components/schemas/{component_name}",
        f"#/$defs/{component_name}",
    } or (isinstance(ref, str) and ref.endswith(f"#/$defs/{component_name}"))



def check_operation_durable_effect_contract(lint: Lint) -> None:
    path = ARTIFACTS / "registry" / "contract-registry.json"
    root = load_json(lint, path) or {}
    event_registry = root.get("event_kind_registry", {})
    operation_registry = root.get("operation_registry", {})
    rows = event_registry.get("event_kinds", []) if isinstance(event_registry, dict) else []
    operations = operation_registry.get("operations", []) if isinstance(operation_registry, dict) else []
    active = {
        row.get("event_kind")
        for row in rows
        if isinstance(row, dict) and row.get("status") != "retired"
    }
    actor_private = {
        row.get("event_kind")
        for row in rows
        if isinstance(row, dict)
        and row.get("status") != "retired"
        and row.get("wire_scope") == "actor_private_event"
    }
    if not isinstance(operations, list):
        lint.fail(path, "operation_registry.operations must be an array")
        return

    def request_pointer_node(operation: dict[str, Any], pointer: Any) -> Any:
        operation_id = operation.get("operation", "<unknown>")
        if not isinstance(pointer, str) or not pointer.startswith("/"):
            lint.fail(path, f"{operation_id} durable-effect request path must be an RFC 6901 pointer")
            return None
        request_ref = operation.get("request_schema_ref")
        if not isinstance(request_ref, str):
            lint.fail(path, f"{operation_id} branched durable effect requires request_schema_ref")
            return None
        node = load_artifact_schema_from_ref(lint, path, request_ref)

        def property_nodes(schema: Any, key: str) -> list[dict[str, Any]]:
            if not isinstance(schema, dict):
                return []
            fields = schema.get("properties")
            if isinstance(fields, dict) and isinstance(fields.get(key), dict):
                return [fields[key]]
            alternatives = schema.get("oneOf")
            if not isinstance(alternatives, list) or not alternatives:
                return []
            branches = [property_nodes(alternative, key) for alternative in alternatives]
            if not all(branches):
                return []
            return [field for branch in branches for field in branch]

        nodes = [node]
        for raw_token in pointer[1:].split("/"):
            token = raw_token.replace("~1", "/").replace("~0", "~")
            nodes = [field for branch in nodes for field in property_nodes(branch, token)]
        if not nodes:
            lint.fail(path, f"{operation_id} durable-effect request path does not resolve: {pointer}")
            return None
        return nodes[0] if len(nodes) == 1 else {"oneOf": nodes}

    # api-conventions.md 2.4.1: each leaf kind has a literally closed member set,
    # plus one pair that is orthogonal to kind and must co-occur.
    cross_service_pair = ("cross_service_effects", "irreversibility_note")
    leaf_members = {
        "event_log": {
            "kind",
            "event_kinds",
            "event_kind_source",
            "event_kind_sources",
            "event_submission_path",
            "rationale",
            *cross_service_pair,
        },
        "actor_private_event": {"kind", "event_kind", "rationale", *cross_service_pair},
        "none": {"kind", "rationale", *cross_service_pair},
    }
    branched_members = {"kind", "discriminator", "effect_branches"}

    def check_cross_service_pair(operation_id: str, effect: dict[str, Any], label: str) -> None:
        effects = effect.get("cross_service_effects")
        note = effect.get("irreversibility_note")
        present = [name for name in cross_service_pair if name in effect]
        if len(present) == 1:
            lint.fail(
                path,
                f"{operation_id} {label} declares {present[0]} alone; "
                "cross_service_effects and irreversibility_note MUST co-occur",
            )
            return
        if not present:
            return
        if (
            not isinstance(effects, list)
            or not effects
            or any(not isinstance(item, str) or not item for item in effects)
            or len(effects) != len(set(effects))
        ):
            lint.fail(
                path,
                f"{operation_id} {label}.cross_service_effects must be a non-empty, "
                "duplicate-free array of non-empty operation-local slugs",
            )
        if not isinstance(note, str) or not note.strip():
            lint.fail(
                path,
                f"{operation_id} {label}.irreversibility_note must be a non-empty string",
            )

    def check_leaf_effect(operation: dict[str, Any], effect: Any, label: str) -> None:
        operation_id = operation.get("operation", "<unknown>")
        if not isinstance(effect, dict):
            lint.fail(path, f"{operation_id} {label} must be an object")
            return
        kind = effect.get("kind")
        allowed = leaf_members.get(kind) if isinstance(kind, str) else None
        if allowed is not None:
            unknown = sorted(set(effect) - allowed)
            if unknown:
                lint.fail(
                    path,
                    f"{operation_id} {label} declares unregistered durable_effect member(s) "
                    f"{unknown} on kind={kind!r}; the leaf member set is closed",
                )
        if kind == "branched":
            lint.fail(
                path,
                f"{operation_id} {label} is a leaf position, but branched is a composition "
                "node and MUST NOT nest",
            )
            return
        check_cross_service_pair(operation_id, effect, label)
        if kind == "event_log":
            event_kinds = effect.get("event_kinds")
            source = effect.get("event_kind_source")
            sources = effect.get("event_kind_sources")
            mapping_forms = sum(value is not None for value in (event_kinds, source, sources))
            if mapping_forms != 1:
                lint.fail(path, f"{operation_id} {label} event_log effect must declare exactly one mapping form")
            if event_kinds is not None:
                if not isinstance(event_kinds, list) or not event_kinds:
                    lint.fail(path, f"{operation_id} {label}.event_kinds must be non-empty")
                else:
                    for event_kind in event_kinds:
                        if event_kind not in active or event_kind in actor_private:
                            lint.fail(path, f"{operation_id} {label} maps to invalid shared Event {event_kind!r}")
            if source is not None and (
                not isinstance(source, str) or not source.startswith("$request.")
            ):
                lint.fail(path, f"{operation_id} {label}.event_kind_source must be a $request JSON path")
            if sources is not None and (
                not isinstance(sources, list)
                or not sources
                or any(not isinstance(item, str) or not item.startswith("$request.") for item in sources)
                or len(sources) != len(set(sources))
            ):
                lint.fail(path, f"{operation_id} {label}.event_kind_sources must be a non-empty unique array of $request JSON paths")
            submission_path = effect.get("event_submission_path")
            if submission_path is not None:
                submission = request_pointer_node(operation, submission_path)
                ref = submission.get("$ref") if isinstance(submission, dict) else None
                if not isinstance(ref, str) or "EventAdmissionSubmission" not in ref:
                    lint.fail(path, f"{operation_id} {label}.event_submission_path must target EventAdmissionSubmission")
        elif kind == "actor_private_event":
            if effect.get("event_kind") not in actor_private:
                lint.fail(path, f"{operation_id} {label} must map actor_private_event to an active private kind")
        elif kind == "none":
            rationale = effect.get("rationale")
            if not isinstance(rationale, str) or not rationale:
                lint.fail(path, f"{operation_id} {label} none effect must state a rationale")
        else:
            lint.fail(path, f"{operation_id} {label} has unknown durable_effect kind {kind!r}")

    for operation in operations:
        if not isinstance(operation, dict) or "idempotency_mechanism" not in operation:
            continue
        operation_id = operation.get("operation", "<unknown>")
        effect = operation.get("durable_effect")
        if not isinstance(effect, dict):
            lint.fail(path, f"{operation_id} is a write operation without durable_effect")
            continue
        kind = effect.get("kind")
        if kind == "branched":
            unknown = sorted(set(effect) - branched_members)
            if unknown:
                lint.fail(
                    path,
                    f"{operation_id} branched durable_effect declares unregistered member(s) "
                    f"{unknown}; the composition node carries only "
                    f"{sorted(branched_members)}. cross_service_effects / "
                    "irreversibility_note belong on the branch effect that actually has the "
                    "side effect, so one branch's irreversibility is not generalized to every "
                    "request",
                )
            discriminator = effect.get("discriminator")
            branches = effect.get("effect_branches")
            discriminator_path = discriminator.get("request_path") if isinstance(discriminator, dict) else None
            request_pointer_node(operation, discriminator_path)
            if not isinstance(branches, list) or len(branches) < 2:
                lint.fail(path, f"{operation_id} branched durable effect requires at least two effect_branches")
                continue
            equals_values: list[str] = []
            otherwise_count = 0
            for index, branch in enumerate(branches):
                if not isinstance(branch, dict):
                    lint.fail(path, f"{operation_id} effect_branches[{index}] must be an object")
                    continue
                has_equals = isinstance(branch.get("equals"), str) and bool(branch.get("equals"))
                is_otherwise = branch.get("otherwise") is True
                if has_equals == is_otherwise:
                    lint.fail(path, f"{operation_id} effect_branches[{index}] must declare exactly one of equals or otherwise=true")
                if has_equals:
                    equals_values.append(branch["equals"])
                if is_otherwise:
                    otherwise_count += 1
                check_leaf_effect(operation, branch.get("effect"), f"effect_branches[{index}].effect")
            if len(equals_values) != len(set(equals_values)):
                lint.fail(path, f"{operation_id} branched durable effect has duplicate equals values")
            if otherwise_count != 1 or branches[-1].get("otherwise") is not True:
                lint.fail(path, f"{operation_id} branched durable effect requires exactly one final otherwise branch")
        else:
            check_leaf_effect(operation, effect, "durable_effect")



def parse_openapi_operation_http_map(text: str) -> tuple[dict[str, str], list[str]]:
    mapping: dict[str, str] = {}
    errors: list[str] = []
    in_paths = False
    current_path: str | None = None
    current_method: str | None = None

    for line_no, line in enumerate(text.splitlines(), start=1):
        if not in_paths:
            if line.strip() == "paths:":
                in_paths = True
            continue
        if line and not line.startswith(" "):
            break

        path_match = re.match(r"^  (/.*):\s*$", line)
        if path_match:
            current_path = path_match.group(1)
            current_method = None
            continue

        method_match = re.match(r"^    (get|post|put|patch|delete|head|options|trace):\s*$", line)
        if method_match and current_path is not None:
            current_method = method_match.group(1).upper()
            continue

        operation_match = re.match(r"^      operationId:\s*([A-Za-z0-9_.-]+)\s*$", line)
        if operation_match and current_path is not None and current_method is not None:
            operation_id = operation_match.group(1)
            http_binding = f"{current_method} {current_path}"
            previous = mapping.get(operation_id)
            if previous is not None and previous != http_binding:
                errors.append(
                    f"line {line_no}: operationId {operation_id} maps to multiple HTTP bindings: "
                    f"{previous} vs {http_binding}"
                )
            mapping[operation_id] = http_binding

    return mapping, errors



def check_openapi_contract_shape(lint: Lint, path: Path, text: str) -> None:
    in_paths = False
    current_path: str | None = None
    current_method: str | None = None
    current_operation_id: str | None = None
    has_request_body = False

    def finish_operation(line_no: int) -> None:
        if current_method in {"post", "put", "patch"} and not has_request_body:
            label = current_operation_id or f"{current_method.upper()} {current_path}"
            lint.fail(path, f"line {line_no}: write operation missing requestBody: {label}")

    for line_no, line in enumerate(text.splitlines(), start=1):
        if not in_paths:
            if line.strip() == "paths:":
                in_paths = True
            continue
        if line and not line.startswith(" "):
            finish_operation(line_no)
            break

        path_match = re.match(r"^  (/.*):\s*$", line)
        if path_match:
            finish_operation(line_no)
            current_path = path_match.group(1)
            current_method = None
            current_operation_id = None
            has_request_body = False
            continue

        method_match = re.match(r"^    (get|post|put|patch|delete|head|options|trace):\s*$", line)
        if method_match and current_path is not None:
            finish_operation(line_no)
            current_method = method_match.group(1)
            current_operation_id = None
            has_request_body = False
            continue

        if current_method is None:
            continue
        operation_match = re.match(r"^      operationId:\s*([A-Za-z0-9_.-]+)\s*$", line)
        if operation_match:
            current_operation_id = operation_match.group(1)
        if re.match(r"^      requestBody:\s*$", line):
            has_request_body = True
        if re.match(r"^      headers:\s*$", line):
            label = current_operation_id or f"{current_method.upper()} {current_path}"
            lint.fail(path, f"line {line_no}: operation-level headers are invalid OpenAPI: {label}")

    if in_paths:
        finish_operation(line_no if "line_no" in locals() else 0)



def check_openapi_schema_component_order(lint: Lint) -> None:
    openapi_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
    openapi = load_yaml(lint, openapi_path)
    if not isinstance(openapi, dict):
        return

    schemas = openapi.get("components", {}).get("schemas", {})
    if not isinstance(schemas, dict):
        lint.fail(openapi_path, "components.schemas missing")
        return

    names = list(schemas)
    expected = sorted(names, key=str.casefold)
    if names == expected:
        return

    index, actual, wanted = next(
        (index, actual, expected[index])
        for index, actual in enumerate(names)
        if actual != expected[index]
    )
    lint.fail(
        openapi_path,
        "components.schemas must be sorted alphabetically; "
        f"position {index + 1} has {actual}, expected {wanted}",
    )

def check_internal_operation_set_subset(
    lint: Lint,
    path: Path,
    registered: set[str],
    operation_sets: dict[str, set[str]],
) -> None:
    """Hard-coded policy sets may narrow the registry, never name dead operations."""
    for label, members in operation_sets.items():
        for operation_id in sorted(members - registered):
            lint.fail(path, f"{label} names unregistered operation_id: {operation_id}")


def check_operation_surfaces(lint: Lint, known: dict[str, set[str]]) -> None:
    openapi_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
    openapi_text = openapi_path.read_text(encoding="utf-8")
    check_openapi_contract_shape(lint, openapi_path, openapi_text)
    openapi_operation_ids = OPENAPI_OPERATION_ID_RE.findall(openapi_text)
    openapi_set = set(openapi_operation_ids)
    expected_endpoint_ids = {
        endpoint_id_for_operation(operation_id) for operation_id in known["operation_ids"]
    }
    if len(openapi_operation_ids) != len(openapi_set):
        duplicates = sorted({item for item in openapi_operation_ids if openapi_operation_ids.count(item) > 1})
        lint.fail(openapi_path, f"duplicate operationId values: {', '.join(duplicates)}")
    for endpoint_id in sorted(openapi_set - expected_endpoint_ids):
        lint.fail(openapi_path, f"OpenAPI endpoint operationId not backed by a registered operation: {endpoint_id}")
    for endpoint_id in sorted(expected_endpoint_ids - openapi_set):
        lint.fail(openapi_path, f"registered endpoint identity missing from OpenAPI: {endpoint_id}")
    openapi_http_map, openapi_parse_errors = parse_openapi_operation_http_map(openapi_text)
    for error in openapi_parse_errors:
        lint.fail(openapi_path, error)
    for operation_id in sorted(known["operation_ids"]):
        endpoint_id = endpoint_id_for_operation(operation_id)
        expected_http = known["operation_http_map"].get(operation_id)
        actual_http = openapi_http_map.get(endpoint_id)
        if expected_http is None:
            continue
        if actual_http is None:
            lint.fail(openapi_path, f"endpoint operationId missing HTTP path/method mapping: {endpoint_id}")
        elif actual_http != expected_http:
            lint.fail(
                openapi_path,
                f"endpoint operationId HTTP binding mismatch for {operation_id} via {endpoint_id}: "
                f"registry={expected_http!r}, openapi={actual_http!r}",
            )

    openapi = load_yaml(lint, openapi_path)
    operation_registry = load_json(lint, ARTIFACTS / "registry" / "operation-registry.json")
    if isinstance(openapi, dict) and isinstance(operation_registry, dict):
        if openapi.get("openapi") != "3.2.0":
            lint.fail(openapi_path, "Arkret OpenAPI must use version 3.2.0")
        if "x-arkret-compatibility-binding-of" in openapi_path.read_text(encoding="utf-8"):
            lint.fail(openapi_path, "removed HTTP compatibility bindings must not remain in OpenAPI")



def check_service_describe_alignment(lint: Lint) -> None:
    openapi_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
    schema_path = ARTIFACTS / "schemas" / "service-describe.schema.json"
    openapi = load_yaml(lint, openapi_path)
    service_schema = load_json(lint, schema_path)
    if not isinstance(openapi, dict) or not isinstance(service_schema, dict):
        return

    components = openapi.get("components", {}).get("schemas", {})
    component = (
        resolve_openapi_component_schema(lint, openapi_path, components, "ServiceDescribe")
        if isinstance(components, dict)
        else None
    )
    if not isinstance(component, dict):
        lint.fail(openapi_path, "components.schemas.ServiceDescribe missing")
        return

    openapi_required = set(component.get("required") or [])
    schema_required = set(service_schema.get("required") or [])
    for required_field in ("service_id", "trust_domain"):
        if required_field not in schema_required:
            lint.fail(schema_path, f"ServiceDescribe.required must include {required_field}")
        if required_field not in openapi_required:
            lint.fail(openapi_path, f"components.schemas.ServiceDescribe.required must include {required_field}")
    if "trust_domain" not in (service_schema.get("properties") or {}):
        lint.fail(schema_path, "ServiceDescribe.properties.trust_domain missing")
    if "trust_domain" not in (component.get("properties") or {}):
        lint.fail(openapi_path, "components.schemas.ServiceDescribe.properties.trust_domain missing")
    # The Directory describe projection exposes only the closed public-Realm
    # resource family.  Policy, PSI, DID-method and takedown configuration are
    # service-private and MUST NOT be advertised on the shared describe shape.
    directory_fields = {"resource_kinds"}
    schema_properties = service_schema.get("properties") or {}
    openapi_properties = component.get("properties") or {}
    for field in sorted(directory_fields):
        if field not in schema_properties:
            lint.fail(schema_path, f"ServiceDescribe.properties.{field} missing")
        if field not in openapi_properties:
            lint.fail(openapi_path, f"components.schemas.ServiceDescribe.properties.{field} missing")
    if openapi_required != schema_required:
        lint.fail(
            openapi_path,
            "ServiceDescribe.required differs from service-describe.schema.json: "
            f"openapi-only={sorted(openapi_required - schema_required)}, "
            f"schema-only={sorted(schema_required - openapi_required)}",
        )

    paths = openapi.get("paths")
    if not isinstance(paths, dict):
        return
    describe_bindings = [
        ("/_arkret/describe", "get"),
        ("/_arkret/root/identity/describe", "get"),
        ("/_arkret/find/directory/describe", "get"),
        ("/_arkret/edge/applets/describe", "get"),
    ]
    for describe_path, describe_method in describe_bindings:
        response_schema = (
            paths.get(describe_path, {})
            .get(describe_method, {})
            .get("responses", {})
            .get("200", {})
            .get("content", {})
            .get("application/json", {})
            .get("schema")
        )
        if response_schema != {"$ref": "#/components/schemas/ServiceDescribe"}:
            lint.fail(openapi_path, f"{describe_path} 200 response must reference ServiceDescribe")



def openapi_operations_by_id(openapi: dict[str, Any]) -> dict[str, dict[str, Any]]:
    paths = openapi.get("paths")
    if not isinstance(paths, dict):
        return {}
    operations: dict[str, dict[str, Any]] = {}
    for path_item in paths.values():
        if not isinstance(path_item, dict):
            continue
        for method in ("get", "post", "put", "patch", "delete", "head"):
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            operation_id = operation.get("operationId")
            if isinstance(operation_id, str) and operation_id:
                operations[operation_id] = operation
    return operations



def openapi_parameter_schema(operation: dict[str, Any], name: str) -> Any:
    for parameter in operation.get("parameters", []) or []:
        if isinstance(parameter, dict) and parameter.get("name") == name:
            return parameter.get("schema")
    return None



def check_openapi_dedicated_operation_schemas(lint: Lint) -> None:
    """Prevent security-sensitive operations from drifting back to generic schemas."""
    openapi_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
    openapi = load_yaml(lint, openapi_path)
    if not isinstance(openapi, dict):
        return

    paths = openapi.get("paths")
    components = openapi.get("components", {}).get("schemas", {})
    if not isinstance(paths, dict) or not isinstance(components, dict):
        return

    def find_operation(operation_id: str) -> dict[str, Any] | None:
        for path_item in paths.values():
            if not isinstance(path_item, dict):
                continue
            for method in ("get", "post", "put", "patch", "delete", "head"):
                operation = path_item.get(method)
                if isinstance(operation, dict) and operation.get("operationId") == endpoint_id_for_operation(operation_id):
                    return operation
        return None

    def request_schema(operation: dict[str, Any]) -> Any:
        return (
            operation.get("requestBody", {})
            .get("content", {})
            .get("application/json", {})
            .get("schema")
        )

    def response_schema(operation: dict[str, Any]) -> Any:
        return (
            operation.get("responses", {})
            .get("200", {})
            .get("content", {})
            .get("application/json", {})
            .get("schema")
        )

    expected = {
        "ak.root.identity.did_operation.command.submit.v1": ("DidOperationSubmitRequestBody", "DidOperationSubmitResponseBody"),
        "ak.gate.account.session_grant.command.issue.v1": ("SessionGrantRequestBody", "SessionGrantResponseBody"),
        "ak.gate.account.session_grant.command.refresh.v1": ("SessionGrantRefreshRequestBody", "SessionGrantResponseBody"),
    }
    expected_response_only = {}
    dedicated_schema_refs = {
        f"#/components/schemas/{name}"
        for pair in expected.values()
        for name in pair
    } | {f"#/components/schemas/{name}" for name in expected_response_only.values()}
    for operation_id, (request_name, response_name) in expected.items():
        operation = find_operation(operation_id)
        if operation is None:
            lint.fail(openapi_path, f"{operation_id} operation missing")
            continue
        if request_schema(operation) != {"$ref": f"#/components/schemas/{request_name}"}:
            lint.fail(openapi_path, f"{operation_id} requestBody must reference {request_name}")
        if response_schema(operation) != {"$ref": f"#/components/schemas/{response_name}"}:
            lint.fail(openapi_path, f"{operation_id} 200 response must reference {response_name}")

    for operation_id, response_name in expected_response_only.items():
        operation = find_operation(operation_id)
        if operation is None:
            lint.fail(openapi_path, f"{operation_id} operation missing")
            continue
        if request_schema(operation) is not None:
            lint.fail(openapi_path, f"{operation_id} must not define a JSON requestBody")
        if response_schema(operation) != {"$ref": f"#/components/schemas/{response_name}"}:
            lint.fail(openapi_path, f"{operation_id} 200 response must reference {response_name}")

    for path_item in paths.values():
        if not isinstance(path_item, dict):
            continue
        for method in ("get", "post", "put", "patch", "delete", "head"):
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            operation_id = operation.get("operationId")
            if operation_id in {
                endpoint_id_for_operation(item) for item in (*expected, *expected_response_only)
            }:
                continue
            for label, schema in (("requestBody", request_schema(operation)), ("200 response", response_schema(operation))):
                if isinstance(schema, dict) and schema.get("$ref") in dedicated_schema_refs:
                    lint.fail(
                        openapi_path,
                        f"{operation_id} {label} must not reference account/DID dedicated schema {schema.get('$ref')}",
                    )

    dto_document = load_json(lint, ARTIFACTS / "schemas" / "service-operation-dtos.schema.json")
    dto_defs = dto_document.get("$defs", {}) if isinstance(dto_document, dict) else {}
    human_session_grant_required = set(
        (dto_defs.get("HumanSessionGrantRequestBody", {}) or {}).get("required", [])
    )
    if human_session_grant_required != {"accepted_device_possession_proof"}:
        lint.fail(
            openapi_path,
            "HumanSessionGrantRequestBody.required must be exactly {'accepted_device_possession_proof'}",
        )
    agent_session_grant_proof_required = set(
        (dto_defs.get("AgentSessionGrantRequestBody", {}) or {})
        .get("properties", {})
        .get("proof", {})
        .get("required", [])
    )
    if "audience_id" not in agent_session_grant_proof_required:
        lint.fail(openapi_path, "AgentSessionGrantRequestBody.proof.required must include audience_id")

    projection_components = {
        "ak.self.space.read.list.v1": "SpacePage",
        "ak.self.strand.read.list.v1": "StrandPage",
    }
    for operation_id, component_name in projection_components.items():
        operation = find_operation(operation_id)
        if operation is None:
            lint.fail(openapi_path, f"{operation_id} operation missing")
            continue
        parameter_names = {
            parameter.get("name")
            for parameter in operation.get("parameters", [])
            if isinstance(parameter, dict)
        }
        for required_parameter in ("cursor", "limit"):
            if required_parameter not in parameter_names:
                lint.fail(openapi_path, f"{operation_id} parameters must include {required_parameter}")
        component = resolve_openapi_component_schema(lint, openapi_path, components, component_name) or {}
        required = set(component.get("required") or [])
        properties = component.get("properties") or {}
        if "has_more" not in required:
            lint.fail(openapi_path, f"{component_name}.required must include has_more")
        if "next_cursor" not in properties:
            lint.fail(openapi_path, f"{component_name}.properties must include next_cursor")



def check_openapi_core_selector_constraints(lint: Lint) -> None:
    """Core event read operations must machine-declare selector and typed-id rules."""
    openapi_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
    openapi = load_yaml(lint, openapi_path)
    if not isinstance(openapi, dict):
        return
    operations = openapi_operations_by_id(openapi)

    def op(operation_id: str) -> dict[str, Any] | None:
        operation = operations.get(operation_id)
        if not isinstance(operation, dict):
            lint.fail(openapi_path, f"{operation_id} operation missing")
            return None
        return operation

    def expect_param_ref(operation_id: str, name: str, ref: str) -> None:
        operation = op(operation_id)
        if operation is None:
            return
        schema = openapi_parameter_schema(operation, name)
        if not isinstance(schema, dict) or schema.get("$ref") != ref:
            lint.fail(openapi_path, f"{operation_id}.{name} parameter must reference {ref}")

    def body_for(operation_id):
        request = openapi_request_schema(op(operation_id) or {})
        return resolve_openapi_schema_node(
            lint, openapi_path, openapi.get("components", {}).get("schemas", {}), request
        ) or {}

    events = body_for("ak.self.committed_event.stream.subscribe.v1")
    fields = events.get("properties", {})
    if events.get("anyOf") != [{"required": ["stream_refs"]}, {"required": ["actor_ids"]}]:
        lint.fail(openapi_path, "event subscription requires a stream or actor selector")
    for field, maximum, target in (
        ("stream_refs", 64, "./stream-commit.schema.json#/$defs/stream_ref"),
        ("actor_ids", 256, "./common-ids.schema.json#/$defs/actor_id"),
    ):
        array = fields.get(field, {})
        if (array.get("type") != "array" or array.get("minItems") != 1
                or array.get("maxItems") != maximum or array.get("uniqueItems") is not True
                or array.get("items", {}).get("$ref") != target):
            lint.fail(openapi_path, f"{field} must be a bounded, unique array of typed selectors")
    if fields.get("after", {}).get("$ref") != "./common-ids.schema.json#/$defs/cursor":
        lint.fail(openapi_path, "event subscription after must reference the canonical cursor")
    expect_param_ref("ak.self.committed_event.resource.get.v1", "event_id", "#/components/schemas/EventId")
    head = body_for("ak.self.realm_state_snapshot.head.read.resolve.v1")
    if ("stream_ref" not in head.get("required", [])
            or head.get("properties", {}).get("stream_ref", {}).get("$ref")
            != "./stream-commit.schema.json#/$defs/stream_ref"):
        lint.fail(openapi_path, "snapshot head must select a StreamRef in the request body")
    def carries_json(node, source=openapi_path, depth=0):
        if depth > 32 or not isinstance(node, dict):
            return True
        if (node.get("type") == "object" or "properties" in node or "contentSchema" in node
                or "json" in node.get("contentMediaType", "").lower()):
            return True
        if "$ref" in node:
            ref = node["$ref"]
            file, _, pointer = ref.partition("#")
            target = (source.parent / file).resolve() if file else source
            if target == openapi_path:
                document = openapi
            elif target.parent == (ARTIFACTS / "schemas").resolve() and target.suffix == ".json":
                document = load_json(lint, target)
            else:
                return True
            try:
                resolved = resolve_json_pointer(document, "#" + pointer)
            except (KeyError, TypeError, IndexError):
                return True
            if carries_json(resolved, target, depth + 1):
                return True
        if "items" in node and carries_json(node["items"], source, depth + 1):
            return True
        return any(carries_json(branch, source, depth + 1)
                   for keyword in ("allOf", "oneOf", "anyOf") for branch in node.get(keyword, []))

    for operation_id, operation in operations.items():
        for param in operation.get("parameters", []):
            if param.get("in") not in ("path", "query"):
                continue
            shape = param.get("schema", {})
            if ("content" in param or param.get("style") == "deepObject"
                    or carries_json(shape)):
                lint.fail(openapi_path, f"{operation_id}: JSON selectors belong in the request body")

    query_body = op("ak.self.committed_event.read.scan.v1")
    if query_body is not None:
        schema = resolve_openapi_schema_node(lint, openapi_path, openapi.get("components", {}).get("schemas", {}), openapi_request_schema(query_body))
        if not isinstance(schema, dict):
            lint.fail(openapi_path, "ak.self.committed_event.read.scan.v1 requestBody schema missing")
        else:
            # One scan request selects exactly one authority stream and walks it
            # by continuous stream_position, so the body names a single
            # native stream_ref.
            expected_required = ["stream_ref", "limit"]
            if schema.get("required") != expected_required:
                lint.fail(
                    openapi_path,
                    "ak.self.committed_event.read.scan.v1 requestBody must require exactly "
                    f"{expected_required}",
                )
            # Direction is carried by which position parameter is present, not by
            # a separate direction field: after_position walks toward newer
            # commits, before_position backfills older history. Exactly one of
            # them, enforced structurally so a request can never name both or
            # neither.
            expected_direction_choice = [
                {
                    "required": ["after_position"],
                    "not": {"required": ["before_position"]},
                },
                {
                    "required": ["before_position"],
                    "not": {"required": ["after_position"]},
                },
            ]
            if schema.get("oneOf") != expected_direction_choice:
                lint.fail(
                    openapi_path,
                    "ak.self.committed_event.read.scan.v1 requestBody must require exactly one of "
                    "after_position / before_position",
                )
            if schema.get("additionalProperties") is not False:
                lint.fail(openapi_path, "ak.self.committed_event.read.scan.v1 requestBody must be closed")
            properties = schema.get("properties")
            if not isinstance(properties, dict):
                lint.fail(openapi_path, "ak.self.committed_event.read.scan.v1 requestBody properties missing")
            else:
                for name, ref in (
                    ("stream_ref", "./stream-commit.schema.json#/$defs/stream_ref"),
                ):
                    property_schema = properties.get(name)
                    if not isinstance(property_schema, dict):
                        lint.fail(openapi_path, f"ak.self.committed_event.read.scan.v1.{name} property missing")
                        continue
                    if property_schema.get("$ref") != ref and not schema_ref_targets(
                        property_schema, ref.rsplit("/", 1)[-1]
                    ):
                        lint.fail(openapi_path, f"ak.self.committed_event.read.scan.v1.{name} must reference {ref}")
                for position_name in ("after_position", "before_position"):
                    position_schema = properties.get(position_name)
                    if not isinstance(position_schema, dict) or position_schema.get("oneOf") != [
                        {"type": "integer", "minimum": 0, "maximum": 9007199254740991},
                        {"type": "null"},
                    ]:
                        lint.fail(
                            openapi_path,
                            f"ak.self.committed_event.read.scan.v1.{position_name} must be a non-negative "
                            "stream position or null",
                        )
                limit = properties.get("limit")
                if not isinstance(limit, dict) or limit.get("type") != "integer" or limit.get("minimum") != 1:
                    lint.fail(openapi_path, "ak.self.committed_event.read.scan.v1.limit must be a bounded positive integer")



def check_openapi_auth_semantics(lint: Lint) -> None:
    """Distinguish public metadata, proof-in-body auth, user tokens, and admin tokens."""
    openapi_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
    openapi = load_yaml(lint, openapi_path)
    if not isinstance(openapi, dict):
        return
    operations = openapi_operations_by_id(openapi)
    schemes = openapi.get("components", {}).get("securitySchemes", {})
    if "security" in openapi or "BearerAuth" in schemes:
        lint.fail(openapi_path, "declare authentication per operation without a global default or BearerAuth")
    for name, operation in operations.items():
        alternatives = operation.get("security")
        if not isinstance(alternatives, list):
            lint.fail(openapi_path, f"{name} needs explicit security alternatives")
            continue
        for branch in alternatives:
            if not isinstance(branch, dict) or "BearerAuth" in branch or set(branch) - schemes.keys():
                lint.fail(openapi_path, f"{name} uses an undeclared or retired security scheme")
    public_metadata_operations = {
        "ak.server.read.describe.v1",
        "ak.open.mimi.provider_directory.resource.get.v1",
        "ak.root.identity.read.describe.v1",
        "ak.open.principal.resolution.resource.get.v1",
        "ak.open.service.resolution.resource.get.v1",
        "ak.open.realm_authority_bundle.read.resolve.v1",
        "ak.find.directory.read.describe.v1",
        "ak.edge.applet.read.describe.v1",
        "ak.edge.applet.protocol.resource.get.v1",
    }
    proof_in_body_operations = {
        "ak.gate.account.erasure_request.command.recover.v1",
        "ak.gate.account.session_grant.command.issue.v1",
        "ak.open.invite_locator.read.resolve.v1",
        "ak.open.device_pairing.read.resolve.v1",
        "ak.open.device_pairing.read.status.v1",
        "ak.gate.station.endpoint_reconfirmation.command.exchange.v1",
    }
    recovery_session_grant_operations = {
        "ak.gate.account.recovery_policy_approval.command.issue.v1",
        "ak.self.recovery_policy.resource.get.v1",
        "ak.self.recovery_session.command.create.v1",
        "ak.self.recovery_session.resource.get.v1",
        "ak.self.recovery_session.proof.command.submit.v1",
    }
    operation_registry = load_json(
        lint, ARTIFACTS / "registry" / "operation-registry.json"
    )
    registered_operations = {
        row.get("operation")
        for row in (operation_registry.get("operations") or [])
        if isinstance(row, dict) and isinstance(row.get("operation"), str)
    } if isinstance(operation_registry, dict) else set()
    check_internal_operation_set_subset(
        lint,
        openapi_path,
        registered_operations,
        {
            "public_metadata_operations": public_metadata_operations,
            "proof_in_body_operations": proof_in_body_operations,
            "recovery_session_grant_operations": recovery_session_grant_operations,
        },
    )
    session_grant_requirement = {"SessionGrantAuth": [], "DpopProof": []}

    for operation_id, operation in operations.items():
        security = operation.get("security")
        for alternative in security or []:
            if "SessionGrantAuth" in alternative and "DpopProof" not in alternative:
                lint.fail(openapi_path, f"{operation_id} requires DpopProof in every SessionGrantAuth alternative")
        if operation_id in {
            "ak.gate.account.command.register.v1",
            "ak.gate.account.recovery_completion_grant.command.issue.v1",
        } and security != [{"AccountHandoffAuth": [], "DpopProof": []}]:
            lint.fail(openapi_path, f"{operation_id} requires holder-bound AccountHandoff in all branches")
        if security == []:
            auth = operation.get("x-arkret-auth")
            proof_in_body = (
                operation_id in proof_in_body_operations
                and isinstance(auth, dict)
                and auth.get("public_metadata") is False
                and auth.get("proof_in_body") is True
            )
            if operation_id not in public_metadata_operations and not proof_in_body:
                lint.fail(
                    openapi_path,
                    f"{operation_id} has security: [] but is neither public metadata nor proof-in-body auth",
                )

    for operation_id in proof_in_body_operations:
        operation = operations.get(operation_id)
        if not isinstance(operation, dict):
            lint.fail(openapi_path, f"{operation_id} operation missing")
            continue
        auth = operation.get("x-arkret-auth")
        if not isinstance(auth, dict) or auth.get("public_metadata") is not False or auth.get("proof_in_body") is not True:
            lint.fail(openapi_path, f"{operation_id} must declare x-arkret-auth proof_in_body/public_metadata=false")

    for operation_id in recovery_session_grant_operations:
        operation = operations.get(operation_id)
        if not isinstance(operation, dict):
            lint.fail(openapi_path, f"{operation_id} operation missing")
            continue
        if operation_id.startswith("ak.self.recovery_session.") and operation.get("x-arkret-session-grant-kind") != "recovery_session":
            lint.fail(openapi_path, f"{operation_id} must bind the dedicated recovery_session grant")
        security = operation.get("security")
        if not isinstance(security, list):
            lint.fail(openapi_path, f"{operation_id} security requirements missing")
            continue
        if session_grant_requirement not in security:
            lint.fail(
                openapi_path,
                f"{operation_id} must require SessionGrantAuth and DpopProof in the same security alternative",
            )
        if any(
            isinstance(requirement, dict)
            and any(
                scheme in requirement
                for scheme in (
                    "HttpMessageSignature",
                    "SourceServiceId",
                    "DestinationServiceId",
                )
            )
            for requirement in security
        ):
            lint.fail(
                openapi_path,
                f"{operation_id} must not expose a recovery coordinator service-signature alternative",
            )
        if any(
            isinstance(requirement, dict) and "BearerAuth" in requirement
            for requirement in security
        ):
            lint.fail(
                openapi_path,
                f"{operation_id} must not use BearerAuth for current-v1 SessionGrant access",
            )

    for operation_id, operation in operations.items():
        if not operation_id.startswith("ak.admin."):
            continue
        lint.fail(openapi_path, f"{operation_id} is product-local and must not be registered in Arkret OpenAPI")



def check_binding_variant_non_http(lint: Lint) -> None:
    operation_path = ARTIFACTS / "registry" / "operation-registry.json"
    registry = load_json(lint, operation_path)
    if not isinstance(registry, dict):
        return
    for row in registry.get("operations", []) if isinstance(registry.get("operations"), list) else []:
        if not isinstance(row, dict):
            continue
        operation_id = row.get("operation")
        if not isinstance(operation_id, str):
            continue
        if not row.get("binding_variant_of"):
            continue
        if row.get("shares_non_http_binding") is True:
            if not isinstance(row.get("notes"), str) or "non-HTTP" not in row.get("notes", ""):
                lint.fail(operation_path, f"{operation_id} shares_non_http_binding must explain non-HTTP exposure in notes")
            continue
        if row.get("http_only_variant") is not True:
            lint.fail(operation_path, f"{operation_id} binding_variant_of must declare http_only_variant=true")



def check_openapi_error_enum_alignment(lint: Lint) -> None:
    """RFC 9457 problem types and OpenAPI error media must stay canonical."""
    registry_path = ARTIFACTS / "registry" / "error-code-registry.json"
    openapi_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
    registry = load_json(lint, registry_path)
    openapi = load_yaml(lint, openapi_path)
    if not isinstance(registry, dict) or not isinstance(openapi, dict):
        return

    for index, row in enumerate(registry.get("codes", [])):
        if not isinstance(row, dict):
            continue
        code = row.get("code")
        expected_type = f"https://arkret.org/problems/{code}"
        if row.get("type_uri") != expected_type:
            lint.fail(
                registry_path,
                f"codes[{index}].type_uri must equal {expected_type!r}",
            )
        if not isinstance(row.get("title"), str) or not row["title"].strip():
            lint.fail(registry_path, f"codes[{index}].title must be non-empty")

    components = openapi.get("components", {}).get("schemas", {})
    if not isinstance(components, dict):
        lint.fail(openapi_path, "components.schemas missing")
        return
    if components.get("Problem") != {
        "$ref": "../schemas/http-problem-details.schema.json"
    }:
        lint.fail(
            openapi_path,
            "components.schemas.Problem must reference the canonical RFC 9457 schema",
        )

    paths = openapi.get("paths", {})
    for route, path_item in paths.items() if isinstance(paths, dict) else []:
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if not isinstance(operation, dict):
                continue
            responses = operation.get("responses", {})
            for status, response in responses.items() if isinstance(responses, dict) else []:
                try:
                    status_code = int(status)
                except (TypeError, ValueError):
                    continue
                if status_code < 400 or status_code > 599 or not isinstance(response, dict):
                    continue
                content = response.get("content")
                if content is None:
                    # A component $ref is checked at its definition site.
                    continue
                if not isinstance(content, dict) or set(content) != {"application/problem+json"}:
                    lint.fail(
                        openapi_path,
                        f"{method.upper()} {route} {status} must expose only application/problem+json",
                    )

    def find_ok_property(node: Any, location: str) -> None:
        if isinstance(node, dict):
            properties = node.get("properties")
            if isinstance(properties, dict) and "ok" in properties:
                lint.fail(openapi_path, f"generic HTTP response discriminator forbidden at {location}/properties/ok")
            for key, value in node.items():
                find_ok_property(value, f"{location}/{key}")
        elif isinstance(node, list):
            for index, value in enumerate(node):
                find_ok_property(value, f"{location}/{index}")

    for schema_path in sorted((ARTIFACTS / "schemas").glob("*.json")):
        document = load_json(lint, schema_path)
        if document is not None:
            find_ok_property(document, schema_path.name)



def infer_openapi_success_shape(method: str, content: Any) -> str:
    """Infer response shape from HTTP semantics instead of operation-name allowlists."""
    if method == "head":
        return "metadata_headers"
    if not isinstance(content, dict) or not content:
        return "empty_response"
    if "application/x-ndjson" in content:
        return "event_stream"
    if "application/octet-stream" in content:
        return "binary_stream"
    json_media = content.get("application/json")
    schema = json_media.get("schema") if isinstance(json_media, dict) else None
    if schema is None:
        return "empty_response"
    if isinstance(schema, dict):
        ref = schema.get("$ref")
        if ref == GENERIC_OPERATION_RESULT_REF:
            return "operation_response_body"
        if ref == "#/components/schemas/ServiceDescribe":
            return "service_describe"
        if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
            return "typed_response"
        if isinstance(ref, str) and ref.startswith("../schemas/"):
            return "schema_resource"
        return "inline_response"
    return "empty_response"



def normalize_artifact_schema_ref(ref: str | None) -> str | None:
    if not isinstance(ref, str) or not ref:
        return None
    if ref.startswith("../schemas/"):
        return "schemas/" + ref.removeprefix("../schemas/")
    if ref.startswith("./schemas/"):
        return "schemas/" + ref.removeprefix("./schemas/")
    if ref.startswith("schemas/"):
        return ref
    return ref



def openapi_artifact_schema_ref(schema: Any, components: dict[str, Any]) -> str | None:
    if not isinstance(schema, dict):
        return None
    ref = schema.get("$ref")
    if not isinstance(ref, str):
        return None
    if ref.startswith("#/components/schemas/"):
        component_name = ref.rsplit("/", 1)[-1]
        component_schema = components.get(component_name)
        if isinstance(component_schema, dict):
            declared_ref = component_schema.get("x-arkret-schema-ref")
            if isinstance(declared_ref, str):
                return normalize_artifact_schema_ref(declared_ref)
            component_ref = component_schema.get("$ref")
            if isinstance(component_ref, str):
                return normalize_artifact_schema_ref(component_ref)
        return ref
    return normalize_artifact_schema_ref(ref)



def openapi_request_schema(operation: dict[str, Any]) -> Any:
    content = (
        operation.get("requestBody", {})
        .get("content", {})
    )
    if not isinstance(content, dict):
        return None
    for media_type in ("application/json", "multipart/form-data", "application/octet-stream"):
        schema = content.get(media_type, {}).get("schema") if isinstance(content.get(media_type), dict) else None
        if isinstance(schema, dict):
            return schema
    for media in content.values():
        schema = media.get("schema") if isinstance(media, dict) else None
        if isinstance(schema, dict):
            return schema
    return None



def check_artifact_schema_ref(lint: Lint, owner: Path, label: str, ref: Any) -> None:
    if not isinstance(ref, str) or not ref:
        lint.fail(owner, f"{label} must be a non-empty artifact schema ref")
        return
    file_ref, _, fragment = ref.partition("#")
    if not file_ref.startswith("schemas/"):
        lint.fail(owner, f"{label} must reference artifacts/schemas: {ref}")
        return
    target = ARTIFACTS / file_ref
    data = load_json(lint, target)
    if not isinstance(data, dict):
        return
    if fragment:
        current: Any = data
        for token in fragment.removeprefix("/").split("/"):
            token = token.replace("~1", "/").replace("~0", "~")
            if isinstance(current, dict) and token in current:
                current = current[token]
            else:
                lint.fail(owner, f"{label} fragment does not exist: {ref}")
                return



def collect_openapi_operation_facts(lint: Lint, openapi_path: Path) -> dict[str, dict[str, Any]]:
    openapi = load_yaml(lint, openapi_path)
    if not isinstance(openapi, dict):
        return {}
    paths = openapi.get("paths")
    if not isinstance(paths, dict):
        lint.fail(openapi_path, "OpenAPI paths missing")
        return {}
    components = openapi.get("components", {}).get("schemas", {})
    if not isinstance(components, dict):
        components = {}

    facts: dict[str, dict[str, Any]] = {}
    for path_item in paths.values():
        if not isinstance(path_item, dict):
            continue
        for method in ("get", "post", "put", "patch", "delete", "head"):
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            operation_id = operation.get("operationId")
            if not isinstance(operation_id, str) or not operation_id:
                continue
            request_schema = openapi_request_schema(operation)
            response_content = (
                operation.get("responses", {})
                .get("200", operation.get("responses", {}).get("202", {}))
                .get("content", {})
            )
            response_schema = None
            if isinstance(response_content, dict):
                for media_type in (
                    "application/json",
                    "application/x-ndjson",
                    "application/octet-stream",
                ):
                    media = response_content.get(media_type)
                    if isinstance(media, dict) and isinstance(media.get("schema"), dict):
                        response_schema = media["schema"]
                        break
            operation_facts = {
                "generic_request": isinstance(request_schema, dict)
                and request_schema.get("$ref") == GENERIC_OPERATION_REQUEST_REF,
                "generic_response": isinstance(response_schema, dict)
                and response_schema.get("$ref") == GENERIC_OPERATION_RESULT_REF,
                "request_schema_ref": openapi_artifact_schema_ref(request_schema, components),
                "response_schema_ref": openapi_artifact_schema_ref(response_schema, components),
                "success_shape_kind": infer_openapi_success_shape(method, response_content),
            }
            facts[operation_id] = operation_facts
    return facts



def check_operation_binding_metadata(lint: Lint) -> None:
    """Operation registry must machine-declare success shape and governed generic bindings."""
    operation_path = ARTIFACTS / "registry" / "operation-registry.json"
    openapi_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
    operation_registry = load_json(lint, operation_path)
    if not isinstance(operation_registry, dict):
        return

    allowed_success_shapes = set((operation_registry.get("success_shape_kind_definitions") or {}).keys())
    if not allowed_success_shapes:
        lint.fail(operation_path, "operation registry missing success_shape_kind_definitions")

    surface_class_by_operation: dict[str, str] = {}
    for group in operation_registry.get("surface_groups", []) if isinstance(operation_registry.get("surface_groups"), list) else []:
        if not isinstance(group, dict):
            continue
        surface_class = group.get("surface_class")
        for operation_id in group.get("operations", []) or []:
            if isinstance(operation_id, str) and isinstance(surface_class, str):
                surface_class_by_operation[operation_id] = surface_class

    openapi_facts = collect_openapi_operation_facts(lint, openapi_path)
    for row in operation_registry.get("operations", []) if isinstance(operation_registry.get("operations"), list) else []:
        if not isinstance(row, dict):
            continue
        operation_id = row.get("operation")
        if not isinstance(operation_id, str):
            continue
        facts = openapi_facts.get(operation_id)
        if facts is None:
            lint.fail(operation_path, f"{operation_id} missing from OpenAPI facts")
            continue

        success_shape_kind = row.get("success_shape_kind")
        if success_shape_kind not in allowed_success_shapes:
            lint.fail(operation_path, f"{operation_id} has invalid success_shape_kind {success_shape_kind!r}")
        elif success_shape_kind != facts["success_shape_kind"]:
            lint.fail(
                operation_path,
                f"{operation_id} success_shape_kind={success_shape_kind!r} "
                f"but OpenAPI implies {facts['success_shape_kind']!r}",
            )

        uses_generic = facts["generic_request"] or facts["generic_response"]
        generic_binding = row.get("generic_binding")
        for schema_field, fact_field in (
            ("request_schema_ref", "request_schema_ref"),
            ("response_schema_ref", "response_schema_ref"),
        ):
            if schema_field in row:
                expected_ref = row.get(schema_field)
                check_artifact_schema_ref(lint, operation_path, f"{operation_id}.{schema_field}", expected_ref)
                if facts.get(fact_field) != expected_ref:
                    lint.fail(
                        operation_path,
                        f"{operation_id} {schema_field}={expected_ref!r} "
                        f"but OpenAPI references {facts.get(fact_field)!r}",
                    )
        if uses_generic:
            if surface_class_by_operation.get(operation_id) == "core":
                lint.fail(
                    operation_path,
                    f"{operation_id} has surface_class=core and must not use generic OpenAPI bindings",
                )
            if not isinstance(generic_binding, dict):
                lint.fail(operation_path, f"{operation_id} uses OperationRequest/OperationResponseBody and must declare generic_binding")
                continue
            if generic_binding.get("request") is not facts["generic_request"]:
                lint.fail(operation_path, f"{operation_id} generic_binding.request does not match OpenAPI")
            if generic_binding.get("response") is not facts["generic_response"]:
                lint.fail(operation_path, f"{operation_id} generic_binding.response does not match OpenAPI")
            if generic_binding.get("profile_gate") is not True:
                lint.fail(operation_path, f"{operation_id} generic_binding.profile_gate must be true")
            for field in ("reason", "migration_plan", "surface"):
                if not isinstance(generic_binding.get(field), str) or not generic_binding.get(field):
                    lint.fail(operation_path, f"{operation_id} generic_binding.{field} must be a non-empty string")
        elif generic_binding is not None:
            lint.fail(operation_path, f"{operation_id} declares generic_binding but OpenAPI uses dedicated schemas")



def check_binding_completeness_index(lint: Lint) -> None:
    catalog_path = ARTIFACTS / "registry" / "contract-registry.json"
    binding_path = SPEC_ROOT / "zh" / "sync" / "service-http-binding.md"
    catalog = load_json(lint, catalog_path)
    if not isinstance(catalog, dict):
        return
    operation_registry = catalog.get("operation_registry")
    if not isinstance(operation_registry, dict):
        lint.fail(catalog_path, "operation_registry missing")
        return
    try:
        text = binding_path.read_text(encoding="utf-8")
    except Exception as exc:
        lint.fail(binding_path, f"unable to read binding completeness index: {exc}")
        return
    if "#### 9.1.1 Binding completeness index" not in text:
        lint.fail(binding_path, "missing §9.1.1 Binding completeness index")
        return
    section = text.split("#### 9.1.1 Binding completeness index", 1)[1].split("\n#### ", 1)[0]
    listed = {
        match.group(1)
        for match in re.finditer(r"^\|\s*`([^`]+)`\s*\|\s*`migration_required`\s*\|", section, re.MULTILINE)
    }
    expected_migration: set[str] = set()
    for row in operation_registry.get("operations", []) if isinstance(operation_registry.get("operations"), list) else []:
        if not isinstance(row, dict):
            continue
        generic_binding = row.get("generic_binding")
        if not isinstance(generic_binding, dict) or not generic_binding.get("migration_plan"):
            continue
        operation_id = row.get("operation")
        if not isinstance(operation_id, str):
            continue
        expected_migration.add(operation_id)
        expected = f"| `{operation_id}` | `migration_required` |"
        if expected not in text:
            lint.fail(
                binding_path,
                f"generic operation {operation_id} with migration_plan must be listed "
                "in Binding completeness index as migration_required",
            )
    stale = sorted(listed - expected_migration)
    if stale:
        lint.fail(
            binding_path,
            "Binding completeness index lists non-generic operation(s) as migration_required: "
            + ", ".join(stale),
        )



def schema_ref_mentioned_in_field_constraints(constraints: str, schema_ref: str) -> bool:
    if schema_ref in constraints:
        return True
    file_ref, _, fragment = schema_ref.partition("#")
    return bool(fragment and file_ref in constraints and f"#{fragment}" in constraints)



def collect_operation_field_table_constraints(text: str) -> dict[str, str]:
    rows: dict[str, str] = {}
    for line in text.splitlines():
        if not line.startswith("| `ak."):
            continue
        cells = [cell.strip() for cell in re.split(r"(?<!\\)\|", line.strip().strip("|"))]
        if len(cells) != 5:
            continue
        operation_id = cells[0].strip("`")
        if operation_id.startswith("ak."):
            rows[operation_id] = cells[4]
    return rows



def check_operation_field_table_schema_refs(lint: Lint) -> None:
    """Operation field table rows must mention registry-declared schema refs."""
    catalog_path = ARTIFACTS / "registry" / "contract-registry.json"
    binding_path = SPEC_ROOT / "zh" / "sync" / "service-http-binding.md"
    catalog = load_json(lint, catalog_path)
    if not isinstance(catalog, dict):
        return
    operation_registry = catalog.get("operation_registry")
    if not isinstance(operation_registry, dict):
        lint.fail(catalog_path, "operation_registry missing")
        return
    try:
        text = binding_path.read_text(encoding="utf-8")
    except Exception as exc:
        lint.fail(binding_path, f"unable to read operation field table: {exc}")
        return
    field_rows = collect_operation_field_table_constraints(text)
    for row in operation_registry.get("operations", []) if isinstance(operation_registry.get("operations"), list) else []:
        if not isinstance(row, dict):
            continue
        operation_id = row.get("operation")
        if not isinstance(operation_id, str):
            continue
        refs = [
            ref
            for ref in (row.get("request_schema_ref"), row.get("response_schema_ref"))
            if isinstance(ref, str) and ref
        ]
        if not refs:
            continue
        constraints = field_rows.get(operation_id)
        if constraints is None:
            lint.fail(binding_path, f"{operation_id} declares schema refs but is missing from the operation field table")
            continue
        for schema_ref in refs:
            if not schema_ref_mentioned_in_field_constraints(constraints, schema_ref):
                lint.fail(
                    binding_path,
                    f"{operation_id} field table constraints must mention schema_ref {schema_ref}",
                )



def check_capability_action_event_mapping(lint: Lint) -> None:
    """Machine-check allowed action ↔ event-kind mapping deviations."""
    action_path = ARTIFACTS / "registry" / "capability-action-registry.json"
    action_registry = load_json(lint, action_path)
    if not isinstance(action_registry, dict):
        return

    allowed = set((action_registry.get("event_mapping_kind_definitions") or {}).keys())
    if not allowed:
        lint.fail(action_path, "capability action registry missing event_mapping_kind_definitions")
    event_path = action_path.with_name("event-kind-registry.json")
    operation_path = action_path.with_name("operation-registry.json")
    event_rows = (load_json(lint, event_path) or {}).get("event_kinds", [])
    operations = (load_json(lint, operation_path) or {}).get("operations", [])
    events = {row["event_kind"] for row in event_rows if row.get("status") == "active"}
    operation_ids = {row["operation"] for row in operations}
    seen = set()
    for row in action_registry.get("actions", []) if isinstance(action_registry.get("actions"), list) else []:
        if not isinstance(row, dict):
            continue
        action = row.get("action")
        targets = row.get("target_event_kinds") or []
        mapping_kind = row.get("event_mapping_kind")
        if not isinstance(action, str):
            continue
        if action in seen:
            lint.fail(action_path, f"duplicate capability action {action}")
        seen.add(action)
        if not isinstance(targets, list) or not all(isinstance(target, str) for target in targets):
            lint.fail(action_path, f"{action}.target_event_kinds must be an array of registered Event kinds")
            continue
        if set(targets) - events or len(targets) != len(set(targets)):
            lint.fail(action_path, f"{action}.target_event_kinds contains unknown or duplicate values")
        if re.search(r"[.]v[0-9]+$", action):
            if action not in operation_ids or mapping_kind != "non_event_surface":
                lint.fail(action_path, f"{action} must be a non-event action with an exact registered Operation")
        elif not re.fullmatch(r"ak[.][a-z][a-z0-9_]*(?:[.][a-z0-9_]+)+", action):
            lint.fail(action_path, f"{action} is not a canonical unversioned Action spelling")
        if mapping_kind not in allowed:
            lint.fail(action_path, f"{action} has invalid event_mapping_kind {mapping_kind!r}")
            continue
        if not targets and mapping_kind != "non_event_surface":
            lint.fail(action_path, f"{action} has no target_event_kinds and must use event_mapping_kind=non_event_surface")
        elif targets == [action] and mapping_kind != "same_name":
            lint.fail(action_path, f"{action} maps to the same event kind and must use event_mapping_kind=same_name")
        elif targets and targets != [action] and mapping_kind in {"same_name", "non_event_surface"}:
            lint.fail(action_path, f"{action} deviates from target_event_kinds and must declare an explicit deviation kind")



# Delegated controller writes whose admission rule denies every branch without the
# executor pair. The Agent lifecycle Control Moves derive the Agent principal from
# envelope.actor_id and the controller from envelope.executed_by, so the pair is the
# only controller binding and MUST be enforced by event-kind-aware admission.
DELEGATED_WRITE_ADMISSION_KINDS = (
    "ak.agent.pause",
    "ak.agent.resume",
    "ak.agent.deactivate",
)
DELEGATED_WRITE_ENVELOPE_FIELDS = frozenset({"executed_by", "authorization_ref"})


def _admission_mandatory_top_level_fields(event_registry: dict[str, Any]) -> dict[str, set[str]]:
    """Event kinds whose every non-otherwise admission branch requires the same
    Event Envelope fields while the final otherwise branch denies."""
    mandatory: dict[str, set[str]] = {}
    for event in event_registry.get("event_kinds", []):
        if not isinstance(event, dict) or event.get("admission") != "conditional":
            continue
        kind = event.get("event_kind")
        variants = event.get("admission_variants")
        if not isinstance(kind, str) or not isinstance(variants, list):
            continue
        branches: list[dict[str, Any]] = []
        otherwise_admission: Any = None
        for variant in variants:
            if not isinstance(variant, dict) or not isinstance(variant.get("when"), dict):
                continue
            if variant["when"].get("otherwise") is True:
                otherwise_admission = variant.get("admission")
            else:
                branches.append(variant)
        if not branches or otherwise_admission != "deny":
            continue
        common: set[str] | None = None
        for branch in branches:
            fields = branch["when"].get("top_level_fields_present")
            present = set(fields) if isinstance(fields, list) else set()
            common = present if common is None else common & present
        if common:
            mandatory[kind] = common
    return mandatory


def check_delegated_write_admission_envelope_lock(lint: Lint) -> None:
    """Event kinds whose admission requires the executor pair on every branch MUST
    keep that requirement in the registry and mirror it as an Event Envelope lock."""
    event_path = ARTIFACTS / "registry" / "event-kind-registry.json"
    envelope_path = ARTIFACTS / "schemas" / "event-envelope.schema.json"
    event_registry = load_json(lint, event_path)
    envelope = load_json(lint, envelope_path)
    if not isinstance(event_registry, dict) or not isinstance(envelope, dict):
        return
    mandatory = _admission_mandatory_top_level_fields(event_registry)
    for kind in DELEGATED_WRITE_ADMISSION_KINDS:
        if mandatory.get(kind) != set(DELEGATED_WRITE_ENVELOPE_FIELDS):
            lint.fail(
                event_path,
                f"{kind}: delegated controller write MUST declare admission=conditional whose "
                "every non-otherwise branch requires top_level_fields_present "
                f"{sorted(DELEGATED_WRITE_ENVELOPE_FIELDS)} and whose final otherwise branch denies",
            )
    from tools.pipeline.event_admission_contract import OVERLAY_FILE, OVERLAY_REFERENCE, admission_overlay, schema_definitions

    try:
        expected = schema_definitions(load_json(lint, ARTIFACTS / "registry" / "contract-registry.json")["event_kind_registry"])
    except (KeyError, ValueError) as exc:
        lint.fail(event_path, f"invalid admission projection: {exc}")
        return
    overlay_path = envelope_path.with_name(OVERLAY_FILE)
    overlay = load_json(lint, overlay_path)
    if overlay != admission_overlay(expected.pop("registered_admission_shape")):
        lint.fail(overlay_path, "canonical Event admission overlay drift")
    if envelope.get("allOf", []).count(OVERLAY_REFERENCE) != 1:
        lint.fail(envelope_path, "missing canonical admission projection reference")
    for name, definition in expected.items():
        if envelope.get("$defs", {}).get(name) != definition:
            lint.fail(envelope_path, f"{name}: canonical admission projection drift")



def check_event_admission_coverage(lint: Lint) -> None:
    """Every active durable reducer-input event MUST have a machine-readable admission source."""
    event_path = ARTIFACTS / "registry" / "event-kind-registry.json"
    action_path = ARTIFACTS / "registry" / "capability-action-registry.json"
    event_registry = load_json(lint, event_path)
    action_registry = load_json(lint, action_path)
    if not isinstance(event_registry, dict) or not isinstance(action_registry, dict):
        return
    allowed_classes = set((event_registry.get("admission_class_definitions") or {}).keys())
    if not allowed_classes:
        lint.fail(event_path, "event registry missing admission_class_definitions")
    predicate_contract = event_registry.get("admission_predicate_contract")
    if not isinstance(predicate_contract, dict) or predicate_contract.get("closed_world") is not True:
        lint.fail(event_path, "event registry missing closed-world admission_predicate_contract")
    validated_selectors = {
        "payload_path",
        "envelope_path",
        "const",
        "not_const",
        "ref_role",
        "ref_critical",
        "ref_exact_count",
        "top_level_fields_present",
        "top_level_fields_absent",
    }
    declared_selectors = (predicate_contract or {}).get("non_otherwise_selectors") if isinstance(predicate_contract, dict) else None
    if not isinstance(declared_selectors, dict) or set(declared_selectors) != validated_selectors:
        lint.fail(
            event_path,
            "admission_predicate_contract.non_otherwise_selectors MUST be exactly the selector "
            f"vocabulary this gate validates {sorted(validated_selectors)!r} - a selector declared "
            "in the registry but unvalidated here, or validated here but undeclared, is a silent "
            "second source of truth",
        )
    allowed_selectors = set(declared_selectors) if isinstance(declared_selectors, dict) else validated_selectors
    actions = action_registry.get("actions", [])
    covered: set[str] = set()
    for a in actions:
        if isinstance(a, dict):
            for target in (a.get("target_event_kinds") or []):
                covered.add(target)
    for event in event_registry.get("event_kinds", []):
        if not isinstance(event, dict):
            continue
        if event.get("status") != "active" or event.get("wire_scope") != "durable_event" or not event.get("reducer_input"):
            continue
        kind = event.get("event_kind")
        admission = event.get("admission")
        if kind not in covered and not admission:
            lint.fail(event_path, f"{kind}: active durable reducer-input event has no admission source (no capability action coverage and no admission class)")
            continue
        if admission is not None:
            if admission not in allowed_classes:
                lint.fail(event_path, f"{kind}: invalid admission class {admission!r}")
            if admission == "conditional":
                variants = event.get("admission_variants")
                if not isinstance(variants, list) or len(variants) < 2:
                    lint.fail(event_path, f"{kind}: admission=conditional MUST list at least two admission_variants")
                else:
                    otherwise_count = 0
                    seen_predicates: set[str] = set()
                    for index, variant in enumerate(variants):
                        if not isinstance(variant, dict):
                            lint.fail(event_path, f"{kind}: admission_variants[{index}] MUST be an object")
                            continue
                        unknown_variant_keys = set(variant) - {"when", "admission"}
                        if unknown_variant_keys:
                            lint.fail(event_path, f"{kind}: admission_variants[{index}] has unknown keys {sorted(unknown_variant_keys)!r}")
                        when = variant.get("when")
                        variant_admission = variant.get("admission")
                        if not isinstance(when, dict):
                            lint.fail(event_path, f"{kind}: admission_variants[{index}].when MUST be an object")
                        elif when.get("otherwise") is True:
                            otherwise_count += 1
                            if index != len(variants) - 1 or len(when) != 1:
                                lint.fail(event_path, f"{kind}: conditional otherwise MUST be the final predicate and contain no other selectors")
                        else:
                            unknown_selectors = set(when) - allowed_selectors
                            if unknown_selectors:
                                lint.fail(event_path, f"{kind}: admission_variants[{index}].when has unknown selectors {sorted(unknown_selectors)!r}")
                            if not when:
                                lint.fail(event_path, f"{kind}: admission_variants[{index}].when MUST contain a selector")
                            payload_path = when.get("payload_path")
                            if "payload_path" in when:
                                if not isinstance(payload_path, str) or re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*", payload_path) is None:
                                    lint.fail(event_path, f"{kind}: admission_variants[{index}].when.payload_path is invalid")
                                comparison_selectors = {selector for selector in ("const", "not_const") if selector in when}
                                if len(comparison_selectors) != 1:
                                    lint.fail(event_path, f"{kind}: admission_variants[{index}].when.payload_path requires exactly one of const/not_const")
                            elif "envelope_path" in when:
                                if when["envelope_path"] not in {"scope_ref.kind", "actor_id.kind"}:
                                    lint.fail(event_path, f"{kind}: unregistered envelope admission selector")
                                if ("const" in when) == ("not_const" in when):
                                    lint.fail(event_path, f"{kind}: envelope selector requires exactly one comparison")
                            elif "const" in when or "not_const" in when:
                                lint.fail(event_path, f"{kind}: admission_variants[{index}] const/not_const requires payload_path")
                            if "payload_path" in when and "envelope_path" in when:
                                lint.fail(event_path, f"{kind}: payload and envelope admission selectors are mutually exclusive")
                            for selector in ("const", "not_const"):
                                if selector in when and not (when[selector] is None or isinstance(when[selector], (str, int, bool))):
                                    lint.fail(event_path, f"{kind}: admission_variants[{index}].when.{selector} MUST be a JSON scalar")
                            ref_role = when.get("ref_role")
                            if "ref_role" in when and (not isinstance(ref_role, str) or re.fullmatch(r"[a-z][a-z0-9_]*", ref_role) is None):
                                lint.fail(event_path, f"{kind}: admission_variants[{index}].when.ref_role is invalid")
                            for selector in ("ref_critical", "ref_exact_count"):
                                if selector in when and "ref_role" not in when:
                                    lint.fail(event_path, f"{kind}: admission_variants[{index}].when.{selector} requires ref_role")
                            if "ref_critical" in when and not isinstance(when["ref_critical"], bool):
                                lint.fail(event_path, f"{kind}: admission_variants[{index}].when.ref_critical MUST be boolean")
                            if "ref_exact_count" in when and (not isinstance(when["ref_exact_count"], int) or isinstance(when["ref_exact_count"], bool) or when["ref_exact_count"] < 0):
                                lint.fail(event_path, f"{kind}: admission_variants[{index}].when.ref_exact_count MUST be a non-negative integer")
                            if "top_level_fields_present" in when and "top_level_fields_absent" in when:
                                lint.fail(event_path, f"{kind}: admission_variants[{index}].when MUST NOT combine top_level_fields_present with top_level_fields_absent")
                            for selector in ("top_level_fields_present", "top_level_fields_absent"):
                                if selector not in when:
                                    continue
                                fields = when[selector]
                                allowed_fields = {"executed_by", "authorization_ref"}
                                if not isinstance(fields, list) or not fields or len(fields) != len(set(fields)) or any(field not in allowed_fields for field in fields):
                                    lint.fail(event_path, f"{kind}: admission_variants[{index}].when.{selector} MUST be a non-empty unique subset of {sorted(allowed_fields)!r}")
                            predicate_key = json.dumps(when, sort_keys=True, separators=(",", ":"))
                            if predicate_key in seen_predicates:
                                lint.fail(event_path, f"{kind}: admission_variants[{index}].when duplicates an earlier predicate")
                            seen_predicates.add(predicate_key)
                        if variant_admission not in allowed_classes - {"conditional"}:
                            lint.fail(event_path, f"{kind}: admission_variants[{index}] has invalid admission {variant_admission!r}")
                        if variant_admission == "capability_gated" and kind not in covered:
                            lint.fail(
                                event_path,
                                f"{kind}: capability_gated admission variant but no action's "
                                "target_event_kinds lists this kind - admission has a single "
                                "direction of truth",
                            )
                    if otherwise_count != 1:
                        lint.fail(event_path, f"{kind}: admission=conditional MUST contain exactly one final otherwise variant")
            elif admission == "capability_gated":
                if kind not in covered:
                    lint.fail(
                        event_path,
                        f"{kind}: admission=capability_gated but no action's target_event_kinds "
                        "lists this kind - admission has a single direction of truth",
                    )
            if "admission_capabilities" in event or (
                isinstance(event.get("admission_variants"), list)
                and any(
                    isinstance(variant, dict) and "admission_capabilities" in variant
                    for variant in event["admission_variants"]
                )
            ):
                lint.fail(
                    event_path,
                    f"{kind}: admission_capabilities is retired; the authorizing actions are "
                    "exactly the ones whose target_event_kinds list the kind",
                )



def _resolve_dto_object(schema_ref: str) -> dict | None:
    """Resolve a 'schemas/X.schema.json#/$defs/Y' ref to its object, following pure $ref aliases."""
    file_ref, _, fragment = (schema_ref or "").partition("#")
    if not file_ref:
        return None
    path = ARTIFACTS / file_ref

    def load(p: Path):
        try:
            return parse_json_file(p.resolve())
        except Exception:
            return None

    def navigate(doc, frag):
        node = doc
        for token in [t for t in frag.split("/") if t]:
            token = token.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and token in node:
                node = node[token]
            else:
                return None
        return node

    document = load(path)
    if document is None:
        return None
    node = navigate(document, fragment.lstrip("#")) if fragment else document
    seen: set[str] = set()
    while isinstance(node, dict) and set(node.keys()) == {"$ref"}:
        ref = node["$ref"]
        if ref in seen:
            break
        seen.add(ref)
        ref_file, _, ref_fragment = ref.partition("#")
        if ref_file:
            path = (path.parent / ref_file).resolve()
            document = load(path)
            if document is None:
                return None
        node = navigate(document, ref_fragment.lstrip("#")) if ref_fragment else document
    return node if isinstance(node, dict) else None



def check_operation_dto_closure(lint: Lint) -> None:
    """Core operation DTOs (request/response object schemas) MUST be closed.

    Every operation request/response schema that resolves to a ``type: object``
    MUST declare ``additionalProperties: false`` unless the object is explicitly
    marked as an intentional extension surface via ``x_extension_surface: true``
    or a non-empty ``$comment`` (models/common-fields.md DTO-closure policy).
    Resolve summaries directly from the canonical operation registry.
    """
    from tools.artifact_pipeline import operation_schema_index_payload

    index_path = ARTIFACTS / "registry" / "contract-registry.json"
    registry = load_json(lint, index_path)
    if not isinstance(registry, dict):
        return
    index = operation_schema_index_payload(registry)
    def summaries(dto: dict[str, Any]):
        yield dto
        for variant in dto.get("variants", []):
            if isinstance(variant, dict):
                yield from summaries(variant)

    for operation in index.get("operations", []):
        if not isinstance(operation, dict):
            continue
        operation_id = operation.get("operation")
        for role in ("request", "response"):
            dto = operation.get(role)
            if not isinstance(dto, dict):
                continue
            for summary in summaries(dto):
                if summary.get("schema_kind") != "object" or summary.get("closed") is True:
                    continue
                schema_ref = summary.get("schema_ref") or ""
                source = _resolve_dto_object(schema_ref)
                marked = isinstance(source, dict) and (
                    source.get("x_extension_surface") is True or bool(source.get("$comment"))
                )
                if not marked:
                    lint.fail(
                        index_path,
                        f"{operation_id} {role} DTO is not closed: {schema_ref} "
                        "MUST close every object/oneOf variant or be marked open (x_extension_surface / $comment)",
                    )



def _supply_collect_supply(
    schema_files: dict[str, Any],
    file: str,
    node: Any,
    visiting: frozenset,
    defs_out: set,
    names_out: set,
) -> None:
    if not isinstance(node, dict):
        return
    if "$ref" in node:
        resolved = _supply_resolve_ref(schema_files, file, node["$ref"])
        if resolved is None:
            return
        rfile, rdef, ridentity, rnode = resolved
        key = (rfile, ridentity)
        if key in visiting:
            return
        if not rfile.endswith("/decimal-integers.schema.json"):
            defs_out.add(key)
        _supply_collect_supply(
            schema_files, rfile, rnode, visiting | {key}, defs_out, names_out
        )
        return
    for comb in ("oneOf", "anyOf", "allOf"):
        for branch in node.get(comb) or []:
            _supply_collect_supply(
                schema_files, file, branch, visiting, defs_out, names_out
            )
    items = node.get("items")
    if isinstance(items, dict):
        _supply_collect_supply(schema_files, file, items, visiting, defs_out, names_out)
    props = node.get("properties")
    if isinstance(props, dict):
        for prop_name, sub in props.items():
            names_out.add(prop_name)
            _supply_collect_supply(schema_files, file, sub, visiting, defs_out, names_out)



def _supply_is_untyped_object(node: Any) -> bool:
    if not isinstance(node, dict):
        return False
    if node.get("additionalProperties") is not True:
        return False
    for shaping in ("properties", "patternProperties", "oneOf", "anyOf", "allOf", "$ref"):
        if shaping in node:
            return False
    return node.get("type") in (None, "object")



def _supply_walk_demand(
    schema_files: dict[str, Any],
    file: str,
    node: Any,
    path: str,
    visiting: frozenset,
    out: list,
    chain_required: bool,
    supplied_defs: set,
    covered: bool,
    caller_signed: bool = False,
) -> None:
    if not isinstance(node, dict):
        return
    if "$ref" in node:
        resolved = _supply_resolve_ref(schema_files, file, node["$ref"])
        if resolved is None:
            return
        rfile, rdef, ridentity, rnode = resolved
        key = (rfile, ridentity)
        if key in visiting:
            return
        _supply_walk_demand(
            schema_files,
            rfile,
            rnode,
            path,
            visiting | {key},
            out,
            chain_required,
            supplied_defs,
            covered or key in supplied_defs,
            caller_signed
            or (rfile == "schemas/realm-invite-link.schema.json" and ridentity == "#/$defs/proof")
            or rdef in _SUPPLY_CALLER_SIGNED_SCHEMAS
            or rfile in _SUPPLY_CALLER_SIGNED_SCHEMAS,
        )
        return
    for comb in ("oneOf", "anyOf", "allOf"):
        for branch in node.get(comb) or []:
            _supply_walk_demand(
                schema_files,
                file,
                branch,
                path,
                visiting,
                out,
                chain_required,
                supplied_defs,
                covered,
                caller_signed,
            )
    items = node.get("items")
    if isinstance(items, dict):
        _supply_walk_demand(
            schema_files,
            file,
            items,
            path + "[]",
            visiting,
            out,
            chain_required,
            supplied_defs,
            covered,
            caller_signed,
        )
    props = node.get("properties")
    if not isinstance(props, dict):
        return
    required = set(node.get("required") or [])
    sibling_names = set(props.keys())
    has_schema_identity_sibling = any(
        isinstance(sub, dict)
        and isinstance(sub.get("const"), str)
        and ".schema.json#/" in sub["const"]
        for sub in props.values()
    )
    has_canonical_bytes_sibling = "canonical_bytes_base64url" in sibling_names
    for prop_name, sub in props.items():
        is_required = prop_name in required
        field_path = f"{path}.{prop_name}" if path else prop_name
        ref_def = ""
        ref_file = ""
        ref_supplied = False
        resolved_sub = sub
        resolved_file = file
        if isinstance(sub, dict) and "$ref" in sub:
            resolved = _supply_resolve_ref(schema_files, file, sub["$ref"])
            if resolved is not None:
                ref_def = resolved[1]
                ref_file = resolved[0]
                ref_supplied = (resolved[0], resolved[2]) in supplied_defs
                resolved_file = resolved[0]
                resolved_sub = resolved[3]
                # A projection pointing directly to its own inline scalar
                # has exactly the supply semantics of the original property.
                if (ref_file == file and resolved[2] == f"#/properties/{prop_name}"
                        and resolved_sub.get("type") in ("string", "integer", "boolean", "number")
                        and "$ref" not in resolved_sub):
                    ref_def = ""
                # A shared scalar encoding supplies no domain-specific CAS echo.
                if ref_file.endswith("/decimal-integers.schema.json"):
                    ref_def = ""
                    ref_supplied = False
        elif isinstance(sub, dict) and isinstance(sub.get("items"), dict):
            item_schema = sub["items"]
            if "$ref" in item_schema:
                resolved_item = _supply_resolve_ref(
                    schema_files, file, item_schema["$ref"]
                )
                if resolved_item is not None:
                    ref_def = resolved_item[1]
                    ref_file = resolved_item[0]
                    ref_supplied = (resolved_item[0], resolved_item[2]) in supplied_defs
        field_caller_signed = (
            caller_signed
            or ref_def in _SUPPLY_CALLER_SIGNED_SCHEMAS
            or ref_file in _SUPPLY_CALLER_SIGNED_SCHEMAS
        )
        resolved_union_branches: list[
            tuple[str, dict[str, Any], frozenset, bool]
        ] = []
        if isinstance(resolved_sub, dict):
            for branch in resolved_sub.get("oneOf") or []:
                branch_file = resolved_file
                branch_node = branch
                branch_visiting = visiting
                branch_caller_signed = False
                if isinstance(branch_node, dict) and "$ref" in branch_node:
                    resolved_branch = _supply_resolve_ref(
                        schema_files, branch_file, branch_node["$ref"]
                    )
                    if resolved_branch is None:
                        resolved_union_branches = []
                        break
                    branch_file, branch_def, branch_identity, branch_node = resolved_branch
                    branch_caller_signed = (
                        branch_def in _SUPPLY_CALLER_SIGNED_SCHEMAS
                        or branch_file in _SUPPLY_CALLER_SIGNED_SCHEMAS
                    )
                    branch_key = (branch_file, branch_identity)
                    if branch_key in branch_visiting:
                        resolved_union_branches = []
                        break
                    branch_visiting = branch_visiting | {branch_key}
                if not (
                    isinstance(branch_node, dict)
                    and isinstance(branch_node.get("properties"), dict)
                ):
                    resolved_union_branches = []
                    break
                resolved_union_branches.append(
                    (branch_file, branch_node, branch_visiting, branch_caller_signed)
                )
        is_union = bool(resolved_union_branches) and len(resolved_union_branches) == len(
            resolved_sub.get("oneOf") or []
        )
        if is_required and chain_required and is_union and not (covered or ref_supplied):
            # A required union is constructible when at least one branch is
            # fully constructible; evaluate branches independently and let the
            # container carry the demand if every branch fails.
            branches: list[list[dict[str, Any]]] = []
            for (
                branch_file,
                branch_node,
                branch_visiting,
                branch_caller_signed,
            ) in resolved_union_branches:
                branch_out: list[dict[str, Any]] = []
                _supply_walk_demand(
                    schema_files,
                    branch_file,
                    branch_node,
                    field_path,
                    branch_visiting,
                    branch_out,
                    True,
                    supplied_defs,
                    covered or ref_supplied,
                    field_caller_signed or branch_caller_signed,
                )
                branches.append(branch_out)
            out.append(
                {
                    "union": True,
                    "path": field_path,
                    "name": prop_name,
                    "ref_def": ref_def,
                    "ref_file": ref_file,
                    "caller_signed": field_caller_signed,
                    "chain_required": chain_required,
                    "covered": covered or ref_supplied,
                    "untyped": False,
                    "schema_identity_sibling": has_schema_identity_sibling,
                    "canonical_bytes_sibling": has_canonical_bytes_sibling,
                    "branches": branches,
                }
            )
            continue
        if is_required:
            out.append(
                {
                    "union": False,
                    "path": field_path,
                    "name": prop_name,
                    "ref_def": ref_def,
                    "ref_file": ref_file,
                    "caller_signed": field_caller_signed,
                    "chain_required": chain_required,
                    "covered": covered or ref_supplied,
                    "untyped": _supply_is_untyped_object(sub),
                    "schema_identity_sibling": has_schema_identity_sibling,
                    "canonical_bytes_sibling": has_canonical_bytes_sibling,
                    "branches": [],
                }
            )
        _supply_walk_demand(
            schema_files,
            file,
            sub,
            field_path,
            visiting,
            out,
            chain_required and is_required,
            supplied_defs,
            covered or ref_supplied,
            field_caller_signed,
        )



def check_request_material_supply_closure(lint: Lint) -> None:
    """service-http-binding.md 2.2.2: every gate-scoped required request input
    (evidence-shaped or CAS/echo-shaped leaf, or untyped required object) must
    have a registered supply source; anything else needs a named exemption row.
    """
    schema_files = _supply_schema_files(lint)
    operation_registry = load_json(
        lint, ARTIFACTS / "registry" / "operation-registry.json"
    )
    if not isinstance(operation_registry, dict):
        return
    operations = operation_registry.get("operations") or []

    supplied_defs: set = set()
    supplied_names: set = set()
    for op in operations:
        response_ref = op.get("response_schema_ref")
        if not response_ref:
            continue
        resolved = _supply_resolve_ref(schema_files, "", response_ref)
        if resolved is None:
            lint.fail(
                ARTIFACTS / "registry" / "operation-registry.json",
                f"{op.get('operation')}: response_schema_ref does not resolve",
            )
            continue
        rfile, _rdef, ridentity, rnode = resolved
        supplied_defs.add((rfile, ridentity))
        _supply_collect_supply(
            schema_files,
            rfile,
            rnode,
            frozenset({(rfile, ridentity)}),
            supplied_defs,
            supplied_names,
        )
    for file, node in schema_files.items():
        base = file.rsplit("/", 1)[-1]
        if not any(marker in base for marker in _SUPPLY_PAYLOAD_SUPPLY_FILES):
            continue
        _supply_collect_supply(schema_files, file, node, frozenset(), supplied_defs, supplied_names)
        for def_name, def_node in (node.get("$defs") or {}).items():
            key = (file, f"#/$defs/{def_name}")
            supplied_defs.add(key)
            _supply_collect_supply(
                schema_files,
                file,
                def_node,
                frozenset({key}),
                supplied_defs,
                supplied_names,
            )

    exemption_rows = [
        row
        for row in _supply_load_exemptions(lint)
        if row["kind"] == "request_input"
    ]
    used_rows: set[str] = set()

    def exempted(operation_id: str, field_path: str) -> bool:
        for row in exemption_rows:
            if row["operation"] != operation_id:
                continue
            prefix = row["json_path_prefix"]
            if field_path == prefix or field_path.startswith(prefix + ".") or field_path.startswith(prefix + "["):
                used_rows.add(row["exemption_id"])
                return True
        return False

    registry_path = ARTIFACTS / "registry" / "operation-registry.json"
    for op in operations:
        operation_id = op.get("operation") or ""
        request_ref = op.get("request_schema_ref")
        if not request_ref:
            continue
        surface = operation_id.split(".")[1] if operation_id.count(".") else ""
        resolved = _supply_resolve_ref(schema_files, "", request_ref)
        if resolved is None:
            lint.fail(
                registry_path,
                f"{operation_id}: request_schema_ref does not resolve",
            )
            continue
        qfile, _qdef, qidentity, qnode = resolved
        demands: list[dict[str, Any]] = []
        _supply_walk_demand(
            schema_files,
            qfile,
            qnode,
            "",
            frozenset({(qfile, qidentity)}),
            demands,
            True,
            supplied_defs,
            (qfile, qidentity) in supplied_defs,
        )
        supplied_def_names = {
            identity.rsplit("/", 1)[-1] for (_file, identity) in supplied_defs
        }

        def leaf_fails(demand: dict[str, Any]) -> bool:
            name = demand["name"]
            ref_def = demand["ref_def"]
            untyped = demand["untyped"]
            if not untyped and not demand["chain_required"]:
                return False
            evidence_shaped = bool(
                _SUPPLY_EVIDENCE_RE.search(name)
                or (ref_def and _SUPPLY_EVIDENCE_RE.search(ref_def))
            )
            cas_shaped = bool(_SUPPLY_CAS_ECHO_RE.search(name))
            if not untyped and not evidence_shaped and not cas_shaped:
                return False
            if untyped and (
                demand["schema_identity_sibling"] or demand["canonical_bytes_sibling"]
            ):
                return False
            if _SUPPLY_CLIENT_LOCAL_RE.search(name):
                return False
            if demand["path"].startswith("local_mls_leaves["):
                # The complete container is derived from the caller's locally
                # verified RFC 9420 current/pending group state. Its credential
                # reference is not a server-state echo or third-party carrier.
                return False
            if demand["caller_signed"]:
                return False
            if not untyped:
                if demand["covered"]:
                    return False
                if surface in _SUPPLY_STRUCTURAL_SURFACES:
                    return False
                if ref_def and ref_def in supplied_def_names:
                    return False
                # Name-level supply is the verbatim-echo discipline for inline
                # scalars; a $ref'd object must match at def level so that a
                # same-named field from an unrelated domain cannot pass it.
                if not ref_def and name in supplied_names:
                    return False
            return True

        def row_fails(row: dict[str, Any]) -> bool:
            if row["union"]:
                # Branches are not necessarily caller-choosable (admission
                # context can dictate one), so every branch must be
                # constructible; a union with any unconstructible branch is
                # surfaced instead of silently passing on the easiest branch.
                return any(
                    any(row_fails(branch_row) for branch_row in branch)
                    for branch in row["branches"]
                )
            return leaf_fails(row)

        for demand in demands:
            if not row_fails(demand):
                continue
            if exempted(operation_id, demand["path"]):
                continue
            if demand["union"]:
                kind = "required union with no constructible branch"
            elif demand["untyped"]:
                kind = "untyped required object"
            else:
                kind = "required input with no registered supply source"
            lint.fail(
                registry_path,
                f"{operation_id}: {demand['path']}: {kind}; register a supply "
                "surface or a named exemption row "
                "(service-http-binding.md 2.2.2)",
            )
    for row in exemption_rows:
        if row["exemption_id"] not in used_rows:
            lint.fail(
                SUPPLY_EXEMPTION_REGISTRY_PATH,
                f"{row['exemption_id']}: stale exemption row matches no failing "
                "demand; delete the row now that the supply exists",
            )


OPERATION_ID_REFERENCE_LEDGER_PATH = (
    ROOT / "tools/data/exemptions/artifact-operation-id-reference-exemptions.json"
)


def _operation_surface_prefixes(operation_ids: set[str]) -> list[str]:
    """The second segment of every registered operation id.

    The surface set is data, not a constant: it is read back from the registry
    so the scan follows the registry instead of a hand-kept list. A token whose
    surface segment appears nowhere in the registry is therefore not scanned
    here -- it is not an operation id that drifted, it is a name from another
    family or an invented surface, and naming families are governed elsewhere.
    """
    return sorted({operation_id.split(".")[1] for operation_id in operation_ids
                   if operation_id.count(".") >= 3})


def _fixture_contains_named_case_with_token(document: Any, case_name: str, token: str) -> bool:
    """Return True when a named fixture case object exists and contains token."""

    def walk(node: Any) -> bool:
        if isinstance(node, dict):
            if node.get("case_id") == case_name or node.get("name") == case_name:
                serialized = json.dumps(node, ensure_ascii=False)
                if token in serialized:
                    return True
            if case_name in node and isinstance(node[case_name], dict):
                if token in json.dumps(node[case_name], ensure_ascii=False):
                    return True
            return any(walk(child) for child in node.values())
        if isinstance(node, list):
            return any(walk(item) for item in node)
        return False

    return walk(document)


def _load_operation_id_reference_exemptions(
    lint: Lint,
) -> dict[tuple[str, str], dict[str, Any]]:
    try:
        document = json.loads(
            OPERATION_ID_REFERENCE_LEDGER_PATH.read_text(encoding="utf-8")
        )
    except Exception as exc:
        lint.fail(OPERATION_ID_REFERENCE_LEDGER_PATH, f"unable to parse ledger: {exc}")
        return {}
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    allowed_keys = {"token", "artifact", "kind", "case", "rationale"}
    for row in document.get("references", []):
        if not isinstance(row, dict):
            lint.fail(OPERATION_ID_REFERENCE_LEDGER_PATH, f"row is not an object: {row!r}")
            continue
        token = row.get("token")
        artifact = row.get("artifact")
        kind = row.get("kind")
        rationale = row.get("rationale")
        if not isinstance(token, str) or not isinstance(artifact, str):
            lint.fail(
                OPERATION_ID_REFERENCE_LEDGER_PATH, f"row lacks token/artifact: {row!r}"
            )
            continue
        label = f"{artifact} {token}"
        extra_keys = sorted(set(row) - allowed_keys)
        if extra_keys:
            lint.fail(
                OPERATION_ID_REFERENCE_LEDGER_PATH,
                f"{label}: unexpected member(s) {extra_keys}; only negative_token rows with rationale and case are permitted",
            )
            continue
        if not isinstance(rationale, str) or not rationale.strip():
            lint.fail(
                OPERATION_ID_REFERENCE_LEDGER_PATH,
                f"{label}: no rationale; a row nobody can read is a permanent hole",
            )
            continue
        if kind != "negative_token":
            lint.fail(
                OPERATION_ID_REFERENCE_LEDGER_PATH,
                f"{label}: kind must be negative_token, not {kind!r}",
            )
            continue
        case = row.get("case")
        if not isinstance(case, str) or not case.strip():
            lint.fail(
                OPERATION_ID_REFERENCE_LEDGER_PATH,
                f"{label}: a negative_token row must name the case that "
                "asserts the rejection",
            )
            continue
        rows[(artifact, token)] = row
    return rows


def check_artifact_operation_id_references(lint: Lint) -> None:
    """Every operation id an artifact names must be one the registry lists.

    A fixture, vector or registry row that names an operation id is telling a
    conformance runner which entry point to exercise. When that id is absent
    from `operation-registry.json` the case cannot be run at all: there is no
    path, no request schema and no error mapping to check it against. Nothing
    checked this, so a wire surface could be deleted from the registry while
    fixtures kept asserting obligations against it -- the fixture becomes the
    only surviving trace of a surface that no longer exists.

    Only deliberate `negative_token` refusal cases are admissible in the
    exemption ledger, and each row must name an existing case in the target
    fixture that carries the unregistered token.
    """
    registry_path = ARTIFACTS / "registry" / "operation-registry.json"
    registry = load_json(lint, registry_path)
    if not isinstance(registry, dict):
        return
    operation_ids = {
        row.get("operation")
        for row in registry.get("operations", [])
        if isinstance(row, dict) and isinstance(row.get("operation"), str)
    }
    operation_ids = {value for value in operation_ids if isinstance(value, str)}
    if not operation_ids:
        lint.fail(registry_path, "operation-registry.json lists no operations")
        return
    surfaces = _operation_surface_prefixes(operation_ids)
    if not surfaces:
        lint.fail(registry_path, "no operation id yields a surface segment")
        return
    token_re = re.compile(
        r"ak\.(?:" + "|".join(surfaces) + r")\.[a-z0-9_]+(?:\.[a-z0-9_]+)*\.v[0-9]+"
    )
    ledger = _load_operation_id_reference_exemptions(lint)
    seen: set[tuple[str, str]] = set()
    for path in sorted(ARTIFACTS.rglob("*.json")):
        if path == registry_path:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except Exception as exc:  # pragma: no cover - unreadable artifact
            lint.fail(path, f"unable to read artifact: {exc}")
            continue
        rel = lint.rel(path)
        for token in sorted(set(token_re.findall(text))):
            if token in operation_ids:
                continue
            seen.add((rel, token))
            if (rel, token) in ledger:
                continue
            lint.fail(
                path,
                f"names operation id {token} which operation-registry.json does "
                "not list; a runner cannot reach it, so either register the "
                "operation, name the registered one, or record the row in "
                "tools/data/exemptions/artifact-operation-id-reference-exemptions.json",
            )
    for key in sorted(ledger):
        row = ledger[key]
        if key[1] in operation_ids:
            lint.fail(
                OPERATION_ID_REFERENCE_LEDGER_PATH,
                f"{key[0]} {key[1]}: the case asserts a rejection the registry now contradicts, so its row MUST be removed",
            )
        elif key not in seen:
            lint.fail(
                OPERATION_ID_REFERENCE_LEDGER_PATH,
                f"{key[0]} {key[1]}: this artifact does not name the token any "
                "more, so its row MUST be removed",
            )
        else:
            target_path = ROOT / key[0]
            target_doc = load_json(lint, target_path) if target_path.is_file() else None
            if target_doc is None or not _fixture_contains_named_case_with_token(
                target_doc, row["case"], key[1]
            ):
                lint.fail(
                    OPERATION_ID_REFERENCE_LEDGER_PATH,
                    f"{key[0]} {key[1]}: case {row['case']!r} does not exist or does not carry the exempted token in {key[0]}",
                )


# --- Consolidated from cursor_wait_bindings.py ---
"""Validate the closed operation/binding wait carrier catalog."""

from .core import ARTIFACTS, Lint, load_contract_json as load_json, load_yaml


def catalog_errors(registry: dict, openapi: dict) -> list[str]:
    errors = []
    operations = {row["operation"]: row for row in registry.get("operations", [])}
    seen = set()
    catalog = registry.get("wait_for_bindings")
    if not isinstance(catalog, list):
        return ["wait_for_bindings must be an array"]
    http_waits = set()
    cursor_ref = {"$ref": "#/components/schemas/Cursor"}
    canonical_cursor = {"$ref": "../schemas/common-ids.schema.json#/$defs/cursor"}
    if openapi.get("components", {}).get("schemas", {}).get("Cursor") != canonical_cursor:
        errors.append("OpenAPI Cursor must use the shared opaque cursor definition")
    for row in catalog:
        if not isinstance(row, dict) or set(row) != {"operation", "binding_kind", "carrier", "field"}:
            errors.append("wait carrier must use the closed four-field shape")
            continue
        if not all(isinstance(value, str) and value for value in row.values()):
            errors.append("wait carrier fields must be non-empty strings")
            continue
        identity = (row["operation"], row["binding_kind"])
        if identity in seen:
            errors.append(f"duplicate wait carrier: {identity}")
        seen.add(identity)
        if identity[0] not in operations:
            errors.append(f"unknown wait operation: {identity[0]}")
            continue
        expected = {"http_json": ("header", "X-Arkret-Wait-For"), "websocket": ("channel_open_parameters", "wait_for")}.get(identity[1])
        if expected != (row["carrier"], row["field"]):
            errors.append(f"unregistered wait carrier shape: {identity}")
        if identity[1] == "http_json":
            http_waits.add(identity[0])
    for path, item in openapi.get("paths", {}).items():
        for method, operation in item.items():
            if method.upper() not in {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"}:
                continue
            operation_id = operation.get("operationId", "")
            parameters = operation.get("parameters", [])
            waits = [p for p in parameters if p.get("name", "").lower() == "x-arkret-wait-for"]
            if bool(waits) != (operation_id in http_waits) or len(waits) > 1:
                errors.append(f"OpenAPI wait carrier differs from catalog: {method} {path}")
            for parameter in waits:
                if parameter.get("in") != "header" or parameter.get("schema") != cursor_ref:
                    errors.append(f"wait header must carry exactly one opaque cursor: {method} {path}")
    return errors


def check_cursor_wait_bindings(lint: Lint) -> None:
    path = ARTIFACTS / "registry" / "contract-registry.json"
    registry = load_json(lint, path)
    openapi = load_yaml(lint, ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml")
    if isinstance(registry, dict) and isinstance(openapi, dict):
        for error in catalog_errors(registry.get("operation_registry", {}), openapi):
            lint.fail(path, error)


# --- Consolidated from http_signature.py ---
"""Closure between the canonical HTTP Message Signature contract and its projections.

``contract-registry.json`` carries ``http_signature_contract_registry``: the single
owner of every RFC 9421 covered set, trigger condition and freshness numeral in the
spec. Every projection must match the scenario that owns it.

This module makes each copy a checked projection:

* a prose page states a covered set only inside an explicitly delimited block that
  names the scenario it projects, and the tokens inside that block must be exactly the
  scenario's applicable components -- no regex is asked to guess which words in a
  sentence were meant as components;
* a page that is not a declared binding may not enumerate a covered set at all;
* the window numerals appear in one block on one page, and the phrase that defines the
  window may not appear anywhere else;
* an operation binds a scenario by id and may not restate the array or the numbers.
"""


import json
import re
from pathlib import Path
from typing import Any

from .core import ARTIFACTS, SPEC_ROOT, Lint, load_contract_json as load_json, read_text

REGISTRY_KEY = "http_signature_contract_registry"
HTTP_SIGNATURE_CONTRACT_REGISTRY = ARTIFACTS / "registry" / "contract-registry.json"

COVERED_SET_BEGIN_RE = re.compile(
    r"<!--\s*BEGIN ak-http-signature-covered-set\s+(?P<scenario>\S+)\s*-->"
)
COVERED_SET_END = "<!-- END ak-http-signature-covered-set -->"
FRESHNESS_BEGIN_RE = re.compile(
    r"<!--\s*BEGIN ak-http-signature-freshness\s+(?P<profile>\S+)\s*-->"
)
FRESHNESS_END = "<!-- END ak-http-signature-freshness -->"

BACKTICKED_RE = re.compile(r"`([^`]+)`")
INTEGER_RE = re.compile(r"(?<![\w.])(\d+)(?![\w.])")

# A page that enumerates a covered set outside a declared block is the failure mode
# this gate exists for, so the detector is deliberately blunt: the two derived
# components that every scenario shares.
ENUMERATION_MARKERS = ("@target-uri", "@authority")

# The one phrase that states the window. Only the canonical block may carry it.
WINDOW_PHRASE_RE = re.compile(r"expires\s*-\s*created|expires-created")


def _blocks(text: str, begin_re: re.Pattern[str], end: str) -> list[tuple[str, str, int]]:
    """Return (name, body, line) for each delimited block, in document order."""
    found: list[tuple[str, str, int]] = []
    for match in begin_re.finditer(text):
        stop = text.find(end, match.end())
        if stop == -1:
            continue
        found.append(
            (
                match.group(1),
                text[match.end():stop],
                text[: match.start()].count("\n") + 1,
            )
        )
    return found


def _unterminated(text: str, begin_re: re.Pattern[str], end: str) -> list[str]:
    names = []
    for match in begin_re.finditer(text):
        if text.find(end, match.end()) == -1:
            names.append(match.group(1))
    return names


def _prose_pages() -> list[Path]:
    return sorted((SPEC_ROOT / "zh").rglob("*.md"))


def _rel(path: Path) -> str:
    return f"zh/{path.relative_to(SPEC_ROOT / 'zh').as_posix()}"


def _resolve_pointer(data: Any, pointer: str) -> Any:
    current = data
    for raw in pointer.split("/"):
        if raw == "":
            continue
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(current, list):
            if not token.isdigit() or int(token) >= len(current):
                return None
            current = current[int(token)]
        elif isinstance(current, dict):
            if token not in current:
                return None
            current = current[token]
        else:
            return None
    return current


_SCENARIO_KEYS = frozenset(
    {
        "scenario_id",
        "label",
        "applies_to",
        "extends",
        "additional_covered_components",
        "conditional_covered_components",
        "required_headers",
        "freshness_profile",
        "prose_bindings",
        "machine_projections",
        "freshness_projections",
        "operations",
        "vectors",
        "error_codes",
    }
)

# A profile that no scenario resolves, and that is deliberately so: DPoP is a separate
# standard with its own carrier, not an RFC 9421 signing scenario.
_STANDALONE_PROFILES = frozenset({"ak.dpop.freshness.v1"})


def http_selector_groups(security):
    """Project allowed credential selectors, keeping anonymous alternatives separate."""
    groups = set()
    for branch in security:
        if not branch:
            continue
        matches = {group for scheme, group in (
            ("DpopProof", "session"), ("SourceServiceId", "service"),
            ("ManagedDeviceMetadata", "managed_device"), ("PresignParam", "presign"),
        ) if scheme in branch}
        if len(matches) != 1:
            raise ValueError(f"ambiguous credential selector {sorted(branch)}")
        groups.update(matches)
    return groups


def verify_http_selectors(operations, transport, managed, contract):
    registered = {(name, tuple(row["security_schemes"])) for row in transport for name in row["operations"]}
    actual = set()
    members = {"service": set(), "managed_device": set(), "presign": set()}
    for op in operations:
        name = op["operation"]
        security = op["http_binding"]["security"]
        actual.update((name, tuple(sorted(branch))) for branch in security or [{}])
        for group in http_selector_groups(security):
            if group in members:
                members[group].add(name)
        if name == "ak.self.realm_actor.material.read.resolve.v1":
            if (http_selector_groups(security) != {"session", "service"}
                    or "active_series_id" in op["http_binding"].get("description", "")):
                raise ValueError("invalid private Realm material selector")
    if actual != registered:
        raise ValueError("authentication branch inventory disagrees with operation security")
    scenarios = {r["scenario_id"]: set(r.get("operations", [])) for r in contract["scenarios"]}
    prefix = "ak.http_signature.scenario."
    expected = {prefix + key + ".v1" for key in (
        "service_to_service", "client_session_pop", "applet_managed_device", "push_gateway_delivery")}
    if set(scenarios) != expected or len(contract["scenarios"]) != len(expected):
        raise ValueError("unexpected HTTP signature scenario inventory")
    push = {n for n in members["service"] if n.startswith("ak.edge.push.")}
    if (scenarios[prefix + "push_gateway_delivery.v1"] != push
            or scenarios[prefix + "service_to_service.v1"] != members["service"] - push
            or scenarios[prefix + "client_session_pop.v1"]
            or any(row["freshness_profile"] != "ak.http_signature.freshness.v1" for row in contract["scenarios"])):
        raise ValueError("inconsistent service or client signature scenarios")
    if (members["managed_device"] != set(managed["operations"])
            or members["managed_device"] != scenarios[prefix + "applet_managed_device.v1"]
            or managed["signature_scenario_id"] != prefix + "applet_managed_device.v1"):
        raise ValueError("managed Device operation inventory mismatch")
    if members["presign"] != {"ak.self.blob.resource.get.v1", "ak.self.blob.resource.head.v1"}:
        raise ValueError("unexpected presign selector")


def check_http_selector_inventory(lint: Lint) -> None:
    from .core import TOOLS_ROOT
    try:
        transport = json.loads((TOOLS_ROOT / "data/registries/authentication-branches.json").read_text("utf-8"))
        managed = load_json(lint, ARTIFACTS / "registry/applet-managed-authority-registry.json")
        operations = load_json(lint, ARTIFACTS / "registry/operation-registry.json")
        catalog = load_json(lint, HTTP_SIGNATURE_CONTRACT_REGISTRY)
        verify_http_selectors(operations["operations"], transport["transport"],
                              managed["device_authentication"], catalog[REGISTRY_KEY])
    except (OSError, KeyError, TypeError, ValueError) as exc:
        lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"invalid credential selector inventory: {exc}")


def check_http_signature_contract_closure(lint: Lint) -> None:
    catalog = load_json(lint, HTTP_SIGNATURE_CONTRACT_REGISTRY)
    if not isinstance(catalog, dict):
        return
    registry = catalog.get(REGISTRY_KEY)
    if not isinstance(registry, dict):
        lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{REGISTRY_KEY} is missing")
        return

    vocabulary = {
        row.get("component")
        for row in registry.get("component_vocabulary", [])
        if isinstance(row, dict)
    }
    common = registry.get("common_contract", {})
    common_components = list(common.get("covered_components", []))
    for component in common_components:
        if component not in vocabulary:
            lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"common_contract covers unregistered component {component}")

    profiles = {
        row.get("freshness_profile"): row
        for row in registry.get("freshness_profiles", [])
        if isinstance(row, dict)
    }
    if None in profiles:
        lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, "every freshness profile needs a freshness_profile_id")
        del profiles[None]

    scenarios: dict[str, dict[str, Any]] = {}
    applicable: dict[str, set[str]] = {}
    for scenario in registry.get("scenarios", []):
        if not isinstance(scenario, dict):
            lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, "every scenario must be an object")
            continue
        scenario_id = scenario.get("scenario_id")
        if not isinstance(scenario_id, str):
            lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, "every scenario needs a scenario_id")
            continue
        if scenario_id in scenarios:
            lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"duplicate scenario_id {scenario_id}")
        scenarios[scenario_id] = scenario

        components = set(common_components)
        for component in scenario.get("additional_covered_components", []):
            if component not in vocabulary:
                lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{scenario_id} covers unregistered component {component}")
            components.add(component)
        for row in scenario.get("conditional_covered_components", []):
            if not isinstance(row, dict) or not row.get("condition"):
                lint.fail(
                    HTTP_SIGNATURE_CONTRACT_REGISTRY,
                    f"{scenario_id}: a conditional component must state the condition that makes it required",
                )
                continue
            component = row.get("component")
            if component not in vocabulary:
                lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{scenario_id} covers unregistered component {component}")
            components.add(component)
        applicable[scenario_id] = components

        profile_id = scenario.get("freshness_profile")
        if profile_id not in profiles:
            lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{scenario_id} names unregistered freshness profile {profile_id}")

        for key in scenario:
            if key not in _SCENARIO_KEYS:
                lint.fail(
                    HTTP_SIGNATURE_CONTRACT_REGISTRY,
                    f"{scenario_id} declares unregistered key {key!r}; a new deviation mechanism "
                    "is a protocol change, not a key nobody reads",
                )

        bindings = scenario.get("prose_bindings")
        if not isinstance(bindings, list) or not bindings:
            lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{scenario_id} must declare at least one prose binding")
            continue
        for binding in bindings:
            if not isinstance(binding, str) or not binding.startswith("zh/"):
                lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{scenario_id} prose binding must be a zh/ path: {binding!r}")
            elif not (SPEC_ROOT / binding).is_file():
                lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{scenario_id} prose binding does not exist: {binding}")

    if not scenarios:
        lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, "the registry declares no signing scenario")
        return

    named_profiles = {scenario.get("freshness_profile") for scenario in scenarios.values()}
    for profile_id in profiles:
        if profile_id in named_profiles or profile_id in _STANDALONE_PROFILES:
            continue
        lint.fail(
            HTTP_SIGNATURE_CONTRACT_REGISTRY,
            f"freshness profile {profile_id} is named by no scenario.",
        )

    _check_prose(lint, scenarios, applicable, profiles, registry)
    _check_machine_projections(lint, scenarios, applicable, profiles)
    _check_operations(lint, catalog, scenarios)
    _check_boundary_vectors(lint, catalog, scenarios, profiles)


def _check_prose(
    lint: Lint,
    scenarios: dict[str, dict[str, Any]],
    applicable: dict[str, set[str]],
    profiles: dict[str, dict[str, Any]],
    registry: dict[str, Any],
) -> None:
    normative_page = SPEC_ROOT / "zh" / "sync" / "service-http-binding.md"
    seen: dict[str, set[str]] = {scenario_id: set() for scenario_id in scenarios}
    freshness_seen: set[str] = set()
    vocabulary = _all_components(registry)

    for path in _prose_pages():
        text = read_text(path)
        rel = _rel(path)

        if "arkret-realm-actor-control" in text.lower():
            lint.fail(path, "unregistered Realm control authentication header")
        numerals = "零一二三四五六七八九十"
        pattern = r"([0-9]+|[" + numerals + r"]+)\s*个\s*(?:规范机器)?(?:HTTP\s*)?(签名)?场景"
        for match in re.finditer(pattern, text):
            if path != normative_page and not match[2]:
                continue
            value = match[1]
            count = int(value) if value.isdigit() else numerals.find(value)
            if count != len(scenarios):
                lint.fail(path, "HTTP signature scenario count disagrees with registry")

        for name in _unterminated(text, COVERED_SET_BEGIN_RE, COVERED_SET_END):
            lint.fail(path, f"covered-set block for {name} is never closed")
        for name in _unterminated(text, FRESHNESS_BEGIN_RE, FRESHNESS_END):
            lint.fail(path, f"freshness block for {name} is never closed")

        covered_blocks = _blocks(text, COVERED_SET_BEGIN_RE, COVERED_SET_END)
        for scenario_id, body, line in covered_blocks:
            if scenario_id not in scenarios:
                lint.fail(path, f"line {line}: covered-set block names unregistered scenario {scenario_id}")
                continue
            seen[scenario_id].add(rel)
            declared = {
                token
                for run in BACKTICKED_RE.findall(body)
                for token in re.split(r"[、,，/]\s*", run)
                if token in vocabulary
            }
            expected = applicable[scenario_id]
            missing = sorted(expected - declared)
            extra = sorted(declared - expected)
            if missing:
                lint.fail(
                    path,
                    f"line {line}: {scenario_id} block omits {', '.join(missing)}; "
                    "the canonical contract requires it",
                )
            if extra:
                lint.fail(
                    path,
                    f"line {line}: {scenario_id} block adds {', '.join(extra)}, which the canonical "
                    "contract does not require; register it there first",
                )
            if rel not in scenarios[scenario_id].get("prose_bindings", []):
                lint.fail(
                    path,
                    f"line {line}: carries a {scenario_id} block but is not a declared prose binding",
                )

        # An enumeration outside a block is the regression this gate exists for.
        stripped = text
        for match in reversed(list(COVERED_SET_BEGIN_RE.finditer(text))):
            stop = text.find(COVERED_SET_END, match.end())
            if stop != -1:
                stripped = stripped[: match.start()] + stripped[stop + len(COVERED_SET_END):]
        for number, raw in enumerate(stripped.splitlines(), 1):
            if all(marker in raw for marker in ENUMERATION_MARKERS):
                lint.fail(
                    path,
                    "enumerates an RFC 9421 covered set outside a declared covered-set block; "
                    "cite the scenario instead of restating the list",
                )
                break

        freshness_blocks = _blocks(text, FRESHNESS_BEGIN_RE, FRESHNESS_END)
        for profile_id, body, line in freshness_blocks:
            if path != normative_page:
                lint.fail(
                    path,
                    f"line {line}: the freshness window is stated only in "
                    "zh/sync/service-http-binding.md",
                )
                continue
            profile = profiles.get(profile_id)
            if profile is None:
                lint.fail(path, f"line {line}: unregistered freshness profile {profile_id}")
                continue
            freshness_seen.add(profile_id)
            numerals = {int(value) for value in INTEGER_RE.findall(body)}
            for key, value in profile.items():
                if key.endswith("_seconds") and isinstance(value, int) and value not in numerals:
                    lint.fail(
                        path,
                        f"line {line}: {profile_id} block does not state {key}={value}",
                    )

        # Only the canonical block may define the window.
        window_body = "".join(body for _, body, _ in freshness_blocks)
        if len(WINDOW_PHRASE_RE.findall(text)) != len(WINDOW_PHRASE_RE.findall(window_body)):
            lint.fail(
                path,
                "states the signature window outside the canonical freshness block; "
                "cite zh/sync/service-http-binding.md section 8.3 instead",
            )

    for scenario_id, pages in seen.items():
        declared = set(scenarios[scenario_id].get("prose_bindings", []))
        for missing in sorted(declared - pages):
            lint.fail(
                SPEC_ROOT / missing,
                f"declared as a prose binding for {scenario_id} but carries no covered-set block",
            )

    for profile_id in sorted(set(profiles) - freshness_seen):
        lint.fail(
            SPEC_ROOT / "zh" / "sync" / "service-http-binding.md",
            f"freshness profile {profile_id} has no block in the prose",
        )


def _all_components(registry: dict[str, Any]) -> set[str]:
    return {
        row.get("component")
        for row in registry.get("component_vocabulary", [])
        if isinstance(row, dict)
    }


def _check_machine_projections(
    lint: Lint,
    scenarios: dict[str, dict[str, Any]],
    applicable: dict[str, set[str]],
    profiles: dict[str, dict[str, Any]] | None = None,
) -> None:
    cache: dict[Path, Any] = {}
    for scenario_id, scenario in scenarios.items():
        for pointer in scenario.get("machine_projections", []):
            if not isinstance(pointer, str) or "#" not in pointer:
                lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{scenario_id}: bad projection pointer {pointer!r}")
                continue
            rel, fragment = pointer.split("#", 1)
            target = ARTIFACTS / rel
            if not target.is_file():
                lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{scenario_id}: projection target missing: {rel}")
                continue
            if target not in cache:
                cache[target] = load_json(lint, target)
            value = _resolve_pointer(cache[target], fragment)
            if value is None:
                lint.fail(target, f"{scenario_id}: projection pointer does not resolve: {fragment}")
                continue
            if not isinstance(value, list):
                lint.fail(target, f"{scenario_id}: projection {fragment} must be an array")
                continue
            declared = set(value)
            expected = applicable[scenario_id]
            # Applet transaction projections describe a same-domain POST, not
            # a cross-domain request or a MIMI provider exchange.
            if scenario_id == "ak.http_signature.scenario.service_to_service.v1" and (
                "/ak.profile.applet_service.v1/" in fragment
                or pointer == "fixtures/final-conformance-closure-fixture.json#/cases/0/required_components"
            ):
                expected = expected - {
                    "source-trust-domain", "destination-trust-domain", "provider-id", "mimi-room-uri", "@query",
                }
            if len(value) != len(declared):
                lint.fail(target, f"{scenario_id}: duplicate component in {fragment}")
            if declared != expected:
                missing = sorted(expected - declared)
                extra = sorted(declared - expected)
                lint.fail(
                    target,
                    f"{scenario_id}: projection {fragment} drifted from the canonical contract"
                    + (f"; missing {', '.join(missing)}" if missing else "")
                    + (f"; unexpected {', '.join(extra)}" if extra else ""),
                )

    _check_freshness_projections(lint, scenarios, profiles or {}, cache)


def _check_freshness_projections(
    lint: Lint,
    scenarios: dict[str, dict[str, Any]],
    profiles: dict[str, dict[str, Any]],
    cache: dict[Path, Any],
) -> None:
    """A machine copy of a window numeral is checked against the profile that owns it."""
    for scenario_id, scenario in scenarios.items():
        for row in scenario.get("freshness_projections", []):
            if not isinstance(row, dict) or "#" not in str(row.get("pointer", "")):
                lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{scenario_id}: bad freshness projection {row!r}")
                continue
            # A projection may name another registered profile: one fixture case
            # states both the RFC 9421 window and the separate DPoP one.
            profile_id = row.get("profile") or scenario.get("freshness_profile")
            if profile_id not in profiles:
                lint.fail(
                    HTTP_SIGNATURE_CONTRACT_REGISTRY,
                    f"{scenario_id}: freshness projection names unregistered profile {profile_id}",
                )
                continue
            profile = profiles[profile_id]
            key = row.get("profile_key")
            if key not in profile:
                lint.fail(
                    HTTP_SIGNATURE_CONTRACT_REGISTRY,
                    f"{scenario_id}: freshness projection names unknown profile key {key!r}",
                )
                continue
            rel, fragment = str(row["pointer"]).split("#", 1)
            target = ARTIFACTS / rel
            if not target.is_file():
                lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{scenario_id}: projection target missing: {rel}")
                continue
            if target not in cache:
                cache[target] = load_json(lint, target)
            value = _resolve_pointer(cache[target], fragment)
            if value != profile[key]:
                lint.fail(
                    target,
                    f"{scenario_id}: {fragment} is {value!r}, but {key} of "
                    f"{profile_id} is {profile[key]!r}",
                )


def _check_boundary_vectors(
    lint: Lint,
    catalog: dict[str, Any],
    scenarios: dict[str, dict[str, Any]],
    profiles: dict[str, dict[str, Any]],
) -> None:
    """Boundary evidence is bound to the operations that really resolve the profile.

    The contract excludes two per-operation lifetime tightenings. Testing a profile
    nobody calls would not have caught either of them, so a profile that declares a
    boundary vector also names the operations whose requests it decides, and this
    gate resolves operation -> scenario -> profile to check the claim.
    """
    resolved: dict[str, set[str]] = {}
    for operation in catalog.get("operation_registry", {}).get("operations", []):
        if not isinstance(operation, dict):
            continue
        for key in SIGNATURE_BRANCHES:
            signature = operation.get("auth_requirements", {}).get(key)
            if isinstance(signature, dict):
                scenario = scenarios.get(signature.get("signature_scenario_id"))
                if isinstance(scenario, dict):
                    resolved.setdefault(operation.get("operation"), set()).add(
                        scenario.get("freshness_profile")
                    )

    for profile_id, profile in profiles.items():
        binding = profile.get("boundary_vector")
        if binding is None:
            continue
        if not isinstance(binding, dict):
            lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{profile_id}: boundary_vector must be an object")
            continue
        pointer = str(binding.get("fixture_pointer", ""))
        if "#" not in pointer:
            lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{profile_id}: boundary_vector needs a fixture pointer")
        else:
            rel, fragment = pointer.split("#", 1)
            target = ARTIFACTS / rel
            case = _resolve_pointer(load_json(lint, target), fragment) if target.is_file() else None
            if not isinstance(case, dict):
                lint.fail(
                    HTTP_SIGNATURE_CONTRACT_REGISTRY,
                    f"{profile_id}: boundary_vector pointer does not resolve: {pointer}",
                )
            else:
                if case.get("vector") != binding.get("vector"):
                    lint.fail(
                        target,
                        f"{profile_id}: {fragment} carries vector {case.get('vector')!r}, "
                        f"but the profile claims {binding.get('vector')!r}",
                    )
                if case.get("freshness_profile") != profile_id:
                    lint.fail(
                        target,
                        f"{profile_id}: {fragment} states profile "
                        f"{case.get('freshness_profile')!r}",
                    )

        operations = binding.get("resolved_by_operations")
        if not isinstance(operations, list) or not operations:
            lint.fail(
                HTTP_SIGNATURE_CONTRACT_REGISTRY,
                f"{profile_id}: boundary_vector must name the operations it decides",
            )
            continue
        for operation_id in operations:
            if operation_id not in resolved:
                lint.fail(
                    HTTP_SIGNATURE_CONTRACT_REGISTRY,
                    f"{profile_id}: boundary_vector names {operation_id}, which binds no "
                    "signature scenario, so it resolves no window at all",
                )
            elif resolved[operation_id] != {profile_id}:
                lint.fail(
                    HTTP_SIGNATURE_CONTRACT_REGISTRY,
                    f"{profile_id}: boundary_vector claims {operation_id}, but that operation "
                    f"resolves {', '.join(sorted(resolved[operation_id]))}",
                )


SIGNATURE_BRANCHES = {
    "service_signature": ("SourceServiceId", "service_to_service"),
    "managed_device_signature": ("ManagedDeviceMetadata", "applet_managed_device"),
}


def _check_operations(
    lint: Lint,
    catalog: dict[str, Any],
    scenarios: dict[str, dict[str, Any]],
) -> None:
    operations = catalog.get("operation_registry", {}).get("operations", [])
    known = {
        operation.get("operation")
        for operation in operations
        if isinstance(operation, dict)
    }
    bound: set[tuple[str, str]] = set()
    for operation in operations:
        if not isinstance(operation, dict):
            continue
        operation_id = operation.get("operation")
        binding = operation.get("http_binding", {})
        security = binding.get("security", [])
        # The HTTP request, not a streaming response or an alternate transport
        # such as tus, determines each signature branch's digest requirement.
        required_body = binding.get("requestBody", {}).get("required") is True
        for index, branch in enumerate(security):
            needs_digest = required_body and "HttpMessageSignature" in branch
            if ("ContentDigest" in branch) != needs_digest:
                lint.fail(
                    HTTP_SIGNATURE_CONTRACT_REGISTRY,
                    f"{operation_id}: security[{index}] must "
                    f"{'require' if needs_digest else 'omit'} ContentDigest",
                )
        signed = [branch for branch in security if "HttpMessageSignature" in branch]
        for branch in signed:
            if sum(header in branch for header, _ in SIGNATURE_BRANCHES.values()) != 1:
                lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{operation_id}: ambiguous signature identity")
        for key, (header, name) in SIGNATURE_BRANCHES.items():
            signature = operation.get("auth_requirements", {}).get(key)
            if "http_binding" in operation:
                if any(header in branch for branch in signed) != isinstance(signature, dict):
                    lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{operation_id}: {key} security branch mismatch")
                if key == "service_signature" and operation_id.startswith("ak.edge.push."):
                    name = "push_gateway_delivery"
                expected = f"ak.http_signature.scenario.{name}.v1"
                if isinstance(signature, dict) and signature.get("signature_scenario_id") != expected:
                    lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{operation_id}: {key} requires {expected}")
            if not isinstance(signature, dict):
                continue
            scenario_id = signature.get("signature_scenario_id")
            if scenario_id not in scenarios:
                lint.fail(
                    HTTP_SIGNATURE_CONTRACT_REGISTRY,
                    f"{operation_id}: {key} names unregistered scenario {scenario_id!r}",
                )
                continue
            bound.add((operation_id, scenario_id))
            for forbidden in ("covered_components", "freshness"):
                if forbidden in signature:
                    lint.fail(
                        HTTP_SIGNATURE_CONTRACT_REGISTRY,
                        f"{operation_id}: {key} restates {forbidden}; the scenario owns it",
                    )
            if operation_id not in scenarios[scenario_id].get("operations", []):
                lint.fail(
                    HTTP_SIGNATURE_CONTRACT_REGISTRY,
                    f"{scenario_id} does not list {operation_id}, but that operation binds it",
                )

    for scenario_id, scenario in scenarios.items():
        for operation_id in scenario.get("operations", []):
            if operation_id not in known:
                lint.fail(HTTP_SIGNATURE_CONTRACT_REGISTRY, f"{scenario_id} names unknown operation {operation_id}")
            elif (operation_id, scenario_id) not in bound:
                lint.fail(
                    HTTP_SIGNATURE_CONTRACT_REGISTRY,
                    f"{scenario_id} names {operation_id}, but that operation does not bind the scenario",
                )


# --- Consolidated from event_submit_idempotency.py ---
"""Close Event-submit request replay identity across the registered endpoint unions."""


from typing import Any

from .core import ARTIFACTS, SPEC_ROOT, Lint, load_contract_json as load_json, read_text


CONTRACT = ARTIFACTS / "registry" / "contract-registry.json"
PROSE = SPEC_ROOT / "zh" / "sync" / "api-conventions.md"

OPERATIONS = {
    "ak.self.events.command.submit.v1",
    "ak.peer.events.command.submit.v1",
}


def _fail(lint: Lint, path: Any, message: str) -> None:
    lint.fail(path, f"event-submit idempotency: {message}")


def _find(rows: Any, key: str, value: str) -> dict[str, Any] | None:
    if not isinstance(rows, list):
        return None
    return next((row for row in rows if isinstance(row, dict) and row.get(key) == value), None)


def check_event_submit_idempotency(lint: Lint) -> None:
    contract = load_json(lint, CONTRACT)
    if not isinstance(contract, dict):
        return

    operations = contract.get("operation_registry", {}).get("operations")
    for operation_id in sorted(OPERATIONS):
        row = _find(operations, "operation", operation_id)
        if not isinstance(row, dict):
            _fail(lint, CONTRACT, f"{operation_id} row is missing")
            continue
        if (
            row.get("idempotency_mechanism") != "canonical_hash"
            or row.get("canonical_hash_input") != "full_body"
            or row.get("retry_safe") is not True
        ):
            _fail(lint, CONTRACT, f"{operation_id} must remain canonical_hash/full_body/retry_safe=true")
    prose = read_text(PROSE) if PROSE.is_file() else ""
    required_markers = (
        "均登记为 `canonical_hash / full_body / retry_safe=true`",
        "外层 request replay identity 是完整 `submit_request_body` canonical body 的 SHA-256",
        "普通 Event 分支即完整 `EventAdmissionSubmission`",
        "内层 `event_id` 只是不变 Event 内容身份",
        "`event_id_digest_mismatch` 且零副作用",
        "`witness_disagreement` reason",
        "至少 24 小时记录下限",
        "同 identity 异完整 body 的 `duplicate_conflict`",
        "具体 request／outcome shape 只由 operation registry 同行的 `request_schema_ref`／`response_schema_ref` 决定",
        "不存在顶层 `accepted[]`／`duplicate[]`",
        "`K_item` 与 `item_canonical_hash`",
        "仅重组未终结且仍有权的原项",
        "已确认项不得重投",
        "同一 24 小时保留窗口内",
        "返回原 branch outcome 或等价幂等结果",
    )
    for marker in required_markers:
        if marker not in prose:
            _fail(lint, PROSE, f"normative prose omits {marker!r}")
    forbidden_markers = (
        "虽登记为 `protocol_sequence`",
        "以 `event_id` 作为 request identity 的事件提交",
        "（`Idempotency-Key` / `event_id` /",
        "按 `accepted[] ∪ duplicate[]` 求差重组的 partial retry",
        "复用原 `Idempotency-Key`",
    )
    for marker in forbidden_markers:
        if marker in prose:
            _fail(lint, PROSE, f"normative prose retains obsolete claim {marker!r}")


# --- Consolidated from effect_ownership.py ---
"""Close the persistent Event effect-owner classification.

``state_writes[]`` proves a typed-result writer only after the row exists.  It
cannot distinguish a deliberate private service effect, a durable audit fact
with no current projection, and a specification gap.  Every active durable
Event (shared durable or actor-private) therefore carries one closed
``effect_ownership`` object in the
canonical contract registry; this gate checks the classification against the
writer rows, service contracts and live gap owner it cites.
"""


import re
from pathlib import Path
from typing import Any

from .core import ARTIFACTS, SPEC_ROOT, Lint, load_contract_json as load_json, resolve_artifact_schema_ref, resolve_json_pointer


EFFECT_OWNERSHIP_CONTRACT_REGISTRY = ARTIFACTS / "registry" / "contract-registry.json"
_EVENT_KIND_RE = re.compile(r"\bak\.[a-z0-9_]+(?:\.[a-z0-9_]+)*\b")
_OWNERSHIP_KEYS = {
    "typed_state_writer": frozenset({"kind"}),
    "private_service_effect": frozenset({"kind", "service_contract_id"}),
    "durable_fact_no_current_projection": frozenset({"kind", "defined_in"}),
    "authority_commit_effect": frozenset({"kind", "service_contract_id"}),
}
_SERVICE_BRANCH_FIELDS = frozenset(
    {"branch", "durable_effect", "unique_key", "prior_state_cas", "exact_retry", "rejection"}
)
_ACTOR_PRIVATE_EFFECT_KEYS = frozenset(
    {
        "state_family",
        "durable_effect",
        "storage_owner",
        "unique_key",
        "value_projection",
        "field_maintenance",
        "concurrency",
        "exact_retry",
        "rejection",
        "shared_realm_effect",
    }
)
_ACTOR_PRIVATE_OWNER_SOURCES = {
    "ak.account_data.set": "envelope.actor_id",
    "ak.agent.action_reject": "envelope.actor_id",
    "ak.agent.action_request": "payload.controller_account_id",
    "ak.agent.participation.set": "envelope.actor_id",
    "ak.device.push_route": "payload.account_id",
    "ak.read_cursor.advance": "envelope.actor_id",
}


def _service_branch_event_kinds(service: dict[str, Any]) -> set[str]:
    kinds: set[str] = set()
    for branch in service.get("branches") or []:
        if not isinstance(branch, dict):
            continue
        event_kind = branch.get("event_kind")
        if isinstance(event_kind, str):
            kinds.add(event_kind)
        elif isinstance(branch.get("branch"), str):
            kinds.update(_EVENT_KIND_RE.findall(branch["branch"]))
    return kinds


def _covering_service_branches(service: dict[str, Any], event_kind: str) -> list[dict[str, Any]]:
    return [
        branch
        for branch in service.get("branches") or []
        if isinstance(branch, dict)
        and (
            branch.get("event_kind") == event_kind
            or (
                isinstance(branch.get("branch"), str)
                and event_kind in _EVENT_KIND_RE.findall(branch["branch"])
            )
        )
    ]


def _nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _validate_actor_private_effect(
    lint: Lint,
    document: dict[str, Any],
    service: dict[str, Any],
    event_kind: str,
    branch: dict[str, Any],
) -> None:
    where = f"actor_private_contracts.event_writes[{event_kind!r}]"
    if service.get("wire_scope") != "actor_private_event":
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{service.get('contract_id')} must be scoped to actor_private_event")
    if set(branch) != {"event_kind", "effect_contract_ref"}:
        lint.fail(
            EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
            f"{service.get('contract_id')} structured branch for {event_kind} must have exactly event_kind and effect_contract_ref",
        )
    expected_ref = f"#/event_kind_registry/actor_private_contracts/event_writes/{event_kind}"
    if branch.get("effect_contract_ref") != expected_ref:
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{event_kind} effect_contract_ref must be {expected_ref!r}")

    event_registry = document.get("event_kind_registry")
    registry = event_registry.get("actor_private_contracts") if isinstance(event_registry, dict) else None
    writes = registry.get("event_writes") if isinstance(registry, dict) else None
    families = registry.get("state_families") if isinstance(registry, dict) else None
    merges = registry.get("merge_definitions") if isinstance(registry, dict) else None
    if not isinstance(writes, dict) or not isinstance(families, dict) or not isinstance(merges, dict):
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, "actor_private_contracts must declare event_writes, state_families and merge_definitions objects")
        return
    effect = writes.get(event_kind)
    if not isinstance(effect, dict):
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where} does not resolve to a structured effect contract")
        return
    expected_effect_keys = _ACTOR_PRIVATE_EFFECT_KEYS
    if set(effect) != expected_effect_keys:
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where} must have exactly {sorted(expected_effect_keys)}")

    family_id = effect.get("state_family")
    family = families.get(family_id) if isinstance(family_id, str) else None
    if not isinstance(family, dict):
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.state_family is not registered: {family_id!r}")

    owner = effect.get("storage_owner")
    if not isinstance(owner, dict) or set(owner) != {"kind", "account_id_source", "station_id_source"}:
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.storage_owner must be a closed owner object")
    else:
        expected_source = _ACTOR_PRIVATE_OWNER_SOURCES.get(event_kind)
        if (
            owner.get("kind") != "account_station_private_store"
            or owner.get("account_id_source") != expected_source
            or owner.get("station_id_source") != "selected_account_id.station_id"
        ):
            lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.storage_owner names the wrong private account owner")

    unique_key = effect.get("unique_key")
    components = unique_key.get("components") if isinstance(unique_key, dict) else None
    if (
        not isinstance(unique_key, dict)
        or set(unique_key) != {"components"}
        or not isinstance(components, list)
        or not components
        or not all(_nonempty_string(component) for component in components)
    ):
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.unique_key must be a closed non-empty components[] object")

    projection = effect.get("value_projection")
    members = projection.get("members") if isinstance(projection, dict) else None
    if (
        not isinstance(projection, dict)
        or set(projection) != {"kind", "schema_ref", "members"}
        or not _nonempty_string(projection.get("kind"))
        or not _nonempty_string(projection.get("schema_ref"))
        or not isinstance(members, list)
        or not members
    ):
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.value_projection must close kind, schema_ref and members[]")
    else:
        for index, member in enumerate(members):
            if (
                not isinstance(member, dict)
                or set(member) != {"target", "source"}
                or not _nonempty_string(member.get("target"))
                or not _nonempty_string(member.get("source"))
            ):
                lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.value_projection.members[{index}] must close target and source")
        schema_ref = projection["schema_ref"]
        schema_path = resolve_artifact_schema_ref(lint, EFFECT_OWNERSHIP_CONTRACT_REGISTRY, schema_ref)
        if schema_path is not None:
            fragment = "#" + schema_ref.split("#", 1)[1] if "#" in schema_ref else "#"
            try:
                resolved = resolve_json_pointer(load_json(lint, schema_path), fragment)
                if not isinstance(resolved, dict):
                    raise TypeError("target is not an object schema")
            except (KeyError, IndexError, TypeError, ValueError) as exc:
                lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.value_projection.schema_ref does not resolve: {exc}")

    maintenance = effect.get("field_maintenance")
    if not isinstance(maintenance, list) or not maintenance:
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.field_maintenance must be a non-empty array")
    else:
        for index, rule in enumerate(maintenance):
            if (
                not isinstance(rule, dict)
                or set(rule) != {"target", "source", "rule"}
                or not all(_nonempty_string(rule.get(member)) for member in ("target", "source", "rule"))
            ):
                lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.field_maintenance[{index}] must close target, source and rule")

    concurrency = effect.get("concurrency")
    if (
        not isinstance(concurrency, dict)
        or set(concurrency) != {"kind", "precondition", "accepted_write", "conflict"}
        or not all(_nonempty_string(concurrency.get(member)) for member in concurrency)
    ):
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.concurrency must close kind, precondition, accepted_write and conflict")
    else:
        merge_kind = concurrency["kind"]
        if merge_kind not in merges:
            lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.concurrency.kind is unknown: {merge_kind!r}")
        if isinstance(family, dict) and family.get("merge") != merge_kind:
            lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.concurrency.kind disagrees with its result family merge")

    retry = effect.get("exact_retry")
    if (
        not isinstance(retry, dict)
        or set(retry) != {"identity", "same_bytes", "different_bytes"}
        or not all(_nonempty_string(retry.get(member)) for member in retry)
    ):
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.exact_retry must close identity, same_bytes and different_bytes")

    rejection = effect.get("rejection")
    conditions = rejection.get("conditions") if isinstance(rejection, dict) else None
    if (
        not isinstance(rejection, dict)
        or set(rejection) != {"conditions", "side_effects"}
        or not isinstance(conditions, list)
        or not conditions
        or not all(_nonempty_string(condition) for condition in conditions)
        or rejection.get("side_effects") != "zero"
    ):
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.rejection must close non-empty conditions[] and side_effects=zero")
    if not _nonempty_string(effect.get("durable_effect")):
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.durable_effect must be non-empty")
    if effect.get("shared_realm_effect") != "none":
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.shared_realm_effect must be none")


def check_effect_ownership(lint: Lint) -> None:
    """Every active persistent Event has one non-contradictory effect owner."""

    document = load_json(lint, EFFECT_OWNERSHIP_CONTRACT_REGISTRY)
    if not isinstance(document, dict):
        return
    event_registry = document.get("event_kind_registry")
    rows = event_registry.get("event_kinds") if isinstance(event_registry, dict) else None
    if not isinstance(rows, list):
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, "event_kind_registry.event_kinds[] must be an array")
        return

    services = {
        row.get("contract_id"): row
        for row in document.get("service_contracts") or []
        if isinstance(row, dict) and isinstance(row.get("contract_id"), str)
    }
    service_events = {
        contract_id: _service_branch_event_kinds(service)
        for contract_id, service in services.items()
    }
    private_owners: dict[str, str] = {}
    active_persistent = 0

    for row in rows:
        if not isinstance(row, dict):
            continue
        event_kind = row.get("event_kind")
        ownership = row.get("effect_ownership")
        in_scope = row.get("status") == "active" and row.get("wire_scope") in {
            "durable_event",
            "actor_private_event",
        }
        if not in_scope:
            if ownership is not None:
                lint.fail(
                    EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
                    f"{event_kind}.effect_ownership is orphaned: only active persistent Event rows carry it",
                )
            continue
        active_persistent += 1
        where = f"{event_kind}.effect_ownership"
        if not isinstance(ownership, dict):
            lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where} must be a closed object")
            continue
        classification = ownership.get("kind")
        expected_keys = _OWNERSHIP_KEYS.get(classification)
        if expected_keys is None:
            lint.fail(
                EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
                f"{where}.kind must be one of {sorted(_OWNERSHIP_KEYS)}, not {classification!r}",
            )
            continue
        if set(ownership) != expected_keys:
            lint.fail(
                EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
                f"{where} for {classification} must have exactly {sorted(expected_keys)}",
            )

        writes = row.get("state_writes")
        has_writes = isinstance(writes, list) and bool(writes)
        reducer_input = row.get("reducer_input")
        if classification == "typed_state_writer":
            if row.get("wire_scope") != "durable_event" or not has_writes or reducer_input is not True:
                lint.fail(
                    EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
                    f"{where} says typed_state_writer but the row does not have non-empty state_writes[] with reducer_input=true",
                )
        elif classification == "private_service_effect":
            contract_id = ownership.get("service_contract_id")
            service = services.get(contract_id)
            if has_writes or reducer_input is not False:
                lint.fail(
                    EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
                    f"{where} says private_service_effect but the row writes Realm typed results or has reducer_input!=false",
                )
            if not isinstance(service, dict) or service.get("status") != "active":
                lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.service_contract_id is not an active service contract: {contract_id!r}")
            elif event_kind not in service_events.get(contract_id, set()):
                lint.fail(
                    EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
                    f"{where} cites {contract_id!r}, but no branch of that service contract covers {event_kind}",
                )
            else:
                covering = _covering_service_branches(service, event_kind)
                if len(covering) != 1:
                    lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where} must have exactly one covering branch in {contract_id!r}")
                for branch in covering:
                    if service.get("contract_kind") == "actor_private_effect_owner":
                        if row.get("wire_scope") != "actor_private_event":
                            lint.fail(
                                EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
                                f"{where} mixes a shared durable Event with an actor-private effect contract",
                            )
                        _validate_actor_private_effect(lint, document, service, event_kind, branch)
                    else:
                        missing = [
                            member
                            for member in sorted(_SERVICE_BRANCH_FIELDS)
                            if not isinstance(branch.get(member), str) or not branch[member].strip()
                        ]
                        if missing:
                            lint.fail(
                                EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
                                f"{where} is covered by an incomplete {contract_id!r} branch; missing {missing}",
                            )
            if isinstance(event_kind, str) and isinstance(contract_id, str):
                private_owners[event_kind] = contract_id
        elif classification == "durable_fact_no_current_projection":
            defined_in = ownership.get("defined_in")
            if has_writes:
                lint.fail(
                    EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
                    f"{where} says durable_fact_no_current_projection but the row declares state_writes[]",
                )
            if (
                not isinstance(defined_in, str)
                or not defined_in.startswith("zh/")
                or not (SPEC_ROOT / defined_in).is_file()
            ):
                lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.defined_in must resolve to normative zh prose")
        elif classification == "authority_commit_effect":
            contract_id = ownership.get("service_contract_id")
            service = services.get(contract_id)
            if has_writes or reducer_input is not True or row.get("wire_scope") != "durable_event":
                lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where} must be a durable reducer input with no Realm state_writes[]")
            if not isinstance(service, dict) or service.get("contract_kind") != "authority_commit_effect_owner":
                lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where}.service_contract_id is not an authority-commit effect owner")
            else:
                covering = _covering_service_branches(service, event_kind)
                if len(covering) != 1:
                    lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where} must have exactly one authority-commit branch")
                for branch in covering:
                    required = {
                        "event_kind", "storage_owner", "unique_key", "precondition",
                        "accepted_effect", "exact_retry", "rejection", "counter_owner",
                        "current_state_effect",
                    }
                    if set(branch) != required or not all(
                        _nonempty_string(branch.get(member)) for member in required
                    ):
                        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where} authority-commit branch is not structurally closed")
                    if branch.get("counter_owner") != "StreamCommit.governance_generation":
                        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where} names the wrong governance counter owner")
                    if branch.get("current_state_effect") != "none":
                        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{where} duplicates governance_generation into a Realm typed result")
            if isinstance(event_kind, str) and isinstance(contract_id, str):
                private_owners[event_kind] = contract_id

    if active_persistent == 0:
        lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, "result effect ownership inspected no active persistent Event row")

    # A service contract branch that names a concrete Event effect must be
    # selected by that Event row; otherwise the service-side owner is orphaned.
    for contract_id, event_kinds in service_events.items():
        for event_kind in sorted(event_kinds):
            event_row = next(
                (
                    row
                    for row in rows
                    if isinstance(row, dict)
                    and row.get("event_kind") == event_kind
                    and row.get("status") == "active"
                ),
                None,
            )
            service = services[contract_id]
            if event_row is None:
                lint.fail(
                    EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
                    f"service_contracts[{contract_id!r}] branch names an unknown or inactive Event kind {event_kind}",
                )
            elif (
                service.get("contract_kind") == "actor_private_effect_owner"
                and event_row.get("wire_scope") != "actor_private_event"
            ):
                lint.fail(
                    EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
                    f"service_contracts[{contract_id!r}] branch for {event_kind} mixes shared and actor-private scope",
                )
            if private_owners.get(event_kind) != contract_id:
                lint.fail(
                    EFFECT_OWNERSHIP_CONTRACT_REGISTRY,
                    f"service_contracts[{contract_id!r}] branch for {event_kind} is an orphan private effect owner",
                )

    private_registry = event_registry.get("actor_private_contracts") if isinstance(event_registry, dict) else None
    private_writes = private_registry.get("event_writes") if isinstance(private_registry, dict) else None
    actor_services = [
        service
        for service in services.values()
        if service.get("contract_kind") == "actor_private_effect_owner"
    ]
    if actor_services:
        referenced = set().union(*(_service_branch_event_kinds(service) for service in actor_services))
        if not isinstance(private_writes, dict):
            lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, "actor-private effect owner exists without actor_private_contracts.event_writes")
        else:
            for event_kind in sorted(set(private_writes) - referenced):
                lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"actor_private_contracts.event_writes[{event_kind!r}] is an orphan branch")
            for event_kind in sorted(referenced - set(private_writes)):
                lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"actor-private service branch {event_kind} has no structured event_writes contract")


def check_event_admission_paths(lint: Lint) -> None:
    """Join active Event declarations to producer, ingress and durable effect."""
    contract = load_json(lint, EFFECT_OWNERSHIP_CONTRACT_REGISTRY)
    registry = contract["event_kind_registry"]
    operations = {op["operation"]: op for op in contract["operation_registry"]["operations"]}
    actions = {kind for action in contract["capability_action_registry"]["actions"]
               for kind in action.get("target_event_kinds", [])}
    schemas = ARTIFACTS / "schemas"
    envelope = load_json(lint, schemas / "event-envelope.schema.json")
    dto = load_json(lint, schemas / "service-operation-dtos.schema.json")["$defs"]
    ingress = load_json(lint, schemas / "authority-commit-operations.schema.json")["$defs"]
    submitted = ingress["self_submit_request_body"]["oneOf"]
    identifiers = load_json(lint, schemas / "common-ids.schema.json")
    producers = {branch["properties"]["kind"]["const"]
                 for branch in identifiers["$defs"]["actor_id"]["oneOf"]}
    signed = {"actor_id", "producer_proof", "scope_ref", "payload"} <= set(envelope["required"])
    private = dto["ActorPrivateEventSubmitRequestBody"]
    private_kinds = set(private["properties"]["kind"]["enum"])
    replies = {kind for branch in dto["ActorPrivateEventSubmitResponseBody"]["oneOf"]
               for selector in [branch["properties"]["event_kind"]]
               for kind in selector.get("enum", [selector.get("const")])}
    scopes = {branch["properties"]["kind"]["const"]
              for branch in envelope["$defs"]["scope_ref"]["oneOf"]}
    payloads = {
        rule["if"]["properties"]["kind"]["const"]: rule["then"]["properties"]["payload"]["$ref"]
        for rule in envelope["allOf"]
        if "const" in rule.get("if", {}).get("properties", {}).get("kind", {})
        and "$ref" in rule.get("then", {}).get("properties", {}).get("payload", {})
    }
    private_writes = registry["actor_private_contracts"]["event_writes"]
    reserved = {row["event_kind"] for row in registry.get("reserved_event_kinds", [])}
    units = {row["unit_kind"]: row for row in contract["atomic_unit_registry"]["units"]}
    authority_classes = set(registry["admission_class_definitions"]) - {"deny", "conditional"}
    for row in registry["event_kinds"]:
        if row.get("status") != "active":
            continue
        kind = row["event_kind"]
        scope = "realm"
        producer = "account"
        operation = "ak.self.events.command.submit.v1"
        body = "schemas/authority-commit-operations.schema.json#/$defs/self_submit_request_body"
        modes = {row.get("admission", "capability_gated")}
        if "conditional" in modes:
            modes = {variant.get("admission") for variant in row.get("admission_variants", [])}
        if "service_attested" in modes:
            producer = "service"
        native = (modes & authority_classes) - {"capability_gated"}
        authorized = bool(native or ("capability_gated" in modes and kind in actions))
        carrier = (dto["EventAdmissionSubmission"]["properties"]["event"].get("$ref")
                   == "./event-envelope.schema.json" and any(
                       any(part.get("$ref") == "./service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission"
                           for part in branch.get("allOf", [])) for branch in submitted))
        if row.get("wire_scope") == "actor_private_event":
            operation = "ak.self.actor_private_events.command.submit.v1"
            body = "schemas/service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitRequestBody"
            authorized = kind in private_writes
            scope = None  # holder-private, outside Realm lifecycle
            carrier = (kind in private_kinds and kind in replies
                       and private.get("$ref") == "./event-envelope.schema.json")
        elif kind == "ak.audit.erasure_receipt":
            authorized = modes == {"service_attested"} and row.get("effect_ownership", {}).get("kind") == "durable_fact_no_current_projection"
        elif kind == "ak.mls.commit":
            carrier = any(b.get("$ref") == "#/$defs/client_mls_commit_submission" for b in submitted)
        elif kind == "ak.realm.create":
            scope = "realm_genesis" if kind == "ak.realm.create" else "realm"
            unit = units.get("ordinary_realm_bootstrap" if kind == "ak.realm.create"
                             else "direct_conversation_founding", {})
            carrier = (unit.get("self_submit_operation_id") == operation and
                       any(b.get("$ref") == "#" + unit.get("request_schema_ref", "").partition("#")[2]
                           for b in submitted))
        elif kind == "ak.device.reanchor":
            operation = "ak.self.security_transaction.command.create.v1"
            body = operations.get(operation, {}).get("request_schema_ref")
            carrier = bool(body and "pcr_recovery" in native)
        elif kind.startswith("ak.sidecar."):
            scope = "realm"
        elif kind.startswith("ak.realm.actor.") and kind != "ak.realm.actor.create":
            scope = "realm_control"
        op = operations.get(operation, {})
        if not (signed and producer in producers and kind not in reserved
                and kind in envelope["properties"]["kind"]["enum"]
                and payloads.get(kind) == "./" + row.get("payload_schema_ref", "").removeprefix("schemas/")
                and (scope is None or scope in scopes) and authorized and carrier
                and op.get("http", "").startswith("POST ") and op.get("request_schema_ref") == body
                and row.get("effect_ownership", {}).get("kind")):
            lint.fail(EFFECT_OWNERSHIP_CONTRACT_REGISTRY, f"{kind}: no complete active producer, scope, submission and effect path")


# --- Consolidated from signal_endpoint.py ---
"""Check the exact Signal endpoint contract and independently evaluate its KATs."""

import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from jsonschema import ValidationError

from .core import ARTIFACTS, load_contract_json as load_json
from tools.generators.lib.signal_endpoint import CONTEXT_ENCODING, CONTEXT_SCHEMA, FIELDS, sender_domain


def label_info(label, context, length):
    def vector(size):
        if size < 64:
            return bytes([size])
        if size < 16384:
            return (0x4000 | size).to_bytes(2, "big")
        return (0x80000000 | size).to_bytes(4, "big")
    label_bytes = ("MLS 1.0 " + label).encode("ascii")
    return length.to_bytes(2, "big") + vector(len(label_bytes)) + label_bytes + vector(len(context)) + context


def derive(secret, label, context, length):
    return HKDFExpand(algorithm=hashes.SHA256(), length=length,
                      info=label_info(label, context, length)).derive(secret)


def verify_fixture(fixture):
    kat = next(row for row in fixture["cases"] if row["case_id"] == "signal_exporter_key_sha256_aes128gcm")
    given, expected = kat["input"], kat["expected"]
    assert given["signal_root_label"] == "ak.signal.root.v1" and given["signal_label"] == "ak.signal.key.v1"
    assert given["aead_nk"] == 16
    secret = bytes.fromhex(given["exporter_secret_hex"])
    root = derive(derive(secret, "ak.signal.root.v1", b"", 32), "exported",
                  hashlib.sha256(given["realm_id_utf8"].encode()).digest(), 32)
    domain = sender_domain(given["verified_endpoint"])
    assert domain.decode() == given["verified_sender_domain_utf8"] and domain.hex() == given["verified_sender_domain_hex"]
    assert root.hex() == expected["signal_root_hex"]
    assert label_info("ak.signal.key.v1", domain, 16).hex() == expected["signal_expand_with_label_info_hex"]
    assert derive(root, "ak.signal.key.v1", domain, 16).hex() == expected["signal_key_hex"]
    peer = sender_domain(expected["peer_verified_endpoint"])
    assert peer.decode() == expected["peer_verified_sender_domain_utf8"]
    assert derive(root, "ak.signal.key.v1", peer, 16).hex() == expected["peer_signal_key_hex"]
    assert given["verified_endpoint"]["actor_id"] == expected["peer_verified_endpoint"]["actor_id"]
    assert domain != peer and expected["signal_key_hex"] != expected["peer_signal_key_hex"]
    contract = fixture["signal_endpoint_contract"]
    assert contract["context_schema_ref"] == CONTEXT_SCHEMA
    rows = {row["name"]: row for row in contract["domains"]}
    assert len(rows) == len(contract["domains"]) == 10
    assert set(rows) == {"human_phone", "human_laptop", "human_other_actor", "human_other_station",
                         "human_reauthorized", "human_new_leaf_key", "agent_old", "agent_new_key",
                         "agent_new_method", "agent_reauthorized"}
    for row in rows.values():
        context = sender_domain(row["verified_endpoint"])
        assert context.decode() == row["sender_domain_utf8"] and context.hex() == row["sender_domain_hex"]
        assert derive(root, "ak.signal.key.v1", context, 16).hex() == row["signal_key_hex"]
    assert len({row["signal_key_hex"] for row in rows.values()}) == len(rows)
    aead = contract["same_actor_equal_nonce_aead"]
    assert aead["first"] == "human_phone" and aead["second"] == "human_laptop"
    assert aead["nonce_hex"] == "00" * 12
    assert rows["human_phone"]["verified_endpoint"] == given["verified_endpoint"]
    assert rows["human_laptop"]["verified_endpoint"] == expected["peer_verified_endpoint"]
    plains, ciphertexts = [], []
    for prefix, name in (("first", aead["first"]), ("second", aead["second"])):
        key = bytes.fromhex(rows[name]["signal_key_hex"])
        plaintext = bytes.fromhex(aead[prefix + "_plaintext_hex"])
        aad = bytes.fromhex(aead[prefix + "_aad_hex"])
        ciphertext = bytes.fromhex(aead[prefix + "_ciphertext_hex"])
        assert AESGCM(key).encrypt(bytes(12), plaintext, aad) == ciphertext
        assert AESGCM(key).decrypt(bytes(12), ciphertext, aad) == plaintext
        plains.append(plaintext)
        ciphertexts.append(ciphertext[:-16])
    assert aead["first_aad_hex"] != aead["second_aad_hex"]
    assert bytes(a ^ b for a, b in zip(*plains)) != bytes(a ^ b for a, b in zip(*ciphertexts))
    assert aead["ciphertext_xor_equals_plaintext_xor"] is False


def check_signal_endpoint_contract(lint):
    path = ARTIFACTS / "fixtures/arkret-private-kdf-fixture.json"
    registry_path = ARTIFACTS / "registry/exporter-label-registry.json"
    try:
        registry = load_json(lint, registry_path)
        entry = next(row for row in registry["labels"] if row["label"] == "ak.signal.key.v1")
        assert entry["primitive"] == "ExpandWithLabel" and entry["parent_secret"] == "ak.signal.root.v1"
        assert entry["context_fields"] == FIELDS and entry["context_schema_ref"] == CONTEXT_SCHEMA
        assert entry["context_encoding"] == CONTEXT_ENCODING and entry["output_bytes"] == "AEAD.Nk"
        assert entry["empty_context_forbidden"] is True
        verify_fixture(load_json(lint, path))
    except (AssertionError, KeyError, ValueError, TypeError, StopIteration, ValidationError) as error:
        lint.fail(path, "Signal verified endpoint registry/KDF/AEAD contract drift: " + str(error))
