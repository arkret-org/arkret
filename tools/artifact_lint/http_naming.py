"""Close the lexical and binding namespaces of the canonical Arkret HTTP API.

Only registered Arkret operations and their OpenAPI HTTP bindings are traversed.
External URL values, raw standard documents and OpenAPI's own keyword namespace
are not Arkret route or parameter names. HTTP header names retain HTTP syntax and
case-insensitive identity instead of inheriting JSON member naming predicates.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .core import ARTIFACTS, ROOT, Lint, load_json, load_yaml


SURFACES = frozenset({"self", "gate", "root", "find", "peer", "open", "edge"})
KINDS = frozenset({"read", "stream", "resource", "command", "upload", "exchange"})
HTTP_METHODS = frozenset({"get", "head", "post", "put", "patch", "delete", "options", "trace"})
SNAKE = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*\Z")
KEBAB = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
HEADER_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
FORBIDDEN_QUERY_SET_PREFIXES = ("allow_", "deny_", "permitted_", "forbidden_", "blocked_", "banned_")
FORBIDDEN_QUERY_SET_SUFFIXES = ("_allow", "_deny", "_allowlist", "_denylist")
META_OPERATION = "ak.server.read.describe.v1"
META_PATH = "/_arkret/describe"
RULE = "NC-HTTP-001"
PASCAL = re.compile(r"[A-Z][A-Za-z0-9]*\Z")
COMPOUND_ID_CARRIERS = ("realm_actor_id", "account_id", "actor_id")
COMPONENT_NAMESPACES = frozenset({"schemas", "requestBodies", "parameters", "responses", "headers", "examples",
                                  "securitySchemes", "links", "callbacks", "pathItems", "mediaTypes"})
SCALAR_PARAMETER_REFS = {
    **{name: f"common-ids.schema.json#/$defs/{name}" for name in
       ("applet_id", "realm_id", "event_id")},
    **{name: "common-ids.schema.json#/$defs/did_core_id" for name in
       ("agent_id", "principal_id", "organization_id", "station_id", "service_id")},
    "snapshot_id": "common-ids.schema.json#/$defs/realm_snapshot_id",
    "transaction_id": "recovery-authority.schema.json#/$defs/transaction_id",
    "receipt_id": "erasure-receipt-operations.schema.json#/$defs/receipt_id",
    "strand_id": "strand.schema.json#/properties/id",
    "backup_id": "agent-operations.schema.json#/$defs/backup_id",
    "series_id": "agent-operations.schema.json#/$defs/backup_series_id",
    "recovery_session_id": "recovery-session.schema.json#/$defs/recovery_session_id",
}


def operation_id_errors(value: Any) -> list[str]:
    """Version, kind and each symbol segment are independent lexical checks."""
    if value == META_OPERATION:
        return []
    if not isinstance(value, str):
        return ["operation_id must be a string"]
    parts = value.split(".")
    if len(parts) < 6 or parts[0] != "ak" or parts[-1] != "v1":
        return ["operation_id must be ak.<surface>.<subject...>.<kind>.<action>.v1"]
    errors = []
    if parts[1] not in SURFACES:
        errors.append("operation_id has an unregistered trust surface")
    if any(not SNAKE.fullmatch(part) for part in parts[1:]):
        errors.append("every operation_id segment must be strict snake_case")
    if parts[-3] not in KINDS:
        errors.append("operation_id has an unregistered kind")
    if parts[-2] in {"post", "put", "patch"}:
        errors.append("operation action must describe an effect, not an HTTP method")
    return errors


def path_name_errors(value: Any) -> list[str]:
    """Validate the route template, never percent-decoded parameter values."""
    if value == META_PATH:
        return []
    if not isinstance(value, str) or not value.startswith("/_arkret/"):
        return ["canonical Arkret paths must be absolute under /_arkret/"]
    parts = value[len("/_arkret/"):].split("/")
    if len(parts) < 2 or parts[0] not in SURFACES:
        return ["path must name a registered trust surface and a resource"]
    errors = []
    for part in parts[1:]:
        if part.startswith("{") and part.endswith("}") and SNAKE.fullmatch(part[1:-1]):
            continue
        if ":" in part:
            errors.append(f"literal route segment must not contain ':' (use independent slash segments): {part!r}")
        elif not KEBAB.fullmatch(part):
            errors.append(f"literal route segment must be lowercase kebab-case: {part!r}")
        elif re.fullmatch(r"v[0-9]+", part):
            errors.append("protocol versions must not be encoded as route segments")
    return errors


def _pointer(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")


def _resolve(document: dict[str, Any], value: Any, where: str, errors: list[str], *, path_item: bool = False) -> Any:
    # OAS 3.2 sections 4.9/4.23 differ: Path Item $ref has real siblings;
    # Reference Object siblings cannot replace the referenced object's fields.
    seen = set()
    siblings = {}
    while isinstance(value, dict) and "$ref" in value:
        reference = value["$ref"]
        if not isinstance(reference, str) or not reference.startswith("#/") or reference in seen:
            errors.append(f"{where}: name-bearing OpenAPI object must resolve to a local, acyclic reference")
            return None
        seen.add(reference)
        if path_item:
            local = {key: child for key, child in value.items() if key != "$ref"}
            overlap = siblings.keys() & local.keys()
            if overlap:
                errors.append(f"{where}: Path Item $ref has undefined duplicate sibling fields: {sorted(overlap)}")
            siblings.update(local)
        target: Any = document
        try:
            for part in reference[2:].split("/"):
                target = target[part.replace("~1", "/").replace("~0", "~")]
        except (KeyError, TypeError, IndexError):
            errors.append(f"{where}: unresolved reference {reference!r}")
            return None
        value = target
    if path_item and isinstance(value, dict):
        overlap = siblings.keys() & value.keys()
        if overlap:
            errors.append(f"{where}: Path Item $ref has undefined duplicate sibling fields: {sorted(overlap)}")
        return {**value, **siblings}
    return value


def _header_errors(name: Any, where: str, errors: list[str]) -> None:
    if not isinstance(name, str) or not HEADER_TOKEN.fullmatch(name):
        errors.append(f"{where}: HTTP header name must use the ASCII HTTP token grammar")


def _schema_reference(document: dict[str, Any], schema: Any) -> str | None:
    """Resolve local schema aliases while retaining the canonical external owner."""
    seen = set()
    while isinstance(schema, dict) and isinstance(schema.get("$ref"), str):
        reference = schema["$ref"]
        if not reference.startswith("#/"):
            return reference
        if reference in seen:
            return None
        seen.add(reference)
        target: Any = document
        try:
            for part in reference[2:].split("/"):
                target = target[part.replace("~1", "/").replace("~0", "~")]
        except (KeyError, TypeError, IndexError):
            return None
        schema = target
    return None


def _scalar_parameter_identifier_errors(document: dict[str, Any], parameter: dict[str, Any], where: str, errors: list[str]) -> None:
    name = parameter.get("name")
    if parameter.get("in") not in {"path", "query"} or not isinstance(name, str) or name not in SCALAR_PARAMETER_REFS:
        return
    expected = SCALAR_PARAMETER_REFS[name]
    if _schema_reference(document, parameter.get("schema")) not in {
        "../schemas/" + expected, "https://arkret.org/v1/schemas/" + expected,
    }:
        errors.append(f"{where}: {name} must reuse its canonical scalar identifier schema {expected}")


def _openapi_local_names_and_metadata_errors(document: dict[str, Any]) -> list[str]:
    """Walk real OAS objects; instance examples and schema values are not metadata."""
    from .naming_contracts import openapi_schema_positions

    errors: list[str] = []
    components = document.get("components", {})
    if isinstance(components, dict):
        for group in COMPONENT_NAMESPACES:
            values = components.get(group, {})
            if isinstance(values, dict):
                for name in values:
                    if not _pascal_name(name):
                        errors.append(f"#/components/{group}/{name}: local component names must use folded-acronym PascalCase")

    def metadata(node: Any, where: str) -> None:
        if not isinstance(node, dict):
            return
        def fixed_members(value: Any, pointer: str, *, recursive: bool) -> None:
            if isinstance(value, dict):
                for member, child in value.items():
                    child_pointer = pointer + "/" + _pointer(str(member))
                    if not isinstance(member, str) or not SNAKE.fullmatch(member):
                        errors.append(f"{child_pointer}: fixed extension metadata keys must be strict snake_case")
                    if recursive:
                        fixed_members(child, child_pointer, recursive=True)
            elif recursive and isinstance(value, list):
                for index, child in enumerate(value):
                    fixed_members(child, pointer + "/" + str(index), recursive=True)
        for key, value in node.items():
            if isinstance(key, str) and key.startswith("x-arkret-"):
                if not KEBAB.fullmatch(key):
                    errors.append(f"{where}/{key}: Arkret OAS extension names must use lowercase kebab-case")
                if isinstance(value, dict):
                    # These declared extensions contain only fixed metadata.
                    # Ownership.values and external literals contain instances,
                    # so their nested value grammars are checked by their owner.
                    recursive = key in {"x-arkret-auth", "x-arkret-high-security-session-authentication-policy"}
                    fixed_members(value, where + "/" + key, recursive=recursive)

    singles = {"operation": {"requestBody": "request_body"}, "document": {"info": "metadata", "components": "components"},
               "media": {"itemEncoding": "encoding"}, "security_scheme": {"flows": "flows"}}
    maps = {"document": {"paths": "path_item", "webhooks": "path_item"},
            "operation": {"responses": "response", "callbacks": "callback"},
            "parameter": {"content": "media"}, "header": {"content": "media"},
            "request_body": {"content": "media"}, "response": {"content": "media", "headers": "header", "links": "metadata"},
            "media": {"encoding": "encoding"}, "encoding": {"headers": "header"},
            "path_item": {"additionalOperations": "operation"}}
    component_kinds = {"schemas": "metadata", "parameters": "parameter", "headers": "header", "requestBodies": "request_body",
                       "responses": "response", "callbacks": "callback", "pathItems": "path_item", "mediaTypes": "media",
                       "securitySchemes": "security_scheme", "examples": "metadata", "links": "metadata"}

    def walk(node: Any, where: str, kind: str) -> None:
        if not isinstance(node, dict):
            return
        metadata(node, where)
        if kind == "components":
            for group, destination in component_kinds.items():
                values = node.get(group, {})
                if isinstance(values, dict):
                    for name, value in values.items():
                        walk(value, where + "/" + group + "/" + _pointer(str(name)), destination)
            return
        if "$ref" in node and kind != "path_item":
            return
        for key, destination in singles.get(kind, {}).items():
            walk(node.get(key), where + "/" + key, destination)
        for key, destination in maps.get(kind, {}).items():
            values = node.get(key, {})
            if isinstance(values, dict):
                for name, value in values.items():
                    if not str(name).startswith("x-"):
                        walk(value, where + "/" + key + "/" + _pointer(str(name)), destination)
        if kind in {"document", "operation", "path_item"}:
            for index, value in enumerate(node.get("servers", [])):
                walk(value, f"{where}/servers/{index}", "metadata")
        if kind in {"operation", "path_item"}:
            for index, value in enumerate(node.get("parameters", [])):
                walk(value, f"{where}/parameters/{index}", "parameter")
        if kind == "path_item":
            for method in HTTP_METHODS:
                walk(node.get(method), where + "/" + method, "operation")
        if kind == "callback":
            for expression, value in node.items():
                if expression != "$ref" and not str(expression).startswith("x-"):
                    walk(value, where + "/" + _pointer(str(expression)), "path_item")
        if kind == "flows":
            for name in ("implicit", "password", "clientCredentials", "authorizationCode"):
                walk(node.get(name), where + "/" + name, "metadata")
        if kind == "media":
            for index, value in enumerate(node.get("prefixEncoding", [])):
                walk(value, f"{where}/prefixEncoding/{index}", "encoding")
    walk(document, "#", "document")
    try:
        for where, node in openapi_schema_positions(document):
            metadata(node, "#" + where)
    except (KeyError, TypeError, ValueError) as exc:
        errors.append(f"#: cannot traverse metadata at canonical OAS schema positions: {exc}")
    return errors


def _compound_parameter_identifier_errors(document: dict[str, Any], parameter: dict[str, Any], where: str, errors: list[str]) -> None:
    """A compound identity name must retain its complete decoded carrier schema."""
    name = parameter.get("name")
    if parameter.get("in") not in {"query", "path"} or not isinstance(name, str):
        return
    matched = next(((value, plural) for value in COMPOUND_ID_CARRIERS for plural in (False, True)
                    if name == value + ("s" if plural else "")
                    or name.endswith("_" + value + ("s" if plural else ""))), None)
    if matched is None:
        return
    carrier, repeated = matched
    from .naming_contracts import ALIAS_ANNOTATIONS

    def local_schema(schema: Any) -> Any:
        seen = set()
        while isinstance(schema, dict) and isinstance(schema.get("$ref"), str):
            reference = schema["$ref"]
            siblings = {
                key
                for key in (set(schema) - {"$ref"} - ALIAS_ANNOTATIONS)
                if not (isinstance(key, str) and key.startswith("x-arkret-"))
            }
            if siblings:
                errors.append(f"{where}: compound identity schema references must be transparent aliases; "
                              f"unsupported sibling keywords: {sorted(map(str, siblings))}")
                return None
            if not reference.startswith("#/"):
                return schema
            if reference in seen:
                errors.append(f"{where}: compound identity parameter schema reference must be acyclic")
                return None
            seen.add(reference)
            target: Any = document
            try:
                for part in reference[2:].split("/"):
                    target = target[part.replace("~1", "/").replace("~0", "~")]
            except (KeyError, TypeError, IndexError):
                errors.append(f"{where}: compound identity parameter schema reference must resolve")
                return None
            schema = target
        return schema

    if repeated:
        array = local_schema(parameter.get("schema"))
        if (parameter.get("in") != "query" or parameter.get("style") != "form"
                or parameter.get("explode") is not True or "content" in parameter
                or not isinstance(array, dict) or array.get("type") != "array"):
            errors.append(f"{where}: compound identity collection requires repeated form query values")
            return
        items = local_schema(array.get("items"))
        if (not isinstance(items, dict) or items.get("type") != "string"
                or items.get("contentMediaType") != "application/json" or "contentEncoding" in items):
            errors.append(f"{where}: each repeated compound identity value must declare its decoded application/json content schema")
            return
        schema = items.get("contentSchema")
    elif parameter.get("style") == "deepObject":
        if parameter.get("in") != "query" or parameter.get("explode") is not True or "content" in parameter or carrier == "actor_id":
            errors.append(f"{where}: deepObject identity requires an exploded flat closed carrier")
        schema = parameter.get("schema")
    else:
        content = parameter.get("content")
        if not isinstance(content, dict) or set(content) != {"application/json"} or "schema" in parameter:
            errors.append(f"{where}: compound identity parameter must declare application/json content with its decoded canonical schema")
            return
        media = content["application/json"]
        schema = media.get("schema") if isinstance(media, dict) else None
    schema = local_schema(schema)
    canonical_refs = {
        f"../schemas/common-ids.schema.json#/$defs/{carrier}",
        f"https://arkret.org/v1/schemas/common-ids.schema.json#/$defs/{carrier}",
    }
    if not isinstance(schema, dict) or schema.get("$ref") not in canonical_refs:
        errors.append(f"{where}: {name} must reuse the complete canonical {carrier} schema")


def _resolve_pointer(root_doc: Any, pointer: str) -> Any:
    if not pointer.startswith("#/"):
        return None
    target = root_doc
    try:
        for part in pointer[2:].split("/"):
            decoded = part.replace("~1", "/").replace("~0", "~")
            target = target[int(decoded)] if isinstance(target, list) else target[decoded]
    except (KeyError, TypeError, IndexError, ValueError):
        return None
    return target


def _resolve_parameter_schema(
    document: dict[str, Any],
    schema: Any,
    external_cache: dict[str, Any],
) -> dict[str, Any] | None:
    """Resolve local and canonical schema references for path parameter boundary checks."""
    current_doc: Any = document
    seen: set[tuple[int, str]] = set()
    while isinstance(schema, dict) and isinstance(schema.get("$ref"), str):
        reference = schema["$ref"]
        key = (id(current_doc), reference)
        if key in seen:
            return None
        seen.add(key)
        if reference.startswith("#/"):
            schema = _resolve_pointer(current_doc, reference)
            continue
        prefix = None
        for candidate in ("../schemas/", "https://arkret.org/v1/schemas/"):
            if reference.startswith(candidate):
                prefix = candidate
                break
        if prefix is None:
            return None
        rel = reference[len(prefix):]
        filename, _, fragment = rel.partition("#")
        if filename not in external_cache:
            schema_path = ARTIFACTS / "schemas" / filename
            try:
                external_cache[filename] = json.loads(schema_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                external_cache[filename] = None
        loaded = external_cache[filename]
        if loaded is None:
            return None
        current_doc = loaded
        schema = _resolve_pointer(current_doc, "#" + fragment) if fragment else current_doc
    return schema if isinstance(schema, dict) else None


def _schema_rejects_literal(
    document: dict[str, Any],
    schema: Any,
    literal: str,
    external_cache: dict[str, Any],
) -> bool:
    """Return True when the parameter schema provably excludes a literal path segment."""
    resolved = _resolve_parameter_schema(document, schema, external_cache)
    if not isinstance(resolved, dict):
        return False
    if "const" in resolved and resolved["const"] != literal:
        return True
    if isinstance(resolved.get("enum"), list) and literal not in resolved["enum"]:
        return True
    pattern = resolved.get("pattern")
    if isinstance(pattern, str):
        try:
            if re.search(pattern, literal) is None:
                return True
        except re.error:
            pass
    min_length = resolved.get("minLength")
    if isinstance(min_length, int) and len(literal) < min_length:
        return True
    max_length = resolved.get("maxLength")
    if isinstance(max_length, int) and len(literal) > max_length:
        return True
    all_of = resolved.get("allOf")
    if isinstance(all_of, list) and any(
        _schema_rejects_literal(document, branch, literal, external_cache) for branch in all_of
    ):
        return True
    for combinator in ("anyOf", "oneOf"):
        branches = resolved.get(combinator)
        if isinstance(branches, list) and branches and all(
            _schema_rejects_literal(document, branch, literal, external_cache) for branch in branches
        ):
            return True
    return False


def _is_placeholder(segment: str) -> bool:
    return segment.startswith("{") and segment.endswith("}") and len(segment) > 2


def _routes_are_disjoint(
    document: dict[str, Any],
    segments_a: list[str],
    schemas_a: dict[str, Any],
    segments_b: list[str],
    schemas_b: dict[str, Any],
    external_cache: dict[str, Any],
) -> bool:
    """Two same-method routes are disjoint if at least one position cannot match the same value."""
    if len(segments_a) != len(segments_b):
        return True
    for seg_a, seg_b in zip(segments_a, segments_b):
        param_a = _is_placeholder(seg_a)
        param_b = _is_placeholder(seg_b)
        if not param_a and not param_b:
            if seg_a != seg_b:
                return True
        elif not param_a and param_b:
            if _schema_rejects_literal(document, schemas_b.get(seg_b[1:-1]), seg_a, external_cache):
                return True
        elif param_a and not param_b:
            if _schema_rejects_literal(document, schemas_a.get(seg_a[1:-1]), seg_b, external_cache):
                return True
    return False


def http_naming_errors(document: Any, operation_rows: Any) -> list[str]:
    """Check every registry operation and all name-bearing HTTP binding objects."""
    if not isinstance(document, dict) or not isinstance(document.get("paths"), dict):
        return [f"{RULE}: OpenAPI paths must be an object"]
    if not isinstance(operation_rows, list):
        return [f"{RULE}: operation registry operations must be an array"]
    errors: list[str] = _openapi_local_names_and_metadata_errors(document)
    for name, schema in document.get("components", {}).get("schemas", {}).items():
        reference = schema.get("$ref") if isinstance(schema, dict) else None
        if isinstance(reference, str) and "/service-operation-dtos.schema.json#/$defs/" in reference:
            canonical_name = reference.rsplit("/", 1)[-1]
            if name != canonical_name:
                errors.append(f"#/components/schemas/{name}: a canonical public DTO mirror must retain its name {canonical_name!r}")
    registered: dict[str, dict[str, Any]] = {}
    registered_shapes: dict[tuple[str, str], str] = {}
    for index, row in enumerate(operation_rows):
        where = f"operation_registry/operations/{index}"
        if not isinstance(row, dict):
            errors.append(f"{where}: operation row must be an object")
            continue
        value = row.get("operation")
        errors.extend(f"{where}: {error}" for error in operation_id_errors(value))
        if not isinstance(value, str):
            continue
        if value in registered:
            errors.append(f"{where}: duplicate operation_id {value!r}")
        registered[value] = row
        http = row.get("http")
        if not isinstance(http, str) or " " not in http:
            errors.append(f"{where}: operation must declare one METHOD /absolute-path binding")
            continue
        method, path = http.split(" ", 1)
        if method.lower() not in HTTP_METHODS or method != method.upper():
            errors.append(f"{where}: HTTP method must use its canonical uppercase token")
        errors.extend(f"{where}: {error}" for error in path_name_errors(path))
        reg_shape = (method, re.sub(r"\{[^{}]+\}", "{}", path))
        existing_op = registered_shapes.setdefault(reg_shape, value)
        if existing_op != value:
            errors.append(f"{where}: duplicate per-method canonical path binding conflicts with {existing_op!r}")
        if value == META_OPERATION and http != "GET " + META_PATH:
            errors.append(f"{where}: root metadata operation must bind exactly to GET {META_PATH}")
        elif path == META_PATH and value != META_OPERATION:
            errors.append(f"{where}: root metadata path is reserved for {META_OPERATION}")

    covered = set()
    endpoint_ids = set()
    route_shapes: dict[tuple[str, str], str] = {}
    method_routes: dict[str, list[tuple[str, str, list[str], dict[str, Any]]]] = {}
    external_schema_cache: dict[str, Any] = {}
    for path, raw_item in document["paths"].items():
        if not isinstance(path, str):
            errors.append("#/paths: route template keys must be strings")
            continue
        where = "#/paths/" + _pointer(path)
        errors.extend(f"{where}: {error}" for error in path_name_errors(path))
        item = _resolve(document, raw_item, where, errors, path_item=True)
        if not isinstance(item, dict):
            errors.append(f"{where}: path item must be an object")
            continue
        placeholders = re.findall(r"\{([^{}]+)\}", path)
        if len(placeholders) != len(set(placeholders)):
            errors.append(f"{where}: each path parameter must occur once in a route template")
        for method, operation in item.items():
            if method not in HTTP_METHODS:
                if method == "additionalOperations" and operation:
                    errors.append(f"{where}: current-v1 bindings must use the registered HTTP method set, not additionalOperations")
                elif isinstance(operation, dict) and "operationId" in operation:
                    errors.append(f"{where}/{method}: unregistered or incorrectly cased HTTP method cannot hide an operation")
                continue
            if not isinstance(operation, dict):
                errors.append(f"{where}/{method}: operation must be an object")
                continue
            operation_where = where + "/" + method
            endpoint = operation.get("operationId")
            exact = endpoint if isinstance(endpoint, str) else None
            if not isinstance(endpoint, str) or operation_id_errors(exact):
                errors.append(f"{operation_where}: operationId must be the exact registered v1 operation ID")
            if isinstance(endpoint, str):
                if endpoint in endpoint_ids:
                    errors.append(f"{operation_where}: duplicate operationId {endpoint!r}")
                endpoint_ids.add(endpoint)
            row = registered.get(exact)
            if row is None:
                errors.append(f"{operation_where}: operationId does not name a registered exact v1 operation")
            elif row.get("http") != method.upper() + " " + path:
                errors.append(f"{operation_where}: operationId method/path differs from its registered operation")
            else:
                covered.add(exact)
            shape = (method, re.sub(r"\{[^{}]+\}", "{}", path))
            previous = route_shapes.setdefault(shape, path)
            if previous != path:
                errors.append(f"{operation_where}: path parameter spelling aliases the route {previous!r}")
            parameter_names: dict[tuple[str, str], str] = {}
            path_param_schemas: dict[str, Any] = {}
            for source, parameter_list in ((where, item.get("parameters", [])), (operation_where, operation.get("parameters", []))):
                if not isinstance(parameter_list, list):
                    errors.append(f"{source}/parameters: parameters must be an array")
                    continue
                local_names = set()
                for index, raw_parameter in enumerate(parameter_list):
                    parameter_where = f"{source}/parameters/{index}"
                    parameter = _resolve(document, raw_parameter, parameter_where, errors)
                    if not isinstance(parameter, dict):
                        errors.append(f"{parameter_where}: parameter must be an object")
                        continue
                    location, name = parameter.get("in"), parameter.get("name")
                    if location in {"path", "query"} and (not isinstance(name, str) or not SNAKE.fullmatch(name)):
                        errors.append(f"{parameter_where}: path/query names must be strict snake_case")
                    if location == "query" and isinstance(name, str) and (
                        name.startswith(FORBIDDEN_QUERY_SET_PREFIXES)
                        or name.endswith(FORBIDDEN_QUERY_SET_SUFFIXES)
                    ):
                        errors.append(f"{parameter_where}: query allow/deny collections must use allowed_/denied_ prefixes, including comma-separated wire collections")
                    if location == "header":
                        if isinstance(name, str) and name.lower() == "arkret-operation":
                            errors.append(f"{parameter_where}: retired Arkret-Operation request header")
                        _header_errors(name, parameter_where, errors)
                    _compound_parameter_identifier_errors(document, parameter, parameter_where, errors)
                    _scalar_parameter_identifier_errors(document, parameter, parameter_where, errors)
                    key = (str(location), str(name).lower() if location == "header" else str(name))
                    if key in local_names:
                        errors.append(f"{parameter_where}: duplicate parameter identity {key!r}")
                    local_names.add(key)
                    if key in parameter_names and location == "header" and parameter_names[key] != name:
                        errors.append(f"{parameter_where}: header override must retain its declared canonical spelling")
                    parameter_names[key] = name
                    if location == "path":
                        if parameter.get("required") is not True:
                            errors.append(f"{parameter_where}: path parameters must be required")
                        if isinstance(name, str):
                            path_param_schemas[name] = parameter.get("schema")
            declared_paths = {name for (location, name) in parameter_names if location == "path"}
            if declared_paths != set(placeholders):
                errors.append(f"{operation_where}: path parameter declarations must exactly match route placeholders")
            method_routes.setdefault(method, []).append((path, shape[1], path.split("/"), path_param_schemas))
            responses = operation.get("responses", {})
            if not isinstance(responses, dict):
                errors.append(f"{operation_where}: responses must be an object")
                continue
            for status, raw_response in responses.items():
                response_where = f"{operation_where}/responses/{status}"
                response = _resolve(document, raw_response, response_where, errors)
                if not isinstance(response, dict):
                    continue
                headers = response.get("headers", {})
                if not isinstance(headers, dict):
                    errors.append(f"{response_where}: response headers must be an object")
                    continue
                normalized = set()
                for name in headers:
                    _header_errors(name, response_where, errors)
                    if not isinstance(name, str):
                        continue
                    if name.lower() == "arkret-operation":
                        errors.append(f"{response_where}: retired Arkret-Operation response header")
                    if name.lower() in normalized:
                        errors.append(f"{response_where}: duplicate case-insensitive response header {name!r}")
                    normalized.add(name.lower())
    for method, entries in method_routes.items():
        for i in range(len(entries)):
            path_a, shape_a, segs_a, schemas_a = entries[i]
            for j in range(i + 1, len(entries)):
                path_b, shape_b, segs_b, schemas_b = entries[j]
                if shape_a == shape_b:
                    continue
                if not _routes_are_disjoint(document, segs_a, schemas_a, segs_b, schemas_b, external_schema_cache):
                    errors.append(
                        f"#/paths/{_pointer(path_b)}/{method}: route has ambiguous literal/parameter matching boundary with {path_a!r}"
                    )
    for operation_id in sorted(set(registered) - covered):
        errors.append(f"operation_registry: registered operation lacks its exact OpenAPI binding: {operation_id}")
    for key, raw_scheme in document.get("components", {}).get("securitySchemes", {}).items():
        where = "#/components/securitySchemes/" + _pointer(key)
        scheme = _resolve(document, raw_scheme, where, errors)
        if isinstance(scheme, dict) and scheme.get("in") == "header":
            _header_errors(scheme.get("name"), where, errors)
    return [f"{RULE} {error}" for error in errors]


def http_index_errors(text: str, operation_rows: list) -> list[str]:
    """The searchable prose index must preserve each canonical HTTP binding."""
    begin = "<!-- BEGIN GENERATED OPERATION FIELD TABLE -->"
    end = "<!-- END GENERATED OPERATION FIELD TABLE -->"
    if text.count(begin) != 1 or text.count(end) != 1 or text.index(begin) >= text.index(end):
        return [f"{RULE}: prose HTTP index must have one ordered generated-table boundary pair"]
    text = text.split(begin, 1)[1].split(end, 1)[0]
    observed = {}
    errors = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        cells = [cell.strip() for cell in re.split(r"(?<!\\)\|", line[1:-1])]
        if cells == ["Operation", "HTTP", "Required", "Optional", "Constraints"]:
            continue
        if len(cells) == 5 and all(re.fullmatch(r":?-+:?", cell) for cell in cells):
            continue
        if not line.startswith("|") or not line.endswith("|") or len(cells) != 5:
            errors.append(f"index line {number}: malformed operation table row")
            continue
        first = re.fullmatch(r"`([^`]+)`", cells[0])
        second = re.fullmatch(r"`([^`]+)`", cells[1])
        if not first or not second:
            errors.append(f"index line {number}: operation and binding must be exact code-span cells")
            continue
        operation_id, binding = first[1], second[1]
        if operation_id in observed:
            errors.append(f"{operation_id}: duplicate operation index row")
        observed[operation_id] = binding
    expected = {row["operation"]: row["http"] for row in operation_rows
                if isinstance(row, dict) and isinstance(row.get("operation"), str)
                and isinstance(row.get("http"), str)}
    for operation_id in sorted(expected.keys() | observed.keys()):
        if expected.get(operation_id) != observed.get(operation_id):
            errors.append(f"{operation_id}: prose HTTP index differs from its canonical binding")
    return [f"{RULE} {error}" for error in errors]


def route_contract_errors(rows):
    """Check native resource/collection semantics separately from explicit action paths."""
    pairs = {}
    for row in rows:
        name = row.get("operation", "")
        parts = name.split(".")
        method, _, path = row.get("http", "").partition(" ")
        if len(parts) < 5:
            yield f"{name}: operation has no kind and action"
            continue
        surface = parts[1]
        kind, action = parts[-3:-1]
        tail = path.rsplit("/", 1)[-1]
        if surface == "open" and kind not in ("resource", "read"):
            yield f"{name}: public surface cannot mutate state"
        if tail == "query":
            yield f"{name}: ambiguous query endpoint"
        if kind == "resource":
            if {"get": "GET", "head": "HEAD", "replace": "PUT", "delete": "DELETE"}.get(action) != method:
                yield f"{name}: resource action conflicts with method"
        elif method == "POST":
            collection = (kind in {"command", "exchange"} and
                          action in {"create", "issue", "provision", "send", "submit"} and
                          tail.endswith("s"))
            if not collection and tail != action.replace("_", "-"):
                yield f"{name}: explicit POST path must end in the registered action"
        if surface in {"self", "peer"}:
            key = tuple(parts[2:])
            relative = (method, path.removeprefix("/_arkret/" + surface + "/"))
            if key in pairs and pairs[key] != relative:
                yield f"{name}: self and peer methods and relative paths must agree"
            pairs[key] = relative


def operation_value_ownership_errors(operations: list[Any]) -> list[str]:
    errors: list[str] = []

    def walk(node: Any, op_id: str, pointer: str) -> None:
        if isinstance(node, dict):
            meta = node.get("x-arkret-value-ownership")
            if isinstance(meta, dict):
                extra = sorted(set(meta) - {"class", "authority"})
                if extra:
                    errors.append(
                        f"{RULE}: {op_id}{pointer}/x-arkret-value-ownership carries unprojected member(s) {extra}"
                    )
                authority = meta.get("authority")
                if isinstance(authority, str) and authority.startswith("arkret-service-api.openapi."):
                    errors.append(
                        f"{RULE}: {op_id}{pointer}/x-arkret-value-ownership cites derived OpenAPI output {authority!r}"
                    )
            for key, child in node.items():
                escaped = str(key).replace("~", "~0").replace("/", "~1")
                walk(child, op_id, f"{pointer}/{escaped}")
        elif isinstance(node, list):
            for idx, child in enumerate(node):
                walk(child, op_id, f"{pointer}/{idx}")

    for row in operations:
        if isinstance(row, dict) and isinstance(row.get("http_binding"), dict):
            walk(row["http_binding"], str(row.get("operation", "<unknown>")), "/http_binding")
    return errors


def check_http_naming(lint: Lint) -> None:
    api_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
    registry_path = ARTIFACTS / "registry" / "operation-registry.json"
    api = load_yaml(lint, api_path)
    registry = load_json(lint, registry_path)
    if not isinstance(registry, dict):
        return
    if isinstance(registry.get("operations"), list):
        for error in route_contract_errors(registry["operations"]):
            lint.fail(registry_path, f"{RULE}: {error}")
        for error in operation_value_ownership_errors(registry["operations"]):
            lint.fail(registry_path, error)
    for error in http_naming_errors(api, registry.get("operations")):
        lint.fail(api_path, error)
    index_path = ROOT / "spec/v1/zh/sync/service-http-binding.md"
    if isinstance(registry.get("operations"), list):
        try:
            index = index_path.read_text(encoding="utf-8")
        except OSError as exc:
            lint.fail(index_path, f"{RULE}: cannot read canonical binding index: {exc}")
        else:
            for error in http_index_errors(index, registry["operations"]):
                lint.fail(index_path, error)


def _pascal_name(value: Any) -> bool:
    return isinstance(value, str) and bool(PASCAL.fullmatch(value)) and not re.search(r"[A-Z]{2,}", value)
