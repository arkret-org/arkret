"""Derive the public machine contract of an operation's HTTP binding."""

import json
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

try:
    from tools.checks.check_property_presence import resolve_reference
except ImportError:
    from tools.checks.check_property_presence import resolve_reference


@lru_cache
def schema_documents(directory: Path):
    return {path.name: json.loads(path.read_text(encoding="utf-8"))
            for path in directory.glob("*.json")}


def body_key_paths(documents, node, file_name, path="", seen=frozenset()):
    if not isinstance(node, dict):
        return set()
    marker = file_name, id(node)
    if marker in seen:
        return set()
    seen = seen | {marker}
    paths = set()
    if "$ref" in node:
        target, target_name = resolve_reference(documents, node["$ref"], file_name)
        if target is None:
            raise ValueError(f"unresolved idempotency body schema reference: {node['$ref']}")
        paths.update(body_key_paths(documents, target, target_name, path, seen))
    for keyword in ("allOf", "anyOf", "oneOf"):
        for branch in node.get(keyword, []):
            paths.update(body_key_paths(documents, branch, file_name, path, seen))
    for name, value in node.get("properties", {}).items():
        child = path + "/" + name.replace("~", "~0").replace("/", "~1")
        if name == "idempotency_key":
            paths.add(child)
        else:
            paths.update(body_key_paths(documents, value, file_name, child, seen))
    return paths


def idempotency_carrier(row, shared_item, documents):
    if row.get("idempotency_mechanism") != "idempotency_key":
        return None
    binding = row["http_binding"]
    headers = []
    for parameters in (shared_item.get("parameters", []), binding.get("parameters", [])):
        matches = [p["name"] for p in parameters
                   if p.get("in") == "header" and p.get("name", "").lower() == "idempotency-key"]
        if len(matches) > 1:
            raise ValueError(f"duplicate Idempotency-Key parameters for {row['operation_id']}")
        if matches:
            headers.extend(matches)
    paths = set()
    reference = row.get("request_schema_ref")
    if reference and "application/json" in binding.get("requestBody", {}).get("content", {}):
        node, file_name = resolve_reference(documents, reference.removeprefix("schemas/"), "")
        if node is None:
            raise ValueError(f"unresolved idempotency body schema for {row['operation_id']}: {reference}")
        paths = body_key_paths(documents, node, file_name)
    if paths or len(headers) != 1:
        raise ValueError(f"missing or ambiguous idempotency key carrier for {row['operation_id']}")
    return {"kind": "header", "header_name": headers[0]}


def error_responses(row, binding, default_security, projection, mapping, codes):
    """Project reachable top-level HTTP code statuses without altering typed bindings."""
    errors = set(projection["all_bindings"])
    errors.update(mapping["operation_specific"])
    security = {scheme for alternative in binding.get("security", default_security)
                for scheme in alternative}
    if security:
        errors.update(projection["protected_bindings"])
    if "SessionGrantAuth" in security:
        errors.update(projection["session_grant_bindings"])
    if row.get("body_class") == "non_streaming_json" and binding.get("requestBody"):
        errors.update(projection["json_request_body"])
    if binding.get("parameters") or binding.get("requestBody"):
        errors.update(projection.get("parameterized_bindings", []))
    if any(p.get("in") == "query" for p in binding.get("parameters", [])):
        errors.update(projection.get("query_parameters", ["query_invalid"]))
    if not row["http"].startswith(("GET ", "HEAD ")):
        errors.update(projection.get("mutating_bindings", []))

    issuance = row["operation_id"] in projection["issuance_operations"]
    if issuance:
        errors.update(projection["account_issuance"])
    context = "session_issuance_or_refresh" if issuance else "protected_resource"
    by_status = defaultdict(list)
    for name in sorted(errors):
        row_code = codes.get(name)
        if not row_code or row_code["status"] != "active" or (row_code.get("scope") == "service_call" and name not in mapping["operation_specific"]):
            continue
        status = row_code.get("http_status_by_context", {}).get(context, row_code["http_status"])
        if 400 <= status <= 599:
            problem = row_code.get("problem_code", name)
            by_status[str(status)].append(problem if problem == name else f"{problem} ({name})")

    head = row["http"].startswith("HEAD ")
    result = binding.setdefault("responses", {})
    for status, names in sorted(by_status.items()):
        if status not in result:
            response = {"description": "Possible registered errors include " + ", ".join(names) + "."}
            if not head:
                response["content"] = {"application/problem+json": {"schema": {"$ref": "#/components/schemas/Problem"}}}
            if status == "429":
                response["headers"] = {"Retry-After": {"required": True, "schema": {"type": "string"}}}
            result[status] = response
    if "503" in result and "$ref" not in result["503"]:
        result["503"].setdefault("headers", {})["Retry-After"] = {"$ref": "#/components/headers/RetryAfter"}
    if head and any("content" in response or "$ref" in response for response in result.values()):
        raise ValueError(f"HEAD must declare bodyless responses: {row['operation_id']}")
