"""Project the published HTTP binding from the canonical operation catalog."""

from __future__ import annotations

import copy
import re
from typing import Any

import yaml

try:
    from tools.generators.lib.naming_metadata import owned_projection
    from tools.pipeline.operation_http_contract import error_responses, idempotency_carrier
except ImportError:
    from tools.generators.lib.naming_metadata import owned_projection
    from tools.pipeline.operation_http_contract import error_responses, idempotency_carrier


DOCUMENT_NAME = "arkret-service-api.openapi.yaml"
POLICY_KEY = "x-arkret-high-security-session-authentication-policy"
METHODS = {"get", "head", "post", "put", "patch", "delete", "options", "trace"}


def decode_openapi(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            "$ref" if key == "openapi_reference" else key: decode_openapi(child)
            for key, child in value.items()
        }
    if isinstance(value, list):
        return [decode_openapi(child) for child in value]
    return value


def project(catalog: dict[str, Any], version: str, *, schema_documents=None,
            error_mapping=None, error_registry=None) -> str:
    registry = catalog["operation_registry"]
    source = decode_openapi(catalog["http_openapi"])
    if "operations" in source:
        raise ValueError("HTTP operations must be owned by their canonical operation rows")
    document = copy.deepcopy(source["document"])
    policy = registry["high_security_session_authentication_policy"]
    document[POLICY_KEY] = {
        "applies_to_operation_id_prefix": policy["applies_to_operation_id_prefix"],
        "protected_operation_default": policy["protected_operation_default"],
        "new_operations_fail_closed": True,
    }
    document["info"]["version"] = version
    path_items: dict[str, dict[str, Any]] = {}
    methods: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {}
    route_shapes: dict[tuple[str, str], str] = {}
    components = source["document"].get("components", {}).get("schemas", {})
    aliases = {value["$ref"]: name for name, value in components.items()
               if isinstance(value, dict) and set(value) == {"$ref"}}
    if error_mapping is not None:
        error_operations = {entry["operation_id"]: entry for entry in error_mapping["operations"]}
        codes = {entry["code"]: entry for entry in error_registry["codes"]}
        for reason in error_registry["reason_codes"]:
            if "response_status" in reason:
                codes[reason["code"]] = dict(reason, http_status=reason["response_status"])

    def bind_schema(value: Any, row: dict[str, Any]) -> Any:
        if isinstance(value, list):
            return [bind_schema(child, row) for child in value]
        if not isinstance(value, dict):
            return value
        result = {key: bind_schema(child, row) for key, child in value.items()
                  if key != "operation_schema"}
        if role := value.get("operation_schema"):
            if role not in {"request", "response"} or "schema" in value:
                raise ValueError(f"invalid body schema binding for {row['operation_id']}")
            reference = "../" + row[role + "_schema_ref"]
            component = aliases.get(reference)
            result["schema"] = {"$ref": "#/components/schemas/" + component if component else reference}
        return result

    for row in registry["operations"]:
        operation_id = row["operation_id"]
        if not operation_id.endswith(".v1"):
            raise ValueError(f"invalid versioned HTTP operation ID {operation_id}")
        method, _, path = row["http"].partition(" ")
        method = method.lower()
        if method not in METHODS or not path.startswith("/"):
            raise ValueError(f"invalid HTTP binding for {operation_id}")
        route_shape = (method, re.sub(r"\{[^{}]+\}", "{}", path))
        if route_shape in route_shapes:
            raise ValueError(
                f"ambiguous HTTP binding {method.upper()} {path} for "
                f"{route_shapes[route_shape]} and {operation_id}"
            )
        route_shapes[route_shape] = operation_id
        binding = bind_schema(decode_openapi(row["http_binding"]), row)
        shared = source["path_items"].get(path, {})
        if schema_documents is not None:
            carrier = idempotency_carrier(row, shared, schema_documents)
            if carrier is not None:
                binding["x-arkret-idempotency-carrier"] = carrier
        if error_mapping is not None:
            effective = dict(binding, parameters=shared.get("parameters", []) + binding.get("parameters", []))
            effective["responses"] = binding.setdefault("responses", {})
            error_responses(row, effective, document.get("security", []), error_mapping["http_projection"],
                            error_operations[operation_id], codes)
        methods[path, method] = (operation_id, binding)

    shared_items = copy.deepcopy(source["path_items"])
    for (path, method), (operation_id, operation) in sorted(methods.items()):
        if path not in path_items:
            path_items[path] = shared_items.pop(path, {})
            if not path_items[path].keys() <= {"parameters", "servers", "summary", "description"}:
                raise ValueError(f"unsupported shared OpenAPI path metadata for {path}")
        path_item = path_items[path]
        if "operationId" in operation:
            raise ValueError(f"operationId is derived from the registry for {operation_id}")
        path_item[method] = {"operationId": operation_id, **operation}
    if shared_items:
        raise ValueError(f"unregistered HTTP source entries: {sorted(shared_items)}")
    document["paths"] = path_items
    return yaml.safe_dump(owned_projection(document, DOCUMENT_NAME, ""), allow_unicode=True, sort_keys=False, width=110)
