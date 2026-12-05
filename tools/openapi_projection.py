"""Project the published HTTP binding from the canonical operation catalog."""

from __future__ import annotations

import copy
from typing import Any

import yaml

try:
    from .naming_metadata import owned_projection
except ImportError:
    from naming_metadata import owned_projection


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


def project(catalog: dict[str, Any], version: str) -> str:
    registry = catalog["operation_registry"]
    source = decode_openapi(catalog["http_openapi"])
    document = copy.deepcopy(source["document"])
    policy = registry["high_security_session_authentication_policy"]
    document[POLICY_KEY] = {
        "applies_to_operation_id_prefix": policy["applies_to_operation_id_prefix"],
        "protected_operation_default": policy["protected_operation_default"],
        "new_operations_fail_closed": True,
    }
    document["info"]["version"] = version
    path_items: dict[str, dict[str, Any]] = {}
    endpoint_versions: dict[tuple[str, str, str], list[str]] = {}
    for row in registry["operations"]:
        operation_id = row["operation_id"]
        endpoint, separator, revision = operation_id.rpartition(".v")
        if not separator or not revision.isdecimal() or revision.startswith("0"):
            raise ValueError(f"invalid versioned HTTP operation ID {operation_id}")
        method, _, path = row["http"].partition(" ")
        method = method.lower()
        if method not in METHODS or not path.startswith("/"):
            raise ValueError(f"invalid HTTP binding for {operation_id}")
        endpoint_versions.setdefault((path, method, endpoint), []).append(operation_id)

    methods = copy.deepcopy(source["operations"])
    shared_items = copy.deepcopy(source["path_items"])
    for (path, method, endpoint), versions in sorted(endpoint_versions.items()):
        if path not in path_items:
            path_items[path] = shared_items.pop(path, {})
            if not path_items[path].keys() <= {"parameters", "servers", "summary", "description"}:
                raise ValueError(f"unsupported shared OpenAPI path metadata for {path}")
        path_item = path_items[path]
        if method in path_item or endpoint not in methods:
            raise ValueError(f"missing or ambiguous HTTP method contract for {endpoint}")
        operation = methods.pop(endpoint)
        parameters = operation.setdefault("parameters", [])
        if "operationId" in operation or any(p.get("name") == "Arkret-Operation" for p in parameters):
            raise ValueError(f"derived selector must be omitted from the source for {endpoint}")
        parameters.insert(0, {
            "name": "Arkret-Operation",
            "in": "header",
            "required": True,
            "description": "Required exact versioned operation_id selector for every canonical Arkret HTTP request.",
            "schema": {"type": "string", **({"const": versions[0]} if len(versions) == 1 else {"enum": sorted(versions)})},
        })
        path_item[method] = {"operationId": endpoint, **operation}
    if methods or shared_items:
        raise ValueError(f"unregistered HTTP source entries: {sorted(methods)} {sorted(shared_items)}")
    document["paths"] = path_items
    return yaml.safe_dump(owned_projection(document, DOCUMENT_NAME, ""), allow_unicode=True, sort_keys=False, width=110)
