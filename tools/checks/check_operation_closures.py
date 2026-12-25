#!/usr/bin/env python3
"""Validate operation and bundle closures from the current canonical catalog."""

from __future__ import annotations

import hashlib
import json
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
ARTIFACTS = ROOT / "spec/v1/artifacts"
REGISTRY = ARTIFACTS / "registry"
CONTRACT = REGISTRY / "contract-registry.json"
ERROR_MAPPING = REGISTRY / "operations-error-mapping.json"
ERROR_CODES = REGISTRY / "error-code-registry.json"


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def pointer(document: Any, fragment: str) -> Any:
    if fragment in {"", "#"}:
        return document
    if not fragment.startswith("#/"):
        raise ValueError(f"unsupported schema fragment: {fragment}")
    node = document
    for token in fragment[2:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        node = node[int(token)] if isinstance(node, list) else node[token]
    return node


@lru_cache(maxsize=None)
def _resolved(path: Path) -> Path:
    """Resolve shared schema paths once per immutable closure-check process."""
    return path.resolve()


@lru_cache(maxsize=None)
def schema_closure(schema_ref: str) -> dict[str, Any]:
    closure: dict[str, Any] = {}
    visiting: set[str] = set()

    def visit(file_path: Path, fragment: str) -> None:
        file_path = _resolved(file_path)
        key = f"{file_path.relative_to(_resolved(ARTIFACTS)).as_posix()}{fragment}"
        if key in closure or key in visiting:
            return
        visiting.add(key)
        node = schema_node(file_path, fragment)
        closure[key] = digest(node)
        for target_file, target_fragment in schema_refs(file_path, fragment):
            visit(Path(target_file), target_fragment)
        visiting.remove(key)

    file_ref, separator, fragment = schema_ref.partition("#")
    visit(ARTIFACTS / file_ref, f"#{fragment}" if separator else "")
    return dict(sorted(closure.items()))


@lru_cache(maxsize=None)
def schema_document(file_path: Path) -> Any:
    return load(file_path)


@lru_cache(maxsize=None)
def schema_node(file_path: Path, fragment: str) -> Any:
    return pointer(schema_document(_resolved(file_path)), fragment)


@lru_cache(maxsize=None)
def schema_refs(file_path: Path, fragment: str) -> tuple[tuple[str, str], ...]:
    refs_found: set[tuple[str, str]] = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            ref = value.get("$ref")
            if isinstance(ref, str) and not ref.startswith(("http://", "https://")):
                target, separator, target_fragment = ref.partition("#")
                target_file = file_path if not target else _resolved(file_path.parent / target)
                refs_found.add((str(_resolved(target_file)), f"#{target_fragment}" if separator else ""))
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(schema_node(_resolved(file_path), fragment))
    return tuple(sorted(refs_found))


def operation_closures(catalog: dict[str, Any]) -> list[dict[str, str]]:
    mapping = load(ERROR_MAPPING)
    error_registry = load(ERROR_CODES)
    error_rows = {
        row.get("code"): row
        for section in ("codes", "reason_codes")
        for row in error_registry.get(section, [])
        if isinstance(row, dict) and isinstance(row.get("code"), str)
    }
    mapping_rows = {
        row.get("operation"): row
        for row in mapping.get("operations", [])
        if isinstance(row, dict) and isinstance(row.get("operation"), str)
    }
    ids = [op["operation"] for op in catalog["operation_registry"]["operations"]]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate operation identity")
    if len(mapping_rows) != len(mapping["operations"]) or set(mapping_rows) != set(ids):
        raise ValueError("error mappings must cover each current operation exactly once")
    result: list[dict[str, str]] = []
    for operation in catalog["operation_registry"]["operations"]:
        operation_id = operation["operation"]
        schemas: dict[str, Any] = {}
        for key in ("request_schema_ref", "response_schema_ref", "error_schema_ref"):
            ref = operation.get(key)
            if isinstance(ref, str):
                schemas.update(schema_closure(ref))
        error_mapping = mapping_rows[operation_id]
        operation_specific = error_mapping.get("operation_specific", [])
        closure = {
            "operation": operation,
            "schema_recursive_closure": dict(sorted(schemas.items())),
            "error_mapping": error_mapping,
            "universal_error_rules": mapping.get("rules", {}).get("universal_codes"),
            "registered_operation_specific_errors": {
                code: error_rows[code] for code in sorted(operation_specific)
            },
        }
        result.append({"operation": operation_id, "sha256": digest(closure)})
    return sorted(result, key=lambda row: row["operation"])


def bundle_closures(catalog: dict[str, Any]) -> list[dict[str, str]]:
    rows = []
    for bundle in catalog["operation_registry"]["operation_bundles"]:
        identity = bundle["operation_bundle_id"]
        closure = {
            "operation_bundle_id": identity,
            "service_kind": bundle["service_kind"],
            "members": bundle["members"],
        }
        if "included_operation_bundle_ids" in bundle:
            closure["included_operation_bundle_ids"] = bundle["included_operation_bundle_ids"]
        rows.append({"operation_bundle_id": identity, "sha256": digest(closure)})
    return sorted(rows, key=lambda row: row["operation_bundle_id"])


def check_operation_closures_main() -> int:
    catalog = load(CONTRACT)
    try:
        operations = operation_closures(catalog)
        bundles = bundle_closures(catalog)
    except (ValueError, KeyError, OSError) as exc:
        print(f"Invalid operation closure: {exc}")
        return 1
    print(f"operation closures: verified {len(operations)} operations and {len(bundles)} bundles")
    return 0


# --- Consolidated from check_operation_completeness.py ---
#!/usr/bin/env python3
"""Check operation schema completeness in memory.

This report covers every operation in the canonical operation registry
(``registry/contract-registry.json`` -> ``operation_registry``) and records, per
operation, the machine-readable schema-contract completeness state derived from
three sources of truth:

  * the operation registry (declared ``request_schema_ref`` /
    ``response_schema_ref`` and ``success_shape_kind``),
  * the OpenAPI document (``openapi/arkret-service-api.openapi.yaml``) — which
    request/response component each operation actually binds, and
  * the operation field table in ``zh/sync/service-http-binding.md`` (the prose
    constraint that any declared registry ref must be mentioned there).

The report is a derived artifact: JSON Schema files and the registry remain the
canonical source. ``tools/artifact_pipeline.py generate`` regenerates it and
``tools/artifact_pipeline.py check`` verifies drift via ``check`` mode below;
because the generator iterates every operation in the registry, the drift check
also enforces registry/report operation-set equality.

``completeness_class`` taxonomy (one value per operation, first match wins):

  typed_schema          registry declares a request and/or response artifact
                        schema ref (the typed DTO contract is machine-readable).
  generic_binding       OpenAPI binds the governed generic OperationRequest /
                        OperationResponseBody envelope (profile-gated escape hatch).
  streaming_frame_schema  success_shape_kind is event_stream (NDJSON frame
                        stream; the frame schema lives in a dedicated frame
                        schema, not a single request/response DTO).
  binary_or_redirect    success_shape_kind is binary_stream / metadata_headers /
                        redirect (no JSON DTO body by design).
  service_describe      success_shape_kind is service_describe (response is the
                        shared ServiceDescribe contract; bound once, globally).
  no_request_body       read-only GET/HEAD with no request body whose response
                        OpenAPI component is NOT yet mirrored to an artifact
                        schema ref; the only open gap is response typing.
  schema_missing        OpenAPI declares a typed request and/or response
                        component but no artifact schema ref is wired in the
                        registry yet (the actionable backlog).
"""


import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

CHECK_OPERATION_COMPLETENESS_ROOT = Path(__file__).resolve().parents[2]
CHECK_OPERATION_COMPLETENESS_ARTIFACTS = CHECK_OPERATION_COMPLETENESS_ROOT / "spec" / "v1" / "artifacts"
CATALOG = CHECK_OPERATION_COMPLETENESS_ARTIFACTS / "registry" / "contract-registry.json"
OPENAPI = CHECK_OPERATION_COMPLETENESS_ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"

GENERIC_REQUEST_REF = "#/components/schemas/OperationRequest"
GENERIC_RESULT_REF = "#/components/schemas/OperationResponseBody"

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def check_operation_completeness_dump_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"




def normalize_artifact_ref(ref: str | None) -> str | None:
    if not isinstance(ref, str) or not ref:
        return None
    for prefix in ("../schemas/", "./schemas/"):
        if ref.startswith(prefix):
            return "schemas/" + ref[len(prefix):]
    return ref


def openapi_artifact_ref(schema: Any, components: dict[str, Any]) -> str | None:
    """Resolve the artifact schema ref an OpenAPI schema binds, mirroring
    lint_artifacts.openapi_artifact_schema_ref. Returns a ``schemas/...`` ref
    when the bound OpenAPI component is a thin ``$ref`` wrapper to an artifact
    schema, otherwise the raw ``#/components/...`` ref (an inline component)."""
    if not isinstance(schema, dict):
        return None
    ref = schema.get("$ref")
    if not isinstance(ref, str):
        return None
    if ref.startswith("#/components/schemas/"):
        component_name = ref.rsplit("/", 1)[-1]
        component_schema = components.get(component_name)
        if isinstance(component_schema, dict):
            component_ref = component_schema.get("$ref")
            if isinstance(component_ref, str):
                return normalize_artifact_ref(component_ref)
        return ref
    return normalize_artifact_ref(ref)


def request_schema(operation: dict[str, Any]) -> Any:
    content = operation.get("requestBody", {}).get("content", {})
    if not isinstance(content, dict):
        return None
    for media_type in ("application/json", "multipart/form-data", "application/octet-stream"):
        media = content.get(media_type)
        schema = media.get("schema") if isinstance(media, dict) else None
        if isinstance(schema, dict):
            return schema
    for media in content.values():
        schema = media.get("schema") if isinstance(media, dict) else None
        if isinstance(schema, dict):
            return schema
    return None


def collect_openapi_facts(openapi: dict[str, Any]) -> dict[str, dict[str, Any]]:
    components = openapi.get("components", {}).get("schemas", {})
    if not isinstance(components, dict):
        components = {}
    facts: dict[str, dict[str, Any]] = {}
    for path_item in openapi.get("paths", {}).values():
        if not isinstance(path_item, dict):
            continue
        for method in ("get", "post", "put", "patch", "delete", "head", "query"):
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            operation_id = operation.get("operationId")
            if not isinstance(operation_id, str) or not operation_id:
                continue
            req_schema = request_schema(operation)
            ok_response = (
                operation.get("responses", {})
                .get("200", {})
            )
            resp_schema = (
                ok_response.get("content", {})
                .get("application/json", {})
                .get("schema")
                if isinstance(ok_response, dict)
                else None
            )
            req_raw_ref = req_schema.get("$ref") if isinstance(req_schema, dict) else None
            resp_raw_ref = resp_schema.get("$ref") if isinstance(resp_schema, dict) else None
            has_request_body = bool(operation.get("requestBody"))
            response_media = []
            ok = operation.get("responses", {}).get("200", {})
            if isinstance(ok, dict):
                response_media = sorted((ok.get("content") or {}).keys())
            operation_facts = {
                "method": method,
                "request_component_ref": req_raw_ref,
                "response_component_ref": resp_raw_ref,
                "request_artifact_ref": openapi_artifact_ref(req_schema, components),
                "response_artifact_ref": openapi_artifact_ref(resp_schema, components),
                "generic_request": req_raw_ref == GENERIC_REQUEST_REF,
                "generic_response": resp_raw_ref == GENERIC_RESULT_REF,
                "has_request_body": has_request_body,
                "response_media": response_media,
            }
            facts[operation_id] = operation_facts
    return facts


def classify(
    operation_id: str,
    row: dict[str, Any],
    facts: dict[str, Any] | None,
) -> tuple[str, str]:
    """Return (completeness_class, reason)."""
    shape = row.get("success_shape_kind")
    req_ref = row.get("request_schema_ref")
    resp_ref = row.get("response_schema_ref")
    has_registry_ref = bool(req_ref) or bool(resp_ref)

    if has_registry_ref:
        sides = []
        if req_ref:
            sides.append("request")
        if resp_ref:
            sides.append("response")
        return (
            "typed_schema",
            f"registry declares artifact schema ref(s) for {', '.join(sides)}.",
        )

    if isinstance(row.get("generic_binding"), dict):
        return (
            "generic_binding",
            "OpenAPI binds the governed generic OperationRequest/OperationResponseBody envelope.",
        )

    if shape == "event_stream":
        return (
            "streaming_frame_schema",
            "NDJSON event/account frame stream; frame contract lives in a dedicated frame schema, not a single DTO.",
        )

    if shape in ("binary_stream", "metadata_headers", "redirect"):
        return (
            "binary_or_redirect",
            f"success_shape_kind={shape!r}; no JSON DTO body by design.",
        )

    if shape == "service_describe":
        return (
            "service_describe",
            "response is the shared ServiceDescribe contract (bound globally as schemas/service-describe.schema.json).",
        )

    # From here: no registry ref, not generic, not stream/binary/describe.
    if facts is None:
        return ("schema_missing", "operation absent from OpenAPI document; no binding facts available.")

    req_component = facts.get("request_component_ref")
    resp_component = facts.get("response_component_ref")
    has_typed_request = isinstance(req_component, str)
    has_typed_response = isinstance(resp_component, str)

    if not has_typed_request and not has_typed_response:
        if not facts.get("has_request_body"):
            return (
                "no_request_body",
                "read-only operation with no request body and no typed JSON response component in OpenAPI.",
            )
        return (
            "schema_missing",
            "operation has a request body but no typed request/response component is bound in OpenAPI.",
        )

    # OpenAPI declares a typed component on at least one side, but the registry
    # has no artifact schema ref. This is the actionable mirroring backlog.
    open_sides = []
    if has_typed_request:
        open_sides.append(f"request={req_component}")
    if has_typed_response:
        open_sides.append(f"response={resp_component}")
    return (
        "schema_missing",
        "OpenAPI binds inline component(s) (" + ", ".join(open_sides) + ") "
        "not yet mirrored to a canonical artifact schema ref in the registry.",
    )


def check_operation_completeness_build_report() -> dict[str, Any]:
    catalog = load_json(CATALOG)
    operation_registry = catalog.get("operation_registry") or {}
    operations = operation_registry.get("operations") or []

    surface_class_by_op: dict[str, str] = {}
    for group in operation_registry.get("surface_groups", []) or []:
        if not isinstance(group, dict):
            continue
        surface_class = group.get("surface_class")
        for op_id in group.get("operations", []) or []:
            if isinstance(op_id, str) and isinstance(surface_class, str):
                surface_class_by_op[op_id] = surface_class

    if yaml is None:
        raise SystemExit("PyYAML is required to read the OpenAPI document")
    openapi = yaml.safe_load(OPENAPI.read_text(encoding="utf-8"))
    facts = collect_openapi_facts(openapi if isinstance(openapi, dict) else {})

    rows: list[dict[str, Any]] = []
    for op in operations:
        if not isinstance(op, dict):
            continue
        operation_id = op.get("operation")
        if not isinstance(operation_id, str) or not operation_id:
            continue
        op_facts = facts.get(operation_id)
        completeness_class, reason = classify(operation_id, op, op_facts)

        openapi_component_refs: dict[str, str] = {}
        if op_facts:
            if isinstance(op_facts.get("request_component_ref"), str):
                openapi_component_refs["request"] = op_facts["request_component_ref"]
            if isinstance(op_facts.get("response_component_ref"), str):
                openapi_component_refs["response"] = op_facts["response_component_ref"]

        rows.append(
            {
                "operation": operation_id,
                "surface_class": surface_class_by_op.get(operation_id),
                "http": op.get("http"),
                "success_shape_kind": op.get("success_shape_kind"),
                "request_schema_ref": op.get("request_schema_ref"),
                "response_schema_ref": op.get("response_schema_ref"),
                "openapi_component_refs": openapi_component_refs,
                "completeness_class": completeness_class,
                "reason": reason,
            }
        )

    rows.sort(key=lambda r: r["operation"])

    class_counts: dict[str, int] = {}
    surface_class_counts: dict[str, dict[str, int]] = {}
    for r in rows:
        cc = r["completeness_class"]
        class_counts[cc] = class_counts.get(cc, 0) + 1
        surface_class = r["surface_class"] or "unknown"
        surface_class_counts.setdefault(surface_class, {})
        surface_class_counts[surface_class][cc] = (
            surface_class_counts[surface_class].get(cc, 0) + 1
        )

    return {

        "generated_from": [
            "registry/contract-registry.json",
            "openapi/arkret-service-api.openapi.yaml",
        ],
        "generated_by": "tools/checks/check_operation_completeness.py",
        "description": (
            "Per-operation machine-readable schema-contract completeness report "
            "covering every operation in the operation registry. JSON Schema "
            "files and the registry remain canonical; this report is a derived "
            "summary for SDK / conformance tooling and schema-coverage review."
        ),
        "completeness_class_definitions": {
            "typed_schema": "registry declares a request and/or response artifact schema ref.",
            "generic_binding": "OpenAPI binds the governed generic OperationRequest/OperationResponseBody envelope.",
            "streaming_frame_schema": "success_shape_kind=event_stream; frame contract in a dedicated frame schema.",
            "binary_or_redirect": "success_shape_kind=binary_stream/metadata_headers/redirect; no JSON DTO body by design.",
            "service_describe": "response is the shared ServiceDescribe contract.",
            "no_request_body": "read-only GET/HEAD with no request body and no typed JSON response component.",
            "schema_missing": "OpenAPI declares a typed request/response component not yet mirrored to an artifact schema ref.",
        },
        "summary": {
            "total_operations": len(rows),
            "by_completeness_class": dict(sorted(class_counts.items())),
            "by_surface_class_and_completeness_class": {
                surface_class: dict(sorted(counts.items()))
                for surface_class, counts in sorted(surface_class_counts.items())
            },
        },
        "operations": rows,
    }


def check_operation_completeness_check() -> int:
    report = check_operation_completeness_build_report()
    missing = [row["operation"] for row in report["operations"]
               if row["completeness_class"] == "schema_missing"]
    for operation in missing:
        print(f"operation lacks an artifact schema: {operation}", file=sys.stderr)
    if not missing:
        print(f"operation completeness: checked {len(report['operations'])} operations")
    return int(bool(missing))


# --- Consolidated from check_property_presence.py ---
#!/usr/bin/env python3
"""Check wire property presence and resolve SDK tristate dispositions.

Every schema property has a wire presence contract that a strongly typed SDK
must reproduce exactly. ``required``, ``nullable`` and ``default`` are three
independent axes, and their combination decides whether a receiver can tell
"absent", "explicit null" and "concrete value" apart:

  required              the property must be present; absent is a violation.
  required_nullable     the property must be present but may carry null;
                        absent and null are different wire facts.
  tristate              optional and nullable with no default, so absent,
                        explicit null and a value are three accepted wire
                        spellings. Their business semantics come from the
                        presence disposition below, not from JSON Schema alone.
  optional_defaulted    optional with a schema default; omission means the
                        default, so absent and the default value agree.
  optional              optional and never null; absent is the only extra
                        state.

The schema documents are canonical. Dispositions are validated in memory.

Usage:
  python tools/checks/check_property_presence.py
"""


import json
import re
import sys
from pathlib import Path
from typing import Any

CHECK_PROPERTY_PRESENCE_ROOT = Path(__file__).resolve().parents[2]
CHECK_PROPERTY_PRESENCE_ARTIFACTS = CHECK_PROPERTY_PRESENCE_ROOT / "spec" / "v1" / "artifacts"
CHECK_PROPERTY_PRESENCE_SCHEMA_DIR = CHECK_PROPERTY_PRESENCE_ARTIFACTS / "schemas"
CHECK_PROPERTY_PRESENCE_SCHEMA_REGISTRY = CHECK_PROPERTY_PRESENCE_ARTIFACTS / "registry" / "schema-registry.json"

CHECK_PROPERTY_PRESENCE_REFERENCE_RE = re.compile(
    r"^(?:https://arkret\.org/v1/schemas/|\./|\.\./schemas/)?([A-Za-z0-9._-]+\.json)(#.*)?$"
)
MAX_REFERENCE_DEPTH = 8


def check_property_presence_dump_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def load_documents() -> dict[str, Any]:
    return {
        path.name: json.loads(path.read_text(encoding="utf-8"))
        for path in sorted(CHECK_PROPERTY_PRESENCE_SCHEMA_DIR.glob("*.json"))
    }


def load_schema_ids() -> dict[tuple[str, str], list[str]]:
    """Map (document, fragment) to the logical schema IDs bound to it."""

    registry = json.loads(CHECK_PROPERTY_PRESENCE_SCHEMA_REGISTRY.read_text(encoding="utf-8"))
    bindings: dict[tuple[str, str], list[str]] = {}
    for row in registry.get("schemas", []):
        schema_id = row.get("schema")
        file_ref = row.get("file")
        if not isinstance(schema_id, str) or not isinstance(file_ref, str):
            continue
        document, separator, inline_fragment = file_ref.partition("#")
        fragment = row.get("fragment")
        if not isinstance(fragment, str):
            fragment = f"#{inline_fragment}" if separator else "#"
        key = (Path(document).name, fragment)
        bindings.setdefault(key, []).append(schema_id)
    return {key: sorted(value) for key, value in bindings.items()}


def resolve_pointer(document: Any, pointer: str) -> Any:
    node = document
    for part in pointer.lstrip("#/").split("/"):
        if not part:
            continue
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return None
    return node


def resolve_reference(
    documents: dict[str, Any], reference: str, current: str
) -> tuple[Any, str]:
    if reference.startswith("#"):
        return resolve_pointer(documents[current], reference), current
    match = CHECK_PROPERTY_PRESENCE_REFERENCE_RE.match(reference)
    if not match:
        return None, current
    target = match.group(1)
    if target not in documents:
        return None, current
    return resolve_pointer(documents[target], match.group(2) or "#"), target


def is_nullable(documents: dict[str, Any], node: Any, current: str, depth: int = 0) -> bool:
    """Evaluate whether JSON null satisfies the applicable schema assertions."""

    if node is True:
        return True
    if node is False or depth > MAX_REFERENCE_DEPTH or not isinstance(node, dict):
        return False
    declared = node.get("type")
    if declared is not None and declared != "null" and not (
        isinstance(declared, list) and "null" in declared
    ):
        return False
    if "const" in node and node["const"] is not None:
        return False
    if isinstance(node.get("enum"), list) and None not in node["enum"]:
        return False

    reference = node.get("$ref")
    if isinstance(reference, str):
        target, target_document = resolve_reference(documents, reference, current)
        if target is None or not is_nullable(
            documents, target, target_document, depth + 1
        ):
            return False

    if any(
        not is_nullable(documents, branch, current, depth + 1)
        for branch in node.get("allOf", []) or []
    ):
        return False
    any_of = node.get("anyOf", []) or []
    if any_of and not any(
        is_nullable(documents, branch, current, depth + 1) for branch in any_of
    ):
        return False
    one_of = node.get("oneOf", []) or []
    if one_of and sum(
        is_nullable(documents, branch, current, depth + 1) for branch in one_of
    ) != 1:
        return False
    if isinstance(node.get("not"), (dict, bool)) and is_nullable(
        documents, node["not"], current, depth + 1
    ):
        return False

    condition = node.get("if")
    if isinstance(condition, (dict, bool)):
        selected = "then" if is_nullable(documents, condition, current, depth + 1) else "else"
        branch = node.get(selected)
        if isinstance(branch, (dict, bool)) and not is_nullable(
            documents, branch, current, depth + 1
        ):
            return False
    return True


def required_axes(
    documents: dict[str, Any], node: Any, current: str, depth: int = 0
) -> tuple[set[str], set[str]]:
    """Return property names required always and only on some schema paths.

    ``if`` is intentionally not traversed as an assertion: in Draft 2020-12 it
    only selects ``then`` or ``else``. ``allOf`` applies every branch, while a
    name is unconditionally required by ``anyOf`` / ``oneOf`` only when every
    branch requires it.
    """

    if depth > MAX_REFERENCE_DEPTH or not isinstance(node, dict):
        return set(), set()
    always = {
        name for name in node.get("required", []) if isinstance(name, str)
    }
    conditional: set[str] = set()

    reference = node.get("$ref")
    if isinstance(reference, str):
        target, target_document = resolve_reference(documents, reference, current)
        target_always, target_conditional = required_axes(
            documents, target, target_document, depth + 1
        )
        always |= target_always
        conditional |= target_conditional

    for branch in node.get("allOf", []) or []:
        branch_always, branch_conditional = required_axes(
            documents, branch, current, depth + 1
        )
        always |= branch_always
        conditional |= branch_conditional

    for keyword in ("anyOf", "oneOf"):
        branch_axes = [
            required_axes(documents, branch, current, depth + 1)
            for branch in node.get(keyword, []) or []
        ]
        if branch_axes:
            shared = set.intersection(*(branch_always for branch_always, _ in branch_axes))
            possible = set.union(
                *(branch_always | branch_conditional for branch_always, branch_conditional in branch_axes)
            )
            always |= shared
            conditional |= possible - shared

    then_axes = required_axes(documents, node.get("then"), current, depth + 1)
    else_axes = required_axes(documents, node.get("else"), current, depth + 1)
    if then_axes != (set(), set()) or else_axes != (set(), set()):
        shared = then_axes[0] & else_axes[0]
        possible = then_axes[0] | then_axes[1] | else_axes[0] | else_axes[1]
        always |= shared
        conditional |= possible - shared

    return always, conditional - always


def presence_class(required: bool, nullable: bool, has_default: bool) -> str:
    if required and nullable:
        return "required_nullable"
    if required:
        return "required"
    if nullable and not has_default:
        return "tristate"
    if has_default:
        return "optional_defaulted"
    return "optional"


def collect_rows(documents: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []

    def walk(
        document_name: str,
        node: Any,
        pointer: str,
        shape: str,
        instance_path: str,
    ) -> None:
        if not isinstance(node, dict):
            return
        properties = node.get("properties")
        if isinstance(properties, dict):
            required, conditional = required_axes(documents, node, document_name)
            for name, child in properties.items():
                child_pointer = f"{pointer}/properties/{name}"
                nullable = is_nullable(documents, child, document_name)
                has_default = isinstance(child, dict) and "default" in child
                is_required = name in required
                rows.append(
                    {
                        "schema_file": document_name,
                        "pointer": child_pointer,
                        "shape": shape,
                        "instance_path": f"{instance_path}/{name}",
                        "conditionally_required": name in conditional,
                        "presence_class": presence_class(is_required, nullable, has_default),
                        "declared_presence_semantics": (
                            child.get("x-arkret-presence-semantics")
                            if isinstance(child, dict)
                            else None
                        ),
                    }
                )
                walk(
                    document_name,
                    child,
                    child_pointer,
                    shape,
                    f"{instance_path}/{name}",
                )
        for keyword in ("oneOf", "anyOf", "allOf", "prefixItems"):
            for index, branch in enumerate(node.get(keyword, []) or []):
                walk(
                    document_name,
                    branch,
                    f"{pointer}/{keyword}/{index}",
                    shape,
                    instance_path,
                )
        for keyword in ("if", "then", "else", "items", "contains", "not"):
            branch = node.get(keyword)
            if isinstance(branch, dict):
                nested_instance = (
                    f"{instance_path}/*" if keyword in {"items", "contains"} else instance_path
                )
                walk(
                    document_name,
                    branch,
                    f"{pointer}/{keyword}",
                    shape,
                    nested_instance,
                )
        for container in ("$defs", "patternProperties", "additionalProperties"):
            branch = node.get(container)
            if container == "additionalProperties":
                if isinstance(branch, dict):
                    walk(
                        document_name,
                        branch,
                        f"{pointer}/{container}",
                        shape,
                        f"{instance_path}/*",
                    )
                continue
            if isinstance(branch, dict):
                for name, child in branch.items():
                    child_pointer = f"{pointer}/{container}/{name}"
                    if container == "$defs":
                        walk(document_name, child, child_pointer, child_pointer, "")
                    else:
                        walk(
                            document_name,
                            child,
                            child_pointer,
                            shape,
                            f"{instance_path}/{{{name}}}",
                        )

    for document_name, document in documents.items():
        walk(document_name, document, "", "#", "")
    rows.sort(key=lambda row: (row["schema_file"], row["pointer"]))
    return rows


def build_manifest() -> dict[str, Any]:
    documents = load_documents()
    schema_ids = load_schema_ids()
    rows = collect_rows(documents)

    class_counts: dict[str, int] = {}
    for row in rows:
        class_counts[row["presence_class"]] = class_counts.get(row["presence_class"], 0) + 1

    tristate = [
        f"{row['schema_file']}{row['pointer']}"
        for row in rows
        if row["presence_class"] == "tristate"
    ]
    tristate_targets: dict[tuple[str, str, str], list[str]] = {}
    for row in rows:
        if row["presence_class"] != "tristate":
            continue
        key = (row["schema_file"], row["shape"], row["instance_path"])
        tristate_targets.setdefault(key, []).append(row["pointer"])
    tristate_audit_targets = []
    disposition_counts: dict[str, int] = {}
    for (schema_file, shape, instance_path), occurrences in sorted(
        tristate_targets.items()
    ):
        matching_rows = [
            row
            for row in rows
            if row["schema_file"] == schema_file
            and row["shape"] == shape
            and row["instance_path"] == instance_path
            and row["presence_class"] == "tristate"
        ]
        declared = {
            row["declared_presence_semantics"]
            for row in matching_rows
            if row["declared_presence_semantics"] is not None
        }
        unknown = declared - {"distinct"}
        if unknown:
            raise SystemExit(
                f"{schema_file} {shape} {instance_path} has unknown "
                f"x-arkret-presence-semantics values {sorted(unknown)}"
            )
        if "distinct" in declared:
            disposition = "distinct"
            rationale = (
                "The schema explicitly declares x-arkret-presence-semantics=distinct; "
                "the SDK must preserve Missing / Null / Value."
            )
        elif any(row["conditionally_required"] for row in matching_rows):
            disposition = "condition_guarded"
            rationale = (
                "A conditional branch requires this property. Draft 2020-12 validation "
                "rejects missing in that branch; explicit null remains the branch's empty value."
            )
        else:
            disposition = "absent_null_equivalent"
            rationale = (
                "encoding.md §2.1.1 applies the v1 default: absent and explicit null "
                "are the same empty value, and canonical producers omit the property."
            )
        disposition_counts[disposition] = disposition_counts.get(disposition, 0) + 1
        tristate_audit_targets.append(
            {
            "schema_file": schema_file,
            "shape": shape,
            "instance_path": instance_path,
            "occurrences": sorted(occurrences),
            "sdk_disposition": disposition,
            "rationale": rationale,
        }
        )

    by_document: dict[str, dict[str, Any]] = {}
    for row in rows:
        entry = by_document.setdefault(
            row["schema_file"], {"schema_ids": [], "properties": {}}
        )
        entry["properties"][row["pointer"]] = row["presence_class"]
        if row["conditionally_required"]:
            entry.setdefault("conditionally_required", []).append(row["pointer"])
    for (document_name, fragment), ids in sorted(schema_ids.items()):
        entry = by_document.get(document_name)
        if entry is None:
            continue
        for schema_id in ids:
            binding = schema_id if fragment == "#" else f"{schema_id} -> {fragment}"
            entry["schema_ids"].append(binding)

    return {

        "generated_by": "tools/checks/check_property_presence.py",
        "generated_from": ["spec/v1/artifacts/schemas/*.json", "spec/v1/artifacts/registry/schema-registry.json"],
        "description": (
            "Per-property wire presence contract derived from the schema documents. "
            "required, nullable and default are independent axes; presence_class is "
            "their normative combination. An SDK MUST reproduce the class exactly: a "
            "tristate property needs an explicit SDK disposition: the protocol-wide default "
            "normalizes absent/null, conditional requiredness is enforced by the Draft runtime, "
            "and only x-arkret-presence-semantics=distinct requires Missing / Null / Value. Repeated conditional "
            "schema occurrences are also grouped into semantic audit targets by shape and "
            "instance path so SDK audits do not count the same DTO field multiple times."
        ),
        "presence_class_definitions": {
            "required": "must be present and never null.",
            "required_nullable": "must be present and may be null; absent and null are different wire facts.",
            "tristate": "optional, nullable, no default; absent, explicit null and a value are three accepted wire spellings whose semantics require a disposition.",
            "optional_defaulted": "optional with a schema default; omission means the default.",
            "optional": "optional and never null.",
        },
        "summary": {
            "total_properties": len(rows),
            "total_schema_documents": len(documents),
            "by_presence_class": dict(sorted(class_counts.items())),
            "tristate_occurrences": len(tristate),
            "tristate_audit_targets": len(tristate_audit_targets),
            "tristate_sdk_dispositions": dict(sorted(disposition_counts.items())),
        },
        "sdk_disposition_definitions": {
            "distinct": "business semantics distinguish Missing / Null / Value; SDK must preserve all three.",
            "condition_guarded": "missing is invalid in an applicable conditional branch and is enforced before typed decoding.",
            "absent_null_equivalent": "v1 default normalization; SDK uses an optional value and canonical output omits None.",
        },
        "tristate_properties": tristate,
        "tristate_audit_targets": tristate_audit_targets,
        "documents": by_document,
    }


def check_property_presence_check() -> int:
    manifest = build_manifest()
    print(f"property presence: checked {manifest['summary']['total_properties']} properties")
    return 0


# --- Consolidated from check_schema_consumer_coverage.py ---
#!/usr/bin/env python3
"""Check logical-schema consumer and vector coverage in memory.

A schema that compiles is not a schema that is used. This report answers, for
every logical schema ID in the schema registry, which consumers actually bind
it:

  inbound          an operation declares it as request_schema_ref, or it is the
                   Event envelope / payload contract a Station admits.
  outbound         an operation declares it as response_schema_ref.
  startup_compile  it is a registry row, so ensure_all_schemas_compile() and
                   any equivalent startup gate compiles it.
  vectors          a conformance profile or vector group requires it, or a
                   fixture references the schema ID.
  schema_reference another schema document $refs it, so it is a structural
                   component rather than a standalone wire contract. A root
                   document's own local `$defs` references do not count.

Each consumer is recorded as ``exact`` when the reference targets the logical
schema itself and ``fragment`` when the reference targets a $defs fragment of
the same document. That distinction is deliberate: a catalog-style operations
document is legitimately consumed only through its fragments, while a schema
with no consumer at any level is a real gap and lands in ``uncovered``.

The report is derived; the registries and schema documents stay canonical.

Usage:
  python tools/checks/check_schema_consumer_coverage.py
"""


import json
import re
import sys
from pathlib import Path
from typing import Any

CHECK_SCHEMA_CONSUMER_COVERAGE_ROOT = Path(__file__).resolve().parents[2]
CHECK_SCHEMA_CONSUMER_COVERAGE_ARTIFACTS = CHECK_SCHEMA_CONSUMER_COVERAGE_ROOT / "spec" / "v1" / "artifacts"
CHECK_SCHEMA_CONSUMER_COVERAGE_SCHEMA_DIR = CHECK_SCHEMA_CONSUMER_COVERAGE_ARTIFACTS / "schemas"
FIXTURE_DIR = CHECK_SCHEMA_CONSUMER_COVERAGE_ARTIFACTS / "fixtures"
CHECK_SCHEMA_CONSUMER_COVERAGE_SCHEMA_REGISTRY = CHECK_SCHEMA_CONSUMER_COVERAGE_ARTIFACTS / "registry" / "schema-registry.json"
OPERATION_REGISTRY = CHECK_SCHEMA_CONSUMER_COVERAGE_ARTIFACTS / "registry" / "operation-registry.json"
EVENT_KIND_REGISTRY = CHECK_SCHEMA_CONSUMER_COVERAGE_ARTIFACTS / "registry" / "event-kind-registry.json"
PROFILES = CHECK_SCHEMA_CONSUMER_COVERAGE_ARTIFACTS / "profiles" / "conformance-profiles.json"
PROSE_ROOT = CHECK_SCHEMA_CONSUMER_COVERAGE_ROOT / "spec" / "v1" / "zh"

CHECK_SCHEMA_CONSUMER_COVERAGE_REFERENCE_RE = re.compile(
    r"^(?:https://arkret\.org/v1/schemas/|schemas/|\./|\.\./schemas/)?"
    r"([A-Za-z0-9._-]+\.json)(#.*)?$"
)
REF_TOKEN_RE = re.compile(r'"\$ref"\s*:\s*"([^"]+)"')
DECLARED_WIRE_BINDING_KINDS = {
    "client_fragment",
    "account_data_plaintext",
    "signed_http_header",
    "account_data_storage",
    "dynamic_schema_ref",
    "mls_encrypted_payload",
    "signal_plaintext_dispatch",
    "standalone_schema_alias",
}


def check_schema_consumer_coverage_dump_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def check_schema_consumer_coverage_load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def normalize(reference: str, origin: str | None = None) -> str | None:
    """Normalize any schema reference to `schemas/<file>.json[#fragment]`."""

    if reference.startswith("#"):
        return f"schemas/{origin}{reference}" if origin else None
    match = CHECK_SCHEMA_CONSUMER_COVERAGE_REFERENCE_RE.match(reference)
    if not match:
        return None
    return f"schemas/{match.group(1)}{match.group(2) or ''}"


def binding_kind(target: str, references: set[str]) -> str | None:
    if target in references:
        return "exact"
    if "#" in target:
        prefix = f"{target}/"
    else:
        prefix = f"{target}#"
    if any(reference.startswith(prefix) for reference in references):
        return "fragment"
    return None


def effective_schema_ref(row: dict[str, Any]) -> str:
    file_ref = row["file"]
    fragment = row.get("fragment")
    if isinstance(fragment, str):
        return f"{file_ref}{fragment}"
    return file_ref


def collect_schema_references() -> set[str]:
    return set(collect_schema_reference_origins())


def collect_schema_reference_origins() -> dict[str, set[str]]:
    origins: dict[str, set[str]] = {}
    for path in sorted(CHECK_SCHEMA_CONSUMER_COVERAGE_SCHEMA_DIR.glob("*.json")):
        raw = path.read_text(encoding="utf-8")
        for match in REF_TOKEN_RE.finditer(raw):
            target = normalize(match.group(1), path.name)
            if target:
                origins.setdefault(target, set()).add(f"schemas/{path.name}")
    return origins


def collect_vector_mentions() -> set[str]:
    mentions: set[str] = set()
    profiles = check_schema_consumer_coverage_load(PROFILES)
    for section in ("profile_requirements", "vector_group_requirements"):
        for requirement in (profiles.get(section) or {}).values():
            if isinstance(requirement, dict):
                for schema_id in requirement.get("required_schemas", []):
                    if isinstance(schema_id, str):
                        mentions.add(schema_id)
    fixture_text = "\n".join(
        path.read_text(encoding="utf-8") for path in sorted(FIXTURE_DIR.glob("*.json"))
    )
    return mentions, fixture_text


def check_schema_consumer_coverage_build_report() -> dict[str, Any]:
    registry_rows = check_schema_consumer_coverage_load(CHECK_SCHEMA_CONSUMER_COVERAGE_SCHEMA_REGISTRY)["schemas"]
    operations = check_schema_consumer_coverage_load(OPERATION_REGISTRY)["operations"]
    event_kinds = check_schema_consumer_coverage_load(EVENT_KIND_REGISTRY)
    payload_contract = event_kinds["payload_schema_contract"]

    request_refs = {
        normalize(operation["request_schema_ref"])
        for operation in operations
        if isinstance(operation.get("request_schema_ref"), str)
    } - {None}
    response_refs = {
        normalize(operation["response_schema_ref"])
        for operation in operations
        if isinstance(operation.get("response_schema_ref"), str)
    } - {None}
    proof_inputs = {
        normalize(entry["schema_ref"])
        for entry in check_schema_consumer_coverage_load(CHECK_SCHEMA_CONSUMER_COVERAGE_ARTIFACTS / "registry/proof-context-registry.json")["domain_separations"]
        if entry.get("schema_ref") and isinstance(entry.get("transcript_descriptor"), dict)
        and entry["transcript_descriptor"].get("domain") == entry["domain"]
    }
    schema_references = collect_schema_references()
    schema_reference_origins = collect_schema_reference_origins()
    required_schema_ids, fixture_text = collect_vector_mentions()
    event_kind_text = EVENT_KIND_REGISTRY.read_text(encoding="utf-8")
    prose_text = "\n".join(
        path.read_text(encoding="utf-8") for path in sorted(PROSE_ROOT.rglob("*.md"))
    )

    admitted_event_documents = {
        payload_contract["event_envelope_schema"],
        payload_contract["payload_schema_file"],
    }

    operation_refs: dict[str, set[str]] = {}
    for operation in operations:
        operation_id = operation.get("operation")
        if not isinstance(operation_id, str):
            continue
        for key in ("request_schema_ref", "response_schema_ref"):
            reference = operation.get(key)
            if isinstance(reference, str):
                normalized = normalize(reference)
                if normalized:
                    operation_refs.setdefault(normalized, set()).add(operation_id)

    registry_ids_by_document: dict[str, set[str]] = {}
    for registry_row in registry_rows:
        document = effective_schema_ref(registry_row).split("#", 1)[0]
        registry_ids_by_document.setdefault(document, set()).add(registry_row["schema"])

    rows: list[dict[str, Any]] = []
    for registry_row in registry_rows:
        schema_id = registry_row["schema"]
        file_ref = effective_schema_ref(registry_row)
        document = file_ref.split("#", 1)[0]

        consumers: dict[str, str] = {}
        inbound = binding_kind(file_ref, request_refs)
        if file_ref == document and document in admitted_event_documents:
            inbound = "exact"
        if inbound:
            consumers["inbound"] = inbound
        outbound = binding_kind(file_ref, response_refs)
        if outbound:
            consumers["outbound"] = outbound
        consumer_references = {
            target
            for target in schema_references
            if "#" in file_ref
            or any(
                origin != document
                for origin in schema_reference_origins.get(target, set())
            )
        }
        reference = binding_kind(file_ref, consumer_references)
        if reference:
            consumers["schema_reference"] = reference
        if file_ref in proof_inputs:
            consumers["signature_input"] = "exact"
        if schema_id in event_kind_text:
            consumers["event_kind"] = "registered"
        if schema_id in required_schema_ids:
            consumers["vectors"] = "required_schema"
        elif schema_id in fixture_text:
            consumers["vectors"] = "fixture"
        if schema_id in prose_text:
            consumers["prose"] = "normative_text"

        declared_binding = registry_row.get("consumer_binding")
        if declared_binding is not None:
            if not isinstance(declared_binding, dict):
                raise SystemExit(f"{schema_id} consumer_binding must be an object")
            declared_kind = declared_binding.get("kind")
            if declared_kind == "prose_only":
                rationale = declared_binding.get("rationale")
                if not isinstance(rationale, str) or not rationale:
                    raise SystemExit(
                        f"{schema_id} prose_only consumer_binding must state a rationale"
                    )
                consumers["prose_only"] = "declared"
            elif declared_kind in DECLARED_WIRE_BINDING_KINDS:
                if not all(
                    isinstance(declared_binding.get(field), str)
                    and declared_binding[field]
                    for field in ("selector", "normative_ref")
                ):
                    raise SystemExit(
                        f"{schema_id} {declared_kind} consumer_binding must declare "
                        "selector and normative_ref"
                    )
                consumers["declared_wire"] = declared_kind
            else:
                raise SystemExit(
                    f"{schema_id} has unknown consumer_binding kind {declared_kind!r}"
                )
        consumers["startup_compile"] = "exact"

        row = {
            "schema": schema_id,
            "file": registry_row["file"],
            "consumers": dict(sorted(consumers.items())),
            "wire_covered": any(
                key in consumers
                for key in (
                    "inbound",
                    "outbound",
                    "schema_reference",
                    "event_kind",
                    "declared_wire",
                    "signature_input",
                )
            ),
        }
        if "vectors" in consumers:
            row["vector_coverage"] = {
                "disposition": "direct",
                "evidence": consumers["vectors"],
            }
        else:
            operation_owners: set[str] = set()
            for reference, operation_ids in operation_refs.items():
                if binding_kind(file_ref, {reference}):
                    operation_owners.update(operation_ids)
            referring_documents: set[str] = set()
            for reference, origins in schema_reference_origins.items():
                if binding_kind(file_ref, {reference}):
                    referring_documents.update(
                        origin
                        for origin in origins
                        if "#" in file_ref or origin != document
                    )
            referring_schema_ids = sorted(
                {
                    schema_id
                    for origin in referring_documents
                    for schema_id in registry_ids_by_document.get(origin, set())
                    if schema_id != row["schema"]
                }
            )
            if operation_owners:
                row["vector_coverage"] = {
                    "disposition": "operation_e2e_owned",
                    "owners": sorted(operation_owners),
                    "rationale": (
                        "This logical schema is a whole operation catalog or operation-bound "
                        "DTO. Instance coverage belongs to the listed request/response E2E "
                        "owners; a second whole-document vector would only exercise the "
                        "catalog union rather than an independently admitted wire object."
                    ),
                }
            elif referring_schema_ids:
                row["vector_coverage"] = {
                    "disposition": "composed_schema_owned",
                    "owners": referring_schema_ids,
                    "rationale": (
                        "This schema is admitted only as a typed component of the listed "
                        "logical schemas. Its instance cases belong in those composed "
                        "vectors so reference resolution and surrounding invariants are "
                        "tested together."
                    ),
                }
            elif "event_kind" in consumers:
                row["vector_coverage"] = {
                    "disposition": "event_envelope_owned",
                    "rationale": (
                        "This payload is selected only by the registered Event kind. Its "
                        "instances are owned by signed Event admission vectors, not by a "
                        "standalone body vector."
                    ),
                }
            elif "declared_wire" in consumers:
                row["vector_coverage"] = {
                    "disposition": "runtime_dispatch_owned",
                    "owner": consumers["declared_wire"],
                    "rationale": (
                        "This schema is selected inside a registered dynamic/runtime "
                        "dispatch surface. Coverage belongs to that enclosing dispatch "
                        "vector because the object is never admitted independently."
                    ),
                }
            elif "prose_only" in consumers:
                row["vector_coverage"] = {
                    "disposition": "no_v1_wire_instance",
                    "rationale": registry_row["consumer_binding"]["rationale"],
                }
            else:
                row["vector_coverage"] = {"disposition": "unresolved"}
        if declared_binding is not None:
            row["consumer_binding"] = declared_binding
        if isinstance(registry_row.get("fragment"), str):
            row["fragment"] = registry_row["fragment"]
        rows.append(row)

    rows.sort(key=lambda row: row["schema"])
    uncovered = [row["schema"] for row in rows if not row["wire_covered"]]
    unresolved = [
        row["schema"]
        for row in rows
        if not row["wire_covered"] and "prose_only" not in row["consumers"]
    ]
    prose_only = [
        row["schema"] for row in rows if "prose_only" in row["consumers"]
    ]
    vectorless = [row["schema"] for row in rows if "vectors" not in row["consumers"]]
    unresolved_vector_disposition = [
        row["schema"]
        for row in rows
        if row["vector_coverage"]["disposition"] == "unresolved"
    ]

    consumer_counts: dict[str, int] = {}
    for row in rows:
        for consumer in row["consumers"]:
            consumer_counts[consumer] = consumer_counts.get(consumer, 0) + 1

    return {

        "generated_by": "tools/checks/check_schema_consumer_coverage.py",
        "generated_from": [
            "spec/v1/artifacts/registry/schema-registry.json",
            "spec/v1/artifacts/registry/operation-registry.json",
            "spec/v1/artifacts/registry/event-kind-registry.json",
            "spec/v1/artifacts/profiles/conformance-profiles.json",
            "spec/v1/artifacts/schemas/*.json",
            "spec/v1/artifacts/fixtures/*.json",
        ],
        "description": (
            "Per-logical-schema consumer coverage. A schema that only compiles has no "
            "proven wire consumer; this report separates operation request/response "
            "binding, admitted Event contracts, structural $ref use and conformance "
            "vector coverage so an unused schema cannot hide behind a startup compile."
        ),
        "consumer_definitions": {
            "inbound": "bound as an operation request body, or an admitted Event envelope/payload contract.",
            "outbound": "bound as an operation response body.",
            "schema_reference": "referenced by another schema document, so it is a structural component; local self-reference is not a consumer.",
            "event_kind": "bound by the Event kind registry, so a durable Event selects it by kind.",
            "declared_wire": "explicit machine-readable runtime, dynamic, nested-value, alias or local client-fragment binding declared by the canonical schema registry; a fragment binding does not expose HTTP request/response bodies.",
            "prose_only": "explicitly declared as having no whole-object v1 wire admission surface.",
            "vectors": "required by a conformance profile or vector group, or referenced by a fixture.",
            "prose": "named by the normative text, which is where a runtime-dispatched contract is defined.",
            "startup_compile": "a schema registry row, compiled by the startup catalog gate.",
        },
        "binding_kind_definitions": {
            "exact": "the reference targets this logical schema itself.",
            "fragment": "the reference targets a $defs fragment of the same document.",
            "registered": "the schema ID appears in the Event kind registry.",
            "required_schema": "listed in a conformance profile or vector group required_schemas.",
            "fixture": "the schema ID appears in a conformance fixture.",
            "normative_text": "the schema ID appears in the normative prose.",
            "declared": "the canonical schema registry carries an explicit disposition.",
        },
        "vector_coverage_disposition_definitions": {
            "direct": "named by a conformance profile/vector group or fixture.",
            "operation_e2e_owned": "the logical schema is an operation catalog/DTO whose instance cases belong to the listed request/response E2E owners.",
            "composed_schema_owned": "the schema is only admitted inside the listed higher-level logical schemas.",
            "event_envelope_owned": "the payload is selected by Event kind and is covered only inside signed Event admission.",
            "runtime_dispatch_owned": "the schema is selected by an explicit dynamic/runtime binding in the canonical schema registry.",
            "no_v1_wire_instance": "the canonical registry explicitly declares that v1 has no whole-object wire instance.",
            "unresolved": "no direct vector or reviewed higher-level coverage owner has been identified; this is a release blocker.",
        },
        "summary": {
            "total_schemas": len(rows),
            "by_consumer": dict(sorted(consumer_counts.items())),
            "without_wire_consumer": len(uncovered),
            "explicit_prose_only": len(prose_only),
            "unresolved_consumer_coverage": len(unresolved),
            "without_vector_coverage": len(vectorless),
            "unresolved_vector_disposition": len(unresolved_vector_disposition),
        },
        "without_wire_consumer": uncovered,
        "explicit_prose_only": prose_only,
        "unresolved_consumer_coverage": unresolved,
        "without_vector_coverage": vectorless,
        "unresolved_vector_disposition": unresolved_vector_disposition,
        "schemas": rows,
    }


def check_report() -> int:
    report = check_schema_consumer_coverage_build_report()
    errors: list[str] = []
    for field in (
        "unresolved_consumer_coverage",
        "unresolved_vector_disposition",
    ):
        unresolved = report[field]
        if unresolved:
            errors.append(
                f"schema consumer coverage release blocker {field}: "
                + ", ".join(unresolved)
            )
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print("schema consumer coverage: clean")
    return 0

def run_all_operation_and_schema_closures() -> int:
    from tools.checks.check_operation_string_classification import check_report as check_string_classification_main

    for step_fn in (
        check_operation_closures_main,
        check_operation_completeness_check,
        check_property_presence_check,
        check_report,
        check_string_classification_main,
    ):
        rc = step_fn()
        if rc:
            return int(rc)
    return 0


if __name__ == "__main__":
    raise SystemExit(run_all_operation_and_schema_closures())
