#!/usr/bin/env python3
"""Validate operation and bundle closures from the current canonical catalog."""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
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
        row.get("operation_id"): row
        for row in mapping.get("operations", [])
        if isinstance(row, dict) and isinstance(row.get("operation_id"), str)
    }
    ids = [op["operation_id"] for op in catalog["operation_registry"]["operations"]]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate operation identity")
    if len(mapping_rows) != len(mapping["operations"]) or set(mapping_rows) != set(ids):
        raise ValueError("error mappings must cover each current operation exactly once")
    result: list[dict[str, str]] = []
    for operation in catalog["operation_registry"]["operations"]:
        operation_id = operation["operation_id"]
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
        result.append({"operation_id": operation_id, "sha256": digest(closure)})
    return sorted(result, key=lambda row: row["operation_id"])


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


def main() -> int:
    catalog = load(CONTRACT)
    try:
        operations = operation_closures(catalog)
        bundles = bundle_closures(catalog)
    except (ValueError, KeyError, OSError) as exc:
        print(f"Invalid operation closure: {exc}")
        return 1
    print(f"operation closures: verified {len(operations)} operations and {len(bundles)} bundles")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
