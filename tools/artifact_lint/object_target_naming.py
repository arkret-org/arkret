"""Name ordinary operation targets from canonical payload types, not event names."""

from __future__ import annotations

import re

from .core import ARTIFACTS, Lint, load_json, resolve_json_pointer
from .naming_contracts import _registered_schema_reference, resolve_terminal_constraints

NON_ORDINARY_TARGET_KINDS = frozenset({"event", "stream_commit"})


def load_materialized_kinds(catalog: dict | None = None) -> frozenset[str]:
    if catalog is None:
        catalog = load_json(Lint(), ARTIFACTS / "registry/contract-registry.json") or {}
    id_registry = catalog.get("id_kind_registry") or {}
    dynamic = {
        row["kind"]
        for section in ("id_kinds", "special_forms")
        for row in id_registry.get(section, [])
        if isinstance(row, dict) and isinstance(row.get("kind"), str)
    }
    return frozenset(dynamic - NON_ORDINARY_TARGET_KINDS)


def object_target_name_errors(documents, file_name, name, shape, expected_kind, materialized_kinds=None):
    """Check a registry-declared operation target, including shared polymorphism."""
    active_kinds = load_materialized_kinds() if materialized_kinds is None else materialized_kinds
    if expected_kind not in active_kinds:
        return []
    terminals = resolve_terminal_constraints(documents, file_name, shape)
    shared = resolve_terminal_constraints(
        documents,
        "common-ids.schema.json",
        documents["common-ids.schema.json"]["$defs"]["event_payload_object_ref"],
    )
    shared_kinds = set()
    for category, value in shared:
        if category == "pattern":
            for alternatives, literal in re.findall(r"ak:(?:\(([^)]+)\)|([a-z][a-z0-9_]*)):", value):
                shared_kinds.update(alternatives.split("|") if alternatives else [literal])
    if terminals == shared and len(shared_kinds) > 1:
        return [] if name.endswith("_ref") else ["shared polymorphic target must use _ref"]
    kinds = set()
    for category, value in terminals:
        match = re.match(r"^\^ak:([a-z][a-z0-9_]*):", value) if category == "pattern" else None
        if match is None or not value.endswith("$") or "|" in value:
            return ["operation target has an unclassified terminal; an explicit reference contract is required"]
        kinds.add(match[1])
    if not kinds:
        return ["operation target has no resolved identifier terminal"]
    if expected_kind not in kinds:
        return [f"operation target terminal does not admit selector kind {expected_kind}"]
    if len(kinds) > 1:
        return [] if name.endswith("_ref") else ["polymorphic target must use _ref"]
    suffix = expected_kind + "_id"
    if name != suffix and not name.endswith("_" + suffix):
        return [f"single-kind operation target must use {suffix} or <role>_{suffix}"]
    return []


def object_target_contract_errors(documents, catalog):
    """Derive target roles from typed state selectors across all registered ID kinds."""
    errors = []
    materialized_kinds = load_materialized_kinds(catalog)
    for row in catalog["event_kind_registry"]["event_kinds"]:
        for write in row.get("state_writes", []):
            selector = write.get("state_selector") or {}
            kind = selector.get("kind", "")
            field = selector.get("field", "")
            if not kind.startswith("id:") or kind[3:] not in materialized_kinds:
                continue
            if not field.startswith("payload."):
                continue
            reference = row["payload_schema_ref"]
            target, _, fragment = reference.partition("#")
            file_name = target.rsplit("/", 1)[-1]
            try:
                shape = resolve_json_pointer(documents[file_name], "#" + fragment)
                seen = set()
                for member in field.split(".")[1:]:
                    while "$ref" in shape:
                        edge = (file_name, shape["$ref"])
                        if edge in seen:
                            raise ValueError("cyclic payload reference")
                        seen.add(edge)
                        target, _, fragment = shape["$ref"].partition("#")
                        file_name = target.rsplit("/", 1)[-1] if target else file_name
                        shape = resolve_json_pointer(documents[file_name], "#" + fragment)
                    shape = shape["properties"][member]
            except (KeyError, TypeError, ValueError):
                errors.append(
                    f"{row['event_kind']} {field}: operation target does not resolve in its canonical payload"
                )
                continue
            if row["event_kind"] == "ak.redaction" and kind == "id:strand":
                expected = {"strand": "targets_strand", "calendar_schedule_source": "targets_existing_calendar_source"}
                if (field != "payload.target_ref" or shape != {"$ref": "#/$defs/cross_object_redaction_target_ref"}
                        or write["state_family"] not in expected
                        or write.get("condition") != {"kind": expected[write["state_family"]], "field": field}):
                    errors.append("ak.redaction needs a Strand-specific guard on the closed non-Message union")
                continue
            for error in object_target_name_errors(
                documents, file_name, member, shape, kind[3:], materialized_kinds
            ):
                errors.append(f"{row['event_kind']} {field}: {error}")
    return sorted(set(errors))


def integer_reference_errors(documents):
    """Generation counters remain integers even behind nullable rows or shared definitions."""

    def numeric(file_name, node, seen):
        if not isinstance(node, dict) or id(node) in seen:
            return False
        seen.add(id(node))
        kinds = node.get("type", [])
        if isinstance(kinds, str):
            kinds = [kinds]
        if (
            "integer" in kinds
            or type(node.get("const")) is int
            or any(type(value) is int for value in node.get("enum", []))
        ):
            return True
        if "$ref" in node:
            target = _registered_schema_reference(documents, file_name, node["$ref"])
            if target and target[0] in documents:
                try:
                    linked = resolve_json_pointer(documents[target[0]], target[1])
                except (KeyError, TypeError, ValueError):
                    pass
                else:
                    if numeric(target[0], linked, seen):
                        return True
        return numeric(file_name, node.get("items"), seen) or any(
            numeric(file_name, branch, seen)
            for key in ("allOf", "oneOf", "anyOf")
            for branch in node.get(key, [])
        )

    def walk(file_name, node, path):
        if isinstance(node, dict):
            for name, shape in node.get("properties", {}).items():
                if name.endswith(("_ref", "_refs")) and numeric(file_name, shape, set()):
                    yield file_name, f"{path}/properties/{name}: integer counters cannot use reference suffixes"
            for name, child in node.items():
                yield from walk(file_name, child, f"{path}/{name}")
        elif isinstance(node, list):
            for index, child in enumerate(node):
                yield from walk(file_name, child, f"{path}/{index}")

    for file_name, root in documents.items():
        yield from walk(file_name, root, "#")


def check_object_target_naming(lint: Lint) -> None:
    documents = {
        path.name: load_json(lint, path) for path in sorted((ARTIFACTS / "schemas").glob("*.schema.json"))
    }
    catalog_path = ARTIFACTS / "registry/contract-registry.json"
    catalog = load_json(lint, catalog_path)
    if not isinstance(catalog, dict) or any(not isinstance(value, dict) for value in documents.values()):
        return
    for name, error in integer_reference_errors(documents):
        lint.fail(ARTIFACTS / "schemas" / name, error)
    for error in object_target_contract_errors(documents, catalog):
        lint.fail(catalog_path, error)
