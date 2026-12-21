#!/usr/bin/env python3
"""Unified artifact maintenance pipeline for Arkret spec.

Layout (post-restructure):

  spec/v1/zh/                          normative Chinese prose
  spec/v1/en/                          English informative entry (non-normative; no English specification is promised)
  spec/v1/artifacts/registry/          canonical + generated registry views
  spec/v1/artifacts/profiles/          conformance profiles
  spec/v1/artifacts/schemas/           JSON Schemas
  spec/v1/artifacts/openapi/           OpenAPI document(s)
  spec/v1/artifacts/fixtures/          conformance fixtures

This pipeline owns three responsibilities:

  generate   regenerate registry views and the HTTP operation index from contract-registry.json
  snapshot   generate the version-pinned site asset from the canonical registry
  check      verify derived views, fixture digests, source ownership,
             then run lints

The "sync canonical files into zh/ mirrors" and "rewrite generated
markdown tables inside zh/sync/service-api-schema.{md,mdx}" responsibilities
are gone. The site renders machine artifacts directly via MDX components
(<EventKindTable/>, <OperationTable/>, <SchemaViewer/>, ...), so duplicating
them inside Markdown or under zh/ is no longer needed.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import subprocess
import sys
from collections.abc import Sequence
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.pipeline.event_admission_contract import synchronize as synchronize_event_admission
from tools.pipeline.openapi_projection import project as project_openapi
from tools.pipeline.operation_http_contract import idempotency_carrier, schema_documents
from tools.pipeline.device_authorization import synchronize as synchronize_device_authorization
from tools.pipeline.sync_service_http_operation_table import synchronize as synchronize_http_operation_table
from tools.pipeline.release_metadata import current_release_tag as read_current_release_tag
from tools.pipeline.release_tool_manifest import registered_runners

ROOT = Path(__file__).resolve().parents[1]
SPEC_ROOT = ROOT / "spec" / "v1"
ARTIFACTS = SPEC_ROOT / "artifacts"
REGISTRY = ARTIFACTS / "registry"
CONTRACT_REGISTRY_PATH = REGISTRY / "contract-registry.json"
PROFILE_REGISTRY_PATH = ARTIFACTS / "profiles" / "conformance-profiles.json"
LINT_MODULE = "tools.artifact_lint"
PROSE_LINT_SCRIPT = (ROOT / "tools/artifact_lint/prose_lint.py")
FIXTURE_DIGEST_SCRIPT = (ROOT / "tools/checks/check_fixture_digests.py")
SESSION_GRANT_KAT_SCRIPT = (ROOT / "tools/checks/check_session_grant_kat.py")
SDK_CONFORMANCE_CLAIM_SCRIPT = (ROOT / "tools/generators/regenerate_sdk_conformance_claim.py")
CONTACT_ROUND_KAT_SCRIPT = (ROOT / "tools/checks/check_contact_round_kat.py")
HANDLE_CLAIM_KAT_SCRIPT = (ROOT / "tools/checks/check_handle_claim_kat.py")
CONTENT_BOUND_EVENT_ID_SCRIPT = (ROOT / "tools/generators/generate_content_bound_event_id_fixture.py")
APPLET_DELIVERY_AUTH_KAT_SCRIPT = (ROOT / "tools/checks/check_applet_delivery_authentication_kat.py")
APPROVAL_SIGNATURE_KAT_SCRIPT = (ROOT / "tools/checks/check_approval_signature_kat.py")
KEY_BACKUP_HARDENING_KAT_SCRIPT = (ROOT / "tools/generators/regenerate_key_backup_hardening_kat.mjs")
CURSOR_NEGATIVE_FIXTURE_SCRIPT = (ROOT / "tools/checks/check_cursor_negative_fixture.py")
VECTOR_REGISTRY_TRACEABILITY_SCRIPT = (ROOT / "tools/checks/check_vector_registry_traceability.py")
COMPLETENESS_REPORT_SCRIPT = (ROOT / "tools/checks/check_operation_completeness.py")
PAYLOAD_VALIDATOR_PROFILE_SCRIPT = (ROOT / "tools/checks/check_payload_validator_profiles.py")
EVENT_KIND_VECTOR_GAP_SCRIPT = (ROOT / "tools/checks/check_event_kind_vector_gaps.py")
PRESENCE_MANIFEST_SCRIPT = (ROOT / "tools/checks/check_property_presence.py")
SCHEMA_COVERAGE_SCRIPT = (ROOT / "tools/checks/check_schema_consumer_coverage.py")
OPERATION_STRING_CLASSIFICATION_SCRIPT = (ROOT / "tools/checks/check_operation_string_classification.py")
OPERATION_STRING_CLASSIFICATION_TEST = (ROOT / "tools/checks/check_operation_string_field_classification.py")
OPERATION_CLOSURE_LOCK_SCRIPT = (ROOT / "tools/checks/check_operation_closure_locks.py")
OPERATION_SCHEMA_INDEX_PATH = ARTIFACTS / "reports" / "operation-schema-index.json"
CLASSIFICATION_FIELD_REGISTRY_PATH = ROOT / "tools/data/naming/classification-field-registry.json"
OPENAPI_PATH = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def dump_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"






@lru_cache(maxsize=1)
def load_contract_registry() -> dict[str, Any]:
    data = load_json(CONTRACT_REGISTRY_PATH)
    if not isinstance(data, dict):
        raise SystemExit(f"invalid contract registry: {CONTRACT_REGISTRY_PATH}")
    return data




def current_release_tag() -> str:
    try:
        return read_current_release_tag()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise SystemExit(f"invalid spec/v1/release-metadata.json: {exc}") from exc


# Capability action rows may declare a machine-evaluated derivation instead of a
# hand-maintained list. The rule is the source of truth; the materialized list is
# a cached projection that `check` recomputes, so hand-editing either the
# contract registry row or the generated view is a drift failure.
CAPABILITY_ACTION_DERIVATION_RULES = {
    "coverage_rule": "target_event_kinds",
    "grant_authority_rule": "grant_authority_actions",
}
CAPABILITY_ACTION_DERIVATION_FLAGS = ("root_control_only", "subject_only", "reducer_only")
CAPABILITY_ACTION_RULE_KEYS = {
    "exclude_self",
    "require_profile_null",
    "include_actions",
    "exclude_event_mapping_kinds",
    "exclude_flags",
    "exclude_categories",
    "exclude_action_prefixes",
    "exclude_actions",
}


def capability_action_rows(catalog: dict[str, Any]) -> list[dict[str, Any]]:
    section = catalog.get("capability_action_registry")
    if not isinstance(section, dict):
        raise SystemExit("contract registry missing capability_action_registry")
    rows = section.get("actions")
    if not isinstance(rows, list):
        raise SystemExit("capability_action_registry.actions must be an array")
    return [row for row in rows if isinstance(row, dict)]


def capability_action_flag(row: dict[str, Any], flag: str) -> bool:
    value = row.get(flag)
    if value is None:
        return False
    if not isinstance(value, bool):
        raise SystemExit(
            f"capability action {row.get('action')!r} {flag} must be a boolean"
        )
    return value


def rule_string_list(rule: dict[str, Any], key: str, rule_ref: str) -> list[str]:
    value = rule.get(key, [])
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise SystemExit(f"{rule_ref}.{key} must be an array of non-empty strings")
    return value


def capability_action_rule_selection(
    rule: object, rows: list[dict[str, Any]], owner_action: str, rule_ref: str
) -> list[dict[str, Any]]:
    """Evaluate one closed action-predicate rule over the registry rows."""
    if not isinstance(rule, dict):
        raise SystemExit(f"{rule_ref} must be an object")
    unknown = sorted(set(rule) - CAPABILITY_ACTION_RULE_KEYS)
    if unknown:
        raise SystemExit(f"{rule_ref} has unknown member(s) {unknown}")
    exclude_self = rule.get("exclude_self", False)
    require_profile_null = rule.get("require_profile_null", False)
    for key, value in (
        ("exclude_self", exclude_self),
        ("require_profile_null", require_profile_null),
    ):
        if not isinstance(value, bool):
            raise SystemExit(f"{rule_ref}.{key} must be a boolean")
    exclude_mapping_kinds = set(rule_string_list(rule, "exclude_event_mapping_kinds", rule_ref))
    include_actions = set(rule_string_list(rule, "include_actions", rule_ref))
    exclude_flags = rule_string_list(rule, "exclude_flags", rule_ref)
    unknown_flags = sorted(set(exclude_flags) - set(CAPABILITY_ACTION_DERIVATION_FLAGS))
    if unknown_flags:
        raise SystemExit(f"{rule_ref}.exclude_flags has unknown flag(s) {unknown_flags}")
    exclude_categories = set(rule_string_list(rule, "exclude_categories", rule_ref))
    exclude_prefixes = tuple(rule_string_list(rule, "exclude_action_prefixes", rule_ref))
    exclude_actions = set(rule_string_list(rule, "exclude_actions", rule_ref))
    known_actions = {row.get("action") for row in rows}
    unknown_includes = sorted(action for action in include_actions if action not in known_actions)
    if unknown_includes:
        raise SystemExit(f"{rule_ref}.include_actions names unregistered action(s) {unknown_includes}")
    unknown_actions = sorted(action for action in exclude_actions if action not in known_actions)
    if unknown_actions:
        raise SystemExit(f"{rule_ref}.exclude_actions names unregistered action(s) {unknown_actions}")

    selected: list[dict[str, Any]] = []
    for row in rows:
        action = row.get("action")
        if not isinstance(action, str):
            continue
        if exclude_self and action == owner_action:
            continue
        if action in exclude_actions:
            continue
        if require_profile_null and row.get("profile") is not None and action not in include_actions:
            continue
        if row.get("event_mapping_kind") in exclude_mapping_kinds:
            continue
        if row.get("category") in exclude_categories:
            continue
        if exclude_prefixes and action.startswith(exclude_prefixes):
            continue
        if any(capability_action_flag(row, flag) for flag in exclude_flags):
            continue
        selected.append(row)
    return selected


def capability_action_derivations(catalog: dict[str, Any]) -> dict[str, dict[str, list[str]]]:
    """Materialized value for every rule-derived capability action field."""
    rows = capability_action_rows(catalog)
    derived: dict[str, dict[str, list[str]]] = {}
    for row in rows:
        action = row.get("action")
        if not isinstance(action, str):
            continue
        for rule_key, field in CAPABILITY_ACTION_DERIVATION_RULES.items():
            if rule_key not in row:
                continue
            rule_ref = f"capability_action_registry.actions[{action}].{rule_key}"
            selected = capability_action_rule_selection(row[rule_key], rows, action, rule_ref)
            if field == "target_event_kinds":
                values: set[str] = set()
                for selected_row in selected:
                    targets = selected_row.get("target_event_kinds")
                    if not isinstance(targets, list):
                        raise SystemExit(
                            f"{rule_ref} selected {selected_row.get('action')!r} without target_event_kinds"
                        )
                    values.update(target for target in targets if isinstance(target, str))
            else:
                values = {
                    selected_row["action"]
                    for selected_row in selected
                    if isinstance(selected_row.get("action"), str)
                }
            if not values:
                raise SystemExit(f"{rule_ref} selected nothing; a derived authority set MUST NOT be empty")
            derived.setdefault(action, {})[field] = sorted(values)
    return derived


def apply_capability_action_derivations(catalog: dict[str, Any]) -> list[str]:
    """Write derived fields back into the catalog; return the changed action ids."""
    derived = capability_action_derivations(catalog)
    changed: list[str] = []
    for row in capability_action_rows(catalog):
        action = row.get("action")
        if action not in derived:
            continue
        for field, values in derived[action].items():
            if row.get(field) != values:
                row[field] = values
                if action not in changed:
                    changed.append(action)
    return changed


GRANT_SCHEMA = ARTIFACTS / "schemas" / "capability-grant.schema.json"


def content_grant_actions(catalog: dict[str, Any]) -> list[str]:
    """Endpoint invocation scopes are orthogonal to Realm content authority."""
    operations = {row["operation_id"] for row in catalog["operation_registry"]["operations"]}
    return sorted(
        row["action"] for row in capability_action_rows(catalog)
        if row["action"] not in operations
        and "signed_timeout_authorization_only" not in row.get("required_evaluator_checks", [])
        and not any(capability_action_flag(row, flag) for flag in CAPABILITY_ACTION_DERIVATION_FLAGS)
    )


def write_capability_action_derivations() -> None:
    catalog = load_contract_registry()
    changed = apply_capability_action_derivations(catalog)
    schema = load_json(GRANT_SCHEMA)
    items = schema["properties"]["actions"]["items"]
    allowed = content_grant_actions(catalog)
    if items.get("enum") != allowed:
        items["enum"] = allowed
        GRANT_SCHEMA.write_text(dump_json(schema), encoding="utf-8", newline="\n")
    if not changed:
        return
    CONTRACT_REGISTRY_PATH.write_text(dump_json(catalog), encoding="utf-8", newline="\n")
    print(
        f"updated {CONTRACT_REGISTRY_PATH.relative_to(ROOT).as_posix()} "
        f"(derived capability action fields: {', '.join(changed)})"
    )


def check_capability_action_derivations() -> list[str]:
    catalog = load_contract_registry()
    derived = capability_action_derivations(catalog)
    errors: list[str] = []
    items = load_json(GRANT_SCHEMA)["properties"]["actions"]["items"]
    if items.get("enum") != content_grant_actions(catalog):
        errors.append("CapabilityGrant.actions is stale: regenerate the content action set")
    for row in capability_action_rows(catalog):
        action = row.get("action")
        if action not in derived:
            continue
        for field, values in derived[action].items():
            if row.get(field) != values:
                errors.append(
                    f"derived capability action drift: {action}.{field} does not match its rule "
                    "(run python tools/artifact_pipeline.py generate)"
                )
    return errors


def derived_id_wire_form(row: dict[str, Any], templates: dict[str, Any]) -> str | None:
    kind = row.get("kind")
    id_form = row.get("id_form")
    if not isinstance(kind, str) or not kind:
        return None
    template = templates.get(id_form)
    if not isinstance(template, str):
        return None
    return template.replace("<kind>", kind)


def write_id_wire_form_derivations() -> None:
    catalog = load_contract_registry()
    section = catalog.get("id_kind_registry")
    rows = section.get("id_kinds") if isinstance(section, dict) else None
    templates = section.get("wire_form_generation") if isinstance(section, dict) else None
    if not isinstance(rows, list) or not isinstance(templates, dict):
        raise SystemExit("contract registry missing id_kind_registry wire-form inputs")
    changed: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        expected = derived_id_wire_form(row, templates)
        if expected is not None and row.get("wire_form") != expected:
            row["wire_form"] = expected
            changed.append(str(row.get("kind")))
    if not changed:
        return
    CONTRACT_REGISTRY_PATH.write_text(dump_json(catalog), encoding="utf-8", newline="\n")
    print(
        f"updated {CONTRACT_REGISTRY_PATH.relative_to(ROOT).as_posix()} "
        f"(derived ID wire forms: {', '.join(changed)})"
    )


def check_id_wire_form_derivations() -> list[str]:
    catalog = load_contract_registry()
    section = catalog.get("id_kind_registry")
    rows = section.get("id_kinds") if isinstance(section, dict) else None
    templates = section.get("wire_form_generation") if isinstance(section, dict) else None
    if not isinstance(rows, list) or not isinstance(templates, dict):
        return ["contract registry missing id_kind_registry wire-form inputs"]
    errors: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        expected = derived_id_wire_form(row, templates)
        if expected is not None and row.get("wire_form") != expected:
            errors.append(
                f"derived ID wire-form drift: {row.get('kind')}.wire_form must equal {expected!r} "
                "(run python tools/artifact_pipeline.py generate)"
            )
    return errors


def generated_registry_payloads(catalog: dict[str, Any]) -> dict[Path, dict[str, Any]]:
    generated = catalog.get("derived_registry_views")
    if not isinstance(generated, list) or not generated:
        raise SystemExit("contract registry missing derived_registry_views")

    payloads: dict[Path, dict[str, Any]] = {}
    for row in generated:
        if not isinstance(row, dict):
            raise SystemExit("derived_registry_views rows must be objects")
        file_ref = row.get("file")
        section = row.get("section")
        if not isinstance(file_ref, str) or not file_ref:
            raise SystemExit("generated registry missing file")
        if not isinstance(section, str) or not section:
            raise SystemExit(f"generated registry {file_ref} missing section")
        section_payload = catalog.get(section)
        if not isinstance(section_payload, dict):
            raise SystemExit(f"contract registry missing section {section}")
        section_payload = copy.deepcopy(section_payload)
        if section == "operation_registry":
            shared = catalog["http_openapi"]["path_items"]
            schemas = schema_documents(ARTIFACTS / "schemas")
            for operation in section_payload["operations"]:
                path = operation["http"].partition(" ")[2]
                carrier = idempotency_carrier(operation, shared.get(path, {}), schemas)
                if carrier is not None:
                    operation["idempotency_carrier"] = carrier
        if section == "event_kind_registry":
            event_rows = section_payload.get("event_kinds")
            if not isinstance(event_rows, list):
                raise SystemExit("event_kind_registry.event_kinds must be an array")
        elif section == "id_kind_registry":
            templates = section_payload.get("wire_form_generation")
            id_rows = section_payload.get("id_kinds")
            if not isinstance(templates, dict) or not isinstance(id_rows, list):
                raise SystemExit("id_kind_registry requires wire_form_generation and id_kinds")
            for id_row in id_rows:
                if not isinstance(id_row, dict):
                    continue
                kind = id_row.get("kind")
                id_form = id_row.get("id_form")
                template = templates.get(id_form)
                if not isinstance(kind, str) or not isinstance(template, str):
                    raise SystemExit(f"cannot generate wire_form for id row {id_row!r}")
                id_row["wire_form"] = template.replace("<kind>", kind)
        path = ARTIFACTS / file_ref
        payload = section_payload
        # Derivable fields are computed from the same canonical source as OpenAPI.
        payloads[path] = payload
    return payloads


def projected_openapi_text(catalog: dict[str, Any]) -> str:
    return project_openapi(
        catalog, current_release_tag()[1:], schema_documents=schema_documents(ARTIFACTS / "schemas"),
        error_mapping=json.loads((REGISTRY / "operations-error-mapping.json").read_text(encoding="utf-8")),
        error_registry=json.loads((REGISTRY / "error-code-registry.json").read_text(encoding="utf-8")),
    )


def write_openapi_projection() -> None:
    projected = projected_openapi_text(load_contract_registry())
    if not OPENAPI_PATH.is_file() or OPENAPI_PATH.read_text(encoding="utf-8") != projected:
        OPENAPI_PATH.write_text(projected, encoding="utf-8", newline="\n")
        print(f"updated {OPENAPI_PATH.relative_to(ROOT).as_posix()}")


def check_openapi_projection() -> list[str]:
    expected = projected_openapi_text(load_contract_registry())
    if OPENAPI_PATH.is_file() and OPENAPI_PATH.read_text(encoding="utf-8") == expected:
        return []
    return [
        f"OpenAPI projection drift: {OPENAPI_PATH.relative_to(ROOT).as_posix()} "
        "(run python tools/artifact_pipeline.py generate)"
    ]


def resolve_schema_pointer(document: Any, fragment: str) -> Any:
    if not fragment or fragment == "#":
        return document
    if not fragment.startswith("#/"):
        raise KeyError(fragment)
    current = document
    for token in fragment[2:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and token in current:
            current = current[token]
        else:
            raise KeyError(fragment)
    return current


def resolve_json_pointer(document: Any, pointer: str) -> Any:
    """Resolve an RFC 6901 pointer used by classification-field-registry."""
    if pointer == "":
        return document
    if not pointer.startswith("/"):
        raise KeyError(pointer)
    current = document
    for token in pointer[1:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and token in current:
            current = current[token]
        elif isinstance(current, list) and token.isdigit() and int(token) < len(current):
            current = current[int(token)]
        else:
            raise KeyError(pointer)
    return current


def classification_axis(field: str) -> tuple[str, str] | None:
    """Return (semantic stem, axis) for classification-bearing field names."""
    for suffix, axis in (
        ("_mode", "mode"), ("_role", "role"),
        ("_kinds", "kind"),
        ("_kind", "kind"),
        ("_types", "type"),
        ("_type", "type"),
        ("_classes", "class"),
        ("_class", "class"),
        ("_tiers", "tier"),
        ("_tier", "tier"),
    ):
        if field.endswith(suffix):
            return field[: -len(suffix)], axis
    if field in {"kind", "type", "class", "tier", "mode", "role"}:
        return "", field
    return None


def closed_schema_values(
    schema_path: Path,
    document: Any,
    schema: Any,
    seen: set[tuple[str, str]] | None = None,
) -> set[Any] | None:
    """Resolve a finite enum/const set through local or artifact-schema refs."""
    if not isinstance(schema, dict):
        return None
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return set(schema["enum"])
    if "const" in schema:
        return {schema["const"]}
    if schema.get("type") == "array" and isinstance(schema.get("items"), dict):
        return closed_schema_values(schema_path, document, schema["items"], seen)
    ref = schema.get("$ref")
    if isinstance(ref, str):
        ref_file, _, fragment = ref.partition("#")
        target_path = (schema_path.parent / ref_file).resolve() if ref_file else schema_path.resolve()
        key = (target_path.as_posix(), fragment)
        seen = seen or set()
        if key in seen or not target_path.exists():
            return None
        next_seen = seen | {key}
        target_document = load_json(target_path)
        try:
            target_schema = resolve_schema_pointer(
                target_document, f"#{fragment}" if fragment else "#"
            )
        except KeyError:
            return None
        return closed_schema_values(target_path, target_document, target_schema, next_seen)
    for combinator in ("oneOf", "anyOf"):
        branches = schema.get(combinator)
        if isinstance(branches, list) and branches:
            values: set[Any] = set()
            for branch in branches:
                branch_values = closed_schema_values(
                    schema_path, document, branch, set(seen or ())
                )
                if branch_values is None:
                    return None
                values.update(branch_values)
            return values
    return None


def _walk_schema_properties(
    node: Any, pointer: tuple[str, ...] = ()
) -> list[tuple[str, str, Any, dict[str, Any]]]:
    rows: list[tuple[str, str, Any, dict[str, Any]]] = []
    if isinstance(node, dict):
        properties = node.get("properties")
        if isinstance(properties, dict):
            axes: dict[str, set[str]] = {}
            for field, field_schema in properties.items():
                field_pointer = "/" + "/".join(
                    part.replace("~", "~0").replace("/", "~1")
                    for part in pointer + ("properties", field)
                )
                axis = classification_axis(field)
                if axis is not None:
                    stem, axis_name = axis
                    axes.setdefault(stem, set()).add(axis_name)
                    rows.append((field_pointer, field, field_schema, properties))
            for stem, axis_names in axes.items():
                if len(axis_names) > 1:
                    rows.append(
                        (
                            "/" + "/".join(pointer + ("properties",)),
                            f"@mixed_axis:{stem}",
                            sorted(axis_names),
                            properties,
                        )
                    )
        for key, value in node.items():
            rows.extend(_walk_schema_properties(value, pointer + (key,)))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            rows.extend(_walk_schema_properties(value, pointer + (str(index),)))
    return rows


def classification_discipline_errors(
    schema_documents: dict[str, Any],
    executable_registries: dict[str, Any],
    registry: dict[str, Any],
) -> list[str]:
    """Apply the four naming-axis hard criteria to parsed artifact contexts."""
    errors: list[str] = []
    external_rows = registry.get("external_type_fields")
    class_rows = registry.get("closed_class_fields")
    tier_rows = registry.get("ordered_tier_fields")
    if not isinstance(external_rows, list):
        return ["classification-field-registry.external_type_fields must be an array"]
    if not isinstance(class_rows, list):
        errors.append("classification-field-registry.closed_class_fields must be an array")
        class_rows = []
    if not isinstance(tier_rows, list):
        errors.append("classification-field-registry.ordered_tier_fields must be an array")
        tier_rows = []

    external_schema_contexts: set[tuple[str, str]] = set()
    for index, row in enumerate(external_rows):
        ref = f"external_type_fields[{index}]"
        if not isinstance(row, dict):
            errors.append(f"{ref} must be an object")
            continue
        for required in (
            "external_standard",
            "external_field_path",
            "round_trip_requirement",
        ):
            if not isinstance(row.get(required), str) or not row[required]:
                errors.append(f"{ref}.{required} must be a non-empty string")
        if row.get("dispatch_authority") != "external_standard":
            errors.append(f"{ref}.dispatch_authority must be external_standard")
        profile_owner = (
            row.get("schema_ref") == "schemas/service-operation-dtos.schema.json"
            and row.get("json_pointer") == "/$defs/ServiceDidEndpoint/properties/type"
        )
        if profile_owner or row.get("arkret_extensions_allowed") is not False:
            authority = "registry/contract-registry.json#/did_document_contract_registry/arkret_service_types/0/type"
            if not (profile_owner and row.get("arkret_extensions_allowed") is True
                    and row.get("external_standard") == "W3C DID Core"
                    and row.get("extension_authority") == authority):
                errors.append(f"{ref}: external type extensions require the exact registered DID service profile owner")
            else:
                try:
                    node = resolve_json_pointer(schema_documents.get(row["schema_ref"], {}), row["json_pointer"])
                    contract = json.loads(CONTRACT_REGISTRY_PATH.read_text(encoding="utf-8"))
                    expected = resolve_json_pointer(contract, "/did_document_contract_registry/arkret_service_types/0/type")
                except (KeyError, TypeError, ValueError):
                    errors.append(f"{ref}: DID service profile authority must resolve")
                else:
                    if not isinstance(node, dict) or node.get("const") != expected or expected != "ArkretService":
                        errors.append(f"{ref}: DID service profile type must equal its canonical registry value")
        elif "extension_authority" in row:
            errors.append(f"{ref}: extension authority without a closed registered profile")
        schema_ref = row.get("schema_ref")
        pointer = row.get("json_pointer")
        doc_ref = row.get("doc_ref")
        if isinstance(schema_ref, str):
            if not isinstance(pointer, str):
                errors.append(f"{ref}.json_pointer is required for schema_ref")
                continue
            document = schema_documents.get(schema_ref)
            if document is None:
                errors.append(f"{ref}.schema_ref does not resolve: {schema_ref}")
                continue
            try:
                resolve_json_pointer(document, pointer)
            except KeyError:
                errors.append(f"{ref}.json_pointer does not resolve: {schema_ref}#{pointer}")
            external_schema_contexts.add((schema_ref, pointer))
        elif isinstance(doc_ref, str):
            for required in ("heading_anchor", "block_anchor", "json_pointer"):
                if not isinstance(row.get(required), str) or not row[required]:
                    errors.append(f"{ref}.{required} is required for doc_ref")
        else:
            errors.append(f"{ref} must declare schema_ref or doc_ref")

    ordered_tiers: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(tier_rows):
        if not isinstance(row, dict) or not isinstance(row.get("field"), str):
            errors.append(f"ordered_tier_fields[{index}] must declare field")
            continue
        allowed = row.get("allowed_values")
        order = row.get("strict_order")
        if (
            not isinstance(allowed, list)
            or not allowed
            or not isinstance(order, list)
            or order != allowed
            or len(set(order)) != len(order)
            or not isinstance(row.get("comparison_semantics"), str)
            or not row["comparison_semantics"]
        ):
            errors.append(
                f"ordered_tier_fields[{index}] must declare one duplicate-free strict total order "
                "and comparison_semantics"
            )
        ordered_tiers[row["field"]] = row

    for schema_ref, document in schema_documents.items():
        schema_path = ARTIFACTS / schema_ref
        for pointer, field, field_schema, _ in _walk_schema_properties(document):
            if field.startswith("@mixed_axis:"):
                errors.append(
                    f"{schema_ref}#{pointer} mixes classification axes for stem "
                    f"{field.split(':', 1)[1]!r}: {field_schema}"
                )
                continue
            axis = classification_axis(field)
            if axis is None:
                continue
            _, axis_name = axis
            if axis_name == "type" and (schema_ref, pointer) not in external_schema_contexts:
                errors.append(
                    f"{schema_ref}#{pointer} uses type axis without an exact external-standard entry"
                )
            elif axis_name == "class":
                if closed_schema_values(schema_path, document, field_schema) is None:
                    errors.append(
                        f"{schema_ref}#{pointer} uses class axis without a finite closed value set"
                    )
            elif axis_name == "tier":
                tier = ordered_tiers.get(field)
                if tier is None:
                    errors.append(
                        f"{schema_ref}#{pointer} uses tier axis without strict-order metadata"
                    )
                else:
                    values = closed_schema_values(schema_path, document, field_schema)
                    if values is not None and values != set(tier["allowed_values"]):
                        errors.append(
                            f"{schema_ref}#{pointer} tier values do not match strict-order metadata"
                        )

    def walk_executable(value: Any, ref: str) -> None:
        if isinstance(value, dict):
            if value.get("kind") == "select":
                selector = value.get("selector")
                tail = selector.rsplit(".", 1)[-1] if isinstance(selector, str) else ""
                if tail != "kind" and not tail.endswith(("_kind", "_kinds")):
                    errors.append(
                        f"{ref}.selector must end in kind/_kind/_kinds, got {selector!r}"
                    )
            if "type" in value:
                errors.append(
                    f"{ref}.type is an Arkret executable mini-schema/DSL field; use kind or value_shape"
                )
            for key, child in value.items():
                walk_executable(child, f"{ref}/{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk_executable(child, f"{ref}/{index}")

    for registry_ref, document in executable_registries.items():
        walk_executable(document, registry_ref)
    return errors


def classification_bindings(documents):
    """Pin Mode and Role by exact location, including OpenAPI inline schemas."""
    result = {}
    for path, document in documents.items():
        for ptr, name, shape, _ in _walk_schema_properties(document):
            axis = classification_axis(name)
            if axis is None or axis[1] not in ("mode", "role"):
                continue
            values = closed_schema_values(ARTIFACTS / path, document, shape)
            result[path + "#" + ptr] = sorted(values, key=str) if values else {"shape": shape}
    return result


def check_classification_discipline() -> list[str]:
    registry = load_json(CLASSIFICATION_FIELD_REGISTRY_PATH)
    schema_documents = {
        f"schemas/{path.name}": load_json(path)
        for path in sorted((ARTIFACTS / "schemas").glob("*.json"))
    }
    catalog = load_contract_registry()
    executable = {
        "registry/contract-registry.json#event_kind_registry": catalog.get(
            "event_kind_registry", {}
        )
    }
    import yaml
    schema_documents[OPENAPI_PATH.relative_to(ARTIFACTS).as_posix()] = yaml.load(
        OPENAPI_PATH.read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    errors = classification_discipline_errors(schema_documents, executable, registry)
    observed = classification_bindings(schema_documents)
    expected = registry.get("mode_role_fields", {})
    for path in sorted(set(expected) | set(observed)):
        if observed.get(path) != expected.get(path):
            errors.append(f"{path}: mode/role field or its exact closed values changed")

    # Four fail-closed negative probes keep each criterion executable rather
    # than relying only on the current positive corpus.
    probes = [
        (
            {"schemas/probe.schema.json": {"properties": {}}},
            {"probe": {"kind": "select", "selector": "payload.share_class"}},
            registry,
            "selector must end",
        ),
        (
            {
                "schemas/probe.schema.json": {
                    "properties": {"output_class": {"type": "string"}}
                }
            },
            {},
            registry,
            "finite closed value set",
        ),
        (
            {
                "schemas/probe.schema.json": {
                    "properties": {"policy_type": {"enum": ["a", "b"]}}
                }
            },
            {},
            registry,
            "exact external-standard entry",
        ),
        (
            {
                "schemas/probe.schema.json": {
                    "properties": {"priority_tier": {"enum": ["low", "high"]}}
                }
            },
            {},
            registry,
            "strict-order metadata",
        ),
    ]
    for probe_schemas, probe_executable, probe_registry, expected in probes:
        probe_errors = classification_discipline_errors(
            probe_schemas, probe_executable, probe_registry
        )
        if not any(expected in error for error in probe_errors):
            errors.append(f"classification scanner negative probe did not reject {expected!r}")
    return errors


def _absolute_artifact_schema_ref(schema_path: Path, ref: str) -> tuple[Path, str, str]:
    ref_file, _, ref_fragment = ref.partition("#")
    target_path = (schema_path.parent / ref_file).resolve() if ref_file else schema_path.resolve()
    target_ref = target_path.relative_to(ARTIFACTS.resolve()).as_posix()
    if ref_fragment:
        target_ref += f"#{ref_fragment}"
    return target_path, ref_fragment, target_ref


def _schema_summary_node(
    schema_path: Path,
    document: Any,
    schema: Any,
    display_ref: str,
    seen: set[tuple[str, str]],
) -> dict[str, Any]:
    if not isinstance(schema, dict):
        schema = {}
    if isinstance(schema.get("$ref"), str) and set(schema.keys()) == {"$ref"}:
        ref = schema["$ref"]
        target_path, ref_fragment, target_ref = _absolute_artifact_schema_ref(schema_path, ref)
        key = (target_path.as_posix(), ref_fragment)
        if key not in seen:
            target_document = document if target_path == schema_path.resolve() else load_json(target_path)
            target_schema = resolve_schema_pointer(
                target_document,
                f"#{ref_fragment}" if ref_fragment else "#",
            )
            return _schema_summary_node(
                target_path,
                target_document,
                target_schema,
                target_ref,
                seen | {key},
            )

    one_of = schema.get("oneOf")
    if isinstance(one_of, list) and one_of:
        variants = [
            _schema_summary_node(schema_path, document, variant, display_ref, seen)
            for variant in one_of
        ]
        property_names: list[str] = []
        for variant in variants:
            for field in variant.get("properties", []):
                if field not in property_names:
                    property_names.append(field)
        required_sets = [set(variant.get("required", [])) for variant in variants]
        common_required = [
            field
            for field in property_names
            if required_sets and all(field in required for required in required_sets)
        ]
        return {
            "schema_ref": display_ref,
            "schema_kind": "oneOf",
            "required": common_required,
            "properties": property_names,
            "closed": all(variant.get("closed") is True for variant in variants),
            "variants": variants,
        }

    properties = schema.get("properties")
    required = schema.get("required")
    additional_properties = schema.get("additionalProperties")
    return {
        "schema_ref": display_ref,
        "schema_kind": schema.get("type") if isinstance(schema.get("type"), str) else None,
        "required": [field for field in required if isinstance(field, str)] if isinstance(required, list) else [],
        "properties": list(properties.keys()) if isinstance(properties, dict) else [],
        "closed": additional_properties is False,
    }


def schema_summary(schema_ref: str) -> dict[str, Any]:
    file_ref, _, fragment = schema_ref.partition("#")
    schema_path = (ARTIFACTS / file_ref).resolve()
    document = load_json(schema_path)
    schema = resolve_schema_pointer(document, f"#{fragment}" if fragment else "#")
    return _schema_summary_node(schema_path, document, schema, schema_ref, set())


def operation_schema_index_payload(catalog: dict[str, Any]) -> dict[str, Any]:
    operation_registry = catalog.get("operation_registry")
    if not isinstance(operation_registry, dict):
        raise SystemExit("contract registry missing operation_registry")

    operations: list[dict[str, Any]] = []
    for row in operation_registry.get("operations", []):
        if not isinstance(row, dict):
            continue
        operation_id = row.get("operation_id")
        if not isinstance(operation_id, str) or not operation_id:
            continue
        entry: dict[str, Any] = {
            "operation_id": operation_id,
            "success_shape_kind": row.get("success_shape_kind"),
        }
        request_schema_ref = row.get("request_schema_ref")
        if isinstance(request_schema_ref, str) and request_schema_ref:
            entry["request"] = schema_summary(request_schema_ref)
        response_schema_ref = row.get("response_schema_ref")
        if isinstance(response_schema_ref, str) and response_schema_ref:
            entry["response"] = schema_summary(response_schema_ref)
        if "request" in entry or "response" in entry:
            operations.append(entry)

    payload = {

        "generated_from": [
            "registry/contract-registry.json",
            "schemas/*.schema.json"
        ],
        "generated_by": "tools/artifact_pipeline.py",
        "description": "Generated DTO index for registered operations with request_schema_ref/response_schema_ref. JSON Schema files remain the canonical source; this report is a machine-readable summary for SDK/conformance tooling and prose drift review.",
        "operations": operations,
    }
    return payload


def profile_summary_text() -> str:
    data = load_json(PROFILE_REGISTRY_PATH)
    if not isinstance(data, dict):
        raise SystemExit("invalid conformance profile registry")
    implementation_profiles = data.get("implementation_profiles", [])
    deployment_profiles = data.get("deployment_profiles", [])
    vector_groups = data.get("vector_groups", [])
    hardening_profiles = data.get("hardening_profiles", [])
    profile_requirements = data.get("profile_requirements", {})
    return (
        "profile summary: "
        f"{len(implementation_profiles)} implementation, "
        f"{len(deployment_profiles)} deployment, "
        f"{len(vector_groups)} vector-group, "
        f"{len(hardening_profiles)} hardening, "
        f"{len(profile_requirements)} requirement blocks"
    )


def registry_diff_summary_text() -> str:
    drifts = check_derived_registry_views()
    if not drifts:
        return "registry diff: clean"
    return f"registry diff: {len(drifts)} generated artifact drift(s)"


def print_contract_status() -> None:
    print("contract policy: active-contract checks only")
    print(profile_summary_text())
    print(registry_diff_summary_text())


def write_derived_registry_views() -> None:
    for path, payload in generated_registry_payloads(load_contract_registry()).items():
        path.write_text(dump_json(payload), encoding="utf-8", newline="\n")
        print(f"updated {path.relative_to(ROOT).as_posix()}")


def profiles_dependency_graph_payload(profiles: dict[str, Any]) -> dict[str, Any]:
    requirements = profiles.get("profile_requirements")
    if not isinstance(requirements, dict):
        raise SystemExit("conformance-profiles.json missing profile_requirements")
    nodes = sorted(
        profile_id for profile_id in requirements if isinstance(profile_id, str)
    )
    edge_tuples: set[tuple[str, str, str]] = set()
    for profile_id in nodes:
        requirement = requirements.get(profile_id)
        if not isinstance(requirement, dict):
            continue
        for field, kind in (
            ("inherits", "inherits"),
            ("depends_on", "depends_on"),
            ("mutually_exclusive_with", "mutually_exclusive_with"),
        ):
            targets = requirement.get(field, [])
            if not isinstance(targets, list):
                continue
            for target in targets:
                if isinstance(target, str):
                    edge_tuples.add((profile_id, kind, target))
    edges = [
        {"from": source, "to": target, "kind": kind}
        for source, kind, target in sorted(edge_tuples)
    ]
    return {
        "description": (
            "Generated DAG view of profile inheritance / dependency / mutual-exclusion edges. "
            "Derived from profile_requirements[<profile_id>].{inherits, depends_on, mutually_exclusive_with} "
            "in conformance-profiles.json. Consumed by zh/conformance/conformance-profiles.md §2.1 visualization tooling. "
            "Profiles whose only relationship is to be claimable on their own (no inherits / depends_on / mutually_exclusive_with) "
            "MAY be omitted from the edges[] list; they still appear in nodes[]."
        ),
        "edge_kinds": {
            "inherits": "A profile that inherits another transitively re-declares its operation_requirements / required_event_kinds / required_schemas / required_capability_actions. Inheritance edges are transitive and form a DAG (no cycles).",
            "depends_on": "A profile that depends_on another MUST be claimed alongside that target profile; absence of the target MUST cause the claimant to be treated as unsupported.",
            "mutually_exclusive_with": "Profiles linked by this edge MUST NOT be claimed together; reducer / discovery MUST reject the combination (typically with reason_code conflicting_*_profiles).",
        },
        "nodes": nodes,
        "edges": edges,
    }


def write_operation_schema_index() -> None:
    OPERATION_SCHEMA_INDEX_PATH.parent.mkdir(parents=True, exist_ok=True)
    OPERATION_SCHEMA_INDEX_PATH.write_text(
        dump_json(operation_schema_index_payload(load_contract_registry())),
        encoding="utf-8",
        newline="\n",
    )
    print(f"updated {OPERATION_SCHEMA_INDEX_PATH.relative_to(ROOT).as_posix()}")


def check_public_registry_snapshot() -> list[str]:
    tracked = subprocess.run(
        ["git", "ls-files", "--", "site/public/v1/contract-registry-*.json"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if tracked.returncode != 0:
        return [f"cannot inspect tracked site registry copies: {tracked.stderr.strip()}"]
    return [
        f"{path} must be generated by the site build from the canonical registry"
        for path in tracked.stdout.splitlines()
    ]


def check_derived_registry_views() -> list[str]:
    errors: list[str] = []
    for path, payload in generated_registry_payloads(load_contract_registry()).items():
        expected = dump_json(payload)
        if not path.exists():
            errors.append(f"missing generated registry {path.relative_to(ROOT).as_posix()}")
            continue
        actual = path.read_text(encoding="utf-8")
        if actual != expected:
            errors.append(
                f"generated registry drift: {path.relative_to(ROOT).as_posix()} (run python tools/artifact_pipeline.py generate)"
            )
    return errors


def check_operation_schema_index() -> list[str]:
    errors: list[str] = []
    expected = dump_json(operation_schema_index_payload(load_contract_registry()))
    if not OPERATION_SCHEMA_INDEX_PATH.exists():
        errors.append(
            f"missing operation schema index {OPERATION_SCHEMA_INDEX_PATH.relative_to(ROOT).as_posix()} "
            "(run python tools/artifact_pipeline.py generate)"
        )
        return errors
    actual = OPERATION_SCHEMA_INDEX_PATH.read_text(encoding="utf-8")
    if actual != expected:
        errors.append(
            f"operation schema index drift: {OPERATION_SCHEMA_INDEX_PATH.relative_to(ROOT).as_posix()} "
            "(run python tools/artifact_pipeline.py generate)"
        )
    return errors


def run_lint() -> int:
    result = subprocess.run([sys.executable, "-m", LINT_MODULE], cwd=ROOT)
    return result.returncode


def run_prose_lint(strict: bool = False) -> int:
    result = subprocess.run([sys.executable, str(PROSE_LINT_SCRIPT), *(["--strict"] if strict else [])], cwd=ROOT)
    return result.returncode


def run_fixture_digest_check() -> int:
    result = subprocess.run([sys.executable, str(FIXTURE_DIGEST_SCRIPT)], cwd=ROOT)
    return result.returncode


def run_session_grant_kat_check() -> int:
    result = subprocess.run([sys.executable, str(SESSION_GRANT_KAT_SCRIPT)], cwd=ROOT)
    return result.returncode


def run_sdk_conformance_claim_check() -> int:
    result = subprocess.run(
        [sys.executable, str(SDK_CONFORMANCE_CLAIM_SCRIPT), "--check"], cwd=ROOT
    )
    return result.returncode


def run_contact_current_contract_check() -> int:
    return subprocess.run([sys.executable, "-B", "-m", "unittest", "tools.checks.check_contact_current_contract"], cwd=ROOT).returncode


def run_contact_round_kat_check() -> int:
    result = subprocess.run([sys.executable, str(CONTACT_ROUND_KAT_SCRIPT)], cwd=ROOT)
    return result.returncode


def run_handle_claim_kat_check() -> int:
    result = subprocess.run([sys.executable, str(HANDLE_CLAIM_KAT_SCRIPT)], cwd=ROOT)
    return result.returncode


def run_content_bound_event_id_check() -> int:
    result = subprocess.run([sys.executable, str(CONTENT_BOUND_EVENT_ID_SCRIPT)], cwd=ROOT)
    return result.returncode


def run_applet_delivery_authentication_kat_check() -> int:
    result = subprocess.run(
        [sys.executable, str(APPLET_DELIVERY_AUTH_KAT_SCRIPT)], cwd=ROOT
    )
    return result.returncode


def run_approval_signature_kat_check() -> int:
    result = subprocess.run([sys.executable, str(APPROVAL_SIGNATURE_KAT_SCRIPT)], cwd=ROOT)
    return result.returncode


def run_key_backup_hardening_kat_check() -> int:
    independent = subprocess.run([sys.executable, str(ROOT / "tools/generators/generate_key_backup_passphrase_kat.py"), "--check"], cwd=ROOT)
    if independent.returncode:
        return independent.returncode
    result = subprocess.run(["node", str(KEY_BACKUP_HARDENING_KAT_SCRIPT), "--check"], cwd=ROOT)
    return result.returncode




def run_operation_completeness_report() -> int:
    result = subprocess.run(
        [sys.executable, str(COMPLETENESS_REPORT_SCRIPT)], cwd=ROOT
    )
    return result.returncode


def run_payload_validator_profile_check() -> int:
    result = subprocess.run(
        [sys.executable, str(PAYLOAD_VALIDATOR_PROFILE_SCRIPT)], cwd=ROOT
    )
    return result.returncode


def run_event_kind_vector_gap_check() -> int:
    result = subprocess.run([sys.executable, str(EVENT_KIND_VECTOR_GAP_SCRIPT)], cwd=ROOT)
    return result.returncode


def run_property_presence_manifest() -> int:
    result = subprocess.run(
        [sys.executable, str(PRESENCE_MANIFEST_SCRIPT)], cwd=ROOT
    )
    return result.returncode


def run_schema_consumer_coverage() -> int:
    result = subprocess.run(
        [sys.executable, str(SCHEMA_COVERAGE_SCRIPT)], cwd=ROOT
    )
    return result.returncode


def run_operation_string_classification() -> int:
    result = subprocess.run(
        [sys.executable, str(OPERATION_STRING_CLASSIFICATION_SCRIPT)], cwd=ROOT
    )
    return result.returncode


def run_operation_string_classification_test() -> int:
    result = subprocess.run(
        [sys.executable, str(OPERATION_STRING_CLASSIFICATION_TEST)], cwd=ROOT
    )
    return result.returncode


def run_long_text_schema_test() -> int:
    result = subprocess.run(
        [sys.executable, "-m", "unittest", "tools.checks.check_long_text_schema",
         "tools.checks.check_private_transfer_schema",
         "tools.checks.check_encrypted_envelope_schema",
         "tools.checks.check_agent_direct_authorization_schema"], cwd=ROOT
    )
    return result.returncode


def run_schema_constructability_test() -> int:
    result = subprocess.run(
        [sys.executable, "-m", "unittest", "tools.checks.check_schema_constructability_lint",
         "tools.checks.check_forbidden_wire_contexts", "tools.checks.check_agent_runtime_contract"],
        cwd=ROOT,
    )
    return result.returncode


def run_mls_creator_bootstrap_transaction_test() -> int:
    result = subprocess.run(
        [sys.executable, "-m", "unittest",
         "tools.checks.check_mls_creator_bootstrap_transaction_lint"],
        cwd=ROOT,
    )
    return result.returncode


def run_operation_closure_locks(mode: str) -> int:
    result = subprocess.run(
        [sys.executable, str(OPERATION_CLOSURE_LOCK_SCRIPT), mode], cwd=ROOT
    )
    return result.returncode


def run_cursor_negative_fixture_check() -> int:
    result = subprocess.run(
        [sys.executable, str(CURSOR_NEGATIVE_FIXTURE_SCRIPT)], cwd=ROOT
    )
    return result.returncode


def run_vector_registry_traceability_check() -> int:
    result = subprocess.run(
        [sys.executable, str(VECTOR_REGISTRY_TRACEABILITY_SCRIPT)], cwd=ROOT
    )
    return result.returncode


def synchronize_release_readiness_counts(root: Path) -> None:
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from tools.artifact_lint.core import Lint, parse_json_file, read_text
    from tools.artifact_lint.foundation import check_registries
    from tools.artifact_lint.prose import release_readiness_counts, render_release_readiness_counts

    # The preceding generation phase may have changed the registries read by lint.
    parse_json_file.cache_clear()
    read_text.cache_clear()
    lint = Lint()
    known = check_registries(lint)
    if lint.errors:
        raise ValueError("cannot derive release-readiness counts from invalid registries:\n" + "\n".join(lint.errors))
    path = root / "spec" / "v1" / "zh" / "overview" / "release-readiness.md"
    text = path.read_text(encoding="utf-8")
    updated = render_release_readiness_counts(text, release_readiness_counts(known, load_json(PROFILE_REGISTRY_PATH)))
    if text != updated:
        path.write_text(updated, encoding="utf-8", newline="\n")


# Ordered after registry projection. Inputs and outputs are relative to fixtures/
# except repository-relative paths beginning with tools/ or spec/.
FIXTURE_BUILD = (
    ("generate_call_current_fixture", ("spec/v1/artifacts/registry/contract-registry.json",), ("call-current",)),
    ("generate_contact_current_fixture", ("contact-round-kat.json",), ("contact-current-state",)),
    ("generate_reaction_current_fixture", (), ("reaction-authority-order",)),
    ("regenerate_applet_management_source_fixture",
     ("managed-governance-fixture.json", "applet-registration-epoch-fixture.json",
      "event-acceptance-fixture.json", "approval-signature-kat-fixture.json",
      "tools/data/applet-management-scenarios.json"), ("applet-management-source",)),
    ("regenerate_realm_actor_fixture", (), ("realm-actor-signature-kat",)),
    ("regenerate_recovery_transcript_fixture", ("keypackage-write-transcript-fixture.json",), ("recovery-transcript",)),
    ("regenerate_detached_object_signature_kat", ("resolution-commitment-fixture.json",), ("detached-object-signature-kat",)),
    ("generate_mimi_key_material_fixture",
     ("keypackage-lifecycle-fixture.json", "mls-keypackage-endpoint-kat-fixture.json"), ("mimi-key-material-claim",)),
    ("generate_published_did_registration_fixture",
     ("pcr-genesis-fixture.json", "content-bound-event-id-fixture.json"), ("published-did-registration",)),
    ("regenerate_mls_governance_binding_fixture", (), ("mls-governance-binding-closure",)),
    ("regenerate_agent_authority_evidence_fixture",
     ("tools/generators/lib/agent-station-history.json", "tools/generators/lib/agent-controller-history.json",
      "crypto-signature-fixture.json", "spec/v1/artifacts/registry/proof-context-registry.json"),
     ("agent-authority-evidence",)),
    ("generate_content_history_fixture",
     ("mls-governance-binding-closure-fixture.json", "tools/data/registries/content-history-public-wire.json"),
     ("content-history", "content-backup-source")),
    ("regenerate_realm_actor_backup_fixture", ("content-history-fixture.json",), ("realm-actor-content-backup",)),
)


# Mixed documents are both inputs and targets. Verify their derived regions
# after complete fixtures exist, without replacing authored sections.
MIXED_BUILD = (
    ("generate_account_data_kat", ("account-data-cas-convergence",)),
    ("generate_key_backup_passphrase_kat", ("key-backup-hardening",)),
    ("generate_signal_endpoint_fixture", ("arkret-private-kdf",)),
    ("regenerate_controller_gate_basis_fixture", ("account-status-issuer-ledger",)),
    ("regenerate_crypto_signature_fixture", ("crypto-signature", "event-acceptance")),
    ("regenerate_did_webvh_witness_fixture", ("did-webvh-witness",)),
    ("regenerate_human_pcr_registration_anchor", ("content-bound-event-id", "pcr-genesis")),
    ("regenerate_keypackage_write_transcript_fixture", ("keypackage-write-transcript",)),
    ("regenerate_mls_timeout_compensation", ("mls-roster-authority", "crypto-signature")),
    ("regenerate_named_primitive_fixtures", ("applet-registration-epoch", "encoding", "blob-content-key",
                                             "mls-roster-client-roles", "websocket-binding",
                                             "expected-state-digest-kat", "did-binding-digest")),
    ("regenerate_resolution_commitments", ("resolution-commitment", "pcr-genesis")),
    ("regenerate_foreign_human_signer_transcript", ("signer-key-historical-coordinate",)),
    ("regenerate_session_grant_fixture", ("session-grant-issuance",)),
    ("regenerate_sdk_conformance_claim", ("sdk-conformance-claim",)),
    ("regenerate_fixture_digests", ("auth-session-proof", "encoding")),
)


def check_mixed_derivations() -> None:
    for module, names in MIXED_BUILD:
        for path in fixture_outputs(names):
            if not path.is_file():
                raise ValueError(f"{module}: missing input {path}")
        subprocess.run([sys.executable, "-B", "-m", f"tools.generators.{module}", "--check"],
                       cwd=ROOT, check=True)
    # This report is informational. It has no published file target.
    subprocess.run([sys.executable, "-B", "-m", "tools.generators.generate_did_representation_report"],
                   cwd=ROOT, stdout=subprocess.DEVNULL, check=True)


def fixture_outputs(names):
    return tuple(ARTIFACTS / "fixtures" / f"{name}-fixture.json" for name in names)


def generated_outputs() -> tuple[Path, ...]:
    """Fully derived files only. Mixed documents remain inputs and are diffed."""
    return (
        *generated_registry_payloads(load_contract_registry()),
        OPENAPI_PATH,
        OPERATION_SCHEMA_INDEX_PATH,
        *(output for _, _, names in FIXTURE_BUILD for output in fixture_outputs(names)),
    )


def generate_fixtures():
    for module, inputs, names in FIXTURE_BUILD:
        for name in inputs:
            path = (ROOT if "/" in name else ARTIFACTS / "fixtures") / name
            if not path.is_file():
                raise SystemExit(f"{module}: missing input {path}")
        subprocess.run([sys.executable, "-B", "-m", f"tools.generators.{module}"],
                       cwd=ROOT, check=True)
        for path in fixture_outputs(names):
            if not path.is_file():
                raise SystemExit(f"{module}: missing output {path}")


def cmd_generate(_: argparse.Namespace) -> int:
    from tools.generators.common_object_matrix import synchronize
    synchronize(ROOT)
    synchronize_event_admission(ROOT, check=False)
    write_capability_action_derivations()
    write_id_wire_form_derivations()
    write_openapi_projection()
    closure_status = run_operation_closure_locks("generate")
    write_derived_registry_views()
    synchronize_device_authorization(ROOT, check=False)
    synchronize_http_operation_table(ROOT, check=False)
    synchronize_release_readiness_counts(ROOT)
    write_operation_schema_index()
    generate_fixtures()
    check_mixed_derivations()
    print_contract_status()
    return verdict(
        "generate",
        [
            name
            for name, status in (("operation closure locks", closure_status),)
            if status
        ],
    )


def verdict(command: str, failed: Sequence[str]) -> int:
    """Print the pass/fail verdict as the very last line and return the status.

    Every step here streams its own output, and the steps that run last happen
    to end on reassuring lines ("0 error(s), 0 warning(s)", "registry diff:
    clean") even when an earlier step already failed. Reading the tail — by eye
    or through `| tail` — then reports green on a run that exits non-zero. The
    verdict repeats the outcome after everything else has spoken, so the last
    line is always the answer.
    """
    if failed:
        print(f"FAILED: {command}: {len(failed)} failing step(s): {', '.join(failed)}")
        return 1
    print(f"PASSED: {command}: all steps clean")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    check_mixed_derivations()
    errors = check_capability_action_derivations()
    try:
        synchronize_event_admission(ROOT, check=True)
    except ValueError as exc:
        errors.append(str(exc))
    try:
        synchronize_device_authorization(ROOT, check=True)
        synchronize_http_operation_table(ROOT, check=True)
    except ValueError as exc:
        errors.append(str(exc))
    errors.extend(check_id_wire_form_derivations())
    errors.extend(check_openapi_projection())
    errors.extend(check_derived_registry_views())
    errors.extend(check_operation_schema_index())
    errors.extend(check_public_registry_snapshot())
    errors.extend(check_classification_discipline())
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        print("contract policy: active-contract checks only")
        print(profile_summary_text())
        print(f"registry diff: {len(errors)} pre-lint pipeline error(s)")
        return verdict("check", ["pre-lint pipeline"])
    print_contract_status()
    runners = {
        "public_type_semantics": lambda: subprocess.run([sys.executable, "-m", "unittest", "tools.checks.check_semantic_naming", "tools.checks.check_public_type_duplicates_suite"], cwd=ROOT).returncode,
        "realm_actor_contract": lambda: subprocess.run([sys.executable, "-m", "tools.checks.check_realm_actor_contract"], cwd=ROOT).returncode,
        "realm_actor_content_backup_contract": lambda: subprocess.run([sys.executable, "-B", "-m", "tools.checks.check_realm_actor_backup_contract"], cwd=ROOT).returncode,
        "applet_management_source_contract": lambda: subprocess.run([sys.executable, "-m", "tools.checks.check_applet_management_source"], cwd=ROOT).returncode,
        "applet_device_scope_contract": lambda: subprocess.run([sys.executable, "-m", "tools.checks.check_applet_device_scope_contract"], cwd=ROOT).returncode,
        "managed_governance_contract": lambda: subprocess.run([sys.executable, "-m", "tools.checks.check_managed_governance_contract"], cwd=ROOT).returncode,
        "authority_commit_protocol": lambda: subprocess.run([sys.executable, "-m", "tools.checks.check_authority_commit_protocol"], cwd=ROOT).returncode,
        "state_family_writer_gate": lambda: subprocess.run([sys.executable, "-m", "unittest", "tools.checks.check_state_family_writer_gate"], cwd=ROOT).returncode,
        "current_principal_schema": lambda: subprocess.run([sys.executable, str(ROOT / "tools/checks/check_current_principal_schema.py")], cwd=ROOT).returncode,
        "operation_closure_locks": lambda: run_operation_closure_locks("check"),
        "operation_completeness_report": lambda: run_operation_completeness_report(),
        "payload_validator_profile": run_payload_validator_profile_check,
        "event_kind_vector_gap": run_event_kind_vector_gap_check,
        "property_presence_manifest": lambda: run_property_presence_manifest(),
        "schema_consumer_coverage": lambda: run_schema_consumer_coverage(),
        "operation_string_classification": lambda: run_operation_string_classification(),
        "operation_string_classification_test": run_operation_string_classification_test,
        "long_text_schema_test": run_long_text_schema_test,
        "schema_constructability_test": run_schema_constructability_test,
        "creator_bootstrap_transaction_test": run_mls_creator_bootstrap_transaction_test,
        "fixture_digests": run_fixture_digest_check,
        "vector_registry_traceability": run_vector_registry_traceability_check,
        "session_grant_kat": run_session_grant_kat_check,
        "content_history_contract": lambda: subprocess.run([sys.executable, "-B", "-m", "unittest", "tools.checks.check_content_history_contract"], cwd=ROOT).returncode,
        "recovery_scope_followup": lambda: subprocess.run([sys.executable, "-B", "-m", "unittest", "tools.checks.check_recovery_scope_followup"], cwd=ROOT).returncode,
        "realm_invite_link_contract": lambda: subprocess.run([sys.executable, "-B", "tools/checks/check_realm_invite_link_contract.py"],cwd=ROOT).returncode,
        "sdk_conformance_claim": run_sdk_conformance_claim_check,
        "contact_round_kat": run_contact_round_kat_check,
        "contact_current_contract": run_contact_current_contract_check,
        "commit_artifact_challenge_contract": lambda: subprocess.run(
            [sys.executable, "-B", "-m", "unittest", "tools.checks.check_commit_artifact_challenge_contract"],
            cwd=ROOT,
        ).returncode,
        "mimi_key_material_claim_contract": lambda: subprocess.run([sys.executable, "-B", "-m", "unittest", "tools.checks.check_mimi_key_material_claim_contract"], cwd=ROOT).returncode,
        "mimi_submit_contract": lambda: subprocess.run([sys.executable, "-B", "-m", "unittest", "tools.checks.check_mimi_submit_contract"], cwd=ROOT).returncode,
        "key_transparency_contract": lambda: subprocess.run([sys.executable, "-B", "-m", "unittest", "tools.checks.check_key_transparency_contract"], cwd=ROOT).returncode,
        "contract_rejection_regressions": lambda: subprocess.run(
            [sys.executable, "-B", "-m", "unittest",
             "tools.checks.check_collection_verb_grammar",
             "tools.checks.check_identifier_classification_examples",
             "tools.checks.check_http_contract_projection",
             "tools.checks.check_message_authoring_content_binding",
             "tools.checks.check_mls_first_join_claim",
             "tools.checks.check_poll_close_contract",
             "tools.checks.check_release_blocking_event_behavior",
             "tools.checks.check_object_member_source_gates",
             "tools.checks.check_scoped_identifier_handles"], cwd=ROOT,
        ).returncode,
        "mls_join_finality_contract": lambda: subprocess.run([sys.executable, "-B", "-m", "unittest", "tools.checks.check_mls_join_finality_contract"], cwd=ROOT).returncode,
        "published_did_registration_contract": lambda: subprocess.run([sys.executable, "-B", "-m", "unittest", "tools.checks.check_published_did_registration_contract"], cwd=ROOT).returncode,
        "handle_claim_kat": run_handle_claim_kat_check,
        "content_bound_event_id_kat": run_content_bound_event_id_check,
        "applet_delivery_authentication_kat": run_applet_delivery_authentication_kat_check,
        "approval_signature_kat": run_approval_signature_kat_check,
        "key_backup_hardening_kat": run_key_backup_hardening_kat_check,
        "cursor_negative_fixture": run_cursor_negative_fixture_check,
        "artifact_lint": run_lint,
        "prose_lint": lambda: run_prose_lint(getattr(args, "strict", False)),
    }
    try:
        checks = registered_runners("artifact_check", runners)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"release tool manifest: {exc}", file=sys.stderr)
        return verdict("check", ["release tool manifest"])
    failed = [name for name, check in checks if check()]
    return verdict("check", failed)


def cmd_snapshot(_: argparse.Namespace) -> int:
    return subprocess.run(
        ["node", "site/scripts/gen-public-catalog.mjs"], cwd=ROOT, check=False,
    ).returncode


def cmd_refresh_operation_closure_locks(_: argparse.Namespace) -> int:
    status = run_operation_closure_locks("refresh-candidate")
    return verdict("refresh-operation-closure-locks", ["operation closure locks"] if status else [])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    generate_parser = subparsers.add_parser(
        "generate",
        help="regenerate derived registry views from contract-registry.json",
    )
    generate_parser.set_defaults(func=cmd_generate)

    check_parser = subparsers.add_parser(
        "check",
        help="check generated registries and run artifact lint",
    )
    check_parser.set_defaults(func=cmd_check)
    check_parser.add_argument("--strict", action="store_true", help="fail on prose warnings within this pipeline")

    snapshot_parser = subparsers.add_parser(
        "snapshot",
        help="generate the version-pinned site registry snapshot under site/public/v1",
    )
    snapshot_parser.set_defaults(func=cmd_snapshot)

    refresh_closure_parser = subparsers.add_parser(
        "refresh-operation-closure-locks",
        help=(
            "explicitly replace operation closure locks while the canonical "
            "spec release tag is candidate"
        ),
    )
    refresh_closure_parser.set_defaults(func=cmd_refresh_operation_closure_locks)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
