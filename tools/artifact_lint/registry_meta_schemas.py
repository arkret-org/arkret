"""Declarative Draft 2020-12 meta-schema validation for all canonical and derived registries."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from .core import ARTIFACTS, TOOLS_ROOT, Lint, load_json, parse_json_file, schema_format_checker

META_SCHEMAS_DIR = TOOLS_ROOT / "data" / "meta-schemas"

REGISTRY_META_SCHEMA_BINDINGS: tuple[tuple[str, str, str], ...] = (
    # Canonical contract catalog and its five derived views
    ("registry/contract-registry.json", "contract-registry.schema.json", "#"),
    ("registry/event-kind-registry.json", "contract-registry.schema.json", "#/$defs/event_kind_registry"),
    ("registry/operation-registry.json", "contract-registry.schema.json", "#/$defs/derived_operation_registry"),
    ("registry/schema-registry.json", "contract-registry.schema.json", "#/$defs/schema_registry"),
    ("registry/id-kind-registry.json", "contract-registry.schema.json", "#/$defs/id_kind_registry"),
    ("registry/capability-action-registry.json", "contract-registry.schema.json", "#/$defs/capability_action_registry"),
    # Operations, errors, service kinds, and manifest
    ("registry/registry-manifest.json", "operations-and-errors-registries.schema.json", "#/$defs/registry_manifest"),
    ("registry/error-code-registry.json", "operations-and-errors-registries.schema.json", "#/$defs/error_code_registry"),
    ("registry/operations-error-mapping.json", "operations-and-errors-registries.schema.json", "#/$defs/operations_error_mapping"),
    ("registry/service-kind-registry.json", "operations-and-errors-registries.schema.json", "#/$defs/service_kind_registry"),
    # Cryptographic suites, MLS, and proof contexts
    ("registry/aead-profile-registry.json", "crypto-and-proof-registries.schema.json", "#/$defs/aead_profile_registry"),
    ("registry/content-encryption-registry.json", "crypto-and-proof-registries.schema.json", "#/$defs/content_encryption_registry"),
    ("registry/digest-suite-registry.json", "crypto-and-proof-registries.schema.json", "#/$defs/digest_suite_registry"),
    ("registry/exporter-label-registry.json", "crypto-and-proof-registries.schema.json", "#/$defs/exporter_label_registry"),
    ("registry/hpke-suite-registry.json", "crypto-and-proof-registries.schema.json", "#/$defs/hpke_suite_registry"),
    ("registry/keypackage-capability-registry.json", "crypto-and-proof-registries.schema.json", "#/$defs/keypackage_capability_registry"),
    ("registry/mls-ciphersuite-registry.json", "crypto-and-proof-registries.schema.json", "#/$defs/mls_ciphersuite_registry"),
    (
        "registry/mls-creator-bootstrap-transaction-registry.json",
        "crypto-and-proof-registries.schema.json",
        "#/$defs/mls_creator_bootstrap_transaction_registry",
    ),
    ("registry/mls-extension-registry.json", "crypto-and-proof-registries.schema.json", "#/$defs/mls_extension_registry"),
    ("registry/proof-context-registry.json", "crypto-and-proof-registries.schema.json", "#/$defs/proof_context_registry"),
    ("registry/signature-alg-registry.json", "crypto-and-proof-registries.schema.json", "#/$defs/signature_alg_registry"),
    # Identity, account status, applet, and agent authority registries
    ("registry/account-data-key-registry.json", "identity-and-authority-registries.schema.json", "#/$defs/account_data_key_registry"),
    (
        "registry/account-status-replica-decision-table.json",
        "identity-and-authority-registries.schema.json",
        "#/$defs/account_status_replica_decision_table",
    ),
    ("registry/agent-runtime-scope-registry.json", "identity-and-authority-registries.schema.json", "#/$defs/agent_runtime_scope_registry"),
    (
        "registry/applet-managed-authority-registry.json",
        "identity-and-authority-registries.schema.json",
        "#/$defs/applet_managed_authority_registry",
    ),
    ("registry/authority-set-policy-registry.json", "identity-and-authority-registries.schema.json", "#/$defs/authority_set_policy_registry"),
    ("registry/did-freshness-profile-registry.json", "identity-and-authority-registries.schema.json", "#/$defs/did_freshness_profile_registry"),
    ("registry/owned-agent-authority-registry.json", "identity-and-authority-registries.schema.json", "#/$defs/owned_agent_authority_registry"),
    # Model, wire guards, payload validators, redaction, reducer paths, relations, and strings
    ("registry/forbidden-wire-fields.json", "model-and-wire-registries.schema.json", "#/$defs/forbidden_wire_fields"),
    (
        "registry/payload-validator-profile-registry.json",
        "model-and-wire-registries.schema.json",
        "#/$defs/payload_validator_profile_registry",
    ),
    ("registry/redactable-field-registry.json", "model-and-wire-registries.schema.json", "#/$defs/redactable_field_registry"),
    ("registry/reducer-managed-path-registry.json", "model-and-wire-registries.schema.json", "#/$defs/reducer_managed_path_registry"),
    ("registry/relation-kind-registry.json", "model-and-wire-registries.schema.json", "#/$defs/relation_kind_registry"),
    ("registry/string-profile-registry.json", "model-and-wire-registries.schema.json", "#/$defs/string_profile_registry"),
    # Conformance profiles, test material, and vector registry
    ("registry/test-material-registry.json", "conformance-and-vectors-registries.schema.json", "#/$defs/test_material_registry"),
    ("registry/vector-registry.json", "conformance-and-vectors-registries.schema.json", "#/$defs/vector_registry"),
    ("profiles/conformance-profiles.json", "conformance-and-vectors-registries.schema.json", "#/$defs/conformance_profiles"),
)


@lru_cache(maxsize=1)
def _meta_schema_registry() -> Registry:
    resources = []
    for schema_path in sorted(META_SCHEMAS_DIR.glob("*.schema.json")):
        contents = parse_json_file(schema_path.resolve())
        Draft202012Validator.check_schema(contents)
        schema_id = contents.get("$id")
        if not isinstance(schema_id, str) or not schema_id:
            raise ValueError(f"{schema_path}: meta-schema must declare non-empty $id")
        resources.append((schema_id, Resource.from_contents(contents)))
    return Registry().with_resources(resources).crawl()


@lru_cache(maxsize=64)
def meta_schema_validator(meta_schema_file: str, fragment: str = "#") -> Draft202012Validator:
    schema_path = (META_SCHEMAS_DIR / meta_schema_file).resolve()
    contents = parse_json_file(schema_path)
    root_id = contents["$id"]
    ref = root_id if fragment in {"", "#"} else f"{root_id}{fragment}"
    wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": ref,
    }
    return Draft202012Validator(
        wrapper,
        registry=_meta_schema_registry(),
        format_checker=schema_format_checker(),
    )


def validate_registry_document(
    artifact_rel_path: str,
    document: Any,
) -> list[str]:
    binding = next(
        ((meta_file, fragment) for target, meta_file, fragment in REGISTRY_META_SCHEMA_BINDINGS if target == artifact_rel_path),
        None,
    )
    if binding is None:
        return [f"no declarative meta-schema binding registered for {artifact_rel_path}"]
    meta_file, fragment = binding
    validator = meta_schema_validator(meta_file, fragment)
    errors = sorted(
        validator.iter_errors(document),
        key=lambda err: ([str(p) for p in err.absolute_path], err.message),
    )
    formatted: list[str] = []
    for err in errors[:20]:
        pointer = "/" + "/".join(str(part) for part in err.absolute_path) if err.absolute_path else "/"
        formatted.append(f"meta-schema {meta_file}{fragment} violation at {pointer}: {err.message}")
    return formatted


def check_registry_meta_schemas(lint: Lint) -> None:
    """Validate every canonical/derived registry and conformance-profiles against Draft 2020-12 meta-schemas."""
    bound_files = {target for target, _, _ in REGISTRY_META_SCHEMA_BINDINGS}
    actual_files = {
        f"registry/{path.name}"
        for path in sorted((ARTIFACTS / "registry").glob("*.json"))
    } | {"profiles/conformance-profiles.json"}

    for missing in sorted(actual_files - bound_files):
        lint.fail(ARTIFACTS / missing, f"missing declarative meta-schema binding for {missing}")
    for stale in sorted(bound_files - actual_files):
        lint.fail(META_SCHEMAS_DIR, f"stale declarative meta-schema binding for {stale}")

    try:
        _meta_schema_registry()
    except Exception as exc:
        lint.fail(META_SCHEMAS_DIR, f"invalid Draft 2020-12 meta-schema graph: {exc}")
        return

    for artifact_rel, meta_file, fragment in REGISTRY_META_SCHEMA_BINDINGS:
        target_path = ARTIFACTS / artifact_rel
        if not target_path.is_file():
            lint.fail(target_path, "bound registry artifact does not exist")
            continue
        meta_path = META_SCHEMAS_DIR / meta_file
        if not meta_path.is_file():
            lint.fail(meta_path, f"referenced meta-schema file does not exist for {artifact_rel}")
            continue
        document = load_json(lint, target_path)
        if document is None:
            continue
        for message in validate_registry_document(artifact_rel, document):
            lint.fail(target_path, message)
