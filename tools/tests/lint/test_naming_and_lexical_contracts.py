"""Consolidated naming, lexical, semantic, HTTP, and self-describing schema contract tests."""

from __future__ import annotations

import copy
import json
import re
import unittest
from pathlib import Path
from unittest import mock

from tools.artifact_lint import http_naming, naming, naming_contracts as nc
from tools.artifact_lint.core import ARTIFACTS, ROOT, Lint, load_json
from tools.checks import check_naming_coverage, check_operation_string_classification
from tools.generators.generate_did_representation_report import build_report

NAMING_DATA_DIR = ROOT / "tools" / "data" / "naming"


def _build_compliant_virtual_extension_schema() -> dict:
    """Build a brand-new extension schema requiring zero off-schema allowlist edits."""
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://arkret.org/v1/schemas/applet-extension-probe.schema.json",
        "title": "AppletExtensionProbe",
        "description": "In-memory probe schema proving zero-allowlist self-describing naming compliance.",
        "type": "object",
        "x-arkret-domain-object": True,
        "additionalProperties": False,
        "required": [
            "probe_id",
            "slug",
            "probe_slug",
            "display_name",
            "description",
            "issuer_did",
            "recipient_id",
            "audience",
            "execution_mode",
            "isolation_class",
            "participant_role",
            "media_type",
            "is_verified",
            "pinned",
            "active",
            "pending",
            "export_allowed",
            "signature_required",
            "attestation_present",
            "all_probes",
            "retry_count",
            "timeout_ms",
            "payload_bytes",
            "schema_revision",
            "listen_port",
            "window_step",
            "allowed_origins",
            "probes",
            "ancestry",
            "callback_url",
            "manifest_uri",
            "widget_origin",
            "external_trace_id",
            "correlation_key_id",
            "verification_evidence",
            "external_carrier",
            "created_by",
            "created_at",
        ],
        "properties": {
            "probe_id": {
                "$ref": "./common-ids.schema.json#/$defs/applet_id",
            },
            "slug": {
                "type": "string",
                "pattern": "^[a-z][a-z0-9-]{1,62}$",
                "x-arkret-slug-entity": "probe",
            },
            "probe_slug": {
                "type": "string",
                "pattern": "^[a-z][a-z0-9-]{1,62}$",
            },
            "display_name": {
                "type": "string",
                "minLength": 1,
                "maxLength": 128,
            },
            "description": {
                "type": "string",
                "minLength": 1,
                "maxLength": 512,
            },
            "issuer_did": {
                "$ref": "./common-ids.schema.json#/$defs/did",
                "x-arkret-did-boundary": "registration_or_binding",
            },
            "recipient_id": {
                "$ref": "./common-ids.schema.json#/$defs/did_core_id",
            },
            "audience": {
                "type": "string",
                "pattern": "^(?!ak:did_core:)[a-z][a-z0-9._:-]{2,63}$",
            },
            "execution_mode": {
                "type": "string",
                "enum": ["sandboxed", "isolated"],
            },
            "isolation_class": {
                "type": "string",
                "enum": ["strict", "standard"],
            },
            "participant_role": {
                "type": "string",
                "enum": ["initiator", "observer"],
            },
            "media_type": {
                "type": "string",
                "enum": ["application/json", "application/cbor"],
            },
            "is_verified": {"type": "boolean"},
            "pinned": {"type": "boolean"},
            "active": {"type": "boolean"},
            "pending": {"type": "boolean"},
            "export_allowed": {"type": "boolean"},
            "signature_required": {"type": "boolean"},
            "attestation_present": {
                "type": "boolean",
                "x-arkret-member-role": "presence_audit_flag",
            },
            "all_probes": {
                "type": "boolean",
                "x-arkret-member-role": "boolean_fact",
            },
            "retry_count": {
                "type": "integer",
                "minimum": 0,
                "maximum": 100,
            },
            "timeout_ms": {
                "type": "integer",
                "minimum": 0,
                "maximum": 60000,
            },
            "payload_bytes": {
                "type": "integer",
                "minimum": 0,
                "maximum": 1048576,
            },
            "schema_revision": {
                "type": "integer",
                "minimum": 1,
                "maximum": 1000,
            },
            "listen_port": {
                "type": "integer",
                "minimum": 1,
                "maximum": 65535,
            },
            "window_step": {
                "type": "integer",
                "minimum": 1,
                "maximum": 64,
                "x-arkret-member-role": "ordinal",
            },
            "allowed_origins": {
                "type": "array",
                "items": {
                    "$ref": "./string-profiles.schema.json#/$defs/https_web_origin",
                },
            },
            "probes": {
                "type": "array",
                "items": {
                    "$ref": "#/$defs/probe_item",
                },
            },
            "ancestry": {
                "type": "array",
                "x-arkret-collection-role": "ordered_path",
                "items": {
                    "$ref": "#/$defs/probe_item",
                },
            },
            "callback_url": {
                "type": "string",
                "format": "uri",
                "pattern": "^https://[^\\s]+$",
            },
            "manifest_uri": {
                "type": "string",
                "format": "uri",
            },
            "widget_origin": {
                "$ref": "./string-profiles.schema.json#/$defs/https_web_origin",
            },
            "external_trace_id": {
                "type": "string",
                "pattern": "^(?!ak:)[A-Za-z0-9_-]{1,64}$",
                "x-arkret-identifier-category": "external_system_identifier",
            },
            "correlation_key_id": {
                "type": "string",
                "pattern": "^(?!ak:)[a-z0-9_-]{1,64}$",
                "x-arkret-identifier-category": "local_correlation_handle",
                "x-arkret-identifier-role": "key_selector",
            },
            "verification_evidence": {
                "$ref": "#/$defs/probe_verification_evidence",
            },
            "external_carrier": {
                "$ref": "#/$defs/rfc_external_carrier",
            },
            "created_by": {
                "$ref": "./common-ids.schema.json#/$defs/actor_id",
            },
            "created_at": {
                "$ref": "./timestamps.schema.json#/$defs/rfc3339_utc_ms",
            },
        },
        "$defs": {
            "probe_item": {
                "type": "object",
                "x-arkret-name-role": "domain_value",
                "additionalProperties": False,
                "required": ["algorithm_name", "item_digest"],
                "properties": {
                    "algorithm_name": {
                        "type": "string",
                        "enum": ["ed25519", "ml_dsa_65"],
                    },
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64,
                        "x-arkret-member-role": "algorithm_label",
                    },
                    "item_digest": {
                        "$ref": "./common-ids.schema.json#/$defs/sha256_digest",
                    },
                },
            },
            "probe_query_request_body": {
                "type": "object",
                "x-arkret-name-role": "request_body",
                "additionalProperties": False,
                "required": ["limit", "include_diagnostics"],
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200,
                    },
                    "include_diagnostics": {
                        "type": "boolean",
                    },
                },
            },
            "probe_list_response_body": {
                "type": "object",
                "x-arkret-name-role": "response_body",
                "x-arkret-pagination": {
                    "collection_field": "probes",
                    "companion_fields": ["next_cursor", "has_more"],
                    "pagination_mode": "keyset",
                    "handle_purpose": "resume listing probes in stable revision order",
                    "frozen_scope": "applet_id and filter parameters",
                    "ack_mechanism": "stateless cursor advancement",
                    "failure_recovery_action": "restart probe listing without cursor",
                },
                "additionalProperties": False,
                "required": ["probes", "has_more"],
                "properties": {
                    "probes": {
                        "type": "array",
                        "items": {"$ref": "#/$defs/probe_item"},
                    },
                    "next_cursor": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 256,
                    },
                    "has_more": {
                        "type": "boolean",
                    },
                },
            },
            "probe_verification_evidence": {
                "type": "object",
                "x-arkret-evidence": {
                    "kind": "polymorphic_container",
                    "material_families": ["proof", "attestation"],
                },
                "additionalProperties": False,
                "required": ["evidence_kind", "statement_digest"],
                "properties": {
                    "evidence_kind": {
                        "type": "string",
                        "enum": ["proof_bundle", "hardware_attestation"],
                    },
                    "statement_digest": {
                        "$ref": "./common-ids.schema.json#/$defs/sha256_digest",
                    },
                },
            },
            "rfc_external_carrier": {
                "type": "object",
                "x-arkret-external-literal-object": {
                    "specification": "RFC 9449",
                    "anchor": "https://www.rfc-editor.org/rfc/rfc9449#section-4.2",
                    "external_properties": ["camelCaseField", "nextKeyHashes", "type"],
                },
                "additionalProperties": False,
                "required": ["type"],
                "properties": {
                    "camelCaseField": {"type": "string"},
                    "nextKeyHashes": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                    "type": {
                        "type": "string",
                        "const": "dpop+jwt",
                        "x-arkret-value-ownership": {
                            "class": "external_literal",
                            "authority": "https://www.rfc-editor.org/rfc/rfc9449#section-4.2",
                        },
                    },
                },
            },
        },
    }


def _run_all_virtual_schema_checks(
    base_docs: nc.SchemaIndex,
    probe_doc: dict,
    *,
    probe_scoped: bool = False,
) -> list[str]:
    """Run every schema-scanning naming contract check against base_docs + probe_doc in memory."""
    probe_file = "applet-extension-probe.schema.json"
    docs = nc.SchemaIndex({probe_file: probe_doc}, base=base_docs)
    lint = Lint(schema_index=docs)

    with (
        mock.patch.object(nc, "load_schema_documents", return_value=docs),
    ):
        nc.check_wire_property_name_case(lint, docs)
        nc.check_identifier_value_categories(lint)
        nc.check_identifier_role_suffix_contracts(lint)
        nc.check_collection_field_contracts(lint)
        nc.check_duration_field_units(lint)
        nc.check_slug_field_closure(lint)
        nc.check_wire_field_roles(lint)
        nc.check_policy_field_contracts(lint)
        nc.check_audit_field_contracts(lint)
        nc.check_did_boundary_annotations(lint)
        nc.check_wire_schema_no_bare_scope(lint)
        nc.check_evidence_material_annotations(lint)

    cls_docs = {f"schemas/{k}": v for k, v in docs.items()}
    cls_errors = nc.check_classification_discipline_declarative(None, schema_documents=cls_docs)
    raw_errors = list(lint.errors) + list(cls_errors)
    errors = (
        [e for e in raw_errors if probe_file in e]
        if probe_scoped
        else raw_errors
    )

    # Also run predicate, semantic-field, owner, and type/enum/member-role checks on probe_doc.
    col_reg = json.loads(nc.COLLECTION_NAMING_REGISTRY_PATH.read_text(encoding="utf-8"))
    singular_s = set(col_reg.get("singular_s_tokens", []))
    irreg = set(col_reg.get("irregular_plurals", []))
    id_reg = json.loads(nc.ID_KIND_REGISTRY_PATH.read_text(encoding="utf-8"))
    kinds = set(nc.registered_id_kinds(id_reg))

    for owner in naming.enumerate_property_owners(probe_file, probe_doc):
        ext = nc._effective_external_property_names(probe_doc, owner.pointer, owner.node)
        owned_props = {k: v for k, v in owner.node["properties"].items() if k not in ext}
        errors.extend(nc.owner_errors(docs, probe_file, owner.pointer, owned_props, kinds))
        errors.extend(
            nc.semantic_field_errors(
                docs,
                probe_file,
                owner.pointer,
                owned_props,
                owner.node,
                singular_s_tokens=singular_s,
                irregular_plurals=irreg,
            )
        )

    for occ in naming.enumerate_schema_properties(probe_file, probe_doc):
        owner_ptr = occ.pointer.rsplit("/properties/", 1)[0]
        owner_node = probe_doc if not owner_ptr else nc.resolve_json_pointer(probe_doc, "#" + owner_ptr)
        ext = nc._effective_external_property_names(probe_doc, owner_ptr, owner_node)
        if occ.name in ext:
            continue
        if naming.nc_hash_001(occ.name):
            errors.append(f"NC-HASH-001 {occ.pointer}: {occ.name}")
        if naming.nc_lexeme_001(occ.name):
            errors.append(f"NC-LEXEME-001 {occ.pointer}: {occ.name}")
        if naming.nc_code_001(occ.name):
            errors.append(f"NC-CODE-001 {occ.pointer}: {occ.name}")
        if naming.nc_set_001(occ.name):
            errors.append(f"NC-SET-001 {occ.pointer}: {occ.name}")

    for pointer, node in naming.enumerate_schema_nodes(
        probe_file, probe_doc, reference_document=probe_doc
    ):
        if not isinstance(node, dict):
            continue
        if "/$defs/" in pointer and pointer.rsplit("/$defs/", 1)[-1].count("/") == 0:
            def_name = pointer.rsplit("/", 1)[-1]
            errors.extend(f"{pointer}: {e}" for e in nc.type_role_errors(def_name, node))
        errors.extend(f"{pointer}: {e}" for e in nc.enum_errors(node, f"{probe_file}#{pointer}"))

    return errors


class SchemaIndexTests(unittest.TestCase):
    def test_index_matches_independent_traversals(self):
        lint = Lint()
        documents = nc._schema_documents(lint)
        self.assertEqual(lint.errors, [])
        index = nc.SchemaIndex(documents)
        self.assertEqual(list(index), list(documents))
        for name, doc in documents.items():
            with self.subTest(file=name):
                positions = index.file(name)
                self.assertEqual(positions.nodes, tuple(naming.enumerate_schema_nodes(name, doc, reference_document=doc)))
                self.assertEqual(positions.owners, tuple(naming.enumerate_property_owners(name, doc)))
                self.assertEqual(positions.properties, tuple(naming.enumerate_schema_properties(name, doc)))
                self.assertEqual(positions.types, tuple(naming.enumerate_schema_type_names(name, doc)))
                self.assertEqual(positions.enums, tuple(naming.enumerate_schema_enums(name, doc)))

    def test_new_snapshot_observes_same_size_edits(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(nc, "SCHEMA_DIR", Path(tmp)):
            path = Path(tmp) / "value.json"
            path.write_text('{"const":"a"}', encoding="utf-8")
            first = nc.build_naming_index(Lint())
            path.write_text('{"const":"b"}', encoding="utf-8")
            second = nc.build_naming_index(Lint())
            self.assertEqual(first[path.name]["const"], "a")
            self.assertEqual(second[path.name]["const"], "b")

    def test_overlay_reuses_local_facts_and_invalidates_transitive_and_missing_refs(self):
        docs = {
            "a.json": {"properties": {"key": {"$ref": "b.json"}}},
            "b.json": {"$ref": "c.json#/$defs/a~1b"},
        }
        base = nc.SchemaIndex(docs)
        docs["a.json"]["properties"].clear()
        shape = base.file("a.json").properties[0].shape
        with self.assertRaises(TypeError):
            shape["$ref"] = "#"
        self.assertEqual(nc.resolve_terminal_constraints(base, "a.json", shape), ())
        first = nc.SchemaIndex({"c.json": {"$defs": {"a/b": {"enum": ["x"]}}}}, base=base)
        self.assertEqual(nc.resolve_terminal_constraints(first, "a.json", shape), (("enum", "x"),))
        with self.assertRaises(TypeError):
            first["c.json"]["$defs"]["a/b"]["enum"].append("y")
        changed = nc.SchemaIndex({"c.json": {"$defs": {"a/b": {"type": "integer"}}}}, base=first)
        self.assertIs(first.file("a.json").nodes, changed.file("a.json").nodes)
        self.assertEqual(nc.resolve_terminal_constraints(changed, "a.json", shape), (("type", '"integer"'),))
        self.assertEqual(nc.resolve_terminal_constraints(first, "a.json", shape), (("enum", "x"),))
        cyclic = nc.SchemaIndex({"b.json": {"$ref": "b.json"}}, base=first)
        self.assertEqual(nc.resolve_terminal_constraints(cyclic, "a.json", shape), ())


class LiveNamingWorkspaceContractTests(unittest.TestCase):
    """Verify all consolidated live naming checks pass across the active workspace."""

    def test_exported_naming_schema_annotations_contract(self) -> None:
        expected = frozenset(
            {
                "x-arkret-name-role",
                "x-arkret-member-role",
                "x-arkret-value-ownership",
                "x-arkret-value-source",
                "x-arkret-slug-entity",
                "x-arkret-collection-role",
                "x-arkret-pagination",
                "x-arkret-identifier-category",
                "x-arkret-identifier-role",
                "x-arkret-evidence",
                "x-arkret-did-boundary",
            }
        )
        self.assertEqual(nc.NAMING_SCHEMA_ANNOTATIONS, expected)

    def test_declarative_naming_registries_have_zero_schema_allowlist_pointers_and_no_retired_files(
        self,
    ) -> None:
        retired = [
            NAMING_DATA_DIR / "semantic-vocabulary.json",
            NAMING_DATA_DIR / "wire-field-roles.json",
            NAMING_DATA_DIR / "slug-field-registry.json",
            ROOT / "tools/data/exemptions/did-boundary-allowlist.json",
            ROOT / "tools/data/registries/evidence-material-audit.json",
        ]
        for path in retired:
            self.assertFalse(path.exists(), f"retired off-schema allowlist still exists: {path}")

        forbidden_meta = {"version", "schema_version", "kind", "generated_at"}
        for path in sorted(NAMING_DATA_DIR.glob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict)
            self.assertEqual(set(data) & forbidden_meta, set(), f"forbidden metadata key in {path.name}")

        rules = json.loads(nc.NAMING_RULES_FILE.read_text(encoding="utf-8"))
        self.assertEqual(rules.get("exact_path_exceptions", []), [])

        col = json.loads(nc.COLLECTION_NAMING_REGISTRY_PATH.read_text(encoding="utf-8"))
        self.assertTrue(
            set(col) <= {"description", "normative_rule", "singular_s_tokens", "irregular_plurals"}
        )
        self.assertIn("foci", col["irregular_plurals"])

        id_cls = json.loads(nc.IDENTIFIER_CLASSIFICATION_PATH.read_text(encoding="utf-8"))
        self.assertEqual(id_cls.get("classifications", []), [])
        for meta in id_cls["categories"]:
            self.assertNotIn("occurrences", meta)
            self.assertNotIn("example_path", meta)

        role_reg = json.loads(nc.ROLE_SUFFIX_REGISTRY_PATH.read_text(encoding="utf-8"))
        for banned_key in (
            "reviewed_field_scopes",
            "registered_origin_fields",
            "registered_url_fields",
            "registered_uri_fields",
            "exact_exceptions",
        ):
            self.assertNotIn(banned_key, role_reg)

        cls_reg = json.loads(nc.CLASSIFICATION_FIELD_REGISTRY_PATH.read_text(encoding="utf-8"))
        self.assertNotIn("mode_role_fields", cls_reg)
        for row in cls_reg.get("closed_class_fields", []):
            self.assertFalse(str(row.get("context", "")).startswith("schemas/"))
            self.assertNotIn("schema_ref", row)
        for row in cls_reg.get("external_type_fields", []):
            self.assertNotIn("schema_ref", row)

    def test_all_live_naming_checks_and_coverage_gate_pass(self) -> None:
        checks = [
            nc.check_naming_rule_coverage_matrix,
            nc.check_identifier_value_categories,
            nc.check_identifier_role_suffix_contracts,
            nc.check_collection_field_contracts,
            nc.check_duration_field_units,
            nc.check_slug_field_closure,
            nc.check_wire_field_roles,
            nc.check_policy_field_contracts,
            nc.check_audit_field_contracts,
            nc.check_facet_set_event_evidence,
            nc.check_current_state_naming,
            nc.check_openapi_wire_property_name_case,
            nc.check_semantic_naming,
            nc.check_cross_domain_naming,
            nc.check_object_target_naming,
            nc.check_derived_wire_field_removals,
            nc.check_naming_predicates,
            nc.check_did_boundary_annotations,
            nc.check_wire_schema_no_bare_scope,
            nc.check_evidence_material_annotations,
            http_naming.check_http_naming,
        ]
        load = Lint()
        index = nc.build_naming_index(load)
        self.assertEqual(load.errors, [])
        for fn in checks:
            with self.subTest(check=fn.__name__):
                lint = Lint(schema_index=index)
                fn(lint)
                self.assertEqual(lint.errors, [], f"{fn.__name__} failed: {lint.errors[:5]}")

        lint_cls = Lint()
        self.assertEqual(nc.check_classification_discipline_declarative(lint_cls), [])
        self.assertEqual(lint_cls.errors, [])
        self.assertEqual(nc.check_classification_discipline_declarative(None), [])

        self.assertEqual(check_naming_coverage.main(["--require-full"]), 0)
        report = build_report()
        self.assertIsInstance(report, dict)


class VirtualExtensionSchemaZeroAllowlistTests(unittest.TestCase):
    """End-to-end proof that a new self-describing schema passes with 0 data-file edits."""

    @classmethod
    def setUpClass(cls) -> None:
        lint = Lint()
        documents = nc._schema_documents(lint)
        cls.base_docs = nc.SchemaIndex(documents)
        keep = {
            "common-ids.schema.json",
            "string-profiles.schema.json",
            "timestamps.schema.json",
            "decimal-integers.schema.json",
            "agent-operations.schema.json",
        }
        cls.scoped_docs = nc.SchemaIndex({k: v for k, v in documents.items() if k in keep})
        assert not lint.errors, lint.errors

    def test_compliant_virtual_extension_schema_passes_all_naming_checks_without_data_edits(
        self,
    ) -> None:
        probe = _build_compliant_virtual_extension_schema()
        errors = _run_all_virtual_schema_checks(self.base_docs, probe)
        self.assertEqual(errors, [])

    def test_virtual_extension_schema_negative_mutations_are_caught_on_every_axis(self) -> None:
        def mutate_and_assert(label: str, mutator, expected_substring: str) -> None:
            with self.subTest(axis=label):
                probe = _build_compliant_virtual_extension_schema()
                mutator(probe)
                errors = _run_all_virtual_schema_checks(
                    self.scoped_docs, probe, probe_scoped=True
                )
                self.assertTrue(
                    any(expected_substring in err for err in errors),
                    f"Mutation {label!r} expected {expected_substring!r}, got {errors}",
                )

        mutate_and_assert(
            "forbidden_able_permission_boolean",
            lambda d: d["properties"].update({"exportable": {"type": "boolean"}}),
            "NC-BOOL-001",
        )
        mutate_and_assert(
            "include_flag_outside_request_carrier",
            lambda d: d["properties"].update({"include_secret": {"type": "boolean"}}),
            "NC-BOOL-001",
        )
        mutate_and_assert(
            "unannotated_present_boolean",
            lambda d: d["properties"]["attestation_present"].pop("x-arkret-member-role"),
            "NC-BOOL-001",
        )
        mutate_and_assert(
            "retired_size_suffix",
            lambda d: d["properties"].update({"payload_size": {"type": "integer", "minimum": 0}}),
            "NC-COUNT-001",
        )
        mutate_and_assert(
            "non_ms_duration_unit",
            lambda d: d["properties"].update({"timeout_seconds": {"type": "integer", "minimum": 0}}),
            "NC-DURATION-001",
        )
        mutate_and_assert(
            "unbounded_integer_without_unit_or_role",
            lambda d: d["properties"]["window_step"].pop("x-arkret-member-role"),
            "NC-COUNT-001",
        )
        mutate_and_assert(
            "open_string_classification_class",
            lambda d: d["properties"].update({"isolation_class": {"type": "string"}}),
            "isolation_class",
        )
        mutate_and_assert(
            "open_string_classification_mode",
            lambda d: d["properties"].update({"execution_mode": {"type": "string"}}),
            "execution_mode",
        )
        mutate_and_assert(
            "singular_allowed_set_prefix",
            lambda d: d["properties"].update(
                {"allowed_origin": {"type": "array", "items": {"type": "string"}}}
            ),
            "NC-SET-001",
        )
        mutate_and_assert(
            "unannotated_non_plural_object_collection",
            lambda d: d["properties"]["ancestry"].pop("x-arkret-collection-role"),
            "NC-COLLECTION-001",
        )
        mutate_and_assert(
            "unannotated_pagination_object",
            lambda d: d["$defs"]["probe_list_response_body"].pop("x-arkret-pagination"),
            "NC-COLLECTION-001",
        )
        mutate_and_assert(
            "url_without_http_or_ws_scheme",
            lambda d: d["properties"].update({"callback_url": {"type": "string", "format": "uri"}}),
            "NC-IDROLE-001",
        )
        mutate_and_assert(
            "external_id_admitting_ak_typed_namespace",
            lambda d: d["properties"]["external_trace_id"].update({"pattern": "^[A-Za-z0-9:_-]+$"}),
            "external_trace_id",
        )
        mutate_and_assert(
            "camel_case_without_external_literal_object",
            lambda d: d["$defs"]["rfc_external_carrier"].pop("x-arkret-external-literal-object"),
            "NC-FIELDCASE-001",
        )
        mutate_and_assert(
            "unannotated_evidence_container",
            lambda d: d["$defs"]["probe_verification_evidence"].pop("x-arkret-evidence"),
            "NC-EVIDENCE-001",
        )
        mutate_and_assert(
            "unannotated_did_boundary_reference",
            lambda d: d["properties"]["issuer_did"].pop("x-arkret-did-boundary"),
            "NC-TYPEDID-001",
        )
        mutate_and_assert(
            "bare_scope_without_own_boundary_role",
            lambda d: d["properties"].update({"scope": {"type": "string", "enum": ["local", "global"]}}),
            "NC-SCOPE-001",
        )
        mutate_and_assert(
            "undeclared_entity_slug_reference",
            lambda d: d["properties"].update(
                {"phantom_widget_slug": {"type": "string", "pattern": "^[a-z0-9-]+$"}}
            ),
            "NC-SLUG-001",
        )


class ConsolidatedUnitAndMutationContractTests(unittest.TestCase):
    """Consolidated unit and mutation assertions from all naming, lexical, and HTTP suites."""

    def test_predicate_table_and_boolean_lexical_contracts(self) -> None:
        for bad_bool in (
            "allow_export",
            "require_mfa",
            "requires_signature",
            "deny_guest",
            "force_refresh",
            "no_cache",
            "disallow_ links".replace(" ", ""),
            "can_edit",
            "must_ack",
            "should_retry",
            "enable_audit",
            "disable_sync",
            "allowed",
            "required",
            "exportable",
            "deletable",
            "shareable",
            "modifiable",
            "updatable",
            "creatable",
            "removable",
            "assignable",
            "invitable",
        ):
            self.assertTrue(naming.nc_bool_001(bad_bool), f"expected nc_bool_001 reject: {bad_bool}")

        for good_bool in (
            "export_allowed",
            "signature_required",
            "is_active",
            "has_more",
            "verified",
            "pinned",
            "writable",
            "retriable",
            "disposable",
            "pending",
        ):
            self.assertFalse(naming.nc_bool_001(good_bool), f"expected nc_bool_001 accept: {good_bool}")
            if not good_bool.endswith(("_allowed", "_required")):
                self.assertTrue(nc._is_positive_boolean_fact_name(good_bool))

    def test_hash_code_set_fieldcase_and_lexeme_predicates(self) -> None:
        self.assertTrue(naming.nc_hash_001("content_hash"))
        self.assertTrue(naming.nc_hash_001("hash_alg"))
        self.assertFalse(naming.nc_hash_001("content_digest"))
        self.assertFalse(naming.nc_hash_001("digest_algorithm"))

        self.assertTrue(naming.nc_code_001("failure_code"))
        self.assertFalse(naming.nc_code_001("reason_code"))
        self.assertFalse(naming.nc_code_001("reject_reason_code"))
        self.assertFalse(naming.nc_code_001("error_code"))

        self.assertTrue(naming.nc_set_001("permitted_actions"))
        self.assertTrue(naming.nc_set_001("forbidden_origins"))
        self.assertTrue(naming.nc_set_001("blocked_actors"))
        self.assertTrue(naming.nc_set_001("banned_domains"))
        self.assertFalse(naming.nc_set_001("allowed_actions"))
        self.assertFalse(naming.nc_set_001("denied_origins"))

        self.assertTrue(naming.nc_fieldcase_001("camelCase"))
        self.assertTrue(naming.nc_fieldcase_001("kebab-case"))
        self.assertFalse(naming.nc_fieldcase_001("snake_case_2"))

    def test_semantic_enum_ownership_and_openapi_component_contracts(self) -> None:
        self.assertEqual(nc.enum_errors({"enum": ["active", "revoked"]}, "probe.schema.json#/properties/state"), [])
        self.assertTrue(nc.enum_errors({"enum": ["CamelValue"]}, "probe.schema.json#/properties/state"))
        self.assertEqual(
            nc.enum_errors(
                {
                    "const": "dpop+jwt",
                    "x-arkret-value-ownership": {
                        "class": "external_literal",
                        "authority": "https://www.rfc-editor.org/rfc/rfc9449#section-4.2",
                    },
                },
                "probe.schema.json#/properties/type",
            ),
            [],
        )
        self.assertEqual(nc.openapi_component_name_errors({"ValidRequestBody": {}, "MlsKeyPackage": {}}), [])
        self.assertTrue(nc.openapi_component_name_errors({"MLSKeyPackage": {}}))
        self.assertTrue(nc.openapi_component_name_errors({"snake_component": {}}))

    def test_operation_string_fields_are_constrained(self) -> None:
        report = check_operation_string_classification.build_report()
        self.assertEqual(report["errors"], [])
        self.assertGreater(report["summary"]["total_fields"], 0)
        cls_bad_reason, _ = check_operation_string_classification.classify("reason", {"type": "string"})
        self.assertIsNone(cls_bad_reason)
        cls_bad_code, _ = check_operation_string_classification.classify(
            "reason_code", {"type": "string", "maxLength": 64}
        )
        self.assertIsNone(cls_bad_code)
        cls_bad_status, _ = check_operation_string_classification.classify(
            "status", {"type": "string", "maxLength": 32}
        )
        self.assertIsNone(cls_bad_status)

    def test_collection_plural_grammar_and_event_verb_contracts(self) -> None:
        singular_s = {"status", "class", "basis", "process", "address", "replaces"}
        irreg = {"foci"}
        self.assertTrue(nc._is_plural_noun_phrase("events", singular_s, irreg))
        self.assertTrue(nc._is_plural_noun_phrase("foci", singular_s, irreg))
        self.assertTrue(nc._is_plural_noun_phrase("statuses", singular_s, irreg))
        self.assertFalse(nc._is_plural_noun_phrase("status", singular_s, irreg))
        self.assertFalse(nc._is_plural_noun_phrase("basis", singular_s, irreg))

        bad_events = [
            {
                "event_kind": "ak.self.bad.create",
                "status": "active",
                "verb_form": "base",
            },
            {
                "event_kind": "ak.realm.invite.accepted",
                "status": "active",
                "verb_form": "base",
            },
        ]
        errs = list(nc.event_role_errors(bad_events, []))
        self.assertTrue(any("NC-NAMESPACE-001" in e for e in errs))
        self.assertTrue(any("NC-EVENTVERB-001" in e for e in errs))

    def test_identifier_category_derivation_and_namespace_disjointness(self) -> None:
        id_reg = json.loads(nc.ID_KIND_REGISTRY_PATH.read_text(encoding="utf-8"))
        kinds = nc.registered_id_kinds(id_reg)
        self.assertEqual(
            nc.derive_category((("pattern", "^ak:did_core:[a-z0-9]+$"),), kinds),
            "responsibility_identity_material",
        )
        self.assertEqual(
            nc.derive_category((("pattern", "^ak:realm:[0-9a-hjkmnp-tv-z]{26}$"),), kinds),
            "typed_object_id",
        )
        self.assertEqual(
            nc.derive_category((("pattern", "^ak\\.[a-z]+\\.[a-z]+$"),), kinds),
            "registry_catalog_symbol",
        )
        self.assertTrue(naming.pattern_excludes_prefix("^(?!ak:)[A-Za-z0-9_-]+$", "ak:"))
        self.assertFalse(naming.pattern_excludes_prefix("^[A-Za-z0-9:_-]+$", "ak:"))

    def test_object_target_and_derived_wire_removal_mutations(self) -> None:
        lint = Lint()
        docs = nc._schema_documents(lint)
        rows = nc.load_derived_wire_field_removals(lint)
        self.assertTrue(rows)
        sample = rows[0]
        target_file = sample["schema"].removeprefix("schemas/")
        mutated_docs = {**docs, target_file: copy.deepcopy(docs[target_file])}
        _, obj = nc._resolve_object(mutated_docs, sample["schema"], sample["path"])
        self.assertIsInstance(obj, dict)
        obj.setdefault("properties", {})[sample["forbidden"]] = {"type": "string"}
        lint_mut = Lint()
        nc.check_derived_wire_field_removals(lint_mut, docs=mutated_docs)
        self.assertTrue(any(sample["rule_id"] in err for err in lint_mut.errors), lint_mut.errors)
        self.assertIn(target_file, sample["schema"])

    def test_http_naming_and_metadata_key_contracts(self) -> None:
        self.assertEqual(http_naming.operation_id_errors("ak.self.account.session.command.revoke.v1"), [])
        self.assertTrue(http_naming.operation_id_errors("ak.unknown.account.command.revoke.v1"))
        self.assertTrue(http_naming.operation_id_errors("ak.self.account.command.post.v1"))

        self.assertEqual(http_naming.path_name_errors("/_arkret/self/account-sessions/{session_id}"), [])
        self.assertTrue(http_naming.path_name_errors("/v1/sessions"))
        self.assertTrue(http_naming.path_name_errors("/_arkret/self/account_sessions"))

        self.assertEqual(
            naming.registry_metadata_key_errors("content-encryption-registry.json", {"valid_key": []}),
            [],
        )
        self.assertTrue(
            naming.registry_metadata_key_errors("content-encryption-registry.json", {"camelKey": []})
        )

    def test_python_naming_modules_contain_zero_cjk_characters(self) -> None:
        cjk_re = re.compile(r"[\u3400-\u9fff\uf900-\ufaff]")
        owned_py = [
            ROOT / "tools/artifact_lint/naming.py",
            ROOT / "tools/artifact_lint/http_naming.py",
            ROOT / "tools/artifact_lint/naming_contracts.py",
            ROOT / "tools/checks/check_naming_coverage.py",
            ROOT / "tools/generators/generate_did_representation_report.py",
            Path(__file__),
        ]
        for path in owned_py:
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(cjk_re.search(text), f"CJK character found in {path}")


if __name__ == "__main__":
    unittest.main()
