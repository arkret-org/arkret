"""Regression tests for contract closure, profile isolation, open-object gates, and formal models."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import release_gate
from tools.artifact_lint import (
    bindings,
    core,
    fixtures,
    foundation,
    http_naming,
    naming_contracts,
    prose,
    schemas,
)
from tools.artifact_lint.core import ARTIFACTS, ROOT, Lint
from tools.checks import check_formal_models


class IdentifierRoleSuffixAndDomainValueGateTest(unittest.TestCase):
    def test_frontier_and_leaves_are_rejected_as_typed_object_id_roles(self) -> None:
        base_docs = naming_contracts._schema_documents(Lint())
        probe_target = "stream-commit.schema.json"
        for forbidden_name in ("frontier", "delivery_frontier", "leaves"):
            mutated_docs = copy.deepcopy(base_docs)
            mutated_docs[probe_target]["properties"][forbidden_name] = {
                "$ref": "./common-ids.schema.json#/$defs/stream_commit_id"
            }
            lint = Lint()
            with mock.patch.object(
                naming_contracts,
                "_schema_documents",
                return_value=mutated_docs,
            ):
                naming_contracts.check_identifier_role_suffix_contracts(lint)
            self.assertTrue(
                any(
                    "NC-IDROLE-001" in err and forbidden_name in err
                    for err in lint.errors
                ),
                f"expected {forbidden_name} to fail NC-IDROLE-001, got {lint.errors}",
            )

    def test_cursor_coordinates_and_action_keyed_commit_ids_remain_accepted(self) -> None:
        registry = json.loads(
            naming_contracts.ROLE_SUFFIX_REGISTRY_PATH.read_text(encoding="utf-8")
        )
        grammars = registry["generic_grammars"]
        self.assertFalse(
            any(g.get("role") == "frontier_coordinate" for g in grammars)
        )
        for accepted_name in ("after", "wait_for", "invite", "join", "remove", "share"):
            self.assertTrue(
                naming_contracts._role_name_matches_terminal(
                    accepted_name, "typed_object_id", "_id", grammars
                ),
                accepted_name,
            )
        for rejected_name in ("frontier", "delivery_frontier", "leaves"):
            self.assertFalse(
                naming_contracts._role_name_matches_terminal(
                    rejected_name, "typed_object_id", "_id", grammars
                ),
                rejected_name,
            )

    def test_domain_value_is_rejected_on_non_wrapper_and_http_dto_types(self) -> None:
        self.assertTrue(
            any(
                "restricted NC-TYPE-001 wrapper suffix" in err
                for err in naming_contracts.type_role_errors(
                    "poll_vote",
                    {"type": "object", "x-arkret-name-role": "domain_value"},
                )
            )
        )
        self.assertTrue(
            any(
                "HTTP operation" in err
                for err in naming_contracts.type_role_errors(
                    "RealmReadResponseBody",
                    {"type": "object", "x-arkret-name-role": "domain_value"},
                )
            )
        )
        self.assertEqual(
            naming_contracts.type_role_errors(
                "saved_item",
                {"type": "object", "x-arkret-name-role": "domain_value"},
            ),
            [],
        )
        self.assertEqual(
            naming_contracts.type_role_errors(
                "rsvp_response",
                {"type": "object", "x-arkret-name-role": "domain_value"},
            ),
            [],
        )

        content_poll_path = ARTIFACTS / "schemas" / "content-block-poll.schema.json"
        poll_doc = json.loads(content_poll_path.read_text(encoding="utf-8"))
        poll_doc["$defs"]["poll_vote"]["x-arkret-name-role"] = "domain_value"
        original_load = naming_contracts.load_json

        def load_override(lint_obj: Lint, target: Path):
            if Path(target).resolve() == content_poll_path.resolve():
                return copy.deepcopy(poll_doc)
            return original_load(lint_obj, target)

        lint = Lint()
        with mock.patch.object(naming_contracts, "load_json", side_effect=load_override):
            naming_contracts.check_naming_predicates(lint)
        self.assertTrue(
            any(
                "poll_vote" in err and "NC-TYPE-001" in err
                for err in lint.errors
            ),
            lint.errors,
        )


class ActiveAndCandidateProfileIsolationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.known = foundation.check_registries(Lint())
        cls.profiles_path = ARTIFACTS / "profiles" / "conformance-profiles.json"
        cls.vectors_path = ARTIFACTS / "registry" / "vector-registry.json"
        cls.profiles_doc = json.loads(cls.profiles_path.read_text(encoding="utf-8"))
        cls.vectors_doc = json.loads(cls.vectors_path.read_text(encoding="utf-8"))

    def _run_profile_checks(self, mutate_profiles=None, mutate_vectors=None) -> list[str]:
        profiles_copy = copy.deepcopy(self.profiles_doc)
        vectors_copy = copy.deepcopy(self.vectors_doc)
        if mutate_profiles is not None:
            mutate_profiles(profiles_copy)
        if mutate_vectors is not None:
            mutate_vectors(vectors_copy)

        orig_schemas_load = schemas.load_json
        orig_fixtures_load = fixtures.load_json

        def load_for_schemas(lint_obj: Lint, target: Path):
            resolved = Path(target).resolve()
            if resolved == self.profiles_path.resolve():
                return copy.deepcopy(profiles_copy)
            if resolved == self.vectors_path.resolve():
                return copy.deepcopy(vectors_copy)
            return orig_schemas_load(lint_obj, target)

        def load_for_fixtures(lint_obj: Lint, target: Path):
            resolved = Path(target).resolve()
            if resolved == self.profiles_path.resolve():
                return copy.deepcopy(profiles_copy)
            if resolved == self.vectors_path.resolve():
                return copy.deepcopy(vectors_copy)
            return orig_fixtures_load(lint_obj, target)

        lint = Lint()
        with (
            mock.patch.object(schemas, "load_json", side_effect=load_for_schemas),
            mock.patch.object(fixtures, "load_json", side_effect=load_for_fixtures),
        ):
            schemas.check_profile_requirements(lint, self.known)
            fixtures.check_vector_registry(lint)
        return lint.errors

    def test_live_profiles_and_candidates_are_isolated(self) -> None:
        self.assertEqual(self._run_profile_checks(), [])

    def test_overlap_between_active_and_candidate_profiles_is_rejected(self) -> None:
        candidate = self.profiles_doc["candidate_profiles"][0]
        errors = self._run_profile_checks(
            mutate_profiles=lambda d: d["implementation_profiles"].append(candidate)
        )
        self.assertTrue(
            any("overlaps candidate_profiles" in err for err in errors), errors
        )

    def test_missing_profile_role_is_rejected(self) -> None:
        first_role_key = next(iter(self.profiles_doc["profile_roles"]))
        errors = self._run_profile_checks(
            mutate_profiles=lambda d: d["profile_roles"].pop(first_role_key)
        )
        self.assertTrue(
            any("profile_roles key set" in err for err in errors), errors
        )

    def test_duplicate_role_in_profile_requirements_is_rejected(self) -> None:
        first_req_key = next(iter(self.profiles_doc["profile_requirements"]))
        errors = self._run_profile_checks(
            mutate_profiles=lambda d: d["profile_requirements"][first_req_key].__setitem__(
                "role", "client"
            )
        )
        self.assertTrue(
            any("duplicates role inside profile_requirements" in err for err in errors),
            errors,
        )

    def test_candidate_profile_leak_into_sets_tiers_or_vectors_is_rejected(self) -> None:
        candidate = self.profiles_doc["candidate_profiles"][0]
        first_set = next(iter(self.profiles_doc["profile_sets"]))
        first_tier = next(iter(self.profiles_doc["certification_tiers"]["tiers"]))

        set_errors = self._run_profile_checks(
            mutate_profiles=lambda d: d["profile_sets"][first_set].append(candidate)
        )
        self.assertTrue(
            any("must not include candidate_profiles" in err for err in set_errors),
            set_errors,
        )

        tier_errors = self._run_profile_checks(
            mutate_profiles=lambda d: d["certification_tiers"]["tiers"][first_tier][
                "profiles"
            ].append(candidate)
        )
        self.assertTrue(
            any("must not include candidate_profiles" in err for err in tier_errors),
            tier_errors,
        )

        vector_errors = self._run_profile_checks(
            mutate_vectors=lambda v: v["vectors"][0]["applies_to_profiles"].append(candidate)
        )
        self.assertTrue(
            any("references candidate profile" in err for err in vector_errors),
            vector_errors,
        )


class OpenObjectClassificationGateTest(unittest.TestCase):
    def test_live_schemas_have_zero_unclassified_open_objects(self) -> None:
        lint = Lint()
        schemas.check_open_object_classification(lint)
        self.assertEqual(lint.errors, [])

    def test_injected_unclassified_additional_properties_true_or_schema_fails(self) -> None:
        space_path = ARTIFACTS / "schemas" / "space.schema.json"
        original_doc = json.loads(space_path.read_text(encoding="utf-8"))
        orig_load = schemas.load_json

        for injected_additional in (True, {"type": "string"}):
            mutated = copy.deepcopy(original_doc)
            mutated["properties"]["unclassified_open_bag"] = {
                "type": "object",
                "additionalProperties": injected_additional,
            }

            def load_override(lint_obj: Lint, target: Path, doc=mutated):
                if Path(target).resolve() == space_path.resolve():
                    return copy.deepcopy(doc)
                return orig_load(lint_obj, target)

            lint = Lint()
            with mock.patch.object(schemas, "load_json", side_effect=load_override):
                schemas.check_open_object_classification(lint)
            self.assertTrue(
                any("unclassified " in err for err in lint.errors),
                lint.errors,
            )


class ExemptionRegistryHygieneTest(unittest.TestCase):
    def test_operation_note_field_exemptions_reject_empty_stale_and_short_rationale(self) -> None:
        exemption_path = ROOT / "tools/data/exemptions/operation-note-field-exemptions.json"
        live = json.loads(exemption_path.read_text(encoding="utf-8"))
        operations = json.loads(
            (ARTIFACTS / "registry/contract-registry.json").read_text(encoding="utf-8")
        )["operation_registry"]["operations"]
        documents = {
            path.name: json.loads(path.read_text(encoding="utf-8"))
            for path in sorted((ARTIFACTS / "schemas").glob("*.schema.json"))
        }

        self.assertEqual(
            prose.operation_note_field_drift(operations, documents, live),
            [],
        )

        empty_fields = copy.deepcopy(live)
        first_op = next(iter(empty_fields["operations"]))
        empty_fields["operations"][first_op]["fields"] = []
        self.assertTrue(
            any(
                "non-empty string array" in e
                for e in prose.operation_note_field_drift(
                    operations, documents, empty_fields
                )
            )
        )

        short_rationale = copy.deepcopy(live)
        short_rationale["operations"][first_op]["rationale"] = "too short"
        self.assertTrue(
            any(
                ">= 20 chars" in e
                for e in prose.operation_note_field_drift(
                    operations, documents, short_rationale
                )
            )
        )

        stale_field = copy.deepcopy(live)
        stale_field["operations"][first_op]["fields"] = sorted(
            [*stale_field["operations"][first_op]["fields"], "nonexistent_stale_field"]
        )
        self.assertTrue(
            any(
                "no longer mention" in e or "stale" in e
                for e in prose.operation_note_field_drift(
                    operations, documents, stale_field
                )
            )
        )

    def test_artifact_operation_id_exemptions_reject_owned_gap_and_missing_case(self) -> None:
        ledger_path = bindings.OPERATION_ID_REFERENCE_LEDGER_PATH
        live = json.loads(ledger_path.read_text(encoding="utf-8"))

        def run_with(mutated: dict) -> list[str]:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_ledger = Path(tmp) / "artifact-operation-id-reference-exemptions.json"
                tmp_ledger.write_text(json.dumps(mutated), encoding="utf-8")
                lint = Lint()
                with mock.patch.object(
                    bindings, "OPERATION_ID_REFERENCE_LEDGER_PATH", tmp_ledger
                ):
                    bindings.check_artifact_operation_id_references(lint)
                return lint.errors

        self.assertEqual(run_with(live), [])

        with_owned_gap = copy.deepcopy(live)
        with_owned_gap["references"][0]["kind"] = "owned_gap"
        self.assertTrue(
            any("kind must be negative_token" in e for e in run_with(with_owned_gap))
        )

        with_missing_case = copy.deepcopy(live)
        with_missing_case["references"][0]["case"] = "nonexistent_fixture_case_id"
        self.assertTrue(
            any("not found" in e or "does not exist" in e for e in run_with(with_missing_case))
        )

    def test_request_material_supply_exemptions_have_clean_protocol_anchors(self) -> None:
        registry_path = core.SUPPLY_EXEMPTION_REGISTRY_PATH
        live_doc = json.loads(registry_path.read_text(encoding="utf-8"))
        self.assertTrue(live_doc["exemptions"])
        for row in live_doc["exemptions"]:
            self.assertNotIn("review_anchor", row)
            self.assertTrue(str(row.get("spec_anchor", "")).startswith("spec/v1/zh/"))

        bad_anchor = copy.deepcopy(live_doc)
        bad_anchor["exemptions"][0]["spec_anchor"] = (
            "spec/v1/zh/identity/did-resolution.md#nonexistent-heading-slug"
        )
        orig_load = core.load_json

        def load_override(lint_obj: Lint, target: Path):
            if Path(target).resolve() == registry_path.resolve():
                return copy.deepcopy(bad_anchor)
            return orig_load(lint_obj, target)

        lint = Lint()
        with mock.patch.object(core, "load_json", side_effect=load_override):
            core._supply_load_exemptions(lint)
        self.assertTrue(
            any("missing heading" in err or "spec_anchor" in err for err in lint.errors),
            lint.errors,
        )


class OperationKindAndHttpMethodTaxonomyTest(unittest.TestCase):
    def test_upload_operation_kind_is_retired_while_command_upload_remains_valid(self) -> None:
        self.assertNotIn("upload", core.OPERATION_KINDS)
        self.assertNotIn("upload", http_naming.KINDS)
        self.assertTrue(
            any(
                "unregistered kind" in err
                for err in http_naming.operation_id_errors("ak.self.blob.upload.put.v1")
            )
        )
        self.assertEqual(
            http_naming.operation_id_errors("ak.self.blob.command.upload.v1"),
            [],
        )
        self.assertEqual(
            http_naming.operation_id_errors("ak.self.profile.resource.replace.v1"),
            [],
        )

    def test_retired_http_methods_patch_delete_trace_are_excluded(self) -> None:
        self.assertEqual(
            http_naming.HTTP_METHODS,
            frozenset({"get", "head", "post", "put", "options"}),
        )
        for retired_method in ("patch", "delete", "trace"):
            self.assertNotIn(retired_method, http_naming.HTTP_METHODS)


class FormalModelsGateAndOrphanPycHygieneTest(unittest.TestCase):
    def test_all_thirteen_formal_models_explore_nonzero_states(self) -> None:
        explored = check_formal_models.run_all_formal_models()
        self.assertEqual(
            set(explored),
            set(check_formal_models.EXPECTED_FORMAL_MODULES),
        )
        self.assertEqual(len(explored), 13)
        for model_name, state_count in explored.items():
            self.assertGreater(state_count, 0, model_name)

    def test_fault_injection_triggers_counterexample_rejection(self) -> None:
        for model_name in check_formal_models.EXPECTED_FORMAL_MODULES:
            with self.subTest(model=model_name), self.assertRaises(AssertionError):
                check_formal_models.run_all_formal_models(
                    inject_fault=(model_name, None)
                )
        for erasure_fault in (
            "early_complete_without_peer",
            "bypass_mandatory_lower_bound",
            "dual_empty_manifest",
            "late_h1_reverts_h2",
            "quarantine_on_sealing_503",
            "accept_on_superseded_g0",
            "quarantine_on_superseded_origin",
        ):
            with self.subTest(erasure_fault=erasure_fault), self.assertRaises(AssertionError):
                check_formal_models.run_all_formal_models(
                    inject_fault=("erasure_convergence", erasure_fault)
                )

    def test_repository_docs_and_formal_docstrings_reject_broken_spec_refs(self) -> None:
        from tools.artifact_lint import core, prose

        lint = core.Lint()
        prose.check_text_reference_targets(lint)
        prose.check_markdown_links(lint)
        self.assertEqual(lint.errors, [])

        bad_cases = (
            (
                ROOT / "tools" / "README.md",
                "Traceability row citing `zh/identity/recovery-and- lifecycle` and zh/social/contacts-and-direct.md",
            ),
            (
                ROOT / "README.md",
                "Entry page citing spec/v1/zh/authz/endpoint-auth.md",
            ),
            (
                ROOT / "tools" / "formal" / "erasure_convergence.py",
                "Models zh/interop/mimi-interop.md and `zh/sync/push-notifications.md`.",
            ),
        )
        for target_path, snippet in bad_cases:
            with self.subTest(target=target_path.name):
                probe = core.Lint()
                prose._check_doc_spec_text(probe, target_path, snippet)
                self.assertGreaterEqual(len(probe.errors), 1, probe.errors)

    def test_orphan_pyc_cleanup_removes_only_orphaned_bytecode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            cache = pkg / "__pycache__"
            cache.mkdir(parents=True)
            (pkg / "live_mod.py").write_text("VALUE = 1\n", encoding="utf-8")
            live_pyc = cache / "live_mod.cpython-312.pyc"
            orphan_pyc = cache / "deleted_mod.cpython-312.pyc"
            live_pyc.write_bytes(b"\x00")
            orphan_pyc.write_bytes(b"\x00")

            removed = release_gate.cleanup_orphan_pyc(pkg)
            self.assertEqual(removed, 1)
            self.assertTrue(live_pyc.exists())
            self.assertFalse(orphan_pyc.exists())


if __name__ == "__main__":
    unittest.main()
