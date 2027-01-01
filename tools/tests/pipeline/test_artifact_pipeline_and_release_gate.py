from __future__ import annotations

import sys
import unittest


# --- Suite section: test_artifact_metadata ---
"""Static metadata must not alter protocol identity or evidence validation."""

import unittest

from tools.checks.check_artifact_metadata import metadata_errors


class ArtifactMetadataTests(unittest.TestCase):
    def test_metadata_free_fixture_retains_actual_contract(self):
        document = {
            "runner": {"kind": "named_suite", "entrypoint": "ak.suite.example.v1"},
            "cases": [{"instance": {"version": 8, "created_at": "2026-10-28T00:00:00.000Z"}}],
            "schema_ref": "schemas/example.schema.json",
        }
        self.assertEqual(metadata_errors(document, fixture=True), [])

    def test_root_revisions_and_duplicate_identity_are_rejected(self):
        for key in ("version", "revision", "generated_at", "source_of_truth", "format_version", "suite", "fixture_id", "fixture_kind", "schema", "lock_kind", "generated_views"):
            with self.subTest(key=key):
                self.assertTrue(metadata_errors({key: "unused"}, fixture=True))

    def test_catalog_section_cannot_restore_revision_defaults(self):
        self.assertTrue(metadata_errors({"operation_registry": {"version": 3}}, catalog=True))
        self.assertTrue(metadata_errors({"did_method_adapter_registry": {
            "principal_resolution_contract": {"version": "2026-08-30.1"},
        }}, catalog=True))

    def test_json_schema_and_real_evidence_are_untouched(self):
        self.assertEqual(metadata_errors({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://arkret.org/v1/example.schema.json",
            "properties": {"version": {"type": "integer"}},
            "sha256": "actual bytes digest", "accepted_at": "actual execution time",
        }), [])

    def test_custom_format_labels_are_distinct_from_real_wire_schema_ids(self):
        self.assertTrue(metadata_errors({"schema": "cotest.custom-format.v1"}))
        self.assertEqual(metadata_errors({"schema": "ak.schema.realm_profile.v1"}), [])


# --- Suite section: test_artifact_pipeline_signals ---
"""Failure propagation and deterministic LF output guards for artifact tooling."""


import io
import json
import re
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

import sys

TOOLS = Path(__file__).resolve().parents[2]
TEST_ARTIFACT_PIPELINE_SIGNALS_ROOT = TOOLS.parent
ARTIFACTS = TEST_ARTIFACT_PIPELINE_SIGNALS_ROOT / "spec" / "v1" / "artifacts"

if str(TEST_ARTIFACT_PIPELINE_SIGNALS_ROOT) not in sys.path:
    sys.path.insert(0, str(TEST_ARTIFACT_PIPELINE_SIGNALS_ROOT))

import tools.artifact_pipeline as artifact_pipeline


def call_arguments(source: str, opener: str) -> list[str]:
    """Return the argument text of every ``opener`` call in ``source``."""

    calls: list[str] = []
    for match in re.finditer(re.escape(opener), source):
        index = match.end()
        depth = 1
        while index < len(source) and depth:
            if source[index] == "(":
                depth += 1
            elif source[index] == ")":
                depth -= 1
            index += 1
        calls.append(source[match.end() : index])
    return calls


class CheckVerdictTest(unittest.TestCase):
    def test_verdict_is_the_last_line_and_names_the_failing_steps(self) -> None:
        stream = io.StringIO()
        with redirect_stdout(stream):
            status = artifact_pipeline.verdict("check", ["artifact lint", "prose lint"])
        self.assertEqual(status, 1)
        last = stream.getvalue().splitlines()[-1]
        self.assertTrue(last.startswith("FAILED: check:"), last)
        self.assertIn("artifact lint", last)
        self.assertIn("prose lint", last)

    def test_passing_verdict_is_explicit(self) -> None:
        stream = io.StringIO()
        with redirect_stdout(stream):
            status = artifact_pipeline.verdict("check", [])
        self.assertEqual(status, 0)
        self.assertEqual(stream.getvalue().splitlines()[-1], "PASSED: check: all steps clean")

    def test_failing_step_still_ends_on_a_failure_marker(self) -> None:
        """The regression: a failing step followed by reassuring tail output."""

        def reassuring_prose_lint(strict=False) -> int:
            print("0 error(s), 0 warning(s)")
            print("registry diff: clean")
            return 0

        clean_checks = {
            name: Mock(return_value=[])
            for name in (
                "check_capability_action_derivations",
                "check_id_wire_form_derivations",
                "check_openapi_projection",
                "check_derived_registry_views",
                "check_public_registry_snapshot",
            )
        }
        clean_syncs = {
            name: Mock(return_value=None)
            for name in (
                "check_mixed_derivations",
                "synchronize_event_admission",
                "synchronize_device_authorization",
                "synchronize_http_operation_table",
            )
        }
        clean_steps = {
            name: Mock(return_value=0)
            for name in (
                "run_operation_closures",
                "run_payload_validator_profile_check",
                "run_event_kind_vector_gap_check",
                "run_vector_registry_traceability_check",
                "run_content_bound_event_id_check",
                "run_key_backup_hardening_kat_check",
                "run_cryptographic_kats_check",
                "run_lint",
            )
        }
        stream = io.StringIO()
        with (
            patch.multiple(
                artifact_pipeline,
                **clean_checks,
                **clean_syncs,
                **clean_steps,
                print_contract_status=Mock(),
                # The step that actually fails runs early, exactly as it did in
                # the merge that motivated this guard.
                run_fixture_digest_check=Mock(return_value=1),
                run_prose_lint=Mock(side_effect=reassuring_prose_lint),
            ),
            patch.object(artifact_pipeline, "registered_runners", side_effect=lambda _pipeline, runners: [(key, key.replace("_", " "), runners[key]) for key in ("fixture_digests", "prose_lint")]),
            redirect_stdout(stream),
        ):
            status = artifact_pipeline.cmd_check(None)

        lines = stream.getvalue().splitlines()
        self.assertEqual(status, 1)
        self.assertIn("registry diff: clean", lines)
        self.assertTrue(lines[-1].startswith("FAILED: check:"), lines[-1])
        self.assertIn("fixture digests", lines[-1])
        with (
            patch.multiple(artifact_pipeline, **clean_checks, **clean_syncs, **clean_steps,
                           print_contract_status=Mock(), run_fixture_digest_check=Mock(return_value=0),
                           run_prose_lint=Mock(return_value=0)),
            patch.object(artifact_pipeline.subprocess, "run", return_value=Mock(returncode=0)),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(artifact_pipeline.cmd_check(None), 0)

    def test_pre_lint_errors_also_end_on_a_failure_marker(self) -> None:
        clean = {
            name: Mock(return_value=[])
            for name in (
                "check_id_wire_form_derivations",
                "check_openapi_projection",
                "check_derived_registry_views",
                "check_public_registry_snapshot",
            )
        }
        clean_syncs = {
            name: Mock(return_value=None)
            for name in (
                "check_mixed_derivations",
                "synchronize_event_admission",
                "synchronize_device_authorization",
                "synchronize_http_operation_table",
            )
        }
        clean_syncs["check_mixed_derivations"].side_effect = subprocess.CalledProcessError(1, "derive")
        clean_syncs["synchronize_device_authorization"].side_effect = ValueError("stale branches")
        clean_syncs["synchronize_http_operation_table"].side_effect = ValueError("stale rows")
        stream = io.StringIO()
        errors = io.StringIO()
        with (
            redirect_stderr(errors),
            patch.multiple(
                artifact_pipeline,
                **clean,
                **clean_syncs,
                check_capability_action_derivations=Mock(return_value=["derivation drift"]),
                profile_summary_text=Mock(return_value="profiles: n/a"),
            ),
            patch.object(artifact_pipeline, "registered_runners", return_value=[]),
            redirect_stdout(stream),
        ):
            status = artifact_pipeline.cmd_check(None)
        self.assertEqual(status, 1)
        self.assertTrue(stream.getvalue().splitlines()[-1].startswith("FAILED: check:"))
        for message in ("mixed derivations", "derivation drift", "device authorization: stale branches",
                        "HTTP operation table: stale rows"):
            self.assertIn(message, errors.getvalue())




class GeneratedFileNewlineTest(unittest.TestCase):
    def test_every_tool_writer_pins_lf(self) -> None:
        offenders: list[str] = []
        for path in sorted(TOOLS.rglob("*.py")):
            if path.name.startswith("test_"):
                continue
            source = path.read_text(encoding="utf-8")
            for call in call_arguments(source, ".write_text("):
                if "newline=" not in call:
                    offenders.append(f"{path.relative_to(TEST_ARTIFACT_PIPELINE_SIGNALS_ROOT).as_posix()}: write_text")
            for call in call_arguments(source, "open("):
                if re.search(r"""["'][wa]\+?["']""", call) and "newline=" not in call:
                    offenders.append(f"{path.relative_to(TEST_ARTIFACT_PIPELINE_SIGNALS_ROOT).as_posix()}: open")
        self.assertEqual(offenders, [])

    def test_no_tracked_artifact_carries_crlf(self) -> None:
        offenders = [
            path.relative_to(TEST_ARTIFACT_PIPELINE_SIGNALS_ROOT).as_posix()
            for path in sorted(ARTIFACTS.rglob("*"))
            if path.is_file()
            and path.suffix in {".json", ".yaml", ".yml", ".md"}
            and b"\r\n" in path.read_bytes()
        ]
        self.assertEqual(offenders, [])


# --- Suite section: test_derived_release_checks ---
"""Release checks read canonical inputs rather than checked-in report mirrors."""


import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.checks import check_operation_closures as completeness
from tools.checks import check_operation_string_classification as strings
from tools.checks import check_operation_closures as presence
from tools.checks import check_operation_closures as coverage
from tools.artifact_lint import schemas
from tools.artifact_lint.core import Lint
from tools.artifact_lint.prose import render_release_readiness_counts


class DerivedChecksTests(unittest.TestCase):
    def test_operation_without_schema_still_fails(self):
        for classification, expected in [("typed_schema", 0), ("schema_missing", 1)]:
            with self.subTest(classification=classification), patch.object(
                completeness,
                "check_operation_completeness_build_report",
                return_value={"operations": [{"operation": "ak.example", "completeness_class": classification}]},
            ), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(completeness.check_operation_completeness_check(), expected)

    def test_unresolved_schema_dispositions_still_fail(self):
        clean = {"unresolved_consumer_coverage": [], "unresolved_vector_disposition": []}
        for key in clean:
            with self.subTest(key=key), patch.object(
                coverage, "check_schema_consumer_coverage_build_report", return_value={**clean, key: ["ak.schema.example.v1"]}
            ), contextlib.redirect_stderr(io.StringIO()) as error:
                self.assertEqual(coverage.check_report(), 1)
                self.assertIn(key, error.getvalue())

    def test_operation_strings_still_reject_a_bare_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            schema = root / "service-operation-dtos.schema.json"
            doc = {"$defs": {"Reply": {"properties": {"status": {"type": "string"}}}}}
            with patch.object(strings, "SCHEMAS", root), contextlib.redirect_stderr(io.StringIO()):
                schema.write_text(json.dumps(doc), encoding="utf-8")
                self.assertEqual(strings.check_report(), 1)
                doc["$defs"]["Reply"]["properties"]["status"] = {"const": "accepted"}
                schema.write_text(json.dumps(doc), encoding="utf-8")
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(strings.check_report(), 0)

    def test_presence_checker_rejects_unknown_disposition(self):
        row = {
            "schema_file": "example.schema.json",
            "shape": "#",
            "instance_path": "/value",
            "pointer": "/properties/value",
            "presence_class": "tristate",
            "declared_presence_semantics": "unknown",
        }
        with patch.object(presence, "load_documents", return_value={}), patch.object(
            presence, "load_schema_ids", return_value={}
        ), patch.object(presence, "collect_rows", return_value=[row]):
            with self.assertRaisesRegex(SystemExit, "unknown x-arkret-presence-semantics"):
                presence.check_property_presence_check()

    def test_live_event_reference_check_rejects_retired_predecessor_member(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            schema_dir = artifacts / "schemas"
            schema_dir.mkdir()
            (schema_dir / "event-envelope.schema.json").write_text(
                '{"properties":{"prev_refs":{"type":"array"}}}', encoding="utf-8"
            )
            (schema_dir / "stream-commit.schema.json").write_text('{"properties":{}}', encoding="utf-8")
            lint = Lint()
            with patch.object(schemas, "ARTIFACTS", artifacts):
                schemas.check_event_reference_inventory(lint)
            self.assertTrue(any("prev_refs is retired" in error for error in lint.errors))
            self.assertTrue(any("previous_commit_id is required" in error for error in lint.errors))

    def test_release_counts_update_idempotently_and_reject_malformed_rows(self):
        text = "| Schema | 1 | source |\n\n" + chr(96) + "profile_sets" + chr(96) + " (3)\n"
        expected = {"Schema": 7, "profile_sets": 4}
        updated = render_release_readiness_counts(text, expected)
        self.assertEqual(updated, text.replace("| 1 |", "| 7 |").replace("(3)", "(4)"))
        self.assertEqual(render_release_readiness_counts(updated, expected), updated)
        for broken in (text.replace("| 1 |", "| ~1 |"), text + "| Schema | 1 | duplicate |\n"):
            with self.subTest(broken=broken), self.assertRaisesRegex(ValueError, "exactly one"):
                render_release_readiness_counts(broken, expected)


    def test_profile_dependency_graph_is_deterministic_and_rejects_cycles_or_duplicates(self):
        import tools.artifact_pipeline as pipeline
        from tools.artifact_lint import prose
        from tools.artifact_lint.core import parse_json_file, read_text

        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            (artifacts / "profiles").mkdir()
            (artifacts / "registry").mkdir()
            profiles_doc = {
                "profile_requirements": {
                    "ak.profile.isolated.v1": {},
                    "ak.profile.child.v1": {"inherits": ["ak.profile.base.v1"]},
                    "ak.profile.base.v1": {},
                }
            }
            payload = pipeline.profiles_dependency_graph_payload(profiles_doc)
            self.assertEqual(
                payload["nodes"],
                ["ak.profile.base.v1", "ak.profile.child.v1", "ak.profile.isolated.v1"],
            )
            self.assertEqual(
                payload["edges"],
                [{"from": "ak.profile.child.v1", "to": "ak.profile.base.v1", "kind": "inherits"}],
            )
            self.assertEqual(payload, pipeline.profiles_dependency_graph_payload(profiles_doc))

            (artifacts / "profiles/conformance-profiles.json").write_text(
                json.dumps(profiles_doc), encoding="utf-8"
            )
            lint = Lint()
            with patch.object(prose, "ARTIFACTS", artifacts):
                prose.check_profile_dependency_graph(lint)
            self.assertEqual(lint.errors, [])

            # Duplicate edge must fail exact check.
            dup_payload = {**payload, "edges": payload["edges"] * 2}
            parse_json_file.cache_clear()
            read_text.cache_clear()
            lint = Lint()
            with patch.object(prose, "ARTIFACTS", artifacts), patch.object(pipeline, "profiles_dependency_graph_payload", return_value=dup_payload):
                prose.check_profile_dependency_graph(lint)
            self.assertTrue(any("edges drift" in err for err in lint.errors))

            # Inheritance cycle and unknown target must fail.
            cyclic = {
                "profile_requirements": {
                    "ak.profile.a.v1": {"inherits": ["ak.profile.b.v1"]},
                    "ak.profile.b.v1": {"inherits": ["ak.profile.a.v1", "ak.profile.unknown.v1"]},
                }
            }
            (artifacts / "profiles/conformance-profiles.json").write_text(
                json.dumps(cyclic), encoding="utf-8"
            )
            parse_json_file.cache_clear()
            read_text.cache_clear()
            lint = Lint()
            with patch.object(prose, "ARTIFACTS", artifacts):
                prose.check_profile_dependency_graph(lint)
            self.assertTrue(any("unknown profile" in err for err in lint.errors))
            self.assertTrue(any("inherits cycle" in err for err in lint.errors))

    def test_public_catalog_snapshot_isolated_build_and_verify(self):
        import subprocess

        root = Path(__file__).resolve().parents[3]
        script = root / "site/scripts/gen-public-catalog.mjs"
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            stale = out_dir / "contract-registry-1.0.0-candidate.json"
            stale.write_text("{}", encoding="utf-8")
            proc = subprocess.run(
                ["node", str(script), "--out-dir", str(out_dir), "--release-tag", "v1.0.0"],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(stale.exists())
            target = out_dir / "contract-registry-1.0.0.json"
            self.assertTrue(target.is_file())
            self.assertEqual(
                target.read_bytes(),
                (root / "spec/v1/artifacts/registry/contract-registry.json").read_bytes(),
            )
            # Byte drift must fail --verify.
            target.write_bytes(target.read_bytes() + b"\n")
            drift = subprocess.run(
                ["node", str(script), "--verify", "--out-dir", str(out_dir), "--release-tag", "v1.0.0"],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(drift.returncode, 0)
            # Leftover stale candidate must fail --verify.
            target.write_bytes((root / "spec/v1/artifacts/registry/contract-registry.json").read_bytes())
            stale.write_text("{}", encoding="utf-8")
            extra = subprocess.run(
                ["node", str(script), "--verify", "--out-dir", str(out_dir), "--release-tag", "v1.0.0"],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(extra.returncode, 0)


# --- Suite section: test_directory_metadata_lint ---
"""Mutation tests for the public Directory metadata boundary."""


import copy
import unittest
from unittest.mock import patch

from tools.artifact_lint import prose
from tools.artifact_lint.core import Lint


class DirectoryMetadataLintTest(unittest.TestCase):
    def check_mutation(self, filename=None, mutate=None):
        original_load = prose.load_json

        def load(lint, path):
            value = copy.deepcopy(original_load(lint, path))
            if filename and path.name == filename:
                mutate(value)
            return value

        lint = Lint()
        with patch.object(prose, "load_json", load):
            prose.check_directory_field_drift(lint)
        return lint.errors

    def test_current_contract_passes(self):
        self.assertEqual(self.check_mutation(), [])

    def test_source_refs_cannot_expand_directory_entry(self):
        def mutate(data):
            data["$defs"]["public_realm_directory_entry"]["properties"]["source_event_ids"] = {}
        self.assertTrue(self.check_mutation("directory-operations.schema.json", mutate))

    def test_public_metadata_cannot_gain_membership(self):
        def mutate(data):
            data["$defs"]["PublicRealmMetadata"]["properties"]["members"] = {}
        self.assertTrue(self.check_mutation("service-operation-dtos.schema.json", mutate))

    def test_public_metadata_cannot_become_open(self):
        def mutate(data):
            data["$defs"]["PublicRealmMetadata"]["additionalProperties"] = True
        self.assertTrue(self.check_mutation("service-operation-dtos.schema.json", mutate))

    def test_negative_directory_obligations_cannot_be_removed(self):
        for key in ("unregistered_write_attempts_change_no_index",
                    "listed_restricted_and_unconfirmed_realms_are_hidden",
                    "expired_entries_never_answer_or_auto_renew",
                    "public_metadata_never_contains_source_or_authority_evidence"):
            with self.subTest(key=key):
                def mutate(data):
                    data["cases"][0]["expected"].pop(key)
                self.assertTrue(any(key in e for e in self.check_mutation("privacy-security-fixture.json", mutate)))


# --- Suite section: test_normative_title_inventory ---
"""Mutation tests for the closed normative-title inventory."""


import sys
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_NORMATIVE_TITLE_INVENTORY_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_NORMATIVE_TITLE_INVENTORY_ROOT))

from tools.artifact_lint import prose as gate
from tools.artifact_lint.core import Lint


PAGE = """# 探针

## 1. 必须保持的标题（normative）

正文。
"""


class NormativeTitleInventoryTest(unittest.TestCase):
    def run_gate(
        self,
        *,
        page: str = PAGE,
        rows: list[dict[str, str]] | None = None,
        write_inventory: bool = True,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            zh = root / "spec" / "v1" / "zh"
            zh.mkdir(parents=True)
            prose = zh / "probe.md"
            prose.write_text(page, encoding="utf-8", newline="\n")
            inventory_path = root / "tools" / "data/registries/normative-title-inventory.json"
            inventory_path.parent.mkdir(parents=True, exist_ok=True)
            if rows is None:
                rows = [
                    {
                        "page": "probe.md",
                        "heading": "1. 必须保持的标题（normative）",
                        "fragment": "1-必须保持的标题normative",
                    }
                ]
            if write_inventory:
                inventory_path.write_text(
                    json.dumps({"titles": rows}, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                    newline="\n",
                )
            lint = Lint()
            with mock.patch.object(gate, "SPEC_ROOT", root / "spec" / "v1"), mock.patch.object(
                gate, "NORMATIVE_TITLE_INVENTORY_PATH", inventory_path
            ), mock.patch.object(gate, "markdown_files", lambda: [prose]):
                gate.check_normative_title_inventory(lint)
            return lint.errors

    def test_matching_inventory_is_green(self) -> None:
        self.assertEqual([], self.run_gate())

    def test_registered_title_disappearance_is_red(self) -> None:
        errors = self.run_gate(page="# 探针\n\n正文。\n")
        self.assertTrue(any("disappeared" in error for error in errors), errors)

    def test_unregistered_title_appearance_is_red(self) -> None:
        errors = self.run_gate(
            page=PAGE + "\n## 2. 新标题（normative）\n\n正文。\n"
        )
        self.assertTrue(any("appeared" in error for error in errors), errors)

    def test_fragment_drift_is_red(self) -> None:
        rows = [
            {
                "page": "probe.md",
                "heading": "1. 必须保持的标题（normative）",
                "fragment": "wrong",
            }
        ]
        errors = self.run_gate(rows=rows)
        self.assertTrue(any("fragment" in error for error in errors), errors)

    def test_duplicate_row_is_red(self) -> None:
        row = {
            "page": "probe.md",
            "heading": "1. 必须保持的标题（normative）",
            "fragment": "1-必须保持的标题normative",
        }
        errors = self.run_gate(rows=[row, row])
        self.assertTrue(any("duplicate" in error for error in errors), errors)

    def test_missing_inventory_is_red(self) -> None:
        errors = self.run_gate(write_inventory=False)
        self.assertTrue(any("missing" in error for error in errors), errors)

    def test_runner_wires_the_gate(self) -> None:
        source = (Path(__file__).resolve().parents[2] / "artifact_lint" / "runner.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("check_normative_title_inventory(lint)", source)


# --- Suite section: test_release_tool_manifest ---
import json
import tempfile
import unittest
from pathlib import Path

from tools.pipeline.release_tool_manifest import MANIFEST_PATH, load_manifest, registered_runners


class ToolTestSchedulingTest(unittest.TestCase):
    def test_rebuild_class_stays_serial_and_module_fixtures_prevent_splitting(self):
        import io
        import sys
        from contextlib import redirect_stdout
        from tools.pipeline import tool_self_tests as runner

        suite = unittest.defaultTestLoader.loadTestsFromName(runner.COLLABORATION)
        cases = list(runner._cases(suite))
        rebuild = [case for case in cases if runner._serial_fixture(case)]
        self.assertTrue(any(case.id().endswith(".test_clean_rebuild_preserves_drift") for case in rebuild))
        with mock.patch.object(runner, "_run", side_effect=list):
            self.assertCountEqual(runner._run_module(runner.COLLABORATION) + rebuild, cases)

        def record(group):
            return True, [case.id() for case in group], {"passed": len(cases)}, ""

        with (
            mock.patch.object(sys.modules[runner.COLLABORATION], "setUpModule", create=True),
            mock.patch.object(unittest.TestLoader, "discover", return_value=suite),
            mock.patch.object(runner, "_run", side_effect=record),
            mock.patch.object(runner, "ProcessPoolExecutor") as pool,
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(runner.main(["--jobs", "2"]), 0)
            pool.assert_not_called()

    def test_parallel_eligibility_does_not_depend_on_test_host(self):
        from tools.pipeline import tool_self_tests as runner

        modules = {runner.COLLABORATION, runner.PARALLEL_MODULES[1]}
        workers, scheduled, _ = runner.schedule(modules, 8, isolated=True, collaboration_fixture=False)
        self.assertEqual(workers, 2)
        self.assertCountEqual(scheduled, modules)
        workers, scheduled, _ = runner.schedule(modules, 8, isolated=True, collaboration_fixture=True)
        self.assertEqual(workers, 1)
        self.assertNotIn(runner.COLLABORATION, scheduled)
        workers, scheduled, reason = runner.schedule(modules, 8, isolated=False, collaboration_fixture=False)
        self.assertEqual((workers, scheduled), (1, []))
        self.assertIn("auditing", reason)

    def test_unapproved_skip_blocks_even_with_another_success(self):
        import io
        from contextlib import redirect_stdout
        from tools.pipeline import tool_self_tests as runner

        def missing_dependency():
            raise unittest.SkipTest("missing dependency")

        for others in ([], [unittest.FunctionTestCase(lambda: None)]):
            suite = unittest.TestSuite([unittest.FunctionTestCase(missing_dependency), *others])
            with mock.patch.object(unittest.TestLoader, "discover", return_value=suite), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(runner.main(["--jobs", "1"]), 1)
            self.assertIn("missing_dependency: missing dependency", output.getvalue())
            self.assertIn(f"passed={len(others)} skipped=1", output.getvalue())

    def test_loader_failure_and_zero_passes_block_the_gate(self):
        import io
        from contextlib import redirect_stdout
        from tools.pipeline import tool_self_tests as runner

        class KnownFailure(unittest.TestCase):
            @unittest.expectedFailure
            def runTest(self):
                self.fail("known")

        for errors in (["broken import"], []):
            loader = unittest.TestLoader()
            loader.errors = errors
            with mock.patch.object(unittest, "TestLoader", return_value=loader), \
                    mock.patch.object(loader, "discover", return_value=unittest.TestSuite([KnownFailure()])), \
                    redirect_stdout(io.StringIO()) as output:
                self.assertEqual(runner.main(["--jobs", "1"]), 1)
            self.assertIn("broken import" if errors else "expected_failures=1", output.getvalue())

    def test_serial_fallback_and_duplicate_ids_are_counted(self):
        import io
        from contextlib import redirect_stdout
        from tools.pipeline import tool_self_tests as runner

        case = unittest.FunctionTestCase(lambda: None)
        suite = unittest.TestSuite([case, unittest.TestSuite([case])])
        with mock.patch.object(runner.unittest.TestLoader, "discover", return_value=suite), \
                redirect_stdout(io.StringIO()) as output:
            self.assertEqual(runner.main(["--jobs", "2"]), 0)
        self.assertIn("Ran 2 tests", output.getvalue())

    def test_missing_or_extra_execution_and_failed_result_block_the_gate(self):
        import io
        from contextlib import redirect_stdout
        from tools.pipeline import tool_self_tests as runner

        case = unittest.FunctionTestCase(lambda: None)
        suite = unittest.TestSuite([case])
        for ok, ids in ((True, []), (True, [case.id(), case.id()]), (False, [case.id()])):
            with self.subTest(ok=ok, ids=ids), redirect_stdout(io.StringIO()), \
                    mock.patch.object(runner.unittest.TestLoader, "discover", return_value=suite), \
                    mock.patch.object(runner, "_run", return_value=(ok, ids, {"passed": len(ids)}, "")):
                self.assertEqual(runner.main(["--jobs", "1"]), 1)

    def test_worker_rejects_shared_writes_and_commands(self):
        from tools.pipeline import tool_self_tests as runner

        with mock.patch.object(runner.sys, "addaudithook") as install:
            runner._protect_workspace()
        audit = install.call_args.args[0]
        with self.assertRaises(RuntimeError):
            audit("open", (str(Path(runner.tempfile.gettempdir()).parent / "shared.json"), "w", runner.os.O_WRONLY))
        with self.assertRaises(RuntimeError):
            audit("subprocess.Popen", ("python",))


class ReleaseToolManifestTest(unittest.TestCase):
    def test_workflow_commands_match_supported_entrypoints(self):
        import yaml
        from tools import release_gate

        for workflow, script, arguments in (
            ("release-gate", "tools/release_gate.py", ["--strict"]),
            ("artifact-lint", "tools/checks/check_artifact_determinism.py", []),
        ):
            path = TOOLS.parent / ".github/workflows" / f"{workflow}.yml"
            job = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"][workflow]
            commands = [step["run"].split() for step in job["steps"] if script in step.get("run", "")]
            self.assertEqual(commands, [["python", script, *arguments]])
            if workflow == "release-gate":
                self.assertTrue(release_gate.parse_args(commands[0][2:]).strict)

    def test_invalid_options_do_not_launch_children(self):
        from tools import release_gate

        with patch.object(release_gate.subprocess, "run") as run, redirect_stderr(io.StringIO()):
            for args in (["--strcit"], ["--str"], ["--tier", "l2"], ["--tier="],
                         ["--tier=bad"], ["--tier=l1", "--tier=l2"], ["unknown"]):
                with self.subTest(args=args), self.assertRaises(SystemExit) as error:
                    release_gate.main(args)
                self.assertNotEqual(error.exception.code, 0)
            run.assert_not_called()

    def test_tiers_use_ids_even_if_labels_are_swapped(self):
        from tools import release_gate

        body = load_manifest()
        for row in body["checks"]:
            if row["check_id"] == "crossref":
                row["label"] = "site"
            elif row["check_id"] == "artifact_pipeline":
                row["label"] = "crossref"
        with patch("tools.pipeline.release_tool_manifest.load_manifest", return_value=body):
            for strict in (True, False):
                site = release_gate.release_checks(strict, "l2")
                self.assertEqual(site, [("site", ["node", "site/scripts/crossref-check.mjs"])])
                core = release_gate.release_checks(strict, "l1")
                self.assertIn("crossref", [label for label, _ in core])
                self.assertEqual(len(core), 4 if strict else 2)
                self.assertCountEqual(core + site, release_gate.release_checks(strict, "all"))
            body["pipelines"]["release_default"].remove("crossref")
            with self.assertRaisesRegex(ValueError, "incomplete"):
                release_gate.release_checks(False, "l2")

    def test_live_manifest_is_closed_and_every_owner_exists(self) -> None:
        body = load_manifest()

        self.assertEqual(
            body["pipelines"]["release_default"],
            ["artifact_pipeline", "formal_models", "crossref"],
        )
        self.assertEqual(
            body["pipelines"]["release_strict"],
            ["naming_coverage", "artifact_pipeline", "formal_models", "crossref", "tool_self_tests"],
        )
        self.assertEqual(len(body["pipelines"]["artifact_check"]), 14)
        self.assertNotIn("sdk_conformance_claim", body["pipelines"]["artifact_check"])
        self.assertIn("operation_closures", body["pipelines"]["artifact_check"])
        self.assertIn("cryptographic_kats", body["pipelines"]["artifact_check"])
        self.assertIn("managed_governance_contract", body["pipelines"]["artifact_check"])
        self.assertIn("content_history_contract", body["pipelines"]["artifact_check"])
        self.assertIn("realm_actor_contract", body["pipelines"]["artifact_check"])
        self.assertIn("artifact_lint", body["pipelines"]["artifact_check"])

    def test_missing_owner_script_is_rejected(self) -> None:
        body = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        body["checks"][0]["owner_script"] = "tools/missing.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "tools/data/release-tool-manifest.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(body), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "owner script does not exist"):
                load_manifest(path, root)

    def test_runner_not_registered_by_the_manifest_is_rejected(self) -> None:
        body = load_manifest()
        runners = {check_id: (lambda: 0) for check_id in body["pipelines"]["artifact_check"]}
        runners["hidden_check"] = lambda: 0

        with self.assertRaisesRegex(ValueError, r"unregistered=\['hidden_check'\]"):
            registered_runners("artifact_check", runners, manifest=body)

    def test_registered_check_without_a_runner_is_rejected(self) -> None:
        body = load_manifest()
        runners = {check_id: (lambda: 0) for check_id in body["pipelines"]["artifact_check"]}
        runners.pop("artifact_lint")

        with self.assertRaisesRegex(ValueError, r"missing=\['artifact_lint'\]"):
            registered_runners("artifact_check", runners, manifest=body)


class CoreInteropEvidenceGateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import base64
        from nacl.signing import SigningKey
        from tools.artifact_lint.fixtures import base58btc_encode
        from tools.generators.lib.reference_json import jcs_bytes
        from tools.release_gate import (
            CORE_INTEROP_EVIDENCE_DOMAIN_PREFIX,
            compute_tier_0_contract_digest,
            validate_certification_tiers,
        )

        cls.signing_key = SigningKey(bytes(range(1, 33)))
        pk_raw = bytes(cls.signing_key.verify_key)
        cls.did_key = "did:key:z" + base58btc_encode(b"\xed\x01" + pk_raw)
        cls.vm = cls.did_key + "#" + cls.did_key.removeprefix("did:key:")
        errors, cls.tier_0 = validate_certification_tiers()
        assert not errors, errors
        cls.contract_digest = compute_tier_0_contract_digest(cls.tier_0)
        cls._jcs_bytes = staticmethod(jcs_bytes)
        cls._domain_prefix = CORE_INTEROP_EVIDENCE_DOMAIN_PREFIX
        cls._b64encode = staticmethod(base64.urlsafe_b64encode)

    def _sign_doc(self, unsigned: dict) -> dict:
        doc = copy.deepcopy(unsigned)
        doc.pop("proof", None)
        sig = self.signing_key.sign(self._domain_prefix + self._jcs_bytes(doc)).signature
        doc["proof"] = {
            "verification_method": doc["issuer"]["verification_method"],
            "signature": self._b64encode(sig).decode("ascii").rstrip("="),
        }
        return doc

    def _valid_evidence(self) -> dict:
        suites = ["core_event_store", "sync", "state", "capability", "security_negative"]
        suite_reports = [
            {
                "suite": s,
                "verdict": "pass",
                "executed_cases": 10,
                "passed_cases": 10,
                "failed_cases": 0,
                "transcript_digest": "sha256:" + "d" * 64,
            }
            for s in suites
        ]
        unsigned = {
            "schema_version": "1",
            "certification_tier": "tier_0_core_interop",
            "specification_revision": "1234567890abcdef1234567890abcdef12345678",
            "contract_digest": self.contract_digest,
            "generated_at": "2026-12-25T09:00:00.000Z",
            "runner": {
                "name": "arkret-reference-validator",
                "version": "0.1.0",
                "runner_artifact_digest": "sha256:" + "e" * 64,
            },
            "implementations": [
                {
                    "implementation_id": "coland",
                    "implementation_version": "0.1.0",
                    "artifact_digest": "sha256:" + "a" * 64,
                    "service_describe_digest": "sha256:" + "1" * 64,
                    "client_session_authentication": "rfc9449_dpop",
                    "claimed_tier_0_profiles": list(self.tier_0["profiles"]),
                    "runner_result": "pass",
                    "passed_suites": suites,
                    "suite_results": suite_reports,
                },
                {
                    "implementation_id": "independent_station",
                    "implementation_version": "0.1.0",
                    "artifact_digest": "sha256:" + "b" * 64,
                    "service_describe_digest": "sha256:" + "2" * 64,
                    "client_session_authentication": "rfc9449_dpop",
                    "claimed_tier_0_profiles": list(self.tier_0["profiles"]),
                    "runner_result": "pass",
                    "passed_suites": suites,
                    "suite_results": suite_reports,
                },
            ],
            "issuer": {
                "id": self.did_key.replace("did:key:", "ak:did_core:key:"),
                "verification_method": self.vm,
            },
        }
        return self._sign_doc(unsigned)

    def test_stable_evidence_identifies_the_certified_checkout(self):
        from unittest.mock import patch
        from tools import release_gate
        import tempfile

        doc = self._valid_evidence()
        with tempfile.TemporaryDirectory() as tmp, patch.object(release_gate, "ROOT", Path(tmp)), \
                patch.object(release_gate.subprocess, "check_output", return_value=doc["specification_revision"]):
            evidence = Path(tmp) / "spec/v1/artifacts" / self.tier_0["evidence_artifact"]
            evidence.parent.mkdir(parents=True)
            evidence.write_text(json.dumps(self._sign_doc(dict(doc, specification_revision="a" * 40))))
            profiles = json.loads((Path(__file__).resolve().parents[3] / "spec/v1/artifacts/profiles/conformance-profiles.json").read_text())
            gap = Path(tmp) / "tools/data/registries/event-kind-vector-gap-registry.json"
            gap.parent.mkdir(parents=True)
            gap.write_bytes((Path(__file__).resolve().parents[3] / "tools/data/registries" / gap.name).read_bytes())
            err = release_gate.check_stable_promotion_evidence(release_tag_override="v1.0.0", profiles_override=profiles)
            self.assertIn("current certification source", err)

    def test_evidence_requires_typed_issuer_and_complete_execution_records(self):
        from tools.release_gate import verify_core_interop_evidence_document

        for label in ("missing", "empty", "incomplete", "zero", "untyped", "bare_method"):
            with self.subTest(label=label):
                doc = self._valid_evidence()
                row = doc["implementations"][0]
                if label == "missing":
                    del row["suite_results"]
                elif label == "empty":
                    row["suite_results"] = []
                elif label == "incomplete":
                    row["suite_results"].pop()
                elif label == "zero":
                    row["suite_results"][0].update(executed_cases=0, passed_cases=0)
                elif label == "untyped":
                    doc["issuer"]["id"] = self.did_key
                else:
                    doc["issuer"]["verification_method"] = self.did_key
                self.assertTrue(verify_core_interop_evidence_document(self._sign_doc(doc), tier_0=self.tier_0))

    def test_valid_signed_evidence_passes_release_gate_and_cli(self) -> None:
        from tools.release_gate import check_stable_promotion_evidence
        import tools.run_core_interop as cli

        doc = self._valid_evidence()
        self.assertIsNone(
            check_stable_promotion_evidence(
                release_tag_override="v1.0.0",
                evidence_override=doc,
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            ev_path = Path(tmp) / "core-interop-evidence.json"
            ev_path.write_text(json.dumps(doc), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["verify-evidence", str(ev_path)]), 0)
                self.assertEqual(cli.main(["contract-digest"]), 0)

    def test_negative_mutations_are_rejected_fail_closed(self) -> None:
        from tools.release_gate import check_stable_promotion_evidence

        # 1. Contract digest drift
        drifted = self._valid_evidence()
        drifted["contract_digest"] = "sha256:" + "f" * 64
        drifted = self._sign_doc(drifted)
        err = check_stable_promotion_evidence(release_tag_override="v1.0.0", evidence_override=drifted)
        self.assertIsNotNone(err)
        self.assertIn("contract_digest mismatch", str(err))

        # 2. Invalid zero specification_revision
        bad_rev = self._valid_evidence()
        bad_rev["specification_revision"] = "0" * 40
        bad_rev = self._sign_doc(bad_rev)
        self.assertIsNotNone(
            check_stable_promotion_evidence(release_tag_override="v1.0.0", evidence_override=bad_rev)
        )

        # 3. Tampered Ed25519 signature / payload
        tampered = self._valid_evidence()
        tampered["implementations"][0]["implementation_version"] = "9.9.9"
        err = check_stable_promotion_evidence(release_tag_override="v1.0.0", evidence_override=tampered)
        self.assertIsNotNone(err)
        self.assertIn("proof verification failed", str(err))

        # 4. Fewer than 2 distinct passing implementations
        single_impl = self._valid_evidence()
        single_impl["implementations"] = [single_impl["implementations"][0]]
        single_impl = self._sign_doc(single_impl)
        self.assertIsNotNone(
            check_stable_promotion_evidence(release_tag_override="v1.0.0", evidence_override=single_impl)
        )

        # 5. Missing required Tier 0 suite
        missing_suite = self._valid_evidence()
        missing_suite["implementations"][1]["passed_suites"] = ["core_event_store", "sync"]
        missing_suite["implementations"][1]["suite_results"] = missing_suite["implementations"][1]["suite_results"][:2]
        missing_suite = self._sign_doc(missing_suite)
        self.assertIsNotNone(
            check_stable_promotion_evidence(release_tag_override="v1.0.0", evidence_override=missing_suite)
        )

        # 6. Unknown extra property rejected by additionalProperties: false
        extra_prop = self._valid_evidence()
        extra_prop["undeclared_field"] = True
        self.assertIsNotNone(
            check_stable_promotion_evidence(release_tag_override="v1.0.0", evidence_override=extra_prop)
        )


if __name__ == "__main__":
    unittest.main()
