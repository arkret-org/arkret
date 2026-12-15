"""Release checks read canonical inputs rather than checked-in report mirrors."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.checks import check_event_reference_inventory as event_refs
from tools.checks import check_operation_completeness as completeness
from tools.checks import check_operation_string_classification as strings
from tools.checks import check_property_presence as presence
from tools.checks import check_schema_consumer_coverage as coverage
from tools.pipeline.refresh_normative_clause_digests import refresh
from tools.artifact_lint import schemas
from tools.artifact_lint.core import Lint
from tools.artifact_lint.prose import render_release_readiness_counts


class DerivedChecksTests(unittest.TestCase):
    def test_operation_without_schema_still_fails(self):
        for classification, expected in [("typed_schema", 0), ("schema_missing", 1)]:
            with self.subTest(classification=classification), patch.object(
                completeness,
                "build_report",
                return_value={"operations": [{"operation_id": "ak.example", "completeness_class": classification}]},
            ), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(completeness.check(), expected)

    def test_unresolved_schema_dispositions_still_fail(self):
        clean = {"unresolved_consumer_coverage": [], "unresolved_vector_disposition": []}
        for key in clean:
            with self.subTest(key=key), patch.object(
                coverage, "build_report", return_value={**clean, key: ["ak.schema.example.v1"]}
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
                presence.check()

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
            with patch.object(schemas, "ARTIFACTS", artifacts), patch.object(event_refs, "SCHEMAS", schema_dir):
                schemas.check_event_reference_inventory(lint)
            self.assertTrue(any("prev_refs is retired" in error for error in lint.errors))
            self.assertTrue(any("previous_commit_ref is required" in error for error in lint.errors))

    def test_release_counts_update_idempotently_and_reject_malformed_rows(self):
        text = "| Schema | 1 | source |\n\n" + chr(96) + "profile_sets" + chr(96) + " (3)\n"
        expected = {"Schema": 7, "profile_sets": 4}
        updated = render_release_readiness_counts(text, expected)
        self.assertEqual(updated, text.replace("| 1 |", "| 7 |").replace("(3)", "(4)"))
        self.assertEqual(render_release_readiness_counts(updated, expected), updated)
        for broken in (text.replace("| 1 |", "| ~1 |"), text + "| Schema | 1 | duplicate |\n"):
            with self.subTest(broken=broken), self.assertRaisesRegex(ValueError, "exactly one"):
                render_release_readiness_counts(broken, expected)


    def test_clause_digest_refresh_requires_named_reviewed_clauses(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "spec/v1/zh/example.md"
            source.parent.mkdir(parents=True)
            source.write_text("# One\n\nNormative prose.\n", encoding="utf-8")
            path = root / "spec/v1/artifacts/registry/normative-clause-registry.json"
            path.parent.mkdir(parents=True)
            rows = [
                {"clause_id": "AK-NC-001", "source_anchor": "spec/v1/zh/example.md#one",
                 "section_digest": "old-a", "evidence_refs": ["ak.vector.example.v1"]},
                {"clause_id": "AK-NC-002", "source_anchor": "spec/v1/zh/example.md#missing",
                 "section_digest": "old-b"},
            ]
            original = json.dumps({"clauses": rows})
            path.write_text(original, encoding="utf-8")
            changes = refresh(root, ["AK-NC-001"])
            self.assertEqual(path.read_text(encoding="utf-8"), original)
            self.assertEqual(changes[0][:2], ("AK-NC-001", "old-a"))
            self.assertTrue(changes[0][2].startswith("sha256:"))
            with self.assertRaisesRegex(ValueError, "source anchor does not exist"):
                refresh(root, ["AK-NC-001", "AK-NC-002"], write=True)
            self.assertEqual(path.read_text(encoding="utf-8"), original)
            refresh(root, ["AK-NC-001"], write=True)
            updated = json.loads(path.read_text(encoding="utf-8"))["clauses"]
            self.assertEqual(updated, [{**rows[0], "section_digest": changes[0][2]}, rows[1]])
            self.assertEqual(refresh(root, ["AK-NC-001"], write=True), [])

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
            (artifacts / "registry/profiles-dependency-graph.json").write_text(
                json.dumps(payload), encoding="utf-8"
            )
            lint = Lint()
            with patch.object(prose, "ARTIFACTS", artifacts):
                prose.check_profile_dependency_graph(lint)
            self.assertEqual(lint.errors, [])

            # Duplicate edge must fail exact check.
            dup_payload = {**payload, "edges": payload["edges"] * 2}
            (artifacts / "registry/profiles-dependency-graph.json").write_text(
                json.dumps(dup_payload), encoding="utf-8"
            )
            parse_json_file.cache_clear()
            read_text.cache_clear()
            lint = Lint()
            with patch.object(prose, "ARTIFACTS", artifacts):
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
            (artifacts / "registry/profiles-dependency-graph.json").write_text(
                json.dumps(pipeline.profiles_dependency_graph_payload(cyclic)), encoding="utf-8"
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
