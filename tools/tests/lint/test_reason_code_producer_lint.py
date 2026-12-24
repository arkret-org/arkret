"""Check active and reserved error and reason code producer contracts."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint.core import Lint
from tools.artifact_lint.reason_code_producers import check_reason_code_producer_paths


def active(code: str) -> dict:
    return {"code": code, "status": "active"}


def reserved(code: str) -> dict:
    return {
        "code": code,
        "status": "reserved",
        "applies_to": ["test_surface"],
        "activation_condition": "Add a canonical machine producer in the same release.",
    }


def registry_with(*rows: dict) -> dict:
    return {"codes": [], "reason_codes": list(rows)}


def run(
    registry: dict,
    artifacts: dict[str, str] | None = None,
) -> list[str]:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        art = root / "artifacts"
        (art / "registry").mkdir(parents=True)
        (art / "registry" / "error-code-registry.json").write_text(
            json.dumps(registry), encoding="utf-8"
        )
        for name, text in (artifacts or {}).items():
            path = art / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        lint = Lint()
        check_reason_code_producer_paths(lint, artifacts_root=art)
        return [str(error) for error in lint.errors]


REFERENCING_SCHEMA = {
    "schemas/example.schema.json": json.dumps(
        {"description": "reducer rejects with reason_code=bound_code when the cell is bottom"}
    )
}


class ReasonCodeProducerLintTest(unittest.TestCase):
    def test_runner_registers_the_shared_error_code_producer_gate(self) -> None:
        source = (ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8")
        self.assertIn("check_reason_code_producer_paths(lint)", source)

    def test_cross_repo_reason_code_use_excludes_generated_declarations(self):
        from tools.artifact_lint.reason_code_producers import implementation_references
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "arkret"
            for name, content in (
                ("arkret/tools/checks/event.py", 'reject("scope_ref_mismatch")'),
                ("arkret-rust-sdk/crates/a/src/generated/decl.rs", 'ReasonCode::UNUSED'),
                ("coland/crates/domain/src/call.rs", 'arkret_wire::ReasonCode::RECORDING_STATE_TRANSITION_INVALID'),
            ):
                path = root.parent / name
                path.parent.mkdir(parents=True)
                path.write_text(content, encoding="utf-8")
            live = {"recording_state_transition_invalid", "scope_ref_mismatch"}
            self.assertEqual(implementation_references(root, live | {"unused"}), live)

    def test_referenced_code_passes(self) -> None:
        errors = run(registry_with(active("bound_code")), REFERENCING_SCHEMA)
        self.assertEqual(errors, [])

    def test_active_unreferenced_code_fails(self) -> None:
        errors = run(
            registry_with(active("bound_code"), active("orphan_code")),
            REFERENCING_SCHEMA,
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("orphan_code) is active but has no machine producer path", errors[0])

    def test_reserved_unreferenced_code_passes(self) -> None:
        errors = run(
            registry_with(active("bound_code"), reserved("orphan_code")),
            REFERENCING_SCHEMA,
        )
        self.assertEqual(errors, [])

    def test_reserved_code_must_not_be_emitted(self) -> None:
        errors = run(
            registry_with(reserved("bound_code")), REFERENCING_SCHEMA
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("reserved but a machine artifact emits/references it", errors[0])

    def test_reserved_code_requires_applies_to_and_activation_condition(self) -> None:
        errors = run(
            registry_with({"code": "orphan_code", "status": "reserved"}),
        )
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(any("requires a non-empty unique applies_to" in error for error in errors))
        self.assertTrue(any("requires activation_condition" in error for error in errors))

    def test_unknown_status_is_rejected(self) -> None:
        errors = run(
            registry_with({"code": "orphan_code", "status": "planned"}),
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("status must be one of", errors[0])

    def test_substring_match_is_not_a_reference(self) -> None:
        artifacts = {
            "schemas/example.schema.json": json.dumps({"description": "see orphan_code_v2 and xorphan_code"})
        }
        errors = run(registry_with(active("orphan_code")), artifacts)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("orphan_code) is active but has no machine producer path", errors[0])

    def test_generated_report_does_not_count_as_producer(self) -> None:
        artifacts = {"reports/some-report.json": json.dumps({"codes": ["orphan_code"]})}
        errors = run(registry_with(active("orphan_code")), artifacts)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("orphan_code) is active but has no machine producer path", errors[0])

    def test_current_registry_matches_producers(self) -> None:
        lint = Lint()
        check_reason_code_producer_paths(lint)
        self.assertEqual(lint.errors, [])


if __name__ == "__main__":
    unittest.main()
