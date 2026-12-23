"""Mutation tests for creator MLS transaction boundaries."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint import fixtures as lint_fixtures

REGISTRY_PATH = lint_fixtures.MLS_CREATOR_BOOTSTRAP_REGISTRY_PATH.resolve()
FIXTURE_PATH = lint_fixtures.MLS_CREATOR_BOOTSTRAP_FIXTURE_PATH.resolve()


class MlsCreatorBootstrapTransactionLintTest(unittest.TestCase):
    def _run(self, *, mutate_registry=None, mutate_fixture=None, mutate_contract=None, mutate_schema=None) -> list[str]:
        original_load_json = lint_fixtures.load_json
        overrides: dict[Path, object] = {}

        def snapshot(path: Path, mutate) -> None:
            document = copy.deepcopy(original_load_json(lint_fixtures.Lint(), path))
            mutate(document)
            overrides[path] = document

        if mutate_registry is not None:
            snapshot(REGISTRY_PATH, mutate_registry)
        if mutate_fixture is not None:
            snapshot(FIXTURE_PATH, mutate_fixture)
        if mutate_contract is not None:
            snapshot((lint_fixtures.ARTIFACTS / "registry" / "contract-registry.json").resolve(), mutate_contract)
        if mutate_schema is not None:
            snapshot((lint_fixtures.ARTIFACTS / "schemas" / "event-payload.schema.json").resolve(), mutate_schema)

        def load_json_with_overrides(lint, path):
            resolved = path.resolve()
            if resolved in overrides:
                return overrides[resolved]
            return original_load_json(lint, path)

        lint_fixtures.load_json = load_json_with_overrides
        try:
            lint = lint_fixtures.Lint()
            lint_fixtures.check_mls_creator_bootstrap_transaction(lint)
            return lint.errors
        finally:
            lint_fixtures.load_json = original_load_json

    def test_committed_tree_passes(self) -> None:
        self.assertEqual(self._run(), [])

    def test_invalid_clock_cannot_be_accepted_winner(self) -> None:
        def mutate(fixture):
            fixture["timestamp_gate_cases"][1]["expected"]["timestamp_eligible_as_accepted_winner"] = True
        self.assertTrue(any("does not recompute" in e for e in self._run(mutate_fixture=mutate)))

    def test_invalid_clock_cannot_write_accepted_effects(self) -> None:
        def mutate(fixture):
            fixture["timestamp_gate_cases"][1]["expected"]["mismatch_accepted_effects"] = ["public_blob", "genesis_slot"]
        self.assertTrue(any("does not recompute" in e for e in self._run(mutate_fixture=mutate)))

    def test_duplicate_payload_clock_is_forbidden(self) -> None:
        def mutate(fixture):
            fixture["timestamp_gate_cases"][0]["event"]["payload"]["created_at"] = "2026-10-02T12:41:42.286Z"
        self.assertTrue(any("does not recompute" in e for e in self._run(mutate_fixture=mutate)))

    def test_timestamp_all_scopes_and_presence_cases_are_required(self) -> None:
        for index in range(9):
            with self.subTest(index=index):
                errors = self._run(mutate_fixture=lambda f: f["timestamp_gate_cases"].pop(index))
                self.assertTrue(any("every scope" in e for e in errors))

    def test_timestamp_contract_cannot_introduce_tolerance(self) -> None:
        def mutate(catalog):
            row = next(r for r in catalog["event_kind_registry"]["event_kinds"] if r["event_kind"] == "ak.mls.genesis")
            row["genesis_timestamp_contract"]["comparison"] = "one_millisecond_tolerance"
        self.assertTrue(any("one signed clock" in e for e in self._run(mutate_contract=mutate)))

    def test_timestamp_schema_annotation_cannot_drift(self) -> None:
        def mutate(schema):
            del schema["$defs"]["mls_genesis_payload"]["x-arkret-genesis-timestamp-contract"]
        self.assertTrue(any("schema annotation" in e for e in self._run(mutate_schema=mutate)))

    def test_missing_post_commit_crash_case(self) -> None:
        self.assertTrue(self._run(mutate_fixture=lambda f: f["crash_cases"].pop()))

    def test_staging_requires_replay_material(self) -> None:
        self.assertTrue(self._run(mutate_registry=lambda r: r["states"][0]["required_durable_fields"].pop()))

    def test_winner_resolution_is_required(self) -> None:
        self.assertTrue(self._run(mutate_registry=lambda r: r["transitions"].pop(3)))


if __name__ == "__main__":
    unittest.main()
