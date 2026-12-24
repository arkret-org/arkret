"""Check fixture runners and executable payload examples."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint import fixtures as gate

FIXTURE_ROOT = gate.ARTIFACTS / "fixtures"
PAYLOAD_COVERAGE = FIXTURE_ROOT / "event-payload-validation-fixture.json"


class FixtureRunnerSuiteContractTest(unittest.TestCase):
    def _run(self, path: Path | None = None, mutate=None) -> list[str]:
        original_load_json = gate.load_json
        documents = {}
        if mutate is not None:
            assert path is not None
            document = copy.deepcopy(original_load_json(gate.Lint(), path))
            mutate(document)
            documents[path.resolve()] = document

        def load_json_with_mutation(lint, target):
            return documents.get(target.resolve(), original_load_json(lint, target))

        gate.load_json = load_json_with_mutation
        try:
            lint = gate.Lint()
            gate.check_fixture_runner_contract(lint)
            return lint.errors
        finally:
            gate.load_json = original_load_json

    def _newly_reported(self, path: Path, mutate) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(path, mutate)) - baseline)

    # ---- the live baseline ----------------------------------------------

    def test_the_live_fixture_set_is_clean(self) -> None:
        self.assertEqual(self._run(), [])

    def test_payload_validation_has_both_outcomes(self) -> None:
        cases = gate.load_json(gate.Lint(), PAYLOAD_COVERAGE)["schema_validation_cases"]
        self.assertEqual({case["expect_valid"] for case in cases}, {True, False})

    def test_an_unregistered_runner_kind_is_reported(self) -> None:
        def mutate(document: dict) -> None:
            document["runner"]["kind"] = "not_a_registered_runner"

        reported = self._newly_reported(PAYLOAD_COVERAGE, mutate)
        self.assertTrue(
            any("runner.kind is not registered" in error for error in reported), reported
        )


if __name__ == "__main__":
    unittest.main()
