"""Validate proof family anchors and Event proof binding sources."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint import proof_context_schemas as gate
from tools.artifact_lint.core import Lint


def carrier_row(**overrides) -> dict:
    row = {
        "domain": "ak.probe.carrier_digest.v1",
        "object_family": "probe_carrier_digest",
        "primitive": "canonical_json_sha256",
        "binding_fields": ["realm_id"],
    }
    row.update(overrides)
    return row


class AnchorGateTest(unittest.TestCase):
    """A carrier-bound family that nothing defines is a promise nobody can keep."""

    def run_gate(
        self,
        rows: list[dict],
        *,
        prose: str | None = None,
        schema: dict | None = None,
        vectors: dict | None = None,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec_root = root / "spec"
            artifacts = spec_root / "artifacts"
            (spec_root / "zh" / "sync").mkdir(parents=True)
            (artifacts / "registry").mkdir(parents=True)
            (artifacts / "schemas").mkdir(parents=True)
            (artifacts / "fixtures").mkdir(parents=True)
            (spec_root / "zh" / "sync" / "probe.md").write_text(
                prose if prose is not None else "no anchor here", encoding="utf-8"
            )
            (artifacts / "schemas" / "probe.schema.json").write_text(
                json.dumps(schema if schema is not None else {"$defs": {}}), encoding="utf-8"
            )
            (artifacts / "registry" / "vector-registry.json").write_text(
                json.dumps(vectors if vectors is not None else {"vectors": []}), encoding="utf-8"
            )
            registry_path = artifacts / "registry" / "proof-context-registry.json"
            registry_path.write_text(
                json.dumps({"contexts": [], "domain_separations": rows}), encoding="utf-8"
            )
            lint = Lint()
            with (
                mock.patch.object(gate, "SPEC_ROOT", spec_root),
                mock.patch.object(gate, "ARTIFACTS", artifacts),
                mock.patch.object(gate, "PROOF_CONTEXT_REGISTRY", registry_path),
            ):
                gate.check_proof_context_carrier_family_anchors(lint)
            return lint.errors

    def test_family_defined_nowhere_fails(self) -> None:
        errors = self.run_gate([carrier_row()])
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("is defined nowhere", errors[0])

    def test_merkle_family_with_no_definition_fails(self) -> None:
        """The exact shape that was withdrawn: a Merkle separator with no prose."""
        errors = self.run_gate(
            [
                carrier_row(
                    domain="ak.events.checkpoint.leaf.v1",
                    object_family="events_checkpoint_leaf",
                    primitive="merkle_leaf_sha256",
                    binding_fields=["kind", "event_id"],
                )
            ]
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("events_checkpoint_leaf", errors[0])

    def test_prose_mention_does_not_anchor_the_family(self) -> None:
        errors = self.run_gate([carrier_row()], prose="probe_carrier_digest is …")
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("bare family/domain occurrence", errors[0])

    def test_domain_literal_does_not_anchor_the_family(self) -> None:
        errors = self.run_gate([carrier_row()], prose="see ak.probe.carrier_digest.v1")
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("bare family/domain occurrence", errors[0])

    def test_schema_mention_does_not_anchor_the_family(self) -> None:
        errors = self.run_gate(
            [carrier_row()], schema={"$defs": {"probe_carrier_digest": {}}}
        )
        self.assertEqual(len(errors), 1, errors)

    def test_vector_registry_mention_does_not_anchor_the_family(self) -> None:
        errors = self.run_gate(
            [carrier_row()], vectors={"vectors": ["probe_carrier_digest"]}
        )
        self.assertEqual(len(errors), 1, errors)

    def test_declared_reference_anchors_the_family(self) -> None:
        for field, value in (
            ("schema_ref", "schemas/probe.schema.json"),
            ("transcript_schema_refs", ["schemas/probe.schema.json"]),
            ("defined_in", "zh/sync/probe.md"),
            ("transcript_defined_in", "zh/sync/probe.md"),
        ):
            with self.subTest(field=field):
                self.assertEqual(self.run_gate([carrier_row(**{field: value})]), [])

    def test_object_bearing_primitive_is_left_to_the_schema_gate(self) -> None:
        self.assertEqual(self.run_gate([carrier_row(primitive="detached_signature")]), [])

    def test_shipped_registry_anchors_all_carrier_families(self) -> None:
        lint = Lint()
        gate.check_proof_context_carrier_family_anchors(lint)
        self.assertEqual(lint.errors, [])


class EventBindingSourceTest(unittest.TestCase):
    def test_event_bindings_use_declared_sources(self) -> None:
        lint = Lint()
        gate.check_domain_separation_binding_fields_are_carriable(lint)
        self.assertEqual(lint.errors, [])

    def test_unavailable_event_input_is_rejected(self) -> None:
        registry = json.loads(gate.PROOF_CONTEXT_REGISTRY.read_text(encoding="utf-8"))
        row = next(r for r in registry["contexts"] if r["object_family"] == "event_envelope")
        row["binding_fields"].append("undeclared_input?")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "proof-context-registry.json"
            path.write_text(json.dumps(registry), encoding="utf-8")
            lint = Lint()
            with mock.patch.object(gate, "PROOF_CONTEXT_REGISTRY", path):
                gate.check_domain_separation_binding_fields_are_carriable(lint)
            self.assertTrue(any("undeclared_input" in e for e in lint.errors))


class RunnerWiringTest(unittest.TestCase):
    def test_runner_calls_both_new_gates(self) -> None:
        source = (ROOT / "tools" / "artifact_lint" / "runner.py").read_text(encoding="utf-8")
        for name in (
            "check_digest_construction_registration",
            "check_realm_join_candidate_locator_contract",
            "check_realm_join_locator_carriers_and_bounds",
            "check_proof_context_carrier_family_anchors",
            "check_domain_separation_binding_fields_are_carriable",
        ):
            self.assertIn(f"{name}(lint)", source, f"{name} is imported but never invoked")


if __name__ == "__main__":
    unittest.main()
