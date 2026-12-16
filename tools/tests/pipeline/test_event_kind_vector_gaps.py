"""Structured, locatable Event-kind evidence and release-gap gate tests (2349)."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tools.checks.check_event_kind_vector_gaps as gate

KIND = "ak.moderation.decision"
OTHER_KIND = "ak.strand.create"
ACTIVE_VECTOR = "ak.vector.moderation.decision.v1"
INACTIVE_VECTOR = "ak.vector.moderation.retired.v1"


class EventKindVectorGapTest(unittest.TestCase):
    def _setup(
        self,
        tmp: str,
        fixture: dict,
        *,
        declared_rows: list[dict] | None = None,
        vectors: list[dict] | None = None,
        release_tag: str = "v1.0.0-candidate",
    ) -> tuple[Path, Path]:
        root = Path(tmp)
        artifacts = root / "spec/v1/artifacts"
        documents = {
            artifacts / "fixtures/authority.json": fixture,
            artifacts / "registry/vector-registry.json": {
                "vectors": vectors
                if vectors is not None
                else [
                    {"vector_id": ACTIVE_VECTOR, "status": "active"},
                    {"vector_id": INACTIVE_VECTOR, "status": "retired"},
                ]
            },
            artifacts / "registry/event-kind-registry.json": {
                "event_kinds": [{"event_kind": KIND, "status": "active"}]
            },
            artifacts / "registry/event-kind-vector-gap-registry.json": {
                "uncovered_event_kinds": declared_rows
                if declared_rows is not None
                else [
                    {
                        "event_kind": KIND,
                        "priority": "high",
                        "rationale": "Positive acceptance evidence is pending.",
                    }
                ]
            },
            root / "spec/v1/release-metadata.json": {"release_tag": release_tag},
        }
        for path, document in documents.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(document), encoding="utf-8")
        return root, artifacts

    def run_check(self, fixture: dict, **kwargs) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as tmp:
            root, artifacts = self._setup(tmp, fixture, **kwargs)
            buf = io.StringIO()
            with (
                patch.object(gate, "ROOT", root),
                patch.object(gate, "ARTIFACTS", artifacts),
                patch.object(gate, "REGISTRY", artifacts / "registry/event-kind-vector-gap-registry.json"),
                contextlib.redirect_stdout(buf),
                contextlib.redirect_stderr(buf),
            ):
                rc = gate.main()
            return rc, buf.getvalue()

    def test_positive_locatable_case_covers_event_kind(self):
        fixture = {
            "runner": {"kind": "json_schema_and_semantic_cases"},
            "covers_vectors": [ACTIVE_VECTOR],
            "schema_validation_cases": [
                {
                    "name": "positive_moderation_decision",
                    "expect_valid": True,
                    "semantic_outcome": "accept",
                    "instance": {"kind": KIND, "payload": {"decision": "approve"}},
                }
            ],
        }
        rc, out = self.run_check(fixture, declared_rows=[])
        self.assertEqual(rc, 1, out)  # shape alone cannot establish acceptance
        fixture["cases"] = [{
            "name": "moderation_transition",
            "input": {"kind": KIND, "payload": {"decision": "approve"}},
            "prestate": {"pending": True}, "expected_state": {"pending": False},
            "expected_effects": ["accept"],
        }]
        rc, out = self.run_check(fixture, declared_rows=[])
        self.assertEqual(rc, 0, out)
        # Declaring a gap for an already-covered kind fails as stale.
        rc_stale, out_stale = self.run_check(fixture)
        self.assertEqual(rc_stale, 1)
        self.assertIn("stale=['ak.moderation.decision']", out_stale)

    def test_rejection_only_cannot_masquerade_as_positive_coverage(self):
        fixture = {
            "runner": {"kind": "json_schema_and_semantic_cases"},
            "covers_vectors": [ACTIVE_VECTOR],
            "schema_validation_cases": [
                {
                    "name": "negative_moderation_decision",
                    "expect_valid": False,
                    "semantic_outcome": "reject",
                    "expected_reason_code": "schema_violation",
                    "instance": {"kind": KIND, "payload": {}},
                }
            ],
        }
        rc, out = self.run_check(fixture, declared_rows=[])
        self.assertEqual(rc, 1)
        self.assertIn("missing=['ak.moderation.decision']", out)

    def test_permission_suffix_inactive_vector_and_unasserted_cases_do_not_cover(self):
        cases = {
            "permission_list": {
                "runner": {"kind": "named_suite"},
                "covers_vectors": [ACTIVE_VECTOR],
                "cases": [{"name": "perm", "expected": "ok", "actions": [KIND]}],
            },
            "suffix_match_only": {
                "runner": {"kind": "named_suite"},
                "covers_vectors": [ACTIVE_VECTOR],
                "cases": [{"name": "moderation_decision", "expected": "ok", "note": "moderation_decision"}],
            },
            "inactive_vector": {
                "runner": {"kind": "named_suite"},
                "covers_vectors": [INACTIVE_VECTOR],
                "cases": [{"name": "pos", "expected": "accept", "event": {"kind": KIND, "payload": {}}}],
            },
            "missing_assertion": {
                "runner": {"kind": "named_suite"},
                "covers_vectors": [ACTIVE_VECTOR],
                "cases": [{"name": "no_assert", "event": {"kind": KIND, "payload": {}}}],
            },
            "dynamic_wrong_kind": {
                "runner": {"kind": "named_suite"},
                "covers_vectors": [ACTIVE_VECTOR],
                "cases": [{"name": "dyn_wrong", "input": {"x": 1}, "produced_event_kind": OTHER_KIND}],
            },
        }
        for label, fixture in cases.items():
            with self.subTest(label=label):
                rc, out = self.run_check(fixture, declared_rows=[])
                self.assertEqual(rc, 1, f"{label} should not report coverage: {out}")

    def test_valid_dynamic_construction_case_counts(self):
        fixture = {
            "runner": {"kind": "named_suite"},
            "covers_vectors": [ACTIVE_VECTOR],
            "cases": [
                {
                    "name": "dyn_moderation",
                    "input": {"target": "ev1"},
                    "produced_event_kind": KIND,
                    "prestate": {"pending": True},
                    "expected_state": {"pending": False},
                    "expected_effects": ["resolve"],
                    "expected_outcome": "accept",
                }
            ],
        }
        rc, out = self.run_check(fixture, declared_rows=[])
        self.assertEqual(rc, 0, out)

    def test_nested_event_cannot_inherit_parent_proof_or_state(self):
        fixture = {
            "runner": {"kind": "named_suite"}, "covers_vectors": [ACTIVE_VECTOR],
            "cases": [{
                "name": "embedded_reference",
                "input": {"kind": OTHER_KIND, "payload": {"nested": {"kind": KIND, "payload": {}}}},
                "prestate": {"pending": True}, "expected_state": {"pending": False},
                "expected_effects": ["accept"], "expected_signature": "sig",
                "public_key_hex": "01", "expected_event_id": "id",
            }],
        }
        rc, out = self.run_check(fixture, declared_rows=[])
        self.assertEqual(rc, 1, out)
        self.assertIn("missing=['ak.moderation.decision']", out)

    def test_candidate_vs_stable_release_gate_enforcement(self):
        empty_fixture = {"runner": {"kind": "named_suite"}, "covers_vectors": [ACTIVE_VECTOR], "cases": []}
        # Candidate allows explicit high-priority gap row.
        rc_cand, out_cand = self.run_check(empty_fixture, release_tag="v1.0.0-candidate")
        self.assertEqual(rc_cand, 0, out_cand)
        # Stable blocks on high-priority gap row.
        rc_stable, out_stable = self.run_check(empty_fixture, release_tag="v1.0.0")
        self.assertEqual(rc_stable, 1)
        self.assertIn("stable promotion blocked", out_stable)
        # Stable allows disclosed normal-priority gap row.
        rc_norm, out_norm = self.run_check(
            empty_fixture,
            release_tag="v1.0.0",
            declared_rows=[{"event_kind": KIND, "priority": "normal", "rationale": "Disclosed in release notes."}],
        )
        self.assertEqual(rc_norm, 0, out_norm)
        # Duplicate row or invalid priority always fails.
        rc_dup, out_dup = self.run_check(
            empty_fixture,
            declared_rows=[
                {"event_kind": KIND, "priority": "high", "rationale": "a"},
                {"event_kind": KIND, "priority": "high", "rationale": "b"},
            ],
        )
        self.assertEqual(rc_dup, 1)
        self.assertIn("duplicate event_kind", out_dup)


if __name__ == "__main__":
    unittest.main()
