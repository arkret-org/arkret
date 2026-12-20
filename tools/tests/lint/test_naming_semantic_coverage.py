"""Unit tests for 1909 semantic naming coverage checks."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.artifact_lint import naming_contracts
from tools.artifact_lint.core import Lint
from tools.checks import check_naming_coverage


class NamingSemanticCoverageTests(unittest.TestCase):
    def test_historical_regressions_are_independent_of_current_counts(self):
        original = json.loads(check_naming_coverage.COVERAGE_MATRIX_PATH.read_bytes())
        compare = check_naming_coverage.historical_regressions
        self.assertEqual(list(compare(original, original)), [])
        changed = json.loads(json.dumps(original))
        row = next(r for r in changed["rules"] if r["rule_id"] == "NC-SIGNER-001")
        row["enforced_by"]["functions"].remove("cross_domain_naming.py:check_cross_domain_naming")
        self.assertTrue(any("NC-SIGNER-001" in e for e in compare(original, changed)))
        row = next(r for r in changed["rules"] if len(r["applies_to"]) > 1)
        row["applies_to"].pop()
        self.assertTrue(any("lost applies_to" in e for e in compare(original, changed)))
        changed["rules"].pop()
        self.assertTrue(any("deleted" in e for e in compare(original, changed)))

    def test_coverage_report_counts_are_mutually_exclusive(self) -> None:
        contract = check_naming_coverage.measure_rule_contract()
        self.assertTrue(contract["available"])
        total = (
            contract["full_coverage"]
            + contract["partial_coverage"]
            + contract["prose_only_count"]
            + contract["uncovered_count"]
        )
        self.assertEqual(total, contract["rules"])
        self.assertEqual(contract["uncovered_count"], 0)
        self.assertEqual(
            contract["prose_only"],
            [],
        )

    def test_policy_field_conflict_across_ref_and_allof_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            schemas = root / "schemas"
            schemas.mkdir(parents=True)
            (schemas / "base.schema.json").write_text(
                json.dumps({
                    "$defs": {
                        "base": {
                            "type": "object",
                            "properties": {
                                "retention_policy_id": {"type": "string"},
                            },
                        }
                    }
                }),
                encoding="utf-8",
            )
            (schemas / "child.schema.json").write_text(
                json.dumps({
                    "$defs": {
                        "child": {
                            "allOf": [{"$ref": "base.schema.json#/$defs/base"}],
                            "properties": {
                                "retention_profile": {"type": "string"},
                            },
                        }
                    }
                }),
                encoding="utf-8",
            )
            lint = Lint()
            with mock.patch.object(naming_contracts, "ARTIFACTS", root):
                naming_contracts.check_policy_field_contracts(lint)
            self.assertTrue(
                any("NC-POLICYFIELD-001" in e and "retention" in e for e in lint.errors),
                lint.errors,
            )

    def test_independent_policy_axes_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            schemas = root / "schemas"
            schemas.mkdir(parents=True)
            (schemas / "ok.schema.json").write_text(
                json.dumps({
                    "$defs": {
                        "obj": {
                            "type": "object",
                            "properties": {
                                "rate_limit_policy_id": {"type": "string"},
                                "retention_profile": {"type": "string"},
                            },
                        }
                    }
                }),
                encoding="utf-8",
            )
            lint = Lint()
            with mock.patch.object(naming_contracts, "ARTIFACTS", root):
                naming_contracts.check_policy_field_contracts(lint)
            self.assertEqual(lint.errors, [])

    def test_misplaced_creator_field_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            schemas = root / "schemas"
            schemas.mkdir(parents=True)
            (schemas / "bad.schema.json").write_text(
                json.dumps({
                    "$defs": {
                        "other": {
                            "type": "object",
                            "properties": {
                                "creator_actor_id": {"type": "string"},
                            },
                        }
                    }
                }),
                encoding="utf-8",
            )
            lint = Lint()
            with mock.patch.object(naming_contracts, "ARTIFACTS", root):
                naming_contracts.check_audit_field_contracts(lint)
            self.assertTrue(
                any("NC-AUDIT-001" in e and "creator_actor_id" in e for e in lint.errors),
                lint.errors,
            )

    def test_nullable_created_by_with_identity_branch_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            schemas = root / "schemas"
            schemas.mkdir(parents=True)
            (schemas / "ok.schema.json").write_text(
                json.dumps({
                    "$defs": {
                        "view": {
                            "type": "object",
                            "properties": {
                                "created_by": {
                                    "oneOf": [
                                        {"type": "null"},
                                        {"type": "string"},
                                    ]
                                }
                            },
                        }
                    }
                }),
                encoding="utf-8",
            )
            lint = Lint()
            with mock.patch.object(naming_contracts, "ARTIFACTS", root):
                naming_contracts.check_audit_field_contracts(lint)
            self.assertEqual(lint.errors, [])

    def test_set_event_without_payload_description_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg_dir = root / "registry"
            reg_dir.mkdir(parents=True)
            (reg_dir / "event-kind-registry.json").write_text(
                json.dumps({
                    "event_kinds": [
                        {"event_kind": "ak.example.flag.set", "payload": ""},
                    ]
                }),
                encoding="utf-8",
            )
            lint = Lint()
            with mock.patch.object(naming_contracts, "ARTIFACTS", root):
                naming_contracts.check_facet_set_event_evidence(lint)
            self.assertTrue(
                any("NC-FACETEVENT-001" in e and "ak.example.flag.set" in e for e in lint.errors),
                lint.errors,
            )

    def test_wire_roles_reject_swaps_type_drift_and_unreviewed_owners(self):
        roles = {"delivery_target": ["receipt"], "identity_label": ["profile"],
                 "preview": ["strand/$defs/metadata"], "single_subject": ["proof"]}
        did = {"$ref": "./common-ids.schema.json#/$defs/did_core_id"}
        text = {"type": "string"}
        docs = {
            "common-ids.schema.json": {"$defs": {"did_core_id": text}},
            "receipt.schema.json": {"properties": {"recipient_id": did}},
            "profile.schema.json": {"properties": {"display_name": text}},
            "proof.schema.json": {"properties": {"audience_id": did}},
            "strand.schema.json": {"$defs": {"metadata": {"properties": {"summary": text}}}},
        }

        def check(schemas):
            lint = Lint()
            naming_contracts._check_wire_roles(lint, schemas, roles, {})
            return lint.errors

        self.assertEqual(check(docs), [])
        for owner, prop, shape in (
            ("receipt", "audience_id", did), ("proof", "recipient_id", did),
            ("receipt", "recipient_id", text), ("proof", "audience_id", {"type": "array", "items": did}),
            ("profile", "title", text), ("profile", "name", text),
            ("strand", "summary", text), ("strand", "title", text),
            ("unknown", "description", text), ("profile", "display_name", {"type": "integer"}),
        ):
            with self.subTest(owner=owner, field=prop):
                mutated = dict(docs)
                mutated[owner + ".schema.json"] = {"properties": {prop: shape}}
                rule = "NC-AUDIENCE-001" if owner in {"receipt", "proof"} else "NC-TEXTFIELD-001"
                self.assertTrue(any(rule in msg for msg in check(mutated)))
        self.assertTrue(any("stale" in m for m in check({})))

    def test_live_checks_pass_on_current_spec(self) -> None:
        lint = Lint()
        naming_contracts.check_wire_field_roles(lint)
        naming_contracts.check_policy_field_contracts(lint)
        naming_contracts.check_audit_field_contracts(lint)
        naming_contracts.check_facet_set_event_evidence(lint)
        self.assertEqual(lint.errors, [])


if __name__ == "__main__":
    unittest.main()
