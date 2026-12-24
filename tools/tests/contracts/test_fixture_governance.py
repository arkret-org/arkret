"""Failure probes for named scenarios and clean generation."""
import copy
import json
import random
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.artifact_lint.security_evidence import _resolve_pointer
from tools.checks import check_applet_management_source as applet
from tools.checks import check_artifact_determinism as gate


from tools.checks.check_vector_registry_traceability import runner_errors


class GovernanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suite = applet.AppletManagementSourceTests()
        cls.suite.f = json.loads((applet.ART / "fixtures/applet-management-source-fixture.json").read_bytes())
        cls.cases = applet.index_cases(cls.suite.f)

    def test_runner_contracts(self):
        fixtures = applet.ART / "fixtures"
        self.assertEqual(runner_errors(fixtures), [])
        seen = set()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "probe.json"
            for source in sorted(fixtures.glob("*.json")):
                doc = json.loads(source.read_bytes())
                kind = doc["runner"]["kind"]
                if kind in seen:
                    continue
                seen.add(kind)
                with self.subTest(kind=kind):
                    for runner in ({**doc["runner"], "command": "unsafe"}, {}, {"kind": "unknown"}):
                        path.write_text(json.dumps({**doc, "runner": runner}))
                        self.assertTrue(runner_errors(path.parent))
                    path.write_text(json.dumps({"runner": doc["runner"]}))
                    if kind != "named_suite":
                        self.assertTrue(runner_errors(path.parent))
        self.assertEqual(len(seen), 8)

    def test_schema_dependencies(self):
        from tools.artifact_lint.fixtures import Lint, check_fixture_schema_validation_cases

        for path in sorted((applet.ART / "fixtures").glob("*.json")):
            data = json.loads(path.read_bytes())
            rows = data.get("schema_validation_cases", [])
            if any("instance_from" in row for row in rows):
                rows.reverse()
                lint = Lint()
                check_fixture_schema_validation_cases(lint, path, data)
                self.assertFalse(lint.errors, lint.errors[:2])
        a = {"case_id": "a", "instance_from": "b"}
        b = {"case_id": "b", "instance_from": "a"}
        for rows, reason in (([a], "unresolved"), ([a, b], "cyclic"), ([a, a], "duplicate")):
            lint = Lint()
            check_fixture_schema_validation_cases(lint, path, {"schema_validation_cases": rows})
            self.assertIn(reason, str(lint.errors))

    def test_entrypoint_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("a.json", "b.json"):
                (Path(tmp) / name).write_text(json.dumps(self.suite.f))
            errors = runner_errors(Path(tmp))
            self.assertTrue(any("a.json" in error and "b.json" in error
                                and "duplicate case_id" in error for error in errors))

    def test_every_security_binding_survives_reordering(self):
        for path in sorted((applet.ART / "fixtures").glob("*.json")):
            document = json.loads(path.read_bytes())
            for entry in document.get("security_evidence", []):
                for point in entry["decision_points"]:
                    for ref in point["evidence"]:
                        with self.subTest(file=path.name, evidence=ref):
                            before = _resolve_pointer(document, ref)
                            self.assertIsNotNone(before)
                            document.get("cases", []).reverse()
                            self.assertIs(before, _resolve_pointer(document, ref))
        row = {"case_id": "probe"}
        for rows in ([row, row], []):
            self.assertIsNone(_resolve_pointer({"cases": rows}, "/cases/@case_id=probe"))
        self.assertIsNone(_resolve_pointer({"cases": [row]}, "/cases/0"))

    def test_reordering_and_collision(self):
        doc = copy.deepcopy(self.suite.f)
        random.Random(42).shuffle(doc["cases"])
        self.assertEqual(applet.index_cases(doc), self.cases)
        for invalid in ("missing-step", doc["cases"][1]["case_id"], "", "MR_1", "a\n"):
            doc["cases"][0]["case_id"] = invalid
            with self.assertRaises(ValueError):
                applet.index_cases(doc)
        case = copy.deepcopy(self.cases["expiry_race"])
        case["steps"].pop(0)
        with self.assertRaises(AssertionError):
            self.suite.execute(case)

    def test_wrapper_must_bind_the_signed_creation_event(self):
        for key, wrong in (("request_canonical_digest", "sha256:" + "0" * 64),
                           ("action", "ak.strand.create")):
            case = copy.deepcopy(self.cases["changed_wrapper"])
            step, = (row for row in case["steps"] if row["action"] == "submit_wrapper")
            step["signed_approval"]["input"][key] = wrong
            with self.subTest(key=key), self.assertRaises(AssertionError):
                self.suite.execute(case)

    def test_mutants(self):
        original = applet.Ledger.admit

        def mutant(kind):
            def admit(ledger, basis, now, **kwargs):
                accepted = ledger.status == "accepted"
                if kind == "inclusive" and now == ledger.ttl:
                    now -= 1
                if kind == "truncate":
                    ledger.ttl = min(ledger.ttl, 300000)
                if kind == "transfer" and ledger.governor == "G1":
                    ledger.ttl += 100
                if kind == "disclose":
                    kwargs["visible"] = True
                value = original(ledger, basis, now, **kwargs)
                if kind == "pending" and value == "denied":
                    ledger.status = "pending"
                if kind == "nonce" and value == "failed_precondition":
                    ledger.consumed.extend(ledger.required)
                if kind == "quota" and accepted:
                    ledger.quota += 1
                if kind == "pollute" and value == "invalid_approval":
                    ledger.outcomes[kwargs["votes"][0]] = ledger.commit
                return value
            return admit

        for fault, case_id in (
            ("inclusive", "expired"), ("truncate", "long_window"),
            ("pending", "expiry_race"), ("nonce", "expired"),
            ("quota", "concurrent_replay"), ("transfer", "governor_transfer"),
            ("pollute", "changed_wrapper"), ("disclose", "disclosure"),
        ):
            with self.subTest(fault=fault, case_id=case_id):
                self.suite.execute(self.cases[case_id])
                with patch.object(applet.Ledger, "admit", mutant(fault)), self.assertRaises(AssertionError):
                    self.suite.execute(self.cases[case_id])

    def test_clean_rebuild_preserves_drift(self):
        with tempfile.TemporaryDirectory(dir=gate.scratch_parent()) as tmp:
            root = Path(tmp) / "checkout"
            output = Path("spec/result")
            (root / "spec").mkdir(parents=True)
            (root / "tools").mkdir()
            (root / output).write_bytes(b"edited")
            (root / "tools/artifact_pipeline.py").write_text(
                "from pathlib import Path\np = Path('spec/result')\n"
                "assert not p.exists()\np.write_bytes(b'generated')\n", encoding="utf-8"
            )
            before = gate.snapshot(root)
            first, second = (gate.rebuild(root, Path(tmp) / name, (output,)) for name in ("one", "two"))
            self.assertEqual(first, second)
            self.assertEqual(gate.compare(before, first, second), ["spec/result"])
            self.assertEqual(gate.snapshot(root), before)
            self.assertEqual(gate.compare(first, first, before), ["spec/result"])
