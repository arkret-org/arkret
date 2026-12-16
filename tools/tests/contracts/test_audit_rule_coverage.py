"""Check the normative audit table against the checks enrolled by the lint runner."""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


class AuditRuleCoverage(unittest.TestCase):
    def test_every_rule_names_a_registered_check(self):
        expected = {f"AUD-{family}-{index:02d}"
                    for family, count in (("META", 2), ("FIELD", 8), ("STRUCT", 6), ("REST", 8))
                    for index in range(1, count + 1)}
        runner = ast.parse((ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8"))
        main = next(node for node in runner.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        checks = {call.func.id for call in ast.walk(main)
                  if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)}
        seen = set()
        for path in (ROOT / "spec/v1/zh").rglob("*.md"):
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.startswith("| `AUD-"):
                    continue
                _, code, rule, bindings, _ = line.split("|")
                name = code.strip().strip("`")
                self.assertNotIn(name, seen)
                seen.add(name)
                self.assertTrue(rule.strip(), name)
                for binding in bindings.strip().split("、"):
                    self.assertRegex(binding, r"^`check_\w+`$")
                    self.assertIn(binding.strip("`"), checks, name)
        self.assertEqual(expected, seen)
