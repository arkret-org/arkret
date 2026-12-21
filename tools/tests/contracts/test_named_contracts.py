"""Fail-closed case accounting for the offline reference runners."""
from copy import deepcopy
import json
import unittest

from tools.generators.lib.fixture_cases import case_groups
from tools.checks.check_fixture_cases import ARTIFACTS, CATALOG, run


class ContractCases(unittest.TestCase):
    def test_all_declared_contracts(self):
        for name, contract in json.loads(CATALOG.read_bytes()).items():
            with self.subTest(fixture=name):
                doc = json.loads((ARTIFACTS / "fixtures" / name).read_bytes())
                results = run(name, doc)
                self.assertTrue(results and all(item["assertions"] > 0 for item in results))
                for section in contract["sections"]:
                    if section == "rules":
                        doc["rules"].reverse()
                    else:
                        dict(case_groups(doc))[section].reverse()
                self.assertEqual(results, run(name, doc))

    def test_private_state_mutations(self):
        file = "private-client-state-fixture.json"
        doc = json.loads((ARTIFACTS / "fixtures" / file).read_bytes())
        for mutation in ("delete", "duplicate", "lost_identity", "wrong_prediction"):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                changed = deepcopy(doc)
                rows = changed["cases"]
                case = next(item for item in rows if item["case_id"] == "lost_lock_reply")
                if mutation == "delete":
                    rows.remove(case)
                elif mutation == "duplicate":
                    rows.append(case)
                elif mutation == "lost_identity":
                    case["name"] = case.pop("case_id")
                else:
                    case["expected"][1] += 1
                run(file, changed)
