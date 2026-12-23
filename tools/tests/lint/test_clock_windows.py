"""Check current registry composition at admission and replay cuts."""

import json
import unittest
from copy import deepcopy
from unittest.mock import patch

from tools.artifact_lint import time_tolerances as gate
from tools.artifact_lint.core import Lint
from tools.generators.protocol_time import PAGE


class ClockWindows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = json.loads(gate.CONTRACT.read_text("utf-8"))
        registry = cls.catalog[gate.REGISTRY_KEY]
        cls.rows = {r["scenario_id"].split(".")[2]: r for r in registry["scenarios"]}
        cls.sizes = {t["tolerance_id"]: t["value"] for t in registry["tolerances"]}

    def bound(self, name):
        return self.sizes[self.rows[name]["tolerance_id"]]

    def test_table_drift(self):
        read = gate.read_text
        page = gate.SPEC_ROOT / PAGE
        with patch.object(gate, "read_text", lambda p: read(p).replace("30000", "30001") if p == page else read(p)):
            lint = Lint()
            gate.check_protocol_time_tolerance_closure(lint)
        self.assertTrue(any("clock table drift" in error for error in lint.errors))

    def test_no_private_budget(self):
        catalog = deepcopy(self.catalog)
        rows = catalog[gate.REGISTRY_KEY]["scenarios"]
        row = next(r for r in rows if r["scenario_id"] == self.rows["realm_current_assertion"]["scenario_id"])
        row["window"]["max_elapsed_ms"] += 1
        load = gate.load_json
        with patch.object(gate, "load_json", lambda lint, p: catalog if p == gate.CONTRACT else load(lint, p)):
            lint = Lint()
            gate.check_protocol_time_tolerance_closure(lint)
        self.assertTrue(any("window boundaries" in error for error in lint.errors))

    def test_realm_online(self):
        key = "realm_current_assertion"
        w = self.rows[key]["window"]

        def valid(delta, life=60000, elapsed=1):
            return (delta <= self.bound(key) and 0 < life <= w["max_lifetime_ms"]
                    and delta + life > 0 and 0 <= elapsed < min(life, w["max_elapsed_ms"]))

        for delta in (525, 30000, -59999):
            self.assertTrue(valid(delta))
        for delta in (30001, -60000):
            self.assertFalse(valid(delta))
        self.assertFalse(valid(0, 60001))
        self.assertFalse(valid(0, 0))
        self.assertFalse(valid(0, elapsed=30000))
        self.assertFalse(valid(0, 5000, 5000))

    def test_commit_floor_and_replay(self):
        def accept(previous, expiry):
            commit = max(100000, previous)
            return (155000 <= commit + self.bound("mls_claim_commit")
                    and 390000 <= commit + self.bound("approval_commit")
                    and commit < expiry, commit <= 100000 + self.bound("signal_commit"))
        self.assertEqual(accept(90000, 130000), (True, True))
        self.assertEqual(accept(140000, 130000), (False, False))
        self.assertEqual(self.bound("mls_claim_commit"), self.bound("mls_claim_replay"))

    def test_hlc_exhaustion(self):
        limit = self.rows["hlc_hard_limit"]["window"]["max_logical"]
        self.assertEqual(limit, 0xffff)
        self.assertLessEqual(0xfffe + 1, limit)
        self.assertGreater(0xffff + 1, limit)
