"""Exercise explicit per-page delivery selections without server I/O."""
import json
import unittest

from tools.artifact_lint.welcome_delivery_queue import ACK_WINDOW_MS, FIXTURE, Queue, ack_indices
from tools.checks.fixture_edge import edge


class RecipientPageTests(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.queue = Queue(dict(capacity=3, recipient="human"), self.doc["objects"])

    def test_closed_selection_rejected_without_lookup(self):
        for indices in (None, [], [False], [1, 0], [0, 0], [-1], [100], ["1"], [1.0], list(range(101))):
            for token in ("known", "other"):
                body = {"acknowledgement_token": token, "acknowledged_indices": indices}
                self.assertEqual(self.queue.acknowledge(body, "current", []), "schema_violation")
        self.assertIsNone(ack_indices({"acknowledgement_token": "old"}))
        self.assertIsNone(ack_indices({"acknowledgement_token": "a", "acknowledged_indices": [0], "extra": 1}))
        self.assertEqual(self.queue.lookups, 0)
        self.assertEqual(ack_indices({"acknowledgement_token": "a", "acknowledged_indices": list(range(100))}),
                         list(range(100)))

    def test_missing_original_stops_all_and_terminal_replay_survives(self):
        q = self.queue
        q.enqueue("local", ["a", "dm"])
        q.read("list", "current", None, 2, "page")
        body = {"acknowledgement_token": "page", "acknowledged_indices": [0, 1]}
        dm = q.rows.pop("dm")
        self.assertEqual(q.acknowledge(body, "current", ["a", "dm"]), "temporarily_unavailable")
        self.assertEqual(q.rows["a"]["state"], "queued")
        q.rows["dm"] = dm
        self.assertEqual(q.acknowledge(body, "current", ["a", "dm"]), 2)
        q.now = ACK_WINDOW_MS - 1
        self.assertEqual(q.acknowledge(body, "current", ["a", "dm"]), 0)
        q.now += 1
        self.assertEqual(q.acknowledge(body, "current", ["a", "dm"]), "invalid_ack_token")

    def test_expired_cursor_never_changes_the_issued_page(self):
        q = self.queue
        q.enqueue("local", ["a", "dm"])
        q.read("list", "current", None, 1, "page")
        self.assertGreaterEqual(q.pages["page"]["expires_at"], q.cursors["page"]["expires_at"])
        q.now = q.cursors["page"]["expires_at"]
        self.assertEqual(q.read("list", "current", "page", 1, "next"), "denied")
        body = {"acknowledgement_token": "page", "acknowledged_indices": [0]}
        self.assertEqual(q.acknowledge(body, "current", ["a"]), 1)

    def test_all_transcripts(self):
        for case in self.doc["cases"]:
            queue = Queue(case, self.doc["objects"])
            for step in case["steps"]:
                with self.subTest(case=case["case_id"], step=step):
                    self.assertEqual(queue.step(step["action"], step["args"]), step["expect"])
        edge_cases = json.loads(FIXTURE.with_name("protocol-edge-cases-fixture.json").read_text(encoding="utf-8"))
        row = next(case for case in edge_cases["cases"] if case["case_id"] == "explicit_delivery_ack")

        def compare(actual, expected):
            self.assertEqual(actual, expected)
            return 1

        self.assertGreater(edge(row, compare), 0)
