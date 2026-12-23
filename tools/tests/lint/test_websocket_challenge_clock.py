"""Exercise WebSocket timing independently of authentication proof KATs."""

import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from tools.artifact_lint.core import ARTIFACTS
from tools.artifact_lint.session_budget import instant


class Challenge:
    """Abstract connection-local slot after static binding and signature checks."""

    def __init__(self, ttl_ms):
        self.lock = threading.Lock()
        self.pending = True
        self.ttl_ms = ttl_ms

    def disconnect(self):
        with self.lock:
            self.pending = False

    def consume(self, elapsed_ms, now_ms, iat, skew_ms):
        with self.lock:
            if not self.pending:
                return False
            self.pending = False
            return (0 <= elapsed_ms < self.ttl_ms
                    and abs(iat - now_ms // 1000) * 1000 <= skew_ms)


class ChallengeClockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        catalog = json.loads((ARTIFACTS / 'registry/contract-registry.json').read_text('utf8'))
        registry = catalog['protocol_time_tolerance_registry']
        rows = {row['scenario_id']: row for row in registry['scenarios']}
        magnitude = {row['tolerance_id']: row['value'] for row in registry['tolerances']}
        cls.skew_ms = magnitude[rows['ak.time_tolerance.dpop.v1']['tolerance_id']]
        fixture = json.loads((ARTIFACTS / 'fixtures/websocket-binding-fixture.json').read_text('utf8'))
        kat = fixture['dpop_kat']
        cls.iat = kat['decoded']['claims']['iat']
        cls.ttl_ms = (instant(kat['expires_at']) - instant(kat['issued_at'])) // timedelta(milliseconds=1)

    def test_consumption_not_receipt_decides(self):
        self.assertEqual(self.ttl_ms, 5000)
        for limit, received, waited, expected in (
            (3000, 2999, 0, True), (3000, 2999, 1, False),
            (5000, 4999, 0, True), (5000, 4999, 1, False), (5000, 4999, 2, False),
        ):
            elapsed = received + waited
            result = Challenge(limit).consume(elapsed, self.iat * 1000 + elapsed, self.iat, self.skew_ms)
            self.assertEqual(result, expected, (limit, received, waited))

    def test_wall_time_only_applies_to_proof(self):
        for delta, expected in ((-31, False), (-30, True), (30, True), (31, False)):
            result = Challenge(self.ttl_ms).consume(999, self.iat * 1000 + 999, self.iat + delta, self.skew_ms)
            self.assertEqual(result, expected)

    def test_concurrent_attempts_and_owner_change(self):
        slot = Challenge(self.ttl_ms)
        start = threading.Barrier(2)

        def submit(_):
            start.wait()
            return slot.consume(1, self.iat * 1000, self.iat, self.skew_ms)

        with ThreadPoolExecutor(2) as workers:
            self.assertEqual(sum(workers.map(submit, (1, 2))), 1)
        slot = Challenge(self.ttl_ms)
        slot.disconnect()
        self.assertFalse(slot.consume(1, self.iat * 1000, self.iat, self.skew_ms))
