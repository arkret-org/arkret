"""Acceptance vectors for authorization cuts, recovery capacity and client isolation."""

import base64
import itertools
import json
import unittest
from dataclasses import replace
from math import inf

from tools.artifact_lint.core import ARTIFACTS, Lint
from tools.artifact_lint.time_tolerances import check_protocol_time_tolerance_closure
from tools.checks.admission_boundaries import (
    Cut, LIMITS, MIB, admit, agent, approval, direct, leg, manifest, private_slots,
    reaction_context, widget,
)

BASE = Cut(4, 3, 700, 2000, 300, 512, 1024, 2048, 4096)
ACTUAL = (1000,) * 7


class AdmissionBoundaries(unittest.TestCase):
    def test_protocol_clocks(self):
        lint = Lint()
        check_protocol_time_tolerance_closure(lint)
        self.assertEqual(lint.errors, [])
        for a, b in itertools.product((-1, 0, 1), repeat=2):
            self.assertEqual(leg(a, b, 0), a == b == -1)
            self.assertTrue(leg(a, b, 0, entering=False))

    def test_first_and_historical_vote(self):
        signed = ("did", "method", "key", "approval")
        self.assertEqual(approval(signed=signed, current=signed), "consume")
        for key in (None, ("did", "method", "new", "approval"), signed[:-1] + ("other",)):
            self.assertEqual(approval(signed=signed, current=key), "no_effect")
            self.assertEqual(approval(signed=signed, current=key, history=True), "original")
        for gate in ("revision", "fresh", "unused", "evidence"):
            self.assertEqual(approval(signed=signed, current=signed, **{gate: False}), "no_effect")
        self.assertEqual(approval(signed=signed, current=None, history=True,
                                  evidence=False), "unverifiable")

    def test_direct_continuity(self):
        path = ARTIFACTS / "fixtures/direct-conversation-runtime-endpoint-repair-fixture.json"
        rows = json.loads(path.read_text(encoding="utf-8"))["bound_group_continuity"]
        self.assertEqual(len(rows), 8)
        for row in rows:
            self.assertEqual(direct(**row["facts"]), row["expected"], row["case_id"])

    def test_reservation(self):
        exact = replace(BASE, event=BASE.event + MIB - BASE.single()[0])
        self.assertEqual(admit(None, exact, ACTUAL), "accepted")
        self.assertEqual(admit(exact, replace(exact, event=exact.event+1), ACTUAL),
                         "failed_precondition")
        for changed in (replace(exact, slots=8), replace(exact, occupied=4),
                        replace(exact, slots=8, occupied=5), replace(exact, peer_outer=inf),
                        replace(exact, leaf=1 << 64)):
            self.assertEqual(admit(exact, changed, ACTUAL), "failed_precondition")
            self.assertEqual(admit(exact, changed, ACTUAL, pure_cleanup=True), "accepted")
        self.assertEqual(admit(exact, exact, ACTUAL, successor=(exact, 2)), "failed_precondition")
        self.assertEqual(admit(exact, exact, ACTUAL, successor=(exact, 1)), "accepted")
        self.assertEqual(admit(None, replace(BASE, slots=8192, occupied=6000,
                         tree=3000000), ACTUAL), "accepted")
        for i, limit in enumerate(LIMITS):
            oversized = list(ACTUAL)
            oversized[i] = limit + 1
            self.assertEqual(admit(BASE, BASE, oversized, pure_cleanup=True), "payload_too_large")

    def test_small_tree_wire_lengths(self):
        # Serialize 0x0001 path nodes with the longest leaf-by-leaf resolution.
        def vector(payload):
            n = len(payload)
            return (bytes([n]) if n < 64 else (n | 0x4000).to_bytes(2, "big")) + payload
        ciphertext = vector(bytes(32)) + vector(bytes(48))
        for slots in (2, 4, 8):
            for mask in range(1, 1 << slots):
                leaves = {j for j in range(slots) if mask & (1 << j)}
                if len(leaves) < 2:
                    continue
                cap = replace(BASE, slots=slots, occupied=len(leaves))
                for sender, removed in itertools.permutations(leaves, 2):
                    path = bytearray()
                    for level in range((slots-1).bit_length()):
                        count = sum((j >> level) == ((sender >> level) ^ 1)
                                    for j in leaves - {removed})
                        if count:
                            path.extend(vector(bytes(32)) + vector(ciphertext * count))
                    wire = bytes(cap.handshake) + bytes(7) + path
                    actual = len(base64.urlsafe_b64encode(wire).rstrip(b"="))
                    self.assertLessEqual(cap.event + actual, cap.single()[0])

    def test_private_manifest_and_quota(self):
        self.assertTrue(manifest({"private"}, ["private"], private=True))
        self.assertTrue(manifest({"project"}, ["project"]))
        for heads in (["project", "project"], ["project", "control"], ["other"], []):
            self.assertFalse(manifest({"project"}, heads))
        self.assertFalse(manifest({"private", "project"}, ["private", "project"], True))
        actions = [("a", "create"), ("a", "paused"), ("a", "solo"), ("b", "create")]
        self.assertEqual(private_slots(1, actions), {"a": "solo"})
        actions += [("a", "terminal"), ("b", "create"), ("a", "terminal"), ("c", "create")]
        self.assertEqual(private_slots(1, actions), {"a": "terminal", "b": "active"})

    def test_client_isolation(self):
        self.assertTrue(widget())
        for key in ("isolated", "enforceable", "authorized", "same_instance", "trusted_origin"):
            self.assertFalse(widget(**{key: False}))
        self.assertFalse(widget(hops=(True, False)))
        for scope in ("a", "b"):
            self.assertTrue(agent(scope, scope))
            self.assertFalse(agent(scope, scope, external_tool=True))
            self.assertFalse(agent(scope, scope, context_matches=False))
        self.assertFalse(agent("a", "b"))
        exchange = dict(registered=True, mounted=True, direction=True, disclosure=True)
        self.assertTrue(agent("a", "private", **exchange))
        for key in exchange:
            self.assertFalse(agent("a", "private", **{**exchange, key: False}))
        original = reaction_context("author", 1)
        self.assertEqual(original, reaction_context("author", 2))
        self.assertNotEqual(original, reaction_context("other", 1))
        self.assertNotEqual(original, reaction_context("author", 3600000))
        self.assertEqual(original, reaction_context("moderator", 3600000, original=original))
