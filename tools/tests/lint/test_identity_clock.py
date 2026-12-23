"""Exercise signed clock guards against explicit activation and read cuts."""

from unittest import TestCase

from tools.checks.identity_clock import (
    active_at, claim_at_commit, liveness, method_versions, private_response_shape,
)


class IdentityClock(TestCase):
    def test_chain_expiry_applies_only_to_affirmative_nonempty_paths(self):
        self.assertTrue(private_response_shape(True, 0, 110_000))
        self.assertTrue(private_response_shape(False, 1, 110_000))
        self.assertFalse(private_response_shape(True, 1, 110_000))
        self.assertTrue(private_response_shape(True, 2, 110_000, 110_000))
        self.assertFalse(private_response_shape(True, 1, 110_000, 109_999))

    def test_genesis_exception_cannot_select_a_future_rotation(self):
        for source in ({"same_registration": True}, {"same_genesis": True}):
            for cut, index in ((170_000, 0), (199_999, 0), (200_000, 1)):
                self.assertEqual(method_versions([100_000, 200_000], cut, **source), [index])
            self.assertEqual(method_versions([100_000], 200_000, **source), [0])
        self.assertEqual(method_versions([100_000], 99_999), [])
        self.assertEqual(method_versions([100_000], 40_000, same_registration=True), [0])
        self.assertEqual(method_versions([100_000], 39_999, same_registration=True), [])
        self.assertEqual(method_versions([100_000], 70_000, same_genesis=True), [0])
        self.assertEqual(method_versions([100_000], 69_999, same_genesis=True), [])

    def test_implicit_activation_does_not_advance_the_parent_or_a_schedule(self):
        for name in ("endpoint_cert", "generation_cert", "device_window", "policy_republication", "recovery_key"):
            def active(immediate=True, parent_start=80_000, revoked=False):
                return active_at(name, 150_000, 100_000, immediate=immediate,
                                 parent_start=parent_start, parent_end=200_000, revoked=revoked)

            self.assertTrue(active())
            self.assertFalse(active(immediate=False))
            self.assertFalse(active(parent_start=101_000))
            self.assertFalse(active(revoked=True))

    def test_directory_requery_never_refreshes_evidence(self):
        for request in ("first", "another"):
            with self.subTest(request=request):
                self.assertTrue(liveness(True, 0, 30_000, 29_999, history=False, revoked=False))
                self.assertFalse(liveness(True, 0, 30_000, 30_000, history=False, revoked=False))
                self.assertFalse(liveness(True, 0, 30_000, 4_900 + 25_000 + 200, history=False, revoked=False))
                self.assertFalse(liveness(True, 0, 30_000, 1, history=False, revoked=True))
                self.assertTrue(liveness(True, 0, 30_000, 35_000, history=True, revoked=False))
                self.assertFalse(liveness(False, 0, 30_000, 35_000, history=True, revoked=False))

    def test_add_claim_uses_the_original_commit(self):
        record = {
            "kind": "add",
            "committed_at": "2026-09-28T12:00:03.000Z",
            "claim_attestation": {
                "claimed_at": "2026-09-28T12:01:03.000Z",
                "expires_at": "2026-09-28T12:02:00.000Z",
            },
        }
        self.assertTrue(claim_at_commit(record))
        record["committed_at"] = "2026-09-28T12:00:02.999Z"
        self.assertFalse(claim_at_commit(record))
        record["committed_at"] = record["claim_attestation"]["expires_at"]
        self.assertFalse(claim_at_commit(record))
