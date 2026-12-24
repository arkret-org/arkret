"""Business cuts exercised against the current protocol time registry."""

import json
from pathlib import Path
import unittest


ART = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
REGISTRY = json.loads((ART / "registry/contract-registry.json").read_bytes())[
    "protocol_time_tolerance_registry"
]
SCENARIOS = {r["scenario_id"]: r for r in REGISTRY["scenarios"]}
LIMITS = {r["tolerance_id"]: r["value"] for r in REGISTRY["tolerances"]}


def scenario(name):
    return SCENARIOS[f"ak.time_tolerance.{name}.v1"]


def usable(name, issued, expiry, now, *, elapsed=None, upstream=None, revoked=False):
    """Elapsed is measured from the local request start, never from a remote timestamp."""
    entry = scenario(name)
    window = entry["window"]
    if revoked or now >= expiry or (upstream is not None and expiry > upstream):
        return False
    if not 0 < expiry - issued <= window["max_lifetime_ms"]:
        return False
    if issued - now > LIMITS[entry["tolerance_id"]]:
        return False
    if window["elapsed"] == "request":
        return elapsed is not None and 0 <= elapsed < min(window["max_elapsed_ms"], expiry - issued)
    return window["elapsed"] == "unknown" and elapsed is None


class ConsentMediaTime(unittest.TestCase):
    def test_request_bound_read_and_invitation_release(self):
        for name, lifetime in (
            ("consent_human_read", 30000),
            ("consent_signed_read", 60000),
            ("call_invitation_admission", 60000),
        ):
            with self.subTest(name=name):
                row = scenario(name)
                self.assertEqual(row["window"]["expiry"], "strict")
                self.assertEqual(row["direction"], "future_only")
                self.assertTrue(usable(name, 30000, 30000 + lifetime, 0, elapsed=14999))
                self.assertFalse(usable(name, 30001, 30001 + lifetime, 0, elapsed=1))
                self.assertFalse(usable(name, 0, lifetime + 1, 0, elapsed=1))
                self.assertFalse(usable(name, 0, lifetime, lifetime, elapsed=1))
                self.assertFalse(usable(name, 0, lifetime, 0, elapsed=15000))
                self.assertFalse(usable(name, 0, lifetime, 0))
                self.assertFalse(usable(name, 0, 6000, 0, elapsed=6000))
                self.assertFalse(usable(name, 0, lifetime, 0, elapsed=1, upstream=lifetime - 1))

    def test_human_read_is_not_portable(self):
        defs = json.loads((ART / "schemas/consent-operations.schema.json").read_bytes())["$defs"]
        unsigned = defs["human_self_consent_current_read_response_body"]
        self.assertNotIn("proof", unsigned["properties"])
        self.assertNotIn("governance_generation", unsigned["properties"])
        self.assertFalse(unsigned["additionalProperties"])
        self.assertIn("proof", defs["consent_current_read_response_body"]["required"])
        self.assertFalse(usable("consent_human_read", 0, 60000, 0, elapsed=1))

    def test_original_proxy_window_cannot_restart_on_retry(self):
        original_deadline = 20000
        name = "consent_proxy_write"
        self.assertTrue(usable(name, 0, 20000, 19999, upstream=original_deadline))
        self.assertFalse(usable(name, 0, 20000, 20000, upstream=original_deadline))
        self.assertFalse(usable(name, 5000, 25000, 20000, upstream=original_deadline))
        self.assertFalse(usable(name, 0, 20000, 1, elapsed=0))
        self.assertEqual(scenario(name)["window"]["max_lifetime_ms"], 30000)

    def test_single_hop_publish_and_media_cut(self):
        for name, lifetime in (("consent_publish", 30000), ("consent_admission_cut", 10000)):
            with self.subTest(name=name):
                self.assertTrue(usable(name, 0, lifetime, lifetime - 1))
                self.assertFalse(usable(name, 0, lifetime, lifetime))
                self.assertFalse(usable(name, 0, lifetime + 1, 0))
                self.assertFalse(usable(name, 0, lifetime, 1, elapsed=0))
                self.assertFalse(usable(name, 0, lifetime, 1, upstream=lifetime - 1))
                self.assertFalse(usable(name, 0, lifetime, 1, revoked=True))

    def test_capture_commit_deadline_and_local_consumption(self):
        for name in ("capture_start", "capture_dek"):
            with self.subTest(name=name):
                self.assertEqual(scenario(name)["window"]["expiry"], "strict")
                self.assertFalse(usable(name, 0, 30000, 35000))
                self.assertTrue(usable(name, 20000, 50000, 35000))
                self.assertFalse(usable(name, -25000, 5000, 6000))
                self.assertFalse(usable(name, 0, 30000, 30000))
                self.assertFalse(usable(name, 0, 30001, 29999))
                self.assertFalse(usable(name, 0, 30000, 10000, upstream=10000))
                self.assertFalse(usable(name, 0, 30000, 1000, revoked=True))
                self.assertFalse(usable(name, 0, 30000, 1000, elapsed=0))
