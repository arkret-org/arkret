"""Verification tests for ruling 1414 (NC-DURATION-001 fixed elapsed ms contract)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[3]
ARTIFACTS = ROOT / "spec/v1/artifacts"
SCHEMA_DIR = ARTIFACTS / "schemas"
MAX_SAFE_INTEGER = 9007199254740991

sys.path.insert(0, str(ROOT))
from tools.artifact_lint import session_budget


def build_schema_registry() -> Registry:
    registry = Registry()
    for path in sorted(SCHEMA_DIR.glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        resource = Resource.from_contents(doc)
        if "$id" in doc:
            registry = registry.with_resource(doc["$id"], resource)
        registry = registry.with_resource(path.name, resource)
    return registry


class DurationContract1414Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()

    def validator(self, schema_file: str, pointer: str = "") -> Draft202012Validator:
        doc = json.loads((SCHEMA_DIR / schema_file).read_text(encoding="utf-8"))
        ref = doc["$id"] + (f"#{pointer}" if pointer else "")
        return Draft202012Validator({"$ref": ref}, registry=self.registry)

    def test_grant_constraint_duration_fields_bounds_and_rejections(self) -> None:
        validator = self.validator("grant-constraint.schema.json")
        for key in ("max_duration_ms", "max_session_duration_ms"):
            for value, valid in ((0, True), (MAX_SAFE_INTEGER, True), (-1, False), (1.5, False), (None, False)):
                self.assertEqual(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", key: value}), valid)
        self.assertFalse(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", "expires_after_ms": 1}))
        positive_fields = (
            "period_ms",
            "timeout_ms",
            "claim_max_age_ms",
            "key_rotation_period_ms",
            "max_key_age_ms",
        )
        for field in positive_fields:
            with self.subTest(field=field):
                self.assertTrue(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: 1}))
                self.assertTrue(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: 60000}))
                self.assertTrue(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: MAX_SAFE_INTEGER}))
                for bad in (0, -1, 1.5, MAX_SAFE_INTEGER + 1, "P", "PT", "P1M", "P1Y", "PT1H", "24h", True, None):
                    self.assertFalse(
                        validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: bad}),
                        f"{field}={bad!r} must be rejected",
                    )

        for field in ("max_duration_ms", "max_session_duration_ms"):
            with self.subTest(field=field):
                self.assertTrue(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: 0}))
                self.assertTrue(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: 3600000}))
                self.assertTrue(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: MAX_SAFE_INTEGER}))
                for bad in (-1, 0.5, MAX_SAFE_INTEGER + 1, "P", "PT", "P1M", "P1Y", "PT1H", "1h"):
                    self.assertFalse(
                        validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: bad}),
                        f"{field}={bad!r} must be rejected",
                    )

        # Quota period_ms
        base_quota = {
            "constraint_kind": "quota",
            "constraint_subkind": "rate",
            "effect": "allow",
            "max_operation_count": 10,
            "constraint_scope": "per_actor",
        }
        self.assertTrue(validator.is_valid({**base_quota, "period_ms": 1}))
        self.assertTrue(validator.is_valid({**base_quota, "period_ms": 3600000}))
        for bad in (0, -1, 1.5, MAX_SAFE_INTEGER + 1, "P", "PT", "P1M", "P1Y", "PT1H"):
            self.assertFalse(validator.is_valid({**base_quota, "period_ms": bad}))

        # Message edit/redact windows
        edit_base = {
            "constraint_kind": "temporal",
            "constraint_subkind": "edit_window",
            "effect": "allow",
            "applies_to_actions": ["ak.message.revise.own"],
        }
        self.assertTrue(validator.is_valid({**edit_base, "message_edit_window_ms": 900000}))
        for bad in (0, -1, 1.5, MAX_SAFE_INTEGER + 1, "P", "PT", "P1M", "P1Y", "PT15M"):
            self.assertFalse(validator.is_valid({**edit_base, "message_edit_window_ms": bad}))

        # Blob presign max ttl ms (1000..3600000)
        self.assertTrue(validator.is_valid({"constraint_kind": "quota", "constraint_subkind": "resource", "effect": "allow", "blob_presign_max_ttl_ms": 1000}))
        self.assertTrue(validator.is_valid({"constraint_kind": "quota", "constraint_subkind": "resource", "effect": "allow", "blob_presign_max_ttl_ms": 3600000}))
        for bad in (0, 999, 3600001, -1, 1000.5, "PT5M"):
            self.assertFalse(validator.is_valid({"constraint_kind": "quota", "constraint_subkind": "resource", "effect": "allow", "blob_presign_max_ttl_ms": bad}))

        # Retired field names rejected
        retired = (
            ("max_duration", "PT1H"),
            ("max_session_duration", "PT1H"),
            ("expires_after", "PT1H"),
            ("message_edit_window", "PT15M"),
            ("message_redact_window", "PT24H"),
            ("period", "PT1H"),
            ("timeout", "PT72H"),
            ("claim_max_age", "PT24H"),
            ("key_rotation_period", "P7D"),
            ("max_key_age", "P30D"),
            ("blob_presign_max_ttl_seconds", 300),
        )
        for old_name, old_val in retired:
            self.assertFalse(
                validator.is_valid({"constraint_kind": "temporal", "effect": "allow", old_name: old_val}),
                f"retired field {old_name} must be rejected",
            )

    def test_join_policy_gates_fixed_ms_and_rejections(self) -> None:
        validator = self.validator("event-payload.schema.json", "/$defs/join_policy_gate")
        cooldown = {
            "gate_id": "g_cooldown",
            "kind": "cooldown",
            "min_interval_since_leave_ms": 3600000,
        }
        self.assertTrue(validator.is_valid(cooldown))
        self.assertTrue(validator.is_valid({**cooldown, "min_interval_since_leave_ms": 1}))
        self.assertTrue(validator.is_valid({**cooldown, "min_interval_since_leave_ms": MAX_SAFE_INTEGER}))
        for bad in (0, -1, 1.5, MAX_SAFE_INTEGER + 1, "P", "PT", "P1M", "P1Y", "P7D", "24h"):
            self.assertFalse(validator.is_valid({**cooldown, "min_interval_since_leave_ms": bad}))
        self.assertFalse(
            validator.is_valid({"gate_id": "g_cooldown", "kind": "cooldown", "min_interval_since_leave": "P7D"})
        )

        challenge = {
            "gate_id": "g_challenge",
            "kind": "challenge_response",
            "provider_did": "did:web:captcha.example",
            "challenge_kinds": ["captcha"],
            "max_proof_age_ms": 300000,
        }
        self.assertTrue(validator.is_valid(challenge))
        for bad in (0, -1, 1.5, MAX_SAFE_INTEGER + 1, "P", "PT", "P1M", "P1Y", "PT5M"):
            self.assertFalse(validator.is_valid({**challenge, "max_proof_age_ms": bad}))
        self.assertFalse(
            validator.is_valid({**{k: v for k, v in challenge.items() if k != "max_proof_age_ms"}, "max_proof_age": "PT5M"})
        )

    def test_nullable_freshness_profile_and_domain_bounds(self) -> None:
        validator = self.validator("did-binding-contracts.schema.json", "/$defs/freshness_profile")
        base = {
            "freshness_profile_id": "ak.did_freshness.test.v1",
            "freshness_risk_tier": "high",
            "did_method_selector": ["*"],
            "fresh_for_ms": 300000,
            "hard_expiry_ms": 3600000,
        }
        for tier in ("low", "medium", "high"):
            self.assertTrue(validator.is_valid({**base, "freshness_risk_tier": tier}))
        self.assertFalse(validator.is_valid({**base, "freshness_risk_tier": "critical"}))
        self.assertTrue(validator.is_valid({**base, "fresh_for_ms": None, "hard_expiry_ms": None}))
        self.assertFalse(validator.is_valid({**base, "fresh_for_ms": 999}))
        self.assertFalse(validator.is_valid({**base, "fresh_for_ms": 0}))
        self.assertFalse(validator.is_valid({**base, "fresh_for_ms": MAX_SAFE_INTEGER + 1}))

    def test_deadline_boundaries_and_overflow(self) -> None:
        anchor = "2026-10-19T10:00:00.000Z"
        duration_ms = 60000
        # Before deadline
        self.assertEqual(
            session_budget.interval(anchor, duration_ms, {"trusted": True, "earliest": "2026-10-19T10:00:59.999Z", "latest": "2026-10-19T10:00:59.999Z"}),
            "match",
        )
        # At deadline (exclusive)
        self.assertEqual(
            session_budget.interval(anchor, duration_ms, {"trusted": True, "earliest": "2026-10-19T10:01:00.000Z", "latest": "2026-10-19T10:01:00.000Z"}),
            "no_match",
        )
        # After deadline
        self.assertEqual(
            session_budget.interval(anchor, duration_ms, {"trusted": True, "earliest": "2026-10-19T10:01:00.001Z", "latest": "2026-10-19T10:01:00.001Z"}),
            "no_match",
        )
        # Overflow yields unknown
        self.assertEqual(
            session_budget.interval(anchor, MAX_SAFE_INTEGER, {"trusted": True, "earliest": "2026-10-19T10:00:30.000Z", "latest": "2026-10-19T10:00:30.000Z"}),
            "unknown",
        )

    def test_calendar_and_external_protocol_contracts_unchanged(self) -> None:
        # Calendar recurrence still uses calendar interval / nth_of_period
        rec_validator = self.validator("calendar-event.schema.json", "/$defs/recurrence")
        self.assertTrue(rec_validator.is_valid({"frequency": "monthly", "interval": 1, "by_day": [{"day": "mo", "nth_of_period": 1}]}))

        # Grant constraint recurrence still accepts calendar window_start/window_end
        gc_validator = self.validator("grant-constraint.schema.json")
        self.assertTrue(
            gc_validator.is_valid({
                "constraint_kind": "temporal",
                "effect": "allow",
                "recurrence": {"frequency": "weekly", "days": ["mon"], "window_start": "09:00", "window_end": "17:00", "timezone": "UTC"},
            })
        )

        self.assertFalse(gc_validator.is_valid({
            "constraint_kind": "temporal",
            "effect": "allow",
            "recurrence": {"frequency": "weekly", "days_of_week": ["mon"]},
        }))

        # RFC 9421 and DPoP external protocol freshness metadata intact in contract-registry.json
        registry = json.loads((ARTIFACTS / "registry/contract-registry.json").read_text(encoding="utf-8"))
        profiles = registry["http_signature_contract_registry"]["freshness_profiles"]
        rfc9421 = next(p for p in profiles if p["freshness_profile_id"] == "ak.http_signature.freshness.v1")
        self.assertEqual(rfc9421["max_signature_lifetime_seconds"], 300)
        self.assertEqual(rfc9421["created_skew_seconds"], 30)
        dpop = next(p for p in profiles if p["freshness_profile_id"] == "ak.dpop.freshness.v1")
        self.assertEqual(dpop["iat_past_seconds"], 30)
        self.assertEqual(dpop["iat_future_seconds"], 30)
        self.assertEqual(dpop["jti_retention_seconds"], 60)

        # Invite receive policy count fields intact
        irp_validator = self.validator("invite-receive-policy.schema.json", "/$defs/receive_policy_constraints")
        self.assertTrue(
            irp_validator.is_valid({
                "new_source_quota": {
                    "window_ms": 86400000,
                    "default_source_count_per_window": 3,
                    "max_source_count_per_window": 10,
                    "retention_ms": 2592000000,
                    "default_source_count_per_retention": 30,
                    "max_source_count_per_retention": 200,
                }
            })
        )


if __name__ == "__main__":
    unittest.main()
