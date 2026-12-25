"""Client-observable recovery decisions, status derivation, and installation-isolated call sequences."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from tools.artifact_lint.error_outcomes import compile_outcomes, select_recovery

ROOT = Path(__file__).resolve().parents[3]
REGISTRY_ROOT = ROOT / "spec/v1/artifacts/registry"


def simulate_push_unregister_sequence(
    rows: list[dict],
    server_outcome: str,
    local_disable_intent_active: bool = True,
    second_attempt_conflicts: bool = False,
) -> tuple[tuple[str, ...], str, int]:
    """Return (call_sequence, target_registration_or_object, write_side_effect_count)."""
    original_reg = "reg_A"
    calls = [f"unregister({original_reg}@rev1)"]
    request = {"push_registration_handle": original_reg, "event": {"revision": "1"}}
    if server_outcome == "settled_204":
        return (tuple(calls), original_reg, 0)
    if server_outcome == "inflight_handoff_continue_A":
        # Successor B exists, A revocation is still in flight at gateway: server continues A only and returns 204.
        return (tuple(calls), original_reg, 1)
    if server_outcome == "transport_timeout":
        # Transport loss has no Problem; replay exact signed request for A, never re-sign on higher revision.
        calls.append(f"replay_exact({original_reg}@rev1)")
        return (tuple(calls), original_reg, 1)
    assert server_outcome == "active_same_installation_409"
    action = select_recovery(
        rows,
        "ak.edge.push.device_registration.command.unregister.v1",
        "session_grant",
        409,
        "cas_conflict",
        None,
        request,
        {"current_revision": "2"},
        0,
    )
    if action != "resync_state_and_rebase" or not local_disable_intent_active:
        return (tuple(calls), original_reg, 0)
    calls.append(f"resign_unregister({original_reg}@rev2)")
    if second_attempt_conflicts:
        retry_action = select_recovery(
            rows,
            "ak.edge.push.device_registration.command.unregister.v1",
            "session_grant",
            409,
            "cas_conflict",
            None,
            request,
            {"current_revision": "3"},
            1,
        )
        assert retry_action is None
        return (tuple(calls), original_reg, 0)
    return (tuple(calls), original_reg, 1)


class OutcomeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mapping = json.loads((REGISTRY_ROOT / "operations-error-mapping.json").read_text(encoding="utf-8"))
        self.registry = json.loads((REGISTRY_ROOT / "error-code-registry.json").read_text(encoding="utf-8"))
        self.rows = compile_outcomes(self.mapping, self.registry)

    def test_backup_switch_inventory_limits_are_recoverable_not_query_limits(self) -> None:
        reasons = {r["code"]: r for r in self.registry["reason_codes"]}
        operations = {r["operation"]: r for r in self.mapping["operations"]}
        inventory = ("superseded_series_limit_exceeded", "backup_revision_stale")
        for code in inventory:
            reason = reasons[code]
            self.assertEqual((reason["problem_code"], reason["response_status"], reason["default_recovery_class"]),
                             ("failed_precondition", 409, "resync_state_and_rebase"))
            self.assertIn("event_envelope", reason["applies_to"])
            for mode in ("self", "peer"):
                self.assertIn(code, operations[f"ak.{mode}.events.command.submit.v1"]["operation_specific"])
        query = reasons["limit_exceeded"]
        self.assertEqual((query["problem_code"], query["response_status"], query["default_recovery_class"]),
                         ("payload_too_large", 413, "fail_terminal_no_retry"))

    def test_codes_and_reason_codes_are_disjoint(self) -> None:
        codes = {r["code"] for r in self.registry["codes"]}
        reasons = {r["code"] for r in self.registry["reason_codes"]}
        self.assertEqual(codes & reasons, set())

    def test_internal_branch_cannot_disambiguate_conflicting_actions(self) -> None:
        mutated = copy.deepcopy(self.mapping)
        extra = dict(mutated["error_outcomes"][0], auth_branch="hidden", recovery_class="conflicting_action")
        mutated["error_outcomes"].append(extra)
        with self.assertRaisesRegex(ValueError, "unregistered recovery_class"):
            compile_outcomes(mutated, self.registry)

    def test_anti_enumerating_internal_conditions_project_to_single_action(self) -> None:
        recover_404 = [
            r
            for r in self.rows
            if r["operation"] == "ak.gate.account.erasure_request.command.recover.v1"
            and r["error_code"] == "not_found"
        ]
        self.assertEqual(len(recover_404), 1)
        self.assertEqual(recover_404[0]["recovery_class"], "fail_terminal_no_retry")
        self.assertEqual(
            select_recovery(
                self.rows,
                "ak.gate.account.erasure_request.command.recover.v1",
                "none",
                404,
                "not_found",
                None,
                {"request_id": "ak:erasure_request:0198ff00-0000-7000-8000-000000000001"},
                {},
                0,
            ),
            "fail_terminal_no_retry",
        )

    def test_status_context_derives_401_vs_403_and_rejects_bad_context(self) -> None:
        viewer_locked = next(
            r
            for r in self.rows
            if r["operation"] == "ak.self.account.read.viewer.v1" and r["reason_code"] == "account_locked"
        )
        issue_locked = next(
            r
            for r in self.rows
            if r["operation"] == "ak.gate.account.session_grant.command.issue.v1"
            and r["reason_code"] == "account_locked"
        )
        self.assertEqual(viewer_locked["http_status"], 401)
        self.assertEqual(issue_locked["http_status"], 403)

        bad = copy.deepcopy(self.mapping)
        for row in bad["error_outcomes"]:
            if row["reason_code"] == "account_locked":
                row["status_context"] = "default"
                break
        with self.assertRaisesRegex(ValueError, "status_context"):
            compile_outcomes(bad, self.registry)

    def test_explicit_null_reason_code_is_rejected(self) -> None:
        self.assertIsNone(
            select_recovery(
                self.rows,
                "ak.edge.push.device_registration.command.register.v1",
                "session_grant",
                409,
                "cas_conflict",
                None,
                {"request_id": "req_1", "event": {}},
                {"current_revision": "1", "reason_code": None},
                0,
            )
        )

    def test_preserve_original_installation_and_three_state_sequences(self) -> None:
        args = (
            self.rows,
            "ak.edge.push.device_registration.command.unregister.v1",
            "session_grant",
            409,
            "cas_conflict",
            None,
        )
        request = {"push_registration_handle": "original", "event": {}}
        response = {"current_revision": "0"}
        self.assertEqual(select_recovery(*args, request, response, 0), "resync_state_and_rebase")
        self.assertIsNone(select_recovery(*args, request, response, 1))
        self.assertIsNone(select_recovery(*args, request, {}, 0))
        self.assertIsNone(select_recovery(*args, {"event": {}}, dict(response, registration_id="other"), 0))

        self.assertEqual(
            simulate_push_unregister_sequence(self.rows, "settled_204"),
            (("unregister(reg_A@rev1)",), "reg_A", 0),
        )
        self.assertEqual(
            simulate_push_unregister_sequence(self.rows, "inflight_handoff_continue_A"),
            (("unregister(reg_A@rev1)",), "reg_A", 1),
        )
        self.assertEqual(
            simulate_push_unregister_sequence(self.rows, "transport_timeout"),
            (("unregister(reg_A@rev1)", "replay_exact(reg_A@rev1)"), "reg_A", 1),
        )
        self.assertEqual(
            simulate_push_unregister_sequence(self.rows, "active_same_installation_409"),
            (("unregister(reg_A@rev1)", "resign_unregister(reg_A@rev2)"), "reg_A", 1),
        )
        self.assertEqual(
            simulate_push_unregister_sequence(
                self.rows, "active_same_installation_409", second_attempt_conflicts=True
            ),
            (("unregister(reg_A@rev1)", "resign_unregister(reg_A@rev2)"), "reg_A", 0),
        )

    def test_account_data_read_or_merge_and_single_retry_cap(self) -> None:
        args = (
            self.rows,
            "ak.self.actor_private_events.command.submit.v1",
            "session_grant",
            409,
            "cas_conflict",
            None,
            {"kind": "ak.account_data.set", "payload": {}},
        )
        response = {"account_data_key": "key", "current_revision": "1"}
        self.assertEqual(
            select_recovery(*args, response, 0),
            "resync_state_and_rebase",
        )
        self.assertIsNone(select_recovery(*args, response, 1))
        self.assertIsNone(select_recovery(*args, dict(response, current_entry=None), 0))
        self.assertEqual(
            select_recovery(*args, dict(response, current_entry={"value": 1}), 0),
            "resync_state_and_rebase",
        )

    def test_recovery_completion_pop_replacement_vs_ordinary_401(self) -> None:
        op = "ak.gate.account.recovery_completion_grant.command.issue.v1"
        req = {
            "transaction_id": "ak:security_transaction:0198ff00-0000-7000-8000-000000000001",
            "accepted_device_possession_proof": {"signature": "sig"},
        }
        self.assertEqual(
            select_recovery(
                self.rows,
                op,
                "account_handoff",
                401,
                "unauthenticated",
                "proof_invalid",
                req,
                {"reason_code": "proof_invalid"},
                0,
            ),
            "reauthenticate_or_recover",
        )
        self.assertEqual(
            select_recovery(
                self.rows,
                op,
                "account_handoff",
                401,
                "unauthenticated",
                "reauthentication_required",
                req,
                {},
                0,
            ),
            "reauthenticate_or_recover",
        )

    def test_cursor_four_step_validation_priority_prose(self) -> None:
        prose = (ROOT / "spec/v1/zh/sync/client-sync.md").read_text(encoding="utf-8")
        section = prose[prose.index("### 12.2 校验流程") : prose.index("### 12.2.1")]
        self.assertNotIn("invalid_cursor", section)
        idx_step1 = section.index("1. canonical wire syntax/schema")
        idx_invalid = section.index("cursor_invalid", idx_step1)
        idx_step2 = section.index("2. 语法合法后核对 wire `expires_at`", idx_invalid)
        idx_expired = section.index("cursor_expired", idx_step2)
        idx_step3 = section.index("3. 在本签发服务查找 `h`", idx_expired)
        idx_integrity = section.index("cursor_integrity_invalid", idx_step3)
        idx_step4 = section.index("4. 核对当前权限与历史覆盖后读取内部 progress", idx_integrity)
        self.assertTrue(idx_step1 < idx_invalid < idx_step2 < idx_expired < idx_step3 < idx_integrity < idx_step4)


if __name__ == "__main__":
    unittest.main()
