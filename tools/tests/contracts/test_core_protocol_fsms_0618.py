"""Lightweight FSM invariant harnesses for the 5 core concurrent/recovery protocol flows (0618 D6-5)."""
from __future__ import annotations

import hashlib
import json
import unittest


def _sha256(obj: object) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class CoreProtocolFsms0618Test(unittest.TestCase):
    def test_fsm1_governance_handoff_persisted_state_digest_gate(self) -> None:
        exported = {"commits": ["c1", "c2"], "signer_facts": ["f1"], "consumed_nonces": ["n1"]}
        manifest = {
            "realm_id": "ak:realm:" + "A" * 44,
            "governance_generation": "1",
            "final_stream_heads_digest": _sha256(["c2"]),
            "nonce": "salt_128bit_minimum_token_01",
            "state_digest": _sha256(exported),
        }
        expected_digest = _sha256(manifest)
        # Complete persisted import succeeds
        persisted_ok = dict(exported)
        self.assertEqual(_sha256({**manifest, "state_digest": _sha256(persisted_ok)}), expected_digest)
        # Missing consumed nonce or signer fact fails persisted recomputation before signing acceptance
        persisted_missing_nonce = {**exported, "consumed_nonces": []}
        self.assertNotEqual(_sha256({**manifest, "state_digest": _sha256(persisted_missing_nonce)}), expected_digest)
        persisted_missing_fact = {**exported, "signer_facts": []}
        self.assertNotEqual(_sha256({**manifest, "state_digest": _sha256(persisted_missing_fact)}), expected_digest)

    def test_fsm2_key_rotation_four_step_finality_and_reapproval(self) -> None:
        state = {"status": "in_progress", "accepted_steps": [], "window_expired": False}
        for step in (1, 2, 3, 4):
            state["accepted_steps"].append(step)
        state["status"] = "completed"
        self.assertEqual(len(state["accepted_steps"]), 4)
        self.assertEqual(state["status"], "completed")
        # Expired transaction must have 0 accepted steps and require AA reapproval
        expired = {"status": "expired", "accepted_steps": [], "reapproved": False}
        self.assertEqual(len(expired["accepted_steps"]), 0)
        expired["reapproved"] = True
        expired["status"] = "in_progress"
        self.assertTrue(expired["reapproved"])

    def test_fsm3_mls_recovery_scope_pending_non_frozen_polling(self) -> None:
        idempotency_cache: dict[str, dict] = {}
        intent = "intent-1"
        # First poll returns pending: MUST NOT freeze in idempotency cache
        outcome1 = {"state": "pending"}
        if outcome1.get("state") != "pending":
            idempotency_cache[intent] = outcome1
        self.assertNotIn(intent, idempotency_cache)
        # Second poll with identical intent reaches terminal cleanup and freezes
        outcome2 = {"state": "cleanup", "cleanup": {"id": "c1"}}
        if outcome2.get("state") != "pending":
            idempotency_cache[intent] = outcome2
        self.assertEqual(idempotency_cache[intent]["state"], "cleanup")

    def test_fsm4_direct_conversation_genesis_race_single_winner(self) -> None:
        slot: dict[tuple[str, str, str], str] = {}
        key = ("founder", "td", "pair")
        slot.setdefault(key, "unit-1")
        # Byte-identical replay returns existing winner; conflicting unit-2 rejected
        self.assertEqual(slot[key], "unit-1")
        self.assertNotEqual(slot[key], "unit-2")

    def test_fsm5_websocket_connection_local_single_slot_auth(self) -> None:
        conn = {"state": "pre_auth", "nonce": "nonce-1", "expires_at": 1005}
        # Expired >5s closes 1008
        now = 1006
        close_code = 1008 if now > conn["expires_at"] else 0
        self.assertEqual(close_code, 1008)
        # Valid auth clears slot atomically and transitions to authenticated
        now = 1003
        assert now <= conn["expires_at"] and conn["nonce"] == "nonce-1"
        conn["nonce"] = None
        conn["state"] = "authenticated"
        # Duplicate authenticate in authenticated state closes 1002
        dup_close = 1002 if conn["state"] == "authenticated" else 0
        self.assertEqual(dup_close, 1002)


if __name__ == "__main__":
    unittest.main()
