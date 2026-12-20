from __future__ import annotations

import copy
import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry, canonical_json

INT64_MAX = 9223372036854775807


class ParticipationCasStore:
    def __init__(
        self,
        *,
        payload_validator: Draft202012Validator,
        receipt_validator: Draft202012Validator,
        view_validator: Draft202012Validator,
    ) -> None:
        self.payload_validator = payload_validator
        self.receipt_validator = receipt_validator
        self.view_validator = view_validator
        self.rows: dict[tuple[str, str, str], tuple[int, dict, str]] = {}
        self.outcomes_by_event: dict[str, tuple[str, dict]] = {}

    def submit(
        self, controller_account: dict, event_id: str, payload: dict
    ) -> tuple[str, dict | str]:
        if not self.payload_validator.is_valid(payload):
            return ("reject", "schema_violation")
        canonical_bytes = canonical_json(
            {"controller": controller_account, "event_id": event_id, "payload": payload}
        )
        if event_id in self.outcomes_by_event:
            saved_bytes, saved_receipt = self.outcomes_by_event[event_id]
            if saved_bytes == canonical_bytes:
                return ("accept", copy.deepcopy(saved_receipt))
            return ("reject", "duplicate_conflict")

        key = (
            canonical_json(controller_account),
            payload["agent_id"],
            canonical_json(payload["target_scope"]),
        )
        current_rev = self.rows[key][0] if key in self.rows else 0
        if current_rev >= INT64_MAX:
            return ("reject", "revision_exhausted")
        expected_rev = int(payload["expected_server_revision"])
        if expected_rev != current_rev:
            return ("reject", "cas_conflict")
        next_rev = current_rev + 1
        self.rows[key] = (next_rev, copy.deepcopy(payload["selection"]), event_id)
        receipt = {
            "event_kind": "ak.agent.participation.set",
            "accepted_event_id": event_id,
            "revision": str(next_rev),
        }
        assert self.receipt_validator.is_valid(receipt), receipt
        self.outcomes_by_event[event_id] = (canonical_bytes, copy.deepcopy(receipt))
        return ("accept", receipt)

    def read_view(self, controller_account: dict, agent_id: str, target_scope: dict) -> dict | None:
        key = (
            canonical_json(controller_account),
            agent_id,
            canonical_json(target_scope),
        )
        if key not in self.rows:
            return None
        rev, selection, _ = self.rows[key]
        view: dict = {
            "target_scope": copy.deepcopy(target_scope),
            "selection": copy.deepcopy(selection),
            "revision": str(rev),
        }
        if rev < INT64_MAX:
            view["next_replace_input"] = {"expected_server_revision": str(rev)}
        assert self.view_validator.is_valid(view), view
        return view


class AgentParticipationRevisionRoundtripTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.payload_schema = json.loads(
            (ARTIFACTS / "schemas" / "event-payload.schema.json").read_text(encoding="utf-8")
        )
        cls.dto_schema = json.loads(
            (ARTIFACTS / "schemas" / "service-operation-dtos.schema.json").read_text(
                encoding="utf-8"
            )
        )
        cls.agent_ops_schema = json.loads(
            (ARTIFACTS / "schemas" / "agent-operations.schema.json").read_text(encoding="utf-8")
        )
        cls.payload_validator = Draft202012Validator(
            {"$ref": cls.payload_schema["$id"] + "#/$defs/agent_participation_set_payload"},
            registry=cls.registry,
        )
        cls.receipt_validator = Draft202012Validator(
            {"$ref": cls.dto_schema["$id"] + "#/$defs/ActorPrivateEventSubmitResponseBody"},
            registry=cls.registry,
        )
        cls.view_validator = Draft202012Validator(
            {"$ref": cls.agent_ops_schema["$id"] + "#/$defs/agent_participation_view"},
            registry=cls.registry,
        )

    @staticmethod
    def sample_selection(reply: bool = True) -> dict:
        return {
            "message_creation_allowed": reply,
            "reaction_addition_allowed": True,
            "reaction_removal_allowed": False,
            "third_party_mention_delivery_allowed": False,
            "acting_on_behalf_allowed": False,
        }

    def test_end_to_end_read_echo_submit_receipt_reread_and_exhaustion(self) -> None:
        store = ParticipationCasStore(
            payload_validator=self.payload_validator,
            receipt_validator=self.receipt_validator,
            view_validator=self.view_validator,
        )
        controller = {
            "principal_id": "ak:did_core:webvh:z6mkholder:station.example",
            "station_id": "ak:did_core:webvh:z6mkstation:station.example",
        }
        agent_id = "ak:did_core:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
        scope = {
            "kind": "realm",
            "realm_id": "ak:realm:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV",
        }
        ev1 = "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO"
        ev2 = "ak:event:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

        # 1. Initial write with "0" -> receipt "1" -> read view has next_replace_input="1".
        p1 = {
            "agent_id": agent_id,
            "target_scope": scope,
            "selection": self.sample_selection(True),
            "expected_server_revision": "0",
        }
        status, receipt1 = store.submit(controller, ev1, p1)
        self.assertEqual(status, "accept")
        assert isinstance(receipt1, dict)
        self.assertEqual(receipt1["revision"], "1")
        view1 = store.read_view(controller, agent_id, scope)
        assert view1 is not None
        self.assertEqual(view1["next_replace_input"]["expected_server_revision"], "1")

        # Exact retry returns original revision "1", even after a subsequent write advances to "2".
        p2 = {
            "agent_id": agent_id,
            "target_scope": scope,
            "selection": self.sample_selection(False),
            "expected_server_revision": view1["next_replace_input"]["expected_server_revision"],
        }
        status2, receipt2 = store.submit(controller, ev2, p2)
        self.assertEqual(status2, "accept")
        assert isinstance(receipt2, dict)
        self.assertEqual(receipt2["revision"], "2")

        retry_status, retry_receipt = store.submit(controller, ev1, p1)
        self.assertEqual(retry_status, "accept")
        self.assertEqual(retry_receipt, receipt1)

        # Concurrent stale CAS with a new EventId fails with cas_conflict.
        ev_stale = "ak:event:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
        self.assertEqual(
            store.submit(controller, ev_stale, {**p2, "expected_server_revision": "1"}),
            ("reject", "cas_conflict"),
        )

        # Verify "7" -> "8", "9007199254740992" (2^53) -> "9007199254740993",
        # and terminal write "9223372036854775806" -> "9223372036854775807" (omitting next_replace_input).
        key = (canonical_json(controller), agent_id, canonical_json(scope))
        for seed_rev, expected_after in (
            (7, "8"),
            (9007199254740992, "9007199254740993"),
            (9223372036854775806, "9223372036854775807"),
        ):
            store.rows[key] = (seed_rev, self.sample_selection(True), ev1)
            view = store.read_view(controller, agent_id, scope)
            assert view is not None
            echo = view["next_replace_input"]["expected_server_revision"]
            self.assertEqual(echo, str(seed_rev))
            ev_next = f"ak:event:{seed_rev:044d}"[:53]
            st, rec = store.submit(
                controller,
                ev_next,
                {
                    "agent_id": agent_id,
                    "target_scope": scope,
                    "selection": self.sample_selection(False),
                    "expected_server_revision": echo,
                },
            )
            self.assertEqual(st, "accept")
            assert isinstance(rec, dict)
            self.assertEqual(rec["revision"], expected_after)

        # At INT64_MAX ("9223372036854775807"), next_replace_input is omitted and further writes fail closed.
        terminal_view = store.read_view(controller, agent_id, scope)
        assert terminal_view is not None
        self.assertEqual(terminal_view["revision"], "9223372036854775807")
        self.assertNotIn("next_replace_input", terminal_view)
        self.assertFalse(
            self.view_validator.is_valid(
                {
                    **terminal_view,
                    "next_replace_input": {"expected_server_revision": "9223372036854775807"},
                }
            )
        )
        self.assertEqual(
            store.submit(
                controller,
                "ak:event:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
                {
                    "agent_id": agent_id,
                    "target_scope": scope,
                    "selection": self.sample_selection(True),
                    "expected_server_revision": "9223372036854775807",
                },
            ),
            ("reject", "schema_violation"),
        )

    def test_schema_rejects_wrong_types_leading_zeros_across_private_cas_receipts(self) -> None:
        base = {
            "agent_id": "ak:did_core:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
            "target_scope": {
                "kind": "realm",
                "realm_id": "ak:realm:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV",
            },
            "selection": self.sample_selection(True),
        }
        for bad_rev in (0, 7, 9007199254740992, "00", "07", "-1", "9223372036854775807", "9223372036854775808"):
            with self.subTest(bad_rev=bad_rev):
                self.assertFalse(
                    self.payload_validator.is_valid({**base, "expected_server_revision": bad_rev})
                )

        for bad_receipt_rev in (0, 1, "0", "01", "-1", "9223372036854775808"):
            with self.subTest(bad_receipt_rev=bad_receipt_rev):
                self.assertFalse(
                    self.receipt_validator.is_valid(
                        {
                            "event_kind": "ak.agent.participation.set",
                            "accepted_event_id": "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO",
                            "revision": bad_receipt_rev,
                        }
                    )
                )

        for kind in ("ak.device.push_route", "ak.account_data.set"):
            row = {"event_kind": kind, "accepted_event_id": "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO"}
            if kind == "ak.account_data.set":
                row["updated_at"] = "2026-09-26T00:59:00.000Z"
            for value in ("1", "9007199254740992", "9223372036854775807"):
                self.assertTrue(self.receipt_validator.is_valid({**row, "revision": value}))
            for value in (0, 1, "0", "01", "-1", "9223372036854775808"):
                self.assertFalse(self.receipt_validator.is_valid({**row, "revision": value}))
        fixture = json.loads(
            (ARTIFACTS / "fixtures" / "agent-participation-fixture.json").read_text(
                encoding="utf-8"
            )
        )
        case = next(c for c in fixture["cases"] if c["case_id"] == "participation_set_private_event")
        self.assertEqual(case["payload"]["expected_server_revision"], "0")
        self.assertEqual(case["expected"]["revision"], "1")


if __name__ == "__main__":
    unittest.main()
