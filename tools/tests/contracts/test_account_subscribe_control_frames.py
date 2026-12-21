"""Account Subscribe control-frame shapes are distinct from stream trace order."""

import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

SCHEMAS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/schemas"
CURSOR = "ak:cursor:e2e-2-0f05aefe-3f03-4338-86bf-a92998f45f19"
CONTROL_KINDS = (
    "catchup_complete",
    "checkpoint",
    "dropped",
    "heartbeat",
    "resync_required",
    "unauthorized",
)
CURSOR_KINDS = {"delta", "catchup_complete", "checkpoint", "dropped"}
HOLDOFF_KINDS = {"dropped", "resync_required"}


def minimal_frame(kind):
    frame = {"kind": kind}
    if kind in CURSOR_KINDS:
        frame["cursor"] = CURSOR
    return frame


class AccountSubscribeControlFramesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        documents = {
            path.name: json.loads(path.read_text(encoding="utf-8"))
            for path in SCHEMAS.glob("*.schema.json")
        }
        registry = Registry().with_resources(
            (doc["$id"], Resource.from_contents(doc)) for doc in documents.values()
        )
        cls.validator = Draft202012Validator(
            {"$ref": documents["account-subscribe-frame.schema.json"]["$id"]},
            registry=registry,
        )

    def test_every_minimal_control_frame_is_reachable(self):
        for kind in CONTROL_KINDS:
            with self.subTest(kind=kind):
                self.validator.validate(minimal_frame(kind))

    def test_controls_cannot_carry_data_or_a_retired_carrier(self):
        self.validator.validate({**minimal_frame("delta"), "realms_page": {}})
        for kind in CONTROL_KINDS:
            for field in ("realms_page", "agent_draft_pending_intents"):
                with self.subTest(kind=kind, field=field):
                    self.assertFalse(
                        self.validator.is_valid({**minimal_frame(kind), field: {}})
                    )

    def test_cursor_is_required_or_forbidden_by_kind(self):
        for kind in ("delta", *CONTROL_KINDS):
            frame = minimal_frame(kind)
            with self.subTest(kind=kind):
                if "cursor" in frame:
                    del frame["cursor"]
                else:
                    frame["cursor"] = CURSOR
                self.assertFalse(self.validator.is_valid(frame))

    def test_only_gap_and_reset_may_carry_a_reconnect_holdoff(self):
        for kind in ("delta", *CONTROL_KINDS):
            with self.subTest(kind=kind):
                frame = {**minimal_frame(kind), "reconnect_after_ms": 1000}
                self.assertEqual(self.validator.is_valid(frame), kind in HOLDOFF_KINDS)
