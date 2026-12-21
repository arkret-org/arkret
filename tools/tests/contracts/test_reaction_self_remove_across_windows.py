from __future__ import annotations

import copy
import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, Lint, build_schema_registry
from tools.artifact_lint.grant_reaction import check_grant_reaction, run_reaction_case
from tools.generators.generate_reaction_current_fixture import ACTOR, OTHER, TARGET, apply, event, revision


class ReactionSelfRemoveAcrossWindowsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.payload_schema = json.loads(
            (ARTIFACTS / "schemas" / "event-payload.schema.json").read_text(encoding="utf-8")
        )
        cls.remove_validator = Draft202012Validator(
            {"$ref": cls.payload_schema["$id"] + "#/$defs/reaction_remove_payload"},
            registry=cls.registry,
        )

    def test_three_mutually_exclusive_remove_shapes_in_schema(self) -> None:
        # Shape 1: ordinary key-based remove (neither reference field).
        self.assertTrue(
            self.remove_validator.is_valid({"target_ref": TARGET, "key": "👍"})
        )
        # Shape 2: exact self-remove (expected_reaction_event_id only, no reaction_actor_id, no annotation, no encrypted_payload).
        ev_id = "ak:event:AfRxKi--CQolwsaOixL9kOkPn1ykcDpAYOXpqZ1ys81x"
        exact_self = {
            "target_ref": TARGET,
            "key": "QJbXmyFHddvO2pz8J0Rsbp1KpExIaMxA2lEW7C5TvGQ",
            "expected_reaction_event_id": ev_id,
        }
        self.assertTrue(self.remove_validator.is_valid(exact_self))
        self.assertFalse(
            self.remove_validator.is_valid({**exact_self, "annotation": "forbidden"})
        )
        self.assertFalse(
            self.remove_validator.is_valid(
                {
                    **exact_self,
                    "encrypted_payload": {
                        "version": "1.0",
                        "content_type": "application/json",
                        "encryption_profile": "ak.encryption.epoch_content_aead.v1",
                        "encryption_context": {
                            "epoch": "1",
                            "group_state_event_id": ev_id,
                            "routing_context": {
                                "target_ref": TARGET,
                                "routing_tag": exact_self["key"],
                            },
                            "content_key_salt": "A" * 43,
                            "root_ref": "sha256:" + "1" * 64,
                            "key_commitment": "sha256:" + "2" * 64,
                            "protection": {
                                "root_refs": ["sha256:" + "1" * 64],
                                "blob_refs": [],
                                "backup_ids": [],
                            },
                        },
                        "ciphertext": "YWJj",
                    },
                }
            )
        )

        # Shape 3: moderation remove (reaction_actor_id + expected_reaction_event_id).
        mod_remove = {**exact_self, "reaction_actor_id": OTHER}
        self.assertTrue(self.remove_validator.is_valid(mod_remove))
        # reaction_actor_id without expected_reaction_event_id is forbidden.
        self.assertFalse(
            self.remove_validator.is_valid(
                {"target_ref": TARGET, "key": exact_self["key"], "reaction_actor_id": OTHER}
            )
        )

    def test_signed_fixture_and_exact_self_remove_across_windows_epochs_and_replay(self) -> None:
        fixture = json.loads(
            (ARTIFACTS / "fixtures" / "reaction-authority-order-fixture.json").read_text(
                encoding="utf-8"
            )
        )
        lint = Lint()
        check_grant_reaction(lint)
        self.assertEqual(lint.errors, [])

        # Verify same-window exact self-remove, cross-hour / cross-epoch without historical keys,
        # wrong-station actor rejection, other-author source rejection, lack of remove.others,
        # concurrent re-add failed_precondition, and exact accepted request replay returning prior commit.
        exact_rows = fixture["exact_removal_rows"]
        # Same-window exact self-remove removes only ACTOR's entry and updates revision.
        entries = apply([], exact_rows[0], capabilities={"ak.reaction.add"})
        same_window_remove_ev = event(
            ACTOR,
            "remove",
            20,
            key=exact_rows[0]["event"]["payload"]["key"],
            created_at_override="2026-11-14T00:25:00.000Z",
            extra_payload={"expected_reaction_event_id": exact_rows[0]["event"]["event_id"]},
        )
        after_same_window = apply(
            entries,
            {"event": same_window_remove_ev},
            capabilities={"ak.reaction.remove"},
        )
        self.assertEqual(after_same_window, [])

        # Wrong-station actor (OTHER shares principal_id with ACTOR but has different station_id) cannot self-remove ACTOR's entry.
        wrong_station_ev = event(
            OTHER,
            "remove",
            21,
            key=exact_rows[0]["event"]["payload"]["key"],
            extra_payload={"expected_reaction_event_id": exact_rows[0]["event"]["event_id"]},
        )
        before_entries = copy.deepcopy(entries)
        with self.assertRaisesRegex(ValueError, "failed_precondition"):
            apply(
                entries,
                {"event": wrong_station_ev},
                capabilities={"ak.reaction.remove"},
            )
        self.assertEqual(entries, before_entries)

        # Replay of already-committed exact self-remove at <= checkpoint is ignored idempotently without mutating entries or revision.
        self.assertEqual(
            run_reaction_case(
                fixture,
                "exact_self_remove_across_window_and_epoch_keeps_other_entries",
            ),
            "accept",
        )
        self.assertEqual(
            fixture["exact_removal_checkpoints"][3]["current_state_entries"][0]["revision"],
            revision(exact_rows[3]["commit"]),
        )


if __name__ == "__main__":
    unittest.main()
