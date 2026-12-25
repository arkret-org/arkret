"""Check encrypted values in the original document context and exact key binding."""

import json
import unittest
from unittest.mock import patch

from tools.artifact_lint import fixtures
from tools.artifact_lint.core import ARTIFACTS, Lint, schema_validator


def read(name):
    return json.loads((ARTIFACTS / name).read_text(encoding="utf-8"))


KEYS = "registry/account-data-key-registry.json"
INBOX = "ak.notifications.inbox."
HLC = "01970e589d21-0001-a13f9c2e"
TIME = "2026-11-01T10:00:00.000Z"


def validator(pattern):
    row, = [x for x in read(KEYS)["account_data_key_patterns"] if x["key_pattern"] == pattern]
    filename, marker, fragment = row["encrypted_value_schema"].partition("#")
    return schema_validator(ARTIFACTS / filename, marker + fragment)


class EncryptedAccountDataTest(unittest.TestCase):
    def test_file_transfer_delete_is_minimal_for_both_delivery_modes(self):
        schema = validator("ak.file_transfer.<transfer_key>")
        record = json.loads(read("fixtures/file-transfer-stream-aead-fixture.json")["kat"]["record_json"])
        deleted = dict(kind="file_transfer", transfer_handle=record["transfer_handle"], updated_hlc=HLC, status="deleted")
        schema.validate(deleted)
        for value in (deleted, record):
            self.assertFalse(schema.is_valid(dict(value, updated_hlc="x")))
        self.assertFalse(schema.is_valid(dict(record, filename=None)))
        for ids in ([], [record["origin_device_id"]]):
            self.assertFalse(schema.is_valid(dict(record, access=dict(record["access"], recipient_device_ids=ids))))
        for bad in ("AA", "A" * 42 + "B", "A" * 44):
            delivery = dict(record["encryption"]["key_delivery"], content_key=bad)
            self.assertFalse(schema.is_valid(dict(record, encryption=dict(record["encryption"], key_delivery=delivery))))
        for field in deleted:
            self.assertFalse(schema.is_valid({k: v for k, v in deleted.items() if k != field}))
        self.assertFalse(schema.is_valid(dict(deleted, placeholder=None)))
        for bound in (False, True):
            if bound:
                record["access"] = dict(visibility="device_bound", recipient_device_ids=[record["origin_device_id"]])
                record["encryption"]["key_delivery"] = dict(
                    method="to_device_wrapped_key", key_message_kind="ak.file_transfer.key.v1")
                self.assertFalse(schema.is_valid(record))
                record["encryption"]["key_commitment"] = read(
                    "fixtures/file-transfer-stream-aead-fixture.json")["kat"]["device_bound_commitment"]
            for status in ("available", "downloaded", "dismissed"):
                schema.validate(dict(record, status=status))
                self.assertFalse(schema.is_valid(dict(deleted, status=status)))
            self.assertFalse(schema.is_valid(dict(record, status="deleted")))
            for key in record.keys() - deleted.keys():
                self.assertFalse(schema.is_valid({**deleted, key: record[key]}), key)

    def test_inbox_is_a_bound_disposition(self):
        original = read("fixtures/notification-inbox-account-data-fixture.json")["cases"][1]
        opaque = original["requests"][0]["content"]
        projection = read("registry/id-kind-registry.json")["notification_projection_identity_contract"]["known_answer"]
        leaf = validator(INBOX + "<notification_id>")

        def valid(key, value):
            return leaf.is_valid(value) and key == INBOX + value["notification_id"]

        for identity in (projection["notification_id"], opaque["notification_id"]):
            key = INBOX + identity
            for state in ("dismissed", "archived"):
                value = dict(opaque, notification_id=identity, state=state)
                self.assertTrue(valid(key, value))
                other = "ak:notification:0196419b-0000-7000-8000-000000000009"
                self.assertFalse(valid(INBOX + other, value))
                for field in value:
                    self.assertFalse(valid(key, {k: v for k, v in value.items() if k != field}))
                for fields in (dict(state="read"), dict(state="unread"), dict(updated_hlc="x"),
                               dict(origin_device_id="x"), dict(preview="private")):
                    self.assertFalse(valid(key, {**value, **fields}))
        self.assertFalse(leaf.is_valid(projection["preimage"]))
        self.assertFalse(leaf.is_valid(dict(opaque, notification_id="ak:strand:" + "A" * 44)))

    def test_productivity_dispatch_matrix(self):
        strand = "ak:strand:AT0qp3NTTWtVZNVOgsvsAncs9xRV-c5HXCz7uzXd7NQS"
        message = dict(strand_id=strand, track_name="discussion", content=dict(kind="ak.content.text", body="hello"))
        cases = {
            "ak.reminder.<id>": dict(kind="reminder", target_ref=strand, due_at=TIME),
            "ak.scheduled_send.<scheduled_send_id>": dict(
                kind="scheduled_send", scheduled_send_id="ak:scheduled_send:0196419b-0000-7000-8000-000000000002",
                send_at=TIME, message_payload=message, dispatch_state="pending",
                executor_device_id="ak:device:0196419b-0000-7000-8000-000000000003"),
            "ak.snooze.<target_key>": dict(kind="snooze", target_ref=strand, snooze_expires_at=TIME),
            "ak.saved_item.<collection_key>.<target_key>": dict(kind="saved_item", collection_title="work", target_ref=strand),
        }
        for pattern in cases:
            leaf = validator(pattern)
            for key, value in cases.items():
                with self.subTest(pattern=pattern, key=key):
                    candidate = dict(value, updated_hlc=HLC)
                    if key == pattern:
                        leaf.validate(candidate)
                        if candidate["kind"] == "scheduled_send":
                            token = strand.split(":")[-1]
                            pair = dict(candidate_event_id="ak:event:" + token)
                            self.assertFalse(leaf.is_valid(dict(candidate, **pair)))
                            locked = dict(candidate, dispatch_state="dispatching", **pair)
                            leaf.validate(locked)
                            self.assertFalse(leaf.is_valid(dict(locked, candidate_message_id="ak:message:" + token)))
                            for field in pair:
                                self.assertFalse(leaf.is_valid({k: v for k, v in locked.items() if k != field}))
                    else:
                        self.assertFalse(leaf.is_valid(candidate))

    def test_reverse_binding_cannot_select_union_or_sibling(self):
        known = {"event_kinds": {x["event_kind"] for x in read("registry/event-kind-registry.json")["event_kinds"]}}
        original = fixtures.load_json
        for fragment in ("", "#/$defs/snooze", "#/$defs/absent", "#/$defs/reminder"):
            data = read(KEYS)
            row = next(x for x in data["account_data_key_patterns"] if x["key_pattern"] == "ak.reminder.<id>")
            row["encrypted_value_schema"] = "schemas/personal-productivity.schema.json" + fragment

            def load(lint, path):
                return data if path == ARTIFACTS / KEYS else original(lint, path)

            lint = Lint()
            with patch.object(fixtures, "load_json", load):
                fixtures.check_account_data_key_registry(lint, known)
            if fragment == "#/$defs/reminder":
                self.assertEqual(lint.errors, [])
            else:
                self.assertTrue(any("reverse binding" in error for error in lint.errors))
