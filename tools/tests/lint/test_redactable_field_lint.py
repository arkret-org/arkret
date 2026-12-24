"""Mutation tests for the redactable content-carrier slot gate.

Before the registry existed, the protected path set lived only in
zh/models/event-and-patch.md section 4.2.4, and the Strand row silently omitted
the plaintext `content` slot for months. Each case below reproduces the shape a
regression would actually take -- a dropped row, a one-sided pair, a metadata
path smuggled into the ban, a row with no non-terminal clear path -- and asserts
the gate rejects it.
"""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint import redactable_fields as lint_module

REGISTRY = lint_module.REGISTRY_PATH


def _load(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


class RedactableFieldLintTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = _load(REGISTRY)
        self.real_load_json = lint_module.load_json

    def tearDown(self) -> None:
        lint_module.load_json = self.real_load_json

    def _run(self, registry: object) -> list[str]:
        def fake_load_json(lint: object, path: Path) -> object:
            if path == REGISTRY:
                return registry
            return self.real_load_json(lint, path)

        lint_module.load_json = fake_load_json
        lint = lint_module.Lint()
        lint_module.check_redactable_field_registry(lint)
        return list(lint.errors)

    def _mutate(self) -> dict:
        return copy.deepcopy(self.registry)

    def _row(self, registry: dict, object_kind: str, path: str) -> dict:
        for row in registry["redactable_fields"]:
            if row["object_kind"] == object_kind and row["path"] == path:
                return row
        raise AssertionError(f"missing row ({object_kind}, {path})")

    def test_target_classes_are_disjoint_and_complete(self):
        for path in ["content", "id", "encrypted_metadata", "secret"]:
            registry = copy.deepcopy(self.registry)
            policy = registry["target_redaction_policies"]["message"]
            policy["caller_preservable_paths"] = sorted(policy["caller_preservable_paths"] + [path])
            self.assertTrue(self._run(registry))

    def test_preserve_vectors_and_maximal_chain(self):
        fixture = _load(REGISTRY.parent.parent / "fixtures/redaction-fixture.json")
        policies = self.registry["target_redaction_policies"]
        for case in fixture["policy_vectors"]:
            policy = policies[case["target"]]
            allowed = set(policy["caller_preservable_paths"])
            if case.get("status") == 422:
                self.assertFalse(set(case["preserve"]) <= allowed)
                self.assertEqual(case["reason_code"], "redaction_preserve_invalid_path")
                self.assertEqual(case["writes"], 0)
            elif case["target"] == "event":
                self.assertEqual(case["retained"], policy["mandatory_retained_system_paths"])
                self.assertFalse(case.get("preserve", []))
                self.assertFalse(case["further_tightening"])
            else:
                n = case["initial_count"]
                fields = sorted([*allowed, *(f"metadata.fields.f{i:02}" + "a"*61 for i in range(n-4))])
                subject = "ak:strand:" + "A"*44
                rows = []
                effective = None
                for count in range(n, -1, -1):
                    paths = fields[:count]
                    kept = set(paths) if effective is None else effective.intersection(paths)
                    self.assertTrue(effective is None or kept < effective)
                    effective = kept
                    rows.append({"tag_id": f"ak:event:{count:044d}:0",
                                 "value": {"target_ref": subject, "reason": "😀"*1024, "preserve": paths}})
                self.assertEqual(len(rows), case["accepted_count"])
                self.assertFalse(effective)
                row = {"selector": {"kind": "object_redaction", "target_ref": subject},
                       "revision": {"stream_position": 9007199254740991, "commit_id": "ak:stream_commit:"+"A"*44},
                       "value": {"assertions": list(reversed(rows))}}
                self.assertLess(len(json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode()), 451 * 1024)

    def test_complete_redaction_rows_keep_maximum_account_attribution(self):
        from tools.artifact_lint.fixtures import Lint, check_json_instance_against_schema

        path = REGISTRY.parent.parent / "fixtures/exact-current-state-read-fixture.json"
        cases = _load(path)["schema_validation_cases"]

        def size(value):
            return len(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode())

        actor = {"kind": "account", "account_id": {
            "principal_id": "ak:did_core:web:alice.example:".ljust(512, "a"),
            "station_id": "ak:did_core:web:station.example:".ljust(512, "b"),
        }}
        self.assertEqual(size(actor), 1091)
        for family, fields, stub_bytes, row_bytes in (
            ("message", ["created_at", "updated_at", "created_by", "updated_by"],
             [2776, 2736, 2696, 1591, 486], [7405, 11701, 15984, 19189, 22368]),
            ("event", ["created_at", "actor_id"], [1581, 1541, 438], [6155, 10395, 13548]),
        ):
            case = next(c for c in cases if c["case_id"] == f"redaction_{family}_present")
            response = case["instance"]
            row = response["current_state"]
            response["effective_stream_head"]["stream_position"] = row["revision"]["stream_position"] = 9007199254740991
            value = row["value"]
            source = value["assertions"][1]
            value["assertions"] = []
            if family == "message":
                stub = value["redacted_message"]
                stub.update(created_by=actor, updated_by=actor, updated_at=stub["created_at"])
                source["value"]["track_name"] = "discussion"
            else:
                stub = value["redacted_event_stub"]
                scope = stub["scope_ref"]
                stub.update(kind="ak.realm.governance_station.change", actor_id=actor,
                            redaction_revision=row["revision"], scope_ref={
                                "kind": "call", "parent_scope": scope,
                                "call_id": scope["realm_id"].replace(":realm:", ":call:"),
                            })
                self.assertEqual(size(stub["scope_ref"]), 179)
            for index, expected in enumerate(row_bytes):
                if index:
                    del stub[fields[index - 1]]
                payload = dict(source["value"], reason="😀" * 1024, preserve=sorted(fields[index:]))
                if not payload["preserve"]:
                    del payload["preserve"]
                dot = source["tag_id"][:-3] + chr(ord("A") + index) + ":0"
                if not index and family == "message":
                    stub["redaction_event_id"] = dot[:-2]
                value["assertions"].append({"tag_id": dot, "value": payload})
                self.assertEqual(size(stub), stub_bytes[index])
                self.assertEqual(size(row), expected)
                lint = Lint()
                check_json_instance_against_schema(lint, path, family, case["schema_ref"], response)
                self.assertFalse(lint.errors, lint.errors[:1])
            payload["preserve"] = []
            self.assertEqual(size(row), row_bytes[-1] + 14)
            lint = Lint()
            check_json_instance_against_schema(lint, path, family, case["schema_ref"], response)
            self.assertFalse(lint.errors, lint.errors[:1])

    def test_empty_preserve_budget_by_target(self):
        from tools.artifact_lint.fixtures import Lint, check_json_instance_against_schema

        base = ["created_at", "created_by", "updated_at", "updated_by"]
        did = "did:web:".ljust(512, "a")
        extensions = [f"metadata.fields.f{i:02}" + "a" * 61 for i in range(60)]
        envelope = [f"f{i:02}" + "a" * 61 + "." + "b" * 63 for i in range(64)]
        for target, fields, dot, omitted, explicit in (
            (did, [], 0, 5432, 5446),
            ("ak:actor_profile:" + "A" * 44, base, 0, 21768, 21782),
            ("ak:strand:" + "A" * 44, base + extensions, 0, 449736, 449750),
            (did, envelope, 999, 580634, 580648),
        ):
            assertions = [
                {"tag_id": f"ak:event:{i:044d}:{dot}",
                 "value": {"target_ref": target, "reason": "😀" * 1024,
                           "preserve": sorted(fields[i:])}}
                for i in range(len(fields) + 1)
            ]
            row = {"selector": {"kind": "object_redaction", "target_ref": target},
                   "revision": {"stream_position": 9007199254740991,
                                "commit_id": "ak:stream_commit:" + "A" * 44},
                   "value": {"assertions": assertions}}
            for expected in (explicit, omitted):
                if expected == omitted:
                    del assertions[-1]["value"]["preserve"]
                self.assertEqual(len(json.dumps(row, ensure_ascii=False, sort_keys=True,
                                                separators=(",", ":")).encode()), expected)
                lint = Lint()
                check_json_instance_against_schema(
                    lint, REGISTRY, target[:20],
                    "schemas/current-state.schema.json#/$defs/current_object_redaction", row)
                self.assertFalse(lint.errors, lint.errors[:1])

    def test_closed_erasure_views_and_compact_values(self):
        from tools.artifact_lint.fixtures import Lint, check_json_instance_against_schema
        path = REGISTRY.parent.parent / "fixtures/redaction-fixture.json"
        sample = _load(path)["schema_validation_cases"][0]["instance"]
        realm, strand = sample["realm_id"], sample["id"]
        scope = {"kind": "realm", "realm_id": realm}
        event = strand.replace(":strand:", ":event:")
        compact = _load(REGISTRY.parent.parent / "schemas/current-state.schema.json")["$defs"]
        def check(ref, obj, valid=True):
            lint = Lint()
            check_json_instance_against_schema(lint, path, "erasure", "schemas/" + ref, obj)
            self.assertEqual(not lint.errors, valid, (ref, lint.errors[:1]))
        for family, attrs, forbidden in [
            ("message", dict(effective_scope=scope, strand_id=strand, redaction_event_id=event), "metadata"),
            ("strand", dict(realm_id=realm, tracks=sample["tracks"]), "content"),
            ("space", dict(realm_id=realm, kind="space"), "title"),
            ("relation", dict(realm_id=realm, relation_kind="references", from_ref=strand,
                              to_ref=realm.replace(":realm:", ":strand:")), "fields"),
            ("actor_profile", dict(actor_kind="bot"), "display_name"),
            ("event", dict(event_id=event, scope_ref=scope, kind="ak.strand.create",
                           redaction_revision=dict(commit_id=event.replace(":event:", ":stream_commit:"), stream_position=7)), "payload"),
        ]:
            ref = family.replace("_", "-") + ".schema.json"
            if family == "event":
                ref = "current-state.schema.json#/$defs/redacted_event_stub_view"
            else:
                attrs.update(id=strand.replace(":strand:", ":" + family + ":"), schema="ak.schema." + family + ".v1",
                             state_changed_at=sample["state_changed_at"],
                             state="tombstoned" if family in ("space", "relation") else "redacted")
            for preserve in [None, [], ["created_at"], []]:
                obj = attrs.copy()
                if preserve:
                    obj["created_at"] = sample["created_at"]
                check(ref, obj)
                if family not in ("event", "message"):
                    name = family + "_state_value"
                    check("current-state.schema.json#/$defs/" + name,
                          {k: v for k, v in obj.items() if k in compact[name]["properties"]})
            check(ref, dict(attrs, **{forbidden: {} if forbidden in ("metadata", "fields", "payload") else "leak"}), False)

    def test_reserved_profile_bindings_and_relation_instance_id(self):
        from tools.artifact_lint.fixtures import Lint, check_json_instance_against_schema
        base = REGISTRY.parent.parent
        path = base / "fixtures/redaction-fixture.json"
        sample = _load(path)["schema_validation_cases"][0]["instance"]
        def check(ref, obj, valid):
            lint = Lint()
            check_json_instance_against_schema(lint, path, "binding", "schemas/" + ref, obj)
            self.assertEqual(not lint.errors, valid, (ref, lint.errors[:1]))

        payload = "event-payload.schema.json#/$defs/schema_define_state_payload"
        reserved = _load(base / "schemas/event-payload.schema.json")["$defs"]["schema_define_state_payload"]["properties"]["value"]["properties"]["$id"]["not"]["enum"]
        self.assertEqual(reserved, sorted(x["schema_id"] for x in _load(base / "registry/schema-registry.json")["schemas"]))
        calendar = "ak.schema.calendar_event.v1"
        custom = "ak.schema.test_custom.v1"
        for schema_id, valid in [(calendar, False), ("ak.schema.strand.v1", False), (custom, True)]:
            check(payload, {"value":{"$id":schema_id,"$schema":"https://json-schema.org/draft/2020-12/schema"}}, valid)
            check("space.schema.json#/properties/schema_refs", [schema_id], valid)
            check("strand.schema.json#/properties/schema_refs", [schema_id], valid or schema_id == calendar)
        for refs in ([calendar,custom],[custom,calendar]):
            check("strand.schema.json#/properties/schema_refs", refs, True)

        subject = "current-state.schema.json#/$defs/relation_state_value"
        active = dict(to_ref=sample["id"],created_at=sample["created_at"],created_by=sample["created_by"])
        terminal = dict(state="tombstoned",state_changed_at=sample["state_changed_at"])
        for value in (active,dict(active,**terminal),dict(to_ref=sample["id"],**terminal)):
            check(subject, value, False)
            check(subject, dict(value,id=sample["id"].replace(":strand:",":relation:")), True)

    def test_direct_subset_and_ascii_target(self):
        import re
        fixture = _load(REGISTRY.parent.parent / "fixtures/redaction-fixture.json")
        case = fixture["strict_subset_vector"]
        previous = set(case["initial"])
        for request in [case["next"], case["rejected"], *case["accepted"]]:
            if request == case["rejected"]:
                self.assertFalse(set(request) < previous)
                self.assertLess(previous.intersection(request), previous)
            else:
                self.assertLess(set(request), previous)
                previous = set(request)
        self.assertEqual(previous, set())
        for name, key in [("common-ids", "did"), ("common-ids", "event_payload_object_ref"),
                          ("event-payload", "cross_object_redaction_target_ref")]:
            schema = _load(REGISTRY.parent.parent / f"schemas/{name}.schema.json")["$defs"][key]
            self.assertEqual(schema["maxLength"], 512)
            self.assertIsNone(re.fullmatch(schema["pattern"], "did:web:例"))
            self.assertIsNotNone(re.fullmatch(schema["pattern"], "did:web:example.org"))

    def test_committed_registry_passes(self) -> None:
        self.assertEqual(self._run(self.registry), [])

    def test_strand_plaintext_slot_is_registered(self) -> None:
        # Regression: Strand listed only encrypted_content.
        self.assertIsNotNone(self._row(self.registry, "strand", "content"))

    def test_dropping_a_prose_listed_slot_is_rejected(self) -> None:
        registry = self._mutate()
        registry["redactable_fields"] = [
            row
            for row in registry["redactable_fields"]
            if not (row["object_kind"] == "strand" and row["path"] == "content")
        ]
        errors = self._run(registry)
        self.assertTrue(any("section 4.2.4 lists strand.content" in error for error in errors), errors)

    def test_registering_a_slot_absent_from_prose_is_rejected(self) -> None:
        registry = self._mutate()
        extra = copy.deepcopy(self._row(registry, "strand", "content"))
        extra["path"] = "tracks"
        extra["paired_path"] = "tracks"
        registry["redactable_fields"].append(extra)
        errors = self._run(registry)
        self.assertTrue(any("section 4.2.4 does not list it" in error for error in errors), errors)

    def test_unpaired_slot_is_rejected(self) -> None:
        registry = self._mutate()
        self._row(registry, "strand", "content")["paired_path"] = "encrypted_metadata"
        errors = self._run(registry)
        self.assertTrue(any("is not registered for the same object kind" in error for error in errors), errors)

    def test_asymmetric_pairing_is_rejected(self) -> None:
        registry = self._mutate()
        self._row(registry, "strand", "encrypted_content")["paired_path"] = "content"
        self._row(registry, "strand", "content")["paired_path"] = "encrypted_content"
        registry["redactable_fields"].append(
            {
                "object_kind": "strand",
                "schema_ref": "schemas/strand.schema.json",
                "path": "metadata",
                "paired_path": "encrypted_metadata",
                "non_terminal_clear_op": "set",
                "non_terminal_clear_contract": "irrelevant",
                "terminal_clear_event_kinds": ["ak.redaction"],
                "description": "irrelevant",
            }
        )
        errors = self._run(registry)
        self.assertTrue(any("not a content-carrier slot" in error for error in errors), errors)

    def test_metadata_path_cannot_be_registered(self) -> None:
        registry = self._mutate()
        self._row(registry, "strand", "content")["path"] = "metadata.summary"
        errors = self._run(registry)
        self.assertTrue(any("write-once" in error for error in errors), errors)

    def test_unset_as_clear_path_is_rejected(self) -> None:
        registry = self._mutate()
        self._row(registry, "strand", "content")["non_terminal_clear_op"] = "unset"
        errors = self._run(registry)
        self.assertTrue(
            any("MUST keep a non-terminal clear path" in error for error in errors), errors
        )

    def test_unknown_terminal_clear_event_kind_is_rejected(self) -> None:
        registry = self._mutate()
        self._row(registry, "strand", "content")["terminal_clear_event_kinds"] = ["ak.strand.redact"]
        errors = self._run(registry)
        self.assertTrue(
            any("unknown or inactive event kind" in error for error in errors), errors
        )

    def test_path_absent_from_the_declared_schema_is_rejected(self) -> None:
        registry = self._mutate()
        self._row(registry, "message", "content")["schema_ref"] = "schemas/strand.schema.json"
        self._row(registry, "message", "content")["path"] = "strand_id"
        errors = self._run(registry)
        self.assertTrue(any("is not a declared property" in error for error in errors), errors)

    def test_duplicate_row_is_rejected(self) -> None:
        registry = self._mutate()
        registry["redactable_fields"].append(copy.deepcopy(self._row(registry, "strand", "content")))
        errors = self._run(registry)
        self.assertTrue(any("duplicates (strand, content)" in error for error in errors), errors)


class RedactableFieldErrorCodeBindingTest(unittest.TestCase):
    """The reason code description must delegate to the registry, not restate it."""

    def setUp(self) -> None:
        self.real_load_json = lint_module.load_json
        self.error_codes = _load(lint_module.ERROR_CODE_PATH)

    def tearDown(self) -> None:
        lint_module.load_json = self.real_load_json

    def _run(self, error_codes: object) -> list[str]:
        def fake_load_json(lint: object, path: Path) -> object:
            if path == lint_module.ERROR_CODE_PATH:
                return error_codes
            return self.real_load_json(lint, path)

        lint_module.load_json = fake_load_json
        lint = lint_module.Lint()
        lint_module.check_redactable_field_registry(lint)
        return list(lint.errors)

    def test_description_without_registry_pointer_is_rejected(self) -> None:
        codes = copy.deepcopy(self.error_codes)
        for row in codes["reason_codes"]:
            if row.get("code") == lint_module.REASON_CODE:
                row["description"] = "An unset was used on a redactable content field."
        errors = self._run(codes)
        self.assertTrue(
            any("redactable-field-registry.json" in error for error in errors), errors
        )

    def test_description_naming_a_metadata_path_is_rejected(self) -> None:
        codes = copy.deepcopy(self.error_codes)
        for row in codes["reason_codes"]:
            if row.get("code") == lint_module.REASON_CODE:
                row["description"] = (
                    "See registry/redactable-field-registry.json; e.g. strand.metadata.summary."
                )
        errors = self._run(codes)
        self.assertTrue(
            any("still names metadata.summary" in error for error in errors), errors
        )


if __name__ == "__main__":
    unittest.main()
