import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


ROOT = Path(__file__).resolve().parents[3]
ARTIFACTS = ROOT / "spec" / "v1" / "artifacts"
SCHEMA = ARTIFACTS / "schemas" / "exact-current-state-read.schema.json"
FIXTURE = ARTIFACTS / "fixtures" / "exact-current-state-read-fixture.json"
REGISTRY = ARTIFACTS / "registry" / "contract-registry.json"


class ExactCurrentStateReadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        cls.fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        cls.registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        cls.schema_store = {}
        for path in (ARTIFACTS / "schemas").glob("*.json"):
            schema = json.loads(path.read_text(encoding="utf-8"))
            cls.schema_store[path.as_uri()] = schema
            if "$id" in schema:
                cls.schema_store[schema["$id"]] = schema
        cls.resource_registry = Registry().with_resources((key, Resource.from_contents(value)) for key, value in cls.schema_store.items())
        cls.validator = Draft202012Validator(
            cls.schema,
            registry=cls.resource_registry,
        )

    def validate_fragment(self, fragment, value):
        definition = {"$ref": self.schema["$id"] + "#/$defs/" + fragment}
        validator = Draft202012Validator(
            definition,
            registry=self.resource_registry,
        )
        self.assertEqual([], list(validator.iter_errors(value)))

    def test_cleanup_payload_uses_the_selected_original_join(self):
        cases = json.loads((ARTIFACTS / "fixtures" / "final-conformance-closure-fixture.json").read_text(encoding="utf-8"))["cases"]
        cleanup = next(case for case in cases if case["vector_id"] == "ak.vector.realm.member_cleanup_basis.v1")
        sample = next(item for item in cleanup["samples"] if item["name"] == "reactivated_self_after_cache_loss")
        basis = next(case["value"] for case in self.fixture["valid_outcomes"] if case["name"] == "reactivated_self_cleanup_basis")
        self.assertEqual(sample["basis"], basis)
        self.assertEqual(sample["payload"]["member_actor_id"], basis["selector"]["actor_id"])
        self.assertEqual(sample["payload"]["cleanup"]["expected_commit_id"], basis["join_commit_id"])
        schema = {"$ref": "https://arkret.org/v1/schemas/event-payload.schema.json#/$defs/membership_payload"}
        Draft202012Validator(schema, registry=self.resource_registry).validate(sample["payload"])

    def test_request_and_outcomes_match_closed_schema(self):
        self.validate_fragment("exact_current_state_read_request_body", self.fixture["request"])
        for case in self.fixture["valid_outcomes"]:
            self.validate_fragment("exact_current_state_read_response_body", case["value"])

    def test_selector_union_rejects_unknown_kind_and_extra_fields(self):
        request = json.loads(json.dumps(self.fixture["request"]))
        request["selector"]["kind"] = "strand"
        definition = {"$ref": self.schema["$id"] + "#/$defs/exact_current_state_read_request_body"}
        validator = Draft202012Validator(
            definition,
            registry=self.resource_registry,
        )
        self.assertTrue(list(validator.iter_errors(request)))

        request = json.loads(json.dumps(self.fixture["request"]))
        request["expected_commit_id"] = None
        self.assertTrue(list(validator.iter_errors(request)))

    def test_moderation_never_written_is_not_a_schema_outcome(self):
        definition = {"$ref": self.schema["$id"] + "#/$defs/exact_current_state_read_response_body"}
        validator = Draft202012Validator(
            definition,
            registry=self.resource_registry,
        )
        negative = next(case for case in self.fixture["schema_validation_cases"] if case["name"] == "moderation_never_written_is_not_a_schema_outcome")
        self.assertTrue(list(validator.iter_errors(negative["instance"])))

    def test_all_schema_vectors_respect_their_declared_fragment(self):
        for case in self.fixture["schema_validation_cases"]:
            fragment = case["schema_ref"].split("#/$defs/")[1]
            validator = Draft202012Validator({"$ref": self.schema["$id"] + "#/$defs/" + fragment}, registry=self.resource_registry)
            self.assertEqual(case["expect_valid"], not list(validator.iter_errors(case["instance"])), case["name"])

    def test_withheld_redaction_snapshot_and_scan_converge(self):
        snapshot = json.loads((ARTIFACTS / "schemas/realm-state-snapshot.schema.json").read_bytes())
        entries = Draft202012Validator(
            {"$ref": snapshot["$id"] + "#/$defs/snapshot_page/properties/entries"},
            registry=self.resource_registry,
        )
        cases = {c["case_id"]: c["instance"] for c in self.fixture["schema_validation_cases"]}
        for kind, member, removed in [
            ("message", "redacted_message", "created_by"),
            ("event", "redacted_event_stub", "actor_id"),
        ]:
            exact = cases[f"redaction_{kind}_present"]
            request = cases[f"redaction_{kind}_request"]
            row = exact["current_state"]
            self.assertEqual([], list(entries.iter_errors([row])))
            requester = self.fixture["request"]["selector"]["primary_conflict_domain"]["to_ref"]["account_id"]
            self.validate_fragment("peer_exact_current_state_read_request_body", {
                "realm_id": request["stream_ref"]["realm_id"],
                "requester_account_id": requester,
                "selector": request["selector"],
            })
            self.assertEqual(request["selector"], row["selector"])
            self.assertEqual(request["stream_ref"], exact["effective_stream_head"]["stream_ref"])
            value = row["value"]
            assertions = value["assertions"]
            self.assertEqual(sorted(a["tag_id"] for a in assertions), [a["tag_id"] for a in assertions])
            first, tightened = sorted(assertions, key=lambda a: -len(a["value"]["preserve"]))
            self.assertEqual(set(first["value"]["preserve"]), {"created_at", removed})
            self.assertEqual(tightened["value"]["preserve"], ["created_at"])
            for assertion in assertions:
                target = assertion["value"].get("message_id", assertion["value"].get("target_ref"))
                self.assertEqual(target, row["selector"]["target_ref"])
            stub = value[member]
            self.assertIn("created_at", stub)
            self.assertNotIn(removed, stub)
            if kind == "message":
                self.assertEqual(first["tag_id"], stub["redaction_event_id"] + ":0")
                self.assertEqual(stub["id"], stub["revision_root_id"])
                self.assertEqual(stub["id"], row["selector"]["target_ref"])
                self.assertIn("strand_id", stub)
            else:
                self.assertEqual(stub["redaction_revision"], row["revision"])
                self.assertEqual(stub["event_id"], row["selector"]["target_ref"])

            # A withheld prefix supplies no create/revise bytes. Each replay
            # step can consume only a covered dot from the same exact scope.
            def recover(result, position, tag):
                if result.get("status") != "present" or result["governance_generation"] != exact["governance_generation"]:
                    return None
                current = result["current_state"]
                if result["effective_stream_head"]["stream_ref"] != request["stream_ref"] or current["selector"] != request["selector"]:
                    return None
                if not position <= current["revision"]["stream_position"] <= result["effective_stream_head"]["stream_position"]:
                    return None
                if not any(a["tag_id"] == tag for a in current["value"]["assertions"]):
                    return None
                return current["value"][member]

            for pos, assertion in [(11, first), (12, tightened)]:
                self.assertEqual(stub, recover(exact, pos, assertion["tag_id"]))
            self.assertIsNone(recover(exact, 13, first["tag_id"]))
            self.assertIsNone(recover(exact, 11, first["tag_id"][:-1] + "1"))
            self.assertIsNone(recover({"status": "not_found"}, 11, first["tag_id"]))
            self.assertIsNone(recover(dict(exact, governance_generation="5"), 11, first["tag_id"]))
            self.assertIsNone(recover(dict(exact, effective_stream_head={"stream_ref": {}}), 11, first["tag_id"]))

    def test_operation_is_closed_and_read_only(self):
        operation = next(
            row
            for row in self.registry["operation_registry"]["operations"]
            if row["operation_id"] == "ak.self.current_state.read.exact.v1"
        )
        self.assertEqual(
            "schemas/exact-current-state-read.schema.json#/$defs/exact_current_state_read_request_body",
            operation["request_schema_ref"],
        )
        self.assertEqual(
            "schemas/exact-current-state-read.schema.json#/$defs/exact_current_state_read_response_body",
            operation["response_schema_ref"],
        )
        self.assertEqual("none", operation["durable_effect"]["kind"])

    def test_relation_is_a_closed_snapshot_current_carrier(self):
        path = ARTIFACTS / "schemas" / "realm-state-snapshot.schema.json"
        snapshot = json.loads(path.read_text(encoding="utf-8"))
        validator = Draft202012Validator(
            {"$ref": snapshot["$id"] + "#/$defs/snapshot_page/properties/entries"},
            registry=self.resource_registry,
        )
        entry = next(
            case["value"]["current_state"] for case in self.fixture["valid_outcomes"]
            if case["name"] == "authorized_relation_present_snapshot_carrier"
        )
        self.assertEqual([], list(validator.iter_errors([entry])))
        mutations = [
            lambda row: row["selector"].update(kind="unknown"),
            lambda row: row["selector"]["primary_conflict_domain"].update(unregistered_field=None),
            lambda row: row["selector"].pop("primary_conflict_domain"),
            lambda row: row["value"].update(to_ref="ak:did_core:web:alice.example"),
            lambda row: row.update(source_stream_ref={"kind": "realm", "realm_id": "ak:realm:" + "A" * 44}),
            lambda row: row.pop("revision"),
        ]
        for mutate in mutations:
            invalid = json.loads(json.dumps(entry))
            mutate(invalid)
            self.assertTrue(list(validator.iter_errors([invalid])))


if __name__ == "__main__":
    unittest.main()
