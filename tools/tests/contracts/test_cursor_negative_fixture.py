from __future__ import annotations

import base64
import copy
import json
import unittest

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.checks.check_cursor_negative_fixture import (
    CASE_ID,
    FIXTURE,
    MAX_DECODED_BODY_BYTES,
    MAX_ENCODED_BODY_CHARS,
    MAX_WIRE_CHARS,
    PREFIX,
    resolve_schema_ref,
    validation_errors,
)


class CursorNegativeFixtureTest(unittest.TestCase):
    def setUp(self) -> None:
        self.document = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def oversized_case(self, document: dict | None = None) -> dict:
        source = document if document is not None else self.document
        return next(
            case
            for case in source["vectors"][0]["cases"]
            if case["case_id"] == CASE_ID
        )

    def test_committed_vector_hits_the_production_pre_decode_size_branch(self) -> None:
        self.assertEqual(MAX_DECODED_BODY_BYTES, 4096)
        self.assertEqual(MAX_ENCODED_BODY_CHARS, 5462)
        self.assertEqual(MAX_WIRE_CHARS, 5472)
        self.assertEqual(validation_errors(self.document), [])
        encoded = self.oversized_case()["input_cursor"].removeprefix(PREFIX)
        self.assertEqual(len(encoded), 6000)

    def test_body_and_subscribe_transport_boundaries(self) -> None:
        controls = self.document["vectors"][0]["decoded_body_size_controls"]
        cursor_doc, cursor_def = resolve_schema_ref(controls["cursor_schema_ref"])
        self.assertEqual(cursor_def["maxLength"], MAX_WIRE_CHARS)
        frame_entries = [
            (ref, *resolve_schema_ref(ref))
            for ref in controls["subscribe_frame_schema_refs"]
        ]
        self.assertEqual(
            [ref for ref, _, _ in frame_entries],
            [
                "account-subscribe-frame.schema.json#/properties/cursor",
                "committed-event-subscribe-frame.schema.json#/properties/cursor",
            ],
        )
        resources_by_id = {cursor_doc["$id"]: Resource.from_contents(cursor_doc)}
        for _, frame_doc, _ in frame_entries:
            resources_by_id[frame_doc["$id"]] = Resource.from_contents(frame_doc)
        registry = Registry().with_resources(resources_by_id.items())
        frame_validators = [
            Draft202012Validator(
                {"$ref": frame_doc["$id"] + "#" + ref.split("#", 1)[1]},
                registry=registry,
            )
            for ref, frame_doc, _ in frame_entries
        ]
        sizes = [case["decoded_bytes"] for case in controls["cases"]]
        self.assertEqual(sizes, [1521, 1522, 4095, 4096, 4097])

        def canonical(body: dict) -> bytes:
            return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

        for case in controls["cases"]:
            with self.subTest(decoded_bytes=case["decoded_bytes"]):
                body = controls["base_body"].copy()
                self.assertEqual(body["_pad"], "")
                body["_pad"] = "x" * (case["decoded_bytes"] - len(canonical(body)))
                decoded = canonical(body)
                self.assertEqual(len(decoded), case["decoded_bytes"])
                suffix = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
                wire = PREFIX + suffix
                if case["decoded_bytes"] == 4096:
                    self.assertEqual(len(suffix), MAX_ENCODED_BODY_CHARS)
                    self.assertEqual(len(wire), MAX_WIRE_CHARS)
                if case["decoded_bytes"] == 4097:
                    self.assertGreater(len(suffix), MAX_ENCODED_BODY_CHARS)
                    self.assertGreater(len(wire), MAX_WIRE_CHARS)
                self.assertEqual(len(decoded) <= MAX_DECODED_BODY_BYTES, case["decode_ok"])
                for transport in frame_validators:
                    self.assertEqual(transport.is_valid(wire), case["subscribe_frame_ok"])

    def test_broken_fixture_schema_fragment_fails_resolution(self) -> None:
        mutated = copy.deepcopy(self.document)
        mutated["vectors"][0]["decoded_body_size_controls"]["subscribe_frame_schema_refs"][0] = (
            "account-subscribe-frame.schema.json#/$defs/cursor_value"
        )
        errors = validation_errors(mutated)
        self.assertTrue(
            any("account-subscribe-frame.schema.json#/$defs/cursor_value" in err for err in errors),
            errors,
        )
        with self.assertRaises(KeyError):
            resolve_schema_ref("account-subscribe-frame.schema.json#/$defs/cursor_value")

    def test_old_1024_character_false_positive_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.document)
        self.oversized_case(mutated)["input_cursor"] = PREFIX + "A" * 1024
        self.assertTrue(
            any("requires > 5462" in error for error in validation_errors(mutated))
        )

    def test_exact_encoded_ceiling_does_not_count_as_oversized(self) -> None:
        mutated = copy.deepcopy(self.document)
        self.oversized_case(mutated)["input_cursor"] = (
            PREFIX + "A" * MAX_ENCODED_BODY_CHARS
        )
        self.assertTrue(
            any("requires > 5462" in error for error in validation_errors(mutated))
        )

    def test_oversized_non_base64url_does_not_satisfy_the_vector(self) -> None:
        mutated = copy.deepcopy(self.document)
        self.oversized_case(mutated)["input_cursor"] = PREFIX + "!" * 6000
        errors = validation_errors(mutated)
        self.assertTrue(any("base64url alphabet" in error for error in errors))
        self.assertTrue(any("not valid base64url" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
