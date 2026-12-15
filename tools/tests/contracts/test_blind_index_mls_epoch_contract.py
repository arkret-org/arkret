from __future__ import annotations

import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry


class BlindIndexMlsEpochContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.search_schema = json.loads(
            (ARTIFACTS / "schemas" / "search-service.schema.json").read_text(encoding="utf-8")
        )
        cls.validator = Draft202012Validator(
            {"$ref": cls.search_schema["$id"] + "#/$defs/blind_index_query"},
            registry=cls.registry,
        )

    @staticmethod
    def base_query(epoch: object = "7", scope: dict | None = None, index_generation: object = 3) -> dict:
        return {
            "effective_scope": scope
            if scope is not None
            else {
                "kind": "realm",
                "realm_id": "ak:realm:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
            },
            "epoch": epoch,
            "index_generation": index_generation,
            "blind_tokens": ["0123456789abcdef0123456789abcdef"],
        }

    def test_blind_index_query_accepts_canonical_uint64_decimal_epochs(self) -> None:
        epoch_prop = self.search_schema["$defs"]["blind_index_query"]["properties"]["epoch"]
        self.assertEqual(
            epoch_prop["$ref"],
            "./decimal-integers.schema.json#/$defs/uint64_decimal",
        )
        for valid_epoch in ("0", "7", "9007199254740992", "18446744073709551615"):
            with self.subTest(epoch=valid_epoch):
                self.assertTrue(self.validator.is_valid(self.base_query(epoch=valid_epoch)))

    def test_blind_index_query_rejects_numbers_leading_zeros_overflow_and_wrong_scopes(self) -> None:
        for bad_epoch in (0, 7, 9007199254740992, "07", "-1", "18446744073709551616", "7.0", ""):
            with self.subTest(bad_epoch=bad_epoch):
                self.assertFalse(self.validator.is_valid(self.base_query(epoch=bad_epoch)))

        # index_generation remains an independent safe integer, not a decimal string.
        self.assertFalse(self.validator.is_valid(self.base_query(index_generation="3")))
        self.assertFalse(self.validator.is_valid(self.base_query(index_generation=9007199254740992)))

        # Non-chat scopes (realm_control, call, etc.) are rejected by chat_scope_ref.
        for bad_scope in (
            {
                "kind": "realm_control",
                "realm_id": "ak:realm:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
            },
            {
                "kind": "pcr",
                "realm_id": "ak:realm:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
            },
        ):
            with self.subTest(bad_scope=bad_scope["kind"]):
                self.assertFalse(self.validator.is_valid(self.base_query(scope=bad_scope)))

    def test_privacy_security_fixture_and_profile_preserve_epoch_string_and_stale_posting_fail_closed(self) -> None:
        fixture = json.loads(
            (ARTIFACTS / "fixtures" / "privacy-security-fixture.json").read_text(encoding="utf-8")
        )
        vectors = {row["vector_id"]: row for row in fixture["cases"] if "vector_id" in row}
        stale = vectors["ak.vector.search.blind_index_stale_posting_fail_closed.v1"]
        self.assertTrue(
            any(item["state_change"] == "mls_epoch_rotate" for item in stale["inputs"])
        )
        self.assertTrue(stale["expected"]["must_not_return_unauthorized_hit"])
        self.assertTrue(stale["expected"]["stale_posting_rejected_or_filtered"])

        sep = vectors["ak.vector.search.surface_separation_no_plaintext_leakage.v1"]
        search_surface = next(
            s for s in sep["input"]["surfaces"] if s["surface"] == "privacy_preserving_search"
        )
        self.assertEqual(search_surface["payload"]["epoch"], "3")
        self.assertEqual(search_surface["payload"]["index_generation"], 7)


if __name__ == "__main__":
    unittest.main()
