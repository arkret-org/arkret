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
            {"$ref": cls.search_schema["$id"]},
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

    def test_candidate_query_never_enters_active_wire(self):
        for epoch in ("0", "7", "9007199254740992", "18446744073709551615", -1, "01", None):
            with self.subTest(epoch=epoch):
                self.assertFalse(self.validator.is_valid(self.base_query(epoch)))
        for kind in ("realm_control", "pcr", "call"):
            self.assertFalse(self.validator.is_valid(self.base_query(scope={"kind": kind})))

    def test_candidate_rejection_and_opaque_client_storage(self) -> None:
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
        self.assertEqual(stale["expected"]["error_code"], "unsupported_feature")
        self.assertEqual(search_surface["profile"], "ak.profile.search.client_index.v1")
        self.assertEqual(set(search_surface["payload"]), {"blob_ref", "storage_encryption"})
        manifest = fixture["search_shard_kat"]["decrypted_manifest"]
        self.assertEqual(manifest["index_generation"], 7)
        self.assertEqual(manifest["shards"][0]["blob_ref"], search_surface["payload"]["blob_ref"])
        self.assertNotIn({"$ref": "#/$defs/blind_index_query"}, self.search_schema["oneOf"])


if __name__ == "__main__":
    unittest.main()
