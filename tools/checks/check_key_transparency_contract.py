"""Verify the complete-account leaf binding and Ed25519 witness vectors."""

import base64
import hashlib
import json
import unittest
from pathlib import Path

if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ARTIFACTS = Path(__file__).resolve().parents[2] / "spec/v1/artifacts"


def jcs(value):
    # These transcripts contain only ASCII strings and small integers.
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return hashlib.sha256(value).digest()


def read_digest(value):
    if not value.startswith("sha256:"):
        raise ValueError("unexpected transparency tree digest suite")
    return bytes.fromhex(value.removeprefix("sha256:"))


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class KeyTransparencyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads(
            (ARTIFACTS / "fixtures/key-transparency-fixture.json").read_text(encoding="utf-8")
        )
        documents = [
            json.loads(path.read_text(encoding="utf-8"))
            for path in (ARTIFACTS / "schemas").glob("*.json")
        ]
        registry = Registry().with_resources(
            (document["$id"], Resource.from_contents(document))
            for document in documents
            if "$id" in document
        )
        cls.validator = Draft202012Validator({
            "$ref": "https://arkret.org/v1/schemas/key-transparency.schema.json",
        }, registry=registry)

    def test_registered_cases_have_the_declared_shape(self):
        for case in self.fixture["schema_validation_cases"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(self.validator.is_valid(case["instance"]), case["expect_valid"])

    def test_two_station_labels_cannot_share_an_inclusion_proof(self):
        cases = {case["name"]: case["instance"] for case in self.fixture["schema_validation_cases"]}
        account = cases["log_backed_witness_evidence_valid"]
        swapped = cases["same_principal_wrong_station_fails_inclusion"]
        self.assertEqual(
            account["subject"]["account_id"]["principal_id"],
            swapped["subject"]["account_id"]["principal_id"],
        )
        self.assertNotEqual(
            account["subject"]["account_id"]["station_id"],
            swapped["subject"]["account_id"]["station_id"],
        )
        expected_root = read_digest(account["log_head"]["tree_root"])
        for name in (
            "log_backed_witness_evidence_valid", "did_method_history_has_its_own_subject",
            "same_principal_wrong_station_fails_inclusion",
        ):
            with self.subTest(case=name):
                value = cases[name]
                leaf = digest(b"\x00ak.key_transparency_leaf.v1\n" + jcs({
                    "subject": value["subject"],
                    "key_material_digest": value["key_material_digest"],
                }))
                proof = value["inclusion_proof"]
                self.assertEqual(proof["leaf_count"], 2)
                sibling, = map(read_digest, proof["audit_path"])
                pair = sibling + leaf if proof["leaf_index"] == 1 else leaf + sibling
                self.assertEqual(digest(b"\x01" + pair) == expected_root, value != swapped)

    def test_log_head_has_real_witness_signatures_and_shared_prefix(self):
        value = self.fixture["schema_validation_cases"][0]["instance"]
        head = value["log_head"]
        transcript = b"ak.key_transparency_log_head.v1\n" + jcs({
            "log_id": value["log_id"], "log_head": head,
        })
        self.assertEqual(len(value["witness_signatures"]), 2)
        for witness in value["witness_signatures"]:
            public_key = self.fixture["witness_public_keys"][witness["witness_id"]]
            Ed25519PublicKey.from_public_bytes(decode(public_key)).verify(
                decode(witness["signature"]), transcript,
            )
        proof = value["consistency_proof"]
        self.assertEqual((proof["from_leaf_count"], proof["to_leaf_count"]), (1, 2))
        previous = read_digest(self.fixture["previous_tree_root"])
        sibling, = map(read_digest, proof["audit_path"])
        self.assertEqual(digest(b"\x01" + previous + sibling), read_digest(head["tree_root"]))
