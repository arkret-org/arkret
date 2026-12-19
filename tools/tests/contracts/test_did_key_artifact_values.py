"""Mutation tests for did:key values and the constructive witness vector."""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint import fixtures as fixture_gate
from tools.artifact_lint import test_material as value_gate
from tools.artifact_lint.core import Lint

FIXTURE = ROOT / "spec/v1/artifacts/fixtures/did-webvh-witness-fixture.json"


class DidKeyArtifactValuesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.body = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.value_overrides: dict[Path, object] = {}

    def witness_errors(self) -> list[str]:
        original = fixture_gate.load_json

        def fake(lint: Lint, path: Path):
            if Path(path).resolve() == FIXTURE.resolve():
                return copy.deepcopy(self.body)
            if Path(path).resolve() in self.value_overrides:
                return copy.deepcopy(self.value_overrides[Path(path).resolve()])
            return original(lint, path)

        lint = Lint()
        with mock.patch.object(fixture_gate, "load_json", side_effect=fake):
            fixture_gate.check_did_webvh_witness_fixture(lint)
        return lint.errors

    def value_errors(self) -> list[str]:
        original = value_gate.load_json

        def fake(lint: Lint, path: Path):
            if Path(path).resolve() == FIXTURE.resolve():
                return copy.deepcopy(self.body)
            if Path(path).resolve() in self.value_overrides:
                return copy.deepcopy(self.value_overrides[Path(path).resolve()])
            return original(lint, path)

        lint = Lint()
        with mock.patch.object(value_gate, "load_json", side_effect=fake):
            value_gate.check_did_key_artifact_values(lint)
        return lint.errors

    def test_baselines_are_green(self) -> None:
        self.assertEqual(self.witness_errors(), [])
        self.assertEqual(self.value_errors(), [])

    def test_positive_placeholder_did_key_fails(self) -> None:
        case = self.body["method_policy_cases"][0]
        case["parameters"]["witness"]["witnesses"][0]["id"] = "did:key:z6MkfixtureWitnessA"
        self.assertTrue(any("does not decode" in error for error in self.value_errors()))

    def test_negative_invalid_key_requires_exact_case_contract(self) -> None:
        case = next(case for case in self.body["method_policy_cases"] if case["name"] == "undecodable_did_key_witness_fails_closed")
        case["expected_reason_code"] = "webvh_witness_proof_invalid"
        self.assertTrue(any("does not decode" in error for error in self.value_errors()))

    def test_case_must_name_cryptosuite(self) -> None:
        del self.body["method_policy_cases"][0]["validation_context"]
        self.assertTrue(any("validation_context" in error for error in self.witness_errors()))

    def test_decodable_wrong_algorithm_case_is_required(self) -> None:
        self.body["method_policy_cases"] = [
            case for case in self.body["method_policy_cases"]
            if case["name"] != "cryptosuite_incompatible_witness_key_fails_closed"
        ]
        self.assertTrue(any("cryptosuite-incompatible" in error or "malformed" in error for error in self.witness_errors()))

    def test_webvh_deactivation_vectors_have_valid_native_proofs_and_exact_case_shapes(self) -> None:
        vectors_path = ROOT / "spec/v1/artifacts/fixtures/did-webvh-v1-fixture.json"
        vectors = json.loads(vectors_path.read_text(encoding="utf-8"))["deactivation_kats"]
        self.assertEqual(
            [(case["name"], case["expected"]) for case in vectors],
            [
                ("deactivated_with_committed_nonempty_keys", "deactivated"),
                ("empty_update_keys_is_not_deactivation", "invalid_under_arkret_active_key_profile"),
                ("deactivated_after_prerotation_exit", "deactivated"),
                ("reject_validly_signed_successor_after_terminal", "terminal_not_final"),
            ],
        )
        if fixture_gate.Ed25519PublicKey is None:
            self.skipTest("cryptography required for native proof verification")
        canonical = lambda value: fixture_gate.canonical_json(value).encode("utf-8")
        digest = lambda value: hashlib.sha256(canonical(value)).digest()
        commitment = lambda key: fixture_gate.multihash_sha256_base58btc(key.encode("utf-8"))
        for case in vectors:
            with self.subTest(case=case["name"]):
                scid = case["did"].split(":")[2]
                previous_id = scid
                previous_parameters = None
                times = []
                for sequence, entry in enumerate(case["entries"], 1):
                    times.append(entry["versionTime"])
                    self.assertEqual(entry["state"]["id"], case["did"])
                    proof = entry["proof"][0]
                    unsigned = {key: value for key, value in entry.items() if key != "proof"}
                    hash_input = dict(unsigned, versionId=previous_id)
                    if sequence == 1:
                        encoded = canonical(hash_input).decode("utf-8").replace(scid, "{SCID}")
                        self.assertEqual(fixture_gate.multihash_sha256_base58btc(encoded.encode()), scid)
                    self.assertEqual(
                        unsigned["versionId"],
                        f"{sequence}-{fixture_gate.multihash_sha256_base58btc(canonical(hash_input))}",
                    )
                    current = entry["parameters"]
                    updated = current["updateKeys"]
                    if previous_parameters is None:
                        signers = updated
                    elif previous_parameters["nextKeyHashes"]:
                        self.assertTrue(updated)
                        self.assertTrue(all(commitment(key) in previous_parameters["nextKeyHashes"] for key in updated))
                        signers = updated
                    else:
                        signers = previous_parameters["updateKeys"]
                    method = proof["verificationMethod"]
                    self.assertIn(method, [f"did:key:{key}#{key}" for key in signers])
                    key = fixture_gate.base58btc_decode(method.split("#", 1)[1].removeprefix("z"))
                    self.assertEqual(key[:2], bytes.fromhex("ed01"))
                    configuration = {field: value for field, value in proof.items() if field != "proofValue"}
                    fixture_gate.Ed25519PublicKey.from_public_bytes(key[2:]).verify(
                        fixture_gate.base58btc_decode(proof["proofValue"].removeprefix("z")),
                        digest(configuration) + digest(unsigned),
                    )
                    previous_id, previous_parameters = unsigned["versionId"], current
                self.assertEqual(times, sorted(set(times)))
        nonempty, no_flag, two_step, appended = [case["entries"] for case in vectors]
        self.assertTrue(nonempty[-1]["parameters"]["deactivated"])
        self.assertTrue(nonempty[-1]["parameters"]["updateKeys"])
        self.assertNotIn("deactivated", no_flag[-1]["parameters"])
        self.assertEqual(no_flag[-1]["parameters"]["updateKeys"], [])
        self.assertEqual(two_step[-2]["parameters"]["nextKeyHashes"], [])
        self.assertTrue(two_step[-2]["parameters"]["updateKeys"])
        self.assertTrue(two_step[-1]["parameters"]["deactivated"])
        self.assertEqual(two_step[-1]["parameters"]["updateKeys"], [])
        self.assertEqual(appended[:-1], nonempty)

    def test_controller_signature_mutation_fails(self) -> None:
        proof = self.body["cryptographic_vectors"][0]["did_log_entries"][0]["proof"][0]
        proof["proofValue"] = proof["proofValue"][:-1] + ("1" if proof["proofValue"][-1] != "1" else "2")
        self.assertTrue(any("controller proof" in error for error in self.witness_errors()))

    def test_pruned_witness_coverage_is_bound_to_the_signed_version_and_roster(self) -> None:
        case = next(c for c in self.body["coverage_cases"] if c["name"] == "partial_rotation")
        entries = case["did_log_entries"]
        records = case["did_witness_json"]
        check = fixture_gate._webvh_coverage
        self.assertIsNone(check(entries, records, "frozen", 3))
        self.assertEqual(check(entries, records[1:], "frozen", 3), "webvh_witness_threshold_not_met")
        self.assertEqual(check(entries, records[1:], "recovery", 2), "webvh_witness_proofs_unavailable")
        records[0]["versionId"] = entries[0]["versionId"]
        self.assertEqual(check(entries, records, "frozen", 3), "webvh_witness_proof_invalid")
        self.assertTrue(self.witness_errors())

    def test_only_online_may_reorder_records_and_filter_candidates(self) -> None:
        case = next(c for c in self.body["coverage_cases"] if c["name"] == "partial_rotation")
        entries = case["did_log_entries"]
        records = case["did_witness_json"][::-1]
        check = fixture_gate._webvh_coverage
        self.assertIsNone(check(entries, records, "online", 3))
        for mode in ("frozen", "recovery"):
            self.assertEqual(check(entries, records, mode, 3), "webvh_witness_proof_invalid")
        records.append({"versionId": "", "proof": [{}]})
        self.assertEqual(check(entries, records, "online", 3), "webvh_witness_proof_invalid")
        entries[1]["parameters"]["trusted_witnesses"] = []
        self.assertEqual(check(entries, [], "online", 3), "webvh_witness_parameter_malformed")

    def test_disable_does_not_erase_witness_obligations(self) -> None:
        case = next(c for c in self.body["coverage_cases"] if c["name"] == "disable_next")
        entries = case["did_log_entries"]
        self.assertEqual(fixture_gate._webvh_coverage(entries, [], "frozen", 3),
                         "webvh_witness_proofs_unavailable")
        entries[0]["parameters"]["witness"] = {}
        self.assertIsNone(fixture_gate._webvh_coverage(entries, [], "frozen", 3))
        entries[1]["parameters"]["witness"] = None
        self.assertEqual(fixture_gate._webvh_coverage(entries, [], "frozen", 3),
                         "webvh_witness_parameter_malformed")

    def test_witness_signature_mutation_fails(self) -> None:
        proof = self.body["cryptographic_vectors"][0]["did_witness_json"]["proof"][0]
        proof["proofValue"] = proof["proofValue"][:-1] + ("1" if proof["proofValue"][-1] != "1" else "2")
        self.assertTrue(any("proof[0] does not verify" in error for error in self.witness_errors()))

    def test_witness_version_binding_mutation_fails(self) -> None:
        self.body["cryptographic_vectors"][0]["did_witness_json"]["versionId"] += "x"
        self.assertTrue(any("must bind" in error for error in self.witness_errors()))

    def test_runner_wires_both_gates(self) -> None:
        source = (ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8")
        self.assertIn("check_did_webvh_witness_fixture(lint)", source)
        self.assertIn("check_did_key_artifact_values(lint)", source)


if __name__ == "__main__":
    unittest.main()
