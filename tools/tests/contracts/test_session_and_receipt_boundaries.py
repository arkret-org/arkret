"""Cross-check credential roles, retry evidence and signed request projections."""
import hashlib
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def read(name):
    return json.loads((ROOT / (name + ".json")).read_text(encoding="utf-8"))


class SessionAndReceiptBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = read("registry/operation-registry")
        cls.ops = {v["operation_id"]: v for v in cls.catalog["operations"]}

    def test_exact_session_alternatives(self):
        for operation in (
            "gate.account.command.logout", "gate.account.command.revoke_session",
            "gate.account.command.pair_device", "gate.account.command.request_erasure",
            "gate.account.read.claim_device_pairing_code",
            "edge.push.command.register_device", "edge.push.command.unregister_device",
            "self.applet.configuration.command.submit", "self.mls.command.issue_join_receipt",
        ):
            with self.subTest(operation=operation):
                self.assertEqual(self.ops[f"ak.{operation}.v1"]["http_binding"]["security"],
                                 [{"SessionGrantAuth": [], "DpopProof": []}])

    def test_recovery_only(self):
        scopes = self.catalog["recovery_session_operations"]
        self.assertEqual(scopes, sorted(set(scopes)))
        self.assertNotIn("ak.self.security_transaction.command.continue.v1", scopes)
        for operation in scopes:
            self.assertTrue(operation.startswith("ak.self."))
            self.assertIn({"SessionGrantAuth": [], "DpopProof": []},
                          self.ops[operation]["http_binding"]["security"])
        cooldown = read("schemas/recovery-policy.schema")["properties"]["cooldown_ms"]
        validator = Draft202012Validator(cooldown)
        for delay in [0, 899999]:
            self.assertTrue(validator.is_valid(delay))
        for delay in [-1, 900000, 3600000]:
            self.assertFalse(validator.is_valid(delay))
        summary = read("schemas/recovery-receipt.schema")["properties"]["proof_summary"]
        self.assertEqual(summary["$ref"], "./recovery-session.schema.json#/$defs/proof_summary")

    def test_installed_registration(self):
        objects = read("schemas/push-operations.schema")["$defs"]
        self.assertIn("request_id", objects["push_register_device_request_body"]["required"])
        revoke = objects["push_unregister_device_request_body"]
        self.assertEqual(revoke["required"], ["registration_id"])
        self.assertEqual(list(revoke["properties"]), ["registration_id"])
        self.assertFalse(revoke["additionalProperties"])

    def test_exact_replay(self):
        for name, mechanism in [
            ("self.keys.keypackages.command.claim", "object_id"),
            ("self.keys.keypackages.command.revoke", "canonical_hash"),
            ("self.keys.keypackages.command.consume", "object_id"),
            ("edge.push.command.register_device", "request_id"),
            ("edge.push.command.unregister_device", "object_id"),
        ]:
            op = self.ops[f"ak.{name}.v1"]
            self.assertIs(op["retry_safe"], True)
            self.assertEqual(op["idempotency_mechanism"], mechanism)
            self.assertEqual(op["uncertain_outcome"]["strategy"], "replay_same_operation")
            self.assertEqual(op["uncertain_outcome"]["operation_id"], op["operation_id"])

    def test_single_recipient_proof(self):
        cases = {item["name"]: item for item in
                 read("fixtures/keypackage-write-transcript-fixture")["cases"]}
        receipt = cases["consume_receipt_single_source_coordinates"]["signed_receipt"]
        request = receipt["recipient_durable_receipt"]
        self.assertNotIn("claim_id", receipt)
        self.assertIn("claim_id", request)
        self.assertEqual(request["signature"]["signature"], cases["consume_single_claim"]["signature"])
        self.assertNotEqual(receipt["signature"]["kid"], request["signature"]["kid"])
        canonical = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(receipt["request_digest"], "sha256:" + hashlib.sha256(canonical).hexdigest())
        defs = read("schemas/keypackage-operations.schema")["$defs"]
        self.assertEqual(set(defs["write_signature"]["properties"]), {"kid", "signature"})
        self.assertIn("signature_algorithm", defs["signature"]["properties"])
        for name in ("recipient_mls_durable_receipt", "keypackage_consume_receipt",
                     "keypackages_revoke_request_body", "keypackages_upload_request_body"):
            field = "endpoint_signature" if "upload" in name else "signature"
            self.assertEqual(defs[name]["properties"][field]["$ref"], "#/$defs/write_signature")
