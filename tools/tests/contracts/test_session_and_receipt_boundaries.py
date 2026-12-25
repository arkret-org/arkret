"""Cross-check credential roles, retry evidence and signed request projections."""
import base64
import hashlib
import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from jsonschema import Draft202012Validator
from tools.artifact_lint.core import Lint, canonical_json, check_json_instance_against_schema


ROOT = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def read(name):
    return json.loads((ROOT / (name + ".json")).read_text(encoding="utf-8"))


class SessionAndReceiptBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = read("registry/operation-registry")
        cls.ops = {v["operation"]: v for v in cls.catalog["operations"]}

    def test_erasure_holder_separation(self):
        def security(name):
            return self.ops["ak.gate.account.erasure_request." + name + ".v1"]["http_binding"]["security"]
        self.assertEqual(security("command.create"), [
            {"SessionGrantAuth": [], "DpopProof": []}, {"AccountHandoffAuth": [], "DpopProof": []}])
        self.assertEqual(security("command.recover"), [])
        self.assertEqual(security("resource.get"), [{"ErasureStatusAuth": [], "DpopProof": []}])
        operations = read("schemas/account-operations.schema")["$defs"]["account_handoff_response_body"]
        self.assertNotIn("allowed_operations", operations["properties"])
        upper = read("registry/contract-registry")["operation_registry"]["account_handoff_grant_operations"]
        self.assertCountEqual(upper, [name for name, row in self.ops.items()
                                     if any("AccountHandoffAuth" in auth for auth in
                                            row.get("http_binding", {}).get("security", []))])
        self.assertEqual(len(upper), 7)

    def test_exact_session_alternatives(self):
        for operation in (
            "gate.account.command.logout", "gate.account.session_grant.command.revoke",
            "gate.account.device_pairing.command.approve",
            "gate.account.device_pairing.command.claim_code",
            "edge.push.device_registration.command.register", "edge.push.device_registration.command.unregister",
            "self.applet.configuration.command.submit",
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
        self.assertIn("event", objects["push_register_device_request_body"]["required"])
        self.assertEqual(revoke["required"], ["push_registration_handle", "event"])
        self.assertEqual(list(revoke["properties"]), ["push_registration_handle", "event"])
        self.assertFalse(revoke["additionalProperties"])

    def test_exact_replay(self):
        for name, mechanism in [
            ("self.keys.keypackages.command.claim", "idempotency_key"),
            ("self.keys.keypackages.command.revoke", "canonical_hash"),
            ("self.keys.keypackages.command.consume", "object_id"),
            ("edge.push.device_registration.command.register", "request_id"),
            ("edge.push.device_registration.command.unregister", "object_id"),
        ]:
            op = self.ops[f"ak.{name}.v1"]
            self.assertIs(op["retry_safe"], True)
            self.assertEqual(op["idempotency_mechanism"], mechanism)
            if name == "self.keys.keypackages.command.claim":
                self.assertEqual(op["idempotency_carrier"], {"kind": "header", "header_name": "Idempotency-Key"})
                self.assertTrue(op["uncertain_outcome"]["requires_same_request_identity_and_canonical_intent"])
            self.assertEqual(op["uncertain_outcome"]["strategy"], "replay_same_operation")
            self.assertEqual(op["uncertain_outcome"]["operation"], op["operation"])

    def test_refresh_has_one_predecessor_source_for_both_branches(self):
        defs = read("schemas/service-operation-dtos.schema")["$defs"]
        for role in ("Human", "Agent"):
            branch = defs[role + "SessionGrantRefreshRequestBody"]
            self.assertFalse(branch["additionalProperties"])
            self.assertNotIn("session_grant", branch["properties"])

    def test_pairing_routes_preserve_mount_and_separate_authority(self):
        for station, gate in [
            ("https://station.example", "https://station.example"),
            ("https://station.example/a", "https://station.example/b"),
            ("https://station.example/app", "https://issuer.example/auth"),
        ]:
            for trail in ("", "/"):
                base = gate + "/_arkret/gate/account" + trail
                for operation, suffix in [
                    ("device_pairing.command.create", "/device-pairings"),
                    ("device_pairing.command.claim_code", "/device-pairings/claim-code"),
                    ("device_pairing.command.approve", "/device-pairings/approve"),
                ]:
                    path = self.ops["ak.gate.account." + operation + ".v1"]["http"].split()[1]
                    self.assertEqual(gate + path, base.rstrip("/") + suffix)
                path = self.ops["ak.open.device_pairing.read.resolve.v1"]["http"].split()[1]
                self.assertEqual(station + path, station + "/_arkret/open/device-pairings/resolve")
        schema = read("schemas/device-pairing.schema")["$defs"]
        self.assertEqual(set(schema["device_pairing_code_claim_response_body"]["properties"]),
                         {"bootstrap", "target_proof", "candidate_pop"})

    def test_recovery_replay_projects_one_immutable_terminal(self):
        kat = read("fixtures/security-transaction-resilience-fixture")["single_submit_recovery_kat"]
        full = kat["expected_outcome"]
        request = kat["receipt"]
        self.assertNotIn("terminal_receipt", kat["completion_request"])
        self.assertEqual(request["transaction_id"], kat["completion_request"]["transaction_id"])
        self.assertEqual(kat["receipt_digest"], kat["completion_request"]["receipt_digest"])
        create = dict(full)
        self.assertEqual(create.pop("recovery_receipt"), request)
        ref = "schemas/security-transaction.schema.json#/$defs/recovery_create_response_body"
        for body, expected in [(create, True), (full, False)]:
            lint = Lint()
            check_json_instance_against_schema(lint, ROOT / "fixtures/security-transaction-resilience-fixture.json",
                                               "create", ref, body)
            self.assertEqual(not lint.errors, expected, lint.errors)
        self.assertEqual(dict(create, recovery_receipt=request), full)
        attestation = dict(create["completion_attestation"])
        proof = attestation.pop("signature_proof")
        self.assertEqual(attestation["terminal_receipt_digest"],
                         "sha256:" + hashlib.sha256(canonical_json(request).encode()).hexdigest())
        key = Ed25519PrivateKey.from_private_bytes(bytes(range(33, 65))).public_key()
        signature = base64.urlsafe_b64decode(proof["signature"] + "==")
        prefix = b"ak.completion_attestation_signature.v1\n"
        message = prefix + canonical_json(attestation).encode()
        key.verify(signature, message)
        with self.assertRaises(InvalidSignature):
            key.verify(bytes([signature[0] ^ 1]) + signature[1:], message)
        with self.assertRaises(InvalidSignature):
            key.verify(signature, prefix + canonical_json(dict(attestation, new_device_generation="0")).encode())

    def test_consume_projection_is_bound_to_the_original_method(self):
        fixture = read("fixtures/keypackage-write-transcript-fixture")
        case = next(c for c in fixture["cases"] if "signed_receipt" in c)
        output = case["self_consume_response"]
        receipt = case["signed_receipt"]
        self.assertEqual(dict(output["consume_receipt"], recipient_durable_receipt=receipt["recipient_durable_receipt"]), receipt)
        raw = lambda value: base64.urlsafe_b64decode(value + "==")
        method = output["consume_signing_key"]
        self.assertEqual(method["verification_method"], receipt["signature"]["verification_method"])
        self.assertEqual(method["public_key_base64url"], fixture["station_test_key"]["public_key"])
        signature = raw(receipt["signature"]["signature"])
        transcript = raw(case["signing_input_base64url"])
        projected = dict(output["consume_receipt"])
        proof = projected.pop("signature")
        original = receipt["recipient_durable_receipt"]
        kid = proof["verification_method"]

        def signing_input(request):
            restored = dict(projected, recipient_durable_receipt=request)
            return (restored["domain"] + "\n" + canonical_json(restored)).encode()

        self.assertEqual(signing_input(original), transcript)
        for same_method in (False, True):
            # Claim, first consume and replay can share a timestamp and even a kid.
            versions = [
                (kid if same_method else "did:webvh:claim#k", fixture["agent_upload_test_key"]["public_key"]),
                (kid, method["public_key_base64url"]),
                (kid if same_method else "did:webvh:successor#k", fixture["test_key"]["public_key"]),
            ]
            for cut, (identifier, public) in enumerate(versions):
                with self.subTest(same_method=same_method, cut=cut):
                    key = Ed25519PublicKey.from_public_bytes(raw(public))
                    if cut != 1:
                        with self.assertRaises(InvalidSignature):
                            key.verify(signature, signing_input(original))
                        continue
                    self.assertEqual(identifier, kid)
                    key.verify(signature, signing_input(original))
                    with self.assertRaises(InvalidSignature):
                        key.verify(signature, signing_input(dict(original, mls_epoch="2")))
                    with self.assertRaises(InvalidSignature):
                        key.verify(signature, signing_input(None))

    def test_single_recipient_proof(self):
        cases = {item["name"]: item for item in
                 read("fixtures/keypackage-write-transcript-fixture")["cases"]}
        receipt = cases["consume_receipt_single_source_coordinates"]["signed_receipt"]
        request = receipt["recipient_durable_receipt"]
        self.assertNotIn("claim_id", receipt)
        self.assertIn("claim_id", request)
        self.assertEqual(request["signature"]["signature"], cases["consume_single_claim"]["signature"])
        self.assertNotEqual(receipt["signature"]["verification_method"], request["signature"]["verification_method"])
        canonical = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(receipt["request_digest"], "sha256:" + hashlib.sha256(canonical).hexdigest())
        defs = read("schemas/keypackage-operations.schema")["$defs"]
        self.assertEqual(set(defs["signature"]["properties"]), {"verification_method", "signature"})
        self.assertNotIn("signature_algorithm", defs["signature"]["properties"])
        for name, field in (("keypackages_upload_request_body", "endpoint_signature"),
                            ("keypackages_revoke_request_body", "signature")):
            self.assertNotIn(field, defs[name]["properties"])
            self.assertFalse(defs[name]["additionalProperties"])
        for name in ("recipient_mls_durable_receipt", "keypackage_consume_receipt"):
            field = "signature"
            self.assertEqual(defs[name]["properties"][field]["$ref"], "#/$defs/signature")
