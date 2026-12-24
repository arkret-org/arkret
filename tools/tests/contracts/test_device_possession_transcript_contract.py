"""Branch-specific device proofs and generation anchor signatures."""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint import core

ARTIFACTS = ROOT / "spec" / "v1" / "artifacts"
EVENT_PAYLOAD_SCHEMA = ARTIFACTS / "schemas" / "event-payload.schema.json"
FIXTURE = ARTIFACTS / "fixtures" / "pcr-genesis-fixture.json"


class PairingSingleSourceTests(unittest.TestCase):
    def test_pairing_only_public_key_and_metadata_are_closed(self):
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource

        docs = [json.loads(path.read_text(encoding="utf-8"))
                for path in (ARTIFACTS / "schemas").glob("*.schema.json")]
        registry = Registry().with_resources((doc["$id"], Resource.from_contents(doc)) for doc in docs)
        url = "https://arkret.org/v1/schemas/device-pairing.schema.json"
        defs = registry.contents(url)["$defs"]
        def validator(name):
            return Draft202012Validator({"$ref": url + "#/$defs/" + name}, registry=registry)
        key = dict(kty="OKP", algorithm="Ed25519", device_id="ak:device:01904100-0000-7000-8000-000000000001", key="A" * 43)
        validator("public_key").validate(key)
        for extra in (dict(kty="EC"), dict(algorithm="X25519"), dict(key_digest="sha256:" + "0"*64)):
            self.assertFalse(validator("public_key").is_valid(key | extra))
        validator("device_metadata").validate({"platform": "desktop"})
        self.assertFalse(validator("device_metadata").is_valid({"display_name": "copy"}))
        create = defs["device_pairing_create_request_body"]
        self.assertEqual(set(create["required"]), {"target_proof", "candidate_pop"})
        self.assertEqual(set(create["properties"]), {"target_proof", "candidate_pop", "device_metadata", "display_name"})
        self.assertEqual(set(defs["account_device_pair_request_body"]["properties"]),
                         {"device_pairing_request_id", "pairing_code", "authorize_event", "claim_request_id"})
        self.assertNotIn("state", defs["device_pairing_create_response_body"]["properties"])
        self.assertIn("state", defs["device_pairing_status_response_body"]["required"])

        self.assertEqual(set(defs["account_device_pair_response_body"]["properties"]),
                         {"device_id", "authorized_event_id"})


class DevicePossessionTranscriptContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = core.parse_json_file(FIXTURE)
        cls.payload = cls.fixture["founding_authorize"]["payload"]

    def test_device_signature_only_on_pairing(self):
        for path, name in ((EVENT_PAYLOAD_SCHEMA, "device_authorize_payload"),
                           (ARTIFACTS / "schemas/current-state.schema.json", "device_authorization_value")):
            schema = core.parse_json_file(path)["$defs"][name]
            self.assertNotIn("device_signature", schema["required"])
            for branch in schema["allOf"]:
                kind = branch["if"]["properties"]["authorization_binding_kind"]["const"]
                then = branch["then"]
                self.assertEqual("device_signature" in then["required"], kind == "accepted_device")
                self.assertEqual({"required": ["device_signature"]} in then["not"]["anyOf"],
                                 kind != "accepted_device")

    def test_pairing_target_requires_an_authentic_independent_signature(self):
        import base64
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        domain = "ak.device_authorize_accepted_device_possession_proof.v1"
        kat = core.parse_json_file(ARTIFACTS / "fixtures/crypto-signature-fixture.json")["transcript_kats"][domain]
        proof = dict(kat["carrier"])
        del proof["device_signature"]
        validator = core.schema_validator(ARTIFACTS / "schemas/device-pairing.schema.json",
                                          "#/$defs/device_pairing_target_proof")
        self.assertFalse(validator.is_valid(proof))
        signature = bytes.fromhex(kat["signature_hex"])
        validator.validate(dict(proof, device_signature=base64.urlsafe_b64encode(signature).decode().rstrip("=")))
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(kat["public_key_hex"]))
        message = (domain + "\n" + core.canonical_json(proof)).encode()
        key.verify(signature, message)
        with self.assertRaises(InvalidSignature):
            key.verify(bytes([signature[0] ^ 1]) + signature[1:], message)

    def test_generation_anchor(self):
        import base64
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        cert = self.payload["account_generation_certificate"]
        key = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(cert["anchor_signing_key"] + "="))
        signature = base64.urlsafe_b64decode(cert["anchor_device_pop_signature"] + "==")
        domain = b"ak.endpoint_auth.generation_anchor_pop.v1\n"
        unsigned = {k: v for k, v in cert.items() if k not in ("authority_proof", "anchor_device_pop_signature")}
        canonical = core.canonical_json(unsigned)
        self.assertEqual(canonical, self.fixture["generation_anchor_pop"]["canonical_json"])
        key.verify(signature, domain + canonical.encode())
        for field in unsigned:
            changed = copy.deepcopy(unsigned)
            del changed[field]
            with self.assertRaises(InvalidSignature):
                key.verify(signature, domain + core.canonical_json(changed).encode())
        with self.assertRaises(InvalidSignature):
            key.verify(bytes([signature[0] ^ 1]) + signature[1:], domain + canonical.encode())

    def test_founding_authorize(self):
        validator = core.schema_validator(EVENT_PAYLOAD_SCHEMA, "#/$defs/device_authorize_payload")
        validator.validate(self.payload)
        for change in (dict(device_signature="A" * 86), dict(device_signature=None),
                       dict(authorized_device_generation=2), dict(recovery_session_id="unexpected")):
            self.assertFalse(validator.is_valid(dict(self.payload, **change)))
        canonical = core.canonical_json(self.payload)
        self.assertEqual(self.fixture["founding_authorize"]["canonical_payload_json"], canonical)
        self.assertEqual(self.fixture["founding_device_descriptor"]["founding_authorize_payload_digest"],
                         "sha256:" + hashlib.sha256(canonical.encode()).hexdigest())
