"""Cross-check typed projections and independent protocol signature vectors."""
import base64
import copy
import hashlib
import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.lib.transcript import pointer, preimage, verify


ART = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def document(path):
    return json.loads((ART / path).read_text(encoding="utf-8"))


class TranscriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {r["domain"]: r["transcript_descriptor"]
                    for r in document("registry/proof-context-registry.json")["domain_separations"]
                    if r["primitive"] == "detached_signature"}
        cls.fixture = document("fixtures/crypto-signature-fixture.json")
        cls.schemas = {str(p.relative_to(ART).as_posix()): document(p) for p in (ART / "schemas").glob("*.json")}
        cls.registry = Registry().with_resources(
            (v["$id"], Resource.from_contents(v)) for v in cls.schemas.values())

    def test_package_epoch_and_consent_transcripts(self):
        from tools.generators.lib.transcript import canonical, context_preimage

        rows = {r["context"]: r for r in document("registry/proof-context-registry.json")["contexts"]
                if r["preimage_construction"] == "domain_prefixed_jcs"}
        self.assertIn("ak.registration_did_evidence_control_proof.v1", rows)
        for intent in ("accept", "preview"):
            name = f"ak.realm_invite_link.{intent}_proof.v1"
            row = rows[name]
            binding = {key: key for key in row["binding_fields"]}
            binding["audience"] = "arkret.realm_invite_link." + intent
            self.assertEqual(context_preimage(row, binding), name.encode() + bytes([10]) + canonical(binding))
            with self.assertRaises(ValueError):
                context_preimage(row, dict(binding, audience="other"))
        for domain, keys in [
            ("ak.account_erasure_recover_proof.v1",
             "purpose target_service_id account_id request_id issued_at"),
            ("ak.agent_action_request_attestation.v1",
             "home_station_id controller_account_id agent_id target_realm_id request_id request_event_id "
             "request_canonical_digest proposed_action target_descriptor request_expires_at verification_method"),
        ]:
            fields = {k: k for k in keys.split()}
            carrier = dict(fields, signature="detached")
            if "purpose" in fields:
                carrier["holder_public_key"] = "external"
            expected = domain.encode() + b"\n" + canonical(fields)
            self.assertEqual(context_preimage(rows[domain], carrier), expected)
            for key in fields:
                self.assertNotEqual(context_preimage(rows[domain], dict(carrier, **{key: "changed"})), expected)
            with self.assertRaises(ValueError):
                context_preimage(rows[domain], dict(carrier, extra=True))
        # Independent projection inputs. Carrier validation belongs to the schema suite.
        signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        proof = dict(verification_method="did:web:site.example#key", created_at="2026-01-01T00:00:00.000Z",
                     audience="did:web:service.example", domain="trust.example")
        def digest(value):
            return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()

        package = dict(applet_id="A", controller_principal_id="B", package_id="release")
        package.update(package_digest=digest(package), registration_epoch=digest("epoch"))
        for name, field, unsigned, extra in [
            ("applet_package", "proof", package, dict(applet_id="A", controller_principal_id="B")),
            ("mimi_request_consent_request", "proofs",
             dict(requester_actor_id="A", holder_account_id="B", purpose="C"),
             dict(issuer="A", holder_account_id="B", purpose="C",
                  operation_id="ak.peer.mimi.consent.command.request.v1")),
            ("mimi_update_consent_request", "signature",
             dict(actor_id="A", consent_id="B", decision="C", consent_event="D"),
             dict(issuer="A", consent_id="B", decision="C",
                  operation_id="ak.peer.mimi.consent.command.update.v1")),
        ]:
            domain = "ak." + name + "_proof.v1"
            binding = dict(context=domain, payload_digest=digest(unsigned), **proof, **extra)
            expected = (domain + "\n").encode() + canonical(binding)
            wire = dict(unsigned, **{field: [proof] if field == "proofs" else proof})
            row = rows[domain]
            self.assertEqual(context_preimage(row, wire), expected)
            signature = signer.sign(expected)
            changed = dict(wire, **({"registration_epoch": digest("other")} if field == "proof"
                                    else {"expires_at": "2027-01-01T00:00:00.000Z"}))
            for invalid in (expected[:-1] + bytes([expected[-1] ^ 1]), b"other\n" + canonical(binding),
                            context_preimage(row, changed)):
                with self.assertRaises(InvalidSignature):
                    signer.public_key().verify(signature, invalid)
            with self.assertRaises(InvalidSignature):
                Ed25519PrivateKey.from_private_bytes(bytes(32)).public_key().verify(signature, expected)
            if field == "proof":
                with self.assertRaises(ValueError):
                    context_preimage(row, dict(wire, package_id="other"))

    def test_all_registered_domains(self):
        self.assertEqual(self.rows.keys(), self.fixture["transcript_kats"].keys())
        for domain, desc in self.rows.items():
            with self.subTest(domain=domain):
                self.assertEqual(desc["domain"], domain)
                self.assertEqual(set(desc), {"domain", "carrier_schema_ref", "proof_field_path",
                    "stripped_fields", "injected_context_bindings", "preimage_encoding",
                    "allowed_algorithms", "positive_negative_vector_refs"})
                ref, = desc["positive_negative_vector_refs"]
                file, fragment = ref.split("#")
                self.assertEqual(file, "fixtures/crypto-signature-fixture.json")
                case = pointer(self.fixture, fragment)
                if "source_carrier" in case:
                    source, location = case["source_carrier"].split("#")
                    obj = pointer(document(source), location)
                else:
                    obj = case["carrier"]
                path, _, fragment = desc["carrier_schema_ref"].partition("#")
                uri = self.schemas[path]["$id"] + "#" + fragment
                Draft202012Validator({"$ref": uri}, registry=self.registry).validate(obj)
                if desc["proof_field_path"] is not None:
                    self.assertIsNotNone(pointer(obj, desc["proof_field_path"]))
                ctx = case["context"]
                msg = preimage(desc, obj, ctx)
                self.assertEqual(hashlib.sha256(msg).hexdigest(), case["input_sha256"])
                key = bytes.fromhex(case["public_key_hex"])
                signature = bytes.fromhex(case["signature_hex"])
                verify(desc, key, signature, msg)
                if desc["preimage_encoding"] == "domain_prefixed_jcs":
                    prefix = msg[:len(domain)+1]
                    for wrong in (msg[len(prefix):], prefix + msg):
                        with self.assertRaises(InvalidSignature):
                            verify(desc, key, signature, wrong)
                self.assertEqual(case["reject"], ["bit_flip", "domain_swap", "wrong_key"]
                                 + ["missing:" + k for k in ctx])
                with self.assertRaises(InvalidSignature):
                    verify(desc, key, signature, msg[:-1] + bytes([msg[-1] ^ 1]))
                other = next(d for d in self.rows if d != domain)
                with self.assertRaises(InvalidSignature):
                    verify(desc, key, signature, preimage(dict(desc, domain=other), obj, ctx))
                with self.assertRaises(InvalidSignature):
                    wrong = Ed25519PrivateKey.from_private_bytes(bytes(32)).public_key().public_bytes_raw()
                    verify(desc, wrong, signature, msg)
                for field in ctx:
                    missing = copy.deepcopy(ctx)
                    del missing[field]
                    with self.assertRaises(ValueError):
                        preimage(desc, obj, missing)

    def test_compact_disclosure_bare_ed25519_signature(self):
        domain = "ak.agent_requested_scope_disclosure_proof.v1"
        desc = self.rows[domain]
        case = self.fixture["transcript_kats"][domain]
        file, path = case["source_carrier"].split("#")
        carrier = pointer(document(file), path)
        proof, = carrier["proofs"]
        self.assertNotIn("jws", proof)
        self.assertEqual(
            proof["signature"],
            base64.urlsafe_b64encode(bytes.fromhex(case["signature_hex"])).decode().rstrip("="),
        )
        for bad in (
            [proof, proof],
            [dict(proof, audience=carrier["audience"])],
            [dict(proof, jws="eyJhbGciOiJFZDI1NTE5In0.." + proof["signature"])],
            [{"verification_method": proof["verification_method"], "created_at": proof["created_at"], "signature": "bad"}],
        ):
            with self.assertRaises(ValueError):
                preimage(desc, dict(carrier, proofs=bad), {})

    def test_independently_generated_transcripts(self):
        for row in self.fixture["domain_separation_kats"]:
            desc = self.rows[row["domain"]]
            self.assertEqual(preimage(desc, row["signed_object"], {}).hex(), row["signing_input_hex"])
        for row in document("fixtures/detached-object-signature-kat-fixture.json")["cases"]:
            desc = self.rows[row["context"]]
            self.assertEqual(preimage(desc, row["host_object"], {}).hex(), row["signature_input_hex"])
