from __future__ import annotations

import sys
import unittest


# --- Suite section: check_encrypted_envelope_schema ---
"""Closed content branch and canonical-number boundary conformance."""

import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


class EncryptedEnvelopeSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        schemas = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/schemas"
        resources = []
        for path in schemas.glob("*.json"):
            document = json.loads(path.read_text(encoding="utf-8"))
            resources.append((document["$id"], Resource.from_contents(document)))
        cls.validator = Draft202012Validator(
            {"$ref": "https://arkret.org/v1/schemas/encrypted-envelope.schema.json"},
            registry=Registry().with_resources(resources),
        )

    def envelope(self):
        return {
            "version": "1.0",
            "content_type": "application/json",
            "encryption_profile": "ak.encryption.epoch_content_aead.v1",
            "encryption_context": {
                "epoch": "0",
                "content_key_salt": "A" * 43,
                "root_ref": "sha256:" + "1" * 64,
                "key_commitment": "sha256:" + "2" * 64,
                "group_state_event_id": "ak:event:AcWdky_9bM7PKl17K1UxMcj72H3_Ny9PoMhexJ2S-sK0",
            },
            "ciphertext": "AQID",
        }

    def test_standard_context_is_the_only_closed_branch(self):
        standard = self.envelope()
        self.validator.validate(standard)
        with_routing = copy.deepcopy(standard)
        with_routing["encryption_context"]["routing_context"] = {
            "target_ref": "ak:message:AcWdky_9bM7PKl17K1UxMcj72H3_Ny9PoMhexJ2S-sK0",
            "routing_tag": "A" * 43,
        }
        self.validator.validate(with_routing)
        wrong_event_target = copy.deepcopy(with_routing)
        wrong_event_target["encryption_context"]["routing_context"]["target_ref"] = (
            "ak:event:AcWdky_9bM7PKl17K1UxMcj72H3_Ny9PoMhexJ2S-sK0"
        )
        self.assertFalse(self.validator.is_valid(wrong_event_target))
        for field, value in (("counter", 0), ("scheme", "mls_rfc9420"), ("unknown", True)):
            with self.subTest(field=field):
                invalid = copy.deepcopy(standard)
                invalid["encryption_context"][field] = value
                self.assertFalse(self.validator.is_valid(invalid))
        for missing in ("epoch", "group_state_event_id"):
            with self.subTest(missing=missing):
                invalid = copy.deepcopy(standard)
                del invalid["encryption_context"][missing]
                self.assertFalse(self.validator.is_valid(invalid))

    def test_epoch_and_extra_fields_obey_canonical_envelope(self):
        value = self.envelope()
        value["encryption_context"]["epoch"] = "18446744073709551615"
        self.validator.validate(value)
        value["encryption_context"]["epoch"] = "18446744073709551616"
        self.assertFalse(self.validator.is_valid(value))
        for context in ({"scheme": "mls_rfc9420"}, {"unknown": True}):
            value = self.envelope()
            value["encryption_context"].update(context)
            self.assertFalse(self.validator.is_valid(value))


# --- Suite section: test_detached_object_signature_registration_gate ---
"""Single-mutation coverage for the registered detached-object signature transcripts."""


import copy
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_DETACHED_OBJECT_SIGNATURE_REGISTRATION_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_DETACHED_OBJECT_SIGNATURE_REGISTRATION_GATE_ROOT))

from tools.artifact_lint import proof_context_schemas as _detached_sig_gate
from tools.artifact_lint.core import Lint

ARTIFACTS = TEST_DETACHED_OBJECT_SIGNATURE_REGISTRATION_GATE_ROOT / "spec/v1/artifacts"


class DetachedObjectSignatureRegistrationGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = json.loads((ARTIFACTS / "registry/proof-context-registry.json").read_text(encoding="utf-8"))
        self.vector = json.loads((ARTIFACTS / "registry/vector-registry.json").read_text(encoding="utf-8"))
        self.signature_schema = json.loads((ARTIFACTS / "schemas/detached-object-signature.schema.json").read_text(encoding="utf-8"))
        self.fixture = json.loads((ARTIFACTS / "fixtures/detached-object-signature-kat-fixture.json").read_text(encoding="utf-8"))

    def errors_after(self, mutate) -> list[str]:
        documents = {
            "registry": copy.deepcopy(self.registry),
            "vector": copy.deepcopy(self.vector),
            "signature_schema": copy.deepcopy(self.signature_schema),
            "fixture": copy.deepcopy(self.fixture),
        }
        mutate(documents)
        with tempfile.TemporaryDirectory() as directory:
            artifacts = Path(directory) / "artifacts"
            shutil.copytree(ARTIFACTS / "schemas", artifacts / "schemas")
            (artifacts / "registry").mkdir(parents=True)
            (artifacts / "fixtures").mkdir(parents=True)
            paths = {
                "registry": artifacts / "registry/proof-context-registry.json",
                "vector": artifacts / "registry/vector-registry.json",
                "signature_schema": artifacts / "schemas/detached-object-signature.schema.json",
                "fixture": artifacts / "fixtures/detached-object-signature-kat-fixture.json",
            }
            for name, path in paths.items():
                path.write_text(json.dumps(documents[name]), encoding="utf-8", newline="\n")
            lint = Lint()
            with (
                mock.patch.object(_detached_sig_gate, "ARTIFACTS", artifacts),
                mock.patch.object(_detached_sig_gate, "PROOF_CONTEXT_REGISTRY", paths["registry"]),
                mock.patch.object(_detached_sig_gate, "VECTOR_REGISTRY", paths["vector"]),
                mock.patch.object(_detached_sig_gate, "DETACHED_OBJECT_SIGNATURE_SCHEMA", paths["signature_schema"]),
                mock.patch.object(_detached_sig_gate, "DETACHED_OBJECT_SIGNATURE_FIXTURE", paths["fixture"]),
            ):
                _detached_sig_gate.check_detached_object_signature_registration(lint)
            return lint.errors

    def assert_red(self, mutate, phrase: str) -> None:
        errors = self.errors_after(mutate)
        self.assertTrue(any(phrase in error for error in errors), errors)

    def row(self, document: dict, context: str) -> dict:
        return next(row for row in document["registry"]["domain_separations"] if row.get("domain") == context)

    def case(self, document: dict, context: str) -> dict:
        return next(case for case in document["fixture"]["cases"] if case.get("context") == context)

    def test_shipped_contract_passes(self) -> None:
        self.assertEqual(self.errors_after(lambda _: None), [])

    def test_enum_def_host_ref_and_row_are_closed(self) -> None:
        self.assert_red(lambda d: d["signature_schema"]["properties"].update(context={"type": "string"}), "wire detached-object-signature")

    def test_seventh_or_wrong_primitive_is_rejected(self) -> None:
        self.assert_red(lambda d: self.row(d, "ak.stream_commit_signature.v1").__setitem__("primitive", "canonical_json_sha256"), "primitive")

    def test_context_family_and_schema_cannot_be_swapped(self) -> None:
        self.assert_red(lambda d: self.row(d, "ak.stream_commit_signature.v1").__setitem__("schema_ref", "schemas/realm-state-snapshot.schema.json"), "schema_ref")

    def test_handoff_must_exclude_both_signatures(self) -> None:
        self.assert_red(lambda d: self.row(d, "ak.realm_authority_handoff_old_signature.v1")["excluded_signature_members"].pop(), "excluded_signature_members")

    def test_projection_is_from_complete_closed_host(self) -> None:
        self.assert_red(lambda d: self.case(d, "ak.stream_commit_signature.v1")["host_object"].__setitem__("unknown", True), "host schema validation")

    def test_digest_suite_and_encoding_are_fixed(self) -> None:
        self.assert_red(lambda d: self.row(d, "ak.stream_commit_signature.v1").__setitem__("digest_suite", "BLAKE3"), "digest_suite")

    def test_prefix_is_recomputed_with_one_lf(self) -> None:
        self.assert_red(lambda d: self.case(d, "ak.stream_commit_signature.v1").__setitem__("prefix_bytes_hex", "00"), "prefix_bytes_hex")

    def test_all_five_envelope_members_are_signed(self) -> None:
        self.assert_red(lambda d: self.case(d, "ak.stream_commit_signature.v1")["signature_envelope_without_sig"].pop("created_at"), "envelope expected field")

    def test_signature_input_cannot_be_replaced_by_a_digest(self) -> None:
        self.assert_red(lambda d: self.case(d, "ak.stream_commit_signature.v1").__setitem__("signature_input_hex", "00" * 32), "signature_input_hex")

    def test_signature_encoding_is_exact_64_byte_unpadded_base64url(self) -> None:
        def mutate(d: dict) -> None:
            case = self.case(d, "ak.stream_commit_signature.v1")
            case["host_object"]["signature"]["signature"] += "="
            case["expected_sig"] += "="
        self.assert_red(mutate, "exactly 64 bytes")

    def test_fake_digest_and_matching_carrier_are_recomputed_from_host(self) -> None:
        def mutate(d: dict) -> None:
            case = self.case(d, "ak.stream_commit_signature.v1")
            fake = "sha256:" + "0" * 64
            case["expected_signed_digest"] = fake
            case["host_object"]["signature"]["signed_digest"] = fake
            case["signature_envelope_without_sig"]["signed_digest"] = fake
        self.assert_red(mutate, "recomputed host digest")

    def test_each_authority_family_has_its_own_wrong_key_rejection(self) -> None:
        for context in _detached_sig_gate.DETACHED_SIGNATURE_CONTEXTS:
            with self.subTest(context=context):
                self.assert_red(lambda d, context=context: self.case(d, context)["authority_basis"].__setitem__("authorized_verification_method", "did:webvh:wrong:wrong.example#key"), "authority_basis")

    def test_context_substitution_is_rejected_even_without_resigning(self) -> None:
        self.assert_red(lambda d: self.case(d, "ak.stream_commit_signature.v1")["host_object"]["signature"].__setitem__("context", "ak.realm_snapshot_signature.v1"), "wire signature carrier must omit context")

    def test_cross_family_signature_move_is_rejected(self) -> None:
        def mutate(d: dict) -> None:
            commit = self.case(d, "ak.stream_commit_signature.v1")
            snapshot = self.case(d, "ak.realm_snapshot_signature.v1")
            snapshot["host_object"]["signature"] = copy.deepcopy(commit["host_object"]["signature"])
        self.assert_red(mutate, "expected_sig differs from the host carrier")

    def test_handoff_old_and_new_share_one_digest_and_distinct_keys(self) -> None:
        self.assert_red(lambda d: self.case(d, "ak.realm_authority_handoff_new_acceptance_signature.v1").__setitem__("expected_signed_digest", "sha256:" + "f" * 64), "handoff old and new")

    def test_every_expected_byte_field_is_recomputed(self) -> None:
        for field in ("unsigned_jcs_utf8_hex", "expected_signed_digest", "prefix_bytes_hex", "signature_input_hex", "expected_sig"):
            with self.subTest(field=field):
                self.assertTrue(self.errors_after(lambda d, field=field: self.case(d, "ak.stream_commit_signature.v1").__setitem__(field, "00")))

    def test_runner_invokes_the_gate(self) -> None:
        source = (TEST_DETACHED_OBJECT_SIGNATURE_REGISTRATION_GATE_ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8")
        self.assertIn("check_detached_object_signature_registration(lint)", source)

    def test_manager_context_cannot_be_rebound_to_another_domain(self):
        def mutate(document):
            document["signature_schema"]["$defs"]["realm_actor_manager_acceptance_signature"]["$ref"] = "#/$defs/realm_actor_material_signature"
        self.assert_red(mutate, "native detached branch")


# --- Suite section: test_digest_construction_registration ---
"""Mutation tests for the canonical-JSON digest-construction registry gate."""


import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_DIGEST_CONSTRUCTION_REGISTRATION_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_DIGEST_CONSTRUCTION_REGISTRATION_ROOT))

import tools.generators.regenerate_fixture_digests as regenerate_fixture_digests
from tools.artifact_lint import proof_context_schemas as _digest_reg_gate
from tools.artifact_lint.core import Lint

REGISTRY = TEST_DIGEST_CONSTRUCTION_REGISTRATION_ROOT / "spec" / "v1" / "artifacts" / "registry" / "proof-context-registry.json"
CONTACT_KAT = TEST_DIGEST_CONSTRUCTION_REGISTRATION_ROOT / "spec" / "v1" / "artifacts" / "fixtures" / "contact-round-kat.json"
DIGEST_KAT = (
    TEST_DIGEST_CONSTRUCTION_REGISTRATION_ROOT / "spec" / "v1" / "artifacts" / "fixtures" / "canonical-json-digest-kat-fixture.json"
)


def _row(document: dict, domain: str) -> dict:
    return next(row for row in document["domain_separations"] if row.get("domain") == domain)


class DigestConstructionRegistrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.document = json.loads(REGISTRY.read_text(encoding="utf-8"))
        self.fixture = json.loads(CONTACT_KAT.read_text(encoding="utf-8"))
        self.digest_fixture = json.loads(DIGEST_KAT.read_text(encoding="utf-8"))

    def errors_after(self, mutate, fixture_mutate=None, digest_fixture_mutate=None) -> list[str]:
        document = copy.deepcopy(self.document)
        fixture = copy.deepcopy(self.fixture)
        digest_fixture = copy.deepcopy(self.digest_fixture)
        mutate(document)
        if fixture_mutate is not None:
            fixture_mutate(fixture)
        if digest_fixture_mutate is not None:
            digest_fixture_mutate(digest_fixture)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = root / "artifacts"
            registry_path = artifacts / "registry" / "proof-context-registry.json"
            fixture_path = artifacts / "fixtures" / "contact-round-kat.json"
            digest_fixture_path = artifacts / "fixtures" / "canonical-json-digest-kat-fixture.json"
            dto = artifacts / "schemas" / "service-operation-dtos.schema.json"
            dto.parent.mkdir(parents=True)
            dto.write_bytes((REGISTRY.parent.parent / "schemas" / dto.name).read_bytes())
            registry_path.parent.mkdir(parents=True)
            fixture_path.parent.mkdir(parents=True)
            registry_path.write_text(json.dumps(document), encoding="utf-8", newline="\n")
            fixture_path.write_text(json.dumps(fixture), encoding="utf-8", newline="\n")
            digest_fixture_path.write_text(
                json.dumps(digest_fixture), encoding="utf-8", newline="\n"
            )
            lint = Lint()
            with (
                mock.patch.object(_digest_reg_gate, "ARTIFACTS", artifacts),
                mock.patch.object(_digest_reg_gate, "PROOF_CONTEXT_REGISTRY", registry_path),
            ):
                _digest_reg_gate.check_digest_construction_registration(lint)
            return lint.errors

    def assert_red(
        self,
        mutate,
        phrase: str,
        fixture_mutate=None,
        digest_fixture_mutate=None,
    ) -> None:
        errors = self.errors_after(mutate, fixture_mutate, digest_fixture_mutate)
        self.assertTrue(any(phrase in error for error in errors), errors)

    def test_shipped_registry_passes(self) -> None:
        self.assertEqual(self.errors_after(lambda _: None), [])

    def test_construction_table_is_required(self) -> None:
        self.assert_red(lambda d: d.pop("digest_constructions"), "must be a non-empty array")

    def test_construction_rows_are_closed(self) -> None:
        self.assert_red(
            lambda d: d["digest_constructions"][0].__setitem__("algorithm_alias", "sha2"),
            "closed construction keys",
        )

    def test_construction_ids_are_unique(self) -> None:
        def mutate(document: dict) -> None:
            document["digest_constructions"][1]["construction"] = document[
                "digest_constructions"
            ][0]["construction"]

        self.assert_red(mutate, "duplicate digest construction")

    def test_primitive_dispatch_is_non_empty(self) -> None:
        self.assert_red(
            lambda d: d["digest_constructions"][0].__setitem__("applies_to_primitives", []),
            "non-empty unique string array",
        )

    def test_domain_is_not_a_transcript_member(self) -> None:
        self.assert_red(
            lambda d: d["digest_constructions"][0].__setitem__(
                "domain_is_a_transcript_member", True
            ),
            "domain_is_a_transcript_member must be false",
        )

    def test_defining_literal_must_occur_in_the_normative_source(self) -> None:
        self.assert_red(
            lambda d: d["digest_constructions"][0].__setitem__(
                "defining_literal", "SHA512(unregistered bytes)"
            ),
            "defining_literal does not occur",
        )

    def test_canonical_digest_rows_are_closed(self) -> None:
        self.assert_red(
            lambda d: _row(d, "ak.contact.round.v1").__setitem__(
                "prefix_hex", _row(d, "ak.contact.round.v1")["prefix_bytes_hex"]
            ),
            "open or incomplete shape",
        )

    def test_every_row_selects_a_registered_construction(self) -> None:
        self.assert_red(
            lambda d: _row(d, "ak.contact.round.v1").__setitem__(
                "digest_construction", "missing"
            ),
            "digest_construction is not registered",
        )

    def test_selected_construction_must_apply_to_the_primitive(self) -> None:
        self.assert_red(
            lambda d: d["digest_constructions"][0].__setitem__(
                "applies_to_primitives", ["detached_signature"]
            ),
            "does not apply to canonical_json_sha256",
        )

    def test_prefix_bytes_are_recomputed_from_domain(self) -> None:
        self.assert_red(
            lambda d: _row(d, "ak.contact.round.v1").__setitem__(
                "domain", "ak.contact.round.v2"
            ),
            "recomputed from domain",
        )

    def test_transcript_definition_must_define_its_domain(self) -> None:
        self.assert_red(
            lambda d: _row(d, "ak.contact.round.v1").__setitem__(
                "transcript_defined_in",
                "zh/models/actor.md#331-accountable_principal_ids-的可验证性normative",
            ),
            "does not contain its domain literal",
        )

    def test_missing_kat_requires_a_reason_and_owner(self) -> None:
        def mutate(document: dict) -> None:
            _row(document, "ak.contact.round.v1")["known_answer_ref"] = None

        self.assert_red(
            mutate,
            "requires kat_absence_reason",
        )

    def test_known_answer_digest_is_recomputed(self) -> None:
        def mutate_fixture(document: dict) -> None:
            document["cases"][1]["expected_digest"] = "sha256:" + "0" * 64

        self.assert_red(
            lambda _: None,
            "digest does not match its registered construction",
            digest_fixture_mutate=mutate_fixture,
        )

    def test_fixture_regenerator_does_not_rewrite_transcript_pairs(self) -> None:
        """A transcript rename must not silently lose the domain prefix."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "probe.json"
            original = {
                "transcript": {"a": 1},
                "expected_digest": "sha256:" + "f" * 64,
                "domain_separator_utf8": "ak.probe.v1\n",
            }
            path.write_text(json.dumps(original), encoding="utf-8", newline="\n")
            self.assertEqual(regenerate_fixture_digests.update_file(path), 0)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), original)

    def test_byte_kat_domain_matches_registry_row(self) -> None:
        self.assert_red(
            lambda _: None,
            "KAT domain must equal row domain",
            digest_fixture_mutate=lambda d: d["cases"][0].__setitem__("domain", "ak.wrong.v1"),
        )

    def test_byte_kat_prefix_includes_exact_lf(self) -> None:
        self.assert_red(
            lambda _: None,
            "KAT prefix must equal UTF8(domain + LF)",
            digest_fixture_mutate=lambda d: d["cases"][0].__setitem__(
                "prefix_bytes_hex", d["cases"][0]["prefix_bytes_hex"][:-2]
            ),
        )

    def test_byte_kat_transcript_members_match_registry(self) -> None:
        def mutate_fixture(document: dict) -> None:
            transcript = document["cases"][0]["transcript"]
            transcript["scope"] = transcript.pop("scopes")

        self.assert_red(
            lambda _: None,
            "transcript does not cover binding_fields exactly",
            digest_fixture_mutate=mutate_fixture,
        )

    def test_byte_kat_output_is_lowercase_sha256_hex(self) -> None:
        self.assert_red(
            lambda _: None,
            "digest must use sha256:lowercase_hex",
            digest_fixture_mutate=lambda d: d["cases"][0].__setitem__(
                "expected_digest", d["cases"][0]["expected_digest"].upper()
            ),
        )

    def test_byte_kat_canonical_transcript_is_recomputed(self) -> None:
        self.assert_red(
            lambda _: None,
            "canonical_transcript_utf8 is not RFC8785_JCS",
            digest_fixture_mutate=lambda d: d["cases"][0].__setitem__(
                "canonical_transcript_utf8", "{}"
            ),
        )

    def test_byte_kat_digest_input_is_recomputed(self) -> None:
        self.assert_red(
            lambda _: None,
            "digest_input_hex must include the exact domain LF prefix",
            digest_fixture_mutate=lambda d: d["cases"][0].__setitem__(
                "digest_input_hex", d["cases"][0]["digest_input_hex"][2:]
            ),
        )

    def test_accountability_scopes_are_normalized(self) -> None:
        def mutate_fixture(document: dict) -> None:
            document["cases"][0]["transcript"]["scopes"].reverse()

        self.assert_red(
            lambda _: None,
            "UTF-8 bytewise sorted unique array",
            digest_fixture_mutate=mutate_fixture,
        )

    def test_known_answer_reference_must_resolve_one_exact_pair(self) -> None:
        self.assert_red(
            lambda d: _row(d, "ak.contact.round.v1").__setitem__(
                "known_answer_ref", "fixtures/contact-round-kat.json"
            ),
            "resolves no registered KAT pair",
        )


# --- Suite section: test_domain_signature_kats ---
"""Verify LF vectors, original projections and rejection of old NUL bytes."""
import base64
import copy
import json
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.lib.domain_signature_kats import ROOT, b64, build, canonical, unsigned


class DomainSignatureKatTest(unittest.TestCase):
    def test_registered_domains_bind_the_exact_lf_projection(self):
        artifacts = ROOT / 'spec/v1/artifacts'
        fixture = json.loads((artifacts / 'fixtures/crypto-signature-fixture.json').read_text(encoding='utf-8'))
        rows = fixture['domain_separation_kats']
        self.assertEqual(build(), rows)
        self.assertEqual(5, len(rows))
        documents = [json.loads(path.read_text(encoding='utf-8')) for path in (artifacts / 'schemas').glob('*.json')]
        registry = Registry().with_resources((doc['$id'], Resource.from_contents(doc)) for doc in documents)
        contexts = json.loads((artifacts / 'registry/proof-context-registry.json').read_text(encoding='utf-8'))
        domains = {row['domain']: row for row in contexts['domain_separations']}
        for row in rows:
            with self.subTest(domain=row['domain']):
                schema, _, fragment = row['schema_ref'].partition('#')
                validator = Draft202012Validator({'$ref': 'https://arkret.org/v1/schemas/' + schema.rsplit('/', 1)[-1] + '#' + fragment}, registry=registry)
                self.assertEqual([], list(validator.iter_errors(row['signed_object'])))
                host = unsigned(row['signed_object'], row['nested_join_proof'])
                self.assertEqual(canonical(host).hex(), row['unsigned_canonical_hex'])
                self.assertEqual(domains[row['domain']]['prefix_bytes_hex'], row['prefix_hex'])
                proof = (row['signed_object']['join_context'] if row['nested_join_proof'] else row['signed_object'])['proof']
                self.assertNotIn('jws', proof)
                encoded = proof['signature']
                signature = base64.urlsafe_b64decode(encoded + '==')
                key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(row['public_key_hex']))
                payload = row['domain'].encode('ascii') + b'\n' + canonical(host)
                self.assertEqual(payload.hex(), row['signing_input_hex'])
                key.verify(signature, payload)
                changed = copy.deepcopy(host)
                changed['unbound_extra'] = True
                for wrong in (row['domain'].encode() + b'\0' + canonical(host),
                              b'wrong\n' + canonical(host),
                              row['domain'].encode() + b'\n' + canonical(changed),
                              (b64(b'{"alg":"Ed25519"}') + '.' + b64(payload)).encode()):
                    with self.assertRaises(InvalidSignature):
                        key.verify(signature, wrong)


# --- Suite section: test_encrypted_envelope_encoding_contract ---
import base64
import copy
import hashlib
import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry, canonical_json


def compute_envelope_digest(envelope: dict) -> str:
    metadata = {k: v for k, v in envelope.items() if k != "ciphertext"}
    padded = envelope["ciphertext"] + "=" * (-len(envelope["ciphertext"]) % 4)
    raw_ct = base64.urlsafe_b64decode(padded)
    return "sha256:" + hashlib.sha256(canonical_json(metadata).encode("utf-8") + raw_ct).hexdigest()


def build_content_aad(full_event: dict, envelope: dict, historical_c_item: dict) -> bytes:
    outer_event = {
        k: v
        for k, v in full_event.items()
        if k not in {"event_id", "payload", "producer_proof"}
    }
    envelope_m = {k: v for k, v in envelope.items() if k != "ciphertext"}
    return canonical_json(
        {
            "outer_event": outer_event,
            "envelope": envelope_m,
            "content_context": historical_c_item,
        }
    ).encode("utf-8")


class EncryptedEnvelopeEncodingContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.envelope_schema = json.loads(
            (ARTIFACTS / "schemas" / "encrypted-envelope.schema.json").read_text(encoding="utf-8")
        )
        cls.validator = Draft202012Validator(cls.envelope_schema, registry=cls.registry)
        cls.fixture = json.loads(
            (ARTIFACTS / "fixtures" / "encoding-fixture.json").read_text(encoding="utf-8")
        )
        cls.vector = next(
            v
            for v in cls.fixture["vectors"]
            if v["vector"] == "ak.vector.encoding.encrypted_envelope_digest.v1"
        )

    def valid_envelope(self) -> dict:
        return {
            **copy.deepcopy(self.vector["payload_metadata"]),
            "ciphertext": self.vector["ciphertext_base64url"],
        }

    def test_five_field_envelope_and_five_field_context_digest_kat(self) -> None:
        envelope = self.valid_envelope()
        self.assertTrue(self.validator.is_valid(envelope))
        self.assertEqual(
            compute_envelope_digest(envelope),
            self.vector["expected_digest"],
        )

        # Missing encryption_profile, extra 6th member, missing root, or inner duplicate scheme all fail.
        missing_scheme = copy.deepcopy(envelope)
        del missing_scheme["encryption_profile"]
        self.assertFalse(self.validator.is_valid(missing_scheme))

        sixth_member = {**copy.deepcopy(envelope), "reconstructed_header": {}}
        self.assertFalse(self.validator.is_valid(sixth_member))

        missing_root = copy.deepcopy(envelope)
        del missing_root["encryption_context"]["root_ref"]
        self.assertFalse(self.validator.is_valid(missing_root))

        inner_dup_scheme = copy.deepcopy(envelope)
        inner_dup_scheme["encryption_context"]["encryption_profile"] = (
            "ak.encryption.epoch_content_aead.v1"
        )
        self.assertFalse(self.validator.is_valid(inner_dup_scheme))

    def test_aad_jcs_member_permutation_invariance_and_historical_replay_isolation(self) -> None:
        envelope = self.valid_envelope()
        event_a = {
            "event_id": "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO",
            "kind": "ak.message.create",
            "realm_id": "ak:realm:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
            "scope_ref": {
                "kind": "realm",
                "realm_id": "ak:realm:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
            },
            "actor_id": {
                "kind": "account",
                "account_id": {
                    "principal_id": "ak:did_core:webvh:z6mkholder:station.example",
                    "station_id": "ak:did_core:webvh:z6mkstation:station.example",
                },
            },
            "created_at": "2026-09-20T00:00:00.000Z",
            "payload": {"encrypted": envelope},
            "producer_proof": {"signature": "stub"},
        }
        historical_c_item = {
            "purpose": "event_body",
            "aead": "aes128_gcm",
            "root_ref": envelope["encryption_context"]["root_ref"],
            "content_key_salt": envelope["encryption_context"]["content_key_salt"],
            "producer_endpoint": "ak:device:019a0000-0000-7000-8000-000000000002",
        }
        aad_original = build_content_aad(event_a, envelope, historical_c_item)

        # Permuting JSON object key insertion order must yield byte-identical AAD under RFC 8785 JCS.
        permuted_event = dict(reversed(list(event_a.items())))
        permuted_env = dict(reversed(list(envelope.items())))
        permuted_env["encryption_context"] = dict(
            reversed(list(envelope["encryption_context"].items()))
        )
        permuted_c_item = dict(reversed(list(historical_c_item.items())))
        self.assertEqual(
            build_content_aad(permuted_event, permuted_env, permuted_c_item),
            aad_original,
        )

        # Historical replay after later group key rotation keeps original historical C_item;
        # substituting today's rotated epoch/root or wrong outer Event produces a distinct AAD (tamper / mismatch).
        rotated_today_c_item = {
            **historical_c_item,
            "root_ref": "sha256:9999999999999999999999999999999999999999999999999999999999999999",
        }
        self.assertNotEqual(
            build_content_aad(event_a, envelope, rotated_today_c_item),
            aad_original,
        )
        wrong_outer_event = {**event_a, "kind": "ak.message.revise"}
        self.assertNotEqual(
            build_content_aad(wrong_outer_event, envelope, historical_c_item),
            aad_original,
        )

        # Corrupted ciphertext bytes produce a digest mismatch before AEAD open.
        corrupted = {
            **copy.deepcopy(envelope),
            "ciphertext": base64.urlsafe_b64encode(b"tampered-ciphertext").rstrip(b"=").decode("ascii"),
        }
        self.assertNotEqual(compute_envelope_digest(corrupted), self.vector["expected_digest"])


# --- Suite section: test_encryption_surfaces ---
"""Validate HPKE transcript separation using the published envelope bytes."""

import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidTag

from tools.generators.lib.content_history import hpke_open, hpke_seal, jcs, unb64

TEST_ENCRYPTION_SURFACES_ROOT = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def read(name):
    return json.loads((TEST_ENCRYPTION_SURFACES_ROOT / name).read_text(encoding="utf8"))


def backup_kind(envelope):
    if (envelope["actor_id"]["kind"] == "account" and "device_id" in envelope["signature_proof"]
            and any(item["item_kind"] == "content_epoch_root" for item in envelope["contents"])):
        return "content_epoch_root_deposit"
    return "secret_storage"


def backup_aad(envelope):
    value = {"schema": "ak.schema.key_backup.v1", "backup_kind": backup_kind(envelope), **{name: envelope[name] for name in ("actor_id", "backup_version", "created_at")}}
    value.update(device_id=envelope.get("device_id"),
        item_kinds=sorted({item["item_kind"] for item in envelope["contents"]}, key=lambda x: x.encode()),
        recipient_kind=envelope["encryption"]["recipient_kind"])
    if "recipient_key_ref" in envelope["encryption"]:
        value["recipient_key_ref"] = envelope["encryption"]["recipient_key_ref"]
    return jcs(value)


def backup_info(envelope):
    return jcs(dict(backup_kind=backup_kind(envelope), **{name: envelope[name] for name in ("backup_id", "series_id", "series_sequence", "actor_id", "backup_version", "created_at")}))


class EncryptionSurfaces(unittest.TestCase):
    def test_split_transcripts(self):
        personal = read("fixtures/content-history-fixture.json")
        policies = read("registry/hpke-suite-registry.json")["surface_profiles"]
        fixture = read("fixtures/hpke-suite-fixture.json")["surface_cases"]
        expected = {r["surface_id"] for r in policies if not r["info_equals_aad"]}
        self.assertEqual(expected, set(fixture["split_inputs_required"]))
        transcripts = {}
        for name, packet, private in (
            ("key_backup_recovery_public_key", personal["root_backup"]["envelope"],
             personal["hpke_grant"]["recipient_private_hex"]),
        ):
            ciphertext = unb64(packet["encryption"]["aead"]["enc"]) + unb64(packet["ciphertext"])
            transcripts[name] = private, ciphertext, backup_info(packet), backup_aad(packet)
        self.assertEqual(set(transcripts), expected)
        for name, (private, ciphertext, info, aad) in transcripts.items():
            with self.subTest(surface=name):
                secret = bytes.fromhex(private)
                self.assertNotEqual(info, aad)
                self.assertTrue(hpke_open(secret, ciphertext, info, aad))
                for duplicate in (info, aad):
                    with self.assertRaises(InvalidTag):
                        hpke_open(secret, ciphertext, duplicate, duplicate)
                wrong = hpke_seal(bytes(range(32)), public_key(secret), info, b"test", info)
                with self.assertRaises(InvalidTag):
                    hpke_open(secret, wrong, info, aad)

    def test_file_transfer_envelope(self):
        fixture = read("fixtures/hpke-suite-fixture.json")
        case = fixture["surface_cases"]["file_transfer_key_envelope"]
        keys = fixture["vectors"][0]
        header = jcs(case["header"])
        sealed = bytes.fromhex(case["sealed_hex"])
        sk = bytes.fromhex(keys["skRm_hex"])
        self.assertEqual(hpke_open(sk, sealed, header, header), bytes(range(32)))
        with self.assertRaises(InvalidTag):
            hpke_open(sk, sealed, header, jcs(dict(case["header"], sent_at="unexpected")))


def public_key(private):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return X25519PrivateKey.from_private_bytes(private).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


# --- Suite section: test_event_preimage_validity_gate ---
"""Mutation tests for the Event-preimage validity gate.

Hashing bytes and comparing the result is only half a known-answer vector. The
other half — that the hashed bytes are an Event any implementation could have
produced — went unchecked, and every preimage in the content-bound Event-ID
family drifted through the hole at once. Each mutation below is a state the
fixture must reject, or the shape that let the two-step class C
exemption claim a match it did not have.
"""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_EVENT_PREIMAGE_VALIDITY_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_EVENT_PREIMAGE_VALIDITY_GATE_ROOT))

from tools.artifact_lint import fixtures as lint_artifacts

FIXTURES = TEST_EVENT_PREIMAGE_VALIDITY_GATE_ROOT / "spec" / "v1" / "artifacts" / "fixtures"
CONTENT_BOUND = "content-bound-event-id-fixture.json"


def canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


class EventPreimageValidityGateTest(unittest.TestCase):
    def _lint_mutated_fixture(self, mutate, check) -> list[str]:
        target = (FIXTURES / CONTENT_BOUND).resolve()
        original_load_json = lint_artifacts.load_json
        mutated = copy.deepcopy(original_load_json(lint_artifacts.Lint(), target))
        mutate(mutated)

        def load_json_with_mutation(lint, path):
            if path.resolve() == target:
                return mutated
            return original_load_json(lint, path)

        lint_artifacts.load_json = load_json_with_mutation
        try:
            lint = lint_artifacts.Lint()
            check(lint)
            return lint.errors
        finally:
            lint_artifacts.load_json = original_load_json

    @staticmethod
    def _case(fixture, name):
        for case in fixture["cases"]:
            if case.get("name") == name:
                return case
        raise AssertionError(f"missing case {name}")

    @classmethod
    def _patch_preimage(cls, fixture, name, patch):
        case = cls._case(fixture, name)
        envelope = json.loads(case["digest_preimage_canonical_bytes_utf8"])
        patch(envelope)
        case["digest_preimage_canonical_bytes_utf8"] = canonical_json(envelope)

    def _validity_errors(self, mutate) -> list[str]:
        return self._lint_mutated_fixture(
            mutate, lint_artifacts.check_stated_event_preimage_is_a_valid_event
        )

    def _fixture_errors(self, mutate) -> list[str]:
        return self._lint_mutated_fixture(
            mutate, lint_artifacts.check_content_bound_event_id_fixture
        )

    def test_unmutated_fixtures_pass(self) -> None:
        lint = lint_artifacts.Lint()
        lint_artifacts.check_stated_event_preimage_is_a_valid_event(lint)
        self.assertEqual(lint.errors, [])
        lint = lint_artifacts.Lint()
        lint_artifacts.check_content_bound_event_id_fixture(lint)
        self.assertEqual(lint.errors, [])

    def test_bare_principal_id_as_actor_id_fails(self) -> None:
        # Every preimage in this family carried `"actor_id": "ak:did_core:..."`
        # where the envelope requires the composite actor_id.
        def mutate(fixture):
            self._patch_preimage(
                fixture,
                "strand_object_id_is_retyped_event_id",
                lambda envelope: envelope.__setitem__(
                    "actor_id", "ak:did_core:webvh:z6mkfixture"
                ),
            )

        errors = self._validity_errors(mutate)
        self.assertTrue(
            any("$.actor_id" in error and "envelope rejects" in error for error in errors),
            errors,
        )

    def test_empty_refs_array_fails(self) -> None:
        # `"semantic_refs": []` violates the envelope minItems. The absent-vs-empty
        # distinction is exactly what encoding.md 6.0.2(a)(2) forbids collapsing.
        def mutate(fixture):
            self._patch_preimage(
                fixture,
                "strand_object_id_is_retyped_event_id",
                lambda envelope: envelope.__setitem__("semantic_refs", []),
            )

        errors = self._validity_errors(mutate)
        self.assertTrue(
            any("$.semantic_refs" in error for error in errors),
            errors,
        )

    def test_realm_genesis_carrying_schema_refs_fails(self) -> None:
        # A closed realm-genesis object carrying a
        # `schema_refs` member the schema has no room for, holding a profile id.
        def mutate(fixture):
            self._patch_preimage(
                fixture,
                "agent_provision_forward_declaration_is_constructible",
                lambda envelope: envelope["payload"]["object"].__setitem__(
                    "schema_refs", ["ak.profile.principal_control_realm.v1"]
                ),
            )

        errors = self._validity_errors(mutate)
        self.assertTrue(
            any("schema_refs" in error for error in errors),
            errors,
        )

    def test_materialized_object_in_place_of_a_genesis_fails(self) -> None:
        # The collaboration vector hashed an `ak.schema.realm.v1` object, which
        # the create payload can never carry.
        def mutate(fixture):
            self._patch_preimage(
                fixture,
                "realm_genesis_id_is_derived_and_self_certifying",
                lambda envelope: envelope["payload"].__setitem__(
                    "object",
                    {
                        "schema": "ak.schema.realm.v1",
                        "title": "Vector Realm",
                        "trust_domain": "ak:trust_domain:did.webvh.alice.example",
                    },
                ),
            )

        errors = self._validity_errors(mutate)
        self.assertTrue(
            any("ak.realm.create" in error or "envelope rejects" in error for error in errors),
            errors,
        )

    def test_payload_id_in_did_form_fails(self) -> None:
        # `agent_id` is a did_core_id; the provision preimage carried the DID.
        def mutate(fixture):
            self._patch_preimage(
                fixture,
                "agent_provision_declares_the_frozen_genesis_realm_id",
                lambda envelope: envelope["payload"].__setitem__(
                    "agent_id", "did:webvh:z6mkagent:agent.example"
                ),
            )

        errors = self._validity_errors(mutate)
        self.assertTrue(
            any("agent_id" in error for error in errors),
            errors,
        )

    def test_preimage_for_an_unregistered_kind_fails(self) -> None:
        def mutate(fixture):
            self._patch_preimage(
                fixture,
                "strand_object_id_is_retyped_event_id",
                lambda envelope: envelope.__setitem__("kind", "ak.not.a.registered.kind"),
            )

        errors = self._validity_errors(mutate)
        self.assertTrue(
            any("no payload_schema_ref" in error for error in errors),
            errors,
        )

    def test_declaration_naming_a_different_realm_fails(self) -> None:
        # 914279c0 recomputed step 1 and left step 2 declaring the previous
        # realm id; both halves stayed internally consistent, so every digest
        # check kept passing while the pair proved nothing.
        def mutate(fixture):
            case = self._case(
                fixture, "agent_provision_declares_the_frozen_genesis_realm_id"
            )
            case["declared_principal_control_realm_id"] = "ak:realm:" + "A" * 44

        errors = self._fixture_errors(mutate)
        self.assertTrue(
            any("but step 1 derives" in error for error in errors),
            errors,
        )

    def test_hashed_declaration_diverging_from_the_declared_one_fails(self) -> None:
        def mutate(fixture):
            self._patch_preimage(
                fixture,
                "agent_provision_declares_the_frozen_genesis_realm_id",
                lambda envelope: envelope["payload"].__setitem__(
                    "principal_control_realm_id", "ak:realm:" + "B" * 44
                ),
            )

        errors = self._fixture_errors(mutate)
        self.assertTrue(
            any("declared value and the hashed value" in error for error in errors),
            errors,
        )

    def test_dropping_the_cross_step_assertion_fails(self) -> None:
        def mutate(fixture):
            case = self._case(
                fixture, "agent_provision_declares_the_frozen_genesis_realm_id"
            )
            case["expected"].pop("declaration_equals_step_1_derived_realm_id")

        errors = self._fixture_errors(mutate)
        self.assertTrue(
            any("the exemption has no vector" in error for error in errors),
            errors,
        )


# --- Suite section: test_identity_example_inventory ---
import unittest
from unittest import mock

from tools.artifact_lint import fixtures as gate
from tools.artifact_lint.core import Lint

RESERVED = "did:webvh:z6mkfixture:alice.example"
DEPLOYMENT = "did:webvh:z6Mkreal:deploy.example"
DERIVED = "did:webvh:QmDerived:derive.example"
SOURCES = {
    RESERVED: ["spec/v1/zh/a.md"],
    DEPLOYMENT: ["spec/v1/zh/b.md"],
    DERIVED: ["spec/v1/artifacts/fixtures/derived.json"],
}
RULES = [
    {
        "kind": "did",
        "match": {"method": "webvh", "scid_segment_prefixes": ["z6mkfixture"]},
    }
]


def registry() -> dict:
    return {
        "identity_examples": [
            {"value": RESERVED, "role": "test_material", "sources": SOURCES[RESERVED]},
            {
                "value": DEPLOYMENT,
                "role": "deployment_like_example",
                "sources": SOURCES[DEPLOYMENT],
            },
            {
                "value": DERIVED,
                "role": "derived_positive",
                "sources": SOURCES[DERIVED],
                "derivation_ref": "fixture.json#/value",
            },
        ]
    }


class IdentityExampleInventoryMutationTest(unittest.TestCase):
    def check_document(self, document: dict) -> list[str]:
        lint = Lint()
        with (
            mock.patch.object(gate, "_identity_example_sources", return_value=SOURCES),
            mock.patch.object(gate, "load_json", return_value={"value": DERIVED}),
        ):
            gate._check_identity_example_inventory(lint, document, RULES)
        return lint.errors

    def test_baseline_passes(self) -> None:
        self.assertEqual(self.check_document(registry()), [])

    def test_missing_live_value_fails(self) -> None:
        body = registry()
        body["identity_examples"].pop()
        self.assertTrue(any("misses live values" in e for e in self.check_document(body)))

    def test_unknown_role_fails(self) -> None:
        body = registry()
        body["identity_examples"][1]["role"] = "example"
        self.assertTrue(any("role must be one of" in e for e in self.check_document(body)))

    def test_unreserved_test_material_fails(self) -> None:
        body = registry()
        body["identity_examples"][1]["role"] = "test_material"
        self.assertTrue(any("matches no reserved" in e for e in self.check_document(body)))

    def test_reserved_deployment_example_fails(self) -> None:
        body = registry()
        body["identity_examples"][0]["role"] = "deployment_like_example"
        self.assertTrue(any("MUST NOT enter the reserved" in e for e in self.check_document(body)))

    def test_source_set_drift_fails(self) -> None:
        body = registry()
        body["identity_examples"][1]["sources"] = ["spec/v1/zh/elsewhere.md"]
        self.assertTrue(any("live occurrence set" in e for e in self.check_document(body)))

    def test_derived_positive_requires_pointer(self) -> None:
        body = registry()
        del body["identity_examples"][2]["derivation_ref"]
        self.assertTrue(any("key set must be exactly" in e for e in self.check_document(body)))

    def test_derived_pointer_must_resolve_to_value(self) -> None:
        body = registry()
        with mock.patch.object(gate, "_identity_example_sources", return_value=SOURCES), mock.patch.object(
            gate, "load_json", return_value={"value": "did:webvh:QmOther:derive.example"}
        ):
            lint = Lint()
            gate._check_identity_example_inventory(lint, body, RULES)
        self.assertTrue(any("does not resolve to its value" in e for e in lint.errors))

    def test_live_inventory_covers_all_roles_and_runner_is_wired(self) -> None:
        lint = Lint()
        document = gate.load_json(lint, gate._registry_path())
        self.assertIsInstance(document, dict)
        gate._check_identity_example_inventory(
            lint,
            document,
            document["reserved_identifiers"],
        )
        self.assertEqual(lint.errors, [])
        roles = {row["role"] for row in document["identity_examples"]}
        self.assertEqual(roles, gate._IDENTITY_ROLES)
        self.assertGreater(
            sum(row["role"] == "derived_positive" for row in document["identity_examples"]),
            0,
        )
        runner_source = (gate.ROOT / "tools" / "artifact_lint" / "runner.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("check_test_material_registry(lint)", runner_source)


# --- Suite section: test_native_encoding ---
"""Interoperability gates for the native proof and content key contracts."""

import json
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec

from tools.artifact_lint.core import ARTIFACTS, canonical_json, parse_json_text
from tools.generators.lib.call_recording_codec import key_commitment
from tools.generators.lib.content_history import b64, unb64
from tools.generators.lib.native_proof import Ed25519PublicKey


def fixture(name):
    return json.loads((ARTIFACTS / "fixtures" / (name + "-fixture.json")).read_bytes())


class NativeEncodingTest(unittest.TestCase):
    def test_unicode(self):
        rows = fixture("encoding")["unicode_cases"]
        self.assertEqual(len(rows), 4)
        for row in rows:
            with self.subTest(row["case_id"]):
                raw = bytes.fromhex(row["input_hex"]).decode()
                if row["expected"] == "reject":
                    with self.assertRaises(ValueError):
                        parse_json_text(raw)
                else:
                    self.assertEqual(canonical_json(parse_json_text(raw)), row["expected"])

    def test_native_ed25519(self):
        row = fixture("crypto-signature")["vectors"][0]
        key = Ed25519PublicKey.from_public_bytes(unb64(row["did_document_fragment"]["publicKeyJwk"]["x"]))
        self.assertNotIn("jws", row["proof"])
        payload = b"ak.event_proof.v1\n" + canonical_json(row["binding_object"]).encode()
        sig = unb64(row["proof"]["signature"])
        key.verify(sig, payload)
        for public in (bytes(32), bytes([1]) + bytes(31), bytes([255]) * 32):
            with self.assertRaises(InvalidSignature):
                Ed25519PublicKey.from_public_bytes(public)
        with self.assertRaises(InvalidSignature):
            key.verify(sig, b"other-domain\n" + payload)
        for raw in (sig[:-1], bytes(32) + sig[32:], sig[:32] + bytes([255]) * 32):
            with self.assertRaises(InvalidSignature):
                key.verify(raw, payload)

        with self.assertRaises(InvalidSignature):
            key.verify(sig, canonical_json(row["binding_object"]).encode())

    def test_device_bound_key(self):
        kat = fixture("file-transfer-stream-aead")["kat"]
        record = json.loads(kat["record_json"])
        context = {k: record[k] for k in ("transfer_handle", "blob_ref")}
        key = unb64(kat["content_key_b64u"])
        expected = kat["device_bound_commitment"]
        self.assertEqual(key_commitment("file_transfer", context, key), expected)
        for purpose in ("call.recording", "call.transcript"):
            self.assertNotEqual(key_commitment(purpose, context, key), expected)
        for k in context:
            self.assertNotEqual(key_commitment("file_transfer", dict(context, **{k: "changed"}), key), expected)
        self.assertNotEqual(key_commitment("file_transfer", context, bytes(32)), expected)

    def test_offline_error_order(self):
        from tools.generators.lib.native_proof import offline_result

        row = fixture("crypto-signature")["vectors"][0]
        payload = b"ak.event_proof.v1\n" + canonical_json(row["binding_object"]).encode()
        proof = {"signature": row["proof"]["signature"]}
        raw = unb64(row["did_document_fragment"]["publicKeyJwk"]["x"])
        for key in (raw, Ed25519PublicKey.from_public_bytes(raw), bytes(32)):
            def result(carrier, algorithm, purposes):
                return offline_result(carrier, payload, algorithm, key,
                                      required_purpose="event", authorized_purposes=purposes)

            self.assertEqual(result({}, "unknown", set()), "schema_violation")
            self.assertEqual(result(proof, "unknown", set()), "unsupported_signature_algorithm")
            self.assertEqual(result(proof, "ES256", set()), "unsupported_signature_algorithm")
            self.assertEqual(result(proof, "Ed25519", set()), "key_purpose_mismatch")
            expected = "signature_verification_failed" if key == bytes(32) else None
            self.assertEqual(result(proof, "Ed25519", {"event"}), expected)


# --- Suite section: test_native_signature_carrier_gate ---
import sys
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TEST_NATIVE_SIGNATURE_CARRIER_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_NATIVE_SIGNATURE_CARRIER_GATE_ROOT))

from tools.artifact_lint import safety
from tools.artifact_lint.core import ARTIFACTS, Lint


class NativeSignatureCarrierGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.artifacts = Path(self.temporary.name) / "artifacts"
        for relative in (
            "registry/signature-alg-registry.json",
            "schemas/applet-package.schema.json",
            "schemas/event-envelope.schema.json",
            "schemas/websocket-dpop-proof.schema.json",
        ):
            target = self.artifacts / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ARTIFACTS / relative, target)
        fixture_path = self.artifacts / "fixtures/example.json"
        fixture_path.parent.mkdir(parents=True, exist_ok=True)
        fixture_path.write_text(
            json.dumps({"proof": {"signature": "A" * 86}}, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_gate(self) -> list[str]:
        lint = Lint()
        with patch.object(safety, "ARTIFACTS", self.artifacts):
            safety.check_alg_registry(lint)
        return lint.errors

    def mutate_fixture_jws(self, value: str) -> None:
        path = self.artifacts / "fixtures/example.json"
        path.write_text(
            json.dumps({"proof": {"jws": value}}, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    def test_native_signature(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_jws_is_never_native(self) -> None:
        for value in ("e30.." + "A" * 86, "invalid", ""):
            with self.subTest(value=value):
                self.mutate_fixture_jws(value)
                self.assertIn("unexpected native proof carrier", str(self.run_gate()))

    def test_schema_rejects_jws(self) -> None:
        path = self.artifacts / "schemas/event-envelope.schema.json"
        data = json.loads(path.read_bytes())
        data["$defs"]["proof"]["properties"]["jws"] = {"type": "string"}
        path.write_text(json.dumps(data), encoding="utf-8")
        self.assertIn("unexpected native proof carrier", str(self.run_gate()))


# --- Suite section: test_persistent_content_encryption_contract ---
import copy
import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry


class PersistentContentEncryptionContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.envelope_schema = json.loads(
            (ARTIFACTS / "schemas" / "encrypted-envelope.schema.json").read_text(encoding="utf-8")
        )
        cls.content_enc_schema = json.loads(
            (ARTIFACTS / "schemas" / "content-encryption.schema.json").read_text(encoding="utf-8")
        )
        cls.space_schema = json.loads(
            (ARTIFACTS / "schemas" / "space.schema.json").read_text(encoding="utf-8")
        )
        cls.envelope_validator = Draft202012Validator(cls.envelope_schema, registry=cls.registry)
        cls.content_ctx_validator = Draft202012Validator(
            {"$ref": cls.content_enc_schema["$id"] + "#/$defs/content_context"},
            registry=cls.registry,
        )
        cls.space_meta_validator = Draft202012Validator(
            {"$ref": cls.space_schema["$id"] + "#/$defs/space_metadata"},
            registry=cls.registry,
        )

    def sample_envelope(self, content_type: str = "application/json", salt_char: str = "A") -> dict:
        return {
            "version": "1.0",
            "content_type": content_type,
            "encryption_profile": "ak.encryption.epoch_content_aead.v1",
            "encryption_context": {
                "epoch": "1",
                "group_state_event_id": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix",
                "content_key_salt": salt_char * 43,
                "root_ref": "sha256:" + "1" * 64,
                "key_commitment": "sha256:" + "2" * 64,
            },
            "ciphertext": "Y2lwaGVydGV4dC1leGFtcGxlLTAwMQ",
        }

    def test_persistent_content_and_space_metadata_require_epoch_content_aead_and_event_body_purpose(self) -> None:
        # Valid persistent envelope for ordinary Realm, Direct Conversation, and Space encrypted_metadata.
        msg_env = self.sample_envelope(content_type="application/json", salt_char="A")
        space_env = self.sample_envelope(content_type="application/json", salt_char="E")
        self.assertTrue(self.envelope_validator.is_valid(msg_env))
        self.assertTrue(self.envelope_validator.is_valid(space_env))
        self.assertNotEqual(
            msg_env["encryption_context"]["content_key_salt"],
            space_env["encryption_context"]["content_key_salt"],
        )
        self.assertTrue(self.space_meta_validator.is_valid({"title": "Design Board"}))

        # Raw MLS PrivateMessage or retired mls_application scheme is rejected.
        for bad_scheme in ("mls_application", "ak.encryption.mls_private_message.v1", "plaintext"):
            bad = copy.deepcopy(msg_env)
            bad["encryption_profile"] = bad_scheme
            self.assertFalse(self.envelope_validator.is_valid(bad))
        self.assertFalse(
            self.envelope_validator.is_valid(
                {"wire_format": "mls_private_message", "ciphertext": "YWJj"}
            )
        )

        # Space metadata content_context MUST use purpose="event_body" (never "metadata") and carries no self EventId.
        c_item = {
            "root_ref": "sha256:" + "1" * 64,
            "purpose": "event_body",
            "encryption_profile": "ak.encryption.epoch_content_aead.v1",
            "encryption_algorithm": "aes128_gcm",
            "content_key_salt": "E" * 43,
            "producer": {
                "actor_id": {
                    "kind": "account",
                    "account_id": {
                        "principal_id": "ak:did_core:webvh:z6mkholder",
                        "station_id": "ak:did_core:webvh:z6mkstation",
                    },
                },
                "endpoint": {
                    "kind": "device",
                    "device_id": "ak:device:019a0000-0000-7000-8000-000000000002",
                },
                "authorization_event_id": "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO",
                "signature_key_base64url": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            },
        }
        self.assertTrue(self.content_ctx_validator.is_valid(c_item))
        self.assertFalse(self.content_ctx_validator.is_valid(dict(c_item, root_context={})))

        bad_purpose = {**copy.deepcopy(c_item), "purpose": "metadata"}
        self.assertFalse(self.content_ctx_validator.is_valid(bad_purpose))

        with_self_event_id = {
            **copy.deepcopy(c_item),
            "event_id": "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO",
        }
        self.assertFalse(self.content_ctx_validator.is_valid(with_self_event_id))

    def test_prose_profile_and_visibility_fixture_exclude_raw_mls_application_ciphertext_claim(self) -> None:
        profiles = json.loads(
            (ARTIFACTS / "profiles" / "conformance-profiles.json").read_text(encoding="utf-8")
        )["profile_requirements"]
        direct_inv = profiles["ak.profile.direct_conversation_realm.v1"]["binding_invariants"][1]
        self.assertIn("ak.encryption.epoch_content_aead.v1", direct_inv)
        self.assertIn("no pre-genesis ordinary plaintext message window", direct_inv)

        vis = json.loads(
            (ARTIFACTS / "fixtures" / "visibility-policy-fixture.json").read_text(encoding="utf-8")
        )
        dp_ids = {
            dp["id"]
            for entry in vis["security_evidence"]
            for dp in entry["decision_points"]
        }
        self.assertIn("activated_scope_accepts_only_epoch_content_aead_envelopes", dp_ids)
        self.assertNotIn("activated_scope_accepts_only_rfc9420_ciphertext", dp_ids)

        space_prose = (ARTIFACTS.parent / "zh" / "models" / "realm-and-space.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("`content_context.purpose` 固定为 `event_body`", space_prose)
        self.assertNotIn("复用同一 Realm 的 RFC 9420 application message", space_prose)


# --- Suite section: test_reference_json ---
"""Fixed vectors for the shared, explicitly bounded reference encoder."""

import unittest

from tools.generators.lib.reference_json import jcs_text


class ReferenceJsonTest(unittest.TestCase):
    def test_utf16_property_order_and_nested_values(self):
        value = {"\ue000": "private", "\U00010000": {"z": None, "a": [True, False, 1]}}
        self.assertEqual(
            jcs_text(value),
            '{"\U00010000":{"a":[true,false,1],"z":null},"\ue000":"private"}',
        )

    def test_string_escaping_is_byte_exact(self):
        self.assertEqual(jcs_text(['"', "\n", "\\", "\u0000"]), '["\\\"","\\n","\\\\","\\u0000"]')

    def test_numbers_outside_the_reference_subset_fail(self):
        for value in (1.0, float("nan"), float("inf"), 9_007_199_254_740_992):
            with self.subTest(value=value), self.assertRaises(ValueError):
                jcs_text(value)
        self.assertEqual(jcs_text(-9_007_199_254_740_991), "-9007199254740991")

    def test_invalid_unicode_and_object_names_fail(self):
        for value in ("\ud800", {"\udfff": "x"}, {1: "x"}):
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                jcs_text(value)


# --- Suite section: test_signer_key_historical_coordinate_gate ---
"""Single-point mutations for historical signer authority-commit coordinates."""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_SIGNER_KEY_HISTORICAL_COORDINATE_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_SIGNER_KEY_HISTORICAL_COORDINATE_GATE_ROOT))

from tools.artifact_lint import identity_and_authz as _signer_coord_gate
from tools.artifact_lint.core import Lint


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class SignerKeyHistoricalCoordinateGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.documents = {
            path.resolve(): load(path)
            for path in (
                _signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA,
                _signer_coord_gate.AUTHORITY_SCHEMA,
                _signer_coord_gate.ACCOUNT_SYNC_SCHEMA,
                _signer_coord_gate.INVITE_SCHEMA,
                _signer_coord_gate.CONTRACT,
                _signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_ERROR_MAPPING,
                _signer_coord_gate.VECTORS,
                _signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE,
                _signer_coord_gate.ARTIFACTS / "schemas" / "keys-operations.schema.json",
                _signer_coord_gate.ARTIFACTS / "schemas" / "account-device-signer-evidence.schema.json",
                _signer_coord_gate.ARTIFACTS / "schemas" / "stream-commit.schema.json",
            )
        }
        self.texts = {
            path.resolve(): path.read_text(encoding="utf-8")
            for path in (
                _signer_coord_gate.SERVER_PROSE,
                _signer_coord_gate.SYNC_PROSE,
                _signer_coord_gate.VECTOR_PROSE,
                _signer_coord_gate.RUNNER,
            )
        }

    def run_gate(self, mutate=None, text_mutate=None) -> list[str]:
        documents = copy.deepcopy(self.documents)
        texts = copy.deepcopy(self.texts)
        if mutate:
            mutate(documents)
        if text_mutate:
            text_mutate(texts)
        original_json = _signer_coord_gate.load_json
        original_text = _signer_coord_gate.read_text

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            return documents.get(Path(path).resolve(), original_json(lint, path))

        def read_text(path):  # type: ignore[no-untyped-def]
            return texts.get(Path(path).resolve(), original_text(path))

        _signer_coord_gate.load_json = load_json
        _signer_coord_gate.read_text = read_text
        try:
            lint = Lint()
            _signer_coord_gate.check_signer_key_historical_coordinate(lint)
            return lint.errors
        finally:
            _signer_coord_gate.load_json = original_json
            _signer_coord_gate.read_text = original_text

    def assert_red(self, mutate=None, marker="", text_mutate=None) -> None:
        errors = self.run_gate(mutate, text_mutate)
        self.assertTrue(any(marker in error for error in errors), errors)

    def defs(self, docs: dict) -> dict:
        return docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA.resolve()]["$defs"]

    def test_device_source_role_and_provenance_cannot_be_widened(self) -> None:
        for key, value, marker in [
            ("eligible_producer_sources", ["human_device", "applet_managed_device", "agent"], "exactly Human"),
            ("role_resolution", "account_row_or_proof_shape", "independent native provenance"),
            ("managed_device_source", "current_key_or_human_fallback", "exact accepted provenance"),
        ]:
            def mutate(docs, key=key, value=value):
                rule = docs[_signer_coord_gate.CONTRACT.resolve()]["did_evidence_boundary_registry"]["governance_result_consumption_contract"]["account_device_historical_signer_delivery"]
                rule[key] = value
            self.assert_red(mutate, marker)

    def test_member_genesis_rule_single_field_mutations(self) -> None:
        for key in _signer_coord_gate.MEMBER_GENESIS_RULE:
            for target in (_signer_coord_gate.CONTRACT, _signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE):
                with self.subTest(key=key, target=target.name):
                    def mutate(docs, key=key, target=target):
                        if target == _signer_coord_gate.CONTRACT:
                            rule = docs[target.resolve()]["did_evidence_boundary_registry"]["governance_result_consumption_contract"]["member_genesis_historical_source"]
                        else:
                            rule = docs[target.resolve()]["member_genesis_rule"]
                        rule[key] = None
                    self.assert_red(mutate, "member Genesis")

    def test_member_genesis_checks_cannot_be_dropped(self) -> None:
        for check in _signer_coord_gate.MEMBER_GENESIS_RULE["checks"]:
            def mutate(docs, check=check):
                docs[_signer_coord_gate.CONTRACT.resolve()]["did_evidence_boundary_registry"]["governance_result_consumption_contract"]["member_genesis_historical_source"]["checks"].remove(check)
            with self.subTest(check=check):
                self.assert_red(mutate, "member Genesis")

    def test_member_genesis_cannot_generalize_to_any_get(self) -> None:
        def mutate(docs):
            values = docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["construction_sources"]
            values[values.index(_signer_coord_gate.MEMBER_GENESIS_SOURCE)] = "any_get_or_current_projection"
        self.assert_red(mutate, "close coordinate construction")

    def test_member_genesis_refusals_and_preserved_floor_are_required(self) -> None:
        for case in sorted(_signer_coord_gate.MEMBER_GENESIS_NEGATIVES):
            def mutate(docs, case=case):
                docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["negative_case_ids"].remove(case)
            with self.subTest(case=case):
                self.assert_red(mutate, "member Genesis fixture is missing")
        for flow in sorted(_signer_coord_gate.MEMBER_GENESIS_FLOWS):
            def mutate(docs, flow=flow):
                docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["positive_case_ids"].remove(flow)
            with self.subTest(flow=flow):
                self.assert_red(mutate, "unchanged-floor flows")

    def test_member_genesis_operation_remains_bound_to_registered_get(self) -> None:
        for key, value in (("http", "GET /_arkret/self/other"), ("response_schema_ref", _signer_coord_gate.COMMITTED_REF)):
            def mutate(docs):
                rows = docs[_signer_coord_gate.CONTRACT.resolve()]["operation_registry"]["operations"]
                _signer_coord_gate._signer_key_historical_coordinate_find(rows, "operation", _signer_coord_gate.MEMBER_GENESIS_RULE["operation"])[key] = value
            with self.subTest(key=key):
                self.assert_red(mutate, "member Genesis must bind")

    def test_member_genesis_normative_prose_is_required(self) -> None:
        def mutate(texts):
            texts[_signer_coord_gate.SERVER_PROSE.resolve()] = texts[_signer_coord_gate.SERVER_PROSE.resolve()].replace("精确 Realm 创世成员原件", "removed member source")
        self.assert_red(marker="精确 Realm 创世成员原件", text_mutate=mutate)

    def test_sidecar_welcome_handshake_rule_single_field_mutations(self) -> None:
        for key in _signer_coord_gate.SIDECAR_WELCOME_HANDSHAKE_RULE:
            for target in (_signer_coord_gate.CONTRACT, _signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE):
                with self.subTest(key=key, target=target.name):
                    def mutate(docs, key=key, target=target):
                        if target == _signer_coord_gate.CONTRACT:
                            rule = docs[target.resolve()]["did_evidence_boundary_registry"]["governance_result_consumption_contract"]["sidecar_welcome_handshake_historical_source"]
                        else:
                            rule = docs[target.resolve()]["sidecar_welcome_handshake_rule"]
                        rule[key] = None
                    self.assert_red(mutate, "Sidecar Welcome handshake")

    def test_sidecar_welcome_handshake_checks_and_targets_cannot_be_dropped(self) -> None:
        for check in _signer_coord_gate.SIDECAR_WELCOME_HANDSHAKE_RULE["checks"]:
            def mutate(docs, check=check):
                docs[_signer_coord_gate.CONTRACT.resolve()]["did_evidence_boundary_registry"]["governance_result_consumption_contract"]["sidecar_welcome_handshake_historical_source"]["checks"].remove(check)
            with self.subTest(check=check):
                self.assert_red(mutate, "Sidecar Welcome handshake")
        for allowed in _signer_coord_gate.SIDECAR_WELCOME_HANDSHAKE_RULE["allowed_targets"]:
            def mutate_target(docs, allowed=allowed):
                docs[_signer_coord_gate.CONTRACT.resolve()]["did_evidence_boundary_registry"]["governance_result_consumption_contract"]["sidecar_welcome_handshake_historical_source"]["allowed_targets"].remove(allowed)
            with self.subTest(allowed=allowed):
                self.assert_red(mutate_target, "Sidecar Welcome handshake")

    def test_sidecar_welcome_handshake_refusals_and_flows_are_required(self) -> None:
        for case in sorted(_signer_coord_gate.SIDECAR_WELCOME_HANDSHAKE_NEGATIVES):
            def mutate(docs, case=case):
                docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["negative_case_ids"].remove(case)
            with self.subTest(case=case):
                self.assert_red(mutate, "Sidecar Welcome handshake fixture is missing")
        for flow in sorted(_signer_coord_gate.SIDECAR_WELCOME_HANDSHAKE_FLOWS):
            def mutate(docs, flow=flow):
                docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["positive_case_ids"].remove(flow)
            with self.subTest(flow=flow):
                self.assert_red(mutate, "pre-consume signer and create anchor flows")

    def test_sidecar_welcome_handshake_normative_prose_is_required(self) -> None:
        def mutate(texts):
            texts[_signer_coord_gate.SERVER_PROSE.resolve()] = texts[_signer_coord_gate.SERVER_PROSE.resolve()].replace(
                "个人 Sidecar 首次 Welcome 握手原件与最小创世锚点",
                "removed sidecar handshake source",
            )
        self.assert_red(marker="个人 Sidecar 首次 Welcome 握手原件与最小创世锚点", text_mutate=mutate)

    def test_complete_contract_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_device_history_requires_committed_ref(self) -> None:
        def mutate(docs: dict) -> None:
            required = self.defs(docs)["historical_account_device_selector"]["required"]
            required[required.index("committed_event_ref")] = "event_id"

        self.assert_red(mutate, "reject bare event_id")

    def test_agent_history_uses_canonical_ref(self) -> None:
        def mutate(docs: dict) -> None:
            self.defs(docs)["historical_agent_selector"]["properties"]["committed_event_ref"]["$ref"] = "./common-ids.schema.json#/$defs/event_id"

        self.assert_red(mutate, "#/$defs/historical_target_ref")

    def test_current_selector_rejects_coordinate(self) -> None:
        def mutate(docs: dict) -> None:
            self.defs(docs)["current_agent_selector"]["properties"]["committed_event_ref"] = {"$ref": _signer_coord_gate.COMMITTED_REF}

        self.assert_red(mutate, "must not accept")

    def test_key_authorization_is_committed_ref(self) -> None:
        def mutate(docs: dict) -> None:
            self.defs(docs)["query_signing_key"]["properties"]["authorization_ref"]["$ref"] = "./common-ids.schema.json#/$defs/event_id"

        self.assert_red(mutate, "authorization_ref")

    def test_key_requires_revision(self) -> None:
        def mutate(docs: dict) -> None:
            self.defs(docs)["query_signing_key"]["required"].remove("revision_anchor")

        self.assert_red(mutate, "revision and generation")

    def test_key_requires_governance_generation(self) -> None:
        def mutate(docs: dict) -> None:
            self.defs(docs)["query_signing_key"]["required"].remove("governance_generation")

        self.assert_red(mutate, "revision and generation")

    def test_revision_is_closed(self) -> None:
        def mutate(docs: dict) -> None:
            self.defs(docs)["query_signing_key"]["properties"]["revision_anchor"]["additionalProperties"] = True

        self.assert_red(mutate, "closed current commit coordinate")

    def test_historical_device_cannot_return_key_only(self) -> None:
        def mutate(docs: dict) -> None:
            self.defs(docs)["historical_account_device_signer_key_resolution"]["properties"]["key"]["$ref"] = "#/$defs/public_key_only"

        self.assert_red(mutate, "complete query_signing_key")

    def test_no_legacy_partial_key_definition(self) -> None:
        def mutate(docs: dict) -> None:
            self.defs(docs)["historical_device_signing_key"] = {"type": "object"}

        self.assert_red(mutate, "partial-success")

    def test_committed_ref_keeps_all_four_coordinates(self) -> None:
        def mutate(docs: dict) -> None:
            docs[_signer_coord_gate.AUTHORITY_SCHEMA.resolve()]["$defs"]["committed_event_ref"]["required"].remove("stream_position")

        self.assert_red(mutate, "four-coordinate")

    def test_scan_reuses_committed_event_view(self) -> None:
        def mutate(docs: dict) -> None:
            docs[_signer_coord_gate.AUTHORITY_SCHEMA.resolve()]["$defs"]["stream_scan_response_body"]["properties"]["committed_events"]["items"]["$ref"] = "#/$defs/committed_event_ref"

        self.assert_red(mutate, "per-stream scan")

    def test_account_subscribe_reuses_committed_event_view(self) -> None:
        def mutate(docs: dict) -> None:
            docs[_signer_coord_gate.ACCOUNT_SYNC_SCHEMA.resolve()]["$defs"]["realm_sync_entry"]["properties"]["committed_events"]["items"]["$ref"] = "./event-envelope.schema.json"

        self.assert_red(mutate, "account subscribe")

    def test_equivalent_wording_is_not_a_contract_change(self) -> None:
        def mutate(docs):
            rows = docs[_signer_coord_gate.CONTRACT.resolve()]["operation_registry"]["operations"]
            _signer_coord_gate._signer_key_historical_coordinate_find(rows, "operation", _signer_coord_gate.OPERATION_ID)["notes"] = (
                "Use verified commit coordinates. Target and authority references need not coincide. "
                "Unresolved history never switches to present-day material."
            )
            _signer_coord_gate._signer_key_historical_coordinate_find(rows, "operation", _signer_coord_gate.MEMBER_GENESIS_RULE["operation"])["notes"] = (
                "Members verify the founding record at its source without extending access to prior events."
            )
            errors = docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_ERROR_MAPPING.resolve()]["operations"]
            _signer_coord_gate._signer_key_historical_coordinate_find(errors, "operation", _signer_coord_gate.OPERATION_ID)["description"] = (
                "Invalid requests fail schema validation. Missing target or authorization facts "
                "yield unavailable with no downgrade."
            )
        self.assertEqual(self.run_gate(mutate), [])

    def test_query_and_fixture_bind_the_same_canonical_schemas(self) -> None:
        for field in ("request_schema_ref", "response_schema_ref"):
            def mutate(docs):
                rows = docs[_signer_coord_gate.CONTRACT.resolve()]["operation_registry"]["operations"]
                _signer_coord_gate._signer_key_historical_coordinate_find(rows, "operation", _signer_coord_gate.OPERATION_ID)[field] = _signer_coord_gate.COMMITTED_REF
            with self.subTest(field=field):
                self.assert_red(mutate, "signer query request and outcome")
        def wrong_carrier(docs):
            docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["schema_refs"]["carrier"] = _signer_coord_gate.COMMITTED_REF
        self.assert_red(wrong_carrier, "committed-event carrier")

    def test_missing_coordinates_cannot_fall_back_to_current_despite_unchanged_notes(self) -> None:
        def allow_fallback(docs):
            docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["construction_rule"]["missing_coordinate_state"] = "retry_current_query"
        self.assert_red(allow_fallback, "current-query fallback")

        def drop_rejection(docs):
            docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["negative_case_ids"].remove("bare_event_id_downgraded_to_current_query")
        self.assert_red(drop_rejection, "negative cases")

        def substitute_current(docs):
            self.defs(docs)["historical_agent_selector"]["properties"]["verification_mode"]["const"] = "current_admission"
        self.assert_red(substitute_current, "verification_mode")

        def accept_history_as_current(docs):
            resolution = self.defs(docs)["current_signer_key_resolution"]
            resolution["properties"]["principal_kind"]["const"] = "agent"
        self.assert_red(accept_history_as_current, "current_signer_key_resolution")

    def test_selector_dispatch_cannot_be_empty_or_cross_modes(self) -> None:
        for name in ("query_selector", "historical_selector", "current_selector"):
            def empty(docs):
                self.defs(docs)[name]["oneOf"] = []
            with self.subTest(name=name):
                self.assert_red(empty, "registered selector branches")
        def cross_modes(docs):
            self.defs(docs)["current_selector"]["oneOf"][0]["$ref"] = "#/$defs/historical_account_device_selector"
        self.assert_red(cross_modes, "registered selector branches")


    def test_unavailable_cannot_supply_a_key_or_disappear(self) -> None:
        def leak_key(docs):
            self.defs(docs)["unavailable_signer_key_resolution"]["properties"]["key"] = {"type": "object"}
        self.assert_red(leak_key, "unavailable must carry only")

        def remove_unavailable(docs):
            branches = self.defs(docs)["query_response_body"]["properties"]["resolutions"]["items"]["oneOf"]
            branches.remove({"$ref": "#/$defs/unavailable_signer_key_resolution"})
        self.assert_red(remove_unavailable, "must include unavailable")

    def test_construction_cannot_substitute_authorization_for_target(self) -> None:
        def mutate(docs):
            docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["construction_rule"]["copy_fields"]["event_id"] = "/authorization_ref/event_id"
        self.assert_red(mutate, "four verified coordinates")

    def test_error_mapping_preserves_the_registered_refusals(self) -> None:
        def drop_schema_violation(docs):
            docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_ERROR_MAPPING.resolve()]["http_projection"]["json_request_body"].remove("schema_violation")
        self.assert_red(drop_schema_violation, "HTTP error mapping")

        def wrong_operation(docs):
            rows = docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_ERROR_MAPPING.resolve()]["operations"]
            _signer_coord_gate._signer_key_historical_coordinate_find(rows, "operation", _signer_coord_gate.OPERATION_ID)["http_alias"] = "POST /_arkret/self/other"
        self.assert_red(wrong_operation, "HTTP error mapping")

        def lose_hidden_target(docs):
            rows = docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_ERROR_MAPPING.resolve()]["operations"]
            _signer_coord_gate._signer_key_historical_coordinate_find(rows, "operation", _signer_coord_gate.OPERATION_ID)["operation_specific"].remove("not_found")
        self.assert_red(lose_hidden_target, "HTTP error mapping")

    def test_vector_points_to_fixture(self) -> None:
        def mutate(docs: dict) -> None:
            rows = docs[_signer_coord_gate.VECTORS.resolve()]["vectors"]
            _signer_coord_gate._signer_key_historical_coordinate_find(rows, "vector", _signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_VECTOR_ID)["applies_to_fixtures"] = []

        self.assert_red(mutate, "dedicated fixture")

    def test_fixture_keeps_exact_two_carriers(self) -> None:
        def mutate(docs: dict) -> None:
            docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["carrier_sources"].append("signer_private_history")

        self.assert_red(mutate, "exactly the two existing")

    def test_target_and_authorization_may_differ(self) -> None:
        def mutate(docs: dict) -> None:
            fixture = docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]
            fixture["positive_case"]["resolved_key"]["authorization_ref"] = copy.deepcopy(
                fixture["positive_case"]["selector"]["committed_event_ref"]
            )

        self.assert_red(mutate, "independent unequal")

    def test_fixture_rejects_projection_fabrication(self) -> None:
        def mutate(docs: dict) -> None:
            docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["negative_case_ids"].remove("current_projection_nested_event_used_as_coordinate")

        self.assert_red(mutate, "negative cases")

    def test_prose_keeps_dual_reference_semantics(self) -> None:
        def mutate(texts: dict) -> None:
            texts[_signer_coord_gate.SERVER_PROSE.resolve()] = texts[_signer_coord_gate.SERVER_PROSE.resolve()].replace("MAY 相同", "MUST 相同", 1)

        self.assert_red(marker="MAY 相同", text_mutate=mutate)

    def test_fixture_requires_query_despite_product_changes(self) -> None:
        def mutate(docs: dict) -> None:
            docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["positive_case_ids"].remove(
                "changed_product_projection_still_resolves_historical_signer"
            )

        self.assert_red(mutate, "liveness flows")

    def test_fixture_rejects_waiting_for_reload(self) -> None:
        def mutate(docs: dict) -> None:
            docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["negative_case_ids"].remove(
                "agent_reply_waits_for_unrelated_account_frame_or_reload"
            )

        self.assert_red(mutate, "negative cases")

    def test_prose_keeps_resolution_liveness(self) -> None:
        def mutate(texts: dict) -> None:
            texts[_signer_coord_gate.SERVER_PROSE.resolve()] = texts[_signer_coord_gate.SERVER_PROSE.resolve()].replace(
                "历史签名证据解析的活性", "历史查询说明", 1
            )

        self.assert_red(marker="历史签名证据解析的活性", text_mutate=mutate)

    def test_sync_prose_forbids_third_carrier(self) -> None:
        def mutate(texts: dict) -> None:
            texts[_signer_coord_gate.SYNC_PROSE.resolve()] = texts[_signer_coord_gate.SYNC_PROSE.resolve()].replace("不得新增", "可以新增", 1)

        self.assert_red(marker="不得新增", text_mutate=mutate)

    def test_self_submission_rule_single_field_mutations(self) -> None:
        def leaves(value, prefix=()):
            for key, item in value.items():
                if isinstance(item, dict):
                    yield from leaves(item, prefix + (key,))
                else:
                    yield prefix + (key,)

        for path in leaves(_signer_coord_gate.SELF_SUBMISSION_RULE):
            for target in (_signer_coord_gate.CONTRACT, _signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE):
                with self.subTest(path=path, target=target.name):
                    def mutate(docs, path=path, target=target):
                        if target == _signer_coord_gate.CONTRACT:
                            value = docs[target.resolve()]["did_evidence_boundary_registry"]["governance_result_consumption_contract"]["self_submission_historical_source"]
                        else:
                            value = docs[target.resolve()]["self_submission_rule"]
                        for key in path[:-1]:
                            value = value[key]
                        value[path[-1]] = None
                    self.assert_red(mutate, "restricted PCR rules")

    def test_self_submission_cannot_add_raw_local_source(self) -> None:
        def mutate(docs):
            docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["construction_sources"].append("raw_local_event")
        self.assert_red(mutate, "close coordinate construction")

    def test_self_submission_negative_cases_are_required(self) -> None:
        for case in sorted(_signer_coord_gate.NEGATIVE_CASES):
            if not case.startswith("self_submission_"):
                continue
            with self.subTest(case=case):
                def mutate(docs, case=case):
                    docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["negative_case_ids"].remove(case)
                self.assert_red(mutate, "negative cases")

    def test_self_submission_positive_flows_are_required(self) -> None:
        for flow in sorted(_signer_coord_gate.SELF_SUBMISSION_FLOWS):
            with self.subTest(flow=flow):
                def mutate(docs, flow=flow):
                    docs[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["positive_case_ids"].remove(flow)
                self.assert_red(mutate, "no-scan flows")

    def test_runner_invokes_gate(self) -> None:
        def mutate(texts: dict) -> None:
            texts[_signer_coord_gate.RUNNER.resolve()] = texts[_signer_coord_gate.RUNNER.resolve()].replace("check_signer_key_historical_coordinate(lint)", "check_removed(lint)")

        self.assert_red(marker="phase-2 runner", text_mutate=mutate)


    def test_foreign_fact_target_commit_cannot_enter_digest_projection(self) -> None:
        def mutate(docs):
            fact = docs[_signer_coord_gate.AUTHORITY_SCHEMA.resolve()]["$defs"]["account_device_historical_signer_fact"]
            fact["properties"]["commit_id"] = {"type": "string"}
        self.assert_red(mutate, "minimal, required and closed")

    def test_foreign_source_time_cannot_be_target_time(self) -> None:
        def mutate(docs):
            rule = docs[_signer_coord_gate.CONTRACT.resolve()]["did_evidence_boundary_registry"]["governance_result_consumption_contract"]["account_device_historical_signer_delivery"]
            rule["source_accepted_time"] = "target_commit.committed_at"
        self.assert_red(mutate, "original authorization time")

    def test_peer_fact_metadata_cannot_enter_self_scan(self) -> None:
        def mutate(docs):
            defs = docs[_signer_coord_gate.AUTHORITY_SCHEMA.resolve()]["$defs"]
            defs["stream_scan_response_body"]["properties"]["producer_signer_facts"] = {"type": "array"}
        self.assert_red(mutate, "self scan must not acquire")

    def test_invite_cannot_omit_original_fact_carrier(self) -> None:
        def mutate(docs):
            del docs[_signer_coord_gate.INVITE_SCHEMA.resolve()]["properties"]["producer_signer_fact"]
        self.assert_red(mutate, "closed original fact")

    def test_invite_cannot_allow_missing_or_unbound_fact(self) -> None:
        def remove_fact(docs):
            docs[_signer_coord_gate.INVITE_SCHEMA.resolve()]["required"].remove("producer_signer_fact")
        self.assert_red(remove_fact, "must require the original Commit and Human signer fact")

        def remove_bundle_required(docs):
            docs[_signer_coord_gate.INVITE_SCHEMA.resolve()]["required"].remove("endpoint_auth_bundles")
        self.assert_red(remove_bundle_required, "single EndpointAuthBundle dictionary")

        def widen_bundle_dictionary(docs):
            docs[_signer_coord_gate.INVITE_SCHEMA.resolve()]["properties"]["endpoint_auth_bundles"]["maxItems"] = 2
        self.assert_red(widen_bundle_dictionary, "exact single-entry endpoint_auth_bundles dictionary")

        def remove_digest(docs):
            del docs[_signer_coord_gate.INVITE_SCHEMA.resolve()]["properties"]["invite_commit"]["required"]
        self.assert_red(remove_digest, "must require the original signer-fact digest")

        def restore_compatibility(docs):
            docs[_signer_coord_gate.INVITE_SCHEMA.resolve()]["allOf"] = [{"if": {}, "then": {}}]
        self.assert_red(restore_compatibility, "must not carry a compatibility branch")

    def test_invite_cannot_expand_membership_or_pcr_read(self) -> None:
        def mutate(docs):
            docs[_signer_coord_gate.CONTRACT.resolve()]["did_evidence_boundary_registry"]["governance_result_consumption_contract"]["account_device_historical_signer_delivery"]["invite_delivery"]["membership_or_pcr_read_granted"] = True
        self.assert_red(mutate, "exact-recipient-only")

    def test_self_dispatch_cannot_echo_fact(self) -> None:
        def mutate(docs):
            docs[_signer_coord_gate.INVITE_SCHEMA.resolve()]["$defs"]["self_invite_dispatch_request_body"]["properties"]["producer_signer_fact"] = {}
        self.assert_red(mutate, "Self dispatch cannot")

        def mutate_bundles(docs):
            docs[_signer_coord_gate.INVITE_SCHEMA.resolve()]["$defs"]["self_invite_dispatch_request_body"]["properties"]["endpoint_auth_bundles"] = {}
        self.assert_red(mutate_bundles, "Self dispatch cannot")

    def test_directory_cannot_disclose_forward_source(self) -> None:
        def mutate(docs):
            path = (_signer_coord_gate.ARTIFACTS / "schemas" / "keys-operations.schema.json").resolve()
            docs[path]["$defs"]["endpoint_liveness_attestation"]["properties"]["event_authorization"] = {"type": "object"}
        self.assert_red(mutate, "endpoint_liveness_attestation must remain closed")

    def test_forward_cannot_omit_event_bound_source(self) -> None:
        def mutate(docs):
            path = (_signer_coord_gate.ARTIFACTS / "schemas" / "account-device-signer-evidence.schema.json").resolve()
            docs[path]["$defs"]["forward_account_device_signer_evidence"]["properties"]["endpoint_liveness_attestation"]["allOf"] = [
                {"$ref": "./keys-operations.schema.json#/$defs/endpoint_liveness_attestation"}
            ]
        self.assert_red(mutate, "forward_account_device_signer_evidence must forbid owner_transfer_acceptance_intent_digest")


    def test_foreign_human_real_signatures_recompute_independently(self) -> None:
        transcript = self.documents[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["foreign_human_historical_signer_delivery"]["crypto_transcript"]
        self.assertEqual(_signer_coord_gate._foreign_human_transcript_errors(transcript), [])

    def test_foreign_human_every_signed_leaf_mutation_is_rejected(self) -> None:
        original = self.documents[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["foreign_human_historical_signer_delivery"]["crypto_transcript"]
        def leaves(value, path=()):
            if isinstance(value, dict):
                for key, child in value.items():
                    yield from leaves(child, path+(key,))
            elif isinstance(value, list):
                for key, child in enumerate(value):
                    yield from leaves(child, path+(key,))
            else:
                yield path, value
        for root in ["event", "origin_attestation", "fact", "commit", "handoff", "handoff_inventory", "alternate_authentic_origin_attestation", "alternate_fact", "handoff_fenced_imported_originals"]:
            for path, value in leaves(original[root]):
                with self.subTest(layer=root, path=path):
                    changed = copy.deepcopy(original)
                    cursor = changed[root]
                    for key in path[:-1]:
                        cursor = cursor[key]
                    cursor[path[-1]] = (not value if isinstance(value, bool) else value+1 if isinstance(value, int) else 0 if value is None else value+"_changed")
                    self.assertTrue(_signer_coord_gate._foreign_human_transcript_errors(changed))

    def test_same_event_same_key_second_authentic_origin_cannot_replace_governor_choice(self) -> None:
        transcript = copy.deepcopy(self.documents[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["foreign_human_historical_signer_delivery"]["crypto_transcript"])
        self.assertEqual(_signer_coord_gate._foreign_human_transcript_errors(transcript), [])
        transcript["origin_attestation"] = transcript["alternate_authentic_origin_attestation"]
        transcript["origin_binding"] = transcript["alternate_origin_binding"]
        transcript["fact"] = transcript["alternate_fact"]
        self.assertIn("original_governor_fact_digest", _signer_coord_gate._foreign_human_transcript_errors(transcript))

    def test_forward_core_only_signed_preimage_is_not_wrapper_proof(self) -> None:
        from tools.generators.regenerate_foreign_human_signer_transcript import b64u, jcs, sign_ed25519, KEY_A_SEED
        transcript = copy.deepcopy(self.documents[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["foreign_human_historical_signer_delivery"]["crypto_transcript"])
        unsigned = copy.deepcopy(transcript["origin_binding"])
        transcript["origin_attestation"]["signature"] = b64u(sign_ed25519(b64u(KEY_A_SEED), jcs(unsigned)))
        errors = _signer_coord_gate._foreign_human_transcript_errors(transcript)
        self.assertTrue(any("InvalidSignature" in error for error in errors))

    def test_commit_valid_station_signature_does_not_replace_content_id_check(self) -> None:
        from tools.generators.regenerate_detached_object_signature_kat import make_signature, KEY_A_SEED
        transcript = copy.deepcopy(self.documents[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["foreign_human_historical_signer_delivery"]["crypto_transcript"])
        commit = transcript["commit"]
        commit["stream_position"] += 1
        unsigned = {key:value for key,value in commit.items() if key != "signature"}
        commit["signature"], _ = make_signature("ak.stream_commit_signature.v1", unsigned, commit["signature"]["verification_method"], KEY_A_SEED)
        self.assertIn("commit_content_id", _signer_coord_gate._foreign_human_transcript_errors(transcript))

    def test_peer_scan_and_handoff_missing_original_facts_are_rejected(self) -> None:
        original = self.documents[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["foreign_human_historical_signer_delivery"]["crypto_transcript"]
        for field in ["peer_scan", "handoff_inventory"]:
            transcript = copy.deepcopy(original)
            if field == "peer_scan":
                transcript[field]["producer_signer_facts"] = []
                expected = "scan_exact_one_fact"
            else:
                transcript[field] = []
                expected = "handoff_inventory_digest"
            self.assertIn(expected, _signer_coord_gate._foreign_human_transcript_errors(transcript))

    def test_handoff_resigned_incomplete_inventory_cannot_replace_fenced_set(self) -> None:
        from tools.generators.regenerate_foreign_human_signer_transcript import sha, typed_id
        from tools.generators.regenerate_detached_object_signature_kat import make_signature, KEY_A_SEED, KEY_B_SEED
        t = copy.deepcopy(self.documents[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["foreign_human_historical_signer_delivery"]["crypto_transcript"])
        t["handoff_inventory"] = []
        h = t["handoff"]
        old_vm = h["old_authority_signature"]["verification_method"]
        new_vm = h["new_authority_acceptance_signature"]["verification_method"]
        t["private_state"]["state_digest"] = sha({"facts": [], "originals": t["handoff_fenced_imported_originals"]})
        h["private_state_digest"] = sha(t["private_state"])
        unsigned = {k:v for k,v in h.items() if k not in ["handoff_id", "old_authority_signature", "new_authority_acceptance_signature"]}
        h["handoff_id"] = typed_id("realm_authority_handoff", unsigned)
        unsigned = {k:v for k,v in h.items() if k not in ["old_authority_signature", "new_authority_acceptance_signature"]}
        h["old_authority_signature"], _ = make_signature("ak.realm_authority_handoff_old_signature.v1", unsigned, old_vm, KEY_A_SEED)
        h["new_authority_acceptance_signature"], _ = make_signature("ak.realm_authority_handoff_new_acceptance_signature.v1", unsigned, new_vm, KEY_B_SEED)
        errors = _signer_coord_gate._foreign_human_transcript_errors(t)
        self.assertIn("handoff_inventory_exact_fenced_set", errors)
        self.assertNotIn("handoff_inventory_digest", errors)
        self.assertFalse(any("InvalidSignature" in error for error in errors))

    def test_handoff_duplicate_and_extra_inventory_rejected(self) -> None:
        original = self.documents[_signer_coord_gate.SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.resolve()]["foreign_human_historical_signer_delivery"]["crypto_transcript"]
        t = copy.deepcopy(original)
        t["handoff_inventory"].append(copy.deepcopy(t["handoff_inventory"][0]))
        self.assertIn("handoff_inventory_duplicate", _signer_coord_gate._foreign_human_transcript_errors(t))
        t = copy.deepcopy(original)
        t["handoff_fenced_imported_originals"] = []
        self.assertIn("handoff_inventory_exact_fenced_set", _signer_coord_gate._foreign_human_transcript_errors(t))


# --- Suite section: test_stream_position_safe_integer_bounds ---
import json
import unittest

import yaml
from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry, resolve_json_pointer
from tools.artifact_lint.schemas import JSON_MAX_SAFE_INTEGER, JSON_MIN_SAFE_INTEGER, integer_node_bounds_errors


def allocate_contiguous_stream_positions(next_position: int, unit_commit_count: int) -> list[int]:
    if unit_commit_count < 1:
        raise ValueError("atomic unit must commit at least one Event")
    if next_position < 0 or next_position > JSON_MAX_SAFE_INTEGER:
        raise ValueError("next_position outside safe stream_position domain")
    if unit_commit_count - 1 > JSON_MAX_SAFE_INTEGER - next_position:
        raise ValueError("stream_position exhausted; zero writes permitted")
    return list(range(next_position, next_position + unit_commit_count))


class StreamPositionSafeIntegerBoundsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()

    def test_six_stream_position_sites_enforce_closed_safe_integer_bounds(self) -> None:
        sites = [
            ("stream-commit.schema.json", "/properties/stream_position"),
            ("stream-commit.schema.json", "/$defs/stream_head/properties/stream_position"),
            (
                "authority-commit-operations.schema.json",
                "/$defs/committed_event_ref/properties/stream_position",
            ),
            (
                "authority-commit-operations.schema.json",
                "/$defs/project_head_freshness/properties/heads/items/oneOf/0/properties/stream_position",
            ),
            ("current-state.schema.json", "/$defs/revision/properties/stream_position"),
            (
                "signer-key-operations.schema.json",
                "/$defs/query_signing_key/properties/revision_anchor/properties/stream_position",
            ),
        ]
        for file_name, pointer in sites:
            doc = json.loads((ARTIFACTS / "schemas" / file_name).read_text(encoding="utf-8"))
            node = resolve_json_pointer(doc, "#" + pointer)
            self.assertEqual(node["minimum"], 0, f"{file_name}#{pointer}")
            self.assertEqual(node["maximum"], JSON_MAX_SAFE_INTEGER, f"{file_name}#{pointer}")
            validator = Draft202012Validator(
                {"$ref": doc["$id"] + "#" + pointer},
                registry=self.registry,
            )
            for valid in (0, 1, JSON_MAX_SAFE_INTEGER):
                self.assertTrue(validator.is_valid(valid), f"{file_name}#{pointer} valid={valid}")
            for invalid in (
                -1,
                "0",
                str(JSON_MAX_SAFE_INTEGER),
                JSON_MAX_SAFE_INTEGER + 1,
                JSON_MAX_SAFE_INTEGER + 2,
                True,
            ):
                self.assertFalse(
                    validator.is_valid(invalid), f"{file_name}#{pointer} invalid={invalid!r}"
                )

    def test_whole_unit_tail_is_checked_before_allocation(self) -> None:
        for count in (1, 2, 3, 4, 5, 6, 7):
            first = JSON_MAX_SAFE_INTEGER - (count - 1)
            self.assertEqual(allocate_contiguous_stream_positions(first, count),
                             list(range(first, JSON_MAX_SAFE_INTEGER + 1)))
            writes = []
            with self.assertRaises(ValueError):
                writes.extend(allocate_contiguous_stream_positions(first + 1, count))
            self.assertEqual(writes, [])

    def test_all_schema_and_openapi_integers_have_explicit_safe_bounds(self) -> None:
        errors: list[str] = []
        targets = sorted((ARTIFACTS / "schemas").glob("*.json")) + sorted(
            (ARTIFACTS / "openapi").glob("*.yaml")
        )
        for path in targets:
            doc = (
                yaml.safe_load(path.read_text(encoding="utf-8"))
                if path.suffix == ".yaml"
                else json.loads(path.read_text(encoding="utf-8"))
            )

            def walk(node: object, pointer: str = "") -> None:
                if isinstance(node, dict):
                    for err in integer_node_bounds_errors(node, pointer):
                        errors.append(f"{path.name}{err}")
                    for k, v in node.items():
                        escaped = str(k).replace("~", "~0").replace("/", "~1")
                        walk(v, f"{pointer}/{escaped}")
                elif isinstance(node, list):
                    for idx, v in enumerate(node):
                        walk(v, f"{pointer}/{idx}")

            walk(doc)

        self.assertEqual(errors, [])
        self.assertTrue(integer_node_bounds_errors({"type": "integer", "minimum": 0}, "/p"))
        self.assertTrue(
            integer_node_bounds_errors(
                {"type": "integer", "minimum": 0, "maximum": JSON_MAX_SAFE_INTEGER + 1},
                "/p",
            )
        )
        self.assertTrue(
            integer_node_bounds_errors(
                {"type": "integer", "minimum": JSON_MIN_SAFE_INTEGER - 1, "maximum": 0},
                "/p",
            )
        )


# --- Suite section: test_test_material_gate ---
"""Tests for the test-material, SDK clause evidence and claim binding gates.

Each mutation breaks a registry, vector mapping, or signed claim invariant.
"""


import copy
import hashlib
import json
import sys
import tempfile
import unittest
from base64 import urlsafe_b64encode
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TEST_TEST_MATERIAL_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_TEST_MATERIAL_GATE_ROOT))

from tools.artifact_lint import fixtures as gate
from tools.artifact_lint.core import Lint

SEED = bytes(range(32))
PUBLIC_KEY = Ed25519PrivateKey.from_private_bytes(SEED).public_key()
PUBLIC_BYTES = PUBLIC_KEY.public_bytes_raw()
FINGERPRINT = "sha256:" + hashlib.sha256(PUBLIC_BYTES).hexdigest()

KEY_FIXTURE = "probe-key-fixture.json"
CARRIER_FIXTURE = "probe-carrier-fixture.json"
CLAIM_FIXTURE = "sdk-conformance-claim-fixture.json"

VECTOR = "ak.vector.probe.material_rejected.v1"
CLAUSE = "AK-SDK-777"


def b64u(raw: bytes) -> str:
    return urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def jcs(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )


def key_fixture() -> dict:
    return {
        "suite": "probe_key",
        "test_private_key_jwk": {"kty": "OKP", "crv": "Ed25519", "d": b64u(SEED)},
        "public_jwk": {"kty": "OKP", "crv": "Ed25519", "x": b64u(PUBLIC_BYTES)},
    }


def material_registry() -> dict:
    return {
        "rules": ["the fingerprint is over algorithm-defined public key bytes"],
        "published_signing_material_field_names": ["test_private_key_jwk"],
        "public_key_encodings": {
            "ed25519_rfc8032_public_key": {
                "length_bytes": 32,
                "definition": "RFC 8032 section 5.1.5 Ed25519 public key octet string.",
            }
        },
        "recomputation_schemes": {"jwk_okp_x_b64u": "one pointer to the OKP x member"},
        "published_signing_material": [
            {
                "id": "probe_key",
                "algorithm": "Ed25519",
                "public_key_encoding": "ed25519_rfc8032_public_key",
                "fingerprint": FINGERPRINT,
                "why": "The private key ships with the probe fixture.",
                "source_fixtures": [f"spec/v1/artifacts/fixtures/{KEY_FIXTURE}"],
                "recomputation": {
                    "fixture": f"spec/v1/artifacts/fixtures/{KEY_FIXTURE}",
                    "scheme": "jwk_okp_x_b64u",
                    "pointers": ["/public_jwk/x"],
                },
            }
        ],
        "reserved_identifiers": [
            {
                "id": "probe_did",
                "kind": "did",
                "why": "A hand-written SCID cannot collide with a derived one.",
                "match": {
                    "terminal": "did",
                    "method": "webvh",
                    "scid_segment_prefixes": ["z6mkfixture"],
                },
                "examples": ["did:webvh:z6mkfixture:alice.example"],
                "non_examples": ["did:webvh:z6Mkreal:alice.example", "did:web:z6mkfixture.example"],
            },
            {
                "id": "probe_key_id",
                "kind": "key_id",
                "why": "The rule matches the fragment alone.",
                "match": {"terminal": "did_url", "fragment_suffixes": ["-fixture"]},
                "examples": ["did:webvh:acmelive:acme.example#assertion-fixture"],
                "non_examples": ["did:webvh:acmelive:acme.example#fixture-2026"],
            },
            {
                "id": "probe_trust_domain",
                "kind": "trust_domain",
                "why": "Trust domains are compared as typed identifier values.",
                "match": {
                    "typed_identifier": "ak:trust_domain",
                    "values": ["recovery-fixture"],
                    "reserved_top_labels": ["example"],
                },
                "examples": ["ak:trust_domain:recovery-fixture", "ak:trust_domain:a.example"],
                "non_examples": ["ak:trust_domain:a.example.net", "recovery-fixture"],
            },
        ],
        "identity_examples": [],
    }


def vector_registry() -> dict:
    return {
        "vectors": [
            {
                "vector": VECTOR,
                "status": "active",
                "domain": "probe",
                "applies_to_fixtures": [CARRIER_FIXTURE],
                "description": "probe",
                "source_refs": [f"spec/v1/artifacts/fixtures/{CARRIER_FIXTURE}"],
            }
        ],
    }


def carrier_fixture() -> dict:
    return {

        "runner": {"kind": "named_suite", "entrypoint": "ak.suite.probe.carrier.v1"},

        "covers_vectors": [VECTOR],
        "cases": [],
    }


def contract_body() -> dict:
    return {
        "contract_version": "1",
        "evidence_kinds": ["vector_result", "code_audit"],
        "evidence_coverage_semantics": "acceptable_set",
        "contract_digest_computation": "sha256 over the JCS bytes of this contract object.",
        "vector_evidence_rule": "every vector_result clause carries vector_evidence",
        "rules": [],
        "clauses": [
            {
                "clause_id": CLAUSE,
                "grades": ["V"],
                "source_anchor": "spec/v1/zh/probe.md#probe",
                "summary": "probe",
                "required_evidence": ["vector_result"],
                "vector_evidence": {
                    "vectors": [VECTOR],
                    "decision_points": [
                        {
                            "id": "published_material_is_refused",
                            "requirement": "Registered published material is refused although the signature verifies.",
                            "vectors": [VECTOR],
                        }
                    ],
                },
            }
        ],
    }


def contract(body: dict | None = None) -> dict:
    return {"sdk_conformance_contract": body or contract_body()}


def claim_fixture(contract_document: dict) -> dict:
    digest = "sha256:" + hashlib.sha256(
        jcs(contract_document["sdk_conformance_contract"])
    ).hexdigest()
    instance = {
        "sdk_name": "probe-sdk",
        "specification_revision": "0" * 39 + "1",
        "contract_digest": digest,
        "clause_claims": [
            {
                "clause_id": CLAUSE,
                "result": "pass",
                "evidence": [
                    {
                        "kind": "vector_result",
                        "evidence_ref": "ci://probe/run/1",
                        "digest": "sha256:" + "44" * 32,
                        "covers_vectors": [VECTOR],
                    }
                ],
            }
        ],
    }
    signature = Ed25519PrivateKey.from_private_bytes(SEED).sign(
        gate.CLAIM_DOMAIN + jcs(instance)
    )
    instance["proof"] = {
        "verification_method": "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"
        "#z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd",
        "signature": b64u(signature),
    }
    wrong = copy.deepcopy(instance)
    wrong["contract_digest"] = "sha256:" + "11" * 32
    wrong_body = {key: value for key, value in wrong.items() if key != "proof"}
    wrong["proof"]["signature"] = b64u(
        Ed25519PrivateKey.from_private_bytes(SEED).sign(
            gate.CLAIM_DOMAIN + jcs(wrong_body)
        )
    )
    return {
        "suite": "sdk_conformance_claim",
        "schema_validation_cases": [
            {"name": "valid", "expect_valid": True, "instance": instance},
            {
                "name": "schema_negative_with_current_binding",
                "expect_valid": False,
                "instance": copy.deepcopy(instance),
            },
            {
                "name": "wrong_binding",
                "expect_valid": True,
                "contract_binding_expect_valid": False,
                "instance": wrong,
            },
            {
                "name": "wrong_signature",
                "expect_valid": True,
                "signature_expect_valid": False,
                "semantic_outcome": "reject",
                "expected_reason_code": "signature_invalid",
                "instance": {
                    **copy.deepcopy(instance),
                    "proof": {
                        **copy.deepcopy(instance["proof"]),
                        "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    },
                },
            },
        ],
    }


class TestMaterialGateTest(unittest.TestCase):
    def run_gates(
        self,
        *,
        registry: dict | None = None,
        vectors: dict | None = None,
        contract_document: dict | None = None,
        fixtures: dict[str, dict] | None = None,
        claim: dict | None = None,
        which: str = "all",
    ) -> list[str]:
        contract_document = contract_document or contract()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = root / "spec" / "v1" / "artifacts"
            for name in ("registry", "fixtures", "profiles"):
                (artifacts / name).mkdir(parents=True)

            def dump(path: Path, body: dict) -> None:
                path.write_text(
                    json.dumps(body, ensure_ascii=False), encoding="utf-8", newline="\n"
                )

            dump(
                artifacts / "registry" / "test-material-registry.json",
                material_registry() if registry is None else registry,
            )
            dump(
                artifacts / "registry" / "vector-registry.json",
                vector_registry() if vectors is None else vectors,
            )
            dump(artifacts / "profiles" / "conformance-profiles.json", contract_document)
            supplied = (
                {KEY_FIXTURE: key_fixture(), CARRIER_FIXTURE: carrier_fixture()}
                if fixtures is None
                else fixtures
            )
            for name, body in supplied.items():
                dump(artifacts / "fixtures" / name, body)
            (root / "tools" / "data").mkdir(parents=True, exist_ok=True)
            dump(
                root / "tools" / "data" / CLAIM_FIXTURE,
                claim_fixture(contract_document) if claim is None else claim,
            )

            lint = Lint()
            with (
                mock.patch.object(gate, "ARTIFACTS", artifacts),
                mock.patch.object(gate, "ROOT", root),
            ):
                if which in ("all", "material"):
                    gate.check_test_material_registry(lint)
                if which in ("all", "evidence"):
                    gate.check_sdk_clause_vector_evidence(lint)
                if which in ("all", "claim"):
                    gate.check_sdk_claim_contract_binding(lint)
            return lint.errors

    def assertRedWith(self, errors: list[str], needle: str) -> None:
        self.assertTrue(any(needle in error for error in errors), errors)

    # ---------------------------------------------------------------- baseline

    def test_the_probe_tree_passes(self) -> None:
        self.assertEqual(self.run_gates(), [])

    def test_the_committed_spec_passes(self) -> None:
        lint = Lint()
        gate.check_test_material_registry(lint)
        gate.check_sdk_clause_vector_evidence(lint)
        gate.check_sdk_claim_contract_binding(lint)
        self.assertEqual(lint.errors, [])

    # ------------------------------------------------- the registry recomputes

    def test_a_rotated_fixture_key_turns_the_gate_red(self) -> None:
        other = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
        body = key_fixture()
        body["public_jwk"]["x"] = b64u(other.public_key().public_bytes_raw())
        errors = self.run_gates(
            fixtures={KEY_FIXTURE: body, CARRIER_FIXTURE: carrier_fixture()}, which="material"
        )
        self.assertRedWith(errors, "does not match the key its recomputation block points at")

    def test_a_row_without_a_recomputation_block_turns_the_gate_red(self) -> None:
        body = material_registry()
        del body["published_signing_material"][0]["recomputation"]
        self.assertRedWith(
            self.run_gates(registry=body, which="material"),
            "must carry a recomputation block",
        )

    def test_a_dangling_recomputation_pointer_turns_the_gate_red(self) -> None:
        body = material_registry()
        body["published_signing_material"][0]["recomputation"]["pointers"] = ["/public_jwk/nope"]
        self.assertRedWith(self.run_gates(registry=body, which="material"), "does not resolve in")

    def test_a_wrong_length_public_key_turns_the_gate_red(self) -> None:
        body = key_fixture()
        body["public_jwk"]["x"] = b64u(PUBLIC_BYTES[:16])
        errors = self.run_gates(
            fixtures={KEY_FIXTURE: body, CARRIER_FIXTURE: carrier_fixture()}, which="material"
        )
        self.assertRedWith(errors, "public key bytes")

    def test_an_unregistered_published_private_key_turns_the_gate_red(self) -> None:
        errors = self.run_gates(
            fixtures={
                KEY_FIXTURE: key_fixture(),
                CARRIER_FIXTURE: carrier_fixture(),
                "probe-extra-fixture.json": key_fixture(),
            },
            which="material",
        )
        self.assertRedWith(errors, "publishes a private signing key but no published_signing_material")

    # --------------------------------------------- the matchers are executable

    def test_a_did_rule_that_stops_matching_its_example_turns_the_gate_red(self) -> None:
        body = material_registry()
        body["reserved_identifiers"][0]["match"]["scid_segment_prefixes"] = ["z6mkother"]
        self.assertRedWith(
            self.run_gates(registry=body, which="material"),
            "examples entry does not match its rule",
        )

    def test_a_trust_domain_rule_widened_to_a_dns_suffix_turns_the_gate_red(self) -> None:
        body = material_registry()
        body["reserved_identifiers"][2]["match"]["values"].append("a.example.net")
        self.assertRedWith(
            self.run_gates(registry=body, which="material"),
            "non_examples entry matches its rule",
        )

    def test_a_key_id_rule_widened_past_its_non_example_turns_the_gate_red(self) -> None:
        body = material_registry()
        body["reserved_identifiers"][1]["match"]["fragment_suffixes"].append("-2026")
        self.assertRedWith(
            self.run_gates(registry=body, which="material"),
            "non_examples entry matches its rule",
        )

    def test_a_key_id_rule_that_stops_matching_its_example_turns_the_gate_red(self) -> None:
        body = material_registry()
        body["reserved_identifiers"][1]["match"]["fragment_suffixes"] = ["-probe"]
        self.assertRedWith(
            self.run_gates(registry=body, which="material"),
            "examples entry does not match its rule",
        )

    def test_dropping_a_reserved_identifier_rule_turns_the_gate_red(self) -> None:
        body = material_registry()
        del body["reserved_identifiers"][2]
        self.assertRedWith(
            self.run_gates(registry=body, which="material"),
            "reserved_identifiers is missing the trust_domain rule",
        )

    # ------------------------------------------- the SDK evidence mapping bites

    def test_a_vector_result_clause_without_a_mapping_turns_the_gate_red(self) -> None:
        body = contract_body()
        del body["clauses"][0]["vector_evidence"]
        self.assertRedWith(
            self.run_gates(contract_document=contract(body), which="evidence"),
            "accepts vector_result but carries no vector_evidence mapping",
        )

    def test_a_non_vector_clause_carrying_a_mapping_turns_the_gate_red(self) -> None:
        body = contract_body()
        body["clauses"][0]["required_evidence"] = ["code_audit"]
        self.assertRedWith(
            self.run_gates(contract_document=contract(body), which="evidence"),
            "does not accept vector_result",
        )

    def test_an_unregistered_vector_turns_the_gate_red(self) -> None:
        body = contract_body()
        body["clauses"][0]["vector_evidence"]["vectors"] = ["ak.vector.probe.absent.v1"]
        self.assertRedWith(
            self.run_gates(contract_document=contract(body), which="evidence"),
            "names an unregistered vector",
        )

    def test_an_inactive_vector_turns_the_gate_red(self) -> None:
        registry = vector_registry()
        registry["vectors"][0]["status"] = "superseded"
        self.assertRedWith(
            self.run_gates(vectors=registry, which="evidence"), "which is not active"
        )

    def test_an_empty_family_expansion_turns_the_gate_red(self) -> None:
        body = contract_body()
        body["clauses"][0]["vector_evidence"]["vectors"] = ["ak.vector.absent.*"]
        self.assertRedWith(
            self.run_gates(contract_document=contract(body), which="evidence"),
            "family expands to nothing",
        )

    def test_a_family_expansion_reaching_an_inactive_member_turns_the_gate_red(self) -> None:
        registry = vector_registry()
        registry["vectors"].append(
            {
                "vector": "ak.vector.probe.other.v1",
                "status": "superseded",
                "domain": "probe",
                "applies_to_fixtures": [CARRIER_FIXTURE],
                "description": "probe",
                "source_refs": [f"spec/v1/artifacts/fixtures/{CARRIER_FIXTURE}"],
            }
        )
        body = contract_body()
        body["clauses"][0]["vector_evidence"]["vectors"] = ["ak.vector.probe.*"]
        self.assertRedWith(
            self.run_gates(vectors=registry, contract_document=contract(body), which="evidence"),
            "which is not active",
        )

    def test_an_empty_decision_point_list_turns_the_gate_red(self) -> None:
        body = contract_body()
        body["clauses"][0]["vector_evidence"]["decision_points"] = []
        self.assertRedWith(
            self.run_gates(contract_document=contract(body), which="evidence"),
            "decision_points must be non-empty",
        )

    def test_duplicate_decision_point_ids_turn_the_gate_red(self) -> None:
        body = contract_body()
        points = body["clauses"][0]["vector_evidence"]["decision_points"]
        points.append(copy.deepcopy(points[0]))
        self.assertRedWith(
            self.run_gates(contract_document=contract(body), which="evidence"),
            "duplicates published_material_is_refused",
        )

    def test_a_placeholder_requirement_turns_the_gate_red(self) -> None:
        body = contract_body()
        body["clauses"][0]["vector_evidence"]["decision_points"][0]["requirement"] = "tbd"
        self.assertRedWith(
            self.run_gates(contract_document=contract(body), which="evidence"),
            "must state the decision in at least",
        )

    def test_a_decision_point_outside_the_clause_vector_set_turns_the_gate_red(self) -> None:
        registry = vector_registry()
        registry["vectors"].append(
            {
                "vector": "ak.vector.probe.other.v1",
                "status": "active",
                "domain": "probe",
                "applies_to_fixtures": [CARRIER_FIXTURE],
                "description": "probe",
                "source_refs": [f"spec/v1/artifacts/fixtures/{CARRIER_FIXTURE}"],
            }
        )
        body = contract_body()
        body["clauses"][0]["vector_evidence"]["decision_points"][0]["vectors"] = [
            "ak.vector.probe.other.v1"
        ]
        self.assertRedWith(
            self.run_gates(vectors=registry, contract_document=contract(body), which="evidence"),
            "which is outside the clause's expanded vector set",
        )

    def test_an_uncarried_vector_turns_the_gate_red(self) -> None:
        registry = vector_registry()
        registry["vectors"][0].pop("applies_to_fixtures")
        registry["vectors"][0]["source_refs"] = ["spec/v1/zh/conformance/conformance-vectors.md"]
        self.assertRedWith(
            self.run_gates(vectors=registry, which="evidence"),
            "which no fixture carries",
        )

    def test_a_carrier_fixture_without_a_runner_turns_the_gate_red(self) -> None:
        body = carrier_fixture()
        del body["runner"]
        self.assertRedWith(
            self.run_gates(
                fixtures={KEY_FIXTURE: key_fixture(), CARRIER_FIXTURE: body}, which="evidence"
            ),
            "declares no runner",
        )

    # ------------------------------------------------------ the claim binding

    def test_a_stale_contract_digest_turns_the_gate_red(self) -> None:
        document = contract()
        claim = claim_fixture(document)
        claim["schema_validation_cases"][0]["instance"]["contract_digest"] = "sha256:" + "11" * 32
        self.assertRedWith(
            self.run_gates(contract_document=document, claim=claim, which="claim"),
            "binds a stale contract_digest",
        )

    def test_a_schema_negative_with_stale_contract_digest_turns_the_gate_red(self) -> None:
        document = contract()
        claim = claim_fixture(document)
        claim["schema_validation_cases"][1]["instance"]["contract_digest"] = "sha256:" + "22" * 32
        self.assertRedWith(
            self.run_gates(contract_document=document, claim=claim, which="claim"),
            "schema_negative_with_current_binding binds a stale contract_digest",
        )

    def test_dedicated_wrong_binding_case_must_really_be_wrong(self) -> None:
        document = contract()
        claim = claim_fixture(document)
        current = claim["schema_validation_cases"][0]["instance"]["contract_digest"]
        case = claim["schema_validation_cases"][2]
        case["instance"]["contract_digest"] = current
        self.assertRedWith(
            self.run_gates(contract_document=document, claim=claim, which="claim"),
            "dedicated wrong-binding case but carries the current digest",
        )

    def test_editing_the_contract_without_resigning_turns_the_gate_red(self) -> None:
        document = contract()
        claim = claim_fixture(document)
        edited = contract()
        edited["sdk_conformance_contract"]["rules"] = ["a new rule"]
        self.assertRedWith(
            self.run_gates(contract_document=edited, claim=claim, which="claim"),
            "binds a stale contract_digest",
        )

    def test_a_signature_that_does_not_verify_turns_the_gate_red(self) -> None:
        document = contract()
        claim = claim_fixture(document)
        claim["schema_validation_cases"][0]["instance"]["sdk_name"] = "renamed-after-signing"
        self.assertRedWith(
            self.run_gates(contract_document=document, claim=claim, which="claim"),
            "its signature does not verify",
        )

    def test_dedicated_wrong_signature_case_must_really_be_wrong(self) -> None:
        document = contract()
        claim = claim_fixture(document)
        valid_signature = claim["schema_validation_cases"][0]["instance"]["proof"]["signature"]
        case = claim["schema_validation_cases"][3]
        case["instance"]["proof"]["signature"] = valid_signature
        self.assertRedWith(
            self.run_gates(contract_document=document, claim=claim, which="claim"),
            "dedicated wrong-signature case but its signature verifies",
        )

    def test_a_claim_fixture_without_a_positive_case_turns_the_gate_red(self) -> None:
        document = contract()
        claim = claim_fixture(document)
        for case in claim["schema_validation_cases"]:
            case["expect_valid"] = False
        self.assertRedWith(
            self.run_gates(contract_document=document, claim=claim, which="claim"),
            "must carry at least one expect_valid case",
        )

    def test_dropping_the_digest_computation_rule_turns_the_gate_red(self) -> None:
        body = contract_body()
        del body["contract_digest_computation"]
        document = contract(body)
        self.assertRedWith(
            self.run_gates(contract_document=document, which="claim"),
            "must state how the digest a claim binds is computed",
        )


if __name__ == "__main__":
    unittest.main()
