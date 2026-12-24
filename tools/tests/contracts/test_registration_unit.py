"""Check the signed Human registration unit after native anchor verification."""

from copy import deepcopy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import ValidationError

from tools.artifact_lint.core import schema_validator
from tools.artifact_lint.fixtures import base58btc_decode
from tools.generators.generate_published_did_registration_fixture import digest, request_digest, jcs
from tools.generators.lib.content_history import unb64
from tools.tests.contracts.test_security_event_vectors import verify_event
from tools.tests.contracts.test_transcript_descriptors import ART, document


def key(multikey):
    raw = base58btc_decode(multikey.removeprefix("z"))
    if raw[:2] != bytes.fromhex("ed01"):
        raise ValueError("expected Ed25519")
    return Ed25519PublicKey.from_public_bytes(raw[2:])


def partition(request):
    if "published_identity" in request:
        return request["published_identity"], request["proof"], "ak.account_registration_control_proof.v1"
    unit = request["identity_creation"]
    return unit, unit["control_proof"], "ak.identity_creation_control_proof.v1"


def accept(request, writes):
    schema_validator(ART / "schemas/account-operations.schema.json",
                     "#/$defs/account_register_request_body").validate(request)
    unit, proof, domain = partition(request)
    events = unit["pcr_genesis_unit"]["events"]
    create, authorize, policy = events
    genesis = create["payload"]["object"]
    device = authorize["payload"]
    descriptor = genesis["founding_device_descriptor"]
    root_id = unit["principal_registration_anchor"]["log_entries"][-1]["parameters"]["updateKeys"][0]
    root = key(root_id)
    realm = create["event_id"].replace("ak:event:", "ak:realm:")
    method = genesis["initial_resolution"]["did"] + "#" + descriptor["device_id"]
    if (create["producer_proof"]["verification_method"] != f"did:key:{root_id}#{root_id}"
            or proof["pcr_realm_id"] != realm or proof["audience_id"] != genesis["governance_station_id"]
            or unit["initial_session"]["audience_id"] != proof["audience_id"]
            or proof["genesis_unit_kinds"] != [e["kind"] for e in events]
            or proof["realm_create_payload_digest"] != digest(create["payload"])
            or descriptor["founding_authorize_payload_digest"] != digest(device)
            or proof["founding_authorize_payload_digest"] != digest(device)
            or proof["initial_session_request_digest"] != digest(unit["initial_session"])):
        raise ValueError("root commitment")
    for event in (authorize, policy):
        if (event["scope_ref"] != dict(kind="realm", realm_id=realm)
                or event["actor_id"] != create["actor_id"]
                or event["producer_proof"]["verification_method"] != method
                or any(ref["id"] in (create["event_id"], authorize["event_id"])
                       for ref in event.get("semantic_refs", []))):
            raise ValueError("scope, predecessor or signer")
    candidate = key(descriptor["device_public_key_did"].removeprefix("did:key:"))
    value = policy["payload"]["value"]
    signature = value["signature_proof"]
    projection = device["account_generation_certificate"]["initial_recovery_policy"]
    if (signature["verification_method"] != method or digest(value) != projection["policy_digest"]
            or any(value.get(name) != projection[name] for name in
                   ("policy_revision", "methods", "cooldown_ms", "not_before", "expires_at"))):
        raise ValueError("policy binding")
    candidate.verify(unb64(signature["signature"]), b"ak.identity.recovery_policy.signature.v1\n"
                     + jcs({k: v for k, v in value.items() if k != "signature_proof"}))
    for event, signer in zip(events, (root, candidate, candidate), strict=True):
        verify_event(event, signer)
    if "published_identity" in request and request_digest(request) != proof["request_canonical_digest"]:
        raise ValueError("request digest")
    root.verify(unb64(proof["signature"]), domain.encode() + b"\n"
                + jcs({k: v for k, v in proof.items() if k != "signature"}))
    writes.update(realm=realm, positions=list(range(len(events))), device=descriptor, policy=value,
                  resolution=genesis["initial_resolution"], generation=1, receipt=digest(request))


class RegistrationUnit(unittest.TestCase):
    def test_no_backward_commitment(self):
        fixture = document("fixtures/pcr-genesis-fixture.json")
        for candidate in (fixture["founding_device_descriptor"], fixture["device_possession"]["canonical_object"],
                          document("fixtures/published-did-registration-fixture.json")["request"]
                          ["published_identity"]["pcr_genesis_unit"]["events"][0]["payload"]):
            for forbidden in (b'"pcr_realm_id"', b'"event_id"', b'"envelope_digest"'):
                self.assertNotIn(forbidden, jcs(candidate))

    def test_atomic_registration(self):
        fixture = document("fixtures/pcr-genesis-fixture.json")
        mutations = [r for r in fixture["mutation_cases"] if r["case_id"].startswith("registration_")
                     or r.get("mutation") in ("missing_policy", "did:key")]
        self.assertEqual(len(mutations), 17)
        for row in document("fixtures/published-did-registration-fixture.json")["schema_validation_cases"][:2]:
            request = row["instance"]
            state = {}
            accept(request, state)
            self.assertEqual(state["positions"], [0, 1, 2])
            self.assertEqual(state["positions"], fixture["unit_contract"]["stream_positions"])
            self.assertNotIn("session", state)
            for mutation in mutations:
                with self.subTest(branch=row["name"], mutation=mutation["case_id"]):
                    bad = deepcopy(request)
                    unit, proof, _ = partition(bad)
                    events = unit["pcr_genesis_unit"]["events"]
                    change = mutation["mutation"]
                    if change == "missing_policy":
                        events.pop()
                    else:
                        values = {
                            "did:key": events[1]["payload"]["device_public_key_did"],
                            "root_method": events[0]["producer_proof"]["verification_method"],
                            "root_policy_method": events[0]["producer_proof"]["verification_method"],
                            "core_fragment": proof["principal_id"] + "#" + events[1]["payload"]["device_id"],
                            "executor": events[0]["actor_id"],
                            "predecessor": [dict(id=events[0]["event_id"], role="bootstrap_genesis", critical=True)],
                            "extra_certificate": {}, "mismatched_policy": 1,
                            "wrong_external_realm": "ak:realm:" + "A" * 44, "wrong_realm": "ak:realm:" + "B" * 44,
                        }
                        obj = dict(genesis_unit=unit["pcr_genesis_unit"], control_proof=proof)
                        *parts, field = mutation["field"].replace("[", ".").replace("]", "").split(".")
                        for part in parts:
                            obj = obj[int(part) if part.isdigit() else part]
                        obj[field] = values[change]
                    writes = {}
                    self.assertEqual(mutation["expected"], "reject_zero_writes")
                    with self.assertRaises((ValueError, ValidationError)):
                        accept(bad, writes)
                    self.assertEqual(writes, {})
