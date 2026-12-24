"""Wire-size projections for already authorized and verified protocol transitions."""

import copy
import json
import unittest
from dataclasses import replace

from jsonschema import ValidationError

from tools.artifact_lint.core import ARTIFACTS
from tools.checks.admission_boundaries import (
    Cut, MIB, PEER_OUTER, admit, attachment_segments,
    cleanup_outer_bytes, peer_cleanup_outer, validate_bounded,
)
from tools.generators import regenerate_agent_authority_evidence_fixture as identities
from tools.generators.lib.reference_json import jcs_bytes


def artifact(name):
    return json.loads((ARTIFACTS / name).read_text(encoding="utf-8"))


def request(agent):
    """Build both producer wire shapes with signed fixture identities, without executing MLS."""
    case = artifact("fixtures/agent-authority-evidence-fixture.json")["cases"][0]
    template = artifact("fixtures/mls-cross-station-welcome-replication-fixture.json")[
        "schema_validation_cases"][0]["instance"]
    event = template["event_submission"]["event"]
    controller = identities.CONTROLLER
    at = case["producer_event"]["created_at"]
    method = identities.AGENT_METHOD if agent else identities.CONTROLLER_METHOD
    seed = identities.AGENT_RUNTIME_SEED if agent else identities.CONTROLLER_SEED
    actor = case["producer_event"]["actor_id"] if agent else {
        "kind": "account", "account_id": controller["endpoint"]["bundle"]["account_id"]}
    signed = identities.sign_event(
        dict(kind=event["kind"], scope_ref=event["scope_ref"], created_at=at,
             actor_id=actor, payload=event["payload"]), seed, method, at)
    body = dict(submission_kind="authority_forward", session_anchor_at=at,
                mls_submission=dict(commit_event=signed, welcomes=[]),
                mls_group_state_material=dict(group_info_base64url="YQ", ratchet_tree_base64url="Yg"))
    if agent:
        body["producer_agent_evidence"] = dict(
            endpoint_bundle_id=controller["endpoint"]["endpoint_bundle_id"],
            authenticated_signer_evidence=case["authenticated_signer_evidence"],
            agent_authority_state_evidence=case["evidence"],
            controller_account_gate_attestation=case["controller_account_gate_attestation"],
            authority_resolution=identities.STATION_RESOLUTION)
    else:
        original = identities.controller_evidence()
        commit = template["source_commit"]
        body["endpoint_auth_bundles"] = [controller["endpoint"]]
        revision = {k: commit[k] for k in ("commit_id", "stream_position")}
        auth = dict(event_id=signed["event_id"], verification_method=method,
                    destination_service_id="ak:did_core:web:governor.example",
                    forward_body_digest=identities.sha256_jcs(body),
                    authorization_ref=dict(revision, event_id=controller["authorize_event"]["event_id"],
                                           stream_ref=commit["stream_ref"]),
                    revision=revision, governance_generation="0", accepted_at=at)
        body["service_resolutions"] = [original["service_resolution"]]
        body["producer_device_evidence"] = dict(
            endpoint_liveness_attestation=original["endpoint_liveness_attestation"],
            service_resolution_index=0, event_authorization=auth)
    return copy.deepcopy(body)


class CapacityTests(unittest.TestCase):
    def test_verified_shapes(self):
        for agent in (False, True):
            body = request(agent)
            size = peer_cleanup_outer(body)
            self.assertEqual(size, len(jcs_bytes(body))
                             - len(jcs_bytes(body["mls_submission"]["commit_event"]))
                             - len(jcs_bytes(body["mls_group_state_material"])))
            self.assertLess(size, PEER_OUTER)

    def test_peer_reserve_is_route_wide(self):
        contract = artifact("registry/contract-registry.json")["content_encryption_contract"]["peer_mls_cleanup"]
        self.assertEqual(contract["max_outer_canonical_bytes"], PEER_OUTER)
        self.assertEqual(contract["max_request_canonical_bytes"], 8 * MIB)
        self.assertEqual(contract["max_producer_bundle_entries"], 1)
        self.assertEqual(contract["reserved_routes"], ["human_device", "owned_agent"])
        for agent in (False, True):
            body = request(agent)
            cut = Cut(2, 2, 700, 2000, 300, 512, 1024, 2048, True)
            actual = (1000,) * 7
            self.assertLess(peer_cleanup_outer(body), PEER_OUTER)
            self.assertEqual(admit(None, cut, actual), "accepted")
            self.assertEqual(cut.single()[4] - cut.single()[3], PEER_OUTER - cut.self_outer)
            self.assertEqual(replace(cut, has_peer=False).single()[4], 0)
        large = replace(cut, tree=3800000, info=850000)
        exact = replace(large, event=large.event + 8*MIB - large.single()[4])
        self.assertEqual(exact.single()[4], 8*MIB)
        self.assertEqual(admit(None, exact, actual), "accepted")
        over = replace(exact, event=exact.event + 1)
        self.assertEqual(admit(None, over, actual), "failed_precondition")
        self.assertEqual(admit(None, over, exact.single(), pure_cleanup=True), "accepted")
        self.assertEqual(admit(None, over, over.single(), pure_cleanup=True), "payload_too_large")

    def test_schema_limits_at_exact_jcs_size(self):
        self.assertEqual(cleanup_outer_bytes(PEER_OUTER + 800, 500, 300), PEER_OUTER)
        with self.assertRaisesRegex(ValueError, "payload_too_large"):
            cleanup_outer_bytes(PEER_OUTER + 801, 500, 300)
        # Exercise each length predicate independently. Structural maxima may be smaller.
        for file, name, limit in (
            ("did-binding-contracts", "normalized_did_document", 262144),
            ("identity-resolution", "webvh_method_history_evidence", MIB),
            ("identity-resolution", "authenticated_service_resolution", 1376256),
            ("endpoint-auth-bundle", "bundle_entry", 262144),
            ("account-device-signer-evidence", "forward_account_device_signer_evidence", 65536),
            ("agent-authority-evidence", "agent_producer_evidence", 1802240),
        ):
            schema = artifact(f"schemas/{file}.schema.json")["$defs"][name]
            key = "x-arkret-max-canonical-bytes"
            self.assertEqual(schema[key], limit)
            text = "é" + "a" * (limit - 4)
            validate_bounded(text, {key: schema[key]})
            with self.assertRaisesRegex(ValidationError, "payload_too_large"):
                validate_bounded(text + "a", {key: schema[key]})

    def test_nested_proof_and_dictionary(self):
        for agent in (True, False):
            body = request(agent)
            resolution = (body["producer_agent_evidence"]["authority_resolution"]
                          if agent else body["service_resolutions"][0])
            doc = resolution["normalized_did_document"]
            doc["contexts"] = ["a" * 262144]
            with self.assertRaisesRegex(ValidationError, "payload_too_large"):
                peer_cleanup_outer(body)
        peer = artifact("schemas/authority-commit-operations.schema.json")["$defs"]["peer_submit_request_body"]
        rule, = [r for r in peer["allOf"] if "endpoint_auth_bundles" in
                 r.get("then", {}).get("properties", {})]
        candidate = dict(submission_kind="authority_forward", mls_submission={},
                         endpoint_auth_bundles=[{}, {}])
        with self.assertRaises(ValidationError):
            validate_bounded(candidate, rule)
        validate_bounded(dict(candidate, mls_add_claim_sources=[{}]), rule)
        self.assertNotIn("maxItems", artifact("schemas/endpoint-auth-bundle.schema.json")["$defs"]["dictionary"])

    def test_stream_descriptor_limits(self):
        self.assertEqual(attachment_segments(0, 1024), 1)
        for segment in (1024, 8 * MIB):
            self.assertEqual(attachment_segments(segment * MIB, segment), MIB)
            with self.assertRaisesRegex(ValueError, "segment_bounds_invalid"):
                attachment_segments(segment * MIB + 1, segment)
        cases = artifact("fixtures/blob-stream-aead-fixture.json")["cases"]
        for row in next(case for case in cases if case.get("declared_only"))["cases"]:
            self.assertEqual(row["expected"]["error_code"], "schema_violation")
            with self.assertRaisesRegex(ValueError, row["expected"]["reason_code"]):
                attachment_segments(row["declared"]["size_bytes"], row["declared"]["segment_bytes"])
        descriptor = artifact("fixtures/blob-content-key-fixture.json")["descriptor_cases"][0]["descriptor"]
        schema = {"$ref": "https://arkret.org/v1/schemas/blob.schema.json#/$defs/encrypted_attachment"}
        validate_bounded(descriptor, schema)
        for key, value in (("nonce", "AA"), ("nonce_prefix", "AA"), ("segment_count", 1),
                           ("ciphertext_digest", "sha256:" + "0" * 64)):
            with self.assertRaises(ValidationError):
                validate_bounded(dict(descriptor, **{key: value}), schema)
