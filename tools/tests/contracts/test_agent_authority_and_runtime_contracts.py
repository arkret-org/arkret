from __future__ import annotations

import sys
import unittest


# --- Suite section: test_policy_publication ---
"""Signed recovery publications must satisfy both Event and self-submit schemas."""
import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.artifact_lint.collaboration_and_mls import verify_producer
from tools.artifact_lint.core import ARTIFACTS, schema_validator
from tools.generators.lib import recovery_commit_kat as kat


def validator(name, pointer="#"):
    return schema_validator(ARTIFACTS / "schemas" / (name + ".schema.json"), pointer)


def publication(previous=None):
    device = Ed25519PrivateKey.from_private_bytes(kat.SEED)
    revision = 1 if previous is None else 2
    policy = dict(schema="ak.schema.recovery_policy.v1", policy_id=kat.POLICY,
                  account_id=kat.ACCOUNT, policy_revision=revision,
                  supersedes_id=None if previous is None else previous["policy_id"],
                  trust_domain="ak:trust_domain:single-submit-recovery",
                  issued_at=kat.T, methods=[{"kind": "did_root"}])
    signature = device.sign(b"ak.identity.recovery_policy.signature.v1\n" + kat.jcs(policy))
    policy["signature_proof"] = dict(verification_method=kat.VM, signature_algorithm="Ed25519",
                                     signature=kat.b64u(signature))
    payload = dict(policy_id=kat.POLICY, value=policy)

    def projection(value):
        return dict(policy_revision=value["policy_revision"], policy_digest=kat.digest(value),
                    custody_mode="self_custodial", methods=value["methods"], cooldown_ms=0,
                    not_before=value["issued_at"], expires_at=None)

    if previous:
        root = Ed25519PrivateKey.from_private_bytes(bytes(range(65, 97)))
        cert = dict(account_id=kat.ACCOUNT, device_generation=1,
                    previous_policy_digest=kat.digest(projection(previous)), policy=projection(policy),
                    authority_proof=dict(method="did_root", signer_kids=[kat.METHOD_DID + "#root"],
                                         device_witnesses=[]))
        message = b"ak.endpoint_auth.recovery_policy_cert.v1\n" + kat.jcs(cert)
        cert["authority_proof"]["signatures"] = [kat.b64u(root.sign(message))]
        payload["recovery_policy_certificate"] = cert
    event = kat.signed_event("ak.policy.set", payload)
    authority = Ed25519PrivateKey.from_private_bytes(kat.SERVICE_SEED)
    core = dict(approval_nonce="019ba000-0000-7000-8000-000000000007", account_id=kat.ACCOUNT,
                session_grant_ref=dict(issuer_id=kat.ACCOUNT["station_id"],
                                       id="ak:session_grant:019ba000-0000-7000-8000-000000000006"),
                device_id=kat.DEVICE, holder_jkt="A" * 43, issued_at=kat.T,
                expires_at="2026-11-14T12:01:00.000Z", verification_method=kat.SERVICE_VM,
                target=dict(realm_id=kat.REALM, event_id=event["event_id"], event_digest=kat.digest(event)))
    signing = b"ak.recovery_policy_approval.signature.v1\n" + kat.jcs(core)
    signature = kat.b64u(authority.sign(signing))
    return dict(event=event, recovery_policy_approval=dict(core=core, signature=signature))


class PolicyPublicationTest(unittest.TestCase):
    def test_publication_and_transport(self):
        envelope = validator("event-envelope")
        submit = validator("authority-commit-operations", "#/$defs/self_submit_request_body")
        initial = publication()
        successor = publication(initial["event"]["payload"]["value"])
        key = kat.b64u(Ed25519PrivateKey.from_private_bytes(kat.SEED).public_key().public_bytes_raw())
        for body in (initial, successor):
            event = body["event"]
            verify_producer(event, key)
            envelope.validate(event)
            submit.validate(body)
            self.assertFalse(submit.is_valid({"event": event}))
        cert = successor["event"]["payload"]["recovery_policy_certificate"]
        for field in ("null", "alias", "nested", "cas", "malformed"):
            changed = copy.deepcopy(successor)
            payload = changed["event"]["payload"]
            del payload["recovery_policy_certificate"]
            if field == "null":
                payload["recovery_policy_certificate"] = None
            elif field == "alias":
                payload["policy_cert"] = cert
            elif field == "nested":
                payload["value"]["recovery_policy_certificate"] = cert
            elif field == "cas":
                payload["expected_commit_id"] = None
            else:
                payload["recovery_policy_certificate"] = {}
            self.assertFalse(envelope.is_valid(changed["event"]), field)
            self.assertFalse(submit.is_valid(changed), field)
        del successor["event"]["payload"]["recovery_policy_certificate"]
        with self.assertRaisesRegex(ValueError, "Event ID"):
            verify_producer(successor["event"], key)

    def test_search_interval(self):
        search = validator("query", "#/$defs/search_request_body")
        for interval in ({"not_before": kat.T}, {"expires_at": kat.END},
                         {"not_before": kat.T, "expires_at": kat.END}):
            search.validate(dict(query="abc", time_range=interval))
        for interval in ({}, {"not_before": None}, {"expires_at": 0}, {"start": kat.T}):
            self.assertFalse(search.is_valid(dict(query="abc", time_range=interval)))

    def test_closed_grant_members(self):
        for path, value in (("recurrence", {"frequency": "daily"}),
                            ("condition", {"kind": "always"}),
                            ("required_claims/items", dict(claim_kind="role",
                                                          issuer_id=kat.ACCOUNT["station_id"],
                                                          value_constraints={"role": "manager"}))):
            member = validator("grant-constraint", "#/properties/" + path)
            member.validate(value)
            self.assertFalse(member.is_valid(dict(value, unknown=True)))

    def test_bundle_rejects_missing_identity_and_receipts(self):
        prefix = "#/properties/identity/properties/"
        for pointer in (prefix + "identity", prefix + "registration_receipt",
                        "#/properties/receipt_chains/items"):
            checked = validator("service-identity-bundle", pointer)
            self.assertFalse(checked.is_valid({}))
            self.assertFalse(checked.is_valid({"private_key": "forbidden"}))


# --- Suite section: check_agent_direct_authorization_schema ---
"""Validate Agent admission claims and projection schemas."""

import json
import unittest
from pathlib import Path

CHECK_AGENT_DIRECT_AUTHORIZATION_SCHEMA_ROOT = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def read(path):
    return json.loads((CHECK_AGENT_DIRECT_AUTHORIZATION_SCHEMA_ROOT / path).read_text(encoding="utf-8"))


class AgentDirectAuthorizationSchemaTest(unittest.TestCase):
    def test_submissions_use_separate_claim_and_signed_control_cas(self):
        dto = read("schemas/service-operation-dtos.schema.json")["$defs"]["EventAdmissionSubmission"]
        authorize = read("schemas/event-payload.schema.json")["$defs"]["agent_key_authorize_payload"]
        self.assertIn("agent_runtime_key_claim", dto["properties"])
        self.assertIn("expected_control_commit_id", authorize["required"])
        self.assertNotIn("agent_runtime_key_claim", authorize["properties"])
        self.assertFalse(dto["additionalProperties"])
        self.assertNotIn("expected_commit_id", dto["properties"])

    def test_read_projections_have_exact_discriminators(self):
        defs = read("schemas/agent-operations.schema.json")["$defs"]
        branches = defs["agent_get_response_body"]["oneOf"]
        projected = [defs[branch["$ref"].split("/")[-1]] for branch in branches]
        self.assertEqual([branch["properties"]["projection_kind"]["const"] for branch in projected],
                         ["controller", "issuer", "runtime_self"])
        for branch in projected:
            self.assertIn("projection_kind", branch["required"])
            self.assertFalse(branch["additionalProperties"])

    def test_issuer_history_and_current_presence(self):
        from itertools import combinations
        from tools.tests.contracts.test_http_admission_and_continuation import validator
        from tools.generators import regenerate_agent_authority_evidence_fixture as ids

        sample = read("fixtures/agent-authority-evidence-fixture.json")["cases"][0]
        state = sample["evidence"]["state"]
        authorization = state["key_authorization_event"]
        commit = next(c for c in state["commits"] if c["event_id"] == authorization["event_id"])
        authority = state["authorization"]
        birth = dict(provision_event_id=ids.CONTROLLER["authorize_event"]["event_id"],
                     genesis_event_id=state["pcr_genesis_event"]["event_id"],
                     requested_scope_digest="sha256:" + "a" * 64)
        view = dict(projection_kind="issuer", agent_account_id=sample["producer_event"]["actor_id"]["account_id"],
                    controller_account_id=ids.CONTROLLER["endpoint"]["bundle"]["account_id"],
                    principal_control_realm_id=authorization["scope_ref"]["realm_id"],
                    control_commit_id=commit["commit_id"], lifecycle="active", verified_birth=birth)
        triple = dict(current_key_authorization=dict(event=authorization, commit=commit),
                      current_signer_evidence=dict(authenticated_signer_evidence=sample["authenticated_signer_evidence"]),
                      current_effective_expires_at="2026-09-25T00:00:00.000Z")
        validate = validator("schemas/agent-operations.schema.json#/$defs/agent_get_response_body")
        for status in ("active", "paused", "deactivated"):
            validate.validate(dict(view, lifecycle=status))
        for size in (1, 2):
            for subset in combinations(triple, size):
                self.assertFalse(validate.is_valid(dict(view, **{k: triple[k] for k in subset})))
        unknown = dict(authorization_event_id=authorization["event_id"], status="unknown")
        known = dict(unknown, status="current", public_key=authority["public_key"],
                     verification_method=authority["public_key"]["verification_method"],
                     accepted_at=commit["committed_at"], effective_expires_at=triple["current_effective_expires_at"])
        validate.validate(dict(view, evaluated_authorization=unknown))
        for status in ("revoked", "generation_fenced", "superseded", "expired"):
            validate.validate(dict(view, evaluated_authorization=dict(known, status=status)))
        for invalid in (None, known, dict(unknown, public_key=known["public_key"]), dict(known, status="other")):
            self.assertFalse(validate.is_valid(dict(view, evaluated_authorization=invalid)))
        active = dict(view, **triple, evaluated_authorization=known)
        validate.validate(active)
        self.assertFalse(validate.is_valid(dict(active, current_key_authorization={"commit": commit})))
        self.assertFalse(validate.is_valid(dict(active, evaluated_authorization=dict(known, status="expired"))))
        for name in ("agent_controller_view", "agent_runtime_self_view"):
            self.assertNotIn("evaluated_authorization", read("schemas/agent-operations.schema.json")["$defs"][name]["properties"])

    def test_runtime_requires_one_uncached_owner_chain_and_full_source(self):
        defs = read("schemas/agent-operations.schema.json")["$defs"]
        runtime = defs["agent_runtime_self_view"]
        fields = runtime["properties"]
        self.assertEqual(set(runtime["required"]), set(fields))
        self.assertEqual(fields["current_key_authorization"]["$ref"],
                         defs["agent_issuer_view"]["properties"]["current_key_authorization"]["$ref"])
        self.assertEqual(fields["endpoint_bundle_ref"]["$ref"],
                         "./common-ids.schema.json#/$defs/endpoint_bundle_ref")
        bundles = fields["endpoint_auth_bundles"]
        self.assertEqual(bundles["$ref"], "./endpoint-auth-bundle.schema.json#/$defs/dictionary")
        self.assertEqual(bundles["maxItems"], 1)
        self.assertEqual(read("schemas/endpoint-auth-bundle.schema.json")["$defs"]["dictionary"]["minItems"], 1)
        delivery = defs["agent_runtime_connection_config"]
        self.assertEqual(len(delivery["required"]), 8)
        self.assertEqual(set(delivery["properties"]), set(delivery["required"]))
        self.assertFalse(delivery["additionalProperties"])


# --- Suite section: check_agent_runtime_contract ---
"""Mutation coverage for the closed carrier and action-time current boundary."""
import copy
import json
import unittest
from unittest.mock import patch
from tools.artifact_lint import identity_and_authz as contract


class AgentRuntimeContractTest(unittest.TestCase):
    def check_mutation(self, mutate):
        original = contract.load_json

        def mutated(lint, path):
            value = copy.deepcopy(original(lint, path))
            mutate(path.name, value)
            return value

        with patch.object(contract, 'load_json', mutated):
            lint = contract.Lint()
            contract.check_agent_runtime_contract(lint)
        self.assertTrue(lint.errors)

    def test_committed_contract(self):
        lint = contract.Lint()
        contract.check_agent_runtime_contract(lint)
        self.assertEqual(lint.errors, [])

    def test_membership_discovery_withholds_private_fields_and_unseen_removals(self):
        def mutate(name, fixture):
            if name == 'client-sync-fixture.json':
                cases = fixture['agent_membership_discovery']['cases']
                cases[0]['realm_list_changes']['upserts'][0]['title'] = 'private title'
        self.check_mutation(mutate)

        def disclose_unseen(name, fixture):
            if name == 'client-sync-fixture.json':
                cases = fixture['agent_membership_discovery']['cases']
                cases[1]['realm_list_changes']['removals'] = cases[2]['realm_list_changes']['removals']
        self.check_mutation(disclose_unseen)

    def test_missing_commit_bundle_or_dependency_is_rejected(self):
        original = contract.load_json
        for field in ('commits', 'authority_bundle', 'signer_dependencies'):
            def mutated(lint, path):
                value = copy.deepcopy(original(lint, path))
                if path.name == 'agent-authority-evidence.schema.json':
                    value['$defs']['agent_authority_state']['required'].remove(field)
                return value
            with patch.object(contract, 'load_json', mutated):
                lint = contract.Lint()
                contract.check_agent_runtime_contract(lint)
                self.assertTrue(lint.errors, field)

    def test_current_inputs_are_independent(self):
        fixture = json.loads((contract.ARTIFACTS / 'fixtures/agent-participation-fixture.json').read_text(encoding='utf-8'))
        valid = fixture['runtime_access_cases'][0]
        self.assertTrue(contract.participation_allows(valid))
        for key in ('same_station', 'current_selection', 'complete_governance_cut', 'exact_binding', 'selection_bit', 'ceiling_bit'):
            changed = dict(valid, **{key: False})
            self.assertFalse(contract.participation_allows(changed), key)
        for source in ('session_overlay', 'session_active', 'portable_authority_state'):
            self.assertFalse(contract.participation_allows(dict(valid, selection_source=source)))

    def test_revocation_does_not_depend_on_runtime_delivery(self):
        for field in ('owner_direct_submission_requires_runtime_overlay', 'revocation_requires_notification', 'known_revocation_allows_unknown_write_replay'):
            with self.subTest(field=field):
                def mutate(name, document, field=field):
                    if name == 'contract-registry.json':
                        document['did_evidence_boundary_registry']['agent_participation_runtime_contract'][field] = True
                self.check_mutation(mutate)

    def test_reply_contract_mutations_are_rejected(self):
        fixture = contract.load_json(contract.Lint(), contract.ARTIFACTS / 'registry/contract-registry.json')
        product = fixture['did_evidence_boundary_registry']['agent_participation_runtime_contract']['product_configuration']
        for key, value in product.items():
            with self.subTest(field=key):
                def mutate(name, document, key=key, value=value):
                    if name == 'contract-registry.json':
                        row = document['did_evidence_boundary_registry']['agent_participation_runtime_contract']['product_configuration']
                        row[key] = not value if isinstance(value, bool) else 'unsupported'
                self.check_mutation(mutate)

    def test_each_reply_decision_has_a_negative_mutation(self):
        fixture = contract.load_json(contract.Lint(), contract.ARTIFACTS / 'fixtures/agent-participation-fixture.json')
        matrix = fixture['reply_configuration_contract']
        for table in ('authorization_cases', 'setup_cases', 'readiness_cases', 'recovery_cases'):
            for index, case in enumerate(matrix[table]):
                with self.subTest(table=table, case=case['name']):
                    def mutate(name, document, table=table, index=index):
                        if name == 'agent-participation-fixture.json':
                            row = document['reply_configuration_contract'][table][index]
                            row['expected'] = not row['expected'] if isinstance(row['expected'], bool) else 'unsupported'
                    self.check_mutation(mutate)

    def test_reply_contract_flags_are_boolean(self):
        for value in (0, 1, None):
            with self.subTest(value=value):
                def mutate(name, document, value=value):
                    if name == 'contract-registry.json':
                        document['did_evidence_boundary_registry']['agent_participation_runtime_contract']['product_configuration']['reuse_active_bound_grant'] = value
                self.check_mutation(mutate)

    def test_omitted_or_duplicate_reply_boundaries_are_rejected(self):
        for table in ('authorization_cases', 'setup_cases', 'readiness_cases', 'recovery_cases'):
            for duplicate in (False, True):
                with self.subTest(table=table, duplicate=duplicate):
                    def mutate(name, document, table=table, duplicate=duplicate):
                        if name == 'agent-participation-fixture.json':
                            cases = document['reply_configuration_contract'][table]
                            if duplicate:
                                cases[-1] = copy.deepcopy(cases[0])
                            else:
                                cases.pop()
                    self.check_mutation(mutate)

    def test_reply_fixture_cannot_bind_an_unregistered_contract(self):
        def mutate(name, document):
            if name == 'agent-participation-fixture.json':
                document['reply_configuration_contract']['registry_ref'] = 'local-private-authority'
        self.check_mutation(mutate)


# --- Suite section: test_agent_birth_identity ---
"""Agent birth identity, service types and runtime key selection."""


import json
import sys
import unittest
from pathlib import Path

TEST_AGENT_BIRTH_IDENTITY_ROOT = Path(__file__).resolve().parents[3]
if str(TEST_AGENT_BIRTH_IDENTITY_ROOT) not in sys.path:
    sys.path.insert(0, str(TEST_AGENT_BIRTH_IDENTITY_ROOT))

from tools.checks.check_contact_round_kat import check_repository as check_session_grant_kat

TEST_AGENT_BIRTH_IDENTITY_ARTIFACTS = TEST_AGENT_BIRTH_IDENTITY_ROOT / "spec" / "v1" / "artifacts"


class AgentBirthIdentityTest(unittest.TestCase):
    def test_registered_service_types_and_subjects(self) -> None:
        contract = json.loads((TEST_AGENT_BIRTH_IDENTITY_ARTIFACTS / "registry" / "contract-registry.json").read_text(encoding="utf-8"))
        did_reg = contract["did_document_contract_registry"]
        service_types = {row["type"]: row for row in did_reg["arkret_service_types"]}
        self.assertEqual(set(service_types), {"ArkretService", "ArkretGovernanceService"})
        self.assertNotIn("agent", service_types["ArkretService"]["subjects"])
        for member in did_reg["known_members"]:
            self.assertNotIn("agent", member["subjects"], member["source_member"])

    def test_pcr_profile_binds_agent_provision(self) -> None:
        profiles = json.loads((TEST_AGENT_BIRTH_IDENTITY_ARTIFACTS / "profiles" / "conformance-profiles.json").read_text(encoding="utf-8"))
        pcr_invariants = "\n".join(
            profiles["profile_requirements"]["ak.profile.principal_control_realm.v1"]["binding_invariants"]
        )
        self.assertIn("ak.agent.provision", pcr_invariants)

    def test_agent_fixtures_use_birth_did_key_and_non_birth_runtime_selector(self) -> None:
        # 1. agent-mls-keypackage-authorization-fixture.json
        mls_auth = json.loads(
            (TEST_AGENT_BIRTH_IDENTITY_ARTIFACTS / "fixtures" / "agent-mls-keypackage-authorization-fixture.json").read_text(encoding="utf-8")
        )
        cases = {row["case_id"]: row for row in mls_auth["cases"]}
        pos = cases["current_agent_authorization_is_accepted"]
        self.assertTrue(pos["agent_id"].startswith("ak:did_core:key:"))
        self.assertTrue(pos["current_verification_method"].startswith("did:key:"))
        base, _, frag = pos["current_verification_method"].partition("#")
        self.assertNotEqual(frag, base.removeprefix("did:key:"))
        self.assertEqual(cases["birth_key_fragment_as_runtime_key_is_rejected"]["expected"]["decision"], "rejected")
        self.assertEqual(cases["retired_webvh_agent_identity_is_rejected"]["expected"]["decision"], "rejected")

        # 2. session-grant-issuance-fixture.json
        self.assertEqual(check_session_grant_kat(), [])
        sg = json.loads((TEST_AGENT_BIRTH_IDENTITY_ARTIFACTS / "fixtures" / "session-grant-issuance-fixture.json").read_text(encoding="utf-8"))
        agent_vec = next(v for v in sg["accepted_vectors"] if v["name"] == "agent_runtime")
        self.assertTrue(agent_vec["metadata"]["account_id"]["principal_id"].startswith("ak:did_core:key:"))
        self.assertTrue(agent_vec["metadata"]["holder_binding"]["verification_method"].startswith("did:key:"))
        self.assertTrue(sg["agent_initial_proof"]["request"]["agent_account_id"]["principal_id"].startswith("ak:did_core:key:"))

        # 3. keypackage-lifecycle-fixture.json
        kl = json.loads((TEST_AGENT_BIRTH_IDENTITY_ARTIFACTS / "fixtures" / "keypackage-lifecycle-fixture.json").read_text(encoding="utf-8"))
        agent_sel = next(r for r in kl["unsigned_selector_transcripts"] if r["branch"] == "agent")
        self.assertTrue(agent_sel["unsigned_request"]["target_agent_account_id"]["principal_id"].startswith("ak:did_core:key:"))
        self.assertTrue(agent_sel["unsigned_request"]["target_agent_verification_method"].startswith("did:key:"))

        # 4 & 5. keypackage-write-transcript-fixture.json & recovery-transcript-fixture.json
        for name in ("keypackage-write-transcript-fixture.json", "recovery-transcript-fixture.json"):
            doc = json.loads((TEST_AGENT_BIRTH_IDENTITY_ARTIFACTS / "fixtures" / name).read_text(encoding="utf-8"))
            self.assertTrue(doc["test_key"]["kid"].startswith("did:key:"), name)


# --- Suite section: test_agent_birth_scope_contract ---
"""Verify Agent birth requested_scope disclosure and Contact Agent producer history."""


import base64
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.checks.identity_clock import signed_window
from tools.generators.lib.native_proof import Ed25519PublicKey

from tools.artifact_lint import core
from tools.checks.check_contact_round_kat import b64u, canonical_json, decode_did_key_ed25519_raw32, project_did_core, unb64u


TEST_AGENT_BIRTH_SCOPE_CONTRACT_ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
REQUESTED_SCOPE_DOMAIN = "ak.agent.requested_scope_commitment.v1"
CONTACT_CARRIERS = ("request", "response", "reject", "lineage_advance", "tombstone")


_consumption = Lock()


def requested_scope_digest(agent_id: str, controller_id: str, scope: dict) -> str:
    payload = canonical_json({"kind": REQUESTED_SCOPE_DOMAIN, "agent_id": agent_id,
                              "controller_principal_id": controller_id, "requested_scope": scope}).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def parse_ts(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)


def verify_private_birth_scope_disclosure(
    *,
    validator,
    disclosure: dict,
    controller_public_key: Ed25519PublicKey,
    verified_birth_source: dict | None,
    source_channel: str,
    transport_confidential: bool,
    expected_verifier_id: str,
    expected_audience: str,
    expected_request_id: str,
    expected_challenge: str,
    consumed_tuples: set[tuple[str, str, str]],
    now: datetime,
    current_methods: set[str],
) -> tuple[str, str]:
    """Verify §16 private birth scope disclosure without any public Agent DID Document."""
    if not transport_confidential:
        return ("reject", "public_or_non_confidential_channel_forbidden")
    if source_channel != "registered_verifier_birth_binding":
        return ("reject", "unauthorized_birth_commitment_source")
    if verified_birth_source is None:
        return ("reject", "missing_verified_birth_source")
    if not validator.is_valid(disclosure):
        return ("reject", "schema_violation")

    agent_account = verified_birth_source["agent_account_id"]
    controller_account = verified_birth_source["controller_account_id"]
    if agent_account["station_id"] != controller_account["station_id"]:
        return ("reject", "wrong_station_birth_binding")
    if verified_birth_source["owning_station_id"] != agent_account["station_id"]:
        return ("reject", "wrong_station_birth_binding")
    if (
        not verified_birth_source.get("accepted_provision_verified")
        or not verified_birth_source.get("accepted_pcr_genesis_verified")
        or not verified_birth_source.get("birth_signature_verified")
    ):
        return ("reject", "unverified_birth_binding")

    if (
        disclosure["agent_id"] != agent_account["principal_id"]
        or disclosure["controller_principal_id"] != controller_account["principal_id"]
    ):
        return ("reject", "identity_mismatch")
    if (
        disclosure["verifier_id"] != expected_verifier_id
        or disclosure["audience"] != expected_audience
        or disclosure["request_id"] != expected_request_id
        or disclosure["challenge"] != expected_challenge
    ):
        return ("reject", "verifier_or_audience_mismatch")

    issued_at = parse_ts(disclosure["issued_at"])
    expires_at = parse_ts(disclosure["expires_at"])
    window_seconds = (expires_at - issued_at).total_seconds()
    if window_seconds <= 0 or window_seconds > 300:
        return ("reject", "presentation_window_exceeds_300_seconds")

    unsigned = {k: v for k, v in disclosure.items() if k != "proofs"}
    payload_digest = "sha256:" + hashlib.sha256(canonical_json(unsigned).encode("utf-8")).hexdigest()
    proof = disclosure["proofs"][0]
    if not issued_at <= now < expires_at or not signed_window("challenge_proof", parse_ts(proof["created_at"]), now):
        return ("reject", "proof_outside_window")
    if proof["verification_method"] not in current_methods:
        return ("reject", "controller_unavailable")
    proof_transcript = b"ak.agent_requested_scope_disclosure_proof.v1\n" + canonical_json(
        {
            "context": "ak.agent_requested_scope_disclosure_proof.v1",
            "payload_digest": payload_digest,
            "agent_id": disclosure["agent_id"],
            "controller_principal_id": disclosure["controller_principal_id"],
            "verifier_id": disclosure["verifier_id"],
            "audience": disclosure["audience"],
            "challenge": disclosure["challenge"],
            "verification_method": proof["verification_method"],
            "created_at": proof["created_at"],
        }
    ).encode("utf-8")
    try:
        controller_public_key.verify(unb64u(proof["signature"]), proof_transcript)
    except InvalidSignature:
        return ("reject", "proof_invalid")

    replay_key = (disclosure["verifier_id"], disclosure["request_id"], disclosure["challenge"])
    recomputed = requested_scope_digest(disclosure["agent_id"], disclosure["controller_principal_id"],
                                        disclosure["requested_scope"])
    if recomputed != verified_birth_source["requested_scope_digest"]:
        return ("reject", "requested_scope_digest_mismatch")

    with _consumption:
        if replay_key in consumed_tuples:
            return ("reject", "consumed_challenge_replay")
        consumed_tuples.add(replay_key)
    return ("accept", recomputed)


def evaluate_live_agent_session_ceiling(
    *,
    active_key_authorizations: dict[str, dict],
    authorization_ref: str,
    requested_session_actions: set[str],
    existing_session_ceiling: set[str] | None = None,
) -> tuple[str, set[str]]:
    """Live ceiling comes solely from exact active controller-signed ak.agent.key.authorize."""
    auth = active_key_authorizations.get(authorization_ref)
    if auth is None or auth["status"] != "active":
        return ("reject", set())
    allowed = set(auth["agent_key_scope"]["actions"])
    if not requested_session_actions.issubset(allowed):
        return ("reject", set())
    if existing_session_ceiling is not None and not requested_session_actions.issubset(existing_session_ceiling):
        return ("reject", set())
    return ("accept", set(requested_session_actions))


def verify_contact_historical_carrier(
    *,
    carrier_kind: str,
    evaluation_mode: str,
    expected_source_station_id: str | None,
    source_public_keys: dict[str, Ed25519PublicKey],
    signed_carrier: dict,
    signed_event: dict,
    revoked_producer_keys: set[str],
) -> tuple[str, str]:
    """Verify §2.3 five Contact carriers using source Station exact-Event confirmation."""
    if carrier_kind not in CONTACT_CARRIERS:
        return ("reject", "unknown_carrier")
    if expected_source_station_id is None:
        return ("defer", "missing_independent_source_station")

    source_key = source_public_keys.get(expected_source_station_id)
    if source_key is None or signed_carrier["issuer_station_id"] != expected_source_station_id:
        return ("reject", "wrong_source_station")

    unsigned_carrier = {k: v for k, v in signed_carrier.items() if k != "source_signature"}
    try:
        source_key.verify(unb64u(signed_carrier["source_signature"]), canonical_json(unsigned_carrier).encode("utf-8"))
    except InvalidSignature:
        return ("reject", "source_signature_invalid")

    if signed_carrier["bound_event_id"] != signed_event["event_id"]:
        return ("reject", "cross_event_descriptor_reuse")

    descriptor = signed_carrier["producer_signer"]
    if signed_event["proof"]["verification_method"] != descriptor["verification_method"]:
        return ("reject", "verification_method_mismatch")
    if signed_event["proof"]["binding_actor_id"] != signed_event["actor_id"]:
        return ("reject", "binding_actor_must_equal_event_actor")

    holder = signed_carrier["holder"]
    actor_account = signed_event["actor_id"]["account_id"]
    if actor_account["station_id"] != expected_source_station_id:
        return ("reject", "actor_not_on_source_station")

    method_did, sep, fragment = descriptor["verification_method"].partition("#")
    if not sep or not fragment or "#" in fragment:
        return ("reject", "invalid_verification_method_fragment")

    locator = descriptor.get("delegated_actor_did")
    executed_by = signed_event.get("executed_by")
    if holder["kind"] == "human":
        if executed_by is not None or locator is not None:
            return ("reject", "human_forbids_delegated_fields")
        if holder["account_id"] != actor_account or project_did_core(method_did) != actor_account["principal_id"]:
            return ("reject", "human_identity_mismatch")
    else:
        controller_account = holder["controller_account_id"]
        if holder["actor_id"] != signed_event["actor_id"]:
            return ("reject", "agent_actor_mismatch")
        if controller_account["station_id"] != actor_account["station_id"]:
            return ("reject", "controller_wrong_station")
        if executed_by is not None:
            if locator is None:
                return ("reject", "controller_device_requires_delegated_branch")
            if executed_by != {"kind": "account", "account_id": controller_account}:
                return ("reject", "executed_by_must_equal_controller_account")
            if project_did_core(locator) != actor_account["principal_id"]:
                return ("reject", "delegated_actor_did_mismatch")
            if project_did_core(method_did) != controller_account["principal_id"]:
                return ("reject", "controller_method_mismatch")
        else:
            if locator is not None:
                return ("reject", "runtime_requires_direct_branch")
            if project_did_core(method_did) != actor_account["principal_id"]:
                return ("reject", "runtime_method_base_mismatch")
            _, birth_raw32 = decode_did_key_ed25519_raw32(method_did)
            if fragment == method_did.removeprefix("did:key:"):
                return ("reject", "runtime_default_birth_fragment_forbidden")
            if unb64u(descriptor["public_key_base64url"]) == birth_raw32:
                return ("reject", "birth_key_substituted_for_runtime_key")

    if evaluation_mode == "live_write" and descriptor["public_key_base64url"] in revoked_producer_keys:
        return ("reject", "producer_key_revoked_for_new_write")

    producer_key = Ed25519PublicKey.from_public_bytes(unb64u(descriptor["public_key_base64url"]))
    event_transcript = canonical_json(
        {
            "event_id": signed_event["event_id"],
            "actor_id": signed_event["actor_id"],
            "executed_by": signed_event.get("executed_by"),
            "verification_method": signed_event["proof"]["verification_method"],
        }
    ).encode("utf-8")
    try:
        producer_key.verify(unb64u(signed_event["proof"]["signature"]), event_transcript)
    except InvalidSignature:
        return ("reject", "producer_signature_invalid")

    return ("accept", signed_event["event_id"])


class AgentBirthScopeAndContactHistoryTest(unittest.TestCase):
    def test_birth_scope_private_disclosure_and_live_key_expansion_without_public_did_doc(self) -> None:
        validator = core.schema_validator(
            TEST_AGENT_BIRTH_SCOPE_CONTRACT_ARTIFACTS / "schemas/agent-requested-scope-disclosure.schema.json", "#"
        )
        fixture = core.parse_json_file(TEST_AGENT_BIRTH_SCOPE_CONTRACT_ARTIFACTS / "fixtures/agent-vectors-fixture.json")
        case = next(row for row in fixture["cases"] if row["case_id"] == "agent_requested_scope_privacy")
        self.assertTrue(all("did:webvh history" not in item for item in case["assertions"]))

        controller_sk = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
        controller_pk = controller_sk.public_key()
        scope_a = {
            "actions": ["ak.event.read", "ak.self.committed_event.stream.subscribe.v1"],
            "resources": [{"kind": "operation", "operation": "ak.self.committed_event.stream.subscribe.v1"}],
        }
        agent_id = "ak:did_core:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
        station_id = "ak:did_core:webvh:z6mkstationa"
        controller_id = "ak:did_core:webvh:z6mkcontroller"

        digest_a = requested_scope_digest(agent_id, controller_id, scope_a)
        verified_birth = {
            "owning_station_id": station_id,
            "agent_account_id": {"principal_id": agent_id, "station_id": station_id},
            "controller_account_id": {"principal_id": controller_id, "station_id": station_id},
            "accepted_provision_verified": True,
            "accepted_pcr_genesis_verified": True,
            "birth_signature_verified": True,
            "requested_scope_digest": digest_a,
        }

        unsigned = {
            "schema": "ak.schema.agent_requested_scope_disclosure.v1",
            "request_id": "ak:request:d8764019-0000-7000-8000-000000000000",
            "agent_id": agent_id,
            "controller_principal_id": controller_id,
            "requested_scope": scope_a,
            "verifier_id": "ak:did_core:webvh:z6mkverifier",
            "audience": "https://scope-verifier.example/agent-disclosure",
            "challenge": "ak.challenge.01964137000070008000000000000000",
            "issued_at": "2026-04-26T00:00:00.000Z",
            "expires_at": "2026-04-26T00:04:00.000Z",
        }
        payload_digest = "sha256:" + hashlib.sha256(canonical_json(unsigned).encode("utf-8")).hexdigest()
        method = "did:webvh:z6mkcontroller:controller.example#device-1"
        proof_transcript = b"ak.agent_requested_scope_disclosure_proof.v1\n" + canonical_json(
            {
                "context": "ak.agent_requested_scope_disclosure_proof.v1",
                "payload_digest": payload_digest,
                "agent_id": agent_id,
                "controller_principal_id": controller_id,
                "verifier_id": unsigned["verifier_id"],
                "audience": unsigned["audience"],
                "challenge": unsigned["challenge"],
                "verification_method": method,
                "created_at": unsigned["issued_at"],
            }
        ).encode("utf-8")
        disclosure = {
            **unsigned,
            "proofs": [
                {
                    "verification_method": method,
                    "created_at": unsigned["issued_at"],
                    "signature": b64u(controller_sk.sign(proof_transcript)),
                }
            ],
        }

        def attempt(**changes):
            inputs = dict(
                validator=validator, disclosure=disclosure, controller_public_key=controller_pk,
                verified_birth_source=verified_birth, source_channel="registered_verifier_birth_binding",
                transport_confidential=True, expected_verifier_id=unsigned["verifier_id"],
                expected_audience=unsigned["audience"], expected_request_id=unsigned["request_id"],
                expected_challenge=unsigned["challenge"], now=parse_ts(unsigned["issued_at"]),
                current_methods={method}, consumed_tuples=set(),
            )
            return verify_private_birth_scope_disclosure(**{**inputs, **changes})

        proof, = disclosure["proofs"]
        wrong = dict(proof, verification_method=method + "-old")
        for proofs in ([], [proof, proof], [proof, wrong], [wrong, proof],
                       [dict(proof, audience=unsigned["audience"])],
                       [dict(proof, payload_digest=payload_digest)], [dict(proof, unknown=True)],
                       [dict(proof, jws="eyJhbGciOiJFZDI1NTE5In0.." + proof["signature"])],
                       [dict(proof, signature="bad")]):
            self.assertEqual(attempt(disclosure=dict(disclosure, proofs=proofs)), ("reject", "schema_violation"))
        for change in (
            dict(current_methods=set()), dict(current_methods={method + "-old"}),
            dict(expected_audience="https://wrong.example"), dict(expected_verifier_id=agent_id),
            dict(expected_challenge="another challenge"), dict(expected_request_id="different"),
            dict(now=parse_ts(unsigned["expires_at"])), dict(now=parse_ts("2026-04-26T00:04:00.001Z")), dict(now=parse_ts("2026-04-25T23:59:59.999Z")),
            dict(disclosure=dict(disclosure, expires_at="2026-04-26T00:05:00.001Z")),
            dict(verified_birth_source=dict(verified_birth, requested_scope_digest="sha256:" + "0" * 64)),
        ):
            failed = set()
            self.assertEqual(attempt(consumed_tuples=failed, **change)[0], "reject")
            self.assertFalse(failed)
        self.assertEqual(attempt(now=parse_ts("2026-04-26T00:01:00.000Z")), ("accept", digest_a))
        concurrent = set()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: attempt(consumed_tuples=concurrent), range(8)))
        self.assertEqual(results.count(("accept", digest_a)), 1)
        self.assertEqual(results.count(("reject", "consumed_challenge_replay")), 7)

        consumed: set[tuple[str, str, str]] = set()
        self.assertEqual(
            verify_private_birth_scope_disclosure(
                validator=validator,
                disclosure=disclosure,
                controller_public_key=controller_pk,
                verified_birth_source=verified_birth,
                source_channel="registered_verifier_birth_binding",
                transport_confidential=True,
                expected_verifier_id=unsigned["verifier_id"],
                expected_audience=unsigned["audience"],
                expected_request_id=unsigned["request_id"],
                expected_challenge=unsigned["challenge"],
                now=parse_ts(unsigned["issued_at"]), current_methods={method},
                consumed_tuples=consumed,
            ),
            ("accept", digest_a),
        )

        # Replay fails closed.
        self.assertEqual(
            verify_private_birth_scope_disclosure(
                validator=validator,
                disclosure=disclosure,
                controller_public_key=controller_pk,
                verified_birth_source=verified_birth,
                source_channel="registered_verifier_birth_binding",
                transport_confidential=True,
                expected_verifier_id=unsigned["verifier_id"],
                expected_audience=unsigned["audience"],
                expected_request_id=unsigned["request_id"],
                expected_challenge=unsigned["challenge"],
                now=parse_ts(unsigned["issued_at"]), current_methods={method},
                consumed_tuples=consumed,
            ),
            ("reject", "consumed_challenge_replay"),
        )

        # Missing source, self-reported digest, borrowed issuer-only read, wrong Station, and plaintext leakage fail.
        for channel, src, confidential, expected_reason in [
            ("registered_verifier_birth_binding", None, True, "missing_verified_birth_source"),
            ("self_reported_digest", verified_birth, True, "unauthorized_birth_commitment_source"),
            ("borrowed_issuer_only_projection", verified_birth, True, "unauthorized_birth_commitment_source"),
            ("service_local_row", verified_birth, True, "unauthorized_birth_commitment_source"),
            (
                "registered_verifier_birth_binding",
                {**verified_birth, "owning_station_id": "ak:did_core:webvh:z6mkotherstation"},
                True,
                "wrong_station_birth_binding",
            ),
            ("registered_verifier_birth_binding", verified_birth, False, "public_or_non_confidential_channel_forbidden"),
        ]:
            with self.subTest(reason=expected_reason, channel=channel):
                self.assertEqual(
                    verify_private_birth_scope_disclosure(
                        validator=validator,
                        disclosure=disclosure,
                        controller_public_key=controller_pk,
                        verified_birth_source=src,
                        source_channel=channel,
                        transport_confidential=confidential,
                        expected_verifier_id=unsigned["verifier_id"],
                        expected_audience=unsigned["audience"],
                        expected_request_id=unsigned["request_id"],
                        expected_challenge=unsigned["challenge"],
                        now=parse_ts(unsigned["issued_at"]), current_methods={method},
                        consumed_tuples=set(),
                    ),
                    ("reject", expected_reason),
                )

        # Birth scope A does not block fresh controller-signed key authorization A+B on a new session,
        # never widens an existing A-only session, and never revives a narrowed or revoked key.
        auth_table = {
            "ak:event:auth_a": {"status": "active", "agent_key_scope": {"actions": ["ak.event.read"]}},
            "ak:event:auth_ab": {
                "status": "active",
                "agent_key_scope": {"actions": ["ak.event.read", "ak.message.create"]},
            },
        }
        self.assertEqual(
            evaluate_live_agent_session_ceiling(
                active_key_authorizations=auth_table,
                authorization_ref="ak:event:auth_a",
                requested_session_actions={"ak.message.create"},
            ),
            ("reject", set()),
        )
        # Old session cannot expand in place even after auth_ab exists.
        self.assertEqual(
            evaluate_live_agent_session_ceiling(
                active_key_authorizations=auth_table,
                authorization_ref="ak:event:auth_ab",
                requested_session_actions={"ak.event.read", "ak.message.create"},
                existing_session_ceiling={"ak.event.read"},
            ),
            ("reject", set()),
        )
        # Fresh session under auth_ab legally obtains B beyond birth scope A.
        self.assertEqual(
            evaluate_live_agent_session_ceiling(
                active_key_authorizations=auth_table,
                authorization_ref="ak:event:auth_ab",
                requested_session_actions={"ak.event.read", "ak.message.create"},
            ),
            ("accept", {"ak.event.read", "ak.message.create"}),
        )
        # Revoking auth_a and auth_ab rejects even birth-scope action A.
        auth_table["ak:event:auth_a"]["status"] = "revoked"
        auth_table["ak:event:auth_ab"]["status"] = "revoked"
        self.assertEqual(
            evaluate_live_agent_session_ceiling(
                active_key_authorizations=auth_table,
                authorization_ref="ak:event:auth_a",
                requested_session_actions={"ak.event.read"},
            ),
            ("reject", set()),
        )

    def test_contact_five_carriers_same_and_cross_station_agent_and_human_matrix(self) -> None:
        station_a_id = "ak:did_core:webvh:z6mkstationa"
        station_b_id = "ak:did_core:webvh:z6mkstationb"
        station_a_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x11]) * 32)
        station_b_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x22]) * 32)
        source_keys = {
            station_a_id: station_a_sk.public_key(),
            station_b_id: station_b_sk.public_key(),
        }

        human_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x33]) * 32)
        runtime_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x44]) * 32)
        controller_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x55]) * 32)

        agent_did = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
        agent_core_id, birth_raw32 = decode_did_key_ed25519_raw32(agent_did)

        def build_case(branch: str, source_station_id: str, source_sk: Ed25519PrivateKey, event_id: str):
            human_account = {"principal_id": "ak:did_core:webvh:z6mkhuman", "station_id": source_station_id}
            controller_account = {"principal_id": "ak:did_core:webvh:z6mkctrl", "station_id": source_station_id}
            agent_account = {"principal_id": agent_core_id, "station_id": source_station_id}
            if branch == "human":
                actor_id = {"kind": "account", "account_id": human_account}
                executed_by = None
                holder = {"kind": "human", "account_id": human_account}
                method = "did:webvh:z6mkhuman:human.example#device-1"
                signer_sk = human_sk
                descriptor = {
                    "verification_method": method,
                    "public_key_base64url": b64u(signer_sk.public_key().public_bytes_raw()),
                }
            elif branch == "agent_runtime":
                actor_id = {"kind": "account", "account_id": agent_account}
                executed_by = None
                holder = {
                    "kind": "agent",
                    "actor_id": actor_id,
                    "controller_account_id": controller_account,
                }
                method = agent_did + "#runtime-1"
                signer_sk = runtime_sk
                descriptor = {
                    "verification_method": method,
                    "public_key_base64url": b64u(signer_sk.public_key().public_bytes_raw()),
                }
            else:
                actor_id = {"kind": "account", "account_id": agent_account}
                executed_by = {"kind": "account", "account_id": controller_account}
                holder = {
                    "kind": "agent",
                    "actor_id": actor_id,
                    "controller_account_id": controller_account,
                }
                method = "did:webvh:z6mkctrl:ctrl.example#device-1"
                signer_sk = controller_sk
                descriptor = {
                    "verification_method": method,
                    "public_key_base64url": b64u(signer_sk.public_key().public_bytes_raw()),
                    "delegated_actor_did": agent_did,
                }

            event_transcript = canonical_json(
                {
                    "event_id": event_id,
                    "actor_id": actor_id,
                    "executed_by": executed_by,
                    "verification_method": method,
                }
            ).encode("utf-8")
            signed_event = {
                "event_id": event_id,
                "actor_id": actor_id,
                **({"executed_by": executed_by} if executed_by is not None else {}),
                "proof": {
                    "verification_method": method,
                    "binding_actor_id": actor_id,
                    "signature": b64u(signer_sk.sign(event_transcript)),
                },
            }
            carrier_body = {
                "issuer_station_id": source_station_id,
                "bound_event_id": event_id,
                "holder": holder,
                "producer_signer": descriptor,
            }
            signed_carrier = {
                **carrier_body,
                "source_signature": b64u(source_sk.sign(canonical_json(carrier_body).encode("utf-8"))),
            }
            return signed_carrier, signed_event

        # Positive matrix across all 5 carriers, same-Station and cross-Station, and all 3 branches.
        for topology, src_station, src_sk in [
            ("same_station", station_a_id, station_a_sk),
            ("cross_station", station_b_id, station_b_sk),
        ]:
            for carrier_kind in CONTACT_CARRIERS:
                for branch in ("human", "agent_runtime", "agent_controller_device"):
                    with self.subTest(topology=topology, carrier=carrier_kind, branch=branch):
                        carrier, event = build_case(branch, src_station, src_sk, f"ak:event:{carrier_kind}_{branch}")
                        self.assertEqual(
                            verify_contact_historical_carrier(
                                carrier_kind=carrier_kind,
                                evaluation_mode="historical_replay",
                                expected_source_station_id=src_station,
                                source_public_keys=source_keys,
                                signed_carrier=carrier,
                                signed_event=event,
                                revoked_producer_keys=set(),
                            ),
                            ("accept", event["event_id"]),
                        )

        # Missing independent source evidence defers (non-authoritative pending).
        rt_carrier, rt_event = build_case("agent_runtime", station_a_id, station_a_sk, "ak:event:rt_1")
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="request",
                evaluation_mode="historical_replay",
                expected_source_station_id=None,
                source_public_keys=source_keys,
                signed_carrier=rt_carrier,
                signed_event=rt_event,
                revoked_producer_keys=set(),
            ),
            ("defer", "missing_independent_source_station"),
        )

        # Wrong source Station, cross-event descriptor reuse, wrong owner, and birth-key substitution fail closed.
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="request",
                evaluation_mode="historical_replay",
                expected_source_station_id=station_b_id,
                source_public_keys=source_keys,
                signed_carrier=rt_carrier,
                signed_event=rt_event,
                revoked_producer_keys=set(),
            )[0],
            "reject",
        )
        other_event = {**deepcopy(rt_event), "event_id": "ak:event:different_event"}
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="lineage_advance",
                evaluation_mode="historical_replay",
                expected_source_station_id=station_a_id,
                source_public_keys=source_keys,
                signed_carrier=rt_carrier,
                signed_event=other_event,
                revoked_producer_keys=set(),
            ),
            ("reject", "cross_event_descriptor_reuse"),
        )

        # Birth key substituted for runtime key fails closed even if source Station signed it.
        birth_sk_fake = Ed25519PrivateKey.from_private_bytes(bytes([0x66]) * 32)
        _ = birth_sk_fake
        bad_rt_body = {
            **{k: v for k, v in deepcopy(rt_carrier).items() if k != "source_signature"},
        }
        bad_rt_body["producer_signer"]["public_key_base64url"] = b64u(birth_raw32)
        bad_rt_carrier = {
            **bad_rt_body,
            "source_signature": b64u(station_a_sk.sign(canonical_json(bad_rt_body).encode("utf-8"))),
        }
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="response",
                evaluation_mode="historical_replay",
                expected_source_station_id=station_a_id,
                source_public_keys=source_keys,
                signed_carrier=bad_rt_carrier,
                signed_event=rt_event,
                revoked_producer_keys=set(),
            ),
            ("reject", "birth_key_substituted_for_runtime_key"),
        )

        # Wrong owner in controller-device delegated branch fails closed.
        cd_carrier, cd_event = build_case("agent_controller_device", station_a_id, station_a_sk, "ak:event:cd_1")
        wrong_owner_event = deepcopy(cd_event)
        wrong_owner_event["executed_by"]["account_id"]["principal_id"] = "ak:did_core:webvh:z6mkwrongowner"
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="tombstone",
                evaluation_mode="historical_replay",
                expected_source_station_id=station_a_id,
                source_public_keys=source_keys,
                signed_carrier=cd_carrier,
                signed_event=wrong_owner_event,
                revoked_producer_keys=set(),
            ),
            ("reject", "executed_by_must_equal_controller_account"),
        )

        # Post-revocation: historical replay of pre-revocation confirmed Event still passes,
        # while a new live write with the revoked runtime key is rejected.
        revoked = {rt_carrier["producer_signer"]["public_key_base64url"]}
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="reject",
                evaluation_mode="historical_replay",
                expected_source_station_id=station_a_id,
                source_public_keys=source_keys,
                signed_carrier=rt_carrier,
                signed_event=rt_event,
                revoked_producer_keys=revoked,
            ),
            ("accept", rt_event["event_id"]),
        )
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="request",
                evaluation_mode="live_write",
                expected_source_station_id=station_a_id,
                source_public_keys=source_keys,
                signed_carrier=rt_carrier,
                signed_event=rt_event,
                revoked_producer_keys=revoked,
            ),
            ("reject", "producer_key_revoked_for_new_write"),
        )


# --- Suite section: test_agent_evidence_execution ---
"""Exercise signed Agent evidence without assuming publication order."""
import json
import sys
import unittest

from tools.artifact_lint.identity_and_authz import Lint, check_agent_authority_evidence_fixture


def results():
    lint = Lint()
    executed = []
    check_agent_authority_evidence_fixture(lint, executed)
    if lint.errors:
        raise ValueError(lint.errors)
    return executed


class AgentEvidenceTests(unittest.TestCase):
    def test_all(self):
        observations = results()
        self.assertEqual(len(observations), 24)
        self.assertEqual(len({row["case_id"] for row in observations}), len(observations))


# --- Suite section: test_agent_interaction_contract ---
"""Mutation probes for the published Agent interaction contract."""

import copy
import unittest
from unittest.mock import patch

from tools.artifact_lint import fixtures as _interaction_gate


class AgentInteractionContractTest(unittest.TestCase):
    def run_gate(self, mutate=None):
        path = _interaction_gate.ARTIFACTS / 'fixtures/agent-participation-fixture.json'
        document = copy.deepcopy(_interaction_gate.load_json(_interaction_gate.Lint(), path))
        if mutate:
            mutate(document)
        lint = _interaction_gate.Lint()
        with patch.object(_interaction_gate, 'load_json', return_value=document):
            _interaction_gate.check_agent_interaction_contract(lint)
        return lint.errors

    def test_published_matrix(self):
        self.assertEqual(self.run_gate(), [])

    def test_unknown_cannot_become_private(self):
        self.assertTrue(self.run_gate(lambda d: d['interaction_contract']['mode_cases'][3].update(expected='private')))

    def test_delegated_controller_write_rejected(self):
        self.assertTrue(self.run_gate(lambda d: d['interaction_contract']['admission_cases'][-2].update(expected=True)))

    def test_private_shared_executor_rejected(self):
        self.assertTrue(self.run_gate(lambda d: d['interaction_contract']['shared_action_cases'][0].update(expected=True)))

    def test_public_owner_does_not_route_private(self):
        self.assertTrue(self.run_gate(lambda d: next(row for row in d['cases'][0]['composer_contract']['routing_cases'] if row['name'] == 'current_public_owned_mention_routes_original_strand').update(expected='sidecar')))

    def test_direct_cannot_route_private_to_realm(self):
        self.assertTrue(self.run_gate(lambda d: next(row for row in d['cases'][0]['composer_contract']['routing_cases'] if row['name'] == 'composer_route_6').update(expected='sidecar')))

    def test_prior_private_history_does_not_supply_a_current_target(self):
        for name in ['no_agent_after_private_session', 'no_agent_after_restored_private_history', 'deleted_private_token_does_not_reuse_last_request', 'public_mention_after_private_history']:
            with self.subTest(name=name):
                self.assertTrue(self.run_gate(lambda d: next(row for row in d['cases'][0]['composer_contract']['routing_cases'] if row['name'] == name).update(expected='sidecar')))

    def test_mode_cannot_rewrite_roster(self):
        self.assertTrue(self.run_gate(lambda d: d['interaction_contract']['invariants'].update(mode_changes_sidecar_roster=True)))

    def test_empty_cases_cannot_claim_coverage(self):
        self.assertTrue(self.run_gate(lambda d: d['interaction_contract'].update(admission_cases=[])))

    def test_external_private_request_cannot_trigger(self):
        self.assertTrue(self.run_gate(lambda d: d['interaction_contract']['request_cases'][0].update(expected=True)))

    def test_guessed_target_cannot_create_stub(self):
        self.assertTrue(self.run_gate(lambda d: d['interaction_contract']['observation_cases'][0].update(expected_stub=True)))


# --- Suite section: test_agent_participation_revision_roundtrip ---
import copy
import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry, canonical_json

INT64_MAX = 9223372036854775807


class ParticipationCasStore:
    def __init__(
        self,
        *,
        payload_validator: Draft202012Validator,
        receipt_validator: Draft202012Validator,
        view_validator: Draft202012Validator,
    ) -> None:
        self.payload_validator = payload_validator
        self.receipt_validator = receipt_validator
        self.view_validator = view_validator
        self.rows: dict[tuple[str, str, str], tuple[int, dict, str]] = {}
        self.outcomes_by_event: dict[str, tuple[str, dict]] = {}

    def submit(
        self, controller_account: dict, event_id: str, payload: dict
    ) -> tuple[str, dict | str]:
        if not self.payload_validator.is_valid(payload):
            return ("reject", "schema_violation")
        canonical_bytes = canonical_json(
            {"controller": controller_account, "event_id": event_id, "payload": payload}
        )
        if event_id in self.outcomes_by_event:
            saved_bytes, saved_receipt = self.outcomes_by_event[event_id]
            if saved_bytes == canonical_bytes:
                return ("accept", copy.deepcopy(saved_receipt))
            return ("reject", "duplicate_conflict")

        key = (
            canonical_json(controller_account),
            payload["agent_id"],
            canonical_json(payload["target_scope"]),
        )
        current_rev = self.rows[key][0] if key in self.rows else 0
        if current_rev >= INT64_MAX:
            return ("reject", "revision_exhausted")
        expected_rev = int(payload["expected_server_revision"])
        if expected_rev != current_rev:
            return ("reject", "cas_conflict")
        next_rev = current_rev + 1
        self.rows[key] = (next_rev, copy.deepcopy(payload["selection"]), event_id)
        receipt = {
            "event_kind": "ak.agent.participation.set",
            "accepted_event_id": event_id,
            "revision": str(next_rev),
        }
        assert self.receipt_validator.is_valid(receipt), receipt
        self.outcomes_by_event[event_id] = (canonical_bytes, copy.deepcopy(receipt))
        return ("accept", receipt)

    def read_view(self, controller_account: dict, agent_id: str, target_scope: dict) -> dict | None:
        key = (
            canonical_json(controller_account),
            agent_id,
            canonical_json(target_scope),
        )
        if key not in self.rows:
            return None
        rev, selection, _ = self.rows[key]
        view: dict = {
            "target_scope": copy.deepcopy(target_scope),
            "selection": copy.deepcopy(selection),
            "revision": str(rev),
        }
        if rev < INT64_MAX:
            view["next_replace_input"] = {"expected_server_revision": str(rev)}
        assert self.view_validator.is_valid(view), view
        return view


class AgentParticipationRevisionRoundtripTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.payload_schema = json.loads(
            (ARTIFACTS / "schemas" / "event-payload.schema.json").read_text(encoding="utf-8")
        )
        cls.dto_schema = json.loads(
            (ARTIFACTS / "schemas" / "service-operation-dtos.schema.json").read_text(
                encoding="utf-8"
            )
        )
        cls.agent_ops_schema = json.loads(
            (ARTIFACTS / "schemas" / "agent-operations.schema.json").read_text(encoding="utf-8")
        )
        cls.payload_validator = Draft202012Validator(
            {"$ref": cls.payload_schema["$id"] + "#/$defs/agent_participation_set_payload"},
            registry=cls.registry,
        )
        cls.receipt_validator = Draft202012Validator(
            {"$ref": cls.dto_schema["$id"] + "#/$defs/ActorPrivateEventSubmitResponseBody"},
            registry=cls.registry,
        )
        cls.view_validator = Draft202012Validator(
            {"$ref": cls.agent_ops_schema["$id"] + "#/$defs/agent_participation_view"},
            registry=cls.registry,
        )

    @staticmethod
    def sample_selection(reply: bool = True) -> dict:
        return {
            "message_creation_allowed": reply,
            "reaction_addition_allowed": True,
            "reaction_removal_allowed": False,
            "third_party_mention_delivery_allowed": False,
            "acting_on_behalf_allowed": False,
        }

    def test_end_to_end_read_echo_submit_receipt_reread_and_exhaustion(self) -> None:
        store = ParticipationCasStore(
            payload_validator=self.payload_validator,
            receipt_validator=self.receipt_validator,
            view_validator=self.view_validator,
        )
        controller = {
            "principal_id": "ak:did_core:webvh:z6mkholder:station.example",
            "station_id": "ak:did_core:webvh:z6mkstation:station.example",
        }
        agent_id = "ak:did_core:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
        scope = {
            "kind": "realm",
            "realm_id": "ak:realm:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV",
        }
        ev1 = "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO"
        ev2 = "ak:event:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

        # 1. Initial write with "0" -> receipt "1" -> read view has next_replace_input="1".
        p1 = {
            "agent_id": agent_id,
            "target_scope": scope,
            "selection": self.sample_selection(True),
            "expected_server_revision": "0",
        }
        status, receipt1 = store.submit(controller, ev1, p1)
        self.assertEqual(status, "accept")
        assert isinstance(receipt1, dict)
        self.assertEqual(receipt1["revision"], "1")
        view1 = store.read_view(controller, agent_id, scope)
        assert view1 is not None
        self.assertEqual(view1["next_replace_input"]["expected_server_revision"], "1")

        # Exact retry returns original revision "1", even after a subsequent write advances to "2".
        p2 = {
            "agent_id": agent_id,
            "target_scope": scope,
            "selection": self.sample_selection(False),
            "expected_server_revision": view1["next_replace_input"]["expected_server_revision"],
        }
        status2, receipt2 = store.submit(controller, ev2, p2)
        self.assertEqual(status2, "accept")
        assert isinstance(receipt2, dict)
        self.assertEqual(receipt2["revision"], "2")

        retry_status, retry_receipt = store.submit(controller, ev1, p1)
        self.assertEqual(retry_status, "accept")
        self.assertEqual(retry_receipt, receipt1)

        # Concurrent stale CAS with a new EventId fails with cas_conflict.
        ev_stale = "ak:event:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
        self.assertEqual(
            store.submit(controller, ev_stale, {**p2, "expected_server_revision": "1"}),
            ("reject", "cas_conflict"),
        )

        # Verify "7" -> "8", "9007199254740992" (2^53) -> "9007199254740993",
        # and terminal write "9223372036854775806" -> "9223372036854775807" (omitting next_replace_input).
        key = (canonical_json(controller), agent_id, canonical_json(scope))
        for seed_rev, expected_after in (
            (7, "8"),
            (9007199254740992, "9007199254740993"),
            (9223372036854775806, "9223372036854775807"),
        ):
            store.rows[key] = (seed_rev, self.sample_selection(True), ev1)
            view = store.read_view(controller, agent_id, scope)
            assert view is not None
            echo = view["next_replace_input"]["expected_server_revision"]
            self.assertEqual(echo, str(seed_rev))
            ev_next = f"ak:event:{seed_rev:044d}"[:53]
            st, rec = store.submit(
                controller,
                ev_next,
                {
                    "agent_id": agent_id,
                    "target_scope": scope,
                    "selection": self.sample_selection(False),
                    "expected_server_revision": echo,
                },
            )
            self.assertEqual(st, "accept")
            assert isinstance(rec, dict)
            self.assertEqual(rec["revision"], expected_after)

        # At INT64_MAX ("9223372036854775807"), next_replace_input is omitted and further writes fail closed.
        terminal_view = store.read_view(controller, agent_id, scope)
        assert terminal_view is not None
        self.assertEqual(terminal_view["revision"], "9223372036854775807")
        self.assertNotIn("next_replace_input", terminal_view)
        self.assertFalse(
            self.view_validator.is_valid(
                {
                    **terminal_view,
                    "next_replace_input": {"expected_server_revision": "9223372036854775807"},
                }
            )
        )
        self.assertEqual(
            store.submit(
                controller,
                "ak:event:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
                {
                    "agent_id": agent_id,
                    "target_scope": scope,
                    "selection": self.sample_selection(True),
                    "expected_server_revision": "9223372036854775807",
                },
            ),
            ("reject", "schema_violation"),
        )

    def test_schema_rejects_wrong_types_leading_zeros_across_private_cas_receipts(self) -> None:
        base = {
            "agent_id": "ak:did_core:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
            "target_scope": {
                "kind": "realm",
                "realm_id": "ak:realm:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV",
            },
            "selection": self.sample_selection(True),
        }
        for bad_rev in (0, 7, 9007199254740992, "00", "07", "-1", "9223372036854775807", "9223372036854775808"):
            with self.subTest(bad_rev=bad_rev):
                self.assertFalse(
                    self.payload_validator.is_valid({**base, "expected_server_revision": bad_rev})
                )

        for bad_receipt_rev in (0, 1, "0", "01", "-1", "9223372036854775808"):
            with self.subTest(bad_receipt_rev=bad_receipt_rev):
                self.assertFalse(
                    self.receipt_validator.is_valid(
                        {
                            "event_kind": "ak.agent.participation.set",
                            "accepted_event_id": "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO",
                            "revision": bad_receipt_rev,
                        }
                    )
                )

        for kind in ("ak.device.push_route", "ak.account_data.set"):
            row = {"event_kind": kind, "accepted_event_id": "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO"}
            if kind == "ak.account_data.set":
                row["updated_at"] = "2026-09-26T00:59:00.000Z"
            for value in ("1", "9007199254740992", "9223372036854775807"):
                self.assertTrue(self.receipt_validator.is_valid({**row, "revision": value}))
            for value in (0, 1, "0", "01", "-1", "9223372036854775808"):
                self.assertFalse(self.receipt_validator.is_valid({**row, "revision": value}))
        fixture = json.loads(
            (ARTIFACTS / "fixtures" / "agent-participation-fixture.json").read_text(
                encoding="utf-8"
            )
        )
        case = next(c for c in fixture["cases"] if c["case_id"] == "participation_set_private_event")
        self.assertEqual(case["payload"]["expected_server_revision"], "0")
        self.assertEqual(case["expected"]["revision"], "1")


# --- Suite section: test_agent_provision_four_writes_gate ---
"""`ak.agent.provision` declares four writes, and each one has a reason.

`state_writes[]` is a kind's complete shared-face contract, so the interesting
failure for this kind is not a malformed row -- the ordinary contract lint
catches those -- it is a row set that quietly shrinks, or one member that
quietly becomes a plain field copy. Neither has a gate anywhere else: the lint
has no second list of a kind's writes to compare against, which is exactly why
`zh/models/realm-and-space.md` section 2.5.1 states the completeness rule as
prose rather than as a check.

So the propositions under test are the ones that a future edit could break
without any other gate noticing:

* all four registered families are present, and they are the four the prose
  enumerates -- `agent_provisioning`, `identity_accountability`,
  `agent_selector_claim`, `agent_pcr_genesis_declaration`;
* the selector target comes from the registered derivation and never from a
  field: `payload.agent_id` is a bare principal, and a bare principal as a
  selector target is the ambiguity `zh/models/strand-and-message.md` makes
  resolution fail closed on;
* that derivation is in the closed set the lint validates against, so the row
  cannot survive the set being reverted;
* the accountability row reads `not_before` from the envelope and pins
  `grant_status` to a literal, and projects no `expires_at` -- absence means
  non-expiring and `zh/models/actor.md` section 3.3.1 forbids both a JSON null
  and the server's receive time;
* the two DID-keyed subjects stay principal-scoped and Station-free.
"""


import json
import sys
import unittest
from pathlib import Path

TEST_AGENT_PROVISION_FOUR_WRITES_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_AGENT_PROVISION_FOUR_WRITES_GATE_ROOT))

from tools.artifact_lint.core import VALUE_PROJECTION_DERIVATIONS

CONTRACT_REGISTRY = TEST_AGENT_PROVISION_FOUR_WRITES_GATE_ROOT / "spec" / "v1" / "artifacts" / "registry" / "contract-registry.json"
PROVISION = "ak.agent.provision"

EXPECTED_FAMILIES = [
    "agent_provisioning",
    "identity_accountability",
    "agent_selector_claim",
    "agent_pcr_genesis_declaration",
]


def load_writes() -> list[dict]:
    registry = json.loads(CONTRACT_REGISTRY.read_text(encoding="utf-8"))
    for row in registry["event_kind_registry"]["event_kinds"]:
        if row["event_kind"] == PROVISION:
            return row["state_writes"]
    raise AssertionError(f"{PROVISION} is not a registered Event kind")


def write_of(family: str) -> dict:
    for write in load_writes():
        if write["state_family"] == family:
            return write
    raise AssertionError(f"{PROVISION} no longer writes {family}")


def members(write: dict) -> dict[str, dict]:
    projection = write["state_projection"]["value_projection"]
    return {member["name"]: member for member in projection["members"]}


class AgentProvisionFourWritesTest(unittest.TestCase):
    # ---- the row set is complete -----------------------------------------

    def test_exactly_the_four_registered_families_in_prose_order(self) -> None:
        self.assertEqual([write["state_family"] for write in load_writes()], EXPECTED_FAMILIES)

    def test_every_row_declares_a_value_schema(self) -> None:
        for write in load_writes():
            with self.subTest(family=write["state_family"]):
                self.assertTrue(write.get("value_schema_ref"))

    def test_no_row_is_conditional(self) -> None:
        """All four are written in one reducer transaction and a partially
        completed state MUST NOT be observable, so none of them may be gated on
        a payload member being present."""
        for write in load_writes():
            with self.subTest(family=write["state_family"]):
                self.assertNotIn("condition", write)

    # ---- the selector target is derived, never copied ---------------------

    def test_the_selector_target_uses_the_registered_derivation(self) -> None:
        target = members(write_of("agent_selector_claim"))["subject_account_id"]
        self.assertEqual(target.get("derivation"), "agent_account_id_from_provision")
        self.assertNotIn("field", target)

    def test_that_derivation_is_in_the_closed_lint_set(self) -> None:
        self.assertIn("agent_account_id_from_provision", VALUE_PROJECTION_DERIVATIONS)

    def test_the_target_is_never_the_bare_payload_principal(self) -> None:
        """payload.agent_id is a DidCoreId. One principal on two Stations is two
        accounts, and resolution MUST fail closed on that ambiguity rather than
        deduplicate by principal, so a bind target is always a complete
        AccountId."""
        target = members(write_of("agent_selector_claim"))["subject_account_id"]
        self.assertNotEqual(target.get("field"), "payload.agent_id")

    # ---- the accountability row's derived values --------------------------

    def test_not_before_comes_from_the_envelope(self) -> None:
        row = members(write_of("identity_accountability"))
        self.assertEqual(row["not_before"].get("envelope_field"), "created_at")

    def test_grant_status_is_the_active_literal(self) -> None:
        row = members(write_of("identity_accountability"))
        self.assertEqual(row["grant_status"].get("literal"), "active")

    def test_expires_at_is_not_projected(self) -> None:
        self.assertNotIn("expires_at", members(write_of("identity_accountability")))

    def test_the_scope_member_is_normalized_and_not_a_field_copy(self) -> None:
        """This payload's scope is a bare const string and the standalone
        writer's MAY be a one-element array; both have to reach one value."""
        member = members(write_of("identity_accountability"))["accountability_scope"]
        self.assertEqual(
            member.get("normalized_string_set"),
            {"field": "payload.accountability_scope", "context": "ak.accountability_scope_set.v1"},
        )

    # ---- the subjects stay principal-scoped -------------------------------

    def test_the_provisioning_subject_is_the_agent_did_alone(self) -> None:
        selector = write_of("agent_provisioning")["state_selector"]
        self.assertEqual(selector, {"kind": "composite", "components": ["payload.agent_id"]})

    def test_the_selector_subject_carries_no_station(self) -> None:
        selector = write_of("agent_selector_claim")["state_selector"]
        self.assertEqual(
            selector,
            {
                "kind": "composite",
                "components": ["payload.controller_principal_id", "payload.agent_slug"],
            },
        )

    def test_the_declaration_subject_is_the_forward_declared_realm_id(self) -> None:
        selector = write_of("agent_pcr_genesis_declaration")["state_selector"]
        self.assertEqual(
            selector,
            {"kind": "composite", "components": ["payload.principal_control_realm_id"]},
        )

    def test_the_declaration_value_is_the_one_member_index(self) -> None:
        self.assertEqual(list(members(write_of("agent_pcr_genesis_declaration"))), ["agent_id"])


# --- Suite section: test_agent_provisioning_discovery_contract ---
import json
import unittest

from tools.artifact_lint.core import ARTIFACTS


def expand_profile_operations(profiles: dict, profile_id: str) -> set[str]:
    ops: set[str] = set()
    row = profiles[profile_id]
    for parent in row.get("inherits", []):
        ops |= expand_profile_operations(profiles, parent)
    for req in row.get("operation_requirements", []):
        if req["direction"] == "provide":
            ops.add(req["operation"])
    return ops


def evaluate_startup_claim_guard(
    *,
    profiles: dict,
    provided_operations: set[str],
    supported_features: set[str],
    allows_runtime_access_to_issuer_projection: bool = False,
    introduces_agent_cold_backup_series: bool = False,
) -> tuple[bool, str | None]:
    required_ops = expand_profile_operations(profiles, "ak.profile.agent_provisioning.v1")
    missing_ops = required_ops - provided_operations
    if missing_ops:
        return (False, f"missing_operations:{sorted(missing_ops)[0]}")
    required_features = set(
        profiles["ak.profile.agent_provisioning.v1"]["feature_discovery"]["required"]
    ) | set(profiles["ak.profile.agent_runtime.v1"]["feature_discovery"]["required"])
    missing_features = required_features - supported_features
    if missing_features:
        return (False, f"missing_features:{sorted(missing_features)[0]}")
    if allows_runtime_access_to_issuer_projection:
        return (False, "issuer_projection_leaked_to_runtime")
    if introduces_agent_cold_backup_series:
        return (False, "agent_cold_backup_series_forbidden")
    return (True, None)


class AgentProvisioningDiscoveryContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.profiles = json.loads(
            (ARTIFACTS / "profiles" / "conformance-profiles.json").read_text(encoding="utf-8")
        )["profile_requirements"]
        cls.operations = {
            row["operation"]
            for row in json.loads(
                (ARTIFACTS / "registry" / "contract-registry.json").read_text(encoding="utf-8")
            )["operation_registry"]["operations"]
        }

    def test_birth_commitment_and_runtime_read_requirements(self) -> None:
        prov = self.profiles["ak.profile.agent_provisioning.v1"]
        runtime = self.profiles["ak.profile.agent_runtime.v1"]
        features = set(prov["feature_discovery"]["required"])
        for required in (
            "agent_requested_scope_birth_commitment",
            "target_bound_runtime_key_pop",
            "same_key_renewal_omits_claim",
            "runtime_key_binding_conflict_cas",
            "runtime_key_missing_readiness",
            "role_scoped_agent_read_projections",
        ):
            self.assertIn(required, features)

        runtime_ops = {r["operation"] for r in runtime["operation_requirements"]}
        self.assertIn("ak.self.agent.resource.get.v1", runtime_ops)
        expanded_ops = expand_profile_operations(self.profiles, "ak.profile.agent_provisioning.v1")
        self.assertIn("ak.self.agent.read.list.v1", expanded_ops)
        self.assertIn("ak.self.agent.resource.get.v1", expanded_ops)
        # KeyBackup operations remain solely for Human controller Sidecar deposits / recovery unlock, never Agent cold backup series.
        pcr_rules = self.profiles["ak.profile.principal_control_realm.v1"][
            "agent_control_event_placement"
        ]["rules"]
        self.assertTrue(any("Agent PCR has no KeyBackup series" in r for r in pcr_rules))

    def test_startup_claim_guard_positive_and_negative_provider_checks(self) -> None:
        full_ops = expand_profile_operations(self.profiles, "ak.profile.agent_provisioning.v1")
        full_features = set(
            self.profiles["ak.profile.agent_provisioning.v1"]["feature_discovery"]["required"]
        ) | set(self.profiles["ak.profile.agent_runtime.v1"]["feature_discovery"]["required"])

        self.assertEqual(
            evaluate_startup_claim_guard(
                profiles=self.profiles,
                provided_operations=full_ops,
                supported_features=full_features,
            ),
            (True, None),
        )

        for missing_op in ("ak.self.agent.read.list.v1", "ak.self.agent.resource.get.v1"):
            ok, reason = evaluate_startup_claim_guard(
                profiles=self.profiles,
                provided_operations=full_ops - {missing_op},
                supported_features=full_features,
            )
            self.assertFalse(ok)
            self.assertIn(missing_op, reason or "")

        ok_pop, reason_pop = evaluate_startup_claim_guard(
            profiles=self.profiles,
            provided_operations=full_ops,
            supported_features=full_features - {"target_bound_runtime_key_pop"},
        )
        self.assertFalse(ok_pop)
        self.assertIn("target_bound_runtime_key_pop", reason_pop or "")

        self.assertFalse(
            evaluate_startup_claim_guard(
                profiles=self.profiles,
                provided_operations=full_ops,
                supported_features=full_features,
                allows_runtime_access_to_issuer_projection=True,
            )[0]
        )
        self.assertFalse(
            evaluate_startup_claim_guard(
                profiles=self.profiles,
                provided_operations=full_ops,
                supported_features=full_features,
                introduces_agent_cold_backup_series=True,
            )[0]
        )


# --- Suite section: test_agent_runtime_key_claim ---
"""Mutation tests for the target-bound Agent runtime claim."""

import json
import unittest
from pathlib import Path

from tools.artifact_lint import fixtures as fixture_lint

FIXTURE = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/fixtures/agent-vectors-fixture.json"


class AgentRuntimeKeyClaimTest(unittest.TestCase):
    def setUp(self):
        data = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.case = next(case for case in data["cases"] if case["case_id"] == "agent_runtime_key_authorization")

    def errors(self):
        lint = fixture_lint.Lint()
        fixture_lint.check_agent_runtime_key_claim(lint, FIXTURE, self.case)
        return lint.errors

    def test_runtime_endpoint_keeps_original_key_on_renewal(self):
        renewal = self.case["endpoint_renewal"]
        claim = self.case["claim"]
        self.assertEqual(renewal["agent_account_id"], claim["agent_account_id"])
        self.assertEqual(renewal["public_key"], claim["public_key"])
        birth = claim["agent_account_id"]["principal_id"].removeprefix("ak:did_core:key:")
        self.assertEqual(renewal["endpoint"], {
            "kind": "agent_runtime",
            "verification_method": "did:key:" + birth + "#" + renewal["key_id"],
        })

    def test_valid_claim_signature(self):
        self.assertEqual(self.errors(), [])

    def test_target_mutation_invalidates_signature(self):
        for field in ("agent_account_id", "controller_account_id", "principal_control_realm_id"):
            with self.subTest(field=field):
                original = self.case["claim"][field]
                self.case["claim"][field] = "different"
                self.assertTrue(any("invalid target-bound signature" in error for error in self.errors()))
                self.case["claim"][field] = original

    def test_raw_key_mutation_invalidates_signature(self):
        self.case["claim"]["public_key"]["key"] = "A" * 43
        self.assertTrue(any("invalid target-bound signature" in error for error in self.errors()))


class AgentScopeDisclosureTest(unittest.TestCase):
    def setUp(self):
        cases = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]
        self.disclosure = next(row["disclosure"] for row in cases if row["name"] == "agent_requested_scope_privacy")

    def errors(self):
        lint = fixture_lint.Lint()
        fixture_lint.check_agent_scope_disclosure(lint, FIXTURE, self.disclosure)
        return lint.errors

    def test_controller_signature(self):
        self.assertEqual(self.errors(), [])

    def test_frozen_preimage_and_original_signature(self):
        import hashlib
        proof, = self.disclosure["proofs"]
        body = {k: v for k, v in self.disclosure.items() if k != "proofs"}
        jcs = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.assertEqual(hashlib.sha256(jcs.encode()).hexdigest(),
                         "b5a52d809a2c38c4c10f64f99c9ec78ca5855f078abe626a2042140bf3654a1b")
        self.assertEqual(
            proof["signature"],
            "O8fdMq-jYJqzuEQ1GyijdYUjtK2kYCoE9ZeRqFrSVGspQTGPDTL3ijaT-gRlrQYIA0_HpqiBKF7eNp4dvMf5Cw",
        )
        self.assertEqual(self.errors(), [])

    def test_scope_disclosure_tampering(self):
        for field in ("controller_principal_id", "challenge", "agent_id", "verifier_id", "audience", "request_id"):
            with self.subTest(field=field):
                self.setUp()
                self.disclosure[field] += "x"
                self.assertTrue(self.errors())
        for field in ("created_at", "signature", "verification_method"):
            with self.subTest(field=field):
                self.setUp()
                proof = self.disclosure["proofs"][0]
                if field == "signature":
                    proof[field] = ("A" if proof[field][0] != "A" else "B") + proof[field][1:]
                else:
                    proof[field] += "x"
                self.assertTrue(self.errors())
        self.setUp()
        proof, = self.disclosure["proofs"]
        invalid = dict(proof, signature="bad")
        for proofs in ([], [invalid], [proof, invalid], [invalid, proof], [proof, proof]):
            with self.subTest(count=len(proofs)):
                self.disclosure["proofs"] = proofs
                self.assertTrue(self.errors())
        for field in ("payload_digest", "audience", "jws", "purpose", "domain", "unexpected"):
            with self.subTest(field=field):
                self.disclosure["proofs"] = [{**proof, field: self.disclosure.get(field, "unexpected")}]
                self.assertTrue(self.errors())


# --- Suite section: test_owned_agent_authority ---
"""Mutation coverage for controller ceilings, withdrawal and management bans."""
import copy
import json
import unittest
from unittest.mock import patch
from tools.artifact_lint import identity_and_authz as gate
from tools.artifact_lint import identity_and_authz as session_gate


class OwnedAgentAuthorityTest(unittest.TestCase):
    def run_gate(self, mutation=None):
        original = gate.load_json

        def changed(lint, path):
            value = copy.deepcopy(original(lint, path))
            if mutation:
                mutation(path.name, value)
            return value

        lint = gate.Lint()
        with patch.object(gate, 'load_json', changed):
            gate.check_owned_agent_authority(lint)
        return lint.errors

    def test_published_contract_and_schema_negatives(self):
        self.assertEqual(self.run_gate(), [])

    def test_current_ceiling_and_management_cannot_be_removed(self):
        for key in ('all_grant_paths_current_controller_ceiling', 'current_management_gate',
                    'parent_quota_shared_atomic', 'read_delivery_material_current_gate',
                    'issuer_revoke_without_capability', 'terminal_source',
                    'agent_policy_payload_exact_cas'):
            with self.subTest(key=key):
                def mutate(name, doc):
                    if name == 'owned-agent-authority-registry.json':
                        doc['invariants'][key] = False
                self.assertTrue(self.run_gate(mutate))

    def test_agent_policy_cas_is_required_nullable_and_family_specific(self):
        fixture = gate.load_json(gate.Lint(), gate.ARTIFACTS / 'fixtures/agent-participation-fixture.json')
        source = json.loads(fixture['owned_agent_authority_contract']['schema_cases'][0]['canonical_json'])['grant']
        body = {'policy_id': 'ak:policy:0198ff00-0000-7000-8000-000000000001',
                'expected_commit_id': None,
                'value': {'schema': 'ak.schema.policy.v1',
                          'id': 'ak:policy:0198ff00-0000-7000-8000-000000000001',
                          'realm_id': source['realm_id'], 'policy_kind': 'agent',
                          'rules': [{'rule_key': 'ban', 'kind': 'agent', 'effect': 'deny',
                                     'agent_target': {'kind': 'all'}, 'agent_operations': ['join']}],
                          'default_effect': 'allow', 'created_by': source['issuer_actor_id'],
                          'created_at': source['issued_at']}}
        validator = gate.schema_validator(gate.ARTIFACTS / 'schemas/event-payload.schema.json',
                                          '#/$defs/policy_set_state_payload')
        self.assertEqual(list(validator.iter_errors(body)), [])
        pass
        cert = publication(publication()["event"]["payload"]["value"])["event"]["payload"]["recovery_policy_certificate"]
        self.assertFalse(validator.is_valid(dict(body, recovery_policy_certificate=cert)))
        body['expected_commit_id'] = 'ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4'
        self.assertEqual(list(validator.iter_errors(body)), [])
        body['expected_commit_id'] = {'commit_id': body['expected_commit_id'], 'stream_position': 7}
        self.assertTrue(list(validator.iter_errors(body)))
        body['expected_commit_id'] = 7
        self.assertTrue(list(validator.iter_errors(body)))
        del body['expected_commit_id']
        self.assertTrue(list(validator.iter_errors(body)))
        body['value']['policy_kind'] = 'access'
        body['value']['rules'] = [{'rule_key': 'allow', 'kind': 'action', 'effect': 'allow', 'actions': ['ak.message.create']}]
        self.assertEqual(list(validator.iter_errors(body)), [])
        body['expected_commit_id'] = None
        self.assertTrue(list(validator.iter_errors(body)))

    def test_agent_policy_cas_mutations_fail(self):
        for field in ('then', 'else', 'if'):
            with self.subTest(field=field):
                def mutate(name, doc):
                    if name == 'event-payload.schema.json':
                        doc['$defs']['policy_set_state_payload'].pop(field)
                self.assertTrue(self.run_gate(mutate))

    def test_agent_policy_cas_fixture_cannot_be_removed(self):
        def mutate(name, doc):
            if name == 'agent-participation-fixture.json':
                cases = doc['owned_agent_authority_contract']['schema_cases']
                cases[:] = [c for c in cases if c['name'] != 'agent_policy_first_write_null']
        self.assertTrue(self.run_gate(mutate))

    def test_bypass_verdicts_fail(self):
        names = ('independent_agent_grant_parent_zero', 'controller_ban_future_agent',
                 'read_ban_existing_subscription', 'blob_parent_read_zero',
                 'revoked_record_does_not_restore', 'wrong_station_controller',
                 'global_deny_other_parent', 'no_cross_grant_splice',
                 'new_runtime_cannot_override_ban', 'unaccepted_retry_after_revoke')
        for case_name in names:
            with self.subTest(case=case_name):
                def mutate(name, doc):
                    if name == 'agent-participation-fixture.json':
                        case = next(c for c in doc['owned_agent_authority_contract']['cases'] if c['name'] == case_name)
                        case['expected'] = 'allow'
                self.assertTrue(self.run_gate(mutate))

    def test_nonterminal_and_mixed_refs_fail(self):
        def mutate(name, doc):
            if name == 'agent-participation-fixture.json':
                cases = doc['owned_agent_authority_contract']['schema_cases']
                for case in cases:
                    if case['name'] in ('nonterminal_owned_authoring', 'owned_ref_mixed_lineage'):
                        case['valid'] = True
        self.assertTrue(self.run_gate(mutate))

    def test_quota_cannot_split_per_agent(self):
        def mutate(name, doc):
            if name == 'agent-participation-fixture.json':
                requests = doc['owned_agent_authority_contract']['quota_sequence']['requests']
                requests[-1]['controller_account'] = 'new_agent_counter'
        self.assertTrue(self.run_gate(mutate))

    def test_native_grant_or_revoke_cannot_revert_to_generic_gate(self):
        for kind in ('ak.capability.grant', 'ak.capability.revoke'):
            with self.subTest(kind=kind):
                def mutate(name, doc):
                    if name == 'contract-registry.json':
                        row = next(r for r in doc['event_kind_registry']['event_kinds'] if r['event_kind'] == kind)
                        row['admission'] = 'capability_gated'
                self.assertTrue(self.run_gate(mutate))

    def test_missing_boundary_is_detected(self):
        def mutate(name, doc):
            if name == 'agent-participation-fixture.json':
                doc['owned_agent_authority_contract']['cases'].pop()
        self.assertTrue(self.run_gate(mutate))


class AgentSessionContentTest(unittest.TestCase):
    def run_gate(self, mutation=None):
        original = session_gate.load_json

        def changed(lint, path):
            value = copy.deepcopy(original(lint, path))
            if mutation:
                mutation(path.name, value)
            return value

        lint = session_gate.Lint()
        with patch.object(session_gate, 'load_json', changed):
            session_gate.check_agent_session_content(lint)
        return lint.errors

    def test_committed_source_scope_and_bootstrap_contract(self):
        self.assertEqual(self.run_gate(), [])

    def test_session_metadata_and_introspection_share_one_scope_contract(self):
        for owner in ('SessionGrantMetadata',):
            with self.subTest(owner=owner):
                def mutate(name, doc):
                    if name == 'service-operation-dtos.schema.json':
                        doc['$defs'][owner]['properties']['scope_details'] = {
                            'type': 'object', 'properties': {}
                        }
                self.assertTrue(self.run_gate(mutate))

    def test_canonical_scope_cannot_require_a_literal_grant(self):
        def mutate(name, doc):
            if name == 'service-operation-dtos.schema.json':
                doc['$defs']['SessionGrantScope']['properties']['capability_grant_ids']['minItems'] = 1
        self.assertTrue(self.run_gate(mutate))

    def test_missing_canonical_scope_fails_without_crashing(self):
        def mutate(name, doc):
            if name == 'service-operation-dtos.schema.json':
                doc['$defs'].pop('SessionGrantScope')
        self.assertTrue(self.run_gate(mutate))

    def test_participation_refusal_cannot_target_read_or_membership_write(self):
        for mode in ('read', 'implicit_read', 'membership_write', 'missing_path'):
            with self.subTest(mode=mode):
                def mutate(name, doc):
                    if name == 'agent-vectors-fixture.json':
                        row = next(c for c in doc['session_content_authority_contract']['cases']
                                   if c['name'] == 'participation_current_denied')['input']
                        if mode == 'read':
                            row['action'] = 'ak.event.read'
                        elif mode == 'implicit_read':
                            row.pop('action')
                        elif mode == 'membership_write':
                            row['paths'][0]['kind'] = 'membership_read'
                        else:
                            row.pop('paths')
                self.assertTrue(self.run_gate(mutate))

    def test_payload_approval_refusal_retains_its_actual_action_and_source(self):
        for mode in ('read', 'implicit_read', 'membership_write', 'missing_path'):
            with self.subTest(mode=mode):
                def mutate(name, doc):
                    if name == 'agent-vectors-fixture.json':
                        row = next(c for c in doc['session_content_authority_contract']['cases']
                                   if c['name'] == 'approval_missing')['input']
                        if mode == 'read':
                            row['action'] = 'ak.event.read'
                        elif mode == 'implicit_read':
                            row.pop('action')
                        elif mode == 'membership_write':
                            row['paths'][0]['kind'] = 'membership_read'
                        else:
                            row.pop('paths')
                self.assertTrue(self.run_gate(mutate))

    def test_payload_limits_cannot_be_charged_to_membership_reading(self):
        for case_name in ('condition_not_satisfied', 'quota_exhausted'):
            for mode in ('read', 'implicit_read', 'membership_write', 'missing_path'):
                with self.subTest(case=case_name, mode=mode):
                    def mutate(name, doc):
                        if name == 'agent-vectors-fixture.json':
                            row = next(c for c in doc['session_content_authority_contract']['cases']
                                       if c['name'] == case_name)['input']
                            if mode == 'read':
                                row['action'] = 'ak.event.read'
                            elif mode == 'implicit_read':
                                row.pop('action')
                            elif mode == 'membership_write':
                                row['paths'][0]['kind'] = 'membership_read'
                            else:
                                row.pop('paths')
                    self.assertTrue(self.run_gate(mutate))

    def test_approval_error_binding_cannot_disappear_or_require_refresh(self):
        for mode in ('missing_issue', 'wrong_refresh', 'inactive_reason', 'wrong_parent_status'):
            with self.subTest(mode=mode):
                def mutate(name, doc):
                    if name == 'operations-error-mapping.json':
                        issue = next(row for row in doc['operations'] if row['operation'] == 'ak.gate.account.session_grant.command.issue.v1')
                        refresh = next(row for row in doc['operations'] if row['operation'] == 'ak.gate.account.session_grant.command.refresh.v1')
                        if mode == 'missing_issue':
                            issue['operation_specific'].remove('human_approval_required')
                        elif mode == 'wrong_refresh':
                            refresh['operation_specific'].append('human_approval_required')
                    if name == 'error-code-registry.json':
                        if mode == 'inactive_reason':
                            next(row for row in doc['reason_codes'] if row['code'] == 'human_approval_required')['status'] = 'reserved'
                        elif mode == 'wrong_parent_status':
                            next(row for row in doc['codes'] if row['code'] == 'claim_required')['http_status'] = 401
                self.assertTrue(self.run_gate(mutate))

    def test_every_security_boundary_has_an_independent_expected_decision(self):
        fixture = session_gate.load_json(session_gate.Lint(), session_gate.ARTIFACTS / 'fixtures/agent-vectors-fixture.json')
        for case in fixture['session_content_authority_contract']['cases']:
            with self.subTest(case=case['name']):
                def mutate(name, doc):
                    if name == 'agent-vectors-fixture.json':
                        row = next(c for c in doc['session_content_authority_contract']['cases'] if c['name'] == case['name'])
                        row['expected'] = 'deny' if row['expected'] != 'deny' else 'allow'
                self.assertTrue(self.run_gate(mutate))

    def test_each_invariant_cannot_be_reversed(self):
        for key in session_gate.AGENT_SESSION_CONTENT_INVARIANTS:
            with self.subTest(invariant=key):
                def mutate(name, doc):
                    if name == 'owned-agent-authority-registry.json':
                        value = doc['session_content_authority_contract']['invariants'][key]
                        doc['session_content_authority_contract']['invariants'][key] = not value
                self.assertTrue(self.run_gate(mutate))

    def test_source_paths_cannot_be_spliced(self):
        base = session_gate.load_json(session_gate.Lint(), session_gate.ARTIFACTS / 'fixtures/agent-vectors-fixture.json')['session_content_authority_contract']['defaults']
        for action in ('ak.event.read', 'ak.message.create'):
            for resource in ('A', 'B'):
                paths = [
                    {'kind': 'capability_grant', 'actions': ['ak.event.read'], 'resources': ['A'], 'complete': True, 'active': True},
                    {'kind': 'capability_grant', 'actions': ['ak.message.create'], 'resources': ['B'], 'complete': True, 'active': True},
                ]
                expected = 'allow' if (action, resource) in (('ak.event.read', 'A'), ('ak.message.create', 'B')) else 'deny'
                self.assertEqual(session_gate.agent_session_content_decide(base | {'action': action, 'resource': resource, 'paths': paths}), expected)

    def test_missing_or_duplicate_cases_are_rejected(self):
        for duplicate in (False, True):
            def mutate(name, doc):
                if name == 'agent-vectors-fixture.json':
                    cases = doc['session_content_authority_contract']['cases']
                    if duplicate:
                        cases[-1] = copy.deepcopy(cases[0])
                    else:
                        cases.pop()
            self.assertTrue(self.run_gate(mutate))

    def test_refresh_cannot_gain_scope_fields_and_reads_need_no_fake_ref(self):
        def mutate(name, doc):
            if name == 'service-operation-dtos.schema.json':
                doc['$defs']['AgentSessionGrantRefreshRequestBody']['properties']['requested_scope'] = {'type': 'array'}
        self.assertTrue(self.run_gate(mutate))
        def mutate_refs(name, doc):
            if name == 'service-operation-dtos.schema.json':
                doc['$defs']['SessionGrantScope']['properties']['capability_grant_ids']['minItems'] = 1
        self.assertTrue(self.run_gate(mutate_refs))

    def test_cross_station_queued_welcome_delivery_contract_cannot_drift(self):
        for field, value in (
            ('cross_station_realtime_rpc', True),
            ('ack_and_consume_return_new_welcome', True),
            ('invalidation_on_leave_or_rejoin', 'lazy_skip'),
            ('ack_coverage', 'position_at_ack_time'),
            ('recovery_position', 'original_position'),
            ('ordinary_agent_policy_advances_key_access_revision', True),
            ('replica_realm_checks', ['anchored_verified_replica']),
        ):
            with self.subTest(field=field):
                def mutate(name, doc):
                    if name == 'owned-agent-authority-registry.json':
                        doc['foreign_realm_content_authority']['queued_welcome_delivery'][field] = value
                self.assertTrue(self.run_gate(mutate))


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
