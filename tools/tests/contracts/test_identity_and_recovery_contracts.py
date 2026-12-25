from __future__ import annotations

import sys
import unittest


# --- Suite section: check_commit_artifact_challenge_contract ---
"""Validate canonical write guards and single-source artifact/challenge shapes."""

import base64
import copy
import json
from pathlib import Path
import unittest

from tools.artifact_lint.core import schema_validator


CHECK_COMMIT_ARTIFACT_CHALLENGE_CONTRACT_ROOT = Path(__file__).resolve().parents[3]
CHECK_COMMIT_ARTIFACT_CHALLENGE_CONTRACT_SCHEMAS = CHECK_COMMIT_ARTIFACT_CHALLENGE_CONTRACT_ROOT / "spec/v1/artifacts/schemas"
TOKEN = base64.urlsafe_b64encode(b"\x01" + b"\x00" * 32).decode()
COMMIT = "ak:stream_commit:" + TOKEN
ACCOUNT = {"principal_id": "ak:did_core:web:alice.example", "station_id": "ak:did_core:web:station.example"}


class CommitArtifactChallengeContract(unittest.TestCase):
    def test_cas_is_single_identity_and_read_revision_keeps_position(self):
        write = schema_validator(CHECK_COMMIT_ARTIFACT_CHALLENGE_CONTRACT_SCHEMAS / "event-payload.schema.json", "#/$defs/capability_revoke_payload/properties/expected_commit_id")
        self.assertTrue(write.is_valid(COMMIT))
        self.assertFalse(write.is_valid({"commit_id": COMMIT, "stream_position": 1}))
        self.assertFalse(write.is_valid("ak:event:" + TOKEN))
        self.assertFalse(write.is_valid(None))
        read = schema_validator(CHECK_COMMIT_ARTIFACT_CHALLENGE_CONTRACT_SCHEMAS / "current-state.schema.json", "#/$defs/revision")
        self.assertTrue(read.is_valid({"commit_id": COMMIT, "stream_position": 1}))
        self.assertFalse(read.is_valid(COMMIT))

    def test_nullable_first_write_does_not_become_optional(self):
        schema = json.loads((CHECK_COMMIT_ARTIFACT_CHALLENGE_CONTRACT_SCHEMAS / "event-payload.schema.json").read_text(encoding="utf-8"))
        payload = schema["$defs"]["applet_registration_payload"]
        self.assertIn("expected_commit_id", payload["required"])
        self.assertNotIn("expected_revision", payload["properties"])
        guard = schema_validator(CHECK_COMMIT_ARTIFACT_CHALLENGE_CONTRACT_SCHEMAS / "event-payload.schema.json", "#/$defs/applet_registration_payload/properties/expected_commit_id")
        self.assertTrue(guard.is_valid(None))
        self.assertTrue(guard.is_valid(COMMIT))
        self.assertFalse(guard.is_valid({"commit_id": COMMIT, "stream_position": 0}))

    def test_consent_present_guard_has_one_identity(self):
        guard = schema_validator(CHECK_COMMIT_ARTIFACT_CHALLENGE_CONTRACT_SCHEMAS / "event-payload.schema.json", "#/$defs/consent_replace_payload/properties/expected_commit_id")
        self.assertTrue(guard.is_valid(COMMIT))
        self.assertTrue(guard.is_valid(None))
        self.assertFalse(guard.is_valid({"state": "present", "revision": {"commit_id": COMMIT, "stream_position": 1}}))
        self.assertFalse(guard.is_valid({"state": "present"}))

    def test_single_challenge_canonical_bytes_and_old_nonce_rejected(self):
        schema = schema_validator(CHECK_COMMIT_ARTIFACT_CHALLENGE_CONTRACT_SCHEMAS / "keys-operations.schema.json", "#/$defs/keys_backups_delete_challenge")
        challenge = {
            "challenge_token": "A" * 22, "challenge": base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("="),
            "operation": "ak.self.keys.backup.command.erase.v1", "account_id": ACCOUNT,
            "backup_id": "ak:backup:01964137-0000-7000-8000-000000000001",
            "tail_backup_id": "ak:backup:01964137-0000-7000-8000-000000000001",
            "policy_authority_commit_ref": COMMIT,
            "root_authority_commit_ref": COMMIT,
            "active_series_id": "ak:backup_series:01964137-0000-7000-8000-000000000003",
            "series_pointer_revision": "1",
            "series_tail_mutation_revision": "1",
            "audience": "https://station.example", "service_id": ACCOUNT["station_id"],
            "request_id": "ak:request:01964137-0000-7000-8000-000000000002",
            "issued_at": "2026-11-14T00:00:00.000Z", "expires_at": "2026-11-14T00:05:00.000Z",
        }
        self.assertTrue(schema.is_valid(challenge), list(schema.iter_errors(challenge)))
        self.assertFalse(schema.is_valid(dict(challenge, request_id="A" * 22)))
        extra = dict(challenge, nonce="A" * 43)
        self.assertFalse(schema.is_valid(extra))
        for invalid in (challenge["challenge"] + "=", "A" * 42 + "B", "A" * 42):
            changed = dict(challenge, challenge=invalid)
            self.assertFalse(schema.is_valid(changed))

    def test_ready_has_one_complete_artifact(self):
        fixture = json.loads((CHECK_COMMIT_ARTIFACT_CHALLENGE_CONTRACT_ROOT / "spec/v1/artifacts/fixtures/call-current-fixture.json").read_text(encoding="utf-8"))
        ready = copy.deepcopy(fixture["capture_transcripts"]["original_rows"][2]["event"]["payload"]["recording_transition"])
        artifact = ready["capture_metadata"]["artifact"]
        schema = schema_validator(CHECK_COMMIT_ARTIFACT_CHALLENGE_CONTRACT_SCHEMAS / "event-payload.schema.json", "#/$defs/call_state_payload/properties/recording_transition")
        self.assertTrue(schema.is_valid(ready), list(schema.iter_errors(ready)))
        for name, value in (("duration_ms", 1), ("retention", artifact["retention"]), ("recording_start_event_id", artifact["recording_start_event_id"])):
            bad = copy.deepcopy(ready)
            bad["capture_metadata"][name] = value
            self.assertFalse(schema.is_valid(bad))
        bad = copy.deepcopy(ready)
        bad["capture_metadata"]["artifact"]["content_digest"] = "sha256:" + "0" * 64
        self.assertFalse(schema.is_valid(bad))
        bad = copy.deepcopy(ready)
        bad["to"] = "failed"
        self.assertFalse(schema.is_valid(bad))


# --- Suite section: check_current_principal_schema ---
"""Authenticated current principal results exclude audit and authorization carriers."""
import copy
import json
import unittest
from pathlib import Path
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

CHECK_CURRENT_PRINCIPAL_SCHEMA_ROOT = Path(__file__).resolve().parents[3]

class CurrentPrincipalSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        documents = [json.loads(p.read_text(encoding="utf-8")) for p in (CHECK_CURRENT_PRINCIPAL_SCHEMA_ROOT / "spec/v1/artifacts/schemas").glob("*.json")]
        cls.registry = Registry().with_resources((x["$id"], Resource.from_contents(x)) for x in documents)

    def validator(self, name):
        return Draft202012Validator({"$ref": "https://arkret.org/v1/schemas/identity-resolution.schema.json#/$defs/" + name}, registry=self.registry)

    def outcome(self):
        return {"principal_control_realm_id": "ak:realm:AZocxLUuB-7lfxVbVJzNCcxSEn-aDa07Di6MnigFwGfd", "resolution_projection": {"did": "did:web:alice.example", "method_history_head": "sha256:" + "a" * 64, "version_id": "synthetic-jcs-sha256:" + "a" * 64, "resolution_event_ref": "ak:event:ARf0hBMoVkQqflOWgdkxNzM3DDLeIZcTJgfcuk16MrSh", "updated_at": "2026-09-10T00:00:00.000Z"}}

    def test_only_the_authenticated_session_selects_the_account(self):
        catalog = json.loads((CHECK_CURRENT_PRINCIPAL_SCHEMA_ROOT / "spec/v1/artifacts/registry/contract-registry.json").read_text(encoding="utf-8"))
        operation = next(o for o in catalog["operation_registry"]["operations"]
                         if o["http"] == "GET /_arkret/self/account/current-principal")
        self.assertNotIn("request_schema_ref", operation)
        self.assertNotIn("requestBody", operation["http_binding"])
        self.assertFalse(operation["http_binding"]["parameters"])
        for name in ("request_id", "account_id"):
            self.assertFalse(self.validator("current_principal_response_body").is_valid(
                dict(self.outcome(), **{name: "unsolicited"})))

    def test_success_requires_pcr_and_complete_projection(self):
        validator = self.validator("current_principal_response_body")
        outcome = self.outcome()
        validator.validate(outcome)
        for key in outcome:
            changed = copy.deepcopy(outcome)
            del changed[key]
            self.assertFalse(validator.is_valid(changed))
        for key in outcome["resolution_projection"]:
            changed = copy.deepcopy(outcome)
            del changed["resolution_projection"][key]
            self.assertFalse(validator.is_valid(changed))

    def test_result_rejects_closure_and_lease(self):
        validator = self.validator("current_principal_response_body")
        for key in ["method_history_evidence", "projection_attestation", "accepted_seal", "expires_at", "profile", "observed_at"]:
            changed = self.outcome()
            changed[key] = None
            self.assertFalse(validator.is_valid(changed))


# --- Suite section: check_published_did_registration_contract ---
"""Lock complete registration shapes, time roles and control-intent binding."""
import base64
from copy import deepcopy
import json
import unittest

from cryptography.exceptions import InvalidSignature
if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.generate_published_did_registration_fixture import ART, OUT, DOMAIN, build, jcs, request_digest


def unb64(value):
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


class PublishedDidRegistrationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads(OUT.read_text(encoding='utf-8'))
        docs = [json.loads(p.read_text(encoding='utf-8')) for p in (ART / 'schemas').glob('*.json')]
        cls.registry = Registry().with_resources((d['$id'], Resource.from_contents(d)) for d in docs)
        cls.account = json.loads((ART / 'schemas/account-operations.schema.json').read_text(encoding='utf-8'))['$defs']

    def test_deterministic_fixture(self):
        self.assertEqual(self.fixture, build())

    def test_positive_and_negative_closed_schema_cases(self):
        for row in self.fixture['schema_validation_cases']:
            with self.subTest(row['name']):
                validator = Draft202012Validator({'$ref': 'https://arkret.org/v1/' + row['schema_ref']}, registry=self.registry)
                errors = list(validator.iter_errors(row['instance']))
                self.assertEqual(not errors, row['expect_valid'], [e.message for e in errors])

    def test_signature_covers_each_proof_member_and_domain(self):
        proof = deepcopy(self.fixture['request']['proof'])
        signature = unb64(proof.pop('signature'))
        key = Ed25519PublicKey.from_public_bytes(unb64(self.fixture['control_public_key']))
        key.verify(signature, DOMAIN + jcs(proof))
        for member in proof:
            with self.subTest(member=member):
                changed = deepcopy(proof)
                del changed[member]
                with self.assertRaises(InvalidSignature):
                    key.verify(signature, DOMAIN + jcs(changed))
        with self.assertRaises(InvalidSignature):
            key.verify(signature, b'ak.identity_creation_control_proof.v1\n' + jcs(proof))

    def test_canonical_intent_covers_every_initialization_member(self):
        request = self.fixture['request']
        self.assertEqual(request_digest(request), request['proof']['request_canonical_digest'])
        for member in request['published_identity']:
            with self.subTest(member=member):
                changed = deepcopy(request)
                del changed['published_identity'][member]
                self.assertNotEqual(request_digest(changed), request['proof']['request_canonical_digest'])
        for member in ('principal_id', 'did'):
            changed = deepcopy(request)
            changed['proof'][member] += ':other'
            self.assertNotEqual(request_digest(changed), request['proof']['request_canonical_digest'])

    def test_success_cannot_omit_initialization(self):
        outcome = self.account['account_register_response_body']
        self.assertTrue({'pcr_genesis_commits', 'issued_session', 'binding_receipt'} <= set(outcome['required']))
        receipt = self.account['account_binding_receipt']
        self.assertNotIn('proof', receipt['properties'])
        self.assertNotIn('status_proof', self.account['own_handle_status']['properties'])
        for host in ('account_view', 'account_register_response_body'):
            self.assertEqual(self.account[host]['properties']['primary_handle_claim'],
                             {'$ref': '#/$defs/own_handle_status'})
        self.assertTrue({'identity_creation_lease_handle', 'lease_fence'} <= set(receipt['required']))

    def test_reservation_preserves_branch_and_validation_phase(self):
        reserved = self.account['reserved_identity_creation']
        self.assertIn('binding_kind', reserved['required'])
        self.assertIn('did_validated', self.account['identity_creation_lease']['properties']['state']['enum'])
        self.assertIn('binding_kind', self.account['identity_abandonment_response_body']['required'])

    def test_accepted_evidence_rejects_mixed_acceptance_times(self):
        draft = self.fixture['request']['published_identity']['registration_did_evidence_draft']
        evidence = dict(draft, validated_at='2026-08-09T00:00:01.000Z')
        validator = Draft202012Validator({'$ref': 'https://arkret.org/v1/schemas/registration-did-evidence.schema.json#/$defs/published_registration_did_evidence'}, registry=self.registry)
        self.assertFalse(list(validator.iter_errors(evidence)))
        for changed in (dict(evidence, accepted_at=evidence['validated_at']), draft):
            self.assertTrue(list(validator.iter_errors(changed)))

    def test_evidence_signature_is_separate_and_digest_bound(self):
        evidence = self.fixture['request']['published_identity']['registration_did_evidence_draft']
        control = evidence['control_proof']
        from tools.generators.generate_published_did_registration_fixture import digest
        transcript = {key: evidence[key] for key in ('principal_id', 'did', 'adapter_version', 'method_history_head', 'version_id', 'control_key_digest')}
        transcript.update(context='ak.registration_did_evidence_control_proof.v1', method_evidence_digest=digest(evidence['method_evidence']), verification_method=control['verification_method'], created_at=control['created_at'])
        header = base64.urlsafe_b64encode(jcs({'alg': 'Ed25519'})).decode().rstrip('=')
        signature = control['signature']
        message = b'ak.registration_did_evidence_control_proof.v1\n' + jcs(transcript)
        key = Ed25519PublicKey.from_public_bytes(unb64(self.fixture['control_public_key']))
        key.verify(unb64(signature), message)
        changed = deepcopy(transcript)
        changed['method_evidence_digest'] = 'sha256:' + '0' * 64
        wrapped = (header + '.' + base64.urlsafe_b64encode(message).decode().rstrip('=')).encode()
        with self.assertRaises(InvalidSignature):
            key.verify(unb64(signature), wrapped)
        with self.assertRaises(InvalidSignature):
            key.verify(unb64(signature), jcs(transcript))
        bad = b'ak.registration_did_evidence_control_proof.v1\n' + jcs(changed)
        with self.assertRaises(InvalidSignature):
            key.verify(unb64(signature), bad)


# --- Suite section: device_recovery_scope_convergence ---
"""Reference/model regression only; no Native admission or physical handoff claims."""

import copy
import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from jsonschema.exceptions import ValidationError

import tools.generators.lib.recovery_scope_cleanup as m
import tools.checks.check_content_history_contract as contract_tests
from tools.generators.lib.recovery_scope_cleanup import project_self_delivery


class DeviceRecoveryScopeConvergenceTest(unittest.TestCase):
    setUpClass = classmethod(contract_tests.ContentHistoryContractTest.setUpClass.__func__)
    validate = contract_tests.ContentHistoryContractTest.validate

    def setUp(self):
        root = Path(m.__file__).resolve().parents[3]
        self.f = json.loads((root / 'spec/v1/artifacts/fixtures/content-history-fixture.json').read_text(encoding='utf-8'))['scope_retirement']
        self.authorization = self.f['authorization']
        self.inventory = self.f['inventory']
        self.entry = self.inventory['entries'][0]
        self.reader = self.f['reader_authority']
        self.historical = self.f['historical_completion_basis']
        self.route = self.f['current_delivery']

    def fresh(self, challenge=101):
        key = m.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.f['origin_signing_seed_hex']))
        return m.sign({**self.authorization, 'delivery_challenge_base64url': m.b64(bytes([challenge]) * 32)}, key, source=True)

    def test_census_transport_boundaries(self):
        key = m.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.f['origin_signing_seed_hex']))
        schema = 'content-encryption.schema.json#/$defs/recovery_scope_cleanup_source'
        self.validate('content-encryption.schema.json#/$defs/recovery_scope_cleanup_response_body', {'state': 'staged'})
        for case in self.f['census_cases']:
            with self.subTest(case=case['case_id']):
                event = lambda i: 'ak:event:' + m.b64(bytes([1]) + i.to_bytes(32, 'big'))
                refs = sorted(event(i) for i in range(case['predecessors']))
                endpoints = sorted([dict(endpoint=dict(kind='device', device_id=f'ak:device:019a0000-0000-7000-8000-{i:012x}'),
                                         authorization_event_id=event(i)) for i in range(case['endpoints'])], key=m.jcs)
                arrays = dict(zip(m.ARRAYS, [refs, endpoints]))
                route = {**self.route, **arrays}
                commitment = m.census_commitment(refs, endpoints)
                source = m.sign({**self.authorization, 'census_commitment': commitment}, key, source=True)
                self.validate('content-encryption.schema.json#/$defs/recovery_scope_cleanup_authorization', source)
                self.assertFalse(set(m.ARRAYS).intersection(source))
                # Even excluding the service evidence, both large requests exceed the cap.
                inline_size = len(m.jcs(dict(attestation=source, **arrays)))
                if case['endpoints'] == 48489:
                    self.assertEqual(len(m.jcs(endpoints)), 8388598)
                pages, ledger, lease = {}, {}, {}
                if inline_size > m.BODY_LIMIT:
                    for page in m.census_pages(source, route):
                        self.assertEqual(m.stage_page(pages, page, source, route, lease=lease), {'state': 'staged'})
                        if page['start_index'] == 0:
                            self.validate(schema, {**page, 'items': page['items'][:1]})
                            self.assertEqual(m.stage_page(pages, page, source, route, lease=lease), {'state': 'staged'})
                            with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
                                m.stage_page(pages, {**page, 'items': []}, source, route, lease=lease)
                    self.assertEqual(ledger, {})
                    for kind, prefix in lease['prefixes'].items():
                        digest = prefix['running'].copy()
                        digest.update(b']')
                        self.assertEqual('sha256:' + digest.hexdigest(), m.digest(arrays[kind]))
                    self.assertEqual(m.assemble_census(pages, source), arrays)
                    if case['endpoints'] == 50000:
                        self.assertEqual(lease['prefixes'][m.ARRAYS[1]]['size'], 8650001)
                self.assertEqual(len(pages), case['pages'])
                m.qualify_source(source, self.inventory, self.entry, self.reader, route, '2026-11-09T00:00:03.000Z')
                self.assertEqual(m.settle_intent(ledger, source, False, None, arrays), {'state': 'pending'})
                pages.clear()
                lease.clear()
                imported = copy.deepcopy(ledger)
                for auth, delivery, now in [(source, route, '2026-11-09T00:00:04.000Z'),
                        (self.f['handoff']['authorization'], self.f['handoff']['current_delivery'], '2026-11-09T00:06:03.000Z')]:
                    fresh = m.sign({**auth, 'census_commitment': commitment,
                                    'delivery_challenge_base64url': m.b64(bytes([122]) * 32)}, key, source=True)
                    row = next(iter(imported.values()))
                    self.assertEqual(len(row['fenced_instances']), case['fences'])
                    m.qualify_source(fresh, self.inventory, self.entry, self.reader,
                                     {**delivery, **{k: row[k] for k in m.ARRAYS}}, now)
                    self.assertEqual(m.settle_intent(imported, fresh, False, None), {'state': 'pending'})
                    self.assertFalse(pages)

    def test_protected_census_lease(self):
        refs = sorted('ak:event:' + m.b64(bytes([1]) + i.to_bytes(32, 'big')) for i in range(4097))
        source = {**self.authorization, 'census_commitment': m.census_commitment(refs, [])}
        route = {**self.route, 'predecessor_authorization_event_ids': refs}
        first, last = m.census_pages(source, route)
        pages, lease = {}, {}
        absent = {**route, 'scope_authority': {**route['scope_authority'], 'native_source_complete': False}}
        with self.assertRaisesRegex(ValueError, 'not_found'):
            m.stage_page(pages, first, source, absent, lease=lease)
        self.assertFalse(pages or lease)
        with self.assertRaises(ValueError) as failure:
            m.stage_page(pages, first, source, route, lease=lease, busy_until=20, now=3)
        self.assertEqual(failure.exception.args, ('rate_limited', 17))
        self.assertFalse(pages or lease)
        m.stage_page(pages, first, source, route, lease=lease, busy_until=20, now=20)
        self.assertEqual(lease['expires'], 920)
        m.stage_page(pages, first, source, route, lease=lease, now=900)
        self.assertEqual(lease['expires'], 920)
        # Restart with persisted page bytes, progress and independent hash state.
        pages = copy.deepcopy(pages)
        prefix = lease['prefixes'][m.ARRAYS[0]]
        lease = {**lease, 'prefixes': {m.ARRAYS[0]: {**prefix, 'running': prefix['running'].copy()}}}
        m.stage_page(pages, last, source, route, lease=lease, now=919)
        self.assertEqual(lease['expires'], 1819)
        self.assertEqual(m.assemble_census(pages, source)[m.ARRAYS[0]], refs)
        with self.assertRaisesRegex(ValueError, 'failed_precondition'):
            m.stage_page(pages, last, source, route, lease=lease, now=1819)
        self.assertFalse(pages or lease)
        m.stage_page(pages, first, source, route, lease=lease, now=1820)
        self.assertEqual(len(pages), 1)
        successor = {**self.f['handoff']['current_delivery'], 'predecessor_authorization_event_ids': refs}
        fresh = {**source, 'destination_service_id': successor['governance_station_id']}
        pages, lease = {}, {}
        with self.assertRaisesRegex(ValueError, 'not_found'):
            m.stage_page(pages, first, fresh, successor, lease=lease)
        for page in m.census_pages(fresh, successor):
            m.stage_page(pages, page, fresh, successor, lease=lease)
        self.assertEqual(m.assemble_census(pages, fresh)[m.ARRAYS[0]], refs)
        self.assertEqual(m.request_digest(fresh), m.request_digest(source))

    def test_census_single_capacity_precedes_pool_contention(self):
        self.assertEqual(m.minimum_census_size(m.census_commitment([], [])), 4)
        self.assertEqual(m.SINGLE_LIMIT, 67108864)
        rows = [dict(endpoint=dict(kind='agent_runtime', verification_method='did:key:' + 'x' * 500 + '#key'),
                     authorization_event_id='ak:event:' + m.b64(bytes([1]) + i.to_bytes(32, 'big')))
                for i in range(25 * m.PAGE_LIMIT)]
        rows.sort(key=m.jcs)
        source = {**self.authorization, 'census_commitment': m.census_commitment([], rows)}
        route = {**self.route, 'superseded_endpoints': rows}
        first = next(m.census_pages(source, route))
        pages, lease = {}, {}
        too_many = {**source, 'census_commitment': {**source['census_commitment'], 'superseded_count': 400000}}
        with self.assertRaisesRegex(ValueError, 'census_staging_capacity_exceeded'):
            m.stage_page(pages, {**first, 'census_commitment': too_many['census_commitment']}, too_many,
                         route, lease=lease, busy_until=100)
        self.assertFalse(pages or lease)
        required = 67174403
        self.assertLess(m.minimum_census_size(source['census_commitment']), m.SINGLE_LIMIT)
        self.assertGreater(required, m.SINGLE_LIMIT)
        with self.assertRaisesRegex(ValueError, 'census_staging_capacity_exceeded'):
            for page in m.census_pages(source, route):
                m.stage_page(pages, page, source, route, lease=lease)
        self.assertEqual(page['start_index'], 24 * m.PAGE_LIMIT)
        self.assertFalse(pages or lease)
        for page in m.census_pages(source, route):
            m.stage_page(pages, page, source, route, lease=lease, limit=required)
        self.assertEqual(lease['prefixes'][m.ARRAYS[1]]['size'] + 2, required)
        self.assertEqual(m.assemble_census(pages, source)['superseded_endpoints'], rows)
        self.assertEqual(m.request_digest(source), m.request_digest(self.authorization))

    def test_census_staging_failures(self):
        key = m.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.f['origin_signing_seed_hex']))
        refs = sorted('ak:event:' + m.b64(bytes([1]) + i.to_bytes(32, 'big')) for i in range(4097))
        route = {**self.route, 'predecessor_authorization_event_ids': refs}
        source = m.sign({**self.authorization, 'census_commitment': m.census_commitment(refs, [])}, key, source=True)
        first, last = m.census_pages(source, route)
        pages, lease = {}, {}
        for page in [last, {**first, 'start_index': len(refs)}, {**first, 'items': refs[:4096][::-1]},
                     {**first, 'governance_generation': '999'}, {**last, 'census_commitment': m.census_commitment([], [])}]:
            with self.assertRaises(ValueError):
                m.stage_page(pages, page, source, route, lease=lease)
            self.assertFalse(pages)
        with self.assertRaisesRegex(ValueError, 'not_found'):
            m.stage_page(pages, first, source, {**route, 'origin_native_qualified': False}, lease=lease)
        m.stage_page(pages, first, source, route, lease=lease)
        with self.assertRaisesRegex(ValueError, 'census_page_missing'):
            m.assemble_census(pages, source)
        m.stage_page(pages, last, source, route, lease=lease)
        pages[m.ARRAYS[0], 4096]['items'][0] = refs[1]
        with self.assertRaisesRegex(ValueError, 'failed_precondition'):
            m.assemble_census(pages, source)
        with self.assertRaisesRegex(ValueError, 'expired'):
            m.qualify_source(source, self.inventory, self.entry, self.reader, route, '2026-11-09T00:06:03.000Z')

    def test_verified_census_fences_before_participation_result(self):
        old = {'endpoint': self.authorization['replacement']['endpoint'],
               'authorization_event_id': self.entry['genesis_event_id']}
        key = m.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.f['origin_signing_seed_hex']))
        source = m.sign({**self.authorization, 'census_commitment': m.census_commitment([], [old])}, key, source=True)
        route = {**self.route, 'superseded_endpoints': [old]}
        m.qualify_source(source, self.inventory, self.entry, self.reader, route, '2026-11-09T00:00:03.000Z')
        ledger = {}
        row = m.reserve_intent(ledger, source, route)
        self.assertNotIn('fenced_instances', row)
        with self.assertRaises(m.FirstFinalizationRejected):
            m.settle_intent(ledger, source, True, None)
        self.assertEqual(row['fenced_instances'], [old])
        self.assertIsNone(row['cleanup'])
        self.assertEqual(m.request_digest(source), m.request_digest(self.authorization))
        with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
            m.reserve_intent(ledger, self.authorization)
        for invalid in ([old, old], [self.authorization['replacement']]):
            bad = m.sign({**source, 'census_commitment': m.census_commitment([], invalid)}, key, source=True)
            with self.assertRaises(ValueError):
                m.qualify_source(bad, self.inventory, self.entry, self.reader,
                                 {**route, 'superseded_endpoints': invalid}, '2026-11-09T00:00:03.000Z')

    def test_first_domain_failure_is_an_immutable_outer_and_challenge_outcome(self):
        outer, inner, observations, calls = {}, {}, {}, []

        def attempt(source, eligible):
            m.qualify_source(source, self.inventory, self.entry, self.reader, self.route, '2026-11-09T00:00:03.000Z')
            return m.transport_replay(outer, 'origin', 'peer', source, True,
                lambda: m.observe_delivery(observations, source, lambda: compute(source, eligible)))

        def compute(source, eligible):
            calls.append(eligible)
            return m.settle_intent(inner, source, eligible, self.f['results']['removed'])

        for eligible in [True, False]:
            with self.assertRaisesRegex(m.FirstFinalizationRejected, 'failed_precondition'):
                attempt(self.authorization, eligible)
        self.assertEqual(calls, [True])
        self.assertEqual(len(inner), 1)
        self.assertIsNone(next(iter(inner.values()))['cleanup'])
        self.assertEqual((len(outer), len(observations)), (1, 1))
        self.assertEqual(attempt(self.fresh(), False), self.f['results']['removed'])
        self.assertEqual(calls, [True, False])
        with self.assertRaises(m.FirstFinalizationRejected):
            attempt(self.authorization, False)

    def test_auth_and_expiry_precede_cached_failure_and_temporary_failure_is_retryable(self):
        outer, observations = {}, {}
        with self.assertRaises(m.FirstFinalizationRejected):
            m.transport_replay(outer, 'origin', 'peer', self.authorization, True,
                lambda: m.observe_delivery(observations, self.authorization, lambda: m.settle_intent({}, self.authorization, True, None)))
        with self.assertRaisesRegex(ValueError, 'not_found'):
            m.transport_replay(outer, 'origin', 'peer', self.authorization, False, lambda: self.fail('unauthorized compute'))
        with self.assertRaisesRegex(ValueError, 'expired'):
            m.qualify_source(self.authorization, self.inventory, self.entry, self.reader, self.route, self.authorization['expires_at'])
        temporary_outer, temporary_observations = {}, {}
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, 'revision_unavailable'):
                m.transport_replay(temporary_outer, 'origin', 'peer', self.authorization, True,
                    lambda: m.observe_delivery(temporary_observations, self.authorization,
                        lambda: (_ for _ in ()).throw(ValueError('revision_unavailable'))))
        self.assertFalse(temporary_outer)
        self.assertFalse(temporary_observations)
        changed = self.fresh()
        changed['delivery_challenge_base64url'] = self.authorization['delivery_challenge_base64url']
        changed['expires_at'] = '2026-11-09T00:04:00.000Z'
        key = m.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.f['origin_signing_seed_hex']))
        changed = m.sign(changed, key, source=True)
        with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
            m.observe_delivery(observations, changed, lambda: self.fail('challenge rebound before effects'))

    def test_handoff_target_is_an_independent_ordinary_realm_and_pcr_is_unchanged(self):
        self.assertNotEqual(self.entry['effective_scope'], self.inventory['pcr_cut']['stream_ref'])
        self.assertEqual(self.historical['scope_cut']['stream_ref'], self.entry['effective_scope'])
        self.assertEqual(self.route['scope_authority']['kind'], 'ordinary_realm')
        after = self.f['handoff']
        m.verify_self_retirement(after['self_deliveries']['removed'], after['authorization'], self.inventory,
            self.entry, self.reader, self.historical, after['current_delivery'], '2026-11-09T00:06:02.000Z')
        self.assertEqual(after['authorization']['replacement']['actor_id'], self.inventory['replacement']['actor_id'])
        self.assertNotEqual(after['current_delivery']['governance_station_id'], self.route['origin_service_id'])
        with self.assertRaisesRegex(ValueError, 'natively qualified'):
            m.qualify_source(after['authorization'], self.inventory, self.entry, self.reader,
                {**after['current_delivery'], 'handoff_native_qualified': False}, '2026-11-09T00:06:02.000Z')

    def test_signed_complete_material_cannot_unlock_fixed_or_unknown_scope_migration(self):
        for kind in ['human_pcr', 'user_managed_agent_pcr', 'direct', 'unknown']:
            with self.subTest(kind=kind):
                entry = copy.deepcopy(self.entry)
                if kind in {'human_pcr', 'user_managed_agent_pcr'}:
                    entry['effective_scope'] = self.inventory['pcr_cut']['stream_ref']
                    entry['genesis_event_id'] = 'ak:event:' + entry['effective_scope']['realm_id'].split(':', 2)[2]
                f = m.fixture(self.inventory['replacement'], entry, self.inventory['pcr_cut'], scope_kind=kind)
                after = f['handoff']
                self.validate('content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_response_body', project_self_delivery(after['self_deliveries']['removed']))
                m.verify_signature(after['authorization'], after['current_delivery']['origin_public_key'], source=True)
                m.verify_signature(after['deliveries']['removed']['delivery_attestation'], after['current_delivery']['governor_public_key'], delivery=True)
                if kind == 'direct':
                    m.verify_self_retirement(f['self_deliveries']['removed'], f['authorization'], f['inventory'], entry,
                        f['reader_authority'], f['historical_completion_basis'], f['current_delivery'], '2026-11-09T00:00:03.000Z')
                with self.assertRaisesRegex(ValueError, 'forbids governance migration|unknown native scope origin'):
                    m.verify_self_retirement(after['self_deliveries']['removed'], after['authorization'], f['inventory'], entry,
                        f['reader_authority'], f['historical_completion_basis'], after['current_delivery'], '2026-11-09T00:06:02.000Z')

    def test_accepted_delivery_survives_offline_restart_without_becoming_a_new_live_acceptance(self):
        ledger = {}
        identity = m.accept_self_retirement(ledger, self.f['self_deliveries']['removed'], self.authorization,
            self.inventory, self.entry, self.reader, self.historical, self.route, '2026-11-09T00:00:03.000Z')
        restarted = json.loads(json.dumps(ledger))
        self.assertEqual(m.resume_accepted_retirement(restarted, identity, self.inventory, self.entry, self.reader),
                         self.f['results']['removed']['retirement_proof'])
        late = {}
        with self.assertRaises(ValueError):
            m.accept_self_retirement(late, self.f['self_deliveries']['removed'], self.authorization,
                self.inventory, self.entry, self.reader, self.historical, self.route, '2026-11-09T00:05:01.000Z')
        self.assertFalse(late)
        for reader in [{**self.reader, 'episode_current': False},
                       {**self.reader, 'role': 'agent_controller', 'control_authorized': False}]:
            with self.subTest(reader=reader), self.assertRaises(ValueError):
                m.resume_accepted_retirement(restarted, identity, self.inventory, self.entry, reader)
        with self.assertRaises(ValueError):
            m.resume_accepted_retirement({}, identity, self.inventory, self.entry, self.reader)
        changed = copy.deepcopy(restarted)
        changed[identity]['response']['delivery']['delivery_attestation']['recipient_service_id'] = 'ak:did_core:web:other.example'
        with self.assertRaises(ValueError):
            m.resume_accepted_retirement(changed, identity, self.inventory, self.entry, self.reader)

    def test_pending_retirement_then_rejoin_converges_through_normal_rekeyed_terminal(self):
        outer, inner, observations, terminals = {}, {}, {}, {}
        pending = m.transport_replay(outer, 'origin', 'peer', self.authorization, True,
            lambda: m.observe_delivery(observations, self.authorization,
                lambda: m.settle_retirement_for_scope(terminals, inner, self.authorization, False, None)))
        self.assertEqual(pending, {'state': 'pending'})
        fresh = self.fresh()
        with self.assertRaises(m.FirstFinalizationRejected):
            m.observe_delivery(observations, fresh,
                lambda: m.settle_retirement_for_scope(terminals, inner, fresh, True, None))
        identity = m.scope_episode_identity(self.authorization)
        other_episode = ('another-subject', 'another-episode')
        blockers = {identity, other_episode}
        winning = {**self.historical['scope_cut'], 'stream_position': 18,
                   'event_id': 'ak:event:' + m.b64(b'\x01' + bytes([212]) * 32),
                   'commit_id': 'ak:stream_commit:' + m.b64(b'\x01' + bytes([213]) * 32)}
        result = {'state': 'rekeyed', 'effective_scope': self.entry['effective_scope'],
                  'genesis_event_id': self.entry['genesis_event_id'], 'winning_commit': winning,
                  'remaining_old_leaf_count': 0, 'root_refs': ['sha256:' + '1' * 64]}
        self.validate('content-encryption.schema.json#/$defs/scope_cleanup', result)
        native = {'winning_commit': winning, 'current_eligible': True, 'accepted_rfc_complete': True,
                  'all_old_endpoints_removed': True, 'roots_and_backups_durable': True,
                  'current_governance_qualified': True, 'handoff_import_complete': True,
                  'terminal_at_completion_cut': False,
                  'accepted_commit_refs': [winning],
                  'replacement': self.authorization['replacement'], 'base_epoch': 12, 'epoch': 13}
        before = copy.deepcopy((terminals, blockers))
        with self.assertRaises(ValueError):
            m.complete_scope_rekey(terminals, blockers, self.authorization, result,
                {**native, 'roots_and_backups_durable': False})
        self.assertEqual((terminals, blockers), before)
        old_key = 'superseded-authorization'
        self.assertTrue(m.business_send_allowed(
            ordinary_gates=True, terminal=False, verified_current_cut=True,
            current_leaves={'healthy'}, excluded_endpoints={old_key}, fenced_endpoints={old_key}))
        self.assertEqual(m.complete_scope_rekey(terminals, blockers, self.authorization, result, native), result)
        self.assertEqual(terminals[identity]['cleanup'], result)

        self.assertEqual(blockers, {other_episode})
        self.assertEqual(m.observe_delivery(observations, self.authorization, lambda: self.fail('old observation changed')), pending)
        self.assertEqual(m.transport_replay(outer, 'origin', 'peer', self.authorization, True, lambda: self.fail('old body changed')), pending)
        for eligible in [True, False]:
            with self.assertRaises(m.FirstFinalizationRejected):
                m.settle_retirement_for_scope(terminals, inner, self.fresh(102), eligible, self.f['results']['removed'])
        self.assertEqual(terminals[identity]['cleanup'], result)

    def test_first_retired_terminal_and_its_intent_cannot_be_overwritten(self):
        terminals, ledger = {}, {}
        m.settle_retirement_for_scope(terminals, ledger, self.authorization, False, self.f['results']['removed'])
        before = copy.deepcopy((terminals, ledger))
        changed = self.fresh()
        changed['nonce_base64url'] = m.b64(bytes([103]) * 32)
        with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
            m.settle_retirement_for_scope(terminals, ledger, changed, False, self.f['results']['terminated'])
        self.assertEqual((terminals, ledger), before)
        with self.assertRaisesRegex(ValueError, 'revision_unavailable'):
            m.settle_retirement_for_scope(terminals, {}, self.authorization, True, None)
        self.assertEqual((terminals, ledger), before)

    def test_prose_and_operation_errors_preserve_pending_and_retirement_branch_gates(self):
        root = Path(m.__file__).resolve().parents[3]
        prose = (root / 'spec/v1/zh/crypto-media/content-history.md').read_text(encoding='utf-8')
        self.assertIn('pending不以全部历史已到齐为前提', prose)
        self.assertIn('removed／terminated仅核§10.1', prose)
        self.assertIn('已有rekeyed终局的episode不得再首次签发retirement', prose)
        mapping = json.loads((root / 'spec/v1/artifacts/registry/operations-error-mapping.json').read_text(encoding='utf-8'))
        selected = [row for row in mapping['operations'] if row['operation'] in {
            'ak.self.mls.recovery_scope.command.reconcile.v1', 'ak.peer.mls.recovery_scope.command.reconcile.v1'}]
        self.assertEqual(len(selected), 2)
        for row in selected:
            self.assertIn('first retirement without a prior terminal', row['description'])
            self.assertIn('existing removed/terminated terminal remains readable after rejoin', row['description'])
            self.assertIn('already finalized as rekeyed', row['description'])

    def test_sidecar_uses_its_fixed_home_station(self):
        target = {'kind': 'realm',
                  'realm_id': 'ak:realm:' + m.b64(b'\x01' + bytes([221]) * 32)}
        entry = {**self.entry, 'effective_scope': target,
                 'genesis_event_id': 'ak:event:' + m.b64(b'\x01' + bytes([223]) * 32)}
        f = m.fixture(self.inventory['replacement'], entry, self.inventory['pcr_cut'],
                      scope_kind='personal_sidecar', terminal_source_ref=self.inventory['pcr_cut'])
        after = f
        self.validate('content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_response_body',
                      project_self_delivery(after['self_deliveries']['removed']))
        m.verify_self_retirement(after['self_deliveries']['removed'], after['authorization'], f['inventory'],
            entry, f['reader_authority'], f['historical_completion_basis'], after['current_delivery'],
            '2026-11-09T00:00:03.000Z')
        self.assertEqual(f['inventory']['pcr_cut'], self.inventory['pcr_cut'])
        wrong = copy.deepcopy(after['current_delivery'])
        wrong['scope_authority']['effective_scope']['realm_id'] = 'ak:realm:' + m.b64(bytes([1]) * 33)
        with self.assertRaisesRegex(ValueError, 'no exact accepted native origin'):
            m.qualify_source(after['authorization'], f['inventory'], entry, f['reader_authority'], wrong,
                             '2026-11-09T00:00:03.000Z')


    def test_upstream_terminal_sources_are_native_qualified_and_remain_private(self):
        target = {'kind': 'realm',
                  'realm_id': 'ak:realm:' + m.b64(b'\x01' + bytes([224]) * 32)}
        entry = {**self.entry, 'effective_scope': target,
                 'genesis_event_id': 'ak:event:' + m.b64(b'\x01' + bytes([225]) * 32)}
        upstream = copy.deepcopy(self.historical['scope_cut'])
        upstream['event_id'] = 'ak:event:' + m.b64(b'\x01' + bytes([226]) * 32)
        upstream['commit_id'] = 'ak:stream_commit:' + m.b64(b'\x01' + bytes([229]) * 32)
        f = m.fixture(self.inventory['replacement'], entry, self.inventory['pcr_cut'], scope_kind='personal_sidecar', terminal_source_ref=upstream)
        response = f['self_deliveries']['terminated']
        self.validate('content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_response_body', project_self_delivery(response))
        proof = m.verify_self_retirement(response, f['authorization'], f['inventory'], entry, f['reader_authority'],
            f['historical_completion_basis'], f['current_delivery'], '2026-11-09T00:00:03.000Z')
        self.assertEqual(proof['scope_cut']['stream_ref'], target)
        self.assertNotEqual(upstream['stream_ref'], target)
        self.assertNotIn(upstream['event_id'], m.jcs(response).decode())
        self.assertNotIn(upstream['commit_id'], m.jcs(response).decode())
        for changed in [{'terminal_source_native_qualified': False},
                        {'terminal_source_ref': {**upstream, 'stream_position': upstream['stream_position'] + 1}}]:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                m.verify_retirement(f['results']['terminated'], f['authorization'], f['inventory'], entry,
                                    {**f['historical_completion_basis'], **changed})
        # This byte primitive does not claim current API eligibility after a principal terminal.
        pcr_source = self.inventory['pcr_cut']
        self.assertNotEqual(m.terminal_source_digest(entry, pcr_source, f['authorization']['nonce_base64url']),
                            m.terminal_source_digest(entry, upstream, f['authorization']['nonce_base64url']))

    def test_direct_keeps_its_fixed_governor(self):
        target = {'kind': 'realm', 'realm_id': 'ak:realm:' + m.b64(b'\x01' + bytes([227]) * 32)}
        entry = {**self.entry, 'effective_scope': target,
                 'genesis_event_id': 'ak:event:' + m.b64(b'\x01' + bytes([228]) * 32)}
        f = m.fixture(self.inventory['replacement'], entry, self.inventory['pcr_cut'], scope_kind='direct')
        self.assertNotEqual(target, f['inventory']['pcr_cut']['stream_ref'])
        self.assertEqual(f['inventory']['replacement']['actor_id'], self.inventory['replacement']['actor_id'])
        m.verify_self_retirement(f['self_deliveries']['removed'], f['authorization'], f['inventory'], entry,
            f['reader_authority'], f['historical_completion_basis'], f['current_delivery'], '2026-11-09T00:00:03.000Z')
        after = f['handoff']
        with self.assertRaisesRegex(ValueError, 'fixed native origin forbids governance migration'):
            m.verify_self_retirement(after['self_deliveries']['removed'], after['authorization'], f['inventory'], entry,
                f['reader_authority'], f['historical_completion_basis'], after['current_delivery'],
                '2026-11-09T00:06:02.000Z')

    def test_rejected_first_intent_stays_bound_across_entry_route_and_restart(self):
        f = self.f['combination_boundaries']['first_rejection']
        a, b = f['first_source'], f['other_source']
        inventory = f['inventory']
        self.validate('content-encryption.schema.json#/$defs/recovery_inventory', inventory)
        origin, governors, observations, outer = {}, {}, {}, {}
        for source, route in [(a, self.route), (b, f['other_route'])]:
            self.validate('content-encryption.schema.json#/$defs/recovery_scope_cleanup_authorization', source)
            m.qualify_source(source, inventory, source['inventory_entry'], self.reader, route,
                             '2026-11-09T00:00:03.000Z')
        def attempt(source, eligible):
            # A single origin CAS runs before signing/dispatch to any governor.
            m.reserve_intent(origin, source)
            return m.transport_replay(outer, 'current-subject', 'self', source, True,
                lambda: m.observe_delivery(observations, source,
                    lambda: m.settle_intent(governors, source, eligible, None)))
        with self.assertRaises(m.FirstFinalizationRejected):
            attempt(a, True)
        before = copy.deepcopy((origin, governors, observations, outer))
        origin = copy.deepcopy(origin)  # Protected-store restart; no outer-cache dependency.
        with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
            attempt(b, False)
        self.assertEqual((origin, governors, observations, outer), before)
        # A fresh governor's local table cannot authorize a changed I; the
        # origin authority prevents dispatch before any destination-side effect.
        b = {**b, 'destination_service_id': 'ak:did_core:web:another-governor.example'}
        with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
            m.reserve_intent(origin, b)
        self.assertIsNone(next(iter(origin.values()))['cleanup'])

    def test_rejected_intent_mutations_conflict_but_fresh_nonce_and_same_intent_continue(self):
        f = self.f['combination_boundaries']['first_rejection']
        a, b = f['first_source'], f['other_source']
        ledger = {}
        with self.assertRaises(m.FirstFinalizationRejected):
            m.settle_intent(ledger, a, True, None)
        changes = [ {'inventory_entry': b['inventory_entry']},
                    {'inventory_digest': 'sha256:' + '2' * 64},
                    {'replacement': {**a['replacement'], 'signature_key_base64url': m.b64(bytes([17]) * 32)}} ]
        for changed in changes:
            with self.subTest(changed=changed):
                before = copy.deepcopy(ledger)
                with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
                    m.settle_intent(ledger, {**a, **changed}, False, None)
                self.assertEqual(ledger, before)
        fresh = {**a, 'delivery_challenge_base64url': m.b64(bytes([105]) * 32)}
        self.assertEqual(m.settle_intent(ledger, fresh, False, None), {'state': 'pending'})
        other = {**b, 'nonce_base64url': m.b64(bytes([106]) * 32)}
        self.assertEqual(m.settle_intent(ledger, other, False, None), {'state': 'pending'})
        self.assertEqual(len(ledger), 2)

    def test_qualified_reservation_survives_temporary_failure_but_invalid_source_cannot_reserve(self):
        origin = {}
        for reader, now in [({**self.reader, 'episode_current': False}, '2026-11-09T00:00:03.000Z'),
                            (self.reader, self.authorization['expires_at'])]:
            with self.subTest(now=now), self.assertRaises(ValueError):
                m.qualify_source(self.authorization, self.inventory, self.entry, reader, self.route, now)
                m.reserve_intent(origin, self.authorization)
        self.assertFalse(origin)
        m.qualify_source(self.authorization, self.inventory, self.entry, self.reader, self.route,
                         '2026-11-09T00:00:03.000Z')
        m.reserve_intent(origin, self.authorization)
        before = copy.deepcopy(origin)
        with self.assertRaisesRegex(ValueError, 'revision_unavailable'):
            m.observe_delivery({}, self.authorization,
                lambda: (_ for _ in ()).throw(ValueError('revision_unavailable')))
        self.assertEqual(origin, before)

    def test_cross_destination_contenders_in_both_atomic_orders_keep_one_intent(self):
        f = self.f['combination_boundaries']['first_rejection']
        for first, second in [(f['first_source'], f['other_source']), (f['other_source'], f['first_source'])]:
            with self.subTest(first=first['inventory_entry']['effective_scope']):
                origin = {}
                m.reserve_intent(origin, first)
                before = copy.deepcopy(origin)
                with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
                    m.reserve_intent(origin, second)
                self.assertEqual(origin, before)
                self.assertEqual(len(origin), 1)

    def test_lawful_handoff_retains_rejected_reservation_before_fresh_observation(self):
        ledger = {}
        with self.assertRaises(m.FirstFinalizationRejected):
            m.settle_intent(ledger, self.authorization, True, None)
        imported = copy.deepcopy(ledger)
        after = self.f['handoff']
        m.qualify_source(after['authorization'], self.inventory, self.entry, self.reader, after['current_delivery'],
                         '2026-11-09T00:06:02.000Z')
        self.assertEqual(m.settle_intent(imported, after['authorization'], False, None), {'state': 'pending'})
        changed = {**after['authorization'], 'inventory_entry': {**self.entry, 'epoch': int(self.entry.get('epoch', '12')) + 1}}
        before = copy.deepcopy(imported)
        with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
            m.settle_intent(imported, changed, False, None)
        self.assertEqual(imported, before)

    def successor_context(self, state='rekeyed', extra_predecessor=None):
        f = copy.deepcopy(self.f['combination_boundaries']['continuous_recovery'])
        if extra_predecessor is not None:
            refs = sorted(f['route']['predecessor_authorization_event_ids'] + [extra_predecessor])
            key = m.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.f['origin_signing_seed_hex']))
            # Reserve the two additional Human recovery-unit positions. This
            # branch has a distinct final authorization/cut from the base case.
            ref = 'ak:event:' + m.b64(b'\x01' + bytes([253]) * 32)
            f['inventory']['replacement']['authorization_event_id'] = ref
            f['inventory']['pcr_cut'].update(event_id=ref,
                commit_id='ak:stream_commit:' + m.b64(b'\x01' + bytes([252]) * 32), stream_position=5)
            f['reader']['authorization_event_id'] = ref
            from tools.generators.lib.content_history import inventory_digest
            f['authorization'] = m.sign({**f['authorization'], 'replacement': f['inventory']['replacement'],
                'inventory_digest': inventory_digest(f['inventory']), 'census_commitment': m.census_commitment(refs, [])}, key, source=True)
            f['rekey_native']['replacement'] = f['inventory']['replacement']
            f['coverage']['supersedes_chain'][-1] = ref
            f['route']['predecessor_authorization_event_ids'] = refs
            f['coverage']['predecessor_authorization_event_ids'] = refs
            f['historical']['authorization'] = f['authorization']
        source = f['authorization']
        m.qualify_source(source, f['inventory'], self.entry, f['reader'], f['route'],
                         '2026-11-09T00:10:03.000Z')
        old, new = m.scope_episode_identity(self.authorization), m.scope_episode_identity(source)
        row = copy.deepcopy(f['predecessor_obligation'])
        row['intent_bytes'] = bytes.fromhex(row.pop('intent_bytes_hex'))
        terminals, intents, obligations, satisfactions = {}, {}, {old: row}, {}
        blockers = {old, new}
        self.assertEqual(m.settle_retirement_for_scope(terminals, intents, self.authorization, False, None),
                         {'state': 'pending'})
        if state == 'rekeyed':
            m.complete_scope_rekey(terminals, blockers, source, f['rekeyed'], f['rekey_native'])
        elif state != 'pending':
            cleanup = f['retirement_results'][state]
            m.verify_retirement(cleanup, source, f['inventory'], self.entry, f['historical'])
            m.settle_retirement_for_scope(terminals, intents, source, False, cleanup, f['route'])
            blockers.discard(new)  # Normal retirement's already qualified native terminal transaction.
        native = copy.deepcopy(f['coverage'])
        if state in {'removed', 'terminated'}:
            native['source_cleanup_digest'] = m.digest(f['retirement_results'][state])
            native['coverage_source_ref'] = f['retirement_results'][state]['retirement_proof']['scope_cut']
        if state == 'terminated':
            native.update(scope_terminal=True, terminal_irreversible=True, terminal_all_writes_blocked=True)
        return f, terminals, intents, obligations, satisfactions, blockers, native

    def custodies(self, records, native=None):
        """Fresh native-keeper model inputs, separate from the stored audit."""
        keeper = copy.deepcopy(native or self.f['combination_boundaries']['continuous_recovery']['coverage'])
        result = {}
        for identity, record in records.items():
            result[identity] = m.satisfaction_custody(record, keeper)
        return result

    def test_successor_rekey_satisfies_expired_predecessor_without_old_proof_or_reader_revival(self):
        f, terminals, intents, obligations, satisfactions, blockers, native = self.successor_context()
        source = f['authorization']
        old, new = m.scope_episode_identity(self.authorization), m.scope_episode_identity(source)
        unrelated = ('foreign-actor', 'unrelated-episode')
        blockers.add(unrelated)
        before = copy.deepcopy((terminals, intents, obligations))
        with self.assertRaises(ValueError):
            m.qualify_reader(self.inventory, {**self.reader, 'episode_current': False})
        with self.assertRaisesRegex(ValueError, 'expired'):
            m.qualify_source(self.authorization, self.inventory, self.entry, self.reader, self.route,
                             '2026-11-09T00:10:03.000Z')
        self.assertNotIn(new, blockers)
        self.assertIn(old, blockers)
        self.assertFalse(m.successor_completion_ready(terminals, obligations, satisfactions, source, [self.authorization]))
        record = m.satisfy_predecessor_obligation(terminals, obligations, satisfactions, blockers,
                                                 self.authorization, source, native)
        self.assertEqual((terminals, intents, obligations), before)
        self.assertNotIn(old, terminals)  # No fabricated E1 cleanup or ready result.
        self.assertEqual(blockers, {unrelated})
        self.assertTrue(m.successor_completion_ready(terminals, obligations, satisfactions, source,
                                                     [self.authorization], self.custodies(satisfactions)))
        restarted = copy.deepcopy(satisfactions)
        self.assertEqual(m.satisfy_predecessor_obligation(terminals, obligations, restarted, blockers,
            self.authorization, source, native, self.custodies(restarted)[old]), record)
        with self.assertRaises(ValueError):
            m.qualify_reader(self.inventory, {**self.reader, 'episode_current': False})

    def test_successor_retired_outcomes_satisfy_old_safety_only_and_terminal_never_reopens(self):
        for state in ['removed', 'terminated']:
            with self.subTest(state=state):
                f, terminals, _, obligations, records, blockers, native = self.successor_context(state)
                self.validate('content-encryption.schema.json#/$defs/scope_cleanup', f['retirement_results'][state])
                m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                                                 self.authorization, f['authorization'], native)
                self.assertFalse(blockers)
                self.assertEqual(next(iter(records.values()))['source_state'], state)

    def test_predecessor_own_terminal_winning_first_needs_no_fabricated_satisfaction(self):
        f, terminals, _, obligations, records, blockers, native = self.successor_context('pending')
        # Model the serialized race in which E1 natively completed before its
        # replacement lost authority. E2's historical source remains separate.
        result = copy.deepcopy(f['rekeyed'])
        result['winning_commit']['stream_position'] = 18
        result['winning_commit']['event_id'] = 'ak:event:' + m.b64(b'\x01' + bytes([238]) * 32)
        result['winning_commit']['commit_id'] = 'ak:stream_commit:' + m.b64(b'\x01' + bytes([239]) * 32)
        result['root_refs'] = ['sha256:' + '2' * 64]
        result['root_refs'] = ['sha256:' + 'a' * 64]
        old_native = {**f['rekey_native'], 'replacement': self.authorization['replacement'],
                      'winning_commit': result['winning_commit'], 'accepted_commit_refs': [result['winning_commit']]}
        m.complete_scope_rekey(terminals, blockers, self.authorization, result, old_native)
        # E2's External and subsequent repair have distinct accepted cuts.
        later = copy.deepcopy(f['rekeyed'])
        later['winning_commit']['stream_position'] = 20
        later['winning_commit']['event_id'] = 'ak:event:' + m.b64(b'\x01' + bytes([247]) * 32)
        later['winning_commit']['commit_id'] = 'ak:stream_commit:' + m.b64(b'\x01' + bytes([246]) * 32)
        later_native = {**f['rekey_native'], 'winning_commit': later['winning_commit'],
                        'accepted_commit_refs': [result['winning_commit'], later['winning_commit']],
                        'epoch': f['rekey_native']['epoch'] + 2}
        self.assertNotEqual(result['winning_commit']['commit_id'], later['winning_commit']['commit_id'])
        m.complete_scope_rekey(terminals, blockers, f['authorization'], later, later_native)
        self.assertTrue(m.successor_completion_ready(terminals, obligations, records, f['authorization'],
                                                     [self.authorization]))
        before = copy.deepcopy((terminals, records, blockers))
        with self.assertRaises(ValueError):
            m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                                             self.authorization, f['authorization'], native)
        self.assertEqual((terminals, records, blockers), before)
        self.assertFalse(records)

    def test_successor_cannot_supply_a_terminal_from_incomplete_normal_rekey(self):
        f = self.f['combination_boundaries']['continuous_recovery']
        for change in [{'accepted_rfc_complete': False}, {'current_eligible': False},
                       {'all_old_endpoints_removed': False}, {'roots_and_backups_durable': False},
                       {'epoch': int(self.entry.get('epoch', '12'))}, {'replacement': self.authorization['replacement']}]:
            with self.subTest(change=change):
                terminals, blockers = {}, {m.scope_episode_identity(f['authorization'])}
                before = copy.deepcopy((terminals, blockers))
                with self.assertRaises(ValueError):
                    m.complete_scope_rekey(terminals, blockers, f['authorization'], f['rekeyed'],
                                            {**f['rekey_native'], **change})
                self.assertEqual((terminals, blockers), before)

    def test_continuous_rekey_transaction_checks_predecessor_coverage_before_terminal_publication(self):
        for valid in [False, True]:
            with self.subTest(valid=valid):
                f, terminals, _, obligations, records, blockers, native = self.successor_context('pending')
                before = copy.deepcopy((terminals, records, blockers))
                coverage = native if valid else {**native, 'closed_admission_ids': []}
                if valid:
                    self.assertEqual(m.finalize_successor_rekey(terminals, obligations, records, blockers,
                        f['authorization'], f['rekeyed'], f['rekey_native'], [(self.authorization, coverage)]), f['rekeyed'])
                    self.assertFalse(blockers)
                    self.assertTrue(m.successor_completion_ready(terminals, obligations, records,
                                                                 f['authorization'], [self.authorization], self.custodies(records)))
                else:
                    with self.assertRaises(ValueError):
                        m.finalize_successor_rekey(terminals, obligations, records, blockers,
                            f['authorization'], f['rekeyed'], f['rekey_native'], [(self.authorization, coverage)])
                    self.assertEqual((terminals, records, blockers), before)

    def test_successor_delivery_waits_for_predecessor_records_then_fresh_observation_completes(self):
        f, terminals, _, obligations, records, blockers, native = self.successor_context('removed')
        observations, outer = {}, {}
        origin = m.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.f['origin_signing_seed_hex']))
        governor = m.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.f['governor_signing_seed_hex']))
        def compute(source):
            if not m.successor_completion_ready(terminals, obligations, records, source,
                                                [self.authorization], self.custodies(records)):
                return {'delivery': {'state': 'pending'}}
            cleanup = f['retirement_results']['removed']
            proof = cleanup['retirement_proof']
            delivery = m.sign({'request_digest': m.request_digest(source), 'authorization_digest': m.digest(source),
                'proof_digest': m.digest(proof), 'recipient_service_id': f['route']['origin_service_id'],
                'governance_station_id': f['route']['governance_station_id'], 'governance_generation': '0',
                'nonce_base64url': source['nonce_base64url'],
                'delivery_challenge_base64url': source['delivery_challenge_base64url'],
                'attested_at': '2026-11-09T00:10:03.000Z', 'expires_at': source['expires_at'],
                'verification_method': f['route']['governor_verification_method']}, governor, delivery=True)
            return {'delivery': {'cleanup': cleanup, 'delivery_attestation': delivery},
                    'attestor_signing_key': {'proof_digest': m.digest(proof),
                        'verification_method': proof['verification_method'],
                        'public_key_base64url': f['historical']['governor_public_key']},
                    'delivery_signing_key': {'delivery_digest': m.digest(delivery),
                        'verification_method': delivery['verification_method'],
                        'public_key_base64url': f['route']['governor_public_key']}}
        def observe(source):
            m.qualify_source(source, f['inventory'], self.entry, f['reader'], f['route'],
                             '2026-11-09T00:10:04.000Z')
            return m.transport_replay(outer, 'origin', 'self', source, True,
                lambda: m.observe_delivery(observations, source, lambda: compute(source)))
        pending = observe(f['authorization'])
        self.validate('content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_response_body', project_self_delivery(pending))
        m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                                         self.authorization, f['authorization'], native)
        self.assertEqual(observe(f['authorization']), pending)
        fresh = m.sign({**f['authorization'], 'delivery_challenge_base64url': m.b64(bytes([108]) * 32)}, origin, source=True)
        response = observe(fresh)
        self.validate('content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_response_body', project_self_delivery(response))
        self.assertEqual(m.verify_self_retirement(response, fresh, f['inventory'], self.entry, f['reader'],
            f['historical'], f['route'], '2026-11-09T00:10:04.000Z'), f['retirement_results']['removed']['retirement_proof'])

    def test_incomplete_predecessor_coverage_and_unqualified_sources_have_zero_release_effect(self):
        changes = [ {'source_native_qualified': False}, {'source_facts_durable': False},
                    {'supersedes_chain_qualified': False}, {'supersedes_chain': []},
                    {'covered_endpoint_ids': ['displaced-D1']}, {'closed_admission_ids': ['issued-claim']},
                    {'retained_fence_endpoint_ids': []}, {'all_admission_paths_closed': False},
                    {'all_old_endpoints_removed': False}, {'source_cleanup_digest': 'sha256:' + '0' * 64},
                    {'coverage_source_ref': {**self.historical['scope_cut'], 'stream_position': 999}},
                    {'genesis_event_id': 'foreign-genesis'}, {'subject_actor_id': {'kind': 'foreign'}},
                    {'effective_scope': {'kind': 'foreign'}} ]
        for change in changes:
            with self.subTest(change=change):
                f, terminals, _, obligations, records, blockers, native = self.successor_context()
                before = copy.deepcopy((terminals, obligations, records, blockers))
                with self.assertRaises(ValueError):
                    m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                        self.authorization, f['authorization'], {**native, **change})
                self.assertEqual((terminals, obligations, records, blockers), before)
        for flag in ['scope_terminal', 'terminal_irreversible', 'terminal_all_writes_blocked']:
            f, terminals, _, obligations, records, blockers, native = self.successor_context('terminated')
            before = copy.deepcopy((records, blockers))
            with self.assertRaises(ValueError):
                m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                    self.authorization, f['authorization'], {**native, flag: False})
            self.assertEqual((records, blockers), before)

    def test_foreign_episode_identity_missing_obligation_and_pending_successor_never_release(self):
        f, terminals, _, obligations, records, blockers, native = self.successor_context('pending')
        before = copy.deepcopy((records, blockers))
        with self.assertRaises(ValueError):
            m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                                             self.authorization, f['authorization'], native)
        self.assertEqual((records, blockers), before)
        f, terminals, _, obligations, records, blockers, native = self.successor_context()
        for old in [{**self.authorization, 'replacement': {**self.authorization['replacement'],
                         'actor_id': {'kind': 'foreign'}}},
                    {**self.authorization, 'inventory_entry': {**self.entry, 'genesis_event_id': 'foreign'}},
                    f['authorization']]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                m.satisfy_predecessor_obligation(terminals, obligations, records, blockers, old, f['authorization'], native)
        with self.assertRaises(ValueError):
            m.satisfy_predecessor_obligation(terminals, {}, records, blockers,
                                             self.authorization, f['authorization'], native)
        self.assertFalse(records)

    def test_multiple_predecessors_require_individual_causal_settlement_and_conflicts_preserve_first(self):
        middle = copy.deepcopy(self.authorization)
        middle['replacement']['authorization_event_id'] = 'ak:event:' + m.b64(b'\x01' + bytes([237]) * 32)
        middle['replacement']['endpoint']['device_id'] = 'ak:device:019a0000-0000-7000-8000-000000000005'
        middle_key = m.Ed25519PrivateKey.from_private_bytes(bytes([239]) * 32)
        middle['replacement']['signature_key_base64url'] = m.b64(middle_key.public_key().public_bytes(m.Encoding.Raw, m.PublicFormat.Raw))
        origin = m.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.f['origin_signing_seed_hex']))
        middle = m.sign({**middle, 'census_commitment': m.census_commitment([self.authorization['replacement']['authorization_event_id']], []),
                         'attested_at': '2026-11-09T00:06:00.000Z',
                         'expires_at': '2026-11-09T00:11:00.000Z'}, origin, source=True)
        f, terminals, _, obligations, records, blockers, native = self.successor_context(
            extra_predecessor=middle['replacement']['authorization_event_id'])
        mid_key = m.scope_episode_identity(middle)
        old_key = m.scope_episode_identity(self.authorization)
        obligations[mid_key] = {**copy.deepcopy(obligations[old_key]), 'request_digest': m.request_digest(middle),
                                'intent_bytes': m.jcs(m.request_intent(middle))}
        blockers.add(mid_key)
        native['supersedes_chain'].insert(1, middle['replacement']['authorization_event_id'])
        m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                                         self.authorization, f['authorization'], native)
        self.assertEqual(blockers, {mid_key})
        self.assertFalse(m.successor_completion_ready(terminals, obligations, records, f['authorization'],
                                                      [self.authorization, middle]))
        middle_native = {**native, 'supersedes_chain': native['supersedes_chain'][1:]}
        m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                                         middle, f['authorization'], middle_native)
        self.assertFalse(blockers)
        before = copy.deepcopy((records, blockers))
        with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
            m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                self.authorization, f['authorization'], {**native, 'supersedes_chain': [native['supersedes_chain'][0],
                                                                                      native['supersedes_chain'][-1]]})
        self.assertEqual((records, blockers), before)

    def test_machine_contract_separates_reservation_satisfaction_and_cleanup_wire_states(self):
        root = Path(m.__file__).resolve().parents[3]
        contract = json.loads((root / 'spec/v1/artifacts/registry/contract-registry.json').read_text(encoding='utf-8'))['content_encryption_contract']
        self.assertFalse(contract['retirement_idempotency']['reservation_is_scope_effect'])
        self.assertFalse(contract['retirement_idempotency']['fresh_challenge_may_change_intent'])
        self.assertEqual(contract['scope_cleanup_states'], ['rekeyed', 'removed', 'terminated'])
        self.assertEqual(contract['recovery_send_barrier']['key'][0], 'actor_id')
        satisfaction = contract['recovery_send_barrier']['predecessor_satisfaction']
        self.assertEqual(satisfaction['source_states'], contract['scope_cleanup_states'])
        self.assertIn('old_episode_read_denial', satisfaction['preserves'])
        self.assertEqual(satisfaction['prior_satisfaction']['completion_path'],
                         'reuse_verified_terminal_coverage_without_a_second_settlement')

    def test_signed_causal_association_is_closed_canonical_and_cannot_be_rebound_after_rejection(self):
        f = self.f['combination_boundaries']['continuous_recovery']
        source = f['authorization']
        key = m.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.f['origin_signing_seed_hex']))
        missing = copy.deepcopy(source)
        missing.pop('census_commitment')
        with self.assertRaises(ValidationError):
            self.validate('content-encryption.schema.json#/$defs/recovery_scope_cleanup_authorization', missing)
        ledger = {}
        with self.assertRaises(m.FirstFinalizationRejected):
            m.settle_intent(ledger, source, True, None, f['route'])
        for refs in [[], f['route']['predecessor_authorization_event_ids'] * 2,
                     [source['replacement']['authorization_event_id']]]:
            changed = m.sign({**source, 'census_commitment': m.census_commitment(refs, []),
                'delivery_challenge_base64url': m.b64(bytes([109]) * 32)}, key, source=True)
            before = copy.deepcopy(ledger)
            with self.subTest(refs=refs), self.assertRaises(ValueError):
                m.qualify_source(changed, f['inventory'], self.entry, f['reader'], f['route'],
                                 '2026-11-09T00:10:03.000Z')
            with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
                m.reserve_intent(ledger, changed)
            self.assertEqual(ledger, before)
        tampered = {**source, 'census_commitment': m.census_commitment([], [])}
        with self.assertRaises(InvalidSignature):
            m.verify_signature(tampered, f['route']['origin_public_key'], source=True)

    def test_missing_signed_predecessor_link_cannot_be_replaced_by_native_boolean(self):
        f, terminals, _, obligations, records, blockers, native = self.successor_context()
        before = copy.deepcopy((terminals, records, blockers))
        with self.assertRaises(ValueError):
            m.satisfy_predecessor_obligation(terminals, obligations, records, blockers, self.authorization,
                {**f['authorization'], 'census_commitment': m.census_commitment([], [])}, native)
        self.assertEqual((terminals, records, blockers), before)

        self.assertFalse(m.successor_completion_ready(terminals, obligations, records, f['authorization'], []))
        f, terminals, _, obligations, records, blockers, native = self.successor_context('pending')
        before = copy.deepcopy((terminals, records, blockers))
        with self.assertRaisesRegex(ValueError, 'incomplete signed predecessor census'):
            m.finalize_successor_rekey(terminals, obligations, records, blockers,
                f['authorization'], f['rekeyed'], f['rekey_native'], [])
        self.assertEqual((terminals, records, blockers), before)

    def reuse_context(self):
        f, terminals, intents, obligations, records, blockers, native = self.successor_context()
        third = copy.deepcopy(self.f['combination_boundaries']['satisfaction_reuse'])
        self.validate('content-encryption.schema.json#/$defs/recovery_inventory', third['inventory'])
        self.validate('content-encryption.schema.json#/$defs/recovery_scope_cleanup_authorization', third['authorization'])
        m.qualify_source(third['authorization'], third['inventory'], self.entry, third['reader'], third['route'],
                         '2026-11-09T00:20:03.000Z')
        bindings = {}
        with self.assertRaises(m.FirstFinalizationRejected):
            m.settle_intent(bindings, third['authorization'], True, None, third['route'])
        self.assertEqual(blockers, {m.scope_episode_identity(self.authorization)})
        # A qualified normal External/repair path, not the rejected reservation,
        # installs E3's business blocker before its final completion.
        blockers.add(m.scope_episode_identity(third['authorization']))
        return f, third, terminals, intents, obligations, records, blockers, native

    def test_frozen_ancestor_reuse_converges_in_both_orders_without_rewriting_original_audit(self):
        for earlier in [True, False]:
            with self.subTest(earlier_audit=earlier):
                f, third, terminals, _, obligations, records, blockers, native = self.reuse_context()
                old = m.scope_episode_identity(self.authorization)
                unrelated = ('other-actor', 'another-episode')
                blockers.add(unrelated)
                if earlier:
                    m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                        self.authorization, f['authorization'], native)
                original = m.jcs(records[old]) if earlier else None
                custody = self.custodies(records, third['coverage'])
                self.assertEqual(m.finalize_successor_rekey(terminals, obligations, records, blockers,
                    third['authorization'], third['rekeyed'], third['rekey_native'],
                    [(self.authorization, third['coverage'])], custody), third['rekeyed'])
                self.assertEqual(blockers, {unrelated})
                self.assertTrue(m.successor_completion_ready(terminals, obligations, records,
                    third['authorization'], [self.authorization], self.custodies(records, third['coverage'])))
                source = f['authorization'] if earlier else third['authorization']
                self.assertEqual(records[old]['successor_authorization_event_ref'], source['replacement']['authorization_event_id'])
                if earlier:
                    self.assertEqual(m.jcs(records[old]), original)
                saved = copy.deepcopy((records, blockers))
                # A late worker reads the established completion. An explicit
                # competing write remains a genuine conflict, in either order.
                m.verify_satisfaction_record(terminals, obligations, records, self.authorization,
                    self.custodies(records, third['coverage'])[old])
                other, other_native = (third['authorization'], third['coverage']) if earlier else (f['authorization'], native)
                with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
                    m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                        self.authorization, other, other_native)
                self.assertEqual((records, blockers), saved)
                with self.assertRaises(ValueError):
                    m.qualify_reader(f['inventory'], {**f['reader'], 'episode_current': False})

    def test_reuse_rejects_incomplete_current_custody_and_preserves_transaction(self):
        f, third, terminals, _, obligations, records, blockers, native = self.reuse_context()
        old = m.scope_episode_identity(self.authorization)
        m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                                        self.authorization, f['authorization'], native)
        custody = self.custodies(records, third['coverage'])
        changes = [{'current_governance_qualified': False}, {'source_retention_complete': False},
                   {'handoff_import_complete': False}, {'retained_fence_endpoint_ids': []},
                   {'closed_admission_ids': []}, {'record_digest': 'sha256:' + '0' * 64},
                   {'actor_id': {'kind': 'foreign'}}, {'effective_scope': {'kind': 'foreign'}},
                   {'genesis_event_id': 'foreign'}]
        for change in changes + [None]:
            with self.subTest(change=change):
                current = {} if change is None else {old: {**custody[old], **change}}
                before = copy.deepcopy((terminals, obligations, records, blockers))
                with self.assertRaises(ValueError):
                    m.finalize_successor_rekey(terminals, obligations, records, blockers,
                        third['authorization'], third['rekeyed'], third['rekey_native'],
                        [(self.authorization, third['coverage'])], current)
                self.assertEqual((terminals, obligations, records, blockers), before)

    def test_ready_uses_the_same_verified_reuse_gate_instead_of_record_presence(self):
        f, third, terminals, _, obligations, records, blockers, native = self.reuse_context()
        m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                                        self.authorization, f['authorization'], native)
        m.complete_scope_rekey(terminals, blockers, third['authorization'], third['rekeyed'], third['rekey_native'])
        custody = self.custodies(records, third['coverage'])
        self.assertFalse(m.successor_completion_ready(terminals, obligations, records,
            third['authorization'], [self.authorization]))
        self.assertTrue(m.successor_completion_ready(terminals, obligations, records,
            third['authorization'], [self.authorization], custody))
        wrong = {**self.authorization, 'nonce_base64url': m.b64(bytes([117]) * 32)}
        self.assertFalse(m.successor_completion_ready(terminals, obligations, records,
            third['authorization'], [wrong], custody))

    def test_mixed_previously_fulfilled_and_pending_ancestors_complete_atomically(self):
        second = copy.deepcopy(self.f['combination_boundaries']['continuous_recovery'])
        third = copy.deepcopy(self.f['combination_boundaries']['satisfaction_reuse'])
        a1, a2 = self.authorization, second['authorization']
        refs = sorted([a1['replacement']['authorization_event_id'], a2['replacement']['authorization_event_id']])
        origin = m.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.f['origin_signing_seed_hex']))
        # This scenario freezes both pending ancestors before E3 is registered.
        third['authorization'] = m.sign({**third['authorization'], 'census_commitment': m.census_commitment(refs, [])}, origin, source=True)
        third['route']['predecessor_authorization_event_ids'] = refs
        third['coverage']['predecessor_authorization_event_ids'] = refs
        fourth = m.satisfaction_reuse_fixture(self.f, third, third['authorization'], third['rekeyed'],
            third['rekey_native'], third['coverage'], seed=248, ordinal=4, minute=30, predecessor_refs=refs)
        for step, now in [(third, '2026-11-09T00:20:03.000Z'), (fourth, '2026-11-09T00:30:03.000Z')]:
            self.validate('content-encryption.schema.json#/$defs/recovery_inventory', step['inventory'])
            self.validate('content-encryption.schema.json#/$defs/scope_cleanup', step['rekeyed'])
            m.qualify_source(step['authorization'], step['inventory'], self.entry, step['reader'], step['route'], now)
        k1, k2 = m.scope_episode_identity(a1), m.scope_episode_identity(a2)
        row = copy.deepcopy(second['predecessor_obligation'])
        row['intent_bytes'] = bytes.fromhex(row.pop('intent_bytes_hex'))
        obligations = {k1: row, k2: {'request_digest': m.request_digest(a2), 'intent_bytes': m.jcs(m.request_intent(a2)),
                       'endpoint_ids': ['displaced-D1'], 'admission_ids': ['inflight-outgoing']}}
        terminals, records = {}, {}
        blockers = {k1, k2, m.scope_episode_identity(third['authorization']), m.scope_episode_identity(fourth['authorization'])}
        # E2 has an accepted normal-path safety obligation but no completed
        # terminal. E3's safe cut covers both; only E1's audit is settled first.
        m.complete_scope_rekey(terminals, blockers, third['authorization'], third['rekeyed'], third['rekey_native'])
        m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                                        a1, third['authorization'], third['coverage'])
        original = m.jcs(records[k1])
        native2 = {**fourth['coverage'], 'supersedes_chain': fourth['coverage']['supersedes_chain'][1:]}
        before = copy.deepcopy((terminals, records, blockers))
        with self.assertRaises(ValueError):
            m.finalize_successor_rekey(terminals, obligations, records, blockers,
                fourth['authorization'], fourth['rekeyed'], fourth['rekey_native'],
                [(a1, fourth['coverage']), (a2, {**native2, 'closed_admission_ids': []})],
                self.custodies(records, fourth['coverage']))
        self.assertEqual((terminals, records, blockers), before)
        m.finalize_successor_rekey(terminals, obligations, records, blockers,
            fourth['authorization'], fourth['rekeyed'], fourth['rekey_native'],
            [(a1, fourth['coverage']), (a2, native2)], self.custodies(records, fourth['coverage']))
        self.assertFalse(blockers)
        self.assertEqual(m.jcs(records[k1]), original)
        self.assertEqual(records[k2]['successor_authorization_event_ref'], fourth['authorization']['replacement']['authorization_event_id'])
        self.assertTrue(m.successor_completion_ready(terminals, obligations, records, fourth['authorization'],
            [a1, a2], self.custodies(records, fourth['coverage'])))

    def test_reuse_reverifies_original_evidence_even_when_the_record_digest_matches(self):
        f, third, terminals, _, obligations, records, blockers, native = self.reuse_context()
        old = m.scope_episode_identity(self.authorization)
        m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                                        self.authorization, f['authorization'], native)
        def mutate(record, kind):
            if kind == 'intent': record['predecessor_request_digest'] = 'sha256:' + '0' * 64
            if kind == 'signature': record['source_authorization']['signature'] = m.b64(bytes(64))
            if kind == 'role': record['source_native_basis']['origin_native_qualified'] = False
            if kind == 'method': record['source_native_basis']['origin_verification_method'] = 'did:web:wrong.example#key'
            if kind == 'window': record['source_native_basis']['causal_source_accepted_at'] = '2026-11-09T01:00:00.000Z'
            if kind == 'index': record['source_native_basis']['accepted_commit_refs'] = []
            if kind == 'cut': record['source_scope_cut']['stream_position'] += 1
            if kind == 'coverage': record['source_native_basis']['covered_endpoint_ids'] = []
            if kind == 'missing': record.pop('source_native_basis')
        for kind in ['intent', 'signature', 'role', 'method', 'window', 'index', 'cut', 'coverage', 'missing']:
            with self.subTest(kind=kind):
                changed = copy.deepcopy(records)
                mutate(changed[old], kind)
                # Even a matching digest cannot make false native evidence valid.
                custody = self.custodies(changed, third['coverage'])
                before = copy.deepcopy((terminals, changed, blockers))
                with self.assertRaises(ValueError):
                    m.finalize_successor_rekey(terminals, obligations, changed, blockers,
                        third['authorization'], third['rekeyed'], third['rekey_native'],
                        [(self.authorization, third['coverage'])], custody)
                self.assertEqual((terminals, changed, blockers), before)
        missing_terminal = copy.deepcopy(terminals)
        missing_terminal.pop(m.scope_episode_identity(f['authorization']))
        with self.assertRaises(ValueError):
            m.verify_satisfaction_record(missing_terminal, obligations, records, self.authorization,
                                         self.custodies(records, third['coverage'])[old])

    def test_restart_and_lawful_handoff_reuse_original_source_without_renewing_old_reader(self):
        f, third, terminals, _, obligations, records, blockers, native = self.reuse_context()
        old = m.scope_episode_identity(self.authorization)
        m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                                        self.authorization, f['authorization'], native)
        # JSON reload models protected private rows; native identity tuple keys
        # are kept as the store index instead of exposed portable JSON keys.
        restarted = {key: json.loads(json.dumps(row)) for key, row in records.items()}
        original = m.jcs(restarted[old])
        current = self.custodies(restarted, third['coverage'])
        m.verify_satisfaction_record(terminals, obligations, restarted, self.authorization, current[old])
        after = self.f['handoff']['current_delivery']
        m.qualify_scope_governance(third['inventory'], self.entry, after)
        with self.assertRaises(ValueError):
            m.verify_satisfaction_record(terminals, obligations, restarted, self.authorization,
                {**current[old], 'handoff_import_complete': False})
        m.verify_satisfaction_record(terminals, obligations, restarted, self.authorization, current[old])
        self.assertEqual(m.jcs(restarted[old]), original)
        self.assertEqual(m.finalize_successor_rekey(terminals, obligations, restarted, blockers,
            third['authorization'], third['rekeyed'], third['rekey_native'],
            [(self.authorization, third['coverage'])], current), third['rekeyed'])
        self.assertEqual(m.jcs(restarted[old]), original)
        with self.assertRaises(ValueError):
            m.qualify_source(f['authorization'], f['inventory'], self.entry, {**f['reader'], 'episode_current': False},
                f['route'], '2026-11-09T00:20:03.000Z')

    def test_original_retirement_audits_reverify_and_terminal_lifecycle_never_reopens(self):
        for state in ['removed', 'terminated']:
            with self.subTest(state=state):
                f, terminals, _, obligations, records, blockers, native = self.successor_context(state)
                old = m.scope_episode_identity(self.authorization)
                m.satisfy_predecessor_obligation(terminals, obligations, records, blockers,
                    self.authorization, f['authorization'], native)
                custody = self.custodies(records, native)
                m.verify_satisfaction_record(terminals, obligations, records, self.authorization, custody[old])
                third = self.f['combination_boundaries']['satisfaction_reuse']
                blockers.add(m.scope_episode_identity(third['authorization']))
                before = copy.deepcopy((terminals, records, blockers))
                if state == 'terminated':
                    with self.assertRaises(ValueError):
                        m.finalize_successor_rekey(terminals, obligations, records, blockers,
                            third['authorization'], third['rekeyed'], third['rekey_native'],
                            [(self.authorization, third['coverage'])], custody)
                    self.assertEqual((terminals, records, blockers), before)
                else:
                    # Rejoin authority is an independent native premise, never
                    # derived from the old removed result or its audit.
                    m.finalize_successor_rekey(terminals, obligations, records, blockers,
                        third['authorization'], third['rekeyed'], third['rekey_native'],
                        [(self.authorization, third['coverage'])], custody)

    def test_exact_commit_ref_index_rejects_aliases_and_candidate_native_mirror_tampering(self):
        f = self.f['combination_boundaries']['continuous_recovery']
        result, native = f['rekeyed'], f['rekey_native']
        for field, value in [('event_id', self.authorization['replacement']['authorization_event_id']),
                             ('commit_id', 'ak:stream_commit:' + m.b64(b'\x01' + bytes([255]) * 32)),
                             ('stream_position', 999), ('stream_ref', self.inventory['pcr_cut']['stream_ref'])]:
            with self.subTest(field=field):
                changed = copy.deepcopy(result)
                changed['winning_commit'][field] = value
                false_native = {**native, 'winning_commit': changed['winning_commit']}
                terminals, blockers = {}, {m.scope_episode_identity(f['authorization'])}
                before = copy.deepcopy((terminals, blockers))
                with self.assertRaises(ValueError):
                    m.complete_scope_rekey(terminals, blockers, f['authorization'], changed, false_native)
                self.assertEqual((terminals, blockers), before)
                with self.assertRaisesRegex(ValueError, 'inconsistent immutable'):
                    m.verify_exact_committed_ref(result['winning_commit'],
                        [result['winning_commit'], changed['winning_commit']])
        m.verify_exact_committed_ref(result['winning_commit'],
            [result['winning_commit'], copy.deepcopy(result['winning_commit'])])

    def test_terminal_boundary_does_not_revoke_safe_earlier_or_equal_target_cut_history(self):
        f = self.f['combination_boundaries']['continuous_recovery']
        result = f['rekeyed']
        cut = result['winning_commit']
        # Equal is possible for a derived terminal with no child tombstone;
        # the actual irreversible source is in its registered upstream stream.
        self.assertFalse(m.terminal_blocks_rekey(cut, result))
        later = {**cut, 'event_id': 'ak:event:' + m.b64(b'\x01' + bytes([248]) * 32),
                 'commit_id': 'ak:stream_commit:' + m.b64(b'\x01' + bytes([249]) * 32),
                 'stream_position': cut['stream_position'] + 1}
        self.assertFalse(m.terminal_blocks_rekey(later, result))
        self.assertTrue(m.terminal_blocks_rekey(cut, {**result, 'winning_commit': later}))


# --- Suite section: test_account_data_encrypted_values ---
"""Check encrypted values in the original document context and exact key binding."""

import json
import unittest
from unittest.mock import patch

from tools.artifact_lint import fixtures
from tools.artifact_lint.core import ARTIFACTS, Lint, schema_validator


def test_account_data_encrypted_values_read(name):
    return json.loads((ARTIFACTS / name).read_text(encoding="utf-8"))


KEYS = "registry/account-data-key-registry.json"
INBOX = "ak.notifications.inbox."
HLC = "01970e589d21-0001-a13f9c2e"
TIME = "2026-11-01T10:00:00.000Z"


def validator(pattern):
    row, = [x for x in test_account_data_encrypted_values_read(KEYS)["account_data_key_patterns"] if x["key_pattern"] == pattern]
    filename, marker, fragment = row["encrypted_value_schema"].partition("#")
    return schema_validator(ARTIFACTS / filename, marker + fragment)


class EncryptedAccountDataTest(unittest.TestCase):
    def test_file_transfer_delete_is_minimal_for_both_delivery_modes(self):
        schema = validator("ak.file_transfer.<transfer_key>")
        record = json.loads(test_account_data_encrypted_values_read("fixtures/file-transfer-stream-aead-fixture.json")["kat"]["record_json"])
        deleted = dict(kind="file_transfer", transfer_handle=record["transfer_handle"], updated_hlc=HLC, status="deleted")
        schema.validate(deleted)
        for value in (deleted, record):
            self.assertFalse(schema.is_valid(dict(value, updated_hlc="x")))
        self.assertFalse(schema.is_valid(dict(record, filename=None)))
        for ids in ([], [record["origin_device_id"]]):
            self.assertFalse(schema.is_valid(dict(record, access=dict(record["access"], recipient_device_ids=ids))))
        for bad in ("AA", "A" * 42 + "B", "A" * 44):
            delivery = dict(record["encryption"]["key_delivery"], content_key=bad)
            self.assertFalse(schema.is_valid(dict(record, encryption=dict(record["encryption"], key_delivery=delivery))))
        for field in deleted:
            self.assertFalse(schema.is_valid({k: v for k, v in deleted.items() if k != field}))
        self.assertFalse(schema.is_valid(dict(deleted, placeholder=None)))
        for bound in (False, True):
            if bound:
                record["access"] = dict(visibility="device_bound", recipient_device_ids=[record["origin_device_id"]])
                record["encryption"]["key_delivery"] = dict(
                    method="to_device_wrapped_key", key_message_kind="ak.file_transfer.key.v1")
                self.assertFalse(schema.is_valid(record))
                record["encryption"]["key_commitment"] = test_account_data_encrypted_values_read(
                    "fixtures/file-transfer-stream-aead-fixture.json")["kat"]["device_bound_commitment"]
            for status in ("available", "downloaded", "dismissed"):
                schema.validate(dict(record, status=status))
                self.assertFalse(schema.is_valid(dict(deleted, status=status)))
            self.assertFalse(schema.is_valid(dict(record, status="deleted")))
            for key in record.keys() - deleted.keys():
                self.assertFalse(schema.is_valid({**deleted, key: record[key]}), key)

    def test_inbox_is_a_bound_disposition(self):
        original = test_account_data_encrypted_values_read("fixtures/notification-inbox-account-data-fixture.json")["cases"][1]
        opaque = original["requests"][0]["content"]
        projection = test_account_data_encrypted_values_read("registry/id-kind-registry.json")["notification_projection_identity_contract"]["known_answer"]
        leaf = validator(INBOX + "<notification_id>")

        def valid(key, value):
            return leaf.is_valid(value) and key == INBOX + value["notification_id"]

        for identity in (projection["notification_id"], opaque["notification_id"]):
            key = INBOX + identity
            for state in ("dismissed", "archived"):
                value = dict(opaque, notification_id=identity, state=state)
                self.assertTrue(valid(key, value))
                other = "ak:notification:0196419b-0000-7000-8000-000000000009"
                self.assertFalse(valid(INBOX + other, value))
                for field in value:
                    self.assertFalse(valid(key, {k: v for k, v in value.items() if k != field}))
                for fields in (dict(state="read"), dict(state="unread"), dict(updated_hlc="x"),
                               dict(origin_device_id="x"), dict(preview="private")):
                    self.assertFalse(valid(key, {**value, **fields}))
        self.assertFalse(leaf.is_valid(projection["preimage"]))
        self.assertFalse(leaf.is_valid(dict(opaque, notification_id="ak:strand:" + "A" * 44)))

    def test_productivity_dispatch_matrix(self):
        strand = "ak:strand:AT0qp3NTTWtVZNVOgsvsAncs9xRV-c5HXCz7uzXd7NQS"
        message = dict(strand_id=strand, track_name="discussion", content=dict(kind="ak.content.text", body="hello"))
        cases = {
            "ak.reminder.<id>": dict(kind="reminder", target_ref=strand, due_at=TIME),
            "ak.scheduled_send.<scheduled_send_id>": dict(
                kind="scheduled_send", scheduled_send_id="ak:scheduled_send:0196419b-0000-7000-8000-000000000002",
                send_at=TIME, message_payload=message, dispatch_state="pending",
                executor_device_id="ak:device:0196419b-0000-7000-8000-000000000003"),
            "ak.snooze.<target_key>": dict(kind="snooze", target_ref=strand, snooze_expires_at=TIME),
            "ak.saved_item.<collection_key>.<target_key>": dict(kind="saved_item", collection_title="work", target_ref=strand),
        }
        for pattern in cases:
            leaf = validator(pattern)
            for key, value in cases.items():
                with self.subTest(pattern=pattern, key=key):
                    candidate = dict(value, updated_hlc=HLC)
                    if key == pattern:
                        leaf.validate(candidate)
                        if candidate["kind"] == "scheduled_send":
                            token = strand.split(":")[-1]
                            pair = dict(candidate_event_id="ak:event:" + token)
                            self.assertFalse(leaf.is_valid(dict(candidate, **pair)))
                            locked = dict(candidate, dispatch_state="dispatching", **pair)
                            leaf.validate(locked)
                            self.assertFalse(leaf.is_valid(dict(locked, candidate_message_id="ak:message:" + token)))
                            for field in pair:
                                self.assertFalse(leaf.is_valid({k: v for k, v in locked.items() if k != field}))
                    else:
                        self.assertFalse(leaf.is_valid(candidate))

    def test_reverse_binding_cannot_select_union_or_sibling(self):
        known = {"event_kinds": {x["event_kind"] for x in test_account_data_encrypted_values_read("registry/event-kind-registry.json")["event_kinds"]}}
        original = fixtures.load_json
        for fragment in ("", "#/$defs/snooze", "#/$defs/absent", "#/$defs/reminder"):
            data = test_account_data_encrypted_values_read(KEYS)
            row = next(x for x in data["account_data_key_patterns"] if x["key_pattern"] == "ak.reminder.<id>")
            row["encrypted_value_schema"] = "schemas/personal-productivity.schema.json" + fragment

            def load(lint, path):
                return data if path == ARTIFACTS / KEYS else original(lint, path)

            lint = Lint()
            with patch.object(fixtures, "load_json", load):
                fixtures.check_account_data_key_registry(lint, known)
            if fragment == "#/$defs/reminder":
                self.assertEqual(lint.errors, [])
            else:
                self.assertTrue(any("reverse binding" in error for error in lint.errors))


# --- Suite section: test_account_data_revision_name_gate ---
"""Mutation tests for the canonical account-data CAS revision field."""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_ACCOUNT_DATA_REVISION_NAME_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_ACCOUNT_DATA_REVISION_NAME_GATE_ROOT))

from tools.artifact_lint import identity_and_authz as gate
from tools.artifact_lint.core import Lint


def test_account_data_revision_name_gate_read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class AccountDataRevisionNameGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.documents = {
            path.resolve(): test_account_data_revision_name_gate_read(path)
            for path in (
                gate.EVENT_SCHEMA,
                gate.OPERATIONS_SCHEMA,
                gate.SUBMIT_SCHEMA,
                gate.ACCOUNT_DATA_REVISION_NAME_CONTRACT_REGISTRY,
                gate.KEY_REGISTRY,
                gate.ACCOUNT_DATA_REVISION_NAME_ERROR_MAPPING,
                gate.VECTOR_REGISTRY,
                gate.ACCOUNT_DATA_REVISION_NAME_FIXTURE,
            )
        }

    def run_gate(self, mutate=None) -> list[str]:
        documents = copy.deepcopy(self.documents)
        if mutate is not None:
            mutate(documents)
        original = gate.load_json

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            resolved = Path(path).resolve()
            return documents.get(resolved) if resolved in documents else original(lint, path)

        gate.load_json = load_json
        try:
            lint = Lint()
            gate.check_account_data_revision_name(lint)
            return lint.errors
        finally:
            gate.load_json = original

    def assert_red(self, mutate, marker: str) -> None:
        errors = self.run_gate(mutate)
        self.assertTrue(any(marker in error for error in errors), errors)

    def test_complete_contract_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_dual_fields_cannot_be_accepted(self) -> None:
        def mutate(documents: dict) -> None:
            documents[gate.EVENT_SCHEMA.resolve()]["$defs"]["account_data_set_payload"]["additionalProperties"] = True

        self.assert_red(mutate, "must remain closed")

    def test_revision_type_cannot_be_weakened(self) -> None:
        def mutate(documents: dict) -> None:
            properties = documents[gate.EVENT_SCHEMA.resolve()]["$defs"]["account_data_set_payload"]["properties"]
            properties["expected_server_revision"] = {"type": "object"}

        self.assert_red(mutate, "non-negative integer")

    def test_private_effect_contract_is_guarded(self) -> None:
        def mutate(documents: dict) -> None:
            write = documents[gate.ACCOUNT_DATA_REVISION_NAME_CONTRACT_REGISTRY.resolve()]["event_kind_registry"]["actor_private_contracts"]["event_writes"][gate.ACCOUNT_DATA_REVISION_NAME_EVENT_KIND]
            write["concurrency"]["precondition"] = "payload.expected_commit_id equals current"

        self.assert_red(mutate, "private effect contract uses the shared revision field")

    def test_rewording_keeps_structural_evidence(self) -> None:
        def mutate(documents: dict) -> None:
            contract = documents[gate.ACCOUNT_DATA_REVISION_NAME_CONTRACT_REGISTRY]
            event = gate._account_data_revision_name_find(contract["event_kind_registry"]["event_kinds"], "event_kind", gate.ACCOUNT_DATA_REVISION_NAME_EVENT_KIND)
            operation = gate._account_data_revision_name_find(contract["operation_registry"]["operations"], "operation", gate.ACCOUNT_DATA_REVISION_NAME_OPERATION)
            vector = gate._account_data_revision_name_find(documents[gate.VECTOR_REGISTRY]["vectors"], "vector", gate.ACCOUNT_DATA_REVISION_NAME_VECTOR_ID)
            payload = documents[gate.EVENT_SCHEMA]["$defs"]["account_data_set_payload"]
            text = "Only expected_server_revision is valid for server_revision_cas. See zh/models/account-data.md."
            event["payload"] = operation["notes"] = vector["description"] = payload["description"] = text
            documents[gate.KEY_REGISTRY]["registry_rules"] = [text]

        self.assertEqual(self.run_gate(mutate), [])

    def test_request_cannot_accept_unsigned_revision(self) -> None:
        def mutate(documents: dict) -> None:
            request = documents[gate.SUBMIT_SCHEMA]["$defs"]["ActorPrivateEventSubmitRequestBody"]
            request["properties"]["expected_server_revision"] = {"type": "integer"}

        self.assert_red(mutate, "only through the signed Event")

    def test_projection_cannot_use_an_unrelated_source(self) -> None:
        def mutate(documents: dict) -> None:
            write = documents[gate.ACCOUNT_DATA_REVISION_NAME_CONTRACT_REGISTRY]["event_kind_registry"]["actor_private_contracts"]["event_writes"][gate.ACCOUNT_DATA_REVISION_NAME_EVENT_KIND]
            revision = gate._account_data_revision_name_find(write["value_projection"]["members"], "target", "revision")
            revision["source"] = "checked_add(payload.other,1)"

        self.assert_red(mutate, "increment the signed server revision")

    def test_vector_cannot_detach_fixture(self) -> None:
        def mutate(documents: dict) -> None:
            vector = gate._account_data_revision_name_find(documents[gate.VECTOR_REGISTRY]["vectors"], "vector", gate.ACCOUNT_DATA_REVISION_NAME_VECTOR_ID)
            vector["applies_to_fixtures"] = []

        self.assert_red(mutate, "must exercise")

    def test_negative_case_cannot_pass_for_an_unrelated_reason(self) -> None:
        name = "account_data_set_missing_revision_rejected"
        for field, value in (("expect_valid", True), ("schema_ref", "wrong"), ("instance", {})):
            with self.subTest(field=field):
                def mutate(documents: dict) -> None:
                    case = gate._account_data_revision_name_find(documents[gate.ACCOUNT_DATA_REVISION_NAME_FIXTURE]["schema_validation_cases"], "name", name)
                    case[field] = value

                self.assert_red(mutate, name)

    def test_runner_invokes_gate(self) -> None:
        source = (TEST_ACCOUNT_DATA_REVISION_NAME_GATE_ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8")
        self.assertIn("check_account_data_revision_name(lint)", source)


# --- Suite section: test_actor_profile_status_projection ---
"""Account status reaches a profile reader as a projection, and only there.

`identity/account-lifecycle.md` section 3 closes the account status enum at six
values and calls itself the v1 wire truth, and section 4 is normative that an
`AccountStatusRecord` is not an Event and enters no authority stream, no
StreamCommit, no Control Proposal and no reducer.

`actor-profile.schema.json` used to carry a `status` member that copied that
enum, and `discovery/profiles-presence.md` section 2.2 copied it a third time --
as four values, one of which (`deleted`) has never existed anywhere in the
repository, while `soft_logged_out`, `locked` and the actual irreversible
terminal state `erasure_pending` were all missing.

The copies were the smaller half of the defect. A durable member of the profile
object that no reducer may produce and no author may self-report is unwritable
by construction: it sat optional forever, and every reader that saw it absent
was free to guess. The member now lives in the read response as
`actor-profile-operations.schema.json#/$defs/account_status_projection`, which
carries the record identity and `status_sequence` the reader needs in order to check
what it is being handed, and whose absence is defined to mean unknown.

So: one closed enum in the account contract, one copy in the read projection
that must equal it exactly, nothing on the durable object, and nothing
hand-copied into prose.
"""


import json
import re
import sys
import unittest
from pathlib import Path

TEST_ACTOR_PROFILE_STATUS_PROJECTION_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_ACTOR_PROFILE_STATUS_PROJECTION_ROOT))

SPEC = TEST_ACTOR_PROFILE_STATUS_PROJECTION_ROOT / "spec" / "v1"
TEST_ACTOR_PROFILE_STATUS_PROJECTION_SCHEMAS = SPEC / "artifacts" / "schemas"

LIFECYCLE = SPEC / "zh" / "identity" / "account-lifecycle.md"
PROFILES = SPEC / "zh" / "discovery" / "profiles-presence.md"

_ENUM_HEADING = "## 3. Account Status Values"


def _account_status_values() -> list[str]:
    section = LIFECYCLE.read_text(encoding="utf-8").split(_ENUM_HEADING, 1)[1]
    bullets = section.split("\n**", 1)[0]
    return re.findall(r"^- `([a-z_]+)`$", bullets, flags=re.MULTILINE)


def _load(name: str) -> dict:
    return json.loads((TEST_ACTOR_PROFILE_STATUS_PROJECTION_SCHEMAS / name).read_text(encoding="utf-8"))


class ActorProfileStatusProjectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.profile = _load("actor-profile.schema.json")
        cls.operations = _load("actor-profile-operations.schema.json")
        cls.account = _load("account-operations.schema.json")
        cls.projection = cls.operations["$defs"]["account_status_projection"]
        cls.values = _account_status_values()

    def test_the_lifecycle_enum_is_the_six_closed_values(self) -> None:
        self.assertEqual(
            self.values,
            [
                "active",
                "soft_logged_out",
                "locked",
                "suspended",
                "deactivated",
                "erasure_pending",
            ],
        )

    def test_the_account_contract_closes_the_same_set(self) -> None:
        record = self.account["$defs"]["account_status_record"]
        self.assertEqual(record["properties"]["status"]["enum"], self.values)

    def test_the_read_projection_copies_the_account_contract_exactly(self) -> None:
        self.assertEqual(self.projection["properties"]["status"]["enum"], self.values)

    def test_the_durable_object_carries_no_status_member(self) -> None:
        """account-lifecycle.md section 4: AccountStatusRecord is not an Event.

        It never reaches a reducer, so no `state_writes[]` row of the
        actor_profile family could derive this member, and no author may be
        trusted to report a value the Account Authority signs elsewhere. A
        durable member with no possible producer is not an optional field, it
        is an unwritable one.
        """
        self.assertNotIn("status", self.profile["properties"])
        self.assertNotIn("status", self.profile.get("required", []))
        definition = self.profile["$defs"]["actor_profile_definition"]
        self.assertNotIn("status", definition["properties"])
        text = LIFECYCLE.read_text(encoding="utf-8")
        self.assertIn("`AccountStatusRecord` 不是 Event", text)

    def test_the_projection_carries_what_a_reader_must_re_check(self) -> None:
        """A bare status string cannot be checked against anything.

        The reader is told which account and which record it is looking at, and
        gets the `status_sequence` it needs to order the record against its own
        replica head. All four are required together: a projection missing any
        of them is a value the caller can only take on faith.
        """
        self.assertEqual(
            sorted(self.projection["required"]),
            ["account_id", "account_status_record_id", "status", "status_sequence"],
        )
        self.assertFalse(self.projection["additionalProperties"])

    def test_the_projection_is_optional_and_its_absence_means_unknown(self) -> None:
        resolved = self.operations["$defs"]["resolved_actor_profile"]
        self.assertEqual(
            resolved["properties"]["account_status"],
            {"$ref": "#/$defs/account_status_projection"},
        )
        self.assertNotIn("account_status", resolved.get("required", []))
        prose = PROFILES.read_text(encoding="utf-8")
        self.assertIn("**省略表示未知**", prose)
        self.assertIn("MUST NOT 把缺失", prose)

    def test_no_profile_surface_offers_a_deleted_status(self) -> None:
        """It was never a value; the irreversible terminal state is erasure_pending."""
        self.assertNotIn("deleted", self.values)
        self.assertNotIn("deleted", self.projection["properties"]["status"]["enum"])
        offered = [
            line
            for line in PROFILES.read_text(encoding="utf-8").splitlines()
            if "`deleted`" in line
        ]
        self.assertEqual(offered, [])

    def test_the_prose_hand_copies_no_status_enum(self) -> None:
        """The table row that copied the six values is gone with the member.

        What replaces it is a pointer to the two schemas, so there is no third
        place for the set to drift in.
        """
        prose = PROFILES.read_text(encoding="utf-8")
        self.assertNotIn("| `status` |", prose)
        self.assertIn("`status` 不是 durable profile 成员（normative）", prose)
        self.assertIn("account_status_projection", self.operations["$defs"])


# --- Suite section: test_device_key_selectors ---
"""Directory request shape and cross-entry invariants for both wire surfaces."""

from copy import deepcopy
import json
import unittest

from tools.artifact_lint.core import ARTIFACTS, Lint, jsonschema_errors
from tools.generators.lib.reference_json import jcs_bytes


TEST_DEVICE_KEY_SELECTORS_FIXTURE = ARTIFACTS / "fixtures/keypackage-lifecycle-fixture.json"
FIELD = "device_key_selectors"


def accepts(request, destination=None):
    prefix = "peer_" if destination else ""
    ref = f"schemas/keys-operations.schema.json#/$defs/{prefix}keys_query_request_body"
    if jsonschema_errors(Lint(), TEST_DEVICE_KEY_SELECTORS_FIXTURE, ref, request):
        return False
    keys = [jcs_bytes(item["account_id"]) for item in request[FIELD]]
    return keys == sorted(set(keys)) and all(
        not destination or item["account_id"]["station_id"] == destination
        for item in request[FIELD]
    )


class DirectorySelectors(unittest.TestCase):
    def test_request_matrix(self):
        cases = json.loads(TEST_DEVICE_KEY_SELECTORS_FIXTURE.read_text("utf8"))["schema_validation_cases"]
        peer = next(c["instance"] for c in cases if c["name"] == "realm_peer_lookup_valid")
        station = peer[FIELD][0]["account_id"]["station_id"]
        entries = [
            dict(account_id=dict(principal_id=f"ak:did_core:web:p{i:02}.example", station_id=station),
                 device_ids=[f"ak:device:0196419b-0000-7000-8000-{i:012}"])
            for i in range(17)
        ]
        devices = [f"ak:device:0196419b-0000-7000-8000-{i:012}" for i in range(33)]
        for base, target in (({}, None), (peer, station)):
            request = dict(base, device_key_selectors=entries[:2])
            for count in (2, 16):
                self.assertTrue(accepts(dict(request, device_key_selectors=entries[:count]), target))
            self.assertTrue(accepts(dict(request, device_key_selectors=[
                dict(entries[0], device_ids=devices[:32])]), target))
            for bad in ([], entries, entries[0], entries[1::-1], entries[:1] * 2,
                        [entries[0], dict(entries[0], device_ids=devices[1:2])],
                        *([dict(entries[0], device_ids=ids)] for ids in ([], devices, devices[:1] * 2))):
                self.assertFalse(accepts(dict(request, device_key_selectors=bad), target))
            for alias in ("device_keys", "device_key_selector"):
                altered = deepcopy(request)
                altered[alias] = altered[FIELD]
                self.assertFalse(accepts(altered, target))
                del altered[FIELD]
                self.assertFalse(accepts(altered, target))
        self.assertFalse(accepts(peer, "ak:did_core:web:elsewhere.example"))


# --- Suite section: test_device_possession_transcript_contract ---
"""Branch-specific device proofs and generation anchor signatures."""


import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

TEST_DEVICE_POSSESSION_TRANSCRIPT_CONTRACT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_DEVICE_POSSESSION_TRANSCRIPT_CONTRACT_ROOT))

from tools.artifact_lint import core

TEST_DEVICE_POSSESSION_TRANSCRIPT_CONTRACT_ARTIFACTS = TEST_DEVICE_POSSESSION_TRANSCRIPT_CONTRACT_ROOT / "spec" / "v1" / "artifacts"
EVENT_PAYLOAD_SCHEMA = TEST_DEVICE_POSSESSION_TRANSCRIPT_CONTRACT_ARTIFACTS / "schemas" / "event-payload.schema.json"
TEST_DEVICE_POSSESSION_TRANSCRIPT_CONTRACT_FIXTURE = TEST_DEVICE_POSSESSION_TRANSCRIPT_CONTRACT_ARTIFACTS / "fixtures" / "pcr-genesis-fixture.json"


class PairingSingleSourceTests(unittest.TestCase):
    def test_pairing_only_public_key_and_metadata_are_closed(self):
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource

        docs = [json.loads(path.read_text(encoding="utf-8"))
                for path in (TEST_DEVICE_POSSESSION_TRANSCRIPT_CONTRACT_ARTIFACTS / "schemas").glob("*.schema.json")]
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
        cls.fixture = core.parse_json_file(TEST_DEVICE_POSSESSION_TRANSCRIPT_CONTRACT_FIXTURE)
        cls.payload = cls.fixture["founding_authorize"]["payload"]

    def test_device_signature_only_on_pairing(self):
        for path, name in ((EVENT_PAYLOAD_SCHEMA, "device_authorize_payload"),
                           (TEST_DEVICE_POSSESSION_TRANSCRIPT_CONTRACT_ARTIFACTS / "schemas/current-state.schema.json", "device_authorization_value")):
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
        kat = core.parse_json_file(TEST_DEVICE_POSSESSION_TRANSCRIPT_CONTRACT_ARTIFACTS / "fixtures/crypto-signature-fixture.json")["transcript_kats"][domain]
        proof = dict(kat["carrier"])
        del proof["device_signature"]
        validator = core.schema_validator(TEST_DEVICE_POSSESSION_TRANSCRIPT_CONTRACT_ARTIFACTS / "schemas/device-pairing.schema.json",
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


# --- Suite section: test_did_freshness_ongoing_governance ---
"""Verify ongoing_governance DID freshness is restricted to the 4 registered org/service operations."""


from pathlib import Path
import unittest

from tools.artifact_lint import core


TEST_DID_FRESHNESS_ONGOING_GOVERNANCE_ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
EXPECTED_ONGOING_GOVERNANCE_OPERATIONS = {
    "ak.root.identity.organization_registration.command.ensure.v1",
    "ak.root.identity.organization_registration.command.prepare.v1",
    "ak.root.identity.organization_registration.command.revoke.v1",
    "ak.root.identity.service_registration.command.ensure.v1",
}


def resolve_did_freshness_for_action(
    *,
    site_kind: str,
    site_id: str,
    subject_role: str,
    call_sites_by_key: dict[tuple[str, str], dict],
) -> tuple[str | None, str | None]:
    """Registered call sites are the sole source of DID freshness; subject_role never auto-enables it."""
    _ = subject_role
    row = call_sites_by_key.get((site_kind, site_id))
    if row is None:
        return (None, None)
    return (row["evidence_class"], row["freshness_profile"])


class DidFreshnessOngoingGovernanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.freshness = core.parse_json_file(TEST_DID_FRESHNESS_ONGOING_GOVERNANCE_ARTIFACTS / "registry/did-freshness-profile-registry.json")
        cls.catalog = core.parse_json_file(TEST_DID_FRESHNESS_ONGOING_GOVERNANCE_ARTIFACTS / "registry/contract-registry.json")
        cls.prose = (
            Path(__file__).resolve().parents[3]
            / "spec/v1/zh/identity/did-usage-and-verification.md"
        ).read_text(encoding="utf-8")

    def test_profile_and_prose_exclude_agent_from_ongoing_governance(self) -> None:
        profile = next(
            row
            for row in self.freshness["profiles"]
            if row["freshness_profile"] == "ak.did_freshness.ongoing_governance.v1"
        )
        self.assertIn("organization and service", profile["description"])
        self.assertIn("user-managed Agent", profile["description"])
        self.assertNotIn("organization, Agent and service", profile["description"])
        self.assertNotIn("organization、Agent 或 service", self.prose)

    def test_exact_three_organization_and_one_service_positive_call_sites(self) -> None:
        ongoing_sites = [
            row
            for row in self.freshness["call_sites"]
            if row["evidence_class"] == "ongoing_governance"
            or row["freshness_profile"] == "ak.did_freshness.ongoing_governance.v1"
        ]
        self.assertEqual(len(ongoing_sites), 4)
        for row in ongoing_sites:
            self.assertEqual(row["site_kind"], "operation")
            self.assertEqual(row["evidence_class"], "ongoing_governance")
            self.assertEqual(row["freshness_profile"], "ak.did_freshness.ongoing_governance.v1")
        self.assertEqual({row["site_id"] for row in ongoing_sites}, EXPECTED_ONGOING_GOVERNANCE_OPERATIONS)

        org_ops = [op for op in EXPECTED_ONGOING_GOVERNANCE_OPERATIONS if ".organization_registration." in op]
        svc_ops = [op for op in EXPECTED_ONGOING_GOVERNANCE_OPERATIONS if ".service_registration." in op]
        self.assertEqual(len(org_ops), 3)
        self.assertEqual(len(svc_ops), 1)

        catalog_ops = {
            row["operation"]: row
            for row in self.catalog["operation_registry"]["operations"]
        }
        for op_id in sorted(EXPECTED_ONGOING_GOVERNANCE_OPERATIONS):
            with self.subTest(operation_id=op_id):
                did_auth = catalog_ops[op_id]["did_authority"]
                self.assertEqual(did_auth["evidence_class"], "ongoing_governance")
                self.assertEqual(
                    did_auth["freshness_profile"],
                    "ak.did_freshness.ongoing_governance.v1",
                )

    def test_agent_live_and_historical_actions_never_trigger_ongoing_governance(self) -> None:
        by_key = {
            (row["site_kind"], row["site_id"]): row
            for row in self.freshness["call_sites"]
        }
        agent_live_and_historical_inputs = [
            ("event_kind", "ak.agent.provision"),
            ("event_kind", "ak.agent.key.authorize"),
            ("event_kind", "ak.agent.key.revoke"),
            ("event_kind", "ak.agent.pause"),
            ("event_kind", "ak.agent.resume"),
            ("event_kind", "ak.agent.deactivate"),
            ("operation", "ak.self.agent.resource.get.v1"),
            ("operation", "ak.gate.account.session_grant.command.issue.v1"),
            ("operation", "ak.peer.contact.command.submit.v1"),
            ("verifier_action", "ak.verifier.mls.roster_attestor_at_signed_times.v1"),
        ]
        for site_kind, site_id in agent_live_and_historical_inputs:
            with self.subTest(site_kind=site_kind, site_id=site_id):
                evidence_class, profile_id = resolve_did_freshness_for_action(
                    site_kind=site_kind,
                    site_id=site_id,
                    subject_role="agent",
                    call_sites_by_key=by_key,
                )
                self.assertNotEqual(evidence_class, "ongoing_governance")
                self.assertNotEqual(profile_id, "ak.did_freshness.ongoing_governance.v1")
                if site_id == "ak.verifier.mls.roster_attestor_at_signed_times.v1":
                    self.assertEqual(evidence_class, "accepted_at_history")
                    self.assertIsNone(profile_id)


# --- Suite section: test_did_key_artifact_values ---
"""Mutation tests for did:key values and the constructive witness vector."""


import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

TEST_DID_KEY_ARTIFACT_VALUES_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_DID_KEY_ARTIFACT_VALUES_ROOT))

from tools.artifact_lint import fixtures as fixture_gate
from tools.artifact_lint import fixtures as value_gate
from tools.artifact_lint.core import Lint

TEST_DID_KEY_ARTIFACT_VALUES_FIXTURE = TEST_DID_KEY_ARTIFACT_VALUES_ROOT / "spec/v1/artifacts/fixtures/did-webvh-witness-fixture.json"


class DidKeyArtifactValuesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.body = json.loads(TEST_DID_KEY_ARTIFACT_VALUES_FIXTURE.read_text(encoding="utf-8"))
        self.value_overrides: dict[Path, object] = {}

    def witness_errors(self) -> list[str]:
        original = fixture_gate.load_json

        def fake(lint: Lint, path: Path):
            if Path(path).resolve() == TEST_DID_KEY_ARTIFACT_VALUES_FIXTURE.resolve():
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
            if Path(path).resolve() == TEST_DID_KEY_ARTIFACT_VALUES_FIXTURE.resolve():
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
        vectors_path = TEST_DID_KEY_ARTIFACT_VALUES_ROOT / "spec/v1/artifacts/fixtures/did-webvh-v1-fixture.json"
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
        source = (TEST_DID_KEY_ARTIFACT_VALUES_ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8")
        self.assertIn("check_did_webvh_witness_fixture(lint)", source)
        self.assertIn("check_did_key_artifact_values(lint)", source)


# --- Suite section: test_human_pcr_admission_selector ---
"""Mutation tests for the two human Principal Control Realm admission branches.

A human ``ak.realm.create`` used to be routed by a ``did_inception`` reference
whose closed union made the reference name an immutable Event, while the only
DID inception material is method-native and is never an Arkret Event. The branch
was therefore unsatisfiable, and its sibling delegated branch was distinguished
by that same reference count. The branches are now split on the presence of the
executor pair, so these tests read the canonical selector out of
contract-registry.json and prove the split over every pair combination instead of
restating the admission rules a second time.
"""


import json
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

TEST_HUMAN_PCR_ADMISSION_SELECTOR_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_HUMAN_PCR_ADMISSION_SELECTOR_ROOT))

from tools.pipeline.event_admission_contract import predicate_schema, selected_branches

TEST_HUMAN_PCR_ADMISSION_SELECTOR_ARTIFACTS = TEST_HUMAN_PCR_ADMISSION_SELECTOR_ROOT / "spec" / "v1" / "artifacts"
EXECUTOR_PAIR = ("executed_by", "authorization_ref")

# The executor pair members are typed: executed_by is the composite actor_id and
# authorization_ref is one of the closed authority references. The selector only
# looks at presence, so it accepted placeholder strings here for as long as these
# tests existed -- including a bare "ak:actor:..." spelling that no schema in the
# repository defines. Presence tests that use values the wire would reject cannot
# tell a routing bug from a shape bug, so both members are the same values the
# fixture admits, and the identity is asserted below rather than assumed.
CONSTRUCTIVE_FIXTURE = "fixtures/content-bound-event-id-fixture.json"
DELEGATED_CASE = "organization_governed_pcr_genesis_derives_a_distinct_realm"
SELF_CASE = (
    "principal_control_realm_id_is_event_derived_and_nonzero_nibble_rejected"
)
MATRIX_CASE = (
    "human_pcr_admission_selection_is_exclusive_over_the_executor_pair"
)


def load(relative: str) -> dict:
    return json.loads((TEST_HUMAN_PCR_ADMISSION_SELECTOR_ARTIFACTS / relative).read_text(encoding="utf-8"))


def schema_registry() -> Registry:
    resources = []
    for path in sorted((TEST_HUMAN_PCR_ADMISSION_SELECTOR_ARTIFACTS / "schemas").glob("*.schema.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        schema_id = document.get("$id")
        if isinstance(schema_id, str):
            resources.append((schema_id, Resource.from_contents(document)))
    return Registry().with_resources(resources)


class HumanPcrAdmissionSelectorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = load("registry/contract-registry.json")["event_kind_registry"]
        cls.envelope = load("schemas/event-envelope.schema.json")
        row = next(
            event
            for event in cls.registry["event_kinds"]
            if event["event_kind"] == "ak.realm.create"
        )
        cls.branches = [
            (admission, Draft202012Validator(guard))
            for admission, guard in selected_branches(row)
        ]

    def select(self, instance: dict) -> str:
        matched = [
            admission
            for admission, validator in self.branches
            if validator.is_valid(instance)
        ]
        self.assertEqual(len(matched), 1, f"{instance!r} selected {matched!r}")
        return matched[0]

    @classmethod
    def case(cls, name: str) -> dict:
        fixture = load(CONSTRUCTIVE_FIXTURE)
        return next(case for case in fixture["cases"] if case.get("name") == name)

    def human_create(self, **members: object) -> dict:
        instance = {"kind": "ak.realm.create", "payload": {"object": {"purpose": "principal_control"}}}
        instance.update(members)
        return instance

    def executor_pair(self) -> dict:
        delegated = self.case(DELEGATED_CASE)["complete_wire_event"]
        return {member: delegated[member] for member in EXECUTOR_PAIR}

    def test_executor_pair_absence_selects_the_self_principal_branch(self) -> None:
        self.assertEqual(self.select(self.human_create()), "registration_anchor")

    def test_executor_pair_presence_selects_the_delegated_branch(self) -> None:
        instance = self.human_create(**self.executor_pair())
        self.assertEqual(self.select(instance), "delegated_pcr_genesis")

    def test_the_pair_members_are_the_shapes_the_envelope_schema_accepts(self) -> None:
        # A presence selector cannot notice a malformed member, so the values used
        # here have to be checked against the closed envelope somewhere or the test
        # suite silently documents a wire form that does not exist.
        envelope = Draft202012Validator(
            self.envelope, registry=schema_registry()
        )
        for name in (SELF_CASE, DELEGATED_CASE):
            with self.subTest(case=name):
                event = self.case(name)["complete_wire_event"]
                self.assertEqual(
                    [error.message for error in envelope.iter_errors(event)], []
                )

    def test_descriptor_belongs_to_human_unit_not_organization_genesis(self) -> None:
        import copy

        envelope = Draft202012Validator(self.envelope, registry=schema_registry())
        human = copy.deepcopy(self.case(SELF_CASE)["complete_wire_event"])
        organization = copy.deepcopy(self.case(DELEGATED_CASE)["complete_wire_event"])
        self.assertTrue(envelope.is_valid(human))
        self.assertTrue(envelope.is_valid(organization))
        self.assertNotIn("founding_device_descriptor", organization["payload"]["object"])
        missing = copy.deepcopy(human)
        del missing["payload"]["object"]["founding_device_descriptor"]
        self.assertFalse(envelope.is_valid(missing))
        organization["payload"]["object"]["founding_device_descriptor"] = human["payload"]["object"]["founding_device_descriptor"]
        self.assertFalse(envelope.is_valid(organization))

    def test_each_complete_event_selects_exactly_its_declared_branch(self) -> None:
        for name in (SELF_CASE, DELEGATED_CASE):
            with self.subTest(case=name):
                case = self.case(name)
                self.assertEqual(self.select(case["complete_wire_event"]), case["admission"])

    def test_a_partial_executor_pair_is_denied_with_no_fallback(self) -> None:
        pair = self.executor_pair()
        for member in EXECUTOR_PAIR:
            with self.subTest(member=member):
                self.assertEqual(
                    self.select(self.human_create(**{member: pair[member]})), "deny"
                )

    def test_a_null_executor_member_counts_as_present(self) -> None:
        for member in EXECUTOR_PAIR:
            with self.subTest(member=member):
                self.assertEqual(self.select(self.human_create(**{member: None})), "deny")
        both_null = self.human_create(executed_by=None, authorization_ref=None)
        self.assertEqual(self.select(both_null), "delegated_pcr_genesis")

    def test_the_two_human_branches_never_overlap(self) -> None:
        # selected_branches() builds every guard as predicate_i AND NOT(any other
        # predicate), so two guards can never both accept one instance and
        # intersecting them is a tautology that passes even if two variants are
        # written to match the same Event. Overlap is only observable on the
        # unguarded `when` predicates.
        row = next(
            event
            for event in self.registry["event_kinds"]
            if event["event_kind"] == "ak.realm.create"
        )
        guards = {admission for admission, _ in self.branches}
        self.assertIn("registration_anchor", guards)
        self.assertIn("delegated_pcr_genesis", guards)
        predicates = [
            (variant["admission"], Draft202012Validator(predicate_schema(variant["when"])))
            for variant in row["admission_variants"][:-1]
        ]
        pair = self.executor_pair()
        for present in ([], ["executed_by"], ["authorization_ref"], list(EXECUTOR_PAIR)):
            instance = self.human_create(**{member: pair[member] for member in present})
            accepting = [
                admission for admission, validator in predicates if validator.is_valid(instance)
            ]
            with self.subTest(present=present):
                self.assertLessEqual(
                    len(accepting),
                    1,
                    f"unguarded admission predicates {accepting} all accept {instance!r}",
                )

    def test_the_guard_subtraction_is_what_makes_guards_disjoint(self) -> None:
        # Pins the reason the test above cannot use the guards. If selected_branches()
        # ever stops subtracting the sibling predicates, this fails and the overlap
        # test above becomes the only thing standing between two variants and a
        # silent double match.
        row = next(
            event
            for event in self.registry["event_kinds"]
            if event["event_kind"] == "ak.realm.create"
        )
        guard = dict(selected_branches(row))["registration_anchor"]
        self.assertIn("not", json.dumps(guard))

    def test_the_registry_declares_exactly_the_selectors_the_projection_supports(self) -> None:
        declared = set(self.registry["admission_predicate_contract"]["non_otherwise_selectors"])
        self.assertIn("top_level_fields_absent", declared)
        for selector in declared:
            with self.subTest(selector=selector):
                try:
                    predicate_schema({selector: self.sample_value(selector)})
                except ValueError as error:
                    self.assertNotIn("unknown admission selector", str(error))
        with self.assertRaises(ValueError):
            predicate_schema({"top_level_fields_absent_extra": ["executed_by"]})

    def test_presence_and_absence_selectors_cannot_be_combined(self) -> None:
        with self.assertRaises(ValueError):
            predicate_schema(
                {
                    "payload_path": "object.purpose",
                    "const": "principal_control",
                    "top_level_fields_present": ["executed_by"],
                    "top_level_fields_absent": ["authorization_ref"],
                }
            )

    def test_absence_is_evaluated_member_by_member(self) -> None:
        guard = predicate_schema({"top_level_fields_absent": list(EXECUTOR_PAIR)})
        self.assertEqual(
            guard,
            {"allOf": [{"not": {"required": ["executed_by"]}}, {"not": {"required": ["authorization_ref"]}}]},
        )

    def lint_errors_with_registry_mutation(self, mutate) -> list[str]:
        from tools.artifact_lint import bindings, core

        event_path = TEST_HUMAN_PCR_ADMISSION_SELECTOR_ARTIFACTS / "registry" / "event-kind-registry.json"
        original_load_json = bindings.load_json

        def load_json_with_mutation(lint, path):
            document = original_load_json(lint, path)
            if Path(path).resolve() == event_path.resolve():
                document = json.loads(json.dumps(document))
                mutate(document)
            return document

        bindings.load_json = load_json_with_mutation
        try:
            lint = core.Lint()
            bindings.check_event_admission_coverage(lint)
            return lint.errors
        finally:
            bindings.load_json = original_load_json

    def test_a_selector_declared_but_not_validated_fails_the_gate(self) -> None:
        def mutate(registry: dict) -> None:
            registry["admission_predicate_contract"]["non_otherwise_selectors"]["ref_absent"] = {
                "value_shape": "string"
            }

        errors = self.lint_errors_with_registry_mutation(mutate)
        self.assertTrue(
            any("non_otherwise_selectors MUST be exactly the selector" in error for error in errors),
            errors,
        )

    def test_dropping_the_absence_selector_from_the_registry_fails_the_gate(self) -> None:
        def mutate(registry: dict) -> None:
            del registry["admission_predicate_contract"]["non_otherwise_selectors"]["top_level_fields_absent"]

        errors = self.lint_errors_with_registry_mutation(mutate)
        self.assertTrue(
            any("non_otherwise_selectors MUST be exactly the selector" in error for error in errors),
            errors,
        )

    def test_combining_both_field_selectors_in_one_variant_fails_the_gate(self) -> None:
        def mutate(registry: dict) -> None:
            row = next(event for event in registry["event_kinds"] if event["event_kind"] == "ak.realm.create")
            variant = next(v for v in row["admission_variants"] if v["admission"] == "registration_anchor")
            variant["when"]["top_level_fields_present"] = ["executed_by"]

        errors = self.lint_errors_with_registry_mutation(mutate)
        self.assertTrue(
            any("MUST NOT combine top_level_fields_present" in error for error in errors),
            errors,
        )

    def test_an_out_of_vocabulary_field_member_fails_the_gate(self) -> None:
        def mutate(registry: dict) -> None:
            row = next(event for event in registry["event_kinds"] if event["event_kind"] == "ak.realm.create")
            variant = next(v for v in row["admission_variants"] if v["admission"] == "registration_anchor")
            variant["when"]["top_level_fields_absent"] = ["executed_by", "applet_id"]

        errors = self.lint_errors_with_registry_mutation(mutate)
        self.assertTrue(
            any("top_level_fields_absent MUST be a non-empty unique subset" in error for error in errors),
            errors,
        )

    def test_realm_envelope_selector_is_closed_and_preserves_missing_field_rejection(self):
        identities = load("fixtures/managed-governance-fixture.json")["identities"]
        resources = schema_registry()
        for path in ["scope_ref.kind", "actor_id.kind"]:
            guard = Draft202012Validator({"$id": self.envelope["$id"],
                **predicate_schema({"envelope_path":path,"const":"realm"})}, registry=resources)
            first, second = path.split(".")
            valid = identities["bot"] if first == "actor_id" else {"kind": "realm", "realm_id": identities["realm_id"]}
            wrong_kind = identities["alice"] if first == "actor_id" else {"kind": "account"}
            self.assertTrue(guard.is_valid({first: valid}))
            self.assertFalse(guard.is_valid({}))
            self.assertFalse(guard.is_valid({first: wrong_kind}))
            if first == "actor_id":
                self.assertFalse(guard.is_valid({first: {second: "realm"}}))
        with self.assertRaises(ValueError):predicate_schema({"envelope_path":"authorization_ref","const":"x"})

    @staticmethod
    def sample_value(selector: str) -> object:
        return {
            "payload_path": "object.purpose",
            "envelope_path": "scope_ref.kind",
            "const": "principal_control",
            "not_const": "agent_control",
            "ref_role": "attestation",
            "ref_critical": True,
            "ref_exact_count": 1,
            "top_level_fields_present": ["executed_by"],
            "top_level_fields_absent": ["executed_by"],
        }[selector]


# --- Suite section: test_key_backup_active_series_source_anchor_gate ---
"""Mutation tests for the active-series canonical source-anchor closure."""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_GATE_ROOT))

from tools.artifact_lint import identity_and_authz as gate
from tools.artifact_lint.core import Lint


def test_key_backup_active_series_source_anchor_gate_read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class KeyBackupActiveSeriesSourceAnchorGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.documents = {
            gate.KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA.resolve(): test_key_backup_active_series_source_anchor_gate_read(gate.KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA),
            gate.KEY_BACKUP_SCHEMA.resolve(): test_key_backup_active_series_source_anchor_gate_read(gate.KEY_BACKUP_SCHEMA),
            gate.KEYS_OPERATIONS_SCHEMA.resolve(): test_key_backup_active_series_source_anchor_gate_read(gate.KEYS_OPERATIONS_SCHEMA),
            gate.EVENT_PAYLOAD_SCHEMA.resolve(): test_key_backup_active_series_source_anchor_gate_read(gate.EVENT_PAYLOAD_SCHEMA),
            gate.KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_CONTRACT_REGISTRY.resolve(): test_key_backup_active_series_source_anchor_gate_read(gate.KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_CONTRACT_REGISTRY),
            gate.KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_FIXTURE.resolve(): test_key_backup_active_series_source_anchor_gate_read(gate.KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_FIXTURE),
        }

    def run_gate(self, mutate=None) -> list[str]:
        documents = copy.deepcopy(self.documents)
        if mutate is not None:
            mutate(documents)
        original = gate.load_json

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            resolved = Path(path).resolve()
            if resolved in documents:
                return documents[resolved]
            return original(lint, path)

        gate.load_json = load_json
        try:
            lint = Lint()
            gate.check_key_backup_active_series_source_anchor(lint)
            return lint.errors
        finally:
            gate.load_json = original

    def assert_red(self, mutate, marker: str) -> None:
        errors = self.run_gate(mutate)
        self.assertTrue(any(marker in error for error in errors), errors)

    def test_complete_contract_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_source_ref_alias_fails(self) -> None:
        def mutate(documents: dict) -> None:
            schema = documents[gate.KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA.resolve()]
            schema["properties"]["source_ref"] = schema["properties"].pop("source_commit_ref")
            required=schema["required"]
            required[required.index("source_commit_ref")] = "source_ref"

        self.assert_red(mutate, "require source_commit_ref exactly once")

    def test_source_checkpoint_cannot_be_duplicated_in_the_active_series_schema(self) -> None:
        def mutate(documents: dict) -> None:
            documents[gate.KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA.resolve()]['$defs']['source_commit_ref'] = copy.deepcopy(
                documents[gate.KEY_BACKUP_SCHEMA.resolve()]['properties']['source_commit_ref'])
        self.assert_red(mutate, 'duplicate source checkpoint')

    def test_full_committed_event_ref_members_fail(self) -> None:
        def mutate(documents: dict) -> None:
            anchor = documents[gate.KEY_BACKUP_SCHEMA.resolve()]["properties"]["source_commit_ref"]
            anchor["properties"]["commit_ref"] = {"type": "object"}

        self.assert_red(mutate, "exactly two members")

    def test_stream_commit_id_cannot_weaken_to_object(self) -> None:
        def mutate(documents: dict) -> None:
            anchor = documents[gate.KEY_BACKUP_SCHEMA.resolve()]["properties"]["source_commit_ref"]
            anchor["properties"]["stream_commit_id"] = {"type": "object"}

        self.assert_red(mutate, "strong StreamCommitId")

    def test_source_anchor_cannot_be_open(self) -> None:
        def mutate(documents: dict) -> None:
            documents[gate.KEY_BACKUP_SCHEMA.resolve()]["properties"]["source_commit_ref"]["additionalProperties"] = True

        self.assert_red(mutate, "must remain closed")

    def test_projection_cannot_reuse_payload_name(self) -> None:
        def mutate(documents: dict) -> None:
            projection = documents[gate.KEYS_OPERATIONS_SCHEMA.resolve()]["$defs"]["backup_active_series_state"]
            projection["properties"]["source_commit_ref"] = projection["properties"].pop("authority_commit_id")
            projection["required"][projection["required"].index("authority_commit_id")] = "source_commit_ref"

        self.assert_red(mutate, "projection provenance")

    def test_pcr_only_requires_device_and_account(self):
        for field in ["actor_id", "device_authorize_event_id", "extra"]:
            def mutate(documents):
                properties = documents[gate.KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA.resolve()]["properties"]
                if field == "actor_id":
                    properties["actor_id"] = {"type": "object"}
                elif field == "extra":
                    properties["manager_ref"] = {}
                else:
                    properties["signature_proof"]["required"].remove(field)
            with self.subTest(field=field):
                self.assert_red(mutate, "PCR branch")

    def test_projection_union_closed(self):
        def mutate(documents):
            documents[gate.KEYS_OPERATIONS_SCHEMA.resolve()]["$defs"]["keys_backups_list_response_body"]["oneOf"].append({})
        self.assert_red(mutate, "projection")

    def test_registry_must_pin_canonical_shape(self) -> None:
        def mutate(documents: dict) -> None:
            registry = documents[gate.KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_CONTRACT_REGISTRY.resolve()]["event_kind_registry"]["event_kinds"]
            row = gate._key_backup_active_series_source_anchor_find(registry, "event_kind", gate.KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_EVENT_KIND)
            row["payload"] = "Key backup active series selection."
            row["state_writes"][0]["notes"] = "Active series selection."

        self.assert_red(mutate, "does not pin source_commit_ref")

    def test_fixture_cannot_drop_legacy_alias_rejection(self) -> None:
        def mutate(documents: dict) -> None:
            fixture = documents[gate.KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_FIXTURE.resolve()]
            fixture["schema_validation_cases"] = [
                case
                for case in fixture["schema_validation_cases"]
                if case.get("name") != "key_backup_active_series_source_ref_alias_rejected"
            ]

        self.assert_red(mutate, "schema fixture omits")

    def test_runner_invokes_gate(self) -> None:
        source = (TEST_KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_GATE_ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8")
        self.assertIn("check_key_backup_active_series_source_anchor(lint)", source)


# --- Suite section: test_key_backup_envelope_source_anchor_gate ---
"""Mutation tests for the key-backup envelope source-anchor closure."""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_GATE_ROOT))

from tools.artifact_lint import identity_and_authz as gate
from tools.artifact_lint.core import Lint


def test_key_backup_envelope_source_anchor_gate_read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class KeyBackupEnvelopeSourceAnchorGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.documents = {
            gate.ENVELOPE_SCHEMA.resolve(): test_key_backup_envelope_source_anchor_gate_read(gate.ENVELOPE_SCHEMA),
            gate.KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA.resolve(): test_key_backup_envelope_source_anchor_gate_read(gate.KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA),
            gate.KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY.resolve(): test_key_backup_envelope_source_anchor_gate_read(gate.KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY),
            gate.KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_FIXTURE.resolve(): test_key_backup_envelope_source_anchor_gate_read(gate.KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_FIXTURE),
        }

    def run_gate(self, mutate=None) -> list[str]:
        documents = copy.deepcopy(self.documents)
        if mutate is not None:
            mutate(documents)
        original = gate.load_json

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            resolved = Path(path).resolve()
            if resolved in documents:
                return documents[resolved]
            return original(lint, path)

        gate.load_json = load_json
        try:
            lint = Lint()
            gate.check_key_backup_envelope_source_anchor(lint)
            return lint.errors
        finally:
            gate.load_json = original

    def assert_red(self, mutate, marker: str) -> None:
        errors = self.run_gate(mutate)
        self.assertTrue(any(marker in error for error in errors), errors)

    @staticmethod
    def schema_row(documents: dict) -> dict:
        rows = documents[gate.KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY.resolve()]["schema_registry"]["schemas"]
        return gate._key_backup_envelope_source_anchor_find(rows, "schema", gate.KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_SCHEMA_ID)

    def test_complete_contract_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_source_ref_alias_fails(self) -> None:
        def mutate(documents: dict) -> None:
            schema = documents[gate.ENVELOPE_SCHEMA.resolve()]
            schema["properties"]["source_ref"] = schema["properties"].pop("source_commit_ref")

        self.assert_red(mutate, "source_commit_ref property is missing")

    def test_optional_source_cannot_become_required(self) -> None:
        def mutate(documents: dict) -> None:
            documents[gate.ENVELOPE_SCHEMA.resolve()]["required"].append("source_commit_ref")

        self.assert_red(mutate, "must remain optional")

    def test_full_committed_event_ref_member_fails(self) -> None:
        def mutate(documents: dict) -> None:
            anchor = documents[gate.ENVELOPE_SCHEMA.resolve()]["properties"]["source_commit_ref"]
            anchor["properties"]["committed_event_ref"] = {"type": "object"}

        self.assert_red(mutate, "exactly two members")

    def test_stream_commit_id_cannot_weaken(self) -> None:
        def mutate(documents: dict) -> None:
            anchor = documents[gate.ENVELOPE_SCHEMA.resolve()]["properties"]["source_commit_ref"]
            anchor["properties"]["stream_commit_id"] = {"type": "string"}

        self.assert_red(mutate, "strong StreamCommitId")

    def test_generation_cannot_become_string(self) -> None:
        def mutate(documents: dict) -> None:
            anchor = documents[gate.ENVELOPE_SCHEMA.resolve()]["properties"]["source_commit_ref"]
            anchor["properties"]["device_generation"] = {"type": "string"}

        self.assert_red(mutate, "positive integer PCR generation")

    def test_source_anchor_cannot_be_open(self) -> None:
        def mutate(documents: dict) -> None:
            documents[gate.ENVELOPE_SCHEMA.resolve()]["properties"]["source_commit_ref"]["additionalProperties"] = True

        self.assert_red(mutate, "must remain closed")

    def test_builder_cannot_accept_committed_event_ref(self) -> None:
        def mutate(documents: dict) -> None:
            builder = self.schema_row(documents)["authoring_contract"]["successor_builder_input"]
            builder["forbidden_inputs"].remove("CommittedEventRef")

        self.assert_red(mutate, "forbidden-input set is incomplete")

    def test_post_signature_alias_rewrite_cannot_be_allowed(self) -> None:
        def mutate(documents: dict) -> None:
            signing = self.schema_row(documents)["authoring_contract"]["signature_transcription"]
            signing["post_signature_alias_rewrite"] = "allowed"

        self.assert_red(mutate, "post-signature alias rewriting")

    def test_signature_transcription_excludes_only_the_signature_value(self) -> None:
        for projection in (
            "envelope_without_auth_data.signature",
            "envelope_without_signature_proof",
            "complete_envelope",
        ):
            with self.subTest(projection=projection):
                def mutate(documents: dict) -> None:
                    signing = self.schema_row(documents)["authoring_contract"]["signature_transcription"]
                    signing["projection"] = projection

                self.assert_red(mutate, "exclude only signature_proof.signature")

    def test_predecessor_chain_cannot_merge_with_source(self) -> None:
        def mutate(documents: dict) -> None:
            predecessor = self.schema_row(documents)["authoring_contract"]["predecessor_chain"]
            predecessor["independent_from_source_commit_ref"] = False

        self.assert_red(mutate, "predecessor chain must remain independent")

    def test_fixture_cannot_drop_string_generation_rejection(self) -> None:
        def mutate(documents: dict) -> None:
            fixture = documents[gate.KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_FIXTURE.resolve()]
            fixture["schema_validation_cases"] = [
                case
                for case in fixture["schema_validation_cases"]
                if case.get("name") != "key_backup_envelope_string_generation_rejected"
            ]

        self.assert_red(mutate, "schema fixture omits")

    def test_fixture_cannot_drop_optional_source_case(self) -> None:
        def mutate(documents: dict) -> None:
            fixture = documents[gate.KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_FIXTURE.resolve()]
            fixture["schema_validation_cases"] = [
                case
                for case in fixture["schema_validation_cases"]
                if case.get("name") != "key_backup_envelope_source_commit_ref_omitted_valid"
            ]

        self.assert_red(mutate, "schema fixture omits")

    def test_schema_predecessor_rules_cannot_disappear(self) -> None:
        def mutate(documents: dict) -> None:
            schema = documents[gate.ENVELOPE_SCHEMA.resolve()]
            schema["allOf"] = [
                rule
                for rule in schema["allOf"]
                if rule.get("if", {}).get("properties", {}).get("series_sequence", {}).get("minimum") != 1
            ]

        self.assert_red(mutate, "predecessor rules must remain independent")

    def test_runner_invokes_gate(self) -> None:
        source = (TEST_KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_GATE_ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8")
        self.assertIn("check_key_backup_envelope_source_anchor(lint)", source)


# --- Suite section: test_organization_genesis_public_source ---
"""Org Genesis certificate shape checks; no authority or crypto admission claim."""

import copy
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


TEST_ORGANIZATION_GENESIS_PUBLIC_SOURCE_ROOT = Path(__file__).resolve().parents[3]
TEST_ORGANIZATION_GENESIS_PUBLIC_SOURCE_ART = TEST_ORGANIZATION_GENESIS_PUBLIC_SOURCE_ROOT / "spec/v1/artifacts"


class OrganizationGenesisPublicSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        documents = [json.loads(path.read_text(encoding="utf-8")) for path in (TEST_ORGANIZATION_GENESIS_PUBLIC_SOURCE_ART / "schemas").glob("*.json")]
        cls.registry = Registry().with_resources((document["$id"], Resource.from_contents(document)) for document in documents)
        cls.operations = json.loads((TEST_ORGANIZATION_GENESIS_PUBLIC_SOURCE_ART / "schemas/authority-commit-operations.schema.json").read_text(encoding="utf-8"))
        cls.bundle = json.loads((TEST_ORGANIZATION_GENESIS_PUBLIC_SOURCE_ART / "schemas/realm-authority-bundle.schema.json").read_text(encoding="utf-8"))
        from tools.generators.lib.realm_actor_contract import native_recovery_fixture, station_resolution
        origin = station_resolution(native_recovery_fixture(seed_offset=20, station_endpoint="https://governor.example/"))
        approval = json.loads((TEST_ORGANIZATION_GENESIS_PUBLIC_SOURCE_ART / "fixtures/approval-signature-kat-fixture.json").read_text(encoding="utf-8"))["vectors"][0]["approval_signature"]
        # Reuse original typed material without changing any signed fixture.
        # This assembly tests shape only, not Org identity, vote eligibility or authorization.
        cls.service_shape = {
            "event_id": approval["input"]["approval_target"]["event_id"],
            "method_history_evidence": origin["method_history_evidence"],
            "producer_resolution": origin,
        }
        cls.approval = approval
        cls.device_key = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"

    def validator(self):
        return Draft202012Validator({"$ref": "https://arkret.org/v1/schemas/authority-commit-operations.schema.json#/$defs/organization_genesis_signer_fact"}, registry=self.registry)

    def test_service_and_finite_device_have_one_actual_role(self):
        validator = self.validator()
        validator.validate(self.service_shape)
        finite_service = copy.deepcopy(self.service_shape)
        finite_service["approval_signatures"] = [self.approval]
        validator.validate(finite_service)
        device = copy.deepcopy(finite_service)
        device.pop("producer_resolution")
        device["public_key_base64url"] = self.device_key
        validator.validate(device)
        no_finite = copy.deepcopy(device)
        no_finite.pop("approval_signatures")
        self.assertFalse(validator.is_valid(no_finite))
        both = copy.deepcopy(finite_service)
        both["public_key_base64url"] = self.device_key
        self.assertFalse(validator.is_valid(both))
        neither = copy.deepcopy(self.service_shape)
        neither.pop("producer_resolution")
        self.assertFalse(validator.is_valid(neither))

    def test_null_empty_and_missing_sources_are_not_absence(self):
        validator = self.validator()
        for field in ("method_history_evidence", "approval_signatures", "producer_resolution", "public_key_base64url"):
            row = copy.deepcopy(self.service_shape)
            row[field] = None
            self.assertFalse(validator.is_valid(row), field)
        row = copy.deepcopy(self.service_shape)
        row["approval_signatures"] = []
        self.assertFalse(validator.is_valid(row))
        for field in ("event_id", "method_history_evidence"):
            row = copy.deepcopy(self.service_shape)
            row.pop(field)
            self.assertFalse(validator.is_valid(row), field)

    def test_no_mirrored_commit_event_time_or_permission(self):
        validator = self.validator()
        for field in ("target", "commit_id", "accepted_at", "event", "actor", "verification_method", "current", "verified", "organization_method_history_evidence", "producer_service_resolution"):
            row = copy.deepcopy(self.service_shape)
            row[field] = "unexpected"
            self.assertFalse(validator.is_valid(row), field)

    def test_presence_selector_is_not_native_proof(self):
        # Isolate the actual presence condition, not the complete Event shape.
        # None of these coordinate-only rows is an accepted authority fixture.
        condition = self.bundle["allOf"][-1]
        validator = Draft202012Validator(condition)
        org_candidate = {"genesis_event": {"executed_by": {}, "authorization_ref": "source", "payload": {"object": {"purpose": "principal_control"}}}}
        self.assertFalse(validator.is_valid(org_candidate))
        with_fact = copy.deepcopy(org_candidate)
        with_fact["producer_signer_fact"] = {}
        validator.validate(with_fact)
        for purpose, executor in (("collaboration", True), ("agent_control", True), ("direct_conversation", False), ("principal_control", False)):
            row = {"genesis_event": {"payload": {"object": {"purpose": purpose}}}}
            if executor:
                row["genesis_event"].update({"executed_by": {}, "authorization_ref": "source"})
            validator.validate(row)
            row["producer_signer_fact"] = {}
            self.assertFalse(validator.is_valid(row), (purpose, executor))

    def test_bundle_null_and_single_genesis_owner(self):
        field = self.bundle["properties"]["producer_signer_fact"]
        validator = Draft202012Validator({"$id": self.bundle["$id"], **field}, registry=self.registry)
        self.assertFalse(validator.is_valid(None))
        self.assertEqual(field["$ref"], "./authority-commit-operations.schema.json#/$defs/organization_genesis_signer_fact")
        names = list(self.bundle["properties"])
        self.assertEqual(names[names.index("genesis_commit") + 1], "producer_signer_fact")
        self.assertNotIn("historical_signer_facts", self.bundle["properties"])
        ref = {"$ref": "#/$defs/organization_genesis_signer_fact"}
        self.assertEqual(self.operations["$defs"]["historical_producer_signer_fact"]["oneOf"].count(ref), 1)

    def test_private_handoff_manifest_commits_the_inventory(self):
        request = self.operations["$defs"]["realm_authority_handoff_request_body"]
        self.assertNotIn("historical_signer_facts", request["properties"])
        self.assertTrue(request["additionalProperties"] is False)
        self.assertEqual(request["properties"]["private_state"], {"$ref": "#/$defs/private_handoff_manifest"})
        manifest = self.operations["$defs"]["private_handoff_manifest"]
        self.assertTrue({"state_digest", "nonce", "final_stream_heads_digest"} <= set(manifest["required"]))


# --- Suite section: test_principal_resolution_update_cas ---
"""The signed PCR resolution CAS binds the exact Commit identity."""
import copy
import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

TEST_PRINCIPAL_RESOLUTION_UPDATE_CAS_ROOT = Path(__file__).resolve().parents[3]
TEST_PRINCIPAL_RESOLUTION_UPDATE_CAS_ART = TEST_PRINCIPAL_RESOLUTION_UPDATE_CAS_ROOT / 'spec/v1/artifacts'


class PrincipalResolutionCasTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        schemas = [json.loads(p.read_text(encoding='utf-8')) for p in (TEST_PRINCIPAL_RESOLUTION_UPDATE_CAS_ART / 'schemas').glob('*.json')]
        cls.registry = Registry().with_resources((s['$id'], Resource.from_contents(s)) for s in schemas)
        cls.schema = next(s for s in schemas if s['$id'].endswith('/identity-resolution.schema.json'))

    def payload(self):
        return {
            'expected_commit_id': 'ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4',
            'next': {'did': 'did:web:alice.example', 'method_history_head': 'sha256:' + 'a' * 64, 'version_id': 'synthetic-jcs-sha256:' + 'a' * 64},
        }

    def validator(self):
        return Draft202012Validator({'$ref': self.schema['$id'] + '#/$defs/principal_resolution_update_payload'}, registry=self.registry)

    def test_exact_shared_revision_and_next_are_required(self):
        value = self.payload()
        self.validator().validate(value)
        self.assertEqual(list(self.schema['$defs']['principal_resolution_update_payload']['properties']), ['expected_commit_id', 'next'])
        for key in value:
            changed = copy.deepcopy(value)
            del changed[key]
            self.assertFalse(self.validator().is_valid(changed))

    def test_commit_guard_rejects_null_counter_and_legacy_tuple(self):
        for revision in [None, 3, '', 'ak:event:' + 'A' * 44, {'stream_position': 3}, {'commit_id': self.payload()['expected_commit_id']}, {'commit_id': self.payload()['expected_commit_id'], 'stream_position': 3}]:
            value = self.payload()
            value['expected_commit_id'] = revision
            self.assertFalse(self.validator().is_valid(value), revision)

    def test_whole_value_guard_and_predecessor_echo_are_closed(self):
        for key in ['value', 'previous', 'preconditions', 'previous_event_ref', 'method_history_head']:
            value = self.payload()
            value[key] = {}
            self.assertFalse(self.validator().is_valid(value), key)
        value = self.payload()
        value['expected_commit_id'] = {'commit_id': value['expected_commit_id'], 'value': value['next']}
        self.assertFalse(self.validator().is_valid(value))

    def test_adapter_contract_uses_typed_selector_and_signed_commit_guard(self):
        catalog = json.loads((TEST_PRINCIPAL_RESOLUTION_UPDATE_CAS_ART / 'registry/contract-registry.json').read_text(encoding='utf-8'))
        contract = catalog['did_method_adapter_registry']['principal_resolution_contract']
        current = json.loads((TEST_PRINCIPAL_RESOLUTION_UPDATE_CAS_ART / 'schemas/current-state.schema.json').read_text(encoding='utf-8'))
        selector_schema = current['$defs']['current_identity_resolution']['properties']['selector']
        Draft202012Validator(selector_schema).validate(contract['state_selector'])
        precondition = contract['update_successor']['required_precondition']
        Draft202012Validator(selector_schema).validate(precondition['state_selector'])
        self.assertEqual(precondition['state_selector'], contract['state_selector'])
        self.assertEqual(set(precondition), {'state_selector', 'payload_field', 'value_schema_ref', 'cardinality'})
        payload = self.schema['$defs']['principal_resolution_update_payload']
        guard = precondition['payload_field']
        self.assertIn(guard, payload['required'])
        self.assertEqual(payload['properties'][guard]['$ref'], './common-ids.schema.json#/$defs/stream_commit_id')
        self.assertNotIn('ak:result:', json.dumps(contract))

    def test_signature_binds_the_single_commit_identity(self):
        key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        canonical = lambda value: json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
        value = self.payload()
        signature = key.sign(canonical(value))
        key.public_key().verify(signature, canonical(value))
        for replacement in ['ak:stream_commit:' + 'A' * 44, {'commit_id': value['expected_commit_id'], 'stream_position': 3}]:
            changed = copy.deepcopy(value)
            changed['expected_commit_id'] = replacement
            with self.assertRaises(InvalidSignature):
                key.public_key().verify(signature, canonical(changed))

    def test_cursor_uses_accepted_commit_and_exact_lineage(self):
        cursor = self.schema['$defs']['principal_resolution_audit_evidence']['properties']['next_audit_cursor']['description']
        for requirement in ['payload.expected_commit_id', 'accepted covering StreamCommit', 'Account PCR lineage', 'Commit event_id']:
            self.assertIn(requirement, cursor)
        self.assertNotIn('value.resolution_event_ref', cursor)


# --- Suite section: test_private_client_state ---
"""Executable private account state transitions and binding checks."""
from copy import deepcopy
import json
import unittest
from urllib.parse import urlsplit

from tools.artifact_lint.core import ARTIFACTS, schema_validator


def test_private_client_state_read(name):
    return json.loads((ARTIFACTS / name).read_bytes())


def dispatch(steps):
    phase, revision, executor = "pending", 1, "A"
    local, saved, candidate = None, None, None
    accepted = set()
    attempts = 0
    for step in steps:
        if step == "other_due":
            if executor == "B":
                raise ValueError("wrong trace actor")
        elif step == "prepare":
            if phase != "pending" or not executor:
                raise ValueError("not eligible")
            attempts += 1
            saved = (revision, executor, f"frozen-{attempts}".encode())
            local = "prepared"
        elif step in ("edit", "cancel"):
            if phase == "pending":
                revision += 1
                if step == "cancel":
                    phase = "deleted"
        elif step in ("lock", "lose_lock_reply"):
            if saved[:2] != (revision, executor) or phase != "pending":
                local = "obsolete"
            else:
                revision += 1
                phase, candidate = "dispatching", saved
                local = "locked" if step == "lock" else None
        elif step == "restart":
            local = None
        elif step == "recover":
            if phase == "dispatching" and candidate == saved and saved[1] == executor:
                local = "locked"
            elif revision != saved[0]:
                local = "obsolete"
        elif step in ("send", "lose_send_reply"):
            if local == "locked" and candidate == saved and saved[1] == executor:
                accepted.add(saved[2])
                local = "sent" if step == "send" else None
        elif step == "revoke":
            executor = None
        elif step == "takeover":
            if executor is None and phase == "pending":
                executor = "B"
                revision += 1
            elif phase == "dispatching":
                local = "unknown"
        elif step == "history" or isinstance(step, dict):
            expected = dict(kind="ak.message.create", realm="R", strand="S", actor="me",
                            device=candidate[1], revision=candidate[0], window=True, content="plan",
                            signature=True, commit=True, decryption=True, event_id=candidate[2])
            observed = expected.copy()
            if isinstance(step, dict):
                observed[step["history_mismatch"]] = None
            local = "cleared" if observed == expected and candidate[2] in accepted else "unknown"
        else:
            raise ValueError(step)
    return [attempts, len(accepted), local]


def evaluate(action, args):
    if action == "dispatch":
        return dispatch(args)
    if action == "draft":
        local, current, *trusted = args
        if trusted == [False]:
            return [current[0], current[2], local[2]]
        return [current[0] + 1, max((local, current), key=lambda v: v[1])[2]]
    if action == "value":
        schema = schema_validator(ARTIFACTS / "schemas/personal-productivity.schema.json",
                                  "#/$defs/" + args["kind"])
        return schema.is_valid(args)
    if action == "dismiss":
        rev, present, *expected = args
        outcomes, changes = [], 0
        for seen in expected:
            if present and seen != rev:
                outcomes.append(409)
                continue
            outcomes.append(204)
            if present:
                present = False
                changes += 1
                rev += 1
        return outcomes + [rev, changes]
    if action == "revoke":
        actor, target, active, rotation = args
        if not rotation or not active:
            return 409
        return 200 if target in (1, 2) and actor <= target else 403
    if action == "package":
        start, end, cert_ms, now, *enabled = args
        if enabled == [False]:
            return False
        return start <= now < end and end - start <= 2592000 and end * 1000 <= cert_ms
    if action == "budget":
        anchor, not_before, now, duration = args
        return now >= not_before and (duration is None or
                                     (anchor is not None and anchor <= now < anchor + duration))
    if action == "segments":
        channels = {"account_data_events", "station_cas", "device_lists", "notifications"}
        completed, visible = set(), []
        for page in args:
            frame = {"channels": page, "completed_channels": page}
            if completed.intersection(page):
                raise ValueError("duplicate completion")
            completed.update(frame["completed_channels"])
            visible.extend(frame.get("items", []))
        return [completed == channels, len(visible)]
    if action == "cursor":
        source, requested = args
        return source == requested
    if action == "generation":
        entries, live = args
        return [[agent, value] for agent, generation, value in entries if live.get(agent) == generation]
    if action == "admission":
        agent, valid_key = args
        return 403 if agent else 204 if valid_key else 422
    if action == "register":
        revision, items, insert, target, requests = deepcopy(args)
        items.append(insert)
        revision += 1
        codes, frames = [], []
        for seen in requests:
            if target in items and seen != revision:
                conflict = {"current_revision": revision, "current_entry": items[items.index(target)]}
                assert conflict["current_entry"] == target
                codes.append(409)
                continue
            if target in items:
                items.remove(target)
                revision += 1
                frames.append((target, revision))
            codes.append(204)
        return [codes, revision, items, len(frames)]
    if action == "baseline":
        return max(args, key=lambda row: row[0])[1]
    if action == "permissions":
        entries, agent = args
        return "blocked" if entries is None else dict(entries).get(agent)
    if action == "page":
        count, limit = args
        rows = [("realm", f"strand-{i:04}") for i in reversed(range(count))]
        first = sorted(rows)[:limit]
        return len(sorted(row for row in rows if row > first[-1])[:limit])
    raise ValueError(action)


class PrivateState(unittest.TestCase):
    def test_execution(self):
        cases = test_private_client_state_read("fixtures/private-client-state-fixture.json")["cases"]
        for case in cases:
            with self.subTest(case=case["case_id"]):
                self.assertEqual(evaluate(case["action"], case["input"]), case["expected"])
        corrupted = deepcopy(next(x for x in cases if x["case_id"] == "lost_lock_reply"))
        corrupted["expected"][1] += 1
        self.assertNotEqual(evaluate(corrupted["action"], corrupted["input"]), corrupted["expected"])

    def test_lineage(self):
        for row in test_private_client_state_read("fixtures/temporal-session-budget-fixture.json")["anchor_cases"]:
            self.assertEqual(evaluate("budget", [row["session_anchor_at"], 100, row["now"], row["limit"]]),
                             row["expected"], row["case_id"])

    def test_routes(self):
        import yaml
        doc = yaml.safe_load((ARTIFACTS / "openapi/arkret-service-api.openapi.yaml").read_bytes())
        for route, verb, statuses in [
            ("account/viewer", "get", {"400"}),
            ("calls/media-tokens/issue", "post", {"404", "410"}),
            ("account-data/entries/dismiss", "post", {"204", "409", "422", "403"}),
        ]:
            operation = doc["paths"]["/_arkret/self/" + route][verb]
            self.assertTrue(statuses <= operation["responses"].keys())
        self.assertNotIn("content", operation["responses"]["204"])

    def test_directory(self):
        query = schema_validator(ARTIFACTS / "schemas/directory-operations.schema.json",
                                 "#/$defs/directory_search_realms_request_body")
        self.assertTrue(query.is_valid({"query": "\u4e91"}))
        for invalid in ({}, {"query": ""}, {"query": "  "}):
            self.assertFalse(query.is_valid(invalid))
        shape = schema_validator(ARTIFACTS / "schemas/service-operation-dtos.schema.json",
                                 "#/$defs/PublicRealmMetadata/properties/public_locator")
        def valid(uri):
            try:
                parsed = urlsplit(uri)
                return (shape.is_valid(uri) and bool(parsed.hostname) and parsed.port != 0
                        and not parsed.netloc.endswith(":"))
            except ValueError:
                return False
        self.assertTrue(valid("https://example.org:443/"))
        for bad in ("http://example.org/", "javascript:alert(1)", "https://user@example.org/",
                    "https://example.org:0/", "https://example.org:99999/"):
            self.assertFalse(valid(bad))

    def test_reaction_and_pin(self):
        def valid(key, value):
            return schema_validator(ARTIFACTS / "schemas/event-payload.schema.json",
                                    "#/$defs/" + key).is_valid(value)
        self.assertTrue(valid("pin_note_plaintext", ""))
        self.assertTrue(valid("pin_note_plaintext", "x" * 2048))
        self.assertFalse(valid("pin_note_plaintext", "x" * 2049))
        sample = {"key": "like", "remove_add_event_ids": [
            "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix"]}
        self.assertFalse(valid("reaction_add_encrypted_payload_plaintext", sample))
        self.assertTrue(valid("reaction_remove_encrypted_payload_plaintext", sample))

    def test_projection(self):
        plans = test_private_client_state_read("registry/contract-registry.json")["current_state_registry"]["snapshot_projections"]
        for field, expected in (("methods", "recovery_policy"), ("rules", "policy")):
            selected = [name for name, plan in plans.items() if plan.get("source_state_kind") == "policy"
                        and set(plan["discriminator"]["required"]) <= {field}]
            self.assertEqual(selected, [expected])


    def test_station_closure(self):
        profiles = test_private_client_state_read("profiles/conformance-profiles.json")["profile_requirements"]
        station = profiles["ak.profile.station.v1"]

        def expand(name, key):
            profile = profiles["ak.profile." + name + ".v1"]
            return set(profile[key]).union(*(expand(parent[11:-3], key)
                                             for parent in profile.get("inherits", [])))

        def missing(key):
            old = expand("chat_mvp", key) | expand("kanban_mvp", key)
            self.assertTrue(old)
            return old - expand("station", key)

        for field in ("required_event_kinds", "required_schemas", "required_fixtures"):
            self.assertEqual(missing(field), set())
        station["required_event_kinds"].remove("ak.message.create")
        self.assertEqual(missing("required_event_kinds"), {"ak.message.create"})
        registry = test_private_client_state_read("registry/event-kind-registry.json")
        private = "ak.account_data.set"
        self.assertIn(private, registry["actor_private_contracts"]["event_writes"])
        event = next(e for e in registry["event_kinds"] if e["event_kind"] == private)
        self.assertIn("wire_scope:" + event["wire_scope"],
                      profiles["ak.profile.station_events_api.v1"]["shared_event_ingress_rejected_kinds"])
        operations = profiles["ak.profile.agent_runtime.v1"]["operation_requirements"]
        self.assertTrue(operations)
        self.assertEqual({op["direction"] for op in operations}, {"consume"})

    def test_anchor_integrity_and_credential_binding(self):
        from tools.checks.check_contact_round_kat import credential_digest, jcs_text
        row, other = test_private_client_state_read("fixtures/session-grant-issuance-fixture.json")["accepted_vectors"][:2]
        metadata = row["metadata"]
        self.assertEqual(jcs_text(metadata), row["canonical_metadata_utf8"])
        self.assertNotEqual(credential_digest(other["session_grant"]), row["credential_digest"])
        altered = dict(metadata, session_anchor_at="2026-08-08T12:10:00.000Z")
        self.assertNotEqual(jcs_text(altered), row["canonical_metadata_utf8"])
        from tools.generators.lib.session_grant_reference import GrantError, validate_metadata
        with self.assertRaises(GrantError):
            validate_metadata(altered)
        shape = schema_validator(ARTIFACTS / "schemas/service-operation-dtos.schema.json",
                                 "#/$defs/SessionGrantMetadata")
        self.assertTrue(shape.is_valid(metadata))
        del metadata["session_anchor_at"]
        self.assertFalse(shape.is_valid(metadata))

    def test_worker_rechecks_current_authority(self):
        live, completed = {"root": 0, "A": 1, "B": 1}, set()

        def commit(transaction, actor, target):
            if transaction in completed:
                return "replay"
            if actor not in live or target not in live or actor == target or len(live) <= 1:
                return "reject"
            if evaluate("revoke", [live[actor], live[target], True, True]) != 200:
                return "reject"
            del live[target]
            completed.add(transaction)
            return "committed"

        self.assertEqual(commit(1, "A", "B"), "committed")
        self.assertEqual(commit(2, "B", "A"), "reject")
        self.assertEqual(commit(1, "A", "B"), "replay")
        self.assertEqual(live, {"root": 0, "A": 1})

    def test_register_selectors_and_sidecar_head(self):
        dismiss = schema_validator(ARTIFACTS / "schemas/account-data-operations.schema.json",
                                   "#/$defs/station_cas_entry_dismiss_request_body")
        item = dict(account_data_key="ak.account.holder_quarantine", expected_entry_revision="4",
                    dismiss_entry_key="sha256:" + "a" * 64)
        dismiss.validate(item)
        self.assertFalse(dismiss.is_valid(dict(item, account_data_key="ak.account.invite_delivery")))
        rows = test_private_client_state_read("fixtures/event-acceptance-fixture.json")["event_cases"]
        case = next(x for x in rows if "source_context_ref" in x["input"]["payload"])
        attach = schema_validator(ARTIFACTS / "schemas/event-payload.schema.json",
                                  "#/$defs/sidecar_context_attach_payload")
        first = dict(source_context_ref=case["input"]["payload"]["source_context_ref"], revision=1)
        attach.validate(first)
        head = case["expected_event_id"]
        self.assertFalse(attach.is_valid(dict(first, predecessor_event_id=head)))
        self.assertFalse(attach.is_valid(dict(first, revision=2)))
        attach.validate(dict(first, revision=2, predecessor_event_id=head))

    def test_revision_sources(self):
        def next_revision(current, offered, source):
            if source == "proof":
                return current
            if offered == current + 1 or source == "authenticated_snapshot" and offered > current:
                return offered
            raise ValueError("revision conflict")

        with self.assertRaises(ValueError):
            next_revision(4, 6, "local")
        self.assertEqual(next_revision(4, 6, "authenticated_snapshot"), 6)
        self.assertEqual(next_revision(4, 4, "proof"), 4)
        self.assertEqual(next_revision(4, 5, "scope_update"), 5)

    def test_field_table_mutations(self):
        from pathlib import Path
        from unittest.mock import patch
        from tools.artifact_lint.prose import Lint, check_prose_field_tables, SPEC_ROOT
        path = SPEC_ROOT / "zh/models/sidecar.md"
        original = Path.read_text
        text = original(path, encoding="utf-8")
        lines = text.splitlines(keepends=True)
        index = next(i for i, line in enumerate(lines) if line.startswith("| `source_realm_id`"))
        a, b = lines[index:index + 2]
        for modified, message in [
            (text + "\n| field | required |\n| --- | --- |\n| `sample_id` | yes |\n", "unregistered"),
            (text.replace(a, ""), "omits"),
            (text.replace(a + b, b + a), "order"),
            (text.replace(a, a.replace("yes", "no")), "requiredness"),
        ]:
            def changed(file, *args, **kwargs):
                return modified if file == path else original(file, *args, **kwargs)
            lint = Lint()
            with patch.object(Path, "read_text", changed):
                check_prose_field_tables(lint)
            self.assertTrue(any(message in error for error in lint.errors), lint.errors)


# --- Suite section: test_recovery_commit_kat ---
"""Adversarial cryptographic/semantic single-submit Recovery regressions."""

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.generators.lib.recovery_commit_kat import END, FIXTURE, admit, digest, issue_completion, make_completion_request, resign_receipt, specimen
import tools.generators.lib.recovery_commit_kat as recovery_commit_kat
class RecoveryCommitKatTests(unittest.TestCase):
    def setUp(self):
        self.receipt, self.qualified = specimen()

    def test_recovery_digest_uses_utf16_property_order(self):
        expected = '{"\U00010000":2,"\ue000":1}'.encode('utf-8')
        self.assertEqual(
            digest({'\ue000': 1, '\U00010000': 2}),
            'sha256:' + hashlib.sha256(expected).hexdigest(),
        )

    def test_regeneration_is_byte_exact_and_assertions_are_unique(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / FIXTURE.name
            fixture.write_bytes(FIXTURE.read_bytes())
            approval = 'approval-signature-kat-fixture.json'
            (fixture.parent / approval).write_bytes((FIXTURE.parent / approval).read_bytes())
            with patch.object(recovery_commit_kat, 'FIXTURE', fixture):
                recovery_commit_kat.regenerate()
                first = fixture.read_bytes()
                recovery_commit_kat.regenerate()
                self.assertEqual(first, fixture.read_bytes())
                assertions = json.loads(first)['assertions']
                self.assertEqual(len(assertions), len(set(assertions)))

    def reject(self, change_receipt=None, change_qualified=None, resign=True):
        receipt, qualified = copy.deepcopy(self.receipt), copy.deepcopy(self.qualified)
        if change_receipt:
            change_receipt(receipt)
        if change_qualified:
            change_qualified(qualified)
        if resign:
            resign_receipt(receipt)
        ledger = {}
        with self.assertRaises((ValueError, InvalidSignature, KeyError)):
            admit(receipt, qualified, ledger)
        self.assertEqual(ledger, {})

    def test_candidate_need_not_already_be_authorized(self):
        self.assertFalse(self.qualified['candidate_already_authorized'])
        result = admit(self.receipt, self.qualified, {})
        self.assertTrue(self.qualified['candidate_already_authorized'])
        refs = result['completion_attestation']
        self.assertNotEqual(refs['reanchor_event_ref']['commit_id'], refs['device_authorization_event_ref']['commit_id'])
        self.assertEqual(refs['reanchor_event_ref']['stream_position'] + 1, refs['device_authorization_event_ref']['stream_position'])

    def test_response_loss_replay_after_original_window(self):
        ledger = {}
        first = admit(self.receipt, self.qualified, ledger)
        self.qualified['now'] = END
        self.qualified['grant_active'] = False
        self.assertEqual(admit(self.receipt, self.qualified, ledger), first)
        self.assertEqual(len(ledger), 1)

    def test_same_id_changed_full_receipt_is_conflict(self):
        ledger = {}
        admit(self.receipt, self.qualified, ledger)
        changed = copy.deepcopy(self.receipt)
        changed['welcome_count'] += 1
        resign_receipt(changed)
        with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
            admit(changed, self.qualified, ledger)

    def test_known_receipt_does_not_authorize_result_read(self):
        ledger = {}
        admit(self.receipt, self.qualified, ledger)
        self.qualified['current_reader_authorized'] = False
        with self.assertRaisesRegex(ValueError, 'current_exact_result_reader'):
            admit(self.receipt, self.qualified, ledger)

    def test_wrong_candidate_signature(self):
        self.reject(lambda receipt: receipt['signature_proof'].update(signature='A' * 86), resign=False)

    def test_wrong_candidate_method(self):
        self.reject(change_qualified=lambda q: q.update(candidate_method='did:web:wrong.example#key'))

    def test_same_principal_wrong_station(self):
        self.reject(lambda r: r['account_id'].update(station_id='ak:did_core:web:other.example'))

    def test_wrong_issuer_scoped_grant_reference(self):
        self.reject(lambda r: r['session_grant_ref'].update(issuer_id='ak:did_core:web:other.example'))

    def test_wrong_jkt(self):
        self.reject(lambda r: r.update(session_grant_cnf_jkt='B' * 43))

    def test_wrong_session(self):
        self.reject(lambda r: r.update(recovery_session_id='ak:recovery_session:019ba000-0000-7000-8000-000000000099'))

    def test_wrong_policy(self):
        self.reject(lambda r: r.update(policy_revision=2))

    def test_revoked_policy(self):
        self.reject(change_qualified=lambda q: q.update(policy_active=False))

    def test_unverified_session(self):
        self.reject(change_qualified=lambda q: q.update(session_verified=False))

    def test_session_already_consumed_by_other_request(self):
        self.reject(change_qualified=lambda q: q.update(session_consumed=True))

    def test_expired_before_first_acceptance(self):
        self.reject(change_qualified=lambda q: q.update(now=END))

    def test_receipt_cannot_widen_source_deadline(self):
        self.reject(lambda r: r.update(expires_at='2026-11-14T12:16:00.000Z'))

    def test_generation_advanced(self):
        self.reject(change_qualified=lambda q: q.update(current_generation=2))

    def test_non_successor_generation(self):
        self.reject(lambda r: r.update(new_device_generation=3))

    def test_stale_head(self):
        self.reject(lambda r: r['recovery_unit'].update(predecessor_commit_id='ak:stream_commit:wrong'))

    def test_swapped_submission_slots(self):
        self.reject(lambda r: r['recovery_unit']['events'].reverse())

    def test_missing_slot(self):
        self.reject(lambda r: r['recovery_unit']['events'].pop())

    def test_changed_signed_event(self):
        self.reject(lambda r: r['recovery_unit']['events'][1]['event']['payload'].update(authorized_device_generation=3))

    def test_signed_receipt_cannot_wrap_jose_input_in_a_raw_event_signature(self):
        kat = recovery_commit_kat
        candidate = Ed25519PrivateKey.from_private_bytes(kat.SEED)
        for index in range(2):
            with self.subTest(slot=index):
                receipt = copy.deepcopy(self.receipt)
                event = receipt['recovery_unit']['events'][index]['event']
                proof = event['producer_proof']
                body = {k: v for k, v in event.items() if k not in ('event_id', 'producer_proof')}
                binding = dict(context='ak.event_proof.v1', event_digest=digest(body),
                               actor_id=event['actor_id'], verification_method=proof['verification_method'],
                               created_at=proof['created_at'])
                candidate.public_key().verify(kat.unb64(proof['signature']), b"ak.event_proof.v1\n" + kat.jcs(binding))
                protected = kat.b64u(kat.jcs({'alg': 'Ed25519'}))
                legacy = (protected + '.' + kat.b64u(kat.jcs(binding))).encode()
                proof['signature'] = kat.b64u(candidate.sign(legacy))
                resign_receipt(receipt)
                ledger = {}
                with self.assertRaises(InvalidSignature):
                    admit(receipt, self.qualified, ledger)
                self.assertEqual(ledger, {})

    def test_generic_approval_is_inapplicable_even_with_a_valid_receipt_signature(self):
        approvals = json.loads((FIXTURE.parent / 'approval-signature-kat-fixture.json').read_text(encoding='utf-8'))
        approval = approvals['vectors'][0]['approval_signature']
        for index in range(2):
            with self.subTest(slot=index):
                self.reject(lambda r: r['recovery_unit']['events'][index].update(approval_signatures=[approval]))


class RecoveryCompletionIssuerTests(unittest.TestCase):
    def setUp(self):
        self.receipt, candidate = specimen()
        self.completion = admit(self.receipt, candidate, {})['completion_attestation']
        self.request, self.fresh = make_completion_request(self.receipt)

    def reject(self, request_change=None, input_change=None, completion_change=None):
        request, fresh, completion = copy.deepcopy(self.request), copy.deepcopy(self.fresh), copy.deepcopy(self.completion)
        if request_change:
            request_change(request)
        if input_change:
            input_change(fresh)
        if completion_change:
            completion_change(completion)
        ledger = {}
        with self.assertRaises((ValueError, InvalidSignature, KeyError)):
            issue_completion(request, completion, fresh, ledger)
        self.assertEqual(ledger, {})
        self.assertEqual(fresh['account_state'], 'deactivated')

    def test_deactivated_after_lost_pcr_response_and_recovery_grant_expiry(self):
        request, fresh = make_completion_request(self.receipt, now='2026-11-14T12:16:00.000Z')
        self.assertLess(self.receipt['expires_at'], fresh['now'])
        self.assertNotEqual(self.receipt['session_grant_cnf_jkt'], fresh['holder_jkt'])
        outcome = issue_completion(request, self.completion, fresh, {})
        self.assertEqual(fresh['account_state'], 'active')
        self.assertEqual(outcome['transaction_id'], self.receipt['transaction_id'])

    def test_replay_keeps_original_outcome_after_body_proof_window(self):
        ledger = {}
        first = issue_completion(self.request, self.completion, self.fresh, ledger)
        self.fresh.update(now='2026-11-14T12:06:00.000Z', handoff_digest='sha256:' + '44' * 32)
        self.assertEqual(issue_completion(self.request, None, self.fresh, ledger), first)
        self.assertEqual(len(ledger), 1)

    def test_only_old_receipt_without_fresh_device_proof_is_insufficient(self):
        self.reject(lambda request: request['accepted_device_possession_proof'].update(signature='A' * 86))

    def test_new_holder_not_authorized_by_device(self):
        self.reject(input_change=lambda fresh: fresh.update(holder_jkt='A' * 43))

    def test_changed_completion_intent_invalidates_original_device_proof(self):
        self.reject(lambda request: request['initial_session'].update(audience_id='ak:did_core:web:other.example'))

    def test_wrong_handoff_cannot_use_current_proof(self):
        self.reject(input_change=lambda fresh: fresh.update(handoff_digest='sha256:' + '55' * 32))

    def test_unaccepted_pcr_result_does_not_issue(self):
        with self.assertRaisesRegex(ValueError, 'native_completion_unavailable'):
            issue_completion(self.request, None, self.fresh, {})
        self.assertEqual(self.fresh['account_state'], 'deactivated')

    def test_wrong_native_signature(self):
        self.reject(completion_change=lambda c: c['signature_proof'].update(signature='A' * 86))

    def test_replaced_generation_does_not_restore_current_rights(self):
        self.reject(input_change=lambda fresh: fresh.update(current_generation=3))

    def test_current_device_revocation_blocks_completion(self):
        self.reject(input_change=lambda fresh: fresh.update(current_device_active=False))

    def test_self_reported_request_digest_is_not_a_wire_field(self):
        changed = dict(self.request, canonical_request_digest=digest(self.request))
        ledger = {}
        with self.assertRaisesRegex(ValueError, 'completion_request_shape'):
            issue_completion(changed, self.completion, self.fresh, ledger)
        self.assertFalse(ledger)

    def test_same_transaction_changed_request_id_cannot_issue_twice(self):
        ledger = {}
        issue_completion(self.request, self.completion, self.fresh, ledger)
        changed = copy.deepcopy(self.request)
        changed['accepted_device_possession_proof']['request_id'] = 'ak:request:019ba000-0000-7000-8000-000000000099'
        with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
            issue_completion(changed, self.completion, self.fresh, ledger)
        self.assertEqual(len(ledger), 1)

    def test_terminal_issuer_successor_is_not_reissued(self):
        ledger = {}
        issue_completion(self.request, self.completion, self.fresh, ledger)
        next(iter(ledger.values()))['state'] = 'superseded'
        with self.assertRaisesRegex(ValueError, 'session_grant_replay_terminal'):
            issue_completion(self.request, None, self.fresh, ledger)

    def test_expired_issuer_successor_is_not_reissued(self):
        ledger = {}
        issue_completion(self.request, self.completion, self.fresh, ledger)
        self.fresh['now'] = '2026-11-14T13:00:00.000Z'
        with self.assertRaisesRegex(ValueError, 'session_grant_replay_expired'):
            issue_completion(self.request, None, self.fresh, ledger)


class PolicyRevisionAndTagContractTests(unittest.TestCase):
    def setUp(self):
        self.receipt, self.qualified = specimen()

    def test_recovery_policy_revision_exact_match_and_cross_object_mismatch(self):
        # Exact match succeeds.
        outcome = admit(copy.deepcopy(self.receipt), copy.deepcopy(self.qualified), {})
        self.assertEqual(outcome['recovery_receipt']['policy_revision'], 1)

        # Rollback / revision mismatch on receipt fails closed.
        changed = copy.deepcopy(self.receipt)
        changed['policy_revision'] = 2
        resign_receipt(changed)
        with self.assertRaisesRegex(ValueError, 'recovery_evidence_unbound:policy_revision'):
            admit(changed, copy.deepcopy(self.qualified), {})

        # Cross-object same revision number (different policy_id, same policy_revision=1) fails closed.
        cross_obj = copy.deepcopy(self.receipt)
        cross_obj['policy_id'] = 'ak:policy:019ba000-0000-7000-8000-000000000099'
        resign_receipt(cross_obj)
        with self.assertRaisesRegex(ValueError, 'recovery_evidence_unbound:policy_id'):
            admit(cross_obj, copy.deepcopy(self.qualified), {})

        # Mismatch between receipt.policy_revision and reanchor.recovery_policy_revision fails closed.
        reanchor_mismatch = copy.deepcopy(self.receipt)
        reanchor_ev = reanchor_mismatch['recovery_unit']['events'][0]['event']
        reanchor_ev['payload']['recovery_policy_revision'] = 2
        reanchor_mismatch['recovery_unit']['events'][0]['event'] = recovery_commit_kat.signed_event(
            'ak.device.reanchor', reanchor_ev['payload']
        )
        resign_receipt(reanchor_mismatch)
        with self.assertRaisesRegex(ValueError, 'reanchor_binding'):
            admit(reanchor_mismatch, copy.deepcopy(self.qualified), {})

    def test_monotonic_revision_across_new_policy_id_replacement(self):
        def accept_publish(history, account_key, policy_id, policy_revision, supersedes_id):
            prev = history.get(account_key)
            if prev is None:
                if policy_revision != 1 or supersedes_id is not None:
                    raise ValueError('recovery_policy_genesis_not_v1')
            else:
                prev_id, prev_rev = prev
                if supersedes_id != prev_id:
                    raise ValueError('recovery_policy_supersedes_invalid')
                if not isinstance(policy_revision, int) or isinstance(policy_revision, bool) or policy_revision <= prev_rev:
                    raise ValueError('recovery_policy_revision_not_monotonic')
            history[account_key] = (policy_id, policy_revision)

        history = {}
        acct = ('ak:did_core:webvh:alice', 'ak:did_core:web:station.example')
        p1 = 'ak:policy:019ba000-0000-7000-8000-000000000010'
        p2 = 'ak:policy:019ba000-0000-7000-8000-000000000011'
        p3 = 'ak:policy:019ba000-0000-7000-8000-000000000012'

        accept_publish(history, acct, p1, 1, None)
        # Replacing with a new policy_id cannot reset revision to 1 or roll back.
        with self.assertRaisesRegex(ValueError, 'recovery_policy_revision_not_monotonic'):
            accept_publish(history, acct, p2, 1, p1)
        accept_publish(history, acct, p2, 2, p1)
        with self.assertRaisesRegex(ValueError, 'recovery_policy_revision_not_monotonic'):
            accept_publish(history, acct, p3, 2, p2)
        accept_publish(history, acct, p3, 3, p2)

    def test_schema_rejects_legacy_field_names_and_wrong_types(self):
        from tools.artifact_lint.core import ARTIFACTS, schema_validator

        # Recovery policy ref rejects legacy policy_version and non-integer types.
        ref_val = schema_validator(ARTIFACTS / 'schemas/recovery-policy.schema.json', '#/$defs/recovery_policy_ref')
        pid = 'ak:policy:019ba000-0000-7000-8000-000000000003'
        self.assertTrue(ref_val.is_valid({'policy_id': pid, 'policy_revision': 1}))
        self.assertFalse(ref_val.is_valid({'policy_id': pid, 'policy_version': 1}))
        self.assertFalse(ref_val.is_valid({'policy_id': pid, 'policy_revision': '1'}))
        self.assertFalse(ref_val.is_valid({'policy_id': pid, 'policy_revision': 0}))
        self.assertFalse(ref_val.is_valid({'policy_id': pid, 'policy_revision': True}))

        # Device reanchor payload rejects legacy recovery_policy_version and string revision.
        reanchor_val = schema_validator(ARTIFACTS / 'schemas/event-payload.schema.json', '#/$defs/device_reanchor_payload')
        base_reanchor = copy.deepcopy(self.receipt['recovery_unit']['events'][0]['event']['payload'])
        self.assertTrue(reanchor_val.is_valid(base_reanchor))
        legacy_reanchor = copy.deepcopy(base_reanchor)
        legacy_reanchor['recovery_policy_version'] = legacy_reanchor.pop('recovery_policy_revision')
        self.assertFalse(reanchor_val.is_valid(legacy_reanchor))
        wrong_type_reanchor = copy.deepcopy(base_reanchor)
        wrong_type_reanchor['recovery_policy_revision'] = '1'
        self.assertFalse(reanchor_val.is_valid(wrong_type_reanchor))

        # Opaque policy_tag for invite receive constraints and describe rate_limit_policy.
        invite_val = schema_validator(
            ARTIFACTS / 'schemas/invite-receive-policy.schema.json', '#/$defs/receive_policy_constraints'
        )
        rate_val = schema_validator(
            ARTIFACTS / 'schemas/service-describe.schema.json', '#/properties/rate_limit_policy'
        )
        for tag in ('01', '1', '2', '10', '2026-06-21', '2026-6-21'):
            self.assertTrue(invite_val.is_valid({'policy_tag': tag}))
            self.assertTrue(rate_val.is_valid({'policy_tag': tag, 'entries': []}))
        for bad_tag in (1, True, '', None):
            self.assertFalse(invite_val.is_valid({'policy_tag': bad_tag}))
            self.assertFalse(rate_val.is_valid({'policy_tag': bad_tag, 'entries': []}))
        self.assertFalse(invite_val.is_valid({'policy_version': '2026-06-21'}))

        # Exact string equality only: numeric/date equivalence does not hold.
        self.assertNotEqual('01', '1')
        self.assertNotEqual('2026-06-21', '2026-6-21')
        self.assertEqual('01', '01')


# --- Suite section: test_recovery_session_state_contract ---
"""Recovery session state keeps the authoritative PCR snapshot, without a DID head.

zh/crypto-media/device-lifecycle.md section 14 requires the four authoritative
snapshot fields on every persisted recovery session, and separately forbids a
basic ``pcr_policy`` recovery from demanding ``registry_head``, current DID
updateKeys, a ``did_recovery_anchor`` ref, an old ``payload.did_version_id`` or
any DID publication: the session schema carries no ``registry_head`` at all, so
an unreachable DID service cannot block policy recovery. Both halves are guarded
here so neither can regress into the other.
"""

import base64
import hashlib
import json
import unittest
from pathlib import Path


TEST_RECOVERY_SESSION_STATE_CONTRACT_ROOT = Path(__file__).resolve().parents[3]
SCHEMA = TEST_RECOVERY_SESSION_STATE_CONTRACT_ROOT / "spec/v1/artifacts/schemas/recovery-session.schema.json"
FORBIDDEN_DID_PUBLICATION_FIELDS = {
    "registry_head",
    "did_recovery_anchor",
    "did_version_id",
    "update_keys",
}


class RecoverySessionStateContractTest(unittest.TestCase):
    def setUp(self) -> None:
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        self.state = schema["$defs"]["recovery_session_state"]

    def test_recovery_status_must_disclose_original_and_omit_inactive_cut(self) -> None:
        from tools.artifact_lint.collaboration_and_mls import ARTIFACTS, schema_validator

        validator = schema_validator(ARTIFACTS / "schemas/recovery-policy.schema.json",
                                     "#/$defs/recovery_policy_status_view")
        cases = json.loads((ARTIFACTS / "fixtures/key-backup-fixture.json").read_text("utf-8"))
        view = next(case["instance"] for case in cases["schema_validation_cases"]
                    if case["case_id"] == "recovery_status_evidence_anchor")
        validator.validate(view)
        del view["active_policy"]["policy"]
        self.assertFalse(validator.is_valid(view))
        validator.validate({"active_policy": None})
        for name in ("evaluated_at", "authority_stream_head", "current_endpoint_auth_bundle",
                     "policy_signer_capability_path"):
            self.assertFalse(validator.is_valid({"active_policy": None, name: view[name]}))

    def test_authoritative_pcr_snapshot_fields_are_required_and_non_nullable(self) -> None:
        required = set(self.state["required"])
        snapshot_fields = {
            "current_device_generation",
            "realm_stream_head",
        }
        self.assertLessEqual(snapshot_fields, required)
        for field in sorted(snapshot_fields):
            self.assertNotIn(
                "null", json.dumps(self.state["properties"][field], ensure_ascii=False), field
            )

    def test_state_carries_no_did_publication_field(self) -> None:
        present = FORBIDDEN_DID_PUBLICATION_FIELDS & set(self.state["properties"])
        self.assertEqual(present, set())
        self.assertEqual(FORBIDDEN_DID_PUBLICATION_FIELDS & set(self.state["required"]), set())


    def test_pairing_signatures_are_single_canonical_ed25519_carriers(self):
        from jsonschema import Draft202012Validator
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.exceptions import InvalidSignature
        from tools.generators.lib.content_history import b64, unb64

        def definitions(name):
            path = SCHEMA.with_name(name + ".schema.json")
            return json.loads(path.read_text(encoding="utf-8"))["$defs"]

        profile = Draft202012Validator(definitions("string-profiles")["ed25519_signature"])
        for schema, name in [("device-pairing", "device_pairing_target_proof"),
                             ("event-payload", "device_authorize_payload"),
                             ("current-state", "device_authorization_value")]:
            field = definitions(schema)[name]["properties"]["device_signature"]
            self.assertEqual(field["$ref"], "./string-profiles.schema.json#/$defs/ed25519_signature")
        key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        message = b"ak.device_authorize_accepted_device_possession_proof.v1\n{}"
        signature = b64(key.sign(message))
        profile.validate(signature)
        for invalid in [signature + "=", signature[:-1], signature[:-1] + "B",
                        {"alg": "ed25519", "signature": signature}]:
            self.assertFalse(profile.is_valid(invalid))
        with self.assertRaises(InvalidSignature):
            Ed25519PrivateKey.from_private_bytes(bytes(32)).public_key().verify(
                unb64(signature), message)

    def test_inline_transcript_digest_and_retry_precedence(self):
        from hashlib import sha256
        from tools.generators.lib.transcript import canonical
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        definitions = json.loads(SCHEMA.read_text(encoding="utf-8"))["$defs"]
        transcript = definitions["inline_recovery_transcript"]
        self.assertEqual(set(transcript["required"]), set(transcript["properties"]))
        self.assertEqual(set(transcript["required"]) - {"possession"},
                         set(definitions["inline_recovery_proof"]["required"]) - {"signature"})
        self.assertEqual(transcript["properties"]["possession"]["required"],
                         ["expected_recovery_policy_ref"])
        for kind in ("did_root", "recovery_unlock", "trusted_recovery_service"):
            key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
            body = {"kind": kind, "possession": {"request_id": "request"},
                    "client_nonce": "A" * 43}
            canonical_body = canonical(body)
            signing = b"ak.identity.inline_recovery_proof.v1\n" + canonical_body
            key.public_key().verify(key.sign(signing), signing)
            summary = {"kind": kind, "proof_digest": "sha256:" + sha256(canonical_body).hexdigest()}
            self.assertNotEqual(summary["proof_digest"], "sha256:" + sha256(signing).hexdigest())
            outcomes, spent = {}, set()

            def create(request_id, digest, live=True):
                if not live:
                    return 401
                if request_id in outcomes:
                    original, response = outcomes[request_id]
                    return response if digest == original else 409
                if body["client_nonce"] in spent:
                    return 409
                response = (201, {"state": "verified", "proof_summary": summary,
                                  "challenge": "server-issued", "recovery_session_id": "session"})
                outcomes[request_id] = digest, response
                spent.add(body["client_nonce"])
                return response

            original = create("request", canonical_body)
            self.assertEqual(original[0], 201)
            self.assertEqual(create("request", canonical_body), original)
            self.assertEqual(create("request", canonical_body, live=False), 401)
            self.assertEqual(create("request", b"other"), 409)
            self.assertEqual(create("other", canonical_body), 409)
            self.assertEqual(len(spent), 1)

    def test_attempt_identity_and_replay(self):
        registry = SCHEMA.parents[1] / "registry/operation-registry.json"
        operations = json.loads(registry.read_text(encoding="utf-8"))["operations"]
        submit, = (op for op in operations if
                   op["operation"] == "ak.self.recovery_session.proof.command.submit.v1")
        self.assertEqual(submit["idempotency_mechanism"], "canonical_hash")
        self.assertEqual(submit["canonical_hash_input"], "full_body")
        self.assertTrue(submit["retry_safe"])
        self.assertEqual(submit["uncertain_outcome"], {
            "strategy": "replay_same_operation",
            "operation": submit["operation"],
            "requires_same_request_identity_and_canonical_intent": True,
        })
        self.assertEqual(submit["http_binding"]["x-arkret-session-grant-kind"], "recovery_session")
        self.assertEqual(submit["http_binding"]["security"], [{"SessionGrantAuth": [], "DpopProof": []}])

    def test_proof_attempt_vectors(self):
        from tools.generators.lib.recovery_commit_kat import digest

        fixture = SCHEMA.parents[1] / "fixtures/recovery-transcript-fixture.json"
        cases = json.loads(fixture.read_text(encoding="utf-8"))["cases"]
        proofs = {row["kind"]: row["source_proof"] for row in cases}
        self.assertEqual(len(proofs), 4)
        valid = {"proof": proofs["did_root"]}
        wrong = {"proof": {**valid["proof"], "challenge": "C" * 42 + "A"}}
        other = {"proof": {**valid["proof"], "challenge": "B" * 42 + "A"}}
        self.assertEqual(len({digest(body) for body in (valid, wrong, other)}), 3)
        self.assertEqual(digest(valid), digest({"proof": dict(reversed(list(valid["proof"].items())))}))

        # A local limit of two keeps both terminal paths in the compact model.
        for initial, attempts in (
            ("pending", [(wrong, "mismatch"), (wrong, "mismatch"), (valid, 200),
                         (valid, 200), (wrong, "mismatch"), (other, 409)]),
            ("pending", [(wrong, "mismatch"), (other, "mismatch"), (other, "mismatch"), (valid, 409)]),
            ("verified", [(valid, 409)]),  # inline create has no asynchronous attempt
        ):
            with self.subTest(initial=initial):
                state = initial
                outcomes = {}

                def submit(body, *, live=True, jkt="jkt"):
                    nonlocal state
                    if not live or jkt != "jkt":
                        return 401
                    key = ("session", "grant", jkt, digest(body))
                    if key in outcomes:
                        return outcomes[key]
                    if state != "pending":
                        return 409
                    if body["proof"]["challenge"] == valid["proof"]["challenge"]:
                        state = "verified"
                        outcomes[key] = 200
                    else:
                        outcomes[key] = "mismatch"
                        if len(outcomes) == 2:
                            state = "rejected"
                    return outcomes[key]

                for body, expected in attempts:
                    self.assertEqual(submit(body), expected)
                    self.assertEqual(submit(body, live=False), 401)
                    self.assertEqual(submit(body, jkt="other"), 401)
                if initial == "pending" and state == "verified":
                    state = "completed"
                    self.assertEqual(submit(valid), 200)
                    self.assertEqual(submit(other), 409)


    def test_recovery_checkpoint_requires_closed_realm_stream_head(self) -> None:
        from tools.artifact_lint.fixtures import ARTIFACTS, Lint, check_json_instance_against_schema
        head = {
            "stream_ref": {"kind": "realm", "realm_id": "ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD"},
            "stream_position": 7,
            "commit_id": "ak:stream_commit:" + base64.urlsafe_b64encode(bytes([1]) + bytes([3]) * 32).decode(),
        }
        def errors(value):
            lint = Lint()
            check_json_instance_against_schema(lint, ARTIFACTS / "schemas/recovery-policy.schema.json",
                "checkpoint", "schemas/recovery-policy.schema.json#/$defs/authority_stream_head", value)
            return lint.errors

        self.assertFalse(errors(head))
        for bad in [{}, {"event_ids": []}, dict(head, observed_at="2026-10-01T00:00:00.000Z"),
                    dict(head, stream_ref=dict(head["stream_ref"], kind="realm_control")),
                    *[{k: v for k, v in head.items() if k != field} for field in head]]:
            self.assertTrue(errors(bad), bad)

    def test_publication_snapshot_agrees_with_sdk_vectors(self) -> None:
        # This fixture contains only ASCII strings and small integers, so
        # compact sorted JSON equals its RFC 8785 canonical encoding.
        scope = {"kind": "realm", "realm_id": "ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD"}
        basis = "ak:stream_commit:" + base64.urlsafe_b64encode(bytes([1]) + bytes([3]) * 32).decode()
        did = "did:webvh:z6mkfixture:alice.example#"
        actions = ["ak.device.reanchor"]

        def digest(methods):
            rules = []
            for kind, methods_for_kind in sorted(methods.items()):
                quorum = kind == "device_quorum"
                rules.append({
                    "rule_key": kind,
                    "issuer_role": "accepted_device" if quorum else "identity_recovery",
                    "allowed_actions": actions,
                    "issuers": [{"verification_method": key} for key in sorted(set(methods_for_kind))],
                    "min_signature_count": 2 if quorum else 1,
                })
            context = {
                "authority_commit_id": basis,
                "scope_ref": scope,
                "allowed_actions": actions,
                "authority_set_policy": {
                    "schema": "ak.schema.authority_set_policy.v1",
                    "authority_set": "ak.authority_set.recovery.identity_reanchor.v1",
                    "policy_kind": "principal_control",
                    "scope_ref": scope,
                    "source_commit_id": basis,
                    "authorization_rules": rules,
                },
            }
            encoded = json.dumps(context, sort_keys=True, separators=(",", ":")).encode()
            return hashlib.sha256(encoded).hexdigest()

        methods = {"recovery_unlock": [did + "recovery-key-1"]}
        self.assertEqual(digest(methods), "031053db7fda37d537e63a41c888fce03ebc9338cc20f7c08c1270bf9a80eeb9")
        methods.update({
            "trusted_recovery_service": ["did:web:b.example#recovery", "did:web:a.example#recovery"],
            "did_root": [did + "root"],
            "device_quorum": [did + "ak:device:0198ff00-0000-7000-8000-00000000000" + n for n in "ba"],
        })
        self.assertEqual(digest(methods), "be0998591fe33fe2a34dac7e59f4bcc7583422aae7b7c8e3150f6b9012dba5eb")


if __name__ == "__main__":
    unittest.main()
