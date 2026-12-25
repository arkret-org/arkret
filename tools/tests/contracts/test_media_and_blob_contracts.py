from __future__ import annotations

import sys
import unittest


# --- Suite section: check_private_transfer_schema ---
"""Constructibility and named-rejection checks for private transfer."""

import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

CHECK_PRIVATE_TRANSFER_SCHEMA_SCHEMAS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/schemas"


class PrivateTransferSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        resources = []
        for path in CHECK_PRIVATE_TRANSFER_SCHEMA_SCHEMAS.glob("*.json"):
            document = json.loads(path.read_text(encoding="utf-8"))
            resources.append((document["$id"], Resource.from_contents(document)))
        cls.registry = Registry().with_resources(resources)

    def validator(self, schema, definition):
        return Draft202012Validator(
            {"$ref": f"https://arkret.org/v1/schemas/{schema}.schema.json#/$defs/{definition}"},
            registry=self.registry,
        )

    def descriptor(self):
        return {
            "encryption_profile": "ak.blob.stream_aead.v1",
            "aead_profile": "ak.aead.xchacha20_poly1305.v1",
            "nonce_prefix": "A" * 26,
            "segment_bytes": 1024,
            "key_delivery": {"method": "account_data_wrapped_key", "content_key": "A" * 43},
        }

    def test_stream_and_whole_file_constructible_without_wire_count(self):
        validator = self.validator("file-transfer", "encryption")
        stream = self.descriptor()
        validator.validate(stream)
        self.assertFalse(validator.is_valid({**stream, "aad": {"purpose": "file_transfer"}}))
        whole = copy.deepcopy(stream)
        whole.update(encryption_profile="ak.blob.whole_file_aead.v1", nonce="A" * 32)
        del whole["nonce_prefix"], whole["segment_bytes"]
        validator.validate(whole)
        for descriptor in (stream, whole):
            for count in (None, 0, 1, 1048576):
                self.assertFalse(validator.is_valid({**descriptor, "segment_count": count}))
        for field, value in (("segment_bytes", 1023), ("segment_bytes", 8388609),
                             ("nonce_prefix", "A" * 25), ("nonce_prefix", "A" * 25 + "B"),
                             ("nonce", None), ("nonce", "A" * 32)):
            self.assertFalse(validator.is_valid({**stream, field: value}))
        for field in ("nonce_prefix", "segment_bytes"):
            self.assertFalse(validator.is_valid({**whole, field: None}))


# --- Suite section: test_blob_quota_execution ---
"""Reference decisions at the describe, orphan GC and upload boundaries."""
import json
import sys
import unittest

from tools.artifact_lint.core import ARTIFACTS, schema_validator


def results():
    limits = schema_validator(ARTIFACTS / "schemas/service-describe.schema.json", "#/properties/limits")
    doc = json.loads((ARTIFACTS / "fixtures/blob-ttl-quota-fixture.json").read_bytes())
    rows = []
    for case in doc["cases"]:
        if "limits" in case:
            limits.validate(dict(case["limits"], unreferenced_blob_ttl_ms=3600000))
            actual = {"schema_valid": limits.is_valid(case["limits"])}
        elif "outbound_queue_state" in case:
            locked = case["outbound_queue_state"] == "queued"
            expired = case["elapsed_ms"] >= case["unreferenced_blob_ttl_ms"]
            actual = {"orphan_gc_eligible": expired and not locked,
                      "lock": "pending_outbound_reference" if locked else None}
        elif case["operation"] == "ak.self.blob.command.upload.v1":
            over = case["upload_length"] > case["remaining_quota_bytes"]
            actual = {"decision": "reject" if over else "accept",
                      "error_code": "blob_quota_exceeded" if over else None, "patch_chunks_sent": 0}
        else:
            raise ValueError("unknown upload operation")
        if actual != case["expected"]:
            raise ValueError(f"{case['case_id']}: {actual}")
        rows.append({"case_id": case["case_id"], "assertions": 1})
    return rows


class QuotaTests(unittest.TestCase):
    def test_quota(self):
        self.assertEqual(len(results()), 3)


# --- Suite section: test_call_capture_result_contract ---
"""Independent capture permission and result carrier counterexamples."""
import copy
import hashlib
from pathlib import Path
import unittest

from tools.artifact_lint.core import schema_validator, Lint
from tools.artifact_lint.foundation import lint_value_projection
from tools.artifact_lint.collaboration_and_mls import validate_capture_transcripts
from tools.generators.generate_call_current_fixture import build_fixture
import tools.generators.lib.call_recording_codec as codec
TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS = Path(__file__).resolve().parents[3] / 'spec/v1/artifacts/schemas'


class CallCaptureResultContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.transcript = build_fixture()['capture_transcripts']

    def event_validator(self):
        return schema_validator(TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS / 'event-payload.schema.json', '#/$defs/call_state_payload')

    def test_all_signed_capture_payloads_use_the_canonical_branches(self):
        for row in self.transcript['original_rows']:
            fragment = '#/$defs/call_recording_start_payload' if row['event']['kind'] == 'ak.call.recording.start' else '#/$defs/call_state_payload'
            validator = schema_validator(TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS / 'event-payload.schema.json', fragment)
            self.assertTrue(validator.is_valid(row['event']['payload']), list(validator.iter_errors(row['event']['payload'])))

    def test_capture_upload_requires_closed_service_artifact_and_stop(self):
        validator = schema_validator(TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS / 'blob-operations.schema.json', '#/$defs/capture_blob_upload_request_body')
        rows = self.transcript['original_rows']
        for index, kind in ((2, 'recording'), (5, 'transcript')):
            transition = rows[index]['event']['payload'][kind + '_transition']
            artifact = transition['capture_metadata']['artifact']
            request = dict(artifact=artifact, stopped_state_commit_id=rows[index - 1]['commit']['commit_id'], content='binary')
            self.assertTrue(validator.is_valid(request), list(validator.iter_errors(request)))
            for field in request:
                self.assertFalse(validator.is_valid({k: v for k, v in request.items() if k != field}))
            self.assertFalse(validator.is_valid(dict(request, dek='forbidden')))
            for changed in (dict(artifact, produced_by={'kind': 'device'}),
                            dict(artifact, schema='ak.schema.call_' + ('transcript' if kind == 'recording' else 'recording') + '_artifact.v1')):
                self.assertFalse(validator.is_valid(dict(request, artifact=changed)))

    def test_results_require_one_scalar_artifact_revision(self):
        ready = copy.deepcopy(self.transcript['original_rows'][2]['event']['payload'])
        validator = self.event_validator()
        for replacement in (None, {'commit_id': ready['recording_transition']['expected_commit_id'], 'stream_position': 20}):
            changed = copy.deepcopy(ready)
            changed['recording_transition']['expected_commit_id'] = replacement
            self.assertFalse(validator.is_valid(changed))
        ready['recording_transition'].pop('expected_commit_id')
        self.assertFalse(validator.is_valid(ready))

    def test_stop_cannot_carry_a_result_guard_or_reopen_capture(self):
        for index, capture in ((1, 'recording'), (4, 'transcript')):
            stop = copy.deepcopy(self.transcript['original_rows'][index]['event']['payload'])
            self.assertTrue(self.event_validator().is_valid(stop))
            stop[capture + '_transition']['expected_commit_id'] = self.transcript['original_rows'][0]['commit']['commit_id']
            self.assertFalse(self.event_validator().is_valid(stop))
            stop[capture + '_transition'].pop('expected_commit_id')
            stop[capture + '_transition']['capture_metadata'] = {}
            self.assertFalse(self.event_validator().is_valid(stop))
            stop[capture + '_transition'].pop('capture_metadata')
            stop[capture + '_transition']['from'] = 'stopped'
            self.assertFalse(self.event_validator().is_valid(stop))

    def test_start_pending_and_stop_have_independent_revisions(self):
        rows = self.transcript['checkpoints']
        pending = next(x for x in rows[0]['current_state_entries'] if x['selector']['kind'] == 'call_recording_artifact')
        stopped = rows[1]['current_state_entries']
        self.assertEqual(pending, next(x for x in stopped if x['selector']['kind'] == 'call_recording_artifact'))
        self.assertNotEqual(pending['revision'], next(x for x in stopped if x['selector']['kind'] == 'call_recording_state')['revision'])
        after_ready = rows[2]['current_state_entries']
        self.assertEqual('stopped', next(x for x in after_ready if x['selector']['kind'] == 'call_recording_state')['value'])

    def test_complete_currents_have_status_and_no_duplicate_write_guard(self):
        validator = schema_validator(TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS / 'current-state.schema.json', '')
        for checkpoint in self.transcript['checkpoints']:
            for current in checkpoint['current_state_entries']:
                self.assertTrue(validator.is_valid(current), list(validator.iter_errors(current)))
                if current['selector']['kind'].endswith('_artifact'):
                    for mutation in ('raw_metadata', 'missing_status', 'guard_mirror'):
                        changed = copy.deepcopy(current)
                        if mutation == 'raw_metadata': changed['value'] = changed['value']['details']
                        elif mutation == 'missing_status': changed['value'].pop('status')
                        else: changed['value']['expected_commit_id'] = changed['revision']['commit_id']
                        self.assertFalse(validator.is_valid(changed))

    def test_ready_artifact_and_pending_details_cannot_be_mixed(self):
        validator = schema_validator(TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS / 'current-state.schema.json', '')
        rows = self.transcript['checkpoints']
        ready = copy.deepcopy(next(x for x in rows[2]['current_state_entries'] if x['selector']['kind'] == 'call_recording_artifact'))
        for status in ('pending', 'failed'):
            changed = copy.deepcopy(ready)
            changed['value']['status'] = status
            self.assertFalse(validator.is_valid(changed))
        ready['value']['details']['recording_stop_event_id'] = self.transcript['original_rows'][1]['event']['event_id']
        self.assertFalse(validator.is_valid(ready))

    def test_receiver_pending_derivation_is_finite(self):
        for name, accepted in (('call_capture_pending_details', True), ('arbitrary_capture_details', False)):
            lint = Lint()
            lint_value_projection(lint, TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS / 'current-state.schema.json', 'capture',
                                  {'kind': 'object', 'members': [{'name': 'details', 'derivation': name}]})
            self.assertEqual(not lint.errors, accepted)

    def test_signed_sources_independently_determine_both_currents(self):
        fixture = build_fixture()
        validate_capture_transcripts(fixture)
        changed = copy.deepcopy(fixture)
        changed['capture_transcripts']['checkpoints'][1]['current_state_entries'][0]['revision']['stream_position'] += 1
        with self.assertRaises(ValueError): validate_capture_transcripts(changed)

    def test_ready_producer_shape_obeys_executor_precedence(self):
        validator = schema_validator(TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS / 'event-envelope.schema.json', '')
        event = copy.deepcopy(self.transcript['original_rows'][2]['event'])
        self.assertTrue(validator.is_valid(event))
        service = event['executed_by']
        account = event['actor_id']
        event['actor_id'] = service
        event['executed_by'] = account
        self.assertFalse(validator.is_valid(event))
        event.pop('executed_by')
        self.assertTrue(validator.is_valid(event))
        event['actor_id'] = account
        self.assertFalse(validator.is_valid(event))

    def test_timeout_envelope_requires_native_service_and_cannot_bundle_results(self):
        validator = schema_validator(TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS / 'event-envelope.schema.json', '')
        row = self.transcript['original_rows'][2]
        event = copy.deepcopy(row['event'])
        capture = copy.deepcopy(event['payload']['recording_transition'])
        event['actor_id'] = event.pop('executed_by')
        event['payload'] = {'call_id': event['payload']['call_id'], 'state_transition': {
            'from': 'ringing', 'to': 'missed',
            'timeout_basis': {'expected_commit_id': row['commit']['commit_id'], 'governance_generation': '1'},
        }}
        self.assertTrue(validator.is_valid(event), list(validator.iter_errors(event)))
        account = self.transcript['original_rows'][0]['event']['actor_id']
        self.assertFalse(validator.is_valid({**event, 'actor_id': account}))
        self.assertFalse(validator.is_valid({**event, 'actor_id': account, 'executed_by': event['actor_id']}))
        self.assertFalse(validator.is_valid({**event, 'payload': {**event['payload'], 'recording_transition': capture}}))

    def test_each_capture_result_checks_actual_service_shape(self):
        validator = schema_validator(TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS / 'event-envelope.schema.json', '')
        rows = self.transcript['original_rows']
        account = rows[0]['event']['actor_id']
        for index in (2, 5, 8, 11):
            with self.subTest(index=index):
                event = copy.deepcopy(rows[index]['event'])
                self.assertTrue(validator.is_valid(event), list(validator.iter_errors(event)))
                event['executed_by'] = account
                self.assertFalse(validator.is_valid(event))

    def test_start_binds_the_actual_selected_grant_in_its_signed_envelope(self):
        validator = schema_validator(TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS / 'event-envelope.schema.json', '')
        event = copy.deepcopy(self.transcript['original_rows'][0]['event'])
        self.assertTrue(validator.is_valid(event))
        event['authorization_ref'] = event['event_id']
        self.assertFalse(validator.is_valid(event))
        event.pop('authorization_ref')
        self.assertFalse(validator.is_valid(event))

    def test_both_capture_kinds_require_start_and_pending_key_ref(self):
        validator = schema_validator(TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS / 'event-payload.schema.json', '#/$defs/call_recording_start_payload')
        current_validator = schema_validator(TEST_CALL_CAPTURE_RESULT_CONTRACT_SCHEMAS / 'current-state.schema.json', '')
        for index, capture in ((0, 'recording'), (3, 'transcript')):
            with self.subTest(capture=capture):
                start = copy.deepcopy(self.transcript['original_rows'][index]['event']['payload'])
                self.assertTrue(validator.is_valid(start))
                pending = copy.deepcopy(next(row for row in self.transcript['checkpoints'][index]['current_state_entries']
                    if row['selector']['kind'] == f'call_{capture}_artifact'))
                self.assertTrue(current_validator.is_valid(pending))
                self.assertEqual(start['capture_metadata']['key_ref'], pending['value']['details']['key_ref'])
                del start['capture_metadata']['key_ref']
                self.assertFalse(validator.is_valid(start))
                del pending['value']['details']['key_ref']
                self.assertFalse(current_validator.is_valid(pending))

    def test_exporter_uses_both_rfc9420_steps_not_a_shortcut(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
        kat = self.transcript['recording_codec_kat']
        vector = kat['vectors'][0]
        secret = codec.unb64u(kat['qualified_source']['exporter_secret'], 32)
        context = codec.jcs(vector['artifact']['encryption']['context'])
        def independent_expand(secret, label, context):
            full = b'MLS 1.0 ' + label.encode('ascii')
            self.assertLess(len(full), 64)
            self.assertLess(len(context), 64)
            info = (32).to_bytes(2, 'big') + bytes([len(full)]) + full + bytes([len(context)]) + context
            return HKDFExpand(algorithm=hashes.SHA256(), length=32, info=info).derive(secret)
        derived = independent_expand(secret, codec.LABEL, b'')
        actual = independent_expand(derived, 'exported', hashlib.sha256(context).digest())
        self.assertEqual(codec.b64u(actual), vector['expected']['key'])
        self.assertNotEqual(actual, independent_expand(secret, codec.LABEL, hashlib.sha256(context).digest()))

    def test_real_stream_vectors_include_empty_and_exact_segment_without_an_empty_tail(self):
        kat = self.transcript['recording_codec_kat']
        for vector in kat['vectors']:
            with self.subTest(vector=vector['name']):
                raw = codec.unb64u(vector['expected']['ciphertext'])
                plaintext = codec.unb64u(vector['plaintext'])
                size, count = codec.dimensions(len(raw), vector['artifact']['encryption']['segment_bytes'])
                self.assertEqual(size, len(plaintext))
                self.assertEqual(count, len(vector['expected']['segment_nonces']))
                self.assertEqual(codec.open_recording(raw, vector['artifact'], kat['start_event'], kat['qualified_source']), plaintext)
                if vector['name'] in ('empty', 'exact_segment'):
                    self.assertEqual(count, 1)

    def test_wrong_epoch_secret_fails_commitment_before_segment_decryption(self):
        kat = self.transcript['recording_codec_kat']
        with self.assertRaisesRegex(ValueError, '^content key commitment$'):
            codec.run_codec_case(kat, 'recording_codec_wrong_epoch_secret')

    def test_correct_blob_digest_does_not_bypass_a_bad_aead_tag_or_aad(self):
        kat = self.transcript['recording_codec_kat']
        for name in ('tag_changed_digest_updated', 'wrong_aad_media_type',
                     'truncate_updated_length_and_digest', 'append_updated_length_and_digest'):
            with self.subTest(mutation=name):
                with self.assertRaisesRegex(ValueError, 'segment authentication'):
                    codec.run_codec_case(kat, 'recording_codec_' + name)

    def test_ciphertext_length_inversion_is_unique_and_rejects_noncanonical_gaps(self):
        for length in (1024, 262144, 8388608):
            for size in (0, 1, length - 1, length, length + 1, 2 * length, 2 * length + 1):
                count = max(1, (size + length - 1) // length)
                self.assertEqual(codec.dimensions(size + 16 * count, length), (size, count))
            for ciphertext in (*range(16), *range(length + 17, length + 33)):
                with self.assertRaises(ValueError): codec.dimensions(ciphertext, length)
        for value in (True, 1.5, -1, 1 << 64):
            with self.assertRaises(ValueError): codec.dimensions(value, 1024)

    def test_online_aad_excludes_future_totals_and_mutable_metadata(self):
        artifact = copy.deepcopy(self.transcript['recording_codec_kat']['vectors'][0]['artifact'])
        prior = codec.segment_aad(artifact, 0, False)
        artifact['size_bytes'] += 1000
        artifact['blob_ref'] = 'ak:blob:Af__________________________________________'
        artifact['retention']['retention_expires_at'] = '2028-09-20T00:00:00.000Z'
        self.assertEqual(codec.segment_aad(artifact, 0, False), prior)
        self.assertNotEqual(codec.segment_aad(artifact, 0, True), prior)
        self.assertNotEqual(codec.segment_aad(artifact, 1, False), prior)

    def test_recording_codec_is_closed_and_cannot_rebind_the_original_state(self):
        kat = self.transcript['recording_codec_kat']
        for name, expected in codec.CODEC_CASES:
            with self.subTest(case=name):
                try: actual = codec.run_codec_case(kat, name)
                except (ValueError, KeyError): actual = 'reject'
                self.assertEqual(actual, expected)
        with self.assertRaisesRegex(ValueError, 'changed after Start'):
            codec.run_codec_case(kat, 'recording_codec_changed_key_ref_encoding')


# --- Suite section: test_call_current ---
"""Guard the compact Call contract and its explicit verification limits."""

import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from tools.artifact_lint import collaboration_and_mls as gate
from tools.generators.generate_call_current_fixture import ACTOR, OTHER, build_fixture, jcs, project, revision


class CallCurrentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = build_fixture()

    def test_live_contract_and_every_registered_case(self):
        lint = gate.Lint()
        gate.check_call_current(lint)
        self.assertEqual(lint.errors, [])
        for case in self.fixture['cases']:
            with self.subTest(case=case['name']):
                try:
                    actual = gate.run_case(self.fixture, case['name'])
                except Exception:
                    actual = 'reject'
                self.assertEqual(actual, case['expected'])

    def test_producer_tamper_reaches_ed25519_verification(self):
        with self.assertRaises(InvalidSignature):
            gate.run_case(self.fixture, 'producer_signature_tampered')
        event = copy.deepcopy(self.fixture['original_rows'][2]['event'])
        key = self.fixture['test_keys']['producer_public_key_b64u']
        gate.verify_producer(event, key)
        proof = event['producer_proof']
        proof['jws'] = 'eyJhbGciOiJFZDI1NTE5In0..' + proof['signature']
        with self.assertRaisesRegex(ValueError, 'raw signature'):
            gate.verify_producer(event, key)
        del proof['signature']
        with self.assertRaisesRegex(ValueError, 'raw signature'):
            gate.verify_producer(event, key)

    def test_explicit_effective_cardinality_and_last_revision(self):
        roster_counts = [0, 0, 1, 2, 2, 2, 2, 2, 1, 0, 1]
        moderation_counts = [0, 0, 0, 0, 1, 0, 1, 1, 1, 1, 2]
        last_positions = {'roster': 0, 'moderation': 0}
        for index, snapshot in enumerate(self.fixture['checkpoints']):
            original = self.fixture['original_rows'][index]
            for axis, counts in [('roster', roster_counts), ('moderation', moderation_counts)]:
                if axis + '_delta' in original['event']['payload']:
                    last_positions[axis] = index + 1
                if not last_positions[axis]:
                    self.assertFalse(any(r['selector']['kind'] == 'call_' + axis for r in snapshot['current_state_entries']))
                    continue
                row = gate.axis_row(snapshot, axis)
                self.assertEqual(len(row['value']['entries']), counts[index])
                self.assertEqual(row['revision']['stream_position'], last_positions[axis])
        current = gate.axis_row(self.fixture['checkpoints'][7], 'roster')['value']['entries']
        alice = next(e for e in current if e['value']['participant']['actor_id'] == ACTOR)
        self.assertTrue(alice['value']['participant']['participant_id'].endswith('000000000003'))

    def test_same_principal_on_different_stations_never_aliases(self):
        snapshot = self.fixture['checkpoints'][8]
        entries = gate.axis_row(snapshot, 'roster')['value']['entries']
        self.assertEqual([e['value']['participant']['actor_id'] for e in entries], [ACTOR])
        self.assertNotEqual(jcs(ACTOR), jcs(OTHER))

    def test_restore_and_repeated_ban_keep_original_kick(self):
        current = gate.axis_row(self.fixture['checkpoints'][-1], 'moderation')['value']
        kick = next(e for e in current['entries'] if e['value']['removal']['action'] == 'kick')
        row = copy.deepcopy(self.fixture['followup_rows']['restore_preserves_kick'])
        restored = project(current, row, 'moderation', 6, self.fixture['test_keys']['issuer_public_key_b64u'])
        self.assertEqual(restored['entries'], [kick])
        self.assertGreater(restored['last_source']['source_commit']['stream_position'], current['last_source']['source_commit']['stream_position'])
        self.assertEqual(restored['last_source']['source_commit']['event_id'], row['event']['event_id'])
        removed = project(current, self.fixture['original_rows'][10], 'moderation', 6, self.fixture['test_keys']['issuer_public_key_b64u'])
        self.assertEqual(len(removed['entries']), 2)
        self.assertIn(kick, removed['entries'])

    def test_binding_changes_fail_the_actual_ed25519_verifier(self):
        entry = copy.deepcopy(gate.axis_row(self.fixture['checkpoints'][-1], 'roster')['value']['entries'][0])
        gate.verify_binding(entry, self.fixture['request_context']['realm_id'], self.fixture['request_context']['call_id'])
        entry['value']['participant']['actor_id'] = OTHER
        with self.assertRaises(InvalidSignature):
            gate.verify_binding(entry, self.fixture['request_context']['realm_id'], self.fixture['request_context']['call_id'])

    def test_no_independent_omission_claim(self):
        self.assertEqual(gate.run_case(self.fixture, 'omission_resigned_ordinary_trust_boundary'), 'accept')
        with self.assertRaisesRegex(ValueError, 'complete replica/materializer mismatch'):
            gate.run_case(self.fixture, 'omission_resigned_complete_replica')

    def test_ordinary_omission_retains_the_observable_last_join(self):
        for name in ('omission_unsigned', 'omission_resigned_ordinary_trust_boundary', 'omission_resigned_complete_replica'):
            case = next(case for case in self.fixture['cases'] if case['case_id'] == name)
            self.assertEqual(case['checkpoint'], 7)
            value = gate.axis_row(self.fixture['checkpoints'][case['checkpoint']], 'roster')['value']
            self.assertEqual(len(value['entries']), 2)
            self.assertEqual(sum(entry['tag_id'] == value['last_source']['tag_id'] for entry in value['entries']), 1)

    def test_below_floor_current_is_valid_without_granting_historical_event_read(self):
        self.assertEqual(gate.run_case(self.fixture, 'below_floor_current_binding_key'), 'accept')
        self.assertEqual(gate.run_case(self.fixture, 'exact_history_below_floor'), 'unavailable')
        with self.assertRaises(NotImplementedError):
            gate.run_case(self.fixture, 'undefined_rejection_case')

    def test_policy_cannot_enable_history_bypass_or_private_receipts(self):
        original = gate.load_json
        for key in ('partial_allowed', 'history_floor_bypass', 'private_receipt', 'kick_expiry'):
            def mutated(lint, path):
                value = copy.deepcopy(original(lint, path))
                if path.name == 'contract-registry.json':
                    value['current_state_registry']['call_current_contract'][key] = True
                return value
            with self.subTest(key=key), patch.object(gate, 'load_json', mutated):
                lint = gate.Lint()
                gate.check_call_current(lint)
                self.assertTrue(lint.errors)


# --- Suite section: test_ice_credentials ---
"""Mutation checks for ICE privacy, closed DTOs and allocation migration."""

import copy
import base64
import hashlib
import hmac
import json
import unittest
from unittest.mock import patch

from tools.artifact_lint import collaboration_and_mls as gate


class IceCredentialTest(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads(gate.ICE_CREDENTIALS_FIXTURE.read_text(encoding="utf-8"))
        self.schema = json.loads(gate.ICE_CREDENTIALS_SCHEMA.read_text(encoding="utf-8"))

    def run_gate(self, fixture=None, schema=None, prose=None):
        original = gate.load_json

        def load(lint, path):
            if path == gate.ICE_CREDENTIALS_FIXTURE:
                return fixture if fixture is not None else self.fixture
            if path == gate.ICE_CREDENTIALS_SCHEMA:
                return schema if schema is not None else self.schema
            return original(lint, path)

        lint = gate.Lint()
        with patch.object(gate, "load_json", side_effect=load):
            if prose is None:
                gate.check_ice_credentials(lint)
            else:
                with patch.object(gate, "read_text", return_value=prose):
                    gate.check_ice_credentials(lint)
        return lint.errors

    def test_committed_material(self):
        self.assertEqual(self.run_gate(), [])

    def test_same_bucket_refresh_is_independent(self):
        first, refresh = self.fixture["issuances"][:2]
        self.assertEqual(first["request_body"], refresh["request_body"])
        self.assertEqual(first["issued_at_unix"], refresh["issued_at_unix"])
        self.assertNotEqual(first["expected_username"], refresh["expected_username"])

    def test_bucket_is_canonical_utc_timestamp_in_hmac_input(self):
        first = self.fixture["issuances"][0]
        context = {key: first["request_body"][key] for key in ("scope_ref", "call_id", "actor_id", "endpoint")}
        context.update(media_service_id=first["media_service_id"], ice_bucket="2026-10-18T17:00:00.000Z", nonce=first["test_nonce_hex"])
        encoded = json.dumps(context, sort_keys=True, separators=(",", ":")).encode()
        raw = hmac.new(bytes.fromhex(self.fixture["test_pseudonym_secret_hex"]), encoded, hashlib.sha256).digest()[:16]
        expected = "ak_pseudonym_call_" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        self.assertEqual(first["expected_username"].split(":", 1)[1], expected)

    def test_issuance_mutations(self):
        for mutation in ("nonce_reuse", "short_nonce", "old_username", "wrong_hmac", "omit_phase", "station_change", "issuer_change"):
            with self.subTest(mutation=mutation):
                data = copy.deepcopy(self.fixture)
                row = data["issuances"][1]
                if mutation == "nonce_reuse":
                    row["test_nonce_hex"] = data["issuances"][0]["test_nonce_hex"]
                elif mutation == "short_nonce":
                    row["test_nonce_hex"] = "01"
                elif mutation == "old_username":
                    row["expected_username"] = data["issuances"][0]["expected_username"]
                elif mutation == "wrong_hmac":
                    row["expected_credential"] = "wrong"
                elif mutation == "omit_phase":
                    data["issuances"].pop()
                elif mutation == "station_change":
                    row["request_body"]["actor_id"]["account_id"]["station_id"] = "ak:did_core:web:other.example"
                else:
                    row["media_service_id"] = "ak:did_core:web:other-media.example"
                self.assertTrue(self.run_gate(fixture=data))

    def test_closed_body_cannot_grow(self):
        for mutation in ("extra", "open"):
            schema = copy.deepcopy(self.schema)
            body = schema["$defs"]["media_ice_configuration_request_body"]
            if mutation == "extra":
                body["properties"]["pseudonym"] = {"type": "string"}
            else:
                body["additionalProperties"] = True
            self.assertTrue(self.run_gate(schema=schema))

    def test_every_identity_coordinate_binds_with_nonce_and_time_held_fixed(self):
        first = self.fixture["issuances"][0]
        secret = self.fixture["test_pseudonym_secret_hex"]
        bucket = first["issued_at_unix"] // 300 * 300
        nonce = first["test_nonce_hex"]
        baseline = gate.derive(first["request_body"], first["media_service_id"], bucket, nonce, secret)
        for field in ("realm", "call", "principal", "station", "device", "issuer", "bucket"):
            with self.subTest(field=field):
                req = copy.deepcopy(first["request_body"])
                issuer, current_bucket = first["media_service_id"], bucket
                if field == "realm":
                    req["scope_ref"]["realm_id"] += "changed"
                elif field == "device":
                    req["endpoint"]["device_id"] += "changed"
                elif field == "call":
                    req["call_id"] += "changed"
                elif field in ("principal", "station"):
                    req["actor_id"]["account_id"][field + "_id"] += "changed"
                elif field == "issuer":
                    issuer += "changed"
                else:
                    current_bucket += 300
                self.assertNotEqual(gate.derive(req, issuer, current_bucket, nonce, secret), baseline)

    def test_lifecycle_cannot_claim_username_takeover_or_permission_delete(self):
        for wrong in ("refresh_old_with_new_username", "create_permission_to_delete", "reuse_pseudonym_to_restore_leg"):
            data = copy.deepcopy(self.fixture)
            data["transitions"][0]["actions"][-1] = wrong
            self.assertTrue(self.run_gate(fixture=data))

    def test_prose_cannot_restore_old_requirement(self):
        prose = gate.ICE_CREDENTIALS_PROSE.read_text(encoding="utf-8")
        self.assertTrue(self.run_gate(prose=prose + "\nRefresh 请求 MUST 与原 ICE config 请求一致地携带 pseudonym"))

    def test_ed25519_detached_signature_canonical_64_byte_roundtrip(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        sk = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        sig_bytes = sk.sign(b"ak.blob.presign.v1\x00{\"test\":1}")
        self.assertEqual(len(sig_bytes), 64)
        canonical_b64 = base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii")
        self.assertEqual(len(canonical_b64), 86)
        self.assertEqual(base64.urlsafe_b64decode(canonical_b64 + "=="), sig_bytes)

        for schema_name in ("detached-object-signature.schema.json",):
            validator = gate.schema_validator(gate.ARTIFACTS / "schemas" / schema_name, "#")
            valid_obj = {
                "verification_method": "did:web:media.example#ed25519-1",
                "created_at": "2026-04-26T00:00:00.000Z",
                "signature": canonical_b64,
            }
            self.assertEqual(list(validator.iter_errors(valid_obj)), [])
            for bad_sig in (
                canonical_b64 + "==",
                canonical_b64 + "=",
                canonical_b64[:-1] + "B",
                base64.urlsafe_b64encode(sig_bytes[:63]).rstrip(b"=").decode("ascii"),
                base64.urlsafe_b64encode(sig_bytes + b"\x00").rstrip(b"=").decode("ascii"),
            ):
                bad_obj = dict(valid_obj, signature=bad_sig)
                self.assertTrue(list(validator.iter_errors(bad_obj)), f"{schema_name} accepted invalid sig {bad_sig!r}")

    def test_ice_config_response_is_unsigned_and_rejects_legacy_signature_or_public_key(self):
        validator = gate.schema_validator(
            gate.ARTIFACTS / "schemas/media-ice-configuration-response-body.schema.json", "#"
        )
        valid_resp = {
            "scope_ref": {"kind": "realm", "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
            "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
            "actor_id": {
                "kind": "account",
                "account_id": {
                    "principal_id": "ak:did_core:webvh:z6mkfixture",
                    "station_id": "ak:did_core:webvh:z6mkfixturestationexample",
                },
            },
            "endpoint": {"kind": "device", "device_id": "ak:device:01964137-0000-7000-8000-000000000000"},
            "ttl_ms": 600000,
            "refresh_lead_ms": 60000,
            "issued_at": "2026-04-26T00:00:00.000Z",
            "ice_servers": [{"urls": ["stun:stun.example.com:3478"]}],
        }
        self.assertEqual(list(validator.iter_errors(valid_resp)), [])
        for forbidden in (
            {"signature": {"kid": "did:web:a#k", "signature_algorithm": "Ed25519", "signature": "A" * 86}},
            {"public_key": "A" * 43},
        ):
            self.assertTrue(list(validator.iter_errors({**valid_resp, **forbidden})))

    def test_ed25519_signature_schemas_require_zero_unused_bits(self):
        fragments = (
            ("detached-object-signature", ""),
            ("key-backup-unlock-proof", "/properties/signature_proof"),
            ("recovery-receipt", "/properties/signature_proof"),
            ("sdk-conformance-claim", "/$defs/proof"),
        )
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        for schema, fragment in fragments:
            validator = gate.schema_validator(
                (gate.ARTIFACTS.parents[2] / "tools/data" if schema == "sdk-conformance-claim" else gate.ARTIFACTS / "schemas") / f"{schema}.schema.json", f"#{fragment}/properties/signature"
            )
            self.assertFalse(validator.is_valid("A" * 86 + "\n"), schema)
            for index, tail in enumerate(alphabet):
                with self.subTest(schema=schema, tail=tail):
                    self.assertEqual(validator.is_valid("A" * 85 + tail), index % 16 == 0)


# --- Suite section: test_media_decryption_call_mls_bootstrap ---
"""Executable reference evaluator for decrypting media-service parent/Call MLS barriers and first-leg bootstrap."""


import unittest
from pathlib import Path

from tools.artifact_lint import core

TEST_MEDIA_DECRYPTION_CALL_MLS_BOOTSTRAP_ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def evaluate_parent_mls(parent_mls: str) -> str | None:
    if parent_mls in {"never_activated_plaintext_allowed", "covered"}:
        return None
    if parent_mls == "lagging":
        return "mls_governance_binding_stale"
    return "revision_unavailable"


def evaluate_matrix_row(row: dict) -> dict:
    phase = row["phase"]
    if phase == "first_leg_roster_join":
        admitted_request_id: str | None = None
        outcomes: list[str] = []
        for candidate in row["concurrent_candidates"]:
            req_id = candidate["request_id"]
            if admitted_request_id == req_id:
                outcomes.append("duplicate_first_leg")
            elif (
                admitted_request_id is None
                and candidate["is_creator_actor"]
                and candidate["is_originating_endpoint"]
                and candidate["binding_valid"]
            ):
                admitted_request_id = req_id
                outcomes.append("committed_first_leg")
            else:
                outcomes.append("rejected_stale_bootstrap")
        return {
            "outcomes": outcomes,
            "admitted_legs": 1 if admitted_request_id is not None else 0,
            "epoch_zero_eligible_request_id": admitted_request_id,
        }

    if not row.get("authorization_valid_at_cut", True):
        if phase == "service_capture_start":
            return {"decision": "reject", "error_code": "capability_denied", "writes": 0}
        return {
            "decision": "reject",
            "error_code": "capability_denied",
            "bootstrap_binding": False,
            "media_released": False,
        }

    if phase == "issue_token":
        if row["call_state"] not in {"ringing", "connecting", "active"}:
            return {
                "decision": "reject",
                "error_code": "failed_precondition",
                "bootstrap_binding": False,
                "media_released": False,
            }
        if row["join_context"] == "refresh" and (
            not row.get("active_exact_binding", False) or row.get("media_escalated", False)
        ):
            return {
                "decision": "reject",
                "error_code": "failed_precondition",
                "bootstrap_binding": False,
                "media_released": False,
            }
        parent_err = evaluate_parent_mls(row["parent_mls"])
        if parent_err is not None:
            return {
                "decision": "reject",
                "error_code": parent_err,
                "bootstrap_binding": False,
                "media_released": False,
            }
        is_first_leg_bootstrap = (
            row["call_state"] == "ringing"
            and row["roster_history"] == "never_admitted"
            and row["call_mls"] == "uncreated"
            and row["is_creator_actor"]
            and row["is_originating_endpoint"]
            and row["join_context"] == "voluntary"
        )
        if is_first_leg_bootstrap:
            return {
                "decision": "accept",
                "bootstrap_binding": True,
                "media_released": False,
            }
        if row["call_mls"] == "indeterminate":
            return {
                "decision": "reject",
                "error_code": "revision_unavailable",
                "bootstrap_binding": False,
                "media_released": False,
            }
        if row["call_mls"] != "covered":
            return {
                "decision": "reject",
                "error_code": "mls_governance_binding_stale",
                "bootstrap_binding": False,
                "media_released": False,
            }
        return {
            "decision": "accept",
            "bootstrap_binding": False,
            "media_released": False,
        }

    if phase == "release_media":
        parent_err = evaluate_parent_mls(row["parent_mls"])
        if parent_err is not None:
            return {"decision": "reject", "error_code": parent_err, "media_released": False}
        if not row["active_leg_and_lease"]:
            return {"decision": "reject", "error_code": "failed_precondition", "media_released": False}
        if row["call_mls"] != "covered":
            err = "revision_unavailable" if row["call_mls"] == "indeterminate" else "mls_governance_binding_stale"
            return {"decision": "reject", "error_code": err, "media_released": False}
        return {"decision": "accept", "media_released": True}

    if phase == "service_capture_start":
        if not row["active_roster_and_lease"] or row["key_ref_scope"] != "same_call":
            return {"decision": "reject", "error_code": "failed_precondition", "writes": 0}
        if row["call_mls"] == "uncreated":
            return {"decision": "reject", "error_code": "failed_precondition", "writes": 0}
        parent_err = evaluate_parent_mls(row["parent_mls"])
        if parent_err is not None:
            return {"decision": "reject", "error_code": parent_err, "writes": 0}
        if row["call_mls"] == "indeterminate":
            return {"decision": "reject", "error_code": "revision_unavailable", "writes": 0}
        if row["call_mls"] != "covered":
            return {"decision": "reject", "error_code": "mls_governance_binding_stale", "writes": 0}
        return {"decision": "accept", "writes": 1}

    raise AssertionError(f"unknown matrix phase: {phase}")


class MediaDecryptionCallMlsBootstrapTest(unittest.TestCase):
    def test_decryption_scope_and_bootstrap_matrix(self) -> None:
        fixture = core.parse_json_file(TEST_MEDIA_DECRYPTION_CALL_MLS_BOOTSTRAP_ARTIFACTS / "fixtures/webrtc-media-plaintext-fixture.json")
        matrix = fixture["decryption_scope_matrix"]
        summary_case = next(
            case
            for case in fixture["cases"]
            if case["name"] == "independent_parent_and_call_mls_bootstrap_media_and_capture_matrix"
        )
        self.assertEqual(len(matrix), summary_case["expected"]["matrix_case_count"])

        pre_genesis_media_releases = 0
        rejected_capture_writes = 0
        for row in matrix:
            with self.subTest(name=row["name"]):
                actual = evaluate_matrix_row(row)
                self.assertEqual(actual, row["expected"])
                if row.get("call_mls") == "uncreated" and actual.get("media_released"):
                    pre_genesis_media_releases += 1
                if row["phase"] == "service_capture_start" and actual.get("decision") == "reject":
                    rejected_capture_writes += actual["writes"]

        self.assertEqual(pre_genesis_media_releases, summary_case["expected"]["pre_genesis_media_releases"])
        self.assertEqual(rejected_capture_writes, summary_case["expected"]["rejected_capture_writes"])


# --- Suite section: test_media_frame_key_contract ---
"""Independently verify ak.rtc.frame_key.v1 exporter and participant_binding KATs."""


import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from tools.artifact_lint import core


TEST_MEDIA_FRAME_KEY_CONTRACT_ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
CONTEXT_SCHEMA_REF = "schemas/media-service-binding-operations.schema.json#/$defs/rtc_frame_key_context"
PARTICIPANT_BINDING_SCHEMA_REF = "schemas/event-payload.schema.json#/$defs/participant_binding"


def unb64u(text: str) -> bytes:
    padding = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + padding)


def canonical_jcs(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def expand_with_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    def varint(size: int) -> bytes:
        if size < 64:
            return bytes([size])
        if size < 16384:
            return (0x4000 | size).to_bytes(2, "big")
        return (0x80000000 | size).to_bytes(4, "big")

    full_label = ("MLS 1.0 " + label).encode("ascii")
    info = (
        length.to_bytes(2, "big")
        + varint(len(full_label))
        + full_label
        + varint(len(context))
        + context
    )
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(secret)


def mls_exporter_sha256(exporter_secret: bytes, label: str, context: bytes, length: int = 32) -> bytes:
    derived_secret = expand_with_label(exporter_secret, label, b"", 32)
    return expand_with_label(derived_secret, "exported", hashlib.sha256(context).digest(), length)


def evaluate_frame_key_source(
    *,
    validator,
    context: object,
    exporter_secret: bytes,
    call_scope_ref: dict,
    call_id: str,
    winning_call_epoch: str,
    committed_focus_id: str | None,
    locked_epoch_branches: dict[str, str],
    roster_entry: dict | None,
    key_origin: str = "winning_call_mls_exporter",
) -> tuple[str, str]:
    """Evaluate both schema closure and semantic Call/epoch/source rules."""
    if key_origin != "winning_call_mls_exporter":
        return ("reject", "e2ee_key_source_unauthorised")
    if not validator.is_valid(context) or not isinstance(context, dict):
        return ("reject", "e2ee_key_source_unauthorised")
    if context["scope_ref"] != call_scope_ref or context["call_id"] != call_id:
        return ("reject", "e2ee_key_source_unauthorised")
    if context["epoch_id"] != winning_call_epoch:
        return ("reject", "e2ee_key_source_unauthorised")

    branch = context["frame_key_kind"]
    expected_branch = "focus" if committed_focus_id is not None else "direct"
    if branch != expected_branch:
        return ("reject", "e2ee_key_source_unauthorised")

    prior_branch = locked_epoch_branches.get(context["epoch_id"])
    if prior_branch is not None and prior_branch != branch:
        return ("reject", "e2ee_key_source_unauthorised")
    locked_epoch_branches[context["epoch_id"]] = branch

    if branch == "focus":
        if (
            roster_entry is None
            or context["focus_handle"] != committed_focus_id
            or context["participant_id"] != roster_entry["participant_id"]
            or context["endpoint"] != roster_entry["endpoint"]
        ):
            return ("reject", "e2ee_key_source_unauthorised")

    derived = mls_exporter_sha256(
        exporter_secret,
        "ak.rtc.frame_key.v1",
        canonical_jcs(context).encode("utf-8"),
        32,
    )
    return ("ok", derived.hex())


class MediaFrameKeyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = core.parse_json_file(TEST_MEDIA_FRAME_KEY_CONTRACT_ARTIFACTS / "registry/exporter-label-registry.json")
        cls.vectors = core.parse_json_file(TEST_MEDIA_FRAME_KEY_CONTRACT_ARTIFACTS / "registry/vector-registry.json")
        cls.fixture = core.parse_json_file(TEST_MEDIA_FRAME_KEY_CONTRACT_ARTIFACTS / "fixtures/media-binding-fixture.json")
        schema_file, pointer = CONTEXT_SCHEMA_REF.split("#")
        cls.context_validator = core.schema_validator(TEST_MEDIA_FRAME_KEY_CONTRACT_ARTIFACTS / schema_file, "#" + pointer)
        pb_file, pb_pointer = PARTICIPANT_BINDING_SCHEMA_REF.split("#")
        cls.pb_validator = core.schema_validator(TEST_MEDIA_FRAME_KEY_CONTRACT_ARTIFACTS / pb_file, "#" + pb_pointer)

    def test_exporter_registry_binds_closed_rtc_frame_key_context_schema(self) -> None:
        entry = next(row for row in self.registry["labels"] if row["label"] == "ak.rtc.frame_key.v1")
        self.assertEqual(entry["primitive"], "MLS-Exporter")
        self.assertEqual(entry["output_bytes"], 32)
        self.assertEqual(entry["context_schema_ref"], CONTEXT_SCHEMA_REF)
        self.assertTrue(entry["empty_context_forbidden"])
        self.assertEqual(entry["empty_context_error"], "e2ee_key_source_unauthorised")

    def test_participant_binding_three_field_wire_and_nine_field_signing_kat(self) -> None:
        case = next(row for row in self.fixture["cases"] if row["case_id"] == "participant_binding_required")
        self.assertEqual(case["wire_schema_ref"], PARTICIPANT_BINDING_SCHEMA_REF)
        kat = case["kat"]
        wire = kat["wire_participant_binding"]
        self.assertEqual(sorted(wire.keys()), ["expires_at", "issuer_kid", "signature"])
        self.pb_validator.validate(wire)
        self.assertFalse(self.pb_validator.is_valid({**wire, "focus_handle": "fra-1"}))

        reconstructed = {
            **kat["reconstructed_context"],
            "expires_at": wire["expires_at"],
            "issuer_kid": wire["issuer_kid"],
        }
        self.assertEqual(len(reconstructed), 9)
        jcs_utf8 = canonical_jcs(reconstructed)
        self.assertEqual(jcs_utf8, kat["canonical_nine_field_jcs_utf8"])
        signing_input = kat["domain_label"].encode("ascii") + b"\n" + jcs_utf8.encode("utf-8")
        self.assertEqual(signing_input.hex(), kat["signing_input_hex"])

        public_key = Ed25519PublicKey.from_public_bytes(unb64u(kat["issuer_public_key_base64url"]))
        signature = unb64u(wire["signature"])
        public_key.verify(signature, signing_input)

        with self.assertRaises(InvalidSignature):
            public_key.verify(signature, b"ak.media.backend_token.v1\n" + jcs_utf8.encode("utf-8"))

        substitutions = {
            "scope_ref": {"kind": "realm", "realm_id": "ak:realm:AU9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09P"},
            "call_id": "ak:call:AU9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09P",
            "focus_handle": "us-east-2",
            "actor_id": {
                "kind": "account",
                "account_id": {
                    "principal_id": "ak:did_core:webvh:z6mkotheractor",
                    "station_id": "ak:did_core:webvh:z6mkfixturestationexample",
                },
            },
            "endpoint": {"kind": "device", "device_id": "ak:device:0198c2f4-0000-7000-8000-000000000099"},
            "participant_id": "ak:rtc_participant:0198c2f4-0000-7000-8000-000000000099",
            "expires_at": "2026-05-27T12:35:00.000Z",
            "media": {"audio_enabled": True, "video_enabled": False, "screen_share_enabled": False},
            "issuer_kid": "did:webvh:z6mkfixturemedia:media.example#key-2",
        }
        self.assertEqual(set(substitutions.keys()), set(reconstructed.keys()))
        for field, replacement in substitutions.items():
            with self.subTest(field=field):
                mutated = deepcopy(reconstructed)
                mutated[field] = replacement
                bad_input = b"ak.media.participant_binding.v1\n" + canonical_jcs(mutated).encode("utf-8")
                with self.assertRaises(InvalidSignature):
                    public_key.verify(signature, bad_input)

    def test_dual_branch_rtc_frame_key_kats_and_schema_semantic_negatives(self) -> None:
        case = next(row for row in self.fixture["cases"] if row["case_id"] == "e2ee_key_source")
        self.assertEqual(case["context_schema_ref"], CONTEXT_SCHEMA_REF)
        kat = case["exporter_kat"]
        secret = bytes.fromhex(kat["exporter_secret_hex"])
        self.assertEqual(len(secret), 32)
        vectors = {row["name"]: row for row in kat["vectors"]}
        self.assertEqual(
            set(vectors.keys()),
            {
                "direct_epoch_zero",
                "focus_epoch_zero",
                "direct_epoch_above_ieee754_safe_integer",
                "focus_epoch_above_ieee754_safe_integer",
                "direct_epoch_uint64_max",
                "focus_epoch_uint64_max",
                "focus_epoch_zero_distinct_endpoint",
            },
        )

        derived_keys = set()
        for name, row in vectors.items():
            with self.subTest(vector=name):
                ctx = row["context"]
                self.context_validator.validate(ctx)
                expected_len = 6 if row["branch"] == "direct" else 7
                self.assertEqual(len(ctx), expected_len)
                jcs_utf8 = canonical_jcs(ctx)
                self.assertEqual(jcs_utf8, row["context_jcs_utf8"])
                self.assertEqual(jcs_utf8.encode("utf-8").hex(), row["context_jcs_hex"])
                recomputed = mls_exporter_sha256(secret, "ak.rtc.frame_key.v1", jcs_utf8.encode("utf-8"), 32).hex()
                self.assertEqual(recomputed, row["expected_frame_key_hex"])
                derived_keys.add(recomputed)
        self.assertEqual(len(derived_keys), len(vectors))

        base_direct = deepcopy(vectors["direct_epoch_zero"]["context"])
        base_focus = deepcopy(vectors["focus_epoch_zero"]["context"])
        schema_negatives = {
            "epoch_json_integer_rejected": {**base_direct, "epoch_id": 7},
            "epoch_leading_zero_rejected": {**base_direct, "epoch_id": "00"},
            "epoch_prefixed_string_rejected": {**base_focus, "epoch_id": "ak:mls_epoch:7"},
            "epoch_above_uint64_max_rejected": {**base_direct, "epoch_id": "18446744073709551616"},
            "epoch_negative_rejected": {**base_direct, "epoch_id": "-1"},
            "shared_five_field_partial_context_rejected": {
                k: v for k, v in base_direct.items() if k != "actor_id"
            },
            "direct_with_focus_id_or_participant_id_rejected": {
                **base_direct,
                "focus_handle": "fra-1",
            },
            "focus_with_actor_id_rejected": {
                **base_focus,
                "actor_id": base_direct["actor_id"],
            },
            "focus_missing_participant_id_or_focus_id_rejected": {
                k: v for k, v in base_focus.items() if k != "participant_id"
            },
        }
        for name, bad_ctx in schema_negatives.items():
            with self.subTest(schema_negative=name):
                self.assertFalse(self.context_validator.is_valid(bad_ctx))

        roster_entry = {
            "participant_id": base_focus["participant_id"],
            "endpoint": base_focus["endpoint"],
        }
        locked_branches: dict[str, str] = {}
        ok_status, ok_key = evaluate_frame_key_source(
            validator=self.context_validator,
            context=base_direct,
            exporter_secret=secret,
            call_scope_ref=base_direct["scope_ref"],
            call_id=base_direct["call_id"],
            winning_call_epoch="0",
            committed_focus_id=None,
            locked_epoch_branches=locked_branches,
            roster_entry=None,
        )
        self.assertEqual((ok_status, ok_key), ("ok", vectors["direct_epoch_zero"]["expected_frame_key_hex"]))

        # Switching direct -> focus inside epoch "0" without advancing the Call MLS epoch fails closed.
        self.assertEqual(
            evaluate_frame_key_source(
                validator=self.context_validator,
                context=base_focus,
                exporter_secret=secret,
                call_scope_ref=base_focus["scope_ref"],
                call_id=base_focus["call_id"],
                winning_call_epoch="0",
                committed_focus_id="fra-1",
                locked_epoch_branches=locked_branches,
                roster_entry=roster_entry,
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )

        # Wrong endpoint relative to frozen call_roster entry fails closed.
        self.assertEqual(
            evaluate_frame_key_source(
                validator=self.context_validator,
                context=vectors["focus_epoch_zero_distinct_endpoint"]["context"],
                exporter_secret=secret,
                call_scope_ref=base_focus["scope_ref"],
                call_id=base_focus["call_id"],
                winning_call_epoch="0",
                committed_focus_id="fra-1",
                locked_epoch_branches={},
                roster_entry=roster_entry,
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )

        # Non-winning or foreign-scope epoch and backend cloud key escrow fail closed.
        self.assertEqual(
            evaluate_frame_key_source(
                validator=self.context_validator,
                context=base_focus,
                exporter_secret=secret,
                call_scope_ref=base_focus["scope_ref"],
                call_id=base_focus["call_id"],
                winning_call_epoch="1",
                committed_focus_id="fra-1",
                locked_epoch_branches={},
                roster_entry=roster_entry,
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        self.assertEqual(
            evaluate_frame_key_source(
                validator=self.context_validator,
                context=base_focus,
                exporter_secret=secret,
                call_scope_ref=base_focus["scope_ref"],
                call_id=base_focus["call_id"],
                winning_call_epoch="0",
                committed_focus_id="fra-1",
                locked_epoch_branches={},
                roster_entry=roster_entry,
                key_origin="backend_cloud_kms",
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )


# --- Suite section: test_recording_exporter_context_contract ---
import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry, canonical_json


def evaluate_recording_key_admission(
    *,
    validator: Draft202012Validator,
    context: object,
    exporter_label: str = "ak.rtc.recording_key.v1",
    key_origin: str = "mls_exporter",
    is_personal_sidecar: bool = False,
    assigned_media_service_id: str = "ak:did_core:webvh:z6mkmediasvc:media.example",
    assigned_focus_id: str = "focus-call-1",
    start_call_id: str = "ak:call:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
    start_event_id: str = "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO",
    start_winning_epoch: str = "4",
    authorized_participants: set[tuple[str, str]] | None = None,
) -> tuple[str, str | None]:
    if key_origin != "mls_exporter" or exporter_label != "ak.rtc.recording_key.v1" or context == {}:
        return ("reject", "e2ee_key_source_unauthorised")
    if not validator.is_valid(context):
        return ("reject", "schema_violation")
    assert isinstance(context, dict)
    if (
        context["call_id"] != start_call_id
        or context["recording_start_event_id"] != start_event_id
    ):
        return ("reject", "e2ee_key_source_unauthorised")
    if "media_service_id" in context:
        if is_personal_sidecar:
            return ("reject", "e2ee_key_source_unauthorised")
        if (
            context["media_service_id"] != assigned_media_service_id
            or context["focus_handle"] != assigned_focus_id
        ):
            return ("reject", "e2ee_key_source_unauthorised")
        return ("accept", canonical_json(context))
    participants = authorized_participants or set()
    actor_key = canonical_json(context["producer_actor_id"])
    endpoint_key = canonical_json(context["producer_endpoint"])
    if (
        context["epoch_id"] != start_winning_epoch
        or (actor_key, endpoint_key) not in participants
    ):
        return ("reject", "e2ee_key_source_unauthorised")
    return ("accept", canonical_json(context))


class RecordingExporterContextContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.profiles = json.loads(
            (ARTIFACTS / "profiles" / "conformance-profiles.json").read_text(encoding="utf-8")
        )
        cls.exporter_registry = json.loads(
            (ARTIFACTS / "registry" / "exporter-label-registry.json").read_text(encoding="utf-8")
        )
        cls.artifact_schema = json.loads(
            (ARTIFACTS / "schemas" / "call-recording-artifact.schema.json").read_text(encoding="utf-8")
        )
        cls.context_validator = Draft202012Validator(
            {
                "$ref": cls.artifact_schema["$id"]
                + "#/$defs/recording_encryption/properties/context"
            },
            registry=cls.registry,
        )

    def test_profile_exporter_registry_and_schema_align_on_two_branch_scope_ref_context(self) -> None:
        clause = self.profiles["profile_requirements"]["ak.profile.media_service_binding.v1"][
            "additional_requirements"
        ]["recording_key_source_must"]
        self.assertIn(
            "schemas/call-recording-artifact.schema.json#/$defs/recording_encryption/properties/context",
            clause,
        )
        self.assertIn("scope_ref", clause)
        self.assertIn("producer_actor_id", clause)
        self.assertIn("producer_endpoint", clause)
        self.assertIn("uint64_decimal", clause)
        self.assertIn("Sidecar", clause)
        self.assertNotIn("{realm_id,", clause)

        row = next(
            r for r in self.exporter_registry["labels"] if r["label"] == "ak.rtc.recording_key.v1"
        )
        self.assertEqual(row["output_bytes"], 32)
        self.assertEqual(
            row["context_schema_ref"],
            "call-recording-artifact.schema.json#/$defs/recording_encryption/properties/context",
        )

    def test_service_and_participant_branches_and_negative_rejections(self) -> None:
        scope_ref = {
            "kind": "realm",
            "realm_id": "ak:realm:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
        }
        call_id = "ak:call:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI"
        recording_id = "rec_019a0000-0000-7000-8000-000000000001"
        start_id = "ak:event:AaUJiCU-JUNsjdd0UdUOZsTKXp2FHI0hH6JBpxHn0QEO"

        service_ctx = {
            "scope_ref": scope_ref,
            "call_id": call_id,
            "focus_handle": "focus-call-1",
            "recording_id": recording_id,
            "media_service_id": "ak:did_core:webvh:z6mkmediasvc:media.example",
            "recording_start_event_id": start_id,
        }
        outcome, jcs_svc = evaluate_recording_key_admission(
            validator=self.context_validator, context=service_ctx
        )
        self.assertEqual(outcome, "accept")
        self.assertTrue(jcs_svc and '"scope_ref":' in jcs_svc)

        actor = {
            "kind": "account",
            "account_id": {
                "principal_id": "ak:did_core:webvh:z6mkholder:station.example",
                "station_id": "ak:did_core:webvh:z6mkstation:station.example",
            },
        }
        endpoint = {
            "kind": "device",
            "device_id": "ak:device:019a0000-0000-7000-8000-000000000002",
        }
        participant_ctx = {
            "scope_ref": scope_ref,
            "call_id": call_id,
            "epoch_id": "4",
            "recording_id": recording_id,
            "producer_actor_id": actor,
            "producer_endpoint": endpoint,
            "recording_start_event_id": start_id,
        }
        participants = {(canonical_json(actor), canonical_json(endpoint))}
        outcome_p, jcs_p = evaluate_recording_key_admission(
            validator=self.context_validator,
            context=participant_ctx,
            authorized_participants=participants,
        )
        self.assertEqual(outcome_p, "accept")
        self.assertNotEqual(jcs_svc, jcs_p)

        # Retired realm_id, mixed branches, missing field, or integer epoch_id -> schema_violation.
        legacy_realm_id = {**service_ctx, "realm_id": scope_ref["realm_id"]}
        del legacy_realm_id["scope_ref"]
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator, context=legacy_realm_id
            ),
            ("reject", "schema_violation"),
        )
        mixed_ctx = {**service_ctx, "epoch_id": "4"}
        self.assertEqual(
            evaluate_recording_key_admission(validator=self.context_validator, context=mixed_ctx),
            ("reject", "schema_violation"),
        )
        missing_field = {k: v for k, v in service_ctx.items() if k != "focus_handle"}
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator, context=missing_field
            ),
            ("reject", "schema_violation"),
        )
        int_epoch = {**participant_ctx, "epoch_id": 4}
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator,
                context=int_epoch,
                authorized_participants=participants,
            ),
            ("reject", "schema_violation"),
        )

        # Wrong endpoint, latest-epoch drift instead of Start epoch, cross-Call, wrong Start,
        # wrong label, KMS key, empty context, and Sidecar service capture -> e2ee_key_source_unauthorised.
        wrong_endpoint = {
            **participant_ctx,
            "producer_endpoint": {
                "kind": "device",
                "device_id": "ak:device:019a0000-0000-7000-8000-000000000099",
            },
        }
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator,
                context=wrong_endpoint,
                authorized_participants=participants,
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        latest_epoch_drift = {**participant_ctx, "epoch_id": "5"}
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator,
                context=latest_epoch_drift,
                authorized_participants=participants,
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        wrong_call = {
            **service_ctx,
            "call_id": "ak:call:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        }
        self.assertEqual(
            evaluate_recording_key_admission(validator=self.context_validator, context=wrong_call),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        wrong_start = {
            **service_ctx,
            "recording_start_event_id": "ak:event:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
        }
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator, context=wrong_start
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        for bad_label in ("ak.rtc.frame_key.v1", "ak.rtc.transcript_key.v1"):
            self.assertEqual(
                evaluate_recording_key_admission(
                    validator=self.context_validator,
                    context=service_ctx,
                    exporter_label=bad_label,
                ),
                ("reject", "e2ee_key_source_unauthorised"),
            )
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator, context=service_ctx, key_origin="backend_kms"
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        self.assertEqual(
            evaluate_recording_key_admission(validator=self.context_validator, context={}),
            ("reject", "e2ee_key_source_unauthorised"),
        )
        self.assertEqual(
            evaluate_recording_key_admission(
                validator=self.context_validator,
                context=service_ctx,
                is_personal_sidecar=True,
            ),
            ("reject", "e2ee_key_source_unauthorised"),
        )


# --- Suite section: test_segment_signatures ---
"""Exercise projected stream anchors and audit classifications on generated signed chains."""

from hashlib import sha256
import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.lib.content_history import unb64
from tools.generators.regenerate_detached_object_signature_kat import content_addressed_id, jcs, make_signature

ROOT = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
CONTEXT = "ak.stream_commit_signature.v1"


def read(name):
    return json.loads((ROOT / name).read_text(encoding="utf8"))


def chain(template, branch, length, seed):
    rows = []
    for i in range(length):
        core = dict(template, stream_position=i, previous_commit_id=rows[-1]["commit_id"] if i else None)
        if i:
            core["event_id"] = content_addressed_id("event", {"branch": branch, "index": i})
        rows.append(dict(core, commit_id=content_addressed_id("stream_commit", core)))
    rows[-1]["signature"] = make_signature(CONTEXT, rows[-1], "did:webvh:z6mkfixturestationa:station-a.example#assertion-fixture", seed)[0]
    return rows


def audit(left, right, key, *, history=True, authorized=True):
    # Both branches share the same verified stream and original tenure in this fixture.
    for rows in (left, right):
        prev = None
        for position, row in enumerate(rows):
            core = {k: v for k, v in row.items() if k not in ("commit_id", "signature")}
            if position != row["stream_position"] or row["previous_commit_id"] != prev:
                return "insufficient_evidence"
            prev = content_addressed_id("stream_commit", core)
            if prev != row["commit_id"]:
                return "reject"
        if "signature" not in row:
            return "provisional_conflict"
        if not history:
            return "insufficient_evidence"
        if not authorized:
            return "unauthorized_signer_unproven_origin"
        sig = row["signature"]
        envelope = dict(context=CONTEXT, signature_algorithm="Ed25519", created_at=sig["created_at"],
                        verification_method=sig["verification_method"],
                        signed_digest="sha256:" + sha256(jcs(core)).hexdigest())
        try:
            key.verify(unb64(sig["signature"]), CONTEXT.encode() + b"\n" + jcs(envelope))
        except InvalidSignature:
            return "reject"
    for first, second in zip(left, right):
        if first["commit_id"] != second["commit_id"]:
            return "provable_equivocation"
    return "no_conflict"


class SegmentSignatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = read("fixtures/authority-commit-fixture.json")["segment_signatures"]
        cls.kat = read("fixtures/detached-object-signature-kat-fixture.json")["cases"][0]

    def test_segment_coverage(self):
        for case in self.cases["deliveries"]:
            last = {}
            for index, (stream, generation, position) in enumerate(case["segments"]):
                last[stream, generation] = index
            expected = [case["segments"][i] for i in sorted(last.values())]
            self.assertEqual(expected, case["expected_tails"])
            for invalid in self.cases["invalid_tails"].values():
                self.assertNotEqual(invalid, expected)

    def test_anchor_wire(self):
        schema = read("schemas/committed-event-subscribe-frame.schema.json")
        sources = (json.loads(p.read_text(encoding="utf8")) for p in (ROOT / "schemas").glob("*.schema.json"))
        registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in sources)
        validate = Draft202012Validator(schema, registry=registry).is_valid
        tail = {k: self.kat["host_object"][k] for k in schema["$defs"]["anchored_stream_commit"]["required"]}
        for kind in ("checkpoint", "catchup_complete"):
            frame = dict(kind=kind, cursor="ak:cursor:" + "A" * 64, anchored_stream_commits=[tail])
            self.assertTrue(validate(frame))
            for malformed in ([], [tail, tail], [dict(tail, extra=True)], [dict(tail, signature=None)]):
                self.assertFalse(validate(dict(frame, anchored_stream_commits=malformed)))
            self.assertFalse(validate(dict(frame, stream_heads=[])))
            self.assertFalse(validate({"kind": "heartbeat", "anchored_stream_commits": [tail]}))

    def test_independent_audit(self):
        seed = bytes(range(32))
        key = Ed25519PrivateKey.from_private_bytes(seed).public_key()
        for case in self.cases["audit_cases"]:
            name = case["scenario"]
            left = chain(self.kat["unsigned_projection"], "a", 3, seed)
            right = chain(self.kat["unsigned_projection"], "a" if name == "different_heights_same_chain" else "b", 4, seed)
            if name == "missing_predecessor":
                del right[2]
            if name == "invalid_signature":
                right[-1]["signature"]["signature"] = left[-1]["signature"]["signature"]
            if name == "disconnect_before_anchor":
                del left[-1]["signature"]
            self.assertEqual(audit(left, right, key, history=name != "missing_history",
                                   authorized=name != "unauthorized_key"), case["expected"], name)


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
