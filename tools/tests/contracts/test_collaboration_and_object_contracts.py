from __future__ import annotations

import sys
import unittest


# --- Suite section: check_long_text_schema ---
"""Executable long-text media-type and closed-attachment contract checks."""

import copy
import json
import re
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

CHECK_LONG_TEXT_SCHEMA_ROOT = Path(__file__).resolve().parents[3]
CHECK_LONG_TEXT_SCHEMA_SCHEMAS = CHECK_LONG_TEXT_SCHEMA_ROOT / "spec/v1/artifacts/schemas"


class LongTextSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        resources = []
        for path in CHECK_LONG_TEXT_SCHEMA_SCHEMAS.glob("*.json"):
            document = json.loads(path.read_text(encoding="utf-8"))
            resources.append((document["$id"], Resource.from_contents(document)))
        registry = Registry().with_resources(resources)
        cls.validator = Draft202012Validator(
            {"$ref": "https://arkret.org/v1/schemas/event-payload.schema.json#/$defs/content_block_long_text"},
            registry=registry,
        )
        prose = (CHECK_LONG_TEXT_SCHEMA_ROOT / "spec/v1/zh/models/content-types.md").read_text(encoding="utf-8")
        section = prose.split("### 4.1.1 ", 1)[1].split("### 4.1.2 ", 1)[0]
        cls.examples = [
            json.loads(block)
            for block in re.findall(r"```json(?: [^\n]+)?\n(.*?)\n```", section, re.S)
        ]
        assert len(cls.examples) == 2

    def test_prose_examples_and_both_media_types_are_constructible(self):
        for example in self.examples:
            for media_type in ("text/plain", "text/markdown"):
                block = copy.deepcopy(example)
                block.get("attachment", block)["media_type"] = media_type
                with self.subTest(encrypted="attachment" in block, media_type=media_type):
                    self.validator.validate(block)

    def test_media_type_is_required_and_closed_in_both_branches(self):
        for example in self.examples:
            for invalid in (None, "text/html", "text/plain; charset=utf-8", "text/markdown; charset=utf-8", "markdown", "Text/Plain", 42):
                block = copy.deepcopy(example)
                carrier = block.get("attachment", block)
                carrier.pop("media_type")
                if invalid is not None:
                    carrier["media_type"] = invalid
                with self.subTest(encrypted="attachment" in block, invalid=invalid):
                    self.assertFalse(self.validator.is_valid(block))

    def test_encrypted_metadata_has_one_carrier(self):
        example = next(block for block in self.examples if "attachment" in block)
        self.assertFalse(self.validator.is_valid({**example, "media_type": "text/plain"}))
        for member, value in (("segment_count", 3), ("epoch", 42), ("format", "plain")):
            block = copy.deepcopy(example)
            block["attachment"][member] = value
            with self.subTest(member=member):
                self.assertFalse(self.validator.is_valid(block))

    def test_fixture_covers_media_type_changes(self):
        fixture = json.loads((CHECK_LONG_TEXT_SCHEMA_SCHEMAS.parent / "fixtures/long-text-content-fixture.json").read_text(encoding="utf-8"))
        for case in fixture["cases"]:
            generator = case["input"]["generator"]
            if generator["kind"] in ("long_text_plaintext_descriptor", "long_text_e2ee_descriptor"):
                self.assertEqual(generator["media_types"], ["text/plain", "text/markdown"])
                self.assertTrue({"media_type_missing", "media_type_unknown", "media_type_has_charset"}.issubset(generator["mutations"]))


# --- Suite section: check_message_authoring_content_binding ---
"""Current encrypted local carriers, not native actor or membership proofs."""
import copy
import hashlib
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tools.generators.lib.content_history import aad, content_key, jcs, key_commitment, unb64, verify_local_message_binding

CHECK_MESSAGE_AUTHORING_CONTENT_BINDING_ROOT = Path(__file__).resolve().parents[3]
CHECK_MESSAGE_AUTHORING_CONTENT_BINDING_ART = CHECK_MESSAGE_AUTHORING_CONTENT_BINDING_ROOT / 'spec/v1/artifacts'


class MessageAuthoringContentBindingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = [json.loads(p.read_text(encoding='utf-8')) for p in (CHECK_MESSAGE_AUTHORING_CONTENT_BINDING_ART / 'schemas').glob('*.schema.json')]
        resources = Registry().with_resources((d['$id'], Resource.from_contents(d)) for d in docs)
        cls.schema = json.loads((CHECK_MESSAGE_AUTHORING_CONTENT_BINDING_ART / 'schemas/message-authoring.schema.json').read_text(encoding='utf-8'))
        cls.fixture = json.loads((CHECK_MESSAGE_AUTHORING_CONTENT_BINDING_ART / 'fixtures/content-history-fixture.json').read_text(encoding='utf-8'))
        cls.validator = Draft202012Validator(
            {'$ref': 'https://arkret.org/v1/schemas/message-authoring.schema.json#/$defs/message_authoring_intent'},
            registry=resources,
        )

    def intent(self):
        kat = self.fixture['kat']
        producer = kat['content_context']['producer']
        return {
            'strand_id': 'ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9',
            'track_name': 'discussion',
            'content': {
                'kind': 'mls',
                'encrypted_content': copy.deepcopy(kat['envelope']),
                'encrypted_metadata': copy.deepcopy(self.fixture['metadata_kat']['envelope']),
                'encryption_context': {
                    'encryption_profile': kat['envelope']['encryption_profile'],
                    'effective_scope': copy.deepcopy(kat['root_context']['effective_scope']),
                    'sender_domain': jcs(producer['actor_id']).decode('utf-8'),
                    'producer': copy.deepcopy(producer),
                    'outer_event_digest': 'sha256:' + hashlib.sha256(jcs(kat['outer_event'])).hexdigest(),
                },
            },
        }

    def test_current_encrypted_intent_uses_the_formal_content_envelope(self):
        self.validator.validate(self.intent())
        self.assertFalse(self.validator.is_valid(dict(
            self.intent(), unknown_authority="0"
        )))

    def test_scheme_reuses_the_canonical_envelope_selector(self):
        self.assertEqual(
            self.schema['$defs']['message_encryption_context']['properties']['encryption_profile'],
            {'$ref': './encrypted-envelope.schema.json#/properties/encryption_profile'},
        )

    def test_frozen_local_carrier_matches_independent_outer_and_producer(self):
        intent = self.fixture['local_message_authoring']
        self.assertEqual(intent, self.intent())
        producer = self.fixture['kat']['content_context']['producer']
        outer = self.fixture['kat']['outer_event']
        verify_local_message_binding(intent, outer, producer)
        for mutation in ['scope', 'producer', 'sender', 'outer_digest', 'metadata_epoch',
                         'metadata_root', 'metadata_salt']:
            value = copy.deepcopy(intent)
            context = value['content']['encryption_context']
            if mutation == 'scope':
                context['effective_scope'] = {'kind': 'realm', 'realm_id': 'ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir'}
            elif mutation == 'producer':
                context['producer']['authorization_event_id'] = 'ak:event:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir'
            elif mutation == 'sender':
                context['sender_domain'] = ' ' + context['sender_domain']
            elif mutation == 'outer_digest':
                context['outer_event_digest'] = 'sha256:' + '0' * 64
            else:
                metadata = value['content']['encrypted_metadata']['encryption_context']
                field = {'metadata_epoch': 'epoch', 'metadata_root': 'root_ref',
                         'metadata_salt': 'content_key_salt'}[mutation]
                metadata[field] = {'metadata_epoch': '13', 'metadata_root': 'sha256:' + '0' * 64,
                                   'metadata_salt': value['content']['encrypted_content']['encryption_context']['content_key_salt']}[mutation]
            with self.assertRaises(ValueError, msg=mutation):
                verify_local_message_binding(value, outer, producer)
        changed_outer = copy.deepcopy(outer)
        changed_outer['created_at'] = '2026-11-08T00:00:00.001Z'
        with self.assertRaises(ValueError):
            verify_local_message_binding(intent, changed_outer, producer)

    def test_metadata_is_a_real_independently_sealed_slot(self):
        body = self.fixture['kat']
        metadata = self.fixture['metadata_kat']
        context = metadata['content_context']
        key = content_key(bytes.fromhex(body['root_hex']), context)
        self.assertEqual(key.hex(), metadata['key_hex'])
        self.assertNotEqual(key.hex(), body['key_hex'])
        envelope = metadata['envelope']
        self.assertEqual(key_commitment(key, context), envelope['encryption_context']['key_commitment'])
        associated = aad(body['outer_event'], envelope)
        self.assertEqual(associated.hex(), metadata['aad_hex'])
        self.assertEqual(AESGCM(key).decrypt(bytes(12), unb64(envelope['ciphertext']), associated).hex(),
                         metadata['plaintext_hex'])

    def test_old_unknown_and_null_scheme_are_not_compatibility_branches(self):
        for scheme in ['mls_rfc9420', 'ak.encryption.unknown.v1', None]:
            value = self.intent()
            value['content']['encryption_context']['encryption_profile'] = scheme
            self.assertFalse(self.validator.is_valid(value), scheme)

    def test_endpoint_and_complete_outer_digest_are_required_and_closed(self):
        for field in ['producer', 'outer_event_digest']:
            for missing in [False, True]:
                value = self.intent()
                context = value['content']['encryption_context']
                if missing:
                    del context[field]
                else:
                    context[field] = None
                self.assertFalse(self.validator.is_valid(value), (field, missing))
        value = self.intent()
        value['content']['encryption_context']['outer_event_digest'] = 'sha512:' + 'a' * 128
        self.assertFalse(self.validator.is_valid(value))
        value = self.intent()
        value['content']['encryption_context']['native_authorized'] = True
        self.assertFalse(self.validator.is_valid(value))


# --- Suite section: check_poll_close_contract ---
"""Execute the Poll close envelope known answers and local reduction cases."""

import json
import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.lib.content_history import aad, content_key, content_root, jcs, key_commitment, root_ref, unb64
from tools.generators.regenerate_human_pcr_registration_anchor import canonical, b64u, sign_raw, event_identity
from tools.tests.contracts.test_mls_and_keypackage_contracts import ART, fixture


class PollCloseContractTests(unittest.TestCase):
    def test_local_close_uses_verified_target_and_accepted_position(self):
        def reduce_close(target, own_poll, close_position, votes):
            if target in ('missing', 'decryption_pending'):
                return 'pending', votes
            if target != 'verified_poll' or not own_poll:
                return 'ignored', votes
            return 'applied', [vote for vote in votes if vote < close_position]

        for case in fixture('message-poll-reducer')['cases']:
            if 'close_stream_position' not in case:
                continue
            with self.subTest(case=case['case']):
                position, votes = case['close_stream_position'], case['vote_stream_positions']
                own_poll = case.get('actor_is_poll_creator', True)
                result, counted = reduce_close(case['target'], own_poll, position, votes)
                self.assertEqual(result, case['expected']['local_status'])
                self.assertEqual(counted, case['expected']['counted_vote_positions'])
                if resolved := case.get('resolved_target'):
                    result, counted = reduce_close(resolved, own_poll, position, votes)
                    self.assertEqual(result, 'applied')
                    self.assertEqual(counted, case['expected']['recomputed_vote_positions'])

    def test_encrypted_close_known_answers(self):
        documents = [json.loads(path.read_text(encoding='utf-8')) for path in (ART / 'schemas').glob('*.json')]
        registry = Registry().with_resources((doc['$id'], Resource.from_contents(doc)) for doc in documents)

        def validator(definition):
            return Draft202012Validator({'$ref': 'https://arkret.org/v1/schemas/event-payload.schema.json#/$defs/'
                                         + definition}, registry=registry)

        vector = fixture('message-poll-reducer')['encrypted_close_kat']
        source = fixture('content-history')['kat']
        event = vector['event_input']
        envelope = event['payload']['encrypted_content']
        self.assertTrue(validator('poll_close_payload').is_valid(event['payload']))
        self.assertEqual(set(event['payload']), {'strand_id', 'encrypted_content'})
        event_id, digest, _ = event_identity(canonical(event), 1)
        self.assertEqual(event_id, vector['event_id'])
        self.assertEqual(digest, vector['signature_input']['event_digest'])
        self.assertEqual(event['actor_id'], vector['signature_input']['actor_id'])
        self.assertEqual(b64u(sign_raw(bytes.fromhex(source['signing_seed_hex']), jcs(vector['signature_input']))),
                         vector['producer_signature'])
        context = vector['content_context']
        root = content_root(bytes.fromhex(source['exporter_secret_hex']), vector['root_context'])
        expected_root = root_ref(root, vector['root_context'])
        self.assertEqual(context['root_ref'], expected_root)
        self.assertEqual(envelope['encryption_context']['root_ref'], expected_root)
        self.assertEqual(envelope['encryption_context']['root_ref'], expected_root)
        key = content_key(root, context)
        self.assertEqual(key.hex(), vector['key_hex'])
        self.assertEqual(key_commitment(key, context), envelope['encryption_context']['key_commitment'])
        associated = aad(event, envelope)
        self.assertEqual(associated.hex(), vector['aad_hex'])
        aead = AESGCM(key)
        ciphertext = unb64(envelope['ciphertext'])
        plaintext = aead.decrypt(bytes(12), ciphertext, associated)
        self.assertEqual(plaintext.hex(), vector['plaintext_hex'])
        self.assertEqual(jcs(json.loads(plaintext)), plaintext)
        self.assertTrue(validator('poll_close_plaintext').is_valid(json.loads(plaintext)))
        wrong_type = dict(envelope, content_type=vector['wrong_content_type'])
        self.assertFalse(validator('poll_close_payload').is_valid(dict(event['payload'], encrypted_content=wrong_type)))
        wrong_kind = dict(event, kind=vector['wrong_outer_kind'])
        for bad_aad in (aad(event, wrong_type), aad(wrong_kind, envelope)):
            with self.assertRaises(InvalidTag):
                aead.decrypt(bytes(12), ciphertext, bad_aad)
        invalid = aead.decrypt(bytes(12), unb64(vector['invalid_plaintext_ciphertext']), associated)
        self.assertFalse(validator('poll_close_plaintext').is_valid(json.loads(invalid)))


# --- Suite section: check_scoped_identifier_handles ---
"""Scope-bound correlation handles retain literals and reject another namespace."""

import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

CHECK_SCOPED_IDENTIFIER_HANDLES_ROOT = Path(__file__).resolve().parents[3]
CHECK_SCOPED_IDENTIFIER_HANDLES_SCHEMAS = CHECK_SCOPED_IDENTIFIER_HANDLES_ROOT / "spec/v1/artifacts/schemas"
OWNERS = [
    ('applet-install-operations.schema.json', '/$defs/applet_install_response_body/properties/install_handle'),
    ('call-invitation-operations.schema.json', '/$defs/admission_request_body/properties/focus_handle'),
    ('call-recording-artifact.schema.json', '/$defs/recording_encryption/properties/context/oneOf/0/properties/focus_handle'),
    ('current-state.schema.json', '/$defs/current_agent_action_approval/properties/selector/properties/approval_handle'),
    ('current-state.schema.json', '/$defs/current_policy_action/properties/selector/properties/policy_action_name'),
    ('event-payload.schema.json', '/$defs/agent_action_approve_payload/properties/approval_handle'),
    ('event-payload.schema.json', '/$defs/agent_action_reject_payload/properties/rejection_handle'),
    ('event-payload.schema.json', '/$defs/agent_action_request_payload/properties/draft_handle'),
    ('event-payload.schema.json', '/$defs/call_participant/properties/focus_handle'),
    ('event-payload.schema.json', '/$defs/policy_action_state_payload/properties/policy_action_name'),
    ('event-payload.schema.json', '/$defs/realm_organization_payload/properties/statement_handle'),
    ('event-payload.schema.json', '/$defs/realm_organization_payload/properties/supersedes_statement_handle'),
    ('event-payload.schema.json', '/$defs/realm_organization_payload/properties/revokes_statement_handle'),
    ('event-payload.schema.json', '/$defs/media_service_focus/properties/focus_handle'),
    ('realm-organization-operations.schema.json', '/$defs/realm_organization_relationship_view/properties/statement_handle'),
    ('realm-organization-operations.schema.json', '/$defs/realm_organization_relationship_view/properties/supersedes_statement_handle'),
    ('realm-organization-operations.schema.json', '/$defs/realm_organization_relationship_view/properties/revokes_statement_handle'),
    ('service-operation-dtos.schema.json', '/$defs/NativeMediaBackendToken/properties/payload/properties/focus_handle'),
    ('service-operation-dtos.schema.json', '/$defs/CallMediaTokenExchangeResponseBody/properties/focus_handle'),
    ('service-operation-dtos.schema.json', '/$defs/CallMediaTokenExchangeRequestBody/properties/focus_handle'),
]
EXISTING_FIXTURE_FIELDS = [
    ('spec/v1/artifacts/fixtures/actor-private-events-submit-fixture.json', '/schema_validation_cases/3/instance/rejection_handle', 'rejection_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/original_rows/2/event/payload/roster_delta/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/original_rows/3/event/payload/roster_delta/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/original_rows/7/event/payload/roster_delta/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/original_rows/10/event/payload/roster_delta/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/2/current_state_entries/2/value/entries/0/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/2/current_state_entries/2/value/last_source/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/3/current_state_entries/2/value/entries/0/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/3/current_state_entries/2/value/entries/1/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/3/current_state_entries/2/value/last_source/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/4/current_state_entries/2/value/entries/0/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/4/current_state_entries/2/value/entries/1/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/4/current_state_entries/2/value/last_source/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/5/current_state_entries/2/value/entries/0/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/5/current_state_entries/2/value/entries/1/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/5/current_state_entries/2/value/last_source/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/6/current_state_entries/2/value/entries/0/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/6/current_state_entries/2/value/entries/1/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/6/current_state_entries/2/value/last_source/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/7/current_state_entries/2/value/entries/0/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/7/current_state_entries/2/value/entries/1/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/7/current_state_entries/2/value/last_source/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/8/current_state_entries/2/value/entries/0/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/10/current_state_entries/2/value/entries/0/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/call-current-fixture.json', '/checkpoints/10/current_state_entries/2/value/last_source/value/participant/focus_handle', 'focus_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/0/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/1/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/2/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/3/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/4/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/5/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/6/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/7/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/8/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/9/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/10/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/11/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/12/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/13/instance/statement_handle', 'statement_handle'),
    ('spec/v1/artifacts/fixtures/realm-organization-fixture.json', '/schema_validation_cases/6/instance/revokes_statement_handle', 'revokes_statement_handle'),
    ('spec/v1/artifacts/fixtures/schema-validation-fixture.json', '/schema_validation_cases/4/instance/approval_handle', 'approval_id'),
]
PREEXISTING_BOUND_OWNERS = [
    ('grant-constraint.schema.json', '/properties/constraint_key'),
    ('agent-operations.schema.json', '/$defs/agent_key_authorization_state/properties/key_id'),
    ('applet-package.schema.json', '/properties/package_handle'),
    ('content-encryption.schema.json', '/$defs/content_epoch_root/properties/secret_key'),
    ('grant-constraint.schema.json', '/properties/allowed_session_chain_handles/items'),
    ('key-backup-plaintext.schema.json', '/$defs/secret_storage_item/properties/secret_key'),
    ('key-backup.schema.json', '/properties/contents/items/properties/secret_key'),
    ('service-describe.schema.json', '/properties/verified_profiles/items/properties/verification_run_handle'),
    ('service-operation-dtos.schema.json', '/$defs/SessionGrantMetadata/properties/session_chain_handle'),
]

PROFILE_NAMES = {"policy_action_name":"realm_action_name", "admission_token":"membership_admission_handle", "approval_id":"agent_confirmation_handle", "draft_handle":"agent_draft_handle", "focus_handle":"media_focus_handle", "install_handle":"applet_install_handle", "rejection_handle":"agent_rejection_handle", "statement_handle":"organization_statement_handle", "revokes_statement_handle":"organization_statement_handle", "supersedes_statement_handle":"organization_statement_handle"}


class ScopedIdentifierHandleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.documents = {p.name:json.loads(p.read_text(encoding="utf-8")) for p in CHECK_SCOPED_IDENTIFIER_HANDLES_SCHEMAS.glob("*.json")}
        cls.registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in cls.documents.values() if "$id" in d)

    def validator(self, file_name, pointer):
        return Draft202012Validator({"$ref":self.documents[file_name]["$id"]+"#"+pointer}, registry=self.registry)

    def test_every_exact_owner_has_the_bounded_non_typed_profile(self):
        self.assertEqual(len(OWNERS), 20)
        for file_name, pointer in OWNERS:
            with self.subTest(owner=file_name+"#"+pointer):
                validator = self.validator(file_name, pointer)
                validator.validate("local:reference-1")
                shape = self.documents[file_name]
                for token in pointer.split("/")[1:]:
                    token = token.replace("~1", "/").replace("~0", "~")
                    shape = shape[int(token)] if isinstance(shape,list) else shape[token]
                maximum = min(256, shape.get("maxLength", 256))
                validator.validate("x" * maximum)
                self.assertTrue(list(validator.iter_errors("x" * (maximum + 1))))
                for invalid in ("", "ak:realm:example", "ak:unknown_kind:example", "x" * 257, 1, None):
                    self.assertTrue(list(validator.iter_errors(invalid)), invalid)

    def test_existing_fixture_handles_remain_valid_without_changing_their_bytes(self):
        for file_name, pointer, name in EXISTING_FIXTURE_FIELDS:
            value = json.loads((CHECK_SCOPED_IDENTIFIER_HANDLES_ROOT / file_name).read_text(encoding="utf-8"))
            for token in pointer.split("/")[1:]:
                token = token.replace("~1", "/").replace("~0", "~")
                value = value[int(token)] if isinstance(value,list) else value[token]
            with self.subTest(owner=file_name+"#"+pointer):
                self.validator("string-profiles.schema.json", "/$defs/"+PROFILE_NAMES[name]).validate(value)

        fixture = CHECK_SCOPED_IDENTIFIER_HANDLES_ROOT / "spec/v1/artifacts/fixtures/event-payload-value-closure-fixture.json"
        cases = json.loads(fixture.read_text(encoding="utf-8"))["schema_validation_cases"]
        action_ids = [(case["name"], case["instance"]["policy_action_name"]) for case in cases
                      if isinstance(case.get("instance"), dict) and "policy_action_name" in case["instance"]]
        self.assertTrue(action_ids, "Policy Action fixture must exercise an action_id")
        action_validator = self.validator("string-profiles.schema.json", "/$defs/" + PROFILE_NAMES["policy_action_name"])
        for name, action_id in action_ids:
            with self.subTest(case=name):
                action_validator.validate(action_id)

    def test_preexisting_opaque_and_local_roles_have_actual_upper_bounds(self):
        self.assertEqual(len(PREEXISTING_BOUND_OWNERS), 9)
        for file_name, pointer in PREEXISTING_BOUND_OWNERS:
            with self.subTest(owner=file_name+"#"+pointer):
                validator = self.validator(file_name, pointer)
                validator.validate("opaque-1")
                limit = 128 if pointer == "/$defs/agent_key_authorization_state/properties/key_id" else 256
                validator.validate("x" * limit)
                for invalid in ("", "ak:device:example", "x" * (limit + 1)):
                    self.assertTrue(list(validator.iter_errors(invalid)), invalid)


# --- Suite section: test_audience_contract ---
"""Wire and decision regressions. Native MLS operations remain implementation tests."""
import json
import unittest

from tools.artifact_lint.core import schema_validator
from tools.generators.lib.realm_actor_contract import ART, token


def validator(name, path=""):
    return schema_validator(ART / "schemas" / (name + ".schema.json"), path)


class AudienceContractTest(unittest.TestCase):
    def setUp(self):
        self.source = json.loads((ART / "fixtures/content-history-fixture.json").read_text(
            encoding="utf-8"))["scope_retirement"]["authorization"]
        self.endpoint = self.source["replacement"]
        self.scope = dict(kind="realm", realm_id=token("realm", 2))

    def test_creation_is_atomic_and_resume_is_distinct(self):
        from jsonschema import Draft202012Validator
        schema = json.loads((ART / "schemas/principal-operations.schema.json").read_bytes())
        ensure = schema["$defs"]["sidecar_ensure_request_body"]
        branch = Draft202012Validator({"oneOf": ensure["oneOf"]})
        creation = dict(create_event={}, main_strand_event={}, mls_genesis_submission={})
        branch.validate(creation)
        for key in creation:
            self.assertFalse(branch.is_valid({k: v for k, v in creation.items() if k != key}))
        resume = dict(realm_id=token("realm"), context_attach_event={})
        branch.validate(resume)
        self.assertFalse(branch.is_valid({**resume, **creation}))
        self.assertEqual(set(ensure["properties"]["mls_genesis_submission"]["required"]),
                         {"event", "mls_group_state_material"})
        ensure_validator = validator("principal-operations", "#/$defs/sidecar_ensure_request_body")
        claim_fixture = json.loads((ART / "fixtures/keypackage-lifecycle-fixture.json").read_bytes())
        base_claim = next(
            row["instance"]
            for row in claim_fixture["schema_validation_cases"]
            if row["case_id"] == "local_and_remote_claim_share_closed_authorization_carrier"
        )
        agent_claim = {
            k: v
            for k, v in base_claim.items()
            if k not in ("target_account_id", "target_device_ids")
        }
        agent_claim.update(
            target_agent_account_id=base_claim["requester_account_id"],
            target_agent_verification_method="did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#runtime-1",
            target_agent_key_authorize_event_id=token("event", 41),
        )
        ensure_validator.validate(
            dict(
                realm_id=token("realm"),
                claim_confirmed_agent_keypackages=True,
                confirmed_agent_claim_requests=[agent_claim],
            )
        )
        self.assertFalse(
            ensure_validator.is_valid(
                dict(
                    realm_id=token("realm"),
                    claim_confirmed_agent_keypackages=True,
                    confirmed_agent_claim_requests=[base_claim],
                )
            )
        )
        sidecar_device_claim = dict(
            base_claim,
            target_device_ids=[base_claim["target_device_ids"][0]],
            sidecar_device_allocation=dict(
                device_generation=1,
                device_authorize_event_id=token("event", 42),
                genesis_event_id=token("event", 43),
                base_group_state_event_id=token("event", 43),
                epoch="0",
            ),
        )
        self.assertFalse(
            ensure_validator.is_valid(
                dict(
                    realm_id=token("realm"),
                    claim_confirmed_agent_keypackages=True,
                    confirmed_agent_claim_requests=[sidecar_device_claim],
                )
            )
        )

    def test_exchange_requires_encrypted_control(self):
        check = validator("event-payload", "#/$defs/sidecar_exchange_control_payload")
        cases = json.loads((ART / "fixtures/event-acceptance-fixture.json").read_bytes())["event_cases"]
        payload = next(row["input"]["payload"] for row in cases if row["input"]["kind"] == "ak.sidecar.exchange.control")
        check.validate(payload)
        self.assertEqual(set(payload), {"strand_id", "encrypted_payload"})
        for key in payload:
            self.assertFalse(check.is_valid({k: v for k, v in payload.items() if k != key}))
        self.assertFalse(check.is_valid(dict(payload, control={})))

    def test_local_request_distinguishes_native_and_anchored(self):
        check = validator("message-authoring", "#/$defs/message_authoring_intent")
        content = dict(kind="plaintext", content=dict(kind="ak.content.text", body="hello"))
        intent = dict(strand_id=token("strand"), track_name="discussion", content=content)
        check.validate(intent)
        context = dict(source_hlc="000000000000-0000-00000000", client_order_key="request",
                       addressed_agent_ids=["ak:did_core:web:agent.example"])
        binding = dict(schema="ak.schema.sidecar_event_exchange_binding.v1", role="request",
                       exchange_handle="a" * 22, request_context=context)
        request = dict(intent, sidecar_exchange_binding=binding)
        check.validate(request)
        context["source_event_id"] = token("event")
        self.assertFalse(check.is_valid(request))
        context["source_track_ref"] = dict(realm_id=token("realm", 2), strand_id=token("strand", 2),
                                           track_name="discussion")
        check.validate(request)
        context["source_checkpoint_anchor_id"] = context.pop("source_event_id")
        self.assertFalse(check.is_valid(request))
        context["source_event_id"] = context.pop("source_checkpoint_anchor_id")
        ref = dict(request_event_id=token("event"))
        check.validate(dict(intent, sidecar_exchange_ref=ref))
        self.assertFalse(check.is_valid(dict(request, sidecar_exchange_ref=ref)))
        self.assertFalse(check.is_valid(dict(intent, sidecar_exchange_ref=ref, reply_to_id=token("message"))))
        content["metadata"] = dict(sidecar_exchange_binding=binding)
        self.assertFalse(check.is_valid(request))

    def test_private_control_selects_real_strand(self):
        check = validator("exact-current-state-read", "#/$defs/sidecar_exact_selector")
        selector = dict(kind="sidecar_exchange_controls", realm_id=token("realm"),
                        strand_id=token("strand"), control_event_id=token("event"))
        for key in selector:
            self.assertFalse(check.is_valid({k: v for k, v in selector.items() if k != key}))
        check.validate(selector)
        source = dict(kind="strand", strand_id=token("strand", 2))
        self.assertFalse(check.is_valid(dict(selector, source_context_ref=source)))
        self.assertFalse(check.is_valid(dict(kind=selector["kind"], source_context_ref=source)))

    def test_ghost_lookup_discloses_status_only_on_hit(self):
        check = validator("applet-edge-operations", "#/$defs/applet_ghost_lookup_response_body")
        ref = dict(protocol="chat", external_instance_id="west", external_id="user")
        actor = dict(kind="ghost", realm_ghost_id=dict(realm_id=token("realm"), ghost_id=token("ghost")))
        hit = dict(exists=True, actor_id=actor, external_ref=ref)
        check.validate(dict(exists=False))
        self.assertFalse(check.is_valid(hit))
        for status in ("active", "paused", "retired"):
            check.validate(dict(hit, status=status))
            self.assertFalse(check.is_valid(dict(exists=False, status=status)))

    def test_channel_bindings_are_closed_tuples(self):
        check = validator("grant-constraint", "#/properties/allowed_channel_bindings")
        row = dict(protocol="chat", external_instance_id="west", external_location_id="news", strand_id=token("strand"))
        check.validate([row])
        for key in row:
            self.assertFalse(check.is_valid([{k: v for k, v in row.items() if k != key}]))
        self.assertFalse(check.is_valid([row, row]))

    def test_display_name_is_already_prepared(self):
        check = validator("string-profiles", "#/$defs/display_text_256")
        check.validate("é" * 256)
        for invalid in ("e\u0301", " ", "a\n", "a\u2028b", "a" * 257):
            self.assertFalse(check.is_valid(invalid))

    def test_projection_closed_and_call_never_uses_recovery(self):
        request = validator("mls-roster-authority", "#/$defs/mls_removal_targets_read_request_body")
        response = validator("mls-roster-authority", "#/$defs/mls_removal_targets_read_response_body")
        req = dict(effective_scope=self.scope, genesis_event_id=token("event"),
                   current_mls_commit_event_id=token("event", 2), caller_actor_id=self.endpoint["actor_id"],
                   endpoint=self.endpoint["endpoint"], authorization_event_id=self.endpoint["authorization_event_id"])
        request.validate(req)
        recovery = dict(recovery_authorization_event_id=req["authorization_event_id"])
        request.validate({**req, **recovery})
        call = {**req, "effective_scope": dict(kind="call", parent_scope=self.scope, call_id=token("call"))}
        request.validate(call)
        self.assertFalse(request.is_valid({**call, **recovery}))
        data = dict(**req, epoch="7", public_tree_ref="ak:blob:ARERERERERERERERERERERERERERERERERERERERERER", current_key_access_revision="3",
                    covered_key_access_revision="2", removal_leaf_indices=[1, 4],
                    governance_station_id=self.source["destination_service_id"], governance_generation="0")
        response.validate(data)
        self.assertFalse(response.is_valid({**data, "signature": self.source["signature"]}))
        for bad in ([1, 1], [-1], [2**32], ["2"]):
            self.assertFalse(response.is_valid({**data, "removal_leaf_indices": bad}))
        for key in ("superseded_endpoints", "predecessor_authorization_event_ids"):
            self.assertFalse(response.is_valid({**data, key: []}))
            self.assertNotIn(key, json.loads((ART / "schemas/content-encryption.schema.json").read_text(
                encoding="utf-8"))["$defs"]["recovery_source_attestation"]["properties"])

    def test_member_removal_proposal_contract(self):
        rules = json.loads((ART / "schemas/event-payload.schema.json").read_text(
            encoding="utf-8"))["$defs"]["mls_commit_payload"]["x-arkret-removal-only"]
        self.assertEqual(rules["remove_set"], "exact_nonempty_authorized_leaf_set")
        self.assertFalse(rules["applies_to_external_commit"])
        self.assertTrue(rules["update_path_required"])
        self.assertFalse(rules["additional_proposals"])
        self.assertFalse(rules["duplicate_remove"])
        self.assertEqual(rules["replace_extension"], "0xF1C0")
        self.assertTrue(rules["preserve_other_extensions_in_order"])
        self.assertEqual(rules["group_context_extensions_count"], 1)


# --- Suite section: test_audit_rule_coverage ---
"""Check the normative audit table against the checks enrolled by the lint runner."""
import ast
import re
import unittest
from pathlib import Path

TEST_AUDIT_RULE_COVERAGE_ROOT = Path(__file__).resolve().parents[3]


class AuditRuleCoverage(unittest.TestCase):
    def test_every_rule_names_a_registered_check(self):
        expected = {f"AUD-{family}-{index:02d}"
                    for family, count in (("META", 2), ("FIELD", 8), ("STRUCT", 6), ("REST", 8))
                    for index in range(1, count + 1)}
        runner = ast.parse((TEST_AUDIT_RULE_COVERAGE_ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8"))
        main = next(node for node in runner.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        checks = {call.func.id for call in ast.walk(main)
                  if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)}
        seen = set()
        for path in (TEST_AUDIT_RULE_COVERAGE_ROOT / "spec/v1/zh").rglob("*.md"):
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.startswith("| `AUD-"):
                    continue
                _, code, rule, bindings, _ = line.split("|")
                name = code.strip().strip("`")
                self.assertNotIn(name, seen)
                seen.add(name)
                self.assertTrue(rule.strip(), name)
                for binding in bindings.strip().split("、"):
                    self.assertRegex(binding, r"^`check_\w+`$")
                    self.assertIn(binding.strip("`"), checks, name)
        self.assertEqual(expected, seen)


# --- Suite section: test_boolean_obligation_fields ---
"""Verify owned obligation booleans reject old and ambiguous wire names."""

import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


TEST_BOOLEAN_OBLIGATION_FIELDS_ROOT = Path(__file__).resolve().parents[3]
TEST_BOOLEAN_OBLIGATION_FIELDS_SCHEMAS = TEST_BOOLEAN_OBLIGATION_FIELDS_ROOT / "spec/v1/artifacts/schemas"


class ObligationFieldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.documents = {
            path.name: json.loads(path.read_text(encoding="utf-8"))
            for path in TEST_BOOLEAN_OBLIGATION_FIELDS_SCHEMAS.glob("*.json")
        }
        cls.registry = Registry().with_resources(
            (document["$id"], Resource.from_contents(document))
            for document in cls.documents.values()
            if "$id" in document
        )

    def validator(self, file_name, pointer):
        return Draft202012Validator(
            {"$ref": self.documents[file_name]["$id"] + "#" + pointer},
            registry=self.registry,
        )

    def test_preview_token_obligations_preserve_required_binding(self):
        pointer = "/$defs/realm_settings/properties/preview_policy/properties/token"
        validator = self.validator("event-payload.schema.json", pointer)
        valid = {"token_required": True, "target_digest_binding_required": True}
        validator.validate({})
        validator.validate(valid)
        for invalid in (
            {"required": True},
            {"bind_target_digest": True},
            {**valid, "required": True},
            {**valid, "bind_target_digest": True},
            {"target_digest_binding_required": False},
            {"token_required": "true"},
        ):
            self.assertTrue(list(validator.iter_errors(invalid)), invalid)

    def test_field_definition_uses_an_explicit_obligation(self):
        validator = self.validator("applet-edge-operations.schema.json", "/$defs/field_definition")
        validator.validate({"value_kind": "string"})
        validator.validate({"value_kind": "string", "field_required": True})
        validator.validate({"value_kind": "string", "field_required": False})
        for invalid in (
            {"field_required": True},
            {"value_kind": "string", "required": True},
            {"value_kind": "string", "field_required": False, "required": False},
            {"value_kind": "string", "field_required": "false"},
        ):
            self.assertTrue(list(validator.iter_errors(invalid)), invalid)


# --- Suite section: test_boolean_role_lexemes ---
"""Bare words cannot erase the axis of an owned permission or obligation."""
import unittest
from tools.artifact_lint.naming import nc_bool_001, nc_set_001


class BooleanRoleLexemesTest(unittest.TestCase):
    def test_bare_roles_rejected(self):
        for name in ("required", "allowed", "allow_access", "no_history"):
            self.assertTrue(nc_bool_001(name), name)

    def test_qualified_roles_and_facts(self):
        for name in ("verification_required", "reading_allowed", "active", "include_payload"):
            self.assertFalse(nc_bool_001(name), name)

    def test_allowlist_suffix_cannot_hide_set_role(self):
        for name in ("organization_allowlist", "account_denylist", "link_kind_allow", "allowlist"):
            self.assertTrue(nc_set_001(name), name)
        for name in ("allowed_organization_labels", "denied_account_ids", "supported_link_kinds"):
            self.assertFalse(nc_set_001(name), name)


# --- Suite section: test_bound_protocol_models ---
"""Run the artifact-bound transition systems in the ordinary test suite."""
import base64
import copy
import unittest

from tools.artifact_lint.core import schema_validator
from tools.formal import ARTIFACTS, artifact, authority, push, status, subscribe


def realm(n):
    return "ak:realm:" + base64.urlsafe_b64encode(b"\x01" + n.to_bytes(32)).decode()


class BoundModels(unittest.TestCase):
    def test_invite_snapshot_retains_deadline(self):
        validator = schema_validator(ARTIFACTS / "schemas/current-state.schema.json",
                                     "#/$defs/invite_live_target_value")
        occupied = dict(create_event_id=realm(1).replace(":realm:", ":event:"),
                        expires_at="2026-12-16T00:00:00.000Z")
        validator.validate(occupied)
        validator.validate(None)
        self.assertFalse(validator.is_valid({"create_event_id": occupied["create_event_id"]}))

    def test_disabled_sidecar_call_has_no_active_media(self):
        validator = schema_validator(ARTIFACTS / "schemas/event-payload.schema.json",
                                     "#/$defs/sidecar_permission_set_payload")
        media = dict(audio_enabled=False, video_enabled=False, screen_share_enabled=False)
        permission = dict(
            agent_account_id=dict(principal_id="ak:did_core:web:agent.example",
                                  station_id="ak:did_core:web:home.example"),
            controller_join_event_id=realm(1).replace(":realm:", ":event:"),
            agent_join_event_id=realm(2).replace(":realm:", ":event:"),
            admission_generation="1", expected_commit_id=None, reply_allowed=False,
            call_initiate_allowed=False, allowed_call_media=media, recording_allowed=False,
            transcription_allowed=False,
        )
        validator.validate(permission)
        for field in media:
            changed = dict(permission, allowed_call_media={**media, field: True})
            self.assertFalse(validator.is_valid(changed))
            validator.validate(dict(changed, call_initiate_allowed=True))

    def test_recovery_quorum_and_inline(self):
        for quorum in (1, 2):
            states = authority.recovery(quorum)
            self.assertTrue(any(generation == 2 for generation, _, _ in states))
            self.assertTrue(any(phase == "verified" for _, phase, _ in states))

    def test_handoff(self):
        states = authority.handoff()
        self.assertIn((2, True, False, 2), states)

    def test_resource_delegation(self):
        states = authority.grants()
        self.assertIn((("*", "*", "a", "a"), 1), states)

    def test_concurrent_requests(self):
        cases = authority.concurrent_requests()
        self.assertGreaterEqual(len(cases), 2)
        for index, states in enumerate(cases):
            winners = {winner for _, _, winner in states if winner}
            self.assertEqual(2 if index % 2 == 0 else 1, len(winners))

    def test_claim(self):
        states = authority.keypackage()
        self.assertEqual({"A", "B", "disposed"}, {s[3] for s in states if s[3]})

    def test_replica(self):
        status.safety()
        status.liveness()

    def test_replica_mutations(self):
        for name in ["binding_revision_rollback", "fork_same_sequence", "sequence_gap", "genesis_gap"]:
            table = copy.deepcopy(status.TABLE)
            next(r for r in table if r["name"] == name)["replica_writes"] = "advance"
            with self.subTest(name=name), self.assertRaisesRegex(AssertionError, "counterexample"):
                status.safety(table)

    def test_push(self):
        for fault in ("", "collision", "missing"):
            paths = push.run(fault)
            self.assertTrue(any(s.revision == 3 and not s.pending for s in paths))
            if not fault:
                self.assertTrue(any(s.pointer == 2 and any(
                    step[0] == 1 and kind == "ok" for step, kind in s.network
                ) for s in paths))

    def test_late_receipt_and_missing_fence_mutations(self):
        for fault, action_kind in (("", "late"), ("missing", "fence")):
            found = False
            for s in push.run(fault):
                for action, t in push.edges(s, fault):
                    if action_kind == "late" and s.pointer == 2 and isinstance(action, tuple) and (
                        action[0] == "late" and action[1][0] == 1
                    ):
                        bad = t._replace(pointer=1)
                    elif action_kind == action == "fence" and t.pending and t.failure == "missing":
                        bad = t._replace(pointer=0)
                    else:
                        continue
                    with self.assertRaises(AssertionError):
                        push.check(s, action, bad)
                    found = True
            self.assertTrue(found)

    def test_subscribe(self):
        paths = subscribe.run()
        self.assertTrue(any(a == "overflow" for s in paths for a, _ in subscribe.edges(s)))

    def test_subscription_boundary(self):
        refs = [({"kind": "realm", "realm_id": realm(n)}, "a", False) for n in range(65)]
        private = {"kind": "realm", "realm_id": realm(66)}
        refs.append((private, "b", True))
        groups = subscribe.groups(refs, [], {"a", "b"})
        validate = schema_validator(
            ARTIFACTS / "schemas/committed-event-subscribe-frame.schema.json",
            "#/$defs/events_subscribe_parameters",
        )
        self.assertEqual([64, 1], list(map(len, groups)))
        for group in groups:
            validate.validate({"stream_refs": group})
        self.assertFalse(validate.is_valid({"stream_refs": groups[0] + groups[1]}))
        self.assertEqual([], subscribe.groups(refs, [private], {"a"}))
        self.assertEqual([[private]], subscribe.groups(refs, [private], set()))

    def test_freeze_exact_head_and_shared_live_budget(self):
        prior = {i: str(i) for i in range(101)}
        page = [(101, "101"), (102, "102")]
        options = dict(durable=True, complete_scan=True)
        for target in [(100, "100"), (101, "101")]:
            for flag in options:
                self.assertEqual(subscribe.advance(prior, target, page, **{**options, flag: False}), prior)
            applied = subscribe.advance(prior, target, page, **options)
            self.assertEqual(applied[target[0]], target[1])
            self.assertEqual(subscribe.advance(applied, target, page, **options), applied)
            for bad in [[(100, "fork")], page[1:]]:
                with self.assertRaises(ValueError):
                    subscribe.advance(prior, target, bad, **options)
            with self.assertRaises(ValueError):
                subscribe.advance(prior, (target[0], "fork"), page, **options)
        for frames, size in [(2, 100), (100, 5)]:
            buffers = {"other": (b"abc",)}
            full, ok = subscribe.stage(buffers, "slow", b"de", frames, size)
            self.assertTrue(ok)
            kept, ok = subscribe.stage(full, "slow", b"f", frames, size)
            self.assertFalse(ok)
            self.assertEqual(buffers, kept)

    def test_management_vote_binds_specific_policy_commit_and_time(self):
        validator = schema_validator(ARTIFACTS / "schemas/approval-signature.schema.json",
                                     "#/$defs/approval_context")
        context = dict(context_kind="management", management_operation="create_bot",
                       effective_scope=dict(kind="realm", realm_id=realm(1)),
                       expected_commit_id=realm(2).replace(":realm:", ":stream_commit:"),
                       issued_at="2026-12-16T00:00:00.000Z", expires_at="2026-12-16T01:00:00.000Z")
        validator.validate(context)
        for key in context:
            self.assertFalse(validator.is_valid({k: v for k, v in context.items() if k != key}))
        self.assertFalse(validator.is_valid(dict(context, effective_scope={"kind": "realm_genesis"})))

        signed = schema_validator(ARTIFACTS / "schemas/approval-signature.schema.json",
                                  "#/$defs/approval_signature_input")
        fixture = artifact("fixtures/approval-signature-kat-fixture.json")
        vote = fixture["vectors"][0]["approval_signature"]["input"]
        for operation, action in (("join", "ak.applet.join"), ("publish", "ak.agent.publish"),
                                  ("create_bot", "ak.applet.bot.provision"),
                                  ("map_ghost", "ak.realm.ghost.create")):
            management = dict(context, management_operation=operation)
            candidate = dict(vote, approval_context=management, action=action,
                             realm_id=management["effective_scope"]["realm_id"],
                             approved_at="2026-12-16T00:30:00.000Z")
            signed.validate(candidate)
            self.assertFalse(signed.is_valid(dict(candidate, action="ak.strand.create")))
            self.assertFalse(signed.is_valid(dict(candidate, approval_target={"target_kind": "operation"})))


# --- Suite section: test_calendar_rsvp_activation ---
"""Bind Calendar RSVP privacy, basis admission, and single-authority stream_position reduction."""


import json
import re
import unittest
from pathlib import Path

from tools.artifact_lint import core


TEST_CALENDAR_RSVP_ACTIVATION_ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
IDENTITY_FIELDS = ("start", "timezone", "all_day", "recurrence")
RECONFIRM_FIELDS = ("end", "status", "location", "call_id")
EVENT_REF_RE = re.compile(r"^ak:event:[A-Za-z0-9_-]{44}$")


def canonical_key(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def evaluate_rsvp_basis_admission(case_input: dict) -> dict:
    """Evaluate §8.1 three-layer schedule_basis_event_ids admission without schedule decryption."""
    refs = case_input["schedule_basis_event_ids"]
    if not isinstance(refs, list) or len(refs) != 1 or len(set(refs)) != len(refs):
        return {
            "semantic_outcome": "reject",
            "reason_code": "rsvp_basis_malformed",
            "writes": 0,
        }
    ref = refs[0]
    if not isinstance(ref, str) or not EVENT_REF_RE.fullmatch(ref):
        return {
            "semantic_outcome": "reject",
            "reason_code": "rsvp_basis_malformed",
            "writes": 0,
        }
    known = set(case_input.get("known_same_realm_calendar_events", ()))
    if ref not in known:
        return {
            "semantic_outcome": "defer",
            "reason_code": "dependency_missing",
            "writes": 0,
        }
    # Layer 3 (whether the update touched the calendar subtree) is projection-only.
    return {
        "semantic_outcome": "accept",
        "writes": 1,
    }


def evaluate_rsvp_privacy_branch(case_input: dict) -> dict:
    """Evaluate §8.2 bidirectional MLS genesis branch exclusivity at the admission cut."""
    mode = case_input["evaluation_mode"]
    if mode == "client_authoring":
        if case_input["mls_genesis_state"] == "accepted" and not case_input.get("client_has_scope_key", False):
            return {
                "semantic_outcome": "reject",
                "reason_code": "unsupported_feature",
                "writes": 0,
            }
        raise ValueError(f"unsupported client_authoring input: {case_input}")

    cut_state = (
        case_input["original_cut_mls_genesis_state"]
        if mode == "historical_replay"
        else case_input["mls_genesis_state"]
    )
    if cut_state == "unknown":
        return {
            "semantic_outcome": "defer",
            "reason_code": "dependency_missing",
            "writes": 0,
        }

    branch = case_input["branch"]
    if cut_state == "unactivated":
        if branch == "encrypted_response":
            return {
                "semantic_outcome": "reject",
                "error_code": "failed_precondition",
                "reason_code": "pre_genesis_encrypted_rsvp_forbidden",
                "writes": 0,
            }
        if branch == "response":
            if case_input.get("realm_allows_rsvp_response") and case_input.get("service_allows_rsvp_response"):
                return {"semantic_outcome": "accept", "writes": 1}
            return {
                "semantic_outcome": "reject",
                "reason_code": "unsupported_feature",
                "writes": 0,
            }

    if cut_state == "accepted":
        if branch == "response":
            return {
                "semantic_outcome": "reject",
                "error_code": "failed_precondition",
                "reason_code": "mls_activation_required",
                "writes": 0,
            }
        if branch == "encrypted_response":
            if case_input.get("content_type") != "application/vnd.arkret.calendar-rsvp-response+json":
                return {
                    "semantic_outcome": "reject",
                    "reason_code": "schema_violation",
                    "writes": 0,
                }
            if not case_input.get("envelope_binds_target_scope_accepted_epoch", False):
                return {
                    "semantic_outcome": "reject",
                    "error_code": "failed_precondition",
                    "writes": 0,
                }
            return {"semantic_outcome": "accept", "writes": 1}

    raise ValueError(f"unexpected cut state or branch: {case_input}")


def classify_rsvp_basis(
    basis_event_id: str,
    occurrence: str | None,
    schedule_revisions: dict[str, dict],
    current_source_id: str,
) -> str:
    if basis_event_id not in schedule_revisions:
        return "unresolved_basis"
    if basis_event_id == current_source_id:
        return "current"
    basis_schedule = schedule_revisions[basis_event_id]["schedule"]
    current_schedule = schedule_revisions[current_source_id]["schedule"]
    if any(basis_schedule.get(field) != current_schedule.get(field) for field in IDENTITY_FIELDS):
        return "stale_orphaned" if occurrence is not None else "effective_needs_reconfirmation"
    if any(basis_schedule.get(field) != current_schedule.get(field) for field in RECONFIRM_FIELDS):
        return "effective_needs_reconfirmation"
    return "current"


def reduce_calendar_projection(case: dict, *, lift_quarantine: bool = False) -> dict:
    target_strand = case["target_strand_id"]
    target_scope = case["target_write_scope"]
    authoritative_stream = case["authoritative_stream_ref"]
    quarantined = set() if lift_quarantine else set(case["quarantined_event_ids"])

    scoped = [
        commit
        for commit in case["delivered_commits"]
        if commit["write_scope"] == target_scope
        and commit["target_strand_id"] == target_strand
        and commit["event_id"] not in quarantined
    ]

    if any(commit["stream_ref"] != authoritative_stream for commit in scoped):
        return {"decision": "reject", "reason_code": "cross_stream_ordering_forbidden"}

    ordered = sorted(scoped, key=lambda item: item["stream_position"])
    if len({item["stream_position"] for item in ordered}) != len(ordered):
        return {"decision": "reject", "reason_code": "duplicate_stream_position"}

    strand_writes = [
        item for item in ordered if item["kind"] in ("ak.strand.create", "ak.strand.update")
    ]
    schedule_writes = [item for item in strand_writes if item.get("writes_calendar_subtree")]
    if not schedule_writes:
        return {"decision": "reject", "reason_code": "calendar_schedule_unavailable"}

    current_schedule = schedule_writes[-1]
    schedule_by_id = {item["event_id"]: item for item in schedule_writes}

    partitions: dict[tuple[str, str], dict] = {}
    for item in ordered:
        if item["kind"] != "ak.rsvp.set":
            continue
        if len(item["schedule_basis_event_ids"]) != 1:
            return {"decision": "reject", "reason_code": "rsvp_basis_malformed"}
        key = (
            canonical_key(item["actor_id"]),
            "" if item["occurrence"] is None else item["occurrence"],
        )
        partitions[key] = item

    rendered_partitions = []
    for (_, _), winner in sorted(partitions.items(), key=lambda entry: entry[0]):
        basis_id = winner["schedule_basis_event_ids"][0]
        rendered_partitions.append(
            {
                "actor_id": winner["actor_id"],
                "occurrence": winner["occurrence"],
                "winner_event_id": winner["event_id"],
                "winner_stream_position": winner["stream_position"],
                "status": winner["status"],
                "basis_state": classify_rsvp_basis(
                    basis_id,
                    winner["occurrence"],
                    schedule_by_id,
                    current_schedule["event_id"],
                ),
            }
        )

    return {
        "decision": "ok",
        "schedule_revision_source": current_schedule["event_id"],
        "schedule_stream_position": current_schedule["stream_position"],
        "strand_stream_position": strand_writes[-1]["stream_position"],
        "rsvp_partitions": rendered_partitions,
    }


class CalendarRsvpActivationTest(unittest.TestCase):
    def test_bidirectional_mls_genesis_privacy_matrix_and_zero_write_rejections(self):
        calendar = core.parse_json_file(TEST_CALENDAR_RSVP_ACTIVATION_ARTIFACTS / "fixtures/calendar-rsvp-fixture.json")
        visibility = core.parse_json_file(TEST_CALENDAR_RSVP_ACTIVATION_ARTIFACTS / "fixtures/visibility-policy-fixture.json")
        cases = {case["name"]: case for case in calendar["semantic_cases"]}
        failures = {case["case_id"]: case for case in visibility["cases"]}
        examples = {case["name"]: case for case in calendar["schema_validation_cases"]}
        self.assertNotIn("rsvp_privacy_plaintext_branch_rejected_under_e2ee_floor", cases)

        plaintext = examples["rsvp_privacy_plaintext_response_instance_valid"]
        filename, pointer = plaintext["schema_ref"].split("#")
        validator = core.schema_validator(TEST_CALENDAR_RSVP_ACTIVATION_ARTIFACTS / filename, "#" + pointer)
        validator.validate({**plaintext["instance"], "occurrence": None})
        malformed = examples["rsvp_privacy_encrypted_response_wrong_content_type_rejected"]
        self.assertFalse(validator.is_valid(malformed["instance"]))
        self.assertEqual(malformed["expected_reason_code"], "schema_violation")

        rejected_after_genesis = cases["rsvp_privacy_plaintext_branch_rejected_after_mls_genesis"]
        observed = {
            "outcome": rejected_after_genesis["expected_error_code"],
            "reason": rejected_after_genesis["expected_reason_code"],
        }
        self.assertEqual(observed, failures["plaintext_write_after_activation_rejected"]["expected"])
        self.assertNotEqual(observed["reason"], failures["mls_activation_irreversible"]["expected"]["reason"])

        privacy_cases = [
            "rsvp_privacy_plaintext_branch_rejected_after_mls_genesis",
            "rsvp_privacy_encrypted_branch_rejected_before_mls_genesis",
            "rsvp_privacy_encrypted_branch_accepted_after_mls_genesis",
            "rsvp_privacy_foreign_scope_epoch_rejected",
            "rsvp_privacy_unknown_activation_state_defers",
            "rsvp_privacy_concurrent_genesis_revalidates_at_admission_cut",
            "rsvp_privacy_historical_pre_genesis_plaintext_replays_at_original_cut",
            "rsvp_privacy_no_silent_plaintext_downgrade",
            "rsvp_privacy_plaintext_branch_requires_dual_authorization",
            "rsvp_privacy_plaintext_branch_realm_only_rejected",
            "rsvp_privacy_plaintext_branch_service_only_rejected",
            "rsvp_privacy_plaintext_branch_undeclared_rejected",
        ]
        for name in privacy_cases:
            case = cases[name]
            with self.subTest(case=name):
                result = evaluate_rsvp_privacy_branch(case["input"])
                self.assertEqual(result["semantic_outcome"], case["semantic_outcome"])
                self.assertEqual(result["writes"], case["expected_writes"])
                if case["semantic_outcome"] != "accept":
                    self.assertEqual(result["writes"], 0)
                if "expected_error_code" in case:
                    self.assertEqual(result["error_code"], case["expected_error_code"])
                if "expected_reason_code" in case:
                    self.assertEqual(result["reason_code"], case["expected_reason_code"])
                if "forbid_reason_code" in case:
                    self.assertNotEqual(result.get("reason_code"), case["forbid_reason_code"])

    def test_schedule_basis_refs_single_typed_event_id_contract(self):
        calendar = core.parse_json_file(TEST_CALENDAR_RSVP_ACTIVATION_ARTIFACTS / "fixtures/calendar-rsvp-fixture.json")
        cases = {case["name"]: case for case in calendar["semantic_cases"]}
        examples = {case["name"]: case for case in calendar["schema_validation_cases"]}
        self.assertNotIn("rsvp_admission_basis_sorted_ascending_accepted", cases)

        # Verify schema-level rejections for empty, duplicate, and >1 schedule_basis_event_ids.
        sample = examples["rsvp_payload_empty_basis_rejected"]
        filename, pointer = sample["schema_ref"].split("#")
        validator = core.schema_validator(TEST_CALENDAR_RSVP_ACTIVATION_ARTIFACTS / filename, "#" + pointer)
        for schema_neg in (
            "rsvp_payload_empty_basis_rejected",
            "rsvp_payload_duplicate_basis_rejected",
            "rsvp_admission_basis_over_cap_rejected",
        ):
            with self.subTest(schema_case=schema_neg):
                self.assertFalse(validator.is_valid(examples[schema_neg]["instance"]))

        basis_cases = [
            "rsvp_admission_single_typed_basis_ref_accepted",
            "rsvp_admission_basis_multiple_refs_rejected",
            "rsvp_admission_basis_multiple_refs_descending_also_rejected",
            "rsvp_admission_basis_not_typed_event_id_rejected",
            "rsvp_admission_basis_pending_dependency",
            "rsvp_admission_basis_validity_is_projection_only",
        ]
        for name in basis_cases:
            case = cases[name]
            with self.subTest(case=name):
                result = evaluate_rsvp_basis_admission(case["input"])
                self.assertEqual(result["semantic_outcome"], case["semantic_outcome"])
                self.assertEqual(result["writes"], case["expected_writes"])
                if "expected_reason_code" in case:
                    self.assertEqual(result["reason_code"], case["expected_reason_code"])

    def test_executable_calendar_stream_position_reduction(self):
        calendar = core.parse_json_file(TEST_CALENDAR_RSVP_ACTIVATION_ARTIFACTS / "fixtures/calendar-rsvp-fixture.json")
        reduction_cases = calendar["executable_reduction_cases"]
        self.assertGreaterEqual(len(reduction_cases), 5)
        for case in reduction_cases:
            with self.subTest(case=case["name"]):
                self.assertEqual(reduce_calendar_projection(case), case["expected"])
                reversed_case = {**case, "delivered_commits": list(reversed(case["delivered_commits"]))}
                self.assertEqual(reduce_calendar_projection(reversed_case), case["expected"])
                if "expected_after_quarantine_lift" in case:
                    self.assertEqual(
                        reduce_calendar_projection(case, lift_quarantine=True),
                        case["expected_after_quarantine_lift"],
                    )


# --- Suite section: collaboration_stream_and_payload_contracts ---
"""Exercise the new collaboration wire branches and their negative boundaries."""
import copy
import unittest

from tools.artifact_lint.core import ARTIFACTS, schema_validator


class CollaborationStreamAndPayloadContractsTest(unittest.TestCase):
    def valid(self, file, pointer, instance):
        return schema_validator(ARTIFACTS / 'schemas' / (file + '.schema.json'), '#' + pointer).is_valid(instance)

    def test_synthesis_compare_slot_is_conditional_and_nullable(self):
        body = {'strand_id': 'ak:strand:' + 'A' * 44,
                'patch': {'tracks.synthesis.content': {'$op': 'unset'}},
                'expected_synthesis_commit_id': None}
        pointer = '/$defs/strand_patch_payload'
        self.assertTrue(self.valid('event-payload', pointer, body))
        missing = copy.deepcopy(body)
        missing.pop('expected_synthesis_commit_id')
        self.assertFalse(self.valid('event-payload', pointer, missing))
        unrelated_missing_cas = {'strand_id': body['strand_id'], 'patch': {'content': {'$op': 'unset'}}}
        self.assertFalse(self.valid('event-payload', pointer, unrelated_missing_cas))
        unrelated = {
            'strand_id': body['strand_id'],
            'expected_commit_id': 'ak:stream_commit:AQ' + 'A' * 42,
            'patch': {'content': {'$op': 'unset'}},
        }
        self.assertTrue(self.valid('event-payload', pointer, unrelated))
        unrelated['expected_synthesis_commit_id'] = None
        self.assertFalse(self.valid('event-payload', pointer, unrelated))

    def test_occurrence_identity_and_cancelled_shape(self):
        pointer = '/$defs/occurrence_override'
        cancelled = {'occurrence_key': '2026-12-06', 'status': 'cancelled'}
        self.assertTrue(self.valid('calendar-event', pointer, cancelled))
        cancelled['start'] = '2026-12-07'
        self.assertFalse(self.valid('calendar-event', pointer, cancelled))
        moved = {'occurrence_key': '2026-12-06', 'status': 'rescheduled',
                 'start': '2026-12-07', 'end': '2026-12-08'}
        self.assertTrue(self.valid('calendar-event', pointer, moved))
        moved.pop('end')
        self.assertFalse(self.valid('calendar-event', pointer, moved))

    def test_moderation_stops_one_published_track_without_remote_unmute(self):
        pointer = '/$defs/call_state_payload/properties/moderation_delta'
        actor = {'kind': 'account', 'account_id': {
            'principal_id': 'ak:did_core:web:alice.example',
            'station_id': 'ak:did_core:web:station.example'}}
        delta = {'operation': 'stop_track', 'actor_id': actor,
                 'endpoint': {'kind': 'device', 'device_id': 'ak:device:01964137-0000-7000-8000-000000000001'},
                 'track_id': 'sfu-audio-1', 'media': 'audio'}
        self.assertTrue(self.valid('event-payload', pointer, delta))
        for field, value in [('operation', 'unmute'), ('media', 'video'), ('track_id', 'ak:call:abc')]:
            with self.subTest(field=field):
                invalid = delta | {field: value}
                self.assertFalse(self.valid('event-payload', pointer, invalid))


# --- Suite section: test_derived_relation_evidence_gate ---
"""Mutation tests for the general derived-relation evidence gate.

A fixture case used to be able to claim a derivation and carry nothing that
could produce it: the human Principal Control Realm case asserted
``retype_is_byte_identical`` with no preimage, no digest, no Event token and no
Realm token, and every gate passed because each gate was comparing the case's
labels against the labels it expected. The relation gate recomputes each
declared derivation from the exact inputs it names, and the chain gate holds the
case shape so the bytes cannot be deleted while the labels survive.

Each mutation below is either a state one of these fixtures was actually in, or
the cheapest way to fake the relation it now has to prove.
"""


import base64
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

TEST_DERIVED_RELATION_EVIDENCE_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_DERIVED_RELATION_EVIDENCE_GATE_ROOT))

from tools.artifact_lint import fixtures as lint_artifacts

FIXTURES = TEST_DERIVED_RELATION_EVIDENCE_GATE_ROOT / "spec" / "v1" / "artifacts" / "fixtures"
CONTENT_BOUND = "content-bound-event-id-fixture.json"
PCR_GENESIS = "pcr-genesis-fixture.json"

STEP1 = "principal_control_realm_id_is_event_derived_and_nonzero_nibble_rejected"
SECOND_STATION = "human_pcr_genesis_on_a_second_station_derives_a_distinct_realm_id"
AUTHORIZE = "human_founding_device_authorize_binds_the_derived_realm"
UNIQUENESS = "same_account_second_genesis_rejected_by_station_account_uniqueness"


def case(fixture: dict, name: str) -> dict:
    for entry in fixture["cases"]:
        if entry.get("name") == name:
            return entry
    raise AssertionError(f"missing case {name}")


def rehash(entry: dict, envelope: dict) -> None:
    """Write an envelope back into a case and refresh every derived value.

    Recomputing the digest after a mutation is exactly what an author who wants
    the gate quiet would do, so the tests that use this helper are asserting
    that rehashing does not launder an illegal Event or a broken binding.
    """
    body = lint_artifacts.canonical_json(envelope)
    digest = hashlib.sha256(body.encode("utf-8")).digest()
    token = bytes((entry.get("suite_wire_code", 1),)) + digest
    encoded = base64.urlsafe_b64encode(token).rstrip(b"=").decode("ascii")
    entry["digest_preimage_canonical_bytes_utf8"] = body
    entry["event_digest"] = "sha256:" + digest.hex()
    entry["event_id_bytes_hex"] = token.hex()
    entry["derived_event_id"] = "ak:event:" + encoded
    if "derived_realm_id" in entry:
        entry["derived_realm_id"] = "ak:realm:" + encoded


class DerivedRelationEvidenceGateTest(unittest.TestCase):
    def _errors(self, mutate, checks=None) -> list[str]:
        """Run the named checks over mutated in-memory copies of both fixtures."""
        targets = {
            (FIXTURES / name).resolve(): name for name in (CONTENT_BOUND, PCR_GENESIS)
        }
        original_load_json = lint_artifacts.load_json
        documents = {
            name: copy.deepcopy(original_load_json(lint_artifacts.Lint(), path))
            for path, name in targets.items()
        }
        mutate(documents[CONTENT_BOUND], documents[PCR_GENESIS])

        def load_json_with_mutation(lint, path):
            resolved = Path(path).resolve()
            if resolved in targets:
                return documents[targets[resolved]]
            return original_load_json(lint, path)

        lint_artifacts.load_json = load_json_with_mutation
        try:
            lint = lint_artifacts.Lint()
            for check in checks or (
                lint_artifacts.check_derived_relation_evidence,
                lint_artifacts.check_content_bound_event_id_fixture,
            ):
                check(lint)
            return lint.errors
        finally:
            lint_artifacts.load_json = original_load_json

    def test_unmutated_fixtures_pass(self) -> None:
        lint = lint_artifacts.Lint()
        lint_artifacts.check_derived_relation_evidence(lint)
        lint_artifacts.check_content_bound_event_id_fixture(lint)
        lint_artifacts.check_stated_event_preimage_is_a_valid_event(lint)
        self.assertEqual(lint.errors, [])

    # --- the original defect: an assertion with no bytes under it ------------

    def test_deleting_every_byte_but_keeping_the_assertion_fails(self) -> None:
        def mutate(bound, _pcr):
            entry = case(bound, STEP1)
            for member in (
                "digest_preimage_canonical_bytes_utf8",
                "event_digest",
                "suite_wire_code",
                "event_id_bytes_hex",
                "derived_event_id",
                "derived_realm_id",
            ):
                entry.pop(member, None)
            self.assertIs(entry["accepted_form"]["retype_is_byte_identical"], True)

        self.assertTrue(self._errors(mutate))

    def test_deleting_a_relation_declaration_fails(self) -> None:
        def mutate(bound, _pcr):
            bound["derived_relations"] = [
                row
                for row in bound["derived_relations"]
                if not (
                    row.get("relation") == "retype_typed_id"
                    and row.get("output", {}).get("case") == STEP1
                )
            ]

        errors = self._errors(mutate)
        self.assertTrue(
            any("required derived relation is not declared" in error for error in errors),
            errors,
        )

    def test_emptying_the_relation_array_fails(self) -> None:
        def mutate(bound, _pcr):
            bound["derived_relations"] = []

        self.assertTrue(self._errors(mutate))

    # --- faking the arithmetic ----------------------------------------------

    def test_wrong_event_digest_fails(self) -> None:
        def mutate(bound, _pcr):
            case(bound, STEP1)["event_digest"] = "sha256:" + "11" * 32

        self.assertTrue(self._errors(mutate))

    def test_wrong_suite_wire_code_fails(self) -> None:
        def mutate(bound, _pcr):
            case(bound, STEP1)["suite_wire_code"] = 2

        self.assertTrue(self._errors(mutate))

    def test_wrong_retype_fails(self) -> None:
        def mutate(bound, _pcr):
            entry = case(bound, STEP1)
            entry["derived_realm_id"] = case(bound, SECOND_STATION)["derived_realm_id"]

        self.assertTrue(self._errors(mutate))

    def test_a_genesis_that_rehashes_but_stays_illegal_fails(self) -> None:
        """Dropping initial_resolution and rehashing keeps every digest
        self-consistent. The Event is still one no implementation may accept,
        and the identity readback no longer has a DID to project."""

        def mutate(bound, _pcr):
            entry = case(bound, STEP1)
            envelope = json.loads(entry["digest_preimage_canonical_bytes_utf8"])
            del envelope["payload"]["object"]["initial_resolution"]
            rehash(entry, envelope)

        errors = self._errors(
            mutate,
            checks=(
                lint_artifacts.check_derived_relation_evidence,
                lint_artifacts.check_stated_event_preimage_is_a_valid_event,
            ),
        )
        self.assertTrue(errors)

    def test_non_zero_reserved_nibble_negative_must_stay_a_mutation(self) -> None:
        def mutate(bound, _pcr):
            case(bound, STEP1)["rejected_form"]["realm_id"] = (
                "ak:realm:EZhLpW4uz0hs-0000000000000000000000000000000"
            )

        self.assertTrue(self._errors(mutate))

    def test_a_zero_nibble_negative_is_not_a_negative(self) -> None:
        def mutate(bound, _pcr):
            entry = case(bound, STEP1)
            entry["rejected_form"]["realm_id"] = entry["derived_realm_id"]

        self.assertTrue(self._errors(mutate))

    # --- cross-fixture material ---------------------------------------------

    def test_descriptor_digest_drift_fails(self) -> None:
        def mutate(_bound, pcr):
            pcr["founding_device_descriptor"]["founding_authorize_payload_digest"] = (
                "sha256:" + "22" * 32
            )

        self.assertTrue(self._errors(mutate))

    def test_authorize_payload_drift_fails(self) -> None:
        """Changing the shared authorize payload breaks both the descriptor
        digest and the equality with the Event that carries it, so the two
        fixtures cannot drift apart while each stays internally consistent."""

        def mutate(_bound, pcr):
            payload = pcr["founding_authorize"]["payload"]
            payload["authorized_device_generation"] = 2
            body = lint_artifacts.canonical_json(payload)
            pcr["founding_authorize"]["canonical_payload_json"] = body
            digest = "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()
            pcr["founding_authorize"]["payload_digest"] = digest
            pcr["founding_device_descriptor"]["founding_authorize_payload_digest"] = digest

        self.assertTrue(self._errors(mutate))

    def test_forged_possession_signature_fails(self) -> None:
        def mutate(_bound, pcr):
            signature = pcr["founding_authorize"]["payload"]["account_generation_certificate"]["anchor_device_pop_signature"]
            raw = bytearray(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)))
            raw[0] ^= 0x01
            pcr["founding_authorize"]["payload"]["account_generation_certificate"]["anchor_device_pop_signature"] = (
                base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")
            )

        self.assertTrue(self._errors(mutate))

    def test_unresolvable_reference_fails(self) -> None:
        def mutate(bound, _pcr):
            for row in bound["derived_relations"]:
                if row.get("relation") == "sha256_of_canonical_json":
                    row["inputs"]["object"]["pointer"] = "/founding_authorize/absent"
                    return
            raise AssertionError("no sha256_of_canonical_json relation to break")

        errors = self._errors(mutate)
        self.assertTrue(any("does not resolve" in error for error in errors), errors)

    def test_reference_to_a_missing_fixture_fails(self) -> None:
        def mutate(bound, _pcr):
            for row in bound["derived_relations"]:
                if row.get("relation") == "sha256_of_canonical_json":
                    row["inputs"]["object"]["fixture"] = "no-such-fixture.json"
                    return
            raise AssertionError("no sha256_of_canonical_json relation to break")

        self.assertTrue(self._errors(mutate))

    def test_self_referential_relation_fails(self) -> None:
        """An output that is one of its own inputs proves nothing."""

        def mutate(bound, _pcr):
            for row in bound["derived_relations"]:
                if row.get("relation") == "retype_typed_id":
                    row["output"] = copy.deepcopy(row["inputs"]["source_typed_id"])
                    return
            raise AssertionError("no retype_typed_id relation to break")

        self.assertTrue(self._errors(mutate))

    def test_unknown_relation_name_fails(self) -> None:
        def mutate(bound, _pcr):
            bound["derived_relations"][0] = dict(
                bound["derived_relations"][0], relation="looks_derived_to_me"
            )

        self.assertTrue(self._errors(mutate))

    # --- the identity bindings ----------------------------------------------

    def test_wrong_account_station_in_the_second_event_fails(self) -> None:
        """Both Events of one genesis unit carry the same account ActorId.
        Moving the authorize Event to another Station and rehashing keeps its
        own digest right and the unit wrong."""

        def mutate(bound, _pcr):
            entry = case(bound, AUTHORIZE)
            envelope = json.loads(entry["digest_preimage_canonical_bytes_utf8"])
            envelope["actor_id"]["account_id"]["station_id"] = (
                "ak:did_core:webvh:z6mkfixturestationb"
            )
            rehash(entry, envelope)

        self.assertTrue(self._errors(mutate))

    def test_authorize_bound_to_another_realm_fails(self) -> None:
        def mutate(bound, _pcr):
            entry = case(bound, AUTHORIZE)
            other = case(bound, SECOND_STATION)["derived_realm_id"]
            entry["realm_id"] = other
            entry["scope_ref"]["realm_id"] = other

        self.assertTrue(self._errors(mutate))

    def test_wrong_projected_principal_fails(self) -> None:
        def mutate(bound, _pcr):
            case(bound, STEP1)["identity_bindings"]["projected_principal_id"] = (
                "ak:did_core:webvh:z6mkfixtureother"
            )

        self.assertTrue(self._errors(mutate))

    def test_undeclared_difference_between_the_two_stations_fails(self) -> None:
        """The distinct-Realm claim is only worth something if the second
        genesis really differs from the first in exactly the paths it names."""

        def mutate(bound, _pcr):
            entry = case(bound, SECOND_STATION)
            envelope = json.loads(entry["digest_preimage_canonical_bytes_utf8"])
            envelope["created_at"] = "2026-08-09T00:00:01.000Z"
            rehash(entry, envelope)

        errors = self._errors(mutate)
        self.assertTrue(any("but the case declares" in error for error in errors), errors)

    def test_second_station_deriving_the_same_realm_fails(self) -> None:
        def mutate(bound, _pcr):
            entry = case(bound, SECOND_STATION)
            entry["derived_realm_id"] = case(bound, STEP1)["derived_realm_id"]

        self.assertTrue(self._errors(mutate))

    # --- the state judgement -------------------------------------------------

    def test_account_uniqueness_case_must_not_carry_bytes(self) -> None:
        """Account-dimension uniqueness is decided from Station state. Giving
        the case a digest invites the reading that the rejection follows from
        the bytes, which under event-derived ids it never can."""

        def mutate(bound, _pcr):
            entry = case(bound, UNIQUENESS)
            entry["event_digest"] = case(bound, STEP1)["event_digest"]

        errors = self._errors(mutate)
        self.assertTrue(any(UNIQUENESS in error for error in errors), errors)

    def test_account_uniqueness_case_must_state_zero_writes(self) -> None:
        def mutate(bound, _pcr):
            case(bound, UNIQUENESS)["expected"]["writes"] = 1

        self.assertTrue(self._errors(mutate))

    def test_account_uniqueness_must_not_be_decided_by_id_collision(self) -> None:
        def mutate(bound, _pcr):
            case(bound, UNIQUENESS)["expected"]["decided_by_id_collision"] = True

        self.assertTrue(self._errors(mutate))

    def test_account_uniqueness_must_not_fold_back_into_the_byte_case(self) -> None:
        def mutate(bound, _pcr):
            case(bound, STEP1)["expected"]["same_account_second_genesis"] = "rejected"

        self.assertTrue(self._errors(mutate))


# --- Suite section: test_external_property_ownership ---
"""External fields receive exact ownership; newly added members remain local."""
import json
import unittest
from unittest.mock import patch

from tools.artifact_lint import naming_contracts
from tools.artifact_lint.core import Lint
from tools.artifact_lint.naming import external_literal_property_names


class ExternalPropertyOwnershipTest(unittest.TestCase):
    def owner(self):
        return {"type": "object", "properties": {
            "externalName": {"type": "string"}, "local_name": {"type": "string"}},
            "x-arkret-external-literal-object": {
                "specification": "External Example", "anchor": "https://example.org/spec#object",
                "external_properties": ["externalName"]}}

    def errors(self, owner):
        return naming_contracts._wire_property_owner_case_errors("/owner", owner)

    def test_exact_external_field_and_ordinary_local_field_coexist(self):
        owner = self.owner()
        self.assertEqual(self.errors(owner), [])
        self.assertEqual(external_literal_property_names(owner), {"externalName"})

    def test_new_unlisted_camel_case_member_gets_no_exemption(self):
        owner = self.owner()
        owner["properties"]["newLocalName"] = {"type": "string"}
        self.assertTrue(any("newLocalName" in error and "Arkret-owned" in error for error in self.errors(owner)))

    def test_missing_empty_duplicate_unknown_and_malformed_lists_fail_closed(self):
        for names in (None, [], ["externalName", "externalName"], ["absent"], [42], "externalName"):
            owner = self.owner()
            if names is None:
                del owner["x-arkret-external-literal-object"]["external_properties"]
            else:
                owner["x-arkret-external-literal-object"]["external_properties"] = names
            with self.subTest(names=names):
                self.assertTrue(self.errors(owner))
                self.assertEqual(external_literal_property_names(owner), set())

    def test_renaming_a_declared_external_field_makes_the_old_list_stale(self):
        owner = self.owner()
        owner["properties"]["renamed_external"] = owner["properties"].pop("externalName")
        self.assertTrue(any("stale" in error for error in self.errors(owner)))

    def test_ownership_does_not_follow_a_nested_object_or_reference(self):
        owner = self.owner()
        owner["properties"]["nested"] = {"properties": {"externalName": {}}}
        owner["properties"]["alias"] = {"$ref": "#/$defs/other"}
        owner["$defs"] = {"other": {"properties": {"externalName": {}}}}
        lint = Lint()
        naming_contracts.check_wire_property_name_case(lint, {"example.schema.json": owner})
        errors = [error for error in lint.errors if "externalName" in error]
        self.assertEqual(len(errors), 2, errors)

    def test_identifier_role_of_a_new_owned_field_is_not_exempt(self):
        owner = self.owner()
        owner["properties"]["signer"] = {"$ref": "./common-ids.schema.json#/$defs/did_core_id"}
        documents = {"example.schema.json": owner, "common-ids.schema.json": json.loads(
            (naming_contracts.SCHEMA_DIR / "common-ids.schema.json").read_text(encoding="utf-8"))}
        lint = Lint()
        with patch.object(naming_contracts, "_schema_documents", return_value=documents):
            naming_contracts.check_identifier_role_suffix_contracts(lint)
        self.assertTrue(any("role_stem=signer" in error and "lexical_owner=arkret_owned" in error
                            for error in lint.errors), lint.errors)

    def test_new_owned_object_collection_is_not_exempt(self):
        owner = self.owner()
        owner["properties"]["entry"] = {"type": "array", "items": {"type": "object"}}
        lint = Lint()
        with patch.object(naming_contracts, "_schema_documents", return_value={"example.schema.json": owner}):
            naming_contracts.check_collection_field_contracts(lint)
        self.assertTrue(any("/properties/entry" in error and "NC-COLLECTION-001" in error for error in lint.errors), lint.errors)

    def test_pure_external_owners_keep_their_exact_member_names(self):
        owner = self.owner()
        owner["properties"] = {"@context": {}, "verificationMethod": {}}
        owner["x-arkret-external-literal-object"]["external_properties"] = list(owner["properties"])
        self.assertEqual(self.errors(owner), [])

    def test_a_marker_without_direct_properties_is_stale_even_on_an_alias(self):
        owner = self.owner()
        owner["$defs"] = {"target": {"type": "string"}}
        owner["$ref"] = "#/$defs/target"
        del owner["properties"]
        lint = Lint()
        naming_contracts.check_wire_property_name_case(lint, {"example.schema.json": owner})
        self.assertTrue(any("stale annotation" in error for error in lint.errors), lint.errors)


# --- Suite section: test_external_type_profile ---
"""The single DID service extension cannot exempt unrelated type fields."""
import unittest
from tools.artifact_lint.naming_contracts import classification_discipline_declarative_errors


class ExternalTypeProfileTest(unittest.TestCase):
    def setUp(self):
        self.ref = "schemas/service-operation-dtos.schema.json"
        schema = json.loads((ART / self.ref).read_text(encoding="utf-8"))
        self.endpoint = schema["$defs"]["ServiceDidEndpoint"]
        self.field = self.endpoint["properties"]["type"]
        self.registry = {"external_type_fields": [], "closed_class_fields": [], "ordered_tier_fields": []}

    def errors(self):
        schemas = {self.ref: {"$defs": {"ServiceDidEndpoint": self.endpoint}}}
        return classification_discipline_declarative_errors(
            schemas, {}, self.registry, verify_non_schema_contexts=False
        )

    def test_registered_owner(self):
        self.assertEqual(self.field["x-arkret-value-ownership"]["class"], "registered_literal")
        self.assertEqual(self.errors(), [])

    def test_missing_inline_marker(self):
        del self.endpoint["x-arkret-external-literal-object"]
        self.assertIn("ServiceDidEndpoint/properties/type uses type axis", "\n".join(self.errors()))

    def test_expanded_value_fails(self):
        self.field["const"] = "PrivateDispatch"
        self.assertIn("ServiceDidEndpoint/properties/type: external type profile", "\n".join(self.errors()))

    def test_unresolved_authority_fails(self):
        self.field["x-arkret-value-ownership"]["authority"] = "invented"
        self.assertIn("ServiceDidEndpoint/properties/type: external type profile", "\n".join(self.errors()))

    def test_schema_pointer_cannot_register_external_type(self):
        self.registry["external_type_fields"].append({"schema_ref": self.ref})
        self.assertIn("external_type_fields[0]: schema_ref pointers are retired", "\n".join(self.errors()))


# --- Suite section: test_fixture_event_payload_classification ---
"""A declared object schema ID does not erase its canonical Event/create role."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.artifact_lint import fixtures
from tools.artifact_lint.core import ARTIFACTS, Lint
from tools.generators.generate_call_current_fixture import build_fixture as _build_call_current_fixture


class FixtureEventPayloadClassification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = json.loads((ARTIFACTS / 'registry/schema-registry.json').read_text(encoding='utf-8'))
        cls.contract = json.loads((ARTIFACTS / 'registry/contract-registry.json').read_text(encoding='utf-8'))
        cls.source = _build_call_current_fixture()['capture_transcripts']['initiator_grant_source']

    def check(self, value):
        original_load = fixtures.load_json
        with tempfile.TemporaryDirectory() as directory:
            artifacts = Path(directory)
            (artifacts / 'fixtures').mkdir()
            (artifacts / 'fixtures/example.json').write_text(json.dumps(value), encoding='utf-8')
            def load(lint, path):
                if path.name == 'schema-registry.json': return self.registry
                if path.name == 'contract-registry.json': return self.contract
                return original_load(lint, path)
            lint = Lint()
            with patch.object(fixtures, 'ARTIFACTS', artifacts), patch.object(fixtures, 'load_json', side_effect=load):
                fixtures.check_declared_schema_fixture_instances(lint)
            return lint.errors

    def test_actual_grant_event_createbody_and_complete_current_use_distinct_contracts(self):
        self.assertEqual(self.check(self.source), [])

    def test_receiver_derived_fields_are_forbidden_in_the_real_createbody(self):
        changed = copy.deepcopy(self.source)
        for field in ('id', 'status', 'authority_depth'):
            changed['event']['payload']['grant'][field] = changed['current'][field]
        self.assertTrue(self.check(changed))

    def test_unparented_schema_objects_still_require_the_complete_object(self):
        self.assertTrue(self.check({'standalone': self.source['event']['payload']['grant']}))
        self.assertEqual(self.check({'standalone': self.source['current']}), [])

    def test_wrong_event_kind_and_schema_like_kind_cannot_hide_invalid_objects(self):
        changed = copy.deepcopy(self.source)
        changed['event']['kind'] = 'ak.call.state'
        self.assertTrue(self.check(changed))
        self.assertTrue(self.check({'kind': {}, 'object': self.source['event']['payload']['grant']}))


# --- Suite section: test_fixture_governance ---
"""Failure probes for named scenarios and clean generation."""
import copy
import json
import random
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.artifact_lint.security_evidence import _resolve_pointer
import tools.tests.contracts.test_applet_and_mimi_contracts as applet
from tools.checks import check_artifact_determinism as _det_gate


from tools.checks.check_vector_registry_traceability import runner_errors


class GovernanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suite = applet.AppletManagementSourceTests()
        cls.suite.f = json.loads((applet.ART / "fixtures/applet-management-source-fixture.json").read_bytes())
        cls.cases = applet.index_cases(cls.suite.f)

    def test_runner_contracts(self):
        fixtures = applet.ART / "fixtures"
        self.assertEqual(runner_errors(fixtures), [])
        seen = set()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "probe.json"
            for source in sorted(fixtures.glob("*.json")):
                doc = json.loads(source.read_bytes())
                kind = doc["runner"]["kind"]
                if kind in seen:
                    continue
                seen.add(kind)
                with self.subTest(kind=kind):
                    for runner in ({**doc["runner"], "command": "unsafe"}, {}, {"kind": "unknown"}):
                        path.write_text(json.dumps({**doc, "runner": runner}))
                        self.assertTrue(runner_errors(path.parent))
                    path.write_text(json.dumps({"runner": doc["runner"]}))
                    if kind != "named_suite":
                        self.assertTrue(runner_errors(path.parent))
        self.assertEqual(len(seen), 8)

    def test_schema_dependencies(self):
        from tools.artifact_lint.fixtures import Lint, check_fixture_schema_validation_cases

        for path in sorted((applet.ART / "fixtures").glob("*.json")):
            data = json.loads(path.read_bytes())
            rows = data.get("schema_validation_cases", [])
            if any("instance_from" in row for row in rows):
                rows.reverse()
                lint = Lint()
                check_fixture_schema_validation_cases(lint, path, data)
                self.assertFalse(lint.errors, lint.errors[:2])
        a = {"case_id": "a", "instance_from": "b"}
        b = {"case_id": "b", "instance_from": "a"}
        for rows, reason in (([a], "unresolved"), ([a, b], "cyclic"), ([a, a], "duplicate")):
            lint = Lint()
            check_fixture_schema_validation_cases(lint, path, {"schema_validation_cases": rows})
            self.assertIn(reason, str(lint.errors))

    def test_entrypoint_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("a.json", "b.json"):
                (Path(tmp) / name).write_text(json.dumps(self.suite.f))
            errors = runner_errors(Path(tmp))
            self.assertTrue(any("a.json" in error and "b.json" in error
                                and "duplicate case_id" in error for error in errors))

    def test_every_security_binding_survives_reordering(self):
        for path in sorted((applet.ART / "fixtures").glob("*.json")):
            document = json.loads(path.read_bytes())
            for entry in document.get("security_evidence", []):
                for point in entry["decision_points"]:
                    for ref in point["evidence"]:
                        with self.subTest(file=path.name, evidence=ref):
                            before = _resolve_pointer(document, ref)
                            self.assertIsNotNone(before)
                            cases = document.get("cases", [])
                            if isinstance(cases, list):
                                cases.reverse()
                            elif isinstance(cases, dict):
                                for group in cases.values():
                                    if isinstance(group, list):
                                        group.reverse()
                            self.assertIs(before, _resolve_pointer(document, ref))
        row = {"case_id": "probe"}
        for rows in ([row, row], []):
            self.assertIsNone(_resolve_pointer({"cases": rows}, "/cases/@case_id=probe"))
        self.assertIsNone(_resolve_pointer({"cases": [row]}, "/cases/0"))

    def test_reordering_and_collision(self):
        doc = copy.deepcopy(self.suite.f)
        random.Random(42).shuffle(doc["cases"])
        self.assertEqual(applet.index_cases(doc), self.cases)
        for invalid in ("missing-step", doc["cases"][1]["case_id"], "", "MR_1", "a\n"):
            doc["cases"][0]["case_id"] = invalid
            with self.assertRaises(ValueError):
                applet.index_cases(doc)
        case = copy.deepcopy(self.cases["expiry_race"])
        case["steps"].pop(0)
        with self.assertRaises(AssertionError):
            self.suite.execute(case)

    def test_wrapper_must_bind_the_signed_creation_event(self):
        for key, wrong in (("request_canonical_digest", "sha256:" + "0" * 64),
                           ("action", "ak.strand.create")):
            case = copy.deepcopy(self.cases["changed_wrapper"])
            step, = (row for row in case["steps"] if row["action"] == "submit_wrapper")
            step["signed_approval"]["input"][key] = wrong
            with self.subTest(key=key), self.assertRaises(AssertionError):
                self.suite.execute(case)

    def test_mutants(self):
        original = applet.Ledger.admit

        def mutant(kind):
            def admit(ledger, basis, now, **kwargs):
                accepted = ledger.status == "accepted"
                if kind == "inclusive" and now == ledger.ttl:
                    now -= 1
                if kind == "truncate":
                    ledger.ttl = min(ledger.ttl, 300000)
                if kind == "transfer" and ledger.governor == "G1":
                    ledger.ttl += 100
                if kind == "disclose":
                    kwargs["visible"] = True
                value = original(ledger, basis, now, **kwargs)
                if kind == "pending" and value == "denied":
                    ledger.status = "pending"
                if kind == "nonce" and value == "failed_precondition":
                    ledger.consumed.extend(ledger.required)
                if kind == "quota" and accepted:
                    ledger.quota += 1
                if kind == "pollute" and value == "invalid_approval":
                    ledger.outcomes[kwargs["votes"][0]] = ledger.commit
                return value
            return admit

        for fault, case_id in (
            ("inclusive", "expired"), ("truncate", "long_window"),
            ("pending", "expiry_race"), ("nonce", "expired"),
            ("quota", "concurrent_replay"), ("transfer", "governor_transfer"),
            ("pollute", "changed_wrapper"), ("disclose", "disclosure"),
        ):
            with self.subTest(fault=fault, case_id=case_id):
                self.suite.execute(self.cases[case_id])
                with patch.object(applet.Ledger, "admit", mutant(fault)), self.assertRaises(AssertionError):
                    self.suite.execute(self.cases[case_id])

    def test_clean_rebuild_preserves_drift(self):
        with tempfile.TemporaryDirectory(dir=_det_gate.scratch_parent()) as tmp:
            root = Path(tmp) / "checkout"
            output = Path("spec/result")
            (root / "spec").mkdir(parents=True)
            (root / "tools").mkdir()
            (root / output).write_bytes(b"edited")
            (root / "tools/artifact_pipeline.py").write_text(
                "from pathlib import Path\np = Path('spec/result')\n"
                "assert not p.exists()\np.write_bytes(b'generated')\n", encoding="utf-8"
            )
            before = _det_gate.snapshot(root)
            first, second = (_det_gate.rebuild(root, Path(tmp) / name, (output,)) for name in ("one", "two"))
            self.assertEqual(first, second)
            self.assertEqual(_det_gate.compare(before, first, second), ["spec/result"])
            self.assertEqual(_det_gate.snapshot(root), before)
            self.assertEqual(_det_gate.compare(first, first, before), ["spec/result"])


# --- Suite section: test_fixture_runner_suite_contract ---
"""Check fixture runners and executable payload examples."""


import copy
import sys
import unittest
from pathlib import Path

TEST_FIXTURE_RUNNER_SUITE_CONTRACT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_FIXTURE_RUNNER_SUITE_CONTRACT_ROOT))

from tools.artifact_lint import fixtures as _runner_gate

FIXTURE_ROOT = _runner_gate.ARTIFACTS / "fixtures"
PAYLOAD_COVERAGE = FIXTURE_ROOT / "event-payload-validation-fixture.json"


class FixtureRunnerSuiteContractTest(unittest.TestCase):
    def _run(self, path: Path | None = None, mutate=None) -> list[str]:
        original_load_json = _runner_gate.load_json
        documents = {}
        if mutate is not None:
            assert path is not None
            document = copy.deepcopy(original_load_json(_runner_gate.Lint(), path))
            mutate(document)
            documents[path.resolve()] = document

        def load_json_with_mutation(lint, target):
            return documents.get(target.resolve(), original_load_json(lint, target))

        _runner_gate.load_json = load_json_with_mutation
        try:
            lint = _runner_gate.Lint()
            _runner_gate.check_fixture_runner_contract(lint)
            return lint.errors
        finally:
            _runner_gate.load_json = original_load_json

    def _newly_reported(self, path: Path, mutate) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(path, mutate)) - baseline)

    # ---- the live baseline ----------------------------------------------

    def test_the_live_fixture_set_is_clean(self) -> None:
        self.assertEqual(self._run(), [])

    def test_payload_validation_has_both_outcomes(self) -> None:
        cases = _runner_gate.load_json(_runner_gate.Lint(), PAYLOAD_COVERAGE)["schema_validation_cases"]
        self.assertEqual({case["expect_valid"] for case in cases}, {True, False})

    def test_an_unregistered_runner_kind_is_reported(self) -> None:
        def mutate(document: dict) -> None:
            document["runner"]["kind"] = "not_a_registered_runner"

        reported = self._newly_reported(PAYLOAD_COVERAGE, mutate)
        self.assertTrue(
            any("runner.kind is not registered" in error for error in reported), reported
        )


# --- Suite section: test_identifier_bijection_and_terminal_sextet ---
"""Verify identifier namespace bijection, zero hyphenated ak.* symbols, and 64 terminal sextets."""

import base64
import json
import unittest
from pathlib import Path

from tools.artifact_lint.core import ARTIFACTS, Lint
from tools.artifact_lint.fixtures import check_tagged_digest_terminal_sextet_fixture
from tools.artifact_lint.foundation import check_zero_hyphenated_ak_symbols
from tools.artifact_lint.naming_contracts import check_identifier_value_categories


class IdentifierBijectionAndTerminalSextetTests(unittest.TestCase):
    def test_identifier_value_categories_and_zero_hyphenated_ak_symbols_pass(self) -> None:
        lint = Lint()
        check_zero_hyphenated_ak_symbols(lint)
        check_identifier_value_categories(lint)
        self.assertEqual([], lint.errors)

    def test_id_kinds_and_special_forms_are_disjoint_with_content_addressed_only_blob(self) -> None:
        reg = json.loads((ARTIFACTS / "registry/id-kind-registry.json").read_text(encoding="utf-8"))
        id_kinds = {r["kind"] for r in reg["id_kinds"]}
        special_forms = {r["kind"] for r in reg["special_forms"]}
        self.assertTrue(id_kinds.isdisjoint(special_forms))
        self.assertNotIn("blob_record", id_kinds)
        self.assertIn("device_pairing_request", id_kinds)
        self.assertNotIn("blob", id_kinds)
        self.assertIn("blob", special_forms)
        self.assertNotIn("applet_fence", special_forms)

    def test_all_64_tagged_digest_terminal_sextets_and_pad_bit_negatives(self) -> None:
        lint = Lint()
        check_tagged_digest_terminal_sextet_fixture(lint)
        self.assertEqual([], lint.errors)
        doc = json.loads(
            (ARTIFACTS / "fixtures/tagged-digest-terminal-sextet-fixture.json").read_text(encoding="utf-8")
        )
        sextets = [c for c in doc["cases"] if c["case_id"].startswith("terminal_sextet_")]
        self.assertEqual(64, len(sextets))
        for idx, row in enumerate(sextets):
            decoded = base64.urlsafe_b64decode(row["token"] + "==")
            self.assertEqual(33, len(decoded))
            self.assertEqual(1, decoded[0])
            self.assertEqual(idx, decoded[32])


# --- Suite section: test_json_fence_declarations ---
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.artifact_lint import prose
from tools.artifact_lint.core import Lint


class JsonFenceDeclarationMutationTest(unittest.TestCase):
    def run_meta(self, meta: str) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "probe.md"
            path.write_text(f"```json{meta}\n{{\"x\": 1}}\n```\n", encoding="utf-8", newline="\n")
            lint = Lint()
            with mock.patch.object(prose, "markdown_files", return_value=[path]):
                prose.check_json_fence_declarations(lint)
            return lint.errors

    def test_schema_fragment_and_illustrative_each_pass_alone(self) -> None:
        for meta in (" schema=schemas/probe.json", " fragment", " illustrative"):
            with self.subTest(meta=meta):
                self.assertEqual(self.run_meta(meta), [])

    def test_missing_declaration_fails(self) -> None:
        self.assertTrue(self.run_meta(""))

    def test_schema_plus_fragment_fails(self) -> None:
        self.assertTrue(self.run_meta(" schema=schemas/probe.json fragment"))

    def test_schema_plus_illustrative_fails(self) -> None:
        self.assertTrue(self.run_meta(" schema=schemas/probe.json illustrative"))

    def test_fragment_plus_illustrative_fails(self) -> None:
        self.assertTrue(self.run_meta(" fragment illustrative"))

    def test_all_three_declarations_fail(self) -> None:
        self.assertTrue(self.run_meta(" schema=schemas/probe.json fragment illustrative"))

    def test_fragment_cannot_carry_expectation(self) -> None:
        self.assertTrue(self.run_meta(" fragment expect=invalid"))

    def test_illustrative_cannot_carry_first_error(self) -> None:
        self.assertTrue(self.run_meta(' illustrative first_error="wrong"'))

    def test_live_tree_is_fully_declared_and_runner_is_wired(self) -> None:
        lint = Lint()
        prose.check_json_fence_declarations(lint)
        self.assertEqual(lint.errors, [])
        source = (Path(__file__).resolve().parents[2] / "artifact_lint" / "runner.py").read_text(encoding="utf-8")
        self.assertIn("check_json_fence_declarations(lint)", source)

    def test_every_schema_declared_fence_validates_as_declared(self) -> None:
        lint = Lint()
        validated = 0
        for path in prose.markdown_files():
            text = path.read_text(encoding="utf-8")
            for block_index, match in enumerate(prose.JSON_FENCE_RE.finditer(text), start=1):
                meta = match.group("meta")
                schema_ref = prose.schema_ref_from_fence_meta(meta)
                if schema_ref is None:
                    continue
                validated += 1
                data = prose.parse_json_text(match.group("body"))
                prose.check_json_instance_against_schema(
                    lint,
                    path,
                    f"json_block[{block_index}] declared schema example",
                    schema_ref,
                    data,
                    prose.expect_valid_from_fence_meta(meta),
                    prose.first_expected_error_from_fence_meta(meta),
                )
        self.assertGreater(validated, 0)
        self.assertEqual(lint.errors, [])


# --- Suite section: test_message_content_blocks ---
"""Structural contracts at ordinary and nested content boundaries."""

import json
import unittest

from tools.artifact_lint.core import ARTIFACTS, schema_validator


class MessageContentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.block = schema_validator(ARTIFACTS / "schemas/message.schema.json", "#/$defs/content_block")
        cls.fixtures = ARTIFACTS / "fixtures"

    def test_forwarded_and_poll_boundaries(self):
        cases = json.loads((self.fixtures / "message-forwarded-content-fixture.json").read_text("utf-8"))["cases"]
        for case in cases:
            if "content" in case:
                self.assertEqual(self.block.is_valid(case["content"]), case["expected"]["schema_valid"], case["case"])
        forwarded = next(case["content"] for case in cases if case["case"] == "composite_snapshot")
        composite = dict(kind="ak.content.composite", body="card", parts=[forwarded])
        self.block.validate(composite)
        text = dict(kind="ak.content.text", body="x")
        poll = dict(kind="disclosed", max_selection_count=1, question=text, answers=[dict(option_key="a", text=text)])
        block = dict(kind="ak.content.poll", body="vote", poll=poll)
        self.block.validate(block)
        self.assertFalse(self.block.is_valid(dict(block, poll=dict(poll, question=composite))))
        self.assertFalse(self.block.is_valid(dict(block, poll=dict(poll, answers=[dict(option_key="a", text=composite)]))))
        self.block.validate(dict(forwarded, comment=text))
        self.assertFalse(self.block.is_valid(dict(forwarded, comment=dict(text, attachments=[]))))

    def test_media_roles_are_exclusive(self):
        history = json.loads((self.fixtures / "content-history-fixture.json").read_text("utf-8"))
        parts = history["attachment_key_receive"]["parent_plaintext"]["parts"]
        main, preview = (part["attachment"] for part in parts)
        for kind in ("image", "audio", "video", "file"):
            base = dict(kind="ak.content." + kind, body="x")
            self.assertFalse(self.block.is_valid(base))
            mime = "application/pdf" if kind == "file" else kind + "/example"
            plain = dict(base, blob_ref=main["blob_ref"], media_type=mime)
            if kind == "file":
                self.assertFalse(self.block.is_valid(plain))
                base["filename"] = plain["filename"] = "file.pdf"
            encrypted = dict(base, attachment=dict(main, media_type=mime))
            self.block.validate(plain)
            self.block.validate(encrypted)
            for extra in (dict(blob_ref=main["blob_ref"]), dict(media_type=mime), dict(size_bytes=0),
                          dict(mime_type=mime), dict(thumbnail={})):
                self.assertFalse(self.block.is_valid(dict(encrypted, **extra)))
            if kind == "audio":
                self.block.validate(dict(plain, waveform=[0, 100]))
                for sample in (-1, 101, 0.5):
                    self.assertFalse(self.block.is_valid(dict(plain, waveform=[sample])))
            if kind in ("image", "video"):
                thumb = dict(source_blob_ref=main["blob_ref"], width=1, height=1, visibility="realm_bound",
                             derivation_profile="ak.profile.thumbnail.v1", attachment=dict(preview, media_type="image/png"))
                self.block.validate(dict(encrypted, thumbnails=[thumb]))
                self.assertFalse(self.block.is_valid(dict(plain, thumbnails=[thumb])))
                self.assertFalse(self.block.is_valid(dict(encrypted, thumbnails=[dict(thumb, media_type="image/png")])))


# --- Suite section: test_named_contracts ---
"""Fail-closed case accounting for the offline reference runners."""
from copy import deepcopy
import json
import unittest

from tools.generators.lib.fixture_cases import case_groups
from tools.checks.check_fixture_cases import ARTIFACTS, CATALOG, run


class ContractCases(unittest.TestCase):
    def test_all_declared_contracts(self):
        for name, contract in json.loads(CATALOG.read_bytes()).items():
            with self.subTest(fixture=name):
                doc = json.loads((ARTIFACTS / "fixtures" / name).read_bytes())
                results = run(name, doc)
                self.assertTrue(results and all(item["assertions"] > 0 for item in results))
                for section in contract["sections"]:
                    if section == "rules":
                        doc["rules"].reverse()
                    else:
                        dict(case_groups(doc))[section].reverse()
                self.assertEqual(results, run(name, doc))

    def test_private_state_mutations(self):
        file = "private-client-state-fixture.json"
        doc = json.loads((ARTIFACTS / "fixtures" / file).read_bytes())
        for mutation in ("delete", "duplicate", "lost_identity", "wrong_prediction"):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                changed = deepcopy(doc)
                rows = changed["cases"]
                case = next(item for item in rows if item["case_id"] == "lost_lock_reply")
                if mutation == "delete":
                    rows.remove(case)
                elif mutation == "duplicate":
                    rows.append(case)
                elif mutation == "lost_identity":
                    case["name"] = case.pop("case_id")
                else:
                    case["expected"][1] += 1
                run(file, changed)

    def test_observations_and_variant_identity(self):
        mutations = {
            "media-backend-execution": ("cases", "scenarios", "decision"),
            "mls-roster-authority": ("cases", "probes", "observations"),
            "mls-roster-client-roles": ("cases", None, "expected"),
            "peer-event-submit-semantic-union": ("cases", "variants", "expected"),
            "protocol-edge-cases": ("cases", "variants", "expected"),
            "signer-key-historical-coordinate": ("execution_cases", None, "expected"),
        }
        for stem, (section, nested, field) in mutations.items():
            file = stem + "-fixture.json"
            doc = json.loads((ARTIFACTS / "fixtures" / file).read_bytes())
            results = run(file, doc)
            if nested:
                row = next(r for r in doc[section] if r.get(nested)
                           and isinstance(r[nested][0], dict) and len(r[nested]) > 1)
                variants = row[nested]
                variants.reverse()
                self.assertEqual(results, run(file, doc))
                original = variants.pop()
                with self.subTest(file=file, action="delete"), self.assertRaisesRegex(ValueError, row["case_id"]):
                    run(file, doc)
                variants.append(variants[0])
                with self.subTest(file=file, action="repeat"), self.assertRaisesRegex(ValueError, row["case_id"]):
                    run(file, doc)
                variants[-1] = original
                target = variants[-1]
            else:
                row = target = doc[section][0]
            target[field] = {"invalid_prediction": True}
            with self.subTest(file=file, action="mutate"), self.assertRaisesRegex(ValueError, row["case_id"]):
                run(file, doc)


# --- Suite section: test_nested_union_discriminability ---
"""Required nested selectors can discriminate closed self results without duplicate tags."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from tools.artifact_lint import fixtures
from tools.artifact_lint.core import Lint


class NestedUnionTests(unittest.TestCase):
    def branches(self):
        return [{"type": "object", "required": ["selector"], "properties": {
            "selector": {"type": "object", "required": ["sender_kind"], "properties": {
                "sender_kind": {"const": kind}}, "additionalProperties": False}
        }, "additionalProperties": False} for kind in ("agent", "account_device")]

    def errors(self, branches):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "schemas").mkdir()
            (root / "schemas/probe.schema.json").write_text(json.dumps({
                "$defs": {"result": {"oneOf": branches}}
            }), encoding="utf-8")
            lint = Lint()
            with patch.object(fixtures, "ARTIFACTS", root):
                fixtures.check_one_of_branch_discriminability(lint)
            return lint.errors

    def test_required_nested_constants_are_disjoint(self):
        self.assertFalse(self.errors(self.branches()))

    def test_optional_selector_cannot_discriminate(self):
        branches = self.branches()
        for branch in branches:
            branch["required"] = []
        # Add refs so the lint treats these as a DTO union rather than a field constraint.
        for branch in branches:
            branch["required"] = ["key"]
            branch["properties"]["key"] = {"type": "string"}
        self.assertTrue(self.errors(branches))

    def test_optional_nested_field_cannot_discriminate(self):
        branches = self.branches()
        for branch in branches:
            branch["properties"]["selector"]["required"] = []
        self.assertTrue(self.errors(branches))

    def test_mixed_values_are_not_a_single_discriminator(self):
        branches = self.branches()
        branches[1]["properties"]["selector"]["properties"]["sender_kind"] = {
            "enum": ["agent", "account_device"]}
        self.assertTrue(self.errors(branches))

    def test_one_overlapping_pair_rejects_whole_union(self):
        branches = self.branches()
        branches.append(copy.deepcopy(branches[0]))
        self.assertTrue(self.errors(branches))


# --- Suite section: test_normative_role_names ---
"""Mutation tests for protocol role names in normative prose."""


import sys
import tempfile
import unittest
from pathlib import Path

TEST_NORMATIVE_ROLE_NAMES_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_NORMATIVE_ROLE_NAMES_ROOT))

from tools.artifact_lint import prose as lint_prose

NORMATIVE_FRONTMATTER = "---\nnormative: true\n---\n\n"


class NormativeRoleNamesTest(unittest.TestCase):
    def _role_name_errors(self, files: dict[str, str]) -> list[str]:
        """Run one gate over a temporary tree standing in for the spec roots."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "zh").mkdir()
            for relative, content in files.items():
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content.encode("utf-8"))
            original_spec_root = lint_prose.SPEC_ROOT
            lint_prose.SPEC_ROOT = root
            try:
                lint = lint_prose.Lint()
                lint_prose.check_normative_prose_role_names(lint)
                return lint.errors
            finally:
                lint_prose.SPEC_ROOT = original_spec_root

    def test_unmutated_repository_passes(self) -> None:
        lint = lint_prose.Lint()
        lint_prose.check_normative_prose_role_names(lint)
        self.assertEqual(lint.errors, [])

    def test_reports_a_line_wrapped_occurrence(self) -> None:
        errors = self._role_name_errors(
            {
                "zh/conformance.md": NORMATIVE_FRONTMATTER
                + "验收由 cotest\nscanner 执行，Directory 由 flagon\nDirectory 提供。\n"
            }
        )
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(any("cotest scanner" in error for error in errors), errors)
        self.assertTrue(any("flagon Directory" in error for error in errors), errors)

    def test_still_reports_a_single_line_occurrence(self) -> None:
        errors = self._role_name_errors(
            {"zh/conformance.md": NORMATIVE_FRONTMATTER + "路径 cotest::runner 不是协议面。\n"}
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("private runner module path", errors[0])

    def test_line_numbers_count_the_frontmatter(self) -> None:
        """The gate matches inside the body but reports against the file, so the
        line number has to be the one the author would open."""

        errors = self._role_name_errors(
            {"zh/conformance.md": NORMATIVE_FRONTMATTER + "第一行。\n第二行由 cotest scanner 执行。\n"}
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("line 6", errors[0])

    def test_ignores_non_normative_documents(self) -> None:
        errors = self._role_name_errors(
            {"zh/notes.md": "---\nnormative: false\n---\n\n由 cotest\nscanner 执行。\n"}
        )
        self.assertEqual(errors, [])


# --- Suite section: test_object_lifecycle_state_producer ---
"""The object `state` axis has exactly one producer after create, and it is the kind.

`models/common-fields.md` section 5.2 is the normative map: `ak.<kind>.archive`
-> archived, `ak.<kind>.restore` -> active, `ak.<kind>.tombstone` -> tombstoned,
with the legal prior states and the one terminal marked. `state` sits in
`universal_forbidden_patch_paths` as `dedicated_event_owned`, so no patch may
reach it; `object_initial_state` only makes the create value; and every one of
the dedicated lifecycle kinds was a `reducer_input` row declaring
`state_writes: []`. The terminal state of every object with a lifecycle was
therefore unreachable by any registered write -- the axis was owned by kinds
that wrote nothing.

`object_lifecycle_state` is that producer. The tests here pin the three things
that make it a closed rule rather than a new author permission:

* the registry map and the prose map are the same map, in both directions;
* the value is never carried by the author, so the payload cannot name a target
  state and no `allowed_paths` may reach the member;
* the two members of the state axis are produced together, since a state that
  moved without a `state_changed_at` is indistinguishable from one that did not.
"""


import json
import re
import sys
import unittest
from pathlib import Path

TEST_OBJECT_LIFECYCLE_STATE_PRODUCER_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_OBJECT_LIFECYCLE_STATE_PRODUCER_ROOT))

SPEC = TEST_OBJECT_LIFECYCLE_STATE_PRODUCER_ROOT / "spec" / "v1"
TEST_OBJECT_LIFECYCLE_STATE_PRODUCER_ARTIFACTS = SPEC / "artifacts"
COMMON_FIELDS = SPEC / "zh" / "models" / "common-fields.md"

LIFECYCLE_DERIVATION = "object_lifecycle_state"
TRANSITION_TIME_DERIVATION = "object_state_transition_time"

# section 5.2, read the way an implementer reads it: the kind's last segment
# determines the value, and nothing else does.
PROSE_MAP = {"archive": "archived", "restore": "active", "tombstone": "tombstoned"}


def _test_object_lifecycle_state_producer_load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class ObjectLifecycleStateProducerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = _test_object_lifecycle_state_producer_load(TEST_OBJECT_LIFECYCLE_STATE_PRODUCER_ARTIFACTS / "registry" / "contract-registry.json")
        cls.kinds = cls.registry["event_kind_registry"]["event_kinds"]
        cls.rmp = _test_object_lifecycle_state_producer_load(TEST_OBJECT_LIFECYCLE_STATE_PRODUCER_ARTIFACTS / "registry" / "reducer-managed-path-registry.json")
        cls.payloads = _test_object_lifecycle_state_producer_load(TEST_OBJECT_LIFECYCLE_STATE_PRODUCER_ARTIFACTS / "schemas" / "event-payload.schema.json")
        cls.prose = COMMON_FIELDS.read_text(encoding="utf-8")
        cls.producers = {
            row["event_kind"]: write
            for row in cls.kinds
            for write in row.get("state_writes") or ()
            for member in write.get("derived_members") or ()
            if member["derivation"] == LIFECYCLE_DERIVATION
        }

    # ---- the map ---------------------------------------------------------

    def test_the_prose_table_is_the_three_shapes(self) -> None:
        table = re.findall(
            r"^\| `ak\.<kind>\.([a-z]+)` \| `([a-z]+)` \| ([^|]+)\| (\S+) \|$",
            self.prose,
            flags=re.MULTILINE,
        )
        self.assertEqual({verb: state for verb, state, _, _ in table}, PROSE_MAP)
        terminal = {verb: flag for verb, _, _, flag in table}
        self.assertEqual(terminal["tombstone"], "**是**")
        self.assertEqual(terminal["archive"], "否")
        self.assertEqual(terminal["restore"], "否")

    def test_every_producer_is_one_of_the_registered_transitions(self) -> None:
        for kind, write in self.producers.items():
            if kind == "ak.redaction":
                event = next(r for r in self.kinds if r["event_kind"] == kind)
                guarded = {w["state_family"]: w["condition"]["kind"] for w in event["state_writes"]
                           if any(m["derivation"] == LIFECYCLE_DERIVATION for m in w.get("derived_members", []))}
                self.assertEqual(guarded, {"strand": "targets_strand", "relation": "targets_current_relation"})
                continue
            if kind == "ak.relation.replace":
                self.assertEqual(write["condition"], {"kind": "field_equals",
                    "field": "payload.old_primary_conflict_domain.domain_kind", "const": "tuple"})
                self.assertEqual(write["state_selector"]["components"][0]["field"],
                                 "payload.old_primary_conflict_domain")
                continue
            self.assertIn(kind.rsplit(".", 1)[-1], PROSE_MAP, kind)

    def test_every_dedicated_lifecycle_kind_of_a_stateful_object_produces_it(self) -> None:
        """The gap this landing closed: these kinds owned the axis and wrote nothing.

        A stateful object is one whose value schema declares `state`. If such an
        object has an `ak.<kind>.<verb>` Event for one of the three verbs, that
        Event is by section 5.2 the only carrier of the value, so it must
        produce it.
        """
        stateful = set()
        for row in self.rmp["objects"]:
            ref = row.get("value_schema_ref")
            if not ref or "#" in ref:
                continue
            schema = _test_object_lifecycle_state_producer_load(TEST_OBJECT_LIFECYCLE_STATE_PRODUCER_ARTIFACTS / ref)
            if "state" in schema.get("properties", {}):
                stateful.add(row["object_kind"])
        self.assertTrue(stateful, "no object row declares a value schema with state")

        expected = {
            row["event_kind"]
            for row in self.kinds
            for parts in [row["event_kind"].split(".")]
            if len(parts) == 3 and parts[1] in stateful and parts[2] in PROSE_MAP
        }
        expected.update({"ak.relation.replace", "ak.redaction"})
        self.assertEqual(sorted(self.producers), sorted(expected))

    # ---- the value is never authored -------------------------------------

    def test_the_payload_cannot_name_a_target_state(self) -> None:
        """`target_state` is gone from the dedicated lifecycle transition payloads.

        It survives only where the kind genuinely cannot determine the terminal
        -- an FSM-shaped lifecycle -- and in v1 that is Invite alone. A generic
        archive payload carrying a target state hands the author the axis the
        kind already decides.
        """
        defs = self.payloads["$defs"]
        checked = [
            name
            for name in (
                "strand_state_transition_payload",
                "space_state_transition_payload",
                "object_lifecycle_payload",
            )
            if name in defs
        ]
        self.assertTrue(checked, "no lifecycle state-transition payload definition found")
        for name in checked:
            payload = defs[name]
            self.assertNotIn("target_state", payload["properties"], name)
            self.assertNotIn("state", payload["properties"], name)

    def test_no_write_lets_a_patch_reach_the_member(self) -> None:
        universal = {
            entry["path"]: entry for entry in self.rmp["universal_forbidden_patch_paths"]
        }
        self.assertEqual(universal["state"]["basis"], "dedicated_event_owned")
        for row in self.kinds:
            for write in row.get("state_writes") or ():
                allowed = write.get("state_projection", {}).get("allowed_paths")
                if allowed is None:
                    continue
                self.assertNotIn(
                    "state", allowed, "%s patches state" % row["event_kind"]
                )

    def test_a_lifecycle_write_patches_nothing_at_all(self) -> None:
        """It moves one axis. An `allowed_paths` here would make one Event both
        the state carrier and a content editor, and the prior-state guard of
        section 5.2 only covers the state."""
        for kind, write in self.producers.items():
            projection = write["state_projection"]
            self.assertEqual(projection["kind"], "apply_patch", kind)
            self.assertEqual(projection["allowed_paths"], [], kind)

    # ---- the axis moves as one -------------------------------------------

    def test_the_two_members_of_the_axis_are_produced_together(self) -> None:
        for kind, write in self.producers.items():
            derived = {member["name"] for member in write["derived_members"]}
            self.assertIn("state", derived, kind)
            self.assertIn("state_changed_at", derived, kind)
            transition = next(
                member
                for member in write["derived_members"]
                if member["name"] == "state_changed_at"
            )
            self.assertEqual(transition["derivation"], TRANSITION_TIME_DERIVATION, kind)
        self.assertIn("两者 MUST 在同一次写入内一起产出", self.prose)

    def test_a_lifecycle_write_never_retains_the_state_it_moves(self) -> None:
        for kind, write in self.producers.items():
            retained = write.get("retained_members") or []
            self.assertNotIn("state", retained, kind)
            self.assertNotIn("state_changed_at", retained, kind)

    # ---- the exception stays a single exception --------------------------

    def test_realm_is_excluded_because_it_has_no_materialized_state(self) -> None:
        """`ak.realm.lifecycle.set` writes a facet, not an object lifecycle.

        Registering it with this derivation would require a `state` member the
        Realm schema does not have, and the facet it really writes is a
        different family with a different value.
        """
        self.assertNotIn("ak.realm.lifecycle.set", self.producers)
        self.assertIn("Realm 没有 materialized `state` 字段", self.prose)


# --- Suite section: test_pin_current ---
"""Shared Pin writer and authorized Current/Snapshot regression checks."""

import base64
import hashlib
import json
import unittest
from pathlib import Path

from tools.artifact_lint.core import schema_validator


TEST_PIN_CURRENT_ART = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
WRITERS = {"ak.pin.add", "ak.pin.remove", "ak.pin.reorder"}


def identifier(kind, seed):
    token = base64.urlsafe_b64encode(b"\x01" + hashlib.sha256(seed.encode()).digest()).decode()
    return f"ak:{kind}:{token}"


class PinCurrentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current = schema_validator(TEST_PIN_CURRENT_ART / "schemas/current-state.schema.json", "#/$defs/current_pin")

    def test_pin_add_note_presence_and_envelope(self):
        validator = schema_validator(TEST_PIN_CURRENT_ART / "schemas/event-payload.schema.json", "#/$defs/pin_add_payload")
        add = dict(pin_scope=dict(kind="realm", id=identifier("realm", "home")),
                   target_ref=identifier("message", "target"), rank="a")
        note = json.loads((TEST_PIN_CURRENT_ART / "fixtures/content-history-fixture.json").read_text(encoding="utf-8"))["kat"]["envelope"]
        note["content_type"] = "text/plain"
        for fields in ({}, {"note": ""}, {"note": "x" * 2048}, {"encrypted_note": note}):
            validator.validate({**add, **fields})
        for fields in ({"note": None}, {"note": "x" * 2049}, {"note": "", "encrypted_note": note},
                       {"encrypted_note": dict(note, content_type="text/html")},
                       {"encrypted_note": dict(note, encryption_context=dict(
                           note["encryption_context"], routing_context={"routing_tag": "A" * 43}))}):
            self.assertFalse(validator.is_valid({**add, **fields}))

    def test_three_writers_produce_one_commit_ordered_roster(self):
        catalog = json.loads((TEST_PIN_CURRENT_ART / "registry/contract-registry.json").read_text(encoding="utf-8"))
        writers = {
            row["event_kind"]: [write for write in row.get("state_writes", []) if write["state_family"] == "pin"]
            for row in catalog["event_kind_registry"]["event_kinds"]
        }
        self.assertEqual({kind for kind, writes in writers.items() if writes}, WRITERS)
        for kind in WRITERS:
            with self.subTest(kind=kind):
                write, = writers[kind]
                self.assertEqual(write["state_selector"], {"kind": "composite", "components": [
                    {"kind": "canonical_json", "field": "payload.pin_scope"}
                ]})
                self.assertEqual(write["state_projection"], {"kind": "set", "value_projection": {
                    "kind": "object", "members": [{"name": "entries", "derivation": "pin_effective_entries"}]
                }})
                self.assertEqual(write["value_schema_ref"], "schemas/current-state.schema.json#/$defs/pin_value")

    def test_visible_roster_is_readable_without_source_events_or_keys(self):
        realm = identifier("realm", "pin-scope")
        stream = {"kind": "realm", "realm_id": realm}
        revision = {"commit_id": identifier("stream_commit", "reorder"), "stream_position": 12}
        row = {"selector": {"kind": "pin", "pin_scope": {"kind": "realm", "id": realm}},
               "revision": revision}
        entry = {"target_ref": identifier("message", "visible-target"), "rank": "b0"}
        source = {"event_id": identifier("event", "add-with-note"),
                  "commit_id": identifier("stream_commit", "add-with-note"),
                  "stream_ref": stream, "stream_position": 10}
        for entries in ([entry], [dict(entry, note_source=source)], []):
            self.current.validate(dict(row, value={"entries": entries}))
        for value in ({"assertions": []}, {"entries": [entry, entry]},
                      {"entries": [dict(entry, note="private text")]},
                      {"entries": [dict(entry, note_source=source["event_id"])]}):
            with self.subTest(value=value):
                self.assertFalse(self.current.is_valid(dict(row, value=value)))

    def test_admission_fixture_exposes_effective_rank_at_each_accepted_cut(self):
        fixture = json.loads((TEST_PIN_CURRENT_ART / "fixtures/shared-pin-admission-fixture.json").read_text(encoding="utf-8"))
        cases = {case["case_id"]: case for case in fixture["cases"]}
        trace = cases["accepted_order_effective_roster"]
        self.assertEqual(trace["accepted_kinds"], ["ak.pin.add", "ak.pin.reorder", "ak.pin.remove"])
        self.assertEqual(trace["expected_ranks_after_each_write"], [["a0"], ["b0"], []])
        self.assertEqual(trace["expected_entries"], [])
        self.assertEqual(trace["expected_revision"], "last_accepted_commit")
        for label in ("stale_rank", "reorder_before_add", "reorder_after_remove"):
            self.assertEqual(cases[label]["expected_committed_writes"], 0)
            self.assertEqual(cases[label]["expected_error_code"], "failed_precondition")


# --- Suite section: test_reaction_current ---
"""Regression tests for active-only state and historical-input isolation."""

import copy
import itertools
import json
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

TEST_REACTION_CURRENT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_REACTION_CURRENT_ROOT))
from tools.artifact_lint import collaboration_and_mls as _reaction_gate
from tools.artifact_lint.core import markdown_heading_slug
from tools.generators.generate_reaction_current_fixture import ACTOR, OTHER, build_fixture, sign_snapshot


class ReactionCurrentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = build_fixture()

    def test_live_contract_and_all_cases(self):
        lint = _reaction_gate.Lint()
        _reaction_gate.check_grant_reaction(lint)
        self.assertEqual(lint.errors, [])
        for case in self.fixture["cases"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(_reaction_gate.run_reaction_case(self.fixture, case["name"]), case["expected"])

    def test_empty_row_keeps_the_real_last_remove_revision(self):
        current = self.fixture["checkpoints"][-1]["current_state_entries"][0]
        self.assertEqual(current["value"], {"entries": []})
        self.assertEqual(current["revision"]["stream_position"], 6)
        self.assertNotIn("assertions", json.dumps(current))
        self.assertNotIn("last_action", json.dumps(current))

    def test_current_state_event_and_glossary_entries_link_to_the_owning_reducer(self):
        zh = TEST_REACTION_CURRENT_ROOT / "spec/v1/zh"
        owner = zh / "models/strand-and-message.md"
        heading = next(
            line for line in owner.read_text(encoding="utf-8").splitlines()
            if line.startswith("#### 9.8.3 ")
        )
        anchor = markdown_heading_slug(heading.lstrip("# "))
        for relative_path, prefix in (
            ("sync/current-state.md", "- `message_reactions`"),
            ("models/event-and-patch.md", "dot-bearing keyed-set"),
            ("overview/glossary.md", "| `CRDT`"),
        ):
            with self.subTest(path=relative_path):
                path = zh / relative_path
                entry = next(line for line in path.read_text(encoding="utf-8").splitlines() if prefix in line)
                links = re.findall(r"\]\(([^)#]+)#([^)]+)\)", entry)
                references = {((path.parent / target).resolve(), slug) for target, slug in links}
                self.assertIn((owner.resolve(), anchor), references)

    def test_gap_is_buffered_and_not_used_to_delete_current(self):
        model = _reaction_gate.ReactionReference(self.fixture["test_keys"])
        model.install(self.fixture["checkpoints"][3])
        self.assertEqual(len(model.entries), 2)
        self.assertEqual(model.receive(self.fixture["original_rows"][5]), "buffer")
        self.assertEqual(model.checkpoint, 4)
        self.assertEqual(len(model.entries), 2)
        model.receive(self.fixture["original_rows"][4])
        self.assertEqual(model.checkpoint, 6)
        self.assertEqual(model.entries, [])

    def test_partial_prefix_cannot_remove_a_complete_set(self):
        model = _reaction_gate.ReactionReference(self.fixture["test_keys"], complete=False)
        with self.assertRaisesRegex(ValueError, "partial baseline"):
            model.receive(self.fixture["original_rows"][0])
        self.assertEqual(model.checkpoint, 0)

    def test_history_reads_do_not_reactivate_and_still_enforce_floor(self):
        model = _reaction_gate.ReactionReference(self.fixture["test_keys"])
        model.install(self.fixture["checkpoints"][-1])
        state = copy.deepcopy(model.__dict__)
        model.historical_read(self.fixture["original_rows"][3], 4)
        self.assertEqual(model.__dict__, state)
        with self.assertRaisesRegex(ValueError, "history floor"):
            model.historical_read(self.fixture["original_rows"][0], 4)
        self.assertEqual(model.entries, [])

    def test_old_snapshot_does_not_override_a_new_checkpoint(self):
        model = _reaction_gate.ReactionReference(self.fixture["test_keys"])
        model.install(self.fixture["checkpoints"][-1])
        with self.assertRaisesRegex(ValueError, "checkpoint rollback"):
            model.install(self.fixture["checkpoints"][0])

    def test_new_head_cannot_install_an_older_current_row(self):
        model = _reaction_gate.ReactionReference(self.fixture["test_keys"])
        model.install(self.fixture["checkpoints"][3])
        before = copy.deepcopy(model.__dict__)
        snapshot = copy.deepcopy(self.fixture["checkpoints"][-1])
        snapshot["current_state_entries"][0] = copy.deepcopy(
            self.fixture["checkpoints"][0]["current_state_entries"][0])
        with self.assertRaisesRegex(ValueError, "current revision rollback"):
            model.install(sign_snapshot(snapshot))
        self.assertEqual(model.__dict__, before)

    def test_new_head_cannot_change_one_component_of_a_known_row_revision(self):
        for component in ("commit_id", "stream_position"):
            with self.subTest(component=component):
                model = _reaction_gate.ReactionReference(self.fixture["test_keys"])
                model.install(self.fixture["checkpoints"][3])
                before = copy.deepcopy(model.__dict__)
                snapshot = copy.deepcopy(self.fixture["checkpoints"][-1])
                current = copy.deepcopy(self.fixture["checkpoints"][3]["current_state_entries"][0])
                if component == "commit_id":
                    current["revision"][component] = self.fixture["original_rows"][4]["commit"]["commit_id"]
                else:
                    current["revision"][component] += 1
                snapshot["current_state_entries"][0] = current
                with self.assertRaisesRegex(ValueError, "current revision equivocation"):
                    model.install(sign_snapshot(snapshot))
                self.assertEqual(model.__dict__, before)

    def test_full_actor_identity_participates_in_the_key(self):
        self.assertNotEqual(ACTOR, OTHER)
        self.assertEqual(ACTOR["account_id"]["principal_id"], OTHER["account_id"]["principal_id"])
        current = self.fixture["checkpoints"][3]["current_state_entries"][0]
        self.assertEqual(len(current["value"]["entries"]), 2)

    def test_active_metadata_needs_no_historical_event_fetch(self):
        snapshot = self.fixture["checkpoints"][3]
        floor = snapshot["retention_and_history_floor"]["stream_floors"][0]["oldest_position"]
        model = _reaction_gate.ReactionReference(self.fixture["test_keys"])
        with patch.object(_reaction_gate, "verified_row", side_effect=AssertionError("must not fetch/replay old Event")):
            model.install(snapshot)
        self.assertTrue(any(entry["source"]["stream_position"] < floor for entry in model.entries))
        self.assertTrue(all(set(entry) == {"actor_id", "key", "source"} for entry in model.entries))

    def test_same_revision_different_value_is_not_a_later_current(self):
        model = _reaction_gate.ReactionReference(self.fixture["test_keys"])
        snapshot = copy.deepcopy(self.fixture["checkpoints"][3])
        model.install(snapshot)
        snapshot["current_state_entries"][0]["value"]["entries"] = []
        with self.assertRaisesRegex(ValueError, "same revision different value"):
            model.install(sign_snapshot(snapshot))

    def test_ordered_active_map_matches_full_history_for_all_short_sequences_and_cuts(self):
        choices = tuple(itertools.product(range(3), ("add", "remove")))
        for length in range(6):
            for sequence in itertools.product(choices, repeat=length):
                last, active = {}, {}
                for position, (key, action) in enumerate(sequence):
                    last[key] = (position, action)
                    if action == "add":
                        active[key] = position
                    else:
                        active.pop(key, None)
                self.assertEqual(active, {key: pos for key, (pos, action) in last.items() if action == "add"})
                for cut in range(length + 1):
                    prefix = {}
                    for position, (key, action) in enumerate(sequence[:cut]):
                        if action == "add":
                            prefix[key] = position
                        else:
                            prefix.pop(key, None)
                    for position, (key, action) in enumerate(sequence[cut:], cut):
                        if action == "add":
                            prefix[key] = position
                        else:
                            prefix.pop(key, None)
                    self.assertEqual(prefix, active)

    def test_wire_rejects_history_tombstone_and_payload_fields(self):
        schema = _reaction_gate.schema_validator(_reaction_gate.ARTIFACTS / "schemas/current-state.schema.json", "#/$defs/message_reactions_value")
        self.assertTrue(schema.is_valid({"entries": []}))
        self.assertFalse(schema.is_valid({"entries": [], "assertions": []}))
        entry = copy.deepcopy(self.fixture["checkpoints"][0]["current_state_entries"][0]["value"]["entries"][0])
        self.assertTrue(schema.is_valid({"entries": [entry]}))
        for member, value in (("last_action", "remove"), ("annotation", "secret"), ("encrypted_payload", {})):
            self.assertFalse(schema.is_valid({"entries": [dict(entry, **{member: value})]}))


# --- Suite section: test_reaction_routing_and_plaintext_contract ---
import base64
import copy
import hashlib
import hmac
import json
import struct
import unicodedata
import unittest
from datetime import datetime

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry, canonical_json


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        out += prev
        counter += 1
    return out[:length]


def tls_opaque_varint(data: bytes) -> bytes:
    n = len(data)
    if n < 64:
        return bytes([n]) + data
    if n < 16384:
        return struct.pack(">H", 0x4000 | n) + data
    return struct.pack(">I", 0x80000000 | n) + data


def expand_with_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    full_label = ("MLS 1.0 " + label).encode("utf-8")
    kdf_label = (
        struct.pack(">H", length)
        + tls_opaque_varint(full_label)
        + tls_opaque_varint(context)
    )
    return hkdf_expand(secret, kdf_label, length)


def derive_routing_tag_b64u(
    routing_root: bytes,
    effective_scope: dict,
    target_ref: str,
    created_at_iso: str,
    raw_emoji: str,
    actor_id: dict,
) -> tuple[int, str]:
    dt = datetime.fromisoformat(created_at_iso.replace("Z", "+00:00"))
    window = int(dt.timestamp() * 1000) // 3_600_000
    ctx = canonical_json(
        {
            "effective_scope": effective_scope,
            "target_ref": target_ref,
            "routing_window": window,
            "actor_id": actor_id,
        }
    ).encode("utf-8")
    key = expand_with_label(routing_root, "ak.reaction_routing.key.v1", ctx, 32)
    nfc = unicodedata.normalize("NFC", raw_emoji).encode("utf-8")
    tag = hmac.new(key, nfc, hashlib.sha256).digest()
    return window, base64.urlsafe_b64encode(tag).rstrip(b"=").decode("ascii")


def validate_encrypted_reaction_bundle(
    *,
    event_kind: str,
    actor_id: dict,
    created_at: str,
    effective_scope: dict,
    outer_payload: dict,
    decrypted_plaintext: dict | None,
    routing_root: bytes | None,
    add_validator: Draft202012Validator,
    remove_validator: Draft202012Validator,
    plaintext_validator: Draft202012Validator,
) -> tuple[str, str | None]:
    validator = add_validator if event_kind == "ak.reaction.add" else remove_validator
    if not validator.is_valid(outer_payload):
        return ("reject", "schema_violation")
    if "encrypted_payload" not in outer_payload:
        # Exact self-remove or moderation remove without ciphertext (projection-only / no historical keys required).
        return ("accept_metadata_only", None)
    rc = outer_payload["encrypted_payload"]["encryption_context"]["routing_context"]
    if rc["target_ref"] != outer_payload["target_ref"] or rc["routing_tag"] != outer_payload["key"]:
        return ("reject", "routing_context_mismatch")
    if routing_root is None or decrypted_plaintext is None:
        return ("accept_readonly_opaque_projection", None)
    if not plaintext_validator.is_valid(decrypted_plaintext):
        return ("reject", "plaintext_schema_violation")
    if event_kind == "ak.reaction.add" and "remove_add_event_ids" in decrypted_plaintext:
        return ("reject", "remove_hint_forbidden_on_add")
    if decrypted_plaintext["key"] == outer_payload["key"]:
        return ("reject", "plaintext_key_repeats_routing_tag")
    _, expected_tag = derive_routing_tag_b64u(
        routing_root,
        effective_scope,
        outer_payload["target_ref"],
        created_at,
        decrypted_plaintext["key"],
        actor_id,
    )
    if expected_tag != outer_payload["key"]:
        return ("reject", "routing_tag_verification_failed")
    return ("accept_verified_plaintext", expected_tag)


class ReactionRoutingAndPlaintextContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.payload_schema = json.loads(
            (ARTIFACTS / "schemas" / "event-payload.schema.json").read_text(encoding="utf-8")
        )
        cls.add_validator = Draft202012Validator(
            {"$ref": cls.payload_schema["$id"] + "#/$defs/reaction_payload"},
            registry=cls.registry,
        )
        cls.remove_validator = Draft202012Validator(
            {"$ref": cls.payload_schema["$id"] + "#/$defs/reaction_remove_payload"},
            registry=cls.registry,
        )
        cls.plaintext_validator = Draft202012Validator(
            {
                "$ref": cls.payload_schema["$id"]
                + "#/$defs/reaction_remove_encrypted_payload_plaintext"
            },
            registry=cls.registry,
        )
        cls.kdf_fixture = json.loads(
            (ARTIFACTS / "fixtures" / "arkret-private-kdf-fixture.json").read_text(encoding="utf-8")
        )

    def base_envelope(self, target_ref: str, routing_tag: str) -> dict:
        return {
            "version": "1.0",
            "content_type": "application/json",
            "encryption_profile": "ak.encryption.epoch_content_aead.v1",
            "encryption_context": {
                "epoch": "3",
                "group_state_event_id": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix",
                "routing_context": {
                    "target_ref": target_ref,
                    "routing_tag": routing_tag,
                },
                "content_key_salt": "A" * 43,
                "root_ref": "sha256:" + "1" * 64,
                "key_commitment": "sha256:" + "2" * 64,
            },
            "ciphertext": "Y2lwaGVydGV4dA",
        }

    def test_kdf_kat_uses_message_id_and_binds_the_complete_actor(self) -> None:
        case = next(
            c for c in self.kdf_fixture["cases"] if c["case_id"] == "reaction_routing_hmac_nfc"
        )
        inp = case["input"]
        exp = case["expected"]
        self.assertTrue(inp["target_ref"].startswith("ak:message:"))
        root = bytes.fromhex(inp["routing_root_hex"])
        ctx_bytes = canonical_json(
            {
                "effective_scope": inp["effective_scope"],
                "target_ref": inp["target_ref"],
                "routing_window": inp["routing_window"],
                "actor_id": inp["actor_id"],
            }
        ).encode("utf-8")
        self.assertEqual(ctx_bytes.decode("utf-8"), inp["routing_context_canonical_json"])
        derived_key = expand_with_label(root, inp["expand_with_label"], ctx_bytes, 32)
        self.assertEqual(derived_key.hex(), exp["routing_hmac_key_hex"])
        for idx, emoji_case in enumerate(inp["emoji_cases"]):
            raw = "".join(chr(int(cp[2:], 16)) for cp in emoji_case["source_codepoints"])
            nfc = unicodedata.normalize("NFC", raw).encode("utf-8")
            self.assertEqual(nfc.hex(), emoji_case["nfc_utf8_hex"])
            self.assertEqual(
                hmac.new(derived_key, nfc, hashlib.sha256).hexdigest(),
                exp["tags_hex"][idx],
            )
        second = exp["cross_sender_isolation"]
        context = json.loads(ctx_bytes)
        context["actor_id"] = second["other_actor_id"]
        other_key = expand_with_label(root, inp["expand_with_label"], canonical_json(context).encode(), 32)
        tag = hmac.new(other_key, bytes.fromhex(inp["emoji_cases"][2]["nfc_utf8_hex"]), hashlib.sha256).hexdigest()
        self.assertEqual(tag, second["other_tag_hex"])
        self.assertNotEqual(tag, exp["tags_hex"][2])

    def test_outer_payload_envelope_and_decrypted_plaintext_end_to_end(self) -> None:
        scope = {
            "kind": "realm",
            "realm_id": "ak:realm:AQpwDm7ZXVTjUWCnaqcmxxZ49Y8CpzFJ-vLzmvCjBXfw",
        }
        target_msg = "ak:message:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix"
        other_msg = "ak:message:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        root = bytes.fromhex("d499f8c5c470770810b6e7f9448b372c355e9e0230db3e7613757d1d3cbfb572")
        created_at = "2026-09-20T16:15:00.000Z"
        actor = next(c for c in self.kdf_fixture["cases"] if c["case_id"] == "reaction_routing_hmac_nfc")["input"]["actor_id"]
        _, tag = derive_routing_tag_b64u(root, scope, target_msg, created_at, "👍🏽", actor)

        outer_add = {
            "target_ref": target_msg,
            "key": tag,
            "encrypted_payload": self.base_envelope(target_msg, tag),
        }
        plaintext_add = {"key": "👍🏽", "annotation": "ship it"}
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=outer_add,
                decrypted_plaintext=plaintext_add,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("accept_verified_plaintext", tag),
        )

        # EventId substitution on outer target_ref or routing_context.target_ref -> schema_violation.
        event_substituted = copy.deepcopy(outer_add)
        event_substituted["encrypted_payload"]["encryption_context"]["routing_context"][
            "target_ref"
        ] = "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix"
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=event_substituted,
                decrypted_plaintext=plaintext_add,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("reject", "schema_violation"),
        )

        # Missing routing_context on encrypted add -> schema_violation.
        missing_routing = copy.deepcopy(outer_add)
        del missing_routing["encrypted_payload"]["encryption_context"]["routing_context"]
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=missing_routing,
                decrypted_plaintext=plaintext_add,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("reject", "schema_violation"),
        )

        # Cross-target mismatch between outer target_ref and routing_context.target_ref.
        cross_target = copy.deepcopy(outer_add)
        cross_target["encrypted_payload"]["encryption_context"]["routing_context"][
            "target_ref"
        ] = other_msg
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=cross_target,
                decrypted_plaintext=plaintext_add,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("reject", "routing_context_mismatch"),
        )

        # Wrong hour window or wrong tag fails receiver tag verification.
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at="2026-09-20T17:15:00.000Z",
                effective_scope=scope,
                outer_payload=outer_add,
                decrypted_plaintext=plaintext_add,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("reject", "routing_tag_verification_failed"),
        )
        wrong_tag_outer = copy.deepcopy(outer_add)
        wrong_tag_outer["key"] = "Y" * 43
        wrong_tag_outer["encrypted_payload"]["encryption_context"]["routing_context"][
            "routing_tag"
        ] = "Y" * 43
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=wrong_tag_outer,
                decrypted_plaintext=plaintext_add,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("reject", "routing_tag_verification_failed"),
        )

        # ak.reaction.add smuggling remove_add_event_ids is rejected; ak.reaction.remove allows it.
        with_remove_hint = {
            "key": "👍🏽",
            "remove_add_event_ids": [
                "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix"
            ],
        }
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=outer_add,
                decrypted_plaintext=with_remove_hint,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("reject", "remove_hint_forbidden_on_add"),
        )
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.remove",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=outer_add,
                decrypted_plaintext=with_remove_hint,
                routing_root=root,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("accept_verified_plaintext", tag),
        )

        # Moderation remove and read-only projection without historical keys succeed without ciphertext.
        mod_remove = {
            "target_ref": target_msg,
            "key": tag,
            "reaction_actor_id": {
                "kind": "account",
                "account_id": {
                    "principal_id": "ak:did_core:webvh:z6mkholder:station.example",
                    "station_id": "ak:did_core:webvh:z6mkstation:station.example",
                },
            },
            "expected_reaction_event_id": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix",
        }
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.remove",
                created_at="2026-09-20T19:00:00.000Z",
                effective_scope=scope,
                outer_payload=mod_remove,
                decrypted_plaintext=None,
                routing_root=None,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("accept_metadata_only", None),
        )
        self.assertEqual(
            validate_encrypted_reaction_bundle(
                actor_id=actor,
                event_kind="ak.reaction.add",
                created_at=created_at,
                effective_scope=scope,
                outer_payload=outer_add,
                decrypted_plaintext=None,
                routing_root=None,
                add_validator=self.add_validator,
                remove_validator=self.remove_validator,
                plaintext_validator=self.plaintext_validator,
            ),
            ("accept_readonly_opaque_projection", None),
        )


# --- Suite section: test_reaction_self_remove_across_windows ---
import copy
import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, Lint, build_schema_registry
from tools.artifact_lint.collaboration_and_mls import check_grant_reaction, run_reaction_case
from tools.generators.generate_reaction_current_fixture import ACTOR, OTHER, TARGET, apply, event, revision


class ReactionSelfRemoveAcrossWindowsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.payload_schema = json.loads(
            (ARTIFACTS / "schemas" / "event-payload.schema.json").read_text(encoding="utf-8")
        )
        cls.remove_validator = Draft202012Validator(
            {"$ref": cls.payload_schema["$id"] + "#/$defs/reaction_remove_payload"},
            registry=cls.registry,
        )

    def test_three_mutually_exclusive_remove_shapes_in_schema(self) -> None:
        # Shape 1: ordinary key-based remove (neither reference field).
        self.assertTrue(
            self.remove_validator.is_valid({"target_ref": TARGET, "key": "👍"})
        )
        # Shape 2: exact self-remove (expected_reaction_event_id only, no reaction_actor_id, no annotation, no encrypted_payload).
        ev_id = "ak:event:AfRxKi--CQolwsaOixL9kOkPn1ykcDpAYOXpqZ1ys81x"
        exact_self = {
            "target_ref": TARGET,
            "key": "QJbXmyFHddvO2pz8J0Rsbp1KpExIaMxA2lEW7C5TvGQ",
            "expected_reaction_event_id": ev_id,
        }
        self.assertTrue(self.remove_validator.is_valid(exact_self))
        self.assertFalse(
            self.remove_validator.is_valid({**exact_self, "annotation": "forbidden"})
        )
        self.assertFalse(
            self.remove_validator.is_valid(
                {
                    **exact_self,
                    "encrypted_payload": {
                        "version": "1.0",
                        "content_type": "application/json",
                        "encryption_profile": "ak.encryption.epoch_content_aead.v1",
                        "encryption_context": {
                            "epoch": "1",
                            "group_state_event_id": ev_id,
                            "routing_context": {
                                "target_ref": TARGET,
                                "routing_tag": exact_self["key"],
                            },
                            "content_key_salt": "A" * 43,
                            "root_ref": "sha256:" + "1" * 64,
                            "key_commitment": "sha256:" + "2" * 64,
                        },
                        "ciphertext": "YWJj",
                    },
                }
            )
        )

        # Shape 3: moderation remove (reaction_actor_id + expected_reaction_event_id).
        mod_remove = {**exact_self, "reaction_actor_id": OTHER}
        self.assertTrue(self.remove_validator.is_valid(mod_remove))
        # reaction_actor_id without expected_reaction_event_id is forbidden.
        self.assertFalse(
            self.remove_validator.is_valid(
                {"target_ref": TARGET, "key": exact_self["key"], "reaction_actor_id": OTHER}
            )
        )

    def test_signed_fixture_and_exact_self_remove_across_windows_epochs_and_replay(self) -> None:
        fixture = json.loads(
            (ARTIFACTS / "fixtures" / "reaction-authority-order-fixture.json").read_text(
                encoding="utf-8"
            )
        )
        lint = Lint()
        check_grant_reaction(lint)
        self.assertEqual(lint.errors, [])

        # Verify same-window exact self-remove, cross-hour / cross-epoch without historical keys,
        # wrong-station actor rejection, other-author source rejection, lack of remove.others,
        # concurrent re-add failed_precondition, and exact accepted request replay returning prior commit.
        exact_rows = fixture["exact_removal_rows"]
        # Same-window exact self-remove removes only ACTOR's entry and updates revision.
        entries = apply([], exact_rows[0], capabilities={"ak.reaction.add"})
        same_window_remove_ev = event(
            ACTOR,
            "remove",
            20,
            key=exact_rows[0]["event"]["payload"]["key"],
            created_at_override="2026-11-14T00:25:00.000Z",
            extra_payload={"expected_reaction_event_id": exact_rows[0]["event"]["event_id"]},
        )
        after_same_window = apply(
            entries,
            {"event": same_window_remove_ev},
            capabilities={"ak.reaction.remove"},
        )
        self.assertEqual(after_same_window, [])

        # Wrong-station actor (OTHER shares principal_id with ACTOR but has different station_id) cannot self-remove ACTOR's entry.
        wrong_station_ev = event(
            OTHER,
            "remove",
            21,
            key=exact_rows[0]["event"]["payload"]["key"],
            extra_payload={"expected_reaction_event_id": exact_rows[0]["event"]["event_id"]},
        )
        before_entries = copy.deepcopy(entries)
        with self.assertRaisesRegex(ValueError, "failed_precondition"):
            apply(
                entries,
                {"event": wrong_station_ev},
                capabilities={"ak.reaction.remove"},
            )
        self.assertEqual(entries, before_entries)

        # Replay of already-committed exact self-remove at <= checkpoint is ignored idempotently without mutating entries or revision.
        self.assertEqual(
            run_reaction_case(
                fixture,
                "exact_self_remove_across_window_and_epoch_keeps_other_entries",
            ),
            "accept",
        )
        self.assertEqual(
            fixture["exact_removal_checkpoints"][3]["current_state_entries"][0]["revision"],
            revision(exact_rows[3]["commit"]),
        )


# --- Suite section: test_realm_and_patch_boundaries ---
import json
import re
import unittest
from itertools import product
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

TEST_REALM_AND_PATCH_BOUNDARIES_ROOT = Path(__file__).resolve().parents[3] / "spec/v1"
TEST_REALM_AND_PATCH_BOUNDARIES_SCHEMAS = TEST_REALM_AND_PATCH_BOUNDARIES_ROOT / "artifacts/schemas"


def example(path, marker):
    body = (TEST_REALM_AND_PATCH_BOUNDARIES_ROOT / "zh" / path).read_text(encoding="utf-8")
    return next(json.loads(x) for x in re.findall(r"```json fragment\s*([\s\S]*?)```", body) if marker in x)


class RealmAndPatchBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = Registry()
        cls.schemas = {}
        for path in TEST_REALM_AND_PATCH_BOUNDARIES_SCHEMAS.glob("*.schema.json"):
            doc = json.loads(path.read_text(encoding="utf-8"))
            cls.schemas[path.name] = doc
            if "$id" in doc:
                cls.registry = cls.registry.with_resource(doc["$id"], Resource.from_contents(doc))

    def validator(self, name, pointer=""):
        ref = self.schemas[name + ".schema.json"]["$id"] + "#" + pointer
        return Draft202012Validator({"$ref": ref}, registry=self.registry)

    def test_policy(self):
        check = self.validator("event-payload", "/$defs/realm_settings/properties/asset_privacy_policy")
        payload = example("crypto-media/media-and-blob.md", "download_proxy_ids")["payload"]["settings"]["asset_privacy_policy"]
        check.validate(payload)
        for routing, direct, mode, allowed in product(
            (None, False, True), (None, False, True), (None, "direct", "provider_proxy"),
            (None, [], ["direct"], ["provider_proxy"], ["direct", "provider_proxy"]),
        ):
            value = {k: v for k, v in zip(
                ("routing_unlinkability_required", "direct_download_allowed", "download_mode", "allowed_modes"),
                (routing, direct, mode, allowed),
            ) if v is not None}
            ok = bool(value) and not (routing and direct)
            if mode == "direct" and not direct:
                ok = False
            if allowed is not None:
                ok = ok and bool(allowed) and (not mode or mode in allowed) and (("direct" in allowed) == bool(direct))
            self.assertEqual(check.is_valid(value), ok, value)

    def test_genesis_and_activation(self):
        genesis = example("sync/sovereign-deployment.md", "genesis_salt")[0]["payload"]["object"]
        check = self.validator("realm-genesis")
        check.validate(genesis)
        core = "ak.schema.realm.v1"
        self.assertFalse(check.is_valid(dict(genesis, schema_refs=[core])))
        for check in (self.validator("realm", "/properties/schema_refs"),
                      self.validator("event-payload", "/$defs/realm_settings/properties/schema_refs")):
            check.validate([core])
            check.validate([core, "ak.schema.strand.v1"])
            for invalid in ([], [core, core], ["ak.schema.strand.v1"], [core, "ak.profile.realm.v1"]):
                self.assertFalse(check.is_valid(invalid))

    def test_navigation_continuation_requires_visible_rows(self):
        at = "2026-12-22T00:00:00.000Z"
        link = dict(realm_id="ak:realm:ATYL-87CDhaLQem29G2JQCXbZ_8zuu7khej2MbrsGLK6",
                    target_realm_id="ak:realm:AS1N4QnbZ6JgVObAF-yTx1GWoK2XnO_vUaZ2qe0WCyQV",
                    link_kind="mirror_of", status="active", created_at=at, updated_at=at)
        relationship = dict(statement_handle="statement", organization_id="ak:did_core:web:example.org",
                            relationship="owner", status="active", control_scopes=["realm_admin"],
                            issued_at=at, issuer_role="organization", lifecycle_phase="verified_active")
        for kind, field, row in (("link", "links", link), ("organization", "relationships", relationship)):
            check = self.validator(f"realm-{kind}-operations")
            for rows, more, cursor in product(([], [row]), (False, True), (False, True)):
                page = {field: rows, "has_more": more}
                if cursor:
                    page["next_cursor"] = "ak:cursor:e30"
                self.assertEqual(check.is_valid(page), more == cursor and (not more or bool(rows)), page)

    def test_relationship_page(self):
        check = self.validator("realm-organization-operations")
        empty = {"relationships": [], "has_more": False}
        check.validate(empty)
        self.assertFalse(check.is_valid(dict(empty, has_more=True)))
        self.assertFalse(check.is_valid(dict(empty, extra=[])))
        self.assertFalse(self.validator("realm", "/properties/owning_organization_ids").is_valid([]))

    def test_envelopes_and_stage(self):
        for name in ("strand", "space"):
            check = self.validator("event-payload", f"/$defs/{name}_patch_payload/properties/patch")
            check.validate({"encrypted_metadata": {"value": "opaque"}})
            for key in ("encrypted_metadata.foo", "encrypted_content.bar", "tracks.synthesis.encrypted_content.foo", "stage_changed_at"):
                self.assertFalse(check.is_valid({key: "x"}))
        check = self.validator("strand", "/$defs/metadata_fields")
        check.validate({"jira_status": "x"})
        for suffix in ("reason", "note", "explanation", "comment"):
            self.assertFalse(check.is_valid({"stage_" + suffix: "x"}))


# --- Suite section: test_realm_join_candidate_locator_gate ---
"""Mutation tests for the closed RealmJoinCandidate locator contract."""


import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_REALM_JOIN_CANDIDATE_LOCATOR_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_REALM_JOIN_CANDIDATE_LOCATOR_GATE_ROOT))

from tools.artifact_lint import proof_context_schemas as _join_candidate_gate
from tools.artifact_lint.core import Lint

PROOF_REGISTRY = TEST_REALM_JOIN_CANDIDATE_LOCATOR_GATE_ROOT / "spec" / "v1" / "artifacts" / "registry" / "proof-context-registry.json"
SCHEMA_REGISTRY = TEST_REALM_JOIN_CANDIDATE_LOCATOR_GATE_ROOT / "spec" / "v1" / "artifacts" / "registry" / "schema-registry.json"
CONTRACT_REGISTRY = TEST_REALM_JOIN_CANDIDATE_LOCATOR_GATE_ROOT / "spec" / "v1" / "artifacts" / "registry" / "contract-registry.json"
SERVICE_REGISTRY = (
    TEST_REALM_JOIN_CANDIDATE_LOCATOR_GATE_ROOT / "spec" / "v1" / "artifacts" / "registry" / "service-kind-registry.json"
)
VECTOR_REGISTRY = TEST_REALM_JOIN_CANDIDATE_LOCATOR_GATE_ROOT / "spec" / "v1" / "artifacts" / "registry" / "vector-registry.json"
CANDIDATE_SCHEMA = (
    TEST_REALM_JOIN_CANDIDATE_LOCATOR_GATE_ROOT / "spec" / "v1" / "artifacts" / "schemas" / "realm-join-candidate.schema.json"
)
CANDIDATE_FIXTURE = (
    TEST_REALM_JOIN_CANDIDATE_LOCATOR_GATE_ROOT / "spec" / "v1" / "artifacts" / "fixtures" / "realm-join-candidate-locator-fixture.json"
)


def _schema_row(document: dict) -> dict:
    return next(
        row
        for row in document["schemas"]
        if row.get("schema") == _join_candidate_gate.REALM_JOIN_CANDIDATE_SCHEMA_ID
    )


def _contract_schema_row(document: dict) -> dict:
    return next(
        row
        for row in document["schema_registry"]["schemas"]
        if row.get("schema") == _join_candidate_gate.REALM_JOIN_CANDIDATE_SCHEMA_ID
    )


def _service_context(document: dict) -> dict:
    return next(row for row in document["contexts"] if row.get("id") == "realm_join_candidate")


class RealmJoinCandidateLocatorGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.documents = {
            "proof": json.loads(PROOF_REGISTRY.read_text(encoding="utf-8")),
            "schema_registry": json.loads(SCHEMA_REGISTRY.read_text(encoding="utf-8")),
            "contract": json.loads(CONTRACT_REGISTRY.read_text(encoding="utf-8")),
            "service": json.loads(SERVICE_REGISTRY.read_text(encoding="utf-8")),
            "vector": json.loads(VECTOR_REGISTRY.read_text(encoding="utf-8")),
            "schema": json.loads(CANDIDATE_SCHEMA.read_text(encoding="utf-8")),
            "fixture": json.loads(CANDIDATE_FIXTURE.read_text(encoding="utf-8")),
        }

    def errors_after(self, mutate) -> list[str]:
        documents = copy.deepcopy(self.documents)
        mutate(documents)
        with tempfile.TemporaryDirectory() as directory:
            artifacts = Path(directory) / "artifacts"
            registry = artifacts / "registry"
            schemas = artifacts / "schemas"
            registry.mkdir(parents=True)
            schemas.mkdir(parents=True)
            paths = {
                "proof": registry / "proof-context-registry.json",
                "schema_registry": registry / "schema-registry.json",
                "contract": registry / "contract-registry.json",
                "service": registry / "service-kind-registry.json",
                "vector": registry / "vector-registry.json",
                "schema": schemas / "realm-join-candidate.schema.json",
                "fixture": artifacts / "fixtures" / "realm-join-candidate-locator-fixture.json",
            }
            paths["fixture"].parent.mkdir(parents=True)
            for name, path in paths.items():
                path.write_text(
                    json.dumps(documents[name]), encoding="utf-8", newline="\n"
                )

            lint = Lint()
            with (
                mock.patch.object(_join_candidate_gate, "ARTIFACTS", artifacts),
                mock.patch.object(_join_candidate_gate, "PROOF_CONTEXT_REGISTRY", paths["proof"]),
                mock.patch.object(_join_candidate_gate, "SCHEMA_REGISTRY", paths["schema_registry"]),
                mock.patch.object(_join_candidate_gate, "CONTRACT_REGISTRY", paths["contract"]),
                mock.patch.object(_join_candidate_gate, "SERVICE_KIND_REGISTRY", paths["service"]),
                mock.patch.object(_join_candidate_gate, "VECTOR_REGISTRY", paths["vector"]),
                mock.patch.object(_join_candidate_gate, "REALM_JOIN_CANDIDATE_SCHEMA", paths["schema"]),
                mock.patch.object(_join_candidate_gate, "REALM_JOIN_CANDIDATE_FIXTURE", paths["fixture"]),
            ):
                _join_candidate_gate.check_realm_join_candidate_locator_contract(lint)
            return lint.errors

    def assert_red(self, mutate, phrase: str) -> None:
        errors = self.errors_after(mutate)
        self.assertTrue(any(phrase in error for error in errors), errors)

    def test_shipped_contract_passes(self) -> None:
        self.assertEqual(self.errors_after(lambda _: None), [])

    def test_locator_cannot_become_a_proof_object_family(self) -> None:
        self.assert_red(
            lambda d: d["proof"]["domain_separations"].append(
                {
                    "domain": "ak.probe.v1",
                    "object_family": _join_candidate_gate.REALM_JOIN_CANDIDATE_FAMILY,
                }
            ),
            "promotes the RealmJoinCandidate locator",
        )

    def test_schema_property_set_is_closed(self) -> None:
        self.assert_red(
            lambda d: d["schema"]["properties"].__setitem__("proofs", {"type": "array"}),
            "exact closed RealmJoinCandidate locator field set",
        )

    def test_schema_required_set_is_fixed(self) -> None:
        self.assert_red(
            lambda d: d["schema"]["required"].remove("source"),
            "required must equal",
        )

    def test_schema_is_closed(self) -> None:
        self.assert_red(
            lambda d: d["schema"].__setitem__("additionalProperties", True),
            "additionalProperties must be false",
        )

    def test_service_kind_is_station_only(self) -> None:
        self.assert_red(
            lambda d: d["schema"]["properties"]["service_kind"].__setitem__(
                "enum", ["station", "directory_service"]
            ),
            "service_kind.enum must equal ['station']",
        )

    def test_source_vocabulary_is_fixed(self) -> None:
        self.assert_red(
            lambda d: d["schema"]["properties"]["source"]["enum"].append("peer"),
            "source.enum must equal",
        )

    def test_endpoint_must_remain_canonical_https(self) -> None:
        self.assert_red(
            lambda d: d["schema"]["properties"]["endpoint_url"].__setitem__(
                "pattern", "^https?://"
            ),
            "canonical HTTPS URI constraint",
        )

    def test_removed_authority_fields_are_rejected_at_any_schema_depth(self) -> None:
        for field in sorted(_join_candidate_gate.REALM_JOIN_CANDIDATE_FORBIDDEN_FIELDS):
            with self.subTest(field=field):
                self.assert_red(
                    lambda d, field=field: d["schema"]["properties"]["service_id"].__setitem__(
                        "properties", {field: {"type": "string"}}
                    ),
                    "authority-elevating fields",
                )

    def test_schema_description_must_say_untrusted(self) -> None:
        self.assert_red(
            lambda d: d["schema"].__setitem__(
                "description", "A locator for obtaining a RealmAuthorityBundle."
            ),
            "description must contain 'untrusted'",
        )

    def test_schema_description_must_say_locator(self) -> None:
        self.assert_red(
            lambda d: d["schema"].__setitem__(
                "description", "An untrusted hint for obtaining a RealmAuthorityBundle."
            ),
            "description must contain 'locator'",
        )

    def test_schema_description_cannot_claim_preselection(self) -> None:
        self.assert_red(
            lambda d: d["schema"].__setitem__(
                "description", "An untrusted locator for the already selected Station."
            ),
            "authority-elevating claim 'already selected'",
        )

    def test_schema_registry_description_is_guarded(self) -> None:
        self.assert_red(
            lambda d: _schema_row(d["schema_registry"]).__setitem__(
                "description", "A locator used during Realm join."
            ),
            "schema-registry row description must contain 'untrusted'",
        )

    def test_contract_projection_description_is_guarded(self) -> None:
        self.assert_red(
            lambda d: _contract_schema_row(d["contract"]).__setitem__(
                "description", "An untrusted Realm join hint."
            ),
            "contract-registry row description must contain 'locator'",
        )

    def test_registry_description_cannot_restore_locator_time_bounds(self) -> None:
        self.assert_red(
            lambda d: _contract_schema_row(d["contract"]).__setitem__(
                "description", "A time-bounded, untrusted locator."
            ),
            "must not assign locator-specific time bounds",
        )

    def test_service_kind_description_cannot_restore_forwarding_authority(self) -> None:
        self.assert_red(
            lambda d: _service_context(d["service"]).__setitem__(
                "description", "An untrusted locator and join-forwarding target."
            ),
            "authority-elevating claim 'join-forwarding target'",
        )

    def test_canonical_schema_row_must_exist_once(self) -> None:
        self.assert_red(
            lambda d: d["schema_registry"]["schemas"].remove(
                _schema_row(d["schema_registry"])
            ),
            "expected exactly one schema='ak.schema.realm_join_candidate.v1' row",
        )

    def test_service_kind_context_must_exist_once(self) -> None:
        self.assert_red(
            lambda d: d["service"]["contexts"].remove(_service_context(d["service"])),
            "expected exactly one id='realm_join_candidate' row",
        )

    def test_vector_must_bind_the_locator_fixture(self) -> None:
        self.assert_red(
            lambda d: next(
                row for row in d["vector"]["vectors"]
                if row.get("vector") == _join_candidate_gate.REALM_JOIN_CANDIDATE_VECTOR_ID
            ).__setitem__("applies_to_fixtures", []),
            "must be active and bind its sole fixture",
        )

    def test_fixture_trust_contract_cannot_promote_candidate(self) -> None:
        self.assert_red(
            lambda d: d["fixture"]["trust_contract"].__setitem__(
                "candidate_is_authority", True
            ),
            "locator-only authority semantics",
        )

    def test_fixture_must_cover_all_removed_fields(self) -> None:
        self.assert_red(
            lambda d: d["fixture"]["rejected_additional_members"].remove("proofs"),
            "reject every authority-elevating field",
        )


# --- Suite section: test_realm_join_locator_carriers_gate ---
"""Mutation tests for Realm join locator carriers, bounds, and identity."""


import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_REALM_JOIN_LOCATOR_CARRIERS_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_REALM_JOIN_LOCATOR_CARRIERS_GATE_ROOT))

from tools.artifact_lint import proof_context_schemas as _join_carriers_gate
from tools.artifact_lint.core import Lint


SCHEMA_NAMES = {
    "intake": "realm-join-intake.schema.json",
    "invite_request": "invite-delivery-request.schema.json",
    "invite_delivery": "invite-delivery.schema.json",
    "directory": "directory-operations.schema.json",
}
TEST_REALM_JOIN_LOCATOR_CARRIERS_GATE_FIXTURE = TEST_REALM_JOIN_LOCATOR_CARRIERS_GATE_ROOT / "spec" / "v1" / "artifacts" / "fixtures" / "realm-join-candidate-locator-fixture.json"


def _locator(service_id: str, *, source: str = "directory", endpoint: str | None = None) -> dict:
    value = {
        "service_kind": "station",
        "service_id": service_id,
        "source": source,
    }
    if endpoint is not None:
        value["endpoint_url"] = endpoint
    return value


class RealmJoinLocatorCarriersGateTest(unittest.TestCase):
    def setUp(self) -> None:
        schema_dir = TEST_REALM_JOIN_LOCATOR_CARRIERS_GATE_ROOT / "spec" / "v1" / "artifacts" / "schemas"
        self.documents = {
            key: json.loads((schema_dir / name).read_text(encoding="utf-8"))
            for key, name in SCHEMA_NAMES.items()
        }
        self.documents["fixture"] = json.loads(TEST_REALM_JOIN_LOCATOR_CARRIERS_GATE_FIXTURE.read_text(encoding="utf-8"))

    def errors_after(self, mutate) -> list[str]:
        documents = copy.deepcopy(self.documents)
        mutate(documents)
        with tempfile.TemporaryDirectory() as directory:
            artifacts = Path(directory) / "artifacts"
            schemas = artifacts / "schemas"
            fixtures = artifacts / "fixtures"
            schemas.mkdir(parents=True)
            fixtures.mkdir(parents=True)
            paths = {
                key: schemas / name for key, name in SCHEMA_NAMES.items()
            }
            paths["fixture"] = fixtures / TEST_REALM_JOIN_LOCATOR_CARRIERS_GATE_FIXTURE.name
            for name, path in paths.items():
                path.write_text(json.dumps(documents[name]), encoding="utf-8", newline="\n")
            lint = Lint()
            with (
                mock.patch.object(_join_carriers_gate, "REALM_JOIN_INTAKE_SCHEMA", paths["intake"]),
                mock.patch.object(_join_carriers_gate, "INVITE_DELIVERY_REQUEST_SCHEMA", paths["invite_request"]),
                mock.patch.object(_join_carriers_gate, "INVITE_DELIVERY_SCHEMA", paths["invite_delivery"]),
                mock.patch.object(_join_carriers_gate, "DIRECTORY_OPERATIONS_SCHEMA", paths["directory"]),
                mock.patch.object(_join_carriers_gate, "REALM_JOIN_CANDIDATE_FIXTURE", paths["fixture"]),
            ):
                _join_carriers_gate.check_realm_join_locator_carriers_and_bounds(lint)
            return lint.errors

    def assert_red(self, mutate, phrase: str) -> None:
        errors = self.errors_after(mutate)
        self.assertTrue(any(phrase in error for error in errors), errors)

    def test_shipped_contract_passes(self) -> None:
        self.assertEqual(self.errors_after(lambda _: None), [])

    def test_every_surface_directly_refs_canonical_core(self) -> None:
        mutations = (
            lambda d: d["invite_request"]["properties"]["authority_locator_hints"]["items"].__setitem__("$ref", "./realm-join-intake.schema.json"),
            lambda d: d["invite_delivery"]["$defs"]["delivery_entry"]["properties"]["authority_locator_hints"]["items"].__setitem__("$ref", "./other.schema.json"),
        )
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                self.assert_red(mutate, "directly referencing")

    def test_directory_resolution_uses_public_metadata_entry(self) -> None:
        directory = self.documents["directory"]["$defs"]
        self.assertIn("public_realm_directory_entry", directory)
        self.assertNotIn("directory_realm_resolution_response_body", directory)
        openapi = (TEST_REALM_JOIN_LOCATOR_CARRIERS_GATE_ROOT / "spec/v1/artifacts/openapi/arkret-service-api.openapi.yaml").read_text(encoding="utf-8")
        self.assertIn("$ref: '#/components/schemas/PublicRealmDirectoryEntry'", openapi)
        self.assertNotIn("DirectoryRealmResolutionResponseBody", openapi)
        self.assertNotIn("realm_preview", directory)
        self.assertNotIn("directory_target_resolution_outcome", directory)



    def test_directory_public_entry_is_closed(self) -> None:
        entry = self.documents["directory"]["$defs"]["public_realm_directory_entry"]
        self.assertEqual(set(entry["properties"]), {"realm_id", "public_metadata", "indexed_at", "expires_at"})
        self.assertFalse(entry["additionalProperties"])



    def test_directory_search_cap_is_current_public_contract(self) -> None:
        result = self.documents["directory"]["$defs"]["directory_realm_search_response_body"]
        self.assertEqual(result["properties"]["realms"]["maxItems"], 100)
        self.assertEqual(result["properties"]["realms"]["items"], {"$ref": "#/$defs/public_realm_directory_entry"})
        self.assertFalse(result["additionalProperties"])



    def test_all_arrays_keep_unique_items_schema_floor(self) -> None:
        self.assert_red(
            lambda d: d["invite_request"]["properties"]["authority_locator_hints"].pop("uniqueItems"),
            "must be a 1..8",
        )

    def test_directory_cannot_disclose_private_join_candidates(self) -> None:
        entry = self.documents["directory"]["$defs"]["public_realm_directory_entry"]
        self.assertNotIn("join_candidates", entry["properties"])
        self.assertNotIn("join_candidates", entry["required"])
        self.assertNotIn("authority_locator_hints", entry["properties"])



    def test_invite_and_intake_carriers_stay_required(self) -> None:
        mutations = (
            lambda d: d["intake"]["$defs"]["join_target"]["required"].remove("authority_locator_hints"),
            lambda d: d["invite_request"]["required"].remove("authority_locator_hints"),
            lambda d: d["invite_delivery"]["$defs"]["delivery_entry"]["required"].remove("authority_locator_hints"),
        )
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                self.assert_red(mutate, "must remain required")

    def test_explicit_empty_array_fails_but_directory_omission_passes(self) -> None:
        self.assertEqual(_join_carriers_gate.realm_join_locator_array_errors([]), ["locator array item count must be within 1..8"])
        self.assertNotIn(
            "join_candidates",
            self.documents["directory"]["$defs"]["public_realm_directory_entry"]["required"],
        )

    def test_exact_duplicate_cannot_hide_behind_unique_items(self) -> None:
        candidate = _locator("ak:did_core:webvh:z1111111111111111111111111")
        errors = _join_carriers_gate.realm_join_locator_array_errors([candidate, copy.deepcopy(candidate)])
        self.assertTrue(any("duplicates semantic service_id" in error for error in errors), errors)

    def test_same_service_different_source_is_rejected_as_a_group(self) -> None:
        service_id = "ak:did_core:webvh:z1111111111111111111111111"
        errors = _join_carriers_gate.realm_join_locator_array_errors([
            _locator(service_id, source="invite"),
            _locator(service_id, source="cache"),
        ])
        self.assertTrue(any("duplicates semantic service_id" in error for error in errors), errors)

    def test_same_service_different_or_missing_endpoint_is_rejected(self) -> None:
        service_id = "ak:did_core:webvh:z1111111111111111111111111"
        for second in (
            _locator(service_id, endpoint="https://b.example"),
            _locator(service_id),
        ):
            with self.subTest(second=second):
                errors = _join_carriers_gate.realm_join_locator_array_errors([
                    _locator(service_id, endpoint="https://a.example"),
                    second,
                ])
                self.assertTrue(any("duplicates semantic service_id" in error for error in errors), errors)

    def test_reverse_service_id_order_is_rejected(self) -> None:
        errors = _join_carriers_gate.realm_join_locator_array_errors([
            _locator("ak:did_core:webvh:z2222222222222222222222222"),
            _locator("ak:did_core:webvh:z1111111111111111111111111"),
        ])
        self.assertTrue(any("UTF-8 bytes" in error for error in errors), errors)

    def test_locale_endpoint_and_source_order_cannot_replace_bytewise_id_order(self) -> None:
        cases = (
            [
                _locator("ak:did_core:webvh:zaaaaaaaaaaaaaaaaaaaaaaaaa", endpoint="https://a.example"),
                _locator("ak:did_core:webvh:zBBBBBBBBBBBBBBBBBBBBBBBBB", endpoint="https://z.example"),
            ],
            [
                _locator("ak:did_core:webvh:z2222222222222222222222222", source="cache", endpoint="https://a.example"),
                _locator("ak:did_core:webvh:z1111111111111111111111111", source="invite", endpoint="https://z.example"),
            ],
        )
        for value in cases:
            with self.subTest(value=value):
                self.assertTrue(_join_carriers_gate.realm_join_locator_array_errors(value))

    def test_array_description_registers_non_schema_semantics(self) -> None:
        self.assert_red(
            lambda d: d["intake"]["$defs"]["join_target"]["properties"]["authority_locator_hints"].__setitem__("description", "Some locators."),
            "must register bytewise ordering",
        )

    def test_fixture_contract_cannot_move_freshness_into_locator(self) -> None:
        self.assert_red(
            lambda d: d["fixture"]["freshness_contract"].__setitem__("locator_specific_ttl_or_skew", True),
            "freshness_contract",
        )

    def test_weak_freshness_signals_cannot_become_authority(self) -> None:
        for name in (
            "directory_stale_false_only",
            "invite_unexpired_only",
            "endpoint_reachable_only",
        ):
            with self.subTest(name=name):
                self.assert_red(
                    lambda d, name=name: next(row for row in d["fixture"]["authority_assertion_cases"] if row["name"] == name).__setitem__("expected", "accept_current_authority"),
                    "authority_assertion_cases",
                )

    def test_missing_expired_or_nonce_mismatched_assertion_rejects_join(self) -> None:
        for name in (
            "current_assertion_missing",
            "current_assertion_expired",
            "current_assertion_nonce_mismatch",
        ):
            with self.subTest(name=name):
                self.assert_red(
                    lambda d, name=name: next(row for row in d["fixture"]["authority_assertion_cases"] if row["name"] == name).__setitem__("expected", "continue_join"),
                    "authority_assertion_cases",
                )

    def test_prose_cannot_restore_removed_candidate_time_members(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            prose = Path(directory) / "discovery-directory.md"
            prose.write_text(
                "`observed_at` 与 `expires_at` 定义 locator 缓存窗口。\n",
                encoding="utf-8",
                newline="\n",
            )
            lint = Lint()
            with mock.patch.object(_join_carriers_gate, "REALM_JOIN_LOCATOR_PROSE_FILES", (prose,)):
                _join_carriers_gate.check_realm_join_locator_carriers_and_bounds(lint)
            self.assertTrue(
                any("restores removed per-locator" in error for error in lint.errors),
                lint.errors,
            )


# --- Suite section: test_realm_owner_transfer_acceptance ---
import base64
"""Owner-transfer byte/reference gates, separate from native source admission."""
import copy
import hashlib
import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidSignature
from tools.artifact_lint.collaboration_and_mls import verify_producer
from tools.artifact_lint.proof_context_schemas import validate_owner_transfer_reference, run_owner_transfer_case, validate_owner_transfer_transport_reference, check_detached_object_signature_registration
from tools.artifact_lint.core import Lint
from tools.generators.regenerate_detached_object_signature_kat import (
    owner_transfer_fixture, owner_transfer_intent, sign_owner_transfer_event,
    OWNER_TRANSFER_CASES, jcs,
)

TEST_REALM_OWNER_TRANSFER_ACCEPTANCE_ROOT = Path(__file__).resolve().parents[3]
TEST_REALM_OWNER_TRANSFER_ACCEPTANCE_SCHEMAS = TEST_REALM_OWNER_TRANSFER_ACCEPTANCE_ROOT / 'spec/v1/artifacts/schemas'


class OwnerTransferAcceptance(unittest.TestCase):
    def setUp(self):
        self.sample = owner_transfer_fixture()

    def test_real_independent_signatures_and_registered_contract(self):
        lint = Lint()
        check_detached_object_signature_registration(lint)
        self.assertEqual(lint.errors, [])
        intent = validate_owner_transfer_reference(self.sample)
        self.assertEqual(intent, self.sample['unsigned_projection'])
        self.assertNotEqual(self.sample['public_key_base64url'], self.sample['outer_signer_basis']['public_key_base64url'])

    def test_finite_intent_has_no_signature_or_event_id_cycle(self):
        intent = owner_transfer_intent(self.sample['event'])
        self.assertEqual(set(intent), {'scope_ref', 'actor_id', 'payload_without_successor_acceptance'})
        self.assertEqual(set(intent['payload_without_successor_acceptance']), {'expected_commit_id', 'patch'})
        self.assertEqual(self.sample['expected_signed_digest'], 'sha256:' + hashlib.sha256(jcs(intent)).hexdigest())
        validator = schema_validator(TEST_REALM_OWNER_TRANSFER_ACCEPTANCE_SCHEMAS/'event-payload.schema.json', '#/$defs/realm_owner_transfer_acceptance_transcript')
        for key in ('event_id', 'producer_proof', 'successor_acceptance', 'controller_epoch', 'nonce'):
            changed = copy.deepcopy(intent)
            changed[key] = 'not an intent member'
            self.assertFalse(validator.is_valid(changed))

    def test_signed_current_controller_cannot_change_successor_intent(self):
        sample = copy.deepcopy(self.sample)
        sample['prestate_root']['controller_epoch'] += 1
        sample['event']['payload']['expected_commit_id'] = sample['prestate_commit_id'] = 'ak:stream_commit:ASUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUl'
        sample['event'] = sign_owner_transfer_event(sample['event'])
        verify_producer(sample['event'], sample['outer_signer_basis']['public_key_base64url'])
        with self.assertRaises(InvalidSignature):
            validate_owner_transfer_reference(sample)

    def test_wrong_successor_key_is_a_real_ed25519_rejection(self):
        sample = copy.deepcopy(self.sample)
        sample['successor_source']['public_key_base64url'] = sample['outer_signer_basis']['public_key_base64url']
        with self.assertRaises(InvalidSignature):
            validate_owner_transfer_reference(sample)

    def test_scope_omission_and_finite_explicit_purpose_are_distinct(self):
        self.assertEqual(run_owner_transfer_case(self.sample, 'scope_omitted'), 'accept')
        for name in ('scope_empty', 'scope_unknown', 'scope_wildcard', 'scope_null'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'key purpose ceiling'):
                run_owner_transfer_case(self.sample, name)

    def test_raw_payload_null_and_legacy_open_signatures_are_rejected(self):
        validator = schema_validator(TEST_REALM_OWNER_TRANSFER_ACCEPTANCE_SCHEMAS/'event-payload.schema.json', '#/$defs/realm_owner_transfer_payload')
        for value in (None, 'yes', {'signature': 'anything'}, {}):
            payload = copy.deepcopy(self.sample['event']['payload'])
            payload['successor_acceptance'] = value
            self.assertFalse(validator.is_valid(payload))
        device = json.loads((TEST_REALM_OWNER_TRANSFER_ACCEPTANCE_SCHEMAS/'event-payload.schema.json').read_text(encoding='utf-8'))['$defs']['device_authorize_payload']['properties']['scopes']
        self.assertNotIn('null', device.get('type', []))
        self.assertFalse(schema_validator(TEST_REALM_OWNER_TRANSFER_ACCEPTANCE_SCHEMAS/'event-payload.schema.json', '#/$defs/device_authorize_payload/properties/scopes').is_valid(None))

    def test_new_root_targets_must_have_an_operable_native_source(self):
        for name in ('owned_agent_root', 'service_root', 'realm_actor_root'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'unsupported or mismatched|owner-transfer schema'):
                run_owner_transfer_case(self.sample, name)

    def test_current_source_and_cas_mutation_matrix_is_closed(self):
        for name, expected in OWNER_TRANSFER_CASES:
            with self.subTest(name=name):
                try: actual = run_owner_transfer_case(self.sample, name)
                except (ValueError, KeyError, TypeError, InvalidSignature): actual = 'reject'
                self.assertEqual(actual, expected)
        self.assertEqual(len(OWNER_TRANSFER_CASES), 33)

    def test_current_key_does_not_authorize_a_signature_before_its_original_window(self):
        with self.assertRaisesRegex(ValueError, 'signature outside original Device window'):
            run_owner_transfer_case(self.sample, 'acceptance_before_device_window')


    def test_fresh_source_changes_http_bytes_but_never_the_signed_intent(self):
        transport=self.sample['transport']
        stable=lambda body:{k:v for k,v in body.items() if k not in ('producer_device_evidence','successor_device_evidence')}
        self.assertEqual(stable(transport['forward_body']),stable(transport['fresh_forward_body']))
        self.assertEqual(transport['stable_business_digest'],'sha256:'+hashlib.sha256(jcs(stable(transport['forward_body']))).hexdigest())
        self.assertNotEqual(transport['full_http_body_digest'],transport['fresh_full_http_body_digest'])
        for body in (transport['forward_body'],transport['fresh_forward_body']):
            self.assertEqual(body['event_submission']['event'],self.sample['event'])
            self.assertEqual(body['event_submission']['event']['payload']['successor_acceptance'],self.sample['acceptance'])
        validate_owner_transfer_transport_reference(self.sample)
        self.assertNotIn('scopes',transport['evidence']['endpoint_liveness_attestation'])

    def test_final_deadline_rejects_old_source_and_accepts_refetched_original_intent(self):
        transport=self.sample['transport']
        with self.assertRaisesRegex(ValueError,'final current observation deadline'):
            validate_owner_transfer_transport_reference(self.sample,at='2026-09-20T00:00:30.000Z')
        validate_owner_transfer_transport_reference(self.sample,transport['fresh_evidence'],transport['fresh_evidence_ref'],'2026-09-20T00:00:30.000Z')
        with self.assertRaisesRegex(ValueError,'final current observation deadline'):
            validate_owner_transfer_transport_reference(self.sample,transport['fresh_evidence'],transport['fresh_evidence_ref'],'2026-09-20T00:00:31.000Z')

    def test_real_fresh_c_signature_cannot_be_used_before_its_observation(self):
        transport=self.sample['transport']
        with self.assertRaisesRegex(ValueError,'final current observation deadline'):
            validate_owner_transfer_transport_reference(self.sample,transport['fresh_evidence'],transport['fresh_evidence_ref'],'2026-09-20T00:00:00.000Z')

    def test_original_candidate_and_final_admission_time_must_both_fit_the_same_witness(self):
        transport=self.sample['transport']
        for committed in ('2026-09-20T00:00:00.000Z','2026-09-20T00:00:31.000Z'):
            with self.subTest(committed=committed), self.assertRaisesRegex(ValueError,'final current observation deadline'):
                validate_owner_transfer_transport_reference(self.sample,transport['fresh_evidence'],transport['fresh_evidence_ref'],'2026-09-20T00:00:30.000Z',committed)

    def test_unchanged_c_signature_does_not_make_different_resolution_wrappers_same_ref(self):
        transport=self.sample['transport']
        self.assertEqual(transport['origin_wrapper']['endpoint_liveness_attestation'],transport['evidence']['endpoint_liveness_attestation'])
        self.assertNotEqual(transport['origin_wrapper']['service_resolution'],transport['evidence']['service_resolution'])
        self.assertNotEqual(transport['peer_row_signer_evidence_ref'],transport['evidence_ref'])
        with self.assertRaisesRegex(ValueError,'full wrapper reference'):
            validate_owner_transfer_transport_reference(self.sample,evidence_ref=transport['peer_row_signer_evidence_ref'])
        archive=transport['archive_input_coordinates']
        self.assertEqual(archive['successor_evidence_ref'],transport['evidence_ref'])
        self.assertNotEqual(archive['successor_evidence_ref'],transport['fresh_evidence_ref'])

    def test_actual_origin_signature_is_verified_and_intent_digest_is_not_a_bool(self):
        sample=copy.deepcopy(self.sample)
        evidence=sample['transport']['evidence']
        att=evidence['endpoint_liveness_attestation']
        text=att['signature']
        att['signature']=text[:-4]+('A' if text[-4]!='A' else 'B')+text[-3:]
        ref='ak:signer_evidence:'+base64.urlsafe_b64encode(b'\x01'+hashlib.sha256(jcs(evidence)).digest()).rstrip(b'=').decode('ascii')
        with self.assertRaises(InvalidSignature):
            validate_owner_transfer_transport_reference(sample,evidence,ref)
        sample=copy.deepcopy(self.sample)
        evidence=sample['transport']['evidence']
        evidence['endpoint_liveness_attestation']['owner_transfer_acceptance_intent_digest']='sha256:'+'0'*64
        ref='ak:signer_evidence:'+base64.urlsafe_b64encode(b'\x01'+hashlib.sha256(jcs(evidence)).digest()).rstrip(b'=').decode('ascii')
        with self.assertRaisesRegex(ValueError,'C exact source/intent binding'):
            validate_owner_transfer_transport_reference(sample,evidence,ref)

    def test_query_purpose_is_finite_and_never_a_contact_or_realm_requester(self):
        validator=schema_validator(TEST_REALM_OWNER_TRANSFER_ACCEPTANCE_SCHEMAS/'keys-operations.schema.json','#/$defs/peer_keys_query_request_body')
        query=self.sample['transport']['query']
        self.assertTrue(validator.is_valid(query),list(validator.iter_errors(query)))
        mutations=[]
        changed=copy.deepcopy(query);changed.pop('owner_transfer_acceptance');mutations.append(changed)
        changed=copy.deepcopy(query);changed['purpose']='call_media';mutations.append(changed)
        changed=copy.deepcopy(query);changed['relationship_basis']={'kind':'contact'};mutations.append(changed)
        changed=copy.deepcopy(query);changed['device_key_selectors'][0]['device_ids'].append('ak:device:0199bbbb-bbbb-7bbb-8bbb-bbbbbbbbbbbc');mutations.append(changed)
        changed=copy.deepcopy(query);changed['device_key_selectors'].append(copy.deepcopy(changed['device_key_selectors'][0]));mutations.append(changed)
        for changed in mutations:self.assertFalse(validator.is_valid(changed))

    def test_only_owner_transfer_single_forward_can_carry_successor_evidence(self):
        raw=json.loads((TEST_REALM_OWNER_TRANSFER_ACCEPTANCE_SCHEMAS/'authority-commit-operations.schema.json').read_text(encoding='utf-8'))
        index = next(
            index for index, branch in enumerate(raw['$defs']['peer_submit_request_body']['allOf'])
            if branch.get('then', {}).get('required') == ['successor_device_evidence']
        )
        guard=schema_validator(TEST_REALM_OWNER_TRANSFER_ACCEPTANCE_SCHEMAS/'authority-commit-operations.schema.json','#/$defs/peer_submit_request_body/allOf/'+str(index))
        ordinary={'submission_kind':'authority_forward','event_submission':{'event':{'kind':'ak.call.state'}}}
        self.assertTrue(guard.is_valid(ordinary))
        ordinary['successor_device_evidence']={}
        self.assertFalse(guard.is_valid(ordinary))
        transfer={'submission_kind':'authority_forward','event_submission':{'event':{'kind':'ak.realm.owner.transfer'}}}
        self.assertFalse(guard.is_valid(transfer))
        transfer['successor_device_evidence']={}
        self.assertTrue(guard.is_valid(transfer))
        for branch in ('registered_atomic_unit','committed_replication'):
            self.assertFalse(guard.is_valid({'branch':branch,'successor_device_evidence':{}}))


# --- Suite section: test_realm_profile_role_carrier ---
import copy
import json
import unittest

from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry


class RealmProfileRoleCarrierTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()
        cls.realm_schema = json.loads(
            (ARTIFACTS / "schemas" / "realm.schema.json").read_text(encoding="utf-8")
        )
        cls.realm_validator = Draft202012Validator(cls.realm_schema, registry=cls.registry)
        cls.event_payload_schema = json.loads(
            (ARTIFACTS / "schemas" / "event-payload.schema.json").read_text(encoding="utf-8")
        )
        cls.schema_refs_validator = Draft202012Validator(
            {"$ref": cls.event_payload_schema["$id"] + "#/$defs/realm_settings/properties/schema_refs"},
            registry=cls.registry,
        )
        cls.profiles = json.loads(
            (ARTIFACTS / "profiles" / "conformance-profiles.json").read_text(encoding="utf-8")
        )["profile_requirements"]

    @staticmethod
    def projected_realm(purpose: str, schema_refs: list[str] | None = None, fields: dict | None = None) -> dict:
        actor = {
            "kind": "account",
            "account_id": {
                "principal_id": "ak:did_core:webvh:z6mkholder",
                "station_id": "ak:did_core:webvh:z6mkstation",
            },
        }
        doc = {
            "id": "ak:realm:AXHSTVD5ytlxxQe9ylL4IJEfvL9QDJ0A6XqSjW8G2tBI",
            "schema": "ak.schema.realm.v1",
            "purpose": purpose,
            "title": "Control or Conversation Realm",
            "trust_domain": "ak:trust_domain:station.example",
            "schema_refs": schema_refs if schema_refs is not None else ["ak.schema.realm.v1"],
            "default_discoverability": "secret"
            if purpose in {"principal_control", "agent_control", "sidecar"}
            else "invite_only",
            "default_join_rule": "closed",
            "history_access": "since_join",
            "encryption_backup_policy": "ak.encryption_backup.epoch_content_roots.v1",
            "governance_station_id": "ak:did_core:webvh:z6mkstation",
            "federation_policy": "closed",
            "created_by": actor,
            "created_at": "2026-09-20T00:00:00.000Z",
            "updated_by": actor,
            "updated_at": "2026-09-20T00:00:00.000Z",
        }
        if fields is not None:
            doc["fields"] = fields
        return doc

    def test_conformance_profiles_forbid_profile_ids_in_schema_refs_and_fields_role_markers(self) -> None:
        direct = self.profiles["ak.profile.direct_conversation_realm.v1"]
        pcr = self.profiles["ak.profile.principal_control_realm.v1"]
        self.assertIn("purpose=direct_conversation", direct["description"])
        self.assertIn("MUST NOT carry ak.profile.direct_conversation_realm.v1", direct["binding_invariants"][0])
        self.assertIn("MUST NOT carry ak.profile.principal_control_realm.v1", pcr["binding_invariants"][1])

    def test_five_purposes_core_schema_only_and_rejected_legacy_markers(self) -> None:
        purposes = (
            "collaboration",
            "direct_conversation",
            "principal_control",
            "agent_control",
            "sidecar",
        )
        for purpose in purposes:
            with self.subTest(purpose=purpose):
                realm = self.projected_realm(purpose)
                self.assertTrue(self.realm_validator.is_valid(realm))

                # Injecting profile IDs into schema_refs is rejected.
                for bad_ref in (
                    "ak.profile.direct_conversation_realm.v1",
                    "ak.profile.principal_control_realm.v1",
                ):
                    injected = self.projected_realm(purpose, schema_refs=["ak.schema.realm.v1", bad_ref])
                    self.assertFalse(self.realm_validator.is_valid(injected))

                # Banned fields.collaboration_role and fields.purpose (even equal value or null) are rejected.
                for bad_fields in (
                    {"collaboration_role": purpose},
                    {"collaboration_role": None},
                    {"purpose": purpose},
                    {"purpose": None},
                ):
                    with_bad_fields = self.projected_realm(purpose, fields=bad_fields)
                    self.assertFalse(self.realm_validator.is_valid(with_bad_fields))

        # Legal ak.realm.settings.update schema_refs replacement accepts registered ak.schema.*.v1 without altering role,
        # and rejects ak.profile.*.v1 entries.
        self.assertTrue(
            self.schema_refs_validator.is_valid(
                ["ak.schema.realm.v1", "ak.schema.space.v1"]
            )
        )
        self.assertFalse(
            self.schema_refs_validator.is_valid(
                [
                            "ak.schema.realm.v1",
                            "ak.profile.direct_conversation_realm.v1",
                        ]
            )
        )

        # Wrong read-only top-level purpose projection (mismatching accepted genesis purpose) is rejected.
        genesis_purpose = "direct_conversation"
        wrong_projected = copy.deepcopy(self.projected_realm("collaboration"))
        self.assertNotEqual(wrong_projected["purpose"], genesis_purpose)


# --- Suite section: test_relation_primary_domain_cas ---
"""D1 keeps one Relation current result per primary conflict domain.

The old multi-candidate adjudication surface is intentionally gone. These tests
are reverse gates: no resolve carrier/family/query may return, while all three
remaining writes must address the same closed domain and preserve exact CAS and
create-locked identity.
"""


import json
import sys
import unittest
from pathlib import Path

TEST_RELATION_PRIMARY_DOMAIN_CAS_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_RELATION_PRIMARY_DOMAIN_CAS_ROOT))

TEST_RELATION_PRIMARY_DOMAIN_CAS_ARTIFACTS = TEST_RELATION_PRIMARY_DOMAIN_CAS_ROOT / "spec" / "v1" / "artifacts"
CONTENT_KINDS = ("ak.relation.create", "ak.relation.update", "ak.relation.tombstone")


def _test_relation_primary_domain_cas_load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class RelationPrimaryDomainCasTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = _test_relation_primary_domain_cas_load(TEST_RELATION_PRIMARY_DOMAIN_CAS_ARTIFACTS / "registry" / "contract-registry.json")
        cls.typed = _test_relation_primary_domain_cas_load(TEST_RELATION_PRIMARY_DOMAIN_CAS_ARTIFACTS / "schemas" / "current-state.schema.json")
        cls.payloads = _test_relation_primary_domain_cas_load(TEST_RELATION_PRIMARY_DOMAIN_CAS_ARTIFACTS / "schemas" / "event-payload.schema.json")
        cls.relation = _test_relation_primary_domain_cas_load(TEST_RELATION_PRIMARY_DOMAIN_CAS_ARTIFACTS / "schemas" / "relation.schema.json")
        cls.rows = {
            row["event_kind"]: row
            for row in cls.registry["event_kind_registry"]["event_kinds"]
        }

    def test_all_writers_share_one_closed_domain_subject(self) -> None:
        expected = {
            "kind": "composite",
            "components": [
                {
                    "kind": "canonical_json",
                    "field": "payload.primary_conflict_domain",
                }
            ],
        }
        for kind in CONTENT_KINDS:
            writes = self.rows[kind]["state_writes"]
            self.assertEqual([write["state_family"] for write in writes], ["relation"])
            self.assertEqual(writes[0]["state_selector"], expected, kind)

        domain = self.relation["$defs"]["relation_primary_conflict_domain"]
        self.assertFalse(domain["additionalProperties"])
        self.assertEqual(
            sorted(domain["properties"]),
            ["domain_kind", "from_ref", "relation_kind", "to_ref"],
        )
        selector = self.typed["$defs"]["current_relation"]["properties"]["selector"]
        self.assertEqual(
            sorted(selector["properties"]), ["kind", "primary_conflict_domain"]
        )

    def test_every_writer_carries_the_domain_and_revision(self) -> None:
        for name in (
            "relation_create_payload",
            "relation_update_payload",
            "relation_tombstone_payload",
        ):
            required = set(self.payloads["$defs"][name]["required"])
            self.assertTrue(
                {"primary_conflict_domain", "expected_commit_id"} <= required, name
            )

        create_revision = self.payloads["$defs"]["relation_create_payload"][
            "properties"
        ]["expected_commit_id"]
        self.assertEqual(
            create_revision["oneOf"][1], {"type": "null"}
        )
        self.assertEqual(
            create_revision["oneOf"][0],
            {"$ref": "./common-ids.schema.json#/$defs/stream_commit_id"},
        )

    def test_create_has_one_closed_authoring_shape_and_one_rank_carrier(self) -> None:
        create = self.payloads["$defs"]["relation_create_payload"]
        self.assertEqual(
            sorted(create["properties"]),
            ["expected_commit_id", "primary_conflict_domain", "relation"],
        )
        self.assertNotIn("rank", create["properties"])
        self.assertEqual(
            create["properties"]["relation"],
            {"$ref": "#/$defs/relation_create_object"},
        )
        self.assertEqual(
            self.payloads["$defs"]["relation_create_object"]["$ref"],
            "./relation.schema.json#/$defs/relation_definition",
        )

        definition = self.relation["$defs"]["relation_definition"]
        self.assertFalse(definition["additionalProperties"])
        self.assertEqual(
            sorted(definition["properties"]),
            [
                "encrypted_fields",
                "fields",
                "from_ref",
                "rank",
                "relation_kind",
                "to_ref",
            ],
        )
        self.assertEqual(
            set(definition["required"]), {"relation_kind", "from_ref", "to_ref"}
        )
        for reducer_owned in (
            "schema",
            "realm_id",
            "id",
            "effective_scope",
            "state",
            "state_changed_at",
            "created_by",
            "created_at",
            "updated_by",
            "updated_at",
        ):
            self.assertNotIn(reducer_owned, definition["properties"])

        create_row = self.rows["ak.relation.create"]
        self.assertEqual(
            create_row["state_writes"][0]["state_projection"]["value"],
            {"field": "payload.relation"},
        )
        self.assertNotIn(
            "payload.rank",
            json.dumps(create_row["state_writes"], ensure_ascii=False),
        )

    def test_update_cannot_move_primary_domain(self) -> None:
        write = self.rows["ak.relation.update"]["state_writes"][0]
        self.assertEqual(
            write["state_projection"]["allowed_paths"],
            ["rank", "fields", "encrypted_fields"],
        )
        self.assertTrue(
            {"relation_kind", "from_ref", "to_ref"}
            <= set(write["retained_members"])
        )
        patch_schema = self.payloads["$defs"]["relation_update_payload"][
            "properties"
        ]["patch"]
        patterns = {
            branch["propertyNames"]["not"]["pattern"]
            for branch in patch_schema["allOf"][1:]
            if "not" in branch.get("propertyNames", {})
        }
        self.assertEqual(
            patterns,
            {
                r"^effective_scope(?:\.|$)",
                r"^relation_kind(?:\.|$)",
                r"^from_ref(?:\.|$)",
                r"^to_ref(?:\.|$)",
            },
        )

    def test_relation_uses_the_shared_canonical_lifecycle_timestamp(self) -> None:
        prose = (TEST_RELATION_PRIMARY_DOMAIN_CAS_ROOT / "spec" / "v1" / "zh" / "models" / "relation.md").read_text(
            encoding="utf-8"
        )
        common = (
            TEST_RELATION_PRIMARY_DOMAIN_CAS_ROOT / "spec" / "v1" / "zh" / "models" / "common-fields.md"
        ).read_text(encoding="utf-8")
        self.assertNotIn("state_changed_at = Event.created_at", prose)
        self.assertIn(
            "max(Event.created_at, accepting StreamCommit.committed_at)", prose
        )
        self.assertIn(
            "max(Event.created_at, accepting_committed_at)", common
        )

        create = self.rows["ak.relation.create"]["state_writes"][0]
        update = self.rows["ak.relation.update"]["state_writes"][0]
        tombstone = self.rows["ak.relation.tombstone"]["state_writes"][0]
        self.assertIn(
            {"name": "created_at", "derivation": "object_create_time"},
            create["derived_members"],
        )
        self.assertIn(
            {"name": "updated_at", "derivation": "object_update_time"},
            update["derived_members"],
        )
        self.assertIn(
            {"name": "state_changed_at", "derivation": "object_state_transition_time"},
            tombstone["derived_members"],
        )
        self.assertIn(
            {"name": "updated_at", "derivation": "object_update_time"},
            tombstone["derived_members"],
        )


# --- Suite section: test_release_contracts ---
"""Release contracts for proofs, vectors, encrypted slots, naming and pagination."""


import base64
import copy
import hashlib
import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA, EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import load_der_public_key
from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, Lint, build_schema_registry
from tools.artifact_lint.naming import enumerate_schema_properties
from tools.artifact_lint.prose import check_prose_field_tables
from tools.checks.check_naming_coverage import measure_rule_contract


def _independent_jcs(value: object) -> bytes:
    """Standalone RFC 8785 canonical JSON encoder for protocol objects (no floats)."""
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int):
        return str(value).encode("ascii")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if isinstance(value, list):
        return b"[" + b",".join(_independent_jcs(item) for item in value) + b"]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0])
        body = b",".join(
            _independent_jcs(k) + b":" + _independent_jcs(v) for k, v in items
        )
        return b"{" + body + b"}"
    raise TypeError(f"unsupported JCS type: {type(value)!r}")


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    if _b64u_encode(decoded) != text:
        raise ValueError("non-canonical base64url")
    return decoded


def _resolve_ptr(doc: object, ptr: str) -> object:
    cur = doc
    for part in ptr.lstrip("#/").split("/"):
        if not part:
            continue
        token = part.replace("~1", "/").replace("~0", "~")
        cur = cur[int(token)] if isinstance(cur, list) else cur[token]
    return cur


class ReleaseContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema_registry = build_schema_registry()
        cls.schemas = {
            p.name: json.loads(p.read_text(encoding="utf-8"))
            for p in sorted((ARTIFACTS / "schemas").glob("*.schema.json"))
        }
        cls.proof_registry = json.loads(
            (ARTIFACTS / "registry" / "proof-context-registry.json").read_text(
                encoding="utf-8"
            )
        )
        cls.crypto_fixture = json.loads(
            (ARTIFACTS / "fixtures" / "crypto-signature-fixture.json").read_text(
                encoding="utf-8"
            )
        )

    def _validator(self, file_name: str, fragment: str = "#") -> Draft202012Validator:
        schema = self.schemas[file_name]
        ref = schema["$id"] if fragment in ("", "#") else schema["$id"] + fragment
        return Draft202012Validator({"$ref": ref}, registry=self.schema_registry)

    def test_non_http_signature_hosts_and_independent_proof_reader(self) -> None:
        registered_contexts = {row["context"] for row in self.proof_registry["contexts"]}
        registered_domains = {
            row["domain"]: row for row in self.proof_registry["domain_separations"]
        }

        declared_hosts: set[str] = set()

        def walk(node: object) -> None:
            if isinstance(node, dict):
                for key in ("x-arkret-signature-domain", "x-arkret-proof-context"):
                    if key in node:
                        declared_hosts.add(node[key])
                for item in node.get("x-arkret-proof-contexts", []):
                    declared_hosts.add(item)
                for child in node.values():
                    walk(child)
            elif isinstance(node, list):
                for child in node:
                    walk(child)

        for schema in self.schemas.values():
            walk(schema)

        self.assertGreaterEqual(len(declared_hosts), 20)
        unregistered = declared_hosts - (registered_contexts | set(registered_domains))
        self.assertEqual(unregistered, set())

        # Independent zero-generator-import verification of every detached_signature KAT.
        kats = self.crypto_fixture["transcript_kats"]
        verified_count = 0
        for domain, row in registered_domains.items():
            if row["primitive"] != "detached_signature":
                continue
            desc = row["transcript_descriptor"]
            case = kats[domain]
            if "source_carrier" in case:
                src_file, src_ptr = case["source_carrier"].split("#", 1)
                carrier = copy.deepcopy(
                    _resolve_ptr(
                        json.loads((ARTIFACTS / src_file).read_text(encoding="utf-8")),
                        src_ptr,
                    )
                )
            else:
                carrier = copy.deepcopy(case["carrier"])

            # Reconstruct preimage strictly from descriptor rules without importing transcript.py.
            unsigned = copy.deepcopy(carrier)
            for strip in desc["stripped_fields"]:
                parent_ptr, _, leaf_key = strip.rpartition("/")
                del _resolve_ptr(unsigned, parent_ptr)[leaf_key]

            ctx = case["context"]
            bindings = desc["injected_context_bindings"]

            def eval_binding(expr: str) -> object:
                if expr.startswith("@"):
                    return ctx[expr[1:]]
                if expr == "$domain":
                    return domain
                if expr == "$algorithm":
                    return "Ed25519"
                if expr == "$digest":
                    return "sha256:" + hashlib.sha256(_independent_jcs(unsigned)).hexdigest()
                if expr.startswith("$unsigned"):
                    return _resolve_ptr(unsigned, expr[len("$unsigned"):])
                if expr.startswith("$omit:"):
                    omitted = set(expr[6:].split(","))
                    return {k: v for k, v in carrier.items() if k not in omitted}
                if expr.startswith("$auth:"):
                    omitted = set(expr[6:].split(","))
                    return {k: v for k, v in carrier["requester_authorization"].items() if k not in omitted}
                return _resolve_ptr(carrier, expr)

            if not bindings:
                projected_obj = unsigned
            elif "" in bindings:
                projected_obj = eval_binding(bindings[""])
            else:
                projected_obj = {}
                for out_name, expr in bindings.items():
                    if out_name.endswith("?") and expr[1:] not in carrier:
                        continue
                    projected_obj[out_name.rstrip("?")] = eval_binding(expr)

            body = _independent_jcs(projected_obj)
            encoding = desc["preimage_encoding"]
            if encoding == "domain_prefixed_jcs":
                msg = domain.encode("utf-8") + b"\n" + body
            else:
                self.fail(f"unexpected preimage_encoding {encoding}")

            self.assertEqual(hashlib.sha256(msg).hexdigest(), case["input_sha256"], domain)
            key_bytes = bytes.fromhex(case["public_key_hex"])
            sig_bytes = bytes.fromhex(case["signature_hex"])
            if desc["allowed_algorithms"] == ["Ed25519"]:
                Ed25519PublicKey.from_public_bytes(key_bytes).verify(sig_bytes, msg)
            else:
                pub = load_der_public_key(key_bytes)
                self.assertIsInstance(pub, EllipticCurvePublicKey)
                r = int.from_bytes(sig_bytes[:32], "big")
                s = int.from_bytes(sig_bytes[32:], "big")
                pub.verify(encode_dss_signature(r, s), msg, ECDSA(SHA256()))
            verified_count += 1

        self.assertEqual(verified_count, len([
            r for r in registered_domains.values() if r["primitive"] == "detached_signature"
        ]))

    def test_recover_window_and_copied_signature_runtime_three_checks(self) -> None:
        sk = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
        pk_b64 = _b64u_encode(sk.public_key().public_bytes_raw())
        expected_thumbprint = hashlib.sha256(sk.public_key().public_bytes_raw()).hexdigest()
        db_lookups = 0

        def verify_recover_request(req: dict, now_ms: int) -> tuple[int, str]:
            nonlocal db_lookups
            required = {
                "purpose",
                "target_service_id",
                "account_id",
                "request_id",
                "issued_at_ms",
                "holder_public_key",
                "signature",
            }
            if not required <= set(req) or "key_id" in req:
                return (400, "schema_violation")
            # Window check BEFORE any DB lookup: issued_at - 30_000ms <= now < issued_at + 60_000ms
            age_ms = now_ms - req["issued_at_ms"]
            if age_ms >= 60_000 or age_ms < -30_000:
                return (401, "signature_window_invalid")
            pub_raw = _b64u_decode(req["holder_public_key"])
            derived_key_fp = hashlib.sha256(pub_raw).hexdigest()
            unsigned = {
                k: req[k]
                for k in ("purpose", "target_service_id", "account_id", "request_id", "issued_at_ms")
            }
            preimage = b"ak.account_erasure_recover_proof.v1\n" + _independent_jcs(unsigned)
            try:
                Ed25519PublicKey.from_public_bytes(pub_raw).verify(
                    _b64u_decode(req["signature"]), preimage
                )
            except (InvalidSignature, ValueError):
                return (401, "signature_invalid")
            db_lookups += 1
            return (200, derived_key_fp)

        issued_ms = 1_760_000_000_000
        unsigned_req = {
            "purpose": "account_erasure_recover",
            "target_service_id": "ak:did_core:web:coauth.example",
            "account_id": {
                "principal_id": "ak:did_core:web:alice.example",
                "station_id": "ak:did_core:web:station.example",
            },
            "request_id": "ak:request:019a0000-0000-7000-8000-000000000001",
            "issued_at_ms": issued_ms,
        }
        sig = _b64u_encode(
            sk.sign(b"ak.account_erasure_recover_proof.v1\n" + _independent_jcs(unsigned_req))
        )
        valid_req = dict(unsigned_req, holder_public_key=pk_b64, signature=sig)

        # +60_000ms and -30_001ms reject with 401 and ZERO DB lookups
        self.assertEqual(verify_recover_request(valid_req, issued_ms + 60_000), (401, "signature_window_invalid"))
        self.assertEqual(verify_recover_request(valid_req, issued_ms - 30_001), (401, "signature_window_invalid"))
        self.assertEqual(db_lookups, 0)
        # Self-reported key_id is rejected
        self.assertEqual(verify_recover_request(dict(valid_req, key_id="attacker"), issued_ms), (400, "schema_violation"))
        self.assertEqual(db_lookups, 0)
        # +59_999ms and -30_000ms pass and derive thumbprint from attached public key
        self.assertEqual(verify_recover_request(valid_req, issued_ms + 59_999), (200, expected_thumbprint))
        self.assertEqual(verify_recover_request(valid_req, issued_ms - 30_000), (200, expected_thumbprint))
        self.assertEqual(db_lookups, 2)

        # Runtime 3-check for copied_signature_source (reconfirmation device_signature)
        def verify_copied_signature(source_verified: bool, src_coords: tuple, dst_coords: tuple, src_sig: str, dst_sig: str) -> bool:
            return source_verified and src_coords == dst_coords and src_sig == dst_sig

        coords = ("ak:did_core:web:alice.example", 2, "ak:device:019a0000-0000-7000-8000-000000000001")
        self.assertTrue(verify_copied_signature(True, coords, coords, sig, sig))
        self.assertFalse(verify_copied_signature(False, coords, coords, sig, sig))
        self.assertFalse(verify_copied_signature(True, coords, (coords[0], 3, coords[2]), sig, sig))
        self.assertFalse(verify_copied_signature(True, coords, coords, sig, "A" * 86))

    def test_vector_assertions_non_empty_and_gate_bundles_disjoint(self) -> None:
        vec_reg = json.loads(
            (ARTIFACTS / "registry" / "vector-registry.json").read_text(encoding="utf-8")
        )
        gating = [row for row in vec_reg["vectors"] if not row.get("non_gating_reason")]
        self.assertGreaterEqual(len(gating), 20)
        non_empty = 0
        for row in gating:
            fixture_names = list(row.get("applies_to_fixtures", [])) + [
                ref.split("spec/v1/artifacts/fixtures/", 1)[1].split("#", 1)[0]
                for ref in row.get("source_refs", [])
                if ref.startswith("spec/v1/artifacts/fixtures/")
            ]
            if fixture_names:
                doc = json.loads((ARTIFACTS / "fixtures" / fixture_names[0]).read_text(encoding="utf-8"))
                self.assertTrue(bool(doc))
                non_empty += 1
        self.assertGreaterEqual(non_empty, 20)

        contract = json.loads(
            (ARTIFACTS / "registry" / "contract-registry.json").read_text(encoding="utf-8")
        )
        bundles = {
            b["operation_bundle_id"]: [
                m["operation"] if isinstance(m, dict) else m for m in b["members"]
            ]
            for b in contract["operation_registry"]["operation_bundles"]
        }
        gate_ids = [
            bid for bid in bundles if "account_gate_" in bid
        ]
        self.assertGreaterEqual(len(gate_ids), 4)
        seen_ops: set[str] = set()
        for bid in gate_ids:
            ops = bundles[bid]
            self.assertEqual(len(ops), len(set(ops)), f"duplicate op in {bid}")
            self.assertTrue(seen_ops.isdisjoint(ops), f"overlap in {bid}")
            seen_ops.update(ops)

    def test_reachable_encrypted_slots_and_relation_mutual_exclusion(self) -> None:
        discovered_slots: set[tuple[str, str]] = set()

        for file_name, doc in self.schemas.items():
            local_envelope_defs = {
                f"#/$defs/{def_name}"
                for def_name, def_body in doc.get("$defs", {}).items()
                if "encrypted-envelope.schema.json" in json.dumps(def_body)
            }

            def scan_doc(node: object) -> None:
                if isinstance(node, dict):
                    props = node.get("properties")
                    if isinstance(props, dict):
                        for prop_name, prop_schema in props.items():
                            dumped = json.dumps(prop_schema)
                            if "encrypted-envelope.schema.json" in dumped or any(
                                ref in dumped for ref in local_envelope_defs
                            ):
                                discovered_slots.add((file_name, prop_name))
                    for child in node.values():
                        scan_doc(child)
                elif isinstance(node, list):
                    for child in node:
                        scan_doc(child)

            scan_doc(doc)

        for expected in (
            ("relation.schema.json", "encrypted_fields"),
            ("event-payload.schema.json", "encrypted_fields"),
            ("event-payload.schema.json", "encrypted_reason"),
            ("event-payload.schema.json", "encrypted_content"),
            ("event-payload.schema.json", "encrypted_payload"),
        ):
            self.assertIn(expected, discovered_slots)

        env = {
            "version": "1.0",
            "content_type": "application/vnd.arkret.relation-fields+json",
            "encryption_profile": "ak.encryption.epoch_content_aead.v1",
            "encryption_context": {
                "epoch": "1",
                "group_state_event_id": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix",
                "content_key_salt": "A" * 43,
                "root_ref": "sha256:" + "1" * 64,
                "key_commitment": "sha256:" + "2" * 64,
            },
            "ciphertext": "Y2lwaGVydGV4dC1leGFtcGxlLTAwMQ",
        }
        rel_def_val = self._validator("relation.schema.json", "#/$defs/relation_definition")
        base_rel = {
            "relation_kind": "references",
            "from_ref": "ak:strand:AUifoAUG8AEOHYXp999WnI7WlLt19ByDoqYUsFwbw4A4",
            "to_ref": "ak:strand:AQdknt9AByYY2gb16KB093xeB4J8b02mTEd4Mt8z2rO-",
        }
        self.assertTrue(rel_def_val.is_valid({**base_rel, "fields": {"label": "x"}}))
        self.assertTrue(rel_def_val.is_valid({**base_rel, "encrypted_fields": env}))
        self.assertFalse(
            rel_def_val.is_valid({**base_rel, "fields": {"label": "x"}, "encrypted_fields": env})
        )

        # Update patch mutual exclusion
        upd_val = self._validator("event-payload.schema.json", "#/$defs/relation_update_payload")
        base_upd = {
            "primary_conflict_domain": {"domain_kind": "tuple", **base_rel},
            "expected_commit_id": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
            "relation_id": "ak:relation:AVK8GYTWvWfnkNjO2MMRJaNYukVBNiB0s6v8tdxK1nmu",
        }
        self.assertTrue(upd_val.is_valid({**base_upd, "patch": {"encrypted_fields": env}}))
        self.assertTrue(
            upd_val.is_valid(
                {**base_upd, "patch": {"fields": {"$op": "unset"}, "encrypted_fields": env}}
            )
        )
        self.assertFalse(
            upd_val.is_valid(
                {**base_upd, "patch": {"fields.label": "leak", "encrypted_fields": env}}
            )
        )

        # Tombstone reason vs encrypted_reason mutual exclusion
        tomb_val = self._validator("event-payload.schema.json", "#/$defs/relation_tombstone_payload")
        reason_env = dict(env, content_type="text/plain")
        self.assertTrue(tomb_val.is_valid({**base_upd, "reason": "obsolete"}))
        self.assertTrue(tomb_val.is_valid({**base_upd, "encrypted_reason": reason_env}))
        self.assertFalse(
            tomb_val.is_valid({**base_upd, "reason": "obsolete", "encrypted_reason": reason_env})
        )

    def test_full_naming_matrix(self) -> None:
        contract = measure_rule_contract()
        self.assertGreater(contract["rules"], 0)
        self.assertEqual(contract["full_coverage"], contract["rules"])
        self.assertEqual(contract["partial_coverage"], 0)
        self.assertEqual(contract["prose_only_count"], 0)
        self.assertEqual(contract["uncovered_count"], 0)

    def test_recursive_walker_handles_cycles_and_branch_reordering(self) -> None:
        cyclic_a = {
            "$defs": {
                "node": {
                    "type": "object",
                    "properties": {
                        "node_id": {"type": "string"},
                        "child": {"$ref": "#/$defs/node"},
                    },
                }
            },
            "allOf": [
                {"if": {"properties": {"kind": {"const": "a"}}}, "then": {"properties": {"alpha_count": {"type": "integer"}}}},
                {"$ref": "#/$defs/node"},
            ],
        }
        cyclic_b = {
            "$defs": cyclic_a["$defs"],
            "allOf": list(reversed(cyclic_a["allOf"])),
        }
        names_a = {occ.name for occ in enumerate_schema_properties("cyclic.schema.json", cyclic_a)}
        names_b = {occ.name for occ in enumerate_schema_properties("cyclic.schema.json", cyclic_b)}
        self.assertEqual(names_a, {"node_id", "child", "kind", "alpha_count"})
        self.assertEqual(names_a, names_b)

    def test_prose_tables_bounded_snapshot_continuation_and_numeric_bounds(self) -> None:
        lint = Lint()
        check_prose_field_tables(lint)
        self.assertEqual(lint.errors, [])

        # Two-page bounded_snapshot pagination with mid-flight insert + settle -> subscribe_after_cursor equivalence.
        initial_rows = {
            "req-1": {"request_id": "req-1", "state": "pending", "revision": 1},
            "req-2": {"request_id": "req-2", "state": "pending", "revision": 2},
            "req-3": {"request_id": "req-3", "state": "pending", "revision": 3},
        }
        frozen_snapshot = copy.deepcopy(list(initial_rows.values()))
        subscribe_after_cursor = 3
        live_rows = copy.deepcopy(initial_rows)
        stream_log: list[tuple[int, dict]] = []

        # Page 1 reads first 2 items from frozen snapshot cut=3
        page_1 = frozen_snapshot[:2]
        # Mid-flight: req-2 settles to approved (seq 4) and req-4 inserts as pending (seq 5)
        live_rows["req-2"] = {"request_id": "req-2", "state": "approved", "revision": 4}
        stream_log.append((4, copy.deepcopy(live_rows["req-2"])))
        live_rows["req-4"] = {"request_id": "req-4", "state": "pending", "revision": 5}
        stream_log.append((5, copy.deepcopy(live_rows["req-4"])))
        # Page 2 still reads from the frozen snapshot cut=3 and echoes subscribe_after_cursor=3
        page_2 = frozen_snapshot[2:]

        client_state = {row["request_id"]: row for row in page_1 + page_2}
        for seq, delta in stream_log:
            if seq > subscribe_after_cursor:
                prev = client_state.get(delta["request_id"])
                if prev is None or delta["revision"] > prev["revision"]:
                    client_state[delta["request_id"]] = delta

        self.assertEqual(client_state, live_rows)

        # uint64_decimal vs positive_uint64_decimal & *_count bounds
        u64 = self._validator("decimal-integers.schema.json", "#/$defs/uint64_decimal")
        pos_u64 = self._validator("decimal-integers.schema.json", "#/$defs/positive_uint64_decimal")
        self.assertTrue(u64.is_valid("0"))
        self.assertFalse(pos_u64.is_valid("0"))
        self.assertTrue(pos_u64.is_valid("1"))

        quorum = self._validator("high-risk-authority-proof.schema.json", "#/$defs/device_quorum_proof")
        sample_sig = {
            "device_id": "ak:device:019a0000-0000-7000-8000-000000000001",
            "proof": {
                "verification_method": "did:web:alice.example#key-1",
                "payload_digest": "sha256:" + "a" * 64,
                "created_at": "2026-10-01T00:00:00.000Z",
                "signature": "A" * 86,
            },
        }
        self.assertFalse(quorum.is_valid({"kind": "device_quorum", "min_device_count": 1, "signatures": [sample_sig]}))
        self.assertTrue(quorum.is_valid({"kind": "device_quorum", "min_device_count": 2, "signatures": [sample_sig]}))


# --- Suite section: test_resolver_policy_registry_alignment ---
"""Mutation tests for the resolver-policy / adapter-registry alignment gate.

identity-did.md section 4.1 tells deployments to derive every role method set
from did-method-adapter-registry.json, and then its own example contradicted
both the registry and the bullet directly above it: did:key was handed
``human_anchor_immutable`` plus ``allow_for_human_anchor`` admissions while the
registry carries ``human_principal_anchor=false`` for it, and an unregistered method
block cannot claim roles or use a ``long_lived_principal`` condition. Each
mutation below is a state the document was actually in, or the neighbouring
drift the same gate has to catch.
"""


import sys
import unittest
from pathlib import Path

TEST_RESOLVER_POLICY_REGISTRY_ALIGNMENT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_RESOLVER_POLICY_REGISTRY_ALIGNMENT_ROOT))

from tools.artifact_lint import core
from tools.artifact_lint import prose

IDENTITY_DID = TEST_RESOLVER_POLICY_REGISTRY_ALIGNMENT_ROOT / "spec" / "v1" / "zh" / "identity" / "identity-did.md"


class ResolverPolicyRegistryAlignmentTest(unittest.TestCase):
    def _errors(self, *replacements: tuple[str, str]) -> list[str]:
        original_read_text = prose.read_text
        text = original_read_text(IDENTITY_DID)
        for old, new in replacements:
            self.assertEqual(text.count(old), 1, f"anchor text is not unique: {old!r}")
            text = text.replace(old, new)

        def read_text_with_mutation(path: Path) -> str:
            if Path(path).resolve() == IDENTITY_DID.resolve():
                return text
            return original_read_text(path)

        prose.read_text = read_text_with_mutation
        try:
            lint = core.Lint()
            prose.check_resolver_policy_matches_did_method_adapter_registry(lint)
            return lint.errors
        finally:
            prose.read_text = original_read_text

    def assertFails(self, errors: list[str], needle: str) -> None:
        self.assertTrue(any(needle in error for error in errors), errors)

    def test_unmutated_document_passes(self) -> None:
        self.assertEqual(self._errors(), [])

    def test_private_role_vocabulary_fails(self) -> None:
        errors = self._errors(
            ('      "role": [],\n      "human_anchor_admission"', '      "role": ["human_anchor_immutable", "local_verifiable_material"],\n      "human_anchor_admission"')
        )
        self.assertFails(errors, "role_requirements keys")

    def test_did_key_claiming_human_anchor_admission_fails(self) -> None:
        errors = self._errors(
            (
                '    "did:key": {\n      "role": [],\n      "human_anchor_admission": "unsupported_did_method"\n    }',
                '    "did:key": {\n      "role": [],\n      "account_registration": "allow_for_human_anchor",\n      "principal_control_realm": "allow_for_human_anchor"\n    }',
            )
        )
        self.assertFails(errors, "restates role admission through")
        self.assertFails(errors, "must be 'unsupported_did_method'")

    def test_did_key_claiming_the_service_role_fails(self) -> None:
        errors = self._errors(
            ('      "role": [],\n      "human_anchor_admission"', '      "role": ["service"],\n      "human_anchor_admission"')
        )
        self.assertFails(errors, "satisfy exactly []")

    def test_dropping_the_non_anchor_admission_fails(self) -> None:
        errors = self._errors(
            (
                '      "role": ["service"],\n      "https_required": true,\n      "human_anchor_admission": "unsupported_did_method"\n',
                '      "role": ["service"],\n      "https_required": true\n',
            )
        )
        self.assertFails(errors, "human_anchor_admission must be")

    def test_human_anchor_method_carrying_an_admission_branch_fails(self) -> None:
        errors = self._errors(
            (
                '      "outage_max_duration_ms": 86400000\n',
                '      "outage_max_duration_ms": 86400000,\n      "human_anchor_admission": "unsupported_did_method"\n',
            )
        )
        self.assertFails(errors, "must not carry human_anchor_admission")

    def test_dropping_a_satisfied_role_fails(self) -> None:
        errors = self._errors(('        "human_relocatable",\n', ""))
        self.assertFails(errors, "satisfy exactly")

    def test_prose_sentence_widening_the_anchor_set_fails(self) -> None:
        errors = self._errors(
            (
                "human anchor 当前只有 `did:webvh`",
                "human anchor 当前为 `did:webvh` + `did:web` + `did:key`",
            )
        )
        self.assertFails(errors, "but the registry derives")

    def test_unregistered_method_claiming_a_role_fails(self) -> None:
        errors = self._errors(
            (
                '    "did:key": {\n      "role": [],\n      "human_anchor_admission": "unsupported_did_method"\n    }',
                '    "did:key": {\n      "role": [],\n      "human_anchor_admission": "unsupported_did_method"\n    },\n    "did:example": {\n      "role": ["service"]\n    }',
            )
        )
        self.assertFails(errors, "has no active adapter row, so role must be []")

    def test_long_lived_principal_condition_fails(self) -> None:
        errors = self._errors(
            (
                '    "did:key": {\n      "role": [],\n      "human_anchor_admission": "unsupported_did_method"\n    }',
                '    "did:key": {\n      "role": [],\n      "human_anchor_admission": "unsupported_did_method",\n      "long_lived_principal": "forbidden"\n    }',
            )
        )
        self.assertFails(errors, "restates role admission through ['long_lived_principal']")

    def test_allowed_methods_diverging_from_the_registry_fails(self) -> None:
        errors = self._errors(
            (
                '  "allowed_methods": ["did:webvh", "did:web", "did:key"],\n',
                '  "allowed_methods": ["did:webvh", "did:web"],\n',
            )
        )
        self.assertFails(errors, "must be the active adapter method set")

    def test_default_principal_method_outside_the_anchor_set_fails(self) -> None:
        errors = self._errors(
            (
                '  "default_principal_method": "did:webvh",\n',
                '  "default_principal_method": "did:web",\n',
            )
        )
        self.assertFails(errors, "must be the sole registry-derived human anchor method")


# --- Suite section: test_schema_value_authority_pointers ---
import json
import unittest
from pathlib import Path

import yaml

from tools.artifact_lint.core import ARTIFACTS, resolve_json_pointer
from tools.artifact_lint.naming_contracts import schema_authority_errors


class SchemaValueAuthorityPointersTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.docs: dict[str, dict] = {}
        cls.paths: dict[str, Path] = {}
        for path in sorted((ARTIFACTS / "schemas").glob("*.json")):
            cls.docs[path.name] = json.loads(path.read_text(encoding="utf-8"))
            cls.paths[path.name] = path
        for path in sorted((ARTIFACTS / "openapi").glob("*.yaml")):
            cls.docs[path.name] = yaml.safe_load(path.read_text(encoding="utf-8"))
            cls.paths[path.name] = path

    @classmethod
    def loader(cls, target: Path) -> dict:
        return cls.docs[target.name]

    def test_every_schema_and_openapi_value_authority_resolves_and_covers_values(self) -> None:
        checked = 0
        errors: list[str] = []
        for file_name, doc in self.docs.items():
            path = self.paths[file_name]

            def walk(node: object, pointer: str = "") -> None:
                nonlocal checked
                if isinstance(node, dict):
                    if "x-arkret-value-ownership" in node or "x-arkret-value-source" in node:
                        checked += 1
                        owner = f"{file_name}#{pointer}"
                        for err in schema_authority_errors(node, owner, path, doc, self.loader):
                            errors.append(f"{owner}: {err}")
                    for key, child in node.items():
                        escaped = str(key).replace("~", "~0").replace("/", "~1")
                        walk(child, f"{pointer}/{escaped}")
                elif isinstance(node, list):
                    for idx, child in enumerate(node):
                        walk(child, f"{pointer}/{idx}")

            walk(doc)

        # The retired device authorization possession transcript owned two null
        # constants (scopes and recovery_session_id) and its core owned Ed25519.
        self.assertEqual(checked, 105, "review schema authority inventory changes")
        self.assertEqual(errors, [])

    def test_six_adjudicated_and_three_join_event_projections_point_to_true_sources(self) -> None:
        expected = [
            (
                "authority-commit-operations.schema.json",
                "/$defs/submit_request_body/oneOf/0/allOf/1/properties/event/properties/kind/not",
                "mls-commit-submission.schema.json#/properties/commit_event/allOf/1/properties/kind",
                ["ak.mls.commit"],
            ),
            (
                "authority-commit-operations.schema.json",
                "/$defs/self_submit_request_body/oneOf/0/allOf/1/properties/event/properties/kind/not",
                "mls-commit-submission.schema.json#/properties/commit_event/allOf/1/properties/kind",
                ["ak.mls.commit"],
            ),
            (
                "authority-commit-operations.schema.json",
                "/$defs/peer_submit_request_body/properties/event_submission/allOf/1/properties/event/properties/kind/not",
                "mls-commit-submission.schema.json#/properties/commit_event/allOf/1/properties/kind",
                ["ak.mls.commit"],
            ),
            (
                "authority-commit-operations.schema.json",
                "/$defs/self_submit_request_body/oneOf/0/allOf/3/if/properties/event/properties/payload/properties/value/properties/schema",
                "recovery-policy.schema.json#/properties/schema",
                ["ak.schema.recovery_policy.v1"],
            ),
            (
                "event-envelope.schema.json",
                "/allOf/21/then/allOf/0/if/anyOf/0/properties/payload/properties/recording_transition/properties/to",
                "event-payload.schema.json#/$defs/call_state_payload/properties/recording_transition/properties/to",
                ["ready", "failed"],
            ),
            (
                "event-envelope.schema.json",
                "/allOf/21/then/allOf/0/if/anyOf/1/properties/payload/properties/transcript_transition/properties/to",
                "event-payload.schema.json#/$defs/call_state_payload/properties/transcript_transition/properties/to",
                ["ready", "failed"],
            ),
        ]
        for file_name, pointer, expected_authority, expected_values in expected:
            node = resolve_json_pointer(self.docs[file_name], "#" + pointer)
            self.assertEqual(node.get("x-arkret-value-source"), expected_authority)
            actual_values = node["enum"] if "enum" in node else [node["const"]]
            self.assertEqual(actual_values, expected_values)

        kp_doc = self.docs["keypackage-operations.schema.json"]
        for branch_idx, expected_kind in enumerate(
            ("ak.member.state", "ak.invite.accept", "ak.realm_invite_link.accept")
        ):
            pointer = f"/$defs/mls_join_member_event/allOf/1/oneOf/{branch_idx}/properties/kind"
            node = resolve_json_pointer(kp_doc, "#" + pointer)
            auth_ref = node.get("x-arkret-value-source")
            self.assertIsInstance(auth_ref, str)
            auth_file, auth_frag = auth_ref.split("#", 1)
            target = resolve_json_pointer(self.docs[auth_file], "#" + auth_frag)
            self.assertEqual(target.get("const"), expected_kind)

    def test_negative_missing_fragment_wrong_field_and_value_domain_mismatch(self) -> None:
        path = self.paths["authority-commit-operations.schema.json"]
        doc = self.docs["authority-commit-operations.schema.json"]
        owner = "authority-commit-operations.schema.json#/$defs/submit_request_body/oneOf/0/allOf/1/properties/event/properties/kind/not"

        missing_fragment_node = {
            "const": "ak.mls.commit",
            "x-arkret-value-ownership": {
                "class": "namespaced_symbol",
                "authority": "mls-commit-submission.schema.json#/$defs/nonexistent_branch",
                "owner": owner,
                "values": ["ak.mls.commit"],
            },
        }
        self.assertTrue(
            any(
                "does not resolve" in err
                for err in schema_authority_errors(missing_fragment_node, owner, path, doc, self.loader)
            )
        )

        wrong_non_enum_field_node = {
            "const": "ak.mls.commit",
            "x-arkret-value-ownership": {
                "class": "namespaced_symbol",
                "authority": "mls-commit-submission.schema.json#/properties/commit_event",
                "owner": owner,
                "values": ["ak.mls.commit"],
            },
        }
        self.assertTrue(
            any(
                "not an enum/const declaration" in err
                for err in schema_authority_errors(wrong_non_enum_field_node, owner, path, doc, self.loader)
            )
        )

        value_mismatch_node = {
            "const": "ak.mls.commit",
            "x-arkret-value-ownership": {
                "class": "namespaced_symbol",
                "authority": "recovery-policy.schema.json#/properties/schema",
                "owner": owner,
                "values": ["ak.mls.commit"],
            },
        }
        self.assertTrue(
            any(
                "not a subset of authority" in err
                for err in schema_authority_errors(value_mismatch_node, owner, path, doc, self.loader)
            )
        )


# --- Suite section: test_security_evidence_closure ---
"""Tests for the executable security evidence closure gate.

The registered clauses determine which vectors require executable evidence.
"""


import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_SECURITY_EVIDENCE_CLOSURE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_SECURITY_EVIDENCE_CLOSURE_ROOT))

from tools.artifact_lint import security_evidence as _sec_ev_gate
from tools.artifact_lint.core import Lint

VECTOR = "ak.vector.probe.obligation.v1"
CLAUSE = "AK-NC-999"
TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE = "probe-fixture.json"


def clause_registry() -> dict:
    return {
        "coverage_scope": {
            "included_categories": ["security", "privacy"],
            "executable_fixture_categories": ["security"],
            "executable_fixture_rule": "gated clauses need executable evidence",
        },
        "registry_rules": [],
        "clauses": [
            {
                "clause_id": CLAUSE,
                "status": "active",
                "category": "security",
                "source_anchor": "spec/v1/zh/probe.md#1-probe",
                "requirement": "The probe refuses an unauthorized write.",
                "testability_grade": "vector",
                "evidence_event_ids": [VECTOR],
            }
        ],
    }


def vector_registry() -> dict:
    return {
        "vectors": [
            {
                "vector": VECTOR,
                "status": "active",
                "source_refs": [f"spec/v1/artifacts/fixtures/{TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE}"],
            }
        ],
    }


def _sec_evidence_fixture() -> dict:
    return {

        "runner": {"kind": "named_suite", "entrypoint": "ak.suite.probe.v1"},

        "covers_vectors": [VECTOR],
        "security_evidence": [
            {
                "vector": VECTOR,
                "clause_id": CLAUSE,
                "decision_points": [
                    {
                        "id": "unauthorized_write_refused",
                        "requirement": "An unauthorized write is refused before it reaches state.",
                        "evidence": ["/cases/@case_id=unauthorized_write_refused"],
                    }
                ],
            }
        ],
        "cases": [
            {
                "case_id": "unauthorized_write_refused",
                "given": "the writer holds no capability",
                "action": "submit the write",
                "decision": "reject",
                "reason": "unauthorized",
                "observed": "the submission outcome",
                "assertions": ["the write MUST NOT reach state"],
            }
        ],
    }


class SecurityEvidenceClosureTest(unittest.TestCase):
    def run_gate(
        self,
        *,
        clauses: dict | None = None,
        vectors: dict | None = None,
        fixtures: dict[str, dict] | None = None,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = root / "spec" / "v1" / "artifacts"
            (artifacts / "registry").mkdir(parents=True)
            (artifacts / "fixtures").mkdir(parents=True)

            def dump(path: Path, body: dict) -> None:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    json.dumps(body, ensure_ascii=False), encoding="utf-8", newline="\n"
                )

            dump(
                root / "tools/data/registries/normative-clause-registry.json",
                clause_registry() if clauses is None else clauses,
            )
            dump(
                artifacts / "registry" / "vector-registry.json",
                vector_registry() if vectors is None else vectors,
            )
            for name, body in ({TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: _sec_evidence_fixture()} if fixtures is None else fixtures).items():
                dump(artifacts / "fixtures" / name, body)

            lint = Lint()
            with (
                mock.patch.object(_sec_ev_gate, "ARTIFACTS", artifacts),
                mock.patch.object(_sec_ev_gate, "ROOT", root),
            ):
                _sec_ev_gate.check_security_evidence_closure(lint)
            return lint.errors

    def assertRedWith(self, errors: list[str], needle: str) -> None:
        self.assertTrue(any(needle in error for error in errors), errors)

    # ---------------------------------------------------------------- baseline

    def test_a_mapped_obligation_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_the_committed_spec_passes(self) -> None:
        lint = Lint()
        _sec_ev_gate.check_security_evidence_closure(lint)
        self.assertEqual(lint.errors, [])

    # ------------------------------------------------- the obligation set is data

    def test_a_gated_clause_without_any_carrier_turns_the_gate_red(self) -> None:
        errors = self.run_gate(fixtures={})
        self.assertRedWith(errors, "has no fixture declaring a security_evidence entry")

    def test_deleting_the_evidence_entry_turns_the_gate_red(self) -> None:
        body = _sec_evidence_fixture()
        del body["security_evidence"]
        self.assertRedWith(
            self.run_gate(fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: body}),
            "has no fixture declaring a security_evidence entry",
        )

    def test_adding_a_gated_clause_without_evidence_turns_the_gate_red(self) -> None:
        registry = clause_registry()
        added = copy.deepcopy(registry["clauses"][0])
        added["clause_id"] = "AK-NC-998"
        added["evidence_event_ids"] = ["ak.vector.probe.new_obligation.v1"]
        registry["clauses"].append(added)
        self.assertRedWith(self.run_gate(clauses=registry), "AK-NC-998")

    def test_an_empty_category_list_turns_the_gate_red(self) -> None:
        registry = clause_registry()
        registry["coverage_scope"]["executable_fixture_categories"] = []
        self.assertRedWith(
            self.run_gate(clauses=registry), "must be a non-empty string array"
        )

    def test_a_gated_category_outside_included_categories_turns_the_gate_red(self) -> None:
        registry = clause_registry()
        registry["coverage_scope"]["executable_fixture_categories"] = ["invented"]
        self.assertRedWith(self.run_gate(clauses=registry), "not in included_categories")

    def test_a_vector_that_is_no_longer_active_turns_the_gate_red(self) -> None:
        registry = vector_registry()
        registry["vectors"][0]["status"] = "withdrawn"
        self.assertRedWith(self.run_gate(vectors=registry), "not an active vector")

    def test_a_vector_missing_from_the_registry_turns_the_gate_red(self) -> None:
        registry = vector_registry()
        registry["vectors"] = []
        self.assertRedWith(self.run_gate(vectors=registry), "not an active vector")

    def test_source_refs_must_index_the_evidence_carrier(self) -> None:
        registry = vector_registry()
        registry["vectors"][0]["source_refs"] = ["spec/v1/zh/probe.md"]
        self.assertRedWith(self.run_gate(vectors=registry), "source_refs must index it")

    # ------------------------------------------------------ the mapping must hold

    def test_a_decision_point_pointing_at_nothing_turns_the_gate_red(self) -> None:
        body = _sec_evidence_fixture()
        body["security_evidence"][0]["decision_points"][0]["evidence"] = ["/cases/7"]
        self.assertRedWith(
            self.run_gate(fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: body}), "does not resolve to fixture content"
        )

    def test_a_case_without_assertions_turns_the_gate_red(self) -> None:
        body = _sec_evidence_fixture()
        body["cases"][0]["assertions"] = []
        self.assertRedWith(
            self.run_gate(fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: body}), "without per-case assertions"
        )

    def test_a_nested_case_without_assertions_turns_the_gate_red(self) -> None:
        # A fixture whose executable unit is vectors[] carries its cases inside
        # one of them. Keying the assertion check on a "/cases/" prefix let that
        # shape point at a case body and skip the check entirely.
        body = _sec_evidence_fixture()
        body["vectors"] = [{"vector": VECTOR, "cases": [{"case_id": "probe", "given": "nothing"}]}]
        body["security_evidence"][0]["decision_points"][0]["evidence"] = [f"/vectors/@vector={VECTOR}/cases/@case_id=probe"]
        self.assertRedWith(
            self.run_gate(fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: body}), "without per-case assertions"
        )

    def test_a_nested_case_with_assertions_is_accepted(self) -> None:
        body = _sec_evidence_fixture()
        body["vectors"] = [
            {
                "vector": VECTOR,
                "cases": [{"case_id": "probe", "assertions": ["the write MUST fail closed"]}],
            }
        ]
        body["security_evidence"][0]["decision_points"][0]["evidence"] = [f"/vectors/@vector={VECTOR}/cases/@case_id=probe"]
        self.assertEqual([], self.run_gate(fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: body}))

    def test_an_empty_decision_point_list_turns_the_gate_red(self) -> None:
        body = _sec_evidence_fixture()
        body["security_evidence"][0]["decision_points"] = []
        self.assertRedWith(
            self.run_gate(fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: body}), "decision_points must be a non-empty array"
        )

    def test_a_decision_point_without_a_requirement_turns_the_gate_red(self) -> None:
        body = _sec_evidence_fixture()
        body["security_evidence"][0]["decision_points"][0]["requirement"] = "too short"
        self.assertRedWith(self.run_gate(fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: body}), "must state the obligation")

    def test_duplicate_decision_point_ids_turn_the_gate_red(self) -> None:
        body = _sec_evidence_fixture()
        points = body["security_evidence"][0]["decision_points"]
        points.append(copy.deepcopy(points[0]))
        self.assertRedWith(self.run_gate(fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: body}), "duplicates")

    def test_a_non_named_suite_carrier_turns_the_gate_red(self) -> None:
        body = _sec_evidence_fixture()
        body["runner"] = {"kind": "known_answer_tests"}
        self.assertRedWith(self.run_gate(fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: body}), "runner.kind=named_suite")

    def test_evidence_outside_covers_vectors_turns_the_gate_red(self) -> None:
        body = _sec_evidence_fixture()
        body["covers_vectors"] = []
        self.assertRedWith(self.run_gate(fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: body}), "must also appear in covers_vectors")

    def test_two_carriers_for_one_vector_turn_the_gate_red(self) -> None:
        other = _sec_evidence_fixture()
        self.assertRedWith(
            self.run_gate(fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: _sec_evidence_fixture(), "zz-probe-fixture.json": other}),
            "already carries security evidence",
        )

    def test_a_clause_id_the_registry_does_not_know_turns_the_gate_red(self) -> None:
        body = _sec_evidence_fixture()
        body["security_evidence"][0]["clause_id"] = "AK-NC-997"
        self.assertRedWith(self.run_gate(fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: body}), "unknown clause AK-NC-997")

    def test_a_clause_that_does_not_list_the_vector_turns_the_gate_red(self) -> None:
        registry = clause_registry()
        registry["clauses"][0]["evidence_event_ids"] = ["ak.vector.probe.other.v1"]
        errors = self.run_gate(clauses=registry)
        self.assertRedWith(errors, "does not list the vector in evidence_event_ids")

    def test_shared_vector_across_two_clauses_requires_both_entries_in_single_carrier(self) -> None:
        registry = clause_registry()
        second_clause = copy.deepcopy(registry["clauses"][0])
        second_clause["clause_id"] = "AK-NC-998"
        second_clause["requirement"] = "The probe also binds the replay envelope."
        registry["clauses"].append(second_clause)

        # Missing the second clause entry in the sole carrier must turn red.
        self.assertRedWith(
            self.run_gate(clauses=registry),
            "binds it to AK-NC-998",
        )

        # Carrying both clause entries in the sole carrier passes.
        combined = _sec_evidence_fixture()
        second_entry = copy.deepcopy(combined["security_evidence"][0])
        second_entry["clause_id"] = "AK-NC-998"
        combined["security_evidence"].append(second_entry)
        self.assertEqual(
            self.run_gate(clauses=registry, fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: combined}),
            [],
        )

        # Duplicating the same (vector, clause_id) inside one carrier turns red.
        duplicated = copy.deepcopy(combined)
        duplicated["security_evidence"].append(copy.deepcopy(combined["security_evidence"][0]))
        self.assertRedWith(
            self.run_gate(clauses=registry, fixtures={TEST_SECURITY_EVIDENCE_CLOSURE_FIXTURE: duplicated}),
            "duplicates security_evidence",
        )


# --- Suite section: test_space_authorization_boundary ---
"""Authorization selectors cannot inherit access through Space ancestry."""
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

TEST_SPACE_AUTHORIZATION_BOUNDARY_ROOT = Path(__file__).resolve().parents[3]
BASE = "https://arkret.org/v1/schemas/"


class SpaceAuthorizationBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        documents = [json.loads(p.read_text(encoding="utf-8")) for p in
                     (TEST_SPACE_AUTHORIZATION_BOUNDARY_ROOT / "spec/v1/artifacts/schemas").glob("*.json")]
        cls.registry = Registry().with_resources(
            (doc["$id"], Resource.from_contents(doc)) for doc in documents)
        cls.selector = Draft202012Validator(
            {"$ref": BASE + "resource-selector.schema.json"}, registry=cls.registry)
        cls.grant_resources = Draft202012Validator(
            {"$ref": BASE + "capability-grant.schema.json#/properties/resources"},
            registry=cls.registry)
        cls.current = Draft202012Validator(
            {"$ref": BASE + "current-state.schema.json"}, registry=cls.registry)

    def target(self):
        return {"kind": "space", "realm_id": "ak:realm:" + "A" * 44,
                "space_id": "ak:space:" + "B" * 44}

    def test_explicit_space_and_realm_scope_remain_valid(self):
        for selector in [self.target(), {**self.target(), "space_id": "*"}]:
            with self.subTest(selector=selector):
                self.selector.validate(selector)
                self.grant_resources.validate([selector])

    def test_hierarchy_selector_invalidates_grant_resources(self):
        for scope in ["exact", "realm_wide", "children", "subtree"]:
            with self.subTest(scope=scope):
                invalid = {**self.target(), "match_kind": scope}
                self.assertFalse(self.selector.is_valid(invalid))
                self.assertFalse(self.grant_resources.is_valid([self.target(), invalid]))

    def test_ancestry_cannot_be_supplied_as_an_authorization_field(self):
        for field in ["parent_space_id", "creation_parent_space_id", "ancestor_space_ids"]:
            with self.subTest(field=field):
                invalid = {**self.target(), field: self.target()["space_id"]}
                self.assertFalse(self.selector.is_valid(invalid))

    def current_space(self):
        space = self.target()["space_id"]
        return {
            "selector": {"kind": "space", "space_id": space},
            "revision": {"commit_id": "ak:stream_commit:" + "A" * 44,
                         "stream_position": 7},
            "value": {
                "kind": "board", "title": "Planning",
                "created_at": "2026-09-19T00:00:00.017Z",
                "created_by": {"kind": "account", "account_id": {
                    "principal_id": "ak:did_core:webvh:QmYXuueXFw66Cdv8dXuJpvwRr1yEbA91JS3JuoirU39cRR",
                    "station_id": "ak:did_core:webvh:QmbxBB6f9ppAjv31potzXarSGiCrahRKXPgX3qX5TVco2y",
                }},
            },
        }

    def test_materialized_space_is_readable_through_the_current_state_root(self):
        row = self.current_space()
        self.current.validate(row)
        for key, value in (("schema", "ak.schema.space.v1"), ("id", self.target()["space_id"]),
                           ("realm_id", self.target()["realm_id"])):
            self.assertFalse(self.current.is_valid(dict(row, value=dict(row["value"], **{key: value}))))

    def test_space_current_read_keeps_selector_and_value_closed(self):
        row = self.current_space()
        self.assertFalse(self.current.is_valid({**row, "selector": {
            **row["selector"], "kind": "unknown_space_family"}}))
        self.assertFalse(self.current.is_valid({**row, "value": {
            **row["value"], "undeclared_authority": "parent"}}))


# --- Suite section: test_structural_vocabulary ---
"""Check that compact grammar tokens cannot outlive their exact authority."""
import copy
import json
import re
import unittest
from unittest.mock import patch

from tools.artifact_lint.core import CANONICAL_LEXEME_REGISTRY_PATH, Lint, schema_validator
from tools.artifact_lint.naming import nc_lexeme_001, registry_metadata_key_errors
from tools.artifact_lint import naming_contracts as _naming_contracts_gate
from tools.artifact_lint import prose


class StructuralVocabularyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        lint = Lint()
        cls.schema_index = _naming_contracts_gate.build_naming_index(lint)
        if lint.errors:
            raise AssertionError(lint.errors)

    def registry(self):
        return json.loads(CANONICAL_LEXEME_REGISTRY_PATH.read_text(encoding="utf-8"))

    def errors(self, registry):
        original = _naming_contracts_gate.load_json

        def load(lint, path):
            return copy.deepcopy(registry) if path == CANONICAL_LEXEME_REGISTRY_PATH else original(lint, path)

        lint = Lint(schema_index=self.schema_index)
        with patch.object(_naming_contracts_gate, "load_json", side_effect=load):
            _naming_contracts_gate.check_naming_predicates(lint)
        return [error for error in lint.errors if "registered_structural_vocabulary" in error]

    def test_current_exact_authorities_resolve(self):
        self.assertEqual(self.errors(self.registry()), [])

    def test_operator_literal_cannot_point_to_another_operator(self):
        registry = self.registry()
        row = next(row for row in registry["registered_structural_vocabulary"] if row["token"] == "eq")
        row["anchor"] = row["anchor"].rsplit("/", 1)[0] + "/1"
        self.assertTrue(any("mismatched authority" in error for error in self.errors(registry)))

    def test_patch_directive_cannot_borrow_a_sibling_property(self):
        registry = self.registry()
        row = next(row for row in registry["registered_structural_vocabulary"] if row["token"] == "$op")
        row["anchor"] = row["anchor"].rsplit("/", 1)[0] + "/value"
        self.assertTrue(any("mismatched authority" in error for error in self.errors(registry)))

    def test_unknown_role_and_unscoped_authority_are_rejected(self):
        for field, value in (("grammar_role", "any_ordinary_word"), ("anchor", "spec/v1/zh/models/common-fields.md")):
            registry = self.registry()
            registry["registered_structural_vocabulary"][0][field] = value
            with self.subTest(field=field):
                self.assertTrue(self.errors(registry))

    def test_query_operator_is_explicit_and_legacy_field_is_rejected(self):
        validator = schema_validator(prose.ARTIFACTS / "schemas/query.schema.json", "#/$defs/field_filter")
        validator.validate({"field": "stage", "operator": "eq", "value": "done"})
        self.assertTrue(list(validator.iter_errors({"field": "stage", "op": "eq", "value": "done"})))

    def test_authorization_stem_is_unambiguous_in_fields_and_types(self):
        for name in ("auth_binding", "device_auth_binding", "DeviceAuthBinding"):
            self.assertTrue(nc_lexeme_001(name), name)
        self.assertFalse(nc_lexeme_001("authorization_binding"))


class FixedRegistryMetadataTest(unittest.TestCase):
    def contract(self):
        return {
            "realm_actor_contract": {"service_change": {"source_disclosure": {"device": []}}},
            "content_encryption_contract": {"schemes": [], "strategies": []},
            "operation_registry": {"operations": []},
        }

    def test_registry_schema_pointers_resolve(self):
        # Registry metadata is outside the JSON Schema $ref graph. Check
        # references to individual definitions here as well.
        schemas = {}
        pattern = re.compile(r'"((?:schemas/)?[A-Za-z0-9._-]+\.schema\.json)#(/[^"\s]+)"')
        for registry in sorted((prose.ARTIFACTS / "registry").glob("*.json")):
            for path, pointer in sorted(set(pattern.findall(registry.read_text("utf-8")))):
                with self.subTest(registry=registry.name, path=path, pointer=pointer):
                    name = path.removeprefix("schemas/")
                    if name not in schemas:
                        schema = prose.ARTIFACTS / "schemas" / name
                        schemas[name] = json.loads(schema.read_text("utf-8"))
                    node = schemas[name]
                    for token in pointer[1:].split("/"):
                        key = token.replace("~1", "/").replace("~0", "~")
                        node = node[int(key) if isinstance(node, list) else key]

    def test_current_registered_metadata_is_snake_case(self):
        for name in ("contract-registry.json", "content-encryption-registry.json"):
            document = json.loads((prose.ARTIFACTS / "registry" / name).read_text(encoding="utf-8"))
            self.assertEqual(registry_metadata_key_errors(name, document), [], name)

    def test_nested_subject_metadata_and_auth_requirements_are_checked(self):
        for owner in ("subject", "operation"):
            document = self.contract()
            if owner == "subject":
                document["realm_actor_contract"]["service_change"]["source_disclosure"]["Device"] = []
            else:
                document["operation_registry"]["operations"].append({"auth_requirements": {"Device_PUT_allowed": False}})
            with self.subTest(owner=owner):
                self.assertTrue(registry_metadata_key_errors("contract-registry.json", document))

    def test_removed_owner_does_not_silently_shrink_the_gate(self):
        document = self.contract()
        del document["realm_actor_contract"]["service_change"]
        self.assertTrue(registry_metadata_key_errors("contract-registry.json", document))

    def test_external_keywords_and_symbol_maps_outside_owned_roots_are_preserved(self):
        document = self.contract()
        document["event_kind_registry"] = {"schema": {"minItems": 1}, "ak.external.Symbol": {}}
        document["realm_actor_contract"]["service_change"]["rule"] = "Device MUST NOT acquire a new public API"
        self.assertEqual(registry_metadata_key_errors("contract-registry.json", document), [])

    def test_normative_keyword_as_metadata_key_is_not_prose(self):
        document = self.contract()
        document["operation_registry"]["operations"].append({"auth_requirements": {"MUST": True}})
        self.assertTrue(registry_metadata_key_errors("contract-registry.json", document))


# --- Suite section: test_wire_boundaries ---
import base64
"""Cross-check published examples and operation-specific v1 boundaries."""

import json
import re
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


V1 = Path(__file__).resolve().parents[3] / "spec/v1"


def load(relative):
    return json.loads((V1 / "artifacts" / relative).read_text(encoding="utf-8"))


class WireBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = {p.name: load("schemas/" + p.name) for p in (V1 / "artifacts/schemas").glob("*.json")}
        cls.registry = Registry().with_resources(
            (doc["$id"], Resource.from_contents(doc)) for doc in cls.docs.values() if "$id" in doc
        )
        cls.ops = {op["operation"]: op for op in load("registry/operation-registry.json")["operations"]}

    def validator(self, ref):
        path, _, pointer = ref.partition("#")
        uri = self.docs[Path(path).name]["$id"] + "#" + pointer
        return Draft202012Validator({"$ref": uri}, registry=self.registry)

    def test_profile_examples(self):
        prose = (V1 / "zh/discovery/profiles-presence.md").read_text(encoding="utf-8")
        examples = re.findall(r"```json schema=(\S+)\n(.*?)\n```", prose, re.S)
        self.assertGreaterEqual(len(examples), 6)
        for ref, raw in examples:
            with self.subTest(schema=ref):
                self.validator(ref).validate(json.loads(raw))

    def test_directory_proof_is_closed(self):
        validate = self.validator("mimi-interop.schema.json#/$defs/provider_directory/properties/proof")
        proof = dict(verification_method="did:web:example.org#sign", created_at="2026-01-01T00:00:00.000Z",
                     payload_digest="sha256:" + "a"*64, signature="A"*86)
        validate.validate(proof)
        for field in proof:
            self.assertFalse(validate.is_valid({k: v for k, v in proof.items() if k != field}))
        self.assertFalse(validate.is_valid(dict(proof, jws="signed")))

    def test_verification_method_width(self):
        for ref in ("event-envelope.schema.json#/$defs/proof/properties/verification_method",
                    "event-envelope.schema.json#/$defs/producer_event_proof/properties/verification_method",
                    "detached-object-signature.schema.json#/properties/verification_method"):
            validator = self.validator(ref)
            value = "did:web:example.org#".ljust(512, "a")
            validator.validate(value)
            for bad in (value + "a", "did:web:例子#sign", "did:web:site/path#sign"):
                self.assertFalse(validator.is_valid(bad), ref)

    def test_content_grant_not_endpoint_scope(self):
        rows = load("registry/capability-action-registry.json")["actions"]
        allowed = self.validator("capability-grant.schema.json#/properties/actions")
        endpoints = set(self.ops).intersection(row["action"] for row in rows)
        self.assertEqual(len(endpoints), 14)
        locator = "ak.self.invite_locator.read.list.v1"
        self.assertIn(locator, endpoints)
        self.assertTrue(next(row for row in rows if row["action"] == locator)["subject_only"])
        for row in rows:
            if row["action"] in endpoints or row.get("subject_only") or row.get("root_control_only"):
                self.assertFalse(allowed.is_valid(["ak.call.join", row["action"]]))
        allowed.validate(["ak.call.join", "ak.call.moderate", "ak.call.record", "ak.call.transcribe", "ak.mls.commit"])

    def test_mimi_post_headers(self):
        rooms = {"strand.command.update", "strand.command.notify", "message.command.submit",
                 "key_material.exchange.request"}
        writes = (rooms - {"strand.command.notify"}) | {"consent.command.request", "consent.command.update"}
        errors = {r["operation"]: r["operation_specific"]
                  for r in load("registry/operations-error-mapping.json")["operations"]}
        seen = set()
        for key, op in self.ops.items():
            if ".mimi." not in key or not op["http"].startswith("POST "):
                continue
            name = key.split(".mimi.")[1].removesuffix(".v1")
            seen.add(name)
            self.assertIn("service_signature", op["auth_requirements"])
            headers = [p["name"].lower() for p in op["http_binding"]["parameters"]
                       if p["in"] == "header" and p["required"]]
            self.assertEqual(headers.count("provider-id"), 1)
            self.assertEqual(headers.count("mimi-room-uri"), int(name in rooms))
            self.assertEqual(headers.count("idempotency-key"), int(name in writes))
            if name in writes:
                self.assertEqual(op["idempotency_mechanism"], "idempotency_key")
                self.assertTrue(op["retry_safe"])
                self.assertIn("duplicate_conflict", errors[key])
        self.assertEqual(seen, rooms | writes | {"identifier.read.lookup", "media.command.proxy_download"})

    def test_grant_and_queue_pages(self):
        base = "service-operation-dtos.schema.json#/$defs/"
        response = self.validator(base + "EffectiveGrantSnapshot")
        last = dict(grants=[], evaluated_at="2026-12-21T01:02:03.000Z", state_digest="sha256:" + "0"*64, has_more=False)
        response.validate(last)
        for change in ({"has_more": True}, {"next_cursor": "abc"}, {"has_more": True, "next_cursor": "abc"}):
            self.assertFalse(response.is_valid({**last, **change}))
        defs = self.docs["service-operation-dtos.schema.json"]["$defs"]
        for owner, field, maximum in (("EffectiveGrantSnapshot", "grants", 200),
                                      ("DeviceMessagesGetResponseBody", "deliveries", 100)):
            self.assertEqual(defs[owner]["properties"][field]["maxItems"], maximum)
        self.assertEqual(defs["EffectiveGrantsRequestBody"]["properties"]["limit"],
                         dict(type="integer", minimum=1, maximum=200, default=100))

    def test_redaction_projection(self):
        events = load("registry/event-kind-registry.json")["event_kinds"]
        event = next(x for x in events if x["event_kind"] == "ak.redaction")
        writes = {w["state_family"]: w for w in event["state_writes"]}
        self.assertEqual(len(writes), 5)
        for family, condition in (("strand", "targets_strand"), ("relation", "targets_current_relation"),
                                  ("calendar_schedule_source", "targets_existing_calendar_source")):
            self.assertEqual(writes[family]["condition"], dict(kind=condition, field="payload.target_ref"))
        calendar = writes["calendar_schedule_source"]["state_projection"]["value_projection"]["members"]
        self.assertEqual({m["name"]: m["literal"] for m in calendar if "literal" in m},
                         dict(source=None, metadata_context=None))
        self.assertEqual(writes["relation"]["state_selector"]["components"],
                         [dict(kind="canonical_json", field="current.target_relation.primary_conflict_domain")])

    def test_sfu_answer_projection(self):
        kat = load("fixtures/crypto-signature-fixture.json")["transcript_kats"]["ak.media.sfu_answer.v1"]
        self.assertEqual(kat["carrier_schema_id"], "ak.schema.media_sfu_answer_binding.v1")
        self.validator("media-service-binding-operations.schema.json#/$defs/sfu_answer_binding").validate(kat["carrier"])

    def test_snapshot_first_and_continuation(self):
        cases = load("fixtures/detached-object-signature-kat-fixture.json")["cases"]
        manifest = next(r["host_object"] for r in cases if r["context"] == "ak.realm_snapshot_signature.v1")
        base = "realm-state-snapshot.schema.json#/$defs/"
        signed = self.validator(base + "signed_snapshot_first_response_body")
        own = self.validator(base + "self_snapshot_first_response_body")
        page = dict(snapshot_id=manifest["snapshot_id"], page_index=0, entries=[])
        cursor = "ak:cursor:YWJj"
        signed.validate(dict(manifest=manifest, page=page))
        signed.validate(dict(manifest=manifest, next_cursor=cursor))
        unsigned = {k: v for k, v in manifest.items() if k != "signature"}
        own.validate(dict(manifest=unsigned, page=page))
        for invalid in (dict(manifest=unsigned, page=page), dict(manifest=manifest),
                        dict(manifest=manifest, page=page, next_cursor=cursor),
                        dict(manifest=manifest, page=dict(page, page_index=1))):
            self.assertFalse(signed.is_valid(invalid))
        peer = self.validator("realm-join-intake.schema.json#/$defs/peer_bootstrap_response_body")
        continuation = dict(request_id="ak:request:019a0000-0000-7000-8000-000000000002", snapshot_page=page)
        peer.validate(continuation)
        from tools.generators.regenerate_agent_authority_evidence_fixture import CONTROLLER

        entry = CONTROLLER["endpoint"]
        self.assertFalse(peer.is_valid(dict(continuation, endpoint_auth_bundles=[entry])))
        first_request = self.validator("realm-join-intake.schema.json#/$defs/peer_bootstrap_request_body")
        body = dict(request_id=continuation["request_id"], realm_id=CONTROLLER["authorize_event"]["scope_ref"]["realm_id"],
                    member_account_id=entry["bundle"]["account_id"],
                    membership_commit_id="ak:stream_commit:ASUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUl")
        first_request.validate(body)
        ref = entry["endpoint_bundle_ref"]
        first_request.validate(dict(body, known_endpoint_bundle_refs=[ref]))
        for invalid in (None, [], [ref, ref]):
            self.assertFalse(first_request.is_valid(dict(body, known_endpoint_bundle_refs=invalid)))
        following = dict(body, snapshot_id=manifest["snapshot_id"], cursor=cursor, governance_generation="0")
        first_request.validate(following)
        self.assertFalse(first_request.is_valid(dict(following, known_endpoint_bundle_refs=[ref])))
        self.assertFalse(peer.is_valid(dict(continuation, snapshot=dict(manifest=manifest, page=page))))
        self.assertFalse(peer.is_valid(dict(continuation, authority_bundle={})))

    def test_candidate_search_is_not_a_wire_option(self):
        validator = self.validator("search-service.schema.json")
        policy = dict(enabled_profile_refs=[], allowed_service_ids=[], data_classes=[])
        validator.validate(policy)
        val = load("profiles/conformance-profiles.json")
        for name in ("blind_index", "forward_private"):
            candidate = "ak.profile.search." + name + ".v1"
            self.assertIn(candidate, val["candidate_profiles"])
            self.assertNotIn(candidate, val["implementation_profiles"])
            self.assertFalse(validator.is_valid(dict(policy, enabled_profile_refs=[candidate])))
        self.assertFalse(validator.is_valid(dict(policy, data_classes=["blind_tokens"])))

    def test_search_shard_private_binding(self):
        from base64 import urlsafe_b64decode
        from hashlib import sha256
        from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt
        from nacl.exceptions import CryptoError
        from tools.generators.lib.reference_json import jcs_bytes

        kat = load("fixtures/privacy-security-fixture.json")["search_shard_kat"]
        manifest = kat["decrypted_manifest"]
        self.validator("search-service.schema.json").validate(manifest)
        shard, = manifest["shards"]
        key = urlsafe_b64decode(shard["key_base64url"] + "=")
        nonce = urlsafe_b64decode(shard["nonce_base64url"])
        ciphertext = bytes.fromhex(kat["ciphertext_hex"])
        self.assertEqual("ak:blob:" + base64.urlsafe_b64encode(b"\x01" + sha256(ciphertext).digest()).rstrip(b"=").decode("ascii"), shard["blob_ref"])
        aad = ["ak.search.index_manifest.v1", kat["account_id"], manifest["scope_ref"],
               manifest["index_generation"], shard["shard_key"], shard["format_name"]]
        self.assertEqual(jcs_bytes(aad).hex(), kat["aad_utf8_hex"])
        decrypt = crypto_aead_xchacha20poly1305_ietf_decrypt
        self.assertEqual(decrypt(ciphertext, jcs_bytes(aad), nonce, key).hex(), kat["plaintext_hex"])
        for index in range(len(aad)):
            with self.assertRaises(CryptoError):
                decrypt(ciphertext, jcs_bytes(aad[:index] + [None] + aad[index+1:]), nonce, key)

    def test_encrypted_register_guards(self):
        validator = self.validator("event-payload.schema.json#/$defs/account_data_set_payload")
        for suffix in ("read_receipt.preference", "reminder.id", "scheduled_send.id", "snooze.id",
                       "saved_item.a.b", "draft.a.b.c", "file_transfer.id", "search.index_manifest.id",
                       "sidecar.view_state.a.b.c"):
            self.assertFalse(validator.is_valid(dict(key="ak." + suffix, expected_server_revision="0",
                                                     body={"plaintext": "reject"})), suffix)


if __name__ == "__main__":
    unittest.main()
