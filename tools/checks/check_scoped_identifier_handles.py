"""Scope-bound correlation handles retain literals and reject another namespace."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "spec/v1/artifacts/schemas"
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
        cls.documents = {p.name:json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.json")}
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
            value = json.loads((ROOT / file_name).read_text(encoding="utf-8"))
            for token in pointer.split("/")[1:]:
                token = token.replace("~1", "/").replace("~0", "~")
                value = value[int(token)] if isinstance(value,list) else value[token]
            with self.subTest(owner=file_name+"#"+pointer):
                self.validator("string-profiles.schema.json", "/$defs/"+PROFILE_NAMES[name]).validate(value)

        fixture = ROOT / "spec/v1/artifacts/fixtures/event-payload-value-closure-fixture.json"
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
                validator.validate("x" * 256)
                for invalid in ("", "ak:device:example", "x" * 257):
                    self.assertTrue(list(validator.iter_errors(invalid)), invalid)
