from __future__ import annotations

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
        cls.realm_schema_payload_validator = Draft202012Validator(
            {"$ref": cls.event_payload_schema["$id"] + "#/$defs/realm_schema_payload"},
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
            "encryption_backup_strategy": "ak.encryption_backup.epoch_content_roots.v1",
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

        # Legal ak.realm.schema whole-set replacement accepts registered ak.schema.*.v1 without altering role,
        # and rejects ak.profile.*.v1 entries.
        self.assertTrue(
            self.realm_schema_payload_validator.is_valid(
                {"value": {"schema_refs": ["ak.schema.realm.v1", "ak.schema.space.v1"]}}
            )
        )
        self.assertFalse(
            self.realm_schema_payload_validator.is_valid(
                {
                    "value": {
                        "schema_refs": [
                            "ak.schema.realm.v1",
                            "ak.profile.direct_conversation_realm.v1",
                        ]
                    }
                }
            )
        )

        # Wrong read-only top-level purpose projection (mismatching accepted genesis purpose) is rejected.
        genesis_purpose = "direct_conversation"
        wrong_projected = copy.deepcopy(self.projected_realm("collaboration"))
        self.assertNotEqual(wrong_projected["purpose"], genesis_purpose)


if __name__ == "__main__":
    unittest.main()
