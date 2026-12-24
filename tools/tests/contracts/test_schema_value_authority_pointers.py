from __future__ import annotations

import json
import unittest
from pathlib import Path

import yaml

from tools.artifact_lint.core import ARTIFACTS, resolve_json_pointer
from tools.artifact_lint.semantic_naming import schema_authority_errors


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
        self.assertEqual(checked, 98, "review schema authority inventory changes")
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


if __name__ == "__main__":
    unittest.main()
