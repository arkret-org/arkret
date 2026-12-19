"""Property and invariant tests for 0607 resource-selector and grant-constraint security fixes."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = ROOT / "spec/v1/artifacts/schemas"


def _registry() -> Registry:
    docs = [json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.schema.json")]
    return Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)


def _derive_evaluation_class(constraint: dict) -> str:
    kind = constraint.get("constraint_kind")
    sub = constraint.get("constraint_subkind")
    if kind == "claim_based":
        return "external"
    if kind == "quota":
        return "external"
    if kind == "temporal":
        if "max_session_duration_ms" in constraint:
            return "external"
        if "max_duration_ms" in constraint:
            return "realm_state"
        return "stateless"
    if kind == "scope_limitation" and "grantee_join_commit_id" in constraint:
        return "realm_state"
    if kind in ("field_access", "kind_restriction", "confidentiality"):
        return "grant_local"
    return "realm_state"


class AuthzInvariants0607Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        reg = _registry()
        cls.selector_v = Draft202012Validator(
            {"$ref": "https://arkret.org/v1/schemas/resource-selector.schema.json"}, registry=reg
        )
        cls.constraint_v = Draft202012Validator(
            {"$ref": "https://arkret.org/v1/schemas/grant-constraint.schema.json"}, registry=reg
        )

    def test_space_selector_rejects_omitted_space_id_and_match_scope(self) -> None:
        realm_id = "ak:realm:" + "A" * 44
        space_id = "ak:space:" + "B" * 44
        self.assertTrue(self.selector_v.is_valid({"kind": "space", "realm_id": realm_id, "space_id": space_id}))
        self.assertTrue(self.selector_v.is_valid({"kind": "space", "realm_id": realm_id, "space_id": "*"}))
        self.assertFalse(self.selector_v.is_valid({"kind": "space", "realm_id": realm_id}))
        self.assertFalse(self.selector_v.is_valid({"kind": "space", "realm_id": realm_id, "space_id": space_id, "match_kind": "realm_wide"}))
        self.assertFalse(self.selector_v.is_valid({"kind": "space", "realm_id": realm_id, "space_id": space_id, "match_kind": "children"}))

    def test_constraint_rejects_wire_evaluation_class_and_retired_fields(self) -> None:
        base = {"constraint_kind": "claim_based", "constraint_subkind": "approval", "effect": "require_review", "approval_relation": "guardian"}
        self.assertTrue(self.constraint_v.is_valid(base))
        self.assertEqual(_derive_evaluation_class(base), "external")
        for forbidden in (
            {"evaluation_class": "stateless"},
            {"accountability_required": True},
            {"guardian_approval_required": True},
            {"controller_approval_required": True},
            {"approval_mode": "async"},
            {"expires_after_ms": 60000},
            {"authority_scope": "custom"},
            {"authority_path_ids": []},
        ):
            self.assertFalse(self.constraint_v.is_valid({**base, **forbidden}), f"must reject {forbidden}")
        self.assertFalse(self.constraint_v.is_valid({"constraint_kind": "claim_based", "constraint_subkind": "accountability", "effect": "require_review"}))

    def test_managed_actor_role_is_only_the_independently_authorized_bot(self) -> None:
        control = {"constraint_kind": "authority_control", "effect": "allow",
                   "max_authority_depth": 1, "authority_regrant_allowed": True}
        self.assertTrue(self.constraint_v.is_valid({**control, "allowed_managed_actor_roles": ["bot"]}))
        for roles in (["ghost"], ["bot", "ghost"], [], ["service"]):
            self.assertFalse(self.constraint_v.is_valid({**control, "allowed_managed_actor_roles": roles}))

    def test_allof15_grantee_join_commit_id_preserved(self) -> None:
        commit = "ak:stream_commit:" + "C" * 44
        self.assertTrue(self.constraint_v.is_valid({
            "constraint_kind": "scope_limitation",
            "effect": "allow",
            "grantee_join_commit_id": commit,
        }))
        for bad in (
            {"constraint_kind": "scope_limitation", "effect": "deny", "grantee_join_commit_id": commit},
            {"constraint_kind": "temporal", "effect": "allow", "grantee_join_commit_id": commit},
            {"constraint_kind": "scope_limitation", "effect": "allow", "constraint_subkind": "window", "grantee_join_commit_id": commit},
            {"constraint_kind": "scope_limitation", "effect": "allow", "applies_to_actions": ["ak.message.create"], "grantee_join_commit_id": commit},
        ):
            self.assertFalse(self.constraint_v.is_valid(bad), f"allOf[15] must reject {bad}")


if __name__ == "__main__":
    unittest.main()
