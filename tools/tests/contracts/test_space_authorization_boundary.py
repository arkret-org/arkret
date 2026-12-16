"""Authorization selectors cannot inherit access through Space ancestry."""
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[3]
BASE = "https://arkret.org/v1/schemas/"


class SpaceAuthorizationBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        documents = [json.loads(p.read_text(encoding="utf-8")) for p in
                     (ROOT / "spec/v1/artifacts/schemas").glob("*.json")]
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


if __name__ == "__main__":
    unittest.main()
