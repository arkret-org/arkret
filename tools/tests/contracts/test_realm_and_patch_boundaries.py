import json
import re
import unittest
from itertools import product
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[3] / "spec/v1"
SCHEMAS = ROOT / "artifacts/schemas"


def example(path, marker):
    body = (ROOT / "zh" / path).read_text(encoding="utf-8")
    return next(json.loads(x) for x in re.findall(r"```json fragment\s*([\s\S]*?)```", body) if marker in x)


class RealmAndPatchBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = Registry()
        cls.schemas = {}
        for path in SCHEMAS.glob("*.schema.json"):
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
