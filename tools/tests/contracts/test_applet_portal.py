"""The Applet lookup examples must satisfy the registered response contracts."""
import json
import re
import unittest

from tools.tests.contracts.test_event_acceptance import ART, document, validator


def response(name):
    op = next(row for row in document("registry/operation-registry.json")["operations"]
              if row["operation"] == f"ak.edge.applet.{name}.read.resolve.v1")
    path, pointer = op["response_schema_ref"].split("#")
    schema = document(path)
    return validator().evolve(schema={"$ref": schema["$id"] + "#" + pointer})


class PortalContracts(unittest.TestCase):
    def test_lookup_examples_and_absence(self):
        for name in ["applet-schema", "applet-integration"]:
            text = (ART.parent / "zh" / "extensions" / f"{name}.md").read_text(encoding="utf-8")
            blocks = re.findall(r"```json(?: fragment)?\n(.*?)\n```", text, re.S)
            examples = [json.loads(block) for block in blocks if '"exists"' in block]
            self.assertEqual(len(examples), 2)
            for kind, example in zip(("actor", "realm"), examples):
                with self.subTest(document=name, kind=kind):
                    schema = response(kind)
                    schema.validate(example)
                    schema.validate({"exists": False})
                    self.assertFalse(schema.is_valid({"exists": True}))
                    for key, value in example.items():
                        if key != "exists":
                            self.assertFalse(schema.is_valid({"exists": False, key: value}))
                    if kind == "realm":
                        response("third_party_location").validate(example)
                        self.assertFalse(response("third_party_location").is_valid(
                            {"exists": True, "realm_id": example["realm_id"]}))
                        schema.validate({"realm_id": example["realm_id"], "exists": True})
                        del example["external_ref"]["external_instance_id"]
                        self.assertFalse(schema.is_valid(example))

    def test_portal_envelope_has_exact_signed_channel(self):
        events = document("fixtures/event-acceptance-fixture.json")["event_cases"]
        event = next(row["input"] for row in events if row["case_id"] == "strand_create")
        origin = {"protocol": "slack", "external_instance_id": "T1", "external_location_id": "C1"}
        event.update(applet_id="ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb",
                     authorization_ref="ak:grant:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM",
                     external_ref=origin)
        schema = validator()
        schema.validate(event)
        for field in origin:
            missing = {key: value for key, value in origin.items() if key != field}
            self.assertFalse(schema.is_valid(dict(event, external_ref=missing)))
        for extra in ["external_id", "event_id", "user_id", "schema"]:
            self.assertFalse(schema.is_valid(dict(event, external_ref={**origin, extra: "extra"})))
