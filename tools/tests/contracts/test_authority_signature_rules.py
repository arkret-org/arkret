"""Bind original-signature rules to registered events and concrete payloads."""
import json
from collections import defaultdict
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def read(relative):
    return json.loads((ROOT / relative).read_text(encoding="utf8"))


def events(value):
    if isinstance(value, list):
        for item in value:
            yield from events(item)
    if isinstance(value, dict):
        if isinstance(value.get("kind"), str) and isinstance(value.get("payload"), dict):
            yield value["kind"], value["payload"]
        for item in value.values():
            yield from events(item)


class AuthoritySignatureRules(unittest.TestCase):
    def test_registered_and_exercised(self):
        registry = read("registry/event-kind-registry.json")
        rules = registry["authority_signature_rules"]
        active = {r["event_kind"]: r for r in registry["event_kinds"]
                  if r["status"] == "active" and r["wire_scope"] == "durable_event"}
        examples = defaultdict(list)
        for name in ("event-acceptance", "call-current", "content-history",
                     "mls-cross-station-welcome-replication"):
            for kind, payload in events(read(f"fixtures/{name}-fixture.json")):
                examples[kind].append(payload)
        self.assertEqual(len(rules), 18)
        for kind, rule in rules.items():
            with self.subTest(kind=kind):
                self.assertIn(kind, active)
                self.assertTrue(examples[kind])
                path, pointer = active[kind]["payload_schema_ref"].split("#/$defs/")
                properties = read(path)["$defs"][pointer].get("properties", {})
                self.assertIn(rule["match"], ("always", "any_present", "revision_advanced"))
                for field in rule.get("fields", []):
                    self.assertIn(field, properties)
                    self.assertTrue(any(field in payload for payload in examples[kind]), field)
        selectors = set(rules["ak.call.state"]["fields"])
        self.assertTrue(any(selectors.isdisjoint(p) for p in examples["ak.call.state"]))
        self.assertEqual(rules["ak.mls.commit"]["fields"], ["covered_key_access_revision"])
        self.assertEqual(rules["ak.agent.interaction.set"]["fields"], ["interaction_mode"])
