"""Canonical paired Device scopes and complete operation mapping vectors."""
import json
import unittest
from pathlib import Path
from tools.artifact_lint import core

ROOT = Path(__file__).resolve().parents[2]
ART = ROOT / 'spec/v1/artifacts'


class AppletDeviceScopeContractTest(unittest.TestCase):
    def test_scope_vectors_and_registered_actions(self):
        validator = core.schema_validator(ART / 'schemas/event-payload.schema.json', '#/$defs/applet_managed_device_scopes')
        actions = {r['action'] for r in json.loads((ART / 'registry/capability-action-registry.json').read_text(encoding='utf-8'))['actions']}
        cases = json.loads((ART / 'fixtures/applet-device-scope-fixture.json').read_text(encoding='utf-8'))['cases']
        for case in cases:
            with self.subTest(case=case['name']):
                entries = case['scopes']
                valid = not list(validator.iter_errors(entries))
                if valid:
                    keys = [core.canonical_json(e['effective_scope']).encode() for e in entries]
                    valid = all(x < y for x, y in zip(keys, keys[1:])) and all(
                        all(a in actions for a in e['actions']) and
                        all(x < y for x, y in zip(e['actions'], e['actions'][1:])) for e in entries)
                self.assertEqual(valid, case['valid'])
                permits = valid and bool(case['actions']) and any(
                    e['effective_scope'] == case['scope'] and all(a in e['actions'] for a in case['actions']) for e in entries)
                self.assertEqual(permits, case['permits'])

    def test_operation_rules_are_complete_and_closed(self):
        contract = json.loads((ART / 'registry/applet-managed-authority-registry.json').read_text(encoding='utf-8'))['device_authentication']
        rules = contract['operation_scope_rules']
        self.assertEqual([r['operation_id'] for r in rules], contract['operations'])
        self.assertEqual(len(rules), 23)
        operations = json.loads((ART / "registry/operation-registry.json").read_text(encoding="utf-8"))["operations"]
        self.assertEqual(set(contract["operations"]), {v["operation_id"] for v in operations
                         if "managed_device_signature" in v.get("auth_requirements", {})})
        self.assertEqual(set(contract["operations"]), {v["operation_id"] for v in operations
                         if any("ManagedDeviceMetadata" in option for option in v["http_binding"]["security"])})
        repair = next(r for r in rules if r['operation_id'] == 'ak.self.mls.removal_target.read.resolve.v1')
        self.assertEqual(repair['actions'], ['ak.event.read'])
        self.assertEqual(repair['mode'], 'all_actions')
        self.assertFalse(any(op.startswith("ak.self.keys.backup.") for op in contract["operations"]))
        actions = {r['action'] for r in json.loads((ART / 'registry/capability-action-registry.json').read_text(encoding='utf-8'))['actions']}
        for r in rules:
            self.assertTrue(set(r['actions']) <= actions)
            self.assertIn(r['mode'], ['all_actions', 'device_control', 'submitted_business_actions'])
            self.assertEqual(bool(r['actions']), r['mode'] == 'all_actions')
            self.assertEqual("control_rule" in r, r["mode"] == "device_control")
        self.assertEqual(sum(r["mode"] == "device_control" for r in rules), 5)
        disposal = next(r for r in rules if r['operation_id'] == 'ak.self.keys.keypackage_disposal.read.resolve.v1')
        self.assertEqual(disposal['control_rule'], 'own_exact_keypackage_disposal')

    def test_bot_endpoint_possession_is_required(self):
        defs = json.loads((ART / "schemas/realm-actor.schema.json").read_bytes())["$defs"]
        self.assertIn("possession_signature", defs["endpoint_key"]["required"])
        self.assertIn("active_endpoint_keys", defs["create_payload"]["required"])
        self.assertEqual(defs["active_endpoint_keys"]["minItems"], 1)

    def test_blob_creation_target_is_not_content_authority(self):
        contract = json.loads((ART / 'registry/applet-managed-authority-registry.json').read_text(encoding='utf-8'))['device_authentication']
        binding = contract['blob_upload_binding']
        self.assertEqual(binding['creation_target'], 'signed_metadata_effective_scope')
        self.assertEqual(binding['target_validation'], 'accepted_realm_matching_body_owning_realm')
        self.assertEqual(binding['current_gates'], [
            'membership', 'original_device_scope_and_upload_action',
            'device_authorization_generation_and_expiry', 'installation',
            'e2ee_consent', 'management_policy', 'quota'])
        self.assertEqual(binding['immutable_private_fields'], [
            'blob_ref', 'effective_scope', 'actor_id', 'device_id', 'authorization_ref', 'accepted_at'])
        self.assertEqual(binding['atomic_with'], ['blob_metadata', 'quota'])
        self.assertEqual(binding['retry'], 'preserve_exact_original_binding')
        self.assertEqual(binding['missing_binding'], 'reject_without_default_or_overwrite')
        self.assertFalse(binding['grants_publication_or_read'])
        self.assertEqual(binding['publication_requires'], 'existing_content_action')
        self.assertEqual(binding['read_requires'], 'accepted_content_source_history_and_current_gates')
        self.assertEqual(binding['governance_handoff'], 'complete_private_inventory_import')
        for key in ['new_wire_fields', 'new_permissions', 'new_approvals']:
            self.assertEqual(binding[key], [])
        rule = next(r for r in contract['operation_scope_rules'] if r['operation_id'] == binding['operation_id'])
        self.assertEqual(rule['actions'], [binding['operation_id']])


if __name__ == '__main__':
    unittest.main()
