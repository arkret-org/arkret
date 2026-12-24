"""Exercise the atomic Applet lifecycle decision matrix and receipt schema."""
import hashlib
import json
import sys
import unittest
from tools.artifact_lint.fixtures import (
    ARTIFACTS, Lint, check_applet_revoke_atomic_contract, check_json_instance_against_schema,
)


def replay(entry):
    if "inventory" in entry or "fence" in entry:
        defs = json.loads((ARTIFACTS / "schemas/applet-install-operations.schema.json").read_bytes())["$defs"]
        inventory = defs["applet_revoke_plan"]["properties"]
        if "fence" in entry:
            path = ARTIFACTS / "fixtures/applet-revoke-atomic-fixture.json"
            plan = json.loads(path.read_bytes())["preview_plan_digest_kat"]["revoke_plan"]
            fence = f"ak:applet_fence:{plan['registration_event_id']}:widget"
            plan.update(revoke_mode="revoke_widget_only", capability_revocations=[], planned_fence_refs=[fence])
            def digest():
                return hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()).digest()
            first = digest()
            if entry["already"]:
                plan["planned_fence_refs"] = []
                if digest() == first:
                    raise ValueError("empty widget fence cut was not bound")
            lint = Lint()
            check_json_instance_against_schema(
                lint, path, "plan", "schemas/applet-install-operations.schema.json#/$defs/applet_revoke_plan", plan)
            if lint.errors:
                raise ValueError(lint.errors)
            if entry.get("reinstalled"):
                old = digest()
                plan["registration_event_id"] = "ak:event:AXKJvMpMFIFTD9GYNEzOeImU-2ytvLCtsCq3Mrq9-Ci8"
                if old != digest():
                    return 409
            return [ref.rsplit(":", 1)[-1] for ref in plan["planned_fence_refs"]]
        if entry["inventory"] == "budget":
            request = defs["applet_revoke_request_body"]["properties"]
            for group, count in [("capability_revoke_events", entry["grants"]), ("membership_state_events", entry["members"])]:
                items = request[group]["items"]["allOf"][1]["properties"]
                if count > request[group]["maxItems"] or entry["approvals"] > items["approval_signatures"]["maxItems"]:
                    return 422
            if entry["tokens"] + 2 > defs["applet_revoke_response_body"]["properties"]["local_effect_refs"]["maxItems"]:
                raise ValueError("receipt cannot hold a full installation")
            return (entry["grants"] + entry["members"]) * 12288 + 4096
        size = entry["active"] - entry.get("expired", 0) + entry["add"]
        return 409 if size > inventory[entry["inventory"]]["maxItems"] else size
    if "managed_backup" in entry:
        registry = (ARTIFACTS / "registry/applet-managed-authority-registry.json").read_text(encoding="utf-8")
        selector = (ARTIFACTS / "schemas/key-backup-active-series.schema.json").read_text(encoding="utf-8")
        if "keys.backup." in registry or "account_actor" not in selector or "realm_actor" in selector:
            raise ValueError("managed backup bypass")
        return 403
    if "unknown" in entry:
        target = entry["unknown"]
        receipt = target == "content_mapping_receipt"
        name = target if receipt else "room_binding"
        path = ARTIFACTS / "fixtures/applet-revoke-atomic-fixture.json"
        ref = f"schemas/mimi-interop.schema.json#/$defs/{name}"
        profile = "ak.profile.mimi_interop.v1"
        room = "mimi://example.com/rooms/example"
        if receipt:
            node = {"receipt_kind": name, "profile": profile, "mimi_room_uri": room,
                    "source_format": "application/mimi-content", "target_format": "ak.message.create",
                    "original_envelope_digest": "sha256:" + "1" * 64, "mapped_operation_id": "example"}
        else:
            node = {"kind": "ak.mimi.room_binding", "payload": {
                "profile": profile, "mimi_room_uri": room, "local_provider_role": "hub",
                "hub_provider_id": "ak:did_core:web:hub.example", "status": "proposed",
                "binding_scope": {"realm_id": "ak:realm:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV",
                                  "strand_id": "ak:strand:AT0qp3NTTWtVZNVOgsvsAncs9xRV-c5HXCz7uzXd7NQS"}}}
        lint = Lint()
        check_json_instance_against_schema(lint, path, name, ref, node)
        if lint.errors:
            raise ValueError(lint.errors)
        destination = node
        if target in ("payload", "binding_scope"):
            destination = destination["payload"]
        if target == "binding_scope":
            destination = destination["binding_scope"]
        invalid = {"profile": "ak.profile.calendar_event.v1", "content_profile": "text/plain", "migration_outcome": "completed"}
        if target in invalid:
            node["payload"][target] = invalid[target]
            check_json_instance_against_schema(lint, path, name, "schemas/event-payload.schema.json#/$defs/mimi_room_binding_payload", node["payload"])
            if not lint.errors:
                raise ValueError("native Event accepted invalid MIMI profile or migration fields")
            lint = Lint()
        else:
            destination["x_provider"] = "unknown"
        check_json_instance_against_schema(lint, path, name, ref, node)
        if not lint.errors:
            raise ValueError("native MIMI object is open")
        return 422
    if "retry" in entry:
        original = {"plan": "digest", "event": "signed"}
        repeated = original.copy()
        if entry["retry"] != "same":
            repeated[entry["retry"]] = "changed"
        return "replay" if repeated == original else 409
    mode = entry.get("mode", "revoke_all")
    runtime = mode != "revoke_widget_only"
    remove_member = runtime and entry.get("current_manager", True) and not entry.get("independent")
    if entry.get("members", int(remove_member)) != int(remove_member) or entry.get("grants", int(runtime)) != int(runtime):
        return 422
    if entry.get("stale_plan") or entry.get("stale_revision") or entry.get("late_failure"):
        return 409
    revision = int(remove_member and entry.get("last_key", False))
    return [int(runtime), int(remove_member), int(mode != "revoke_runtime_only"), revision, revision > 0]


def results():
    lint = Lint()
    check_applet_revoke_atomic_contract(lint)
    path = ARTIFACTS / "fixtures/applet-revoke-atomic-fixture.json"
    fixture = json.loads(path.read_bytes())
    check_json_instance_against_schema(
        lint, path, "receipt", "schemas/applet-install-operations.schema.json#/$defs/applet_revoke_response_body",
        fixture["receipt"],
    )
    if lint.errors:
        raise ValueError(lint.errors)
    rows = []
    for case in fixture["cases"]:
        observed = replay(case["input"])
        if observed != case["expected"]:
            raise ValueError((case["case_id"], observed))
        rows.append({"case_id": case["case_id"], "assertions": 1})
    return rows


class RevokeTests(unittest.TestCase):
    def test_all(self):
        self.assertEqual(len(results()), 32)


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
