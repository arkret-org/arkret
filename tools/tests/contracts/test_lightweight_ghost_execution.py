"""Check attribution, gateway roster membership and terminal ghost states."""
import json
import sys
import unittest
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/fixtures"


def observe(case, given):
    leaves = given["leaves"]
    if leaves != ["gateway"]:
        raise ValueError("only the gateway may have an MLS leaf")
    if "message_attribution" in case:
        attribution = case["message_attribution"]
        actor = attribution["actor_id"]
        gateway = attribution["executed_by"]
        if "creation_input" in case:
            if case["creation_input"] != "lightweight-ghost-admission-audit-fixture.json#/create_input":
                raise ValueError("unregistered creation source")
            creation = json.loads((FIXTURES / "lightweight-ghost-admission-audit-fixture.json").read_bytes())["create_input"]
            event = creation["event_id"]
            external = creation["payload"]["external_ref"]
            query = case["user_query"]
            if (query["applet_id"] != creation["payload"]["applet_id"] or query["applet_id"] != attribution["applet_id"]
                    or query["realm_id"] != creation["scope"]["realm_id"]
                    or case["event_kinds"] != ["ak.realm.ghost.create", "ak.message.create"]
                    or case["mls_epoch_advanced"]):
                raise ValueError("invalid creation binding")
            ref = {"protocol": external["protocol"], "external_instance_id": external["external_instance_id"],
                   "external_id": external["external_user_id"]}
            if any(query[key] != value for key, value in ref.items()):
                raise ValueError("lookup tuple mismatch")
            result = {"actor_id_kind": actor["kind"], "executed_by_kind": gateway["kind"],
                      "lookup_response": {"exists": True, "actor_id": actor, "external_ref": ref}}
        else:
            event = case["create_event_id"]
            if case["ghost_status"] != "active":
                return {"decision": "reject", "commits": 0}
            result = {"commits": 1, "mls_epoch_advanced": False}
        if (actor["realm_ghost_id"]["ghost_id"] != event.replace("ak:event:", "ak:ghost:")
                or actor["realm_ghost_id"]["realm_id"] != gateway["realm_actor_id"]["realm_id"]):
            raise ValueError("incorrect ghost attribution")
        return dict(result, decision="accept", gateway_leaves=leaves.count("gateway"),
                    ghost_leaves=leaves.count("ghost"), producer_device_id=given["gateway_device_id"])
    if "remove" in case:
        remaining = [leaf for leaf in leaves if leaf != case["remove"]]
        return {"gateway_leaves_removed": leaves.count("gateway") - remaining.count("gateway"),
                "ghost_leaves_removed": leaves.count("ghost") - remaining.count("ghost"),
                "mls_epoch_advanced": leaves != remaining,
                "historical_attribution_preserved": len(set(case["history"])) == 2}
    if "mapping_key" in case:
        same = case["replacement"]["same_external_user"] and case["mapping_key"] == [
            "realm_id", "protocol", "external_instance_id", "external_user_id"]
        return {"ghost_id_preserved": same, "ban_status_inherited": same and case["previous"]["ghost_status"] == "paused",
                "old_gateway_authority_inherited": case["previous"]["applet"] == case["replacement"]["applet"]}
    if "current_status" in case:
        allowed = case["current_status"] != "retired" and case["requested_status"] == "active"
    else:
        allowed = case["ghost_status"] == "active" and case["event_kind"] == "ak.message.create"
    return {"decision": "accept" if allowed else "reject", "commits": int(allowed)}


def results():
    doc = json.loads((FIXTURES / "bridge-lightweight-ghost-fixture.json").read_bytes())
    rows = []
    for case in doc["cases"]:
        actual = observe(case, doc["given"])
        if actual != case["expected"]:
            raise ValueError(f"{case['case_id']}: {actual}")
        rows.append({"case_id": case["case_id"], "assertions": 1})
    return rows


class GhostTests(unittest.TestCase):
    def test_attribution(self):
        self.assertEqual(len(results()), 6)


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
