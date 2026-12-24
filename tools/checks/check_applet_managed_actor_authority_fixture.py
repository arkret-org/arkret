"""Validate Realm actor creation ownership and execute its replacement contract suite."""
from __future__ import annotations
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / 'spec/v1/artifacts/fixtures/applet-managed-actor-fixture.json'
CONTRACT = ROOT / 'spec/v1/artifacts/registry/contract-registry.json'
ENTRYPOINT = 'ak.suite.applet.managed_actor_authority.v1'
GROUPS = ['RA-ID','RA-STREAM','RA-CREATE','RA-CONTROL','RA-DEVICE','RA-CURRENT','RA-GATE','RA-MANAGER','RA-HANDOFF','RA-PRIVACY']

def run_named_suite(fixture, catalog=None):
    errors=[]
    if catalog is None: catalog=json.loads(CONTRACT.read_text(encoding='utf-8'))
    if fixture.get('runner') != {'kind':'named_suite','entrypoint':ENTRYPOINT}: errors.append('wrong runner')
    if fixture.get('creation_event_kinds') != ['ak.realm.actor.create']: errors.append('creation must be one Event')
    if fixture.get('acceptance_groups') != GROUPS: errors.append('incomplete acceptance groups')
    events={x['event_kind']:x for x in catalog['event_kind_registry']['event_kinds']}
    cases = fixture.get("cases")
    if not isinstance(cases, list) or len(cases) != 1 or cases[0].get("case_id") != "create_initializes_control_generation":
        return errors + ["missing creation initializer case"]
    case = cases[0]
    if case.get("input") != {"event_kind": "ak.realm.actor.create"}:
        return errors + ["incorrect creation event"]
    writes = events[case["input"]["event_kind"]]["state_writes"]
    contract = catalog["realm_actor_contract"]
    if contract.get("generation_initializer") != 0 or case.get("expected") != {"control_generation": 0}:
        errors.append("creation must initialize control generation zero")
    if contract["current_families"] != ["realm_actor_state"]:
        errors.append("Bot state requires one current family")
    lifecycle = {"ak.realm.actor.create", "ak.realm.actor.update", "ak.realm.actor.status.set"}
    if {name for name in events if name.startswith("ak.realm.actor.")} != lifecycle:
        errors.append("incorrect lifecycle events")
    for name, row in events.items():
        families = [x["state_family"] for x in row.get("state_writes", [])]
        if name in lifecycle and families != ["realm_actor_state"]:
            errors.append(name + " must write one Bot state")
        if name not in lifecycle and "realm_actor_state" in families:
            errors.append(name + " cannot change Bot state")
    return errors

if __name__=='__main__':
    errors=run_named_suite(json.loads(FIXTURE.read_text(encoding='utf-8')))
    if errors: raise SystemExit('\n'.join(errors))
    import sys
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps([{"case_id": "create_initializes_control_generation", "assertions": 1}]))
        raise SystemExit(0)
    import unittest
    from tools.checks.check_realm_actor_contract import RealmActorContractTests
    result=unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(RealmActorContractTests))
    raise SystemExit(not result.wasSuccessful())
