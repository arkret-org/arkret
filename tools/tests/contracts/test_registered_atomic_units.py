"""Reject widening the surviving registered atomic boundaries."""
import copy
import hashlib
import json
import unittest
import sys

from tools.checks.fixture_replication import trace
from tools.generators.lib.reference_json import jcs_bytes
from tools.artifact_lint.registered_atomic_units import CONTRACT, SCHEMA, contract_errors

class RegisteredAtomicUnitsTest(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads(CONTRACT.read_text(encoding='utf-8'))
        self.schema = json.loads(SCHEMA.read_text(encoding='utf-8'))
    def test_registered_units_are_closed(self):
        self.assertEqual([], contract_errors(self.catalog, self.schema))
    def test_unregistered_unit_is_rejected(self):
        row = copy.deepcopy(self.catalog['atomic_unit_registry']['units'][0])
        row['unit_kind'] = 'arbitrary_event_batch'
        self.catalog['atomic_unit_registry']['units'].append(row)
        self.assertTrue(contract_errors(self.catalog, self.schema))
    def test_cross_stream_claim_is_rejected(self):
        self.catalog['atomic_unit_registry']['units'][-1]['same_realm_stream'] = False
        self.assertTrue(contract_errors(self.catalog, self.schema))
    def test_replication_cannot_introduce_first_admission(self):
        self.schema['$defs']['peer_registered_atomic_unit']['oneOf'].append({'$ref': '#/$defs/ordinary_realm_bootstrap_unit_submission'})
        self.assertTrue(contract_errors(self.catalog, self.schema))

    def test_termination_authority_tracks_the_last_joined_interval(self):
        path = CONTRACT.parent.parent / "fixtures/terminal-replication-authority-fixture.json"
        rows = json.loads(path.read_bytes())["membership_intervals"]
        self.assertTrue(rows)
        self.assertEqual(len({row["scenario"] for row in rows}), len(rows))
        for row in rows:
            with self.subTest(row["scenario"]):
                self.assertEqual(trace(row["steps"]), row["expected"])

    def test_registered_boundary_fixture_mutations(self):
        for result in run_cases(self.catalog, self.schema):
            self.assertGreater(result["assertions"], 0)


def run_cases(catalog, schema):
    fixture = json.loads((CONTRACT.parent.parent / "fixtures/registered-atomic-units-fixture.json").read_bytes())
    direct = fixture["given"].pop("direct_founding")
    ids = direct["event_ids"]
    preimage = b"ak.direct_conversation.founding_unit.v1\n" + jcs_bytes({"event_ids": ids})
    if len(set(ids)) != 5 or len(ids) != 5 or direct != {
        "event_ids": ids,
        "positions": list(range(5)),
        "main_strand_id": ids[3].replace("ak:event:", "ak:strand:"),
        "founding_unit_digest": "sha256:" + hashlib.sha256(preimage).hexdigest(),
    }:
        raise ValueError("invalid Direct founding transcript")
    if fixture["given"] != {
        "registry_ref": "registry/contract-registry.json#/atomic_unit_registry/units",
        "replicas_ref": "schemas/authority-commit-operations.schema.json#/$defs/peer_registered_atomic_unit/oneOf",
    }:
        raise ValueError("unexpected atomic admission input")
    seen = set()
    for case in fixture["cases"]:
        name = case["case_id"]
        if name in seen:
            raise ValueError(f"duplicate case_id {name}")
        seen.add(name)
        current, definitions = copy.deepcopy(catalog), copy.deepcopy(schema)
        units = current["atomic_unit_registry"]["units"]
        mutation = case["mutation"]
        if set(mutation) == {"append_unit"}:
            units.append(mutation["append_unit"])
        elif set(mutation) == {"unit_kind", "replace"}:
            unit, = [u for u in units if u["unit_kind"] == mutation["unit_kind"]]
            if not mutation["replace"].keys() <= unit.keys():
                raise ValueError(f"{name}: missing unit field")
            unit.update(mutation["replace"])
        elif set(mutation) == {"append_replica_ref"}:
            definitions["$defs"]["peer_registered_atomic_unit"]["oneOf"].append({"$ref": mutation["append_replica_ref"]})
        elif mutation != {}:
            raise ValueError(f"{name}: unknown mutation")
        errors = contract_errors(current, definitions)
        if case["expect_valid"] is not (not errors):
            raise AssertionError(f"{name}: contract mismatch {errors}")
        yield {"case_id": name, "assertions": 1}
    if not seen:
        raise ValueError("no atomic admission cases")


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(list(run_cases(json.loads(CONTRACT.read_bytes()), json.loads(SCHEMA.read_bytes())))))
    else:
        unittest.main()
