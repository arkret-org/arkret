"""Executable reference decisions for Sidecar authorization and isolated probe evidence."""
from functools import cache
import json
from pathlib import Path
import unittest

ART = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


@cache
def time_rule(name):
    registry = json.loads((ART / "registry/contract-registry.json").read_bytes())["protocol_time_tolerance_registry"]
    rule = next(row for row in registry["scenarios"] if row["scenario_id"] == f"ak.time_tolerance.{name}.v1")
    skew = next(row["value"] for row in registry["tolerances"] if row["tolerance_id"] == rule["tolerance_id"])
    return rule["window"], skew


def decide(vector, data):
    if vector == "ak.vector.sidecar.existence_privacy.v1":
        surfaces = {"account_event", "relation", "directory_realm", "directory_controller",
                    "notification", "source_commit"}
        return dict(conformant=data["caller"] == "outsider" and
                    data["observed"] == dict.fromkeys(surfaces, 0))
    if vector == "ak.vector.sidecar.revoke_fail_closed.v1":
        allowed = data["accepted"] == "active"
        return dict(delivery=allowed, execution=allowed, write=allowed,
                    exchange_open=data["exchange_open"])
    if vector != "ak.vector.sidecar.media_authority.v1":
        raise ValueError(vector)
    project, project_skew = time_rule("project_head_freshness")
    lease, lease_skew = time_rule("call_media_lease")
    lifetime = data["project_expires_ms"] - data["evaluated_ms"]
    remaining = min(project["max_elapsed_ms"] - data["rtt_ms"], lifetime - data["rtt_ms"],
                    data["project_expires_ms"] - data["received_ms"])
    limit = min(data["project_expires_ms"], data["expires_ms"], data["session_end_ms"], data["key_end_ms"])
    live = (data["clock_known"] and data["effective"]
            and data["admitted_generation"] == data["current_generation"]
            and data["evaluated_ms"] <= data["received_ms"] + project_skew
            and 0 < lifetime <= project["max_lifetime_ms"]
            and data["rtt_ms"] >= 0 and 0 <= data["held_ms"] < remaining
            and data["issued_ms"] <= data["now_ms"] + lease_skew
            and 0 < data["expires_ms"] - data["issued_ms"] <= lease["max_lifetime_ms"]
            and data["now_ms"] < limit)
    return dict(media=live, renew=live, synthetic_leave=False)


def run_named_suite(fixture, catalog=None):
    errors = []
    results = {v: set() for v in fixture["covers_vectors"]}
    for case in fixture["cases"]:
        vector = case["vector_id"]
        decision = decide(vector, case["input"])
        results[vector].add(next(iter(decision.values())))
        if decision != case["expected"]:
            errors.append(case["case_id"])
    return errors + [v for v, observations in results.items() if observations != {False, True}]


def accept_evidence(probe, evidence, deployment):
    return (bool(deployment) and evidence.get("deployment") == deployment
            and evidence.get("probe_id") == probe["probe_id"]
            and all(evidence.get("results", {}).get(key) is True
                    for key in probe["probe"]["required_assertions"]))


class SidecarAccess(unittest.TestCase):
    def test_access(self):
        fixture = json.loads((ART / "fixtures/sidecar-access-fixture.json").read_bytes())
        self.assertEqual(len(fixture["cases"]), 26)
        self.assertEqual(run_named_suite(fixture), [])
        for case in fixture["cases"]:
            key = next(iter(case["expected"]))
            case["expected"][key] = not case["expected"][key]
            self.assertIn(case["case_id"], run_named_suite(fixture))
            case["expected"][key] = not case["expected"][key]

    def test_probe_requirements(self):
        probes = json.loads((ART / "deployment-probes.json").read_bytes())["probes"]
        isolated = [p for p in probes if p["probe"]["kind"] == "isolated_assertions"]
        self.assertEqual(len(isolated), 3)
        for probe in isolated:
            keys = probe["probe"]["required_assertions"]
            self.assertGreaterEqual(len(keys), 3)
            evidence = dict(deployment="build-a", probe_id=probe["probe_id"], results=dict.fromkeys(keys, True))
            self.assertTrue(accept_evidence(probe, evidence, "build-a"))
            self.assertFalse(accept_evidence(probe, evidence, "build-b"))
            for key in keys:
                for invalid in [False, "true", None]:
                    evidence["results"][key] = invalid
                    self.assertFalse(accept_evidence(probe, evidence, "build-a"))
                evidence["results"][key] = True
