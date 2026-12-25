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
        if "control_position" in data:
            visible = data["reader"] == "controller" or (
                data["active"] and data["consumed"] and data["cursor_generation"] == data["current_generation"]
                and data["control_position"] >= data["readable_floor"])
            return dict(visible=visible, exact="present" if visible else "not_found")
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
        vector = case["vector"]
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
        self.assertEqual(len(fixture["cases"]), 32)
        self.assertEqual(run_named_suite(fixture), [])
        for case in fixture["cases"]:
            key = next(iter(case["expected"]))
            case["expected"][key] = not case["expected"][key]
            self.assertIn(case["case_id"], run_named_suite(fixture))
            case["expected"][key] = not case["expected"][key]

    def test_control_snapshot(self):
        from tools.generators.lib.content_history import b64, jcs
        from tools.checks.check_content_history_contract import ContentHistoryContractTest
        from jsonschema.exceptions import ValidationError

        scenario = json.loads((ART / "fixtures/sidecar-access-fixture.json").read_bytes())["control_snapshot"]
        events = json.loads((ART / "fixtures/event-acceptance-fixture.json").read_bytes())["event_cases"]
        event = next(case["input"] for case in events if case["case_id"] == "sidecar_exchange_control")
        writer = next(row for row in json.loads((ART / "registry/contract-registry.json").read_bytes())["event_kind_registry"]["event_kinds"]
                      if row["event_kind"] == "ak.sidecar.exchange.control")["state_writes"]
        self.assertEqual(len(writer), 1)
        self.assertEqual(writer[0]["state_selector"], dict(kind="composite", components=[
            "envelope.scope_ref.realm_id", "payload.strand_id", "envelope.event_id"]))
        self.assertEqual(writer[0]["state_projection"], dict(kind="set", value=dict(field="payload.encrypted_payload")))
        validator = ContentHistoryContractTest()
        validator.setUpClass()
        stored, decrypted = {}, {}
        weight = 0

        def accept(row, budget):
            nonlocal weight
            key = jcs(row["selector"])
            if key in stored:
                return "retry" if row == stored[key] else "conflict"
            size = len(jcs(row))
            if size > 1048576 or weight + size > budget:
                return "full"
            weight += size
            stored[key] = row
            return "accepted"

        def make_row(i):
            token = b64(bytes([1]) + i.to_bytes(32, "little"))
            selector = dict(kind="sidecar_exchange_controls", realm_id=event["scope_ref"]["realm_id"],
                            strand_id=event["payload"]["strand_id"], control_event_id="ak:event:" + token)
            return dict(selector=selector, revision=dict(commit_id="ak:stream_commit:" + token, stream_position=i),
                        value={**event["payload"]["encrypted_payload"], "ciphertext": token * 8})

        def fold(rows):
            # Model already authenticated controls and their private response locations.
            result = {}
            for row in sorted(rows, key=lambda r: r["revision"]["stream_position"]):
                control = decrypted[row["selector"]["control_event_id"]]
                result[control["exchange_handle"]] = (control["action"], control["sidecar_exchange_ref"],
                                                   control["response_event_ids"])
            return result

        n = scenario["prior_controls"]
        for i, action in enumerate(["reassign_coordinator"] * n + scenario["tail_actions"], 1):
            row = make_row(i)
            self.assertEqual(accept(row, 1 << 30), "accepted")
            exchange = i % 3
            decrypted[row["selector"]["control_event_id"]] = dict(exchange_handle=exchange, action=action,
                sidecar_exchange_ref=("source", exchange), response_event_ids=[i] if action == "close" else [])
        self.assertEqual(len(stored), scenario["accepted_rows"])
        validator.validate("current-state.schema.json#/$defs/current_sidecar_exchange_controls", row)
        exact = "exact-current-state-read.schema.json#/$defs/sidecar_exact_selector"
        validator.validate(exact, row["selector"])
        never = "exact-current-state-read.schema.json#/$defs/exact_current_state_never_written/properties/selector"
        with self.assertRaises(ValidationError):
            validator.validate(never, row["selector"])
        for field in ["realm_id", "strand_id", "control_event_id"]:
            with self.assertRaises(ValidationError):
                validator.validate(exact, {k: v for k, v in row["selector"].items() if k != field})
        before = (weight, len(stored))
        self.assertEqual(accept(row, weight), "retry")
        self.assertEqual(accept({**row, "value": {}}, weight), "conflict")
        self.assertEqual(accept(make_row(i + 1), weight), "full")
        self.assertEqual((weight, len(stored)), before)
        stream = list(stored.values())
        pages, size = [[]], 2
        for item in sorted(stream[:n], key=lambda r: jcs(r["selector"])):
            length = len(jcs(item))
            if size + 1 + length > 4194304:
                pages.append([])
                size = 2
            size += int(bool(pages[-1])) + length
            pages[-1].append(item)
        self.assertGreaterEqual(len(pages), scenario["min_pages"])
        restored = fold([item for page in reversed(pages) for item in page] + stream[n:])
        self.assertEqual(restored, fold(stream))
        self.assertEqual({v[0] for v in restored.values()}, {"close", "cancel", "fail"})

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
