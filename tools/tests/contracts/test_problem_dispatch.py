"""Execute rejection paths against the current wire schemas and generated bindings."""

from copy import deepcopy
from dataclasses import dataclass, replace
import json
import unittest

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry
from referencing.jsonschema import DRAFT202012

from tools.artifact_lint.core import ARTIFACTS
from tools.artifact_lint.foundation import compile_outcomes, select_recovery
from tools.artifact_lint.prose import unknown_problem_types
from tools.artifact_lint.safety import check_problem_carriers, check_websocket_errors, verify_signature_projection
from tools.pipeline.operation_http_contract import schema_documents
from tools.tests.contracts.test_http_admission_and_continuation import (
    EDGE, MAPPING, OPS, REGISTRY, SPECIFIC, SUBMIT, problem, read, validator,
)


PREFIX = "https://arkret.org/problems/"
FAIL = "fail_terminal_no_retry"
GRANT = "ak:session_grant:019540be-1000-7000-8000-000000000001"
RECEIPT = "ak.peer.erasure_receipt.command.submit.v1"
REASONS = {r["code"]: r for r in REGISTRY["reason_codes"]}


def evaluate(layers, visible=True, capable=True):
    if not visible:
        return "not_found", {}
    if not capable:
        return "capability_denied", {}
    for layer in layers:
        if not layer.get("resolved", True) or layer.get("eligible") is None:
            return "revision_unavailable", {}
        eligible = set(layer["eligible"])
        if layer.get("layer") in ("list_wip", "policy_action"):
            eligible.discard("initiator")
        size = len(eligible)
        rule = layer.get("threshold", "unanimous")
        minimum = {"majority": size // 2 + 1, "unanimous": size}.get(rule, rule)
        if layer.get("layer") == "list_wip":
            minimum = 1
        if not size or size < minimum:
            return "approval_quorum_unsatisfiable", {}
        count = len(eligible.intersection(layer.get("votes", [])))
        if count < minimum:
            return "approval_required", dict(action="ak.space.update", effective_min_approver_count=minimum,
                                             counted_approver_count=count)
    return "accepted", {}


class Receipts:
    def __init__(self):
        self.slots = {}
        self.ledger = {}
        self.lookups = 0

    def get(self, caller, receipt_id, issuer_id):
        if issuer_id is None:
            return "param_missing"
        key = issuer_id, receipt_id
        if key not in self.ledger or caller not in {issuer_id, "receiver", "auditor"}:
            return "not_found"
        return self.ledger[key]

    def submit(self, source, key, body, condition):
        if condition not in {"valid", "foreign", "proof"}:
            return condition
        slot = source, RECEIPT, key
        if slot in self.slots:
            original, response = self.slots[slot]
            return response if body == original else "duplicate_conflict"
        index = (body.number if isinstance(body, TerminalReceipt) else
                 {"one": 1, "two": 1, "unknown": 2, "third": 3, "corrected": 3}[body])
        result = dict(receipt_id=f"ak:receipt:019540be-1000-7000-8000-{index:012d}")
        if condition == "foreign":
            result.update(status="rejected", reason_code="erasure_receipt_authority_invalid")
        else:
            self.lookups += 1
            index = source, index
            if index in self.ledger:
                if self.ledger[index] != body:
                    return "duplicate_conflict"
                result.update(status="duplicate")
            elif condition == "proof":
                result.update(status="rejected", reason_code="erasure_receipt_proof_invalid")
            else:
                self.ledger[index] = body
                result.update(status="accepted")
        wire = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
        self.slots[slot] = body, wire
        return wire


@dataclass(frozen=True)
class TerminalReceipt:
    issuer: str
    number: int
    trigger: str
    subject: str = "item"
    boundary: str | None = "blob_store"
    outcome: str = "completed"
    legal_hold_ref: str | None = None
    manifest: tuple[str, ...] = ("blob_store",)
    supersedes: int | None = None
    completed_at: int = 0

    def follows(self, prior):
        return (prior.outcome == "blocked_by_legal_hold" and prior.supersedes is None
                and self.outcome in {"completed", "partially_completed"}
                and self.supersedes == prior.number and self.completed_at >= prior.completed_at)


BOUNDARIES = frozenset(read("schemas/erasure-receipt.schema.json")["$defs"]["scope"]["properties"]
                       ["storage_boundary"]["enum"])
EMPTY = "no_applicable_boundaries"


class ErasureStation:
    """Separate evidence, authorized local execution, and one-hop delivery."""

    def __init__(self, name, trigger, home=None):
        self.name = name
        self.home = home if trigger == "account_status_record" else None
        self.fences = set()
        self.empty_proofs = {}
        self.trigger = trigger
        self.origin = None
        self.evidence = Receipts()
        self.pending = set()
        self.tasks = {}
        self.feedback = {}
        self.deletions = 0
        self.readable = self.presign = True
        self.start = None
        self.snapshot_state = None
        self.snapshot = None
        self.snapshot_wake = False
        self.transport = set()
        self.tracking = {}
        self.manifests = {}
        self.lower_bounds = {}
        self.winners = {}
        self.reserved = {}

    def consistent(self, receipt):
        group = receipt.issuer, receipt.trigger, receipt.subject
        known = self.manifests.get(group)
        if not receipt.manifest:
            return (known is None and receipt.issuer not in (self.origin, self.home)
                    and not self.lower_bounds.get(receipt.issuer)
                    and receipt.outcome == EMPTY and receipt.boundary is None
                    and (receipt.issuer, receipt.number) not in self.reserved)
        if (receipt.manifest != tuple(sorted(set(receipt.manifest))) or receipt.boundary not in receipt.manifest
                or known is not None and known != receipt.manifest or receipt.number == receipt.supersedes):
            return False
        if self.name == self.origin and group[1:] == (self.trigger, "item"):
            if not self.lower_bounds.get(receipt.issuer, set()).issubset(receipt.manifest):
                return False
        slot = group + (receipt.boundary,)
        reserved = self.reserved.get((receipt.issuer, receipt.number))
        if reserved and reserved != slot:
            return False
        if receipt.supersedes is not None:
            key = receipt.issuer, receipt.supersedes
            prior = self.evidence.ledger.get(key)
            if (receipt.outcome == "blocked_by_legal_hold" or self.reserved.get(key, slot) != slot
                    or prior and (prior.trigger, prior.subject, prior.boundary) != slot[1:]):
                return False
        current = self.winners.get(slot)
        return current is None or current.follows(receipt) or receipt.follows(current)

    def record(self, receipt):
        group = receipt.issuer, receipt.trigger, receipt.subject
        slot = group + (receipt.boundary,)
        self.manifests[group] = receipt.manifest
        if not receipt.manifest:
            self.empty_proofs[group] = receipt
            return
        if receipt.supersedes is not None:
            self.reserved[receipt.issuer, receipt.supersedes] = slot
        if slot not in self.winners or receipt.follows(self.winners[slot]):
            self.winners[slot] = receipt

    def aggregate(self, now, window):
        results = []
        missing = set()
        if self.snapshot_state == "awaiting_home_snapshot":
            missing.add((self.home, self.snapshot_state))
        for issuer in sorted({self.name, *self.tracking}):
            group = issuer, self.trigger, "item"
            if group not in self.manifests:
                missing.add((issuer, "manifest_pending"))
                continue
            if group in self.empty_proofs:
                results.append(self.empty_proofs[group])
            for boundary in self.manifests[group]:
                current = self.winners.get(group + (boundary,))
                if current is None:
                    missing.add((issuer, boundary))
                else:
                    results.append(current)
        if missing:
            state = "incomplete" if now >= self.start + window else "waiting"
        else:
            state = "converged"
        deleted = (not missing and bool(self.manifests[self.name, self.trigger, "item"])
                   and all(r.outcome == "completed" for r in results if r.manifest))
        return state, "completed" if deleted else "erasure_pending", results, missing

    def materialize(self, trigger, subject):
        return (self.name, trigger, subject) not in self.fences

    def authorize(self, facts, hold=None, released=False, manifest=("blob_store",), now=0,
                  held_boundary="blob_store"):
        required = {"account_status_record": {"authority_signature", "sequence", "erasure_pending"},
                    "event": {"governance", "producer_proof", "admission", "StreamCommit", "redact"}}
        if not (required[self.trigger] | {"retention", "subject_match"}) <= facts:
            return
        group = self.name, self.trigger, "item"
        if group in self.empty_proofs:
            return
        if not BOUNDARIES.issuperset(manifest) or tuple(sorted(set(manifest))) != manifest:
            raise ValueError("invalid manifest")
        held = {held_boundary: hold} if hold else {}
        applicable = tuple(sorted(b for b in BOUNDARIES if b in manifest or b in held))
        if self.manifests.get(group, applicable) != applicable:
            raise ValueError("changed manifest")
        if not applicable and self.name in (self.origin, self.home):
            raise ValueError("mandatory custody")
        self.fences.add(group)
        if not applicable:
            proof = TerminalReceipt(self.name, 1, self.trigger, boundary=None,
                                    outcome=EMPTY, manifest=(), completed_at=now)
            self.pending.discard(group[1:])
            self.record(proof)
            self.evidence.ledger[self.name, proof.number] = proof
            self.enqueue(proof)
            return
        for boundary in applicable:
            self.execute(boundary, applicable, held.get(boundary), released)

    def execute(self, boundary, manifest, hold, released):
        key = self.name, self.trigger, "item", boundary
        prior = self.tasks.get(key)
        if prior and not (prior.legal_hold_ref and released and not hold):
            return
        self.pending.discard((self.trigger, "item"))
        self.readable = self.presign = False
        if not hold:
            self.deletions += 1
        number = 1 + sum(issuer == self.name for issuer, _ in self.evidence.ledger)
        result = TerminalReceipt(self.name, number, self.trigger, boundary=boundary, manifest=manifest,
                                 supersedes=prior.number if prior else None,
                                 outcome="blocked_by_legal_hold" if hold else "completed", legal_hold_ref=hold)
        self.record(result)
        self.tasks[key] = result
        self.evidence.ledger[self.name, result.number] = result
        self.enqueue(result)

    def verify_origin(self, origin):
        self.origin = origin
        for (issuer, _), result in self.evidence.ledger.items():
            if issuer == self.name:
                self.enqueue(result)

    def enqueue(self, result):
        if self.origin and self.origin != self.name:
            self.feedback.setdefault((result.number, self.origin), result)

    def commit_wave(self, peers, now, *, never=(), affected=(), custody=(), home_boundaries=()):
        assert self.name == self.origin and self.tasks and self.name not in peers
        if self.start is None:
            peers = (set(peers) - set(never)) | set(affected)
            if self.home and self.home != self.name:
                peers.add(self.home)
            self.lower_bounds = {peer: set() for peer in peers}
            if self.home in peers:
                assert home_boundaries
                self.lower_bounds[self.home].update(home_boundaries)
            for peer, boundary, confirmed, mandatory_until in custody:
                if confirmed and mandatory_until > now:
                    self.lower_bounds[peer].add(boundary)
            self.start, self.transport, self.tracking = now, set(peers), dict.fromkeys(peers, "waiting")
            self.main = next(iter(self.tasks.values()))

    def await_home(self, record, now, mandatory):
        assert self.origin == self.name == record["account_authority_id"]
        assert self.home == record["account_id"]["station_id"] and mandatory and self.tasks
        if self.start is not None:
            return
        self.record_bytes = json.dumps(record, sort_keys=True).encode()
        self.snapshot_state = "awaiting_home_snapshot"
        self.start = now
        self.main = next(iter(self.tasks.values()))
        if self.name != self.home:
            self.tracking[self.home] = "waiting"
            self.lower_bounds[self.home] = set(mandatory)

    def seal_home(self, pages, keys):
        from tools.tests.contracts.erasure_snapshot import assemble

        if self.snapshot_state == "sealed":
            return
        snapshot = assemble(pages, json.loads(self.record_bytes), keys)
        home_result = self.manifests.get((self.home, self.trigger, "item"))
        if home_result is not None and not self.lower_bounds.get(self.home, set()).issubset(home_result):
            raise ValueError("home custody conflict")
        for entry in snapshot["peers"]:
            peer = entry["service_id"]
            self.lower_bounds[peer] = set(entry["mandatory_storage_boundaries"])
            self.tracking[peer] = "waiting"
        self.snapshot = snapshot
        self.transport = set(self.tracking)
        self.snapshot_state = "sealed"

    def acknowledge(self, peer, wire):
        reply = json.loads(wire)
        if reply["status"] in {"accepted", "duplicate"} and reply["receipt_id"] == (
                f"ak:receipt:019540be-1000-7000-8000-{self.main.number:012d}"):
            self.transport.discard(peer)

    def receive(self, receipt, key, condition="valid"):
        if (self.snapshot_state == "awaiting_home_snapshot" and condition in {"valid", "foreign", "proof"}
                and receipt.issuer not in {self.name, self.home}
                and (receipt.trigger, receipt.subject) == (self.trigger, "item")):
            self.snapshot_wake = True
            return 503, "temporarily_unavailable"
        if (condition == "valid" and self.start is not None and receipt.issuer != self.name
                and (receipt.issuer not in self.tracking or (receipt.trigger, receipt.subject) != (self.trigger, "item"))):
            condition = "foreign"
        if (condition == "valid" and (receipt.issuer, RECEIPT, key) not in self.evidence.slots
                and (receipt.issuer, receipt.number) not in self.evidence.ledger and not self.consistent(receipt)):
            condition = "proof"
        response = self.evidence.submit(receipt.issuer, key, receipt, condition)
        if not isinstance(response, bytes) or json.loads(response)["status"] != "accepted":
            return response
        self.record(receipt)
        if not self.fences and len(self.pending) < 16:
            self.pending.add((receipt.trigger, receipt.subject))
        if (self.name == self.origin and receipt.issuer in self.tracking
                and (receipt.trigger, receipt.subject) == (self.trigger, "item")):
            group = receipt.issuer, receipt.trigger, receipt.subject
            if not receipt.manifest:
                self.tracking[receipt.issuer] = "manifest_verified"
            elif all(group + (b,) in self.winners for b in receipt.manifest):
                self.tracking[receipt.issuer] = (self.winners[group + (receipt.boundary,)].outcome
                                                if len(receipt.manifest) == 1 else "converged")
        return response

    def expire(self, now, window):
        if self.start is not None and now >= self.start + window:
            for peer, state in self.tracking.items():
                if state == "waiting":
                    self.tracking[peer] = "timed_out"
        return "incomplete" if "timed_out" in self.tracking.values() else None


class DispatchContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = read("registry/operation-registry.json")
        cls.common = validator("schemas/http-problem-details.schema.json")
        cls.docs = schema_documents(ARTIFACTS / "schemas")
        cls.compiled = compile_outcomes(MAPPING, REGISTRY, artifacts_root=ARTIFACTS)
        path = ARTIFACTS / "openapi/arkret-service-api.openapi.yaml"
        cls.api = yaml.safe_load(path.read_text())
        cls.registry = Registry().with_resources(
            (uri, DRAFT202012.create_resource(doc))
            for uri, doc in [(path.as_uri(), cls.api), ((ARTIFACTS / "schemas/common-ids.schema.json").as_uri(),
                                                      cls.docs["common-ids.schema.json"])]
        )
        cls.base = path.as_uri()

    def responses(self, name):
        method, path = OPS[name]["http"].split()
        return self.api["paths"][path][method.lower()]["responses"]

    def test_approval_admission(self):
        for name in SUBMIT:
            for case in EDGE["approval_layers"]:
                for visible, capable, expected in [(True, True, case["expected"]), (False, True, "not_found"),
                                                    (True, False, "capability_denied")]:
                    for mls in (False, True):
                        result, fields = evaluate(case["layers"], visible, capable)
                        commits, nonces, comparisons = [], set(), []
                        if result == "accepted":
                            commits.append(name)
                            for layer in case["layers"]:
                                nonces.update(layer.get("votes", []))
                        elif mls and result == "approval_required":
                            comparisons.append(case["layers"])
                        self.assertEqual(result, expected)
                        self.assertEqual(len(comparisons), int(mls and expected == "approval_required"))
                        if result == "accepted":
                            self.assertEqual(len(commits), 1)
                            continue
                        self.assertFalse(commits or nonces)
                        self.assertIn(result, SPECIFIC[name])
                        if result == "approval_required":
                            self.assertEqual(fields, dict(action="ak.space.update",
                                                         effective_min_approver_count=case["minimum"],
                                                         counted_approver_count=case["counted"]))
                        else:
                            self.assertFalse(fields)
                        row = REASONS.get(result, {})
                        payload = problem(row.get("problem_code", result), row.get("default_recovery_class", FAIL),
                                          **fields)
                        payload["status"] = row.get("response_status", 404 if not visible else 403)
                        if row:
                            payload["reason_code"] = result
                        self.common.validate(payload)
                        if result != "approval_required":
                            self.assertFalse(self.common.is_valid(dict(payload, action="ak.space.update")))

    def test_account_snapshot_seal_and_early_feedback(self):
        from tools.tests.contracts import erasure_snapshot as s

        trigger = "account_status_record"
        facts = {"authority_signature", "sequence", "erasure_pending", "retention", "subject_match"}
        record = s.status_record()
        home = s.HomeIndex(record)
        source = ErasureStation(s.ORIGIN, trigger, home=s.HOME)
        source.verify_origin(s.ORIGIN)
        source.authorize(facts)
        source.await_home(record, 0, {"blob_store"})
        workers = {}
        for name in s.VECTOR["history"]:
            peer = "ak:did_core:web:" + name + ".example"
            active = name == "active_custody"
            home.register(home.account, peer, ["blob_store"] if active else [])
            site = ErasureStation(peer, trigger, home=s.HOME)
            site.verify_origin(s.ORIGIN)
            site.authorize(facts, manifest=("blob_store",) if active else ())
            workers[name] = deepcopy(site.feedback[1, s.ORIGIN])
        home.accept(record)
        early = workers["departed"]
        outsider = replace(early, issuer="ak:did_core:web:unknown.example")
        for failure in ("401", "403", "422"):
            self.assertEqual(source.receive(early, "first", failure), failure)
        self.assertFalse(source.snapshot_wake)
        for receipt in (early, outsider):
            self.assertEqual(source.receive(receipt, "first"), (s.VECTOR["awaiting_home_snapshot"],
                                                              "temporarily_unavailable"))
        self.assertTrue(source.snapshot_wake)
        self.assertFalse(source.evidence.slots or source.transport)
        self.assertEqual(len(source.evidence.ledger), 1)
        self.check_rejected_feedback(source, replace(early, issuer=s.HOME), "erasure_receipt_proof_invalid")
        self.check_rejected_feedback(source, replace(early, trigger="event"), "erasure_receipt_authority_invalid")
        result = TerminalReceipt(s.HOME, 1, trigger)
        self.assertEqual(json.loads(source.receive(result, "home"))["status"], "accepted")
        self.assertFalse(source.transport)
        self.assertEqual(source.aggregate(9, 10)[:2], ("waiting", "erasure_pending"))
        source = deepcopy(source)
        keys = s.history(s.HOME)
        with self.assertRaises(ValueError):
            source.seal_home([], keys)
        self.assertEqual(source.aggregate(10, 10)[:2], ("incomplete", "erasure_pending"))
        self.assertIsNone(source.snapshot)
        page = home.resolve(s.ORIGIN, s.binding(record))[1]
        source.seal_home([page], keys)
        self.assertEqual(source.tracking[s.HOME], "completed")
        self.assertEqual(source.transport, {s.HOME, *home.outbox})
        self.assertEqual(source.snapshot, home.sealed)
        self.assertIsNot(source.snapshot, home.sealed)
        self.assertEqual(json.loads(source.receive(early, "first"))["status"], s.VECTOR["early_replay"][0])
        self.assertEqual(json.loads(source.receive(outsider, "first"))["reason_code"], s.VECTOR["early_replay"][1])
        for name in ("route_only", "in_flight"):
            source.receive(workers[name], "ack")
        active = workers["active_custody"]
        self.check_rejected_feedback(source, replace(early, issuer=active.issuer), "erasure_receipt_proof_invalid")
        self.assertEqual(source.expire(11, 10), "incomplete")
        self.assertEqual(source.tracking[active.issuer], "timed_out")
        self.assertEqual(source.aggregate(11, 10)[:2], ("incomplete", "erasure_pending"))
        source.receive(active, "late")
        self.assertEqual(source.aggregate(12, 10)[:2], ("converged", "completed"))
        self.assertFalse(source.feedback)
        self.assertEqual(source.deletions, 1)

    def test_receipt_submission_has_four_durable_inbound_routes(self):
        routes = [r for r in self.catalog["coordination_relations"] if RECEIPT in r["sub_operations"]]
        self.assertEqual([r["entry_operation"] for r in routes],
                         EDGE["erasure_propagation"]["delivery"]["entries"])
        self.assertEqual(len(routes), 4)
        for row in routes:
            self.assertEqual(row["execution_coupling"], "durable_outbox_async")
            errors = {(x["downstream_error_code"], x["recovery_class"]) for x in row["error_translations"]
                      if x["sub_operation"] == RECEIPT}
            self.assertTrue({("duplicate_conflict", FAIL), ("temporarily_unavailable", "retry_exact_backoff")} <= errors)
        self.assertNotIn(RECEIPT, {r["entry_operation"] for r in self.catalog["coordination_relations"]})

    def test_fenced_empty_peer_feedback(self):
        fixture = EDGE["erasure_propagation"]
        vectors = fixture["empty_manifest"]
        start, window = fixture["t_start"], fixture["erasure_propagation_window_ms"]
        deadline = start + window
        self.assertEqual(len(BOUNDARIES), 9)
        for case in vectors["cases"]:
            with self.subTest(case=case):
                history, feedback = case["history"], case["feedback"]
                if history == "departed_after_gc":
                    trigger = "event"
                    facts = {"governance", "producer_proof", "admission", "StreamCommit", "redact"}
                else:
                    trigger = "account_status_record"
                    facts = {"authority_signature", "sequence", "erasure_pending"}
                facts.update({"retention", "subject_match"})
                origin, peer = ErasureStation("O", trigger), ErasureStation("R", trigger)
                origin.verify_origin("O")
                origin.authorize(facts)
                never = ({"independent_account"} if trigger == "account_status_record" else
                         {"knock_only", "invite_only", "since_join_above_target_with_no_delivery"})
                self.assertTrue(never.issubset(vectors["excluded"]))
                active = history == "active_custody"
                custody = [("R", "blob_store", active or history == "departed_after_gc", start + int(active))]
                origin.commit_wave(never | {"R"}, start, never=never, affected={"R"}, custody=custody)
                origin.commit_wave({"unrelated"}, deadline)
                self.assertEqual(origin.transport, {"R"})
                self.assertEqual(origin.lower_bounds["R"], {"blob_store"} if active else set())
                origin.acknowledge("R", peer.receive(origin.main, "notify"))
                self.assertFalse(origin.transport)
                for missing in facts:
                    peer.authorize(facts - {missing}, manifest=())
                self.assertFalse(peer.fences or peer.empty_proofs or peer.feedback or peer.tasks)
                self.assertEqual(origin.aggregate(deadline - 1, window)[:2], ("waiting", "erasure_pending"))
                self.assertEqual(origin.aggregate(start, window)[3], {("R", "manifest_pending")})
                if feedback in {"late", "ack_only"}:
                    self.assertEqual(origin.expire(deadline, window), "incomplete")
                    self.assertEqual(origin.tracking["R"], "timed_out")
                    self.assertEqual(origin.aggregate(deadline, window)[:2], ("incomplete", "erasure_pending"))
                    if feedback == "ack_only":
                        self.assertEqual(case["expected"], "erasure_pending")
                        continue
                group = "R", trigger, "item"
                if active:
                    peer.authorize(facts)
                    forged = TerminalReceipt("R", 2, trigger, boundary=None, manifest=(), outcome=EMPTY)
                    self.check_rejected_feedback(origin, forged, case["expected"])
                    self.assertEqual(json.loads(origin.receive(peer.tasks[group + ("blob_store",)], "valid"))
                                     ["status"], "accepted")
                    continue
                peer.authorize(facts, manifest=(), now=start)
                proof = peer.empty_proofs[group]
                self.assertEqual((proof.completed_at, proof.manifest, proof.boundary, proof.outcome),
                                 (start, (), None, EMPTY))
                self.assertFalse(peer.feedback or peer.pending)
                peer = deepcopy(peer)
                for _ in range(2):
                    peer.verify_origin("O")
                    peer.authorize(facts, manifest=(), now=deadline)
                self.assertFalse(peer.materialize(trigger, "item"))
                self.assertTrue(peer.materialize(trigger, "other"))
                self.assertEqual(peer.feedback, {(proof.number, "O"): proof})
                self.assertEqual(peer.evidence.ledger, {("O", 1): origin.main, ("R", 1): proof})
                self.assertFalse(peer.tasks or peer.deletions or peer.winners.get(group + (None,)))
                if feedback == "conflicting":
                    real = TerminalReceipt("R", 2, trigger, boundary="search_index", manifest=("search_index",))
                    other = deepcopy(origin)
                    other.receive(real, "first")
                    self.check_rejected_feedback(other, proof, case["expected"])
                wire = origin.receive(proof, "empty")
                self.assertEqual(json.loads(wire)["status"], "accepted")
                self.assertEqual(origin.receive(proof, "empty"), wire)
                self.assertEqual(json.loads(origin.receive(proof, "retry"))["status"], "duplicate")
                self.assertEqual(origin.receive(replace(proof, completed_at=start + 1), "collision"),
                                 "duplicate_conflict")
                self.assertEqual(origin.tracking["R"], "manifest_verified")
                self.assertEqual(origin.manifests[group], ())
                self.assertEqual(len(origin.winners), 1)
                self.assertIsNone(origin.expire(deadline, window))
                if feedback == "conflicting":
                    self.check_rejected_feedback(origin, real, case["expected"])
                    self.check_rejected_feedback(origin, replace(proof, number=3), case["expected"])
                else:
                    self.assertEqual(origin.aggregate(deadline, window),
                                     ("converged", case["expected"], [origin.main, proof], set()))

    def check_rejected_feedback(self, station, invalid, reason):
        def snapshot():
            return deepcopy((station.evidence.ledger, station.manifests, station.empty_proofs, station.lower_bounds,
                             station.winners, station.reserved, station.tracking, station.transport, station.tasks,
                             station.feedback, station.pending, station.fences, station.deletions))

        before = snapshot()
        key = f"negative-{len(station.evidence.slots)}"
        response = station.receive(invalid, key)
        self.assertEqual(json.loads(response)["status"], "rejected")
        self.assertEqual(json.loads(response)["reason_code"], reason)
        self.assertEqual(station.receive(invalid, key), response)
        self.assertEqual(station.receive(replace(invalid, number=99), key), "duplicate_conflict")
        self.assertEqual(snapshot(), before)

    def test_empty_proof_cannot_replace_mandatory_custody_or_holds(self):
        trigger = "account_status_record"
        facts = {"authority_signature", "sequence", "erasure_pending", "retention", "subject_match"}
        source = ErasureStation("O", trigger, home="H")
        source.verify_origin("O")
        source.authorize(facts)
        source.commit_wave({"R", "A"}, 0, home_boundaries={"account_private_store"})
        self.assertEqual(source.lower_bounds["H"], {"account_private_store"})
        source.expire(10, 10)
        empty = TerminalReceipt("R", 2, trigger, boundary=None, manifest=(), outcome=EMPTY)
        for issuer in ("O", "H"):
            self.check_rejected_feedback(source, replace(empty, issuer=issuer), "erasure_receipt_proof_invalid")
            local = ErasureStation(issuer, trigger, home="H")
            local.verify_origin("O")
            with self.assertRaises(ValueError):
                local.authorize(facts, manifest=())
        for foreign in (replace(empty, issuer="P"), replace(empty, subject="other"), replace(empty, trigger="event")):
            self.check_rejected_feedback(source, foreign, "erasure_receipt_authority_invalid")
        self.assertEqual(source.evidence.lookups, 2)
        source.receive(empty, "late")
        source.receive(replace(empty, issuer="A"), "late")
        self.assertEqual(source.aggregate(10, 10)[:2], ("incomplete", "erasure_pending"))
        home = ErasureStation("H", trigger, home="H")
        home.verify_origin("O")
        home.authorize(facts, hold="retained", manifest=(), held_boundary="account_private_store")
        blocked = home.feedback[1, "O"]
        self.assertEqual((blocked.manifest, blocked.outcome), (("account_private_store",), "blocked_by_legal_hold"))
        source.receive(blocked, "held")
        self.assertEqual(source.aggregate(10, 10)[:2], ("converged", "erasure_pending"))
        home.authorize(facts, released=True, manifest=("account_private_store",))
        source.receive(home.feedback[2, "O"], "release")
        state, status, results, missing = source.aggregate(10, 10)
        self.assertEqual((state, status, missing), ("converged", "completed", set()))
        self.assertEqual([r.issuer for r in results], ["A", "H", "O", "R"])
        for boundary in BOUNDARIES:
            peer = ErasureStation("R", trigger)
            peer.authorize(facts, manifest=(boundary,))
            self.assertTrue(peer.tasks)
            self.assertFalse(peer.empty_proofs)

    def test_manifest_and_hold_ordering(self):
        fixture = EDGE["erasure_propagation"]
        inputs = fixture["multi_boundary"]
        manifest = tuple(inputs["manifest"])
        start = fixture["t_start"]
        window = fixture["erasure_propagation_window_ms"]
        deadline = start + window
        facts = {"authority_signature", "sequence", "erasure_pending", "retention", "subject_match"}
        peer = ErasureStation("R", "account_status_record")
        peer.verify_origin("O")
        peer.authorize(facts, hold="legal", manifest=manifest)
        self.assertEqual((peer.deletions, len(peer.feedback)), (1, 2))
        peer.authorize(facts, released=True, manifest=manifest)
        peer.authorize(facts, released=True, manifest=manifest)
        self.assertEqual((peer.deletions, len(peer.feedback)), (2, 3))
        hold, index, release = [peer.feedback[i, "O"] for i in (1, 2, 3)]
        self.assertTrue(release.follows(hold))
        self.assertEqual(hold.completed_at, release.completed_at)

        def origin():
            station = ErasureStation("O", peer.trigger)
            station.verify_origin("O")
            station.authorize(facts)
            station.commit_wave({"R"}, start)
            return station

        rows = dict(hold=hold, index=index, release=release)
        for order, expected in zip(inputs["arrival_orders"], inputs["states"], strict=True):
            station = origin()
            self.assertEqual(station.aggregate(deadline, window)[3], {("R", "manifest_pending")})
            for name in order:
                result = station.receive(rows[name], name)
                self.assertEqual(json.loads(result)["status"], "accepted")
                self.assertEqual(station.receive(rows[name], name), result)
            state, physical, winners, missing = station.aggregate(deadline, window)
            self.assertEqual([state, physical], expected)
            if missing:
                self.assertEqual(missing, {("R", "blob_store")})
                self.assertEqual(station.aggregate(deadline - 1, window)[0], "waiting")
                self.assertEqual(station.expire(deadline, window), "incomplete")
                station.receive(hold, "late")
                self.assertEqual(station.aggregate(deadline, window)[:2], ("converged", "erasure_pending"))
                self.assertEqual(station.tracking["R"], "converged")
                station.receive(release, "released")
                self.assertEqual(station.aggregate(deadline, window)[:2], ("converged", "completed"))
            if "release" in order:
                self.assertEqual(winners, [station.main, release, index])
                if "hold" in order:
                    self.assertEqual(station.evidence.ledger["R", hold.number], hold)
            self.assertEqual(station.deletions, 1)
            self.assertFalse(station.feedback)
        station = origin()
        station.lower_bounds["R"] = {"blob_store"}
        invalid = replace(index, manifest=("search_index",))
        self.assertEqual(json.loads(station.receive(invalid, "omitted"))["reason_code"],
                         "erasure_receipt_proof_invalid")
        self.assertNotIn(("R", peer.trigger, "item"), station.manifests)
        station.receive(index, "index")
        station.receive(replace(hold, completed_at=1), "blocked")
        for idx, bad in enumerate((release, replace(release, supersedes=None), replace(release, supersedes=3),
                                   replace(release, manifest=("blob_store",)), replace(index, number=4),
                                   replace(hold, number=5, supersedes=1))):
            key = "bad-" + str(idx)
            response = station.receive(bad, key)
            self.assertEqual(json.loads(response)["reason_code"], "erasure_receipt_proof_invalid")
            self.assertEqual(station.receive(bad, key), response)
        partial = replace(release, outcome="partially_completed", completed_at=1)
        station.receive(partial, "partial")
        self.assertEqual(station.aggregate(deadline, window)[:2], ("converged", "erasure_pending"))
        conflict = station.receive(replace(release, number=4, completed_at=2), "fork")
        self.assertEqual(json.loads(conflict)["reason_code"], "erasure_receipt_proof_invalid")
        self.assertEqual(station.aggregate(deadline, window)[2], [station.main, partial, index])
        self.assertEqual(len(station.evidence.ledger), 4)
        self.assertFalse(station.feedback)

    def test_erasure_authority_and_propagation(self):
        fixture = EDGE["erasure_propagation"]
        window, start = fixture["erasure_propagation_window_ms"], fixture["t_start"]
        self.assertEqual(window, 7 * 86400000)
        account = {"authority_signature", "sequence", "erasure_pending", "retention", "subject_match"}
        event = {"governance", "producer_proof", "admission", "StreamCommit", "redact", "retention", "subject_match"}
        for case in fixture["cases"]:
            with self.subTest(name=case["name"]):
                trigger, facts = ("event", event) if "event" in case["steps"] else ("account_status_record", account)
                source, peer = ErasureStation("O", trigger), ErasureStation("R", trigger)
                source.verify_origin("O")
                source.authorize(facts)
                main = source.evidence.ledger["O", 1]
                source.commit_wave({"R"}, start)
                source.commit_wave({"R"}, start + 1)
                self.assertEqual(source.start, start)
                for missing in facts:
                    peer.authorize(facts - {missing})
                self.assertFalse(peer.tasks)
                self.assertEqual(peer.deletions, 0)
                if case["name"] != "authority_first":
                    peer.verify_origin("O")
                for step in case["steps"]:
                    if step in {"account", "event", "hold"}:
                        peer.authorize(facts, hold="hold-ref" if step == "hold" else None)
                        if peer.origin is None:
                            self.assertFalse(peer.feedback)
                            peer.verify_origin("O")
                        self.assertEqual(set(peer.feedback), {(1, "O")})
                        self.assertFalse(peer.pending)
                        self.assertFalse(peer.readable or peer.presign)
                    elif step == "deadline":
                        self.assertFalse(source.transport)
                        self.assertIsNone(source.expire(start + window - 1, window))
                        self.assertEqual(source.expire(start + window, window), "incomplete")
                        self.assertIsNone(peer.start)
                    else:
                        before = (peer.deletions, dict(peer.feedback), dict(peer.tasks), peer.readable, peer.presign)
                        incoming = replace(main, issuer="P") if step == "third" else main
                        wire = peer.receive(incoming, "new" if step == "duplicate" else "first")
                        self.assertEqual(json.loads(wire)["status"], "duplicate" if step == "duplicate" else "accepted")
                        if step == "receive":
                            first = wire
                            source.acknowledge("R", wire)
                            self.assertEqual(source.tracking["R"], "waiting")
                        if step == "replay":
                            self.assertEqual(wire, first)
                        if not peer.tasks:
                            self.assertIn((trigger, "item"), peer.pending)
                            self.assertTrue(peer.readable and peer.presign)
                        self.assertEqual(before, (peer.deletions, peer.feedback, peer.tasks, peer.readable, peer.presign))
                self.assertEqual(peer.deletions, case["deletions"])
                self.assertEqual(len(peer.feedback), case["feedback"])
                self.assertEqual(len(peer.evidence.ledger), case["receipts"])
                if "third" in case["steps"]:
                    self.assertEqual(set(peer.evidence.ledger), {("O", 1), ("P", 1), ("R", 1)})
                    self.assertEqual(peer.receive(replace(main, subject="other"), "collision"), "duplicate_conflict")
                for result in peer.feedback.values():
                    wire = source.receive(result, "feedback")
                    self.assertEqual(source.receive(result, "feedback"), wire)
                    self.assertEqual(json.loads(source.receive(result, "retry"))["status"], "duplicate")
                self.assertEqual(source.tracking["R"], case["outcome"])
                if "hold" in case["steps"]:
                    held = peer.evidence.ledger["R", 1]
                    self.assertEqual(held.legal_hold_ref, "hold-ref")
                    peer.authorize(facts)
                    self.assertEqual(peer.deletions, 0)
                    peer.authorize(facts, released=True)
                    peer.authorize(facts, released=True)
                    self.assertEqual((peer.deletions, len(peer.feedback)), (1, 2))
                    self.assertEqual(peer.evidence.ledger["R", 1], held)
                    self.assertEqual(peer.feedback[2, "O"].outcome, "completed")
                if "deadline" in case["steps"]:
                    late = replace(main, issuer="R")
                    for idx, invalid in enumerate((replace(late, issuer="P"), replace(late, subject="other"),
                                                   replace(late, trigger="event")), 2):
                        source.receive(replace(invalid, number=idx), str(idx))
                    rejected = source.receive(late, "bad", "proof")
                    self.assertEqual(json.loads(rejected)["reason_code"], "erasure_receipt_proof_invalid")
                    self.assertEqual(source.tracking["R"], "timed_out")
                    source.receive(late, "late")
                    self.assertEqual(source.tracking["R"], "completed")
                self.assertEqual(source.deletions, 1)
                self.assertFalse(source.feedback)
                self.assertEqual(source.evidence.ledger["O", 1], main)

    def test_runtime_endpoint_projection(self):
        from tools.artifact_lint.safety import verify_endpoint_projection

        verify_endpoint_projection(REGISTRY, MAPPING, self.catalog, self.api)
        expiry = "agent_key_authorization_expired"
        affected = {name for name in OPS if expiry in self.responses(name).get("403", {}).get("description", "")}
        self.assertEqual(len(affected), 98)
        self.assertEqual(sum(name.startswith("ak.self.") for name in affected), 96)
        broken = deepcopy(REGISTRY)
        next(r for r in broken["reason_codes"] if r["code"] == expiry)["problem_code"] = "auth_expired"
        with self.assertRaisesRegex(ValueError, "global runtime"):
            verify_endpoint_projection(broken, MAPPING, self.catalog, self.api)
        override = dict(MAPPING, error_outcomes=MAPPING["error_outcomes"] + [{"reason_code": expiry}])
        with self.assertRaisesRegex(ValueError, "global runtime"):
            verify_endpoint_projection(REGISTRY, override, self.catalog, self.api)
        leaking = deepcopy(self.api)
        name = next(n for n in OPS if n not in affected)
        method, path = OPS[name]["http"].split()
        leaking["paths"][path][method.lower()]["responses"]["403"] = {"description": expiry}
        with self.assertRaisesRegex(ValueError, "runtime expiry leaked"):
            verify_endpoint_projection(REGISTRY, MAPPING, self.catalog, leaking)

    def test_receipt_sequence(self):
        store = Receipts()
        response = validator(OPS[RECEIPT]["response_schema_ref"])
        for case in EDGE["receipt_sequence"]:
            before = deepcopy(store)
            wire = store.submit(**{k: v for k, v in case.items() if k != "result"})
            expected = case["result"]
            if isinstance(wire, bytes):
                response.validate(json.loads(wire))
                obj = json.loads(wire)
                self.assertEqual(obj.get("reason_code", obj["status"]), expected)
                slot = case["source"], RECEIPT, case["key"]
                if slot in before.slots:
                    self.assertEqual(wire, before.slots[slot][1])
                    self.assertEqual(store.lookups, before.lookups)
                self.assertEqual(store.slots[slot][1], wire)
            else:
                self.assertEqual(wire, expected)
                self.assertEqual(store.slots, before.slots)
                status = {"schema_violation": 422, "capability_denied": 403, "duplicate_conflict": 409}.get(wire, 401)
                self.assertIn(str(status), self.responses(RECEIPT))
            if expected not in {"accepted", "duplicate", "duplicate_conflict", "erasure_receipt_proof_invalid"}:
                self.assertEqual(store.lookups, before.lookups)
            if expected != "accepted":
                self.assertEqual(store.ledger, before.ledger)
        self.assertEqual(store.ledger, {("issuer", 1): "one", ("issuer", 3): "corrected", ("second", 1): "two"})
        for row in read("fixtures/producer-allocated-identity-collision-fixture.json")["receipt_read_matrix"]:
            self.assertEqual(store.get(row["caller"], 1, row["issuer_id"]), row["expected"])
        name = "ak.peer.erasure_receipt.resource.get.v1"
        query = [p for p in OPS[name]["http_binding"]["parameters"] if p["in"] == "query"]
        self.assertEqual([(p["name"], p["required"]) for p in query], [("issuer_id", True)])
        self.assertIn("param_missing", self.responses(name)["400"]["description"])

    def test_reject_undeclared_carrier_members(self):
        for extra in ("unauthorized", "duplicate_conflict", "rate_limited"):
            docs = deepcopy(self.docs)
            body = docs["erasure-receipt-operations.schema.json"]["$defs"]["erasure_receipt_submit_response_body"]
            body["oneOf"][1]["properties"]["reason_code"]["enum"].append(extra)
            with self.assertRaisesRegex(ValueError, "response carrier"):
                check_problem_carriers(REGISTRY, MAPPING, self.catalog, docs, self.api)

    def test_open_direction_before_channel_reservation(self):
        from tools.artifact_lint.fixtures import websocket_open_result
        server = validator("schemas/websocket-frame.schema.json#/$defs/server_frame")
        cases = read("fixtures/websocket-binding-fixture.json")["open_admission"]
        healthy = dict(cursor=12, ack=7, filter=["inbox"])
        for case in cases:
            frame, conditions = case["mutated_input"], case["conditions"]
            key = frame["channel_key"]
            channels = {"existing": deepcopy(healthy)}
            if conditions.get("reused"):
                channels[key] = deepcopy(healthy)
            result = websocket_open_result(frame, conditions)
            self.assertEqual(result, case["result"])
            channels.setdefault(key, {"state": "failed"})
            error = dict(error_code=result, message="Rejected")
            if result == "temporarily_unavailable":
                error["retry_after_ms"] = 1200
            server.validate(dict(kind="error", channel_key=key, error=error))
            self.assertEqual(websocket_open_result(frame, dict(conditions, reused=key in channels)), "channel_key_reused")
            self.assertEqual(channels["existing"], healthy)
            self.assertEqual(channels[key], healthy if conditions.get("reused") else {"state": "failed"})
        frame = cases[-1]["mutated_input"]
        for update in (dict(kind="opened"), dict(channel_key=""), dict(operation=7), dict(operation="a b"),
                       dict(operation="x"*129), dict(parameters=[]), dict(extra=True)):
            self.assertEqual(websocket_open_result(dict(frame, **update), {"drain": True}), 1002)
        self.assertEqual(websocket_open_result(frame, dict(welcomed=False)), 1002)
        self.assertEqual(websocket_open_result(frame, dict(reauth_expired=True)), 1008)
        self.assertEqual(websocket_open_result(frame, {}), "opened")
        account = cases[-2]["mutated_input"]
        for params, expected in ((dict(after=5), "param_invalid"), (dict(after="!", extra=True), "param_invalid"),
                                 (dict(after="!"), "cursor_invalid"), (dict(wait_for=False), "param_invalid")):
            self.assertEqual(websocket_open_result(dict(account, parameters=params), {}), expected)

    def test_websocket_open_isolation(self):
        trace = read("fixtures/websocket-binding-fixture.json")["open_trace"]
        connections = {}
        server = validator("schemas/websocket-frame.schema.json#/$defs/server_frame")
        for step in trace["steps"]:
            channels = connections.setdefault(step["connection"], {})
            key = step["channel_key"]
            before = deepcopy(connections)
            if step["command"] == "close":
                self.assertEqual(channels[key]["state"], "opened")
                channels[key]["state"] = result = "closed"
            elif step["command"] == "complete":
                self.assertEqual(channels[key]["state"], "pending")
                channels[key].update(state="opened", cursor=7, ack=3, operation="account", filters=["inbox"])
                result = "opened"
            elif key in channels:
                result = "channel_key_reused"
            else:
                used = sum(ch["state"] in {"opened", "pending"} for ch in channels.values())
                result = "rate_limited" if used >= trace["max_channel_count"] else "pending"
                channels[key] = dict(state=result)
            self.assertEqual(result, step["result"])
            if result in {"channel_key_reused", "rate_limited"}:
                frame = dict(kind="error", channel_key=key, error=dict(error_code=result, message="Rejected"))
                server.validate(frame)
                if result == "channel_key_reused":
                    self.assertEqual(connections, before)
                    del frame["channel_key"]
                    self.assertFalse(server.is_valid(frame))
                else:
                    self.assertEqual({k: v for k, v in channels.items() if k != key}, before[step["connection"]])

    def test_websocket_error_mutations(self):
        for target in ("channel", "connection", "mapping"):
            docs, mapping = deepcopy(self.docs), deepcopy(MAPPING)
            if target == "mapping":
                mapping["websocket_open_errors"].append("conflict")
            else:
                body = docs["websocket-frame.schema.json"]["$defs"][target + "_error_body"]
                body["properties"]["error_code"]["enum"].append("conflict")
            with self.assertRaises(ValueError):
                check_websocket_errors(REGISTRY, mapping, docs)

    def test_session_replay_disjoint_responses(self):
        agent = read("fixtures/agent-vectors-fixture.json")["session_replay_conflicts"]
        states = read("fixtures/session-grant-issuance-fixture.json")["replay_problems"]
        devices = ["device_revoked", "device_generation_fenced"]
        indeterminate = "session_grant_replay_indeterminate"
        forbidden = devices + [indeterminate, "session_grant_replay_expired", "session_grant_replay_terminal",
                               "grant_already_consumed"]
        for verb in ("issue", "refresh", "revoke"):
            op = f"ak.gate.account.session_grant.command.{verb}.v1"
            responses = self.responses(op)
            self.assertEqual("410" in responses, verb != "revoke")
            conflicts = [problem("duplicate_conflict", FAIL),
                         problem("duplicate_conflict", FAIL, reason_code=indeterminate)]
            if verb != "revoke":
                conflicts.append(problem("failed_precondition", FAIL))
                conflicts.extend(problem("failed_precondition", FAIL, reason_code=r) for r in agent)
                conflicts.extend(problem("endpoint_revoked_or_fenced", "reauthenticate_or_recover", reason_code=r)
                                 for r in devices)
                conflicts.extend({**problem("duplicate_conflict", FAIL), **state, "session_grant_id": GRANT}
                                 for state in states)
            covered = {b.get("reason_code", b["type"].split("/")[-1]) for b in conflicts}
            mapped = {r for r in SPECIFIC[op] if REASONS.get(r, {}).get("response_status") in (409, 410)}
            self.assertEqual(covered, mapped | (SPECIFIC[op] & {"duplicate_conflict", "failed_precondition"}))
            for body in conflicts:
                status = body["status"]
                schema = responses[str(status)]["content"]["application/problem+json"]["schema"]

                method, path = OPS[op]["http"].split()
                pointer = (self.base + "#/paths/" + path.replace("~", "~0").replace("/", "~1")
                           + f"/{method.lower()}/responses/{status}/content/application~1problem+json/schema")

                def response_validator(suffix=""):
                    return Draft202012Validator({"$ref": pointer + suffix}, registry=self.registry)

                with self.subTest(verb=verb, body=body):
                    check = response_validator()
                    self.common.validate(body)
                    check.validate(body)
                    if status == 409 and verb != "revoke":
                        self.assertEqual(sum(response_validator(f"/oneOf/{i}").is_valid(body)
                                             for i in range(len(schema["oneOf"]))), 1)
                    invalid = [dict(body, type=PREFIX + slug) for slug in forbidden]
                    invalid += [dict(body, status=410 if status == 409 else 409),
                                dict(body, recovery_class="retry_exact_backoff"), dict(body, retry_after_ms=1),
                                dict(body, session_grant="secret"), dict(body, reason_code="grant_already_consumed")]
                    required = ["recovery_class"]
                    if "state" in body:
                        required += ["state", "session_grant_id", "reason_code"]
                        invalid += [dict(body, state="active"), dict(body, session_grant_id="secret")]
                    else:
                        invalid += [dict(body, state="revoked"), dict(body, session_grant_id=GRANT)]
                    invalid.extend({k: v for k, v in body.items() if k != key} for key in required)
                    for value in invalid:
                        self.assertFalse(check.is_valid(value), value)
                        if "session_grant" in value or "session_grant_id" in value or "state" in body:
                            self.assertFalse(self.common.is_valid(value), value)
            if verb == "refresh":
                self.assertIn("grant_already_consumed", responses["400"]["description"])
                self.assertNotIn("grant_already_consumed", responses["409"]["description"])

    def test_holder_failure_before_ledger_access(self):
        from tools.generators.lib.session_grant_reference import GrantError, IssuerLedger

        ledger = IssuerLedger()
        # No record or argument may be inspected when current holder/DPoP validation fails.
        for invoke in (lambda: ledger.issue({}, "", {}, "", holder_current=False),
                       lambda: ledger.refresh("", "", {}, {}, "", holder_current=False),
                       lambda: ledger.revoke({}, caller_current=False)):
            with self.assertRaisesRegex(GrantError, "^unauthenticated$"):
                invoke()
            self.assertEqual((ledger.draws, ledger.records, ledger.operations), (0, {}, {}))

    def test_expired_rotation_and_pending_consume_budgets(self):
        rotate = "ak.gate.account.session_grant.command.refresh.v1"
        recover = "reauthenticate_or_recover"
        expired = dict(problem("auth_expired", recover), status=401)
        self.common.validate(expired)
        self.assertEqual(select_recovery(self.compiled, rotate, "session_grant", 401, "auth_expired", None,
                                         {}, expired, 0), recover)
        self.assertIsNone(select_recovery(self.compiled, rotate, "session_grant", 401, "auth_expired", None,
                                          {}, expired, 1))
        consume = "ak.self.keys.keypackages.command.consume.v1"
        for suffix, recovery in (("pending", "retry_exact_backoff"), ("mismatch", FAIL)):
            reason = "keypackage_welcome_binding_" + suffix
            rows = [r for r in self.compiled if r["operation"] == consume and r["reason_code"] == reason]
            self.assertEqual({r["client_selected_auth_mode"] for r in rows},
                             {"session_grant", "http_signature", "session_http_signature"})
            for row in rows:
                self.assertEqual((row["http_status"], row["max_automatic_resubmissions"]), (409, 0))
                self.assertEqual(select_recovery(self.compiled, consume, row["client_selected_auth_mode"],
                                                 409, "failed_precondition", reason, {},
                                                 problem("failed_precondition", recovery, reason_code=reason), 0), recovery)

    def test_issuer_coordination_errors(self):
        name = "ak.self.agent.resource.get.v1"
        params = OPS[name]["http_binding"]["parameters"]
        self.assertEqual([(p["name"], p["required"]) for p in params if p["in"] == "query"],
                         [("authorization_event_id", False)])
        for status, reasons in {"400": ["query_invalid", "param_invalid"], "404": ["not_found"],
                                "503": ["revision_unavailable"]}.items():
            for reason in reasons:
                self.assertIn(reason, self.responses(name)[status]["description"])
        rows = [r for r in self.compiled if r["operation"] == name and r["reason_code"] == "signature_window_invalid"]
        self.assertEqual({r["auth_branch"] for r in rows}, {"http_signature", "session_http_signature"})
        for action, failure in (("issue", (401, "proof_invalid")), ("refresh", (403, "device_unauthorized"))):
            rel, = [r for r in self.catalog["coordination_relations"] if r["relation"].endswith(
                ".agent_session_" + action + "_projection.v1")]
            self.assertEqual(rel["entry_operation"], f"ak.gate.account.session_grant.command.{action}.v1")
            self.assertEqual(rel["sub_operations"], [name])
            self.assertEqual(rel["execution_coupling"], "synchronous_inline")
            self.assertEqual({t["downstream_http_status"]: (t["entry_http_status"],
                              t.get("entry_reason_code", t["entry_error_code"])) for t in rel["error_translations"]},
                             {404: failure, 429: (429, "rate_limited"), 503: (503, "temporarily_unavailable")})

    def test_shared_signature_modes(self):
        scenarios = read("registry/contract-registry.json")["http_signature_contract_registry"]["scenarios"]
        verify_signature_projection(MAPPING, self.catalog, scenarios, self.api)
        explicit = {op for s in scenarios for op in s.get("operations", [])}
        session = {op for op, row in OPS.items() if op.startswith("ak.self.") and
                   any("SessionGrantAuth" in b for b in row["http_binding"]["security"])}
        self.assertEqual((len(explicit), len(session), len(explicit | session), len(OPS.keys() - explicit - session)),
                         (91, 99, 164, 32))
        reason = "signature_window_invalid"
        payload = dict(problem("auth_expired", "refresh_auth_and_retry", reason_code=reason), status=401)
        for name, row in OPS.items():
            for mode, allowed in (("http_signature", explicit), ("session_http_signature", session),
                                  ("session_grant", set()), ("PresignParam", set())):
                result = select_recovery(self.compiled, name, mode, 401, "auth_expired", reason, {}, payload, 0)
                self.assertEqual(result, "refresh_auth_and_retry" if name in allowed and
                                 not row["http"].startswith("HEAD ") else None, (name, mode))
        for bad in (dict(status=403), dict(reason_code=None), dict(recovery_class=FAIL), dict(detail="")):
            self.assertIsNone(select_recovery(self.compiled, RECEIPT, "http_signature", 401, "auth_expired",
                                              reason, {}, dict(payload, **bad), 0))
        broken = deepcopy(MAPPING)
        broken["error_outcomes"].remove(next(x for x in broken["error_outcomes"] if x["reason_code"] == reason))
        with self.assertRaises(ValueError):
            verify_signature_projection(broken, self.catalog, scenarios, self.api)

    def test_signature_and_blob_dispatch(self):
        active = {r["code"] for r in REGISTRY["codes"] if r["status"] == "active"}
        self.assertFalse(unknown_problem_types(PREFIX + "{code}", active))
        for case in EDGE["authentication_and_upload_failures"]:
            reason, code = case["reason_code"], case["error_code"]
            expected = dict(problem(code, case["recovery_class"], reason_code=reason), status=case["status"])
            self.common.validate(expected)
            self.assertEqual(unknown_problem_types(f"`{PREFIX}{reason}`", active), {reason})
            for k, wrong in (("type", PREFIX + reason), ("status", 403), ("recovery_class", "retry_exact_backoff"),
                             ("type", PREFIX + ("unauthenticated" if code != "unauthenticated" else "auth_expired"))):
                self.assertFalse(self.common.is_valid({**expected, k: wrong}))
            names = {op for op in OPS if reason in SPECIFIC[op]}
            if case["status"] == 401:
                self.assertFalse(names)
                names = {op for op in OPS if op.startswith(("ak.peer.mimi.", "ak.open.mimi.identifier."))
                         or op in {"ak.edge.applet.transaction.command.submit.v1",
                                   "ak.peer.agent.action_request.command.settle.v1"}}
            self.assertEqual(len(names), 10 if case["status"] == 401 else 2)
            for name in names:
                response = self.responses(name)[str(case["status"])]
                self.assertIn(f"{code} ({reason})", response["description"])
                if case["status"] == 401:
                    self.assertTrue(any("HttpMessageSignature" in mode
                                        for mode in OPS[name]["http_binding"]["security"]))
                for attempt in (0, 1):
                    if case["resubmissions"]:
                        missing = {k: v for k, v in expected.items() if k != "reason_code"}
                        self.assertIsNone(select_recovery(self.compiled, name, "http_signature", case["status"],
                                                          code, reason, {}, missing, attempt))
                    result = select_recovery(self.compiled, name, "http_signature", case["status"], code,
                                             reason, {}, expected, attempt)
                    self.assertEqual(result, case["recovery_class"] if attempt < case["resubmissions"] else None)

    def test_rejection_effects(self):
        original = dict(idempotency_key="original", object_id="event", stable_delivery_authentication_binding="fixed",
                        delivery_authentication_record_digest="fixed", body=b"{}", producer_proof=b"original")
        for case in EDGE["authentication_and_upload_failures"]:
            reason = case["reason_code"]
            outcome = dict(reason_code=reason, attempts=case["resubmissions"], refresh_session=False,
                           disclosed_match=False, charged=False, metadata=False, nonce="fresh", **original)

            def conforms(observed):
                return (observed.get("reason_code") == reason
                        and not any(observed[k] for k in ("refresh_session", "disclosed_match", "charged", "metadata"))
                        and observed["attempts"] <= case["resubmissions"]
                        and (not observed["attempts"] or observed["nonce"] != "original")
                        and all(observed.get(k) == v for k, v in original.items()))

            self.assertTrue(conforms(outcome))
            self.assertFalse(conforms({k: v for k, v in outcome.items() if k != "reason_code"}))
            for changed in [dict(attempts=2), dict(refresh_session=True), dict(disclosed_match=True),
                            dict(charged=True), dict(metadata=True), *({k: "changed"} for k in original)]:
                self.assertFalse(conforms({**outcome, **changed}))
            if case["resubmissions"]:
                self.assertFalse(conforms(dict(outcome, nonce="original")))
