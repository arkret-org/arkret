"""Execute rejection paths against the current wire schemas and generated bindings."""

from copy import deepcopy
import json
import unittest

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry
from referencing.jsonschema import DRAFT202012

from tools.artifact_lint.core import ARTIFACTS
from tools.artifact_lint.foundation import compile_outcomes, select_recovery
from tools.artifact_lint.prose import unknown_problem_types
from tools.artifact_lint.safety import check_problem_carriers, check_websocket_errors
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

    def submit(self, source, key, body, condition):
        if condition not in {"valid", "foreign", "proof"}:
            return condition
        slot = source, RECEIPT, key
        if slot in self.slots:
            original, response = self.slots[slot]
            return response if body == original else "duplicate_conflict"
        index = {"one": 1, "two": 1, "unknown": 2, "third": 3, "corrected": 3}[body]
        result = dict(receipt_id=f"ak:receipt:019540be-1000-7000-8000-{index:012d}")
        if condition == "foreign":
            result.update(status="rejected", reason_code="erasure_receipt_authority_invalid")
        else:
            self.lookups += 1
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
        self.assertEqual(store.ledger, {1: "one", 3: "corrected"})

    def test_reject_undeclared_carrier_members(self):
        for extra in ("unauthorized", "duplicate_conflict", "rate_limited"):
            docs = deepcopy(self.docs)
            body = docs["erasure-receipt-operations.schema.json"]["$defs"]["erasure_receipt_submit_response_body"]
            body["oneOf"][1]["properties"]["reason_code"]["enum"].append(extra)
            with self.assertRaisesRegex(ValueError, "response carrier"):
                check_problem_carriers(REGISTRY, MAPPING, self.catalog, docs, self.api)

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
