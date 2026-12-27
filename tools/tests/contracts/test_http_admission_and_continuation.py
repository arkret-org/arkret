"""Cross-check admission, rejection and read-only continuation on the current contract."""

import copy
import json
import unittest
from unittest.mock import patch

from tools.artifact_lint.core import ARTIFACTS, schema_validator
from tools.artifact_lint.foundation import compile_outcomes, select_recovery
from tools.artifact_lint.prose_lint import lint_binding_literals, lint_file
from tools.artifact_lint.safety import (
    APPROVAL_FIELDS, CURSOR_REASONS, RECOVERY_CREATE, check_problem_carriers,
    cursor_consumers, description_reference_errors,
)
from tools.artifact_lint.schemas import contact_write_errors
from tools.pipeline.operation_http_contract import error_responses, problem_codes, schema_documents


def read(path):
    return json.loads((ARTIFACTS / path).read_text(encoding="utf-8"))


def validator(ref):
    path, _, fragment = ref.partition("#")
    return schema_validator(ARTIFACTS / path, "#" + fragment)


def problem(code, recovery="resync_state_and_rebase", **fields):
    return dict(type="https://arkret.org/problems/" + code, title=code, detail="Rejected",
                status=409, recovery_class=recovery, **fields)


MAPPING = read("registry/operations-error-mapping.json")
REGISTRY = read("registry/error-code-registry.json")
OPS = {op["operation"]: op for op in read("registry/operation-registry.json")["operations"]}
SPECIFIC = {op["operation"]: set(op["operation_specific"]) for op in MAPPING["operations"]}
EDGE = read("fixtures/protocol-edge-cases-fixture.json")
CONTACT = {op for op in OPS if op.startswith("ak.self.contact.") and ".command." in op}
SUBMIT = {f"ak.{surface}.events.command.submit.v1" for surface in ("self", "peer")}


class AdmissionContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = compile_outcomes(MAPPING, REGISTRY)

    def test_first_admission_and_material_errors(self):
        invites = {"ak.peer.invites.command.submit.v1"}
        bindings = {
            "policy_revision_rollback": SUBMIT,
            "epoch_mismatch": SUBMIT,
            "state_mismatch": {"ak.peer.mls.group_state_material.read.resolve.v1"},
            "applet_install_plan_mismatch": {"ak.self.applet.command.install.v1"},
            "contact_scope_stale": invites | {"ak.self.contact.scope.command.update.v1"},
            "contact_lineage_conflict": invites | CONTACT,
            "outgoing_higher_priority_request_active": {"ak.peer.contact.command.submit.v1"},
            "commit_revision_mismatch": SUBMIT | {"ak.self.applet.command.install.v1"},
            "epoch_update_required": SUBMIT | {
                f"ak.{side}.mls.group_state_material.read.resolve.v1" for side in ("self", "peer")
            },
        }
        for reason, operations in bindings.items():
            with self.subTest(reason=reason):
                self.assertEqual({op for op, codes in SPECIFIC.items() if reason in codes}, operations)
                rows = [row for row in self.rows if row["reason_code"] == reason]
                self.assertEqual({row["operation"] for row in rows}, operations)
                recovery = "resync_state_and_rebase"
                if reason in ("state_mismatch", "contact_lineage_conflict"):
                    recovery = "isolate_scope_degrade"
                elif reason == "epoch_update_required":
                    recovery = "await_external_gate"
                for row in rows:
                    self.assertEqual((row["http_status"], row["error_code"], row["recovery_class"],
                                      row["max_automatic_resubmissions"], row["response_required"]),
                                     (409, "failed_precondition", recovery, 0, []))

    def test_pre_dispatch_error_projection(self):
        codes = {r["code"]: r["type_uri"] for r in REGISTRY["codes"]}
        self.assertEqual(len(codes), 20)
        rows = MAPPING["pre_dispatch_route_errors"] + MAPPING["pre_dispatch_body_errors"]
        results = {r["reason_code"]: r for r in rows}
        for case in EDGE["pre_dispatch_problems"]:
            row = results[case["reason_code"]]
            self.assertEqual(row["side_effects"], "none")
            self.assertEqual(case["business_writes"], 0)
            self.assertEqual((row["code"], row["http_status"]), (case["error_code"], case["http_status"]))
            body = problem(row["code"], case["recovery_class"], reason_code=row["reason_code"])
            body["status"] = row["http_status"]
            self.assertEqual(body["type"], codes[row["code"]])
            validator("schemas/http-problem-details.schema.json").validate(body)

    def test_private_conflict_shapes(self):
        cas = problem("cas_conflict", current_revision="1")
        duplicate = problem("duplicate_conflict", "fail_terminal_no_retry")
        failure = problem("failed_precondition", "fail_terminal_no_retry")
        for op in (key for key in OPS if "cas_conflict" in SPECIFIC[key] and ".settle." not in key):
            with self.subTest(op=op):
                binding = OPS[op]["http_binding"]["responses"]["409"]
                ref = binding["content"]["application/problem+json"]["schema"]["openapi_reference"]
                check = validator(ref.removeprefix("../"))
                check.validate(duplicate)
                self.assertFalse(check.is_valid(dict(duplicate, current_revision="1")))
                self.assertFalse(check.is_valid(problem("cas_conflict")))
                if ".device_registration." in op:
                    check.validate(cas)
                    self.assertFalse(check.is_valid(dict(cas, device_id="other")))
                    self.assertFalse(check.is_valid(dict(cas, recovery_class="fail_terminal_no_retry")))
                    continue
                key = "ak.account.holder_quarantine"
                entry = dict(account_data_key=key, revision="1", content={}, updated_at="2026-01-01T00:00:00.000Z")
                check.validate(dict(cas, account_data_key=key, current_entry=entry))
                self.assertEqual(check.is_valid(dict(cas, account_data_key=key)), ".dismiss." not in op)
                if ".dismiss." in op:
                    continue
                selection = read("schemas/principal-operations.schema.json")["$defs"]["participation_bits"]
                check.validate(dict(cas, current_revision="0"))
                check.validate(dict(cas, current_selection=dict.fromkeys(selection["required"], False)))
                self.assertFalse(check.is_valid(cas))
                workflow = dict(request_id="ak:request:01964137-0000-7000-8000-00000000000a",
                                workflow_revision="2", current_workflow_state="approved")
                check.validate(failure)
                check.validate(dict(failure, **workflow))
                for mutated in (dict(failure, **workflow, current_revision="2"),
                                dict(failure, **workflow, recovery_class="resync_state_and_rebase"),
                                dict(problem("cas_conflict"), **workflow),
                                dict(failure, **dict(workflow, current_workflow_state="pending"))):
                    self.assertFalse(check.is_valid(mutated))

    def test_settlement_and_action_reject_are_disjoint(self):
        for surface, mode in (("self", "session_grant"), ("peer", "http_signature")):
            op = f"ak.{surface}.agent.action_request.command.settle.v1"
            rows = {r["reason_code"]: r for r in self.rows if r["operation"] == op}
            self.assertEqual(rows[None]["client_selected_auth_mode"], mode)
            self.assertEqual(rows[None]["error_code"], "cas_conflict")
            self.assertEqual(rows[None]["response_required"], [])
            self.assertEqual(rows[None]["max_automatic_resubmissions"], 0)
            request = dict.fromkeys(rows[None]["request_inputs"], "value")
            for extra in ({}, {"current_revision": "1"}, {"request_id": "id"}, {"current_entry": {}}):
                recovery = select_recovery(self.rows, op, mode, 409, "cas_conflict", None,
                                           request, problem("cas_conflict", **extra), 0)
                self.assertEqual(recovery, None if extra else "resync_state_and_rebase")
            early = rows["agent_request_not_expired"]
            self.assertEqual((early["response_required"], early["max_automatic_resubmissions"]),
                             (["retry_after_ms"], 1))
        op = "ak.self.actor_private_events.command.submit.v1"
        for row in self.rows:
            if row["operation"] != op:
                continue
            kind = row["visible_discriminator_fields"].get("request.kind")
            if kind not in ("ak.agent.action_reject", "ak.agent.participation.set"):
                continue
            request = dict(kind=kind, payload={})
            response = dict.fromkeys(row["response_required"], "1")
            if "current_workflow_state" in response:
                response["current_workflow_state"] = "approved"
            if kind == "ak.agent.participation.set" and "current_selection" not in response:
                response["current_revision"] = "0"
            self.assertEqual(select_recovery(self.rows, op, "session_grant", 409, row["error_code"],
                                             None, request, response, 0), row["recovery_class"])
            if kind == "ak.agent.action_reject":
                self.assertEqual(row["max_automatic_resubmissions"], 0)
                self.assertIn(set(response), [set(), {"workflow_revision", "current_workflow_state", "request_id"}])

    def test_contact_branch_and_field_drift(self):
        defs = read("schemas/contact-operations.schema.json")["$defs"]
        self.assertEqual(contact_write_errors(defs, OPS), [])
        for op in CONTACT:
            self.assertTrue({"duplicate_conflict", "revision_unavailable", "contact_lineage_conflict",
                             "failed_precondition"} <= SPECIFIC[op])
            response = OPS[op]["response_schema_ref"]
            check = validator(response)
            for reason in ("contact_round_conflict", "contact_terminal"):
                check.validate(dict(status="failed", reason_code=reason))
            for reason in SPECIFIC[op]:
                self.assertFalse(check.is_valid(dict(status="failed", reason_code=reason)))
            changed = copy.deepcopy(defs)
            request = OPS[op]["request_schema_ref"].split("/")[-1]
            fields = changed[request]["properties"]
            fields["foreign"] = {"type": "string"}
            self.assertTrue(contact_write_errors(changed, OPS))
            del fields["foreign"]
            branches = changed[response.split("/")[-1]]["oneOf"]
            branches[0]["properties"]["foreign"] = {}
            self.assertTrue(contact_write_errors(changed, OPS))
            del branches[0]["properties"]["foreign"]
            branches.append({"properties": {"status": {"const": "prepared"}}})
            self.assertTrue(contact_write_errors(changed, OPS))
        docs = schema_documents(ARTIFACTS / "schemas")
        for token in ("field:push_registration_handle", "code:invalid_unknown", "event:ak.unknown",
                      "schema:unreachable", "unregistered_field"):
            sample = dict(operation="ak.self.contact.command.reject.v1",
                          description=f"Submit `signed_event` with Idempotency-Key and `{token}`.")
            self.assertTrue(description_reference_errors({"operations": [sample]}, OPS, docs, set(), set()))

    def test_prose_checks_use_registered_operations_and_templates(self):
        for literal in ("ak.self.not_defined.read.list.v1", "ak.operation_bundle.station.not_defined.v1",
                        "/_arkret/self/not-registered <!-- lint-ignore: CW001 -->"):
            self.assertTrue(lint_binding_literals(ARTIFACTS, 1, literal))
        negative = "`invalid-input:/_arkret/self/not-registered`"
        self.assertFalse(lint_binding_literals(ARTIFACTS, 1, negative))
        self.assertTrue(lint_binding_literals(ARTIFACTS, 1, negative + " /_arkret/self/unknown"))
        self.assertTrue(lint_binding_literals(ARTIFACTS, 1, "`invalid-input:ak.self.events.command.submit.v1`"))
        for literal in ("https://station.example/_arkret/open/services/ak%3Adid_core%3Aweb%3Aexample/resolution",
                        "ak.self.events.command.submit.v1", "wss://station.example/_arkret/ws"):
            self.assertFalse(lint_binding_literals(ARTIFACTS, 1, literal))

    def test_prose_entry_point_rejects_unregistered_bindings(self):
        page = ARTIFACTS.parent / "zh/sync/service-api-schema.mdx"
        mutated = page.read_text(encoding="utf-8") + (
            "\n/_arkret/self/not-registered <!-- lint-ignore: CW001 -->\n"
            "```json\n\"ak.operation_bundle.station.not_defined.v1\"\n```\n"
        )
        with patch.object(type(page), "read_text", return_value=mutated):
            codes = {finding.code for finding in lint_file(page)}
        self.assertTrue({"CW001", "CW002"} <= codes, codes)

    def test_reads_never_acquire_mutating_errors(self):
        projection = dict(MAPPING["http_projection"], mutating_bindings=["cas_conflict"])
        codes = problem_codes(REGISTRY, MAPPING)
        for op, row in OPS.items():
            if ".read." not in op:
                continue
            binding = {"responses": {}}
            error_responses(row, binding, [], projection, {"operation_specific": []}, codes)
            self.assertNotIn("409", binding["responses"], op)

    def test_dnd_plaintext_rejection_preserves_verified_value(self):
        valid = {"dnd": dict(enabled=True, schedule=dict(timezone="Etc/UTC", all_day=True, periods=[]),
                             exceptions=[])}
        check = validator("schemas/dnd-schedule.schema.json")
        check.validate(valid)
        expected = next(x["expected"] for x in EDGE["cases"] if x["name"] == "dnd_schedule_boundary_validation")
        self.assertEqual(expected["consumer"], "decrypting_client")
        self.assertTrue(expected["repair_notice"])
        for candidate in (valid["dnd"], {}, dict(valid, extra=1), {"dnd": {"enabled": False}}):
            for retained in (None, valid):
                effective = candidate if check.is_valid(candidate) else retained
                self.assertIs(effective, retained)


class ContactLedger:
    """A direction lock serializes each transition on the durable intent and effects."""

    def __init__(self, saved=None):
        self.saved = saved or {"ledger": {}, "charges": 0, "deliveries": 0}

    def submit(self, operation, *, body="signed", evidence=None, visible=True, available=True,
               pending=False, consumed=False, revive=False, stale=False, wrong_round=False, closed=False):
        if not visible:
            return [404, "not_found"]
        key = ("holder", operation, "key")
        frozen = (body, evidence)
        previous = self.saved["ledger"].get(key)
        if previous:
            if frozen != previous[0]:
                return [409, "duplicate_conflict"]
            if previous[1]:
                return previous[1]
        if not available:
            return [503, "temporarily_unavailable", "revision_unavailable"]
        if pending:
            self.saved["ledger"][key] = (frozen, None)
            return [503, "temporarily_unavailable"]
        if consumed or revive:
            return [409, "failed_precondition", "contact_lineage_conflict"]
        if stale:
            return [409, "failed_precondition", "contact_scope_stale"]
        if wrong_round or closed:
            result = [200, "failed", "contact_round_conflict" if wrong_round else "contact_terminal"]
        else:
            result = [200, "accepted"]
            self.saved["charges"] += 1
            self.saved["deliveries"] += 1
        self.saved["ledger"][key] = (frozen, result)
        return result


class DurableEffects(unittest.TestCase):
    def test_contact_intent_recovery(self):
        inputs = {"submit": {}, "accept": {}, "retry": {}, "pending": {"pending": True}, "change_bytes": {"body": "other"},
                  "reuse": {"consumed": True}, "revive": {"revive": True}, "different_round": {"wrong_round": True},
                  "terminated": {"closed": True}, "stale_proof": {"stale": True}, "unavailable": {"available": False}}
        for case in EDGE["contact_submission"]:
            ledger = ContactLedger()
            visible = True
            op = "ak.self.contact.command.respond.v1"
            if "stale_proof" in case["steps"] or "revive" in case["steps"]:
                op = "ak.self.contact.scope.command.update.v1"
            for step in case["steps"]:
                if step == "restart":
                    ledger = ContactLedger(copy.deepcopy(ledger.saved))
                elif step == "revoke":
                    visible = False
                else:
                    result = ledger.submit(op, visible=visible, **inputs[step])
                    if step == "pending":
                        self.assertEqual(result, [503, "temporarily_unavailable"])
            self.assertEqual((result, ledger.saved["charges"], ledger.saved["deliveries"]),
                             (case["expected"], case["charges"], case["deliveries"]), case["case_id"])
            if result[0] != 200:
                self.assertIn(result[-1], SPECIFIC[op])
        ledger = ContactLedger()
        for op in CONTACT:
            self.assertEqual(ledger.submit(op), [200, "accepted"])
            self.assertEqual(ledger.submit(op, consumed=True), [200, "accepted"])
            self.assertEqual(ledger.submit(op, visible=False), [404, "not_found"])
        self.assertEqual(ledger.submit("ak.self.contact.command.request.v1", evidence="changed"),
                         [409, "duplicate_conflict"])
        self.assertEqual(ledger.saved["charges"], len(CONTACT))

    def test_mls_material_and_exclusion_priority(self):
        for case in EDGE["mls_material_read"]:
            expected = case["expected"]
            if not case["actor_bound"]:
                self.assertEqual((expected["reason_code"], expected["recovery_class"]),
                                 ("state_mismatch", "isolate_scope_degrade"))
            elif case["authorized"]:
                self.assertEqual((expected["http_status"], expected["reason_code"]), (503, "revision_unavailable"))
            else:
                self.assertEqual(expected, {"http_status": 404, "error_code": "not_found"})
        envelope = next(v for v in read("fixtures/encoding-fixture.json")["vectors"]
                        if any(c.get("expected", {}).get("local_only") for c in v.get("cases", [])
                               if isinstance(c, dict) and isinstance(c.get("expected"), dict)))
        results = [c["expected"] for c in envelope["cases"] if isinstance(c.get("expected"), dict)]
        local = next(x for x in results if x.get("local_only"))
        self.assertFalse({"http_status", "error_code", "reason_code"}.intersection(local))
        mismatch = next(x for x in results if x.get("reason_code") == "epoch_mismatch")
        self.assertEqual((mismatch["http_status"], mismatch["error_code"]), (409, "failed_precondition"))
        self.assertFalse(mismatch["partial_write"] or mismatch["retry_under_different_secrets"])
        for scenario in EDGE["encrypted_submission"]:
            facts = scenario["input"]
            if not facts.get("disclosable", True):
                decision = "not_found"
            elif facts.get("accepted"):
                decision = "original"
            elif facts.get("replication"):
                decision = "historical" if facts["continuous"] else "reject_chain"
            elif not facts.get("authorized", True):
                decision = "device_revoked"
            elif facts["covered_revision"] < facts["current_revision"]:
                decision = "epoch_update_required"
            elif facts["signed_epoch"] != facts["current_epoch"]:
                decision = "epoch_mismatch"
            else:
                decision = "admit"
            self.assertEqual(decision, scenario["expected"], scenario["case_id"])
            if decision not in {"original", "historical", "reject_chain", "admit"}:
                for op in SUBMIT:
                    self.assertIn(decision, SPECIFIC[op])

    def test_continuation_scope_and_retention(self):
        self.assertEqual(len(set(EDGE["post_continuations"])), 8)
        self.assertTrue(set(EDGE["post_continuations"]) <= OPS.keys())
        for op, row in OPS.items():
            if ".read." not in op and ".resource.get." not in op:
                continue
            get_cursor = any(p["name"] == "cursor" for p in row["http_binding"].get("parameters", []))
            if not get_cursor and op not in EDGE["post_continuations"]:
                continue
            if op in EDGE["post_continuations"]:
                self.assertTrue(row["http"].startswith("POST "))
                self.assertNotIn("idempotency_mechanism", row)
            for auth in row["http_binding"]["security"]:
                with self.subTest(op=op, auth=auth):
                    self.check_continuation(op, auth)
        self.check_scan()

    def check_continuation(self, op, auth):
        session = "SessionGrantAuth" in auth
        audience = ("issuer", "service", op, tuple(auth), "actor", "device", "scope", 50)
        handle = dict(binding=audience, chain="chain" if session else None, cut=17, expires=30)
        durable = dict(handle=handle, commits=[16, 17], private_epoch=3, pending_ack=[15])
        before = copy.deepcopy(durable)
        restarted = copy.deepcopy(durable)

        def read_page(now=20, scope=audience, chain="chain", authorized=True, current_grant=True):
            record = restarted["handle"]
            if not current_grant:
                return "unauthenticated"
            if now >= record["expires"]:
                return "cursor_expired"
            if record["binding"] != scope or (session and record["chain"] != chain):
                return "cursor_integrity_invalid"
            if not authorized:
                return "denied"
            return {"cut": record["cut"], "has_more": False}

        self.assertEqual(read_page(), {"cut": 17, "has_more": False})
        self.assertEqual(read_page(scope=("foreign", *audience[1:])), "cursor_integrity_invalid")
        self.assertEqual(read_page(now=30, scope=()), "cursor_expired")
        self.assertEqual(read_page(authorized=False), "denied")
        if session:
            self.assertEqual(read_page(chain="new"), "cursor_integrity_invalid")
            self.assertEqual(read_page(current_grant=False), "unauthenticated")
        self.assertEqual(restarted, before)
        self.assertEqual(read_page(scope=(*audience[:-2], "foreign-scope", 50)), "cursor_integrity_invalid")
        restarted.pop("handle")
        self.assertEqual(restarted, {k: v for k, v in before.items() if k != "handle"})

    def check_scan(self):
        for surface in ("self", "peer"):
            ref = OPS[f"ak.{surface}.committed_event.read.scan.v1"]["request_schema_ref"]
            scan = validator(ref)
            request = dict(stream_ref={"kind": "realm", "realm_id": "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"},
                           after_position=0, limit=1)
            scan.validate(request)
            self.assertFalse(scan.is_valid(dict(request, cursor="ak:cursor:token")))
            self.assertFalse(scan.is_valid(dict(request, after_position="ak:cursor:token")))


class ProblemDispatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import yaml
        cls.docs = schema_documents(ARTIFACTS / "schemas")
        cls.api = yaml.safe_load((ARTIFACTS / "openapi/arkret-service-api.openapi.yaml").read_text())
        cls.catalog = read("registry/operation-registry.json")
        cls.codes = problem_codes(REGISTRY, MAPPING)
        cls.schema = validator("schemas/http-problem-details.schema.json")
        cls.compiled = compile_outcomes(MAPPING, REGISTRY)

    def responses(self, op):
        method, path = OPS[op]["http"].split()
        return self.api["paths"][path][method.lower()]["responses"]

    def check_gate(self, mapping=MAPPING, registry=REGISTRY, docs=None):
        check_problem_carriers(registry, mapping, self.catalog, docs or self.docs, self.api)

    def test_carrier_mutations(self):
        self.check_gate()
        for field, value in (("problem_code", None), ("response_status", 200),
                             ("default_recovery_class", "retry_exact_backoff")):
            registry = copy.deepcopy(REGISTRY)
            row = next(r for r in registry["reason_codes"] if r["code"] == "state_entry_limit_exceeded")
            if value is None:
                del row[field]
            else:
                row[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check_gate(registry=registry)
        for reason in ("presign_expired", "queue_full", "calendar_event_cancelled",
                       "principal_deactivated", "cursor_invalid", "not_registered"):
            mapping = copy.deepcopy(MAPPING)
            row = next(r for r in mapping["operations"] if r["operation"] == "ak.peer.keys.keypackages.command.claim.v1")
            row["operation_specific"].append(reason)
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                self.check_gate(mapping)
        for mutation in ("wrong_pointer", "missing_carrier", "missing_extension", "unknown_projection"):
            mapping = copy.deepcopy(MAPPING)
            carriers = [r["response_carrier_reasons"] for r in mapping["operations"] if "response_carrier_reasons" in r]
            if mutation == "wrong_pointer":
                carriers[0][0]["schema_pointer"] = carriers[1][0]["schema_pointer"]
            elif mutation == "missing_carrier":
                carriers[0].pop()
            elif mutation == "missing_extension":
                next(r for r in mapping["error_outcomes"] if r["reason_code"] == "approval_required")["response_required"].pop()
            else:
                mapping["http_projection"]["protocol_negotiation_bindings"].append("not_registered")
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check_gate(mapping)
        docs = dict(self.docs)
        file = "http-problem-details.schema.json"
        docs[file] = copy.deepcopy(docs[file])
        branch = next(b for b in docs[file]["allOf"] if b["if"]["properties"]["reason_code"]["const"] == "approval_required")
        branch["if"] = {"properties": {"status": {"const": 403}}}
        with self.assertRaises(ValueError):
            self.check_gate(docs=docs)

    def test_non_disclosing_producers(self):
        reasons = {r["code"]: r for r in REGISTRY["reason_codes"]}
        for case in EDGE["non_http_decisions"]:
            row = reasons[case["reason"]]
            self.assertEqual(row["applies_to"], [case["producer"]])
            self.assertNotIn("problem_code", row)
            self.assertFalse(any(case["reason"] in codes for codes in SPECIFIC.values()))
        for case in EDGE["presign_disclosure"]:
            reason = case["audit_reason"]
            self.assertEqual(reasons[reason]["applies_to"], ["audit_log"])
            for method in ("get", "head"):
                op = f"ak.self.blob.resource.{method}.v1"
                self.assertIn("not_found", SPECIFIC[op])
                self.assertIn(str(case["expected_status"]), self.responses(op))
                self.assertNotIn(reason, str(self.responses(op)))
        for op in ("ak.peer.keys.keypackages.command.claim.v1", "ak.self.keys.keypackages.command.claim.v1"):
            self.assertIn("claim_failed", SPECIFIC[op])
            self.assertFalse({"principal_deactivated", "last_resort_realm_affinity_violation",
                              "last_resort_rotation_required", "keypackage_claim_rate_limited"} & SPECIFIC[op])

    def test_projection_is_total(self):
        for row in MAPPING["operations"]:
            op = row["operation"]
            responses = self.responses(op)
            for reason in row["operation_specific"]:
                code = self.codes[reason]
                if "problem_code" not in code:
                    continue
                status = str(code["response_status"])
                parent = code["problem_code"]
                if op == "ak.gate.account.recovery_completion_grant.command.issue.v1" and reason == "proof_invalid":
                    parent = "unauthenticated"
                    self.assertNotIn("signature_invalid (proof_invalid)", responses[status]["description"])
                with self.subTest(op=op, reason=reason):
                    self.assertIn(f"{parent} ({reason})", responses[status]["description"])
            for item in row.get("response_carrier_reasons", []):
                for status, response in responses.items():
                    if status.startswith(("4", "5")):
                        self.assertNotIn(f"({item['reason_code']})", response.get("description", ""))

    def test_cursor_surfaces(self):
        consumers = cursor_consumers(self.catalog, self.docs, self.api)
        self.assertEqual(len(consumers), 29)
        for op in consumers:
            responses = self.responses(op)
            self.assertIn("cursor_invalid", responses["400"]["description"])
            self.assertIn("cursor_integrity_invalid", responses["400"]["description"])
            self.assertIn("cursor_expired", responses["409"]["description"])
            if OPS[op]["http"].startswith("HEAD "):
                self.assertFalse(any("content" in r for r in responses.values()))
        for op in ("ak.self.realm_state_snapshot.head.read.resolve.v1", "ak.self.identity.resolution_audit.read.list.v1"):
            self.assertNotIn("409", self.responses(op))
        for case in EDGE["cursor_dispatch"]:
            with self.subTest(case=case["case_id"]):
                data = case["input"]
                retained = {"bound": ("local", "chain", 17)}
                durable = dict(handles=retained, commits=[16, 17], private_epoch=3, pending_ack=[15])
                before = copy.deepcopy(durable)
                if not data.get("visible", True):
                    result = "not_found"
                elif not data.get("valid", True) or data.get("ttl", 1) > (3600000 if data.get("barrier") else 604800000):
                    result = "cursor_invalid"
                elif data.get("now", 99) >= 100:
                    result = "cursor_expired"
                elif retained.get(data.get("handle", "bound")) != (data.get("issuer", "local"), data.get("chain", "chain"), 17):
                    result = "cursor_integrity_invalid"
                elif not data.get("authorized", True):
                    result = "capability_denied"
                else:
                    result = "resume"
                self.assertEqual(result, case["expected"])
                self.assertEqual(durable, before)
                if result in CURSOR_REASONS:
                    code = self.codes[result]
                    body = problem(code["problem_code"], code["default_recovery_class"], reason_code=result)
                    body["status"] = code["response_status"]
                    self.schema.validate(body)

    def test_approval_extensions_and_capacity(self):
        for reason in ("snapshot_capacity_exceeded", "state_entry_limit_exceeded"):
            bindings = {op for op, codes in SPECIFIC.items() if reason in codes}
            self.assertEqual(len(bindings), 15)
            for op in bindings:
                self.assertIn(reason, self.responses(op)["409"]["description"])
            self.schema.validate(problem("failed_precondition", "fail_terminal_no_retry", reason_code=reason))
        self.schema.validate(problem("duplicate_conflict", "fail_terminal_no_retry"))
        for op in SUBMIT:
            desc = self.responses(op)["403"]["description"]
            for token in ("capability_denied", "quota_exceeded", "account_state_blocked",
                          "endpoint_revoked_or_fenced", "claim_required (approval_required)"):
                self.assertIn(token, desc)
        for case in EDGE["admission_problems"]:
            with self.subTest(case=case["case_id"]):
                data = case["input"]
                deficit = next(((n, count) for n, count in data.get("votes", []) if count < n), None)
                committed, consumed = [], set()
                if not data.get("visible", True):
                    result = "not_found"
                elif not data.get("eligible", True):
                    result = "capability_denied"
                elif data.get("row_size", 0) > 1048576:
                    result = "state_entry_limit_exceeded"
                elif data.get("snapshot_units", 0) > 1984:
                    result = "snapshot_capacity_exceeded"
                elif deficit:
                    result = "approval_required"
                else:
                    committed.append(case["case_id"])
                    consumed.update(range(sum(count for _, count in data.get("votes", []))))
                    result = "accept"
                self.assertEqual(result, case["expected"])
                self.assertEqual((len(committed), len(consumed)), (1, 1) if case["expected"] == "accept" else (0, 0))
                if result == "approval_required":
                    minimum, count = deficit
                    body = problem("claim_required", "await_external_gate", reason_code=result, action="ak.space.update",
                                   effective_min_approver_count=minimum, counted_approver_count=count)
                    body["status"] = 403
                    self.schema.validate(body)
                    for field in APPROVAL_FIELDS:
                        self.assertFalse(self.schema.is_valid({k: v for k, v in body.items() if k != field}))
                    for field in ("policy_id", "policy_action_name", "grant_id", "approval_principal_ids"):
                        self.assertFalse(self.schema.is_valid({**body, field: "private"}))
                    for op in SUBMIT:
                        mode = "session_grant" if op.startswith("ak.self.") else "http_signature"
                        self.assertEqual(select_recovery(self.compiled, op, mode, 403, "claim_required",
                                                         result, {}, body, 0), "await_external_gate")
        for n in range(1, 9):
            for count in range(9):
                candidate = dict(body, effective_min_approver_count=n, counted_approver_count=count)
                self.assertEqual(self.schema.is_valid(candidate), count < n)
        for change in (dict(status=409), dict(type="https://arkret.org/problems/capability_denied"),
                       dict(recovery_class="fail_terminal_no_retry")):
            self.assertFalse(self.schema.is_valid({**body, **change}))

    def test_recovery_creation(self):
        responses = self.responses(RECOVERY_CREATE)
        self.assertEqual({s for s in responses if s.startswith("2")}, {"200"})
        self.assertIn("duplicate_conflict", responses["409"]["description"])
        for case in EDGE["recovery_creation"]:
            with self.subTest(case=case["case_id"]):
                data = case["input"]
                ledger = CreationLedger()
                if "current" in data:
                    ledger.create(inline=data.get("inline", False))
                    ledger.current = data["current"]
                if data.get("used"):
                    ledger.nonces.add("original")
                before = copy.deepcopy(vars(ledger))
                result = ledger.create(**{k: v for k, v in data.items() if k not in ("current", "used")})
                self.assertEqual(result, case["expected"])
                if result in {"pending", "verified"}:
                    self.assertEqual(ledger.frozen, (1, result, "challenge-1"))
                    self.assertEqual(ledger.reservations, int(data.get("inline", False)))
                else:
                    code = self.codes[result]
                    self.assertIn(str(code["http_status"]), responses)
                if "current" in data or result not in {"pending", "verified"}:
                    self.assertEqual(before, vars(ledger))
                if result == "recovery_policy_mismatch":
                    self.assertEqual(ledger.create(same_request=False, nonce="fresh"), "pending")

    def test_backup_list_query_filter_and_cursor_binding(self):
        from copy import deepcopy
        from tools.artifact_lint.safety import verify_query_parameter_projection

        verify_query_parameter_projection(self.catalog, self.docs, self.api)
        query_validator = validator("schemas/keys-operations.schema.json#/$defs/keys_backups_list_query")
        fixture = EDGE["backup_list_query_dispatch"]
        op_id = fixture["operation"]
        op_row = OPS[op_id]
        param_by_name = {p["name"]: p for p in op_row["http_binding"]["parameters"] if p["in"] == "query"}
        self.assertEqual(
            param_by_name["backup_kind"]["schema"],
            {"openapi_reference": "../schemas/keys-operations.schema.json#/$defs/backup_kind"},
        )
        self.assertEqual(
            self.docs["keys-operations.schema.json"]["$defs"]["backup_kind"]["enum"],
            fixture["allowed_backup_kinds"],
        )

        # Negative lint mutations: narrowing enum or dropping a branch parameter must fail closed.
        narrowed_catalog = deepcopy(self.catalog)
        target_op = next(o for o in narrowed_catalog["operations"] if o["operation"] == op_id)
        next(p for p in target_op["http_binding"]["parameters"] if p["name"] == "backup_kind")["schema"] = {
            "type": "string",
            "enum": ["secret_storage"],
        }
        with self.assertRaisesRegex(ValueError, "backup_kind enum"):
            verify_query_parameter_projection(narrowed_catalog, self.docs, self.api)

        missing_param_catalog = deepcopy(self.catalog)
        target_op2 = next(o for o in missing_param_catalog["operations"] if o["operation"] == op_id)
        target_op2["http_binding"]["parameters"] = [
            p for p in target_op2["http_binding"]["parameters"] if p["name"] != "start_event_id"
        ]
        with self.assertRaisesRegex(ValueError, "HTTP query parameters"):
            verify_query_parameter_projection(missing_param_catalog, self.docs, self.api)

        active_pointer = {
            "state": "active",
            "active_series_id": "ak:backup_series:0196419b-0000-7000-8000-000000000010",
            "current_commit_id": "ak:commit:AWtGn0YZ0jaVJfj6d5os50OlpvNe8GIjZnyw04m4N4kS",
            "series_pointer_revision": "1",
            "series_tail_mutation_revision": "0",
            "retained_superseded_series_ids": [],
            "superseded_retention_revision": "0",
        }
        inventory = [
            ("content_epoch_root_deposit", "ak:backup_series:0196419b-0000-7000-8000-000000000001", 0, "b1"),
            ("content_epoch_root_deposit", "ak:backup_series:0196419b-0000-7000-8000-000000000002", 0, "b2"),
            ("secret_storage", "ak:backup_series:0196419b-0000-7000-8000-000000000010", 0, "b3"),
        ]
        issued_cursors = {}

        def evaluate_list(caller_role, query):
            if not query_validator.is_valid(query):
                return 400, "invalid_request", "query_invalid"
            if "realm_id" in query:
                if caller_role != "agent_runtime":
                    return 403, "capability_denied", None
                return 200, {"realm_id": query["realm_id"]}, None
            if caller_role == "agent_runtime":
                return 404, "not_found", None
            filter_sig = (query.get("series_id"), query.get("backup_kind"))
            offset = 0
            if "cursor" in query:
                bound = issued_cursors.get(query["cursor"])
                if bound is None or bound[0] != filter_sig:
                    return 400, "stream_resync_required", "cursor_integrity_invalid"
                offset = bound[1]
            rows = [
                r for r in inventory
                if (query.get("backup_kind") is None or r[0] == query["backup_kind"])
                and (query.get("series_id") is None or r[1] == query["series_id"])
            ]
            limit = query.get("limit", 50)
            page_rows = rows[offset:offset + limit]
            has_more = offset + limit < len(rows)
            next_cursor = None
            if has_more:
                next_cursor = f"ak:cursor:backup_page_{len(issued_cursors) + 1:04d}_" + ("A" * 26)
                issued_cursors[next_cursor] = (filter_sig, offset + limit)
            return 200, {
                "kinds": [r[0] for r in page_rows],
                "active_series_secret_storage": active_pointer,
                "has_more": has_more,
                "next_cursor": next_cursor,
            }, None

        for case in fixture["cases"]:
            with self.subTest(case_id=case["case_id"]):
                if case.get("reuse_cursor"):
                    st1, body1, _ = evaluate_list(case["caller_role"], case["initial_query"])
                    self.assertEqual(st1, 200)
                    self.assertTrue(body1["has_more"])
                    follow = dict(case["followup_query"], cursor=body1["next_cursor"])
                    st2, err, reason = evaluate_list(case["caller_role"], follow)
                    self.assertEqual((st2, err, reason),
                                     (case["expected_status"], case["expected_error_code"], case["expected_reason_code"]))
                    # Continuing with the matching filter succeeds and drains the remaining deposit row.
                    same_follow = dict(case["initial_query"], cursor=body1["next_cursor"])
                    st3, body3, _ = evaluate_list(case["caller_role"], same_follow)
                    self.assertEqual((st3, body3["kinds"], body3["has_more"]),
                                     (200, ["content_epoch_root_deposit"], False))
                    self.assertEqual(body3["active_series_secret_storage"], active_pointer)
                    continue
                status, payload, reason = evaluate_list(case["caller_role"], case["query"])
                self.assertEqual(status, case["expected_status"])
                if status == 200:
                    self.assertEqual(payload["kinds"], case["expected_kinds"])
                    self.assertEqual(payload["has_more"], case["has_more"])
                    self.assertEqual(payload["active_series_secret_storage"], active_pointer)
                else:
                    self.assertEqual((payload, reason), (case["expected_error_code"], case["expected_reason_code"]))

    def test_self_keypackage_claim_pending_and_terminal_dispatch(self):
        fixture = EDGE["self_keypackage_claim_pending_and_terminal_dispatch"]
        op_id = fixture["operation"]
        peer_op = fixture["peer_command_operation"]
        resolve_op = fixture["peer_resolve_operation"]

        self.assertIn("503", self.responses(op_id))
        self.assertIn("temporarily_unavailable", self.responses(op_id)["503"]["description"])
        self.assertIn("invalid_request (claim_failed)", self.responses(op_id)["400"]["description"])
        self.assertIn("duplicate_conflict", self.responses(op_id)["409"]["description"])

        relations = self.catalog.get("coordination_relations", [])
        relay_rel = next(
            r for r in relations
            if r["relation"] == "ak.coordination_relation.station_federation.keypackage_claim_relay.v1"
        )
        self.assertEqual(relay_rel["entry_operation"], op_id)
        self.assertEqual(relay_rel["sub_operations"], [peer_op, resolve_op])
        translations = {
            (t["sub_operation"], t["downstream_http_status"], t["downstream_error_code"], t.get("downstream_reason_code")): (
                t["entry_http_status"],
                t["entry_error_code"],
                t.get("entry_reason_code"),
                t["recovery_class"],
            )
            for t in relay_rel["error_translations"]
        }
        self.assertEqual(
            translations[(peer_op, 503, "temporarily_unavailable", None)],
            (503, "temporarily_unavailable", None, "retry_exact_backoff"),
        )
        self.assertEqual(
            translations[(peer_op, 400, "invalid_request", "claim_failed")],
            (400, "invalid_request", "claim_failed", "fail_terminal_no_retry"),
        )
        self.assertEqual(
            translations[(peer_op, 409, "duplicate_conflict", None)],
            (409, "duplicate_conflict", None, "fail_terminal_no_retry"),
        )

        def evaluate_claim(case):
            if case.get("same_token_different_digest"):
                return "conflict", 0, 409, "duplicate_conflict", None
            if case["request_expired"] or not case["target_consent_verified"]:
                return "claim_failed", 0, 400, "invalid_request", "claim_failed"
            rep = case["destination_replica_state"]
            if rep == "anchored_head_before_target_join_commit":
                return "pending", 0, 503, "temporarily_unavailable", None
            if rep == "covered_join_commit_superseded_or_departed":
                return "claim_failed", 0, 400, "invalid_request", "claim_failed"
            if rep in (
                "caught_up_matching_active_join_commit",
                "claimed_on_destination_response_lost_in_transit",
            ):
                return "claimed", 1, 200, None, None
            raise AssertionError(f"unhandled replica state: {rep}")

        for case in fixture["cases"]:
            with self.subTest(case_id=case["case_id"]):
                peer_state, allocated, self_status, err, reason = evaluate_claim(case)
                self.assertEqual(allocated, case["expected_allocated_packages"])
                if case.get("same_token_different_digest"):
                    self.assertEqual((self_status, err), (case["expected_self_status"], case["expected_self_error_code"]))
                    continue
                self.assertEqual(peer_state, case["expected_peer_state"])
                if "expected_self_status_before_capture" in case:
                    self.assertEqual(case["expected_self_status_before_capture"], 503)
                    self.assertEqual(self_status, case["expected_self_status_after_capture"])
                else:
                    self.assertEqual(self_status, case["expected_self_status"])
                    self.assertEqual(err, case["expected_self_error_code"])
                    self.assertEqual(reason, case.get("expected_self_reason_code"))

    def test_directed_invite_endpoint_auth_bundle_delivery(self):
        fixture = EDGE["directed_invite_endpoint_auth_bundle_delivery"]
        invite_doc = self.docs["invite-delivery-request.schema.json"]
        self.assertEqual(
            list(invite_doc["properties"].keys()),
            [
                "schema",
                "invite_event",
                "invite_commit",
                "producer_signer_fact",
                "authority_locator_hints",
                "invite_address",
                "introduction_evidence",
                "endpoint_auth_bundles",
            ],
        )
        self.assertIn("endpoint_auth_bundles", invite_doc["required"])
        bundles_prop = invite_doc["properties"]["endpoint_auth_bundles"]
        self.assertEqual(bundles_prop["$ref"], "./endpoint-auth-bundle.schema.json#/$defs/dictionary")
        self.assertEqual(bundles_prop["maxItems"], 1)
        self_props = invite_doc["$defs"]["self_invite_dispatch_request_body"]["properties"]
        self.assertNotIn("endpoint_auth_bundles", self_props)

        def evaluate_invite_delivery(case):
            entries = case["bundle_entries"]
            if entries != 1:
                return 422, "schema_violation", None, None, 0
            if case.get("bundle_entry_canonical_bytes", 1024) > fixture["max_bundle_entry_canonical_bytes"]:
                return 413, "payload_too_large", None, None, 0
            if not case.get("destination_matches_invitee_station", True):
                return 409, "duplicate_conflict", "cross_domain_replay_rejected", None, 0
            if (
                not case.get("bundle_ref_matches_fact", True)
                or not case.get("bundle_digest_matches_ref", True)
                or not case.get("user_chain_valid_at_accepted_at", True)
                or not case.get("event_and_governance_signatures_valid", True)
            ):
                return 401, "signature_invalid", None, None, 0
            if case.get("invite_expired", False):
                return 200, None, None, "deferred", 0
            # Post-commit inviter device rotation does not invalidate historical static verification.
            return 200, None, None, "accepted", 1

        for case in fixture["cases"]:
            with self.subTest(case_id=case["case_id"]):
                status, err, reason, delivery_status, writes = evaluate_invite_delivery(case)
                self.assertEqual(status, case["expected_status"])
                self.assertEqual(writes, case["expected_holder_writes"])
                if "expected_error_code" in case:
                    self.assertEqual(err, case["expected_error_code"])
                if "expected_reason_code" in case:
                    self.assertEqual(reason, case["expected_reason_code"])
                if "expected_delivery_status" in case:
                    self.assertEqual(delivery_status, case["expected_delivery_status"])


class CreationLedger:
    def __init__(self):
        self.frozen = self.current = None
        self.nonces = set()
        self.reservations = 0
        self.created = 0

    def create(self, *, grant="active", principal=True, station=True, candidate=True, same_request=True,
               same_body=True, possession=True, policy=True, authority=True, inline=False, nonce="original"):
        if grant != "active":
            return {"expired": "auth_expired", "invalid_signature": "signature_invalid"}.get(grant, "unauthenticated")
        if not principal:
            return "recovery_principal_isolation"
        if not station or not candidate:
            return "recovery_evidence_unbound"
        if self.frozen:
            if not same_request or not same_body:
                return "duplicate_conflict"
            return "auth_expired" if self.current == "expired" else self.frozen[1]
        if not possession:
            return "recovery_evidence_unbound"
        if not authority and not inline:
            return "recovery_publication_authority_invalid"
        if not policy or not authority:
            return "recovery_policy_mismatch"
        if inline:
            if nonce in self.nonces:
                return "duplicate_conflict"
            self.nonces.add(nonce)
            self.reservations += 1
        self.created += 1
        self.current = "verified" if inline else "pending"
        self.frozen = (self.created, self.current, f"challenge-{self.created}")
        return self.current
