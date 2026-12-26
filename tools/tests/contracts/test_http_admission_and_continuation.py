"""Cross-check admission, rejection and read-only continuation on the current contract."""

import copy
import json
import unittest
from unittest.mock import patch

from tools.artifact_lint.core import ARTIFACTS, schema_validator
from tools.artifact_lint.foundation import compile_outcomes, select_recovery
from tools.artifact_lint.prose_lint import lint_binding_literals, lint_file
from tools.artifact_lint.safety import description_reference_errors
from tools.artifact_lint.schemas import contact_write_errors
from tools.pipeline.operation_http_contract import error_responses, schema_documents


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
            "commit_revision_mismatch": SUBMIT,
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
            kind = row["visible_discriminator_fields"]["request.kind"]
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
        codes = {r["code"]: r for r in REGISTRY["codes"]}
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
