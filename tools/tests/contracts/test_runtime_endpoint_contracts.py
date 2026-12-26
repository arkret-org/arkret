"""Conformance exercises for endpoint identity, reauthorization and private progress."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.artifact_lint.core import canonical_json, Lint
from tools.artifact_lint.fixtures import check_agent_runtime_key_claim


ART = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def load(path):
    return json.loads((ART / path).read_bytes())


def fixture(name):
    return load(f"fixtures/{name}-fixture.json")


def reserve_installation(ledger, mint, account, claimed, payload, *, renewal=False, previous=None):
    if not renewal and claimed != payload:
        return "422 schema_violation"
    if renewal and previous != payload:
        return "409 failed_precondition"
    if payload is not None:
        key = (mint, payload)
        if ledger.get(key, account) != account:
            return "409 failed_precondition"
        ledger[key] = account
    return "accept"


class EndpointContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = [json.loads(p.read_bytes()) for p in (ART / "schemas").glob("*.json")]
        cls.registry = Registry().with_resources(
            (doc["$id"], Resource.from_contents(doc)) for doc in docs
        )
        cls.issue = fixture("session-grant-issuance")["agent_initial_proof"]["request"]
        cls.account = cls.issue["agent_account_id"]
        cls.event = cls.issue["agent_key_authorization_event_id"]
        cls.runtime = dict(kind="agent_runtime", verification_method=cls.issue["proof"]["verification_method"])
        cls.device = fixture("signal-batch-results")["request"]["signals"][0]["sender_endpoint"]
        cls.scope = load("registry/agent-runtime-scope-registry.json")

    def validator(self, schema, name=None):
        ref = f"https://arkret.org/v1/schemas/{schema}.schema.json"
        return Draft202012Validator({"$ref": ref + ("#/$defs/" + name if name else "")},
                                    registry=self.registry)

    def test_agent_issuance_refresh_and_message_require_complete_account(self):
        proof = self.issue["proof"]
        refresh = dict(agent_account_id=self.account, agent_key_authorization_event_id=self.event,
                       agent_session_refresh_proof=dict(
                           {k: proof[k] for k in ("audience_id", "issued_at", "expires_at",
                                                  "verification_method", "signature", "request_canonical_digest")},
                           context="ak.agent_session_refresh_proof.v1"))
        for name, body in (("AgentSessionGrantRequestBody", self.issue),
                           ("AgentSessionGrantRefreshRequestBody", refresh)):
            check = self.validator("service-operation-dtos", name)
            check.validate(body)
            self.assertFalse(check.is_valid(dict(body, agent_account_id=self.account["principal_id"])))
            self.assertFalse(check.is_valid(dict(body, agent_account_id={"principal_id": self.account["principal_id"]})))
        unsigned = deepcopy(self.issue)
        del unsigned["proof"]["signature"]
        digest = unsigned["proof"].pop("request_canonical_digest")
        other = dict(self.account, station_id="ak:did_core:webvh:z6mkfixtureother")
        for account in (self.account, other):
            encoded = canonical_json(dict(unsigned, agent_account_id=account)).encode()
            self.assertEqual("sha256:" + sha256(encoded).hexdigest() == digest, account == self.account)
        message = dict(device_message_id="ak:device_message:01964137-0000-7000-8000-000000000001",
                       kind="ak.test.data", sender_agent_account_id=self.account,
                       sender_agent_verification_method=proof["verification_method"],
                       sender_agent_key_authorize_event_id=self.event, content={},
                       recipient_account_id=fixture("signal-batch-results")["request"]["signals"][0]
                       ["sender_actor_id"]["account_id"], recipient_device_id=self.device["device_id"],
                       sent_at=proof["issued_at"], expires_at=proof["expires_at"])
        check = self.validator("device-message")
        check.validate(message)
        self.assertFalse(check.is_valid(dict(message, sender_agent_account_id=self.account["principal_id"])))
        self.assertFalse(check.is_valid(dict(message, sender_device_id=self.device["device_id"])))

    def test_installation_identity_is_signed_but_not_endpoint_authority(self):
        case = next(row for row in fixture("agent-vectors")["cases"] if "claim" in row)
        claim = case["claim"]
        value = claim["runtime_installation_id"]
        check = self.validator("agent-operations", "agent_runtime_key_claim")
        check.validate(claim)
        check.validate({k: v for k, v in claim.items() if k != "runtime_installation_id"})
        for invalid in (None, value.replace("-7000-", "-4000-"), self.device["device_id"]):
            self.assertFalse(check.is_valid(dict(claim, runtime_installation_id=invalid)))
        mutation = deepcopy(case)
        del mutation["claim"]["runtime_installation_id"]
        lint = Lint()
        check_agent_runtime_key_claim(lint, ART / "fixtures/agent-vectors-fixture.json", mutation)
        self.assertTrue(lint.errors)
        for endpoint in (self.device, self.runtime):
            self.assertFalse(self.validator("common-ids", "endpoint").is_valid(
                dict(endpoint, runtime_installation_id=value)))
        allowed = {"agent-operations": {"agent_runtime_key_claim", "agent_key_authorization_state"},
                   "event-payload": {"agent_key_authorize_payload"}}
        for path in (ART / "schemas").glob("*.schema.json"):
            doc = json.loads(path.read_bytes())
            owners = allowed.get(path.name.split(".")[0], set())
            for owner in owners:
                field = doc["$defs"][owner]["properties"]["runtime_installation_id"]
                self.assertEqual(field, {"$ref": "./common-ids.schema.json#/$defs/runtime_installation_id"})
            self.assertEqual(path.read_text().count('"runtime_installation_id":'),
                             len(owners) + int(path.name == "common-ids.schema.json"), path.name)

    def test_atomic_installation_reservations(self):
        case = next(row for row in fixture("agent-vectors")["cases"] if "claim" in row)
        account = case["claim"]["agent_account_id"]
        other = dict(account, station_id="ak:did_core:webvh:z6mkfixtureother")
        first = case["claim"]["runtime_installation_id"]
        second = first[:-1] + "2"
        expected = {row["scenario"]: row["expected"] for row in case["installation_bindings"]}
        actual = {}
        for name, claimed, payload in (("both_absent", None, None), ("both_present", first, first),
                                       ("claim_only", first, None), ("payload_only", None, first),
                                       ("different_values", first, second)):
            ledger = {}
            actual[name] = reserve_installation(ledger, "A", account, claimed, payload)
            self.assertEqual(ledger, {("A", first): account} if name == "both_present" else {})
        ledger = {("A", first): account}
        for name, value in (("same_account_renewal", first), ("same_key_changes_installation", second),
                            ("same_key_removes_installation", None)):
            actual[name] = reserve_installation(ledger, "A", account, None, value, renewal=True, previous=first)
        actual["same_account_replacement"] = reserve_installation(ledger, "A", account, first, first)
        actual["other_account_same_mint"] = reserve_installation(ledger, "A", other, first, first)
        self.assertEqual(ledger, {("A", first): account})
        actual["distinct_mint"] = reserve_installation(ledger, "B", other, first, first)
        self.assertEqual(ledger[("B", first)], other)
        self.assertEqual(actual, expected)

    def test_claim_requester_is_bound_even_in_unsigned_projection(self):
        body = fixture("keypackage-lifecycle")["schema_validation_cases"][0]["instance"]
        signed = self.validator("keypackage-operations", "keypackages_claim_request_body")
        unsigned = self.validator("keypackage-operations", "peer_keypackages_claim_fields")
        auth = body["requester_authorization"]
        actor = dict(kind="realm", realm_actor_id=dict(realm_id=body["intended_scope"]["realm_id"],
                                                        bot_id="ak:bot:" + "A" * 44))
        method = self.runtime["verification_method"]
        agent = dict(kind="agent", verification_method=method, signed_at=auth["signed_at"],
                     signature=dict(auth["signature"], verification_method=method),
                     agent_key_authorize_event_id=self.event)
        common = {k: v for k, v in body.items() if k not in ("requester_account_id", "requester_authorization")}
        for proof, identity in ((auth, {"requester_account_id": body["requester_account_id"]}),
                                (agent, {"requester_account_id": dict(self.account, station_id=body["service_binding"]["source_id"])}),
                                (dict(auth, kind="realm_device"), {"requester_actor_id": actor})):
            request = dict(common, requester_authorization=proof, **identity)
            signed.validate(request)
            projection = {k: v for k, v in request.items() if k not in ("requester_authorization", "service_binding")}
            unsigned.validate(projection)
            for check, obj in ((signed, request), (unsigned, projection)):
                self.assertFalse(check.is_valid({k: v for k, v in obj.items() if k not in identity}))
                self.assertFalse(check.is_valid(dict(obj, requester_actor_id=actor, requester_account_id=self.account)))
            wrong = {"requester_account_id": self.account} if "requester_actor_id" in identity else {"requester_actor_id": actor}
            self.assertFalse(signed.is_valid(dict(common, requester_authorization=proof, **wrong)))

    def test_current_endpoint_upload_revoke_and_receipt(self):
        operation = "ak.self.keys.keypackages.command.revoke.v1"
        for field in ("activation_operations", "mandatory_operations"):
            self.assertIn(operation, self.scope["capability_sets"]["e2ee"][field])
        cases = fixture("keypackage-write-transcript")["cases"]
        for action in ("upload", "revoke"):
            check = self.validator("keypackage-operations", f"keypackages_{action}_request_body")
            for case in cases:
                if not case.get("operation", "").endswith(f".{action}.v1"):
                    continue
                request = case["unsigned_request"]
                check.validate(request)
                device = dict(request, endpoint=self.device, agent_key_authorize_event_id=self.event)
                self.assertFalse(check.is_valid(device))
                runtime = dict(device, endpoint=self.runtime)
                check.validate(runtime)
                del runtime["agent_key_authorize_event_id"]
                self.assertFalse(check.is_valid(runtime))
        receipt = next(c["signed_receipt"]["recipient_durable_receipt"] for c in cases if "signed_receipt" in c)
        check = self.validator("keypackage-operations", "recipient_mls_durable_receipt")
        check.validate(receipt)
        realm = {"kind": "realm", "realm_actor_id": {"realm_id": receipt["effective_scope"]["realm_id"],
                                                    "bot_id": "ak:bot:" + "A" * 44}}
        self.assertFalse(check.is_valid(dict(receipt, recipient_actor_id=realm)))
        check.validate(dict(receipt, recipient_actor_id=realm, recipient_endpoint=self.device))

    def test_private_cursor_fanout_and_frozen_pagination(self):
        actions = self.scope["feature_additions"]["read_cursor_sync"]
        self.assertEqual(actions, ["ak.self.actor_private_events.command.submit.v1", "ak.self.read_cursor.read.list.v1"])
        self.assertTrue(set(actions).isdisjoint(self.scope["capability_sets"]["interactive_chat"]["mandatory_operations"]))
        candidate = next(row["input"] for row in fixture("event-acceptance")["event_cases"]
                         if row["input"]["kind"] == "ak.read_cursor.advance")
        page = self.validator("read-cursor-operations", "read_cursor_page")
        update = self.validator("device-message", "read_cursor_update_content")
        marker = dict(realm_id=candidate["scope_ref"]["realm_id"], endpoint=self.device,
                      updated_at=candidate["created_at"], winner_sequence="1", **candidate["payload"])
        content = dict(marker, actor_id=candidate["actor_id"], schema="ak.schema.read_cursor_update.v1")
        update.validate(content)
        self.assertFalse(update.is_valid(dict(content, endpoint=self.runtime)))
        rows = [dict(marker, endpoint=self.runtime, realm_id="ak:realm:" + letter * 44) for letter in "ABC"]
        frozen = deepcopy(rows)
        first = dict(markers=frozen[:2], has_more=True, next_cursor="ak:cursor:YWJj")
        page.validate(first)
        self.assertFalse(page.is_valid(dict(first, next_cursor=None)))
        rows[-1]["winner_sequence"] = "2"
        last = dict(markers=frozen[2:], has_more=False)
        page.validate(last)
        self.assertFalse(page.is_valid(dict(last, next_cursor=first["next_cursor"])))
        self.assertEqual(first["markers"] + last["markers"], frozen)
        self.assertNotEqual(frozen, rows)

    def test_runtime_revocation_replay_is_scoped_to_current_authorization(self):
        scenario = fixture("keypackage-lifecycle")["runtime_revocation"]
        request = scenario["request"]
        self.validator("keypackage-operations", "keypackages_revoke_request_body").validate(request)
        actor = scenario["authenticated_actor"]
        endpoint = request["endpoint"]
        ref, = request["keypackage_refs"]
        authorization = request["agent_key_authorize_event_id"]
        for status in scenario["inventory"]:
            inventory = {ref: status}
            ledger = {}
            writes = replays = 0
            for _ in range(2):
                key = (canonical_json(actor), canonical_json(endpoint), authorization,
                       sha256(canonical_json(request).encode()).digest())
                if key in ledger:
                    replays += 1
                    self.assertEqual(ledger[key], tuple(inventory.items()))
                    continue
                self.assertIn(inventory[ref], ("published", "last_resort_only"))
                inventory[ref] = "revoked"
                ledger[key] = tuple(inventory.items())
                writes += 1
            self.assertEqual(dict(state=inventory[ref], writes=writes, replays=replays), scenario["expected"])
            self.assertNotIn((*key[:2], "another-authorization", key[3]), ledger)

    def test_cursor_signer_and_queue_isolation(self):
        contract = load("registry/contract-registry.json")["event_kind_registry"]["actor_private_contracts"]
        write = contract["event_writes"]["ak.read_cursor.advance"]
        self.assertEqual(write["concurrency"]["kind"], "position_then_hlc_then_endpoint_then_event")
        submit, _ = self.scope["feature_additions"]["read_cursor_sync"]
        event = next(row["input"] for row in fixture("event-acceptance")["event_cases"]
                     if row["input"]["kind"] == "ak.read_cursor.advance")
        human = event["actor_id"]["account_id"]
        devices = {canonical_json(human): {event["producer_proof"]["verification_method"].split("#")[1],
                                          self.device["device_id"]}}
        for row in fixture("event-acceptance")["read_cursor_merge"][0]["delivery"]:
            case = row["case"]
            account = human if case == "human" else self.account
            actor_kind = case if case in ("realm", "ghost") else "account"
            station = human["station_id"] if case == "different_station" else account["station_id"]
            permissions = set() if case == "missing_session_action" else {submit}
            agent_visible = {event["payload"]["position"]["event_id"]}
            controller_visible = set() if case == "outside_intersection" else agent_visible
            permitted = (actor_kind == "account" and account["station_id"] == station and submit in permissions
                         and (account == human or (case not in ("paused", "inactive_key", "inactive_controller")
                                                   and bool(agent_visible & controller_visible))))
            queues = devices.get(canonical_json(account), set()) if permitted else set()
            recipients = queues - {event["producer_proof"]["verification_method"].split("#")[1]}
            self.assertEqual(permitted, row["eligible"], case)
            self.assertEqual(len(recipients), row["device_updates"], case)
