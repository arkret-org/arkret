"""Executable protocol reference decisions and RFC9421 KAT; no SUT claim."""
from __future__ import annotations
import base64
import copy
import json
from pathlib import Path
from threading import Lock
from concurrent.futures import ThreadPoolExecutor
import unittest
from cryptography.exceptions import InvalidSignature
if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
import yaml

ROOT = Path(__file__).resolve().parents[2]
ART = ROOT / "spec/v1/artifacts"


def jcs(value):
    from tools.generators.lib.reference_json import jcs_text
    return jcs_text(value)


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def policy_gate(policies, controller, operation):
    rank = {"allow": 0, "require_review": 1, "quarantine": 2, "deny": 3}
    results = []
    for policy in policies:
        matched = [rule for rule in policy["rules"] if operation in rule["agent_operations"] and
                   (rule["agent_target"]["kind"] == "all" or
                    rule["agent_target"].get("controller_account_id") == controller["account_id"])]
        if matched:
            priority = max(rule.get("priority", 0) for rule in matched)
            results.append(max((rule["effect"] for rule in matched if rule.get("priority", 0) == priority), key=rank.get))
        else:
            results.append(policy["default_effect"])
    return max(results or ["allow"], key=rank.get)


def lineage_effective(state):
    # Qualified reference source rows, not caller authority or a second wire
    # model. Ordinary action/role/narrowing predicates remain below.
    if state["parent_subject"].get("kind")!="service":
        return False
    resources=state["parent_resources"]
    sources=state["contributing_sources"]
    if len(resources)!=1 or not sources:
        return False
    source_tuple=(state["owning_realm_id"],resources[0],state["parent_binding"]["applet_id"],
                  state["parent_subject"]["service_id"],state["parent_binding"]["registration_epoch"],
                  state["parent_installation_instance"])
    if state["signed_authorization_ref"] not in {row["grant_id"] for row in sources}:
        return False
    for row in sources:
        if row["created_position"]>=state["child_accepting_position"]:
            return False
        if (row["realm_id"],row["resource"],row["applet_id"],row["service_id"],
            row["registration_epoch"],row["installation_instance"])!=source_tuple:
            return False
    return (state["parent_subject"] == state["child_issuer"] and state["child_issuer"]["kind"] == "service"
            and state["child_subject"]["kind"] == "realm" and state["accepted_subject"]
            and state["child_subject"] == state["accepted_subject_actor"]
            and state["parent_subject"] == state["accepted_managing_service"]
            and state["child_subject"]["realm_actor_id"]["realm_id"] == state["owning_realm_id"]
            and state["ordinary_authority_control"] and state["accepted_role"] in state["parent_roles"]
            and set(state["child_actions"]).issubset(state["parent_actions"])
            and state["max_child_depth"] == 0 and state["parent_active"] and state["scope_active"]
            and state["parent_installation_instance"] == state["current_installation_instance"]
            and state["parent_binding_count"] == state["child_binding_count"] == 1
            and state["parent_binding"]["executed_by"] == state["parent_subject"]
            and state["child_binding"]["executed_by"] == state["child_subject"] == state["actual_producer"]
            and state["parent_binding"]["constraint_kind"] == "authority_control"
            and state["parent_binding"]["constraint_subkind"] == "applet_authority"
            and all(state["parent_binding"][key] == state["child_binding"][key]
                    for key in ["applet_id", "registration_epoch", "effect", "constraint_kind", "constraint_subkind"]))


class ApprovalAdmission:
    """One business idempotency slot. Votes are authenticated before this boundary."""

    def __init__(self):
        self.result = None
        self.effects = 0
        self.lock = Lock()

    def accept(self, candidate, votes, *, now, policy, eligible, timeout_ms):
        with self.lock:
            request = (candidate, votes)
            if self.result is not None:
                if candidate != self.result[0]:
                    raise ValueError("duplicate_conflict")
                return not votes or votes == self.result[1]
            digest, expected, issued, expires = candidate
            if policy != expected or not 0 < expires - issued <= min(timeout_ms, 86400000):
                return False
            principals = set()
            for target, principal, approved_at in votes:
                if target != candidate or principal not in eligible or principal == "requester":
                    return False
                if not issued <= approved_at <= now < expires:
                    return False
                principals.add(principal)
            if len(principals) < 2:
                return False
            self.result = request
            self.effects += 1
            return True


class ManagedGovernanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ART / "fixtures/managed-governance-fixture.json").read_text(encoding="utf-8"))
        cls.catalog = json.loads((ART / "registry/contract-registry.json").read_text(encoding="utf-8"))
        docs = [json.loads(p.read_text(encoding="utf-8")) for p in (ART / "schemas").glob("*.json")]
        cls.registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)

    def validator(self, file, fragment=""):
        return Draft202012Validator({"$ref": "https://arkret.org/v1/schemas/" + file + fragment}, registry=self.registry)

    def test_management_review_requires_complete_accounts_on_create_and_replace(self):
        validator = self.validator("event-payload.schema.json", "#/$defs/policy_set_state_payload")
        cases = self.fixture["review_roster_cases"]
        self.assertEqual(len(cases), 10)
        for case in cases:
            policy = copy.deepcopy(self.fixture["policy"])
            requirement = policy["rules"][1]["review_requirement"]
            if case["location"] == "default":
                requirement = copy.deepcopy(requirement)
                policy.update(default_effect="require_review", default_operations=["join"],
                              default_review_requirement=requirement)
            requirement["approver_actor_ids"] = [self.fixture["identities"][name]
                                                 for name in case["identities"]]
            for previous in (None, "ak:stream_commit:" + "A" * 44):
                with self.subTest(case=case, previous=previous):
                    payload = {"expected_commit_id": previous, "policy_id": policy["id"], "value": policy}
                    self.assertEqual("accept" if validator.is_valid(payload) else "schema_violation", case["expected"])

    def test_acceptance_cases(self):
        rows = self.fixture["acceptance_cases"]
        self.assertEqual(len({row["case_id"] for row in rows}), 17)
        self.assertEqual(len(rows), 17)
        for row in rows:
            with self.subTest(case_id=row["case_id"]):
                self.assertEqual(self.observe(row["input"]), row["expected"])

    def observe(self, data):
        original = self.fixture["lineage"]
        case = self.fixture["device_request"]
        match data["action"]:
            case "install":
                operation = next(o for o in self.catalog["operation_registry"]["operations"]
                                 if o["operation"] == data["operation"])
                return operation["durable_effect"]["event_kinds"]
            case "install_replay_and_cas":
                slots = {}
                accepted_originals = {}
                current_revision = None
                active_instance = None
                active_grants = 0
                commit_seq = 0
                outcomes = []
                for step in data["steps"]:
                    if step.get("revoke_active_instance"):
                        active_instance = None
                        active_grants = 0
                        continue
                    if not step["authorized"]:
                        outcomes.append({
                            "status": 403,
                            "error_code": "capability_denied",
                            "reason_code": "applet_registration_unauthorized",
                            "revision": current_revision,
                            "grants": active_grants,
                        })
                        continue
                    slot_key = (step["caller"], step["idempotency_key"])
                    if slot_key in slots:
                        saved_body, saved_resp = slots[slot_key]
                        if saved_body != step["body_tag"]:
                            outcomes.append({
                                "status": 409,
                                "error_code": "duplicate_conflict",
                                "revision": current_revision,
                                "grants": active_grants,
                            })
                        else:
                            outcomes.append(dict(saved_resp, revision=current_revision, grants=active_grants))
                        continue
                    orig_key = (step["caller"], step["originals_id"], step["body_tag"])
                    if orig_key in accepted_originals and active_instance == step["originals_id"]:
                        recovered = {"status": 200, "revision": current_revision, "grants": active_grants}
                        slots[slot_key] = (step["body_tag"], recovered)
                        outcomes.append(recovered)
                        continue
                    if step["expected_commit_id"] != current_revision:
                        outcomes.append({
                            "status": 409,
                            "error_code": "failed_precondition",
                            "reason_code": "commit_revision_mismatch",
                            "revision": current_revision,
                            "grants": active_grants,
                        })
                        continue
                    expected_plan = f"plan_{commit_seq + 1}"
                    if step["plan_digest"] != expected_plan:
                        outcomes.append({
                            "status": 409,
                            "error_code": "failed_precondition",
                            "reason_code": "applet_install_plan_mismatch",
                            "revision": current_revision,
                            "grants": active_grants,
                        })
                        continue
                    commit_seq += 1
                    current_revision = f"commit_{commit_seq}"
                    active_instance = step["originals_id"]
                    active_grants += 1
                    accepted = {"status": 200, "revision": current_revision, "grants": active_grants}
                    slots[slot_key] = (step["body_tag"], accepted)
                    accepted_originals[orig_key] = accepted
                    outcomes.append(accepted)
                return outcomes
            case "revoke_role":
                return [role for role in data["active"] if role != data["revoke"]]
            case "policy":
                policy = self.fixture["policy"]
                return policy_gate([policy, dict(policy, rules=data["parent_rules"])],
                                   self.fixture["identities"][data["controller"]], data["operation"])
            case "vote":
                basis = self.fixture["approval_basis"]
                admission = ApprovalAdmission()
                candidate = tuple(basis["candidate"])
                votes = tuple((candidate, principal, basis["approved_at"]) for principal in data["principals"])
                accepted = [admission.accept(candidate, votes, policy=candidate[1], now=basis["now"],
                                             eligible=set(basis["eligible"]), timeout_ms=basis["timeout_ms"])
                            for _ in range(data["attempts"])]
                return dict(accepted=all(accepted), effects=admission.effects)
            case "intersect":
                return sorted(set(data["intent"]) & set(data["serve"]))
            case "lineage":
                state = dict(original, **data["changes"])
                if "replace_subject" in data:
                    state["parent_subject"] = self.fixture["identities"][data["replace_subject"]]
                return lineage_effective(state)
            case "scopes":
                return [lineage_effective(dict(original, scope_active=active)) for active in data["active"]]
            case "quota":
                remaining = data["limit"]
                results = []
                for actor in data["actors"]:
                    results.append(remaining > 0)
                    if remaining:
                        remaining -= 1
                return results
            case "metadata":
                metadata = {**case["metadata"], data["extra_member"]: case["public_key_base64url"]}
                return self.validator("applet-device-authentication.schema.json").is_valid(metadata)
            case "verify_device":
                key = Ed25519PublicKey.from_public_bytes(decode(case["public_key_base64url"]))
                verified = []
                for field in data["mutations"]:
                    message = case["signature_base_utf8"]
                    if field == "nonce":
                        message = message.replace(';nonce="', ';nonce="X')
                    elif field != "none":
                        metadata = copy.deepcopy(case["metadata"])
                        del metadata[field]
                        changed = base64.urlsafe_b64encode(jcs(metadata).encode()).decode().rstrip("=")
                        message = message.replace(case["components"]["arkret-managed-device"], changed)
                    try:
                        key.verify(decode(case["signature_b64u"]), message.encode())
                        verified.append(True)
                    except InvalidSignature:
                        verified.append(False)
                return verified
            case "access":
                return [epoch >= data["floor"] and current for epoch, current in data["requests"]]
        raise ValueError(data["action"])

    def test_closed_policy_and_default_specific_exception_parent_deny(self):
        p = self.fixture["policy"]
        self.validator("policy.schema.json").validate(p)
        ids = self.fixture["identities"]
        self.assertEqual(policy_gate([p], ids["alice"], "join"), "allow")
        self.assertEqual(policy_gate([p], ids["bob"], "join"), "require_review")
        hard = copy.deepcopy(p)
        hard["rules"] = []
        self.assertEqual(policy_gate([p, hard], ids["alice"], "join"), "deny")
        other_station = copy.deepcopy(ids["alice"])
        other_station["account_id"]["station_id"] += "other"
        self.assertEqual(policy_gate([p], other_station, "join"), "deny")
        invalid = copy.deepcopy(p)
        del invalid["rules"][1]["review_requirement"]
        self.assertFalse(self.validator("policy.schema.json").is_valid(invalid))

    def test_installation_has_no_default_actor_or_creation_side_effect(self):
        package = json.loads((ART / "schemas/applet-package.schema.json").read_text(encoding="utf-8"))
        self.assertIn("base_url", package["required"])
        self.assertNotIn("bot_actor_id", package["properties"])
        self.assertNotIn("transport", package["properties"])
        operation = next(o for o in self.catalog["operation_registry"]["operations"] if o["operation"] == "ak.self.applet.command.install.v1")
        self.assertEqual(operation["durable_effect"]["event_kinds"], ["ak.applet.registration", "ak.capability.grant"])
        actor = json.loads((ART / "schemas/realm-actor.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(actor["$defs"]["create_payload"]["properties"]["actor_role"]["const"], "bot")

    def test_scope_and_role_creation_contract_cannot_reintroduce_pull(self):
        operations = {o["operation"] for o in self.catalog["operation_registry"]["operations"]}
        self.assertIn("ak.self.events.command.submit.v1", operations)
        self.assertIn("ak.self.realm_actor.material.read.resolve.v1", operations)
        self.assertNotIn("ak.edge.applet.client.command.exchange.v1", operations)
        defs = json.loads((ART / "schemas/applet-install-authoring.schema.json").read_text(encoding="utf-8"))["$defs"]
        self.assertEqual(defs["authoring_request"]["properties"]["purpose"]["const"], "provision_bot")
        self.assertNotIn("author_request_body", defs)
        self.assertNotIn("author_response_body", defs)

    def test_real_parent_terminal_child_and_all_bypass_negatives(self):
        original = self.fixture["lineage"]
        self.assertTrue(lineage_effective(original))
        mutations = {"parent_subject": self.fixture["identities"]["bot"], "child_issuer": self.fixture["identities"]["bot"],
                     "parent_actions": ["ak.applet.bot.provision"], "parent_roles": ["ghost"], "accepted_subject": False,
                     "ordinary_authority_control": False, "max_child_depth": 1, "parent_active": False, "scope_active": False}
        for key, value in mutations.items():
            with self.subTest(key=key):
                state = copy.deepcopy(original)
                state[key] = value
                self.assertFalse(lineage_effective(state))

    def test_same_epoch_reinstall_does_not_revive_old_instance_but_safe_reaffirm_does(self):
        state=copy.deepcopy(self.fixture["lineage"])
        self.assertTrue(lineage_effective(state))
        state["current_registration_revision"]="same-instance-reaffirm-revision-2"
        self.assertTrue(lineage_effective(state), "current registration revision is not the installation instance")
        # Keep epoch, bindings, all action/resource and other current predicates
        # identical: only the qualified actual installation instance changed.
        state["current_installation_instance"]="accepted-installation-2-after-close"
        self.assertEqual(state["parent_binding"]["registration_epoch"],state["child_binding"]["registration_epoch"])
        self.assertFalse(lineage_effective(state))

    def test_parent_resource_tuple_and_actual_source_cannot_be_invented_by_child(self):
        original=self.fixture["lineage"]
        self.assertTrue(lineage_effective(original))
        for field,value in [("registration_epoch","sha256:"+"b"*64),
                            ("service_id","ak:did_core:web:other.example"),
                            ("installation_instance","different-accepted-installation")]:
            state=copy.deepcopy(original)
            state["contributing_sources"][0][field]=value
            self.assertFalse(lineage_effective(state),field)
        # This profile resolves source identity, not resource containment.
        # A typed narrowed candidate does not change that source. The real
        # resource/action contribution owner remains SDK grant_evaluation::
        # resource_selector_covers/current_sources; no local scope evaluator.
        state=copy.deepcopy(original)
        realm_resource={"kind":"realm","realm_id":state["owning_realm_id"]}
        state["parent_resources"]=[realm_resource]
        state["contributing_sources"][0]["resource"]=realm_resource
        state["submitted_child_resources"]=[{"kind":"strand","realm_id":state["owning_realm_id"],"strand_id":"ak:strand:"+state["owning_realm_id"].split(":")[-1]}]
        resource=self.validator("capability-grant.schema.json","#/properties/resources/items")
        resource.validate(realm_resource)
        resource.validate(state["submitted_child_resources"][0])
        self.assertTrue(lineage_effective(state),"narrowed candidate does not become the installation source")
        state=copy.deepcopy(original)
        state["parent_resources"].append({"kind":"realm","realm_id":state["owning_realm_id"]})
        self.assertFalse(lineage_effective(state),"no unique canonical parent scope")
        state=copy.deepcopy(original)
        state["signed_authorization_ref"]="non-contributing-parent"
        self.assertFalse(lineage_effective(state))
        state=copy.deepcopy(original)
        state["contributing_sources"][0]["created_position"]=state["child_accepting_position"]
        self.assertFalse(lineage_effective(state),"future source")
        state=copy.deepcopy(original)
        extra=copy.deepcopy(state["contributing_sources"][0])
        extra["grant_id"]="second-qualified-contributing-parent"
        state["contributing_sources"].append(extra)
        self.assertTrue(lineage_effective(state),"same-tuple sources remain legal")
        state["contributing_sources"][1]["installation_instance"]="another-installation"
        self.assertFalse(lineage_effective(state),"cross-install sources cannot be combined")

    def test_terminal_executor_transfer_preserves_source_and_rejects_service_borrowing(self):
        original = self.fixture["lineage"]
        self.validator("grant-constraint.schema.json").validate(original["parent_binding"])
        self.validator("grant-constraint.schema.json").validate(original["child_binding"])
        self.assertTrue(lineage_effective(original))
        mutations = [
            ("child_binding", "executed_by", original["parent_subject"]),
            ("parent_binding", "executed_by", original["child_subject"]),
            ("child_binding", "applet_id", "ak:applet:01904100-0000-7000-8000-000000000099"),
            ("child_binding", "registration_epoch", "sha256:" + "b" * 64),
        ]
        for name, key, value in mutations:
            state = copy.deepcopy(original)
            state[name][key] = value
            self.assertFalse(lineage_effective(state), (name, key))
        for key, value in [("actual_producer", original["parent_subject"]),
                           ("parent_binding_count", 0), ("child_binding_count", 2),
                           ("owning_realm_id", "another-realm")]:
            state = copy.deepcopy(original)
            state[key] = value
            self.assertFalse(lineage_effective(state), key)

    def test_scope_revoke_does_not_revoke_other_scope(self):
        scopes = {"A": copy.deepcopy(self.fixture["lineage"]), "B": copy.deepcopy(self.fixture["lineage"])}
        scopes["A"]["scope_active"] = False
        self.assertFalse(lineage_effective(scopes["A"]))
        self.assertTrue(lineage_effective(scopes["B"]))
        scopes["B"]["parent_active"] = False
        self.assertFalse(lineage_effective(scopes["B"]))

    def test_shared_parent_quota_does_not_reset_with_child_or_device(self):
        maximum, consumed = 2, 0
        outcomes = []
        for actor, device in [("bot_a", "one"), ("bridge_gateway", "two"), ("new_bot", "new_device")]:
            accepted = consumed < maximum
            if accepted:
                consumed += 1
            outcomes.append(accepted)
        self.assertEqual(outcomes, [True, True, False])
        self.assertEqual(consumed, maximum)

    def test_authoring_deadline_only_gates_generation(self):
        w = self.fixture["candidate_window"]
        issued = w["issued_ms"]
        self.assertLess(issued, w["authoring_expires_ms"])
        self.assertGreater(w["commit_ms"], w["authoring_expires_ms"])
        candidate = ("original", "policy", issued, w["expires_ms"])
        votes = tuple((candidate, actor, issued) for actor in ("alice", "bob"))
        current = dict(now=w["commit_ms"], policy="policy", eligible={"alice", "bob"},
                       timeout_ms=w["max_age_ms"])
        admission = ApprovalAdmission()
        self.assertTrue(admission.accept(candidate, votes, **current))
        with self.assertRaisesRegex(ValueError, "duplicate_conflict"):
            admission.accept(("changed", *candidate[1:]), votes, **current)
        self.assertTrue(admission.accept(candidate, (), **dict(current, now=w["expires_ms"])))

    def test_offline_approval_current_binding_once_and_terminal(self):
        admission = ApprovalAdmission()
        candidate = ("exact_signed_candidate", "policy_commit_1", 0, 3600000)
        first = (candidate, "alice", 1000)
        second = (candidate, "bob", 600000)
        votes = (first, second)
        current = dict(now=900000, policy="policy_commit_1",
                       eligible={"alice", "bob", "requester"}, timeout_ms=3600000)
        for invalid in ((), (first,), (first, first), (first, (candidate, "requester", 1)),
                        (first, (("changed", *candidate[1:]), "bob", 1))):
            self.assertFalse(admission.accept(candidate, invalid, **current))
        for change in (dict(now=3600000), dict(policy="policy_commit_2"),
                       dict(eligible={"alice"}), dict(timeout_ms=300000)):
            self.assertFalse(admission.accept(candidate, votes, **{**current, **change}))
        self.assertEqual(admission.effects, 0)
        with ThreadPoolExecutor(max_workers=4) as executor:
            self.assertTrue(all(executor.map(
                lambda _: admission.accept(candidate, votes, **current), range(12)
            )))
        self.assertTrue(admission.accept(candidate, votes, **dict(current, now=4000000)))
        self.assertFalse(admission.accept(candidate, (second,), **current))
        self.assertEqual(admission.effects, 1)

    def test_signed_delivery_nonce_and_replay_boundary(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        case = self.fixture["device_request"]
        signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(case["test_seed_hex"]))
        public = Ed25519PublicKey.from_public_bytes(decode(case["public_key_base64url"]))
        base = case["signature_base_utf8"]
        nonce = "EBESExQVFhcYGRobHB0eHw"
        self.assertIn('nonce="' + nonce + '"', base)
        ledger = {}
        for token, now, accepted in [(nonce, -30, True), ("AAECAwQFBgcICQoLDA0ODw", -30, True),
                                     (nonce, 0, False), (nonce, 30, False)]:
            message = base.replace(nonce, token).encode()
            signature = signer.sign(message)
            public.verify(signature, message)
            key = (case["components"]["@authority"], case["public_key_base64url"], token)
            self.assertEqual(ledger.get(key, -31) < now, accepted)
            if accepted:
                ledger[key] = min(60 - 1, 30)

    def test_device_metadata_rfc9421_kat_and_mutations(self):
        case = self.fixture["device_request"]
        validator = self.validator("applet-device-authentication.schema.json")
        validator.validate(case["metadata"])
        self.assertEqual(json.loads(decode(case["components"]["arkret-managed-device"])), case["metadata"])
        signing = "\n".join('"' + k + '": ' + v for k, v in case["components"].items()) + '\n"@signature-params": ' + case["signature_params"]
        self.assertEqual(signing, case["signature_base_utf8"])
        key = Ed25519PublicKey.from_public_bytes(decode(case["public_key_base64url"]))
        signature = decode(case["signature_b64u"])
        key.verify(signature, signing.encode())
        for field in ["@method", "@target-uri", "arkret-managed-device", "destination-service-id"]:
            tampered = copy.deepcopy(case["components"])
            tampered[field] += "other"
            base = "\n".join('"' + k + '": ' + v for k, v in tampered.items()) + '\n"@signature-params": ' + case["signature_params"]
            with self.subTest(field=field), self.assertRaises(InvalidSignature):
                key.verify(signature, base.encode())
        for field in case["metadata"]:
            bad = copy.deepcopy(case["metadata"])
            del bad[field]
            self.assertFalse(validator.is_valid(bad))
        bad = copy.deepcopy(case["metadata"])
        bad["service_key"] = case["public_key_base64url"]
        self.assertFalse(validator.is_valid(bad))
        self.assertFalse(validator.is_valid({**case["metadata"], "nonce": "AAECAwQFBgcICQoLDA0ODw"}))
        self.assertEqual(case["signature_params"].count(';nonce="'), 1)
        with self.assertRaises(InvalidSignature):
            key.verify(signature, signing.replace(';nonce="', ';nonce="X').encode())

    def test_review_capable_operations_and_closed_public_intent(self):
        p = copy.deepcopy(self.fixture["policy"])
        p["rules"][1]["agent_operations"] = ["deliver"]
        self.assertFalse(self.validator("policy.schema.json").is_valid(p))
        p = copy.deepcopy(self.fixture["policy"])
        p.update(default_effect="require_review", default_review_requirement=p["rules"][1]["review_requirement"], default_operations=["join"])
        self.assertTrue(self.validator("policy.schema.json").is_valid(p))
        p["default_operations"] = ["create_bot"]
        self.assertFalse(self.validator("policy.schema.json").is_valid(p))
        intent = {"effective_scope": self.fixture["device_request"]["metadata"]["effective_scope"], "interaction_visibility": "public"}
        validator = self.validator("actor-profile.schema.json", "#/$defs/applet_interaction")
        self.assertTrue(validator.is_valid(intent))
        for bad in [{**intent, "interaction_visibility": "all"}, {**intent, "approved": True}, {"interaction_visibility": "public"}]:
            self.assertFalse(validator.is_valid(bad))

    def test_policy_exact_read_supply_and_scope_only_never_written(self):
        request = {"stream_ref": {"kind": "realm", "realm_id": self.fixture["identities"]["realm_id"]}, "selector": {"kind": "policy", "policy_id": self.fixture["policy"]["id"]}}
        self.validator("exact-current-state-read.schema.json", "#/$defs/exact_current_state_read_request_body").validate(request)
        request["selector"]["kind"] = "policies"
        self.assertFalse(self.validator("exact-current-state-read.schema.json", "#/$defs/exact_current_state_read_request_body").is_valid(request))

    def test_management_approval_context_is_closed(self):
        context = {
            "context_kind": "management", "management_operation": "join",
            "effective_scope": self.fixture["device_request"]["metadata"]["effective_scope"],
            "expected_commit_id": "ak:stream_commit:" + "A" * 44,
            "issued_at": "2026-12-16T00:00:00.000Z",
            "expires_at": "2026-12-16T12:00:00.000Z",
        }
        validator = self.validator("approval-signature.schema.json", "#/$defs/approval_context")
        validator.validate(context)
        self.assertFalse(validator.is_valid({**context, "management_operation": "deliver"}))
        self.assertFalse(validator.is_valid({**context, "approved": True}))
        self.assertFalse(validator.is_valid({**context, "request_id": "ak:request:01904100-0000-7000-8000-000000000019"}))

    def test_registered_approval_operation_targets_and_contexts_are_closed(self):
        schema = json.loads((ART / "schemas/approval-signature.schema.json").read_text(encoding="utf-8"))
        contexts = {row["properties"]["context_kind"]["const"] for row in schema["$defs"]["approval_context"]["oneOf"]}
        self.assertEqual(contexts, {"grant", "realm_governance", "list_wip", "management"})
        eligibility = self.catalog["capability_action_registry"]["approval_requirement_eligibility"]
        carriers = {row["carrier_id"]: row for row in eligibility["carriers"]}
        projected = {row["operation"] for row in carriers.values() if "operation" in row["allowed_target_kinds"]}
        self.assertEqual(set(schema["x-arkret-operation-target-carrier-operations"]), projected)
        fixture = json.loads((ART / "fixtures/approval-signature-kat-fixture.json").read_text(encoding="utf-8"))
        candidate = copy.deepcopy(fixture["vectors"][0]["approval_signature"])
        # These mutations exercise target shape; proof validity is checked
        # independently by the approval KAT against the unchanged original.
        candidate["input"]["approval_target"] = {"target_kind": "operation"}
        validator = self.validator("approval-signature.schema.json", "#/$defs/approval_signature_input")
        candidate = candidate["input"]
        for operation in projected:
            candidate["operation"] = operation
            validator.validate(candidate)
        candidate["operation"] = "ak.self.management_review.command.decide.v1"
        self.assertFalse(validator.is_valid(candidate))
        candidate["approval_context"] = {"context_kind": "proposal"}
        self.assertFalse(validator.is_valid(candidate))
        for override in eligibility["action_overrides"]:
            carrier = carriers[override["carrier_id"]]
            if override["action"] in {"ak.applet.bot.provision", "ak.realm.ghost.create"}:
                self.assertEqual(override["eligibility_kind"], "event_submission_carrier")
                self.assertEqual(carrier["carrier_id"], "event_admission_submission.approval_signatures")
                self.assertIn("event", carrier["allowed_target_kinds"])
                self.assertEqual(override["approver_capability_action"], "ak.realm.admin")
                continue
            self.assertEqual(override["eligibility_kind"], "registered_operation_carrier")
            self.assertEqual(carrier["allowed_target_kinds"], ["operation"])
            request = carrier["request_schema_ref"].split("#/", 1)
            document = json.loads((ART / request[0]).read_text(encoding="utf-8"))
            body = document
            for component in request[1].split("/"):
                body = body[component]
            self.assertIn(carrier["carrier_field"], body["properties"])
            self.assertFalse(body["additionalProperties"])

    def test_join_review_targets_registered_membership_events(self):
        actions = {row["action"]: row for row in self.catalog["capability_action_registry"]["actions"]}
        self.assertEqual(actions["ak.applet.join"]["target_event_kinds"], ["ak.member.state"])
        self.assertEqual(actions["ak.applet.join"]["required_evaluator_checks"], ["applet_managed_self_join"])
        def admits(action, kind):
            return kind in actions[action]["target_event_kinds"]

        self.assertTrue(admits("ak.applet.join", "ak.member.state"))
        self.assertFalse(admits("ak.applet.join", "ak.actor_profile.create"))
        self.assertNotIn("management_review", " ".join(
            op["operation"] for op in self.catalog["operation_registry"]["operations"]
        ))

    def test_first_device_and_service_child_have_a_real_transport_carrier(self):
        operations = {o["operation"]: o for o in self.catalog["operation_registry"]["operations"]}
        submission = operations["ak.self.events.command.submit.v1"]
        self.assertEqual(submission["auth_requirements"]["service_signature"]["signature_scenario_id"],
                         "ak.http_signature.scenario.service_to_service.v1")
        self.assertIn("managed_device_signature", submission["auth_requirements"])
        api = yaml.safe_load((ART / "openapi/arkret-service-api.openapi.yaml").read_text(encoding="utf-8"))
        schemes = api["components"]["securitySchemes"]
        self.assertEqual(schemes["ManagedDeviceMetadata"]["name"], "Arkret-Managed-Device")
        for path in api["paths"].values():
            for method, operation in path.items():
                if method not in {"get", "post", "put", "patch", "delete", "head", "query"}:
                    continue
                for group in operation.get("security", []):
                    self.assertTrue(set(group).issubset(schemes), group)
        groups = api["paths"]["/_arkret/self/events"]["post"]["security"]
        self.assertTrue(any("SourceServiceId" in group and "ManagedDeviceMetadata" not in group for group in groups))
        self.assertTrue(any("ManagedDeviceMetadata" in group and "SourceServiceId" not in group for group in groups))

    def test_device_allowlist_content_supply_and_no_admin_recovery(self):
        contract = json.loads((ART / "registry/applet-managed-authority-registry.json").read_text(encoding="utf-8"))
        allowed = contract["device_authentication"]["operations"]
        for operation in ["ak.self.keys.keypackages.command.upload.v1", "ak.self.keys.keypackage_claim.read.resolve.v1",
                          "ak.self.keys.keypackages.command.consume.v1", "ak.self.device_messages.read.list.v1",
                          "ak.self.device_messages.command.ack.v1", "ak.self.mls.group_state_material.read.resolve.v1",
                          "ak.self.blob.resource.get.v1", "ak.self.events.command.submit.v1"]:
            self.assertIn(operation, allowed)
        self.assertFalse(any(op.startswith("ak.self.keys.backup.") for op in allowed))
        self.assertNotIn("ak.self.keys.backup.command.erase.v1", allowed)
        self.assertNotIn("ak.self.keys.backup.delete_challenge.command.issue.v1", allowed)
        self.assertEqual(contract["personal_agent_source"], "owned_agent")
        self.assertFalse(contract["creation_scope_revoke_is_global_device_revoke"])

if __name__ == "__main__":
    unittest.main()
