from __future__ import annotations

import sys
import unittest


# --- Suite section: test_self_signer_result_schema ---
"""Unified self signing keys preserve distinct peer and historical contracts."""
import copy
import json
import unittest
from pathlib import Path
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = ROOT / "spec/v1/artifacts/schemas"

class SelfSignerResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.documents = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.json")}
        cls.registry = Registry().with_resources((x["$id"], Resource.from_contents(x)) for x in cls.documents.values())

    def validator(self, name, file="signer-key-operations.schema.json"):
        return Draft202012Validator({"$ref": self.documents[file]["$id"] + "#/$defs/" + name}, registry=self.registry)

    def committed_ref(self, event_id="ak:event:ARf0hBMoVkQqflOWgdkxNzM3DDLeIZcTJgfcuk16MrSh", position=12):
        return {
            "event_id": event_id,
            "commit_id": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
            "stream_ref": {"kind": "realm", "realm_id": "ak:realm:AZocxLUuB-7lfxVbVJzNCcxSEn-aDa07Di6MnigFwGfd"},
            "stream_position": position,
        }

    def key(self):
        return {
            "public_key_base64url": "A" * 43,
            "authorization_ref": self.committed_ref(
                "ak:event:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g", 7
            ),
            "revision_anchor": {
                "commit_id": "ak:stream_commit:AQPhm6Di_JMyu-JM932ww_EvyQU0dIIEO2ykFmYb9nD5",
                "stream_position": 15,
            },
            "governance_generation": "4",
        }

    def request(self, mode="current_admission", sender="agent"):
        actor = {"kind": "account", "account_id": {"principal_id": "ak:did_core:web:alice.example", "station_id": "ak:did_core:web:station.example"}}
        selector = {"verification_mode": mode, "sender_kind": sender, "actor": actor, "verification_method": "did:web:alice.example#runtime"}
        if sender == "account_device":
            selector["device_id"] = "ak:device:01964137-0000-7000-8000-000000000001"
            selector["verification_method"] = "did:web:alice.example#" + selector["device_id"]
        if mode == "historical_event":
            ref = self.committed_ref()
            selector["committed_event_ref"] = {
                "event_id": ref["event_id"],
                "commit_id": ref["commit_id"],
                "stream_position": ref["stream_position"],
            }
        return {"request_id": "ak:request:01964137-0000-7000-8000-000000000001", "stream_ref": self.committed_ref()["stream_ref"], "queries": [selector]}

    def test_all_four_modes_are_closed_and_receiver_is_not_selectable(self):
        for mode in ["current_admission", "historical_event"]:
            for sender in ["account_device", "agent"]:
                request = self.request(mode, sender)
                self.validator("query_request_body").validate(request)
                request["queries"][0]["receiver_id"] = "ak:did_core:web:third.example"
                self.assertFalse(self.validator("query_request_body").is_valid(request))

    def test_device_requires_actual_device_and_method(self):
        request = self.request("historical_event", "account_device")
        for field in ["device_id", "verification_method", "actor", "committed_event_ref"]:
            changed = copy.deepcopy(request)
            del changed["queries"][0][field]
            self.assertFalse(self.validator("query_request_body").is_valid(changed))

    def test_self_query_is_bounded_at_64_selectors(self):
        request = self.request()
        prototype = request["queries"][0]
        request["queries"] = []
        for index in range(64):
            selector = copy.deepcopy(prototype)
            selector["verification_method"] += str(index)
            request["queries"].append(selector)
        self.validator("query_request_body").validate(request)
        request["queries"].append(prototype)
        self.assertFalse(self.validator("query_request_body").is_valid(request))

    def test_historical_device_requires_independent_authorization_and_revision(self):
        selector = self.request("historical_event", "account_device")["queries"][0]
        result = {"endpoint_bundle_ref": "ak:endpoint_bundle:ARERERERERERERERERERERERERERERERERERERERERER", "principal_kind": "account", "status": "resolved", "key": self.key(), "accepted_at": "2026-09-10T00:00:00.000Z"}
        validator = self.validator("historical_account_device_signer_key_resolution")
        validator.validate(result)
        self.assertNotEqual(result["key"]["authorization_ref"], selector["committed_event_ref"])
        for field in ["authorization_ref", "revision_anchor", "governance_generation"]:
            changed = copy.deepcopy(result)
            del changed["key"][field]
            self.assertFalse(validator.is_valid(changed))
        result["signer_evidence_ref"] = "ak:signer_evidence:Aaqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
        self.assertFalse(validator.is_valid(result))

    def test_historical_agent_retains_independent_authorization_coordinate(self):
        selector = self.request("historical_event")["queries"][0]
        result = {"endpoint_bundle_ref": "ak:endpoint_bundle:ARERERERERERERERERERERERERERERERERERERERERER", "principal_kind": "agent", "status": "resolved", "key": self.key(), "accepted_at": "2026-09-10T00:00:00.000Z"}
        validator = self.validator("historical_agent_signer_key_resolution")
        validator.validate(result)
        del result["key"]["authorization_ref"]
        self.assertFalse(validator.is_valid(result))

    def test_bare_event_id_is_not_a_historical_coordinate(self):
        request = self.request("historical_event")
        selector = request["queries"][0]
        selector["event_id"] = selector.pop("committed_event_ref")["event_id"]
        self.assertFalse(self.validator("query_request_body").is_valid(request))

    def test_current_selector_rejects_a_committed_coordinate(self):
        request = self.request()
        request["queries"][0]["committed_event_ref"] = self.committed_ref()
        self.assertFalse(self.validator("query_request_body").is_valid(request))

    def test_human_current_requires_bundle_and_cannot_cross_branches(self):
        selector = self.request("current_admission", "account_device")["queries"][0]
        result = {"endpoint_bundle_ref": "ak:endpoint_bundle:ARERERERERERERERERERERERERERERERERERERERERER", "principal_kind": "current_device", "status": "resolved", "key": {"public_key_base64url": "A" * 43}}
        self.validator("current_signer_key_resolution").validate(result)
        bare = dict(result)
        del bare["endpoint_bundle_ref"]
        self.assertFalse(self.validator("current_signer_key_resolution").is_valid(bare))
        for field, value in self.key().items():
            if field == "public_key_base64url":
                continue
            changed = copy.deepcopy(result)
            changed["key"][field] = value
            self.assertFalse(self.validator("current_signer_key_resolution").is_valid(changed))
        for mode, sender in [("current_admission", "agent"), ("historical_event", "agent"), ("historical_event", "account_device")]:
            changed = copy.deepcopy(result)
            changed["selector"] = self.request(mode, sender)["queries"][0]
            if mode == "historical_event":
                changed["accepted_at"] = "2026-09-10T00:00:00.000Z"
            fragment = "current_signer_key_resolution" if mode == "current_admission" else "historical_" + sender + "_signer_key_resolution"
            self.assertFalse(self.validator(fragment).is_valid(changed))

    def test_contact_endpoint_is_closed_and_only_for_accepted_humans(self):
        row = {"peer": {"kind": "human", "account_id": self.request()["queries"][0]["actor"]["account_id"]},
               "state": "accepted", "granted_to_peer_scopes": [], "granted_by_peer_scopes": [], "bidirectional_scopes": [],
               "next_prepare_input": {"contact_round_digest": "sha256:" + "1" * 64, "revision": 2,
                                      "predecessor_event_id": self.committed_ref()["event_id"]},
               "peer_endpoint": {"contact_event_id": self.committed_ref()["event_id"],
                                 "device_id": "ak:device:01964137-0000-7000-8000-000000000001"}}
        validator = self.validator("contact_view", "contact-operations.schema.json")
        validator.validate(row)
        for field in ["contact_event_id", "device_id"]:
            changed = copy.deepcopy(row)
            del changed["peer_endpoint"][field]
            self.assertFalse(validator.is_valid(changed))
        changed = copy.deepcopy(row)
        changed["peer_endpoint"]["authorization_ref"] = self.committed_ref()
        self.assertFalse(validator.is_valid(changed))
        for state in ["pending_outgoing", "pending_incoming", "rejected", "expired", "tombstoned"]:
            changed = copy.deepcopy(row)
            changed["state"] = state
            del changed["next_prepare_input"]
            changed["request_event_id"] = self.committed_ref()["event_id"]
            self.assertFalse(validator.is_valid(changed))

    def test_no_sync_bundle_on_the_subscribe_frame(self):
        self.assertNotIn("agent_signer_evidence_bundle", self.documents["account-subscribe-frame.schema.json"]["properties"])


# --- Suite section: check_mls_creator_bootstrap_transaction_lint ---
"""Mutation tests for creator MLS transaction boundaries."""


import copy
import sys
import unittest
from pathlib import Path

CHECK_MLS_CREATOR_BOOTSTRAP_TRANSACTION_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(CHECK_MLS_CREATOR_BOOTSTRAP_TRANSACTION_LINT_ROOT))

from tools.artifact_lint import fixtures as lint_fixtures

REGISTRY_PATH = lint_fixtures.MLS_CREATOR_BOOTSTRAP_REGISTRY_PATH.resolve()
FIXTURE_PATH = lint_fixtures.MLS_CREATOR_BOOTSTRAP_FIXTURE_PATH.resolve()


class MlsCreatorBootstrapTransactionLintTest(unittest.TestCase):
    def _run(self, *, mutate_registry=None, mutate_fixture=None, mutate_contract=None, mutate_schema=None) -> list[str]:
        original_load_json = lint_fixtures.load_json
        overrides: dict[Path, object] = {}

        def snapshot(path: Path, mutate) -> None:
            document = copy.deepcopy(original_load_json(lint_fixtures.Lint(), path))
            mutate(document)
            overrides[path] = document

        if mutate_registry is not None:
            snapshot(REGISTRY_PATH, mutate_registry)
        if mutate_fixture is not None:
            snapshot(FIXTURE_PATH, mutate_fixture)
        if mutate_contract is not None:
            snapshot((lint_fixtures.ARTIFACTS / "registry" / "contract-registry.json").resolve(), mutate_contract)
        if mutate_schema is not None:
            snapshot((lint_fixtures.ARTIFACTS / "schemas" / "event-payload.schema.json").resolve(), mutate_schema)

        def load_json_with_overrides(lint, path):
            resolved = path.resolve()
            if resolved in overrides:
                return overrides[resolved]
            return original_load_json(lint, path)

        lint_fixtures.load_json = load_json_with_overrides
        try:
            lint = lint_fixtures.Lint()
            lint_fixtures.check_mls_creator_bootstrap_transaction(lint)
            return lint.errors
        finally:
            lint_fixtures.load_json = original_load_json

    def test_committed_tree_passes(self) -> None:
        self.assertEqual(self._run(), [])

    def test_invalid_clock_cannot_be_accepted_winner(self) -> None:
        def mutate(fixture):
            fixture["timestamp_gate_cases"][1]["expected"]["timestamp_eligible_as_accepted_winner"] = True
        self.assertTrue(any("does not recompute" in e for e in self._run(mutate_fixture=mutate)))

    def test_invalid_clock_cannot_write_accepted_effects(self) -> None:
        def mutate(fixture):
            fixture["timestamp_gate_cases"][1]["expected"]["mismatch_accepted_effects"] = ["public_blob", "genesis_slot"]
        self.assertTrue(any("does not recompute" in e for e in self._run(mutate_fixture=mutate)))

    def test_duplicate_payload_clock_is_forbidden(self) -> None:
        def mutate(fixture):
            fixture["timestamp_gate_cases"][0]["event"]["payload"]["created_at"] = "2026-10-02T12:41:42.286Z"
        self.assertTrue(any("does not recompute" in e for e in self._run(mutate_fixture=mutate)))

    def test_timestamp_all_scopes_and_presence_cases_are_required(self) -> None:
        for index in range(9):
            with self.subTest(index=index):
                errors = self._run(mutate_fixture=lambda f: f["timestamp_gate_cases"].pop(index))
                self.assertTrue(any("every scope" in e for e in errors))

    def test_timestamp_contract_cannot_introduce_tolerance(self) -> None:
        def mutate(catalog):
            row = next(r for r in catalog["event_kind_registry"]["event_kinds"] if r["event_kind"] == "ak.mls.genesis")
            row["genesis_timestamp_contract"]["comparison"] = "one_millisecond_tolerance"
        self.assertTrue(any("one signed clock" in e for e in self._run(mutate_contract=mutate)))

    def test_timestamp_schema_annotation_cannot_drift(self) -> None:
        def mutate(schema):
            del schema["$defs"]["mls_genesis_payload"]["x-arkret-genesis-timestamp-contract"]
        self.assertTrue(any("schema annotation" in e for e in self._run(mutate_schema=mutate)))

    def test_missing_post_commit_crash_case(self) -> None:
        self.assertTrue(self._run(mutate_fixture=lambda f: f["crash_cases"].pop()))

    def test_staging_requires_replay_material(self) -> None:
        self.assertTrue(self._run(mutate_registry=lambda r: r["states"][0]["required_durable_fields"].pop()))

    def test_winner_resolution_is_required(self) -> None:
        self.assertTrue(self._run(mutate_registry=lambda r: r["transitions"].pop(3)))


# --- Suite section: test_direct_conversation_binding_family ---
"""Mutation regressions for the one immutable confirmation and peer contract."""

import json
import unittest
from pathlib import Path

from tools.artifact_lint.safety import contract_errors, direct_governance_errors

TEST_DIRECT_CONVERSATION_BINDING_FAMILY_A = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def test_direct_conversation_binding_family_load(path):
    return json.loads((TEST_DIRECT_CONVERSATION_BINDING_FAMILY_A / path).read_text(encoding="utf-8"))


class DirectConversationBindingFamilyTest(unittest.TestCase):
    def setUp(self):
        self.c = test_direct_conversation_binding_family_load("registry/contract-registry.json")
        self.o = test_direct_conversation_binding_family_load("schemas/consent-operations.schema.json")
        self.t = test_direct_conversation_binding_family_load("schemas/current-state.schema.json")

    def errors(self):
        return contract_errors(self.c, self.o, self.t)

    def test_contract(self):
        self.assertEqual(self.errors(), [])

    def test_endorsement_array_rejected(self):
        self.t["$defs"]["current_direct_conversation_binding"]["properties"]["value"] = {"required": ["endorsements"]}
        self.assertTrue(self.errors())

    def test_replacement_guard_cannot_be_weakened(self):
        self.c["event_kind_registry"]["direct_conversation_binding_contract"]["replacement_allowed"] = True
        self.assertTrue(self.errors())

    def test_scope_filtered_edit_rejected(self):
        self.o["$defs"]["consent_current_read_request_body"]["properties"]["consent_scope"] = {}
        self.assertTrue(self.errors())

    def test_guessed_supply_operation_rejected(self):
        self.c["message_authoring_contract"]["input_supply"][0]["source_operations"] = ["ak.self.messages.read.context.v1"]
        self.assertTrue(self.errors())

    def test_missing_sidecar_branch_rejected(self):
        self.c["message_authoring_contract"]["branches"] = [
            row for row in self.c["message_authoring_contract"]["branches"] if row["kind"] != "sidecar"]
        self.assertTrue(self.errors())

    def test_governance_policy_is_not_optional_or_mutable(self):
        policy = self.c["event_kind_registry"]["direct_conversation_binding_contract"]["governance_station_policy"]
        for field, replacement in [("mutable", True), ("governance_generation", 1),
                                   ("binding_source", "current_profile"),
                                   ("rejected_stages", ["change_admission"]),
                                   ("public_generation_zero_authority_bundle", "not_found"),
                                   ("per_message_online_probe_required", True)]:
            original = policy[field]
            policy[field] = replacement
            self.assertTrue(self.errors(), field)
            policy[field] = original

    def test_governance_schema_and_profile_fences(self):
        bundle = test_direct_conversation_binding_family_load("schemas/realm-authority-bundle.schema.json")
        handoff = test_direct_conversation_binding_family_load("schemas/authority-commit-operations.schema.json")
        profiles = test_direct_conversation_binding_family_load("profiles/conformance-profiles.json")
        check = lambda: direct_governance_errors(bundle, handoff, profiles)
        self.assertEqual(check(), [])
        original = bundle["allOf"]
        bundle["allOf"] = []
        self.assertTrue(check())
        bundle["allOf"] = original
        original = handoff["$defs"]["realm_authority_handoff_request_body"]["allOf"]
        handoff["$defs"]["realm_authority_handoff_request_body"]["allOf"] = original[:-1]
        self.assertTrue(check())
        handoff["$defs"]["realm_authority_handoff_request_body"]["allOf"] = original
        profile = profiles["profile_requirements"]["ak.profile.direct_conversation_realm.v1"]
        profile["rejected_event_kinds"].remove("ak.realm.governance_station.change")
        self.assertTrue(check())
        profile["rejected_event_kinds"].append("ak.realm.governance_station.change")
        profile["root_owner_mask"]["stable_phase"]["allowed_root_control_actions"].append("ak.realm.governance_station.change")
        self.assertTrue(check())

    def test_governance_qualification_cannot_run_after_profile(self):
        gate = self.c["operation_registry"]["direct_conversation_admission_mappings"]["governance_station_qualification"]
        gate["stage"] = "after_profile_admission"
        self.assertTrue(self.errors())
        del self.c["operation_registry"]["direct_conversation_admission_mappings"]["governance_station_qualification"]
        self.assertTrue(self.errors())

    def test_direct_governance_cases_are_restrictions_not_live_credit(self):
        rows = test_direct_conversation_binding_family_load("fixtures/protocol-simplification-fixture.json")["direct_governance_cases"]
        self.assertEqual(len(rows), 10)
        for row in rows:
            allowed = row["genesis_purpose"] != "direct_conversation" or (
                row["current_station"] == row["genesis_station"]
                and int(row["current_generation"]) == 0 and row["transitions"] == 0
                and row["operation"] in {"current", "deployment_update", "historical_read"})
            self.assertEqual(allowed, row["expected"], row["name"])


# --- Suite section: test_event_submit_idempotency_gate ---
"""Mutation tests for Event-submit full-body replay across endpoint unions."""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_EVENT_SUBMIT_IDEMPOTENCY_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_EVENT_SUBMIT_IDEMPOTENCY_GATE_ROOT))

from tools.artifact_lint import bindings as _event_idemp_gate
from tools.artifact_lint.core import Lint


def test_event_submit_idempotency_gate_read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class EventSubmitIdempotencyGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.documents = {_event_idemp_gate.CONTRACT.resolve(): test_event_submit_idempotency_gate_read(_event_idemp_gate.CONTRACT)}
        self.prose = _event_idemp_gate.PROSE.read_text(encoding="utf-8")

    def run_gate(self, mutate=None, prose_mutate=None) -> list[str]:
        documents = copy.deepcopy(self.documents)
        prose = self.prose
        if mutate is not None:
            mutate(documents)
        if prose_mutate is not None:
            prose = prose_mutate(prose)
        original_json = _event_idemp_gate.load_json
        original_text = _event_idemp_gate.read_text

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            resolved = Path(path).resolve()
            return documents.get(resolved) if resolved in documents else original_json(lint, path)

        def read_text(path):  # type: ignore[no-untyped-def]
            return prose if Path(path).resolve() == _event_idemp_gate.PROSE.resolve() else original_text(path)

        _event_idemp_gate.load_json = load_json
        _event_idemp_gate.read_text = read_text
        try:
            lint = Lint()
            _event_idemp_gate.check_event_submit_idempotency(lint)
            return lint.errors
        finally:
            _event_idemp_gate.load_json = original_json
            _event_idemp_gate.read_text = original_text

    def assert_red(self, mutate=None, marker: str = "", prose_mutate=None) -> None:
        errors = self.run_gate(mutate, prose_mutate)
        self.assertTrue(any(marker in error for error in errors), errors)

    def operation(self, documents: dict, operation_id: str) -> dict:
        rows = documents[_event_idemp_gate.CONTRACT.resolve()]["operation_registry"]["operations"]
        return _event_idemp_gate._find(rows, "operation", operation_id)

    def test_complete_contract_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_self_submit_cannot_be_protocol_sequence(self) -> None:
        def mutate(documents: dict) -> None:
            self.operation(documents, "ak.self.events.command.submit.v1")["idempotency_mechanism"] = "protocol_sequence"

        self.assert_red(mutate, "canonical_hash/full_body/retry_safe=true")

    def test_peer_submit_cannot_hash_only_event_pointer(self) -> None:
        def mutate(documents: dict) -> None:
            self.operation(documents, "ak.peer.events.command.submit.v1")["canonical_hash_input"] = "/event"

        self.assert_red(mutate, "canonical_hash/full_body/retry_safe=true")

    def test_peer_submit_must_remain_retry_safe(self) -> None:
        def mutate(documents: dict) -> None:
            self.operation(documents, "ak.peer.events.command.submit.v1")["retry_safe"] = False

        self.assert_red(mutate, "canonical_hash/full_body/retry_safe=true")

    def test_prose_cannot_restore_protocol_sequence_claim(self) -> None:
        self.assert_red(
            marker="obsolete claim",
            prose_mutate=lambda prose: prose + "\n两项虽登记为 `protocol_sequence`。\n",
        )

    def test_prose_requires_item_scoped_retry(self) -> None:
        self.assert_red(
            marker="normative prose omits",
            prose_mutate=lambda prose: prose.replace(
                "仅重组未终结且仍有权的原项",
                "当前登记 schema 允许逐项求差",
            ),
        )

    def test_prose_cannot_turn_idempotency_rule_into_peer_shape_adjudication(self) -> None:
        self.assert_red(
            marker="normative prose omits",
            prose_mutate=lambda prose: prose.replace("返回原 branch outcome 或等价幂等结果", "允许重新求值"),
        )

    def test_runner_invokes_gate(self) -> None:
        source = (TEST_EVENT_SUBMIT_IDEMPOTENCY_GATE_ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8")
        self.assertIn("check_event_submit_idempotency(lint)", source)


# --- Suite section: test_keypackage_claim_scope_binding ---
"""Prove exact pending-claim target binding without asserting native admission."""
from copy import deepcopy
import base64
import json
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.artifact_lint.core import ARTIFACTS
from tools.generators.generate_mimi_key_material_fixture import jcs
from tools.generators.lib.mls_scope import canonical_mls_group_id, verify_claim_scope


class KeypackageClaimScopeBindingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lifecycle = json.loads((ARTIFACTS / "fixtures/keypackage-lifecycle-fixture.json").read_text(encoding="utf-8"))
        cls.schema = json.loads((ARTIFACTS / "schemas/keypackage-operations.schema.json").read_text(encoding="utf-8"))
        docs = [json.loads(p.read_text(encoding="utf-8")) for p in (ARTIFACTS / "schemas").glob("*.json")]
        cls.registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)

    def request(self):
        return deepcopy(self.lifecycle["schema_validation_cases"][0]["instance"])

    def validator(self, name):
        return Draft202012Validator({"$ref": self.schema["$id"] + "#/$defs/" + name}, registry=self.registry)

    def test_both_signed_carriers_require_closed_executable_scope(self):
        for name, body in [("keypackages_claim_request_body", self.request()),
                           ("peer_keypackages_claim_fields", deepcopy(self.lifecycle["unsigned_selector_transcripts"][0]["unsigned_request"]))]:
            validator = self.validator(name)
            self.assertEqual(list(validator.iter_errors(body)), [])
            for scope in [None, {"kind": "realm_genesis"}, {"kind": "realm_control", "realm_id": body["intended_scope"]["realm_id"]},
                          {"kind": "realm", "realm_id": body["intended_scope"]["realm_id"], "extra": True}]:
                changed = deepcopy(body)
                changed["intended_scope"] = scope
                self.assertTrue(list(validator.iter_errors(changed)), (name, scope))
            del body["intended_scope"]
            self.assertTrue(list(validator.iter_errors(body)), name)

    def test_pending_realm_and_sidecar_targets_remain_exact_without_welcome(self):
        request = self.request()
        realm = request["intended_scope"]["realm_id"]
        scopes = [{"kind": "realm", "realm_id": realm},
                  {"kind": "realm", "realm_id": "ak:realm:" + "B" * 44}]
        groups = set()
        for scope in scopes:
            request["intended_scope"] = scope
            request["mls_group_id"] = canonical_mls_group_id(scope)
            self.assertEqual(list(self.validator("keypackages_claim_request_body").iter_errors(request)), [])
            verify_claim_scope(request)
            groups.add(request["mls_group_id"])
        self.assertEqual(len(groups), 2)

    def test_wrong_realm_group_missing_or_changed_scope_fails(self):
        original = self.request()
        verify_claim_scope(original)
        for changed in [
            {**original, "mls_group_id": "A" * 43},
            {**original, "intended_scope": None},
            {**original, "intended_scope": {"kind": "realm_genesis"}},
            {key: value for key, value in original.items() if key != "intended_scope"},
        ]:
            with self.assertRaises(ValueError):
                verify_claim_scope(changed)

    def test_direct_uses_original_realm_scope(self):
        request = self.request()
        request["claim_kind"] = "direct_conversation"
        request["strand_id"] = request["intended_scope"]["realm_id"].replace("ak:realm:", "ak:strand:")
        request["pair_key"] = "sha256:" + "11" * 32
        request["last_resort_allowed"] = False
        self.assertEqual(list(self.validator("keypackages_claim_request_body").iter_errors(request)), [])
        verify_claim_scope(request)
        request["intended_scope"] = {"kind": "sidecar",
                                      "sidecar_id": request["intended_scope"]["realm_id"].replace("ak:realm:", "ak:sidecar:")}
        with self.assertRaises(ValueError):
            canonical_mls_group_id(request["intended_scope"])
        self.assertTrue(list(self.validator("keypackages_claim_request_body").iter_errors(request)))
        with self.assertRaises(ValueError):
            verify_claim_scope(request)

    def test_consistent_scope_and_group_rebinding_still_breaks_original_signature(self):
        f = json.loads((ARTIFACTS / "fixtures/mimi-key-material-claim-fixture.json").read_text(encoding="utf-8"))
        request = f["request"]
        auth = request["requester_authorization"]
        transcript = {"authorization": {k: v for k, v in auth.items() if k not in ("kind", "signature")},
                      "request": {k: v for k, v in request.items() if k not in ("requester_authorization", "service_binding")},
                      "service_binding": request["service_binding"]}
        def unb64(value):
            return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        key = Ed25519PublicKey.from_public_bytes(unb64(f["participant_public_key"]))
        signature = unb64(auth["signature"]["signature"])
        domain = b"ak.keypackage.peer_claim_authorization.v1\n"
        key.verify(signature, domain + jcs(transcript))
        changed = deepcopy(transcript)
        changed["request"]["intended_scope"] = {"kind": "realm", "realm_id": "ak:realm:" + "B" * 44}
        changed["request"]["mls_group_id"] = canonical_mls_group_id(changed["request"]["intended_scope"])
        verify_claim_scope(changed["request"])
        with self.assertRaises(InvalidSignature):
            key.verify(signature, domain + jcs(changed))

    def test_target_membership_commit_id_and_claim_attestation_binding(self):
        commit_id = "ak:stream_commit:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ape"
        for name, body in [
            ("keypackages_claim_request_body", self.request()),
            ("peer_keypackages_claim_fields", deepcopy(self.lifecycle["unsigned_selector_transcripts"][0]["unsigned_request"])),
        ]:
            body["target_membership_commit_id"] = commit_id
            self.assertEqual(list(self.validator(name).iter_errors(body)), [], name)
            bad = deepcopy(body)
            bad["target_membership_commit_id"] = "ak:event:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ape"
            self.assertTrue(list(self.validator(name).iter_errors(bad)), name)

        roster_fixture = json.loads((ARTIFACTS / "fixtures/mls-roster-client-roles-fixture.json").read_text(encoding="utf-8"))
        attestation = deepcopy(roster_fixture["signature_binding_kat"]["claim_attestation"])
        self.assertEqual(list(self.validator("keypackage_claim_attestation").iter_errors(attestation)), [])
        del attestation["target_membership_commit_id"]
        self.assertEqual(list(self.validator("keypackage_claim_attestation").iter_errors(attestation)), [])
        attestation["target_membership_commit_id"] = "not-a-stream-commit"
        self.assertTrue(list(self.validator("keypackage_claim_attestation").iter_errors(attestation)))


# --- Suite section: test_keypackage_write_transcript_lint ---
"""Mutation tests for the KeyPackage write transcript contract gate."""


import copy
import base64
import json
import sys
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TEST_KEYPACKAGE_WRITE_TRANSCRIPT_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_KEYPACKAGE_WRITE_TRANSCRIPT_LINT_ROOT))

from tools.artifact_lint import fixtures as lint_artifacts
from tools.generators.regenerate_keypackage_write_transcript_fixture import rebuild

TEST_KEYPACKAGE_WRITE_TRANSCRIPT_LINT_FIXTURE = TEST_KEYPACKAGE_WRITE_TRANSCRIPT_LINT_ROOT / "spec" / "v1" / "artifacts" / "fixtures" / "keypackage-write-transcript-fixture.json"


class KeyPackageWriteTranscriptLintTest(unittest.TestCase):
    def _lint_mutation(self, mutate) -> list[str]:
        original_load_json = lint_artifacts.load_json
        fixture = original_load_json(lint_artifacts.Lint(), TEST_KEYPACKAGE_WRITE_TRANSCRIPT_LINT_FIXTURE)
        mutated = copy.deepcopy(fixture)
        mutate(mutated)

        def load_json_with_mutation(lint, path):
            if path.resolve() == TEST_KEYPACKAGE_WRITE_TRANSCRIPT_LINT_FIXTURE.resolve():
                return mutated
            return original_load_json(lint, path)

        lint_artifacts.load_json = load_json_with_mutation
        try:
            lint = lint_artifacts.Lint()
            lint_artifacts.check_keypackage_write_transcript_fixture(lint)
            return lint.errors
        finally:
            lint_artifacts.load_json = original_load_json

    @staticmethod
    def _case(fixture, name):
        return next(case for case in fixture["cases"] if case["case_id"] == name)

    @staticmethod
    def _resign(fixture, case) -> None:
        canonical = lint_artifacts.canonical_json(case["unsigned_request"])
        signing_input = (case["domain"] + canonical).encode("utf-8")
        seed_text = fixture["test_key"]["private_key_seed"]
        seed = base64.urlsafe_b64decode(seed_text + "=" * (-len(seed_text) % 4))
        signature = Ed25519PrivateKey.from_private_bytes(seed).sign(signing_input)
        case["canonical_jcs"] = canonical
        case["signing_input_base64url"] = base64.urlsafe_b64encode(signing_input).rstrip(b"=").decode("ascii")
        case["signature"] = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")

    def test_unmodified_fixture_passes(self) -> None:
        lint = lint_artifacts.Lint()
        lint_artifacts.check_keypackage_write_transcript_fixture(lint)
        self.assertEqual(lint.errors, [])

    def test_removed_owner_field_fails_schema(self) -> None:
        def mutate(fixture):
            case = self._case(fixture, "revoke_with_reason")
            case["unsigned_request"]["owner_account_id"] = {
                "principal_id": "ak:did_core:did:webvh:z6mkfixtureagentexample:agent.example",
                "station_id": "ak:did_core:did:webvh:z6mkfixtureps:ps.example",
            }

        errors = self._lint_mutation(mutate)
        self.assertTrue(
            any(
                "owner_account_id" in error and "Additional properties" in error
                for error in errors
            ),
            errors,
        )
        self.assertFalse(any("canonical_jcs" in error or "does not verify" in error for error in errors), errors)

    def test_did_in_nested_recipient_core_field_fails_schema(self) -> None:
        def mutate(fixture):
            case = self._case(fixture, "consume_single_claim")
            receipt = case["unsigned_request"]
            receipt["recipient_actor_id"]["account_id"]["principal_id"] = (
                "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
            )
            self._resign(fixture, case)

        errors = self._lint_mutation(mutate)
        self.assertTrue(
            any(
                "recipient_actor_id" in error and "not valid" in error
                for error in errors
            ),
            errors,
        )
        self.assertFalse(any("canonical_jcs" in error or "does not verify" in error for error in errors), errors)

    def test_case_cannot_switch_operation(self) -> None:
        def mutate(fixture):
            case = self._case(fixture, "consume_single_claim")
            case["operation"] = "ak.self.keys.keypackages.command.revoke.v1"
            case["domain"] = case["operation"] + "\n"
            self._resign(fixture, case)

        errors = self._lint_mutation(mutate)
        self.assertTrue(any("registered transcript operation" in error for error in errors), errors)

    def test_private_seed_must_derive_public_key(self) -> None:
        def mutate(fixture):
            fixture["test_key"]["private_key_seed"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

        errors = self._lint_mutation(mutate)
        self.assertTrue(any("does not derive" in error for error in errors), errors)

    def test_stale_canonical_jcs_fails(self) -> None:
        def mutate(fixture):
            self._case(fixture, "consume_single_claim")["canonical_jcs"] += " "

        errors = self._lint_mutation(mutate)
        self.assertTrue(any("canonical_jcs" in error for error in errors), errors)

    def test_stale_signing_input_fails(self) -> None:
        def mutate(fixture):
            self._case(fixture, "consume_single_claim")["signing_input_base64url"] = "AA"

        errors = self._lint_mutation(mutate)
        self.assertTrue(any("signing_input_base64url" in error for error in errors), errors)

    def test_invalid_signature_fails(self) -> None:
        def mutate(fixture):
            self._case(fixture, "consume_single_claim")["signature"] = base64.urlsafe_b64encode(
                b"\x00" * 64
            ).rstrip(b"=").decode("ascii")

        errors = self._lint_mutation(mutate)
        self.assertTrue(any("signature does not verify" in error for error in errors), errors)

    def test_regenerator_updates_invalid_case_transcript_without_repairing_signature(self) -> None:
        fixture = json.loads(TEST_KEYPACKAGE_WRITE_TRANSCRIPT_LINT_FIXTURE.read_text(encoding="utf-8"))
        case = copy.deepcopy(self._case(fixture, "consume_single_claim"))
        case["name"] = "intentionally_invalid_signature"
        case["expect_invalid_signature"] = True
        case["canonical_jcs"] = "stale"
        case["signing_input_base64url"] = "c3RhbGU"
        case["signature"] = "AA"
        fixture["negative_cases"].append(case)

        rebuilt, changed = rebuild(fixture)
        rebuilt_case = rebuilt["negative_cases"][-1]
        expected_canonical = lint_artifacts.canonical_json(case["unsigned_request"])
        expected_input = (case["domain"] + expected_canonical).encode("utf-8")

        self.assertIn(case["name"], changed)
        self.assertEqual(rebuilt_case["canonical_jcs"], expected_canonical)
        self.assertEqual(
            rebuilt_case["signing_input_base64url"],
            base64.urlsafe_b64encode(expected_input).rstrip(b"=").decode("ascii"),
        )
        self.assertEqual(rebuilt_case["signature"], "AA")


# --- Suite section: test_mls_governance_binding_closure ---
"""Single-point mutation tests for the MLS governance-binding closure gate."""


import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

TEST_MLS_GOVERNANCE_BINDING_CLOSURE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_MLS_GOVERNANCE_BINDING_CLOSURE_ROOT))

from tools.artifact_lint import fixtures as _mls_gov_gate
import tools.generators.regenerate_mls_governance_binding_fixture as generator
TEST_MLS_GOVERNANCE_BINDING_CLOSURE_FIXTURE = (_mls_gov_gate.ARTIFACTS / "fixtures/mls-governance-binding-closure-fixture.json").resolve()
FINAL = (_mls_gov_gate.ARTIFACTS / "fixtures/final-conformance-closure-fixture.json").resolve()
SCHEMA = (_mls_gov_gate.ARTIFACTS / "schemas/event-payload.schema.json").resolve()
AGENT_SCHEMA = (_mls_gov_gate.ARTIFACTS / "schemas/agent-operations.schema.json").resolve()
EXTENSIONS = (_mls_gov_gate.ARTIFACTS / "registry/mls-extension-registry.json").resolve()


class MlsGovernanceBindingClosureTest(unittest.TestCase):
    def _run(self, path: Path | None = None, mutate=None) -> list[str]:
        original = _mls_gov_gate.load_json
        overrides: dict[Path, object] = {}
        if path is not None and mutate is not None:
            value = copy.deepcopy(original(_mls_gov_gate.Lint(), path))
            mutate(value)
            overrides[path] = value

        def load_json_with_override(lint, candidate):
            return overrides.get(candidate.resolve(), original(lint, candidate))

        _mls_gov_gate.load_json = load_json_with_override
        try:
            lint = _mls_gov_gate.Lint()
            _mls_gov_gate.check_mls_governance_binding_closure_vector(lint)
            return lint.errors
        finally:
            _mls_gov_gate.load_json = original

    def test_committed_closure_passes(self) -> None:
        self.assertEqual(self._run(), [])

    def test_private_realm_uses_common_public_handshake(self):
        for field, replacement in (("commit_wire_format", "private"), ("secret_mac_verification_role", "station"),
                                   ("handshake_disclosure", "public"), ("verified_realm_purposes", ["collaboration"])):
            def mutate(value):
                value["x-arkret-public-handshake-contract"][field] = replacement
            self.assertTrue(self._run(SCHEMA, mutate))

    def test_realm_acceptance_kat_is_required(self) -> None:
        def mutate(value):
            value["cases"][0]["accepted"] = [
                sample for sample in value["cases"][0]["accepted"]
                if sample["name"] != "realm_scope_commit"
            ]

        self.assertTrue(any("realm_scope_commit" in error for error in self._run(TEST_MLS_GOVERNANCE_BINDING_CLOSURE_FIXTURE, mutate)))

    def test_accepted_bytes_are_actually_decoded(self) -> None:
        def mutate(value):
            value["cases"][0]["accepted"][0]["encoded_map_hex"] += "00"

        self.assertTrue(any("trailing_bytes" in error for error in self._run(TEST_MLS_GOVERNANCE_BINDING_CLOSURE_FIXTURE, mutate)))

    def test_each_boundary_rejection_class_is_required(self) -> None:
        def mutate(value):
            value["cases"][0]["rejection_samples"] = [
                sample for sample in value["cases"][0]["rejection_samples"]
                if sample["name"] != "resource_limit_exceeded"
            ]

        self.assertTrue(any("resource_limit_exceeded" in error for error in self._run(TEST_MLS_GOVERNANCE_BINDING_CLOSURE_FIXTURE, mutate)))

    def test_each_scope_member_rejection_class_is_required(self) -> None:
        for name in (
            "authority_stream_head_forbidden",
        ):
            with self.subTest(name=name):
                def mutate(value, name=name):
                    value["cases"][0]["rejection_samples"] = [
                        sample for sample in value["cases"][0]["rejection_samples"]
                        if sample["name"] != name
                    ]

                self.assertTrue(any(name in error for error in self._run(TEST_MLS_GOVERNANCE_BINDING_CLOSURE_FIXTURE, mutate)))

    def test_scope_member_rejection_bytes_must_break_the_named_rule(self) -> None:
        def mutate(value):
            samples = value["cases"][0]["rejection_samples"]
            accepted = next(
                item for item in value["cases"][0]["accepted"]
                if item["name"] == "sidecar_scope_commit"
            )
            removed = next(item for item in samples if item["name"] == "authority_stream_head_forbidden")
            removed["encoded_map_hex"] = accepted["encoded_map_hex"]

        self.assertTrue(any("authority_stream_head_forbidden" in error for error in self._run(TEST_MLS_GOVERNANCE_BINDING_CLOSURE_FIXTURE, mutate)))

    def test_schema_cannot_restore_the_retired_head(self) -> None:
        def mutate(value):
            value["$defs"]["mls_governance_binding"]["properties"]["authority_stream_head"] = {"type": "array"}

        self.assertTrue(any("removed reference" in error for error in self._run(SCHEMA, mutate)))

    def test_all_scopes_reject_sixth_binding_field(self):
        def mutate(value):
            value["$defs"]["mls_governance_binding"]["properties"]["extra"] = {"type": "string"}
        self.assertTrue(self._run(SCHEMA, mutate))

    def test_decoder_limits_must_match_the_gate(self) -> None:
        def mutate(value):
            value["cases"][0]["resource_limits"]["maximum_collection_items"] = 65

        self.assertTrue(any("resource_limits" in error for error in self._run(TEST_MLS_GOVERNANCE_BINDING_CLOSURE_FIXTURE, mutate)))

    def test_revision_must_be_an_unsigned_integer(self) -> None:
        def mutate(value):
            value["cases"][0]["accepted"][0]["binding"]["key_access_revision"] = (
                "sha256:" + "dd" * 32
            )

        self.assertTrue(any("key_access_revision" in error for error in self._run(TEST_MLS_GOVERNANCE_BINDING_CLOSURE_FIXTURE, mutate)))

    def test_schema_must_publish_uint64_maximum(self) -> None:
        def mutate(value):
            value["$defs"]["mls_governance_binding"]["properties"]["key_access_revision"]["$ref"] = "./decimal-integers.schema.json#/$defs/nonnegative_int64_decimal"

        self.assertTrue(any("key_access_revision must be uint64" in error for error in self._run(SCHEMA, mutate)))

    def test_digest_shaped_revision_cannot_return_to_final_fixture(self) -> None:
        def mutate(value):
            value["cases"].append({
                "vector": "ak.vector.mls.governance_epoch_binding.v1",
                "commit": {"governance_binding": {"key_access_revision": "sha256:" + "dd" * 32}},
                "expected": {"reason": "governance_binding_mismatch"},
            })

        self.assertTrue(any("digest-shaped" in error for error in self._run(FINAL, mutate)))

    def test_epoch_payload_mismatch_uses_governance_binding_mismatch(self) -> None:
        def mutate(value):
            sample = next(
                item for item in value["cases"][1]["samples"]
                if item.get("name") == "commit_skips_an_epoch_reject"
            )
            sample["expected"]["reason"] = "epoch_update_required"

        self.assertTrue(any("governance_binding_mismatch" in error for error in self._run(TEST_MLS_GOVERNANCE_BINDING_CLOSURE_FIXTURE, mutate)))

    def test_standalone_vector_must_not_be_duplicated_in_final_fixture(self) -> None:
        def mutate(value):
            value["covers_vectors"].append("ak.vector.mls.governance_binding_closure.v1")

        self.assertTrue(any("standalone" in error for error in self._run(FINAL, mutate)))

    def test_external_recovery_binding_cannot_change_primitive_or_allow_gce(self) -> None:
        for field, value in (("binding_carrier", "GroupContext.0xF1C0"), ("group_context_extensions_proposal_allowed", True)):
            def mutate(document, field=field, value=value):
                row = next(row for row in document["extensions"] if row["name"] == "mls_governance_binding")
                row["external_recovery_binding"][field] = value
            self.assertTrue(any("external recovery binding" in error for error in self._run(EXTENSIONS, mutate)))

    def test_external_recovery_fixed_bytes_are_not_a_second_binding(self) -> None:
        def mutate(document):
            document["external_recovery_binding"]["fixed_bytes"][0]["encoded_map_hex"] += "00"
        self.assertTrue(any("external recovery binding" in error for error in self._run(TEST_MLS_GOVERNANCE_BINDING_CLOSURE_FIXTURE, mutate)))


# --- Suite section: test_peer_event_submit_gate ---
"""Single-point mutation tests for the peer Event-submit semantic union."""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_PEER_EVENT_SUBMIT_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_PEER_EVENT_SUBMIT_GATE_ROOT))

from tools.artifact_lint import collaboration_and_mls as gate
from tools.artifact_lint.core import Lint


def test_peer_event_submit_gate_read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class PeerEventSubmitGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.documents = {
            path.resolve(): test_peer_event_submit_gate_read(path)
            for path in (
                gate.PEER_EVENT_SUBMIT_SCHEMA,
                gate.DTO_SCHEMA,
                gate.PEER_EVENT_SUBMIT_CONTRACT,
                gate.PEER_EVENT_SUBMIT_ERRORS,
                gate.ERROR_MAPPING,
                gate.PROFILES,
                gate.PEER_EVENT_SUBMIT_VECTORS,
                gate.PEER_EVENT_SUBMIT_FIXTURE,
            )
        }
        self.texts = {
            path.resolve(): path.read_text(encoding="utf-8")
            for path in (
                gate.PEER_EVENT_SUBMIT_FIXTURE,
                gate.OPENAPI,
                *gate.PROSE_MARKERS,
                gate.SPEC_ROOT / "zh" / "sync" / "service-surface.md",
                gate.SPEC_ROOT / "zh" / "crypto-media" / "mls-keypackage-claim.md",
            )
        }

    def run_gate(self, mutate=None, text_mutate=None, closure=False) -> list[str]:
        documents = copy.deepcopy(self.documents)
        texts = copy.deepcopy(self.texts)
        if mutate is not None:
            mutate(documents)
        if text_mutate is not None:
            text_mutate(texts)
        original_json = gate.load_json
        original_text = gate.read_text

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            resolved = Path(path).resolve()
            return documents.get(resolved) if resolved in documents else original_json(lint, path)

        def read_text(path):  # type: ignore[no-untyped-def]
            resolved = Path(path).resolve()
            return texts.get(resolved) if resolved in texts else original_text(path)

        gate.load_json = load_json
        gate.read_text = read_text
        try:
            lint = Lint()
            if closure:
                gate.check_profile_wire_contract_refs(lint)
            else:
                gate.check_peer_event_submit_semantic_union(lint)
            return lint.errors
        finally:
            gate.load_json = original_json
            gate.read_text = original_text

    def test_direct_forward_producer_and_result_are_bound_to_all_five_events(self):
        def proofs(documents):
            return self.defs(documents)["founding_unit_device_authorization"]["properties"]["event_ids"]

        for field, value in (("minItems", 3), ("maxItems", 6), ("uniqueItems", False)):
            with self.subTest(field=field):
                self.assert_red(lambda docs: proofs(docs).update({field: value}), "one Device proof with five ordered Event IDs")

        self.assert_red(
            lambda docs: self.defs(docs)["peer_submit_request_body"]["properties"]["producer_service_resolution"].update(maxItems=4),
            "Direct Device forwarding requires",
        )
        self.assert_red(
            lambda docs: self.defs(docs)["peer_authority_forward_response_body"]["properties"]["response_body"]["oneOf"].pop(),
            "exactly five source Commits",
        )
        self.assert_red(
            lambda docs: self.defs(docs)["direct_conversation_founding_acceptance_outcome"]["properties"]["commits"].update(minItems=1),
            "exactly five source Commits",
        )

    def assert_red(self, mutate=None, marker="", text_mutate=None, closure=False) -> None:
        errors = self.run_gate(mutate, text_mutate, closure)
        self.assertTrue(any(marker in error for error in errors), errors)

    def defs(self, documents: dict) -> dict:
        return documents[gate.PEER_EVENT_SUBMIT_SCHEMA.resolve()]["$defs"]

    def operation(self, documents: dict, operation_id: str) -> dict:
        rows = documents[gate.PEER_EVENT_SUBMIT_CONTRACT.resolve()]["operation_registry"]["operations"]
        return gate._peer_event_submit_find(rows, "operation", operation_id)

    def schema_registry_row(self, documents: dict, schema_id: str) -> dict:
        rows = documents[gate.PEER_EVENT_SUBMIT_CONTRACT.resolve()]["schema_registry"]["schemas"]
        return gate._peer_event_submit_find(rows, "schema", schema_id)

    def error_code(self, documents: dict, code: str) -> dict:
        registry = documents[gate.PEER_EVENT_SUBMIT_ERRORS.resolve()]
        return gate._peer_event_submit_find([*registry["codes"], *registry["reason_codes"]], "code", code)

    def error_mapping(self, documents: dict, operation_id: str) -> dict:
        return gate._peer_event_submit_find(documents[gate.ERROR_MAPPING.resolve()]["operations"], "operation", operation_id)

    def founding_slot_invariant(self, documents: dict) -> tuple[list[str], int]:
        invariants = documents[gate.PROFILES.resolve()]["profile_requirements"]["ak.profile.direct_conversation_realm.v1"]["binding_invariants"]
        index = next(index for index, value in enumerate(invariants) if value.startswith("The founding slot admits"))
        return invariants, index

    def test_complete_contract_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])
        self.assertEqual(self.run_gate(closure=True), [])

    def test_branch_enum_is_closed(self) -> None:
        def mutate(documents: dict) -> None:
            self.defs(documents)["peer_submit_request_body"]["properties"]["submission_kind"]["enum"].append("legacy_batch")

        self.assert_red(mutate, "exact closed three-value list")

    def test_replication_is_bounded(self) -> None:
        def mutate(documents: dict) -> None:
            self.defs(documents)["peer_submit_request_body"]["properties"]["replications"]["maxItems"] = 101

        self.assert_red(mutate, "bounded to 1..100")

    def test_committed_row_requires_source_commit(self) -> None:
        def mutate(documents: dict) -> None:
            self.defs(documents)["committed_event_submission"]["required"].remove("source_commit")

        self.assert_red(mutate, "source_commit")

    def test_replication_item_rejects_optional_hint(self) -> None:
        def mutate(documents: dict) -> None:
            self.defs(documents)["committed_event_submission"]["properties"]["recipient_hint"] = {
                "type": "string"
            }

        self.assert_red(mutate, "no echoes or hints")

    def test_replication_welcomes_are_only_for_mls_commit(self) -> None:
        def mutate(documents: dict) -> None:
            rule = next(row for row in self.defs(documents)["committed_event_submission"]["allOf"] if "then" in row and "event_submission" in row["then"].get("properties", {}))
            rule["then"]["properties"]["event_submission"]["properties"]["event"]["properties"]["kind"]["const"] = "ak.mls.genesis"

        self.assert_red(mutate, "only for an ak.mls.commit source Event")

    def test_genesis_material_presence_is_decided_by_event_kind(self) -> None:
        def mutate(documents: dict) -> None:
            branch = self.defs(documents)["peer_submit_request_body"]["oneOf"][0]
            del branch["else"]

        self.assert_red(mutate, "the Event kind alone must decide mls_group_state_material")

    def test_genesis_material_rejects_ref_echo(self) -> None:
        def mutate(documents: dict) -> None:
            self.defs(documents)["mls_group_state_material"]["properties"]["group_info_ref"] = {"type": "string"}

        self.assert_red(mutate, "no ref or digest echo")

    def test_commit_material_cannot_be_optional(self) -> None:
        def mutate(documents: dict) -> None:
            self.defs(documents)["peer_submit_request_body"]["oneOf"][1]["required"].remove("mls_group_state_material")

        self.assert_red(mutate, "every forwarded MLS Commit requires exact mls_group_state_material")

    def test_commit_material_cannot_be_forbidden(self) -> None:
        def mutate(documents: dict) -> None:
            branch = self.defs(documents)["peer_submit_request_body"]["oneOf"][1]
            branch["not"]["anyOf"].append({"required": ["mls_group_state_material"]})

        self.assert_red(mutate, "reject every cross-branch field")

    def test_client_inline_material_and_peer_nested_forbid(self) -> None:
        def drop_client_commit_material(documents: dict) -> None:
            self.defs(documents)["client_mls_commit_submission"]["allOf"][1]["required"].remove("mls_group_state_material")

        def allow_nested_peer_commit_material(documents: dict) -> None:
            del self.defs(documents)["peer_submit_request_body"]["oneOf"][1]["properties"]["mls_submission"]

        self.assert_red(drop_client_commit_material, "client_mls_commit_submission must require inline mls_group_state_material")
        self.assert_red(allow_nested_peer_commit_material, "forbids nested mls_submission.mls_group_state_material")

    def test_commit_branch_material_presence_and_cross_branch_rejection(self) -> None:
        from jsonschema import Draft202012Validator

        branch = self.defs(self.documents)["peer_submit_request_body"]["oneOf"][1]
        validator = Draft202012Validator(branch)
        publication = {"submission_kind": "authority_forward", "mls_submission": {},
                       "mls_group_state_material": {"group_info_base64url": "AQ", "ratchet_tree_base64url": "Ag"}}
        self.assertTrue(validator.is_valid(publication))
        missing = copy.deepcopy(publication)
        del missing["mls_group_state_material"]
        self.assertFalse(validator.is_valid(missing))
        for field in ("event_submission", "replications", "unit"):
            with self.subTest(field=field):
                mixed = {**publication, field: {}}
                self.assertFalse(validator.is_valid(mixed))

    def test_replication_outcome_record_rejects_optional_echo(self) -> None:
        def mutate(documents: dict) -> None:
            branch = self.defs(documents)["committed_event_replication_outcome"]["oneOf"][0]
            branch["properties"]["source_echo"] = {"type": "string"}

        self.assert_red(mutate, "exact minimal set")

    def test_replication_branch_rejects_atomic_unit_field(self) -> None:
        def mutate(documents: dict) -> None:
            branch = self.defs(documents)["peer_submit_request_body"]["oneOf"][2]
            branch["not"]["anyOf"] = [
                item for item in branch["not"]["anyOf"] if item["required"] != ["unit"]
            ]

        self.assert_red(mutate, "reject every cross-branch field")

    def test_live_device_source_cannot_drop_or_widen_any_requirement(self) -> None:
        for key, value in gate.LIVE_DEVICE_SOURCE_CONTRACT.items():
            for replacement in (None, True if value is False else "unverified_fallback"):
                with self.subTest(key=key, replacement=replacement):
                    def mutate(documents, key=key, replacement=replacement):
                        contract = documents[gate.PEER_EVENT_SUBMIT_CONTRACT.resolve()]["did_evidence_boundary_registry"]["governance_result_consumption_contract"]["account_device_live_forward_source"]
                        contract[key] = replacement
                    self.assert_red(mutate, "live Device forward source")

    def test_live_device_fixture_cannot_invert_native_source_or_business_decision(self) -> None:
        for index in range(8):
            with self.subTest(index=index):
                def mutate(documents, index=index):
                    case = gate._peer_event_submit_find(documents[gate.PEER_EVENT_SUBMIT_FIXTURE.resolve()]["cases"], "name", "authority_forward_producer_device_evidence")["source_cases"][index]
                    case["expected"] = "reject_zero_writes" if case["expected"] == "accept" else "accept"
                self.assert_red(mutate, "independent source, pair and business checks")

    def test_live_device_fixture_cannot_omit_a_native_source_or_denial(self) -> None:
        def mutate(documents):
            gate._peer_event_submit_find(documents[gate.PEER_EVENT_SUBMIT_FIXTURE.resolve()]["cases"], "name", "authority_forward_producer_device_evidence")["source_cases"].pop()
        self.assert_red(mutate, "both native sources and independent denial gates")

    def test_replication_branch_rejects_producer_device_evidence(self) -> None:
        def mutate(documents: dict) -> None:
            branch = self.defs(documents)["peer_submit_request_body"]["oneOf"][2]
            branch["not"]["anyOf"] = [
                item for item in branch["not"]["anyOf"] if item["required"] != ["producer_device_evidence"]
            ]

        self.assert_red(mutate, "reject every cross-branch field")

    def test_producer_device_evidence_reuses_account_device_evidence(self) -> None:
        def mutate(documents: dict) -> None:
            self.defs(documents)["peer_submit_request_body"]["properties"]["producer_device_evidence"] = {
                "$ref": "./keys-operations.schema.json#/$defs/endpoint_liveness_attestation"
            }

        self.assert_red(mutate, "directly reuse closed forward account-device-signer-evidence")

    def test_forward_fixture_rejects_directory_evidence_reference(self) -> None:
        def mutate(documents: dict) -> None:
            fixture = documents[gate.PEER_EVENT_SUBMIT_FIXTURE.resolve()]
            gate._peer_event_submit_find(fixture["cases"], "name", "authority_forward_producer_device_evidence")["evidence_schema_ref"] = "schemas/account-device-signer-evidence.schema.json"

        self.assert_red(mutate, "fixture must reference the closed forward evidence definition")

    def test_forward_fixture_requires_forward_evidence_reference(self) -> None:
        def mutate(documents: dict) -> None:
            fixture = documents[gate.PEER_EVENT_SUBMIT_FIXTURE.resolve()]
            fixture["required_schema_refs"] = [
                "schemas/account-device-signer-evidence.schema.json"
                if ref == "schemas/account-device-signer-evidence.schema.json#/$defs/forward_account_device_signer_evidence"
                else ref
                for ref in fixture["required_schema_refs"]
            ]

        self.assert_red(mutate, "required_schema_refs must include the closed forward evidence definition")

    def test_producer_device_evidence_is_not_schema_required(self) -> None:
        def mutate(documents: dict) -> None:
            self.defs(documents)["peer_submit_request_body"]["oneOf"][0]["required"].append("producer_device_evidence")

        self.assert_red(mutate, "must not be schema-required")

    def test_peer_error_map_keeps_producer_device_codes(self) -> None:
        def mutate(documents: dict) -> None:
            self.error_mapping(documents, "ak.peer.events.command.submit.v1")["operation_specific"].remove(
                "device_revoked"
            )

        self.assert_red(mutate, "human producer device codes")

    def test_producer_evidence_vector_must_stay_active(self) -> None:
        def mutate(documents: dict) -> None:
            rows = documents[gate.PEER_EVENT_SUBMIT_VECTORS.resolve()]["vectors"]
            gate._peer_event_submit_find(rows, "vector", gate.PRODUCER_EVIDENCE_VECTOR)["status"] = "reserved"

        self.assert_red(mutate, "must be active and bind the executable fixture")

    def test_replication_result_rejects_redundant_index(self) -> None:
        def mutate(documents: dict) -> None:
            branch = self.defs(documents)["committed_event_replication_outcome"]["oneOf"][0]
            branch["properties"]["index"] = {"type": "integer"}

        self.assert_red(mutate, "redundant index or committed_ref")

    def test_replication_result_rejects_redundant_committed_ref(self) -> None:
        def mutate(documents: dict) -> None:
            branch = self.defs(documents)["committed_event_replication_outcome"]["oneOf"][0]
            branch["properties"]["committed_ref"] = {"$ref": "#/$defs/committed_event_ref"}

        self.assert_red(mutate, "redundant index or committed_ref")

    def test_replication_rejects_generic_results_name(self) -> None:
        def mutate(documents: dict) -> None:
            outcome = self.defs(documents)["peer_committed_replication_response_body"]
            outcome["properties"]["results"] = outcome["properties"].pop("replication_outcomes")

        self.assert_red(mutate, "replication outcome properties must be exactly")

    def test_replication_cannot_restore_accepted_status(self) -> None:
        def mutate(documents: dict) -> None:
            branches = self.defs(documents)["committed_event_replication_outcome"]["oneOf"]
            branches[0]["properties"]["status"]["enum"][0] = "accepted"

        self.assert_red(mutate, "stored|duplicate|rejected")

    def test_founding_order_uses_fourth_strand_event(self) -> None:
        def mutate(documents: dict) -> None:
            items = self.defs(documents)["direct_conversation_founding_unit_submission"]["properties"]["events"]["prefixItems"]
            items[2], items[3] = items[3], items[2]

        self.assert_red(mutate, "realm/create, founder/join, peer/join, strand/create")

    def test_self_founding_rejects_evidence_echo(self) -> None:
        def mutate(documents: dict) -> None:
            self.defs(documents)["direct_conversation_founding_unit_submission"]["properties"]["founding_authority_evidence"] = {}

        self.assert_red(mutate, "reject founding_authority_evidence echo")

    def test_peer_founding_requires_authority_evidence(self) -> None:
        def mutate(documents: dict) -> None:
            self.defs(documents)["direct_conversation_founding_federation_submission"]["required"].remove("founding_authority_evidence")

        self.assert_red(mutate, "five source rows and authority evidence")

    def test_direct_conversation_schema_description_keeps_commit_only_marker(self) -> None:
        def mutate(documents: dict) -> None:
            row = self.schema_registry_row(documents, "ak.schema.direct_conversation_operations.v1")
            row["description"] = row["description"].replace("verified founding-authority evidence", "founding transport data")

        self.assert_red(mutate, "Direct Conversation schema description omits commit-only marker")

    def test_self_submit_notes_keep_commit_only_marker(self) -> None:
        def mutate(documents: dict) -> None:
            row = self.operation(documents, "ak.self.events.command.submit.v1")
            row["notes"] = row["notes"].replace("fifth committed_at is the sole acceptance time", "acceptance time is stored separately")

        self.assert_red(mutate, "self Event-submit notes omits commit-only marker")

    def test_materialization_conflict_code_keeps_commit_only_marker(self) -> None:
        def mutate(documents: dict) -> None:
            row = self.error_code(documents, "direct_conversation_pair_materialization_conflict")
            row["description"] = row["description"].replace("five consecutive source StreamCommits", "an opaque acceptance result")

        self.assert_red(mutate, "materialization-conflict code omits commit-only marker")

    def test_slot_committed_code_keeps_commit_only_marker(self) -> None:
        def mutate(documents: dict) -> None:
            row = self.error_code(documents, "direct_conversation_slot_already_committed")
            row["description"] = row["description"].replace("without changing the fifth committed_at", "without changing acceptance state")

        self.assert_red(mutate, "slot-committed code omits commit-only marker")

    def test_self_submit_error_map_keeps_commit_only_marker(self) -> None:
        def mutate(documents: dict) -> None:
            row = self.error_mapping(documents, "ak.self.events.command.submit.v1")
            row["description"] = row["description"].replace("five consecutive StreamCommits", "one opaque result")

        self.assert_red(mutate, "self Event-submit error-map description omits commit-only marker")

    def test_direct_conversation_profile_keeps_commit_only_marker(self) -> None:
        def mutate(documents: dict) -> None:
            invariants, index = self.founding_slot_invariant(documents)
            invariants[index] = invariants[index].replace("without changing the fifth committed_at", "without changing acceptance state")

        self.assert_red(mutate, "founding-slot invariant omits commit-only marker")

    def test_authority_schema_founding_slot_keeps_commit_only_marker(self) -> None:
        def mutate(documents: dict) -> None:
            row = self.defs(documents)["direct_conversation_founding_unit_submission"]
            row["description"] = row["description"].replace("same five byte-identical source StreamCommits", "same opaque result")

        self.assert_red(mutate, "authority schema founding-slot description omits commit-only marker")

    def test_service_surface_keeps_commit_only_marker(self) -> None:
        def text_mutate(texts: dict) -> None:
            path = (gate.SPEC_ROOT / "zh" / "sync" / "service-surface.md").resolve()
            texts[path] = texts[path].replace("第五个 Commit 的 `committed_at` 是唯一接受时间", "接受时间另行保存")

        self.assert_red(marker="service-surface Event-submit section omits commit-only marker", text_mutate=text_mutate)

    def test_mls_keypackage_claim_keeps_commit_only_marker(self) -> None:
        def text_mutate(texts: dict) -> None:
            path = (gate.SPEC_ROOT / "zh" / "crypto-media" / "mls-keypackage-claim.md").resolve()
            texts[path] = texts[path].replace("五笔连续 source `StreamCommit`", "founding finality 由服务内部保存")

        self.assert_red(marker="mls-keypackage-claim accepted-founding section omits commit-only marker", text_mutate=text_mutate)

    def test_atomic_unit_registry_is_closed(self) -> None:
        def mutate(documents: dict) -> None:
            self.defs(documents)["peer_registered_atomic_unit"]["oneOf"].append({"$ref": "#/$defs/submit_request_body"})

        self.assert_red(mutate, "exactly founding source unit")

    def test_peer_registry_uses_endpoint_schema(self) -> None:
        def mutate(documents: dict) -> None:
            self.operation(documents, "ak.peer.events.command.submit.v1")["request_schema_ref"] = "schemas/authority-commit-operations.schema.json#/$defs/submit_request_body"

        self.assert_red(mutate, "peer submit must use endpoint-specific")

    def test_replication_durable_effect_is_none(self) -> None:
        def mutate(documents: dict) -> None:
            effect = self.operation(documents, "ak.peer.events.command.submit.v1")["durable_effect"]
            effect["effect_branches"][1]["effect"] = {"kind": "event_log", "event_kinds": ["ak.message.create"]}

        self.assert_red(mutate, "committed_replication durable effect must be none")

    def test_atomic_rationale_forbids_second_fanout(self) -> None:
        def mutate(documents: dict) -> None:
            effect = self.operation(documents, "ak.peer.events.command.submit.v1")["durable_effect"]
            effect["effect_branches"][2]["effect"]["rationale"] = "local_store"

        self.assert_red(mutate, "rationale omits")

    def test_independently_closed_reason_must_be_active(self) -> None:
        def mutate(documents: dict) -> None:
            rows = documents[gate.PEER_EVENT_SUBMIT_ERRORS.resolve()]["reason_codes"]
            row = gate._peer_event_submit_find(rows, "code", "direct_conversation_binding_invalid")
            row["status"] = "reserved"
            row["activation_condition"] = "mutation"

        self.assert_red(mutate, "must be active after its independent machine producer")

    def test_error_map_covers_source_ref_failure(self) -> None:
        def mutate(documents: dict) -> None:
            row = gate._peer_event_submit_find(documents[gate.ERROR_MAPPING.resolve()]["operations"], "operation", "ak.peer.events.command.submit.v1")
            row["operation_specific"].remove("source_refs_unverifiable")

        self.assert_red(mutate, "error map omits")

    def test_vector_keeps_fourth_event_derivation(self) -> None:
        def mutate(documents: dict) -> None:
            row = gate._peer_event_submit_find(documents[gate.PEER_EVENT_SUBMIT_VECTORS.resolve()]["vectors"], "vector", "ak.vector.direct_conversation.founding_unit.v1")
            row["description"] = row["description"].replace("first and fourth", "first and third")

        self.assert_red(mutate, "fourth Event")

    def test_fixture_covers_wrong_authority_generation(self) -> None:
        def text_mutate(texts: dict) -> None:
            path = gate.PEER_EVENT_SUBMIT_FIXTURE.resolve()
            texts[path] = texts[path].replace("wrong_authority_generation", "wrong_generation_removed")

        self.assert_red(marker="wrong_authority_generation", text_mutate=text_mutate)

    def test_openapi_must_bind_peer_endpoint_union(self) -> None:
        def text_mutate(texts: dict) -> None:
            path = gate.OPENAPI.resolve()
            texts[path] = texts[path].replace("#/$defs/peer_submit_request_body", "#/$defs/submit_request_body")

        self.assert_red(marker="OpenAPI binding omits", text_mutate=text_mutate)

    def test_runner_invokes_both_gates(self) -> None:
        source = gate.PEER_EVENT_SUBMIT_RUNNER.read_text(encoding="utf-8")
        self.assertIn("check_peer_event_submit_semantic_union(lint)", source)
        self.assertIn("check_profile_wire_contract_refs(lint)", source)









    def test_account_live_source_must_exclude_realm_devices(self):
        def mutate(documents):
            source = documents[gate.PEER_EVENT_SUBMIT_CONTRACT.resolve()]["did_evidence_boundary_registry"]["governance_result_consumption_contract"]["account_device_live_forward_source"]
            source["eligible_producer_sources"].append("realm_device")
        self.assert_red(mutate, "live Device forward source must retain")


    def successor_rule(self, peer):
        return next(rule for rule in peer["allOf"]
                    if rule.get("then", {}).get("required") == ["successor_device_evidence"])

    def test_successor_evidence_cannot_be_untyped_or_become_optional(self):
        def change_type(docs):
            peer = self.defs(docs)["peer_submit_request_body"]
            peer["properties"]["successor_device_evidence"]["$ref"] = "./common-ids.schema.json#/$defs/non_empty_string"

        def remove_requirement(docs):
            peer = self.defs(docs)["peer_submit_request_body"]
            peer["allOf"].remove(self.successor_rule(peer))

        self.assert_red(change_type, "closed independent")
        self.assert_red(remove_requirement, "only owner transfer")

    def test_successor_evidence_cannot_expand_to_another_kind(self):
        def mutate(docs):
            peer = self.defs(docs)["peer_submit_request_body"]
            condition = self.successor_rule(peer)["if"]["properties"]
            event = condition["event_submission"]["properties"]["event"]
            event["properties"]["kind"]["const"] = "ak.call.state"

        self.assert_red(mutate, "only owner-transfer")

    def test_mls_add_claim_sources_only_allowed_on_mls_forward_and_closed(self) -> None:
        def drop_from_cross_branch_forbid(docs):
            branch = self.defs(docs)["peer_submit_request_body"]["oneOf"][0]
            branch["not"]["anyOf"] = [
                item for item in branch["not"]["anyOf"] if item["required"] != ["mls_add_claim_sources"]
            ]

        def widen_source(docs):
            self.defs(docs)["mls_add_claim_source"]["additionalProperties"] = True

        self.assert_red(drop_from_cross_branch_forbid, "reject every cross-branch field")
        self.assert_red(widen_source, "mls_add_claim_source must bind only")


class MlsMaterialBudgetTest(unittest.TestCase):
    def setUp(self):
        fixture = test_peer_event_submit_gate_read(gate.PEER_EVENT_SUBMIT_FIXTURE.with_name("federation-authority-forward-mls-material-fixture.json"))
        self.case, = (case for case in fixture["cases"] if case["case_id"] == "member_length_bounds_the_carrier")
        self.variants = {variant["variant_id"]: variant for variant in self.case["variants"]}
        self.points = {point["id"]: point for point in fixture["decision_points"]}
        self.assertEqual(len(self.variants), len(self.case["variants"]))
        self.member_limit = 4 * 1024**2
        self.body_limit = 8 * 1024**2
        self.wire_limit = 16 * 1024**2
        self.baseline = self.case["baseline_max_canonical_body_bytes"]

    @staticmethod
    def encoded_size(decoded):
        return (decoded * 4 + 2) // 3

    def assert_http_rejection(self, variant, point, code):
        pointer = f"/cases/@case_id={self.case['case_id']}/variants/@variant_id={variant['variant_id']}"
        self.assertIn(pointer, self.points[point]["reject"])
        self.assertEqual(variant["operation"], "ak.self.events.command.submit.v1")
        self.assertEqual(variant["event_kind"], "ak.mls.genesis")
        expected = variant["expected"]
        self.assertEqual(expected["decision"], "reject")
        self.assertEqual(expected["error_code"], code)
        self.assertIsNone(expected["reason_code"])
        self.assertEqual(expected["rejected_by"], "governance_station")
        self.assertIs(expected["forwarded"], True)
        self.assertEqual((expected["stream_commits"], expected["public_blobs"]), (0, 0))

    def test_local_shape_at_inclusive_limit(self):
        variant = self.variants["both_members_at_the_bound"]
        self.assertEqual(variant["operation"], "material_shape")
        self.assertEqual(variant["expected"]["decision"], "accept")
        properties = test_peer_event_submit_gate_read(gate.PEER_EVENT_SUBMIT_SCHEMA)["$defs"]["mls_group_state_material"]["properties"]
        for member in ("group_info", "ratchet_tree"):
            self.assertEqual(variant["decoded_bytes"][member], self.member_limit)
            encoded = self.encoded_size(self.member_limit)
            self.assertEqual(variant["expected"]["encoded_chars"][member], encoded)
            self.assertEqual(properties[member + "_base64url"]["maxLength"], encoded)
        self.assertEqual(variant["expected"]["decoded_total"], 2 * self.member_limit)

    def test_single_member_overflow_fits_complete_forward(self):
        self.assertGreater(self.baseline, 0)
        self.assertLessEqual(self.baseline, 1024**2)  # Includes the entire signed Event.
        for member in ("group_info", "ratchet_tree"):
            with self.subTest(member=member):
                variant = self.variants[member + "_one_byte_over"]
                sizes = variant["carried_decoded_bytes"]
                self.assertEqual(sizes, {member: self.member_limit + 1})
                # The baseline already includes the other exported member and all wrappers.
                self.assertLessEqual(self.baseline + self.encoded_size(sizes[member]), self.body_limit)
                self.assert_http_rejection(variant, "member_bound", "schema_violation")

    def test_operation_overflow_fits_wire_with_valid_member_lengths(self):
        variant = self.variants["both_members_at_bound_exceed_operation_budget"]
        sizes = variant["carried_decoded_bytes"]
        self.assertEqual(sizes, dict(group_info=self.member_limit, ratchet_tree=self.member_limit))
        encoded = sum(self.encoded_size(size) for size in sizes.values())
        self.assertGreater(encoded, self.body_limit)
        self.assertLessEqual(self.baseline + encoded, self.wire_limit)
        self.assert_http_rejection(variant, "operation_body_budget", "payload_too_large")
        self.assertEqual(variant["expected"]["http_status"], 413)


# --- Suite section: test_recipient_page_ack ---
"""Exercise explicit per-page delivery selections without server I/O."""
import json
import unittest

from tools.artifact_lint.collaboration_and_mls import ACK_WINDOW_MS, WELCOME_DELIVERY_QUEUE_FIXTURE as FIXTURE, Queue, ack_indices
from tools.checks.check_fixture_cases import edge


class RecipientPageTests(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.queue = Queue(dict(capacity=3, recipient="human"), self.doc["objects"])

    def test_closed_selection_rejected_without_lookup(self):
        for indices in (None, [], [False], [1, 0], [0, 0], [-1], [100], ["1"], [1.0], list(range(101))):
            for token in ("known", "other"):
                body = {"acknowledgement_token": token, "acknowledged_indices": indices}
                self.assertEqual(self.queue.acknowledge(body, "current", []), "schema_violation")
        self.assertIsNone(ack_indices({"acknowledgement_token": "old"}))
        self.assertIsNone(ack_indices({"acknowledgement_token": "a", "acknowledged_indices": [0], "extra": 1}))
        self.assertEqual(self.queue.lookups, 0)
        self.assertEqual(ack_indices({"acknowledgement_token": "a", "acknowledged_indices": list(range(100))}),
                         list(range(100)))

    def test_missing_original_stops_all_and_terminal_replay_survives(self):
        q = self.queue
        q.enqueue("local", ["a", "dm"])
        q.read("list", "current", None, 2, "page")
        body = {"acknowledgement_token": "page", "acknowledged_indices": [0, 1]}
        dm = q.rows.pop("dm")
        self.assertEqual(q.acknowledge(body, "current", ["a", "dm"]), "temporarily_unavailable")
        self.assertEqual(q.rows["a"]["state"], "queued")
        q.rows["dm"] = dm
        self.assertEqual(q.acknowledge(body, "current", ["a", "dm"]), 2)
        q.now = ACK_WINDOW_MS - 1
        self.assertEqual(q.acknowledge(body, "current", ["a", "dm"]), 0)
        q.now += 1
        self.assertEqual(q.acknowledge(body, "current", ["a", "dm"]), "invalid_ack_token")

    def test_expired_cursor_never_changes_the_issued_page(self):
        q = self.queue
        q.enqueue("local", ["a", "dm"])
        q.read("list", "current", None, 1, "page")
        self.assertGreaterEqual(q.pages["page"]["expires_at"], q.cursors["page"]["expires_at"])
        q.now = q.cursors["page"]["expires_at"]
        self.assertEqual(q.read("list", "current", "page", 1, "next"), "denied")
        body = {"acknowledgement_token": "page", "acknowledged_indices": [0]}
        self.assertEqual(q.acknowledge(body, "current", ["a"]), 1)

    def test_all_transcripts(self):
        for case in self.doc["cases"]:
            queue = Queue(case, self.doc["objects"])
            for step in case["steps"]:
                with self.subTest(case=case["case_id"], step=step):
                    self.assertEqual(queue.step(step["action"], step["args"]), step["expect"])
        edge_cases = json.loads(FIXTURE.with_name("protocol-edge-cases-fixture.json").read_text(encoding="utf-8"))
        row = next(case for case in edge_cases["cases"] if case["case_id"] == "explicit_delivery_ack")

        def compare(actual, expected):
            self.assertEqual(actual, expected)
            return 1

        self.assertGreater(edge(row, compare), 0)


# --- Suite section: keypackage_and_service_boundary_lint ---
"""Residual simplification: complete schemas and bounded semantic/crypto checks.

The HPKE counterexample exercises the Welcome GroupSecrets encryption layer,
not a complete MLS group or a live Station. Product runners cover those layers.
"""
import copy
import hashlib
import hmac
import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

signer_tests = sys.modules[__name__]
def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    output = b""
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


def hpke_labeled_extract(suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hkdf_extract(salt, b"HPKE-v1" + suite_id + label + ikm)


def hpke_labeled_expand(suite_id: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    labeled_info = length.to_bytes(2, "big") + b"HPKE-v1" + suite_id + label + info
    return hkdf_expand(prk, labeled_info, length)


KEYPACKAGE_BOUNDARY_ROOT = Path(__file__).resolve().parents[3]
KEYPACKAGE_BOUNDARY_A = KEYPACKAGE_BOUNDARY_ROOT / 'spec/v1/artifacts'

def _keypackage_boundary_load(name):
    return json.loads((KEYPACKAGE_BOUNDARY_A/name).read_text(encoding='utf-8'))

def validate_advertisement(value):
    supported = set(value['supported_profiles'])
    verified = [x['profile'] for x in value['verified_profiles']]
    if len(set(verified)) != len(verified) or not set(verified) <= supported:
        raise ValueError('verified profile relationship')
    registered = {x['tzdb_version'] for x in _keypackage_boundary_load('registry/contract-registry.json')['calendar_timezone_registry']['releases']}
    if not set(value.get('calendar_tzdb_versions', [])) <= registered:
        raise ValueError('unregistered TZDB release')

def associate(request, outcome):
    for field in ('request_id', 'stream_ref'):
        if request[field] != outcome[field]:
            raise ValueError('invocation mismatch')
    queries = [json.dumps(x, sort_keys=True) for x in request['queries']]
    if len(set(queries)) != len(queries):
        raise ValueError('duplicate selector')
    return dict(zip(queries, outcome['resolutions'], strict=True))


def hpke_key_nonce(private, peer_public, enc, recipient_public, info):
    kem = b'KEM\x00\x20'
    suite = b'HPKE\x00\x20\x00\x01\x00\x01'
    dh = private.exchange(X25519PublicKey.from_public_bytes(peer_public))
    eae = hpke_labeled_extract(kem, b'', b'eae_prk', dh)
    shared = hpke_labeled_expand(kem, eae, b'shared_secret', enc+recipient_public, 32)
    context = b'\x00'+hpke_labeled_extract(suite, b'', b'psk_id_hash', b'')+hpke_labeled_extract(suite, b'', b'info_hash', info)
    secret = hpke_labeled_extract(suite, shared, b'secret', b'')
    return (hpke_labeled_expand(suite, secret, b'key', context, 16),
            hpke_labeled_expand(suite, secret, b'base_nonce', context, 12))

class KeyPackageAndServiceBoundaryLintTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = [json.loads(p.read_text(encoding='utf-8')) for p in (KEYPACKAGE_BOUNDARY_A/'schemas').glob('*.json')]
        cls.registry = Registry().with_resources((d['$id'], Resource.from_contents(d)) for d in docs)
        cls.describe = Draft202012Validator({'$ref': 'https://arkret.org/v1/schemas/service-describe.schema.json'}, registry=cls.registry)
        cases=_keypackage_boundary_load('fixtures/schema-validation-fixture.json')['schema_validation_cases']
        cls.prototype=next(x['instance'] for x in cases if x['name']=='service_describe_valid')

    def test_both_calendar_profiles_all_advertisement_paths(self):
        for profile in ['ak.profile.calendar_event.v1', 'ak.profile.calendar_notification_dispatch.v1']:
            for verified in [False, True]:
                value=copy.deepcopy(self.prototype)
                value['supported_profiles']=[profile]
                value['verified_profiles']=[]
                if verified:
                    value['verified_profiles']=[{'profile':profile,'claim_kind':'conformance_verified','verification_run_handle':'test-run','artifact_digest':'sha256:'+'a'*64,'artifact_ref':'https://verifier.example/run','verifier_id':'ak:did_core:web:verifier.example','signature':'A'*86,'verified_at':'2026-09-12T00:00:00.000Z'}]
                value['calendar_tzdb_versions']=['2025a']
                self.describe.validate(value)
                validate_advertisement(value)
                for versions in [None, []]:
                    changed=copy.deepcopy(value)
                    if versions is None:del changed['calendar_tzdb_versions']
                    else:changed['calendar_tzdb_versions']=versions
                    self.assertFalse(self.describe.is_valid(changed))
                changed=copy.deepcopy(value);changed['calendar_tzdb_versions']=['9999z']
                with self.assertRaises(ValueError):validate_advertisement(changed)
                changed=copy.deepcopy(value);changed['claimed_profiles']=[]
                self.assertFalse(self.describe.is_valid(changed))
                if verified:
                    changed=copy.deepcopy(value);changed['supported_profiles']=[]
                    with self.assertRaises(ValueError):validate_advertisement(changed)
                    del changed['calendar_tzdb_versions']
                    self.assertFalse(self.describe.is_valid(changed))

    def test_exact_selector_association_preserves_positions_and_equal_results(self):
        helper = signer_tests.SelfSignerResultTests()
        request = helper.request('historical_event')
        second = copy.deepcopy(request['queries'][0])
        second['committed_event_ref']['event_id'] = 'ak:event:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g'
        request['queries'].append(second)
        outcome = {k:v for k,v in request.items() if k != 'queries'}
        outcome['resolutions'] = [{'status':'unavailable'} for _ in request['queries']]
        schema = _keypackage_boundary_load('schemas/signer-key-operations.schema.json')
        for name, value in [('query_request_body',request), ('query_response_body',outcome)]:
            Draft202012Validator({'$ref':schema['$id']+'#/$defs/'+name},registry=self.registry).validate(value)
        self.assertEqual(len(associate(request, outcome)), 2)
        for count in (1, 3):
            with self.assertRaises(ValueError):
                associate(request, dict(outcome, resolutions=[{'status':'unavailable'}]*count))
        for field in ('request_id','stream_ref'):
            with self.assertRaises(ValueError):
                associate(request, {**outcome, field:'other'})

    def test_query_keys_reject_mirrors_and_signal_retains_identity(self):
        s=_keypackage_boundary_load('schemas/signer-key-operations.schema.json')
        key={
            'public_key_base64url':'A'*43,
            'authorization_ref':{
                'event_id':'ak:event:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g',
                'commit_id':'ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4',
                'stream_ref':{'kind':'realm','realm_id':'ak:realm:AZocxLUuB-7lfxVbVJzNCcxSEn-aDa07Di6MnigFwGfd'},
                'stream_position':7,
            },
            'revision_anchor':{
                'commit_id':'ak:stream_commit:AQPhm6Di_JMyu-JM932ww_EvyQU0dIIEO2ykFmYb9nD5',
                'stream_position':15,
            },
            'governance_generation':"4",
        }
        validator=Draft202012Validator({'$ref':s['$id']+'#/$defs/query_signing_key'},registry=self.registry)
        validator.validate(key)
        for field,value in [('actor',signer_tests.SelfSignerResultTests().request()['queries'][0]['actor']),('verification_method','did:web:alice.example#key')]:
            self.assertFalse(validator.is_valid({**key,field:value}))
        self.assertFalse(validator.is_valid({'public_key_base64url':'A'*43}))
        self.assertEqual(set(s['$defs']['station_signing_key']['required']),{'actor','verification_method','public_key_base64url','authorization_ref'})
        signal=_keypackage_boundary_load('schemas/signal-stream-frame.schema.json')
        self.assertIn('signer-key-operations.schema.json#/$defs/station_signing_key',json.dumps(signal))

    def test_expiry_does_not_revoke_captured_welcome_key_material(self):
        fixture=_keypackage_boundary_load('fixtures/keypackage-lifecycle-fixture.json')['expiry_security_case']
        recipient=X25519PrivateKey.from_private_bytes(bytes.fromhex(fixture['recipient_private_key_hex']))
        ephemeral=X25519PrivateKey.from_private_bytes(bytes.fromhex(fixture['ephemeral_private_key_hex']))
        pk=recipient.public_key().public_bytes_raw();enc=ephemeral.public_key().public_bytes_raw()
        info=bytes.fromhex(fixture['encrypt_context_hex'])
        secret=bytes.fromhex(fixture['group_secrets_hex'])
        key,nonce=hpke_key_nonce(ephemeral,pk,enc,pk,info)
        ciphertext=AESGCM(key).encrypt(nonce,secret,b'')
        self.assertEqual(ciphertext.hex(),fixture['captured_ciphertext_hex'])
        self.assertLess(fixture['welcome_day'],fixture['expires_day'])
        self.assertGreater(fixture['compromise_day'],fixture['expires_day'])
        for day in [fixture['expires_day'],fixture['compromise_day']]:
            self.assertFalse(day < fixture['expires_day'])
            recovered_key,recovered_nonce=hpke_key_nonce(recipient,enc,enc,pk,info)
            self.assertEqual(AESGCM(recovered_key).decrypt(recovered_nonce,ciphertext,b''),secret)
        fresh=X25519PrivateKey.from_private_bytes(bytes.fromhex('44'*32))
        fresh_pk=fresh.public_key().public_bytes_raw()
        new_key,new_nonce=hpke_key_nonce(ephemeral,fresh_pk,enc,fresh_pk,info)
        future_ciphertext=AESGCM(new_key).encrypt(new_nonce,secret,b'')
        with self.assertRaises(InvalidTag):AESGCM(key).decrypt(new_nonce,future_ciphertext,b'')
        # The future-secret check is conditional; it is not an MLS update simulation.
        self.assertEqual(AESGCM(key).decrypt(nonce,ciphertext,b''),secret)


if __name__ == "__main__":
    unittest.main()
