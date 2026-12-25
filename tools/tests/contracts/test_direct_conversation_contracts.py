from __future__ import annotations

import sys
import unittest


# --- Suite section: test_consent_peer_current ---
"""Reference-model cases; real signatures, SQL and MLS remain downstream."""

import copy
import itertools
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.artifact_lint.safety import ConsentModel, canonical, mimi_diff, valid_permissions

PEER = {"kind": "actor", "actor_id": {"kind": "account", "account_id": {
    "principal_id": "alice", "station_id": "station-a"}}}
VOICE = {"consent_scope": "voice_call", "expires_at": "2020-01-01T00:00:00Z"}
PRESENCE = {"consent_scope": "presence", "not_before": "2030-01-01T00:00:00Z", "constraints": [{"unknown": "keep"}]}


class ConsentIntroductionSchemaTest(unittest.TestCase):
    def test_introduction_uses_event_id_and_rejects_other_reference_shapes(self):
        schemas = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/schemas"
        documents = [json.loads(p.read_text(encoding="utf-8")) for p in schemas.glob("*.json")]
        registry = Registry().with_resources((doc["$id"], Resource.from_contents(doc)) for doc in documents)
        document = json.loads((schemas / "invite-delivery-request.schema.json").read_text(encoding="utf-8"))
        validator = Draft202012Validator({"$ref": document["$id"] + "#/$defs/introduction_evidence"}, registry=registry)
        event_id = "ak:event:ARf0hBMoVkQqflOWgdkxNzM3DDLeIZcTJgfcuk16MrSh"
        evidence = {"kind": "consent_grant", "consent_grant_event_id": event_id}
        self.assertTrue(validator.is_valid(evidence))
        self.assertFalse(validator.is_valid({**evidence, "consent_grant_event_id": {
            "event_id": event_id,
            "commit_id": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
            "stream_ref": {"kind": "realm", "realm_id": "ak:realm:AZocxLUuB-7lfxVbVJzNCcxSEn-aDa07Di6MnigFwGfd"},
            "stream_position": 12,
        }}))
        self.assertFalse(validator.is_valid({**evidence, "consent_id": "not-a-native-selector"}))


def payload(entries, revision=None, peer=PEER):
    return {"peer": copy.deepcopy(peer), "permissions": copy.deepcopy(entries), "expected_commit_id": None if revision is None else revision["commit_id"]}


class ConsentPeerCurrentTest(unittest.TestCase):
    def test_competition_in_both_orders(self):
        for a, b in itertools.permutations([[], [VOICE]]):
            m = ConsentModel()
            self.assertEqual(m.submit("a", payload(a))[0], "accepted")
            before = copy.deepcopy(m.current)
            self.assertEqual(m.submit("b", payload(b))[0], "stale")
            self.assertEqual(m.current, before)
            self.assertEqual(m.position, 1)

    def test_empty_is_not_never_written(self):
        m = ConsentModel()
        _, empty = m.submit("a", payload([]))
        self.assertEqual(m.submit("b", payload([VOICE]))[0], "stale")
        self.assertEqual(m.submit("c", payload([VOICE], empty["revision"]))[0], "accepted")

    def test_replay_preserves_later_empty(self):
        m = ConsentModel()
        original = payload([VOICE, PRESENCE])
        _, first = m.submit("a", original)
        _, empty = m.submit("b", payload([], first["revision"]))
        self.assertEqual(m.submit("a", original), ("replay", first))
        self.assertEqual(m.current[canonical(PEER)], empty)
        self.assertEqual(m.position, 2)

    def test_same_id_different_bytes(self):
        m = ConsentModel()
        m.submit("a", payload([]))
        self.assertEqual(m.submit("a", payload([VOICE]))[0], "conflict")

    def test_station_is_identity(self):
        m = ConsentModel()
        other = copy.deepcopy(PEER)
        other["actor_id"]["account_id"]["station_id"] = "station-b"
        m.submit("a", payload([VOICE]))
        self.assertEqual(m.submit("b", payload([], peer=other))[0], "accepted")
        self.assertEqual(len(m.current), 2)

    def test_revoke_preserves_all_other_fields(self):
        self.assertTrue(mimi_diff([VOICE, PRESENCE], [PRESENCE], "voice_call", "revoke"))
        self.assertFalse(mimi_diff([VOICE, PRESENCE], [], "voice_call", "revoke"))
        changed = {**PRESENCE, "constraints": []}
        self.assertFalse(mimi_diff([VOICE, PRESENCE], [changed], "voice_call", "revoke"))

    def test_optional_presence_matters(self):
        self.assertFalse(mimi_diff([VOICE, {"consent_scope": "presence", "constraints": []}],
                                   [{"consent_scope": "presence"}], "voice_call", "deny"))

    def test_deny_expired_is_legal_missing_is_not(self):
        self.assertTrue(mimi_diff([VOICE], [], "voice_call", "deny"))
        self.assertFalse(mimi_diff([], [], "voice_call", "deny"))
        self.assertFalse(mimi_diff([PRESENCE], [PRESENCE], "voice_call", "revoke"))

    def test_accept_only_correlated_scope(self):
        self.assertTrue(mimi_diff([PRESENCE], [VOICE, PRESENCE], "voice_call", "accept"))
        self.assertFalse(mimi_diff([PRESENCE], [VOICE], "voice_call", "accept"))
        self.assertFalse(mimi_diff([], [], "voice_call", "accept"))

    def test_two_correlations_and_historical_retry(self):
        m = ConsentModel()
        one = {"id": "one", "peer": PEER, "scope": "voice_call", "decision": "accept"}
        two = {"id": "two", "peer": PEER, "scope": "presence", "decision": "accept"}
        original = payload([VOICE])
        _, first = m.submit("a", original, correlation=one)
        self.assertEqual(m.submit("b", payload([PRESENCE]), correlation=two)[0], "stale")
        _, later = m.submit("c", payload([VOICE, PRESENCE], first["revision"]), correlation=two)
        self.assertEqual(m.submit("a", original, correlation=one), ("replay", first))
        self.assertEqual(m.current[canonical(PEER)], later)
        self.assertEqual(m.submit("a", original, correlation=two)[0], "conflict")

    def test_retry_rechecks_disclosure(self):
        m = ConsentModel()
        m.submit("a", payload([]))
        self.assertEqual(m.submit("a", payload([]), authorized=False), ("denied", None))

    def test_duplicate_any_and_order_reject(self):
        for entries in [[VOICE, VOICE], [PRESENCE, VOICE], [{"consent_scope": "any"}]]:
            self.assertFalse(valid_permissions(entries))
            m = ConsentModel()
            self.assertEqual(m.submit("a", payload(entries))[0], "invalid")
            self.assertEqual(m.current, {})


# --- Suite section: test_direct_conversation_structure ---
"""Mutation tests for the active Direct Conversation structure gate."""

import sys
import copy
import unittest
from unittest.mock import patch

from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint.core import Lint, load_json
from tools.artifact_lint import collaboration_and_mls as gate


class DirectConversationStructureTests(unittest.TestCase):
    def test_current_contract_and_all_wire_vectors(self):
        lint = Lint()
        gate.check_direct_conversation_structure(lint)
        self.assertEqual(lint.errors, [])

    def test_every_field_boundary_is_enforced(self):
        baseline = load_json(Lint(), gate.DIRECT_CONVERSATION_STRUCTURE_CONTRACT)
        source = next(row for row in baseline["authority_source_registry"]["sources"]
                      if row["authority_source_id"] == "ak.authority.direct_conversation_participant.v1")
        for key in ("scope", "main_archive", "bootstrap", "revocation", "topic", "chat_rank", "chat_update_paths", "space_kinds"):
            with self.subTest(key=key):
                value = copy.deepcopy(baseline)
                row = next(row for row in value["authority_source_registry"]["sources"]
                           if row["authority_source_id"] == source["authority_source_id"])
                row["structural_contract"][key] = "allow_all"
                def read(lint, path):
                    return value if path == gate.DIRECT_CONVERSATION_STRUCTURE_CONTRACT else load_json(lint, path)
                lint = Lint()
                with patch.object(gate, "load_json", read):
                    gate.check_direct_conversation_structure(lint)
                self.assertTrue(lint.errors)

    def test_wire_expectation_flip_is_detected(self):
        value = load_json(Lint(), gate.DIRECT_CONVERSATION_STRUCTURE_FIXTURE)
        for index in range(len(value["cases"])):
            with self.subTest(index=index):
                changed = copy.deepcopy(value)
                changed["cases"][index]["expect_valid"] = not changed["cases"][index]["expect_valid"]
                def read(lint, path):
                    return changed if path == gate.DIRECT_CONVERSATION_STRUCTURE_FIXTURE else load_json(lint, path)
                lint = Lint()
                with patch.object(gate, "load_json", read):
                    gate.check_direct_conversation_structure(lint)
                self.assertTrue(lint.errors)

    def test_list_and_board_cannot_replace_the_topic_subtype(self):
        baseline = load_json(Lint(), gate.DIRECT_CONVERSATION_STRUCTURE_CONTRACT)
        for kind in ("list", "board"):
            with self.subTest(kind=kind):
                changed = copy.deepcopy(baseline)
                source = next(row for row in changed["authority_source_registry"]["sources"]
                              if row["authority_source_id"] == "ak.authority.direct_conversation_participant.v1")
                source["structural_contract"]["space_kinds"] = [kind]
                def read(lint, path):
                    return changed if path == gate.DIRECT_CONVERSATION_STRUCTURE_CONTRACT else load_json(lint, path)
                lint = Lint()
                with patch.object(gate, "load_json", read):
                    gate.check_direct_conversation_structure(lint)
                self.assertTrue(lint.errors)

    def test_personal_watch_cannot_be_removed_or_widened(self):
        baseline = load_json(Lint(), gate.DIRECT_CONVERSATION_STRUCTURE_CONTRACT)
        for mutation in range(4):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(baseline)
                source = next(row for row in changed["authority_source_registry"]["sources"]
                              if row["authority_source_id"] == "ak.authority.direct_conversation_participant.v1")
                if mutation == 0:
                    source["event_action_allowlist"].remove("ak.strand.watch.set")
                elif mutation == 1:
                    source["action_allowlist"].append("ak.strand.watch.set.others")
                elif mutation == 2:
                    source["personal_watch_contract"]["watcher"] = "either_participant"
                else:
                    bootstrap = next(row for row in changed["authority_source_registry"]["sources"]
                                     if row["authority_source_id"] == "ak.authority.direct_conversation_bootstrap_participant.v1")
                    bootstrap["action_allowlist"].append("ak.strand.watch.set")
                def read(lint, path):
                    return changed if path == gate.DIRECT_CONVERSATION_STRUCTURE_CONTRACT else load_json(lint, path)
                lint = Lint()
                with patch.object(gate, "load_json", read):
                    gate.check_direct_conversation_structure(lint)
                self.assertTrue(lint.errors)


# --- Suite section: test_direct_structure_execution ---
"""Publish only observed JSON Schema outcomes for the direct structure suite."""
import json
import sys
import unittest

from tools.artifact_lint.collaboration_and_mls import Lint, check_direct_conversation_structure


def results():
    lint = Lint()
    observed = []
    check_direct_conversation_structure(lint, observed)
    if lint.errors:
        raise ValueError(lint.errors)
    return observed


class DirectStructureTests(unittest.TestCase):
    def test_all(self):
        self.assertEqual(len(results()), 37)


# --- Suite section: test_read_receipt_scope_policy ---
"""Mutation regressions for the scope-local receipt policy release gate."""

import copy
import json
import unittest
from unittest.mock import patch

from tools.artifact_lint import collaboration_and_mls as contract
from tools.artifact_lint.core import ARTIFACTS, Lint


class ScopeReadReceiptPolicyTest(unittest.TestCase):
    def setUp(self):
        self.documents = {
            path: json.loads(path.read_text(encoding="utf-8"))
            for path in [contract.READ_RECEIPT_SCOPE_POLICY_FIXTURE, ARTIFACTS / "registry/contract-registry.json",
                         ARTIFACTS / "schemas/event-envelope.schema.json"]
        }

    def run_gate(self):
        lint = Lint()
        with patch.object(contract, "load_json", side_effect=lambda _, path: self.documents[path]):
            contract.check_read_receipt_scope_policy(lint)
        return lint.errors

    def writer(self):
        return next(row for row in self.documents[ARTIFACTS / "registry/contract-registry.json"]
                    ["event_kind_registry"]["event_kinds"] if row["event_kind"] == contract.KIND)

    def test_canonical_vectors_execute(self):
        self.assertEqual(self.run_gate(), [])

    def test_second_scope_coordinate_is_rejected(self):
        self.writer()["state_writes"][0]["state_selector"] = {"kind": "field", "field": "envelope.scope_ref"}
        self.assertTrue(self.run_gate())

    def test_payload_merge_is_rejected(self):
        self.writer()["state_writes"][0]["state_projection"]["kind"] = "merge"
        self.assertTrue(self.run_gate())

    def test_second_writer_is_rejected(self):
        catalog = self.documents[ARTIFACTS / "registry/contract-registry.json"]
        duplicate = copy.deepcopy(self.writer())
        duplicate["event_kind"] = "ak.example.read_receipt_policy"
        catalog["event_kind_registry"]["event_kinds"].append(duplicate)
        self.assertTrue(self.run_gate())

    def test_foreign_policy_fallback_is_rejected(self):
        fixture = self.documents[contract.READ_RECEIPT_SCOPE_POLICY_FIXTURE]
        row = next(row for row in fixture["decision_cases"]
                   if row["name"] == "foreign_disabled_does_not_disable_target")
        row["expected"] = {"send": False, "display": False}
        self.assertTrue(self.run_gate())

    def test_missing_current_cannot_be_reclassified_as_absence(self):
        fixture = self.documents[contract.READ_RECEIPT_SCOPE_POLICY_FIXTURE]
        row = next(row for row in fixture["decision_cases"] if row["name"] == "missing_current")
        row["expected"] = {"send": True, "display": True}
        self.assertTrue(self.run_gate())

    def test_broader_event_scope_union_is_rejected(self):
        envelope = self.documents[ARTIFACTS / "schemas/event-envelope.schema.json"]
        branch = next(row for row in envelope["allOf"]
                      if row.get("if", {}).get("properties", {}).get("kind", {}).get("const") == contract.KIND)
        branch["then"]["properties"]["scope_ref"] = {"$ref": "#/$defs/scope_ref"}
        self.assertTrue(self.run_gate())


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
