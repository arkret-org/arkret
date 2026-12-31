from __future__ import annotations

import sys
import unittest


# --- Suite section: test_account_identity_carrier_closure_lint ---
"""Mutation tests for exact account/actor carriers and re-anchor authority."""


import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

TEST_ACCOUNT_IDENTITY_CARRIER_CLOSURE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_ACCOUNT_IDENTITY_CARRIER_CLOSURE_LINT_ROOT))

from tools.artifact_lint import bindings, core, schemas


class AccountIdentityCarrierClosureTest(unittest.TestCase):
    def check(self, filename=None, mutate=None, reanchor=False):
        original = schemas.load_json

        def load(lint, path):
            value = original(lint, path)
            if path.name == filename:
                value = copy.deepcopy(value)
                mutate(value)
            return value

        lint = core.Lint()
        with patch.object(schemas, "load_json", load):
            if reanchor:
                schemas.check_account_identity_carrier_closure(lint)
            else:
                schemas.check_account_identity_carrier_closure(lint)
        return lint.errors

    def test_current_carriers_pass(self):
        self.assertEqual(self.check(), [])
        self.assertEqual(self.check(reanchor=True), [])

    def test_actor_filter_cannot_fall_back_to_core(self):
        def mutate(value):
            value["$defs"]["events_subscribe_parameters"]["properties"]["actor_ids"]["items"]["$ref"] = "./common-ids.schema.json#/$defs/did_core_id"

        self.assertTrue(self.check("committed-event-subscribe-frame.schema.json", mutate))

    def test_key_map_cannot_return(self):
        def mutate(value):
            value["$defs"]["query_account_device_entries"] = {"type": "object"}

        self.assertTrue(self.check("keys-operations.schema.json", mutate))

    def test_profile_identity_must_be_required(self):
        def mutate(value):
            value["$defs"]["state_at_window_start"]["properties"]["actor_profiles"]["items"]["required"] = []

        self.assertTrue(self.check("account-subscribe-frame.schema.json", mutate))

    def test_via_ids_cannot_return(self):
        def mutate(value):
            value["$defs"]["membership_payload"]["properties"]["via_ids"] = {"type": "array"}

        self.assertTrue(self.check("event-payload.schema.json", mutate))

    def test_reanchor_cannot_restore_split_pair(self):
        def mutate(value):
            value["$defs"]["device_reanchor_payload"]["properties"]["station_id"] = {"type": "string"}

        self.assertTrue(self.check("event-payload.schema.json", mutate, reanchor=True))

    def test_reanchor_cannot_duplicate_authenticated_account(self):
        def mutate(value):
            value["$defs"]["device_reanchor_payload"]["properties"]["account_id"] = {"type": "object"}

        self.assertTrue(self.check("event-payload.schema.json", mutate, reanchor=True))

    def test_post_subscription_uses_typed_actor_objects(self):
        lint = core.Lint()
        bindings.check_openapi_core_selector_constraints(lint)
        self.assertEqual(lint.errors, [])

    def test_post_subscription_cannot_restore_bare_did_items(self):
        original = bindings.resolve_openapi_schema_node
        changes = []

        def resolve(*args):
            value = copy.deepcopy(original(*args))
            if "actor_ids" in value.get("properties", {}):
                changes.append(value)
                value["properties"]["actor_ids"]["items"] = {
                    "$ref": "./common-ids.schema.json#/$defs/did_core_id"
                }
            return value

        lint = core.Lint()
        with patch.object(bindings, "resolve_openapi_schema_node", resolve):
            bindings.check_openapi_core_selector_constraints(lint)
        self.assertEqual(len(changes), 1)
        self.assertTrue(any("actor_ids" in error for error in lint.errors), lint.errors)


# --- Suite section: test_account_revision_stale_lint ---
"""Mutation checks for the independently required stale-prefix recovery."""

import copy
import json
import unittest
import sys
from pathlib import Path

TEST_ACCOUNT_REVISION_STALE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_ACCOUNT_REVISION_STALE_LINT_ROOT))

from tools.artifact_lint import identity_and_authz as _stale_gate
from tools.artifact_lint.core import Lint


class AccountRevisionStaleTests(unittest.TestCase):
    def setUp(self):
        self.schema, self.mapping, self.fixture = [
            json.loads(path.read_text(encoding="utf-8"))
            for path in (
                _stale_gate.ACCOUNT_REVISION_STALE_SCHEMA,
                _stale_gate.MAPPING,
                _stale_gate.ACCOUNT_REVISION_STALE_FIXTURE,
            )
        ]

    def test_current_contract(self):
        lint = Lint()
        _stale_gate.check_account_revision_stale(lint)
        self.assertEqual(lint.errors, [])

    def test_case_mutations_fail(self):
        for field, value in [
            ("baseline_redone", True),
            ("discard_old_cursor", True),
            ("checkpoint_advanced_on_error", True),
            ("delivery_acks_invalidated", True),
            ("mls_private_state_deleted", True),
            ("fresh_process_readback", False),
            ("expected_client_action", "wait_without_backfill"),
        ]:
            with self.subTest(field=field):
                fixture = copy.deepcopy(self.fixture)
                case = next(row for row in fixture["reconnect"] if row["name"] == _stale_gate.CASE)
                case[field] = value
                self.assertTrue(_stale_gate.contract_errors(self.schema, self.mapping, fixture))

    def test_replaced_continuation_fails(self):
        case = next(row for row in self.fixture["reconnect"] if row["name"] == _stale_gate.CASE)
        case["response_problem"]["continuation_cursor"] = "ak:cursor:replaced"
        self.assertTrue(_stale_gate.contract_errors(self.schema, self.mapping, self.fixture))

    def test_missing_case_or_required_carrier_fails(self):
        self.fixture["reconnect"] = [row for row in self.fixture["reconnect"] if row["name"] != _stale_gate.CASE]
        self.assertTrue(_stale_gate.contract_errors(self.schema, self.mapping, self.fixture))
        self.schema["$defs"]["account_revision_stale_problem"]["allOf"][1]["required"] = []
        self.assertIn("carrier must require continuation_cursor", _stale_gate.contract_errors(self.schema, self.mapping, self.fixture))


# --- Suite section: test_account_status_issuer_genesis_lint ---
"""Mutation tests for the Account Authority issuer-ledger genesis contract."""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_ACCOUNT_STATUS_ISSUER_GENESIS_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_ACCOUNT_STATUS_ISSUER_GENESIS_LINT_ROOT))

from tools.artifact_lint import identity_and_authz as gate
from tools.artifact_lint.core import schema_validator


def _fixture() -> dict:
    return json.loads(gate.FIXTURE_PATH.read_text(encoding="utf-8"))


class AccountStatusIssuerGenesisLintTest(unittest.TestCase):
    def setUp(self) -> None:
        self.body = _fixture()
        self.real_load_json = gate.load_json

    def tearDown(self) -> None:
        gate.load_json = self.real_load_json

    def run_gate(self, body: dict) -> list[str]:
        gate.load_json = (
            lambda lint, path: body
            if path == gate.FIXTURE_PATH
            else self.real_load_json(lint, path)
        )
        lint = gate.Lint()
        gate.check_account_status_issuer_genesis(lint)
        return list(lint.errors)

    def point(self, body: dict) -> dict:
        return body["security_evidence"][0]["decision_points"][0]

    def test_committed_fixture_passes(self) -> None:
        self.assertEqual(self.run_gate(self.body), [])

    def test_retired_effective_at_is_rejected_for_all_time_relations(self) -> None:
        for timestamp in ("2026-08-05T00:00:00.000Z", "2026-08-06T00:00:00.000Z", "2026-08-07T00:00:00.000Z"):
            with self.subTest(timestamp=timestamp):
                body = copy.deepcopy(self.body)
                body["ledger"]["records"][0]["record"]["effective_at"] = timestamp
                self.assertTrue(any("retired effective_at" in error for error in self.run_gate(body)))

    def test_record_id_and_signature_drift_is_rejected(self) -> None:
        body = copy.deepcopy(self.body)
        body["ledger"]["records"][0]["record"]["proof"]["jws"] = "a..b"
        self.assertTrue(any("transcript drift" in error for error in self.run_gate(body)))

    def test_wire_schema_rejects_retired_time_in_signed_record(self) -> None:
        validator = schema_validator(gate.SCHEMA_PATH, "#/$defs/account_status_record")
        record = self.body["ledger"]["records"][0]["record"]
        self.assertEqual(list(validator.iter_errors(record)), [])
        for timestamp in ("2026-08-05T00:00:00.000Z", "2026-08-06T00:00:00.000Z", "2026-08-07T00:00:00.000Z"):
            changed = dict(record, effective_at=timestamp)
            self.assertTrue(list(validator.iter_errors(changed)))

    def test_station_checkpoint_wait_turns_the_gate_red(self) -> None:
        body = copy.deepcopy(self.body)
        body["genesis_rules"]["waits_for_station_checkpoint"] = True
        self.assertTrue(
            any("waits_for_station_checkpoint" in error for error in self.run_gate(body))
        )

    def test_stream_commit_wait_turns_the_gate_red(self) -> None:
        body = copy.deepcopy(self.body)
        body["genesis_rules"]["waits_for_stream_commit"] = True
        self.assertTrue(any("waits_for_stream_commit" in error for error in self.run_gate(body)))

    def test_reversed_requirement_turns_the_gate_red(self) -> None:
        body = copy.deepcopy(self.body)
        self.point(body)["requirement"] = (
            "The genesis record waits for the Station checkpoint and the StreamCommit."
        )
        self.assertTrue(any("no-wait contract" in error for error in self.run_gate(body)))

    def test_wrong_evidence_pointer_turns_the_gate_red(self) -> None:
        body = copy.deepcopy(self.body)
        self.point(body)["evidence"] = ["/ledger"]
        self.assertTrue(any("evidence must be exactly" in error for error in self.run_gate(body)))

    def test_runner_wires_the_gate(self) -> None:
        source = (TEST_ACCOUNT_STATUS_ISSUER_GENESIS_LINT_ROOT / "tools" / "artifact_lint" / "runner.py").read_text(encoding="utf-8")
        self.assertIn("check_account_status_issuer_genesis(lint)", source)

    def test_gate_unsigned_core_digest_substitution_is_rejected(self):
        body = copy.deepcopy(self.body)
        case = body["controller_gate_basis_contract"]["cases"][2]
        case["gate"]["basis"]["status_record_digest"] = case["private_current_record"]["proof"]["payload_digest"]
        self.assertTrue(self.run_gate(body))

    def test_successor_active_may_not_restore_binding_default(self):
        body = copy.deepcopy(self.body)
        cases = body["controller_gate_basis_contract"]["cases"]
        cases[1]["gate"]["basis"] = copy.deepcopy(cases[0]["gate"]["basis"])
        self.assertTrue(self.run_gate(body))

    def test_actual_signed_record_or_gate_leaf_mutations_are_rejected(self):
        from tools.generators.regenerate_controller_gate_basis_fixture import verify_case
        mutations = [
            lambda c: c["private_current_record"].__setitem__("binding_revision", 2),
            lambda c: c["private_current_record"]["account_id"].__setitem__("station_id", "ak:did_core:webvh:zOtherStation"),
            lambda c: c["private_current_record"].__setitem__("principal_control_realm_id", "ak:realm:" + "A"*44),
            lambda c: c["private_current_record"]["proof"].__setitem__("signature", c["private_predecessor"]["proof"]["signature"]),
            lambda c: c["gate"]["basis"].__setitem__("status_record_digest", "sha256:" + "0"*64),
            lambda c: c["gate"]["basis"].__setitem__("account_status_record_id", c["private_predecessor"]["account_status_record_id"]),
            lambda c: c["gate"]["proof"].__setitem__("signature", c["private_current_record"]["proof"]["signature"]),
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutations.index(mutation)):
                case = copy.deepcopy(self.body["controller_gate_basis_contract"]["cases"][2])
                mutation(case)
                with self.assertRaises(Exception):
                    verify_case(case)

    def test_gate_schema_accepts_original_six_statuses_and_rejects_old_or_private_fields(self):
        v = schema_validator(TEST_ACCOUNT_STATUS_ISSUER_GENESIS_LINT_ROOT / "spec/v1/artifacts/schemas/agent-authority-evidence.schema.json", "#/$defs/controller_account_gate_attestation")
        cases = self.body["controller_gate_basis_contract"]["cases"]
        for case in cases:
            v.validate(case["gate"])
        base = cases[2]["gate"]
        bad = [
            {"kind": "account_status_event", "status_event_id": "ak:event:"+"A"*44, "status_checkpoint_digest": "sha256:"+"b"*64},
            dict(base["basis"], account_status_record_id="ak:event:"+"A"*44),
            dict(base["basis"], status_record_digest="blake3:"+"b"*64),
            dict(base["basis"], status_record_digest=None),
            dict(base["basis"], status_sequence=2),
            dict(base["basis"], account_id=cases[2]["private_current_record"]["account_id"]),
            dict(base["basis"], principal_control_realm_id=cases[2]["private_current_record"]["principal_control_realm_id"]),
            dict(base["basis"], record=cases[2]["private_current_record"]),
        ]
        for basis in bad:
            body=copy.deepcopy(base); body["basis"]=basis
            self.assertTrue(list(v.iter_errors(body)))

    def test_binding_default_inactive_schema_is_rejected(self):
        validator = schema_validator(TEST_ACCOUNT_STATUS_ISSUER_GENESIS_LINT_ROOT / "spec/v1/artifacts/schemas/agent-authority-evidence.schema.json", "#/$defs/controller_account_gate_attestation")
        gate=copy.deepcopy(self.body["controller_gate_basis_contract"]["cases"][0]["gate"])
        gate["status"]="locked"
        self.assertTrue(list(validator.iter_errors(gate)))

    def test_true_resigned_other_binding_record_is_not_the_current_binding(self):
        from tools.generators.regenerate_controller_gate_basis_fixture import record, verify_case, digest, sign_gate, gate_bytes
        case=copy.deepcopy(self.body["controller_gate_basis_contract"]["cases"][2])
        changed=copy.deepcopy(case["private_current_record"]); changed["binding_revision"]+=1
        changed=record(changed,2,"soft_logged_out",case["private_predecessor"])
        case["private_current_record"]=changed
        case["gate"]["basis"]={"kind":"account_status_record","account_status_record_id":changed["account_status_record_id"],"status_record_digest":digest(changed)}
        case["gate"]["proof"]["signature"]=sign_gate(gate_bytes(case["gate"]))
        with self.assertRaisesRegex(ValueError,"complete private binding"):
            verify_case(case)

    def test_stable_default_source_decisions_cover_absence_and_complete_initial_tuple(self):
        from tools.generators.regenerate_controller_gate_basis_fixture import default_allowed
        decisions=self.body["controller_gate_basis_contract"]["default_decisions"]
        self.assertEqual(len(decisions),8)
        for decision in decisions:
            self.assertIs(default_allowed(decision["binding"],decision["head"],decision["user_active"]),decision["allowed"])
        body=copy.deepcopy(self.body)
        body["controller_gate_basis_contract"]["default_decisions"][3]["allowed"]=True
        self.assertTrue(self.run_gate(body))


# --- Suite section: test_account_status_replica_decision_table_lint ---
"""Mutation tests for the account-status replica classification decision table.

The gap this table closes is a silent one: section 3.1 named the durable head as
the baseline for every branch except `same sequence + same id`, so an implementation
could classify a resubmitted lower-sequence record against a retained history
row and answer `duplicate` where the rest of the ecosystem answers
`failed_precondition` + `account_status_record_stale`. Each case below
reintroduces that ambiguity in the shape it would actually take and asserts the
gate rejects it.
"""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_ACCOUNT_STATUS_REPLICA_DECISION_TABLE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_ACCOUNT_STATUS_REPLICA_DECISION_TABLE_LINT_ROOT))

from tools.artifact_lint import identity_and_authz as lint_module

TABLE = lint_module.TABLE_PATH


def _load(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


class AccountStatusReplicaDecisionTableTest(unittest.TestCase):
    def setUp(self) -> None:
        self.table = _load(TABLE)
        self.real_load_json = lint_module.load_json

    def tearDown(self) -> None:
        lint_module.load_json = self.real_load_json

    def _run(self, table: object) -> list[str]:
        def fake_load_json(lint: object, path: Path) -> object:
            if path == TABLE:
                return table
            return self.real_load_json(lint, path)

        lint_module.load_json = fake_load_json
        lint = lint_module.Lint()
        lint_module.check_account_status_replica_decision_table(lint)
        return list(lint.errors)

    def _mutate(self) -> dict:
        return copy.deepcopy(self.table)

    def _row(self, table: dict, name: str) -> dict:
        for row in table["classifications"]:
            if row["name"] == name:
                return row
        raise AssertionError(f"missing classification {name!r}")

    def test_committed_table_passes(self) -> None:
        self.assertEqual(self._run(self.table), [])

    def test_baseline_is_the_durable_head(self) -> None:
        self.assertEqual(self.table["comparison_baseline"], "durable_replica_head")

    def test_history_row_baseline_is_rejected(self) -> None:
        table = self._mutate()
        self._row(table, "stale")["condition"] = (
            "submitted.status_sequence < head.status_sequence && "
            "submitted.account_status_record_id != history_row.account_status_record_id"
        )
        errors = self._run(table)
        self.assertTrue(any("only legal operands" in error for error in errors), errors)

    def test_duplicate_not_conditioned_on_head_is_rejected(self) -> None:
        table = self._mutate()
        self._row(table, "duplicate")["condition"] = (
            "submitted.status_sequence == submitted.status_sequence"
        )
        errors = self._run(table)
        self.assertTrue(
            any("duplicate row must be conditioned on the durable head" in error for error in errors),
            errors,
        )

    def test_stale_row_without_the_byte_identical_rule_is_rejected(self) -> None:
        table = self._mutate()
        self._row(table, "stale")["description"] = "The submission is below the durable head."
        errors = self._run(table)
        self.assertTrue(any("byte-identical" in error for error in errors), errors)

    def test_dropping_the_stale_branch_is_rejected(self) -> None:
        table = self._mutate()
        table["classifications"] = [
            row for row in table["classifications"] if row["name"] != "stale"
        ]
        errors = self._run(table)
        self.assertTrue(any("not exhaustive" in error for error in errors), errors)
        self.assertTrue(
            any("missing account_status_record_stale classification" in error for error in errors),
            errors,
        )

    def test_binding_rollback_after_a_sequence_row_is_rejected(self) -> None:
        table = self._mutate()
        rows = table["classifications"]
        rollback = rows.pop(0)
        rows.append(rollback)
        errors = self._run(table)
        self.assertTrue(
            any("must be evaluated before every sequence row" in error for error in errors), errors
        )

    def test_stale_marked_retryable_is_rejected(self) -> None:
        table = self._mutate()
        self._row(table, "stale")["retryable_for_exact_record"] = True
        errors = self._run(table)
        self.assertTrue(
            any("only dependency_missing may do that" in error for error in errors), errors
        )

    def test_rejected_row_with_a_replica_write_is_rejected(self) -> None:
        table = self._mutate()
        self._row(table, "fork_same_sequence")["replica_writes"] = "advance"
        errors = self._run(table)
        self.assertTrue(
            any("zero replica writes unless the outcome is accepted" in error for error in errors),
            errors,
        )

    def test_unregistered_reason_code_is_rejected(self) -> None:
        table = self._mutate()
        self._row(table, "stale")["reason_code"] = "account_status_record_outdated"
        errors = self._run(table)
        self.assertTrue(
            any("must be an account_status error code" in error for error in errors), errors
        )

    def test_head_absent_row_comparing_against_head_is_rejected(self) -> None:
        table = self._mutate()
        self._row(table, "genesis_admission")["condition"] = "submitted.status_sequence == head.status_sequence"
        errors = self._run(table)
        self.assertTrue(
            any("compares against head fields while head_state is 'absent'" in error for error in errors),
            errors,
        )

    def test_non_rejected_row_carrying_a_reason_code_is_rejected(self) -> None:
        table = self._mutate()
        self._row(table, "duplicate")["reason_code"] = "account_status_record_stale"
        errors = self._run(table)
        self.assertTrue(
            any("must carry null error_code and reason_code" in error for error in errors), errors
        )


class AccountStatusStaleErrorDescriptionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.real_load_json = lint_module.load_json
        self.error_codes = _load(lint_module.ERROR_CODE_PATH)

    def tearDown(self) -> None:
        lint_module.load_json = self.real_load_json

    def _run(self, error_codes: object) -> list[str]:
        def fake_load_json(lint: object, path: Path) -> object:
            if path == lint_module.ERROR_CODE_PATH:
                return error_codes
            return self.real_load_json(lint, path)

        lint_module.load_json = fake_load_json
        lint = lint_module.Lint()
        lint_module.check_account_status_replica_decision_table(lint)
        return list(lint.errors)

    def test_description_without_the_byte_identical_rule_is_rejected(self) -> None:
        codes = copy.deepcopy(self.error_codes)
        for row in codes["reason_codes"]:
            if row.get("code") == "account_status_record_stale":
                row["description"] = (
                    "A lower status_sequence than the durable replica head. "
                    "See registry/account-status-replica-decision-table.json."
                )
        errors = self._run(codes)
        self.assertTrue(any("byte-identical" in error for error in errors), errors)


# --- Suite section: test_agent_key_identifier_projection ---
"""Agent key selectors retain one lexical contract before and after projection."""

import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

SCHEMAS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/schemas"
CARRIERS = [
    ("event-payload.schema.json", "/$defs/agent_key_id"),
    ("event-payload.schema.json", "/$defs/agent_key_authorize_payload/properties/key_id"),
    ("event-payload.schema.json", "/$defs/agent_key_revoke_payload/properties/key_id"),
    ("agent-operations.schema.json", "/$defs/agent_key_authorization_state/properties/key_id"),
    ("agent-authority-evidence.schema.json", "/$defs/agent_key_authorization/properties/agent_key_id"),
    ("current-state.schema.json", "/$defs/current_agent_key/properties/selector/properties/agent_key_id"),
]


class AgentKeyIdentifierProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.documents = {path.name: json.loads(path.read_text(encoding="utf-8"))
                         for path in SCHEMAS.glob("*.json")}
        cls.registry = Registry().with_resources(
            (document["$id"], Resource.from_contents(document))
            for document in cls.documents.values()
        )

    def accepts(self, file, pointer, value):
        document = self.documents[file]
        validator = Draft202012Validator(
            {"$ref": document["$id"] + "#" + pointer}, registry=self.registry
        )
        return validator.is_valid(value)

    def test_all_carriers_share_bounded_namespace_and_existing_vocabulary(self):
        prefix = "did:web:example.org#"
        unicode_did = "did:web:" + "\U0001f980" * 246 + "#k"
        self.assertEqual(len(unicode_did), 256)
        cases = [("runtime-key_1:main", True), ("a" * 128, True), ("a" * 129, False), ("did:key", False),
                 (prefix + "runtime", False),
                 (unicode_did, False), (unicode_did.replace("#k", "a#k"), False),
                 (prefix + "\U0001f980", False),
                 ("", False), ("ak:key:example", False), ("a" * 257, False),
                 (prefix + "k" * (257 - len(prefix)), False),
                 (" ", False), ("local key", False), ("local#fragment", False),
                 ("local\n", False), (prefix + "key\n", False)]
        for file, pointer in CARRIERS:
            for value, expected in cases:
                with self.subTest(file=file, pointer=pointer, value=value):
                    self.assertEqual(self.accepts(file, pointer, value), expected)

    def test_projection_references_the_event_terminal_without_redeclaration(self):
        key = self.documents["agent-operations.schema.json"]["$defs"][
            "agent_key_authorization_state"]["properties"]["key_id"]
        self.assertEqual(key, {"$ref": "./event-payload.schema.json#/$defs/agent_key_id"})

    def test_paired_event_and_projection_acceptance_never_diverges(self):
        samples = ["key-1", "a" * 256, "a" * 257, "ak:key:example",
                   "did:web:" + "a" * 250 + ".example#runtime-key", "value with spaces"]
        for value in samples:
            event = self.accepts("event-payload.schema.json", "/$defs/agent_key_id", value)
            for file, pointer in CARRIERS[1:]:
                with self.subTest(value=value, file=file, pointer=pointer):
                    self.assertEqual(event, self.accepts(file, pointer, value))


# --- Suite section: test_did_binding_digest_fixture ---
"""DID document deletion known answers follow the complete current preimage."""


import copy
import hashlib
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tools.artifact_lint import fixtures as primitive_fixtures
from tools.artifact_lint.core import Lint
import tools.generators.regenerate_named_primitive_fixtures as generator
FIXTURE = Path(__file__).resolve().parents[3] / 'spec/v1/artifacts/fixtures/did-binding-digest-fixture.json'
PREFIXES = (
    'removing also_known_as MUST change the digest to ',
    'removing both also_known_as and metadata.primary_handle MUST change the digest to ',
)


def document_case(fixture):
    return next(case for case in fixture['cases'] if case['case_id'] == 'document_digest_normalized_projection')


def deletion_digests(document):
    preimage = copy.deepcopy(document)
    del preimage['also_known_as']
    result = []
    for remove_handle in (False, True):
        if remove_handle:
            del preimage['metadata']['primary_handle']
        encoded = json.dumps(preimage, ensure_ascii=False, sort_keys=True,
                             separators=(',', ':'), allow_nan=False).encode('utf-8')
        result.append('sha256:' + hashlib.sha256(encoded).hexdigest())
    return result


class DidBindingDigestFixtureTest(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads(FIXTURE.read_text(encoding='utf-8'))

    def assert_deletion_answers(self, fixture):
        case = document_case(fixture)
        digests = deletion_digests(case['input']['normalized_document'])
        for prefix, digest in zip(PREFIXES, digests):
            self.assertEqual([value for value in case['assertions'] if value.startswith(prefix)],
                             [prefix + digest])
            self.assertNotEqual(digest, case['expected']['document_digest'])

    def lint_fixture(self, fixture):
        original = primitive_fixtures.load_json

        def load(lint, path):
            return fixture if path == FIXTURE else original(lint, path)

        with patch.object(primitive_fixtures, 'load_json', side_effect=load):
            lint = Lint()
            primitive_fixtures.check_named_primitive_fixtures(lint)
        return [str(error) for error in lint.errors]

    def check_fixture(self, fixture):
        with patch.object(generator, 'NAMES', [FIXTURE.name]), \
                patch.object(Path, 'read_text', return_value=json.dumps(fixture)), \
                patch('sys.argv', ['regenerate_named_primitive_fixtures.py', '--check']), \
                redirect_stdout(io.StringIO()):
            return generator.main()

    def test_shipped_deletion_answers_match_independent_preimages(self):
        self.assert_deletion_answers(self.fixture)
        self.assertEqual(self.lint_fixture(self.fixture), [])
        self.assertEqual(self.check_fixture(self.fixture), 0)

    def test_unrelated_deletion_digests_fail_gate_and_check(self):
        stale = copy.deepcopy(self.fixture)
        case = document_case(stale)
        for prefix in PREFIXES:
            digest = 'sha256:' + '0' * 64
            index = next(index for index, value in enumerate(case['assertions']) if value.startswith(prefix))
            case['assertions'][index] = prefix + digest
        with self.assertRaises(AssertionError):
            self.assert_deletion_answers(stale)
        self.assertTrue(any(FIXTURE.name in error for error in self.lint_fixture(stale)))
        self.assertEqual(self.check_fixture(stale), 1)
        self.assertEqual(generator.build(FIXTURE.name, stale), self.fixture)

    def test_changed_document_refreshes_all_deletion_preimages(self):
        changed = copy.deepcopy(self.fixture)
        document_case(changed)['input']['normalized_document']['services'][0]['endpoint'] = 'https://other.example/'
        self.assertTrue(self.lint_fixture(changed))
        self.assertEqual(self.check_fixture(changed), 1)
        refreshed = generator.build(FIXTURE.name, changed)
        self.assert_deletion_answers(refreshed)
        self.assertEqual(document_case(refreshed)['input'], document_case(changed)['input'])
        self.assertEqual(refreshed['cases'][1:], self.fixture['cases'][1:])
        self.assertEqual(self.lint_fixture(refreshed), [])
        self.assertEqual(self.check_fixture(refreshed), 0)


# --- Suite section: test_did_core_projection_shape_lint ---
r"""Mutation tests for the ak:did_core projection-shape gate.

A `did:webvh` DID carries the SCID and the host-and-path in adjacent segments, and
`ak:did_core:webvh:<core>` is a projection of the first one only. Projecting the
second produces a value that satisfies the typed-ID payload pattern
(`[a-z0-9]+:[^\s/?#]+`), satisfies every schema that accepts a did_core, and still
names something no adapter can resolve. Four such values sat in two fixtures, one of
them inside an `expect_valid: true` case.
"""


import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TEST_DID_CORE_PROJECTION_SHAPE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_DID_CORE_PROJECTION_SHAPE_LINT_ROOT))

from tools.artifact_lint import fixtures as lint_fixtures


class DidCoreProjectionShapeLintTest(unittest.TestCase):
    def _lint_text(self, text: str) -> list[str]:
        lint = lint_fixtures.Lint()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic-fixture.json"
            path.write_text(text, encoding="utf-8", newline="\n")
            with (
                patch.object(lint_fixtures, "raw_artifact_files", return_value=[path]),
                patch.object(lint_fixtures, "markdown_files", return_value=[]),
            ):
                lint_fixtures.check_did_core_projection_shape(lint)
        return lint.errors

    def test_the_committed_corpus_projects_every_did_core_correctly(self) -> None:
        lint = lint_fixtures.Lint()
        lint_fixtures.check_did_core_projection_shape(lint)
        self.assertEqual(lint.errors, [])

    def test_a_host_projected_as_the_webvh_core_fails(self) -> None:
        # The shape that was committed: `push.example` is the host-and-path segment.
        errors = self._lint_text('{"destination_gateway_id": "ak:did_core:webvh:push.example"}')
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("projects a host-and-path", errors[0])

    def test_a_scid_and_host_pair_projected_as_the_core_fails(self) -> None:
        errors = self._lint_text(
            '{"principal_id": "ak:did_core:webvh:z6mkfixtureprincipal:example.test"}'
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("projects a host-and-path", errors[0])

    def test_a_validated_scid_passes(self) -> None:
        self.assertEqual(
            self._lint_text('{"principal_id": "ak:did_core:webvh:z6mkfixturealice"}'), []
        )

    def test_a_dotted_core_is_fine_for_a_method_that_projects_the_method_specific_id(self) -> None:
        # did:web's core IS the host-and-path, so the webvh rule must not reach it.
        self.assertEqual(self._lint_text('{"issuer_id": "ak:did_core:web:acme.example"}'), [])

    def test_an_unregistered_method_fails(self) -> None:
        errors = self._lint_text('{"issuer_id": "ak:did_core:plc:abcdef"}')
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("no registered DID method", errors[0])

    def test_a_documented_placeholder_is_not_a_value(self) -> None:
        self.assertEqual(self._lint_text("ak:did_core:webvh:<validated-scid>"), [])

    def test_the_rule_table_comes_from_the_adapter_registry(self) -> None:
        rules = lint_fixtures._did_core_core_shape_rules(lint_fixtures.Lint())
        self.assertEqual(rules["webvh"], "<validated-scid>")
        self.assertEqual(rules["web"], "<canonical-method-specific-id>")
        self.assertEqual(rules["key"], "<canonical-multibase-method-specific-id>")


# --- Suite section: test_did_method_adapter_evidence_kind_lint ---
"""evidence_kind single-source adapter routing gate.

method history evidence carries no adapter_version: the wire evidence_kind reverse-resolves
through contract-registry.json method_evidence_kind, which must therefore stay
unique across active adapters and cover exactly the schema branches.
"""


import copy
import sys
import unittest
from pathlib import Path

TEST_DID_METHOD_ADAPTER_EVIDENCE_KIND_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_DID_METHOD_ADAPTER_EVIDENCE_KIND_LINT_ROOT))

from tools.artifact_lint import core, schemas


SCHEMA_PATH = TEST_DID_METHOD_ADAPTER_EVIDENCE_KIND_LINT_ROOT / "spec" / "v1" / "artifacts" / "schemas" / "identity-resolution.schema.json"
REGISTRY_PATH = TEST_DID_METHOD_ADAPTER_EVIDENCE_KIND_LINT_ROOT / "spec" / "v1" / "artifacts" / "registry" / "contract-registry.json"


class _MutatingLint(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = core.parse_json_text(SCHEMA_PATH.read_text(encoding="utf-8"))
        cls.registry = core.parse_json_text(REGISTRY_PATH.read_text(encoding="utf-8"))

    def _run(self, schema_mutation=None, registry_mutation=None) -> list[str]:
        schema = copy.deepcopy(self.schema)
        registry = copy.deepcopy(self.registry)
        if schema_mutation is not None:
            schema_mutation(schema)
        if registry_mutation is not None:
            registry_mutation(registry["did_method_adapter_registry"])
        original_load_json = schemas.load_json

        def load_json_with_mutation(lint, path):
            if path.resolve() == SCHEMA_PATH.resolve():
                return schema
            if path.resolve() == REGISTRY_PATH.resolve():
                return registry
            return original_load_json(lint, path)

        schemas.load_json = load_json_with_mutation
        try:
            lint = schemas.Lint()
            schemas.check_did_method_adapter_evidence_kind_routing(lint)
            return lint.errors
        finally:
            schemas.load_json = original_load_json


class EvidenceKindRoutingTest(_MutatingLint):
    def test_current_contract_is_closed(self) -> None:
        self.assertEqual(self._run(), [])

    def test_duplicate_method_evidence_kind_fails(self) -> None:
        def mutate(registry) -> None:
            active = [row for row in registry["adapters"] if row.get("status") == "active"]
            active[1]["method_evidence_kind"] = active[0]["method_evidence_kind"]

        errors = self._run(registry_mutation=mutate)
        self.assertTrue(any("reuses method_evidence_kind" in error for error in errors), errors)

    def test_adapter_version_reintroduction_fails(self) -> None:
        def mutate(schema) -> None:
            branch = schema["$defs"]["did_key_method_history_evidence"]
            branch["properties"]["adapter_version"] = {"const": "did:key:1"}
            branch["required"].insert(0, "adapter_version")

        errors = self._run(schema_mutation=mutate)
        self.assertTrue(any("adapter_version must be derived from evidence_kind" in error for error in errors), errors)

    def test_branch_kind_without_active_adapter_fails(self) -> None:
        def mutate(schema) -> None:
            schema["$defs"]["did_key_method_history_evidence"]["properties"]["evidence_kind"]["const"] = "did_key_orphan"

        errors = self._run(schema_mutation=mutate)
        self.assertTrue(any("does not reverse-resolve" in error for error in errors), errors)
        self.assertTrue(any("has no $defs/method_history_evidence branch" in error for error in errors), errors)

    def test_inactive_adapter_kind_is_not_routable(self) -> None:
        def mutate(registry) -> None:
            for row in registry["adapters"]:
                if row.get("method_evidence_kind") == "did_web_document":
                    row["status"] = "retired"

        errors = self._run(registry_mutation=mutate)
        self.assertTrue(any("'did_web_document' does not reverse-resolve" in error for error in errors), errors)


# --- Suite section: test_did_method_role_eligibility_lint ---
"""Regression tests for registry-derived DID-method role eligibility."""


import copy
import sys
import unittest
from pathlib import Path

TEST_DID_METHOD_ROLE_ELIGIBILITY_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_DID_METHOD_ROLE_ELIGIBILITY_LINT_ROOT))

from tools.artifact_lint import schemas as lint_artifacts

PROFILES_PATH = (
    TEST_DID_METHOD_ROLE_ELIGIBILITY_LINT_ROOT / "spec" / "v1" / "artifacts" / "profiles" / "conformance-profiles.json"
).resolve()
ADAPTERS_PATH = (
    TEST_DID_METHOD_ROLE_ELIGIBILITY_LINT_ROOT / "spec" / "v1" / "artifacts" / "registry" / "contract-registry.json"
).resolve()


class PrincipalMethodAllowlistLintTest(unittest.TestCase):
    def _run(self, mutate) -> list[str]:
        original_load_json = lint_artifacts.load_json
        profiles = copy.deepcopy(
            original_load_json(lint_artifacts.Lint(), PROFILES_PATH)
        )
        adapters = copy.deepcopy(
            original_load_json(lint_artifacts.Lint(), ADAPTERS_PATH)
        )
        mutate(profiles, adapters["did_method_adapter_registry"])

        def load_json_with_mutation(lint, path):
            if path.resolve() == PROFILES_PATH:
                return profiles
            if path.resolve() == ADAPTERS_PATH:
                return adapters
            return original_load_json(lint, path)

        lint_artifacts.load_json = load_json_with_mutation
        try:
            lint = lint_artifacts.Lint()
            lint_artifacts.check_did_and_device_constraints(lint)
            return lint.errors
        finally:
            lint_artifacts.load_json = original_load_json

    def test_station_cannot_accept_a_no_history_adapter(self):
        def mutate(profiles, adapters):
            adapters["role_requirements"]["station"] = adapters["role_requirements"]["service"]

        self.assertTrue(any("Station requires" in error for error in self._run(mutate)))

    def test_station_profile_matches_registry_version(self):
        def mutate(profiles, adapters):
            profiles["profile_requirements"]["ak.profile.station.v1"]["service_did_adapter"] = "did:web:1"

        self.assertTrue(any("Station requires" in error for error in self._run(mutate)))

    def test_independent_verification_is_optional(self):
        def mutate(profiles, adapters):
            profiles["profile_requirements"]["ak.profile.full_client.v1"]["inherits"].append(
                "ak.profile.contact_device_verification.v1"
            )

        self.assertTrue(any("contact device verification optional" in error for error in self._run(mutate)))

    def test_personal_node_cannot_add_did_key_as_human_anchor(self) -> None:
        def mutate(profiles, _adapters):
            profiles["profile_requirements"]["ak.profile.personal_node.v1"][
                "identity"
            ]["allowed_principal_methods"] = ["did:webvh", "did:key"]

        errors = self._run(mutate)
        self.assertTrue(
            any(
                "ak.profile.personal_node.v1" in error
                and "registry-derived human principal anchor allowlist ['did:webvh']" in error
                for error in errors
            ),
            errors,
        )

    def test_service_profile_cannot_admit_did_key(self) -> None:
        def mutate(profiles, _adapters):
            profiles["profile_requirements"]["ak.profile.personal_node.v1"][
                "identity"
            ]["allowed_service_methods"] = ["did:webvh", "did:web", "did:key"]

        errors = self._run(mutate)
        self.assertTrue(
            any(
                "ak.profile.personal_node.v1" in error
                and "registry-derived service allowlist ['did:webvh', 'did:web']" in error
                for error in errors
            ),
            errors,
        )

    def test_principal_allowlist_is_derived_from_adapter_properties(self) -> None:
        def mutate(_profiles, adapters):
            did_key = next(
                adapter for adapter in adapters["adapters"] if adapter["method"] == "did:key"
            )
            did_key["human_principal_anchor"] = True
            did_key["registration_anchor_kind"] = "did_key_registration"

        errors = self._run(mutate)
        self.assertTrue(
            any(
                "registry-derived human principal anchor allowlist ['did:webvh', 'did:key']" in error
                for error in errors
            ),
            errors,
        )


# --- Suite section: test_human_pcr_registration_anchor_binding ---
"""Mutation tests for the human PCR `registration_anchor` evidence.

`tools/tests/contracts/test_human_pcr_admission_selector.py` already proves the routing half of
this branch: the four executor-pair combinations, null members counting as
present, the two branches never overlapping, and the retired `did_inception`
role no longer routing or validating. What it cannot prove is that the branch is
*constructible*, because a selector only reads the envelope. Until 2026-09-19 the
branch had no instance at all: no anchor, no identity-root control proof, and a
create Event whose producer proof named the founding device, which is the one
verification method the branch's verifier is forbidden to accept.

The positive instance now exists and the lint recomputes every digest,
`versionId`, prerotation commitment and signature it asserts. These tests cover
the other direction -- that a substituted or missing piece of that evidence is
actually rejected. Each test mutates one endpoint and asserts the gate fails,
because a gate that only ever sees the correct fixture proves that the fixture
is self-consistent, not that the rule is enforced.

The mutations are the substitutions the evidence itself enumerates: the anchor
replaced or re-digested, the control key swapped for a published document key,
the DID or its terminal `versionId` re-pointed, the history head asserted rather
than hashed, the PCR Realm or the create payload digest re-pointed, the unit
contract's closure dropped, and -- for the delegated branch -- the executor
collapsed back onto the subject principal or onto the anchor root.
"""


import json
import sys
import unittest
from pathlib import Path

TEST_HUMAN_PCR_REGISTRATION_ANCHOR_BINDING_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_HUMAN_PCR_REGISTRATION_ANCHOR_BINDING_ROOT))

from tools.artifact_lint import fixtures as fixtures_lint
from tools.artifact_lint.core import Lint

TEST_HUMAN_PCR_REGISTRATION_ANCHOR_BINDING_ARTIFACTS = TEST_HUMAN_PCR_REGISTRATION_ANCHOR_BINDING_ROOT / "spec" / "v1" / "artifacts"
FIXTURES = TEST_HUMAN_PCR_REGISTRATION_ANCHOR_BINDING_ARTIFACTS / "fixtures"
PCR = "pcr-genesis-fixture.json"
CONTENT_BOUND = "content-bound-event-id-fixture.json"
CREATE_CASE = "principal_control_realm_id_is_event_derived_and_nonzero_nibble_rejected"
DELEGATED_CASE = "organization_governed_pcr_genesis_derives_a_distinct_realm"

EVIDENCE = "principal_registration_anchor_evidence"
TRANSCRIPT = "identity_creation_control_transcript"

# A second published Ed25519 conformance key. Substituting it is the realistic
# failure: it is valid material, it is registered, and it is the key the DID
# document publishes -- so only the rule "the identity root is the method-native
# update key" can tell the substitution apart from the real thing.
PUBLISHED_DOCUMENT_KEY = "z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class MutatingLintCase(unittest.TestCase):
    """Run one lint check against in-memory fixture mutations.

    The check reads its inputs through `load_json`, so a mutation is applied by
    intercepting that call rather than by writing to the working tree: a test
    that rewrote a fixture on disk would leave the repository dirty if it failed
    part way through.
    """

    def run_checks(self, overrides: dict[str, dict]) -> list[str]:
        real_load_json = fixtures_lint.load_json

        def load_json(lint: Lint, path: Path):
            document = overrides.get(path.name)
            if document is not None and path.parent.name == "fixtures":
                return document
            return real_load_json(lint, path)

        lint = Lint()
        fixtures_lint.load_json = load_json
        try:
            fixtures_lint.check_human_pcr_registration_anchor_binding(lint)
            fixtures_lint.check_derived_relation_evidence(lint)
        finally:
            fixtures_lint.load_json = real_load_json
        return lint.errors

    def assert_rejected(self, overrides: dict[str, dict], because: str) -> None:
        errors = self.run_checks(overrides)
        self.assertTrue(errors, f"the gate accepted a fixture where {because}")

    def setUp(self) -> None:
        self.pcr = load(PCR)
        self.content = load(CONTENT_BOUND)
        self.evidence = self.pcr[EVIDENCE]
        self.anchor = self.evidence["anchor"]
        self.entry = self.anchor["log_entries"][-1]
        self.transcript = self.pcr[TRANSCRIPT]
        self.cases = {case["case_id"]: case for case in self.content["cases"]}

    @property
    def overrides(self) -> dict[str, dict]:
        return {PCR: self.pcr, CONTENT_BOUND: self.content}

    # --- the fixture as shipped -------------------------------------------
    def test_the_shipped_evidence_passes(self) -> None:
        self.assertEqual([], self.run_checks(self.overrides))

    # --- anchor substitution ----------------------------------------------
    def test_a_missing_anchor_is_not_a_constructible_branch(self) -> None:
        del self.pcr[EVIDENCE]
        self.assert_rejected(self.overrides, "the branch carries no anchor at all")

    def test_a_resolver_summary_cannot_stand_in_for_the_log(self) -> None:
        self.anchor["log_entries"] = []
        self.assert_rejected(self.overrides, "log_entries is empty")

    def test_the_operation_wrapper_cannot_diverge_from_the_terminal_entry(self) -> None:
        operation = self.anchor["registration_did_operation"]["operation"]
        operation["versionTime"] = "2026-08-10T00:00:00Z"
        self.assert_rejected(
            self.overrides, "the wrapper and the terminal log entry disagree"
        )

    def test_the_wrapper_cannot_carry_prev_event_digest(self) -> None:
        self.anchor["registration_did_operation"]["previous_event_digest"] = "sha256:" + "00" * 32
        self.assert_rejected(self.overrides, "the anchor mirrors its predecessor as a digest")

    def test_seq_must_be_the_terminal_version_number(self) -> None:
        self.anchor["registration_did_operation"]["sequence"] = 2
        self.assert_rejected(self.overrides, "sequence does not number the terminal entry")

    def test_the_anchor_digest_must_be_over_the_whole_anchor(self) -> None:
        self.evidence["anchor_canonical_json_sha256"] = self.entry["versionId"]
        self.assert_rejected(
            self.overrides, "the versionId entry hash stands in for the anchor digest"
        )

    def test_a_re_digested_anchor_invalidates_the_control_proof(self) -> None:
        self.anchor["witness_records"] = []
        self.entry["versionTime"] = "2026-08-10T00:00:00Z"
        self.assert_rejected(
            self.overrides,
            "the anchor changed while the control proof still commits to the old digest",
        )

    # --- DID, head and version identity -----------------------------------
    def test_the_wrapper_did_must_be_the_did_the_entry_establishes(self) -> None:
        self.anchor["registration_did_operation"]["did"] = "did:webvh:z6mkfixture:bob.example"
        self.assert_rejected(self.overrides, "the wrapper names a different DID")

    def test_the_did_must_carry_the_validated_scid(self) -> None:
        self.entry["parameters"]["scid"] = "z6mkfixtureother"
        self.assert_rejected(
            self.overrides, "the DID's method-specific segment is not parameters.scid"
        )

    def test_the_history_head_cannot_be_asserted(self) -> None:
        self.evidence["derivations"]["method_history_head"] = "sha256:" + "88" * 32
        self.assert_rejected(
            self.overrides, "method_history_head is a constant the entry does not hash to"
        )

    def test_the_terminal_version_id_cannot_be_relabelled(self) -> None:
        self.entry["versionId"] = "1-QmNotTheEntryHashOfThisEntryAtAllXXXXXXXXXXX"
        self.assert_rejected(self.overrides, "the versionId is not the entry hash")

    def test_the_version_number_must_match_the_log_length(self) -> None:
        self.entry["versionId"] = "2-" + self.entry["versionId"].split("-", 1)[1]
        self.assert_rejected(
            self.overrides, "a one-entry log claims to be at version 2"
        )

    def test_the_control_proof_must_name_the_terminal_version(self) -> None:
        self.transcript["signature_omitted_object"]["did_version_id"] = "1-QmSomethingElse"
        self.assert_rejected(
            self.overrides, "the control proof binds a version the anchor does not establish"
        )

    # --- the identity root key --------------------------------------------
    def test_the_control_key_cannot_be_the_published_document_key(self) -> None:
        self.transcript["signature_omitted_object"]["verification_key_multibase"] = (
            PUBLISHED_DOCUMENT_KEY
        )
        self.transcript["signing_material"]["public_key_multibase"] = PUBLISHED_DOCUMENT_KEY
        self.transcript["signing_material"]["public_key_did"] = (
            "did:key:" + PUBLISHED_DOCUMENT_KEY
        )
        self.assert_rejected(
            self.overrides,
            "the identity root is a DID document verification method rather than the "
            "method-native update key",
        )

    def test_the_control_key_digest_must_be_over_the_update_key(self) -> None:
        self.evidence["derivations"]["control_key_digest"] = "sha256:" + "99" * 32
        self.assert_rejected(self.overrides, "control_key_digest is a constant")

    def test_the_normalized_document_must_not_republish_the_update_key(self) -> None:
        methods = self.anchor["normalized_did_document"]["verification_methods"]
        methods.append(
            {
                "verification_method": f"{self.anchor['normalized_did_document']['did']}#root",
                "controller_did": self.anchor["normalized_did_document"]["did"],
                "verification_method_suite": "Multikey",
                "public_key_material": {"publicKeyMultibase": self.entry["parameters"]["updateKeys"][0]},
                "extensions": [],
            }
        )
        self.assert_rejected(
            self.overrides, "the normalized document publishes the identity root as a DID method"
        )

    def test_the_normalized_document_must_project_the_published_methods(self) -> None:
        self.anchor["normalized_did_document"]["verification_methods"] = []
        self.assert_rejected(
            self.overrides, "the normalized document drops the state's verification methods"
        )

    def test_the_prerotation_commitment_must_be_recomputable(self) -> None:
        self.entry["parameters"]["nextKeyHashes"] = ["QmUnrelatedCommitmentValueXXXXXXXXXXXXXXXXXXXX"]
        self.assert_rejected(self.overrides, "nextKeyHashes commits to nothing recomputable")

    def test_the_controller_proof_must_verify(self) -> None:
        self.entry["proof"][0]["proofValue"] = "z" + "1" * 64
        self.assert_rejected(self.overrides, "the terminal entry's controller proof is invalid")

    def test_the_control_proof_signature_must_verify(self) -> None:
        body = self.transcript["signature_omitted_object"]
        body["origin"] = "https://attacker.example"
        self.transcript["signed_object"]["origin"] = "https://attacker.example"
        self.assert_rejected(
            self.overrides, "the signed object changed but the signature did not"
        )

    def test_the_signed_object_must_be_the_body_plus_the_signature(self) -> None:
        self.transcript["signed_object"]["purpose"] = "something_else"
        self.assert_rejected(
            self.overrides, "the published object differs from the signed one"
        )

    def test_a_forbidden_member_cannot_reappear(self) -> None:
        forbidden = self.transcript["forbidden_fields"][0]
        self.transcript["signature_omitted_object"][forbidden] = "sha256:" + "aa" * 32
        self.transcript["signed_object"][forbidden] = "sha256:" + "aa" * 32
        self.assert_rejected(self.overrides, f"the closed proof carries {forbidden}")

    def test_the_forbidden_list_cannot_be_emptied(self) -> None:
        self.transcript["forbidden_fields"] = []
        self.assert_rejected(
            self.overrides, "every removed member became re-addable without a failure"
        )

    # --- PCR Realm and payload digests ------------------------------------
    def test_the_signed_pcr_realm_must_be_the_realm_the_event_derives(self) -> None:
        self.transcript["signature_omitted_object"]["pcr_realm_id"] = self.cases[
            "human_pcr_genesis_on_a_second_station_derives_a_distinct_realm_id"
        ]["derived_realm_id"]
        self.assert_rejected(
            self.overrides, "the control proof is re-pointed at a different genesis"
        )

    def test_the_bound_realm_must_be_the_bound_case_s_realm(self) -> None:
        self.evidence["binds"]["pcr_realm_id"] = "ak:realm:" + "A" * 43 + "Q"
        self.assert_rejected(self.overrides, "the evidence asserts an unrelated PCR Realm")

    def test_the_signed_create_payload_digest_must_be_over_the_create_payload(self) -> None:
        self.transcript["signature_omitted_object"]["realm_create_payload_digest"] = (
            "sha256:" + "bb" * 32
        )
        self.assert_rejected(self.overrides, "the signed payload digest is a constant")

    def test_the_signed_authorize_payload_digest_must_be_the_descriptor_s(self) -> None:
        self.transcript["signature_omitted_object"]["founding_authorize_payload_digest"] = (
            "sha256:" + "cc" * 32
        )
        self.assert_rejected(
            self.overrides, "the signed authorize digest is not the root-signed descriptor's"
        )

    def test_the_signed_session_digest_must_be_over_the_session_request(self) -> None:
        self.transcript["signature_omitted_object"]["initial_session_request_digest"] = (
            "sha256:" + "dd" * 32
        )
        self.assert_rejected(self.overrides, "the bound session request is a constant")

    def test_the_account_subject_must_be_the_domain_separated_digest(self) -> None:
        self.transcript["signature_omitted_object"]["account_subject"] = "sha256:" + "ee" * 32
        self.assert_rejected(self.overrides, "account_subject is a constant")

    # --- unit and receipt closure -----------------------------------------
    def test_the_genesis_unit_kinds_must_be_the_unit_contract_s(self) -> None:
        self.transcript["signature_omitted_object"]["genesis_unit_kinds"] = ["ak.realm.create"]
        self.assert_rejected(
            self.overrides, "the signed unit omits the authorize Event the unit contract orders"
        )

    def test_witness_receipts_must_close_against_the_witness_policy(self) -> None:
        self.anchor["witness_records"] = [{"witness": "did:key:zWitness", "proof": {}}]
        self.assert_rejected(
            self.overrides, "the anchor carries receipts no witness policy required"
        )

    def test_a_declared_witness_policy_requires_receipts(self) -> None:
        self.entry["parameters"]["witness"] = {"threshold": 1, "witnesses": []}
        self.assert_rejected(
            self.overrides, "a witness policy is declared with no receipts to close it"
        )

    def test_the_forbidden_substitution_list_cannot_be_emptied(self) -> None:
        self.evidence["forbidden_substitutions"] = []
        self.assert_rejected(
            self.overrides, "the negative half of the branch is prose again"
        )

    # --- the create unit's producer proof ---------------------------------
    def test_the_create_proof_cannot_be_the_founding_device(self) -> None:
        create = self.cases[CREATE_CASE]
        device_method = self.pcr["founding_event_proof_binding"]["authorize_event"][
            "verification_method"
        ]
        create["complete_wire_event"]["producer_proof"]["verification_method"] = device_method
        self.assert_rejected(
            self.overrides,
            "the registration_anchor branch accepted a device DID URL as its producer method",
        )

    def test_the_create_proof_must_verify_under_the_anchor_update_key(self) -> None:
        create = self.cases[CREATE_CASE]
        create["admission_evidence"]["proof_binding"]["binding_object"]["created_at"] = (
            "2026-08-09T00:00:01.000Z"
        )
        self.assert_rejected(
            self.overrides, "the binding object changed but the detached JWS did not"
        )

    def test_the_create_binding_key_source_must_resolve_to_the_update_key(self) -> None:
        self.pcr["founding_event_proof_binding"]["create_event"]["public_key_source"] = (
            "/founding_device_descriptor/device_public_key_did"
        )
        self.assert_rejected(
            self.overrides, "the create proof's key is sourced from the device descriptor"
        )

    def test_a_genesis_event_carries_no_predecessor_digest(self) -> None:
        create = self.cases[CREATE_CASE]
        create["complete_wire_event"]["previous_event_digest"] = "sha256:" + "ff" * 32
        self.assert_rejected(self.overrides, "a genesis Event claims a predecessor")

    def test_the_initial_resolution_must_be_the_anchor_s_version(self) -> None:
        create = self.cases[CREATE_CASE]
        create["complete_wire_event"]["payload"]["object"]["initial_resolution"][
            "version_id"
        ] = "1-QmSomethingTheAnchorNeverDerived"
        self.assert_rejected(
            self.overrides, "the create Event resolves a version the anchor does not establish"
        )

    def test_the_initial_resolution_head_must_be_the_anchor_s_head(self) -> None:
        create = self.cases[CREATE_CASE]
        create["complete_wire_event"]["payload"]["object"]["initial_resolution"][
            "method_history_head"
        ] = "sha256:" + "12" * 32
        self.assert_rejected(
            self.overrides, "the create Event asserts a history head the anchor does not hash to"
        )

    # --- the delegated branch ---------------------------------------------
    def test_the_delegated_executor_cannot_be_the_anchor_root(self) -> None:
        delegated = self.cases[DELEGATED_CASE]
        root = self.pcr["founding_event_proof_binding"]["create_event"]["verification_method"]
        delegated["complete_wire_event"]["producer_proof"]["verification_method"] = root
        delegated["admission_evidence"]["proof_binding"]["binding_object"][
            "verification_method"
        ] = root
        self.assert_rejected(
            self.overrides,
            "the organization-delegated branch resolved its key from the subject's anchor",
        )

    def test_the_delegated_executor_cannot_sign_under_the_subject_did(self) -> None:
        delegated = self.cases[DELEGATED_CASE]
        subject = self.anchor["registration_did_operation"]["did"]
        method = f"{subject}#ak:device:019a0000-0000-7000-8000-00000000000b"
        delegated["complete_wire_event"]["producer_proof"]["verification_method"] = method
        delegated["admission_evidence"]["proof_binding"]["binding_object"][
            "verification_method"
        ] = method
        self.assert_rejected(
            self.overrides, "the executor signed under the subject principal's own DID"
        )

    def test_the_delegated_proof_must_verify_under_the_executor_key(self) -> None:
        delegated = self.cases[DELEGATED_CASE]
        delegated["admission_evidence"]["executor_signing_material"][
            "public_key_multibase"
        ] = self.entry["parameters"]["updateKeys"][0]
        self.assert_rejected(
            self.overrides, "the executor's declared key does not verify its own proof"
        )

    def test_the_wire_proof_and_the_binding_object_must_name_one_method(self) -> None:
        delegated = self.cases[DELEGATED_CASE]
        delegated["complete_wire_event"]["producer_proof"]["verification_method"] = (
            "did:webvh:z6mkfixtureorgexecutor:org.example#ak:device:"
            "019a0000-0000-7000-8000-00000000000c"
        )
        self.assert_rejected(
            self.overrides, "the wire proof and the signed binding name different methods"
        )

    def test_the_delegated_executor_cannot_be_the_subject_principal(self) -> None:
        delegated = self.cases[DELEGATED_CASE]
        subject = self.cases[CREATE_CASE]["complete_wire_event"]["actor_id"]
        delegated["complete_wire_event"]["executed_by"] = subject
        self.assert_rejected(
            self.overrides,
            "the self-principal branch is wearing the delegated branch's label",
        )

    def test_the_delegated_branch_cannot_act_on_no_authority(self) -> None:
        delegated = self.cases[DELEGATED_CASE]
        del delegated["complete_wire_event"]["authorization_ref"]
        self.assert_rejected(
            self.overrides,
            "an organization-governed genesis carries no governing authority reference",
        )

    # --- the asserted SCID stays a declared exception ----------------------
    def test_an_unreserved_scid_is_not_an_acceptable_assertion(self) -> None:
        self.evidence["scid_derivation"]["asserted_segment"] = "zQmRealLookingScid"
        self.entry["parameters"]["scid"] = "zQmRealLookingScid"
        self.assert_rejected(
            self.overrides,
            "a hand-written SCID outside the reserved conformance prefixes can collide with "
            "material a deployment produced",
        )

    def test_the_scid_exception_must_name_a_real_derivation_vector(self) -> None:
        self.evidence["scid_derivation"]["derivation_vector"] = (
            "fixtures/did-webvh-v1-fixture.json#/cases/<no_such_case>"
        )
        self.assert_rejected(
            self.overrides, "the SCID exception points at a case that does not exist"
        )

    def test_dropping_the_scid_exception_is_a_failure(self) -> None:
        del self.evidence["scid_derivation"]
        self.assert_rejected(
            self.overrides,
            "the one relation the anchor asserts instead of deriving is no longer declared",
        )


class RequiredDeclarationsTest(unittest.TestCase):
    """Deleting a relation declaration MUST fail, not silently lose the check."""

    def test_every_anchor_relation_is_in_the_required_table(self) -> None:
        document = load(PCR)
        declared = {
            (row["relation"], json.dumps(row["output"], sort_keys=True))
            for row in document["derived_relations"]
        }
        required = {
            (relation, output)
            for fixture, relation, output in fixtures_lint.REQUIRED_DERIVED_RELATIONS
            if fixture == PCR
        }
        for relation, output_json in declared:
            output = json.loads(output_json)
            key = (
                relation,
                f"case:{output['case']}#{output['pointer']}"
                if "case" in output
                else f"fixture:{output['fixture']}#{output['pointer']}",
            )
            self.assertIn(
                key,
                required,
                f"{relation} -> {key[1]} is declared but not required, so it can be deleted",
            )

    def test_deleting_a_declaration_fails_the_gate(self) -> None:
        document = load(PCR)
        document["derived_relations"] = document["derived_relations"][:-1]
        real_load_json = fixtures_lint.load_json

        def load_json(lint: Lint, path: Path):
            return document if path.name == PCR else real_load_json(lint, path)

        lint = Lint()
        fixtures_lint.load_json = load_json
        try:
            fixtures_lint.check_derived_relation_evidence(lint)
        finally:
            fixtures_lint.load_json = real_load_json
        self.assertTrue(lint.errors, "a deleted relation declaration was not reported")


class AnchorSchemaBindingTest(unittest.TestCase):
    """The anchor and the signed control proof are bound to real schemas."""

    def test_both_objects_are_registered_in_the_binding_registry(self) -> None:
        registry = json.loads(
            (TEST_HUMAN_PCR_REGISTRATION_ANCHOR_BINDING_ROOT / "tools" / "data/registries/fixture-schema-instance-binding-registry.json").read_text(
                encoding="utf-8"
            )
        )
        bound = {(row["fixture"], row["pointer"]) for row in registry["bindings"]}
        for pointer in (
            f"/{EVIDENCE}/anchor",
            f"/{TRANSCRIPT}/signed_object",
        ):
            self.assertIn(
                (PCR, pointer),
                bound,
                f"{pointer} carries no schema discriminator, so without a binding row no "
                "schema validates it and a deleted member stays silently valid",
            )

    def test_neither_object_carries_its_own_schema_member(self) -> None:
        document = load(PCR)
        self.assertNotIn("schema", document[EVIDENCE]["anchor"])
        self.assertNotIn("schema", document[TRANSCRIPT]["signed_object"])


# --- Suite section: test_identity_clock ---
"""Exercise signed clock guards against explicit activation and read cuts."""

from unittest import TestCase

from tools.checks.identity_clock import (
    active_at, claim_at_commit, liveness, method_versions, private_response_shape,
)


class IdentityClock(TestCase):
    def test_directory_contracts_reference_the_registered_issuance_bound(self):
        from tools.artifact_lint.core import ARTIFACTS

        for path in (
            ARTIFACTS.parent / "zh/crypto-media/device-key-directory.md",
            ARTIFACTS / "schemas/keys-operations.schema.json",
            ARTIFACTS / "schemas/account-device-signer-evidence.schema.json",
        ):
            text = path.read_text(encoding="utf-8")
            self.assertIn("ak.time_tolerance.endpoint_attestation.v1", text)
            self.assertNotRegex(text, r"attested_at\s*(?:<=|≤)\s*\w+\s*\+\s*[0-9]")

    def test_formal_endpoint_clock_keeps_expiry_chain_and_revocation_strict(self):
        from tools.formal.uaa_mls_race import liveness_attestation_valid as valid

        for ahead, accepted in ((1, True), (30_000, True), (30_001, False)):
            self.assertEqual(valid(0, ahead, ahead + 30_000, None, False), accepted)
        self.assertFalse(valid(30_000, 0, 30_000, None, False))
        self.assertFalse(valid(0, 0, 30_001, None, False))
        self.assertFalse(valid(0, 1, 30_001, 30_000, False))
        self.assertFalse(valid(0, 1, 30_001, None, True))

    def test_chain_expiry_applies_only_to_affirmative_nonempty_paths(self):
        self.assertTrue(private_response_shape(True, 0, 110_000))
        self.assertTrue(private_response_shape(False, 1, 110_000))
        self.assertFalse(private_response_shape(True, 1, 110_000))
        self.assertTrue(private_response_shape(True, 2, 110_000, 110_000))
        self.assertFalse(private_response_shape(True, 1, 110_000, 109_999))

    def test_genesis_exception_cannot_select_a_future_rotation(self):
        for source in ({"same_registration": True}, {"same_genesis": True}):
            for cut, index in ((170_000, 0), (199_999, 0), (200_000, 1)):
                self.assertEqual(method_versions([100_000, 200_000], cut, **source), [index])
            self.assertEqual(method_versions([100_000], 200_000, **source), [0])
        self.assertEqual(method_versions([100_000], 99_999), [])
        self.assertEqual(method_versions([100_000], 70_000, same_registration=True), [0])
        self.assertEqual(method_versions([100_000], 69_999, same_registration=True), [])
        self.assertEqual(method_versions([100_000], 70_000, same_genesis=True), [0])
        self.assertEqual(method_versions([100_000], 69_999, same_genesis=True), [])

    def test_implicit_activation_does_not_advance_the_parent_or_a_schedule(self):
        for name in ("endpoint_cert", "generation_cert", "device_window", "policy_republication", "recovery_key"):
            def active(immediate=True, parent_start=80_000, revoked=False):
                return active_at(name, 130_000, 100_000, immediate=immediate,
                                 parent_start=parent_start, parent_end=200_000, revoked=revoked)

            self.assertTrue(active())
            self.assertFalse(active(immediate=False))
            self.assertFalse(active(parent_start=101_000))
            self.assertFalse(active(revoked=True))

    def test_directory_requery_never_refreshes_evidence(self):
        for request in ("first", "another"):
            with self.subTest(request=request):
                self.assertTrue(liveness(True, 0, 30_000, 29_999, history=False, revoked=False))
                self.assertFalse(liveness(True, 0, 30_000, 30_000, history=False, revoked=False))
                self.assertFalse(liveness(True, 0, 30_000, 4_900 + 25_000 + 200, history=False, revoked=False))
                self.assertFalse(liveness(True, 0, 30_000, 1, history=False, revoked=True))
                self.assertTrue(liveness(True, 0, 30_000, 35_000, history=True, revoked=False))
                self.assertFalse(liveness(False, 0, 30_000, 35_000, history=True, revoked=False))

    def test_add_claim_uses_the_original_commit(self):
        record = {
            "kind": "add",
            "committed_at": "2026-09-28T12:00:03.000Z",
            "claim_attestation": {
                "claimed_at": "2026-09-28T12:00:33.000Z",
                "expires_at": "2026-09-28T12:02:00.000Z",
            },
        }
        self.assertTrue(claim_at_commit(record))
        record["committed_at"] = "2026-09-28T12:00:02.999Z"
        self.assertFalse(claim_at_commit(record))
        record["committed_at"] = record["claim_attestation"]["expires_at"]
        self.assertFalse(claim_at_commit(record))


# --- Suite section: test_issuer_allocated_identity_lint ---
"""Mutation tests for issuer-scoped SessionGrant identity and physical carriers."""


import copy
import inspect
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

TEST_ISSUER_ALLOCATED_IDENTITY_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_ISSUER_ALLOCATED_IDENTITY_LINT_ROOT))

from tools.artifact_lint import core, foundation

TEST_ISSUER_ALLOCATED_IDENTITY_LINT_ARTIFACTS = TEST_ISSUER_ALLOCATED_IDENTITY_LINT_ROOT / "spec" / "v1" / "artifacts"
REGISTRY = TEST_ISSUER_ALLOCATED_IDENTITY_LINT_ARTIFACTS / "registry" / "id-kind-registry.json"
PROBE = TEST_ISSUER_ALLOCATED_IDENTITY_LINT_ARTIFACTS / "schemas" / "issuer-identity-probe.schema.json"
UUID = foundation.PRODUCER_UUID_PAYLOAD_REGEX
DIGEST = foundation.EVENT_TOKEN_PAYLOAD_REGEX


class IssuerAllocatedIdentityLintTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        self.row = next(row for row in self.registry["id_kinds"] if row["kind"] == "session_grant")

    def contract_errors(self, row=None, registry=None) -> list[str]:
        lint = foundation.Lint()
        foundation.check_issuer_allocated_id_contract(
            lint, REGISTRY, self.row if row is None else row,
            self.registry if registry is None else registry,
        )
        return lint.errors

    def carrier_errors(self, pattern: str, check=None) -> list[str]:
        lint = foundation.Lint()
        documents = foundation.typed_id_validation_documents(lint)
        documents.append((PROBE, {"type": "string", "pattern": pattern}))
        with patch.object(foundation, "typed_id_validation_documents", return_value=documents):
            (check or foundation.check_typed_id_payload_form_closure)(lint)
        return lint.errors

    def token_errors(self, kind: str, payload: str) -> list[str]:
        lint = core.Lint()
        known = {
            "id_kinds": {"session_grant", "device", "event", "notification_projection"},
            "issuer_allocated_id_kinds": {"session_grant"},
            "event_derived_id_kinds": {"event"},
            "digest_token_id_kinds": {"notification_projection"},
            "special_id_kinds": set(),
            "active_digest_suite_wire_codes": {1},
        }
        core.check_typed_id_token(lint, PROBE, "$.id", kind, payload, known)
        return lint.errors

    def test_committed_issuer_contract_passes(self) -> None:
        self.assertEqual(self.contract_errors(), [])

    def test_issuer_contract_is_invoked_from_registry_gate(self) -> None:
        source = inspect.getsource(foundation.check_registries)
        self.assertIn('id_kind in ("session_grant", "widget_token") or id_form == "issuer_allocated"', source)
        self.assertIn("check_issuer_allocated_id_contract(lint, id_path, row, id_registry)", source)
        self.assertIn('"issuer_allocated_id_kinds"', source)

    def test_every_row_authority_field_is_required(self) -> None:
        for field in ("kind", "id_form", "wire_form", "identity_authority", "derivation_contract_ref", "storage_identity_key"):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.row)
                changed.pop(field)
                self.assertTrue(self.contract_errors(row=changed))

    def test_retired_digest_or_producer_classification_is_rejected(self) -> None:
        for form in ("suite_tagged_full_digest", "producer_allocated", "event_derived"):
            with self.subTest(form=form):
                changed = dict(self.row, id_form=form)
                self.assertTrue(self.contract_errors(row=changed))

    def test_another_kind_cannot_borrow_the_issuer_contract(self) -> None:
        self.assertTrue(self.contract_errors(row=dict(self.row, kind="device")))

    def test_genesis_is_forbidden_even_if_null_or_empty(self) -> None:
        for value in (None, [], ["ak.auth.session_grant.issue"]):
            with self.subTest(value=value):
                self.assertTrue(self.contract_errors(row=dict(self.row, genesis_event_kinds=value)))

    def test_exact_contract_authority_and_opaque_shape_are_required(self) -> None:
        fields = (
            "applies_to_id_kinds", "identity_key", "authority", "id_form", "identity_authority",
            "record_identity_fields", "record_id_allocation", "secret_bytes", "secret_encoding",
            "secret_schema_ref", "credential_pattern", "reference_schema_ref", "metadata_schema_ref",
            "credential_lookup", "metadata_immutability", "conformance_suite",
        )
        for field in fields:
            with self.subTest(field=field):
                changed = copy.deepcopy(self.registry)
                changed["issuer_record_identity_contract"].pop(field)
                self.assertTrue(self.contract_errors(registry=changed))

    def test_cross_issuer_storage_cannot_collapse_to_a_bare_id(self) -> None:
        changed = copy.deepcopy(self.registry)
        changed["issuer_record_identity_contract"]["identity_key"] = ["typed_id"]
        self.assertTrue(self.contract_errors(registry=changed))
        self.assertTrue(self.contract_errors(row=dict(self.row, storage_identity_key=["typed_id"])))

    def test_retired_issuer_preimage_fields_are_rejected(self) -> None:
        for field in ("preimage_fields", "digest_input", "domain_separator", "canonicalization", "digest_suite_wire_code", "digest_suite_registry_ref", "token_layout"):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.registry)
                changed["issuer_record_identity_contract"][field] = None
                self.assertTrue(self.contract_errors(registry=changed))

    def test_canonical_issuer_uuid_carrier_passes(self) -> None:
        self.assertEqual(self.carrier_errors(f"^ak:session_grant:{UUID}$"), [])
        self.assertEqual(self.carrier_errors(f"^ak:session_grant:{UUID}$", foundation.check_id_form_wire_schema_alignment), [])

    def test_retired_digest_carrier_is_rejected_by_both_gates(self) -> None:
        pattern = f"^ak:session_grant:{DIGEST}$"
        for check in (foundation.check_typed_id_payload_form_closure, foundation.check_id_form_wire_schema_alignment):
            with self.subTest(check=check.__name__):
                self.assertTrue(self.carrier_errors(pattern, check))

    def test_widened_or_unterminated_uuid_carrier_is_rejected(self) -> None:
        for pattern in ("^ak:session_grant:[0-9a-f-]+$", f"^ak:session_grant:{UUID}", "^ak:session_grant:[A-Za-z0-9_-]{43}$"):
            with self.subTest(pattern=pattern):
                self.assertTrue(self.carrier_errors(pattern))

    def test_union_cannot_hide_one_legacy_issuer_branch(self) -> None:
        self.assertTrue(self.carrier_errors(f"^ak:(session_grant|notification_projection):{DIGEST}$"))

    def test_issuer_uuid_is_excluded_from_content_address_suite_checks(self) -> None:
        kinds = foundation.suite_tagged_content_address_kinds(self.registry)
        self.assertNotIn("session_grant", kinds)
        self.assertIn("notification_projection", kinds)
        self.assertFalse(kinds["notification_projection"])
        self.assertTrue(kinds["event"])

    def test_core_accepts_uuid_and_rejects_retired_digest_for_issuer(self) -> None:
        self.assertEqual(self.token_errors("session_grant", "0190c6aa-1234-7000-8000-000000000001"), [])
        failures = self.token_errors("session_grant", "AQ" + "A" * 42)
        self.assertTrue(any("issuer-allocated UUIDv7" in failure for failure in failures), failures)

    def test_core_rejects_noncanonical_issuer_uuid(self) -> None:
        for payload in ("0190c6aa-1234-4000-8000-000000000001", "0190C6AA-1234-7000-8000-000000000001", "0190c6aa-1234-7000-7000-000000000001"):
            with self.subTest(payload=payload):
                self.assertTrue(self.token_errors("session_grant", payload))

    def test_producer_uuid_and_notification_digest_gates_are_preserved(self) -> None:
        self.assertEqual(self.token_errors("device", "0190c6aa-1234-7000-8000-000000000001"), [])
        self.assertTrue(self.token_errors("device", "AQ" + "A" * 42))
        self.assertEqual(self.token_errors("notification_projection", "AQ" + "A" * 42), [])
        self.assertTrue(self.token_errors("notification_projection", "AA" + "A" * 42))
        self.assertTrue(self.token_errors("event", "AA" + "A" * 42))


# --- Suite section: test_issuer_time ---
"""Verify the issuer-clock and locked admission rules against the session budget model."""

import unittest

from tools.artifact_lint.identity_and_authz import and3, interval, issuer_clock, verdict


def at(ms):
    minutes, rest = divmod(ms, 60000)
    seconds, fraction = divmod(rest, 1000)
    return f"2026-12-23T00:{minutes:02}:{seconds:02}.{fraction:03}Z"


def bound(start, elapsed, age=0, ppm=0, uncertainty=0):
    return at(start), elapsed, age, ppm, uncertainty


def check(clock, limit=10000):
    return interval(at(100000), limit, clock)


def active_scopes(at_ms, paths, *, parent=None, denied=False):
    clock = issuer_clock(synchronized=(at(at_ms), 0))
    context = {'authentication_active': True, 'authorization_source_active': True}
    granted = set()
    for scope, alternatives in paths.items():
        for budgets in alternatives:
            caps = budgets if parent is None else [*budgets, parent]
            result = and3(check(clock, cap) for cap in caps)
            if not denied and verdict(result, 'allow', context) == 'Allowed':
                granted.add(scope)
    return granted


class IssuerTimeTests(unittest.TestCase):
    def test_single_source_and_intersection(self):
        direct = (at(109250), 250)
        self.assertEqual(check(issuer_clock(sample=bound(109000, 500))), 'match')
        self.assertEqual(check(issuer_clock(synchronized=direct)), 'match')
        self.assertEqual(check(issuer_clock(sample=bound(108000, 3000), synchronized=direct)), 'match')
        self.assertEqual(check(issuer_clock(sample=bound(112000, 0))), 'no_match')
        self.assertEqual(check(issuer_clock(sample=bound(109000, 500), synchronized=(at(110000), 1))), 'unknown')
        self.assertEqual(check(issuer_clock(), 81000), 'unknown')

    def test_boundary_contact_drift_and_cached_elapsed_time(self):
        for elapsed in (1000, 2000):
            self.assertEqual(check(issuer_clock(sample=bound(109000, elapsed))), 'unknown')
        self.assertEqual(check(issuer_clock(synchronized=(at(102000), 3000))), 'unknown')
        self.assertEqual(check(issuer_clock(sample=bound(109000, 999, ppm=1))), 'unknown')
        self.assertEqual(check(issuer_clock(sample=bound(109000, 0, age=1000))), 'no_match')
        self.assertEqual(check(issuer_clock(sample=bound(109000, 0, uncertainty=1000))), 'unknown')
        self.assertEqual(check(issuer_clock(sample=bound(109000, -1))), 'unknown')
        self.assertEqual(check(issuer_clock(sample=bound(100000, 0)), 0), 'no_match')

    def test_independent_paths_and_scopes(self):
        paths = {'read': [[10000], [30000]], 'write': [[10000, 30000]]}
        self.assertEqual(active_scopes(109999, paths), {'read', 'write'})
        self.assertEqual(active_scopes(111000, paths), {'read'})
        self.assertEqual(active_scopes(111000, paths, parent=10000), set())
        self.assertEqual(active_scopes(111000, paths, denied=True), set())
        self.assertEqual(active_scopes(111000, {'zero': [[0]], 'free': [[]]}), {'free'})

    def test_lock_crossing_rolls_back_before_refresh(self):
        paths = {'write': [[10000]]}
        original = {'old'}
        prepared = active_scopes(109900, paths)
        self.assertEqual(prepared, {'write'})
        for acquired, expected in [(109999, {'new'}), (110000, {'old'}), (110100, {'old'})]:
            ledger = original.copy()
            if acquired < 110000 and active_scopes(acquired, paths) == prepared:
                ledger.remove('old')
                ledger.add('new')
            self.assertEqual(ledger, expected)


# --- Suite section: test_websocket_challenge_clock ---
"""Exercise WebSocket timing independently of authentication proof KATs."""

import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from tools.artifact_lint.core import ARTIFACTS
from tools.artifact_lint.identity_and_authz import instant


class Challenge:
    """Abstract connection-local slot after static binding and signature checks."""

    def __init__(self, ttl_ms):
        self.lock = threading.Lock()
        self.pending = True
        self.ttl_ms = ttl_ms

    def disconnect(self):
        with self.lock:
            self.pending = False

    def consume(self, elapsed_ms, now_ms, iat, skew_ms):
        with self.lock:
            if not self.pending:
                return False
            self.pending = False
            return (0 <= elapsed_ms < self.ttl_ms
                    and abs(iat - now_ms // 1000) * 1000 <= skew_ms)


class ChallengeClockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        catalog = json.loads((ARTIFACTS / 'registry/contract-registry.json').read_text('utf8'))
        registry = catalog['protocol_time_tolerance_registry']
        rows = {row['scenario_id']: row for row in registry['scenarios']}
        magnitude = {row['tolerance_id']: row['value'] for row in registry['tolerances']}
        cls.skew_ms = magnitude[rows['ak.time_tolerance.dpop.v1']['tolerance_id']]
        cls.window = rows['ak.time_tolerance.dpop.v1']['window']
        cls.profile = next(p for p in catalog['http_signature_contract_registry']['freshness_profiles']
                           if p['freshness_profile'] == 'ak.dpop.freshness.v1')
        fixture = json.loads((ARTIFACTS / 'fixtures/websocket-binding-fixture.json').read_text('utf8'))
        kat = fixture['dpop_kat']
        cls.iat = kat['decoded']['claims']['iat']
        cls.ttl_ms = (instant(kat['expires_at']) - instant(kat['issued_at'])) // timedelta(milliseconds=1)

    def test_websocket_and_http_share_the_independent_dpop_profile(self):
        self.assertEqual(self.window['min_delta_ms'], -1000 * self.profile['iat_past_seconds'])
        self.assertTrue(self.window['min_inclusive'])
        self.assertEqual(self.skew_ms, 1000 * self.profile['iat_future_seconds'])
        self.assertEqual(self.window['replay_floor_ms'], 1000 * self.profile['jti_retention_seconds'])
        self.assertIsNone(self.window['max_lifetime_ms'])
        self.assertEqual(self.window['expiry'], 'none')

    def test_consumption_not_receipt_decides(self):
        self.assertEqual(self.ttl_ms, 5000)
        for limit, received, waited, expected in (
            (3000, 2999, 0, True), (3000, 2999, 1, False),
            (5000, 4999, 0, True), (5000, 4999, 1, False), (5000, 4999, 2, False),
        ):
            elapsed = received + waited
            result = Challenge(limit).consume(elapsed, self.iat * 1000 + elapsed, self.iat, self.skew_ms)
            self.assertEqual(result, expected, (limit, received, waited))

    def test_wall_time_only_applies_to_proof(self):
        for delta, expected in ((-31, False), (-30, True), (30, True), (31, False)):
            result = Challenge(self.ttl_ms).consume(999, self.iat * 1000 + 999, self.iat + delta, self.skew_ms)
            self.assertEqual(result, expected)

    def test_concurrent_attempts_and_owner_change(self):
        slot = Challenge(self.ttl_ms)
        start = threading.Barrier(2)

        def submit(_):
            start.wait()
            return slot.consume(1, self.iat * 1000, self.iat, self.skew_ms)

        with ThreadPoolExecutor(2) as workers:
            self.assertEqual(sum(workers.map(submit, (1, 2))), 1)
        slot = Challenge(self.ttl_ms)
        slot.disconnect()
        self.assertFalse(slot.consume(1, self.iat * 1000, self.iat, self.skew_ms))


if __name__ == "__main__":
    unittest.main()
