from __future__ import annotations

import sys
import unittest


# --- Suite section: check_contact_current_contract ---
"""Closed Contact current contracts, source signatures and lifecycle counterexamples."""
from copy import deepcopy
import json
from pathlib import Path
import unittest
from cryptography.exceptions import InvalidSignature
if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from tools.checks.check_contact_round_kat import unb64u, fact_bytes, canonical_json
from tools.generators.generate_contact_current_fixture import build, OUT

CHECK_CONTACT_CURRENT_CONTRACT_ROOT=Path(__file__).resolve().parents[3]
CHECK_CONTACT_CURRENT_CONTRACT_ARTIFACTS=CHECK_CONTACT_CURRENT_CONTRACT_ROOT/'spec/v1/artifacts'

def evaluate(row):
    x=row['input'];rule=row['rule']
    if rule=='bounded_slot':return {'current_request_count':len(x['current_request_refs']),'history_scan_required':False}
    if rule=='scope_instances':return {scope:x['before'].get(scope,x['event_id']) for scope in x['scopes']}
    if rule=='same_revision':return 'conflict' if x['old_revision']==x['new_revision'] and x['old_event']!=x['new_event'] else 'same_operation'
    if rule=='round_live':return x['round'] not in x['closed']
    if rule=='freshness':
        if x['operation'] in ['request','revoke','narrow','reject']:return True
        if x['operation']=='ordinary_send':return x['verified_interval'] and not x['known_close']
        return x['remote_fresh'] and not x['known_close']
    if rule=='disclosure':return {'status':'deferred','material':None} if not x['disclosable_fact'] else {'status':'accepted'}
    if rule=='consume':return x['choice']==x['next_choice']
    raise ValueError(rule)

class ContactCurrentContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture=json.loads(OUT.read_text(encoding='utf-8'))
        docs=[json.loads(p.read_text(encoding='utf-8')) for p in (CHECK_CONTACT_CURRENT_CONTRACT_ARTIFACTS/'schemas').glob('*.json')]
        cls.registry=Registry().with_resources((d['$id'],Resource.from_contents(d)) for d in docs)
        cls.schema=json.loads((CHECK_CONTACT_CURRENT_CONTRACT_ARTIFACTS/'schemas/contact-operations.schema.json').read_text(encoding='utf-8'))
        cls.catalog=json.loads((CHECK_CONTACT_CURRENT_CONTRACT_ARTIFACTS/'registry/contract-registry.json').read_text(encoding='utf-8'))
    def test_contact_verification_profile_and_revision_marks(self):
        fixture = json.loads((CHECK_CONTACT_CURRENT_CONTRACT_ARTIFACTS / "fixtures/final-conformance-closure-fixture.json").read_text(encoding="utf-8"))
        vectors = json.loads((CHECK_CONTACT_CURRENT_CONTRACT_ARTIFACTS / "registry/vector-registry.json").read_text(encoding="utf-8"))
        by_id = {row["vector"]: row for row in vectors["vectors"]}
        optional = "ak.profile.contact_device_verification.v1"
        self.assertEqual(by_id["ak.vector.contact.device_verification.v1"]["applies_to_profiles"], [optional])
        revision = "ak.vector.message.direct_revision_device.v1"
        self.assertEqual(set(by_id[revision]["applies_to_profiles"]),
                         {optional, "ak.profile.full_client.v1", "ak.profile.e2ee_client.v1"})
        case = next(row for row in fixture["cases"] if row["vector"] == revision)
        rows = [r for r in case["samples"] if "profile_selected" in r]
        self.assertEqual({r["expected"]["mark"] for r in rows}, {"unverified", "independent", "directly_confirmed"})
        self.assertTrue(any(not r["profile_selected"] for r in rows))
        for row in rows:
            mark = "unverified"
            if row["profile_selected"] and row["comparison_verified"] and row["position"] > row["cut"]:
                if row["actual_signer"] == row["comparison_peer"]:
                    mark = "independent"
                elif row["introduction_and_approval_verified"] and row["actual_signer"] == row["candidate"]:
                    mark = "directly_confirmed"
            self.assertEqual(mark, row["expected"]["mark"], row["name"])

    def test_direct_comparison_and_introduction_transcripts(self):
        fixture = json.loads((CHECK_CONTACT_CURRENT_CONTRACT_ARTIFACTS / "fixtures/final-conformance-closure-fixture.json").read_text(encoding="utf-8"))
        case = next(row for row in fixture["cases"] if row["vector"] == "ak.vector.contact.device_verification.v1")
        sample = case["samples"][0]
        first = sample["comparison"]
        response = sample["response"]["verification"]
        for schema, value in [("contact_comparison", first), ("content_block", sample["request"]), ("content_block", sample["response"])]:
            target = "https://arkret.org/v1/schemas/message.schema.json#/$defs/" + schema
            Draft202012Validator({"$ref": target}, registry=self.registry).validate(value)
        request = first["core"]["request"]
        self.assertEqual(sample["request"]["verification"], response["core"]["request"])
        for field in ("realm_id", "contact_round_digest", "reader", "peer"):
            self.assertEqual(request[field], response["core"]["request"][field])
        signatures = [
            (first, "comparison", "reader", request["reader"]),
            (first, "comparison", "peer", request["peer"]),
            (response, "introduction", "approver", request["peer"]),
            (response, "introduction", "candidate", response["core"]["candidate"]),
        ]
        for packet, ceremony, role, device in signatures:
            key = Ed25519PublicKey.from_public_bytes(unb64u(device["public_key_base64url"]))
            prefix = f"ak.contact.{ceremony}.{role}.v1\n"
            key.verify(unb64u(packet[role + "_signature"]), (prefix + canonical_json(packet["core"])).encode())

    def test_deterministic_source_inputs(self):self.assertEqual(self.fixture,build())
    def test_all_closed_schema_cases(self):
        for row in self.fixture['schema_validation_cases']:
            with self.subTest(row['name']):
                v=Draft202012Validator({'$ref':'https://arkret.org/v1/'+row['schema_ref']},registry=self.registry)
                self.assertEqual(v.is_valid(row['instance']),row['expect_valid'],[e.message for e in v.iter_errors(row['instance'])])
    def test_source_signature_and_every_signed_member_mutation(self):
        proof=self.fixture['signed_current'];key=Ed25519PublicKey.from_public_bytes(unb64u(self.fixture['source_public_key_b64u']))
        body={k:v for k,v in proof.items() if k!='signature'}
        key.verify(unb64u(proof['signature']['signature']), fact_bytes('contact_current_proof', body))
        for member in body:
            with self.subTest(member):
                changed=deepcopy(body);del changed[member]
                with self.assertRaises(InvalidSignature):key.verify(unb64u(proof['signature']['signature']), fact_bytes('contact_current_proof', changed))
    def test_lifecycle_counterexamples(self):
        for row in self.fixture['decision_cases']:
            with self.subTest(row['name']):self.assertEqual(evaluate(row),row['expected'])
    def test_direction_revision_and_scope_contract_is_canonical(self):
        c=self.catalog['contact_current_contract']
        self.assertEqual(c['direction_key'],['trust_domain_id','complete_holder_actor_id','complete_peer_actor_id'])
        self.assertFalse(c['cumulative_contact_history_required'])
        self.assertFalse(c['known_closure_overwrites_own_head'])
        self.assertEqual(c['outgoing_terminal_on_signed_response'], 'superseded_by_incoming_response')
        self.assertEqual(c['same_version_conflict_comparison'],'immutable_operation_bytes')
    def test_current_refresh_has_no_prior_mirror_dependency(self):
        branch=next(x for x in self.schema['$defs']['peer_contact_submit_request_body']['oneOf'] if x.get('properties',{}).get('kind',{}).get('const')=='current_refresh')
        self.assertNotIn('prior_mirror_receipt',branch['properties'])
        for field in ['requester','trust_domain_id','known_revision','grant_event_ids']:self.assertIn(field,branch['required'])
    def test_five_holder_payloads_carry_lifetime_version_and_domain(self):
        payloads=json.loads((CHECK_CONTACT_CURRENT_CONTRACT_ARTIFACTS/'schemas/event-payload.schema.json').read_text(encoding='utf-8'))['$defs']
        for name in ['contact_requested_payload','contact_accepted_payload','contact_rejected_payload','contact_tombstoned_payload']:
            with self.subTest(name):
                self.assertIn('revision',payloads[name]['required']);self.assertIn('trust_domain_id',payloads[name]['required'])
        for name in ['contact_requested_payload','contact_rejected_payload']:
            self.assertNotIn('contact_round_digest',payloads[name]['properties'])
    def test_recovery_and_intervals_preserve_all_round_originals(self):
        defs=self.schema['$defs']
        self.assertIn('round_events',defs['contact_scope_interval']['required'])
        material=defs['contact_current_material']
        self.assertEqual(material['allOf'][0]['then']['required'],['round_events'])
        self.assertEqual(material['properties']['round_events']['maxItems'],3)
    def test_reference_results_are_not_unconditional_success(self):
        original={'rule':'consume','input':{'choice':'superseded_by_incoming_response','next_choice':'normal'}}
        self.assertFalse(evaluate(original))
        original['input']['next_choice']='superseded_by_incoming_response';self.assertTrue(evaluate(original))
        for fresh in [False,True]:
            self.assertEqual(evaluate({'rule':'freshness','input':{'operation':'founding','remote_fresh':fresh,'known_close':False}}),fresh)


# --- Suite section: test_contact_round_vocabulary ---
"""The Contact lineage key is named `contact_round_id`, and only that.

An earlier revision called it the "basis". The rename to `contact_round`
reached the wire schemas and `identity/contact-and-direct-conversation.md`, but
left nine sites behind in descriptions and in one registered conformance
vector, two of which named a field -- `basis_id` -- that no schema in the
repository defines. `ak.vector.contact.next_prepare_input.v1` and
`conformance/conformance-vectors.md` section on it both told an implementer to
copy `basis_id` verbatim into the prepare phase, where the closed
`contact_next_prepare_input` has no such member and `additionalProperties` is
false: following the vector produced a request the schema rejects.

Nothing mechanical caught it. A description is prose to every gate, and the
vector registry carries no field names a schema can be diffed against. These
propositions are the check that does not exist otherwise.
"""


import json
import sys
import unittest
from pathlib import Path

TEST_CONTACT_ROUND_VOCABULARY_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_CONTACT_ROUND_VOCABULARY_ROOT))

SPEC = TEST_CONTACT_ROUND_VOCABULARY_ROOT / "spec" / "v1"
TEST_CONTACT_ROUND_VOCABULARY_ARTIFACTS = SPEC / "artifacts"

CONTACT_KINDS = (
    "ak.contact.requested",
    "ak.contact.accepted",
    "ak.contact.rejected",
    "ak.contact.scope.update",
    "ak.contact.tombstone",
)

LINEAGE_CURSOR_MEMBERS = ["contact_round_digest", "predecessor_event_id", "revision"]


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class ContactRoundVocabularyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = _load(TEST_CONTACT_ROUND_VOCABULARY_ARTIFACTS / "registry" / "contract-registry.json")
        cls.vectors = _load(TEST_CONTACT_ROUND_VOCABULARY_ARTIFACTS / "registry" / "vector-registry.json")
        cls.contact_ops = _load(TEST_CONTACT_ROUND_VOCABULARY_ARTIFACTS / "schemas" / "contact-operations.schema.json")
        cls.payloads = _load(TEST_CONTACT_ROUND_VOCABULARY_ARTIFACTS / "schemas" / "event-payload.schema.json")
        cls.rows = {
            row["event_kind"]: row
            for row in cls.registry["event_kind_registry"]["event_kinds"]
            if row["event_kind"] in CONTACT_KINDS
        }

    # ---- the retired name ------------------------------------------------

    def test_no_artifact_names_a_basis_id_field(self) -> None:
        """`basis_id` is not a member of any schema, so no text may promise it."""
        offenders = [
            path.relative_to(TEST_CONTACT_ROUND_VOCABULARY_ROOT).as_posix()
            for path in sorted(SPEC.rglob("*"))
            if path.is_file()
            and path.suffix in {".json", ".md", ".yaml"}
            and "basis_id" in path.read_text(encoding="utf-8")
        ]
        self.assertEqual(offenders, [])

    def test_the_contact_surface_does_not_say_basis(self) -> None:
        """The five kinds and the cursor describe the same thing one way."""
        texts = [row["payload"] for row in self.rows.values()]
        texts.append(self.contact_ops["$defs"]["contact_next_prepare_input"]["description"])
        for name in (
            "contact_requested_payload",
            "contact_accepted_payload",
            "contact_rejected_payload",
            "contact_tombstoned_payload",
        ):
            texts.append(self.payloads["$defs"][name].get("description", ""))
        self.assertEqual([text for text in texts if "basis" in text], [])

    # ---- the live name ---------------------------------------------------

    def test_the_cursor_carries_exactly_the_three_live_names(self) -> None:
        cursor = self.contact_ops["$defs"]["contact_next_prepare_input"]
        self.assertEqual(sorted(cursor["required"]), LINEAGE_CURSOR_MEMBERS)
        self.assertEqual(sorted(cursor["properties"]), LINEAGE_CURSOR_MEMBERS)
        self.assertFalse(cursor["additionalProperties"])

    def test_the_vector_names_the_members_the_schema_defines(self) -> None:
        """The vector tells an implementer to copy these verbatim.

        Verbatim is the whole content of the rule, so a name the vector prints
        that the closed object does not define is not a wording slip: it is an
        instruction to build a rejected request.
        """
        vector = next(
            row
            for row in self.vectors["vectors"]
            if row["vector"] == "ak.vector.contact.next_prepare_input.v1"
        )
        description = vector["description"]
        for member in LINEAGE_CURSOR_MEMBERS:
            self.assertIn(member, description, member)

    def test_the_lineage_key_reaches_the_three_successor_payloads(self) -> None:
        """accepted / scope.update / tombstone carry the key; request does not.

        The asymmetry is load-bearing -- a request precedes the round that is
        derived from it -- and it is the reason the cursor is absent from a
        pending row rather than carrying a placeholder.
        """
        for name in (
            "contact_accepted_payload",
            "contact_scope_update_payload",
            "contact_tombstoned_payload",
        ):
            node = self.payloads["$defs"][name]
            target = self.contact_ops["$defs"][name] if "$ref" in node else node
            self.assertIn("contact_round_digest", target["required"], name)
        self.assertNotIn(
            "contact_round_digest",
            self.payloads["$defs"]["contact_requested_payload"]["properties"],
        )

    # ---- the vocabularies that were deliberately left alone --------------

    def test_the_unrelated_basis_vocabularies_survive(self) -> None:
        """`basis` is a live word elsewhere; this was a rename, not a purge."""
        self.assertIn(
            "direct_conversation_authorization_basis", self.payloads["$defs"]
        )
        self.assertIn("contact_initial_identity", self.contact_ops["$defs"])
        self.assertNotIn("bilateral_continuity_checkpoint_core", self.contact_ops["$defs"])


class ContactRouteResponses(unittest.TestCase):
    """Exercise the closed route branches with full nested wire objects."""

    @classmethod
    def setUpClass(cls):
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource

        schemas = TEST_CONTACT_ROUND_VOCABULARY_ARTIFACTS / "schemas"
        docs = [_load(path) for path in schemas.glob("*.schema.json")]
        registry = Registry().with_resources(
            (doc["$id"], Resource.from_contents(doc)) for doc in docs if "$id" in doc
        )
        root = _load(schemas / "contact-operations.schema.json")
        cls.validator = Draft202012Validator(root, registry=registry)
        fixtures = TEST_CONTACT_ROUND_VOCABULARY_ARTIFACTS / "fixtures"
        cls.proof = _load(fixtures / "contact-current-state-fixture.json")["signed_current"]
        cls.digest = "sha256:" + "a" * 64

    def check_branch(self, name, payload, expected):
        definition = self.validator.schema["$defs"][name]
        branches = definition["oneOf"]
        actual = [i for i, branch in enumerate(branches)
                  if self.validator.evolve(schema=branch).is_valid(payload)]
        self.assertEqual(actual, [] if expected is None else [expected], (name, payload))

    def test_contact_route_minimal_and_mixed(self):
        receipt = {"acceptance_receipt_digest": self.digest}
        head = {"head_event_id": self.proof["head_event_id"], "revision": 1}
        failed = {"status": "failed", "reason_code": "contact_round_conflict"}
        for route, fields in (
            ("request", receipt), ("respond", head | receipt), ("reject", receipt),
            ("scope_update", head), ("tombstone", head),
        ):
            name = f"contact_{route}_response_body"
            accepted = {"status": "accepted", **fields}
            self.check_branch(name, accepted, 0)
            self.check_branch(name, failed, 1)
            self.check_branch(name, failed | fields, None)
            self.check_branch(name, accepted | {"reason_code": failed["reason_code"]}, None)
            for payload in [accepted, failed]:
                self.check_branch(name, payload | {"operation_kind": route}, None)
            for key in fields:
                self.check_branch(name, {k: v for k, v in accepted.items() if k != key}, None)
            for key, value in (head | receipt).items():
                if key not in fields:
                    self.check_branch(name, accepted | {key: value}, None)

    def test_contact_route_peer_proof_matrix(self):
        name = "peer_contact_submit_response_body"
        proof = self.proof
        base = {
            "request_digest": self.digest, "issuer_id": proof["issuer_id"],
            "received_at": proof["issued_at"], "signature": proof["signature"],
            "recipient_id": proof["peer"]["account_id"]["station_id"],
        }
        for status in ("accepted", "duplicate", "deferred"):
            mirror = dict(base, signed_event_id=proof["head_event_id"], outcome=status)
            for kind in ("request", "response", "reject", "scope_update", "tombstone"):
                event = dict(operation_kind=kind, status=status, mirror_receipt=mirror)
                required = status != "deferred" and kind in ("scope_update", "tombstone")
                forbidden = status == "deferred" or kind == "reject"
                self.check_branch(name, event, None if required else 0)
                self.check_branch(name, dict(event, current_proof=proof), None if forbidden else 0)
                self.check_branch(name, dict(event, request_kind="current_refresh"), None)
                self.check_branch(name, dict(event, retry_after_ms=0), 0 if status == "deferred" else None)

        fixtures = TEST_CONTACT_ROUND_VOCABULARY_ARTIFACTS / "fixtures"
        events = _load(fixtures / "event-acceptance-fixture.json")["event_cases"]
        request = next(case["input"] for case in events if case["case_id"] == "contact_requested")
        receipts = _load(fixtures / "contact-round-kat.json")["producer_signer_kat"]["cases"]
        receipt = next(case["signed_object"] for case in receipts if case["name"] == "request_0")
        material = {
            "head_operation": dict(kind="request", signed_event=request, request_receipt=receipt),
            "scope_grants": [], "historical_intervals": [], "current_proof": proof,
        }
        control = dict(base, request_kind="current_refresh")
        refresh = dict(operation_kind="current_refresh", status="accepted", material=material,
                       control_receipt=dict(control, outcome="accepted", control_material_digest=self.digest))
        deferred = dict(operation_kind="control_deferred", status="deferred", request_kind="current_refresh",
                        control_receipt=dict(control, outcome="deferred"))
        self.check_branch(name, refresh, 1)
        self.check_branch(name, deferred, 2)
        for status in ("accepted", "duplicate"):
            for outcome in ("accepted", "duplicate", "deferred"):
                receipt_with_digest = dict(control, outcome=outcome, control_material_digest=self.digest)
                receipt_without_digest = dict(control, outcome=outcome)
                expected_branch = 1 if status == outcome else None
                self.check_branch(
                    name,
                    dict(operation_kind="current_refresh", status=status, material=material,
                         control_receipt=receipt_with_digest),
                    expected_branch,
                )
                self.check_branch(
                    name,
                    dict(operation_kind="current_refresh", status=status, material=material,
                         control_receipt=receipt_without_digest),
                    None,
                )
        self.check_branch(
            name,
            dict(deferred, control_receipt=dict(control, outcome="deferred", control_material_digest=self.digest)),
            None,
        )
        self.check_branch(name, dict(deferred, material=material), None)
        self.check_branch(name, dict(refresh, request_kind="current_refresh"), None)
        for payload in (refresh, deferred):
            self.check_branch(name, dict(payload, current_proof=proof), None)
            self.check_branch(name, dict(payload, mirror_receipt=mirror), None)


# --- Suite section: test_direct_conversation_admission_gate ---
"""Single-point mutations for the seven Direct Conversation reason producers."""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_DIRECT_CONVERSATION_ADMISSION_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_DIRECT_CONVERSATION_ADMISSION_GATE_ROOT))

from tools.artifact_lint import collaboration_and_mls as gate
from tools.artifact_lint.core import Lint


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class DirectConversationAdmissionGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.documents = {
            path.resolve(): read(path)
            for path in (
                gate.DIRECT_CONVERSATION_ADMISSION_CONTRACT,
                gate.OPERATIONS,
                gate.DIRECT_CONVERSATION_ADMISSION_ERRORS,
                gate.EVENTS,
                gate.AUTHORITY,
                gate.ACTIONS,
                gate.DIRECT_CONVERSATION_ADMISSION_VECTORS,
                gate.DIRECT_CONVERSATION_ADMISSION_SCHEMA,
                gate.RESOLVER_SCHEMA,
                gate.DIRECT_CONVERSATION_ADMISSION_FIXTURE,
                gate.RUNTIME_FIXTURE,
                gate.SIGNAL_SCHEMA,
                gate.SIGNAL_FIXTURE,
            )
        }
        self.texts = {
            path.resolve(): path.read_text(encoding="utf-8")
            for path in (gate.DIRECT_CONVERSATION_ADMISSION_PROSE, gate.VECTOR_PROSE, gate.REALM_PROSE, gate.SIGNAL_PROSE, gate.DIRECT_CONVERSATION_ADMISSION_RUNNER)
        }

    def run_gate(self, mutate=None, text_mutate=None) -> list[str]:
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
            gate.check_direct_conversation_admission_producers(lint)
            return lint.errors
        finally:
            gate.load_json = original_json
            gate.read_text = original_text

    def assert_red(self, mutate=None, marker="", text_mutate=None) -> None:
        errors = self.run_gate(mutate, text_mutate)
        self.assertTrue(any(marker in error for error in errors), errors)

    @staticmethod
    def mapping(documents: dict) -> dict:
        return documents[gate.DIRECT_CONVERSATION_ADMISSION_CONTRACT.resolve()]["operation_registry"]["direct_conversation_admission_mappings"]

    def remove_rule(self, reason: str):
        def mutate(documents: dict) -> None:
            mapping = self.mapping(documents)
            mapping["rules"] = [row for row in mapping["rules"] if row["reason_code"] != reason]
            documents[gate.OPERATIONS.resolve()]["direct_conversation_admission_mappings"] = copy.deepcopy(mapping)

        return mutate

    def test_complete_contract_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_runtime_rotation_cannot_be_skipped_for_unchanged_membership(self) -> None:
        def mutate(documents):
            documents[gate.RUNTIME_FIXTURE.resolve()]["owned_agent_runtime_repair"]["cases"][0]["expected_plan"] = "no_change"

        self.assert_red(mutate, "current endpoint/gate classification")

    def test_same_key_reauthorization_still_changes_the_complete_endpoint(self) -> None:
        def mutate(documents):
            documents[gate.RUNTIME_FIXTURE.resolve()]["owned_agent_runtime_repair"]["cases"][1]["expected_plan"] = "no_change"

        self.assert_red(mutate, "current endpoint/gate classification")

    def test_paused_runtime_cannot_be_added(self) -> None:
        def mutate(documents):
            documents[gate.RUNTIME_FIXTURE.resolve()]["owned_agent_runtime_repair"]["cases"][4]["expected_plan"] = "remove_add_runtime"

        self.assert_red(mutate, "current endpoint/gate classification")

    def test_runtime_repair_cannot_advance_membership_revision(self) -> None:
        def mutate(documents):
            documents[gate.RUNTIME_FIXTURE.resolve()]["owned_agent_runtime_repair"]["invariants"]["key_access_revision_delta"] = 1

        self.assert_red(mutate, "same-group invariants")

    def test_human_second_device_cannot_replace_the_first_leaf(self) -> None:
        def mutate(documents):
            documents[gate.RUNTIME_FIXTURE.resolve()]["owned_agent_runtime_repair"]["cases"][-1]["expected_plan"] = "remove_add_runtime"

        self.assert_red(mutate, "current endpoint/gate classification")

    def test_runtime_repair_negative_case_cannot_disappear(self) -> None:
        def mutate(documents):
            documents[gate.RUNTIME_FIXTURE.resolve()]["owned_agent_runtime_repair"]["cases"].pop()

        self.assert_red(mutate, "every scheduling and fail-closed case")

    def test_runtime_fixture_cannot_be_unlinked_from_the_active_vector(self) -> None:
        def mutate(documents):
            row = next(row for row in documents[gate.DIRECT_CONVERSATION_ADMISSION_VECTORS.resolve()]["vectors"]
                       if row["vector"] == gate.VECTOR_IDS["direct_conversation_participant_authority_denied"])
            row["source_refs"].pop()

        self.assert_red(mutate, "retain the runtime endpoint repair fixture")

    def test_binding_producer_removal_fails(self) -> None:
        self.assert_red(self.remove_rule("direct_conversation_binding_invalid"), "exactly seven rules")

    def test_terminal_producer_removal_fails(self) -> None:
        self.assert_red(self.remove_rule("direct_conversation_terminal_forbidden"), "exactly seven rules")

    def test_member_count_producer_removal_fails(self) -> None:
        self.assert_red(self.remove_rule("direct_conversation_member_count_invalid"), "exactly seven rules")

    def test_third_party_producer_removal_fails(self) -> None:
        self.assert_red(self.remove_rule("direct_conversation_third_party_member_forbidden"), "exactly seven rules")

    def test_invite_producer_removal_fails(self) -> None:
        self.assert_red(self.remove_rule("direct_conversation_invite_forbidden"), "exactly seven rules")

    def test_root_mask_producer_removal_fails(self) -> None:
        self.assert_red(self.remove_rule("direct_conversation_root_mask_violation"), "exactly seven rules")

    def test_participant_evaluator_producer_removal_fails(self) -> None:
        self.assert_red(self.remove_rule("direct_conversation_participant_authority_denied"), "exactly seven rules")

    def test_precedence_flip_fails(self) -> None:
        def mutate(documents: dict) -> None:
            mapping = self.mapping(documents)
            mapping["precedence"][3], mapping["precedence"][4] = mapping["precedence"][4], mapping["precedence"][3]
            documents[gate.OPERATIONS.resolve()]["direct_conversation_admission_mappings"] = copy.deepcopy(mapping)

        self.assert_red(mutate, "precedence must be complete")

    def test_zero_write_mutation_fails(self) -> None:
        def mutate(documents: dict) -> None:
            documents[gate.DIRECT_CONVERSATION_ADMISSION_FIXTURE.resolve()]["all_rejections"]["outbox_write_count"] = 1

        self.assert_red(mutate, "outbox_write_count=0")

    def test_member_count_read_downgrade_fails(self) -> None:
        def mutate(documents: dict) -> None:
            mapping = self.mapping(documents)
            row = next(row for row in mapping["rules"] if row["reason_code"] == "direct_conversation_member_count_invalid")
            row["read_projection"]["state"] = "rejected"
            documents[gate.OPERATIONS.resolve()]["direct_conversation_admission_mappings"] = copy.deepcopy(mapping)

        self.assert_red(mutate, "separate read-only suspended")

    def test_participant_detail_leak_fails(self) -> None:
        def mutate(documents: dict) -> None:
            mapping = self.mapping(documents)
            row = next(row for row in mapping["rules"] if row["reason_code"] == "direct_conversation_participant_authority_denied")
            row["privacy_rule"] = "return failed input name"
            documents[gate.OPERATIONS.resolve()]["direct_conversation_admission_mappings"] = copy.deepcopy(mapping)

        self.assert_red(mutate, "remain non-enumerating")

    def test_runner_wiring_removal_fails(self) -> None:
        def mutate(texts: dict) -> None:
            path = gate.DIRECT_CONVERSATION_ADMISSION_RUNNER.resolve()
            texts[path] = texts[path].replace("check_direct_conversation_admission_producers(lint)", "pass")

        self.assert_red(text_mutate=mutate, marker="runner must invoke")

    def test_realm_precedence_prose_regression_fails(self) -> None:
        def mutate(texts: dict) -> None:
            path = gate.REALM_PROSE.resolve()
            texts[path] = texts[path].replace("这里必须区分三件事", "这里必须区分两件事")

        self.assert_red(text_mutate=mutate, marker="这里必须区分三件事")

    def run_signal_gate(self, mutate=None) -> list[str]:
        documents = copy.deepcopy(self.documents)
        if mutate is not None:
            mutate(documents)
        original_json = gate.load_json

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            return documents.get(Path(path).resolve(), original_json(lint, path))

        gate.load_json = load_json
        try:
            lint = Lint()
            gate.check_direct_conversation_signal_admission(lint)
            return lint.errors
        finally:
            gate.load_json = original_json

    def test_signal_contract_passes(self) -> None:
        self.assertEqual(self.run_signal_gate(), [])

    def test_edge_second_admission_fails(self) -> None:
        def mutate(documents: dict) -> None:
            documents[gate.SIGNAL_FIXTURE.resolve()]["event_authority_role_cases"][0]["profile_admission_count"] = 1

        self.assertTrue(any("must not repeat current-governance admission" in e for e in self.run_signal_gate(mutate)))

    def test_signal_product_kind_leak_fails(self) -> None:
        def mutate(documents: dict) -> None:
            documents[gate.SIGNAL_SCHEMA.resolve()]["properties"]["signal_kind"] = {"type": "string"}

        self.assertTrue(any("must remain encrypted" in e for e in self.run_signal_gate(mutate)))

    def test_signal_second_governance_writer_fails(self) -> None:
        def mutate(documents: dict) -> None:
            documents[gate.DIRECT_CONVERSATION_ADMISSION_CONTRACT.resolve()]["operation_registry"]["direct_conversation_signal_admission_mappings"]["governance_writer"] = "recipient_account_station"

        self.assertTrue(any("governance_writer" in e for e in self.run_signal_gate(mutate)))

    def test_signal_event_surface_mixing_fails(self) -> None:
        def mutate(documents: dict) -> None:
            row = next(r for r in documents[gate.AUTHORITY.resolve()]["authority_source_registry"]["sources"] if r["authority_source_id"] == "ak.authority.direct_conversation_participant.v1")
            row["event_action_allowlist"].append("ak.typing.broadcast")

        self.assertTrue(any("partitions" in e for e in self.run_signal_gate(mutate)))

    def test_signal_stale_peer_gate_removal_fails(self) -> None:
        def mutate(documents: dict) -> None:
            documents[gate.DIRECT_CONVERSATION_ADMISSION_CONTRACT.resolve()]["operation_registry"]["direct_conversation_signal_admission_mappings"]["freshness_stages"].pop(2)

        self.assertTrue(any("four read-only freshness" in e for e in self.run_signal_gate(mutate)))


# --- Suite section: test_direct_signal_execution ---
"""Observe direct Signal admission at the independent authority boundaries."""
import json
import sys
import unittest

from tools.artifact_lint.collaboration_and_mls import Lint, SIGNAL_FIXTURE, check_direct_conversation_signal_admission


def observe(case, products):
    if "outer_participant_valid" in case:
        if case["product_action"] not in products:
            raise ValueError("unknown encrypted product")
        if case["outer_participant_valid"] and case["outer_class"] == "session":
            return {"expected": "eligible_for_recipient_decryption"}
        return {"expected_self_outcome": dict(accepted=False, error_code="capability_denied", reason_code="signal_class_denied"), "expected_peer": "opaque_per_item_drop",
                "expected_delivery": "no_authenticated_data_frame"}
    if "stage" in case:
        stage = case["stage"]
        if stage == "source_outbound_recheck":
            return {"expected": "send_or_drop", "send": case["sender_active"]}
        if stage == "destination_peer_ingress":
            return {"expected": "opaque_per_item_relay_or_drop", "relay": case["projection_current"]}
        if stage == "recipient_delivery":
            return {"expected": "authenticated_frame_or_no_frame", "deliver": case["sender_active"]}
        raise ValueError(stage)
    if "governance_writer" in case:
        if case["governance_writer"] != "current_governance_station_only":
            raise ValueError("unexpected second writer")
        return {"consumer_writes_membership_or_capability": False, "consumer_signs_stream_commit": False}
    if case["same_outer_envelope_for_all_product_actions"]:
        return {"station_may_infer_product_action": False, "expected": "recipient_only_product_policy"}
    raise ValueError("distinguishable ciphertext")


def results():
    lint = Lint()
    check_direct_conversation_signal_admission(lint)
    if lint.errors:
        raise ValueError(lint.errors)
    doc = json.loads(SIGNAL_FIXTURE.read_bytes())
    rows = []
    for case in doc["cases"]:
        actual = observe(case, doc["encrypted_product_actions"])
        for key, value in actual.items():
            if case[key] != value:
                raise ValueError(f"{case['case_id']}: {key}")
        rows.append({"case_id": case["case_id"], "assertions": len(actual)})
    return rows


class DirectSignalTests(unittest.TestCase):
    def test_all(self):
        self.assertEqual(len(results()), 12)


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
