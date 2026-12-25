from __future__ import annotations

import sys
import unittest


# --- Suite section: test_event_admission_contract ---
"""Executable admission-selector, complete-Event and frozen-finality contracts.

These are specification checks, not signed server-admission or MLS integration
tests. Full Event vectors exercise schema; finality vectors exercise the explicit
authorization/finality decision table after its stated cryptographic prechecks.
"""

import copy
import itertools
import json
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

TEST_EVENT_ADMISSION_CONTRACT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_EVENT_ADMISSION_CONTRACT_ROOT))
from tools.pipeline.event_admission_contract import planned_event_schema, predicate_schema, schema_definitions, selected_branches, synchronize, synchronize_root_kind

TEST_EVENT_ADMISSION_CONTRACT_ARTIFACTS = TEST_EVENT_ADMISSION_CONTRACT_ROOT / "spec/v1/artifacts"


def read(path):
    return json.loads((TEST_EVENT_ADMISSION_CONTRACT_ARTIFACTS / path).read_text(encoding="utf-8"))


class EventAdmissionContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.canonical = read("registry/contract-registry.json")["event_kind_registry"]
        cls.envelope = read("schemas/event-envelope.schema.json")
        resources = []
        for path in (TEST_EVENT_ADMISSION_CONTRACT_ARTIFACTS / "schemas").glob("*.json"):
            doc = json.loads(path.read_text(encoding="utf-8"))
            resource = Resource.from_contents(doc)
            resources.extend([(doc.get("$id", path.as_uri()), resource), (path.as_uri(), resource)])
        cls.resources = Registry().with_resources(resources)

    def test_projection_matches_canonical_and_is_reachable(self):
        synchronize(TEST_EVENT_ADMISSION_CONTRACT_ROOT, check=True)
        Draft202012Validator.check_schema(self.envelope)

    def test_root_kind_drift_is_detected_even_with_intact_dispatch(self):
        broken = copy.deepcopy(self.envelope)
        missing = "ak.mls.history_request"
        broken["properties"]["kind"]["enum"].remove(missing)
        with self.assertRaisesRegex(ValueError, r"/properties/kind/enum: .*ak[.]mls[.]history_request"):
            synchronize_root_kind(broken, self.canonical, check=True)

    def test_registered_history_payloads_reach_root_and_shared_envelopes(self):
        history = read("fixtures/content-history-fixture.json")
        grant = history["hpke_grant"]["grant"]
        recovery = history["recovery_checkpoint"]
        request = {key: grant[key] for key in ("recipient", "recipient_hpke_key_base64url", "history_cut", "expires_at")}
        example = read("fixtures/published-did-registration-fixture.json")[
            "request"]["published_identity"]["pcr_genesis_unit"]["events"][0]
        payloads = {
            "ak.mls.history_request": request,
            "ak.mls.history_grant": grant,
            "ak.mls.history_recovery": recovery,
        }
        for fragment in ("", "#/$defs/shared_event_envelope"):
            validator = Draft202012Validator({"$ref": self.envelope["$id"] + fragment}, registry=self.resources)
            for kind, payload in payloads.items():
                with self.subTest(kind=kind, fragment=fragment):
                    # Structure only: fixture proof is not a signature for this test Event.
                    event = {key: example[key] for key in ("event_id", "created_at", "producer_proof")}
                    event.update(kind=kind, payload=payload, actor_id=grant["recipient"]["actor_id"],
                                 scope_ref=grant["history_cut"]["stream_ref"])
                    validator.validate(event)
                    submission = Draft202012Validator({
                        "$ref": "https://arkret.org/v1/schemas/service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission"
                    }, registry=self.resources)
                    submission.validate({"event": event})
                    read_view_event = Draft202012Validator({
                        "$ref": "https://arkret.org/v1/schemas/service-operation-dtos.schema.json#/$defs/CommittedEventView/oneOf/0/properties/event"
                    }, registry=self.resources)
                    read_view_event.validate(event)
                    other_payload = grant if kind == "ak.mls.history_request" else request
                    self.assertFalse(validator.is_valid({**event, "payload": other_payload}))
                    self.assertFalse(validator.is_valid({**event, "kind": "ak.mls.history_unregistered"}))

    def test_unsigned_plan_and_signed_submission_are_distinct(self):
        plan = read("schemas/applet-install-plan.schema.json")
        planned = planned_event_schema(self.canonical)
        self.assertEqual(plan["$defs"]["planned_event"], planned)
        self.assertEqual(planned["required"], ["event_kind", "payload"])
        self.assertIs(planned["additionalProperties"], False)
        self.assertNotIn("proof", planned["properties"])
        self.assertNotIn("event", planned["properties"])
        expected = {
            "ak.applet.registration": "#/$defs/planned_registration_projection",
            "ak.capability.grant": "./event-payload.schema.json#/$defs/capability_grant_payload",
        }
        self.assertEqual(planned["properties"]["event_kind"]["enum"], sorted(expected))
        actual = {
            branch["if"]["properties"]["event_kind"]["const"]:
            branch["then"]["properties"]["payload"]["$ref"]
            for branch in planned["allOf"]
        }
        self.assertEqual(actual, expected)
        validator = Draft202012Validator(planned, registry=self.resources)
        self.assertFalse(validator.is_valid({"event_kind": "ak.realm.create", "payload": {}}))
        self.assertFalse(validator.is_valid({"event": {}, "proof": {}}))
        for name in ("authority-commit-operations.schema.json",):
            document = read("schemas/" + name)
            text = json.dumps(document)
            self.assertNotIn('"planned_event"', text)
            self.assertIn('"event_submission"', text)

    def test_current_grant_and_direct_semantic_refs_keep_their_typed_targets(self):
        # Schema closure only: these refs do not establish accepted authority.
        validator = Draft202012Validator({
            "$ref": "https://arkret.org/v1/schemas/event-envelope.schema.json#/$defs/semantic_ref"
        }, registry=self.resources)
        for role, prefix, wrong_prefix in [
            ("authorized_by", "ak:grant:", "ak:event:"),
            ("direct_conversation_binding", "ak:event:", "ak:grant:"),
            ("direct_conversation_founding_unit", "ak:event:", "ak:grant:"),
        ]:
            for critical in [True, False]:
                with self.subTest(role=role, critical=critical):
                    ref = {"id": prefix + "A" * 44, "role": role, "critical": critical}
                    self.assertTrue(validator.is_valid(ref))
                    ref["id"] = wrong_prefix + "A" * 44
                    self.assertFalse(validator.is_valid(ref))

    def test_controller_confirmation_never_falls_back_to_capability_admission(self):
        rows = {row["event_kind"]: row for row in self.canonical["event_kinds"]}
        controller = "agent_controller_self_authored_proof"
        self.assertEqual(rows["ak.agent.action_approve"].get("admission"), controller)
        self.assertEqual(rows["ak.agent.interaction.set"].get("admission"), controller)
        self.assertNotIn("admission_variants", rows["ak.agent.action_approve"])
        # The dedicated controller proof must not be replaced by a wider owner role.
        definition = self.canonical["admission_class_definitions"][controller]
        self.assertIn("No capability grants authority", definition)
        self.assertIn("target Event independently retains", definition)
        self.assertIn("current provision/accountability", definition)

    def test_message_rejects_independent_agent_context(self):
        validator = Draft202012Validator({
            "$ref": "https://arkret.org/v1/schemas/event-payload.schema.json#/$defs/message_create_payload"
        }, registry=self.resources)
        payload = {
            "strand_id": "ak:strand:AUOjN8M8xm-W1G1Ve9UR6sHKJh7JPG7bM8ZDnzcGJ2Vh",
            "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": "Envelope attribution"},
        }
        self.assertTrue(validator.is_valid(payload))
        payload["agent_context"] = {
            "agent_id": "ak:did_core:web:agent.example",
            "operator_or_controller": "controller",
            "execution_purpose": "reply",
            "authorization_ref": "grant",
        }
        self.assertTrue(any(
            error.validator == "additionalProperties" and "agent_context" in error.message
            for error in validator.iter_errors(payload)
        ))

    def test_zero_ref_count_matches_absence_but_positive_count_does_not(self):
        for count in [0, 1]:
            validator = Draft202012Validator(predicate_schema({"ref_role": "attestation", "ref_exact_count": count}))
            self.assertEqual(validator.is_valid({}), count == 0)
            self.assertEqual(validator.is_valid({"semantic_refs": []}), count == 0)
            self.assertEqual(validator.is_valid({"semantic_refs": [{"role": "attestation"}]}), count == 1)

    def test_negative_payload_selector_covers_absent_path(self):
        validator = Draft202012Validator(predicate_schema({"payload_path": "object.purpose", "not_const": "agent_control"}))
        self.assertTrue(validator.is_valid({}))
        self.assertFalse(validator.is_valid({"payload": {"object": {"purpose": "agent_control"}}}))

    def test_overlapping_native_and_capability_branches_both_fail_closed(self):
        row = {"admission": "conditional", "admission_variants": [
            {"when": {"top_level_fields_present": ["executed_by"]}, "admission": "self_authored_proof"},
            {"when": {"top_level_fields_present": ["authorization_ref"]}, "admission": "capability_gated"},
            {"when": {"otherwise": True}, "admission": "deny"},
        ]}
        event = {"executed_by": {}, "authorization_ref": "ref"}
        self.assertFalse(any(Draft202012Validator(guard).is_valid(event) for admission, guard in selected_branches(row) if admission != "deny"))

    def test_all_native_exception_classes_have_positive_selector_coverage(self):
        definitions = schema_definitions(self.canonical)
        # Selector test only: the generated admission shape carries the branch
        # guards without the complete-Event reference.
        selector_schema = {"$id": self.envelope["$id"], **copy.deepcopy(definitions["registered_admission_shape"])}
        validator = Draft202012Validator(selector_schema, registry=self.resources)
        classes = self.canonical["authority_commit_admission_contract"]["native_admission_classes"]
        covered = set()
        for row in self.canonical["event_kinds"]:
            if row.get("wire_scope") != "durable_event":
                continue
            variants = row.get("admission_variants", [{"admission": row.get("admission"), "when": {}}])
            for variant in variants:
                if variant["admission"] not in classes or variant["when"].get("otherwise"):
                    continue
                event = {"kind": row["event_kind"], "producer_proof": {}}
                when = variant["when"]
                if "payload_path" in when or "envelope_path" in when:
                    target = event.setdefault("payload", {}) if "payload_path" in when else event
                    parts = when.get("payload_path", when.get("envelope_path")).split(".")
                    for part in parts[:-1]:
                        target = target.setdefault(part, {})
                    target[parts[-1]] = when["const"] if "const" in when else "account"
                    if "not_const" in when:
                        self.assertNotEqual(target[parts[-1]], when["not_const"])
                for container in [event, event.get("payload", {})]:
                    actor = container.get("actor_id")
                    if isinstance(actor, dict):
                        if actor.get("kind") == "account":
                            actor["account_id"] = {"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:station.example"}
                        elif actor.get("kind") == "realm":
                            actor["realm_actor_id"] = {"realm_id":"ak:realm:"+"A"*44,"bot_id":"ak:bot:"+"A"*44}
                        elif actor.get("kind") == "service":
                            actor["service_id"] = "ak:did_core:web:manager.example"
                for field in when.get("top_level_fields_present", []):
                    event[field] = "fixture"
                if "ref_role" in when and when.get("ref_exact_count", 1):
                    event["semantic_refs"] = [{"role": when["ref_role"], "critical": when.get("ref_critical", True)}]
                if variant["admission"] == "registration_anchor":
                    # Use the regenerated original Human create. A principal-
                    # control selector without its founding descriptor is not
                    # a positive Human registration-anchor example.
                    event = copy.deepcopy(read("fixtures/published-did-registration-fixture.json")
                        ["request"]["published_identity"]["pcr_genesis_unit"]["events"][0])
                    self.assertEqual(event["kind"], row["event_kind"])
                    missing_descriptor = copy.deepcopy(event)
                    del missing_descriptor["payload"]["object"]["founding_device_descriptor"]
                    self.assertFalse(validator.is_valid(missing_descriptor))
                self.assertTrue(validator.is_valid(event), (row["event_kind"], variant))
                covered.add(variant["admission"])
        # The generic crypto verifier class currently has no active Event kind.
        self.assertEqual(covered, set(classes) - {"crypto_verifiable"})

    def test_complete_event_fixture_matrix(self):
        instances = {}
        tested = 0
        for case in read("fixtures/event-payload-validation-fixture.json")["schema_validation_cases"]:
            instance = copy.deepcopy(case.get("instance"))
            if instance is None and case.get("instance_from") in instances:
                instance = copy.deepcopy(instances[case["instance_from"]])
                for mutation in case["mutations"]:
                    path = mutation["path"].strip("/").split("/")
                    target = instance
                    for key in path[:-1]:
                        target = target[key]
                    if mutation["op"] == "remove":
                        del target[path[-1]]
                    else:
                        target[path[-1]] = mutation["value"]
            if instance is not None:
                instances[case["name"]] = instance
            schema_ref = "https://arkret.org/v1/" + case["schema_ref"]
            validator = Draft202012Validator({"$ref": schema_ref}, registry=self.resources)
            self.assertEqual(validator.is_valid(instance), case["expect_valid"], case["name"])
            tested += 1
        self.assertGreaterEqual(tested, 23)

    def test_authority_commit_contract_binds_the_commit_and_the_producer_proof(self):
        contract = self.canonical["authority_commit_admission_contract"]
        self.assertIn("matching_stream_commit", contract["required_evidence"])
        self.assertIn("original_producer_proof", contract["required_evidence"])
        self.assertIn("current_governance_generation", contract["required_evidence"])
        self.assertEqual(
            contract["schema_projection"],
            "schemas/event-envelope.schema.json#/$defs/shared_event_envelope",
        )
        projection = self.envelope["$defs"]["shared_event_envelope"]
        self.assertIn({"$ref": "#"}, projection["allOf"])

    def test_capability_class_cannot_be_added_to_native_exceptions(self):
        registry = copy.deepcopy(self.canonical)
        registry["authority_commit_admission_contract"]["native_admission_classes"].append("capability_gated")
        with self.assertRaises(ValueError):
            schema_definitions(registry)


# --- Suite section: test_event_kind_vector_gaps ---
"""Structured, locatable Event-kind evidence and release-gap gate tests."""


import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tools.checks.check_event_kind_vector_gaps as gate

KIND = "ak.moderation.decision"
OTHER_KIND = "ak.strand.create"
ACTIVE_VECTOR = "ak.vector.moderation.decision.v1"
INACTIVE_VECTOR = "ak.vector.moderation.retired.v1"


class EventKindVectorGapTest(unittest.TestCase):
    def _setup(
        self,
        tmp: str,
        fixture: dict,
        *,
        declared_rows: list[dict] | None = None,
        vectors: list[dict] | None = None,
        release_tag: str = "v1.0.0-candidate",
    ) -> tuple[Path, Path]:
        root = Path(tmp)
        artifacts = root / "spec/v1/artifacts"
        documents = {
            artifacts / "fixtures/authority.json": fixture,
            artifacts / "registry/vector-registry.json": {
                "vectors": vectors
                if vectors is not None
                else [
                    {"vector": ACTIVE_VECTOR, "status": "active"},
                    {"vector": INACTIVE_VECTOR, "status": "retired"},
                ]
            },
            artifacts / "registry/event-kind-registry.json": {
                "event_kinds": [{"event_kind": KIND, "status": "active"}]
            },
            artifacts / "registry/event-kind-vector-gap-registry.json": {
                "uncovered_event_kinds": declared_rows
                if declared_rows is not None
                else [
                    {
                        "event_kind": KIND,
                        "priority": "high",
                        "rationale": "Positive acceptance evidence is pending.",
                    }
                ]
            },
            root / "spec/v1/release-metadata.json": {"release_tag": release_tag},
        }
        for path, document in documents.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(document), encoding="utf-8")
        return root, artifacts

    def run_check(self, fixture: dict, **kwargs) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as tmp:
            root, artifacts = self._setup(tmp, fixture, **kwargs)
            buf = io.StringIO()
            with (
                patch.object(gate, "ROOT", root),
                patch.object(gate, "ARTIFACTS", artifacts),
                patch.object(gate, "REGISTRY", artifacts / "registry/event-kind-vector-gap-registry.json"),
                contextlib.redirect_stdout(buf),
                contextlib.redirect_stderr(buf),
            ):
                rc = gate.main()
            return rc, buf.getvalue()

    def test_positive_locatable_case_covers_event_kind(self):
        fixture = {
            "runner": {"kind": "json_schema_and_semantic_cases"},
            "covers_vectors": [ACTIVE_VECTOR],
            "schema_validation_cases": [
                {
                    "name": "positive_moderation_decision",
                    "expect_valid": True,
                    "semantic_outcome": "accept",
                    "instance": {"kind": KIND, "payload": {"decision": "approve"}},
                }
            ],
        }
        rc, out = self.run_check(fixture, declared_rows=[])
        self.assertEqual(rc, 1, out)  # shape alone cannot establish acceptance
        fixture["cases"] = [{
            "name": "moderation_transition",
            "input": {"kind": KIND, "payload": {"decision": "approve"}},
            "prestate": {"pending": True}, "expected_state": {"pending": False},
            "expected_effects": ["accept"],
        }]
        rc, out = self.run_check(fixture, declared_rows=[])
        self.assertEqual(rc, 0, out)
        # Declaring a gap for an already-covered kind fails as stale.
        rc_stale, out_stale = self.run_check(fixture)
        self.assertEqual(rc_stale, 1)
        self.assertIn("stale=['ak.moderation.decision']", out_stale)

    def test_rejection_only_cannot_masquerade_as_positive_coverage(self):
        fixture = {
            "runner": {"kind": "json_schema_and_semantic_cases"},
            "covers_vectors": [ACTIVE_VECTOR],
            "schema_validation_cases": [
                {
                    "name": "negative_moderation_decision",
                    "expect_valid": False,
                    "semantic_outcome": "reject",
                    "expected_reason_code": "schema_violation",
                    "instance": {"kind": KIND, "payload": {}},
                }
            ],
        }
        rc, out = self.run_check(fixture, declared_rows=[])
        self.assertEqual(rc, 1)
        self.assertIn("missing=['ak.moderation.decision']", out)

    def test_permission_suffix_inactive_vector_and_unasserted_cases_do_not_cover(self):
        cases = {
            "permission_list": {
                "runner": {"kind": "named_suite"},
                "covers_vectors": [ACTIVE_VECTOR],
                "cases": [{"name": "perm", "expected": "ok", "actions": [KIND]}],
            },
            "suffix_match_only": {
                "runner": {"kind": "named_suite"},
                "covers_vectors": [ACTIVE_VECTOR],
                "cases": [{"name": "moderation_decision", "expected": "ok", "note": "moderation_decision"}],
            },
            "inactive_vector": {
                "runner": {"kind": "named_suite"},
                "covers_vectors": [INACTIVE_VECTOR],
                "cases": [{"name": "pos", "expected": "accept", "event": {"kind": KIND, "payload": {}}}],
            },
            "missing_assertion": {
                "runner": {"kind": "named_suite"},
                "covers_vectors": [ACTIVE_VECTOR],
                "cases": [{"name": "no_assert", "event": {"kind": KIND, "payload": {}}}],
            },
            "dynamic_wrong_kind": {
                "runner": {"kind": "named_suite"},
                "covers_vectors": [ACTIVE_VECTOR],
                "cases": [{"name": "dyn_wrong", "input": {"x": 1}, "produced_event_kind": OTHER_KIND}],
            },
        }
        for label, fixture in cases.items():
            with self.subTest(label=label):
                rc, out = self.run_check(fixture, declared_rows=[])
                self.assertEqual(rc, 1, f"{label} should not report coverage: {out}")

    def test_valid_dynamic_construction_case_counts(self):
        fixture = {
            "runner": {"kind": "named_suite"},
            "covers_vectors": [ACTIVE_VECTOR],
            "cases": [
                {
                    "name": "dyn_moderation",
                    "input": {"target": "ev1"},
                    "produced_event_kind": KIND,
                    "prestate": {"pending": True},
                    "expected_state": {"pending": False},
                    "expected_effects": ["resolve"],
                    "expected_outcome": "accept",
                }
            ],
        }
        rc, out = self.run_check(fixture, declared_rows=[])
        self.assertEqual(rc, 0, out)

    def test_nested_event_cannot_inherit_parent_proof_or_state(self):
        fixture = {
            "runner": {"kind": "named_suite"}, "covers_vectors": [ACTIVE_VECTOR],
            "cases": [{
                "name": "embedded_reference",
                "input": {"kind": OTHER_KIND, "payload": {"nested": {"kind": KIND, "payload": {}}}},
                "prestate": {"pending": True}, "expected_state": {"pending": False},
                "expected_effects": ["accept"], "expected_signature": "sig",
                "public_key_hex": "01", "expected_event_id": "id",
            }],
        }
        rc, out = self.run_check(fixture, declared_rows=[])
        self.assertEqual(rc, 1, out)
        self.assertIn("missing=['ak.moderation.decision']", out)

    def test_candidate_vs_stable_release_gate_enforcement(self):
        empty_fixture = {"runner": {"kind": "named_suite"}, "covers_vectors": [ACTIVE_VECTOR], "cases": []}
        # Candidate allows explicit high-priority gap row.
        rc_cand, out_cand = self.run_check(empty_fixture, release_tag="v1.0.0-candidate")
        self.assertEqual(rc_cand, 0, out_cand)
        # Stable blocks on high-priority gap row.
        rc_stable, out_stable = self.run_check(empty_fixture, release_tag="v1.0.0")
        self.assertEqual(rc_stable, 1)
        self.assertIn("stable promotion blocked", out_stable)
        # Stable allows disclosed normal-priority gap row.
        rc_norm, out_norm = self.run_check(
            empty_fixture,
            release_tag="v1.0.0",
            declared_rows=[{"event_kind": KIND, "priority": "normal", "rationale": "Disclosed in release notes."}],
        )
        self.assertEqual(rc_norm, 0, out_norm)
        # Duplicate row or invalid priority always fails.
        rc_dup, out_dup = self.run_check(
            empty_fixture,
            declared_rows=[
                {"event_kind": KIND, "priority": "high", "rationale": "a"},
                {"event_kind": KIND, "priority": "high", "rationale": "b"},
            ],
        )
        self.assertEqual(rc_dup, 1)
        self.assertIn("duplicate event_kind", out_dup)


# --- Suite section: test_fixture_digests ---
"""Fixture integrity depends on exact bytes and membership, never revision counters."""
import unittest
from tools.checks.check_fixture_digests import compare


class FixtureDigestTest(unittest.TestCase):
    def test_exact_content_is_accepted_without_revision_metadata(self):
        value = {"files": [{"path": "fixtures/example.json", "sha256": "a" * 64}]}
        self.assertEqual(compare(value, value), [])

    def test_changed_content_is_rejected(self):
        old = {"files": [{"path": "fixtures/example.json", "sha256": "a" * 64}]}
        new = {"files": [{"path": "fixtures/example.json", "sha256": "b" * 64}]}
        self.assertIn("digest mismatch", compare(new, old)[0])

    def test_removed_added_and_duplicate_files_are_rejected(self):
        row = {"path": "fixtures/example.json", "sha256": "a" * 64}
        self.assertIn("missing fixture", compare({"files": []}, {"files": [row]})[0])
        self.assertIn("new fixture", compare({"files": [row]}, {"files": []})[0])
        self.assertIn("repeats", compare({"files": [row, row]}, {"files": []})[0])


# --- Suite section: test_regenerate_sdk_conformance_claim ---
"""Tests for deterministic SDK conformance claim regeneration."""


import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TEST_REGENERATE_SDK_CONFORMANCE_CLAIM_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_REGENERATE_SDK_CONFORMANCE_CLAIM_ROOT))

from tools.artifact_lint.core import canonical_json
from tools.generators.regenerate_sdk_conformance_claim import (
    CLAIM_DOMAIN,
    CLAIM_FIXTURE,
    CONTRACT,
    CONTRACT_PATH,
    KEY_FIXTURE,
    _b64u_decode,
    _did_key_public_bytes,
    contract_source_matches,
    main,
    rebuild,
    verify_claim_semantics,
)


def test_regenerate_sdk_conformance_claim_load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def commit_contract(repo: Path, document: dict) -> str:
    tracked_path = repo / CONTRACT_PATH
    tracked_path.parent.mkdir(parents=True, exist_ok=True)
    tracked_path.write_text(json.dumps(document), encoding="utf-8")
    git = ["git", "-C", str(repo)]
    subprocess.run([*git, "add", CONTRACT_PATH], check=True, capture_output=True)
    subprocess.run(
        [*git, "-c", "user.name=Fixture Test", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgSign=false", "commit", "-m", "Fixture SDK contract"],
        check=True, capture_output=True,
    )
    return subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()


class SdkConformanceClaimRegeneratorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.contract = test_regenerate_sdk_conformance_claim_load(CONTRACT)
        self.claim = test_regenerate_sdk_conformance_claim_load(CLAIM_FIXTURE)
        self.key_fixture = test_regenerate_sdk_conformance_claim_load(KEY_FIXTURE)

    def test_committed_positive_claim_is_reproducible(self) -> None:
        rebuilt, changed = rebuild(self.contract, self.claim, self.key_fixture)
        self.assertEqual(changed, [])
        self.assertEqual(rebuilt, self.claim)

    def test_claim_required_fields_and_verdict_enum_match_schema(self) -> None:
        schema = test_regenerate_sdk_conformance_claim_load(CLAIM_FIXTURE.parent / "sdk-conformance-claim.schema.json")
        contract = self.contract["sdk_conformance_contract"]
        clause = schema["$defs"]["clause_claim"]
        self.assertCountEqual(contract["claim_required_fields"], schema["required"])
        self.assertCountEqual(contract["clause_claim_required_fields"], clause["required"])
        self.assertCountEqual(contract["allowed_results"], clause["properties"]["verdict"]["enum"])
        self.assertFalse(clause["additionalProperties"])

    def test_contract_edit_recomputes_all_current_bindings_and_preserves_wrong_binding(self) -> None:
        contract = copy.deepcopy(self.contract)
        contract["sdk_conformance_contract"]["regenerator_probe"] = "changed"

        rebuilt, changed = rebuild(contract, self.claim, self.key_fixture)
        positive = rebuilt["schema_validation_cases"][0]["instance"]
        body = {key: value for key, value in positive.items() if key != "proof"}
        signature = _b64u_decode(positive["proof"]["signature"])
        public_key = _did_key_public_bytes(positive["proof"]["verification_method"])

        self.assertEqual(len(changed), len(rebuilt["schema_validation_cases"]) - 1)
        self.assertNotEqual(
            positive["contract_digest"],
            self.claim["schema_validation_cases"][0]["instance"]["contract_digest"],
        )
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature,
            CLAIM_DOMAIN + canonical_json(body).encode("utf-8"),
        )
        expected_digest = positive["contract_digest"]
        for case in rebuilt["schema_validation_cases"]:
            instance = case["instance"]
            overrides = case.get("regeneration_overrides", {})
            if "contract_digest" in overrides:
                self.assertEqual(instance["contract_digest"], overrides["contract_digest"], case["name"])
            elif case.get("contract_binding_expect_valid", True):
                self.assertEqual(instance["contract_digest"], expected_digest, case["name"])
            else:
                self.assertNotEqual(instance["contract_digest"], expected_digest, case["name"])
            proof = instance["proof"]
            if "signature" in overrides:
                self.assertEqual(proof["signature"], overrides["signature"], case["name"])
                continue
            body = {key: value for key, value in instance.items() if key != "proof"}
            Ed25519PublicKey.from_public_bytes(_did_key_public_bytes(proof["verification_method"])).verify(
                _b64u_decode(proof["signature"]),
                CLAIM_DOMAIN + canonical_json(body).encode("utf-8"),
            )

    def test_negative_case_regeneration_overrides_are_preserved(self) -> None:
        rebuilt, _ = rebuild(self.contract, self.claim, self.key_fixture)
        cases = {case["name"]: case for case in rebuilt["schema_validation_cases"]}
        zero = cases["zero_revision_and_digest_rejected"]
        self.assertEqual(
            zero["instance"]["contract_digest"],
            cases["valid_signed_artifact_bound_claim"]["instance"]["contract_digest"],
        )
        bad_signature = cases["bad_signature_semantic_rejected"]
        self.assertEqual(bad_signature["instance"]["proof"]["signature"], "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")

    def test_wrong_published_seed_is_refused_before_signing(self) -> None:
        key_fixture = copy.deepcopy(self.key_fixture)
        key_fixture["test_key"]["private_key_seed"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        with self.assertRaisesRegex(ValueError, "does not derive the fixture public key"):
            rebuild(self.contract, self.claim, key_fixture)

    def test_check_and_write_use_temporary_files_and_lf(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            repo = temp / "source"
            subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
            old = commit_contract(repo, self.contract)
            contract_path = temp / "conformance-profiles.json"
            fixture_path = temp / "sdk-conformance-claim-fixture.json"
            key_path = temp / "sdk-conformance-signing-key-fixture.json"
            contract = copy.deepcopy(self.contract)
            contract["sdk_conformance_contract"]["regenerator_probe"] = "changed"
            new = commit_contract(repo, contract)
            for revision, expected in ((new, True), (old, False)):
                self.assertEqual(contract_source_matches(
                    repo, revision, contract["sdk_conformance_contract"], packaged_check=False,
                ), expected)
            claim = copy.deepcopy(self.claim)
            for case in claim["schema_validation_cases"]:
                if case.get("semantic_outcome") == "reject_specification_revision":
                    case["regeneration_overrides"]["specification_revision"] = old
            contract_path.write_text(json.dumps(contract, indent=2) + "\n", encoding="utf-8", newline="\n")
            fixture_path.write_text(
                json.dumps(claim, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            key_path.write_text(
                json.dumps(self.key_fixture, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            args = [
                "--contract",
                str(contract_path),
                "--fixture",
                str(fixture_path),
                "--key-fixture",
                str(key_path),
                "--source-repo",
                str(repo),
            ]

            stale = fixture_path.read_bytes()
            self.assertEqual(main(["--specification-revision", old, *args]), 1)
            self.assertEqual(fixture_path.read_bytes(), stale)
            self.assertEqual(main(["--check", "--specification-revision", new, *args]), 1)
            self.assertEqual(main(["--specification-revision", new, *args]), 0)
            self.assertNotEqual(fixture_path.read_bytes(), stale)
            self.assertEqual(main(["--check", *args]), 0)
            self.assertNotIn(b"\r\n", fixture_path.read_bytes())
            rebuilt = test_regenerate_sdk_conformance_claim_load(fixture_path)
            positive = rebuilt["schema_validation_cases"][0]["instance"]
            self.assertEqual(positive["specification_revision"], new)
            wrong = next(case for case in rebuilt["schema_validation_cases"]
                         if case.get("semantic_outcome") == "reject_specification_revision")
            self.assertEqual(wrong["instance"]["specification_revision"], old)
            self.assertEqual(wrong["instance"]["contract_digest"], positive["contract_digest"])

            shallow = temp / "shallow"
            subprocess.run(["git", "clone", "--depth=1", repo.as_uri(), str(shallow)],
                           check=True, capture_output=True)
            for packaged in (shallow, temp):
                self.assertIsNone(contract_source_matches(
                    packaged, old, contract["sdk_conformance_contract"], packaged_check=True,
                ))
                with self.assertRaisesRegex(ValueError, "missing SDK contract commit"):
                    contract_source_matches(
                        packaged, old, contract["sdk_conformance_contract"], packaged_check=False,
                    )

    def test_uncommitted_contract_generates_identical_fixture_without_git_history(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            contract = copy.deepcopy(self.contract)
            contract["sdk_conformance_contract"]["uncommitted_probe"] = "never-committed"
            contract_path = temp / "conformance-profiles.json"
            key_path = temp / "key.json"
            contract_path.write_text(json.dumps(contract, indent=2) + "\n", encoding="utf-8", newline="\n")
            key_path.write_text(json.dumps(self.key_fixture, indent=2) + "\n", encoding="utf-8", newline="\n")
            outputs = []
            for label in ("full_like", "shallow_like", "no_git"):
                fixture_path = temp / f"claim-{label}.json"
                fixture_path.write_text(json.dumps(self.claim, indent=2) + "\n", encoding="utf-8", newline="\n")
                self.assertEqual(
                    main(["--contract", str(contract_path), "--fixture", str(fixture_path), "--key-fixture", str(key_path)]),
                    0,
                )
                self.assertEqual(
                    main(["--check", "--contract", str(contract_path), "--fixture", str(fixture_path), "--key-fixture", str(key_path)]),
                    0,
                )
                outputs.append(fixture_path.read_bytes())
            self.assertEqual(outputs[0], outputs[1])
            self.assertEqual(outputs[1], outputs[2])

    def test_verify_claim_semantics_rejects_each_failure_independently(self) -> None:
        rebuilt, _ = rebuild(self.contract, self.claim, self.key_fixture)
        cases = {c["name"]: c["instance"] for c in rebuilt["schema_validation_cases"]}
        pos = cases["valid_signed_artifact_bound_claim"]
        test_map = rebuilt["runner"]["test_revision_contracts"]["revisions"]
        digest = rebuilt["runner"]["contract_digest"]
        art_digest = rebuilt["runner"]["sdk_artifact_digest"]

        self.assertEqual(
            verify_claim_semantics(pos, resolve_contract_digest=test_map.get, expected_contract_digest=digest, expected_artifact_digest=art_digest),
            (True, "ok"),
        )
        # Missing real provenance MUST fail rather than fall back.
        self.assertEqual(
            verify_claim_semantics(pos, resolve_contract_digest=lambda _r: None, expected_contract_digest=digest),
            (False, "provenance_unavailable"),
        )
        # Signed other revision with current contract digest fails provenance.
        wrong_rev = cases["signed_other_revision_with_current_contract_digest_rejected"]
        self.assertEqual(
            verify_claim_semantics(wrong_rev, resolve_contract_digest=test_map.get, expected_contract_digest=digest),
            (False, "reject_specification_revision"),
        )
        # Wrong contract digest fails binding.
        wrong_dig = cases["wrong_contract_binding_semantic_rejected"]
        self.assertEqual(
            verify_claim_semantics(
                wrong_dig,
                resolve_contract_digest=lambda _r: wrong_dig["contract_digest"],
                expected_contract_digest=digest,
            ),
            (False, "reject_contract_binding"),
        )
        # Mismatched artifact digest fails.
        self.assertEqual(
            verify_claim_semantics(
                pos,
                resolve_contract_digest=test_map.get,
                expected_contract_digest=digest,
                expected_artifact_digest="sha256:" + "9" * 64,
            ),
            (False, "artifact_digest_mismatch"),
        )
        # Duplicate clause_id and evidence revision mismatch fail even with valid signature.
        from tools.generators.regenerate_sdk_conformance_claim import _b64u, _published_signing_key
        signing_key = _published_signing_key(self.key_fixture)
        for mutate, expected_reason in (
            (lambda c: c["clause_claims"].append(copy.deepcopy(c["clause_claims"][0])), "duplicate_clause_id"),
            (lambda c: c["clause_claims"][0]["evidence"][0].__setitem__("specification_revision", "1" * 40), "evidence_revision_mismatch"),
        ):
            mutated = copy.deepcopy(pos)
            mutate(mutated)
            body = {k: v for k, v in mutated.items() if k != "proof"}
            mutated["proof"]["signature"] = _b64u(signing_key.sign(CLAIM_DOMAIN + canonical_json(body).encode("utf-8")))
            self.assertEqual(
                verify_claim_semantics(mutated, resolve_contract_digest=test_map.get, expected_contract_digest=digest),
                (False, expected_reason),
            )


# --- Suite section: test_resolution_commitment_coverage ---
"""Mutation tests for adapter-derived resolution commitment coverage."""


import copy
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

TEST_RESOLUTION_COMMITMENT_COVERAGE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_RESOLUTION_COMMITMENT_COVERAGE_ROOT))

from tools.artifact_lint import fixtures as gate
from tools.artifact_lint.core import Lint

TEST_RESOLUTION_COMMITMENT_COVERAGE_ARTIFACTS = TEST_RESOLUTION_COMMITMENT_COVERAGE_ROOT / "spec/v1/artifacts"
REGISTRY = TEST_RESOLUTION_COMMITMENT_COVERAGE_ROOT / "tools/data/registries/resolution-commitment-pointer-registry.json"
TEST_RESOLUTION_COMMITMENT_COVERAGE_VECTOR = TEST_RESOLUTION_COMMITMENT_COVERAGE_ARTIFACTS / "fixtures/resolution-commitment-fixture.json"


def test_resolution_commitment_coverage_load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class ResolutionCommitmentCoverageTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = test_resolution_commitment_coverage_load(REGISTRY)
        self.vector = test_resolution_commitment_coverage_load(TEST_RESOLUTION_COMMITMENT_COVERAGE_VECTOR)
        self.overrides: dict[Path, object] = {}

    def run_gate(self) -> list[str]:
        original = gate.load_json

        def fake(lint: Lint, path: Path):
            resolved = Path(path).resolve()
            if resolved == REGISTRY.resolve():
                return copy.deepcopy(self.registry)
            if resolved == TEST_RESOLUTION_COMMITMENT_COVERAGE_VECTOR.resolve():
                return copy.deepcopy(self.vector)
            if resolved in self.overrides:
                return copy.deepcopy(self.overrides[resolved])
            return original(lint, path)

        lint = Lint()
        with mock.patch.object(gate, "load_json", side_effect=fake):
            gate.check_resolution_commitment_coverage(lint)
        return lint.errors

    def test_baseline_is_green(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_uncovered_pointer_fails(self) -> None:
        self.registry["pointers"].pop()
        self.assertTrue(any("uncovered resolution commitment" in error for error in self.run_gate()))

    def test_stale_pointer_fails(self) -> None:
        self.registry["pointers"][0]["pointer"] += "/missing"
        self.assertTrue(any("pointer does not resolve" in error for error in self.run_gate()))

    def test_placeholder_version_id_fails(self) -> None:
        row = next(row for row in self.vector["vectors"] if row["evidence_id"] == "agent_inception")
        row["commitment"]["version_id"] = "1-Qmfixtureagentinception"
        self.assertTrue(any("does not recompute" in error for error in self.run_gate()))

    def test_history_head_must_hash_verified_entry(self) -> None:
        row = next(row for row in self.vector["vectors"] if row["evidence_id"] == "schema_service")
        row["commitment"]["method_history_head"] = "sha256:" + "11" * 32
        self.assertTrue(any("does not recompute" in error for error in self.run_gate()))

    def test_scid_must_derive_from_preliminary_entry(self) -> None:
        row = next(row for row in self.vector["vectors"] if row["evidence_id"] == "websocket_service")
        row["preliminary_entry"]["versionTime"] = "2026-09-19T11:00:00Z"
        self.assertTrue(any("SCID does not recompute" in error for error in self.run_gate()))

    def test_fixture_value_must_equal_vector(self) -> None:
        path = TEST_RESOLUTION_COMMITMENT_COVERAGE_ARTIFACTS / "fixtures/agent-vectors-fixture.json"
        document = test_resolution_commitment_coverage_load(path)
        case = next(case for case in document["schema_validation_cases"]
                    if case["name"] == "agent_provision_accepted_genesis_completes_without_pairing")
        case["instance"]["initial_resolution"]["version_id"] = "1-Qmfixtureagentinception"
        self.overrides[path.resolve()] = document
        self.assertTrue(any("differs from evidence agent_inception" in error for error in self.run_gate()))

    def test_service_resolution_pointer_cannot_be_reassigned_to_agent(self):
        row = next(row for row in self.registry["pointers"] if row["evidence_id"] == "calendar_service")
        row["evidence_id"] = "agent_inception"
        self.assertTrue(any("differs from evidence agent_inception" in error for error in self.run_gate()))

    def test_service_entries_sign_final_versions_and_commit_fresh_keys(self) -> None:
        from tools.generators.lib.realm_actor_contract import multihash, native_verify

        services = {row["evidence_id"]: row for row in self.vector["vectors"] if "preliminary_entry" in row}
        self.assertEqual(set(services), {"calendar_service", "schema_service", "websocket_service"})
        for name, row in services.items():
            with self.subTest(service=name):
                document = copy.deepcopy(row["verified_entry"])
                proof, = document.pop("proof")
                active, = document["parameters"]["updateKeys"]
                native_verify(document, proof, active)
                upcoming = document["parameters"]["nextKeyHashes"]
                self.assertTrue(upcoming)
                self.assertNotIn(multihash(active.encode("utf-8")), upcoming)

    def test_runner_and_generator_are_wired(self) -> None:
        runner = (TEST_RESOLUTION_COMMITMENT_COVERAGE_ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8")
        generator = (TEST_RESOLUTION_COMMITMENT_COVERAGE_ROOT / "tools/generators/regenerate_resolution_commitments.py").read_text(encoding="utf-8")
        self.assertIn("check_resolution_commitment_coverage(lint)", runner)
        self.assertIn("resolution-commitment-pointer-registry.json", generator)


# --- Suite section: test_vector_registry_traceability ---
"""Mutation tests for the spec-side active vector -> fixture traceability gate.

The gate mirrors Cotest's strict vector registry gate. Before it existed, 61
active rows had no fixture source_ref at all and the spec release gate stayed
green while Cotest strict mode failed them as ActiveDocOnly. Each case below
reproduces one way a row can claim evidence it does not carry.
"""


import json
import sys
import tempfile
import unittest
from pathlib import Path

TEST_VECTOR_REGISTRY_TRACEABILITY_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_VECTOR_REGISTRY_TRACEABILITY_ROOT))

import tools.checks.check_vector_registry_traceability as gate
FIXTURE_REF = "spec/v1/artifacts/fixtures/example-fixture.json"
TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR = "ak.vector.example.traceable.v1"


class VectorRegistryTraceabilityTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "spec/v1/artifacts/fixtures").mkdir(parents=True)

    def test_generated_limit_declaration_needs_an_executable_case(self):
        fixture = {"runner": {"kind": "generated_limit_cases"}, "covers_vectors": [TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR],
                   "cases": [{"vector": "ak.vector.example.other.v1"}]}
        digests = self._fixture(fixture)
        row = {"status": "active", "vector": TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR, "source_refs": [FIXTURE_REF]}
        self.assertTrue(gate.registry_errors({"vectors": [row]}, self.root, digests))
        fixture["cases"] = [{"vector": TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR}]
        self.assertFalse(gate.registry_errors({"vectors": [row]}, self.root, self._fixture(fixture)))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _fixture(self, document: object, *, crlf: bool = False) -> dict[str, str]:
        text = json.dumps(document, indent=2) + "\n"
        data = text.replace("\n", "\r\n").encode("utf-8") if crlf else text.encode("utf-8")
        (self.root / FIXTURE_REF).write_bytes(data)
        return {FIXTURE_REF: gate.fixture_digest_hex(data)}

    def _run(self, row: dict, digests: dict[str, str]) -> list[str]:
        return gate.registry_errors({"vectors": [row]}, self.root, digests)

    def _active(self, source_refs: list[str]) -> dict:
        return {"vector": TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR, "status": "active", "description": "x", "source_refs": source_refs}

    def test_committed_registry_is_traceable(self) -> None:
        registry = json.loads(gate.VECTOR_REGISTRY.read_text(encoding="utf-8"))
        self.assertEqual(
            gate.registry_errors(registry, gate.ROOT, gate.load_fixture_digests()), []
        )

    def test_active_doc_only_row_is_rejected(self) -> None:
        errors = self._run(self._active(["spec/v1/zh/conformance/conformance-vectors.md"]), {})
        self.assertTrue(any("active doc-only" in error for error in errors), errors)

    def test_each_evidence_member_is_accepted(self) -> None:
        for document in (
            {"cases": [{"vector": TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR}]},
            {"negative_cases_vector": TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR},
            {"vectors": [{"name": TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR}]},
            {"covers_vectors": [TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR]},
        ):
            with self.subTest(document=document):
                self.assertEqual(self._run(self._active([FIXTURE_REF]), self._fixture(document)), [])

    def test_description_mention_is_not_evidence(self) -> None:
        digests = self._fixture({"description": f"also exercises {TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR}", "covers_vectors": []})
        errors = self._run(self._active([FIXTURE_REF]), digests)
        self.assertTrue(any("vector_id not found" in error for error in errors), errors)

    def test_fixture_digest_drift_and_missing_listing_are_rejected(self) -> None:
        self._fixture({"covers_vectors": [TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR]})
        drift = self._run(self._active([FIXTURE_REF]), {FIXTURE_REF: "0" * 64})
        self.assertTrue(any("fixture digest drift" in error for error in drift), drift)
        unlisted = self._run(self._active([FIXTURE_REF]), {})
        self.assertTrue(any("not listed" in error for error in unlisted), unlisted)

    def test_crlf_checkout_does_not_create_false_drift(self) -> None:
        lf = self._fixture({"covers_vectors": [TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR]})
        self._fixture({"covers_vectors": [TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR]}, crlf=True)
        self.assertEqual(self._run(self._active([FIXTURE_REF]), lf), [])

    def test_missing_fixture_file_is_rejected(self) -> None:
        errors = self._run(self._active(["spec/v1/artifacts/fixtures/absent.json"]), {})
        self.assertTrue(any("file not found" in error for error in errors), errors)

    def test_non_gating_rows_need_a_reason(self) -> None:
        for status in ("reserved", "unsupported"):
            with self.subTest(status=status):
                row = {"vector": TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR, "status": status, "description": "  ", "source_refs": []}
                self.assertTrue(self._run(row, {}))
                row["description"] = "Reserved until a fixture exists."
                self.assertEqual(self._run(row, {}), [])

    def test_other_status_is_rejected(self) -> None:
        row = {"vector": TEST_VECTOR_REGISTRY_TRACEABILITY_VECTOR, "status": "deprecated", "description": "x", "source_refs": []}
        errors = self._run(row, {})
        self.assertTrue(any("unsupported registry status" in error for error in errors), errors)


# --- Suite section: test_websocket_signal_fixture_digest ---
"""The exact WebSocket Signal bytes must retain a matching unsigned digest."""


import copy
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.artifact_lint import fixtures
from tools.artifact_lint.core import Lint
from tools.generators.regenerate_named_primitive_fixtures import build


TEST_WEBSOCKET_SIGNAL_FIXTURE_DIGEST_ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
FIXTURE = TEST_WEBSOCKET_SIGNAL_FIXTURE_DIGEST_ARTIFACTS / "fixtures/websocket-binding-fixture.json"
OPERATION_REGISTRY = TEST_WEBSOCKET_SIGNAL_FIXTURE_DIGEST_ARTIFACTS / "registry/operation-registry.json"


def signal_case(data):
    return next(row for row in data["frame_schema_cases"] if row["name"] == "signal_data")


class WebSocketSignalFixtureDigestTest(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def lint_fixture(self, data, operation_registry=None):
        original = fixtures.load_json

        def load(lint, path):
            if path == OPERATION_REGISTRY and operation_registry is not None:
                return operation_registry
            return data if path == FIXTURE else original(lint, path)

        with patch.object(fixtures, "load_json", side_effect=load):
            lint = Lint()
            fixtures.check_websocket_binding_fixture(lint)
        return [str(error) for error in lint.errors]

    def test_shipped_vector_passes_the_integrated_gate(self):
        self.assertEqual(self.lint_fixture(self.fixture), [])

    def test_http_bundle_cannot_add_websocket_reachability(self):
        registry = json.loads(OPERATION_REGISTRY.read_text(encoding="utf-8"))
        http = next(
            bundle for bundle in registry["operation_bundles"]
            if bundle["operation_bundle_id"] == "ak.operation_bundle.station.core_base.v1"
        )
        http["members"].append({
            "operation": "ak.self.signal.command.send.v1",
            "binding_kind": "websocket",
        })
        errors = self.lint_fixture(self.fixture, operation_registry=registry)
        self.assertTrue(any("only the registered station WebSocket bundle" in error for error in errors))

    def test_incorrect_envelope_digest_is_rejected_and_recomputed(self):
        stale = copy.deepcopy(self.fixture)
        frame = json.loads(signal_case(stale)["wire_utf8"])
        envelope = frame["payload"]
        envelope["proof"]["envelope_digest"] = "sha256:" + "0" * 64
        signal_case(stale)["wire_utf8"] = json.dumps(frame, sort_keys=True, separators=(",", ":"))
        self.assertTrue(any("proof.envelope_digest" in error for error in self.lint_fixture(stale)))
        regenerated = build(FIXTURE.name, stale)
        self.assertEqual(regenerated, self.fixture, "regeneration must change only the stale commitment")
        self.assertEqual(sum(c["name"] == "events_checkpoint" for c in regenerated["frame_schema_cases"]), 1)

    def test_ciphertext_change_without_a_new_commitment_is_rejected(self):
        frame = json.loads(signal_case(self.fixture)["wire_utf8"])
        frame["payload"]["encrypted_payload"]["ciphertext"] = "AQAAAAAAAAAAAAAAAAAAAA"
        self.assertIn("proof.envelope_digest", fixtures.websocket_signal_fixture_digest_error(frame))


if __name__ == "__main__":
    unittest.main()
