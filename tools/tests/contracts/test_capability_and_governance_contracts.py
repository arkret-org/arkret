from __future__ import annotations

import sys
import unittest


# --- Suite section: test_applet_revoke_execution ---
"""Exercise the atomic Applet lifecycle decision matrix and receipt schema."""
import hashlib
import json
import sys
import unittest
from tools.artifact_lint.fixtures import ARTIFACTS, Lint, check_applet_revoke_atomic_contract, check_json_instance_against_schema


def full_request(count):
    """Build and verify both host-authorized vote layers from public test keys."""
    from tools.generators.regenerate_crypto_signature_fixture import b64u, canonical
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    def digest(value):
        return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()

    def token(label):
        return b64u(bytes([1]) + hashlib.sha256(label.encode()).digest())

    def signed(key, domain, body):
        raw = domain.encode() + bytes([10]) + canonical(body)
        proof = key.sign(raw)
        key.public_key().verify(proof, raw)
        return b64u(proof)

    def key(i):
        return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"applet fixture {i}".encode()).digest())

    def core(i):
        return f"ak:did_core:web:v{i}.example:".ljust(512, "x")

    realm = "ak:realm:" + token("realm")
    actor = dict(kind="account", account_id=dict(principal_id=core(0), station_id=core(1)))
    producer = key(0)
    method = core(0).replace("ak:did_core:", "did:") + "#signing"
    at = "2026-12-24T12:00:00.000Z"
    reason = "r" * 64
    scope = dict(kind="realm", realm_id=realm)
    grant = "ak:grant:" + token("admin")
    request = dict(reason_code=reason, effective_scope=scope, service_id=core(2), revoke_mode="revoke_all",
                   capability_revoke_events=[], membership_state_events=[])
    plan = dict(json.loads((ARTIFACTS / "fixtures/applet-revoke-atomic-fixture.json").read_bytes())
                ["preview_plan_digest_kat"]["revoke_plan"], service_id=core(2), effective_scope=scope,
                reason_code=reason, capability_revocations=[], membership_removals=[])
    signers = [(key(i + 1), f"did:web:approver{i}.example:".ljust(504, "a")) for i in range(count)]
    for i in range(128):
        revoke = i < 64
        target = token(str(i))
        if revoke:
            payload = dict(grant_id="ak:grant:" + target, expected_commit_id="ak:stream_commit:" + token("head" + str(i)), reason=reason)
            kind, action, field = "ak.capability.revoke", "ak.capability.revoke", "capability_revoke_events"
            plan["capability_revocations"].append(dict(event_kind=kind, grant_id=payload["grant_id"],
                expected_commit_id=payload["expected_commit_id"], registration_epoch=plan["registration_epoch"], reason_code=reason))
        else:
            member = dict(kind="realm", realm_actor_id=dict(realm_id=realm, bot_id="ak:bot:" + target))
            payload = dict(member_actor_id=member, membership="leave", reason=reason)
            kind, action, field = "ak.member.state", "ak.realm.admin", "membership_state_events"
            plan["membership_removals"].append(dict(event_kind=kind, member_actor_id=member, membership="leave", reason_code=reason))
        event = dict(kind=kind, scope_ref=scope, actor_id=actor, created_at=at, payload=payload, authorization_ref=grant)
        body_hash = hashlib.sha256(canonical(event)).digest()
        binding = dict(context="ak.event_proof.v1", actor_id=actor, event_digest="sha256:" + body_hash.hex(),
                       verification_method=method, created_at=at)
        event["event_id"] = "ak:event:" + b64u(bytes([1]) + body_hash)
        event["producer_proof"] = dict(verification_method=method, created_at=at, signature=signed(producer, "ak.event_proof.v1", binding))
        votes = []
        for j, (signer, did) in enumerate(signers):
            context = dict(context_kind="grant", grant_id=grant) if j < 8 else dict(context_kind="realm_governance")
            # Each independent key signs a different 256-byte nonce for each Event.
            nonce = hashlib.shake_256(f"test nonce {i}:{j}".encode()).hexdigest(128)
            data = dict(approval_context=context, approval_target=dict(target_kind="event", event_id=event["event_id"]),
                        request_canonical_digest=digest(event), operation="ak.self.applet.command.revoke.v1",
                        action=action, realm_id=realm, initiating_actor_id=actor, approver_did=did, approved_at=at, nonce=nonce)
            votes.append(dict(input=data, proof=dict(verification_method=did + "#signing",
                              signature=signed(signer, "ak.approval.signature.v1", data))))
        request[field].append(dict(event=event, approval_signatures=votes))
    for field, intents, identity in [
        ("capability_revoke_events", "capability_revocations", "grant_id"),
        ("membership_state_events", "membership_removals", "member_actor_id")
    ]:
        plan[intents].sort(key=lambda item: canonical(item[identity]))
        request[field].sort(key=lambda item: canonical(item["event"]["payload"][identity]))
    request["revoke_plan_digest"] = digest(plan)
    return request


def replay(entry):
    if "inventory" in entry or "fence" in entry:
        defs = json.loads((ARTIFACTS / "schemas/applet-install-operations.schema.json").read_bytes())["$defs"]
        inventory = defs["applet_revoke_plan"]["properties"]
        if "fence" in entry:
            path = ARTIFACTS / "fixtures/applet-revoke-atomic-fixture.json"
            plan = json.loads(path.read_bytes())["preview_plan_digest_kat"]["revoke_plan"]
            fence = {"registration_event_id": plan["registration_event_id"], "fence_scope": "widget"}
            plan.update(revoke_mode="revoke_widget_only", capability_revocations=[], planned_fence_refs=[fence])
            def digest():
                return hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()).digest()
            first = digest()
            if entry["already"]:
                plan["planned_fence_refs"] = []
                if digest() == first:
                    raise ValueError("empty widget fence cut was not bound")
            lint = Lint()
            check_json_instance_against_schema(
                lint, path, "plan", "schemas/applet-install-operations.schema.json#/$defs/applet_revoke_plan", plan)
            if lint.errors:
                raise ValueError(lint.errors)
            if entry.get("reinstalled"):
                old = digest()
                plan["registration_event_id"] = "ak:event:AXKJvMpMFIFTD9GYNEzOeImU-2ytvLCtsCq3Mrq9-Ci8"
                if old != digest():
                    return 409
            return [ref["fence_scope"] for ref in plan["planned_fence_refs"]]
        if entry["inventory"] == "budget":
            from tools.generators.regenerate_crypto_signature_fixture import canonical
            if entry["approvals"] > 16:
                body = full_request(17)
                body["capability_revoke_events"] = body["capability_revoke_events"][:1]
                body["membership_state_events"] = []
            else:
                body = full_request(entry["approvals"])
            raw = canonical(body)
            if len(raw) >= 8388608:
                raise ValueError("oversize Applet atomic revoke")
            lint = Lint()
            check_json_instance_against_schema(lint, ARTIFACTS / "fixtures/applet-revoke-atomic-fixture.json",
                "full request", "schemas/applet-install-operations.schema.json#/$defs/applet_revoke_request_body", body)
            if lint.errors:
                if entry["approvals"] > 16:
                    return 422
                raise ValueError(str(lint.errors)[:500])
            if len(body["capability_revoke_events"]) != entry["grants"] or len(body["membership_state_events"]) != entry["members"]:
                raise ValueError("unexpected full inventory size")
            return len(raw)
        size = entry["active"] - entry.get("expired", 0) + entry["add"]
        return 409 if size > inventory[entry["inventory"]]["maxItems"] else size
    if "managed_backup" in entry:
        registry = (ARTIFACTS / "registry/applet-managed-authority-registry.json").read_text(encoding="utf-8")
        selector = (ARTIFACTS / "schemas/key-backup-active-series.schema.json").read_text(encoding="utf-8")
        if "keys.backup." in registry or "account_actor" not in selector or "realm_actor" in selector:
            raise ValueError("managed backup bypass")
        return 403
    if "unknown" in entry:
        target = entry["unknown"]
        receipt = target == "content_mapping_receipt"
        name = target if receipt else "room_binding"
        path = ARTIFACTS / "fixtures/applet-revoke-atomic-fixture.json"
        ref = f"schemas/mimi-interop.schema.json#/$defs/{name}"
        profile = "ak.profile.mimi_interop.v1"
        room = "mimi://example.com/rooms/example"
        if receipt:
            node = {"receipt_kind": name, "profile": profile, "mimi_room_uri": room,
                    "source_format": "application/mimi-content", "target_format": "ak.message.create",
                    "original_envelope_digest": "sha256:" + "1" * 64, "mapped_operation": "example"}
        else:
            node = {"kind": "ak.mimi.room_binding", "payload": {
                "profile": profile, "mimi_room_uri": room, "local_provider_role": "hub",
                "hub_provider_id": "ak:did_core:web:hub.example", "status": "proposed",
                "binding_scope": {"realm_id": "ak:realm:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV",
                                  "strand_id": "ak:strand:AT0qp3NTTWtVZNVOgsvsAncs9xRV-c5HXCz7uzXd7NQS"}}}
        lint = Lint()
        check_json_instance_against_schema(lint, path, name, ref, node)
        if lint.errors:
            raise ValueError(lint.errors)
        destination = node
        if target in ("payload", "binding_scope"):
            destination = destination["payload"]
        if target == "binding_scope":
            destination = destination["binding_scope"]
        invalid = {"profile": "ak.profile.calendar_event.v1", "content_profile": "text/plain", "migration_outcome": "completed"}
        if target in invalid:
            node["payload"][target] = invalid[target]
            check_json_instance_against_schema(lint, path, name, "schemas/event-payload.schema.json#/$defs/mimi_room_binding_payload", node["payload"])
            if not lint.errors:
                raise ValueError("native Event accepted invalid MIMI profile or migration fields")
            lint = Lint()
        else:
            destination["x_provider"] = "unknown"
        check_json_instance_against_schema(lint, path, name, ref, node)
        if not lint.errors:
            raise ValueError("native MIMI object is open")
        return 422
    if "retry" in entry:
        original = {"plan": "digest", "event": "signed"}
        repeated = original.copy()
        if entry["retry"] != "same":
            repeated[entry["retry"]] = "changed"
        return "replay" if repeated == original else 409
    mode = entry.get("mode", "revoke_all")
    runtime = mode != "revoke_widget_only"
    remove_member = runtime and entry.get("current_manager", True) and not entry.get("independent")
    if entry.get("members", int(remove_member)) != int(remove_member) or entry.get("grants", int(runtime)) != int(runtime):
        return 422
    if entry.get("stale_plan") or entry.get("stale_revision") or entry.get("late_failure"):
        return 409
    revision = int(remove_member and entry.get("last_key", False))
    return [int(runtime), int(remove_member), int(mode != "revoke_runtime_only"), revision, revision > 0]


def results():
    lint = Lint()
    check_applet_revoke_atomic_contract(lint)
    path = ARTIFACTS / "fixtures/applet-revoke-atomic-fixture.json"
    fixture = json.loads(path.read_bytes())
    check_json_instance_against_schema(
        lint, path, "receipt", "schemas/applet-install-operations.schema.json#/$defs/applet_revoke_response_body",
        fixture["receipt"],
    )
    if lint.errors:
        raise ValueError(lint.errors)
    rows = []
    for case in fixture["cases"]:
        observed = replay(case["input"])
        if observed != case["expected"]:
            raise ValueError((case["case_id"], observed))
        rows.append({"case_id": case["case_id"], "assertions": 1})
    return rows


class RevokeTests(unittest.TestCase):
    def test_all(self):
        self.assertEqual(len(results()), 33)


# --- Suite section: test_approval_requirement_eligibility ---
"""Mutation coverage for approval requirement eligibility and carrier closure."""


import copy
import sys
import unittest
from pathlib import Path

TEST_APPROVAL_REQUIREMENT_ELIGIBILITY_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_APPROVAL_REQUIREMENT_ELIGIBILITY_ROOT))

from tools.artifact_lint import identity_and_authz as _approval_gate


class ApprovalRequirementEligibilityTest(unittest.TestCase):
    def _run(self, mutate=None) -> list[str]:
        original = _approval_gate.load_json
        # load_contract_json already builds a fresh tree for each mutation.
        originals = {
            path.resolve(): original(_approval_gate.Lint(), path)
            for path in (_approval_gate.ACTION_REGISTRY, _approval_gate.OPERATION_REGISTRY, _approval_gate.APPROVAL_SCHEMA)
        }
        if mutate is not None:
            mutate(originals)

        def load_json(lint, path):  # type: ignore[no-untyped-def]
            resolved = Path(path).resolve()
            if resolved in originals:
                return originals[resolved]
            return original(lint, path)

        _approval_gate.load_json = load_json
        try:
            lint = _approval_gate.Lint()
            _approval_gate.check_approval_requirement_eligibility(lint)
            return lint.errors
        finally:
            _approval_gate.load_json = original

    def _new_errors(self, mutate) -> list[str]:
        if not hasattr(self, "_original_errors"):
            self._original_errors = frozenset(self._run())
        return sorted(set(self._run(mutate)) - self._original_errors)

    @staticmethod
    def _block(documents: dict[Path, dict]) -> dict:
        return documents[_approval_gate.ACTION_REGISTRY.resolve()]["approval_requirement_eligibility"]

    def test_reachability_preserves_pointer_escapes_and_cycles(self) -> None:
        base = _approval_gate.ACTION_REGISTRY.parent
        documents = {
            (base / "a.json").resolve(): {"$ref": "./b.json#/a~1b/0"},
            (base / "b.json").resolve(): {"a/b": [{"~": {}, "$ref": "a.json#"}]},
        }
        references = {}
        for pointer, expected in (("1", False), ("0/~0", True), ("0/missing", False)):
            with self.subTest(pointer=pointer):
                self.assertEqual(_approval_gate._schema_location_reachable(
                    _approval_gate.Lint(), "a.json#", "b.json#/a~1b/" + pointer, documents, references
                ), expected)

    def test_live_registry_is_closed(self) -> None:
        self.assertEqual(self._run(), [])

    def test_every_action_resolves_and_non_event_requires_registered_override(self) -> None:
        registry = _approval_gate.load_json(_approval_gate.Lint(), _approval_gate.ACTION_REGISTRY)
        block = registry["approval_requirement_eligibility"]
        overrides = {row["action"] for row in block["action_overrides"]}
        non_event = [
            row for row in registry["actions"]
            if row["event_mapping_kind"] == "non_event_surface"
        ]
        self.assertGreater(len(non_event), 0)
        self.assertEqual(overrides.intersection(row["action"] for row in non_event), {"ak.applet.configure"})
        self.assertEqual(overrides, {"ak.applet.configure", "ak.applet.bot.provision", "ak.realm.ghost.create"})
        carriers = {row["carrier_id"]: row for row in block["carriers"]}
        for row in block["action_overrides"]:
            self.assertEqual(carriers[row["carrier_id"]]["carrier_class"], "non_event_operation" if row["action"] == "ak.applet.configure" else "event_submission")
        self.assertEqual(
            block["event_mapping_defaults"]["non_event_surface"],
            "ineligible_no_registered_carrier",
        )

    def test_creation_qualification_cannot_be_dropped_or_widened(self) -> None:
        for action in ("ak.applet.bot.provision", "ak.realm.ghost.create"):
            for change in ("drop", "missing", "owner", "carrier"):
                def mutate(documents, action=action, change=change):
                    rows = self._block(documents)["action_overrides"]
                    row = next(item for item in rows if item["action"] == action)
                    if change == "drop":
                        rows.remove(row)
                    elif change == "missing":
                        row.pop("approver_capability_action")
                    elif change == "owner":
                        row["approver_capability_action"] = "ak.realm.owner"
                    else:
                        row["carrier_id"] = "applet_configuration.approval_signatures"
                self.assertTrue(self._new_errors(mutate), (action, change))

    def test_scope_admin_operation_carrier_cannot_be_dropped_or_widened(self) -> None:
        for change in ("drop", "wrong_operation", "wrong_action"):
            def mutate(documents, change=change):
                rows = self._block(documents)["operation_action_overrides"]
                if change == "drop":
                    rows.clear()
                elif change == "wrong_operation":
                    rows[0]["operation"] = "ak.self.applet.command.install.v1"
                else:
                    rows[0]["action"] = "ak.realm.owner"
            errors = self._new_errors(mutate)
            self.assertTrue(any("operation_action_overrides" in error for error in errors), errors)

    def test_configuration_qualification_cannot_be_missing_or_widened(self) -> None:
        for value in (None, "ak.applet.bot.provision", "ak.realm.owner", "ak.*"):
            def mutate(documents, value=value):
                row = self._block(documents)["action_overrides"][0]
                if value is None:
                    row.pop("approver_capability_action")
                else:
                    row["approver_capability_action"] = value
            errors = self._new_errors(mutate)
            self.assertTrue(any("incorrect approver capability action" in error for error in errors), errors)

    def test_configuration_qualification_remains_exact_scope_admin(self) -> None:
        def mutate(documents):
            row = next(item for item in self._block(documents)["action_overrides"] if item["action"] == "ak.applet.configure")
            row["approver_capability_action"] = "ak.applet.configure"
        errors = self._new_errors(mutate)
        self.assertTrue(any("incorrect approver capability action" in error for error in errors), errors)

    def test_qualification_override_cannot_escape_exact_creation_actions(self) -> None:
        def mutate(documents):
            row = copy.deepcopy(self._block(documents)["action_overrides"][0])
            row["action"] = "ak.strand.create"
            self._block(documents)["action_overrides"].append(row)
        errors = self._new_errors(mutate)
        self.assertTrue(any("incorrect approver capability action" in error for error in errors), errors)

    def test_creation_event_cannot_borrow_configuration_operation_approval(self) -> None:
        def mutate(documents: dict[Path, dict]) -> None:
            row = copy.deepcopy(self._block(documents)["action_overrides"][0])
            row["action"] = "ak.applet.bot.provision"
            self._block(documents)["action_overrides"].append(row)
        errors = self._new_errors(mutate)
        self.assertTrue(any("covering every target Event kind" in error for error in errors), errors)

    def test_missing_mapping_default_breaks_full_universe_coverage(self) -> None:
        def mutate(documents: dict[Path, dict]) -> None:
            self._block(documents)["event_mapping_defaults"].pop("scope_suffix_variant")

        errors = self._new_errors(mutate)
        self.assertTrue(any("cover every event_mapping_kind exactly" in error for error in errors), errors)
        self.assertTrue(any("has no closed approval eligibility" in error for error in errors), errors)

    def test_non_event_default_cannot_be_made_event_eligible(self) -> None:
        def mutate(documents: dict[Path, dict]) -> None:
            self._block(documents)["event_mapping_defaults"]["non_event_surface"] = "event_submission_carrier"

        errors = self._new_errors(mutate)
        self.assertTrue(any("MUST default to ineligible" in error for error in errors), errors)
        self.assertTrue(any("eligible without an explicit carrier" in error for error in errors), errors)

    def test_non_event_override_cannot_borrow_event_submit_carrier(self) -> None:
        def mutate(documents: dict[Path, dict]) -> None:
            self._block(documents)["action_overrides"].append(
                {
                    "action": "ak.self.blob.command.presign.v1",
                    "eligibility_kind": "registered_operation_carrier",
                    "carrier_id": "event_admission_submission.approval_signatures",
                }
            )

        errors = self._new_errors(mutate)
        self.assertTrue(any("must name a non_event_operation carrier" in error for error in errors), errors)

    def test_carrier_must_be_reachable_from_canonical_request(self) -> None:
        def mutate(documents: dict[Path, dict]) -> None:
            self._block(documents)["carriers"][0]["carrier_schema_ref"] = (
                "schemas/unreachable-approval-carrier-probe.schema.json"
            )

        errors = self._new_errors(mutate)
        self.assertTrue(any("not reachable" in error for error in errors), errors)

    def test_operation_target_projection_cannot_admit_unregistered_carrier(self) -> None:
        def mutate(documents: dict[Path, dict]) -> None:
            schema = documents[_approval_gate.APPROVAL_SCHEMA.resolve()]
            schema["x-arkret-operation-target-carrier-operations"].append(
                "ak.self.agent.command.renew_pairing.v1"
            )

        errors = self._new_errors(mutate)
        self.assertTrue(any("projection does not equal" in error for error in errors), errors)

    def test_operation_target_schema_enum_cannot_drop_true_carrier(self) -> None:
        def mutate(documents: dict[Path, dict]) -> None:
            schema = documents[_approval_gate.APPROVAL_SCHEMA.resolve()]
            schema["$defs"]["approval_signature_input"]["allOf"][0]["then"]["properties"]["operation"]["enum"] = []

        errors = self._new_errors(mutate)
        self.assertTrue(any("must enumerate exactly" in error for error in errors), errors)


# --- Suite section: test_approval_submission_capacity ---
"""Exercise per-carrier cardinality independently of authority qualification."""
import json
import unittest

from tools.artifact_lint.fixtures import ARTIFACTS, Lint, check_json_instance_against_schema


class ApprovalSubmissionCapacity(unittest.TestCase):
    def accepts(self, ref, instance):
        errors = Lint()
        check_json_instance_against_schema(
            errors, ARTIFACTS / "fixtures/approval-signature-kat-fixture.json",
            "capacity", "schemas/" + ref, instance,
        )
        return not errors.errors

    def test_management_requirement_limits(self):
        ref = "policy.schema.json#/$defs/management_review_requirement"
        actors = [{"kind": "account", "account_id": {
            "principal_id": f"ak:did_core:web:approval{i}.example",
            "station_id": "ak:did_core:web:station.example",
        }} for i in range(9)]
        for roster, threshold, ok in [
            (actors[:8], 8, True), (actors, 8, False), (actors[:8], 9, False),
            (actors[:2] * 2, 1, False), (actors[:1], 0, False), ([], 1, False),
        ]:
            obj = dict(approver_actor_ids=roster, min_approver_count=threshold, max_age_ms=1000)
            self.assertEqual(self.accepts(ref, obj), ok)

    def test_event_and_narrow_submission_limits(self):
        fixture = json.loads((ARTIFACTS / "fixtures/approval-signature-kat-fixture.json").read_bytes())
        signature = fixture["vectors"][0]["approval_signature"]
        # Count only. Cryptographic admission and context bindings are checked
        # by the separate signature KAT and the Cotest multi-signer consumer.
        for ref, upper in [
            ("service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission", 64),
            ("mls-commit-submission.schema.json#", 16),
            ("authority-commit-operations.schema.json#/$defs/organization_genesis_signer_fact", 16),
        ]:
            ref += "/properties/approval_signatures"
            for count in (0, 16, 17, 64, 65):
                with self.subTest(ref=ref, count=count):
                    self.assertEqual(self.accepts(ref, [signature] * count), 1 <= count <= upper)


# --- Suite section: test_approval_threshold_contract ---
"""Reject approval policies whose vote threshold cannot be interpreted."""

import copy
import json
import sys
import unittest
from datetime import datetime
from pathlib import Path

from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import tools.checks.check_approval_signature_kat as approval_kat


class ApprovalProducerTranscriptTest(unittest.TestCase):
    def test_native_event_proof_and_dependent_approvals_regenerate_exactly(self):
        from tools.generators.regenerate_approval_signature_kat import regenerate

        fixture = approval_kat.load_json(approval_kat.FIXTURE_PATH)
        rebuilt = copy.deepcopy(fixture)
        regenerate(rebuilt)
        self.assertEqual(fixture, rebuilt)
        self.assertEqual(approval_kat.check_event_id_invariance(fixture), [])

    def test_genuine_jws_over_the_same_binding_is_not_a_native_producer_proof(self):
        fixture = approval_kat.load_json(approval_kat.FIXTURE_PATH)
        block = fixture["event_id_invariance"]
        event = block["submission_with_evidence"]["event"]
        binding = approval_kat.producer_signing_bytes(event, block["event_digest"]).split(b"\n", 1)[1]
        header = approval_kat.b64u(b'{"alg":"Ed25519"}')
        jws_input = f"{header}.{approval_kat.b64u(binding)}".encode()
        key = approval_kat.Ed25519PrivateKey.from_private_bytes(approval_kat.PUBLISHED_SEED)
        signature = approval_kat.b64u(key.sign(jws_input))
        event["producer_proof"]["signature"] = signature
        errors = approval_kat.check_event_id_invariance(fixture)
        self.assertIn("event_id_invariance: invalid native Event producer signature", errors)

        case = next(row for row in fixture["negative_cases"]
                    if row["name"] == "reject_producer_proof_jws_presented_as_approval_proof")
        case.update(signature=signature, wrong_signing_bytes_hex=jws_input.hex())
        public = approval_kat.Ed25519PublicKey.from_public_bytes(key.public_key().public_bytes_raw())
        errors = approval_kat.check_negative(case, fixture, public, set())
        self.assertTrue(any("registered event-proof binding" in error for error in errors), errors)


class ApprovalThresholdContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[3] / 'spec/v1/artifacts/schemas/grant-constraint.schema.json'
        cls.threshold = json.loads(path.read_text(encoding='utf-8'))['properties']['approval_threshold']
        cls.validator = Draft202012Validator(cls.threshold)

    def test_registered_kat_integer_quorum_is_expressible(self):
        path = Path(__file__).resolve().parents[3] / 'spec/v1/artifacts/fixtures/approval-signature-kat-fixture.json'
        fixture = json.loads(path.read_text(encoding='utf-8'))
        def visit(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    if key == 'approval_threshold':
                        self.assertTrue(self.validator.is_valid(child), child)
                    visit(child)
            elif isinstance(value, list):
                for child in value:
                    visit(child)
        visit(fixture)

    def test_only_executable_thresholds_are_accepted(self):
        for value in ['majority', 'unanimous', 1, 2, 8]:
            with self.subTest(value=value):
                self.assertTrue(self.validator.is_valid(value))
        for value in ['quorum', 'custom', '', None, True, False, 0, -1, 9, 100, 1.5, {}, []]:
            with self.subTest(value=value):
                self.assertFalse(self.validator.is_valid(value))
        self.assertEqual(self.threshold['default'], 'unanimous')

    def test_timeout_has_a_fixed_positive_duration(self):
        path = Path(__file__).resolve().parents[3] / 'spec/v1/artifacts/schemas/grant-constraint.schema.json'
        properties = json.loads(path.read_text(encoding='utf-8'))['properties']
        validator = Draft202012Validator(properties['timeout_ms'])
        for value in [1, 1000, 60000, 259200000, 9007199254740991]:
            self.assertTrue(validator.is_valid(value), value)
        for value in [0, -1, 1.5, 9007199254740992, 'P', 'PT', 'P1M', 'P1Y', 'PT72H', 'invalid', None]:
            self.assertFalse(validator.is_valid(value), value)
        self.assertEqual(properties['timeout_ms']['type'], 'integer')
        self.assertEqual(properties['timeout_ms']['minimum'], 1)
        self.assertEqual(properties['timeout_ms']['maximum'], 9007199254740991)
        description = properties['timeout_ms']['description']
        self.assertIn('committed_at <=', description)
        self.assertIn('inclusive and with zero tolerance', description)
        self.assertNotIn('timeout', properties)
        self.assertNotIn('approver_ids', properties)
        self.assertNotIn('auto_reject_on_timeout', properties)

    def test_signing_lower_bound_is_per_action_and_allow_only(self):
        issued = '2026-08-06T00:05:00.000Z'
        constraints = [
            {'constraint_kind': 'temporal', 'effect': 'allow',
             'not_before': '2026-08-06T00:08:00.000Z'},
            {'constraint_kind': 'temporal', 'effect': 'allow', 'applies_to_actions': ['ak.message.create'],
             'not_before': '2026-08-06T00:09:00.000Z'},
            {'constraint_kind': 'temporal', 'effect': 'allow', 'applies_to_actions': ['ak.message.revise'],
             'not_before': '2026-08-06T00:10:00.000Z'},
        ]
        for effect in ['deny', 'quarantine', 'require_review']:
            constraints.append({'constraint_kind': 'temporal', 'effect': effect,
                                'not_before': '2026-08-06T00:11:00.000Z'})
        for action, minute in [('ak.message.create', 9), ('ak.message.revise', 10)]:
            with self.subTest(action=action):
                lower = approval_kat.grant_approval_not_before(issued, constraints, action)
                self.assertEqual(lower, datetime.fromisoformat(f'2026-08-06T00:{minute:02}:00+00:00'))
        with self.assertRaises(ValueError):
            approval_kat.grant_approval_not_before(issued, constraints, None)

    def test_recurrence_and_long_lifetime_do_not_add_a_signing_bound(self):
        issued = '2026-08-06T00:05:00.000Z'
        recurrence = {'frequency': 'daily', 'window_start': '09:00:00',
                      'window_end': '17:00:00', 'timezone': 'UTC'}
        constraints = [{'constraint_kind': 'temporal', 'effect': 'allow',
                        'expires_at': '2028-08-06T00:00:00.000Z', 'recurrence': recurrence}]
        expected = datetime.fromisoformat('2026-08-06T00:05:00+00:00')
        self.assertEqual(approval_kat.grant_approval_not_before(issued, constraints, 'ak.message.create'), expected)
        constraints[0]['not_before'] = '2026-08-06T00:08:00.000Z'
        self.assertEqual(approval_kat.grant_approval_not_before(issued, constraints, 'ak.message.create'),
                         datetime.fromisoformat('2026-08-06T00:08:00+00:00'))

    def test_existing_kat_executes_the_lower_bound_and_keeps_equality_inclusive(self):
        fixture = approval_kat.load_json(approval_kat.FIXTURE_PATH)
        case = copy.deepcopy(next(row for row in fixture['negative_cases']
                                  if row['name'] == 'reject_approved_at_before_grant_issued_at'))
        public_key = approval_kat.Ed25519PrivateKey.from_private_bytes(approval_kat.PUBLISHED_SEED).public_key()
        self.assertEqual(approval_kat.check_negative(case, fixture, public_key, set()), [])
        case['grant_issued_at'] = '2026-08-06T00:09:00.000Z'
        case['grant_constraints'][0]['not_before'] = '2026-08-06T00:10:00.001Z'
        self.assertEqual(approval_kat.check_negative(case, fixture, public_key, set()), [])
        for instant in ['2026-08-06T00:10:00.000Z', '2026-08-06T00:09:59.999Z']:
            case['grant_constraints'][0]['not_before'] = instant
            with self.subTest(instant=instant):
                self.assertTrue(approval_kat.check_negative(case, fixture, public_key, set()))
        case['grant_constraints'] = []
        case['grant_issued_at'] = '2026-08-06T00:10:00.001Z'
        self.assertEqual(approval_kat.check_negative(case, fixture, public_key, set()), [])
        case['grant_issued_at'] = '2026-08-06T00:10:00.000Z'
        self.assertTrue(approval_kat.check_negative(case, fixture, public_key, set()))

    def test_lower_bound_kat_cannot_substitute_unsigned_time_or_grant_identity(self):
        fixture = approval_kat.load_json(approval_kat.FIXTURE_PATH)
        case = copy.deepcopy(next(row for row in fixture['negative_cases']
                                  if row['name'] == 'reject_approved_at_before_grant_issued_at'))
        public_key = approval_kat.Ed25519PrivateKey.from_private_bytes(approval_kat.PUBLISHED_SEED).public_key()
        case['approved_at'] = '2026-08-06T00:00:00.000Z'
        self.assertTrue(approval_kat.check_negative(case, fixture, public_key, set()))
        del case['approved_at']
        case['grant_id'] = case['grant_id'][:-1] + 'A'
        self.assertTrue(approval_kat.check_negative(case, fixture, public_key, set()))

    def test_rotation_uses_exact_signed_realm_control_material(self):
        root = Path(__file__).resolve().parents[3] / 'spec/v1/artifacts/schemas'
        definitions = json.loads((root / 'applet-edge-operations.schema.json').read_text(encoding='utf-8'))['$defs']
        context = definitions['applet_managed_actor_authoring_context']
        self.assertEqual(context['required'], ['material'])
        self.assertFalse(context['additionalProperties'])
        self.assertNotIn('managed_actor_resolution_update_evidence', definitions)
        material = json.loads((root / 'realm-actor-material.schema.json').read_text(encoding='utf-8'))['$defs']['realm_actor_material_response_body']
        self.assertTrue({'request_digest','request_nonce','requester_actor_id','governance_generation','authority_ref','control_stream_head','material','signature'} <= set(material['required']))


# --- Suite section: test_authority_signature_rules ---
"""Bind original-signature rules to registered events and concrete payloads."""
import json
from collections import defaultdict
from pathlib import Path
import unittest


TEST_AUTHORITY_SIGNATURE_RULES_ROOT = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def read(relative):
    return json.loads((TEST_AUTHORITY_SIGNATURE_RULES_ROOT / relative).read_text(encoding="utf8"))


def events(value):
    if isinstance(value, list):
        for item in value:
            yield from events(item)
    if isinstance(value, dict):
        if isinstance(value.get("kind"), str) and isinstance(value.get("payload"), dict):
            yield value["kind"], value["payload"]
        for item in value.values():
            yield from events(item)


class AuthoritySignatureRules(unittest.TestCase):
    def test_registered_and_exercised(self):
        registry = read("registry/event-kind-registry.json")
        rules = registry["authority_signature_rules"]
        active = {r["event_kind"]: r for r in registry["event_kinds"]
                  if r["status"] == "active" and r["wire_scope"] == "durable_event"}
        examples = defaultdict(list)
        for name in ("event-acceptance", "call-current", "content-history",
                     "mls-cross-station-welcome-replication"):
            for kind, payload in events(read(f"fixtures/{name}-fixture.json")):
                examples[kind].append(payload)
        self.assertEqual(len(rules), 17)
        for kind, rule in rules.items():
            with self.subTest(kind=kind):
                self.assertIn(kind, active)
                self.assertTrue(examples[kind])
                path, pointer = active[kind]["payload_schema_ref"].split("#/$defs/")
                root_properties = read(path)["$defs"][pointer].get("properties", {})
                self.assertIn(rule["match"], ("always", "any_present", "revision_advanced"))
                for field in rule.get("fields", []):
                    properties = root_properties
                    rows = examples[kind]
                    for part in field.split("."):
                        self.assertIn(part, properties)
                        rows = [row[part] for row in rows if isinstance(row, dict) and part in row]
                        node = properties[part]
                        if node.get("$ref", "").startswith("#/$defs/"):
                            node = read(path)["$defs"][node["$ref"].split("/")[-1]]
                        properties = node.get("properties", {})
                    self.assertTrue(rows, field)
        selectors = set(rules["ak.call.state"]["fields"])
        self.assertTrue(any(selectors.isdisjoint(p) for p in examples["ak.call.state"]))
        self.assertEqual(rules["ak.mls.commit"]["fields"], ["governance_binding.key_access_revision"])
        self.assertEqual(rules["ak.agent.interaction.set"]["fields"], ["interaction_mode"])


# --- Suite section: test_authz_invariants ---
"""Resource selector and grant constraint invariants."""

import json
import unittest
from pathlib import Path
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

TEST_AUTHZ_INVARIANTS_ROOT = Path(__file__).resolve().parents[3]
TEST_AUTHZ_INVARIANTS_SCHEMAS = TEST_AUTHZ_INVARIANTS_ROOT / "spec/v1/artifacts/schemas"


def _registry() -> Registry:
    docs = [json.loads(p.read_text(encoding="utf-8")) for p in TEST_AUTHZ_INVARIANTS_SCHEMAS.glob("*.schema.json")]
    return Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)


def _derive_evaluation_class(constraint: dict) -> str:
    kind = constraint.get("constraint_kind")
    sub = constraint.get("constraint_subkind")
    if kind == "claim_based":
        return "external"
    if kind == "quota":
        return "external"
    if kind == "temporal":
        if "max_session_duration_ms" in constraint:
            return "external"
        if "max_duration_ms" in constraint:
            return "realm_state"
        return "stateless"
    if kind == "scope_limitation" and "grantee_join_commit_id" in constraint:
        return "realm_state"
    if kind in ("field_access", "kind_restriction", "confidentiality"):
        return "grant_local"
    return "realm_state"


class AuthzInvariantsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        reg = _registry()
        cls.selector_v = Draft202012Validator(
            {"$ref": "https://arkret.org/v1/schemas/resource-selector.schema.json"}, registry=reg
        )
        cls.constraint_v = Draft202012Validator(
            {"$ref": "https://arkret.org/v1/schemas/grant-constraint.schema.json"}, registry=reg
        )

    def test_space_selector_rejects_omitted_space_id_and_match_scope(self) -> None:
        realm_id = "ak:realm:" + "A" * 44
        space_id = "ak:space:" + "B" * 44
        self.assertTrue(self.selector_v.is_valid({"kind": "space", "realm_id": realm_id, "space_id": space_id}))
        self.assertTrue(self.selector_v.is_valid({"kind": "space", "realm_id": realm_id, "space_id": "*"}))
        self.assertFalse(self.selector_v.is_valid({"kind": "space", "realm_id": realm_id}))
        self.assertFalse(self.selector_v.is_valid({"kind": "space", "realm_id": realm_id, "space_id": space_id, "match_kind": "realm_wide"}))
        self.assertFalse(self.selector_v.is_valid({"kind": "space", "realm_id": realm_id, "space_id": space_id, "match_kind": "children"}))

    def test_constraint_rejects_wire_evaluation_class_and_retired_fields(self) -> None:
        base = {"constraint_kind": "claim_based", "constraint_subkind": "approval", "effect": "require_review", "approval_relation": "guardian"}
        self.assertTrue(self.constraint_v.is_valid(base))
        self.assertEqual(_derive_evaluation_class(base), "external")
        for forbidden in (
            {"evaluation_class": "stateless"},
            {"accountability_required": True},
            {"guardian_approval_required": True},
            {"controller_approval_required": True},
            {"approval_mode": "async"},
            {"expires_after_ms": 60000},
            {"authority_scope": "custom"},
            {"authority_path_ids": []},
        ):
            self.assertFalse(self.constraint_v.is_valid({**base, **forbidden}), f"must reject {forbidden}")
        self.assertFalse(self.constraint_v.is_valid({"constraint_kind": "claim_based", "constraint_subkind": "accountability", "effect": "require_review"}))

    def test_managed_actor_role_is_only_the_independently_authorized_bot(self) -> None:
        control = {"constraint_kind": "authority_control", "effect": "allow",
                   "max_authority_depth": 1, "authority_regrant_allowed": True}
        self.assertTrue(self.constraint_v.is_valid({**control, "allowed_managed_actor_roles": ["bot"]}))
        for roles in (["ghost"], ["bot", "ghost"], [], ["service"]):
            self.assertFalse(self.constraint_v.is_valid({**control, "allowed_managed_actor_roles": roles}))

    def test_allof15_grantee_join_commit_id_preserved(self) -> None:
        commit = "ak:stream_commit:" + "C" * 44
        self.assertTrue(self.constraint_v.is_valid({
            "constraint_kind": "scope_limitation",
            "effect": "allow",
            "grantee_join_commit_id": commit,
        }))
        for bad in (
            {"constraint_kind": "scope_limitation", "effect": "deny", "grantee_join_commit_id": commit},
            {"constraint_kind": "temporal", "effect": "allow", "grantee_join_commit_id": commit},
            {"constraint_kind": "scope_limitation", "effect": "allow", "constraint_subkind": "window", "grantee_join_commit_id": commit},
            {"constraint_kind": "scope_limitation", "effect": "allow", "applies_to_actions": ["ak.message.create"], "grantee_join_commit_id": commit},
        ):
            self.assertFalse(self.constraint_v.is_valid(bad), f"allOf[15] must reject {bad}")


# --- Suite section: test_capability_grant_lifecycle ---
"""The `capability_grant` family must have exactly its three local writers.

`zh/authz/capabilities.md` section 12.1 says a Grant's closed current result
carries a status, and section 10.4 says two different authorities can close a
Grant: `ak.capability.revoke` under issuer or root-controller authority, and
`ak.capability.relinquish` under the target subject's own signature, which MUST
NOT require `ak.capability.revoke`. Neither Event kind declared a
`state_writes[]` row, so nothing in the registry could ever move a projected
Grant out of `active`, and the value schema had no slot to move it into --
`revoked_at` alone cannot say which of the two authorities closed it.

Each test states one proposition about the closed lifecycle.
"""


import json
import sys
import unittest
from pathlib import Path

TEST_CAPABILITY_GRANT_LIFECYCLE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_CAPABILITY_GRANT_LIFECYCLE_ROOT))

from tools.artifact_lint import proof_context_schemas as gate
from tools.artifact_lint.core import CELL_WRITE_DERIVATIONS

REGISTRY = TEST_CAPABILITY_GRANT_LIFECYCLE_ROOT / "spec/v1/artifacts/registry/contract-registry.json"
TEST_CAPABILITY_GRANT_LIFECYCLE_SCHEMAS = TEST_CAPABILITY_GRANT_LIFECYCLE_ROOT / "spec/v1/artifacts/schemas"

TEST_CAPABILITY_GRANT_LIFECYCLE_FAMILY = "capability_grant"
TERMINAL_STATUSES = ("revoked", "relinquished")


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def writes_by_kind() -> dict[str, list[dict]]:
    registry = load(REGISTRY)
    found: dict[str, list[dict]] = {}
    for row in registry["event_kind_registry"]["event_kinds"]:
        writes = [
            write
            for write in (row.get("state_writes") or ())
            if write["state_family"] == TEST_CAPABILITY_GRANT_LIFECYCLE_FAMILY
        ]
        if writes:
            found[row["event_kind"]] = writes
    return found


class CapabilityGrantLifecycleTest(unittest.TestCase):
    def test_lookup_terminal_control_is_optional_but_unique_and_inert(self):
        from tools.artifact_lint.collaboration_and_mls import schema_validator
        validator = schema_validator(TEST_CAPABILITY_GRANT_LIFECYCLE_SCHEMAS / "capability-grant.schema.json", "#/allOf/3")
        binding = dict(constraint_kind="authority_control", constraint_subkind="applet_authority",
                       effect="allow", ghost_lookup_namespaces=[dict(protocol="matrix", instance_id="one")])
        terminal = dict(constraint_kind="authority_control", max_authority_depth=0, effect="allow")

        def accepts(*constraints):
            return validator.is_valid(dict(actions=["ak.realm.ghost.resolve"], constraints=list(constraints)))

        self.assertTrue(accepts(binding))
        self.assertTrue(accepts(binding, terminal, dict(constraint_kind="temporal", effect="allow")))
        self.assertTrue(accepts(binding, dict(terminal, authority_regrant_allowed=False)))
        self.assertFalse(accepts(binding, terminal, terminal))
        self.assertFalse(accepts(binding, binding))
        self.assertFalse(accepts(terminal))
        for extra in (dict(max_authority_depth=1), dict(authority_regrant_allowed=True),
                      dict(allowed_managed_actor_roles=["bot"]), dict(effect="deny")):
            self.assertFalse(accepts(binding, dict(terminal, **extra)))

    def test_owner_can_grant_only_the_exact_native_bridge_error_exception(self) -> None:
        from tools.artifact_pipeline import capability_action_derivations

        registry = load(REGISTRY)
        actions = {
            row["action"]: row
            for row in registry["capability_action_registry"]["actions"]
        }
        owner = actions["ak.realm.owner"]
        derived = capability_action_derivations(registry)["ak.realm.owner"]
        self.assertIn("ak.applet.bridge_error", owner["grant_authority_rule"]["include_actions"])
        self.assertIn("ak.applet.bridge_error", derived["grant_authority_actions"])
        self.assertNotIn("ak.applet.bridge_error", derived["target_event_kinds"])
        for action, row in actions.items():
            if row.get("profile") == "ak.profile.applet_bridge.v1":
                with self.subTest(action=action):
                    self.assertEqual(
                        action in derived["grant_authority_actions"],
                        action == "ak.applet.bridge_error",
                    )
        bridge_error = actions["ak.applet.bridge_error"]
        self.assertEqual(bridge_error["required_constraints"], ["applet_id", "registration_epoch"])
        self.assertIn("active_applet_registration_exact", bridge_error["required_evaluator_checks"])

    def test_the_family_has_exactly_its_three_local_writers(self) -> None:
        self.assertEqual(
            sorted(writes_by_kind()),
            [
                "ak.capability.grant",
                "ak.capability.relinquish",
                "ak.capability.revoke",
            ],
        )

    def test_the_value_schema_carries_the_three_registered_statuses(self) -> None:
        grant = load(TEST_CAPABILITY_GRANT_LIFECYCLE_SCHEMAS / "capability-grant.schema.json")
        status = grant["properties"]["status"]
        self.assertEqual(status["enum"], ["active", "revoked", "relinquished"])
        for member in ("status", "authority_depth", "authority_root_ref"):
            with self.subTest(member=member):
                self.assertIn(member, grant["required"])

    def test_an_author_cannot_declare_the_status(self) -> None:
        """Section 3.0.1: the genesis body is closed and reducer-derived members
        are absent from it, so a producer-supplied status is a schema violation
        rather than a value anyone has to decide whether to trust."""
        body = load(TEST_CAPABILITY_GRANT_LIFECYCLE_SCHEMAS / "event-payload.schema.json")["$defs"][
            "capability_grant_payload"
        ]["properties"]["grant"]
        self.assertFalse(body["additionalProperties"])
        for member in ("status", "authority_depth", "authority_root_ref"):
            with self.subTest(member=member):
                self.assertNotIn(member, body["properties"])

    def test_authority_refs_are_semantic_lineage_not_client_selected_state(self) -> None:
        grant = load(TEST_CAPABILITY_GRANT_LIFECYCLE_SCHEMAS / "capability-grant.schema.json")
        alternatives = grant["properties"]["issuer_authority_refs"]["items"]["oneOf"]
        alternatives = [
            grant["$defs"][alternative["$ref"].split("/")[-1]]
            if "$ref" in alternative else alternative
            for alternative in alternatives
        ]
        by_kind = {
            alternative["properties"]["kind"]["const"]: alternative
            for alternative in alternatives
        }
        self.assertEqual(set(by_kind), {"grant", "realm_root", "owned_agent"})
        forbidden = {
            "expected_commit_id",
            "auth_state_digest",
            "governance_station_id",
            "basis",
        }
        for kind, alternative in by_kind.items():
            with self.subTest(kind=kind):
                self.assertFalse(alternative["additionalProperties"])
                self.assertEqual(forbidden & set(alternative["properties"]), set())

    def test_cross_realm_automatic_derivation_is_absent(self) -> None:
        registry = load(REGISTRY)
        payloads = load(TEST_CAPABILITY_GRANT_LIFECYCLE_SCHEMAS / "event-payload.schema.json")["$defs"]
        kinds = {
            row["event_kind"]
            for row in registry["event_kind_registry"]["event_kinds"]
        }
        actions = {
            row["action"]
            for row in registry["capability_action_registry"]["actions"]
        }
        self.assertNotIn("ak.capability.derived", kinds)
        self.assertNotIn("ak.capability.derived", actions)
        self.assertNotIn("capability_derived_payload", payloads)

    def test_automatic_realm_inheritance_cluster_is_absent(self) -> None:
        registry = load(REGISTRY)
        payloads = load(TEST_CAPABILITY_GRANT_LIFECYCLE_SCHEMAS / "event-payload.schema.json")["$defs"]
        typed = load(TEST_CAPABILITY_GRANT_LIFECYCLE_SCHEMAS / "current-state.schema.json")["$defs"]
        link_schema = load(TEST_CAPABILITY_GRANT_LIFECYCLE_SCHEMAS / "realm-link-operations.schema.json")
        event_kinds = {
            row["event_kind"]
            for row in registry["event_kind_registry"]["event_kinds"]
        }
        operation_ids = {
            row["operation"]
            for row in registry["operation_registry"]["operations"]
        }
        state_kinds = {
            row["state_kind"]
            for row in registry["current_state_registry"]["state_kinds"]
        }
        core_link_kinds = link_schema["$defs"]["link_kind"]["anyOf"][0]["enum"]

        self.assertNotIn("ak.realm.inheritance_policy", event_kinds)
        self.assertNotIn("realm_inheritance_policy_payload", payloads)
        self.assertNotIn("realm_inheritance_policy_result", typed)
        self.assertNotIn("realm_inheritance_policy", state_kinds)
        self.assertNotIn(
            "ak.self.realm_link.read.effective_policy.v1", operation_ids
        )
        self.assertNotIn("realm_effective_policy_outcome", link_schema["$defs"])
        self.assertNotIn("inherits_policy_from", core_link_kinds)

        read_receipt = payloads["realm_settings"]["properties"]["read_receipt_policy"]["properties"]
        self.assertNotIn("child_privacy_tightening_against_required", read_receipt)
        errors = load(TEST_CAPABILITY_GRANT_LIFECYCLE_ROOT / "spec/v1/artifacts/registry/error-code-registry.json")
        self.assertNotIn(
            "read_receipt_compliance_floor_violated",
            {row["code"] for row in errors["codes"]},
        )

    def test_parent_membership_is_co_governed_and_wire_shape_stays_closed(self) -> None:
        payloads = load(TEST_CAPABILITY_GRANT_LIFECYCLE_SCHEMAS / "event-payload.schema.json")["$defs"]
        gates = payloads["join_policy_gate"]["oneOf"]
        parent = next(
            branch
            for branch in gates
            if branch["allOf"][1]["properties"]["kind"].get("const")
            == "parent_membership"
        )["allOf"][1]
        self.assertEqual(
            set(parent["required"]),
            {"kind", "membership_source_realm_ids"},
        )
        self.assertEqual(
            set(parent["properties"]),
            {"kind", "membership_source_realm_ids"},
        )
        description = parent["properties"]["kind"]["description"]
        self.assertIn("authority-tenure service_id", description)
        self.assertIn("generation numbers are not compared across Realms", description)
        self.assertIn("at least one source must be joined", description)

        prose = (TEST_CAPABILITY_GRANT_LIFECYCLE_ROOT / "spec/v1/zh/governance/join-policy.md").read_text(
            encoding="utf-8"
        )
        for required in (
            'link_kind="join_gate_from"',
            "同一内部事务 cut",
            "不能用 saga 补偿",
            "不级联撤销",
        ):
            with self.subTest(required=required):
                self.assertIn(required, prose)

    def test_authority_generation_is_reset_not_station_tenure(self) -> None:
        typed = load(TEST_CAPABILITY_GRANT_LIFECYCLE_SCHEMAS / "current-state.schema.json")
        description = typed["$defs"]["realm_authority_root_value"]["properties"][
            "authority_generation"
        ]["description"]
        self.assertIn("ak.realm.authority.reset", description)
        self.assertIn("handoff preserve", description)

    def test_every_writer_derives_the_status(self) -> None:
        """One field, one mechanism. A write that set it any other way would be a
        second definition of what `active` means."""
        self.assertIn("capability_status", CELL_WRITE_DERIVATIONS)
        for kind, writes in writes_by_kind().items():
            with self.subTest(kind=kind):
                derived = [
                    member["derivation"] for member in writes[0].get("derived_members") or ()
                ]
                self.assertIn("capability_status", derived)

    def test_the_station_sidecar_derivation_is_gone(self) -> None:
        """Section 3.0.1 says the reducer no longer copies or derives
        `issuer_station_id`; the account's routing authority is closed inside
        ActorId. It was a derivation no registry row and no prose named."""
        self.assertNotIn("capability_issuer_station_id", CELL_WRITE_DERIVATIONS)

    def test_the_two_closes_are_told_apart_by_which_pair_they_write(self) -> None:
        found = writes_by_kind()
        revoke = found["ak.capability.revoke"][0]["state_projection"]
        relinquish = found["ak.capability.relinquish"][0]["state_projection"]
        self.assertEqual(revoke["kind"], "merge")
        self.assertEqual(relinquish["kind"], "merge")
        revoke_members = {
            member["name"] for member in revoke["value_projection"]["members"]
        }
        relinquish_members = {
            member["name"] for member in relinquish["value_projection"]["members"]
        }
        self.assertEqual(revoke_members, {"revoked_by", "revoked_at"})
        self.assertEqual(relinquish_members, {"updated_by", "updated_at"})
        self.assertEqual(revoke_members & relinquish_members, set())

    def test_a_close_reads_its_actor_and_time_from_the_signed_envelope(self) -> None:
        """The authority that closed a Grant is the Event's signer, so a payload
        field there would let the producer name someone else as the closer."""
        found = writes_by_kind()
        for kind in ("ak.capability.revoke", "ak.capability.relinquish"):
            with self.subTest(kind=kind):
                members = found[kind][0]["state_projection"]["value_projection"][
                    "members"
                ]
                self.assertEqual(
                    [member.get("envelope_field") for member in members],
                    ["actor_id", "created_at"],
                )

    def test_a_close_merges_rather_than_overwrites(self) -> None:
        """A `set` would drop the immutable grant body that section 12.1 requires
        compaction to keep."""
        found = writes_by_kind()
        for kind in ("ak.capability.revoke", "ak.capability.relinquish"):
            with self.subTest(kind=kind):
                self.assertEqual(found[kind][0]["state_projection"]["kind"], "merge")

    def test_only_genesis_retypes_its_own_event_id(self) -> None:
        """`ak.capability.grant` is the one kind whose Event id becomes the
        GrantId; the other two name an existing grant_id, so a fieldless
        subject there would silently address the wrong object."""
        found = writes_by_kind()
        self.assertEqual(
            found["ak.capability.grant"][0]["state_selector"], {"kind": "id:grant"}
        )
        for kind in (
            "ak.capability.revoke",
            "ak.capability.relinquish",
        ):
            with self.subTest(kind=kind):
                self.assertEqual(
                    found[kind][0]["state_selector"],
                    {"kind": "id:grant", "field": "payload.grant_id"},
                )

    def test_every_writer_selector_passes_the_registered_grammar(self) -> None:
        registry = load(REGISTRY)
        rows = {
            row["event_kind"]: row for row in registry["event_kind_registry"]["event_kinds"]
        }
        lint = gate.Lint()
        for kind, writes in writes_by_kind().items():
            gate._check_state_selector(
                lint,
                f"{kind}.state_writes[0].state_selector",
                writes[0]["state_selector"],
                rows[kind].get("id_source"),
            )
        self.assertEqual(lint.errors, [])

    def test_every_writer_names_the_grant_body_as_its_value(self) -> None:
        for kind, writes in writes_by_kind().items():
            with self.subTest(kind=kind):
                self.assertEqual(
                    writes[0]["value_schema_ref"],
                    "schemas/capability-grant.schema.json",
                )

    def test_the_terminal_statuses_stay_distinguishable(self) -> None:
        """Section 10.4 gives revoke and relinquish different authorities, so
        collapsing them into one terminal value would erase which authority
        closed the Grant."""
        grant = load(TEST_CAPABILITY_GRANT_LIFECYCLE_SCHEMAS / "capability-grant.schema.json")
        for status in TERMINAL_STATUSES:
            self.assertIn(status, grant["properties"]["status"]["enum"])


# --- Suite section: test_ceremony_composition ---
"""Cross-carrier invariants for the account, locator and socket ceremonies."""
import base64
import copy
import json
import hashlib
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.artifact_lint.core import canonical_json, schema_validator
from tools.artifact_lint.fixtures import base58btc_encode
from tools.formal import ARTIFACTS, artifact


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class CeremonyComposition(unittest.TestCase):
    def test_explicit_space_wildcard_requires_realm_and_cannot_follow_ancestry(self):
        validator = schema_validator(ARTIFACTS/"schemas/resource-selector.schema.json", "#")
        scope = {"kind": "space", "realm_id": "ak:realm:" + "A"*44, "space_id": "*"}
        validator.validate(scope)
        for missing in ("realm_id", "space_id"):
            self.assertFalse(validator.is_valid({k: v for k, v in scope.items() if k != missing}))
        self.assertFalse(validator.is_valid(dict(scope, match_kind="children")))

    def test_forward_resolution_requires_a_single_verified_producer(self):
        from tools.tests.contracts.forward_resolution import expand_forward_sources
        source = {}
        first = dict(service_id="H", version="one")
        second = dict(service_id="H", version="two")
        body = dict(submission_kind="authority_forward", producer_service_resolution=first,
                    producer_device_evidence=source)
        calls = []

        def verify(entry):
            calls.append(entry["version"])
            return entry["service_id"], entry["version"]

        def authorize(row, field, entry):
            calls.append(field)
            return True

        def stable(request):
            expanded = expand_forward_sources(request, verify, authorize)
            
            return canonical(expanded)

        expected = stable(body)
        self.assertEqual(calls, ["one", "service_resolution"])
        self.assertNotEqual(expected, stable(dict(body, producer_service_resolution=second)))
        for bad in (dict(body, producer_service_resolution=[first]),
                    dict(body, producer_service_resolution=None),
                    dict(body, submission_kind="committed_replication"),
                    dict(body, producer_device_evidence=None)):
            with self.assertRaises(ValueError):
                stable(bad)
        with self.assertRaises(ValueError):
            expand_forward_sources(body, verify, lambda row, field, entry: field == "origin_resolution")

    def test_agent_genesis_requires_the_signed_initial_commitment(self):
        validator = schema_validator(ARTIFACTS/"schemas/event-payload.schema.json", "#/$defs/realm_create_payload")
        fixture = json.loads((ARTIFACTS/"fixtures/agent-authority-evidence-fixture.json").read_text(encoding="utf-8"))
        genesis = next(c for c in fixture["cases"] if c["case_id"] == "genesis_lifecycle_accept")["evidence"]["state"]["pcr_genesis_event"]["payload"]
        proof = genesis["birth_anchor_assertion"]
        self.assertTrue(validator.is_valid(genesis))
        self.assertFalse(validator.is_valid({"object": genesis["object"]}))
        for field in ("signature", "requested_scope_digest", "signature_algorithm"):
            incomplete = dict(proof)
            del incomplete[field]
            self.assertFalse(validator.is_valid(dict(genesis, birth_anchor_assertion=incomplete)))
        for extra in ({"requested_scope": {}}, {"requested_scope_digest": None}, {"requested_scope_digest": "00"}):
            self.assertFalse(validator.is_valid(dict(genesis, birth_anchor_assertion={**proof, **extra})))

    def test_account_handoff_dpop_canonical_intent(self):
        fixture = json.loads((ARTIFACTS / "fixtures/auth-session-proof-fixture.json").read_text(encoding="utf-8"))
        case = next(row["account_handoff"] for row in fixture["cases"] if row["name"] == "dpop_target_uri_binding")
        body = case["body"]
        validator = schema_validator(ARTIFACTS / "schemas/account-operations.schema.json",
                                     "#/$defs/account_handoff_request_body")
        validator.validate(body)
        self.assertFalse(validator.is_valid(dict(body, proof={})))
        for field in body:
            self.assertFalse(validator.is_valid({k: v for k, v in body.items() if k != field}))

        def digest(value):
            return "sha256:" + hashlib.sha256(canonical_json(value).encode()).hexdigest()

        self.assertEqual(digest(body), case["canonical_request_digest"])
        for field in body:
            self.assertNotEqual(digest(dict(body, **{field: body[field] + "a"})), digest(body))

        def b64(value):
            return base64.urlsafe_b64encode(value).rstrip(b"=")

        def submit(value, key, jti, claimed):
            jwk = dict(kty="OKP", crv="Ed25519", x=b64(key.public_key().public_bytes_raw()).decode())
            header = dict(typ="dpop+jwt", alg="EdDSA", jwk=jwk)
            claims = dict(htm="POST", htu=case["htu"], iat=case["iat"], jti=jti)
            if claimed is not None:
                claims["canonical_request_digest"] = claimed
            signing_input = b64(canonical(header)) + b"." + b64(canonical(claims))
            key.public_key().verify(key.sign(signing_input), signing_input)
            if claims.get("canonical_request_digest") != digest(value):
                return "signature_invalid"
            holder = b64(hashlib.sha256(canonical(jwk)).digest())
            with lock:
                if (holder, jti) in used:
                    return "unauthenticated"
                used.add((holder, jti))
                intent = (holder, digest(value))
                if value["request_id"] in accepted:
                    return "same_live_result" if accepted[value["request_id"]] == intent else "duplicate_conflict"
                accepted[value["request_id"]] = intent
                exchanges.append(value["authorization_code"])
                return "one_code_exchange"

        from concurrent.futures import ThreadPoolExecutor
        from threading import Lock

        lock, used, accepted, exchanges = Lock(), set(), {}, []
        holder = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        other = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
        expected = case["scenarios"]
        changed = dict(body, authorization_code="substituted-code")
        self.assertEqual(submit(body, holder, "missing", None), expected["missing_digest"])
        self.assertEqual(submit(changed, holder, "changed", digest(body)), expected["changed_body_without_resigning"])
        self.assertFalse(exchanges)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda jti: submit(body, holder, jti, digest(body)), ("first", "second")))
        self.assertCountEqual(results, [expected["concurrent_fresh_jti"], "same_live_result"])
        reordered = dict(reversed(list(body.items())))
        self.assertEqual(submit(reordered, holder, "third", digest(body)), expected["same_second_fresh_jti_reordered_body"])
        self.assertEqual(submit(body, holder, "first", digest(body)), expected["reused_jti"])
        self.assertEqual(submit(changed, holder, "new", digest(changed)), expected["changed_body_resigned"])
        self.assertEqual(submit(body, other, "new", digest(body)), expected["changed_holder"])
        self.assertEqual(exchanges, [body["authorization_code"]])

    def test_direct_forward_digest_preserves_dictionary_and_all_five_events(self):
        from copy import deepcopy
        from tools.tests.contracts.forward_resolution import direct_device_forward_digest, verify_direct_forward

        # Exercise the projection independently of schema and native-history tests.
        forward = "direct_conversation_founding_forward"
        devices = "producer_device_evidence"
        rows = [{"event": {"event_id": f"event-{n}", "actor_id": {"account_id": {"principal_id": "agent"}},
                           "producer_proof": {"verification_method": "owner#device"}}} for n in range(5)]
        attached = {"unit": {"events": rows}, "founding_authority_evidence": {"round": 3}}
        request = {"submission_kind": "authority_forward", forward: attached,
                   "endpoint_auth_bundles": [{"endpoint_bundle_ref": "owner-bundle"}]}
        station_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        seen = []

        def check_original(event, proof):
            seen.append(event["event_id"])
            if "endpoint_liveness_attestation" not in proof:
                return proof["endpoint_bundle_ref"] == "agent-bundle"
            signed = proof["endpoint_liveness_attestation"]
            unsigned = {k: v for k, v in signed.items() if k != "signature"}
            try:
                station_key.public_key().verify(
                    bytes.fromhex(signed["signature"]),
                    b"ak.endpoint_liveness_attestation.v1\n" + canonical(unsigned),
                )
            except InvalidSignature:
                return False
            return True

        def verify(body):
            verify_direct_forward(body, "G0", lambda row: (row["service_id"], row["version_id"]),
                                  lambda row, field, entry: entry["service_id"] == "H" and field == "service_resolution",
                                  check_original)

        body = deepcopy(request)
        body["producer_service_resolution"] = {"service_id": "H", "version_id": 1}
        expected = "sha256:" + hashlib.sha256(canonical(body)).hexdigest()
        liveness_unsigned = {
            "endpoint_bundle_ref": "owner-bundle",
            "device_authorize_event_id": "auth-device-0",
            "attested_at": "2026-09-20T00:00:00.000Z",
            "expires_at": "2026-09-20T00:00:30.000Z",
            "verification_method": "did:web:h.example#assertion-1",
        }
        reusable_liveness = dict(
            liveness_unsigned,
            signature=station_key.sign(
                b"ak.endpoint_liveness_attestation.v1\n" + canonical(liveness_unsigned)
            ).hex(),
        )
        auth = {
            "event_ids": [f"event-{i}" for i in range(5)],
            "verification_method": "owner#device",
            "destination_service_id": "G0",
            "forward_body_digest": expected,
            "authorization_ref": {"event_id": "auth-device-0", "commit_id": "c-0", "stream_ref": "pcr", "stream_position": 0},
            "revision": {"commit_id": "c-0", "stream_position": 0},
            "governance_generation": "0",
            "accepted_at": "2026-08-01T00:00:00.000Z",
        }
        body[forward][devices] = {
            "endpoint_liveness_attestation": deepcopy(reusable_liveness),
            "founding_unit_device_authorization": auth,
        }
        self.assertEqual(direct_device_forward_digest(body), expected)
        seen.clear()
        verify(body)
        self.assertEqual(seen, [f"event-{n}" for n in range(5)])

        def swap(x):
            array = x[forward][devices]["founding_unit_device_authorization"]["event_ids"]
            array[1], array[2] = array[2], array[1]

        for mutate in (
            lambda x: x.pop("producer_service_resolution"),
            lambda x: x["producer_service_resolution"].update(version_id=99),
            lambda x: x[forward][devices]["founding_unit_device_authorization"]["authorization_ref"].update(event_id="wrong-auth"),
            lambda x: x.update(producer_service_resolution=[x["producer_service_resolution"]]),
            swap,
            lambda x: x[forward][devices]["founding_unit_device_authorization"]["event_ids"].pop(),
            lambda x: x["endpoint_auth_bundles"][0].update(endpoint_bundle_ref="other"),
            lambda x: x[forward]["founding_authority_evidence"].update(round=4),
        ):
            changed = deepcopy(body)
            mutate(changed)
            with self.assertRaises(ValueError):
                verify(changed)

        request["endpoint_auth_bundles"][0]["endpoint_bundle_ref"] = "agent-bundle"
        attached["producer_agent_evidence"] = {
            "endpoint_bundle_ref": "agent-bundle",
            "authenticated_signer_evidence": {"verification_method": "owner#device", "subject_id": "agent"}}
        seen.clear()
        verify(request)
        self.assertEqual(seen, [f"event-{n}" for n in range(5)])
        with self.assertRaises(ValueError):
            verify(dict(request, producer_service_resolution={"service_id": "H", "version_id": 1}))
        rows[2]["event"]["producer_proof"]["verification_method"] = "other"
        with self.assertRaises(ValueError):
            verify(request)

    def test_generation_counters_are_not_reference_handles(self):
        from tools.artifact_lint.naming_contracts import integer_reference_errors
        docs = {"number.schema.json": {"$defs": {"count": {"type": "integer"}}},
                "use.schema.json": {"properties": {
                    "target_ref": {"anyOf": [{"type": "null"}, {"$ref": "./number.schema.json#/$defs/count"}]},
                    "alias_refs": {"items": {"const": 1}},
                    "valid_ref": {"const": "1"}, "device_generation": {"type": "integer"}}}}
        self.assertEqual(len(list(integer_reference_errors(docs))), 2)

    def test_window_delivery_and_readable_predecessors_are_independent(self):
        validator = schema_validator(ARTIFACTS/"schemas/account-subscribe-frame.schema.json",
                                     "#/$defs/realm_stream_window")
        for delivered in (True, False):
            for earlier in (True, False):
                validator.validate(dict(stream_ref=dict(kind="realm", realm_id="ak:realm:" + "A"*44),
                                        head_commit_id="ak:stream_commit:" + "A"*44, next_position=12,
                                        limited=earlier, max_window_event_count=4, complete=delivered))

    def test_roster_single_current_identity_and_disclosure_gate(self):
        validator = schema_validator(ARTIFACTS/"schemas/account-subscribe-frame.schema.json",
                                     "#/$defs/member_roster_entry")
        account = {"principal_id": "ak:did_core:web:alice.example",
                   "station_id": "ak:did_core:web:station.example"}
        hidden = dict(actor_id=dict(kind="account", account_id=account), membership="join")
        digest = "sha256:" + "a"*64
        visible = dict(hidden, subject_account_id=account, member_display_state_digest=digest)
        event = "ak:event:" + "A"*44
        for valid in (hidden, visible, dict(visible, identity_event_ids=[event])):
            validator.validate(valid)
        for invalid in (dict(hidden, identity_event_ids=[event]),
                        dict(hidden, member_display_state_digest=digest),
                        dict(hidden, subject_account_id=account),
                        dict(visible, identity_event_ids=[]),
                        dict(visible, identity_event_ids=[event, "ak:event:" + "B"*44]),
                        dict(visible, identity_events=[]),
                        dict(visible, identity_events=[{}, {}]),
                        dict(visible, member_display_state_digest="blake3:" + "a"*64)):
            self.assertFalse(validator.is_valid(invalid), invalid)

    def test_empty_terminal_page_cannot_claim_progress(self):
        for name, field, header in [
            ("member_roster", "members", {}),
            ("realm_list_page", "realms", {"snapshot_cursor": "ak:cursor:" + "A"*32, "snapshot_revision": 0}),
        ]:
            validator = schema_validator(ARTIFACTS/"schemas/account-subscribe-frame.schema.json",
                                         "#/$defs/" + name)
            end = {field: [], "has_more": False, **header}
            validator.validate(end)
            self.assertFalse(validator.is_valid(dict(end, has_more=True)))
            self.assertFalse(validator.is_valid(dict(end, next_cursor="ak:cursor:" + "A"*32)))
            self.assertFalse(validator.is_valid(dict(end, has_more=True, next_cursor="ak:cursor:" + "A"*32)))

    def test_preallocation_signature_survives_projection_without_server_ids(self):
        signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        domain = "ak.device_authorize_accepted_device_possession_proof.v1"
        registration = next(r for r in artifact("registry/proof-context-registry.json")["domain_separations"]
                            if r["domain"] == domain)
        did = "did:key:z" + base58btc_encode(b"\xed\x01" + signer.public_key().public_bytes_raw()).removeprefix("z")
        body = dict(account_id=dict(principal_id="ak:did_core:web:alice.example",
                                    station_id="ak:did_core:web:station.example"),
                    device_id="ak:device:01964137-0000-7000-8000-000000000001",
                    device_public_key_did=did, hpke_key="A"*43, algorithms=["Ed25519"],
                    gate_audience_uri="https://station.example/_arkret/gate/account",
                    client_nonce="A"*43, issued_at="2026-12-16T00:00:00.000Z")
        self.assertEqual(set(body), set(registration["binding_fields"]))
        prefix = (domain + "\n").encode()
        signature = signer.sign(prefix + canonical(body))
        proof = dict(body, device_signature=base64.urlsafe_b64encode(signature).decode().rstrip("="))
        validator = schema_validator(ARTIFACTS/"schemas/device-pairing.schema.json",
                                     "#/$defs/device_pairing_target_proof")
        validator.validate(proof)
        signer.public_key().verify(signature, prefix + canonical(body))
        for field in body:
            other = copy.deepcopy(body)
            if field == "account_id":
                other[field]["station_id"] = "ak:did_core:web:other.example"
            elif field == "algorithms":
                other[field].append("X25519")
            else:
                other[field] += "x"
            with self.assertRaises(InvalidSignature, msg=field):
                signer.public_key().verify(signature, prefix + canonical(other))
        self.assertFalse(validator.is_valid(dict(proof, server_nonce="A"*43)))

    def test_creation_preserves_claims_and_replay_does_not_replace_a_successor(self):
        operations = artifact("registry/operation-registry.json")["operations"]
        for suffix in ("device_pairing.command.create", "invite_locator.command.issue"):
            row = next(o for o in operations if o["operation"].endswith(suffix + ".v1"))
            self.assertEqual(row["idempotency_mechanism"], "idempotency_key")
            self.assertTrue(row["uncertain_outcome"]["requires_same_request_identity_and_canonical_intent"])
        states, replay = {}, {}

        def create(key, intent):
            if key in replay:
                saved, result = replay[key]
                if intent != saved:
                    raise ValueError("duplicate_conflict")
                return result
            for request, state in states.items():
                if state == "ready_for_claim":
                    states[request] = "expired"
            result = len(states) + 1
            states[result] = "ready_for_claim"
            replay[key] = intent, result
            return result

        first = create("a", "one")
        states[first] = "claimed"
        second = create("b", "two")
        third = create("c", "three")
        self.assertEqual(create("b", "two"), second)
        with self.assertRaises(ValueError):
            create("b", "changed")
        self.assertEqual(states, {first:"claimed", second:"expired", third:"ready_for_claim"})

    def test_signal_authority_cannot_be_dropped_or_borrowed_by_events(self):
        cases = artifact("fixtures/websocket-binding-fixture.json")["frame_schema_cases"]
        frames = {c["name"]: json.loads(c["wire_utf8"]) for c in cases}
        validator = schema_validator(ARTIFACTS/"schemas/websocket-frame.schema.json", "#/$defs/data")
        signal = frames["signal_data"]
        validator.validate(signal)
        authority = signal.pop("delivery_authority")
        self.assertFalse(validator.is_valid(signal))
        self.assertFalse(validator.is_valid(dict(frames["events_data"], delivery_authority=authority)))

    def test_route_templates_have_no_overlapping_method_and_path(self):
        catalog = artifact("registry/contract-registry.json")["operation_registry"]
        seen = []
        for operation in catalog["operations"]:
            verb, path = operation["http"].split()
            parts = path.split("/")
            for other_verb, other_path, other_parts in seen:
                if verb != other_verb or len(parts) != len(other_parts):
                    continue
                overlaps = all(a == b or a.startswith("{") or b.startswith("{")
                               for a, b in zip(parts, other_parts))
                self.assertFalse(overlaps, (verb, path, other_path))
            seen.append((verb, path, parts))

    def test_event_transcript_projection_rejects_wrong_domain_and_mutations(self):
        # Shape fixtures supply only payloads. Use a fresh fixture signer and
        # compute a new content ID. This is not an admission or DID resolution test.
        cases = (
            ("mls-cross-station-welcome-replication", "mls_commit_item_with_welcomes_valid",
             ("event_submission", "event"), "ak.mls.commit"),
            ("security-transaction-resilience", "single_submit_recovery_receipt",
             ("recovery_unit", "events", 0, "event"), "ak.device.reanchor"),
        )
        registry = artifact("registry/proof-context-registry.json")
        row = next(r for r in registry["contexts"] if r["context"] == "ak.event_proof.v1")
        self.assertEqual(row["preimage_construction"], "domain_prefixed_jcs")
        signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        key_id = "did:key:z" + base58btc_encode(
            b"\xed\x01" + signer.public_key().public_bytes_raw()).removeprefix("z")
        validator = schema_validator(ARTIFACTS / "schemas/event-envelope.schema.json", "#")
        for name, case, path, kind in cases:
            with self.subTest(kind=kind):
                vectors = artifact(f"fixtures/{name}-fixture.json")["schema_validation_cases"]
                source = next(r for r in vectors if r["name"] == case and r["expect_valid"])["instance"]
                for part in path:
                    source = source[part]
                self.assertEqual(source["kind"], kind)
                body = {k: v for k, v in source.items() if k not in ("unsigned", "event_id", "producer_proof")}
                digest = hashlib.sha256(canonical_json(body).encode()).digest()
                proof = {k: v for k, v in source["producer_proof"].items() if k in ("created_at", "domain", "audience")}
                proof["verification_method"] = key_id + "#" + key_id.split(":")[-1]
                binding = dict(context=row["context"], event_digest="sha256:" + digest.hex(),
                               actor_id=body["actor_id"], **proof)
                required = {field for field in row["binding_fields"] if not field.endswith("?")}
                self.assertLessEqual(required, set(binding))
                message = b"ak.event_proof.v1\n" + canonical_json(binding).encode()
                signature = signer.sign(message)
                proof["signature"] = base64.urlsafe_b64encode(signature).decode().rstrip("=")
                event_id = "ak:event:" + base64.urlsafe_b64encode(b"\x01" + digest).decode()
                validator.validate(dict(body, event_id=event_id, producer_proof=proof))
                signer.public_key().verify(signature, message)
                for changed in (dict(binding, context=kind), dict(binding, event_digest="sha256:" + "0"*64),
                                {k: v for k, v in binding.items() if k != "event_digest"}):
                    with self.assertRaises(InvalidSignature):
                        signer.public_key().verify(signature, b"ak.event_proof.v1\n" + canonical_json(changed).encode())
                with self.assertRaises(InvalidSignature):
                    signer.public_key().verify(bytes([signature[0] ^ 1]) + signature[1:], message)


# --- Suite section: test_concurrent_cuts ---
"""Bounded concurrent protocol models: positive race witnesses, safety FiniteFailureTraces, and FairLassoTraces."""
import unittest

from tools.formal import (
    VERIFIED_NO_COUNTEREXAMPLE,
    Edge,
    FairLassoTrace,
    FiniteFailureTrace,
    agent_ceiling,
    explore,
    handoff_inflight,
    idempotency_and_ws_slots,
    pairing_reconfirm,
    rotation,
    search,
    uaa_mls_race,
    verify_counterexample,
)


class Progress:
    """Wrap a protocol transition module as a first-class safety + fairness search model."""

    def __init__(self, module, pending, weak=(), strong=(), mutate=False, uid=0):
        self.module = module
        self.initial = module.State()
        self.outstanding = pending
        self.fairness = (tuple(weak), tuple(strong))
        self.mutate = mutate
        self.instance = (module.__name__, uid)

    def edges(self, state):
        for index, (action, target) in enumerate(self.module.edges(state, mutate=self.mutate)):
            yield Edge(index, action, target)

    def enabled_actions(self, state):
        return {action for action, _ in self.module.edges(state, mutate=self.mutate)}

    def pending(self, state, instance):
        return instance == self.instance and self.outstanding(state)

    def terminal(self, state):
        return not self.outstanding(state)

    def safe(self, state):
        return self.module.safe(state)


def replay_path(module, start, actions):
    state = start
    for expected in actions:
        transitions = list(module.edges(state))
        matches = [target for action, target in transitions if action == expected]
        if not matches:
            raise AssertionError(f"missing action {expected!r} from {state!r}")
        target = matches[0]
        module.check(state, expected, target)
        state = target
    return state


class ConcurrentCuts(unittest.TestCase):
    def test_progress_under_weak_and_strong_fairness(self):
        weak_cases = [
            Progress(
                pairing_reconfirm,
                lambda s: bool(s.committed and not s.reply),
                weak=("backfill", "recover"),
            ),
            Progress(
                pairing_reconfirm,
                lambda s: bool(s.recycled and s.committed and not s.reply),
                weak=("backfill", "recover"),
                uid=1,
            ),
            Progress(
                agent_ceiling,
                lambda s: not s.winner,
                weak=("advance", "seal"),
            ),
            Progress(
                agent_ceiling,
                lambda s: bool(s.winner and not s.todo_closed),
                weak=("verify terminal", "close todo"),
                uid=1,
            ),
            Progress(
                handoff_inflight,
                lambda s: s.stage == "sealing",
                weak=("reconnect catchup", "expire", "settle revoked"),
                strong=("ready",),
            ),
            Progress(
                uaa_mls_race,
                lambda s: s.parent_revoked and not s.parent_known,
                weak=("observe parent",),
            ),
            Progress(
                uaa_mls_race,
                lambda s: s.root_revoked and not s.root_known,
                weak=("observe root",),
                uid=1,
            ),
            Progress(
                idempotency_and_ws_slots,
                lambda s: not s.cached,
                weak=("settle", "poll"),
            ),
            Progress(
                idempotency_and_ws_slots,
                lambda s: not s.mimi_slot,
                weak=(("mimi supplement", "E1"),),
                uid=1,
            ),
            Progress(
                rotation,
                lambda s: not s.erased,
                weak=("approve", ("compare and swap", 1), "erase superseded"),
            ),
        ]
        for model in weak_cases:
            with self.subTest(instance=model.instance):
                paths = explore(model.initial, model.module.edges, model.module.check)
                self.assertTrue(any(model.outstanding(s) for s in paths), "unreachable pending predicate")
                self.assertTrue(any(model.outstanding(s) and not model.outstanding(t)
                                    for s in paths for _, t in model.module.edges(s)), "no completion edge")
                self.assertEqual(search(model, model.instance), VERIFIED_NO_COUNTEREXAMPLE)
                unfair = Progress(model.module, model.outstanding, weak=(), strong=(), uid=model.instance[1])
                lasso = search(unfair, unfair.instance)
                self.assertIsInstance(lasso, FairLassoTrace)
                self.assertTrue(verify_counterexample(unfair, lasso))

        # Strong vs weak fairness on intermittent sync-disconnect / reconnect flapping in handoff_inflight:
        # "stop" is disabled while sync_paused is True, so weak fairness alone permits a flapping lasso,
        # whereas strong fairness on ("stop", "settle revoked") guarantees settlement.
        weak_only_flapping = Progress(
            handoff_inflight,
            lambda s: s.stage in ("active", "sealing"),
            weak=("reconnect catchup", "stop", "ready", "expire", "settle revoked"),
            strong=(),
            uid=2,
        )
        flapping_lasso = search(weak_only_flapping, weak_only_flapping.instance)
        self.assertIsInstance(flapping_lasso, FairLassoTrace)
        self.assertTrue(verify_counterexample(weak_only_flapping, flapping_lasso))

        strong_flapping = Progress(
            handoff_inflight,
            lambda s: s.stage in ("active", "sealing"),
            weak=("reconnect catchup", "ready", "expire", "settle revoked"),
            strong=("stop", "ready", "settle revoked"),
            uid=2,
        )
        self.assertEqual(search(strong_flapping, strong_flapping.instance), VERIFIED_NO_COUNTEREXAMPLE)

    def test_safety_mutants_yield_verified_finite_failure_traces(self):
        mutant_matrix = [
            (
                pairing_reconfirm,
                lambda s: bool(s.committed and not s.reply),
                (
                    True,
                    "rewrite unsorted algorithms",
                    "accept mismatched dual proofs",
                    "forget claim dedup",
                    "accept replaced qr approve",
                    "expired approver claims",
                    "uncommitted reconfirm",
                ),
            ),
            (
                agent_ceiling,
                lambda s: not s.winner,
                (
                    True,
                    "accept swapped request",
                    "downgrade missing attestation",
                    "double direct execute",
                    "premature settle",
                    "execute past ceiling",
                    "competing approve 200",
                    "late approve overwrites expired",
                    "leak unauthorized terminal",
                    "close todo without g1 readback",
                ),
            ),
            (
                uaa_mls_race,
                lambda s: s.parent_revoked and not s.parent_known,
                (
                    True,
                    "skip chain cap",
                    "skew extends expiry",
                    "welcome after revocation",
                ),
            ),
            (
                handoff_inflight,
                lambda s: s.stage == "sealing",
                (
                    True,
                    "skip import digest gate",
                    "keep paused buffer",
                    "timeout overrides revocation",
                    "ready after revocation",
                    "inclusive 120000 ready",
                ),
            ),
            (
                idempotency_and_ws_slots,
                lambda s: not s.cached,
                (
                    True,
                    "replace winner",
                    "expired slot",
                    "duplicate authentication",
                    "inherit replaced ws auth",
                    "cache dependency_missing",
                    "double mimi effect",
                    "overwrite mimi conflict",
                    "drop caller from idempotency key",
                    "drop operation from idempotency key",
                ),
            ),
            (
                rotation,
                lambda s: not s.erased,
                (
                    "skip approval",
                    "premature finality",
                    "unqualified depth",
                ),
            ),
        ]
        for module, pending, mutations in mutant_matrix:
            for mutation in mutations:
                with self.subTest(module=module.__name__, mutation=mutation):
                    model = Progress(module, pending, mutate=mutation)
                    trace = search(model, model.instance)
                    self.assertIsInstance(trace, FiniteFailureTrace)
                    self.assertEqual(trace.reason, "invariant")
                    self.assertTrue(verify_counterexample(model, trace))
                    with self.assertRaisesRegex(AssertionError, "counterexample"):
                        explore(module.State(), lambda s, m=mutation: module.edges(s, m), module.check)

    def test_reachable_contention_witnesses_for_all_seven_models(self):
        # 1. pairing_reconfirm: create dual proofs, claim c1, recycle 8-char code for Request 2,
        # reject old c1 with 404 (zero claim), claim Request 2 with fresh key, survive 3 crash points, reconfirm.
        p_paths = explore(pairing_reconfirm.State(), pairing_reconfirm.edges, pairing_reconfirm.check)
        recycled_ready = next(
            s for s in p_paths if s.recycled and s.dedup_c1 and not s.claimant and not s.committed
        )
        self.assertEqual(
            replay_path(
                pairing_reconfirm,
                pairing_reconfirm.State(),
                p_paths[recycled_ready]
                + (
                    ("late old claim 404", "c1"),
                    ("claim", "B", "c_B_2"),
                    ("approve", "B"),
                    "commit",
                    "after commit",
                    "temporarily unavailable",
                    "backfill",
                    "recover",
                    "reconfirm",
                ),
            ).reply,
            "B",
        )
        post_recycle_a = next(
            s for s in p_paths if s.recycled and s.dedup_c1 and s.reply == "A" and s.reconfirmed
        )
        self.assertEqual(replay_path(pairing_reconfirm, pairing_reconfirm.State(), p_paths[post_recycle_a]), post_recycle_a)
        self.assertEqual(
            {s.crash for s in p_paths if s.crash},
            {"before commit", "after commit", "before reply"},
        )

        # 3. agent_ceiling: direct non-request confirm + H-attested request-bound winner + G0 -> G1 readback
        # before closing todo + 4-intent terminal dispatch on both approved and closed_expired.
        a_paths = explore(agent_ceiling.State(), agent_ceiling.edges, agent_ceiling.check)
        a_race = next(
            s
            for s in a_paths
            if s.now == 3
            and s.winner == "A"
            and s.direct_confirmed
            and s.switched
            and s.verified_term == "G1"
            and s.todo_closed
        )
        self.assertEqual(
            replay_path(
                agent_ceiling,
                agent_ceiling.State(),
                a_paths[a_race]
                + ("read", "seal", "exact retry", ("reject competing approval", "B"), "unauthorized read"),
            ),
            a_race,
        )
        self.assertEqual(agent_ceiling.dispatch_terminal_intent(a_race, "read_exact")[:2], (200, "A"))
        self.assertEqual(agent_ceiling.dispatch_terminal_intent(a_race, "settle")[:2], (200, "A"))
        self.assertEqual(agent_ceiling.dispatch_terminal_intent(a_race, "approve", device="A")[:2], (200, "approved_A"))
        self.assertEqual(
            agent_ceiling.dispatch_terminal_intent(a_race, "approve", device="B")[:2],
            (409, "agent_request_already_approved"),
        )
        self.assertEqual(
            agent_ceiling.dispatch_terminal_intent(a_race, "read_exact", authorized=False)[:2],
            (404, "not_found"),
        )
        a_expired = next(s for s in a_paths if s.winner == "closed_expired" and s.switched and s.todo_closed)
        self.assertEqual(
            replay_path(
                agent_ceiling,
                agent_ceiling.State(),
                a_paths[a_expired] + (("reject late approval", "B"),),
            ),
            a_expired,
        )
        self.assertEqual(
            agent_ceiling.dispatch_terminal_intent(a_expired, "approve", device="B")[:2],
            (409, "agent_request_terminal_closed"),
        )

        # 4. uaa_mls_race: dual-capped liveness (<25,000ms parent cert < 30,000ms window), concurrent depth=2
        # parent + root revocations observed by G blocking welcome while preserving historical replay.
        u_paths = explore(uaa_mls_race.State(), uaa_mls_race.edges, uaa_mls_race.check)
        self.assertIn("overlong chain attestation", dict(uaa_mls_race.edges(uaa_mls_race.State(now=25_000))))
        u_race = next(
            s for s in u_paths if s.parent_known and s.root_known and s.accepted and not s.welcome
        )
        self.assertEqual(
            replay_path(uaa_mls_race, uaa_mls_race.State(), u_paths[u_race] + ("replay accepted",)),
            u_race,
        )

        # 5. handoff_inflight: <120,000ms inherited stop deadline across G0 -> G1 handoff vs policy_revoked
        # precedence over 120,000ms timeout.
        h_paths = explore(handoff_inflight.State(), handoff_inflight.edges, handoff_inflight.check)
        paused = replay_path(handoff_inflight, handoff_inflight.State(), ("stop", "sync disconnect"))
        self.assertNotIn("ready", dict(handoff_inflight.edges(paused)))
        self.assertEqual(replay_path(handoff_inflight, paused, (("tick", 120000), "expire")).stage, "failed")
        h_ready = next(s for s in h_paths if s.transferred and s.stage == "ready" and s.now == 119_999)
        self.assertEqual(replay_path(handoff_inflight, handoff_inflight.State(), h_paths[h_ready]), h_ready)
        h_timeout = next(
            s
            for s in h_paths
            if s.transferred and s.stage == "failed" and s.reason == "media_source_unavailable" and s.now == 120_000
        )
        self.assertEqual(replay_path(handoff_inflight, handoff_inflight.State(), h_paths[h_timeout]), h_timeout)
        h_revoked_beats_timeout = next(
            s
            for s in h_paths
            if s.transferred
            and s.stop == 0
            and s.now == 120_000
            and s.revoked
            and s.stage == "failed"
            and s.reason == "policy_revoked"
        )
        self.assertEqual(
            replay_path(handoff_inflight, handoff_inflight.State(), h_paths[h_revoked_beats_timeout]),
            h_revoked_beats_timeout,
        )

        # 6. idempotency_and_ws_slots: MIMI 2-layer retry identity (409 dependency_missing non-occupying,
        # dual valid supplements linearizing to 1 effect, cross-caller & cross-operation isolation) + WS slots.
        i_paths = explore(
            idempotency_and_ws_slots.State(),
            idempotency_and_ws_slots.edges,
            idempotency_and_ws_slots.check,
        )
        self.assertEqual({s.winner for s in i_paths}, {"", "A", "B"})
        self.assertEqual({s.mimi_slot for s in i_paths}, {"", "E1", "E2"})
        i_race = next(
            s
            for s, path in i_paths.items()
            if s.cached == "cleanup"
            and s.slots == ("1008", "1008")
            and s.ws_replaced
            and s.mimi_effects == 1
            and s.mimi_isolated
            and "mimi cross caller" in path
        )
        self.assertEqual(
            replay_path(
                idempotency_and_ws_slots,
                idempotency_and_ws_slots.State(),
                ("mimi missing evidence 409",)
                + i_paths[i_race]
                + (("mimi supplement", "E2"), "mimi conflict 409"),
            ),
            i_race,
        )
        s_pre_isolated = next(s for s in i_paths if s.mimi_effects == 1 and not s.mimi_isolated)
        self.assertTrue(
            replay_path(
                idempotency_and_ws_slots,
                idempotency_and_ws_slots.State(),
                i_paths[s_pre_isolated] + ("mimi cross operation",),
            ).mimi_isolated
        )
        self.assertTrue(any(s.cached == "cleanup" and s.slots == ("1002", "1008") for s in i_paths))

        r_paths = rotation.run()
        for complete in (s for s in r_paths if s.erased):
            self.assertEqual(replay_path(rotation, rotation.State(), r_paths[complete]), complete)
            with self.assertRaises(AssertionError):
                rotation.check(complete, "stale swap", complete._replace(pointer=3))

        for paths in (p_paths, a_paths, u_paths, h_paths, i_paths, r_paths):
            self.assertLess(len(paths), 2000)

    def test_atomicity_and_disconnection_mutants(self):
        for module, mutant in ((uaa_mls_race, "split welcome"),
                               (handoff_inflight, "ready while paused")):
            with self.subTest(mutant=mutant), self.assertRaisesRegex(AssertionError, "counterexample"):
                explore(module.State(), lambda s: module.edges(s, mutant), module.check)

    def test_persisted_handoff_requires_both_authority_sets(self):
        model = handoff_inflight
        source = (("c1", "c2"), ("signer",), ("nonce",))
        self.assertTrue(model.import_matches(source, source))
        for index, mutation in [(1, "lose signer"), (2, "lose nonce")]:
            with self.subTest(mutation=mutation):
                persisted = list(source)
                persisted[index] = ()
                self.assertFalse(model.import_matches(source, persisted))
                paths = explore(model.State(), lambda s, m=mutation: model.edges(s, m), model.check)
                self.assertFalse(any(s.transferred for s in paths))
                self.assertIn("reject incomplete import", dict(model.edges(model.State(), mutation)))


# --- Suite section: test_grant_lineage ---
"""Executable lifetime, graph-order and cache-dependency regressions."""

import copy
import itertools
import json
import re
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

TEST_GRANT_LINEAGE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_GRANT_LINEAGE_ROOT))
from tools.generators.lib.grant_lineage import derive_lineage, moderation_dependency, run_case, signing_did, window_covered


class GrantLineageTest(unittest.TestCase):
    def setUp(self):
        self.root = {"kind": "realm_root", "realm_id": "realm", "authority_event_id": "genesis",
                     "authority_generation": "0"}
        self.actor = {"kind": "account", "account_id": {"principal_id": "alice", "station_id": "station"}}
        self.parent = {"realm_id": "realm", "subject": self.actor, "current": True,
                       "created_position": 2, "authority_depth": 1, "authority_root_ref": self.root}

    def test_parent_order_and_depth_are_checked_without_searching_a_graph(self):
        result = derive_lineage([self.parent], realm_id="realm", issuer=self.actor,
                                current_root=self.root, child_position=3)
        self.assertEqual(result, {"authority_depth": 2, "authority_root_ref": self.root})
        for member, value in (("created_position", 3), ("authority_depth", 4),
                              ("current", False), ("terminal", True)):
            parent = dict(self.parent, **{member: value})
            with self.subTest(member=member), self.assertRaises(ValueError):
                derive_lineage([parent], realm_id="realm", issuer=self.actor,
                               current_root=self.root, child_position=3)

    def test_full_actor_and_current_root_cannot_be_substituted(self):
        for member in ("subject", "authority_root_ref", "realm_id"):
            parent = copy.deepcopy(self.parent)
            if member == "subject":
                parent[member]["account_id"]["station_id"] = "other"
            elif member == "authority_root_ref":
                parent[member]["authority_generation"] = "1"
            else:
                parent[member] = "other-realm"
            with self.subTest(member=member), self.assertRaises(ValueError):
                derive_lineage([parent], realm_id="realm", issuer=self.actor,
                               current_root=self.root, child_position=3)

    def test_multi_parent_has_one_root_and_maximum_static_depth(self):
        parents = [self.parent, dict(self.parent, created_position=3, authority_depth=2)]
        result = derive_lineage(parents, realm_id="realm", issuer=self.actor,
                                current_root=self.root, child_position=4)
        self.assertEqual(result["authority_depth"], 3)
        self.assertEqual(result["authority_root_ref"], self.root)
        self.assertNotIn("authority_root_refs", result)

    def test_root_can_make_a_new_finite_approval_after_the_first_day(self):
        source = {"rights": [["broadcast", "x"]], "windows": [[None, None]]}
        for now in (0, 86400001, 864000000):
            self.assertTrue(window_covered("broadcast", "x", [now, now + 1000], [source],
                                           finite_required=True, committed_at=now))
            self.assertFalse(window_covered("broadcast", "x", [now, now + 86400001], [source],
                                            finite_required=True, committed_at=now))

    def test_finite_parent_is_never_refreshed(self):
        source = {"rights": [["write", "x"]], "windows": [[0, 100]]}
        self.assertTrue(window_covered("write", "x", [10, 100], [source], finite_required=True, committed_at=10))
        self.assertFalse(window_covered("write", "x", [10, 101], [source], finite_required=True, committed_at=10))

    def test_disjoint_windows_and_resource_cross_products_do_not_expand_authority(self):
        source = {"rights": [["write", "x"]], "windows": [[0, 10], [20, 30]]}
        self.assertFalse(window_covered("write", "x", [5, 25], [source], finite_required=True, committed_at=5))
        mixed = [{"rights": [["read", "x"]], "windows": [[0, 100]]},
                 {"rights": [["write", "y"]], "windows": [[0, 100]]}]
        self.assertFalse(window_covered("write", "x", [5, 25], mixed, finite_required=True, committed_at=5))

    def test_true_union_coverage_matches_pointwise_integer_oracle(self):
        intervals = list(itertools.combinations(range(5), 2))
        for windows in itertools.combinations(intervals, 2):
            source = {"rights": [["write", "x"]], "windows": windows}
            for start, end in intervals:
                expected = all(any(lo <= point < hi for lo, hi in windows) for point in range(start, end))
                self.assertEqual(window_covered("write", "x", [start, end], [source],
                                                finite_required=True, committed_at=0), expected)

    def test_unrestricted_chat_is_not_forced_to_renew(self):
        source = {"rights": [["chat", "x"]], "windows": [[None, None]]}
        self.assertTrue(window_covered("chat", "x", [None, None], [source], finite_required=False, committed_at=0))
        self.assertFalse(window_covered("chat", "x", [None, None], [source], finite_required=True, committed_at=0))

    def test_required_deadline_overflow_fails_closed(self):
        source = {"rights": [["write", "x"]], "windows": [[None, None]]}
        self.assertFalse(window_covered("write", "x", [0, 10], [source], finite_required=True,
                                        committed_at=253402300799999))

    def test_cache_dependency_comes_from_semantics_not_a_producer_boolean(self):
        self.assertTrue(moderation_dependency(["ak.moderation.decision"]))
        self.assertTrue(moderation_dependency([], ["moderation_state"]))
        self.assertTrue(moderation_dependency([], (), ["moderation_state"]))
        self.assertFalse(moderation_dependency(["ak.message.create"]))
        with self.assertRaises(ValueError):
            moderation_dependency([], known=False)

    def test_registered_fixture_cases_execute(self):
        path = TEST_GRANT_LINEAGE_ROOT / "spec/v1/artifacts/fixtures/grant-lineage-lifetime-fixture.json"
        fixture = json.loads(path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(fixture["cases"]), 12)
        path_names = {case["case_id"] for case in fixture["cases"] if case["operation"] == "authority_path"}
        self.assertTrue({"path_exact", "path_swapped", "path_omitted_hop", "path_joint_all_match",
                         "path_joint_one_mismatch", "path_missing_contribution"} <= path_names)
        for case in fixture["cases"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(run_case(case, fixture["path_basis"]), case["expected"])

    def test_project_verified_actor_to_issuing_principal(self):
        self.assertEqual(signing_did(self.actor), "alice")
        service = {"kind": "service", "service_id": "service"}
        realm_actor = {"kind": "realm", "realm_actor_id": {"realm_id": "realm", "principal_id": "bot"}}
        self.assertEqual(signing_did(service), "service")
        self.assertEqual(signing_did(realm_actor), "bot")

    def test_wire_schema_uses_single_root_and_rejects_producer_hint(self):
        schemas = TEST_GRANT_LINEAGE_ROOT / "spec/v1/artifacts/schemas"
        documents = [json.loads(path.read_text(encoding="utf-8")) for path in schemas.glob("*.schema.json")]
        registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in documents if "$id" in d)
        grant = json.loads((schemas / "capability-grant.schema.json").read_text(encoding="utf-8"))
        self.assertIn("authority_root_ref", grant["required"])
        self.assertNotIn("authority_root_refs", grant["properties"])
        self.assertNotIn("depends_on_moderation_state", json.dumps(grant))
        constraint = json.loads((schemas / "grant-constraint.schema.json").read_text(encoding="utf-8"))
        validator = Draft202012Validator(constraint, registry=registry)
        ordinary = {"constraint_kind": "temporal", "effect": "allow", "expires_at": "2026-11-14T23:00:00.000Z"}
        self.assertTrue(validator.is_valid(ordinary))
        self.assertFalse(validator.is_valid(dict(ordinary, depends_on_moderation_state=True)))

    def test_materialized_owned_root_cannot_be_relabelled_as_realm_control(self):
        schemas = TEST_GRANT_LINEAGE_ROOT / "spec/v1/artifacts/schemas"
        documents = [json.loads(path.read_text(encoding="utf-8")) for path in schemas.glob("*.schema.json")]
        registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in documents if "$id" in d)
        schema = json.loads((schemas / "capability-grant.schema.json").read_text(encoding="utf-8"))
        validator = Draft202012Validator(schema, registry=registry)
        prose = (TEST_GRANT_LINEAGE_ROOT / "spec/v1/zh/authz/capabilities.md").read_text(encoding="utf-8")
        sample = json.loads(re.search(r"```json schema=schemas/capability-grant.schema.json\n(.*?)\n```", prose, re.S)[1])
        validator.validate(sample)
        owned = {"kind": "owned_agent", "realm_id": sample["realm_id"],
                 "controller_account_id": sample["issuer_actor_id"]["account_id"],
                 "controller_join_event_id": sample["issuer_authority_refs"][0]["authority_event_id"],
                 "agent_join_event_id": sample["issuer_authority_refs"][0]["authority_event_id"]}
        ordinary_root = copy.deepcopy(sample["authority_root_ref"])
        sample["issuer_authority_refs"] = [owned]
        sample["authority_root_ref"] = owned
        sample["constraints"].append({"constraint_kind": "authority_control", "effect": "allow",
                                      "max_authority_depth": 0, "authority_regrant_allowed": False})
        validator.validate(sample)
        self.assertFalse(validator.is_valid(dict(sample, authority_root_ref=ordinary_root)))
        self.assertFalse(validator.is_valid(dict(sample, authority_depth=2)))


# --- Suite section: test_policy_action_family_contract ---
"""The two namespaces `ak.policy.action` writes, and why they stay apart.

`models/governance-objects.md` section 3.4 registers one current state,
`policy_action`, behind a payload whose top level is a closed XOR over
`policy_id` and `action_id`. That XOR is TWO subject spaces, not one coalesced
subject, and v1's selector grammar has no `coalesce` kind and no literal
constant inside a `composite` -- so the only way to register it is two writes
under complementary conditions with the branch tag carried explicitly in the
result schema. Each of those pieces is load-bearing and none of them is
implied by the generic write-contract gates: `check_result_write_contracts`
closes the per-row grammar, `check_result_write_target_uniqueness` admits the
pair because the conditions are disjoint, and neither one can tell whether the
branches still name different things.
"""


import json
import sys
import unittest
from pathlib import Path

TEST_POLICY_ACTION_FAMILY_CONTRACT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_POLICY_ACTION_FAMILY_CONTRACT_ROOT))

from tools.artifact_lint import proof_context_schemas as gate
from tools.artifact_lint.foundation import complementary_conditions

ARTIFACTS = gate.ARTIFACTS
KIND = "ak.policy.action"
TEST_POLICY_ACTION_FAMILY_CONTRACT_FAMILY = "policy_action"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class PolicyActionFamilyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = _load(gate.EVENT_KIND_REGISTRY)
        cls.results = _load(ARTIFACTS / "schemas" / "current-state.schema.json")
        cls.payloads = _load(ARTIFACTS / "schemas" / "event-payload.schema.json")
        cls.row = next(
            row
            for row in cls.registry["event_kinds"]
            if row["event_kind"] == KIND
        )

    # ---- the pair -------------------------------------------------------

    def test_the_kind_registers_exactly_the_two_branches(self) -> None:
        writes = self.row["state_writes"]
        self.assertEqual([write["state_family"] for write in writes], [TEST_POLICY_ACTION_FAMILY_CONTRACT_FAMILY] * 2)

    def test_the_branches_are_disjoint_by_construction(self) -> None:
        """Not merely different conditions -- provably exclusive ones.

        `check_result_write_target_uniqueness` admits two writes on one family
        only for an atomic keyed-set remove-then-add or a pair
        `complementary_conditions` can prove can never both fire. This pair is
        the second kind, and a condition pair that merely looks different would
        be two writes racing on one result.
        """
        left, right = (write["condition"] for write in self.row["state_writes"])
        self.assertTrue(
            complementary_conditions(left, right),
            f"{left} and {right} are not provably disjoint",
        )
        self.assertEqual({left["field"], right["field"]}, {"payload.policy_id"})

    def test_the_policy_ref_key_includes_the_action(self) -> None:
        """One Policy document may configure several actions.

        Keying this branch on `policy_id` alone would make configuring a second
        action of the same document overwrite the first, silently and with every
        gate green: the row would still be grammatical, the schema would still
        validate, and the loss would only show up as a configuration that
        stopped existing.
        """
        write = next(
            write
            for write in self.row["state_writes"]
            if write["condition"]["kind"] == "field_present"
        )
        self.assertEqual(
            write["state_selector"]["components"],
            ["payload.policy_id", "payload.value.action"],
        )

    def test_the_realm_action_key_hangs_off_no_policy(self) -> None:
        write = next(
            write
            for write in self.row["state_writes"]
            if write["condition"]["kind"] == "field_absent"
        )
        self.assertEqual(write["state_selector"]["components"], ["payload.policy_action_name"])

    def test_both_branches_replace_the_whole_value(self) -> None:
        for write in self.row["state_writes"]:
            self.assertEqual(write["state_projection"]["kind"], "set")
            self.assertEqual(write["state_projection"]["value"], {"field": "payload.value"})

    # ---- the tag --------------------------------------------------------

    def test_the_selector_carries_the_branch_tag(self) -> None:
        """Without the tag the two key spaces would be an untagged coalesce.

        `(policy_id, action)` and `(action_id)` have different arities today, so
        a reader might call the tag redundant. It is not: the tag is what makes
        the two spaces distinguishable as a matter of contract rather than as an
        accident of the members that happen to be registered.
        """
        selector = self.results["$defs"]["current_policy_action"]["properties"]["selector"]
        self.assertIn("target_kind", selector["required"])
        self.assertEqual(
            selector["properties"]["target_kind"]["enum"], ["policy_ref", "realm_action"]
        )
        self.assertFalse(selector["additionalProperties"])

    def test_neither_branch_admits_the_other_branch_members(self) -> None:
        selector = self.results["$defs"]["current_policy_action"]["properties"]["selector"]
        branches = {
            option["properties"]["target_kind"]["const"]: option
            for option in selector["oneOf"]
        }
        self.assertEqual(set(branches), {"policy_ref", "realm_action"})
        self.assertEqual(branches["policy_ref"]["required"], ["policy_id", "action"])
        self.assertEqual(branches["policy_ref"]["not"], {"required": ["policy_action_name"]})
        self.assertEqual(branches["realm_action"]["required"], ["policy_action_name"])
        self.assertEqual(
            branches["realm_action"]["not"],
            {"anyOf": [{"required": ["policy_id"]}, {"required": ["action"]}]},
        )

    def test_the_value_is_the_payload_value_verbatim(self) -> None:
        """A second copy of the closed value would be a second truth."""
        self.assertEqual(
            self.results["$defs"]["policy_action_value"]["$ref"],
            "./event-payload.schema.json#/$defs/policy_action_state_payload/properties/value",
        )

    def test_rule_id_stays_a_document_local_symbol(self) -> None:
        """The deletion did not delete rules -- it deleted a subject claim.

        `PolicyRule.rule_id` still exists inside `policy.schema.json`; what it
        never did was name a result, which is why one rule is not its own
        Event kind.
        """
        policy = _load(ARTIFACTS / "schemas" / "policy.schema.json")
        self.assertIn("rule_key", policy["$defs"]["policy_rule"]["properties"])


# --- Suite section: test_session_grant_kat ---
import base64
import copy
import hashlib
import json
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

TEST_SESSION_GRANT_KAT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_SESSION_GRANT_KAT_ROOT))

import tools.checks.check_contact_round_kat as checker
from tools.checks.check_contact_round_kat import REQUIRED_CASES, validator
from tools.generators.lib.session_grant_reference import (
    GrantError, IssuerLedger, ath, canonical_public_jwk, credential_digest, grant_ref,
    jcs_text, jwk_thumbprint, secret_from_random, sign_dpop, strict_base64url,
    validate_id, validate_metadata, validate_ref, validate_secret, verify_dpop,
)


class SessionGrantKatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture = checker.load_json(checker.FIXTURE_PATH)
        cls.contract = checker.load_json(checker.CONTRACT_PATH)
        cls.schema = checker.load_json(checker.CLAIMS_SCHEMA_PATH)
        cls.common = checker.load_json(checker.COMMON_IDS_PATH)
        cls.vectors = {row["name"]: row for row in cls.fixture["accepted_vectors"]}
        cls.now = "2026-08-08T12:00:00.000Z"

    def _check(self, fixture=None, contract=None, schema=None, common=None):
        return checker.check_documents(
            copy.deepcopy(self.fixture if fixture is None else fixture),
            copy.deepcopy(self.contract if contract is None else contract),
            copy.deepcopy(self.schema if schema is None else schema),
            copy.deepcopy(self.common if common is None else common),
        )

    def _issue(self, ledger=None, name="issuer_a_standard", request_id="request-1"):
        ledger = ledger or IssuerLedger()
        row = self.vectors[name]
        outcome = ledger.issue(copy.deepcopy(row["metadata"]), request_id,
                               {"request_id": request_id, "audience_id": row["metadata"]["audience_id"]},
                               self.now, holder_current=True,
                               random_source=lambda size: bytes.fromhex(row["random_bytes_hex"]))
        return ledger, outcome

    def _refresh(self, ledger, intent=None, successor=None, current=True):
        predecessor = self.vectors["issuer_a_standard"]
        next_row = self.vectors["refresh_successor"]
        return ledger.refresh(predecessor["metadata"]["issuer_id"], predecessor["session_grant"],
                              copy.deepcopy(next_row["metadata"] if successor is None else successor),
                              {"purpose": "refresh"} if intent is None else intent, self.now,
                              holder_current=current,
                              random_source=lambda size: bytes.fromhex(next_row["random_bytes_hex"]))

    def _dpop(self, **changes):
        row = self.fixture["dpop_kat"]
        args = {
            "seed": bytes.fromhex(row["public_test_seed_hex"]), "secret": row["session_grant"],
            "method": row["method"], "uri": row["uri"], "issued": row["iat"],
            "jti": row["jti"], "nonce": row["nonce"],
        }
        args.update(changes)
        return sign_dpop(**args)

    def _verify_dpop(self, proof=None, **changes):
        row = self.fixture["dpop_kat"]
        args = {"proof": row["proof_jwt"] if proof is None else proof,
                "secret": row["session_grant"], "metadata": copy.deepcopy(self.vectors["issuer_a_standard"]["metadata"]),
                "method": row["method"], "uri": row["uri"], "now": row["iat"], "seen": set(), "nonce": row["nonce"]}
        args.update(changes)
        verify_dpop(**args)

    def test_repository_fixture_and_actual_contract_are_reproducible(self):
        self.assertEqual(self._check(), [])
        self.assertEqual(checker.check_agent_initial_proof(), [])

    def test_issuer_contract_requires_allocated_identity_and_exact_secret(self):
        changed = copy.deepcopy(self.contract)
        changed["id_kind_registry"]["issuer_record_identity_contract"]["secret_bytes"] = 16
        self.assertTrue(any("secret_bytes" in error for error in self._check(contract=changed)))

    def test_content_addressed_identity_contract_is_rejected(self):
        changed = copy.deepcopy(self.contract)
        row = next(row for row in changed["id_kind_registry"]["id_kinds"] if row["kind"] == "session_grant")
        row["id_form"] = "suite_tagged_full_digest"
        self.assertTrue(any("issuer-allocated" in error for error in self._check(contract=changed)))

    def test_secret_is_exact_32_octets_without_a_header(self):
        row = self.vectors["issuer_a_standard"]
        self.assertEqual(secret_from_random(bytes.fromhex(row["random_bytes_hex"])), row["session_grant"])
        self.assertEqual(len(row["session_grant"]), 43)
        self.assertEqual(len(strict_base64url(row["session_grant"], 32)), 32)
        for size in (0, 16, 31, 33):
            with self.subTest(size=size), self.assertRaises(GrantError):
                secret_from_random(bytes(size))

    def test_secret_padding_and_nonzero_pad_bits_are_rejected(self):
        secret = self.vectors["issuer_a_standard"]["session_grant"]
        self.assertTrue(secret.endswith("8"))
        for invalid in (secret + "=", secret[:-1] + "9", secret[:-1], " " + secret, "jwt.header.signature"):
            with self.subTest(invalid=invalid), self.assertRaises(GrantError):
                validate_secret(invalid)

    def test_explicit_entropy_output_drift_is_detected(self):
        changed = copy.deepcopy(self.fixture)
        changed["accepted_vectors"][0]["random_bytes_hex"] = "ff" * 32
        errors = self._check(fixture=changed)
        self.assertTrue(any("session_grant mismatch" in error for error in errors))
        self.assertTrue(any("credential_digest mismatch" in error for error in errors))
        self.assertTrue(any("dpop_ath mismatch" in error for error in errors))

    def test_metadata_is_not_an_id_derivation_input(self):
        left = self.vectors["issuer_a_standard"]
        right = self.vectors["issuer_b_same_record_id"]
        self.assertEqual(left["metadata"]["id"], right["metadata"]["id"])
        self.assertNotEqual(left["session_grant_ref"], right["session_grant_ref"])
        self.assertNotEqual(left["session_grant"], right["session_grant"])
        validate_id(left["metadata"]["id"])

    def test_uuidv7_and_full_portable_ref_are_required(self):
        good = self.vectors["issuer_a_standard"]["session_grant_ref"]
        self.assertEqual(validate_ref(good), (good["issuer_id"], good["id"]))
        for invalid in (good["id"], {"id": good["id"]}, {**good, "session_grant": "secret"}):
            with self.subTest(invalid=invalid), self.assertRaises(GrantError):
                validate_ref(invalid)
        with self.assertRaises(GrantError):
            validate_id("ak:session_grant:" + "A" * 44)
        with self.assertRaises(GrantError):
            validate_id(good["id"].replace("-7000-", "-4000-"))

    def test_canonical_metadata_bytes_drift_is_detected(self):
        changed = copy.deepcopy(self.fixture)
        changed["accepted_vectors"][0]["canonical_metadata_utf8"] += " "
        self.assertTrue(any("canonical_metadata_utf8 mismatch" in error for error in self._check(fixture=changed)))

    def test_ascii_credential_hash_is_not_decoded_random_hash(self):
        secret = self.vectors["issuer_a_standard"]["session_grant"]
        self.assertEqual(credential_digest(secret), "sha256:" + hashlib.sha256(secret.encode("ascii")).hexdigest())
        wrong = base64.urlsafe_b64encode(hashlib.sha256(strict_base64url(secret, 32)).digest()).rstrip(b"=").decode()
        self.assertNotEqual(ath(secret), wrong)

    def test_public_jwk_inputs_normalize_to_one_key(self):
        expected = self.fixture["canonical_public_jwk"]
        for value in self.fixture["equivalent_non_canonical_jwk_inputs"]:
            _, canonical = canonical_public_jwk(value)
            self.assertEqual(canonical, expected)
            self.assertEqual(jwk_thumbprint(value), jwk_thumbprint(expected))

    def test_private_or_symmetric_jwk_and_changed_key_are_rejected(self):
        changed = json.loads(self.fixture["canonical_public_jwk"])
        changed["d"] = "A" * 43
        with self.assertRaisesRegex(GrantError, "private_or_symmetric"):
            canonical_public_jwk(jcs_text(changed))
        metadata = copy.deepcopy(self.vectors["issuer_a_standard"]["metadata"])
        metadata["cnf_jkt"] = "A" * 43
        with self.assertRaisesRegex(GrantError, "holder_thumbprint"):
            validate_metadata(metadata)

    def test_metadata_schema_is_closed_and_all_classes_have_positive_vectors(self):
        check = validator("schemas/service-operation-dtos.schema.json#/$defs/SessionGrantMetadata", self.schema, self.common)
        for row in self.fixture["accepted_vectors"]:
            with self.subTest(name=row["name"]):
                self.assertEqual(list(check.iter_errors(row["metadata"])), [])
        for field in ("holder_binding", "cnf_jkt", "account_id", "not_before", "session_chain_handle"):
            changed = copy.deepcopy(self.vectors["issuer_a_standard"]["metadata"])
            changed.pop(field)
            self.assertFalse(check.is_valid(changed), field)
        changed = copy.deepcopy(self.vectors["issuer_a_standard"]["metadata"])
        changed["unregistered"] = True
        self.assertFalse(check.is_valid(changed))

    def test_class_and_holder_xor_are_enforced_by_real_schema(self):
        check = validator("schemas/service-operation-dtos.schema.json#/$defs/SessionGrantMetadata", self.schema, self.common)
        for case in self.fixture["credential_binding_negative_cases"]:
            with self.subTest(case=case["name"]):
                changed = copy.deepcopy(self.vectors[case["base_vector"]]["metadata"])
                for field in case.get("omit", []):
                    changed.pop(field, None)
                changed.update(case.get("set", {}))
                self.assertFalse(check.is_valid(changed))

    def test_agent_resource_ceiling_remains_complete_and_closed(self):
        check = validator("schemas/service-operation-dtos.schema.json#/$defs/SessionGrantMetadata", self.schema, self.common)
        agent = self.vectors["agent_runtime"]["metadata"]
        for field in agent["scope_details"]:
            for replacement in ("missing", None):
                with self.subTest(field=field, replacement=replacement):
                    changed = copy.deepcopy(agent)
                    if replacement == "missing":
                        changed["scope_details"].pop(field)
                    else:
                        changed["scope_details"][field] = replacement
                    self.assertFalse(check.is_valid(changed))
        for field in ("resources", "constraints"):
            changed = copy.deepcopy(agent)
            changed["scope_details"][field]["unregistered"] = []
            self.assertFalse(check.is_valid(changed))

    def test_ledger_fixture_executes_all_replay_and_refresh_cases(self):
        self.assertEqual(checker.run_ledger_cases(self.fixture), [])
        self.assertTrue(REQUIRED_CASES <= {case["name"] for case in self.fixture["ledger_cases"]})

    def test_removing_required_executable_case_fails_coverage(self):
        changed = copy.deepcopy(self.fixture)
        changed["ledger_cases"] = changed["ledger_cases"][1:]
        self.assertTrue(any("every required" in error for error in checker.run_ledger_cases(changed)))

    def test_random_token_shape_does_not_grant_authority(self):
        ledger, _ = self._issue()
        row = self.vectors["issuer_a_standard"]
        unknown = secret_from_random(bytes([255]) * 32)
        with self.assertRaisesRegex(GrantError, "not_found"):
            ledger.introspect(row["metadata"]["issuer_id"], unknown, row["metadata"]["audience_id"], self.now)

    def test_id_only_status_cannot_be_used_as_exact_credential(self):
        ledger, outcome = self._issue()
        self.assertEqual(ledger.management_status(outcome["session_grant_ref"], self.now), "active")
        with self.assertRaisesRegex(GrantError, "invalid_session_grant_secret"):
            ledger.introspect(outcome["metadata"]["issuer_id"], outcome["metadata"]["id"], outcome["metadata"]["audience_id"], self.now)

    def test_metadata_copy_cannot_mutate_frozen_issuer_record(self):
        ledger, outcome = self._issue()
        row = self.vectors["issuer_a_standard"]
        outcome["metadata"]["scopes"].append("ak.forbidden")
        actual = ledger.introspect(row["metadata"]["issuer_id"], row["session_grant"], row["metadata"]["audience_id"], self.now)
        self.assertEqual(actual, row["metadata"])

    def test_concurrent_issue_allocates_once_and_returns_one_exact_outcome(self):
        ledger = IssuerLedger()
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(lambda _: self._issue(ledger)[1], range(16)))
        self.assertTrue(all(outcome == outcomes[0] for outcome in outcomes))
        self.assertEqual(len(ledger.records), 1)
        self.assertEqual(ledger.draws, 1)

    def test_concurrent_refresh_has_one_successor(self):
        ledger, _ = self._issue()
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(lambda _: self._refresh(ledger), range(16)))
        self.assertTrue(all(outcome == outcomes[0] for outcome in outcomes))
        self.assertEqual(len(ledger.records), 2)
        self.assertEqual(ledger.draws, 2)

    def test_changed_refresh_intent_cannot_fork_after_first_commit(self):
        ledger, _ = self._issue()
        self._refresh(ledger)
        with self.assertRaisesRegex(GrantError, "grant_already_consumed"):
            self._refresh(ledger, {"purpose": "different"})
        self.assertEqual(len(ledger.records), 2)

    def test_refresh_cannot_widen_or_change_endpoint(self):
        for field, value in (("scopes", ["ak.forbidden"]), ("session_chain_handle", "another-chain"),
                             ("account_id", {"principal_id": "ak:did_core:webvh:other", "station_id": "ak:did_core:webvh:otherstation"})):
            with self.subTest(field=field):
                ledger, _ = self._issue()
                successor = copy.deepcopy(self.vectors["refresh_successor"]["metadata"])
                successor[field] = value
                with self.assertRaisesRegex(GrantError, "refresh_ceiling_changed"):
                    self._refresh(ledger, successor=successor)
                self.assertEqual(len(ledger.records), 1)

    def test_failed_current_holder_does_not_allocate(self):
        ledger = IssuerLedger()
        row = self.vectors["issuer_a_standard"]
        with self.assertRaisesRegex(GrantError, "unauthenticated"):
            ledger.issue(row["metadata"], "new", {}, self.now, holder_current=False)
        self.assertEqual(len(ledger.records), 0)
        self.assertEqual(ledger.draws, 0)

    def test_revoke_is_idempotent_and_does_not_mutate_metadata(self):
        ledger, outcome = self._issue()
        ledger.revoke(outcome["session_grant_ref"], caller_current=True)
        snapshot = ledger.export()
        ledger.revoke(outcome["session_grant_ref"], caller_current=True)
        self.assertEqual(ledger.export(), snapshot)

    def test_restore_retains_byte_exact_secret_and_outcome(self):
        ledger, outcome = self._issue()
        restored = IssuerLedger.restore(json.loads(json.dumps(ledger.export())))
        _, replay = self._issue(restored)
        self.assertEqual(replay, outcome)
        self.assertEqual(restored.draws, 1)

    def test_dpop_golden_signature_verifies_without_credential_jwt(self):
        self.assertEqual(self._dpop(), self.fixture["dpop_kat"]["proof_jwt"])
        self._verify_dpop()
        header_segment = self._dpop().split(".")[0]
        header = json.loads(base64.urlsafe_b64decode(header_segment + "=" * (-len(header_segment) % 4)))
        registry = checker.load_json(checker.ARTIFACTS / "registry/signature-alg-registry.json")
        algorithm = next(row for row in registry["algorithms"]
                         if row["canonical_id"] == "Ed25519" and row["status"] == "active")
        self.assertEqual(header["alg"], algorithm["jose_algorithm"])

    def _dpop_with_resigned_algorithm(self, algorithm):
        header, payload, _ = self._dpop().split(".")
        header = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
        header["alg"] = algorithm
        encoded = base64.urlsafe_b64encode(jcs_text(header).encode()).rstrip(b"=").decode("ascii")
        signing_input = (encoded + "." + payload).encode("ascii")
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.fixture["dpop_kat"]["public_test_seed_hex"]))
        signature = base64.urlsafe_b64encode(key.sign(signing_input)).rstrip(b"=").decode("ascii")
        return signing_input.decode("ascii") + "." + signature

    def test_dpop_rejects_resigned_alias_reserved_and_wrong_algorithms(self):
        for algorithm in ("EdDSA", "ES256", "none", "ML-DSA-65"):
            with self.subTest(algorithm=algorithm), self.assertRaisesRegex(GrantError, "invalid_dpop_header"):
                self._verify_dpop(proof=self._dpop_with_resigned_algorithm(algorithm))
        changed = copy.deepcopy(self.fixture)
        changed["dpop_kat"]["proof_jwt"] = self._dpop_with_resigned_algorithm("EdDSA")
        self.assertIn("DPoP positive: invalid_dpop_header", self._check(fixture=changed))

    def test_dpop_active_algorithm_still_requires_the_real_signature(self):
        header, payload, signature = self._dpop().split(".")
        changed = bytearray(strict_base64url(signature, 64))
        changed[0] ^= 1
        signature = base64.urlsafe_b64encode(changed).rstrip(b"=").decode("ascii")
        with self.assertRaisesRegex(GrantError, "invalid_dpop_signature"):
            self._verify_dpop(proof=header + "." + payload + "." + signature)

    def test_dpop_wrong_secret_method_uri_nonce_and_key_fail(self):
        for kwargs, reason in (({"secret": secret_from_random(bytes([99]) * 32)}, "ath"),
                               ({"method": "POST"}, "target"), ({"uri": "https://other.example/_arkret/self/account"}, "target"),
                               ({"nonce": "other"}, "nonce")):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(GrantError, reason):
                self._verify_dpop(**kwargs)
        with self.assertRaisesRegex(GrantError, "thumbprint"):
            self._verify_dpop(proof=self._dpop(seed=bytes([9]) * 32))

    def test_dpop_freshness_boundaries_and_replay_are_independent(self):
        row = self.fixture["dpop_kat"]
        for offset in (-30, 30):
            self._verify_dpop(now=row["iat"] + offset)
        for offset in (-31, 31):
            with self.assertRaisesRegex(GrantError, "freshness"):
                self._verify_dpop(now=row["iat"] + offset)
        seen = set()
        self._verify_dpop(seen=seen)
        with self.assertRaisesRegex(GrantError, "dpop_replay"):
            self._verify_dpop(seen=seen)

    def test_accepted_device_signature_binds_intent_and_new_holder(self):
        row = self.fixture["accepted_device_possession"]
        unsigned = copy.deepcopy(row["proof"])
        signature = strict_base64url(unsigned.pop("signature"), 64)
        key = Ed25519PublicKey.from_public_bytes(strict_base64url(row["public_key_b64u"], 32))
        for field, value in (("holder_jkt", "A" * 43), ("purpose", "recovery_completion_grant_issue"),
                             ("session_intent_digest", "sha256:" + "0" * 64), ("account_handoff_grant_digest", "sha256:" + "0" * 64)):
            changed = dict(unsigned, **{field: value})
            with self.subTest(field=field), self.assertRaises(InvalidSignature):
                key.verify(signature, (changed["context"] + "\n" + jcs_text(changed)).encode())

    def test_jcs_retains_utf16_order_and_rejects_unsupported_numbers(self):
        self.assertEqual(jcs_text({"\ue000": 1, "\U00010000": 2}), '{"\U00010000":2,"\ue000":1}')
        for value in (1.0, 9_007_199_254_740_992):
            with self.assertRaises(ValueError):
                jcs_text(value)


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
