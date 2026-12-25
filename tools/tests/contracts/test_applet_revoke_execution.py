"""Exercise the atomic Applet lifecycle decision matrix and receipt schema."""
import hashlib
import json
import sys
import unittest
from tools.artifact_lint.fixtures import (
    ARTIFACTS, Lint, check_applet_revoke_atomic_contract, check_json_instance_against_schema,
)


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


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
