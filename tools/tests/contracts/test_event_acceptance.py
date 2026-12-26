from __future__ import annotations

import sys
import unittest


# --- Suite section: authority_mutations ---
"""Revoke an independently resolved row without changing the signed candidate."""
import copy


def mutations(event, cut):
    yield "revoked_method", dict(cut, revoked_methods=[event["producer_proof"]["verification_method"]])
    yield "stale_generation", dict(cut, current_generation=cut["current_generation"] + 1)
    yield "other_stream", dict(cut, stream={"kind": "other"})
    yield "wrong_signer", dict(cut, key=dict(cut["key"], holder={"kind": "other"}))
    yield "expired_key", dict(cut, key=dict(cut["key"], valid_until=cut["committed_at"]))
    for name, target in cut.get("resources", {}).items():
        for field in ("value", "scope"):
            rows = dict(cut["resources"])
            rows[name] = dict(target, **{field: {}})
            yield f"{name}_{field}", dict(cut, resources=rows)
    if "ancestors" in cut:
        yield "cycle", dict(cut, ancestors=cut["ancestors"] + [event["payload"]["space_id"]])
    if "delegation" in cut:
        for field, value in (("controller", {}), ("ref", None), ("state", "revoked"), ("operations", [])):
            yield field, dict(cut, delegation=dict(cut["delegation"], **{field: value}))
    if "grants" in cut:
        grant, = cut["grants"]
        yield "missing_grant", dict(cut, grants=[])
        yield "revoked_grant", dict(cut, revocations=[grant["grant_id"]])
        yield "deny_overrides", dict(cut, denied_actions=grant["actions"])
        for field, value in (("subject", {}), ("scope", {}), ("actions", ["ak.realm.owner"]),
                             ("issuer", "different"), ("issuer_generation", 0),
                             ("expires_at", cut["committed_at"]), ("not_before", "2030-01-01T00:00:00Z")):
            yield field, dict(cut, grants=[dict(grant, **{field: value})])
        for name in grant["constraints"]:
            missing = copy.deepcopy(grant)
            del missing["constraints"][name]
            yield "missing_" + name, dict(cut, grants=[missing])
            missing["constraints"][name] = []
            yield "wrong_" + name, dict(cut, grants=[missing])
    if "source" in cut:
        for field, value in (("subject", {}), ("state", "revoked"), ("scope", {}),
                             ("operations", []), ("class", "other")):
            yield field, dict(cut, source=dict(cut["source"], **{field: value}))
    for field, value in {
        "controller_method": "other", "service_document": {}, "registration_ref": "other", "live_invite": True,
        "encryption_group": "other", "encryption_epoch": "-1", "schedule": [], "author": {}, "redacted": True, "creation_context": {},
        "context": {}, "context_revision": -1,
        "pcr_cut": {}, "policy_revision": -1, "allocated_pcr": "other", "foci": [], "call_ended": True,
        "open_call": True, "tombstoned": True, "board_lists": [], "registration_epoch": "different",
        "destination_state": "active", "policy_scope": "foreign", "transaction": {}, "pending_recovery": {},
        "authority_root": {}, "controller_actor": {}, "regrant_actions": [], "registered_applet": "stale",
        "grant_subject": {}, "device_owner": {}, "signing_device": "other", "active_devices": [],
        "runtime_key": {}, "creator": {}, "group_exists": True, "recipient": {}, "hpke": "other",
        "history_cut": None, "recording_service": {}, "recording_allowed": False,
        "pin_scope": {}, "pinned": not cut.get("pinned"), "reacted": not cut.get("reacted"),
        "record_owner": {},
        "archived": not cut.get("archived"), "parent": "other", "card_count": -1, "commit_id": "other",
        "list_snapshot_digest": "stale", "agent_status": "deactivated", "parent_active": False,
        "previous": not cut.get("previous"), "generation": -1, "prior_membership": "ban",
        "join_rule": "closed", "purpose": "direct_conversation", "manager_status": "retired",
        "managed_actor": {}, "pending": "reset", "status_gates": ["retired"], "recovery_enabled": False,
        "group_head": None, "key_access_revision": "-1", "consumed": True, "anchor_key": None,
        "session_state": "pending", "device": None, "intent": None, "route": "unrelated",
        "lifecycle": "deactivated", "controller": {}, "agent_id": "other", "interaction_commit": "stale",
        "admission_generation": "-1", "audience": None, "bound_pair": "other",
        "founding_unit_digest": "other", "trust_domain_id": "other", "pcr_owner": {},
    }.items():
        if field in cut:
            yield field, dict(cut, **{field: value})
    if "link" in cut:
        yield "link_limit", dict(cut, link=dict(cut["link"], used=cut["link"]["max_use_count"]))
        yield "link_expiry", dict(cut, link=dict(cut["link"], expires_at=cut["committed_at"]))
    if "used_nonces" in cut:
        yield "nonce", dict(cut, used_nonces=[event["payload"]["approval_nonce"]])
        yield "expiry", dict(cut, committed_at="2026-09-24T10:00:00.001Z")
    if "revoked_devices" in cut:
        yield "device_revocation", dict(cut, revoked_devices=[cut["key"]["method"].split("#")[1]])
    if "occupied_slugs" in cut:
        yield "occupied", dict(cut, occupied_slugs=[event["payload"]["agent_slug"]])
    if "organization" in cut:
        for field, value in (("active", False), ("controls", []), ("relationships", []), ("method", "other")):
            yield field, dict(cut, organization=dict(cut["organization"], **{field: value}))
    if "invitation" in cut:
        yield "invite", dict(cut, invitation=dict(cut["invitation"], state="revoked"))
    if event["kind"] in ("ak.mls.history_request", "ak.mls.history_grant",
                         "ak.realm_invite_link.create"):
        yield "expired", dict(cut, committed_at=event["payload"]["expires_at"])
    for container in ("recovery", "proposal", "joins", "edge", "contact"):
        for key in cut.get(container, {}):
            yield key, dict(cut, **{container: dict(cut[container], **{key: -1 if key == "revision" else "different"})})


# --- Suite section: event_authority ---
"""Bounded authorization model over trusted current-state rows, not caller assertions.

The cut is independent test input. Storage authenticity, DID resolution, grant
issuance and native MLS parsing are outside this model. It checks candidate
selection, not just the label of the branch selected by the Event schema.
"""
import hashlib
import json
from datetime import datetime
from functools import cache
from pathlib import Path

if __package__ in (None, ""):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from tools.generators.lib.native_proof import Ed25519PublicKey

from tools.generators.lib.content_history import unb64
from tools.generators.lib.transcript import canonical, context_preimage, preimage

ROOT = Path(__file__).resolve().parents[3]


@cache
def snapshots():
    return json.loads((ROOT / "tools/data/event-authority-cuts.json").read_text(encoding="utf8"))


@cache
def actions():
    path = ROOT / "spec/v1/artifacts/registry/capability-action-registry.json"
    return {row["action"]: row for row in json.loads(path.read_text(encoding="utf8"))["actions"]}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


# Only these non-identical mappings occur on the exercised request branches.
# In particular, targeting the same Event does not make sibling actions fungible.
ACTION = {
    "ak.call.create": "ak.call.join", "ak.call.state": "ak.call.moderate",
    "ak.call.recording.start": "ak.call.record", "ak.mimi.room_binding": "ak.policy.manage",
    "ak.realm.actor.create": "ak.applet.bot.provision",
    "ak.realm.actor.status.set": "ak.realm.actor.manage",
    "ak.realm.lifecycle.set": "ak.realm.archive",
    "ak.realm.settings.update": "ak.realm.default_strand.set",
    "ak.redaction": "ak.message.redact",
    "ak.realm.organization": "ak.realm.admin",
}


def allowed(event, cut, action):
    kind, p = event["kind"], event["payload"]
    definition = actions()[action]
    require(kind in definition["target_event_kinds"], "unregistered target")
    require(action not in cut["denied_actions"], "denied")
    now = datetime.fromisoformat(cut["committed_at"])
    for grant in cut["grants"]:
        if (grant["subject"] != event["actor_id"] or grant["issuer"] != cut["issuer"]
                or grant["scope"] != event["scope_ref"] or action not in grant["actions"]
                or grant["grant_id"] in cut["revocations"]
                or grant["issuer_generation"] != cut["issuer_generation"]
                or not (datetime.fromisoformat(grant["not_before"]) <= now
                        < datetime.fromisoformat(grant["expires_at"]))):
            continue
        if "authorization_ref" in event and "executed_by" not in event and grant["grant_id"] != event["authorization_ref"]:
            continue
        constraints = grant["constraints"]
        if set(constraints) != set(definition["required_constraints"]):
            continue
        facts = {
            "allowed_space_kinds": p.get("object", {}).get("kind", cut.get("space_kind")),
            "applet_id": event.get("applet_id"),
            "executed_by": event.get("executed_by", event["actor_id"]),
            "registration_epoch": cut.get("registration_epoch"),
            "ghost_external_namespace": p.get("external_ref", {}).get("external_instance_id"),
        }
        for name, value in constraints.items():
            if name == "allowed_write_fields":
                written = (
                    p["patch"]
                    if "patch" in p
                    else (
                        p["profile"]
                        if kind == "ak.realm.profile" and isinstance(p.get("profile"), dict)
                        else {
                            k: v
                            for k, v in p.items()
                            if k not in ("expected_commit_id", "expected_lifecycle_commit_id")
                        }
                    )
                )
                if not set(written).issubset(value):
                    break
            elif name == "allowed_space_kinds":
                if facts[name] not in value:
                    break
            elif name not in facts or facts[name] is None or value != facts[name]:
                break
        else:
            return
    raise ValueError("no applicable grant")


def pair_key(domain, members):
    data = {"trust_domain_id": domain, "participants": sorted(members, key=canonical)}
    return "sha256:" + hashlib.sha256(b"ak.direct_conversation.pair_key.v1\n" + canonical(data)).hexdigest()


def verify_link(event, link, committed_at):
    p = event["payload"]
    require(link["state"] == "active" and link["used"] < link["max_use_count"]
            and datetime.fromisoformat(committed_at) < datetime.fromisoformat(link["expires_at"])
            and link["link_id"] == p["realm_invite_link_id"],
            "inactive invite link")
    binding = {"realm_id": event["scope_ref"]["realm_id"], "subject_account_id": event["actor_id"]["account_id"],
               "realm_invite_link_id": link["link_id"], "request_id": p["request_id"],
               "audience": "arkret.realm_invite_link.accept"}
    Ed25519PublicKey.from_public_bytes(unb64(link["public_key"])).verify(
        unb64(p["link_proof"]["signature"]), b"ak.realm_invite_link.accept_proof.v1\n" + canonical(binding))


def check_relation(kind, p, cut):
    # The exercised References relation uses a tuple conflict domain.
    edge = cut["edge"]
    domain = p.get("primary_conflict_domain", p.get("old_primary_conflict_domain"))
    require(domain == edge["domain"] and edge["current_commit_id"] == p.get(
        "expected_commit_id", p.get("old_expected_commit_id")), "relation head")
    require(edge["state"] == ("tombstoned" if kind == "ak.relation.create" else "active"), "edge state")
    if kind in ("ak.relation.create", "ak.relation.replace"):
        relation = p["relation"]
        target = dict(domain_kind="tuple", **{k: relation[k] for k in ("relation_kind", "from_ref", "to_ref")})
        require(target == p.get("new_primary_conflict_domain", domain), "relation domain")
        if kind == "ak.relation.replace":
            require(domain["from_ref"] == target["from_ref"] and domain["to_ref"] != target["to_ref"]
                    and domain["relation_kind"] == target["relation_kind"]
                    and cut["destination_state"] == "tombstoned", "invalid reassignment")


def check_contact(event, row):
    p, actor = event["payload"], event["actor_id"]
    require(row["peer"] == p["peer"] and p["peer"]["account_id"] != actor["account_id"]
            and row["revision"] + 1 == p["revision"] and row["trust_domain"] == p["trust_domain_id"], "contact")
    if "predecessor_event_id" in p:
        require(row["head"] == p["predecessor_event_id"]
                and row["round_id"] == p["initial_contact_round_digest"] == p["contact_round_digest"], "contact head")
    if "request_event_id" in p:
        require(row["request"] == p["request_event_id"] and row["receipt"] == p["request_acceptance_receipt_digest"],
                "request receipt")
        if event["kind"] == "ak.contact.accepted":
            peers = [actor, dict(kind="account", account_id=p["peer"]["account_id"])]
            body = dict(kind="normal", sorted_pair_member_ids=sorted(peers, key=canonical),
                        request_event_id=row["request"], request_acceptance_receipt_digest=row["receipt"])
            digest = hashlib.sha256(b"ak.contact.round.v1\n" + canonical(body)).hexdigest()
            require("sha256:" + digest == p["contact_round_digest"], "round digest")


@cache
def proof_registry():
    path = ROOT / "spec/v1/artifacts/registry/proof-context-registry.json"
    return json.loads(path.read_text(encoding="utf8"))


def verify_organization(event, source):
    p = event["payload"]
    auth = p["authorization"]
    require(source["active"] and auth["issuer_role"] == "organization"
            and source["issuer"] == auth["issuer_id"] == p["organization_id"]
            and auth["verification_method"] == source["method"]
            and p["relationship"] in source["relationships"] and set(p["control_scopes"]) <= set(source["controls"]),
            "organization consent")
    descriptor = next(r["transcript_descriptor"] for r in proof_registry()["domain_separations"]
                      if r["domain"] == "ak.realm.organization.statement.v1")
    message = preimage(descriptor, p, dict(realm_id=event["scope_ref"]["realm_id"]))
    Ed25519PublicKey.from_public_bytes(unb64(source["public_key"])).verify(unb64(auth["proof"]), message)


def registration_transcript(event, cut):
    p, package = event["payload"], cut["package"]
    proof = p["proof"]
    row = next(r for r in proof_registry()["contexts"] if r["context"] == "ak.applet_package_proof.v1")
    require(proof == package["proof"] and proof["verification_method"] == cut["controller_method"],
            "controller method")
    Ed25519PublicKey.from_public_bytes(unb64(cut["controller_key"])).verify(
        unb64(proof["signature"]), context_preimage(row, package))
    security = p["manifest"].copy()
    evidence = security.pop("registration_epoch_evidence")
    registration = {name: p[name] for name in (
        "applet_id", "service_id", "controller_principal_id", "base_url", "protocols", "namespaces",
        "events_subscribed", "signals_subscribed", "rate_limited", "requested_scopes")}
    require(all(package[n] == value for n, value in {**registration, **security}.items())
            and p["claimed_profiles"] == security["claimed_profiles"]
            and p["webhook_signature_policy"] == package["webhook_signature_policy"], "package projection")
    registration.update(kind=event["kind"], created_at=package["created_at"])
    document = dict(did=evidence["did"], document_digest=evidence["document_digest"],
                    method_version=evidence["method_version_evidence"])
    require(cut["service_document"] == document and document["did"].split(":")[2] == p["service_id"].split(":")[-1]
            and event["producer_proof"]["verification_method"] in {r["key_ref"] for r in evidence["accepted_signing_keys"]},
            "service document")
    return dict(schema="ak.schema.applet_registration_epoch_transcript.v1", derived_registration=registration,
                service_did_document=document, accepted_signing_keys=evidence["accepted_signing_keys"],
                endpoint_policy=package["endpoint_policy"], webhook_signature_policy=p["webhook_signature_policy"],
                security_policy=security)


def check_context(event, cut):
    kind, p, actor = event["kind"], event["payload"], event["actor_id"]
    if kind == "ak.realm.organization":
        verify_organization(event, cut["organization"])
    if kind == "ak.applet.registration":
        transcript = registration_transcript(event, cut)
        epoch = hashlib.sha256(b"arkret-applet-registration-epoch-v1\n" + canonical(transcript)).hexdigest()
        require("sha256:" + epoch == cut["registration_epoch"] == p["registration_epoch"]
                == cut["package"]["registration_epoch"], "registration epoch")
    if kind == "ak.realm.actor.create":
        require(p["registration_ref"] == cut["registration_ref"], "registration reference")
    if kind == "ak.invite.create":
        require(not cut["live_invite"] and actor.get("account_id") != p["invitee_account_id"]
                and datetime.fromisoformat(cut["committed_at"]) < datetime.fromisoformat(p["expires_at"]), "invite")
    if kind == "ak.invite.revoke":
        require(actor == cut["invitation"]["inviter"] and p["invitee_account_id"] == cut["invitation"]["invitee"],
                "inviter")
    if kind in ("ak.message.create", "ak.poll.close", "ak.rsvp.set"):
        context = (p.get("encrypted_content") or p["entry"]["encrypted_response"])["encryption_context"]
        require(context["epoch"] == cut["encryption_epoch"]
                and context["group_state_event_id"] == cut["encryption_group"], "encryption group")
        if kind == "ak.rsvp.set":
            require(cut["schedule"] == p["entry"]["schedule_basis_event_ids"], "schedule basis")
    if kind == "ak.message.revise":
        require(p["creation_context"] == cut["creation_context"], "creation context")
    if kind in ("ak.message.revise", "ak.message.redact"):
        require(actor == cut["author"] and not cut["redacted"], "own live message")
    if kind == "ak.sidecar.context.attach":
        require(p["source_context_ref"] == cut["context"] and p["revision"] == cut["context_revision"] + 1, "context")
    if kind == "ak.sidecar.exchange.control":
        context = p["encrypted_payload"]["encryption_context"]
        require(actor == cut["controller_actor"] and context["epoch"] == cut["encryption_epoch"]
                and context["group_state_event_id"] == cut["encryption_group"], "private MLS context")
    if kind == "ak.mls.history_recovery":
        require(cut["pcr_cut"] == p["pcr_cut"] and actor == cut["record_owner"], "recovery cut")
    if kind == "ak.realm.settings.update":
        require(not cut["frozen"] and cut["commit_id"] == p["expected_commit_id"], "settings precondition")
        previous, proposed = cut["settings"], p["settings"]
        old, new = previous["policy_components"], proposed["policy_components"]
        if old != new:
            require(new["policy_revision"] > old["policy_revision"], "policy_revision_rollback")
            require(new["policy_revision"] == old["policy_revision"] + 1, "policy_revision_gap")
        if proposed["join_rule"] in ("restricted", "knock_restricted"):
            require(any(gate["kind"] in ("claim_required", "challenge_response", "parent_membership")
                        for gate in new.get("join_policy", {}).get("gates", ())), "join_rule_policy_mismatch")
        require(previous["history_access"] != "since_join" or proposed["history_access"] == "since_join",
                "history access ratchet")
        if proposed["default_strand_id"] is not None:
            target = cut["resources"]["strand_id"]
            require(target["value"] == proposed["default_strand_id"] and target["scope"] == event["scope_ref"],
                    "unresolved or foreign default Strand")
        for field, value in proposed.items():
            if value != previous[field]:
                action = {"default_strand_id": "ak.realm.default_strand.set", "media_service": "ak.realm.media_service",
                          "preview_policy": "ak.realm.preview_policy", "search_policy": "ak.realm.search_policy",
                          "plaintext_visible_services": "ak.realm.plaintext_visible_services"}.get(field, "ak.realm.admin")
                allowed(event, cut, action)
    if kind == "ak.agent.provision":
        require(cut["allocated_pcr"] == p["principal_control_realm_id"]
                and p["agent_slug"] not in cut["occupied_slugs"], "agent allocation")
    if kind == "ak.call.state":
        require(not cut["call_ended"] and p["focus"]["session_focus"] in cut["foci"], "call focus")
    if kind == "ak.call.create":
        require(not cut["open_call"] and p["initial_state"] == "ringing", "call creation")
    if kind == "ak.realm.tombstone":
        require(
            not cut["tombstoned"]
            and p["successor_realm_id"] != event["scope_ref"]["realm_id"]
            and p["expected_lifecycle_commit_id"] == cut["commit_id"],
            "successor or lifecycle precondition",
        )
    if "commit_id" in cut and "expected_commit_id" in p:
        require(p["expected_commit_id"] == cut["commit_id"], "commit precondition")
    if kind in ("ak.strand.move", "ak.strand.reorder"):
        require(p.get("space_id", p.get("target_space_id")) in cut["board_lists"], "board list")


def check_sources(event, cut):
    check_context(event, cut)
    kind, p, actor = event["kind"], event["payload"], event["actor_id"]
    account = actor.get("account_id", {})
    if kind.startswith("ak.relation."):
        check_relation(kind, p, cut)
    if kind.startswith("ak.contact."):
        check_contact(event, cut["contact"])
    if kind in ("ak.actor_profile.update", "ak.actor_profile.realm_override", "ak.identity.resolution.update",
                "ak.account_data.set", "ak.read_cursor.advance", "ak.consent.replace"):
        require(cut["record_owner"] == actor, "private owner")
    if kind == "ak.identity.resolution.update":
        require(p["next"]["did"].replace("did:", "ak:did_core:", 1) == account["principal_id"], "DID binding")
    if kind == "ak.actor_profile.create":
        require(p["object"]["principal_id"] == account["principal_id"], "profile principal")
    if kind == "ak.consent.replace":
        require(p["peer"]["actor_id"] != actor, "self consent")
    if kind == "ak.policy.action":
        require(p["value"]["policy_scope"] == cut["policy_scope"] == event["scope_ref"]["realm_id"]
                and p["value"]["action"] in actions(), "policy scope")
    if kind == "ak.policy.set":
        require(p["value"]["id"] == p["policy_id"], "policy identity")
    if kind == "ak.applet.bridge_error":
        require(p["failed_transaction_ref"].startswith("ak:event:") and cut["transaction"] == dict(
            ref=p["failed_transaction_ref"], applet_id=p["applet_id"], service=actor), "bridge source")
    if kind == "ak.realm.ghost.create":
        require(p["applet_id"] == event["applet_id"] and p["authorization_ref"] == event["authorization_ref"],
                "ghost delegation")
    if kind == "ak.capability.grant":
        grant = p["grant"]
        require(grant["issuer_actor_id"] == actor == cut["controller_actor"]
                and grant["issuer_authority_refs"] == [cut["authority_root"]]
                and cut["authority_root"]["realm_id"] == grant["realm_id"]
                and grant["resources"] == [event["scope_ref"]]
                and set(grant["actions"]) <= set(cut["regrant_actions"]), "regrant ceiling")
        applet, = [c for c in grant["constraints"] if c.get("constraint_subkind") == "applet_authority"]
        require(applet["registration_epoch"] == cut["registered_applet"]
                and applet["executed_by"] == grant["subject"], "applet binding")
    if kind == "ak.capability.relinquish":
        require(actor == cut["grant_subject"], "grant holder")
    if kind == "ak.device.revoke":
        require(cut["device_owner"] == actor and p["revoked_by"] == cut["signing_device"]
                and {p["device_id"], p["revoked_by"]} <= set(cut["active_devices"]), "device authority")
    if kind == "ak.agent.key.revoke":
        require(account["principal_id"] == p["revoked_by"] and cut["runtime_key"] == dict(
            agent_id=p["agent_id"], key_id=p["key_id"], controller=actor), "runtime key")
    if kind == "ak.mls.genesis":
        binding = p["governance_binding"]
        require(not cut["group_exists"] and p["creator_leaf_authority"] == cut["creator"]
                and binding["effective_scope"] == event["scope_ref"] and binding["base_group_state_event_id"] is None
                and binding["next_epoch"] == binding["previous_epoch"] == "0", "group genesis")
    if kind in ("ak.mls.history_grant", "ak.mls.history_request"):
        require(p["recipient"] == cut["recipient"] and p["recipient_hpke_key_base64url"] == cut["hpke"]
                and p["history_cut"] == cut["history_cut"]
                and (kind != "ak.mls.history_request" or p["recipient"]["actor_id"] == actor), "history recipient")
    if kind in ("ak.mls.history_grant", "ak.mls.history_request", "ak.realm_invite_link.create"):
        require(datetime.fromisoformat(cut["committed_at"]) < datetime.fromisoformat(p["expires_at"]), "expired")
    if kind == "ak.call.recording.start":
        require(cut["recording_allowed"] and p["visible_notice"]
                and p["capture_producer"] == cut["recording_service"], "recording")
    if kind == "ak.sidecar.permission.set":
        require(cut["controller_actor"] == actor and all(cut["joins"][n] == p[n] for n in (
            "agent_account_id", "controller_join_event_id", "agent_join_event_id", "admission_generation")), "joins")
    if kind.startswith("ak.pin."):
        require(cut["pin_scope"] == p["pin_scope"] and cut["pinned"] == (kind != "ak.pin.add"), "pin")
    if kind.startswith("ak.reaction."):
        require(cut["reacted"] == (kind == "ak.reaction.remove"), "reaction")


def check_domain(event, cut):
    check_sources(event, cut)
    actor, p, kind = event["actor_id"], event["payload"], event["kind"]
    account = actor.get("account_id", {})
    realm = event["scope_ref"].get("realm_id")
    references = {
        "space_id", "parent_space_id", "strand_id", "target_ref", "message_id", "call_id",
        "actor_profile_id", "grant_id", "board_space_id", "target_space_id", "list_space_id",
        "event_strand_id", "realm_ghost_id", "relation_id", "old_relation_id", "realm_invite_link_id",
    }
    # Audit records may refer to historical, no longer resolvable objects.
    if kind != "ak.audit.accessed":
        for field in references.intersection(p):
            resource = cut.get("resources", {}).get(field)
            require(resource and resource["value"] == p[field]
                    and resource["scope"] == event["scope_ref"], "unresolved or foreign target")
    if kind in ("ak.space.create", "ak.strand.create"):
        require(p["object"]["realm_id"] == realm and p["object"]["created_by"] == actor, "object creator")
    if kind in ("ak.strand.archive", "ak.strand.restore", "ak.space.archive", "ak.space.restore"):
        require(cut["archived"] == kind.endswith(".restore") and p["expected_commit_id"] == cut["commit_id"], "archive lifecycle")
        if kind.startswith("ak.strand."):
            require(p["strand_id"].startswith("ak:strand:"), "strand target")
    if kind == "ak.space.parent":
        require(p["expected_parent_space_id"] == cut["parent"] and p["parent_space_id"] == cut["ancestors"][0]
                and p["space_id"] not in cut["ancestors"], "parent predecessor or cycle")
    if kind == "ak.space.rebalance_ranks":
        require(p["expected_card_count"] == cut["card_count"]
                and p["expected_list_snapshot_digest"] == cut["list_snapshot_digest"], "list predecessor")
    if kind in ("ak.realm.owner.transfer", "ak.realm.authority.reset"):
        require(p["expected_commit_id"] == cut["commit_id"], "governance predecessor")
    if kind in {"ak.agent.pause", "ak.agent.resume", "ak.agent.deactivate", "ak.agent.key.authorize"}:
        require(cut["pcr_owner"] == actor and cut["parent_active"] and "executed_by" in event,
                "controller parent")
        if kind == "ak.agent.key.authorize":
            require(p["agent_id"] == account["principal_id"] and cut["agent_status"] == "active"
                    and p["accountable_principal_id"] == event["executed_by"]["account_id"]["principal_id"],
                    "agent key issuer")
        else:
            fixed = {"ak.agent.pause": "active", "ak.agent.resume": "paused"}
            expected = fixed.get(kind, p.get("expected_status"))
            require("transition" not in p and ("expected_status" in p) == (kind not in fixed)
                    and expected in {"active", "paused"} and cut["agent_status"] == expected,
                    "agent lifecycle")
    if kind == "ak.agent.action_approve":
        require(datetime.fromisoformat(cut["committed_at"]) <= datetime.fromisoformat(p["expires_at"])
                and p["approval_nonce"] not in cut["used_nonces"]
                and all(p[k] == cut["proposal"][k] for k in (
                    "agent_id", "approved_event_id", "target", "proposed_action")), "agent approval")
    if kind == "ak.agent.interaction.set":
        require(cut["interaction_commit"] == p.get("expected_commit_id"), "interaction predecessor")
    if kind == "ak.agent.action_request":
        require(cut["controller"].get("account_id") == p["controller_account_id"]
                and account["principal_id"] == p["agent_id"], "request owner")
    if kind in {"ak.agent.action_approve", "ak.agent.interaction.set", "ak.agent.action_request",
                "ak.agent.action_reject", "ak.agent.participation.set"}:
        subject = p.get("agent_account_id", {}).get("principal_id", p.get("agent_id"))
        require(cut["agent_id"] == subject and cut["lifecycle"] == "active"
                and (kind == "ak.agent.action_request" or cut["controller"] == actor), "controller")
    if kind == "ak.identity.accountability_grant":
        require(account["principal_id"] == p["issuer_id"] and cut["pcr_owner"] == actor, "issuer")
    if kind == "ak.member.identity.update":
        require(actor == p["member_actor_id"], "member author")
    if kind == "ak.realm_invite_link.accept":
        verify_link(event, cut["link"], cut["committed_at"])
    if kind in ("ak.invite.accept", "ak.invite.cancel", "ak.invite.revoke"):
        require(cut["invitation"]["id"] == p["invite_id"] and cut["invitation"]["state"] == p["expected_state"],
                "invite state")
        if kind == "ak.invite.accept" or p.get("target_state") == "rejected":
            require(account == cut["invitation"]["invitee"], "invitee")
    if kind == "ak.realm.lifecycle.set":
        require(p["expected_commit_id"] == cut["commit_id"], "lifecycle revision")
        for field, action in (("archived", "ak.realm.archive"), ("frozen", "ak.realm.freeze")):
            if p[field] != cut.get(field, False):
                allowed(event, cut, action)
    if kind == "ak.realm.governance_station.change":
        require(cut["purpose"] == "collaboration" and cut["governor"] != p["new_governance_station_id"],
                "ineligible handoff")
    if kind == "ak.realm.actor.create":
        require(p["service_id"] == actor["service_id"] and p["applet_id"] == event["applet_id"]
                and p["creation_authorization_grant_id"] == event["authorization_ref"]
                and p["creation_scope"]["realm_id"] == realm, "creation scope")
    if kind in ("ak.realm.actor.update", "ak.realm.actor.status.set"):
        target = p.get("target_actor_id", {}).get("realm_actor_id", {"realm_id": realm, "bot_id": p.get("bot_id")})
        require(cut["managed_actor"] == {"kind": "realm", "realm_actor_id": target}
                and target["realm_id"] == realm and cut["applet_id"] == event["applet_id"], "managed actor")
    if kind == "ak.key_backup.active_series":
        require(p["actor_id"] == actor and actor["kind"] == "account", "backup principal")
    if kind == "ak.mls.commit":
        binding = p["governance_binding"]
        require(binding["base_group_state_event_id"] == cut["group_head"]
                and binding["effective_scope"] == event["scope_ref"]
                and binding["key_access_revision"] == cut["key_access_revision"],
                "group predecessor")
    if kind == "ak.device.authorize":
        require(p["authorized_by"] == account["principal_id"] and cut["anchor_device"] == p["device_id"]
                and cut["anchor_key"] == p["device_public_key_did"] and cut["consumed"] is False, "registration")
    if kind == "ak.device.reanchor":
        require(cut["session_state"] == "confirmed" and all(p[k] == cut["recovery"][k] for k in (
            "recovery_session_id", "recovery_policy_id", "recovery_policy_revision",
            "replacement_authorize_payload_digest")), "recovery")
    if kind == "ak.device.push_route":
        require(p["device_id"] == cut["device"] and p["push_route"] == cut["route"]
                and p["registration_intent_digest"] == cut["intent"], "push registration")


def authorize(event, public_key_hex, branch, cut):
    """Admit a fresh, signature-verified candidate. Never use claimed branch as evidence."""
    kind, actor, p = event["kind"], event["actor_id"], event["payload"]
    method = event["producer_proof"]["verification_method"]
    signer = event.get("executed_by", actor)
    key = cut["key"]
    now = datetime.fromisoformat(cut["committed_at"])
    require(key["holder"] == signer and key["method"] == method and key["key_hex"] == public_key_hex
            and key["generation"] == cut["current_generation"] and method not in cut["revoked_methods"]
            and datetime.fromisoformat(key["valid_from"]) <= now < datetime.fromisoformat(key["valid_until"]),
            "inactive producer")
    require(cut["stream"] == event["scope_ref"], "cross stream")
    if "executed_by" in event:
        source = cut["delegation"]
        require(source["controller"] == signer and source["principal"] == actor
                and source["ref"] == event["authorization_ref"] and kind in source["operations"]
                and source["state"] == "active", "delegation")
    if branch in ("capability_gated", "capability_or_owned_agent", "realm_actor_creation"):
        if kind == "ak.member.state":  # self-join under a public join rule
            require(actor == p["member_actor_id"] == cut["applicant"] and p["membership"] == "join"
                    and cut["prior_membership"] == "leave" and p["realm_id"] == event["scope_ref"]["realm_id"]
                    and cut["join_rule"] == "public", "join rule")
        else:
            allowed(event, cut, ACTION.get(kind, kind))
    else:
        source = cut["source"]
        require(source["subject"] == actor and source["state"] == "active"
                and source["scope"] == event["scope_ref"] and kind in source["operations"], "authority source")
        if branch == "service_attested":
            require(actor["kind"] == "service" and source["class"] == "service", "service")
            if kind == "ak.applet.registration":
                require(p["service_id"] == actor["service_id"], "applet service")
            if kind == "ak.audit.erasure_receipt":
                require(p["issuer_id"] == actor["service_id"]
                        and p["scope"]["storage_boundary"] in source["boundaries"], "erasure issuer")
        elif branch == "realm_actor_control":
            require(actor["kind"] == "service" and source["class"] == "manager", "control")
        elif branch == "delegated_pcr_genesis":
            require(source["class"] == "provision" and "executed_by" in event
                    and p["object"]["initial_resolution"]["did"].replace("did:", "ak:did_core:", 1)
                    == actor["account_id"]["principal_id"], "genesis")
        elif branch in ("actor_private_event", "self_authored_proof", "pcr_recovery",
                        "agent_controller_self_authored_proof", "sidecar_account_self_authored_proof"):
            require(source["class"] == "account" and actor["kind"] == "account", "account")
        else:
            raise ValueError("unmodeled admission branch")
    check_domain(event, cut)


# --- Suite section: test_transcript_descriptors ---
"""Cross-check typed projections and independent protocol signature vectors."""
import base64
import copy
import hashlib
import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.lib.transcript import pointer, preimage, verify


ART = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def document(path):
    return json.loads((ART / path).read_text(encoding="utf-8"))


class TranscriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {r["domain"]: r["transcript_descriptor"]
                    for r in document("registry/proof-context-registry.json")["domain_separations"]
                    if r["primitive"] == "detached_signature"}
        cls.fixture = document("fixtures/crypto-signature-fixture.json")
        cls.schemas = {str(p.relative_to(ART).as_posix()): document(p) for p in (ART / "schemas").glob("*.json")}
        cls.registry = Registry().with_resources(
            (v["$id"], Resource.from_contents(v)) for v in cls.schemas.values())

    def test_package_epoch_and_consent_transcripts(self):
        from tools.generators.lib.transcript import canonical, context_preimage

        rows = {r["context"]: r for r in document("registry/proof-context-registry.json")["contexts"]
                if r["preimage_construction"] == "domain_prefixed_jcs"}
        self.assertIn("ak.registration_did_evidence_control_proof.v1", rows)
        for intent in ("accept", "preview"):
            name = f"ak.realm_invite_link.{intent}_proof.v1"
            row = rows[name]
            binding = {key: key for key in row["binding_fields"]}
            binding["audience"] = "arkret.realm_invite_link." + intent
            self.assertEqual(context_preimage(row, binding), name.encode() + bytes([10]) + canonical(binding))
            with self.assertRaises(ValueError):
                context_preimage(row, dict(binding, audience="other"))
        for domain, keys in [
            ("ak.account_erasure_recover_proof.v1",
             "purpose target_service_id account_id request_id issued_at"),
            ("ak.agent_action_request_attestation.v1",
             "home_station_id controller_account_id agent_id target_realm_id request_event_id "
             "descriptor_digest request_expires_at verification_method"),
        ]:
            fields = {k: k for k in keys.split()}
            carrier = dict(fields, signature="detached")
            if "purpose" in fields:
                carrier["holder_public_key"] = "external"
            expected = domain.encode() + b"\n" + canonical(fields)
            self.assertEqual(context_preimage(rows[domain], carrier), expected)
            for key in fields:
                self.assertNotEqual(context_preimage(rows[domain], dict(carrier, **{key: "changed"})), expected)
            with self.assertRaises(ValueError):
                context_preimage(rows[domain], dict(carrier, extra=True))
        # Independent projection inputs. Carrier validation belongs to the schema suite.
        signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        proof = dict(verification_method="did:web:site.example#key", created_at="2026-01-01T00:00:00.000Z",
                     audience="did:web:service.example", domain="trust.example")
        def digest(value):
            return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()

        package = dict(applet_id="A", controller_principal_id="B", package_handle="release")
        package.update(package_digest=digest(package), registration_epoch=digest("epoch"))
        for name, field, unsigned, extra in [
            ("applet_package", "proof", package, dict(applet_id="A", controller_principal_id="B")),
            ("mimi_request_consent_request", "proofs",
             dict(requester_actor_id="A", holder_account_id="B", purpose="C"),
             dict(issuer="A", holder_account_id="B", purpose="C",
                  operation="ak.peer.mimi.consent.command.request.v1")),
            ("mimi_update_consent_request", "signature",
             dict(actor_id="A", consent_id="B", decision="C", consent_event="D"),
             dict(issuer="A", consent_id="B", decision="C",
                  operation="ak.peer.mimi.consent.command.update.v1")),
        ]:
            domain = "ak." + name + "_proof.v1"
            binding = dict(context=domain, payload_digest=digest(unsigned), **proof, **extra)
            expected = (domain + "\n").encode() + canonical(binding)
            wire = dict(unsigned, **{field: [proof] if field == "proofs" else proof})
            row = rows[domain]
            self.assertEqual(context_preimage(row, wire), expected)
            signature = signer.sign(expected)
            changed = dict(wire, **({"registration_epoch": digest("other")} if field == "proof"
                                    else {"expires_at": "2027-01-01T00:00:00.000Z"}))
            for invalid in (expected[:-1] + bytes([expected[-1] ^ 1]), b"other\n" + canonical(binding),
                            context_preimage(row, changed)):
                with self.assertRaises(InvalidSignature):
                    signer.public_key().verify(signature, invalid)
            with self.assertRaises(InvalidSignature):
                Ed25519PrivateKey.from_private_bytes(bytes(32)).public_key().verify(signature, expected)
            if field == "proof":
                with self.assertRaises(ValueError):
                    context_preimage(row, dict(wire, package_handle="other"))

    def test_all_registered_domains(self):
        self.assertEqual(self.rows.keys(), self.fixture["transcript_kats"].keys())
        for domain, desc in self.rows.items():
            with self.subTest(domain=domain):
                self.assertEqual(desc["domain"], domain)
                self.assertEqual(set(desc), {"domain", "carrier_schema_ref", "proof_field_path",
                    "stripped_fields", "injected_context_bindings", "preimage_encoding",
                    "allowed_algorithms", "positive_negative_vector_refs"})
                ref, = desc["positive_negative_vector_refs"]
                file, fragment = ref.split("#")
                self.assertEqual(file, "fixtures/crypto-signature-fixture.json")
                case = pointer(self.fixture, fragment)
                if "source_carrier" in case:
                    source, location = case["source_carrier"].split("#")
                    obj = pointer(document(source), location)
                else:
                    obj = case["carrier"]
                path, _, fragment = desc["carrier_schema_ref"].partition("#")
                uri = self.schemas[path]["$id"] + "#" + fragment
                Draft202012Validator({"$ref": uri}, registry=self.registry).validate(obj)
                if desc["proof_field_path"] is not None:
                    self.assertIsNotNone(pointer(obj, desc["proof_field_path"]))
                ctx = case["context"]
                msg = preimage(desc, obj, ctx)
                self.assertEqual(hashlib.sha256(msg).hexdigest(), case["input_sha256"])
                key = bytes.fromhex(case["public_key_hex"])
                signature = bytes.fromhex(case["signature_hex"])
                verify(desc, key, signature, msg)
                if desc["preimage_encoding"] == "domain_prefixed_jcs":
                    prefix = msg[:len(domain)+1]
                    for wrong in (msg[len(prefix):], prefix + msg):
                        with self.assertRaises(InvalidSignature):
                            verify(desc, key, signature, wrong)
                self.assertEqual(case["reject"], ["bit_flip", "domain_swap", "wrong_key"]
                                 + ["missing:" + k for k in ctx])
                with self.assertRaises(InvalidSignature):
                    verify(desc, key, signature, msg[:-1] + bytes([msg[-1] ^ 1]))
                other = next(d for d in self.rows if d != domain)
                with self.assertRaises(InvalidSignature):
                    verify(desc, key, signature, preimage(dict(desc, domain=other), obj, ctx))
                with self.assertRaises(InvalidSignature):
                    wrong = Ed25519PrivateKey.from_private_bytes(bytes(32)).public_key().public_bytes_raw()
                    verify(desc, wrong, signature, msg)
                for field in ctx:
                    missing = copy.deepcopy(ctx)
                    del missing[field]
                    with self.assertRaises(ValueError):
                        preimage(desc, obj, missing)

    def test_compact_disclosure_bare_ed25519_signature(self):
        domain = "ak.agent_requested_scope_disclosure_proof.v1"
        desc = self.rows[domain]
        case = self.fixture["transcript_kats"][domain]
        file, path = case["source_carrier"].split("#")
        carrier = pointer(document(file), path)
        proof, = carrier["proofs"]
        self.assertNotIn("jws", proof)
        self.assertEqual(
            proof["signature"],
            base64.urlsafe_b64encode(bytes.fromhex(case["signature_hex"])).decode().rstrip("="),
        )
        for bad in (
            [proof, proof],
            [dict(proof, audience=carrier["audience"])],
            [dict(proof, jws="eyJhbGciOiJFZDI1NTE5In0.." + proof["signature"])],
            [{"verification_method": proof["verification_method"], "created_at": proof["created_at"], "signature": "bad"}],
        ):
            with self.assertRaises(ValueError):
                preimage(desc, dict(carrier, proofs=bad), {})

    def test_independently_generated_transcripts(self):
        for row in self.fixture["domain_separation_kats"]:
            desc = self.rows[row["domain"]]
            self.assertEqual(preimage(desc, row["signed_object"], {}).hex(), row["signing_input_hex"])
        for row in document("fixtures/detached-object-signature-kat-fixture.json")["cases"]:
            desc = self.rows[row["context"]]
            self.assertEqual(preimage(desc, row["host_object"], {}).hex(), row["signature_input_hex"])


# --- Suite section: test_security_event_vectors ---
"""Signature and state gates under a pinned, already authorized producer key."""
import hashlib
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.checks.check_event_kind_vector_gaps import collect_event_evidence
from tools.generators.lib.content_history import b64, unb64
from tools.generators.lib.transcript import pointer, canonical


def verify_event(event, public):
    body = {k: v for k, v in event.items() if k not in ("event_id", "producer_proof", "unsigned")}
    digest = hashlib.sha256(canonical(body)).digest()
    identity = "ak:event:" + b64(b"\x01" + digest)
    if identity != event["event_id"]:
        raise ValueError("identity")
    proof = event["producer_proof"]
    if "jws" in proof or "signature" not in proof:
        raise ValueError("Ed25519 carrier bijection")
    signature = proof["signature"]
    binding = {"context": "ak.event_proof.v1", "actor_id": event["actor_id"],
               "event_digest": "sha256:" + digest.hex(), "created_at": proof["created_at"],
               "verification_method": proof["verification_method"]}
    public.verify(unb64(signature), b"ak.event_proof.v1\n" + canonical(binding))
    return identity


def apply(event, public, position, accepted, cut=None):
    identity = verify_event(event, public)
    if identity in accepted:
        return position
    branch = {"ak.device.push_route": "actor_private_event", "ak.device.authorize": "self_authored_proof",
              "ak.device.reanchor": "pcr_recovery", "ak.mls.commit": "capability_gated"}[event["kind"]]
    authorize(event, public.public_bytes_raw().hex(), branch, snapshots()[event["kind"]] if cut is None else cut)
    payload = event["payload"]
    if event["kind"] == "ak.mls.commit":
        binding = payload["governance_binding"]
        before, after = int(binding["previous_epoch"]), int(binding["next_epoch"])
    elif event["kind"] == "ak.device.authorize":
        before, after = 0, payload["authorized_device_generation"]
        if payload["authorization_binding_kind"] != "registration_anchor":
            raise ValueError("registration anchor required")
    elif event["kind"] == "ak.device.reanchor":
        before, after = payload["previous_device_generation"], payload["new_device_generation"]
    elif event["kind"] == "ak.device.push_route":
        before = int(payload["expected_server_revision"])
        after = before + 1
        if payload["account_id"] != event["actor_id"]["account_id"] or not payload["revoked"]:
            raise ValueError("wrong owner or missing tombstone")
    else:
        raise ValueError("unregistered event")
    if before != position or after != position + 1:
        raise ValueError("stale predecessor")
    accepted.add(identity)
    return after


class SecurityEventVectors(unittest.TestCase):
    def test_four_roots(self):
        schemas = [document(path) for path in (ART / "schemas").glob("*.json")]
        registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
        validator = Draft202012Validator(document("schemas/event-envelope.schema.json"), registry=registry)
        cases = document("fixtures/crypto-signature-fixture.json")["event_cases"]
        coverage = collect_event_evidence(ART)
        self.assertEqual({c["event_kind"] for c in cases}, {
            "ak.device.authorize", "ak.device.reanchor", "ak.device.push_route", "ak.mls.commit"})
        for row in cases:
            kind = row["event_kind"]
            with self.subTest(kind=kind):
                self.assertEqual(coverage[kind]["tiers"], {
                    "shape_only", "cryptographic_proof", "admission_and_state"})
                source, path = row["source"].split("#")
                obj = pointer(document(source), path)
                actor = obj.get("actor_id") or {"kind": "account", "account_id": obj["account_id"]}
                proof = {"verification_method": row["verification_method"],
                         "created_at": row["created_at"], "signature": row["expected_signature"]}
                event = dict(actor_id=actor, kind=kind, scope_ref=row["scope_ref"],
                             created_at=row["created_at"], payload=obj.get("payload", obj),
                             event_id=row["expected_event_id"], producer_proof=proof)
                validator.validate(event)
                public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(row["public_key_hex"]))
                accepted = set()
                before, after = row["prestate"], row["expected_state"]
                self.assertEqual(row["expected_effects"], [
                    "advance", "exact_retry", "reject_stale", "reject_bad_proof"])
                for mutation, altered in mutations(event, snapshots()[kind]):
                    with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                        apply(event, public, before, accepted, altered)
                    self.assertFalse(accepted)
                with self.assertRaisesRegex(ValueError, "stale predecessor"):
                    apply(event, public, after, accepted)
                raw = unb64(proof["signature"])
                bad = dict(proof, signature=b64(bytes([raw[0] ^ 1]) + raw[1:]))
                with self.assertRaises(InvalidSignature):
                    apply(dict(event, producer_proof=bad), public, before, accepted)
                self.assertFalse(accepted)
                self.assertEqual(apply(event, public, before, accepted), after)
                self.assertEqual(apply(event, public, after, accepted), after)
                self.assertEqual(accepted, {event["event_id"]})


# --- Suite section: test_event_acceptance ---
"""Event acceptance at the verified authority boundary.

The oracle observes atomic acceptance, state write targets and transition values.
It does not infer authority from a producer key, or emulate every domain reducer.
"""
from functools import cache
import copy
import hashlib
import json
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.checks.check_event_kind_vector_gaps import collect_event_evidence
from tools.generators.lib.content_history import b64, unb64
from tools.generators.lib.transcript import canonical
from tools.pipeline.event_admission_contract import selected_branches


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


@cache
def validator(name="event-envelope"):
    schemas = [document(p) for p in (ART / "schemas").glob("*.json")]
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
    return Draft202012Validator(document("schemas/" + name + ".schema.json"), registry=registry)


def admission(row, event):
    if row["wire_scope"] == "actor_private_event":
        return "actor_private_event"
    matches = [name for name, guard in selected_branches(row)
               if validator().evolve(schema=guard).is_valid(event)]
    if len(matches) != 1 or matches[0] == "deny":
        raise ValueError("no unique admission")
    return matches[0]


def lookup(event, path, item=None):
    value = {"payload": event["payload"], "envelope": event, "item": item,
             "event_id": event["event_id"]}
    for key in path.split("."):
        value = value[key]
    return value


def applicable(event, condition, pre):
    if not condition:
        return True
    op = condition["kind"]
    try:
        value = lookup(event, condition["field"])
    except KeyError:
        return op == "field_absent"
    if op == "targets_strand":
        return value.startswith("ak:strand:")
    if op == "targets_existing_calendar_source":
        return value.startswith("ak:strand:") and value in pre.get("calendar_sources", {})
    if op == "targets_current_relation":
        edge = pre.get("target_relation", {})
        return (value.startswith("ak:relation:") and edge.get("relation_id") == value
                and edge.get("state") == "active")
    if op == "matches_default_strand":
        return value == pre.get("default_strand")
    if op == "field_equals":
        return canonical(value) == canonical(condition["const"])
    if op in ("field_present", "field_absent"):
        return op == "field_present"
    raise ValueError("unknown condition")


def selector_inputs(event, selector, item, pre):
    # Observe ordered source components, not a synthetic serialized storage key.
    if not selector:
        return []
    parts = []
    for part in selector.get("components", [selector]):
        if isinstance(part, str):
            parts.append(lookup(event, part, item))
        elif part.get("field") == "current.target_relation.primary_conflict_domain":
            parts.append(pre["target_relation"]["primary_conflict_domain"])
        elif part["kind"] == "literal":
            parts.append(part["value"])
        elif "field" in part:
            parts.append(lookup(event, part["field"], item))
        else:
            namespace = part["kind"].split(":")[1]
            parts.append(event["event_id"].replace("ak:event:", f"ak:{namespace}:"))
    return parts


def resolve(event, expr):
    return expr["const"] if "const" in expr else lookup(event, expr["field"])


def instances(event, write, pre):
    each = write.get("for_each")
    if not each:
        return [None]
    if "field" in each:
        return event["payload"].get(each["field"].removeprefix("payload."), [])
    if each["source"] == "active_agent_authorizations":
        if lookup(event, each["guard"]) != pre["control_commit_id"]:
            raise ValueError("stale control revision")
        active = pre["active_agent_authorizations"]
        if len(active) > each["max_items"]:
            raise ValueError("authorization set exceeds bound")
        return sorted(active, key=lambda x: (x["key_id"], x["authorized_event_id"]))
    if each["source"] != "active_strand_positions":
        raise ValueError("unknown source")
    positions = sorted(pre["positions"], key=lambda x: (x["rank"], x["strand_id"]))
    if (len(positions) != lookup(event, each["count_field"])
            or digest(positions) != lookup(event, each["snapshot_field"])):
        raise ValueError("stale snapshot")
    return positions


def reduce_effects(event, row, private, pre):
    payload = event["payload"]
    owner = row["effect_ownership"]["kind"]
    result = {"accepted_event_id": event["event_id"], "owner": owner, "writes": []}
    if owner == "private_service_effect":
        if event["kind"] in private:
            contract = private[event["kind"]]
            rule = contract["concurrency"]["kind"]
            parts = [lookup(event, path.removeprefix("canonical_json(").removesuffix(")"))
                     for path in contract["unique_key"]["components"]]
            effect = dict(family=contract["state_family"], inputs=parts, operation=rule)
            if rule == "server_revision_cas":
                if pre["revision"] != payload["expected_server_revision"]:
                    raise ValueError("revision")
                revision = pre["revision"]
                effect["revision"] = str(int(revision) + 1) if isinstance(revision, str) else revision + 1
            elif rule == "position_then_hlc_then_endpoint_then_event":
                if pre["readable_position"] != payload["position"]:
                    raise ValueError("position")
                effect["winner_sequence"] = "1"
                effect["winner"] = payload["position"]  # initially absent marker
            elif rule == "target_state_cas":
                if pre["pending_request"] != payload["request_id"]:
                    raise ValueError("request")
                effect["rejected"] = payload["request_id"]
            elif rule == "create_once_digest":
                if pre["existing_request"] is not None:
                    raise ValueError("request")
                effect["request"] = payload["request_canonical_digest"]
            else:
                raise ValueError("unknown private merge")
        elif event["kind"].startswith("ak.contact."):
            if (pre["revision"] + 1 != payload["revision"]
                    or pre["previous"] != payload.get("predecessor_event_id")):
                raise ValueError("lineage")
            effect = dict(family="contact", operation=event["kind"], revision=payload["revision"],
                          inputs=[event["actor_id"], payload["peer"], payload["trust_domain_id"]])
        else:
            raise ValueError("unknown service")
        result["writes"].append(effect)
    elif owner == "authority_commit_effect":
        if str(pre["generation"]) != payload["expected_governance_generation"]:
            raise ValueError("generation")
        result["authority"] = dict(generation=pre["generation"] + 1,
                                   station=payload["new_governance_station_id"])
    elif owner == "typed_state_writer":
        for write in row["state_writes"]:
            if not applicable(event, write.get("condition"), pre):
                continue
            family = write["state_family"]
            projection = write["state_projection"]
            for item in instances(event, write, pre):
                parts = selector_inputs(event, write["state_selector"], item, pre)
                effect = dict(family=family, inputs=parts, operation=projection["kind"])
                if projection["kind"] == "transition":
                    if pre["current"][family] != resolve(event, projection["from"]):
                        raise ValueError("predecessor")
                    effect["next"] = resolve(event, projection["to"])
                elif family == "realm_actor_state":
                    effect["value_digest"] = digest(payload)
                elif "value" in projection:
                    effect["value_digest"] = digest(resolve(event, projection["value"]))
                elif "value_projection" in projection:
                    members = projection["value_projection"].get("members", [])
                    constants = {m["name"]: m["literal"] for m in members if "literal" in m}
                    if constants:
                        effect["constants"] = constants
                elif projection["kind"] == "apply_patch" and "patch" in payload:
                    for path in payload["patch"]:
                        if path.split(".")[0] not in projection["allowed_paths"]:
                            raise ValueError("patch path")
                    effect["patch_digest"] = digest(payload["patch"])
                result["writes"].append(effect)
        if not result["writes"]:
            raise ValueError("missing write")
    elif owner != "durable_fact_no_current_projection":
        raise ValueError("unknown ownership")
    return result


def check_bindings(event):
    kind = event["kind"]
    payload = event["payload"]
    actor = event["actor_id"]
    realm = event["scope_ref"].get("realm_id")
    if kind == "ak.agent.provision":
        if actor["account_id"]["principal_id"] != payload["controller_principal_id"]:
            raise ValueError("controller")
    if kind == "ak.agent.action_request" and actor["account_id"]["principal_id"] != payload["agent_id"]:
        raise ValueError("request author")
    if kind == "ak.audit.erasure_receipt" and actor.get("service_id") != payload["issuer_id"]:
        raise ValueError("issuer")
    if kind in ("ak.contact.accepted", "ak.contact.rejected"):
        if payload["peer"].get("account_id") == actor["account_id"]:
            raise ValueError("self contact")
    for source in {
        "ak.audit.erasure_receipt": ["scope"], "ak.mimi.room_binding": ["binding_scope"],
        "ak.space.create": ["object"],
        "ak.capability.grant": ["grant"], "ak.agent.action_approve": ["target"],
    }.get(kind, []):
        if payload[source]["realm_id"] != realm:
            raise ValueError("realm binding")


def authorized_method(grant):
    if "agent_verification_method" in grant:
        method = grant["agent_verification_method"]
        principal = grant["actor"]["account_id"]["principal_id"]
        if ("verification_method" in grant or not principal.startswith("ak:did_core:key:")
                or not method.startswith(principal.replace("ak:did_core:", "did:") + "#")):
            raise ValueError("runtime signer")
        return method
    return grant["verification_method"]


def verify_account_endpoint(event, cut):
    """Resolve the account-data case through the actual signed two-certificate path."""
    from datetime import datetime
    from tools.tests.contracts.test_endpoint_auth import message, public, verify_path

    kats = document("fixtures/crypto-signature-fixture.json")["transcript_kats"]
    anchor = copy.deepcopy(kats["ak.endpoint_auth.account_generation_cert.v1"]["carrier"])
    cap = kats["ak.endpoint_auth.endpoint_capability_cert.v1"]["carrier"]
    root = Ed25519PublicKey.from_public_bytes(bytes.fromhex(cut["root_key"]))
    signature, = anchor["authority_proof"].pop("signatures")
    root.verify(unb64(signature), message("account_generation_cert", anchor))
    method, = anchor["authority_proof"]["signer_kids"]
    del anchor["authority_proof"]
    pop = anchor.pop("anchor_device_pop_signature")
    public(anchor["anchor_signing_key"]).verify(unb64(pop), message("generation_anchor_pop", anchor))
    key = verify_path(anchor, [cap], datetime.fromisoformat(cut["committed_at"]), cut["revoked_devices"])
    endpoint = cap["endpoint_subject"]
    if (anchor["account_id"] != event["actor_id"]["account_id"]
            or anchor["device_generation"] != cut["current_generation"]
            or endpoint["kind"] != "human_device" or unb64(key).hex() != cut["key"]["key_hex"]
            or method.split("#")[0] + "#" + endpoint["device_id"] != event["producer_proof"]["verification_method"]):
        raise ValueError("endpoint binding")


def submit(event, row, private, pre, journal, cut):
    grant = pre["verified_authority"]
    if (event["producer_proof"]["verification_method"] != authorized_method(grant)
            or event["actor_id"] != grant["actor"]):
        raise ValueError("signer")
    verify_event(event, Ed25519PublicKey.from_public_bytes(bytes.fromhex(grant["public_key_hex"])))
    identity = event["event_id"]
    if identity in journal:
        return "exact_retry", journal[identity]
    if (grant["kind"] != event["kind"] or row["event_kind"] != event["kind"]
            or grant["scope"] != event["scope_ref"] or grant["branch"] != admission(row, event)):
        raise ValueError("authority")
    authorize(event, grant["public_key_hex"], admission(row, event), cut)
    if event["kind"] == "ak.account_data.set":
        verify_account_endpoint(event, cut)
    if pre["confirmed_event_id"] != identity:
        raise ValueError("confirmation")
    for field, value in pre["commits"].items():
        if event["payload"][field] != value:
            raise ValueError("commit")
    check_bindings(event)
    state = reduce_effects(event, row, private, pre)
    journal[identity] = state
    return "accept", state


class EventAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        registry = document("registry/event-kind-registry.json")
        cls.private = registry["actor_private_contracts"]["event_writes"]
        cls.rows = {r["event_kind"]: r for r in registry["event_kinds"] if r["status"] == "active"}
        cls.cases = document("fixtures/event-acceptance-fixture.json")["event_cases"]

    def test_agent_lifecycle_kind_and_prestate(self):
        pass
        fixture = document("fixtures/agent-vectors-fixture.json")
        cases = next(c for c in fixture["cases"] if c["name"] == "agent_controller_lifecycle")
        events = {c["input"]["kind"]: c for c in self.cases}
        covered = set()
        for vector in cases["transition_cases"]:
            kind, current = vector["kind"], vector["current"]
            event = dict(events[kind]["input"], payload=vector["payload"])
            covered.add((kind, current, event["payload"].get("expected_status")))
            validator().validate(event)
            cut = dict(snapshots()[kind], agent_status=current)
            if vector["accepted"]:
                check_domain(event, cut)
            else:
                with self.assertRaises(ValueError):
                    check_domain(event, cut)
            for key in ["transition"] + ([] if kind.endswith("deactivate") else ["expected_status"]):
                bad = dict(event, payload=dict(event["payload"], **{key: "active"}))
                self.assertFalse(validator().is_valid(bad))
        self.assertEqual(len(covered), 12)
        for source, target in [("pause", "resume"), ("resume", "pause")]:
            case = events["ak.agent." + source]
            event = dict(case["input"], kind="ak.agent." + target)
            original_approval_target = event["event_id"]
            body = {k: v for k, v in event.items() if k not in {"event_id", "producer_proof", "unsigned"}}
            event["event_id"] = "ak:event:" + b64(b"\x01" + hashlib.sha256(canonical(body)).digest())
            self.assertNotEqual(original_approval_target, event["event_id"])
            with self.assertRaises(InvalidSignature):
                verify_event(event, Ed25519PublicKey.from_public_bytes(bytes.fromhex(case["public_key_hex"])))

    def test_agent_settlement_disclosure_and_revision(self):
        event = next(c["input"] for c in self.cases if c["case_id"] == "agent_pause")
        def valid(schema, name, value):
            return validator(schema).evolve(schema={"$ref": "#/$defs/" + name}).is_valid(value)

        closed = {"decision": "closed_expired", "request_event_id": event["event_id"],
                  "committed_at": event["created_at"]}
        selector = {"kind": "agent_action_request_decision", "controller_actor_id": event["executed_by"],
                    "request_event_id": event["event_id"], "realm_id": event["scope_ref"]["realm_id"]}
        current = {"selector": selector, "value": closed}
        self.assertTrue(valid("current-state", "current_agent_action_request_decision", current))
        self.assertFalse(valid("current-state", "current_agent_action_request_decision",
                               dict(current, revision={})))
        commit_id = "ak:stream_commit:" + event["event_id"].split(":")[-1]
        for key, value in (("commit_id", commit_id), ("approve_event_id", event["event_id"])):
            self.assertFalse(valid("agent-operations", "agent_action_request_decision", dict(closed, **{key: value})))
        approved = dict(closed, decision="approved", approve_event_id=event["event_id"], commit_id=commit_id)
        self.assertFalse(valid("current-state", "current_agent_action_request_decision", dict(current, value=approved)))
        self.assertTrue(valid("current-state", "current_agent_action_request_decision",
                              dict(current, value=approved, revision={"commit_id": commit_id, "stream_position": 1})))
        lookup = {"agent_id": event["actor_id"]["account_id"]["principal_id"], "request_id": "ak:request:01904100-0000-7000-8000-000000000001"}
        self.assertTrue(valid("agent-operations", "self_agent_action_request_settle_request_body", lookup))
        self.assertFalse(valid("agent-operations", "peer_agent_action_request_settle_request_body", lookup))

    def test_signed_domain_transitions(self):
        from tools.checks import check_release_blocking_event_behavior as domain

        events = {case["input"]["kind"]: case["input"] for case in self.cases}
        fixtures = document("fixtures/release-blocking-event-behavior-fixture.json")["cases"]
        reducers = {
            "ak.audit.erasure_receipt": domain.erasure_receipt,
            "ak.realm.settings.update": domain.realm_settings_update,
            "ak.strand.stage.set": domain.strand_stage_set,
            "ak.strand.watch.set": domain.strand_watch_set,
        }
        for kind, vectors in fixtures.items():
            with self.subTest(kind=kind):
                if kind in ("preview_policy", "plaintext_visible_services"):
                    continue  # Field semantics are exercised separately against their closed member schemas.
                event = events[kind]
                payload = event["payload"]
                case = next(v for v in vectors if v["expected"]["decision"] == "accept" and v["payload"] == payload)
                pre, checks = case["pre_state"], case["input"].copy()
                self.assertEqual(event["scope_ref"], dict(kind="realm", realm_id=pre["realm_id"]))
                self.assertEqual(event["actor_id"], pre.get("actor_id") or dict(kind="service", service_id=pre["signer_id"]))
                expected = case["expected"]
                if "event_id" in checks:
                    expected = json.loads(json.dumps(expected).replace(checks["event_id"], event["event_id"]))
                    checks["event_id"] = event["event_id"]
                if "event_created_at" in checks:
                    self.assertEqual(event["created_at"], checks["event_created_at"])
                if kind.startswith("ak.moderation."):
                    result = domain.moderation(kind, pre, payload, checks)
                else:
                    result = reducers[kind](pre, payload, checks)
                self.assertEqual(result, expected)

        from tools.artifact_lint.proof_context_schemas import validate_owner_transfer_reference

        transfer = document("fixtures/detached-object-signature-kat-fixture.json")["owner_transfer"]
        self.assertEqual(events["ak.realm.owner.transfer"], transfer["event"])
        validate_owner_transfer_reference(transfer)
        payload = events["ak.schema.define"]["payload"]
        schema_id = payload["value"]["$id"]
        checks = dict(requested_schema_id=schema_id, instance={})
        self.assertEqual(domain.schema_definition({}, payload, checks),
                         domain.accepted(selected_schema_id=schema_id, instance_valid=True))
        prior = dict(accepted_definitions={schema_id: payload["value"]})
        self.assertEqual(domain.schema_definition(prior, payload, checks)["decision"], "reject")

    def test_authority_boundaries(self):
        events = {case["input"]["kind"]: case for case in self.cases}

        def check(kind, **changes):
            case = events[kind]
            authorize(case["input"], case["public_key_hex"], case["prestate"]["verified_authority"]["branch"],
                      dict(snapshots()[kind], **changes))

        kind = "ak.realm.actor.create"
        grant, = snapshots()[kind]["grants"]
        parts = [dict(grant, constraints={k: v for k, v in grant["constraints"].items() if k != field})
                 for field in grant["constraints"]]
        self.assertGreater(len(parts), 1)
        with self.assertRaisesRegex(ValueError, "no applicable grant"):
            check(kind, grants=parts)
        check(kind, grants=parts + [grant])
        kind = "ak.realm_invite_link.accept"
        with self.assertRaises(InvalidSignature):
            check(kind, link=dict(snapshots()[kind]["link"], public_key=b64(bytes(32))))
        kind = "ak.account_data.set"
        event, cut = events[kind]["input"], snapshots()[kind]
        with self.assertRaises(InvalidSignature):
            verify_account_endpoint(event, dict(cut, root_key="00" * 32))
        kind = "ak.realm.organization"
        with self.assertRaises(InvalidSignature):
            check(kind, organization=dict(snapshots()[kind]["organization"], public_key=b64(bytes(32))))
        kind = "ak.applet.registration"
        with self.assertRaises(InvalidSignature):
            check(kind, controller_key=b64(bytes(32)))
        pass

        cut = snapshots()[kind]
        transcript = registration_transcript(events[kind]["input"], cut)
        for name, value in (("applet-package", cut["package"]), ("applet-registration-epoch-transcript", transcript)):
            validator(name).validate(value)
        kind = "ak.agent.action_approve"
        check(kind, committed_at=events[kind]["input"]["payload"]["expires_at"])

    def test_exact_partition(self):
        roots = document("fixtures/crypto-signature-fixture.json")["event_cases"]
        kinds = [r["input"]["kind"] for r in self.cases] + [r["event_kind"] for r in roots]
        self.assertCountEqual(kinds, list(self.rows))
        self.assertEqual(set(snapshots()), set(kinds))
        self.assertEqual(len({r["case_id"] for r in self.cases}), len(self.cases))
        for kind, info in collect_event_evidence(ART).items():
            self.assertEqual(info["tiers"], {"shape_only", "cryptographic_proof",
                                            "admission_and_state"}, kind)

    def test_cross_object_bindings(self):
        events = {case["input"]["kind"]: case["input"] for case in self.cases}
        for kind in ("ak.audit.erasure_receipt", "ak.mimi.room_binding",
                     "ak.space.create", "ak.capability.grant", "ak.agent.action_approve"):
            event = copy.deepcopy(events[kind])
            event["scope_ref"]["realm_id"] = "different"
            with self.assertRaisesRegex(ValueError, "realm binding"):
                check_bindings(event)
        for kind in ("ak.agent.provision", "ak.agent.action_request"):
            event = copy.deepcopy(events[kind])
            event["actor_id"]["account_id"]["principal_id"] = "different"
            with self.assertRaisesRegex(ValueError, "controller|request author"):
                check_bindings(event)
        normal = document("fixtures/contact-round-kat.json")["cases"][0]
        for kind in ("ak.contact.accepted", "ak.contact.rejected"):
            event = events[kind]
            request = normal["contact_round"]
            self.assertEqual(event["actor_id"], request["sorted_pair_member_ids"][1])
            self.assertEqual(event["payload"]["peer"]["account_id"],
                             request["sorted_pair_member_ids"][0]["account_id"])
            for field in ("request_event_id", "request_acceptance_receipt_digest"):
                self.assertEqual(event["payload"][field], request[field])
        self.assertEqual(events["ak.contact.accepted"]["payload"]["contact_round_digest"],
                         normal["expected_contact_round_id"])

    def observe(self, row):
        if hasattr(self, "observations"):
            self.observations.append({"case_id": row["case_id"], "assertions": 1})

    def test_custom_definition_is_local_to_its_own_selector_write(self):
        from pathlib import Path
        from tools.artifact_lint.core import declared_schema_inputs

        fixture = Path("event-acceptance-fixture.json")
        case = next(c for c in self.cases if c["input"]["kind"] == "ak.schema.define")
        name = case["input"]["payload"]["value"]["$id"]
        self.assertEqual(declared_schema_inputs(fixture, {"event_cases": [case]}), {
            "$.event_cases[0].input.payload.value.$id": name,
            "$.event_cases[0].expected_state.writes[0].inputs[0]": name,
        })
        unrelated = dict(case, input=dict(case["input"], kind="ak.space.create"))
        self.assertEqual(declared_schema_inputs(fixture, {"event_cases": [unrelated]}), {})

    def test_atomic_admission_and_replay(self):
        for case in self.cases:
            body = case["input"]
            with self.subTest(kind=body["kind"]):
                pre = case["prestate"]
                grant = pre["verified_authority"]
                self.assertEqual(case["public_key_hex"], grant["public_key_hex"])
                proof = dict(verification_method=authorized_method(grant), created_at=body["created_at"],
                             signature=case["expected_signature"])
                event = body
                self.assertEqual(event["producer_proof"], proof)
                self.assertEqual(event["event_id"], case["expected_event_id"])
                validator().validate(event)
                row = self.rows[body["kind"]]
                journal = {}

                cut = snapshots()[event["kind"]]

                def run(context, candidate=event, current=cut):
                    return submit(candidate, row, self.private, context, journal, current)

                for mutation, altered in mutations(event, cut):
                    with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                        run(pre, current=altered)
                    self.assertFalse(journal)

                observed = []
                for attempt in range(2):
                    # A previously accepted exact retry never reuses the
                    # expired authority to make a second write.
                    decision, state = run(pre, current=cut if not attempt else dict(cut, current_generation=0))
                    observed.append(decision)
                    self.assertEqual(state, case["expected_state"])
                    self.assertEqual(journal, {event["event_id"]: case["expected_state"]})
                raw = unb64(proof["signature"])
                bad = dict(proof, signature=b64(bytes([raw[0] ^ 1]) + raw[1:]))
                with self.assertRaises(InvalidSignature):
                    run(pre, dict(event, producer_proof=bad))
                observed.append("reject_signature")
                self.assertEqual(journal, {event["event_id"]: case["expected_state"]})
                journal.clear()
                with self.assertRaises(InvalidSignature):
                    run(pre, dict(event, producer_proof=bad))
                with self.assertRaisesRegex(ValueError, "identity"):
                    run(pre, dict(event, created_at="2000-01-01T00:00:00.000Z"))
                for field in ("scope", "branch", "kind"):
                    with self.assertRaisesRegex(ValueError, "authority"):
                        run(dict(pre, verified_authority=dict(grant, **{field: None})))
                observed.append("reject_authority")
                with self.assertRaisesRegex(ValueError, "confirmation"):
                    run(dict(pre, confirmed_event_id=None))
                observed.append("reject_unconfirmed")
                self.assertEqual(observed, case["expected_effects"])
                for key, reason in (("commits", "commit"), ("current", "predecessor")):
                    for name in pre.get(key, {}):
                        stale = copy.deepcopy(pre)
                        stale[key][name] = "different"
                        with self.assertRaisesRegex(ValueError, reason):
                            run(stale)
                for key, reason in (("positions", "snapshot"), ("revision", "lineage" if body["kind"].startswith("ak.contact.") else "revision"),
                                    ("generation", "generation"),
                                    ("pending_request", "request"), ("existing_request", "request"),
                                    ("readable_position", "position")):
                    if key in pre:
                        stale = dict(pre, **{key: [] if key == "positions" else -1})
                        with self.assertRaisesRegex(ValueError, reason):
                            run(stale)
                self.assertFalse(journal)
                self.observe(case)

    def test_initial_placement(self):
        from datetime import datetime, timedelta
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from tools.checks.check_approval_signature_kat import signing_bytes
        from tools.generators.regenerate_agent_authority_evidence_fixture import sign_event

        clocks = document("registry/contract-registry.json")["protocol_time_tolerance_registry"]
        scenario, = [s for s in clocks["scenarios"]
                     if s["scenario_id"] == "ak.time_tolerance.approval_approved_at.v1"]
        guard, = [row for row in clocks["tolerances"] if row["tolerance_id"] == scenario["tolerance_id"]]
        actions = document("registry/capability-action-registry.json")["actions"]
        move, = [a for a in actions if a["action"] == "ak.strand.move"]
        self.assertIn("ak.strand.create", move["target_event_kinds"])
        condition = move["target_event_conditions"]["ak.strand.create"]
        self.assertEqual(condition, dict(present="payload.initial_placement", source_space_id=None,
                                        target_space_id="payload.initial_placement.target_space_id"))
        create, = [a for a in actions if a["action"] == "ak.strand.create"]
        self.assertIn("ak.strand.create", create["target_event_kinds"])
        examples = {case["case_id"]: case["input"] for case in self.cases}
        unsigned = {k: v for k, v in examples["strand_create"].items()
                    if k not in ("event_id", "producer_proof")}
        placement = {k: v for k, v in examples["strand_move"]["payload"].items()
                     if k in ("board_space_id", "target_space_id", "rank")}
        revision = dict(commit_id="ak:stream_commit:" + "A" * 44, stream_position=7)
        reviewer = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
        producer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        operation = "ak.self.events.command.submit.v1"
        cut = datetime.fromisoformat(unsigned["created_at"])
        latest = cut + timedelta(milliseconds=guard["value"])

        def card(position):
            body = copy.deepcopy(unsigned)
            if position is not None:
                body["payload"]["initial_placement"] = position
            event = sign_event(body, bytes(range(32)), "did:web:fixture.example#producer", body["created_at"])
            validator().validate(event)
            verify_event(event, producer.public_key())
            return event

        def vote_for(event, mode):
            if not mode:
                return None
            target = event
            if mode == "other_rank":
                target = card(dict(placement, rank="a1"))
            if mode == "other_list":
                target = card(dict(placement, target_space_id="ak:space:" + "B" * 44))
            ctx = dict(context_kind="list_wip", list_policy_revision=revision,
                       list_space_id=target["payload"].get("initial_placement", placement)["target_space_id"])
            if mode == "old_revision":
                ctx["list_policy_revision"] = dict(revision, stream_position=6)
            data = dict(approval_context=ctx, approval_target=dict(target_kind="event", event_id=target["event_id"]),
                        request_canonical_digest=digest(target), operation=operation, action=move["action"],
                        realm_id=event["scope_ref"]["realm_id"], initiating_actor_id=event["actor_id"],
                        approver_did="did:web:review.example", approved_at=event["created_at"],
                        nonce=b64(hashlib.sha256(canonical(ctx)).digest()))
            if mode == "self":
                data["approver_did"] = event["actor_id"]["account_id"]["principal_id"].replace("ak:did_core:", "did:")
            if mode in ("future", "at_guard"):
                stamp = latest + timedelta(milliseconds=int(mode == "future"))
                data["approved_at"] = stamp.isoformat(timespec="milliseconds").replace("+00:00", "Z")
            if mode == "other_operation":
                data["operation"] = "ak.peer.events.command.submit.v1"
            if mode == "other_action":
                data["action"] = create["action"]
            signature = (producer if mode == "invalid_signature" else reviewer).sign(signing_bytes(data))
            return dict(input=data, proof=dict(signature=b64(signature),
                        verification_method=data["approver_did"] + "#approval"))

        def valid_vote(vote, event, current, qualified, spent):
            if not vote or not validator("approval-signature").is_valid(vote):
                return False
            data = vote["input"]
            try:
                reviewer.public_key().verify(unb64(vote["proof"]["signature"]), signing_bytes(data))
            except InvalidSignature:
                return False
            expected_context = dict(context_kind="list_wip", list_policy_revision=revision, list_space_id=current)
            return (data["approval_context"] == expected_context and data["operation"] == operation
                    and data["action"] == move["action"] and data["request_canonical_digest"] == digest(event)
                    and data["approval_target"] == dict(target_kind="event", event_id=event["event_id"])
                    and data["realm_id"] == event["scope_ref"]["realm_id"]
                    and data["initiating_actor_id"] == event["actor_id"]
                    and data["approver_did"].replace("did:", "ak:did_core:", 1)
                    != event["actor_id"]["account_id"]["principal_id"]
                    and qualified and not spent and datetime.fromisoformat(data["approved_at"]) <= latest)

        for case in document("fixtures/event-acceptance-fixture.json")["initial_placement_cases"]:
            with self.subTest(case=case["case_id"]):
                event = card(None if case.get("bare") else placement)
                vote = vote_for(event, case.get("vote"))
                active = set(range(case.get("active", 1)))
                writes = {}

                def submit_card(candidate):
                    identity = candidate["event_id"]
                    if identity in writes:
                        return "duplicate"
                    if not case.get("create", True):
                        return "capability_denied"
                    strand = identity.replace("ak:event:", "ak:strand:")
                    changes = dict(strand=strand, commit=identity, outbox=identity)
                    outcome = "accepted"
                    projection = reduce_effects(candidate, self.rows[candidate["kind"]], self.private, {})
                    positions = [r for r in projection["writes"] if r["family"] == "strand_position"]
                    placed = condition["present"].split(".")[-1] in candidate["payload"]
                    self.assertEqual(len(positions), int(placed))
                    if placed:
                        if not case.get("move", True):
                            return "capability_denied"
                        if not case.get("target_live", True) or not case.get("parent_matches", True):
                            return "failed_precondition"
                        target = lookup(candidate, condition["target_space_id"])
                        position = candidate["payload"]["initial_placement"]
                        self.assertEqual(positions[0]["inputs"], [position["board_space_id"], identity])
                        changes["strand_position"] = (position["board_space_id"], strand, target, position["rank"])
                        if len(active | {strand}) > 1 and not case.get("override"):
                            policy = case.get("policy", "require_review")
                            if policy == "reject":
                                return "failed_precondition"
                            if policy == "warn":
                                outcome = "warn"
                            elif not valid_vote(vote, candidate, target, case.get("vote") != "revoked",
                                                case.get("vote") == "spent"):
                                return "approval_required"
                            else:
                                changes["consumed"] = vote["input"]["nonce"]
                                outcome = "reviewed"
                    if case.get("abort"):
                        return "aborted"
                    writes[identity] = changes
                    if "strand_position" in changes:
                        active.add(strand)
                    return outcome

                if case["expected"] == "one_winner":
                    other = card(dict(placement, rank="a1"))
                    for pair in ((event, other), (other, event)):
                        writes.clear()
                        active.clear()
                        self.assertEqual([submit_card(c) for c in pair], ["accepted", "failed_precondition"])
                        self.assertEqual(len(writes), 1)
                        self.assertEqual(len(active), 1)
                else:
                    result = submit_card(event)
                    self.assertEqual(result, case["expected"])
                    if result in ("accepted", "reviewed", "warn"):
                        state = writes[event["event_id"]]
                        self.assertEqual("consumed" in state, result == "reviewed")
                        self.assertEqual("strand_position" in state, not case.get("bare", False))
                        self.assertEqual(submit_card(event), "duplicate")
                        self.assertEqual(len(writes), 1)
                    else:
                        self.assertFalse(writes)
                        self.assertEqual(len(active), case.get("active", 1))
                self.observe(case)

    def test_discussion_writes(self):
        cases = document("fixtures/event-acceptance-fixture.json")["discussion_writes"]
        track = validator("event-payload")
        schema = track.evolve(schema=track.schema["$defs"]["track_name"])
        self.assertTrue(schema.is_valid("discussion"))
        for name in cases["forbidden_track_names"]:
            self.assertFalse(schema.is_valid(name))
        self.assertEqual(set(cases["kinds"]), {"ak.message.create", "ak.message.revise",
            "ak.message.redact", "ak.reaction.add", "ak.reaction.remove"})
        for row in cases["cases"]:
            if not row.get("visible", True):
                result = "not_found"
            elif row["state"] != "active":
                result = "strand_not_active"
            elif ("discussion" not in row["tracks"]
                  or not row["tracks"]["discussion"].get("enabled", True)):
                result = "discussion_track_disabled"
            else:
                result = "accepted"
            self.assertEqual(result, row["expected"])
            self.observe(row)

    def test_read_cursor_merge(self):
        from itertools import permutations

        scenario, = document("fixtures/event-acceptance-fixture.json")["read_cursor_merge"]
        self.assertTrue(scenario["candidates"])

        def apply(current, sequence, target, index, floor):
            candidate = index.get(target)
            if candidate is None or (current and candidate[0] == current[0] and candidate[1] != current[1]):
                return current, sequence, "temporarily_unavailable"
            if candidate[0] < floor:
                return current, sequence, "param_invalid"
            def rank(row):
                endpoint = json.dumps(row[3], sort_keys=True, separators=(",", ":")).encode()
                return row[0], row[2], endpoint, row[4].encode()

            if current and rank(current) >= rank(candidate):
                return current, sequence, None
            return candidate, sequence + 1, None

        for prefix in ("", "runtime_"):
            self.check_cursor_orders(scenario, prefix, permutations(scenario[prefix + "candidates"]), apply)
        self.observe(scenario)

    def check_cursor_orders(self, scenario, prefix, orders, apply):
        for order in orders:
            winner, sequence = None, 0
            for candidate in order:
                result, next_sequence, rejection = apply(winner, sequence, candidate[1],
                                                          {candidate[1]: candidate}, 10)
                self.assertIsNone(rejection)
                self.assertEqual(next_sequence, sequence + int(winner != result))
                winner, sequence = result, next_sequence
            self.assertEqual(winner, scenario[prefix + "winner"])
            index = {"below_floor": [9, "below_floor"], "position_conflict": [11, "position_conflict"]}
            for target, expected in scenario["refusals"].items():
                self.assertEqual(apply(winner, sequence, target, index, 10), (winner, sequence, expected))


# --- Suite section: test_registration_unit ---
"""Check the signed Human registration unit after native anchor verification."""

from copy import deepcopy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import ValidationError

from tools.artifact_lint.core import schema_validator
from tools.artifact_lint.fixtures import base58btc_decode
import base64
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.generators.lib.reference_json import jcs_bytes as jcs
from tools.generators.lib.content_history import unb64


def digest(obj):
    return "sha256:" + hashlib.sha256(jcs(obj)).hexdigest()


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def key(multikey):
    raw = base58btc_decode(multikey.removeprefix("z"))
    if raw[:2] != bytes.fromhex("ed01"):
        raise ValueError("expected Ed25519")
    return Ed25519PublicKey.from_public_bytes(raw[2:])


def partition(request):
    unit = request["identity_creation"]
    return unit, unit["control_proof"], "ak.identity_creation_control_proof.v1"


def build_identity_creation_fixture_request():
    genesis = document("fixtures/pcr-genesis-fixture.json")
    cb = document("fixtures/content-bound-event-id-fixture.json")
    cs = document("fixtures/crypto-signature-fixture.json")
    create_event = deepcopy(
        next(
            c["complete_wire_event"]
            for c in cb["cases"]
            if c["case_id"] == "principal_control_realm_id_is_event_derived_and_nonzero_nibble_rejected"
        )
    )
    authorize_row = next(
        c
        for c in cs["event_cases"]
        if c["case_id"] == "event_cases_root_device_authorize"
    )
    authorize_event = {
        "actor_id": deepcopy(create_event["actor_id"]),
        "created_at": authorize_row["created_at"],
        "kind": "ak.device.authorize",
        "payload": deepcopy(genesis["founding_authorize"]["payload"]),
        "scope_ref": deepcopy(authorize_row["scope_ref"]),
        "event_id": authorize_row["expected_event_id"],
        "producer_proof": {
            "verification_method": authorize_row["verification_method"],
            "created_at": authorize_row["created_at"],
            "signature": authorize_row["expected_signature"],
        },
    }
    policy_value = deepcopy(genesis["initial_recovery_policy"])
    policy_payload = {
        "policy_id": policy_value["policy_id"],
        "value": policy_value,
    }
    device_signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    root_signer = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    )
    policy_unsigned = {
        "actor_id": deepcopy(create_event["actor_id"]),
        "created_at": create_event["created_at"],
        "kind": "ak.policy.set",
        "payload": policy_payload,
        "scope_ref": deepcopy(authorize_event["scope_ref"]),
    }
    policy_digest_bytes = hashlib.sha256(jcs(policy_unsigned)).digest()
    policy_event_id = "ak:event:" + b64u(b"\x01" + policy_digest_bytes)
    device_vm = authorize_event["producer_proof"]["verification_method"]
    policy_proof_binding = {
        "context": "ak.event_proof.v1",
        "actor_id": deepcopy(create_event["actor_id"]),
        "event_digest": "sha256:" + policy_digest_bytes.hex(),
        "verification_method": device_vm,
        "created_at": create_event["created_at"],
    }
    policy_sig = b64u(device_signer.sign(b"ak.event_proof.v1\n" + jcs(policy_proof_binding)))
    policy_event = dict(
        policy_unsigned,
        event_id=policy_event_id,
        producer_proof={
            "verification_method": device_vm,
            "created_at": create_event["created_at"],
            "signature": policy_sig,
        },
    )
    anchor = deepcopy(genesis["principal_registration_anchor_evidence"]["anchor"])
    proof = deepcopy(genesis["identity_creation_control_transcript"]["signed_object"])
    doc_digest = digest(anchor["registration_did_operation"]["operation"]["state"])
    method_evidence = {
        "kind": "ak.did.binding_evidence.v1",
        "method": "webvh",
        "document_digest": doc_digest,
        "method_proofs": [
            {
                "kind": "webvh_log",
                "history_head": genesis["principal_registration_anchor_evidence"]["derivations"]["method_history_head"],
                "witnesses": [],
                "witness_proofs_digest": digest([]),
            }
        ],
    }
    draft_core = {
        "principal_id": proof["principal_id"],
        "did": proof["did"],
        "adapter_version": "did:webvh:1.0",
        "method_history_head": genesis["principal_registration_anchor_evidence"]["derivations"]["method_history_head"],
        "version_id": proof["did_version_id"],
        "control_key_digest": proof["control_key_digest"],
    }
    root_vm = create_event["producer_proof"]["verification_method"]
    draft_binding = {
        **draft_core,
        "context": "ak.registration_did_evidence_control_proof.v1",
        "method_evidence_digest": digest(method_evidence),
        "verification_method": root_vm,
        "created_at": create_event["created_at"],
    }
    draft_sig = b64u(
        root_signer.sign(b"ak.registration_did_evidence_control_proof.v1\n" + jcs(draft_binding))
    )
    evidence_draft = {
        **draft_core,
        "method_evidence": method_evidence,
        "control_proof": {
            "verification_method": root_vm,
            "created_at": create_event["created_at"],
            "signature": draft_sig,
        },
    }
    return {
        "identity_creation": {
            "identity_creation_lease_handle": proof["identity_creation_lease_handle"],
            "lease_fence": proof["lease_fence"],
            "principal_registration_anchor": anchor,
            "registration_did_evidence_draft": evidence_draft,
            "control_proof": proof,
            "pcr_genesis_unit": {
                "events": [create_event, authorize_event, policy_event],
            },
            "initial_session": deepcopy(genesis["initial_session_request"]["value"]),
        }
    }


def accept(request, writes):
    schema_validator(ART / "schemas/account-operations.schema.json",
                     "#/$defs/account_register_request_body").validate(request)
    unit, proof, domain = partition(request)
    events = unit["pcr_genesis_unit"]["events"]
    create, authorize, policy = events
    genesis = create["payload"]["object"]
    device = authorize["payload"]
    descriptor = genesis["founding_device_descriptor"]
    root_id = unit["principal_registration_anchor"]["registration_did_operation"]["operation"]["parameters"]["updateKeys"][0]
    root = key(root_id)
    realm = create["event_id"].replace("ak:event:", "ak:realm:")
    method = genesis["initial_resolution"]["did"] + "#" + descriptor["device_id"]
    if (create["producer_proof"]["verification_method"] != f"did:key:{root_id}#{root_id}"
            or proof["pcr_realm_id"] != realm or proof["audience_id"] != genesis["governance_station_id"]
            or unit["initial_session"]["audience_id"] != proof["audience_id"]
            or proof["genesis_unit_kinds"] != [e["kind"] for e in events]
            or proof["realm_create_payload_digest"] != digest(create["payload"])
            or descriptor["founding_authorize_payload_digest"] != digest(device)
            or proof["founding_authorize_payload_digest"] != digest(device)
            or proof["initial_session_request_digest"] != digest(unit["initial_session"])):
        raise ValueError("root commitment")
    for event in (authorize, policy):
        if (event["scope_ref"] != dict(kind="realm", realm_id=realm)
                or event["actor_id"] != create["actor_id"]
                or event["producer_proof"]["verification_method"] != method
                or any(ref["id"] in (create["event_id"], authorize["event_id"])
                       for ref in event.get("semantic_refs", []))):
            raise ValueError("scope, predecessor or signer")
    candidate = key(descriptor["device_public_key_did"].removeprefix("did:key:"))
    value = policy["payload"]["value"]
    signature = value["signature_proof"]
    projection = device["account_generation_certificate"]["initial_recovery_policy"]
    if (signature["verification_method"] != method or digest(value) != projection["policy_digest"]
            or any(value.get(name) != projection[name] for name in
                   ("policy_revision", "methods", "cooldown_ms", "not_before", "expires_at"))):
        raise ValueError("policy binding")
    candidate.verify(unb64(signature["signature"]), b"ak.identity.recovery_policy.signature.v1\n"
                     + jcs({k: v for k, v in value.items() if k != "signature_proof"}))
    for event, signer in zip(events, (root, candidate, candidate), strict=True):
        verify_event(event, signer)
    root.verify(unb64(proof["signature"]), domain.encode() + b"\n"
                + jcs({k: v for k, v in proof.items() if k != "signature"}))
    writes.update(realm=realm, positions=list(range(len(events))), device=descriptor, policy=value,
                  resolution=genesis["initial_resolution"], generation=1, receipt=digest(request))


class RegistrationUnit(unittest.TestCase):
    def test_no_backward_commitment(self):
        fixture = document("fixtures/pcr-genesis-fixture.json")
        request = build_identity_creation_fixture_request()
        for candidate in (fixture["founding_device_descriptor"], fixture["founding_authorize"]["payload"],
                          request["identity_creation"]["pcr_genesis_unit"]["events"][0]["payload"]):
            for forbidden in (b'"pcr_realm_id"', b'"event_id"', b'"envelope_digest"'):
                self.assertNotIn(forbidden, jcs(candidate))

    def test_atomic_registration(self):
        fixture = document("fixtures/pcr-genesis-fixture.json")
        mutations = [r for r in fixture["mutation_cases"] if r["case_id"].startswith("registration_")
                     or r.get("mutation") in ("missing_policy", "did:key")]
        self.assertEqual(len(mutations), 17)
        request = build_identity_creation_fixture_request()
        state = {}
        accept(request, state)
        self.assertEqual(state["positions"], [0, 1, 2])
        self.assertEqual(state["positions"], fixture["unit_contract"]["stream_positions"])
        self.assertNotIn("session", state)
        for mutation in mutations:
            with self.subTest(branch="identity_creation", mutation=mutation["case_id"]):
                bad = deepcopy(request)
                unit, proof, _ = partition(bad)
                events = unit["pcr_genesis_unit"]["events"]
                change = mutation["mutation"]
                if change == "missing_policy":
                    events.pop()
                else:
                    values = {
                        "did:key": events[1]["payload"]["device_public_key_did"],
                        "root_method": events[0]["producer_proof"]["verification_method"],
                        "root_policy_method": events[0]["producer_proof"]["verification_method"],
                        "core_fragment": proof["principal_id"] + "#" + events[1]["payload"]["device_id"],
                        "executor": events[0]["actor_id"],
                        "predecessor": [dict(id=events[0]["event_id"], role="bootstrap_genesis", critical=True)],
                        "extra_certificate": {}, "mismatched_policy": 1,
                        "wrong_external_realm": "ak:realm:" + "A" * 44, "wrong_realm": "ak:realm:" + "B" * 44,
                    }
                    obj = dict(genesis_unit=unit["pcr_genesis_unit"], control_proof=proof)
                    *parts, field = mutation["field"].replace("[", ".").replace("]", "").split(".")
                    for part in parts:
                        obj = obj[int(part) if part.isdigit() else part]
                    obj[field] = values[change]
                writes = {}
                self.assertEqual(mutation["expected"], "reject_zero_writes")
                with self.assertRaises((ValueError, ValidationError)):
                    accept(bad, writes)
                self.assertEqual(writes, {})


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--case-results"]:
        EventAcceptance.setUpClass()
        runner = EventAcceptance()
        runner.observations = []
        runner.test_exact_partition()
        runner.test_atomic_admission_and_replay()
        runner.test_initial_placement()
        runner.test_discussion_writes()
        runner.test_read_cursor_merge()
        print(json.dumps(runner.observations))
    else:
        unittest.main()
