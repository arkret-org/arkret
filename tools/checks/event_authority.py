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
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.generators.lib.native_proof import Ed25519PublicKey

from tools.generators.lib.content_history import unb64
from tools.generators.lib.transcript import canonical, context_preimage, preimage

ROOT = Path(__file__).resolve().parents[2]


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
