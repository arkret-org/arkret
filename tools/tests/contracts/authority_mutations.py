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
        "audience_revision": "-1", "context": {}, "context_revision": -1, "participant_digest": "stale",
        "pcr_cut": {}, "policy_revision": -1, "allocated_pcr": "other", "foci": [], "call_ended": True,
        "open_call": True, "tombstoned": True, "board_lists": [], "registration_epoch": "different",
        "destination_state": "active", "policy_scope": "foreign", "transaction": {}, "pending_recovery": {},
        "authority_root": {}, "controller_actor": {}, "regrant_actions": [], "registered_applet": "stale",
        "grant_subject": {}, "device_owner": {}, "signing_device": "other", "active_devices": [],
        "runtime_key": {}, "creator": {}, "group_exists": True, "recipient": {}, "hpke": "other",
        "history_cut": None, "recording_service": {}, "recording_allowed": False,
        "pin_scope": {}, "pinned": not cut.get("pinned"), "reacted": not cut.get("reacted"),
        "record_owner": {},
        "archived": not cut.get("archived"), "parent": "other", "card_count": -1, "state_digest": "other",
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
                         "ak.realm_invite_link.create", "ak.realm.actor.recovery.begin"):
        yield "expired", dict(cut, committed_at=event["payload"]["expires_at"])
    for container in ("recovery", "proposal", "joins", "edge", "contact"):
        for key in cut.get(container, {}):
            yield key, dict(cut, **{container: dict(cut[container], **{key: -1 if key == "revision" else "different"})})
