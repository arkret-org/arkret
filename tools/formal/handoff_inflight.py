"""Capture stop < 120,000ms deadline across G0->G1 handoff vs policy_revoked precedence and sync pause."""
import hashlib
import json
from typing import NamedTuple

CAPTURE_SEAL_LIMIT_MS = 120_000


def persisted_digest(commits, signer_facts, consumed_nonces):
    state = dict(commits=commits, signer_facts=signer_facts, consumed_nonces=consumed_nonces)
    return hashlib.sha256(json.dumps(state, sort_keys=True, separators=(",", ":")).encode()).digest()


def import_matches(exported, persisted):
    return persisted_digest(*exported) == persisted_digest(*persisted)


class State(NamedTuple):
    now: int = 0
    stage: str = "active"
    reason: str = ""
    stop: int = -1
    original_stop: int = -1
    transferred: bool = False
    revoked: bool = False
    sync_paused: bool = False
    queued_media: int = 0
    violation: str = ""


def safe(s):
    return (
        not s.violation
        and s.queued_media == 0
        and s.stop == s.original_stop
        and (s.stage != "ready" or not (s.revoked or s.sync_paused))
        and (
            s.stage != "failed"
            or s.reason == ("policy_revoked" if s.revoked else "media_source_unavailable")
        )
        and (s.stage != "ready" or (s.original_stop >= 0 and s.now < s.original_stop + CAPTURE_SEAL_LIMIT_MS))
    )


def edges(s, mutate=False):
    if s.stage in ("ready", "failed"):
        return

    # RealmAuthorityHandoff G0 -> G1 requires complete persisted digest and inherits stop deadline unchanged.
    if not s.transferred:
        exported = (("start", s.stop), ("producer",), ("nonce",))
        persisted = list(exported)
        if mutate in ("lose nonce", "lose signer", "skip import digest gate"):
            persisted[1 if mutate == "lose signer" else 2] = ()
        if import_matches(exported, persisted):
            next_stop = s.now if (mutate is True or mutate == "reset deadline") and s.stop >= 0 else s.stop
            yield "transfer", s._replace(transferred=True, stop=next_stop)
        elif mutate == "skip import digest gate":
            yield "transfer", s._replace(transferred=True, violation="incomplete_persisted_import")
        else:
            yield "reject incomplete import", s

    # Sync disconnect during active capture immediately cuts actual media send path and clears queued buffer.
    if s.stage in ("active", "sealing"):
        if not s.sync_paused:
            leaked = 1 if mutate == "keep paused buffer" else 0
            yield "sync disconnect", s._replace(sync_paused=True, queued_media=leaked)
        else:
            yield "reconnect catchup", s._replace(sync_paused=False)

    # Producer eligibility loss can occur either during active capture or inside the 120s post-stop window.
    if not s.revoked:
        yield "revoke", s._replace(revoked=True)

    if s.revoked:
        # Producer policy_revoked strictly takes precedence over 120,000ms timeout.
        yield "settle revoked", s._replace(stage="failed", reason="policy_revoked", sync_paused=False)
        if mutate == "timeout overrides revocation" and s.stage == "sealing" and s.now - s.stop >= CAPTURE_SEAL_LIMIT_MS:
            yield "expire", s._replace(
                stage="failed",
                reason="media_source_unavailable",
                violation="timeout_overrode_policy_revoked",
            )
        if mutate == "ready after revocation" and s.stage == "sealing" and s.now - s.stop < CAPTURE_SEAL_LIMIT_MS:
            yield "ready", s._replace(stage="ready", violation="ready_after_policy_revoked")
    elif s.stage == "active":
        if not s.sync_paused:
            yield "stop", s._replace(stage="sealing", stop=s.now, original_stop=s.now)
    elif s.now - s.stop < CAPTURE_SEAL_LIMIT_MS:
        if not s.sync_paused or mutate == "ready while paused":
            yield "ready", s._replace(stage="ready")
    else:
        yield "expire", s._replace(stage="failed", reason="media_source_unavailable")
        if mutate == "inclusive 120000 ready" and s.now - s.stop == CAPTURE_SEAL_LIMIT_MS:
            yield "ready", s._replace(stage="ready", violation="inclusive_120000_ready_accepted")

    if s.original_stop >= 0:
        for elapsed in (30_000, 119_999, 120_000):
            if elapsed > s.now - s.original_stop:
                yield ("tick", elapsed), s._replace(now=s.original_stop + elapsed)


def check(s, action, t):
    assert safe(t)
    if action == "reject incomplete import":
        assert s == t and not t.transferred
    assert s.original_stop == -1 or (t.stop == s.original_stop and t.original_stop == s.original_stop)
    if t.stage == "ready":
        assert not t.sync_paused and not t.revoked and t.now < t.stop + CAPTURE_SEAL_LIMIT_MS
