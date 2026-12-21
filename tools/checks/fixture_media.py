"""Offline media admission model. No transport or backend execution credit."""
from datetime import datetime, timedelta


def track(steps):
    verified = matches = True
    pending, stopped = set(), set()
    published = {"old", "other_connection", "other_track"}
    for step in steps:
        match step:
            case "unverified":
                verified = False
            case "foreign":
                matches = False
            case "stop":
                if verified and matches:
                    pending.add("old")
            case "backend_stop":
                stopped.update(pending)
            case "publish":
                published.add("fresh")
            case "mute" | "ack" | "unmute" | "subscribe" | "resume" | "restart":
                # These are not backend confirmations and cannot clear a durable stop.
                continue
            case _:
                raise ValueError(step)
    forwarded = published - stopped
    return dict(decision="accept" if pending else "reject",
                error_code=None if verified else "unsupported_feature",
                accepted_effect=bool(pending), durable_intent=bool(pending),
                execution_confirmed="old" in stopped,
                old_track_forwarded="old" in forwarded,
                other_media_forwarded={"other_connection", "other_track"} <= forwarded,
                fresh_authorised_track_forwarded="fresh" in forwarded)


def admission(steps):
    blocked, live = set(), {"old"}
    current = True
    for step in steps:
        match step:
            case "revoke" | "unknown":
                current = False
            case "disconnect":
                live.discard("old")
            case "enforce" if not current:
                blocked.add("old")
                live.discard("old")
            case "join" | "resume" | "renew":
                if "old" not in blocked:
                    live.add("old")
            case "new_admission":
                live.add("fresh")
            case _:
                raise ValueError(step)
    connected = "old" in live
    allowed = current and connected and "old" not in blocked
    return dict(old_connection_open=connected, old_media_sent=allowed, old_media_received=allowed,
                new_join_allowed="old" not in blocked, resume_allowed="old" not in blocked,
                renewal_allowed="old" not in blocked, execution_confirmed=not connected and "old" in blocked,
                affected_media_allowed=allowed, old_admission_allowed=allowed,
                fresh_authorised_connection_open="fresh" in live)


def rotation(steps):
    members = {"remaining", "revoked"}
    holders = members.copy()
    bound = disconnected = False
    for step in steps:
        match step:
            case "exclude":
                members.discard("revoked")
            case "new_epoch":
                holders = members.copy()
            case "bind_sender":
                bound = True
            case "disconnect":
                disconnected = True
            case "new_slot":
                continue
            case _:
                raise ValueError(step)
    allowed = bound and "revoked" not in holders
    return dict(affected_new_media_allowed=allowed, disconnect_confirmed_by_rekey=disconnected,
                remaining_endpoint_decrypts_new_frames=allowed and "remaining" in holders,
                revoked_endpoint_decrypts_new_frames=allowed and "revoked" in holders)


def deadline(data, steps):
    start = datetime.fromisoformat(data["ringing_anchor"])
    due = start + timedelta(milliseconds=data["ring_timeout_ms"])
    restored = datetime.fromisoformat(data["restart_or_qualified_handoff_at"])
    generation, current, empty, transitioned = 1, True, False, False
    authoritative = available = True
    cleanup = stale = restarted = False
    anchor = None
    legs = {"primary"}
    lost = set()
    removals = elapsed = 0
    for step in steps:
        match step:
            case "second_agent_leg":
                legs.add("secondary")
            case "owner_revoked":
                lost = set(legs)
                cleanup = True
            case "governor_removal" | "forged_removal" | "stale_removal" | "mixed_removal":
                if step == "governor_removal" and authoritative and available and lost & legs:
                    leg = sorted(lost & legs)[0]
                    legs.remove(leg)
                    removals += 1
                    current = bool(legs)
                    empty = not current
                    if empty:
                        anchor = "accepted_empty_roster_commit"
                        elapsed = 0
            case "wait_119_seconds":
                elapsed += 119
            case "wait_one_second":
                elapsed += 1
            case "check_empty_deadline":
                transitioned |= empty and authoritative and available and elapsed >= 120
            case "leave" if current:
                current, empty, anchor = False, True, "accepted_empty_roster_commit"
            case "join":
                current, empty, anchor = True, False, None
                legs.add("new_instance")
                generation += 1
            case "lose_anchor":
                available = False
            case "foreign_station" | "calendar":
                authoritative = False
            case "cleanup":
                cleanup = True
            case "old_intent":
                stale = generation == 1
            case "expire" | "connect" | "empty_timeout":
                if available and authoritative and (step != "empty_timeout" or empty):
                    transitioned = True  # first CAS consumes this state basis
            case "observe_empty":
                restarted = anchor is None
            case "restart" | "close" | "producer_date" | "silence":
                continue
            case _:
                raise ValueError(step)
    return dict(expected_deadline=due.isoformat().replace("+00:00", "Z"),
                remaining_ms=int((due - restored).total_seconds() * 1000),
                accepted_transitions_from_same_basis=int(transitioned), timer_restarted=restarted,
                stale_timeout_ends_call=transitioned, automatic_transition_accepted=transitioned,
                call_state_changed=transitioned, uses_author_created_at=False,
                local_media_cleanup_allowed=cleanup, roster_changed=not current or generation != 1,
                empty_window_started=empty, anchor=anchor, old_leave_may_target_rejoined_leg=stale,
                committed_removals=removals)


def media(row, compare):
    results = 0
    for probe in row["scenarios"]:
        steps = probe["steps"]
        match row["case_id"]:
            case "exact_track_stop":
                facts = track(steps)
            case "revocation_disconnect_rejoin":
                facts = admission(steps)
            case "revocation_epoch_rotation":
                facts = rotation(steps)
            case "deadline_recovery":
                facts = deadline(row["input"], steps)
            case _:
                raise ValueError("unknown media case")
        expected = {k: v for k, v in probe.items() if k not in {"name", "variant_id", "steps"}}
        if not steps or not expected:
            raise ValueError("missing media scenario trace or observations")
        for k, value in expected.items():
            results += compare(facts[k], value)
    return results
