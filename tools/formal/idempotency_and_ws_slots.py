"""MIMI 2-layer retry identity, WS connection slot auth & replacement, direct genesis, and pending poll."""
from typing import NamedTuple


class State(NamedTuple):
    slots: tuple = ("pending", "pending")
    ws_replaced: bool = False
    expired: bool = False
    cleanup: bool = False
    cached: str = ""
    winner: str = ""
    mimi_slot: str = ""
    mimi_effects: int = 0
    mimi_isolated: bool = False
    violation: str = ""


def safe(s):
    return (
        not s.violation
        and s.cached in ("", "cleanup")
        and (not s.cached or s.cleanup)
        and s.winner in ("", "A", "B")
        and all(p in ("pending", "active", "1002", "1008") for p in s.slots)
        and s.mimi_slot in ("", "E1", "E2")
        and s.mimi_effects <= 1
        and (s.mimi_effects == 1) == (s.mimi_slot in ("E1", "E2"))
    )


def edges(s, mutate=False):
    if not s.expired:
        yield "timeout", s._replace(expired=True)

    # Independent WebSocket connection local single-slot auth and slot replacement.
    for i, phase in enumerate(s.slots):
        if phase in ("pending", "active"):
            result = "1002" if phase == "active" else "1008" if s.expired else "active"
            viol = s.violation
            if mutate == "expired slot" and result == "1008":
                result, viol = "active", "expired_ws_slot_accepted"
            elif mutate == "duplicate authentication" and result == "1002":
                result, viol = "active", "duplicate_ws_auth_accepted"
            slots = list(s.slots)
            slots[i] = result
            yield ("auth", i), s._replace(slots=tuple(slots), violation=viol)

    if not s.ws_replaced and s.slots == ("1002", "1008"):
        if mutate == "inherit replaced ws auth" and s.expired:
            yield "replace ws slot", s._replace(
                ws_replaced=True,
                slots=("active", s.slots[1]),
                violation="replaced_ws_inherited_auth",
            )
        else:
            yield "replace ws slot", s._replace(ws_replaced=True, slots=("pending", s.slots[1]))

    # MLS recovery scope: non-terminal pending poll MUST NOT freeze in idempotency cache.
    if not s.cleanup:
        yield "settle", s._replace(cleanup=True)
    yield "poll", s._replace(cached="cleanup" if s.cleanup else "pending" if mutate is True else "")

    # Direct conversation genesis race: single immutable winner.
    for unit in ("A", "B"):
        if mutate == "replace winner" and s.winner and s.winner != unit:
            yield ("genesis", unit), s._replace(winner=unit, violation="genesis_winner_replaced")
        else:
            yield ("genesis", unit), s._replace(winner=s.winner or unit)

    # 0805 MIMI 2-layer retry identity: (authenticated_caller_service_id, operation_id, Idempotency-Key).
    # 1. Missing signer evidence returns 409 dependency_missing and MUST NOT occupy the success slot.
    if not s.mimi_slot:
        if mutate == "cache dependency_missing":
            yield "mimi missing evidence 409", s._replace(
                mimi_slot="409_dependency_missing", violation="dependency_missing_occupied_slot"
            )
        else:
            yield "mimi missing evidence 409", s

    # 2. Concurrent dual valid evidence supplements ("E1", "E2") linearize to a single applied effect.
    for supp in ("E1", "E2"):
        if not s.mimi_slot:
            yield ("mimi supplement", supp), s._replace(mimi_slot=supp, mimi_effects=1)
        elif s.mimi_slot in ("E1", "E2"):
            if mutate == "double mimi effect" and supp != s.mimi_slot:
                yield ("mimi supplement", supp), s._replace(
                    mimi_effects=min(2, s.mimi_effects + 1), violation="double_mimi_effect_applied"
                )
            else:
                yield ("mimi supplement", supp), s

    # 3. Same (caller_service_id, operation_id, Idempotency-Key) with mismatched payload -> 409 duplicate_conflict.
    if s.mimi_slot in ("E1", "E2"):
        if mutate == "overwrite mimi conflict":
            yield "mimi conflict 409", s._replace(
                mimi_slot="conflict",
                mimi_effects=min(2, s.mimi_effects + 1),
                violation="mimi_conflict_overwrote_slot",
            )
        else:
            yield "mimi conflict 409", s

    # 4. Cross-caller ("svc2", "mimi.add", "k1") and cross-operation ("svc1", "mimi.remove", "k1") isolation.
    if not s.mimi_isolated:
        if mutate == "drop caller from idempotency key" and s.mimi_slot:
            yield "mimi cross caller", s._replace(violation="cross_caller_key_collision")
        else:
            yield "mimi cross caller", s._replace(mimi_isolated=True)

        if mutate == "drop operation from idempotency key" and s.mimi_slot:
            yield "mimi cross operation", s._replace(violation="cross_operation_key_collision")
        else:
            yield "mimi cross operation", s._replace(mimi_isolated=True)


def check(s, action, t):
    assert safe(t)
    if action == "poll" and s.cleanup:
        assert t.cached == "cleanup"
    if action in ("mimi missing evidence 409", "mimi conflict 409"):
        assert t == s
    if isinstance(action, tuple) and action[0] == "genesis":
        assert t.winner == (s.winner or action[1])
    if s.winner:
        assert t.winner == s.winner
    if isinstance(action, tuple) and action[0] == "auth":
        i = action[1]
        assert s.slots[1 - i] == t.slots[1 - i]
        if s.slots[i] == "active":
            assert t.slots[i] == "1002"
        elif s.expired:
            assert t.slots[i] == "1008"
        else:
            assert t.slots[i] == "active"
