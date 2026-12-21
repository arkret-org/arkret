"""FSM-1. Two renewals, two erasure objects, qualified depth continuation, and four irreversible steps."""
from typing import NamedTuple

from . import artifact, explore


class State(NamedTuple):
    prefix: int = 0
    remaining: int = 3
    paused: bool = False
    consumed: tuple = ()
    violation: str = ""


def safe(s):
    return (
        not s.violation
        and 0 <= s.prefix <= 4
        and 0 <= s.remaining <= 3
        and (s.prefix == 4) == (not s.remaining)
        and (s.prefix >= 3 or s.remaining == 3)
        and len(set(s.consumed)) == len(s.consumed) <= 2
    )


def edges(s, mutate=False):
    basis = (s.prefix, s.remaining, len(s.consumed))
    for old in s.consumed:
        yield ("recover", old), s
    yield "expired unused", s
    yield "wrong basis", s
    if s.prefix == 4:
        return
    if s.paused:
        if mutate == "skip approval":
            yield "resume", s._replace(paused=False, violation="skip_approval")
        if mutate == "unqualified depth":
            yield "unqualified depth", s._replace(paused=False, violation="unqualified_depth_continue")
        else:
            yield "unqualified depth", s
        if not s.prefix and len(s.consumed) < 2:
            yield "replace", s._replace(paused=False, consumed=s.consumed + (basis,))
        if s.prefix and len(s.consumed) < 2:
            yield "renew", s._replace(paused=False, consumed=s.consumed + (basis,))
        return
    yield "timeout", s._replace(paused=True)
    if s.prefix < 3:
        if mutate == "premature finality" and s.prefix == 2:
            yield "step", s._replace(prefix=3, remaining=0)
        yield "step", s._replace(prefix=s.prefix + 1)
    else:
        for bit in (1, 2):
            if bit & s.remaining:
                left = s.remaining ^ bit
                yield ("erase", bit), s._replace(prefix=3 if left else 4, remaining=left)


def check(s, action, t):
    assert safe(t)
    assert s.prefix <= t.prefix <= s.prefix + 1
    assert t.remaining & s.remaining == t.remaining
    assert (t.prefix == 4) == (not t.remaining)
    assert t.consumed[:len(s.consumed)] == s.consumed
    if action in ("renew", "replace"):
        assert s.paused and s.prefix < 4 and not t.paused
        assert (action == "replace") == (s.prefix == 0)
        assert (t.prefix, t.remaining) == (s.prefix, s.remaining)
        assert len(set(t.consumed)) == len(s.consumed) + 1
    elif s.paused or action in ("expired unused", "wrong basis", "unqualified depth") or (
        isinstance(action, tuple) and action[0] == "recover"
    ):
        assert t == s


def run():
    defs = artifact("schemas/security-transaction.schema.json")["$defs"]
    assert defs["security_rotation_accepted_steps"]["maxItems"] == 4
    assert defs["security_transaction_continue_request_body"]["required"] == ["aa_rotation_approval"]
    paths = explore(State(), edges, check)
    # If fresh approvals and sufficient time are provided, no accepted
    # irreversible prefix can strand the remaining work within this bound.
    for start in paths:
        if start.paused and len(start.consumed) == 2:
            # Third timeout: this finite environment has no fresh approval.
            # Recovery must remain blocked, never counted as successful progress.
            assert all(t == start for _, t in edges(start))
            continue
        s = start
        while s.prefix < 4:
            s = next(t for a, t in edges(s) if t != s and a != "timeout")
    return paths
