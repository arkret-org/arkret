"""Atomic device revocation and competing secret-storage pointer swaps."""
from typing import NamedTuple

from . import artifact, explore


class State(NamedTuple):
    revoked: bool = False
    consumed: bool = False
    fenced: bool = False
    pointer: int = 0
    erased: bool = False


def edges(s, mutate=False):
    yield "failure or exact replay", s
    if not s.revoked:
        yield "approve", State(True, True, True)
        if mutate == "skip approval":
            yield "invalid", State(True, False, True)
        if mutate == "unqualified depth":
            yield "unqualified", State(True, True, False)
    elif not s.pointer:
        for winner in (1, 2):
            yield ("compare and swap", winner), s._replace(pointer=winner)
        if mutate == "premature finality":
            yield "erase active", s._replace(erased=True)
    else:
        yield "erase superseded", s._replace(erased=True)
        yield "stale swap", s


def safe(s):
    return s.revoked == s.consumed == s.fenced and (not s.erased or bool(s.pointer)) and (not s.pointer or s.revoked)


def check(s, action, t):
    assert t.revoked == t.consumed == t.fenced
    assert not s.revoked or t.revoked
    assert not t.erased or t.pointer
    assert not s.pointer or s.pointer == t.pointer
    assert not t.pointer or t.revoked
    assert not s.erased or t.erased
    if action in ("unqualified", "failure or exact replay", "stale swap"):
        assert t == s


def run():
    defs = artifact("schemas/security-transaction.schema.json")["$defs"]
    assert "revoke_event_id" in defs["device_revoke_approval"]["required"]
    paths = explore(State(), edges, check)
    assert {s.pointer for s in paths if s.erased} == {1, 2}
    return paths
