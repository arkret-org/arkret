"""Bounded UAA verifier after static signatures and complete chain validation."""
from typing import NamedTuple

from . import explore


class State(NamedTuple):
    generation: int = 1
    revision: int = 1
    revoked: bool = False
    frozen: bool = False
    pending: bool = False


def edges(state):
    # Reads, known replays and unauthenticated inputs cannot mutate pins.
    for action in ("historical", "stale policy", "stale anchor", "invalid signature"):
        yield action, state
    if state.frozen:
        return
    for conflict in ("same generation different digest", "same revision different digest"):
        yield conflict, state._replace(frozen=True)
    if state.revision < 3:
        yield "approved policy", state._replace(revision=state.revision + 1)
    if state.generation < 4:
        yield "approved handover", state._replace(generation=state.generation + 1, pending=True)
    if not state.revoked:
        yield "revoke", state._replace(revoked=True, pending=False)
    if state.pending and not state.revoked:
        yield "fresh proof", state._replace(pending=False)
    if not (state.revoked or state.pending):
        yield "admit live", state


def invariant(old, action, new):
    assert new.generation >= old.generation and new.revision >= old.revision
    assert not old.revoked or new.revoked
    assert not old.frozen or new == old
    if action == "admit live":
        assert not (old.pending or old.revoked or old.frozen)
    if action == "approved handover":
        assert new.generation == old.generation + 1 and new.pending
    if action == "approved policy":
        assert new.revision == old.revision + 1 and new.generation == old.generation
    if action.startswith("same "):
        assert new.frozen
    if action in ("historical", "stale policy", "stale anchor", "invalid signature"):
        assert new == old


def explore_authorization():
    return explore(State(), edges, invariant)
