"""FSM-8: freeze, bounded buffering, durable backfill and resume."""
from typing import NamedTuple

from . import artifact, explore


class State(NamedTuple):
    head: int = 0
    target: int = -1
    saved: int = 0
    cursor: int = -1
    buffered: tuple = ()
    connected: bool = False
    allowed: bool = True


def edges(s):
    if s.head < 4:
        yield "commit", s._replace(head=s.head + 1)
    if not s.allowed:
        yield "grant", s._replace(allowed=True)
        return
    yield "revoke", State(head=s.head, allowed=False)
    yield "expire", State(head=s.head, saved=s.saved)
    yield "crash", s._replace(buffered=(), connected=False)
    yield "disk full", s
    if s.target < 0:
        yield "freeze", s._replace(target=s.head, connected=True)
        return
    if s.saved < s.target:
        yield "scan", s._replace(saved=s.saved + 1)
    elif s.cursor < 0:
        yield "ready", s._replace(cursor=s.target)
    elif not s.connected:
        yield "catchup", s._replace(connected=True)
    elif s.buffered:
        first, *rest = s.buffered
        yield "apply", s._replace(saved=max(first, s.saved), buffered=tuple(rest))
    elif s.saved > s.cursor:
        yield "checkpoint", s._replace(cursor=s.saved)
    if s.connected:
        # Resume starts at the durable cursor, even after data was already
        # applied before a disconnect. Deduplicate by durable stream position.
        floor = max(s.target, s.cursor)
        last = s.buffered[-1] if s.buffered else max(floor, s.saved)
        if floor < s.saved:
            yield "replay", s
        if last < s.head:
            if len(s.buffered) == 2:
                yield "overflow", s._replace(connected=False, buffered=())
            else:
                yield "data", s._replace(buffered=s.buffered + (last + 1,))


def check(s, action, t):
    assert t.cursor <= t.saved <= t.head and len(t.buffered) <= 2
    assert t.saved <= s.saved + 1
    assert t.cursor < 0 or t.saved >= t.target >= 0
    if not t.allowed:
        assert not t.buffered and t.target == t.cursor == -1
    if action in {"crash", "disk full", "overflow"}:
        assert (s.saved, s.cursor, s.target) == (t.saved, t.cursor, t.target)
    if action == "catchup":
        assert s.cursor >= 0


def run():
    paths = explore(State(), edges, check)
    # Reverse reachability with stable head, rights, retention and storage.
    good = {s for s in paths if s.allowed and s.cursor == s.head}
    while True:
        more = {s for s in paths if s.allowed and s not in good and any(
            t in good for a, t in edges(s)
            if a in {"freeze", "ready", "scan", "catchup", "apply", "checkpoint", "data", "overflow"}
        )}
        if not more:
            break
        good.update(more)
    assert good == {s for s in paths if s.allowed}
    return paths


def groups(streams, explicit, actors):
    params = artifact("schemas/committed-event-subscribe-frame.schema.json")["$defs"]
    limit = params["events_subscribe_parameters"]["properties"]["stream_refs"]["maxItems"]
    eligible = [ref for ref, owner, private in streams
                if (ref in explicit if explicit else not private)
                and (not actors or owner in actors)]
    return [eligible[i:i + limit] for i in range(0, len(eligible), limit)]


def advance(saved, target, page, *, durable, complete_scan):
    """One stream. Inputs are verified (position, commit_id) pairs, in scan order."""
    if not durable or not complete_scan:
        return saved
    result = dict(saved)
    for position, commit in page:
        if position in result:
            if result[position] != commit:
                raise ValueError("conflicting commit at an applied position")
            continue
        if position != max(result, default=-1) + 1:
            raise ValueError("history gap")
        if position == target[0] and commit != target[1]:
            raise ValueError("wrong frozen head")
        result[position] = commit
    if target[0] in result and result[target[0]] != target[1]:
        raise ValueError("frozen head conflicts with durable history")
    return result


def stage(channels, channel, frame, max_frames, max_bytes):
    """Bound the aggregate buffer, dropping only the overflowing live channel."""
    count = sum(map(len, channels.values()))
    size = sum(len(item) for frames in channels.values() for item in frames)
    if count >= max_frames or size + len(frame) > max_bytes:
        return {k: v for k, v in channels.items() if k != channel}, False
    return {**channels, channel: channels.get(channel, ()) + (frame,)}, True
