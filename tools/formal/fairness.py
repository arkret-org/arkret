"""Bounded search for safety failures and fair executions that never settle a tracked instance."""
from collections import deque
from dataclasses import dataclass

VERIFIED_NO_COUNTEREXAMPLE = "VERIFIED_NO_COUNTEREXAMPLE"
SEARCH_LIMIT = "SEARCH_LIMIT"


@dataclass(frozen=True)
class Edge:
    edge_id: object
    action: object
    target: object


@dataclass(frozen=True)
class FairLassoTrace:
    tracked_instance: tuple
    activation_step: int
    prefix: tuple
    cycle: tuple
    fairness_spec: tuple
    orig_enabled: tuple


@dataclass(frozen=True)
class FiniteFailureTrace:
    prefix: tuple
    reason: str


def _valid_instance(instance):
    return isinstance(instance, tuple) and len(instance) == 2


def components(graph, vertices):
    """Iterative Tarjan SCC decomposition restricted to the induced pending subgraph."""
    index, low, stack, active = {}, {}, [], set()
    for root in vertices:
        if root in index:
            continue
        frames = [(root, None)]
        while frames:
            v, it = frames[-1]
            if it is None:
                index[v] = low[v] = len(index)
                stack.append(v)
                active.add(v)
                it = iter(graph[v])
                frames[-1] = (v, it)
            edge = next(it, None)
            if edge is not None:
                w = edge.target
                if w in vertices:
                    if w not in index:
                        frames.append((w, None))
                    elif w in active:
                        low[v] = min(low[v], index[w])
                continue
            frames.pop()
            if frames:
                parent = frames[-1][0]
                low[parent] = min(low[parent], low[v])
            if low[v] == index[v]:
                group = {}
                while True:
                    w = stack.pop()
                    active.remove(w)
                    group[w] = None
                    if w == v:
                        break
                yield group


def paths_to(parent, v):
    path = []
    while parent[v] is not None:
        v, edge = parent[v]
        path.append(edge)
    return tuple(reversed(path))


def connect(graph, group, source, target):
    queue = deque([source])
    parent = {source: None}
    while queue:
        v = queue.popleft()
        if v == target:
            return paths_to(parent, v)
        for edge in graph[v]:
            if edge.target in group and edge.target not in parent:
                parent[edge.target] = v, edge
                queue.append(edge.target)
    raise ValueError("disconnected witness")


def witness(graph, group, enabled, representatives, weak, strong, anchor):
    """Construct a replayable closed walk covering representatives, disabling vertices, and fallback."""
    steps = []
    current = anchor
    for action in dict.fromkeys((*weak, *strong)):
        if action in representatives:
            source, edge = representatives[action]
            steps.extend(connect(graph, group, current, source))
            steps.append(edge)
            current = edge.target
        elif action in weak:
            target = next(v for v in group if action not in enabled[v])
            steps.extend(connect(graph, group, current, target))
            current = target
    if not steps:
        edge = next(e for e in graph[current] if e.target in group)
        steps.append(edge)
        current = edge.target
    steps.extend(connect(graph, group, current, anchor))
    return tuple(steps)


def _check_unique_instance_lifecycle(graph, pending):
    settled_frontier = deque(
        edge.target
        for v in pending
        for edge in graph[v]
        if edge.target not in pending
    )
    seen_after_settle = set(settled_frontier)
    while settled_frontier:
        v = settled_frontier.popleft()
        for edge in graph[v]:
            w = edge.target
            if w in pending:
                raise ValueError("reused tracked_instance after settlement")
            if w not in seen_after_settle:
                seen_after_settle.add(w)
                settled_frontier.append(w)


def search(model, instance, limit=50000):
    """Explore bounded state space for safety/deadlock failures or fair pending livelocks."""
    if not _valid_instance(instance):
        raise ValueError("tracked_instance must be a (request_id, instance_uid) pair")
    if limit < 1:
        return SEARCH_LIMIT
    parent = {model.initial: None}
    graph, enabled = {}, {}
    queue = deque(parent)
    while queue:
        v = queue.popleft()
        edges = graph[v] = tuple(model.edges(v))
        enabled[v] = frozenset(model.enabled_actions(v))
        if len({e.edge_id for e in edges}) != len(edges):
            raise ValueError("ambiguous edge identity")
        if {e.action for e in edges} != enabled[v]:
            raise ValueError("incomplete transition relation")
        if not model.safe(v) or (not edges and not model.terminal(v)):
            reason = "invariant" if not model.safe(v) else "deadlock"
            trace = FiniteFailureTrace(paths_to(parent, v), reason)
            if not verify_counterexample(model, trace):
                raise ValueError("unreplayable finite failure")
            return trace
        for edge in edges:
            if edge.target not in parent:
                if len(parent) >= limit:
                    return SEARCH_LIMIT
                parent[edge.target] = v, edge
                queue.append(edge.target)
    weak, strong = model.fairness
    pending = {v: None for v in graph if model.pending(v, instance)}
    _check_unique_instance_lifecycle(graph, pending)
    work = deque(components(graph, pending))
    while work:
        group = work.popleft()
        reps = {}
        for v in group:
            for edge in graph[v]:
                if edge.target in group:
                    reps.setdefault(edge.action, (v, edge))
        if not reps or any(a not in reps and all(a in enabled[v] for v in group) for a in weak):
            continue
        missing = set(strong).difference(reps)
        reduced = {v: None for v in group if missing.isdisjoint(enabled[v])}
        if len(reduced) != len(group):
            work.extend(components(graph, reduced))
            continue
        anchor = next(reversed(group))
        prefix = paths_to(parent, anchor)
        cycle = witness(graph, group, enabled, reps, weak, strong, anchor)
        states = [model.initial, *(e.target for e in prefix + cycle)]
        activation = next(i for i, s in enumerate(states) if s in pending)
        trace = FairLassoTrace(
            instance,
            activation,
            prefix,
            cycle,
            model.fairness,
            tuple(enabled[s] for s in states[:-1]),
        )
        if not verify_counterexample(model, trace):
            raise ValueError("unreplayable counterexample")
        return trace
    return VERIFIED_NO_COUNTEREXAMPLE


def verify_counterexample(model, trace):
    """Independently replay transitions and verify obligations in a single linear cycle pass."""
    state = model.initial
    if isinstance(trace, FiniteFailureTrace):
        for edge in trace.prefix:
            edges = tuple(model.edges(state))
            enabled = frozenset(model.enabled_actions(state))
            if len({e.edge_id for e in edges}) != len(edges) or {e.action for e in edges} != enabled:
                return False
            if edge not in edges or edge.action not in enabled:
                return False
            state = edge.target
        if trace.reason == "invariant":
            return not model.safe(state)
        if trace.reason == "deadlock":
            return model.safe(state) and not tuple(model.edges(state)) and not model.terminal(state)
        return False
    if not isinstance(trace, FairLassoTrace):
        return False
    if not _valid_instance(trace.tracked_instance):
        return False
    if not trace.cycle or trace.fairness_spec != model.fairness:
        return False
    if not 0 <= trace.activation_step <= len(trace.prefix):
        return False
    if len(trace.orig_enabled) != len(trace.prefix) + len(trace.cycle):
        return False
    for i, edge in enumerate(trace.prefix):
        if model.pending(state, trace.tracked_instance) != (i >= trace.activation_step):
            return False
        edges = tuple(model.edges(state))
        enabled = frozenset(model.enabled_actions(state))
        if len({e.edge_id for e in edges}) != len(edges) or {e.action for e in edges} != enabled:
            return False
        if edge not in edges or enabled != trace.orig_enabled[i] or edge.action not in enabled:
            return False
        state = edge.target
    anchor = state
    weak, strong = model.fairness
    ever_enabled = set()
    continuously_enabled = None
    executed_actions = set()
    offset = len(trace.prefix)
    for j, edge in enumerate(trace.cycle):
        if not model.pending(state, trace.tracked_instance):
            return False
        edges = tuple(model.edges(state))
        enabled = frozenset(model.enabled_actions(state))
        if len({e.edge_id for e in edges}) != len(edges) or {e.action for e in edges} != enabled:
            return False
        if edge not in edges or enabled != trace.orig_enabled[offset + j] or edge.action not in enabled:
            return False
        ever_enabled.update(enabled)
        if continuously_enabled is None:
            continuously_enabled = set(enabled)
        else:
            continuously_enabled.intersection_update(enabled)
        executed_actions.add(edge.action)
        state = edge.target
    return (
        state == anchor
        and model.pending(state, trace.tracked_instance)
        and continuously_enabled.intersection(weak) <= executed_actions
        and ever_enabled.intersection(strong) <= executed_actions
    )
