"""Independent micro-graph oracle and replay regressions for fair pending executions."""
from dataclasses import replace
from random import Random
from unittest import TestCase

from tools.formal import (
    SEARCH_LIMIT,
    VERIFIED_NO_COUNTEREXAMPLE,
    Edge,
    FairLassoTrace,
    FiniteFailureTrace,
    search,
    verify_counterexample,
)

REQUEST = ("req", 0)


class Graph:
    def __init__(self, rows, weak=(), strong=(), pending_fn=None, safe_fn=None, terminal_fn=None):
        self.initial = rows[0][0]
        self.fairness = weak, strong
        self.pending_fn = pending_fn
        self.safe_fn = safe_fn
        self.terminal_fn = terminal_fn
        self.graph = {}
        for i, (source, action, target) in enumerate(rows):
            self.graph.setdefault(source, []).append(Edge(i, action, target))
            self.graph.setdefault(target, [])

    def edges(self, state):
        return self.graph[state]

    def enabled_actions(self, state):
        return {edge.action for edge in self.edges(state)}

    def pending(self, state, instance):
        if self.pending_fn is not None:
            return self.pending_fn(state, instance)
        return instance == REQUEST and state != "done"

    def terminal(self, state):
        if self.terminal_fn is not None:
            return self.terminal_fn(state)
        return state == "done"

    def safe(self, state):
        if self.safe_fn is not None:
            return self.safe_fn(state)
        return True


def oracle(model, instance=REQUEST):
    """Brute-force 2^|E| strongly-connected edge-subset oracle hard-gated to |V|<=6 and |E|<=12."""
    total_vertices = len(model.graph)
    total_edges = sum(len(edges) for edges in model.graph.values())
    if total_vertices > 6 or total_edges > 12:
        raise ValueError(f"micrograph limit exceeded: |V|={total_vertices}, |E|={total_edges}")
    reachable = {model.initial}
    for _ in range(total_vertices):
        reachable |= {e.target for s in reachable for e in model.edges(s)}
    pending_states = {s for s in reachable if model.pending(s, instance)}
    edges = [(s, e) for s in pending_states for e in model.edges(s) if e.target in pending_states]
    weak, strong = model.fairness
    for mask in range(1, 1 << len(edges)):
        support = [(s, e) for i, (s, e) in enumerate(edges) if mask & (1 << i)]
        states = {s for s, _ in support} | {e.target for _, e in support}
        taken = {e.action for _, e in support}
        if any(all(a in model.enabled_actions(s) for s in states) for a in set(weak) - taken):
            continue
        if any(any(a in model.enabled_actions(s) for s in states) for a in set(strong) - taken):
            continue
        for start in states:
            seen = {start}
            for _ in states:
                seen |= {e.target for s, e in support if s in seen}
            if seen != states:
                break
        else:
            return True
    return False


class FairnessTests(TestCase):
    def compare(self, graph, instance=REQUEST):
        result = search(graph, instance)
        self.assertEqual(oracle(graph, instance), isinstance(result, FairLassoTrace), graph.graph)
        if isinstance(result, FairLassoTrace):
            self.assertTrue(verify_counterexample(graph, result))
            other = ("req", 99)
            self.assertFalse(verify_counterexample(graph, replace(result, tracked_instance=other)))
            self.assertFalse(verify_counterexample(graph, replace(result, cycle=())))
            return result
        self.assertEqual(result, VERIFIED_NO_COUNTEREXAMPLE)
        return None

    def test_four_discriminating_graphs_and_unfair_walk_rejection(self):
        base = [("A", "go", "B"), ("B", "back", "A"), ("A", "finish", "done")]

        # Graph 1: mandatory disabling vertex B for weak fairness when finish has no internal edge.
        g1_weak = Graph(base + [("A", "idle", "A")], weak=("finish",))
        trace1 = self.compare(g1_weak)
        self.assertEqual(tuple(e.action for e in trace1.cycle), ("go", "back"))
        idle_edge = next(e for e in g1_weak.edges("A") if e.action == "idle")
        unfair_a_loop = FairLassoTrace(
            REQUEST, 0, (), (idle_edge,), g1_weak.fairness, (frozenset(g1_weak.enabled_actions("A")),)
        )
        self.assertFalse(verify_counterexample(g1_weak, unfair_a_loop))
        self.assertIsNone(self.compare(Graph(base + [("A", "idle", "A")], strong=("finish",))))

        # Graph 2: sub-SCC decomposition after removing S_bad={A}, fallback self-loop B->B.
        g2_strong = Graph(base + [("B", "idle", "B")], strong=("finish",))
        trace2 = self.compare(g2_strong)
        self.assertEqual(tuple(e.action for e in trace2.cycle), ("idle",))

        # Graph 3: non-elementary closed walk O->L->O->R->O and completing-b variant.
        oloro_rows = [("O", "a", "L"), ("L", "l", "O"), ("O", "b", "R"), ("R", "r", "O")]
        g3 = Graph(oloro_rows, strong=("a", "b"))
        trace3 = self.compare(g3)
        self.assertEqual(tuple(e.action for e in trace3.cycle), ("a", "l", "b", "r"))
        left_only = FairLassoTrace(
            REQUEST,
            0,
            (),
            (g3.edges("O")[0], g3.edges("L")[0]),
            g3.fairness,
            (frozenset(g3.enabled_actions("O")), frozenset(g3.enabled_actions("L"))),
        )
        self.assertFalse(verify_counterexample(g3, left_only))
        self.assertIsNone(self.compare(Graph(oloro_rows[:2] + [("O", "b", "done")], strong=("a", "b"))))

        # Graph 4 (Round 7): partial-SCC weak action w: A->B WITH internal edge + strong x: A->A.
        g4 = Graph([("A", "x", "A"), ("A", "w", "B"), ("B", "r", "A")], weak=("w",), strong=("x",))
        trace4 = self.compare(g4)
        self.assertCountEqual(tuple(e.action for e in trace4.cycle), ("x", "w", "r"))
        x_only = FairLassoTrace(
            REQUEST, 0, (), (g4.edges("A")[0],), g4.fairness, (frozenset(g4.enabled_actions("A")),)
        )
        self.assertFalse(verify_counterexample(g4, x_only))
        self.assertEqual(search(g4, REQUEST, limit=1), SEARCH_LIMIT)
        self.assertEqual(search(g4, REQUEST, limit=0), SEARCH_LIMIT)

    def test_unique_instance_activation_and_anti_reuse(self):
        # Distinct (request_id, instance_uid) across sequential creations: ("req", 0) settles, ("req", 1) loops.
        seq_rows = [
            ("boot", "create0", "p0"),
            ("p0", "settle0", "gap"),
            ("gap", "create1", "p1"),
            ("p1", "spin", "p1"),
        ]
        seq_graph = Graph(
            seq_rows,
            pending_fn=lambda s, inst: (inst == ("req", 0) and s == "p0") or (inst == ("req", 1) and s == "p1"),
            terminal_fn=lambda s: False,
        )
        self.assertIsNone(self.compare(seq_graph, ("req", 0)))
        trace_req1 = self.compare(seq_graph, ("req", 1))
        self.assertEqual(trace_req1.activation_step, 3)
        self.assertFalse(verify_counterexample(seq_graph, replace(trace_req1, activation_step=1)))

        # Illegal reuse of the same ("req", 0) after settlement (True -> False -> True) is rejected.
        reused_rows = [
            ("p0", "settle", "gap"),
            ("gap", "recreate_same_uid", "p0_again"),
            ("p0_again", "spin", "p0_again"),
        ]
        reused_graph = Graph(
            reused_rows,
            pending_fn=lambda s, inst: inst == REQUEST and s in ("p0", "p0_again"),
            terminal_fn=lambda s: False,
        )
        with self.assertRaisesRegex(ValueError, "reused tracked_instance"):
            search(reused_graph, REQUEST)
        forged_reuse = FairLassoTrace(
            REQUEST,
            0,
            (reused_graph.edges("p0")[0], reused_graph.edges("gap")[0]),
            (reused_graph.edges("p0_again")[0],),
            reused_graph.fairness,
            (
                frozenset(reused_graph.enabled_actions("p0")),
                frozenset(reused_graph.enabled_actions("gap")),
                frozenset(reused_graph.enabled_actions("p0_again")),
            ),
        )
        self.assertFalse(verify_counterexample(reused_graph, forged_reuse))
        with self.assertRaises(ValueError):
            search(seq_graph, ("only_one_element",))

    def test_parallel_edges_finite_failures_and_hard_oracle_bounds(self):
        # Parallel edges between A and B preserve distinct edge_id values.
        parallel = Graph([("A", "p", "B"), ("A", "p", "B"), ("B", "q", "A")], strong=("p", "q"))
        trace = self.compare(parallel)
        forged_edge = Edge(999, trace.cycle[0].action, trace.cycle[0].target)
        forged_trace = replace(trace, cycle=(forged_edge,) + trace.cycle[1:])
        self.assertFalse(verify_counterexample(parallel, forged_trace))

        # Safety invariant failure and deadlock produce FiniteFailureTrace verified independently.
        unsafe_graph = Graph([("A", "boom", "bad")], safe_fn=lambda s: s != "bad")
        inv_trace = search(unsafe_graph, REQUEST)
        self.assertIsInstance(inv_trace, FiniteFailureTrace)
        self.assertEqual(inv_trace.reason, "invariant")
        self.assertTrue(verify_counterexample(unsafe_graph, inv_trace))
        self.assertFalse(verify_counterexample(unsafe_graph, replace(inv_trace, reason="deadlock")))

        deadlock_graph = Graph([("A", "stall", "stuck")], terminal_fn=lambda s: s == "done")
        dl_trace = search(deadlock_graph, REQUEST)
        self.assertIsInstance(dl_trace, FiniteFailureTrace)
        self.assertEqual(dl_trace.reason, "deadlock")
        self.assertTrue(verify_counterexample(deadlock_graph, dl_trace))
        self.assertFalse(verify_counterexample(deadlock_graph, replace(dl_trace, reason="invariant")))

        # Hard bounds: |V| > 6 or |E| > 12 (including parallel edges) must raise ValueError.
        self.compare(Graph([(0, 0, 0)] * 12))
        with self.assertRaises(ValueError):
            oracle(Graph([(0, 0, 0)] * 13))
        with self.assertRaises(ValueError):
            oracle(Graph([(i, 0, (i + 1) % 7) for i in range(7)]))

    def test_seeded_multigraphs(self):
        rng = Random(811)
        for _ in range(150):
            n = rng.randrange(1, 6)
            rows = [(i, rng.randrange(4), rng.randrange(n)) for i in range(n)]
            extra = rng.randrange(0, 13 - n)
            rows.extend((rng.randrange(n), rng.randrange(4), rng.choice([rng.randrange(n), "done"])) for _ in range(extra))
            self.compare(Graph(rows, (0, 1), (2, 3)))
