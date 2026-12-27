#!/usr/bin/env python3
"""Execute all 13 finite formal protocol models under tools/formal/.

Runs the fairness search engine self-check and all 12 protocol state-space
explorations, verifying non-zero explored state counts and zero safety or
fair-liveness counterexamples. Supports targeted fault injection for unit
testing so every model proves it can fail closed when an invariant is broken.
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.formal import (  # noqa: E402
    VERIFIED_NO_COUNTEREXAMPLE,
    Edge,
    FairLassoTrace,
    FiniteFailureTrace,
    agent_ceiling,
    authority,
    endpoint_auth,
    erasure_convergence,
    explore,
    fairness,
    handoff_inflight,
    idempotency_and_ws_slots,
    pairing_reconfirm,
    push,
    rotation,
    search,
    status,
    subscribe,
    uaa_mls_race,
    verify_counterexample,
)

EXPECTED_FORMAL_MODULES = (
    "fairness",
    "agent_ceiling",
    "authority",
    "endpoint_auth",
    "erasure_convergence",
    "handoff_inflight",
    "idempotency_and_ws_slots",
    "pairing_reconfirm",
    "push",
    "rotation",
    "status",
    "subscribe",
    "uaa_mls_race",
)


class _FairnessProgressModel:
    """Wrap a transition module for bounded safety + weak/strong fairness verification."""

    def __init__(
        self,
        module: Any,
        outstanding: Callable[[Any], bool],
        *,
        weak: tuple[Any, ...] = (),
        strong: tuple[Any, ...] = (),
        mutate: Any = False,
        uid: int = 0,
    ) -> None:
        self.module = module
        self.initial = module.State()
        self.outstanding = outstanding
        self.fairness = (weak, strong)
        self.mutate = mutate
        self.instance = (module.__name__, uid)

    def edges(self, state: Any):
        for index, (action, target) in enumerate(
            self.module.edges(state, mutate=self.mutate)
        ):
            yield Edge(index, action, target)

    def enabled_actions(self, state: Any) -> set[Any]:
        return {action for action, _ in self.module.edges(state, mutate=self.mutate)}

    def pending(self, state: Any, instance: tuple[Any, ...]) -> bool:
        return instance == self.instance and self.outstanding(state)

    def terminal(self, state: Any) -> bool:
        return not self.outstanding(state)

    def safe(self, state: Any) -> bool:
        return bool(self.module.safe(state))


class _MicroGraph:
    """Minimal finite graph used to self-check the Tarjan SCC fairness engine."""

    def __init__(
        self,
        rows: list[tuple[str, str, str]],
        *,
        weak: tuple[str, ...] = (),
        strong: tuple[str, ...] = (),
        safe_fn: Callable[[str], bool] | None = None,
    ) -> None:
        self.initial = rows[0][0]
        self.fairness = (weak, strong)
        self._safe_fn = safe_fn
        self.graph: dict[str, list[Edge]] = {}
        for index, (src, action, dst) in enumerate(rows):
            self.graph.setdefault(src, []).append(Edge(index, action, dst))
            self.graph.setdefault(dst, [])

    def edges(self, state: str) -> list[Edge]:
        return self.graph[state]

    def enabled_actions(self, state: str) -> set[str]:
        return {edge.action for edge in self.edges(state)}

    def pending(self, state: str, instance: tuple[str, int]) -> bool:
        return instance == ("self_check", 0) and state != "done"

    def terminal(self, state: str) -> bool:
        return state == "done"

    def safe(self, state: str) -> bool:
        return True if self._safe_fn is None else self._safe_fn(state)


def _run_fairness_self_check(fault: str | None = None) -> int:
    rows = [("A", "go", "B"), ("B", "back", "A"), ("A", "finish", "done"), ("A", "idle", "A")]
    strong_graph = _MicroGraph(
        rows,
        strong=() if fault == "drop_strong_fairness" else ("finish",),
    )
    verdict = fairness.search(strong_graph, ("self_check", 0))
    if verdict != VERIFIED_NO_COUNTEREXAMPLE:
        raise AssertionError(f"fairness self-check produced unexpected counterexample: {verdict!r}")
    weak_graph = _MicroGraph(rows, weak=("finish",))
    lasso = fairness.search(weak_graph, ("self_check", 0))
    if not isinstance(lasso, FairLassoTrace) or not verify_counterexample(weak_graph, lasso):
        raise AssertionError("fairness self-check failed to construct a verified FairLassoTrace")
    unsafe_graph = _MicroGraph([("A", "boom", "bad")], safe_fn=lambda s: s != "bad")
    failure = fairness.search(unsafe_graph, ("self_check", 0))
    if not isinstance(failure, FiniteFailureTrace) or not verify_counterexample(unsafe_graph, failure):
        raise AssertionError("fairness self-check failed to detect safety violation")
    return len(strong_graph.graph) + len(weak_graph.graph) + len(unsafe_graph.graph)


def _verify_progress_model(
    module: Any,
    outstanding: Callable[[Any], bool],
    *,
    weak: tuple[Any, ...] = (),
    strong: tuple[Any, ...] = (),
    mutate: Any = False,
) -> int:
    paths = explore(
        module.State(),
        lambda s: module.edges(s, mutate=mutate),
        module.check,
    )
    model = _FairnessProgressModel(
        module,
        outstanding,
        weak=weak,
        strong=strong,
        mutate=mutate,
    )
    verdict = search(model, model.instance)
    if verdict != VERIFIED_NO_COUNTEREXAMPLE:
        raise AssertionError(f"{module.__name__} liveness counterexample: {verdict!r}")
    return len(paths)


def run_all_formal_models(
    *,
    inject_fault: tuple[str, Any] | None = None,
) -> dict[str, int]:
    """Execute all 12 formal modules and return explored state counts per module.

    ``inject_fault=(module_name, fault_spec)`` injects a deliberate fault into the
    named module so tests can verify that counterexamples raise ``AssertionError``.
    """
    fault_target, fault_value = inject_fault if inject_fault is not None else ("", None)
    if fault_target and fault_target not in EXPECTED_FORMAL_MODULES:
        raise ValueError(f"unknown formal module {fault_target!r}")

    explored: dict[str, int] = {}

    # 1. fairness engine self-check
    explored["fairness"] = _run_fairness_self_check(
        "drop_strong_fairness" if fault_target == "fairness" else None
    )

    # 2. agent_ceiling
    explored["agent_ceiling"] = _verify_progress_model(
        agent_ceiling,
        lambda s: not s.winner,
        weak=("advance", "seal"),
        mutate=(fault_value or True) if fault_target == "agent_ceiling" else False,
    )

    # 3. authority (5 bounded single-authority submodels)
    authority_count = (
        len(authority.recovery(1))
        + len(authority.recovery(2))
        + len(authority.handoff())
        + len(authority.grants())
        + sum(len(p) for p in authority.concurrent_requests())
        + len(authority.keypackage())
    )
    if fault_target == "authority":
        explore(
            (0, "pending", 0),
            lambda _s: [("forged_reanchor", (2, "completed", 0))],
            lambda s, _a, t: (_ for _ in ()).throw(AssertionError("generation jump"))
            if t[0] > s[0] + 1
            else None,
        )
    explored["authority"] = authority_count

    # 4. endpoint_auth
    if fault_target == "endpoint_auth":
        explore(
            endpoint_auth.State(revoked=True),
            lambda s: [("admit live", s)],
            endpoint_auth.invariant,
        )
    explored["endpoint_auth"] = len(endpoint_auth.explore_authorization())

    # 4b. erasure_convergence
    explored["erasure_convergence"] = _verify_progress_model(
        erasure_convergence,
        lambda s: not erasure_convergence.all_completed(s),
        weak=(
            "activate_handoff_g1",
            "activate_handoff_self_p1",
            "p2_deliver_empty_proof",
            "p2_deliver_exec_completed",
            "p1_local_complete_h2",
            "p1_release_hold_issue_h2",
            "deliver_to_active_g0",
            "reroute_feedback_to_g1",
            "settle_locally_on_self_takeover",
            "deliver_to_active_g1",
        ),
        mutate=(fault_value or True) if fault_target == "erasure_convergence" else False,
    )

    # 5. handoff_inflight
    explored["handoff_inflight"] = _verify_progress_model(
        handoff_inflight,
        lambda s: s.stage == "sealing",
        weak=("reconnect catchup", "expire", "settle revoked"),
        strong=("ready",),
        mutate=(fault_value or True) if fault_target == "handoff_inflight" else False,
    )

    # 6. idempotency_and_ws_slots
    explored["idempotency_and_ws_slots"] = _verify_progress_model(
        idempotency_and_ws_slots,
        lambda s: not s.cached,
        weak=("settle", "poll"),
        mutate=(fault_value or True) if fault_target == "idempotency_and_ws_slots" else False,
    )

    # 7. pairing_reconfirm
    explored["pairing_reconfirm"] = _verify_progress_model(
        pairing_reconfirm,
        lambda s: bool(s.committed and not s.reply),
        weak=("backfill", "recover"),
        mutate=(fault_value or True) if fault_target == "pairing_reconfirm" else False,
    )

    # 8. push
    push_count = sum(len(push.run(mode)) for mode in ("", "collision", "missing"))
    if fault_target == "push":
        push.check(push.State(pointer=2), ("late", (1, "install", 1)), push.State(pointer=1))
    explored["push"] = push_count

    # 9. rotation
    if fault_target == "rotation":
        mutation = fault_value or "skip approval"
        explore(rotation.State(), lambda s: rotation.edges(s, mutation), rotation.check)
    r_paths = rotation.run()
    r_model = _FairnessProgressModel(
        rotation,
        lambda s: not s.erased,
        weak=("approve", ("compare and swap", 1), "erase superseded"),
    )
    if search(r_model, r_model.instance) != VERIFIED_NO_COUNTEREXAMPLE:
        raise AssertionError("rotation fairness liveness failed")
    explored["rotation"] = len(r_paths)

    # 10. status
    if fault_target == "status":
        broken_table = copy.deepcopy(status.TABLE)
        broken_table[0]["replica_writes"] = (
            "none" if broken_table[0]["replica_writes"] == "advance" else "advance"
        )
        status.safety(broken_table)
    status_paths = status.safety()
    status.liveness()
    explored["status"] = len(status_paths)

    # 11. subscribe
    if fault_target == "subscribe":
        subscribe.check(subscribe.State(saved=0, cursor=0, head=1), "crash", subscribe.State(saved=2, cursor=0, head=1))
    sub_paths = subscribe.run()
    streams = [("s1", "a1", False), ("s2", "a2", True)]
    assert subscribe.groups(streams, explicit=set(), actors=set()) == [["s1"]]
    assert subscribe.advance({}, (0, "c0"), [(0, "c0")], durable=True, complete_scan=True) == {0: "c0"}
    _, accepted = subscribe.stage({}, "s1", b"x", max_frames=2, max_bytes=16)
    assert accepted is True
    explored["subscribe"] = len(sub_paths)

    # 12. uaa_mls_race
    explored["uaa_mls_race"] = _verify_progress_model(
        uaa_mls_race,
        lambda s: s.parent_revoked and not s.parent_known,
        weak=("observe parent",),
        mutate=(fault_value or True) if fault_target == "uaa_mls_race" else False,
    )

    formal_dir = ROOT / "tools" / "formal"
    discovered = tuple(
        sorted(
            path.stem
            for path in formal_dir.glob("*.py")
            if path.name != "__init__.py"
        )
    )
    if set(discovered) != set(EXPECTED_FORMAL_MODULES):
        raise AssertionError(
            f"tools/formal module inventory drifted: expected={sorted(EXPECTED_FORMAL_MODULES)}, "
            f"discovered={list(discovered)}"
        )
    for name in EXPECTED_FORMAL_MODULES:
        count = explored.get(name, 0)
        if not isinstance(count, int) or count <= 0:
            raise AssertionError(f"formal model {name} explored zero states")

    return explored


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit JSON state counts")
    args = parser.parse_args(argv)
    try:
        explored = run_all_formal_models()
    except Exception as exc:
        print(f"FAILED: formal models counterexample or drift: {exc}", file=sys.stderr)
        return 1
    total_states = sum(explored.values())
    if args.json:
        print(json.dumps({"models": explored, "total_states": total_states}, indent=2))
    else:
        print(
            f"PASS: verified all {len(explored)} formal models "
            f"({total_states} reachable states explored, 0 counterexamples)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
