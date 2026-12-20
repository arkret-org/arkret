"""Finite protocol models, bounded safety exploration, and fair-liveness search."""
from collections import deque
import json
from pathlib import Path

from .fairness import (
    SEARCH_LIMIT,
    VERIFIED_NO_COUNTEREXAMPLE,
    Edge,
    FairLassoTrace,
    FiniteFailureTrace,
    search,
    verify_counterexample,
)

ARTIFACTS = Path(__file__).resolve().parents[2] / "spec/v1/artifacts"

__all__ = [
    "ARTIFACTS",
    "SEARCH_LIMIT",
    "VERIFIED_NO_COUNTEREXAMPLE",
    "Edge",
    "FairLassoTrace",
    "FiniteFailureTrace",
    "artifact",
    "explore",
    "search",
    "verify_counterexample",
]


def artifact(path):
    return json.loads((ARTIFACTS / path).read_text(encoding="utf-8"))


def explore(initial, edges, check, limit=50000):
    paths = {initial: ()}
    pending = deque([initial])
    while pending:
        state = pending.popleft()
        for action, successor in edges(state):
            path = paths[state] + (action,)
            try:
                check(state, action, successor)
            except AssertionError as error:
                raise AssertionError(f"counterexample {path!r}: {error}") from error
            if successor not in paths:
                if len(paths) >= limit:
                    raise AssertionError(f"incomplete search at {limit} states")
                paths[successor] = path
                pending.append(successor)
    return paths
