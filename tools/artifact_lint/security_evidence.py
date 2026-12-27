from __future__ import annotations

"""Artifact lint phase 4: executable security evidence closure.

Successor to the aggregate ``security-closure-fixture.json`` check that
``c473e3c4`` unwired without replacement. The obligation set is no longer a
hardcoded Python allowlist: it is whatever ``normative-clause-registry.json``
registers under ``coverage_scope.executable_fixture_categories``. Every such
clause MUST name active vectors, every named vector MUST be carried by a
fixture that declares a ``security_evidence`` entry for it, and that entry MUST
map each decision point of the obligation onto evidence that actually resolves
inside the fixture.
"""


from .core import ARTIFACTS, Any, Lint, Path, ROOT, VECTOR_ID_TOKEN_RE, load_contract_json as load_json, re

CLAUSE_ID_RE = re.compile(r"^AK-NC-\d{3}$")
DECISION_POINT_ID_RE = re.compile(r"^[a-z][a-z0-9_]*$")


def _resolve_pointer(document: Any, pointer: str) -> Any:
    """Resolve an evidence path with unique named array selectors, returning ``None`` when it misses."""
    if pointer == "":
        return document
    if not pointer.startswith("/"):
        return None
    current = document
    parent = None
    for raw_token in pointer[1:].split("/"):
        token = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict):
            if token not in current:
                return None
            parent = token
            current = current[token]
        elif isinstance(current, list):
            field, _, value = token.partition("=")
            identity = {"cases": "@case_id", "variants": "@variant_id"}.get(parent)
            if identity and field != identity:
                return None
            if field not in {"@case_id", "@variant_id", "@name", "@vector", "@action", "@case"} or not value:
                return None
            matches = [item for item in current if isinstance(item, dict) and item.get(field[1:]) == value]
            if len(matches) != 1:
                return None
            current = matches[0]
        else:
            return None
    return current


def _names_a_case(pointer: str) -> bool:
    """Require assertions for direct and nested case evidence alike."""
    tokens = pointer.split("/")
    return len(tokens) >= 3 and tokens[-2] == "cases" and tokens[-1].startswith("@")


def _collect_security_evidence(
    lint: Lint,
) -> tuple[
    dict[tuple[str, str], tuple[Path, dict[str, Any], dict[str, Any]]],
    dict[str, Path],
    bool,
]:
    """Index every declared ``security_evidence`` entry by ``(vector_id, clause_id)``
    while enforcing one carrier fixture file per ``vector_id``."""
    carriers: dict[tuple[str, str], tuple[Path, dict[str, Any], dict[str, Any]]] = {}
    vector_carrier_paths: dict[str, Path] = {}
    ok = True
    for path in sorted((ARTIFACTS / "fixtures").glob("*.json")):
        data = load_json(lint, path)
        if not isinstance(data, dict):
            continue
        entries = data.get("security_evidence")
        if entries is None:
            continue
        if not isinstance(entries, list) or not entries:
            lint.fail(path, "security_evidence must be a non-empty array when present")
            ok = False
            continue

        runner = data.get("runner")
        if not isinstance(runner, dict) or runner.get("kind") != "named_suite":
            lint.fail(
                path,
                "a fixture declaring security_evidence must be a runner.kind=named_suite "
                "fixture so the certifier can map the suite to an executed entrypoint",
            )
            ok = False
        covers = data.get("covers_vectors")
        if not isinstance(covers, list):
            covers = []

        for index, entry in enumerate(entries):
            label = f"security_evidence[{index}]"
            if not isinstance(entry, dict):
                lint.fail(path, f"{label} must be an object")
                ok = False
                continue
            vector_id = entry.get("vector")
            if not isinstance(vector_id, str) or not VECTOR_ID_TOKEN_RE.fullmatch(vector_id):
                lint.fail(path, f"{label}.vector_id must be a conformance vector id")
                ok = False
                continue
            other = vector_carrier_paths.get(vector_id)
            if other is not None and other != path:
                lint.fail(
                    path,
                    f"{label}.vector_id {vector_id} already carries security evidence in "
                    f"{other.name}; one vector has exactly one evidence carrier",
                )
                ok = False
                continue
            vector_carrier_paths[vector_id] = path

            if vector_id not in covers:
                lint.fail(path, f"{label}.vector_id {vector_id} must also appear in covers_vectors")
                ok = False
            clause_id = entry.get("clause_id")
            if not isinstance(clause_id, str) or not CLAUSE_ID_RE.fullmatch(clause_id):
                lint.fail(path, f"{label}.clause_id must match AK-NC-NNN")
                ok = False
                continue
            pair_key = (vector_id, clause_id)
            if pair_key in carriers:
                lint.fail(
                    path,
                    f"{label} duplicates security_evidence for ({vector_id}, {clause_id})",
                )
                ok = False
                continue
            carriers[pair_key] = (path, data, entry)
            if not _check_decision_points(lint, path, data, label, entry):
                ok = False
    return carriers, vector_carrier_paths, ok


def _check_decision_points(
    lint: Lint,
    path: Path,
    document: dict[str, Any],
    label: str,
    entry: dict[str, Any],
) -> bool:
    points = entry.get("decision_points")
    if not isinstance(points, list) or not points:
        lint.fail(path, f"{label}.decision_points must be a non-empty array")
        return False

    ok = True
    seen: set[str] = set()
    for index, point in enumerate(points):
        point_label = f"{label}.decision_points[{index}]"
        if not isinstance(point, dict):
            lint.fail(path, f"{point_label} must be an object")
            ok = False
            continue
        point_id = point.get("id")
        if not isinstance(point_id, str) or not DECISION_POINT_ID_RE.fullmatch(point_id):
            lint.fail(path, f"{point_label}.id must be a snake_case identifier")
            ok = False
        elif point_id in seen:
            lint.fail(path, f"{point_label}.id duplicates {point_id}")
            ok = False
        else:
            seen.add(point_id)
        requirement = point.get("requirement")
        if not isinstance(requirement, str) or len(requirement.strip()) < 16:
            lint.fail(
                path,
                f"{point_label}.requirement must state the obligation this evidence discharges",
            )
            ok = False

        def parse_pointer(pointer: Any) -> tuple[str | None, str | None]:
            if not isinstance(pointer, str) or not pointer.startswith("/"):
                return None, "must be a named evidence path into this fixture"
            return pointer, None

        def resolve_pointer(pointer: Any, key: object) -> str | None:
            assert isinstance(pointer, str) and isinstance(key, str)
            target = _resolve_pointer(document, pointer)
            if target is None or (isinstance(target, (dict, list, str)) and not target):
                return f"does not resolve to fixture content: {pointer}"
            if _names_a_case(pointer) and isinstance(target, dict):
                assertions = target.get("assertions")
                if (
                    not isinstance(assertions, list)
                    or not assertions
                    or not all(isinstance(item, str) and item.strip() for item in assertions)
                ):
                    return (
                        f"names a case without per-case assertions: {pointer}. "
                        "A case that states no expected observation proves nothing."
                    )
            return None

        if not check_closed_evidence_set(
            lint,
            path,
            f"{point_label}.evidence",
            point.get("evidence"),
            empty_error=f"{point_label}.evidence must be a non-empty array of named evidence paths",
            parse=parse_pointer,
            resolve=resolve_pointer,
        ):
            ok = False
    return ok


def check_security_evidence_closure(lint: Lint) -> None:
    clause_path = ARTIFACTS.parents[2] / "tools/data/registries/normative-clause-registry.json"
    clause_data = load_json(lint, clause_path)
    if not isinstance(clause_data, dict):
        return

    coverage_scope = clause_data.get("coverage_scope")
    if not isinstance(coverage_scope, dict):
        lint.fail(clause_path, "coverage_scope must be an object")
        return
    gated = coverage_scope.get("executable_fixture_categories")
    if not isinstance(gated, list) or not gated or not all(isinstance(item, str) and item for item in gated):
        lint.fail(
            clause_path,
            "coverage_scope.executable_fixture_categories must be a non-empty string array "
            "naming the clause categories whose evidence MUST be executable",
        )
        return
    included = coverage_scope.get("included_categories")
    if isinstance(included, list):
        for category in gated:
            if category not in included:
                lint.fail(
                    clause_path,
                    f"coverage_scope.executable_fixture_categories names {category}, "
                    "which is not in included_categories",
                )
    if not isinstance(coverage_scope.get("executable_fixture_rule"), str):
        lint.fail(
            clause_path,
            "coverage_scope.executable_fixture_rule must state, in the registry itself, what "
            "the executable evidence obligation is",
        )
    vector_path = ARTIFACTS / "registry" / "vector-registry.json"
    vector_data = load_json(lint, vector_path)
    active_vectors: dict[str, dict[str, Any]] = {}
    if isinstance(vector_data, dict) and isinstance(vector_data.get("vectors"), list):
        for row in vector_data["vectors"]:
            if isinstance(row, dict) and isinstance(row.get("vector"), str):
                if row.get("status", "active") == "active":
                    active_vectors[row["vector"]] = row

    carriers, vector_carrier_paths, _ = _collect_security_evidence(lint)

    gated_categories = set(gated)
    clauses = clause_data.get("clauses")
    if not isinstance(clauses, list):
        return

    clause_by_id: dict[str, dict[str, Any]] = {}
    required_obligations: set[tuple[str, str]] = set()
    for clause in clauses:
        if not isinstance(clause, dict):
            continue
        clause_id = clause.get("clause_id")
        if isinstance(clause_id, str):
            clause_by_id[clause_id] = clause
        if clause.get("status") != "active":
            continue
        if clause.get("category") not in gated_categories:
            continue
        if clause.get("testability_grade") != "vector":
            continue
        evidence_event_ids = clause.get("evidence_event_ids")
        if not isinstance(evidence_event_ids, list):
            continue
        for vector_id in evidence_event_ids:
            if isinstance(vector_id, str):
                required_obligations.add(
                    (vector_id, clause_id if isinstance(clause_id, str) else "")
                )

    checked_source_refs: set[tuple[str, Path]] = set()
    for vector_id, clause_id in sorted(required_obligations):
        if vector_id not in active_vectors:
            lint.fail(
                clause_path,
                f"{clause_id} names {vector_id}, which is not an active vector in vector-registry.json",
            )
            continue
        carrier = carriers.get((vector_id, clause_id))
        if carrier is None:
            carrier_file = vector_carrier_paths.get(vector_id)
            if carrier_file is None:
                lint.fail(
                    clause_path,
                    f"{clause_id} is in an executable-evidence category but {vector_id} has no fixture "
                    "declaring a security_evidence entry for it",
                )
            else:
                declared_clauses = sorted(cid for (vid, cid) in carriers if vid == vector_id)
                lint.fail(
                    carrier_file,
                    f"security_evidence for {vector_id} names clause(s) {declared_clauses!r} "
                    f"but the registry binds it to {clause_id}",
                )
            continue
        fixture_path, _, _ = carrier
        if (vector_id, fixture_path) not in checked_source_refs:
            checked_source_refs.add((vector_id, fixture_path))
            refs = active_vectors[vector_id].get("source_refs")
            rel = fixture_path.relative_to(ROOT).as_posix()
            if isinstance(refs, list) and rel not in refs:
                lint.fail(
                    vector_path,
                    f"{vector_id} carries security evidence in {fixture_path.name}; source_refs must index it",
                )

    for (vector_id, clause_id), (fixture_path, _, _) in sorted(carriers.items()):
        clause = clause_by_id.get(clause_id)
        if clause is None:
            lint.fail(fixture_path, f"security_evidence names unknown clause {clause_id}")
            continue
        if clause.get("status") != "active":
            lint.fail(fixture_path, f"security_evidence names clause {clause_id}, which is not active")
        evidence_event_ids = clause.get("evidence_event_ids")
        if not isinstance(evidence_event_ids, list) or vector_id not in evidence_event_ids:
            lint.fail(
                fixture_path,
                f"security_evidence claims {vector_id} discharges {clause_id}, but that clause "
                "does not list the vector in evidence_event_ids",
            )


__all__ = ["check_security_evidence_closure"]


# --- Consolidated from evidence_sets.py ---
"""Shared structural check for closed, conjunctive evidence-reference sets."""


from collections.abc import Callable, Hashable
from typing import Any

from .core import Lint, Path


def check_closed_evidence_set(
    lint: Lint,
    path: Path,
    label: str,
    value: Any,
    *,
    empty_error: str,
    parse: Callable[[Any], tuple[Hashable | None, str | None]],
    resolve: Callable[[Any, Hashable], str | None],
) -> bool:
    """Require every member of a non-empty reference set to parse and resolve.

    Callers own their record shape and reference namespace. This helper owns the
    shared conjunctive rule: the set is non-empty, contains no duplicate exact
    reference, and every listed member resolves. It deliberately makes no claim
    about whether the resolved evidence has the right natural-language meaning.
    """
    if not isinstance(value, list) or not value:
        lint.fail(path, empty_error)
        return False

    ok = True
    seen: set[Hashable] = set()
    for index, reference in enumerate(value):
        item_label = f"{label}[{index}]"
        key, error = parse(reference)
        if error is not None or key is None:
            lint.fail(path, f"{item_label} {error or 'is malformed'}")
            ok = False
            continue
        if key in seen:
            lint.fail(path, f"{item_label} duplicates an earlier required reference")
            ok = False
            continue
        seen.add(key)
        error = resolve(reference, key)
        if error is not None:
            lint.fail(path, f"{item_label} {error}")
            ok = False
    return ok
