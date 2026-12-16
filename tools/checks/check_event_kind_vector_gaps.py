#!/usr/bin/env python3
"""Machine-derived active Event-kind evidence and release-gap checker (2349).

Replaces substring/suffix text heuristics with locatable fixture case extraction,
explicitly separating shape_only, cryptographic_proof, admission_and_state,
dynamic_construction, and runtime execution results (which live in implementation
interop/conformance reports, never in static fixture scans).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = ROOT / "spec" / "v1" / "artifacts"
REGISTRY = ROOT / "tools" / "data" / "registries" / "event-kind-vector-gap-registry.json"

REGISTERED_RUNNER_KINDS = frozenset({
    "json_schema_cases",
    "json_schema_and_semantic_cases",
    "named_suite",
    "script_check",
    "kat_verification",
    "behavioral_suite",
})

CASE_CONTAINER_KEYS = (
    "schema_validation_cases",
    "semantic_cases",
    "scenario_cases",
    "lifecycle_cases",
    "crash_cases",
    "audit_cases",
    "accepted_proof_cases",
    "executable_reduction_cases",
    "predicate_cases",
    "projection_admission_cases",
    "timestamp_gate_cases",
    "cases",
    "vectors",
    "scenarios",
    "positive_cases",
    "negative_cases",
    "test_cases",
    "event_cases",
    "transitions",
    "kat_cases",
    "entries",
)

ASSERTION_KEYS = (
    "expected",
    "expect_valid",
    "expected_outcome",
    "semantic_outcome",
    "expected_error",
    "expected_status",
    "expected_result",
    "expected_effects",
    "expected_digest",
    "expected_signature",
    "expected_event_id",
    "expected_canonical_json",
    "expected_reason_code",
    "expected_event_kind",
    "produced_event_kind",
    "asserted_event_kind",
)

NEGATIVE_OUTCOME_PREFIXES = ("reject", "deny", "fail", "error", "refuse", "invalid")


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _active_vector_ids(vector_registry: Any) -> set[str]:
    if not isinstance(vector_registry, dict):
        return set()
    rows = vector_registry.get("vectors", [])
    if not isinstance(rows, list):
        return set()
    return {
        row["vector_id"]
        for row in rows
        if isinstance(row, dict)
        and isinstance(row.get("vector_id"), str)
        and row.get("status", "active") == "active"
    }


def _fixture_active_vectors(doc: dict[str, Any], active_vectors: set[str]) -> list[str]:
    covered = doc.get("covers_vectors")
    if not isinstance(covered, list):
        return []
    return [v for v in covered if isinstance(v, str) and v in active_vectors]


def _has_valid_runner(doc: dict[str, Any]) -> bool:
    runner = doc.get("runner")
    if not isinstance(runner, dict):
        return False
    kind = runner.get("kind")
    return isinstance(kind, str) and kind in REGISTERED_RUNNER_KINDS


def _is_negative_case(case: dict[str, Any], container_key: str) -> bool:
    if container_key == "negative_cases":
        return True
    if case.get("expect_valid") is False:
        return True
    if case.get("expected_error") or case.get("expected_reason_code"):
        return True
    for key in ("semantic_outcome", "expected_outcome", "expected"):
        val = case.get(key)
        if isinstance(val, str):
            low = val.strip().lower()
            if any(low.startswith(prefix) for prefix in NEGATIVE_OUTCOME_PREFIXES):
                return True
        elif isinstance(val, dict):
            if val.get("accepted") is False or val.get("valid") is False or val.get("error_code") or val.get("reason_code"):
                return True
    return False


def _has_assertion(case: dict[str, Any]) -> bool:
    for key in ASSERTION_KEYS:
        if key in case:
            val = case[key]
            if val is not None and val != "" and val != [] and val != {}:
                return True
    return False


def _classify_tiers(case: dict[str, Any], container_key: str) -> set[str]:
    # An expected digest, runner label or named scenario alone proves neither
    # signature verification nor an admission transition.
    tiers = {"shape_only"}
    if container_key == "schema_validation_cases":
        return tiers
    if (case.get("expected_signature") and case.get("public_key_hex")
            and (case.get("source") or case.get("input")) and case.get("expected_event_id")):
        tiers.add("cryptographic_proof")
    if ("prestate" in case and "expected_state" in case and case.get("expected_effects")
            and (case.get("source") or case.get("input") or case.get("steps"))):
        tiers.add("admission_and_state")
    return tiers


def _extract_static_event_kinds(obj: Any, active_set: set[str], out: set[str]) -> None:
    if isinstance(obj, dict):
        kind = obj.get("kind")
        if (
            isinstance(kind, str)
            and kind in active_set
            and any(k in obj for k in ("payload", "event_id", "actor_id", "scope_ref", "producer_proof"))
        ):
            out.add(kind)
        ek = obj.get("event_kind")
        if (
            isinstance(ek, str)
            and ek in active_set
            and not any(k in obj for k in ("actions", "permissions"))
        ):
            out.add(ek)
        cj = obj.get("canonical_json")
        if isinstance(cj, str):
            try:
                parsed = json.loads(cj)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, (dict, list)):
                _extract_static_event_kinds(parsed, active_set, out)
        for name, child in obj.items():
            if (
                name in {"actions", "permissions", "required_event_kinds"}
                or name.endswith("_actions")
                or name.endswith("_permissions")
            ):
                continue
            _extract_static_event_kinds(child, active_set, out)
    elif isinstance(obj, list):
        for item in obj:
            _extract_static_event_kinds(item, active_set, out)


def _extract_dynamic_event_kinds(case: dict[str, Any], active_set: set[str]) -> set[str]:
    has_reproducible_input = any(
        k in case and case[k] is not None
        for k in ("input", "inputs", "seed", "command", "request", "prestate", "steps", "parameters")
    )
    if not has_reproducible_input:
        return set()
    found: set[str] = set()
    for key in ("expected_event_kind", "produced_event_kind", "asserted_event_kind"):
        val = case.get(key)
        if isinstance(val, str) and val in active_set:
            found.add(val)
    return found


def collect_event_evidence(artifacts_root: Path) -> dict[str, dict[str, Any]]:
    """Collect locatable, assertion-backed fixture evidence per active Event kind."""
    event_registry = load(artifacts_root / "registry" / "event-kind-registry.json")
    active_kinds = sorted(
        row["event_kind"]
        for row in event_registry.get("event_kinds", [])
        if isinstance(row, dict) and row.get("status") == "active"
    )
    active_set = set(active_kinds)
    vector_registry = load(artifacts_root / "registry" / "vector-registry.json")
    active_vectors = _active_vector_ids(vector_registry)

    coverage: dict[str, dict[str, Any]] = {
        kind: {
            "positive_cases": [],
            "negative_cases": [],
            "tiers": set(),
            "active_vectors": set(),
        }
        for kind in active_kinds
    }

    fixtures_dir = artifacts_root / "fixtures"
    if not fixtures_dir.is_dir():
        return coverage

    for fixture_path in sorted(fixtures_dir.glob("*.json")):
        doc = load(fixture_path)
        if not isinstance(doc, dict):
            continue
        if not _has_valid_runner(doc):
            continue
        vecs = _fixture_active_vectors(doc, active_vectors)
        if not vecs:
            continue
        rel = fixture_path.relative_to(artifacts_root).as_posix()

        for container_key in CASE_CONTAINER_KEYS:
            items = doc.get(container_key)
            if not isinstance(items, list):
                continue
            for idx, case in enumerate(items):
                if not isinstance(case, dict):
                    continue
                case_name = case.get("name") or case.get("case_id") or case.get("id")
                if not isinstance(case_name, str) or not case_name.strip():
                    continue
                if not _has_assertion(case):
                    continue
                kinds: set[str] = set()
                _extract_static_event_kinds(case, active_set, kinds)
                kinds |= _extract_dynamic_event_kinds(case, active_set)
                if not kinds:
                    continue
                is_neg = _is_negative_case(case, container_key)
                tiers = _classify_tiers(case, container_key)
                locator = f"{rel}#{container_key}[{idx}]:{case_name}"
                for kind in kinds:
                    entry = coverage[kind]
                    if is_neg:
                        entry["negative_cases"].append(locator)
                    else:
                        entry["positive_cases"].append(locator)
                        # A nested reference, supporting Event or expected output cannot
                        # inherit the proof and effects of the subject being admitted.
                        subject = case.get("event_kind") or case.get("produced_event_kind")
                        if isinstance(case.get("input"), dict):
                            subject = case["input"].get("kind", subject)
                        entry["tiers"].update(tiers if subject == kind else {"shape_only"})
                    entry["active_vectors"].update(vecs)

    return coverage


def compute_uncovered_event_kinds(artifacts_root: Path) -> set[str]:
    coverage = collect_event_evidence(artifacts_root)
    return {
        kind
        for kind, info in coverage.items()
        if "admission_and_state" not in info["tiers"]
    }


def validate_gap_registry(
    registry_doc: dict[str, Any],
    computed_gaps: set[str],
    *,
    release_tag: str = "v1.0.0-candidate",
) -> list[str]:
    """Validate gap registry against machine-derived gaps and release-tag policy."""
    errors: list[str] = []
    rows = registry_doc.get("uncovered_event_kinds")
    if not isinstance(rows, list):
        return ["uncovered_event_kinds must be a list"]

    declared: set[str] = set()
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append(f"row {index} must be an object")
            continue
        ek = row.get("event_kind")
        if not isinstance(ek, str) or not ek.strip():
            errors.append(f"row {index} missing event_kind")
            continue
        if ek in declared:
            errors.append(f"duplicate event_kind in vector-gap registry: {ek}")
        declared.add(ek)
        priority = row.get("priority")
        if priority not in {"normal", "high", "critical"}:
            errors.append(f"row {index} ({ek}) has invalid priority {priority!r}")
        rationale = row.get("rationale")
        if not isinstance(rationale, str) or not rationale.strip():
            errors.append(f"row {index} ({ek}) has no rationale")
        if "missing_evidence_tiers" in row:
            tiers = row.get("missing_evidence_tiers")
            valid_tiers = {"shape_only", "cryptographic_proof", "admission_and_state"}
            if not isinstance(tiers, list) or not tiers or any(t not in valid_tiers for t in tiers):
                errors.append(f"row {index} ({ek}) has invalid or empty missing_evidence_tiers")

    missing = sorted(computed_gaps - declared)
    stale = sorted(declared - computed_gaps)
    if missing or stale:
        errors.append(f"vector-gap registry drift: missing={missing}, stale={stale}")

    if release_tag == "v1.0.0":
        blocking = [
            row["event_kind"]
            for row in rows
            if isinstance(row, dict) and row.get("priority") in {"critical", "high"}
        ]
        if blocking:
            errors.append(
                f"stable promotion blocked by {len(blocking)} critical/high Event vector gap(s): {blocking[:5]}"
            )
    return errors


def main() -> int:
    computed = compute_uncovered_event_kinds(ARTIFACTS)
    registry_doc = load(REGISTRY)
    release_meta_path = ROOT / "spec" / "v1" / "release-metadata.json"
    release_tag = (
        load(release_meta_path).get("release_tag", "v1.0.0-candidate")
        if release_meta_path.is_file()
        else "v1.0.0-candidate"
    )
    errors = validate_gap_registry(registry_doc, computed, release_tag=release_tag)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(
        f"event-kind vector-gap registry clean ({len(computed)} explicit locatable-case gaps; "
        f"release_tag={release_tag})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
