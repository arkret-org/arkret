#!/usr/bin/env python3
"""Unified release gate.

Runs the artifact pipeline and the spec-site cross-reference check as the
authoritative release gate. The artifact pipeline already verifies generated
registry drift, operation completeness, fixture digests, artifact lint, and
prose lint; this wrapper intentionally avoids re-running those checks.

Usage:
    python tools/release_gate.py            # fail on any error
    python tools/release_gate.py --strict
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.pipeline.release_metadata import current_release_tag
from tools.pipeline.release_tool_manifest import registered_runners

ROOT = Path(__file__).resolve().parents[1]

# The artifacts, the tools and every progress line they print are UTF-8. On a
# host whose console codepage is not (Windows ships GBK for zh-CN), the default
# locale encoding applies twice: a child encodes its Chinese lint headings as
# GBK into the pipe, and this process then fails to re-emit them. Pin both ends
# to UTF-8 so the gate reports its verdict instead of dying on an encode error.
CHILD_ENV = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}


def _pin_stdio_to_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


EXPECTED_CORE_BEHAVIORAL_SUITES = frozenset(
    {"core_event_store", "sync", "state", "capability", "security_negative"}
)
TIER_2_REQUIRED_SEPARATION = frozenset(
    {
        "ak.profile.mimi_interop.v1",
        "ak.profile.sovereign_deployment.v1",
        "ak.profile.high_security_organization.v1",
        "ak.profile.isolated_sovereign_network.v1",
        "ak.profile.sovereign_enclave.v1",
        "ak.profile.sovereign_client.v1",
    }
)


def validate_certification_tiers(
    profiles_doc: dict[str, object] | None = None,
) -> tuple[list[str], dict[str, object]]:
    if profiles_doc is None:
        profiles_path = (
            ROOT / "spec" / "v1" / "artifacts" / "profiles" / "conformance-profiles.json"
        )
        try:
            profiles_doc = json.loads(profiles_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return [f"conformance-profiles.json is unreadable: {exc}"], {}
    if not isinstance(profiles_doc, dict):
        return ["conformance-profiles.json must be a JSON object"], {}

    claimable: list[str] = []
    for group_key in ("implementation_profiles", "deployment_profiles", "hardening_profiles"):
        values = profiles_doc.get(group_key)
        if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
            return [f"conformance-profiles.json#{group_key} must be a string list"], {}
        claimable.extend(values)
    claimable_set = set(claimable)

    matrix = profiles_doc.get("certification_tiers")
    if not isinstance(matrix, dict):
        return ["conformance-profiles.json must declare top-level certification_tiers"], {}
    tiers = matrix.get("tiers")
    expected_tier_keys = {
        "tier_0_core_interop",
        "tier_1_product_extensions",
        "tier_2_bridge_and_sovereign",
    }
    if not isinstance(tiers, dict) or set(tiers) != expected_tier_keys:
        return [
            "certification_tiers.tiers must define exactly "
            "tier_0_core_interop, tier_1_product_extensions, and tier_2_bridge_and_sovereign"
        ], {}

    errors: list[str] = []
    assigned: list[str] = []
    tier_sets: dict[str, set[str]] = {}
    for tier_name in sorted(expected_tier_keys):
        tier_obj = tiers.get(tier_name)
        if not isinstance(tier_obj, dict):
            errors.append(f"certification_tiers.tiers.{tier_name} must be an object")
            continue
        members = tier_obj.get("profiles")
        if (
            not isinstance(members, list)
            or not members
            or not all(isinstance(item, str) for item in members)
            or len(members) != len(set(members))
        ):
            errors.append(
                f"certification_tiers.tiers.{tier_name}.profiles must be a non-empty duplicate-free string list"
            )
            continue
        tier_sets[tier_name] = set(members)
        assigned.extend(members)

    if len(assigned) != len(set(assigned)):
        errors.append("certification_tiers must partition claimable profiles without overlap")
    assigned_set = set(assigned)
    if assigned_set != claimable_set:
        missing = sorted(claimable_set - assigned_set)
        extra = sorted(assigned_set - claimable_set)
        errors.append(
            f"certification_tiers must cover all claimable profiles (missing={missing}, extra={extra})"
        )

    tier_0 = tiers.get("tier_0_core_interop")
    tier_1 = tiers.get("tier_1_product_extensions")
    tier_2 = tiers.get("tier_2_bridge_and_sovereign")
    if isinstance(tier_0, dict):
        if tier_0.get("promotion_blocking_for") != "v1.0.0":
            errors.append("tier_0_core_interop.promotion_blocking_for must equal 'v1.0.0'")
        if tier_0.get("client_session_authentication") != "rfc9449_dpop":
            errors.append("tier_0_core_interop.client_session_authentication must equal 'rfc9449_dpop'")
        if tier_0.get("evidence_artifact") != "reports/core-interop-evidence.json":
            errors.append(
                "tier_0_core_interop.evidence_artifact must equal 'reports/core-interop-evidence.json'"
            )
        suites = tier_0.get("required_behavioral_suites")
        if (
            not isinstance(suites, list)
            or set(suites) != EXPECTED_CORE_BEHAVIORAL_SUITES
            or len(suites) != len(set(suites))
        ):
            errors.append(
                "tier_0_core_interop.required_behavioral_suites must equal the closed five-suite baseline"
            )
        if tier_0.get("excluded_surface_classes") != ["interop_bridge"]:
            errors.append("tier_0_core_interop.excluded_surface_classes must exclude 'interop_bridge'")
        if tier_0.get("excluded_session_pop_modes") != [
            "rfc9421_arkret_session_single_signature"
        ]:
            errors.append(
                "tier_0_core_interop.excluded_session_pop_modes must exclude "
                "'rfc9421_arkret_session_single_signature'"
            )
        if tier_sets.get("tier_0_core_interop", set()) & TIER_2_REQUIRED_SEPARATION:
            errors.append("tier_0_core_interop must not contain bridge or sovereign Tier 2 profiles")
    if isinstance(tier_1, dict):
        if tier_1.get("promotion_blocking_for") is not None:
            errors.append("tier_1_product_extensions.promotion_blocking_for must be null")
        if tier_1.get("client_session_authentication") != "rfc9449_dpop":
            errors.append(
                "tier_1_product_extensions.client_session_authentication must equal 'rfc9449_dpop'"
            )
    if isinstance(tier_2, dict):
        if tier_2.get("promotion_blocking_for") is not None:
            errors.append("tier_2_bridge_and_sovereign.promotion_blocking_for must be null")
        if tier_2.get("decoupled_from_core_promotion") is not True:
            errors.append("tier_2_bridge_and_sovereign.decoupled_from_core_promotion must be true")
        if not TIER_2_REQUIRED_SEPARATION.issubset(tier_sets.get("tier_2_bridge_and_sovereign", set())):
            errors.append(
                "tier_2_bridge_and_sovereign must contain MIMI interop and all sovereign high-assurance profiles"
            )

    return errors, tier_0 if isinstance(tier_0, dict) else {}


def check_stable_promotion_evidence(
    *,
    release_tag_override: str | None = None,
    evidence_override: dict[str, object] | None = None,
    profiles_override: dict[str, object] | None = None,
) -> str | None:
    tier_errors, tier_0 = validate_certification_tiers(profiles_override)
    if tier_errors:
        return "conformance certification tier configuration invalid: " + "; ".join(tier_errors)
    if release_tag_override is not None:
        release_tag = release_tag_override
    else:
        try:
            release_tag = current_release_tag()
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return f"release metadata is unreadable: {exc}"
    if release_tag != "v1.0.0":
        return None
    if evidence_override is None:
        vector_gap_path = (
            ROOT
            / "tools"
            / "data"
            / "registries"
            / "event-kind-vector-gap-registry.json"
        )
        try:
            vector_gaps = json.loads(vector_gap_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return f"stable vector-gap registry is unreadable: {exc}"
        from tools.checks.check_event_kind_vector_gaps import (
            ARTIFACTS as GAP_ARTIFACTS,
            compute_uncovered_event_kinds,
            validate_gap_registry,
        )
        gap_errors = validate_gap_registry(
            vector_gaps,
            compute_uncovered_event_kinds(GAP_ARTIFACTS),
            release_tag=release_tag,
        )
        if gap_errors:
            return "stable promotion blocked by Event vector-gap gate: " + "; ".join(gap_errors)
        evidence_rel = str(tier_0.get("evidence_artifact", "reports/core-interop-evidence.json"))
        evidence_path = ROOT / "spec" / "v1" / "artifacts" / evidence_rel
        if not evidence_path.is_file():
            return f"stable tag requires artifacts/{evidence_rel}"
        try:
            evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return f"stable interop evidence is unreadable: {exc}"
    else:
        evidence = evidence_override
    implementations = evidence.get("implementations")
    if not isinstance(implementations, list) or len(implementations) < 2:
        return "stable promotion requires at least two independent implementations"
    digests = {
        row.get("artifact_digest")
        for row in implementations
        if isinstance(row, dict) and row.get("runner_result") == "pass"
    }
    if len(digests) < 2 or any(not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value) for value in digests):
        return "stable promotion requires two distinct passing implementation artifact digests"
    suites_raw = tier_0.get("required_behavioral_suites")
    required = set(suites_raw) if isinstance(suites_raw, list) else set(EXPECTED_CORE_BEHAVIORAL_SUITES)
    for row in implementations:
        if not isinstance(row, dict) or not required.issubset(set(row.get("passed_suites") or [])):
            return "each stable implementation must pass all Tier 0 core behavioral suites"
    return None


def main(argv: list[str]) -> int:
    _pin_stdio_to_utf8()
    strict = "--strict" in argv
    tier = "all"
    for arg in argv:
        if arg.startswith("--tier="):
            tier = arg.split("=", 1)[1].strip().lower()
    if tier not in {"all", "l1", "l2"}:
        print(f"BLOCKED: unsupported --tier={tier!r}; expected all, l1, or l2")
        return 1
    command_builders = {
        "artifact_pipeline": lambda: [sys.executable, "tools/artifact_pipeline.py", "check", *(["--strict"] if strict else [])],
        "crossref": lambda: ["node", "site/scripts/crossref-check.mjs"],
        "tool_self_tests": lambda: [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tools/tests", "-t", ".", "-p", "test_*.py"],
    }
    try:
        registered = registered_runners(
            "release_strict" if strict else "release_default",
            command_builders,
        )
        if tier == "l1":
            registered = [(label, b) for label, b in registered if label != "crossref"]
        elif tier == "l2":
            registered = [(label, b) for label, b in registered if label == "crossref"]
        checks = [(label, builder()) for label, builder in registered]
        if strict:
            checks.insert(0, ("naming coverage", [
                sys.executable, "-m", "tools.checks.check_naming_coverage",
                "--require-full",
            ]))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"BLOCKED: release tool manifest is invalid: {exc}")
        return 1

    failures: list[str] = []
    stable_error = check_stable_promotion_evidence()
    if stable_error is not None:
        print(f"BLOCKED: {stable_error}")
        failures.append("stable promotion evidence")
    for label, cmd in checks:
        print(f"=== release-gate: {label} ===", flush=True)
        try:
            # `text=True` alone decodes with the locale encoding, so a child that
            # prints any non-ASCII byte (the artifact lint's progress lines are
            # Chinese) crashes the reader thread and the gate loses that output
            # entirely. The artifacts and tools are UTF-8; say so.
            result = subprocess.run(
                cmd,
                cwd=ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=CHILD_ENV,
            )
        except OSError as exc:
            print(f"unable to start {cmd[0]!r} for {label}: {exc}")
            failures.append(label)
            continue
        out = (result.stdout or "") + (result.stderr or "")
        sys.stdout.write(out)
        if not out.endswith("\n"):
            sys.stdout.write("\n")
        if result.returncode != 0:
            failures.append(label)

    print("\n=== release-gate summary ===", flush=True)
    if failures:
        print(f"BLOCKED: {len(failures)} check(s) failed: {', '.join(failures)}")
        return 1
    print(f"PASS: all {len(checks)} checks green; release gate open.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
