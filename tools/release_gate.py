#!/usr/bin/env python3
"""Unified release gate (spec-review STR-005).

Runs the artifact pipeline and the spec-site cross-reference check as the
authoritative release gate. The artifact pipeline already verifies generated
registry drift, operation completeness, fixture digests, artifact lint, and
prose lint; this wrapper intentionally avoids re-running those checks.

Usage:
    python tools/release_gate.py            # fail on any error
    python tools/release_gate.py --strict --base-ref origin/main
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


def check_stable_promotion_evidence() -> str | None:
    try:
        release_tag = current_release_tag()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return f"release metadata is unreadable: {exc}"
    if release_tag != "v1.0.0":
        return None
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
    evidence_path = ROOT / "spec" / "v1" / "artifacts" / "reports" / "core-interop-evidence.json"
    if not evidence_path.is_file():
        return "stable tag requires artifacts/reports/core-interop-evidence.json"
    try:
        evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return f"stable interop evidence is unreadable: {exc}"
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
    required = {"core_event_store", "sync", "state", "capability", "security_negative"}
    for row in implementations:
        if not isinstance(row, dict) or not required.issubset(set(row.get("passed_suites") or [])):
            return "each stable implementation must pass all core behavioral suites"
    return None


def main(argv: list[str]) -> int:
    _pin_stdio_to_utf8()
    strict = "--strict" in argv
    base = [arg.partition("=")[2] for arg in argv if arg.startswith("--base-ref=")]
    base.extend(argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "--base-ref")
    if strict and (len(base) != 1 or not base[0] or base[0].startswith("-")):
        print("BLOCKED: --strict requires --base-ref <accepted commit>")
        return 1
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
            checks.insert(0, ("naming baseline", [
                sys.executable, "-m", "tools.checks.check_naming_coverage",
                "--require-full", "--base-ref", base[0],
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
