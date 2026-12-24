#!/usr/bin/env python3
"""Compute canonical fixture digests for the current verification run."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "spec" / "v1" / "artifacts" / "fixtures"


def fixture_entries() -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for path in sorted(FIXTURE_DIR.glob("*.json")):
        data = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        document = json.loads(data)
        if isinstance(document, dict) and "profile" in document:
            raise ValueError(f"{path.name}#/profile: fixture labels are not conformance scope")
        entries.append(
            {
                "path": path.relative_to(ROOT).as_posix(),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    return entries


def compare(current: dict[str, Any], reference: dict[str, Any]) -> list[str]:
    for label, document in (("current", current), ("reference", reference)):
        rows = document.get("files", [])
        if any(set(row) != {"path", "sha256"} for row in rows):
            return [f"{label} fixture entries must contain only path and sha256"]
        if len({row["path"] for row in rows}) != len(rows):
            return [f"{label} repeats a fixture path"]
    current_files = {entry["path"]: entry for entry in current.get("files", [])}
    reference_files = {entry["path"]: entry for entry in reference.get("files", [])}

    failures: list[str] = []
    for path in sorted(reference_files.keys() - current_files.keys()):
        failures.append(f"missing fixture: {path}")
    for path in sorted(current_files.keys() - reference_files.keys()):
        failures.append(f"new fixture not in reference: {path}")
    for path in sorted(current_files.keys() & reference_files.keys()):
        if current_files[path].get("sha256") != reference_files[path].get("sha256"):
            failures.append(
                f"digest mismatch: {path} current={current_files[path].get('sha256')} "
                f"reference={reference_files[path].get('sha256')}"
            )
    return failures


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.parse_args()
    entries = fixture_entries()
    print(f"fixture-digest-check: computed {len(entries)} LF-normalized SHA-256 digests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
