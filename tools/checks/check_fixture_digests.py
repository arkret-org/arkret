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


def main() -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--check", action="store_true")
    parser.parse_args()
    entries = fixture_entries()
    if not entries:
        parser.error("no fixture files found")
    print(f"fixture-digest-check: computed {len(entries)} LF-normalized SHA-256 digests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
