"""Refresh only explicitly reviewed normative clause digest references."""

from __future__ import annotations

import json
import re
from pathlib import Path

from tools.artifact_lint.core import markdown_section_digest


def refresh(root: Path, clause_ids: list[str], *, write: bool = False) -> list[tuple[str, str, str]]:
    if not clause_ids or len(set(clause_ids)) != len(clause_ids):
        raise ValueError("must name each reviewed clause exactly once")
    root = root.resolve()
    registry_path = root / "spec/v1/artifacts/registry/normative-clause-registry.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    rows = registry["clauses"]
    by_id = {row["clause_id"]: row for row in rows}
    if len(by_id) != len(rows):
        raise ValueError("normative clause registry contains repeated clause ids")

    changes: list[tuple[str, str, str]] = []
    for clause_id in sorted(clause_ids):
        if not re.fullmatch(r"AK-NC-[0-9]{3}", clause_id) or clause_id not in by_id:
            raise ValueError(f"unknown normative clause: {clause_id}")
        row = by_id[clause_id]
        rel, _, fragment = row["source_anchor"].partition("#")
        source = (root / rel).resolve()
        if not fragment or not source.is_relative_to(root / "spec/v1/zh"):
            raise ValueError(f"{clause_id} has an invalid normative source anchor")
        expected = markdown_section_digest(source.read_text(encoding="utf-8"), fragment)
        if expected is None:
            raise ValueError(f"{clause_id} source anchor does not exist: {row['source_anchor']}")
        before = row["section_digest"]
        if before != expected:
            changes.append((clause_id, before, expected))
            row["section_digest"] = expected

    if write and changes:
        rendered = json.dumps(registry, ensure_ascii=False, indent=2) + "\n"
        registry_path.write_text(rendered, encoding="utf-8", newline="\n")
    return changes
