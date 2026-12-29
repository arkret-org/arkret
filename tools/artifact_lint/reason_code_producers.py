"""Check producer reachability against active and reserved registry entries."""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from .core import ARTIFACTS, Lint, load_json

ERROR_CODE_REGISTRY_RELATIVE = Path("registry") / "error-code-registry.json"
_ARTIFACT_SUFFIXES = {".json", ".yaml", ".yml"}
_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")
_CODE_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_STATUS_VALUES = {"active", "reserved"}


def _read_text(path: Path) -> str:
    stat = path.stat()
    return _read_version(path.resolve(), stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size)


@lru_cache(maxsize=2048)
def _read_version(path: Path, mtime: int, ctime: int, size: int) -> str:
    return path.read_text(encoding="utf-8", errors="ignore")


def registry_code_rows(
    lint: Lint, artifacts_root: Path
) -> dict[str, list[dict[str, Any]]] | None:
    """Return both public code arrays after validating their basic row identity."""
    registry_path = artifacts_root / ERROR_CODE_REGISTRY_RELATIVE
    document = load_json(lint, registry_path)
    if not isinstance(document, dict):
        return None
    result: dict[str, list[dict[str, Any]]] = {}
    seen: set[str] = set()
    for field in ("codes", "reason_codes"):
        rows = document.get(field)
        if not isinstance(rows, list):
            lint.fail(registry_path, f"{field}[] must be a list")
            return None
        accepted: list[dict[str, Any]] = []
        for index, row in enumerate(rows):
            code = row.get("code") if isinstance(row, dict) else None
            if not isinstance(code, str) or not _CODE_RE.fullmatch(code):
                lint.fail(registry_path, f"{field}[{index}].code must be a snake_case string")
                continue
            identity = f"{field}:{code}"
            if identity in seen:
                lint.fail(registry_path, f"{field}[{index}].code duplicates {code}")
                continue
            seen.add(identity)
            accepted.append(row)
        result[field] = accepted
    return result


def producer_artifact_files(artifacts_root: Path) -> list[Path]:
    """Machine artifacts that may carry a producer path for a reason code."""
    registry_path = (artifacts_root / ERROR_CODE_REGISTRY_RELATIVE).resolve()
    reports_root = (artifacts_root / "reports").resolve()
    files: list[Path] = []
    for path in sorted(artifacts_root.rglob("*")):
        if not path.is_file() or path.suffix not in _ARTIFACT_SUFFIXES:
            continue
        resolved = path.resolve()
        if resolved == registry_path:
            continue
        if reports_root in resolved.parents:
            continue
        files.append(path)
    return files


def implementation_references(root: Path, codes: set[str]) -> set[str]:
    """Collect call sites independently of generated declarations and registries."""
    used = set()
    constant = re.compile(r"\bReasonCode\s*::\s*([A-Z][A-Z0-9_]*)\b")
    for repo in ("arkret-rust-sdk", "coland", "inkson", "garth", "cotest", "coauth"):
        for folder in ("src", "crates"):
            for path in (root.parent / repo / folder).rglob("*.rs"):
                if "generated" in path.parts or "target" in path.parts:
                    continue
                # This scan visits each source once. Avoid a stat, canonical
                # path lookup and cache eviction for every file in the workspace.
                source = path.read_text(encoding="utf-8", errors="ignore")
                if "ReasonCode" in source:
                    used.update(m.lower() for m in constant.findall(source))
    for folder in ("artifact_lint", "generators", "checks"):
        for path in (root / "tools" / folder).rglob("*.py"):
            source = path.read_text(encoding="utf-8", errors="ignore")
            used.update(codes.intersection(_TOKEN_RE.findall(source)))
    return used & codes


def referenced_reason_codes(codes: list[str], files: list[Path]) -> set[str]:
    """Codes that appear as a bare token in at least one of ``files``."""
    targets = set(codes)
    seen: set[str] = set()
    if targets:
        for path in files:
            seen.update(targets.intersection(_TOKEN_RE.findall(_read_text(path))))
            if seen == targets:
                break
    return seen


def check_reason_code_producer_paths(
    lint: Lint,
    *,
    artifacts_root: Path = ARTIFACTS,
) -> None:
    """Both error-code arrays have a closed active/reserved producer contract."""
    registry_path = artifacts_root / ERROR_CODE_REGISTRY_RELATIVE
    code_rows = registry_code_rows(lint, artifacts_root)
    if code_rows is None:
        return
    files = producer_artifact_files(artifacts_root)
    all_codes = [row["code"] for field in ("codes", "reason_codes") for row in code_rows[field]]
    referenced = referenced_reason_codes(all_codes, files)
    if artifacts_root.resolve() == ARTIFACTS.resolve():
        referenced.update(implementation_references(artifacts_root.resolve().parents[2], set(all_codes)))

    for field in ("codes", "reason_codes"):
        for index, row in enumerate(code_rows[field]):
            code = row["code"]
            status = row.get("status")
            where = f"{field}[{index}] ({code})"
            if status not in _STATUS_VALUES:
                lint.fail(
                    registry_path,
                    f"{where}.status must be one of {sorted(_STATUS_VALUES)}",
                )
                continue
            has_producer = code in referenced
            if status == "active":
                if not has_producer:
                    lint.fail(
                        registry_path,
                        f"{where} is active but has no machine producer path",
                    )
                if "activation_condition" in row:
                    lint.fail(
                        registry_path,
                        f"{where} is active and MUST NOT retain activation_condition",
                    )
                continue
            applies_to = row.get("applies_to")
            if not isinstance(applies_to, list) or not applies_to or not all(
                isinstance(value, str) and value for value in applies_to
            ) or len(applies_to) != len(set(applies_to)):
                lint.fail(
                    registry_path,
                    f"{where} is reserved and requires a non-empty unique applies_to[]",
                )
            condition = row.get("activation_condition")
            if not isinstance(condition, str) or not condition.strip():
                lint.fail(
                    registry_path,
                    f"{where} is reserved and requires activation_condition",
                )
            if has_producer:
                lint.fail(
                    registry_path,
                    f"{where} is reserved but a machine artifact emits/references it; "
                    "reserved codes MUST NOT be emitted",
                )
