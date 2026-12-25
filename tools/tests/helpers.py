"""Shared in-memory mutation helpers for Arkret specification and lint test suites."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
import copy
import json
from pathlib import Path
from typing import Any

from tools.artifact_lint import (
    bindings,
    collaboration_and_mls,
    core,
    decision_point_cases,
    fixtures,
    foundation,
    identity_and_authz,
    mls_roster_client_roles,
    peer_watch_current,
    proof_context_schemas,
    prose,
    reason_code_producers,
    registry_meta_schemas,
    safety,
    schemas,
    security_evidence,
)
from tools.artifact_lint.core import ARTIFACTS, ROOT, SPEC_ROOT, TOOLS_ROOT, Lint, schema_assertions

_PATCHABLE_LINT_MODULES = (
    core,
    bindings,
    collaboration_and_mls,
    decision_point_cases,
    fixtures,
    foundation,
    identity_and_authz,
    mls_roster_client_roles,
    peer_watch_current,
    proof_context_schemas,
    prose,
    reason_code_producers,
    registry_meta_schemas,
    safety,
    schemas,
    security_evidence,
)


def load_json_doc(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


@contextmanager
def in_memory_artifact_mutation(
    *,
    documents: Mapping[Path | str, Any] | None = None,
    texts: Mapping[Path | str, str] | None = None,
    extra_modules: tuple[Any, ...] = (),
) -> Iterator[None]:
    """Patch artifact_lint JSON and text loaders in memory without touching tracked files on disk."""
    resolved_docs: dict[Path, Any] = {}
    for key, val in (documents or {}).items():
        p = (ROOT / key if isinstance(key, str) and not Path(key).is_absolute() else Path(key)).resolve()
        resolved_docs[p] = copy.deepcopy(val)

    resolved_texts: dict[Path, str] = {}
    for key, val in (texts or {}).items():
        p = (ROOT / key if isinstance(key, str) and not Path(key).is_absolute() else Path(key)).resolve()
        resolved_texts[p] = val

    orig_parse_json = core.parse_json_file
    orig_read_text = core.read_text
    orig_load_json = core.load_json
    orig_load_contract_json = core.load_contract_json

    def patched_read_text(path: Path) -> str:
        rp = Path(path).resolve()
        if rp in resolved_texts:
            return resolved_texts[rp]
        if rp in resolved_docs:
            return json.dumps(resolved_docs[rp], ensure_ascii=False, indent=2) + "\n"
        return orig_read_text(rp)

    def patched_parse_json(path: Path) -> Any:
        rp = Path(path).resolve()
        if rp in resolved_docs:
            return copy.deepcopy(resolved_docs[rp])
        if rp in resolved_texts:
            return core.parse_json_text(resolved_texts[rp])
        return orig_parse_json(rp)

    def patched_load_json(lint: Lint, path: Path) -> Any:
        rp = Path(path).resolve()
        if rp in resolved_docs:
            return copy.deepcopy(resolved_docs[rp])
        if rp in resolved_texts:
            try:
                return core.parse_json_text(resolved_texts[rp])
            except Exception as exc:
                lint.fail(Path(path), f"invalid JSON: {exc}")
                return None
        return orig_load_json(lint, Path(path))

    def patched_load_contract_json(lint: Lint, path: Path) -> Any:
        return schema_assertions(patched_load_json(lint, path))

    saved_attrs: list[tuple[Any, str, Any]] = []
    targets = (*_PATCHABLE_LINT_MODULES, *extra_modules)
    for mod in targets:
        for attr, replacement in (
            ("parse_json_file", patched_parse_json),
            ("read_text", patched_read_text),
            ("load_contract_json", patched_load_contract_json),
        ):
            if hasattr(mod, attr):
                saved_attrs.append((mod, attr, getattr(mod, attr)))
                setattr(mod, attr, replacement)
        if hasattr(mod, "load_json"):
            current = getattr(mod, "load_json")
            saved_attrs.append((mod, "load_json", current))
            if current is orig_load_contract_json:
                setattr(mod, "load_json", patched_load_contract_json)
            else:
                setattr(mod, "load_json", patched_load_json)

    try:
        yield
    finally:
        for mod, attr, prev in reversed(saved_attrs):
            setattr(mod, attr, prev)


def run_lint_check(
    check_fn: Callable[..., Any],
    *extra_args: Any,
    documents: Mapping[Path | str, Any] | None = None,
    texts: Mapping[Path | str, str] | None = None,
) -> list[str]:
    lint = Lint()
    with in_memory_artifact_mutation(documents=documents, texts=texts):
        check_fn(lint, *extra_args)
    return lint.errors
