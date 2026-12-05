#!/usr/bin/env python3
"""Regenerate the searchable operation/schema index in service-http-binding.md."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "spec/v1/artifacts/registry/contract-registry.json"
DOCUMENT = ROOT / "spec/v1/zh/sync/service-http-binding.md"
BEGIN = "<!-- BEGIN GENERATED OPERATION FIELD TABLE -->"
END = "<!-- END GENERATED OPERATION FIELD TABLE -->"


def escape(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render(catalog: dict, document: str) -> str:
    rows = [
        "| Operation | HTTP | Required | Optional | Constraints |",
        "| --- | --- | --- | --- | --- |",
    ]
    registry = catalog["operation_registry"]
    operations = registry["operations"]
    bindings = catalog["http_openapi"]
    for operation in sorted(operations, key=lambda row: row["operation_id"]):
        operation_id = operation["operation_id"]
        _, _, path = operation["http"].partition(" ")
        endpoint = operation_id.rsplit(".v", 1)[0]
        parameters = [
            *bindings["path_items"].get(path, {}).get("parameters", []),
            *bindings["operations"][endpoint].get("parameters", []),
        ]
        required = ["`Arkret-Operation` (header)"]
        optional = []
        for parameter in parameters:
            if reference := parameter.get("openapi_reference"):
                prefix = "#/components/parameters/"
                if not reference.startswith(prefix):
                    raise ValueError(f"unsupported parameter reference for {operation_id}: {reference}")
                parameter = bindings["document"]["components"]["parameters"][reference.removeprefix(prefix)]
            destination = required if parameter.get("required") else optional
            destination.append(f"`{escape(parameter['name'])}` ({escape(parameter['in'])})")
        refs = []
        request_ref = operation.get("request_schema_ref")
        response_ref = operation.get("response_schema_ref")
        if request_ref:
            refs.append(f"request_schema_ref={request_ref}")
        if response_ref:
            refs.append(f"response_schema_ref={response_ref}")
        constraints = "; ".join(refs) if refs else "registry-declared non-JSON or shared binding"
        required_display = ", ".join(required)
        optional_display = ", ".join(optional) or "-"
        rows.append(f"| `{escape(operation_id)}` | `{escape(operation['http'])}` | "
                    f"{required_display} | {optional_display} | {escape(constraints)} |")
    generated = BEGIN + "\n" + "\n".join(rows) + "\n" + END
    if document.count(BEGIN) != 1 or document.count(END) != 1 or document.index(BEGIN) >= document.index(END):
        raise ValueError("HTTP operation table requires one ordered pair of generated markers")
    prefix, remainder = document.split(BEGIN, 1)
    _, suffix = remainder.split(END, 1)
    return prefix + generated + suffix


def synchronize(root: Path, *, check: bool) -> None:
    catalog = json.loads((root / CATALOG.relative_to(ROOT)).read_text(encoding="utf-8"))
    document = root / DOCUMENT.relative_to(ROOT)
    text = document.read_text(encoding="utf-8")
    updated = render(catalog, text)
    if text == updated:
        return
    if check:
        raise ValueError(f"{document.relative_to(root)}: the generated HTTP operation table is stale")
    document.write_text(updated, encoding="utf-8", newline="\n")
    print(f"updated {document.relative_to(root).as_posix()} ({len(catalog['operation_registry']['operations'])} operations)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        synchronize(ROOT, check=args.check)
    except ValueError as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
