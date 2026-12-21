#!/usr/bin/env python3
"""Validate the cursor negative fixture's pre-decode size vector.

The production Rust decoder uses the exact unpadded base64url length ceiling
before attempting base64url decode. This gate mirrors that calculation and
requires the shipped oversized vector to cross it with syntactically valid
unpadded base64url.
"""

from __future__ import annotations

import base64
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.artifact_lint.core import resolve_json_pointer
FIXTURE = ROOT / "spec" / "v1" / "artifacts" / "fixtures" / "cursor-negative-fixture.json"
PREFIX = "ak:cursor:"
SCHEMAS_DIR = ROOT / "spec/v1/artifacts/schemas"
CURSOR_SCHEMA = SCHEMAS_DIR / "cursor.schema.json"
MAX_DECODED_BODY_BYTES = json.loads(CURSOR_SCHEMA.read_text(encoding="utf-8"))["x-arkret-max-canonical-bytes"]
MAX_ENCODED_BODY_CHARS = (MAX_DECODED_BODY_BYTES * 8 + 5) // 6
MAX_WIRE_CHARS = len(PREFIX) + MAX_ENCODED_BODY_CHARS
VECTOR_ID = "ak.vector.encoding.reject_invalid_cursor.core.v1"
CASE_ID = "oversized_token"
BASE64URL_RE = re.compile(r"[A-Za-z0-9_-]+")


def resolve_schema_ref(ref: str) -> tuple[dict[str, Any], Any]:
    if not isinstance(ref, str) or "#" not in ref:
        raise ValueError(f"schema reference must contain '#': {ref!r}")
    file_name, fragment = ref.split("#", 1)
    if not file_name or "/" in file_name or not fragment.startswith("/"):
        raise ValueError(f"invalid schema reference: {ref!r}")
    schema_path = SCHEMAS_DIR / file_name
    if not schema_path.is_file():
        raise ValueError(f"missing referenced schema file: {file_name}")
    schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
    target = resolve_json_pointer(schema_doc, "#" + fragment)
    return schema_doc, target


def validation_errors(document: Any) -> list[str]:
    errors: list[str] = []
    vectors = document.get("vectors") if isinstance(document, dict) else None
    vector = next(
        (
            row
            for row in vectors or []
            if isinstance(row, dict) and row.get("vector_id") == VECTOR_ID
        ),
        None,
    )
    if vector is None or len(vectors) != 1:
        return [f"missing vector {VECTOR_ID}"]
    ids = [row.get("case_id") for row in vector["cases"]]
    if not all(ids) or len(set(ids)) != len(ids):
        return ["missing or duplicate cursor case_id"]
    controls = vector.get("decoded_body_size_controls")
    if not isinstance(controls, dict):
        errors.append("missing decoded_body_size_controls")
    else:
        cursor_ref = controls.get("cursor_schema_ref")
        try:
            _, cursor_target = resolve_schema_ref(cursor_ref)
        except (KeyError, IndexError, TypeError, ValueError) as error:
            errors.append(f"invalid cursor_schema_ref {cursor_ref!r}: {error}")
            cursor_target = None
        else:
            if not isinstance(cursor_target, dict) or cursor_target.get("maxLength") != MAX_WIRE_CHARS:
                errors.append(
                    f"cursor_schema_ref {cursor_ref!r} must resolve to maxLength={MAX_WIRE_CHARS}"
                )
        frame_refs = controls.get("subscribe_frame_schema_refs")
        if not isinstance(frame_refs, list) or len(frame_refs) < 2:
            errors.append("subscribe_frame_schema_refs must list both subscribe frame cursor properties")
        else:
            expected_local_ref = f"./{cursor_ref}" if isinstance(cursor_ref, str) else None
            for frame_ref in frame_refs:
                try:
                    _, frame_target = resolve_schema_ref(frame_ref)
                except (KeyError, IndexError, TypeError, ValueError) as error:
                    errors.append(f"invalid subscribe_frame_schema_refs entry {frame_ref!r}: {error}")
                else:
                    if not isinstance(frame_target, dict) or frame_target.get("$ref") != expected_local_ref:
                        errors.append(
                            f"subscribe_frame_schema_refs entry {frame_ref!r} must $ref {expected_local_ref!r}"
                        )
    cases = vector.get("cases")
    for row in cases or []:
        if not isinstance(row, dict) or row.get("case_id") in {
            CASE_ID, "invalid_base64url", "malformed_json",
        }:
            continue
        token = row.get("input_cursor", "")
        if not isinstance(token, str) or not token.startswith(PREFIX):
            errors.append(f"{row.get('case_id')}: invalid cursor prefix")
            continue
        encoded = token[len(PREFIX):]
        try:
            raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True).decode("utf-8")
            pairs = json.loads(raw, object_pairs_hook=list)
        except ValueError as error:
            errors.append(f"{row.get('case_id')}: invalid cursor body: {error}")
            continue
        if row.get("decoded_body_utf8") is not None and row["decoded_body_utf8"] != raw:
            errors.append(f"{row.get('case_id')}: decoded_body_utf8 disagrees with input_cursor")
        if not isinstance(pairs, list) or not all(isinstance(item, tuple) for item in pairs):
            errors.append(f"{row.get('case_id')}: cursor must be an object")
            continue
        keys = [k for k, _ in pairs]
        if "cursor_kind" not in keys or "purpose" in keys:
            errors.append(f"{row.get('case_id')}: cursor must carry cursor_kind")
        if (len(keys) != len(set(keys))) != (row.get("case_id") == "duplicate_json_key"):
            errors.append(f"{row.get('case_id')}: incorrect duplicate-key coverage")
    case = next(
        (
            row
            for row in cases or []
            if isinstance(row, dict) and row.get("case_id") == CASE_ID
        ),
        None,
    )
    if case is None:
        return [f"missing case {CASE_ID}"]

    token = case.get("input_cursor")
    if not isinstance(token, str) or not token.startswith(PREFIX):
        return [f"{CASE_ID}.input_cursor must start with {PREFIX!r}"]
    encoded = token[len(PREFIX) :]
    if BASE64URL_RE.fullmatch(encoded) is None:
        errors.append(f"{CASE_ID} must use only the unpadded base64url alphabet")
    if len(encoded) <= MAX_ENCODED_BODY_CHARS:
        errors.append(
            f"{CASE_ID} encoded body is {len(encoded)} chars; production pre-decode "
            f"size branch requires > {MAX_ENCODED_BODY_CHARS}"
        )
    try:
        decoded = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
    except ValueError as error:
        errors.append(f"{CASE_ID} is not valid base64url: {error}")
    else:
        if len(decoded) <= MAX_DECODED_BODY_BYTES:
            errors.append(
                f"{CASE_ID} decodes to {len(decoded)} bytes, not more than "
                f"{MAX_DECODED_BODY_BYTES}"
            )
    if case.get("expected_reason_code") != "cursor_invalid":
        errors.append(f"{CASE_ID} must retain expected_reason_code=cursor_invalid")
    violation = case.get("violation")
    if not isinstance(violation, str) or "before any decode work" not in violation:
        errors.append(f"{CASE_ID} must retain the pre-decode rejection contract")
    return errors


def main() -> int:
    document = json.loads(FIXTURE.read_text(encoding="utf-8"))
    errors = validation_errors(document)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    vector, = document["vectors"]
    oversized, = (row for row in vector["cases"] if row["case_id"] == CASE_ID)
    encoded_len = len(oversized["input_cursor"]) - len(PREFIX)
    print(
        "cursor negative oversized vector: "
        f"PASS ({encoded_len} valid base64url chars > {MAX_ENCODED_BODY_CHARS} pre-decode cap)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
