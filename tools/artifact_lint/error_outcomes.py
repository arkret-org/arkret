"""Compile and project client-observable recovery rules from operations-error-mapping.json."""

from __future__ import annotations

import json
from itertools import combinations
from pathlib import Path
from typing import Any

from .core import ARTIFACTS

ALLOWED_DISCRIMINATORS = frozenset({"request.kind", "response.current_entry.present"})


def _resolve_schema_node(artifacts_root: Path, ref: str, cache: dict[str, dict[str, Any]]) -> dict[str, Any]:
    file_part, _, pointer = ref.partition("#")
    rel = file_part.removeprefix("../")
    schema_path = artifacts_root / rel
    if not schema_path.is_file():
        raise ValueError(f"missing schema file for {ref}")
    key = str(schema_path.resolve())
    doc = cache.get(key)
    if doc is None:
        doc = json.loads(schema_path.read_text(encoding="utf-8"))
        cache[key] = doc
    node: Any = doc
    if pointer:
        if not pointer.startswith("/"):
            raise ValueError(f"invalid JSON pointer in {ref}")
        for raw_token in pointer.lstrip("/").split("/"):
            token = raw_token.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and token in node:
                node = node[token]
            elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
                node = node[int(token)]
            else:
                raise ValueError(f"unresolved schema pointer {ref}")
    if not isinstance(node, dict):
        raise ValueError(f"schema target is not an object: {ref}")
    return node


def _collect_schema_properties_and_required(
    artifacts_root: Path,
    node: dict[str, Any],
    current_file: str,
    cache: dict[str, dict[str, Any]],
    visited: set[tuple[str, int]] | None = None,
) -> tuple[set[str], set[str]]:
    if visited is None:
        visited = set()
    marker = (current_file, id(node))
    if marker in visited:
        return set(), set()
    visited = visited | {marker}
    props: set[str] = set((node.get("properties") or {}).keys())
    req: set[str] = set(node.get("required") or [])
    if "$ref" in node:
        ref = node["$ref"]
        if ref.startswith("#"):
            resolved_ref = f"{current_file}{ref}"
            next_file = current_file
        elif ref.startswith("./"):
            next_file = f"schemas/{ref[2:].partition('#')[0]}"
            _, sep, frag = ref.partition("#")
            resolved_ref = f"{next_file}{sep}{frag}"
        else:
            resolved_ref = ref
            next_file = ref.partition("#")[0]
        target = _resolve_schema_node(artifacts_root, resolved_ref, cache)
        sub_props, sub_req = _collect_schema_properties_and_required(
            artifacts_root, target, next_file, cache, visited
        )
        props |= sub_props
        req |= sub_req
    for kw in ("allOf",):
        for branch in node.get(kw, []):
            if isinstance(branch, dict):
                sub_props, sub_req = _collect_schema_properties_and_required(
                    artifacts_root, branch, current_file, cache, visited
                )
                props |= sub_props
                req |= sub_req
    for kw in ("oneOf", "anyOf"):
        branches = [b for b in node.get(kw, []) if isinstance(b, dict)]
        if branches:
            branch_reqs: list[set[str]] = []
            for branch in branches:
                sub_props, sub_req = _collect_schema_properties_and_required(
                    artifacts_root, branch, current_file, cache, visited
                )
                props |= sub_props
                branch_reqs.append(sub_req)
            if branch_reqs:
                req |= set.intersection(*branch_reqs)
    for kw in ("then", "else"):
        branch = node.get(kw)
        if isinstance(branch, dict):
            sub_props, _ = _collect_schema_properties_and_required(
                artifacts_root, branch, current_file, cache, visited
            )
            props |= sub_props
    return props, req


def _derive_http_status(code_row: dict[str, Any], status_context: Any) -> int:
    if not isinstance(status_context, str) or not status_context:
        raise ValueError("missing or invalid status_context")
    by_context = code_row.get("http_status_by_context")
    if isinstance(by_context, dict) and by_context:
        if status_context not in by_context:
            raise ValueError(
                f"status_context {status_context!r} invalid for {code_row['code']}; "
                f"expected one of {sorted(by_context)}"
            )
        return int(by_context[status_context])
    if status_context != "default":
        raise ValueError(
            f"unexpected status_context {status_context!r} for {code_row['code']}; expected 'default'"
        )
    return int(code_row["http_status"])


def compile_outcomes(
    mapping: dict[str, Any],
    registry: dict[str, Any],
    *,
    artifacts_root: Path | None = ARTIFACTS,
) -> list[dict[str, Any]]:
    code_rows = {
        r["code"]: r
        for r in registry.get("codes", [])
        if isinstance(r, dict) and "http_status" in r and r.get("status") == "active"
    }
    reasons = {r["code"]: r for r in registry["reason_codes"]}
    reason_set = {
        r["code"]
        for r in registry.get("reason_codes", [])
        if isinstance(r, dict) and r.get("status") == "active"
    }
    allowed: dict[str, set[str]] = {}
    universal_codes: set[str] = set()
    for bucket in (mapping.get("http_projection") or {}).values():
        if isinstance(bucket, list):
            universal_codes.update(x for x in bucket if isinstance(x, str))
    for r in mapping.get("operations", []):
        allowed[r["operation_id"]] = set(r.get("operation_specific", [])) | universal_codes

    op_catalog: dict[str, dict[str, Any]] = {}
    schema_cache: dict[str, dict[str, Any]] = {}
    if artifacts_root is not None and (artifacts_root / "registry/contract-registry.json").is_file():
        contract = json.loads((artifacts_root / "registry/contract-registry.json").read_text(encoding="utf-8"))
        for op in contract.get("operation_registry", {}).get("operations", []):
            op_catalog[op["operation_id"]] = op

    source_compiled: list[dict[str, Any]] = []
    seen_source_signatures: set[tuple[Any, ...]] = set()
    for row in mapping.get("error_outcomes", []):
        if "http_status" in row:
            raise ValueError("unregistered error or authored HTTP status")
        if "recovery_action" in row:
            raise ValueError("legacy recovery_action key is forbidden; use recovery_class")
        action = row.get("recovery_class")
        if not isinstance(action, str) or not action.strip():
            raise ValueError("missing recovery_class")
        response_schema_ref = row.get("response_schema_ref")
        if not isinstance(response_schema_ref, str) or not response_schema_ref.startswith("schemas/"):
            raise ValueError(f"missing or invalid response_schema_ref for {row.get('operation_id')}")

        op_id = row["operation_id"]
        code = row["error_code"]
        reason = row.get("reason_code")
        detail = reasons.get(reason, {})
        if op_id not in allowed or code not in code_rows or not any(
            name == code or reasons.get(name, {}).get("problem_code") == code for name in allowed[op_id]
        ):
            raise ValueError(f"unregistered error or authored HTTP status: {op_id} -> {code}")
        if reason is not None:
            if not isinstance(reason, str) or reason not in reason_set:
                raise ValueError(f"unregistered reason_code {reason!r} on {op_id}")
        base = code_rows[code]
        if detail.get("problem_code", code) != code:
            raise ValueError("reason and problem type disagree")
        if action != detail.get("default_recovery_class", base["default_recovery_class"]):
            raise ValueError("unregistered recovery_class")
        status_row = dict(detail, http_status=detail["response_status"]) if "response_status" in detail else base
        http_status = _derive_http_status(status_row, row.get("status_context"))

        if row.get("max_automatic_resubmissions") not in (0, 1):
            raise ValueError("automatic resubmission budget exceeded")
        required = set(row["response_required"])
        request = set(row["request_inputs"])
        selector = row["visible_discriminator_fields"]
        if not set(selector) <= ALLOWED_DISCRIMINATORS:
            raise ValueError("unknown or invisible discriminator")
        if "request.kind" in selector and "kind" not in request:
            raise ValueError("missing request kind")
        if "response.current_entry.present" in selector:
            if selector["response.current_entry.present"] != ("current_entry" in required):
                raise ValueError("current_entry presence contradicts recovery inputs")
        if code == "cas_conflict" and op_id.endswith(".agent.action_request.command.settle.v1"):
            if required or not response_schema_ref.endswith("/actor_private_submit_conflict_response_body/oneOf/4"):
                raise ValueError("settlement conflicts forbid private extensions")
        elif code == "cas_conflict" and "current_revision" not in required:
            raise ValueError("missing current revision")
        if op_id.endswith(".command.unregister.v1") and "registration_id" not in request:
            raise ValueError("revocation lost original registration_id")

        if artifacts_root is not None and op_catalog:
            resp_file = response_schema_ref.partition("#")[0]
            resp_node = _resolve_schema_node(artifacts_root, response_schema_ref, schema_cache)
            resp_props, resp_req = _collect_schema_properties_and_required(
                artifacts_root, resp_node, resp_file, schema_cache
            )
            for field in required:
                if field == "current_entry" and selector.get("response.current_entry.present") is True:
                    if field not in resp_props:
                        raise ValueError(f"discriminated optional field {field} missing from {response_schema_ref}")
                elif field not in resp_req and field not in resp_props:
                    raise ValueError(f"response_required field {field} missing from {response_schema_ref}")
            op_meta = op_catalog.get(op_id, {})
            req_schema_ref = op_meta.get("request_schema_ref")
            param_names = {
                p.get("name")
                for p in (op_meta.get("http_binding", {}).get("parameters") or [])
                if isinstance(p, dict) and isinstance(p.get("name"), str)
            }
            for segment in op_meta.get("http", "").split("/"):
                if segment.startswith("{") and segment.endswith("}"):
                    param_names.add(segment[1:-1])
            req_props: set[str] = set(param_names)
            if isinstance(req_schema_ref, str):
                req_file = req_schema_ref.partition("#")[0]
                req_node = _resolve_schema_node(artifacts_root, req_schema_ref, schema_cache)
                body_props, _ = _collect_schema_properties_and_required(
                    artifacts_root, req_node, req_file, schema_cache
                )
                req_props |= body_props
            missing_req = request - req_props
            if missing_req:
                raise ValueError(f"request_inputs {sorted(missing_req)} not found in {op_id} request contract")

        source_sig = (
            op_id,
            row.get("auth_branch"),
            row.get("internal_condition", ""),
            row["client_selected_auth_mode"],
            row.get("status_context"),
            code,
            reason,
            tuple(sorted(selector.items())),
        )
        if source_sig in seen_source_signatures:
            raise ValueError(f"overlapping duplicate source row for {op_id}")
        seen_source_signatures.add(source_sig)
        source_compiled.append(dict(row, http_status=http_status))

    keys = ("operation_id", "client_selected_auth_mode", "http_status", "error_code", "reason_code")
    for left, right in combinations(source_compiled, 2):
        if any(left[k] != right[k] for k in keys):
            continue
        a, b = (r["visible_discriminator_fields"] for r in (left, right))
        if all(a[k] == b[k] for k in a.keys() & b.keys()):
            same_projection = (
                a == b
                and left["recovery_class"] == right["recovery_class"]
                and left["max_automatic_resubmissions"] == right["max_automatic_resubmissions"]
                and left["request_inputs"] == right["request_inputs"]
                and left["response_required"] == right["response_required"]
            )
            if not same_projection:
                raise ValueError(f"overlapping client-visible recovery rules for {left['operation_id']}")

    projected: list[dict[str, Any]] = []
    seen_projected: set[tuple[Any, ...]] = set()
    for row in source_compiled:
        proj_key = (
            row["operation_id"],
            row["client_selected_auth_mode"],
            row["http_status"],
            row["error_code"],
            row["reason_code"],
            tuple(sorted(row["visible_discriminator_fields"].items())),
        )
        if proj_key in seen_projected:
            continue
        seen_projected.add(proj_key)
        projected.append(row)
    cas_operations = {
        "ak.edge.push.device_registration.command.register.v1",
        "ak.edge.push.device_registration.command.unregister.v1",
        "ak.self.account_data.entry.command.dismiss.v1",
        "ak.self.actor_private_events.command.submit.v1",
        "ak.self.agent.action_request.command.settle.v1",
        "ak.peer.agent.action_request.command.settle.v1",
    }
    declared = {op for op, codes in allowed.items() if "cas_conflict" in codes}
    if declared != cas_operations:
        raise ValueError("private CAS operation scope mismatch")
    expected = {
        (op, "service_signature" if op.startswith("ak.peer.") else "session_grant", kind, present)
        for op in cas_operations
        for kind, present in (
            [("ak.account_data.set", True), ("ak.account_data.set", False),
             ("ak.agent.participation.set", None)]
            if ".actor_private_events." in op else [(None, None)]
        )
    }
    actual = {
        (row["operation_id"], row["auth_branch"], row["visible_discriminator_fields"].get("request.kind"),
         row["visible_discriminator_fields"].get("response.current_entry.present"))
        for row in projected if row["error_code"] == "cas_conflict"
    }
    if actual != expected:
        raise ValueError("private CAS outcome coverage mismatch")
    return projected


def select_recovery(
    rows: list[dict[str, Any]],
    operation: str,
    mode: str,
    status: int,
    code: str,
    reason: str | None,
    request: dict[str, Any],
    response: dict[str, Any],
    attempts: int,
) -> str | None:
    """Missing evidence, explicit null reason_code, unknown branch, or exhausted budget stops writes."""
    if "reason_code" in response and response["reason_code"] is None:
        return None
    if "reason_code" in response and response["reason_code"] != reason:
        return None
    facts = {
        "request.kind": request.get("kind"),
        "response.current_entry.present": "current_entry" in response,
    }
    for row in rows:
        if (operation, mode, status, code, reason) != (
            row["operation_id"],
            row["client_selected_auth_mode"],
            row["http_status"],
            row["error_code"],
            row["reason_code"],
        ):
            continue
        if not all(facts[k] == v for k, v in row["visible_discriminator_fields"].items()):
            continue
        if attempts != 0:
            return None
        if any(
            obj.get(key) is None
            for obj, keys in ((request, row["request_inputs"]), (response, row["response_required"]))
            for key in keys
        ):
            return None
        return row["recovery_class"]
    return None
