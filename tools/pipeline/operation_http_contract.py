"""Derive and validate the public machine contract of an operation's HTTP binding."""

from __future__ import annotations

import json
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from typing import Any

ALLOWED_BODY_CLASSES = frozenset(
    {
        "non_streaming_json",
        "streaming_ndjson",
        "binary_stream",
    }
)

ALLOWED_WRITE_IDEMPOTENCY_MECHANISMS = frozenset(
    {
        "idempotency_key",
        "object_id",
        "request_id",
        "canonical_hash",
        "protocol_sequence",
        "nonce",
        "none",
    }
)

FORBIDDEN_READ_IDEMPOTENCY_FIELDS = (
    "idempotency_mechanism",
    "retry_safe",
    "canonical_hash_input",
    "idempotency_carrier",
)


def is_write_operation(operation_id: str) -> bool:
    parts = operation_id.rsplit(".", 3)
    if len(parts) != 4:
        return False
    _, kind, action, _ = parts
    return kind in {"command", "upload", "exchange"} or (
        kind == "resource" and action in {"replace", "delete"}
    )


def resolve_schema_reference(
    documents: dict[str, Any],
    reference: str,
    current_file: str,
) -> tuple[Any | None, str]:
    file_part, _, fragment = reference.partition("#")
    target_file = Path(file_part).name if file_part else current_file
    document = documents.get(target_file)
    if document is None:
        return None, target_file
    if not fragment or fragment == "/":
        return document, target_file
    if not fragment.startswith("/"):
        return None, target_file
    node: Any = document
    for raw_token in fragment[1:].split("/"):
        token = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and token in node:
            node = node[token]
        elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
            node = node[int(token)]
        else:
            return None, target_file
    return node, target_file


def _binding_media_types(row: dict[str, Any]) -> tuple[set[str], set[str], bool]:
    http = str(row.get("http", ""))
    is_head = http.startswith("HEAD ")
    binding = row.get("http_binding")
    if not isinstance(binding, dict):
        return set(), set(), is_head
    req_content = (
        binding.get("requestBody", {}).get("content")
        if isinstance(binding.get("requestBody"), dict)
        else None
    )
    req_types = set(req_content.keys()) if isinstance(req_content, dict) else set()
    resp_types: set[str] = set()
    responses = binding.get("responses")
    if isinstance(responses, dict):
        for status, response in responses.items():
            if str(status).startswith("2") and isinstance(response, dict):
                content = response.get("content")
                if isinstance(content, dict):
                    resp_types.update(content.keys())
    return req_types, resp_types, is_head


def operation_row_http_contract_errors(row: dict[str, Any]) -> list[str]:
    """Single source of truth for operation body_class, media-type, and read/write idempotency rules."""
    errors: list[str] = []
    operation_id = row.get("operation", "<unknown>")
    body_class = row.get("body_class")
    if body_class not in ALLOWED_BODY_CLASSES:
        errors.append(
            f"{operation_id} must declare body_class in {sorted(ALLOWED_BODY_CLASSES)} "
            f"(got {body_class!r})"
        )
    elif isinstance(row.get("http_binding"), dict):
        req_types, resp_types, is_head = _binding_media_types(row)
        if body_class == "non_streaming_json":
            if req_types and req_types != {"application/json"}:
                errors.append(
                    f"{operation_id} has body_class='non_streaming_json' with incompatible "
                    f"request media types {sorted(req_types)}"
                )
            if resp_types and resp_types != {"application/json"}:
                errors.append(
                    f"{operation_id} has body_class='non_streaming_json' with incompatible "
                    f"2xx response media types {sorted(resp_types)}"
                )
        elif body_class == "streaming_ndjson":
            if req_types and req_types != {"application/json"}:
                errors.append(
                    f"{operation_id} has body_class='streaming_ndjson' with incompatible "
                    f"request media types {sorted(req_types)}"
                )
            if resp_types != {"application/x-ndjson"}:
                errors.append(
                    f"{operation_id} has body_class='streaming_ndjson' and must declare "
                    f"2xx response media type 'application/x-ndjson' (got {sorted(resp_types)})"
                )
        elif body_class == "binary_stream":
            allowed_binary_req = {"application/octet-stream", "multipart/form-data"}
            allowed_binary_resp = {"application/octet-stream", "application/json"}
            if is_head:
                if req_types or resp_types:
                    errors.append(
                        f"{operation_id} is a HEAD binary_stream operation and must not declare "
                        "request or 2xx response media bodies"
                    )
            else:
                if req_types and not (req_types <= allowed_binary_req):
                    errors.append(
                        f"{operation_id} has body_class='binary_stream' with incompatible "
                        f"request media types {sorted(req_types)}"
                    )
                if resp_types and not (resp_types <= allowed_binary_resp):
                    errors.append(
                        f"{operation_id} has body_class='binary_stream' with incompatible "
                        f"2xx response media types {sorted(resp_types)}"
                    )
                if not (
                    (req_types & allowed_binary_req)
                    or ("application/octet-stream" in resp_types)
                ):
                    errors.append(
                        f"{operation_id} has body_class='binary_stream' without binary request "
                        "or 'application/octet-stream' response media type"
                    )

    if isinstance(operation_id, str) and is_write_operation(operation_id):
        idempotency_mechanism = row.get("idempotency_mechanism")
        retry_safe = row.get("retry_safe")
        if idempotency_mechanism not in ALLOWED_WRITE_IDEMPOTENCY_MECHANISMS:
            errors.append(
                f"{operation_id} is a write operation and must declare idempotency_mechanism "
                f"as one of {sorted(ALLOWED_WRITE_IDEMPOTENCY_MECHANISMS)} "
                f"(got {idempotency_mechanism!r})"
            )
        if not isinstance(retry_safe, bool):
            errors.append(
                f"{operation_id} is a write operation and must declare retry_safe as a boolean"
            )
        if idempotency_mechanism == "none" and retry_safe is True:
            errors.append(
                f"{operation_id} is a write operation and must not combine "
                "idempotency_mechanism='none' with retry_safe=true"
            )
        canonical_hash_input = row.get("canonical_hash_input")
        if idempotency_mechanism == "canonical_hash":
            if not isinstance(canonical_hash_input, str) or not canonical_hash_input:
                errors.append(
                    f"{operation_id} uses canonical_hash and must declare canonical_hash_input"
                )
            elif canonical_hash_input != "full_body" and not canonical_hash_input.startswith("/"):
                errors.append(
                    f"{operation_id} canonical_hash_input must be full_body or an RFC 6901 JSON Pointer"
                )
        elif canonical_hash_input is not None:
            errors.append(
                f"{operation_id} may declare canonical_hash_input only with idempotency_mechanism=canonical_hash"
            )
    elif isinstance(operation_id, str) and operation_id.startswith("ak."):
        present_forbidden = [
            field for field in FORBIDDEN_READ_IDEMPOTENCY_FIELDS if field in row
        ]
        if present_forbidden:
            errors.append(
                f"{operation_id} is read-only and must not declare idempotency_mechanism / retry_safe "
                f"(found {present_forbidden})"
            )

    return errors


def validate_operation_http_contract(row: dict[str, Any]) -> None:
    errors = operation_row_http_contract_errors(row)
    if errors:
        raise ValueError("; ".join(errors))


@lru_cache
def schema_documents(directory: Path) -> dict[str, Any]:
    return {
        path.name: json.loads(path.read_text(encoding="utf-8"))
        for path in directory.glob("*.json")
    }


def body_key_paths(
    documents: dict[str, Any],
    node: Any,
    file_name: str,
    path: str = "",
    seen: frozenset[tuple[str, int]] = frozenset(),
) -> set[str]:
    if not isinstance(node, dict):
        return set()
    marker = (file_name, id(node))
    if marker in seen:
        return set()
    seen = seen | {marker}
    paths: set[str] = set()
    if "$ref" in node:
        target, target_name = resolve_schema_reference(documents, node["$ref"], file_name)
        if target is None:
            raise ValueError(f"unresolved idempotency body schema reference: {node['$ref']}")
        paths.update(body_key_paths(documents, target, target_name, path, seen))
    for keyword in ("allOf", "anyOf", "oneOf"):
        for branch in node.get(keyword, []):
            paths.update(body_key_paths(documents, branch, file_name, path, seen))
    for name, value in node.get("properties", {}).items():
        child = path + "/" + name.replace("~", "~0").replace("/", "~1")
        if name == "idempotency_key":
            paths.add(child)
        else:
            paths.update(body_key_paths(documents, value, file_name, child, seen))
    return paths


def idempotency_carrier(
    row: dict[str, Any],
    shared_item: dict[str, Any],
    documents: dict[str, Any],
) -> dict[str, str] | None:
    validate_operation_http_contract(row)
    if row.get("idempotency_mechanism") != "idempotency_key":
        return None
    binding = row["http_binding"]
    headers: list[str] = []
    for parameters in (shared_item.get("parameters", []), binding.get("parameters", [])):
        matches = [
            p["name"]
            for p in parameters
            if p.get("in") == "header" and p.get("name", "").lower() == "idempotency-key"
        ]
        if len(matches) > 1:
            raise ValueError(f"duplicate Idempotency-Key parameters for {row['operation']}")
        if matches:
            headers.extend(matches)
    paths: set[str] = set()
    reference = row.get("request_schema_ref")
    if reference and "application/json" in binding.get("requestBody", {}).get("content", {}):
        node, file_name = resolve_schema_reference(documents, reference.removeprefix("schemas/"), "")
        if node is None:
            raise ValueError(f"unresolved idempotency body schema for {row['operation']}: {reference}")
        paths = body_key_paths(documents, node, file_name)
    if paths or len(headers) != 1:
        raise ValueError(f"missing or ambiguous idempotency key carrier for {row['operation']}")
    return {"kind": "header", "header_name": headers[0]}


DEFAULT_RECOVERY_CLASSES = frozenset(
    {
        "retry_exact_backoff",
        "refresh_auth_and_retry",
        "resync_state_and_rebase",
        "await_external_gate",
        "isolate_scope_degrade",
        "reauthenticate_or_recover",
        "fail_terminal_no_retry",
    }
)


def has_standard_self_session(operation, security):
    return ("SessionGrantAuth" in security and operation.startswith("ak.self.")
            and not operation.startswith("ak.self.recovery_session."))


def signature_modes(operation, security, prefix="ak.self."):
    """Select RFC 9421 modes, including conditional high-security session PoP."""
    modes = set()
    if "HttpMessageSignature" in security:
        modes.add("http_signature")
    if operation.startswith(prefix) and "SessionGrantAuth" in security:
        modes.add("session_http_signature")
    return modes


def outcome_override(operation, reason, code):
    """Only these observable contexts supersede the registered defaults."""
    if (operation, reason) == ("ak.gate.account.recovery_completion_grant.command.issue.v1", "proof_invalid"):
        return "unauthenticated", "reauthenticate_or_recover"
    if operation in {"ak.self.recovery_session.command.create.v1", "ak.gate.account.session_grant.command.refresh.v1"} and (
            reason, code) == (None, "auth_expired"):
        return "auth_expired", "reauthenticate_or_recover"
    return None


def problem_codes(registry, mapping):
    """Validate every selected reason, including buckets unused by this deployment."""
    codes = {r["code"]: r for r in registry["codes"]}
    reasons = {r["code"]: r for r in registry["reason_codes"]}
    if codes.keys() & reasons.keys():
        raise ValueError("overlapping Problem and reason namespaces")
    selected = {name for row in mapping["operations"] for name in row["operation_specific"]}
    for bucket, names in mapping["http_projection"].items():
        if bucket != "issuance_operations":
            selected.update(names)
    for name in sorted(selected):
        if name in reasons:
            reason = reasons[name]
            parent = codes.get(reason.get("problem_code"), {})
            if (not parent.get("type_uri") or parent.get("status") != "active"
                    or "http" not in reason["applies_to"] or "audit_log" in reason["applies_to"]):
                raise ValueError(f"invalid HTTP Problem parent or carrier for {name}")
            codes[name] = dict(reason, http_status=reason.get("response_status"))
        validate_problem(name, codes)
    return codes


def validate_problem(name, codes):
    entry = codes.get(name, {})
    status = entry.get("http_status")
    parent = codes.get(entry.get("problem_code", name), {})
    if (entry.get("status") != "active" or type(status) is not int or not 400 <= status <= 599
            or entry.get("default_recovery_class") not in DEFAULT_RECOVERY_CLASSES
            or parent.get("status") != "active" or not parent.get("type_uri")
            or ("problem_code" in entry and entry.get("response_status") != status)):
        raise ValueError(f"missing or invalid HTTP Problem projection for {name}")
    return entry


def error_responses(
    row: dict[str, Any],
    binding: dict[str, Any],
    default_security: list[dict[str, Any]],
    projection: dict[str, Any],
    mapping: dict[str, Any],
    codes: dict[str, Any],
    outcomes=(), session_prefix="ak.self.",
) -> None:
    """Project reachable top-level HTTP code statuses without altering typed bindings."""
    validate_operation_http_contract(row)
    errors = set(projection["all_bindings"])
    errors.update(mapping["operation_specific"])
    security = {
        scheme
        for alternative in binding.get("security", default_security)
        for scheme in alternative
    }
    if signature_modes(row["operation"], security, session_prefix):
        errors.update(projection.get("http_message_signature_bindings", []))
    if security:
        errors.update(projection["protected_bindings"])
    if "SessionGrantAuth" in security:
        errors.update(projection["session_grant_bindings"])
    if has_standard_self_session(row["operation"], security):
        errors.update(projection["self_session_endpoint_bindings"])
    if row.get("body_class") == "non_streaming_json" and binding.get("requestBody"):
        errors.update(projection["json_request_body"])
    if binding.get("parameters") or binding.get("requestBody"):
        item_reasons = {item["reason_code"] for item in mapping.get("response_carrier_reasons", [])}
        errors.update(set(projection.get("parameterized_bindings", [])) - item_reasons)
    if any(p.get("in") == "query" for p in binding.get("parameters", [])):
        errors.update(projection.get("query_parameters", ["query_invalid"]))
    if is_write_operation(row["operation"]):
        errors.update(projection.get("mutating_bindings", []))

    issuance = row["operation"] in projection["issuance_operations"]
    if issuance:
        errors.update(projection["account_issuance"])
    context = "session_issuance_or_refresh" if issuance else "protected_resource"
    by_status: dict[str, list[str]] = defaultdict(list)
    for name in sorted(errors):
        row_code = validate_problem(name, codes)
        status = row_code.get("http_status_by_context", {}).get(context, row_code["http_status"])
        status = row_code.get("response_status_by_operation", {}).get(row["operation"], status)
        problem = row_code.get("problem_code", name)
        override = outcome_override(row["operation"], name if problem != name else None, problem)
        if override:
            matches = [r for r in outcomes if r["operation"] == row["operation"]
                       and r["reason_code"] == (name if problem != name else None)
                       and (problem != name or r["error_code"] == name)]
            if (len(matches) != 1 or (matches[0]["error_code"], matches[0]["recovery_class"]) != override
                    or matches[0]["max_automatic_resubmissions"] != 0):
                raise ValueError(f"missing or invalid outcome override for {name}")
            problem = matches[0]["error_code"]
            status = validate_problem(problem, codes)["http_status"]
        if type(status) is not int or not 400 <= status <= 599:
            raise ValueError(f"invalid contextual status for {name}")
        by_status[str(status)].append(problem if problem == name else f"{problem} ({name})")

    head = row["http"].startswith("HEAD ")
    result = binding.setdefault("responses", {})
    for status, names in sorted(by_status.items()):
        if status in result:
            response = result[status]
            description = response.get("description", "")
            additions = [name for name in names if "(" in name and name not in description]
            if additions:
                response["description"] = (description + " Registered reasons include " + ", ".join(additions) + ".").strip()
        else:
            response: dict[str, Any] = {
                "description": "Possible registered errors include " + ", ".join(names) + "."
            }
            if not head:
                response["content"] = {
                    "application/problem+json": {
                        "schema": {"$ref": "#/components/schemas/Problem"}
                    }
                }
            result[status] = response
    if "429" in result and "$ref" not in result["429"]:
        headers = result["429"].setdefault("headers", {})
        headers.setdefault("Retry-After", {"required": True, "schema": {"type": "string"}})
    if "503" in result and "$ref" not in result["503"]:
        result["503"].setdefault("headers", {})["Retry-After"] = {
            "$ref": "#/components/headers/RetryAfter"
        }
    if head and any("content" in response or "$ref" in response for response in result.values()):
        raise ValueError(f"HEAD must declare bodyless responses: {row['operation']}")
