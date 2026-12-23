"""Close protocol clock-tolerance scenarios over prose, schemas and boundary KATs."""

from __future__ import annotations

from typing import Any

from tools.generators.protocol_time import BEGIN, END, PAGE, render, window_cases

from .core import ARTIFACTS, SPEC_ROOT, Lint, load_json, read_text, resolve_json_pointer

CONTRACT = ARTIFACTS / "registry" / "contract-registry.json"
REGISTRY_KEY = "protocol_time_tolerance_registry"
ALLOWED_DIRECTIONS = {"not_applicable", "past_only", "symmetric_timestamp", "future_only", "symmetric_not_before_and_expiry"}
ALLOWED_BOUNDARIES = {"past", "future", "future_not_before", "past_expiry"}
EXPECTED_TOLERANCE_NAMES = {
    "ak.time_tolerance.zero_skew.v1": "zero_skew_ms",
    "ak.time_tolerance.not_applicable.v1": "not_applicable_ms",
    "ak.time_tolerance.device_skew.v1": "device_skew_ms",
    "ak.time_tolerance.hard_future_skew.v1": "hard_future_skew_ms",
    "ak.time_tolerance.expected_future_skew.v1": "expected_future_skew_ms",
}
EXPECTED_SCENARIOS = {}
DIRECTION_EDGES = {
    "future_only": ("future",),
    "symmetric_timestamp": ("future", "past"),
    "symmetric_not_before_and_expiry": ("future_not_before", "past_expiry"),
    "not_applicable": (),
}
for magnitude, direction, step, slugs in [
    ("hard_future_skew", "future_only", 1, (
        "approval_approved_at approval_commit cursor_issue hlc_hard_limit "
    )),
    ("hard_future_skew", "symmetric_not_before_and_expiry", 1, (
        "temporal_constraint "
    )),
    ("expected_future_skew", "symmetric_not_before_and_expiry", 1, (
        "blob_presign_ttl "
    )),
    ("device_skew", "future_only", 1, (
        "candidate_issue certificate_signing endpoint_attestation claim_request "
        "candidate_exchange owner_transfer private_current_device agent_runtime_claim "
        "accepted_device_possession server_challenge target_proof inline_recovery join_gate "
        "join_gate_event history_request contact_verification generation_cert endpoint_cert "
        "device_window user_did_genesis recovery_key mls_claim peer_claim mls_leaf "
        "mls_claim_commit mls_claim_replay mls_reservation mls_join_check mls_join_receipt "
        "agent_authorization agent_accepted agent_liveness "
    )),
    ("device_skew", "symmetric_timestamp", 1, (
        "reconfirmation policy_republication challenge_proof "
    )),
    ("hard_future_skew", "symmetric_timestamp", 1, (
        "account_proof mimi_proof "
    )),
    ("expected_future_skew", "future_only", 1, (
        "erasure_recover realm_current_assertion realm_actor_material realm_ghost_material "
        "applet_authoring project_head_freshness contact_current contact_operation "
        "contact_source_signature glare_concurrency glare_signature content_backup "
        "content_recovery content_cleanup content_delivery "
        "content_retirement content_fact delivery_source consent_signed_read "
        "call_invitation_admission consent_human_read consent_proxy_write consent_publish "
        "consent_admission_cut agent_session_proof service_did_genesis method_history_head "
        "actor_control actor_next_method actor_new_service actor_recovery genesis_absence "
        "mls_finality mls_terminal session_grant security_rotation agent_authority "
        "controller_gate agent_resolved agent_signed agent_committed realm_snapshot handle_status "
        "handle_claim principal_locator locator_proof principal_projection did_observed "
        "service_observed signal_sent signal_commit presence_sent call_voluntary ice_config "
        "call_media_lease media_token capture_start capture_dek capture_event hlc_warning "
        "content_backup_commit content_backup_replay content_recovery_commit "
        "content_recovery_replay "
        "content_cleanup_commit content_cleanup_replay content_delivery_commit "
        "content_delivery_replay "
    )),
    ("expected_future_skew", "symmetric_timestamp", 1000, (
        "http_signature dpop "
    )),
    ("zero_skew", "future_only", 1, (
        "approval_timeout did_rotation mls_key_package scheduled_authorization authority_term "
    )),
    ("not_applicable", "not_applicable", 1, (
        "endpoint_history websocket_challenge session_budget agent_issuance_budget "
        "media_token_remaining stream_order idempotent_replay "
        "actor_content_backup actor_content_backup_commit actor_content_backup_replay "
    )),
    ("expected_future_skew", "symmetric_timestamp", 1, (
        "media_interaction "
    )),
]:
    for slug in slugs.split():
        EXPECTED_SCENARIOS[f"ak.time_tolerance.{slug}.v1"] = (
            f"ak.time_tolerance.{magnitude}.v1", direction,
            {(edge, diff, diff <= 0) for edge in DIRECTION_EDGES[direction] for diff in (-step, 0, step)},
        )


def _validate_window(lint, row, tolerance):
    sid = row["scenario_id"]
    w = row.get("window")
    required = {
        "clock", "subject", "phase", "precision_ms", "expiry", "min_delta_ms",
        "min_inclusive", "max_lifetime_ms", "elapsed", "max_elapsed_ms", "rule",
    }
    if not isinstance(w, dict) or not required.issubset(w):
        lint.fail(CONTRACT, f"{sid}: missing time window fields")
        return False
    if not all(isinstance(w[k], str) and w[k] for k in ("phase", "subject", "clock", "rule")):
        lint.fail(CONTRACT, f"{sid}: invalid phase, subject, clock or rule")
    if w["expiry"] not in ("strict", "none", "grace") or (
        (w["expiry"] == "grace") != (row.get("direction") == "symmetric_not_before_and_expiry")
    ):
        lint.fail(CONTRACT, f"{sid}: invalid expiry")
    if type(w["precision_ms"]) is not int or w["precision_ms"] not in (1, 1000) or type(w["min_inclusive"]) is not bool:
        lint.fail(CONTRACT, f"{sid}: invalid wire precision or minimum")
        return False
    if w["elapsed"] not in ("request", "challenge", "none", "unknown") or (
        (w["elapsed"] in ("request", "challenge")) != (w["max_elapsed_ms"] is not None)
    ):
        lint.fail(CONTRACT, f"{sid}: invalid elapsed budget")
    for field in ("max_lifetime_ms", "max_elapsed_ms", "max_remaining_ms", "min_delta_ms"):
        v = w.get(field)
        if v is not None and (type(v) is not int or (v >= 0 if field == "min_delta_ms" else v <= 0)):
            lint.fail(CONTRACT, f"{sid}: invalid {field}")
            return False
    if row.get("direction") == "symmetric_timestamp" and (
        w["min_delta_ms"] != -tolerance["value"] or not w["min_inclusive"]
    ):
        lint.fail(CONTRACT, f"{sid}: asymmetric bounds")
    if not _non_empty_strings(row.get("prose_bindings")) or len(row["prose_bindings"]) < 2 or PAGE not in row["prose_bindings"] or not row.get("failure"):
        lint.fail(CONTRACT, f"{sid}: missing domain reference, table or failure")
    return True


def _non_empty_strings(value: Any) -> bool:
    return isinstance(value, list) and bool(value) and all(
        isinstance(item, str) and item.strip() for item in value
    )


def check_protocol_time_tolerance_closure(lint: Lint) -> None:
    document = load_json(lint, CONTRACT)
    if not isinstance(document, dict):
        return
    registry = document.get(REGISTRY_KEY)
    if not isinstance(registry, dict):
        lint.fail(CONTRACT, f"missing {REGISTRY_KEY}")
        return

    tolerance_rows = registry.get("tolerances")
    if not isinstance(tolerance_rows, list) or not tolerance_rows:
        lint.fail(CONTRACT, f"{REGISTRY_KEY}.tolerances must be a non-empty list")
        return
    tolerances: dict[str, dict[str, Any]] = {}
    names: set[str] = set()
    for index, row in enumerate(tolerance_rows):
        label = f"{REGISTRY_KEY}.tolerances[{index}]"
        if not isinstance(row, dict) or set(row) != {
            "tolerance_id", "name", "value", "unit"
        }:
            lint.fail(CONTRACT, f"{label} must have exactly tolerance_id/name/value/unit")
            continue
        tolerance_id = row.get("tolerance_id")
        name = row.get("name")
        value = row.get("value")
        if not isinstance(tolerance_id, str) or not tolerance_id.startswith("ak.time_tolerance."):
            lint.fail(CONTRACT, f"{label}.tolerance_id is invalid")
            continue
        if tolerance_id in tolerances:
            lint.fail(CONTRACT, f"duplicate tolerance_id {tolerance_id}")
        if not isinstance(name, str) or not name.endswith("_ms") or name in names:
            lint.fail(CONTRACT, f"{label}.name must be a unique *_ms name")
        if not isinstance(value, int) or isinstance(value, bool) or value < 0 or (value == 0) != (name in ("zero_skew_ms", "not_applicable_ms")):
            lint.fail(CONTRACT, f"{label}.value must use zero only for exact or inapplicable clocks")
        if row.get("unit") != "milliseconds":
            lint.fail(CONTRACT, f"{label}.unit must be milliseconds")
        tolerances[tolerance_id] = row
        if isinstance(name, str):
            names.add(name)
    if set(tolerances) != set(EXPECTED_TOLERANCE_NAMES):
        lint.fail(CONTRACT, f"{REGISTRY_KEY}.tolerances must be the closed protocol set")
    for tolerance_id, expected_name in EXPECTED_TOLERANCE_NAMES.items():
        row = tolerances.get(tolerance_id)
        if isinstance(row, dict) and row.get("name") != expected_name:
            lint.fail(CONTRACT, f"{tolerance_id}.name must be {expected_name}")

    windows = "ak.time_tolerance.zero_skew.v1" in EXPECTED_TOLERANCE_NAMES
    valid_windows = True
    scenario_rows = registry.get("scenarios")
    if not isinstance(scenario_rows, list) or not scenario_rows:
        lint.fail(CONTRACT, f"{REGISTRY_KEY}.scenarios must be a non-empty list")
        return
    scenarios: dict[str, dict[str, Any]] = {}
    declared_cases: dict[str, tuple[str, str, int, bool]] = {}
    for index, row in enumerate(scenario_rows):
        label = f"{REGISTRY_KEY}.scenarios[{index}]"
        if not isinstance(row, dict):
            lint.fail(CONTRACT, f"{label} must be an object")
            continue
        scenario_id = row.get("scenario_id")
        if not isinstance(scenario_id, str) or not scenario_id.startswith("ak.time_tolerance."):
            lint.fail(CONTRACT, f"{label}.scenario_id is invalid")
            continue
        if scenario_id in scenarios:
            lint.fail(CONTRACT, f"duplicate scenario_id {scenario_id}")
        scenarios[scenario_id] = row
        tolerance_id = row.get("tolerance_id")
        tolerance = tolerances.get(tolerance_id) if isinstance(tolerance_id, str) else None
        if tolerance is None:
            lint.fail(CONTRACT, f"{label}.tolerance_id does not resolve")
            continue
        direction = row.get("direction")
        if direction not in ALLOWED_DIRECTIONS:
            lint.fail(CONTRACT, f"{label}.direction is not a closed value")
        if not isinstance(row.get("comparison"), str) or not row["comparison"].strip():
            lint.fail(CONTRACT, f"{label}.comparison must be non-empty")
        prose_bindings = row.get("prose_bindings")
        if not _non_empty_strings(prose_bindings):
            lint.fail(CONTRACT, f"{label}.prose_bindings must be non-empty")
        else:
            for binding in prose_bindings:
                page = SPEC_ROOT / binding.split("#", 1)[0]
                if not page.is_file() or scenario_id not in read_text(page):
                    lint.fail(CONTRACT, f"{label} prose binding does not cite {scenario_id}: {binding}")
        machine_bindings = row.get("machine_bindings")
        if not isinstance(machine_bindings, list):
            lint.fail(CONTRACT, f"{label}.machine_bindings must be a list")
        else:
            for binding in machine_bindings:
                if not isinstance(binding, str) or "#" not in binding:
                    lint.fail(CONTRACT, f"{label}.machine_bindings contains an invalid reference")
                    continue
                relative, fragment = binding.split("#", 1)
                target_path = ARTIFACTS / relative
                target_document = load_json(lint, target_path)
                try:
                    target = (
                        resolve_json_pointer(target_document, f"#{fragment}")
                        if target_document is not None
                        else None
                    )
                except (KeyError, IndexError, TypeError, ValueError):
                    target = None
                if not isinstance(target, dict) or scenario_id not in str(target.get("description", "")):
                    lint.fail(CONTRACT, f"{label} machine binding does not cite {scenario_id}: {binding}")

        if windows:
            valid_windows &= _validate_window(lint, row, tolerance)
        step = (row["window"]["precision_ms"] if windows and valid_windows else 1)
        boundary_rows = row.get("boundary_cases")
        if not isinstance(boundary_rows, list) or (not boundary_rows and direction != "not_applicable"):
            lint.fail(CONTRACT, f"{label}.boundary_cases must be non-empty")
            continue
        for case_index, case in enumerate(boundary_rows):
            case_label = f"{label}.boundary_cases[{case_index}]"
            if not isinstance(case, dict) or set(case) != {
                "case_id", "boundary", "beyond_limit_ms", "accepted"
            }:
                lint.fail(CONTRACT, f"{case_label} has the wrong closed shape")
                continue
            case_id = case.get("case_id")
            boundary = case.get("boundary")
            beyond = case.get("beyond_limit_ms")
            accepted = case.get("accepted")
            if not isinstance(case_id, str) or not case_id:
                lint.fail(CONTRACT, f"{case_label}.case_id must be non-empty")
                continue
            if case_id in declared_cases:
                lint.fail(CONTRACT, f"duplicate boundary case {case_id}")
            if boundary not in ALLOWED_BOUNDARIES:
                lint.fail(CONTRACT, f"{case_label}.boundary is not closed")
            if not isinstance(beyond, int) or isinstance(beyond, bool) or beyond not in {-step, 0, step}:
                lint.fail(CONTRACT, f"{case_label}.beyond_limit_ms must be within one wire unit")
            if not isinstance(accepted, bool) or accepted is not (isinstance(beyond, int) and beyond <= 0):
                lint.fail(CONTRACT, f"{case_label}.accepted must be true at the limit and false beyond it")
            if direction == "future_only" and boundary != "future":
                lint.fail(CONTRACT, f"{case_label}: future_only admits only the future boundary")
            if direction == "symmetric_not_before_and_expiry" and boundary not in {
                "future_not_before", "past_expiry"
            }:
                lint.fail(CONTRACT, f"{case_label}: symmetric scenario has the wrong boundary")
            declared_cases[case_id] = (scenario_id, str(boundary), int(tolerance["value"]) + (beyond if isinstance(beyond, int) else 0), bool(accepted))

        expected_scenario = EXPECTED_SCENARIOS.get(scenario_id)
        if expected_scenario is not None:
            expected_tolerance, expected_direction, expected_boundaries = expected_scenario
            if tolerance_id != expected_tolerance or direction != expected_direction:
                lint.fail(CONTRACT, f"{label} changes the canonical tolerance or direction")
            actual_boundaries = {
                (case.get("boundary"), case.get("beyond_limit_ms"), case.get("accepted"))
                for case in boundary_rows
                if isinstance(case, dict)
            }
            if actual_boundaries != expected_boundaries or len(boundary_rows) != len(expected_boundaries):
                lint.fail(CONTRACT, f"{label}.boundary_cases do not close the canonical edges")

    if set(scenarios) != set(EXPECTED_SCENARIOS):
        lint.fail(CONTRACT, f"{REGISTRY_KEY}.scenarios must be the closed protocol set")

    fixture_ref = registry.get("fixture")
    if not isinstance(fixture_ref, str):
        lint.fail(CONTRACT, f"{REGISTRY_KEY}.fixture must be a path")
        return
    fixture_path = ARTIFACTS / fixture_ref
    fixture = load_json(lint, fixture_path)
    if not isinstance(fixture, dict):
        return
    if fixture.get("source_registry") != f"registry/contract-registry.json#{REGISTRY_KEY}":
        lint.fail(fixture_path, "source_registry does not name the canonical time-tolerance block")
    runner = fixture.get("runner")
    if not isinstance(runner, dict) or runner.get("entrypoint") != "ak.suite.protocol.time_tolerance.v1":
        lint.fail(fixture_path, "time-tolerance boundary cases have no registered runner")
    if windows and valid_windows and not lint.errors:
        table = read_text(SPEC_ROOT / PAGE)
        if table.count(BEGIN) != 1 or table.count(END) != 1 or render(registry) not in table:
            lint.fail(SPEC_ROOT / PAGE, "clock table drift: run python -m tools.generators.protocol_time")
        if fixture.get("window_cases") != window_cases(registry):
            lint.fail(fixture_path, "clock window boundaries do not match the registry")
    cases = fixture.get("cases")
    if not isinstance(cases, list):
        lint.fail(fixture_path, "cases must be a list")
        return
    seen_cases: set[str] = set()
    for index, case in enumerate(cases):
        label = f"cases[{index}]"
        if not isinstance(case, dict):
            lint.fail(fixture_path, f"{label} must be an object")
            continue
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or case_id not in declared_cases:
            lint.fail(fixture_path, f"{label}.case_id is not declared by the registry")
            continue
        if case_id in seen_cases:
            lint.fail(fixture_path, f"duplicate case_id {case_id}")
        seen_cases.add(case_id)
        scenario_id, boundary, limit, accepted = declared_cases[case_id]
        expected_offset = limit
        if boundary in {"past", "past_expiry"}:
            expected_offset = -expected_offset
        if case.get("scenario_id") != scenario_id or case.get("boundary") != boundary:
            lint.fail(fixture_path, f"{label} does not project its declared scenario/boundary")
        if case.get("offset_ms") != expected_offset:
            lint.fail(fixture_path, f"{label}.offset_ms does not project the registered limit")
        expected = case.get("expected")
        if expected != {"accepted": accepted}:
            lint.fail(fixture_path, f"{label}.expected does not project the boundary verdict")
    missing = set(declared_cases) - seen_cases
    if missing:
        lint.fail(fixture_path, f"missing conjunctive boundary cases: {sorted(missing)}")


__all__ = ["check_protocol_time_tolerance_closure"]
