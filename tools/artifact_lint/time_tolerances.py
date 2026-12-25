"""Close protocol clock-tolerance scenarios over prose, schemas and boundary KATs."""

from __future__ import annotations

from typing import Any

from tools.generators.protocol_time import BEGIN, END, PAGE, render, window_cases

from .core import ARTIFACTS, SPEC_ROOT, Lint, load_json, read_text, resolve_json_pointer

CONTRACT = ARTIFACTS / "registry" / "contract-registry.json"
REGISTRY_KEY = "protocol_time_tolerance_registry"
ALLOWED_DIRECTIONS = {"not_after_cut", "not_applicable", "past_only", "symmetric_timestamp", "future_only"}
ALLOWED_BOUNDARIES = {"past", "future"}
EXPECTED_TOLERANCE_NAMES = {
    "ak.time_tolerance.single_use_proof.v1": "single_use_proof_ms",
    "ak.time_tolerance.authorization_start.v1": "authorization_start_ms",
    "ak.time_tolerance.stream_monotonic.v1": "stream_monotonic_ms",
}
EXPECTED_CLOCK_TIERS = frozenset(
    {
        "exact_monotonic_cut",
        "subsecond_handshake_burst",
        "short_liveness_attestation",
        "interactive_assertion_lease",
        "standard_single_use_proof",
        "extended_exchange_session",
        "bounded_future_skew_open_expiry",
    }
)
CLOCK_TIER_ENTRY_KEYS = frozenset(
    {
        "description",
        "allowed_tolerance_ids",
        "allowed_directions",
        "max_future_skew_ms",
        "min_window_ms",
        "max_window_ms",
    }
)
EXPECTED_SCENARIOS = {}
DIRECTION_EDGES = {
    "not_after_cut": ("future",),
    "future_only": ("future",),
    "symmetric_timestamp": ("future", "past"),
    "not_applicable": (),
}
for magnitude, direction, step, slugs in [
    ("authorization_start", "future_only", 1, (
        "approval_approved_at temporal_constraint blob_presign_ttl candidate_issue "
        "certificate_signing endpoint_attestation erasure_recover candidate_exchange "
        "realm_current_assertion realm_actor_material realm_ghost_material project_head_freshness "
        "contact_current contact_operation contact_source_signature content_recovery "
        "content_cleanup content_delivery content_retirement content_fact "
        "delivery_source consent_signed_read call_invitation_admission consent_human_read "
        "consent_proxy_write consent_publish consent_admission_cut approval_commit "
        "owner_transfer private_current_device agent_runtime_claim join_gate "
        "join_gate_event history_request contact_verification generation_cert "
        "endpoint_cert device_window user_did_genesis recovery_key "
        "service_did_genesis method_history_head actor_new_service mls_claim "
        "peer_claim mls_leaf mls_claim_commit mls_claim_replay "
        "mls_join_grant session_grant device_revoke agent_authority "
        "controller_gate agent_resolved agent_signed agent_committed "
        "agent_authorization agent_accepted agent_liveness realm_snapshot "
        "handle_status handle_claim principal_locator locator_proof "
        "principal_projection did_observed service_observed signal_sent "
        "signal_commit presence_sent call_voluntary ice_config "
        "call_media_lease media_token capture_start capture_dek "
        "capture_event cursor_issue hlc_warning hlc_hard_limit "
        "content_recovery_commit content_recovery_replay content_cleanup_commit content_cleanup_replay "
        "content_delivery_commit content_delivery_replay "
    )),
    ("single_use_proof", "future_only", 1, (
        "reconfirmation policy_republication account_proof challenge_proof "
        "media_interaction mimi_proof "
    )),
    ("single_use_proof", "future_only", 1, (
        "claim_request applet_authoring agent_session_proof accepted_device_possession "
        "server_challenge target_proof inline_recovery "
    )),
    ("single_use_proof", "future_only", 1000, (
        "http_signature dpop "
    )),
    ("authorization_start", "not_applicable", 1, (
        "endpoint_history websocket_challenge "
        "session_budget agent_issuance_budget media_token_remaining "
        "idempotent_replay "
    )),
    ("authorization_start", "not_after_cut", 1, "approval_timeout did_rotation mls_key_package scheduled_authorization authority_term"),
    ("stream_monotonic", "not_applicable", 1, (
        "stream_order "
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
    if row["tolerance_id"] == "ak.time_tolerance.single_use_proof.v1" and (
        w["expiry"] != "strict" or not isinstance(w["max_lifetime_ms"], int)
        or not 0 < w["max_lifetime_ms"] <= 300000
    ):
        lint.fail(CONTRACT, f"{sid}: single use proof lifetime")
    if w["expiry"] not in ("strict", "none"):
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


def _scenario_window_span(row: dict[str, Any]) -> tuple[int | None, bool]:
    """Return (primary_span_ms, uses_remaining_ceiling) for a scenario window."""
    window = row.get("window")
    if not isinstance(window, dict):
        return None, False
    direction = row.get("direction")
    if direction == "not_after_cut":
        return None, False
    if direction == "not_applicable":
        max_elapsed = window.get("max_elapsed_ms")
        if type(max_elapsed) is int:
            return max_elapsed, False
        max_remaining = window.get("max_remaining_ms")
        if type(max_remaining) is int:
            return max_remaining, True
        return None, False
    max_lifetime = window.get("max_lifetime_ms")
    if type(max_lifetime) is int:
        return max_lifetime, False
    min_delta = window.get("min_delta_ms")
    if type(min_delta) is int:
        return -min_delta, False
    return None, False


def clock_tier_errors(
    registry: dict[str, Any], tolerances: dict[str, dict[str, Any]]
) -> list[str]:
    """Validate the closed clock_tiers dictionary and every scenario's clock_tier binding."""
    errors: list[str] = []
    tiers = registry.get("clock_tiers")
    if not isinstance(tiers, dict):
        return [f"{REGISTRY_KEY}.clock_tiers must be an object"]
    if set(tiers) != EXPECTED_CLOCK_TIERS:
        missing = sorted(EXPECTED_CLOCK_TIERS - set(tiers))
        extra = sorted(set(tiers) - EXPECTED_CLOCK_TIERS)
        errors.append(
            f"{REGISTRY_KEY}.clock_tiers must match the closed tier set "
            f"(missing={missing}, extra={extra})"
        )

    valid_tiers: dict[str, dict[str, Any]] = {}
    for tier_name, tier in tiers.items():
        label = f"{REGISTRY_KEY}.clock_tiers.{tier_name}"
        if not isinstance(tier, dict) or set(tier) != CLOCK_TIER_ENTRY_KEYS:
            errors.append(
                f"{label} must declare exact keys {sorted(CLOCK_TIER_ENTRY_KEYS)}"
            )
            continue
        if not isinstance(tier.get("description"), str) or not tier["description"].strip():
            errors.append(f"{label}.description must be a non-empty string")
        allowed_tols = tier.get("allowed_tolerance_ids")
        if (
            not _non_empty_strings(allowed_tols)
            or len(allowed_tols) != len(set(allowed_tols))
            or any(tol not in tolerances for tol in allowed_tols)
        ):
            errors.append(
                f"{label}.allowed_tolerance_ids must be a non-empty unique list of registered tolerance_ids"
            )
        allowed_dirs = tier.get("allowed_directions")
        if (
            not _non_empty_strings(allowed_dirs)
            or len(allowed_dirs) != len(set(allowed_dirs))
            or any(direction not in ALLOWED_DIRECTIONS for direction in allowed_dirs)
        ):
            errors.append(
                f"{label}.allowed_directions must be a non-empty unique subset of {sorted(ALLOWED_DIRECTIONS)}"
            )
        max_skew = tier.get("max_future_skew_ms")
        if type(max_skew) is not int or max_skew < 0:
            errors.append(f"{label}.max_future_skew_ms must be a non-negative integer")
        min_win = tier.get("min_window_ms")
        max_win = tier.get("max_window_ms")
        if (min_win is None) != (max_win is None):
            errors.append(f"{label}.min_window_ms and max_window_ms must both be null or both be integers")
        elif min_win is not None and (
            type(min_win) is not int
            or type(max_win) is not int
            or min_win <= 0
            or max_win < min_win
        ):
            errors.append(f"{label} must satisfy 0 < min_window_ms <= max_window_ms")
        else:
            valid_tiers[tier_name] = tier

    scenario_rows = registry.get("scenarios")
    if not isinstance(scenario_rows, list):
        return errors
    for index, row in enumerate(scenario_rows):
        if not isinstance(row, dict):
            continue
        sid = row.get("scenario_id", f"scenarios[{index}]")
        tier_name = row.get("clock_tier")
        if not isinstance(tier_name, str) or tier_name not in valid_tiers:
            errors.append(f"{sid}: missing or unregistered clock_tier {tier_name!r}")
            continue
        tier = valid_tiers[tier_name]
        tol_id = row.get("tolerance_id")
        direction = row.get("direction")
        if tol_id not in tier["allowed_tolerance_ids"]:
            errors.append(f"{sid}: tolerance_id {tol_id!r} not permitted by clock_tier {tier_name!r}")
        if direction not in tier["allowed_directions"]:
            errors.append(f"{sid}: direction {direction!r} not permitted by clock_tier {tier_name!r}")
        tol_row = tolerances.get(tol_id) if isinstance(tol_id, str) else None
        effective_future_skew = (
            0
            if direction in {"not_after_cut", "not_applicable"}
            else int(tol_row["value"]) if isinstance(tol_row, dict) and type(tol_row.get("value")) is int else 0
        )
        if effective_future_skew > tier["max_future_skew_ms"]:
            errors.append(
                f"{sid}: effective future skew {effective_future_skew}ms exceeds "
                f"{tier_name}.max_future_skew_ms ({tier['max_future_skew_ms']}ms)"
            )
        span, is_remaining_ceiling = _scenario_window_span(row)
        min_win = tier["min_window_ms"]
        max_win = tier["max_window_ms"]
        if min_win is None:
            if span is not None:
                errors.append(
                    f"{sid}: declares finite window span {span}ms under unbounded clock_tier {tier_name!r}"
                )
        else:
            upper = max_win + (tier["max_future_skew_ms"] if is_remaining_ceiling else 0)
            if span is None or not (min_win <= span <= upper):
                errors.append(
                    f"{sid}: window span {span!r}ms falls outside clock_tier {tier_name!r} "
                    f"bounds [{min_win}, {upper}]"
                )
    return errors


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
        if not isinstance(value, int) or isinstance(value, bool) or value < 0 or ("ak.time_tolerance.stream_monotonic.v1" in EXPECTED_TOLERANCE_NAMES and value != (0 if name == "stream_monotonic_ms" else 30000)):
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

    windows = "ak.time_tolerance.stream_monotonic.v1" in EXPECTED_TOLERANCE_NAMES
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
            declared_cases[case_id] = (scenario_id, str(boundary), (0 if direction == "not_after_cut" else int(tolerance["value"])) + (beyond if isinstance(beyond, int) else 0), bool(accepted))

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

    for error in clock_tier_errors(registry, tolerances):
        lint.fail(CONTRACT, error)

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
        if boundary == "past":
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


__all__ = ["check_protocol_time_tolerance_closure", "clock_tier_errors"]
