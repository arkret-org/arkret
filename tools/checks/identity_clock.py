"""Evaluate clock cuts for signed identity and roster evidence."""

from datetime import datetime, timedelta
import json
from pathlib import Path


def _rules():
    path = Path(__file__).resolve().parents[2] / "spec/v1/artifacts/registry/contract-registry.json"
    registry = json.loads(path.read_text(encoding="utf-8"))["protocol_time_tolerance_registry"]
    limits = {row["tolerance_id"]: row["value"] for row in registry["tolerances"]}
    return {
        row["scenario_id"]: (limits[row["tolerance_id"]], row["window"])
        for row in registry["scenarios"]
    }


RULES = _rules()


def rule(name):
    return RULES[f"ak.time_tolerance.{name}.v1"]


def signed_window(name, issued, cut, expires=None):
    limit, window = rule(name)
    delta = issued - cut
    minimum = window["min_delta_ms"]
    if delta > timedelta(milliseconds=limit):
        return False
    if minimum is not None:
        lower = timedelta(milliseconds=minimum)
        if delta < lower or (delta == lower and not window["min_inclusive"]):
            return False
    if expires is None:
        return True
    maximum = window["max_lifetime_ms"]
    return issued < expires and cut < expires and (
        maximum is None or expires - issued <= timedelta(milliseconds=maximum)
    )


def claim_at_commit(record):
    if record["kind"] == "genesis":
        return True
    claim = record["claim_attestation"]
    issued = datetime.fromisoformat(claim["claimed_at"])
    deadline = datetime.fromisoformat(claim["expires_at"])
    cut = datetime.fromisoformat(record["committed_at"])
    return signed_window("mls_claim_replay", issued, cut, deadline)


def private_response_shape(affirmative, depth, expiry, chain_expiry=None):
    _, window = rule("private_current_device")
    if window["chain_expiry_required"] != "affirmative_nonempty":
        raise ValueError("private gate chain expiry policy")
    if not affirmative or depth == 0:
        return True
    return chain_expiry is not None and expiry <= chain_expiry


def method_versions(starts, cut, *, same_registration=False, same_genesis=False):
    rotation = 0  # Historical ownership changes at the exact rotation instant.
    first = rotation
    if same_registration or same_genesis:
        first, _ = rule("user_did_genesis" if same_registration else "service_did_genesis")
    return [
        index for index, start in enumerate(starts)
        if start - (first if index == 0 else rotation) <= cut
        and (index + 1 == len(starts) or cut < starts[index + 1])
    ]


def active_at(name, start, cut, *, immediate, parent_start, parent_end, revoked):
    if revoked or not parent_start <= cut < parent_end:
        return False
    skew, window = rule(name)
    lower = window["min_delta_ms"]
    return (not immediate or lower is None or start - cut >= lower) and start - cut <= (
        skew if immediate else 0
    )


def liveness(verified, attested, expiry, cut, *, history, revoked):
    if not verified:
        return False
    skew, window = rule("endpoint_attestation")
    if not 0 < expiry - attested <= window["max_lifetime_ms"]:
        return False
    if history:
        return rule("endpoint_history")[1]["clock"] == "original_cut"
    return not revoked and attested - cut <= skew and cut < expiry
