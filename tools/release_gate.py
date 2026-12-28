#!/usr/bin/env python3
"""Unified release gate.

Runs the artifact pipeline and the spec-site cross-reference check as the
authoritative release gate. The artifact pipeline already verifies generated
registry drift, operation completeness, fixture digests, artifact lint, and
prose lint; this wrapper intentionally avoids re-running those checks.

Usage:
    python tools/release_gate.py            # fail on any error
    python tools/release_gate.py --strict [--tier=all|l1|l2]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.generators.lib.native_proof import Ed25519PublicKey
from tools.generators.lib.reference_json import jcs_bytes
from tools.pipeline.release_metadata import current_release_tag
from tools.pipeline.release_tool_manifest import registered_runners

ROOT = Path(__file__).resolve().parents[1]
CORE_INTEROP_EVIDENCE_SCHEMA_PATH = ROOT / "tools" / "data" / "core-interop-evidence.schema.json"
CORE_INTEROP_EVIDENCE_DOMAIN_PREFIX = b"arkret-core-interop-evidence-v1\n"
BASE58BTC_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

# The artifacts, the tools and every progress line they print are UTF-8. On a
# host whose console codepage is not (Windows ships GBK for zh-CN), the default
# locale encoding applies twice: a child encodes its Chinese lint headings as
# GBK into the pipe, and this process then fails to re-emit them. Pin both ends
# to UTF-8 so the gate reports its verdict instead of dying on an encode error.
CHILD_ENV = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}


def _pin_stdio_to_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


def cleanup_orphan_pyc(tools_root: Path | None = None) -> int:
    """Delete orphan bytecode files under tools/**/__pycache__/ with no matching .py source."""
    target_root = (ROOT / "tools") if tools_root is None else tools_root
    if not target_root.is_dir():
        return 0
    removed = 0
    for pyc in sorted(target_root.rglob("*.pyc")):
        if pyc.parent.name != "__pycache__":
            continue
        stem = pyc.name.split(".", 1)[0]
        source = pyc.parent.parent / f"{stem}.py"
        if not source.is_file():
            try:
                pyc.unlink()
                removed += 1
            except OSError:
                pass
    for cache_dir in sorted(target_root.rglob("__pycache__"), reverse=True):
        if cache_dir.is_dir() and not any(cache_dir.iterdir()):
            try:
                cache_dir.rmdir()
            except OSError:
                pass
    return removed


EXPECTED_CORE_BEHAVIORAL_SUITES = frozenset(
    {"core_event_store", "sync", "state", "capability", "security_negative"}
)
TIER_2_REQUIRED_SEPARATION = frozenset(
    {
        "ak.profile.mimi_interop.v1",
        "ak.profile.sovereign_deployment.v1",
        "ak.profile.high_security_organization.v1",
        "ak.profile.isolated_sovereign_network.v1",
        "ak.profile.sovereign_enclave.v1",
        "ak.profile.sovereign_client.v1",
    }
)


def compute_tier_0_contract_digest(tier_0: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(jcs_bytes(tier_0)).hexdigest()


def _decode_base58btc(text: str) -> bytes:
    value = 0
    for char in text:
        idx = BASE58BTC_ALPHABET.find(char)
        if idx < 0:
            raise ValueError(f"invalid base58btc character {char!r}")
        value = value * 58 + idx
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
    leading_zeros = len(text) - len(text.lstrip("1"))
    return (b"\x00" * leading_zeros) + raw


def decode_ed25519_public_key(raw: str) -> Ed25519PublicKey:
    trimmed = raw.strip()
    if not trimmed:
        raise ValueError("Ed25519 public key must not be empty")
    if trimmed.startswith("{"):
        jwk = json.loads(trimmed)
        if not isinstance(jwk, dict) or jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
            raise ValueError("JWK public key must be OKP Ed25519")
        x_val = jwk.get("x")
        if not isinstance(x_val, str):
            raise ValueError("JWK Ed25519 public key missing x")
        return decode_ed25519_public_key(x_val)
    if trimmed.startswith("did:key:"):
        multibase = trimmed.removeprefix("did:key:").split("#", 1)[0]
        return decode_ed25519_public_key(multibase)
    if trimmed.startswith("z") and len(trimmed) >= 44:
        decoded = _decode_base58btc(trimmed[1:])
        if len(decoded) == 34 and decoded[:2] == b"\xed\x01":
            return Ed25519PublicKey.from_public_bytes(decoded[2:])
    if len(trimmed) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", trimmed):
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(trimmed))
    padded = trimmed + "=" * (-len(trimmed) % 4)
    decoded_b64 = base64.urlsafe_b64decode(padded)
    if (
        len(decoded_b64) != 32
        or base64.urlsafe_b64encode(decoded_b64).decode("ascii").rstrip("=") != trimmed
    ):
        raise ValueError("Ed25519 public key must decode to 32 canonical bytes")
    return Ed25519PublicKey.from_public_bytes(decoded_b64)


def verify_core_interop_evidence_document(
    evidence: Any,
    *,
    tier_0: dict[str, Any],
    require_two_implementations: bool = True,
    require_proof: bool = True,
    public_key_override: str | None = None,
) -> list[str]:
    from jsonschema import Draft202012Validator

    if not isinstance(evidence, dict):
        return ["core interop evidence must be a JSON object"]
    schema = json.loads(CORE_INTEROP_EVIDENCE_SCHEMA_PATH.read_text(encoding="utf-8"))
    from referencing import Registry, Resource

    common = json.loads((ROOT / "spec/v1/artifacts/schemas/common-ids.schema.json").read_text(encoding="utf-8"))
    registry = Registry().with_resource(common["$id"], Resource.from_contents(common))
    validator = Draft202012Validator(schema, registry=registry)
    schema_errors = sorted(
        validator.iter_errors(evidence),
        key=lambda err: ([str(p) for p in err.absolute_path], err.message),
    )
    if schema_errors:
        first = schema_errors[0]
        pointer = "/" + "/".join(str(p) for p in first.absolute_path) if first.absolute_path else "/"
        return [f"core-interop-evidence schema violation at {pointer}: {first.message}"]

    errors: list[str] = []
    expected_contract_digest = compute_tier_0_contract_digest(tier_0)
    if evidence.get("contract_digest") != expected_contract_digest:
        errors.append(
            f"contract_digest mismatch: expected {expected_contract_digest}, "
            f"got {evidence.get('contract_digest')!r}"
        )

    implementations = evidence.get("implementations", [])
    if require_two_implementations and len(implementations) < 2:
        errors.append("stable promotion requires at least two independent implementations")

    suites_raw = tier_0.get("required_behavioral_suites")
    required_suites = (
        set(suites_raw) if isinstance(suites_raw, list) else set(EXPECTED_CORE_BEHAVIORAL_SUITES)
    )
    allowed_tier_0_profiles = set(tier_0.get("profiles") or [])

    passing_digests: set[str] = set()
    passing_ids: set[str] = set()
    for index, row in enumerate(implementations):
        if not isinstance(row, dict):
            continue
        if not row["implementation_id"].strip() or not row["implementation_version"].strip():
            errors.append(f"implementations[{index}] requires a non-blank id and version")
        claimed = row.get("claimed_tier_0_profiles")
        if isinstance(claimed, list) and allowed_tier_0_profiles and not set(claimed).issubset(allowed_tier_0_profiles):
            extra = sorted(set(claimed) - allowed_tier_0_profiles)
            errors.append(
                f"implementations[{index}] claimed non-Tier-0 profile(s): {extra}"
            )
        suite_results = row.get("suite_results")
        if isinstance(suite_results, list):
            seen_suites: set[str] = set()
            passed_from_reports: set[str] = set()
            for report in suite_results:
                if not isinstance(report, dict):
                    continue
                suite_name = str(report.get("suite", ""))
                if suite_name in seen_suites:
                    errors.append(f"implementations[{index}] duplicates suite_results entry {suite_name!r}")
                seen_suites.add(suite_name)
                passed_c = report.get("passed_cases", 0)
                failed_c = report.get("failed_cases", 0)
                executed_c = report.get("executed_cases", 0)
                if isinstance(passed_c, int) and isinstance(failed_c, int) and isinstance(executed_c, int):
                    if passed_c + failed_c != executed_c:
                        errors.append(
                            f"implementations[{index}] suite {suite_name!r} passed_cases + failed_cases != executed_cases"
                        )
                if report.get("verdict") == "pass":
                    if executed_c == 0 or failed_c > 0:
                        errors.append(
                            f"implementations[{index}] suite {suite_name!r} has verdict='pass' with 0 executed or non-zero failed cases"
                        )
                    passed_from_reports.add(suite_name)
            if set(row["passed_suites"]) != passed_from_reports:
                errors.append(
                    f"implementations[{index}] passed_suites disagrees with suite_results"
                )
        if row.get("runner_result") == "pass":
            if not required_suites.issubset(set(row.get("passed_suites") or [])):
                errors.append(
                    "each stable implementation must pass all Tier 0 core behavioral suites"
                )
            else:
                passing_digests.add(str(row["artifact_digest"]))
                passing_ids.add(str(row["implementation_id"]))
        elif require_two_implementations and not required_suites.issubset(set(row.get("passed_suites") or [])):
            errors.append(
                "each stable implementation must pass all Tier 0 core behavioral suites"
            )

    if require_two_implementations:
        if len(passing_digests) < 2 or len(passing_ids) < 2:
            errors.append(
                "stable promotion requires two distinct passing implementation artifact digests"
            )

    issuer = evidence.get("issuer")
    proof = evidence.get("proof")
    if require_proof and (not isinstance(issuer, dict) or not isinstance(proof, dict)):
        errors.append("stable promotion requires signed issuer and proof blocks on core-interop-evidence")
    elif isinstance(issuer, dict) and isinstance(proof, dict):
        if issuer.get("verification_method") != proof.get("verification_method"):
            errors.append(
                "issuer.verification_method must equal proof.verification_method"
            )
        else:
            key_source = public_key_override
            if key_source is None:
                vm = str(proof.get("verification_method", ""))
                if vm.startswith("did:key:"):
                    key_source = vm
            if key_source is None:
                errors.append(
                    "unable to resolve Ed25519 public key for proof.verification_method "
                    "(use did:key verification_method or supply an explicit public key)"
                )
            else:
                try:
                    verify_key = decode_ed25519_public_key(key_source)
                    unsigned_doc = {k: v for k, v in evidence.items() if k != "proof"}
                    signing_input = CORE_INTEROP_EVIDENCE_DOMAIN_PREFIX + jcs_bytes(unsigned_doc)
                    sig_b64 = str(proof["signature"])
                    sig_bytes = base64.urlsafe_b64decode(sig_b64 + "==")
                    verify_key.verify(sig_bytes, signing_input)
                except Exception as exc:
                    errors.append(f"core-interop-evidence Ed25519 proof verification failed: {exc}")

    return errors


def validate_certification_tiers(
    profiles_doc: dict[str, object] | None = None,
) -> tuple[list[str], dict[str, object]]:
    if profiles_doc is None:
        profiles_path = (
            ROOT / "spec" / "v1" / "artifacts" / "profiles" / "conformance-profiles.json"
        )
        try:
            profiles_doc = json.loads(profiles_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return [f"conformance-profiles.json is unreadable: {exc}"], {}
    if not isinstance(profiles_doc, dict):
        return ["conformance-profiles.json must be a JSON object"], {}

    claimable: list[str] = []
    for group_key in ("implementation_profiles", "deployment_profiles", "hardening_profiles"):
        values = profiles_doc.get(group_key)
        if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
            return [f"conformance-profiles.json#{group_key} must be a string list"], {}
        claimable.extend(values)
    claimable_set = set(claimable)

    matrix = profiles_doc.get("certification_tiers")
    if not isinstance(matrix, dict):
        return ["conformance-profiles.json must declare top-level certification_tiers"], {}
    tiers = matrix.get("tiers")
    expected_tier_keys = {
        "tier_0_core_interop",
        "tier_1_product_extensions",
        "tier_2_bridge_and_sovereign",
    }
    if not isinstance(tiers, dict) or set(tiers) != expected_tier_keys:
        return [
            "certification_tiers.tiers must define exactly "
            "tier_0_core_interop, tier_1_product_extensions, and tier_2_bridge_and_sovereign"
        ], {}

    errors: list[str] = []
    assigned: list[str] = []
    tier_sets: dict[str, set[str]] = {}
    for tier_name in sorted(expected_tier_keys):
        tier_obj = tiers.get(tier_name)
        if not isinstance(tier_obj, dict):
            errors.append(f"certification_tiers.tiers.{tier_name} must be an object")
            continue
        members = tier_obj.get("profiles")
        if (
            not isinstance(members, list)
            or not members
            or not all(isinstance(item, str) for item in members)
            or len(members) != len(set(members))
        ):
            errors.append(
                f"certification_tiers.tiers.{tier_name}.profiles must be a non-empty duplicate-free string list"
            )
            continue
        tier_sets[tier_name] = set(members)
        assigned.extend(members)

    if len(assigned) != len(set(assigned)):
        errors.append("certification_tiers must partition claimable profiles without overlap")
    assigned_set = set(assigned)
    if assigned_set != claimable_set:
        missing = sorted(claimable_set - assigned_set)
        extra = sorted(assigned_set - claimable_set)
        errors.append(
            f"certification_tiers must cover all claimable profiles (missing={missing}, extra={extra})"
        )

    tier_0 = tiers.get("tier_0_core_interop")
    tier_1 = tiers.get("tier_1_product_extensions")
    tier_2 = tiers.get("tier_2_bridge_and_sovereign")
    if isinstance(tier_0, dict):
        if tier_0.get("promotion_blocking_for") != "v1.0.0":
            errors.append("tier_0_core_interop.promotion_blocking_for must equal 'v1.0.0'")
        if tier_0.get("client_session_authentication") != "rfc9449_dpop":
            errors.append("tier_0_core_interop.client_session_authentication must equal 'rfc9449_dpop'")
        if tier_0.get("evidence_artifact") != "reports/core-interop-evidence.json":
            errors.append(
                "tier_0_core_interop.evidence_artifact must equal 'reports/core-interop-evidence.json'"
            )
        suites = tier_0.get("required_behavioral_suites")
        if (
            not isinstance(suites, list)
            or set(suites) != EXPECTED_CORE_BEHAVIORAL_SUITES
            or len(suites) != len(set(suites))
        ):
            errors.append(
                "tier_0_core_interop.required_behavioral_suites must equal the closed five-suite baseline"
            )
        if tier_0.get("excluded_surface_classes") != ["interop_bridge"]:
            errors.append("tier_0_core_interop.excluded_surface_classes must exclude 'interop_bridge'")
        if tier_0.get("excluded_session_pop_modes") != [
            "rfc9421_arkret_session_single_signature"
        ]:
            errors.append(
                "tier_0_core_interop.excluded_session_pop_modes must exclude "
                "'rfc9421_arkret_session_single_signature'"
            )
        if tier_sets.get("tier_0_core_interop", set()) & TIER_2_REQUIRED_SEPARATION:
            errors.append("tier_0_core_interop must not contain bridge or sovereign Tier 2 profiles")
    if isinstance(tier_1, dict):
        if tier_1.get("promotion_blocking_for") is not None:
            errors.append("tier_1_product_extensions.promotion_blocking_for must be null")
        if tier_1.get("client_session_authentication") != "rfc9449_dpop":
            errors.append(
                "tier_1_product_extensions.client_session_authentication must equal 'rfc9449_dpop'"
            )
    if isinstance(tier_2, dict):
        if tier_2.get("promotion_blocking_for") is not None:
            errors.append("tier_2_bridge_and_sovereign.promotion_blocking_for must be null")
        if tier_2.get("decoupled_from_core_promotion") is not True:
            errors.append("tier_2_bridge_and_sovereign.decoupled_from_core_promotion must be true")
        if not TIER_2_REQUIRED_SEPARATION.issubset(tier_sets.get("tier_2_bridge_and_sovereign", set())):
            errors.append(
                "tier_2_bridge_and_sovereign must contain MIMI interop and all sovereign high-assurance profiles"
            )

    return errors, tier_0 if isinstance(tier_0, dict) else {}


def check_stable_promotion_evidence(
    *,
    release_tag_override: str | None = None,
    evidence_override: dict[str, object] | None = None,
    profiles_override: dict[str, object] | None = None,
    public_key_override: str | None = None,
) -> str | None:
    tier_errors, tier_0 = validate_certification_tiers(profiles_override)
    if tier_errors:
        return "conformance certification tier configuration invalid: " + "; ".join(tier_errors)
    if release_tag_override is not None:
        release_tag = release_tag_override
    else:
        try:
            release_tag = current_release_tag()
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return f"release metadata is unreadable: {exc}"
    if release_tag != "v1.0.0":
        return None
    if evidence_override is None:
        vector_gap_path = (
            ROOT
            / "tools"
            / "data"
            / "registries"
            / "event-kind-vector-gap-registry.json"
        )
        try:
            vector_gaps = json.loads(vector_gap_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return f"stable vector-gap registry is unreadable: {exc}"
        from tools.checks.check_event_kind_vector_gaps import (
            ARTIFACTS as GAP_ARTIFACTS,
            compute_uncovered_event_kinds,
            validate_gap_registry,
        )
        gap_errors = validate_gap_registry(
            vector_gaps,
            compute_uncovered_event_kinds(GAP_ARTIFACTS),
            release_tag=release_tag,
        )
        if gap_errors:
            return "stable promotion blocked by Event vector-gap gate: " + "; ".join(gap_errors)
        evidence_rel = str(tier_0.get("evidence_artifact", "reports/core-interop-evidence.json"))
        evidence_path = ROOT / "spec" / "v1" / "artifacts" / evidence_rel
        if not evidence_path.is_file():
            return f"stable tag requires artifacts/{evidence_rel}"
        try:
            evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return f"stable interop evidence is unreadable: {exc}"

        # Evidence is a release output made against the checked-out source.
        # Never load a second tree or use the declared revision as a baseline.
        try:
            revision = subprocess.check_output(
                ["git", "rev-parse", "--verify", "HEAD"], cwd=ROOT, text=True, stderr=subprocess.PIPE
            ).strip()
        except (OSError, subprocess.CalledProcessError) as exc:
            return f"cannot identify the current certification source: {exc}"
        if not isinstance(evidence, dict) or evidence.get("specification_revision") != revision:
            return "core interop evidence does not identify the current certification source"

    else:
        evidence = evidence_override

    evidence_errors = verify_core_interop_evidence_document(
        evidence,
        tier_0=tier_0,
        require_two_implementations=True,
        require_proof=True,
        public_key_override=public_key_override,
    )
    if evidence_errors:
        return "; ".join(evidence_errors)
    return None


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--tier", choices=("all", "l1", "l2"), default="all")
    if "--tier" in argv or sum(arg.startswith("--tier=") for arg in argv) > 1:
        parser.error("specify at most one --tier=all, --tier=l1 or --tier=l2")
    return parser.parse_args(argv)


def release_checks(strict: bool, tier: str) -> list[tuple[str, list[str]]]:
    command_builders = {
        "naming_coverage": lambda: [sys.executable, "-m", "tools.checks.check_naming_coverage", "--require-full"],
        "artifact_pipeline": lambda: [sys.executable, "tools/artifact_pipeline.py", "check", *(["--strict"] if strict else [])],
        "formal_models": lambda: [sys.executable, "-B", "-m", "tools.checks.check_formal_models"],
        "crossref": lambda: ["node", "site/scripts/crossref-check.mjs"],
        "tool_self_tests": lambda: [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tools/tests", "-t", ".", "-p", "test_*.py"],
    }
    registered = registered_runners(
        "release_strict" if strict else "release_default", command_builders
    )
    l1 = {"artifact_pipeline", "formal_models"}
    if strict:
        l1.update({"naming_coverage", "tool_self_tests"})
    l2 = {"crossref"}
    expected = {"all": l1 | l2, "l1": l1, "l2": l2}[tier]
    selected = [row for row in registered if row[0] in expected]
    if not selected or {row[0] for row in registered} != l1 | l2:
        raise ValueError(f"incomplete or unexpected release checks for tier {tier}")
    return [(label, builder()) for _, label, builder in selected]


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    _pin_stdio_to_utf8()
    try:
        checks = release_checks(args.strict, args.tier)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"BLOCKED: release tool manifest is invalid: {exc}")
        return 1

    failures: list[str] = []
    cleanup_orphan_pyc()
    print("=== global prerequisite: stable promotion evidence ===", flush=True)
    stable_error = check_stable_promotion_evidence()
    if stable_error is not None:
        print(f"BLOCKED: {stable_error}")
        failures.append("stable promotion evidence")
    for label, cmd in checks:
        print(f"=== release-gate: {label} ===", flush=True)
        try:
            result = subprocess.run(
                cmd,
                cwd=ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=CHILD_ENV,
            )
        except OSError as exc:
            print(f"unable to start {cmd[0]!r} for {label}: {exc}")
            failures.append(label)
            continue
        out = (result.stdout or "") + (result.stderr or "")
        sys.stdout.write(out)
        if not out.endswith("\n"):
            sys.stdout.write("\n")
        if result.returncode != 0:
            failures.append(label)

    print("\n=== release-gate summary ===", flush=True)
    if failures:
        print(f"BLOCKED: {len(failures)} check(s) failed: {', '.join(failures)}")
        return 1
    print(f"PASS: global prerequisite and {len(checks)} checks for tier {args.tier}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
