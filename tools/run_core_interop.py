#!/usr/bin/env python3
"""Official Arkret Tier 0 core interoperability evidence verifier and runner CLI entrypoint.

Supports:
  - Offline verification of `core-interop-evidence.json` against the closed Draft 2020-12
    schema, canonical Tier 0 `contract_digest`, behavioral suite closure, and Ed25519 signature.
  - Delegated offline fixture verification and live Tier 0 black-box interop execution via the
    standalone `arkret-reference-validator` binary (discovering its Cargo target directory via
    `cargo metadata --format-version 1 --no-deps` on D: drive when `--validator-bin` is omitted).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.release_gate import (
    compute_tier_0_contract_digest,
    validate_certification_tiers,
    verify_core_interop_evidence_document,
)

DEFAULT_SDK_MANIFEST = ROOT.parent / "arkret-rust-sdk" / "Cargo.toml"


def _assert_d_drive_target(target_dir: Path) -> None:
    resolved = target_dir.resolve()
    if os.name == "nt":
        drive = resolved.drive.upper()
        if drive != "D:":
            raise RuntimeError(
                f"Cargo target_directory must reside on D: drive without C: redirection, got {resolved}"
            )


def resolve_validator_binary(
    validator_bin: str | None,
    sdk_manifest: Path = DEFAULT_SDK_MANIFEST,
) -> list[str]:
    """Resolve `arkret-reference-validator` executable or `cargo run` invocation."""
    if validator_bin:
        candidate = Path(validator_bin)
        if not candidate.is_file():
            raise FileNotFoundError(f"--validator-bin does not exist: {candidate}")
        return [str(candidate.resolve())]

    env_bin = os.environ.get("ARKRET_REFERENCE_VALIDATOR_BIN")
    if env_bin:
        candidate = Path(env_bin)
        if not candidate.is_file():
            raise FileNotFoundError(
                f"ARKRET_REFERENCE_VALIDATOR_BIN does not exist: {candidate}"
            )
        return [str(candidate.resolve())]

    if not sdk_manifest.is_file():
        raise FileNotFoundError(
            f"arkret-rust-sdk manifest not found at {sdk_manifest}; pass --validator-bin"
        )

    meta = subprocess.run(
        [
            "cargo",
            "metadata",
            "--manifest-path",
            str(sdk_manifest),
            "--format-version",
            "1",
            "--no-deps",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    target_directory = Path(json.loads(meta.stdout)["target_directory"])
    _assert_d_drive_target(target_directory)

    exe_name = (
        "arkret-reference-validator.exe"
        if os.name == "nt"
        else "arkret-reference-validator"
    )
    for profile in ("release", "debug"):
        binary = target_directory / profile / exe_name
        if binary.is_file():
            return [str(binary)]

    return [
        "cargo",
        "run",
        "--quiet",
        "--manifest-path",
        str(sdk_manifest),
        "-p",
        "arkret-reference-validator",
        "--",
    ]


def cmd_contract_digest(_args: argparse.Namespace) -> int:
    errors, tier_0 = validate_certification_tiers()
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(compute_tier_0_contract_digest(tier_0))
    return 0


def cmd_verify_evidence(args: argparse.Namespace) -> int:
    errors, tier_0 = validate_certification_tiers()
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    evidence_path = Path(args.evidence_path)
    if not evidence_path.is_file():
        print(f"ERROR: evidence file not found: {evidence_path}", file=sys.stderr)
        return 1
    try:
        document = json.loads(evidence_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: unreadable JSON in {evidence_path}: {exc}", file=sys.stderr)
        return 1

    public_key = args.public_key
    if public_key and Path(public_key).is_file():
        public_key = Path(public_key).read_text(encoding="utf-8").strip()

    verdict_errors = verify_core_interop_evidence_document(
        document,
        tier_0=tier_0,
        require_two_implementations=not args.allow_single_implementation,
        require_proof=not args.allow_unsigned,
        public_key_override=public_key,
    )
    if verdict_errors:
        for err in verdict_errors:
            print(f"INVALID: {err}", file=sys.stderr)
        return 1
    impl_count = len(document.get("implementations", []))
    print(
        f"VALID: {evidence_path} ({impl_count} implementation(s), "
        f"contract_digest={document['contract_digest']})"
    )
    return 0


def cmd_delegate(subcommand: str, args: argparse.Namespace, passthrough: Sequence[str]) -> int:
    prefix = resolve_validator_binary(args.validator_bin, Path(args.sdk_manifest))
    forwarded = list(passthrough)
    if forwarded and forwarded[0] == "--":
        forwarded = forwarded[1:]
    if "--spec-artifacts" not in forwarded:
        artifacts_dir = ROOT / "spec" / "v1" / "artifacts"
        if subcommand in {"verify-fixture", "run-core-interop", "merge-evidence"}:
            forwarded = ["--spec-artifacts", str(artifacts_dir), *forwarded]
    cmd = [*prefix, subcommand, *forwarded]
    completed = subprocess.run(cmd)
    return completed.returncode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    digest_parser = subparsers.add_parser(
        "contract-digest",
        help="print the canonical sha256(JCS(tier_0_core_interop)) contract digest",
    )
    digest_parser.set_defaults(handler=cmd_contract_digest)

    verify_parser = subparsers.add_parser(
        "verify-evidence",
        help="offline-verify core-interop-evidence.json against Draft 2020-12 schema, contract digest, and Ed25519 proof",
    )
    verify_parser.add_argument("evidence_path", help="path to core-interop-evidence.json")
    verify_parser.add_argument(
        "--public-key",
        help="optional Ed25519 public key (did:key, multibase, 64-hex, 43-char base64url, JWK, or file path)",
    )
    verify_parser.add_argument(
        "--allow-single-implementation",
        action="store_true",
        help="verify a single-implementation interop report before multi-implementation merge",
    )
    verify_parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="allow unsigned development evidence without issuer/proof blocks",
    )
    verify_parser.set_defaults(handler=cmd_verify_evidence)

    for subcommand, cli_target, help_text in (
        (
            "verify-fixture",
            "verify-fixture",
            "delegate offline canonical fixture verification to arkret-reference-validator",
        ),
        (
            "run",
            "run-core-interop",
            "delegate live Tier 0 black-box interop execution to arkret-reference-validator",
        ),
        (
            "merge-evidence",
            "merge-evidence",
            "delegate multi-implementation core-interop-evidence merging and signing to arkret-reference-validator",
        ),
    ):
        delegate_parser = subparsers.add_parser(subcommand, help=help_text)
        delegate_parser.add_argument(
            "--validator-bin",
            help="path to prebuilt arkret-reference-validator binary",
        )
        delegate_parser.add_argument(
            "--sdk-manifest",
            default=str(DEFAULT_SDK_MANIFEST),
            help="path to arkret-rust-sdk/Cargo.toml when discovering target_directory",
        )
        delegate_parser.set_defaults(delegate_target=cli_target)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args, passthrough = parser.parse_known_args(argv)
    if hasattr(args, "delegate_target"):
        try:
            return cmd_delegate(args.delegate_target, args, passthrough)
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    if passthrough:
        parser.error(f"unrecognized arguments: {' '.join(passthrough)}")
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
