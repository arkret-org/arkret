#!/usr/bin/env python3
"""Bind SDK claim cases to a committed contract and re-sign the test inputs.

After editing the contract, commit it first and pass its full commit hash to
``--specification-revision``. Use ``--source-repo PATH`` to resolve the fixture's
commits in a local checkout. The source check uses local Git objects only.
Check mode verifies the released pins and fixture reproducibility even in a
source archive or shallow checkout; an explicit source repo requires history.
Case overrides preserve isolated revision, digest and signature negatives.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from tools.artifact_lint.core import canonical_json  # noqa: E402

CONTRACT_PATH = "spec/v1/artifacts/profiles/conformance-profiles.json"
CONTRACT = ROOT / CONTRACT_PATH
CLAIM_FIXTURE = (
    ROOT / "spec" / "v1" / "artifacts" / "fixtures" / "sdk-conformance-claim-fixture.json"
)
KEY_FIXTURE = (
    ROOT / "tools" / "data/sdk-conformance-signing-key.json"
)
CLAIM_DOMAIN = b"arkret-sdk-conformance-claim-v1\n"
GENERATED_BY = "regenerate_sdk_conformance_claim"
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b64u_decode(value: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception as exc:
        raise ValueError("published conformance seed is not valid base64url") from exc


def _b64u(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _did_key_public_bytes(value: Any) -> bytes:
    if not isinstance(value, str) or not value.startswith("did:key:z"):
        raise ValueError("positive claim proof.verification_method must be an Ed25519 did:key URL")
    multibase = value.split("did:key:", 1)[1].split("#", 1)[0]
    number = 0
    for char in multibase[1:]:
        index = _BASE58_ALPHABET.find(char)
        if index < 0:
            raise ValueError("positive claim proof.verification_method is not valid base58btc")
        number = number * 58 + index
    decoded = number.to_bytes((number.bit_length() + 7) // 8, "big")
    leading = len(multibase[1:]) - len(multibase[1:].lstrip("1"))
    decoded = b"\x00" * leading + decoded
    if not decoded.startswith(b"\xed\x01") or len(decoded) != 34:
        raise ValueError("positive claim proof.verification_method does not carry an Ed25519 public key")
    return decoded[2:]


def _published_signing_key(key_fixture: dict[str, Any]) -> Ed25519PrivateKey:
    test_key = key_fixture.get("test_key")
    if not isinstance(test_key, dict):
        raise ValueError("published key fixture has no test_key object")
    seed_text = test_key.get("private_key_seed")
    if not isinstance(seed_text, str):
        raise ValueError("published key fixture has no private_key_seed")
    seed = _b64u_decode(seed_text)
    if len(seed) != 32:
        raise ValueError("published conformance Ed25519 seed must be 32 bytes")
    signing_key = Ed25519PrivateKey.from_private_bytes(seed)
    public_key = signing_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    published_public = test_key.get("public_key")
    if not isinstance(published_public, str) or _b64u_decode(published_public) != public_key:
        raise ValueError("published conformance seed does not derive the fixture public key")
    return signing_key


def rebuild(
    contract_document: dict[str, Any],
    claim_fixture: dict[str, Any],
    key_fixture: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """Return a rebuilt claim fixture and the names of changed positive cases."""
    contract = contract_document.get("sdk_conformance_contract")
    if not isinstance(contract, dict):
        raise ValueError("conformance-profiles.json has no sdk_conformance_contract object")
    if not isinstance(contract.get("contract_digest_computation"), str):
        raise ValueError("sdk_conformance_contract does not declare contract_digest_computation")

    revision = claim_fixture.get("runner", {}).get("specification_revision")
    if not isinstance(revision, str) or not re.fullmatch(r"(?!0{40}$)[0-9a-f]{40}", revision):
        raise ValueError("runner.specification_revision must pin a full Git commit")
    cases = claim_fixture.get("schema_validation_cases")
    if not isinstance(cases, list):
        raise ValueError("claim fixture schema_validation_cases must be an array")
    if not any(isinstance(case, dict) and case.get("expect_valid") for case in cases):
        raise ValueError("claim fixture has no expect_valid case to regenerate")

    signing_key = _published_signing_key(key_fixture)
    public_key = signing_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    digest = "sha256:" + hashlib.sha256(canonical_json(contract).encode("utf-8")).hexdigest()
    rebuilt = copy.deepcopy(claim_fixture)
    rebuilt["runner"]["contract_digest"] = digest
    mismatched_revisions: dict[str, str] = {}
    for case in rebuilt.get("schema_validation_cases", []):
        if isinstance(case, dict) and case.get("semantic_outcome") == "reject_specification_revision":
            other_rev = case.get("regeneration_overrides", {}).get("specification_revision")
            if isinstance(other_rev, str) and other_rev and other_rev != revision:
                mismatched_revisions[other_rev] = "sha256:" + "1" * 64
    rebuilt["runner"]["test_revision_contracts"] = {
        "trust_boundary": "fixture_test_input_only_never_production_trust_root",
        "revisions": {
            revision: digest,
            **{rev: mismatched_revisions[rev] for rev in sorted(mismatched_revisions)},
        },
    }
    changed: list[str] = []

    positive_template = next(
        case for case in rebuilt["schema_validation_cases"]
        if isinstance(case, dict) and case.get("expect_valid")
    )["instance"]
    template_issuer = copy.deepcopy(positive_template["issuer"])
    template_kid = positive_template["proof"]["verification_method"]

    for case in rebuilt["schema_validation_cases"]:
        if not isinstance(case, dict):
            continue
        name = case.get("name", "<unnamed>")
        instance = case.get("instance")
        if not isinstance(instance, dict):
            raise ValueError(f"positive claim case {name} has no instance object")
        issuer = instance.get("issuer")
        proof = instance.get("proof")
        if not isinstance(issuer, dict) or not isinstance(proof, dict):
            raise ValueError(f"positive claim case {name} has no issuer/proof object")
        before = (
            instance.get("specification_revision"),
            instance.get("contract_digest"),
            proof.get("signature"),
        )
        instance["issuer"] = copy.deepcopy(template_issuer)
        proof["verification_method"] = template_kid
        overrides = case.get("regeneration_overrides", {})
        if not isinstance(overrides, dict) or set(overrides) - {
            "contract_digest", "signature", "specification_revision",
        }:
            raise ValueError(f"claim case {name} has unsupported regeneration_overrides")
        instance["specification_revision"] = overrides.get("specification_revision", revision)
        digest_override = overrides.get("contract_digest")
        signature_override = overrides.get("signature")
        if digest_override is not None and not isinstance(digest_override, str):
            raise ValueError(f"claim case {name} contract_digest override must be a string")
        if signature_override is not None and not isinstance(signature_override, str):
            raise ValueError(f"claim case {name} signature override must be a string")
        if digest_override is not None:
            instance["contract_digest"] = digest_override
        elif case.get("contract_binding_expect_valid", True):
            instance["contract_digest"] = digest
        elif instance.get("contract_digest") == digest:
            instance["contract_digest"] = "sha256:" + "1" * 64
        if _did_key_public_bytes(proof["verification_method"]) != public_key:
            raise ValueError(f"published conformance seed does not derive {name} proof.verification_method")
        body = {key: value for key, value in instance.items() if key != "proof"}
        proof["signature"] = _b64u(
            signing_key.sign(CLAIM_DOMAIN + canonical_json(body).encode("utf-8"))
        )
        if signature_override is not None:
            proof["signature"] = signature_override
        after = (instance["specification_revision"], instance["contract_digest"], proof["signature"])
        if before != after:
            changed.append(str(name))

    rebuilt["generated_by"] = GENERATED_BY
    return rebuilt, changed


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def contract_source_matches(
    repo: Path, revision: str, contract: dict[str, Any], *, packaged_check: bool,
) -> bool | None:
    """None means only the released fixture pin can be checked in this checkout."""
    if not re.fullmatch(r"(?!0{40}$)[0-9a-f]{40}", revision):
        raise ValueError("specification_revision must pin a full Git commit")
    if packaged_check and not (repo / ".git").exists():
        return None
    command = ["git", "--no-replace-objects", "-C", str(repo)]
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}

    def git(*args: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run([*command, *args], capture_output=True, env=env, check=False)

    kind = git("cat-file", "-t", revision)
    if (
        kind.returncode
        and packaged_check
        and git("rev-parse", "--is-shallow-repository").stdout.strip() == b"true"
    ):
        return None
    if kind.returncode or kind.stdout.strip() != b"commit":
        raise ValueError(
            f"missing SDK contract commit {revision} in {repo}; "
            "supply a local checkout containing it with --source-repo"
        )
    source = git("show", f"{revision}:{CONTRACT_PATH}")
    if source.returncode:
        raise ValueError(f"{CONTRACT_PATH} is missing at commit {revision}")
    historical = json.loads(source.stdout)["sdk_conformance_contract"]
    return canonical_json(historical) == canonical_json(contract)


def verify_claim_semantics(
    claim: dict[str, Any],
    *,
    resolve_contract_digest: Any,
    expected_contract_digest: str | None = None,
    expected_artifact_digest: str | None = None,
) -> tuple[bool, str]:
    """Verify a signed claim independently of fixture-only maps.

    Returns (ok, reason) separating cryptographic, provenance, digest, clause, and artifact checks.
    """
    proof = claim.get("proof")
    if not isinstance(proof, dict):
        return False, "missing_proof"
    try:
        public_key = _did_key_public_bytes(proof.get("verification_method"))
        signature = _b64u_decode(str(proof.get("signature", "")))
        body = {key: value for key, value in claim.items() if key != "proof"}
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature,
            CLAIM_DOMAIN + canonical_json(body).encode("utf-8"),
        )
    except Exception:
        return False, "signature_invalid"

    artifact = claim.get("sdk_artifact")
    if expected_artifact_digest is not None:
        if not isinstance(artifact, dict) or artifact.get("digest") != expected_artifact_digest:
            return False, "artifact_digest_mismatch"

    clauses = claim.get("clause_claims")
    if not isinstance(clauses, list) or not clauses:
        return False, "missing_clause_claims"
    seen_clauses: set[str] = set()
    claim_rev = claim.get("specification_revision")
    for row in clauses:
        if not isinstance(row, dict):
            return False, "invalid_clause_claim"
        cid = row.get("clause_id")
        if not isinstance(cid, str) or cid in seen_clauses:
            return False, "duplicate_clause_id"
        seen_clauses.add(cid)
        for ev in row.get("evidence", []):
            if isinstance(ev, dict) and "specification_revision" in ev:
                if ev["specification_revision"] != claim_rev:
                    return False, "evidence_revision_mismatch"

    if not isinstance(claim_rev, str) or not re.fullmatch(r"(?!0{40}$)[0-9a-f]{40}", claim_rev):
        return False, "invalid_specification_revision"

    resolved_digest = resolve_contract_digest(claim_rev)
    if resolved_digest is None:
        return False, "provenance_unavailable"
    if resolved_digest != claim.get("contract_digest"):
        return False, "reject_specification_revision"
    if expected_contract_digest is not None and claim.get("contract_digest") != expected_contract_digest:
        return False, "reject_contract_binding"
    return True, "ok"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail instead of writing")
    parser.add_argument("--contract", type=Path, default=CONTRACT)
    parser.add_argument("--fixture", type=Path, default=CLAIM_FIXTURE)
    parser.add_argument("--key-fixture", type=Path, default=KEY_FIXTURE)
    parser.add_argument("--source-repo", type=Path, help="local spec checkout containing the pinned commits; requires Git source verification")
    parser.add_argument("--specification-revision", help="pin the fixture to an existing commit containing the current SDK contract")
    args = parser.parse_args(argv)

    fixture = _read_json(args.fixture)
    contract = _read_json(args.contract)
    revision = args.specification_revision or fixture["runner"].get("specification_revision", "")
    provenance_status = "fixture_map_only"
    try:
        revisions = {revision: True}
        for case in fixture["schema_validation_cases"]:
            if case.get("semantic_outcome") == "reject_specification_revision":
                mismatched = case.get("regeneration_overrides", {}).get("specification_revision")
                if not isinstance(mismatched, str) or mismatched == revision:
                    raise ValueError("revision-negative case must pin a different specification_revision")
                revisions[mismatched] = False
        if args.source_repo is not None or args.specification_revision is not None:
            for source_revision, expected_match in revisions.items():
                matches = contract_source_matches(
                    args.source_repo or ROOT, source_revision, contract["sdk_conformance_contract"],
                    packaged_check=False,
                )
                if matches is None:
                    raise ValueError(f"real provenance unavailable for commit {source_revision}")
                if matches != expected_match:
                    relation = "match" if expected_match else "differ from"
                    raise ValueError(f"contract at commit {source_revision} must {relation} the supplied SDK contract")
            provenance_status = "verified"
    except (ValueError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 1
    fixture["runner"]["specification_revision"] = revision
    rebuilt, changed = rebuild(
        contract,
        fixture,
        _read_json(args.key_fixture),
    )
    test_map = rebuilt["runner"]["test_revision_contracts"]["revisions"]
    positive_case = next(
        case for case in rebuilt["schema_validation_cases"]
        if isinstance(case, dict) and case.get("expect_valid")
    )
    ok_pos, reason_pos = verify_claim_semantics(
        positive_case["instance"],
        resolve_contract_digest=test_map.get,
        expected_contract_digest=rebuilt["runner"]["contract_digest"],
        expected_artifact_digest=rebuilt["runner"]["sdk_artifact_digest"],
    )
    if not ok_pos:
        print(f"positive claim KAT failed cryptographic/semantic verification: {reason_pos}", file=sys.stderr)
        return 1
    from tools.generators.lib.fixture_cases import name_generated_cases
    rendered = json.dumps(name_generated_cases(rebuilt), ensure_ascii=False, indent=2) + "\n"
    current = args.fixture.read_text(encoding="utf-8")
    if args.check:
        if current != rendered:
            print(
                f"SDK conformance claim fixture is stale: {changed or ['rendering or metadata']}",
                file=sys.stderr,
            )
            return 1
        print(
            "SDK conformance claim fixture is current "
            f"(fixture_freshness=current, cryptography_verified=pass, provenance_verified={provenance_status})"
        )
        return 0

    args.fixture.write_text(rendered, encoding="utf-8", newline="\n")
    print(
        f"regenerated {len(changed)} claim case(s): {changed}" if changed else "no change"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
