"""Canonical validator for signed address-link token claims (object-addressing)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

TOKEN_KINDS = frozenset({"invite", "preview"})


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize a JSON value using RFC 8785-compatible compact sorted keys."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def target_digest(target_descriptor: dict[str, Any]) -> str:
    """Compute sha256 digest over the canonical target descriptor."""
    digest = hashlib.sha256(canonical_json_bytes(target_descriptor)).hexdigest()
    return f"sha256:{digest}"


def validate_address_link_token_claims(claims: dict[str, Any]) -> None:
    """Verify nested address_link_kind, target_digest and preview_policy_digest rules."""
    if "address_link_kind" in claims:
        raise ValueError("top-level address_link_kind is forbidden")
    descriptor = claims.get("target_descriptor")
    if not isinstance(descriptor, dict):
        raise ValueError("target_descriptor must be an object")
    kind = descriptor.get("address_link_kind")
    if kind not in TOKEN_KINDS:
        raise ValueError(f"unsupported token address_link_kind: {kind!r}")
    if claims.get("target_digest") != target_digest(descriptor):
        raise ValueError("target_digest does not match canonical target_descriptor")
    has_policy_digest = "preview_policy_digest" in claims
    if kind == "preview" and not has_policy_digest:
        raise ValueError("preview token requires preview_policy_digest")
    if kind == "invite" and has_policy_digest:
        raise ValueError("invite token forbids preview_policy_digest")
