"""RFC 8785 encoding for reference vectors without floating-point numbers."""

from __future__ import annotations

import json
from collections.abc import Iterator
from functools import lru_cache
from typing import Any


def _quoted(value: str) -> str:
    encoded = json.encoder.encode_basestring(value)
    encoded.encode("utf-8", errors="strict")
    return encoded


@lru_cache(maxsize=256)
def _object_fields(keys: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    """Reuse ordering and escaped names across rows without retaining their values."""
    return tuple(
        (key, _quoted(key) + ":")
        for key in sorted(keys, key=lambda key: key.encode("utf-16-be", errors="strict"))
    )


def jcs_text(value: Any) -> str:
    if isinstance(value, str):
        return _quoted(value)
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > 9_007_199_254_740_991:
            raise ValueError("JCS integer is outside the interoperable IEEE-754 range")
        return str(value)
    if isinstance(value, float):
        raise ValueError("floating-point values are not supported by reference vectors")
    if isinstance(value, list):
        return "[" + ",".join(jcs_text(item) for item in value) + "]"
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("JCS object property names must be strings")
        fields = _object_fields(tuple(value))
        return "{" + ",".join(prefix + jcs_text(value[key]) for key, prefix in fields) + "}"
    raise ValueError(f"unsupported JCS value type: {type(value).__name__}")


def jcs_bytes(value: Any) -> bytes:
    if isinstance(value, str):
        return json.encoder.encode_basestring(value).encode("utf-8")
    return jcs_text(value).encode("utf-8")


def jcs_chunks(value: Any) -> Iterator[bytes]:
    """Stream large top-level arrays in bounded batches of complete elements."""
    if not isinstance(value, list) or len(value) <= 1024:
        yield jcs_bytes(value)
        return
    yield b"["
    for start in range(0, len(value), 1024):
        if start:
            yield b","
        yield ",".join(map(jcs_text, value[start:start + 1024])).encode("utf-8")
    yield b"]"
