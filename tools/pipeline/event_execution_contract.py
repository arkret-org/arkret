"""Derive the closed Event kind set accepted by the producer envelope."""

from __future__ import annotations


def schema_definition(registry: dict) -> dict:
    kinds = sorted(
        row["event_kind"]
        for row in registry["event_kinds"]
        if row.get("status") == "active"
    )
    return {
        "$comment": (
            "Generated from the canonical event-kind registry. Shared durable "
            "Events run typed reducers at the current governance Station before "
            "StreamCommit issuance; actor-private Events remain valid producer "
            "envelopes but are not inserted into a shared stream."
        ),
        "properties": {"kind": {"enum": kinds}},
        "required": ["kind"],
    }
