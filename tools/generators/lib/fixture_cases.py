"""Name executable rows without depending on their order or wire payloads."""
import re


EXTRA_CASE_GROUPS = frozenset({
    "negative", "rejected_commits", "stream_tails", "checkpoint_ordering",
    "reconnect", "delivery_cancellation", "deactivation_kats", "cryptographic_vectors",
    "valid_outcomes", "runtime_rejections", "transitions", "historical_cut_vectors",
    "rejected_locator_arrays", "accepted_vectors", "decryption_scope_matrix",
    "reauth_trace", "drain_and_close_traces",
})


def case_groups(document):
    if document.get("runner", {}).get("entrypoint") == "ak.suite.direct_conversation.admission_producers.v1" and "rules" in document:
        yield "rules", [row for rule in document["rules"] for row in (rule["positive"], *rule["negative"])]
    for key, value in document.items():
        if key not in EXTRA_CASE_GROUPS and key not in {"cases", "vectors", "issuances", "derivations", "kats", "read_cursor_merge"} and not key.endswith("_cases"):
            continue
        groups = value.items() if isinstance(value, dict) else [(None, value)]
        for group, rows in groups:
            if isinstance(rows, list):
                yield key if group is None else f"{key}/{group}", rows
    for key in ("discussion_writes", "owned_agent_runtime_repair", "agent_membership_discovery",
                "session_content_authority_contract", "owned_agent_authority_contract"):
        group = document.get(key)
        if isinstance(group, dict) and isinstance(group.get("cases"), list):
            yield key + "/cases", group["cases"]
            if "schema_cases" in group:
                yield key + "/schema_cases", group["schema_cases"]


def name_generated_cases(document):
    """Attach stable business identifiers to generated probes at their source."""
    for group, rows in case_groups(document):
        for index, row in enumerate(rows):
            if not isinstance(row, dict) or "case_id" in row:
                continue
            label = next(row[key] for key in ("name", "case", "field", "vector_id", "evidence_id")
                         if isinstance(row.get(key), str))
            if "field" in row and isinstance(row.get("mutation"), str):
                label += "_" + row["mutation"]
            slug = re.sub("[^a-z0-9]+", "_", (group + "_" + label).lower()).strip("_")
            if group == "schema_validation_cases" or group in EXTRA_CASE_GROUPS:
                slug = label
            rows[index] = {"case_id": slug, **row}
    return document
