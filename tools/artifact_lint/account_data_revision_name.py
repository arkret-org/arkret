"""Keep the account-private CAS revision field canonical and unambiguous."""

from __future__ import annotations

from typing import Any

from .core import ARTIFACTS, SPEC_ROOT, Lint, load_json


EVENT_SCHEMA = ARTIFACTS / "schemas" / "event-payload.schema.json"
SUBMIT_SCHEMA = ARTIFACTS / "schemas" / "service-operation-dtos.schema.json"
PAYLOAD_REF = "schemas/event-payload.schema.json#/$defs/account_data_set_payload"
SUBMIT_REF = "schemas/service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitRequestBody"
OPERATIONS_SCHEMA = ARTIFACTS / "schemas" / "account-data-operations.schema.json"
CONTRACT_REGISTRY = ARTIFACTS / "registry" / "contract-registry.json"
KEY_REGISTRY = ARTIFACTS / "registry" / "account-data-key-registry.json"
ERROR_MAPPING = ARTIFACTS / "registry" / "operations-error-mapping.json"
VECTOR_REGISTRY = ARTIFACTS / "registry" / "vector-registry.json"
FIXTURE = ARTIFACTS / "fixtures" / "account-data-cas-convergence-fixture.json"
ACCOUNT_DATA_PROSE = SPEC_ROOT / "zh" / "models" / "account-data.md"
RELATED_PROSE = (
    SPEC_ROOT / "zh" / "models" / "file-transfer.md",
    SPEC_ROOT / "zh" / "models" / "personal-productivity.md",
    SPEC_ROOT / "zh" / "models" / "private-objects.md",
    SPEC_ROOT / "zh" / "sync" / "invite-addressing.md",
)
EVENT_KIND = "ak.account_data.set"
OPERATION = "ak.self.actor_private_events.command.submit.v1"
VECTOR_ID = "ak.vector.account_data.cas_convergence.v1"


def _fail(lint: Lint, path: Any, message: str) -> None:
    lint.fail(path, f"account-data revision name: {message}")


def _find(rows: Any, key: str, value: str) -> dict[str, Any] | None:
    if not isinstance(rows, list):
        return None
    return next((row for row in rows if isinstance(row, dict) and row.get(key) == value), None)


def _all_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [text for item in value for text in _all_strings(item)]
    if isinstance(value, dict):
        return [text for item in value.values() for text in _all_strings(item)]
    return []


def check_account_data_revision_name(lint: Lint) -> None:
    event_schema = load_json(lint, EVENT_SCHEMA)
    operations_schema = load_json(lint, OPERATIONS_SCHEMA)
    submit_schema = load_json(lint, SUBMIT_SCHEMA)
    contract = load_json(lint, CONTRACT_REGISTRY)
    key_registry = load_json(lint, KEY_REGISTRY)
    error_mapping = load_json(lint, ERROR_MAPPING)
    vector_registry = load_json(lint, VECTOR_REGISTRY)
    fixture = load_json(lint, FIXTURE)
    if not all(
        isinstance(value, dict)
        for value in (
            event_schema,
            operations_schema,
            submit_schema,
            contract,
            key_registry,
            error_mapping,
            vector_registry,
            fixture,
        )
    ):
        return

    payload = event_schema.get("$defs", {}).get("account_data_set_payload", {})
    required = payload.get("required", [])
    properties = payload.get("properties", {})
    if required.count("expected_server_revision") != 1:
        _fail(lint, EVENT_SCHEMA, "signed payload must require expected_server_revision exactly once")
    if "expected_commit_id" in required or "expected_commit_id" in properties:
        _fail(lint, EVENT_SCHEMA, "legacy expected_commit_id alias is forbidden")
    revision_field = properties.get("expected_server_revision", {})
    if (revision_field.get("$ref") != "./decimal-integers.schema.json#/$defs/nonnegative_int64_decimal"
            or revision_field.get("not") != {"const": "9223372036854775807"}):
        _fail(lint, EVENT_SCHEMA, "expected_server_revision must use the non-negative integer decimal profile with increment headroom")
    if payload.get("additionalProperties") is not False:
        _fail(lint, EVENT_SCHEMA, "signed payload must remain closed so dual fields fail before verification")
    if "source_pending_event_id" in properties:
        _fail(lint, EVENT_SCHEMA, "retired draft pending-intent source must not return")

    operation_schema_text = " ".join(_all_strings(operations_schema))
    if "expected_server_revision" not in operation_schema_text:
        _fail(lint, OPERATIONS_SCHEMA, "operation DTO descriptions omit expected_server_revision")
    if "expected_commit_id" in operation_schema_text:
        _fail(lint, OPERATIONS_SCHEMA, "operation DTO descriptions retain the legacy field name")

    event_row = _find(contract.get("event_kind_registry", {}).get("event_kinds"), "event_kind", EVENT_KIND)
    if (
        not event_row
        or event_row.get("payload_schema_ref") != PAYLOAD_REF
        or event_row.get("wire_scope") != "actor_private_event"
    ):
        _fail(lint, CONTRACT_REGISTRY, f"{EVENT_KIND} must bind the private signed payload schema")

    private_write = (
        contract.get("event_kind_registry", {})
        .get("actor_private_contracts", {})
        .get("event_writes", {})
        .get(EVENT_KIND, {})
    )
    concurrency = private_write.get("concurrency", {})
    if concurrency.get("kind") != "server_revision_cas" or "payload.expected_server_revision" not in str(
        concurrency.get("precondition", "")
    ):
        _fail(lint, CONTRACT_REGISTRY, "private CAS precondition must use payload.expected_server_revision")
    projection = private_write.get("value_projection", {})
    revision = _find(projection.get("members"), "target", "revision")
    if (
        projection.get("schema_ref") != PAYLOAD_REF
        or not revision
        or revision.get("source") != "checked_add(payload.expected_server_revision,1)"
    ):
        _fail(lint, CONTRACT_REGISTRY, "private revision must increment the signed server revision")
    if "payload.expected_commit_id" in str(concurrency.get("precondition", "")):
        _fail(lint, CONTRACT_REGISTRY, "private effect contract uses the shared revision field")

    operation_rows = contract.get("operation_registry", {}).get("operations")
    row = _find(operation_rows, "operation_id", OPERATION)
    submit = submit_schema.get("$defs", {}).get("ActorPrivateEventSubmitRequestBody", {})
    event = submit
    kinds = event.get("properties", {}).get("kind", {}).get("enum")
    if not row or row.get("request_schema_ref") != SUBMIT_REF:
        _fail(lint, CONTRACT_REGISTRY, f"{OPERATION} must bind the signed Event request")
    if (
        set(event.get("properties", {})) != {"kind"}
        or event.get("$ref") != "./event-envelope.schema.json"
        or not isinstance(kinds, list)
        or EVENT_KIND not in kinds
    ):
        _fail(lint, SUBMIT_SCHEMA, f"{OPERATION} must carry {EVENT_KIND} only through the signed Event")

    rules = key_registry.get("registry_rules", [])
    if not any("server_revision_cas" in rule and "expected_server_revision" in rule for rule in rules):
        _fail(lint, KEY_REGISTRY, "key rules must reference server_revision_cas and expected_server_revision")

    error_rows = error_mapping.get("operations")
    row = _find(error_rows, "operation_id", OPERATION)
    description = str(row.get("description", "")) if isinstance(row, dict) else ""
    if "expected_server_revision" not in description or "account_data_revision_problem_extensions" not in description:
        _fail(lint, ERROR_MAPPING, f"{OPERATION} error mapping omits the CAS field or typed extensions")

    vector = _find(vector_registry.get("vectors"), "vector_id", VECTOR_ID)
    if not vector or vector.get("status") != "active" or FIXTURE.name not in vector.get("applies_to_fixtures", []):
        _fail(lint, VECTOR_REGISTRY, f"{VECTOR_ID} must exercise {FIXTURE.name}")

    # The shared fixture runner validates the instances against the schema.
    # Pin the differences here so unrelated invalid fields cannot mask an alias.
    cases = fixture.get("schema_validation_cases")
    positive = "account_data_set_expected_server_revision_valid"
    valid = _find(cases, "name", positive)
    instance = valid.get("instance") if valid else None
    if not isinstance(instance, dict) or "expected_server_revision" not in instance or "expected_commit_id" in instance:
        _fail(lint, FIXTURE, f"{positive} must use only the signed server revision")
        return
    base = instance.copy()
    value = base.pop("expected_server_revision")
    alias = {"expected_commit_id": value}
    expected = {
        positive: instance,
        "account_data_set_expected_revision_alias_rejected": base | alias,
        "account_data_set_dual_revision_fields_rejected": instance | alias,
        "account_data_set_missing_revision_rejected": base,
    }
    revision_cases = [case for case in cases if case.get("name", "").startswith("account_data_set_")]
    if len(revision_cases) != len(expected):
        _fail(lint, FIXTURE, f"revision schema cases must be exactly {sorted(expected)}")
    for name, sample in expected.items():
        case = _find(cases, "name", name)
        if (
            not case
            or case.get("schema_ref") != PAYLOAD_REF
            or case.get("expect_valid") is not (name == positive)
            or case.get("instance") != sample
        ):
            _fail(lint, FIXTURE, f"{name} must isolate the signed revision fields and expected verdict")

    account_text = ACCOUNT_DATA_PROSE.read_text(encoding="utf-8") if ACCOUNT_DATA_PROSE.is_file() else ""
    for marker in ("`expected_server_revision`", "`server_revision_cas`", "`expected_commit_id: StreamCommitId`"):
        if marker not in account_text:
            _fail(lint, ACCOUNT_DATA_PROSE, f"normative prose omits {marker!r}")
    for path in RELATED_PROSE:
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
        if "expected_server_revision" not in text:
            _fail(lint, path, "cross-domain account-data CAS reference uses the wrong field name")
