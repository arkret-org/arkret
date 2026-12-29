from __future__ import annotations


# --- Consolidated from account_data_revision_name.py ---
"""Keep the account-private CAS revision field canonical and unambiguous."""


from typing import Any

from .core import ARTIFACTS, SPEC_ROOT, Lint, load_contract_json as load_json


EVENT_SCHEMA = ARTIFACTS / "schemas" / "event-payload.schema.json"
SUBMIT_SCHEMA = ARTIFACTS / "schemas" / "service-operation-dtos.schema.json"
PAYLOAD_REF = "schemas/event-payload.schema.json#/$defs/account_data_set_payload"
SUBMIT_REF = "schemas/service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitRequestBody"
OPERATIONS_SCHEMA = ARTIFACTS / "schemas" / "account-data-operations.schema.json"
ACCOUNT_DATA_REVISION_NAME_CONTRACT_REGISTRY = ARTIFACTS / "registry" / "contract-registry.json"
KEY_REGISTRY = ARTIFACTS / "registry" / "account-data-key-registry.json"
ACCOUNT_DATA_REVISION_NAME_ERROR_MAPPING = ARTIFACTS / "registry" / "operations-error-mapping.json"
VECTOR_REGISTRY = ARTIFACTS / "registry" / "vector-registry.json"
ACCOUNT_DATA_REVISION_NAME_FIXTURE = ARTIFACTS / "fixtures" / "account-data-cas-convergence-fixture.json"
ACCOUNT_DATA_PROSE = SPEC_ROOT / "zh" / "models" / "account-data.md"
RELATED_PROSE = (
    SPEC_ROOT / "zh" / "models" / "file-transfer.md",
    SPEC_ROOT / "zh" / "models" / "personal-productivity.md",
    SPEC_ROOT / "zh" / "models" / "private-objects.md",
    SPEC_ROOT / "zh" / "sync" / "invite-addressing.md",
)
ACCOUNT_DATA_REVISION_NAME_EVENT_KIND = "ak.account_data.set"
ACCOUNT_DATA_REVISION_NAME_OPERATION = "ak.self.actor_private_events.command.submit.v1"
ACCOUNT_DATA_REVISION_NAME_VECTOR_ID = "ak.vector.account_data.cas_convergence.v1"


def _account_data_revision_name_fail(lint: Lint, path: Any, message: str) -> None:
    lint.fail(path, f"account-data revision name: {message}")


def _account_data_revision_name_find(rows: Any, key: str, value: str) -> dict[str, Any] | None:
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
    contract = load_json(lint, ACCOUNT_DATA_REVISION_NAME_CONTRACT_REGISTRY)
    key_registry = load_json(lint, KEY_REGISTRY)
    error_mapping = load_json(lint, ACCOUNT_DATA_REVISION_NAME_ERROR_MAPPING)
    vector_registry = load_json(lint, VECTOR_REGISTRY)
    fixture = load_json(lint, ACCOUNT_DATA_REVISION_NAME_FIXTURE)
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
        _account_data_revision_name_fail(lint, EVENT_SCHEMA, "signed payload must require expected_server_revision exactly once")
    revision_field = properties.get("expected_server_revision", {})
    if (revision_field.get("$ref") != "./decimal-integers.schema.json#/$defs/nonnegative_int64_decimal"
            or revision_field.get("not") != {"const": "9223372036854775807"}):
        _account_data_revision_name_fail(lint, EVENT_SCHEMA, "expected_server_revision must use the non-negative integer decimal profile with increment headroom")
    if payload.get("additionalProperties") is not False:
        _account_data_revision_name_fail(lint, EVENT_SCHEMA, "signed payload must remain closed so unknown fields fail before verification")

    operation_schema_text = " ".join(_all_strings(operations_schema))
    if "expected_server_revision" not in operation_schema_text:
        _account_data_revision_name_fail(lint, OPERATIONS_SCHEMA, "operation DTO descriptions omit expected_server_revision")

    event_row = _account_data_revision_name_find(contract.get("event_kind_registry", {}).get("event_kinds"), "event_kind", ACCOUNT_DATA_REVISION_NAME_EVENT_KIND)
    if (
        not event_row
        or event_row.get("payload_schema_ref") != PAYLOAD_REF
        or event_row.get("wire_scope") != "actor_private_event"
    ):
        _account_data_revision_name_fail(lint, ACCOUNT_DATA_REVISION_NAME_CONTRACT_REGISTRY, f"{ACCOUNT_DATA_REVISION_NAME_EVENT_KIND} must bind the private signed payload schema")

    private_write = (
        contract.get("event_kind_registry", {})
        .get("actor_private_contracts", {})
        .get("event_writes", {})
        .get(ACCOUNT_DATA_REVISION_NAME_EVENT_KIND, {})
    )
    concurrency = private_write.get("concurrency", {})
    if concurrency.get("kind") != "server_revision_cas" or "payload.expected_server_revision" not in str(
        concurrency.get("precondition", "")
    ):
        _account_data_revision_name_fail(lint, ACCOUNT_DATA_REVISION_NAME_CONTRACT_REGISTRY, "private CAS precondition must use payload.expected_server_revision")
    projection = private_write.get("value_projection", {})
    revision = _account_data_revision_name_find(projection.get("members"), "target", "revision")
    if (
        projection.get("schema_ref") != PAYLOAD_REF
        or not revision
        or revision.get("source") != "checked_add(payload.expected_server_revision,1)"
    ):
        _account_data_revision_name_fail(lint, ACCOUNT_DATA_REVISION_NAME_CONTRACT_REGISTRY, "private revision must increment the signed server revision")
    if "payload.expected_commit_id" in str(concurrency.get("precondition", "")):
        _account_data_revision_name_fail(lint, ACCOUNT_DATA_REVISION_NAME_CONTRACT_REGISTRY, "private effect contract uses the shared revision field")

    operation_rows = contract.get("operation_registry", {}).get("operations")
    row = _account_data_revision_name_find(operation_rows, "operation", ACCOUNT_DATA_REVISION_NAME_OPERATION)
    submit = submit_schema.get("$defs", {}).get("ActorPrivateEventSubmitRequestBody", {})
    event = submit
    kinds = event.get("properties", {}).get("kind", {}).get("enum")
    if not row or row.get("request_schema_ref") != SUBMIT_REF:
        _account_data_revision_name_fail(lint, ACCOUNT_DATA_REVISION_NAME_CONTRACT_REGISTRY, f"{ACCOUNT_DATA_REVISION_NAME_OPERATION} must bind the signed Event request")
    if (
        set(event.get("properties", {})) != {"kind"}
        or event.get("$ref") != "./event-envelope.schema.json"
        or not isinstance(kinds, list)
        or ACCOUNT_DATA_REVISION_NAME_EVENT_KIND not in kinds
    ):
        _account_data_revision_name_fail(lint, SUBMIT_SCHEMA, f"{ACCOUNT_DATA_REVISION_NAME_OPERATION} must carry {ACCOUNT_DATA_REVISION_NAME_EVENT_KIND} only through the signed Event")

    rules = key_registry.get("registry_rules", [])
    if not any("server_revision_cas" in rule and "expected_server_revision" in rule for rule in rules):
        _account_data_revision_name_fail(lint, KEY_REGISTRY, "key rules must reference server_revision_cas and expected_server_revision")

    error_rows = error_mapping.get("operations")
    row = _account_data_revision_name_find(error_rows, "operation", ACCOUNT_DATA_REVISION_NAME_OPERATION)
    description = str(row.get("description", "")) if isinstance(row, dict) else ""
    if "expected_server_revision" not in description or "account_data_revision_problem_extensions" not in description:
        _account_data_revision_name_fail(lint, ACCOUNT_DATA_REVISION_NAME_ERROR_MAPPING, f"{ACCOUNT_DATA_REVISION_NAME_OPERATION} error mapping omits the CAS field or typed extensions")

    vector = _account_data_revision_name_find(vector_registry.get("vectors"), "vector", ACCOUNT_DATA_REVISION_NAME_VECTOR_ID)
    if not vector or vector.get("status") != "active" or ACCOUNT_DATA_REVISION_NAME_FIXTURE.name not in vector.get("applies_to_fixtures", []):
        _account_data_revision_name_fail(lint, VECTOR_REGISTRY, f"{ACCOUNT_DATA_REVISION_NAME_VECTOR_ID} must exercise {ACCOUNT_DATA_REVISION_NAME_FIXTURE.name}")

    # The shared fixture runner validates the instances against the schema.
    cases = fixture.get("schema_validation_cases")
    positive = "account_data_set_expected_server_revision_valid"
    valid = _account_data_revision_name_find(cases, "name", positive)
    instance = valid.get("instance") if valid else None
    if not isinstance(instance, dict) or "expected_server_revision" not in instance:
        _account_data_revision_name_fail(lint, ACCOUNT_DATA_REVISION_NAME_FIXTURE, f"{positive} must use only the signed server revision")
        return
    base = instance.copy()
    base.pop("expected_server_revision")
    expected = {
        positive: instance,
        "account_data_set_missing_revision_rejected": base,
    }
    revision_cases = [case for case in cases if case.get("name", "").startswith("account_data_set_")]
    if len(revision_cases) != len(expected):
        _account_data_revision_name_fail(lint, ACCOUNT_DATA_REVISION_NAME_FIXTURE, f"revision schema cases must be exactly {sorted(expected)}")
    for name, sample in expected.items():
        case = _account_data_revision_name_find(cases, "name", name)
        if (
            not case
            or case.get("schema_ref") != PAYLOAD_REF
            or case.get("expect_valid") is not (name == positive)
            or case.get("instance") != sample
        ):
            _account_data_revision_name_fail(lint, ACCOUNT_DATA_REVISION_NAME_FIXTURE, f"{name} must isolate the signed revision fields and expected verdict")

    account_text = ACCOUNT_DATA_PROSE.read_text(encoding="utf-8") if ACCOUNT_DATA_PROSE.is_file() else ""
    for marker in ("`expected_server_revision`", "`server_revision_cas`", "`expected_commit_id: StreamCommitId`"):
        if marker not in account_text:
            _account_data_revision_name_fail(lint, ACCOUNT_DATA_PROSE, f"normative prose omits {marker!r}")
    for path in RELATED_PROSE:
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
        if "expected_server_revision" not in text:
            _account_data_revision_name_fail(lint, path, "cross-domain account-data CAS reference uses the wrong field name")


# --- Consolidated from account_revision_stale.py ---
"""Keep the Account stale-prefix recovery carrier and its fixture aligned."""


from .core import ARTIFACTS, Lint, jsonschema_errors, load_contract_json as load_json

ACCOUNT_REVISION_STALE_SCHEMA = ARTIFACTS / "schemas" / "account-subscribe-frame.schema.json"
MAPPING = ARTIFACTS / "registry" / "operations-error-mapping.json"
ACCOUNT_REVISION_STALE_FIXTURE = ARTIFACTS / "fixtures" / "client-sync-fixture.json"
SCHEMA_REF = "schemas/account-subscribe-frame.schema.json#/$defs/account_revision_stale_problem"
ACCOUNT_REVISION_STALE_OPERATION = "ak.self.account.stream.subscribe.v1"
CASE = "revision_stale_keeps_the_cursor_and_continues_backfill"


def contract_errors(schema: dict, mapping: dict, fixture: dict) -> list[str]:
    errors = []
    carrier = schema.get("$defs", {}).get("account_revision_stale_problem", {})
    branches = carrier.get("allOf", [])
    typed = next((row for row in branches if "properties" in row), {})
    properties = typed.get("properties", {})
    if "continuation_cursor" not in typed.get("required", []):
        errors.append("carrier must require continuation_cursor")
    if properties.get("type") != {"const": "https://arkret.org/problems/temporarily_unavailable"}:
        errors.append("carrier must pin the registered Problem type")
    if properties.get("reason_code") != {"const": "revision_stale"} or properties.get("recovery_class") != {"const": "retry_exact_backoff"}:
        errors.append("stale cursor must retain exact backoff")
    if properties.get("status") != {"const": 409}:
        errors.append("carrier must pin status 409")
    if properties.get("continuation_cursor") != {"$ref": "./common-ids.schema.json#/$defs/cursor"}:
        errors.append("continuation must use the canonical stream cursor shape")
    operation = next((row for row in mapping.get("operations", []) if row.get("operation") == ACCOUNT_REVISION_STALE_OPERATION), {})
    if "revision_stale" not in operation.get("operation_specific", []):
        errors.append("Account operation must register revision_stale")
    cases = [row for row in fixture.get("reconnect", []) if row.get("name") == CASE]
    if len(cases) != 1:
        errors.append("independent revision_stale recovery case must occur exactly once")
        return errors
    case = cases[0]
    if case.get("response_problem", {}).get("continuation_cursor") != case.get("stored_cursor"):
        errors.append("fixture continuation must equal the preserved cursor")
    for name, expected in {
        "server_outcome": "revision_stale",
        "expected": "resume",
        "baseline_redone": False,
        "discard_old_cursor": False,
        "checkpoint_advanced_on_error": False,
        "delivery_acks_invalidated": False,
        "mls_private_state_deleted": False,
        "fresh_process_readback": True,
        "expected_client_action": "follow_the_response_continuation_cursor",
    }.items():
        if case.get(name) != expected:
            errors.append(f"fixture must preserve {name}={expected!r}")
    return errors


def check_account_revision_stale(lint: Lint) -> None:
    schema, mapping, fixture = [load_json(lint, path) for path in (ACCOUNT_REVISION_STALE_SCHEMA, MAPPING, ACCOUNT_REVISION_STALE_FIXTURE)]
    if not all(isinstance(value, dict) for value in (schema, mapping, fixture)):
        return
    for error in contract_errors(schema, mapping, fixture):
        lint.fail(ACCOUNT_REVISION_STALE_FIXTURE, f"Account revision_stale: {error}")
    for case in fixture.get("reconnect", []):
        if case.get("name") == CASE:
            for error in jsonschema_errors(lint, ACCOUNT_REVISION_STALE_FIXTURE, SCHEMA_REF, case.get("response_problem")):
                lint.fail(ACCOUNT_REVISION_STALE_FIXTURE, f"Account revision_stale Problem: {error}")


# --- Consolidated from account_status_issuer.py ---
"""Closure gate for the Account Authority issuer-ledger genesis contract.

The executable carrier once said that genesis waits for Station checkpoint and
StreamCommit while the structured evidence and normative prose both said the
opposite.  This gate keeps the prose-bearing decision point and its structured
evidence on the same fail-closed, issuer-private no-wait contract.
"""


from .core import ARTIFACTS, Lint, load_contract_json as load_json


FIXTURE_PATH = ARTIFACTS / "fixtures" / "account-status-issuer-ledger-fixture.json"
SCHEMA_PATH = ARTIFACTS / "schemas" / "account-operations.schema.json"

GENESIS_REQUIREMENT = (
    "The genesis record is created inside the binding commit transaction, carries no "
    "predecessor, and does not wait for the Station checkpoint or the StreamCommit."
)


def check_account_status_issuer_genesis(lint: Lint) -> None:
    data = load_json(lint, FIXTURE_PATH)
    if not isinstance(data, dict):
        return

    schema = load_json(lint, SCHEMA_PATH)
    record_shape = schema.get("$defs", {}).get("account_status_record", {}) if isinstance(schema, dict) else {}
    if ("effective_at" in record_shape.get("properties", {})
            or "effective_at" in record_shape.get("required", [])
            or record_shape.get("additionalProperties") is not False):
        lint.fail(SCHEMA_PATH, "account_status_record must reject retired effective_at")
    try:
        from tools.generators.regenerate_controller_gate_basis_fixture import refresh_ledger
        if refresh_ledger(data) != data:
            lint.fail(FIXTURE_PATH, "account status ledger identity/proof/reference transcript drift")
    except Exception as error:
        lint.fail(FIXTURE_PATH, "account status ledger transcript: " + str(error))
    for group in ("records", "conflicting_records"):
        for row in data.get("ledger", {}).get(group, []):
            if "effective_at" in row.get("record", {}):
                lint.fail(FIXTURE_PATH, "account_status_record must reject retired effective_at")

    rules = data.get("genesis_rules")
    if not isinstance(rules, dict):
        lint.fail(FIXTURE_PATH, "genesis_rules must be an object")
        return

    required = {
        "created_in_the_binding_commit_transaction": True,
        "carries_previous_account_status_record_id": False,
        "waits_for_station_checkpoint": False,
        "waits_for_stream_commit": False,
    }
    for field, expected in required.items():
        if rules.get(field) is not expected:
            lint.fail(FIXTURE_PATH, f"genesis_rules.{field} must be {str(expected).lower()}")

    matching: list[dict] = []
    for evidence in data.get("security_evidence", []):
        if not isinstance(evidence, dict) or evidence.get("clause_id") != "AK-NC-081":
            continue
        for point in evidence.get("decision_points", []):
            if isinstance(point, dict) and point.get("id") == "genesis_creation":
                matching.append(point)

    if len(matching) != 1:
        lint.fail(
            FIXTURE_PATH,
            "security_evidence must contain exactly one AK-NC-081/genesis_creation decision point",
        )
        return

    point = matching[0]
    if point.get("requirement") != GENESIS_REQUIREMENT:
        lint.fail(
            FIXTURE_PATH,
            "AK-NC-081/genesis_creation requirement must state the issuer-private no-wait contract",
        )
    if point.get("evidence") != ["/genesis_rules"]:
        lint.fail(
            FIXTURE_PATH,
            "AK-NC-081/genesis_creation evidence must be exactly ['/genesis_rules']",
        )

    # The same canonical ledger vector also closes the private Gate source role.
    try:
        from tools.generators.regenerate_controller_gate_basis_fixture import build, verify_case, default_allowed
        contract = data.get("controller_gate_basis_contract")
        if contract != build(data):
            raise ValueError("controller Gate basis transcript drift")
        for case in contract["cases"]:
            verify_case(case)
        for decision in contract["default_decisions"]:
            if default_allowed(decision["binding"], decision["head"], decision["user_active"]) != decision["allowed"]:
                raise ValueError("default source decision")
    except Exception as error:
        lint.fail(FIXTURE_PATH, "controller Gate basis contract: " + str(error))


# --- Consolidated from account_status_replica.py ---
"""Closure gate for the account-status replica classification decision table.

zh/identity/account-lifecycle.md section 3.1 previously left the comparison
baseline of the `same sequence + same id is duplicate` branch unstated, so a receiver
could classify against a retained history row instead of the durable head and
return `duplicate` where another implementation returned
`failed_precondition` + `account_status_record_stale`. The decision table is now
the canonical machine projection of that classification; this module keeps it
exhaustive, keeps every branch anchored on the durable head, and keeps the typed
reason codes and outcomes inside their registered vocabularies.
"""


import re

from .core import ARTIFACTS, SPEC_ROOT, Any, Lint, load_contract_json as load_json, read_text


TABLE_PATH = ARTIFACTS / "registry" / "account-status-replica-decision-table.json"

PROSE_PATH = SPEC_ROOT / "zh" / "identity" / "account-lifecycle.md"

ERROR_CODE_PATH = ARTIFACTS / "registry" / "error-code-registry.json"

OPERATIONS_SCHEMA_PATH = ARTIFACTS / "schemas" / "account-operations.schema.json"

BASELINE = "durable_replica_head"

# The submission and the durable head are the only legal operands. A condition
# that names anything else has reintroduced the second baseline this table
# exists to remove.
CONDITION_OPERAND_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+")

ALLOWED_OPERAND_ROOTS = frozenset({"submitted", "head"})

OUTCOMES_WITHOUT_ERROR = frozenset({"accepted", "duplicate", "dependency_missing"})

REQUIRED_ROW_FIELDS = (
    "name",
    "head_state",
    "condition",
    "outcome",
    "error_code",
    "reason_code",
    "replica_writes",
    "retryable_for_exact_record",
    "description",
)

# Exhaustiveness contract: with a durable head present every sequence relation
# must be classified, and the head-absent case must classify both the genesis
# record and everything above it.
REQUIRED_HEAD_PRESENT_CONDITIONS = (
    "submitted.status_sequence < head.status_sequence",
    "submitted.status_sequence == head.status_sequence",
    "submitted.status_sequence == head.status_sequence + 1",
    "submitted.status_sequence > head.status_sequence + 1",
)

REQUIRED_HEAD_ABSENT_CONDITIONS = (
    "submitted.status_sequence == 1",
    "submitted.status_sequence > 1",
)


def check_account_status_replica_decision_table(lint: Lint) -> None:
    schema = load_json(lint, OPERATIONS_SCHEMA_PATH) or {}
    record = schema.get("$defs", {}).get("account_status_record", {})
    for field in ("binding_revision", "status_sequence"):
        if field not in record.get("required", []) or field not in record.get("properties", {}):
            lint.fail(OPERATIONS_SCHEMA_PATH, f"missing required replica comparison field {field}")
    data = load_json(lint, TABLE_PATH)
    if not isinstance(data, dict):
        return

    if not isinstance(data.get("description"), str) or not data["description"].strip():
        lint.fail(TABLE_PATH, "description must be a non-empty string")
    if data.get("comparison_baseline") != BASELINE:
        lint.fail(TABLE_PATH, f"comparison_baseline must be {BASELINE!r}")
    rules = data.get("registry_rules")
    if not isinstance(rules, list) or not rules or any(
        not isinstance(rule, str) or not rule.strip() for rule in rules
    ):
        lint.fail(TABLE_PATH, "registry_rules must be a non-empty string array")

    rows = data.get("classifications")
    if not isinstance(rows, list) or not rows:
        lint.fail(TABLE_PATH, "classifications must be a non-empty array")
        return

    known_reason_codes = _account_status_reason_codes(lint)
    known_outcomes = _publication_outcome_values(lint)

    seen_names: set[str] = set()
    conditions_by_head_state: dict[str, list[str]] = {"present": [], "absent": []}
    stale_row: dict[str, Any] | None = None
    duplicate_row: dict[str, Any] | None = None
    rollback_index: int | None = None
    first_sequence_index: int | None = None

    for index, row in enumerate(rows):
        label = f"classifications[{index}]"
        if not isinstance(row, dict):
            lint.fail(TABLE_PATH, f"{label} must be an object")
            continue

        missing = [field for field in REQUIRED_ROW_FIELDS if field not in row]
        if missing:
            lint.fail(TABLE_PATH, f"{label} missing field(s): {', '.join(missing)}")
            continue
        unknown = sorted(set(row) - set(REQUIRED_ROW_FIELDS))
        if unknown:
            lint.fail(TABLE_PATH, f"{label} declares unknown field(s): {', '.join(unknown)}")

        name = row["name"]
        if not isinstance(name, str) or not name:
            lint.fail(TABLE_PATH, f"{label}.name must be a non-empty string")
            continue
        if name in seen_names:
            lint.fail(TABLE_PATH, f"{label}.name duplicates {name!r}")
        seen_names.add(name)

        head_state = row["head_state"]
        if head_state not in {"present", "absent"}:
            lint.fail(TABLE_PATH, f"{label}.head_state must be 'present' or 'absent'")
            head_state = None

        condition = row["condition"]
        if not isinstance(condition, str) or not condition.strip():
            lint.fail(TABLE_PATH, f"{label}.condition must be a non-empty string")
        else:
            if head_state is not None:
                conditions_by_head_state[head_state].append(condition)
            for operand in CONDITION_OPERAND_RE.findall(condition):
                root = operand.split(".", 1)[0]
                if root not in ALLOWED_OPERAND_ROOTS:
                    lint.fail(
                        TABLE_PATH,
                        f"{label}.condition references {operand!r}; the submission and the durable head "
                        "are the only legal operands, a retained history row is not a baseline",
                    )
            if head_state == "absent" and "head." in condition:
                lint.fail(
                    TABLE_PATH,
                    f"{label}.condition compares against head fields while head_state is 'absent'",
                )

        outcome = row["outcome"]
        error_code = row["error_code"]
        reason_code = row["reason_code"]
        if outcome == "rejected":
            if error_code != "failed_precondition":
                lint.fail(TABLE_PATH, f"{label}.error_code must be 'failed_precondition' for a rejected row")
            if not isinstance(reason_code, str) or reason_code not in known_reason_codes:
                lint.fail(
                    TABLE_PATH,
                    f"{label}.reason_code must be an account_status error code: {reason_code!r}",
                )
        elif outcome in OUTCOMES_WITHOUT_ERROR:
            if known_outcomes and outcome not in known_outcomes:
                lint.fail(
                    TABLE_PATH,
                    f"{label}.outcome {outcome!r} is not an account_status_publication_response_body status value",
                )
            if error_code is not None or reason_code is not None:
                lint.fail(TABLE_PATH, f"{label} non-rejected row must carry null error_code and reason_code")
        else:
            lint.fail(
                TABLE_PATH,
                f"{label}.outcome must be one of accepted, duplicate, dependency_missing, rejected",
            )

        if row["replica_writes"] not in {"advance", "none"}:
            lint.fail(TABLE_PATH, f"{label}.replica_writes must be 'advance' or 'none'")
        if outcome != "accepted" and row["replica_writes"] != "none":
            lint.fail(TABLE_PATH, f"{label} must perform zero replica writes unless the outcome is accepted")

        retryable = row["retryable_for_exact_record"]
        if not isinstance(retryable, bool):
            lint.fail(TABLE_PATH, f"{label}.retryable_for_exact_record must be a boolean")
        elif retryable and outcome != "dependency_missing":
            lint.fail(
                TABLE_PATH,
                f"{label} keeps the exact record retryable; only dependency_missing may do that",
            )

        if not isinstance(row["description"], str) or not row["description"].strip():
            lint.fail(TABLE_PATH, f"{label}.description must be a non-empty string")

        if reason_code == "account_status_binding_rollback":
            if condition != "submitted.status_sequence >= head.status_sequence && submitted.binding_revision < head.binding_revision":
                lint.fail(TABLE_PATH, "binding rollback must not override a stale sequence")
            rollback_index = index if rollback_index is None else rollback_index
        elif isinstance(condition, str) and "status_sequence" in condition and first_sequence_index is None:
            first_sequence_index = index
        if reason_code == "account_status_record_stale":
            stale_row = row
        if outcome == "duplicate":
            duplicate_row = row

    for head_state, required in (
        ("present", REQUIRED_HEAD_PRESENT_CONDITIONS),
        ("absent", REQUIRED_HEAD_ABSENT_CONDITIONS),
    ):
        joined = " || ".join(conditions_by_head_state[head_state])
        for fragment in required:
            if fragment not in joined:
                lint.fail(
                    TABLE_PATH,
                    f"head_state={head_state} classification is not exhaustive: no row covers {fragment!r}",
                )

    if rollback_index is None:
        lint.fail(TABLE_PATH, "missing account_status_binding_rollback classification")
    elif first_sequence_index is not None and rollback_index > first_sequence_index:
        lint.fail(
            TABLE_PATH,
            "the binding_revision rollback row must be evaluated before every sequence row so a "
            "rolled-back binding can never be written by the advance branch",
        )

    if stale_row is None:
        lint.fail(TABLE_PATH, "missing account_status_record_stale classification")
    elif "byte-identical" not in str(stale_row.get("description", "")):
        lint.fail(
            TABLE_PATH,
            "the stale row description must state that a byte-identical retained history row does not "
            "downgrade the outcome to duplicate",
        )

    if duplicate_row is None:
        lint.fail(TABLE_PATH, "missing duplicate classification")
    elif "head.status_sequence" not in str(duplicate_row.get("condition", "")):
        lint.fail(TABLE_PATH, "the duplicate row must be conditioned on the durable head sequence")

    _check_prose_binding(lint)
    _check_stale_error_description(lint)


def _account_status_reason_codes(lint: Lint) -> set[str]:
    data = load_json(lint, ERROR_CODE_PATH)
    if not isinstance(data, dict):
        return set()
    codes: set[str] = set()
    for row in data.get("reason_codes", []):
        if not isinstance(row, dict):
            continue

        applies_to = row.get("applies_to")
        code = row.get("code")
        if isinstance(code, str) and isinstance(applies_to, list) and "account_status" in applies_to:
            codes.add(code)
    return codes


def _publication_outcome_values(lint: Lint) -> set[str]:
    data = load_json(lint, OPERATIONS_SCHEMA_PATH)
    if not isinstance(data, dict):
        return set()
    outcome = (data.get("$defs") or {}).get("account_status_publication_response_body")
    if not isinstance(outcome, dict):
        return set()
    status = (outcome.get("properties") or {}).get("status")
    if not isinstance(status, dict):
        return set()
    from .core import schema_validator
    fixture = load_json(lint, ARTIFACTS / "fixtures" / "account-status-issuer-ledger-fixture.json")
    kat = fixture.get("receipt_kat", {}) if isinstance(fixture, dict) else {}
    validator = schema_validator(OPERATIONS_SCHEMA_PATH, "#/$defs/account_status_publication_response_body")
    for name in ("accepted", "duplicate", "genesis_gap", "intermediate_gap"):
        if not validator.is_valid(kat.get(name)):
            lint.fail(OPERATIONS_SCHEMA_PATH, f"account status receipt positive case rejected: {name}")
    if not kat.get("invalid_cases") or any(validator.is_valid(x) for x in kat["invalid_cases"]):
        lint.fail(OPERATIONS_SCHEMA_PATH, "account status receipt branch exclusions are incomplete")
    values = status.get("enum")
    return set(values) if isinstance(values, list) else set()


def _check_prose_binding(lint: Lint) -> None:
    try:
        text = read_text(PROSE_PATH)
    except Exception as exc:  # pragma: no cover - unreadable prose is a hard stop
        lint.fail(PROSE_PATH, f"could not read account lifecycle prose: {exc}")
        return
    if "account-status-replica-decision-table.json" not in text:
        lint.fail(
            PROSE_PATH,
            "section 3.1 must reference registry/account-status-replica-decision-table.json as the "
            "canonical machine projection of the receiver classification",
        )
    if "durable replica head" not in text:
        lint.fail(
            PROSE_PATH,
            "section 3.1 must name the durable replica head as the single comparison baseline",
        )


def _check_stale_error_description(lint: Lint) -> None:
    data = load_json(lint, ERROR_CODE_PATH)
    if not isinstance(data, dict):
        return
    for row in data.get("reason_codes", []):
        if not isinstance(row, dict) or row.get("code") != "account_status_record_stale":
            continue
        description = row.get("description")
        if not isinstance(description, str):
            lint.fail(ERROR_CODE_PATH, "account_status_record_stale.description must be a string")
            return
        if "byte-identical" not in description:
            lint.fail(
                ERROR_CODE_PATH,
                "account_status_record_stale.description must state that the reason applies even when "
                "the submitted record is byte-identical to a retained history row",
            )
        if "account-status-replica-decision-table.json" not in description:
            lint.fail(
                ERROR_CODE_PATH,
                "account_status_record_stale.description must point at the ordered classification table",
            )
        return
    lint.fail(ERROR_CODE_PATH, "missing error code row: account_status_record_stale")


# --- Consolidated from agent_runtime_contract.py ---
"""Guard the independent portable authority and participation contracts."""
from .core import ARTIFACTS, Lint, jsonschema_errors, load_contract_json as load_json


def participation_allows(case: dict) -> bool:
    return (
        case.get('role') == 'target'
        and case.get('selection_source') == 'authenticated_owner_current'
        and case.get('same_station') is True
        and case.get('current_selection') is True
        and case.get('complete_governance_cut') is True
        and case.get('exact_binding') is True
        and case.get('selection_bit') is True
        and case.get('ceiling_bit') is True
    )


REPLY_READINESS_GATES = (
    'actor_binding', 'public_mode', 'message_authority', 'content_service_scope',
    'membership_lifecycle', 'participation_ceiling', 'runtime_session_key', 'scope_mls',
)


def reply_configuration_decision(table: str, case: dict):
    """Evaluate local product decisions; these outputs are never wire authority."""
    if table == 'authorization_cases':
        return (
            all(case.get(key) is True for key in (
                'exact_account_scope_binding', 'joined', 'other_action_gates',
            ))
            and (case.get('actor_root_authority') is True or case.get('effective_message_grant') is True)
        )
    if table == 'setup_cases':
        if case.get('intent') in {'preference_only', 'mode_only'}:
            return 'no_grant'
        if case.get('intent') != 'shared_reply':
            return 'invalid'
        if not all(case.get(key) is True for key in ('exact_account_scope_binding', 'global_scope_allows')):
            return 'blocked'
        state = case.get('grant_state')
        if state == 'unknown':
            return 'pending'
        if state == 'accepted':
            return 'reuse_grant'
        if state == 'refused':
            return 'refused'
        if state != 'missing':
            return 'invalid'
        if case.get('confirmation_is_explicit') is not True:
            return 'needs_confirmation'
        if case.get('verified_owned_source') is True:
            return 'publish_grant' if case.get('current_controller_authority') is True and case.get('management_allows') is True else 'blocked'
        return 'publish_grant' if case.get('issuer_can_grant') is True else 'requires_issuer'
    if table == 'readiness_cases':
        configured = case.get('configuration_accepted')
        if configured is not True:
            return 'pending' if configured is None else 'not_configured'
        if any(case.get(key) is False for key in REPLY_READINESS_GATES):
            return 'blocked'
        if any(case.get(key) is not True for key in REPLY_READINESS_GATES):
            return 'pending'
        return 'ready'
    if table == 'recovery_cases':
        kind = case.get('kind')
        if kind == 'unknown_submission':
            return 'retain_exact_pending_submission'
        if kind == 'refused_submission':
            return 'new_request_after_authority_repair'
        if kind == 'reset' or not all(case.get(key) is True for key in (
            'same_account_scope_binding', 'active_message_grant',
        )):
            return 'needs_new_confirmation'
        if kind == 'restart':
            return 'reuse_grant'
        if kind == 'endpoint_replacement':
            return 'reuse_grant_restore_endpoint'
    return 'invalid'


def check_reply_configuration_contract(lint: Lint, runtime: dict, fixture: dict, path) -> None:
    product = runtime.get('product_configuration', {})
    true_fields = {
        'explicit_account_scope_action_confirmation', 'separate_authorized_grant_submission',
        'default_scope_is_narrowest_applicable', 'extra_actions_or_realm_expansion_require_confirmation',
        'reuse_active_bound_grant', 'selected_configured_and_effective_are_distinct',
        'inline_progress_and_result', 'pending_intent_blocks_duplicate_clicks',
        'unknown_submission_reuses_exact_signed_bytes', 'cold_setup_and_retained_restart_require_live_reply',
    }
    false_fields = {
        'membership_grants_message_create', 'agent_inherits_controller_authority',
        'normal_entry_requires_raw_did_or_action', 'preference_or_mode_write_materializes_grant',
        'cross_service_atomic_success', 'unknown_is_effective', 'effective_state_is_new_wire_or_authority',
        'definitive_refusal_replays_ciphertext', 'reset_or_new_binding_inherits_old_authority',
        'private_selection_disclosed_to_third_party',
    }
    expected = dict.fromkeys(true_fields, True) | dict.fromkeys(false_fields, False) | {
        'vector': 'ak.vector.agent.interaction_mode.v1',
        'fixture_ref': 'fixtures/agent-participation-fixture.json#/reply_configuration_contract',
        'default_message_action': 'ak.message.create',
    }
    if set(product) != set(expected) or any(
        product.get(key) is not value if isinstance(value, bool) else product.get(key) != value
        for key, value in expected.items()
    ):
        lint.fail(path, 'canonical reply configuration must retain explicit scope, separate authority and recovery boundaries')
    matrix = fixture.get('reply_configuration_contract', {})
    if matrix.get('registry_ref') != 'registry/contract-registry.json#/did_evidence_boundary_registry/agent_participation_runtime_contract/product_configuration' or matrix.get('vector') != expected['vector']:
        lint.fail(path, 'reply configuration fixture must bind its canonical contract and existing vector')
    required = {
        'authorization_cases': {
            'human_joined_without_write_authority', 'human_realm_root_controller',
            'human_with_effective_message_grant', 'agent_does_not_inherit_owner_controller',
            'agent_joined_without_write_authority', 'agent_with_effective_message_grant',
            'grant_wrong_station_or_scope', 'grant_cannot_replace_membership',
            'grant_cannot_bypass_independent_action_gates',
        },
        'setup_cases': {
            'preference_alone_never_grants', 'public_mode_alone_never_grants',
            'missing_grant_requires_scope_confirmation', 'confirmed_normal_entry_authors_separate_grant',
            'unverified_controller_without_issuer_authority', 'accepted_matching_grant_is_reused',
            'owned_controller_without_general_grant_authority', 'owned_controller_management_denied',
            'unknown_grant_is_not_absence', 'wrong_account_or_scope_confirmation',
            'realm_grant_cannot_expand_global_ceiling', 'refused_grant_is_not_configuration_success',
        },
        'readiness_cases': {
            'accepted_configuration_and_current_gates', 'selected_preference_is_not_accepted_configuration',
            'partial_or_unknown_configuration',
        } | {prefix + key for prefix in ('missing_', 'unknown_') for key in REPLY_READINESS_GATES},
        'recovery_cases': {
            'retained_restart_reuses_grant', 'same_agent_repairing_reuses_grant_but_restores_endpoint',
            'cleared_database_requires_new_confirmation', 'new_account_station_or_realm_cannot_reuse_grant',
            'expired_or_revoked_grant_requires_new_confirmation', 'response_loss_retains_exact_grant_submission',
            'definitive_message_refusal_requires_new_request',
        },
    }
    for table, names in required.items():
        cases = matrix.get(table, [])
        if not isinstance(cases, list) or len(cases) != len(names) or {case.get('name') for case in cases if isinstance(case, dict)} != names:
            lint.fail(path, f'reply configuration {table} omits or duplicates a required boundary')
            continue
        for case in cases:
            actual = reply_configuration_decision(table, case)
            if (case.get('expected') is not actual if isinstance(actual, bool) else case.get('expected') != actual):
                lint.fail(path, f"reply configuration {table}: {case['name']} expected {case.get('expected')}, got {actual}")


def check_membership_discovery(lint: Lint) -> None:
    path = ARTIFACTS / 'fixtures/client-sync-fixture.json'
    fixture = load_json(lint, path)
    discovery = fixture.get('agent_membership_discovery', {})
    if (discovery.get('operation') != fixture['subscription']['operation']
            or discovery.get('filter') != {'realm_ids': []}):
        lint.fail(path, 'Membership discovery must use account sync with no known Realm')
    coverage = set()
    for case in discovery.get('cases', []):
        changes = case.get('realm_list_changes', {})
        for error in jsonschema_errors(lint, path, 'schemas/account-subscribe-frame.schema.json#/$defs/realm_list_changes', changes):
            lint.fail(path, f"{case['name']}: {error}")
        owner = case['member_account_id'] == discovery['holder_account_id']
        joined = case['membership_at_cut'] == case['current_membership'] == 'join'
        disclosed = case['previously_disclosed']
        coverage.add((owner, joined, disclosed))
        upserts = changes.get('upserts', [])
        removals = changes.get('removals', [])
        if len(upserts) != int(owner and joined) or len(removals) != int(owner and disclosed and not joined):
            lint.fail(path, f"{case['name']}: incorrect disclosure of a membership change")
        for row in upserts:
            if set(row) != {'realm_id', 'membership', 'revision', 'activity_position'} or row.get('membership') != 'join':
                lint.fail(path, f"{case['name']}: membership discovery disclosed extra Realm data")
    if not {(True, True, False), (True, False, False), (True, False, True), (False, True, False)} <= coverage:
        lint.fail(path, 'Missing offline join, withdrawal, or cross-account membership case')


def check_agent_runtime_contract(lint: Lint) -> None:
    check_membership_discovery(lint)
    path = ARTIFACTS / 'schemas/agent-authority-evidence.schema.json'
    schema = load_json(lint, path)
    defs = schema['$defs']
    state = defs['agent_authority_state']
    required = {'authority_id', 'source_commit_id', 'pcr_genesis_event',
                'key_authorization_event', 'authorization', 'key_state_witness',
                'agent_lifecycle_witness', 'commits',
                'authority_bundle', 'signer_dependencies', 'producer_bindings'}
    if set(state.get('required', [])) != required or set(state['properties']) != required:
        lint.fail(path, 'Agent state must carry the exact complete authority closure')
    if state.get('additionalProperties') is not False:
        lint.fail(path, 'Agent authority state must remain closed')
    if defs['agent_authority_state_evidence'].get('x-arkret-max-canonical-bytes') != 262144 or 'x-arkret-max-canonical-bytes' in state:
        lint.fail(path, 'complete evidence must have one 262144-byte canonical limit')
    bundle = defs['agent_accepted_authority_bundle']
    if set(bundle['required']) != {'realm_id', 'signer_histories'}:
        lint.fail(path, 'fixed Agent authority bundle must be genesis-only without handoff or online assertion')
    if defs['agent_signer_dependency'].get('oneOf') is None or len(defs['agent_signer_dependency']['oneOf']) != 3:
        lint.fail(path, 'signer dependencies must retain the three closed sibling branches')
    carrier = defs['agent_producer_evidence']
    if set(carrier['required']) != {'endpoint_bundle_ref', 'authenticated_signer_evidence', 'agent_authority_state_evidence', 'controller_account_gate_attestation', 'authority_resolution'}:
        lint.fail(path, 'producer carrier must preserve ASRE/state/gate/history siblings')
    peer_path = ARTIFACTS / 'schemas/authority-commit-operations.schema.json'
    peer = load_json(lint, peer_path)['$defs']['peer_submit_request_body']
    if peer['properties'].get('producer_agent_evidence', {}).get('$ref') != './agent-authority-evidence.schema.json#/$defs/agent_producer_evidence':
        lint.fail(peer_path, 'formal peer ingress must reference Agent carrier')
    for branch in peer['oneOf']:
        if branch.get('properties', {}).get('submission_kind', {}).get('const') == 'authority_forward':
            continue
        if {'required': ['producer_agent_evidence']} not in branch['not']['anyOf']:
            lint.fail(peer_path, 'non-forwarding peer branches must forbid Agent evidence')
    asre_path = ARTIFACTS / 'schemas/authenticated-signer-resolution-evidence.schema.json'
    asre = load_json(lint, asre_path)['$defs']['base']
    if len(asre['properties']) != 6 or asre['additionalProperties'] is not False:
        lint.fail(asre_path, 'ASRE must remain six-member and closed')
    rules_path = ARTIFACTS / 'registry/contract-registry.json'
    rules = load_json(lint, rules_path)['did_evidence_boundary_registry']
    authority = rules['agent_authority_evidence_contract']
    if authority['state_fields'] != list(state['properties']) or authority['participation_in_state'] is not False:
        lint.fail(rules_path, 'Agent authority registry must match exact state order and exclude selection')
    runtime = rules['agent_participation_runtime_contract']
    if runtime['get_replace_role'] != 'controller' or runtime['runtime_selection_source'] != 'authenticated_session_overlay' or runtime['missing_current_selection'] != 'deny':
        lint.fail(rules_path, 'runtime selection role and current failure must remain explicit')
    for key in ('owner_direct_submission_requires_runtime_overlay', 'revocation_requires_notification', 'known_revocation_allows_unknown_write_replay', 'overlay_is_action_time_current', 'internal_channel_crosses_station_boundary', 'remote_selection_carrier', 'authority_evidence_grants_participation'):
        if runtime[key] is not False:
            lint.fail(rules_path, f'participation must not enable {key}')
    fixture_path = ARTIFACTS / 'fixtures/agent-participation-fixture.json'
    fixture = load_json(lint, fixture_path)
    cases = fixture['runtime_access_cases']
    for case in cases:
        actual = 'allow' if participation_allows(case) else 'deny'
        if case['expected'] != actual:
            lint.fail(fixture_path, f"{case['name']}: expected {case['expected']}, got {actual}")
    check_reply_configuration_contract(lint, runtime, fixture, fixture_path)
    check_agent_authority_evidence_fixture(lint)


def check_agent_authority_evidence_fixture(lint: Lint, observations: list | None = None) -> None:
    """Verify the known-answer transcripts independently of the SDK receiver."""
    import base64
    import copy
    import re
    import hashlib
    from cryptography.exceptions import InvalidSignature
    from tools.generators.lib.native_proof import Ed25519PublicKey
    from .core import canonical_json, check_json_instance_against_schema
    from .fixtures import base58btc_decode, base58btc_encode
    from tools.generators.regenerate_agent_authority_evidence_fixture import build_fixture

    path = ARTIFACTS / 'fixtures/agent-authority-evidence-fixture.json'
    fixture = load_json(lint, path)
    if not isinstance(fixture, dict):
        return
    def by_identity(document):
        result = document.copy()
        for key in ("cases", "negative_cases", "birth_anchor_cases"):
            result[key] = sorted(document[key], key=lambda row: row.get("case_id", ""))
        return result

    if by_identity(fixture) != by_identity(build_fixture()):
        lint.fail(path, "Agent KAT differs from the frozen Station history or signed transcripts")
    schema = 'schemas/agent-authority-evidence.schema.json#/$defs/agent_authority_state_evidence'

    def jcs(obj):
        return canonical_json(obj).encode()

    def digest(obj):
        return "sha256:" + hashlib.sha256(jcs(obj)).hexdigest()

    def decode(s):
        return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))

    def encode(b):
        return base64.urlsafe_b64encode(b).decode().rstrip('=')

    def address(kind, obj):
        return "ak:" + kind + ":" + encode(b"\x01" + hashlib.sha256(jcs(obj)).digest())

    def require(condition, reason):
        if not condition:
            raise ValueError(reason)

    def verify_attestation(att, domain):
        signed = copy.deepcopy(att)
        signature = signed.pop("proof")["signature"]
        require(signed["verification_method"] == fixture["station_test_key"]["kid"], "station_method")
        key = Ed25519PublicKey.from_public_bytes(decode(fixture["station_test_key"]["public_key"]))
        key.verify(decode(signature), domain.encode() + b"\n" + jcs(signed))

    def event_proof(event, role):
        original = dict(event)
        proof = original.pop("producer_proof")
        require(original.pop("event_id") == address("event", original), "event_content_address")
        require("event_digest" not in proof, "wire_event_digest_forbidden")
        recomputed = digest(original)
        require(proof["verification_method"] == fixture[role]["kid"], "event_method")
        message = {"context": "ak.event_proof.v1", "actor_id": event["actor_id"],
                   "event_digest": recomputed, "verification_method": proof["verification_method"],
                   "created_at": proof["created_at"]}
        try:
            require("jws" not in proof and "signature" in proof, "illegal_event_proof_carrier")
            key = Ed25519PublicKey.from_public_bytes(decode(fixture[role]["public_key"]))
            key.verify(decode(proof["signature"]), b"ak.event_proof.v1\n" + jcs(message))
        except InvalidSignature as error:
            raise ValueError("producer_signature_invalid") from error

    def verify_birth(genesis):
        # Only the original event (never the current grant or private PCR) supplies the six inputs.
        account = genesis["actor_id"]["account_id"]
        controller = genesis["executed_by"]["account_id"]
        origin = genesis["payload"]["object"]
        proof = genesis["payload"]["birth_anchor_assertion"]
        require(set(proof) == {"signature_algorithm", "requested_scope_digest", "signature"}, "closed_birth")
        require(proof["signature_algorithm"] == "Ed25519" and
                re.fullmatch(r"sha256:[0-9a-f]{64}", proof["requested_scope_digest"]), "birth_digest")
        did = origin["initial_resolution"]["did"]
        require(did.startswith("did:key:z") and account["principal_id"] == "ak:did_core:" + did[4:]
                and origin["governance_station_id"] == account["station_id"] == controller["station_id"], "birth_subject")
        key = base58btc_decode(did[len("did:key:z"):])
        require(len(key) == 34 and key[:2] == bytes([237, 1]), "birth_ed25519")
        signature = decode(proof["signature"])
        require(len(signature) == 64 and encode(signature) == proof["signature"], "birth_signature")
        context = dict(agent_id=account["principal_id"], controller_account_id=controller,
                       station_id=account["station_id"], signature_algorithm=proof["signature_algorithm"],
                       requested_scope_digest=proof["requested_scope_digest"], genesis_salt=origin["genesis_salt"])
        Ed25519PublicKey.from_public_bytes(key[2:]).verify(signature, b"ak.agent.birth_anchor_binding.v1\n" + jcs(context))

    def check_birth_matrix():
        state = next(c for c in fixture["cases"] if c["case_id"] == "genesis_lifecycle_accept")["evidence"]["state"]
        original = state["pcr_genesis_event"]
        grant = state["key_authorization_event"]["payload"]["agent_key_scope"]
        account = original["actor_id"]["account_id"]
        owner = original["executed_by"]["account_id"]
        current = digest(dict(agent_id=account["principal_id"], controller_principal_id=owner["principal_id"],
                              kind="ak.agent.requested_scope_commitment.v1", requested_scope=grant))
        require("ak.message.create" in grant["actions"] and "ak.event.read" in grant["actions"] and
                current != original["payload"]["birth_anchor_assertion"]["requested_scope_digest"], "scope_expansion")
        for case in fixture["birth_anchor_cases"]:
            genesis = copy.deepcopy(original)
            proof = genesis["payload"]["birth_anchor_assertion"]
            mutation = case["mutation"]
            if mutation == "expanded_scope":
                verify_birth(genesis)
                require(case["expected"] == "accept", "valid_birth")
                if observations is not None:
                    observations.append({"case_id": case["case_id"], "assertions": 1})
                continue
            if mutation == "missing_digest":
                del proof["requested_scope_digest"]
            elif mutation == "altered_digest":
                proof["requested_scope_digest"] = "sha256:" + "00" * 32
            elif mutation == "wrong_agent":
                multikey = "z" + base58btc_encode(bytes([237, 1]) + decode(fixture["runtime_test_key"]["public_key"]))
                genesis["actor_id"]["account_id"]["principal_id"] = "ak:did_core:key:" + multikey
                genesis["payload"]["object"]["initial_resolution"]["did"] = "did:key:" + multikey
            elif mutation == "wrong_owner":
                genesis["executed_by"]["account_id"]["principal_id"] = "ak:did_core:web:other.example"
            elif mutation == "wrong_station":
                station = "ak:did_core:web:other.example"
                for field in ("actor_id", "executed_by"):
                    genesis[field]["account_id"]["station_id"] = station
                genesis["payload"]["object"]["governance_station_id"] = station
            elif mutation == "wrong_salt":
                genesis["payload"]["object"]["genesis_salt"] = encode(bytes([1]) * 32)
            elif mutation == "current_scope_substitution":
                proof["requested_scope_digest"] = current
            elif mutation == "altered_signature":
                proof["signature"] = encode(bytes(64))
            else:
                raise ValueError("unknown_birth_mutation")
            require(case["expected"] == "reject", "negative_birth")
            try:
                verify_birth(genesis)
            except InvalidSignature:
                require(mutation != "missing_digest", "missing_digest")
            except ValueError as error:
                require(mutation == "missing_digest" and str(error) == "closed_birth", "birth_failure_boundary")
            else:
                raise ValueError("accepted_birth_mutation:" + mutation)
            if observations is not None:
                observations.append({"case_id": case["case_id"], "assertions": 1})

    try:
        check_birth_matrix()
    except (InvalidSignature, ValueError, KeyError, TypeError, IndexError) as error:
        lint.fail(path, f"Agent birth matrix: {type(error).__name__}: {error}")

    def check_portable(case):
        ev = case["evidence"]
        state = ev["state"]
        att = ev["attestation"]
        require(digest(state) == att["state_digest"], "state_digest_mismatch")
        require(len(jcs(ev)) <= 262144, "canonical_size")
        accepted = case["accepted_at"]
        require(att["issued_at"] <= accepted < att["expires_at"], "attestation_window")
        auth = state["authorization"]
        method = auth["public_key"]["verification_method"]
        genesis = state["pcr_genesis_event"]
        verify_birth(genesis)
        origin = genesis["payload"]["object"]
        did = origin["initial_resolution"]["did"]
        require(origin["purpose"] == "agent_control" and origin["security_class"] == "high_assurance",
                "agent_genesis")
        require(method == did + "#" + auth["agent_key_id"] and
                auth["agent_key_id"] != did.removeprefix("did:key:"), "invalid_runtime_method")
        require(method == fixture["runtime_test_key"]["kid"] and
                auth["public_key"]["key"] == fixture["runtime_test_key"]["public_key"], "runtime_key")
        station = fixture["station_test_key"]
        history, = state["authority_bundle"]["signer_histories"]
        require(history["service_id"] == state["authority_id"] == att["authority_id"], "authority")
        stream = {"kind": "realm", "realm_id": genesis["event_id"].replace("ak:event:", "ak:realm:")}
        commits = state["commits"]
        previous = None
        for position, commit in enumerate(commits):
            unsigned = dict(commit)
            sig = dict(unsigned.pop("signature"))
            require("signed_digest" not in sig and sig["verification_method"] == station["kid"],
                    "commit_method_or_digest")
            require(unsigned.pop("commit_id") == address("stream_commit", unsigned), "commit_content_address")
            signature = decode(sig.pop("signature"))
            sig["context"] = "ak.stream_commit_signature.v1"
            sig["signature_algorithm"] = "Ed25519"
            sig["signed_digest"] = digest(unsigned)
            Ed25519PublicKey.from_public_bytes(decode(station["public_key"])).verify(
                signature, b"ak.stream_commit_signature.v1\n" + jcs(sig))
            require(commit["stream_ref"] == stream and commit["previous_commit_id"] == previous
                    and commit["stream_position"] == position and commit["governance_generation"] == "0"
                    and commit["authority_ref"] == genesis["event_id"], "commit_continuity")
            previous = commit["commit_id"]
        require(previous == state["source_commit_id"], "source_cut")
        lifecycle = state["agent_lifecycle_witness"]
        status = lifecycle.get("accepted_status_event", genesis)
        key_event = state["key_authorization_event"]
        require(key_event["payload"]["expected_control_commit_id"] == commits[0]["commit_id"], "control_revision")
        expected_dot = {"tag_id": key_event["event_id"] + ":1", "value": key_event["payload"]}
        require(state["key_state_witness"]["current_state"]["value"] == expected_dot,
                "authorization_dot")
        for witness, event in [(state["key_state_witness"], key_event), (lifecycle, status)]:
            current = witness["current_state"]
            revision = current["revision"]
            commit = commits[revision["stream_position"]]
            require(commit["event_id"] == event["event_id"]
                    and commit["commit_id"] == revision["commit_id"] == witness["commit_id"], "witness")
        events = {e["event_id"]: e for e in [genesis, key_event, status]}
        require([row["event_id"] for row in state["producer_bindings"]] == sorted(events), "event_set")
        require(state["signer_dependencies"], "missing_dependency")
        dependency, = state["signer_dependencies"]
        device = dependency["account_device_signer_evidence"]
        ref = "ak:signer_evidence:" + base64.urlsafe_b64encode(b"\x01" + hashlib.sha256(jcs(device)).digest()).rstrip(b"=").decode("ascii")
        require(dependency["signer_resolution_evidence_ref"] == ref and
                device["service_resolution"] == history, "dependency_digest")
        liveness = device["endpoint_liveness_attestation"]
        require(liveness["verification_method"] == station["kid"], "station_method")
        liveness_unsigned = {k: v for k, v in liveness.items() if k != "signature"}
        Ed25519PublicKey.from_public_bytes(decode(station["public_key"])).verify(
            decode(liveness["signature"]),
            b"ak.endpoint_liveness_attestation.v1\n" + jcs(liveness_unsigned),
        )
        expected_controller_account = {
            "principal_id": state["authorization"]["controller_principal_id"],
            "station_id": state["authority_id"],
        }
        for row in state["producer_bindings"]:
            require(row["signer_resolution_evidence_ref"] == ref, "unbound_dependency")
            event = events[row["event_id"]]
            commit, = [c for c in commits if c["commit_id"] == row["accepted_commit_id"]]
            require(event["executed_by"]["account_id"] == expected_controller_account
                    and event["event_id"] == commit["event_id"]
                    and liveness["attested_at"] <= commit["committed_at"] < liveness["expires_at"],
                    "controller_at_acceptance")
            event_proof(event, "controller_test_key")
        gate = case["controller_account_gate_attestation"]
        verify_attestation(gate, "ak.controller_account_gate.v1")
        require(gate["issued_at"] <= accepted < gate["expires_at"]
                and gate["principal_id"] == expected_controller_account["principal_id"], "controller_gate")
        asre = case["authenticated_signer_evidence"]
        require(asre["authority_commit_id"] == previous and asre["verification_method"] == method
                and asre["subject_id"] == auth["agent_id"] and asre["signer_kind"] == "agent",
                "signer_binding")
        require(lifecycle["current_state"]["value"] == "active", "inactive")
        require(case["target_event_id"] == case["producer_event"]["event_id"], "target")
        event_proof(case["producer_event"], "runtime_test_key")

    for case in fixture["cases"] + fixture["negative_cases"]:
        ev = case["evidence"]
        name = case["case_id"]
        expected = case["expected"]
        before = len(lint.errors)
        try:
            verify_attestation(ev["attestation"], "ak.agent_authority_state_evidence.v1")
            probe = Lint(schema_registry=lint.schema_registry)
            check_json_instance_against_schema(probe, path, name, schema, ev)
            if expected == "schema_violation":
                require(probe.errors, "negative_schema_accepted")
                continue
            require(not probe.errors, "schema_violation")
            if expected == "state_digest_mismatch":
                require(digest(ev["state"]) != ev["attestation"]["state_digest"], "negative_digest_accepted")
                continue
            check_portable(case)
            require(isinstance(expected, dict) and expected["accepted"], "negative_case_accepted")
            if case.get("verification_mode") == "historical_event":
                require(ev["attestation"]["state_digest"] == expected["state_digest"] and
                        case["verifier_now"] >= ev["attestation"]["expires_at"], "historical_cut")
        except (InvalidSignature, ValueError, KeyError, TypeError, IndexError) as error:
            if not isinstance(error, ValueError) or str(error) != expected:
                lint.fail(path, f"{name}: {type(error).__name__}: {error}")
        finally:
            if observations is not None and len(lint.errors) == before:
                observations.append({"case_id": name, "assertions": 1})


# --- Consolidated from agent_session_content.py ---
"""Validate resource-bound Agent session authority and phased MLS bootstrap."""
from .core import ARTIFACTS, Lint, load_contract_json as load_json

VECTOR = 'ak.vector.agent.session_content_authority.v1'
READ_ACTIONS = [
    'ak.event.read', 'ak.object.read', 'ak.object.read_content',
    'ak.object.read_history', 'ak.object.read_metadata', 'ak.strand.read',
]
AGENT_SESSION_CONTENT_INVARIANTS = {
    'literal_read_grant_required': False,
    'provision_or_participation_grants_content': False,
    'source_read_grants_write': False,
    'new_issue_requires_predecessor_content': False,
    'fresh_issue_supersedes_old_chain': False,
    'refresh_expands_ceiling': False,
    'empty_content_selector_is_unbounded': False,
    'absent_policy_requires_synthetic_ref': False,
    'unknown_policy_means_absent': False,
    'bootstrap_requires_effective': False,
    'desired_grants_payload': False,
    'old_overlay_is_current_authority': False,
    'unrelated_realm_limits_independent_direct': False,
    'future_material_rechecks_current': True,
    'all_content_paths_obey_key_session': True,
    'same_resource_complete_allow_path': True,
    'all_matching_denies_apply': True,
    'current_gate_each_delivery': True,
    'retained_conditions_checked_at_use': True,
    'exact_replay_keeps_original_credential': True,
}
REQUIRED_CASES = set('''
membership_read_without_literal_grant membership_does_not_grant_write literal_write_grant
direct_read_without_realm_grant direct_registered_write_authority direct_wrong_participant_binding
sidecar_read_without_literal_grant sidecar_read_does_not_grant_write provision_only_is_not_authority
participation_only_is_not_authority accountability_only_is_not_authority service_only_session
fresh_issue_after_service_session issue_pending_mls_is_only_ceiling refresh_preserves_existing_ceiling
refresh_rejects_scope_expansion refresh_rejects_scope_request_field refresh_current_authority_lost
exact_issue_replay_unchanged terminal_issue_replay conflicting_issue_replay
bootstrap_desired_not_yet_effective bootstrap_wrong_endpoint bootstrap_missing_add_welcome_claim_lineage
desired_cannot_read_payload effective_sidecar_payload wrong_sidecar_binding
queued_welcome_after_desired_revoke future_epoch_material_after_desired_revoke valid_future_epoch_material
cross_authority_source_unregistered no_policy_with_complete_current_evidence policy_unknown_is_not_absent
explicit_policy_allow policy_deny action_resource_cannot_be_spliced unsafe_flat_cross_product
one_complete_path_among_alternatives revoked_grant_path_cannot_restore revoked_literal_read_does_not_erase_membership
birth_scope_omits_content_but_new_key_explicitly_allows key_omits_content request_omits_content content_selector_missing
runtime_mandatory_floor_missing issuer_proof_invalid holder_authorization_replaced source_stale_or_unknown
ordinary_controller_read_revoked management_read_denied global_deny_overrides_complete_allow
session_service_only_cannot_read history_not_visible participation_current_denied condition_not_satisfied
quota_exhausted approval_missing mls_not_ready_for_payload
direct_authority_cannot_read_ordinary_realm realm_grant_cannot_replace_sidecar_authority
realm_membership_cannot_replace_direct_participant
direct_verified_interval_without_origin_poll
project_grant_cannot_authorize_private_reply sidecar_explicit_write_grant sidecar_write_grant_without_effective
sidecar_write_grant_after_desired_loss sidecar_material_not_a_write_grant_operation
'''.split())


def path_allows(path, case):
    if not all(path.get(key) is True for key in ('complete', 'active')):
        return False
    if case['action'] not in path.get('actions', []) or case['resource'] not in path.get('resources', []):
        return False
    kind = path.get('kind')
    profile = case.get('resource_profile')
    if profile == 'direct':
        return kind == 'direct_participant'
    if profile == 'sidecar':
        if case.get('desired') is not True:
            return False
        if case['action'] in READ_ACTIONS:
            return kind == 'sidecar_read'
        return kind == 'sidecar_private_reply' and case['action'] == 'ak.message.create'
    if profile != 'realm':
        return False
    return kind == 'capability_grant' or (kind == 'membership_read' and case['action'] in READ_ACTIONS)


def agent_session_content_decide(case):
    """Inputs are verified predicates; this is not a runtime proof validator."""
    phase = case.get('phase')
    if phase not in ('issue', 'refresh', 'bootstrap', 'payload', 'future_material'):
        return 'deny'
    if not all(case.get(key) is True for key in ('proof_valid', 'holder_current', 'same_account_scope')):
        return 'deny'
    replay = case.get('replay_state')
    if phase in ('issue', 'refresh') and replay != 'none':
        return 'reuse_original' if replay == 'active_exact' else 'deny'
    if not all(case.get(key) is True for key in (
        'key_allows', 'request_allows', 'runtime_floor_complete',
    )):
        return 'deny'
    if phase != 'issue' and case.get('session_allows') is not True:
        return 'deny'
    if phase == 'refresh' and (
        case.get('refresh_ceiling_unchanged') is not True
        or case.get('scope_request_field_present') is not False
    ):
        return 'deny'
    if case.get('action') == 'service_operation':
        return 'allow' if phase in ('issue', 'refresh') else 'deny'
    if not all(case.get(key) is True for key in (
        'content_selector_present', 'source_current', 'source_supply_verified',
        'management_allows', 'flat_encoding_safe',
    )) or case.get('global_deny') is not False:
        return 'deny'
    if case.get('policy_state') not in ('absent_proven', 'allow'):
        return 'deny'
    if case.get('resource_profile') != 'direct' and case.get('controller_allows') is not True:
        return 'deny'
    if not any(path_allows(path, case) for path in case.get('paths', [])):
        return 'deny'
    if case.get('resource_profile') == 'sidecar' and case.get('exact_endpoint') is not True:
        return 'deny'
    if phase in ('bootstrap', 'future_material'):
        if case.get('resource_profile') != 'sidecar' or case.get('accepted_lineage') is not True or case.get('action') != 'ak.event.read':
            return 'deny'
    if phase not in ('issue', 'refresh'):
        if not all(case.get(key) is True for key in (
            'history_visible', 'participation_allows', 'conditions_allow',
            'quota_available', 'approval_allows',
        )):
            return 'deny'
    if phase == 'payload':
        if case.get('mls_ready') is not True:
            return 'deny'
        if case.get('resource_profile') == 'sidecar' and case.get('effective') is not True:
            return 'deny'
    return 'allow'


def check_agent_session_content(lint: Lint) -> None:
    registry_path = ARTIFACTS / 'registry/owned-agent-authority-registry.json'
    authority = load_json(lint, registry_path)
    registry = authority.get('session_content_authority_contract', {})
    exact_fields = {
        'vector': VECTOR,
        'fixture_ref': 'fixtures/agent-vectors-fixture.json#/session_content_authority_contract',
        'authority_paths': ['capability_grant', 'membership_read', 'direct_participant', 'sidecar_read', 'sidecar_private_reply'],
        'read_actions': READ_ACTIONS,
        'issuance_operation': 'ak.gate.account.session_grant.command.issue.v1',
        'refresh_operation': 'ak.gate.account.session_grant.command.refresh.v1',
        'scope_addition': 'fresh_issue_new_signed_intent',
        'refresh_ceiling': 'preserve_predecessor_no_expansion',
        'source_supply': 'owning_station_authenticated_current_with_exact_binding',
        'cross_authority_unregistered_source': 'fail_closed',
        'flat_encoding': 'conservative_common_coverage_or_separate_resource_request',
        'sidecar_bootstrap': 'desired_exact_endpoint_accepted_lineage_not_effective',
        'sidecar_payload': 'effective_exact_endpoint',
        'material_read_action': 'ak.event.read',
        'keypackage_ledger_gate': 'service_exact_endpoint_and_profile_not_content_write',
        'invariants': AGENT_SESSION_CONTENT_INVARIANTS,
    }
    if registry != exact_fields:
        lint.fail(registry_path, 'Agent session content authority, current supply or rotation contract drift')
    foreign = authority.get('foreign_realm_content_authority', {})
    grant = foreign.get('controller_owned_grant', {})
    if (grant.get('issuer_authority_ref') != 'owned_agent'
            or grant.get('event_kind') != 'ak.capability.grant'
            or grant.get('operation') != foreign.get('first_join_operation')
            or grant.get('submission_kind') != 'authority_forward'
            or grant.get('disclosure_recipient') != 'home_only'
            or grant.get('reusable') is not False
            or set(grant.get('home_before_forward', [])) != {
                'original_controller_device_proof', 'exact_owned_agent', 'accepted_provision',
                'active_accountability', 'active_lifecycle', 'verifier_private_disclosure',
                'actions_resources_constraints_within_provision'}
            or set(grant.get('governor_at_admission', [])) != {
                'authenticated_home_and_current_governor', 'exact_original_controller_proof',
                'both_current_join_event_refs', 'controller_current_authority_ceiling',
                'management_policy', 'grant_constraints', 'known_fences'}):
        lint.fail(registry_path, 'Owned grant must bind the home ceiling and current governing sources')
    mode = foreign.get('controller_set_public', {})
    if (mode.get('operation') != foreign.get('first_join_operation')
            or mode.get('submission_kind') != 'authority_forward'
            or mode.get('event_kind') != 'ak.agent.interaction.set'
            or mode.get('interaction_mode') != 'public'
            or set(mode.get('home_before_first_forward', [])) != {
                'original_controller_device_proof', 'exact_controller_and_agent_accounts',
                'accepted_provision', 'current_ownership', 'active_accountability', 'active_lifecycle'}
            or set(mode.get('governor_at_admission', [])) != {
                'authenticated_home_and_current_governor', 'exact_original_controller_proof',
                'current_controller_and_agent_membership_binding', 'current_publish_policy_and_review',
                'known_fences', 'mode_compare_and_set'}
            or mode.get('reuse_first_join_assertion') is not False
            or mode.get('grants_message_write') is not False):
        lint.fail(registry_path, 'Public Agent mode must recheck both Station authorities on the original forward')
    welcome = foreign.get('queued_welcome_delivery', {})
    if (welcome.get('surfaces') != ['ak.self.account.stream.subscribe.v1', 'ak.self.device_messages.read.list.v1']
            or welcome.get('decision_authority') != 'home_station_local_endpoint_and_verified_realm_replica'
            or set(welcome.get('home_endpoint_checks', [])) != {
                'authenticated_session', 'exact_recipient_actor_and_endpoint',
                'current_native_authorization', 'active_ownership_and_ceilings'}
            or set(welcome.get('replica_realm_checks', [])) != {
                'anchored_verified_replica', 'current_effective_membership',
                'welcome_commit_in_current_join_generation', 'controller_joined_and_agent_delivery_policy'}
            or welcome.get('invalidation_on_leave_or_rejoin') != 'same_replica_transaction_terminal'
            or welcome.get('cross_station_realtime_rpc') is not False
            or welcome.get('propagation_boundary') != 'symmetric_governor_to_home_replication'
            or welcome.get('cryptographic_exclusion_anchor') != 'qualifying_scope_membership_loss_and_safe_rekey'
            or welcome.get('ordinary_agent_policy_advances_key_access_revision') is not False
            or welcome.get('policy_delivery_denial') != 'deferred_recheck_on_restore'
            or welcome.get('ack_coverage') != 'frozen_exact_output_identities_on_continuation_chain'
            or welcome.get('recovery_position') != 'after_issued_continuations_in_original_realm_order'
            or welcome.get('capacity_states') != ['queued', 'deferred']
            or welcome.get('terminal_states') != ['delivered', 'invalidated']
            or welcome.get('ack_and_consume_return_new_welcome') is not False):
        lint.fail(registry_path, 'Cross-station queued Welcome delivery must keep home endpoint + verified replica gate without remote RPC')
    approval_error = authority.get('session_human_approval_contract', {}).get('error')
    if approval_error != {'status': 403, 'code': 'claim_required',
                          'reason_code': 'human_approval_required',
                          'correlation_member': 'approval_request_handle'}:
        lint.fail(registry_path, 'Agent approval must retain its closed RFC9457 error contract')
    mapping_path = ARTIFACTS / 'registry/operations-error-mapping.json'
    operations = {row.get('operation'): row for row in load_json(lint, mapping_path).get('operations', [])}
    issue_codes = operations.get(exact_fields['issuance_operation'], {}).get('operation_specific', [])
    refresh_codes = operations.get(exact_fields['refresh_operation'], {}).get('operation_specific', [])
    if 'human_approval_required' not in issue_codes or 'human_approval_required' in refresh_codes:
        lint.fail(mapping_path, 'Agent approval reason must bind issue, never ordinary refresh')
    errors_path = ARTIFACTS / 'registry/error-code-registry.json'
    errors = load_json(lint, errors_path)
    parent = next((row for row in errors.get('codes', []) if row.get('code') == 'claim_required'), {})
    reason = next((row for row in errors.get('reason_codes', []) if row.get('code') == 'human_approval_required'), {})
    if parent.get('http_status') != 403 or parent.get('status') != 'active' or reason.get('status') != 'active':
        lint.fail(errors_path, 'Agent approval requires active claim_required403 and its registered reason')
    fixture_path = ARTIFACTS / 'fixtures/agent-vectors-fixture.json'
    fixture = load_json(lint, fixture_path).get('session_content_authority_contract', {})
    if fixture.get('vector') != VECTOR or fixture.get('registry_ref') != 'registry/owned-agent-authority-registry.json#/session_content_authority_contract':
        lint.fail(fixture_path, 'Agent session fixture must bind the canonical authority contract and vector')
    cases = fixture.get('cases', [])
    names = [case.get('case_id') for case in cases]
    if len(names) != len(set(names)) or set(names) != REQUIRED_CASES or set(fixture.get('required_case_names', [])) != REQUIRED_CASES:
        lint.fail(fixture_path, 'Agent session fixture must retain every distinct source, scope, replay and bootstrap boundary')
    defaults = fixture.get('defaults', {})
    for case in cases:
        if case.get('case_id') == 'participation_current_denied':
            expected = {
                'phase': 'payload', 'action': 'ak.message.create',
                'participation_allows': False,
                'paths': [{'kind': 'capability_grant', 'actions': ['ak.message.create'],
                           'resources': ['A'], 'complete': True, 'active': True}],
            }
            if case.get('input') != expected:
                lint.fail(fixture_path, 'Participation refusal must bind a granted reply action, not membership reading')
        if case.get('case_id') == 'approval_missing':
            expected = {
                'phase': 'payload', 'action': 'ak.message.create',
                'approval_allows': False,
                'paths': [{'kind': 'capability_grant', 'actions': ['ak.message.create'],
                           'resources': ['A'], 'complete': True, 'active': True}],
            }
            if case.get('input') != expected:
                lint.fail(fixture_path, 'Payload approval refusal must bind a granted action with a registered confirmation carrier')
        if case.get('case_id') in ('condition_not_satisfied', 'quota_exhausted'):
            gate = 'conditions_allow' if case['case_id'] == 'condition_not_satisfied' else 'quota_available'
            expected = {
                'phase': 'payload', 'action': 'ak.message.create', gate: False,
                'paths': [{'kind': 'capability_grant', 'actions': ['ak.message.create'],
                           'resources': ['A'], 'complete': True, 'active': True}],
            }
            if case.get('input') != expected:
                lint.fail(fixture_path, 'Payload limit refusal must bind the actual constrained grant path')
        try:
            actual = agent_session_content_decide(defaults | case['input'])
        except (KeyError, TypeError):
            actual = 'invalid_case'
        if case.get('expected') != actual:
            lint.fail(fixture_path, f"Agent session content decision drift: {case.get('case_id')}: {actual}")
    schemas = load_json(lint, ARTIFACTS / 'schemas/service-operation-dtos.schema.json')['$defs']
    refresh = schemas['AgentSessionGrantRefreshRequestBody']
    if refresh.get('additionalProperties') is not False or {'requested_scope', 'agent_scope_request'} & set(refresh.get('properties', {})):
        lint.fail(registry_path, 'Agent refresh must remain a closed non-expanding rotation request')
    for name in ('SessionGrantMetadata',):
        scope = schemas.get(name, {}).get('properties', {}).get('scope_details', {})
        if scope.get('$ref') != '#/$defs/SessionGrantScope':
            lint.fail(registry_path, f'{name} must consume the canonical SessionGrantScope')
    scope_details = schemas.get('SessionGrantScope', {})
    refs = scope_details.get('properties', {}).get('capability_grant_ids', {})
    if scope_details.get('additionalProperties') is not False or refs.get('type') != 'array':
        lint.fail(registry_path, 'Agent scope details must retain a closed grant-reference array contract')
    if refs.get('minItems', 0) != 0:
        lint.fail(registry_path, 'Legitimate profile reading must not require a literal grant reference')
    profiles = load_json(lint, ARTIFACTS / 'profiles/conformance-profiles.json')
    requirements = next((value['ak.profile.agent_auth.v1'] for value in profiles.values()
                         if isinstance(value, dict) and isinstance(value.get('ak.profile.agent_auth.v1'), dict)), {})
    if requirements.get('rules', {}).get('session_content_authority_contract_ref') != 'registry/owned-agent-authority-registry.json#/session_content_authority_contract':
        lint.fail(registry_path, 'Agent Auth profile must consume the canonical content authority contract')


# --- Consolidated from approval_eligibility.py ---
"""Closure checks for approval-requirement eligibility and evidence carriers."""


from pathlib import Path
from typing import Any

from .core import ARTIFACTS, Lint, load_contract_json as load_json, resolve_json_pointer


ACTION_REGISTRY = ARTIFACTS / "registry" / "capability-action-registry.json"
OPERATION_REGISTRY = ARTIFACTS / "registry" / "operation-registry.json"
EVENT_REGISTRY = ARTIFACTS / "registry" / "event-kind-registry.json"
APPROVAL_SCHEMA = ARTIFACTS / "schemas" / "approval-signature.schema.json"

ELIGIBILITY_KINDS = {
    "event_submission_carrier",
    "registered_operation_carrier",
    "ineligible_no_registered_carrier",
}
TARGET_KINDS = {"event", "operation"}
CARRIER_CLASSES = {"event_submission", "non_event_operation"}


def _normalize_ref(base_file: Path, ref: str, references: dict[tuple[Path, str], Path]) -> tuple[Path, str]:
    path_text, _, fragment = ref.partition("#")
    key = base_file, path_text
    if key not in references:
        if path_text.startswith("schemas/"):
            path = ARTIFACTS / path_text
        elif path_text:
            path = base_file.parent / path_text
        else:
            path = base_file
        references[key] = path.resolve()
    return references[key], "#" + fragment


def _pointer_child(fragment: str, key: str) -> str:
    escaped = key.replace("~", "~0").replace("/", "~1")
    return f"#/{escaped}" if fragment == "#" else f"{fragment}/{escaped}"


def _schema_location_reachable(
    lint: Lint,
    start_ref: str,
    target_ref: str,
    documents: dict[Path, Any],
    references: dict[tuple[Path, str], Path],
) -> bool:
    """Return whether a request schema can reach the exact carrier location."""

    start = _normalize_ref(ACTION_REGISTRY, start_ref, references)
    target = _normalize_ref(ACTION_REGISTRY, target_ref, references)
    # Only reference edges need a pointer lookup. Carry the actual child
    # through containment edges instead of walking from the root each time.
    unresolved = object()
    queue = [(start, unresolved)]
    visited: set[tuple[Path, str]] = set()
    while queue:
        location, node = queue.pop()
        if location in visited:
            continue
        visited.add(location)
        if location == target:
            return True
        path, fragment = location
        if node is unresolved:
            if path not in documents:
                document = load_json(lint, path)
                if document is None:
                    continue
                documents[path] = document
            try:
                node = resolve_json_pointer(documents[path], fragment)
            except (KeyError, IndexError, TypeError, ValueError):
                continue
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                queue.append((_normalize_ref(path, ref, references), unresolved))
            for key, child in node.items():
                queue.append(((path, _pointer_child(fragment, key)), child))
        elif isinstance(node, list):
            for index, child in enumerate(node):
                queue.append(((path, _pointer_child(fragment, str(index))), child))
    return False


def _resolve_schema_node(lint: Lint, ref: str, references: dict[tuple[Path, str], Path]) -> tuple[Path, Any] | None:
    path, fragment = _normalize_ref(ACTION_REGISTRY, ref, references)
    document = load_json(lint, path)
    if document is None:
        return None
    try:
        return path, resolve_json_pointer(document, fragment)
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        lint.fail(ACTION_REGISTRY, f"approval carrier schema ref cannot resolve: {ref}: {exc}")
        return None


def check_approval_requirement_eligibility(lint: Lint) -> None:
    """Close every capability action over an actual approval evidence carrier."""

    registry = load_json(lint, ACTION_REGISTRY)
    operations = load_json(lint, OPERATION_REGISTRY)
    schema = load_json(lint, APPROVAL_SCHEMA)
    events = load_json(lint, EVENT_REGISTRY)
    if not all(isinstance(value, dict) for value in (registry, operations, schema, events)):
        return

    block = registry.get("approval_requirement_eligibility")
    if not isinstance(block, dict):
        lint.fail(ACTION_REGISTRY, "missing approval_requirement_eligibility registry")
        return
    expected_block_keys = {
        "eligibility_kind_definitions",
        "event_mapping_defaults",
        "carriers",
        "default_carrier_by_eligibility_kind",
        "action_overrides",
        "operation_action_overrides",
        "event_carrier_by_ingress",
        "actor_private_event_eligibility",
    }
    if set(block) != expected_block_keys:
        lint.fail(
            ACTION_REGISTRY,
            "approval_requirement_eligibility must be closed over "
            f"{sorted(expected_block_keys)}",
        )

    definitions = block.get("eligibility_kind_definitions")
    if not isinstance(definitions, dict) or set(definitions) != ELIGIBILITY_KINDS:
        lint.fail(
            ACTION_REGISTRY,
            f"approval eligibility kind definitions must equal {sorted(ELIGIBILITY_KINDS)}",
        )
        definitions = {}

    mapping_definitions = registry.get("event_mapping_kind_definitions")
    defaults = block.get("event_mapping_defaults")
    if not isinstance(mapping_definitions, dict) or not isinstance(defaults, dict):
        lint.fail(ACTION_REGISTRY, "approval event_mapping_defaults must be an object")
        defaults = {}
    elif set(defaults) != set(mapping_definitions):
        lint.fail(
            ACTION_REGISTRY,
            "approval event_mapping_defaults must cover every event_mapping_kind exactly",
        )
    for mapping_kind, eligibility in defaults.items():
        if eligibility not in ELIGIBILITY_KINDS:
            lint.fail(
                ACTION_REGISTRY,
                f"approval default {mapping_kind!r} has unknown eligibility {eligibility!r}",
            )
    if defaults.get("non_event_surface") != "ineligible_no_registered_carrier":
        lint.fail(
            ACTION_REGISTRY,
            "non_event_surface MUST default to ineligible_no_registered_carrier",
        )
    for mapping_kind, eligibility in defaults.items():
        if mapping_kind != "non_event_surface" and eligibility != "event_submission_carrier":
            lint.fail(
                ACTION_REGISTRY,
                f"durable mapping kind {mapping_kind!r} MUST use event_submission_carrier",
            )

    operation_rows = operations.get("operations")
    operation_by_id = {
        row.get("operation"): row
        for row in operation_rows if isinstance(row, dict) and isinstance(row.get("operation"), str)
    } if isinstance(operation_rows, list) else {}

    carriers = block.get("carriers")
    carrier_by_id: dict[str, dict[str, Any]] = {}
    operation_target_operations: set[str] = set()
    required_carrier_keys = {
        "carrier_id",
        "carrier_class",
        "operation",
        "request_schema_ref",
        "carrier_schema_ref",
        "carrier_field",
        "evidence_schema_ref",
        "allowed_target_kinds",
    }
    if not isinstance(carriers, list) or not carriers:
        lint.fail(ACTION_REGISTRY, "approval carriers must be a non-empty array")
        carriers = []
    documents: dict[Path, Any] = {}
    references: dict[tuple[Path, str], Path] = {}
    for index, carrier in enumerate(carriers):
        where = f"approval carriers[{index}]"
        if not isinstance(carrier, dict) or set(carrier) != required_carrier_keys:
            lint.fail(ACTION_REGISTRY, f"{where} must be closed over {sorted(required_carrier_keys)}")
            continue
        carrier_id = carrier.get("carrier_id")
        carrier_class = carrier.get("carrier_class")
        operation_id = carrier.get("operation")
        request_ref = carrier.get("request_schema_ref")
        carrier_ref = carrier.get("carrier_schema_ref")
        evidence_ref = carrier.get("evidence_schema_ref")
        target_kinds = carrier.get("allowed_target_kinds")
        if not all(isinstance(value, str) and value for value in (
            carrier_id, carrier_class, operation_id, request_ref, carrier_ref, evidence_ref, carrier.get("carrier_field")
        )):
            lint.fail(ACTION_REGISTRY, f"{where} string fields must be non-empty")
            continue
        if carrier_id in carrier_by_id:
            lint.fail(ACTION_REGISTRY, f"duplicate approval carrier_id {carrier_id!r}")
        carrier_by_id[carrier_id] = carrier
        if carrier_class not in CARRIER_CLASSES:
            lint.fail(ACTION_REGISTRY, f"{where}.carrier_class must be one of {sorted(CARRIER_CLASSES)}")
        if not isinstance(target_kinds, list) or not target_kinds or set(target_kinds) - TARGET_KINDS:
            lint.fail(ACTION_REGISTRY, f"{where}.allowed_target_kinds must be a non-empty subset of {sorted(TARGET_KINDS)}")
            target_kinds = []
        if "operation" in target_kinds:
            operation_target_operations.add(operation_id)
        operation = operation_by_id.get(operation_id)
        if operation is None:
            lint.fail(ACTION_REGISTRY, f"{where} names unregistered operation {operation_id!r}")
        elif operation.get("request_schema_ref") != request_ref:
            lint.fail(
                ACTION_REGISTRY,
                f"{where}.request_schema_ref does not equal {operation_id}'s canonical request schema",
            )
        if not _schema_location_reachable(lint, request_ref, carrier_ref, documents, references):
            lint.fail(
                ACTION_REGISTRY,
                f"{where} carrier_schema_ref is not reachable from the canonical request schema",
            )
        resolved = _resolve_schema_node(lint, carrier_ref, references)
        if resolved is not None:
            carrier_path, node = resolved
            if not isinstance(node, dict) or node.get("type") != "array" or node.get("minItems") != 1:
                lint.fail(ACTION_REGISTRY, f"{where} carrier schema must be a non-empty array")
            else:
                item_ref = (node.get("items") or {}).get("$ref") if isinstance(node.get("items"), dict) else None
                if not isinstance(item_ref, str) or _normalize_ref(carrier_path, item_ref, references) != _normalize_ref(ACTION_REGISTRY, evidence_ref, references):
                    lint.fail(ACTION_REGISTRY, f"{where} items do not reference evidence_schema_ref")

    mls_routes = {
        f"ak.{side}.events.command.submit.v1": f"{side}_mls_commit_submission.approval_signatures"
        for side in ("self", "peer")
    }
    if block.get("event_carrier_by_ingress") != {"ak.mls.commit": mls_routes}:
        lint.fail(ACTION_REGISTRY, "MLS Commit must select its private approval carrier on both ingresses")
    for ingress, carrier_id in mls_routes.items():
        carrier = carrier_by_id.get(carrier_id, {})
        if (carrier.get("operation") != ingress or carrier.get("allowed_target_kinds") != ["event"]
                or carrier.get("carrier_class") != "event_submission"
                or carrier.get("carrier_schema_ref") != "schemas/mls-commit-submission.schema.json#/properties/approval_signatures"):
            lint.fail(ACTION_REGISTRY, f"{ingress} requires its private event-target MLS approval array")

    defaults_by_eligibility = block.get("default_carrier_by_eligibility_kind")
    if not isinstance(defaults_by_eligibility, dict) or set(defaults_by_eligibility) != {"event_submission_carrier"}:
        lint.fail(
            ACTION_REGISTRY,
            "default_carrier_by_eligibility_kind must contain only event_submission_carrier",
        )
        defaults_by_eligibility = {}
    for eligibility, carrier_id in defaults_by_eligibility.items():
        if carrier_id not in carrier_by_id:
            lint.fail(ACTION_REGISTRY, f"{eligibility} names unknown default carrier {carrier_id!r}")
        elif carrier_by_id[carrier_id].get("carrier_class") != "event_submission":
            lint.fail(ACTION_REGISTRY, f"{eligibility} default carrier must have class event_submission")

    action_rows = registry.get("actions")
    action_by_id = {
        row.get("action"): row
        for row in action_rows if isinstance(row, dict) and isinstance(row.get("action"), str)
    } if isinstance(action_rows, list) else {}
    overrides = block.get("action_overrides")
    override_by_action: dict[str, dict[str, Any]] = {}
    if not isinstance(overrides, list):
        lint.fail(ACTION_REGISTRY, "approval action_overrides must be an array")
        overrides = []
    for index, override in enumerate(overrides):
        if not isinstance(override, dict) or set(override) not in (
            {"action", "eligibility_kind", "carrier_id"},
            {"action", "eligibility_kind", "carrier_id", "approver_capability_action"},
        ):
            lint.fail(ACTION_REGISTRY, f"approval action_overrides[{index}] has an open or incomplete shape")
            continue
        action = override.get("action")
        required_qualification = "ak.realm.admin" if action in {
            "ak.applet.bot.provision", "ak.realm.ghost.create", "ak.applet.configure"
        } else None
        if override.get("approver_capability_action") != required_qualification:
            lint.fail(ACTION_REGISTRY, f"approval action override {action!r} has incorrect approver capability action")
        if action in override_by_action:
            lint.fail(ACTION_REGISTRY, f"duplicate approval action override for {action!r}")
        override_by_action[action] = override
        row = action_by_id.get(action)
        if row is None:
            lint.fail(ACTION_REGISTRY, f"approval action override names unknown action {action!r}")
            continue
        event_creation = action in {"ak.applet.bot.provision", "ak.realm.ghost.create"}
        expected_kind = "event_submission_carrier" if event_creation else "registered_operation_carrier"
        expected_class = "event_submission" if event_creation else "non_event_operation"
        if override.get("eligibility_kind") != expected_kind:
            lint.fail(ACTION_REGISTRY, f"approval action override {action!r} must select {expected_kind}")
        carrier = carrier_by_id.get(override.get("carrier_id"))
        if carrier is None:
            lint.fail(ACTION_REGISTRY, f"approval action override {action!r} names unknown carrier")
        elif carrier.get("carrier_class") != expected_class:
            lint.fail(ACTION_REGISTRY, f"approval action override {action!r} must name a {expected_class} carrier covering every target Event kind")
        if event_creation and (override.get("carrier_id") != "event_admission_submission.approval_signatures"
                               or row.get("target_event_kinds") != [
                                   "ak.realm.actor.create" if action == "ak.applet.bot.provision" else action
                               ]):
            lint.fail(ACTION_REGISTRY, f"approval action override {action!r} requires its exact creation Event carrier")
    for action in ("ak.applet.bot.provision", "ak.realm.ghost.create", "ak.applet.configure"):
        if action not in override_by_action:
            lint.fail(ACTION_REGISTRY, f"required approval qualification override missing for {action}")

    scoped_overrides = block.get("operation_action_overrides")
    expected_scoped = [{
        "action": "ak.realm.admin",
        "operation": "ak.self.applet.configuration.command.submit.v1",
        "eligibility_kind": "registered_operation_carrier",
        "carrier_id": "applet_configuration.approval_signatures",
        "approver_capability_action": "ak.realm.admin",
    }]
    if scoped_overrides != expected_scoped:
        lint.fail(ACTION_REGISTRY, "operation_action_overrides must preserve the exact Applet configuration scope-admin carrier; no global admin override")
    for override in scoped_overrides if isinstance(scoped_overrides, list) else []:
        if not isinstance(override, dict):
            continue
        carrier = carrier_by_id.get(override.get("carrier_id"), {})
        if carrier.get("operation") != override.get("operation") or override.get("action") not in action_by_id:
            lint.fail(ACTION_REGISTRY, "operation/action approval override does not resolve its exact reachable carrier")

    actor_private_kinds = {
        row["event_kind"] for row in events.get("event_kinds", [])
        if row.get("wire_scope") == "actor_private_event" and row.get("status") == "active"
    }
    private_eligibility = block.get("actor_private_event_eligibility")
    if private_eligibility != "ineligible_no_registered_carrier":
        lint.fail(ACTION_REGISTRY, "actor-private Event actions must have no approval carrier")

    for action, row in action_by_id.items():
        mapping_kind = row.get("event_mapping_kind")
        eligibility = defaults.get(mapping_kind)
        override = override_by_action.get(action)
        targets = row.get("target_event_kinds")
        if isinstance(targets, list) and targets and all(isinstance(kind, str) and kind in actor_private_kinds for kind in targets):
            if override is not None:
                lint.fail(ACTION_REGISTRY, f"actor-private action {action!r} must not override its approval carrier")
            eligibility = private_eligibility
        elif override is not None:
            eligibility = override.get("eligibility_kind")
        if eligibility not in ELIGIBILITY_KINDS:
            lint.fail(ACTION_REGISTRY, f"action {action!r} has no closed approval eligibility")
        if mapping_kind == "non_event_surface" and override is None and eligibility != "ineligible_no_registered_carrier":
            lint.fail(ACTION_REGISTRY, f"non-event action {action!r} is eligible without an explicit carrier override")
        if mapping_kind == "non_event_surface" and override is not None and eligibility != "registered_operation_carrier":
            lint.fail(ACTION_REGISTRY, f"non-event action {action!r} override is not carrier-backed")

    projection = schema.get("x-arkret-operation-target-carrier-operations")
    if not isinstance(projection, list) or set(projection) != operation_target_operations:
        lint.fail(
            APPROVAL_SCHEMA,
            "operation-target carrier operation projection does not equal the reachable carrier registry",
        )
    input_schema = ((schema.get("$defs") or {}).get("approval_signature_input") or {})
    all_of = input_schema.get("allOf") if isinstance(input_schema, dict) else None
    projected_enums = []
    if isinstance(all_of, list):
        for branch in all_of:
            try:
                if branch["if"]["properties"]["approval_target"]["properties"]["target_kind"]["const"] == "operation":
                    projected_enums.append(branch["then"]["properties"]["operation"]["enum"])
            except (KeyError, TypeError):
                continue
    if len(projected_enums) != 1 or not isinstance(projected_enums[0], list) or set(projected_enums[0]) != operation_target_operations:
        lint.fail(
            APPROVAL_SCHEMA,
            "operation approval_target branch must enumerate exactly the reachable carrier operations",
        )


# --- Consolidated from constraint_evaluation.py ---
"""Keep the core support floor and effect-aware constraint matrix aligned."""

import json

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from .core import ARTIFACTS, Lint, load_contract_json as load_json


def check_constraint_evaluation(lint: Lint) -> None:
    catalog_path = ARTIFACTS / "registry/contract-registry.json"
    catalog = load_json(lint, catalog_path)
    contract = catalog.get("capability_action_registry", {}).get("constraint_evaluation_contract", {})
    required = {
        "predicate_results": ["match", "no_match", "unknown"],
        "allow_satisfied_by": ["match"],
        "refusal_applies_on": ["match", "unknown"],
        "global_refusal_order": ["deny", "quarantine", "require_review"],
        "allow_within_grant": "all",
        "allow_across_grants": "any",
        "action_mismatch": "neutral_for_effect",
        "unknown_semantics": "unknown",
        "missing_verified_facts": "unknown",
        "support_evidence": ["positive_consumer", "refusal_boundaries", "unknown_boundaries"],
        "fixture_ref": "fixtures/constraint-evaluation-fixture.json",
    }
    for key, expected in required.items():
        if contract.get(key) != expected:
            lint.fail(catalog_path, f"constraint evaluation {key} must equal {expected!r}")
    profiles_path = ARTIFACTS / "profiles/conformance-profiles.json"
    core = load_json(lint, profiles_path).get("profile_requirements", {}).get("ak.profile.core_event_store.v1", {})
    if core.get("required_constraint_subkinds") != ["window", "session", "rate"]:
        lint.fail(profiles_path, "core must require temporal window/session and quota rate")
    if "constraint-evaluation-fixture.json" not in core.get("required_fixtures", []):
        lint.fail(profiles_path, "core must require the constraint evaluation fixture")
    fixture_path = ARTIFACTS / "fixtures/constraint-evaluation-fixture.json"
    fixture = load_json(lint, fixture_path)
    cases = fixture.get("schema_validation_cases", [])
    expected_groups = {
        "unknown_timezone": "unknown", "unsupported_frequency": "unknown",
        "dst_gap": "unknown", "dst_ambiguity": "unknown",
        "inside_window": "match", "outside_window": "no_match",
        "other_action": "not_applicable", "missing_target": "unknown",
        "missing_condition_facts": "unknown", "unsupported_extension": "unknown",
        "missing_session_facts": "unknown",
    }
    effects = {"allow": None, "deny": "Denied", "quarantine": "Quarantined", "require_review": "RequiresReview"}
    expected_names = {f"{group}_{effect}" for group in expected_groups for effect in effects}
    if {row.get("name") for row in cases} != expected_names or len(cases) != len(expected_names):
        lint.fail(fixture_path, "constraint matrix must cover each registered group and all four effects exactly once")

    def retrieve(uri):
        prefix = "https://arkret.org/v1/schemas/"
        if not uri.startswith(prefix) or "/" in uri[len(prefix):]:
            raise ValueError(f"unregistered schema reference: {uri}")
        return Resource.from_contents(json.loads((ARTIFACTS / "schemas" / uri[len(prefix):]).read_text(encoding="utf-8")))

    schema = load_json(lint, ARTIFACTS / "schemas/grant-constraint.schema.json")
    validator = Draft202012Validator(schema, registry=Registry(retrieve=retrieve))
    for row in cases:
        name = row.get("name", "")
        effect = row.get("instance", {}).get("effect")
        result = next((value for group, value in expected_groups.items() if name == f"{group}_{effect}"), None)
        if result is None or effect not in effects:
            continue
        refusal = effect != "allow" and result in ("match", "unknown")
        single = effects[effect] if refusal else (
            "Unsatisfied" if effect == "allow" and result not in ("match", "not_applicable") else "Allowed"
        )
        if (row.get("predicate_result"), row.get("expected_single_grant"), row.get("expected_with_unrestricted_grant")) != (
            result, single, effects[effect] if refusal else "Allowed"
        ):
            lint.fail(fixture_path, f"{name}: effect-aware verdict differs from the normative fold")
        if row.get("expect_valid") is not True or row.get("schema_ref") != "schemas/grant-constraint.schema.json":
            lint.fail(fixture_path, f"{name}: must validate a legal grant constraint")
        for error in validator.iter_errors(row.get("instance")):
            lint.fail(fixture_path, f"{name}: invalid constraint instance: {error.message}")


# --- Consolidated from key_backup_active_series_source_anchor.py ---
"""Close the canonical key-backup active-series source-anchor wire shape."""


from typing import Any

from .core import ARTIFACTS, SPEC_ROOT, Lint, load_contract_json as load_json


KEY_BACKUP_SCHEMA = ARTIFACTS / "schemas" / "key-backup.schema.json"
KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA = ARTIFACTS / "schemas" / "key-backup-active-series.schema.json"
KEYS_OPERATIONS_SCHEMA = ARTIFACTS / "schemas" / "keys-operations.schema.json"
EVENT_PAYLOAD_SCHEMA = ARTIFACTS / "schemas" / "event-payload.schema.json"
KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_CONTRACT_REGISTRY = ARTIFACTS / "registry" / "contract-registry.json"
KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_FIXTURE = ARTIFACTS / "fixtures" / "key-backup-fixture.json"
KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_KEY_MANAGEMENT_PROSE = SPEC_ROOT / "zh" / "identity" / "key-backup.md"
KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_DEVICE_LIFECYCLE_PROSE = SPEC_ROOT / "zh" / "crypto-media" / "device-trust-and-recovery.md"
KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_EVENT_KIND = "ak.key_backup.active_series"
KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_SCHEMA_ID = "ak.schema.key_backup_active_series.v1"


def _key_backup_active_series_source_anchor_fail(lint: Lint, path: Any, message: str) -> None:
    lint.fail(path, f"key-backup active-series source anchor: {message}")


def _key_backup_active_series_source_anchor_find(rows: Any, key: str, value: str) -> dict[str, Any] | None:
    if not isinstance(rows, list):
        return None
    return next((row for row in rows if isinstance(row, dict) and row.get(key) == value), None)


def _shape(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _shape(child) for key, child in value.items()
                if key != "description" and not key.startswith("x-")}
    if isinstance(value, list):
        return [_shape(child) for child in value]
    return value


def _scope_shape() -> dict[str, Any]:
    return {"oneOf": [
        {"type": "object", "required": ["kind", "realm_id"],
         "properties": {"kind": {"const": "realm"}, "realm_id": {"$ref": "./common-ids.schema.json#/$defs/realm_id"}},
         "additionalProperties": False},
    ]}


def check_key_backup_active_series_source_anchor(lint: Lint) -> None:
    key_backup = load_json(lint, KEY_BACKUP_SCHEMA)
    active_series = load_json(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA)
    keys_operations = load_json(lint, KEYS_OPERATIONS_SCHEMA)
    event_payload = load_json(lint, EVENT_PAYLOAD_SCHEMA)
    contract = load_json(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_CONTRACT_REGISTRY)
    fixture = load_json(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_FIXTURE)
    if not all(
        isinstance(value, dict)
        for value in (key_backup, active_series, keys_operations, event_payload, contract, fixture)
    ):
        return

    required = active_series.get("required")
    properties = active_series.get("properties")
    if not isinstance(required, list) or required.count("source_commit_ref") != 1:
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA, "PCR signed payload must require source_commit_ref exactly once")
    if (not isinstance(properties, dict)
            or properties.get("actor_id") != {"$ref": "./common-ids.schema.json#/$defs/account_actor"}
            or "device_authorize_event_id" not in properties.get("signature_proof", {}).get("required", [])
            or active_series.get("additionalProperties") is not False
            or set(properties) & {"effective_scope", "manager_ref", "recovery_ref", "recipient_ref"}):
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA, "PCR branch must retain Account and Device authority")
    if not isinstance(properties, dict) or properties.get("source_commit_ref", {}).get("$ref") != "./key-backup.schema.json#/properties/source_commit_ref":
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA, "signed payload must expose only the canonical source_commit_ref definition")
    if isinstance(properties, dict) and "source_ref" in properties:
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA, "legacy source_ref alias is forbidden")

    if 'source_commit_ref' in active_series.get('$defs', {}):
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA, 'duplicate source checkpoint definition is forbidden')
    anchor = key_backup.get('properties', {}).get('source_commit_ref', {})
    expected_fields = {"stream_commit_id", "device_generation"}
    if set(anchor.get("required", [])) != expected_fields:
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA, "source_commit_ref must require exactly stream_commit_id and device_generation")
    if set(anchor.get("properties", {})) != expected_fields:
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA, "source_commit_ref must define exactly two members and no CommittedEventRef mirror")
    if anchor.get("additionalProperties") is not False:
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA, "source_commit_ref must remain closed")
    anchor_properties = anchor.get("properties", {})
    if anchor_properties.get("stream_commit_id") != {
        "$ref": "./common-ids.schema.json#/$defs/stream_commit_id"
    }:
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA, "stream_commit_id must directly reuse the strong StreamCommitId definition")
    generation = anchor_properties.get("device_generation", {})
    if generation.get("$ref") != "./recovery-session.schema.json#/$defs/device_generation":
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA, "device_generation must reuse the positive PCR generation definition")

    payload_def = event_payload.get("$defs", {}).get("key_backup_active_series_payload", {})
    if payload_def.get("allOf") != [{"$ref": "./key-backup-active-series.schema.json"}]:
        _key_backup_active_series_source_anchor_fail(lint, EVENT_PAYLOAD_SCHEMA, "Event payload must directly reuse the standalone closed schema")

    event_registry = contract.get("event_kind_registry", {})
    event_row = _key_backup_active_series_source_anchor_find(event_registry.get("event_kinds"), "event_kind", KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_EVENT_KIND)
    if not isinstance(event_row, dict):
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_CONTRACT_REGISTRY, "event-kind row is missing")
    else:
        if event_row.get("payload_schema_ref") != "schemas/event-payload.schema.json#/$defs/key_backup_active_series_payload":
            _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_CONTRACT_REGISTRY, "event-kind payload schema ref is missing or wrong")
        contract_text = f"{event_row.get('payload', '')} {event_row.get('state_writes', '')}"
        for marker in ("source_commit_ref", "stream_commit_id", "device_generation"):
            if marker not in contract_text:
                _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_CONTRACT_REGISTRY, f"event contract does not pin {marker}")
        if "source_ref" not in contract_text or "CommittedEventRef" not in contract_text:
            _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_CONTRACT_REGISTRY, "event contract must explicitly forbid the legacy alias and full committed-event shape")

    schema_registry = contract.get("schema_registry", {})
    schema_row = _key_backup_active_series_source_anchor_find(schema_registry.get("schemas"), "schema", KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_SCHEMA_ID)
    if not isinstance(schema_row, dict) or "source_commit_ref" not in str(schema_row.get("description", "")):
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_CONTRACT_REGISTRY, "schema row must name the sole canonical source anchor")

    definitions = keys_operations.get("$defs", {})
    union = definitions.get("keys_backups_list_response_body", {}).get("oneOf", [])
    expected_refs = {"#/$defs/keys_backups_page", "#/$defs/sidecar_backup_series_context_response_body", "#/$defs/sidecar_capture_series_context_response_body"}
    if (not isinstance(union, list) or len(union) != len(expected_refs)
            or any(not isinstance(item, dict) or set(item) != {"$ref"} for item in union)
            or {item.get("$ref") for item in union if isinstance(item, dict)} != expected_refs):
        _key_backup_active_series_source_anchor_fail(lint, KEYS_OPERATIONS_SCHEMA, "Station list response projection must be the closed role-specific union including Sidecar first-use preparation")
    projection = definitions.get("backup_active_series_state", {})
    projection_required = set(projection.get("required", []))
    projection_properties = projection.get("properties", {})
    if "authority_commit_id" not in projection_required or "source_commit_ref" in projection_required:
        _key_backup_active_series_source_anchor_fail(lint, KEYS_OPERATIONS_SCHEMA, "Station projection provenance must remain authority_commit_id")
    if set(projection_properties) & {"source_commit_ref", "source_ref"}:
        _key_backup_active_series_source_anchor_fail(lint, KEYS_OPERATIONS_SCHEMA, "Station projection must not alias the signed payload source anchor")
    if projection_properties.get("authority_commit_id") != {
        "$ref": "./common-ids.schema.json#/$defs/stream_commit_id"
    }:
        _key_backup_active_series_source_anchor_fail(lint, KEYS_OPERATIONS_SCHEMA, "projection authority_commit_id must remain a strong StreamCommitId")
    if (projection_required != {"account_id", "control_realm_id", "authority_commit_id", "secret_storage"}
            or set(projection_properties) != projection_required or projection.get("additionalProperties") is not False):
        _key_backup_active_series_source_anchor_fail(lint, KEYS_OPERATIONS_SCHEMA, "PCR Station projection must retain its exact closed fields")

    required_cases = {
        "key_backup_active_series_canonical_source_commit_ref_valid",
        "key_backup_active_series_source_ref_alias_rejected",
        "key_backup_active_series_full_committed_event_ref_rejected",
        "key_backup_active_series_missing_stream_commit_id_rejected",
        "key_backup_active_series_missing_device_generation_rejected",
    }
    cases = fixture.get("schema_validation_cases")
    case_names = {case.get("name") for case in cases or [] if isinstance(case, dict)}
    missing_cases = sorted(required_cases - case_names)
    if missing_cases:
        _key_backup_active_series_source_anchor_fail(lint, KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_FIXTURE, f"schema fixture omits canonical/negative cases {missing_cases}")

    prose_markers = {
        KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_KEY_MANAGEMENT_PROSE: (
            "来源锚只有一个 canonical wire 形状",
            "payload 不携 `source_ref`",
            "response DTO 的 `authority_commit_id`",
        ),
        KEY_BACKUP_ACTIVE_SERIES_SOURCE_ANCHOR_DEVICE_LIFECYCLE_PROSE: (
            "唯一顶层名是 `source_commit_ref`",
            "完整 `CommittedEventRef` 都不是 v1 wire",
        ),
    }
    for path, markers in prose_markers.items():
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
        for marker in markers:
            if marker not in text:
                _key_backup_active_series_source_anchor_fail(lint, path, f"normative prose is missing {marker!r}")


# --- Consolidated from key_backup_envelope_source_anchor.py ---
"""Close the key-backup envelope source anchor and successor authoring contract."""


from typing import Any

from .core import ARTIFACTS, SPEC_ROOT, Lint, load_contract_json as load_json


ENVELOPE_SCHEMA = ARTIFACTS / "schemas" / "key-backup.schema.json"
KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA = ARTIFACTS / "schemas" / "key-backup-active-series.schema.json"
KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY = ARTIFACTS / "registry" / "contract-registry.json"
KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_FIXTURE = ARTIFACTS / "fixtures" / "key-backup-fixture.json"
KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_KEY_MANAGEMENT_PROSE = SPEC_ROOT / "zh" / "identity" / "key-backup.md"
KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_DEVICE_LIFECYCLE_PROSE = SPEC_ROOT / "zh" / "crypto-media" / "device-trust-and-recovery.md"
KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_SCHEMA_ID = "ak.schema.key_backup.v1"


def _key_backup_envelope_source_anchor_fail(lint: Lint, path: Any, message: str) -> None:
    lint.fail(path, f"key-backup envelope source anchor: {message}")


def _key_backup_envelope_source_anchor_find(rows: Any, key: str, value: str) -> dict[str, Any] | None:
    if not isinstance(rows, list):
        return None
    return next((row for row in rows if isinstance(row, dict) and row.get(key) == value), None)


def _source_shape(schema: dict[str, Any]) -> dict[str, Any]:
    return schema.get("properties", {}).get("source_commit_ref", {})


def _predecessor_rules_closed(schema: dict[str, Any]) -> bool:
    rules = schema.get("allOf")
    if not isinstance(rules, list):
        return False
    genesis = any(
        rule.get("if", {}).get("properties", {}).get("series_sequence", {}).get("const") == 0
        and {
            tuple(branch.get("not", {}).get("required", []))
            for branch in rule.get("then", {}).get("allOf", [])
            if isinstance(branch, dict)
        }
        == {("supersedes_id",), ("supersedes_digest",)}
        for rule in rules
        if isinstance(rule, dict)
    )
    successor = any(
        rule.get("if", {}).get("properties", {}).get("series_sequence", {}).get("minimum") == 1
        and set(rule.get("then", {}).get("required", []))
        == {"supersedes_id", "supersedes_digest"}
        for rule in rules
        if isinstance(rule, dict)
    )
    return genesis and successor


def check_key_backup_envelope_source_anchor(lint: Lint) -> None:
    envelope = load_json(lint, ENVELOPE_SCHEMA)
    active_series = load_json(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA)
    contract = load_json(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY)
    fixture = load_json(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_FIXTURE)
    if not all(isinstance(value, dict) for value in (envelope, active_series, contract, fixture)):
        return

    properties = envelope.get("properties")
    required = envelope.get("required")
    if not isinstance(properties, dict) or "source_commit_ref" not in properties:
        _key_backup_envelope_source_anchor_fail(lint, ENVELOPE_SCHEMA, "source_commit_ref property is missing")
        return
    if "source_ref" in properties:
        _key_backup_envelope_source_anchor_fail(lint, ENVELOPE_SCHEMA, "legacy source_ref alias is forbidden")
    if isinstance(required, list) and "source_commit_ref" in required:
        _key_backup_envelope_source_anchor_fail(lint, ENVELOPE_SCHEMA, "source_commit_ref must remain optional")
    if envelope.get("additionalProperties") is not False:
        _key_backup_envelope_source_anchor_fail(lint, ENVELOPE_SCHEMA, "envelope must reject unregistered top-level aliases")

    expected_fields = {"stream_commit_id", "device_generation"}
    anchor = _source_shape(envelope)
    if set(anchor.get("required", [])) != expected_fields:
        _key_backup_envelope_source_anchor_fail(lint, ENVELOPE_SCHEMA, "source_commit_ref must require exactly two canonical members")
    if set(anchor.get("properties", {})) != expected_fields:
        _key_backup_envelope_source_anchor_fail(lint, ENVELOPE_SCHEMA, "source_commit_ref must define exactly two members and no CommittedEventRef mirror")
    if anchor.get("additionalProperties") is not False:
        _key_backup_envelope_source_anchor_fail(lint, ENVELOPE_SCHEMA, "source_commit_ref must remain closed")
    anchor_properties = anchor.get("properties", {})
    if anchor_properties.get("stream_commit_id") != {
        "$ref": "./common-ids.schema.json#/$defs/stream_commit_id"
    }:
        _key_backup_envelope_source_anchor_fail(lint, ENVELOPE_SCHEMA, "stream_commit_id must directly reuse the strong StreamCommitId definition")
    generation = anchor_properties.get("device_generation", {})
    if generation.get("$ref") != "./recovery-session.schema.json#/$defs/device_generation":
        _key_backup_envelope_source_anchor_fail(lint, ENVELOPE_SCHEMA, "device_generation must reuse the positive integer PCR generation definition")

    if _source_shape(active_series).get('$ref') != './key-backup.schema.json#/properties/source_commit_ref':
        _key_backup_envelope_source_anchor_fail(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_ACTIVE_SERIES_SCHEMA, 'active-series and envelope source anchors must have the same closed typed shape through the canonical reference')

    if not _predecessor_rules_closed(envelope):
        _key_backup_envelope_source_anchor_fail(lint, ENVELOPE_SCHEMA, "genesis/successor predecessor rules must remain independent and structurally closed")

    schema_row = _key_backup_envelope_source_anchor_find(
        contract.get("schema_registry", {}).get("schemas"),
        "schema",
        KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_SCHEMA_ID,
    )
    if not isinstance(schema_row, dict):
        _key_backup_envelope_source_anchor_fail(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY, "canonical schema row is missing")
    else:
        authoring = schema_row.get("authoring_contract")
        if not isinstance(authoring, dict):
            _key_backup_envelope_source_anchor_fail(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY, "structured authoring_contract is missing")
        else:
            if authoring.get("canonical_source_field") != "source_commit_ref" or authoring.get("presence") != "optional":
                _key_backup_envelope_source_anchor_fail(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY, "authoring contract must select optional source_commit_ref")
            builder = authoring.get("successor_builder_input", {})
            if builder.get("kind") != "typed_value" or builder.get("type_name") != "KeyBackupSourceCommitRef":
                _key_backup_envelope_source_anchor_fail(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY, "successor builder must accept the canonical typed value")
            if set(builder.get("required_members", [])) != expected_fields:
                _key_backup_envelope_source_anchor_fail(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY, "successor builder typed value must require both canonical members")
            if builder.get("member_types") != {
                "stream_commit_id": "StreamCommitId",
                "device_generation": "u64_positive_integer",
            }:
                _key_backup_envelope_source_anchor_fail(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY, "successor builder member types must remain strong and exact")
            forbidden = set(builder.get("forbidden_inputs", []))
            expected_forbidden = {
                "source_ref",
                "CommittedEventRef",
                "string_device_generation",
                "seal",
                "frontier_surrogate",
            }
            if forbidden != expected_forbidden:
                _key_backup_envelope_source_anchor_fail(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY, "successor builder forbidden-input set is incomplete")
            signing = authoring.get("signature_transcription", {})
            if signing.get("projection") != "envelope_without_signature_proof.signature" or signing.get("present_source_commit_ref_is_authenticated") is not True:
                _key_backup_envelope_source_anchor_fail(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY, "signature transcription must exclude only signature_proof.signature and authenticate present source_commit_ref")
            if signing.get("post_signature_alias_rewrite") != "forbidden":
                _key_backup_envelope_source_anchor_fail(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY, "post-signature alias rewriting must be forbidden")
            predecessor = authoring.get("predecessor_chain", {})
            if predecessor.get("independent_from_source_commit_ref") is not True:
                _key_backup_envelope_source_anchor_fail(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_CONTRACT_REGISTRY, "predecessor chain must remain independent of the source checkpoint")

    required_cases = {
        "key_backup_envelope_canonical_source_commit_ref_successor_valid",
        "key_backup_envelope_source_commit_ref_omitted_valid",
        "key_backup_envelope_source_ref_alias_rejected",
        "key_backup_envelope_full_committed_event_ref_rejected",
        "key_backup_envelope_string_generation_rejected",
        "key_backup_envelope_missing_stream_commit_id_rejected",
        "key_backup_envelope_missing_device_generation_rejected",
        "key_backup_envelope_source_anchor_cannot_replace_predecessor_rejected",
    }
    cases = fixture.get("schema_validation_cases")
    case_names = {case.get("name") for case in cases or [] if isinstance(case, dict)}
    missing_cases = sorted(required_cases - case_names)
    if missing_cases:
        _key_backup_envelope_source_anchor_fail(lint, KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_FIXTURE, f"schema fixture omits envelope canonical/negative cases {missing_cases}")

    prose_markers = {
        KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_KEY_MANAGEMENT_PROSE: (
            "KeyBackupSourceCommitRef{stream_commit_id: StreamCommitId, device_generation: u64}",
            "验签后改名、兼容别名或双读均被禁止",
            "来源锚不能替代、推导或合并这组 predecessor/CAS 字段",
        ),
        KEY_BACKUP_ENVELOPE_SOURCE_ANCHOR_DEVICE_LIFECYCLE_PROSE: (
            "envelope builder 只接受等价于 `KeyBackupSourceCommitRef",
            "它与 `series_sequence + supersedes_id + supersedes_digest` predecessor/CAS 链彼此独立",
        ),
    }
    for path, markers in prose_markers.items():
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
        for marker in markers:
            if marker not in text:
                _key_backup_envelope_source_anchor_fail(lint, path, f"normative prose is missing {marker!r}")


# --- Consolidated from owned_agent_authority.py ---
"""Check explicit owned-Agent authority, current ceilings and management gates."""
import json
from .core import ARTIFACTS, Lint, load_contract_json as load_json, schema_validator

OWNED_AGENT_AUTHORITY_INVARIANTS = {
    'default_self_service': True, 'explicit_confirmation': True,
    'all_grant_paths_current_controller_ceiling': True, 'current_management_gate': True,
    'agent_policy_payload_exact_cas': True,
    'parent_quota_shared_atomic': True, 'full_actor_identity': True, 'terminal_source': True,
    'issuer_revoke_without_capability': True, 'ineffective_exact_revision_read': True,
    'read_delivery_material_current_gate': True, 'global_cross_grant_deny': True,
    'source_controller_is_not_agent': True,
    'regrant_to_arbitrary_subject': False, 'revoked_record_auto_restores': False,
    'join_ban_stops_existing': False, 'management_allow_grants_authority': False,
    'unknown_means_no_ban': False, 'controller_private_selection_disclosed': False,
}

OPERATIONS = ['join', 'authorize', 'execute', 'read', 'deliver', 'publish', 'serve']
SUPPORTED = ['ak.call.join', 'ak.call.record', 'ak.call.screen_share',
             'ak.call.signal.send', 'ak.call.transcribe', 'ak.event.read', 'ak.message.create', 'ak.message.redact.own',
             'ak.message.revise.own', 'ak.object.read', 'ak.object.read_content',
             'ak.object.read_history', 'ak.object.read_metadata', 'ak.reaction.add',
             'ak.reaction.remove', 'ak.strand.read']


def management_effect(case):
    """The fixture represents already priority-resolved policy documents."""
    effects = []
    for rule in case.get('management_rules', []):
        if case['operation'] not in rule['operations']:
            continue
        target = rule['target']
        if target['kind'] == 'controller' and target['account_id'] != case['controller_account_id']:
            continue
        if target['kind'] == 'agent' and target['account_id'] != case['agent_account_id']:
            continue
        if rule.get('actions') and case['action'] not in rule['actions']:
            continue
        effects.append(rule['effect'])
    for effect in ('deny', 'quarantine', 'require_review'):
        if effect in effects:
            return effect
    return 'allow'


def owned_agent_authority_decide(case, contract):
    if case.get('accepted_identity') is True:
        return 'reuse_accepted'
    if case.get('signing_eligible') is not True or case.get('exact_account_binding') is not True:
        return 'deny'
    if case['operation'] == 'revoke':
        return 'allow' if all(case.get(k) is True for k in (
            'owned_source', 'original_issuer', 'target_present', 'exact_revision',
        )) else 'deny'
    if case.get('current_evidence') is not True or case.get('management_evidence') is not True:
        return 'pending'
    if case['operation'] == 'authorize' and (
        case['action'] not in contract['supported_actions']
        or case.get('explicit_confirmation') is not True
        or case.get('terminal_source') is not True
        or case.get('controller_is_agent') is True
    ):
        return 'deny'
    effect = management_effect(case)
    if effect != 'allow':
        return effect
    if case['operation'] == 'join':
        return 'allow' if all(case.get(k) is True for k in (
            'controller_join_active', 'agent_binding_valid', 'agent_action_gates',
        )) else 'deny'
    if not all(case.get(k) is True for k in (
        'controller_join_active', 'agent_binding_valid', 'controller_permission',
        'whole_allow_path', 'identity_conditions_preserved', 'scope_within_confirmation',
        'global_key_ceiling', 'agent_action_gates', 'parent_quota_available',
    )) or case.get('matched_global_deny') is True:
        return 'deny'
    if case['operation'] != 'join' and case.get('grant_terminal') is True:
        return 'deny'
    return 'allow'


def check_owned_agent_authority(lint: Lint) -> None:
    path = ARTIFACTS / 'registry/owned-agent-authority-registry.json'
    contract = load_json(lint, path)
    if contract.get('invariants') != OWNED_AGENT_AUTHORITY_INVARIANTS or contract.get('supported_actions') != SUPPORTED:
        lint.fail(path, 'owned Agent current authority, terminal source, quota and management invariants drift')
    if contract.get('management_operations') != OPERATIONS:
        lint.fail(path, 'Agent management operations must separate join, authorize, execute, read and deliver')
    catalog = load_json(lint, ARTIFACTS / 'registry/contract-registry.json')
    rows = {r['event_kind']: r for r in catalog['event_kind_registry']['event_kinds']}
    for kind in ('ak.capability.grant', 'ak.capability.revoke'):
        if rows[kind].get('admission') != 'capability_or_owned_agent':
            lint.fail(path, f'{kind} loses the owned Agent source or issuer-only withdrawal branch')
    grant = load_json(lint, ARTIFACTS / 'schemas/capability-grant.schema.json')
    payload = load_json(lint, ARTIFACTS / 'schemas/event-payload.schema.json')['$defs']['policy_set_state_payload']
    if payload.get('then') != {'required': ['expected_commit_id']} or payload.get('else') != {'not': {'required': ['expected_commit_id']}}:
        lint.fail(path, 'Agent Policy CAS must be required in its payload and forbidden for other families')
    condition = payload.get('if', {}).get('properties', {}).get('value', {})
    if condition.get('properties') != {'schema': {'const': 'ak.schema.policy.v1'}, 'policy_kind': {'enum': ['agent', 'applet']}} or set(condition.get('required', [])) != {'schema', 'policy_kind'}:
        lint.fail(path, 'Agent Policy CAS family discriminator drift')
    if payload.get('properties', {}).get('expected_commit_id', {}).get('oneOf') != [{'type': 'null'}, {'$ref': './common-ids.schema.json#/$defs/stream_commit_id'}]:
        lint.fail(path, 'Agent Policy CAS must use the nullable exact Commit ID')
    ref = grant['$defs']['owned_agent_authority_ref']
    fields = {'kind', 'realm_id', 'controller_account_id', 'controller_join_event_id', 'agent_join_event_id'}
    if set(ref.get('required', [])) != fields or set(ref['properties']) != fields or ref.get('additionalProperties') is not False:
        lint.fail(path, 'owned Agent ref must pin exact accounts and both membership generations, not a current snapshot')
    fixture_path = ARTIFACTS / 'fixtures/agent-participation-fixture.json'
    fixture = load_json(lint, fixture_path)['owned_agent_authority_contract']
    cases = fixture.get('cases', [])
    required_names = set(fixture.get('required_case_names', []))
    mandatory = {
        'ordinary_member_no_grant_action', 'original_issuer_no_revoke_action',
        'revoke_after_leave_offline', 'revoked_record_does_not_restore',
        'new_confirmation_after_revoke', 'independent_agent_grant_parent_zero',
        'controller_ban_future_agent', 'join_ban_keeps_existing',
        'read_ban_existing_subscription', 'wrong_station_controller',
        'global_deny_other_parent', 'no_cross_grant_splice', 'own_message_wrong_author',
        'accepted_retry_after_revoke', 'unaccepted_retry_after_revoke',
        'owner_transfer_parent_zero', 'unknown_remote_delivery',
    }
    names = [c.get('case_id') for c in cases]
    if len(names) != len(set(names)) or set(names) != required_names or not mandatory <= required_names or len(names) < 50:
        lint.fail(fixture_path, 'owned Agent authority matrix omits a required source, revocation, read or management boundary')
    for case in cases:
        if case.get('expected') != owned_agent_authority_decide(case, contract):
            lint.fail(fixture_path, f"owned Agent case {case['case_id']} decision drift")
    cas_cases = {
        'agent_policy_first_write_null', 'agent_policy_update_exact_revision',
        'agent_policy_missing_revision', 'agent_policy_malformed_revision',
        'non_agent_policy_revision_forbidden', 'non_agent_policy_revision_omitted',
    }
    if not cas_cases <= {item['case_id'] for item in fixture['schema_cases']}:
        lint.fail(fixture_path, 'Agent Policy CAS schema coverage is incomplete')
    for item in fixture['schema_cases']:
        validator = schema_validator(ARTIFACTS / item['schema_file'], item['fragment'])
        valid = not list(validator.iter_errors(json.loads(item['canonical_json'])))
        if valid is not item['valid']:
            lint.fail(fixture_path, f"owned Agent schema case {item['case_id']} expected {item['valid']}, got {valid}")
    quota = fixture['quota_sequence']
    counts, identities, verdicts = {}, set(), []
    for request in quota['requests']:
        key = (request['parent_grant'], request['controller_account'], request['window'])
        identity = request['event_id']
        if identity in identities:
            verdicts.append('reuse_accepted')
        elif counts.get(key, 0) >= quota['limit']:
            verdicts.append('deny')
        else:
            identities.add(identity)
            counts[key] = counts.get(key, 0) + 1
            verdicts.append('allow')
    if verdicts != quota['expected'] or len(counts) != 1:
        lint.fail(fixture_path, 'parent quota must share its original counter across controller and Agents, including retries')


# --- Consolidated from push_target_boundary.py ---
"""Push HMAC known answers and removal of public derivation claims."""


import base64
import hashlib
import hmac

from .core import ARTIFACTS, Lint, canonical_json, load_contract_json as load_json, schema_validator

PUSH_TARGET_BOUNDARY_FIXTURE = ARTIFACTS / "fixtures/push-target-boundary-fixture.json"
PUSH_NOTIFY_OUTCOME_FIXTURE = ARTIFACTS / "fixtures/push-notify-outcome-fixture.json"
DESCRIBE = ARTIFACTS / "schemas/service-describe.schema.json"
PUSH_TARGET_BOUNDARY_FIELDS = {"account_id", "device_id", "push_route", "salt_epoch_id"}
CASES = {"base", "same_context_replay", "other_principal", "other_station", "other_device", "other_gateway", "other_channel", "other_epoch", "other_secret"}


def check_push_target_boundary(lint: Lint) -> None:
    data = load_json(lint, PUSH_TARGET_BOUNDARY_FIXTURE)
    describe = load_json(lint, DESCRIBE)
    if not isinstance(data, dict) or not isinstance(describe, dict):
        return
    try:
        if "privacy_derivation" in describe["properties"] or "privacy_derivation" in str(describe.get("allOf", [])):
            raise ValueError("Describe must not restore retired derivation claims")
        if describe["additionalProperties"] is not False:
            raise ValueError("Describe must remain closed")
        target_validator = schema_validator(ARTIFACTS / "schemas/common-ids.schema.json", "#/$defs/push_target_id")
        account_validator = schema_validator(ARTIFACTS / "schemas/common-ids.schema.json", "#/$defs/account_id")
        cases = data["derivations"]
        if {row["name"] for row in cases} != CASES or len(cases) != len(CASES):
            raise ValueError("missing or duplicate HMAC context probes")
        targets = {}
        for row in cases:
            context = row["context"]
            if set(context) != PUSH_TARGET_BOUNDARY_FIELDS or list(account_validator.iter_errors(context["account_id"])):
                raise ValueError("HMAC input must bind the complete closed AccountId and route context")
            encoded = canonical_json(context)
            if encoded != row["expected_canonical_input"]:
                raise ValueError("canonical HMAC input mismatch: " + row["name"])
            key = bytes.fromhex(row["test_secret_hex"])
            if len(key) != 32:
                raise ValueError("test secret must have 32 octets")
            tag = hmac.new(key, encoded.encode(), hashlib.sha256).digest()
            target = "ak:pseudonym:push:" + base64.urlsafe_b64encode(tag).decode().rstrip("=")
            if target != row["expected_push_target_id"] or list(target_validator.iter_errors(target)):
                raise ValueError("full-length HMAC target mismatch: " + row["name"])
            targets[row["name"]] = target
        if targets["base"] != targets["same_context_replay"]:
            raise ValueError("same context must derive the same target")
        if len(set(targets.values())) != len(CASES) - 1:
            raise ValueError("changed context test cases must derive distinct targets")
        probes = data["schema_validation_cases"]
        names = {kind + suffix for kind in ("station", "push_gateway") for suffix in ("_without_derivation", "_derivation_claim_rejected")}
        if {row["name"] for row in probes} != names or len(probes) != len(names):
            raise ValueError("missing or duplicate role-scoped Describe probes")
        validator = schema_validator(DESCRIBE, "#")
        for row in probes:
            if (not list(validator.iter_errors(row["instance"]))) != row["expect_valid"]:
                raise ValueError("Describe schema probe mismatch: " + row["name"])
    except (KeyError, TypeError, ValueError) as exc:
        lint.fail(PUSH_TARGET_BOUNDARY_FIXTURE, str(exc))
        return

    # Only these single-device probes claim actual HMAC routing. Resolve their
    # pointers against the same derivations whose known answers we recomputed.
    outcome = load_json(lint, PUSH_NOTIFY_OUTCOME_FIXTURE)
    try:
        push_ops = ARTIFACTS / "schemas/push-operations.schema.json"
        request_validator = schema_validator(push_ops, "#/$defs/push_notify_request_body")
        response_validator = schema_validator(push_ops, "#/$defs/push_notify_response_body")
        routes = outcome["device_route_cases"]
        required = {
            "device_route_cases_first_target_bound": ("base", "accepted"),
            "device_route_cases_alternate_target_bound": ("other_device", "duplicate"),
        }
        route_fields = {
            "case_id",
            "derivation",
            "active_registration",
            "idempotency_key",
            "request",
            "first_response",
            "exact_retry_response",
            "additional_takeovers",
        }
        if len(routes) != len(required) or {row["case_id"] for row in routes} != set(required):
            raise ValueError("missing or duplicate device route probes")
        refs = {row["name"]: f"{PUSH_TARGET_BOUNDARY_FIXTURE.name}#/derivations/{i}"
                for i, row in enumerate(cases)}
        handles = set()
        keys = set()
        for route in routes:
            if set(route) != route_fields:
                raise ValueError("device route probe has unexpected or missing fields")
            name, expected_status = required[route["case_id"]]
            if route["derivation"] != refs[name]:
                raise ValueError(f"{name}: incorrect device target derivation reference")
            active = route["active_registration"]
            if set(active) != {"push_registration_handle", "push_target_id"}:
                raise ValueError(f"{name}: active_registration must be closed")
            if list(request_validator.iter_errors(route["request"])):
                raise ValueError(f"{name}: request failed push_notify_request_body schema")
            for resp_field in ("first_response", "exact_retry_response"):
                if list(response_validator.iter_errors(route[resp_field])):
                    raise ValueError(f"{name}: {resp_field} failed push_notify_response_body schema")
            for field in ("active_registration", "request", "first_response", "exact_retry_response"):
                if route[field]["push_target_id"] != targets[name]:
                    raise ValueError(f"{name}: {field} does not match the derived HMAC target")
            handle = active["push_registration_handle"]
            key = route["idempotency_key"]
            if not isinstance(key, str) or not key.strip() or key in keys or handle in handles:
                raise ValueError(f"{name}: device route handle and idempotency_key must be distinct")
            handles.add(handle)
            keys.add(key)
            for group in (route["request"]["devices"], route["first_response"]["outcomes"]):
                if [item["push_registration_handle"] for item in group] != [handle]:
                    raise ValueError(f"{name}: expected exactly the registered device handle")
            if route["first_response"]["outcomes"][0].get("gateway_status") != expected_status:
                raise ValueError(f"{name}: unexpected first_response gateway_status")
            if route["exact_retry_response"] != route["first_response"] or route["additional_takeovers"] != 0:
                raise ValueError(f"{name}: exact retry must preserve the outcome without another takeover")
    except (KeyError, TypeError, ValueError) as exc:
        lint.fail(PUSH_NOTIFY_OUTCOME_FIXTURE, str(exc))


# --- Consolidated from session_budget.py ---
"""Execute abstract session-budget conformance cases, not production authority proofs."""


import copy
import re
from datetime import datetime, timedelta

from .core import ARTIFACTS, SPEC_ROOT, Lint, load_contract_json as load_json, read_text, schema_validator

SESSION_BUDGET_FIXTURE = ARTIFACTS / 'fixtures/temporal-session-budget-fixture.json'
CATALOG = ARTIFACTS / 'registry/contract-registry.json'
SESSION_BUDGET_SCHEMA = ARTIFACTS / 'schemas/grant-constraint.schema.json'
SESSION_BUDGET_FIELDS = ('max_duration_ms', 'max_session_duration_ms')
MAX_SAFE_INTEGER = 9007199254740991
PREDICATE_CASES = {
    'grant_valid',
    'grant_boundary',
    'grant_after_boundary',
    'grant_original_not_event_time',
    'grant_not_first_use',
    'grant_not_before_does_not_reset',
    'session_valid',
    'session_boundary',
    'refresh_keeps_start',
    'reconnect_keeps_start',
    'restart_keeps_start',
    'new_authenticated_session',
    'all_budgets_valid',
    'earliest_grant_deadline',
    'earliest_session_deadline',
    'missing_grant_facts',
    'wrong_grant_source',
    'missing_session_facts',
    'unverified_session_facts',
    'wrong_audience',
    'wrong_issuer',
    'wrong_lineage',
    'wrong_account',
    'wrong_station',
    'wrong_device',
    'wrong_generation',
    'agent_valid',
    'wrong_agent_key',
    'sessionless_session_neutral',
    'sessionless_grant_still_valid',
    'sessionless_grant_expired',
    'missing_branch_not_sessionless',
    'unknown_branch_not_sessionless',
    'clock_untrusted',
    'clock_overlap',
    'clock_range_inside',
    'clock_range_after',
    'future_session_start',
    'fixed_elapsed_30_days_not_clamped',
    'fixed_elapsed_365_days_boundary',
    'fixed_elapsed_millisecond_precision',
    'elapsed_across_dst',
    'zero_budget',
    'duration_overflow',
    'known_expired_and_missing_session',
    'session_revoked',
    'session_terminal',
    'grant_revoked',
    'action_mismatch',
}
LIFECYCLE_CASES = {
    'refresh',
    'restart_preserves',
    'restart_missing_state',
    'revoke_then_check',
    'terminal_then_refresh',
    'new_session_after_auth',
    'new_session_after_expiry',
    'new_session_without_auth',
    'same_lineage_reissue',
    'local_grant_failure_not_logout',
    'absolute_expiry',
    'clock_rollback',
    'untrusted_clock',
}
SCHEMA_CASES = {
    'duration_normal_ms',
    'duration_zero_ms',
    'duration_max_safe_integer_ms',
    'duration_above_max_safe_integer_ms',
    'duration_negative_ms',
    'duration_fraction_ms',
    'duration_iso_empty_p',
    'duration_iso_empty_pt',
    'duration_iso_month',
    'duration_iso_year',
    'duration_iso_seconds_string',
    'duration_compact_string',
}
EFFECTS = {'allow': None, 'deny': 'Denied', 'quarantine': 'Quarantined', 'require_review': 'RequiresReview'}


def instant(value):
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z', value):
        raise ValueError('noncanonical verification timestamp')
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def add_duration(anchor, duration_ms):
    if isinstance(duration_ms, bool) or not isinstance(duration_ms, int):
        raise ValueError('invalid budget duration')
    if duration_ms < 0 or duration_ms > MAX_SAFE_INTEGER:
        raise ValueError('budget duration out of bounds')
    return anchor + timedelta(milliseconds=duration_ms)


def and3(values):
    return 'no_match' if 'no_match' in values else 'unknown' if 'unknown' in values else 'match'


def issuer_clock(*, sample=None, synchronized=None):
    """Bound the issuer clock using verified millisecond observations only."""
    ranges = []
    try:
        if sample is not None:
            evaluated, rtt, age, ppm, error = sample
            if any(type(x) is not int or x < 0 for x in (rtt, age, ppm, error)) or ppm > 1_000_000:
                return {'trusted': False}
            base = instant(evaluated)
            low = age * (1_000_000 - ppm) // 1_000_000 - error
            high = ((rtt + age) * (1_000_000 + ppm) + 999_999) // 1_000_000 + error
            ranges.append((base + timedelta(milliseconds=low), base + timedelta(milliseconds=high)))
        if synchronized is not None:
            verified_at, uncertainty = synchronized
            if type(uncertainty) is not int or uncertainty < 0:
                return {'trusted': False}
            base, error = instant(verified_at), timedelta(milliseconds=uncertainty)
            ranges.append((base - error, base + error))
        if not ranges:
            return {'trusted': False}
        earliest = max(x[0] for x in ranges)
        latest = min(x[1] for x in ranges)
        if earliest > latest:
            return {'trusted': False}
        return {
            'trusted': True,
            'earliest': earliest.isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
            'latest': latest.isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
        }
    except (TypeError, ValueError, OverflowError):
        return {'trusted': False}


def interval(anchor, duration, clock):
    try:
        if clock.get('trusted') is not True:
            return 'unknown'
        start, low, high = instant(anchor), instant(clock['earliest']), instant(clock['latest'])
        deadline = add_duration(start, duration)
        if low > high or low < start:
            return 'unknown'
        return 'match' if high < deadline else 'no_match' if low >= deadline else 'unknown'
    except (KeyError, TypeError, ValueError, OverflowError):
        return 'unknown'


def predicate(case):
    constraint, context, facts = case['constraint'], case['context'], case['facts']
    if constraint.get('applies_to_actions') and context['action'] not in constraint['applies_to_actions']:
        return 'not_applicable'
    if 'evaluation_class' in constraint:
        return 'unknown'
    results = []
    if 'max_duration_ms' in constraint:
        grant = facts.get('grant', {})
        if grant.get('verified') is True and grant.get('id') == context['grant_id']:
            results.append(interval(grant.get('accepted_at'), constraint['max_duration_ms'], case['clock']))
        else:
            results.append('unknown')
    if 'max_session_duration_ms' in constraint:
        branch = context.get('auth_branch') if context.get('auth_branch_verified') is True else None
        if branch == 'registered_sessionless':
            return and3(results) if results else 'not_applicable'
        session = facts.get('session', {})
        if branch != 'session_bound' or session.get('verified') is not True or session.get('binding') != context.get('binding'):
            results.append('unknown')
        else:
            results.append(interval(session.get('started_at'), constraint['max_session_duration_ms'], case['clock']))
    return and3(results)


def verdict(result, effect, context, unrestricted=False):
    if context.get('authentication_active') is not True:
        return 'Denied'
    if context.get('authorization_source_active') is not True:
        return 'Allowed' if unrestricted else 'Unsatisfied'
    if effect != 'allow' and result in ('match', 'unknown'):
        return EFFECTS[effect]
    if effect == 'allow' and result not in ('match', 'not_applicable') and not unrestricted:
        return 'Unsatisfied'
    return 'Allowed'


def lifecycle(initial, steps):
    state = copy.deepcopy(initial)
    outcomes = []
    for step in steps:
        now = instant(step['owner_time'])
        previous = instant(state['started_at'])
        trusted = step.get('clock_trusted') is True and now >= previous and state.get('verified') is True
        if trusted and state['active']:
            policy = state.get('policy', {})
            if 'max_session_duration_ms' in policy and now >= add_duration(previous, policy['max_session_duration_ms']):
                state['active'] = False
        transition = step['transition']
        if transition == 'revoke':
            state['active'] = False
        elif transition == 'restart' and step.get('restored_verified') is not True:
            state['verified'] = False
        elif transition == 'issue' and step.get('verified_issue') is True and trusted and step['new_binding']['session_lineage'] != state['binding']['session_lineage']:
            state.update(binding=copy.deepcopy(step['new_binding']), started_at=step['owner_time'], active=True)
        outcomes.append({'lineage_usable': trusted and state['active'] and state['verified']})
    return state, outcomes


def check_session_budget(lint: Lint) -> None:
    data = load_json(lint, SESSION_BUDGET_FIXTURE)
    catalog = load_json(lint, CATALOG)
    try:
        contract = catalog['capability_action_registry']['constraint_evaluation_contract']['session_budget_contract']
        expected = {
            'anchors': dict(zip(SESSION_BUDGET_FIELDS, ['original_authorization_acceptance', 'issuer_session_start'])),
            'session_owner': 'account_authority_issuer_ledger',
            'binding': ['issuer', 'account_with_station', 'audience', 'holder_with_generation', 'session_lineage'],
            'refresh_reconnect_restart': 'preserve_anchors',
            'sessionless': 'verified_operation_auth_branch_only_session_predicates_neutral',
            'duration_arithmetic': 'fixed_elapsed_integer_milliseconds',
            'valid_interval': 'anchor_inclusive_deadline_exclusive',
            'clock_uncertainty': 'unknown_on_boundary_overlap_no_skew_grace',
            'issuer_time': {
                'sample': 'active_exact_token_response.evaluated_at',
                'binding': 'signed_request_and_credential',
                'sources': 'request_sample_or_direct_issuer_sync',
                'both': 'intersect_or_unknown',
                'neither': 'unknown',
                'precommit': 'locked_recheck_before_recompute_at',
            },
            'evaluation_class': {'max_duration_ms': 'realm_state_or_external_by_authorization_owner', 'max_session_duration_ms': 'external'},
            'local_failure': 'authorization_path_only_not_global_logout',
            'issuer_expiry': 'terminal_lineage_no_resurrection',
            'fixture_ref': 'fixtures/temporal-session-budget-fixture.json',
            'test_material_scope': 'abstract_verified_context_not_internal_receipt_or_production_consumer',
        }
        if {k: v for k, v in contract.items() if k != 'normative_ref'} != expected:
            lint.fail(CATALOG, 'session budget contract drift')
        profiles = load_json(lint, ARTIFACTS / 'profiles/conformance-profiles.json')
        if SESSION_BUDGET_FIXTURE.name not in profiles['profile_requirements']['ak.profile.core_event_store.v1']['required_fixtures']:
            lint.fail(SESSION_BUDGET_FIXTURE, 'core profile must require session budget fixture')
        validator = schema_validator(SESSION_BUDGET_SCHEMA, '')
        for effect in EFFECTS:
            legacy = {'constraint_kind': 'temporal', 'effect': effect, 'inactivity_timeout': 'PT30M', 'max_session_duration_ms': 3600000}
            if validator.is_valid(legacy):
                lint.fail(SESSION_BUDGET_SCHEMA, 'removed idle limit must invalidate the constraint')
            for old_field in ('max_duration', 'max_session_duration'):
                legacy_name = {'constraint_kind': 'temporal', 'effect': effect, old_field: 'PT1H'}
                if validator.is_valid(legacy_name):
                    lint.fail(SESSION_BUDGET_SCHEMA, 'retired duration field must invalidate the constraint: ' + old_field)
        cases = data['predicate_cases']
        if {row['name'] for row in cases} != PREDICATE_CASES or len(cases) != len(PREDICATE_CASES):
            lint.fail(SESSION_BUDGET_FIXTURE, 'session predicate/effect matrix incomplete or duplicated')
        for case in cases:
            if list(validator.iter_errors(case['constraint'])):
                lint.fail(SESSION_BUDGET_FIXTURE, 'invalid budget constraint: ' + case['name'])
            result = predicate(case)
            if result != case['expected_predicate'] or set(case['expected_by_effect']) != set(EFFECTS):
                lint.fail(SESSION_BUDGET_FIXTURE, 'session predicate or effect coverage mismatch: ' + case['name'])
            for effect in EFFECTS:
                actual = [verdict(result, effect, case['context']), verdict(result, effect, case['context'], True)]
                if actual != case['expected_by_effect'].get(effect):
                    lint.fail(SESSION_BUDGET_FIXTURE, 'session budget computation mismatch: ' + case['name'] + '/' + effect)
        transitions = data['lifecycle_cases']
        if {row['name'] for row in transitions} != LIFECYCLE_CASES or len(transitions) != len(LIFECYCLE_CASES):
            lint.fail(SESSION_BUDGET_FIXTURE, 'session lifecycle cases incomplete or duplicated')
        for case in transitions:
            state, outcomes = lifecycle(case['initial'], case['steps'])
            if state != case['expected_state'] or outcomes != case['expected_outcomes']:
                lint.fail(SESSION_BUDGET_FIXTURE, 'session lifecycle computation mismatch: ' + case['name'])
        schemas = data['schema_cases']
        if {row['name'] for row in schemas} != SCHEMA_CASES or len(schemas) != len(SCHEMA_CASES):
            lint.fail(SESSION_BUDGET_FIXTURE, 'duration schema cases incomplete or duplicated')
        for case in schemas:
            for field in SESSION_BUDGET_FIELDS:
                instance = {'constraint_kind': 'temporal', 'effect': 'allow', field: case['duration']}
                if (not list(validator.iter_errors(instance))) != case['valid']:
                    lint.fail(SESSION_BUDGET_FIXTURE, 'budget duration schema mismatch: ' + case['name'] + '/' + field)
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        lint.fail(SESSION_BUDGET_FIXTURE, 'malformed session budget conformance input: ' + str(exc))
    api = read_text(SPEC_ROOT / 'zh/sync/api-conventions.md')
    for marker in ['`evaluated_at`', '`"signature";req`', 'ak.time_tolerance.session_budget.v1']:
        if marker not in api:
            lint.fail(CATALOG, 'missing authenticated issuer time binding: ' + marker)
    prose = read_text(SPEC_ROOT / 'zh/authz/constraint-schema.md')
    for marker in ['#### 3.2.1 ', '#### 3.2.2 ', '#### 3.2.3 ', 'predicate_verified_session_budget', 'budget_interval', 'verified_issuer_time_interval', 'recompute_at', 'ak.time_tolerance.agent_issuance_budget.v1', SESSION_BUDGET_FIXTURE.name]:
        if marker not in prose:
            lint.fail(SESSION_BUDGET_FIXTURE, 'missing normative session budget rule: ' + marker)


# --- Consolidated from signer_key_historical_coordinate.py ---
"""Close historical signer queries over exact authority-commit coordinates."""


from typing import Any

from .core import check_json_instance_against_schema, ARTIFACTS, ROOT, SPEC_ROOT, Lint, load_contract_json as load_json, read_text


SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA = ARTIFACTS / "schemas" / "signer-key-operations.schema.json"
AUTHORITY_SCHEMA = ARTIFACTS / "schemas" / "authority-commit-operations.schema.json"
ACCOUNT_SYNC_SCHEMA = ARTIFACTS / "schemas" / "account-subscribe-frame.schema.json"
INVITE_SCHEMA = ARTIFACTS / "schemas" / "invite-delivery-request.schema.json"
CONTRACT = ARTIFACTS / "registry" / "contract-registry.json"
SIGNER_KEY_HISTORICAL_COORDINATE_ERROR_MAPPING = ARTIFACTS / "registry" / "operations-error-mapping.json"
VECTORS = ARTIFACTS / "registry" / "vector-registry.json"
SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE = ARTIFACTS / "fixtures" / "signer-key-historical-coordinate-fixture.json"
SERVER_PROSE = SPEC_ROOT / "zh" / "sync" / "server-trusted-results.md"
SYNC_PROSE = SPEC_ROOT / "zh" / "sync" / "client-sync.md"
VECTOR_PROSE = SPEC_ROOT / "zh" / "conformance" / "conformance-vectors.md"
RUNNER = ROOT / "tools" / "artifact_lint" / "runner.py"

OPERATION_ID = "ak.self.signer_keys.read.resolve.v1"
SIGNER_KEY_HISTORICAL_COORDINATE_VECTOR_ID = "ak.vector.signer_key.historical_commit_coordinate.v1"
COMMITTED_REF = "./authority-commit-operations.schema.json#/$defs/committed_event_ref"
QUERY_HTTP = "POST /_arkret/self/signer-keys/resolve"
QUERY_SCHEMAS = {
    "request": "schemas/signer-key-operations.schema.json#/$defs/query_request_body",
    "outcome": "schemas/signer-key-operations.schema.json#/$defs/query_response_body",
    "carrier": "schemas/service-operation-dtos.schema.json#/$defs/CommittedEventView",
}
HISTORICAL_DEFS = (
    "historical_account_device_selector", "historical_agent_selector",
    "historical_service_selector", "historical_realm_device_selector",
)
CURRENT_DEFS = ("current_account_device_selector", "current_agent_selector", "current_realm_device_selector")
SELF_SUBMISSION_RULE = {'coordinate_source': 'frozen_complete_signed_request_event_and_bound_accepted_outcome_original_commit',
 'binding': 'same_accepted_station_authenticated_full_account_and_local_credential_epoch_session_or_exact_managed_device_authorization_instance',
 'correlation': 'validated_request_outcome_branch_and_each_aggregate_slot',
 'checks': ['event_and_commit_content_ids', 'event_ref_realm_scope_stream_position'],
 'advances_stream_head_or_floor': False,
 'requires_pcr_history_scan': False,
 'historical_key_authorization': 'independent_complete_original_authorization_coordinates_and_proof',
 'pcr_human_query': {'recipient': 'authenticated_full_account_equals_actual_human_producer_full_account',
                     'provenance': 'original_same_station_self_admission_transaction_and_exact_target',
                     'human_binding': 'original_accepted_full_account_binding',
                     'agent_genesis_binding': 'original_accepted_provision_complete_controller_account_and_original_delegation_same_transaction',
                     'fact': 'complete_immutable_original_historical_authorization_and_proof',
                     'current_authentication_required': True,
                     'foreign_or_sibling_admission_allowed': False,
                     'current_row_fact_backfill_allowed': False,
                     'grants_pcr_history_or_membership': False,
                     'changes_ordinary_received_floor': False,
                     'missing_or_conflicting_fact': 'existing_unavailable_without_current_query_fallback'}}
MEMBER_GENESIS_RULE = {'operation': 'ak.self.committed_event.resource.get.v1',
 'carrier': 'authenticated_bound_full_committed_event_view_for_exact_realm_genesis',
 'realm_purposes': ['collaboration', 'direct_conversation'],
 'request_binding': 'same_persistently_bound_own_station_full_authenticated_recipient_and_request_epoch',
 'device_binding': 'original_actor_device_authorization_effective_scope_and_live_reader_instance',
 'current_disclosure': 'current_membership_and_existing_scope_device_authorization_gates',
 'checks': ['requested_event_id_equals_realm_id_derived_event_id',
            'realm_create_kind_and_realm_genesis_scope',
            'realm_stream_position_zero_no_predecessor_generation_zero',
            'original_event_and_commit_content_ids_and_event_ref',
            'station_verified_original_governance_and_accepted_source',
            'original_committed_producer_fact_when_digest_present',
            'independent_original_producer_signature_and_authorization'],
 'coordinate_copy': 'exact_original_event_id_commit_id_stream_ref_stream_position',
 'missing_or_conflicting_original': 'existing_unavailable_without_current_key_or_fact_backfill',
 'changes_stream_head_or_history_floor': False,
 'permits_other_pre_join_events_or_pcr': False,
 'permits_unbound_get_or_current_projection': False,
 'client_governance_discovery_required': False,
 'producer_verification_without_fact_digest': 'requires_independent_original_native_producer_authorization_and_signature_or_existing_unavailable',
 'client_governance_discovery_allowed': False,
 'public_bundle_only_source_allowed': False}
MEMBER_GENESIS_SOURCE = 'ak.self.committed_event.resource.get.v1.exact_member_realm_genesis'
MEMBER_GENESIS_NEGATIVES = {'member_genesis_advances_head_or_lowers_ordinary_floor',
 'member_genesis_changed_strategy_with_original_realm_id',
 'member_genesis_governance_only_without_original_producer_verification',
 'member_genesis_missing_conflicting_or_current_backfilled_fact',
 'member_genesis_no_digest_forged_producer_proof',
 'member_genesis_no_digest_only_self_consistency_without_original_authority',
 'member_genesis_non_member_or_revoked_membership',
 'member_genesis_pcr_or_other_pre_join_event',
 'member_genesis_predecessor_or_nonzero_generation',
 'member_genesis_inactive_or_expired_reader_response',
 'member_genesis_sibling_device_authorization_or_scope',
 'member_genesis_unbound_or_unsigned_get',
 'member_genesis_wrong_realm_kind_scope_or_position',
 'member_genesis_wrong_station_account_or_epoch'}
MEMBER_GENESIS_FLOWS = {'late_join_member_verifies_exact_genesis_without_ordinary_scan_row', 'exact_genesis_verification_preserves_empty_pre_join_scan_and_current_head'}
SIDECAR_WELCOME_HANDSHAKE_RULE = {
    'operation': 'ak.self.committed_event.resource.get.v1',
    'carrier': 'authenticated_bound_full_committed_event_view_for_pending_sidecar_welcome_add_or_position_zero_create',
    'realm_purpose': 'sidecar',
    'allowed_targets': [
        'pending_welcome_winning_add_mls_commit',
        'same_sidecar_position_zero_realm_create',
    ],
    'request_binding': 'same_persistently_bound_home_station_live_agent_session_and_request_epoch',
    'endpoint_binding': 'exact_agent_account_verification_method_key_authorization_and_current_admission_generation',
    'current_disclosure': 'same_controller_active_sidecar_fresh_project_membership_management_policy_verified_claim_winning_add_and_live_welcome',
    'checks': [
        'include_payload_and_authority_signatures_true_full_view',
        'original_event_and_commit_content_ids_and_dual_index_consistency',
        'add_target_matches_welcome_commit_event_id_scope_and_handshake_floor',
        'create_target_matches_sidecar_realm_id_derived_event_id_position_zero_generation_zero_and_home_station',
        'original_committed_account_device_producer_fact_and_signature',
        'independent_welcome_delivery_producer_signature_and_claim_lineage',
        'per_slot_batch_isolation_rejects_non_handshake_or_pre_consume_business_targets',
    ],
    'coordinate_copy': 'exact_original_event_id_commit_id_stream_ref_stream_position',
    'missing_or_unauthorized_target': 'existing_not_found_or_per_slot_unavailable_without_current_key_fallback',
    'requires_prior_effective_consume': False,
    'discloses_business_events_controls_or_full_snapshot_before_consume': False,
    'changes_stream_head_history_floor_or_cursor': False,
    'post_verify_recovery_order': 'durable_mls_and_root_context_install_before_consume_receipt_before_floor_backfill_before_welcome_ack',
}
SIDECAR_WELCOME_HANDSHAKE_SOURCE = 'ak.self.committed_event.resource.get.v1.pending_sidecar_welcome_handshake'
SIDECAR_WELCOME_HANDSHAKE_NEGATIVES = {
    'sidecar_welcome_handshake_wrong_endpoint_or_key_authorization',
    'sidecar_welcome_handshake_superseded_admission_generation',
    'sidecar_welcome_handshake_revoked_desired_or_project_policy',
    'sidecar_welcome_handshake_wrong_sidecar_or_controller',
    'sidecar_welcome_handshake_other_mls_commit_or_strand_create',
    'sidecar_welcome_handshake_pre_floor_or_unconsumed_business_row',
    'sidecar_welcome_handshake_batch_smuggles_non_handshake_slot',
    'sidecar_welcome_handshake_advances_cursor_or_premature_ack',
    'sidecar_welcome_handshake_issues_full_snapshot_or_write_before_consume',
}
SIDECAR_WELCOME_HANDSHAKE_FLOWS = {
    'pending_sidecar_welcome_add_verifies_historical_signer_before_consume',
    'pending_sidecar_welcome_verifies_position_zero_create_policy_anchor_before_consume',
    'pending_sidecar_welcome_retry_reuses_durable_install_before_consume_and_ack',
}
SELF_SUBMISSION_FLOWS = {'controller_human_agent_pcr_genesis_resolves_from_original_provision_delegation_transaction', 'human_pcr_self_submission_resolves_from_original_self_admission_without_scan', 'self_submission_checks_each_aggregate_slot_without_advancing_head_or_floor', 'historical_authorization_revoked_later_keeps_original_fact_without_current_authority'}

NEGATIVE_CASES = {
    'self_submission_wrong_slot_or_foreign_commit',
    'self_submission_wrong_station_account_or_epoch',
    'self_submission_sibling_or_foreign_admission',
    'self_submission_non_human_actual_producer',
    'self_submission_registration_missing_original_authorization',
    'self_submission_agent_current_row_backfills_provision_or_delegation',
    'self_submission_missing_complete_historical_authorization',
    'self_submission_advances_head_or_floor',
    'self_submission_requires_pcr_history_scan',
    "changed_projection_short_circuits_historical_query",
    "agent_reply_waits_for_unrelated_account_frame_or_reload",
    "historical_selector_uses_bare_event_id",
    "request_realm_differs_from_selector_stream_realm",
    "row_event_id_differs_from_commit_event_ref",
    "selector_commit_id_differs_from_verified_row",
    "selector_stream_ref_differs_from_verified_row",
    "selector_stream_position_differs_from_verified_row",
    "target_and_authorization_ref_forced_equal",
    "current_projection_nested_event_used_as_coordinate",
    "array_index_used_for_result_correlation",
    "redacted_row_used_for_producer_signature_verification",
    "late_response_for_another_recipient_account",
    "bare_event_id_downgraded_to_current_query",
}


def _signer_key_historical_coordinate_find(rows: Any, field: str, value: str) -> dict[str, Any] | None:
    if not isinstance(rows, list):
        return None
    matches = [row for row in rows if isinstance(row, dict) and row.get(field) == value]
    return matches[0] if len(matches) == 1 else None


def _defs(document: Any) -> dict[str, Any]:
    return document.get("$defs", {}) if isinstance(document, dict) else {}


def _check_query_boundary(lint: Lint, definitions: dict[str, Any]) -> None:
    # A rejected historical query must be representable without either a
    # current key or a second request under a weaker selector.
    queries = definitions.get("query_request_body", {}).get("properties", {}).get("queries", {})
    resolutions = definitions.get("query_response_body", {}).get("properties", {}).get("resolutions", {})
    branches = resolutions.get("items", {}).get("oneOf", [])
    if queries.get("items", {}).get("$ref") != "#/$defs/query_selector":
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, "signer queries must dispatch through query_selector")
    for name in ("historical_account_device_signer_key_resolution", "historical_agent_signer_key_resolution",
                 "current_signer_key_resolution", "unavailable_signer_key_resolution"):
        if not isinstance(branches, list) or {"$ref": f"#/$defs/{name}"} not in branches:
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, f"signer resolutions must include {name}")

    for branch, kind in (("current_signer_key_resolution", "current_device"),
                         ("historical_account_device_signer_key_resolution", "account"),
                         ("historical_agent_signer_key_resolution", "agent")):
        result = definitions.get(branch, {})
        properties = result.get("properties", {})
        if ("principal_kind" not in result.get("required", []) or "selector" in properties
                or properties.get("principal_kind", {}).get("const") != kind):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, f"{branch} must bind {kind} without a selector echo")

    unavailable = definitions.get("unavailable_signer_key_resolution", {})
    fields = unavailable.get("properties", {})
    if (unavailable.get("additionalProperties") is not False
            or unavailable.get("required") != ["status"]
            or set(fields) != {"status"}
            or fields.get("status", {}).get("const") != "unavailable"):
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, "unavailable must carry only unavailable status without echoing selector")

    for name, expected in (
        ("query_selector", ("historical_selector", "current_selector")),
        ("historical_selector", HISTORICAL_DEFS),
        ("current_selector", CURRENT_DEFS),
    ):
        choices = definitions.get(name, {}).get("oneOf")
        if not isinstance(choices, list) or len(choices) != len(expected):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, f"{name} must preserve exactly its registered selector branches")
            continue
        refs = []
        for choice in choices:
            if name == "current_signer_key_resolution" and isinstance(choice, dict):
                choice = choice.get("properties", {}).get("selector", {})
            refs.append(choice.get("$ref") if isinstance(choice, dict) else None)
        if any(f"#/$defs/{item}" not in refs for item in expected):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, f"{name} must preserve exactly its registered selector branches")


def check_signer_key_historical_coordinate(lint: Lint) -> None:
    _check_foreign_human_delivery_shape(lint)
    _check_foreign_human_crypto_transcript(lint)
    schema = load_json(lint, SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA)
    definitions = _defs(schema)
    if not definitions:
        return

    _check_query_boundary(lint, definitions)
    for name in HISTORICAL_DEFS + CURRENT_DEFS:
        selector = definitions.get(name)
        if not isinstance(selector, dict):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, f"{name} must be a selector object")
            continue
        required = selector.get("required")
        properties = selector.get("properties")
        if not isinstance(required, list) or not isinstance(properties, dict):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, f"{name} must declare its required selector fields")
            continue
        historical = name in HISTORICAL_DEFS
        mode = "historical_event" if historical else "current_admission"
        if name.endswith("_realm_device_selector"):
            mode = "historical" if historical else "current"
        if (selector.get("additionalProperties") is not False or "verification_mode" not in required
                or properties.get("verification_mode", {}).get("const") != mode):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, f"{name} must be closed and require verification_mode {mode}")
        if historical:
            if "committed_event_ref" not in required or "event_id" in required:
                lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, f"{name} must require committed_event_ref and reject bare event_id")
            committed = properties.get("committed_event_ref")
            if not isinstance(committed, dict) or committed.get("$ref") != "#/$defs/historical_target_ref" or "event_id" in properties:
                lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, f"{name} must use #/$defs/historical_target_ref only")
        elif "committed_event_ref" in properties or "event_id" in properties:
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, f"{name} must not accept any historical coordinate")

    target_ref = definitions.get("historical_target_ref")
    if (
        not isinstance(target_ref, dict)
        or target_ref.get("required") != ["event_id", "commit_id", "stream_position"]
        or target_ref.get("additionalProperties") is not False
    ):
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, "historical_target_ref must be the closed three-coordinate target reference")

    key = definitions.get("query_signing_key")
    required = key.get("required") if isinstance(key, dict) else None
    properties = key.get("properties") if isinstance(key, dict) else None
    if required != ["public_key_base64url", "authorization_ref", "revision_anchor", "governance_generation"]:
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, "query_signing_key must require key bytes, independent authorization ref, revision and generation")
    if not isinstance(properties, dict) or properties.get("authorization_ref", {}).get("$ref") != COMMITTED_REF:
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, "query_signing_key authorization_ref must be a committed_event_ref")
    revision = properties.get("revision_anchor") if isinstance(properties, dict) else None
    if not isinstance(revision, dict) or revision.get("required") != ["commit_id", "stream_position"] or revision.get("additionalProperties") is not False:
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, "query_signing_key revision must be the closed current commit coordinate")
    if not isinstance(properties, dict) or properties.get("governance_generation", {}).get("$ref") != "./decimal-integers.schema.json#/$defs/uint64_decimal":
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, "query_signing_key must bind a non-negative governance_generation")

    for name in ("historical_account_device_signer_key_resolution", "historical_agent_signer_key_resolution"):
        outcome = definitions.get(name)
        ref = outcome.get("properties", {}).get("key", {}).get("$ref") if isinstance(outcome, dict) else None
        if ref != "#/$defs/query_signing_key":
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, f"{name} must carry the complete query_signing_key")
    if "historical_device_signing_key" in definitions:
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_SCHEMA, "historical device results must not retain a key-only partial-success shape")

    authority = load_json(lint, AUTHORITY_SCHEMA)
    authority_defs = _defs(authority)
    committed = authority_defs.get("committed_event_ref")
    if not isinstance(committed, dict) or committed.get("required") != ["event_id", "commit_id", "stream_ref", "stream_position"]:
        lint.fail(AUTHORITY_SCHEMA, "committed_event_ref must remain the closed four-coordinate reference")
    scan = authority_defs.get("stream_scan_response_body")
    scan_items = scan.get("properties", {}).get("committed_events", {}).get("items", {}).get("$ref") if isinstance(scan, dict) else None
    if scan_items != "./service-operation-dtos.schema.json#/$defs/CommittedEventView":
        lint.fail(AUTHORITY_SCHEMA, "per-stream scan must continue to carry canonical committed_event_view values")
    account_sync = load_json(lint, ACCOUNT_SYNC_SCHEMA)
    realm_sync = _defs(account_sync).get("realm_sync_entry")
    account_items = realm_sync.get("properties", {}).get("committed_events", {}).get("items", {}).get("$ref") if isinstance(realm_sync, dict) else None
    if account_items != "./service-operation-dtos.schema.json#/$defs/CommittedEventView":
        lint.fail(ACCOUNT_SYNC_SCHEMA, "account subscribe must continue to carry the same canonical committed_event_view")

    contract = load_json(lint, CONTRACT)
    registry = contract.get("operation_registry") if isinstance(contract, dict) else None
    operations = registry.get("operations") if isinstance(registry, dict) else None
    operation = _signer_key_historical_coordinate_find(operations, "operation", OPERATION_ID)
    if (not operation or operation.get("http") != QUERY_HTTP
            or operation.get("request_schema_ref") != QUERY_SCHEMAS["request"]
            or operation.get("response_schema_ref") != QUERY_SCHEMAS["outcome"]):
        lint.fail(CONTRACT, f"{OPERATION_ID} must bind the signer query request and outcome schemas")

    genesis = _signer_key_historical_coordinate_find(operations, "operation", MEMBER_GENESIS_RULE["operation"])
    if (not genesis or genesis.get("http") != "GET /_arkret/self/committed-events/{event_id}"
            or genesis.get("response_schema_ref") != QUERY_SCHEMAS["carrier"]):
        lint.fail(CONTRACT, "member Genesis must bind the exact committed-event GET and CommittedEventView")

    consumption = contract.get("did_evidence_boundary_registry", {}).get("governance_result_consumption_contract", {})
    if consumption.get("historical_producer_coordinates") != 'original_authorized_self_committed_event_view_or_bound_self_submission_or_exact_member_realm_genesis_or_sidecar_welcome_handshake_committed_event_ref':
        lint.fail(CONTRACT, "historical source contract must retain stream rows, bound self submissions, exact member Genesis and Sidecar Welcome handshake")
    if consumption.get("member_genesis_historical_source") != MEMBER_GENESIS_RULE:
        lint.fail(CONTRACT, "member Genesis source must preserve exact authenticated disclosure, producer verification and unchanged floor")
    if consumption.get("sidecar_welcome_handshake_historical_source") != SIDECAR_WELCOME_HANDSHAKE_RULE:
        lint.fail(CONTRACT, "Sidecar Welcome handshake source must preserve pre-consume narrow verification, batch isolation and post-consume content gates")
    if consumption.get("self_submission_historical_source") != SELF_SUBMISSION_RULE:
        lint.fail(CONTRACT, "self submission source must preserve exact binding, immutable authorization and restricted PCR rules")

    mappings = load_json(lint, SIGNER_KEY_HISTORICAL_COORDINATE_ERROR_MAPPING)
    error_row = _signer_key_historical_coordinate_find(mappings.get("operations") if isinstance(mappings, dict) else None, "operation", OPERATION_ID)
    if (not error_row or error_row.get("http_alias") != QUERY_HTTP
            or set(error_row.get("operation_specific", [])) != {"not_found", "payload_too_large", "limit_exceeded"}
            or "schema_violation" not in mappings.get("http_projection", {}).get("json_request_body", [])):
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_ERROR_MAPPING, f"{OPERATION_ID} must preserve its HTTP error mapping and JSON schema_violation")

    vectors = load_json(lint, VECTORS)
    vector = _signer_key_historical_coordinate_find(vectors.get("vectors") if isinstance(vectors, dict) else None, "vector", SIGNER_KEY_HISTORICAL_COORDINATE_VECTOR_ID)
    if not isinstance(vector, dict) or vector.get("applies_to_fixtures") != [SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE.name]:
        lint.fail(VECTORS, "historical signer vector must point to its dedicated fixture")
    fixture = load_json(lint, SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE)
    if not isinstance(fixture, dict) or fixture.get("vector") != SIGNER_KEY_HISTORICAL_COORDINATE_VECTOR_ID:
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "historical signer fixture must bind the registered vector")
    else:
        if fixture.get("schema_refs") != QUERY_SCHEMAS:
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "historical signer fixture must bind the request, outcome and committed-event carrier")
        construction = fixture.get("construction_rule", {})
        if not isinstance(construction, dict):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "historical signer fixture requires a construction_rule")
            construction = {}
        if construction.get("missing_coordinate_state") != "unresolved_without_current_query_fallback":
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "missing coordinates must remain unresolved without current-query fallback")
        if construction.get("copy_fields") != {
            "event_id": "/event/event_id", "commit_id": "/commit/commit_id",
            "stream_ref": "/commit/stream_ref", "stream_position": "/commit/stream_position",
        }:
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "historical selector must copy the exact four verified coordinates")
        if fixture.get("carrier_sources") != [
            "account_subscribe.realm_sync_entry.committed_events",
            "ak.self.committed_event.read.scan.v1.stream_scan_response_body.committed_events",
        ]:
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "fixture must retain exactly the two existing committed_event_view carrier sources")
        if fixture.get("construction_sources") != fixture.get("carrier_sources", []) + ["self_submit.frozen_signed_request_and_bound_accepted_outcome", MEMBER_GENESIS_SOURCE, SIDECAR_WELCOME_HANDSHAKE_SOURCE]:
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "fixture must close coordinate construction over existing rows and bound self submissions")
        if fixture.get("member_genesis_rule") != MEMBER_GENESIS_RULE:
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "member Genesis fixture must preserve exact authenticated disclosure, producer verification and unchanged floor")
        if not MEMBER_GENESIS_NEGATIVES.issubset(set(fixture.get("negative_case_ids", []))):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "member Genesis fixture is missing narrow-source negative cases")
        if not MEMBER_GENESIS_FLOWS.issubset(set(fixture.get("positive_case_ids", []))):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "member Genesis fixture is missing late-join and unchanged-floor flows")
        if fixture.get("sidecar_welcome_handshake_rule") != SIDECAR_WELCOME_HANDSHAKE_RULE:
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "Sidecar Welcome handshake fixture must preserve pre-consume narrow verification, batch isolation and post-consume content gates")
        if not SIDECAR_WELCOME_HANDSHAKE_NEGATIVES.issubset(set(fixture.get("negative_case_ids", []))):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "Sidecar Welcome handshake fixture is missing narrow-handshake negative cases")
        if not SIDECAR_WELCOME_HANDSHAKE_FLOWS.issubset(set(fixture.get("positive_case_ids", []))):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "Sidecar Welcome handshake fixture is missing pre-consume signer and create anchor flows")
        if fixture.get("self_submission_rule") != SELF_SUBMISSION_RULE:
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "self submission fixture must preserve exact binding, immutable authorization and restricted PCR rules")
        if not SELF_SUBMISSION_FLOWS.issubset(set(fixture.get("positive_case_ids", []))):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "fixture is missing self submission authorization and no-scan flows")
        positive = fixture.get("positive_case")
        selector_ref = positive.get("selector", {}).get("committed_event_ref") if isinstance(positive, dict) else None
        authorization_ref = positive.get("resolved_key", {}).get("authorization_ref") if isinstance(positive, dict) else None
        if isinstance(selector_ref, dict):
            selector = positive["selector"]
            stream = positive.get("request_stream_ref")
            schema = "schemas/signer-key-operations.schema.json#/$defs/historical_agent_selector"
            check_json_instance_against_schema(lint, SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "positive selector", schema, selector)
            check_json_instance_against_schema(lint, SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "target", "schemas/" + COMMITTED_REF[2:], dict(selector_ref, stream_ref=stream))
            check_json_instance_against_schema(lint, SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "authorization", "schemas/" + COMMITTED_REF[2:], authorization_ref)
            legacy = dict(selector, committed_event_ref=dict(selector_ref, stream_ref=stream))
            probe = Lint(schema_registry=lint.schema_registry)
            check_json_instance_against_schema(probe, SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "repeated stream", schema, legacy)
            if not probe.errors:
                lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "historical selector permitted repeated target stream")
        if not isinstance(selector_ref, dict) or not isinstance(authorization_ref, dict) or selector_ref == authorization_ref or dict(selector_ref, stream_ref=positive.get("request_stream_ref")) == authorization_ref:
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "fixture must prove independent unequal target and authorization refs are valid")
        negatives = set(fixture.get("negative_case_ids", []))
        if not NEGATIVE_CASES.issubset(negatives):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "fixture is missing historical coordinate negative cases")
        positive_flows = set(fixture.get("positive_case_ids", []))
        if not {
            "single_agent_reply_resolves_without_later_account_frame",
            "changed_product_projection_still_resolves_historical_signer",
            "verified_key_revalidates_pending_reply_without_reload",
        }.issubset(positive_flows):
            lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "fixture is missing historical signer resolution liveness flows")

    prose = {
        SERVER_PROSE: ("历史坐标来源与双引用分离", "MAY 相同", "不得降级成 `current_admission`", "历史签名证据解析的活性", "本次 self 提交原件", "精确 Realm 创世成员原件", "个人 Sidecar 首次 Welcome 握手原件与最小创世锚点", "self 提交的 Human PCR 历史公钥", "同事务事实", "MUST NOT 推进"),
        SYNC_PROSE: ("realm_sync_entry.committed_events[]", "stream_scan_response_body.committed_events[]", "不得新增"),
        VECTOR_PROSE: (SIGNER_KEY_HISTORICAL_COORDINATE_VECTOR_ID, "authorization_ref", "current-query 降级"),
    }
    for path, markers in prose.items():
        source = read_text(path)
        for marker in markers:
            if marker not in source:
                lint.fail(path, f"historical signer normative prose is missing {marker!r}")

    if "check_signer_key_historical_coordinate(lint)" not in read_text(RUNNER):
        lint.fail(RUNNER, "phase-2 runner must invoke the historical signer coordinate gate")


def _check_foreign_human_delivery_shape(lint: Lint) -> None:
    """Schema/registry closure only; this is not a signature/runtime proof."""
    authority = load_json(lint, AUTHORITY_SCHEMA)
    defs = _defs(authority)
    expected = ["event_id", "actor", "device_id", "verification_method", "key", "accepted_at", "endpoint_bundle_ref"]
    fact = defs.get("account_device_historical_signer_fact", {})
    if fact.get("required") != expected or list(fact.get("properties", {})) != expected or fact.get("additionalProperties") is not False:
        lint.fail(AUTHORITY_SCHEMA, "Account Device fact must remain minimal, required and closed in exact field order")
    if fact.get("properties", {}).get("key", {}).get("$ref") != "./signer-key-operations.schema.json#/$defs/query_signing_key":
        lint.fail(AUTHORITY_SCHEMA, "Account Device fact must reuse complete original query_signing_key")
    peer = next(iter(defs.get("peer_stream_scan_response_body", {}).get("oneOf", [])), {})
    if list(peer.get("properties", {})) != ["committed_events", "readable_floor", "truncated", "producer_signer_facts", "endpoint_auth_bundles"] or "producer_signer_facts" not in peer.get("required", []) or peer.get("additionalProperties") is not False:
        lint.fail(AUTHORITY_SCHEMA, "peer scan must carry required closed original fact entries")
    if "producer_signer_facts" in defs.get("stream_scan_response_body", {}).get("properties", {}):
        lint.fail(AUTHORITY_SCHEMA, "self scan must not acquire peer fact metadata")
    commit = load_json(lint, ARTIFACTS / "schemas" / "stream-commit.schema.json")
    fields = list(commit.get("properties", {}))
    if fields[-3:] != ["committed_at", "producer_signer_fact_digest", "signature"]:
        lint.fail(AUTHORITY_SCHEMA, "original Commit must commit Account Device fact digest before signature")
    contract = load_json(lint, CONTRACT)
    rule = contract.get("did_evidence_boundary_registry", {}).get("governance_result_consumption_contract", {}).get("account_device_historical_signer_delivery", {})
    if rule.get("target_commit_identity_in_fact") is not False or rule.get("source_accepted_time") != "original_authorization_commit.committed_at" or rule.get("covers_local_governor_account_device_for_foreign_member") is not True:
        lint.fail(CONTRACT, "Account Device source must bind original authorization time, avoid target-ID cycle and cover local governor")
    if rule.get("eligible_producer_sources") != ["human_device", "applet_managed_device"] or rule.get("role_resolution") != "accepted_pcr_purpose_and_original_authorization_provenance" or rule.get("unknown_or_agent_runtime_source") != "reject_without_human_or_service_fallback":
        lint.fail(CONTRACT, "Account Device sources must be exactly Human and accepted managed Device with independent native provenance")
    if rule.get("managed_device_source") != "accepted_managed_provision_and_exact_pcr_device_authorization_with_original_four_coordinates_revision_and_generation":
        lint.fail(CONTRACT, "managed Device source must retain exact accepted provenance and original coordinates")
    op = _signer_key_historical_coordinate_find(contract.get("operation_registry", {}).get("operations"), "operation", "ak.peer.committed_event.read.scan.v1")
    if not isinstance(op, dict) or op.get("response_schema_ref") != "schemas/authority-commit-operations.schema.json#/$defs/peer_stream_scan_response_body":
        lint.fail(CONTRACT, "peer operation must select its fact-bearing scan response")
    fixture = load_json(lint, SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE).get("foreign_human_historical_signer_delivery", {})
    if fixture.get("contract") != rule or fixture.get("source_times", {}).get("accepted_at") != "original_authorization_commit.committed_at":
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "Human source fixture plan must match source-time/no-cycle carrier contract")

    invite = load_json(lint, INVITE_SCHEMA)
    properties = list(invite.get("properties", {}))
    expected_invite_props = [
        "schema",
        "invite_event",
        "invite_commit",
        "producer_signer_fact",
        "authority_locator_hints",
        "invite_address",
        "introduction_evidence",
        "endpoint_auth_bundles",
    ]
    invite_bundles = invite.get("properties", {}).get("endpoint_auth_bundles", {})
    if (
        properties != expected_invite_props
        or invite.get("properties", {}).get("producer_signer_fact", {}).get("$ref") != "./authority-commit-operations.schema.json#/$defs/account_device_historical_signer_fact"
        or invite_bundles.get("$ref") != "./endpoint-auth-bundle.schema.json#/$defs/dictionary"
        or invite_bundles.get("maxItems") != 1
        or invite.get("additionalProperties") is not False
    ):
        lint.fail(INVITE_SCHEMA, "Invite notification must carry closed original fact and exact single-entry endpoint_auth_bundles dictionary")
    invite_commit = invite.get("properties", {}).get("invite_commit", {})
    if not {"invite_commit", "producer_signer_fact", "endpoint_auth_bundles"}.issubset(invite.get("required", [])):
        lint.fail(INVITE_SCHEMA, "Invite request must require the original Commit and Human signer fact plus single EndpointAuthBundle dictionary")
    if invite_commit.get("$ref") != "./stream-commit.schema.json" or invite_commit.get("required") != ["producer_signer_fact_digest"]:
        lint.fail(INVITE_SCHEMA, "Invite Commit must require the original signer-fact digest")
    if any(key in branch for branch in (invite, invite_commit) for key in ("allOf", "anyOf", "oneOf", "if", "then", "else", "not")):
        lint.fail(INVITE_SCHEMA, "Invite request must not carry a compatibility branch")
    self_dispatch_props = invite.get("$defs", {}).get("self_invite_dispatch_request_body", {}).get("properties", {})
    if "producer_signer_fact" in self_dispatch_props or "endpoint_auth_bundles" in self_dispatch_props:
        lint.fail(INVITE_SCHEMA, "Self dispatch cannot echo or reconstruct an original signer fact or endpoint bundle dictionary")
    delivery_rule = rule.get("invite_delivery", {})
    if (
        "invite_delivery_request.producer_signer_fact" not in rule.get("carry", [])
        or "invite_delivery_request.endpoint_auth_bundles" not in rule.get("carry", [])
        or delivery_rule.get("recipient") != "existing_exact_invitee_account_station_only"
        or delivery_rule.get("endpoint_auth_bundles") != "required_exact_one_referenced_bundle_no_cache_omission"
        or delivery_rule.get("verification") != "original_governance_chain_commit_id_signature_fact_digest_static_user_auth_bundle_event_ed"
        or delivery_rule.get("live_origin_liveness_exempt") is not True
        or delivery_rule.get("membership_or_pcr_read_granted") is not False
        or delivery_rule.get("holder_delivery_value_extended") is not False
        or delivery_rule.get("missing_source") != "existing_unavailable_zero_holder_writes"
    ):
        lint.fail(CONTRACT, "Invite fact and single-bundle disclosure must remain exact-recipient-only with static user chain verification and no membership, PCR or holder carrier expansion")

    keys_path = ARTIFACTS / "schemas" / "keys-operations.schema.json"
    keys = _defs(load_json(lint, keys_path))
    liveness = keys.get("endpoint_liveness_attestation", {})
    expected_liveness_props = [
        "endpoint_bundle_ref",
        "device_authorize_event_id",
        "attested_at",
        "expires_at",
        "owner_transfer_acceptance_intent_digest",
        "verification_method",
        "signature",
    ]
    expected_liveness_required = [
        "endpoint_bundle_ref",
        "device_authorize_event_id",
        "attested_at",
        "expires_at",
        "verification_method",
        "signature",
    ]
    if (
        list(liveness.get("properties", {})) != expected_liveness_props
        or liveness.get("required") != expected_liveness_required
        or liveness.get("additionalProperties") is not False
    ):
        lint.fail(keys_path, "endpoint_liveness_attestation must remain closed with exact 6+1 fields")
    fixed_ref = "./string-profiles.schema.json#/$defs/sha256_digest"
    if liveness.get("properties", {}).get("owner_transfer_acceptance_intent_digest", {}).get("$ref") != fixed_ref:
        lint.fail(keys_path, "owner_transfer_acceptance_intent_digest must be fixed SHA256")
    evidence_path = ARTIFACTS / "schemas" / "account-device-signer-evidence.schema.json"
    forward_evidence = _defs(load_json(lint, evidence_path)).get("forward_account_device_signer_evidence", {})
    forward_all_of = forward_evidence.get("properties", {}).get("endpoint_liveness_attestation", {}).get("allOf", [])
    if not any(branch.get("not") == {"required": ["owner_transfer_acceptance_intent_digest"]} for branch in forward_all_of if isinstance(branch, dict)):
        lint.fail(evidence_path, "forward_account_device_signer_evidence must forbid owner_transfer_acceptance_intent_digest")
    if commit.get("properties", {}).get("producer_signer_fact_digest", {}).get("$ref") != fixed_ref:
        lint.fail(AUTHORITY_SCHEMA, "original Account Device fact digest must be fixed SHA256")
    handoff = load_json(lint, ARTIFACTS / "schemas" / "realm-authority-handoff.schema.json")
    if handoff.get("properties", {}).get("private_state_digest", {}).get("$ref") != fixed_ref:
        lint.fail(AUTHORITY_SCHEMA, "handoff private_state_digest must be fixed SHA256")

def _foreign_human_transcript_errors(transcript: dict, *, schema_registry=None) -> list[str]:
    """Published-key byte KAT only; no PCR/current/SQL admission is implied."""
    import base64
    import copy
    import hashlib
    from tools.generators.lib.native_proof import Ed25519PublicKey
    from .core import canonical_json
    from .fixtures import base58btc_decode
    errors = []
    def jcs(value):
        return canonical_json(value).encode()
    def sha(value):
        return 'sha256:' + hashlib.sha256(jcs(value)).hexdigest()
    def raw(value):
        return base64.urlsafe_b64decode(value+'='*(-len(value)%4))
    def token(kind, value):
        return 'ak:'+kind+':'+base64.urlsafe_b64encode(b'\x01'+hashlib.sha256(jcs(value)).digest()).rstrip(b'=').decode()
    def check(condition, branch):
        if not condition:
            errors.append(branch)
    def verify_origin(att, public):
        unsigned={k:v for k,v in att.items() if k!='signature'}
        Ed25519PublicKey.from_public_bytes(raw(public)).verify(raw(att['signature']),b'ak.endpoint_liveness_attestation.v1\n'+jcs(unsigned))
        return att,unsigned
    def verify_detached(signature, host, public, context):
        for omitted in ('context', 'signature_algorithm', 'signed_digest'):
            check(omitted not in signature, 'wire_' + omitted + '_omitted')
        envelope = {
            'context': context,
            'signature_algorithm': 'Ed25519',
            'verification_method': signature['verification_method'],
            'signed_digest': sha(host),
            'created_at': signature['created_at'],
        }
        Ed25519PublicKey.from_public_bytes(raw(public)).verify(raw(signature['signature']),(context+'\n').encode()+jcs(envelope))
    import json
    try:
        kat=load_json(Lint(),ARTIFACTS/'fixtures'/'detached-object-signature-kat-fixture.json')
        keys={key['test_key_ref']:key['public_key_base64url'] for key in kat['test_keys']}
        human=keys['rfc8032_test_1_ed25519_key'];station=keys['conformance_ed25519_fixture_key']
        check(transcript['keys']['human_public_key_b64u']==human,'published_human_key')
        check(transcript['keys']['origin_governor_public_key_b64u']==station,'published_station_key')
        event=transcript['event'];proof=event['producer_proof'];body={key:value for key,value in event.items() if key not in ['event_id','producer_proof','unsigned']}
        check(event['event_id']==token('event',body),'event_content_id')
        check('event_digest' not in proof,'wire_event_digest_omitted')
        binding={'context':'ak.event_proof.v1','event_digest':sha(body),'actor_id':event['actor_id'],'verification_method':proof['verification_method'],'created_at':proof['created_at']}
        for key in ['domain','audience']:
            if key in proof:binding[key]=proof[key]
        check('jws' not in proof, 'event_proof_single_signature')
        Ed25519PublicKey.from_public_bytes(raw(human)).verify(raw(proof['signature']), b"ak.event_proof.v1\n" + jcs(binding))
        check(transcript['event_binding']==binding,'event_binding_record')
        core,ob=verify_origin(transcript['origin_attestation'],station)
        check(transcript['origin_binding']==ob,'origin_binding_record')
        alt,ab=verify_origin(transcript['alternate_authentic_origin_attestation'],station)
        check(transcript['alternate_origin_binding']==ab,'alternate_origin_binding_record')
        fact=transcript['fact']
        check(set(fact)=={'event_id','actor','device_id','verification_method','key','accepted_at','endpoint_bundle_ref'},'fact_closed')
        check(core['endpoint_bundle_ref']==fact['endpoint_bundle_ref'],'origin_bundle_binding')
        check(fact['event_id']==event['event_id'] and fact['actor']==event['actor_id'],'fact_actual_producer')
        check(fact['verification_method']==proof['verification_method'] and fact['device_id']==proof['verification_method'].split('#')[1],'fact_device_method')
        check(fact['key']['public_key_base64url']==human,'fact_actual_key')
        check(fact['key']['authorization_ref']['event_id']==core['device_authorize_event_id'],'origin_authorizer_event')
        check(fact['key']['revision_anchor']['stream_position']>=fact['key']['authorization_ref']['stream_position'],'source_revision_floor')
        check(alt['device_authorize_event_id']!=core['device_authorize_event_id'],'alternate_distinct_source')
        alt_key = copy.deepcopy(fact['key'])
        alt_key['revision_anchor']['stream_position'] += 1
        alt_key['authorization_ref']['event_id'] = alt['device_authorize_event_id']
        expected_alternate_fact = dict(fact, key=alt_key)
        check(transcript['alternate_fact'] == expected_alternate_fact, 'alternate_fact_from_authentic_origin')
        commit=transcript['commit'];unsigned={key:value for key,value in commit.items() if key!='signature'};id_body={key:value for key,value in unsigned.items() if key!='commit_id'}
        check(commit['commit_id']==token('stream_commit',id_body),'commit_content_id')
        check(commit['event_id']==event['event_id'] and commit['stream_ref']['realm_id']==event['scope_ref']['realm_id'] and commit['stream_ref']==event['scope_ref'],'commit_exact_target')
        check(commit['producer_signer_fact_digest']==sha(fact),'original_governor_fact_digest')
        check(commit['producer_signer_fact_digest']!=sha(transcript['alternate_fact']),'alternate_source_cannot_replace_governor_choice')
        verify_detached(commit['signature'],id_body,station,'ak.stream_commit_signature.v1')
        check(commit['signature']['created_at']==commit['committed_at'],'commit_signature_time')
        check(transcript['commit_signature_transcript']['unsigned_projection']==id_body,'commit_transcript_projection')
        target={'event_id':event['event_id'],'commit_id':commit['commit_id'],'stream_ref':commit['stream_ref'],'stream_position':commit['stream_position']}
        entry={'target':target,'producer_signer_fact':fact}
        check(transcript['replication']=={'event_submission':{'event':event},'source_commit':commit,'producer_signer_fact':fact},'replication_originals')
        scan=transcript['peer_scan'];check(scan['committed_events']==[{'commit':commit,'event':event}],'scan_original_rows');check(scan['producer_signer_facts']==[fact],'scan_exact_one_fact')
        schema = "schemas/authority-commit-operations.schema.json#/$defs/peer_stream_scan_response_body"
        accepted = Lint(schema_registry=schema_registry)
        check_json_instance_against_schema(accepted, SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "peer scan", schema, scan)
        check(not accepted.errors, "scan_wire_schema")
        probe = Lint(schema_registry=schema_registry)
        check_json_instance_against_schema(probe, SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "legacy scan", schema, dict(scan, producer_signer_facts=[entry]))
        check(bool(probe.errors), "scan_rejects_handoff_wrapper")
        h=transcript['handoff'];hu={key:value for key,value in h.items() if key not in ['old_authority_signature','new_authority_acceptance_signature']}
        manifest = transcript['private_state']
        state = {'facts': transcript['handoff_inventory'], 'originals': transcript['handoff_fenced_imported_originals']}
        check(manifest['state_digest'] == sha(state) and h['private_state_digest'] == sha(manifest),
              'handoff_inventory_digest')
        check(manifest['realm_id'] == h['realm_id'] and manifest['governance_generation'] == h['from_generation']
              and manifest['final_stream_heads_digest'] == h['final_stream_heads_digest'], 'handoff_manifest_binding')
        inventory = transcript['handoff_inventory']
        expected_targets = []
        for original in transcript['handoff_fenced_imported_originals']:
            oc = original['commit']; oe = original['event']
            check(oc == commit and oe == event, 'handoff_exact_verified_original_bytes')
            if 'producer_signer_fact_digest' in oc:
                check(oc['event_id'] == oe['event_id'], 'handoff_original_event_pair')
                expected_targets.append({'event_id':oe['event_id'],'commit_id':oc['commit_id'],'stream_ref':oc['stream_ref'],'stream_position':oc['stream_position']})
        def order(t):
            return (jcs(t['stream_ref']), t['stream_position'], t['event_id'].encode(), t['commit_id'].encode())
        targets = [item['target'] for item in inventory]
        check(len({jcs(t) for t in targets}) == len(targets), 'handoff_inventory_duplicate')
        check(targets == sorted(targets, key=order), 'handoff_inventory_canonical_order')
        check(sorted(targets,key=order) == sorted(expected_targets,key=order), 'handoff_inventory_exact_fenced_set')
        check(inventory==[entry],'handoff_complete_original_fact')
        hcore={key:value for key,value in hu.items() if key!='handoff_id'}
        check(h['handoff_id']==token('realm_authority_handoff',hcore),'handoff_content_id')
        verify_detached(h['old_authority_signature'],hcore,station,'ak.realm_authority_handoff_old_signature.v1')
        verify_detached(h['new_authority_acceptance_signature'],hcore,human,'ak.realm_authority_handoff_new_acceptance_signature.v1')
        check('signed_digest' not in h['old_authority_signature'] and 'signed_digest' not in h['new_authority_acceptance_signature'],'handoff_wire_omits_signed_digest')
    except Exception as exc:
        errors.append('cryptographic_transcript_invalid:'+type(exc).__name__)
    return errors


def _check_foreign_human_crypto_transcript(lint: Lint) -> None:
    fixture = load_json(lint, SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE)
    transcript = fixture.get("foreign_human_historical_signer_delivery", {}).get("crypto_transcript")
    if not isinstance(transcript, dict):
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "real Human/Commit cryptographic transcript is missing")
        return
    for branch in _foreign_human_transcript_errors(transcript, schema_registry=lint.schema_registry):
        lint.fail(SIGNER_KEY_HISTORICAL_COORDINATE_FIXTURE, "foreign Human cryptographic KAT: " + branch)
