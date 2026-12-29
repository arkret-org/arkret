from __future__ import annotations

"""Artifact lint phase 2: schemas."""


import hashlib

from .core import ARTIFACTS, Any, DEVICE_ID_PATTERN, ENVELOPE_SUBJECT_SOURCES, DID_BARE_PATTERN, DID_LEGACY_GREEDY_PATTERN, DID_LEGACY_PREFIX_PATTERN, DID_URL_PROFILE_PATTERN, KIND_PAYLOAD_RENAME_EXEMPTIONS, SHARED_PAYLOAD_DISPATCH, Lint, is_write_operation, PAYLOAD_DISPATCH_REF_RE, PREIMAGE_EXEMPTION_ID_RE, PREIMAGE_EXEMPTION_KINDS, PREIMAGE_EXEMPTION_REGISTRY_PATH, PREIMAGE_EXEMPTION_ROW_KEYS, PREIMAGE_EXEMPTION_SECTION_ANCHOR, PREIMAGE_EXEMPTION_SECTION_CITATION, PREIMAGE_EXEMPTION_SECTION_PATH, PREIMAGE_EXEMPTION_STATUS, PREIMAGE_FORBIDDEN_DIRECTIONS, PREIMAGE_COMMITMENT_KEYWORD, PREIMAGE_COMMITMENT_VALUES, PREIMAGE_IDENTITY_EXACT_NAMES, PREIMAGE_IDENTITY_NAME_SUFFIXES, SIBLING_DIGEST_EXEMPTION_KINDS, SIBLING_DIGEST_EXEMPTION_REGISTRY_PATH, SIBLING_DIGEST_EXEMPTION_ROW_KEYS, SIBLING_DIGEST_EXEMPTION_STATUS, SIBLING_DIGEST_PATTERN_RE, SIBLING_DIGEST_SECTION_ANCHOR, SIBLING_DIGEST_SECTION_PATH, CONTENT_ADDRESSED_HEX64, CONTENT_ADDRESSED_SUITE_TAGGED_TOKEN, PROFILE_ID_RE, PROFILE_ID_TOKEN_RE, Path, ROOT, schema_validator, SCHEMA_ID_RE, SCHEMA_ID_TOKEN_RE, declared_schema_inputs, SPEC_ROOT, SUPPLY_EXEMPTION_REGISTRY_PATH, TRUST_DOMAIN_PATTERN, VECTOR_GROUP_ID_RE, YAML_REF_RE, _FSM_ABSENT, _FSM_CONTRACT_KEYS, _FSM_TEMPLATE_KEYS, _supply_load_exemptions, _supply_resolve_ref, _supply_schema_files, all_json_files, canonical_json, json, load_contract_json as load_json, load_yaml, markdown_files, markdown_section_body, markdown_section_digest, re, read_text, resolve_json_pointer, split_ref, walk_json
from .schema_members import walk_pointer


def check_trust_domain_constraints(lint: Lint) -> None:
    """Require every protocol trust-domain field to resolve to one canonical schema."""
    schema_paths = sorted((ARTIFACTS / "schemas").glob("*.schema.json"))
    schema_docs: dict[str, Any] = {}
    for path in schema_paths:
        data = load_json(lint, path)
        if isinstance(data, dict):
            schema_docs[path.name] = data
    def resolve_terminal(owner_name: str, node: Any) -> Any:
        seen: set[tuple[str, str]] = set()
        while isinstance(node, dict) and isinstance(node.get("$ref"), str):
            ref = node["$ref"]
            file_part, _, fragment = ref.partition("#")
            target_name = owner_name if file_part in ("", ".") else file_part.removeprefix("./")
            if "/" in target_name:
                return None
            key = (target_name, fragment)
            if key in seen:
                return None
            seen.add(key)
            target_doc = schema_docs.get(target_name)
            if target_doc is None:
                return None
            try:
                node = resolve_json_pointer(target_doc, f"#{fragment}" if fragment else "#")
            except KeyError:
                return None
            owner_name = target_name
        return node

    for path in schema_paths:
        data = schema_docs.get(path.name)
        if not isinstance(data, dict):
            continue
        for json_path, value, key in walk_json(data):
            if key != "properties" or not isinstance(value, dict):
                continue
            for field, field_schema in value.items():
                if not (
                    field == "trust_domain"
                    or field == "trust_domain_id"
                    or field.endswith("_trust_domain")
                ):
                    continue
                terminal = resolve_terminal(path.name, field_schema)
                if not isinstance(terminal, dict) or terminal.get("pattern") != TRUST_DOMAIN_PATTERN:
                    lint.fail(
                        path,
                        f"{json_path}.{field} must resolve to "
                        "common-ids.schema.json#/$defs/trust_domain; bare scope aliases are forbidden",
                    )


def check_presence_contract(lint, path, pointer, node):
    """Validate direct property declarations, including objects that omit explicit type:'object'."""
    if node.get("type") != "object" and not isinstance(node.get("properties"), dict):
        return
    if node.get("type") != "object":
        if any(
            seg in ("if", "then", "else", "not") or seg.startswith(("allOf[", "oneOf[", "anyOf["))
            for seg in pointer.split(".")
        ):
            return

    from .core import load_json as load_document

    def nullable(value, owner=path, seen=frozenset()):
        if not isinstance(value, dict):
            return False
        ref = value.get("$ref")
        if isinstance(ref, str):
            file, _, fragment = ref.partition("#")
            if "/" not in file.removeprefix("./") and ":" not in file:
                target = owner.with_name(file.removeprefix("./")) if file else owner
                key = (target, fragment)
                if key not in seen:
                    try:
                        resolved = resolve_json_pointer(load_document(lint, target), "#" + fragment)
                    except (KeyError, ValueError, IndexError, TypeError):
                        lint.fail(owner, f"{pointer}: unresolved presence reference {ref}")
                    else:
                        if nullable(resolved, target, seen | {key}):
                            return True
        kind = value.get("type")
        return (
            kind == "null"
            or isinstance(kind, list) and "null" in kind
            or None in value.get("enum", [])
            or value.get("const", False) is None
            or any(nullable(branch, owner, seen) for key in ("oneOf", "anyOf", "allOf") for branch in value.get(key, []))
        )

    effective_required = set(node.get("required", []))
    for member in node.get("allOf", []):
        if isinstance(member, dict):
            effective_required.update(member.get("required", []))
            ref = member.get("$ref")
            if isinstance(ref, str):
                file, _, fragment = ref.partition("#")
                if "/" not in file.removeprefix("./") and ":" not in file:
                    target = path.with_name(file.removeprefix("./")) if file else path
                    try:
                        resolved_base = resolve_json_pointer(load_document(lint, target), "#" + fragment)
                        if isinstance(resolved_base, dict):
                            effective_required.update(resolved_base.get("required", []))
                    except (KeyError, ValueError, IndexError, TypeError):
                        pass

    for key, value in node.get("properties", {}).items():
        if not nullable(value) or key in effective_required:
            continue
        if value.get("x-arkret-presence-semantics") == "distinct":
            continue
        # Scan direction is mandatory in its selected branch. Other arms forbid it.
        arms = node.get("oneOf", [])
        if arms and all(key in arm.get("required", []) or
                        arm.get("not") == {"required": [key]} for arm in arms):
            continue
        # Managed device CAS exists only on the managed authorization branch.
        if any(key in rule.get("then", {}).get("required", []) and
               {"required": [key]} in rule.get("else", {}).get("not", {}).get("anyOf", [])
               for rule in node.get("allOf", [])):
            continue
        lint.fail(path, f"{pointer}.properties.{key}: optional nullable member lacks distinct presence semantics")


def check_foundational_schema_dependency_direction(lint: Lint) -> None:
    """Keep foundational lexical schemas below operation DTO schemas."""
    path = ARTIFACTS / "schemas" / "common-ids.schema.json"
    document = load_json(lint, path)
    if not isinstance(document, dict):
        return

    def visit(node: Any, pointer: str) -> None:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                target = ref.partition("#")[0].removeprefix("./")
                if target.endswith("-operations.schema.json"):
                    lint.fail(
                        path,
                        f"{pointer or '/'} points upward to operation schema {target}; "
                        "canonical lexical terminals belong in common-ids.schema.json",
                    )
            for key, child in node.items():
                visit(child, f"{pointer}/{key}")
        elif isinstance(node, list):
            for index, child in enumerate(node):
                visit(child, f"{pointer}/{index}")

    visit(document, "")



class _ReferenceFiles:
    """Reuse file work within one check. Each occurrence still validates its own pointer."""

    def __init__(self) -> None:
        self.root = ROOT.resolve()
        self.paths: dict[Path, Path] = {}
        self.documents: dict[Path, Any] = {}

    def resolve(self, path: Path) -> Path:
        if path not in self.paths:
            self.paths[path] = path.resolve()
        return self.paths[path]

    def document(self, path: Path) -> Any:
        if path not in self.documents:
            self.documents[path] = json.loads(path.read_text(encoding="utf-8"))
        return self.documents[path]


def ensure_relative_file(
    lint: Lint, owner: Path, base: Path, ref: str, label: str, *, files: _ReferenceFiles | None = None
) -> Path | None:
    if files is None:
        files = _ReferenceFiles()
    if ref.startswith("#"):
        # Local fragments are just as capable of drifting as cross-file ones.
        # Validate them against the owning JSON document instead of treating
        # the absence of a file component as success.
        ensure_cross_file_pointer(lint, owner, owner, ref, label, files=files)
        return owner
    ref_path = split_ref(ref)
    if not ref_path:
        return None
    target = files.resolve(base / ref_path)
    try:
        target.relative_to(files.root)
    except ValueError:
        lint.fail(owner, f"{label} escapes repository: {ref}")
        return None
    if not target.exists():
        lint.fail(owner, f"{label} target does not exist: {ref}")
        return target
    ensure_cross_file_pointer(lint, owner, target, ref, label, files=files)
    return target


SCHEMA_ANNOTATION_POINTER_RE = re.compile(
    r"(?P<ref>(?:(?:\.\.?/)|(?:[A-Za-z0-9_.-]+/))*"
    r"[A-Za-z0-9_.-]+\.schema\.json#/"
    r"[A-Za-z0-9_$~%./-]*[A-Za-z0-9_$~%/-])"
)


def ensure_schema_annotation_pointers(
    lint: Lint, owner: Path, annotation: str, label: str, *, files: _ReferenceFiles | None = None
) -> None:
    """Resolve machine-recognizable schema pointers in comments and descriptions."""
    for match in SCHEMA_ANNOTATION_POINTER_RE.finditer(annotation):
        ref = match.group("ref")
        try:
            owner.relative_to(ARTIFACTS)
        except ValueError:
            base = owner.parent
        else:
            if ref.startswith("schemas/"):
                base = ARTIFACTS
            elif "/" not in ref.split("#", 1)[0]:
                base = ARTIFACTS / "schemas"
            else:
                base = owner.parent
        ensure_relative_file(lint, owner, base, ref, f"{label} schema pointer", files=files)


_STABLE_CORE_ID_FIELDS = {
    "principal_id",
    "actor_id",
    "controller_principal_id",
    "service_id",
    "recipient_principal_id",
    "target_principal_id",
}


_DID_REF_TARGETS = {
    "did",
    "webvh_did",
    "human_principal_did",
    "did_key_did",
}

_INLINE_DID_KEY_ENCODING_POINTERS = {
    "common-ids.schema.json#/$defs/agent_did/pattern",
    "common-ids.schema.json#/$defs/device_key_did/pattern",
    "keys-operations.schema.json#/$defs/did_key/pattern",
}

# A namespace pattern is written in DID shape but is not a DID: at least one
# segment is the wildcard, so the value never denotes a resolvable identifier and
# no shared DID type can express it.  Each pointer is registered exactly, so a
# real DID literal still cannot hide behind this category.
_NAMESPACE_DID_PATTERN_POINTERS: set[str] = set()


def check_stable_identity_fields_use_core_id(lint: Lint) -> None:
    """Stable business identity fields must never regress to bare/DID refs."""
    schema_root = ARTIFACTS / "schemas"
    for path in sorted(schema_root.rglob("*.json")):
        document = load_json(lint, path)
        if not isinstance(document, dict):
            continue
        for json_path, value, key in walk_json(document):
            if key != "properties" or not isinstance(value, dict):
                continue
            for field in sorted(_STABLE_CORE_ID_FIELDS & value.keys()):
                schema = value[field]
                if not isinstance(schema, dict):
                    continue
                refs = [
                    nested_value
                    for _, nested_value, nested_key in walk_json(schema)
                    if nested_key == "$ref" and isinstance(nested_value, str)
                ]
                forbidden_refs = [
                    ref
                    for ref in refs
                    if ref.rsplit("/", 1)[-1] in {
                        "did",
                        "webvh_did",
                        "human_principal_did",
                        "did_key_did",
                    }
                ]
                if forbidden_refs:
                    lint.fail(
                        path,
                        f"{json_path}.{field}: stable identity field must reference did_core_id, got {forbidden_refs}",
                    )



def ensure_cross_file_pointer(
    lint: Lint, owner: Path, target: Path, ref: str, label: str, *, files: _ReferenceFiles | None = None
) -> None:
    """Resolve the ``#/...`` fragment of a cross-file ``$ref`` inside the target document.

    Checking only that the *file* exists lets a deleted ``$defs`` entry survive every gate and
    surface much later as a downstream schema-compile failure. Pruning a shared schema is exactly
    when that happens, so the pointer itself is verified here.
    """
    if "#" not in ref or target.suffix != ".json":
        return
    fragment = ref.split("#", 1)[1]
    if not fragment.startswith("/"):
        return
    try:
        document = (files if files is not None else _ReferenceFiles()).document(target)
    except (OSError, json.JSONDecodeError):
        return
    node: Any = document
    for raw in fragment.lstrip("/").split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and token in node:
            node = node[token]
            continue
        if isinstance(node, list) and token.isdigit() and int(token) < len(node):
            node = node[int(token)]
            continue
        lint.fail(
            owner,
            f"{label} points at a missing location in {target.name}: {ref}",
        )
        return



def _classify_event_reference_field(
    name: str, file_name: str, path: list[str]
) -> str:
    if name == "prev_refs":
        return "complete_event_id"
    if name == "event_digest" or name.endswith(("_event_digest", "_event_digests")):
        return "digest_copy_or_commitment"
    if file_name == "event-envelope.schema.json" and path == ["$defs", "external_ref"] and name == "event_id":
        return "external_event_namespace"
    if name == "event_id" or name.endswith(("_event_id", "_event_ids", "_event_ref", "_event_refs")):
        return "complete_event_id"
    return "event_reference_shape_unclassified"


def _walk_event_reference_fields(
    value: Any, path: list[str], rows: list[dict[str, str]], file_name: str
) -> None:
    if isinstance(value, dict):
        properties = value.get("properties")
        if isinstance(properties, dict):
            for name in properties:
                if (
                    name in {"prev_refs", "event_id", "event_digest"}
                    or name.endswith(
                        (
                            "_event_id",
                            "_event_ids",
                            "_event_ref",
                            "_event_refs",
                            "_event_digest",
                            "_event_digests",
                        )
                    )
                ):
                    rows.append(
                        {
                            "schema": file_name,
                            "json_pointer": "/" + "/".join(path + ["properties", name]),
                            "field": name,
                            "classification": _classify_event_reference_field(name, file_name, path),
                        }
                    )
        for key, child in value.items():
            _walk_event_reference_fields(
                child, path + [key.replace("~", "~0").replace("/", "~1")], rows, file_name
            )
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _walk_event_reference_fields(child, path + [str(index)], rows, file_name)


def check_event_reference_inventory(lint: Lint) -> None:
    path = ARTIFACTS / "schemas"
    rows: list[dict[str, str]] = []
    for schema_file in sorted(path.glob("*.json")):
        doc = load_json(lint, schema_file)
        if doc is not None:
            _walk_event_reference_fields(doc, [], rows, schema_file.name)
    rows.sort(key=lambda row: (row["schema"], row["json_pointer"]))
    event_schema = load_json(lint, path / "event-envelope.schema.json")
    if isinstance(event_schema, dict) and "prev_refs" in event_schema.get("properties", {}):
        lint.fail(path, "event-envelope.prev_refs is retired; predecessor linkage belongs to StreamCommit")
    commit_schema = load_json(lint, path / "stream-commit.schema.json")
    if isinstance(commit_schema, dict) and "previous_commit_id" not in commit_schema.get("properties", {}):
        lint.fail(path, "stream-commit.previous_commit_id is required for per-stream continuity")
    valid = {"complete_event_id", "digest_copy_or_commitment", "external_event_namespace"}
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or row.get("classification") not in valid:
            lint.fail(path, f"fields[{index}] has invalid classification")



def check_schema_refs(lint: Lint, known: dict[str, set[str]]) -> None:
    files = _ReferenceFiles()
    # The current-wire rejection guard intentionally names forbidden fields
    # that are absent from active registries.
    drift_tracking_files = {"forbidden-wire-fields.json"}
    for path in all_json_files():
        data = load_json(lint, path)
        if data is None:
            continue
        schema_ids: set[str] = set()
        profile_ids: set[str] = set()

        definitions = declared_schema_inputs(path, data)

        def visit(value: Any, json_path: str) -> None:
            if isinstance(value, dict):
                if path.name != "event-envelope-negative-fixture.json":
                    event_id = value.get("event_id")
                    if isinstance(event_id, str):
                        for ref_key in ("prev_refs", "auth_refs"):
                            refs = value.get(ref_key)
                            if isinstance(refs, list) and event_id in refs:
                                lint.fail(
                                    path,
                                    f"{json_path}.{ref_key} contains its own event_id {event_id}",
                                )
                for key, child in value.items():
                    child_path = f"{json_path}.{key}"
                    schema_ids.update(SCHEMA_ID_TOKEN_RE.findall(key))
                    profile_ids.update(PROFILE_ID_TOKEN_RE.findall(key))
                    if key == "$ref" and isinstance(child, str):
                        ensure_relative_file(
                            lint, path, path.parent, child, f"{child_path} $ref", files=files
                        )
                    if key in {"$comment", "description"} and isinstance(child, str):
                        ensure_schema_annotation_pointers(lint, path, child, child_path, files=files)
                    visit(child, child_path)
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    visit(child, f"{json_path}[{index}]")
            elif isinstance(value, str):
                if definitions.get(json_path) != value:
                    schema_ids.update(SCHEMA_ID_TOKEN_RE.findall(value))
                profile_ids.update(PROFILE_ID_TOKEN_RE.findall(value))

        visit(data, "$")
        if path.name in drift_tracking_files:
            continue
        # This KAT carries the input to ak.schema.define, so its schema ids are
        # definitions under test rather than references to the current registry.
        if path.name != "schema-definition-validator-kat.json":
            for schema_id in schema_ids:
                if schema_id not in known["schema_ids"]:
                    lint.fail(path, f"unknown schema id reference: {schema_id}")
        for profile_id in profile_ids:
            if profile_id not in known["profiles"]:
                lint.fail(path, f"unknown profile reference: {profile_id}")

    for yaml_path in sorted((ARTIFACTS / "openapi").glob("*.yaml")) + sorted((ARTIFACTS / "bindings").glob("*.yaml")):
        text = yaml_path.read_text(encoding="utf-8")
        for ref in YAML_REF_RE.findall(text):
            ensure_relative_file(lint, yaml_path, yaml_path.parent, ref, "$ref", files=files)
        for schema_id in SCHEMA_ID_TOKEN_RE.findall(text):
            if schema_id not in known["schema_ids"]:
                lint.fail(yaml_path, f"unknown schema id reference: {schema_id}")
        for profile_id in PROFILE_ID_TOKEN_RE.findall(text):
            if profile_id not in known["profiles"]:
                lint.fail(yaml_path, f"unknown profile reference: {profile_id}")



def check_security_transaction_schema_closure(lint: Lint) -> None:
    """Require single-submit Recovery and bound one-shot revocation."""
    path = ARTIFACTS / "schemas" / "security-transaction.schema.json"
    data = load_json(lint, path)
    defs = data.get("$defs") if isinstance(data, dict) else None
    if not isinstance(defs, dict):
        lint.fail(path, "security transaction schema must define $defs")
        return

    if data.get("oneOf") != [{"$ref": "#/$defs/recovery_transaction_completion"}]:
        lint.fail(path, "only durable Recovery completion is a transaction result")
    approval = defs.get("device_revoke_approval", {})
    fields = {"issuer_id", "station_id", "account_id", "authorizing_device_id", "device_generation",
              "revoke_event_id", "issued_at", "expires_at", "verification_method", "signature"}
    if (set(approval.get("required", [])) != fields or set(approval.get("properties", {})) != fields
            or approval.get("additionalProperties") is not False
            or approval.get("x-arkret-signature-domain") != "ak.device_revoke_approval.v1"):
        lint.fail(path, "device revoke approval must bind the exact event, issuer, generation, device and expiry")
    create = defs.get("recovery_create_request_body", {})
    if set(create.get("properties", {})) != {"kind", "recovery_receipt"} or set(create.get("required", [])) != {"kind", "recovery_receipt"} or create.get("additionalProperties") is not False:
        lint.fail(path, "Recovery create must contain only kind and the sole signed recovery_receipt")
    result = defs.get("recovery_transaction_completion", {})
    result_fields = {"transaction_id", "kind", "account_id", "created_at", "recovery_receipt", "completion_attestation"}
    if set(result.get("properties", {})) != result_fields or set(result.get("required", [])) != result_fields or result.get("additionalProperties") is not False:
        lint.fail(path, "Recovery result must contain the immutable receipt and real completion, never prepared state")
    receipt_path = ARTIFACTS / "schemas" / "recovery-receipt.schema.json"
    receipt = load_json(lint, receipt_path)
    if not isinstance(receipt, dict):
        return
    receipt_props = receipt.get("properties", {})
    forbidden_receipt = {"transaction_request_digest", "prepared_plan_digest", "reanchor_event_id", "authorization_event_id", "recovery_session_snapshot_digest"}
    if forbidden_receipt & set(receipt_props):
        lint.fail(receipt_path, "RecoveryReceipt must not duplicate plan/request digests or inline Event IDs")
    unit = receipt_props.get("recovery_unit", {})
    events = unit.get("properties", {}).get("events", {})
    if events.get("minItems") != 2 or events.get("maxItems") != 2 or events.get("items") is not False:
        lint.fail(receipt_path, "Recovery unit must have exactly two closed ordered submission slots")
    for slot, kind in zip(events.get("prefixItems", []), ["ak.device.reanchor", "ak.device.authorize"]):
        parts = slot.get("allOf", [])
        if len(parts) != 2 or parts[0] != {"$ref": "./service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission"} or parts[1].get("properties", {}).get("event", {}).get("properties", {}).get("kind", {}).get("const") != kind:
            lint.fail(receipt_path, "Recovery slot must preserve original EventAdmissionSubmission and its exact kind")
    if len(events.get("prefixItems", [])) != 2:
        lint.fail(receipt_path, "Recovery unit must define both submission slots")
    if receipt_props.get("session_grant_ref", {}).get("$ref") != "./common-ids.schema.json#/$defs/session_grant_ref":
        lint.fail(receipt_path, "RecoveryReceipt must authenticate the complete portable issuer grant reference")
    fixture_path = ARTIFACTS / "fixtures" / "security-transaction-resilience-fixture.json"
    fixture = load_json(lint, fixture_path)
    if isinstance(fixture, dict):
        from tools.generators.lib.recovery_commit_kat import check_fixture
        for error in check_fixture(fixture):
            lint.fail(fixture_path, error)
        cases = {row.get("name") for row in fixture.get("schema_validation_cases", []) if isinstance(row, dict)}
        if not {"single_submit_recovery_receipt", "single_submit_recovery_result"} <= cases:
            lint.fail(fixture_path, "single-submit Recovery request/result schema cases are incomplete")

def check_stated_digest_suite_sources(lint: Lint) -> None:
    """Keep domain-selectable Blob material and fixed-SHA identities/CAS digests disjoint.

    This is deliberately a closed path check, not a natural-language algorithm
    guesser. Each covered field either declares a machine suite source or uses the
    fixed sha256_digest definition selected by its owning contract.
    """
    schema_dir = ARTIFACTS / "schemas"
    security_path = schema_dir / "security-transaction.schema.json"
    event_payload_path = schema_dir / "event-payload.schema.json"
    dto_path = schema_dir / "service-operation-dtos.schema.json"
    erasure_path = schema_dir / "erasure-receipt.schema.json"
    genesis_path = schema_dir / "realm-genesis.schema.json"

    security = load_json(lint, security_path)
    event_payload = load_json(lint, event_payload_path)
    dto = load_json(lint, dto_path)
    erasure = load_json(lint, erasure_path)
    genesis = load_json(lint, genesis_path)
    if not all(isinstance(value, dict) for value in (
        security, event_payload, dto, erasure, genesis
    )):
        return

    mls_fields = (
        (event_payload_path, event_payload, "mls_genesis_payload"),
        (dto_path, dto, "MlsGroupStateMaterialRequestBody"),
        (dto_path, dto, "MlsGroupStateMaterialResponseBody"),
    )
    for path, document, def_name in mls_fields:
        properties = document.get("$defs", {}).get(def_name, {}).get("properties", {})
        for field in ("group_info_ref", "ratchet_tree_ref"):
            node = properties.get(field, {}) if isinstance(properties, dict) else {}
            if node.get("$ref") != "./common-ids.schema.json#/$defs/blob_ref":
                lint.fail(path, f"$defs/{def_name}.{field} must reference ./common-ids.schema.json#/$defs/blob_ref")
            if "x-arkret-digest-suite-source" in node:
                lint.fail(path, f"$defs/{def_name}.{field} must not restore a Realm-selected digest suite source")

    erasure_defs = erasure.get("$defs", {})
    if "subject_ref" in erasure_defs:
        lint.fail(erasure_path, "erasure-receipt.schema.json must not retain mixed $defs/subject_ref")
    target_branches = {
        branch.get("$ref")
        for branch in erasure_defs.get("erasure_target_ref", {}).get("oneOf", [])
        if isinstance(branch, dict)
    }
    required_target_refs = {
        "./common-ids.schema.json#/$defs/did_core_id",
        "./common-ids.schema.json#/$defs/space_id",
        "./common-ids.schema.json#/$defs/blob_ref",
        "./string-profiles.schema.json#/$defs/prefixed_digest",
    }
    if not required_target_refs <= target_branches:
        lint.fail(
            erasure_path,
            "erasure_target_ref must reference canonical did_core_id, space_id, blob_ref and prefixed_digest",
        )
    linkage = erasure.get("properties", {}).get("verification_linkage", {})
    if linkage.get("minProperties") != 1:
        lint.fail(erasure_path, "verification_linkage must enforce minProperties=1")
    commit_inclusion = linkage.get("properties", {}).get("commit_inclusion", {})
    if commit_inclusion.get("$ref") != "./authority-commit-operations.schema.json#/$defs/committed_event_ref":
        lint.fail(
            erasure_path,
            "verification_linkage.commit_inclusion must reference authority-commit-operations.schema.json#/$defs/committed_event_ref",
        )
    auth_branches = {
        branch.get("$ref")
        for branch in erasure_defs.get("redaction_authorization_ref", {}).get("oneOf", [])
        if isinstance(branch, dict)
    }
    expected_auth_refs = {
        "./common-ids.schema.json#/$defs/event_id",
        "#/$defs/policy_id",
        "./common-ids.schema.json#/$defs/account_status_record_id",
    }
    if auth_branches != expected_auth_refs:
        lint.fail(
            erasure_path,
            "redaction_authorization_ref must be closed over event_id, policy_id and account_status_record_id",
        )

    founding = genesis.get("$defs", {}).get("founding_device_descriptor", {})
    founding_members = _members(founding)
    for removed in ("device_key_digest", "hpke_key_digest"):
        if removed in founding_members:
            lint.fail(genesis_path, f"founding_device_descriptor must not restore derived {removed}")
def _members(node: Any) -> set[str]:
    if not isinstance(node, dict):
        return set()
    required = node.get("required")
    properties = node.get("properties")
    return set(required if isinstance(required, list) else []) | set(
        properties if isinstance(properties, dict) else {}
    )


def _check_aead_carrier_mirrors(lint: Lint, schema_dir: Path) -> None:
    """Keep the non-Event AEAD carriers free of rebuilt-AAD and algorithm mirrors.

    encoding.md section 10 forbids, inside one AEAD carrier, an aad_digest that
    the carrier's own canonical header rebuilds and an algorithm copy fixed by
    its profile or group state. The Signal proof likewise injects created_at
    from the outer sent_at instead of carrying it (encoding.md section 6).
    """
    signal_path = schema_dir / "signal-envelope.schema.json"
    file_transfer_path = schema_dir / "file-transfer.schema.json"
    signal = load_json(lint, signal_path)
    file_transfer = load_json(lint, file_transfer_path)
    if isinstance(signal, dict):
        encrypted_payload = signal.get("properties", {}).get("encrypted_payload", {})
        if "aad_digest" in _members(encrypted_payload):
            lint.fail(signal_path, "signal encrypted_payload must not mirror its rebuilt AAD as aad_digest")
        key_ref = encrypted_payload.get("properties", {}).get("key_ref") if isinstance(encrypted_payload, dict) else None
        if "algorithm" in _members(key_ref):
            lint.fail(signal_path, "signal key_ref must not mirror the algorithm fixed by aead_profile and group state")
        signal_proof = signal.get("$defs", {}).get("signal_proof", {})
        if "created_at" in _members(signal_proof):
            lint.fail(signal_path, "signal_proof must inject created_at from the outer sent_at instead of carrying it")
        if not isinstance(signal_proof, dict) or signal_proof.get("x-arkret-binding-field-sources") != {"created_at": "sent_at", "envelope_digest": "sha256(JCS(envelope without proof))"}:
            lint.fail(signal_path, "signal_proof must declare x-arkret-binding-field-sources created_at=sent_at")
    if isinstance(file_transfer, dict):
        key_envelope = file_transfer.get("$defs", {}).get("key_envelope", {})
        if "aad_digest" in _members(key_envelope):
            lint.fail(file_transfer_path, "file-transfer key_envelope must not mirror its rebuilt HPKE AAD as aad_digest")


def contact_write_errors(defs: dict, operations: dict) -> list[str]:
    """Check each signed request and both mutually exclusive outcomes."""
    errors = []
    prefix = "schemas/contact-operations.schema.json#/$defs/"

    def closed(node, required, optional=()):
        return (isinstance(node, dict) and node.get("type") == "object"
                and node.get("additionalProperties") is False
                and node.get("required") == required
                and set(node.get("properties", {})) == set(required).union(optional)
                and not any(k in node for k in ("oneOf", "anyOf", "patternProperties", "$ref")))

    failed = defs.get("contact_operation_failed_response_body", {})
    if (not closed(failed, ["status", "reason_code"])
            or failed["properties"]["status"] != {"const": "failed"}
            or failed["properties"]["reason_code"].get("enum") != ["contact_round_conflict", "contact_terminal"]):
        errors.append("Contact failed outcome must be closed over round mismatch and normal termination")

    receipt = ["acceptance_receipt_digest"]
    head = ["head_event_id", "revision"]
    for route, action, kind, fields in (
        ("command.request", "request", "requested", receipt),
        ("command.respond", "respond", "accepted", receipt + head),
        ("command.reject", "reject", "rejected", receipt),
        ("scope.command.update", "scope_update", "scope.update", head),
        ("command.tombstone", "tombstone", "tombstone", head),
    ):
        op = operations.get(f"ak.self.contact.{route}.v1", {})
        request = "contact_" + ("accept" if action == "respond" else action) + "_request_body"
        response = f"contact_{action}_response_body"
        keys = [p for p in op.get("http_binding", {}).get("parameters", [])
                if p.get("name", "").lower() == "idempotency-key"]
        if (op.get("idempotency_mechanism") != "idempotency_key"
                or len(keys) != 1 or keys[0].get("in") != "header" or keys[0].get("required") is not True
                or op.get("request_schema_ref") != prefix + request
                or op.get("response_schema_ref") != prefix + response):
            errors.append(f"Contact {action} binding must select one required header and its own DTOs")
        body = defs.get(request, {})
        optional = ["introduction_evidence"] if action == "request" else []
        if (not closed(body, ["signed_event"], optional)
                or body["properties"]["signed_event"].get("allOf") != [
                    {"$ref": "./principal-operations.schema.json#/$defs/signed_event"},
                    {"properties": {"kind": {"const": "ak.contact." + kind}}, "required": ["kind"]}]
                or (optional and body["properties"]["introduction_evidence"].get("$ref")
                    != "#/$defs/contact_introduction_evidence")):
            errors.append(f"Contact {action} must accept one closed original signed Event")
        branches = defs.get(response, {}).get("oneOf", [])
        if (len(branches) != 2 or not closed(branches[0], ["status", *fields])
                or branches[0]["properties"]["status"] != {"const": "accepted"}
                or branches[1] != {"$ref": "#/$defs/contact_operation_failed_response_body"}):
            errors.append(f"Contact {action} must have exactly its accepted projection and failed outcome")
    return errors


def check_canonical_wire_source_closure(lint: Lint) -> None:
    """Check signed Event sources, Contact outcomes and canonical wire projections."""
    schema_dir = ARTIFACTS / "schemas"
    principal_path = schema_dir / "principal-operations.schema.json"
    contact_path = schema_dir / "contact-operations.schema.json"
    agent_path = schema_dir / "agent-operations.schema.json"
    cleanup_path = schema_dir / "agent-membership-cascade.schema.json"
    account_data_path = schema_dir / "account-data-encrypted-value.schema.json"
    key_backup_path = schema_dir / "key-backup.schema.json"
    active_series_path = schema_dir / "key-backup-active-series.schema.json"
    principal = load_json(lint, principal_path)
    contact = load_json(lint, contact_path)
    agent = load_json(lint, agent_path)
    cleanup = load_json(lint, cleanup_path)
    account_data = load_json(lint, account_data_path)
    key_backup = load_json(lint, key_backup_path)
    active_series = load_json(lint, active_series_path)
    if not all(isinstance(value, dict) for value in (
        principal,
        contact,
        agent,
        cleanup,
        account_data,
        key_backup,
        active_series,
    )):
        return

    principal_defs = principal.get("$defs", {})
    if principal_defs.get("signed_event") != {"$ref": "./event-envelope.schema.json"}:
        lint.fail(principal_path, "signed_event must reference the canonical Event envelope")
    registry = load_json(lint, ARTIFACTS / "registry" / "operation-registry.json") or {}
    operations = {row["operation"]: row for row in registry.get("operations", [])}
    for error in contact_write_errors(contact.get("$defs", {}), operations):
        lint.fail(contact_path, error)

    cleanup_defs = cleanup.get("$defs", {})
    cleanup_record = cleanup_defs.get("agent_cleanup_record") if isinstance(cleanup_defs, dict) else None
    cleanup_required = set(cleanup_record.get("required", [])) if isinstance(cleanup_record, dict) else set()
    cleanup_properties = set(cleanup_record.get("properties", {})) if isinstance(cleanup_record, dict) else set()
    if isinstance(cleanup_defs, dict) and "agent_cleanup_pending_record" in cleanup_defs:
        lint.fail(cleanup_path, "agent cleanup must not retain the obsolete pending-record wire name")
    if "status" in cleanup_required or "status" in cleanup_properties:
        lint.fail(cleanup_path, "agent cleanup must derive status from deadline and completion evidence")

    account_required = set(account_data.get("required", []))
    account_properties = set(account_data.get("properties", {}))
    duplicated_account_digests = sorted(
        {"aad_digest", "ciphertext_digest"} & (account_required | account_properties)
    )
    if duplicated_account_digests:
        lint.fail(account_data_path, f"account-data envelope duplicates local digests {duplicated_account_digests}")

    _check_aead_carrier_mirrors(lint, schema_dir)

    generation_ref = "./recovery-session.schema.json#/$defs/device_generation"
    backup_commit_ref = key_backup.get("properties", {}).get("source_commit_ref", {})
    shared_checkpoint = './key-backup.schema.json#/properties/source_commit_ref'
    series_commit_ref = (backup_commit_ref if active_series.get('properties', {}).get('source_commit_ref', {}).get('$ref') == shared_checkpoint else {})
    for path, commit_ref in (
        (key_backup_path, backup_commit_ref),
        (active_series_path, series_commit_ref),
    ):
        field = commit_ref.get("properties", {}).get("device_generation", {})
        if field.get("$ref") != generation_ref:
            lint.fail(
                path,
                "source_commit_ref.device_generation must reuse the canonical PCR generation integer",
            )

    sidecar_outcome = principal_defs.get("sidecar_ensure_response_body") if isinstance(principal_defs, dict) else None
    branches = sidecar_outcome.get("oneOf", []) if isinstance(sidecar_outcome, dict) else []
    for branch in branches:
        properties = branch.get("properties", {})
        if "sidecar_id" in properties or "sidecar_id" in branch.get("required", []):
            lint.fail(principal_path, "Sidecar outcome duplicates the derived identity")

    pair_path = schema_dir / "device-pairing.schema.json"
    pairing = load_json(lint, pair_path)
    if not isinstance(pairing, dict):
        return
    defs = pairing.get("$defs", {})
    for name, required, optional in (
        ("account_device_pair_request_body", {"pairing_code", "device_pairing_request_id", "authorize_event"}, {"claim_request_id"}),
        ("device_pairing_create_request_body", {"target_proof", "candidate_pop"}, {"display_name", "device_metadata"}),
        ("device_metadata", set(), {"platform", "app_id", "app_version"}),
    ):
        shape = defs.get(name, {})
        if (set(shape.get("required", [])) != required
                or set(shape.get("properties", {})) != required | optional
                or shape.get("additionalProperties") is not False):
            lint.fail(pair_path, f"device pair commit duplicates or omits frozen fields in {name}")
    if {"account_device_pair_request_body", "account_device_pair_response_body", "device_metadata"} & set(agent.get("$defs", {})):
        lint.fail(agent_path, "pairing DTOs must have a single schema owner")


def check_agent_runtime_scope_registry(lint: Lint, known: dict[str, set[str]]) -> None:
    path = ARTIFACTS / "registry" / "agent-runtime-scope-registry.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return

    expected_layers = {
        "provision": "agent_key_scope_reauthorization_required",
        "key_authorization": "agent_key_scope_reauthorization_required",
        "session": "agent_session_scope_refresh_required",
    }
    layers = data.get("layers")
    observed_layers = {
        row.get("layer"): row.get("missing_reason")
        for row in layers or []
        if isinstance(row, dict)
    }
    if observed_layers != expected_layers:
        lint.fail(path, f"layers must equal the closed three-layer migration map: {expected_layers}")

    capability_sets = data.get("capability_sets") or {}
    if set(capability_sets) != {"interactive_chat", "e2ee", "realtime_call"}:
        lint.fail(path, "capability_sets must contain exactly interactive_chat, e2ee and realtime_call")
    expected_selection_rule = "any_activation_operation_present_in_authorizing_key_actions"
    expected_interactive = {
        "ak.self.committed_event.stream.subscribe.v1",
        "ak.self.committed_event.read.scan.v1",
        "ak.self.events.command.submit.v1",
    }
    expected_e2ee = {
        "ak.self.keys.keypackages.command.upload.v1",
        "ak.self.keys.keypackages.command.revoke.v1",
        "ak.self.keys.keypackages.command.consume.v1",
        "ak.self.keys.keypackage_claim.read.resolve.v1",
        "ak.self.keys.keypackage_disposal.read.resolve.v1",
    }
    expected_activation = {
        "interactive_chat": expected_interactive,
        "realtime_call": {
            "ak.self.call.ice_configuration.read.resolve.v1",
            "ak.self.call.invitation.command.send.v1",
            "ak.self.call.media_token.exchange.issue.v1",
        },
        "e2ee": expected_e2ee,
    }
    interactive = set((capability_sets.get("interactive_chat") or {}).get("mandatory_operations") or [])
    e2ee = set((capability_sets.get("e2ee") or {}).get("mandatory_operations") or [])
    if interactive != expected_interactive:
        lint.fail(path, f"interactive_chat mandatory operations drift: {sorted(interactive)}")
    if e2ee != expected_e2ee:
        lint.fail(path, f"e2ee mandatory operations drift: {sorted(e2ee)}")
    activation_operations: set[str] = set()
    for capability_name, expected_operations in expected_activation.items():
        rule = capability_sets.get(capability_name) or {}
        if rule.get("selection_rule") != expected_selection_rule:
            lint.fail(path, f"{capability_name} must use the closed exact-any selection rule")
        observed = rule.get("activation_operations") or []
        if len(observed) != len(set(observed)):
            lint.fail(path, f"{capability_name} repeats an activation operation")
        observed_set = set(observed)
        if observed_set != expected_operations:
            lint.fail(path, f"{capability_name} activation operations drift: {sorted(observed_set)}")
        mandatory = set(rule.get("mandatory_operations") or [])
        if capability_name == "realtime_call":
            if mandatory != {
                "ak.self.call.ice_configuration.read.resolve.v1", "ak.self.call.invitation.command.send.v1",
                "ak.self.signal.command.send.v1", "ak.self.signal.stream.subscribe.v1",
            }:
                lint.fail(path, f"realtime_call mandatory operations drift: {sorted(mandatory)}")
        elif not mandatory <= observed_set:
            lint.fail(
                path,
                f"{capability_name} mandatory operations are not activation operations: "
                f"{sorted(mandatory - observed_set)}",
            )
        activation_operations.update(observed_set)

    feature_operations = {
        operation_id
        for values in (data.get("feature_additions") or {}).values()
        for operation_id in (values if isinstance(values, list) else [])
    }
    for operation_id in sorted(activation_operations | interactive | e2ee | feature_operations):
        if operation_id not in known["operation_ids"]:
            lint.fail(path, f"unknown Agent runtime scope operation: {operation_id}")

    profiles_path = ARTIFACTS / "profiles" / "conformance-profiles.json"
    profiles = load_json(lint, profiles_path) or {}
    requirements = profiles.get("profile_requirements") or {}
    core_endpoints = {
        row.get("operation")
        for row in (requirements.get("ak.profile.core_event_store.v1") or {}).get("operation_requirements", [])
        if isinstance(row, dict)
    }
    if "ak.self.committed_event.read.scan.v1" not in core_endpoints:
        lint.fail(profiles_path, "core_event_store must require the stream scan operation")
    child_endpoints = (requirements.get("ak.profile.station_events_api.v1") or {}).get("operation_requirements")
    if child_endpoints != []:
        lint.fail(profiles_path, "station_events_api must inherit the parent endpoint set without duplicating it")
    runtime_endpoints = {
        row.get("operation")
        for row in (requirements.get("ak.profile.agent_runtime.v1") or {}).get("operation_requirements", [])
        if isinstance(row, dict)
    }
    media_endpoints = {
        row.get("operation")
        for profile in ("ak.profile.webrtc_media.v1", "ak.profile.media_service_binding.v1")
        for row in requirements[profile]["operation_requirements"]
    }
    rtc = capability_sets.get("realtime_call") or {}
    required_media = expected_activation["realtime_call"] | set(rtc.get("mandatory_operations") or [])
    if not required_media <= media_endpoints:
        lint.fail(profiles_path, f"missing RTC operations: {sorted(required_media - media_endpoints)}")
    required_runtime = activation_operations - expected_activation["realtime_call"]
    if not required_runtime <= runtime_endpoints:
        lint.fail(profiles_path, f"agent_runtime missing activation operations: {sorted(required_runtime - runtime_endpoints)}")

    mapping_path = ARTIFACTS / "registry" / "operations-error-mapping.json"
    mapping = load_json(lint, mapping_path) or {}
    mapped_reasons = {
        row.get("operation"): set(row.get("operation_specific") or [])
        for row in mapping.get("operations", [])
        if isinstance(row, dict)
    }
    layer_reasons = set(expected_layers.values())
    expected_by_operation = {
        "ak.self.agent.command.provision.v1": {
            "agent_key_scope_reauthorization_required",
        },
        "ak.self.events.command.submit.v1": {
            "agent_key_scope_reauthorization_required",
        },
        "ak.gate.account.session_grant.command.issue.v1": layer_reasons,
    }
    for operation_id, expected_reasons in expected_by_operation.items():
        observed_reasons = mapped_reasons.get(operation_id, set()) & layer_reasons
        if observed_reasons != expected_reasons:
            lint.fail(
                mapping_path,
                f"{operation_id} Agent runtime diagnosis reasons drift: "
                f"expected={sorted(expected_reasons)} observed={sorted(observed_reasons)}",
            )


def check_profile_requirements(lint: Lint, known: dict[str, set[str]]) -> None:
    path = ARTIFACTS / "profiles" / "conformance-profiles.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return

    requirements = data.get("profile_requirements")
    if not isinstance(requirements, dict):
        lint.fail(path, "missing profile_requirements matrix")
        return

    declared_profiles: set[str] = set()
    for key, values in data.items():
        if key.endswith("_profiles") and key != "candidate_profiles" and isinstance(values, list):
            declared_profiles.update(
                item for item in values if isinstance(item, str) and item.startswith("ak.profile.")
            )

    candidate_raw = data.get("candidate_profiles", [])
    candidate_profiles = {
        item
        for item in (candidate_raw if isinstance(candidate_raw, list) else [])
        if isinstance(item, str)
    }
    if declared_profiles & candidate_profiles:
        lint.fail(
            path,
            f"active *_profiles overlaps candidate_profiles: {sorted(declared_profiles & candidate_profiles)}",
        )

    roles = data.get("profile_roles")
    allowed_profile_roles = {"admin", "client", "directory", "gateway", "interop", "server"}
    if not isinstance(roles, dict):
        lint.fail(path, "missing profile_roles map")
    else:
        if set(roles) != declared_profiles:
            lint.fail(
                path,
                "profile_roles key set must equal active declared *_profiles "
                f"(missing={sorted(declared_profiles - set(roles))}, extra={sorted(set(roles) - declared_profiles)})",
            )
        if candidate_profiles & set(roles):
            lint.fail(
                path,
                f"candidate_profiles must not appear in profile_roles: {sorted(candidate_profiles & set(roles))}",
            )
        for pid, role_val in roles.items():
            if not isinstance(role_val, str) or role_val not in allowed_profile_roles:
                lint.fail(path, f"profile_roles[{pid}] must be one of {sorted(allowed_profile_roles)}, got {role_val!r}")

    if candidate_profiles & set(requirements):
        lint.fail(
            path,
            f"candidate_profiles must not appear in profile_requirements: {sorted(candidate_profiles & set(requirements))}",
        )
    profile_sets = data.get("profile_sets", {})
    if isinstance(profile_sets, dict):
        for set_name, members in profile_sets.items():
            if isinstance(members, list):
                leaked = sorted(candidate_profiles & {m for m in members if isinstance(m, str)})
                if leaked:
                    lint.fail(path, f"profile_sets.{set_name} must not include candidate_profiles: {leaked}")
    cert_tiers = (data.get("certification_tiers") or {}).get("tiers", {})
    if isinstance(cert_tiers, dict):
        for tier_name, tier_obj in cert_tiers.items():
            if isinstance(tier_obj, dict) and isinstance(tier_obj.get("profiles"), list):
                leaked = sorted(candidate_profiles & {m for m in tier_obj["profiles"] if isinstance(m, str)})
                if leaked:
                    lint.fail(
                        path,
                        f"certification_tiers.tiers.{tier_name}.profiles must not include candidate_profiles: {leaked}",
                    )

    for profile_id in sorted(declared_profiles - set(requirements.keys())):
        lint.fail(path, f"profile_requirements missing declared profile: {profile_id}")
    for extra_profile_id in sorted(set(requirements.keys()) - declared_profiles):
        lint.fail(path, f"profile_requirements key is not an active declared profile: {extra_profile_id}")

    fixture_files = {fixture.name for fixture in (ARTIFACTS / "fixtures").glob("*.json")}
    fixture_documents = {
        fixture.name: load_json(lint, fixture)
        for fixture in (ARTIFACTS / "fixtures").glob("*.json")
    }
    vector_registry = load_json(lint, ARTIFACTS / "registry" / "vector-registry.json")
    feature_registry = (load_json(lint, ARTIFACTS / "registry" / "contract-registry.json") or {}).get("feature_registry", {})
    registered_features = {
        row.get("feature")
        for row in (feature_registry or {}).get("features", [])
        if isinstance(row, dict) and isinstance(row.get("feature"), str)
    }
    event_payload_schema_path = ARTIFACTS / "schemas" / "event-payload.schema.json"
    event_payload_schema = load_json(lint, event_payload_schema_path)
    applet_registration_payload = (
        event_payload_schema.get("$defs", {}).get("applet_registration_payload", {})
        if isinstance(event_payload_schema, dict)
        else {}
    )
    vector_ids = {
        row.get("vector")
        for row in (vector_registry or {}).get("vectors", [])
        if isinstance(row, dict) and isinstance(row.get("vector"), str)
    }
    required_keys = {
        "enforcement_phases",
        "operation_requirements",
        "required_event_kinds",
        "rejected_event_kinds",
        "required_schemas",
        "required_fixtures",
        "optional_extensions",
        "feature_discovery",
    }

    for profile_id, requirement in requirements.items():
        if profile_id not in declared_profiles:
            lint.fail(path, f"profile_requirements key is not a declared active profile id: {profile_id}")
        if not isinstance(requirement, dict):
            lint.fail(path, f"{profile_id} requirement must be an object")
            continue
        if "role" in requirement:
            lint.fail(path, f"{profile_id} duplicates role inside profile_requirements; profile_roles is sole source")
        if "summary" in requirement:
            lint.fail(path, f"{profile_id} uses summary for profile metadata; use description")
        for missing_key in sorted(required_keys - set(requirement.keys())):
            lint.fail(path, f"{profile_id} missing {missing_key}")

        for inherited in requirement.get("inherits", []):
            if inherited not in declared_profiles:
                lint.fail(path, f"{profile_id} inherits unknown or candidate profile: {inherited}")

        phases = requirement.get("enforcement_phases")
        allowed_phases = {
            "build",
            "conformance",
            "startup_claim_guard",
            "peer_eligibility",
            "runtime_negotiation",
            "runtime_admission",
        }
        if not isinstance(phases, list) or not phases or len(phases) != len(set(phases)):
            lint.fail(path, f"{profile_id} enforcement_phases must be a non-empty unique array")
            phases = []
        for phase in phases:
            if phase not in allowed_phases:
                lint.fail(path, f"{profile_id} has unknown enforcement phase: {phase!r}")
        if {"runtime_negotiation", "runtime_admission"}.intersection(phases):
            for field in ("wire_selector_refs", "normative_effect_refs"):
                refs = requirement.get(field)
                if not isinstance(refs, list) or not refs or not all(
                    isinstance(ref, str) and ref for ref in refs
                ):
                    lint.fail(path, f"{profile_id} runtime enforcement requires non-empty {field}")

        operation_requirements = requirement.get("operation_requirements")
        if not isinstance(operation_requirements, list):
            lint.fail(path, f"{profile_id} operation_requirements must be an array")
            operation_requirements = []
        seen_operation_requirements: set[tuple[str, str, str]] = set()
        for index, operation_requirement in enumerate(operation_requirements):
            label = f"{profile_id}.operation_requirements[{index}]"
            if not isinstance(operation_requirement, dict) or set(operation_requirement) != {
                "direction",
                "operation",
                "binding_kind",
            }:
                lint.fail(path, f"{label} must use the closed direction/operation_id/binding_kind shape")
                continue
            direction = operation_requirement.get("direction")
            operation_id = operation_requirement.get("operation")
            binding_kind = operation_requirement.get("binding_kind")
            if direction not in {"provide", "consume"}:
                lint.fail(path, f"{label}.direction must be provide or consume")
            if operation_id not in known["operation_ids"]:
                lint.fail(path, f"{label} requires unknown operation_id: {operation_id}")
            if binding_kind not in {"http_json", "websocket", "tus"}:
                lint.fail(path, f"{label} has unknown binding_kind: {binding_kind}")
            identity = (str(direction), str(operation_id), str(binding_kind))
            if identity in seen_operation_requirements:
                lint.fail(path, f"{label} duplicates {identity}")
            seen_operation_requirements.add(identity)

        for event_kind in requirement.get("required_event_kinds", []):
            if isinstance(event_kind, str) and event_kind.startswith("wire_scope:"):
                continue
            if event_kind not in known["event_kinds"]:
                lint.fail(path, f"{profile_id} requires unknown Event.kind: {event_kind}")

        for event_kind in requirement.get("rejected_event_kinds", []):
            if isinstance(event_kind, str) and event_kind.startswith("wire_scope:"):
                scope = event_kind.split(":", 1)[1]
                if scope not in {"durable_event", "actor_private_event"}:
                    lint.fail(path, f"{profile_id} rejects unknown wire_scope: {event_kind}")
                continue
            if event_kind not in known["event_kinds"]:
                lint.fail(path, f"{profile_id} rejects unknown Event.kind: {event_kind}")

        for schema_id in requirement.get("required_schemas", []):
            if schema_id not in known["schema_ids"]:
                lint.fail(path, f"{profile_id} requires unknown schema: {schema_id}")

        required_features = requirement.get("required_features", [])
        if (
            not isinstance(required_features, list)
            or any(not isinstance(item, str) for item in required_features)
            or len(required_features) != len(set(required_features))
        ):
            lint.fail(path, f"{profile_id} required_features must be a unique array")
        else:
            for feature_id in required_features:
                if feature_id not in registered_features:
                    lint.fail(path, f"{profile_id} requires unregistered feature: {feature_id!r}")

        for constraint_kind in requirement.get("required_constraint_kinds", []):
            if constraint_kind not in known["constraint_types"]:
                lint.fail(path, f"{profile_id} requires invalid constraint_kind: {constraint_kind}")

        if "owner_grant_authority_actions" in requirement:
            lint.fail(
                path,
                f"{profile_id}: owner_grant_authority_actions is retired; a profile action "
                "is owner-grantable only when the reducer profile's compiled "
                "ak.realm.owner grant_authority_rule includes that exact action "
                "(capabilities.md section 3.2)",
            )

        authority_rule_keys = {
            "issuer_action",
            "issuer_owner_authority_allowed",
            "grantable_action",
            "required_registration_event_kind",
            "required_claimed_profile",
            "required_constraint_kind",
            "required_constraint_subkind",
            "subject_binding",
            "scope_binding",
            "epoch_binding",
            "requested_action_binding",
        }
        for rule_family in ("non_event_grant_authority_rules", "event_grant_authority_rules"):
            for index, rule in enumerate(requirement.get(rule_family, [])):
                label = f"{profile_id}.{rule_family}[{index}]"
                if not isinstance(rule, dict) or set(rule.keys()) != authority_rule_keys:
                    lint.fail(path, f"{label} must use the closed non-event authority rule shape")
                    continue
                if rule.get("issuer_action") not in known["capability_actions"]:
                    lint.fail(path, f"{label} issuer_action is not registered")
                if not isinstance(rule.get("issuer_owner_authority_allowed"), bool):
                    lint.fail(path, f"{label}.issuer_owner_authority_allowed must be a boolean")
                if rule_family == "event_grant_authority_rules" and (
                    profile_id != "ak.profile.applet_bridge.v1"
                    or rule.get("grantable_action") != "ak.realm.ghost.create"
                    or rule.get("issuer_action") != "ak.realm.admin"
                    or rule.get("issuer_owner_authority_allowed") is not False
                ):
                    lint.fail(path, f"{label} must bind exact Bridge Ghost issuance to an explicit Realm admin")
                if rule.get("grantable_action") not in known["capability_actions"]:
                    lint.fail(path, f"{label} grantable_action is not registered")
                if rule.get("required_registration_event_kind") not in known["event_kinds"]:
                    lint.fail(path, f"{label} required_registration_event_kind is not registered")
                if rule.get("required_claimed_profile") not in known["profiles"]:
                    lint.fail(path, f"{label} required_claimed_profile is not registered")
                if rule.get("required_constraint_kind") not in known["constraint_types"]:
                    lint.fail(path, f"{label} required_constraint_kind is not registered")
                if rule.get("required_constraint_subkind") != "applet_authority":
                    lint.fail(path, f"{label} uses an unsupported constraint subkind")
                expected_bindings = {
                    "subject_binding": "registration.service_id",
                    "scope_binding": "grant.resource_exact_installation_effective_scope",
                    "epoch_binding": "constraint.registration_epoch_exact_registration",
                    "requested_action_binding": "grant.action_in_registration.requested_scopes",
                }
                for field, expected in expected_bindings.items():
                    if rule.get(field) != expected:
                        lint.fail(path, f"{label}.{field} must equal {expected}")
                if rule.get("required_registration_event_kind") == "ak.applet.registration":
                    registration_required = applet_registration_payload.get("required", [])
                    registration_properties = applet_registration_payload.get("properties", {})
                    if "claimed_profiles" not in registration_required:
                        lint.fail(
                            event_payload_schema_path,
                            f"{label} requires durable claimed_profiles but applet registration does not require it",
                        )
                    if "claimed_profiles" not in registration_properties:
                        lint.fail(
                            event_payload_schema_path,
                            f"{label} requires durable claimed_profiles but applet registration does not define it",
                        )

        for fixture in requirement.get("required_fixtures", []):
            if fixture not in fixture_files:
                lint.fail(path, f"{profile_id} requires missing fixture: {fixture}")

        for vector_id in requirement.get("required_vectors", []):
            if vector_id not in vector_ids:
                lint.fail(path, f"{profile_id} requires unknown vector: {vector_id}")

        for runner_suite in requirement.get("required_runner_suites", []):
            if not isinstance(runner_suite, dict):
                lint.fail(path, f"{profile_id} required_runner_suites entry must be an object")
                continue
            fixture = runner_suite.get("artifact_fixture")
            entrypoint = runner_suite.get("entrypoint")
            if not isinstance(fixture, str) or fixture not in fixture_documents:
                lint.fail(path, f"{profile_id} runner suite references missing fixture: {fixture!r}")
                continue
            fixture_document = fixture_documents[fixture]
            fixture_runner = fixture_document.get("runner")
            if not isinstance(fixture_runner, dict):
                lint.fail(path, f"{profile_id} runner suite fixture {fixture} has no runner")
                continue
            if entrypoint is not None and fixture_runner.get("entrypoint") != entrypoint:
                lint.fail(path, f"{profile_id} runner suite entrypoint does not match {fixture}")

        feature_discovery = requirement.get("feature_discovery")
        if not isinstance(feature_discovery, dict):
            lint.fail(path, f"{profile_id} feature_discovery must be an object")
        else:
            assertions = feature_discovery.get("required")
            if not isinstance(assertions, list):
                lint.fail(path, f"{profile_id} feature_discovery.required must be a list")
            elif any(isinstance(item, str) and item.startswith("ak.feature.") for item in assertions):
                lint.fail(
                    path,
                    f"{profile_id} feature_discovery.required must contain conformance assertion names, "
                    "not feature IDs; use top-level required_features",
                )
            if not isinstance(feature_discovery.get("unsupported_optional"), str):
                lint.fail(path, f"{profile_id} feature_discovery.unsupported_optional must be a string")



def check_keypackage_claim_unsigned_projection(lint: Lint) -> None:
    schema_path = ARTIFACTS / "schemas" / "keypackage-operations.schema.json"
    data = load_json(lint, schema_path)
    defs = data.get("$defs", {}) if isinstance(data, dict) else {}
    signed = defs.get("keypackages_claim_request_body", {}) if isinstance(defs, dict) else {}
    unsigned = defs.get("peer_keypackages_claim_fields", {}) if isinstance(defs, dict) else {}
    if not isinstance(signed, dict) or not isinstance(unsigned, dict):
        lint.fail(schema_path, "KeyPackage claim signed and unsigned request definitions must exist")
        return

    transport_members = {"service_binding", "requester_authorization"}
    signed_properties = signed.get("properties", {})
    unsigned_properties = unsigned.get("properties", {})
    if not isinstance(signed_properties, dict) or not isinstance(unsigned_properties, dict):
        lint.fail(schema_path, "KeyPackage claim request properties must be objects")
        return
    projected_properties = {
        key: value for key, value in signed_properties.items() if key not in transport_members
    }
    if projected_properties != unsigned_properties:
        lint.fail(
            schema_path,
            "peer_keypackages_claim_fields properties must equal the signed claim request projection excluding service_binding and requester_authorization",
        )
    signed_required = [
        key for key in signed.get("required", []) if key not in transport_members
    ]
    if signed_required != unsigned.get("required"):
        lint.fail(
            schema_path,
            "peer_keypackages_claim_fields required[] must preserve the signed request business-member order",
        )
    if signed.get("allOf") != unsigned.get("allOf"):
        lint.fail(schema_path, "KeyPackage claim signed and unsigned selector branches must be identical")

    fixture_path = ARTIFACTS / "fixtures" / "keypackage-lifecycle-fixture.json"
    if not fixture_path.exists():
        return
    fixture = load_json(lint, fixture_path)
    rows = fixture.get("unsigned_selector_transcripts", []) if isinstance(fixture, dict) else []
    expected_branches = {"device", "agent"}
    seen_branches: set[str] = set()
    selector_fields = {
        "target_device_ids",
        "target_agent_account_id",
        "target_agent_verification_method",
        "target_agent_key_authorize_event_id",
    }
    for index, row in enumerate(rows if isinstance(rows, list) else []):
        if not isinstance(row, dict):
            lint.fail(fixture_path, f"unsigned_selector_transcripts[{index}] must be an object")
            continue
        branch = row.get("branch")
        unsigned_request = row.get("unsigned_request")
        if branch not in expected_branches or not isinstance(unsigned_request, dict):
            lint.fail(fixture_path, f"unsigned_selector_transcripts[{index}] has an invalid branch or request")
            continue
        seen_branches.add(branch)
        present = set(unsigned_request) & selector_fields
        required_by_branch = {
            "device": {"target_device_ids"},
            "agent": {
                "target_agent_account_id",
                "target_agent_verification_method",
                "target_agent_key_authorize_event_id",
            },
        }[branch]
        if present != required_by_branch:
            lint.fail(fixture_path, f"unsigned_selector_transcripts[{index}] does not preserve its exact selector branch")
        canonical = canonical_json(unsigned_request)
        if row.get("canonical_jcs") != canonical:
            lint.fail(fixture_path, f"unsigned_selector_transcripts[{index}].canonical_jcs drifted")
        digest = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if row.get("request_digest") != digest:
            lint.fail(fixture_path, f"unsigned_selector_transcripts[{index}].request_digest drifted")
    if seen_branches != expected_branches:
        lint.fail(fixture_path, "unsigned selector transcripts must cover device and agent exactly")


def check_sdk_conformance_contract(lint: Lint) -> None:
    path = ARTIFACTS / "profiles" / "conformance-profiles.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return
    contract = data.get("sdk_conformance_contract")
    if not isinstance(contract, dict):
        lint.fail(path, "missing sdk_conformance_contract")
        return
    if contract.get("contract_version") != "1":
        lint.fail(path, "sdk_conformance_contract.contract_version must be '1'")
    evidence_kinds = contract.get("evidence_kinds")
    if not isinstance(evidence_kinds, list) or not evidence_kinds:
        lint.fail(path, "sdk_conformance_contract.evidence_kinds must be non-empty")
        evidence_kinds = []
    clauses = contract.get("clauses")
    if not isinstance(clauses, list) or not clauses:
        lint.fail(path, "sdk_conformance_contract.clauses must be non-empty")
        return
    seen: set[str] = set()
    allowed_grades = {"V", "A", "U"}
    for index, clause in enumerate(clauses):
        label = f"sdk_conformance_contract.clauses[{index}]"
        if not isinstance(clause, dict):
            lint.fail(path, f"{label} must be an object")
            continue
        clause_id = clause.get("clause_id")
        if not isinstance(clause_id, str) or not re.fullmatch(r"AK-SDK-[0-9]{3}", clause_id):
            lint.fail(path, f"{label}.clause_id must be AK-SDK-NNN")
        elif clause_id in seen:
            lint.fail(path, f"{label}.clause_id duplicates {clause_id}")
        else:
            seen.add(clause_id)
        grades = clause.get("grades")
        if not isinstance(grades, list) or not grades or any(grade not in allowed_grades for grade in grades):
            lint.fail(path, f"{label}.grades must be a non-empty subset of V/A/U")
        required_evidence = clause.get("required_evidence")
        if not isinstance(required_evidence, list) or not required_evidence:
            lint.fail(path, f"{label}.required_evidence must be non-empty")
        elif any(kind not in evidence_kinds for kind in required_evidence):
            lint.fail(path, f"{label}.required_evidence contains an unknown evidence kind")
        source_anchor = clause.get("source_anchor")
        if not isinstance(source_anchor, str) or not source_anchor.startswith("spec/v1/zh/") or "#" not in source_anchor:
            lint.fail(path, f"{label}.source_anchor must reference a stable zh/ heading")
    expected_ids = {f"AK-SDK-{index:03d}" for index in range(1, 25)}
    if seen != expected_ids:
        lint.fail(path, "sdk_conformance_contract must define exactly AK-SDK-001 through AK-SDK-024")

    schema_path = ROOT / "tools" / "data" / "sdk-conformance-claim.schema.json"
    fixture_path = ROOT / "tools" / "data" / "sdk-conformance-claim-fixture.json"
    if not schema_path.is_file():
        lint.fail(path, "sdk_conformance_contract requires tools/data/sdk-conformance-claim.schema.json")
    if not fixture_path.is_file():
        lint.fail(path, "sdk_conformance_contract requires tools/data/sdk-conformance-claim-fixture.json")



# Clause semantics are independent of the selector assigned by the registry.
CLAUSE_SELECTORS = {
    "AK-OP-001": "all_operations",
    "AK-OP-002": "openapi_protected_operations",
    "AK-OP-003": "write_operations",
    "AK-OP-004": "http_operations",
    "AK-OP-005": "all_operations",
    "AK-OP-006": "stream_operations",
    "AK-OP-007": "partial_outcome_operations",
    "AK-OP-008": "privacy_sensitive_operations",
}


def _operation_sets(rows: list, *, canonical: bool) -> dict[str, set[str]]:
    sets = {kind: set() for kind in CLAUSE_SELECTORS.values()}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(op := row.get("operation"), str):
            continue
        sets["all_operations"].add(op)
        if row.get("http"):
            sets["http_operations"].add(op)
        binding = row.get("http_binding")
        if isinstance(binding, dict) and binding.get("security"):
            sets["openapi_protected_operations"].add(op)
        if canonical:
            write = is_write_operation(op)
            parts = op.rsplit(".", 3)
            stream = len(parts) == 4 and parts[1] == "stream"
        else:
            # retry_safe=false still declares a write. Foundation checks the values.
            write = "idempotency_mechanism" in row
            stream = row.get("success_shape_kind") == "event_stream"
        if write:
            sets["write_operations"].add(op)
        if stream:
            sets["stream_operations"].add(op)
    return sets


def check_operation_clause_registry(lint: Lint) -> None:
    clause_path = ARTIFACTS.parents[2] / "tools/data/registries/operation-clause-registry.json"
    operation_path = ARTIFACTS / "registry" / "operation-registry.json"
    clause_data = load_json(lint, clause_path)
    operation_data = load_json(lint, operation_path)
    if not isinstance(clause_data, dict) or not isinstance(operation_data, dict):
        return
    clauses = clause_data.get("clauses")
    operations = operation_data.get("operations")
    if not isinstance(clauses, list) or not clauses:
        lint.fail(clause_path, "operation clause registry must contain clauses")
        return
    if not isinstance(operations, list):
        return

    contract_path = ARTIFACTS / "registry" / "contract-registry.json"
    contract = load_json(lint, contract_path)
    registry = contract.get("operation_registry") if isinstance(contract, dict) else None
    source = registry.get("operations") if isinstance(registry, dict) else None
    if not isinstance(source, list) or not source:
        lint.fail(contract_path, "missing canonical operations for clause coverage")
        return
    required = _operation_sets(source, canonical=True)
    selected = _operation_sets(operations, canonical=False)
    retry_ids = {
        row["operation"] for row in operations
        if isinstance(row, dict) and isinstance(row.get("operation"), str) and "retry_safe" in row
    }
    for op in sorted(retry_ids ^ selected["write_operations"]):
        lint.fail(operation_path, f"AK-OP-003 {op} has incomplete idempotency and retry declarations")
    definitions = clause_data.get("selector_definitions")
    for clause_id in ("AK-OP-007", "AK-OP-008"):
        kind = CLAUSE_SELECTORS[clause_id]
        definition = definitions.get(kind) if isinstance(definitions, dict) else None
        ids = definition.get("operation_ids") if isinstance(definition, dict) else None
        if not isinstance(ids, list) or not ids:
            lint.fail(clause_path, f"{clause_id} requires non-empty {kind}.operation_ids")
            continue
        for op in ids:
            if not isinstance(op, str) or op not in required["all_operations"]:
                lint.fail(clause_path, f"{clause_id} unknown operation {op!r}")
            elif op in required[kind]:
                lint.fail(clause_path, f"{clause_id} duplicate operation {op}")
            else:
                required[kind].add(op)
        selected[kind] = required[kind] & selected["all_operations"]

    seen: set[str] = set()
    for index, clause in enumerate(clauses):
        label = f"clauses[{index}]"
        if not isinstance(clause, dict):
            lint.fail(clause_path, f"{label} must be an object")
            continue
        clause_id = clause.get("clause_id")
        if not isinstance(clause_id, str) or not re.fullmatch(r"AK-OP-[0-9]{3}", clause_id):
            lint.fail(clause_path, f"{label}.clause_id must be AK-OP-NNN")
            continue
        if clause_id in seen:
            lint.fail(clause_path, f"duplicate operation clause {clause_id}")
        seen.add(clause_id)
        selector = clause.get("selector")
        selector_kind = selector.get("kind") if isinstance(selector, dict) else None
        if clause.get("status") != "active":
            lint.fail(clause_path, f"{clause_id} must be active")
        if not isinstance(selector_kind, str) or selector_kind not in selected:
            lint.fail(clause_path, f"{clause_id} has unknown selector kind {selector_kind!r}")
            continue
        expected = CLAUSE_SELECTORS.get(clause_id)
        if expected:
            missing = required[expected] - selected[selector_kind]
            extra = selected[selector_kind] - required[expected]
            # Distinct selectors may currently expand to identical operation sets.
            if selector_kind != expected or missing or extra:
                lint.fail(
                    clause_path,
                    f"{clause_id} expected {expected}, got {selector_kind}; "
                    f"missing={sorted(missing)}, extra={sorted(extra)}",
                )
        evidence = clause.get("required_evidence")
        if not isinstance(evidence, list) or not evidence or any(not isinstance(item, str) or not item for item in evidence):
            lint.fail(clause_path, f"{clause_id}.required_evidence must be a non-empty string list")
        refs = clause.get("source_refs")
        if not isinstance(refs, list) or not refs:
            lint.fail(clause_path, f"{clause_id}.source_refs must be non-empty")
        else:
            for ref in refs:
                if not isinstance(ref, str) or not ref.startswith("spec/v1/"):
                    lint.fail(clause_path, f"{clause_id} has invalid source ref {ref!r}")
                    continue
                relative = ref.split("#", 1)[0].removeprefix("spec/v1/")
                if not (SPEC_ROOT / relative).is_file():
                    lint.fail(clause_path, f"{clause_id} source ref does not exist: {ref}")

    if seen != CLAUSE_SELECTORS.keys():
        lint.fail(clause_path, "operation clause registry must define exactly AK-OP-001 through AK-OP-008")


def check_vector_group_requirements(lint: Lint, known: dict[str, set[str]]) -> None:
    # Conformance-vector groups are fixture/runner groupings, NOT ak.profile.*
    # capability-negotiation profiles. They live in their own ak.vector_group.*
    # namespace with a dedicated requirements matrix, kept out of profile_roles /
    # profile_requirements so the capability namespace stays pure.
    path = ARTIFACTS / "profiles" / "conformance-profiles.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return

    groups = data.get("vector_groups")
    requirements = data.get("vector_group_requirements")
    if not isinstance(groups, list):
        lint.fail(path, "missing vector_groups list")
        return
    if not isinstance(requirements, dict):
        lint.fail(path, "missing vector_group_requirements matrix")
        return

    group_ids: set[str] = set()
    for gid in groups:
        if not isinstance(gid, str) or not VECTOR_GROUP_ID_RE.fullmatch(gid):
            lint.fail(path, f"vector_groups entry has invalid vector-group id: {gid}")
        else:
            group_ids.add(gid)

    for gid in sorted(group_ids - set(requirements.keys())):
        lint.fail(path, f"vector_group_requirements missing declared vector group: {gid}")

    fixture_files = {fixture.name for fixture in (ARTIFACTS / "fixtures").glob("*.json")}
    required_keys = {
        "operation_requirements",
        "required_event_kinds",
        "rejected_event_kinds",
        "required_schemas",
        "required_fixtures",
        "optional_extensions",
        "feature_discovery",
    }

    for gid, requirement in requirements.items():
        if gid not in group_ids:
            lint.fail(path, f"vector_group_requirements key is not a declared vector group: {gid}")
        if not isinstance(requirement, dict):
            lint.fail(path, f"{gid} requirement must be an object")
            continue
        for missing_key in sorted(required_keys - set(requirement.keys())):
            lint.fail(path, f"{gid} missing {missing_key}")

        for index, operation_requirement in enumerate(requirement.get("operation_requirements", [])):
            label = f"{gid}.operation_requirements[{index}]"
            if not isinstance(operation_requirement, dict) or set(operation_requirement) != {
                "direction",
                "operation",
                "binding_kind",
            }:
                lint.fail(path, f"{label} must use the closed operation requirement shape")
                continue
            if operation_requirement.get("direction") != "consume":
                lint.fail(path, f"{label}.direction must be consume for a vector runner")
            if operation_requirement.get("operation") not in known["operation_ids"]:
                lint.fail(path, f"{label} requires unknown operation_id")
            if operation_requirement.get("binding_kind") != "http_json":
                lint.fail(path, f"{label}.binding_kind must be http_json")

        for event_kind in requirement.get("required_event_kinds", []):
            if isinstance(event_kind, str) and event_kind.startswith("wire_scope:"):
                continue
            if event_kind not in known["event_kinds"]:
                lint.fail(path, f"{gid} requires unknown Event.kind: {event_kind}")

        for event_kind in requirement.get("rejected_event_kinds", []):
            if isinstance(event_kind, str) and event_kind.startswith("wire_scope:"):
                continue
            if event_kind not in known["event_kinds"]:
                lint.fail(path, f"{gid} rejects unknown Event.kind: {event_kind}")

        for schema_id in requirement.get("required_schemas", []):
            if schema_id not in known["schema_ids"]:
                lint.fail(path, f"{gid} requires unknown schema: {schema_id}")

        for fixture in requirement.get("required_fixtures", []):
            if fixture not in fixture_files:
                lint.fail(path, f"{gid} requires missing fixture: {fixture}")

        feature_discovery = requirement.get("feature_discovery")
        if not isinstance(feature_discovery, dict):
            lint.fail(path, f"{gid} feature_discovery must be an object")
        else:
            if not isinstance(feature_discovery.get("required"), list):
                lint.fail(path, f"{gid} feature_discovery.required must be a list")
            if not isinstance(feature_discovery.get("unsupported_optional"), str):
                lint.fail(path, f"{gid} feature_discovery.unsupported_optional must be a string")



def payload_schema_contains_ref(value: Any) -> bool:
    if isinstance(value, dict):
        if "$ref" in value:
            return True
        return any(payload_schema_contains_ref(child) for child in value.values())
    if isinstance(value, list):
        return any(payload_schema_contains_ref(child) for child in value)
    return False



def collect_kind_selector_tokens(value: Any) -> set[str]:
    if not isinstance(value, dict):
        return set()
    tokens: set[str] = set()
    const_value = value.get("const")
    if isinstance(const_value, str):
        tokens.add(const_value)
    enum_values = value.get("enum")
    if isinstance(enum_values, list):
        tokens.update(item for item in enum_values if isinstance(item, str))
    return tokens



def collect_payload_dispatch_kinds(value: Any) -> set[str]:
    dispatched: set[str] = set()
    if isinstance(value, dict):
        if_schema = value.get("if")
        then_schema = value.get("then")
        if isinstance(if_schema, dict) and isinstance(then_schema, dict):
            then_properties = then_schema.get("properties")
            payload_schema = (
                then_properties.get("payload")
                if isinstance(then_properties, dict)
                else None
            )
            if payload_schema_contains_ref(payload_schema):
                if_properties = if_schema.get("properties")
                kind_schema = (
                    if_properties.get("kind")
                    if isinstance(if_properties, dict)
                    else None
                )
                dispatched.update(collect_kind_selector_tokens(kind_schema))
        for child in value.values():
            dispatched.update(collect_payload_dispatch_kinds(child))
    elif isinstance(value, list):
        for child in value:
            dispatched.update(collect_payload_dispatch_kinds(child))
    return dispatched



def collect_payload_dispatch_refs(value: Any) -> list[tuple[str, str]]:
    """Return every `(Event kind, payload schema ref)` dispatch."""
    refs: list[tuple[str, str]] = []
    if isinstance(value, dict):
        if_schema = value.get("if")
        then_schema = value.get("then")
        if isinstance(if_schema, dict) and isinstance(then_schema, dict):
            then_properties = then_schema.get("properties")
            payload_schema = (
                then_properties.get("payload")
                if isinstance(then_properties, dict)
                else None
            )
            ref = payload_schema.get("$ref") if isinstance(payload_schema, dict) else None
            if isinstance(ref, str):
                if_properties = if_schema.get("properties")
                kind_schema = (
                    if_properties.get("kind")
                    if isinstance(if_properties, dict)
                    else None
                )
                for kind in collect_kind_selector_tokens(kind_schema):
                    if kind.startswith("ak."):
                        refs.append((kind, ref))
        for child in value.values():
            refs.extend(collect_payload_dispatch_refs(child))
    elif isinstance(value, list):
        for child in value:
            refs.extend(collect_payload_dispatch_refs(child))
    return refs



def collect_payload_dispatch_pairs(value: Any) -> list[tuple[str, str]]:
    """Return `(kind, payload class name)` views of the canonical dispatch scan."""
    pairs: list[tuple[str, str]] = []
    for kind, ref in collect_payload_dispatch_refs(value):
        match = PAYLOAD_DISPATCH_REF_RE.search(ref)
        if match:
            pairs.append((kind, match.group(1)))
    return pairs



def check_composite_subject_terminal_types(
    lint: Lint,
    event_schema_path: Path,
    event_schema: Any,
) -> None:
    """Reject `state_selector` endpoints that are absent or not typed scalars.

    Single-field selectors and every composite component must exist in the
    payload class selected for the Event kind. Coalesce descriptors may share
    one descriptor across payload classes, but at least one candidate must
    resolve. Every resolved ordinary endpoint must be scalar. A
    `string_set_digest` component is checked against its stricter closed
    string-or-array schema contract and is treated as a string only after
    transformation.

    This gate read `cell_writes[].cell_subject` until 2026-09-18. The clean
    break renamed the array to `state_writes[]` and the member to
    `state_selector`, so every row loop below iterated an absent key and the
    gate reported success over every selector in the registry -- including four
    `ak.call.state` rows naming a `payload.recording_id` that
    `call_state_payload` does not have. A selector whose components do not
    resolve is not a cosmetic defect: it is the key the reducer writes under, so
    an unresolvable component means the row cannot be implemented at all.
    """
    event_registry_path = ARTIFACTS / "registry" / "event-kind-registry.json"
    event_registry = load_json(lint, event_registry_path)
    if not isinstance(event_registry, dict):
        return

    schema_cache: dict[Path, Any] = {event_schema_path.resolve(): event_schema}

    def schema_document(path: Path) -> Any:
        resolved = path.resolve()
        if resolved not in schema_cache:
            schema_cache[resolved] = load_json(lint, resolved)
        return schema_cache[resolved]

    def dereference(
        schema_path: Path,
        document: Any,
        node: Any,
        seen: set[tuple[Path, str]] | None = None,
    ) -> tuple[Path, Any, Any]:
        seen = set() if seen is None else seen
        while isinstance(node, dict) and isinstance(node.get("$ref"), str):
            ref = node["$ref"]
            file_ref, separator, fragment = ref.partition("#")
            target_path = (
                (schema_path.parent / file_ref).resolve()
                if file_ref
                else schema_path.resolve()
            )
            key = (target_path, fragment)
            if key in seen:
                return schema_path, document, {}
            seen.add(key)
            target_document = schema_document(target_path)
            if target_document is None:
                return target_path, {}, {}
            try:
                target = resolve_json_pointer(
                    target_document,
                    f"#{fragment}" if separator else "#",
                )
            except KeyError:
                lint.fail(event_registry_path, f"result selector schema ref not found: {ref}")
                return target_path, target_document, {}
            schema_path, document, node = target_path, target_document, target
        return schema_path, document, node

    def property_nodes(
        schema_path: Path,
        document: Any,
        node: Any,
        name: str,
        seen: set[int] | None = None,
    ) -> list[tuple[Path, Any, Any]]:
        schema_path, document, node = dereference(schema_path, document, node)
        if not isinstance(node, dict):
            return []
        seen = set() if seen is None else seen
        marker = id(node)
        if marker in seen:
            return []
        seen.add(marker)
        results: list[tuple[Path, Any, Any]] = []
        properties = node.get("properties")
        if isinstance(properties, dict) and name in properties:
            results.append((schema_path, document, properties[name]))
        for keyword in ("allOf", "oneOf", "anyOf"):
            branches = node.get(keyword)
            if isinstance(branches, list):
                for branch in branches:
                    results.extend(
                        property_nodes(schema_path, document, branch, name, seen.copy())
                    )
        return results

    def terminal_types(
        schema_path: Path,
        document: Any,
        node: Any,
        seen: set[int] | None = None,
    ) -> set[str]:
        schema_path, document, node = dereference(schema_path, document, node)
        if not isinstance(node, dict):
            return set()
        seen = set() if seen is None else seen
        marker = id(node)
        if marker in seen:
            return set()
        seen.add(marker)
        result: set[str] = set()
        declared = node.get("type")
        if isinstance(declared, str):
            result.add(declared)
        elif isinstance(declared, list):
            result.update(item for item in declared if isinstance(item, str))
        if "const" in node:
            value = node["const"]
            result.add(
                "null"
                if value is None
                else "boolean"
                if isinstance(value, bool)
                else "integer"
                if isinstance(value, int)
                else "number"
                if isinstance(value, float)
                else "string"
                if isinstance(value, str)
                else "array"
                if isinstance(value, list)
                else "object"
                if isinstance(value, dict)
                else "unknown"
            )
        enum = node.get("enum")
        if isinstance(enum, list):
            for value in enum:
                result.add(
                    "null"
                    if value is None
                    else "boolean"
                    if isinstance(value, bool)
                    else "integer"
                    if isinstance(value, int)
                    else "number"
                    if isinstance(value, float)
                    else "string"
                    if isinstance(value, str)
                    else "array"
                    if isinstance(value, list)
                    else "object"
                    if isinstance(value, dict)
                    else "unknown"
                )
        for keyword in ("allOf", "oneOf", "anyOf"):
            branches = node.get(keyword)
            if isinstance(branches, list):
                for branch in branches:
                    result.update(
                        terminal_types(schema_path, document, branch, seen.copy())
                    )
        return result

    def path_terminal_types(ref: str, payload_path: str) -> set[str] | None:
        file_ref, separator, fragment = ref.partition("#")
        schema_path = (
            (event_schema_path.parent / file_ref).resolve()
            if file_ref
            else event_schema_path.resolve()
        )
        document = schema_document(schema_path)
        if document is None:
            return None
        try:
            node = resolve_json_pointer(document, f"#{fragment}" if separator else "#")
        except KeyError:
            return None
        candidates = [(schema_path, document, node)]
        for segment in payload_path.removeprefix("payload.").split("."):
            next_candidates: list[tuple[Path, Any, Any]] = []
            for candidate_path, candidate_document, candidate in candidates:
                next_candidates.extend(
                    property_nodes(
                        candidate_path,
                        candidate_document,
                        candidate,
                        segment,
                    )
                )
            candidates = next_candidates
            if not candidates:
                return None
        result: set[str] = set()
        for candidate_path, candidate_document, candidate in candidates:
            result.update(
                terminal_types(candidate_path, candidate_document, candidate)
            )
        return result

    def path_terminal_nodes(
        ref: str, payload_path: str
    ) -> list[tuple[Path, Any, Any]] | None:
        file_ref, separator, fragment = ref.partition("#")
        schema_path = (
            (event_schema_path.parent / file_ref).resolve()
            if file_ref
            else event_schema_path.resolve()
        )
        document = schema_document(schema_path)
        if document is None:
            return None
        try:
            node = resolve_json_pointer(document, f"#{fragment}" if separator else "#")
        except KeyError:
            return None
        candidates = [(schema_path, document, node)]
        for segment in payload_path.removeprefix("payload.").split("."):
            next_candidates: list[tuple[Path, Any, Any]] = []
            for candidate_path, candidate_document, candidate in candidates:
                next_candidates.extend(
                    property_nodes(
                        candidate_path,
                        candidate_document,
                        candidate,
                        segment,
                    )
                )
            candidates = next_candidates
            if not candidates:
                return None
        return candidates

    def schema_variants(
        schema_path: Path,
        document: Any,
        node: Any,
        seen: set[int] | None = None,
    ) -> list[tuple[Path, Any, Any]]:
        schema_path, document, node = dereference(schema_path, document, node)
        if not isinstance(node, dict):
            return []
        seen = set() if seen is None else seen
        marker = id(node)
        if marker in seen:
            return []
        seen.add(marker)
        for keyword in ("oneOf", "anyOf"):
            branches = node.get(keyword)
            if isinstance(branches, list):
                result: list[tuple[Path, Any, Any]] = []
                for branch in branches:
                    result.extend(
                        schema_variants(
                            schema_path, document, branch, seen.copy()
                        )
                    )
                return result
        return [(schema_path, document, node)]

    def validate_string_set_schema(
        kind: str,
        source: str,
        component_ref: str,
    ) -> None:
        candidates: list[tuple[Path, Any, Any]] = []
        for ref in dispatch_refs.get(kind, []):
            nodes = path_terminal_nodes(ref, source)
            if nodes is not None:
                candidates.extend(nodes)
        variants: list[tuple[Path, Any, Any]] = []
        for candidate_path, candidate_document, candidate in candidates:
            variants.extend(
                schema_variants(candidate_path, candidate_document, candidate)
            )
        typed = [
            (
                terminal_types(variant_path, variant_document, variant),
                variant_path,
                variant_document,
                variant,
            )
            for variant_path, variant_document, variant in variants
        ]
        if not typed:
            lint.fail(
                event_registry_path,
                f"{component_ref} field {source!r} has no schema endpoint",
            )
            return
        present = {next(iter(types)) for types, *_ in typed if len(types) == 1}
        if any(len(types) != 1 for types, *_ in typed) or not present <= {"string", "array"}:
            lint.fail(
                event_registry_path,
                f"{component_ref} field {source!r} must resolve only to string or "
                "array<string>",
            )
            return
        if present == {"string"}:
            # A scope that is always one value -- ak.agent.provision pins
            # accountability_scope to the agent_operator const -- is the
            # narrowest case of the string branch, and normalization reads a
            # bare string as the one-element set. Requiring the array branch
            # here would force a union the payload never uses, purely to satisfy
            # a shape check. The two writers still agree on the set, which is
            # what the shared digest context is for.
            return
        if present != {"string", "array"}:
            lint.fail(
                event_registry_path,
                f"{component_ref} field {source!r} must be a closed string | array<string> union",
            )
            return
        string_shapes: list[Any] = []
        array_items: list[Any] = []
        for types, variant_path, variant_document, variant in typed:
            resolved_path, resolved_document, resolved = dereference(
                variant_path, variant_document, variant
            )
            if types == {"string"}:
                string_shapes.append(resolved)
                continue
            if not isinstance(resolved, dict):
                lint.fail(event_registry_path, f"{component_ref} array schema is malformed")
                continue
            if not isinstance(resolved.get("minItems"), int) or resolved["minItems"] < 1:
                lint.fail(
                    event_registry_path,
                    f"{component_ref} array schema must declare minItems >= 1",
                )
            if resolved.get("uniqueItems") is not True:
                lint.fail(
                    event_registry_path,
                    f"{component_ref} array schema must declare uniqueItems: true",
                )
            item = resolved.get("items")
            item_path, item_document, item = dereference(
                resolved_path, resolved_document, item
            )
            if terminal_types(item_path, item_document, item) != {"string"}:
                lint.fail(
                    event_registry_path,
                    f"{component_ref} array items must resolve only to string",
                )
            array_items.append(item)
        if len(string_shapes) != 1 or len(array_items) != 1:
            lint.fail(
                event_registry_path,
                f"{component_ref} must have exactly one string and one array variant",
            )
        elif canonical_json(string_shapes[0]) != canonical_json(array_items[0]):
            lint.fail(
                event_registry_path,
                f"{component_ref} string and array item variants must share one element schema",
            )

    dispatch_refs: dict[str, list[str]] = {}
    for kind, ref in collect_payload_dispatch_refs(event_schema):
        dispatch_refs.setdefault(kind, []).append(ref)

    def resolved_terminal_types(kind: str, source: str) -> tuple[bool, set[str]]:
        resolved_types: set[str] = set()
        resolved = False
        for ref in dispatch_refs.get(kind, []):
            types = path_terminal_types(ref, source)
            if types is not None:
                resolved = True
                resolved_types.update(types)
        return resolved, resolved_types

    def terminal_enum_values(
        schema_path: Path,
        document: Any,
        node: Any,
        seen: set[int] | None = None,
    ) -> set[Any]:
        schema_path, document, node = dereference(schema_path, document, node)
        if not isinstance(node, dict):
            return set()
        seen = set() if seen is None else seen
        marker = id(node)
        if marker in seen:
            return set()
        seen.add(marker)
        result: set[Any] = set()
        if "const" in node and isinstance(node["const"], (str, int, bool)):
            result.add(node["const"])
        enum = node.get("enum")
        if isinstance(enum, list):
            result.update(
                value for value in enum if isinstance(value, (str, int, bool))
            )
        for keyword in ("allOf", "oneOf", "anyOf"):
            branches = node.get(keyword)
            if isinstance(branches, list):
                for branch in branches:
                    result.update(
                        terminal_enum_values(
                            schema_path, document, branch, seen.copy()
                        )
                    )
        return result

    def reachable_selector_values(kind: str, selector: str) -> set[Any]:
        values: set[Any] = set()
        for ref in dispatch_refs.get(kind, []):
            nodes = path_terminal_nodes(ref, selector)
            for node_path, node_document, node in nodes or []:
                values.update(
                    terminal_enum_values(node_path, node_document, node)
                )
        return values

    def output_paths(kind: str, component: Any) -> list[str]:
        if isinstance(component, str):
            return [component]
        if not isinstance(component, dict):
            return []
        if isinstance(component.get("field"), str):
            return [component["field"]]
        branches = component.get("branches")
        if not isinstance(branches, dict):
            return []
        selector = component.get("selector")
        reachable = (
            reachable_selector_values(kind, selector)
            if isinstance(selector, str)
            else set()
        )
        return [
            branch["field"]
            for branch_name, branch in branches.items()
            if isinstance(branch, dict) and isinstance(branch.get("field"), str)
            and (not reachable or branch_name in reachable)
        ]

    allowed = {"string", "integer", "boolean", "null"}

    def validate_scalar_endpoint(
        kind: str,
        write_index: int,
        source: str,
        endpoint_ref: str,
        *,
        require_endpoint: bool = True,
    ) -> bool:
        if source in ENVELOPE_SUBJECT_SOURCES:
            return True
        if not source.startswith("payload."):
            return False
        resolved, resolved_types = resolved_terminal_types(kind, source)
        if not resolved:
            if require_endpoint:
                lint.fail(
                    event_registry_path,
                    f"{endpoint_ref} endpoint {source!r} has no schema endpoint",
                )
            return False
        has_scalar_variant = bool(resolved_types & allowed)
        non_scalar_variants = resolved_types - allowed
        if not has_scalar_variant:
            lint.fail(
                event_registry_path,
                f"{endpoint_ref} endpoint {source!r} must be a schema-declared "
                f"JSON string/integer/boolean/null scalar, got "
                f"{sorted(resolved_types) or ['untyped']}",
            )
        elif non_scalar_variants:
            lint.fail(
                event_registry_path,
                f"{endpoint_ref} endpoint {source!r} has forbidden "
                f"non-scalar schema variants {sorted(non_scalar_variants)}",
            )
        return True

    rows = event_registry.get("event_kinds")
    writes_seen = 0
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or not isinstance(row.get("event_kind"), str):
            continue
        kind = row["event_kind"]
        writes = row.get("state_writes")
        for write_index, write in enumerate(writes if isinstance(writes, list) else []):
            writes_seen += 1
            subject = write.get("state_selector") if isinstance(write, dict) else None
            if not isinstance(subject, dict):
                continue
            subject_kind = subject.get("kind")
            subject_ref = f"{kind} state_writes[{write_index}].state_selector"
            if subject_kind == "canonical_json":
                # canonical_json is only a components[]
                # descriptor (encoding.md 9.5.1). A top-level use has no row in the
                # 4.1 closed embedding table, so its wire id is undefined; spell it
                # as a single-component composite instead.
                lint.fail(
                    event_registry_path,
                    f"{subject_ref} uses canonical_json as a top-level subject kind; "
                    "wrap it as {\"kind\": \"composite\", \"components\": [{\"kind\": "
                    "\"canonical_json\", \"field\": ...}]}",
                )
                continue
            if subject_kind == "coalesce":
                fields = subject.get("fields")
                resolved_any = False
                for source in fields if isinstance(fields, list) else []:
                    if isinstance(source, str):
                        resolved_any = (
                            validate_scalar_endpoint(
                                kind,
                                write_index,
                                source,
                                subject_ref,
                                require_endpoint=False,
                            )
                            or resolved_any
                        )
                if not resolved_any:
                    lint.fail(
                        event_registry_path,
                        f"{subject_ref} coalesce fields have no schema endpoint",
                    )
                continue
            if subject_kind not in {"composite", "tuple", "typed_pair"}:
                source = subject.get("field")
                if isinstance(source, str):
                    validate_scalar_endpoint(
                        kind, write_index, source, subject_ref
                    )
                continue
            components = subject.get("components")
            for component_index, component in enumerate(
                components if isinstance(components, list) else []
            ):
                component_ref = (
                    f"{kind} state_writes[{write_index}].state_selector.components"
                    f"[{component_index}]"
                )
                if (
                    isinstance(component, dict)
                    and component.get("kind") == "string_set_digest"
                ):
                    source = component.get("field")
                    if isinstance(source, str) and source.startswith("payload."):
                        validate_string_set_schema(kind, source, component_ref)
                    continue
                if (
                    isinstance(component, dict)
                    and component.get("kind") == "canonical_json"
                ):
                    source = component.get("field")
                    if kind == "ak.redaction" and source == "current.target_relation.primary_conflict_domain":
                        # The locked RelationId lookup yields the original create domain.
                        validate_domain = resolved_terminal_types("ak.relation.create", "payload.primary_conflict_domain")
                        if not validate_domain[0] or validate_domain[1] != {"object"}:
                            lint.fail(event_registry_path, f"{component_ref} missing typed Relation domain")
                        continue
                    if source in ENVELOPE_SUBJECT_SOURCES and source != "envelope.event_id":
                        continue
                    if not isinstance(source, str) or not source.startswith("payload."):
                        lint.fail(
                            event_registry_path,
                            f"{component_ref} canonical_json component must name one payload field or registered envelope subject source",
                        )
                        continue
                    resolved, resolved_types = resolved_terminal_types(kind, source)
                    if not resolved:
                        lint.fail(
                            event_registry_path,
                            f"{component_ref} endpoint {source!r} has no schema endpoint",
                        )
                    elif resolved_types != {"object"}:
                        lint.fail(
                            event_registry_path,
                            f"{component_ref} canonical_json endpoint {source!r} must be a closed object, got {sorted(resolved_types) or ['untyped']}",
                        )
                    continue
                selector = (
                    component.get("selector")
                    if isinstance(component, dict)
                    else None
                )
                if isinstance(selector, str) and selector.startswith("payload."):
                    selector_resolved, selector_types = resolved_terminal_types(
                        kind, selector
                    )
                    if not selector_resolved:
                        lint.fail(
                            event_registry_path,
                            f"{component_ref} selector {selector!r} has no schema endpoint",
                        )
                    elif selector_types != {"string"}:
                        lint.fail(
                            event_registry_path,
                            f"{kind} state_writes[{write_index}].state_selector.components"
                            f"[{component_index}] selector {selector!r} must be a "
                            f"schema-declared JSON string, got "
                            f"{sorted(selector_types) or ['untyped']}",
                        )
                for source in output_paths(kind, component):
                    validate_scalar_endpoint(
                        kind, write_index, source, component_ref
                    )

    # Fail closed on an empty sweep. This gate spent the whole authority-commit
    # clean break iterating `cell_writes`, a key the break had renamed, and
    # reported "checked, clean" over every selector in the registry. A gate that
    # inspected nothing has not passed; it has not run.
    if not writes_seen:
        lint.fail(
            event_registry_path,
            "check_composite_subject_terminal_types inspected no state_writes[] entry at "
            "all; the registry either lost its writes or spells the array under another key, "
            "and either way this gate's silence means nothing",
        )


def check_event_schema_coverage(lint: Lint, known: dict[str, set[str]]) -> None:
    path = ARTIFACTS / "schemas" / "event-envelope.schema.json"
    data = load_json(lint, path)
    if data is None:
        return

    properties = data.get("properties", {})
    required = data.get("required", [])
    if "actor_kind" in properties or "actor_kind" in required:
        lint.fail(path, "Event Envelope must not declare the removed actor_kind stamp")
    for field in ("semantic_refs",):
        schema = properties.get(field, {})
        if field in required:
            lint.fail(path, f"{field} must be optional and omitted when empty")
        if not isinstance(schema, dict) or schema.get("minItems") != 1:
            lint.fail(path, f"present {field} must contain at least one reference")
        if isinstance(schema, dict) and "default" in schema:
            lint.fail(path, f"{field} must not define a default that changes signed identity")
    schema_nodes = [node for _json_path, node, _key in walk_json(data) if isinstance(node, dict)]

    realm_identity_comment = (
        "zh/models/realm-and-space.md section 2.5.0: ak.realm.create MUST omit "
        "realm_id and use the realm_genesis scope. Every Realm, including "
        "Collaboration, Direct Conversation, human PCR, and Agent PCR, derives "
        "realm_id = retype(event_id, \"realm\") from this create Event. The uniform "
        "omission leaves one receiver-derived genesis form and avoids the digest cycle. "
        "Every other kind MUST carry realm_id."
    )
    realm_identity_matches = [
        node
        for node in schema_nodes
        if isinstance(node.get("$comment"), str)
        and node["$comment"].startswith(
            "zh/models/realm-and-space.md section 2.5.0: ak.realm.create"
        )
    ]
    if len(realm_identity_matches) > 1:
        lint.fail(
            path,
            "Event envelope must contain exactly one Realm genesis identity comment",
        )
    elif realm_identity_matches and realm_identity_matches[0].get("$comment") != realm_identity_comment:
        lint.fail(
            path,
            "Realm genesis identity comment must use the uniform event-derived formula "
            "for human and Agent PCRs",
        )

    expected_realm_genesis_description = (
        "Genesis scope for ak.realm.create only. It carries no realm_id because the "
        "receiver derives every Realm id, including Collaboration, Direct Conversation, "
        "human PCR, and Agent PCR, as retype(event_id, \"realm\") from this "
        "create Event (zh/models/realm-and-space.md section 2.5.0). The uniform omission "
        "also prevents the digest cycle."
    )
    scope_ref = data.get("$defs", {}).get("scope_ref", {})
    realm_genesis_branches = [
        branch
        for branch in scope_ref.get("oneOf", [])
        if isinstance(branch, dict)
        and branch.get("properties", {}).get("kind", {}).get("const")
        == "realm_genesis"
    ]
    if len(realm_genesis_branches) != 1:
        lint.fail(path, "scope_ref must contain exactly one realm_genesis branch")
    elif (
        realm_genesis_branches[0].get("description")
        != expected_realm_genesis_description
    ):
        lint.fail(
            path,
            "scope_ref.realm_genesis description must use the uniform event-derived "
            "formula for human and Agent PCRs",
        )

    realm_genesis_path = ARTIFACTS / "schemas" / "realm-genesis.schema.json"
    realm_genesis = load_json(lint, realm_genesis_path)
    purpose_values = (
        realm_genesis.get("properties", {}).get("purpose", {}).get("enum", [])
        if isinstance(realm_genesis, dict)
        else []
    )
    for purpose in ("principal_control", "agent_control"):
        if purpose not in purpose_values:
            lint.fail(
                realm_genesis_path,
                f"Realm genesis purpose enum must contain {purpose!r} used by envelope admission",
            )

    event_schema_tokens: set[str] = set()

    def collect_admitted_kind_tokens(node: object) -> None:
        if isinstance(node, list):
            for item in node:
                collect_admitted_kind_tokens(item)
            return
        if not isinstance(node, dict):
            return
        properties = node.get("properties")
        if isinstance(properties, dict):
            kind_schema = properties.get("kind")
            if isinstance(kind_schema, dict):
                value = kind_schema.get("const")
                if isinstance(value, str):
                    event_schema_tokens.add(value)
                values = kind_schema.get("enum")
                if isinstance(values, list):
                    event_schema_tokens.update(
                        item for item in values if isinstance(item, str)
                    )
        for key, value in node.items():
            # A negative rejection list proves that tokens are not Event kinds; it
            # is not admission coverage and must not be compared with the registry.
            if key != "not":
                collect_admitted_kind_tokens(value)

    collect_admitted_kind_tokens(data)

    event_schema_kinds = {
        token
        for token in event_schema_tokens
        if token.startswith("ak.") and not SCHEMA_ID_RE.fullmatch(token) and not PROFILE_ID_RE.fullmatch(token)
    }
    for token in sorted(event_schema_kinds - known["event_kinds"]):
        lint.fail(path, f"event-schema enum references unregistered Event.kind: {token}")
    for token in sorted(known["active_durable_event_kinds"] - event_schema_kinds):
        lint.fail(path, f"active Event.kind missing from event-schema enum coverage: {token}")

    active_event_wire_scopes = known.get("active_event_wire_scopes", {})
    active_envelope_event_kinds = {
        kind
        for kind, wire_scope in active_event_wire_scopes.items()
        if wire_scope in {"durable_event", "actor_private_event"}
    }
    payload_dispatch_kinds = {
        token
        for token in collect_payload_dispatch_kinds(data)
        if token.startswith("ak.") and not SCHEMA_ID_RE.fullmatch(token) and not PROFILE_ID_RE.fullmatch(token)
    }
    for token in sorted(active_envelope_event_kinds - payload_dispatch_kinds):
        lint.fail(path, f"active Event.kind missing payload schema dispatch: {token}")

    # The canonical contract registry owns one explicit payload_schema_ref for
    # every active standard Event kind. The Event Envelope remains hand-written,
    # so lint proves that its dispatch is a one-to-one equivalent view.
    contract_registry_path = ARTIFACTS / "registry" / "contract-registry.json"
    contract_registry = load_json(lint, contract_registry_path)
    event_registry = (
        contract_registry.get("event_kind_registry")
        if isinstance(contract_registry, dict)
        else None
    )
    event_rows = (
        event_registry.get("event_kinds") if isinstance(event_registry, dict) else None
    )
    dispatch_refs: dict[str, list[str]] = {}
    for kind, ref in collect_payload_dispatch_refs(data):
        dispatch_refs.setdefault(kind, []).append(ref)

    def normalize_payload_ref(ref: str, base: Path) -> str | None:
        file_ref, separator, fragment = ref.partition("#")
        target = (base / file_ref).resolve()
        try:
            relative = target.relative_to(ARTIFACTS.resolve()).as_posix()
        except ValueError:
            return None
        return relative + (f"#{fragment}" if separator else "")

    schema_cache: dict[Path, object] = {}

    def payload_ref_resolves(ref: str, base: Path) -> tuple[str | None, bool]:
        normalized = normalize_payload_ref(ref, base)
        if normalized is None:
            return None, False
        file_ref, separator, fragment = ref.partition("#")
        target = (base / file_ref).resolve()
        if not target.is_file() or not target.name.endswith(".schema.json"):
            return normalized, False
        if target not in schema_cache:
            schema_cache[target] = load_json(lint, target)
        current = schema_cache[target]
        if not separator:
            return normalized, isinstance(current, (dict, list, bool))
        if not fragment.startswith("/"):
            return normalized, False
        for token in fragment[1:].split("/"):
            token = token.replace("~1", "/").replace("~0", "~")
            if isinstance(current, dict) and token in current:
                current = current[token]
            elif isinstance(current, list) and token.isdigit() and int(token) < len(current):
                current = current[int(token)]
            else:
                return normalized, False
        return normalized, True

    registered_refs: set[str] = set()
    if not isinstance(event_rows, list):
        lint.fail(
            contract_registry_path,
            "event_kind_registry.event_kinds must be an array for payload binding",
        )
    else:
        for row in event_rows:
            if not isinstance(row, dict):
                continue
            kind = row.get("event_kind")
            if "payload_schema" in row:
                lint.fail(
                    contract_registry_path,
                    f"kind {kind!r} uses removed payload_schema carrier; use payload_schema_ref",
                )
            registered_ref = row.get("payload_schema_ref")
            if not isinstance(kind, str):
                continue
            if row.get("status") != "active" or not kind.startswith("ak."):
                continue
            if not isinstance(registered_ref, str) or not registered_ref:
                lint.fail(
                    contract_registry_path,
                    f"active standard kind {kind} must declare payload_schema_ref",
                )
                continue
            normalized_registered, resolves = payload_ref_resolves(
                registered_ref, ARTIFACTS
            )
            if normalized_registered is not None:
                registered_refs.add(normalized_registered)
            if not resolves:
                lint.fail(
                    contract_registry_path,
                    f"kind {kind} payload_schema_ref {registered_ref!r} does not resolve",
                )
            normalized_dispatches = [
                normalized
                for ref in dispatch_refs.get(kind, [])
                if (normalized := normalize_payload_ref(ref, path.parent)) is not None
            ]
            if len(normalized_dispatches) != 1:
                lint.fail(
                    path,
                    f"kind {kind} must have exactly one Event Envelope payload dispatch, "
                    f"got {normalized_dispatches}",
                )
            if normalized_registered is None or normalized_dispatches != [normalized_registered]:
                lint.fail(
                    path,
                    f"kind {kind} registry payload_schema_ref {registered_ref!r} is not selected "
                    f"by the unique Event Envelope payload dispatch {normalized_dispatches}",
                )

    event_payload_path = ARTIFACTS / "schemas" / "event-payload.schema.json"
    event_payload = load_json(lint, event_payload_path)
    payload_defs = event_payload.get("$defs") if isinstance(event_payload, dict) else None
    if isinstance(payload_defs, dict):
        for def_name in sorted(payload_defs):
            if not def_name.endswith("_payload"):
                continue
            normalized = f"schemas/event-payload.schema.json#/$defs/{def_name}"
            if normalized not in registered_refs:
                lint.fail(
                    event_payload_path,
                    f"orphan Event payload definition $defs/{def_name} is not referenced "
                    "by any active standard kind",
                )

    check_composite_subject_terminal_types(lint, path, data)

    # Mis-routed dispatch detector: each (kind, payload_class) pair must either
    # appear in KIND_PAYLOAD_RENAME_EXEMPTIONS verbatim, or embed the kind's
    # last dot-segment as a case-insensitive substring of the class name.
    # Catches typo / copy-paste errors like `ak.agent.pause -> agent_resume_payload`.
    seen_pairs: set[tuple[str, str]] = set()
    for kind, class_name in collect_payload_dispatch_pairs(data):
        if (kind, class_name) in seen_pairs:
            continue
        seen_pairs.add((kind, class_name))
        if SCHEMA_ID_RE.fullmatch(kind) or PROFILE_ID_RE.fullmatch(kind):
            continue
        exempt = KIND_PAYLOAD_RENAME_EXEMPTIONS.get(kind)
        if exempt is not None:
            if exempt != class_name:
                lint.fail(
                    path,
                    f"kind {kind} is exempt and MUST dispatch to {exempt!r}, "
                    f"but dispatches to {class_name!r}",
                )
            continue
        if (kind, class_name) in SHARED_PAYLOAD_DISPATCH:
            continue
        last_segment = kind.rsplit(".", 1)[-1].lower()
        if last_segment not in class_name.lower():
            lint.fail(
                path,
                f"kind {kind} dispatches to payload class {class_name!r} "
                f"whose name does not contain the kind's last segment "
                f"{last_segment!r}; likely a mis-routed $ref. If this rename "
                f"is intentional, add the (kind, class) pair to "
                f"SHARED_PAYLOAD_DISPATCH or KIND_PAYLOAD_RENAME_EXEMPTIONS "
                f"in tools/artifact_lint/schemas.py.",
            )
    for kind, class_name in sorted(SHARED_PAYLOAD_DISPATCH - seen_pairs):
        lint.fail(
            path,
            "stale SHARED_PAYLOAD_DISPATCH entry has no matching dispatch: "
            f"({kind!r}, {class_name!r})",
        )



def check_read_scope_schema_closure(lint: Lint) -> None:
    cursor_path = ARTIFACTS / "schemas" / "read-cursor.schema.json"
    receipt_path = ARTIFACTS / "schemas" / "read-receipt.schema.json"
    cursor = load_json(lint, cursor_path)
    receipt = load_json(lint, receipt_path)

    if isinstance(cursor, dict):
        if set(cursor.get("required") or []) != {"read_scope", "position"} or set(cursor.get("properties", {})) != {"read_scope", "position"}:
            lint.fail(cursor_path, "read cursor must derive identity from the signed envelope")
        if cursor.get("additionalProperties") is not False:
            lint.fail(cursor_path, "read cursor root additionalProperties must be false")
        read_scope = (cursor.get("properties") or {}).get("read_scope")
        if not isinstance(read_scope, dict):
            lint.fail(cursor_path, "read_cursor.read_scope schema missing")
        else:
            local_ref = read_scope.get("$ref")
            if isinstance(local_ref, str) and local_ref.startswith("#/$defs/"):
                def_name = local_ref.removeprefix("#/$defs/")
                resolved = (cursor.get("$defs") or {}).get(def_name)
                if isinstance(resolved, dict):
                    read_scope = resolved
                else:
                    lint.fail(cursor_path, f"read_cursor.read_scope local $ref does not resolve: {local_ref}")
            properties = read_scope.get("properties") or {}
            if "track_name" not in properties:
                lint.fail(cursor_path, "read_cursor.read_scope must define track_name for strand-track cursors")
            if not isinstance(read_scope.get("allOf"), list) or not read_scope.get("allOf"):
                lint.fail(cursor_path, "read_cursor.read_scope must define conditional scope constraints")

    if isinstance(receipt, dict):
        if "read_scope" not in set(receipt.get("required") or []):
            lint.fail(receipt_path, "read receipt required must include read_scope")
        if receipt.get("additionalProperties") is not False:
            lint.fail(receipt_path, "read receipt root additionalProperties must be false")
        read_scope = (receipt.get("properties") or {}).get("read_scope")
        if not isinstance(read_scope, dict) or read_scope.get("type") != "object":
            lint.fail(receipt_path, "read_receipt.read_scope must be an object schema")
        properties = receipt.get("properties") or {}
        if "strand_id" in properties or "track" in properties:
            lint.fail(receipt_path, "read receipt must not reintroduce top-level strand_id/track aliases")



CLASSIFIED_OPEN_OBJECT_SLOTS: dict[tuple[str, str], str] = {
    # External standards with method- or RFC-defined extension surfaces.
    ("http-problem-details.schema.json", "#"): "external_standard",
    ("principal-registration-anchor.schema.json", "/$defs/webvh_registration_operation/properties/operation"): "external_standard",
    ("event-payload.schema.json", "/$defs/applet_bridge_error_payload/properties/external_ref"): "external_standard",
    # Explicitly governed dynamic extension slots.
    ("event-payload.schema.json", "/$defs/schema_define_state_payload/properties/value"): "registered_extension_slot",
    ("realm.schema.json", "/properties/fields"): "registered_extension_slot",
    # Open constraint and policy parameter dictionaries.
    ("event-payload.schema.json", "/$defs/consent_permission/properties/constraints/items"): "constraint_parameter_map",
    ("grant-constraint.schema.json", "/properties/required_claims/items/properties/value_constraints"): "constraint_parameter_map",
    ("policy.schema.json", "/$defs/policy_rule/properties/conditions"): "constraint_parameter_map",
    ("policy.schema.json", "/$defs/policy_rule/properties/parameters"): "constraint_parameter_map",
    # Typed map containers with schema-constrained map values.
    ("account-preferences.schema.json", "/$defs/realm_tags/properties/tag_map"): "typed_map",
    ("account-preferences.schema.json", "/$defs/read_receipt_preferences/properties/realm_policies"): "typed_map",
    ("account-preferences.schema.json", "/$defs/read_receipt_preferences/properties/strand_policies"): "typed_map",
    ("applet-edge-operations.schema.json", "/$defs/applet_protocol_metadata/properties/field_definitions"): "typed_map",
    ("current-state.schema.json", "/$defs/strand_state_value/oneOf/1/properties/tracks"): "typed_map",
    ("keys-operations.schema.json", "/$defs/query_device_keys"): "typed_map",
    ("keys-operations.schema.json", "/$defs/peer_query_device_keys"): "typed_map",
    ("mimi-operations.schema.json", "/$defs/mimi_proxy_download_response_body/properties/download_request_headers"): "typed_map",
    ("patch.schema.json", "#"): "typed_map",
    ("service-describe.schema.json", "/properties/profile_bindings"): "typed_map",
    ("service-operation-dtos.schema.json", "/$defs/DeviceMessagesSendResponseBody/properties/delivered"): "typed_map",
    ("service-operation-dtos.schema.json", "/$defs/DeviceMessagesSendResponseBody/properties/delivered/additionalProperties"): "typed_map",
    ("service-operation-dtos.schema.json", "/$defs/DeviceMessagesSendResponseBody/properties/unknown_devices"): "typed_map",
    ("service-operation-dtos.schema.json", "/$defs/DeviceMessagesSendResponseBody/properties/unknown_devices/additionalProperties"): "typed_map",
    ("service-operation-dtos.schema.json", "/$defs/DeviceMessagesSendRequestBody/properties/messages"): "typed_map",
    ("service-operation-dtos.schema.json", "/$defs/DeviceMessagesSendRequestBody/properties/messages/additionalProperties"): "typed_map",
    ("strand.schema.json", "/properties/tracks"): "typed_map",
    ("strand.schema.json", "/oneOf/1/properties/tracks"): "typed_map",
}

_OPEN_BOOLEAN_SLOT_CLASSES = frozenset(
    {"external_standard", "registered_extension_slot", "constraint_parameter_map"}
)


def check_open_object_classification(lint: Lint) -> None:
    """Every open or typed-map additionalProperties schema node must be explicitly classified."""

    def walk_schema_node(path: Path, file_name: str, node: Any, pointer: str = "") -> None:
        if not isinstance(node, dict):
            return
        loc = pointer or "#"
        ap = node.get("additionalProperties", None)
        if ap is True:
            slot_class = CLASSIFIED_OPEN_OBJECT_SLOTS.get((file_name, loc))
            if slot_class not in _OPEN_BOOLEAN_SLOT_CLASSES:
                lint.fail(
                    path,
                    f"{loc} declares unclassified open object additionalProperties=true; "
                    "close the object with additionalProperties=false or register a classified extension slot",
                )
        elif isinstance(ap, dict):
            slot_class = CLASSIFIED_OPEN_OBJECT_SLOTS.get((file_name, loc))
            if slot_class != "typed_map":
                lint.fail(
                    path,
                    f"{loc} declares unclassified map additionalProperties={sorted(ap.keys())}; "
                    "register it as a typed_map slot or close with additionalProperties=false",
                )
            elif not ap:
                lint.fail(path, f"{loc} typed_map additionalProperties must constrain value schema")

        for defs_key in ("$defs", "definitions"):
            defs = node.get(defs_key)
            if isinstance(defs, dict):
                for key, sub in defs.items():
                    esc = str(key).replace("~", "~0").replace("/", "~1")
                    walk_schema_node(path, file_name, sub, f"{pointer}/{defs_key}/{esc}")
        for map_key in ("properties", "patternProperties", "dependentSchemas"):
            mapping = node.get(map_key)
            if isinstance(mapping, dict):
                for key, sub in mapping.items():
                    esc = str(key).replace("~", "~0").replace("/", "~1")
                    walk_schema_node(path, file_name, sub, f"{pointer}/{map_key}/{esc}")
        for single_key in (
            "items",
            "additionalProperties",
            "unevaluatedProperties",
            "propertyNames",
            "if",
            "then",
            "else",
            "not",
            "contains",
        ):
            sub = node.get(single_key)
            if isinstance(sub, dict):
                walk_schema_node(path, file_name, sub, f"{pointer}/{single_key}")
        for list_key in ("allOf", "anyOf", "oneOf", "prefixItems"):
            items = node.get(list_key)
            if isinstance(items, list):
                for idx, sub in enumerate(items):
                    walk_schema_node(path, file_name, sub, f"{pointer}/{list_key}/{idx}")

    for schema_path in sorted((ARTIFACTS / "schemas").glob("*.schema.json")):
        document = load_json(lint, schema_path)
        if not isinstance(document, dict):
            continue
        walk_schema_node(schema_path, schema_path.name, document)
        if schema_path.name == "space.schema.json":
            fields_node = (document.get("properties") or {}).get("fields")
            if isinstance(fields_node, dict):
                delegates = any(k in fields_node for k in ("$ref", "oneOf", "allOf"))
                if fields_node.get("additionalProperties") is not False and not delegates:
                    lint.fail(
                        schema_path,
                        "/properties/fields must close Space kind-specific fields with additionalProperties=false",
                    )


def check_signed_object_closure(lint: Lint) -> None:
    envelope_path = ARTIFACTS / "schemas" / "encrypted-envelope.schema.json"

    envelope = load_json(lint, envelope_path)
    if isinstance(envelope, dict):
        if envelope.get("additionalProperties") is not False:
            lint.fail(envelope_path, "encrypted envelope root additionalProperties must be false")
        definitions = envelope.get("$defs") or {}
        for name in ("routing_context", "epoch_content_encryption_context"):
            context = definitions.get(name)
            if not isinstance(context, dict) or context.get("additionalProperties") is not False:
                lint.fail(
                    envelope_path,
                    f"encrypted envelope {name} additionalProperties must be false",
                )



def check_derived_signature_projection_closure(lint: Lint) -> None:
    """Keep the seven current-v1 signed object families free of wire projection lists."""

    schema_names = (
        "key-backup.schema.json",
        "key-backup-active-series.schema.json",
        "key-backup-unlock-proof.schema.json",
        "recovery-policy.schema.json",
        "recovery-receipt.schema.json",
        "recovery-authority.schema.json",
        "security-transaction.schema.json",
    )

    def reject_signed_fields(path: Path, value: Any, pointer: str = "") -> None:
        if isinstance(value, dict):
            if "signed_fields" in value:
                lint.fail(path, f"{pointer or '/'} must not reintroduce derived wire field signed_fields")
            for key, child in value.items():
                reject_signed_fields(path, child, f"{pointer}/{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                reject_signed_fields(path, child, f"{pointer}/{index}")
        elif value == "signed_fields":
            lint.fail(path, f"{pointer or '/'} must not reintroduce derived wire field signed_fields")

    documents: dict[str, Any] = {}
    for name in schema_names:
        path = ARTIFACTS / "schemas" / name
        document = load_json(lint, path)
        documents[name] = document
        reject_signed_fields(path, document)

    canonical_ref = "./recovery-session.schema.json#/$defs/device_generation"
    generation_paths = {
        "key-backup.schema.json": ("properties", "source_commit_ref", "properties", "device_generation"),
    }
    if documents.get('key-backup-active-series.schema.json', {}).get('properties', {}).get('source_commit_ref', {}).get('$ref') != './key-backup.schema.json#/properties/source_commit_ref':
        lint.fail(ARTIFACTS / 'schemas/key-backup-active-series.schema.json',
                  'source_commit_ref must directly reuse the canonical key-backup checkpoint')
    for name, keys in generation_paths.items():
        node = documents.get(name)
        try:
            for key in keys:
                node = node[key]
        except (KeyError, TypeError):
            lint.fail(ARTIFACTS / "schemas" / name, "missing source_commit_ref.device_generation")
            continue
        if not isinstance(node, dict) or node.get("$ref") != canonical_ref:
            lint.fail(
                ARTIFACTS / "schemas" / name,
                "source_commit_ref.device_generation must reuse recovery-session device_generation",
            )

    authority_path = ARTIFACTS / "schemas" / "recovery-authority.schema.json"
    try:
        completion = documents["recovery-authority.schema.json"]["$defs"][
            "recovery_completion_attestation"
        ]
        completion_properties = completion["properties"]
        signature_description = completion_properties["signature_proof"]["properties"]["signature"][
            "description"
        ]
    except (KeyError, TypeError):
        completion = {}
        completion_properties = {}
        signature_description = ""
    complete_projection = (
        'the complete closed attestation with only signature_proof omitted' in signature_description
        and completion.get('additionalProperties') is False
        and set(completion.get('required', [])) == set(completion_properties)
    )
    for field in ("reanchor_event_ref", "device_authorization_event_ref"):
        reference = completion_properties.get(field, {})
        if not complete_projection or reference.get('allOf') != [
            {'$ref': './authority-commit-operations.schema.json#/$defs/committed_event_ref'}
        ]:
            lint.fail(
                authority_path,
                f"recovery completion attestation signature projection must bind {field} as a complete CommittedEventRef",
            )
    for removed_field in (
        "device_authorization_event_id",
        "device_authorization_event_digest",
        "reanchor_commit_id",
        "terminal_commit_digest",
    ):
        if removed_field in completion_properties:
            lint.fail(
                authority_path,
                f"recovery completion attestation must not restore removed field {removed_field}",
            )



def preimage_identity_candidate(name: str, field: dict[str, Any]) -> bool:
    """True for the structural name family or an explicit commitment declaration."""
    return (
        name in PREIMAGE_IDENTITY_EXACT_NAMES
        or name.endswith(PREIMAGE_IDENTITY_NAME_SUFFIXES)
        or PREIMAGE_COMMITMENT_KEYWORD in field
    )


def _pointer_child(pointer: str, segment: str) -> str:
    escaped = segment.replace("~", "~0").replace("/", "~1")
    return f"{pointer}/{escaped}" if pointer else f"/{escaped}"


def _pointer_json_path(pointer: str) -> str:
    path = "$"
    for raw in pointer.lstrip("#/").split("/") if pointer.lstrip("#/") else ():
        segment = raw.replace("~1", "/").replace("~0", "~")
        path += f"[{segment}]" if segment.isdigit() else f".{segment}"
    return path


def preimage_reachable_properties(
    lint: Lint,
) -> dict[tuple[str, str, str], dict[str, Any]]:
    """Return candidate properties in the pointer-level Event-preimage closure.

    Seeds are the Event envelope root and every registered payload pointer. `$ref`
    targets are followed exactly, while `$defs` / `definitions` siblings are never
    descended merely because a document root was reached.
    """
    schema_paths = sorted((ARTIFACTS / "schemas").glob("*.schema.json"))
    docs = {
        path.name: document
        for path in schema_paths
        if isinstance((document := load_json(lint, path)), dict)
    }
    registry_path = ARTIFACTS / "registry" / "event-kind-registry.json"
    registry = load_json(lint, registry_path)
    rows = registry.get("event_kinds") if isinstance(registry, dict) else None
    if not isinstance(rows, list):
        lint.fail(registry_path, "event_kinds must be a list for the preimage closure")
        return {}

    seeds: list[tuple[str, str]] = [("event-envelope.schema.json", "")]
    for index, row in enumerate(rows):
        schema_ref = row.get("payload_schema_ref") if isinstance(row, dict) else None
        if not isinstance(schema_ref, str):
            lint.fail(registry_path, f"event_kinds[{index}].payload_schema_ref must be a string")
            continue
        file_part, _, fragment = schema_ref.partition("#")
        seeds.append((Path(file_part).name, fragment))

    visited: set[tuple[str, str]] = set()
    candidates: dict[tuple[str, str, str], dict[str, Any]] = {}

    def visit(file_name: str, pointer: str, node: Any) -> None:
        pointer = pointer.removeprefix("#")
        location = (file_name, pointer)
        if location in visited:
            return
        visited.add(location)
        if isinstance(node, list):
            for index, child in enumerate(node):
                visit(file_name, _pointer_child(pointer, str(index)), child)
            return
        if not isinstance(node, dict):
            return

        reference = node.get("$ref")
        if isinstance(reference, str):
            file_part, _, fragment = reference.partition("#")
            target_file = Path(file_part.removeprefix("./")).name if file_part else file_name
            target_document = docs.get(target_file)
            target = walk_pointer(target_document, fragment) if target_document is not None else None
            if target is None:
                lint.fail(
                    ARTIFACTS / "schemas" / file_name,
                    f"preimage closure cannot resolve {pointer or '#'} $ref {reference!r}",
                )
            else:
                visit(target_file, fragment, target)

        for keyword, child in node.items():
            if keyword in {"$defs", "definitions", "$ref"}:
                continue
            child_pointer = _pointer_child(pointer, keyword)
            if keyword == "properties" and isinstance(child, dict):
                json_path = _pointer_json_path(child_pointer)
                for name, field in child.items():
                    property_pointer = _pointer_child(child_pointer, name)
                    if isinstance(field, dict) and preimage_identity_candidate(name, field):
                        candidates[(file_name, json_path, name)] = field
                    visit(file_name, property_pointer, field)
            else:
                visit(file_name, child_pointer, child)

    for file_name, fragment in seeds:
        document = docs.get(file_name)
        node = walk_pointer(document, fragment) if document is not None else None
        if node is None:
            lint.fail(registry_path, f"preimage closure seed does not resolve: {file_name}#{fragment}")
            continue
        visit(file_name, fragment, node)
    return candidates



def load_preimage_identity_exemptions(lint: Lint) -> dict[tuple[str, str, str], dict[str, Any]]:
    """Validate the exemption registry and index its active forward declarations.

    Returned keys are `(schema file name, json path, field)`. Rows that fail structural
    validation are reported and dropped, so a broken registry can never widen the gate.
    """
    path = PREIMAGE_EXEMPTION_REGISTRY_PATH
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return {}
    rules = data.get("registry_rules")
    if not isinstance(rules, dict):
        lint.fail(path, "registry_rules must be an object")
        rules = {}
    if rules.get("commitment_keyword") != PREIMAGE_COMMITMENT_KEYWORD:
        lint.fail(path, f"registry_rules.commitment_keyword must be {PREIMAGE_COMMITMENT_KEYWORD}")
    if rules.get("allowed_commitment_declarations") != sorted(PREIMAGE_COMMITMENT_VALUES):
        lint.fail(
            path,
            "registry_rules.allowed_commitment_declarations must equal the closed gate vocabulary",
        )
    rows = data.get("exemptions")
    if not isinstance(rows, list) or not rows:
        lint.fail(path, "exemptions must be a non-empty list")
        return {}

    section_text = markdown_section_body(read_text(PREIMAGE_EXEMPTION_SECTION_PATH), PREIMAGE_EXEMPTION_SECTION_ANCHOR)
    if section_text is None:
        lint.fail(path, f"encoding.md section {PREIMAGE_EXEMPTION_SECTION_ANCHOR} does not exist")
        section_text = ""
    prose_ids = set(PREIMAGE_EXEMPTION_ID_RE.findall(section_text))

    id_pattern = re.compile(str(rules.get("exemption_id_pattern") or r"^$"))
    vectors = load_json(lint, ARTIFACTS / "registry" / "vector-registry.json")
    vector_rows = vectors.get("vectors", []) if isinstance(vectors, dict) else []
    vector_status = {
        row.get("vector"): row.get("status") for row in vector_rows if isinstance(row, dict)
    }

    indexed: dict[tuple[str, str, str], dict[str, Any]] = {}
    registered_ids: set[str] = set()
    for index, row in enumerate(rows):
        label = f"exemptions[{index}]"
        if not isinstance(row, dict):
            lint.fail(path, f"{label} must be an object")
            continue
        exemption_id = row.get("exemption_id")
        if not isinstance(exemption_id, str) or not id_pattern.fullmatch(exemption_id):
            lint.fail(path, f"{label}.exemption_id must match registry_rules.exemption_id_pattern")
            continue
        label = exemption_id
        if exemption_id in registered_ids:
            lint.fail(path, f"{label}: duplicate exemption_id")
            continue
        registered_ids.add(exemption_id)

        missing = [key for key in PREIMAGE_EXEMPTION_ROW_KEYS if key not in row]
        if missing:
            lint.fail(path, f"{label} is missing required keys {missing}")
            continue
        extra = sorted(set(row) - set(PREIMAGE_EXEMPTION_ROW_KEYS))
        if extra:
            lint.fail(path, f"{label} carries unregistered keys {extra}")

        status = row.get("status")
        if status not in PREIMAGE_EXEMPTION_STATUS:
            lint.fail(path, f"{label}.status must be one of {sorted(PREIMAGE_EXEMPTION_STATUS)}")
            continue
        kind = row.get("kind")
        if kind not in PREIMAGE_EXEMPTION_KINDS:
            lint.fail(path, f"{label}.kind must be one of {sorted(PREIMAGE_EXEMPTION_KINDS)}")
            continue

        direction = row.get("commitment_direction")
        if direction in PREIMAGE_FORBIDDEN_DIRECTIONS:
            lint.fail(
                path,
                f"{label}.commitment_direction={direction!r} is a class A/B shape. "
                f"{PREIMAGE_EXEMPTION_SECTION_CITATION} makes "
                "those unconditional: the preimage would contain a function of its own digest, so no "
                "ordering can construct the unit. This registry MUST NOT carry such a row.",
            )
            continue
        for key in ("one_way_rationale", "target_fixed_when", "absent_target_semantics", "spec_anchor"):
            if not isinstance(row.get(key), str) or not str(row[key]).strip():
                lint.fail(path, f"{label}.{key} must be a non-empty string")
        for key in ("admission_compensating_checks", "conformance_vector_ids"):
            value = row.get(key)
            if not isinstance(value, list) or not value or not all(isinstance(item, str) and item for item in value):
                lint.fail(path, f"{label}.{key} must be a non-empty list of strings")

        for vector_id in row.get("conformance_vector_ids") or []:
            if not isinstance(vector_id, str):
                continue
            if vector_status.get(vector_id) != "active":
                lint.fail(
                    path,
                    f"{label}.conformance_vector_ids references {vector_id!r}, which is not an active "
                    "row in vector-registry.json; an exemption without live evidence is not a ruling",
                )

        anchor_ref = row.get("spec_anchor")
        if isinstance(anchor_ref, str) and "#" in anchor_ref:
            rel, _, anchor = anchor_ref.partition("#")
            resolved = (ROOT / rel).resolve()
            if not resolved.is_file():
                lint.fail(path, f"{label}.spec_anchor target does not exist: {rel}")
            elif markdown_section_digest(read_text(resolved), anchor) is None:
                lint.fail(path, f"{label}.spec_anchor heading does not exist: {anchor_ref}")
        else:
            lint.fail(path, f"{label}.spec_anchor must be <repo-relative markdown path>#<heading slug>")

        if status != "active":
            continue

        if exemption_id not in prose_ids:
            lint.fail(
                path,
                f"{label} is active but does not appear in {PREIMAGE_EXEMPTION_SECTION_CITATION}'s "
                "closed list table; the "
                "prose list and this registry are bound in both directions",
            )

        subject = row.get("subject")
        if not isinstance(subject, dict):
            lint.fail(path, f"{label}.subject must be an object")
            continue
        event_kind = subject.get("event_kind")
        if not isinstance(event_kind, str) or not event_kind:
            lint.fail(path, f"{label}.subject.event_kind must be a non-empty string")
        if kind != "forward_declaration":
            continue
        schema_file = subject.get("schema_file")
        json_path = subject.get("json_path")
        field = subject.get("field")
        if not all(isinstance(item, str) and item for item in (schema_file, json_path, field)):
            lint.fail(
                path,
                f"{label}.subject must carry schema_file, json_path and field for a forward_declaration",
            )
            continue
        indexed[(Path(schema_file).name, json_path, field)] = row

    for exemption_id in sorted(prose_ids - registered_ids):
        lint.fail(
            path,
            f"{PREIMAGE_EXEMPTION_SECTION_CITATION} lists {exemption_id!r}, which has no row here; "
            "the closed list may not "
            "name an exemption this registry does not carry",
        )
    return indexed



def check_preimage_event_identity_commitments(lint: Lint) -> None:
    """No preimage field may commit to an Event identity except by named exemption.

    The canonical section is identified by PREIMAGE_EXEMPTION_SECTION_ANCHOR. Scope is
    the pointer-level closure of the Event envelope and registered payload pointers,
    and the decision is the closed x-arkret-preimage-commitment value. Descriptions
    never select a rule. Self and same-unit declarations are unconstructible; a later
    submission additionally requires one exact active registry row.
    """
    exemptions = load_preimage_identity_exemptions(lint)
    unmatched = dict(exemptions)

    for (schema_name, json_path, name), field in sorted(preimage_reachable_properties(lint).items()):
        path = ARTIFACTS / "schemas" / schema_name
        declaration = field.get(PREIMAGE_COMMITMENT_KEYWORD)
        row = exemptions.get((schema_name, json_path, name))
        if declaration not in PREIMAGE_COMMITMENT_VALUES:
            lint.fail(
                path,
                f"{json_path}.{name} must declare {PREIMAGE_COMMITMENT_KEYWORD} as one of "
                f"{sorted(PREIMAGE_COMMITMENT_VALUES)}",
            )
            continue
        if declaration in PREIMAGE_FORBIDDEN_DIRECTIONS:
            lint.fail(
                path,
                f"{json_path}.{name} declares {declaration!r} inside the digest preimage; "
                f"{PREIMAGE_EXEMPTION_SECTION_CITATION} class A/B forbids it unconditionally. "
                "No registry row can exempt it.",
            )
            continue
        if declaration == "no_event_identity" and (
            name in PREIMAGE_IDENTITY_EXACT_NAMES or name.endswith(PREIMAGE_IDENTITY_NAME_SUFFIXES)
        ):
            lint.fail(
                path,
                f"{json_path}.{name} belongs to the Event-identity name family and cannot declare "
                "no_event_identity",
            )
        if declaration == "envelope_omission" and (
            schema_name, json_path, name
        ) != ("event-envelope.schema.json", "$.properties", "event_id"):
            lint.fail(
                path,
                f"{json_path}.{name}: envelope_omission is reserved for the omitted envelope event_id",
            )
        if declaration == "later_submission":
            if row is None:
                lint.fail(
                    path,
                    f"{json_path}.{name} declares later_submission but carries no row in "
                    "preimage-identity-exemption-registry.json; a named class C exemption is required",
                )
                continue
            unmatched.pop((schema_name, json_path, name), None)
            description = str(field.get("description", ""))
            if PREIMAGE_EXEMPTION_SECTION_CITATION not in description:
                lint.fail(
                    path,
                    f"{json_path}.{name} is registered as {row['exemption_id']} but its description does "
                    f"not cite {PREIMAGE_EXEMPTION_SECTION_CITATION}",
                )
        elif row is not None:
            lint.fail(
                path,
                f"{json_path}.{name} is registered as {row['exemption_id']} but declares "
                f"{declaration!r} instead of later_submission",
            )

    for (schema_name, json_path, field), row in sorted(unmatched.items()):
        lint.fail(
            PREIMAGE_EXEMPTION_REGISTRY_PATH,
            f"{row['exemption_id']} exempts {schema_name} {json_path}.{field}, which does not exist. "
            "A stale exemption silently licenses whatever later takes that name.",
        )



def check_closed_object_required_declared(lint: Lint) -> None:
    """A closed object may not require a member it does not declare.

    `additionalProperties: false` plus a `required` name absent from
    `properties` makes the node unsatisfiable: no document can carry the
    required member without being rejected as an undeclared one. This is what a
    field rename looks like when it reaches `properties` but not `required`, and
    it is invisible until a conformance run tries to build a valid instance.
    """
    for path in sorted((ARTIFACTS / "schemas").glob("*.schema.json")):
        data = load_json(lint, path)
        if not isinstance(data, dict):
            continue
        for json_path, value, _key in walk_json(data):
            if not isinstance(value, dict) or value.get("additionalProperties") is not False:
                continue
            required = value.get("required")
            properties = value.get("properties")
            if not isinstance(required, list) or not isinstance(properties, dict):
                continue
            undeclared = [name for name in required if name not in properties]
            if undeclared:
                lint.fail(
                    path,
                    f"{json_path} is unsatisfiable: required {sorted(undeclared)} "
                    "absent from properties under additionalProperties:false",
                )


def check_reducer_payload_closure(lint: Lint) -> None:
    """Standard reducer-input payloads must reject undeclared top-level fields."""
    event_envelope_path = ARTIFACTS / "schemas" / "event-envelope.schema.json"
    payload_path = ARTIFACTS / "schemas" / "event-payload.schema.json"
    event_envelope = load_json(lint, event_envelope_path)
    payload_schema = load_json(lint, payload_path)
    if not isinstance(event_envelope, dict) or not isinstance(payload_schema, dict):
        return

    referenced_defs: set[str] = set()
    for _json_path, value, key in walk_json(event_envelope):
        if key == "$ref" and isinstance(value, str) and value.startswith("./event-payload.schema.json#/$defs/"):
            referenced_defs.add(value.rsplit("/", 1)[-1])

    defs = payload_schema.get("$defs", {})
    if not isinstance(defs, dict):
        lint.fail(payload_path, "event payload schema missing $defs")
        return

    for def_name in sorted(referenced_defs):
        definition = defs.get(def_name)
        if not isinstance(definition, dict):
            lint.fail(payload_path, f"Event Envelope references missing payload $defs/{def_name}")
            continue
        if definition.get("type") == "object" and definition.get("additionalProperties") is not False:
            lint.fail(
                payload_path,
                f"$defs.{def_name} is a standard reducer-input payload and must set additionalProperties=false",
            )



# Regression lock for every sibling digest deleted under encoding.md 4.0.1 (Event digest
# mirrors, seal_digest, signer evidence digests, MLS genesis material digests and the
# historical authority digest). check_content_addressed_ref_sibling_digests
# is the pattern-driven gate; this tuple only pins that a deleted field never returns
# under its old name.
_BANNED_UNCONSTRAINED_FIXED_BASE64URL_RE = re.compile(
    r"\[A-Za-z0-9_-\]\{(?:22|26|43|86)\}\$"
)


def check_fixed_length_base64url_pad_bit_closure(lint: Lint) -> None:
    """Reject unconstrained fixed-length Base64URL patterns and enforce canonical pad-bit defs."""
    schema_dir = ARTIFACTS / "schemas"
    profiles_path = schema_dir / "string-profiles.schema.json"
    genesis_path = schema_dir / "realm-genesis.schema.json"
    profiles = load_json(lint, profiles_path)
    if isinstance(profiles, dict):
        defs = profiles.get("$defs", {})
        expected_defs = {
            "ed25519_signature": r"^[A-Za-z0-9_-]{85}[AQgw]$",
            "base64url_32_bytes": r"^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$",
            "base64url_19_bytes": r"^[A-Za-z0-9_-]{25}[AQgw]$",
            "base64url_16_bytes": r"^[A-Za-z0-9_-]{21}[AQgw]$",
        }
        for name, expected_pattern in expected_defs.items():
            actual = defs.get(name, {}).get("pattern") if isinstance(defs, dict) else None
            if actual != expected_pattern:
                lint.fail(
                    profiles_path,
                    f"$defs.{name}.pattern must equal {expected_pattern!r}, got {actual!r}",
                )

    genesis = load_json(lint, genesis_path)
    if isinstance(genesis, dict):
        hpke_pat = (
            genesis.get("$defs", {})
            .get("founding_device_descriptor", {})
            .get("properties", {})
            .get("hpke_key", {})
            .get("pattern")
        )
        if hpke_pat != r"^z6LS[1-9A-HJ-NP-Za-km-z]{44}$":
            lint.fail(
                genesis_path,
                "$defs.founding_device_descriptor.properties.hpke_key.pattern must equal "
                "'^z6LS[1-9A-HJ-NP-Za-km-z]{44}$'",
            )

    for schema_path in sorted(schema_dir.glob("*.schema.json")):
        doc = load_json(lint, schema_path)
        if doc is None:
            continue
        for json_path, value, key in walk_json(doc):
            if (
                key == "pattern"
                and isinstance(value, str)
                and _BANNED_UNCONSTRAINED_FIXED_BASE64URL_RE.search(value)
            ):
                lint.fail(
                    schema_path,
                    f"{json_path}: unconstrained fixed-length Base64URL pattern {value!r} "
                    "admits non-zero pad bits; $ref string-profiles.schema.json instead",
                )


def check_blob_identifier_form_closure(lint: Lint) -> None:
    """Enforce content-addressed-only BlobRef identity and retire UUID Blob metadata contracts."""
    check_fixed_length_base64url_pad_bit_closure(lint)
    schema_dir = ARTIFACTS / "schemas"
    common_path = schema_dir / "common-ids.schema.json"
    blob_path = schema_dir / "blob.schema.json"
    recording_path = schema_dir / "call-recording-artifact.schema.json"
    id_registry_path = ARTIFACTS / "registry" / "id-kind-registry.json"
    schema_registry_path = ARTIFACTS / "registry" / "schema-registry.json"
    common = load_json(lint, common_path)
    blob = load_json(lint, blob_path)
    recording = load_json(lint, recording_path)
    if not all(isinstance(value, dict) for value in (common, blob, recording)):
        return

    defs = common.get("$defs", {})
    expected_blob_ref = r"^ak:blob:[A-Za-z0-9_-]{44}$"
    if "blob_id" in defs or "blob_record_id" in defs:
        lint.fail(
            common_path,
            "$defs must not define UUID blob_id or blob_record_id; Blob identity is content-addressed only",
        )
    if defs.get("blob_ref", {}).get("pattern") != expected_blob_ref:
        lint.fail(common_path, "$defs.blob_ref must be the 44-char suite-tagged content-addressed form only")

    if "properties" in blob or "required" in blob or blob.get("maxProperties") != 0:
        lint.fail(
            blob_path,
            "blob.schema.json must stay a defs-only shared encryption schema without top-level Blob metadata properties",
        )

    id_registry = load_json(lint, id_registry_path)
    if isinstance(id_registry, dict):
        id_kinds = {
            row.get("kind")
            for row in id_registry.get("id_kinds", [])
            if isinstance(row, dict)
        }
        if "blob" in id_kinds or "blob_record" in id_kinds:
            lint.fail(
                id_registry_path,
                "id_kinds must not register UUID blob or blob_record; ak:blob:<44-char> belongs exclusively to special_forms",
            )

    schema_registry = load_json(lint, schema_registry_path)
    if isinstance(schema_registry, dict):
        schema_ids = {
            row.get("schema")
            for row in schema_registry.get("schemas", [])
            if isinstance(row, dict)
        }
        if "ak.schema.blob.v1" in schema_ids:
            lint.fail(schema_registry_path, "retired ak.schema.blob.v1 must not remain in schema-registry.json")

    encryption = recording.get("$defs", {}).get("recording_encryption", {})
    encryption_members = _members(encryption)
    if "ciphertext_digest" in encryption_members:
        lint.fail(
            recording_path,
            "$defs.recording_encryption must derive the ciphertext commitment from outer blob_ref",
        )


CONTENT_ADDRESSED_REF_MIRROR_REMOVALS = (
    ("blob.schema.json", ("$defs", "encrypted_attachment"), "blob_ref", "ciphertext_digest"),
    ("blob-operations.schema.json", ("$defs", "blob_upload_response_body"), "blob_ref", "content_digest"),
    ("file-transfer.schema.json", (), "blob_ref", "content_digest"),
    ("media-metadata.schema.json", ("properties", "thumbnails", "items"), "source_blob_ref", "source_ciphertext_digest"),
    ("media-metadata.schema.json", ("properties", "thumbnails", "items"), "thumbnail_blob_ref", "thumbnail_ciphertext_digest"),
    ("call-recording-artifact.schema.json", (), "blob_ref", "content_digest"),
    ("call-recording-artifact.schema.json", (), "blob_ref", "ciphertext_digest"),
    ("agent-membership-cascade.schema.json", ("$defs", "agent_cleanup_record"), "controller_terminal_event_id", "controller_terminal_event_digest"),
    ("recovery-authority.schema.json", ("$defs", "recovery_completion_attestation"), "device_authorization_event_ref", "device_authorization_event_digest"),
    ("contact-operations.schema.json", ("$defs", "contact_current_proof"), "head_event_id", "head_digest"),
    ("contact-operations.schema.json", ("$defs", "request_acceptance_receipt_core"), "request_event_id", "request_digest"),
    ("contact-operations.schema.json", ("$defs", "normal_response_acceptance_receipt"), "response_event_id", "response_digest"),
    ("contact-operations.schema.json", ("$defs", "reject_acceptance_receipt"), "reject_event_id", "reject_digest"),
    ("contact-operations.schema.json", ("$defs", "peer_contact_mirror_receipt"), "signed_event_id", "signed_event_digest"),
    ("service-operation-dtos.schema.json", ("$defs", "DirectConversationFoundingAuthorityEvidence", "oneOf", 1), "agent_provision_event_id", "agent_provision_digest"),
    ("device-revocation-state.schema.json", ("$defs", "device_revocation_fields"), "revoke_event_id", "proposal_digest"),
    ("direct-conversation-operations.schema.json", ("$defs", "direct_conversation_resolve_response_body", "oneOf", 3), "group_state_event_id", "group_state_digest"),
    ("direct-conversation-operations.schema.json", ("$defs", "direct_conversation_resolve_response_body", "oneOf", 4), "group_state_event_id", "group_state_digest"),
    ("direct-conversation-operations.schema.json", ("$defs", "direct_conversation_resolve_response_body", "oneOf", 5), "group_state_event_id", "group_state_digest"),
    ("holder-quarantine.schema.json", ("$defs", "quarantine_entry"), "invite_event_id", "invite_event_digest"),
    ("event-payload.schema.json", ("$defs", "mls_genesis_payload"), "group_info_ref", "group_info_digest"),
    ("event-payload.schema.json", ("$defs", "mls_genesis_payload"), "ratchet_tree_ref", "ratchet_tree_digest"),
    ("service-operation-dtos.schema.json", ("$defs", "MlsGroupStateMaterialRequestBody"), "group_info_ref", "group_info_digest"),
    ("service-operation-dtos.schema.json", ("$defs", "MlsGroupStateMaterialRequestBody"), "ratchet_tree_ref", "ratchet_tree_digest"),
    ("service-operation-dtos.schema.json", ("$defs", "MlsGroupStateMaterialResponseBody"), "group_info_ref", "group_info_digest"),
    ("service-operation-dtos.schema.json", ("$defs", "MlsGroupStateMaterialResponseBody"), "ratchet_tree_ref", "ratchet_tree_digest"),
)


def check_content_addressed_ref_mirror_removals(lint: Lint) -> None:
    """Deleted sibling digests stay deleted: the complete ref is the sole digest source."""
    schema_dir = ARTIFACTS / "schemas"
    for file_name, path, id_field, digest_field in CONTENT_ADDRESSED_REF_MIRROR_REMOVALS:
        schema_path = schema_dir / file_name
        node = load_json(lint, schema_path)
        try:
            for segment in path:
                node = node[segment]
        except (KeyError, TypeError):
            lint.fail(
                schema_path,
                f"missing registered content-addressed mirror-removal object {'/'.join(map(str, path))}",
            )
            continue
        properties = node.get("properties", {}) if isinstance(node, dict) else {}
        required = set(node.get("required", [])) if isinstance(node, dict) else set()
        if id_field not in properties:
            lint.fail(schema_path, f"{id_field} must remain the complete content-addressed identity source")
        if digest_field in properties or digest_field in required:
            lint.fail(
                schema_path,
                f"{digest_field} must be derived from {id_field}, not restored as a wire mirror",
            )


def _load_schema_documents(lint: Lint) -> dict[str, Any]:
    return {
        path.name: load_json(lint, path)
        for path in sorted((ARTIFACTS / "schemas").glob("*.schema.json"))
    }


def _resolve_schema_ref_chain(docs: dict[str, Any], file_name: str, node: Any) -> tuple[str, Any]:
    depth = 0
    while isinstance(node, dict) and isinstance(node.get("$ref"), str) and depth < 8:
        file_part, _, fragment = node["$ref"].partition("#")
        target_file = file_part.removeprefix("./") or file_name
        target = docs.get(target_file)
        if target is None:
            return file_name, node
        for segment in [part for part in fragment.split("/") if part]:
            segment = segment.replace("~1", "/").replace("~0", "~")
            if isinstance(target, dict) and segment in target:
                target = target[segment]
            elif isinstance(target, list) and segment.isdigit() and int(segment) < len(target):
                target = target[int(segment)]
            else:
                return file_name, node
        file_name, node, depth = target_file, target, depth + 1
    return file_name, node


def _schema_string_pattern(docs: dict[str, Any], file_name: str, node: Any, depth: int = 0) -> str | None:
    """First `pattern` reachable through $ref / allOf / oneOf / anyOf, or None."""
    if depth > 8:
        return None
    file_name, node = _resolve_schema_ref_chain(docs, file_name, node)
    if not isinstance(node, dict):
        return None
    pattern = node.get("pattern")
    if isinstance(pattern, str):
        return pattern
    for key in ("allOf", "oneOf", "anyOf"):
        for branch in node.get(key) or []:
            found = _schema_string_pattern(docs, file_name, branch, depth + 1)
            if found:
                return found
    return None


def _pure_content_addressed_kind(pattern: str, kind_alternation: str) -> bool:
    """True when the whole pattern admits exactly one content-addressed typed form.

    Groups are flattened so `^ak:seal:(?:(?:sha256|blake3):[0-9a-f]{64})$` still reads
    as `ak:seal:sha256|blake3:[0-9a-f]{64}`. A union that also admits a UUID, Event or
    DID branch leaves residue and is rejected: such a field may hold a non-content
    address, so its sibling digest cannot be judged from the schema alone.
    """
    flat = pattern.strip("^$").replace("(?:", "").replace("(", "").replace(")", "")
    digest_forms = r"(?:(?:sha256\|blake3|sha256|blake3):)?\[0-9a-f\]\{64\}|\[A-Za-z0-9_-\]\{44\}"
    return re.fullmatch(
        r"ak:(?:" + kind_alternation + r"):(?:" + digest_forms + r")",
        flat,
    ) is not None


def load_content_addressed_kinds(lint: Lint) -> set[str]:
    """Special-form kinds whose typed ref embeds the full digest of the referenced bytes."""
    path = ARTIFACTS / "registry" / "id-kind-registry.json"
    data = load_json(lint, path)
    kinds: set[str] = set()
    rows = data.get("special_forms") if isinstance(data, dict) else None
    for row in rows or []:
        if not isinstance(row, dict) or row.get("content_addressed") is not True:
            continue
        kind = row.get("kind")
        payload = row.get("payload_pattern")
        carries_digest = isinstance(payload, str) and (
            CONTENT_ADDRESSED_HEX64 in payload
            or payload == CONTENT_ADDRESSED_SUITE_TAGGED_TOKEN
        )
        if not isinstance(kind, str) or not carries_digest:
            lint.fail(
                path,
                f"special_forms[{kind}] is marked content_addressed but its payload_pattern is neither "
                "a 64-hex digest nor a suite-tagged base64url token; the mark claims the ref carries "
                "every digest octet",
            )
            continue
        kinds.add(kind)
    if not kinds:
        lint.fail(path, "no special_forms row is marked content_addressed; encoding.md 4.0.1 needs the family list")
    return kinds


def load_sibling_digest_exemptions(lint: Lint) -> dict[tuple[str, str, str], dict[str, Any]]:
    """Validate the 4.0.1 exemption registry and index its active rows.

    Keys are `(schema file name, json path of the properties object, digest field)`.
    Rows that fail structural validation are reported and dropped so a broken registry
    never widens the gate.
    """
    path = SIBLING_DIGEST_EXEMPTION_REGISTRY_PATH
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return {}
    rules = data.get("registry_rules") if isinstance(data.get("registry_rules"), dict) else {}
    id_pattern = re.compile(str(rules.get("exemption_id_pattern") or r"^$"))
    if set(rules.get("allowed_kinds") or []) != SIBLING_DIGEST_EXEMPTION_KINDS:
        lint.fail(path, "registry_rules.allowed_kinds must be exactly distinct_preimage")
    allowed_status = set(rules.get("allowed_status") or [])
    if allowed_status != SIBLING_DIGEST_EXEMPTION_STATUS:
        lint.fail(path, "registry_rules.allowed_status must be exactly active")
    expected_binding = f"spec/v1/zh/conformance/encoding.md#{SIBLING_DIGEST_SECTION_ANCHOR}"
    if rules.get("prose_binding") != expected_binding:
        lint.fail(path, f"registry_rules.prose_binding must be {expected_binding}")
    if markdown_section_body(read_text(SIBLING_DIGEST_SECTION_PATH), SIBLING_DIGEST_SECTION_ANCHOR) is None:
        lint.fail(path, f"encoding.md section {SIBLING_DIGEST_SECTION_ANCHOR} does not exist")
    rows = data.get("exemptions")
    if not isinstance(rows, list) or not rows:
        lint.fail(path, "exemptions must be a non-empty list")
        return {}

    indexed: dict[tuple[str, str, str], dict[str, Any]] = {}
    seen_ids: set[str] = set()
    for index, row in enumerate(rows):
        label = f"exemptions[{index}]"
        if not isinstance(row, dict):
            lint.fail(path, f"{label} must be an object")
            continue
        exemption_id = row.get("exemption_id")
        if not isinstance(exemption_id, str) or not id_pattern.fullmatch(exemption_id):
            lint.fail(path, f"{label}.exemption_id must match registry_rules.exemption_id_pattern")
            continue
        label = exemption_id
        if exemption_id in seen_ids:
            lint.fail(path, f"{label}: duplicate exemption_id")
            continue
        seen_ids.add(exemption_id)
        missing = [key for key in SIBLING_DIGEST_EXEMPTION_ROW_KEYS if key not in row]
        if missing:
            lint.fail(path, f"{label}: missing {', '.join(missing)}")
            continue
        if row["status"] not in SIBLING_DIGEST_EXEMPTION_STATUS:
            lint.fail(path, f"{label}.status must be active or retired")
            continue
        kind = row["kind"]
        if kind not in SIBLING_DIGEST_EXEMPTION_KINDS:
            lint.fail(path, f"{label}.kind must be distinct_preimage; an open question is not a ruling")
            continue
        subject = row["subject"]
        refs = subject.get("content_addressed_refs") if isinstance(subject, dict) else None
        if (
            not isinstance(subject, dict)
            or not all(isinstance(subject.get(key), str) and subject.get(key) for key in ("schema_file", "json_path", "digest_field"))
            or not isinstance(refs, list)
            or not refs
            or not all(isinstance(ref, str) for ref in refs)
        ):
            lint.fail(
                path,
                f"{label}.subject needs schema_file, json_path, digest_field and a non-empty content_addressed_refs[]",
            )
            continue
        schema_file = subject["schema_file"]
        if not schema_file.startswith("schemas/") or not (ARTIFACTS / schema_file).is_file():
            lint.fail(path, f"{label}.subject.schema_file {schema_file} does not exist under artifacts/")
            continue
        preimage = row["preimage"]
        if not isinstance(preimage, str) or len(preimage) < 20:
            lint.fail(path, f"{label}.preimage must state the bytes the digest commits to (>= 20 chars)")
            continue
        anchor = row["spec_anchor"]
        if not isinstance(anchor, str) or not anchor:
            lint.fail(path, f"{label}.spec_anchor must be a non-empty string")
            continue
        file_part, _, heading = anchor.partition("#")
        if not file_part.startswith("spec/v1/zh/") or not (ROOT / file_part).is_file():
            lint.fail(path, f"{label}.spec_anchor must point at an existing spec/v1/zh prose file")
            continue
        if heading and markdown_section_body(read_text(ROOT / file_part), heading) is None:
            lint.fail(path, f"{label}.spec_anchor heading #{heading} does not exist in {file_part}")
            continue
        if row["status"] != "active":
            continue
        key = (schema_file.removeprefix("schemas/"), subject["json_path"], subject["digest_field"])
        if key in indexed:
            lint.fail(path, f"{label}: duplicate subject {key}")
            continue
        indexed[key] = row
    return indexed


def check_content_addressed_ref_sibling_digests(lint: Lint) -> None:
    """A carrier holding a complete content-addressed ref carries no sibling digest of it.

    encoding.md 4.0.1: `ak:<kind>:<suite>:<hex>` (and the suite-less `ak:<kind>:<hex>` forms)
    already carry the suite and every digest octet of the referenced bytes, so a second
    field restating that digest is a wire mirror that lets the two be forged apart. The
    gate is pattern-driven: every `properties` object whose members, after $ref
    resolution, include a pattern that is exactly one content_addressed special form
    with a 64-hex payload and a bare `<suite>:<hex>` pattern is a candidate, whatever
    the fields are called. Union patterns that also admit UUID, Event or DID forms are
    outside the gate by construction. A digest survives only when the closed exemption
    registry states the distinct preimage it commits to, and the registered ref set must
    still match the schema so a later ref addition forces a fresh ruling.
    """
    kinds = load_content_addressed_kinds(lint)
    if not kinds:
        return
    kind_alternation = "|".join(sorted(re.escape(kind) for kind in kinds))
    docs = _load_schema_documents(lint)
    exemptions = load_sibling_digest_exemptions(lint)
    unmatched = dict(exemptions)

    for file_name in sorted(docs):
        document = docs[file_name]
        if not isinstance(document, dict):
            continue
        path = ARTIFACTS / "schemas" / file_name
        for json_path, value, key in walk_json(document):
            if key != "properties" or not isinstance(value, dict):
                continue
            refs: list[str] = []
            digests: list[str] = []
            for name, field in value.items():
                if not isinstance(field, dict):
                    continue
                pattern = _schema_string_pattern(docs, file_name, field) or ""
                if _pure_content_addressed_kind(pattern, kind_alternation):
                    refs.append(name)
                elif SIBLING_DIGEST_PATTERN_RE.match(pattern):
                    digests.append(name)
            if not refs or not digests:
                continue
            for name in digests:
                from .core import projected_property_source
                row = exemptions.get((file_name, json_path, name))
                source = projected_property_source(value)
                if row is None and source:
                    origin, pointer = source
                    path_key = "$" + pointer.replace("/", ".") + ".properties"
                    row = exemptions.get((origin, path_key, name))
                if row is None:
                    lint.fail(
                        path,
                        f"{json_path}.{name} is a bare digest next to content-addressed ref(s) "
                        f"{', '.join(refs)}; encoding.md 4.0.1 treats it as a forbidden wire mirror unless "
                        f"{SIBLING_DIGEST_EXEMPTION_REGISTRY_PATH.name} states the distinct preimage it commits to",
                    )
                    continue
                unmatched.pop((file_name, json_path, name), None)
                declared = sorted(row["subject"]["content_addressed_refs"])
                if declared != sorted(refs):
                    lint.fail(
                        path,
                        f"{json_path}.{name} is exempted as {row['exemption_id']} against refs {declared} but now "
                        f"sits next to {sorted(refs)}; a changed ref set needs a fresh ruling",
                    )

    for (schema_name, json_path, field), row in sorted(unmatched.items()):
        lint.fail(
            SIBLING_DIGEST_EXEMPTION_REGISTRY_PATH,
            f"{row['exemption_id']} exempts {schema_name} {json_path}.{field}, which no longer exists or no "
            "longer sits next to a content-addressed ref. A stale exemption silently licenses whatever later "
            "takes that name.",
        )


REANCHOR_RETIRED_AUTHORITY_FIELDS = (
    "did_version_id",
    "did_version_number",
    "registry_head",
    "log_head_digest",
)

REANCHOR_SCOPE_LOCAL_FIELDS = (
    "kind",
    "realm_id",
)


def check_account_identity_carrier_closure(lint: Lint) -> None:
    """Prevent known account/actor carriers from falling back to bare DID keys."""
    payload_path = ARTIFACTS / "schemas" / "event-payload.schema.json"
    reanchor = load_json(lint, payload_path).get("$defs", {}).get("device_reanchor_payload", {})
    props = reanchor.get("properties", {})
    required = reanchor.get("required", [])
    for field in (*REANCHOR_RETIRED_AUTHORITY_FIELDS, "account_id", "station_id", "did_core_id"):
        if field in props or field in required:
            lint.fail(payload_path, "device_reanchor_payload must not restore split or retired authority selectors")
    for field in ("previous_device_generation", "new_device_generation"):
        if field not in required or props.get(field, {}).get("type") != "integer":
            lint.fail(payload_path, "device_reanchor_payload requires canonical integer device generation CAS")

    targets = (
        ("committed-event-subscribe-frame", "/$defs/events_subscribe_parameters/properties/actor_ids/items", "actor_id"),
        ("service-operation-dtos", "/$defs/EventsQueryPostRequestBody/properties/actor_ids/items", "actor_id"),
        ("actor-profile-operations", "/$defs/resolve_request_body/properties/actor_ids/items", "actor_id"),
        ("account-subscribe-frame", "/$defs/realm_summary/properties/hero_ids/items", "actor_id"),
        ("agent-membership-cascade", "/$defs/agent_cleanup_record/properties/expected_agent_ids/items", "actor_id"),
        ("invite-receive-policy", "/properties/account_id", "account_id"),
        ("holder-quarantine", "/$defs/quarantine_entry/properties/account_id", "account_id"),
    )
    for name, pointer, role in targets:
        path = ARTIFACTS / "schemas" / f"{name}.schema.json"
        node = load_json(lint, path)
        for part in pointer.strip("/").split("/"):
            node = node.get(part, {}) if isinstance(node, dict) else {}
        if not node and name == "service-operation-dtos" and "EventsQueryPostRequestBody" in pointer:
            continue
        if node.get("$ref") != f"./common-ids.schema.json#/$defs/{role}":
            lint.fail(path, f"{pointer} must reference canonical {role}")

    collections = (
        ("keys-operations", "/$defs/query_account_device_selectors", "account_id"),
        ("keys-operations", "/$defs/query_account_device_entries", "account_id"),
        ("keys-operations", "/$defs/account_device_generation_entries", "account_id"),
        ("account-subscribe-frame", "/$defs/state_at_window_start/properties/actor_profiles", "actor_id"),
    )
    for name, pointer, role in collections:
        path = ARTIFACTS / "schemas" / f"{name}.schema.json"
        node = load_json(lint, path)
        for part in pointer.strip("/").split("/"):
            node = node.get(part, {}) if isinstance(node, dict) else {}
        item = node.get("items", {})
        if (
            node.get("type") != "array"
            or node.get("uniqueItems") is not True
            or item.get("type") != "object"
            or item.get("additionalProperties") is not False
            or role not in item.get("required", [])
            or item.get("properties", {}).get(role, {}).get("$ref") != f"./common-ids.schema.json#/$defs/{role}"
        ):
            lint.fail(path, f"{pointer} must use closed entries keyed by canonical {role}")

    payload_path = ARTIFACTS / "schemas" / "event-payload.schema.json"
    payload = load_json(lint, payload_path)
    props = payload.get("$defs", {}).get("membership_payload", {}).get("properties", {})
    if "via" in props or "via_ids" in props:
        lint.fail(payload_path, "membership_payload must not restore a routing carrier")







def check_classification_context_paths(lint: Lint) -> None:
    """Every closed-class context MUST resolve to a real node in a real artifact.

    A context that points at a field which does not exist silently governs nothing,
    so a registration slip reads as coverage it never had. `*` matches any element
    of a list or any value of an object.
    """
    path = ARTIFACTS.parents[2] / "tools/data/naming/classification-field-registry.json"
    registry = load_json(lint, path)
    if not isinstance(registry, dict):
        return
    rows = registry.get("closed_class_fields")
    if not isinstance(rows, list):
        lint.fail(path, "closed_class_fields must be an array")
        return

    registered = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("context"), str):
            continue
        context = row["context"]
        if context in registered:
            lint.fail(path, f"duplicate classification context {context}")
        registered[context] = row.get("allowed_values")

    def walk(node, pointer):
        if isinstance(node, dict):
            for key, child in node.items():
                member = pointer + "/" + key.replace("~", "~0").replace("/", "~1")
                if pointer.endswith("/properties") and re.fullmatch(r"\w+_class(?:es)?", key):
                    yield member, child
                yield from walk(child, member)
        elif isinstance(node, list):
            for index, child in enumerate(node):
                yield from walk(child, pointer + "/" + str(index))

    for file in sorted((ARTIFACTS / "schemas").glob("*.json")):
        document = load_json(lint, file)
        for pointer, node in walk(document, ""):
            context = f"schemas/{file.name}#{pointer}"
            node = node.get("items", node)
            owner = file
            visited = set()
            while isinstance(node, dict) and "$ref" in node:
                relative, _, fragment = node["$ref"].partition("#")
                if relative:
                    owner = owner.parent / relative
                if (owner, fragment) in visited:
                    lint.fail(path, f"cyclic classification reference at {context}")
                    node = {}
                    break
                visited.add((owner, fragment))
                node = load_json(lint, owner)
                for part in fragment.split("/")[1:]:
                    node = node.get(part, {}) if isinstance(node, dict) else {}
            values = node.get("enum") or ([node["const"]] if "const" in node else [])
            if not values or (context in registered and registered.get(context) != values):
                lint.fail(path, f"classification values missing or stale at {context}")

    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            lint.fail(path, f"closed_class_fields[{index}] must be an object")
            continue
        context = row.get("context")
        if not isinstance(context, str) or not context:
            lint.fail(path, f"closed_class_fields[{index}].context must be a non-empty string")
            continue
        artifact_ref, _, fragment = context.partition("#")
        artifact_path = ARTIFACTS / artifact_ref
        if not artifact_path.exists():
            lint.fail(path, f"{context} references missing artifact {artifact_ref}")
            continue
        document = load_json(lint, artifact_path)
        nodes: list[Any] = [document]
        for segment in [part for part in fragment.split("/") if part]:
            segment = segment.replace("~1", "/").replace("~0", "~")
            following: list[Any] = []
            for node in nodes:
                if segment == "*":
                    if isinstance(node, list):
                        following.extend(node)
                    elif isinstance(node, dict):
                        following.extend(node.values())
                elif isinstance(node, list) and re.fullmatch(r"0|[1-9][0-9]*", segment):
                    if len(segment) <= len(str(len(node))) and int(segment) < len(node):
                        following.append(node[int(segment)])
                elif isinstance(node, dict) and segment in node:
                    following.append(node[segment])
            if not following:
                lint.fail(path, f"{context} does not resolve: no node at {segment!r}")
                break
            nodes = following



def check_relation_submission_vectors(lint: Lint) -> None:
    path = ARTIFACTS / "fixtures" / "relation-structural-realm-fixture.json"
    fixture = load_json(lint, path)
    cases = fixture.get("schema_cases", []) if isinstance(fixture, dict) else []
    required = {
        "relation_create_payload_carrying_effective_scope_rejected": "relation_create_payload",
        "relation_create_top_level_rank_rejected": "relation_create_payload",
        "relation_update_patch_carrying_effective_scope_rejected": "relation_update_payload",
        "relation_update_primary_domain_identity_patch_rejected": "relation_update_payload",
    }
    if {row["name"]: row["definition"] for row in cases} != required:
        lint.fail(path, "Relation fixture must exercise both create and update write boundaries")
        return
    for row in cases:
        validator = schema_validator(
            ARTIFACTS / "schemas/event-payload.schema.json", "#/$defs/" + row["definition"]
        )
        if not validator.is_valid(row["valid_payload"]) or validator.is_valid(row["invalid_payload"]):
            lint.fail(path, f"{row['name']} must accept its control and reject its mutation")


def check_did_and_device_constraints(lint: Lint) -> None:
    """Reject ambiguous DID/DID URL and device_id constraints in machine artifacts."""
    openapi_path = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"

    schema_paths = sorted((ARTIFACTS / "schemas").glob("*.schema.json"))
    schema_docs: dict[str, Any] = {}
    for path in schema_paths:
        data = load_json(lint, path)
        if isinstance(data, dict):
            schema_docs[path.name] = data

    def resolve_terminal(owner_name: str, node: Any) -> Any:
        """Follow $ref chains (local and sibling-file) to the terminal constraint node."""
        seen: set[tuple[str, str]] = set()
        while isinstance(node, dict) and isinstance(node.get("$ref"), str):
            ref = node["$ref"]
            file_part, _, fragment = ref.partition("#")
            if file_part in ("", "."):
                target_name = owner_name
            else:
                target_name = file_part.removeprefix("./")
                if "/" in target_name:
                    return None
            key = (target_name, fragment)
            if key in seen:
                return None
            seen.add(key)
            target_doc = schema_docs.get(target_name)
            if target_doc is None:
                return None
            try:
                node = resolve_json_pointer(target_doc, f"#{fragment}" if fragment else "#")
            except KeyError:
                return None
            owner_name = target_name
        return node

    for path in schema_paths:
        data = schema_docs.get(path.name)
        if not isinstance(data, dict):
            continue
        defs = data.get("$defs", {})
        if isinstance(defs, dict):
            local_did_url = defs.get("did_url")
            if (
                isinstance(local_did_url, dict)
                and "pattern" in local_did_url
                and local_did_url["pattern"] != DID_URL_PROFILE_PATTERN
            ):
                lint.fail(
                    path,
                    "$defs.did_url must equal the Arkret verification-method DID URL profile "
                    "(common-ids.schema.json#/$defs/did_url)",
                )
            local_did = defs.get("did")
            if isinstance(local_did, dict) and "pattern" in local_did and local_did["pattern"] != DID_BARE_PATTERN:
                lint.fail(
                    path,
                    "$defs.did must equal the canonical bare DID pattern "
                    "(common-ids.schema.json#/$defs/did)",
                )
        for json_path, value, key in walk_json(data):
            if key == "pattern" and value == DID_LEGACY_GREEDY_PATTERN:
                lint.fail(path, f"{json_path} uses legacy greedy DID pattern; use bare DID or DID URL pattern")
            if key == "properties" and isinstance(value, dict):
                for vm_key in ("verification_method", "verificationMethod"):
                    vm_schema = value.get(vm_key)
                    if not isinstance(vm_schema, dict):
                        continue
                    terminal = resolve_terminal(path.name, vm_schema)
                    if not isinstance(terminal, dict):
                        continue
                    if terminal.get("type") == "array":
                        # DID Document verification-method object arrays are covered by
                        # their item schemas, not by the DID URL profile.
                        continue
                    if terminal.get("pattern") != DID_URL_PROFILE_PATTERN:
                        lint.fail(
                            path,
                            f"{json_path}.{vm_key} must resolve to the Arkret verification-method DID URL "
                            "profile (common-ids.schema.json#/$defs/did_url); see "
                            "identity/did-usage-and-verification.md section 2.2.1",
                        )

    common_ids_path = ARTIFACTS / "schemas" / "common-ids.schema.json"
    common_defs = schema_docs.get("common-ids.schema.json", {}).get("$defs", {})
    human_principal = common_defs.get("human_principal_did", {})

    adapter_registry_path = ARTIFACTS / "registry" / "contract-registry.json"
    adapter_registry = (load_json(lint, adapter_registry_path) or {}).get("did_method_adapter_registry", {})
    role_requirements = adapter_registry.get("role_requirements", {}) if isinstance(adapter_registry, dict) else {}
    adapters = adapter_registry.get("adapters", []) if isinstance(adapter_registry, dict) else []
    if not isinstance(role_requirements, dict):
        lint.fail(adapter_registry_path, "role_requirements must be an object")
        role_requirements = {}
    if not isinstance(adapters, list):
        lint.fail(adapter_registry_path, "adapters must be an array")
        adapters = []

    def methods_eligible_for(role: str) -> list[str]:
        requirement = role_requirements.get(role)
        if not isinstance(requirement, dict):
            lint.fail(adapter_registry_path, f"role_requirements.{role} must be an object")
            return []
        required = requirement.get("required_adapter_properties")
        if not isinstance(required, dict) or not required:
            lint.fail(
                adapter_registry_path,
                f"role_requirements.{role}.required_adapter_properties must be a non-empty object",
            )
            return []
        conditional = requirement.get("conditional_adapter_properties", [])
        if not isinstance(conditional, list):
            lint.fail(
                adapter_registry_path,
                f"role_requirements.{role}.conditional_adapter_properties must be an array",
            )
            return []

        eligible: list[str] = []
        for index, adapter in enumerate(adapters):
            if not isinstance(adapter, dict) or adapter.get("status") != "active":
                continue
            method = adapter.get("method")
            if not isinstance(method, str) or not method:
                lint.fail(adapter_registry_path, f"adapters[{index}].method must be a non-empty string")
                continue
            if any(field not in adapter for field in required):
                missing = sorted(field for field in required if field not in adapter)
                lint.fail(
                    adapter_registry_path,
                    f"adapters[{index}] is missing role property/properties: {', '.join(missing)}",
                )
                continue
            if any(adapter.get(field) != expected for field, expected in required.items()):
                continue
            conditional_match = True
            for condition_index, condition in enumerate(conditional):
                if not isinstance(condition, dict):
                    lint.fail(
                        adapter_registry_path,
                        f"role_requirements.{role}.conditional_adapter_properties[{condition_index}] must be an object",
                    )
                    conditional_match = False
                    continue
                when = condition.get("when")
                required_when_matched = condition.get("require")
                if not isinstance(when, dict) or not when or not isinstance(required_when_matched, dict) or not required_when_matched:
                    lint.fail(
                        adapter_registry_path,
                        f"role_requirements.{role}.conditional_adapter_properties[{condition_index}] must contain non-empty when and require objects",
                    )
                    conditional_match = False
                    continue
                if all(adapter.get(field) == expected for field, expected in when.items()) and any(
                    adapter.get(field) != expected for field, expected in required_when_matched.items()
                ):
                    conditional_match = False
            if conditional_match:
                eligible.append(method)
        return eligible

    principal_methods = methods_eligible_for("human_principal_anchor")
    service_methods = methods_eligible_for("service")

    if isinstance(human_principal, dict) and human_principal.get("$ref") == "#/$defs/webvh_did":
        human_principal = common_defs.get("webvh_did", {})
    human_principal_pattern = str(human_principal.get("pattern", "")) if isinstance(human_principal, dict) else ""
    principal_schema_matches_registry = bool(principal_methods) and (
        human_principal_pattern.startswith(f"^{principal_methods[0]}:")
        if len(principal_methods) == 1
        else all(f"{method}:" in human_principal_pattern for method in principal_methods)
    )
    if not principal_schema_matches_registry:
        lint.fail(
            common_ids_path,
            "$defs.human_principal_did must admit the registry-derived human principal anchor methods "
            f"{principal_methods!r}",
        )

    account_schema_path = ARTIFACTS / "schemas" / "account-operations.schema.json"
    account_did = (
        schema_docs.get("account-operations.schema.json", {})
        .get("$defs", {})
        .get("did", {})
    )
    if account_did.get("$ref") != "./common-ids.schema.json#/$defs/human_principal_did":
        lint.fail(
            account_schema_path,
            "account registration did must use the closed registry-derived human principal schema",
        )

    principal_schema_path = ARTIFACTS / "schemas" / "principal-operations.schema.json"
    if "pcr_genesis_submit_request_body" in schema_docs.get("principal-operations.schema.json", {}).get("$defs", {}):
        lint.fail(principal_schema_path, "retired public PCR genesis submission must remain absent")

    realm_genesis_path = ARTIFACTS / "schemas" / "realm-genesis.schema.json"
    realm_genesis_doc = schema_docs.get("realm-genesis.schema.json", {})
    realm_genesis_text = canonical_json(realm_genesis_doc)
    for required_token in ("#/$defs/human_principal_did",):
        if required_token not in realm_genesis_text:
            lint.fail(
                realm_genesis_path,
                f"identity-control genesis must use the closed registry-derived human principal branch: missing {required_token}",
            )
    profiles_path = ARTIFACTS / "profiles" / "conformance-profiles.json"
    profiles_doc = load_json(lint, profiles_path)
    profiles = profiles_doc.get("profile_requirements", {}) if isinstance(profiles_doc, dict) else {}
    if not isinstance(profiles, dict):
        lint.fail(profiles_path, "profiles must be an object")
        profiles = {}
    station_methods = methods_eligible_for("station")
    station = profiles.get("ak.profile.station.v1", {})
    station_versions = [row.get("adapter_version") for row in adapters
                        if row.get("status") == "active" and row.get("method") in station_methods]
    if (station_methods != ["did:webvh"] or station_versions != ["did:webvh:1.0"]
            or station.get("service_did_adapter") not in station_versions):
        lint.fail(profiles_path, "Station requires the registry-derived native WebVH 1.0 service adapter")
    contact = "ak.profile.contact_device_verification.v1"
    for parent in ("ak.profile.full_client.v1", "ak.profile.e2ee_client.v1"):
        requirement = profiles.get(parent, {})
        if (contact not in requirement.get("optional_extensions", [])
                or contact in requirement.get("inherits", [])):
            lint.fail(profiles_path, f"{parent} must keep contact device verification optional")
    for profile_id, profile in profiles.items():
        if not isinstance(profile, dict):
            continue
        identity = profile.get("identity")
        if not isinstance(identity, dict):
            continue
        if "allowed_principal_methods" in identity and identity.get("allowed_principal_methods") != principal_methods:
            lint.fail(
                profiles_path,
                f"{profile_id}.identity.allowed_principal_methods must equal the registry-derived human principal anchor allowlist {principal_methods!r}",
            )
        if "principal_method_default" in identity and identity.get("principal_method_default") not in principal_methods:
            lint.fail(
                profiles_path,
                f"{profile_id}.identity.principal_method_default must be in the registry-derived human principal anchor allowlist {principal_methods!r}",
            )
        if "service_method_default" in identity:
            if identity.get("allowed_service_methods") != service_methods:
                lint.fail(
                    profiles_path,
                    f"{profile_id}.identity.allowed_service_methods must equal the registry-derived service allowlist {service_methods!r}",
                )
            if identity.get("service_method_default") not in service_methods:
                lint.fail(
                    profiles_path,
                    f"{profile_id}.identity.service_method_default must be in the registry-derived service allowlist {service_methods!r}",
                )

    freshness_path = ARTIFACTS / "registry" / "did-freshness-profile-registry.json"
    freshness_doc = load_json(lint, freshness_path)
    freshness_profiles = freshness_doc.get("profiles", []) if isinstance(freshness_doc, dict) else []
    call_sites = freshness_doc.get("call_sites", []) if isinstance(freshness_doc, dict) else []
    evidence_classes = freshness_doc.get("evidence_classes", []) if isinstance(freshness_doc, dict) else []
    current_evidence_classes = {
        row.get("evidence_class")
        for row in evidence_classes
        if isinstance(row, dict) and row.get("requires_current_did") is True
    }
    profile_ids = {
        row.get("freshness_profile")
        for row in freshness_profiles
        if isinstance(row, dict) and isinstance(row.get("freshness_profile"), str)
    }
    declared_sites: dict[tuple[str, str], dict[str, Any]] = {}
    for index, row in enumerate(call_sites if isinstance(call_sites, list) else []):
        if not isinstance(row, dict):
            lint.fail(freshness_path, f"call_sites[{index}] must be an object")
            continue
        key = (row.get("site_kind"), row.get("site_id"))
        if not all(isinstance(part, str) and part for part in key):
            lint.fail(freshness_path, f"call_sites[{index}] must identify site_kind and site_id")
            continue
        if key in declared_sites:
            lint.fail(freshness_path, f"duplicate DID authority call site {key!r}")
        declared_sites[key] = {name: value for name, value in row.items() if name not in {"site_kind", "site_id"}}
        freshness_profile_id = row.get("freshness_profile")
        if row.get("evidence_class") in current_evidence_classes:
            if freshness_profile_id not in profile_ids:
                lint.fail(freshness_path, f"{key!r} references an unknown freshness_profile_id")
        elif freshness_profile_id is not None:
            lint.fail(
                freshness_path,
                f"{key!r} is historical/non-current evidence and must use freshness_profile_id=null",
            )

    contract_path = ARTIFACTS / "registry" / "contract-registry.json"
    contract = load_json(lint, contract_path)
    actual_sites: dict[tuple[str, str], dict[str, Any]] = {}
    operations = contract.get("operation_registry", {}).get("operations", []) if isinstance(contract, dict) else []
    event_kinds = contract.get("event_kind_registry", {}).get("event_kinds", []) if isinstance(contract, dict) else []
    for kind, id_field, rows in (
        ("operation", "operation", operations),
        ("event_kind", "event_kind", event_kinds),
    ):
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict) or "did_authority" not in row:
                continue
            authority = row.get("did_authority")
            site_id = row.get(id_field)
            if not isinstance(authority, dict) or not isinstance(site_id, str):
                lint.fail(contract_path, f"invalid did_authority registration on {kind} {site_id!r}")
                continue
            actual_sites[(kind, site_id)] = authority
    verifier_actions = contract.get("did_authority_verifier_actions", []) if isinstance(contract, dict) else []
    for index, row in enumerate(verifier_actions if isinstance(verifier_actions, list) else []):
        if not isinstance(row, dict):
            lint.fail(contract_path, f"did_authority_verifier_actions[{index}] must be an object")
            continue
        site_id = row.get("site_id")
        if row.get("site_kind") != "verifier_action" or not isinstance(site_id, str) or not site_id:
            lint.fail(contract_path, f"invalid verifier_action registration at index {index}")
            continue
        actual_sites[("verifier_action", site_id)] = {
            name: value for name, value in row.items() if name not in {"site_kind", "site_id"}
        }
    if set(actual_sites) != set(declared_sites):
        lint.fail(
            freshness_path,
            "DID authority call-site closure mismatch: "
            f"missing_in_registry={sorted(set(actual_sites) - set(declared_sites))!r}, "
            f"stale_in_registry={sorted(set(declared_sites) - set(actual_sites))!r}",
        )
    for key in sorted(set(actual_sites) & set(declared_sites)):
        if actual_sites[key] != declared_sites[key]:
            lint.fail(freshness_path, f"{key!r} does not byte-match its operation/event did_authority object")

    evidence_boundary_path = ARTIFACTS / "registry" / "contract-registry.json"
    evidence_boundary_doc = (load_json(lint, evidence_boundary_path) or {}).get("did_evidence_boundary_registry", {})
    boundaries = evidence_boundary_doc.get("boundaries", []) if isinstance(evidence_boundary_doc, dict) else []
    expected_boundary_ids = {
        "human_or_organization_pcr_genesis",
        "agent_pcr_genesis",
        "applet_realm_actor_creation",
        "principal_resolution_record",
        "service_resolution",
        "did_method_evidence",
        "third_party_proof",
        "ordinary_identity_reference",
        "mls_roster_retained_claim_issuer_history",
    }
    boundary_ids: set[str] = set()
    for index, row in enumerate(boundaries if isinstance(boundaries, list) else []):
        if not isinstance(row, dict):
            lint.fail(evidence_boundary_path, f"boundaries[{index}] must be an object")
            continue
        boundary_id = row.get("boundary_id")
        if not isinstance(boundary_id, str) or not boundary_id:
            lint.fail(evidence_boundary_path, f"boundaries[{index}].boundary_id must be non-empty")
            continue
        if boundary_id in boundary_ids:
            lint.fail(evidence_boundary_path, f"duplicate boundary_id {boundary_id}")
        boundary_ids.add(boundary_id)
        requirement = row.get("did_requirement")
        if requirement not in {"required", "required_did_url", "forbidden"}:
            lint.fail(evidence_boundary_path, f"{boundary_id} has invalid did_requirement {requirement!r}")
        did_path = row.get("did_path")
        if requirement == "forbidden" and did_path is not None:
            lint.fail(evidence_boundary_path, f"{boundary_id} forbids did but declares did_path")
        if requirement != "forbidden" and not isinstance(did_path, str):
            lint.fail(evidence_boundary_path, f"{boundary_id} requires a non-empty did_path")
        schema_ref = row.get("schema_ref")
        if not isinstance(schema_ref, str) or not schema_ref:
            lint.fail(evidence_boundary_path, f"{boundary_id} must declare schema_ref")
        elif not (ARTIFACTS / schema_ref.partition("#")[0]).exists():
            lint.fail(evidence_boundary_path, f"{boundary_id} references missing schema {schema_ref}")
    if boundary_ids != expected_boundary_ids:
        lint.fail(
            evidence_boundary_path,
            "DID evidence-boundary closure mismatch: "
            f"missing={sorted(expected_boundary_ids - boundary_ids)!r}, "
            f"stale={sorted(boundary_ids - expected_boundary_ids)!r}",
        )
    def contains_forbidden_adapter_key(value: Any) -> bool:
        if isinstance(value, dict):
            return any(
                key in {"core_to_did", "expand"} or contains_forbidden_adapter_key(child)
                for key, child in value.items()
            )
        if isinstance(value, list):
            return any(contains_forbidden_adapter_key(child) for child in value)
        return False

    if contains_forbidden_adapter_key(adapter_registry):
        lint.fail(adapter_registry_path, "DID adapters must not expose core_to_did/expand")

    document_contract_path = ARTIFACTS / "registry" / "contract-registry.json"
    document_contract = (load_json(lint, document_contract_path) or {}).get("did_document_contract_registry", {})
    normalized_ref = document_contract.get("normalized_document_schema_ref") if isinstance(document_contract, dict) else None
    if normalized_ref != "schemas/did-binding-contracts.schema.json#/$defs/normalized_did_document":
        lint.fail(document_contract_path, "normalized_document_schema_ref must have one canonical owner")
    digest_owner = document_contract.get("document_digest_owner") if isinstance(document_contract, dict) else None
    expected_forbidden_digest_names = {
        "did_document_digest",
        "did_document_snapshot_digest",
    }
    if not isinstance(digest_owner, dict):
        lint.fail(document_contract_path, "document_digest_owner must be an object")
    else:
        if digest_owner.get("field") != "document_digest":
            lint.fail(document_contract_path, "document_digest_owner.field must be document_digest")
        if digest_owner.get("raw_bytes_field") != "raw_document_digest":
            lint.fail(
                document_contract_path,
                "document_digest_owner.raw_bytes_field must be raw_document_digest",
            )
        forbidden_digest_names = digest_owner.get("forbidden_synonyms")
        if (
            not isinstance(forbidden_digest_names, list)
            or any(not isinstance(name, str) for name in forbidden_digest_names)
            or set(forbidden_digest_names) != expected_forbidden_digest_names
        ):
            lint.fail(
                document_contract_path,
                "document_digest_owner.forbidden_synonyms must close every retired DID-document digest field name",
            )
    registered_types = {
        row.get("type")
        for row in document_contract.get("arkret_service_types", [])
        if isinstance(row, dict)
    } if isinstance(document_contract, dict) else set()
    expected_types = {
        "ArkretService",
        "ArkretGovernanceService",
    }
    if registered_types != expected_types:
        lint.fail(
            document_contract_path,
            f"Arkret DID service type closure mismatch: expected {sorted(expected_types)!r}, got {sorted(registered_types)!r}",
        )

    forbidden_digest_owner_paths = {
        "contract-registry.json": "$.did_document_contract_registry.document_digest_owner.forbidden_synonyms[",
        "did-document-contract-registry.json": "$.document_digest_owner.forbidden_synonyms[",
    }
    for artifact_path in all_json_files():
        document = load_json(lint, artifact_path)
        if document is None:
            continue
        allowed_owner_prefix = forbidden_digest_owner_paths.get(artifact_path.name)
        for json_path, value, key in walk_json(document):
            candidates = []
            if isinstance(key, str):
                candidates.append((f"{json_path} (property name)", key, False))
            if isinstance(value, str):
                candidates.append((json_path, value, True))
            for candidate_path, candidate, is_value in candidates:
                hit = next(
                    (name for name in expected_forbidden_digest_names if name in candidate),
                    None,
                )
                if hit is None:
                    continue
                if (
                    is_value
                    and allowed_owner_prefix is not None
                    and json_path.startswith(allowed_owner_prefix)
                ):
                    continue
                lint.fail(
                    artifact_path,
                    f"{candidate_path} names forbidden DID-document digest field {hit}; "
                    "use document_digest or raw_document_digest according to the registered preimage",
                )

    openapi = load_yaml(lint, openapi_path)
    if not isinstance(openapi, dict):
        return

    for json_path, value, key in walk_json(openapi):
        if key == "pattern" and value in {DID_LEGACY_PREFIX_PATTERN, DID_LEGACY_GREEDY_PATTERN}:
            lint.fail(openapi_path, f"{json_path} uses legacy DID pattern {value!r}")

        if key == "properties" and isinstance(value, dict):
            device_schema = value.get("device_id")
            if isinstance(device_schema, dict) and not (
                device_schema.get("$ref") or device_schema.get("pattern") == DEVICE_ID_PATTERN
            ):
                lint.fail(openapi_path, f"{json_path}.device_id must use the canonical ak:device UUIDv7 pattern")

            vm_schema = value.get("verification_method")
            if isinstance(vm_schema, dict) and not (
                vm_schema.get("$ref") or "#" in str(vm_schema.get("pattern", ""))
            ):
                lint.fail(openapi_path, f"{json_path}.verification_method must use a DID URL pattern with a key fragment")

        if isinstance(value, dict) and value.get("name") == "device_id":
            schema = value.get("schema", {})
            if isinstance(schema, dict) and not (
                schema.get("$ref") or schema.get("pattern") == DEVICE_ID_PATTERN
            ):
                lint.fail(openapi_path, f"{json_path}.schema must use the canonical ak:device UUIDv7 pattern")



def _fsm_field_states(
    schema_files: dict[str, Any],
    payload_schema_ref: str | None,
    field_path: str,
    states: list[str],
) -> list[str]:
    """Resolve a field-sourced transition endpoint to its payload const/enum.

    Falling back to the full state list keeps the gate permissive when the
    field cannot be resolved, but a resolvable const/enum narrows the edge so
    that field-sourced writes cannot fabricate reachability (the exact hole
    OPEN-FLOW-PROTO-013 hid in)."""
    if not payload_schema_ref or not field_path.startswith("payload."):
        return list(states)
    resolved = _supply_resolve_ref(schema_files, "", payload_schema_ref)
    if resolved is None:
        return list(states)
    file, _def_name, _identity, node = resolved

    def deref(current_file: str, current: Any) -> tuple[str, Any]:
        for _ in range(6):
            if isinstance(current, dict) and "$ref" in current:
                r = _supply_resolve_ref(schema_files, current_file, current["$ref"])
                if r is None:
                    return current_file, None
                current_file, _d, _identity, current = r
            else:
                break
        return current_file, current

    for part in field_path.split(".")[1:]:
        file, node = deref(file, node)
        if not isinstance(node, dict):
            return list(states)
        props = node.get("properties")
        if not isinstance(props, dict) or part not in props:
            return list(states)
        node = props[part]
    file, node = deref(file, node)
    if isinstance(node, dict):
        if "const" in node:
            return [_FSM_ABSENT if node["const"] is None else node["const"]]
        enum_values = node.get("enum")
        if isinstance(enum_values, list) and enum_values:
            return [_FSM_ABSENT if value is None else value for value in enum_values]
        alternatives = node.get("oneOf") or node.get("anyOf")
        if isinstance(alternatives, list):
            projected: list[str] = []
            for alternative in alternatives:
                _alternative_file, alternative = deref(file, alternative)
                if not isinstance(alternative, dict):
                    continue
                if alternative.get("type") == "null":
                    projected.append(_FSM_ABSENT)
                elif "const" in alternative:
                    projected.append(
                        _FSM_ABSENT
                        if alternative["const"] is None
                        else alternative["const"]
                    )
                elif isinstance(alternative.get("enum"), list):
                    projected.extend(
                        _FSM_ABSENT if value is None else value
                        for value in alternative["enum"]
                    )
            if projected:
                return list(dict.fromkeys(projected))
    return list(states)



def check_fsm_state_reachability(lint: Lint) -> None:
    """Every fsm result family must declare exactly one entry idiom
    (initial_state | initial_states | template) and every declared state must
    be reachable from the entry set through registered result writes; every
    allowed transition must have a write that can perform it and no write may
    leave the allowed transition table. This is the gate OPEN-FLOW-PROTO-013
    was missing.

    It was also, between the clean break and this commit, a gate that said
    nothing at all. It read `transition_contracts`, `transition_templates` and
    `cell_contracts` off the registry and walked `cell_writes[].cell_family`
    with an `effect_projection` -- four names the authority-commit change
    removed. All three inputs came back absent, three `or {}` swallowed that,
    and the gate reported success over four normative paragraphs
    (`models/realm-and-space.md`,
    `models/strand-and-message.md`) that name `transition_contracts` as the
    source of truth for object lifecycle transitions. A gate whose input
    vanished does not become a no-op; it becomes a false witness, because
    `check` records "nobody looked" as "the check passed". So the absent
    contract block is now a failure, not an early return."""
    registry_path = ARTIFACTS / "registry" / "contract-registry.json"
    contract = load_json(lint, registry_path)
    if not isinstance(contract, dict):
        return
    event_kind_registry = contract.get("event_kind_registry") or {}
    transition_contracts = event_kind_registry.get("transition_contracts")
    if not isinstance(transition_contracts, dict) or not transition_contracts:
        lint.fail(
            registry_path,
            "event_kind_registry.transition_contracts must be a non-empty object; without it "
            "every current state lifecycle axis is unchecked and this gate reports "
            "success over nothing",
        )
        return
    # No registered contract uses the `template` entry idiom today, so an absent
    # block is the correct state and this is NOT the empty-sweep shape the rest
    # of the dead-gate sweep was about: `transition_templates` was never renamed
    # away, it was never populated. What must not pass silently is a block that
    # is present and says nothing -- that reads exactly like a template registry
    # whose entries were lost.
    transition_templates = event_kind_registry.get("transition_templates")
    if transition_templates is None:
        transition_templates = {}
    elif not isinstance(transition_templates, dict) or not transition_templates:
        lint.fail(
            registry_path,
            "event_kind_registry.transition_templates, when present, must be a non-empty "
            "object; omit the block entirely when no contract uses the template idiom",
        )
        transition_templates = {}
    schema_files = _supply_schema_files(lint)
    payload_refs: dict[str, str] = {}
    for row in event_kind_registry.get("event_kinds") or []:
        kind = row.get("event_kind")
        ref = row.get("payload_schema_ref")
        if isinstance(kind, str) and isinstance(ref, str):
            payload_refs[kind] = ref

    writes_by_family: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    undeclared_machines: dict[str, set[str]] = {}
    bypassing_writers: dict[str, set[str]] = {}
    for row in event_kind_registry.get("event_kinds") or []:
        event_kind = row.get("event_kind")
        if not isinstance(event_kind, str):
            continue
        for write in row.get("state_writes") or []:
            if not isinstance(write, dict):
                continue
            family = write.get("state_family")
            projection = write.get("state_projection")
            if not isinstance(family, str) or not isinstance(projection, dict):
                continue
            if projection.get("kind") == "transition":
                if family not in transition_contracts:
                    undeclared_machines.setdefault(family, set()).add(event_kind)
                    continue
                writes_by_family.setdefault(family, []).append(
                    (
                        event_kind,
                        {**projection, "write_condition": write.get("condition") or {}},
                    )
                )
            elif family in transition_contracts:
                bypassing_writers.setdefault(family, set()).add(event_kind)

    for family, kinds in sorted(undeclared_machines.items()):
        lint.fail(
            registry_path,
            f"{sorted(kinds)} write result family {family!r} with a transition projection, but "
            "transition_contracts declares no machine for it; a from/to pair with no state set "
            "behind it is checked against nothing",
        )
    # A `set` on an fsm family overwrites the state whatever it was, which makes
    # `allowed_transitions` documentation rather than a rule. Both spellings were
    # live on three families here: creation used `transition` and every later
    # change used `set`.
    for family, kinds in sorted(bypassing_writers.items()):
        lint.fail(
            registry_path,
            f"transition_contracts.{family}: {sorted(kinds)} write it with a non-transition "
            "projection, which installs a state without passing allowed_transitions",
        )

    registered_families = {
        row.get("state_kind")
        for row in (contract.get("current_state_registry") or {}).get("state_kinds") or []
        if isinstance(row, dict)
    }
    for family in sorted(set(transition_contracts) - registered_families):
        lint.fail(
            registry_path,
            f"transition_contracts.{family}: no such current state family in "
            "current_state_registry.state_kinds",
        )

    fsm_exemption_rows = [
        row
        for row in _supply_load_exemptions(lint)
        if row["kind"] == "fsm_transition"
    ]
    waived_states: dict[str, set[str]] = {}
    waived_transitions: dict[str, set[tuple[str, str]]] = {}
    for row in fsm_exemption_rows:
        waived_states.setdefault(row["fsm_family"], set()).update(row["states"])
        waived_transitions.setdefault(row["fsm_family"], set()).update(
            tuple(pair) for pair in row["transitions"]
        )
    fsm_used_rows: set[str] = set()

    for template_name, template in transition_templates.items():
        if not isinstance(template, dict):
            lint.fail(
                registry_path,
                f"transition_templates.{template_name} must be an object",
            )
            continue
        unknown = set(template.keys()) - _FSM_TEMPLATE_KEYS
        if unknown:
            lint.fail(
                registry_path,
                f"transition_templates.{template_name}: unknown keys {sorted(unknown)}",
            )
        # Same ruling as `concurrent_sibling_conflict` below, for the same
        # reason. A template's `instance_parameters` are consumed by exactly one
        # operation -- equality against `conditional_transitions[].when.const`
        # -- so a declared parameter schema constrains nothing that is read, and
        # a field that looks like a validator but validates nothing is worse
        # than no field: the next author writes the contract against the schema
        # and the gate agrees with whatever they wrote.
        if "parameter_schema" in template:
            lint.fail(
                registry_path,
                f"transition_templates.{template_name}: parameter_schema is not enforced "
                "anywhere; instance_parameters are compared by equality against "
                "conditional_transitions[].when.const, so a declared schema would be "
                "decoration. Register a reader before declaring one",
            )

    for family, declared in transition_contracts.items():
        unknown = set(declared.keys()) - _FSM_CONTRACT_KEYS
        if unknown:
            lint.fail(
                registry_path,
                f"transition_contracts.{family}: unknown keys {sorted(unknown)}; the "
                "entry idiom key set is closed",
            )
            continue
        entry_keys = [
            key
            for key in ("initial_state", "initial_states", "template")
            if key in declared
        ]
        if len(entry_keys) != 1:
            lint.fail(
                registry_path,
                f"transition_contracts.{family}: exactly one of initial_state / "
                f"initial_states / template must be declared, found {entry_keys}",
            )
            continue
        contract_view = declared
        if "template" in declared:
            template = transition_templates.get(declared["template"])
            if not isinstance(template, dict):
                lint.fail(
                    registry_path,
                    f"transition_contracts.{family}: unknown template {declared['template']}",
                )
                continue
            contract_view = dict(template)
            contract_view.update(
                {key: value for key, value in declared.items() if key != "template"}
            )
        states = list(contract_view.get("states") or [])
        if not states:
            lint.fail(registry_path, f"transition_contracts.{family}: states must be non-empty")
            continue
        # One vocabulary for the whole control plane. These two fields are read
        # by nobody at runtime, which is how four spellings of one rule and one
        # unimplementable rule accumulated: `same_transition_same_basis_noop`
        # (plus `_status_`, `_stage_`, `_to_state_`) named `(from,to)` + basis,
        # while `event-auth-state-resolution.md` §9.3.1.5 dedupes by Event
        # identity and keeps two same-`(from,to)` identities as two heads; and
        # `identical_transition_only_otherwise_reject` promised a rejection the
        # causal state model cannot deliver, because §9.3.1.7 item 5 rejects only inside one
        # Seal batch and genuinely concurrent different-`to` ordinary writes retain distinct heads.
        # A documentary field that contradicts the section it documents is worse
        # than none, so the values are pinned here.
        if contract_view.get("idempotent_replay") != "same_event_identity_replay_noop":
            lint.fail(
                registry_path,
                f"transition_contracts.{family}: idempotent_replay must be "
                "same_event_identity_replay_noop; replay is deduplicated by Event identity "
                "(section 9.3.1.5), not by (from,to) or by basis",
            )
        if "concurrent_sibling_conflict" in contract_view:
            lint.fail(registry_path, f"transition_contracts.{family}: concurrency is defined by the registered execution model, not a transition-table bottom")
        # Before the authority-commit clean break exactly one family declared
        # this -- `ak.component.mls_last_resort_keypackage.*`, naming a profile
        # that could claim or consume the keypackage without leaving
        # `published`. No gate read it then either, and no prose in spec/v1/zh
        # mentions it, so "this profile preserves the state" was a sentence the
        # registry could say and nothing could check. If that family comes back
        # it needs a reader first; accepting the key meanwhile is how the last
        # 339 lines of unread contract accumulated.
        if "state_preserving_profiles" in contract_view:
            lint.fail(
                registry_path,
                f"transition_contracts.{family}: state_preserving_profiles has no reader in "
                "this gate and no normative prose; a state-preserving profile that nothing "
                "checks is indistinguishable from an unconstrained one",
            )
        entry_states = []
        if contract_view.get("initial_state") in states:
            entry_states.append(contract_view["initial_state"])
        for state in contract_view.get("initial_states") or []:
            if state in states:
                entry_states.append(state)
            else:
                lint.fail(
                    registry_path,
                    f"transition_contracts.{family}: initial state {state} not in states",
                )
        allowed = {
            tuple(_FSM_ABSENT if value is None else value for value in pair)
            for pair in contract_view.get("allowed_transitions") or []
        }
        # A terminal state has to be terminal in the table, not just by
        # convention. Nothing reads `terminal_states` at runtime -- the SDK's
        # `Fsm` holds only the transition table and the initial state -- so if
        # the table carried an edge out of a terminal state, the machine would
        # take it and the declaration would be decoration. Self-loops stay
        # legal: `ak.component.realm.link.v1` declares `(tombstoned,
        # tombstoned)` so a repeated declaration is idempotent rather than a
        # sibling conflict.
        #
        # `event-auth-state-resolution.md` §9.5.1 names this check as the
        # registry invariant its fsm recovery admission rests on: that admission
        # checks only `allowed_transitions` membership out of each superseded
        # head, and "a recovery out of a terminal state is refused" is equivalent
        # to it *because* this lint holds. Relaxing this would silently let a
        # recovery walk a cell out of `deactivated` / `revoked` / `tombstoned`.
        terminal_states = list(contract_view.get("terminal_states") or [])
        for state in terminal_states:
            if state not in states:
                lint.fail(
                    registry_path,
                    f"transition_contracts.{family}: terminal state {state} not in states",
                )
        escaping = sorted(
            f"{source} -> {target}"
            for source, target in allowed
            if source in terminal_states and target != source
        )
        if escaping:
            lint.fail(
                registry_path,
                f"transition_contracts.{family}: terminal state has an outgoing transition "
                f"{escaping}; terminality is enforced by the table alone, so an edge "
                "out of a terminal state makes the declaration meaningless",
            )
        instance_parameters = declared.get("instance_parameters") or {}
        for conditional in contract_view.get("conditional_transitions") or []:
            condition = conditional.get("when") or {}
            parameter = condition.get("parameter")
            if instance_parameters.get(parameter) == condition.get("const"):
                allowed.add(tuple(conditional.get("transition") or ()))

        edges: list[tuple[str, str, str]] = []
        for event_kind, projection in writes_by_family.get(family, []):
            payload_ref = payload_refs.get(event_kind)
            to_source = projection.get("to") or {}
            if "const" in to_source:
                to_states = [to_source["const"]]
            elif isinstance(to_source.get("field"), str):
                to_states = _fsm_field_states(
                    schema_files, payload_ref, to_source["field"], states
                )
            else:
                to_states = list(states)
            condition = projection.get("write_condition", {})
            if condition.get("kind") == "field_equals" and condition.get("field") == to_source.get("field"):
                to_states = [value for value in to_states if value == condition.get("const")]
            from_source = projection.get("from") or {}
            if "const" in from_source:
                from_states = (
                    [_FSM_ABSENT]
                    if from_source["const"] is None
                    else [from_source["const"]]
                )
            elif isinstance(from_source.get("field"), str):
                from_states = _fsm_field_states(
                    schema_files, payload_ref, from_source["field"], states
                )
            else:
                from_states = list(states)
            for from_state in from_states:
                for to_state in to_states:
                    if to_state not in states:
                        lint.fail(
                            registry_path,
                            f"transition_contracts.{family}: {event_kind} writes to "
                            f"undeclared state {to_state}",
                        )
                        continue
                    edges.append((from_state, to_state, event_kind))
            # Only const->const writes are checked against the transition
            # table here: field-sourced from/to values are constrained by the
            # reducer against the frozen prestate at admission
            # (event-and-patch.md transition_to semantics), so the synthetic
            # expansion above must not be treated as a declared write pair.
            if (
                "const" in from_source
                and from_source["const"] is not None
                and "const" in to_source
                and (from_source["const"], to_source["const"]) not in allowed
            ):
                lint.fail(
                    registry_path,
                    f"transition_contracts.{family}: {event_kind} writes "
                    f"{from_source['const']} -> {to_source['const']} "
                    "outside allowed_transitions",
                )

        if not entry_states and not any(edge[0] == _FSM_ABSENT for edge in edges):
            lint.fail(
                registry_path,
                f"transition_contracts.{family}: no entry -- neither an initial state "
                "nor an absent-state creation write exists",
            )
            continue
        reachable = set(entry_states)
        changed = True
        while changed:
            changed = False
            for from_state, to_state, _event_kind in edges:
                if to_state in reachable:
                    continue
                if from_state == _FSM_ABSENT or from_state in reachable:
                    reachable.add(to_state)
                    changed = True
        family_waived_states = waived_states.get(family, set())
        family_waived_transitions = waived_transitions.get(family, set())
        unreachable = [state for state in states if state not in reachable]
        waived_unreachable = [s for s in unreachable if s in family_waived_states]
        unreachable = [s for s in unreachable if s not in family_waived_states]
        if unreachable:
            lint.fail(
                registry_path,
                f"transition_contracts.{family}: states unreachable from the entry set "
                f"through registered writes: {unreachable}",
            )
        covered_pairs = set()
        for from_state, to_state, _event_kind in edges:
            covered_pairs.add((from_state, to_state))
        dead_allowed = sorted(pair for pair in allowed if pair not in covered_pairs)
        waived_dead = [p for p in dead_allowed if p in family_waived_transitions]
        dead_allowed = [p for p in dead_allowed if p not in family_waived_transitions]
        if dead_allowed:
            lint.fail(
                registry_path,
                f"transition_contracts.{family}: allowed transitions with no registered "
                f"write: {dead_allowed}",
            )
        if waived_unreachable or waived_dead:
            for row in fsm_exemption_rows:
                if row["fsm_family"] != family:
                    continue
                if any(s in row["states"] for s in waived_unreachable) or any(
                    list(p) in row["transitions"] for p in waived_dead
                ):
                    fsm_used_rows.add(row["exemption_id"])

    for row in fsm_exemption_rows:
        if row["exemption_id"] not in fsm_used_rows:
            lint.fail(
                SUPPLY_EXEMPTION_REGISTRY_PATH,
                f"{row['exemption_id']}: stale fsm exemption row waives no "
                "failing state or transition; delete the row now that the "
                "machine contract carries the write",
            )



def check_did_method_adapter_evidence_kind_routing(lint: Lint) -> None:
    """evidence_kind is the single-source adapter discriminator for method history evidence.

    did-method-adapter-registry.json must expose a unique method_evidence_kind per active
    adapter so that a wire evidence_kind reverse-resolves to exactly one adapter. The
    identity-resolution.schema.json method_history_evidence branches must cover exactly the
    active kinds and must not carry a second discriminator (adapter_version): an adapter
    change is a schema/operation version change, not a registry drift under the same wire.
    """
    registry_path = ARTIFACTS / "registry" / "contract-registry.json"
    schema_path = ARTIFACTS / "schemas" / "identity-resolution.schema.json"
    registry = (load_json(lint, registry_path) or {}).get("did_method_adapter_registry", {})
    schema = load_json(lint, schema_path)
    if not isinstance(registry, dict) or not isinstance(schema, dict):
        return

    adapters = registry.get("adapters")
    if not isinstance(adapters, list):
        lint.fail(registry_path, "adapters must be an array")
        return
    kind_owner: dict[str, str] = {}
    for index, adapter in enumerate(adapters):
        if not isinstance(adapter, dict) or adapter.get("status") != "active":
            continue
        method = adapter.get("method")
        kind = adapter.get("method_evidence_kind")
        if not isinstance(kind, str) or not kind:
            lint.fail(
                registry_path,
                f"adapters[{index}] ({method}) must declare a non-empty method_evidence_kind",
            )
            continue
        if kind in kind_owner:
            lint.fail(
                registry_path,
                f"adapters[{index}] ({method}) reuses method_evidence_kind {kind!r} already owned by "
                f"{kind_owner[kind]}; evidence_kind must reverse-resolve to exactly one active adapter",
            )
            continue
        kind_owner[kind] = str(method)

    defs = schema.get("$defs")
    if not isinstance(defs, dict):
        lint.fail(schema_path, "identity-resolution schema must define $defs")
        return
    union = defs.get("method_history_evidence")
    branches = union.get("oneOf") if isinstance(union, dict) else None
    if not isinstance(branches, list) or not branches:
        lint.fail(schema_path, "$defs/method_history_evidence must be a oneOf over adapter-routed branches")
        return
    branch_kinds: dict[str, str] = {}
    for index, branch in enumerate(branches):
        ref = branch.get("$ref") if isinstance(branch, dict) else None
        if not isinstance(ref, str) or not ref.startswith("#/$defs/"):
            lint.fail(schema_path, f"$defs/method_history_evidence.oneOf[{index}] must reference a local $defs branch")
            continue
        name = ref.removeprefix("#/$defs/")
        node = defs.get(name)
        if not isinstance(node, dict):
            lint.fail(schema_path, f"$defs/method_history_evidence.oneOf[{index}] references unknown $defs/{name}")
            continue
        properties = node.get("properties", {})
        required = node.get("required", [])
        if "adapter_version" in properties or "adapter_version" in required:
            lint.fail(
                schema_path,
                f"$defs/{name}: adapter_version must be derived from evidence_kind through "
                "did-method-adapter-registry.method_evidence_kind and must not return to the wire",
            )
        kind_schema = properties.get("evidence_kind") if isinstance(properties, dict) else None
        kind = kind_schema.get("const") if isinstance(kind_schema, dict) else None
        if not isinstance(kind, str) or "evidence_kind" not in required:
            lint.fail(schema_path, f"$defs/{name} must pin a required evidence_kind const")
            continue
        if kind in branch_kinds:
            lint.fail(schema_path, f"$defs/{name} reuses evidence_kind {kind!r} already pinned by $defs/{branch_kinds[kind]}")
            continue
        branch_kinds[kind] = name
        if kind not in kind_owner:
            lint.fail(
                schema_path,
                f"$defs/{name} evidence_kind {kind!r} does not reverse-resolve to an active "
                "did-method-adapter-registry.json method_evidence_kind",
            )
    for kind, method in sorted(kind_owner.items()):
        if kind not in branch_kinds:
            lint.fail(
                schema_path,
                f"active adapter {method} method_evidence_kind {kind!r} has no "
                "$defs/method_history_evidence branch",
            )


JSON_MAX_SAFE_INTEGER = 9007199254740991
JSON_MIN_SAFE_INTEGER = -9007199254740991


def integer_node_bounds_errors(node: dict[str, Any], pointer: str) -> list[str]:
    declared_type = node.get("type")
    is_integer = declared_type == "integer" or (
        isinstance(declared_type, list) and "integer" in declared_type
    )
    if not is_integer:
        return []
    errors: list[str] = []
    literals: list[int] | None = None
    if "const" in node and isinstance(node["const"], int) and not isinstance(node["const"], bool):
        literals = [node["const"]]
    elif isinstance(node.get("enum"), list):
        int_literals = [
            v for v in node["enum"] if isinstance(v, int) and not isinstance(v, bool)
        ]
        if int_literals:
            literals = int_literals

    lo: int | None = None
    hi: int | None = None
    if literals is not None:
        lo = min(literals)
        hi = max(literals)
    if "minimum" in node:
        val = node["minimum"]
        if not isinstance(val, int) or isinstance(val, bool):
            errors.append(f"{pointer or '/'}: integer minimum must be an exact integer")
        else:
            lo = val if lo is None else max(lo, val)
    if "exclusiveMinimum" in node:
        val = node["exclusiveMinimum"]
        if not isinstance(val, int) or isinstance(val, bool):
            errors.append(f"{pointer or '/'}: integer exclusiveMinimum must be an exact integer")
        else:
            lo = (val + 1) if lo is None else max(lo, val + 1)
    if "maximum" in node:
        val = node["maximum"]
        if not isinstance(val, int) or isinstance(val, bool):
            errors.append(f"{pointer or '/'}: integer maximum must be an exact integer")
        else:
            hi = val if hi is None else min(hi, val)
    if "exclusiveMaximum" in node:
        val = node["exclusiveMaximum"]
        if not isinstance(val, int) or isinstance(val, bool):
            errors.append(f"{pointer or '/'}: integer exclusiveMaximum must be an exact integer")
        else:
            hi = (val - 1) if hi is None else min(hi, val - 1)

    if lo is None or hi is None:
        errors.append(
            f"{pointer or '/'}: integer schema must declare explicit lower and upper bounds "
            f"within [{JSON_MIN_SAFE_INTEGER}, {JSON_MAX_SAFE_INTEGER}]"
        )
        return errors
    if lo > hi:
        errors.append(f"{pointer or '/'}: integer lower bound {lo} exceeds upper bound {hi}")
    if lo < JSON_MIN_SAFE_INTEGER or hi > JSON_MAX_SAFE_INTEGER:
        errors.append(
            f"{pointer or '/'}: integer bounds [{lo}, {hi}] exceed JSON safe integer range "
            f"[{JSON_MIN_SAFE_INTEGER}, {JSON_MAX_SAFE_INTEGER}]; full 64-bit domains must use decimal-integers.schema.json"
        )
    return errors


def check_integer_safe_bounds(lint: Lint) -> None:
    """Require every own integer schema node in schemas and OpenAPI to declare safe bounds."""
    targets = sorted((ARTIFACTS / "schemas").glob("*.json")) + sorted(
        (ARTIFACTS / "openapi").glob("*.yaml")
    )
    for path in targets:
        document = load_yaml(lint, path) if path.suffix == ".yaml" else load_json(lint, path)
        if not isinstance(document, dict):
            continue

        def visit(node: Any, pointer: str) -> None:
            if isinstance(node, dict):
                for err in integer_node_bounds_errors(node, pointer):
                    lint.fail(path, err)
                for key, child in node.items():
                    escaped = str(key).replace("~", "~0").replace("/", "~1")
                    visit(child, f"{pointer}/{escaped}")
            elif isinstance(node, list):
                for idx, child in enumerate(node):
                    visit(child, f"{pointer}/{idx}")

        visit(document, "")


# --- Consolidated from constructability.py ---
"""Detect structurally empty JSON Schema languages across the schema graph.

This is deliberately a satisfiability gate, not an instance fixture generator.  It
follows references and schema intersections, then proves emptiness only for the
closed structural fragment used by Arkret artifacts.  Unsupported assertions stay
conservative: they cannot make a schema pass by exception, but they also do not
produce speculative failures.
"""


from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import unquote, urlparse

import re

from .core import ARTIFACTS, Lint, load_contract_json as load_json


CONSTRUCTABILITY_SCHEMAS = ARTIFACTS / "schemas"
JSON_TYPES = frozenset({"null", "boolean", "object", "array", "number", "integer", "string"})
ANNOTATIONS = frozenset({"$id", "$schema", "$defs", "$comment", "title", "description", "default", "examples", "deprecated", "readOnly", "writeOnly"})
SINGLE_SCHEMA_KEYWORDS = frozenset(
    {
        "additionalProperties",
        "contains",
        "contentSchema",
        "else",
        "if",
        "items",
        "not",
        "propertyNames",
        "then",
        "unevaluatedItems",
        "unevaluatedProperties",
    }
)
ARRAY_SCHEMA_KEYWORDS = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})
MAP_SCHEMA_KEYWORDS = frozenset(
    {"$defs", "definitions", "dependentSchemas", "patternProperties", "properties"}
)


@dataclass(frozen=True)
class LocatedSchema:
    document: str
    pointer: str
    schema: Any

    @property
    def label(self) -> str:
        return f"{self.document}#{self.pointer.removeprefix('$')}"


@dataclass(frozen=True)
class Conflict:
    location: LocatedSchema
    reason: str

    def render(self, use: LocatedSchema) -> str:
        return f"{use.pointer} is unconstructible: {self.reason} (constraint: {self.location.label})"


def _child_pointer(pointer: str, key: str | int) -> str:
    if isinstance(key, int):
        return f"{pointer}[{key}]"
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", key):
        return f"{pointer}.{key}"
    escaped = key.replace("\\", "\\\\").replace("'", "\\'")
    return f"{pointer}['{escaped}']"


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    return "string"


def _json_key(value: Any) -> str:
    import json

    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _schema_children(node: LocatedSchema) -> list[LocatedSchema]:
    """Return only actual subschemas, never annotation or literal JSON data."""
    if not isinstance(node.schema, dict):
        return []
    children: list[LocatedSchema] = []
    for key, value in node.schema.items():
        key_pointer = _child_pointer(node.pointer, key)
        if key in SINGLE_SCHEMA_KEYWORDS and isinstance(value, dict):
            children.append(LocatedSchema(node.document, key_pointer, value))
        elif key in ARRAY_SCHEMA_KEYWORDS and isinstance(value, list):
            children.extend(
                LocatedSchema(node.document, _child_pointer(key_pointer, index), child)
                for index, child in enumerate(value)
                if isinstance(child, dict)
            )
        elif key in MAP_SCHEMA_KEYWORDS and isinstance(value, dict):
            children.extend(
                LocatedSchema(node.document, _child_pointer(key_pointer, name), child)
                for name, child in value.items()
                if isinstance(child, dict)
            )
    return children


class SchemaGraph:
    def __init__(self, documents: dict[str, Any]) -> None:
        self.documents = documents

    def resolve(self, owner: LocatedSchema, reference: str) -> LocatedSchema | None:
        parsed = urlparse(reference)
        file_part = parsed.path
        fragment = unquote(parsed.fragment)
        if parsed.scheme and parsed.scheme not in {"http", "https"}:
            return None
        if file_part:
            name = PurePosixPath(file_part).name
        else:
            name = owner.document
        document = self.documents.get(name)
        if document is None:
            return None
        value = document
        pointer = "$"
        if fragment:
            if not fragment.startswith("/"):
                return None
            try:
                for raw in fragment[1:].split("/"):
                    token = raw.replace("~1", "/").replace("~0", "~")
                    if isinstance(value, list):
                        value = value[int(token)]
                        pointer = _child_pointer(pointer, int(token))
                    else:
                        value = value[token]
                        pointer = _child_pointer(pointer, token)
            except (KeyError, IndexError, TypeError, ValueError):
                return None
        return LocatedSchema(name, pointer, value)


class ConstructabilityAnalyzer:
    def __init__(self, documents: dict[str, Any]) -> None:
        self.graph = SchemaGraph(documents)

    def analyze(self, use: LocatedSchema) -> Conflict | None:
        return self._conjunction([use], frozenset())

    def _expand_all_of(
        self,
        nodes: list[LocatedSchema],
        resolving: frozenset[tuple[str, str]],
    ) -> tuple[list[LocatedSchema], Conflict | None]:
        expanded: list[LocatedSchema] = []
        pending = list(nodes)
        seen_refs = set(resolving)
        while pending:
            node = pending.pop()
            schema = node.schema
            if schema is False:
                return [], Conflict(node, "contains the boolean false schema")
            if schema is True:
                continue
            if not isinstance(schema, dict):
                continue

            reference = schema.get("$ref")
            if isinstance(reference, str):
                target = self.graph.resolve(node, reference)
                if target is not None:
                    key = (target.document, target.pointer)
                    if key not in seen_refs:
                        seen_refs.add(key)
                        pending.append(target)

            branches = schema.get("allOf")
            if isinstance(branches, list):
                for index, branch in enumerate(branches):
                    pending.append(
                        LocatedSchema(node.document, _child_pointer(_child_pointer(node.pointer, "allOf"), index), branch)
                    )

            remainder = {key: value for key, value in schema.items() if key not in {"$ref", "allOf"}}
            if any(key not in ANNOTATIONS for key in remainder):
                expanded.append(LocatedSchema(node.document, node.pointer, remainder))
        return expanded, None

    def _conjunction(
        self,
        nodes: list[LocatedSchema],
        ancestors: frozenset[tuple[tuple[str, str], ...]],
    ) -> Conflict | None:
        atoms, conflict = self._expand_all_of(nodes, frozenset())
        if conflict is not None:
            return conflict
        fingerprint = tuple(sorted((node.document, node.pointer) for node in atoms))
        if fingerprint in ancestors:
            return Conflict(nodes[0], "requires an infinitely recursive finite JSON value")
        next_ancestors = ancestors | {fingerprint}

        # A union is satisfiable when at least one branch remains satisfiable in
        # the complete surrounding conjunction.  This is what makes nested
        # overlays work instead of testing their branches in isolation.
        for index, atom in enumerate(atoms):
            schema = atom.schema
            if not isinstance(schema, dict):
                continue
            for keyword in ("anyOf", "oneOf"):
                branches = schema.get(keyword)
                if not isinstance(branches, list):
                    continue
                base = {key: value for key, value in schema.items() if key != keyword}
                rest = atoms[:index] + atoms[index + 1 :]
                if any(
                    self._conjunction(
                        rest
                        + [
                            LocatedSchema(atom.document, atom.pointer, base),
                            LocatedSchema(
                                atom.document,
                                _child_pointer(_child_pointer(atom.pointer, keyword), branch_index),
                                branch,
                            ),
                        ],
                        next_ancestors,
                    )
                    is None
                    for branch_index, branch in enumerate(branches)
                ):
                    return None
                return Conflict(atom, f"{keyword} has no constructible branch in the surrounding intersection")

        allowed_types = set(JSON_TYPES)
        candidates: dict[str, Any] | None = None
        for atom in atoms:
            schema = atom.schema
            if not isinstance(schema, dict):
                continue
            declared = schema.get("type")
            if isinstance(declared, str):
                declared_types = {declared}
            elif isinstance(declared, list):
                declared_types = {item for item in declared if isinstance(item, str)}
            else:
                declared_types = set(JSON_TYPES)
            if "number" in declared_types:
                declared_types.add("integer")
            allowed_types &= declared_types

            values: list[Any] | None = None
            if "const" in schema:
                values = [schema["const"]]
            elif isinstance(schema.get("enum"), list):
                values = schema["enum"]
            if values is not None:
                keyed = {_json_key(value): value for value in values}
                candidates = keyed if candidates is None else {
                    key: value for key, value in candidates.items() if key in keyed
                }

            if schema.get("not") == {} or schema.get("not") is True:
                return Conflict(atom, "not rejects every JSON value")

        if not allowed_types:
            return Conflict(atoms[-1] if atoms else nodes[0], "intersected type constraints have no common JSON type")

        if candidates is not None:
            viable = [
                value
                for value in candidates.values()
                if _json_type(value) in allowed_types
                or (_json_type(value) == "integer" and "number" in allowed_types)
            ]
            if not viable:
                return Conflict(atoms[-1] if atoms else nodes[0], "const/enum and type intersections have no common value")
            # Exact object and array candidates need full keyword evaluation to
            # prove emptiness.  Structural object analysis below is still useful
            # when the candidate itself is not the sole source of feasibility.

        type_conflicts: list[Conflict] = []
        for json_type in sorted(allowed_types):
            if json_type == "object":
                candidate_conflict = self._object(atoms, next_ancestors)
            elif json_type == "array":
                candidate_conflict = self._array(atoms, next_ancestors)
            elif json_type == "string":
                candidate_conflict = self._string(atoms)
            elif json_type in {"number", "integer"}:
                candidate_conflict = self._number(atoms, json_type)
            else:
                candidate_conflict = None
            if candidate_conflict is None:
                return None
            type_conflicts.append(candidate_conflict)
        return type_conflicts[0]

    def _object(
        self,
        atoms: list[LocatedSchema],
        ancestors: frozenset[tuple[tuple[str, str], ...]],
    ) -> Conflict | None:
        required_sources: dict[str, LocatedSchema] = {}
        declared_names: set[str] = set()
        local_closures: list[LocatedSchema] = []
        evaluated_closures: list[LocatedSchema] = []
        min_properties = 0
        max_properties: int | None = None
        for atom in atoms:
            schema = atom.schema
            if not isinstance(schema, dict):
                continue
            required = schema.get("required")
            if isinstance(required, list):
                for name in required:
                    if isinstance(name, str):
                        required_sources.setdefault(name, atom)
            dependent = schema.get("dependentRequired")
            if isinstance(dependent, dict):
                # A dependency is only unconditional when its trigger is already
                # required.  Close this finite implication set below.
                pass
            properties = schema.get("properties")
            if isinstance(properties, dict):
                declared_names.update(name for name in properties if isinstance(name, str))
            if schema.get("additionalProperties") is False:
                local_closures.append(atom)
            if schema.get("unevaluatedProperties") is False:
                evaluated_closures.append(atom)
            if isinstance(schema.get("minProperties"), int):
                min_properties = max(min_properties, schema["minProperties"])
            if isinstance(schema.get("maxProperties"), int):
                value = schema["maxProperties"]
                max_properties = value if max_properties is None else min(max_properties, value)

        changed = True
        while changed:
            changed = False
            for atom in atoms:
                schema = atom.schema
                dependent = schema.get("dependentRequired") if isinstance(schema, dict) else None
                if not isinstance(dependent, dict):
                    continue
                for trigger, dependencies in dependent.items():
                    if trigger not in required_sources or not isinstance(dependencies, list):
                        continue
                    for name in dependencies:
                        if isinstance(name, str) and name not in required_sources:
                            required_sources[name] = atom
                            changed = True

        if max_properties is not None and len(required_sources) > max_properties:
            source = next(iter(required_sources.values()), atoms[0])
            return Conflict(source, f"requires {len(required_sources)} properties but maxProperties is {max_properties}")

        for name, source in sorted(required_sources.items()):
            property_nodes: list[LocatedSchema] = []
            for atom in atoms:
                schema = atom.schema
                if not isinstance(schema, dict):
                    continue
                matched = False
                properties = schema.get("properties")
                if isinstance(properties, dict) and name in properties:
                    property_nodes.append(
                        LocatedSchema(atom.document, _child_pointer(_child_pointer(atom.pointer, "properties"), name), properties[name])
                    )
                    matched = True
                patterns = schema.get("patternProperties")
                if isinstance(patterns, dict):
                    for pattern, property_schema in patterns.items():
                        try:
                            matches = re.search(pattern, name) is not None
                        except re.error:
                            matches = False
                        if matches:
                            property_nodes.append(
                                LocatedSchema(atom.document, _child_pointer(_child_pointer(atom.pointer, "patternProperties"), pattern), property_schema)
                            )
                            matched = True
                if not matched and isinstance(schema.get("additionalProperties"), dict):
                    property_nodes.append(
                        LocatedSchema(atom.document, _child_pointer(atom.pointer, "additionalProperties"), schema["additionalProperties"])
                    )

                property_names = schema.get("propertyNames")
                if isinstance(property_names, (dict, bool)):
                    name_conflict = self._conjunction(
                        [
                            LocatedSchema(atom.document, _child_pointer(atom.pointer, "propertyNames"), property_names),
                            LocatedSchema(atom.document, atom.pointer, {"const": name}),
                        ],
                        ancestors,
                    )
                    if name_conflict is not None:
                        return Conflict(source, f"required property {name!r} is rejected by propertyNames at {atom.label}")

            for closure in local_closures:
                if not self._locally_allows(closure, name):
                    return Conflict(
                        source,
                        f"required property {name!r} is forbidden by additionalProperties:false at {closure.label}",
                    )
            if evaluated_closures and name not in declared_names and not any(
                self._matches_pattern(atom, name) for atom in atoms
            ):
                return Conflict(
                    source,
                    f"required property {name!r} is not evaluated before unevaluatedProperties:false at {evaluated_closures[0].label}",
                )
            if property_nodes:
                nested = self._conjunction(property_nodes, ancestors)
                if nested is not None:
                    return Conflict(source, f"required property {name!r} has an empty value language: {nested.reason}")

        if min_properties > len(required_sources):
            finite_names: set[str] | None = None
            for closure in local_closures:
                schema = closure.schema
                patterns = schema.get("patternProperties") if isinstance(schema, dict) else None
                if isinstance(patterns, dict) and patterns:
                    finite_names = None
                    break
                properties = schema.get("properties") if isinstance(schema, dict) else None
                names = set(properties) if isinstance(properties, dict) else set()
                finite_names = names if finite_names is None else finite_names & names
            if finite_names is not None and len(finite_names) < min_properties:
                return Conflict(
                    local_closures[0],
                    f"minProperties is {min_properties}, but intersected closed objects allow at most {len(finite_names)} names",
                )
        return None

    @staticmethod
    def _matches_pattern(atom: LocatedSchema, name: str) -> bool:
        schema = atom.schema
        patterns = schema.get("patternProperties") if isinstance(schema, dict) else None
        if not isinstance(patterns, dict):
            return False
        for pattern in patterns:
            try:
                if re.search(pattern, name):
                    return True
            except re.error:
                continue
        return False

    def _locally_allows(self, atom: LocatedSchema, name: str) -> bool:
        schema = atom.schema
        if not isinstance(schema, dict):
            return True
        properties = schema.get("properties")
        return (isinstance(properties, dict) and name in properties) or self._matches_pattern(atom, name)

    def _array(
        self,
        atoms: list[LocatedSchema],
        ancestors: frozenset[tuple[tuple[str, str], ...]],
    ) -> Conflict | None:
        minimum = 0
        maximum: int | None = None
        item_nodes: list[LocatedSchema] = []
        prefix_nodes: list[list[LocatedSchema]] = []
        for atom in atoms:
            schema = atom.schema
            if not isinstance(schema, dict):
                continue
            if isinstance(schema.get("minItems"), int):
                minimum = max(minimum, schema["minItems"])
            if isinstance(schema.get("maxItems"), int):
                value = schema["maxItems"]
                maximum = value if maximum is None else min(maximum, value)
            if "items" in schema:
                item_nodes.append(LocatedSchema(atom.document, _child_pointer(atom.pointer, "items"), schema["items"]))
            prefix_items = schema.get("prefixItems")
            if isinstance(prefix_items, list):
                while len(prefix_nodes) < len(prefix_items):
                    prefix_nodes.append([])
                for index, item in enumerate(prefix_items):
                    prefix_nodes[index].append(
                        LocatedSchema(
                            atom.document,
                            _child_pointer(_child_pointer(atom.pointer, "prefixItems"), index),
                            item,
                        )
                    )
        if maximum is not None and minimum > maximum:
            return Conflict(atoms[0], f"minItems {minimum} exceeds maxItems {maximum}")
        for index in range(minimum):
            position_nodes = prefix_nodes[index] if index < len(prefix_nodes) else item_nodes
            if not position_nodes:
                continue
            nested = self._conjunction(position_nodes, ancestors)
            if nested is not None:
                return Conflict(
                    position_nodes[0],
                    f"minItems requires item {index}, but that item language is empty: {nested.reason}",
                )
        return None

    @staticmethod
    def _string(atoms: list[LocatedSchema]) -> Conflict | None:
        minimum = 0
        maximum: int | None = None
        source = atoms[0]
        for atom in atoms:
            schema = atom.schema
            if not isinstance(schema, dict):
                continue
            if isinstance(schema.get("minLength"), int):
                minimum = max(minimum, schema["minLength"])
                source = atom
            if isinstance(schema.get("maxLength"), int):
                value = schema["maxLength"]
                maximum = value if maximum is None else min(maximum, value)
        if maximum is not None and minimum > maximum:
            return Conflict(source, f"minLength {minimum} exceeds maxLength {maximum}")
        return None

    @staticmethod
    def _number(atoms: list[LocatedSchema], json_type: str) -> Conflict | None:
        lower: float | int | None = None
        lower_exclusive = False
        upper: float | int | None = None
        upper_exclusive = False
        source = atoms[0]
        for atom in atoms:
            schema = atom.schema
            if not isinstance(schema, dict):
                continue
            candidate_lower = schema.get("exclusiveMinimum")
            candidate_exclusive = isinstance(candidate_lower, (int, float)) and not isinstance(candidate_lower, bool)
            if not candidate_exclusive:
                candidate_lower = schema.get("minimum")
            if isinstance(candidate_lower, (int, float)) and not isinstance(candidate_lower, bool):
                if lower is None or candidate_lower > lower or (candidate_lower == lower and candidate_exclusive):
                    lower, lower_exclusive, source = candidate_lower, candidate_exclusive, atom
            candidate_upper = schema.get("exclusiveMaximum")
            candidate_exclusive = isinstance(candidate_upper, (int, float)) and not isinstance(candidate_upper, bool)
            if not candidate_exclusive:
                candidate_upper = schema.get("maximum")
            if isinstance(candidate_upper, (int, float)) and not isinstance(candidate_upper, bool):
                if upper is None or candidate_upper < upper or (candidate_upper == upper and candidate_exclusive):
                    upper, upper_exclusive = candidate_upper, candidate_exclusive
        if lower is not None and upper is not None:
            if lower > upper or (lower == upper and (lower_exclusive or upper_exclusive)):
                return Conflict(source, f"numeric lower bound {lower} exceeds upper bound {upper}")
            if json_type == "integer":
                import math

                first = math.floor(lower) + 1 if lower_exclusive else math.ceil(lower)
                last = math.ceil(upper) - 1 if upper_exclusive else math.floor(upper)
                if first > last:
                    return Conflict(source, f"numeric interval {lower}..{upper} contains no integer")
        return None


def constructability_errors(documents: dict[str, Any]) -> list[tuple[str, str]]:
    """Return ``(schema file, diagnostic)`` for every provably empty node."""
    analyzer = ConstructabilityAnalyzer(documents)
    errors: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for document_name, document in sorted(documents.items()):
        pending = [LocatedSchema(document_name, "$", document)]
        while pending:
            node = pending.pop()
            if isinstance(node.schema, dict):
                conflict = analyzer.analyze(node)
                if conflict is not None:
                    rendered = conflict.render(node)
                    key = (document_name, rendered)
                    if key not in seen:
                        seen.add(key)
                        errors.append(key)
                pending.extend(_schema_children(node))
    return errors


def check_schema_constructability(lint: Lint) -> None:
    documents = {
        path.name: load_json(lint, path)
        for path in sorted(CONSTRUCTABILITY_SCHEMAS.glob("*.schema.json"))
    }
    documents = {name: document for name, document in documents.items() if isinstance(document, dict)}
    for document_name, error in constructability_errors(documents):
        lint.fail(CONSTRUCTABILITY_SCHEMAS / document_name, error)


# --- Consolidated from expanded_projections.py ---
"""Every proof binding field is either on the wire or explicitly injected.

A proof-context row (or an `x-arkret-signature-transcript` annotation) names the
members its transcript covers. When a member is not a property of the wire leaf
the row anchors on, the verifier has to obtain it from somewhere else: an outer
carrier, a constant of the domain, or a pure function of wire members. That
somewhere else must be written down, otherwise the fixture generator invents a
value and every implementation invents its own. This gate computes the exact
difference between the binding set and the explicit wire property set and
demands that the owning row or annotation declare precisely that difference in
`injected_fields` / `x-arkret-injected-fields` as `{field, source}` entries.
A declaration for a member that is on the wire is stale and fails too.
"""


from .core import ARTIFACTS, Any, Lint, load_contract_json as load_json, walk_json
from .schema_members import (
    explicit_properties,
    load_schema_documents,
    locate,
    resolve_ref,
    walk_pointer,
)

EXPANDED_PROJECTIONS_REGISTRY_PATH = ARTIFACTS / "registry" / "proof-context-registry.json"

INJECTED_FIELDS_KEY = "injected_fields"

SCHEMA_INJECTED_FIELDS_KEY = "x-arkret-injected-fields"

SIGNATURE_TRANSCRIPT_KEY = "x-arkret-signature-transcript"

# Property names under which a carrier holds its detached proof or signature leaf.
PROOF_CARRIER_NAMES = ("proof", "proofs", "status_proof", "signature", "signatures", "governance_proof")

PROOF_CARRIER_SUFFIXES = ("_proof", "_proofs", "_signature", "_signatures")

REGISTRY_RULE_MARKER = "injected_fields"


def _leaf_properties(docs: dict[str, Any], file_name: str, subschema: Any, depth: int = 0) -> set[str]:
    """Explicit properties of a proof leaf, unwrapping arrays and tuple items."""
    if depth > 8:
        return set()
    leaf_file, _, leaf = resolve_ref(docs, file_name, subschema)
    if not isinstance(leaf, dict):
        return set()
    names: set[str] = set()
    items = leaf.get("items")
    prefix_items = leaf.get("prefixItems")
    if isinstance(items, dict) or isinstance(prefix_items, list):
        if isinstance(items, dict):
            names |= _leaf_properties(docs, leaf_file, items, depth + 1)
        for item in prefix_items or []:
            names |= _leaf_properties(docs, leaf_file, item, depth + 1)
        return names
    properties = explicit_properties(docs, leaf_file, leaf)
    names |= set(properties)
    for name, (property_file, property_schema) in properties.items():
        if (
            name in PROOF_CARRIER_NAMES
            or name.endswith(PROOF_CARRIER_SUFFIXES)
        ):
            names |= _leaf_properties(docs, property_file, property_schema, depth + 1)
    return names


def wire_property_set(docs: dict[str, Any], file_name: str, pointer: str, node: Any) -> set[str]:
    """Names a verifier can read off the anchored wire object without any injection.

    The set is the anchored object's explicit properties, the properties of the
    core member when the object is a `{core, carrier}` wrapper, the properties of
    every proof carrier leaf it holds, and, when the anchor is itself a property
    (`.../properties/<name>`), the properties of the object that carries it.
    """
    names: set[str] = set()
    properties = explicit_properties(docs, file_name, node)
    names |= set(properties)
    carriers = [
        name
        for name in properties
        if name in PROOF_CARRIER_NAMES
        or name.endswith(PROOF_CARRIER_SUFFIXES)
    ]
    if len(properties) == 2 and len(carriers) == 1:
        core = next(name for name in properties if name != carriers[0])
        core_file, core_schema = properties[core]
        names |= set(explicit_properties(docs, core_file, core_schema))
    for property_name, (property_file, property_schema) in properties.items():
        leaf_names = _leaf_properties(docs, property_file, property_schema)
        is_named_carrier = property_name in carriers
        is_structural_carrier = bool(
            {"jws", "signature"} & leaf_names
            and {"verification_method", "payload_digest", "created_at"} & leaf_names
        )
        if is_named_carrier or is_structural_carrier:
            names |= leaf_names
    segments = [segment for segment in pointer.split("/") if segment]
    if len(segments) >= 2 and segments[-2] == "properties":
        parent_pointer = "/" + "/".join(segments[:-2]) if len(segments) > 2 else ""
        parent = walk_pointer(docs.get(file_name), parent_pointer)
        if isinstance(parent, dict):
            names |= set(explicit_properties(docs, file_name, parent))
    return names


def _declared_injections(lint: Lint, path, label: str, value: Any, key: str) -> dict[str, str] | None:
    if value is None:
        return {}
    if not isinstance(value, list):
        lint.fail(path, f"{label}.{key} must be an array of {{field, source}} objects")
        return None
    declared: dict[str, str] = {}
    for index, entry in enumerate(value):
        if (
            not isinstance(entry, dict)
            or set(entry) != {"field", "source"}
            or not isinstance(entry.get("field"), str)
            or not entry["field"]
            or not isinstance(entry.get("source"), str)
            or len(entry["source"].strip()) < 4
        ):
            lint.fail(
                path,
                f"{label}.{key}[{index}] must be {{field, source}} with a non-empty source path or pure-function expansion",
            )
            return None
        if entry["field"] in declared:
            lint.fail(path, f"{label}.{key} declares {entry['field']} twice")
            return None
        declared[entry["field"]] = entry["source"]
    return declared


def _compare(
    lint: Lint,
    path,
    label: str,
    key: str,
    binding: set[str],
    wire: set[str],
    declared: dict[str, str],
) -> None:
    missing = binding - wire
    undeclared = sorted(missing - set(declared))
    stale = sorted(set(declared) - missing)
    if undeclared:
        lint.fail(
            path,
            f"{label} binds {undeclared} which the anchored wire schema never declares; "
            f"declare each in {key} with its source path or pure-function expansion",
        )
    if stale:
        on_wire = [name for name in stale if name in wire]
        foreign = [name for name in stale if name not in binding]
        if on_wire:
            lint.fail(path, f"{label}.{key} declares {on_wire}, which the wire schema already carries; the entry is stale")
        if foreign:
            lint.fail(path, f"{label}.{key} declares {foreign}, which are not binding fields of this transcript")


def check_expanded_projection_registry(lint: Lint) -> None:
    docs = load_schema_documents(lint)
    registry = load_json(lint, EXPANDED_PROJECTIONS_REGISTRY_PATH)
    if not isinstance(registry, dict):
        return
    rules = registry.get("registry_rules")
    if not isinstance(rules, list) or not any(REGISTRY_RULE_MARKER in str(rule) for rule in rules):
        lint.fail(EXPANDED_PROJECTIONS_REGISTRY_PATH, f"registry_rules must state the {INJECTED_FIELDS_KEY} declaration rule")

    for array, id_key in (("contexts", "context"), ("domain_separations", "domain")):
        for index, row in enumerate(registry.get(array) or []):
            if not isinstance(row, dict):
                continue
            label = f"{array}[{index}] {row.get(id_key, '?')}"
            if array == "domain_separations" and row.get("primitive") != "detached_signature":
                if INJECTED_FIELDS_KEY in row:
                    lint.fail(EXPANDED_PROJECTIONS_REGISTRY_PATH, f"{label}.{INJECTED_FIELDS_KEY} is only meaningful for a detached_signature transcript")
                continue
            refs: list[str] = []
            if isinstance(row.get("schema_ref"), str):
                refs.append(row["schema_ref"])
            for ref in row.get("transcript_schema_refs") or []:
                if isinstance(ref, str):
                    refs.append(ref)
            if not refs:
                if INJECTED_FIELDS_KEY in row:
                    lint.fail(EXPANDED_PROJECTIONS_REGISTRY_PATH, f"{label}.{INJECTED_FIELDS_KEY} needs a schema_ref or transcript_schema_refs to compare against")
                continue
            fields = row.get("binding_fields")
            if not isinstance(fields, list) or not all(isinstance(item, str) for item in fields):
                continue
            binding = {item.rstrip("?") for item in fields}
            wire: set[str] = set()
            unresolved = False
            for ref in refs:
                file_name, pointer, node = locate(docs, ref)
                if not isinstance(node, dict):
                    unresolved = True
                    break
                wire |= wire_property_set(docs, file_name, pointer, node)
            if unresolved:
                continue
            declared = _declared_injections(lint, EXPANDED_PROJECTIONS_REGISTRY_PATH, label, row.get(INJECTED_FIELDS_KEY), INJECTED_FIELDS_KEY)
            if declared is None:
                continue
            _compare(lint, EXPANDED_PROJECTIONS_REGISTRY_PATH, label, INJECTED_FIELDS_KEY, binding, wire, declared)

    for file_name in sorted(docs):
        document = docs[file_name]
        if not isinstance(document, dict):
            continue
        path = ARTIFACTS / "schemas" / file_name
        for json_path, node, _key in walk_json(document):
            if not isinstance(node, dict) or SIGNATURE_TRANSCRIPT_KEY not in node:
                continue
            transcript = node[SIGNATURE_TRANSCRIPT_KEY]
            if not isinstance(transcript, list) or not all(isinstance(item, str) for item in transcript):
                lint.fail(path, f"{json_path}.{SIGNATURE_TRANSCRIPT_KEY} must be a string array")
                continue
            wire = set(explicit_properties(docs, file_name, node))
            for carrier in PROOF_CARRIER_NAMES:
                located = explicit_properties(docs, file_name, node).get(carrier)
                if located is not None:
                    wire |= _leaf_properties(docs, located[0], located[1])
            declared = _declared_injections(lint, path, json_path, node.get(SCHEMA_INJECTED_FIELDS_KEY), SCHEMA_INJECTED_FIELDS_KEY)
            if declared is None:
                continue
            _compare(lint, path, json_path, SCHEMA_INJECTED_FIELDS_KEY, {item.rstrip("?") for item in transcript}, wire, declared)


# --- Consolidated from ref_overlay_closure.py ---
"""Overlays on a closed base may only require what the base declares.

`additionalProperties: false` only sees the `properties` / `patternProperties`
of the schema object it sits in, and `unevaluatedProperties: false` only sees
what that object and its own subschemas evaluate. An overlay that reaches such
a base through `$ref` or `allOf` and then requires a member the base never
declares is dead: any instance carrying the member is rejected by the base and
any instance omitting it is rejected by the overlay. `check_schema_constructability`
already proves emptiness for whole intersections, but it accepts a `oneOf`
whenever one branch survives and it treats overlay-declared properties as
evaluated by a referenced base, so a dead branch or a dead `$ref` overlay slips
through. This gate is the structural complement: it compares the explicit
required set after `$ref` / `allOf` / branch folding with the declared set of
every closed base in the same intersection and reports each dead name.
"""


from .core import ARTIFACTS, Any, Lint, re, walk_json
from .schema_members import (
    explicit_properties,
    explicit_required,
    load_schema_documents,
    own_pattern_properties,
    resolve_ref,
)

SCHEMA_LIKE_KEYS = ("allOf", "oneOf", "anyOf", "then", "else", "$ref", "required")


def _looks_like_schema(node: dict[str, Any]) -> bool:
    if isinstance(node.get("$ref"), str) and len(node) > 1:
        return True
    for keyword in ("allOf", "oneOf", "anyOf", "required"):
        if isinstance(node.get(keyword), list):
            return True
    return any(isinstance(node.get(keyword), dict) for keyword in ("then", "else"))


def _pattern_allows(patterns: list[str], name: str) -> bool:
    for pattern in patterns:
        try:
            if re.search(pattern, name):
                return True
        except re.error:
            continue
    return False


def _closures(
    docs: dict[str, Any],
    file_name: str,
    node: dict[str, Any],
    json_path: str,
) -> list[tuple[str, bool, set[str], list[str]]]:
    """Closed bases of the intersection: (label, is_own_additional, declared names, patterns)."""
    found: list[tuple[str, bool, set[str], list[str]]] = []
    if node.get("additionalProperties") is False:
        found.append((json_path, True, set((node.get("properties") or {}).keys()), own_pattern_properties(node)))
    if node.get("unevaluatedProperties") is False:
        found.append((json_path, False, set(explicit_properties(docs, file_name, node)), own_pattern_properties(node)))
    candidates: list[tuple[str, Any]] = []
    if isinstance(node.get("$ref"), str):
        candidates.append(("$ref", {"$ref": node["$ref"]}))
    for index, branch in enumerate(node.get("allOf") or []):
        if isinstance(branch, dict):
            candidates.append((f"allOf[{index}]", branch))
    for origin, candidate in candidates:
        base_file, pointer, base = resolve_ref(docs, file_name, candidate)
        if not isinstance(base, dict) or base is node:
            continue
        label = f"{base_file}#{pointer}" if pointer is not None else f"{json_path}.{origin}"
        if base.get("additionalProperties") is False:
            found.append((label, False, set((base.get("properties") or {}).keys()), own_pattern_properties(base)))
        if base.get("unevaluatedProperties") is False:
            found.append((label, False, set(explicit_properties(docs, base_file, base)), own_pattern_properties(base)))
    return found


def overlay_closure_violations(
    docs: dict[str, Any], file_name: str
) -> list[tuple[str, str, str]]:
    """Every `(json_path, required_name, closed_base_label)` this document kills.

    Separated from the lint entry point so the rule is testable on synthetic
    documents: the interesting cases are relationships between an overlay and a
    base it reaches through `$ref` / `allOf`, which cannot be built by editing the
    shipped schemas.
    """

    document = docs.get(file_name)
    if not isinstance(document, dict):
        return []
    violations: list[tuple[str, str, str]] = []
    reported: set[tuple[str, str, str]] = set()
    for json_path, node, _key in walk_json(document):
        if not isinstance(node, dict) or not _looks_like_schema(node):
            continue
        closures = _closures(docs, file_name, node, json_path)
        if not closures:
            continue
        own_required = {name for name in node.get("required") or [] if isinstance(name, str)}
        required = explicit_required(docs, file_name, node)
        for label, is_own_additional, declared, patterns in closures:
            for name in sorted(required):
                if name in declared or _pattern_allows(patterns, name):
                    continue
                if is_own_additional and name in own_required:
                    # check_closed_object_required_declared already owns this shape.
                    continue
                key = (json_path, name, label)
                if key in reported:
                    continue
                reported.add(key)
                violations.append(key)
    return violations


def check_schema_ref_overlay_closure(lint: Lint) -> None:
    docs = load_schema_documents(lint)
    for file_name in sorted(docs):
        path = ARTIFACTS / "schemas" / file_name
        for json_path, name, label in overlay_closure_violations(docs, file_name):
            lint.fail(
                path,
                f"{json_path} requires {name!r} through an overlay, but closed base {label} "
                "never declares it; the branch or overlay can match no instance",
            )


# --- Consolidated from schema_roots.py ---
"""Require every schema definition to be reachable from a machine root."""


from pathlib import PurePosixPath
from urllib.parse import unquote

from .core import ARTIFACTS, Any, Lint, json, load_contract_json as load_json, re


ROOT_REGISTRY = ARTIFACTS.parents[2] / "tools/data/registries/schema-root-registry.json"
SCHEMA_ROOTS_SCHEMAS = ARTIFACTS / "schemas"
SCHEMA_REF_RE = re.compile(r"(?:\.\./)?schemas/([^#\s\"']+\.json)(?:#([^\s\"']+))?")


def _schema_roots_resolve_pointer(document: Any, fragment: str) -> Any:
    current = document
    if fragment.startswith("/"):
        for token in fragment[1:].split("/"):
            token = token.replace("~1", "/").replace("~0", "~")
            current = current[int(token)] if isinstance(current, list) else current[token]
    elif fragment:
        raise KeyError(fragment)
    return current


def _schema_ref_key(value: str) -> tuple[str, str]:
    match = SCHEMA_REF_RE.fullmatch(value)
    if match is None:
        raise ValueError(value)
    return match.group(1), unquote(match.group(2) or "")


def _machine_roots(documents: dict[str, Any]) -> list[tuple[str, str]]:
    # A schema document's catalog-style root oneOf is an index, not a protocol
    # owner.  Ownership starts at an explicit operation/profile/binding/OpenAPI
    # reference (plus the separately registered formal roots below), and the
    # reference graph is then followed transitively.
    roots: list[tuple[str, str]] = []
    for directory in ("registry", "profiles", "bindings", "openapi"):
        for path in sorted((ARTIFACTS / directory).rglob("*")):
            if not path.is_file() or path.suffix.lower() not in {".json", ".yaml", ".yml"}:
                continue
            text = path.read_text(encoding="utf-8")
            for match in SCHEMA_REF_RE.finditer(text):
                if match.group(1) in documents:
                    roots.append((match.group(1), unquote(match.group(2) or "")))
            if path == ARTIFACTS / "registry/schema-registry.json":
                for row in json.loads(text)["schemas"]:
                    if (row.get("status") == "active"
                            and row.get("consumer_binding", {}).get("kind") in {"mls_encrypted_payload", "dynamic_schema_ref"}):
                        roots.append(_schema_ref_key(row["file"] + row.get("fragment", "")))
    return roots


def _reachable(
    documents: dict[str, Any], roots: list[tuple[str, str]]
) -> set[tuple[str, str]]:
    seen: set[tuple[str, str]] = set()
    pending = list(roots)
    while pending:
        file_name, fragment = pending.pop()
        key = (file_name, fragment)
        if key in seen or file_name not in documents:
            continue
        seen.add(key)
        try:
            node = _schema_roots_resolve_pointer(documents[file_name], fragment)
        except (KeyError, TypeError):
            continue
        stack = [node]
        while stack:
            value = stack.pop()
            if isinstance(value, dict):
                reference = value.get("$ref")
                if isinstance(reference, str):
                    path, _, target_fragment = reference.partition("#")
                    target_file = (
                        PurePosixPath(file_name).parent.joinpath(path).name if path else file_name
                    )
                    if target_file in documents:
                        pending.append((target_file, unquote(target_fragment)))
                stack.extend(
                    child
                    for name, child in value.items()
                    if name not in {"$defs", "$ref"}
                )
            elif isinstance(value, list):
                stack.extend(value)
    return seen


def _registry_value(path: str) -> Any:
    file_part, _, fragment = path.partition("#")
    document = json.loads((ARTIFACTS / file_part).read_text(encoding="utf-8"))
    return _schema_roots_resolve_pointer(document, fragment)


def check_schema_root_reachability(lint: Lint) -> None:
    registry = load_json(lint, ROOT_REGISTRY)
    if not isinstance(registry, dict):
        lint.fail(ROOT_REGISTRY, "schema root registry must be an object")
        return
    documents = {
        path.name: load_json(lint, path)
        for path in sorted(SCHEMA_ROOTS_SCHEMAS.glob("*.json"))
    }
    documents = {name: value for name, value in documents.items() if isinstance(value, dict)}
    check_ciphertext_dispatch(lint, documents)
    all_defs = {
        (file_name, f"/$defs/{def_name}")
        for file_name, document in documents.items()
        for def_name in document.get("$defs", {})
    }

    formal_refs: list[str] = []
    for index, root in enumerate(registry.get("formal_roots", [])):
        if not isinstance(root, dict):
            lint.fail(ROOT_REGISTRY, f"formal_roots[{index}] must be an object")
            continue
        schema_ref = root.get("schema_ref")
        kind = root.get("kind")
        if kind not in {"canonical_preimage", "decoded_artifact", "conformance_only"}:
            lint.fail(ROOT_REGISTRY, f"formal_roots[{index}].kind is not registered")
        try:
            key = _schema_ref_key(schema_ref)
            _schema_roots_resolve_pointer(documents[key[0]], key[1])
        except (ValueError, KeyError, TypeError):
            lint.fail(ROOT_REGISTRY, f"formal_roots[{index}].schema_ref does not resolve: {schema_ref!r}")
            continue
        formal_refs.append(schema_ref)
        registry_path = root.get("registry_path")
        try:
            registered_ref = _registry_value(registry_path)
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
            registered_ref = None
        if registered_ref != schema_ref:
            lint.fail(ROOT_REGISTRY, f"formal_roots[{index}] is not registered at {registry_path!r}")
        implementation = root.get("implementation_path")
        symbol = root.get("implementation_symbol")
        implementation_path = ARTIFACTS.parents[2] / implementation if isinstance(implementation, str) else None
        if (
            implementation_path is None
            or not implementation_path.is_file()
            or not isinstance(symbol, str)
            or symbol not in implementation_path.read_text(encoding="utf-8")
        ):
            lint.fail(ROOT_REGISTRY, f"formal_roots[{index}] has no live implementation dispatch")

    base_roots = _machine_roots(documents)
    base_roots.extend(_schema_ref_key(value) for value in formal_refs)
    reached = _reachable(documents, base_roots)
    unreachable = all_defs - reached

    if "compatibility_review" in registry:
        lint.fail(ROOT_REGISTRY, "compatibility_review exemptions are retired and forbidden")

    for file_name, fragment in sorted(unreachable):
        lint.fail(
            SCHEMA_ROOTS_SCHEMAS / file_name,
            f"orphan schema definition {fragment} is unreachable from every protocol owner; connect it to an operation, Event kind, owned schema or registered formal root",
        )


def ciphertext_sites(documents):
    """Enumerate concrete envelope slots including patch and union alternatives."""
    def visit(value, path):
        if isinstance(value, dict):
            if value.get("$ref") in ("./encrypted-envelope.schema.json", "#/$defs/encrypted_envelope",
                                      "./account-data-encrypted-value.schema.json") and path != "/$defs/encrypted_envelope":
                yield path
            for name, child in value.items():
                yield from visit(child, path + "/" + name.replace("~", "~0").replace("/", "~1"))
        elif isinstance(value, list):
            for i, child in enumerate(value):
                yield from visit(child, path + "/" + str(i))
    return {name + "#" + path for name, schema in documents.items() for path in visit(schema, "")}

def check_ciphertext_dispatch(lint, documents):
    path = ARTIFACTS / "registry/schema-registry.json"
    rows = load_json(lint, path)["ciphertext_dispatch"]
    expected = {"schemas/" + name for name in ciphertext_sites(documents)}
    actual = {row["host_pointer"] for row in rows}
    if actual != expected or len(rows) != len(actual):
        lint.fail(path, f"ciphertext dispatch mismatch: {sorted(actual ^ expected)} or duplicate")
    for row in rows:
        if row["kind"] == "account_data_encrypted_envelope":
            if (row.get("selector") != "encrypted_value_schema"
                    or row.get("key_registry") != "registry/account-data-key-registry.json#/account_data_key_patterns"):
                lint.fail(path, "invalid account ciphertext dispatch")
            continue
        try:
            name, pointer = _schema_ref_key(row["inner_plaintext_schema_ref"])
            target = _schema_roots_resolve_pointer(documents[name], pointer)
            if not isinstance(target, dict):
                raise ValueError
        except (ValueError, KeyError, TypeError, IndexError):
            lint.fail(path, f"invalid plaintext schema for {row['host_pointer']}")
        text = row.get("outer_content_type") == "text/plain"
        if not row.get("outer_content_type") or text != (row["kind"] == "mls_encrypted_text_payload"):
            lint.fail(path, f"invalid media type for {row['host_pointer']}")


# --- Consolidated from redactable_fields.py ---
"""Two-way closure gates for the two ak.schema.patch.v1 path-protection registries.

zh/models/event-and-patch.md section 4.2 owns both patch-path bans, and each
one used to live only in prose, so an implementation could not derive either
criterion from a machine-readable artifact:

* section 4.2.4, redactable content-carrier slots -- the paths an
  ``$op="unset"`` MUST NOT remove, projected by
  ``redactable-field-registry.json``;
* section 4.2.5, reducer-managed fields -- the paths a generic update surface
  MUST reject at all, projected per object kind by
  ``reducer-managed-path-registry.json``.

Both registries are now the canonical projections. This module keeps prose,
registry and shipped schema from drifting apart in either direction and
enforces the invariants that make each rule sound:

* the plaintext and encrypted forms of one slot always decide identically, so a
  body never becomes removable merely because a Realm is not end-to-end
  encrypted;
* every registered slot keeps a non-terminal clear path, so registering a slot
  can never turn a field into a write-once field;
* every object kind whose update payload embeds the generic patch document is
  classified exactly once, so a new patch surface cannot ship without deciding
  its forbidden set;
* a payload-level ``propertyNames`` guard and the registry agree in both
  directions, so a guard can neither forbid an unregistered path nor omit one
  the registry claims it enforces.
"""


import re

from .core import ARTIFACTS, CELL_WRITE_DERIVATIONS, SPEC_ROOT, Any, Lint, Path, load_contract_json as load_json, schema_assertions, read_text


REDACTABLE_FIELDS_REGISTRY_PATH = ARTIFACTS / "registry" / "redactable-field-registry.json"

REDUCER_MANAGED_REGISTRY_PATH = ARTIFACTS / "registry" / "reducer-managed-path-registry.json"

EVENT_PAYLOAD_PATH = ARTIFACTS / "schemas" / "event-payload.schema.json"

PROSE_PATH = SPEC_ROOT / "zh" / "models" / "event-and-patch.md"

ERROR_CODE_PATH = ARTIFACTS / "registry" / "error-code-registry.json"

EVENT_KIND_PATH = ARTIFACTS / "registry" / "event-kind-registry.json"

CURRENT_RESULT_REGISTRY_PATH = ARTIFACTS / "registry" / "contract-registry.json"


REASON_CODE = "patch_unset_redactable_field"

# The prose bullet list is `- <ObjectName>: `path`、`path``; the trailing bullet
# delegates Realm-defined fields to the Realm schema and carries no path.
PROSE_BULLET_RE = re.compile(r"^- (Message|Strand): (.+)$", re.MULTILINE)

BACKTICK_TOKEN_RE = re.compile(r"`([^`]+)`")

PROSE_OBJECT_KINDS = {"Message": "message", "Strand": "strand"}

# zh/models/event-and-patch.md section 4.2.5: unset is the removal op, so it can
# never be a row's declared clear path.
NON_TERMINAL_CLEAR_OPS = frozenset({"set", "add", "remove"})

# The 2026-08-17 adjudication: metadata is not a content carrier. Registering a
# metadata path would recreate the write-once deadlock the ban must not create.
FORBIDDEN_PATH_PREFIXES = ("metadata", "encrypted_metadata")

REQUIRED_ROW_FIELDS = (
    "object_kind",
    "schema_ref",
    "path",
    "paired_path",
    "non_terminal_clear_op",
    "non_terminal_clear_contract",
    "terminal_clear_event_kinds",
    "description",
)


def _schema_property_exists(schema: Any, document: Any, path: str) -> bool:
    """Resolve a dotted patch path against a JSON Schema object document."""

    node = _resolve_local_ref(schema, document)
    for segment in path.split("."):
        if not isinstance(node, dict):
            return False
        properties = node.get("properties")
        if not isinstance(properties, dict) or segment not in properties:
            return False
        node = _resolve_local_ref(properties[segment], document)
    return node is not None


def _resolve_local_ref(node: Any, document: Any) -> Any:
    seen = 0
    while isinstance(node, dict) and isinstance(node.get("$ref"), str) and seen < 8:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            return node
        target: Any = document
        for token in ref[2:].split("/"):
            token = token.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or token not in target:
                return None
            target = target[token]
        node = target
        seen += 1
    return node


def _prose_paths(lint: Lint) -> set[tuple[str, str]] | None:
    try:
        text = read_text(PROSE_PATH)
    except Exception as exc:  # pragma: no cover - unreadable prose is a hard stop
        lint.fail(PROSE_PATH, f"could not read redactable slot prose: {exc}")
        return None

    section = _section_body(text, "#### 4.2.4")
    if section is None:
        lint.fail(PROSE_PATH, "missing section 4.2.4 heading; redactable slot prose cannot be located")
        return None

    pairs: set[tuple[str, str]] = set()
    for match in PROSE_BULLET_RE.finditer(section):
        object_kind = PROSE_OBJECT_KINDS[match.group(1)]
        for token in BACKTICK_TOKEN_RE.findall(match.group(2)):
            pairs.add((object_kind, token))
    if not pairs:
        lint.fail(PROSE_PATH, "section 4.2.4 declares no per-object redactable slot paths")
        return None
    return pairs


def _section_body(text: str, heading_prefix: str) -> str | None:
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if line.startswith(heading_prefix):
            start = index + 1
            break
    if start is None:
        return None
    body: list[str] = []
    for line in lines[start:]:
        if line.startswith("#### ") or line.startswith("### ") or line.startswith("## "):
            break
        body.append(line)
    return "\n".join(body)


def check_redactable_field_registry(lint: Lint) -> None:
    data = load_json(lint, REDACTABLE_FIELDS_REGISTRY_PATH)
    if not isinstance(data, dict):
        return

    if not isinstance(data.get("description"), str) or not data["description"].strip():
        lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, "description must be a non-empty string")
    rules = data.get("registry_rules")
    if not isinstance(rules, list) or not rules or any(
        not isinstance(rule, str) or not rule.strip() for rule in rules
    ):
        lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, "registry_rules must be a non-empty string array")

    rows = data.get("redactable_fields")
    if not isinstance(rows, list) or not rows:
        lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, "redactable_fields must be a non-empty array")
        return

    policies = data.get("target_redaction_policies")
    expected = {"event", "message", "space", "strand", "relation", "actor_profile"}
    groups = {"mandatory_retained_system_paths", "always_erased_content_paths", "caller_preservable_paths"}
    if not isinstance(policies, dict) or set(policies) != expected:
        lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, "target_redaction_policies must cover exactly the registered target families")
    else:
        for kind, policy in policies.items():
            if not isinstance(policy, dict) or set(policy) != groups:
                lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{kind}: incomplete redaction policy")
                continue
            if any(not isinstance(paths, list) or not all(isinstance(p, str) and p for p in paths)
                   or paths != sorted(set(paths)) for paths in policy.values()):
                lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{kind}: redaction paths must be sorted unique strings")
                continue
            flat = [p for paths in policy.values() for p in paths]
            allowed = policy["caller_preservable_paths"]
            if len(flat) != len(set(flat)) or len(allowed) > 64 or any(
                    p not in {"actor_id", "created_by", "created_at", "updated_by", "updated_at"} for p in allowed):
                lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{kind}: overlapping or unsafe redaction paths")
            erased = policy["always_erased_content_paths"]
            for row in rows:
                if isinstance(row, dict) and row.get("object_kind") == kind and row.get("path") not in erased:
                    lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{kind}: content slot must always be erased")

    active_event_kinds = _active_event_kinds(lint)
    registered: dict[tuple[str, str], dict[str, Any]] = {}
    schema_cache: dict[str, Any] = {}

    for index, row in enumerate(rows):
        label = f"redactable_fields[{index}]"
        if not isinstance(row, dict):
            lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{label} must be an object")
            continue

        missing = [field for field in REQUIRED_ROW_FIELDS if field not in row]
        if missing:
            lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{label} missing field(s): {', '.join(missing)}")
            continue
        unknown = sorted(set(row) - set(REQUIRED_ROW_FIELDS))
        if unknown:
            lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{label} declares unknown field(s): {', '.join(unknown)}")

        object_kind = row["object_kind"]
        path = row["path"]
        if object_kind not in set(PROSE_OBJECT_KINDS.values()):
            lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{label}.object_kind must be one of message, strand")
            continue
        if not isinstance(path, str) or not path:
            lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{label}.path must be a non-empty string")
            continue
        key = (object_kind, path)
        if key in registered:
            lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{label} duplicates ({object_kind}, {path})")
        registered[key] = row

        first_segment = path.split(".", 1)[0]
        if first_segment in FORBIDDEN_PATH_PREFIXES:
            lint.fail(
                REDACTABLE_FIELDS_REGISTRY_PATH,
                f"{label}.path {path!r} is metadata, not a content-carrier slot; registering it would "
                "make an optional field write-once (see event-and-patch.md section 4.2.4)",
            )

        schema_ref = row["schema_ref"]
        if not isinstance(schema_ref, str) or not schema_ref.startswith("schemas/"):
            lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{label}.schema_ref must point inside artifacts/schemas")
        else:
            schema_path = ARTIFACTS / schema_ref
            if not schema_path.is_file():
                lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{label}.schema_ref does not exist: {schema_ref}")
            else:
                document = schema_cache.get(schema_ref)
                if document is None:
                    document = load_json(lint, schema_path)
                    schema_cache[schema_ref] = document
                if isinstance(document, dict) and not _schema_property_exists(document, document, path):
                    lint.fail(
                        REDACTABLE_FIELDS_REGISTRY_PATH,
                        f"{label}.path {path!r} is not a declared property of {schema_ref}",
                    )

        clear_op = row["non_terminal_clear_op"]
        if clear_op not in NON_TERMINAL_CLEAR_OPS:
            lint.fail(
                REDACTABLE_FIELDS_REGISTRY_PATH,
                f"{label}.non_terminal_clear_op must be one of {sorted(NON_TERMINAL_CLEAR_OPS)}; "
                "a registered slot MUST keep a non-terminal clear path",
            )
        if not isinstance(row["non_terminal_clear_contract"], str) or not row["non_terminal_clear_contract"].strip():
            lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{label}.non_terminal_clear_contract must be a non-empty string")
        if not isinstance(row["description"], str) or not row["description"].strip():
            lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{label}.description must be a non-empty string")

        terminal_kinds = row["terminal_clear_event_kinds"]
        if not isinstance(terminal_kinds, list) or not terminal_kinds:
            lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"{label}.terminal_clear_event_kinds must be a non-empty array")
        else:
            for kind in terminal_kinds:
                if not isinstance(kind, str) or kind not in active_event_kinds:
                    lint.fail(
                        REDACTABLE_FIELDS_REGISTRY_PATH,
                        f"{label}.terminal_clear_event_kinds references unknown or inactive event kind: {kind!r}",
                    )

    # Slot pairing must be symmetric: the plaintext and encrypted forms of one
    # slot are the same slot, so a decision can never apply to only one of them.
    for (object_kind, path), row in registered.items():
        paired_path = row.get("paired_path")
        if not isinstance(paired_path, str) or not paired_path:
            lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"({object_kind}, {path}).paired_path must be a non-empty string")
            continue
        if paired_path == path:
            lint.fail(REDACTABLE_FIELDS_REGISTRY_PATH, f"({object_kind}, {path}).paired_path must name the other slot form")
            continue
        partner = registered.get((object_kind, paired_path))
        if partner is None:
            lint.fail(
                REDACTABLE_FIELDS_REGISTRY_PATH,
                f"({object_kind}, {path}).paired_path {paired_path!r} is not registered for the same object kind",
            )
            continue
        if partner.get("paired_path") != path:
            lint.fail(
                REDACTABLE_FIELDS_REGISTRY_PATH,
                f"({object_kind}, {path}) and ({object_kind}, {paired_path}) are not mutually paired",
            )

    prose_pairs = _prose_paths(lint)
    if prose_pairs is not None:
        for missing_pair in sorted(prose_pairs - set(registered)):
            lint.fail(
                REDACTABLE_FIELDS_REGISTRY_PATH,
                f"event-and-patch.md section 4.2.4 lists {missing_pair[0]}.{missing_pair[1]} but the registry does not",
            )
        for extra_pair in sorted(set(registered) - prose_pairs):
            lint.fail(
                PROSE_PATH,
                f"redactable-field-registry.json registers {extra_pair[0]}.{extra_pair[1]} but section 4.2.4 does not list it",
            )

    _check_error_code_description(lint)
    check_reducer_managed_path_registry(lint)


def _active_event_kinds(lint: Lint) -> set[str]:
    data = load_json(lint, EVENT_KIND_PATH)
    if not isinstance(data, dict):
        return set()
    return {
        row.get("event_kind")
        for row in data.get("event_kinds", [])
        if isinstance(row, dict)
        and row.get("status") == "active"
        and isinstance(row.get("event_kind"), str)
    }


def _check_error_code_description(lint: Lint) -> None:
    """The reason code description must delegate, never restate, the path set."""

    data = load_json(lint, ERROR_CODE_PATH)
    if not isinstance(data, dict):
        return
    for row in data.get("reason_codes", []):
        if not isinstance(row, dict) or row.get("code") != REASON_CODE:
            continue
        description = row.get("description")
        if not isinstance(description, str):
            lint.fail(ERROR_CODE_PATH, f"{REASON_CODE}.description must be a string")
            return
        if "redactable-field-registry.json" not in description:
            lint.fail(
                ERROR_CODE_PATH,
                f"{REASON_CODE}.description must point at registry/redactable-field-registry.json "
                "instead of carrying an illustrative path list",
            )
        for forbidden in ("metadata.summary", "encrypted_metadata"):
            if f"strand.{forbidden}" in description:
                lint.fail(
                    ERROR_CODE_PATH,
                    f"{REASON_CODE}.description still names {forbidden} as a protected path",
                )
        return
    lint.fail(ERROR_CODE_PATH, f"missing error code row: {REASON_CODE}")


# --- zh/models/event-and-patch.md section 4.2.5 ------------------------------

REDUCER_MANAGED_REASON_CODE = "patch_path_reducer_managed"

# The universal path list lives inside one prose bullet, between the phrase that
# introduces it and the parenthetical that explains it. Taking every backtick in
# the bullet would also pick up the reason code and the cross-references.
UNIVERSAL_PROSE_RE = re.compile(r"path MUST NOT 操作 reducer-managed 字段[:：](.*?)\(", re.DOTALL)

PATCH_PATH_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}(\.[a-z][a-z0-9_]{0,63}){0,15}$")

# A payload-level guard forbids a path prefix as `^<path>(?:\.|$)` so the path
# and every dotted descendant fall together, or names exact paths in an enum.
GUARD_PATTERN_RE = re.compile(r"^\^([a-z][a-z0-9_]*)\(\?:\\\.\|\$\)$")

GENERIC_PATCH_REF = "#/$defs/patch"

REDUCER_MANAGED_BASES = frozenset(
    {"create_locked", "reducer_derived", "dedicated_event_owned", "state_projection"}
)

OWNER_KINDS = frozenset({"reducer", "event_kind", "state_family", "derived_member"})

REDUCER_OWNER_RULES = frozenset(CELL_WRITE_DERIVATIONS) | frozenset(
    {"verified_event_scope_projection"}
)

REDUCER_MANAGED_TOP_LEVEL_FIELDS = frozenset(
    {
        "description",
        "registry_rules",
        "reason_codes",
        "universal_forbidden_patch_paths",
        "objects",
        "non_object_results",
    }
)

UNIVERSAL_ROW_FIELDS = ("path", "basis", "reason_code", "owner_kind", "owner", "description")

OBJECT_ROW_FIELDS = (
    "object_kind",
    "object_schema_ref",
    "update_payload_refs",
    "forbidden_patch_paths",
)

NON_OBJECT_ROW_FIELDS = (
    "state_family",
    "value_schema_ref",
    "description",
    "forbidden_patch_paths",
)

NON_OBJECT_ROW_OPTIONAL_FIELDS = (
    "value_member_maintenance",
    "value_schema_open_gap_owner",
)

# Optional, but not freely optional. The registry answered "which patch paths
# does the reducer own" without ever saying which current state family
# those paths belong to, so a consumer had to guess the target from a family
# name or a field spelling -- and the first one did not even try: it flattened
# every row into one set. `state_family` is absent only where no family is
# registered at all, which for five of the seven object kinds is the case, and
# is the subject the gap owner names.
OBJECT_ROW_OPTIONAL_FIELDS = (
    "state_family",
    "value_schema_ref",
    "value_member_maintenance",
    "value_schema_open_gap_owner",
)

FORBIDDEN_ROW_FIELDS = (
    "path",
    "basis",
    "reason_code",
    "owner_kind",
    "owner",
    "schema_enforced",
    "description",
)



def _check_row_value_coverage(
    lint: Lint, path: Path, label: str, row: dict, state_families: set[str]
) -> None:
    """A row declares its result family, its value schema and its open frontier.

    `value_member_maintenance` is what makes the member-source closure gate
    measure a family at all, so an undeclared row is an unmeasured family. That
    is defensible -- one report cannot close ten object kinds -- but only when
    the frontier is written down. An optional field with no rule would let the
    frontier grow back silently, one quiet row at a time.

    The first version of this rule made `value_schema_ref` and
    `value_schema_open_gap_owner` mutually exclusive, which made naming the
    family value and naming the owner of what is still open the same slot. That
    held only while an unregistered family was the only kind of gap. Registering
    the five object families closed the family half for Circle, Space and
    Strand while leaving members with no producer -- `mls_group_id`,
    `stage`, `schema_refs`, `scope_circle_id` -- and under the old rule the only
    way to name the value was to delete the sentence that said so. So the rule
    is now three cases rather than two: a closed family carries
    `value_member_maintenance` and no gap owner; a family whose value is named
    but whose members are not yet closed MUST carry the gap owner; a row with no
    family at all MUST carry it too. Silence is refused in every case.
    """
    family = row.get("state_family")
    has_family = isinstance(family, str) and bool(family)
    if has_family and state_families and family not in state_families:
        lint.fail(
            path,
            f"{label}.state_family {family!r} is not registered in current-state-registry.json",
        )
    has_value = isinstance(row.get("value_schema_ref"), str) and row["value_schema_ref"]
    if has_value and not has_family:
        lint.fail(
            path,
            f"{label} declares value_schema_ref without state_family, so nothing says which typed "
            "current result the value belongs to",
        )
    gap_owner = row.get("value_schema_open_gap_owner")
    has_gap = isinstance(gap_owner, str) and gap_owner
    has_maintenance = isinstance(row.get("value_member_maintenance"), dict)
    if not has_value and not has_gap:
        lint.fail(
            path,
            f"{label} declares neither value_schema_ref (the family value whose members its ownership "
            "rules are solved against) nor value_schema_open_gap_owner (the report that closes it), so "
            "the coverage frontier is unstated",
        )
    elif has_maintenance and has_gap:
        lint.fail(
            path,
            f"{label} declares value_member_maintenance, so the member sources are closed and measured; "
            "it MUST NOT also name a gap owner for them",
        )
    elif has_value and not has_maintenance and not has_gap:
        lint.fail(
            path,
            f"{label} names a value schema but declares no value_member_maintenance, so "
            "check_result_value_member_closure does not measure this family; it MUST name the "
            "value_schema_open_gap_owner that closes the member sources",
        )
    if not has_family and not has_gap:
        lint.fail(
            path,
            f"{label} registers reducer-managed paths for an object with no current state "
            "family and names no owner for that gap; the paths would then guard a value nothing "
            "writes",
        )
    if "value_member_maintenance" in row and not has_value:
        lint.fail(
            path,
            f"{label} declares value_member_maintenance without value_schema_ref, so there is no value "
            "whose members the maintenance rules could be checked against",
        )


def check_reducer_managed_path_registry(lint: Lint) -> None:
    """Close section 4.2.5 prose, the per-object registry and the shipped schema.

    The generic patch document cannot express a per-object forbidden set, so the
    only machine-readable statement of the rule is this registry plus whatever
    each update payload declares in its own ``propertyNames`` guard. Both halves
    are checked against each other and against the prose minimum set, so no
    implementation has to re-derive the criterion.
    """

    path = REDUCER_MANAGED_REGISTRY_PATH
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return

    unknown_top = sorted(set(data) - set(REDUCER_MANAGED_TOP_LEVEL_FIELDS))
    if unknown_top:
        lint.fail(path, f"declares unknown top-level field(s): {', '.join(unknown_top)}")

    if not isinstance(data.get("description"), str) or not data["description"].strip():
        lint.fail(path, "description must be a non-empty string")
    rules = data.get("registry_rules")
    if not isinstance(rules, list) or not rules or any(
        not isinstance(rule, str) or not rule.strip() for rule in rules
    ):
        lint.fail(path, "registry_rules must be a non-empty string array")

    known_reason_codes = _known_reason_codes(lint)
    declared_reason_codes = data.get("reason_codes")
    if not isinstance(declared_reason_codes, list) or not declared_reason_codes:
        lint.fail(path, "reason_codes must be a non-empty array")
        declared_reason_codes = []
    for code in declared_reason_codes:
        if not isinstance(code, str) or (known_reason_codes and code not in known_reason_codes):
            lint.fail(path, f"reason_codes references unknown reason code: {code!r}")
    if REDUCER_MANAGED_REASON_CODE not in declared_reason_codes:
        lint.fail(path, f"reason_codes must include {REDUCER_MANAGED_REASON_CODE}")

    active_event_kinds = _active_event_kinds(lint)
    state_families = _registered_state_families(lint)
    if not state_families:
        # Fail closed. The previous reader returned the empty set on every run
        # and the owner guard short-circuited on it, so "no families" read
        # exactly like "every owner is fine".
        lint.fail(
            CURRENT_RESULT_REGISTRY_PATH,
            "state_kinds[] is empty or unreadable, so the reducer-managed owner guard has "
            "nothing to check owners against; its silence would mean nothing",
        )

    universal = _check_universal_paths(
        lint, data, set(declared_reason_codes), active_event_kinds, state_families
    )
    payload_document = load_json(lint, EVENT_PAYLOAD_PATH)
    patch_bearing = _patch_bearing_payload_defs(payload_document)

    objects = data.get("objects")
    if not isinstance(objects, list) or not objects:
        lint.fail(path, "objects must be a non-empty array")
        return

    seen_kinds: set[str] = set()
    claimed_payloads: dict[str, str] = {}

    for index, row in enumerate(objects):
        label = f"objects[{index}]"
        if not isinstance(row, dict):
            lint.fail(path, f"{label} must be an object")
            continue
        missing = [field for field in OBJECT_ROW_FIELDS if field not in row]
        if missing:
            lint.fail(path, f"{label} missing field(s): {', '.join(missing)}")
            continue
        unknown = sorted(set(row) - set(OBJECT_ROW_FIELDS) - set(OBJECT_ROW_OPTIONAL_FIELDS))
        if unknown:
            lint.fail(path, f"{label} declares unknown field(s): {', '.join(unknown)}")
        _check_row_value_coverage(lint, path, label, row, state_families)

        object_kind = row["object_kind"]
        if not isinstance(object_kind, str) or not PATCH_PATH_RE.fullmatch(object_kind):
            lint.fail(path, f"{label}.object_kind must be a snake_case object kind")
            continue
        if object_kind in seen_kinds:
            lint.fail(path, f"{label}.object_kind duplicates {object_kind}")
        seen_kinds.add(object_kind)
        label = f"objects[{object_kind}]"

        object_schema = _load_object_schema(lint, path, label, row.get("object_schema_ref"))
        declared_properties: set[str] = set()
        if isinstance(object_schema, dict) and isinstance(object_schema.get("properties"), dict):
            declared_properties = set(object_schema["properties"])

        guards = _collect_payload_guards(
            lint, path, label, row.get("update_payload_refs"), payload_document, claimed_payloads, object_kind
        )

        extras = _check_object_paths(
            lint,
            path,
            label,
            row,
            universal,
            declared_properties,
            set(declared_reason_codes),
            active_event_kinds,
            state_families,
        )

        effective = (universal.keys() & declared_properties) | set(extras)

        for payload_ref, guarded in guards.items():
            for guarded_path in sorted(guarded):
                if guarded_path not in effective:
                    lint.fail(
                        path,
                        f"{label}: {payload_ref} forbids patch path {guarded_path!r} but the registry does not "
                        "register it for this object kind",
                    )
        for extra_path, extra_row in extras.items():
            enforced = [ref for ref, guarded in guards.items() if extra_path in guarded]
            if extra_row.get("schema_enforced") is True and len(enforced) != len(guards):
                lint.fail(
                    path,
                    f"{label}.forbidden_patch_paths[{extra_path}] claims schema_enforced but "
                    f"{sorted(set(guards) - set(enforced))} do not guard it",
                )
            if extra_row.get("schema_enforced") is False and enforced:
                lint.fail(
                    path,
                    f"{label}.forbidden_patch_paths[{extra_path}] declares schema_enforced=false but "
                    f"{enforced} already guard it",
                )

    for payload_ref in sorted(patch_bearing - set(claimed_payloads)):
        lint.fail(
            path,
            f"event-payload.schema.json {payload_ref} embeds the generic patch document but no object row "
            "classifies its reducer-managed path set",
        )

    _check_non_object_results(
        lint,
        path,
        data.get("non_object_results"),
        set(declared_reason_codes),
        active_event_kinds,
        state_families,
    )

    _check_reducer_managed_error_code_description(lint)


def _check_non_object_results(
    lint: Lint,
    path: Path,
    rows: Any,
    reason_codes: set[str],
    active_event_kinds: set[str],
    state_families: set[str],
) -> None:
    if rows is None:
        return
    if not isinstance(rows, list):
        lint.fail(path, "non_object_results must be an array")
        return
    seen_families: set[str] = set()
    for index, row in enumerate(rows):
        label = f"non_object_results[{index}]"
        if not isinstance(row, dict):
            lint.fail(path, f"{label} must be an object")
            continue
        missing = [field for field in NON_OBJECT_ROW_FIELDS if field not in row]
        if missing:
            lint.fail(path, f"{label} missing field(s): {', '.join(missing)}")
            continue
        unknown = sorted(
            set(row) - set(NON_OBJECT_ROW_FIELDS) - set(NON_OBJECT_ROW_OPTIONAL_FIELDS)
        )
        if unknown:
            lint.fail(path, f"{label} declares unknown field(s): {', '.join(unknown)}")
        family = row["state_family"]
        if not isinstance(family, str) or not PATCH_PATH_RE.fullmatch(family):
            lint.fail(path, f"{label}.state_family must be a snake_case state family")
            continue
        if family in seen_families:
            lint.fail(path, f"{label}.state_family duplicates {family}")
        seen_families.add(family)
        label = f"non_object_results[{family}]"
        if not isinstance(row["description"], str) or not row["description"].strip():
            lint.fail(path, f"{label}.description must be a non-empty string")
        _check_row_value_coverage(lint, path, label, row, state_families)
        declared_properties = _load_value_schema_properties(
            lint, path, label, row.get("value_schema_ref")
        )
        _check_object_paths(
            lint,
            path,
            label,
            row,
            {},
            declared_properties,
            reason_codes,
            active_event_kinds,
            state_families,
        )


def _check_universal_paths(
    lint: Lint,
    data: Any,
    reason_codes: set[str],
    active_event_kinds: set[str],
    state_families: set[str],
) -> dict[str, dict[str, Any]]:
    path = REDUCER_MANAGED_REGISTRY_PATH
    rows = data.get("universal_forbidden_patch_paths")
    universal: dict[str, dict[str, Any]] = {}
    if not isinstance(rows, list) or not rows:
        lint.fail(path, "universal_forbidden_patch_paths must be a non-empty array")
        return universal

    for index, row in enumerate(rows):
        label = f"universal_forbidden_patch_paths[{index}]"
        if not isinstance(row, dict):
            lint.fail(path, f"{label} must be an object")
            continue
        missing = [field for field in UNIVERSAL_ROW_FIELDS if field not in row]
        if missing:
            lint.fail(path, f"{label} missing field(s): {', '.join(missing)}")
            continue
        unknown = sorted(set(row) - set(UNIVERSAL_ROW_FIELDS))
        if unknown:
            lint.fail(path, f"{label} declares unknown field(s): {', '.join(unknown)}")
        member = row["path"]
        if not isinstance(member, str) or not PATCH_PATH_RE.fullmatch(member):
            lint.fail(path, f"{label}.path must be a canonical patch path")
            continue
        if member in universal:
            lint.fail(path, f"{label}.path duplicates {member}")
        universal[member] = row
        if row["basis"] not in REDUCER_MANAGED_BASES:
            lint.fail(path, f"{label}.basis must be one of {sorted(REDUCER_MANAGED_BASES)}")
        if reason_codes and row["reason_code"] not in reason_codes:
            lint.fail(path, f"{label}.reason_code must be declared in reason_codes")
        if not isinstance(row["description"], str) or not row["description"].strip():
            lint.fail(path, f"{label}.description must be a non-empty string")
        _check_owner(lint, path, label, row, active_event_kinds, state_families)

    prose = _universal_prose_paths(lint)
    if prose is not None:
        for member in sorted(prose - set(universal)):
            lint.fail(
                path,
                f"event-and-patch.md section 4.2.5 lists {member!r} in the general minimum set but the "
                "registry does not",
            )
        for member in sorted(set(universal) - prose):
            lint.fail(
                PROSE_PATH,
                f"reducer-managed-path-registry.json registers {member!r} as universal but section 4.2.5 "
                "does not list it",
            )
    return universal


def _universal_prose_paths(lint: Lint) -> set[str] | None:
    try:
        text = read_text(PROSE_PATH)
    except Exception as exc:  # pragma: no cover - unreadable prose is a hard stop
        lint.fail(PROSE_PATH, f"could not read reducer-managed field prose: {exc}")
        return None

    section = _section_body(text, "#### 4.2.5")
    if section is None:
        lint.fail(PROSE_PATH, "missing section 4.2.5 heading; reducer-managed prose cannot be located")
        return None
    match = UNIVERSAL_PROSE_RE.search(section)
    if match is None:
        lint.fail(PROSE_PATH, "section 4.2.5 no longer spells the reducer-managed general minimum set")
        return None
    members = {
        token
        for token in BACKTICK_TOKEN_RE.findall(match.group(1))
        if PATCH_PATH_RE.fullmatch(token)
    }
    if not members:
        lint.fail(PROSE_PATH, "section 4.2.5 general minimum set is empty")
        return None
    if "reducer-managed-path-registry.json" not in section:
        lint.fail(
            PROSE_PATH,
            "section 4.2.5 must point at registry/reducer-managed-path-registry.json so implementations "
            "read the path set from the registry instead of the prose",
        )
    return members


def _load_object_schema(lint: Lint, path: Path, label: str, schema_ref: Any) -> Any:
    if not isinstance(schema_ref, str) or not schema_ref.startswith("schemas/"):
        lint.fail(path, f"{label}.object_schema_ref must point inside artifacts/schemas")
        return None
    target = ARTIFACTS / schema_ref
    if not target.is_file():
        lint.fail(path, f"{label}.object_schema_ref does not exist: {schema_ref}")
        return None
    return load_json(lint, target)


def _load_value_schema_properties(
    lint: Lint, path: Path, label: str, schema_ref: Any
) -> set[str]:
    if not isinstance(schema_ref, str) or not schema_ref.startswith("schemas/"):
        lint.fail(path, f"{label}.value_schema_ref must point inside artifacts/schemas")
        return set()
    file_part, _, fragment = schema_ref.partition("#")
    target = ARTIFACTS / file_part
    if not target.is_file():
        lint.fail(path, f"{label}.value_schema_ref does not exist: {schema_ref}")
        return set()
    document = load_json(lint, target)
    node: Any = document
    if fragment:
        node = _redactable_fields_resolve_pointer(document, f"#{fragment}")
        if node is None:
            lint.fail(path, f"{label}.value_schema_ref fragment does not resolve: {schema_ref}")
            return set()
    node = _resolve_local_ref(node, document)
    node = schema_assertions(node)
    if isinstance(node, dict) and isinstance(node.get("properties"), dict):
        return set(node["properties"])
    return set()


def _patch_bearing_payload_defs(document: Any) -> set[str]:
    """Every event-payload def whose subtree embeds the generic patch document."""

    if not isinstance(document, dict) or not isinstance(document.get("$defs"), dict):
        return set()
    bearing: set[str] = set()
    for name, definition in document["$defs"].items():
        if name == "patch":
            continue
        if _references_generic_patch(definition):
            bearing.add(f"#/$defs/{name}")
    return bearing


def _references_generic_patch(node: Any) -> bool:
    if isinstance(node, dict):
        if node.get("$ref") == GENERIC_PATCH_REF:
            return True
        return any(_references_generic_patch(child) for child in node.values())
    if isinstance(node, list):
        return any(_references_generic_patch(child) for child in node)
    return False


def _collect_payload_guards(
    lint: Lint,
    path: Path,
    label: str,
    refs: Any,
    document: Any,
    claimed: dict[str, str],
    object_kind: str,
) -> dict[str, set[str]]:
    guards: dict[str, set[str]] = {}
    if not isinstance(refs, list) or not refs:
        lint.fail(path, f"{label}.update_payload_refs must be a non-empty array")
        return guards

    for ref in refs:
        if not isinstance(ref, str) or "#/$defs/" not in ref:
            lint.fail(path, f"{label}.update_payload_refs entry must be an event-payload JSON pointer: {ref!r}")
            continue
        file_part, fragment = ref.split("#", 1)
        pointer = f"#{fragment}"
        if file_part != "schemas/event-payload.schema.json":
            lint.fail(path, f"{label}.update_payload_refs entry must target event-payload.schema.json: {ref!r}")
            continue
        if pointer in claimed:
            lint.fail(
                path,
                f"{label}.update_payload_refs claims {pointer} already classified by object kind "
                f"{claimed[pointer]!r}",
            )
            continue
        claimed[pointer] = object_kind

        definition = _redactable_fields_resolve_pointer(document, pointer)
        if definition is None:
            lint.fail(path, f"{label}.update_payload_refs target does not resolve: {ref}")
            continue
        if not _references_generic_patch(definition):
            lint.fail(
                path,
                f"{label}.update_payload_refs target {pointer} does not embed the generic patch document",
            )
            continue
        guarded = _guarded_paths(lint, path, f"{label} {pointer}", definition)
        if guarded is not None:
            guards[pointer] = guarded
    return guards


def _redactable_fields_resolve_pointer(document: Any, pointer: str) -> Any:
    node = document
    for token in pointer.lstrip("#").strip("/").split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or token not in node:
            return None
        node = node[token]
    return node


def _guarded_paths(lint: Lint, path: Path, label: str, definition: Any) -> set[str] | None:
    """Read the forbidden path tokens out of a payload's patch propertyNames guard."""

    definition = schema_assertions(definition)
    properties = definition.get("properties") if isinstance(definition, dict) else None
    patch_schema = properties.get("patch") if isinstance(properties, dict) else None
    if not isinstance(patch_schema, dict):
        lint.fail(path, f"{label}: payload does not declare a `patch` property")
        return None
    branches = patch_schema.get("allOf") if isinstance(patch_schema.get("allOf"), list) else [patch_schema]
    guarded: set[str] = set()
    for branch in branches:
        if not isinstance(branch, dict):
            continue
        property_names = branch.get("propertyNames")
        if not isinstance(property_names, dict):
            continue
        # Positive path allow-lists narrow authoring, but do not claim any
        # reducer-owned prefix as a registry-enforced ban. Explicit negative
        # guards below still supply every schema_enforced obligation.
        if set(property_names) == {"pattern"} and isinstance(property_names["pattern"], str):
            try:
                re.compile(property_names["pattern"])
            except re.error:
                lint.fail(path, f"{label}: invalid positive patch path pattern")
            continue
        negated = property_names.get("not")
        if not isinstance(negated, dict):
            lint.fail(path, f"{label}: patch propertyNames guard must be a `not` subschema")
            continue
        unknown = sorted(set(negated) - {"pattern", "enum"})
        if unknown:
            lint.fail(
                path,
                f"{label}: patch propertyNames guard uses unsupported keyword(s) {unknown}; the registry "
                "can only close a `pattern` prefix ban or an exact `enum` ban",
            )
        pattern = negated.get("pattern")
        if isinstance(pattern, str):
            match = GUARD_PATTERN_RE.fullmatch(pattern)
            if match is None:
                lint.fail(
                    path,
                    f"{label}: patch propertyNames pattern {pattern!r} does not use the canonical "
                    "'^<path>(?:\\.|$)' prefix-ban form, so its path set is not machine-readable",
                )
            else:
                guarded.add(match.group(1))
        enum = negated.get("enum")
        if isinstance(enum, list):
            for member in enum:
                if not isinstance(member, str) or not PATCH_PATH_RE.fullmatch(member):
                    lint.fail(path, f"{label}: patch propertyNames enum member {member!r} is not a patch path")
                else:
                    guarded.add(member)
    return guarded


def _check_object_paths(
    lint: Lint,
    path: Path,
    label: str,
    row: dict[str, Any],
    universal: dict[str, dict[str, Any]],
    declared_properties: set[str],
    reason_codes: set[str],
    active_event_kinds: set[str],
    state_families: set[str],
) -> dict[str, dict[str, Any]]:
    extras: dict[str, dict[str, Any]] = {}
    rows = row.get("forbidden_patch_paths")
    if not isinstance(rows, list):
        lint.fail(path, f"{label}.forbidden_patch_paths must be an array")
        return extras
    for index, entry in enumerate(rows):
        entry_label = f"{label}.forbidden_patch_paths[{index}]"
        if not isinstance(entry, dict):
            lint.fail(path, f"{entry_label} must be an object")
            continue
        missing = [field for field in FORBIDDEN_ROW_FIELDS if field not in entry]
        if missing:
            lint.fail(path, f"{entry_label} missing field(s): {', '.join(missing)}")
            continue
        unknown = sorted(set(entry) - set(FORBIDDEN_ROW_FIELDS))
        if unknown:
            lint.fail(path, f"{entry_label} declares unknown field(s): {', '.join(unknown)}")
        member = entry["path"]
        if not isinstance(member, str) or not PATCH_PATH_RE.fullmatch(member):
            lint.fail(path, f"{entry_label}.path must be a canonical patch path")
            continue
        if member in universal:
            lint.fail(
                path,
                f"{entry_label}.path {member!r} is already in the universal minimum set; per-object rows "
                "MUST NOT restate it",
            )
            continue
        if member in extras:
            lint.fail(path, f"{entry_label}.path duplicates {member}")
        extras[member] = entry
        if declared_properties and member.split(".", 1)[0] not in declared_properties:
            lint.fail(
                path,
                f"{entry_label}.path {member!r} is not a declared property of this object schema",
            )
        if entry["basis"] not in REDUCER_MANAGED_BASES:
            lint.fail(path, f"{entry_label}.basis must be one of {sorted(REDUCER_MANAGED_BASES)}")
        if reason_codes and entry["reason_code"] not in reason_codes:
            lint.fail(path, f"{entry_label}.reason_code must be declared in reason_codes")
        if not isinstance(entry["schema_enforced"], bool):
            lint.fail(path, f"{entry_label}.schema_enforced must be a boolean")
        if not isinstance(entry["description"], str) or not entry["description"].strip():
            lint.fail(path, f"{entry_label}.description must be a non-empty string")
        _check_owner(
            lint, path, entry_label, entry, active_event_kinds, state_families
        )
    return extras


def _check_owner(
    lint: Lint,
    path: Path,
    label: str,
    row: dict[str, Any],
    active_event_kinds: set[str],
    state_families: set[str],
) -> None:
    owner_kind = row.get("owner_kind")
    owner = row.get("owner")
    if owner_kind not in OWNER_KINDS:
        lint.fail(path, f"{label}.owner_kind must be one of {sorted(OWNER_KINDS)}")
        return
    if not isinstance(owner, str) or not owner.strip():
        lint.fail(path, f"{label}.owner must be a non-empty string")
        return
    if owner_kind == "event_kind" and active_event_kinds and owner not in active_event_kinds:
        lint.fail(path, f"{label}.owner references unknown or inactive event kind: {owner!r}")
    elif owner_kind == "state_family" and owner not in state_families:
        lint.fail(
            path,
            f"{label}.owner references a current state family that "
            f"current-state-registry.json does not register: {owner!r}",
        )
    elif owner_kind == "derived_member" and owner not in CELL_WRITE_DERIVATIONS:
        lint.fail(
            path,
            f"{label}.owner references unregistered derived_member rule: {owner!r}",
        )
    elif owner_kind == "reducer" and owner not in REDUCER_OWNER_RULES:
        lint.fail(
            path,
            f"{label}.owner must name a registered closed reducer rule, got: {owner!r}",
        )


def _registered_state_families(lint: Lint) -> set[str]:
    """The closed set of current state families an owner may name.

    This used to walk `event_kinds[].cell_writes[].cell_family` and, since the
    authority-commit clean break renamed both, always returned the empty set.
    Its one consumer guards with `and cell_families`, so the guard short-circuited
    and every `owner_kind: state_family` owner went unchecked -- three of the
    four live owners turned out to be unregistered.

    `current-state-registry.json` is the right source in any case: it is the
    closed family registry, generated from `contract-registry.json`, and a
    forbidden path that cites a family as its write authority is citing that
    registry's rows, not whichever Event kind happens to write one today.
    """
    data = (load_json(lint, CURRENT_RESULT_REGISTRY_PATH) or {}).get("current_state_registry", {})
    if not isinstance(data, dict):
        return set()
    return {
        row["state_kind"]
        for row in data.get("state_kinds") or []
        if isinstance(row, dict) and isinstance(row.get("state_kind"), str)
    }


def _known_reason_codes(lint: Lint) -> set[str]:
    data = load_json(lint, ERROR_CODE_PATH)
    if not isinstance(data, dict):
        return set()
    return {
        row.get("code")
        for row in data.get("reason_codes", [])
        if isinstance(row, dict) and isinstance(row.get("code"), str)
    }


def _check_reducer_managed_error_code_description(lint: Lint) -> None:
    """The reason code description must delegate, never restate, the path set."""

    data = load_json(lint, ERROR_CODE_PATH)
    if not isinstance(data, dict):
        return
    for row in data.get("reason_codes", []):
        if not isinstance(row, dict) or row.get("code") != REDUCER_MANAGED_REASON_CODE:
            continue
        description = row.get("description")
        if not isinstance(description, str):
            lint.fail(ERROR_CODE_PATH, f"{REDUCER_MANAGED_REASON_CODE}.description must be a string")
            return
        if "reducer-managed-path-registry.json" not in description:
            lint.fail(
                ERROR_CODE_PATH,
                f"{REDUCER_MANAGED_REASON_CODE}.description must point at "
                "registry/reducer-managed-path-registry.json instead of carrying an illustrative path list",
            )
        return
    lint.fail(ERROR_CODE_PATH, f"missing error code row: {REDUCER_MANAGED_REASON_CODE}")
