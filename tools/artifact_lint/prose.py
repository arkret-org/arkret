from __future__ import annotations

"""Artifact lint phase 5: prose."""

from .core import registry_source_role

from .core import ARTIFACTS, Any, CANONICAL_LEXEME_REGISTRY_PATH, COMMON_OBJECT_FIELD_MATRIX_PATH, C_BET_04_REQUIRED_FRONTMATTER, ENVELOPE_SUBJECT_FORBIDDEN, ENVELOPE_SUBJECT_SOURCES, EVENT_AUTHORING_DURABLE_EFFECT_KINDS, EVENT_LOG_OPERATIONS_WITHOUT_A_SIGNED_REQUEST, EVIDENCE_MATERIAL_AUDIT_PATH, FULL_MARKDOWN_EXAMPLE_SCHEMAS, HEADING_RE, JSON_FENCE_EXPECT_ATTR_RE, JSON_FENCE_FIRST_ERROR_ATTR_RE, JSON_FENCE_RE, JSON_FENCE_SCHEMA_ATTR_RE, LEGACY_ANNOUNCE_ID_RE, LEGACY_DID_METHOD_REGEX_RE, Lint, MARKDOWN_LINK_RE, NAMING_RULES_PATH, NON_NORMATIVE_KEYWORD_WAIVERS, OPERATION_COUNT_RE, PROFILE_ID_TOKEN_RE, Path, ROOT, SCHEMA_ID_TOKEN_RE, SIGNED_EVENT_REQUEST_MARKERS, SPEC_ROOT, STABLE_SECTION_PLACEHOLDER_RE, STAGE_VALUES, TEXT_ARTIFACT_REF_RE, TRUST_DOMAIN_JSON_DID_RE, TYPED_ID_PREFIX_TOKEN_RE, TYPED_ID_TOKEN_RE, UNFOLDED_PASCAL_ACRONYM_RE, WIRE_GUARD_FILES, _FRONTMATTER_BLOCK_RE, _NORMATIVE_HEADING_RE, _NORMATIVE_KEYWORD_RE, all_json_files, check_event_envelope_candidates, check_event_ref_invariants_in_value, check_json_instance_against_schema, check_typed_id_token, json, load_contract_json as load_json, load_schema_document, load_yaml, markdown_files, markdown_heading_slug, parse_json_text, raw_artifact_files, re, read_text, resolve_json_pointer, split_ref, walk_json, yaml
from .naming import (
    DEFAULT_REJECTED_WRAPPER_WORDS,
    CURRENT_STATE_SCHEMA,
    DEFAULT_FORBIDDEN_LEXEMES,
    FORBIDDEN_SYMBOLIC_LITERALS,
    PASCAL_CASE_RE,
    PREDICATES,
    SNAKE_CASE_RE,
    enumerate_schema_enums,
    enumerate_schema_properties,
    signer_key_alias,
    external_literal_property_names,
    enumerate_schema_type_names,
    naive_property_occurrences,
    naive_property_population,
    nc_artifact_001,
    nc_bool_001,
    nc_code_001,
    nc_count_001,
    nc_evidence_001,
    nc_hash_001,
    nc_lexeme_001,
    nc_set_001,
    registry_metadata_key_errors,
    request_wrapper_violation,
    schema_shape_has_type,
    stacked_wrapper_words,
    unregistered_wrapper_word,
    unregistered_snake_wrapper_word,
)


def is_wire_guard_file(path: Path) -> bool:
    return path.name in WIRE_GUARD_FILES



def check_profile_dependency_graph(lint: Lint) -> None:
    """Keep the generated profile graph aligned with its canonical requirements."""

    profiles_path = ARTIFACTS / "profiles" / "conformance-profiles.json"
    graph_path = profiles_path
    from tools.artifact_pipeline import profiles_dependency_graph_payload
    profiles = load_json(lint, profiles_path)
    graph = profiles_dependency_graph_payload(profiles) if isinstance(profiles, dict) else None
    if not isinstance(profiles, dict) or not isinstance(graph, dict):
        return
    requirements = profiles.get("profile_requirements")
    if not isinstance(requirements, dict):
        lint.fail(profiles_path, "profile_requirements must be an object")
        return
    expected_nodes = sorted(
        profile_id for profile_id in requirements if isinstance(profile_id, str)
    )
    expected_node_set = set(expected_nodes)
    edge_tuples: set[tuple[str, str, str]] = set()
    inherits_adj: dict[str, list[str]] = {node: [] for node in expected_nodes}
    requires_adj: dict[str, set[str]] = {node: set() for node in expected_nodes}
    excl_pairs: list[tuple[str, str]] = []
    for profile_id in expected_nodes:
        requirement = requirements.get(profile_id)
        if not isinstance(requirement, dict):
            continue
        for field, kind in (
            ("inherits", "inherits"),
            ("depends_on", "depends_on"),
            ("mutually_exclusive_with", "mutually_exclusive_with"),
        ):
            for target in requirement.get(field, []):
                if isinstance(target, str):
                    if target not in expected_node_set:
                        lint.fail(
                            profiles_path,
                            f"profile_requirements[{profile_id}].{field} references unknown profile {target!r}",
                        )
                        continue
                    edge_tuples.add((profile_id, kind, target))
                    if kind == "inherits":
                        inherits_adj[profile_id].append(target)
                        requires_adj[profile_id].add(target)
                    elif kind == "depends_on":
                        requires_adj[profile_id].add(target)
                    elif kind == "mutually_exclusive_with":
                        excl_pairs.append((profile_id, target))
    expected_edges = [
        {"from": source, "to": target, "kind": kind}
        for source, kind, target in sorted(edge_tuples)
    ]

    actual_nodes = graph.get("nodes")
    actual_edges = graph.get("edges")
    if not isinstance(actual_nodes, list) or actual_nodes != expected_nodes:
        lint.fail(
            graph_path,
            "generated profile graph nodes drift from deterministic sorted profile_requirements (missing, extra, duplicate, or out-of-order)",
        )
    if not isinstance(actual_edges, list) or actual_edges != expected_edges:
        lint.fail(
            graph_path,
            "generated profile graph edges drift from deterministic sorted profile_requirements (missing, extra, duplicate, or out-of-order)",
        )

    # Inheritance cycle detection (DFS 3-color).
    color: dict[str, int] = {node: 0 for node in expected_nodes}

    def dfs_cycle(node: str) -> None:
        color[node] = 1
        for nxt in inherits_adj.get(node, []):
            state = color.get(nxt, 0)
            if state == 1:
                lint.fail(
                    profiles_path,
                    f"profile_requirements inherits cycle detected involving {node!r} -> {nxt!r}",
                )
            elif state == 0:
                dfs_cycle(nxt)
        color[node] = 2

    for node in expected_nodes:
        if color[node] == 0:
            dfs_cycle(node)

    # Direct or transitive requirement conflict with mutual exclusion.
    for source, target in excl_pairs:
        if source == target:
            lint.fail(
                profiles_path,
                f"profile_requirements[{source}] cannot be mutually_exclusive_with itself",
            )
            continue
        seen: set[str] = set()
        stack = [source]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            stack.extend(requires_adj.get(cur, ()))
        if target in seen:
            lint.fail(
                profiles_path,
                f"profile_requirements[{source}] both requires and is mutually_exclusive_with {target!r}",
            )



def check_common_object_field_matrix(lint: Lint) -> None:
    """Check the derived §3.1 object-field matrix."""

    from tools.generators.common_object_matrix import matrix_rows
    matrix = load_json(lint, COMMON_OBJECT_FIELD_MATRIX_PATH)
    if isinstance(matrix, dict) and matrix.get("rows") != matrix_rows(SPEC_ROOT.parents[1]):
        lint.fail(COMMON_OBJECT_FIELD_MATRIX_PATH, "matrix differs from root schema properties and required")
    prose_path = SPEC_ROOT / "zh" / "models" / "common-fields.md"
    if not isinstance(matrix, dict):
        return
    lines = prose_path.read_text(encoding="utf-8").splitlines()
    try:
        start = next(
            index
            for index, line in enumerate(lines)
            if line.startswith("| 字段 | 组 | Realm | Space |")
        )
    except StopIteration:
        lint.fail(prose_path, "§3.1 matrix header is missing")
        return
    headers = [cell.strip() for cell in lines[start].strip("|").split("|")]
    prose_rows: list[dict[str, str]] = []
    for line in lines[start + 2 :]:
        if not line.startswith("|"):
            break
        values = [cell.strip() for cell in line.strip("|").split("|")]
        if len(values) != len(headers):
            lint.fail(prose_path, f"§3.1 matrix row has {len(values)} cells, expected {len(headers)}")
            continue
        prose_rows.append(dict(zip(headers, values)))
    if matrix.get("headers") != headers or matrix.get("rows") != prose_rows:
        lint.fail(COMMON_OBJECT_FIELD_MATRIX_PATH, "derived matrix drifts from common-fields.md §3.1")



def check_keypackage_claim_proof_shape(lint: Lint) -> None:
    """Self/peer claim share one closed requester authorization and service binding."""

    path = ARTIFACTS / "schemas" / "keypackage-operations.schema.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return
    claim = ((data.get("$defs") or {}).get("keypackages_claim_request_body") or {})
    if not isinstance(claim, dict):
        lint.fail(path, "$defs.keypackages_claim_request_body must exist")
        return
    required = claim.get("required") or []
    properties = claim.get("properties") or {}
    for field, ref in (
        ("requester_authorization", "#/$defs/requester_authorization"),
        ("service_binding", "#/$defs/keypackages_claim_service_binding"),
    ):
        if field not in required:
            lint.fail(path, f"unified KeyPackage claim must require {field}")
        definition = properties.get(field) if isinstance(properties, dict) else None
        if not isinstance(definition, dict) or definition.get("$ref") != ref:
            lint.fail(path, f"unified KeyPackage claim {field} must directly reference {ref}")



def check_event_proof_digest_shape(lint: Lint) -> None:
    """The Event producer proof must use event_digest, not generic payload_hash."""

    path = ARTIFACTS / "schemas" / "event-envelope.schema.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return

    producer_proof = (data.get("properties") or {}).get("producer_proof") or {}
    if producer_proof.get("$ref") != "#/$defs/event_proof":
        lint.fail(path, "Event.properties.producer_proof must reference $defs/event_proof")

    event_proof = ((data.get("$defs") or {}).get("event_proof") or {})
    if not isinstance(event_proof, dict):
        lint.fail(path, "$defs.event_proof must exist")
        return

    if event_proof.get("$ref") == "#/$defs/producer_event_proof":
        event_proof = data["$defs"]["producer_event_proof"]
    required = event_proof.get("required") or []
    properties = event_proof.get("properties") or {}
    if "event_digest" in required or "event_digest" in properties:
        lint.fail(path, "$defs.producer_event_proof must omit wire event_digest")
    if "payload_hash" in required or "payload_hash" in properties:
        lint.fail(path, "$defs.event_proof must not expose payload_hash")



def check_join_policy_gate_id_uniqueness(lint: Lint) -> None:
    """Enforce property-level gate_id uniqueness within join_policy gates[].

    JSON Schema 2020-12 has no native "unique by property" keyword: ``uniqueItems``
    only catches whole-object duplicates. The wire contract for
    ``ak.realm.join_policy`` (see zh/governance/join-policy.md §3.1) requires that
    ``gate_id`` be unique across siblings in ``gates[]`` so that audit refs in
    ``ak.member.state{gate_proofs[gate_id=…]}`` remain unambiguous; the canonical
    reject reason is ``schema_violation reason_code=join_policy_duplicate_gate_id``.

    This lint walks every JSON artifact and every Markdown ``json`` example,
    finds objects that look like a join_policy value (have a ``gates`` array
    whose items have ``gate_id``), and rejects any with duplicate ``gate_id``
    across siblings. Markdown blocks demonstrating the negative case MUST be
    annotated with ``expect=invalid first_error="join_policy_duplicate_gate_id"``
    in their fence header to be exempted (matching the existing negative-case
    convention used elsewhere in this linter).
    """

    def walk(value: Any, on_object: Any) -> None:
        if isinstance(value, dict):
            on_object(value)
            for child in value.values():
                walk(child, on_object)
        elif isinstance(value, list):
            for child in value:
                walk(child, on_object)

    def check_value(path: Path, value: Any, where: str) -> None:
        def on_object(obj: dict) -> None:
            gates = obj.get("gates")
            if not isinstance(gates, list) or not gates:
                return
            # heuristic: items must look like join_policy gates (have gate_id+kind)
            looks_like_join_policy = all(
                isinstance(g, dict) and "gate_key" in g and "kind" in g
                for g in gates
            )
            if not looks_like_join_policy:
                return
            seen: set[str] = set()
            for g in gates:
                gid = g.get("gate_key")
                if not isinstance(gid, str):
                    continue
                if gid in seen:
                    lint.fail(
                        path,
                        f"{where}: join_policy gates[] contains duplicate gate_id "
                        f"'{gid}' — see error-code-registry reason "
                        f"`join_policy_duplicate_gate_id` and join-policy.md §3.1.",
                    )
                    return
                seen.add(gid)

        walk(value, on_object)

    # JSON files under artifacts/
    for path in all_json_files():
        if ARTIFACTS not in path.parents:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        check_value(path, data, "value")

    # Markdown json fences
    fence_re = re.compile(r"```json([^\n]*)\n(.*?)```", re.DOTALL)
    for path in markdown_files():
        try:
            text = path.read_text(encoding="utf-8")
        except Exception:
            continue
        for match in fence_re.finditer(text):
            header = match.group(1) or ""
            body = match.group(2)
            # Skip explicit negative cases tagged in the fence header
            if "join_policy_duplicate_gate_id" in header and "expect=invalid" in header:
                continue
            try:
                data = json.loads(body)
            except Exception:
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            check_value(path, data, f"json block at line {line_no}")



def unknown_problem_types(text: str, active: set[str]) -> set[str]:
    """Only literal RFC 9457 type slugs are checked, never URI templates."""
    return set(re.findall(r"https://arkret[.]org/problems/([A-Za-z0-9_-]+)", text)) - active


def _repository_doc_files() -> list[Path]:
    return [
        path
        for path in (ROOT / "README.md", ROOT / "tools" / "README.md")
        if path.is_file()
    ]


def check_markdown_links(lint: Lint) -> None:
    registry = load_json(lint, ARTIFACTS / "registry/error-code-registry.json")
    active = {row["code"] for row in registry["codes"] if row["status"] == "active"}
    repo_docs = _repository_doc_files()
    for path in [*markdown_files(), *(SPEC_ROOT / "en").rglob("*.md"), *repo_docs]:
        for slug in sorted(unknown_problem_types(path.read_text(encoding="utf-8"), active)):
            lint.fail(path, f"unregistered Problem type: {slug}")
    for path in [*markdown_files(), *repo_docs]:
        text = path.read_text(encoding="utf-8")
        for target in MARKDOWN_LINK_RE.findall(text):
            if not target or target.startswith("#"):
                continue
            if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target):
                continue
            target_path = split_ref(target)
            if not target_path:
                continue
            resolved = (path.parent / target_path).resolve()
            try:
                resolved.relative_to(ROOT.resolve())
            except ValueError:
                lint.fail(path, f"markdown link escapes repository: {target}")
                continue
            if not resolved.exists():
                lint.fail(path, f"markdown link target does not exist: {target}")



def check_envelope_subject_source_whitelist(lint: Lint) -> None:
    """Reconcile the §9.5.1 prose whitelist with what the registry actually uses.

    Three statements of the same closed set have to agree: the sentence in
    `encoding.md` §9.5.1, [`ENVELOPE_SUBJECT_SOURCES`], and the envelope sources
    the registry really reads. Nothing compared them before, and they diverged:
    §9.5.1 forbade `envelope.event_id` as a cell subject in prose while six
    registered create kinds were already using it, and the release gate was green
    on both sides — the per-occurrence lint only ever checked each registry row
    against its own hard-coded copy of the list.

    An unused whitelist entry fails too. A permission the registry does not
    exercise is exactly the state that lets the prose and the registry drift
    apart unnoticed.
    """
    prose_path = SPEC_ROOT / "zh" / "conformance" / "encoding.md"
    if not prose_path.exists():
        lint.fail(prose_path, "encoding.md is missing")
        return
    text = read_text(prose_path)

    # The sentence that states the whitelist. Anchored on the phrase rather than a
    # section digest so rewording the surrounding paragraph stays free, while
    # deleting or renaming the whitelist sentence fails loudly.
    sentence = next(
        (line for line in text.splitlines() if "envelope 来源白名单" in line),
        None,
    )
    if sentence is None:
        lint.fail(
            prose_path,
            "§9.5.1 must keep a sentence naming the closed `envelope 来源白名单`; "
            "the machine check reads its members from there",
        )
        return
    prose_sources = set(re.findall(r"`(envelope\.[A-Za-z0-9_.]+)`", sentence))
    declared = set(ENVELOPE_SUBJECT_SOURCES)
    forbidden = set(ENVELOPE_SUBJECT_FORBIDDEN)
    if prose_sources != declared | forbidden:
        lint.fail(
            prose_path,
            "§9.5.1 whitelist sentence names "
            f"{sorted(prose_sources)} but the lint declares whitelist="
            f"{sorted(declared)} forbidden={sorted(forbidden)}",
        )

    # What the registry actually reads. Only `registry/`: a fixture negative case
    # legitimately names a forbidden source in order to assert its rejection.
    used: dict[str, list[str]] = {}

    def collect(node: Any, owner: Path, json_path: str) -> None:
        if isinstance(node, dict):
            for key, child in node.items():
                collect(child, owner, f"{json_path}.{key}")
        elif isinstance(node, list):
            for index, child in enumerate(node):
                collect(child, owner, f"{json_path}[{index}]")
        elif isinstance(node, str) and node.startswith("envelope."):
            used.setdefault(node, []).append(f"{owner.name}{json_path}")

    for registry_path in sorted((ARTIFACTS / "registry").glob("*.json")):
        registry = load_json(lint, registry_path)
        if registry is not None:
            collect(registry, registry_path, "$")

    for source, where in sorted(used.items()):
        if source in forbidden:
            lint.fail(
                ARTIFACTS / "registry",
                f"§9.5.1 forbids {source} as a subject source but the registry reads it at "
                f"{where[0]}",
            )
        elif source not in declared:
            lint.fail(
                ARTIFACTS / "registry",
                f"registry reads unregistered envelope source {source} at {where[0]}",
            )
    for source in sorted(declared - set(used)):
        lint.fail(
            prose_path,
            f"§9.5.1 whitelists {source} but no registered cell subject reads it; "
            "a permission nothing exercises is how the prose and the registry drifted apart",
        )



def _request_schema_reaches_signed_event(
    lint: Lint, ref: str, depth: int = 0, seen: set[str] | None = None
) -> bool:
    """Does a request schema reference reach a caller-signed Event?"""
    seen = set() if seen is None else seen
    if depth > 6 or not ref or ref in seen:
        return False
    seen.add(ref)
    file_part, _, fragment = ref.partition("#")
    relative = file_part.lstrip("./")
    if relative and not relative.startswith("schemas/"):
        relative = f"schemas/{relative}"
    if not relative:
        return False
    path = ARTIFACTS / relative
    if not path.is_file():
        return False
    document = load_json(lint, path)
    if document is None:
        return False
    node: Any = document
    if fragment:
        try:
            # `resolve_json_pointer` wants the `#/` form; `partition` dropped the `#`.
            node = resolve_json_pointer(document, f"#{fragment}")
        except (KeyError, IndexError, TypeError, ValueError):
            return False

    def walk(value: Any) -> bool:
        if isinstance(value, dict):
            nested = value.get("$ref")
            if isinstance(nested, str):
                if any(marker in nested for marker in SIGNED_EVENT_REQUEST_MARKERS):
                    return True
                next_ref = nested if ".schema.json" in nested else f"{relative}{nested}"
                if _request_schema_reaches_signed_event(lint, next_ref, depth + 1, seen):
                    return True
            return any(walk(child) for child in value.values())
        if isinstance(value, list):
            return any(walk(child) for child in value)
        return False

    return walk(node)



def check_event_log_operations_carry_a_signed_event(lint: Lint) -> None:
    """An operation that writes an Event MUST take that Event from its caller."""
    path = ARTIFACTS / "registry" / "operation-registry.json"
    registry = load_json(lint, path)
    if not isinstance(registry, dict):
        return
    operations = registry.get("operations")
    if not isinstance(operations, list):
        return

    def authors_event(effect: Any) -> bool:
        if not isinstance(effect, dict):
            return False
        if effect.get("kind") in EVENT_AUTHORING_DURABLE_EFFECT_KINDS:
            return True
        if effect.get("kind") == "branched":
            return any(
                authors_event(branch.get("effect"))
                for branch in effect.get("effect_branches", [])
                if isinstance(branch, dict)
            )
        return False

    unsigned: set[str] = set()
    for operation in operations:
        if not isinstance(operation, dict):
            continue
        effect = operation.get("durable_effect")
        if not authors_event(effect):
            continue
        operation_id = operation.get("operation")
        if not isinstance(operation_id, str):
            continue
        request_ref = operation.get("request_schema_ref")
        if isinstance(request_ref, str) and _request_schema_reaches_signed_event(lint, request_ref):
            continue
        unsigned.add(operation_id)
        if operation_id not in EVENT_LOG_OPERATIONS_WITHOUT_A_SIGNED_REQUEST:
            lint.fail(
                path,
                f"{operation_id} declares a durable event_log effect but its request carries no "
                "caller-signed Event, and a service MUST NOT sign one on the caller's behalf "
                "(capabilities.md sections 118/361, key-management.md section 411). Reference "
                "service-operation-dtos.schema.json#/$defs/EventAdmissionSubmission (or the Event "
                "envelope) from the request body, as the agent lifecycle operations and "
                "applet.command.install already do.",
            )
    for stale in sorted(set(EVENT_LOG_OPERATIONS_WITHOUT_A_SIGNED_REQUEST) - unsigned):
        lint.fail(
            path,
            f"{stale} now carries a caller-signed Event; drop it from "
            "EVENT_LOG_OPERATIONS_WITHOUT_A_SIGNED_REQUEST",
        )



def check_directory_field_drift(lint: Lint) -> None:
    """Check the closed public Directory metadata surface."""
    for filename, definition, fields in (
        ("directory-operations.schema.json", "public_realm_directory_entry",
         {"realm_id", "public_metadata", "indexed_at", "expires_at"}),
        ("service-operation-dtos.schema.json", "PublicRealmMetadata",
         {"display_name", "summary", "public_locator", "avatar_blob_ref"}),
    ):
        path = ARTIFACTS / "schemas" / filename
        schema = (load_json(lint, path) or {}).get("$defs", {}).get(definition, {})
        if schema.get("additionalProperties") is not False or set(schema.get("properties", {})) != fields:
            lint.fail(path, f"{definition} must remain closed public metadata without authority or identity fields")

    path = ARTIFACTS / "fixtures/privacy-security-fixture.json"
    cases = (load_json(lint, path) or {}).get("cases", [])
    case = next((row for row in cases if row.get("name") == "directory_read_only_vector_closure"), {})
    for key in (
        "query_results_are_closed_public_realm_metadata",
        "resolve_hidden_expired_and_unknown_realms_are_indistinguishable",
        "write_operations_are_unregistered",
        "query_results_are_not_authorization_evidence",
        "unregistered_write_attempts_change_no_index",
        "listed_restricted_and_unconfirmed_realms_are_hidden",
        "expired_entries_never_answer_or_auto_renew",
        "public_metadata_never_contains_source_or_authority_evidence",
    ):
        if case.get("expected", {}).get(key) is not True:
            lint.fail(path, f"Directory negative contract missing: {key}")



def check_typed_id_prose_consistency(lint: Lint) -> None:
    common_fields = SPEC_ROOT / "zh" / "models" / "common-fields.md"

    common_text = common_fields.read_text(encoding="utf-8")
    if "wire value SHOULD 使用" in common_text:
        lint.fail(common_fields, "typed identifier wire value must be MUST, not SHOULD")
    if "UUID 部分 SHOULD" in common_text:
        lint.fail(common_fields, "typed identifier UUIDv7 rule must be MUST, not SHOULD")
    if "UUID 部分 MUST 使用 UUIDv7（time-ordered）" in common_text:
        lint.fail(common_fields, "typed identifier prose must not require UUIDv7 for event-derived kinds")
    for required_rule in (
        "`producer_allocated` 使用 UUIDv7",
        "`issuer_allocated` 使用 UUIDv7",
        "`event_derived` 使用",
        "33-octet suite-tagged 完整 digest token",
        "调用点 MUST NOT 自行选择",
    ):
        if required_rule not in common_text:
            lint.fail(common_fields, f"typed identifier dual-form rule missing: {required_rule}")

    for path in [*markdown_files(), *all_json_files()]:
        text = path.read_text(encoding="utf-8")
        for reason in event_derived_uuid_wording_errors(text):
            lint.fail(path, reason)



_EVENT_DERIVED_UUID_WORDING = re.compile(
    r"(?:\bevent[_ -]?id\s+UUID(?:v7)?\b|\bEvent\s+UUID(?:v7)?\b|"
    r"\bUUID(?:v7)?\b[^。\n]{0,80}\bEvent(?:\.|_)?event_id\b)",
    flags=re.IGNORECASE,
)
_EVENT_DERIVED_UUID_PLACEHOLDER = re.compile(
    r"ak:(?:actor_profile|audit_binding|audit_session|audit_release|call|circle|event|grant|invite|message|realm|relation|sidecar|space|strand):<uuid(?:v7)?>",
    flags=re.IGNORECASE,
)
_EVENT_DERIVED_SCOPE_UUID_NAME = re.compile(
    r"\b(?:realm|circle|strand)_uuid\b",
    flags=re.IGNORECASE,
)


def event_derived_uuid_wording_errors(text: str) -> list[str]:
    """Return stale UUID descriptions for Event-derived protocol identities."""
    errors = []
    if _EVENT_DERIVED_UUID_WORDING.search(text):
        errors.append(
            "Event ID prose must use the suite-tagged full-digest token, not UUID wording"
        )
    if _EVENT_DERIVED_UUID_PLACEHOLDER.search(text):
        errors.append(
            "event-derived object ID prose must use a complete Event token placeholder, not UUID"
        )
    if _EVENT_DERIVED_SCOPE_UUID_NAME.search(text):
        errors.append(
            "Agent participation scope keys must name complete typed tokens, not *_uuid placeholders"
        )
    return errors



_REPO_DOC_SPEC_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])(?P<prefix>spec/v1/)?(?P<ref>zh/[A-Za-z0-9_./-]+\.mdx?)"
)
_BACKTICKED_ZH_REF_RE = re.compile(r"`(?P<prefix>spec/v1/)?(?P<ref>zh/[^`\n]+)`")


def _check_doc_spec_text(lint: Lint, path: Path, text: str) -> None:
    seen: set[str] = set()
    for match in _REPO_DOC_SPEC_REF_RE.finditer(text):
        ref = match.group("ref")
        seen.add(ref)
        if not (SPEC_ROOT / ref).is_file():
            lint.fail(path, f"text reference target does not exist: {match.group(0)}")
    for match in _BACKTICKED_ZH_REF_RE.finditer(text):
        ref = match.group("ref").split("#", 1)[0].strip()
        if ref in seen or "<" in ref or "*" in ref:
            continue
        target = SPEC_ROOT / ref
        if ref.endswith("/"):
            if not target.is_dir():
                lint.fail(path, f"text reference directory does not exist: {match.group(0)}")
            continue
        if not (ref.endswith(".md") or ref.endswith(".mdx")) or not target.is_file():
            lint.fail(path, f"text reference target does not exist: {match.group(0)}")


def check_text_reference_targets(lint: Lint) -> None:
    import ast

    for path in raw_artifact_files():
        try:
            text = path.read_text(encoding="utf-8")
        except Exception:
            continue
        for match in TEXT_ARTIFACT_REF_RE.finditer(text):
            ref = match.group(1)
            if ref.startswith("zh/"):
                target = SPEC_ROOT / ref
            elif ref.startswith("schemas/"):
                target = ARTIFACTS / ref
            elif ref.startswith("artifacts/"):
                target = SPEC_ROOT / ref
            else:
                continue
            if not target.exists():
                lint.fail(path, f"text reference target does not exist: {ref}")

    for doc_path in _repository_doc_files():
        try:
            doc_text = doc_path.read_text(encoding="utf-8")
        except Exception:
            continue
        _check_doc_spec_text(lint, doc_path, doc_text)

    formal_dir = ROOT / "tools" / "formal"
    if formal_dir.is_dir():
        for py_path in sorted(formal_dir.glob("*.py")):
            try:
                tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            except Exception:
                continue
            docstring = ast.get_docstring(tree)
            if docstring:
                _check_doc_spec_text(lint, py_path, docstring)



def check_cross_source_drift(lint: Lint, known: dict[str, set[str]]) -> None:
    scan_paths = markdown_files() + raw_artifact_files()
    active_event_kinds = sorted(known["active_event_kinds"], key=len, reverse=True)
    allowed_room_scoped = {
        (SPEC_ROOT / "zh" / "extensions" / "mimi-interop.md").resolve(),
    }
    operation_count = len(known["operation_ids"])
    versioned_event_kind_re = re.compile(
        r"(?<![A-Za-z0-9_.-])("
        + "|".join(re.escape(kind) for kind in active_event_kinds)
        + r")\.v[0-9]+\b"
    )

    for path in scan_paths:
        try:
            text = read_text(path.resolve())
        except Exception:
            continue
        resolved = path.resolve()
        for line_no, line in enumerate(text.splitlines(), start=1):
            if (
                re.search(r"\broom[- ]scoped\b", line, re.IGNORECASE)
                and resolved not in allowed_room_scoped
            ):
                lint.fail(path, f"line {line_no}: core docs/artifacts must not use room-scoped; use Realm-scoped")

            if STABLE_SECTION_PLACEHOLDER_RE.search(line):
                lint.fail(path, f"line {line_no}: placeholder section reference must be replaced with a stable heading or real section number")

            if TRUST_DOMAIN_JSON_DID_RE.search(line):
                lint.fail(path, f"line {line_no}: trust_domain must use ak:trust_domain:<scope>, not a raw DID")

            if LEGACY_DID_METHOD_REGEX_RE.search(line):
                lint.fail(path, f"line {line_no}: DID regex must not allow ':'/'.'/'_' inside the method segment")

            for match in OPERATION_COUNT_RE.finditer(line):
                count = int(match.group(1))
                if count != operation_count:
                    lint.fail(path, f"line {line_no}: hard-coded operation count {count} differs from registry count {operation_count}")

            for match in versioned_event_kind_re.finditer(line):
                lint.fail(
                    path,
                    f"line {line_no}: active Event.kind {match.group(1)} "
                    "must not be written with a .vN suffix",
                )



def check_canonical_digest_alias(lint: Lint) -> None:
    """Keep one exact name for the Event digest preimage across prose and artifacts."""

    forbidden_aliases = {
        "envelope_without_proofs_unsigned_reducer_stamps",
        "envelope_without_proofs_unsigned_actor_kind",
        "envelope_without_proofs_unsigned_actor_kind_event_id",
    }
    for path in sorted({*markdown_files(), *raw_artifact_files()}):
        text = read_text(path)
        for forbidden in forbidden_aliases:
            if forbidden in text:
                lint.fail(
                    path,
                    f"forbidden Event digest preimage alias `{forbidden}`; "
                    "use `envelope_without_event_id_producer_proof_unsigned`",
                )



def is_placeholder_typed_id(rest: str) -> bool:
    return (
        "..." in rest
        or rest in {"id", "uuid", "example", "A", "B"}
        or rest.startswith("<")
        or rest.endswith(">")
    )



def check_markdown_json_value(lint: Lint, path: Path, json_path: str, value: Any, key: str | None, known: dict[str, set[str]]) -> None:
    if key in {"auth_weight", "authority_class"}:
        lint.fail(path, f"{json_path} markdown JSON uses removed state-resolution authority field: {key}")

    if isinstance(value, str):
        for schema_id in SCHEMA_ID_TOKEN_RE.findall(value):
            if schema_id not in known["schema_ids"]:
                lint.fail(path, f"{json_path} markdown JSON references unknown schema id: {schema_id}")
        for profile_id in PROFILE_ID_TOKEN_RE.findall(value):
            if profile_id not in known["profiles"]:
                lint.fail(path, f"{json_path} markdown JSON references unknown profile: {profile_id}")

        if key == "event_kind" and value.startswith("ak.") and value not in known["event_kinds"]:
            lint.fail(path, f"{json_path} markdown JSON references unregistered Event.kind: {value}")

        if key in {"operation", "mapped_operation"} and value.startswith("ak."):
            if value not in known["operation_ids"]:
                lint.fail(path, f"{json_path} markdown JSON references unregistered operation_id: {value}")
        if key == "operationId" and value.startswith("ak."):
            endpoint_ids = {re.sub(r"\.v[1-9][0-9]*$", "", item) for item in known["operation_ids"]}
            if value not in endpoint_ids:
                lint.fail(path, f"{json_path} markdown JSON references unregistered endpoint operationId: {value}")

        if key == "constraint_kind" and value not in known["constraint_types"]:
            lint.fail(path, f"{json_path} markdown JSON uses invalid constraint_kind: {value}")

        for match in TYPED_ID_TOKEN_RE.finditer(value):
            kind, rest = match.group(1), match.group(2)
            if is_placeholder_typed_id(rest):
                if kind not in known["id_kinds"] and kind not in known["special_id_kinds"]:
                    lint.fail(path, f"{json_path} markdown JSON references unregistered typed ID kind: ak:{kind}:")
                continue
            check_typed_id_token(lint, path, json_path, kind, rest, known)



def required_fields_from_schema(lint: Lint, schema_ref: str) -> list[str]:
    schema_path = ARTIFACTS / schema_ref
    schema = load_schema_document(lint, schema_path)
    if not isinstance(schema, dict):
        return []
    required = schema.get("required", [])
    if not isinstance(required, list):
        lint.fail(schema_path, "schema required must be an array")
        return []
    return [field for field in required if isinstance(field, str)]



def check_full_markdown_example_index_resolves(lint: Lint) -> None:
    """Every FULL_MARKDOWN_EXAMPLE_SCHEMAS row must still point at a JSON object example.

    The map is keyed by ``(prose file, json fence ordinal)``, so it is an index into
    prose that nothing else maintains. A row whose example is deleted, renumbered or
    downgraded to a non-``json`` fence stops guarding and says nothing: the lookup in
    ``check_markdown_full_object_example`` simply misses and that example's required
    fields go unchecked. This check makes such a row fail instead of going quiet.
    """

    for rel, mapping in sorted(FULL_MARKDOWN_EXAMPLE_SCHEMAS.items()):
        path = ROOT / rel
        if not path.is_file():
            lint.fail(path, "FULL_MARKDOWN_EXAMPLE_SCHEMAS names a prose file that does not exist")
            continue
        blocks = list(JSON_FENCE_RE.finditer(path.read_text(encoding="utf-8")))
        for index, schema_ref in sorted(mapping.items()):
            if index > len(blocks):
                lint.fail(
                    path,
                    f"FULL_MARKDOWN_EXAMPLE_SCHEMAS maps json_block[{index}] to {schema_ref}, "
                    f"but this file carries {len(blocks)} json block(s); the row guards nothing",
                )
                continue
            if not (ARTIFACTS / schema_ref).is_file():
                lint.fail(
                    path,
                    f"FULL_MARKDOWN_EXAMPLE_SCHEMAS json_block[{index}] names a missing schema "
                    f"{schema_ref}",
                )
            try:
                data = json.loads(blocks[index - 1].group("body"))
            except json.JSONDecodeError:
                continue  # invalid canonical JSON is already reported by check_markdown_examples
            if not isinstance(data, dict):
                lint.fail(
                    path,
                    f"FULL_MARKDOWN_EXAMPLE_SCHEMAS json_block[{index}] is not an object, so the "
                    f"required-field check for {schema_ref} never runs",
                )


def schema_ref_from_fence_meta(meta: str) -> str | None:
    match = JSON_FENCE_SCHEMA_ATTR_RE.search(meta)
    if not match:
        return None
    return next(group for group in match.groups() if group)



def expect_valid_from_fence_meta(meta: str) -> bool:
    match = JSON_FENCE_EXPECT_ATTR_RE.search(meta)
    return False if match and match.group(1) == "invalid" else True



def first_expected_error_from_fence_meta(meta: str) -> str | None:
    match = JSON_FENCE_FIRST_ERROR_ATTR_RE.search(meta)
    if not match:
        return None
    return next(group for group in match.groups() if group)


def check_json_fence_declarations(lint: Lint) -> None:
    """Every JSON fence declares a schema or explicitly declares non-wire intent."""
    for path in markdown_files():
        text = path.read_text(encoding="utf-8")
        for block_index, match in enumerate(JSON_FENCE_RE.finditer(text), start=1):
            meta = match.group("meta")
            schema_ref = schema_ref_from_fence_meta(meta)
            fragment = re.search(r"(?:^|\s)fragment(?:\s|$)", meta) is not None
            illustrative = re.search(r"(?:^|\s)illustrative(?:\s|$)", meta) is not None
            declarations = int(schema_ref is not None) + int(fragment) + int(illustrative)
            if declarations != 1:
                lint.fail(
                    path,
                    f"json_block[{block_index}] must declare exactly one of schema=<ref>, "
                    "fragment, or illustrative",
                )
                continue
            if schema_ref is None and (
                JSON_FENCE_EXPECT_ATTR_RE.search(meta)
                or JSON_FENCE_FIRST_ERROR_ATTR_RE.search(meta)
            ):
                lint.fail(
                    path,
                    f"json_block[{block_index}] fragment/illustrative fence MUST NOT carry "
                    "schema validation expectations",
                )



def check_markdown_full_object_example(lint: Lint, path: Path, block_index: int, data: Any) -> None:
    if not isinstance(data, dict):
        return

    schema_ref = FULL_MARKDOWN_EXAMPLE_SCHEMAS.get(lint.rel(path), {}).get(block_index)
    if not schema_ref:
        return

    missing = [field for field in required_fields_from_schema(lint, schema_ref) if field not in data]
    if missing:
        lint.fail(
            path,
            f"json_block[{block_index}] full object example for {schema_ref} missing required field(s): "
            + ", ".join(missing),
        )

    if schema_ref != "schemas/event-envelope.schema.json":
        return

    proofs = data.get("proofs")
    if not isinstance(proofs, list) or not proofs:
        lint.fail(path, f"json_block[{block_index}] proof-bearing object must include non-empty proofs[]")
        return

    proof_required: list[str] = []
    event_schema = load_json(lint, ARTIFACTS / "schemas/event-envelope.schema.json")
    if isinstance(event_schema, dict):
        proof_def_name = "event_proof" if schema_ref == "schemas/event-envelope.schema.json" else "proof"
        proof_schema = event_schema.get("$defs", {}).get(proof_def_name, {})
        required = proof_schema.get("required", []) if isinstance(proof_schema, dict) else []
        proof_required = [field for field in required if isinstance(field, str)]

    for proof_index, proof in enumerate(proofs):
        if not isinstance(proof, dict):
            lint.fail(path, f"json_block[{block_index}].proofs[{proof_index}] must be an object")
            continue
        missing_proof = [field for field in proof_required if field not in proof]
        if missing_proof:
            lint.fail(
                path,
                f"json_block[{block_index}].proofs[{proof_index}] missing required field(s): "
                + ", ".join(missing_proof),
            )



def check_markdown_examples(lint: Lint, known: dict[str, set[str]]) -> None:
    for path in markdown_files():
        text = path.read_text(encoding="utf-8")

        for schema_id in SCHEMA_ID_TOKEN_RE.findall(text):
            if schema_id not in known["schema_ids"]:
                lint.fail(path, f"markdown references unknown schema id: {schema_id}")
        for profile_id in PROFILE_ID_TOKEN_RE.findall(text):
            if profile_id not in known["profiles"]:
                lint.fail(path, f"markdown references unknown profile: {profile_id}")

        for prefix_match in TYPED_ID_PREFIX_TOKEN_RE.finditer(text):
            kind = prefix_match.group(1)
            if kind not in known["id_kinds"] and kind not in known["special_id_kinds"]:
                lint.fail(path, f"markdown references unregistered typed ID kind: ak:{kind}:")

        for match in TYPED_ID_TOKEN_RE.finditer(text):
            kind, rest = match.group(1), match.group(2)
            if is_placeholder_typed_id(rest):
                continue
            check_typed_id_token(lint, path, "markdown", kind, rest, known)

        for block_index, match in enumerate(JSON_FENCE_RE.finditer(text), start=1):
            block = match.group("body")
            meta = match.group("meta")
            schema_ref = schema_ref_from_fence_meta(meta)
            try:
                data = parse_json_text(block)
            except Exception as exc:
                lint.fail(path, f"json_block[{block_index}] invalid canonical JSON: {exc}")
                continue
            example_negative = False
            if schema_ref:
                expect_valid = expect_valid_from_fence_meta(meta)
                example_negative = not expect_valid
                first_expected_error = first_expected_error_from_fence_meta(meta)
                if expect_valid and first_expected_error is not None:
                    lint.fail(path, f"json_block[{block_index}] first_error is only valid with expect=invalid")
                if not expect_valid and not first_expected_error:
                    lint.fail(path, f"json_block[{block_index}] expect=invalid requires first_error metadata")
                check_json_instance_against_schema(
                    lint,
                    path,
                    f"json_block[{block_index}] declared schema example",
                    schema_ref,
                    data,
                    expect_valid,
                    first_expected_error,
                )
            check_markdown_full_object_example(lint, path, block_index, data)
            check_event_ref_invariants_in_value(lint, path, f"json_block[{block_index}]", data)
            check_event_envelope_candidates(
                lint,
                path,
                data,
                known["event_kinds"],
                label=f"json_block[{block_index}]",
                negative_context=example_negative,
            )
            for json_path, value, key in walk_json(data):
                check_markdown_json_value(lint, path, f"json_block[{block_index}]{json_path[1:]}", value, key, known)


def release_readiness_counts(known: dict[str, set[str]], profile_data: dict) -> dict[str, int]:
    profile_requirements_count = len(profile_data.get("profile_requirements", []))
    profile_sets = profile_data.get("profile_sets", {})
    profile_tiers_count = (
        sum(1 for value in profile_sets.values() if isinstance(value, list))
        if isinstance(profile_sets, dict)
        else 0
    )

    return {
        "Event kind（active）": len(known["active_event_kinds"]),
        "Schema": len(known["schema_ids"]),
        "Typed ID kind": len(known["id_kinds"]),
        "Service operation": len(known["operation_ids"]),
        "Claimable conformance profile": len(known["claimable_profiles"]),
        "Profile id references": len(known["profiles"]),
        "profile_requirements": profile_requirements_count,
        "profile_sets": profile_tiers_count,
    }

def render_release_readiness_counts(text: str, expected: dict[str, int]) -> str:
    """Update the numeric slots without allowing missing or duplicate rows."""
    for label, count in expected.items():
        if label in {"profile_requirements", "profile_sets"}:
            pattern = rf"(`{label}`\s*(?:block|blocks|分组)?\s*[（(])\d+([）)])"
            text, matches = re.subn(pattern, lambda m: f"{m[1]}{count}{m[2]}", text)
        else:
            pattern = rf"^(\|\s*{re.escape(label)}\s*\|\s*)\d+(\s*\|)"
            text, matches = re.subn(pattern, lambda m: f"{m[1]}{count}{m[2]}", text, flags=re.MULTILINE)
        if matches != 1:
            raise ValueError(f"expected exactly one release-readiness count for {label!r}, found {matches}")
    return text


def check_release_readiness_counts(lint: Lint, known: dict[str, set[str]]) -> None:
    path = SPEC_ROOT / "zh" / "overview" / "release-readiness.md"
    text = read_text(path)
    profile_data = load_json(lint, ARTIFACTS / "profiles" / "conformance-profiles.json") or {}
    try:
        expected = render_release_readiness_counts(text, release_readiness_counts(known, profile_data))
    except ValueError as exc:
        lint.fail(path, str(exc))
    else:
        if text != expected:
            lint.fail(path, "release-readiness count drift; run tools/artifact_pipeline.py generate")


def check_cross_doc_anchors(lint: Lint) -> None:
    """T4-4: cross-doc anchor check.

    Every markdown link `(./foo.md#anchor)` must resolve to a real header in
    foo.md, slugified the same way GitHub-flavored renderers do. Prevents
    silent rot when sections are renamed.
    """
    # Build slug index for every markdown file.
    slug_re = HEADING_RE
    slugify = markdown_heading_slug

    file_slugs: dict[Path, set[str]] = {}
    for path in markdown_files():
        text = path.read_text(encoding="utf-8")
        slugs: set[str] = set()
        for match in slug_re.finditer(text):
            slugs.add(slugify(match.group(2)))
        file_slugs[path.resolve()] = slugs

    link_re = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)\)")
    for path in markdown_files():
        text = path.read_text(encoding="utf-8")
        for match in link_re.finditer(text):
            href = match.group(1)
            if href.startswith(("http://", "https://", "mailto:")):
                continue
            if "#" not in href:
                continue
            target_path, _, anchor = href.partition("#")
            if not anchor:
                continue
            if target_path == "":
                # Same-file anchor; check this file's own slugs.
                target_resolved = path.resolve()
            else:
                target_resolved = (path.parent / target_path).resolve()
            slugs = file_slugs.get(target_resolved)
            if slugs is None:
                # Target file not in spec tree (e.g. external schema JSON);
                # leave for check_markdown_links to validate file existence.
                continue
            if anchor not in slugs:
                # Try also without leading section number (e.g. "3.4-target"
                # vs "target"). Skip noisy false positives by only failing
                # when no slug fuzzy-matches.
                normalized = anchor.lower()
                if any(normalized in s or s in normalized for s in slugs):
                    continue
                lint.fail(path, f"broken anchor in cross-doc link: {href!r}")



def _parse_frontmatter_block(text: str) -> tuple[dict[str, Any] | None, str]:
    """Return (frontmatter dict or None, body-after-frontmatter)."""
    match = _FRONTMATTER_BLOCK_RE.match(text)
    if not match:
        return None, text
    body = text[match.end():]
    if yaml is None:
        return {}, body
    try:
        data = yaml.safe_load(match.group(1)) or {}
    except Exception:
        return {}, body
    return (data if isinstance(data, dict) else {}), body



def _strip_code_for_keyword_scan(body: str) -> tuple[str, list[str]]:
    """Drop fenced code blocks and inline code; keep heading lines separately."""
    kept: list[str] = []
    heading_lines: list[str] = []
    in_code = False
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        if _NORMATIVE_HEADING_RE.match(line):
            heading_lines.append(line.strip())
        kept.append(re.sub(r"`[^`]*`", "", line))
    return "\n".join(kept), heading_lines



def check_non_normative_frontmatter(lint: Lint) -> None:
    """C-BET-04: guard `normative: false` prose against undeclared requirements.

    Scans every ``spec/v1/zh/**/*.md`` and ``*.mdx`` file's frontmatter. A file
    that declares ``normative: false`` but contains RFC 2119 keywords
    (MUST / MUST NOT / SHOULD / SHOULD NOT, outside code spans) or a heading that
    declares a ``normative`` subsection MUST appear on the waiver list
    (``NON_NORMATIVE_KEYWORD_WAIVERS``) or it is an error. Files missing the
    required spec frontmatter metadata are also errors.

    The waiver mechanism keeps this gate green on the current tree (the known
    C-CON-01 finding on spec-map.md plus the informative guides and the OpenAPI
    view) while still catching *new* non-normative files that drift into carrying
    unscoped normative language.
    """
    zh_root = SPEC_ROOT / "zh"
    if not zh_root.exists():
        return
    files = sorted(set(zh_root.rglob("*.md")) | set(zh_root.rglob("*.mdx")))
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except Exception:
            continue
        rel = lint.rel(path)
        fm, body = _parse_frontmatter_block(text)

        if fm is None:
            lint.fail(path, "C-BET-04: missing frontmatter (spec metadata required)")
            continue

        missing = C_BET_04_REQUIRED_FRONTMATTER - set(fm.keys())
        for key in sorted(missing):
            lint.fail(path, f"C-BET-04: frontmatter missing required field '{key}'")

        # `normative` must be present and boolean-typed.
        normative_value = fm.get("normative")
        if "normative" in fm and not isinstance(normative_value, bool):
            lint.fail(
                path,
                f"C-BET-04: frontmatter 'normative' must be a boolean, got {normative_value!r}",
            )

        if normative_value is not False:
            continue

        scrubbed, heading_lines = _strip_code_for_keyword_scan(body)
        keywords = sorted(set(_NORMATIVE_KEYWORD_RE.findall(scrubbed)))
        if not keywords and not heading_lines:
            continue

        if rel in NON_NORMATIVE_KEYWORD_WAIVERS:
            continue

        detail_parts: list[str] = []
        if keywords:
            detail_parts.append(f"RFC 2119 keyword(s) {keywords}")
        if heading_lines:
            detail_parts.append(f"normative section heading(s) {heading_lines}")
        lint.fail(
            path,
            "C-BET-04: normative:false document contains "
            + " and ".join(detail_parts)
            + " -- scope the requirement to a normative doc or add an explicit "
            "waiver in NON_NORMATIVE_KEYWORD_WAIVERS.",
        )



_WHITESPACE_TOLERANT_TOKEN_CACHE: dict[str, Any] = {}


def whitespace_tolerant_token_pattern(token: str) -> Any:
    """Compile a forbidden token so no line break can hide an occurrence of it.

    Both guarded surfaces wrap text at a column nobody chooses per word: zh
    prose is hard-wrapped, and a YAML single-quoted scalar folds a blank line
    into a real newline that survives into the parsed value. A plain substring
    test is therefore blind to any occurrence that happens to be split, and
    parsing the document first does not help because the newline is inside the
    parsed string. The pattern requires a whitespace run wherever the token
    itself has one and allows an optional whitespace run between every other
    pair of characters, so a break anywhere inside the token still matches.
    """
    pattern = _WHITESPACE_TOLERANT_TOKEN_CACHE.get(token)
    if pattern is None:
        pieces: list[str] = []
        for part in re.split(r"(\s+)", token):
            if not part:
                continue
            if part.isspace():
                pieces.append(r"\s+")
            else:
                pieces.append(r"\s*".join(re.escape(character) for character in part))
        pattern = re.compile("".join(pieces))
        _WHITESPACE_TOLERANT_TOKEN_CACHE[token] = pattern
    return pattern


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _describe_forbidden_match(token: str, matched: str) -> str:
    if matched == token:
        return repr(token)
    return f"{token!r} (as {matched!r})"


def _report_forbidden_token_occurrences(
    lint: Lint,
    path: Path,
    text: str,
    candidates: list[tuple[int, str]],
) -> None:
    """Report each matched offset once, in document order."""
    reported: set[int] = set()
    for offset, message in sorted(candidates, key=lambda candidate: candidate[0]):
        if offset in reported:
            continue
        reported.add(offset)
        lint.fail(path, f"{message} at line {_line_number_at(text, offset)}")


def check_normative_prose_role_names(lint: Lint) -> None:
    """Keep normative prose bound to protocol roles rather than implementations."""
    zh_root = SPEC_ROOT / "zh"
    if not zh_root.exists():
        return
    forbidden = {
        "cotest::": "private runner module path",
        "cotest scanner": "implementation-specific scanner role",
        "flagon Directory": "implementation-specific Directory Service role",
    }
    files = sorted(set(zh_root.rglob("*.md")) | set(zh_root.rglob("*.mdx")))
    for path in files:
        text = path.read_text(encoding="utf-8")
        frontmatter, body = _parse_frontmatter_block(text)
        if not isinstance(frontmatter, dict) or frontmatter.get("normative") is not True:
            continue
        body_offset = len(text) - len(body)
        candidates: list[tuple[int, str]] = []
        for token, label in forbidden.items():
            for match in whitespace_tolerant_token_pattern(token).finditer(body):
                candidates.append(
                    (
                        body_offset + match.start(),
                        f"normative prose contains {label}: "
                        + _describe_forbidden_match(token, match.group(0)),
                    )
                )
        _report_forbidden_token_occurrences(lint, path, text, candidates)


def check_account_notification_prose_schema_alignment(lint: Lint) -> None:
    prose_path = SPEC_ROOT / "zh" / "sync" / "client-sync.md"
    schema_path = ARTIFACTS / "schemas" / "account-subscribe-frame.schema.json"
    prose = prose_path.read_text(encoding="utf-8")
    schema = load_json(lint, schema_path)
    if not isinstance(schema, dict):
        return
    notification_delta = schema.get("$defs", {}).get("notification_delta", {})
    required = notification_delta.get("required", [])
    properties = notification_delta.get("properties", {})
    if set(required) != {"id", "action"} or set(properties) != {"id", "action", "data"}:
        lint.fail(schema_path, "notification_delta must contain id, action and optional data")
    id_pattern = properties.get("id", {}).get("pattern", "")
    if not id_pattern.startswith("^ak:notification_projection:"):
        lint.fail(schema_path, "notification_delta must use the source Event projection identity")
    canonical_shape = "{id, action, data?}"
    if canonical_shape not in prose:
        lint.fail(
            prose_path,
            "account notification normative prose must match the discriminator-free notification_delta",
        )


_ARTIFACT_PROSE_SECTION_REF_RE = re.compile(
    r"(?P<file>[A-Za-z0-9_./-]+\.mdx?)"
    r"|(?:\u00a7\s*|section\s+)(?P<section>\d+(?:\.\d+)*)"
)

_PROSE_NUMBERED_HEADING_RE = re.compile(
    r"^#{1,6}\s+(\d+(?:\.\d+)*)(?:[.\uff0e]\s+|\s+|$)"
)


def _prose_numbered_sections(path: Path, cache: dict[Path, set[str]]) -> set[str]:
    resolved = path.resolve()
    cached = cache.get(resolved)
    if cached is not None:
        return cached
    sections: set[str] = set()
    try:
        lines = resolved.read_text(encoding="utf-8").splitlines()
    except OSError:
        lines = []
    for line in lines:
        match = _PROSE_NUMBERED_HEADING_RE.match(line)
        if match:
            sections.add(match.group(1))
    cache[resolved] = sections
    return sections


def _resolve_prose_citation_target(name: str) -> Path | None:
    """Artifact citations name a prose page relative to spec/v1 or spec/v1/zh."""
    for candidate in (SPEC_ROOT / name, SPEC_ROOT / "zh" / name):
        if candidate.is_file():
            return candidate
    return None


def _artifact_json_strings(value: Any, pointer: str = ""):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _artifact_json_strings(item, f"{pointer}/{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _artifact_json_strings(item, f"{pointer}/{index}")
    elif isinstance(value, str):
        yield pointer, value


def _artifact_prose_section_citations(text: str):
    """Yield (prose file name, section number) for every citation in one string.

    A bare ``§N`` / ``section N`` inherits the last file named earlier in the
    same string, which is how a reader resolves it; a string that names no file
    yields nothing.
    """
    current: str | None = None
    for match in _ARTIFACT_PROSE_SECTION_REF_RE.finditer(text):
        named = match.group("file")
        if named is not None:
            current = named
            continue
        if current is not None:
            yield current, match.group("section")


_MARKDOWN_LINK_RE = re.compile(r"\[[^\]]*\]\([^)]*\)")

_PLAIN_PROSE_SECTION_REF_RE = re.compile(
    r"(?<![/\w.-])(?P<file>[a-z][a-z0-9-]{2,})\s*§\s*(?P<section>\d+(?:\.\d+)*)"
)


def _prose_page_index() -> dict[str, list[Path]]:
    """Map each prose page's suffix-less name to the files that carry it.

    Prose cites sibling pages by bare name (``conformance-vectors §1.11``),
    never by path, so the name has to resolve across the whole tree. A name two
    files answer to is not resolvable by a reader either, and is reported.
    """
    index: dict[str, list[Path]] = {}
    for path in sorted((SPEC_ROOT / "zh").rglob("*.md")):
        index.setdefault(path.stem, []).append(path)
    return index


def check_prose_plain_text_section_refs(lint: Lint) -> None:
    """Every bare ``<page> §N`` in the prose must name a real section.

    LK001 reads markdown links only, and check_artifact_prose_section_refs reads
    canonical artifacts only. Between them sits the shape the conformance-profiles
    SDK table used for its whole source-of-truth column: a plain-text citation of a
    sibling page's section, checked by nothing. Markdown links are stripped first
    so a broken link is one finding from LK001, not two.
    """
    pages = _prose_page_index()
    section_cache: dict[Path, set[str]] = {}
    for path in sorted((SPEC_ROOT / "zh").rglob("*.md")):
        stripped = _MARKDOWN_LINK_RE.sub("", path.read_text(encoding="utf-8"))
        seen: set[tuple[str, str]] = set()
        for match in _PLAIN_PROSE_SECTION_REF_RE.finditer(stripped):
            name, section = match.group("file"), match.group("section")
            targets = pages.get(name)
            if not targets:
                continue  # not a page name; ordinary prose that happens to precede a §
            key = (name, section)
            if key in seen:
                continue
            seen.add(key)
            if len(targets) > 1:
                where = ", ".join(t.relative_to(SPEC_ROOT).as_posix() for t in targets)
                lint.fail(path, f"cites {name} §{section}, but that name resolves to {where}")
                continue
            target = targets[0]
            if section in _prose_numbered_sections(target, section_cache):
                continue
            target_rel = target.relative_to(SPEC_ROOT).as_posix()
            lint.fail(
                path,
                f"cites {name} §{section}, "
                f"which is not a section heading in {target_rel}",
            )


_MARKDOWN_LINK_PARTS_RE = re.compile(r"\[(?P<text>[^\]]*)\]\((?P<href>[^)]*)\)")
_LINK_TEXT_SECTION_RE = re.compile(r"\u00a7\s*(?P<section>\d+(?:\.\d+)*)")
_LINK_TEXT_PAGE_RE = re.compile(r"(?P<name>[a-z][a-z0-9-]{2,})\.md")


def check_prose_markdown_link_section_refs(lint: Lint) -> None:
    """Every ``[`page.md` \u00a7N](./page.md)`` must name a section that exists.

    This is the third citation shape, a common source of stale references: the
    plain-text gate strips markdown links whole, so the \u00a7N inside a link's
    text was read by nothing, and LK001 checks only the href. Seven pages cited
    `federation.md` \u00a73.2 for a covered set and a window that section had not
    carried for years. The link text also has to name the page the href points
    at, because a text naming another page is how a citation keeps reading true
    after its target moved.
    """
    section_cache: dict[Path, set[str]] = {}
    for path in sorted((SPEC_ROOT / "zh").rglob("*.md")):
        seen: set[tuple[str, str]] = set()
        for match in _MARKDOWN_LINK_PARTS_RE.finditer(path.read_text(encoding="utf-8")):
            text, href = match.group("text"), match.group("href").strip()
            sections = [hit.group("section") for hit in _LINK_TEXT_SECTION_RE.finditer(text)]
            named = [hit.group("name") for hit in _LINK_TEXT_PAGE_RE.finditer(text)]
            if not sections and not named:
                continue
            file_part = href.split("#", 1)[0]
            if not file_part.endswith(".md"):
                continue
            target = (path.parent / file_part).resolve()
            try:
                target.relative_to((SPEC_ROOT / "zh").resolve())
            except ValueError:
                continue
            if not target.is_file():
                continue  # file existence is LK001's finding, not a second one
            if named and target.stem not in named:
                lint.fail(
                    path,
                    f"link text names {named[0]}.md but the link points at "
                    f"{target.relative_to(SPEC_ROOT).as_posix()}",
                )
                continue
            headings = _prose_numbered_sections(target, section_cache)
            target_rel = target.relative_to(SPEC_ROOT).as_posix()
            for section in sections:
                key = (target_rel, section)
                if key in seen or section in headings:
                    continue
                seen.add(key)
                lint.fail(
                    path,
                    f"cites {target.stem} \u00a7{section}, "
                    f"which is not a section heading in {target_rel}",
                )


def check_artifact_prose_section_refs(lint: Lint) -> None:
    """Every `<file>.md §N` a canonical artifact cites must name a real section.

    Artifact ``description`` / ``$comment`` / ``notes`` prose is plain text, so
    the markdown-link section check (LK001) never reads it: the same assertion is
    blocked in prose and waved through in a canonical artifact. This closes the
    artifact-to-prose direction. Generated views are skipped so that one stale
    citation in contract-registry.json is one finding, not four.
    """

    section_cache: dict[Path, set[str]] = {}
    for path in raw_artifact_files():
        if path.suffix != ".json":
            continue
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if registry_source_role(path) == "generated":
            continue  # generated view; attribute to its source of truth instead
        for pointer, text in _artifact_json_strings(document):
            for name, section in _artifact_prose_section_citations(text):
                target = _resolve_prose_citation_target(name)
                if target is None:
                    continue  # file existence is check_text_reference_targets
                if section in _prose_numbered_sections(target, section_cache):
                    continue
                target_rel = target.relative_to(SPEC_ROOT).as_posix()
                lint.fail(
                    path,
                    f"{pointer or '/'}: cites {name} \u00a7{section}, "
                    f"which is not a section heading in {target_rel}",
                )


RESOLVER_POLICY_SECTION_HEADING = "### 4.1 Resolver Policy"
RESOLVER_POLICY_HUMAN_ANCHOR_SENTENCE = "human anchor 当前"
RESOLVER_POLICY_ADMISSION_KEY = "human_anchor_admission"
RESOLVER_POLICY_ADMISSION_VALUE = "unsupported_did_method"
RESOLVER_POLICY_FORBIDDEN_POLICY_KEYS = (
    "account_registration",
    "principal_control_realm",
    "long_lived_principal",
    "did_root_recovery",
    "relocation",
)


def _adapter_satisfies_role(adapter: dict, requirement: Any) -> bool:
    """Apply one role_requirements row to one adapter row.

    Same evaluation as the registry-derived allowlists in
    ``check_did_and_device_constraints``; registry shape failures are reported
    there, so this helper only decides eligibility.
    """
    if not isinstance(requirement, dict):
        return False
    required = requirement.get("required_adapter_properties")
    if not isinstance(required, dict) or not required:
        return False
    if any(adapter.get(field) != expected for field, expected in required.items()):
        return False
    for condition in requirement.get("conditional_adapter_properties", []) or []:
        if not isinstance(condition, dict):
            return False
        when = condition.get("when")
        require = condition.get("require")
        if not isinstance(when, dict) or not isinstance(require, dict):
            return False
        if all(adapter.get(field) == expected for field, expected in when.items()) and any(
            adapter.get(field) != expected for field, expected in require.items()
        ):
            return False
    return True


def check_resolver_policy_matches_did_method_adapter_registry(lint: Lint) -> None:
    """The section 4.1 resolver-policy example must restate the adapter registry.

    ``identity-did.md`` section 4.1 already requires every role method set to be
    derived from ``did-method-adapter-registry.json`` ``role_requirements``. Its
    own example used a private role vocabulary instead
    (``human_anchor_immutable``, ``service_no_history``, ``interop_principal``)
    and granted ``did:key`` both ``account_registration`` and
    ``principal_control_realm`` as ``allow_for_human_anchor`` while the registry
    carries ``human_principal_anchor=false`` for that adapter and section 10
    requires an ``unsupported_did_method`` fail-closed. The example also used the
    one key the bullet above it names as forbidden (``long_lived_principal``).
    Nothing aligned the two, so the example drifted for as long as it took
    someone to read both.

    This gate pins the example to the registry: role tokens are
    ``role_requirements`` keys, each method declares exactly the roles its active
    adapter properties satisfy, a non-anchor method carries the single
    ``human_anchor_admission`` entry and no synonym of it, a method with no
    active adapter row declares no role at all, and the prose sentence naming the
    current human anchor methods counts the same set the registry does.
    """
    path = SPEC_ROOT / "zh" / "identity" / "identity-did.md"
    registry_path = ARTIFACTS / "registry" / "contract-registry.json"
    text = read_text(path)
    registry = (load_json(lint, registry_path) or {}).get("did_method_adapter_registry", {})
    if not text or not isinstance(registry, dict):
        return

    role_requirements = registry.get("role_requirements")
    adapters = registry.get("adapters")
    if not isinstance(role_requirements, dict) or not isinstance(adapters, list):
        return  # shape is owned by check_did_method_adapter_evidence_kind_routing
    active = {
        adapter["method"]: adapter
        for adapter in adapters
        if isinstance(adapter, dict)
        and adapter.get("status") == "active"
        and isinstance(adapter.get("method"), str)
    }
    if not active:
        lint.fail(registry_path, "no active adapter row to derive resolver policy roles from")
        return

    eligible_roles = {
        method: sorted(
            role
            for role, requirement in role_requirements.items()
            if _adapter_satisfies_role(adapter, requirement)
        )
        for method, adapter in active.items()
    }
    human_anchor_methods = sorted(
        method
        for method, adapter in active.items()
        if adapter.get("human_principal_anchor") is True
    )

    start = text.find(RESOLVER_POLICY_SECTION_HEADING)
    if start < 0:
        lint.fail(path, f"missing heading {RESOLVER_POLICY_SECTION_HEADING!r}")
        return
    end = text.find("\n### ", start + len(RESOLVER_POLICY_SECTION_HEADING))
    section = text[start:] if end < 0 else text[start:end]
    section_line = text.count("\n", 0, start) + 1

    anchor_lines = [
        line
        for line in section.splitlines()
        if RESOLVER_POLICY_HUMAN_ANCHOR_SENTENCE in line
    ]
    if len(anchor_lines) != 1:
        lint.fail(
            path,
            "section 4.1 must state the current human anchor method set exactly once "
            f"('{RESOLVER_POLICY_HUMAN_ANCHOR_SENTENCE}...'); found {len(anchor_lines)}",
        )
    else:
        named = sorted(set(re.findall(r"`(did:[a-z0-9]+)`", anchor_lines[0])))
        if named != human_anchor_methods:
            lint.fail(
                path,
                f"section 4.1 names human anchor methods {named} but the registry derives "
                f"{human_anchor_methods}",
            )

    checked_methods = 0
    for match in JSON_FENCE_RE.finditer(section):
        try:
            block = json.loads(match.group("body"))
        except Exception:
            continue
        if not isinstance(block, dict):
            continue
        line_no = section_line + section.count("\n", 0, match.start())
        where = f"section 4.1 json block at line {line_no}"

        policy = block.get("method_policy")
        if isinstance(policy, dict):
            allowed = block.get("allowed_methods")
            if allowed is not None:
                if sorted(allowed) != sorted(active):
                    lint.fail(
                        path,
                        f"{where}: allowed_methods {sorted(allowed)} must be the active adapter "
                        f"method set {sorted(active)}",
                    )
                if sorted(policy) != sorted(allowed):
                    lint.fail(
                        path,
                        f"{where}: method_policy keys {sorted(policy)} must cover exactly "
                        f"allowed_methods {sorted(allowed)}",
                    )
            default_method = block.get("default_principal_method")
            if default_method is not None and [default_method] != human_anchor_methods:
                lint.fail(
                    path,
                    f"{where}: default_principal_method {default_method!r} must be the sole "
                    f"registry-derived human anchor method {human_anchor_methods}",
                )
        elif block and all(isinstance(key, str) and key.startswith("did:") for key in block):
            policy = block
        else:
            continue

        for method, entry in policy.items():
            if not isinstance(entry, dict):
                lint.fail(path, f"{where}: method_policy.{method} must be an object")
                continue
            checked_methods += 1
            roles = entry.get("role")
            if not isinstance(roles, list):
                lint.fail(path, f"{where}: {method}.role must be an array")
                continue
            adapter = active.get(method)
            if adapter is None:
                if roles:
                    lint.fail(
                        path,
                        f"{where}: {method} has no active adapter row, so role must be [] "
                        f"rather than {roles}",
                    )
                if RESOLVER_POLICY_ADMISSION_KEY in entry:
                    lint.fail(
                        path,
                        f"{where}: {method} has no active adapter row, so it has no "
                        f"{RESOLVER_POLICY_ADMISSION_KEY} branch either",
                    )
            else:
                unknown = [role for role in roles if role not in role_requirements]
                if unknown:
                    lint.fail(
                        path,
                        f"{where}: {method}.role carries {unknown}, which are not "
                        "did-method-adapter-registry.json role_requirements keys "
                        f"{sorted(role_requirements)}",
                    )
                elif sorted(roles) != eligible_roles[method]:
                    lint.fail(
                        path,
                        f"{where}: {method}.role is {sorted(roles)} but its adapter properties "
                        f"satisfy exactly {eligible_roles[method]}",
                    )
                admission = entry.get(RESOLVER_POLICY_ADMISSION_KEY)
                if adapter.get("human_principal_anchor") is True:
                    if admission is not None:
                        lint.fail(
                            path,
                            f"{where}: {method} is the human anchor method, so it must not carry "
                            f"{RESOLVER_POLICY_ADMISSION_KEY}",
                        )
                elif admission != RESOLVER_POLICY_ADMISSION_VALUE:
                    lint.fail(
                        path,
                        f"{where}: {method} carries human_principal_anchor=false, so "
                        f"{RESOLVER_POLICY_ADMISSION_KEY} must be "
                        f"{RESOLVER_POLICY_ADMISSION_VALUE!r}, not {admission!r}",
                    )
            forbidden = [key for key in RESOLVER_POLICY_FORBIDDEN_POLICY_KEYS if key in entry]
            if forbidden:
                lint.fail(
                    path,
                    f"{where}: {method} restates role admission through {forbidden}; the derived "
                    f"role array and {RESOLVER_POLICY_ADMISSION_KEY} are the only entries allowed "
                    "to carry it",
                )
            if method == "did:webvh":
                trusted = entry.get("trusted_witnesses")
                if not isinstance(trusted, list) or not trusted:
                    lint.fail(path, f"{where}: did:webvh.trusted_witnesses must be a non-empty did:key list")
                else:
                    from .fixtures import _ed25519_public_key_octets

                    for index, value in enumerate(trusted):
                        _, detail = _ed25519_public_key_octets(value)
                        if detail is not None:
                            lint.fail(
                                path,
                                f"{where}: did:webvh.trusted_witnesses[{index}] is not a "
                                f"decodable Ed25519 did:key: {detail}",
                            )

    if checked_methods == 0:
        lint.fail(path, "section 4.1 carries no resolver-policy method_policy example to check")


# --- Consolidated from prose_field_tables.py ---
"""Normative prose field tables must name exactly what the schema object declares.

A normative field table in `spec/v1/zh` and the schema object it documents are
two spellings of one contract, and nothing compared them. The failure mode is
not hypothetical: `member_roster_entry` was renamed in
`account-subscribe-frame.schema.json` while `sync/client-sync.md` kept the old
row, so one implementation read the prose name and one read the schema name and
both passed their own tests. The schema descriptions of the same object kept the
old name too, which is why the drift stayed invisible for a month.

This gate closes both halves for every registered binding:

* the table rows and the schema properties MUST carry the same names in the same
  order, so a rename, an addition or a removal on either side is a lint error;
* every field name mentioned inside that object's own descriptions MUST either be
  declared by the object or be listed in `external_field_mentions`, and an
  allowlist entry nothing mentions fails too, because a stale allowlist is how a
  whitelist stops describing what it guards.

Field order follows the schema: `check_field_order` already gates the schema side
against `models/common-fields.md` §3, so the schema object is the ordered form
the prose table has to mirror.
"""


from .core import ARTIFACTS, Any, Lint, Path, ROOT, SPEC_ROOT, TOOLS_ROOT, load_contract_json as load_json, re
from .schema_members import explicit_properties, locate

REGISTRY_PATH = ROOT / "tools/data/registries/prose-field-table-registry.json"
OPERATION_NOTE_EXEMPTIONS_PATH = ROOT / "tools/data/exemptions/operation-note-field-exemptions.json"
OPERATION_REGISTRY_PATH = ARTIFACTS / "registry" / "operation-registry.json"

SCHEMAS = ARTIFACTS / "schemas"

TABLE_ROW = re.compile(r"^\|(?P<body>.+)\|\s*$")

TABLE_DIVIDER = re.compile(r"^\|[\s:|-]+\|\s*$")

FIELD_CELL = re.compile(r"^`(?P<name>[a-z][a-z0-9_]*)(?:\[\])?`$")

FIELD_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_.])([a-z][a-z0-9]*(?:_[a-z0-9]+)+)(?![A-Za-z0-9_]|\.[a-z])"
)

MIN_TABLE_ROWS = 2


def _resolve_pointer(document: Any, fragment: str) -> Any:
    node = document
    for raw in fragment.lstrip("#").split("/"):
        if not raw:
            continue
        segment = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and segment in node:
            node = node[segment]
        elif isinstance(node, list) and segment.isdigit() and int(segment) < len(node):
            node = node[int(segment)]
        else:
            return None
    return node


def field_tables(text: str, *, minimum: int = MIN_TABLE_ROWS) -> list[tuple[int, list[str]]]:
    """Every markdown table whose first column is only backticked field names."""
    tables: list[tuple[int, list[str]]] = []
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        header = TABLE_ROW.match(lines[index])
        if header and index + 1 < len(lines) and TABLE_DIVIDER.match(lines[index + 1]):
            cursor = index + 2
            names: list[str] = []
            complete = True
            while cursor < len(lines) and TABLE_ROW.match(lines[cursor]):
                cell = lines[cursor].split("|")[1].strip()
                match = FIELD_CELL.match(cell)
                if match is None:
                    complete = False
                names.append(match.group("name") if match else "")
                cursor += 1
            if complete and len(names) >= minimum:
                tables.append((index + 1, names))
            index = cursor
        else:
            index += 1
    return tables


def locate_tables(
    text: str, wanted: list[list[str]]
) -> list[tuple[int, list[str]] | None]:
    """Assign one table per requested property list, exact matches first.

    A document often carries several field tables whose property sets nest
    (request body, outcome, unregister body). Overlap alone then hands two
    bindings the same table, so the exact sets are claimed first and only the
    drifted binding falls back to best overlap among what is left.
    """
    tables = field_tables(text, minimum=1 if any(len(row) == 1 for row in wanted) else MIN_TABLE_ROWS)
    claimed: set[int] = set()
    located: list[tuple[int, list[str]] | None] = [None] * len(wanted)
    for position, declared in enumerate(wanted):
        for index, (line_no, names) in enumerate(tables):
            if index not in claimed and names == declared:
                located[position] = (line_no, names)
                claimed.add(index)
                break
    for position, declared in enumerate(wanted):
        if located[position] is not None:
            continue
        target = set(declared)
        best_index = None
        best_score = 0
        for index, (_line_no, names) in enumerate(tables):
            if index in claimed:
                continue
            score = len(target & set(names))
            if score > best_score:
                best_index, best_score = index, score
        if best_index is None or best_score * 2 < len(target):
            continue
        claimed.add(best_index)
        located[position] = tables[best_index]
    return located


def _described_names(node: dict[str, Any]) -> set[str]:
    texts: list[str] = []
    if isinstance(node.get("description"), str):
        texts.append(node["description"])
    for subschema in (node.get("properties") or {}).values():
        if isinstance(subschema, dict) and isinstance(subschema.get("description"), str):
            texts.append(subschema["description"])
    found: set[str] = set()
    for text in texts:
        found.update(FIELD_TOKEN.findall(text))
    return found


def _property_vocabulary(documents: dict[str, Any]) -> set[str]:
    vocabulary: set[str] = set()

    def visit(node: Any) -> None:
        if isinstance(node, dict):
            properties = node.get("properties")
            if isinstance(properties, dict):
                vocabulary.update(name for name in properties if isinstance(name, str))
            for value in node.values():
                visit(value)
        elif isinstance(node, list):
            for value in node:
                visit(value)

    for document in documents.values():
        visit(document)
    return vocabulary


def operation_note_field_drift(
    operations: list[Any],
    documents: dict[str, Any],
    exemptions: dict[str, Any],
) -> list[str]:
    """Return closed-schema drift found in operation ``notes``.

    A field token that exists somewhere in the schema vocabulary must either
    belong to this operation's request/response schema closure or be declared
    as an intentional cross-object mention. Requiring the exemption inventory
    to match exactly makes stale exemptions fail as well.
    """
    vocabulary = _property_vocabulary(documents)
    operation_exemptions = exemptions.get("operations")
    if not isinstance(operation_exemptions, dict):
        return ["operation note field exemptions must declare an operations object"]

    errors: list[str] = []
    seen: set[str] = set()
    for operation in operations:
        if not isinstance(operation, dict) or not isinstance(operation.get("operation"), str):
            continue
        operation_id = operation["operation"]
        seen.add(operation_id)
        notes = operation.get("notes")
        if not isinstance(notes, str):
            notes = ""
        mentioned = set(FIELD_TOKEN.findall(notes)) & vocabulary
        declared: set[str] = set()
        for key in ("request_schema_ref", "response_schema_ref"):
            schema_ref = operation.get(key)
            if not isinstance(schema_ref, str):
                continue
            file_name, _fragment, node = locate(documents, schema_ref)
            pending = [(file_name, node)]
            visited: set[tuple[str, int]] = set()
            while pending:
                owner_file, current = pending.pop()
                marker = (owner_file, id(current))
                if marker in visited or not isinstance(current, dict):
                    continue
                visited.add(marker)
                properties = explicit_properties(documents, owner_file, current)
                declared.update(properties)
                pending.extend(properties.values())
                items = current.get("items")
                if isinstance(items, dict):
                    pending.append((owner_file, items))
        external = mentioned - declared
        if operation_id in operation_exemptions:
            entry = operation_exemptions[operation_id]
            if not isinstance(entry, dict) or set(entry) != {"fields", "rationale"}:
                errors.append(
                    f"{operation_id} exemption must be an object with exact keys ['fields', 'rationale']"
                )
                continue
            allowed = entry.get("fields")
            rationale = entry.get("rationale")
            if (
                not isinstance(allowed, list)
                or not allowed
                or any(not isinstance(name, str) or not name for name in allowed)
            ):
                errors.append(
                    f"{operation_id} exemption fields must be a non-empty string array"
                )
                continue
            if not isinstance(rationale, str) or len(rationale.strip()) < 20:
                errors.append(
                    f"{operation_id} exemption rationale must be a non-empty string (>= 20 chars)"
                )
                continue
            if allowed != sorted(set(allowed)):
                errors.append(f"{operation_id} exemptions must be sorted and unique")
                continue
        else:
            allowed = []
        for name in sorted(external - set(allowed)):
            errors.append(
                f"{operation_id} notes name `{name}`, which its request/response schemas do not declare"
            )
        for name in sorted(set(allowed) - external):
            errors.append(
                f"{operation_id} exempts `{name}`, but the notes make no such cross-object mention"
            )
    for operation_id in sorted(set(operation_exemptions) - seen):
        errors.append(f"operation note exemptions name unknown operation {operation_id}")
    return errors


def check_prose_field_tables(lint: Lint) -> None:
    registry = load_json(lint, REGISTRY_PATH)
    if not isinstance(registry, dict):
        return
    bindings = registry.get("bindings")
    if not isinstance(bindings, list):
        lint.fail(REGISTRY_PATH, "prose field table registry must declare a bindings array")
        return

    documents = {
        path.name: load_json(lint, path) for path in sorted(SCHEMAS.glob("*.schema.json"))
    }
    vocabulary = _property_vocabulary(documents)

    operation_registry = load_json(lint, OPERATION_REGISTRY_PATH)
    exemptions = load_json(lint, OPERATION_NOTE_EXEMPTIONS_PATH)
    operations = operation_registry.get("operations") if isinstance(operation_registry, dict) else None
    if not isinstance(operations, list):
        lint.fail(OPERATION_REGISTRY_PATH, "operation registry must declare an operations array")
    elif isinstance(exemptions, dict):
        if set(exemptions) != {"description", "operations"}:
            lint.fail(
                OPERATION_NOTE_EXEMPTIONS_PATH,
                "operation note field exemptions must contain only description and operations",
            )
        for error in operation_note_field_drift(operations, documents, exemptions):
            lint.fail(OPERATION_NOTE_EXEMPTIONS_PATH, error)

    seen: set[tuple[str, str]] = set()
    resolved: list[tuple[dict[str, Any], str, str, list[str]]] = []
    for binding in bindings:
        if not isinstance(binding, dict):
            lint.fail(REGISTRY_PATH, "each prose field table binding must be an object")
            continue
        document_name = binding.get("document")
        schema_ref = binding.get("schema_ref")
        if not isinstance(document_name, str) or not isinstance(schema_ref, str):
            lint.fail(REGISTRY_PATH, "each binding must declare document and schema_ref strings")
            continue
        key = (document_name, schema_ref)
        if key in seen:
            lint.fail(REGISTRY_PATH, f"duplicate prose field table binding {schema_ref}")
            continue
        seen.add(key)

        file_name, _, fragment = schema_ref.partition("#")
        schema_document = documents.get(file_name)
        if schema_document is None:
            lint.fail(REGISTRY_PATH, f"binding names unknown schema document {file_name}")
            continue
        node = _resolve_pointer(schema_document, fragment)
        if not isinstance(node, dict) or not isinstance(node.get("properties"), dict):
            lint.fail(REGISTRY_PATH, f"binding {schema_ref} does not resolve to a schema object")
            continue
        declared = [name for name in node["properties"] if isinstance(name, str)]
        resolved.append((binding, document_name, schema_ref, declared))

        allowed = binding.get("external_field_mentions") or []
        if not isinstance(allowed, list):
            lint.fail(REGISTRY_PATH, f"{schema_ref} external_field_mentions must be an array")
            continue
        mentioned = _described_names(node)
        external = {name for name in mentioned if name in vocabulary and name not in declared}
        schema_path = SCHEMAS / file_name
        for name in sorted(external - set(allowed)):
            lint.fail(
                schema_path,
                f"{schema_ref} descriptions name `{name}`, which the object does not declare; "
                "register it as a cross-object mention or fix the stale field name",
            )
        for name in sorted(set(allowed) - external):
            lint.fail(
                REGISTRY_PATH,
                f"{schema_ref} allows external mention `{name}` that no description makes; "
                "an allowlist entry nothing exercises stops describing what it guards",
            )

    by_document: dict[str, list[tuple[str, list[str]]]] = {}
    for _binding, document_name, schema_ref, declared in resolved:
        by_document.setdefault(document_name, []).append((schema_ref, declared))

    claimed = set()
    requirements = {}
    for binding, document_name, schema_ref, _ in resolved:
        filename, fragment = schema_ref.split("#")
        node = _resolve_pointer(documents[filename], fragment)
        required = set(node.get("required", []))
        if binding.get("materialized_id"):
            required.add("id")
        if "required_branch" in binding:
            branch = _resolve_pointer(node, binding["required_branch"])
            if not isinstance(branch, dict) or not branch.get("required"):
                lint.fail(REGISTRY_PATH, f"missing required branch for {schema_ref}")
            else:
                required.update(branch["required"])
        requirements[document_name, schema_ref] = required

    for document_name, entries in sorted(by_document.items()):
        markdown_path = SPEC_ROOT.parent.parent / document_name
        if not markdown_path.is_file():
            markdown_path = Path(document_name)
        if not markdown_path.is_file():
            lint.fail(REGISTRY_PATH, f"binding names missing document {document_name}")
            continue
        text = markdown_path.read_text(encoding="utf-8")
        located = locate_tables(text, [declared for _ref, declared in entries])
        for (schema_ref, declared), table in zip(entries, located):
            if table is None:
                lint.fail(
                    markdown_path,
                    f"no field table here documents {schema_ref}; the binding is registered but "
                    "the table was renamed, split or removed",
                )
                continue
            line_no, names = table
            claimed.add((document_name, line_no))
            if names == declared:
                lines = text.splitlines()
                for column, title in enumerate(lines[line_no - 1].split("|")):
                    if title.strip() not in ("\u5fc5\u586b", "\u5fc5\u9700", "required"):
                        continue
                    for offset, name in enumerate(names):
                        cells = lines[line_no + 1 + offset].split("|")
                        label = cells[column].strip(" *") if column < len(cells) else ""
                        mandatory = label in ("yes", "required", "MUST", "materialized", "\u662f")
                        if not label or mandatory != (name in requirements[document_name, schema_ref]):
                            lint.fail(markdown_path, f"{schema_ref}: requiredness mismatch for {name}")
                continue
            for name in sorted(set(names) - set(declared)):
                lint.fail(
                    markdown_path,
                    f"line {line_no}: field table row `{name}` is not a property of {schema_ref}",
                )
            for name in sorted(set(declared) - set(names)):
                lint.fail(
                    markdown_path,
                    f"line {line_no}: {schema_ref} declares `{name}` but the field table omits it",
                )
            if set(names) == set(declared):
                lint.fail(
                    markdown_path,
                    f"line {line_no}: field table order {names} does not match the "
                    f"{schema_ref} property order {declared}",
                )

    concepts = list(registry.get("concept_tables", []))
    for path in sorted((SPEC_ROOT / "zh").rglob("*.md")):
        document = path.relative_to(SPEC_ROOT.parent.parent).as_posix()
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        for number, terms in field_tables(text, minimum=1):
            if (document, number) in claimed:
                continue
            heading = next((s for s in reversed(lines[:number]) if s.startswith("#")), "")
            match = next((item for item in concepts if item.get("document") == document
                          and item.get("heading") == heading and item.get("terms") == terms
                          and item.get("purpose")), None)
            if match is None:
                lint.fail(path, f"line {number}: unregistered field table {terms}")
            else:
                concepts.remove(match)
    for stale in concepts:
        lint.fail(REGISTRY_PATH, f"stale conceptual table: {stale}")


# --- Consolidated from section_identity.py ---
"""Section identity: numbered headings, slugs, fragments and pointer aliases.

A section number is an address other pages cite. Three things were never
checked, and all three were broken at once in `sync/service-http-binding.md`:

* the same number named two different sections (2.1, 2.2, 2.4, 2.4.1), so a
  bare section citation had two candidate targets and no reader or tool could
  tell which one carried the obligation;
* `#fragment` links were only checked as far as the *file* -- `check_markdown_links`
  drops the fragment -- so a link could point at a heading that does not exist,
  and several did;
* three pages ended in a "stable reference anchor" layer whose sections claimed
  to be mere signposts while actually carrying the only statement of live
  obligations. Citing such a layer as a normative source is citing a signpost.

These checks close all three. They deliberately do not judge whether a section
is "substantial enough" to be normative: the obligation is decided by what the
text says, not by its length. What is checked is that every number resolves to
exactly one section, every fragment resolves to a heading that exists, and a
section that declares itself a pure pointer really does nothing but point, at a
single reachable target that is not itself a pointer.
"""


import json
import re
from pathlib import Path

from .core import ARTIFACTS, Lint, ROOT, SPEC_ROOT, markdown_files, markdown_heading_slug, read_text

_LINE_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*\S)\s*$")
NUMBER_RE = re.compile(r"^(\d+(?:\.\d+)*)\.?\s")
FENCE_RE = re.compile(r"^\s*(```|~~~)")
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")

HTML_ANCHOR_RE = re.compile(
    r"<a\s[^>]*?\b(?:id|name)\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE
)

POINTER_MARKER = "引用别名（normative pointer）"

NORMATIVE_TITLE_INVENTORY_PATH = (
    ROOT / "tools" / "data/registries/normative-title-inventory.json"
)


def _headings(text: str) -> list[tuple[int, str]]:
    """Return (level, heading text) pairs, skipping fenced code blocks."""
    out: list[tuple[int, str]] = []
    fence: str | None = None
    for line in text.split("\n"):
        fence_match = FENCE_RE.match(line)
        if fence_match:
            token = fence_match.group(1)
            if fence is None:
                fence = token
            elif line.strip().startswith(fence):
                fence = None
            continue
        if fence is not None:
            continue
        match = _LINE_HEADING_RE.match(line)
        if match:
            out.append((len(match.group(1)), match.group(2)))
    return out


def _anchor_ids(text: str) -> set[str]:
    """Explicit HTML anchor ids, the third convention the spec really uses.

    A clause table cannot carry an ATX heading per row, so the SDK clause table
    gives each row an `<a id="...">`. Those fragments resolve in every renderer,
    so a check that only reads headings would call every one of them broken and
    no repair could ever clear it. Anchors inside fenced code blocks are samples,
    not targets, and are skipped like headings are.
    """
    out: set[str] = set()
    fence: str | None = None
    for line in text.split("\n"):
        fence_match = FENCE_RE.match(line)
        if fence_match:
            token = fence_match.group(1)
            if fence is None:
                fence = token
            elif line.strip().startswith(fence):
                fence = None
            continue
        if fence is not None:
            continue
        out.update(HTML_ANCHOR_RE.findall(line))
    return out


def _slugs(text: str) -> set[str]:
    """Every fragment the page really offers: heading slugs and HTML anchors."""
    return {
        markdown_heading_slug(heading) for _, heading in _headings(text)
    } | _anchor_ids(text)


def check_numbered_heading_identity(lint: Lint) -> None:
    """One number, one section; one slug, one section -- per page.

    A duplicate number makes every bare section citation of that page
    ambiguous, and a duplicate slug makes the second heading unaddressable by
    fragment because renderers resolve the first.
    """
    for path in markdown_files():
        numbers: dict[str, str] = {}
        slugs: dict[str, str] = {}
        for _, heading in _headings(read_text(path)):
            match = NUMBER_RE.match(heading)
            if match:
                number = match.group(1)
                if number in numbers:
                    lint.fail(
                        path,
                        f"section number {number} names two sections: "
                        f"{numbers[number]!r} and {heading!r}; a bare {number} "
                        "citation cannot resolve to one identity",
                    )
                else:
                    numbers[number] = heading
            slug = markdown_heading_slug(heading)
            if slug in slugs:
                lint.fail(
                    path,
                    f"heading slug #{slug} is produced by two headings: "
                    f"{slugs[slug]!r} and {heading!r}; the second is unreachable "
                    "by fragment",
                )
            else:
                slugs[slug] = heading


def _resolve_fragment(
    lint: Lint,
    source: Path,
    target: str,
    where: str,
    slug_cache: dict[Path, set[str]],
    report_path: Path | None = None,
) -> bool:
    """Resolve `target`'s fragment relative to `source`; report under `report_path`.

    Returns False when the fragment could not be resolved to a heading. The
    reporting path is separate because artifact rows name a
    prose anchor from somewhere else in the tree.
    """
    if SCHEME_RE.match(target) or "#" not in target:
        return True
    file_part, fragment = target.split("#", 1)
    if not fragment:
        return True
    resolved = (source.parent / file_part).resolve() if file_part else source.resolve()
    if resolved.suffix != ".md":
        return True
    if not resolved.is_file():
        lint.fail(
            report_path or source,
            f"{where} names {target!r}, whose file does not exist",
        )
        return False
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        return True
    if resolved not in slug_cache:
        slug_cache[resolved] = _slugs(resolved.read_text(encoding="utf-8"))
    if fragment not in slug_cache[resolved]:
        rel = resolved.relative_to(ROOT.resolve()).as_posix()
        lint.fail(
            report_path or source,
            f"{where} points at #{fragment} in {rel}, which has no such heading; "
            "a section number existing is not proof its fragment resolves",
        )
        return False
    return True


def check_markdown_fragment_targets(lint: Lint) -> None:
    """Every `#fragment` in a prose link must be a heading that exists.

    `check_markdown_links` stops at the file, so a link could name a heading
    that was renumbered or deleted and stay green forever.
    """
    slug_cache: dict[Path, set[str]] = {}
    for path in markdown_files():
        for target in LINK_RE.findall(read_text(path)):
            _resolve_fragment(lint, path, target, "markdown link", slug_cache)


LINKED_PAGE_SECTION_RE = re.compile(
    r"\[`(?P<label>[^`]+\.md)`\]\((?P<href>[^)\s]+)\)\s*§(?P<section>\d+(?:\.\d+)*)"
)

LABELLED_SECTION_RE = re.compile(
    r"\[`(?P<label>[^`]+\.md)`\s*§(?P<section>\d+(?:\.\d+)*)\]\((?P<href>[^)\s]+)\)"
)


def check_linked_page_section_refs(lint: Lint) -> None:
    """`[`page.md`](page.md) §N` must name a section that page really has.

    `check_prose_plain_text_section_refs` strips markdown links before it looks
    for citations, so in this very common shape the page name disappears with
    the link and the section number that follows is attributed to nothing. Fifty
    citations across the spec use it and none of them were ever resolved.

    The same disappearance happens when the number sits *inside* the label --
    ``[`page.md` §6.1.1](page.md)`` -- which is the shape 842 citations use.
    Both forms are resolved here. A bare `§N` further down the sentence, with
    no page of its own, still cannot be attributed to anything and is not
    claimed to be checked.
    """
    number_cache: dict[Path, set[str]] = {}
    for path in markdown_files():
        text = read_text(path)
        for pattern in (LINKED_PAGE_SECTION_RE, LABELLED_SECTION_RE):
            for match in pattern.finditer(text):
                href = match.group("href").split("#", 1)[0]
                if SCHEME_RE.match(href):
                    continue
                target = (path.parent / href).resolve()
                if target.suffix != ".md" or not target.is_file():
                    continue
                if target not in number_cache:
                    number_cache[target] = _numbers(
                        target.read_text(encoding="utf-8")
                    )
                section = match.group("section")
                if section not in number_cache[target]:
                    lint.fail(
                        path,
                        f"cites {match.group('label')} section {section}, which "
                        "that page does not have",
                    )


ARTIFACT_ANCHOR_RE = re.compile(r"zh/[^\s\"'`),]*?\.md#[^\s\"'`),]+")
BARE_NUMBER_RE = re.compile(r"^\d+(?:\.\d+)*\.?$")

def _numbers(text: str) -> set[str]:
    out: set[str] = set()
    for _, heading in _headings(text):
        match = NUMBER_RE.match(heading)
        if match:
            out.add(match.group(1))
    return out


def check_artifact_fragment_targets(lint: Lint) -> None:
    """The same rule for prose anchors carried inside canonical artifacts.

    Registry rows pin obligations to prose anchors (`source_anchor`, the
    `normative:` refs on operations, schemas and contracts). Those were never
    resolved against real headings, so a row could name a section that no
    longer exists -- or never did.

    Artifact anchors carry exactly one convention: a markdown fragment that a
    renderer can resolve -- a heading slug or an explicit `<a id>`. The bare
    dotted number form (`...md#4.1`) is retired: it named a section *number*,
    which no renderer resolves, so such an anchor was never a working link and
    could not be clicked through to the obligation it claimed to cite. Anchors
    written that way are reported here rather than silently resolved against the
    numbering table.
    """
    slug_cache: dict[Path, set[str]] = {}
    probe = SPEC_ROOT / "artifacts" / "_probe_"
    for path in sorted(ARTIFACTS.rglob("*.json")):
        try:
            text = path.read_text(encoding="utf-8")
        except Exception as exc:  # pragma: no cover - unreadable artifact
            lint.fail(path, f"unable to read artifact: {exc}")
            continue
        for raw in sorted(set(ARTIFACT_ANCHOR_RE.findall(text))):
            anchor = raw.split("zh/", 1)[1]
            fragment = anchor.split("#", 1)[1]
            if BARE_NUMBER_RE.match(fragment):
                lint.fail(
                    path,
                    f"artifact anchor {raw!r} uses the retired section-number "
                    "form; write the heading fragment the page really offers "
                    "so the citation resolves in a renderer",
                )
                continue
            _resolve_fragment(
                lint,
                probe,
                "../zh/" + anchor,
                f"artifact anchor {raw!r}",
                slug_cache,
                report_path=path,
            )


def _own_body(text: str, heading: str) -> str:
    """The section's own lines, stopping at the next heading of any level.

    A pointer block belongs to the section that declares it, not to its
    ancestors: `_section_body` includes subsections, so every parent of a
    pointer section would otherwise look like a pointer that "carries prose".
    """
    lines = text.split("\n")
    for index, line in enumerate(lines):
        match = _LINE_HEADING_RE.match(line)
        if match and match.group(2) == heading:
            body: list[str] = []
            for rest in lines[index + 1:]:
                if HEADING_RE.match(rest):
                    break
                body.append(rest)
            return "\n".join(body).strip()
    return ""


def _section_body(text: str, heading: str) -> str:
    lines = text.split("\n")
    for index, line in enumerate(lines):
        match = _LINE_HEADING_RE.match(line)
        if match and match.group(2) == heading:
            level = len(match.group(1))
            body: list[str] = []
            for rest in lines[index + 1:]:
                nxt = HEADING_RE.match(rest)
                if nxt and len(nxt.group(1)) <= level:
                    break
                body.append(rest)
            return "\n".join(body).strip()
    return ""


def check_normative_pointer_aliases(lint: Lint) -> None:
    """A section that declares itself a pure pointer must only point.

    The shape is constrained on purpose. A pointer section that also carries a
    free-standing clause is exactly the "signpost with a rule nailed to it" that
    made the old anchor layers citable as normative sources: readers cite the
    number, the obligation lives half here and half there, and neither copy is
    authoritative.
    """
    slug_cache: dict[Path, set[str]] = {}
    for path in markdown_files():
        text = read_text(path)
        for _, heading in _headings(text):
            body = _own_body(text, heading)
            if POINTER_MARKER not in body:
                continue
            stray = [
                line
                for line in body.split("\n")
                if line.strip() and not line.lstrip().startswith(">")
            ]
            if stray:
                lint.fail(
                    path,
                    f"section {heading!r} declares itself a normative pointer but "
                    f"also carries prose outside the pointer block: {stray[0].strip()!r}",
                )
                continue
            links = LINK_RE.findall(body)
            if len(links) != 1:
                lint.fail(
                    path,
                    f"section {heading!r} is a normative pointer with {len(links)} "
                    "link targets; it MUST name exactly one",
                )
                continue
            target = links[0]
            if "#" not in target:
                lint.fail(
                    path,
                    f"section {heading!r} points at {target!r} without a section "
                    "fragment; a pointer MUST name the exact section that carries "
                    "the obligation",
                )
                continue
            if not _resolve_fragment(
                lint, path, target, f"pointer {heading!r}", slug_cache
            ):
                continue
            file_part, fragment = target.split("#", 1)
            resolved = (
                (path.parent / file_part).resolve() if file_part else path.resolve()
            )
            target_text = resolved.read_text(encoding="utf-8")
            for _, target_heading in _headings(target_text):
                if markdown_heading_slug(target_heading) != fragment:
                    continue
                if POINTER_MARKER in _own_body(target_text, target_heading):
                    lint.fail(
                        path,
                        f"section {heading!r} points at {target_heading!r}, which "
                        "is itself a pointer; a pointer chain has no authoritative end",
                    )
                break


def collect_normative_title_inventory() -> list[dict[str, str]]:
    """Return the closed set of headings that explicitly mark themselves normative."""
    rows: list[dict[str, str]] = []
    zh_root = SPEC_ROOT / "zh"
    for path in sorted(markdown_files()):
        try:
            relative = path.relative_to(zh_root).as_posix()
        except ValueError:
            continue
        for _, heading in _headings(read_text(path)):
            if "（normative）" not in heading:
                continue
            rows.append(
                {
                    "page": relative,
                    "heading": heading,
                    "fragment": markdown_heading_slug(heading),
                }
            )
    return sorted(rows, key=lambda row: (row["page"], row["heading"]))


def check_normative_title_inventory(lint: Lint) -> None:
    """A normative heading cannot disappear or change identity without updating its ledger."""
    path = NORMATIVE_TITLE_INVENTORY_PATH
    if not path.is_file():
        lint.fail(path, "normative title inventory is missing")
        return
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        lint.fail(path, f"unable to parse normative title inventory: {exc}")
        return
    rows = document.get("titles")
    if not isinstance(rows, list) or not rows:
        lint.fail(path, "normative title inventory carries no titles")
        return
    expected_keys = {"page", "heading", "fragment"}
    normalized: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for index, row in enumerate(rows):
        label = f"titles[{index}]"
        if not isinstance(row, dict) or set(row) != expected_keys:
            lint.fail(path, f"{label} must contain exactly page/heading/fragment")
            continue
        if not all(isinstance(row[key], str) and row[key] for key in expected_keys):
            lint.fail(path, f"{label} values must be non-empty strings")
            continue
        key = (row["page"], row["heading"])
        if key in seen:
            lint.fail(path, f"duplicate normative title {row['page']} {row['heading']!r}")
            continue
        seen.add(key)
        if row["fragment"] != markdown_heading_slug(row["heading"]):
            lint.fail(path, f"{label}.fragment does not match its heading")
            continue
        normalized.append(row)
    current = collect_normative_title_inventory()
    if normalized != current:
        expected = {(row["page"], row["heading"]) for row in normalized}
        actual = {(row["page"], row["heading"]) for row in current}
        for page, heading in sorted(expected - actual):
            lint.fail(path, f"registered normative title disappeared: {page} {heading!r}")
        for page, heading in sorted(actual - expected):
            lint.fail(path, f"unregistered normative title appeared: {page} {heading!r}")
        if expected == actual:
            lint.fail(path, "normative title inventory order or fragments are not canonical")
