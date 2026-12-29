"""Artifact lint: consolidated declarative naming contracts and self-describing schema checks."""

from __future__ import annotations

import ast
import functools
import math
import posixpath
from urllib.parse import unquote, urldefrag, urljoin, urlsplit

from .core import (
    ARTIFACTS,
    CANONICAL_LEXEME_REGISTRY_PATH,
    HEADING_RE,
    JSON_FENCE_RE,
    NAMING_RULES_PATH,
    ROOT,
    SPEC_ROOT,
    STAGE_VALUES,
    UNFOLDED_PASCAL_ACRONYM_RE,
    WIRE_GUARD_FILES,
    Any,
    Lint,
    Path,
    all_json_files,
    json,
    load_json,
    load_yaml,
    markdown_files,
    markdown_heading_slug,
    markdown_section_body,
    parse_json_text,
    raw_artifact_files,
    re,
    read_text,
    resolve_json_pointer,
    schema_assertions,
    walk_json,
)
from .naming import (
    DEFAULT_FORBIDDEN_LEXEMES,
    DEFAULT_REJECTED_WRAPPER_WORDS,
    EXTERNAL_LITERAL_OBJECT_FIELDS,
    EXTERNAL_LITERAL_OBJECT_KEYWORD,
    FORBIDDEN_SYMBOLIC_LITERALS,
    PASCAL_CASE_RE,
    PREDICATES,
    SNAKE_CASE_RE,
    TYPED_ID_NAMESPACE_PREFIX,
    SchemaReferenceContext,
    enumerate_property_owners,
    enumerate_schema_nodes,
    enumerate_schema_properties,
    external_anchor_is_valid,
    external_literal_property_names,
    naive_property_occurrences,
    nc_artifact_001,
    nc_bool_001,
    nc_code_001,
    nc_count_001,
    nc_evidence_001,
    nc_fieldcase_001,
    nc_hash_001,
    nc_lexeme_001,
    nc_set_001,
    registry_metadata_key_errors,
    request_wrapper_violation,
    schema_shape_has_type,
    signer_key_alias,
    split_name_words,
    stacked_wrapper_words,
    terminal_excludes_typed_id_namespace,
    unregistered_snake_wrapper_word,
    unregistered_wrapper_word,
)
from .naming_index import SchemaIndex, schema_file
from .schema_members import _ref_target, load_schema_documents, walk_pointer
from .schemas import CONTENT_ADDRESSED_REF_MIRROR_REMOVALS

NAMING_SCHEMA_ANNOTATIONS = frozenset(
    {
        "x-arkret-name-role",
        "x-arkret-member-role",
        "x-arkret-value-ownership",
        "x-arkret-value-source",
        "x-arkret-slug-entity",
        "x-arkret-collection-role",
        "x-arkret-pagination",
        "x-arkret-identifier-category",
        "x-arkret-identifier-role",
        "x-arkret-evidence",
        "x-arkret-did-boundary",
    }
)

ALIAS_ANNOTATIONS = {
    "title",
    "description",
    "$comment",
    "examples",
    "default",
    "deprecated",
    "readOnly",
    "writeOnly",
}

NAMING_COVERAGE_MATRIX_PATH = ROOT / "tools/data/naming/naming-rule-coverage-matrix.json"
IDENTIFIER_CLASSIFICATION_PATH = ROOT / "tools/data/naming/identifier-classification-registry.json"
ROLE_SUFFIX_REGISTRY_PATH = ROOT / "tools/data/naming/identifier-role-suffix-registry.json"
COLLECTION_NAMING_REGISTRY_PATH = ROOT / "tools/data/naming/collection-naming-registry.json"
CLASSIFICATION_FIELD_REGISTRY_PATH = ROOT / "tools/data/naming/classification-field-registry.json"
NAMING_RULES_FILE = ROOT / "tools/data/naming/naming-convention-rules.json"
LOCK_PATH = ROOT / "tools/data/naming/local-derivations.json"
LOCAL_DERIVATIONS_PATH = LOCK_PATH
ID_KIND_REGISTRY_PATH = ARTIFACTS / "registry" / "id-kind-registry.json"
REGISTRY_DIR = ARTIFACTS / "registry"
COMMON_FIELDS_PATH = SPEC_ROOT / "zh" / "models" / "common-fields.md"
SCHEMA_DIR = ARTIFACTS / "schemas"
OPENAPI_PATH = ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"
PACKAGE_DIR = Path(__file__).resolve().parent

ENFORCEMENT_KINDS = frozenset(
    {"predicate", "registry_closure", "schema_type", "prose_only", "uncovered"}
)
COVERAGE_LEVELS = frozenset({"full", "partial"})
MECHANICAL_ENFORCEMENT_KINDS = frozenset({"predicate", "registry_closure", "schema_type"})

IDENTIFIER_CATEGORY_MARKER_RE = re.compile(r"identifier_category:\s*([a-z_]+)")
SECTION_HEADING_PREFIX = "^#{1,6}[ \t]+"
SECTION_HEADING_SUFFIX = "[ \t\u3000]"
EXAMPLE_HEADING_RE = re.compile(r"\u793a\u4f8b|\u4e3e\u4f8b|\bexamples?\b", re.I)

IDENTIFIER_NAME_SUFFIXES = ("_id", "_ids")
TYPED_ID_NAMESPACE_OWNER_CATEGORIES = frozenset(
    {"typed_object_id", "responsibility_identity_material"}
)
INLINE_IDENTIFIER_CATEGORIES = frozenset(
    {"external_system_identifier", "local_correlation_handle"}
)
ALLOWED_COLLECTION_ROLES = frozenset(
    {"ordered_path", "collective_relationship", "grammar_operator"}
)
ALLOWED_IDENTIFIER_ROLES = frozenset(
    {"polymorphic_reference", "key_selector", "discriminated_union_value", "endpoint_selector"}
)
ALLOWED_DID_BOUNDARY_CATEGORIES = frozenset(
    {
        "registration_or_binding",
        "resolution_or_did_document",
        "did_method_log_or_evidence",
        "external_vid_profile",
    }
)
DID_REF_TARGETS = frozenset({"did", "webvh_did", "human_principal_did", "did_key_did"})
ALLOWED_EVIDENCE_KINDS = frozenset(
    {"polymorphic_container", "derived_summary", "branch_alternative"}
)
EVIDENCE_MATERIAL_FAMILIES = frozenset(
    {"proof", "attestation", "receipt", "commitment", "transcript"}
)
ALLOWED_PAGINATION_MODES = frozenset(
    {
        "bounded_snapshot",
        "inline_bounded_window",
        "cursor_queue_window",
        "immutable_lineage_backward",
        "keyset",
    }
)

SNAKE = SNAKE_CASE_RE
NAMESPACED = re.compile(r"ak\.[a-z][a-z0-9]*(?:_[a-z0-9]+)*(?:\.[a-z][a-z0-9]*(?:_[a-z0-9]+)*)*\Z")
NONTERMINAL = {"pending", "prepared", "preparing", "unknown", "in_progress", "running"}
DECIMAL_TEXT = re.compile(r"(?:0|[1-9][0-9]*)\Z")
VERSION_TEXT = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*\Z|[0-9]{4}[a-z]\Z")
URI_LITERAL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+\Z")
MEDIA_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
MEDIA_TYPE = re.compile(
    MEDIA_TOKEN
    + "/"
    + MEDIA_TOKEN
    + r"(?:[ \t]*;[ \t]*"
    + MEDIA_TOKEN
    + r"=(?:"
    + MEDIA_TOKEN
    + r'|"(?:[^"\\\r\n]|\\[^\r\n])*"))*\Z'
)
SCHEMA_LOCAL_REGISTERED_LITERALS = {
    "websocket-dpop-proof.schema.json#/$defs/claims/properties/htm": ["ARKRET-WEBSOCKET-AUTH"],
}

ROLE_TAILS = {
    "request_body": "request_body",
    "response_body": "response_body",
    "decision": "decision",
    "verdict": "verdict",
    "key_resolution": "resolution",
    "page": "page",
    "set": "set",
    "snapshot": "snapshot",
    "status_view": "view",
    "view": "view",
    "parameters": "parameters",
    "shared_fields": "fields",
    "problem_extensions": "problem_extensions",
    "attempt_outcome": "outcome",
    "terminal_outcome": "outcome",
    "planned_event": "planned_event",
    "status_record": "record",
    "progress": "progress",
    "retained_fact": "record",
    "keyed_entry": "entry",
    "lookup_response": "lookup_response_body",
    "signature_input": "signature_input",
}
NAME_ROLES = set(ROLE_TAILS) | {"current_state", "domain_value"}

MEMBER_PATTERNS = {
    "count": r"(?:[a-z][a-z0-9_]*_)?count(?:_per_[a-z][a-z0-9_]*)?",
    "instant": r"[a-z][a-z0-9_]*_at",
    "permission": r"[a-z][a-z0-9_]*_allowed",
    "obligation": r"[a-z][a-z0-9_]*_required",
    "url": r"[a-z][a-z0-9_]*_url",
    "binary_encoding": r"[a-z][a-z0-9_]*_base64(?:url)?",
    "projection_flag": r"include_[a-z][a-z0-9_]*",
    "presence_audit_flag": r"[a-z][a-z0-9_]*_present",
    "aggregate_summary": r"summary",
    "algorithm_label": r"name",
    "external_label": r"name",
    "own_boundary_scope": r"scope",
}
ALLOWED_MEMBER_ROLES = frozenset(MEMBER_PATTERNS) | frozenset(
    {
        "boolean_fact",
        "position",
        "quantity_operand",
        "recurrence_interval",
        "ordinal",
    }
)


def _strip_naming_annotations(node: Any) -> Any:
    if isinstance(node, dict):
        return {
            key: _strip_naming_annotations(value)
            for key, value in node.items()
            if key not in NAMING_SCHEMA_ANNOTATIONS
        }
    if isinstance(node, list):
        return [_strip_naming_annotations(value) for value in node]
    return node


def _enclosing_base_property(document: Any, pointer: str, prop_name: str) -> dict[str, Any] | None:
    """Resolve an enclosing object's base properties/<prop_name> for combinator refinements."""
    if not isinstance(document, dict) or "/properties/" not in pointer:
        return None
    owner_ptr = pointer.rsplit("/properties/", 1)[0]
    tokens = [tok for tok in owner_ptr.split("/") if tok]
    combinator_keywords = {"allOf", "oneOf", "anyOf", "if", "then", "else", "not", "dependentSchemas"}
    # Only search upward if the property occurs inside at least one combinator clause.
    if not any(tok in combinator_keywords for tok in tokens):
        return None
    escaped_prop = prop_name.replace("~", "~0").replace("/", "~1")
    for idx in range(len(tokens) - 1, -1, -1):
        if tokens[idx] not in combinator_keywords:
            continue
        candidate_ptr = "/" + "/".join(tokens[:idx]) if idx > 0 else ""
        try:
            candidate_owner = (
                document
                if not candidate_ptr
                else resolve_json_pointer(document, "#" + candidate_ptr)
            )
        except (KeyError, IndexError, TypeError, ValueError):
            continue
        if isinstance(candidate_owner, dict) and isinstance(candidate_owner.get("properties"), dict):
            base = candidate_owner["properties"].get(prop_name)
            if isinstance(base, dict) and f"{candidate_ptr}/properties/{escaped_prop}" != pointer:
                return base
    return None


def _effective_external_property_names(
    document: Any, owner_pointer: str, owner_node: Any
) -> frozenset[str]:
    """Return external literal property names declared on owner_node or enclosing combinator owners."""
    names = set(external_literal_property_names(owner_node)) if isinstance(owner_node, dict) else set()
    if not isinstance(document, dict):
        return frozenset(names)
    tokens = [tok for tok in owner_pointer.split("/") if tok]
    combinator_keywords = {"allOf", "oneOf", "anyOf", "if", "then", "else", "not", "dependentSchemas"}
    if not any(tok in combinator_keywords for tok in tokens):
        return frozenset(names)
    for idx in range(len(tokens) - 1, -1, -1):
        if tokens[idx] not in combinator_keywords:
            continue
        candidate_ptr = "/" + "/".join(tokens[:idx]) if idx > 0 else ""
        try:
            candidate_owner = (
                document
                if not candidate_ptr
                else resolve_json_pointer(document, "#" + candidate_ptr)
            )
        except (KeyError, IndexError, TypeError, ValueError):
            continue
        if isinstance(candidate_owner, dict):
            names.update(external_literal_property_names(candidate_owner))
    return frozenset(names)


def _resolve_inherited_annotation(
    documents: dict[str, Any],
    file_name: str,
    pointer: str,
    prop_name: str | None,
    shape: Any,
    annotation_key: str,
) -> Any:
    """Return annotation_key from shape, its $ref chain, or an enclosing base property."""
    seen: set[tuple[str, str]] = set()

    def visit(cur_file: str, node: Any) -> Any:
        if not isinstance(node, dict):
            return None
        if annotation_key in node:
            return node[annotation_key]
        ref = node.get("$ref")
        if isinstance(ref, str):
            resolved_ref = _registered_schema_reference(documents, cur_file, ref)
            if resolved_ref is not None:
                target_file, fragment = resolved_ref
                edge = (target_file, fragment)
                if edge not in seen and target_file in documents:
                    seen.add(edge)
                    try:
                        target = (
                            documents[target_file]
                            if not fragment
                            else resolve_json_pointer(documents[target_file], fragment)
                        )
                    except (KeyError, IndexError, TypeError, ValueError):
                        target = None
                    if target is not None:
                        found = visit(target_file, target)
                        if found is not None:
                            return found
        return None

    direct = visit(file_name, shape)
    if direct is not None:
        return direct
    if prop_name is not None and file_name in documents:
        base_prop = _enclosing_base_property(documents[file_name], pointer, prop_name)
        if base_prop is not None:
            return visit(file_name, base_prop)
    return None


# --------------------------------------------------------------------------
# Static reachability for naming-rule-coverage-matrix.json
# --------------------------------------------------------------------------


@functools.lru_cache(maxsize=1)
def _package_trees() -> dict[str, ast.Module]:
    trees: dict[str, ast.Module] = {}
    for path in sorted(PACKAGE_DIR.glob("*.py")):
        trees[path.name] = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return trees


@functools.lru_cache(maxsize=1)
def _definition_index() -> dict[str, set[str]]:
    index: dict[str, set[str]] = {}
    for module_name, tree in _package_trees().items():
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                index.setdefault(node.name, set()).add(module_name)
    return index


def _called_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        target = child.func
        if isinstance(target, ast.Name):
            names.add(target.id)
        elif isinstance(target, ast.Attribute):
            names.add(target.attr)
    return names


@functools.lru_cache(maxsize=1)
def _call_graph() -> dict[str, set[str]]:
    graph: dict[str, set[str]] = {}
    for tree in _package_trees().values():
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                graph.setdefault(node.name, set()).update(_called_names(node))
    return graph


@functools.lru_cache(maxsize=1)
def _runner_entry_points() -> dict[str, str]:
    entries: dict[str, str] = {}
    tree = _package_trees().get("runner.py")
    if tree is None:
        return entries
    for node in ast.walk(tree):
        if not isinstance(node, ast.Tuple) or len(node.elts) != 2:
            continue
        label, factory = node.elts
        if not isinstance(label, ast.Constant) or not isinstance(label.value, str):
            continue
        if not isinstance(factory, ast.Lambda):
            continue
        body = factory.body
        if isinstance(body, ast.Call) and isinstance(body.func, ast.Name):
            entries[label.value] = body.func.id
        elif isinstance(body, ast.Call) and isinstance(body.func, ast.Attribute):
            entries[label.value] = body.func.attr
    return entries


def _reachable_functions(entry_function: str) -> set[str]:
    graph = _call_graph()
    seen: set[str] = set()
    frontier = [entry_function]
    while frontier:
        current = frontier.pop()
        if current in seen:
            continue
        seen.add(current)
        frontier.extend(graph.get(current, ()))
    return seen


# --------------------------------------------------------------------------
# Coverage matrix
# --------------------------------------------------------------------------


def _heading_present(text: str, section: str) -> bool:
    pattern = SECTION_HEADING_PREFIX + re.escape(section) + SECTION_HEADING_SUFFIX
    return bool(re.search(pattern, text, re.M))


def definition_markers(text: str):
    """Read only definition comments at a block or list-item boundary."""
    from markdown_it import MarkdownIt

    quote_depth = 0
    lines = text.splitlines()
    example = None
    for token in MarkdownIt("commonmark").parse(text):
        if token.type == "blockquote_open":
            quote_depth += 1
        elif token.type == "blockquote_close":
            quote_depth -= 1
        if quote_depth or not token.map:
            continue
        if token.type == "heading_open":
            depth = int(token.tag[1:])
            if example is not None and depth <= example:
                example = None
            if EXAMPLE_HEADING_RE.search(lines[token.map[0]]):
                example = depth
        if example is not None or token.type not in ("inline", "html_block"):
            continue
        if token.type == "inline" and (not token.children or token.children[0].type != "html_inline"):
            continue
        match = re.match(r"<!-- rule_id: (NC-[A-Z0-9]+-[0-9]{3}) -->(?:\s|$)", token.content)
        if match:
            yield match[1]


def check_naming_definitions(lint: Lint, rows: list[Any]) -> None:
    expected = {
        r.get("rule_id"): r.get("normative_anchor", {}).get("file")
        for r in rows
        if isinstance(r, dict)
        and isinstance(r.get("rule_id"), str)
        and isinstance(r.get("normative_anchor"), dict)
    }
    found = {}
    for path in (SPEC_ROOT / "zh").rglob("*.md*"):
        if path.suffix not in (".md", ".mdx"):
            continue
        text = read_text(path)
        if "rule_id:" not in text:
            continue
        for name in definition_markers(text):
            if name in found:
                lint.fail(path, f"duplicate naming definition {name}")
            found[name] = path.relative_to(ROOT).as_posix()
    for name in sorted(set(expected) | set(found)):
        if name not in found or found[name] != expected.get(name):
            lint.fail(
                NAMING_COVERAGE_MATRIX_PATH,
                f"{name}: missing, misplaced or unregistered naming definition",
            )


def check_naming_rule_coverage_matrix(lint: Lint) -> None:
    """Prove that every registered naming contract has the enforcement it claims."""
    _package_trees.cache_clear()
    _definition_index.cache_clear()
    _call_graph.cache_clear()
    _runner_entry_points.cache_clear()

    data = load_json(lint, NAMING_COVERAGE_MATRIX_PATH)
    if not isinstance(data, dict):
        return
    rows = data.get("rules")
    if not isinstance(rows, list) or not rows:
        lint.fail(NAMING_COVERAGE_MATRIX_PATH, "rules must be a non-empty array")
        return
    check_naming_definitions(lint, rows)

    entry_points = _runner_entry_points()
    definitions = _definition_index()
    prose_cache: dict[str, str] = {}
    seen_ids: set[str] = set()
    predicate_rows: set[str] = set()

    for index, row in enumerate(rows):
        where = f"rules[{index}]"
        if not isinstance(row, dict):
            lint.fail(NAMING_COVERAGE_MATRIX_PATH, f"{where} must be an object")
            continue
        rule_id = row.get("rule_id")
        if not isinstance(rule_id, str) or not re.fullmatch(r"NC-[A-Z0-9]+-[0-9]{3}", rule_id):
            lint.fail(NAMING_COVERAGE_MATRIX_PATH, f"{where} needs a stable NC-<AXIS>-<NNN> rule_id")
            continue
        where = f"{rule_id}"
        if rule_id in seen_ids:
            lint.fail(NAMING_COVERAGE_MATRIX_PATH, f"{where} is registered twice")
            continue
        seen_ids.add(rule_id)

        if not isinstance(row.get("title"), str) or not row["title"].strip():
            lint.fail(NAMING_COVERAGE_MATRIX_PATH, f"{where} needs a title")

        anchor = row.get("normative_anchor")
        if not isinstance(anchor, dict):
            lint.fail(NAMING_COVERAGE_MATRIX_PATH, f"{where} needs a normative_anchor object")
        else:
            anchor_file = anchor.get("file")
            section = anchor.get("section")
            quote = anchor.get("quote")
            if not isinstance(anchor_file, str) or not (ROOT / anchor_file).exists():
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} anchors a file that does not exist: {anchor_file}",
                )
            elif not isinstance(section, str) or not isinstance(quote, str) or not quote:
                lint.fail(NAMING_COVERAGE_MATRIX_PATH, f"{where} needs anchor section and quote")
            else:
                text = prose_cache.get(anchor_file)
                if text is None:
                    text = read_text(ROOT / anchor_file)
                    prose_cache[anchor_file] = text
                if not _heading_present(text, section):
                    lint.fail(
                        NAMING_COVERAGE_MATRIX_PATH,
                        f"{where} anchors section {section}, which {anchor_file} no longer has",
                    )
                if quote not in text:
                    lint.fail(
                        NAMING_COVERAGE_MATRIX_PATH,
                        f"{where} quotes text that is no longer in {anchor_file}: {quote!r}",
                    )

        surfaces = row.get("applies_to")
        if not isinstance(surfaces, list) or not surfaces or not all(
            isinstance(item, str) and item for item in surfaces
        ):
            lint.fail(NAMING_COVERAGE_MATRIX_PATH, f"{where} needs a non-empty applies_to list")

        enforcement_kind = row.get("enforcement_kind")
        if enforcement_kind not in ENFORCEMENT_KINDS:
            lint.fail(
                NAMING_COVERAGE_MATRIX_PATH,
                f"{where} enforcement_kind must be one of {sorted(ENFORCEMENT_KINDS)}",
            )
            continue

        coverage_level = row.get("coverage_level")
        if coverage_level not in COVERAGE_LEVELS:
            lint.fail(
                NAMING_COVERAGE_MATRIX_PATH,
                f"{where} coverage_level must be one of {sorted(COVERAGE_LEVELS)}",
            )

        enforced_by = row.get("enforced_by")
        if not isinstance(enforced_by, dict):
            lint.fail(NAMING_COVERAGE_MATRIX_PATH, f"{where} needs an enforced_by object")
            continue
        predicates = enforced_by.get("predicates", [])
        functions = enforced_by.get("functions", [])
        registries = enforced_by.get("registries", [])
        if not all(isinstance(value, list) for value in (predicates, functions, registries)):
            lint.fail(NAMING_COVERAGE_MATRIX_PATH, f"{where} enforced_by members must be arrays")
            continue

        for predicate in predicates:
            if predicate not in PREDICATES:
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} names predicate `{predicate}`, which the executed table does not have",
                )
            elif predicate != rule_id:
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} misbinds foreign predicate `{predicate}`; a row may only bind `[]` or `[{rule_id!r}]`",
                )
        predicate_rows.update(name for name in predicates if isinstance(name, str))

        for registry in registries:
            if not isinstance(registry, str) or not (ROOT / registry).exists():
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} names registry `{registry}`, which does not exist",
                )

        entry_names = row.get("entry_points")
        if not isinstance(entry_names, list):
            lint.fail(NAMING_COVERAGE_MATRIX_PATH, f"{where} entry_points must be an array")
            entry_names = []
        unknown_entries = [name for name in entry_names if name not in entry_points]
        if unknown_entries:
            lint.fail(
                NAMING_COVERAGE_MATRIX_PATH,
                f"{where} names entry points the artifact-lint main entry does not register: "
                f"{sorted(unknown_entries)}",
            )
        reachable: set[str] = set()
        for name in entry_names:
            target = entry_points.get(name)
            if target:
                reachable |= _reachable_functions(target)

        for function in functions:
            if not isinstance(function, str) or ":" not in function:
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} functions must be `module.py:function` strings",
                )
                continue
            module_name, _, function_name = function.partition(":")
            modules = definitions.get(function_name, set())
            if module_name not in modules:
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} names `{function}`, which is not defined there",
                )
                continue
            if function_name not in reachable:
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} names `{function}`, which is not reachable from its declared "
                    f"entry points {sorted(entry_names)}",
                )

        if enforcement_kind in MECHANICAL_ENFORCEMENT_KINDS:
            if not functions and not registries:
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} claims mechanical enforcement without naming a function or registry",
                )
            if not entry_names:
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} claims mechanical enforcement without an entry point",
                )
        else:
            if functions or predicates:
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} is filed as {enforcement_kind} but names executable enforcement",
                )
            reason = row.get("manual_review_reason")
            if not isinstance(reason, str) or len(reason.strip()) < 24:
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} is {enforcement_kind} and MUST state, in manual_review_reason, why "
                    f"the clause is not mechanically enforced and what accepts the residual risk",
                )
            if coverage_level == "full":
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} cannot claim full coverage without mechanical enforcement",
                )

        tests = row.get("tests")
        if not isinstance(tests, list):
            lint.fail(NAMING_COVERAGE_MATRIX_PATH, f"{where} tests must be an array")
        else:
            for test in tests:
                if not isinstance(test, str) or not (ROOT / test).exists():
                    lint.fail(
                        NAMING_COVERAGE_MATRIX_PATH,
                        f"{where} names test `{test}`, which does not exist",
                    )
            if enforcement_kind == "predicate" and not tests:
                lint.fail(
                    NAMING_COVERAGE_MATRIX_PATH,
                    f"{where} is predicate-enforced and MUST name the mutation test that can fail it",
                )

    rules_data = load_json(lint, NAMING_RULES_FILE)
    if isinstance(rules_data, dict) and isinstance(rules_data.get("rules"), list):
        registered = {
            entry.get("rule_id")
            for entry in rules_data["rules"]
            if isinstance(entry, dict) and isinstance(entry.get("rule_id"), str)
        }
        if registered != predicate_rows:
            lint.fail(
                NAMING_COVERAGE_MATRIX_PATH,
                "predicate rows disagree with naming-convention-rules.json: "
                f"matrix-only={sorted(predicate_rows - registered)}, "
                f"rules-only={sorted(registered - predicate_rows)}",
            )


# --------------------------------------------------------------------------
# Property case, OpenAPI schema positions, and schema terminal helpers
# --------------------------------------------------------------------------


def _wire_property_owner_case_errors(pointer: str, node: dict[str, Any]) -> list[str]:
    properties = node.get("properties", {})
    names = tuple(properties) if isinstance(properties, dict) else ()
    marker = node.get(EXTERNAL_LITERAL_OBJECT_KEYWORD)
    errors = []
    for name in names:
        if not isinstance(name, str):
            errors.append(
                f"{pointer}/properties/{name} violates NC-FIELDCASE-001: property names must be strings in snake_case"
            )
    if EXTERNAL_LITERAL_OBJECT_KEYWORD not in node:
        for name in names:
            if not isinstance(name, str):
                continue
            if nc_fieldcase_001(name):
                escaped = name.replace("~", "~0").replace("/", "~1")
                errors.append(
                    f"{pointer}/properties/{escaped} violates NC-FIELDCASE-001 "
                    f"(`{name}` is not snake_case); an object that mirrors an external "
                    f"specification verbatim MUST declare {EXTERNAL_LITERAL_OBJECT_KEYWORD} "
                    "on that exact node"
                )
        return errors
    annotation = f"{pointer}/{EXTERNAL_LITERAL_OBJECT_KEYWORD}"
    if not names:
        errors.append(f"{annotation} is a stale annotation: the annotated object declares no properties")
    if not isinstance(marker, dict):
        errors.append(f"{annotation} must be an object declaring {list(EXTERNAL_LITERAL_OBJECT_FIELDS)}")
        return errors
    unknown = sorted(set(marker) - set(EXTERNAL_LITERAL_OBJECT_FIELDS) - {"reason"}, key=str)
    if unknown:
        errors.append(f"{annotation} declares unknown members {unknown}")
    specification = marker.get("specification")
    if not isinstance(specification, str) or not specification.strip():
        errors.append(
            f"{annotation} must name the external specification whose lexicon governs these property names"
        )
    anchor = marker.get("anchor")
    if not external_anchor_is_valid(anchor):
        errors.append(
            f"{annotation}.anchor must be an https:// URL carrying the section fragment that defines these names"
        )
    external = marker.get("external_properties")
    if not isinstance(external, list) or not external or not all(
        isinstance(name, str) and name for name in external
    ):
        errors.append(f"{annotation}.external_properties must be a non-empty array of exact property names")
    elif len(external) != len(set(external)):
        errors.append(f"{annotation}.external_properties must not repeat a property name")
    elif set(external) - set(names):
        errors.append(
            f"{annotation}.external_properties is stale: names absent from this owner's properties: "
            f"{sorted(set(external) - set(names))}"
        )
    external_names = external_literal_property_names(node)
    for name in names:
        if isinstance(name, str) and name not in external_names and nc_fieldcase_001(name):
            escaped = name.replace("~", "~0").replace("/", "~1")
            errors.append(
                f"{pointer}/properties/{escaped} violates NC-FIELDCASE-001 "
                f"(`{name}` is Arkret-owned and not snake_case); only the exact "
                "external_properties named by this owner receive an external exemption"
            )
    return errors


def check_wire_property_name_case(lint: Lint, documents: dict[str, Any]) -> None:
    reached: set[tuple[str, str, str]] = set()
    for file_name, document in documents.items():
        schema_path = SCHEMA_DIR / file_name
        for owner in enumerate_property_owners(file_name, document):
            reached |= {(owner.file_name, owner.pointer, name) for name in owner.names}
            for error in _wire_property_owner_case_errors(owner.pointer, owner.node):
                lint.fail(schema_path, error)
        for pointer, node in schema_file(documents, file_name).nodes:
            if (
                isinstance(node, dict)
                and EXTERNAL_LITERAL_OBJECT_KEYWORD in node
                and not isinstance(node.get("properties"), dict)
            ):
                for error in _wire_property_owner_case_errors(pointer, node):
                    lint.fail(schema_path, error)
    expected = {
        (occurrence.file_name, occurrence.pointer.rsplit("/properties/", 1)[0], occurrence.name)
        for file_name, document in documents.items()
        for occurrence in enumerate_schema_properties(file_name, document)
    }
    if expected != reached:
        lint.fail(
            NAMING_RULES_FILE,
            "NC-FIELDCASE-001 owner walk disagrees with the property occurrence walk: "
            f"missing={sorted(expected - reached)[:5]}, extra={sorted(reached - expected)[:5]}",
        )


def openapi_schema_positions(document: dict[str, Any], *, follow_references: bool = True):
    def child(path: str, key: Any) -> str:
        return path + "/" + str(key).replace("~", "~0").replace("/", "~1")

    roots = list(openapi_schema_positions(document, follow_references=False)) if follow_references else None
    resolver = SchemaReferenceContext(document, roots) if follow_references else SchemaReferenceContext(document, [])
    reached = set()
    visited_objects = set()

    def schema(node: Any, path: str):
        for pointer, value in enumerate_schema_nodes(
            "openapi",
            node,
            path,
            reference_document=document if follow_references else None,
            reference_roots=roots,
            reference_context=resolver if follow_references else None,
        ):
            if pointer not in reached and isinstance(value, dict):
                reached.add(pointer)
                yield pointer, value

    def walk(node: Any, path: str, kind: str):
        if not isinstance(node, dict):
            return
        if (kind, path) in visited_objects:
            return
        visited_objects.add((kind, path))
        if kind == "schema":
            yield from schema(node, path)
            return
        if "$ref" in node:
            target = resolver.resolve(node["$ref"], path)
            if target is not None:
                if not isinstance(target[1], dict):
                    raise ValueError(f"OpenAPI {kind} reference target must be an object: {node['$ref']}")
                yield from walk(target[1], target[0], kind)
            if kind in {"parameter", "header", "request_body", "response", "callback", "media"}:
                return
        singles = {
            "parameter": {"schema": "schema"},
            "header": {"schema": "schema"},
            "media": {"schema": "schema", "itemSchema": "schema", "itemEncoding": "encoding"},
            "operation": {"requestBody": "request_body"},
        }
        maps = {
            "parameter": {"content": "media"},
            "header": {"content": "media"},
            "request_body": {"content": "media"},
            "response": {"content": "media", "headers": "header"},
            "media": {"encoding": "encoding"},
            "encoding": {"headers": "header"},
            "operation": {"responses": "response", "callbacks": "callback"},
            "path_item": {"additionalOperations": "operation"},
        }
        for key, destination in singles.get(kind, {}).items():
            yield from walk(node.get(key), child(path, key), destination)
        for key, destination in maps.get(kind, {}).items():
            values = node.get(key)
            if isinstance(values, dict):
                for name, value in values.items():
                    if key != "responses" or not str(name).startswith("x-"):
                        yield from walk(value, child(child(path, key), name), destination)
        if kind in {"operation", "path_item"} and isinstance(node.get("parameters"), list):
            for index, value in enumerate(node["parameters"]):
                yield from walk(value, child(child(path, "parameters"), index), "parameter")
        if kind == "media" and isinstance(node.get("prefixEncoding"), list):
            for index, value in enumerate(node["prefixEncoding"]):
                yield from walk(value, child(child(path, "prefixEncoding"), index), "encoding")
        if kind == "path_item":
            for method in ("get", "head", "post", "put", "delete", "patch", "options", "trace", "query"):
                yield from walk(node.get(method), child(path, method), "operation")
        if kind == "callback":
            for expression, value in node.items():
                if expression != "$ref" and not str(expression).startswith("x-"):
                    yield from walk(value, child(path, expression), "path_item")

    components = document.get("components", {})
    if isinstance(components, dict):
        for group, kind in {
            "schemas": "schema",
            "parameters": "parameter",
            "headers": "header",
            "requestBodies": "request_body",
            "responses": "response",
            "callbacks": "callback",
            "pathItems": "path_item",
            "mediaTypes": "media",
        }.items():
            values = components.get(group)
            if isinstance(values, dict):
                for name, node in values.items():
                    yield from walk(node, child("/components/" + group, name), kind)
    for group in ("paths", "webhooks"):
        values = document.get(group)
        if isinstance(values, dict):
            for name, node in values.items():
                if group != "paths" or not str(name).startswith("x-"):
                    yield from walk(node, child("/" + group, name), "path_item")


def check_openapi_wire_property_name_case(lint: Lint) -> None:
    path = OPENAPI_PATH
    document = load_yaml(lint, path)
    if not isinstance(document, dict):
        return
    try:
        for pointer, node in openapi_schema_positions(document):
            if isinstance(node.get("properties"), dict) or EXTERNAL_LITERAL_OBJECT_KEYWORD in node:
                for error in _wire_property_owner_case_errors(pointer, node):
                    lint.fail(path, error)
    except ValueError as error:
        lint.fail(path, f"NC-FIELDCASE-001 cannot enumerate schema positions: {error}")


def build_naming_index(lint: Lint) -> SchemaIndex:
    """Read a new snapshot even when other checks have cached file parses."""
    documents = {}
    for path in sorted(SCHEMA_DIR.glob("*.json")):
        try:
            documents[path.name] = parse_json_text(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            lint.fail(path, f"invalid JSON: {exc}")
    return SchemaIndex(documents)


def _schema_documents(lint: Lint) -> dict[str, Any] | SchemaIndex:
    if lint.schema_index is not None:
        return lint.schema_index
    documents: dict[str, Any] = {}
    for path in sorted(SCHEMA_DIR.glob("*.json")):
        document = load_json(lint, path)
        if document is not None:
            documents[path.name] = document
    return documents


def _registered_schema_reference(documents: dict[str, Any], current_file: str, reference: str):
    if not isinstance(reference, str) or re.search(r"%(?![0-9A-Fa-f]{2})", reference):
        return None
    if isinstance(documents, SchemaIndex):
        return documents.reference(current_file, reference, _resolve_registered_reference)
    return _resolve_registered_reference(documents, current_file, reference)


def _resolve_registered_reference(documents, current_file, reference):
    current = documents.get(current_file)
    if not isinstance(current, dict):
        return None
    try:
        base = current["$id"] if "$id" in current else (SCHEMA_DIR / current_file).as_uri()
        absolute = urldefrag(base)[0] + reference if reference.startswith("#") else urljoin(base, reference)
        resource, fragment = urldefrag(absolute)
        target_file = current_file if reference.startswith("#") else urlsplit(resource).path.rsplit("/", 1)[-1]
        target = documents.get(target_file)
        if not isinstance(target, dict):
            return None
        if resource != target.get("$id") and resource != (SCHEMA_DIR / target_file).as_uri():
            return None
        fragment = unquote(fragment, errors="strict")
        return target_file, "#" + fragment if fragment else ""
    except (ValueError, UnicodeError):
        return None


def resolve_terminal_constraints(
    documents: dict[str, Any], file_name: str, shape: Any
) -> tuple[tuple[str, str], ...]:
    if isinstance(documents, SchemaIndex):
        return documents.terminal_constraints(file_name, shape, _terminal_constraints)
    return _terminal_constraints(documents, file_name, shape)


def _terminal_constraints(documents, file_name, shape):
    seen: set[tuple[str, str]] = set()

    def visit(current_file: str, node: Any) -> set[tuple[str, str]]:
        out: set[tuple[str, str]] = set()
        if not isinstance(node, dict):
            return out
        if node.get("x-arkret-composite-identifier") is True:
            required = set(node.get("required", []))
            realm_identity = documents.get("common-ids.schema.json", {}).get("$defs", {}).get("realm_actor_id")
            if current_file == "common-ids.schema.json" and node is realm_identity:
                expected_properties = {
                    "realm_id": {"$ref": "#/$defs/realm_id"},
                    "bot_id": {"$ref": "#/$defs/bot_id"},
                }
                if (
                    node.get("type") == "object"
                    and required == {"realm_id", "bot_id"}
                    and node.get("additionalProperties") is False
                    and _strip_naming_annotations(schema_assertions(node.get("properties"))) == expected_properties
                ):
                    return {("realm_actor_id", "closed_object")}
                return {("type", '"object"')}
            if {"principal_id", "station_id"} <= required:
                return {("account_id", "closed_object")}
            branches = node.get("oneOf", [])
            if any(
                isinstance(branch, dict)
                and branch.get("properties", {}).get("kind", {}).get("const") in {"account", "service"}
                for branch in branches
            ):
                return {("actor_id", "closed_object")}
            return {("composite_identifier", "closed_object")}
        ref = node.get("$ref")
        if isinstance(ref, str):
            resolved_reference = _registered_schema_reference(documents, current_file, ref)
            if resolved_reference is None:
                return out
            target_file, fragment = resolved_reference
            edge = (target_file, ref)
            if edge in seen or target_file not in documents:
                return out
            seen.add(edge)
            try:
                resolved = (
                    documents[target_file]
                    if not fragment
                    else resolve_json_pointer(documents[target_file], fragment)
                )
            except (KeyError, TypeError, ValueError):
                return out
            return visit(target_file, resolved)
        for keyword in ("allOf", "anyOf", "oneOf"):
            branches = node.get(keyword)
            if isinstance(branches, list):
                for branch in branches:
                    out |= visit(current_file, branch)
        if "items" in node:
            return out | visit(current_file, node["items"])
        if isinstance(node.get("pattern"), str):
            out.add(("pattern", node["pattern"]))
        elif "const" in node:
            out.add(("const", str(node["const"])))
        elif isinstance(node.get("enum"), list):
            out.add(("enum", "|".join(sorted(str(value) for value in node["enum"]))))
        if isinstance(node.get("format"), str):
            out.add(("format", node["format"]))
        elif not out and "type" in node:
            declared = node["type"]
            if declared != "null":
                out.add(("type", json.dumps(declared, sort_keys=True)))
        return out

    return tuple(sorted(visit(file_name, shape)))


def _shape_cardinalities(documents: dict[str, Any], file_name: str, shape: Any) -> set[str]:
    seen: set[tuple[str, str]] = set()

    def visit(current_file: str, node: Any) -> set[str]:
        if not isinstance(node, dict):
            return set()
        ref = node.get("$ref")
        if isinstance(ref, str):
            resolved_reference = _registered_schema_reference(documents, current_file, ref)
            if resolved_reference is None:
                return set()
            target_file, fragment = resolved_reference
            edge = (target_file, ref)
            if edge in seen or target_file not in documents:
                return set()
            seen.add(edge)
            try:
                resolved = (
                    documents[target_file]
                    if not fragment
                    else resolve_json_pointer(documents[target_file], fragment)
                )
            except (KeyError, TypeError, ValueError):
                return set()
            return visit(target_file, resolved)
        if node.get("type") == "array" or "items" in node:
            return {"array"}
        out: set[str] = set()
        for keyword in ("allOf", "anyOf", "oneOf"):
            branches = node.get(keyword)
            if isinstance(branches, list):
                for branch in branches:
                    out |= visit(current_file, branch)
        declared = node.get("type")
        if declared is not None and declared != "null" and declared != "array":
            out.add("scalar")
        if any(key in node for key in ("pattern", "const", "enum", "format")):
            out.add("scalar")
        return out

    return visit(file_name, shape)


# --------------------------------------------------------------------------
# Identifier value categories & role suffix contracts
# --------------------------------------------------------------------------

_AK_TYPED_PREFIX_RE = re.compile(r"^\^\(?(?:\?:)?ak:([a-z0-9_]+):")
_AK_MULTI_TYPED_PREFIX_RE = re.compile(r"^\^\(?(?:\?:)?ak:\((?:\?:)?([a-z0-9_|]+)\):")
_DID_PREFIX_RE = re.compile(r"^\^\(?(?:\?:)?did:")
_AK_SYMBOL_PREFIX_RE = re.compile(r"^\^\(?(?:\?:)?ak\\\.")


def _extract_ak_typed_slugs(pattern: str) -> list[str] | None:
    single = _AK_TYPED_PREFIX_RE.match(pattern)
    if single:
        return [single.group(1)]
    multi = _AK_MULTI_TYPED_PREFIX_RE.match(pattern)
    if multi:
        slugs = [slug for slug in multi.group(1).split("|") if slug]
        if slugs and all(re.fullmatch(r"[a-z0-9_]+", slug) for slug in slugs):
            return slugs
    return None


def check_typed_id_namespace_disjointness(
    lint: Lint,
    file_name: str,
    pointer: str,
    name: str,
    category: str | None,
    terminals: tuple[tuple[str, str], ...],
) -> None:
    if category in TYPED_ID_NAMESPACE_OWNER_CATEGORIES:
        return
    where = f"category `{category}`" if category else "unclassified"
    verdicts = [terminal_excludes_typed_id_namespace(kind, value) for kind, value in terminals]
    for (kind, value), verdict in zip(terminals, verdicts):
        if verdict is False:
            lint.fail(
                SCHEMA_DIR / file_name,
                f"{pointer} is {where} but its {kind} `{value}` admits values in the "
                f"`{TYPED_ID_NAMESPACE_PREFIX}` typed-ID namespace; the 2.1 categories are "
                f"mutually exclusive, so the terminal constraint MUST reject them",
            )
    if any(verdict is True for verdict in verdicts):
        return
    if any(kind == "type" and value == '"object"' for kind, value in terminals):
        return
    lint.fail(
        SCHEMA_DIR / file_name,
        f"{pointer} is {where} and no terminal constraint proves it rejects the "
        f"`{TYPED_ID_NAMESPACE_PREFIX}` typed-ID namespace; a category that does not own that "
        f"namespace MUST carry a pattern / const / closed enum floor (the shared one is "
        f"string-profiles.schema.json#/$defs/non_typed_identifier_floor). Resolved terminals: "
        f"{list(terminals)}",
    )


def _role_terminal_contract(
    terminals: tuple[tuple[str, str], ...], *, plural: bool
) -> tuple[str | None, str | None]:
    categories: set[tuple[str, str | None]] = set()
    for kind, value in terminals:
        if kind == "pattern" and value.startswith("^ak:did_core:"):
            categories.add(("did_core_id", "_ids" if plural else "_id"))
        elif kind == "pattern" and _extract_ak_typed_slugs(value):
            slugs = _extract_ak_typed_slugs(value) or []
            if slugs == ["did_core"]:
                categories.add(("did_core_id", "_ids" if plural else "_id"))
            elif len(slugs) > 1:
                categories.add(("typed_object_id", "_refs" if plural else "_ref"))
            else:
                categories.add(("typed_object_id", "_ids" if plural else "_id"))
        elif kind == "pattern" and value.startswith("^did:"):
            if value in {"^did:[a-z0-9]+$", "^did:[a-z0-9]+:$"}:
                continue
            if re.search(r"\][+*]\)?#|\}\+\)?#", value):
                categories.add(("did_url", "_kids" if plural else "_kid"))
            else:
                categories.add(("did", "_dids" if plural else "_did"))
        elif kind == "format" and value in {"uri", "uri-reference"}:
            categories.add(("uri", None))
        elif kind in {"account_id", "actor_id", "realm_actor_id", "composite_identifier"} and value == "closed_object":
            categories.add((kind, "_ids" if plural else "_id"))
    if len(categories) > 1:
        categories = {entry for entry in categories if entry[0] != "uri"}
    if len(categories) == 1:
        return next(iter(categories))
    if len(categories) > 1:
        names = ",".join(sorted(category for category, _ in categories))
        return f"mixed[{names}]", None
    return None, None


def _role_name_matches_terminal(
    name: str, category: str, suffix: str, grammars: list[dict[str, Any]]
) -> bool:
    for grammar in grammars:
        if category not in grammar.get("terminal_categories", []):
            continue
        if name in grammar.get("exact_names", []):
            return True
        for registered_suffix in grammar.get("suffixes", []):
            if not name.endswith(registered_suffix):
                continue
            if registered_suffix in {"_id", "_ids", "_did", "_dids", "_kid", "_kids", "_uri", "_uris"}:
                return registered_suffix == suffix
            return True
    return False


def _role_stem(name: str, category: str) -> str:
    suffixes = {
        "did_core_id": ("_ids", "_id"),
        "typed_object_id": ("_ids", "_id"),
        "did": ("_dids", "_did"),
        "did_url": ("_verification_method", "_kids", "_kid"),
        "uri": ("_urls", "_uris", "_url", "_uri"),
    }.get(category, ())
    for suffix in suffixes:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


_DUPLICATE_REPRESENTATION_SUFFIX_RE = re.compile(
    r"(?:_id_id|_ids_ids|_did_did|_uri_uri|_url_url|_kid_kid)(?![a-z0-9_])"
)
_EMBEDDED_REPRESENTATION_SUFFIX_RE = re.compile(r"(?:^|_)(?:id|did|uri|url|kid)ship(?:_|$)")

_REPRESENTATION_SUFFIX_CATEGORIES = {
    "_ids": "identifier",
    "_id": "identifier",
    "_dids": "did",
    "_did": "did",
    "_uris": "uri",
    "_uri": "uri",
    "_urls": "uri",
    "_url": "uri",
    "_kids": "did_url",
    "_kid": "did_url",
}


def _declared_representation_suffix(name: str) -> str | None:
    for suffix in sorted(_REPRESENTATION_SUFFIX_CATEGORIES, key=len, reverse=True):
        if name.endswith(suffix):
            return suffix
    return None


_URI_SCHEME_PROBES = {
    "http": "http://example.test/path/",
    "https": "https://example.test/path/",
    "ws": "ws://example.test/path/",
    "wss": "wss://example.test/path/",
    "geo": "geo:0,0",
    "mimi": "mimi://example.test/room",
    "acct": "acct:user@example.test",
    "urn": "urn:example:value",
    "oci": "oci:example/value",
    "git": "git:example/value",
}


def _terminal_uri_schemes(terminals: tuple[tuple[str, str], ...]) -> set[str]:
    schemes: set[str] = set()
    for kind, value in terminals:
        if kind != "pattern":
            continue
        if "https?://" in value:
            schemes.update({"http", "https"})
        for scheme in ("http", "https", "ws", "wss"):
            if f"{scheme}://" in value:
                schemes.add(scheme)
        for scheme, probe in _URI_SCHEME_PROBES.items():
            try:
                if re.search(value, probe):
                    schemes.add(scheme)
            except re.error:
                continue
    return schemes


def _has_uri_terminal(terminals: tuple[tuple[str, str], ...]) -> bool:
    return any(
        kind == "format" and value in {"uri", "uri-reference"} for kind, value in terminals
    ) or bool(_terminal_uri_schemes(terminals))


def _has_closed_web_origin_terminal(terminals: tuple[tuple[str, str], ...]) -> bool:
    valid = (
        "https://example.test",
        "http://example.test:8080",
        "https://[2001:db8::1]:8443",
    )
    invalid = (
        "https://example.test/",
        "https://example.test:443",
        "http://example.test:80",
        "https://example.test:65536",
        "https://user@example.test",
        "https://example.test/path",
        "https://example.test?query=1",
        "https://example.test#fragment",
        "https://Example.test",
    )
    for kind, pattern in terminals:
        if kind != "pattern":
            continue
        try:
            if all(re.fullmatch(pattern, value) for value in valid) and not any(
                re.fullmatch(pattern, value) for value in invalid
            ):
                return True
        except re.error:
            continue
    return False


def _web_origin_schemes(terminals: tuple[tuple[str, str], ...]) -> set[str]:
    patterns = [value for kind, value in terminals if kind == "pattern"]
    if not patterns:
        return set()
    accepted: set[str] = set()
    for scheme in ("http", "https"):
        value = f"{scheme}://example.test"
        try:
            if all(re.search(pattern, value) is not None for pattern in patterns):
                accepted.add(scheme)
        except re.error:
            continue
    return accepted


def _representation_suffix_incompatibility(
    name: str,
    terminals: tuple[tuple[str, str], ...],
    cardinalities: set[str],
) -> tuple[str, str] | None:
    suffix = _declared_representation_suffix(name)
    if suffix is None:
        return None
    suffix_plural = suffix.endswith("s")
    if cardinalities == {"array"} and not suffix_plural:
        return suffix, "array terminal requires a plural representation suffix"
    if cardinalities == {"scalar"} and suffix_plural:
        return suffix, "scalar terminal requires a singular representation suffix"

    non_identifier_types = {'"object"', '"boolean"', '"integer"', '"number"'}
    if suffix in {"_id", "_ids"} and ("type", '"object"') in terminals:
        return None
    if any(kind == "type" and value in non_identifier_types for kind, value in terminals):
        return suffix, "non-identifier value terminal cannot carry a representation suffix"

    terminal_category, expected_suffix = _role_terminal_contract(
        terminals, plural=cardinalities == {"array"}
    )
    if terminal_category is not None:
        if expected_suffix is not None and suffix != expected_suffix:
            return suffix, f"resolved {terminal_category} terminal requires {expected_suffix}"
        return None

    category = _REPRESENTATION_SUFFIX_CATEGORIES[suffix]
    if category == "did" and any(
        kind == "pattern" and value in {"^did:[a-z0-9]+$", "^did:[a-z0-9]+:$"}
        for kind, value in terminals
    ):
        return suffix, "DID-method selector token is not a complete DID"

    closed_values: list[str] = []
    for kind, value in terminals:
        if kind == "const":
            closed_values.append(value)
        elif kind == "enum":
            closed_values.extend(value.split("|"))
    if category == "did" and closed_values and all(
        re.fullmatch(r"did:[a-z0-9]+", value) for value in closed_values
    ):
        return suffix, "closed DID-method selector is not a complete DID"
    if category == "uri" and closed_values and any(
        not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value) for value in closed_values
    ):
        return suffix, "closed selector enum is not URI material"
    return None


def _check_duplicate_representation_suffixes(lint: Lint, documents: dict[str, Any]) -> None:
    def walk(path: Path, value: Any, pointer: str = "") -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                child_pointer = f"{pointer}/{key}"
                if _DUPLICATE_REPRESENTATION_SUFFIX_RE.search(key):
                    lint.fail(path, f"NC-IDROLE-001 {child_pointer}: duplicated representation suffix")
                if _EMBEDDED_REPRESENTATION_SUFFIX_RE.search(key):
                    lint.fail(
                        path,
                        f"NC-IDROLE-001 {child_pointer}: representation suffix corrupts an ordinary word",
                    )
                walk(path, child, child_pointer)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(path, child, f"{pointer}/{index}")
        elif isinstance(value, str) and _DUPLICATE_REPRESENTATION_SUFFIX_RE.search(value):
            lint.fail(path, f"NC-IDROLE-001 {pointer}: duplicated representation suffix in `{value}`")
        elif isinstance(value, str) and _EMBEDDED_REPRESENTATION_SUFFIX_RE.search(value):
            lint.fail(path, f"NC-IDROLE-001 {pointer}: representation suffix corrupts ordinary word in `{value}`")

    for file_name, document in documents.items():
        walk(SCHEMA_DIR / file_name, document)
    for path in sorted((ARTIFACTS / "registry").glob("*.json")):
        document = load_json(lint, path)
        if document is not None:
            walk(path, document)


def check_identifier_role_suffix_contracts(lint: Lint) -> None:
    """Enforce role + representation suffixes using terminal constraints and inline annotations."""
    registry = load_json(lint, ROLE_SUFFIX_REGISTRY_PATH)
    if not isinstance(registry, dict):
        return
    grammars = registry.get("generic_grammars")
    forbidden_fields = registry.get("forbidden_arkret_owned_fields")
    responsibility_rows = registry.get("responsibility_field_contracts")
    service_role_rows = registry.get("registered_service_role_fields")
    qualified_service_rows = registry.get("registered_service_qualified_fields")
    provenance_byline_rows = registry.get("registered_provenance_byline_fields")
    multi_representation_rows = registry.get("multi_representation_field_contracts")
    if not isinstance(forbidden_fields, list) or not all(
        isinstance(field, str) and field for field in forbidden_fields
    ):
        lint.fail(
            ROLE_SUFFIX_REGISTRY_PATH,
            "forbidden_arkret_owned_fields must be an array of field names",
        )
        forbidden_fields = []
    if not all(
        isinstance(rows, list)
        for rows in (
            grammars,
            responsibility_rows,
            service_role_rows,
            qualified_service_rows,
            provenance_byline_rows,
            multi_representation_rows,
        )
    ):
        lint.fail(
            ROLE_SUFFIX_REGISTRY_PATH,
            "identifier role registries must be arrays",
        )
        return

    allowed_representation_profiles = {
        "did_core_id",
        "did",
        "did_url",
        "account_id",
        "actor_id",
        "realm_actor_id",
    }
    multi_representation_contracts: dict[str, set[str]] = {}
    for index, row in enumerate(multi_representation_rows):
        where = f"multi_representation_field_contracts[{index}]"
        if not isinstance(row, dict):
            lint.fail(ROLE_SUFFIX_REGISTRY_PATH, f"{where} must be an object")
            continue
        field = row.get("field")
        profiles = row.get("representation_profiles")
        profile_meanings = row.get("profile_meanings")
        reason = row.get("reason")
        if (
            not isinstance(field, str)
            or field in multi_representation_contracts
            or not isinstance(profiles, list)
            or len(profiles) < 2
            or not all(profile in allowed_representation_profiles for profile in profiles)
            or len(set(profiles)) != len(profiles)
            or not isinstance(profile_meanings, dict)
            or set(profile_meanings) != set(profiles)
            or not all(isinstance(value, str) and value for value in profile_meanings.values())
            or not isinstance(reason, str)
            or not reason
        ):
            lint.fail(ROLE_SUFFIX_REGISTRY_PATH, f"{where} is incomplete or duplicated")
            continue
        multi_representation_contracts[field] = set(profiles)

    responsibility_contracts: dict[str, dict[str, Any]] = {}
    allowed_responsibility_carriers = {"did_core_id", "account_id", "actor_id"}
    allowed_responsibility_subjects = {
        "principal",
        "service",
        "station",
        "hardware_module",
        "account",
        "actor",
    }
    for index, row in enumerate(responsibility_rows):
        where = f"responsibility_field_contracts[{index}]"
        if not isinstance(row, dict):
            lint.fail(ROLE_SUFFIX_REGISTRY_PATH, f"{where} must be an object")
            continue
        field = row.get("field")
        terminal_category = row.get("terminal_category")
        subject_class = row.get("subject_class")
        account_scoped = row.get("account_scoped")
        required_evidence = row.get("required_evidence")
        if (
            not isinstance(field, str)
            or field in responsibility_contracts
            or terminal_category not in allowed_responsibility_carriers
            or subject_class not in allowed_responsibility_subjects
            or not isinstance(account_scoped, bool)
            or not isinstance(required_evidence, list)
            or not required_evidence
            or not all(isinstance(item, str) and item for item in required_evidence)
        ):
            lint.fail(ROLE_SUFFIX_REGISTRY_PATH, f"{where} is incomplete or duplicated")
            continue
        if account_scoped and (
            terminal_category != "account_id" or not field.endswith("_account_id")
        ):
            lint.fail(
                ROLE_SUFFIX_REGISTRY_PATH,
                f"{where} declares account_scoped=true without an _account_id AccountId carrier",
            )
            continue
        responsibility_contracts[field] = row

    registered_service_roles: set[str] = set()
    for index, row in enumerate(service_role_rows):
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("field"), str)
            or not isinstance(row.get("reason"), str)
        ):
            lint.fail(ROLE_SUFFIX_REGISTRY_PATH, f"registered_service_role_fields[{index}] is incomplete")
            continue
        registered_service_roles.add(row["field"])

    registered_service_qualified: set[str] = set()
    for index, row in enumerate(qualified_service_rows):
        if not isinstance(row, dict) or not all(
            isinstance(row.get(key), str) and row[key] for key in ("field", "role_stem", "reason")
        ):
            lint.fail(ROLE_SUFFIX_REGISTRY_PATH, f"registered_service_qualified_fields[{index}] is incomplete")
            continue
        registered_service_qualified.add(row["field"])

    registered_provenance_bylines: dict[str, tuple[str, set[str]]] = {}
    for index, row in enumerate(provenance_byline_rows):
        where = f"registered_provenance_byline_fields[{index}]"
        if not isinstance(row, dict):
            lint.fail(ROLE_SUFFIX_REGISTRY_PATH, f"{where} must be an object")
            continue
        field = row.get("field")
        reason = row.get("reason")
        terminal_categories = row.get("terminal_categories")
        if (
            not isinstance(field, str)
            or not re.fullmatch(r"[a-z][a-z0-9_]*_by", field)
            or not isinstance(reason, str)
            or not reason
            or not isinstance(terminal_categories, list)
            or not terminal_categories
            or not all(isinstance(item, str) and item for item in terminal_categories)
        ):
            lint.fail(ROLE_SUFFIX_REGISTRY_PATH, f"{where} is incomplete")
            continue
        if field in registered_provenance_bylines:
            lint.fail(ROLE_SUFFIX_REGISTRY_PATH, f"duplicate provenance byline field `{field}`")
            continue
        registered_provenance_bylines[field] = (reason, set(terminal_categories))

    documents = _schema_documents(lint)
    _check_duplicate_representation_suffixes(lint, documents)
    observed_representation_profiles: dict[str, set[str]] = {}
    for file_name, document in documents.items():
        positions = schema_file(documents, file_name)
        external_properties = {
            owner.pointer: _effective_external_property_names(document, owner.pointer, owner.node)
            for owner in positions.owners
        }
        for occurrence in positions.properties:
            owner_pointer = occurrence.pointer.rsplit("/properties/", 1)[0]
            if occurrence.name in external_properties.get(owner_pointer, ()):
                continue
            inline_role = _resolve_inherited_annotation(
                documents,
                file_name,
                occurrence.pointer,
                occurrence.name,
                occurrence.shape,
                "x-arkret-identifier-role",
            )
            if inline_role == "key_selector":
                continue
            terminals = resolve_terminal_constraints(documents, file_name, occurrence.shape)
            cardinalities = _shape_cardinalities(documents, file_name, occurrence.shape)
            category, _ = _role_terminal_contract(terminals, plural=cardinalities == {"array"})
            if category is None and not _has_uri_terminal(terminals):
                base_prop = _enclosing_base_property(document, occurrence.pointer, occurrence.name)
                if base_prop is not None:
                    terminals = resolve_terminal_constraints(documents, file_name, base_prop)
                    if not cardinalities:
                        cardinalities = _shape_cardinalities(documents, file_name, base_prop)
                    category, _ = _role_terminal_contract(
                        terminals, plural=cardinalities == {"array"}
                    )
            if category in allowed_representation_profiles:
                observed_representation_profiles.setdefault(occurrence.name, set()).add(category)

    observed_multi_representation = {
        field: profiles
        for field, profiles in observed_representation_profiles.items()
        if len(profiles) > 1
    }
    for field, profiles in sorted(observed_multi_representation.items()):
        registered = multi_representation_contracts.get(field)
        if registered != profiles:
            lint.fail(
                ROLE_SUFFIX_REGISTRY_PATH,
                f"multi-representation field `{field}` resolves to {sorted(profiles)} but "
                f"registry declares {sorted(registered) if registered is not None else None}",
            )
    stale_multi_representation = sorted(
        set(multi_representation_contracts) - set(observed_multi_representation)
    )
    if stale_multi_representation:
        lint.fail(
            ROLE_SUFFIX_REGISTRY_PATH,
            "multi-representation field contracts are stale or no longer polymorphic: "
            f"{stale_multi_representation}",
        )

    for file_name, document in documents.items():
        positions = schema_file(documents, file_name)
        for pointer, node in positions.nodes:
            if isinstance(node, dict) and "x-arkret-identifier-role" in node:
                irole = node["x-arkret-identifier-role"]
                if not isinstance(irole, str) or irole not in ALLOWED_IDENTIFIER_ROLES:
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {pointer}: invalid x-arkret-identifier-role {irole!r}; "
                        f"allowed={sorted(ALLOWED_IDENTIFIER_ROLES)}",
                    )
        external_properties = {
            owner.pointer: _effective_external_property_names(document, owner.pointer, owner.node)
            for owner in positions.owners
        }
        for occurrence in positions.properties:
            owner_pointer = occurrence.pointer.rsplit("/properties/", 1)[0]
            lexical_owner = (
                "external_literal"
                if occurrence.name in external_properties.get(owner_pointer, ())
                else "arkret_owned"
            )
            if lexical_owner == "external_literal":
                continue

            name = occurrence.name
            inline_role = _resolve_inherited_annotation(
                documents,
                file_name,
                occurrence.pointer,
                name,
                occurrence.shape,
                "x-arkret-identifier-role",
            )
            if inline_role is None and isinstance(occurrence.shape, dict) and occurrence.shape.get("$ref", "").endswith("/properties/" + name):
                from .core import projected_property_source

                owner = resolve_json_pointer(document, "#" + owner_pointer) if owner_pointer else document
                source = projected_property_source(owner.get("properties", {})) if isinstance(owner, dict) else None
                if source:
                    origin, src_ptr = source
                    if origin in documents:
                        try:
                            src_shape = resolve_json_pointer(documents[origin], f"#{src_ptr}/properties/{name}")
                        except (KeyError, IndexError, TypeError, ValueError):
                            src_shape = None
                        if src_shape is not None:
                            inline_role = _resolve_inherited_annotation(
                                documents, origin, f"{src_ptr}/properties/{name}", name, src_shape, "x-arkret-identifier-role"
                            )

            exception_reason = inline_role if isinstance(inline_role, str) else "none"

            if name in forbidden_fields:
                terminals = resolve_terminal_constraints(documents, file_name, occurrence.shape)
                terminal_category, _ = _role_terminal_contract(terminals, plural=False)
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"NC-IDROLE-001 {occurrence.pointer}: Arkret-owned responsibility field "
                    f"`{name}` is forbidden regardless of terminal_category={terminal_category}; "
                    "use a subject-class and carrier-specific field such as "
                    "holder_principal_id, holder_service_id, controller_principal_id, "
                    "controller_account_id, or controller_actor_id",
                )
                continue

            responsibility_contract = responsibility_contracts.get(name)
            if responsibility_contract is not None:
                terminals = resolve_terminal_constraints(documents, file_name, occurrence.shape)
                cardinalities = _shape_cardinalities(documents, file_name, occurrence.shape)
                terminal_category, _ = _role_terminal_contract(
                    terminals, plural=cardinalities == {"array"}
                )
                required_carrier = responsibility_contract["terminal_category"]
                if cardinalities not in ({"scalar"}, set()):
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: `{name}` must be a scalar responsibility identifier",
                    )
                elif terminal_category != required_carrier:
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: `{name}` resolves to "
                        f"terminal_category={terminal_category}; required carrier is "
                        f"{required_carrier} for subject_class={responsibility_contract['subject_class']}",
                    )
                if (
                    name == "controller_principal_id"
                    and (
                        file_name in {
                            "applet-package.schema.json",
                            "applet-registration-epoch-transcript.schema.json",
                        }
                        or (
                            file_name == "event-payload.schema.json"
                            and "/$defs/applet_registration_payload/" in occurrence.pointer
                        )
                    )
                    and occurrence.shape.get("x-arkret-principal-kinds") != ["human", "organization"]
                ):
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: Applet controller_principal_id "
                        "must declare the exact human/organization publisher-principal constraint",
                    )
                continue

            if re.search(r"_by_(?:id|ids|did|dids|verification_method|verification_methods)$", name):
                bare_byline = re.sub(
                    r"_(?:id|ids|did|dids|verification_method|verification_methods)$",
                    "",
                    name,
                )
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"NC-IDROLE-001 {occurrence.pointer}: provenance/byline role `{name}` "
                    f"must retain the complete bare role `{bare_byline}`; its DidCoreId, Did, "
                    "DidUrl, or closed-union terminal is enforced independently of spelling",
                )
                continue

            if (
                (name.endswith("_service_kind") or name.endswith("_service_kinds"))
                and name not in registered_service_roles
                and not name.endswith(("_service_id", "_service_ids"))
            ):
                plural = name.endswith("_service_kinds")
                role_stem = name.removesuffix("_service_kinds").removesuffix("_service_kind")
                expected = f"{role_stem}_{'kinds' if plural else 'kind'}"
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"NC-IDROLE-001 {occurrence.pointer}: lexical_owner={lexical_owner}; "
                    f"role_stem={role_stem}; terminal_category=service_kind; "
                    f"required_subject_class=service; expected_suffix=_kind; "
                    f"exception_reason={exception_reason}; service is an entity-class "
                    f"qualifier here, so rename `{name}` to `{expected}` and keep the "
                    "service-only invariant in schema/authorization validation",
                )
                continue

            if (
                ({"service", "services"} & set(name.split("_")))
                and name not in registered_service_roles
                and name not in registered_service_qualified
                and not name.endswith(("_service_id", "_service_ids"))
            ):
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"NC-IDROLE-001 {occurrence.pointer}: lexical_owner={lexical_owner}; "
                    f"role_stem={name}; terminal_category=qualified_field; "
                    "required_subject_class=service; expected_suffix=role_specific; "
                    f"exception_reason={exception_reason}; `{name}` inserts service as an "
                    "entity-class qualifier; rename it according to its resolved value "
                    "category, or register the complete service role with exact field, "
                    "role_stem, and reason",
                )
                continue

            terminals = resolve_terminal_constraints(documents, file_name, occurrence.shape)
            cardinalities = _shape_cardinalities(documents, file_name, occurrence.shape)
            if (
                _role_terminal_contract(terminals, plural=cardinalities == {"array"})[0] is None
                and not _has_uri_terminal(terminals)
            ):
                base_prop = _enclosing_base_property(document, occurrence.pointer, name)
                if base_prop is not None:
                    terminals = resolve_terminal_constraints(documents, file_name, base_prop)
                    if not cardinalities:
                        cardinalities = _shape_cardinalities(documents, file_name, base_prop)

            # Inline x-arkret-identifier-role contracts
            if inline_role in ALLOWED_IDENTIFIER_ROLES:
                if inline_role == "key_selector":
                    if name != "key_id" and not name.endswith("_key_id"):
                        lint.fail(
                            SCHEMA_DIR / file_name,
                            f"NC-IDROLE-001 {occurrence.pointer}: x-arkret-identifier-role=key_selector "
                            f"requires key_id or *_key_id field spelling, got `{name}`",
                        )
                    continue
                if inline_role == "endpoint_selector":
                    if name != "endpoint" or not _has_uri_terminal(terminals):
                        lint.fail(
                            SCHEMA_DIR / file_name,
                            f"NC-IDROLE-001 {occurrence.pointer}: x-arkret-identifier-role=endpoint_selector "
                            f"requires `endpoint` with a URI-bearing selector union",
                        )
                    continue
                if inline_role == "discriminated_union_value":
                    if not re.search(r"/(?:oneOf|anyOf)/\d+/", occurrence.pointer):
                        lint.fail(
                            SCHEMA_DIR / file_name,
                            f"NC-IDROLE-001 {occurrence.pointer}: x-arkret-identifier-role=discriminated_union_value "
                            "must appear inside a closed union branch",
                        )
                    continue
                if inline_role == "polymorphic_reference":
                    t_cat, _ = _role_terminal_contract(terminals, plural=cardinalities == {"array"})
                    if t_cat is None:
                        lint.fail(
                            SCHEMA_DIR / file_name,
                            f"NC-IDROLE-001 {occurrence.pointer}: x-arkret-identifier-role=polymorphic_reference "
                            "requires at least one resolved identifier terminal",
                        )
                    continue

            # Declarative URL, URI, and Web Origin terminal contracts
            if name == "url" or name.endswith("_url") or name == "urls" or name.endswith("_urls"):
                plural_url = name == "urls" or name.endswith("_urls")
                expected_card = {"array"} if plural_url else {"scalar"}
                observed_schemes = _terminal_uri_schemes(terminals) & {"http", "https", "ws", "wss"}
                if cardinalities not in (expected_card, set()):
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: network locator `{name}` cardinality "
                        f"{sorted(cardinalities)} disagrees with suffix",
                    )
                elif not observed_schemes:
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: registered network locator "
                        f"`{name}` must constrain an HTTP(S)/WS(S) scheme; `format: uri` "
                        "alone does not establish URL semantics",
                    )
                elif name == "station_base_url" and file_name == "agent-operations.schema.json" and observed_schemes != {"https"}:
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: Agent runtime `station_base_url` must restrict scheme to https",
                    )
                continue

            if name == "uri" or name.endswith("_uri") or name == "uris" or name.endswith("_uris"):
                plural_uri = name == "uris" or name.endswith("_uris")
                expected_card = {"array"} if plural_uri else {"scalar"}
                if cardinalities not in (expected_card, set()):
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: URI reference `{name}` cardinality "
                        f"{sorted(cardinalities)} disagrees with suffix",
                    )
                elif not _has_uri_terminal(terminals):
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: URI reference `{name}` does not resolve to a URI terminal",
                    )
                continue

            if (name == "origin" or name.endswith("_origin")) and _has_uri_terminal(terminals):
                if cardinalities not in ({"scalar"}, set()):
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: complete Web Origin role `{name}` must resolve to a scalar URI terminal",
                    )
                elif not _has_closed_web_origin_terminal(terminals):
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: complete Web Origin role "
                        "`origin` must use the canonical scheme+host+effective-port profile "
                        "and reject userinfo, path, query, fragment, trailing slash, default "
                        "ports, out-of-range ports, and non-canonical host spelling",
                    )
                elif name == "widget_origin" and _web_origin_schemes(terminals) != {"https"}:
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: complete Web Origin role "
                        "`widget_origin` must allow exactly the registered schemes ['https']",
                    )
                continue

            provenance_byline = registered_provenance_bylines.get(name)
            if provenance_byline is not None:
                terminal_category, _ = _role_terminal_contract(
                    terminals, plural=cardinalities == {"array"}
                )
                capture = "./call-recording-artifact.schema.json#/$defs/capture_producer"
                if isinstance(occurrence.shape, dict) and occurrence.shape.get("$ref") in {
                    capture,
                    capture + "/oneOf/0",
                    capture + "/oneOf/1",
                }:
                    terminal_category = "capture_producer"
                if cardinalities not in ({"scalar"}, set()):
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: registered provenance/byline "
                        f"role `{name}` must be a scalar identifier",
                    )
                elif terminal_category not in provenance_byline[1]:
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: registered provenance/byline "
                        f"role `{name}` permits terminal_categories="
                        f"{sorted(provenance_byline[1])} but resolves to {terminal_category!r}",
                    )
                continue

            carrier_suffixes = {
                "_realm_actor_id": "realm_actor_id",
                "_realm_actor_ids": "realm_actor_id",
                "_principal_id": "did_core_id",
                "_principal_ids": "did_core_id",
                "_service_id": "did_core_id",
                "_service_ids": "did_core_id",
                "_station_id": "did_core_id",
                "_station_ids": "did_core_id",
                "_hardware_module_id": "did_core_id",
                "_hardware_module_ids": "did_core_id",
                "_account_id": "account_id",
                "_account_ids": "account_id",
                "_actor_id": "actor_id",
                "_actor_ids": "actor_id",
            }
            matched_carrier = next(
                (
                    (suffix, carrier)
                    for suffix, carrier in sorted(
                        carrier_suffixes.items(), key=lambda entry: -len(entry[0])
                    )
                    if name.endswith(suffix)
                    or (carrier == "realm_actor_id" and name == suffix.removeprefix("_"))
                ),
                None,
            )
            if matched_carrier is not None:
                declared_suffix, required_carrier = matched_carrier
                terminal_category, _ = _role_terminal_contract(
                    terminals, plural=name.endswith("_ids")
                )
                if terminal_category != required_carrier:
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-IDROLE-001 {occurrence.pointer}: `{name}` declares "
                        f"carrier suffix {declared_suffix} but resolves to "
                        f"terminal_category={terminal_category}; required carrier is "
                        f"{required_carrier}",
                    )
                    continue
                if name.endswith("_station_id") and name.startswith(("holder_", "controller_")):
                    if not isinstance(occurrence.shape, dict) or occurrence.shape.get("x-arkret-service-kind") != "station":
                        lint.fail(
                            SCHEMA_DIR / file_name,
                            f"NC-IDROLE-001 {occurrence.pointer}: `{name}` requires "
                            "machine-readable x-arkret-service-kind=station metadata",
                        )
                        continue
                if name.endswith("_hardware_module_id") and name.startswith(("holder_", "controller_")):
                    if not isinstance(occurrence.shape, dict) or occurrence.shape.get("x-arkret-required-binding") != "hardware_backed_attestation":
                        lint.fail(
                            SCHEMA_DIR / file_name,
                            f"NC-IDROLE-001 {occurrence.pointer}: `{name}` requires "
                            "machine-readable hardware-backed attestation binding",
                        )
                        continue

            inverse_mismatch = _representation_suffix_incompatibility(name, terminals, cardinalities)
            if inverse_mismatch is not None:
                declared_suffix, mismatch_reason = inverse_mismatch
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"NC-IDROLE-001 {occurrence.pointer}: lexical_owner={lexical_owner}; "
                    f"role_stem={name.removesuffix(declared_suffix)}; "
                    "terminal_category=non_identifier_or_mismatched_representation; "
                    "required_subject_class=unspecified; "
                    f"expected_suffix=none; exception_reason={exception_reason}; "
                    f"`{name}` declares {declared_suffix} but {mismatch_reason}",
                )
                continue

            if name.endswith(("_id", "_ids")) and (
                ("type", '"object"') in terminals
                or any(
                    kind in {"account_id", "actor_id", "realm_actor_id", "composite_identifier"}
                    and value == "closed_object"
                    for kind, value in terminals
                )
            ):
                terminal_category, expected_suffix = _role_terminal_contract(
                    terminals, plural=name.endswith("_ids")
                )
                if _role_name_matches_terminal(
                    name, terminal_category or "", expected_suffix or "", grammars
                ):
                    continue
                expected = (
                    name.removesuffix("_ids") + "s"
                    if name.endswith("_ids")
                    else name.removesuffix("_id")
                )
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"NC-IDROLE-001 {occurrence.pointer}: lexical_owner={lexical_owner}; "
                    f"role_stem={_role_stem(name, 'typed_object_id')}; "
                    "terminal_category=object; required_subject_class=unspecified; "
                    f"expected_suffix=object_role; exception_reason={exception_reason}; "
                    f"`{name}` claims an identifier representation but resolves to an "
                    f"object value; rename it to an object role such as `{expected}`",
                )
                continue

            plural = cardinalities == {"array"}
            terminal_category, expected_suffix = _role_terminal_contract(terminals, plural=plural)
            if terminal_category is None:
                continue
            if terminal_category == "uri":
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"NC-IDROLE-001 {occurrence.pointer}: lexical_owner={lexical_owner}; "
                    f"role_stem={name}; terminal_category=uri; "
                    "required_subject_class=unspecified; expected_suffix=semantic_registration; "
                    f"exception_reason={exception_reason}; `format: uri` does not determine "
                    "whether the Arkret-owned field is a network `_url`, a generic `_uri`, "
                    "or a complete Web Origin role",
                )
                continue
            if cardinalities not in ({"array"}, {"scalar"}, set()):
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"NC-IDROLE-001 {occurrence.pointer}: lexical_owner={lexical_owner}; "
                    f"role_stem={name}; terminal_category=mixed_cardinality; "
                    "required_subject_class=unspecified; expected_suffix=none; "
                    f"exception_reason={exception_reason}; identifier scalar/array unions "
                    "require an inline x-arkret-identifier-role contract",
                )
                continue
            if expected_suffix is None:
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"NC-IDROLE-001 {occurrence.pointer}: lexical_owner={lexical_owner}; "
                    f"role_stem={name}; terminal_category={terminal_category}; "
                    "required_subject_class=unspecified; expected_suffix=none; "
                    f"exception_reason={exception_reason}; multiple identifier terminal "
                    "categories require a closed discriminated union and inline x-arkret-identifier-role",
                )
                continue
            if _role_name_matches_terminal(name, terminal_category, expected_suffix, grammars):
                continue
            description = (
                occurrence.shape.get("description", "") if isinstance(occurrence.shape, dict) else ""
            )
            required_subject_class = "service" if "service" in description.lower() else "unspecified"
            role_stem = _role_stem(name, terminal_category)
            lint.fail(
                SCHEMA_DIR / file_name,
                f"NC-IDROLE-001 {occurrence.pointer}: lexical_owner={lexical_owner}; "
                f"role_stem={role_stem}; terminal_category={terminal_category}; "
                f"required_subject_class={required_subject_class}; "
                f"expected_suffix={expected_suffix}; exception_reason={exception_reason}; "
                f"Arkret-owned single identifiers must use `{name}{expected_suffix}`",
            )


# --------------------------------------------------------------------------
# Collection naming & inline x-arkret-pagination / x-arkret-collection-role
# --------------------------------------------------------------------------


def _is_plural_noun_phrase(
    name: str, singular_s_token_set: set[str], irregular_plural_set: set[str]
) -> bool:
    final_token = name.rsplit("_", 1)[-1]
    if final_token in irregular_plural_set:
        return True
    return final_token.endswith("s") and final_token not in singular_s_token_set


def check_collection_field_contracts(lint: Lint) -> None:
    """Enforce NC-COLLECTION-001 via lexical plural tables + inline x-arkret-collection-role & x-arkret-pagination."""
    registry = load_json(lint, COLLECTION_NAMING_REGISTRY_PATH)
    if not isinstance(registry, dict):
        return
    singular_s_tokens = registry.get("singular_s_tokens")
    irregular_plurals = registry.get("irregular_plurals", [])
    if (
        not isinstance(singular_s_tokens, list)
        or not all(isinstance(item, str) and item for item in singular_s_tokens)
        or not isinstance(irregular_plurals, list)
        or not all(isinstance(item, str) and item for item in irregular_plurals)
    ):
        lint.fail(
            COLLECTION_NAMING_REGISTRY_PATH,
            "singular_s_tokens and irregular_plurals must be arrays of strings",
        )
        return
    singular_s_token_set = set(singular_s_tokens)
    irregular_plural_set = set(irregular_plurals)

    documents = _schema_documents(lint)
    for file_name, document in documents.items():
        positions = schema_file(documents, file_name)
        external_properties = {
            owner.pointer: _effective_external_property_names(document, owner.pointer, owner.node)
            for owner in positions.owners
        }
        for occurrence in positions.properties:
            owner_pointer = occurrence.pointer.rsplit("/properties/", 1)[0]
            if occurrence.name in external_properties.get(owner_pointer, ()):
                continue
            direct_crole = (
                occurrence.shape.get("x-arkret-collection-role")
                if isinstance(occurrence.shape, dict)
                else None
            )
            inline_crole = _resolve_inherited_annotation(
                documents,
                file_name,
                occurrence.pointer,
                occurrence.name,
                occurrence.shape,
                "x-arkret-collection-role",
            )
            if inline_crole is not None and inline_crole not in ALLOWED_COLLECTION_ROLES:
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"NC-COLLECTION-001 {occurrence.pointer}: unknown x-arkret-collection-role "
                    f"{inline_crole!r}; allowed={sorted(ALLOWED_COLLECTION_ROLES)}",
                )
                continue
            terminals = resolve_terminal_constraints(documents, file_name, occurrence.shape)
            cardinalities = _shape_cardinalities(documents, file_name, occurrence.shape)
            base_prop = _enclosing_base_property(document, occurrence.pointer, occurrence.name)
            if base_prop is not None:
                terminals = tuple(
                    dict.fromkeys((*terminals, *resolve_terminal_constraints(documents, file_name, base_prop)))
                )
                if not cardinalities:
                    cardinalities = _shape_cardinalities(documents, file_name, base_prop)
            if cardinalities != {"array"} or ("type", '"object"') not in terminals:
                if direct_crole is not None:
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"NC-COLLECTION-001 {occurrence.pointer}: x-arkret-collection-role "
                        "may only annotate an object-array property",
                    )
                continue
            if inline_crole in ALLOWED_COLLECTION_ROLES:
                continue
            if _is_plural_noun_phrase(occurrence.name, singular_s_token_set, irregular_plural_set):
                continue
            lint.fail(
                SCHEMA_DIR / file_name,
                f"NC-COLLECTION-001 {occurrence.pointer}: lexical_owner=arkret_owned; "
                f"role_stem={occurrence.name}; terminal_category=object_array; "
                "expected_suffix=<plural>; exception_reason=none; object collections "
                "must use the shortest unambiguous plural role, or declare inline "
                "x-arkret-collection-role",
            )

    required_pagination_keys = {
        "collection_field",
        "companion_fields",
        "pagination_mode",
        "handle_purpose",
        "frozen_scope",
        "ack_mechanism",
        "failure_recovery_action",
    }
    for file_name, document in documents.items():
        schema_path = SCHEMA_DIR / file_name
        for pointer, node in schema_file(documents, file_name).nodes:
            if not isinstance(node, dict):
                continue
            properties = node.get("properties")
            has_props = isinstance(properties, dict)
            external_names = external_literal_property_names(node) if has_props else frozenset()
            owned_names = tuple(name for name in properties if name not in external_names) if has_props else ()
            companions = sorted(
                name
                for name in owned_names
                if name != "rate_limited"
                and (
                    name in {"limited", "next_cursor", "has_more"}
                    or name.endswith(("_limited", "_next_cursor", "_has_more"))
                )
            )
            collections = sorted(
                name
                for name in owned_names
                if isinstance(properties.get(name), dict)
                and _shape_cardinalities(documents, file_name, properties[name]) == {"array"}
            )
            observed_page = bool(companions and collections)
            pagination = node.get("x-arkret-pagination")
            if pagination is None:
                if observed_page:
                    lint.fail(
                        schema_path,
                        f"NC-COLLECTION-001 {pointer}: pagination owner closure drift: "
                        f"unregistered pagination object with collections={collections} "
                        f"and companions={companions}; declare x-arkret-pagination inline",
                    )
                continue
            if not isinstance(pagination, dict) or set(pagination) != required_pagination_keys:
                lint.fail(
                    schema_path,
                    f"NC-COLLECTION-001 {pointer}: x-arkret-pagination must declare exact keys "
                    f"{sorted(required_pagination_keys)}",
                )
                continue
            if not has_props or node.get("type") != "object":
                lint.fail(
                    schema_path,
                    f"NC-COLLECTION-001 {pointer}: x-arkret-pagination must annotate an object schema with properties",
                )
                continue
            collection_field = pagination["collection_field"]
            declared_companions = pagination["companion_fields"]
            if (
                not isinstance(collection_field, str)
                or not collection_field
                or not isinstance(declared_companions, list)
                or not declared_companions
                or not all(isinstance(item, str) and item for item in declared_companions)
            ):
                lint.fail(
                    schema_path,
                    f"NC-COLLECTION-001 {pointer}: x-arkret-pagination collection_field/companion_fields malformed",
                )
                continue
            for attr in (
                "pagination_mode",
                "handle_purpose",
                "frozen_scope",
                "ack_mechanism",
                "failure_recovery_action",
            ):
                val = pagination.get(attr)
                if not isinstance(val, str) or not val.strip():
                    lint.fail(
                        schema_path,
                        f"NC-COLLECTION-001 {pointer}: x-arkret-pagination.{attr} must be a non-empty string",
                    )
            if pagination.get("pagination_mode") not in ALLOWED_PAGINATION_MODES:
                lint.fail(
                    schema_path,
                    f"NC-COLLECTION-001 {pointer}: unknown pagination_mode {pagination.get('pagination_mode')!r}",
                )
            if not isinstance(properties.get(collection_field), dict):
                lint.fail(
                    schema_path,
                    f"NC-COLLECTION-001 {pointer}: pagination object is missing collection field `{collection_field}`",
                )
                continue
            cardinalities = _shape_cardinalities(documents, file_name, properties[collection_field])
            missing = [name for name in declared_companions if name not in properties]
            unexpected_companions = sorted(set(companions) - set(declared_companions))
            if cardinalities != {"array"} or missing or unexpected_companions:
                lint.fail(
                    schema_path,
                    f"NC-COLLECTION-001 {pointer}: pagination object requires array "
                    f"`{collection_field}` and companion fields {declared_companions}; "
                    f"missing={missing}; unregistered_companions={unexpected_companions}",
                )
            if len(declared_companions) == 2 and declared_companions[0] == "has_more":
                lint.fail(
                    schema_path,
                    f"NC-COLLECTION-001 {pointer}: companion_fields {declared_companions} "
                    "reverses canonical [next_*cursor, has_more] order",
                )


# --------------------------------------------------------------------------
# Declarative identifier value categories (0 off-schema occurrence counts!)
# --------------------------------------------------------------------------


def derive_category(
    terminals: tuple[tuple[str, str], ...], id_kinds: frozenset[str]
) -> str | None:
    if not terminals:
        return None
    categories: set[str] = set()
    for kind, value in terminals:
        if kind == "pattern":
            slugs = _extract_ak_typed_slugs(value)
            if slugs:
                if slugs == ["did_core"]:
                    categories.add("responsibility_identity_material")
                    continue
                if all(slug in id_kinds for slug in slugs):
                    categories.add("typed_object_id")
                    continue
                return None
            if _DID_PREFIX_RE.match(value):
                categories.add("responsibility_identity_material")
                continue
            if _AK_SYMBOL_PREFIX_RE.match(value):
                categories.add("registry_catalog_symbol")
                continue
            return None
        if kind in {"const", "enum"}:
            values = value.split("|")
            if values and all(item.startswith("ak.") for item in values):
                categories.add("registry_catalog_symbol")
                continue
            return None
        if kind in {"account_id", "actor_id", "realm_actor_id", "composite_identifier"} and value == "closed_object":
            categories.add("responsibility_identity_material")
            continue
        return None
    if len(categories) == 1:
        return next(iter(categories))
    return None


def registered_id_kinds(id_kind_registry: Any) -> frozenset[str]:
    if not isinstance(id_kind_registry, dict):
        return frozenset()
    slugs: set[str] = set()
    for section in ("id_kinds", "special_forms"):
        rows = id_kind_registry.get(section)
        if isinstance(rows, list):
            slugs |= {
                row["kind"]
                for row in rows
                if isinstance(row, dict) and isinstance(row.get("kind"), str)
            }
    return frozenset(slugs)


def _prose_categories(lint: Lint) -> set[str]:
    text = read_text(COMMON_FIELDS_PATH)
    markers = IDENTIFIER_CATEGORY_MARKER_RE.findall(text)
    if len(markers) != len(set(markers)):
        lint.fail(COMMON_FIELDS_PATH, "identifier_category markers must be unique")
    if not markers:
        lint.fail(
            COMMON_FIELDS_PATH,
            "2.1 must declare the identifier value-category table with identifier_category markers",
        )
    return set(markers)


def check_identifier_value_categories(lint: Lint) -> None:
    """Close NC-FIELDCASE-001 and NC-IDENTIFIER-001 via terminal constraints and inline annotations."""
    documents = _schema_documents(lint)
    check_wire_property_name_case(lint, documents)

    prose_categories = _prose_categories(lint)
    registry = load_json(lint, IDENTIFIER_CLASSIFICATION_PATH)
    if not isinstance(registry, dict):
        return
    declared_categories = registry.get("categories")
    if not isinstance(declared_categories, list) or set(declared_categories) != prose_categories:
        lint.fail(
            IDENTIFIER_CLASSIFICATION_PATH,
            "categories must equal the identifier_category markers of common-fields.md 2.1: "
            f"prose={sorted(prose_categories)}",
        )
        return
    if "pending_convergence_categories" in registry:
        lint.fail(
            IDENTIFIER_CLASSIFICATION_PATH,
            "pending_convergence_categories is retired; all identifier categories must be converged",
        )
    if registry.get("classifications", []) != []:
        lint.fail(
            IDENTIFIER_CLASSIFICATION_PATH,
            "off-schema identifier classification occurrence rows are retired; declare x-arkret-identifier-category inline on the owning JSON Schema definition or property",
        )

    id_kind_registry = load_json(lint, ID_KIND_REGISTRY_PATH)
    actor = documents.get("common-ids.schema.json", {}).get("$defs", {}).get("actor_id", {})
    if "oneOf" in actor and isinstance(id_kind_registry, dict):
        tags = [v.get("properties", {}).get("kind", {}).get("const") for v in actor["oneOf"]]
        declared = (
            id_kind_registry.get("composite_identity_contract", {}).get("actor_id", {}).get("variants")
        )
        if not isinstance(declared, list) or sorted(declared, key=str) != sorted(tags, key=str):
            lint.fail(ID_KIND_REGISTRY_PATH, "ActorId variants must match every closed actor_id branch")
    id_kinds = registered_id_kinds(id_kind_registry)
    if not id_kinds:
        lint.fail(ID_KIND_REGISTRY_PATH, "id_kinds must be a non-empty array of kind rows")
        return

    digest_terminal_re = re.compile(
        r"^\^\(?(?:\?:)?(?:sha256|blake3)(?:\|(?:sha256|blake3))?\)?:\[0-9a-f\]\{64\}\$$"
    )
    pseudo_prefix_re = re.compile(r"^\^\(?(?:\?:)?([a-z][a-z0-9_]*):(?![/])")
    allowed_colon_prefixes = {"ak", "did", "sha256", "blake3", "geo", "acct"}

    for file_name, document in documents.items():
        positions = schema_file(documents, file_name)
        external_properties = {
            owner.pointer: _effective_external_property_names(document, owner.pointer, owner.node)
            for owner in positions.owners
        }
        for pointer, node in positions.nodes:
            if isinstance(node, dict):
                if isinstance(node.get("pattern"), str):
                    m_pre = pseudo_prefix_re.match(node["pattern"])
                    if m_pre and m_pre.group(1) not in allowed_colon_prefixes:
                        lint.fail(
                            SCHEMA_DIR / file_name,
                            f"{pointer} declares unregistered pseudo-type prefix `{m_pre.group(1)}:` in pattern {node['pattern']!r}",
                        )
                if "x-arkret-identifier-category" in node:
                    icat = node["x-arkret-identifier-category"]
                    if not isinstance(icat, str) or icat not in INLINE_IDENTIFIER_CATEGORIES:
                        lint.fail(
                            SCHEMA_DIR / file_name,
                            f"{pointer} declares invalid x-arkret-identifier-category {icat!r}; "
                            f"allowed={sorted(INLINE_IDENTIFIER_CATEGORIES)}",
                        )

        for occurrence in positions.properties:
            name = occurrence.name
            if isinstance(occurrence.shape, dict) and occurrence.shape.get("type") == "null":
                continue
            owner_pointer = occurrence.pointer.rsplit("/properties/", 1)[0]
            is_external_prop = name in external_properties.get(owner_pointer, ())

            terminals = resolve_terminal_constraints(documents, file_name, occurrence.shape)
            if not terminals:
                base_prop = _enclosing_base_property(document, occurrence.pointer, name)
                if base_prop is not None:
                    terminals = resolve_terminal_constraints(documents, file_name, base_prop)

            if name.endswith(("_handle", "_handles")):
                check_typed_id_namespace_disjointness(
                    lint, file_name, occurrence.pointer, name, "local_correlation_handle", terminals
                )
                continue

            is_id_named = name == "id" or name.endswith(IDENTIFIER_NAME_SUFFIXES)
            derived_cat = derive_category(terminals, id_kinds)
            inline_cat = _resolve_inherited_annotation(
                documents,
                file_name,
                occurrence.pointer,
                name,
                occurrence.shape,
                "x-arkret-identifier-category",
            )
            if derived_cat is not None and inline_cat is not None and derived_cat != inline_cat:
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"{occurrence.pointer}: inline x-arkret-identifier-category={inline_cat!r} "
                    f"contradicts resolved terminal category {derived_cat!r}",
                )

            category = derived_cat if derived_cat is not None else (
                inline_cat if inline_cat in INLINE_IDENTIFIER_CATEGORIES else (
                    "external_system_identifier" if is_external_prop else None
                )
            )

            is_hex_digest = bool(terminals) and all(
                k == "pattern" and bool(digest_terminal_re.match(v)) for k, v in terminals
            )
            if derived_cat == "registry_catalog_symbol" and is_id_named:
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"{occurrence.pointer}: registry_catalog_symbol property `{name}` must not carry an `id`/`_id(s)` suffix",
                )
            if is_hex_digest and is_id_named:
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"{occurrence.pointer}: cryptographic_digest property `{name}` must not carry an `id`/`_id(s)` suffix",
                )
            if is_id_named:
                if not is_external_prop:
                    check_typed_id_namespace_disjointness(
                        lint, file_name, occurrence.pointer, name, category, terminals
                    )
                is_signer_key_selector = category == "local_correlation_handle" and (
                    name == "key_id" or name.endswith("_key_id")
                )
                if (
                    category
                    not in {
                        "typed_object_id",
                        "responsibility_identity_material",
                        "external_system_identifier",
                    }
                    and not is_signer_key_selector
                ):
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"{occurrence.pointer}: `{name}` carries `id`/`_id(s)` but resolves to category `{category}`",
                    )

    _check_pending_renames(lint, registry, documents)


def _check_pending_renames(lint: Lint, registry: dict, documents: dict[str, Any]) -> None:
    rows = registry.get("pending_rename_convergence")
    if not isinstance(rows, list):
        lint.fail(IDENTIFIER_CLASSIFICATION_PATH, "pending_rename_convergence must be an array")
        return
    seen: set[tuple[str, str]] = set()
    for position, row in enumerate(rows):
        where = f"pending_rename_convergence[{position}]"
        if not isinstance(row, dict):
            lint.fail(IDENTIFIER_CLASSIFICATION_PATH, f"{where} must be an object")
            continue
        file_name = row.get("file")
        pointer = row.get("pointer")
        name = row.get("name")
        suggested = row.get("suggested_name")
        if not all(
            isinstance(value, str) and value for value in (file_name, pointer, name, suggested)
        ):
            lint.fail(
                IDENTIFIER_CLASSIFICATION_PATH,
                f"{where} needs string file/pointer/name/suggested_name",
            )
            continue
        if not row.get("owner_batch") or not row.get("reason"):
            lint.fail(IDENTIFIER_CLASSIFICATION_PATH, f"{where} needs owner_batch and reason")
        if (file_name, pointer) in seen:
            lint.fail(IDENTIFIER_CLASSIFICATION_PATH, f"{where} duplicates {file_name}#{pointer}")
            continue
        seen.add((file_name, pointer))
        if suggested == name or not re.fullmatch(r"[a-z][a-z0-9_]*", suggested):
            lint.fail(
                IDENTIFIER_CLASSIFICATION_PATH,
                f"{where} suggested_name must be a different snake_case field name",
            )
        document = documents.get(file_name)
        if document is None:
            lint.fail(IDENTIFIER_CLASSIFICATION_PATH, f"{where} names an unknown schema {file_name}")
            continue
        if not pointer.endswith(f"/properties/{name}"):
            lint.fail(IDENTIFIER_CLASSIFICATION_PATH, f"{where} pointer must address `{name}`")
            continue
        try:
            resolve_json_pointer(document, f"#{pointer}")
        except (KeyError, TypeError, ValueError):
            lint.fail(
                IDENTIFIER_CLASSIFICATION_PATH,
                f"{where} no longer resolves; delete the row once the rename has landed",
            )


# --------------------------------------------------------------------------
# Duration field units (common-fields.md 3.0.2) — 0 hardcoded path exceptions
# --------------------------------------------------------------------------

DURATION_NOUNS = frozenset(
    {"ttl", "timeout", "window", "period", "cooldown", "age", "staleness", "duration"}
)
FORBIDDEN_DURATION_UNIT_SUFFIXES = ("_seconds", "_minutes", "_hours", "_days")
DURATION_MAX_SAFE_INTEGER_MS = 9007199254740991


def _resolve_duration_bounds(
    documents: dict[str, Any], file_name: str, shape: Any
) -> tuple[set[str], int | None, int | None]:
    seen: set[tuple[str, str]] = set()
    types: set[str] = set()
    minimums: list[int] = []
    maximums: list[int] = []

    def visit(current_file: str, node: Any) -> None:
        if not isinstance(node, dict):
            return
        ref = node.get("$ref")
        if isinstance(ref, str):
            resolved_ref = _registered_schema_reference(documents, current_file, ref)
            if resolved_ref is not None:
                target_file, fragment = resolved_ref
                edge = (target_file, ref)
                if edge not in seen and target_file in documents:
                    seen.add(edge)
                    try:
                        resolved = (
                            documents[target_file]
                            if not fragment
                            else resolve_json_pointer(documents[target_file], fragment)
                        )
                    except (KeyError, TypeError, ValueError):
                        resolved = None
                    if resolved is not None:
                        visit(target_file, resolved)
        raw_type = node.get("type")
        if isinstance(raw_type, str):
            types.add(raw_type)
        elif isinstance(raw_type, list):
            for item in raw_type:
                if isinstance(item, str):
                    types.add(item)
        raw_min = node.get("minimum")
        if isinstance(raw_min, int) and not isinstance(raw_min, bool):
            minimums.append(raw_min)
        raw_max = node.get("maximum")
        if isinstance(raw_max, int) and not isinstance(raw_max, bool):
            maximums.append(raw_max)
        for sub in node.get("allOf", []):
            visit(current_file, sub)

    visit(file_name, shape)
    return (
        types,
        max(minimums) if minimums else None,
        min(maximums) if maximums else None,
    )


def check_duration_field_units(lint: Lint) -> None:
    """Close NC-DURATION-001 using bounded integer *_ms and inline x-arkret-member-role."""
    documents = _schema_documents(lint)
    for file_name, document in documents.items():
        positions = schema_file(documents, file_name)
        external_properties = {
            owner.pointer: _effective_external_property_names(document, owner.pointer, owner.node)
            for owner in positions.owners
        }
        for occurrence in positions.properties:
            owner_pointer = occurrence.pointer.rsplit("/properties/", 1)[0]
            if occurrence.name in external_properties.get(owner_pointer, ()):
                continue
            name = occurrence.name
            words = split_name_words(name)
            terminals = resolve_terminal_constraints(documents, file_name, occurrence.shape)
            patterns = [value for kind, value in terminals if kind == "pattern"]
            is_integer = any(kind == "type" and '"integer"' in value for kind, value in terminals)
            is_string = any(kind == "type" and '"string"' in value for kind, value in terminals)
            has_label_set = any(kind in {"enum", "const"} for kind, _value in terminals)
            member_role = _resolve_inherited_annotation(
                documents,
                file_name,
                occurrence.pointer,
                name,
                occurrence.shape,
                "x-arkret-member-role",
            )
            violation: str | None = None

            if name.endswith(FORBIDDEN_DURATION_UNIT_SUFFIXES):
                violation = (
                    f"`{name}` uses a retired duration unit suffix; 3.0.2 requires "
                    "Arkret-owned fixed durations to use integer milliseconds (`_ms`)"
                )
            elif name.endswith("_ms"):
                types, min_val, max_val = _resolve_duration_bounds(
                    documents, file_name, occurrence.shape
                )
                if "integer" not in types or not (types <= {"integer", "null"}):
                    violation = (
                        f"`{name}` must be JSON integer (or nullable integer), got types={sorted(types)}"
                    )
                elif min_val is None or min_val < 0:
                    violation = f"`{name}` must explicitly declare integer `minimum >= 0`"
                elif max_val is None or max_val > DURATION_MAX_SAFE_INTEGER_MS:
                    violation = (
                        f"`{name}` must explicitly declare integer `maximum <= {DURATION_MAX_SAFE_INTEGER_MS}`"
                    )
                elif min_val > max_val:
                    violation = f"`{name}` has `minimum` ({min_val}) > `maximum` ({max_val})"
            elif any(p.startswith("^P(") or "PT" in p for p in patterns):
                violation = (
                    f"`{name}` carries an ISO 8601 duration pattern; 3.0.2 requires "
                    "Arkret-owned fixed durations to use integer milliseconds (`_ms`)"
                )
            elif words and words[-1] in DURATION_NOUNS:
                if "_count_per_" in name or member_role in {"ordinal", "count"}:
                    violation = None
                elif is_integer:
                    violation = (
                        f"`{name}` is an integer duration field whose name carries "
                        "no `_ms` suffix; 3.0.2 requires integer milliseconds (`_ms`)"
                    )
                elif is_string and not has_label_set:
                    violation = (
                        f"`{name}` is a duration string; 3.0.2 requires Arkret-owned "
                        "fixed durations to use integer milliseconds (`_ms`)"
                    )

            if violation is not None:
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"{occurrence.pointer} violates NC-DURATION-001: {violation}",
                )


# --------------------------------------------------------------------------
# Slug field closure (common-fields.md 3.0.3) via inline x-arkret-slug-entity
# --------------------------------------------------------------------------

SLUG_REFERENCE_RE = re.compile(r"\A([a-z][a-z0-9]*)_slug(?:_.+)?\Z")


def check_slug_field_closure(lint: Lint) -> None:
    """Close NC-SLUG-001 dynamically from inline x-arkret-slug-entity declarations."""
    documents = _schema_documents(lint)
    entity_names: set[str] = set()

    for file_name, document in documents.items():
        for pointer, node in schema_file(documents, file_name).nodes:
            if isinstance(node, dict) and "x-arkret-slug-entity" in node:
                entity = node["x-arkret-slug-entity"]
                if not isinstance(entity, str) or not re.fullmatch(r"[a-z][a-z0-9]*", entity):
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"{pointer} violates NC-SLUG-001: x-arkret-slug-entity must be a lowercase entity word, got {entity!r}",
                    )
                elif not pointer.endswith("/properties/slug"):
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"{pointer} violates NC-SLUG-001: x-arkret-slug-entity may only annotate an owning bare `slug` property",
                    )
                else:
                    entity_names.add(entity)

    for file_name, document in documents.items():
        positions = schema_file(documents, file_name)
        external_properties = {
            owner.pointer: _effective_external_property_names(document, owner.pointer, owner.node)
            for owner in positions.owners
        }
        for occurrence in positions.properties:
            owner_pointer = occurrence.pointer.rsplit("/properties/", 1)[0]
            if occurrence.name in external_properties.get(owner_pointer, ()):
                continue
            if "slug" not in split_name_words(occurrence.name):
                continue
            types = _role_types(documents, file_name, occurrence.shape) - {"null", "unknown"}
            if types and types != {"string"}:
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"NC-SLUG-001 {occurrence.pointer}: slug must be a scalar string",
                )
            if occurrence.name == "slug":
                declared = (
                    occurrence.shape.get("x-arkret-slug-entity")
                    if isinstance(occurrence.shape, dict)
                    else None
                )
                if not isinstance(declared, str) or not re.fullmatch(r"[a-z][a-z0-9]*", declared):
                    lint.fail(
                        SCHEMA_DIR / file_name,
                        f"{occurrence.pointer} violates NC-SLUG-001: bare `slug` is reserved "
                        "for the owning object's canonical slug field (3.0.3) and must declare "
                        "inline x-arkret-slug-entity, or rename the reference to `<entity>_slug`",
                    )
                continue
            reference = SLUG_REFERENCE_RE.fullmatch(occurrence.name)
            if reference is None:
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"{occurrence.pointer} violates NC-SLUG-001: a slug reference MUST be "
                    f"named `<entity>_slug` with an optional role/time qualifier, got `{occurrence.name}`",
                )
                continue
            if reference.group(1) not in entity_names:
                lint.fail(
                    SCHEMA_DIR / file_name,
                    f"{occurrence.pointer} violates NC-SLUG-001: `{occurrence.name}` references "
                    f"entity `{reference.group(1)}`, which has no declared x-arkret-slug-entity "
                    "owning `slug` property",
                )


# --------------------------------------------------------------------------
# Current-state, policy, wire-field-roles, audit, facet-event checks
# --------------------------------------------------------------------------


def check_current_state_naming(lint: Lint) -> None:
    schema_name = "current-state.schema.json"
    schema_path = ARTIFACTS / "schemas" / schema_name
    registry_path = ARTIFACTS / "registry" / "contract-registry.json"

    schema = load_json(lint, schema_path)
    registry = (load_json(lint, registry_path) or {}).get("current_state_registry", {})
    if schema is None or registry is None:
        return

    defs = schema.get("$defs")
    if not isinstance(defs, dict):
        lint.fail(schema_path, "current state schema has no $defs object")
        return

    entries = registry.get("state_kinds")
    if not isinstance(entries, list):
        lint.fail(registry_path, "current-state-registry needs a state_kinds array")
        return

    registered: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            lint.fail(registry_path, "state_kinds entries must be objects")
            continue
        kind = entry.get("state_kind")
        schema_ref = entry.get("schema_ref")
        if not isinstance(kind, str) or not isinstance(schema_ref, str):
            lint.fail(registry_path, "state_kinds entry needs string state_kind/schema_ref")
            continue
        expected_ref = f"schemas/{schema_name}#/$defs/current_{kind}"
        if schema_ref != expected_ref:
            lint.fail(
                registry_path,
                f"state_kind `{kind}` must resolve to `{expected_ref}`, got `{schema_ref}`; "
                "the Current prefix must be derived from the registered kind rather than chosen",
            )
            continue
        if f"current_{kind}" not in defs:
            lint.fail(
                schema_path,
                f"registered state_kind `{kind}` has no `$defs/current_{kind}` envelope",
            )
            continue
        registered.add(f"current_{kind}")

    declared = {name for name in defs if name.startswith("current_")}
    unregistered = sorted(declared - registered)
    if unregistered:
        lint.fail(
            schema_path,
            f"Current $defs keys with no registered state_kind: {unregistered}; "
            "register the kind or rename the type to a wrapper word R4 allows",
        )

    branches = schema.get("oneOf")
    if not isinstance(branches, list):
        lint.fail(schema_path, "current state root needs a oneOf array")
    else:
        root_refs = [branch.get("$ref") for branch in branches if isinstance(branch, dict)]
        expected_refs = {f"#/$defs/{name}" for name in registered}
        if len(root_refs) != len(branches) or any(not isinstance(ref, str) for ref in root_refs):
            lint.fail(schema_path, "current state root branches need registered $refs")
        else:
            missing = sorted(expected_refs - set(root_refs))
            unexpected = sorted(set(root_refs) - expected_refs)
            if missing:
                lint.fail(schema_path, f"registered current envelopes missing from root oneOf: {missing}")
            if unexpected:
                lint.fail(schema_path, f"unregistered current envelopes in root oneOf: {unexpected}")
            if len(root_refs) != len(set(root_refs)):
                lint.fail(schema_path, "current state root repeats an envelope")

    for other_path in sorted((ARTIFACTS / "schemas").glob("*.json")):
        other = load_json(lint, other_path)
        if other is None:
            continue

        def walk(node: Any) -> None:
            if isinstance(node, dict):
                for key, value in node.items():
                    if key == "$defs" and isinstance(value, dict):
                        strays = sorted(n for n in value if n == "result" or n.endswith("_result"))
                        if strays:
                            lint.fail(
                                other_path,
                                f"`_result` is not a protocol type role; "
                                f"rename {strays} according to its actual message or domain role",
                            )
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)

        walk(other)


CREATOR_ORIGINAL_OWNERS = frozenset(
    {
        ("event-payload.schema.json", "#/$defs/mls_genesis_payload/properties/creator_leaf_authority"),
        ("realm-invite-link.schema.json", "#/$defs/definition_value/properties/creator_actor_id"),
    }
)
POLICY_SUFFIXES = ("_policy_id", "_policy", "_profile")


def _resolve_local_schema_ref(
    documents: dict[str, Any], current_file: str, ref: str
) -> tuple[str, dict[str, Any]] | None:
    target, sep, fragment = ref.partition("#")
    target_file = current_file if not target else Path(target).name
    doc = documents.get(target_file)
    if not isinstance(doc, dict):
        return None
    node: Any = doc
    if sep:
        for token in fragment.split("/"):
            if not token:
                continue
            token = token.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and token in node:
                node = node[token]
            else:
                return None
    return (target_file, node) if isinstance(node, dict) else None


def _effective_object_properties(
    documents: dict[str, Any],
    current_file: str,
    node: dict[str, Any],
    visited: frozenset[tuple[str, str]] = frozenset(),
) -> dict[str, Any]:
    props: dict[str, Any] = {}
    ref = node.get("$ref")
    if isinstance(ref, str):
        resolved = _resolve_local_schema_ref(documents, current_file, ref)
        if resolved is not None:
            rfile, rnode = resolved
            key = (rfile, ref)
            if key not in visited:
                props.update(_effective_object_properties(documents, rfile, rnode, visited | {key}))
    direct = node.get("properties")
    if isinstance(direct, dict):
        props.update(direct)
    for sub in node.get("allOf") or []:
        if isinstance(sub, dict):
            props.update(_effective_object_properties(documents, current_file, sub, visited))
    return props


def _policy_axis_conflicts(props: dict[str, Any]) -> list[tuple[str, list[str]]]:
    axes: dict[str, set[str]] = {}
    for name in props:
        for suffix in POLICY_SUFFIXES:
            if name.endswith(suffix) and len(name) > len(suffix):
                axes.setdefault(name[: -len(suffix)], set()).add(suffix)
                break
    return [(axis, sorted(sufs)) for axis, sufs in sorted(axes.items()) if len(sufs) > 1]


def check_policy_field_contracts(lint: Lint) -> None:
    """NC-POLICYFIELD-001: reject same-axis policy suffix conflicts within one object scope."""
    documents: dict[str, Any] = {}
    for path in sorted((ARTIFACTS / "schemas").glob("*.json")):
        data = load_json(lint, path)
        if isinstance(data, dict):
            documents[path.name] = data

    for fname, doc in sorted(documents.items()):
        schema_path = ARTIFACTS / "schemas" / fname

        def walk(node: Any, ptr: str, inherited: dict[str, Any]) -> None:
            if not isinstance(node, dict):
                return
            is_object = "properties" in node or "allOf" in node or "$ref" in node
            if is_object:
                local_props = _effective_object_properties(documents, fname, node)
                if local_props:
                    merged = (
                        {**inherited, **local_props}
                        if inherited and "properties" in node and "allOf" in node
                        else local_props
                    )
                    for axis, suffixes in _policy_axis_conflicts(merged):
                        lint.fail(
                            schema_path,
                            f"NC-POLICYFIELD-001 {ptr}: policy axis '{axis}' mixes conflicting forms {suffixes}",
                        )
            for branch_key in ("oneOf", "anyOf"):
                branches = node.get(branch_key)
                if isinstance(branches, list):
                    for idx, branch in enumerate(branches):
                        if isinstance(branch, dict):
                            walk(branch, f"{ptr}/{branch_key}/{idx}", inherited)
            for cond_key in ("then", "else"):
                if isinstance(node.get(cond_key), dict):
                    base_props = _effective_object_properties(documents, fname, node)
                    walk(node[cond_key], f"{ptr}/{cond_key}", {**inherited, **base_props})
            for key, value in node.items():
                if key in ("oneOf", "anyOf", "then", "else") or str(key).startswith("x-arkret-"):
                    continue
                if isinstance(value, dict):
                    walk(value, f"{ptr}/{key}", {})
                elif isinstance(value, list):
                    for idx, item in enumerate(value):
                        walk(item, f"{ptr}/{key}/{idx}", {})

        walk(doc, "#", {})


def _role_types(docs: dict[str, Any], fname: str, node: Any, seen: frozenset[tuple[str, str]] = frozenset()) -> set[str]:
    """Resolve array rank, alternatives, scalar const/enum types, and the canonical DidCoreId boundary."""
    if not isinstance(node, dict):
        return {"unknown"}
    forms: set[str] = set()
    if "$ref" in node:
        ref = _registered_schema_reference(docs, fname, node["$ref"])
        if not ref or ref in seen:
            return {"unknown"}
        target, fragment = ref
        if ref == ("common-ids.schema.json", "#/$defs/did_core_id"):
            forms.add("did")
        else:
            try:
                resolved = docs[target] if not fragment else resolve_json_pointer(docs[target], fragment)
            except (KeyError, TypeError, ValueError):
                return {"unknown"}
            forms.update(_role_types(docs, target, resolved, seen | {ref}))
    for keyword in ("oneOf", "anyOf", "allOf"):
        for branch in node.get(keyword, []):
            forms.update(_role_types(docs, fname, branch, seen))
    kind = node.get("type")
    for value in kind if isinstance(kind, list) else [kind]:
        if value == "array":
            forms.update(t + "[]" for t in _role_types(docs, fname, node.get("items"), seen))
        elif value:
            forms.add(value)
    if not forms:
        if "const" in node:
            cval = node["const"]
            if isinstance(cval, bool):
                forms.add("boolean")
            elif isinstance(cval, int):
                forms.add("integer")
            elif isinstance(cval, str):
                forms.add("string")
            elif cval is None:
                forms.add("null")
        elif isinstance(node.get("enum"), list) and node["enum"]:
            vals = [v for v in node["enum"] if v is not None]
            if vals and all(isinstance(v, bool) for v in vals):
                forms.add("boolean")
            elif vals and all(isinstance(v, int) and not isinstance(v, bool) for v in vals):
                forms.add("integer")
            elif vals and all(isinstance(v, str) for v in vals):
                forms.add("string")
            if any(v is None for v in node["enum"]):
                forms.add("null")
    return forms or {"unknown"}


def _check_wire_roles_declarative(
    lint: Lint, docs: dict[str, Any], api: dict[str, Any]
) -> None:
    """Validate NC-AUDIENCE-001 and NC-TEXTFIELD-001 via terminal predicates and inline x-arkret-member-role."""
    controlled = {
        "recipient_id",
        "audience_id",
        "audience",
        "display_name",
        "title",
        "summary",
        "description",
        "name",
    }

    def check_owner(
        target_path: Path,
        fname: str,
        pointer: str,
        owner_node: dict[str, Any],
        *,
        is_problem: bool = False,
    ) -> None:
        properties = owner_node.get("properties", {})
        if not isinstance(properties, dict):
            return
        external = external_literal_property_names(owner_node)
        for field in sorted(controlled.intersection(properties)):
            if field in external:
                continue
            shape = properties[field]
            field_ptr = f"{pointer}/properties/{field}"
            raw_types = _role_types(docs, fname, shape)
            non_null = raw_types - {"null", "unknown"}
            member_role = _resolve_inherited_annotation(
                docs, fname, field_ptr, field, shape, "x-arkret-member-role"
            )

            if field in {"recipient_id", "audience_id"}:
                if non_null != {"did"}:
                    lint.fail(
                        target_path,
                        f"NC-AUDIENCE-001 {field_ptr}: `{field}` must resolve to scalar did_core_id, got {sorted(raw_types)}",
                    )
            elif field == "audience":
                if "did" in non_null or (non_null and not (non_null <= {"string", "string[]"})):
                    lint.fail(
                        target_path,
                        f"NC-AUDIENCE-001 {field_ptr}: `audience` must be a non-DidCoreId string or string[], got {sorted(raw_types)}",
                    )
            elif field in {"display_name", "title", "description"}:
                if not is_problem and "null" in raw_types:
                    lint.fail(
                        target_path,
                        f"NC-TEXTFIELD-001 {field_ptr}: `{field}` cannot be widened to nullable",
                    )
                if non_null != {"string"}:
                    lint.fail(
                        target_path,
                        f"NC-TEXTFIELD-001 {field_ptr}: `{field}` must resolve to string, got {sorted(raw_types)}",
                    )
                if fname == "actor-profile.schema.json" and field == "title":
                    lint.fail(
                        target_path,
                        f"NC-TEXTFIELD-001 {field_ptr}: Actor Profile human-readable name must use `display_name`, not `title`",
                    )
                if fname == "strand.schema.json" and pointer == "" and field == "title":
                    lint.fail(
                        target_path,
                        f"NC-TEXTFIELD-001 {field_ptr}: Strand title belongs in `metadata.title` or `encrypted_metadata`, not top-level `title`",
                    )
            elif field == "summary":
                if "null" in raw_types:
                    lint.fail(
                        target_path,
                        f"NC-TEXTFIELD-001 {field_ptr}: `summary` cannot be widened to nullable",
                    )
                if fname == "strand.schema.json" and pointer == "":
                    lint.fail(
                        target_path,
                        f"NC-TEXTFIELD-001 {field_ptr}: Strand summary belongs in `metadata.summary` or `encrypted_metadata`, not top-level `summary`",
                    )
                if member_role == "aggregate_summary":
                    if non_null != {"object"}:
                        lint.fail(
                            target_path,
                            f"NC-TEXTFIELD-001 {field_ptr}: aggregate_summary `summary` must resolve to an object, got {sorted(raw_types)}",
                        )
                elif non_null != {"string"}:
                    lint.fail(
                        target_path,
                        f"NC-TEXTFIELD-001 {field_ptr}: `summary` must resolve to string (or declare x-arkret-member-role=aggregate_summary for an aggregate object), got {sorted(raw_types)}",
                    )
            elif field == "name":
                if member_role not in {"algorithm_label", "external_label"}:
                    lint.fail(
                        target_path,
                        f"NC-TEXTFIELD-001 {field_ptr}: Arkret-owned `name` requires inline x-arkret-member-role of `algorithm_label` or `external_label` (canonical objects use `title` or `display_name`)",
                    )
                elif non_null != {"string"}:
                    lint.fail(
                        target_path,
                        f"NC-TEXTFIELD-001 {field_ptr}: `{field}` with role {member_role} must resolve to string, got {sorted(raw_types)}",
                    )

    for fname, doc in docs.items():
        for owner in schema_file(docs, fname).owners:
            check_owner(SCHEMA_DIR / fname, fname, owner.pointer, owner.node)
    if isinstance(api, dict):
        for pointer, node in openapi_schema_positions(api):
            if isinstance(node.get("properties"), dict):
                check_owner(
                    OPENAPI_PATH,
                    "openapi",
                    pointer,
                    node,
                    is_problem="/content/application~1problem+json/schema" in pointer,
                )


def check_wire_field_roles(lint: Lint) -> None:
    api = load_yaml(lint, OPENAPI_PATH)
    if not isinstance(api, dict):
        return
    _check_wire_roles_declarative(lint, _schema_documents(lint), api)


def check_audit_field_contracts(lint: Lint) -> None:
    """NC-AUDIT-001: restrict creator_* definitions to the two registered owners."""
    for path in sorted((ARTIFACTS / "schemas").glob("*.json")):
        data = load_json(lint, path)
        if not isinstance(data, dict):
            continue

        def walk(node: Any, ptr: str) -> None:
            if isinstance(node, dict):
                props = node.get("properties")
                if isinstance(props, dict):
                    for name, schema in props.items():
                        full_ptr = f"{ptr}/properties/{name}"
                        if name.startswith("creator_") and (path.name, full_ptr) not in CREATOR_ORIGINAL_OWNERS:
                            lint.fail(
                                path,
                                f"NC-AUDIT-001 {full_ptr}: misplaced creator_* field; only registered original owners are allowed",
                            )
                        if name in ("created_by", "updated_by") and isinstance(schema, dict):
                            branches = schema.get("oneOf") or schema.get("anyOf")
                            if isinstance(branches, list):
                                non_null = [
                                    b for b in branches if isinstance(b, dict) and b.get("type") != "null"
                                ]
                                if not non_null:
                                    lint.fail(
                                        path,
                                        f"NC-AUDIT-001 {full_ptr}: authorship field has no non-null identity branch",
                                    )
                for key, value in node.items():
                    if not str(key).startswith("x-arkret-"):
                        walk(value, f"{ptr}/{key}")
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    walk(item, f"{ptr}/{idx}")

        walk(data, "#")


def check_facet_set_event_evidence(lint: Lint) -> None:
    """NC-FACETEVENT-001: require every .set event kind to document its responsibility."""
    registry_path = ARTIFACTS / "registry" / "event-kind-registry.json"
    registry = load_json(lint, registry_path)
    if not isinstance(registry, dict):
        return
    for row in registry.get("event_kinds", []):
        if not isinstance(row, dict):
            continue
        kind = row.get("event_kind")
        if isinstance(kind, str) and kind.endswith(".set"):
            payload = row.get("payload")
            if not isinstance(payload, str) or not payload.strip():
                lint.fail(
                    registry_path,
                    f"NC-FACETEVENT-001: event kind '{kind}' uses .set without a non-empty responsibility description in payload",
                )


# --------------------------------------------------------------------------
# Semantic naming (merged from semantic_naming.py)
# --------------------------------------------------------------------------


def settled_scope(node: dict[str, Any]) -> bool:
    scope = node.get("x-arkret-outcome-scope")
    return (
        isinstance(scope, str)
        and SNAKE.fullmatch(scope) is not None
        and scope not in {"outcome", "result", "terminal", "attempt", "processing"}
    )


def _to_snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _is_http_operation_dto_name(normalized_snake: str) -> bool:
    return normalized_snake.endswith(
        (
            "_request_body",
            "_response_body",
            "_lookup_response_body",
            "_page",
            "_parameters",
        )
    )


def type_role_errors(name: str, node: dict[str, Any]) -> list[str]:
    role = node.get("x-arkret-name-role")
    normalized = _to_snake(name) if name[:1].isupper() else name
    errors = []
    if "x-arkret-name-role" in node and (not isinstance(role, str) or role not in NAME_ROLES):
        errors.append("unknown semantic type role; declare the actual registered contract role")
        role = None
    if role == "domain_value":
        wrapper_tail = (
            unregistered_wrapper_word(name, DEFAULT_REJECTED_WRAPPER_WORDS)
            if name[:1].isupper()
            else unregistered_snake_wrapper_word(name, DEFAULT_REJECTED_WRAPPER_WORDS)
        )
        if _is_http_operation_dto_name(normalized):
            errors.append(
                "domain_value role is forbidden on HTTP operation request, response, parameter, or page DTOs"
            )
        elif wrapper_tail is None or wrapper_tail.lower() in {"result", "results", "row", "rows"}:
            errors.append(
                "domain_value role is only permitted when the type name ends in a restricted NC-TYPE-001 wrapper suffix"
            )
    if normalized in {"result", "results"} or normalized.endswith(("_result", "_results")):
        errors.append("Result is not a semantic protocol role")
    if normalized in {"row", "rows"} or normalized.endswith(("_row", "_rows")) or role == "row":
        errors.append("Row is not a public protocol role; use the actual domain role")
    if role == "current_state" and not normalized.startswith("current_"):
        errors.append("current state type must retain the Current<Family> prefix")
    if role in ROLE_TAILS and not normalized.endswith(ROLE_TAILS[role]):
        errors.append(f"{role} type must end {ROLE_TAILS[role]}")
    if normalized.endswith("_outcome"):
        if role not in {"terminal_outcome", "attempt_outcome"}:
            errors.append("Outcome requires an explicitly scoped settled processing role")
        if not settled_scope(node):
            errors.append("Outcome requires a named domain processing scope")
        for _pointer, child in enumerate_schema_nodes("role", node):
            if isinstance(child, dict) and any(
                isinstance(value, str) and value in NONTERMINAL
                for value in child.get("enum", [child.get("const")])
            ):
                errors.append("Outcome admits an unsettled status")
    props = node.get("properties", {})
    if (normalized == "problem" or normalized.endswith("_problem")) and node.get("type") == "object" and props:
        standard = {"type", "title", "status", "detail"}
        if not standard <= set(props) or not standard <= set(node.get("required", [])):
            errors.append("Problem names a complete RFC 9457 body; a field fragment uses ProblemExtensions")
    if role == "problem_extensions" and {"type", "title", "status", "detail", "instance"} & set(props):
        errors.append("ProblemExtensions must not redeclare standard Problem members")
    if normalized.endswith("_snapshot"):
        boundary = node.get("x-arkret-snapshot-boundary", {})
        required = set(node.get("required", []))
        for axis in ("cut_fields", "coverage_fields"):
            fields = boundary.get(axis)
            if not isinstance(fields, list) or not fields or len(fields) != len(set(fields)):
                errors.append(f"Snapshot requires explicit nonempty {axis}")
            elif any(field not in props or field not in required for field in fields):
                errors.append(f"Snapshot {axis} must name required canonical members")
    if normalized.endswith("_page"):
        if not any(k in props for k in ("next_cursor", "continuation", "next_after", "has_more")):
            errors.append("Page requires a continuation contract")
    if normalized.endswith("_list") and any(k in props for k in ("next_cursor", "next_after", "has_more")):
        errors.append("List cannot carry a page continuation")
    if normalized.endswith("_set") and node.get("type") == "array":
        if node.get("uniqueItems") is not True or not node.get("x-arkret-canonical-order"):
            errors.append("Set requires uniqueness and a canonical ordering contract")
    return errors


def member_role_errors(name: str, node: dict[str, Any]) -> list[str]:
    if name in {"row", "rows", "result", "results"} or name.endswith(("_row", "_rows", "_result", "_results")):
        return ["generic Row/Result is not an owned protocol member role"]
    if not isinstance(node, dict):
        node = {}
    kinds = node.get("type")
    kinds = kinds if isinstance(kinds, list) else [kinds]
    if any(kind in ("integer", "number") for kind in kinds) and name.endswith(
        ("_entries", "_records", "_items", "_views", "_outcomes")
    ):
        return ["an element count must use _count, not a collection name"]
    if name == "outcome" or name.endswith("_outcome"):
        if not settled_scope(node):
            return ["Outcome member requires its exact settled processing scope"]
        for _pointer, child in enumerate_schema_nodes("member", node):
            if isinstance(child, dict) and any(
                value in NONTERMINAL
                for value in child.get("enum", [child.get("const")])
                if isinstance(value, str)
            ):
                return ["Outcome member admits an unsettled status in its processing scope"]
    role = node.get("x-arkret-member-role")
    if "x-arkret-member-role" in node and (not isinstance(role, str) or role not in ALLOWED_MEMBER_ROLES):
        return ["unknown semantic member role; role metadata cannot waive the naming contract"]
    pattern = MEMBER_PATTERNS.get(role)
    if pattern and not re.fullmatch(pattern, name):
        if role == "count":
            return ["NC-COUNT-001: a direct element count or its bound must follow the positive name grammar"]
        return [f"{role} member violates its positive name grammar"]
    if role in ("permission", "obligation", "projection_flag", "presence_audit_flag", "boolean_fact"):
        non_null_kinds = [k for k in kinds if k is not None and k != "null"]
        is_bool_const = isinstance(node.get("const"), bool)
        if non_null_kinds and non_null_kinds != ["boolean"]:
            return [f"{role} member must be boolean"]
        if not non_null_kinds and not is_bool_const and "$ref" not in node and "allOf" not in node and "oneOf" not in node and "anyOf" not in node:
            return [f"{role} member must be boolean"]
    if role in ("position", "quantity_operand", "recurrence_interval", "ordinal"):
        non_null_kinds = [k for k in kinds if k is not None and k != "null"]
        if non_null_kinds and non_null_kinds != ["integer"]:
            return [f"{role} member must be integer"]
    return []


def canonical_body_alias_errors(name: str, node: dict[str, Any]) -> list[str]:
    def transparent_reference(shape: Any) -> bool:
        if not isinstance(shape, dict):
            return False
        assertions = {
            key: value
            for key, value in shape.items()
            if key not in ALIAS_ANNOTATIONS and not str(key).startswith("x-")
        }
        if set(assertions) == {"$ref"}:
            return isinstance(assertions["$ref"], str)
        for operator in ("allOf", "anyOf", "oneOf"):
            branches = assertions.get(operator)
            if (
                set(assertions) == {operator}
                and isinstance(branches, list)
                and len(branches) == 1
                and isinstance(branches[0], dict)
            ):
                return transparent_reference(branches[0])
        return False

    normalized = _to_snake(name) if name[:1].isupper() else name
    if normalized.endswith(("_request_body", "_response_body")) and transparent_reference(node):
        return ["use the canonical referenced type directly instead of a duplicate Body alias"]
    return []


def openapi_component_alias_errors(components: dict[str, Any]) -> list[str]:
    def target(node: Any) -> str | None:
        if not isinstance(node, dict):
            return None
        assertions = {
            key: value
            for key, value in node.items()
            if key not in ALIAS_ANNOTATIONS and not str(key).startswith("x-")
        }
        if set(assertions) == {"$ref"} and isinstance(assertions["$ref"], str):
            return assertions["$ref"]
        for operator in ("allOf", "anyOf", "oneOf"):
            branches = assertions.get(operator)
            if set(assertions) == {operator} and isinstance(branches, list) and len(branches) == 1:
                return target(branches[0])
        return None

    errors: list[str] = []

    def canonical(name: str, seen: set[str]) -> str | None:
        if name in seen:
            errors.append(f"cyclic OpenAPI component alias: {name}")
            return None
        reference = target(components[name])
        if reference is None:
            return "#/components/schemas/" + name
        prefix = "#/components/schemas/"
        if reference.startswith(prefix):
            destination = reference[len(prefix) :]
            if destination not in components:
                errors.append(f"unknown OpenAPI component alias target: {reference}")
                return None
            return canonical(destination, seen | {name})
        file_name, separator, fragment = reference.partition("#")
        if file_name.startswith("https://arkret.org/v1/schemas/"):
            file_name = "../schemas/" + file_name.rsplit("/", 1)[-1]
        if "://" not in file_name:
            file_name = posixpath.normpath(file_name)
        return file_name + (separator + fragment if separator else "")

    owners: dict[str, str] = {}
    for name in components:
        reference = canonical(name, set())
        if reference is None:
            continue
        if reference in owners:
            errors.append(f"duplicate OpenAPI component aliases {owners[reference]} and {name}: {reference}")
        else:
            owners[reference] = name
    return errors


def openapi_component_name_errors(components: dict[str, Any]) -> list[str]:
    return [
        f"OpenAPI schema component must use PascalCase with folded acronyms: {name}"
        for name in components
        if not isinstance(name, str) or not PASCAL_CASE_RE.fullmatch(name) or re.search(r"[A-Z]{2,}", name)
    ]


def infer_owned_value_class(values: list[Any], owner: str | None = None) -> str | None:
    if owner is not None and owner in SCHEMA_LOCAL_REGISTERED_LITERALS:
        return "registered_literal"
    non_null = [v for v in values if v is not None]
    if not non_null:
        return "owned_symbol"
    if all(
        isinstance(v, (int, float, bool)) and not (isinstance(v, float) and not math.isfinite(v))
        for v in non_null
    ):
        return "numeric"
    if all(isinstance(v, (dict, list)) for v in non_null):
        return "structured_literal"
    if not all(isinstance(v, str) for v in non_null):
        return None
    if all(SNAKE.fullmatch(v) for v in non_null):
        return "owned_symbol"
    if all(NAMESPACED.fullmatch(v) for v in non_null):
        return "namespaced_symbol"
    if all(DECIMAL_TEXT.fullmatch(v) for v in non_null):
        return "decimal_text"
    if all(VERSION_TEXT.fullmatch(v) for v in non_null):
        return "version_text"
    if all(
        MEDIA_TYPE.fullmatch(v) and not any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in v)
        for v in non_null
    ):
        return "media_type"
    if all(URI_LITERAL.fullmatch(v) and not re.search(r"%(?![0-9A-Fa-f]{2})", v) for v in non_null):
        return "uri"
    if all(v == "*" or SNAKE.fullmatch(v) for v in non_null):
        return "selector_grammar"
    if all(SNAKE.fullmatch(v) or NAMESPACED.fullmatch(v) or MEDIA_TYPE.fullmatch(v) for v in non_null):
        return "symbol_or_media_type"
    return None


def enum_errors(
    node: dict[str, Any], owner: str | None = None, registered_values: list[Any] | None = None
) -> list[str]:
    values = node.get("enum", [node["const"]] if "const" in node else [])
    if not values:
        return []
    metadata = node.get("x-arkret-value-ownership")
    source = node.get("x-arkret-value-source")
    if metadata is None:
        if source is not None and (not isinstance(source, str) or not source):
            return ["x-arkret-value-source must be a nonempty authority pointer"]
        inferred = infer_owned_value_class(values, owner)
        if inferred is None:
            return ["every enum/const requires exact-owner value classification and authority"]
        if inferred == "registered_literal":
            expected = (
                registered_values
                if registered_values is not None
                else SCHEMA_LOCAL_REGISTERED_LITERALS.get(owner)
            )
            if expected is None or json.dumps(values, sort_keys=True) != json.dumps(expected, sort_keys=True):
                return ["registered literal must equal the exact resolved authority values"]
        return []
    if (
        not isinstance(metadata, dict)
        or "class" not in metadata
        or (set(metadata) - {"class", "authority", "values", "owner"})
    ):
        return ["every enum/const requires exact-owner value classification and authority"]
    if "owner" in metadata and owner is not None and metadata["owner"] != owner:
        return ["enum authority cannot propagate to a different owner"]
    if "values" in metadata and json.dumps(metadata["values"], sort_keys=True) != json.dumps(
        values, sort_keys=True
    ):
        return ["enum authority is stale or expanded beyond its exact registered values"]
    kind = metadata["class"]
    if not isinstance(kind, str):
        return ["unknown enum ownership class"]
    if "authority" in metadata:
        authority = metadata["authority"]
    elif kind in {"external_literal", "registered_literal"}:
        return [f"{kind} requires an explicit authority declaration"]
    elif owner is not None:
        authority = owner
    else:
        return ["enum authority is empty"]
    if not isinstance(authority, str) or not authority:
        return ["enum authority is empty"]
    if kind == "owned_symbol" and any(
        v is not None and (not isinstance(v, str) or not SNAKE.fullmatch(v)) for v in values
    ):
        return ["Arkret symbolic values must use snake_case"]
    if kind == "namespaced_symbol" and any(
        v is not None and (not isinstance(v, str) or not NAMESPACED.fullmatch(v)) for v in values
    ):
        return ["Arkret namespaced symbols violate their registered grammar"]
    if kind == "numeric" and any(not isinstance(v, (int, float, bool)) and v is not None for v in values):
        return ["numeric literals must preserve their scalar type"]
    if kind == "numeric" and any(isinstance(v, float) and not math.isfinite(v) for v in values):
        return ["numeric literals must be finite JSON scalars"]
    patterns = {
        "decimal_text": DECIMAL_TEXT,
        "version_text": VERSION_TEXT,
        "uri": URI_LITERAL,
        "media_type": MEDIA_TYPE,
    }
    if kind in patterns and any(
        v is not None and (not isinstance(v, str) or not patterns[kind].fullmatch(v)) for v in values
    ):
        return [f"{kind} literal violates its scalar type or lexical grammar"]
    if kind == "media_type" and any(
        isinstance(v, str) and any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in v) for v in values
    ):
        return ["media type literal contains a forbidden control character"]
    if kind == "uri" and any(isinstance(v, str) and re.search(r"%(?![0-9A-Fa-f]{2})", v) for v in values):
        return ["URI literal contains an invalid percent escape"]
    if kind == "numeric_range":
        for value in values:
            if value is None:
                continue
            if not isinstance(value, str) or not re.fullmatch(
                r"(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)|\+)?", value
            ):
                return ["numeric range labels require canonical nonnegative decimal endpoints"]
            if "-" in value and int(value.split("-")[0]) >= int(value.split("-")[1]):
                return ["numeric range endpoints must increase"]
    if kind == "human_text" and any(v is not None and (not isinstance(v, str) or not v.strip()) for v in values):
        return ["human text literals must be nonempty text"]
    if kind == "structured_literal" and any(v is not None and not isinstance(v, (dict, list)) for v in values):
        return ["structured literals must be arrays or objects"]
    if kind == "selector_grammar" and any(
        v is not None and (not isinstance(v, str) or (v != "*" and not SNAKE.fullmatch(v))) for v in values
    ):
        return ["selector grammar terminals must be a snake_case kind or wildcard"]
    if kind == "registered_literal" and (
        registered_values is None
        or json.dumps(values, sort_keys=True) != json.dumps(registered_values, sort_keys=True)
    ):
        return ["registered literal must equal the exact resolved authority values"]
    if kind == "external_literal" and not external_anchor_is_valid(authority):
        return ["external enum authority must be an exact HTTPS section anchor"]
    if kind == "external_literal" and any(v is not None and (not isinstance(v, str) or not v) for v in values):
        return ["external symbolic literals must preserve nonempty string values"]
    if kind == "symbol_or_media_type" and any(
        v is not None
        and (not isinstance(v, str) or not (SNAKE.fullmatch(v) or NAMESPACED.fullmatch(v) or MEDIA_TYPE.fullmatch(v)))
        for v in values
    ):
        return ["typed token union admits an unclassified literal"]
    if kind not in {
        "owned_symbol",
        "namespaced_symbol",
        "numeric",
        "decimal_text",
        "version_text",
        "uri",
        "media_type",
        "external_literal",
        "human_text",
        "selector_grammar",
        "structured_literal",
        "symbol_or_media_type",
        "numeric_range",
        "registered_literal",
    }:
        return ["unknown enum ownership class"]
    return []


def registered_literal_values(
    node: dict[str, Any], owner: str, path: Path, document: dict[str, Any], loader: Any
) -> list[Any] | None:
    metadata = node.get("x-arkret-value-ownership", {})
    if not isinstance(metadata, dict) or metadata.get("class") != "registered_literal":
        return None
    authority = metadata.get("authority")
    if not isinstance(authority, str) or "#" not in authority:
        return None
    if authority == owner:
        return SCHEMA_LOCAL_REGISTERED_LITERALS.get(owner)
    file_name, fragment = authority.split("#", 1)
    target_path = (path.parent / file_name).resolve()
    registry_root = (ARTIFACTS / "registry").resolve()
    if not file_name or not fragment.startswith("/") or not target_path.is_relative_to(registry_root):
        return None
    manifest = loader(ARTIFACTS / "registry/registry-manifest.json")
    canonical = (
        {
            entry.get("file")
            for entry in manifest.get("registries", [])
            if isinstance(entry, dict) and entry.get("source_role") == "canonical"
        }
        if isinstance(manifest, dict)
        else set()
    )
    if target_path.relative_to(ARTIFACTS.resolve()).as_posix() not in canonical:
        return None
    target = loader(target_path)
    try:
        target = resolve_json_pointer(target, "#" + fragment)
    except (KeyError, IndexError, TypeError, ValueError):
        return None
    return [target] if isinstance(target, (str, int, float, bool)) or target is None else None


def schema_authority_errors(
    node: dict[str, Any], owner: str, path: Path, document: dict[str, Any], loader: Any
) -> list[str]:
    metadata = node.get("x-arkret-value-ownership")
    source = node.get("x-arkret-value-source")
    if isinstance(metadata, dict):
        kind = metadata.get("class")
        authority = metadata.get(
            "authority", owner if kind not in {"external_literal", "registered_literal"} else None
        )
        values = metadata.get("values", node.get("enum", [node["const"]] if "const" in node else None))
    elif isinstance(source, str) and source:
        values = node.get("enum", [node["const"]] if "const" in node else None)
        kind = infer_owned_value_class(values, owner) if isinstance(values, list) else None
        authority = source
    else:
        return []
    if not isinstance(kind, str) or not isinstance(authority, str) or not isinstance(values, list):
        return []
    if kind in {"external_literal", "registered_literal"}:
        return []
    if "#" not in authority:
        return [f"enum authority must be a schema/OpenAPI RFC 6901 pointer: {authority!r}"]
    if authority == owner:
        return []
    file_name, fragment = authority.split("#", 1)
    if fragment != "" and not fragment.startswith("/"):
        return [f"enum authority fragment must start with '/': {authority!r}"]
    if file_name == "":
        target_path = path
    elif "/" not in file_name:
        if (path.parent / file_name).is_file():
            target_path = (path.parent / file_name).resolve()
        elif (ARTIFACTS / "schemas" / file_name).is_file():
            target_path = (ARTIFACTS / "schemas" / file_name).resolve()
        elif (ARTIFACTS / "openapi" / file_name).is_file():
            target_path = (ARTIFACTS / "openapi" / file_name).resolve()
        else:
            return [f"enum authority file does not exist: {authority!r}"]
    else:
        candidate = (path.parent / file_name).resolve()
        if not candidate.is_relative_to(ARTIFACTS.resolve()) or not candidate.is_file():
            return [f"enum authority file does not exist under artifacts: {authority!r}"]
        target_path = candidate
    target_doc = document if target_path == path.resolve() else loader(target_path)
    if not isinstance(target_doc, dict):
        return [f"enum authority document is not a JSON/YAML object: {authority!r}"]
    try:
        target = resolve_json_pointer(target_doc, "#" + fragment)
    except (KeyError, IndexError, TypeError, ValueError) as error:
        return [f"enum authority pointer does not resolve ({authority}): {error}"]
    if not isinstance(target, dict) or ("enum" not in target and "const" not in target):
        return [f"enum authority target is not an enum/const declaration: {authority}"]
    target_values = target["enum"] if "enum" in target else [target["const"]]
    if not isinstance(target_values, list):
        return [f"enum authority target enum is malformed: {authority}"]
    owner_tokens = {json.dumps(v, sort_keys=True) for v in values}
    authority_tokens = {json.dumps(v, sort_keys=True) for v in target_values}
    if not owner_tokens <= authority_tokens:
        return [f"enum values are not a subset of authority {authority}: {values!r} vs {target_values!r}"]
    target_meta = target.get("x-arkret-value-ownership")
    target_kind = (
        target_meta.get("class") if isinstance(target_meta, dict) else infer_owned_value_class(target_values)
    )
    if target_kind is not None and target_kind != kind:
        if not (kind == "owned_symbol" and target_kind == "selector_grammar"):
            return [f"enum ownership class {kind!r} disagrees with authority {authority} class {target_kind!r}"]
    return []


def capture_member_reference_errors(text: str) -> list[str]:
    errors = []
    for legacy in (
        "recording_transition.result",
        "transcript_transition.result",
        "payload.result",
        "result.retention",
    ):
        if legacy in text:
            errors.append(f"capture member reference uses retired path {legacy}")
    if 'outcome="blocked_by_legal_hold"' in text:
        errors.append("deletion audit records a lifecycle status, not an Outcome")
    return errors


def http_problem_response_errors(document: dict[str, Any]) -> list[str]:
    errors = []
    methods = {"get", "post", "put", "patch", "delete", "query", "options"}
    for path, item in document.get("paths", {}).items():
        if not isinstance(item, dict):
            continue
        for method, operation in item.items():
            if method not in methods or not isinstance(operation, dict):
                continue
            for status, response in operation.get("responses", {}).items():
                if str(status) != "default" and not (str(status).isdigit() and 400 <= int(status) < 600):
                    continue
                seen = set()
                try:
                    while isinstance(response, dict) and "$ref" in response:
                        ref = response["$ref"]
                        if not isinstance(ref, str) or ref in seen or not ref.startswith("#/"):
                            raise ValueError("unresolved or cyclic response reference")
                        seen.add(ref)
                        response = resolve_json_pointer(document, ref)
                except (KeyError, IndexError, ValueError, TypeError):
                    errors.append(f"{method.upper()} {path} {status}: failure response reference does not resolve")
                    continue
                content = response.get("content", {}) if isinstance(response, dict) else {}
                media = content.get("application/problem+json", {}) if isinstance(content, dict) else {}
                if (
                    not isinstance(content, dict)
                    or set(content) != {"application/problem+json"}
                    or not isinstance(media, dict)
                    or not isinstance(media.get("schema"), dict)
                    or not media["schema"]
                ):
                    errors.append(
                        f"{method.upper()} {path} {status}: HTTP failures must declare only application/problem+json with a nonempty schema"
                    )
    return errors


def check_semantic_naming(lint: Lint) -> None:
    try:
        from tools.checks.check_public_type_duplicates import check as check_duplicates
    except ImportError:
        check_duplicates = None
    if check_duplicates is not None:
        for error in check_duplicates(ROOT):
            lint.fail(ARTIFACTS / "schemas", error)
    for relative in ("crypto-media/call-state.md", "crypto-media/bindings/livekit.md"):
        prose_path = ROOT / "spec/v1/zh" / relative
        if prose_path.is_file():
            for error in capture_member_reference_errors(prose_path.read_text(encoding="utf-8")):
                lint.fail(prose_path, error)
    paths = sorted((ARTIFACTS / "schemas").glob("*.json"))
    paths += sorted((ARTIFACTS / "openapi").glob("*.yaml"))
    context_cache: dict[int, tuple[SchemaReferenceContext, dict[int, str]]] = {}

    artifacts_root = ARTIFACTS.resolve()

    @functools.cache
    def resolved_path(path: Path) -> Path:
        return path.resolve()

    @functools.cache
    def role_document(path: Path):
        if lint.schema_index is not None and path.parent == SCHEMA_DIR and path.name in lint.schema_index:
            return lint.schema_index[path.name]
        return load_json(lint, path)

    indexed = {} if lint.schema_index is None else {
        id(document): lint.schema_index.file(name) for name, document in lint.schema_index.items()
    }

    def role_context(context_document: dict[str, Any]):
        key = id(context_document)
        if key not in context_cache:
            roots = (
                list(openapi_schema_positions(context_document, follow_references=False))
                if "openapi" in context_document
                else None
            )
            resolver = indexed[key].context if key in indexed else SchemaReferenceContext(context_document, roots)
            context_cache[key] = (resolver, {id(value): pointer for pointer, value in resolver.nodes.items()})
        return context_cache[key]

    for path in paths:
        document = load_yaml(lint, path) if path.suffix == ".yaml" else role_document(path)
        if not isinstance(document, dict):
            continue
        if path.suffix == ".yaml":
            for error in openapi_component_name_errors(document.get("components", {}).get("schemas", {})):
                lint.fail(path, error)
            for error in http_problem_response_errors(document):
                lint.fail(path, error)
            for error in openapi_component_alias_errors(document.get("components", {}).get("schemas", {})):
                lint.fail(path, error)
        try:
            if path.suffix == ".yaml":
                schema_nodes = list(openapi_schema_positions(document))
            elif id(document) in indexed:
                schema_nodes = indexed[id(document)].nodes
            else:
                schema_nodes = list(enumerate_schema_nodes(path.name, document, reference_document=document))
        except ValueError as error:
            lint.fail(path, f"semantic schema positions cannot be enumerated: {error}")
            continue

        def role_shape(
            node: Any,
            seen: set[tuple[str, str, str]] | None = None,
            context_path: Path = path,
            context_document: dict[str, Any] = document,
            source_pointer: str | None = None,
        ) -> dict[str, Any]:
            if not isinstance(node, dict):
                return {}
            seen = set() if seen is None else seen
            reference = node.get("$ref", node.get("$dynamicRef"))
            if not isinstance(reference, str):
                return node
            resolver, pointers = role_context(context_document)
            source_pointer = pointers.get(id(node), "") if source_pointer is None else source_pointer
            edge = (str(context_path), source_pointer, reference)
            if edge in seen:
                return node
            seen.add(edge)
            try:
                local = resolver.resolve(reference, source_pointer)
            except ValueError as error:
                lint.fail(path, f"semantic role reference does not resolve: {reference}: {error}")
                return node
            if local is not None:
                target_pointer, target = local
                target_path, target_document = context_path, context_document
            else:
                file_name, _, fragment = reference.partition("#")
                if file_name.startswith("https://arkret.org/v1/schemas/"):
                    target_path = ARTIFACTS / "schemas" / file_name.rsplit("/", 1)[-1]
                else:
                    target_path = resolved_path(context_path.parent / file_name) if file_name else context_path
                if not resolved_path(target_path).is_relative_to(artifacts_root):
                    return node
                target_document = (
                    context_document if target_path == context_path else role_document(target_path)
                )
                if not isinstance(target_document, dict):
                    return node
                try:
                    local = role_context(target_document)[0].resolve("#" + fragment)
                    if local is None:
                        raise ValueError("target resource is unavailable")
                    target_pointer, target = local
                except (KeyError, IndexError, TypeError, ValueError) as error:
                    lint.fail(path, f"semantic role reference does not resolve: {reference}: {error}")
                    return node
            if not isinstance(target, dict):
                return node
            resolved = role_shape(target, seen, target_path, target_document, target_pointer)
            return {
                **{key: value for key, value in resolved.items() if key != "x-arkret-name-role"},
                **{key: value for key, value in node.items() if key not in {"$ref", "$dynamicRef"}},
            }

        doc_loader = lambda target: load_yaml(lint, target) if target.suffix == ".yaml" else load_json(lint, target)
        for pointer, node in schema_nodes:
            if not isinstance(node, dict):
                continue
            if pointer == "" and path.suffix == ".json":
                root_name = path.name.removesuffix(".schema.json").replace("-", "_")
                for error in type_role_errors(root_name, role_shape(node)):
                    lint.fail(path, f"root: {error}")
            if "/$defs/" in pointer and pointer.rsplit("/$defs/", 1)[-1].count("/") == 0:
                def_name = pointer.rsplit("/", 1)[-1]
                for error in type_role_errors(def_name, role_shape(node)):
                    lint.fail(path, f"{pointer}: {error}")
                for error in canonical_body_alias_errors(def_name, node):
                    lint.fail(path, f"{pointer}: {error}")
            if pointer.startswith("/components/schemas/") and pointer.count("/") == 3:
                for error in type_role_errors(pointer.rsplit("/", 1)[-1], role_shape(node)):
                    lint.fail(path, f"{pointer}: {error}")
            owner = path.name + "#" + pointer
            registered = registered_literal_values(node, owner, path, document, doc_loader)
            for error in enum_errors(node, owner, registered):
                lint.fail(path, f"{pointer}: {error}")
            for error in schema_authority_errors(node, owner, path, document, doc_loader):
                lint.fail(path, f"{pointer}: {error}")
        for pointer, node in schema_nodes:
            if not isinstance(node, dict) or not isinstance(node.get("properties"), dict):
                continue
            for name, shape in node["properties"].items():
                if not isinstance(name, str):
                    lint.fail(path, f"{pointer}/properties: property names must be strings")
                    continue
                member_pointer = pointer + "/properties/" + name.replace("~", "~0").replace("/", "~1")
                for error in member_role_errors(name, role_shape(shape)):
                    lint.fail(path, f"{member_pointer}: {error}")


# --------------------------------------------------------------------------
# Cross-domain lexical & semantic field checks (merged from cross_domain_naming.py)
# --------------------------------------------------------------------------

_BOOLEAN_STATE_EXACT = frozenset(
    {
        "active",
        "all_day",
        "authoritative",
        "complete",
        "critical",
        "disposable",
        "effective",
        "exclusive",
        "exists",
        "frozen",
        "level_public",
        "lost",
        "pending",
        "primary",
        "ready",
        "retriable",
        "single_use",
        "speaking",
        "typing",
        "unique_scope_gateway",
        "writable",
    }
)
_BOOLEAN_NON_PARTICIPLE_ED = frozenset({"need", "feed", "seed", "speed", "breed", "creed", "deed", "weed"})

_INTEGER_ROLE_NOUNS = frozenset(
    {
        "revision",
        "sequence",
        "position",
        "offset",
        "index",
        "ordinal",
        "epoch",
        "generation",
        "version",
        "depth",
        "fence",
        "floor",
        "attempt",
        "priority",
        "port",
        "width",
        "height",
        "iterations",
        "parallelism",
    }
)
_REQUEST_CARRIER_TAILS = (
    "_request_body",
    "RequestBody",
    "_parameters",
    "Parameters",
    "_filter",
    "Filter",
    "_query",
    "Query",
)


def _is_positive_boolean_fact_name(name: str) -> bool:
    if nc_bool_001(name):
        return False
    if name in _BOOLEAN_STATE_EXACT:
        return True
    if name.startswith(("is_", "has_", "preceded_by_", "complete_")):
        return True
    if "_is_" in name or "_matches_" in name:
        return True
    if name.endswith(("_met", "_lost", "_frozen", "_opted_in", "_active", "_ready", "_only", "_pending")):
        return True
    final_word = name.rsplit("_", 1)[-1]
    if len(final_word) >= 4 and final_word.endswith("ed") and final_word not in _BOOLEAN_NON_PARTICIPLE_ED:
        return True
    return False


def _is_request_projection_context(pointer: str, owner_node: dict[str, Any] | None) -> bool:
    if isinstance(owner_node, dict) and owner_node.get("x-arkret-name-role") in {"request_body", "parameters"}:
        return True
    for segment in pointer.split("/"):
        if segment.endswith(_REQUEST_CARRIER_TAILS):
            return True
    return False


def _is_valid_lexical_integer_name(name: str, min_val: int | None) -> bool:
    if name == "count" or "_count_per_" in name:
        return True
    if name.endswith(("_count", "_ms", "_bytes", "_chars", "_code_points", "_kib", "_basis_points")):
        return True
    if name == "limit":
        return min_val is not None and min_val >= 1
    return name in _INTEGER_ROLE_NOUNS or any(name.endswith("_" + noun) for noun in _INTEGER_ROLE_NOUNS)


def semantic_field_errors(
    docs: dict[str, Any],
    file: str,
    pointer: str,
    properties: dict[str, Any],
    owner_node: dict[str, Any] | None = None,
    *,
    singular_s_tokens: set[str] | None = None,
    irregular_plurals: set[str] | None = None,
):
    singular_s = singular_s_tokens if singular_s_tokens is not None else {"status", "class", "basis", "process", "address", "replaces"}
    irreg = irregular_plurals if irregular_plurals is not None else {"foci"}
    owner = file.removesuffix(".schema.json") + pointer

    for name, node in properties.items():
        if not isinstance(node, dict):
            continue
        types = _role_types(docs, file, node) - {"null", "unknown"}
        path = f"{owner}/properties/{name}"
        field_ptr = f"{pointer}/properties/{name}"
        member_role = _resolve_inherited_annotation(
            docs, file, field_ptr, name, node, "x-arkret-member-role"
        )

        # NC-BOOL-001 reverse type guard
        if name.endswith(("_required", "_allowed", "_supported", "_requested", "_present", "_enabled")) or name.startswith("include_"):
            if types and types != {"boolean"}:
                yield f"NC-BOOL-001 {path}: boolean role has a non-boolean carrier"

        if name.startswith("include_"):
            if types != {"boolean"} or (
                member_role != "projection_flag" and not _is_request_projection_context(pointer, owner_node)
            ):
                yield f"NC-BOOL-001 {path}: include_* projection flag requires boolean inside a request/query/filter/parameters carrier or inline x-arkret-member-role=projection_flag"
        elif name.endswith("_present"):
            if types != {"boolean"} or member_role != "presence_audit_flag":
                yield f"NC-BOOL-001 {path}: *_present audit flag requires boolean and inline x-arkret-member-role=presence_audit_flag"
        elif types == {"boolean"}:
            if nc_bool_001(name):
                yield f"NC-BOOL-001 {path}: forbidden imperative, modal, negative, or -able permission boolean name"
            elif not name.endswith(("_allowed", "_required", "_requested", "_supported")):
                if member_role != "boolean_fact" and not _is_positive_boolean_fact_name(name):
                    yield f"NC-BOOL-001 {path}: classify fact, permission, obligation or request intent"

        # NC-COUNT-001 / NC-SIZE-001 integer lexical & carrier rules
        if types == {"integer"}:
            if nc_count_001(name):
                yield f"NC-COUNT-001 {path}: retired _len/_length/_size suffix"
            else:
                _, min_val, _ = _resolve_duration_bounds(docs, file, node)
                if min_val is None and isinstance(node.get("minimum"), int) and not isinstance(node.get("minimum"), bool):
                    min_val = node["minimum"]
                if (
                    member_role not in {"count", "position", "quantity_operand", "recurrence_interval", "ordinal"}
                    and not _is_valid_lexical_integer_name(name, min_val)
                ):
                    yield f"NC-COUNT-001 {path}: numeric role needs a unit or declared integer member role"

        if name.endswith(("_bytes", "_chars", "_code_points", "_count")) and types:
            stripped_node = {
                k: v
                for k, v in _strip_naming_annotations(node).items()
                if k not in ALIAS_ANNOTATIONS
            }
            carrier = {"$ref": "./decimal-integers.schema.json#/$defs/uint64_decimal"}
            root_target = docs.get(file, {}).get("properties", {}).get(name)
            stripped_root = (
                {
                    k: v
                    for k, v in _strip_naming_annotations(root_target).items()
                    if k not in ALIAS_ANNOTATIONS
                }
                if isinstance(root_target, dict)
                else None
            )
            decimal_count = name.endswith("_count") and (
                stripped_node == carrier
                or (stripped_node == {"$ref": "#/properties/" + name} and stripped_root == carrier)
            )
            if types != {"integer"} and not decimal_count:
                rule = "NC-SIZE-001" if name.endswith("_bytes") else "NC-COUNT-001"
                yield f"{rule} {path}: quantity requires an integer carrier"

        if name.endswith("_code") and not (
            name == "error_code" or name == "reason_code" or name.endswith("_reason_code")
        ):
            if name not in {"authorization_code", "verification_code", "pairing_code"}:
                yield f"NC-CODE-001 {path}: distinguish reason_code from error_code"
        if name == "code" and owner != "call-signal-plaintext/$defs/call_signal_error_data":
            yield f"NC-CODE-001 {path}: unqualified code"

        if name.endswith("_at") or name == "not_before" or name.endswith("_digest"):
            terminals = resolve_terminal_constraints(docs, file, node)
            if name.endswith("_digest"):
                if types and (types != {"string"} or not any("sha" in s.lower() for _, s in terminals)):
                    yield f"NC-HASH-001 {path}: digest lacks registered digest grammar"
            elif types:
                is_cond = bool(re.search(r"/(if|then|else)(/|$)", pointer))
                has_interval = any("/" in s for kind, s in terminals if kind == "pattern")
                if has_interval:
                    yield f"NC-TIMEBOUND-001 {path}: _at field cannot encode an interval range"
                elif not is_cond and (
                    types != {"string"}
                    or not any(
                        token in s
                        for _, s in terminals
                        for token in ("date-time", "timestamp", "[0-9]{4}", r"\d{4}")
                    )
                ):
                    yield f"NC-TIMEBOUND-001 {path}: missing timestamp constraint"

        if name.startswith(("allowed_", "denied_", "supported_", "accepted_", "advertised_", "declared_")):
            if any(t.endswith("[]") for t in types):
                remainder = name.split("_", 1)[1]
                if not _is_plural_noun_phrase(remainder, singular_s, irreg):
                    yield f"NC-SET-001 {path}: set collection prefix requires a plural target noun"

        if signer_key_alias(name):
            yield f"NC-SIGNER-001 {path}: use verification_method for the signing key"
        if name == "verification_method" and types and types != {"string"}:
            yield f"NC-SIGNER-001 {path}: key method must be a scalar"
        if name in {"created_by", "updated_by"} and types and types != {"object"}:
            yield f"NC-AUDIT-001 {path}: authorship requires the complete actor"
        if name == "scope" and member_role != "own_boundary_scope":
            yield f"NC-SCOPE-001 {path}: domain-specific scope required (or inline x-arkret-member-role=own_boundary_scope)"
        if name.endswith("_slug") or name == "slug":
            if types and types != {"string"}:
                yield f"NC-SLUG-001 {path}: slug must be a scalar string"
        if name.endswith("_policy_id") or name == "policy_id":
            if types and types != {"string"}:
                yield f"NC-POLICYFIELD-001 {path}: policy identity is not inline policy data"
        if name.endswith(("_ids", "_refs")) and types and not all(t.endswith("[]") for t in types):
            yield f"NC-COLLECTION-001 {path}: plural reference is not an array"
        if name.endswith(("_ref", "_id")) and any(t.endswith("[]") for t in types):
            yield f"NC-IDROLE-001 {path}: scalar reference cannot be an array"


def extension_errors(registry: dict[str, Any]):
    rows = registry["extensions"]
    selected = [
        row
        for row in rows
        if row["name"] == "mls_governance_binding" or int(row["codepoint"], 16) == 0xF1C0
    ]
    expected = dict(
        name="mls_governance_binding",
        codepoint="0xF1C0",
        status="active",
        messages=["GC"],
        binding_schema_ref="schemas/event-payload.schema.json#/$defs/mls_governance_binding",
    )
    if len(selected) != 1 or any(selected[0].get(k) != v for k, v in expected.items()):
        yield "NC-SYMBOLLIT-001: MLS GroupContext extension name, codepoint and binding must be unique"


_PAST_PARTICIPLE_EVENT_TERMINALS = frozenset({"accepted", "accessed", "rejected", "requested"})


def event_role_errors(events: list[dict[str, Any]], actions: list[dict[str, Any]]):
    targets = {row["action"]: row["target_event_kinds"] for row in actions}
    active = {row["event_kind"]: row for row in events if row.get("status") == "active"}
    http_surfaces = {"self", "peer", "gate", "edge", "open", "find", "server"}

    for kind, row in active.items():
        parts = kind.split(".")
        if len(parts) >= 2 and parts[1] in http_surfaces:
            yield f"NC-NAMESPACE-001 {kind}: event_kind must not embed HTTP trust surface '{parts[1]}'"
        terminal = parts[-1]
        verb_form = row.get("verb_form")
        rationale = row.get("verb_form_rationale")
        if verb_form not in {"base", "past_participle", "not_applicable"}:
            yield f"NC-EVENTVERB-001 {kind}: missing or invalid verb_form {verb_form!r}"
        elif terminal in _PAST_PARTICIPLE_EVENT_TERMINALS and verb_form != "past_participle":
            yield f"NC-EVENTVERB-001 {kind}: past-participle terminal `{terminal}` requires verb_form='past_participle'"
        elif terminal == "set" and verb_form != "base":
            yield f"NC-EVENTVERB-001 {kind}: `.set` event kind requires verb_form='base'"
        elif verb_form == "past_participle" and (not isinstance(rationale, str) or not rationale.strip()):
            yield f"NC-EVENTVERB-001 {kind}: past_participle requires non-empty verb_form_rationale"
        elif verb_form != "past_participle" and rationale is not None:
            yield f"NC-EVENTVERB-001 {kind}: {verb_form} must not carry verb_form_rationale"

        if terminal != "set":
            continue
        is_private_stream = row.get("wire_scope") == "actor_private_event"
        is_self_authored_proof = row.get("admission") in {
            "sidecar_account_self_authored_proof",
            "agent_controller_self_authored_proof",
        }
        entity_prefix = ".".join(parts[:-2]) if len(parts) >= 3 else ""
        generic_update_kind = f"{entity_prefix}.update" if entity_prefix else ""
        has_dedicated_action = any(
            kind in act_targets and (not generic_update_kind or generic_update_kind not in act_targets)
            for act_targets in targets.values()
        )
        has_isolated_patch_path = False
        if len(parts) >= 4 and generic_update_kind in active:
            facet_field = parts[-2]
            update_row = active[generic_update_kind]
            patches = [
                w["state_projection"]
                for w in update_row.get("state_writes", [])
                if isinstance(w.get("state_projection"), dict) and "allowed_paths" in w["state_projection"]
            ]
            has_isolated_patch_path = bool(patches) and all(
                facet_field not in p["allowed_paths"] for p in patches
            )
        if not (is_private_stream or is_self_authored_proof or has_dedicated_action or has_isolated_patch_path):
            yield f"NC-FACETEVENT-001 {kind}: missing distinct write boundary"

    for row in actions:
        action, members = row["action"], row["target_event_kinds"]
        if (
            len(set(members)) != len(members)
            or (row["event_mapping_kind"] == "same_name") != (members == [action])
            or (row["event_mapping_kind"] == "non_event_surface") != (not members)
        ):
            yield f"NC-ACTION-001 {action}: action mapping disagrees with targets"


def api_errors(api: dict[str, Any]):
    def identity(location: str, name: str) -> tuple[str, str]:
        return location, name.lower() if location == "header" else name

    names = set()
    for scheme in api.get("components", {}).get("securitySchemes", {}).values():
        if scheme.get("type") != "apiKey":
            continue
        key = identity(scheme["in"], scheme["name"])
        if key in names:
            yield f"NC-HTTP-001 duplicate security binding {key}"
        names.add(key)
    for path, item in api.get("paths", {}).items():
        if not isinstance(item, dict):
            continue
        for operation in [item, *(o for o in item.values() if isinstance(o, dict) and "parameters" in o)]:
            seen = set()
            for param in operation.get("parameters", []):
                if "$ref" in param:
                    prefix = "#/components/parameters/"
                    if not param["$ref"].startswith(prefix):
                        continue
                    param = api["components"]["parameters"][param["$ref"][len(prefix) :]]
                key = identity(param["in"], param["name"])
                if key in seen:
                    yield f"NC-HTTP-001 {path} duplicate parameter {key}"
                seen.add(key)


def owner_errors(
    docs: dict[str, Any], file: str, pointer: str, props: dict[str, Any], kinds: set[str]
):
    names = list(props)
    for name, shape in props.items():
        path = f"{file}{pointer}/properties/{name}"
        if not isinstance(shape, dict):
            continue
        forms = _role_types(docs, file, shape) - {"null", "unknown"}
        if name == "device_public_key_did" and shape.get("$ref") != "./common-ids.schema.json#/$defs/device_key_did":
            yield f"NC-TYPEDID-001 {path}: device key must use the shared bare did:key contract"
        if name in ("title", "summary", "display_name", "description") and "null" in _role_types(docs, file, shape):
            yield f"NC-TEXTFIELD-001 {path}: do not silently widen a reviewed text role to nullable"
        if name in ("recipient_id", "audience_id"):
            base = "" if file == "common-ids.schema.json" else "./common-ids.schema.json"
            ref = shape.get("$ref")
            if ref == "#/$defs/did_core_id" and base:
                ref = docs.get(file, {}).get("$defs", {}).get("did_core_id", {}).get("$ref")
            if ref != base + "#/$defs/did_core_id":
                yield f"NC-AUDIENCE-001 {path}: stable service identity must use DidCoreId"
        if "enum" in shape and isinstance(shape["enum"], list):
            values = [v for v in shape["enum"] if isinstance(v, str)]
            if len({s.casefold() for s in values}) != len(values):
                yield f"NC-ENUM-001 {path}: case-only symbol collision"
        if name in {"display_name", "name"} and "title" in props:
            yield f"NC-ALIAS-001 {path}: ambiguous names in a single projection"
        if name.endswith("_evidence") and forms and forms != {"object"}:
            yield f"NC-EVIDENCE-001 {path}: evidence requires a structured carrier"
        if name.endswith(("_kind", "_class", "_tier", "_mode", "_role")) or name in {"mode", "role"}:
            if forms and forms != {"string"}:
                yield f"NC-CLASSIFICATION-001 {path}: classification must use a scalar symbol"
        if name.endswith(("_modes", "_roles")) and forms and forms != {"string[]"}:
            yield f"NC-CLASSIFICATION-001 {path}: plural classification must use a string array"
        if name == "stage" and forms and forms != {"string"}:
            yield f"NC-LIFECYCLE-001 {path}: stage must be a string"
        if name == "status" and forms == {"integer"} and file != "http-problem-details.schema.json":
            yield f"NC-LIFECYCLE-001 {path}: numeric status belongs to HTTP problem details"
        if name in ("metadata", "fields"):
            if any(n in names[: names.index(name)] for n in ("created_by", "created_at", "updated_by", "updated_at")):
                yield f"NC-FIELDORDER-001 {path}: content extension within or after the audit cluster"
        if name.endswith(("_id", "_ids", "_ref", "_refs")):
            terminals = resolve_terminal_constraints(docs, file, shape)
            tags = {
                match[1]
                for t, s in terminals
                if t == "pattern" and (match := re.match(r"^\^ak:([a-z0-9_]+):", s))
            }
            if len(tags) != 1:
                continue
            actual = next(iter(tags))
            stem = name.rsplit("_", 1)[0]
            claims = [kind for kind in kinds if stem == kind or stem.endswith("_" + kind)]
            if not claims:
                continue
            claimed = max(claims, key=len)
            if (path, actual) in {
                ("principal-operations.schema.json/$defs/receiver_eligibility_basis/oneOf/1/properties/invite_ref", "event"),
            }:
                continue
            if actual == claimed or actual.endswith("_" + claimed):
                continue
            yield f"NC-IDENTIFIER-001 NC-IDSUFFIX-001 NC-REF-001 {path}: conflicting identity {claimed} vs {actual}"


def catalog_errors(registries: dict[str, Any], docs: dict[str, Any], aliases: set[str]):
    for file, doc in docs.items():
        names = [name.replace("_", "").casefold() for name in doc.get("$defs", {})]
        if len(set(names)) != len(names):
            yield f"NC-TYPE-001 {file}: normalized definition names collide"
        if doc.get("$id", "").split("/")[-1] != file:
            yield f"NC-ARTIFACT-001 {file}: resource name disagrees with filename"
    for name, doc in registries.items():
        for key in doc:
            if not re.fullmatch("[a-z][a-z0-9_]*", key):
                yield f"NC-METADATA-001 {name}: malformed registry root key {key}"
    contract = registries["contract-registry.json"]
    for row in contract["derived_registry_views"]:
        section, path = row["section"], row["file"]
        if section not in contract or path.removeprefix("registry/") not in registries:
            yield f"NC-ARTIFACT-001 {path}: missing declared source or generated registry"
    for row in contract["id_kind_registry"]["id_kinds"]:
        name = row["kind"]
        if not row["wire_form"].startswith(f"ak:{name}:"):
            yield f"NC-NAMESPACE-001 {name}: typed wire prefix is not exact"
        for alias in aliases:
            if re.search(rf"(^|_){re.escape(alias)}(_|$)", name):
                yield f"NC-IDKIND-001 NC-LEXEME-001 {name}: noncanonical abbreviation {alias}"
    for row in contract["id_kind_registry"].get("special_forms", []):
        name = row.get("kind", "")
        for alias in aliases:
            if name and re.search(rf"(^|_){re.escape(alias)}(_|$)", name):
                yield f"NC-IDKIND-001 NC-LEXEME-001 {name}: noncanonical abbreviation {alias}"


def check_cross_domain_naming(lint: Lint) -> None:
    docs = _schema_documents(lint)
    col_reg = load_json(lint, COLLECTION_NAMING_REGISTRY_PATH) or {}
    singular_s = set(col_reg.get("singular_s_tokens", []))
    irreg = set(col_reg.get("irregular_plurals", []))
    registries = {p.name: load_json(lint, p) for p in REGISTRY_DIR.glob("*.json")}
    terms = load_json(lint, CANONICAL_LEXEME_REGISTRY_PATH) or {}
    aliases = {
        a
        for term in terms.get("canonical_terms", [])
        for a in term.get("forbidden_aliases", [])
    }
    for error in catalog_errors(registries, docs, aliases):
        lint.fail(ARTIFACTS / "registry/contract-registry.json", error)
    kinds = {
        row["kind"]
        for section in ("id_kinds", "special_forms")
        for row in registries.get("id-kind-registry.json", {}).get(section, [])
        if isinstance(row, dict) and isinstance(row.get("kind"), str)
    }
    for file, doc in docs.items():
        for owner in schema_file(docs, file).owners:
            external = _effective_external_property_names(doc, owner.pointer, owner.node)
            props = {k: v for k, v in owner.node["properties"].items() if k not in external}
            for error in owner_errors(docs, file, owner.pointer, props, kinds):
                lint.fail(ARTIFACTS / "schemas" / file, error)
            for error in semantic_field_errors(
                docs,
                file,
                owner.pointer,
                props,
                owner.node,
                singular_s_tokens=singular_s,
                irregular_plurals=irreg,
            ):
                lint.fail(ARTIFACTS / "schemas" / file, error)
    document = load_yaml(lint, OPENAPI_PATH)
    if isinstance(document, dict):
        for error in api_errors(document):
            lint.fail(OPENAPI_PATH, error)
        for pointer, node in openapi_schema_positions(document):
            if isinstance(node.get("properties"), dict):
                external = external_literal_property_names(node)
                props = {k: v for k, v in node["properties"].items() if k not in external}
                for error in semantic_field_errors(
                    docs,
                    "openapi",
                    pointer,
                    props,
                    node,
                    singular_s_tokens=singular_s,
                    irregular_plurals=irreg,
                ):
                    lint.fail(OPENAPI_PATH, error)
    mls_reg = registries.get("mls-extension-registry.json")
    if isinstance(mls_reg, dict):
        for error in extension_errors(mls_reg):
            lint.fail(REGISTRY_DIR / "mls-extension-registry.json", error)
    events = registries.get("event-kind-registry.json", {}).get("event_kinds", [])
    actions = registries.get("capability-action-registry.json", {}).get("actions", [])
    for error in event_role_errors(events, actions):
        lint.fail(REGISTRY_DIR / "event-kind-registry.json", error)

    if not getattr(lint, "_ran_did_boundary_annotations", False):
        check_did_boundary_annotations(lint)
    if not getattr(lint, "_ran_wire_schema_no_bare_scope", False):
        check_wire_schema_no_bare_scope(lint)
    if not getattr(lint, "_ran_evidence_material_annotations", False):
        check_evidence_material_annotations(lint)
    if not getattr(lint, "_ran_classification_discipline_declarative", False):
        check_classification_discipline_declarative(lint)


# --------------------------------------------------------------------------
# Object target naming (merged from object_target_naming.py)
# --------------------------------------------------------------------------

NON_ORDINARY_TARGET_KINDS = frozenset({"event", "stream_commit"})


def load_materialized_kinds(catalog: dict[str, Any] | None = None) -> frozenset[str]:
    if catalog is None:
        catalog = load_json(Lint(), ARTIFACTS / "registry/contract-registry.json") or {}
    id_registry = catalog.get("id_kind_registry") or {}
    dynamic = {
        row["kind"]
        for section in ("id_kinds", "special_forms")
        for row in id_registry.get(section, [])
        if isinstance(row, dict) and isinstance(row.get("kind"), str)
    }
    return frozenset(dynamic - NON_ORDINARY_TARGET_KINDS)


def object_target_name_errors(
    documents: dict[str, Any],
    file_name: str,
    name: str,
    shape: Any,
    expected_kind: str,
    materialized_kinds: frozenset[str] | None = None,
) -> list[str]:
    active_kinds = load_materialized_kinds() if materialized_kinds is None else materialized_kinds
    if expected_kind not in active_kinds:
        return []
    terminals = resolve_terminal_constraints(documents, file_name, shape)
    shared = resolve_terminal_constraints(
        documents,
        "common-ids.schema.json",
        documents["common-ids.schema.json"]["$defs"]["event_payload_object_ref"],
    )
    shared_kinds = set()
    for category, value in shared:
        if category == "pattern":
            for alternatives, literal in re.findall(r"ak:(?:\(([^)]+)\)|([a-z][a-z0-9_]*)):", value):
                shared_kinds.update(alternatives.split("|") if alternatives else [literal])
    if terminals == shared and len(shared_kinds) > 1:
        return [] if name.endswith("_ref") else ["shared polymorphic target must use _ref"]
    kinds = set()
    for category, value in terminals:
        match = re.match(r"^\^ak:([a-z][a-z0-9_]*):", value) if category == "pattern" else None
        if match is None or not value.endswith("$") or "|" in value:
            return ["operation target has an unclassified terminal; an explicit reference contract is required"]
        kinds.add(match[1])
    if not kinds:
        return ["operation target has no resolved identifier terminal"]
    if expected_kind not in kinds:
        return [f"operation target terminal does not admit selector kind {expected_kind}"]
    if len(kinds) > 1:
        return [] if name.endswith("_ref") else ["polymorphic target must use _ref"]
    suffix = expected_kind + "_id"
    if name != suffix and not name.endswith("_" + suffix):
        return [f"single-kind operation target must use {suffix} or <role>_{suffix}"]
    return []


def object_target_contract_errors(documents: dict[str, Any], catalog: dict[str, Any]) -> list[str]:
    errors = []
    materialized_kinds = load_materialized_kinds(catalog)
    for row in catalog["event_kind_registry"]["event_kinds"]:
        for write in row.get("state_writes", []):
            selector = write.get("state_selector") or {}
            kind = selector.get("kind", "")
            field = selector.get("field", "")
            if not kind.startswith("id:") or kind[3:] not in materialized_kinds:
                continue
            if not field.startswith("payload."):
                continue
            reference = row["payload_schema_ref"]
            target, _, fragment = reference.partition("#")
            file_name = target.rsplit("/", 1)[-1]
            try:
                shape = resolve_json_pointer(documents[file_name], "#" + fragment)
                seen = set()
                for member in field.split(".")[1:]:
                    while "$ref" in shape:
                        edge = (file_name, shape["$ref"])
                        if edge in seen:
                            raise ValueError("cyclic payload reference")
                        seen.add(edge)
                        target, _, fragment = shape["$ref"].partition("#")
                        file_name = target.rsplit("/", 1)[-1] if target else file_name
                        shape = resolve_json_pointer(documents[file_name], "#" + fragment)
                    shape = shape["properties"][member]
            except (KeyError, TypeError, ValueError):
                errors.append(
                    f"{row['event_kind']} {field}: operation target does not resolve in its canonical payload"
                )
                continue
            if row["event_kind"] == "ak.redaction" and kind == "id:strand":
                expected = {"strand": "targets_strand", "calendar_schedule_source": "targets_existing_calendar_source"}
                if (
                    field != "payload.target_ref"
                    or _strip_naming_annotations(shape) != {"$ref": "#/$defs/cross_object_redaction_target_ref"}
                    or write["state_family"] not in expected
                    or write.get("condition") != {"kind": expected[write["state_family"]], "field": field}
                ):
                    errors.append("ak.redaction needs a Strand-specific guard on the closed non-Message union")
                continue
            for error in object_target_name_errors(
                documents, file_name, member, shape, kind[3:], materialized_kinds
            ):
                errors.append(f"{row['event_kind']} {field}: {error}")
    return sorted(set(errors))


def integer_reference_errors(documents: dict[str, Any]):
    def numeric(file_name: str, node: Any, seen: set[int]) -> bool:
        if not isinstance(node, dict) or id(node) in seen:
            return False
        seen.add(id(node))
        kinds = node.get("type", [])
        if isinstance(kinds, str):
            kinds = [kinds]
        if (
            "integer" in kinds
            or type(node.get("const")) is int
            or any(type(value) is int for value in node.get("enum", []))
        ):
            return True
        if "$ref" in node:
            target = _registered_schema_reference(documents, file_name, node["$ref"])
            if target and target[0] in documents:
                try:
                    linked = (
                        documents[target[0]]
                        if not target[1]
                        else resolve_json_pointer(documents[target[0]], target[1])
                    )
                except (KeyError, TypeError, ValueError):
                    pass
                else:
                    if numeric(target[0], linked, seen):
                        return True
        return numeric(file_name, node.get("items"), seen) or any(
            numeric(file_name, branch, seen)
            for key in ("allOf", "oneOf", "anyOf")
            for branch in node.get(key, [])
        )

    def walk(file_name: str, node: Any, path: str):
        if isinstance(node, dict):
            for name, shape in node.get("properties", {}).items():
                if name.endswith(("_ref", "_refs")) and numeric(file_name, shape, set()):
                    yield file_name, f"{path}/properties/{name}: integer counters cannot use reference suffixes"
            for name, child in node.items():
                if not str(name).startswith("x-arkret-"):
                    yield from walk(file_name, child, f"{path}/{name}")
        elif isinstance(node, list):
            for index, child in enumerate(node):
                yield from walk(file_name, child, f"{path}/{index}")

    for file_name, root in documents.items():
        yield from walk(file_name, root, "#")


def check_object_target_naming(lint: Lint) -> None:
    documents = {
        path.name: load_json(lint, path) for path in sorted((ARTIFACTS / "schemas").glob("*.schema.json"))
    }
    catalog_path = ARTIFACTS / "registry/contract-registry.json"
    catalog = load_json(lint, catalog_path)
    if not isinstance(catalog, dict) or any(not isinstance(value, dict) for value in documents.values()):
        return
    for name, error in integer_reference_errors(documents):
        lint.fail(ARTIFACTS / "schemas" / name, error)
    for error in object_target_contract_errors(documents, catalog):
        lint.fail(catalog_path, error)


# --------------------------------------------------------------------------
# Derived wire field removals (merged from derived_wire_removals.py)
# --------------------------------------------------------------------------

ROW_KEYS = (
    "rule_id",
    "schema",
    "path",
    "forbidden",
    "authoritative_source",
    "derivation",
    "spec_anchor",
)
SOURCE_KEYS = frozenset({"schema", "path", "field", "presence_only", "when"})
LOCK_ID_RE = re.compile(r"^ak\.naming\.local_derivation\.[a-z0-9_]+\.v1$")
DECLARED, REQUIRED, MENTIONED, BLOCKED = 1, 2, 4, 8


def _mirror_lock_triples() -> set[tuple[str, str, str]]:
    triples: set[tuple[str, str, str]] = set()
    for file_name, path, _id_field, digest_field in CONTENT_ADDRESSED_REF_MIRROR_REMOVALS:
        pointer = "".join(f"/{segment}" for segment in path)
        triples.add((file_name, pointer, digest_field))
    return triples


def _resolve_object(docs: dict[str, Any], schema: str, pointer: str) -> tuple[str, Any]:
    file_name = schema.removeprefix("schemas/")
    document = docs.get(file_name)
    if document is None:
        return file_name, None
    node = walk_pointer(document, pointer)
    return file_name, node if isinstance(node, dict) else None


def load_derived_wire_field_removals(lint: Lint, lock_path: Path = LOCK_PATH) -> list[dict[str, Any]]:
    data = load_json(lint, lock_path)
    if not isinstance(data, dict):
        return []
    rules = data.get("registry_rules")
    if not isinstance(rules, dict):
        lint.fail(lock_path, "registry_rules must be an object")
    rows = data.get("projections")
    if not isinstance(rows, list) or not rows:
        lint.fail(lock_path, "removals must be a non-empty list")
        return []

    sound: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_triples: set[tuple[str, str, str]] = set()
    mirror_triples = _mirror_lock_triples()
    for index, row in enumerate(rows):
        label = f"projections[{index}]"
        if not isinstance(row, dict):
            lint.fail(lock_path, f"{label} must be an object")
            continue
        rule_id = row.get("rule_id")
        if not isinstance(rule_id, str) or not LOCK_ID_RE.match(rule_id):
            lint.fail(lock_path, f"{label}.rule_id must match registry_rules.rule_id_pattern")
            continue
        label = rule_id
        if rule_id in seen_ids:
            lint.fail(lock_path, f"{label}: duplicate rule_id")
            continue
        seen_ids.add(rule_id)
        if tuple(row.keys()) != ROW_KEYS:
            lint.fail(lock_path, f"{label}: keys must be exactly {list(ROW_KEYS)} in that order")
            continue
        schema = row["schema"]
        if not isinstance(schema, str) or not schema.startswith("schemas/") or not (ARTIFACTS / schema).is_file():
            lint.fail(lock_path, f"{label}.schema must name an existing artifacts/schemas file")
            continue
        path = row["path"]
        if not isinstance(path, str) or (path != "" and not path.startswith("/")):
            lint.fail(lock_path, f"{label}.path must be '' or a JSON Pointer starting with /")
            continue
        removed = row["forbidden"]
        if not isinstance(removed, str) or not removed:
            lint.fail(lock_path, f"{label}.removed must be a non-empty member name")
            continue
        source = row["authoritative_source"]
        if (
            not isinstance(source, dict)
            or not set(source) <= SOURCE_KEYS
            or not isinstance(source.get("presence_only", False), bool)
            or not isinstance(source.get("when", {}), dict)
            or not isinstance(source.get("field"), str)
            or not source["field"]
            or any(not isinstance(source[key], str) for key in ("schema", "path") if key in source)
        ):
            lint.fail(lock_path, f"{label}.source must be an object with field and optional schema/path strings")
            continue
        if (
            source["field"] == removed
            and source.get("schema", schema) == schema
            and source.get("path", path) == path
        ):
            lint.fail(lock_path, f"{label}: source must not be the removed member itself")
            continue
        derivation = row["derivation"]
        if not isinstance(derivation, str) or len(derivation.strip()) < 10:
            lint.fail(lock_path, f"{label}.derivation must state the recomputation")
            continue
        anchor = row["spec_anchor"]
        if not isinstance(anchor, str) or not anchor:
            lint.fail(lock_path, f"{label}.spec_anchor must be a non-empty string")
            continue
        file_part, _, heading = anchor.partition("#")
        if not file_part.startswith("spec/v1/zh/") or not (ROOT / file_part).is_file():
            lint.fail(lock_path, f"{label}.spec_anchor must point at an existing spec/v1/zh prose file")
            continue
        if heading and markdown_section_body(read_text(ROOT / file_part), heading) is None:
            lint.fail(lock_path, f"{label}.spec_anchor heading #{heading} does not exist in {file_part}")
            continue
        triple = (schema.removeprefix("schemas/"), path, removed)
        if triple in seen_triples:
            lint.fail(lock_path, f"{label}: duplicate (schema, path, removed) {triple}")
            continue
        seen_triples.add(triple)
        if triple in mirror_triples:
            lint.fail(
                lock_path,
                f"{label}: {triple} is a 4.0.1 sibling digest owned by CONTENT_ADDRESSED_REF_MIRROR_REMOVALS; "
                "one deletion has one lock",
            )
            continue
        sound.append(row)
    return sound


def _condition(docs: dict[str, Any], name: str, condition: Any, context: Any) -> bool | None:
    if not isinstance(condition, dict) or not context:
        return None
    if any(_condition(docs, name, part, context) is False for part in condition.get("allOf", [])):
        return False
    for key in condition.get("required", []):
        if key in context and context[key] is None:
            return False
    props = condition.get("properties", {})
    if len(props) == 1 and set(condition) <= {"properties", "required"}:
        key, predicate = next(iter(props.items()))
        if key in context and isinstance(predicate, dict):
            if "$ref" in predicate:
                _, _, predicate = _ref_target(docs, name, predicate["$ref"])
            predicate_clean = _strip_naming_annotations(predicate) if isinstance(predicate, dict) else predicate
            if isinstance(predicate_clean, dict) and isinstance(context[key], dict) and "exclude" in context[key]:
                return False if predicate_clean.get("const") in context[key]["exclude"] else None
            if isinstance(predicate_clean, dict) and set(predicate_clean) == {"const"}:
                return context[key] == predicate_clean["const"]
            if isinstance(predicate_clean, dict) and set(predicate_clean) == {"enum"}:
                return context[key] in predicate_clean["enum"]
    return None


def _member_facts(
    docs: dict[str, Any], file_name: str, node: Any, field: str, context: Any = None
) -> int:
    graph: dict[tuple[str, int], tuple[int, list[tuple[str, int]], list[list[tuple[str, int]]]]] = {}
    pending = [(file_name, node)]
    while pending:
        name, obj = pending.pop()
        key = name, id(obj)
        if key in graph:
            continue
        if not isinstance(obj, dict):
            graph[key] = (BLOCKED if obj is not True else 0, [], [])
            continue
        props = obj.get("properties", {})
        bits = DECLARED | MENTIONED if field in props else 0
        if field in obj.get("required", []):
            bits |= REQUIRED | MENTIONED
        if (
            props.get(field) is False
            or props.get(field) == {"not": {}}
            or obj.get("not") == {"required": [field]}
            or (isinstance(obj.get("not"), dict) and {"required": [field]} in obj["not"].get("anyOf", []))
            or (obj.get("additionalProperties") is False and field not in props)
        ):
            bits |= BLOCKED

        def edge(doc_name: str, value: Any) -> tuple[str, int]:
            pending.append((doc_name, value))
            return doc_name, id(value)

        conjuncts = [edge(name, value) for value in obj.get("allOf", [])]
        if "$ref" in obj:
            doc_target, _, target = _ref_target(docs, name, obj["$ref"])
            conjuncts.append(edge(doc_target, target))
        groups = [[edge(name, value) for value in obj[k]] for k in ("oneOf", "anyOf") if k in obj]
        if "if" in obj:
            decision = _condition(docs, name, obj["if"], context)
            if decision is None:
                groups.append([edge(name, obj.get(k, True)) for k in ("then", "else")])
            else:
                conjuncts.append(edge(name, obj.get("then" if decision else "else", True)))
        graph[key] = bits, conjuncts, groups

    facts = dict.fromkeys(graph, 0)
    changed = True
    while changed:
        changed = False
        for key, (bits, conjuncts, groups) in graph.items():
            for child in conjuncts:
                bits |= facts[child]
            for alternatives in groups:
                common = DECLARED | REQUIRED if alternatives else 0
                for child in alternatives:
                    common &= facts[child]
                    bits |= facts[child] & (MENTIONED | BLOCKED)
                bits |= common
            if facts[key] != bits:
                facts[key] = bits
                changed = True
    return facts[file_name, id(node)]


def check_derived_wire_field_removals(
    lint: Lint,
    lock_path: Path = LOCK_PATH,
    docs: dict[str, Any] | None = None,
) -> None:
    rows = load_derived_wire_field_removals(lint, lock_path)
    if not rows:
        return
    if docs is None:
        docs = load_schema_documents(lint)
    for row in rows:
        label = row["rule_id"]
        schema, path, removed = row["schema"], row["path"], row["forbidden"]
        file_name, node = _resolve_object(docs, schema, path)
        schema_path = ARTIFACTS / "schemas" / file_name
        if node is None:
            lint.fail(
                schema_path,
                f"{label}: locked object {path or '/'} no longer resolves to a schema object; "
                "retarget the row to where the carrier moved or remove the inapplicable rule",
            )
            continue
        if _member_facts(docs, file_name, node, removed) & MENTIONED:
            lint.fail(
                schema_path,
                f"{label}: {path or '/'} carries forbidden local projection {removed} ({row['derivation']})",
            )
        source = row["authoritative_source"]
        source_schema = source.get("schema", schema)
        source_path = source.get("path", path)
        source_file, source_node = _resolve_object(docs, source_schema, source_path)
        source_schema_path = ARTIFACTS / "schemas" / source_file
        if source_node is None:
            lint.fail(
                source_schema_path,
                f"{label}: source object {source_path or '/'} no longer resolves to a schema object",
            )
            continue
        facts = _member_facts(docs, source_file, source_node, source["field"], source.get("when"))
        needed = DECLARED if source.get("presence_only") else DECLARED | REQUIRED
        if facts & BLOCKED or facts & needed != needed:
            lint.fail(
                source_schema_path,
                f"{label}: {source_path or '/'} must keep declaring {source['field']} as a live source in every branch; "
                f"{removed} is recomputed from it ({row['derivation']})",
            )


# --------------------------------------------------------------------------
# Inline self-describing DID boundary, bare scope, and evidence checks
# --------------------------------------------------------------------------


def check_did_boundary_annotations(lint: Lint) -> None:
    """Replace did-boundary-allowlist.json using inline x-arkret-did-boundary annotations."""
    lint._ran_did_boundary_annotations = True
    documents = _schema_documents(lint)

    def escape(token: str) -> str:
        return token.replace("~", "~0").replace("/", "~1")

    for file_name, document in documents.items():
        owner_path = SCHEMA_DIR / file_name

        def visit(value: Any, pointer: str, parent_boundary: Any = None) -> None:
            if isinstance(value, dict):
                local_boundary = value.get("x-arkret-did-boundary")
                if local_boundary is not None and (
                    not isinstance(local_boundary, str)
                    or local_boundary not in ALLOWED_DID_BOUNDARY_CATEGORIES
                ):
                    lint.fail(
                        owner_path,
                        f"{pointer}: invalid x-arkret-did-boundary {local_boundary!r}; "
                        f"allowed={sorted(ALLOWED_DID_BOUNDARY_CATEGORIES)}",
                    )
                effective_boundary = (
                    local_boundary
                    if local_boundary in ALLOWED_DID_BOUNDARY_CATEGORIES
                    else parent_boundary
                )

                has_did_ref = False
                for key, child in value.items():
                    if key.startswith("x-arkret-"):
                        continue
                    child_pointer = f"{pointer}/{escape(key)}"
                    if (
                        key == "$ref"
                        and isinstance(child, str)
                        and child.rsplit("/", 1)[-1] in DID_REF_TARGETS
                    ):
                        has_did_ref = True
                        forwarding_definition = child_pointer == "/$defs/did/$ref"
                        common_subtype_definition = (
                            file_name == "common-ids.schema.json"
                            and child_pointer == "/$defs/human_principal_did/$ref"
                        )
                        if not forwarding_definition and not common_subtype_definition:
                            if effective_boundary not in ALLOWED_DID_BOUNDARY_CATEGORIES:
                                lint.fail(
                                    owner_path,
                                    f"NC-TYPEDID-001 {pointer}: unreviewed W3C DID reference `{child}` "
                                    "requires inline x-arkret-did-boundary",
                                )
                    if (
                        key == "pattern"
                        and isinstance(child, str)
                        and child.startswith("^did:")
                        and "#" not in child
                        and child not in {r"^did:[a-z0-9]+$", r"^did:[a-z0-9]+:$"}
                        and (file_name != "common-ids.schema.json" or child.startswith("^did:key:z"))
                    ):
                        if not child.startswith("^did:key:z"):
                            lint.fail(
                                owner_path,
                                f"{child_pointer}: DID pattern bypasses the shared registered type",
                            )
                    next_parent = (
                        effective_boundary
                        if key in {"oneOf", "anyOf", "allOf", "items"}
                        else None
                    )
                    visit(child, child_pointer, next_parent)

                if local_boundary in ALLOWED_DID_BOUNDARY_CATEGORIES and not has_did_ref:
                    has_branch_did = any(
                        isinstance(branch, dict)
                        and isinstance(branch.get("$ref"), str)
                        and branch["$ref"].rsplit("/", 1)[-1] in DID_REF_TARGETS
                        for comb in ("oneOf", "anyOf", "allOf")
                        for branch in (value.get(comb) or [])
                    )
                    if not has_branch_did:
                        lint.fail(
                            owner_path,
                            f"{pointer}: stale x-arkret-did-boundary on a node with no W3C DID $ref",
                        )
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    visit(child, f"{pointer}/{index}", parent_boundary)

        visit(document, "")


def check_wire_schema_no_bare_scope(lint: Lint) -> None:
    """Enforce NC-SCOPE-001 via inline x-arkret-member-role=own_boundary_scope."""
    lint._ran_wire_schema_no_bare_scope = True
    documents = _schema_documents(lint)
    for file_name, document in documents.items():
        schema_path = SCHEMA_DIR / file_name
        for owner in schema_file(documents, file_name).owners:
            if "scope" not in owner.names:
                continue
            if "scope" in external_literal_property_names(owner.node):
                continue
            prop_ptr = f"{owner.pointer}/properties/scope"
            prop_node = owner.node["properties"]["scope"]
            role = _resolve_inherited_annotation(
                documents, file_name, prop_ptr, "scope", prop_node, "x-arkret-member-role"
            )
            if role != "own_boundary_scope":
                lint.fail(
                    schema_path,
                    f"NC-SCOPE-001 {prop_ptr}: bare wire field `scope` is reserved for an object's own boundary "
                    "(declare inline x-arkret-member-role=own_boundary_scope) or use a domain-prefixed name",
                )


def _validate_evidence_metadata(node_meta: Any) -> str | None:
    if not isinstance(node_meta, dict):
        return "x-arkret-evidence must be an object"
    unknown = set(node_meta) - {"kind", "material_families", "reason"}
    if unknown:
        return f"x-arkret-evidence declares unknown keys {sorted(unknown)}"
    kind = node_meta.get("kind")
    if kind not in ALLOWED_EVIDENCE_KINDS:
        return f"x-arkret-evidence.kind must be one of {sorted(ALLOWED_EVIDENCE_KINDS)}, got {kind!r}"
    families = node_meta.get("material_families")
    if kind == "polymorphic_container":
        if (
            not isinstance(families, list)
            or len(families) < 2
            or len(set(families)) != len(families)
            or any(f not in EVIDENCE_MATERIAL_FAMILIES for f in families)
        ):
            return (
                "x-arkret-evidence polymorphic_container must declare >= 2 distinct material_families "
                f"from {sorted(EVIDENCE_MATERIAL_FAMILIES)}"
            )
    elif families is not None:
        return f"x-arkret-evidence kind={kind!r} must not declare material_families"
    return None


def check_evidence_material_annotations(lint: Lint) -> None:
    """Enforce NC-EVIDENCE-001 via inline x-arkret-evidence annotations without occurrence tables."""
    lint._ran_evidence_material_annotations = True
    documents = _schema_documents(lint)
    for file_name, document in documents.items():
        schema_path = SCHEMA_DIR / file_name
        for pointer, node in schema_file(documents, file_name).nodes:
            if isinstance(node, dict) and "x-arkret-evidence" in node:
                err = _validate_evidence_metadata(node["x-arkret-evidence"])
                if err is not None:
                    lint.fail(schema_path, f"NC-EVIDENCE-001 {pointer or '/'}: {err}")

        for type_occ in schema_file(documents, file_name).types:
            if nc_evidence_001(type_occ.name):
                lint.fail(schema_path, f"{type_occ.pointer} violates NC-EVIDENCE-001 (`{type_occ.name}`)")
                continue
            if type_occ.name == "evidence" or type_occ.name.endswith("_evidence"):
                def_node = resolve_json_pointer(document, "#" + type_occ.pointer)
                meta = _resolve_inherited_annotation(
                    documents, file_name, type_occ.pointer, None, def_node, "x-arkret-evidence"
                )
                if meta is None:
                    lint.fail(
                        schema_path,
                        f"NC-EVIDENCE-001 {type_occ.pointer}: definition `{type_occ.name}` must declare "
                        "or inherit inline x-arkret-evidence",
                    )

        external_properties = {
            owner.pointer: _effective_external_property_names(document, owner.pointer, owner.node)
            for owner in schema_file(documents, file_name).owners
        }
        for occurrence in schema_file(documents, file_name).properties:
            owner_pointer = occurrence.pointer.rsplit("/properties/", 1)[0]
            if occurrence.name in external_properties.get(owner_pointer, ()):
                continue
            if nc_evidence_001(occurrence.name):
                lint.fail(schema_path, f"{occurrence.pointer} violates NC-EVIDENCE-001 (`{occurrence.name}`)")
                continue
            if occurrence.name != "evidence" and not occurrence.name.endswith("_evidence"):
                continue
            if "/not/" in occurrence.pointer:
                continue
            forms = _role_types(documents, file_name, occurrence.shape) - {"null", "unknown"}
            if forms and forms != {"object"}:
                lint.fail(
                    schema_path,
                    f"NC-EVIDENCE-001 {occurrence.pointer}: `{occurrence.name}` requires an object carrier",
                )
                continue
            meta = _resolve_inherited_annotation(
                documents,
                file_name,
                occurrence.pointer,
                occurrence.name,
                occurrence.shape,
                "x-arkret-evidence",
            )
            err = _validate_evidence_metadata(meta) if meta is not None else "missing inline x-arkret-evidence"
            if err is not None:
                lint.fail(
                    schema_path,
                    f"NC-EVIDENCE-001 {occurrence.pointer}: property `{occurrence.name}` {err}",
                )
            elif isinstance(meta, dict) and meta.get("kind") == "branch_alternative":
                lint.fail(
                    schema_path,
                    f"NC-EVIDENCE-001 {occurrence.pointer}: wire property `{occurrence.name}` cannot use "
                    "single-branch `branch_alternative` directly; reference a polymorphic_container or derived_summary",
                )


# --------------------------------------------------------------------------
# Declarative classification discipline (NC-CLASSIFICATION-001)
# --------------------------------------------------------------------------


def classification_axis(field: str) -> tuple[str, str] | None:
    for axis, suffixes in (
        ("kind", ("_kind", "_kinds")),
        ("type", ("_type", "_types")),
        ("class", ("_class", "_classes")),
        ("tier", ("_tier", "_tiers")),
        ("mode", ("_mode", "_modes")),
        ("role", ("_role", "_roles")),
    ):
        if field == axis and axis in {"kind", "type", "mode", "role"}:
            return "", axis
        for suffix in suffixes:
            if field.endswith(suffix) and len(field) > len(suffix):
                return field[: -len(suffix)], axis
    return None


def closed_schema_values(
    schema_path: Path,
    document: Any,
    schema: Any,
    seen: set[tuple[str, str]] | None = None,
    *,
    all_documents: dict[str, Any] | None = None,
) -> set[Any] | None:
    """Resolve a finite enum/const value set through local or cross-schema refs."""
    if not isinstance(schema, dict):
        return None
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return set(schema["enum"])
    if "const" in schema:
        return {schema["const"]}
    if schema.get("type") == "array" and isinstance(schema.get("items"), dict):
        return closed_schema_values(
            schema_path, document, schema["items"], seen, all_documents=all_documents
        )
    ref = schema.get("$ref")
    if isinstance(ref, str):
        ref_file, _, fragment = ref.partition("#")
        if ref_file.startswith("https://arkret.org/v1/schemas/"):
            target_path = (ARTIFACTS / "schemas" / ref_file.rsplit("/", 1)[-1]).resolve()
        else:
            target_path = (schema_path.parent / ref_file).resolve() if ref_file else schema_path.resolve()
        key = (target_path.as_posix(), fragment)
        seen = seen or set()
        if key in seen:
            return None
        next_seen = seen | {key}
        target_document = None
        if target_path == schema_path.resolve():
            target_document = document
        elif all_documents is not None:
            rel_key = (
                target_path.relative_to(ARTIFACTS.resolve()).as_posix()
                if target_path.is_relative_to(ARTIFACTS.resolve())
                else target_path.name
            )
            target_document = all_documents.get(rel_key) or all_documents.get(f"schemas/{target_path.name}")
        if target_document is None and target_path.is_file():
            target_document = json.loads(target_path.read_text(encoding="utf-8"))
        if not isinstance(target_document, dict):
            return None
        try:
            target_schema = (
                target_document if not fragment else resolve_json_pointer(target_document, f"#{fragment}")
            )
        except (KeyError, IndexError, TypeError, ValueError):
            return None
        return closed_schema_values(
            target_path, target_document, target_schema, next_seen, all_documents=all_documents
        )
    for combinator in ("oneOf", "anyOf"):
        branches = schema.get(combinator)
        if isinstance(branches, list) and branches:
            values: set[Any] = set()
            for branch in branches:
                branch_values = closed_schema_values(
                    schema_path, document, branch, set(seen or ()), all_documents=all_documents
                )
                if branch_values is None:
                    return None
                values.update(branch_values)
            return values
    for branch in schema.get("allOf") or []:
        branch_values = closed_schema_values(
            schema_path, document, branch, set(seen or ()), all_documents=all_documents
        )
        if branch_values is not None:
            return branch_values
    return None


def _is_iana_media_type_schema(
    schema_path: Path,
    document: Any,
    schema: Any,
    all_documents: dict[str, Any],
) -> bool:
    closed = closed_schema_values(schema_path, document, schema, all_documents=all_documents)
    if closed is not None:
        non_null = [v for v in closed if v is not None]
        return bool(non_null) and all(isinstance(v, str) and bool(MEDIA_TYPE.fullmatch(v)) for v in non_null)

    # Resolve patterns through local/cross-file $ref and allOf.
    raw_docs = {
        k.removeprefix("schemas/"): v
        for k, v in all_documents.items()
        if k.startswith("schemas/") and isinstance(v, dict)
    }
    fname = schema_path.name
    if fname not in raw_docs and isinstance(document, dict):
        raw_docs[fname] = document
    terminals = resolve_terminal_constraints(raw_docs, fname, schema)
    patterns = [val for kind, val in terminals if kind == "pattern"]
    if not patterns:
        return False
    for pat in patterns:
        try:
            if re.fullmatch(pat, "application/octet-stream") and not re.fullmatch(pat, "plain_token"):
                return True
        except re.error:
            continue
    return False


def _walk_classification_properties(
    document: Any, *, is_openapi: bool = False
) -> list[tuple[str, dict[str, Any], str, Any]]:
    """Yield (property_pointer, owner_node, field_name, field_schema) plus @mixed_axis rows."""
    rows: list[tuple[str, dict[str, Any], str, Any]] = []
    positions = (
        openapi_schema_positions(document)
        if is_openapi
        else enumerate_schema_nodes("schema", document, reference_document=document)
    )
    for owner_ptr, owner_node in positions:
        if not isinstance(owner_node, dict) or not isinstance(owner_node.get("properties"), dict):
            continue
        properties = owner_node["properties"]
        axes: dict[str, set[str]] = {}
        for field, field_schema in properties.items():
            if not isinstance(field, str):
                continue
            escaped = field.replace("~", "~0").replace("/", "~1")
            field_ptr = f"{owner_ptr}/properties/{escaped}"
            axis = classification_axis(field)
            if axis is not None:
                stem, axis_name = axis
                axes.setdefault(stem, set()).add(axis_name)
                rows.append((field_ptr, owner_node, field, field_schema))
        for stem, axis_names in axes.items():
            if len(axis_names) > 1:
                rows.append((f"{owner_ptr}/properties", owner_node, f"@mixed_axis:{stem}", sorted(axis_names)))
    return rows


def classification_discipline_declarative_errors(
    schema_documents: dict[str, Any],
    executable_registries: dict[str, Any],
    registry: dict[str, Any],
    *,
    verify_non_schema_contexts: bool = True,
) -> list[str]:
    errors: list[str] = []
    tier_rows = registry.get("ordered_tier_fields")
    class_rows = registry.get("closed_class_fields", [])
    external_rows = registry.get("external_type_fields", [])
    if not isinstance(tier_rows, list):
        errors.append("classification-field-registry.ordered_tier_fields must be an array")
        tier_rows = []
    if not isinstance(class_rows, list):
        errors.append("classification-field-registry.closed_class_fields must be an array")
        class_rows = []
    if not isinstance(external_rows, list):
        errors.append("classification-field-registry.external_type_fields must be an array")
        external_rows = []

    for index, row in enumerate(external_rows):
        if not isinstance(row, dict) or "schema_ref" in row:
            errors.append(
                f"external_type_fields[{index}]: schema_ref pointers are retired; declare x-arkret-external-literal-object inline on the schema node"
            )
            continue
        for req in ("doc_ref", "heading_anchor", "block_anchor", "json_pointer", "external_standard"):
            if not isinstance(row.get(req), str) or not row[req]:
                errors.append(f"external_type_fields[{index}].{req} must be a non-empty string")

    ordered_tiers: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(tier_rows):
        if not isinstance(row, dict) or not isinstance(row.get("field"), str):
            errors.append(f"ordered_tier_fields[{index}] must declare field")
            continue
        allowed = row.get("allowed_values")
        order = row.get("strict_order")
        if (
            not isinstance(allowed, list)
            or not allowed
            or not isinstance(order, list)
            or order != allowed
            or len(set(order)) != len(order)
            or not isinstance(row.get("comparison_semantics"), str)
            or not row["comparison_semantics"]
        ):
            errors.append(
                f"ordered_tier_fields[{index}] must declare one duplicate-free strict total order "
                "and comparison_semantics"
            )
        ordered_tiers[row["field"]] = row

    for schema_ref, document in schema_documents.items():
        if not isinstance(document, dict):
            continue
        is_openapi = schema_ref.endswith((".yaml", ".yml"))
        schema_path = ARTIFACTS / schema_ref
        for pointer, owner_node, field, field_schema in _walk_classification_properties(
            document, is_openapi=is_openapi
        ):
            if field.startswith("@mixed_axis:"):
                errors.append(
                    f"NC-CLASSIFICATION-001 {schema_ref}#{pointer} mixes classification axes for stem "
                    f"{field.split(':', 1)[1]!r}: {field_schema}"
                )
                continue
            if nc_classification_double_axis(field):
                errors.append(
                    f"NC-CLASSIFICATION-001 {schema_ref}#{pointer}: double classification suffix `{field}`"
                )
                continue
            axis = classification_axis(field)
            if axis is None:
                continue
            _, axis_name = axis
            external_names = external_literal_property_names(owner_node)

            if axis_name == "type":
                if field in external_names:
                    # Verify DID Core Service profile extension authority when registered_literal is used.
                    ownership = (
                        field_schema.get("x-arkret-value-ownership")
                        if isinstance(field_schema, dict)
                        else None
                    )
                    if isinstance(ownership, dict) and ownership.get("class") == "registered_literal":
                        expected_auth = "../registry/contract-registry.json#/did_document_contract_registry/arkret_service_types/0/type"
                        if ownership.get("authority") != expected_auth or field_schema.get("const") != "ArkretService":
                            errors.append(
                                f"NC-CLASSIFICATION-001 {schema_ref}#{pointer}: external type profile extension must match canonical DID service authority"
                            )
                    continue
                if field in {"media_type", "content_type"} and _is_iana_media_type_schema(
                    schema_path, document, field_schema, schema_documents
                ):
                    continue
                errors.append(
                    f"NC-CLASSIFICATION-001 {schema_ref}#{pointer} uses type axis without an exact external-standard entry (declare x-arkret-external-literal-object or IANA media_type/content_type terminal)"
                )
            elif axis_name in {"class", "mode", "role"}:
                if field in external_names:
                    continue
                values = closed_schema_values(
                    schema_path, document, field_schema, all_documents=schema_documents
                )
                if values is None and not is_openapi:
                    base_prop = _enclosing_base_property(document, pointer, field)
                    if base_prop is not None:
                        values = closed_schema_values(
                            schema_path, document, base_prop, all_documents=schema_documents
                        )
                if values is None:
                    errors.append(
                        f"NC-CLASSIFICATION-001 {schema_ref}#{pointer} uses {axis_name} axis without a finite closed value set"
                    )
            elif axis_name == "tier":
                tier = ordered_tiers.get(field)
                if tier is None:
                    errors.append(
                        f"NC-CLASSIFICATION-001 {schema_ref}#{pointer} uses tier axis without strict-order metadata"
                    )
                else:
                    values = closed_schema_values(
                        schema_path, document, field_schema, all_documents=schema_documents
                    )
                    if values is None:
                        base_prop = _enclosing_base_property(document, pointer, field)
                        if base_prop is not None:
                            values = closed_schema_values(
                                schema_path, document, base_prop, all_documents=schema_documents
                            )
                    if values is None or not (values <= set(tier["allowed_values"])):
                        errors.append(
                            f"NC-CLASSIFICATION-001 {schema_ref}#{pointer} tier values do not match strict-order metadata"
                        )

    if verify_non_schema_contexts:
        for index, row in enumerate(class_rows):
            if not isinstance(row, dict) or not isinstance(row.get("context"), str):
                errors.append(f"closed_class_fields[{index}] must declare context")
                continue
            context = row["context"]
            if context.startswith("schemas/"):
                errors.append(
                    f"closed_class_fields[{index}]: schema pointer {context!r} is retired; schema *_class fields are checked directly from their closed enum/const assertions"
                )
                continue
            artifact_ref, _, fragment = context.partition("#")
            artifact_path = ARTIFACTS / artifact_ref
            if not artifact_path.is_file():
                errors.append(f"{context} references missing artifact {artifact_ref}")
                continue
            doc = json.loads(artifact_path.read_text(encoding="utf-8"))
            nodes: list[Any] = [doc]
            for segment in [part for part in fragment.split("/") if part]:
                segment = segment.replace("~1", "/").replace("~0", "~")
                following: list[Any] = []
                for cur in nodes:
                    if segment == "*":
                        if isinstance(cur, list):
                            following.extend(cur)
                        elif isinstance(cur, dict):
                            following.extend(cur.values())
                    elif isinstance(cur, list) and re.fullmatch(r"0|[1-9][0-9]*", segment):
                        if int(segment) < len(cur):
                            following.append(cur[int(segment)])
                    elif isinstance(cur, dict) and segment in cur:
                        following.append(cur[segment])
                if not following:
                    errors.append(f"{context} does not resolve at segment {segment!r}")
                    nodes = []
                    break
                nodes = following
            allowed = set(row.get("allowed_values", []))
            for leaf in nodes:
                observed_vals = set(leaf) if isinstance(leaf, list) else {leaf}
                if not (observed_vals <= allowed):
                    errors.append(f"{context} contains value outside allowed_values: {sorted(observed_vals - allowed, key=str)}")

    def walk_executable(value: Any, ref: str) -> None:
        if isinstance(value, dict):
            if value.get("kind") == "select":
                selector = value.get("selector")
                tail = selector.rsplit(".", 1)[-1] if isinstance(selector, str) else ""
                if tail != "kind" and not tail.endswith(("_kind", "_kinds")):
                    errors.append(f"{ref}.selector must end in kind/_kind/_kinds, got {selector!r}")
            if "type" in value:
                errors.append(
                    f"{ref}.type is an Arkret executable mini-schema/DSL field; use kind or value_shape"
                )
            for key, child in value.items():
                walk_executable(child, f"{ref}/{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk_executable(child, f"{ref}/{index}")

    for registry_ref, document in executable_registries.items():
        walk_executable(document, registry_ref)
    return errors


def nc_classification_double_axis(candidate: str) -> bool:
    return bool(re.search(r"_(?:kind|type|class|tier|mode|role)_(?:kind|type|class|tier|mode|role)\Z", candidate))


def check_classification_discipline_declarative(
    lint: Lint | None = None,
    *,
    schema_documents: dict[str, Any] | None = None,
) -> list[str]:
    """Declarative NC-CLASSIFICATION-001 gate with 0 off-schema JSON Pointer allowlists."""
    if lint is not None:
        lint._ran_classification_discipline_declarative = True
    helper_lint = lint if lint is not None else Lint()
    registry = load_json(helper_lint, CLASSIFICATION_FIELD_REGISTRY_PATH)
    if not isinstance(registry, dict):
        return list(helper_lint.errors)

    if schema_documents is None:
        docs: dict[str, Any] = {
            f"schemas/{path.name}": load_json(helper_lint, path)
            for path in sorted(SCHEMA_DIR.glob("*.json"))
        }
        openapi_doc = load_yaml(helper_lint, OPENAPI_PATH)
        if isinstance(openapi_doc, dict):
            docs[OPENAPI_PATH.relative_to(ARTIFACTS).as_posix()] = openapi_doc
    else:
        docs = schema_documents

    contract = load_json(helper_lint, ARTIFACTS / "registry/contract-registry.json") or {}
    executable = {
        "registry/contract-registry.json#event_kind_registry": contract.get("event_kind_registry", {})
    }
    errors = classification_discipline_declarative_errors(
        docs,
        executable,
        registry,
        verify_non_schema_contexts=(schema_documents is None),
    )

    probes = [
        (
            {"schemas/probe.schema.json": {"properties": {}}},
            {"probe": {"kind": "select", "selector": "payload.share_class"}},
            "selector must end",
        ),
        (
            {"schemas/probe.schema.json": {"properties": {"output_class": {"type": "string"}}}},
            {},
            "finite closed value set",
        ),
        (
            {"schemas/probe.schema.json": {"properties": {"execution_mode": {"type": "string"}}}},
            {},
            "finite closed value set",
        ),
        (
            {"schemas/probe.schema.json": {"properties": {"actor_role": {"type": "string"}}}},
            {},
            "finite closed value set",
        ),
        (
            {"schemas/probe.schema.json": {"properties": {"policy_type": {"enum": ["a", "b"]}}}},
            {},
            "exact external-standard entry",
        ),
        (
            {"schemas/probe.schema.json": {"properties": {"priority_tier": {"enum": ["low", "high"]}}}},
            {},
            "strict-order metadata",
        ),
    ]
    for probe_schemas, probe_exec, expected in probes:
        probe_errors = classification_discipline_declarative_errors(
            probe_schemas, probe_exec, registry, verify_non_schema_contexts=False
        )
        if not any(expected in err for err in probe_errors):
            errors.append(f"classification declarative probe did not reject {expected!r}")

    if lint is not None:
        for err in errors:
            lint.fail(CLASSIFICATION_FIELD_REGISTRY_PATH, err)
    return errors


# --------------------------------------------------------------------------
# Consolidated NC-* predicate checker (check_naming_predicates)
# --------------------------------------------------------------------------


def _is_wire_guard_file(path: Path) -> bool:
    return path.name in WIRE_GUARD_FILES


def check_naming_predicates(lint: Lint) -> None:
    """Enforce mechanically decidable NC-* predicates with 0 exact_path_exceptions."""
    rules_data = load_json(lint, NAMING_RULES_PATH)
    if not isinstance(rules_data, dict):
        return
    if rules_data.get("canonical_lexeme_registry") != "tools/data/naming/canonical-lexeme-registry.json":
        lint.fail(NAMING_RULES_PATH, "NC-LEXEME-001 must point to the canonical lexeme registry")
    rules = rules_data.get("rules")
    if not isinstance(rules, list):
        lint.fail(NAMING_RULES_PATH, "rules must be an array")
        return
    rule_ids = [row.get("rule_id") for row in rules if isinstance(row, dict)]
    if len(rule_ids) != len(set(rule_ids)) or any(not isinstance(item, str) for item in rule_ids):
        lint.fail(NAMING_RULES_PATH, "rule_id values must be unique non-empty strings")

    for row in rules:
        if not isinstance(row, dict):
            lint.fail(NAMING_RULES_PATH, "every naming rule must be an object")
            continue
        if row.get("exact_path_exceptions", []) != []:
            lint.fail(
                NAMING_RULES_PATH,
                f"{row.get('rule_id')} carries retired exact_path_exceptions; declare inline x-arkret-* metadata on the owning schema node",
            )
        for exception in row.get("exceptions", []):
            if not isinstance(exception, dict) or not all(
                exception.get(field) for field in ("id", "basis", "reason", "anchor")
            ):
                lint.fail(NAMING_RULES_PATH, f"{row.get('rule_id')} has an incomplete exception")
                continue
            if exception.get("basis") == "external_literal" and not exception.get("external_anchor"):
                lint.fail(
                    NAMING_RULES_PATH,
                    f"{row.get('rule_id')} external_literal exception lacks external_anchor",
                )
            anchor = exception.get("anchor")
            if isinstance(anchor, str) and not (ROOT / anchor).exists():
                lint.fail(
                    NAMING_RULES_PATH,
                    f"{row.get('rule_id')} exception `{exception.get('id')}` anchors a path "
                    f"that no longer exists: {anchor}",
                )

    lexeme_registry = load_json(lint, CANONICAL_LEXEME_REGISTRY_PATH)
    forbidden_lexemes: set[str] = set()
    lexeme_qualified_external_forms: set[str] = set()
    lexeme_non_contract_exceptions: set[tuple[str, str, str]] = set()
    matched_lexeme_non_contract_exceptions: set[tuple[str, str, str]] = set()
    if isinstance(lexeme_registry, dict):
        structural = lexeme_registry.get("registered_structural_vocabulary")
        if not isinstance(structural, list) or not structural:
            lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, "registered_structural_vocabulary must be a non-empty array")
        else:
            structural_tokens: set[str] = set()
            structural_roles = {
                "identifier_carrier_word",
                "reference_carrier_word",
                "numeric_lower_bound_word",
                "numeric_upper_bound_word",
                "character_count_suffix",
                "integer_duration_unit_suffix",
                "integer_memory_unit_suffix",
                "exact_property",
                "exact_scalar",
            }
            for index, row in enumerate(structural):
                where = f"registered_structural_vocabulary[{index}]"
                if not isinstance(row, dict) or set(row) != {"token", "meaning", "grammar_role", "anchor"}:
                    lint.fail(
                        CANONICAL_LEXEME_REGISTRY_PATH,
                        f"{where} must declare only token, meaning, grammar_role and anchor",
                    )
                    continue
                token, role, anchor = row["token"], row["grammar_role"], row["anchor"]
                if not all(isinstance(row[key], str) and row[key] for key in row):
                    lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, f"{where} members must be non-empty strings")
                    continue
                if token in structural_tokens or role not in structural_roles:
                    lint.fail(
                        CANONICAL_LEXEME_REGISTRY_PATH,
                        f"{where} duplicates a token or uses an unknown grammar role",
                    )
                structural_tokens.add(token)
                target_file, separator, fragment = anchor.partition("#")
                target_path = ROOT / target_file
                if not separator or not fragment or not target_file.startswith("spec/v1/") or not target_path.is_file():
                    lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, f"{where} needs an exact, existing v1 contract anchor")
                    continue
                if target_path.suffix == ".json":
                    target = load_json(lint, target_path)
                    try:
                        resolved = resolve_json_pointer(target, "#" + fragment)
                        if role == "exact_scalar" and resolved != token:
                            raise ValueError("literal differs from registered token")
                        if role == "exact_property" and (
                            fragment.rsplit("/", 1)[-1].replace("~1", "/").replace("~0", "~") != token
                            or not isinstance(resolved, dict)
                        ):
                            raise ValueError("property differs from registered token")
                    except (KeyError, IndexError, TypeError, ValueError) as error:
                        lint.fail(
                            CANONICAL_LEXEME_REGISTRY_PATH,
                            f"{where} has a stale or mismatched authority: {error}",
                        )
                elif target_path.suffix == ".md":
                    headings = {
                        markdown_heading_slug(match.group(2))
                        for line in target_path.read_text(encoding="utf-8").splitlines()
                        if (match := HEADING_RE.match(line))
                    }
                    if fragment not in headings or role in {"exact_scalar", "exact_property"}:
                        lint.fail(
                            CANONICAL_LEXEME_REGISTRY_PATH,
                            f"{where} has a stale heading or requires an exact JSON authority",
                        )
                else:
                    lint.fail(
                        CANONICAL_LEXEME_REGISTRY_PATH,
                        f"{where} authority must be a normative Markdown section or canonical JSON node",
                    )
        terms = lexeme_registry.get("canonical_terms")
        if not isinstance(terms, list) or not terms:
            lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, "canonical_terms must be a non-empty array")
        else:
            canonical_words: set[str] = set()
            for index, term in enumerate(terms):
                where = f"canonical_terms[{index}]"
                if not isinstance(term, dict):
                    lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, f"{where} must be an object")
                    continue
                canonical = term.get("canonical")
                aliases = term.get("forbidden_aliases")
                if not isinstance(canonical, str) or not SNAKE_CASE_RE.fullmatch(canonical):
                    lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, f"{where}.canonical must be snake_case")
                    continue
                if canonical in canonical_words:
                    lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, f"{where} duplicates `{canonical}`")
                canonical_words.add(canonical)
                if not isinstance(aliases, list) or not aliases:
                    lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, f"{where}.forbidden_aliases must be non-empty")
                    continue
                for alias in aliases:
                    if not isinstance(alias, str) or not SNAKE_CASE_RE.fullmatch(alias):
                        lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, f"{where} has invalid alias `{alias}`")
                        continue
                    if alias == canonical or alias in forbidden_lexemes:
                        lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, f"{where} duplicates alias `{alias}`")
                    forbidden_lexemes.add(alias)
                qualified_forms = term.get("qualified_external_forms", [])
                if not isinstance(qualified_forms, list):
                    lint.fail(
                        CANONICAL_LEXEME_REGISTRY_PATH,
                        f"{where}.qualified_external_forms must be an array",
                    )
                else:
                    for form_index, form in enumerate(qualified_forms):
                        if not isinstance(form, dict) or not all(
                            isinstance(form.get(field), str) and form.get(field)
                            for field in ("name", "boundary", "reason", "external_anchor")
                        ):
                            lint.fail(
                                CANONICAL_LEXEME_REGISTRY_PATH,
                                f"{where}.qualified_external_forms[{form_index}] is incomplete",
                            )
                            continue
                        lexeme_qualified_external_forms.add(form["name"])
        exception_rows = lexeme_registry.get("exact_non_contract_exceptions")
        if not isinstance(exception_rows, list):
            lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, "exact_non_contract_exceptions must be an array")
        else:
            for index, exception in enumerate(exception_rows):
                where = f"exact_non_contract_exceptions[{index}]"
                if not isinstance(exception, dict) or not all(
                    isinstance(exception.get(field), str) and exception.get(field)
                    for field in ("file", "json_path", "name", "basis", "reason", "external_anchor")
                ):
                    lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, f"{where} is incomplete")
                    continue
                file_name = exception["file"]
                if not (ROOT / file_name).exists():
                    lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, f"{where} names a missing file")
                key = (file_name, exception["json_path"], exception["name"])
                if key in lexeme_non_contract_exceptions:
                    lint.fail(CANONICAL_LEXEME_REGISTRY_PATH, f"{where} duplicates an exception")
                lexeme_non_contract_exceptions.add(key)

    if forbidden_lexemes != set(DEFAULT_FORBIDDEN_LEXEMES):
        lint.fail(
            CANONICAL_LEXEME_REGISTRY_PATH,
            "canonical forbidden aliases disagree with the executable predicate table: "
            f"registry={sorted(forbidden_lexemes)}, predicate={sorted(DEFAULT_FORBIDDEN_LEXEMES)}",
        )

    error_registry = load_json(lint, ARTIFACTS / "registry" / "error-code-registry.json")
    if isinstance(error_registry, dict):
        lexeme_qualified_external_forms.update(
            row["type_uri"]
            for row in error_registry.get("codes", [])
            if isinstance(row, dict) and isinstance(row.get("type_uri"), str)
        )

    dto_schema_path = ARTIFACTS / "schemas" / "service-operation-dtos.schema.json"
    dto_schema = load_json(lint, dto_schema_path)
    if isinstance(dto_schema, dict) and isinstance(dto_schema.get("$defs"), dict):
        for type_name in dto_schema["$defs"]:
            if UNFOLDED_PASCAL_ACRONYM_RE.search(type_name):
                lint.fail(
                    dto_schema_path,
                    f"NC-TYPE-001 type name must fold acronym segments as ordinary PascalCase words: {type_name}",
                )

    openapi = load_yaml(lint, OPENAPI_PATH)
    if isinstance(openapi, dict):
        components = openapi.get("components")
        schemas = components.get("schemas") if isinstance(components, dict) else None
        if isinstance(schemas, dict):
            for type_name in schemas:
                if UNFOLDED_PASCAL_ACRONYM_RE.search(type_name):
                    lint.fail(
                        OPENAPI_PATH,
                        f"NC-TYPE-001 component name must fold acronym segments as ordinary PascalCase words: {type_name}",
                    )

    if not getattr(lint, "_ran_evidence_material_annotations", False):
        check_evidence_material_annotations(lint)

    rejected_wrapper_words = tuple(rules_data.get("rejected_wrapper_words", ()))
    if not rejected_wrapper_words:
        lint.fail(NAMING_RULES_PATH, "NC-TYPE-001 needs a registered rejected_wrapper_words list")
    elif tuple(DEFAULT_REJECTED_WRAPPER_WORDS) != rejected_wrapper_words:
        lint.fail(
            NAMING_RULES_PATH,
            "rejected_wrapper_words must match the predicate table used by the registered cases",
        )

    schema_paths = sorted(SCHEMA_DIR.glob("*.json"))
    schema_documents = _schema_documents(lint)

    def resolve_shape_ref(current_file: str, ref: str) -> tuple[str, Any] | None:
        target, separator, fragment = ref.partition("#")
        target_file = current_file if not target else Path(target).name
        target_document = schema_documents.get(target_file)
        if target_document is None:
            return None
        pointer = f"#{fragment}" if separator else ""
        try:
            return target_file, (
                target_document if not pointer else resolve_json_pointer(target_document, pointer)
            )
        except (KeyError, TypeError, ValueError):
            return None

    reached_names: set[str] = set()
    reached_paths: set[tuple[str, str, str]] = set()
    expected_names: set[str] = set()
    expected_paths: set[tuple[str, str, str]] = set()

    operation_dto_pointers: set[tuple[str, str]] = set()
    op_reg_doc = load_json(lint, ARTIFACTS / "registry" / "operation-registry.json")
    if isinstance(op_reg_doc, dict):
        for op_row in op_reg_doc.get("operations", []):
            if not isinstance(op_row, dict):
                continue
            for ref_key in ("request_schema_ref", "response_schema_ref"):
                ref_val = op_row.get(ref_key)
                if isinstance(ref_val, str) and ref_val:
                    ref_file, _, ref_frag = ref_val.partition("#")
                    operation_dto_pointers.add((Path(ref_file).name, ref_frag or ""))

    for schema_path in schema_paths:
        independent = load_json(lint, schema_path)
        if independent is None:
            continue
        file_name = schema_path.name
        # The independent walk must see files even if the index missed them.
        expected = naive_property_occurrences(independent)
        if file_name not in schema_documents:
            lint.fail(schema_path, "schema missing from naming index")
            continue
        schema_data = schema_documents[file_name]
        expected_names.update(name for _, name in expected)
        expected_paths.update((file_name, pointer, name) for pointer, name in expected)
        positions = schema_file(schema_documents, file_name)
        is_dto_mirror = file_name == "service-operation-dtos.schema.json"
        external_by_owner = {
            owner.pointer: external_literal_property_names(owner.node)
            for owner in positions.owners
        }

        for occurrence in positions.properties:
            name = occurrence.name
            pointer = occurrence.pointer
            shape = occurrence.shape
            reached_names.add(name)
            reached_paths.add((file_name, pointer, name))

            owner_ptr = pointer.rsplit("/properties/", 1)[0]
            is_external = name in external_by_owner.get(owner_ptr, ())

            if signer_key_alias(name) and not is_external:
                lint.fail(schema_path, f"NC-SIGNER-001 {pointer}: use verification_method for the signing key")
            shape_is = shape if isinstance(shape, dict) else {}
            if not is_external and schema_shape_has_type(file_name, shape, "boolean", resolve_shape_ref) and nc_bool_001(name):
                lint.fail(schema_path, f"{pointer} violates NC-BOOL-001 (`{name}`)")
            if not is_external and nc_hash_001(name):
                lint.fail(schema_path, f"{pointer} violates NC-HASH-001 (`{name}`)")
            if not is_external and nc_count_001(name):
                lint.fail(schema_path, f"{pointer} violates NC-COUNT-001 (`{name}`)")
            if not is_external and nc_code_001(name):
                lint.fail(schema_path, f"{pointer} violates NC-CODE-001 (`{name}`)")
            if not is_external and schema_shape_has_type(file_name, shape, "array", resolve_shape_ref) and nc_set_001(name):
                lint.fail(schema_path, f"{pointer} violates NC-SET-001 (`{name}`)")
            if not is_external and nc_evidence_001(name):
                lint.fail(schema_path, f"{pointer} violates NC-EVIDENCE-001 (`{name}`)")
            if not is_external and nc_lexeme_001(name):
                lint.fail(schema_path, f"{pointer} violates NC-LEXEME-001 (`{name}`)")
            if name == "stage" and isinstance(shape_is.get("enum"), list):
                if set(shape_is["enum"]) != STAGE_VALUES:
                    lint.fail(schema_path, f"{pointer} reuses reserved stage outside the 8-value axis")

        for type_name in positions.types:
            def_node = resolve_json_pointer(schema_data, "#" + type_name.pointer)
            declared_role = def_node.get("x-arkret-name-role") if isinstance(def_node, dict) else None
            normalized_type_snake = _to_snake(type_name.name) if type_name.name[:1].isupper() else type_name.name
            is_operation_dto = (
                is_dto_mirror
                or (file_name, type_name.pointer) in operation_dto_pointers
                or _is_http_operation_dto_name(normalized_type_snake)
            )
            if is_dto_mirror:
                wrapper_word = unregistered_wrapper_word(type_name.name, rejected_wrapper_words)
                if declared_role == "domain_value":
                    lint.fail(
                        schema_path,
                        f"{type_name.pointer} violates NC-TYPE-001 (`{type_name.name}`: domain_value is forbidden on HTTP operation DTO definitions)",
                    )
                violates = (
                    not PASCAL_CASE_RE.fullmatch(type_name.name)
                    or stacked_wrapper_words(type_name.name) is not None
                    or wrapper_word is not None
                )
            else:
                snake_tail = unregistered_snake_wrapper_word(type_name.name, rejected_wrapper_words)
                if declared_role == "domain_value":
                    if is_operation_dto:
                        lint.fail(
                            schema_path,
                            f"{type_name.pointer} violates NC-TYPE-001 (`{type_name.name}`: domain_value is forbidden on HTTP operation request/response/page DTOs)",
                        )
                    elif snake_tail is None or snake_tail in {"result", "row"}:
                        lint.fail(
                            schema_path,
                            f"{type_name.pointer} violates NC-TYPE-001 (`{type_name.name}`: redundant or invalid x-arkret-name-role=domain_value without a restricted wrapper suffix)",
                        )
                violates = not SNAKE_CASE_RE.fullmatch(type_name.name) or (
                    snake_tail is not None
                    and not (
                        declared_role == "domain_value"
                        and not is_operation_dto
                        and snake_tail not in {"result", "row"}
                    )
                )
            if violates:
                lint.fail(schema_path, f"{type_name.pointer} violates NC-TYPE-001 (`{type_name.name}`)")
            if nc_hash_001(type_name.name):
                lint.fail(schema_path, f"{type_name.pointer} violates NC-HASH-001 (`{type_name.name}`)")
            if nc_lexeme_001(type_name.name):
                lint.fail(schema_path, f"{type_name.pointer} violates NC-LEXEME-001 (`{type_name.name}`)")

        for enum_occurrence in positions.enums:
            for value in enum_occurrence.values:
                if isinstance(value, str) and value in FORBIDDEN_SYMBOLIC_LITERALS:
                    lint.fail(
                        schema_path,
                        f"{enum_occurrence.pointer} contains non-snake Arkret symbol `{value}`",
                    )
                if isinstance(value, str) and nc_lexeme_001(value):
                    lint.fail(
                        schema_path,
                        f"{enum_occurrence.pointer} violates NC-LEXEME-001 (`{value}`)",
                    )

    missing_names = sorted(expected_names - reached_names)
    if missing_names:
        lint.fail(
            NAMING_RULES_PATH,
            f"naming walker missed {len(missing_names)} distinct property names, e.g. {missing_names[:5]}",
        )
    missing_paths = sorted(expected_paths - reached_paths)
    unexpected_paths = sorted(reached_paths - expected_paths)
    if missing_paths or unexpected_paths:
        lint.fail(
            NAMING_RULES_PATH,
            "naming walker occurrence paths disagree with the independent walk: "
            f"missing={missing_paths[:5]}, unexpected={unexpected_paths[:5]}",
        )

    filename_surface = set(raw_artifact_files())
    filename_surface.update(path for path in ARTIFACTS.rglob("*") if path.is_file())
    for artifact_path in sorted(filename_surface):
        if artifact_path == ARTIFACTS / "README.md":
            continue
        if nc_artifact_001(artifact_path.name):
            lint.fail(artifact_path, "artifact filename violates NC-ARTIFACT-001 kebab-case rule")

    component_schemas = {}
    if isinstance(openapi, dict):
        components_node = openapi.get("components")
        if isinstance(components_node, dict) and isinstance(components_node.get("schemas"), dict):
            component_schemas = components_node["schemas"]
    for component in component_schemas:
        if not isinstance(component, str):
            continue
        if nc_hash_001(component):
            lint.fail(OPENAPI_PATH, f"/components/schemas/{component} violates NC-HASH-001 (`{component}`)")
        if (
            stacked_wrapper_words(component) is not None
            or unregistered_wrapper_word(component, rejected_wrapper_words) is not None
        ):
            lint.fail(OPENAPI_PATH, f"/components/schemas/{component} violates NC-TYPE-001 (`{component}`)")
        if nc_lexeme_001(component):
            lint.fail(OPENAPI_PATH, f"/components/schemas/{component} violates NC-LEXEME-001 (`{component}`)")

    if isinstance(openapi, dict):
        for route, methods in openapi.get("paths", {}).items():
            if not isinstance(methods, dict):
                continue
            for method, operation in methods.items():
                if not isinstance(operation, dict):
                    continue
                body = operation.get("requestBody", {})
                for media, content in body.get("content", {}).items():
                    reference = content.get("schema", {}).get("$ref", "")
                    candidate = reference.rsplit("/", 1)[-1]
                    shape = (
                        component_schemas.get(candidate, {})
                        if reference.startswith("#/components/schemas/")
                        else {"$ref": reference}
                    )
                    current_file = OPENAPI_PATH.name
                    visited = set()
                    while isinstance(shape, dict) and "$ref" in shape:
                        edge = (current_file, shape["$ref"])
                        if edge in visited:
                            break
                        visited.add(edge)
                        resolved = resolve_shape_ref(*edge)
                        if resolved is None:
                            break
                        current_file, shape = resolved
                    domain_object = isinstance(shape, dict) and shape.get("x-arkret-domain-object") is True
                    if request_wrapper_violation(candidate, domain_object=domain_object):
                        lint.fail(
                            OPENAPI_PATH,
                            f"{method.upper()} {route} {media} request type `{candidate}` violates NC-TYPE-001: HTTP wrapper must end in RequestBody",
                        )

    case_rule_ids: set[str] = set()
    for case_field, expected_reject in (("negative_cases", True), ("positive_cases", False)):
        cases = rules_data.get(case_field, [])
        if not isinstance(cases, list):
            lint.fail(NAMING_RULES_PATH, f"{case_field} must be an array")
            continue
        for case in cases:
            if not isinstance(case, dict):
                lint.fail(NAMING_RULES_PATH, f"{case_field} entries must be objects")
                continue
            rule_id = case.get("rule_id")
            candidate = case.get("candidate")
            expected = case.get("expected")
            predicate = PREDICATES.get(rule_id) if isinstance(rule_id, str) else None
            if predicate is None:
                lint.fail(NAMING_RULES_PATH, f"{case_field} references unknown rule `{rule_id}`")
                continue
            if not isinstance(candidate, str) or expected not in {"reject", "accept"}:
                lint.fail(NAMING_RULES_PATH, f"{rule_id} {case_field} entry is malformed")
                continue
            if (expected == "reject") is not expected_reject:
                lint.fail(
                    NAMING_RULES_PATH,
                    f"{rule_id} case `{candidate}` is filed under {case_field} but expects {expected}",
                )
                continue
            if predicate(candidate) is not (expected == "reject"):
                lint.fail(
                    NAMING_RULES_PATH,
                    f"{rule_id} predicate disagrees with registered case `{candidate}` (expected {expected})",
                )
            case_rule_ids.add(rule_id)

    required_case_ids = set(PREDICATES)
    if case_rule_ids != required_case_ids:
        lint.fail(
            NAMING_RULES_PATH,
            "every predicate needs executed cases: missing="
            f"{sorted(required_case_ids - case_rule_ids)}, "
            f"unknown={sorted(case_rule_ids - required_case_ids)}",
        )

    for row in rules:
        if not isinstance(row, dict):
            continue
        rule_id = row.get("rule_id")
        enforcement = row.get("enforcement")
        if enforcement not in {"predicate", "registry", "predicate+registry"}:
            lint.fail(
                NAMING_RULES_PATH,
                f"{rule_id} must declare enforcement as predicate, registry or predicate+registry",
            )

    # The exception match is path-specific. Only cache the pure spelling test.
    invalid_lexeme = functools.lru_cache(maxsize=8192)(nc_lexeme_001)

    def check_key(path: Path, relative_path: str, where: str, key: str | None) -> None:
        if not key:
            return
        exception_key = (relative_path, where, key)
        if exception_key in lexeme_non_contract_exceptions:
            matched_lexeme_non_contract_exceptions.add(exception_key)
            return
        if re.fullmatch(r"(?!ak\.)[a-z0-9-]+(?:\.[a-z0-9_-]+){2,}", key):
            return
        replacement = None
        if key.endswith("_valid_until"):
            replacement = key.removesuffix("_valid_until") + "_expires_at"
        elif key.endswith("_not_after"):
            replacement = key.removesuffix("_not_after") + "_expires_at"
        elif key.endswith("_valid_from"):
            replacement = key.removesuffix("_valid_from") + "_not_before"
        if replacement:
            lint.fail(
                path,
                f"{where} violates the time naming convention for `{key}`; use `{replacement}`",
            )
            return
        if invalid_lexeme(key):
            lint.fail(path, f"{where} violates NC-LEXEME-001 (`{key}`)")
            return
        if key != "station_did" and (key == "service_did" or "_service_did" in key):
            lint.fail(
                path,
                f"{where} uses an invalid service identity field `{key}`; "
                f"use `{key.replace('service_did', 'service_id')}`",
            )

    name_value_fields = {
        "actor_kind",
        "claim_kind",
        "event_kind",
        "kind",
        "operation",
        "profile",
        "schema",
        "type",
    }

    def check_json_value(path: Path, data: Any, where: str = "$") -> None:
        relative_path = path.resolve().relative_to(ROOT.resolve()).as_posix()
        for json_path, value, key in walk_json(data, where):
            check_key(path, relative_path, json_path, key)
            if not isinstance(value, str):
                continue
            if value in lexeme_qualified_external_forms:
                continue
            if re.fullmatch(r"(?!ak\.)[a-z0-9-]+(?:\.[a-z0-9_-]+){2,}", value):
                continue
            if path == CANONICAL_LEXEME_REGISTRY_PATH and ".forbidden_aliases[" in json_path:
                continue
            is_contract_name = (
                key in name_value_fields
                or value.startswith("ak.")
                or value.startswith("arkret_")
            )
            if is_contract_name and invalid_lexeme(value):
                lint.fail(path, f"{json_path} violates NC-LEXEME-001 (`{value}`)")

    json_paths = [p for p in all_json_files() if not _is_wire_guard_file(p)]
    for path in json_paths:
        data = load_json(lint, path)
        if data is not None:
            if path.parent == ARTIFACTS / "registry":
                for error in registry_metadata_key_errors(path.name, data):
                    lint.fail(path, f"NC-METADATA-001 {error}")
            check_json_value(path, data)

    for path in markdown_files():
        text = read_text(path)
        for match in JSON_FENCE_RE.finditer(text):
            try:
                data = parse_json_text(match.group("body"))
            except Exception:
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            check_json_value(path, data, f"json block line {line_no}")

    stale_lexeme_exceptions = sorted(
        lexeme_non_contract_exceptions - matched_lexeme_non_contract_exceptions
    )
    if stale_lexeme_exceptions:
        lint.fail(
            CANONICAL_LEXEME_REGISTRY_PATH,
            f"exact_non_contract_exceptions no longer match a violation: {stale_lexeme_exceptions}",
        )
