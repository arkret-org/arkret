"""Prohibit redundant local projections and check their sources in each branch."""

from __future__ import annotations

from .core import (
    ARTIFACTS,
    ROOT,
    Any,
    Lint,
    Path,
    load_json,
    markdown_section_body,
    re,
    read_text,
)
from .schema_members import (
    _ref_target,
    load_schema_documents,
    walk_pointer,
)
from .schemas import CONTENT_ADDRESSED_REF_MIRROR_REMOVALS

LOCK_PATH = ROOT / "tools" / "data" / "naming" / "local-derivations.json"

ROW_KEYS = ("rule_id", "ruling", "schema", "path", "forbidden", "authoritative_source", "derivation", "spec_anchor")

SOURCE_KEYS = frozenset({"schema", "path", "field", "presence_only", "when"})

LOCK_ID_RE = re.compile(r"^ak\.naming\.local_derivation\.[a-z0-9_]+\.v1$")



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


def load_derived_wire_field_removals(
    lint: Lint, lock_path: Path = LOCK_PATH
) -> list[dict[str, Any]]:
    """Validate the lock file's shape and return its structurally sound rows.

    `lock_path` is injectable so each row rule can be exercised on a synthetic
    lock: a negative case cannot be written by corrupting the shipped one.
    """

    data = load_json(lint, lock_path)
    if not isinstance(data, dict):
        return []
    rules = data.get("registry_rules")
    if not isinstance(rules, dict):
        lint.fail(lock_path, "registry_rules must be an object")
        rules = {}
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
        ruling = row["ruling"]
        if not isinstance(ruling, str) or not ruling.strip() or "/" in ruling or "\\" in ruling:
            lint.fail(lock_path, f"{label}.ruling must be a short adjudication label, never a repository path")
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
            lint.fail(lock_path, f"{label}.derivation must state the recomputation in the words of the ruling")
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


# Positive facts need a grounded declaration. Negative facts propagate from any
# branch. A recursive edge alone cannot prove a source or hide a prohibition.
DECLARED, REQUIRED, MENTIONED, BLOCKED = 1, 2, 4, 8


def _condition(docs, name, condition, context):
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
            if isinstance(predicate, dict) and isinstance(context[key], dict) and "exclude" in context[key]:
                return False if predicate.get("const") in context[key]["exclude"] else None
            if isinstance(predicate, dict) and set(predicate) == {"const"}:
                return context[key] == predicate["const"]
            if isinstance(predicate, dict) and set(predicate) == {"enum"}:
                return context[key] in predicate["enum"]
    return None


def _member_facts(docs, file_name, node, field, context=None):
    graph = {}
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
        if (props.get(field) is False or props.get(field) == {"not": {}}
                or obj.get("not") == {"required": [field]}
                or (isinstance(obj.get("not"), dict)
                    and {"required": [field]} in obj["not"].get("anyOf", []))
                or (obj.get("additionalProperties") is False and field not in props)):
            bits |= BLOCKED

        def edge(doc, value):
            pending.append((doc, value))
            return doc, id(value)

        conjuncts = [edge(name, value) for value in obj.get("allOf", [])]
        if "$ref" in obj:
            doc, _, target = _ref_target(docs, name, obj["$ref"])
            conjuncts.append(edge(doc, target))
        groups = [[edge(name, value) for value in obj[k]]
                  for k in ("oneOf", "anyOf") if k in obj]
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
    """Every locked deletion stays deleted and keeps the member it is recomputed from."""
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
                "retarget the row to where the carrier moved or retire it with the ruling",
            )
            continue
        if _member_facts(docs, file_name, node, removed) & MENTIONED:
            lint.fail(
                schema_path,
                f"{label}: {path or '/'} carries {removed} again; the {row['ruling']} ruling deleted it "
                f"({row['derivation']})",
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
