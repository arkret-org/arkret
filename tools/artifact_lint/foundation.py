from __future__ import annotations

"""Artifact lint phase 1: foundation."""


import base64
import binascii
import hashlib

from .core import ARTIFACTS, NEGATIVE_TOKEN_PATH_SEGMENTS, Any, CELL_FAMILY_RE, CELL_SUBJECT_COMPONENT_ONLY_KINDS, CELL_SUBJECT_KINDS, CELL_WRITE_DERIVATIONS, TOOLS_ROOT, Counter, EFFECT_PROJECTION_ENVELOPE_FIELDS, ENVELOPE_SUBJECT_SOURCES, FIELD_PATH_RE, FORBIDDEN_OPERATION_ACTIONS, Lint, is_write_operation, OPERATION_BODY_CLASSES, OPERATION_ID_RE, OPERATION_KINDS, PROFILE_ID_RE, Path, REGISTRY_PLANES, ROOT, SCHEMA_ID_RE, SPEC_ROOT, VALUE_PROJECTION_DIGEST_INPUTS, NORMALIZED_STRING_SET_CONTEXTS, VALUE_PROJECTION_DERIVATIONS, VALUE_PROJECTION_IDENTITY_SUBJECTS, json, load_contract_json as load_json, load_yaml, markdown_files, raw_artifact_files, re, read_text, resolve_json_pointer, walk_json


# encoding.md 4.1 closed subject dispatch table. A
# top-level cell_subject.kind MUST be one of these or the `id:<object kind>`
# form; canonical_json and string_set_digest are components[] descriptors only.
CELL_SUBJECT_KINDS = frozenset(
    {
        "did",
        "typed_id",
        "string",
        "uri",
        "coalesce",
        "composite",
        "tuple",
        "typed_pair",
    }
)
CELL_SUBJECT_ID_KIND_RE = re.compile(r"^id:[a-z][a-z0-9_]*$")


def is_registered_cell_subject_kind(kind: str) -> bool:
    return kind in CELL_SUBJECT_KINDS or CELL_SUBJECT_ID_KIND_RE.fullmatch(kind) is not None


def unique_values(lint: Lint, path: Path, rows: Any, key: str) -> set[str]:
    values: set[str] = set()
    seen: dict[str, int] = {}
    if not isinstance(rows, list):
        lint.fail(path, f"expected list for {key} rows")
        return values

    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            lint.fail(path, f"row {index} is not an object")
            continue
        value = row.get(key)
        if not isinstance(value, str) or not value:
            lint.fail(path, f"row {index} has missing or non-string {key}")
            continue
        if value in seen:
            lint.fail(path, f"duplicate {key} {value!r} at rows {seen[value]} and {index}")
        seen[value] = index
        values.add(value)
    return values



def text_contract_files() -> list[Path]:
    files: set[Path] = set(markdown_files())
    files.update(raw_artifact_files())
    files.update(sorted((SPEC_ROOT / "en").rglob("*.md")))
    files.add(ROOT / "CHANGELOG.md")
    files.add(SPEC_ROOT / "release-metadata.json")
    files.add(ROOT / "site" / "src" / "lib" / "site-meta.ts")
    return sorted(path for path in files if path.is_file())


def check_registry_manifest(lint: Lint) -> None:
    path = ARTIFACTS / "registry" / "registry-manifest.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        return


    rows = data.get("registries")
    if not isinstance(rows, list) or not rows:
        lint.fail(path, "registries must be a non-empty list")
        return

    seen_names: set[str] = set()
    seen_files: set[str] = set()
    listed_files: set[str] = set()
    entries_by_file: dict[str, dict[str, Any]] = {}
    actual_files = {
        f"registry/{candidate.name}"
        for candidate in sorted((ARTIFACTS / "registry").glob("*.json"))
    }

    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            lint.fail(path, f"registries[{index}] must be an object")
            continue
        name = row.get("name")
        file_ref = row.get("file")
        kind = row.get("kind")
        source_role = row.get("source_role")

        generated_from = row.get("generated_from")
        description = row.get("description")

        if not isinstance(name, str) or not name:
            lint.fail(path, f"registries[{index}].name must be a non-empty string")
            continue
        if name in seen_names:
            lint.fail(path, f"duplicate registry name {name!r}")
        seen_names.add(name)

        if not isinstance(file_ref, str) or not file_ref:
            lint.fail(path, f"registries[{index}].file must be a non-empty string")
            continue
        if file_ref in seen_files:
            lint.fail(path, f"duplicate registry file {file_ref!r}")
        seen_files.add(file_ref)
        listed_files.add(file_ref)
        entries_by_file[file_ref] = row
        if Path(file_ref).is_absolute() or ".." in Path(file_ref).parts:
            lint.fail(path, f"registries[{index}].file escapes artifacts/: {file_ref}")
            continue
        if not file_ref.startswith("registry/"):
            lint.fail(path, f"registries[{index}].file must stay inside artifacts/registry: {file_ref}")
            continue
        target = ARTIFACTS / file_ref
        if not target.exists():
            lint.fail(path, f"registries[{index}].file does not exist: {file_ref}")

        if not isinstance(kind, str) or not kind:
            lint.fail(path, f"registries[{index}].kind must be a non-empty string")
        if source_role not in {"canonical", "generated"}:
            lint.fail(path, f"registries[{index}].source_role must be canonical or generated")
        if source_role == "canonical":
            if generated_from not in {None, ""}:
                lint.fail(path, f"registries[{index}] canonical entry must not declare generated_from")
        elif source_role == "generated":
            if not isinstance(generated_from, str) or not generated_from:
                lint.fail(path, f"registries[{index}].generated_from must be a non-empty string")
            elif Path(generated_from).is_absolute() or ".." in Path(generated_from).parts:
                lint.fail(path, f"registries[{index}].generated_from escapes artifacts/: {generated_from}")
            elif not (ARTIFACTS / generated_from.split("#", 1)[0]).exists():
                lint.fail(path, f"registries[{index}].generated_from does not exist: {generated_from}")
        if not isinstance(description, str) or not description.strip():
            lint.fail(path, f"registries[{index}].description must be a non-empty string")

    for file_ref, row in entries_by_file.items():
        if row.get("source_role") != "generated":
            continue
        generated_from = row.get("generated_from")
        source_file = generated_from.split("#", 1)[0] if isinstance(generated_from, str) else ""
        if generated_from not in entries_by_file and source_file.startswith("profiles/"):
            continue
        if generated_from not in entries_by_file:
            lint.fail(path, f"generated registry {file_ref} references unlisted source {generated_from!r}")
            continue
        source_row = entries_by_file[generated_from]
        if source_row.get("source_role") != "canonical":
            lint.fail(path, f"generated registry {file_ref} must reference a canonical source entry")

    for file_ref in sorted(actual_files - listed_files):
        lint.fail(path, f"registry manifest missing file {file_ref}")
    for file_ref in sorted(listed_files - actual_files):
        lint.fail(path, f"registry manifest lists unknown file {file_ref}")



def lint_select_component(
    lint: Lint,
    path: Path,
    ref: str,
    component: object,
    *,
    subject_source: bool = False,
) -> None:
    """Validate a discriminated `select` cell-subject component (encoding.md 9.5.1).

    A select component picks one scalar field path from a closed branch map keyed by
    the literal value of a discriminator field. Unknown component kinds, missing
    selectors and empty or malformed branch maps are fail-closed lint errors so a
    registry can never leave a subject partially derivable.
    """
    # A malformed registry must produce a lint failure, never an exception:
    # the release gate has to report the problem, not abort on it.
    if not isinstance(component, dict):
        lint.fail(path, f"{ref} must be a select component object")
        return
    component_kind = component.get("kind")
    if component_kind != "select":
        lint.fail(path, f"{ref}.kind must be 'select'; unknown component kinds are rejected")
        return
    lint_path = lint_subject_field_path if subject_source else lint_field_path
    lint_path(lint, path, f"{ref}.selector", component.get("selector"))
    branches = component.get("branches")
    if not isinstance(branches, dict) or not branches:
        lint.fail(path, f"{ref}.branches must be a non-empty object")
        return
    for branch_key, branch in branches.items():
        branch_ref = f"{ref}.branches[{branch_key}]"
        if not isinstance(branch_key, str) or not branch_key:
            lint.fail(path, f"{branch_ref} key must be a non-empty discriminator value")
        if not isinstance(branch, dict):
            lint.fail(path, f"{branch_ref} must be an object")
            continue
        lint_path(lint, path, f"{branch_ref}.field", branch.get("field"))
        # Exclusivity is declared per branch, never inferred from "some other
        # branch's field is present": branches may legitimately share a field.
        if "forbidden_fields" in branch:
            forbidden = branch.get("forbidden_fields")
            if not isinstance(forbidden, list) or not forbidden:
                lint.fail(path, f"{branch_ref}.forbidden_fields must be a non-empty array")
            else:
                for forbidden_index, item in enumerate(forbidden):
                    lint_path(
                        lint, path, f"{branch_ref}.forbidden_fields[{forbidden_index}]", item
                    )
            if isinstance(forbidden, list) and branch.get("field") in forbidden:
                lint.fail(path, f"{branch_ref}.forbidden_fields must not contain its own field")
        unknown_branch_keys = set(branch) - {"field", "forbidden_fields"}
        if unknown_branch_keys:
            lint.fail(path, f"{branch_ref} has unknown member(s) {sorted(unknown_branch_keys)}")
    if "transform" in component and component["transform"] != "base64url_utf8":
        lint.fail(path, f"{ref}.transform must be base64url_utf8")
    unknown_keys = set(component) - {"kind", "selector", "branches", "transform"}
    if unknown_keys:
        lint.fail(path, f"{ref} has unknown member(s) {sorted(unknown_keys)}")



def lint_string_set_digest_component(
    lint: Lint,
    path: Path,
    ref: str,
    component: object,
    *,
    event_kind: str,
) -> None:
    """Validate the closed `string_set_digest` descriptor surface."""
    if not isinstance(component, dict):
        lint.fail(path, f"{ref} must be a string_set_digest component object")
        return
    unknown_keys = set(component) - {"kind", "field", "context"}
    if unknown_keys:
        lint.fail(path, f"{ref} has unknown member(s) {sorted(unknown_keys)}")
    if component.get("kind") != "string_set_digest":
        lint.fail(path, f"{ref}.kind must be 'string_set_digest'")
    lint_subject_field_path(lint, path, f"{ref}.field", component.get("field"))
    context = component.get("context")
    if (
        not isinstance(context, str)
        or not context
        or not context.isascii()
        or any(ord(character) < 0x20 or ord(character) > 0x7E for character in context)
    ):
        lint.fail(path, f"{ref}.context must be non-empty printable ASCII")
    accountability_context_mismatch = (
        event_kind == "ak.identity.accountability_grant"
        and context != "ak.accountability_scope_set.v1"
    )
    if accountability_context_mismatch:
        lint.fail(
            path,
            f"{ref}.context must be 'ak.accountability_scope_set.v1' for {event_kind}",
        )
    elif isinstance(context, str) and context:
        registry_path = ARTIFACTS / "registry" / "proof-context-registry.json"
        registry = load_json(lint, registry_path)
        rows = registry.get("domain_separations") if isinstance(registry, dict) else None
        registered_domains = {
            row.get("domain")
            for row in (rows if isinstance(rows, list) else [])
            if isinstance(row, dict) and isinstance(row.get("domain"), str)
        }
        if context not in registered_domains:
            lint.fail(path, f"{ref}.context is not a registered domain separation: {context!r}")



def lint_derived_members(lint: Lint, path: Path, ref: str, members: object) -> None:
    """Validate a cell write's registered reducer derivations."""
    if not isinstance(members, list) or not members:
        lint.fail(path, f"{ref} must be a non-empty array")
        return
    seen_names: set[str] = set()
    for index, member in enumerate(members):
        member_event_id = f"{ref}[{index}]"
        if not isinstance(member, dict):
            lint.fail(path, f"{member_event_id} must be an object")
            continue
        unknown = set(member) - {"name", "derivation"}
        if unknown:
            lint.fail(path, f"{member_event_id} has unknown member(s) {sorted(unknown)}")
        name = member.get("name")
        if not isinstance(name, str) or not name:
            lint.fail(path, f"{member_event_id}.name must be a non-empty string")
        elif name in seen_names:
            lint.fail(path, f"{member_event_id}.name duplicates another member")
        else:
            seen_names.add(name)
        derivation = member.get("derivation")
        if derivation not in CELL_WRITE_DERIVATIONS:
            lint.fail(
                path,
                f"{member_event_id}.derivation must be one of {sorted(CELL_WRITE_DERIVATIONS)}",
            )



def lint_field_path(lint: Lint, path: Path, ref: str, value: object) -> None:
    """Validate one registered dot-separated named-field path."""
    if not isinstance(value, str) or not value:
        lint.fail(path, f"{ref} must be a non-empty field path")
        return
    if FIELD_PATH_RE.fullmatch(value) is None:
        lint.fail(
            path,
            f"{ref} must be dot-separated named fields "
            f"(no array index, wildcard or empty segment): {value!r}",
        )





def lint_subject_field_path(lint: Lint, path: Path, ref: str, value: object) -> None:
    """Validate an explicitly sourced cell-subject field path."""
    if value == "envelope.event_id" and ref != "ak.sidecar.exchange.control.state_writes[0].state_selector.components[2]":
        lint.fail(path, f"{ref} uses an unregistered envelope source for this selector: {value!r}")
        return
    lint_field_path(lint, path, ref, value)
    if not isinstance(value, str) or FIELD_PATH_RE.fullmatch(value) is None:
        return
    if (
        value.startswith("payload.")
        or value in ENVELOPE_SUBJECT_SOURCES
        or (value == "current.target_relation.primary_conflict_domain"
            and ref.startswith("ak.redaction.state_writes[") and ".state_selector.components[" in ref)
        or (
            value == "item.key_id"
            and "ak.agent.key.authorize" in ref
            and ("cell_writes[0]" in ref or "state_writes[0]" in ref)
        )
    ):
        return
    if value.startswith("envelope."):
        lint.fail(path, f"{ref} uses an unregistered envelope source: {value!r}")
        return
    lint.fail(
        path,
        f"{ref} must use an explicit payload.* or "
        f"{' / '.join(ENVELOPE_SUBJECT_SOURCES)} source: {value!r}",
    )


def lint_cell_write_condition(lint: Lint, path: Path, ref: str, condition: object) -> None:
    """Validate the closed `condition` grammar of a conditional cell write.

    See zh/models/event-and-patch.md section 2.4.2: a conditional target
    participates only when the condition holds, and the grammar is closed so the
    predicate stays a pure function of the schema-validated signed Event.
    """
    if not isinstance(condition, dict):
        lint.fail(path, f"{ref} must be an object")
        return
    if condition.get("kind") == "first_authorized_direct_pair_commit":
        if set(condition) != {"kind"} or not ref.startswith("ak.mls.commit.state_writes["):
            lint.fail(path, f"{ref} requires the first exact-pair MLS Commit")
        return
    allowed_kinds = {
        "field_present",
        "field_absent",
        "matches_default_strand",
        "targets_strand",
        "targets_existing_calendar_source",
        "targets_current_relation",
        "field_equals",
        "any_field_present",
        "critical_ref_role_exact_count",
    }
    condition_kind = condition.get("kind")
    if condition_kind not in allowed_kinds:
        lint.fail(path, f"{ref}.kind must be one of {sorted(allowed_kinds)}")
        return
    # zh/conformance/encoding.md 9.5.1: a registry field source is explicitly
    # sourced. A bare name would reintroduce the "try payload, then envelope"
    # fallback that section makes undefined, and a condition decides whether a
    # cell write happens at all, so an undefined source there is worse than in a
    # subject. Every registered condition already carries the prefix, so this is
    # a zero-baseline rule rather than a ratchet.
    for member in ("field", "fields"):
        value = condition.get(member)
        candidates = value if isinstance(value, list) else [value]
        for index, candidate in enumerate(candidates):
            if not isinstance(candidate, str) or candidate.startswith("payload."):
                continue
            where = f"{ref}.{member}" if member == "field" else f"{ref}.{member}[{index}]"
            lint.fail(
                path,
                f"{where} must be an explicitly sourced payload path: {candidate!r}",
            )
    if condition_kind in {"matches_default_strand", "targets_strand", "targets_existing_calendar_source", "targets_current_relation"} and condition.get("field") != "payload.target_ref":
        lint.fail(path, f"{ref} requires payload.target_ref")
    if condition_kind == "any_field_present":
        unknown = set(condition) - {"kind", "fields"}
        if unknown:
            lint.fail(path, f"{ref} has unknown member(s) {sorted(unknown)}")
        fields = condition.get("fields")
        if not isinstance(fields, list) or len(fields) < 2:
            lint.fail(path, f"{ref}.fields must be an array of at least two field paths")
            return
        for index, field in enumerate(fields):
            lint_field_path(lint, path, f"{ref}.fields[{index}]", field)
        if len(fields) != len({repr(field) for field in fields}):
            lint.fail(path, f"{ref}.fields must not repeat a path")
        return
    if condition_kind == "critical_ref_role_exact_count":
        unknown = set(condition) - {"kind", "role", "count"}
        if unknown:
            lint.fail(path, f"{ref} has unknown member(s) {sorted(unknown)}")
        role = condition.get("role")
        if not isinstance(role, str) or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", role) is None:
            lint.fail(path, f"{ref}.role must be a canonical semantic-ref role")
        count = condition.get("count")
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            lint.fail(path, f"{ref}.count must be a non-negative integer")
        return
    allowed_keys = {"kind", "field"} | ({"const"} if condition_kind == "field_equals" else set())
    unknown = set(condition) - allowed_keys
    if unknown:
        lint.fail(path, f"{ref} has unknown member(s) {sorted(unknown)}")
    lint_field_path(lint, path, f"{ref}.field", condition.get("field"))
    if condition_kind == "field_equals":
        if "const" not in condition:
            lint.fail(path, f"{ref}.const is required for field_equals")
        elif condition["const"] is not None and not isinstance(
            condition["const"], (str, int, float, bool)
        ):
            lint.fail(path, f"{ref}.const must be a JSON scalar or null")



def lint_value_projection(lint: Lint, path: Path, ref: str, projection: object) -> None:
    """Validate a declared object-value projection.

    The projection is the pure reducer a receiver re-runs over the registered
    inputs. Call state section 4.3 also names frozen accepted prestate, the real
    accepting Commit and independently verified original issuer material.
    Every member must name exactly one closed source:
    a literal, a field path, a `select` component, a registered derivation, or
    a digest over a field.
    """
    if not isinstance(projection, dict):
        lint.fail(path, f"{ref} must be an object")
        return
    unknown_projection_keys = set(projection) - {"kind", "members"}
    if unknown_projection_keys:
        lint.fail(path, f"{ref} has unknown member(s) {sorted(unknown_projection_keys)}")
    if projection.get("kind") != "object":
        lint.fail(path, f"{ref}.kind must be 'object'")
    members = projection.get("members")
    if not isinstance(members, list) or not members:
        lint.fail(path, f"{ref}.members must be a non-empty array")
        return
    seen_names: set[str] = set()
    for index, member in enumerate(members):
        member_event_id = f"{ref}.members[{index}]"
        if not isinstance(member, dict):
            lint.fail(path, f"{member_event_id} must be an object")
            continue
        name = member.get("name")
        if not isinstance(name, str) or not name:
            lint.fail(path, f"{member_event_id}.name must be a non-empty string")
        elif name in seen_names:
            lint.fail(path, f"{member_event_id}.name duplicates another member")
        else:
            seen_names.add(name)
        sources = [
            key
            for key in (
                "literal",
                "field",
                "envelope_field",
                "select",
                "derivation",
                "digest_of",
                "normalized_string_set",
            )
            if key in member
        ]
        if len(sources) != 1:
            lint.fail(
                path,
                f"{member_event_id} must declare exactly one of "
                "literal/field/envelope_field/select/derivation/digest_of/normalized_string_set",
            )
            continue
        source = sources[0]
        if source == "normalized_string_set":
            # Same normalization as the string_set_digest cell-subject
            # component: a bare string is the one-element set, an array is
            # deduplicated and sorted. Registering it here rather than hiding it
            # behind a plain `field` keeps the reshaping visible and closed.
            descriptor = member["normalized_string_set"]
            if not isinstance(descriptor, dict):
                lint.fail(path, f"{member_event_id}.normalized_string_set must be an object")
                continue
            unknown = set(descriptor) - {"field", "context"}
            if unknown:
                lint.fail(
                    path,
                    f"{member_event_id}.normalized_string_set has unknown member(s) {sorted(unknown)}",
                )
            lint_field_path(
                lint, path, f"{member_event_id}.normalized_string_set.field", descriptor.get("field")
            )
            if descriptor.get("context") not in NORMALIZED_STRING_SET_CONTEXTS:
                lint.fail(
                    path,
                    f"{member_event_id}.normalized_string_set.context must be one of "
                    f"{sorted(NORMALIZED_STRING_SET_CONTEXTS)}",
                )
            continue
        if source == "field":
            lint_field_path(lint, path, f"{member_event_id}.field", member["field"])
        elif source == "envelope_field":
            if member["envelope_field"] not in {
                "actor_id",
                "created_at",
                "event_id",
                "realm_id",
            }:
                lint.fail(
                    path,
                    f"{member_event_id}.envelope_field must be actor_id, created_at, event_id, or realm_id",
                )
        elif source == "select":
            lint_select_component(lint, path, f"{member_event_id}.select", member["select"])
        elif source == "derivation":
            if member["derivation"] not in VALUE_PROJECTION_DERIVATIONS:
                lint.fail(
                    path,
                    f"{member_event_id}.derivation must be one of "
                    f"{sorted(VALUE_PROJECTION_DERIVATIONS)}",
                )
        elif source == "digest_of":
            digest = member["digest_of"]
            if not isinstance(digest, dict):
                lint.fail(path, f"{member_event_id}.digest_of must be an object")
            else:
                digest_input = digest.get("input")
                if digest_input == "event_payload_canonical_bytes":
                    if "field" in digest:
                        lint.fail(
                            path,
                            f"{member_event_id}.digest_of.field must be omitted when digesting "
                            "the whole event payload",
                        )
                elif "field" in digest:
                    lint_field_path(lint, path, f"{member_event_id}.digest_of.field", digest["field"])
                else:
                    lint.fail(
                        path,
                        f"{member_event_id}.digest_of must declare a field unless it digests the "
                        "whole event payload",
                    )
                if digest_input not in VALUE_PROJECTION_DIGEST_INPUTS:
                    lint.fail(
                        path,
                        f"{member_event_id}.digest_of.input must be one of {sorted(VALUE_PROJECTION_DIGEST_INPUTS)}",
                    )
                unknown = set(digest) - {"field", "input"}
                if unknown:
                    lint.fail(path, f"{member_event_id}.digest_of has unknown member(s) {sorted(unknown)}")
        identity_metadata_keys = {"terminal_category", "subject_class"}
        present_identity_metadata = identity_metadata_keys & set(member)
        if present_identity_metadata and present_identity_metadata != identity_metadata_keys:
            lint.fail(
                path,
                f"{member_event_id}.terminal_category and .subject_class must be declared together",
            )
        elif present_identity_metadata:
            terminal_category = member["terminal_category"]
            subject_class = member["subject_class"]
            if (
                not isinstance(terminal_category, str)
                or terminal_category not in VALUE_PROJECTION_IDENTITY_SUBJECTS
            ):
                lint.fail(
                    path,
                    f"{member_event_id}.terminal_category must be one of "
                    f"{sorted(VALUE_PROJECTION_IDENTITY_SUBJECTS)}",
                )
            else:
                allowed_subjects = VALUE_PROJECTION_IDENTITY_SUBJECTS[terminal_category]
                if not isinstance(subject_class, str) or subject_class not in allowed_subjects:
                    lint.fail(
                        path,
                        f"{member_event_id}.subject_class must be one of {sorted(allowed_subjects)} "
                        f"for terminal_category={terminal_category!r}",
                    )
        unknown_keys = set(member) - {"name", "optional", source} - identity_metadata_keys
        if unknown_keys:
            lint.fail(path, f"{member_event_id} has unknown member(s) {sorted(unknown_keys)}")
        if "optional" in member and not isinstance(member["optional"], bool):
            lint.fail(path, f"{member_event_id}.optional must be a boolean")






def complementary_conditions(left: object, right: object) -> bool:
    """True when two cell writes can never both participate in one Event.

    The provable forms in the closed condition grammar are field_present /
    field_absent over the identical path and field_equals over the identical
    path with unequal canonical constants. Treating any other pair as
    exclusive would be a guess, and a wrong guess means two writes racing on
    one cell.
    """
    if not isinstance(left, dict) or not isinstance(right, dict):
        return False
    if not isinstance(left.get("field"), str) or left.get("field") != right.get("field"):
        return False
    kinds = {left.get("kind"), right.get("kind")}
    if kinds == {"field_present", "field_absent"}:
        return True
    return (
        left.get("kind") == "field_equals"
        and right.get("kind") == "field_equals"
        and "const" in left
        and "const" in right
        and left["const"] != right["const"]
    )






def check_ordinary_realm_bootstrap_carrier(lint: Lint) -> None:
    """Keep the closed wire tuples in sync with the canonical slot registry."""
    registry_path = ARTIFACTS / "registry" / "contract-registry.json"
    schema_path = ARTIFACTS / "schemas" / "authority-commit-operations.schema.json"
    registry = load_json(lint, registry_path) or {}
    schema = load_json(lint, schema_path) or {}
    ordinary = (registry.get("realm_bootstrap_registry") or {}).get("ordinary_collaboration") or {}
    slots = ordinary.get("ordered_slots") or []
    defs = schema.get("$defs") or {}
    submission = defs.get("ordinary_realm_bootstrap_unit_submission") or {}
    if ordinary.get("self_submit_operation_id") != "ak.self.events.command.submit.v1":
        lint.fail(registry_path, "ordinary Realm bootstrap has no canonical self-submit operation")
    if ordinary.get("self_submit_unit_kind") != "ordinary_realm_bootstrap":
        lint.fail(registry_path, "ordinary Realm bootstrap unit kind differs from wire branch")
    if (submission.get("properties") or {}).get("unit_kind", {}).get("const") != ordinary.get("self_submit_unit_kind"):
        lint.fail(schema_path, "ordinary Realm bootstrap wire discriminator differs from registry")

    expected = [[]]
    if ([slot.get("event_kind") for slot in slots] != [
            "ak.realm.create", "ak.realm.profile", "ak.realm.settings.update",
            "ak.realm.alias", "ak.member.state", "ak.strand.create", "ak.mls.genesis"]
            or slots[2].get("expected_commit_id", ...) is not None
            or [slot.get("presence") for slot in slots] != [
                "required", "required", "required", "optional", "required", "optional", "optional"]):
        lint.fail(registry_path, "bootstrap requires full initial settings at slot 2 and three independent options")
        return
    for slot in slots:
        if not isinstance(slot, dict) or not isinstance(slot.get("event_kind"), str):
            lint.fail(registry_path, "ordinary Realm bootstrap has a malformed ordered slot")
            return
        presence = slot.get("presence")
        if presence == "required":
            expected = [row + [slot["event_kind"]] for row in expected]
        elif presence in {"optional", "conditional"}:
            expected = expected + [row + [slot["event_kind"]] for row in expected]
        else:
            lint.fail(registry_path, f"ordinary Realm bootstrap has unknown presence {presence!r}")
            return

    actual = []
    for variant in ((submission.get("properties") or {}).get("events") or {}).get("oneOf", []):
        refs = variant.get("prefixItems") or []
        if variant.get("items") is not False or variant.get("minItems") != len(refs) or variant.get("maxItems") != len(refs):
            lint.fail(schema_path, "ordinary Realm bootstrap tuple must have an exact length")
        kinds = []
        for item in refs:
            ref = item.get("$ref", "") if isinstance(item, dict) else ""
            definition = defs.get(ref.removeprefix("#/$defs/")) if ref.startswith("#/$defs/") else None
            constraints = (definition or {}).get("allOf") or []
            kind = ((constraints[-1].get("properties") or {}).get("event") or {}).get("properties", {}).get("kind", {}).get("const") if constraints else None
            kinds.append(kind)
        actual.append(kinds)
    commits = defs["ordinary_realm_bootstrap_acceptance_outcome"]["properties"]["commits"]
    if (commits.get("minItems"), commits.get("maxItems")) != (4, 7):
        lint.fail(schema_path, "ordinary Realm acceptance must return 4 to 7 commits")
    if len(expected) != 8 or sorted(expected) != sorted(actual):
        lint.fail(schema_path, "ordinary Realm bootstrap wire tuples drift from ordered_slots")


def check_mimi_admission_guards(lint: Lint) -> None:
    """Bind the MIMI observer reason and group check to runnable negative cases."""
    registry_path = ARTIFACTS / "registry" / "contract-registry.json"
    errors_path = ARTIFACTS / "registry" / "error-code-registry.json"
    fixture_path = ARTIFACTS / "fixtures" / "mimi-admission-guards-fixture.json"
    registry = load_json(lint, registry_path) or {}
    errors = load_json(lint, errors_path) or {}
    fixture = load_json(lint, fixture_path) or {}
    operations = (registry.get("operation_registry") or {}).get("operations") or []
    operation = next((row for row in operations if row.get("operation") == "ak.peer.mimi.message.command.submit.v1"), {})
    guards = {row.get("reason_code"): row for row in operation.get("admission_guards", [])}
    observer = guards.get("mimi_observer_write_forbidden") or {}
    if observer.get("producer_path_id") != "mimi.submit_message.observer_role_guard" or observer.get("rejection_effects") != "none" or observer.get("stage") != "before_event_construction_or_any_durable_or_external_effect":
        lint.fail(registry_path, "MIMI observer write reason lacks its pre-effect producer path")
    group = guards.get("mimi_governance_binding_mismatch") or {}
    if group.get("producer_path_id") != "mimi.submit_message.group_id_binding_guard" or group.get("rejection_effects") != "none" or "canonical_effective_scope_key_bytes(effective_scope)" not in group.get("derivation", ""):
        lint.fail(registry_path, "MIMI group-id guard lacks the current-scope derivation")
    reason_rows = errors.get("reason_codes") or []
    observer_reason = next((row for row in reason_rows if row.get("code") == "mimi_observer_write_forbidden"), {})
    if observer_reason.get("status") != "active":
        lint.fail(errors_path, "MIMI observer write reason must be active with its producer")
    cases = {row.get("case_id"): row for row in fixture.get("cases", [])}
    rejected = cases.get("observer_binding_rejects_before_effects") or {}
    if rejected.get("producer_path_id") != observer.get("producer_path_id") or rejected.get("expected_reason_code") != "mimi_observer_write_forbidden":
        lint.fail(fixture_path, "MIMI observer rejection case is not bound to its producer")
    effect_counts = rejected.get("expected_effect_counts") or {}
    required_effects = {"constructed_events", "accepted_events", "stream_commits", "current_states", "outbox_rows", "receipts", "fanout_deliveries"}
    if not required_effects.issubset(effect_counts) or any(effect_counts.get(name) != 0 for name in required_effects):
        lint.fail(fixture_path, "MIMI observer rejection must assert zero write and fanout effects")
    for case_id in ("verified_group_info_group_id_mismatch", "room_binding_group_id_mismatch", "current_scope_derived_group_id_mismatch"):
        case = cases.get(case_id) or {}
        if case.get("producer_path_id") != group.get("producer_path_id") or case.get("expected_reason_code") != "mimi_governance_binding_mismatch" or case.get("expected_projection_writes") != 0:
            lint.fail(fixture_path, f"MIMI {case_id} must reject without projection writes")


def check_mimi_room_binding_migration(lint: Lint) -> None:
    """Pin the migration carrier, its second schema view, and rejection suite."""
    event_path = ARTIFACTS / "schemas" / "event-payload.schema.json"
    interop_path = ARTIFACTS / "schemas" / "mimi-interop.schema.json"
    errors_path = ARTIFACTS / "registry" / "error-code-registry.json"
    fixture_path = ARTIFACTS / "fixtures" / "mimi-room-binding-migration-fixture.json"
    event_defs = (load_json(lint, event_path) or {}).get("$defs") or {}
    binding = event_defs.get("mimi_room_binding_payload") or {}
    proof = event_defs.get("mimi_room_binding_migration_proof") or {}
    fields = (binding.get("properties") or {})
    expected_refs = (
        "previous_accepted_event_id",
        "previous_accepted_commit_id",
        "migrating_event_id",
        "migrating_commit_id",
    )
    if binding.get("additionalProperties") is not False or fields.get("migration_proof", {}).get("$ref") != "#/$defs/mimi_room_binding_migration_proof":
        lint.fail(event_path, "MIMI migration proof must be inside the closed Event payload")
    if set(proof.get("required") or []) != set(expected_refs) or set((proof.get("properties") or {})) != set(expected_refs) or proof.get("additionalProperties") is not False:
        lint.fail(event_path, "MIMI migration proof must be the closed four-reference lineage")
    paired = {"migration_outcome": ["migration_proof"], "migration_proof": ["migration_outcome"]}
    if binding.get("dependentRequired") != paired or fields.get("migration_outcome", {}).get("enum") != ["completed", "rolled_back"]:
        lint.fail(event_path, "MIMI migration outcome and proof must be paired")
    interop = (load_json(lint, interop_path) or {}).get("$defs") or {}
    mirrored = (((interop.get("room_binding") or {}).get("properties") or {}).get("payload") or {})
    if mirrored != {"$ref": "./event-payload.schema.json#/$defs/mimi_room_binding_payload"}:
        lint.fail(interop_path, "MIMI room binding must reuse the canonical Event payload")
    if fields.get("profile", {}).get("const") != "ak.profile.mimi_interop.v1" or fields.get("content_profile", {}).get("enum") != [
        "application/mimi-content", "text/plain;charset=utf-8", "text/markdown;variant=GFM-MIMI", "application/vnd.arkret.content+json"
    ]:
        lint.fail(event_path, "Native MIMI binding profiles are closed")
    reasons = (load_json(lint, errors_path) or {}).get("reason_codes") or []
    if not any(row.get("code") == "mimi_room_binding_migration_proof_invalid" and row.get("status") == "active" for row in reasons):
        lint.fail(errors_path, "MIMI migration proof rejection reason must be active")
    fixture = load_json(lint, fixture_path) or {}
    cases = {row.get("case_id"): row for row in fixture.get("cases", [])}
    for case_id in ("completed_candidate_topology", "rolled_back_previous_topology"):
        if cases.get(case_id, {}).get("expected") != "accepted":
            lint.fail(fixture_path, f"MIMI migration positive case {case_id} is missing")
    for case_id in ("both_migration_fields_missing", "stale_migrating_commit", "cross_room_previous_event", "non_adjacent_previous_event", "completed_with_previous_topology", "rolled_back_with_candidate_topology", "target_mls_group_not_current", "migration_fields_on_other_transition"):
        if cases.get(case_id, {}).get("expected_reason_code") != "mimi_room_binding_migration_proof_invalid":
            lint.fail(fixture_path, f"MIMI migration rejection case {case_id} is missing")
    if any(value != 0 for value in (fixture.get("rejected_effect_counts") or {}).values()):
        lint.fail(fixture_path, "MIMI migration rejected cases must have zero durable effects")


def check_issuer_allocated_id_contract(
    lint: Lint, path: Path, row: dict[str, Any], registry: dict[str, Any]
) -> None:
    """Bind the issuer-allocated wire ID to its immutable issuer record contract."""
    if row.get("kind") == "widget_token":
        expected = {"id_form": "issuer_allocated", "identity_authority": "issuer_record",
                    "wire_form": "ak:widget_token:<uuidv7>", "category": "extension",
                    "storage_identity_key": ["station_id", "typed_id"]}
        if any(row.get(key) != value for key, value in expected.items()) or "genesis_event_kinds" in row:
            lint.fail(path, "Widget token must bind its issuer record by Station and typed ID")
        return
    if row.get("kind") == "device_pairing_request":
        expected = {"id_form": "issuer_allocated", "identity_authority": "issuer_record",
                    "wire_form": "ak:device_pairing_request:<uuidv7>", "category": "identity",
                    "storage_identity_key": ["account_authority_id", "typed_id"]}
        if any(row.get(key) != value for key, value in expected.items()) or "genesis_event_kinds" in row:
            lint.fail(path, "Device pairing request must bind its issuer record by Account Authority and typed ID")
        return
    expected_row = {
        "kind": "session_grant",
        "id_form": "issuer_allocated",
        "wire_form": "ak:session_grant:<uuidv7>",
        "identity_authority": "issuer_record",
        "derivation_contract_ref": "#/id_kind_registry/issuer_record_identity_contract",
        "storage_identity_key": ["issuer_id", "typed_id"],
    }
    for field, expected in expected_row.items():
        if row.get(field) != expected:
            lint.fail(path, f"issuer-allocated SessionGrant row {field} must equal {expected!r}")
    if "genesis_event_kinds" in row:
        lint.fail(path, "issuer-allocated SessionGrant must omit genesis_event_kinds")
    contract = registry.get("issuer_record_identity_contract")
    if not isinstance(contract, dict):
        lint.fail(path, "issuer_record_identity_contract must be an object")
        return
    expected_contract = {
        "applies_to_id_kinds": ["session_grant"],
        "identity_key": ["issuer_id", "typed_id"],
        "authority": "immutable_issuer_ledger_record",
        "id_form": "issuer_allocated",
        "identity_authority": "issuer_record",
        "record_identity_fields": ["issuer_id", "id"],
        "record_id_allocation": "issuer_atomic_unique_uuidv7",
        "secret_bytes": 32,
        "secret_encoding": "base64url_no_padding",
        "secret_schema_ref": "schemas/common-ids.schema.json#/$defs/session_grant_secret",
        "credential_pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$",
        "reference_schema_ref": "schemas/common-ids.schema.json#/$defs/session_grant_ref",
        "metadata_schema_ref": "schemas/service-operation-dtos.schema.json#/$defs/SessionGrantMetadata",
        "credential_lookup": "sha256(ASCII(exact_opaque_credential))_then_exact_secret_comparison",
        "metadata_immutability": "binding_changes_allocate_a_new_id_and_secret_never_mutate_an_issued_record",
        "conformance_suite": {
            "vector": "ak.vector.auth.session_grant_issuer_record.v1",
            "fixture": "session-grant-issuance-fixture.json",
        },
    }
    for field, expected in expected_contract.items():
        if contract.get(field) != expected:
            lint.fail(path, f"issuer_record_identity_contract.{field} must equal {expected!r}")
    for field in (
        "preimage_fields", "digest_input", "domain_separator", "canonicalization",
        "digest_suite_wire_code", "digest_suite_registry_ref", "token_layout",
    ):
        if field in contract:
            lint.fail(path, f"issuer_record_identity_contract retains retired derivation field {field}")



_HYPHENATED_AK_SYMBOL_RE = re.compile(r"ak\.[A-Za-z0-9_.]*-[A-Za-z0-9_.-]*")


def check_zero_hyphenated_ak_symbols(lint: Lint) -> None:
    """Assert zero hyphenated ak.* cryptographic labels or catalog symbols across normative surfaces."""
    for folder, suffixes in (
        (SPEC_ROOT / "zh", (".md", ".mdx")),
        (ARTIFACTS / "schemas", (".json",)),
        (ARTIFACTS / "profiles", (".json",)),
        (ARTIFACTS / "registry", (".json",)),
    ):
        for candidate in sorted(folder.rglob("*")):
            if not candidate.is_file() or candidate.suffix not in suffixes:
                continue
            text = read_text(candidate)
            matches = sorted(set(_HYPHENATED_AK_SYMBOL_RE.findall(text)))
            if matches:
                lint.fail(
                    candidate,
                    f"hyphenated ak.* symbol/label is forbidden by NC-SYMBOLLIT-001: {matches[:5]}",
                )
    id_reg_path = ARTIFACTS / "registry" / "id-kind-registry.json"
    id_reg = load_json(lint, id_reg_path)
    if isinstance(id_reg, dict):
        id_kind_set = {
            r["kind"] for r in id_reg.get("id_kinds", [])
            if isinstance(r, dict) and isinstance(r.get("kind"), str)
        }
        special_set = {
            r["kind"] for r in id_reg.get("special_forms", [])
            if isinstance(r, dict) and isinstance(r.get("kind"), str)
        }
        overlap = sorted(id_kind_set & special_set)
        if overlap:
            lint.fail(id_reg_path, f"id_kinds and special_forms must be disjoint; overlap={overlap}")


def check_registries(lint: Lint) -> dict[str, set[str]]:
    check_zero_hyphenated_ak_symbols(lint)
    check_ordinary_realm_bootstrap_carrier(lint)
    check_mimi_admission_guards(lint)
    check_mimi_room_binding_migration(lint)
    event_path = ARTIFACTS / "registry" / "event-kind-registry.json"
    schema_path = ARTIFACTS / "registry" / "schema-registry.json"
    track_path = ARTIFACTS / "registry" / "contract-registry.json"
    id_path = ARTIFACTS / "registry" / "id-kind-registry.json"
    operation_path = ARTIFACTS / "registry" / "operation-registry.json"
    profile_path = ARTIFACTS / "profiles" / "conformance-profiles.json"
    constraint_schema_path = ARTIFACTS / "schemas" / "grant-constraint.schema.json"

    event_registry = load_json(lint, event_path) or {}
    schema_registry = load_json(lint, schema_path) or {}
    track_registry = (load_json(lint, track_path) or {}).get("track_name_registry", {}) or {}
    id_registry = load_json(lint, id_path) or {}
    operation_registry = load_json(lint, operation_path) or {}
    profile_registry = load_json(lint, profile_path) or {}
    constraint_schema = load_json(lint, constraint_schema_path) or {}

    event_rows = event_registry.get("event_kinds", [])
    event_kinds = unique_values(lint, event_path, event_rows, "event_kind")
    event_by_kind = {
        row.get("event_kind"): row
        for row in event_rows
        if isinstance(row, dict) and isinstance(row.get("event_kind"), str)
    }
    kind_pattern = re.compile(event_registry.get("kind_pattern", r"^ak\.[a-z0-9_]+(\.[a-z0-9_]+)*$"))
    wire_scopes = set((event_registry.get("wire_scope_definitions") or {}).keys())
    for row in event_by_kind.values():
        kind = row["event_kind"]
        if not kind_pattern.fullmatch(kind):
            lint.fail(event_path, f"event_kind does not match kind_pattern: {kind}")
        wire_scope = row.get("wire_scope")
        if wire_scope not in wire_scopes:
            lint.fail(event_path, f"{kind} has unknown wire_scope {wire_scope!r}")
        # Every removed typed-state member is caught on the row here and
        # nowhere else. The clean break replaced `cell_writes[]` with
        # `state_writes[]`, whose grammar is closed in
        # proof_context_schemas.check_result_write_contracts; everything this
        # loop used to do past this point walked the old array, so it had been
        # iterating an absent key on all 147 rows and saying nothing.
        # `concurrency_class` is here from the retired
        # check_concurrency_class_closure, and `cell_writes` itself is here
        # because the array name is as removed as its members were: the guard
        # used to sit behind `if "cell_writes" not in row`, which is exactly
        # the wrong way round once the key is the thing being forbidden.
        legacy = sorted(
            set(row)
            & {
                "bottom",
                "cell_family",
                "cell_subject",
                "cell_writes",
                "concurrency_class",
                "effect_projection",
                "initial_value",
                "plane",
                "sealed",
                "state_model",
                "value_projection",
            }
        )
        if legacy:
            lint.fail(event_path, f"{kind} carries removed typed-state fields {legacy}")
    schema_rows = schema_registry.get("schemas", [])
    schema_ids = unique_values(lint, schema_path, schema_rows, "schema")
    schema_refs_by_file: dict[str, set[str]] = {}
    declared_wire_binding_kinds = {
        "account_data_plaintext",
        "signed_http_header",
        "account_data_storage",
        "client_fragment",
        "dynamic_schema_ref",
        "mls_encrypted_payload",
        "signal_plaintext_dispatch",
        "standalone_schema_alias",
    }
    for row in schema_rows if isinstance(schema_rows, list) else []:
        if not isinstance(row, dict):
            continue
        schema_id = row.get("schema")
        schema_status = row.get("status", "active")
        if schema_status != "active":
            lint.fail(schema_path, f"{schema_id!r} schema status must be active; historical compatibility rows are forbidden")
        file_ref = row.get("file")
        fragment = row.get("fragment")
        consumer_binding = row.get("consumer_binding")
        if isinstance(schema_id, str) and not SCHEMA_ID_RE.fullmatch(schema_id):
            lint.fail(schema_path, f"schema_id has invalid format: {schema_id}")
        if not isinstance(file_ref, str) or not file_ref:
            lint.fail(schema_path, f"{schema_id!r} has missing file")
            continue
        if Path(file_ref).is_absolute() or ".." in Path(file_ref).parts:
            lint.fail(schema_path, f"{schema_id} file must stay inside artifacts/: {file_ref}")
            continue
        target = ARTIFACTS / file_ref
        if not target.exists():
            lint.fail(schema_path, f"{schema_id} file does not exist: {file_ref}")
        elif target.suffix == ".json":
            document = load_json(lint, target)
            if "fragment" in row:
                if not isinstance(fragment, str) or not fragment.startswith("#/"):
                    lint.fail(schema_path, f"{schema_id} fragment must start with '#/': {fragment!r}")
                elif document is not None:
                    try:
                        resolved = resolve_json_pointer(document, fragment)
                    except (KeyError, TypeError, ValueError):
                        lint.fail(schema_path, f"{schema_id} fragment does not resolve in {file_ref}: {fragment}")
                    else:
                        if not isinstance(resolved, (dict, bool)):
                            lint.fail(schema_path, f"{schema_id} fragment must resolve to an object or boolean schema")
        if (
            file_ref.endswith("current-state.schema.json")
            and isinstance(fragment, str)
            and fragment
        ):
            # This registry lists wire schemas.  A current state's VALUE
            # is a reducer output whose only registered read path is the
            # `value_schema_ref` pointer on that family's `state_writes[]`
            # rows, so an id of its own would make one value shape look like a
            # signed wire object and invite binding by id instead of by the
            # write contract.  A whole-document row is still fine -- that is
            # `ak.schema.current_state.v1` -- which is why this rejects a
            # fragment rather than the file.
            lint.fail(
                schema_path,
                f"{schema_id} registers one current state value as a schema id; a value shape "
                "is named only by the value_schema_ref JSON Pointer on its family's state_writes[] "
                "rows (zh/sync/current-state.md section 1)",
            )
        if isinstance(fragment, str) or fragment is None:
            effective_fragment = fragment or ""
            seen_fragments = schema_refs_by_file.setdefault(file_ref, set())
            if effective_fragment in seen_fragments:
                lint.fail(
                    schema_path,
                    f"{schema_id} duplicates effective schema reference {file_ref}{effective_fragment}",
                )
            seen_fragments.add(effective_fragment)
        if consumer_binding is not None:
            if not isinstance(consumer_binding, dict):
                lint.fail(schema_path, f"{schema_id} consumer_binding must be an object")
            else:
                binding_kind = consumer_binding.get("kind")
                if binding_kind == "prose_only":
                    if not isinstance(consumer_binding.get("rationale"), str) or not consumer_binding[
                        "rationale"
                    ]:
                        lint.fail(
                            schema_path,
                            f"{schema_id} prose_only consumer_binding must state a rationale",
                        )
                elif binding_kind in declared_wire_binding_kinds:
                    for field in ("selector", "normative_ref"):
                        if not isinstance(consumer_binding.get(field), str) or not consumer_binding[field]:
                            lint.fail(
                                schema_path,
                                f"{schema_id} {binding_kind} consumer_binding must declare {field}",
                            )
                else:
                    lint.fail(
                        schema_path,
                        f"{schema_id} has unknown consumer_binding kind {binding_kind!r}",
                    )

    # Reverse closure: every schema file under
    # artifacts/schemas is the `file` of at least one schema-registry row. The
    # forward check above only proves rows point at files; a renamed or newly
    # added file that no row names has a $id and a $ref audience but no
    # schema_id, so consumers that walk the registry never see it.
    registered_files = {
        row.get("file")
        for row in schema_rows
        if isinstance(row, dict) and isinstance(row.get("file"), str)
    }
    for schema_file in sorted((ARTIFACTS / "schemas").glob("*.schema.json")):
        file_ref = f"schemas/{schema_file.name}"
        if file_ref not in registered_files:
            lint.fail(
                schema_path,
                f"{file_ref} exists but no schema-registry row names it; "
                "register a schema_id for it or delete the file",
            )

    id_rows = id_registry.get("id_kinds", [])
    id_kinds = unique_values(lint, id_path, id_rows, "kind")
    producer_contract = id_registry.get("producer_allocated_identity_contract")
    expected_producer_contract = {
        "identity_key": ["mint_authority", "typed_id"],
        "mint_authority_source": "accepted_genesis_proof_signer_did",
        "bare_typed_id_resolution": "forbidden",
        "same_authority_exact_replay": "idempotent",
        "same_authority_conflicting_binding": "reject_and_quarantine",
        "cross_authority_same_uuid": "distinct_identity",
        "atomic_reservation_required": True,
        "signature_binding_required": True,
    }
    if not isinstance(producer_contract, dict):
        lint.fail(id_path, "producer_allocated_identity_contract must be an object")
    else:
        for field, expected in expected_producer_contract.items():
            if producer_contract.get(field) != expected:
                lint.fail(
                    id_path,
                    f"producer_allocated_identity_contract.{field} must equal {expected!r}",
                )
        if not isinstance(producer_contract.get("security_rationale"), str) or not producer_contract[
            "security_rationale"
        ]:
            lint.fail(id_path, "producer_allocated_identity_contract.security_rationale is required")
        expected_suite = {
            "vector": "ak.vector.object_identity.producer_allocated_collision.v1",
            "fixture": "producer-allocated-identity-collision-fixture.json",
            "parameter_source": "id_kind_registry.id_kinds[id_form=producer_allocated]",
        }
        if producer_contract.get("conformance_suite") != expected_suite:
            lint.fail(
                id_path,
                "producer_allocated_identity_contract.conformance_suite must use the registry-parameterized suite",
            )
    event_derived_id_kinds = {
        row.get("kind")
        for row in (id_rows if isinstance(id_rows, list) else [])
        if isinstance(row, dict) and row.get("id_form") == "event_derived"
    }
    id_by_kind = {
        row.get("kind"): row
        for row in (id_rows if isinstance(id_rows, list) else [])
        if isinstance(row, dict) and isinstance(row.get("kind"), str)
    }
    expected_wire_form_generation = {
        "producer_allocated": "ak:<kind>:<uuidv7>",
        "issuer_allocated": "ak:<kind>:<uuidv7>",
        "event_derived": "ak:<kind>:<44-char-event-token>",
        "suite_tagged_full_digest": "ak:<kind>:<44-char-suite-tagged-full-digest-token>",
    }
    if id_registry.get("wire_form_generation") != expected_wire_form_generation:
        lint.fail(
            id_path,
            "id_kind_registry.wire_form_generation must declare the canonical v1 forms",
        )
    for row in id_rows if isinstance(id_rows, list) else []:
        if not isinstance(row, dict):
            continue
        kind = row.get("kind")
        wire_form = row.get("wire_form")
        if isinstance(kind, str) and not re.fullmatch(r"[a-z0-9_]+", kind):
            lint.fail(id_path, f"id kind has invalid format: {kind}")
        if isinstance(kind, str) and isinstance(wire_form, str) and not wire_form.startswith(f"ak:{kind}:"):
            lint.fail(id_path, f"{kind} wire_form must start with ak:{kind}:")
        id_form = row.get("id_form")
        template = expected_wire_form_generation.get(id_form)
        if isinstance(kind, str) and isinstance(template, str):
            expected_wire_form = template.replace("<kind>", kind)
            if wire_form != expected_wire_form:
                lint.fail(
                    id_path,
                    f"{kind} wire_form must be generated from id_form={id_form}: {expected_wire_form}",
                )

    # Bidirectional registry/schema guard: each kind must have its exact physical
    # carrier and must not retain the retired opposite carrier. This closes the gap where
    # registry generation was correct but an independently hand-written schema
    # still accepted the retired physical form.
    schema_patterns: set[str] = set()

    def collect_schema_patterns(value: object) -> None:
        if isinstance(value, dict):
            pattern = value.get("pattern")
            if isinstance(pattern, str):
                schema_patterns.add(pattern)
            for child in value.values():
                collect_schema_patterns(child)
        elif isinstance(value, list):
            for child in value:
                collect_schema_patterns(child)

    for schema_file in sorted((ARTIFACTS / "schemas").glob("*.json")):
        schema_document = load_json(lint, schema_file)
        if schema_document is not None:
            collect_schema_patterns(schema_document)
    for kind, row in id_by_kind.items():
        if row.get("id_form") not in {
            "event_derived",
            "suite_tagged_full_digest",
            "issuer_allocated",
        }:
            continue
        escaped_kind = re.escape(kind)
        token_pattern = rf"^ak:{escaped_kind}:[A-Za-z0-9_-]{{44}}$"
        uuid_pattern = (
            rf"^ak:{escaped_kind}:[0-9a-f]{{8}}-[0-9a-f]{{4}}-7[0-9a-f]{{3}}-"
            rf"[89ab][0-9a-f]{{3}}-[0-9a-f]{{12}}$"
        )
        if row.get("id_form") == "issuer_allocated":
            if uuid_pattern not in schema_patterns:
                lint.fail(id_path, f"{kind} has no exact UUIDv7 schema carrier")
            if token_pattern in schema_patterns:
                lint.fail(id_path, f"{kind} schema still carries the retired 44-character digest form")
        else:
            if token_pattern not in schema_patterns:
                lint.fail(id_path, f"{kind} has no exact 44-character schema carrier")
            if uuid_pattern in schema_patterns:
                lint.fail(id_path, f"{kind} schema still carries the retired UUIDv7 form")

    # zh/models/common-fields.md section 6.0: an event-derived Event may
    # retype its event_id into more than one *different* typed ID kind.  The
    # full `ak:<kind>:<44-char-event-token>` is the identity key, so this is collision-free;
    # however the target set must be closed and one-per-kind.  Single-output
    # rows retain `id_kind`; multi-output rows use `id_kinds[]`.
    for event_kind, row in event_by_kind.items():
        single_target = row.get("id_kind")
        multiple_targets = row.get("id_kinds")
        if row.get("id_source") != "event_derived":
            # Conditional event/subject-derived rows (currently Realm) retain
            # a single shared id_kind and validate their branch table
            # separately.  Multi-output is defined only for event_derived.
            if multiple_targets is not None:
                lint.fail(event_path, f"{event_kind} id_kinds requires id_source=event_derived")
            continue
        if (single_target is None) == (multiple_targets is None):
            lint.fail(
                event_path,
                f"{event_kind} event_derived row must declare exactly one of id_kind or id_kinds",
            )
            continue
        if single_target is not None:
            targets = [single_target]
            if not isinstance(single_target, str) or not single_target:
                lint.fail(event_path, f"{event_kind} id_kind must be a non-empty string")
                continue
        else:
            if (
                not isinstance(multiple_targets, list)
                or not multiple_targets
                or not all(isinstance(target, str) and target for target in multiple_targets)
            ):
                lint.fail(event_path, f"{event_kind} id_kinds must be a non-empty string array")
                continue
            targets = multiple_targets
            if len(set(targets)) != len(targets):
                lint.fail(event_path, f"{event_kind} id_kinds must not repeat a typed ID kind")
        for target in targets:
            if target not in id_kinds:
                lint.fail(event_path, f"{event_kind} derives unregistered id kind {target!r}")
            elif target not in event_derived_id_kinds:
                lint.fail(
                    event_path,
                    f"{event_kind} derives {target!r}, whose id-kind row is not event_derived",
                )
            elif event_kind not in (id_by_kind[target].get("genesis_event_kinds") or []):
                lint.fail(
                    event_path,
                    f"{event_kind} -> {target!r} is missing from that id kind's genesis_event_kinds",
                )

    # The ID registry is the object-side join table.  Every Event-derived
    # object names all of its genesis Event kinds, and every such Event must
    # point back through id_kind/id_kinds.  This makes the mapping queryable in
    # either direction without prose search or two drifting hand-maintained
    # tables.  `event` is the sole self-content-derived kind rather than an
    # object created by a particular Event kind.
    for id_kind, row in id_by_kind.items():
        id_form = row.get("id_form")
        authority = row.get("identity_authority")
        genesis_kinds = row.get("genesis_event_kinds")
        if id_kind in ("session_grant", "widget_token") or id_form == "issuer_allocated":
            check_issuer_allocated_id_contract(lint, id_path, row, id_registry)
        if id_form == "event_derived" and id_kind == "event":
            if authority != "canonical_event_content" or genesis_kinds is not None:
                lint.fail(id_path, "event must use canonical_event_content and omit genesis_event_kinds")
            continue
        if id_form == "event_derived":
            if authority != "event":
                lint.fail(id_path, f"{id_kind} event_derived row must declare identity_authority=event")
            if (
                not isinstance(genesis_kinds, list)
                or not genesis_kinds
                or not all(isinstance(value, str) and value for value in genesis_kinds)
                or len(set(genesis_kinds)) != len(genesis_kinds)
            ):
                lint.fail(id_path, f"{id_kind} must declare unique non-empty genesis_event_kinds")
                continue
            for genesis_kind in genesis_kinds:
                genesis_row = event_by_kind.get(genesis_kind)
                if genesis_row is None:
                    lint.fail(id_path, f"{id_kind} names unknown genesis Event {genesis_kind}")
                    continue
                declared_targets = []
                if isinstance(genesis_row.get("id_kind"), str):
                    declared_targets.append(genesis_row["id_kind"])
                if isinstance(genesis_row.get("id_kinds"), list):
                    declared_targets.extend(genesis_row["id_kinds"])
                if genesis_row.get("id_source") != "event_derived" or id_kind not in declared_targets:
                    lint.fail(
                        id_path,
                        f"{id_kind} genesis Event {genesis_kind} does not point back to this id kind",
                    )
        elif id_form == "suite_tagged_full_digest":
            expected_authority = (
                "source_evidence" if id_kind == "notification_projection" else "issuer_record"
            )
            if authority != expected_authority:
                lint.fail(
                    id_path,
                    f"{id_kind} suite-tagged row must declare identity_authority={expected_authority}",
                )
            if genesis_kinds is not None:
                lint.fail(
                    id_path,
                    f"{id_kind} issuer-record row must omit genesis_event_kinds",
                )
            contract_ref = row.get("derivation_contract_ref")
            prefix = "#/id_kind_registry/"
            contract_name = (
                contract_ref[len(prefix) :]
                if isinstance(contract_ref, str) and contract_ref.startswith(prefix)
                else None
            )
            contract = id_registry.get(contract_name) if contract_name else None
            if not isinstance(contract, dict):
                lint.fail(
                    id_path,
                    f"{id_kind} has no registered suite_tagged_full_digest authority contract",
                )
                continue
            applies_to = contract.get("applies_to_id_kinds")
            if not isinstance(applies_to, list) or id_kind not in applies_to:
                lint.fail(
                    id_path,
                    f"{id_kind} derivation contract does not declare this id kind",
                )
            expected_storage_key = contract.get("storage_identity_key", contract.get("identity_key"))
            if row.get("storage_identity_key") != expected_storage_key:
                lint.fail(
                    id_path,
                    f"{id_kind} storage identity key does not match its derivation contract",
                )
            if id_kind == "notification_projection":
                if (contract.get("domain_separator") != "ak.notification_projection.identity.v1\n"
                    or contract.get("digest_suite_wire_code") != 1
                    or contract.get("canonicalization") != "json_jcs"):
                    lint.fail(id_path, "notification projection derivation parameters are invalid")
                answer = contract.get("known_answer", {})
                preimage = answer.get("preimage", {})
                # The frozen vector contains ASCII string leaves only, so
                # sorted compact JSON is byte-identical to RFC 8785 JCS.
                if set(preimage) != {"recipient_account_id", "scope_ref", "source_event_id", "notification_kind"}:
                    lint.fail(id_path, "notification projection KAT has an invalid preimage")
                else:
                    encoded = json.dumps(preimage, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    digest = hashlib.sha256(b"ak.notification_projection.identity.v1\n" + encoded).digest()
                    expected = "ak:notification_projection:" + base64.urlsafe_b64encode(b"\x01" + digest).decode("ascii")
                    if answer.get("notification_id") != expected:
                        lint.fail(id_path, "notification projection KAT digest does not match")
        elif id_form == "issuer_allocated":
            # The issuer contract is checked above even if a row regresses to a
            # different id_form; UUID shape alone never authenticates an issuer.
            pass
        elif id_form == "producer_allocated":
            if authority != "producer_signature":
                lint.fail(
                    id_path,
                    f"{id_kind} producer_allocated row must declare identity_authority=producer_signature",
                )
            if genesis_kinds is not None:
                lint.fail(id_path, f"{id_kind} producer_allocated row must omit genesis_event_kinds")
        elif authority is not None or genesis_kinds is not None:
            lint.fail(
                id_path,
                f"{id_kind} non-derived row must not declare derived identity authority/genesis fields",
            )

    special_id_kinds = unique_values(lint, id_path, id_registry.get("special_forms", []), "kind")

    operation_rows = operation_registry.get("operations", [])
    operation_ids = unique_values(lint, operation_path, operation_rows, "operation")
    high_security_policy = operation_registry.get("high_security_session_authentication_policy")
    if not isinstance(high_security_policy, dict):
        lint.fail(operation_path, "operation_registry.high_security_session_authentication_policy must be an object")
    else:
        if high_security_policy.get("applies_to_operation_id_prefix") != "ak.self.":
            lint.fail(operation_path, "high-security session policy must classify the ak.self. surface")
        if high_security_policy.get("protected_operation_default") != "rfc9421_session_public_key_required":
            lint.fail(operation_path, "high-security session policy must fail closed to RFC 9421 PoP")
        if "unauthenticated_public_projection_operations" in high_security_policy:
            lint.fail(operation_path, "the self surface does not allow unauthenticated operation exceptions")
    operation_http_map: dict[str, str] = {}
    for operation_id in operation_ids:
        if not OPERATION_ID_RE.fullmatch(operation_id):
            lint.fail(operation_path, f"operation_id has invalid format: {operation_id}")
            continue
        segments = operation_id.split(".")
        if len(segments) < 5 or segments[-1] != "v1":
            lint.fail(
                operation_path,
                f"operation_id must be ak.<surface>.<domain...>.<kind>.<action>.v1: {operation_id}",
            )
            continue
        if segments[-3] not in OPERATION_KINDS:
            lint.fail(
                operation_path,
                f"operation_id kind segment {segments[-3]!r} is not one of {sorted(OPERATION_KINDS)}: {operation_id}",
            )
        if segments[-2] in FORBIDDEN_OPERATION_ACTIONS:
            lint.fail(
                operation_path,
                f"operation_id action segment {segments[-2]!r} is an HTTP method name, not a protocol effect: {operation_id}",
            )
    for row in operation_rows if isinstance(operation_rows, list) else []:
        if not isinstance(row, dict):
            continue
        operation_id = row.get("operation")
        if not isinstance(operation_id, str) or operation_id not in operation_ids:
            continue
        http = row.get("http")
        if not isinstance(http, str) or not http:
            lint.fail(operation_path, f"{operation_id} missing http binding")
        else:
            operation_http_map[operation_id] = http
        from tools.pipeline.operation_http_contract import operation_row_http_contract_errors

        for err in operation_row_http_contract_errors(row):
            lint.fail(operation_path, err)
        if is_write_operation(operation_id):
            retry_safe = row.get("retry_safe")
            uncertain_outcome = row.get("uncertain_outcome")
            verification = uncertain_outcome.get("verification_operations") if isinstance(uncertain_outcome, dict) else None
            if verification is not None:
                strategy = uncertain_outcome.get("strategy")
                surface = operation_id.split(".")[1]
                if not (
                    type(verification) is list
                    and all(isinstance(target, str) and target in operation_ids and target.startswith(f"ak.{surface}.")
                            and (".read." in target or ".resource.get." in target or ".resource.head." in target)
                            for target in verification)
                    and len(set(verification)) == len(verification)
                    and ((strategy == "query_operation" and bool(verification) and "operation" not in uncertain_outcome)
                         or (strategy == "replay_same_operation" and not verification))
                ):
                    lint.fail(operation_path, f"{operation_id} has invalid same-surface verification_operations")
            if retry_safe is False:
                if not isinstance(uncertain_outcome, dict):
                    lint.fail(
                        operation_path,
                        f"{operation_id} has retry_safe=false and must declare uncertain_outcome",
                    )
                else:
                    strategy = uncertain_outcome.get("strategy")
                    allowed_strategies = {
                        "query_operation",
                        "reissue_material",
                        "revoke_then_reissue",
                        "manual_confirmation",
                        "drop_unconfirmed",
                    }
                    if strategy not in allowed_strategies:
                        lint.fail(
                            operation_path,
                            f"{operation_id} uncertain_outcome.strategy must be one of {sorted(allowed_strategies)}",
                        )
                    recovery_operation = uncertain_outcome.get("operation")
                    if strategy in {"query_operation", "reissue_material"}:
                        if recovery_operation not in operation_ids and not (strategy == "query_operation" and verification):
                            lint.fail(
                                operation_path,
                                f"{operation_id} uncertain_outcome references unknown operation {recovery_operation!r}",
                            )
                    elif "operation" in uncertain_outcome:
                        lint.fail(
                            operation_path,
                            f"{operation_id} uncertain_outcome strategy {strategy!r} must not declare operation_id",
                        )
                    if strategy == "revoke_then_reissue":
                        revoke_operation = uncertain_outcome.get("revoke_operation_id")
                        reissue_operation = uncertain_outcome.get("reissue_operation_id")
                        if revoke_operation not in operation_ids or reissue_operation not in operation_ids:
                            lint.fail(
                                operation_path,
                                f"{operation_id} revoke_then_reissue must reference known revoke and reissue operations",
                            )
                        if revoke_operation == reissue_operation:
                            lint.fail(
                                operation_path,
                                f"{operation_id} revoke_then_reissue must use distinct revoke and reissue operations",
                            )
                    elif "revoke_operation_id" in uncertain_outcome or "reissue_operation_id" in uncertain_outcome:
                        lint.fail(
                            operation_path,
                            f"{operation_id} uncertain_outcome strategy {strategy!r} must not declare revoke/reissue operation ids",
                        )
                    if strategy in {"reissue_material", "revoke_then_reissue"} and uncertain_outcome.get("requires_fresh_request_identity") is not True:
                        lint.fail(
                            operation_path,
                            f"{operation_id} {strategy} must require a fresh request identity",
                        )
            elif uncertain_outcome is not None:
                if not (
                    isinstance(uncertain_outcome, dict)
                    and uncertain_outcome.get("strategy") == "replay_same_operation"
                    and uncertain_outcome.get("operation") == operation_id
                    and uncertain_outcome.get("requires_same_request_identity_and_canonical_intent") is True
                ):
                    lint.fail(
                        operation_path,
                        f"{operation_id} retry-safe uncertain_outcome must use replay_same_operation with the same stable request identity and canonical intent",
                    )

    surface_classes = operation_registry.get("surface_classes")
    surface_groups = operation_registry.get("surface_groups")
    assigned_operations: dict[str, str] = {}
    if not isinstance(surface_classes, dict) or not surface_classes:
        lint.fail(operation_path, "operation registry missing surface_classes")
    if not isinstance(surface_groups, list) or not surface_groups:
        lint.fail(operation_path, "operation registry missing surface_groups")
    else:
        for index, row in enumerate(surface_groups):
            if not isinstance(row, dict):
                lint.fail(operation_path, f"surface_groups[{index}] must be an object")
                continue
            surface = row.get("surface")
            surface_class = row.get("surface_class")
            surface_operations = row.get("operations")
            if not isinstance(surface, str) or not surface:
                lint.fail(operation_path, f"surface_groups[{index}].surface must be a non-empty string")
                continue
            if not isinstance(surface_class, str) or (
                isinstance(surface_classes, dict) and surface_class not in surface_classes
            ):
                lint.fail(
                    operation_path,
                    f"surface_groups[{index}] has unknown surface_class {surface_class!r}",
                )
            if not isinstance(surface_operations, list) or not surface_operations:
                lint.fail(operation_path, f"surface_groups[{index}].operations must be a non-empty list")
                continue
            for operation_id in surface_operations:
                if not isinstance(operation_id, str) or not operation_id:
                    lint.fail(operation_path, f"surface_groups[{index}] contains invalid operation_id")
                    continue
                if operation_id not in operation_ids:
                    lint.fail(operation_path, f"surface_groups[{index}] references unknown operation_id {operation_id}")
                    continue
                prior = assigned_operations.get(operation_id)
                if prior is not None:
                    lint.fail(
                        operation_path,
                        f"operation_id {operation_id} assigned to multiple surface_groups: {prior}, {surface}",
                    )
                    continue
                assigned_operations[operation_id] = surface
        for operation_id in sorted(operation_ids - set(assigned_operations)):
            lint.fail(operation_path, f"operation_id missing from surface_groups: {operation_id}")

    profiles: set[str] = set()
    claimable_profiles: set[str] = set()
    if isinstance(profile_registry, dict):
        for key in ("implementation_profiles", "deployment_profiles", "hardening_profiles"):
            values = profile_registry.get(key)
            if isinstance(values, list):
                claimable_profiles.update(
                    item for item in values if isinstance(item, str) and item.startswith("ak.profile.")
                )
    for _, value, _ in walk_json(profile_registry):
        if isinstance(value, str) and value.startswith("ak.profile."):
            if value in event_kinds:
                continue
            profiles.add(value)
            if not PROFILE_ID_RE.fullmatch(value):
                lint.fail(profile_path, f"profile id has invalid format: {value}")

    track_rows = track_registry.get("track_names", [])
    track_names = unique_values(lint, track_path, track_rows, "track_name")
    active_track_names: set[str] = set()
    name_pattern = track_registry.get("name_pattern")
    try:
        compiled_track_name = re.compile(name_pattern) if isinstance(name_pattern, str) else None
    except re.error as exc:
        lint.fail(track_path, f"name_pattern is invalid: {exc}")
        compiled_track_name = None
    if compiled_track_name is None and not isinstance(name_pattern, str):
        lint.fail(track_path, "name_pattern must be a regex string")

    registered_schema_refs = {
        f"{file_ref}{fragment}"
        for file_ref, fragments in schema_refs_by_file.items()
        for fragment in fragments
    }
    for index, row in enumerate(track_rows if isinstance(track_rows, list) else []):
        if not isinstance(row, dict):
            continue
        track_name = row.get("track_name")
        status = row.get("status")
        if isinstance(track_name, str) and compiled_track_name is not None:
            if compiled_track_name.fullmatch(track_name) is None:
                lint.fail(track_path, f"track_names[{index}] has invalid track_name {track_name!r}")
        if status not in {"active", "deprecated"}:
            lint.fail(track_path, f"track_names[{index}].status must be active or deprecated")
        elif status == "active" and isinstance(track_name, str):
            active_track_names.add(track_name)

        owner = row.get("owner")
        if not isinstance(owner, dict):
            lint.fail(track_path, f"track_names[{index}].owner must be an object")
            continue
        owner_kind = owner.get("kind")
        if owner_kind == "schema":
            if set(owner) != {"kind", "schema_ref"}:
                lint.fail(
                    track_path,
                    f"track_names[{index}].owner kind=schema must contain only kind and schema_ref",
                )
            schema_ref = owner.get("schema_ref")
            if not isinstance(schema_ref, str) or schema_ref not in registered_schema_refs:
                lint.fail(
                    track_path,
                    f"track_names[{index}].owner.schema_ref does not resolve through schema-registry: {schema_ref!r}",
                )
        elif owner_kind == "profile":
            if set(owner) != {"kind", "profile"}:
                lint.fail(
                    track_path,
                    f"track_names[{index}].owner kind=profile must contain only kind and profile_id",
                )
            profile_id = owner.get("profile")
            if not isinstance(profile_id, str) or profile_id not in profiles:
                lint.fail(
                    track_path,
                    f"track_names[{index}].owner.profile_id does not resolve through conformance-profiles: {profile_id!r}",
                )
        else:
            lint.fail(
                track_path,
                f"track_names[{index}].owner.kind must be schema or profile",
            )

    strand_schema_path = ARTIFACTS / "schemas" / "strand.schema.json"
    strand_schema = load_json(lint, strand_schema_path) or {}
    track_name_schema = (
        strand_schema.get("$defs", {}).get("track_name", {})
        if isinstance(strand_schema, dict)
        else {}
    )
    schema_track_names = (
        track_name_schema.get("enum", [])
        if isinstance(track_name_schema, dict)
        else []
    )
    if (
        not isinstance(schema_track_names, list)
        or any(not isinstance(value, str) for value in schema_track_names)
        or len(schema_track_names) != len(set(schema_track_names))
    ):
        lint.fail(
            strand_schema_path,
            "$defs.track_name.enum must be a duplicate-free string array",
        )
    elif set(schema_track_names) != active_track_names:
        lint.fail(
            strand_schema_path,
            "$defs.track_name.enum must exactly equal active track-name-registry names: "
            f"schema={sorted(schema_track_names)!r}, registry={sorted(active_track_names)!r}",
        )
    tracks_property_names = (
        strand_schema.get("properties", {}).get("tracks", {}).get("propertyNames")
        if isinstance(strand_schema, dict)
        else None
    )
    if tracks_property_names != {"$ref": "#/$defs/track_name"}:
        lint.fail(
            strand_schema_path,
            "Strand.tracks.propertyNames must reference #/$defs/track_name",
        )

    track_vector_path = ARTIFACTS / "fixtures" / "state-reducer-hardening-fixture.json"
    track_vector_fixture = (
        load_json(lint, track_vector_path) or {}
        if track_vector_path.exists()
        else {
            "cases": [
                {
                    "vector": "ak.vector.strand_tracks_update.atomic.v1",
                    "input": {
                        "cases": [
                            {
                                "patch": [{"path": "tracks.unregistered.value"}],
                                "expected": {
                                    "decision": "reject",
                                    "reason": "schema_violation",
                                },
                            }
                        ]
                    },
                }
            ]
        }
    )
    vector_rows = (
        track_vector_fixture.get("cases", [])
        if isinstance(track_vector_fixture, dict)
        else []
    )
    track_vector = next(
        (
            row
            for row in vector_rows
            if isinstance(row, dict)
            and row.get("vector") == "ak.vector.strand_tracks_update.atomic.v1"
        ),
        None,
    )
    if not isinstance(track_vector, dict):
        lint.fail(track_vector_path, "missing strand_tracks_update atomic vector")
    else:
        vector_input = track_vector.get("input")
        cases = vector_input.get("cases") if isinstance(vector_input, dict) else None
        if not isinstance(cases, list):
            lint.fail(track_vector_path, "strand_tracks_update vector cases must be a list")
        else:
            has_unknown_rejection = False
            for case_index, case in enumerate(cases):
                if not isinstance(case, dict):
                    continue
                expected = case.get("expected")
                decision = expected.get("decision") if isinstance(expected, dict) else None
                reason = expected.get("reason") if isinstance(expected, dict) else None
                patch = case.get("patch")
                if not isinstance(patch, list):
                    continue
                for patch_index, operation in enumerate(patch):
                    path_value = operation.get("path") if isinstance(operation, dict) else None
                    match = (
                        re.fullmatch(r"tracks\.([a-z][a-z0-9_]{0,63})\.[a-z][a-z0-9_]*", path_value)
                        if isinstance(path_value, str)
                        else None
                    )
                    if match is None:
                        continue
                    vector_track_name = match.group(1)
                    if decision == "accept" and vector_track_name not in active_track_names:
                        lint.fail(
                            track_vector_path,
                            f"cases[{case_index}].patch[{patch_index}] accepts unregistered TrackName {vector_track_name!r}",
                        )
                    if (
                        decision == "reject"
                        and reason == "schema_violation"
                        and vector_track_name not in active_track_names
                    ):
                        has_unknown_rejection = True
            if not has_unknown_rejection:
                lint.fail(
                    track_vector_path,
                    "strand_tracks_update vector must reject an unregistered TrackName with schema_violation",
                )

    constraint_types: set[str] = set()
    constraint_type_schema = (
        constraint_schema.get("properties", {})
        if isinstance(constraint_schema, dict)
        else {}
    ).get("constraint_kind", {})
    enum_values = constraint_type_schema.get("enum") if isinstance(constraint_type_schema, dict) else None
    if isinstance(enum_values, list):
        constraint_types = {item for item in enum_values if isinstance(item, str)}
    if not constraint_types:
        lint.fail(constraint_schema_path, "constraint_kind enum must be non-empty")

    constraint_fields = set(
        constraint_schema.get("properties", {}).keys()
        if isinstance(constraint_schema, dict) and isinstance(constraint_schema.get("properties"), dict)
        else []
    )
    action_path = ARTIFACTS / "registry" / "capability-action-registry.json"
    action_registry = load_json(lint, action_path) or {}
    action_rows = action_registry.get("actions", []) if isinstance(action_registry, dict) else []
    capability_actions = {
        row.get("action")
        for row in action_rows
        if isinstance(row, dict) and isinstance(row.get("action"), str)
    }
    for row in action_rows:
        if not isinstance(row, dict):
            continue
        action = row.get("action", "<unknown>")
        for constraint_name in row.get("required_constraints", []) or []:
            if isinstance(constraint_name, str) and constraint_name not in constraint_fields:
                lint.fail(
                    action_path,
                    f"{action} required_constraints references unknown grant constraint field: {constraint_name}",
                )

    check_operation_bundles_and_features(lint)
    check_coordination_and_certification_tiers(lint, claimable_profiles)

    return {
        "event_kinds": event_kinds,
        "active_event_kinds": {
            row["event_kind"]
            for row in event_by_kind.values()
            if row.get("status") == "active"
        },
        "active_durable_event_kinds": {
            row["event_kind"]
            for row in event_by_kind.values()
            if row.get("status") == "active" and row.get("wire_scope") == "durable_event"
        },
        "active_event_wire_scopes": {
            row["event_kind"]: row.get("wire_scope")
            for row in event_by_kind.values()
            if row.get("status") == "active"
        },
        "schema_ids": schema_ids,
        "track_names": track_names,
        "active_track_names": active_track_names,
        "id_kinds": id_kinds,
        # Exact `<fixture file>#<json pointer>|<value>` triples the closed
        # exemption registry pins as deliberate negative vectors or wire-form
        # templates. A gate that rejects every unregistered spelling still has
        # to let a fixture publish the input it exists to reject, and the
        # registry is the only place that can say so per exact value.
        "fixture_typed_id_exemption_keys": {
            f"{pointer}|{value}"
            for (pointer, position, value) in fixture_typed_id_exemptions(lint)
            if position == "value"
        },
        # An Event token leads with the digest-suite wire code. Only the codes
        # the registry marks active are legal; `0x0` is permanently disabled, so
        # a placeholder token of zero bytes must not pass as an Event id.
        "active_digest_suite_wire_codes": {
            row.get("wire_code")
            for row in (
                load_json(lint, ARTIFACTS / "registry" / "digest-suite-registry.json") or {}
            ).get("suites", [])
            if isinstance(row, dict) and row.get("status") == "active"
        },
        "event_derived_id_kinds": event_derived_id_kinds,
        "digest_token_id_kinds": {
            row.get("kind")
            for row in (id_rows if isinstance(id_rows, list) else [])
            if isinstance(row, dict)
            and row.get("id_form") == "suite_tagged_full_digest"
        },
        "issuer_allocated_id_kinds": {
            row.get("kind")
            for row in (id_rows if isinstance(id_rows, list) else [])
            if isinstance(row, dict) and row.get("id_form") == "issuer_allocated"
        },
        "special_id_kinds": special_id_kinds,
        "operation_ids": operation_ids,
        "operation_http_map": operation_http_map,
        "profiles": profiles,
        "claimable_profiles": claimable_profiles,
        "constraint_types": constraint_types,
        "capability_actions": capability_actions,
    }


def operation_bundle_inclusion_errors(bundles: list) -> list[str]:
    """Require explicit same-role strict containment for shared wire pairs."""
    rows = {
        row["operation_bundle_id"]: row
        for row in bundles
        if isinstance(row, dict) and isinstance(row.get("operation_bundle_id"), str)
    }
    pairs = {
        identity: {
            (member["operation"], member["binding_kind"])
            for member in (row.get("members") if isinstance(row.get("members"), list) else [])
            if isinstance(member, dict)
            and isinstance(member.get("operation"), str)
            and isinstance(member.get("binding_kind"), str)
        }
        for identity, row in rows.items()
    }
    errors: list[str] = []
    declared: dict[str, list[str]] = {}
    valid: dict[str, list[str]] = {}
    for identity, row in rows.items():
        included = row.get("included_operation_bundle_ids", [])
        if "included_operation_bundle_ids" in row and (
            not isinstance(included, list)
            or not included
            or not all(isinstance(item, str) for item in included)
            or included != sorted(set(included))
        ):
            errors.append(f"{identity}.included_operation_bundle_ids must be non-empty, unique and canonical-sorted")
            continue
        declared[identity] = included
        valid[identity] = []
        for target in included:
            child = rows.get(target)
            if not re.fullmatch(r"ak\.operation_bundle(?:\.[a-z0-9_]+)+\.v1", target) or child is None:
                errors.append(f"{identity} includes unregistered bundle {target}")
            elif child.get("service_kind") != row.get("service_kind"):
                errors.append(f"{identity} includes a different service_kind bundle {target}")
            elif not pairs[target] or not pairs[target] < pairs[identity]:
                errors.append(f"{identity} must include a non-empty strict member subset: {target}")
            else:
                valid[identity].append(target)

    def reaches(graph: dict[str, list[str]], start: str, target: str) -> bool:
        pending = list(graph.get(start, []))
        seen: set[str] = set()
        while pending:
            current = pending.pop()
            if current == target:
                return True
            if current not in seen:
                seen.add(current)
                pending.extend(graph.get(current, []))
        return False

    for identity in declared:
        if reaches(declared, identity, identity):
            errors.append(f"operation bundle inclusion cycle: {identity}")
    identities = sorted(rows)
    for index, identity in enumerate(identities):
        for other in identities[index + 1:]:
            if rows[identity].get("service_kind") != rows[other].get("service_kind"):
                continue
            overlap = pairs[identity] & pairs[other]
            if overlap and not (
                reaches(valid, identity, other) or reaches(valid, other, identity)
            ):
                errors.append(f"{identity} overlaps {other} without declared strict inclusion on pairs {sorted(overlap)!r}")
    return errors


def deployment_errors(registry, profiles):
    """Preserve multiplicity through expansion, including the optional role boundaries."""
    bundles = {b["operation_bundle_id"]: b["members"] for b in registry["operation_bundles"]}
    requirements = profiles["profile_requirements"]
    station_prefix = "ak.operation_bundle.station."

    def role(name):
        return requirements["ak.profile." + name + ".v1"]

    def key(row):
        return row["direction"], row["operation"], row["binding_kind"]

    def provided(bundle):
        return Counter(("provide", m["operation"], m["binding_kind"]) for m in bundles[bundle])

    for name, bundle in [("mimi_interop", "station.mimi_interop"),
                         ("media_service_binding", "media_service.token_issuer"),
                         ("blob_node", "blob_node.blob_storage")]:
        current = Counter(map(key, role(name)["operation_requirements"]))
        expected = provided("ak.operation_bundle." + bundle + ".v1")
        if current != expected:
            yield f"{name}: missing {expected-current}, unexpected {current-expected}"

    runtime = [key(row) for row in role("agent_runtime")["operation_requirements"]
               if row["operation"].startswith("ak.self.")]
    if len(runtime) != 11 or any(row[0] != "consume" for row in runtime):
        yield "agent_runtime must consume the eleven self operations"

    station = role("station")
    core = Counter(key(r) for name in ("station", "core_event_store")
                   for r in role(name)["operation_requirements"] if r["direction"] == "provide")
    expected = provided(station_prefix + "core_base.v1")
    expected["provide", "ak.server.read.describe.v1", "http_json"] += 1
    if expected != core:
        yield f"station: missing {expected-core}, unexpected {core-expected}"
    groups = station["conditional_operation_requirements"]
    owners = Counter(b for group in groups.values() for b in group["provide"])
    all_optional = Counter(b for b in bundles if b.startswith(station_prefix) and b != station_prefix+"core_base.v1")
    if owners != all_optional:
        yield f"station conditions: missing {all_optional-owners}, unexpected {owners-all_optional}"
    for name in ("station", "media_service_binding"):
        seen = {key(r): "base" for r in role(name)["operation_requirements"]}
        for condition, group in role(name)["conditional_operation_requirements"].items():
            entries = [(None, key(r)) for r in group["operations"]]
            for direction in ("provide", "consume"):
                for bundle in group[direction]:
                    entries.extend((bundle, (direction, m["operation"], m["binding_kind"]))
                                   for m in bundles[bundle])
            for bundle, triple in entries:
                if triple in seen:
                    yield f"duplicate {(name, condition, bundle, *triple)} also in {seen[triple]}"
                seen[triple] = condition
    if groups["agent_action_home"]["consume"] != [station_prefix + "agent_action_governance.v1"]:
        yield "Home must consume the peer settlement"
    capture = role("media_service_binding")["conditional_operation_requirements"]["capture"]
    if (capture["provide"] or capture["consume"] != [station_prefix + "capture_blob.v1"]
            or list(map(key, capture["operations"])) != [("consume", "ak.peer.events.command.submit.v1", "http_json")]):
        yield "capture needs outbound upload and peer submit"


def check_operation_bundles_and_features(lint: Lint) -> None:
    """Validate the clean-break ServiceDescribe deployment catalogs."""
    operation_path = ARTIFACTS / "registry" / "operation-registry.json"
    binding_path = ARTIFACTS / "registry" / "contract-registry.json"
    service_path = ARTIFACTS / "registry" / "service-kind-registry.json"
    feature_path = ARTIFACTS / "registry" / "contract-registry.json"
    profile_path = ARTIFACTS / "profiles" / "conformance-profiles.json"
    operation_registry = load_json(lint, operation_path) or {}
    binding_registry = (load_json(lint, binding_path) or {}).get("binding_kind_registry", {}) or {}
    service_registry = load_json(lint, service_path) or {}
    feature_registry = (load_json(lint, feature_path) or {}).get("feature_registry", {}) or {}
    profile_registry = load_json(lint, profile_path) or {}
    try:
        for issue in deployment_errors(operation_registry, profile_registry):
            lint.fail(profile_path, issue)
    except (KeyError, TypeError, AttributeError) as exc:
        lint.fail(profile_path, f"invalid deployment conditions: {exc}")


    operations = {
        row.get("operation")
        for row in operation_registry.get("operations", [])
        if isinstance(row, dict) and isinstance(row.get("operation"), str)
    }
    bindings = {
        row.get("kind")
        for row in binding_registry.get("entries", [])
        if isinstance(row, dict) and row.get("status") in {"active", "candidate"}
    }
    service_kinds = {
        row.get("canonical_id")
        for row in service_registry.get("service_kinds", [])
        if isinstance(row, dict)
        and row.get("status") == "active"
        and "service_describe" in (row.get("valid_in") or [])
    }
    prototypes = {
        row.get("prototype_id")
        for row in operation_registry.get("deployment_prototypes", [])
        if isinstance(row, dict) and isinstance(row.get("prototype_id"), str)
    }
    bundle_pattern = re.compile(r"^ak\.operation_bundle(?:\.[a-z0-9_]+)+\.v1$")
    bundle_ids: set[str] = set()
    bundle_pairs: set[tuple[str, str]] = set()
    expected_bundle_keys = {
        "operation_bundle_id", "service_kind", "deployment_evidence", "members"
    }
    for index, bundle in enumerate(operation_registry.get("operation_bundles", [])):
        spot = f"operation_bundles[{index}]"
        if not isinstance(bundle, dict):
            lint.fail(operation_path, f"{spot} must be an object")
            continue
        if set(bundle) not in (expected_bundle_keys, expected_bundle_keys | {"included_operation_bundle_ids"}):
            lint.fail(operation_path, f"{spot} must use the closed bundle row shape")
        bundle_id = bundle.get("operation_bundle_id")
        service_kind = bundle.get("service_kind")
        if not isinstance(bundle_id, str) or not bundle_pattern.fullmatch(bundle_id):
            lint.fail(operation_path, f"{spot}.operation_bundle_id must be a registered current-v1 id")
            continue
        if bundle_id in bundle_ids:
            lint.fail(operation_path, f"duplicate operation bundle id: {bundle_id}")
        bundle_ids.add(bundle_id)
        if service_kind not in service_kinds:
            lint.fail(operation_path, f"{bundle_id} references unavailable service_kind {service_kind!r}")
        evidence = bundle.get("deployment_evidence")
        if not isinstance(evidence, list) or not evidence or len(evidence) != len(set(evidence)):
            lint.fail(operation_path, f"{bundle_id}.deployment_evidence must be non-empty and unique")
        else:
            for prototype_id in evidence:
                if isinstance(prototype_id, str) and prototype_id.split("#", 1)[0] in prototypes:
                    continue
                if isinstance(prototype_id, str) and prototype_id.startswith("normative:"):
                    file_ref = prototype_id.removeprefix("normative:").split("#", 1)[0]
                    if (SPEC_ROOT / file_ref).is_file():
                        continue
                lint.fail(operation_path, f"{bundle_id} references unknown deployment evidence {prototype_id!r}")
        members = bundle.get("members")
        if not isinstance(members, list) or not members:
            lint.fail(operation_path, f"{bundle_id}.members must be non-empty")
            continue
        canonical_members: list[tuple[str, str]] = []
        for member_index, member in enumerate(members):
            member_spot = f"{bundle_id}.members[{member_index}]"
            if not isinstance(member, dict) or set(member) != {"operation", "binding_kind"}:
                lint.fail(operation_path, f"{member_spot} must be a closed operation/binding pair")
                continue
            operation_id = member.get("operation")
            binding_kind = member.get("binding_kind")
            pair = (operation_id, binding_kind)
            canonical_members.append(pair)
            if operation_id not in operations:
                lint.fail(operation_path, f"{member_spot} references unknown operation {operation_id!r}")
            if binding_kind not in bindings:
                lint.fail(operation_path, f"{member_spot} references unknown binding {binding_kind!r}")
            bundle_pairs.add((str(operation_id), str(binding_kind)))
        if canonical_members != sorted(set(canonical_members)):
            lint.fail(operation_path, f"{bundle_id}.members must be unique and canonical-sorted")

    for error in operation_bundle_inclusion_errors(operation_registry.get("operation_bundles", [])):
        lint.fail(operation_path, error)
    discovery = operation_registry.get("discovery_bootstrap_binding")
    expected_bootstrap = {"operation": "ak.server.read.describe.v1", "binding_kind": "http_json"}
    if discovery != expected_bootstrap:
        lint.fail(operation_path, "root Describe must be the exact implicit HTTP/JSON bootstrap binding")
    else:
        describe = tuple(discovery[key] for key in ("operation", "binding_kind"))
        if describe in bundle_pairs:
            lint.fail(operation_path, "root Describe must not be a member of any advertised operation bundle")
        if describe[0] not in operations or describe[1] not in bindings:
            lint.fail(operation_path, "root Describe must reference a registered operation and binding")
        bundle_pairs.add(describe)
    uncovered_operations = sorted(operations - {operation_id for operation_id, _ in bundle_pairs})
    if uncovered_operations:
        lint.fail(
            operation_path,
            "registered operations absent from every operation bundle: "
            f"{uncovered_operations}",
        )

    bundles_by_id = {
        row.get("operation_bundle_id"): row
        for row in operation_registry.get("operation_bundles", [])
        if isinstance(row, dict) and isinstance(row.get("operation_bundle_id"), str)
    }
    surface_operations = {
        row.get("surface"): {
            operation_id
            for operation_id in row.get("operations", [])
            if isinstance(operation_id, str)
        }
        for row in operation_registry.get("surface_groups", [])
        if isinstance(row, dict) and isinstance(row.get("surface"), str)
    }

    def exact_http_members(bundle_id: str) -> set[str]:
        bundle = bundles_by_id.get(bundle_id)
        if not isinstance(bundle, dict):
            lint.fail(operation_path, f"required evidenced bundle is missing: {bundle_id}")
            return set()
        members = bundle.get("members")
        if not isinstance(members, list):
            return set()
        if any(
            not isinstance(member, dict) or member.get("binding_kind") != "http_json"
            for member in members
        ):
            lint.fail(operation_path, f"{bundle_id} must be an HTTP/JSON-only evidenced bundle")
        return {
            member.get("operation")
            for member in members
            if isinstance(member, dict) and isinstance(member.get("operation"), str)
        }

    directory_surface = surface_operations.get("directory_discovery", set())
    directory_public_read = exact_http_members("ak.operation_bundle.directory_service.public_read.v1")
    expected_public_read = {
        "ak.find.directory.read.describe.v1",
        "ak.find.directory.realm.read.resolve.v1",
        "ak.find.directory.realm.read.search.v1",
    }
    if directory_public_read != expected_public_read:
        lint.fail(operation_path, "directory_service.public_read must contain exactly the three registered read operations")
    if directory_public_read != directory_surface:
        lint.fail(operation_path, "directory_service.public_read must be the exact full read-only Directory discovery surface")
    auth_account_authority = exact_http_members(
        "ak.operation_bundle.station.account_gate_onboarding.v1"
    ) | exact_http_members("ak.operation_bundle.station.account_gate_erasure.v1")
    expected_auth_account_authority = {
        "ak.gate.account.identity_creation.command.abandon.v1",
        "ak.gate.account.erasure_request.command.create.v1",
        "ak.gate.account.erasure_request.command.recover.v1",
        "ak.gate.account.erasure_request.resource.get.v1",
        "ak.gate.account.read.onboarding.v1",
    }
    if auth_account_authority != expected_auth_account_authority:
        lint.fail(
            operation_path,
            "station.account_authority must exactly project Coauth's deployment-private Account Authority routes",
        )

    # Check the multiset before any helper turns it into a set. Mirrors in
    # other provider roles do not participate in the Station partition.
    station_partition = (
        "account_gate_onboarding", "account_gate_erasure", "account_gate_session_revocation",
        "account_gate_pairing_approval", "core_base", "media_relay", "media_issuer",
        "blob_presign", "blob_storage", "call_ice",
    )
    owners = {}
    for name in station_partition:
        bundle_id = f"ak.operation_bundle.station.{name}.v1"
        bundle = bundles_by_id.get(bundle_id, {})
        members = bundle.get("members")
        if not isinstance(members, list) or not members:
            lint.fail(operation_path, f"missing or empty Station bundle: {bundle_id}")
            continue
        for member in members:
            if not isinstance(member, dict) or not isinstance(member.get("operation"), str):
                lint.fail(operation_path, f"invalid member in {bundle_id}")
                continue
            op = member["operation"]
            if op in owners:
                lint.fail(operation_path, f"duplicate Station member {op}: {owners[op]}, {name}")
            owners[op] = name
            if member.get("binding_kind") != "http_json":
                lint.fail(operation_path, f"Station role {name} requires an HTTP/JSON binding for {op}")
    principal_core = exact_http_members("ak.operation_bundle.station.core_base.v1")
    leaked_role_operations = sorted(principal_core & directory_surface)
    if leaked_role_operations:
        lint.fail(
            operation_path,
            "station.http_core leaks directory role operations: "
            f"{leaked_role_operations}",
        )

    device_pairing_handoff = exact_http_members(
        "ak.operation_bundle.station.device_pairing_handoff_read.v1"
    )
    if device_pairing_handoff != surface_operations.get("device_pairing_handoff", set()):
        lint.fail(
            operation_path,
            "station.device_pairing_handoff must exactly project the complete device_pairing_handoff surface",
        )

    profiles = {
        row.get("profile")
        for row in profile_registry.get("profile_requirements", [])
        if isinstance(row, dict) and isinstance(row.get("profile"), str)
    }
    feature_pattern = re.compile(r"^ak\.feature(?:\.[a-z0-9_]+)+\.v1$")
    feature_ids: set[str] = set()
    expected_feature_keys = {
        "feature", "status", "defined_in", "service_kinds",
        "required_operation_pairs", "required_profiles", "required_limits",
        "semantic_guarantees", "conflicts",
    }
    for index, feature in enumerate(feature_registry.get("features", [])):
        spot = f"features[{index}]"
        if not isinstance(feature, dict):
            lint.fail(feature_path, f"{spot} must be an object")
            continue
        if set(feature) != expected_feature_keys:
            lint.fail(feature_path, f"{spot} must use the closed feature row shape")
        feature_id = feature.get("feature")
        if not isinstance(feature_id, str) or not feature_pattern.fullmatch(feature_id):
            lint.fail(feature_path, f"{spot}.feature_id must be an exact current-v1 id")
            continue
        if feature_id in feature_ids:
            lint.fail(feature_path, f"duplicate feature id: {feature_id}")
        feature_ids.add(feature_id)
        if feature.get("status") not in {"active", "test_only"}:
            lint.fail(feature_path, f"{feature_id}.status must be active or test_only")
        defined_in = feature.get("defined_in")
        if not isinstance(defined_in, str) or not (SPEC_ROOT / defined_in.split("#", 1)[0]).is_file():
            lint.fail(feature_path, f"{feature_id}.defined_in does not resolve: {defined_in!r}")
        for service_kind in feature.get("service_kinds", []) or []:
            if service_kind not in service_kinds:
                lint.fail(feature_path, f"{feature_id} references unknown service_kind {service_kind!r}")
        for pair in feature.get("required_operation_pairs", []) or []:
            if not isinstance(pair, dict) or set(pair) != {"operation", "binding_kind"}:
                lint.fail(feature_path, f"{feature_id} has a malformed required operation pair")
                continue
            exact_pair = (pair.get("operation"), pair.get("binding_kind"))
            if exact_pair not in bundle_pairs:
                lint.fail(feature_path, f"{feature_id} requires a pair absent from every bundle: {exact_pair!r}")
        for profile in feature.get("required_profiles", []) or []:
            if profile not in profiles:
                lint.fail(feature_path, f"{feature_id} references unknown profile {profile!r}")
        guarantees = feature.get("semantic_guarantees")
        if feature.get("status") == "active" and not feature.get("required_operation_pairs") and not guarantees:
            lint.fail(feature_path, f"{feature_id} is redundant: no operation prerequisite or semantic guarantee")
        conflicts = feature.get("conflicts")
        if not isinstance(conflicts, list) or len(conflicts) != len(set(conflicts)):
            lint.fail(feature_path, f"{feature_id}.conflicts must be a unique array")

    feature_token = re.compile(r"ak\.feature(?:\.[a-z0-9_]+)+\.v1")
    referenced: set[str] = set()
    for path in text_contract_files():
        referenced.update(feature_token.findall(read_text(path)))
    for feature_id in sorted(referenced - feature_ids):
        lint.fail(feature_path, f"unregistered exact feature token referenced by spec: {feature_id}")


COORDINATION_RELATION_ID_RE = re.compile(
    r"^ak\.coordination_relation\.[a-z0-9_]+\.[a-z0-9_]+\.v1$"
)
COORDINATION_RELATION_KEYS = frozenset(
    {
        "relation",
        "entry_service_kind",
        "target_service_kind",
        "entry_operation",
        "sub_operations",
        "execution_coupling",
        "request_receipt_binding",
        "durable_owner",
        "fence_transition",
        "crash_recovery_owner",
        "terminal_success_boundary",
        "error_translations",
    }
)
COORDINATION_EXECUTION_COUPLINGS = frozenset(
    {"synchronous_inline", "durable_outbox_async"}
)
ERROR_TRANSLATION_REQUIRED_KEYS = frozenset(
    {
        "sub_operation",
        "downstream_http_status",
        "downstream_error_code",
        "entry_http_status",
        "entry_error_code",
        "recovery_class",
    }
)
ERROR_TRANSLATION_OPTIONAL_KEYS = frozenset(
    {"downstream_reason_code", "entry_reason_code"}
)
from tools.pipeline.operation_http_contract import DEFAULT_RECOVERY_CLASSES, has_standard_self_session, outcome_override, signature_modes


def operation_http_contract_errors(rows: Any) -> list[str]:
    """Validate closed body_class, media-type, and read/write idempotency invariants on operation rows."""
    from tools.pipeline.operation_http_contract import operation_row_http_contract_errors

    if not isinstance(rows, list):
        return ["operations must be a list"]
    errors: list[str] = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append(f"operations[{index}] must be an object")
            continue
        errors.extend(operation_row_http_contract_errors(row))
    return errors


def _operation_reachable_error_codes(
    row: dict[str, Any],
    default_security: list[dict[str, Any]],
    projection: dict[str, Any],
    operation_specific: set[str],
    active_top_codes: dict[str, dict[str, Any]],
    active_reasons: dict[str, dict[str, Any]],
) -> tuple[dict[str, set[int]], dict[str, tuple[str | None, int | None]]]:
    """Compute reachable top-level error_code -> {http_status} and reason_code -> (problem_code, status)."""
    raw_codes: set[str] = set(projection.get("all_bindings", []))
    raw_codes.update(operation_specific)
    binding = row.get("http_binding") if isinstance(row.get("http_binding"), dict) else {}
    security = {
        scheme
        for alternative in (binding.get("security", default_security) or [])
        if isinstance(alternative, dict)
        for scheme in alternative
    }
    if signature_modes(row["operation"], security):
        raw_codes.update(projection.get("http_message_signature_bindings", []))
    if security:
        raw_codes.update(projection.get("protected_bindings", []))
    if "SessionGrantAuth" in security:
        raw_codes.update(projection.get("session_grant_bindings", []))
    if has_standard_self_session(row["operation"], security):
        raw_codes.update(projection.get("self_session_endpoint_bindings", []))
    if row.get("body_class") == "non_streaming_json" and binding.get("requestBody"):
        raw_codes.update(projection.get("json_request_body", []))
    if binding.get("parameters") or binding.get("requestBody"):
        raw_codes.update(projection.get("parameterized_bindings", []))
    if any(
        isinstance(param, dict) and param.get("in") == "query"
        for param in (binding.get("parameters") or [])
    ):
        raw_codes.update(projection.get("query_parameters", ["query_invalid"]))
    if is_write_operation(row["operation"]):
        raw_codes.update(projection.get("mutating_bindings", []))
    issuance_ops = set(projection.get("issuance_operations", []))
    issuance = row.get("operation") in issuance_ops
    if issuance:
        raw_codes.update(projection.get("account_issuance", []))
    context = "session_issuance_or_refresh" if issuance else "protected_resource"

    top_statuses: dict[str, set[int]] = {}
    reason_info: dict[str, tuple[str | None, int | None]] = {}
    for token in raw_codes:
        if token in active_reasons:
            reason_row = active_reasons[token]
            parent = reason_row.get("problem_code")
            if override := outcome_override(row["operation"], token, parent):
                parent = override[0]
            if isinstance(parent, str) and parent in active_top_codes:
                raw_codes_parent = active_top_codes[parent]
                parent_status = int(
                    (raw_codes_parent.get("http_status_by_context") or {}).get(
                        context, raw_codes_parent["http_status"]
                    )
                )
                status = int(reason_row.get("response_status", parent_status))
                top_statuses.setdefault(parent, set()).add(status)
                reason_info[token] = (parent, status)
            else:
                explicit_status = reason_row.get("response_status")
                reason_info[token] = (
                    parent if isinstance(parent, str) else None,
                    int(explicit_status) if type(explicit_status) is int else None,
                )
        if token in active_top_codes:
            code_row = active_top_codes[token]
            if code_row.get("scope") == "service_call" and token not in operation_specific:
                continue
            status = int(
                (code_row.get("http_status_by_context") or {}).get(
                    context, code_row["http_status"]
                )
            )
            top_statuses.setdefault(token, set()).add(status)
    return top_statuses, reason_info


def coordination_relation_errors(
    operation_registry: dict[str, Any],
    service_registry: dict[str, Any],
    error_registry: dict[str, Any],
    error_mapping: dict[str, Any],
    allowed_recovery_classes: set[str] | frozenset[str] = DEFAULT_RECOVERY_CLASSES,
    default_security: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Validate closed cross-service coordination_relations closure over canonical registries."""
    relations = operation_registry.get("coordination_relations")
    if not isinstance(relations, list) or not relations:
        return ["operation_registry.coordination_relations must be a non-empty list"]

    active_service_kinds = {
        row.get("canonical_id")
        for row in (service_registry.get("service_kinds") or [])
        if isinstance(row, dict)
        and row.get("status") == "active"
        and "service_describe" in (row.get("valid_in") or [])
        and isinstance(row.get("canonical_id"), str)
    }
    operations_by_id = {
        row["operation"]: row
        for row in (operation_registry.get("operations") or [])
        if isinstance(row, dict) and isinstance(row.get("operation"), str)
    }
    provided_by_service: dict[str, set[str]] = {kind: set() for kind in active_service_kinds}
    for bundle in operation_registry.get("operation_bundles") or []:
        if not isinstance(bundle, dict):
            continue
        sk = bundle.get("service_kind")
        if sk not in provided_by_service:
            continue
        for member in bundle.get("members") or []:
            if isinstance(member, dict) and isinstance(member.get("operation"), str):
                provided_by_service[sk].add(member["operation"])
    bootstrap = operation_registry.get("discovery_bootstrap_binding")
    if isinstance(bootstrap, dict) and isinstance(bootstrap.get("operation"), str):
        for sk in provided_by_service:
            provided_by_service[sk].add(bootstrap["operation"])

    active_top_codes = {
        row["code"]: row
        for row in (error_registry.get("codes") or [])
        if isinstance(row, dict)
        and row.get("status") == "active"
        and isinstance(row.get("code"), str)
        and type(row.get("http_status")) is int
    }
    active_reasons = {
        row["code"]: row
        for row in (error_registry.get("reason_codes") or [])
        if isinstance(row, dict)
        and row.get("status") == "active"
        and isinstance(row.get("code"), str)
    }
    op_specific_map = {
        row["operation"]: {
            code for code in (row.get("operation_specific") or []) if isinstance(code, str)
        }
        for row in (error_mapping.get("operations") or [])
        if isinstance(row, dict) and isinstance(row.get("operation"), str)
    }
    projection = error_mapping.get("http_projection") or {}
    fallback_security = (
        default_security
        if isinstance(default_security, list)
        else [{"SessionGrantAuth": [], "DpopProof": []}]
    )
    reachable_cache: dict[
        str, tuple[dict[str, set[int]], dict[str, tuple[str | None, int | None]]]
    ] = {}

    def reachable_for(
        op_id: str,
    ) -> tuple[dict[str, set[int]], dict[str, tuple[str | None, int | None]]]:
        if op_id not in reachable_cache:
            reachable_cache[op_id] = _operation_reachable_error_codes(
                operations_by_id[op_id],
                fallback_security,
                projection,
                op_specific_map.get(op_id, set()),
                active_top_codes,
                active_reasons,
            )
        return reachable_cache[op_id]

    errors: list[str] = []
    seen_relations: set[str] = set()
    receipt = "ak.peer.erasure_receipt.command.submit.v1"
    required_routes = {
        "ak.coordination_relation.account_authority.status_erasure_propagation.v1":
            "ak.gate.account.erasure_request.command.create.v1",
        "ak.coordination_relation.station_federation.account_erasure_feedback.v1":
            "ak.peer.account_status.command.submit.v1",
        "ak.coordination_relation.station_federation.event_erasure_propagation.v1":
            "ak.self.events.command.submit.v1",
        "ak.coordination_relation.station_federation.event_erasure_feedback.v1":
            "ak.peer.events.command.submit.v1",
    }
    graph: dict[str, set[str]] = {}
    for index, row in enumerate(relations):
        spot = f"coordination_relations[{index}]"
        if not isinstance(row, dict):
            errors.append(f"{spot} must be an object")
            continue
        if set(row) != COORDINATION_RELATION_KEYS:
            missing = sorted(COORDINATION_RELATION_KEYS - set(row))
            extra = sorted(set(row) - COORDINATION_RELATION_KEYS)
            errors.append(
                f"{spot} must use the closed coordination relation shape "
                f"(missing={missing}, extra={extra})"
            )
            continue
        relation_id = row.get("relation")
        if not isinstance(relation_id, str) or not COORDINATION_RELATION_ID_RE.fullmatch(relation_id):
            errors.append(f"{spot}.relation has invalid canonical identifier {relation_id!r}")
            continue
        if relation_id in seen_relations:
            errors.append(f"duplicate coordination relation {relation_id!r}")
        seen_relations.add(relation_id)

        entry_sk = row.get("entry_service_kind")
        target_sk = row.get("target_service_kind")
        if entry_sk not in active_service_kinds:
            errors.append(f"{relation_id}: unknown entry_service_kind {entry_sk!r}")
        if target_sk not in active_service_kinds:
            errors.append(f"{relation_id}: unknown target_service_kind {target_sk!r}")

        entry_op = row.get("entry_operation")
        if not isinstance(entry_op, str) or entry_op not in operations_by_id:
            errors.append(f"{relation_id}: entry_operation {entry_op!r} is not a registered operation")
        else:
            entry_http = str(operations_by_id[entry_op].get("http", ""))
            if " /_arkret/" not in entry_http:
                errors.append(
                    f"{relation_id}: entry_operation {entry_op!r} must bind a registered /_arkret/* endpoint"
                )
            if entry_sk in provided_by_service and entry_op not in provided_by_service[entry_sk]:
                errors.append(
                    f"{relation_id}: entry_operation {entry_op!r} is not provided by entry_service_kind {entry_sk!r}"
                )

        sub_ops = row.get("sub_operations")
        valid_sub_ops: set[str] = set()
        if (
            not isinstance(sub_ops, list)
            or not sub_ops
            or not all(isinstance(item, str) for item in sub_ops)
            or len(sub_ops) != len(set(sub_ops))
        ):
            errors.append(
                f"{relation_id}: sub_operations must be a non-empty duplicate-free string list"
            )
        else:
            for sub_op in sub_ops:
                if sub_op not in operations_by_id:
                    errors.append(
                        f"{relation_id}: sub_operation {sub_op!r} is not a registered operation"
                    )
                    continue
                sub_http = str(operations_by_id[sub_op].get("http", ""))
                if " /_arkret/" not in sub_http:
                    errors.append(
                        f"{relation_id}: sub_operation {sub_op!r} must bind a registered /_arkret/* endpoint"
                    )
                if target_sk in provided_by_service and sub_op not in provided_by_service[target_sk]:
                    errors.append(
                        f"{relation_id}: sub_operation {sub_op!r} is not provided by target_service_kind {target_sk!r}"
                    )
                valid_sub_ops.add(sub_op)

        if isinstance(entry_op, str):
            graph.setdefault(entry_op, set()).update(valid_sub_ops)
        if receipt in valid_sub_ops and (
            required_routes.get(relation_id) != entry_op
            or row.get("execution_coupling") != "durable_outbox_async"
            or entry_sk != "station" or target_sk != "station"
        ):
            errors.append(f"{relation_id}: unregistered erasure delivery direction or coupling")
        if relation_id in required_routes and receipt not in valid_sub_ops:
            errors.append(f"{relation_id}: missing erasure receipt delivery")
        if row.get("execution_coupling") not in COORDINATION_EXECUTION_COUPLINGS:
            errors.append(
                f"{relation_id}: execution_coupling must be one of {sorted(COORDINATION_EXECUTION_COUPLINGS)}"
            )
        for text_key in (
            "request_receipt_binding",
            "durable_owner",
            "fence_transition",
            "crash_recovery_owner",
            "terminal_success_boundary",
        ):
            val = row.get(text_key)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{relation_id}: {text_key} must be a non-empty string")

        translations = row.get("error_translations")
        if not isinstance(translations, list) or not translations:
            errors.append(f"{relation_id}: error_translations must be a non-empty list")
            continue
        for t_idx, trans in enumerate(translations):
            t_spot = f"{relation_id}.error_translations[{t_idx}]"
            if not isinstance(trans, dict):
                errors.append(f"{t_spot} must be an object")
                continue
            missing_req = ERROR_TRANSLATION_REQUIRED_KEYS - set(trans)
            extra_keys = set(trans) - (
                ERROR_TRANSLATION_REQUIRED_KEYS | ERROR_TRANSLATION_OPTIONAL_KEYS
            )
            if missing_req or extra_keys:
                errors.append(
                    f"{t_spot} has invalid keys (missing={sorted(missing_req)}, extra={sorted(extra_keys)})"
                )
                continue
            sub_op = trans.get("sub_operation")
            if not isinstance(sub_op, str) or sub_op not in valid_sub_ops:
                errors.append(f"{t_spot}.sub_operation {sub_op!r} must be listed in sub_operations")
                continue
            if trans.get("recovery_class") not in allowed_recovery_classes:
                errors.append(
                    f"{t_spot}.recovery_class {trans.get('recovery_class')!r} is not a registered recovery class"
                )
            down_status = trans.get("downstream_http_status")
            down_code = trans.get("downstream_error_code")
            down_reason = trans.get("downstream_reason_code")
            sub_top, sub_reasons = reachable_for(sub_op)
            if (
                type(down_status) is not int
                or not isinstance(down_code, str)
                or down_status not in sub_top.get(down_code, set())
            ):
                errors.append(
                    f"{t_spot}: downstream ({down_status}, {down_code!r}) is not reachable on {sub_op}"
                )
            if down_reason is not None:
                mapped = sub_reasons.get(down_reason) if isinstance(down_reason, str) else None
                if (
                    not isinstance(down_reason, str)
                    or down_reason not in active_reasons
                    or mapped is None
                    or (mapped[0] is not None and mapped[0] != down_code)
                    or (mapped[1] is not None and mapped[1] != down_status)
                ):
                    errors.append(
                        f"{t_spot}: downstream_reason_code {down_reason!r} is not mapped to "
                        f"({down_status}, {down_code!r}) on {sub_op}"
                    )

            if isinstance(entry_op, str) and entry_op in operations_by_id:
                entry_status = trans.get("entry_http_status")
                entry_code = trans.get("entry_error_code")
                entry_reason = trans.get("entry_reason_code")
                ent_top, ent_reasons = reachable_for(entry_op)
                if (
                    type(entry_status) is not int
                    or not isinstance(entry_code, str)
                    or entry_status not in ent_top.get(entry_code, set())
                ):
                    errors.append(
                        f"{t_spot}: entry ({entry_status}, {entry_code!r}) is not reachable on {entry_op}"
                    )
                if entry_reason is not None:
                    ent_mapped = (
                        ent_reasons.get(entry_reason) if isinstance(entry_reason, str) else None
                    )
                    if (
                        not isinstance(entry_reason, str)
                        or entry_reason not in active_reasons
                        or ent_mapped is None
                        or (ent_mapped[0] is not None and ent_mapped[0] != entry_code)
                        or (ent_mapped[1] is not None and ent_mapped[1] != entry_status)
                    ):
                        errors.append(
                            f"{t_spot}: entry_reason_code {entry_reason!r} is not mapped to "
                            f"({entry_status}, {entry_code!r}) on {entry_op}"
                        )
    for missing in sorted(required_routes.keys() - seen_relations):
        errors.append(f"{missing}: missing erasure receipt delivery relation")
    pending = [receipt]
    visited = set()
    while pending:
        node = pending.pop()
        if node in visited:
            continue
        visited.add(node)
        for target in graph.get(node, ()):
            if is_write_operation(target):
                errors.append(f"{receipt}: forbidden erasure echo via {node} -> {target}")
            pending.append(target)
    return errors


def conformance_certification_tier_errors(
    profile_registry: dict[str, Any], claimable_profiles: set[str]
) -> list[str]:
    """Validate the closed Tier 0 / Tier 1 / Tier 2 conformance certification partition."""
    from tools.release_gate import validate_certification_tiers

    errors, tier_0 = validate_certification_tiers(profile_registry)
    if not errors and isinstance(tier_0, dict):
        tiers = (profile_registry.get("certification_tiers") or {}).get("tiers") or {}
        union: set[str] = set()
        for tier_obj in tiers.values():
            if isinstance(tier_obj, dict) and isinstance(tier_obj.get("profiles"), list):
                union.update(p for p in tier_obj["profiles"] if isinstance(p, str))
        if union != claimable_profiles:
            errors.append(
                "certification_tiers profile union drifted from claimable_profiles"
            )
    return errors


def check_coordination_and_certification_tiers(
    lint: Lint, claimable_profiles: set[str]
) -> None:
    """Enforce canonical operation HTTP contracts, coordination_relations, and certification tiers."""
    contract_path = ARTIFACTS / "registry" / "contract-registry.json"
    operation_path = ARTIFACTS / "registry" / "operation-registry.json"
    service_path = ARTIFACTS / "registry" / "service-kind-registry.json"
    error_path = ARTIFACTS / "registry" / "error-code-registry.json"
    mapping_path = ARTIFACTS / "registry" / "operations-error-mapping.json"
    problem_schema_path = ARTIFACTS / "schemas" / "http-problem-details.schema.json"
    profile_path = ARTIFACTS / "profiles" / "conformance-profiles.json"

    contract = load_json(lint, contract_path) or {}
    canonical_op_reg = (
        contract.get("operation_registry") if isinstance(contract, dict) else None
    ) or {}
    default_security = (
        ((contract.get("http_openapi") or {}).get("document") or {}).get("security")
        if isinstance(contract, dict)
        else None
    )
    for err in operation_http_contract_errors(canonical_op_reg.get("operations", [])):
        lint.fail(contract_path, err)

    service_reg = load_json(lint, service_path) or {}
    error_reg = load_json(lint, error_path) or {}
    error_map = load_json(lint, mapping_path) or {}
    problem_schema = load_json(lint, problem_schema_path) or {}
    enum_classes = (
        ((problem_schema.get("properties") or {}).get("recovery_class") or {}).get("enum")
        if isinstance(problem_schema, dict)
        else None
    )
    recovery_classes = (
        set(enum_classes)
        if isinstance(enum_classes, list) and all(isinstance(x, str) for x in enum_classes)
        else DEFAULT_RECOVERY_CLASSES
    )

    for err in coordination_relation_errors(
        canonical_op_reg,
        service_reg,
        error_reg,
        error_map,
        allowed_recovery_classes=recovery_classes,
        default_security=default_security if isinstance(default_security, list) else None,
    ):
        lint.fail(contract_path, err)

    generated_op_reg = load_json(lint, operation_path) or {}
    if isinstance(generated_op_reg, dict) and generated_op_reg.get("coordination_relations"):
        if generated_op_reg.get("coordination_relations") != canonical_op_reg.get(
            "coordination_relations"
        ):
            lint.fail(
                operation_path,
                "generated coordination_relations drifted from contract-registry.json "
                "(run python tools/artifact_pipeline.py generate)",
            )

    profile_reg = load_json(lint, profile_path) or {}
    if isinstance(profile_reg, dict):
        for err in conformance_certification_tier_errors(profile_reg, claimable_profiles):
            lint.fail(profile_path, err)



def check_event_id_suite_registry(lint: Lint) -> None:
    path = ARTIFACTS / "registry" / "digest-suite-registry.json"
    data = load_json(lint, path)
    rows = data.get("suites", []) if isinstance(data, dict) else []
    if not isinstance(data, dict) or data.get("fixed_v1_content_address_suite") != "sha256":
        lint.fail(path, "fixed_v1_content_address_suite must be sha256")
    expected_codes = {"sha256": 0x01, "blake3": 0x02, "cbor.sha256": 0x03}
    seen: dict[int, str] = {}
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        suite_id = row.get("canonical_id")
        code = row.get("wire_code")
        if not isinstance(code, int) or not 0 < code <= 0x0F:
            lint.fail(path, f"{suite_id!r} must declare assigned uint4 wire_code 0x01..0x0F")
            continue
        if code in seen:
            lint.fail(path, f"wire_code 0x{code:02x} reused by {seen[code]!r} and {suite_id!r}")
        seen[code] = str(suite_id)
        if row.get("digest_length_bytes") != 32:
            lint.fail(path, f"{suite_id!r} must remain a 32-byte registered digest suite")
        if suite_id in expected_codes and code != expected_codes[suite_id]:
            lint.fail(path, f"{suite_id} wire_code must remain 0x{expected_codes[suite_id]:02x}")
    for suite_id, code in expected_codes.items():
        if seen.get(code) != suite_id:
            lint.fail(path, f"wire_code 0x{code:02x} must be assigned to {suite_id}")
    sha256_row = next((row for row in rows if isinstance(row, dict) and row.get("canonical_id") == "sha256"), None)
    if not isinstance(sha256_row, dict) or sha256_row.get("status") != "active" or sha256_row.get("wire_code") != 1:
        lint.fail(path, "the fixed current-v1 content-address suite must be the active sha256 row with wire_code 0x01")



def check_protocol_layer_registry(lint: Lint) -> None:
    """Require an exhaustive, single-owner layer classification for active Event kinds."""
    path = ARTIFACTS / "registry" / "contract-registry.json"
    data = (load_json(lint, path) or {}).get("event_kind_registry", {}).get("protocol_layers", {})
    event_registry_path = ARTIFACTS / "registry" / "event-kind-registry.json"
    event_registry = load_json(lint, event_registry_path)
    if not isinstance(data, dict) or not isinstance(event_registry, dict):
        return

    layers = data.get("event_kinds")
    expected_layer_names = {"kernel", "collaboration_base", "extension"}
    if not isinstance(layers, dict) or set(layers) != expected_layer_names:
        lint.fail(
            path,
            "event_kinds must contain exactly kernel, collaboration_base, and extension",
        )
        return

    classified: list[str] = []
    for layer_name in ("kernel", "collaboration_base", "extension"):
        values = layers.get(layer_name)
        if not isinstance(values, list) or not values:
            lint.fail(path, f"event_kinds.{layer_name} must be a non-empty array")
            continue
        if values != sorted(values):
            lint.fail(path, f"event_kinds.{layer_name} must be sorted")
        if any(not isinstance(value, str) for value in values):
            lint.fail(path, f"event_kinds.{layer_name} entries must be strings")
            continue
        classified.extend(values)

    duplicates = sorted(
        value for value, count in Counter(classified).items() if count > 1
    )
    if duplicates:
        lint.fail(path, f"Event kinds assigned to multiple layers: {duplicates}")

    active = {
        row.get("event_kind")
        for row in event_registry.get("event_kinds", [])
        if isinstance(row, dict) and row.get("status") == "active"
    }
    actual = set(classified)
    missing = sorted(active - actual)
    extra = sorted(actual - active)
    if missing:
        lint.fail(path, f"active Event kinds missing a protocol layer: {missing}")
    if extra:
        lint.fail(path, f"unknown or inactive Event kinds have a protocol layer: {extra}")

    envelope_path = ARTIFACTS / "schemas" / "event-envelope.schema.json"
    envelope = load_json(lint, envelope_path)
    protocol_prose_path = SPEC_ROOT / "zh" / "overview" / "protocol-layers.md"
    protocol_prose = read_text(protocol_prose_path)
    if isinstance(envelope, dict):
        branches = envelope.get("$defs", {}).get("scope_ref", {}).get("oneOf", [])
        scope_kinds = {
            branch.get("properties", {}).get("kind", {}).get("const")
            for branch in branches
            if isinstance(branch, dict)
        }
        expected_scope_kinds = {"realm", "realm_genesis", "realm_control", "call"}
        if scope_kinds != expected_scope_kinds:
            lint.fail(
                envelope_path,
                f"scope_ref closed union must be exactly {sorted(expected_scope_kinds)}",
            )
        for scope_kind in expected_scope_kinds:
            if f'"kind":"{scope_kind}"' not in protocol_prose:
                lint.fail(
                    protocol_prose_path,
                    f"Security Scope prose omits schema scope_ref kind {scope_kind}",
                )



def check_id_form_wire_schema_alignment(lint: Lint) -> None:
    """Join ID classification, derived wire forms, wire schema regexes, and storage rules.

    The regex side is collected from every shipped validation carrier, JSON
    Schema and OpenAPI alike, and each carrier is expanded into its concrete
    alternation branches. A union such as ``^ak:(realm|space):<payload>$``
    therefore constrains ``realm`` and ``space`` individually instead of
    escaping a ``startswith`` probe that only ever saw single-kind regexes.
    """
    registry_path = ARTIFACTS / "registry" / "id-kind-registry.json"
    registry = load_json(lint, registry_path)
    if not isinstance(registry, dict):
        return
    rows = registry.get("id_kinds")
    if not isinstance(rows, list):
        return
    storage_rules = registry.get("storage_rules")
    if not isinstance(storage_rules, list) or not all(isinstance(rule, str) for rule in storage_rules):
        lint.fail(registry_path, "storage_rules must be a string array")
        return
    storage_text = "\n".join(storage_rules).lower()
    for forbidden in ("uuidv8", "version 8"):
        if forbidden in storage_text:
            lint.fail(registry_path, f"storage_rules retain forbidden Event-derived UUID wording {forbidden!r}")
    if "raw 33-byte token" not in storage_text or "must not use a native uuid column" not in storage_text:
        lint.fail(registry_path, "storage_rules must require 33-byte digest tokens outside native UUID columns")

    branches_by_kind = typed_id_payload_branches_by_kind(lint)

    for row in rows:
        if not isinstance(row, dict):
            continue
        kind = row.get("kind")
        id_form = row.get("id_form")
        wire_form = row.get("wire_form")
        if not isinstance(kind, str):
            continue
        matching = branches_by_kind.get(kind, [])
        if id_form == "event_derived":
            expected_wire = f"ak:{kind}:<44-char-event-token>"
            if wire_form != expected_wire:
                lint.fail(registry_path, f"{kind} event-derived wire_form must equal {expected_wire!r}")
            if not matching:
                lint.fail(registry_path, f"{kind} event-derived ID has no schema regex")
            if matching and not any(
                payload.startswith(EVENT_TOKEN_PAYLOAD_REGEX) for *_, payload in matching
            ):
                lint.fail(registry_path, f"event-derived {kind} schemas never require a 44-character token")
            report_inverted_id_form_payloads(lint, kind, "event-derived", matching)
        elif id_form == "suite_tagged_full_digest":
            expected_wire = f"ak:{kind}:<44-char-suite-tagged-full-digest-token>"
            if wire_form != expected_wire:
                lint.fail(registry_path, f"{kind} suite-tagged wire_form must equal {expected_wire!r}")
            if not matching:
                lint.fail(registry_path, f"{kind} suite-tagged ID has no schema regex")
            if matching and not any(
                payload.startswith(EVENT_TOKEN_PAYLOAD_REGEX) for *_, payload in matching
            ):
                lint.fail(registry_path, f"suite-tagged {kind} schemas never require a 44-character token")
            report_inverted_id_form_payloads(lint, kind, "suite-tagged", matching)
        elif id_form in {"producer_allocated", "issuer_allocated"}:
            label = "producer" if id_form == "producer_allocated" else "issuer"
            expected_wire = f"ak:{kind}:<uuidv7>"
            if wire_form != expected_wire:
                lint.fail(registry_path, f"{kind} {label} wire_form must equal {expected_wire!r}")
            if not matching and id_form == "issuer_allocated":
                lint.fail(registry_path, f"{kind} issuer-allocated ID has no schema regex")
            if matching and not any(
                payload.startswith(PRODUCER_UUID_PAYLOAD_REGEX) for *_, payload in matching
            ):
                lint.fail(registry_path, f"{label}-allocated {kind} schemas never require UUIDv7")
            for path, json_path, pattern, payload in matching:
                if not payload.startswith(EVENT_TOKEN_PAYLOAD_REGEX):
                    continue
                lint.fail(
                    path,
                    f"{json_path} validates {label}-allocated ak:{kind} with a 44-character "
                    f"token payload {payload!r} (carrier {pattern!r}); the canonical wire form is "
                    f"ak:{kind}:{PRODUCER_UUID_PAYLOAD_REGEX}",
                )


TYPED_ID_WIRE_PREFIX_RE = re.compile(r"^ak:([A-Za-z0-9_-]+):")
TYPED_ID_BRANCH_PREFIX_RE = re.compile(r"^\^?ak:([A-Za-z0-9_-]+):")
REGEX_QUANTIFIER_RE = re.compile(r"[*+?]|\{\d+(?:,\d*)?\}")
REGEX_LITERAL_BRANCH_LIMIT = 512
REGEX_LITERAL_TEXT_LIMIT = 256
EVENT_TOKEN_PAYLOAD_REGEX = "[A-Za-z0-9_-]{44}"
PRODUCER_UUID_PAYLOAD_REGEX = (
    "[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)
UUID_PAYLOAD_PREFIX_RE = re.compile(r"^\[0-9a-f\]\{8\}-\[0-9a-f\]\{4\}-")


def report_inverted_id_form_payloads(
    lint: Lint,
    kind: str,
    label: str,
    matching: list[tuple[Path, str, str, str]],
) -> None:
    """Fail on a digest-token kind whose carrier validates a UUID payload instead.

    This is the inverted contract the OpenAPI mirror shipped: the canonical
    44-character token was rejected while a UUID shape the protocol declares
    permanently invalid was accepted. Any UUID payload is rejected, not only the
    retired version-8 layout, because no digest-token kind has a UUID form at all.
    """
    for path, json_path, pattern, payload in matching:
        if not UUID_PAYLOAD_PREFIX_RE.match(payload):
            continue
        lint.fail(
            path,
            f"{json_path} validates {label} ak:{kind} with a UUID payload {payload!r} "
            f"(carrier {pattern!r}); the canonical wire form is "
            f"ak:{kind}:{EVENT_TOKEN_PAYLOAD_REGEX}",
        )


def typed_id_wire_prefix(wire_form: object) -> str | None:
    """Parse the canonical ``ak:<segment>:`` prefix out of a registry wire_form.

    Both ``id_kinds`` and ``special_forms`` declare their prefix inside
    ``wire_form``, so the gate never needs a hand-written allowlist that cannot
    be validated back against the registry.
    """
    if not isinstance(wire_form, str):
        return None
    match = TYPED_ID_WIRE_PREFIX_RE.match(wire_form)
    if match is None:
        return None
    return f"ak:{match.group(1)}:"


def registered_typed_id_wire_prefixes(
    registry: object,
) -> tuple[dict[str, str], list[str]]:
    """Return {canonical wire prefix: kind} plus registry-side defects."""
    prefixes: dict[str, str] = {}
    errors: list[str] = []
    if not isinstance(registry, dict):
        return prefixes, ["id kind registry is not an object"]
    for section in ("id_kinds", "special_forms"):
        rows = registry.get(section)
        if not isinstance(rows, list):
            errors.append(f"{section} must be an array")
            continue
        for row in rows:
            if not isinstance(row, dict):
                errors.append(f"{section} rows must be objects")
                continue
            kind = row.get("kind")
            wire_form = row.get("wire_form")
            if not isinstance(kind, str) or not kind:
                errors.append(f"{section} row has a missing or non-string kind")
                continue
            prefix = typed_id_wire_prefix(wire_form)
            if prefix is None:
                errors.append(
                    f"{section} row {kind} wire_form {wire_form!r} does not start with a "
                    "parsable ak:<segment>: prefix"
                )
                continue
            segment = prefix[3:-1]
            # The wire segment MUST be the snake_case kind verbatim. A per-row
            # rationale used to buy an exception here, but a gate can force a
            # rationale to exist and cannot force it to be true: the single
            # registered exception turned out to rest on nothing but its own
            # prior existence, so the exception slot is gone.
            if segment != kind:
                errors.append(
                    f"{section} row {kind} declares wire segment {segment!r}; a wire segment "
                    "MUST equal its snake_case kind verbatim"
                )
            if row.get("wire_segment_rationale") is not None:
                errors.append(
                    f"{section} row {kind} carries wire_segment_rationale; wire segments no "
                    "longer admit spelling exceptions, so the field MUST be absent"
                )
            owner = prefixes.get(prefix)
            if owner is not None and owner != kind:
                errors.append(
                    f"wire prefix {prefix!r} is claimed by both {owner!r} and {kind!r}; "
                    "a prefix MUST resolve to exactly one registered kind"
                )
            prefixes[prefix] = kind
    return prefixes, errors


def _regex_close(states: list[tuple[str, bool]]) -> list[tuple[str, bool]]:
    return [(text, False) for text, _ in states]


def _regex_append(states: list[tuple[str, bool]], text: str) -> list[tuple[str, bool]]:
    grown: list[tuple[str, bool]] = []
    for current, open_ in states:
        if not open_ or len(current) >= REGEX_LITERAL_TEXT_LIMIT:
            grown.append((current, False))
        else:
            grown.append((current + text, True))
    return grown


def _regex_dedupe(states: list[tuple[str, bool]]) -> list[tuple[str, bool]]:
    seen: dict[tuple[str, bool], None] = {}
    for state in states:
        seen.setdefault(state, None)
    trimmed = list(seen)
    if len(trimmed) > REGEX_LITERAL_BRANCH_LIMIT:
        return _regex_close(trimmed[:REGEX_LITERAL_BRANCH_LIMIT])
    return trimmed


def _regex_skip_class(pattern: str, index: int) -> int:
    index += 1
    if index < len(pattern) and pattern[index] == "^":
        index += 1
    if index < len(pattern) and pattern[index] == "]":
        index += 1
    while index < len(pattern) and pattern[index] != "]":
        index += 2 if pattern[index] == "\\" else 1
    return min(index + 1, len(pattern))


def _regex_skip_group(pattern: str, index: int) -> int:
    depth = 1
    while index < len(pattern) and depth:
        char = pattern[index]
        if char == "\\":
            index += 1
        elif char == "[":
            index = _regex_skip_class(pattern, index) - 1
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        index += 1
    return index


def _regex_read_quantifier(pattern: str, index: int) -> tuple[bool, int]:
    match = REGEX_QUANTIFIER_RE.match(pattern, index)
    if match is None:
        return False, index
    index = match.end()
    if index < len(pattern) and pattern[index] in "?+":
        index += 1
    return True, index


def _regex_parse_sequence(
    pattern: str, index: int
) -> tuple[list[tuple[str, bool]], int]:
    states: list[tuple[str, bool]] = [("", True)]
    while index < len(pattern) and pattern[index] not in "|)":
        char = pattern[index]
        if char in "^$":
            index += 1
            continue
        if char == "(":
            index += 1
            if pattern.startswith("?:", index):
                index += 2
            elif pattern.startswith("?", index):
                index = _regex_skip_group(pattern, index)
                _, index = _regex_read_quantifier(pattern, index)
                states = _regex_close(states)
                continue
            inner, index = _regex_parse_alternation(pattern, index)
            if index >= len(pattern) or pattern[index] != ")":
                return _regex_close(states), len(pattern)
            index += 1
            quantified, index = _regex_read_quantifier(pattern, index)
            if quantified:
                states = _regex_close(states)
                continue
            merged: list[tuple[str, bool]] = []
            for text, open_ in states:
                if not open_:
                    merged.append((text, False))
                    continue
                for inner_text, inner_open in inner:
                    merged.append((text + inner_text, inner_open))
            states = _regex_dedupe(merged)
            continue
        if char == "[":
            index = _regex_skip_class(pattern, index)
            _, index = _regex_read_quantifier(pattern, index)
            states = _regex_close(states)
            continue
        if char == ".":
            index += 1
            _, index = _regex_read_quantifier(pattern, index)
            states = _regex_close(states)
            continue
        if char == "\\":
            if index + 1 >= len(pattern):
                return _regex_close(states), len(pattern)
            escaped = pattern[index + 1]
            index += 2
            quantified, index = _regex_read_quantifier(pattern, index)
            if quantified or escaped.isalnum():
                states = _regex_close(states)
            else:
                states = _regex_append(states, escaped)
            continue
        index += 1
        quantified, index = _regex_read_quantifier(pattern, index)
        if quantified:
            states = _regex_close(states)
        else:
            states = _regex_append(states, char)
    return states, index


def _regex_parse_alternation(
    pattern: str, index: int
) -> tuple[list[tuple[str, bool]], int]:
    branches, index = _regex_parse_sequence(pattern, index)
    while index < len(pattern) and pattern[index] == "|":
        more, index = _regex_parse_sequence(pattern, index + 1)
        branches = _regex_dedupe(branches + more)
    return branches, index


def regex_literal_branches(pattern: str) -> list[tuple[str, bool]]:
    """Expand a JSON Schema regex into ``(literal text, is_complete)`` branches.

    ``is_complete`` is False when the branch stopped at a character class,
    wildcard, quantifier or lookaround, meaning the literal text only covers a
    prefix of what that branch can accept. Grouped and union patterns are
    expanded, so ``^ak:(a|b):x$`` yields both concrete branches instead of one
    opaque string.
    """
    branches, _ = _regex_parse_alternation(pattern, 0)
    return branches


def _regex_source_quantifier(pattern: str, index: int) -> tuple[str, int]:
    match = REGEX_QUANTIFIER_RE.match(pattern, index)
    if match is None:
        return "", index
    end = match.end()
    if end < len(pattern) and pattern[end] in "?+":
        end += 1
    return pattern[index:end], end


def _regex_expansion_dedupe(branches: list[str]) -> list[str]:
    seen: dict[str, None] = {}
    for branch in branches:
        seen.setdefault(branch, None)
    return list(seen)[:REGEX_LITERAL_BRANCH_LIMIT]


def _regex_expand_sequence(pattern: str, index: int) -> tuple[list[str], int]:
    branches = [""]
    while index < len(pattern) and pattern[index] not in "|)":
        char = pattern[index]
        if char == "(":
            start = index
            index += 1
            if pattern.startswith("?:", index):
                index += 2
            elif pattern.startswith("?", index):
                end = _regex_skip_group(pattern, index)
                _, end = _regex_source_quantifier(pattern, end)
                branches = [text + pattern[start:end] for text in branches]
                index = end
                continue
            inner, index = _regex_expand_alternation(pattern, index)
            if index >= len(pattern) or pattern[index] != ")":
                return [text + pattern[start:] for text in branches], len(pattern)
            index += 1
            quantifier, index = _regex_source_quantifier(pattern, index)
            if quantifier:
                branches = [text + pattern[start:index] for text in branches]
                continue
            branches = _regex_expansion_dedupe(
                [text + option for text in branches for option in inner]
            )
            continue
        if char == "[":
            end = _regex_skip_class(pattern, index)
            _, end = _regex_source_quantifier(pattern, end)
            branches = [text + pattern[index:end] for text in branches]
            index = end
            continue
        if char == "\\":
            end = min(index + 2, len(pattern))
            _, end = _regex_source_quantifier(pattern, end)
            branches = [text + pattern[index:end] for text in branches]
            index = end
            continue
        end = index + 1
        _, end = _regex_source_quantifier(pattern, end)
        branches = [text + pattern[index:end] for text in branches]
        index = end
    return branches, index


def _regex_expand_alternation(pattern: str, index: int) -> tuple[list[str], int]:
    branches, index = _regex_expand_sequence(pattern, index)
    while index < len(pattern) and pattern[index] == "|":
        more, index = _regex_expand_sequence(pattern, index + 1)
        branches = _regex_expansion_dedupe(branches + more)
    return branches, index


def regex_alternation_expansions(pattern: str) -> list[str]:
    """Expand one regex into a concrete regex per alternation branch.

    ``regex_literal_branches`` keeps only the literal head of a branch, which is
    enough to read a typed-ID prefix but says nothing about the payload that
    follows it. This expander preserves regex source instead, so
    ``^ak:(realm|space):[A-Za-z0-9_-]{44}$`` becomes two self-contained regexes
    whose payload can be compared against the id_form the registry declares.
    Character classes, escapes and quantified groups are copied verbatim: they
    are opaque to the caller, not silently dropped.
    """
    branches, _ = _regex_expand_alternation(pattern, 0)
    return branches


def typed_id_payload_branches(pattern: str) -> list[tuple[str, str]]:
    """Return ``(kind segment, payload regex)`` per typed-ID branch of one regex.

    A branch whose kind segment is itself a character class declares no literal
    kind, so it yields nothing; there is no registry row to hold it to.
    """
    return [
        (segment, payload)
        for segment, payload, _anchored in typed_id_anchored_payload_branches(pattern)
    ]


def typed_id_anchored_payload_branches(pattern: str) -> list[tuple[str, str, bool]]:
    """Return ``(kind segment, payload regex, end anchored)`` per typed-ID branch.

    Whether the branch terminates matters as much as what it spells: a carrier
    that stops at ``^ak:cell:<component>:`` constrains nothing after the anchor,
    so an unterminated branch accepts every trailing byte the registry never
    declared. The anchor flag is kept beside the payload so one closure can hold
    both facts instead of re-parsing the regex.
    """
    branches: list[tuple[str, str, bool]] = []
    for branch in regex_alternation_expansions(pattern):
        match = TYPED_ID_BRANCH_PREFIX_RE.match(branch)
        if match is None:
            continue
        payload = branch[match.end():]
        anchored = payload.endswith("$")
        if anchored:
            payload = payload[:-1]
        branches.append((match.group(1), payload, anchored))
    return branches


def regex_carriers_in_document(document: Any) -> list[tuple[str, str]]:
    """Return every regex that validates wire text in one document.

    ``pattern`` constrains a value, ``patternProperties`` keys constrain object
    keys, and both are shipped validation. Sweeping only ``pattern`` left typed
    IDs used as object keys outside every closure.
    """
    carriers: list[tuple[str, str]] = []
    if not isinstance(document, dict):
        return carriers
    for json_path, value, key in walk_json(document):
        if key == "pattern" and isinstance(value, str):
            carriers.append((json_path, value))
        elif key == "patternProperties" and isinstance(value, dict):
            for member in value:
                if isinstance(member, str):
                    carriers.append((f"{json_path}[{member}]", member))
    return carriers


def literal_typed_id_prefixes(value: str) -> set[str]:
    """Return the literal ``ak:<segment>:`` prefix carried by one literal string.

    A branch whose kind segment never terminates in literal text (``^ak:[a-z_]+:``
    and friends) resolves to nothing: it declares no literal prefix, so there is
    nothing for the registry to close over.
    """
    if not value.startswith("ak:"):
        return set()
    remainder = value[3:]
    boundary = remainder.find(":")
    if boundary <= 0:
        return set()
    return {f"ak:{remainder[:boundary]}:"}


def typed_id_prefix_carriers_in_document(
    path: Path, document: Any
) -> list[tuple[Path, str, str, set[str]]]:
    """Collect every validation carrier in one document that accepts a literal typed ID.

    ``pattern``, ``patternProperties`` keys, ``const`` and ``enum`` are all
    validation carriers; restricting the sweep to ``pattern`` values starting
    with ``^ak:`` would miss grouped and union regexes, typed IDs used as object
    keys, plus constant IDs entirely. The whole document is walked, so a shape
    reused through a local ``$ref`` is inspected at its definition site.
    """
    carriers: list[tuple[Path, str, str, set[str]]] = []
    if not isinstance(document, dict):
        return carriers
    for json_path, regex in regex_carriers_in_document(document):
        found: set[str] = set()
        for text, _complete in regex_literal_branches(regex):
            found |= literal_typed_id_prefixes(text)
        if found:
            carriers.append((path, json_path, regex, found))
    for json_path, value, key in walk_json(document):
        if key == "const" and isinstance(value, str):
            found = literal_typed_id_prefixes(value)
            if found:
                carriers.append((path, json_path, value, found))
        elif key == "enum" and isinstance(value, list):
            found = set()
            for member in value:
                if isinstance(member, str):
                    found |= literal_typed_id_prefixes(member)
            if found:
                carriers.append((path, json_path, repr(value), found))
    return carriers


def typed_id_validation_documents(lint: Lint) -> list[tuple[Path, Any]]:
    """Return every shipped document that can validate a typed ID on the wire.

    Both closure directions read this one list, so ``registry -> artifact`` and
    ``artifact -> registry`` can never disagree about which files are inside the
    typed-ID contract. The OpenAPI mirror is a published external contract, not
    documentation, so it is swept exactly like a JSON Schema.
    """
    documents: list[tuple[Path, Any]] = []
    for schema_path in sorted((ARTIFACTS / "schemas").glob("*.schema.json")):
        documents.append((schema_path, load_json(lint, schema_path)))
    for openapi_path in sorted((ARTIFACTS / "openapi").glob("*.yaml")):
        documents.append((openapi_path, load_yaml(lint, openapi_path)))
    return documents


def schema_typed_id_prefix_carriers(
    lint: Lint,
) -> list[tuple[Path, str, str, set[str]]]:
    """Sweep every shipped schema plus the OpenAPI mirror for typed ID carriers."""
    carriers: list[tuple[Path, str, str, set[str]]] = []
    for path, document in typed_id_validation_documents(lint):
        carriers.extend(typed_id_prefix_carriers_in_document(path, document))
    return carriers


def typed_id_payload_branches_by_kind(
    lint: Lint,
) -> dict[str, list[tuple[Path, str, str, str]]]:
    """Group every swept ``pattern`` branch by the typed-ID kind it validates.

    Each row is ``(document, json path, carrier regex, payload regex)``. An
    OpenAPI field reached through ``$ref`` or ``allOf`` is inspected at the
    definition site the reference resolves to, which the whole-document walk
    always visits, so no carrier hides behind an indirection.
    """
    grouped: dict[str, list[tuple[Path, str, str, str]]] = {}
    for path, json_path, carrier, segment, payload, _anchored in typed_id_payload_branch_rows(lint):
        grouped.setdefault(segment, []).append((path, json_path, carrier, payload))
    return grouped


def typed_id_payload_branch_rows(
    lint: Lint,
) -> list[tuple[Path, str, str, str, str, bool]]:
    """Return every swept typed-ID payload branch as one flat row.

    Each row is ``(document, json path, carrier regex, wire segment, payload
    regex, end anchored)``. ``patternProperties`` keys are swept exactly like
    ``pattern`` values, so a typed ID used as an object key is inside the same
    closure as a typed ID used as a value.
    """
    rows: list[tuple[Path, str, str, str, str, bool]] = []
    for path, document in typed_id_validation_documents(lint):
        for json_path, carrier in regex_carriers_in_document(document):
            for segment, payload, anchored in typed_id_anchored_payload_branches(carrier):
                rows.append((path, json_path, carrier, segment, payload, anchored))
    return rows


WIRE_FORM_PLACEHOLDER_RE = re.compile(r"<[^>]*>")
REGEX_GROUP_FLAG_RE = re.compile(r"\(\?[:=!]|\(\?<[=!]")


def wire_form_payload_template(wire_form: object) -> str | None:
    """Return the payload template a registry ``wire_form`` declares after its prefix."""
    if not isinstance(wire_form, str):
        return None
    match = TYPED_ID_WIRE_PREFIX_RE.match(wire_form)
    if match is None:
        return None
    return wire_form[match.end():]


def wire_form_payload_segments(template: str) -> int:
    """Count the ``:``-separated payload segments a registry wire form declares."""
    return WIRE_FORM_PLACEHOLDER_RE.sub("", template).count(":") + 1


def regex_payload_segments(payload: str) -> int:
    """Count the ``:``-separated segments one payload regex can ever produce.

    A colon inside a character class, an escape, a bounded quantifier or a group
    flag such as ``(?:`` belongs to the surrounding segment, so it is skipped.
    Quantified and alternated groups are copied verbatim by the branch expander,
    so a colon inside one is counted even when a concrete value could omit it.
    The count is therefore permissive by construction: it can only let a payload
    through, never fail a canonical one that really carries the declared
    separators.
    """
    segments = 1
    index = 0
    while index < len(payload):
        flag = REGEX_GROUP_FLAG_RE.match(payload, index)
        if flag is not None:
            index = flag.end()
            continue
        char = payload[index]
        if char == "\\":
            index += 2
            continue
        if char == "[":
            index = _regex_skip_class(payload, index)
            continue
        if char == "{":
            end = payload.find("}", index)
            index = len(payload) if end < 0 else end + 1
            continue
        if char == ":":
            segments += 1
        index += 1
    return segments


PayloadCharset = tuple[bool, frozenset[str]]

UNIVERSAL_PAYLOAD_CHARSET: PayloadCharset = (True, frozenset())
EMPTY_PAYLOAD_CHARSET: PayloadCharset = (False, frozenset())
REGEX_DIGIT_CHARS = frozenset("0123456789")
REGEX_WORD_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
)
REGEX_WHITESPACE_CHARS = frozenset(" \t\n\r\f\v")
REGEX_CLASS_RANGE_LIMIT = 256
DIGEST_SUITE_WIRE_PLACEHOLDER = "<digest-suite>:"


def payload_charset_union(left: PayloadCharset, right: PayloadCharset) -> PayloadCharset:
    """Return the characters either side can produce.

    A charset is ``(True, excluded)`` for a negated class and ``(False, members)``
    otherwise, so a negated class stays exact instead of collapsing to "anything".
    """
    left_negated, left_members = left
    right_negated, right_members = right
    if left_negated and right_negated:
        return (True, left_members & right_members)
    if left_negated:
        return (True, left_members - right_members)
    if right_negated:
        return (True, right_members - left_members)
    return (False, left_members | right_members)


def payload_charset_contains(outer: PayloadCharset, inner: PayloadCharset) -> bool:
    """Return True when every character ``inner`` admits is inside ``outer``."""
    outer_negated, outer_members = outer
    inner_negated, inner_members = inner
    if outer_negated and inner_negated:
        return outer_members <= inner_members
    if outer_negated:
        return not (inner_members & outer_members)
    if inner_negated:
        return False
    return inner_members <= outer_members


def _regex_escape_charset(escaped: str) -> PayloadCharset:
    if escaped == "d":
        return (False, REGEX_DIGIT_CHARS)
    if escaped == "D":
        return (True, REGEX_DIGIT_CHARS)
    if escaped == "w":
        return (False, REGEX_WORD_CHARS)
    if escaped == "W":
        return (True, REGEX_WORD_CHARS)
    if escaped == "s":
        return (False, REGEX_WHITESPACE_CHARS)
    if escaped == "S":
        return (True, REGEX_WHITESPACE_CHARS)
    if escaped == "n":
        return (False, frozenset("\n"))
    if escaped == "r":
        return (False, frozenset("\r"))
    if escaped == "t":
        return (False, frozenset("\t"))
    if escaped.isalnum():
        # An unrecognised alphanumeric escape is a class this reader cannot
        # bound, so it widens to everything rather than silently narrowing.
        return UNIVERSAL_PAYLOAD_CHARSET
    return (False, frozenset(escaped))


def _regex_class_member(body: str, index: int) -> tuple[PayloadCharset, str | None, int]:
    """Read one character-class member as ``(charset, literal char, next index)``."""
    if body[index] == "\\" and index + 1 < len(body):
        escaped = body[index + 1]
        charset = _regex_escape_charset(escaped)
        literal = escaped if charset == (False, frozenset(escaped)) else None
        return charset, literal, index + 2
    return (False, frozenset(body[index])), body[index], index + 1


def _regex_class_charset(pattern: str, index: int) -> tuple[PayloadCharset, int]:
    end = _regex_skip_class(pattern, index)
    body = pattern[index + 1 : max(end - 1, index + 1)]
    negated = body.startswith("^")
    if negated:
        body = body[1:]
    charset = EMPTY_PAYLOAD_CHARSET
    cursor = 0
    while cursor < len(body):
        low, low_char, after_low = _regex_class_member(body, cursor)
        if low_char is not None and after_low < len(body) - 1 and body[after_low] == "-":
            high, high_char, after_high = _regex_class_member(body, after_low + 1)
            if high_char is not None:
                span = ord(high_char) - ord(low_char)
                if 0 <= span <= REGEX_CLASS_RANGE_LIMIT:
                    charset = payload_charset_union(
                        charset,
                        (
                            False,
                            frozenset(
                                chr(code)
                                for code in range(ord(low_char), ord(high_char) + 1)
                            ),
                        ),
                    )
                else:
                    charset = payload_charset_union(charset, UNIVERSAL_PAYLOAD_CHARSET)
                cursor = after_high
                continue
            charset = payload_charset_union(charset, high)
        charset = payload_charset_union(charset, low)
        cursor = after_low
    if negated:
        member_negated, members = charset
        charset = UNIVERSAL_PAYLOAD_CHARSET if member_negated else (True, members)
    return charset, end


def regex_payload_charset(payload: str) -> PayloadCharset:
    """Return every character one payload regex can place on the wire.

    Group syntax, alternation bars, quantifiers and anchors describe structure,
    not content, so only classes, escapes, wildcards and literal characters
    contribute. The reader over-approximates on anything it cannot bound, which
    can only make a carrier look wider than it is — never narrower.
    """
    charset = EMPTY_PAYLOAD_CHARSET
    index = 0
    while index < len(payload):
        flag = REGEX_GROUP_FLAG_RE.match(payload, index)
        if flag is not None:
            index = flag.end()
            continue
        char = payload[index]
        if char == "\\":
            if index + 1 >= len(payload):
                return UNIVERSAL_PAYLOAD_CHARSET
            charset = payload_charset_union(
                charset, _regex_escape_charset(payload[index + 1])
            )
            index += 2
            continue
        if char == "[":
            member, index = _regex_class_charset(payload, index)
            charset = payload_charset_union(charset, member)
            continue
        if char == "{":
            end = payload.find("}", index)
            index = len(payload) if end < 0 else end + 1
            continue
        if char == ".":
            charset = payload_charset_union(charset, UNIVERSAL_PAYLOAD_CHARSET)
            index += 1
            continue
        if char in "()|*+?^$":
            index += 1
            continue
        charset = payload_charset_union(charset, (False, frozenset(char)))
        index += 1
    return charset


def active_digest_suite_payload_regex(lint: Lint) -> str | None:
    """Return the payload regex the active digest suites spell, or None on error.

    A ``<digest-suite>`` wire form is only as closed as the suite vocabulary it
    points at, so the regex is derived from ``digest-suite-registry.json`` rather
    than restated. Activating or retiring a suite then moves the typed-ID gate
    with it instead of leaving the two registries to drift.
    """
    path = ARTIFACTS / "registry" / "digest-suite-registry.json"
    registry = load_json(lint, path)
    if not isinstance(registry, dict):
        return None
    suites = registry.get("suites")
    if not isinstance(suites, list):
        lint.fail(path, "suites must be an array of registered digest suites")
        return None
    canonical_ids: list[str] = []
    digest_lengths: set[int] = set()
    for row in suites:
        if not isinstance(row, dict) or row.get("status") != "active":
            continue
        canonical_id = row.get("canonical_id")
        digest_length = row.get("digest_length_bytes")
        if not isinstance(canonical_id, str) or not isinstance(digest_length, int):
            lint.fail(
                path,
                "an active suite row MUST declare canonical_id and digest_length_bytes",
            )
            return None
        canonical_ids.append(canonical_id)
        digest_lengths.add(digest_length)
    if not canonical_ids or len(digest_lengths) != 1:
        lint.fail(
            path,
            "active digest suites MUST exist and MUST share one digest_length_bytes "
            "so a <digest-suite> typed ID has a single payload length",
        )
        return None
    return f"(?:{'|'.join(canonical_ids)}):[0-9a-f]{{{2 * digest_lengths.pop()}}}"


def registry_special_form_payload_contracts(
    lint: Lint, registry: dict[str, Any], path: Path
) -> dict[str, tuple[str, int]]:
    """Return ``kind -> (payload regex, minimum payload segments)`` per special form.

    ``wire_form`` is a human-readable template whose placeholders declare no value
    space at all, which is why a special-form carrier could ship any alphabet it
    liked. ``payload_pattern`` is that value space, and this reader also holds the
    registry to its own two statements: the regex MUST carry at least the
    separators ``wire_form`` declares, and a ``<digest-suite>`` template MUST
    spell exactly the active suites of ``digest-suite-registry.json``.
    """
    contracts: dict[str, tuple[str, int]] = {}
    digest_suite_payload = active_digest_suite_payload_regex(lint)
    for row in registry.get("special_forms") or []:
        if not isinstance(row, dict) or not isinstance(row.get("kind"), str):
            continue
        kind = row["kind"]
        template = wire_form_payload_template(row.get("wire_form"))
        if template is None:
            lint.fail(path, f"special_forms[{kind}].wire_form must carry an ak:<kind>: prefix")
            continue
        payload_pattern = row.get("payload_pattern")
        if not isinstance(payload_pattern, str) or not payload_pattern:
            lint.fail(
                path,
                f"special_forms[{kind}] must declare payload_pattern, the "
                f"machine-readable value space of everything after ak:{kind}:",
            )
            continue
        required_segments = wire_form_payload_segments(template)
        if regex_payload_segments(payload_pattern) < required_segments:
            lint.fail(
                path,
                f"special_forms[{kind}].payload_pattern {payload_pattern!r} carries "
                f"fewer ':' segments than wire_form {row.get('wire_form')!r}; the two "
                "MUST declare one value space",
            )
            continue
        if (
            template.startswith(DIGEST_SUITE_WIRE_PLACEHOLDER)
            and digest_suite_payload is not None
            and payload_pattern != digest_suite_payload
        ):
            lint.fail(
                path,
                f"special_forms[{kind}].payload_pattern is {payload_pattern!r}; a "
                "<digest-suite> wire form MUST spell the active suites registered in "
                f"digest-suite-registry.json, {digest_suite_payload!r}",
            )
            continue
        contracts[kind] = (payload_pattern, required_segments)
    return contracts


def registry_canonical_payload_regex(lint: Lint, registry: dict[str, Any], path: Path) -> dict[str, str]:
    """Return the canonical payload regex per ``id_form``, read from the registry.

    The regexes are the registry's own ``event_token_pattern`` and
    ``uuid_pattern_producer_allocated``. Reading them here instead of restating
    them keeps the gate from drifting away from the artifact it enforces; the
    module constants are held to the same registry text. The issuer and producer
    allocation authorities share only the UUIDv7 physical payload grammar.
    """
    canonical: dict[str, str] = {}
    declared = {
        "event_derived": ("event_token_pattern", EVENT_TOKEN_PAYLOAD_REGEX),
        "suite_tagged_full_digest": ("event_token_pattern", EVENT_TOKEN_PAYLOAD_REGEX),
        "producer_allocated": (
            "uuid_pattern_producer_allocated",
            PRODUCER_UUID_PAYLOAD_REGEX,
        ),
        "issuer_allocated": (
            "uuid_pattern_producer_allocated",
            PRODUCER_UUID_PAYLOAD_REGEX,
        ),
    }
    for id_form, (field, constant) in declared.items():
        pattern = registry.get(field)
        if not isinstance(pattern, str):
            lint.fail(path, f"{field} must be a string payload regex")
            continue
        if pattern != f"^{constant}$":
            lint.fail(
                path,
                f"{field} is {pattern!r}; the typed-ID closure enforces "
                f"{f'^{constant}$'!r} and the two MUST stay one value",
            )
            continue
        canonical[id_form] = constant
    return canonical


def check_typed_id_payload_form_closure(lint: Lint) -> None:
    """Close every typed-ID payload branch against the registered wire form.

    ``check_id_form_wire_schema_alignment`` proves only that some branch spells
    the canonical payload and that no branch inverts the id_form. A payload that
    is neither canonical nor inverted — a bare prefix anchor, a character class
    missing the canonical alphabet's uppercase or ``_``, a class wide enough to
    admit unregistered text, or a length the registry never declared — escaped
    both directions and still shipped. Every branch is held to the registry here:

    * a registered ``id_kinds`` payload MUST start with that ``id_form``'s
      canonical payload regex, so a composite carrier such as an OR-Set dot keeps
      its suffix while its leading token stays canonical;
    * a registered ``special_forms`` payload MUST carry at least the separator
      segments its ``wire_form`` declares AND MUST stay inside the alphabet its
      ``payload_pattern`` registers, so a carrier may be narrower than the
      registered value space for one field but can never admit an octet the
      registry rejects;
    * every branch MUST terminate, because an unanchored branch leaves the whole
      tail of the value unconstrained.
    """
    registry_path = ARTIFACTS / "registry" / "id-kind-registry.json"
    registry = load_json(lint, registry_path)
    if not isinstance(registry, dict):
        return
    prefixes, registry_errors = registered_typed_id_wire_prefixes(registry)
    for message in registry_errors:
        lint.fail(registry_path, message)
    canonical = registry_canonical_payload_regex(lint, registry, registry_path)
    id_forms: dict[str, str] = {}
    for row in registry.get("id_kinds") or []:
        if isinstance(row, dict) and isinstance(row.get("kind"), str):
            id_form = row.get("id_form")
            if isinstance(id_form, str):
                id_forms[row["kind"]] = id_form
    contracts = registry_special_form_payload_contracts(lint, registry, registry_path)
    special_charsets = {
        kind: regex_payload_charset(payload_pattern)
        for kind, (payload_pattern, _segments) in contracts.items()
    }

    for path, json_path, carrier, segment, payload, anchored in typed_id_payload_branch_rows(lint):
        kind = prefixes.get(f"ak:{segment}:")
        if kind is None:
            # check_typed_id_prefix_registry_closure owns unregistered prefixes.
            continue
        accepted: list[str] = []
        canonical_payload = canonical.get(id_forms.get(kind, ""))
        if canonical_payload is not None:
            accepted.append(f"ak:{kind}:{canonical_payload}")
        contract = contracts.get(kind)
        if contract is not None:
            accepted.append(f"ak:{kind}:{contract[0]}")
        if not accepted:
            continue
        if not anchored:
            lint.fail(
                path,
                f"{json_path} validates ak:{segment} with an unterminated payload "
                f"{payload!r} (carrier {carrier!r}); a typed-ID branch MUST end-anchor "
                f"so the registered wire form {' or '.join(accepted)} is the whole value",
            )
            continue
        if canonical_payload is not None and payload.startswith(canonical_payload):
            continue
        if contract is not None and payload:
            if contract[0] == SUITE_TAGGED_CONTENT_ADDRESS_PAYLOAD:
                if payload == contract[0]:
                    continue
            elif (
                regex_payload_segments(payload) >= contract[1]
                and payload_charset_contains(
                    special_charsets[kind], regex_payload_charset(payload)
                )
            ):
                continue
        lint.fail(
            path,
            f"{json_path} validates ak:{segment} with payload {payload!r} "
            f"(carrier {carrier!r}); it is wider than or disjoint from the registered "
            f"wire form {' or '.join(accepted)}",
        )


def check_typed_id_carrier_sweep_closure(lint: Lint) -> None:
    """Require every cross-document ``$ref`` to land inside the swept carrier set.

    The typed-ID gates only bind what they read. A reference to a document
    outside ``artifacts/schemas`` and ``artifacts/openapi`` would move wire
    validation out of both closures without any gate noticing, which is exactly
    how the OpenAPI mirror drifted before it was swept.
    """
    documents = typed_id_validation_documents(lint)
    swept = {path.resolve() for path, _ in documents}
    for path, document in documents:
        if not isinstance(document, dict):
            continue
        for json_path, value, key in walk_json(document):
            if key != "$ref" or not isinstance(value, str):
                continue
            target = value.split("#", 1)[0]
            if not target:
                continue
            if (path.parent / target).resolve() in swept:
                continue
            lint.fail(
                path,
                f"{json_path} references {value!r}, a document outside the typed ID "
                "carrier sweep; typed ID validation must stay inside "
                "artifacts/schemas and artifacts/openapi",
            )


def check_typed_id_prefix_registry_closure(lint: Lint) -> None:
    """Close schema -> registry: every literal ak:<segment>: MUST be registered.

    ``check_id_form_wire_schema_alignment`` walks registry -> schema and only
    proves that a registered kind has some matching regex. Nothing stopped a
    schema from minting an unregistered prefix, which is exactly the failure the
    fail-closed parser rule in encoding.md forbids on the wire.
    """
    registry_path = ARTIFACTS / "registry" / "id-kind-registry.json"
    registry = load_json(lint, registry_path)
    prefixes, registry_errors = registered_typed_id_wire_prefixes(registry)
    for message in registry_errors:
        lint.fail(registry_path, message)
    if not prefixes:
        lint.fail(registry_path, "no canonical typed ID wire prefixes could be parsed")
        return
    for path, json_path, carrier, found in schema_typed_id_prefix_carriers(lint):
        for prefix in sorted(found):
            if prefix in prefixes:
                continue
            lint.fail(
                path,
                f"{json_path} accepts unregistered typed ID prefix {prefix!r} "
                f"(carrier {carrier!r}); register it in "
                "contract-registry.json#/id_kind_registry or drop the ak: prefix",
            )


FIXTURE_TYPED_ID_EXEMPTION_PATH = ROOT / "tools" / "data/registries/fixture-typed-id-exemption-registry.json"
FIXTURE_TYPED_ID_POSITIONS = ("value", "object_key", "embedded_json_string")
TYPED_ID_VALUE_RE = re.compile(r"ak:([A-Za-z0-9_-]+):")
EMBEDDED_JSON_STRING_RE = re.compile(r'"(ak:[A-Za-z0-9_-]+:[^"\\]*)"')


def json_pointer_token(token: str) -> str:
    """Escape one object member name into an RFC 6901 pointer token."""
    return token.replace("~", "~0").replace("/", "~1")


def typed_id_value_occurrences(
    text: str, pointer: str, position: str
) -> list[tuple[str, str, str, str, str]]:
    """Return every concrete typed ID one fixture string ships.

    A schema carries regexes, so the schema-side closures compare value spaces.
    A fixture carries the bytes themselves, so the comparison has to run per
    value. Three positions carry a value and nothing else does:

    * the whole string is the identifier;
    * an object member name is the identifier, which is how protocol maps are keyed;
    * a JSON string literal embedded in a longer string. That is canonical JSON
      inside a digest preimage, so the quoted run is a shipped value exactly like
      a standalone one.

    Prose that merely names a prefix is not a value and never enters this list:
    a prefix with an empty payload (``"ak:event:"`` as a concatenation operand,
    or ``ak:signal:`` listed as a surface that MUST stay unminted) declares no
    identifier, and an unquoted mention inside a sentence or a regex is
    structure rather than content.

    Each row is ``(pointer, position, wire segment, payload, value)``.
    """
    rows: list[tuple[str, str, str, str, str]] = []
    match = TYPED_ID_VALUE_RE.match(text)
    if match is not None:
        payload = text[match.end():]
        if payload:
            rows.append((pointer, position, match.group(1), payload, text))
        return rows
    for embedded in EMBEDDED_JSON_STRING_RE.finditer(text):
        literal = embedded.group(1)
        inner = TYPED_ID_VALUE_RE.match(literal)
        if inner is None:
            continue
        payload = literal[inner.end():]
        if payload:
            rows.append(
                (pointer, "embedded_json_string", inner.group(1), payload, literal)
            )
    return rows


def typed_id_fixture_value_rows(document: Any) -> list[tuple[str, str, str, str, str]]:
    """Walk one fixture document for every concrete typed-ID value it ships."""
    rows: list[tuple[str, str, str, str, str]] = []

    def visit(node: Any, pointer: str) -> None:
        if isinstance(node, dict):
            for key, child in node.items():
                child_pointer = f"{pointer}/{json_pointer_token(key)}"
                rows.extend(typed_id_value_occurrences(key, child_pointer, "object_key"))
                visit(child, child_pointer)
        elif isinstance(node, list):
            for index, child in enumerate(node):
                visit(child, f"{pointer}/{index}")
        elif isinstance(node, str):
            rows.extend(typed_id_value_occurrences(node, pointer, "value"))

    visit(document, "")
    return rows


def typed_id_value_documents(lint: Lint) -> list[tuple[Path, Any]]:
    """Return every shipped conformance fixture that can carry a typed-ID value.

    ``typed_id_validation_documents`` is the schema-side member list of the same
    contract. Fixtures were outside it because they validate nothing; they
    publish values instead, which is why they need their own document list and
    their own per-value comparison.
    """
    documents: list[tuple[Path, Any]] = []
    for fixture_path in sorted((ARTIFACTS / "fixtures").glob("*.json")):
        documents.append((fixture_path, load_json(lint, fixture_path)))
    return documents


def registered_typed_id_value_forms(
    lint: Lint, registry: dict[str, Any], registry_path: Path
) -> dict[str, list[str]]:
    """Return ``wire segment -> accepted payload regexes`` for concrete values.

    The accepted space is assembled from the same two sources the payload-form
    closure reads, so a fixture can never be held to a different contract than a
    schema:

    * the registry's own ``event_token_pattern`` /
      ``uuid_pattern_producer_allocated`` per ``id_kinds`` row, and
      ``special_forms[].payload_pattern`` per special form;
    * every end-anchored typed-ID branch already swept out of
      ``artifacts/schemas`` and ``artifacts/openapi``.

    The second source is what admits a registered composite such as the OR-Set
    dot ``ak:event:<event_id>:<write_index>``: that shape is a shipped carrier
    which ``check_typed_id_payload_form_closure`` already proves stays inside the
    registered value space, so reading it here adds no acceptance the registry
    has not already closed over, and it keeps the gate from restating a wire form
    the artifacts own.
    """
    forms: dict[str, list[str]] = {}
    canonical = registry_canonical_payload_regex(lint, registry, registry_path)
    contracts = registry_special_form_payload_contracts(lint, registry, registry_path)
    for row in registry.get("id_kinds") or []:
        if not isinstance(row, dict):
            continue
        prefix = typed_id_wire_prefix(row.get("wire_form"))
        payload = canonical.get(row.get("id_form"))
        if prefix is not None and payload:
            forms.setdefault(prefix[3:-1], []).append(payload)
    for row in registry.get("special_forms") or []:
        if not isinstance(row, dict):
            continue
        prefix = typed_id_wire_prefix(row.get("wire_form"))
        contract = contracts.get(row.get("kind"))
        if prefix is not None and contract is not None:
            forms.setdefault(prefix[3:-1], []).append(contract[0])
    for _path, _json_path, _carrier, segment, payload, anchored in typed_id_payload_branch_rows(lint):
        if anchored and payload:
            forms.setdefault(segment, []).append(payload)
    return {segment: list(dict.fromkeys(patterns)) for segment, patterns in forms.items()}


def payload_matches_registered_form(payload: str, patterns: list[str]) -> bool:
    """True when one concrete payload is spelled by a registered value space."""
    for pattern in patterns:
        try:
            if re.fullmatch(pattern, payload) is not None:
                return True
        except re.error:
            continue
    return False


def fixture_typed_id_exemptions(lint: Lint) -> dict[tuple[str, str, str], str]:
    """Load the closed exact-path exemption registry for fixture typed-ID values.

    A conformance fixture legitimately ships a few strings that carry a typed-ID
    prefix and MUST NOT be a registered wire form: a negative vector whose whole
    point is that the value is rejected, and a documented wire-form template.
    Neither can be recognised from a field name -- ``negative_cases``,
    ``reject_*`` and ``invalid_*`` are authoring conventions, not a contract, and
    a gate that trusted them would let any future value opt out by renaming its
    key. So the exemption is declared here instead, pinned to the exact JSON
    pointer, the exact carrier position and the exact value, with the reason
    recorded. Changing the value ends the exemption, and an entry that no longer
    matches a failing occurrence is reported as stale.
    """
    registry = load_json(lint, FIXTURE_TYPED_ID_EXEMPTION_PATH)
    exemptions: dict[tuple[str, str, str], str] = {}
    if not isinstance(registry, dict):
        return exemptions
    categories = registry.get("categories")
    if not isinstance(categories, dict) or not categories:
        lint.fail(FIXTURE_TYPED_ID_EXEMPTION_PATH, "categories must be a non-empty object")
        return exemptions
    rows = registry.get("entries")
    if not isinstance(rows, list):
        lint.fail(FIXTURE_TYPED_ID_EXEMPTION_PATH, "entries must be an array")
        return exemptions
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            lint.fail(FIXTURE_TYPED_ID_EXEMPTION_PATH, f"entries[{index}] must be an object")
            continue
        unknown = set(row) - {"pointer", "position", "value", "category", "reason"}
        if unknown:
            lint.fail(
                FIXTURE_TYPED_ID_EXEMPTION_PATH,
                f"entries[{index}] has unknown member(s) {sorted(unknown)}",
            )
        pointer = row.get("pointer")
        position = row.get("position")
        value = row.get("value")
        category = row.get("category")
        reason = row.get("reason")
        if not isinstance(pointer, str) or "#" not in pointer:
            lint.fail(
                FIXTURE_TYPED_ID_EXEMPTION_PATH,
                f"entries[{index}].pointer must be <fixture file>#<json pointer>",
            )
            continue
        fixture_name = pointer.split("#", 1)[0]
        if not (ARTIFACTS / "fixtures" / fixture_name).is_file():
            lint.fail(
                FIXTURE_TYPED_ID_EXEMPTION_PATH,
                f"{pointer}: names a file that is not a shipped fixture",
            )
            continue
        if position not in FIXTURE_TYPED_ID_POSITIONS:
            lint.fail(
                FIXTURE_TYPED_ID_EXEMPTION_PATH,
                f"{pointer}: position must be one of {sorted(FIXTURE_TYPED_ID_POSITIONS)}",
            )
            continue
        if not isinstance(value, str) or not value:
            lint.fail(
                FIXTURE_TYPED_ID_EXEMPTION_PATH,
                f"{pointer}: value must pin the exact exempted string",
            )
            continue
        if category not in categories:
            lint.fail(FIXTURE_TYPED_ID_EXEMPTION_PATH, f"{pointer}: unknown category {category!r}")
        if not isinstance(reason, str) or not reason.strip():
            lint.fail(FIXTURE_TYPED_ID_EXEMPTION_PATH, f"{pointer}: reason must be a non-empty string")
        key = (pointer, position, value)
        if key in exemptions:
            lint.fail(FIXTURE_TYPED_ID_EXEMPTION_PATH, f"duplicate exemption for {pointer}")
        exemptions[key] = pointer
    return exemptions


def check_typed_id_fixture_value_closure(lint: Lint) -> None:
    """Close conformance fixtures over the registered typed-ID wire forms.

    All three earlier typed-ID closures read ``typed_id_validation_documents``,
    which sweeps ``artifacts/schemas`` and ``artifacts/openapi`` only. A fixture
    validates nothing, so it was inside no closure at all -- and a shipped
    positive KAT is exactly where an unregistered wire form does the most damage:
    implementations align to the vector byte for byte, and any digest computed
    over the value freezes the wrong bytes into a published expectation.

    A fixture carries values rather than regexes, so this gate compares per
    value instead of per value space. Every concrete typed ID a fixture ships
    MUST carry a registered prefix and MUST be spelled by a registered form for
    that prefix, unless the exact path is registered in
    ``tools/data/registries/fixture-typed-id-exemption-registry.json``.
    """
    registry_path = ARTIFACTS / "registry" / "id-kind-registry.json"
    registry = load_json(lint, registry_path)
    if not isinstance(registry, dict):
        return
    prefixes, registry_errors = registered_typed_id_wire_prefixes(registry)
    for message in registry_errors:
        lint.fail(registry_path, message)
    if not prefixes:
        lint.fail(registry_path, "no canonical typed ID wire prefixes could be parsed")
        return
    forms = registered_typed_id_value_forms(lint, registry, registry_path)
    exemptions = fixture_typed_id_exemptions(lint)
    used: set[tuple[str, str, str]] = set()

    for path, document in typed_id_value_documents(lint):
        if document is None:
            continue
        for pointer, position, segment, payload, value in typed_id_fixture_value_rows(document):
            absolute = f"{path.name}#{pointer}"
            key = (absolute, position, value)
            # An entry stays live while the fixture still ships that exact value
            # at that exact pointer, whichever gate the value is exempted from:
            # the same registry now also pins deliberate negative vectors for
            # the digest-suite wire-code gate, which fires in the fixture pass.
            if key in exemptions:
                used.add(key)
            if f"ak:{segment}:" not in prefixes:
                if key in exemptions:
                    used.add(key)
                    continue
                lint.fail(
                    path,
                    f"{pointer} ships unregistered typed ID prefix 'ak:{segment}:' "
                    f"(value {value!r}); register it in "
                    "contract-registry.json#/id_kind_registry or drop the ak: prefix",
                )
                continue
            if payload_matches_registered_form(payload, forms.get(segment, [])):
                continue
            if key in exemptions:
                used.add(key)
                continue
            lint.fail(
                path,
                f"{pointer} ships ak:{segment} value {value!r}; it is not any wire form "
                "registered for that prefix, and a conformance vector MUST NOT publish a "
                "typed ID the registry never declared. Correct the value, or register the "
                "exact path in tools/data/registries/fixture-typed-id-exemption-registry.json",
            )

    for key in sorted(set(exemptions) - used):
        lint.fail(
            FIXTURE_TYPED_ID_EXEMPTION_PATH,
            f"stale fixture typed ID exemption: {key[0]} ({key[1]}) no longer carries "
            f"{key[2]!r} or no longer needs an exemption",
        )

    check_typed_id_fixture_positive_content_address_suites(lint, registry, exemptions)


SUITE_TAGGED_CONTENT_ADDRESS_PAYLOAD = "[A-Za-z0-9_-]{44}"


def fixture_case_declares_rejection(node: dict[str, Any]) -> bool:
    """True when a fixture case object declares, by a structured outcome, that it is rejected."""
    if node.get("expect_valid") is False:
        return True
    if node.get("semantic_outcome") == "reject":
        return True
    expected_result = node.get("expected_result")
    return isinstance(expected_result, str) and expected_result.startswith("reject")


def suite_tagged_content_address_kinds(registry: dict[str, Any]) -> dict[str, bool]:
    """Return ``wire segment -> fixed-suite`` for every 33-byte suite-tagged content address.

    The set is read from the registry, never listed here: every ``id_kinds`` row
    whose ``id_form`` is ``event_derived`` or ``suite_tagged_full_digest`` and
    every content-addressed ``special_forms`` row whose payload is the 44-char
    suite-tagged token. The flag marks the kinds digest-suite-registry.json pins
    to ``fixed_v1_content_address_suite`` (Event, Event-derived objects and
    StreamCommit); the others only need a registered active suite byte.
    """
    kinds: dict[str, bool] = {}
    for row in registry.get("id_kinds") or []:
        if not isinstance(row, dict) or not isinstance(row.get("kind"), str):
            continue
        if row.get("id_form") == "event_derived":
            kinds[row["kind"]] = True
        elif row.get("id_form") == "suite_tagged_full_digest":
            kinds[row["kind"]] = False
    for row in registry.get("special_forms") or []:
        if (
            isinstance(row, dict)
            and isinstance(row.get("kind"), str)
            and row.get("content_addressed") is True
            and row.get("payload_pattern") == SUITE_TAGGED_CONTENT_ADDRESS_PAYLOAD
        ):
            kinds[row["kind"]] = row["kind"] in {"stream_commit", "signer_evidence", "endpoint_bundle"}
    return kinds


def check_typed_id_fixture_positive_content_address_suites(
    lint: Lint,
    registry: dict[str, Any],
    exemptions: dict[tuple[str, str, str], str],
) -> None:
    """Hold every positive fixture content address to a registered digest suite.

    The value closure above proves a 44-char token has the registered shape; it
    cannot see the leading suite byte. `ak:stream_commit:AAAA…` is shape-valid,
    yet it decodes to suite code 0x00, which digest-suite-registry.json leaves
    permanently unassigned, so a receiver MUST reject it with
    `unsupported_digest_algorithm`. Publishing it in an `expect_valid: true`
    case asks conforming implementations to accept a value the protocol forbids.

    Every suite-tagged content address a positive case ships therefore has to
    decode to 33 canonical bytes with a zero reserved nibble and an active
    registered suite code; kinds pinned to the fixed v1 content-address suite
    must carry exactly that code. A subtree whose case object declares rejection
    (`expect_valid: false`, `semantic_outcome: "reject"`, `expected_result:
    "reject…"`) is a negative vector and stays out of scope, as does a
    `rejected_form(s)` branch (the fixture pass's NEGATIVE_TOKEN_PATH_SEGMENTS)
    and an exact pointer registered in tools/data/registries/fixture-typed-id-exemption-registry.json.
    """
    suite_path = ARTIFACTS / "registry" / "digest-suite-registry.json"
    suites = load_json(lint, suite_path)
    if not isinstance(suites, dict):
        return
    active_codes = {
        row.get("wire_code")
        for row in suites.get("suites") or []
        if isinstance(row, dict) and row.get("status") == "active" and isinstance(row.get("wire_code"), int)
    }
    fixed_suite = suites.get("fixed_v1_content_address_suite")
    fixed_codes = {
        row.get("wire_code")
        for row in suites.get("suites") or []
        if isinstance(row, dict) and row.get("canonical_id") == fixed_suite
    }
    if not active_codes or len(fixed_codes) != 1:
        lint.fail(suite_path, "digest suite registry must expose active wire codes and one fixed v1 content-address suite")
        return
    fixed_code = next(iter(fixed_codes))
    kinds = suite_tagged_content_address_kinds(registry)

    def check_value(path: Path, pointer: str, position: str, segment: str, payload: str, value: str) -> None:
        if segment not in kinds:
            return
        if (f"{path.name}#{pointer}", position, value) in exemptions:
            return
        token = payload[:44]
        try:
            body = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
        except (ValueError, binascii.Error):
            body = b""
        if len(body) != 33 or base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii") != token:
            lint.fail(path, f"{pointer} positive case ships ak:{segment} value {value!r} that is not a canonical 33-byte suite-tagged token")
            return
        header = body[0]
        suite_code = header & 0x0F
        if header >> 4:
            lint.fail(path, f"{pointer} positive case ships ak:{segment} value {value!r} with non-zero reserved header nibble")
        elif suite_code not in active_codes:
            lint.fail(
                path,
                f"{pointer} positive case ships ak:{segment} value {value!r} whose digest-suite code "
                f"0x{suite_code:02x} is not an active row of registry/digest-suite-registry.json; a receiver "
                "must reject it as unsupported_digest_algorithm",
            )
        elif kinds[segment] and suite_code != fixed_code:
            lint.fail(
                path,
                f"{pointer} positive case ships ak:{segment} value {value!r} with digest-suite code "
                f"0x{suite_code:02x}; this identity is fixed to suite 0x{fixed_code:02x}",
            )

    def visit(path: Path, node: Any, pointer: str) -> None:
        if isinstance(node, dict):
            if fixture_case_declares_rejection(node):
                return
            for key, child in node.items():
                if f".{key}." in NEGATIVE_TOKEN_PATH_SEGMENTS:
                    continue
                child_pointer = f"{pointer}/{json_pointer_token(key)}"
                for row in typed_id_value_occurrences(key, child_pointer, "object_key"):
                    check_value(path, *row)
                visit(path, child, child_pointer)
        elif isinstance(node, list):
            for index, child in enumerate(node):
                visit(path, child, f"{pointer}/{index}")
        elif isinstance(node, str):
            for row in typed_id_value_occurrences(node, pointer, "value"):
                check_value(path, *row)

    for path, document in typed_id_value_documents(lint):
        if document is not None:
            visit(path, document, "")


EVENT_KIND_VERB_FORMS = ("base", "past_participle", "not_applicable")
VERB_FORM_PROSE_ANCHOR = "verb_form"
VERB_FORM_PROSE_PATH = SPEC_ROOT / "zh" / "models" / "common-fields.md"


def prose_past_participle_event_kinds(text: str) -> tuple[set[str], list[str]]:
    """Parse the readable past-participle exception table into a per-kind set."""
    errors: list[str] = []
    kinds: set[str] = set()
    lines = text.splitlines()
    anchor = None
    for index, line in enumerate(lines):
        if VERB_FORM_PROSE_ANCHOR in line and "past_participle" in line:
            anchor = index
            break
    if anchor is None:
        return kinds, ["no verb_form registration paragraph found"]
    started = False
    for line in lines[anchor + 1:]:
        stripped = line.strip()
        if not stripped:
            if started:
                break
            continue
        if not stripped.startswith("|"):
            if started:
                break
            continue
        started = True
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if not cells:
            continue
        first = cells[0]
        if first in {"kind", ""} or set(first) <= {"-", ":", " "}:
            continue
        if not (first.startswith("`") and first.endswith("`")):
            errors.append(f"past-participle table row {first!r} must name one kind in backticks")
            continue
        kind = first.strip("`")
        if "/" in kind or " " in kind:
            errors.append(
                f"past-participle table row {kind!r} merges several kinds; use one kind per row"
            )
            continue
        if kind in kinds:
            errors.append(f"past-participle table lists {kind!r} twice")
        kinds.add(kind)
    if not started:
        errors.append("verb_form registration paragraph is not followed by a table")
    return kinds, errors


def event_kind_verb_form_errors(rows: object) -> list[str]:
    """Validate the terminal-segment classification carried by event_kind rows."""
    errors: list[str] = []
    if not isinstance(rows, list):
        return ["event_kinds must be an array"]
    for row in rows:
        if not isinstance(row, dict):
            errors.append("event_kinds rows must be objects")
            continue
        event_kind = row.get("event_kind")
        if not isinstance(event_kind, str) or not event_kind:
            errors.append("event_kinds row has a missing or non-string event_kind")
            continue
        if row.get("status") != "active":
            continue
        verb_form = row.get("verb_form")
        rationale = row.get("verb_form_rationale")
        if verb_form not in EVENT_KIND_VERB_FORMS:
            errors.append(
                f"{event_kind} must declare verb_form as one of "
                f"{list(EVENT_KIND_VERB_FORMS)}, found {verb_form!r}"
            )
            continue
        if verb_form == "past_participle":
            if not isinstance(rationale, str) or not rationale.strip():
                errors.append(
                    f"{event_kind} declares verb_form=past_participle without a non-empty "
                    "verb_form_rationale"
                )
        elif rationale is not None:
            errors.append(
                f"{event_kind} declares verb_form={verb_form} and MUST NOT carry a "
                "verb_form_rationale"
            )
    return errors


def check_event_kind_verb_form_registration(lint: Lint) -> None:
    """Close the terminal-segment classification across truth source, view and prose.

    An English suffix scan cannot decide this: ``bound`` and ``withheld`` are
    irregular past participles, so the registration is the only complete record
    and the readable table MUST close against it in both directions.
    """
    contract_path = ARTIFACTS / "registry" / "contract-registry.json"
    generated_path = ARTIFACTS / "registry" / "event-kind-registry.json"
    contract = load_json(lint, contract_path)
    generated = load_json(lint, generated_path)
    section = contract.get("event_kind_registry") if isinstance(contract, dict) else None
    source_rows = section.get("event_kinds") if isinstance(section, dict) else None
    for message in event_kind_verb_form_errors(source_rows):
        lint.fail(contract_path, message)
    if not isinstance(source_rows, list):
        return

    generated_rows = generated.get("event_kinds") if isinstance(generated, dict) else None
    if not isinstance(generated_rows, list):
        lint.fail(generated_path, "event_kinds must be an array")
        return
    source_map = {
        row.get("event_kind"): (row.get("verb_form"), row.get("verb_form_rationale"))
        for row in source_rows
        if isinstance(row, dict)
    }
    generated_map = {
        row.get("event_kind"): (row.get("verb_form"), row.get("verb_form_rationale"))
        for row in generated_rows
        if isinstance(row, dict)
    }
    if source_map != generated_map:
        for event_kind in sorted(set(source_map) | set(generated_map), key=str):
            if source_map.get(event_kind) != generated_map.get(event_kind):
                lint.fail(
                    generated_path,
                    f"generated verb_form registration for {event_kind!r} drifted from "
                    "contract-registry.json (run python tools/artifact_pipeline.py generate)",
                )

    registered = {
        row.get("event_kind")
        for row in source_rows
        if isinstance(row, dict)
        and row.get("status") == "active"
        and row.get("verb_form") == "past_participle"
    }
    prose_kinds, prose_errors = prose_past_participle_event_kinds(
        read_text(VERB_FORM_PROSE_PATH)
    )
    for message in prose_errors:
        lint.fail(VERB_FORM_PROSE_PATH, message)
    for event_kind in sorted(registered - prose_kinds, key=str):
        lint.fail(
            VERB_FORM_PROSE_PATH,
            f"{event_kind} is registered as past_participle but missing from the readable table",
        )
    for event_kind in sorted(prose_kinds - registered, key=str):
        lint.fail(
            VERB_FORM_PROSE_PATH,
            f"{event_kind} is listed as a past-participle exception but is not registered "
            "with verb_form=past_participle",
        )



def check_text_files_utf8_no_nul(lint: Lint) -> None:
    """Reject binary-corrupted text contract files.

    NUL bytes in Markdown or machine artifacts are usually editor or merge
    corruption. They can render invisible in review but break site builds,
    artifact consumption, and generated SDK input.
    """
    for path in text_contract_files():
        raw = path.read_bytes()
        if b"\x00" in raw:
            lint.fail(path, "text contract file contains NUL byte(s)")
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            lint.fail(path, f"text contract file is not valid UTF-8: {exc}")



SHARED_PROOF_LEAF = ("event-envelope.schema.json", "/$defs/proof")
PROOF_CONTEXT_ANNOTATION = "x-arkret-proof-context"
PROOF_CONTEXT_SET_ANNOTATION = "x-arkret-proof-contexts"
SIGNATURE_DOMAIN_ANNOTATION = "x-arkret-signature-domain"
SIGNATURE_DOMAIN_SET_ANNOTATION = "x-arkret-signature-domains"
SECURITY_DOMAIN_LABEL_PATTERN = r"ak\.[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*\.v1"
LEGACY_PROOF_CONTEXT_PATTERN = r"ak\.[a-z0-9-]+-proof-v1"
REPLAY_CACHE_NAMESPACE_PRIMITIVE = "replay_cache_namespace"
DOMAIN_SEPARATION_PRIMITIVES = frozenset(
    {
        "canonical_json_sha256",
        "merkle_leaf_sha256",
        "merkle_node_sha256",
        "merkle_root_sha256",
        "detached_signature",
        "http_message_signature",
        "hpke_info",
        REPLAY_CACHE_NAMESPACE_PRIMITIVE,
    }
)


def _proof_pointer_escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _proof_schema_documents(lint: Lint) -> dict[str, Any]:
    documents: dict[str, Any] = {}
    for schema_path in sorted((ARTIFACTS / "schemas").glob("*.json")):
        document = load_json(lint, schema_path)
        if isinstance(document, (dict, list)):
            documents[schema_path.name] = document
    return documents


def _proof_ref_edges(documents: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    """Every ``$ref`` edge between schema nodes as (file, node_pointer, target_file, target_pointer)."""
    edges: list[tuple[str, str, str, str]] = []

    def walk(file_name: str, node: Any, pointer: str) -> None:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                target, _, fragment = ref.partition("#")
                target_file = file_name if not target else target.split("/")[-1]
                if target_file in documents:
                    edges.append((file_name, pointer, target_file, fragment))
            for key, child in node.items():
                walk(file_name, child, f"{pointer}/{_proof_pointer_escape(key)}")
        elif isinstance(node, list):
            for index, child in enumerate(node):
                walk(file_name, child, f"{pointer}/{index}")

    for file_name, document in documents.items():
        walk(file_name, document, "")
    return edges


def _shared_proof_use_points(documents: dict[str, Any]) -> list[tuple[str, str]]:
    """Terminal use points of the shared detached-proof leaf.

    A node is proof-carrying when its ``$ref`` chain terminates at
    ``event-envelope.schema.json#/$defs/proof`` or the shared MIMI operation signature. Intermediate aliases such as
    ``high-risk-authority-proof.schema.json#/$defs/detached_proof`` are consumed by
    the nodes that reference them, so only unreferenced proof-carrying nodes are
    reported: those are the places where a detached proof actually lands in a wire
    object family and therefore need a registered context.
    """
    edges = _proof_ref_edges(documents)
    leaves = {
        SHARED_PROOF_LEAF,
        ("mimi-operations.schema.json", "/$defs/signature"),
        ("mimi-interop.schema.json", "/$defs/provider_directory_proof"),
    }
    proof_nodes = {(file, pointer) for file, pointer, tf, tp in edges if (tf, tp) in leaves}
    changed = True
    while changed:
        changed = False
        for file, pointer, target_file, target_pointer in edges:
            if (target_file, target_pointer) in proof_nodes and (file, pointer) not in proof_nodes:
                proof_nodes.add((file, pointer))
                changed = True
    referenced = {(target_file, target_pointer) for _, _, target_file, target_pointer in edges}
    return sorted(node for node in proof_nodes if node not in referenced)


def _resolve_proof_schema_ref(documents: dict[str, Any], schema_ref: str) -> tuple[str, str, Any]:
    """Resolve ``schemas/<file>.json#/<pointer>`` to (file, pointer, node-or-None)."""
    file_part, _, fragment = schema_ref.partition("#")
    file_name = file_part.split("/")[-1]
    document = documents.get(file_name)
    if document is None:
        return file_name, fragment, None
    if not fragment:
        return file_name, "", document
    try:
        node = resolve_json_pointer(document, "#" + fragment)
    except (KeyError, IndexError, ValueError):
        return file_name, fragment, None
    return file_name, fragment, node


def _proof_anchor_covers(anchor: tuple[str, str], file_name: str, pointer: str) -> bool:
    anchor_file, anchor_pointer = anchor
    if anchor_file != file_name:
        return False
    return anchor_pointer == "" or pointer == anchor_pointer or pointer.startswith(anchor_pointer + "/")


def _proof_annotation_at(documents: dict[str, Any], file_name: str, pointer: str) -> tuple[str, Any] | None:
    """Nearest proof-context annotation at the node or one of its ancestors."""
    parts = [part for part in pointer.split("/") if part != ""]
    while True:
        node_pointer = "".join(f"/{part}" for part in parts)
        _, _, node = _resolve_proof_schema_ref(documents, f"{file_name}#{node_pointer}")
        if isinstance(node, dict):
            if PROOF_CONTEXT_SET_ANNOTATION in node:
                return PROOF_CONTEXT_SET_ANNOTATION, node[PROOF_CONTEXT_SET_ANNOTATION]
            if PROOF_CONTEXT_ANNOTATION in node:
                return PROOF_CONTEXT_ANNOTATION, node[PROOF_CONTEXT_ANNOTATION]
        if not parts:
            return None
        parts.pop()


def _proof_annotated_nodes(document: Any) -> list[tuple[str, dict[str, Any]]]:
    """Every node carrying a proof-context annotation, keyed by JSON Pointer."""
    found: list[tuple[str, dict[str, Any]]] = []

    def walk(node: Any, pointer: str) -> None:
        if isinstance(node, dict):
            if PROOF_CONTEXT_ANNOTATION in node or PROOF_CONTEXT_SET_ANNOTATION in node:
                found.append((pointer, node))
            for key, child in node.items():
                walk(child, f"{pointer}/{_proof_pointer_escape(key)}")
        elif isinstance(node, list):
            for index, child in enumerate(node):
                walk(child, f"{pointer}/{index}")

    walk(document, "")
    return found


def _proof_transcript_property_names(
    documents: dict[str, Any], file_name: str, node: Any, depth: int = 0
) -> set[str]:
    """Collect explicitly declared transcript members through schema overlays.

    This is deliberately narrower than instance validation: it only answers whether
    a registered binding member has a declared schema source. Conditional branches
    contribute their properties, while ``if``/``not`` predicates do not.
    """
    if depth > 12 or not isinstance(node, dict):
        return set()
    names = set((node.get("properties") or {}).keys()) if isinstance(node.get("properties"), dict) else set()
    reference = node.get("$ref")
    if isinstance(reference, str):
        target, _, fragment = reference.partition("#")
        target_file = file_name if not target else target.split("/")[-1]
        target_document = documents.get(target_file)
        if target_document is not None:
            try:
                target_node = resolve_json_pointer(target_document, "#" + fragment) if fragment else target_document
            except (KeyError, IndexError, ValueError):
                target_node = None
            names.update(_proof_transcript_property_names(documents, target_file, target_node, depth + 1))
    for keyword in ("allOf", "oneOf", "anyOf"):
        for branch in node.get(keyword) or []:
            names.update(_proof_transcript_property_names(documents, file_name, branch, depth + 1))
    for keyword in ("then", "else"):
        names.update(_proof_transcript_property_names(documents, file_name, node.get(keyword), depth + 1))
    return names


def _check_domain_binding_schema_closure(
    lint: Lint,
    path: Path,
    documents: dict[str, Any],
    index: int,
    row: dict[str, Any],
) -> None:
    """Require every domain binding member to have a schema or explicit injected source."""
    refs: list[str] = []
    schema_ref = row.get("schema_ref")
    if isinstance(schema_ref, str):
        refs.append(schema_ref)
    transcript_refs = row.get("transcript_schema_refs")
    if transcript_refs is not None:
        if not isinstance(transcript_refs, list) or not transcript_refs or not all(
            isinstance(item, str) and item.startswith("schemas/") for item in transcript_refs
        ):
            lint.fail(path, f"domain_separations[{index}].transcript_schema_refs must be a non-empty schemas/* string array")
            return
        refs.extend(transcript_refs)
    if not refs:
        if "injected_fields" in row:
            lint.fail(path, f"domain_separations[{index}].injected_fields requires schema_ref or transcript_schema_refs")
        return

    schema_fields: set[str] = set()
    for ref in refs:
        file_name, _, node = _resolve_proof_schema_ref(documents, ref)
        if not isinstance(node, dict):
            lint.fail(path, f"domain_separations[{index}] transcript schema does not resolve: {ref}")
            return
        schema_fields.update(_proof_transcript_property_names(documents, file_name, node))

    fields = row.get("binding_fields")
    if not isinstance(fields, list) or not all(isinstance(item, str) for item in fields):
        return
    binding_fields = {item.removesuffix("?") for item in fields}
    injected = row.get("injected_fields", [])
    if not isinstance(injected, list):
        lint.fail(path, f"domain_separations[{index}].injected_fields must be an array of field/source objects")
        return
    injected_names: set[str] = set()
    for injection_index, entry in enumerate(injected):
        if (
            not isinstance(entry, dict)
            or set(entry) != {"field", "source"}
            or not isinstance(entry.get("field"), str)
            or not entry["field"]
            or not isinstance(entry.get("source"), str)
            or not entry["source"].strip()
        ):
            lint.fail(
                path,
                f"domain_separations[{index}].injected_fields[{injection_index}] must be exactly a non-empty field/source object",
            )
            continue
        if entry["field"] in injected_names:
            lint.fail(path, f"domain_separations[{index}].injected_fields duplicates {entry['field']!r}")
        injected_names.add(entry["field"])
    missing = binding_fields - schema_fields
    if injected_names != missing:
        undeclared = sorted(missing - injected_names)
        stale = sorted(injected_names - missing)
        if undeclared:
            lint.fail(
                path,
                f"domain_separations[{index}].binding_fields names {undeclared} outside its registered transcript schemas; declare injected_fields sources",
            )
        if stale:
            lint.fail(
                path,
                f"domain_separations[{index}].injected_fields names {stale} that are already schema fields or not binding fields",
            )


def _proof_top_def(pointer: str) -> str:
    """The ``/$defs/<name>`` entry a pointer lives under, or "" for a root-level node."""
    parts = [part for part in pointer.split("/") if part != ""]
    if len(parts) >= 2 and parts[0] == "$defs":
        return f"/$defs/{parts[1]}"
    return ""


def _proof_packed_leaf_holders(documents: dict[str, Any]) -> dict[tuple[str, str], list[str]]:
    """Top-level ``$defs`` entries that reach another entry's subtree only through ``$ref``.

    A DTO container can pass the closure while still packing dozens of object families
    behind one proof node: every family ``$ref``s the same ``#/$defs/proofs`` alias, so
    there is a single terminal use point and one fragmentless row covers it. The wire
    graph then cannot tell the families apart, which is exactly what domain separation
    is supposed to do. Counting the distinct holders of a use point's own ``$defs``
    entry makes that shape mechanically visible.
    """
    holders: dict[tuple[str, str], set[str]] = {}
    for source_file, source_pointer, target_file, target_pointer in _proof_ref_edges(documents):
        if source_file != target_file:
            continue
        owner = _proof_top_def(target_pointer)
        holder = _proof_top_def(source_pointer)
        if not owner or not holder or holder == owner:
            continue
        holders.setdefault((target_file, owner), set()).add(holder)
    return {key: sorted(value) for key, value in holders.items()}


def _proof_named_field_values(document: Any, key: str) -> list[tuple[str, Any]]:
    """Every value carried by a field with this exact name, keyed by JSON Pointer."""
    found: list[tuple[str, Any]] = []

    def walk(node: Any, pointer: str) -> None:
        if isinstance(node, dict):
            for name, child in node.items():
                child_pointer = f"{pointer}/{_proof_pointer_escape(name)}"
                if name == key:
                    found.append((child_pointer, child))
                walk(child, child_pointer)
        elif isinstance(node, list):
            for index, child in enumerate(node):
                walk(child, f"{pointer}/{index}")

    walk(document, "")
    return found


def check_proof_context_registry(lint: Lint) -> None:
    """Close the shared detached-proof surface in both directions.

    Forward: every terminal use point of ``event-envelope.schema.json#/$defs/proof``
    must resolve to exactly one most-specific registry row. Reverse: every row must
    resolve to a real schema node, and a row whose subtree only contains use points
    owned by deeper rows is over-broad and must be tightened to the inner object
    family it claims. A canonical token regex is a spelling check, never the closure.
    """
    path = ARTIFACTS / "registry" / "proof-context-registry.json"
    data = load_json(lint, path)
    if not isinstance(data, dict):
        lint.fail(path, "proof context registry must be an object")
        return
    rows = data.get("contexts")
    if not isinstance(rows, list) or not rows:
        lint.fail(path, "proof context registry must contain non-empty contexts[]")
        return

    documents = _proof_schema_documents(lint)
    operation_registry = load_json(lint, ARTIFACTS / "registry" / "operation-registry.json")
    import sys as _sys; authentication_branches = _sys.modules[__name__]
    authentication_branches.check(lint, (operation_registry or {}).get("operations", []),
                                  data.get("domain_separations", []))
    known_operations = {
        row.get("operation")
        for row in (operation_registry or {}).get("operations", [])
        if isinstance(row, dict)
    }

    contexts: set[str] = set()
    families: set[str] = set()
    anchors: dict[str, tuple[str, str]] = {}
    consumer_operations: dict[str, str] = {}
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            lint.fail(path, f"contexts[{index}] must be an object")
            continue
        context = row.get("context")
        family = row.get("object_family")
        fields = row.get("binding_fields")
        schema_ref = row.get("schema_ref")
        consumer_operation = row.get("consumer_operation")
        if not isinstance(context, str) or not re.fullmatch(SECURITY_DOMAIN_LABEL_PATTERN, context):
            lint.fail(path, f"contexts[{index}].context is not a canonical proof context")
            context = None
        elif context in contexts:
            lint.fail(path, f"duplicate proof context {context}")
            context = None
        else:
            contexts.add(context)
        if not isinstance(family, str) or not family:
            lint.fail(path, f"contexts[{index}].object_family must be a non-empty string")
        elif family in families:
            lint.fail(path, f"duplicate proof object_family {family}")
        else:
            families.add(family)
        if not isinstance(fields, list) or not fields or not all(isinstance(item, str) and item for item in fields):
            lint.fail(path, f"contexts[{index}].binding_fields must be a non-empty string array")
        if consumer_operation is not None:
            if not isinstance(consumer_operation, str) or consumer_operation not in known_operations:
                lint.fail(
                    path,
                    f"contexts[{index}].consumer_operation is not a registered operation: {consumer_operation!r}",
                )
            elif context is not None:
                consumer_operations[context] = consumer_operation
        if not isinstance(schema_ref, str) or not schema_ref.startswith("schemas/"):
            lint.fail(path, f"contexts[{index}].schema_ref must point into artifacts/schemas")
            continue
        file_name, fragment, node = _resolve_proof_schema_ref(documents, schema_ref)
        if file_name not in documents:
            lint.fail(path, f"contexts[{index}].schema_ref does not resolve: {schema_ref}")
            continue
        if node is None:
            lint.fail(
                path,
                f"contexts[{index}].schema_ref fragment does not resolve to a schema node: {schema_ref}",
            )
            continue
        if not isinstance(node, dict):
            lint.fail(path, f"contexts[{index}].schema_ref must resolve to a schema object: {schema_ref}")
            continue
        if SIGNATURE_DOMAIN_ANNOTATION in node:
            lint.fail(
                path,
                f"contexts[{index}].schema_ref resolves an explicitly local signature domain; "
                "local proof leaves belong in domain_separations[]",
            )
        if context is not None:
            anchors[context] = (file_name, fragment)

    use_points = _shared_proof_use_points(documents)
    packed_holders = _proof_packed_leaf_holders(documents)
    owned: dict[str, list[tuple[str, str]]] = {context: [] for context in anchors}
    for file_name, pointer in use_points:
        covering = [context for context, anchor in anchors.items() if _proof_anchor_covers(anchor, file_name, pointer)]
        if not covering:
            lint.fail(
                path,
                "shared detached-proof use point has no registered context: "
                f"schemas/{file_name}#{pointer}",
            )
            continue
        depth = max(len(anchors[context][1]) for context in covering)
        resolved = sorted(context for context in covering if len(anchors[context][1]) == depth)
        for context in resolved:
            owned[context].append((file_name, pointer))
        annotation = _proof_annotation_at(documents, file_name, pointer)
        if len(resolved) > 1:
            # One shared wire leaf with several consumer contexts: the schema node must
            # enumerate them and every row must name the consuming operation it belongs to.
            if annotation is None or annotation[0] != PROOF_CONTEXT_SET_ANNOTATION:
                lint.fail(
                    path,
                    f"schemas/{file_name}#{pointer} is claimed by {len(resolved)} contexts "
                    f"({', '.join(resolved)}) but the schema node carries no "
                    f"{PROOF_CONTEXT_SET_ANNOTATION} enumerating them",
                )
            elif not isinstance(annotation[1], list) or sorted(annotation[1]) != resolved:
                lint.fail(
                    path,
                    f"{PROOF_CONTEXT_SET_ANNOTATION} at schemas/{file_name}#{pointer} must list "
                    f"exactly {resolved}",
                )
            missing = [context for context in resolved if context not in consumer_operations]
            if missing:
                lint.fail(
                    path,
                    "contexts sharing one schema anchor must each declare consumer_operation; "
                    f"missing for {', '.join(missing)}",
                )
            declared = [consumer_operations[context] for context in resolved if context in consumer_operations]
            if len(set(declared)) != len(declared):
                lint.fail(
                    path,
                    f"contexts sharing schemas/{file_name}#{pointer} declare a duplicate consumer_operation",
                )
            continue
        context = resolved[0]
        owner = _proof_top_def(pointer)
        holders = packed_holders.get((file_name, owner), []) if owner else []
        anchor_fragment = anchors[context][1]
        if len(holders) > 1 and not (
            anchor_fragment == owner or anchor_fragment.startswith(owner + "/")
        ):
            lint.fail(
                path,
                f"schemas/{file_name}#{pointer} is a packed shared-proof leaf: {owner} is reached from "
                f"{len(holders)} object families ({', '.join(holders)}) while only {context} covers it; "
                "give every family its own proof node and row, or register one row per consumer_operation",
            )
        if annotation is not None:
            if annotation[0] == PROOF_CONTEXT_ANNOTATION:
                if annotation[1] != context:
                    lint.fail(
                        path,
                        f"{PROOF_CONTEXT_ANNOTATION} at schemas/{file_name}#{pointer} is {annotation[1]!r} "
                        f"but the registry binds {context!r}",
                    )
            elif not isinstance(annotation[1], list) or sorted(annotation[1]) != [context]:
                lint.fail(
                    path,
                    f"{PROOF_CONTEXT_SET_ANNOTATION} at schemas/{file_name}#{pointer} must list "
                    f"exactly ['{context}']",
                )

    for context, anchor in sorted(anchors.items()):
        inside = [point for point in use_points if _proof_anchor_covers(anchor, *point)]
        if inside and not owned[context]:
            lint.fail(
                path,
                f"{context} claims schemas/{anchor[0]}#{anchor[1]} but every shared-proof use point "
                "inside it belongs to a deeper context; tighten schema_ref to the object family it describes",
            )
        if context in consumer_operations:
            _, _, node = _resolve_proof_schema_ref(documents, f"{anchor[0]}#{anchor[1]}")
            listed = node.get(PROOF_CONTEXT_SET_ANNOTATION) if isinstance(node, dict) else None
            if not isinstance(listed, list) or context not in listed:
                lint.fail(
                    path,
                    f"{context} declares consumer_operation, so schemas/{anchor[0]}#{anchor[1]} must list it "
                    f"in {PROOF_CONTEXT_SET_ANNOTATION}",
                )

    for file_name, document in sorted(documents.items()):
        for pointer, node in _proof_annotated_nodes(document):
            for key in (PROOF_CONTEXT_ANNOTATION, PROOF_CONTEXT_SET_ANNOTATION):
                value = node.get(key)
                if value is None:
                    continue
                declared = [value] if key == PROOF_CONTEXT_ANNOTATION else value
                if key == PROOF_CONTEXT_ANNOTATION and not isinstance(value, str):
                    lint.fail(ARTIFACTS / "schemas" / file_name, f"{key} at {pointer} must be a string")
                    continue
                if key == PROOF_CONTEXT_SET_ANNOTATION and (
                    not isinstance(value, list) or not value or not all(isinstance(item, str) for item in value)
                ):
                    lint.fail(ARTIFACTS / "schemas" / file_name, f"{key} at {pointer} must be a non-empty string array")
                    continue
                for item in declared:
                    if item not in anchors:
                        lint.fail(
                            ARTIFACTS / "schemas" / file_name,
                            f"{key} at {pointer} names an unregistered proof context: {item}",
                        )
                    elif not _proof_anchor_covers(anchors[item], file_name, pointer):
                        lint.fail(
                            ARTIFACTS / "schemas" / file_name,
                            f"{key} at {pointer} names {item}, whose registry schema_ref anchors elsewhere",
                        )

    legacy_token_re = re.compile(LEGACY_PROOF_CONTEXT_PATTERN)
    legacy_used: set[str] = set()
    for scan_path in SPEC_ROOT.rglob("*"):
        if scan_path.is_file() and scan_path.suffix.lower() in {".json", ".md", ".yaml", ".yml"}:
            legacy_used.update(legacy_token_re.findall(scan_path.read_text(encoding="utf-8")))
    for token in sorted(legacy_used):
        lint.fail(path, f"legacy proof context spelling is forbidden: {token}")

    # Domain separations are the second half of this file: separators that are not
    # signing contexts but still decide security outcomes. A replay-cache namespace
    # partitions a replay ledger, so an unregistered or reused literal silently merges
    # two surfaces' replay windows, and spelling one as a proof context (or carrying it
    # in a field named proof_context) makes two different primitives look like one.
    separations = data.get("domain_separations")
    if not isinstance(separations, list) or not separations:
        lint.fail(path, "proof context registry must contain non-empty domain_separations[]")
        separations = []
    domains: set[str] = set()
    separation_families: set[str] = set()
    replay_namespaces: set[str] = set()
    for index, row in enumerate(separations):
        if not isinstance(row, dict):
            lint.fail(path, f"domain_separations[{index}] must be an object")
            continue
        domain = row.get("domain")
        family = row.get("object_family")
        primitive = row.get("primitive")
        fields = row.get("binding_fields")
        if not isinstance(domain, str) or not re.fullmatch(SECURITY_DOMAIN_LABEL_PATTERN, domain):
            lint.fail(
                path,
                f"domain_separations[{index}].domain must be a canonical dot-separated snake_case v1 label",
            )
            domain = None
        elif domain in contexts:
            lint.fail(path, f"security domain label is registered as both context and domain separation: {domain}")
            domain = None
        elif domain in domains:
            lint.fail(path, f"duplicate domain separation {domain}")
            domain = None
        else:
            domains.add(domain)
        if not isinstance(family, str) or not family:
            lint.fail(path, f"domain_separations[{index}].object_family must be a non-empty string")
        elif family in families:
            lint.fail(
                path,
                f"domain separation object_family {family} is already a proof context object family",
            )
        elif family in separation_families:
            lint.fail(path, f"duplicate domain separation object_family {family}")
        else:
            separation_families.add(family)
        if primitive not in DOMAIN_SEPARATION_PRIMITIVES:
            lint.fail(
                path,
                f"domain_separations[{index}].primitive is not a registered primitive: {primitive!r}",
            )
        if not isinstance(fields, list) or not fields or not all(isinstance(item, str) and item for item in fields):
            lint.fail(path, f"domain_separations[{index}].binding_fields must be a non-empty string array")
        schema_ref = row.get("schema_ref")
        if schema_ref is not None:
            if not isinstance(schema_ref, str) or not schema_ref.startswith("schemas/"):
                lint.fail(
                    path,
                    f"domain_separations[{index}].schema_ref must point into artifacts/schemas",
                )
            else:
                file_name, fragment, node = _resolve_proof_schema_ref(documents, schema_ref)
                if not isinstance(node, dict):
                    lint.fail(path, f"domain_separations[{index}].schema_ref does not resolve: {schema_ref}")
                elif primitive == "detached_signature":
                    declared_domain = node.get(SIGNATURE_DOMAIN_ANNOTATION)
                    declared_domains = node.get(SIGNATURE_DOMAIN_SET_ANNOTATION)
                    if declared_domain != domain and not (
                        isinstance(declared_domains, list)
                        and len(declared_domains) == len(set(declared_domains))
                        and all(isinstance(item, str) for item in declared_domains)
                        and domain in declared_domains
                    ):
                        lint.fail(
                            ARTIFACTS / "schemas" / file_name,
                            f"{fragment or '/'} must declare {SIGNATURE_DOMAIN_ANNOTATION}={domain!r} "
                            f"or include it in {SIGNATURE_DOMAIN_SET_ANNOTATION}",
                        )
        _check_domain_binding_schema_closure(lint, path, documents, index, row)
        if primitive != REPLAY_CACHE_NAMESPACE_PRIMITIVE:
            continue
        defined_in = row.get("defined_in")
        if not isinstance(defined_in, str) or not defined_in:
            lint.fail(
                path,
                f"domain_separations[{index}] with primitive {REPLAY_CACHE_NAMESPACE_PRIMITIVE} "
                "must declare defined_in",
            )
            continue
        source = SPEC_ROOT / defined_in.split("#", 1)[0]
        if not source.is_file():
            lint.fail(path, f"domain_separations[{index}].defined_in does not resolve: {defined_in}")
        elif domain is not None and domain not in source.read_text(encoding="utf-8"):
            lint.fail(path, f"{domain} is not defined in its declared source {defined_in}")
        if domain is not None:
            replay_namespaces.add(domain)

    for fixture_path in sorted((ARTIFACTS / "fixtures").glob("*.json")):
        fixture = load_json(lint, fixture_path)
        if fixture is None:
            continue
        for pointer, value in _proof_named_field_values(fixture, "proof_context"):
            if not isinstance(value, str) or value not in contexts:
                lint.fail(
                    fixture_path,
                    f"proof_context at {pointer} is not a registered proof context: {value!r}",
                )
        for pointer, value in _proof_named_field_values(fixture, REPLAY_CACHE_NAMESPACE_PRIMITIVE):
            if not isinstance(value, str) or value not in replay_namespaces:
                lint.fail(
                    fixture_path,
                    f"{REPLAY_CACHE_NAMESPACE_PRIMITIVE} at {pointer} is not a registered "
                    f"replay-cache namespace: {value!r}",
                )



def check_timestamp_profile_single_source(lint: Lint) -> None:
    """Keep Arkret-owned absolute instants on the shared fixed-millisecond profile."""
    schema_root = ARTIFACTS / "schemas"
    time_path = schema_root / "time.schema.json"
    time_schema = load_json(lint, time_path)
    timestamp = ((time_schema or {}).get("$defs") or {}).get("timestamp")
    expected_pattern = (
        r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
        r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\.[0-9]{3}Z$"
    )
    if not isinstance(timestamp, dict) or timestamp.get("type") != "string":
        lint.fail(time_path, "$defs.timestamp must be a string schema")
    elif timestamp.get("format") != "date-time" or timestamp.get("pattern") != expected_pattern:
        lint.fail(time_path, "$defs.timestamp must define the fixed YYYY-MM-DDTHH:MM:SS.sssZ profile")

    external_allowlist = {
        ("service-operation-dtos.schema.json", "/$defs/ServiceWebvhInceptionOperation/properties/versionTime"),
    }

    def walk(path: Path, value: Any, pointer: str = "") -> None:
        if isinstance(value, dict):
            if value.get("format") == "date-time":
                key = (path.name, pointer)
                if path == time_path and pointer == "/$defs/timestamp":
                    pass
                elif key in external_allowlist:
                    if value.get("type") != "string":
                        lint.fail(path, f"external date-time allowlist entry must remain a string at {pointer}")
                else:
                    lint.fail(
                        path,
                        f"date-time at {pointer} must reference ./time.schema.json#/$defs/timestamp "
                        "(or be explicitly classified in the external/local allowlist)",
                    )
            for name, child in value.items():
                escaped = name.replace("~", "~0").replace("/", "~1")
                walk(path, child, f"{pointer}/{escaped}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(path, child, f"{pointer}/{index}")

    for path in sorted(schema_root.glob("*.json")):
        data = load_json(lint, path)
        if data is not None:
            walk(path, data)

    for path in sorted((ARTIFACTS / "openapi").glob("*.y*ml")):
        data = load_yaml(lint, path)
        if data is not None:
            walk(path, data)


def check_pcr_governance_policy(lint: Lint) -> None:
    """Intersect the shared PCR surface with immutable subject provenance."""
    path = ARTIFACTS / "profiles" / "conformance-profiles.json"
    profiles = load_json(lint, path) or {}
    profile = profiles.get("profile_requirements", {}).get(
        "ak.profile.principal_control_realm.v1", {}
    )
    policy = profile.get("pcr_governance_policy", {})
    if not isinstance(policy, dict):
        lint.fail(path, "pcr_governance_policy must be an object")
        return
    human = policy.get("human", {})
    required_human = {
        "purpose": "principal_control",
        "genesis_admission": "registration_anchor",
        "required_evidence": ["registration_anchor", "complete_ordered_genesis_unit", "accepted_receipt", "full_account_binding"],
        "governor": "account_station",
        "provenance_mutable": False,
        "rejected_event_kinds": ["ak.realm.governance_station.change"],
        "rejected_stages": ["freeze", "handoff_export", "handoff_import", "acceptance", "activation", "remote_proxy", "remote_publication", "foreign_current_authority", "public_authority_bundle"],
        "same_station_endpoint_key_deployment_update": "preserve_governance_generation",
        "public_authority_bundle_error": "not_found",
    }
    agent = policy.get("agent", {})
    required_agent = {
        "purpose": "agent_control",
        "genesis_admission": "delegated_pcr_genesis",
        "required_evidence": ["accepted_agent_control_genesis", "accepted_controller_provision", "full_agent_controller_account_binding"],
        "governor": "account_station",
        "provenance_mutable": False,
        "governance_generation": "0",
        "rejected_event_kinds": ["ak.realm.governance_station.change"],
        "rejected_stages": ["freeze", "handoff_export", "handoff_import", "acceptance", "activation", "remote_proxy", "remote_publication", "foreign_current_authority"],
        "same_station_endpoint_key_deployment_update": "preserve_governance_generation",
        "public_authority_bundle": "generation_zero_existing_disclosure",
    }
    if agent != required_agent:
        lint.fail(path, "pcr_governance_policy user-managed Agent fixed account-Station boundary is incomplete")
    schema_path = ARTIFACTS / "schemas" / "agent-authority-evidence.schema.json"
    schema = load_json(lint, schema_path) or {}
    bundle = schema.get("$defs", {}).get("agent_accepted_authority_bundle", {})
    if "authority_transitions" in bundle.get("required", []) or "authority_transitions" in bundle.get("properties", {}):
        lint.fail(schema_path, "fixed Agent authority closure must not carry a handoff history member")
    if human != required_human:
        lint.fail(path, "pcr_governance_policy Human fixed account-Station boundary is incomplete")
    if policy.get("binding_source") != "verified_accepted_genesis_provenance" or policy.get("unknown_provenance") != "reject_without_effects":
        lint.fail(path, "pcr_governance_policy must derive immutable accepted provenance and fail closed")
    expected = [
        {"purpose": "principal_control", "genesis_admission": "delegated_pcr_genesis", "authority_evidence": "accepted_organization_authority"},
    ]
    if policy.get("transferable_provenance") != expected:
        lint.fail(path, "pcr_governance_policy must preserve only independently authorized Organization PCR transfer")
    if policy.get("transfer_preconditions") != ["current_controller_authorization", "generation_and_head_cas", "old_authority_online", "complete_frozen_import", "both_service_signatures"]:
        lint.fail(path, "pcr_governance_policy must retain every shared handoff precondition")
    change = "ak.realm.governance_station.change"
    if change in profile.get("required_event_kinds", []):
        lint.fail(path, "Human PCR must not require unconditional handoff support")
    if change not in profile.get("realm_event_kind_policy", {}).get("allowed_event_kinds", []) or policy.get("required_event_kinds_for_transferable_provenance") != [change]:
        lint.fail(path, "shared PCR allowlist must retain conditional Organization handoff support")
    exposure_path = ARTIFACTS / "registry" / "contract-registry.json"
    exposure = (load_json(lint, exposure_path) or {}).get("event_kind_registry", {}).get("pcr_exposure", {}) or {}
    scoped = {"ak.pcr_exposure_policy." + name + ".v1" for name in (
        "planned_handoff_participant", "holder_hosting_proxy", "current_pcr_effect_publication"
    )}
    for row in exposure.get("authorization_policies", []):
        if row.get("policy_id") in scoped and (
            "pcr_governance_policy" not in row.get("description", "")
            or "Human and user-managed Agent reject without effects" not in row.get("description", "")
        ):
            lint.fail(exposure_path, "shared PCR migration exposure must exclude Human and user-managed Agent under pcr_governance_policy")


def check_pcr_exposure_registry(lint: Lint) -> None:
    """Close the read direction of the Principal Control Realm.

    realm_event_kind_policy.allowed_event_kinds says what may be written into a
    PCR. Nothing said what may leave it, so every outward path was decided once,
    in prose, in whichever document happened to need it. This gate makes the
    outward decision a registered artifact and fails when the two directions
    disagree.
    """
    check_pcr_governance_policy(lint)
    path = ARTIFACTS / "registry" / "contract-registry.json"
    data = (load_json(lint, path) or {}).get("event_kind_registry", {}).get("pcr_exposure", {})
    if not isinstance(data, dict):
        lint.fail(path, "pcr exposure registry must be an object")
        return

    disclosure_path = ARTIFACTS.parents[2] / "tools/data/registries/outward-disclosure-policy-registry.json"
    disclosure = load_json(lint, disclosure_path)
    if not isinstance(disclosure, dict):
        lint.fail(disclosure_path, "outward disclosure policy registry must be an object")
        return
    disclosure_rows = disclosure.get("policies")
    if not isinstance(disclosure_rows, list) or not disclosure_rows:
        lint.fail(disclosure_path, "policies must be a non-empty list")
        return
    disclosure_ids: set[str] = set()
    error_registry = load_json(lint, ARTIFACTS / "registry" / "error-code-registry.json") or {}
    error_status = {
        row.get("code"): row.get("http_status")
        for row in error_registry.get("codes", [])
        if isinstance(row, dict)
    }
    error_status.update({row["code"]: row["response_status"] for row in error_registry["reason_codes"] if "response_status" in row})
    body_classes = disclosure.get("body_shape_classes") or {}
    header_classes = disclosure.get("header_classes") or {}
    timing_classes = disclosure.get("timing_classes") or {}
    for index, policy in enumerate(disclosure_rows):
        where = f"policies[{index}]"
        if not isinstance(policy, dict):
            lint.fail(disclosure_path, f"{where} must be an object")
            continue
        policy_id = policy.get("policy_id")
        if not isinstance(policy_id, str) or not policy_id:
            lint.fail(disclosure_path, f"{where}.policy_id must be a non-empty string")
            continue
        if policy_id in disclosure_ids:
            lint.fail(disclosure_path, f"duplicate policy_id {policy_id}")
        disclosure_ids.add(policy_id)
        gates = policy.get("gate_order")
        target_read_gate = policy.get("target_read_gate")
        if (
            not isinstance(gates, list)
            or not gates
            or any(not isinstance(gate, str) or not gate for gate in gates)
            or len(gates) != len(set(gates))
        ):
            lint.fail(disclosure_path, f"{where}.gate_order must be a non-empty unique string list")
        elif target_read_gate not in gates:
            lint.fail(disclosure_path, f"{where}.target_read_gate must name a gate_order entry")
        buckets = policy.get("outward_buckets")
        if not isinstance(buckets, list):
            lint.fail(disclosure_path, f"{where}.outward_buckets must be a list")
            continue
        bucket_ids: set[str] = set()
        for position, bucket in enumerate(buckets):
            spot = f"{where}.outward_buckets[{position}]"
            if not isinstance(bucket, dict):
                lint.fail(disclosure_path, f"{spot} must be an object")
                continue
            bucket_id = bucket.get("bucket_id")
            if not isinstance(bucket_id, str) or not bucket_id or bucket_id in bucket_ids:
                lint.fail(disclosure_path, f"{spot}.bucket_id must be unique and non-empty")
            bucket_ids.add(bucket_id)
            code = bucket.get("code")
            if code not in error_status or bucket.get("http_status") != error_status.get(code):
                lint.fail(disclosure_path, f"{spot} code/http_status must match error-code-registry")
            if bucket.get("body_shape_class") not in body_classes:
                lint.fail(disclosure_path, f"{spot}.body_shape_class is not registered")
            if bucket.get("header_class") not in header_classes:
                lint.fail(disclosure_path, f"{spot}.header_class is not registered")
            if bucket.get("timing_class") not in timing_classes:
                lint.fail(disclosure_path, f"{spot}.timing_class is not registered")
            reasons = bucket.get("internal_reason_families")
            if not isinstance(reasons, list) or not reasons or len(reasons) != len(set(reasons)):
                lint.fail(disclosure_path, f"{spot}.internal_reason_families must be non-empty and unique")

    contract = load_json(lint, ARTIFACTS / "registry" / "contract-registry.json") or {}
    operation_rows = (contract.get("operation_registry") or {}).get("operations", [])
    operation_policy: dict[str, str] = {}
    for operation in operation_rows if isinstance(operation_rows, list) else []:
        if not isinstance(operation, dict):
            continue
        policy_id = operation.get("outward_disclosure_policy_id")
        if policy_id is not None:
            if policy_id not in disclosure_ids:
                lint.fail(disclosure_path, f"{operation.get('operation')} references unknown outward disclosure policy {policy_id}")
            operation_policy[operation.get("operation")] = policy_id
    keypackage_refs = {
        operation.get("operation")
        for operation in operation_rows
        if isinstance(operation, dict)
        and "keypackage-operations.schema.json" in str(operation.get("request_schema_ref", ""))
    }
    missing_keypackage_policy = sorted(keypackage_refs - set(operation_policy))
    if missing_keypackage_policy:
        lint.fail(disclosure_path, f"KeyPackage operations without outward disclosure policy: {missing_keypackage_policy}")
    mappings = load_json(lint, ARTIFACTS / "registry" / "operations-error-mapping.json") or {}
    pass

    try:
        compile_outcomes(mappings, load_json(lint, ARTIFACTS / "registry/error-code-registry.json"))
    except (KeyError, ValueError, TypeError) as exc:
        lint.fail(ARTIFACTS / "registry/operations-error-mapping.json", f"error_outcomes: {exc}")
    mapped_codes = {
        row.get("operation"): set(row.get("operation_specific", []))
        for row in mappings.get("operations", [])
        if isinstance(row, dict) and isinstance(row.get("operation_specific"), list)
    }
    mimi_signature_codes = {
        "http_signature_required",
        "http_signature_invalid",
        "signature_window_invalid",
    }
    expected_mimi_signature_operations = {
        "ak.peer.mimi.strand.command.notify.v1",
        "ak.peer.mimi.media.command.proxy_download.v1",
        "ak.peer.mimi.consent.command.request.v1",
        "ak.peer.mimi.message.command.submit.v1",
        "ak.peer.mimi.consent.command.update.v1",
        "ak.peer.mimi.strand.command.update.v1",
        "ak.peer.mimi.key_material.exchange.request.v1",
        "ak.open.mimi.identifier.read.lookup.v1",
    }
    for operation in operation_rows:
        schemes = {key for branch in operation["http_binding"]["security"] for key in branch}
        if signature_modes(operation["operation"], schemes):
            mapped_codes.setdefault(operation["operation"], set()).update(
                mappings["http_projection"]["http_message_signature_bindings"])
    actual_mimi_signature_operations = {
        operation_id
        for operation_id, codes in mapped_codes.items()
        if isinstance(operation_id, str)
        and operation_id.startswith(("ak.open.mimi.", "ak.peer.mimi."))
        and mimi_signature_codes.issubset(codes)
    }
    if actual_mimi_signature_operations != expected_mimi_signature_operations:
        lint.fail(
            ARTIFACTS / "registry" / "operations-error-mapping.json",
            "MIMI RFC 9421 operation closure mismatch: "
            f"missing={sorted(expected_mimi_signature_operations - actual_mimi_signature_operations)!r}, "
            f"stale={sorted(actual_mimi_signature_operations - expected_mimi_signature_operations)!r}",
        )
    for unsigned_read in ("ak.open.mimi.provider_directory.resource.get.v1",):
        if mapped_codes.get(unsigned_read, set()) & mimi_signature_codes:
            lint.fail(
                ARTIFACTS / "registry" / "operations-error-mapping.json",
                f"{unsigned_read} must remain outside the per-request source-signature profile",
            )
    mimi_fixture_path = ARTIFACTS / "fixtures" / "mimi-interop-fixture.json"
    # A reserved vector without a fixture is not executable evidence. Generic
    # vector traceability rejects active vectors without real fixture bindings.
    if mimi_fixture_path.exists():
        mimi_fixture = load_json(lint, mimi_fixture_path) or {}
        signature_vector = next(
            (
                row for row in mimi_fixture.get("cases", [])
                if isinstance(row, dict)
                and row.get("vector") == "ak.vector.mimi.identifier_query_source_signature.v1"
            ),
            None,
        )
        if not isinstance(signature_vector, dict):
            lint.fail(mimi_fixture_path, "missing identifier-query source-signature negative vector")
        else:
            negative_codes = {
                case.get("expected_reason_code")
                for case in signature_vector.get("cases", [])
                if isinstance(case, dict) and case.get("identifier_response_constructed") is False
            }
            if not {"http_signature_required", "http_signature_invalid"}.issubset(negative_codes):
                lint.fail(
                    mimi_fixture_path,
                    "identifier-query vector must reject missing and invalid signatures before response construction",
                )
    forbidden_claim_details = {
        "principal_unknown",
        "keypackage_unknown",
        "keypackage_already_consumed",
    }
    for operation_id, policy_id in operation_policy.items():
        if policy_id != "ak.outward_disclosure.target_private_claim.v1":
            continue
        codes = mapped_codes.get(operation_id, set())
        if "claim_failed" not in codes or codes & forbidden_claim_details:
            lint.fail(disclosure_path, f"{operation_id} target-private claim mapping must expose claim_failed and no target-private detail codes")

    carrier_kinds = data.get("carrier_kinds")
    surface_kinds = data.get("surface_kinds")
    if not isinstance(carrier_kinds, dict) or not carrier_kinds:
        lint.fail(path, "carrier_kinds must be a non-empty object")
        return
    if not isinstance(surface_kinds, dict) or not surface_kinds:
        lint.fail(path, "surface_kinds must be a non-empty object")
        return

    def policy_ids(key: str) -> set[str]:
        rows = data.get(key)
        if not isinstance(rows, list) or not rows:
            lint.fail(path, f"{key} must be a non-empty list")
            return set()
        out: set[str] = set()
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                lint.fail(path, f"{key}[{index}] must be an object")
                continue
            policy_id = row.get("policy_id")
            description = row.get("description")
            if not isinstance(policy_id, str) or not policy_id:
                lint.fail(path, f"{key}[{index}].policy_id must be a non-empty string")
                continue
            if policy_id in out:
                lint.fail(path, f"duplicate policy {policy_id}")
            if not isinstance(description, str) or not description.strip():
                lint.fail(path, f"{key}[{index}] must explain the policy")
            out.add(policy_id)
        return out

    authorization_policies = policy_ids("authorization_policies")
    anti_enumeration_policies = policy_ids("anti_enumeration_policies")
    controller_id = "ak.pcr_exposure_policy.current_agent_controller.v1"
    controller = next((x for x in data.get("authorization_policies", []) if isinstance(x, dict) and x.get("policy_id") == controller_id), {})
    if controller.get("required_native_facts") != [
        "accepted_agent_control_genesis", "accepted_immutable_controller_provision",
        "complete_same_station_subject_and_controller_accounts", "current_controller_binding_and_lifecycle",
        "current_controller_device_generation_and_lifecycle", "current_native_control_delegation_for_exact_purpose",
        "exact_subject_pcr_original_and_covering_commit",
    ] or controller.get("forbidden_surfaces") != ["human_pcr", "foreign_realm", "peer", "public", "key_backup", "business_history"]:
        lint.fail(path, "Agent PCR controller must retain every exact native qualification and forbidden surface")

    profiles = load_json(lint, ARTIFACTS / "profiles" / "conformance-profiles.json")
    allowlist = (
        ((profiles or {}).get("profile_requirements") or {})
        .get("ak.profile.principal_control_realm.v1", {})
        .get("realm_event_kind_policy", {})
        .get("allowed_event_kinds")
    )
    if not isinstance(allowlist, list) or not allowlist:
        lint.fail(path, "PCR allowlist is unavailable; the exposure registry cannot be closed")
        return

    placement = profiles["profile_requirements"]["ak.profile.principal_control_realm.v1"].get("agent_control_event_placement", {})
    controller_kinds = set(placement.get("agent_pcr_event_kinds", [])) | {
        "ak.realm.create", "ak.identity.resolution.update", "ak.policy.set", "ak.mls.history_recovery",
    }
    if "ak.key_backup.active_series" in controller_kinds:
        lint.fail(path, "Agent PCR must not select a backup series")

    operations = load_json(lint, ARTIFACTS / "registry" / "operation-registry.json")
    operation_ids = {
        row.get("operation")
        for row in ((operations or {}).get("operations") or [])
        if isinstance(row, dict)
    }

    rows = data.get("event_kinds")
    if not isinstance(rows, list) or not rows:
        lint.fail(path, "event_kinds must be a non-empty list")
        return

    declared: list[str] = []
    outward_fragments: list[tuple[str, Any]] = []
    registered_schema_kind_pairs: set[tuple[str, str]] = set()
    private_kinds: set[str] = set()

    def resolve_pointer(document: Any, pointer: str) -> Any:
        cursor = document
        for raw_token in pointer.split("/")[1:]:
            token = raw_token.replace("~1", "/").replace("~0", "~")
            if isinstance(cursor, list):
                cursor = cursor[int(token)]
            else:
                cursor = cursor[token]
        return cursor

    for index, row in enumerate(rows):
        where = f"event_kinds[{index}]"
        if not isinstance(row, dict):
            lint.fail(path, f"{where} must be an object")
            continue
        event_kind = row.get("event_kind")
        exposures = row.get("exposures")
        if not isinstance(event_kind, str) or not event_kind:
            lint.fail(path, f"{where}.event_kind must be a non-empty string")
            continue
        declared.append(event_kind)
        if not isinstance(exposures, list):
            lint.fail(path, f"{where}.exposures must be a list")
            continue
        controller_carriers = [x for x in exposures if isinstance(x, dict) and x.get("authorization_policy_id") == controller_id]
        controller_ops = {"ak.self.committed_event.read.scan.v1", "ak.self.committed_event.resource.get.v1"}
        if event_kind not in controller_kinds:
            if controller_carriers:
                lint.fail(path, f"{where} is outside the Agent controller original read set")
        elif len(controller_carriers) != 2 or {x.get("operation") for x in controller_carriers} != controller_ops or any(
            x.get("carrier") != "exact_event" or x.get("surface") != "operation" or x.get("direction") != "response"
            or x.get("anti_enumeration_policy_id") != "ak.pcr_anti_enumeration.indistinguishable_not_found.v1"
            for x in controller_carriers
        ):
            lint.fail(path, f"{where} must retain only the two exact private Agent controller original read carriers")
        if not exposures:
            private_kinds.add(event_kind)
            continue
        for position, exposure in enumerate(exposures):
            spot = f"{where}.exposures[{position}]"
            if not isinstance(exposure, dict):
                lint.fail(path, f"{spot} must be an object")
                continue
            carrier = exposure.get("carrier")
            surface = exposure.get("surface")
            schema_ref = exposure.get("schema_ref")
            pointers = exposure.get("json_pointers")
            authorization = exposure.get("authorization_policy_id")
            anti_enumeration = exposure.get("anti_enumeration_policy_id")
            disclosure_policy = exposure.get("outward_disclosure_policy_id")
            if carrier not in carrier_kinds:
                lint.fail(path, f"{spot}.carrier is not a registered carrier kind")
            if surface not in surface_kinds:
                lint.fail(path, f"{spot}.surface is not a registered surface kind")
            if authorization not in authorization_policies:
                lint.fail(path, f"{spot}.authorization_policy_id is not registered")
            if anti_enumeration is not None and anti_enumeration not in anti_enumeration_policies:
                lint.fail(path, f"{spot}.anti_enumeration_policy_id is not registered")
            mapping = data.get("outward_disclosure_policy_mapping") or {}
            anti_mapping = mapping.get("anti_enumeration_policy_ids") or {}
            resolved_disclosure = disclosure_policy
            if resolved_disclosure is None:
                if authorization == mapping.get("public_authorization_policy_id"):
                    resolved_disclosure = mapping.get("public_policy_id")
                elif anti_enumeration is not None:
                    resolved_disclosure = anti_mapping.get(anti_enumeration)
                else:
                    resolved_disclosure = mapping.get("authenticated_default_policy_id")
            if resolved_disclosure not in disclosure_ids:
                lint.fail(path, f"{spot} does not resolve a registered outward disclosure policy")
            if surface == "operation":
                if exposure.get("operation") not in operation_ids:
                    lint.fail(path, f"{spot}.operation_id is not a registered operation")
                if exposure.get("direction") not in {"request", "response"}:
                    lint.fail(path, f"{spot}.direction must be request or response")
            elif "operation" in exposure:
                lint.fail(path, f"{spot} declares operation_id on a non-operation surface")
            if not isinstance(schema_ref, str) or not schema_ref:
                lint.fail(path, f"{spot}.schema_ref must be a non-empty string")
                continue
            file_ref, _, fragment = schema_ref.partition("#")
            schema_path = ARTIFACTS / file_ref
            if not schema_path.is_file():
                lint.fail(path, f"{spot}.schema_ref does not resolve: {schema_ref}")
                continue
            document = load_json(lint, schema_path)
            if document is None:
                continue
            if fragment:
                try:
                    fragment_node = resolve_pointer(document, fragment)
                    outward_fragments.append((event_kind, fragment_node))
                except (KeyError, IndexError, ValueError):
                    lint.fail(path, f"{spot}.schema_ref fragment does not resolve: {schema_ref}")
                    continue
            else:
                fragment_node = document
                outward_fragments.append((event_kind, document))
            registered_schema_kind_pairs.add((schema_ref, event_kind))
            annotation = fragment_node.get("x-arkret-pcr-outward-event-kinds") if isinstance(fragment_node, dict) else None
            if not isinstance(annotation, list) or event_kind not in annotation:
                lint.fail(path, f"{spot}.schema_ref target lacks x-arkret-pcr-outward-event-kinds annotation for {event_kind}")
            if not isinstance(pointers, list):
                lint.fail(path, f"{spot}.json_pointers must be a list")
                continue
            for pointer in pointers:
                if not isinstance(pointer, str) or not pointer.startswith("/"):
                    lint.fail(path, f"{spot}.json_pointers entries must be JSON pointers")
                    continue
                try:
                    resolve_pointer(document, pointer)
                except (KeyError, IndexError, ValueError):
                    lint.fail(
                        path,
                        f"{spot}.json_pointers does not resolve in {file_ref}: {pointer}",
                    )

    missing = sorted(set(allowlist) - set(declared))
    extra = sorted(set(declared) - set(allowlist))
    if missing:
        lint.fail(path, f"PCR allowlist kinds without an exposure decision: {missing}")
    if extra:
        lint.fail(path, f"exposure decisions for kinds outside the PCR allowlist: {extra}")
    duplicates = sorted({kind for kind in declared if declared.count(kind) > 1})
    if duplicates:
        lint.fail(path, f"duplicate event_kind rows: {duplicates}")

    # Reverse direction: a schema cannot mark a PCR kind as outward without an
    # exact registry exposure that names the same annotated schema fragment.
    for schema_path in sorted((ARTIFACTS / "schemas").glob("*.json")):
        document = load_json(lint, schema_path)
        if not isinstance(document, dict):
            continue

        def walk_annotations(node: Any, tokens: list[str]) -> None:
            if isinstance(node, dict):
                annotation = node.get("x-arkret-pcr-outward-event-kinds")
                if annotation is not None:
                    if not isinstance(annotation, list) or not annotation:
                        lint.fail(schema_path, "x-arkret-pcr-outward-event-kinds must be a non-empty list")
                    else:
                        fragment = "/".join(token.replace("~", "~0").replace("/", "~1") for token in tokens)
                        schema_ref = f"schemas/{schema_path.name}" + (f"#/{fragment}" if fragment else "")
                        for kind in annotation:
                            if (schema_ref, kind) not in registered_schema_kind_pairs:
                                lint.fail(schema_path, f"unregistered PCR outward annotation {kind} at {schema_ref}")
                for key, value in node.items():
                    if key != "x-arkret-pcr-outward-event-kinds":
                        walk_annotations(value, [*tokens, key])
            elif isinstance(node, list):
                for index, value in enumerate(node):
                    walk_annotations(value, [*tokens, str(index)])

        walk_annotations(document, [])

    # A kind declared PCR-private must not be reachable through a fragment some
    # other kind already opened. This is the check that catches a carrier quietly
    # widened to a second kind.
    for private in sorted(private_kinds):
        for owner, fragment in outward_fragments:
            if private in json.dumps(fragment, ensure_ascii=False):
                lint.fail(
                    path,
                    f"PCR-private kind {private} is reachable inside the outward carrier "
                    f"registered for {owner}",
                )
                break


# --- Consolidated from metadata.py ---
"""Expose the canonical artifact metadata contract to direct lint invocations."""

from tools.checks.check_artifact_metadata import check as _check_artifact_metadata_tree

from .core import Lint, ROOT


def check_artifact_metadata(lint: Lint) -> None:
    for error in _check_artifact_metadata_tree(ROOT):
        lint.fail(ROOT, error)


# --- Consolidated from authentication_branches.py ---
"""Audit every HTTP transport alternative and the signed device-authorization fields."""
from collections import Counter
import json
from .core import ARTIFACTS, TOOLS_ROOT


def authentication_errors(operations, schemes, domains, payload, cert, inventory):
    expected = Counter((op, tuple(group["security_schemes"]))
                       for group in inventory["transport"] for op in group["operations"])
    actual = Counter()
    for operation in operations:
        name = operation["operation"]
        for branch in operation["http_binding"]["security"] or [{}]:
            key = name, tuple(sorted(branch))
            actual[key] += 1
            if actual[key] != 1 or not set(branch) <= set(schemes):
                yield f"duplicate or unknown authentication branch {key}"
    if expected != actual:
        yield f"authentication drift: missing {expected-actual}, unexpected {actual-expected}"

    source = "./endpoint_capability_certificate/candidate_pop_signature"
    device = "./device_signature"
    branches = inventory["device_authorize_payload"]
    conditions = {c["if"]["properties"]["authorization_binding_kind"]["const"]: c["then"]
                  for c in payload["allOf"]}
    if set(conditions) != set(branches) or len(conditions) != len(payload["allOf"]):
        yield "device proof branches differ from authorization conditions"
    descriptors = {d["domain"]: d["transcript_descriptor"] for d in domains
                   if d["primitive"] == "detached_signature"}
    for kind, fields in branches.items():
        required = set(payload["required"]) | set(conditions.get(kind, {}).get("required", []))
        targets = {device} if kind == "accepted_device" else set()
        if "account_generation_certificate" in required:
            targets.add("./account_generation_certificate/anchor_device_pop_signature")
        if "endpoint_capability_certificate" in required and "candidate_pop_signature" in cert["required"]:
            targets.add(source)
        forbidden = conditions.get(kind, {}).get("not", {}).get("anyOf", [])
        if (set(fields) != targets or ("device_signature" in required) != (device in targets)
                or ({"required": ["device_signature"]} in forbidden) != (device not in targets)):
            yield f"{kind}: incomplete proof sources"
        for path, entry in fields.items():
            domain = entry.get("transcript_descriptor_id")
            descriptor = descriptors.get(domain, {})
            if (set(entry) != {"transcript_descriptor_id"}
                    or not descriptor.get("positive_negative_vector_refs")
                    or path != device and descriptor.get("proof_field_path") != "/" + path.split("/")[-1]):
                yield f"{kind}: unresolved descriptor {domain}"
        if kind == "accepted_device" and fields.get(device) != {
            "transcript_descriptor_id": "ak.device_authorize_accepted_device_possession_proof.v1"
        }:
            yield "pairing requires an independent target proof"


def check(lint, operations, domains):
    path = TOOLS_ROOT / "data/registries/authentication-branches.json"

    def load(name):
        return json.loads((ARTIFACTS / name).read_text(encoding="utf-8"))

    try:
        schemes = load("registry/contract-registry.json")["http_openapi"]["document"]["components"]["securitySchemes"]
        payload = load("schemas/event-payload.schema.json")["$defs"]["device_authorize_payload"]
        cert = load("schemas/endpoint-auth-bundle.schema.json")["$defs"]["endpoint_capability_certificate"]
        for error in authentication_errors(operations, schemes, domains, payload, cert,
                                           json.loads(path.read_text(encoding="utf-8"))):
            lint.fail(path, error)
    except (OSError, TypeError, KeyError, ValueError, AttributeError) as exc:
        lint.fail(path, f"authentication inventory unavailable: {exc}")


# --- Consolidated from error_outcomes.py ---
"""Compile and project client-observable recovery rules from operations-error-mapping.json."""


import json
from itertools import combinations
from pathlib import Path
from typing import Any

from .core import ARTIFACTS

PRESENCE_FIELDS = ("current_entry", "current_selection", "workflow_revision")
ALLOWED_DISCRIMINATORS = frozenset({"request.kind", *(f"response.{field}.present" for field in PRESENCE_FIELDS)})
SETTLEMENT_OPERATIONS = {
    f"ak.{surface}.agent.action_request.command.settle.v1" for surface in ("self", "peer")
}


def _resolve_schema_node(artifacts_root: Path, ref: str, cache: dict[str, dict[str, Any]]) -> dict[str, Any]:
    file_part, _, pointer = ref.partition("#")
    rel = file_part.removeprefix("../")
    schema_path = artifacts_root / rel
    if not schema_path.is_file():
        raise ValueError(f"missing schema file for {ref}")
    key = str(schema_path.resolve())
    doc = cache.get(key)
    if doc is None:
        doc = json.loads(schema_path.read_text(encoding="utf-8"))
        cache[key] = doc
    node: Any = doc
    if pointer:
        if not pointer.startswith("/"):
            raise ValueError(f"invalid JSON pointer in {ref}")
        for raw_token in pointer.lstrip("/").split("/"):
            token = raw_token.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and token in node:
                node = node[token]
            elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
                node = node[int(token)]
            else:
                raise ValueError(f"unresolved schema pointer {ref}")
    if not isinstance(node, dict):
        raise ValueError(f"schema target is not an object: {ref}")
    return node


def _collect_schema_properties_and_required(
    artifacts_root: Path,
    node: dict[str, Any],
    current_file: str,
    cache: dict[str, dict[str, Any]],
    visited: set[tuple[str, int]] | None = None,
) -> tuple[set[str], set[str]]:
    if visited is None:
        visited = set()
    marker = (current_file, id(node))
    if marker in visited:
        return set(), set()
    visited = visited | {marker}
    props: set[str] = set((node.get("properties") or {}).keys())
    req: set[str] = set(node.get("required") or [])
    if "$ref" in node:
        ref = node["$ref"]
        if ref.startswith("#"):
            resolved_ref = f"{current_file}{ref}"
            next_file = current_file
        elif ref.startswith("./"):
            next_file = f"schemas/{ref[2:].partition('#')[0]}"
            _, sep, frag = ref.partition("#")
            resolved_ref = f"{next_file}{sep}{frag}"
        else:
            resolved_ref = ref
            next_file = ref.partition("#")[0]
        target = _resolve_schema_node(artifacts_root, resolved_ref, cache)
        sub_props, sub_req = _collect_schema_properties_and_required(
            artifacts_root, target, next_file, cache, visited
        )
        props |= sub_props
        req |= sub_req
    for kw in ("allOf",):
        for branch in node.get(kw, []):
            if isinstance(branch, dict):
                sub_props, sub_req = _collect_schema_properties_and_required(
                    artifacts_root, branch, current_file, cache, visited
                )
                props |= sub_props
                req |= sub_req
    for kw in ("oneOf", "anyOf"):
        branches = [b for b in node.get(kw, []) if isinstance(b, dict)]
        if branches:
            branch_reqs: list[set[str]] = []
            for branch in branches:
                sub_props, sub_req = _collect_schema_properties_and_required(
                    artifacts_root, branch, current_file, cache, visited
                )
                props |= sub_props
                branch_reqs.append(sub_req)
            if branch_reqs:
                req |= set.intersection(*branch_reqs)
    for kw in ("then", "else"):
        branch = node.get(kw)
        if isinstance(branch, dict):
            sub_props, _ = _collect_schema_properties_and_required(
                artifacts_root, branch, current_file, cache, visited
            )
            props |= sub_props
    return props, req


def _derive_http_status(code_row: dict[str, Any], status_context: Any) -> int:
    if not isinstance(status_context, str) or not status_context:
        raise ValueError("missing or invalid status_context")
    by_context = code_row.get("http_status_by_context")
    if isinstance(by_context, dict) and by_context:
        if status_context not in by_context:
            raise ValueError(
                f"status_context {status_context!r} invalid for {code_row['code']}; "
                f"expected one of {sorted(by_context)}"
            )
        return int(by_context[status_context])
    if status_context != "default":
        raise ValueError(
            f"unexpected status_context {status_context!r} for {code_row['code']}; expected 'default'"
        )
    return int(code_row["http_status"])


def compile_outcomes(
    mapping: dict[str, Any],
    registry: dict[str, Any],
    *,
    artifacts_root: Path | None = ARTIFACTS,
) -> list[dict[str, Any]]:
    code_rows = {
        r["code"]: r
        for r in registry.get("codes", [])
        if isinstance(r, dict) and "http_status" in r and r.get("status") == "active"
    }
    reasons = {r["code"]: r for r in registry["reason_codes"]}
    reason_set = {
        r["code"]
        for r in registry.get("reason_codes", [])
        if isinstance(r, dict) and r.get("status") == "active"
    }
    allowed: dict[str, set[str]] = {}
    universal_codes: set[str] = set()
    for bucket in (mapping.get("http_projection") or {}).values():
        if isinstance(bucket, list):
            universal_codes.update(x for x in bucket if isinstance(x, str))
    for r in mapping.get("operations", []):
        allowed[r["operation"]] = set(r.get("operation_specific", [])) | universal_codes

    op_catalog: dict[str, dict[str, Any]] = {}
    schema_cache: dict[str, dict[str, Any]] = {}
    if artifacts_root is not None and (artifacts_root / "registry/contract-registry.json").is_file():
        contract = json.loads((artifacts_root / "registry/contract-registry.json").read_text(encoding="utf-8"))
        for op in contract.get("operation_registry", {}).get("operations", []):
            op_catalog[op["operation"]] = op

    source_compiled: list[dict[str, Any]] = []
    seen_source_signatures: set[tuple[Any, ...]] = set()
    for row in mapping.get("error_outcomes", []):
        if "http_status" in row:
            raise ValueError("unregistered error or authored HTTP status")
        if "recovery_action" in row:
            raise ValueError("legacy recovery_action key is forbidden; use recovery_class")
        action = row.get("recovery_class")
        if not isinstance(action, str) or not action.strip():
            raise ValueError("missing recovery_class")
        response_schema_ref = row.get("response_schema_ref")
        if not isinstance(response_schema_ref, str) or not response_schema_ref.startswith("schemas/"):
            raise ValueError(f"missing or invalid response_schema_ref for {row.get('operation')}")

        op_id = row["operation"]
        code = row["error_code"]
        reason = row.get("reason_code")
        detail = reasons.get(reason, {})
        if op_id not in allowed or code not in code_rows or not any(
            name == code or reasons.get(name, {}).get("problem_code") == code for name in allowed[op_id]
        ):
            raise ValueError(f"unregistered error or authored HTTP status: {op_id} -> {code}")
        if reason is not None:
            if not isinstance(reason, str) or reason not in reason_set or reason not in allowed[op_id]:
                raise ValueError(f"unregistered reason_code {reason!r} on {op_id}")
        base = code_rows[code]
        override = outcome_override(op_id, reason, code)
        if override:
            if (code, action) != override or row["max_automatic_resubmissions"] != 0:
                raise ValueError(f"invalid contextual outcome on {op_id}")
            detail = {}
        if detail.get("problem_code", code) != code:
            raise ValueError("reason and problem type disagree")
        if not override and action != detail.get("default_recovery_class", base["default_recovery_class"]):
            raise ValueError("unregistered recovery_class")
        if "response_status" in detail:
            status_row = dict(detail, http_status=detail["response_status"])
        else:
            status_row = base
        http_status = _derive_http_status(status_row, row.get("status_context"))

        if row.get("max_automatic_resubmissions") not in (0, 1):
            raise ValueError("automatic resubmission budget exceeded")
        required = set(row["response_required"])
        request = set(row["request_inputs"])
        selector = row["visible_discriminator_fields"]
        if not set(selector) <= ALLOWED_DISCRIMINATORS:
            raise ValueError("unknown or invisible discriminator")
        if "request.kind" in selector and "kind" not in request:
            raise ValueError("missing request kind")
        for field in PRESENCE_FIELDS:
            key = f"response.{field}.present"
            if key in selector and selector[key] != (field in required):
                raise ValueError(f"{field} presence contradicts recovery inputs")
        if code == "cas_conflict":
            if op_id in SETTLEMENT_OPERATIONS:
                if (required or selector or reason or row["max_automatic_resubmissions"]
                        or response_schema_ref != "schemas/http-problem-details.schema.json"):
                    raise ValueError("settlement race requires a bare Problem and no resubmission")
            elif "current_revision" not in required:
                raise ValueError("missing current revision")
        if op_id.endswith(".command.unregister.v1") and "push_registration_handle" not in request:
            raise ValueError("revocation lost original registration_id")

        if artifacts_root is not None and op_catalog:
            resp_file = response_schema_ref.partition("#")[0]
            resp_node = _resolve_schema_node(artifacts_root, response_schema_ref, schema_cache)
            resp_props, resp_req = _collect_schema_properties_and_required(
                artifacts_root, resp_node, resp_file, schema_cache
            )
            for field in required:
                if field == "current_entry" and selector.get("response.current_entry.present") is True:
                    if field not in resp_props:
                        raise ValueError(f"discriminated optional field {field} missing from {response_schema_ref}")
                elif field not in resp_req and field not in resp_props:
                    raise ValueError(f"response_required field {field} missing from {response_schema_ref}")
            op_meta = op_catalog.get(op_id, {})
            req_schema_ref = op_meta.get("request_schema_ref")
            param_names = {
                p.get("name")
                for p in (op_meta.get("http_binding", {}).get("parameters") or [])
                if isinstance(p, dict) and isinstance(p.get("name"), str)
            }
            for segment in op_meta.get("http", "").split("/"):
                if segment.startswith("{") and segment.endswith("}"):
                    param_names.add(segment[1:-1])
            req_props: set[str] = set(param_names)
            if isinstance(req_schema_ref, str):
                req_file = req_schema_ref.partition("#")[0]
                req_node = _resolve_schema_node(artifacts_root, req_schema_ref, schema_cache)
                body_props, _ = _collect_schema_properties_and_required(
                    artifacts_root, req_node, req_file, schema_cache
                )
                req_props |= body_props
            missing_req = request - req_props
            if missing_req:
                raise ValueError(f"request_inputs {sorted(missing_req)} not found in {op_id} request contract")

        source_sig = (
            op_id,
            row.get("auth_branch"),
            row.get("internal_condition", ""),
            row["client_selected_auth_mode"],
            row.get("status_context"),
            code,
            reason,
            tuple(sorted(selector.items())),
        )
        if source_sig in seen_source_signatures:
            raise ValueError(f"overlapping duplicate source row for {op_id}")
        seen_source_signatures.add(source_sig)
        source_compiled.append(dict(row, http_status=http_status))

    keys = ("operation", "client_selected_auth_mode", "http_status", "error_code", "reason_code")
    for left, right in combinations(source_compiled, 2):
        if any(left[k] != right[k] for k in keys):
            continue
        a, b = (r["visible_discriminator_fields"] for r in (left, right))
        if all(a[k] == b[k] for k in a.keys() & b.keys()):
            same_projection = (
                a == b
                and left["recovery_class"] == right["recovery_class"]
                and left["max_automatic_resubmissions"] == right["max_automatic_resubmissions"]
                and left["request_inputs"] == right["request_inputs"]
                and left["response_required"] == right["response_required"]
            )
            if not same_projection:
                raise ValueError(f"overlapping client-visible recovery rules for {left['operation']}")

    projected: list[dict[str, Any]] = []
    seen_projected: set[tuple[Any, ...]] = set()
    for row in source_compiled:
        proj_key = (
            row["operation"],
            row["client_selected_auth_mode"],
            row["http_status"],
            row["error_code"],
            row["reason_code"],
            tuple(sorted(row["visible_discriminator_fields"].items())),
        )
        if proj_key in seen_projected:
            continue
        seen_projected.add(proj_key)
        projected.append(row)
    cas_operations = {
        "ak.edge.push.device_registration.command.register.v1",
        "ak.edge.push.device_registration.command.unregister.v1",
        "ak.self.account_data.entry.command.dismiss.v1",
        "ak.self.actor_private_events.command.submit.v1",
    }
    cas_operations.update(SETTLEMENT_OPERATIONS)
    declared = {op for op, codes in allowed.items() if "cas_conflict" in codes}
    if declared != cas_operations:
        raise ValueError("private CAS operation scope mismatch")
    expected = {
        (op, "http_signature" if op.startswith("ak.peer.") else "session_grant", kind, present)
        for op in cas_operations
        for kind, present in (
            [("ak.account_data.set", True), ("ak.account_data.set", False),
             ("ak.agent.participation.set", True), ("ak.agent.participation.set", False)]
            if ".actor_private_events." in op else [(None, None)]
        )
    }
    actual = {
        (row["operation"], row["auth_branch"], row["visible_discriminator_fields"].get("request.kind"),
         row["visible_discriminator_fields"].get("response.current_entry.present",
             row["visible_discriminator_fields"].get("response.current_selection.present")))
        for row in projected if row["error_code"] == "cas_conflict"
    }
    if actual != expected:
        raise ValueError("private CAS outcome coverage mismatch")
    return projected


def select_recovery(
    rows: list[dict[str, Any]],
    operation: str,
    mode: str,
    status: int,
    code: str,
    reason: str | None,
    request: dict[str, Any],
    response: dict[str, Any],
    attempts: int,
) -> str | None:
    """Missing evidence, explicit null reason_code, unknown branch, or exhausted budget stops writes."""
    if reason == "signature_window_invalid" and (
            response.get("status") != 401 or response.get("recovery_class") != "refresh_auth_and_retry"
            or not all(response.get(k) for k in ("title", "detail"))):
        return None
    if reason in {"signature_window_invalid", "session_grant_replay_expired", "session_grant_replay_terminal"}:
        if response.get("reason_code") != reason or response.get("type") != "https://arkret.org/problems/" + code:
            return None
    if "reason_code" in response and response["reason_code"] is None:
        return None
    if "reason_code" in response and response["reason_code"] != reason:
        return None
    if operation in SETTLEMENT_OPERATIONS and code == "cas_conflict":
        if response.keys() - {"type", "title", "status", "detail", "instance", "recovery_class"}:
            return None
    if request.get("kind") == "ak.agent.participation.set" and code == "cas_conflict":
        if ("current_selection" in response) != (response.get("current_revision") != "0"):
            return None
    if request.get("kind") == "ak.agent.action_reject":
        fields = {"request_id", "workflow_revision", "current_workflow_state"}
        if fields.intersection(response) and (not fields.issubset(response)
                or response["current_workflow_state"] not in {"approved", "rejected", "closed_expired"}):
            return None
    facts = {
        "request.kind": request.get("kind"),
        **{f"response.{field}.present": field in response for field in PRESENCE_FIELDS},
    }
    for row in rows:
        if (operation, mode, status, code, reason) != (
            row["operation"],
            row["client_selected_auth_mode"],
            row["http_status"],
            row["error_code"],
            row["reason_code"],
        ):
            continue
        if not all(facts[k] == v for k, v in row["visible_discriminator_fields"].items()):
            continue
        if attempts != 0:
            return None
        if any(
            obj.get(key) is None
            for obj, keys in ((request, row["request_inputs"]), (response, row["response_required"]))
            for key in keys
        ):
            return None
        return row["recovery_class"]
    return None


# --- Consolidated from forbidden_wire.py ---
"""Validate the forbidden-wire vocabulary and executable matchers."""

import json
import re
from pathlib import Path

from .core import ARTIFACTS, Lint


def instance_pointer_resolves(schemas: Path, file: str, schema, pointer: str, seen=None) -> bool:
    """Resolve an instance domain through properties, references and union branches."""
    if not pointer:
        return True
    if not isinstance(schema, dict):
        return False
    seen = set() if seen is None else seen
    marker = (file, json.dumps(schema, sort_keys=True), pointer)
    if marker in seen:
        return False
    seen = seen | {marker}
    ref = schema.get('$ref')
    if ref:
        ref_file, _, fragment = ref.partition('#')
        ref_file = ref_file or file
        target = json.loads((schemas / ref_file).read_text(encoding='utf-8'))
        for token in fragment.lstrip('/').split('/') if fragment else []:
            token = token.replace('~1', '/').replace('~0', '~')
            target = target[int(token)] if isinstance(target, list) else target[token]
        if instance_pointer_resolves(schemas, ref_file, target, pointer, seen):
            return True
    for keyword in ('allOf', 'oneOf', 'anyOf'):
        if any(instance_pointer_resolves(schemas, file, branch, pointer, seen)
               for branch in schema.get(keyword, [])):
            return True
    token, _, tail = pointer[1:].partition('/')
    token = token.replace('~1', '/').replace('~0', '~')
    rest = '/' + tail if tail else ''
    candidates = []
    properties = schema.get('properties', {})
    if token == '*':
        candidates.extend(properties.values())
        candidates.extend(schema.get('patternProperties', {}).values())
        if isinstance(schema.get('additionalProperties'), dict):
            candidates.append(schema['additionalProperties'])
        if 'items' in schema:
            candidates.append(schema['items'])
    elif token in properties:
        candidates.append(properties[token])
    elif token.isdecimal() and 'items' in schema:
        candidates.append(schema['items'])
    return any(instance_pointer_resolves(schemas, file, child, rest, seen) for child in candidates)


def vocabulary_errors(registry: dict, schemas: Path) -> list[str]:
    errors = []
    definitions = registry.get('context_definitions', {})
    kinds = registry.get('context_matching', {}).get('document_kinds', [])
    if not isinstance(kinds, list) or not kinds or any(not isinstance(kind, str) or not re.fullmatch(r'[a-z][a-z0-9]*(?:_[a-z0-9]+)*', kind) for kind in kinds):
        errors.append('document kinds must be a nonempty array of strict snake_case names')
        kinds = []
    elif len(kinds) != len(set(kinds)):
        errors.append('document kind names must not be duplicated')
    used = {entry.get('context') for entry in registry.get('entries', [])}
    if set(definitions) != used:
        errors.append(f'context vocabulary mismatch: {set(definitions) ^ used}')
    for name, definition in definitions.items():
        if not re.fullmatch(r'[a-z][a-z0-9]*(?:_[a-z0-9]+)*(?:\.[a-z][a-z0-9]*(?:_[a-z0-9]+)*)*', name):
            errors.append(f'{name}: context names must use dotted snake_case segments')
        selectors = definition.get('selectors')
        if not isinstance(selectors, list) or not selectors:
            errors.append(f'{name}: nonempty selectors required')
            continue
        for selector in selectors:
            if set(selector) - {'except_instance_pointer'} != {'document_kind', 'schema_ref', 'instance_pointer', 'match_kind'}:
                errors.append(f'{name}: selector must use the closed selector shape')
            if selector.get('document_kind') not in kinds:
                errors.append(f'{name}: unknown document kind')
            if selector.get('match_kind') not in ('root', 'descendants', 'patch'):
                errors.append(f'{name}: unknown match scope')
            pointer = selector.get('instance_pointer', '')
            if not isinstance(pointer, str) or (pointer and not pointer.startswith('/')) or re.search(r'~(?![01])', pointer):
                errors.append(f'{name}: invalid instance pointer')
            ref = selector.get('schema_ref', '')
            if ref == '*':
                if selector.get('document_kind') == 'schema_instance':
                    errors.append(f'{name}: schema_instance must name its owning schema')
                continue
            file, _, fragment = ref.partition('#')
            try:
                target = (schemas / file).resolve()
                if target.parent != schemas.resolve():
                    raise ValueError('schema reference escapes schema directory')
                value = json.loads(target.read_text(encoding='utf-8'))
                for token in fragment.lstrip('/').split('/') if fragment else []:
                    token = token.replace('~1', '/').replace('~0', '~')
                    value = value[int(token)] if isinstance(value, list) else value[token]
                if not instance_pointer_resolves(schemas, file, value, pointer):
                    errors.append(f'{name}: instance_pointer {pointer} has no declared domain in {ref}')
                if 'except_instance_pointer' in selector:
                    exception = selector['except_instance_pointer']
                    if (selector.get('match_kind') != 'descendants' or not isinstance(exception, str)
                            or not exception.startswith(pointer + '/') or '*' in exception
                            or not instance_pointer_resolves(schemas, file, value, exception)):
                        errors.append(f'{name}: invalid except_instance_pointer in {ref}')
                if selector.get('match_kind') == 'patch' and not instance_pointer_resolves(schemas, file, value, pointer + '/patch'):
                    errors.append(f'{name}: patch scope requires a declared canonical patch member')
            except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
                errors.append(f'{name}: unresolved schema_ref {ref}: {error}')
    for entry in registry.get('entries', []):
        matcher = entry.get('match', {})
        if matcher.get('kind') not in ('field', 'path'):
            errors.append(f'{entry.get("id")}: invalid matcher kind')
        values = matcher.get('values')
        if not isinstance(values, list) or not values or any(not isinstance(v, str) or not v for v in values):
            errors.append(f'{entry.get("id")}: nonempty literal matcher values required')
        if set(matcher) - {'kind', 'values'}:
            errors.append(f'{entry.get("id")}: unknown matcher property')
        if entry.get('context') not in definitions:
            errors.append(f'{entry.get("id")}: undefined context')
    return errors


def check_forbidden_wire_contexts(lint: Lint) -> None:
    path = ARTIFACTS / 'registry/forbidden-wire-fields.json'
    registry = json.loads(path.read_text(encoding='utf-8'))
    for error in vocabulary_errors(registry, ARTIFACTS / 'schemas'):
        lint.fail(path, error)


# --- Consolidated from time_tolerances.py ---
"""Close protocol clock-tolerance scenarios over prose, schemas and boundary KATs."""


from typing import Any

from tools.generators.protocol_time import BEGIN, END, PAGE, render, window_cases

from .core import ARTIFACTS, SPEC_ROOT, Lint, load_contract_json as load_json, read_text, resolve_json_pointer

CONTRACT = ARTIFACTS / "registry" / "contract-registry.json"
REGISTRY_KEY = "protocol_time_tolerance_registry"
ALLOWED_DIRECTIONS = {"not_after_cut", "not_applicable", "past_only", "symmetric_timestamp", "future_only"}
ALLOWED_BOUNDARIES = {"past", "future"}
EXPECTED_TOLERANCE_NAMES = {
    "ak.time_tolerance.single_use_proof.v1": "single_use_proof_ms",
    "ak.time_tolerance.authorization_start.v1": "authorization_start_ms",
    "ak.time_tolerance.stream_monotonic.v1": "stream_monotonic_ms",
}
EXPECTED_CLOCK_TIERS = frozenset(
    {
        "exact_monotonic_cut",
        "subsecond_handshake_burst",
        "short_liveness_attestation",
        "interactive_assertion_lease",
        "standard_single_use_proof",
        "extended_exchange_session",
        "bounded_future_skew_open_expiry",
    }
)
CLOCK_TIER_ENTRY_KEYS = frozenset(
    {
        "description",
        "allowed_tolerance_ids",
        "allowed_directions",
        "max_future_skew_ms",
        "min_window_ms",
        "max_window_ms",
    }
)
EXPECTED_SCENARIOS = {}
DIRECTION_EDGES = {
    "not_after_cut": ("future",),
    "future_only": ("future",),
    "symmetric_timestamp": ("future", "past"),
    "not_applicable": (),
}
for magnitude, direction, step, slugs in [
    ("authorization_start", "future_only", 1, (
        "approval_approved_at temporal_constraint blob_presign_ttl candidate_issue "
        "certificate_signing endpoint_attestation erasure_recover candidate_exchange "
        "realm_current_assertion realm_actor_material realm_ghost_material project_head_freshness "
        "contact_current contact_operation contact_source_signature content_recovery "
        "content_cleanup content_delivery content_retirement content_fact "
        "delivery_source consent_signed_read call_invitation_admission consent_human_read "
        "consent_proxy_write consent_publish consent_admission_cut approval_commit "
        "owner_transfer private_current_device agent_runtime_claim join_gate "
        "join_gate_event history_request contact_verification generation_cert "
        "endpoint_cert device_window user_did_genesis recovery_key "
        "service_did_genesis method_history_head actor_new_service mls_claim "
        "peer_claim mls_leaf mls_claim_commit mls_claim_replay "
        "mls_join_grant session_grant device_revoke agent_authority "
        "controller_gate agent_resolved agent_signed agent_committed "
        "agent_authorization agent_accepted agent_liveness realm_snapshot "
        "handle_status handle_claim principal_locator locator_proof "
        "principal_projection did_observed service_observed signal_sent "
        "signal_commit presence_sent call_voluntary ice_config "
        "call_media_lease media_token capture_start capture_dek "
        "capture_event cursor_issue hlc_warning hlc_hard_limit "
        "content_recovery_commit content_recovery_replay content_cleanup_commit content_cleanup_replay "
        "content_delivery_commit content_delivery_replay "
    )),
    ("single_use_proof", "future_only", 1, (
        "reconfirmation policy_republication account_proof challenge_proof "
        "media_interaction mimi_proof "
    )),
    ("single_use_proof", "future_only", 1, (
        "claim_request applet_authoring agent_session_proof accepted_device_possession "
        "server_challenge target_proof inline_recovery "
    )),
    ("single_use_proof", "future_only", 1000, (
        "http_signature "
    )),
    ("single_use_proof", "symmetric_timestamp", 1000, "dpop"),
    ("authorization_start", "not_applicable", 1, (
        "endpoint_history websocket_challenge "
        "session_budget agent_issuance_budget media_token_remaining "
        "idempotent_replay "
    )),
    ("authorization_start", "not_after_cut", 1, "approval_timeout did_rotation mls_key_package scheduled_authorization authority_term"),
    ("stream_monotonic", "not_applicable", 1, (
        "stream_order "
    )),
]:
    for slug in slugs.split():
        EXPECTED_SCENARIOS[f"ak.time_tolerance.{slug}.v1"] = (
            f"ak.time_tolerance.{magnitude}.v1", direction,
            {(edge, diff, diff <= 0) for edge in DIRECTION_EDGES[direction] for diff in (-step, 0, step)},
        )


def _validate_window(lint, row, tolerance):
    sid = row["scenario_id"]
    w = row.get("window")
    required = {
        "clock", "subject", "phase", "precision_ms", "expiry", "min_delta_ms",
        "min_inclusive", "max_lifetime_ms", "elapsed", "max_elapsed_ms", "rule",
    }
    if not isinstance(w, dict) or not required.issubset(w):
        lint.fail(CONTRACT, f"{sid}: missing time window fields")
        return False
    if not all(isinstance(w[k], str) and w[k] for k in ("phase", "subject", "clock", "rule")):
        lint.fail(CONTRACT, f"{sid}: invalid phase, subject, clock or rule")
    if sid == "ak.time_tolerance.dpop.v1":
        if (w["expiry"] != "none" or w["max_lifetime_ms"] is not None
                or w["precision_ms"] != 1000 or w["subject"] != "iat"):
            lint.fail(CONTRACT, f"{sid}: DPoP compares whole-second iat without expires")
    elif row["tolerance_id"] == "ak.time_tolerance.single_use_proof.v1" and (
        w["expiry"] != "strict" or not isinstance(w["max_lifetime_ms"], int)
        or not 0 < w["max_lifetime_ms"] <= 300000
    ):
        lint.fail(CONTRACT, f"{sid}: single use proof lifetime")
    if w["expiry"] not in ("strict", "none"):
        lint.fail(CONTRACT, f"{sid}: invalid expiry")
    if type(w["precision_ms"]) is not int or w["precision_ms"] not in (1, 1000) or type(w["min_inclusive"]) is not bool:
        lint.fail(CONTRACT, f"{sid}: invalid wire precision or minimum")
        return False
    if w["elapsed"] not in ("request", "challenge", "none", "unknown") or (
        (w["elapsed"] in ("request", "challenge")) != (w["max_elapsed_ms"] is not None)
    ):
        lint.fail(CONTRACT, f"{sid}: invalid elapsed budget")
    for field in ("max_lifetime_ms", "max_elapsed_ms", "max_remaining_ms", "min_delta_ms"):
        v = w.get(field)
        if v is not None and (type(v) is not int or (v >= 0 if field == "min_delta_ms" else v <= 0)):
            lint.fail(CONTRACT, f"{sid}: invalid {field}")
            return False
    if row.get("direction") == "symmetric_timestamp" and (
        w["min_delta_ms"] != -tolerance["value"] or not w["min_inclusive"]
    ):
        lint.fail(CONTRACT, f"{sid}: asymmetric bounds")
    if not _non_empty_strings(row.get("prose_bindings")) or len(row["prose_bindings"]) < 2 or PAGE not in row["prose_bindings"] or not row.get("failure"):
        lint.fail(CONTRACT, f"{sid}: missing domain reference, table or failure")
    return True


def _scenario_window_span(row: dict[str, Any]) -> tuple[int | None, bool]:
    """Return (primary_span_ms, uses_remaining_ceiling) for a scenario window."""
    window = row.get("window")
    if not isinstance(window, dict):
        return None, False
    direction = row.get("direction")
    if direction == "not_after_cut":
        return None, False
    if direction == "not_applicable":
        max_elapsed = window.get("max_elapsed_ms")
        if type(max_elapsed) is int:
            return max_elapsed, False
        max_remaining = window.get("max_remaining_ms")
        if type(max_remaining) is int:
            return max_remaining, True
        return None, False
    max_lifetime = window.get("max_lifetime_ms")
    if type(max_lifetime) is int:
        return max_lifetime, False
    min_delta = window.get("min_delta_ms")
    if type(min_delta) is int:
        return -min_delta, False
    return None, False


def clock_tier_errors(
    registry: dict[str, Any], tolerances: dict[str, dict[str, Any]]
) -> list[str]:
    """Validate the closed clock_tiers dictionary and every scenario's clock_tier binding."""
    errors: list[str] = []
    tiers = registry.get("clock_tiers")
    if not isinstance(tiers, dict):
        return [f"{REGISTRY_KEY}.clock_tiers must be an object"]
    if set(tiers) != EXPECTED_CLOCK_TIERS:
        missing = sorted(EXPECTED_CLOCK_TIERS - set(tiers))
        extra = sorted(set(tiers) - EXPECTED_CLOCK_TIERS)
        errors.append(
            f"{REGISTRY_KEY}.clock_tiers must match the closed tier set "
            f"(missing={missing}, extra={extra})"
        )

    valid_tiers: dict[str, dict[str, Any]] = {}
    for tier_name, tier in tiers.items():
        label = f"{REGISTRY_KEY}.clock_tiers.{tier_name}"
        if not isinstance(tier, dict) or set(tier) != CLOCK_TIER_ENTRY_KEYS:
            errors.append(
                f"{label} must declare exact keys {sorted(CLOCK_TIER_ENTRY_KEYS)}"
            )
            continue
        if not isinstance(tier.get("description"), str) or not tier["description"].strip():
            errors.append(f"{label}.description must be a non-empty string")
        allowed_tols = tier.get("allowed_tolerance_ids")
        if (
            not _non_empty_strings(allowed_tols)
            or len(allowed_tols) != len(set(allowed_tols))
            or any(tol not in tolerances for tol in allowed_tols)
        ):
            errors.append(
                f"{label}.allowed_tolerance_ids must be a non-empty unique list of registered tolerance_ids"
            )
        allowed_dirs = tier.get("allowed_directions")
        if (
            not _non_empty_strings(allowed_dirs)
            or len(allowed_dirs) != len(set(allowed_dirs))
            or any(direction not in ALLOWED_DIRECTIONS for direction in allowed_dirs)
        ):
            errors.append(
                f"{label}.allowed_directions must be a non-empty unique subset of {sorted(ALLOWED_DIRECTIONS)}"
            )
        max_skew = tier.get("max_future_skew_ms")
        if type(max_skew) is not int or max_skew < 0:
            errors.append(f"{label}.max_future_skew_ms must be a non-negative integer")
        min_win = tier.get("min_window_ms")
        max_win = tier.get("max_window_ms")
        if (min_win is None) != (max_win is None):
            errors.append(f"{label}.min_window_ms and max_window_ms must both be null or both be integers")
        elif min_win is not None and (
            type(min_win) is not int
            or type(max_win) is not int
            or min_win <= 0
            or max_win < min_win
        ):
            errors.append(f"{label} must satisfy 0 < min_window_ms <= max_window_ms")
        else:
            valid_tiers[tier_name] = tier

    scenario_rows = registry.get("scenarios")
    if not isinstance(scenario_rows, list):
        return errors
    for index, row in enumerate(scenario_rows):
        if not isinstance(row, dict):
            continue
        sid = row.get("scenario_id", f"scenarios[{index}]")
        tier_name = row.get("clock_tier")
        if not isinstance(tier_name, str) or tier_name not in valid_tiers:
            errors.append(f"{sid}: missing or unregistered clock_tier {tier_name!r}")
            continue
        tier = valid_tiers[tier_name]
        tol_id = row.get("tolerance_id")
        direction = row.get("direction")
        if tol_id not in tier["allowed_tolerance_ids"]:
            errors.append(f"{sid}: tolerance_id {tol_id!r} not permitted by clock_tier {tier_name!r}")
        if direction not in tier["allowed_directions"]:
            errors.append(f"{sid}: direction {direction!r} not permitted by clock_tier {tier_name!r}")
        tol_row = tolerances.get(tol_id) if isinstance(tol_id, str) else None
        effective_future_skew = (
            0
            if direction in {"not_after_cut", "not_applicable"}
            else int(tol_row["value"]) if isinstance(tol_row, dict) and type(tol_row.get("value")) is int else 0
        )
        if effective_future_skew > tier["max_future_skew_ms"]:
            errors.append(
                f"{sid}: effective future skew {effective_future_skew}ms exceeds "
                f"{tier_name}.max_future_skew_ms ({tier['max_future_skew_ms']}ms)"
            )
        span, is_remaining_ceiling = _scenario_window_span(row)
        min_win = tier["min_window_ms"]
        max_win = tier["max_window_ms"]
        if min_win is None:
            if span is not None:
                errors.append(
                    f"{sid}: declares finite window span {span}ms under unbounded clock_tier {tier_name!r}"
                )
        else:
            upper = max_win + (tier["max_future_skew_ms"] if is_remaining_ceiling else 0)
            if span is None or not (min_win <= span <= upper):
                errors.append(
                    f"{sid}: window span {span!r}ms falls outside clock_tier {tier_name!r} "
                    f"bounds [{min_win}, {upper}]"
                )
    return errors


def _non_empty_strings(value: Any) -> bool:
    return isinstance(value, list) and bool(value) and all(
        isinstance(item, str) and item.strip() for item in value
    )


def check_protocol_time_tolerance_closure(lint: Lint) -> None:
    document = load_json(lint, CONTRACT)
    if not isinstance(document, dict):
        return
    registry = document.get(REGISTRY_KEY)
    if not isinstance(registry, dict):
        lint.fail(CONTRACT, f"missing {REGISTRY_KEY}")
        return

    tolerance_rows = registry.get("tolerances")
    if not isinstance(tolerance_rows, list) or not tolerance_rows:
        lint.fail(CONTRACT, f"{REGISTRY_KEY}.tolerances must be a non-empty list")
        return
    tolerances: dict[str, dict[str, Any]] = {}
    names: set[str] = set()
    for index, row in enumerate(tolerance_rows):
        label = f"{REGISTRY_KEY}.tolerances[{index}]"
        if not isinstance(row, dict) or set(row) != {
            "tolerance_id", "name", "value", "unit"
        }:
            lint.fail(CONTRACT, f"{label} must have exactly tolerance_id/name/value/unit")
            continue
        tolerance_id = row.get("tolerance_id")
        name = row.get("name")
        value = row.get("value")
        if not isinstance(tolerance_id, str) or not tolerance_id.startswith("ak.time_tolerance."):
            lint.fail(CONTRACT, f"{label}.tolerance_id is invalid")
            continue
        if tolerance_id in tolerances:
            lint.fail(CONTRACT, f"duplicate tolerance_id {tolerance_id}")
        if not isinstance(name, str) or not name.endswith("_ms") or name in names:
            lint.fail(CONTRACT, f"{label}.name must be a unique *_ms name")
        if not isinstance(value, int) or isinstance(value, bool) or value < 0 or ("ak.time_tolerance.stream_monotonic.v1" in EXPECTED_TOLERANCE_NAMES and value != (0 if name == "stream_monotonic_ms" else 30000)):
            lint.fail(CONTRACT, f"{label}.value must use zero only for exact or inapplicable clocks")
        if row.get("unit") != "milliseconds":
            lint.fail(CONTRACT, f"{label}.unit must be milliseconds")
        tolerances[tolerance_id] = row
        if isinstance(name, str):
            names.add(name)
    if set(tolerances) != set(EXPECTED_TOLERANCE_NAMES):
        lint.fail(CONTRACT, f"{REGISTRY_KEY}.tolerances must be the closed protocol set")
    for tolerance_id, expected_name in EXPECTED_TOLERANCE_NAMES.items():
        row = tolerances.get(tolerance_id)
        if isinstance(row, dict) and row.get("name") != expected_name:
            lint.fail(CONTRACT, f"{tolerance_id}.name must be {expected_name}")

    windows = "ak.time_tolerance.stream_monotonic.v1" in EXPECTED_TOLERANCE_NAMES
    valid_windows = True
    scenario_rows = registry.get("scenarios")
    if not isinstance(scenario_rows, list) or not scenario_rows:
        lint.fail(CONTRACT, f"{REGISTRY_KEY}.scenarios must be a non-empty list")
        return
    scenarios: dict[str, dict[str, Any]] = {}
    declared_cases: dict[str, tuple[str, str, int, bool]] = {}
    for index, row in enumerate(scenario_rows):
        label = f"{REGISTRY_KEY}.scenarios[{index}]"
        if not isinstance(row, dict):
            lint.fail(CONTRACT, f"{label} must be an object")
            continue
        scenario_id = row.get("scenario_id")
        if not isinstance(scenario_id, str) or not scenario_id.startswith("ak.time_tolerance."):
            lint.fail(CONTRACT, f"{label}.scenario_id is invalid")
            continue
        if scenario_id in scenarios:
            lint.fail(CONTRACT, f"duplicate scenario_id {scenario_id}")
        scenarios[scenario_id] = row
        tolerance_id = row.get("tolerance_id")
        tolerance = tolerances.get(tolerance_id) if isinstance(tolerance_id, str) else None
        if tolerance is None:
            lint.fail(CONTRACT, f"{label}.tolerance_id does not resolve")
            continue
        direction = row.get("direction")
        if direction not in ALLOWED_DIRECTIONS:
            lint.fail(CONTRACT, f"{label}.direction is not a closed value")
        if not isinstance(row.get("comparison"), str) or not row["comparison"].strip():
            lint.fail(CONTRACT, f"{label}.comparison must be non-empty")
        prose_bindings = row.get("prose_bindings")
        if not _non_empty_strings(prose_bindings):
            lint.fail(CONTRACT, f"{label}.prose_bindings must be non-empty")
        else:
            for binding in prose_bindings:
                page = SPEC_ROOT / binding.split("#", 1)[0]
                if not page.is_file() or scenario_id not in read_text(page):
                    lint.fail(CONTRACT, f"{label} prose binding does not cite {scenario_id}: {binding}")
        machine_bindings = row.get("machine_bindings")
        if not isinstance(machine_bindings, list):
            lint.fail(CONTRACT, f"{label}.machine_bindings must be a list")
        else:
            for binding in machine_bindings:
                if not isinstance(binding, str) or "#" not in binding:
                    lint.fail(CONTRACT, f"{label}.machine_bindings contains an invalid reference")
                    continue
                relative, fragment = binding.split("#", 1)
                target_path = ARTIFACTS / relative
                target_document = load_json(lint, target_path)
                try:
                    target = (
                        resolve_json_pointer(target_document, f"#{fragment}")
                        if target_document is not None
                        else None
                    )
                except (KeyError, IndexError, TypeError, ValueError):
                    target = None
                if not isinstance(target, dict) or scenario_id not in str(target.get("description", "")):
                    lint.fail(CONTRACT, f"{label} machine binding does not cite {scenario_id}: {binding}")

        if windows:
            valid_windows &= _validate_window(lint, row, tolerance)
        step = (row["window"]["precision_ms"] if windows and valid_windows else 1)
        boundary_rows = row.get("boundary_cases")
        if not isinstance(boundary_rows, list) or (not boundary_rows and direction != "not_applicable"):
            lint.fail(CONTRACT, f"{label}.boundary_cases must be non-empty")
            continue
        for case_index, case in enumerate(boundary_rows):
            case_label = f"{label}.boundary_cases[{case_index}]"
            if not isinstance(case, dict) or set(case) != {
                "case_id", "boundary", "beyond_limit_ms", "accepted"
            }:
                lint.fail(CONTRACT, f"{case_label} has the wrong closed shape")
                continue
            case_id = case.get("case_id")
            boundary = case.get("boundary")
            beyond = case.get("beyond_limit_ms")
            accepted = case.get("accepted")
            if not isinstance(case_id, str) or not case_id:
                lint.fail(CONTRACT, f"{case_label}.case_id must be non-empty")
                continue
            if case_id in declared_cases:
                lint.fail(CONTRACT, f"duplicate boundary case {case_id}")
            if boundary not in ALLOWED_BOUNDARIES:
                lint.fail(CONTRACT, f"{case_label}.boundary is not closed")
            if not isinstance(beyond, int) or isinstance(beyond, bool) or beyond not in {-step, 0, step}:
                lint.fail(CONTRACT, f"{case_label}.beyond_limit_ms must be within one wire unit")
            if not isinstance(accepted, bool) or accepted is not (isinstance(beyond, int) and beyond <= 0):
                lint.fail(CONTRACT, f"{case_label}.accepted must be true at the limit and false beyond it")
            if direction == "future_only" and boundary != "future":
                lint.fail(CONTRACT, f"{case_label}: future_only admits only the future boundary")
            declared_cases[case_id] = (scenario_id, str(boundary), (0 if direction == "not_after_cut" else int(tolerance["value"])) + (beyond if isinstance(beyond, int) else 0), bool(accepted))

        expected_scenario = EXPECTED_SCENARIOS.get(scenario_id)
        if expected_scenario is not None:
            expected_tolerance, expected_direction, expected_boundaries = expected_scenario
            if tolerance_id != expected_tolerance or direction != expected_direction:
                lint.fail(CONTRACT, f"{label} changes the canonical tolerance or direction")
            actual_boundaries = {
                (case.get("boundary"), case.get("beyond_limit_ms"), case.get("accepted"))
                for case in boundary_rows
                if isinstance(case, dict)
            }
            if actual_boundaries != expected_boundaries or len(boundary_rows) != len(expected_boundaries):
                lint.fail(CONTRACT, f"{label}.boundary_cases do not close the canonical edges")

    dpop = scenarios.get("ak.time_tolerance.dpop.v1")
    if dpop and valid_windows and dpop.get("tolerance_id") in tolerances:
        http = document.get("http_signature_contract_registry")
        profiles = http.get("freshness_profiles") if isinstance(http, dict) else None
        profile = next((p for p in profiles if isinstance(p, dict)
                        and p.get("freshness_profile") == "ak.dpop.freshness.v1"), {}) if isinstance(profiles, list) else {}
        window = dpop["window"]
        skew = tolerances[dpop["tolerance_id"]]["value"]
        if (any(type(profile.get(k)) is not int for k in (
                "iat_past_seconds", "iat_future_seconds", "jti_retention_seconds"))
                or -profile["iat_past_seconds"] * 1000 != window["min_delta_ms"]
                or profile["iat_future_seconds"] * 1000 != skew
                or profile["jti_retention_seconds"] * 1000 != window.get("replay_floor_ms")
                or not window["min_inclusive"]):
            lint.fail(CONTRACT, "DPoP clock and replay bounds differ from ak.dpop.freshness.v1")

    if set(scenarios) != set(EXPECTED_SCENARIOS):
        lint.fail(CONTRACT, f"{REGISTRY_KEY}.scenarios must be the closed protocol set")

    for error in clock_tier_errors(registry, tolerances):
        lint.fail(CONTRACT, error)

    fixture_ref = registry.get("fixture")
    if not isinstance(fixture_ref, str):
        lint.fail(CONTRACT, f"{REGISTRY_KEY}.fixture must be a path")
        return
    fixture_path = ARTIFACTS / fixture_ref
    fixture = load_json(lint, fixture_path)
    if not isinstance(fixture, dict):
        return
    if fixture.get("source_registry") != f"registry/contract-registry.json#{REGISTRY_KEY}":
        lint.fail(fixture_path, "source_registry does not name the canonical time-tolerance block")
    runner = fixture.get("runner")
    if not isinstance(runner, dict) or runner.get("entrypoint") != "ak.suite.protocol.time_tolerance.v1":
        lint.fail(fixture_path, "time-tolerance boundary cases have no registered runner")
    if windows and valid_windows and not lint.errors:
        table = read_text(SPEC_ROOT / PAGE)
        if table.count(BEGIN) != 1 or table.count(END) != 1 or render(registry) not in table:
            lint.fail(SPEC_ROOT / PAGE, "clock table drift: run python -m tools.generators.protocol_time")
        if fixture.get("window_cases") != window_cases(registry):
            lint.fail(fixture_path, "clock window boundaries do not match the registry")
    cases = fixture.get("cases")
    if not isinstance(cases, list):
        lint.fail(fixture_path, "cases must be a list")
        return
    seen_cases: set[str] = set()
    for index, case in enumerate(cases):
        label = f"cases[{index}]"
        if not isinstance(case, dict):
            lint.fail(fixture_path, f"{label} must be an object")
            continue
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or case_id not in declared_cases:
            lint.fail(fixture_path, f"{label}.case_id is not declared by the registry")
            continue
        if case_id in seen_cases:
            lint.fail(fixture_path, f"duplicate case_id {case_id}")
        seen_cases.add(case_id)
        scenario_id, boundary, limit, accepted = declared_cases[case_id]
        expected_offset = limit
        if boundary == "past":
            expected_offset = -expected_offset
        if case.get("scenario_id") != scenario_id or case.get("boundary") != boundary:
            lint.fail(fixture_path, f"{label} does not project its declared scenario/boundary")
        if case.get("offset_ms") != expected_offset:
            lint.fail(fixture_path, f"{label}.offset_ms does not project the registered limit")
        expected = case.get("expected")
        if expected != {"accepted": accepted}:
            lint.fail(fixture_path, f"{label}.expected does not project the boundary verdict")
    missing = set(declared_cases) - seen_cases
    if missing:
        lint.fail(fixture_path, f"missing conjunctive boundary cases: {sorted(missing)}")


__all__ = ["check_protocol_time_tolerance_closure", "clock_tier_errors"]


# --- Consolidated from typed_current_key_derivations.py ---
"""Close family-specific typed-current composite-key derivations.

The selector contract keeps ``state_selector.kind = composite`` as a closed, ordered
family descriptor while forbidding the old generic ``composite_subject`` API.
This gate pins the registered active families, their generated API metadata,
their selector sources and their domain-separated KATs.  The digest is only a
row locator; it has no authority semantics.
"""


import base64
import hashlib
import json
from typing import Any

from tools.generators.lib.reference_json import jcs_text as _jcs

from .core import ARTIFACTS, Lint, load_contract_json as load_json
from .proof_context_schemas import EVENT_KIND_REGISTRY


_ALGORITHM_PROFILE = {
    "id": "ak.typed_current_key.sha256_domain_lf_jcs_array.v1",
    "preimage": "UTF8(domain) || 0x0A || RFC8785_JCS(normalized_components)",
    "output": "base64url_nopad(SHA-256(preimage))",
    "role": "opaque_current_row_locator",
    "public_generic_api": False,
    "authority_semantics": "none",
}

_ROW_KEYS = {
    "derivation_id",
    "state_family",
    "api_name",
    "parameters",
    "domain",
    "components",
    "kat",
}
_KAT_KEYS = {
    "arguments",
    "normalized_components",
    "preimage_utf8",
    "expected_output",
    "negative_cases",
}


def _derive(domain: str, components: list[Any]) -> tuple[str, str]:
    preimage = f"{domain}\n{_jcs(components)}"
    digest = hashlib.sha256(preimage.encode("utf-8")).digest()
    return preimage, base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _selector_component(component: Any) -> tuple[str | None, str | None]:
    if isinstance(component, str):
        return "wire_scalar", component
    if isinstance(component, dict) and component.get("kind") == "canonical_json":
        field = component.get("field")
        return "rfc8785_jcs_value", field if isinstance(field, str) else None
    return None, None


def _fail(lint: Lint, message: str) -> None:
    lint.fail(EVENT_KIND_REGISTRY, f"typed_current_key_derivations {message}")


def _registered_families(lint: Lint) -> tuple[dict[str, Any], Any]:
    """Read API metadata from its canonical contract, independently of codegen."""
    document = load_json(lint, ARTIFACTS / "registry/contract-registry.json")
    try:
        contract = document["event_kind_registry"]["typed_current_key_derivations"]
        families = {}
        for row in contract["families"]:
            family = row["state_family"]
            if family in families:
                raise ValueError("duplicate family")
            families[family] = {
                "state_family": family,
                "derivation_id": row["derivation_id"],
                "api_name": row["api_name"],
                "parameters": [(p["name"], p["value_shape"]) for p in row["parameters"]],
                "components": [
                    (c["parameter"], c["normalization"], set(c["registry_sources"]))
                    for c in row["components"]
                ],
            }
        return families, contract["coverage_audit"]
    except (KeyError, TypeError, ValueError):
        _fail(lint, "canonical family metadata is malformed")
        return {}, None


def _check_family_row(lint: Lint, row: Any, expected: dict[str, Any]) -> None:
    family = expected["state_family"]
    if not isinstance(row, dict):
        _fail(lint, f"family {family!r} must be an object")
        return
    if set(row) != _ROW_KEYS:
        _fail(lint, f"family {family!r} members must be exactly {sorted(_ROW_KEYS)}")

    for member in ("derivation_id", "api_name"):
        if row.get(member) != expected[member]:
            _fail(lint, f"family {family!r}.{member} must be {expected[member]!r}")
    if row.get("domain") != expected["derivation_id"]:
        _fail(lint, f"family {family!r}.domain must equal its derivation_id")
    api_name = row.get("api_name")
    if not isinstance(api_name, str) or "composite_subject" in api_name:
        _fail(lint, f"family {family!r} must expose only its family-specific typed API")

    expected_parameters = [
        {"name": name, "value_shape": parameter_type}
        for name, parameter_type in expected["parameters"]
    ]
    if row.get("parameters") != expected_parameters:
        _fail(lint, f"family {family!r}.parameters drifted from the closed typed signature")

    components = row.get("components")
    if not isinstance(components, list) or len(components) != len(expected["components"]):
        _fail(lint, f"family {family!r}.components has the wrong arity")
    else:
        for index, (component, (parameter, normalization, sources)) in enumerate(
            zip(components, expected["components"])
        ):
            wanted = {
                "parameter": parameter,
                "normalization": normalization,
                "registry_sources": sorted(sources),
            }
            if component != wanted:
                _fail(lint, f"family {family!r}.components[{index}] drifted from {wanted!r}")

    kat = row.get("kat")
    if not isinstance(kat, dict):
        _fail(lint, f"family {family!r}.kat must be an object")
        return
    if set(kat) != _KAT_KEYS:
        _fail(lint, f"family {family!r}.kat members must be exactly {sorted(_KAT_KEYS)}")
    arguments = kat.get("arguments")
    if not isinstance(arguments, dict):
        _fail(lint, f"family {family!r}.kat.arguments must be an object")
        return
    parameter_names = [name for name, _ in expected["parameters"]]
    if list(arguments) != parameter_names:
        _fail(lint, f"family {family!r}.kat.arguments must follow the typed parameter order")
        return
    if family == "agent_key" and not re.fullmatch(r"(?!ak:|did:)[A-Za-z0-9._:-]{1,128}", str(arguments.get("key_id", ""))):
        _fail(lint, "agent_key KAT key_id must be a local signing key fragment")
    values = [arguments[name] for name in parameter_names]
    for value, (_, parameter_type) in zip(values, expected["parameters"]):
        if parameter_type in {"ActorId", "AccountId", "RealmActorId", "ScopeRef"} and not isinstance(value, dict):
            _fail(lint, f"family {family!r} {parameter_type} KAT argument must be an object")
        elif parameter_type not in {"ActorId", "AccountId", "RealmActorId", "ScopeRef"} and not isinstance(value, str):
            _fail(lint, f"family {family!r} {parameter_type} KAT argument must be a string")
    if kat.get("normalized_components") != values:
        _fail(lint, f"family {family!r}.kat normalized components must preserve typed arguments")

    domain = row.get("domain")
    if not isinstance(domain, str):
        return
    try:
        preimage, output = _derive(domain, values)
    except (ValueError, TypeError) as error:
        _fail(lint, f"family {family!r}.kat input is outside the reference JSON subset: {error}")
        return
    if kat.get("preimage_utf8") != preimage:
        _fail(lint, f"family {family!r}.kat.preimage_utf8 does not recompute")
    if kat.get("expected_output") != output:
        _fail(lint, f"family {family!r}.kat.expected_output does not recompute")

    negatives = kat.get("negative_cases")
    required_negatives = {"reordered_components", "wrong_family_domain", "extra_component", "type_mismatch"}
    if not isinstance(negatives, dict) or set(negatives) != required_negatives:
        _fail(lint, f"family {family!r}.kat.negative_cases is not the closed mutation set")
        return
    if negatives.get("extra_component") != {"disposition": "reject_before_hash"}:
        _fail(lint, f"family {family!r} must reject an extra component before hashing")
    if negatives.get("type_mismatch") != {"disposition": "reject_before_hash"}:
        _fail(lint, f"family {family!r} must reject a typed-parameter mismatch before hashing")

    reordered = negatives.get("reordered_components")
    if len(values) == 1:
        if reordered != {"disposition": "not_applicable_single_component"}:
            _fail(lint, f"family {family!r} must mark reorder inapplicable at arity one")
    else:
        _, reordered_output = _derive(domain, list(reversed(values)))
        if reordered != {"expected_output": reordered_output} or reordered_output == output:
            _fail(lint, f"family {family!r} reordered-component KAT does not diverge")

    wrong_domain = negatives.get("wrong_family_domain")
    if not isinstance(wrong_domain, dict) or set(wrong_domain) != {"domain", "expected_output"}:
        _fail(lint, f"family {family!r} wrong-family-domain KAT must be closed")
    else:
        mutation_domain = wrong_domain.get("domain")
        if not isinstance(mutation_domain, str) or mutation_domain == domain:
            _fail(lint, f"family {family!r} wrong-family-domain mutation must change domain")
        else:
            try:
                _, mutation_output = _derive(mutation_domain, values)
            except (ValueError, TypeError) as error:
                _fail(lint, f"family {family!r} wrong-family-domain input is invalid: {error}")
                return
            if wrong_domain.get("expected_output") != mutation_output or mutation_output == output:
                _fail(lint, f"family {family!r} wrong-family-domain KAT does not diverge")


def _check_selector_alignment(
    lint: Lint, registry: dict[str, Any], rows_by_family: dict[str, Any], families: dict[str, Any]
) -> None:
    seen: dict[str, list[set[str]]] = {
        family: [set() for _ in expected["components"]]
        for family, expected in families.items()
    }
    live_count = {family: 0 for family in families}

    for event in registry.get("event_kinds") or ():
        if not isinstance(event, dict):
            continue
        for write in event.get("state_writes") or ():
            if not isinstance(write, dict):
                continue
            family = write.get("state_family")
            selector = write.get("state_selector")
            if family not in families:
                continue
            live_count[family] += 1
            components = selector.get("components") if isinstance(selector, dict) else None
            if not isinstance(selector, dict) or selector.get("kind") != "composite":
                _fail(lint, f"active family {family!r} must use its registered composite descriptor")
                continue
            expected_components = families[family]["components"]
            if not isinstance(components, list) or len(components) != len(expected_components):
                _fail(lint, f"active family {family!r} selector arity disagrees with its derivation")
                continue
            for index, (component, (_, normalization, allowed_sources)) in enumerate(
                zip(components, expected_components)
            ):
                actual_normalization, source = _selector_component(component)
                if actual_normalization != normalization or source not in allowed_sources:
                    _fail(
                        lint,
                        f"active family {family!r} selector component {index} is not registered",
                    )
                elif source is not None:
                    seen[family][index].add(source)

    for family, expected in families.items():
        if live_count[family] == 0:
            _fail(lint, f"registered family {family!r} has no active selector")
        for index, (_, _, sources) in enumerate(expected["components"]):
            if seen[family][index] != sources:
                _fail(lint, f"family {family!r} component {index} source coverage drifted")
        if family not in rows_by_family:
            _fail(lint, f"active family {family!r} has no typed derivation row")


def _check_typed_current_key_derivations(lint: Lint, registry: Any) -> None:
    if not isinstance(registry, dict):
        _fail(lint, "registry must be an object")
        return
    contract = registry.get("typed_current_key_derivations")
    if not isinstance(contract, dict) or set(contract) != {
        "algorithm_profile",
        "coverage_audit",
        "families",
    }:
        _fail(lint, "must contain exactly algorithm_profile, coverage_audit, and families")
        return
    if contract.get("algorithm_profile") != _ALGORITHM_PROFILE:
        _fail(lint, "algorithm_profile drifted from the locator-only domain-separated profile")

    families, expected_audit = _registered_families(lint)
    if contract.get("coverage_audit") != expected_audit:
        _fail(lint, "coverage_audit must match the canonical contract")

    rows = contract.get("families")
    if not isinstance(rows, list):
        _fail(lint, "families must be an array")
        return
    rows_by_family: dict[str, Any] = {}
    for row in rows:
        family = row.get("state_family") if isinstance(row, dict) else None
        if not isinstance(family, str) or family not in families or family in rows_by_family:
            _fail(lint, f"families contains unknown or duplicate state_family {family!r}")
            continue
        rows_by_family[family] = row
        expected = dict(families[family])
        expected["state_family"] = family
        _check_family_row(lint, row, expected)
    if set(rows_by_family) != set(families):
        _fail(lint, f"families must be exactly {sorted(families)}")
    if "composite_subject" in json.dumps(contract, ensure_ascii=False):
        _fail(lint, "must not publish the retired generic composite_subject name")
    _check_selector_alignment(lint, registry, rows_by_family, families)


def check_typed_current_key_derivations(lint: Lint) -> None:
    """Validate generated event-kind metadata, KATs and live selector alignment."""

    _check_typed_current_key_derivations(lint, load_json(lint, EVENT_KIND_REGISTRY))
