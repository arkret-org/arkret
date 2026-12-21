"""Semantic checks that cross schema and registry boundaries."""
from collections import Counter
import re

from .core import ARTIFACTS, TOOLS_ROOT, load_json, load_yaml
from .naming import enumerate_property_owners, external_literal_property_names, signer_key_alias
from .naming_contracts import (
    _role_types, _schema_documents, openapi_schema_positions, resolve_terminal_constraints,
)

VOCABULARY = TOOLS_ROOT / "data/naming/semantic-vocabulary.json"
REGISTRY = ARTIFACTS / "registry"


def semantic_field_errors(docs, file, pointer, properties, vocabulary, used):
    owner = file.removesuffix(".schema.json") + pointer
    for name, node in properties.items():
        if not isinstance(node, dict):
            continue
        types = _role_types(docs, file, node) - {"null", "unknown"}
        path = f"{owner}/properties/{name}"
        if name.endswith(("_required", "_allowed", "_supported", "_requested", "_present")):
            if types and types != {"boolean"}:
                yield f"NC-BOOL-001 {path}: boolean role has a non-boolean carrier"
        if name.startswith("include_") or name.endswith("_present"):
            if path not in vocabulary["projection_and_audit_flags"] or types != {"boolean"}:
                yield f"NC-BOOL-001 {path}: unregistered request projection or audit flag"
            used["projection_and_audit_flags"].add(path)
        if types == {"boolean"} and not name.endswith(("_allowed", "_required", "_requested", "_supported")):
            if name not in vocabulary["boolean_facts"]:
                yield f"NC-BOOL-001 {path}: classify fact, permission, obligation or request intent"
            used["boolean_facts"].add(name)
        units = ("_count", "_ms", "_bytes", "_chars", "_code_points", "_generation")
        if types == {"integer"} and not name.endswith(units) and "_count_per_" not in name:
            if name not in vocabulary["other_integers"]:
                yield f"NC-COUNT-001 {path}: numeric role needs a unit or reviewed non-quantity meaning"
            used["other_integers"].add(name)
        if name.endswith(("_bytes", "_chars", "_code_points", "_count")) and types:
            # A uint64 count is represented by the canonical decimal schema.
            carrier = {"$ref": "./decimal-integers.schema.json#/$defs/uint64_decimal"}
            decimal_count = name.endswith("_count") and (
                node == carrier or (
                    node == {"$ref": "#/properties/" + name}
                    and docs[file].get("properties", {}).get(name) == carrier
                )
            )
            if types != {"integer"} and not decimal_count:
                rule = "NC-SIZE-001" if name.endswith("_bytes") else "NC-COUNT-001"
                yield f"{rule} {path}: quantity requires an integer carrier"
        if name.endswith("_code") and not (name == "error_code" or name == "reason_code"
                                           or name.endswith("_reason_code")):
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
                        token in s for _, s in terminals for token in ("date-time", "timestamp", "[0-9]{4}", r"\d{4}")
                    )
                ):
                    yield f"NC-TIMEBOUND-001 {path}: missing timestamp constraint"
        if name.startswith(("allowed_", "denied_", "supported_", "accepted_", "advertised_", "declared_")):
            if any(t.endswith("[]") for t in types):
                if name not in vocabulary["set_roles"]:
                    yield f"NC-SET-001 {path}: unreviewed collection role"
                used["set_roles"].add(name)
        if signer_key_alias(name):
            yield f"NC-SIGNER-001 {path}: use verification_method for the signing key"
        if name == "verification_method" and types and types != {"string"}:
            yield f"NC-SIGNER-001 {path}: key method must be a scalar"
        if name in {"created_by", "updated_by"} and types and types != {"object"}:
            yield f"NC-AUDIT-001 {path}: authorship requires the complete actor"
        if name == "scope" and owner != "erasure-receipt":
            yield f"NC-SCOPE-001 {path}: domain-specific scope required"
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


def extension_errors(registry):
    rows = registry["extensions"]
    selected = [row for row in rows if row["name"] == "mls_governance_binding"
                or int(row["codepoint"], 16) == 0xF1C0]
    expected = dict(name="mls_governance_binding", codepoint="0xF1C0", status="active",
                    messages=["GC"], binding_schema_ref="schemas/event-payload.schema.json#/$defs/mls_governance_binding")
    if len(selected) != 1 or any(selected[0].get(k) != v for k, v in expected.items()):
        yield "NC-SYMBOLLIT-001: MLS GroupContext extension name, codepoint and binding must be unique"


def event_role_errors(events, actions, vocabulary):
    targets = {row["action"]: row["target_event_kinds"] for row in actions}
    active = {row["event_kind"]: row for row in events if row["status"] == "active"}
    verbs = vocabulary["event_terminals"]
    seen = Counter()
    http_surfaces = {"self", "peer", "gate", "edge", "root", "open", "find", "server"}
    for kind, row in active.items():
        parts = kind.split(".")
        if len(parts) >= 2 and parts[1] in http_surfaces:
            yield f"NC-NAMESPACE-001 {kind}: event_kind must not embed HTTP trust surface '{parts[1]}'"
        terminal = parts[-1]
        seen[terminal] += 1
        if verbs.get(terminal) != row["verb_form"]:
            yield f"NC-EVENTVERB-001 {kind}: terminal role differs from reviewed vocabulary"
        if terminal != "set":
            continue
        boundary = vocabulary["set_boundaries"].get(kind)
        if boundary == "actor_private_event":
            valid = row["wire_scope"] == boundary
        elif boundary in ("sidecar_account_self_authored_proof", "agent_controller_self_authored_proof"):
            valid = row.get("admission") == boundary
        elif boundary == "stage":
            update = active.get("ak.strand.update", {})
            patches = [w["state_projection"] for w in update.get("state_writes", [])
                       if w["state_family"] == "strand"]
            valid = bool(patches) and all("stage" not in p["allowed_paths"] for p in patches)
        else:
            valid = kind in targets.get(boundary, [])
        if not valid:
            yield f"NC-FACETEVENT-001 {kind}: missing distinct write boundary"
    for terminal in verbs.keys() - seen.keys():
        yield f"NC-EVENTVERB-001 stale terminal {terminal}"
    for kind in vocabulary["set_boundaries"].keys() - active.keys():
        yield f"NC-FACETEVENT-001 stale write boundary {kind}"
    for row in actions:
        action, members = row["action"], row["target_event_kinds"]
        if (len(set(members)) != len(members)
                or (row["event_mapping_kind"] == "same_name") != (members == [action])
                or (row["event_mapping_kind"] == "non_event_surface") != (not members)):
            yield f"NC-ACTION-001 {action}: action mapping disagrees with targets"



def api_errors(api):
    # Header names are case-insensitive, query and cookie names are not.
    def identity(location, name):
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
        for operation in [item, *(o for o in item.values() if isinstance(o, dict) and "parameters" in o)]:
            seen = set()
            for param in operation.get("parameters", []):
                if "$ref" in param:
                    prefix = "#/components/parameters/"
                    if not param["$ref"].startswith(prefix):
                        continue
                    param = api["components"]["parameters"][param["$ref"][len(prefix):]]
                key = identity(param["in"], param["name"])
                if key in seen:
                    yield f"NC-HTTP-001 {path} duplicate parameter {key}"
                seen.add(key)


def owner_errors(docs, file, pointer, props, kinds):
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
            if any(n in names[:names.index(name)] for n in ("created_by", "created_at", "updated_by", "updated_at")):
                yield f"NC-FIELDORDER-001 {path}: content extension within or after the audit cluster"
        if name.endswith(("_id", "_ids", "_ref", "_refs")):
            terminals = resolve_terminal_constraints(docs, file, shape)
            tags = {match[1] for t, s in terminals if t == "pattern"
                    and (match := re.match(r"^\^ak:([a-z0-9_]+):", s))}
            if len(tags) != 1:
                continue
            actual = next(iter(tags))
            stem = name.rsplit("_", 1)[0]
            claims = [kind for kind in kinds if stem == kind or stem.endswith("_" + kind)]
            if not claims:
                continue
            claimed = max(claims, key=len)
            # Transporting an MLS Commit blob and referring to the source
            # invitation Event are distinct from MessageId and InviteId.
            if (path, actual) in {
                ("event-payload.schema.json/$defs/mls_commit_payload/properties/commit_message_ref", "blob"),
                ("principal-operations.schema.json/$defs/receiver_eligibility_basis/oneOf/1/properties/invite_ref", "event"),
            }:
                continue
            if actual == claimed or actual.endswith("_" + claimed):
                continue
            yield f"NC-IDENTIFIER-001 NC-IDSUFFIX-001 NC-REF-001 {path}: conflicting identity {claimed} vs {actual}"


def catalog_errors(registries, docs, aliases):
    for file, doc in docs.items():
        # Type aliases that differ only in separator or case collide under
        # case-converting generators, even when both are legal JSON pointers.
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


def reviewed_scopes(docs, document, registry):
    names = {name for group in ("boolean_facts", "other_integers", "set_roles")
             for name in registry.get(group, [])}
    for group, rows in registry.items():
        if group.startswith("registered_") or group.endswith("_field_contracts"):
            names.update(row["field"] for row in rows if "field" in row and "pointer" not in row)
    scopes = {name: [] for name in sorted(names)}

    def record(file, pointer, node):
        fields = set(node.get("properties", {})) & names
        for name in fields - set(external_literal_property_names(node)):
            scopes[name].append(f"{file}#{pointer}/properties/{name}")

    for file, doc in docs.items():
        for owner in enumerate_property_owners(file, doc):
            record(file, owner.pointer, owner.node)
    for pointer, node in openapi_schema_positions(document):
        if isinstance(node.get("properties"), dict):
            record("arkret-service-api.openapi.yaml", pointer, node)
    return {name: sorted(set(paths)) for name, paths in scopes.items()}


def check_cross_domain_naming(lint):
    vocab = load_json(lint, VOCABULARY)
    docs = _schema_documents(lint)
    used = {key: set() for key in ("projection_and_audit_flags", "boolean_facts", "other_integers", "set_roles")}
    registries = {p.name: load_json(lint, p) for p in REGISTRY.glob("*.json")}
    terms = load_json(lint, VOCABULARY.with_name("canonical-lexeme-registry.json"))
    aliases = {a for term in terms["canonical_terms"] for a in term["forbidden_aliases"]}
    for error in catalog_errors(registries, docs, aliases):
        lint.fail(VOCABULARY, error)
    kinds = {
        row["kind"]
        for section in ("id_kinds", "special_forms")
        for row in registries["id-kind-registry.json"].get(section, [])
        if isinstance(row, dict) and isinstance(row.get("kind"), str)
    }
    for file, doc in docs.items():
        for owner in enumerate_property_owners(file, doc):
            external = external_literal_property_names(owner.node)
            props = {k: v for k, v in owner.node["properties"].items() if k not in external}
            for error in owner_errors(docs, file, owner.pointer, props, kinds):
                lint.fail(ARTIFACTS / "schemas" / file, error)
            for error in semantic_field_errors(docs, file, owner.pointer, props, vocab, used):
                lint.fail(ARTIFACTS / "schemas" / file, error)
    api = ARTIFACTS / "openapi/arkret-service-api.openapi.yaml"
    document = load_yaml(lint, api)
    for path in (VOCABULARY, VOCABULARY.with_name("identifier-role-suffix-registry.json")):
        registry = load_json(lint, path)
        expected = registry.get("reviewed_field_scopes", {})
        actual = reviewed_scopes(docs, document, registry)
        for name in sorted(actual.keys() | expected.keys()):
            if actual.get(name) != expected.get(name) or not actual.get(name):
                lint.fail(path, f"unreviewed or stale property scope for {name}: "
                          f"{sorted(set(actual.get(name, [])) ^ set(expected.get(name, [])))}")
    for error in api_errors(document):
        lint.fail(api, error)
    for pointer, node in openapi_schema_positions(document):
        if isinstance(node.get("properties"), dict):
            external = external_literal_property_names(node)
            props = {k: v for k, v in node["properties"].items() if k not in external}
            for error in semantic_field_errors(docs, "openapi", pointer, props, vocab, used):
                lint.fail(api, error)
    for key, observed in used.items():
        if sorted(observed) != vocab[key]:
            lint.fail(VOCABULARY, f"{key}: stale, duplicated or unclassified names {sorted(set(vocab[key]) ^ observed)}")
    for error in extension_errors(load_json(lint, REGISTRY / "mls-extension-registry.json")):
        lint.fail(VOCABULARY, error)
    events = load_json(lint, REGISTRY / "event-kind-registry.json")["event_kinds"]
    actions = load_json(lint, REGISTRY / "capability-action-registry.json")["actions"]
    for error in event_role_errors(events, actions, vocab):
        lint.fail(VOCABULARY, error)
