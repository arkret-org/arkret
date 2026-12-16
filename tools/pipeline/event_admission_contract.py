"""Project producer-admission selectors into the authority-commit Event schema."""

from __future__ import annotations

import json
from pathlib import Path

try:
    from tools.pipeline.event_execution_contract import schema_definition as execution_schema
    from tools.generators.lib.naming_metadata import owned_projection
except ImportError:
    from tools.pipeline.event_execution_contract import schema_definition as execution_schema
    from tools.generators.lib.naming_metadata import owned_projection


OVERLAY_FILE = "event-admission-overlay.schema.json"
OVERLAY_REFERENCE = {"$ref": f"./{OVERLAY_FILE}"}


def nested(path: str, value: dict) -> dict:
    for part in reversed(path.split(".")):
        if part == "actor_id":
            value = {"$ref": "./common-ids.schema.json#/$defs/actor_id", **value}
        value = {"properties": {part: value}, "required": [part]}
    return value


def predicate_schema(when: dict) -> dict:
    supported = {"payload_path", "envelope_path", "const", "not_const", "ref_role", "ref_critical", "ref_exact_count", "top_level_fields_present", "top_level_fields_absent"}
    if not when or set(when) - supported:
        raise ValueError(f"unknown admission selector: {when}")
    clauses = []
    if "payload_path" in when and "envelope_path" in when:
        raise ValueError("payload and envelope selectors are mutually exclusive")
    if "payload_path" in when or "envelope_path" in when:
        if ("const" in when) == ("not_const" in when):
            raise ValueError("payload selector requires exactly one comparator")
        key = "const" if "const" in when else "not_const"
        if "envelope_path" in when:
            if when["envelope_path"] not in {"scope_ref.kind", "actor_id.kind"}:
                raise ValueError("unregistered envelope admission selector")
            path = when["envelope_path"]
        else:
            path = "payload." + when["payload_path"]
        value = nested(path, {"const": when[key]})
        clauses.append(value if key == "const" else {"not": value})
    elif "const" in when or "not_const" in when:
        raise ValueError("comparison without payload_path")
    if "ref_role" in when:
        properties = {"role": {"const": when["ref_role"]}}
        if "ref_critical" in when:
            properties["critical"] = {"const": when["ref_critical"]}
        match = {"properties": properties, "required": list(properties)}
        count = when.get("ref_exact_count", 1)
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ValueError("invalid reference count")
        if count == 0:
            clauses.append({"properties": {"semantic_refs": {"not": {"contains": match}}}})
        else:
            constraint = {"contains": match, "minContains": count}
            if "ref_exact_count" in when:
                constraint["maxContains"] = count
            clauses.append({"properties": {"semantic_refs": constraint}, "required": ["semantic_refs"]})
    elif "ref_critical" in when or "ref_exact_count" in when:
        raise ValueError("reference selector without role")
    if "top_level_fields_present" in when and "top_level_fields_absent" in when:
        raise ValueError("top-level presence and absence selectors are mutually exclusive")
    for key in ("top_level_fields_present", "top_level_fields_absent"):
        if key not in when:
            continue
        fields = when[key]
        if not fields or not isinstance(fields, list):
            raise ValueError("empty top-level field selector")
        if len(set(fields)) != len(fields):
            raise ValueError("duplicate top-level field selector member")
        if key == "top_level_fields_present":
            clauses.append({"required": fields})
        else:
            # Absence is evaluated member by member, so a member that is present
            # with any value, including null, still counts as present.
            clauses.extend({"not": {"required": [field]}} for field in fields)
    return {"allOf": clauses}


def selected_branches(row: dict) -> list[tuple[str, dict]]:
    if row.get("admission") != "conditional":
        return [(row.get("admission", "capability_gated"), {})]
    variants = row["admission_variants"]
    if variants[-1]["when"] != {"otherwise": True}:
        raise ValueError("conditional admission requires a final otherwise")
    predicates = [predicate_schema(v["when"]) for v in variants[:-1]]
    result = []
    for index, variant in enumerate(variants[:-1]):
        others = predicates[:index] + predicates[index + 1:]
        guard = {"allOf": [predicates[index], {"not": {"anyOf": others}}]} if others else predicates[index]
        result.append((variant["admission"], guard))
    result.append((variants[-1]["admission"], {"not": {"anyOf": predicates}}))
    return result


def schema_definitions(registry: dict) -> dict:
    guards, durable = [], []
    contract = registry["authority_commit_admission_contract"]
    native_classes = set(contract["native_admission_classes"])
    known_classes = set(registry["admission_class_definitions"])
    if not native_classes <= known_classes or native_classes & {"capability_gated", "conditional", "deny"}:
        raise ValueError("authority admission exceptions must name explicit non-capability admission classes")
    for row in registry["event_kinds"]:
        if row.get("status") != "active" or row.get("wire_scope") != "durable_event":
            continue
        kind = row["event_kind"]
        durable.append(kind)
        kind_guard = {"properties": {"kind": {"const": kind}}, "required": ["kind"]}
        branches = selected_branches(row)
        for admission, branch in branches:
            if kind == "ak.realm.create" and admission in {"registration_anchor", "delegated_pcr_genesis"}:
                descriptor = {"required": ["founding_device_descriptor"]}
                guards.append({
                    "if": {"allOf": [kind_guard, branch]},
                    "then": {"properties": {"payload": {"properties": {"object":
                        descriptor if admission == "registration_anchor" else {"not": descriptor}
                    }}}},
                })
            if admission == "realm_actor_backup":
                guards.append({
                    "if": {"allOf": [kind_guard, branch]},
                    "then": {
                        "required": ["actor_id", "scope_ref", "applet_id"],
                        "properties": {
                            "actor_id": {"$ref": "./common-ids.schema.json#/$defs/actor_id", "properties": {"kind": {"const": "service"}}, "required": ["kind"]},
                            "scope_ref": {"properties": {"kind": {"const": "realm_control"}}, "required": ["kind"]},
                        },
                        "not": {"anyOf": [{"required": ["executed_by"]}, {"required": ["authorization_ref"]}]},
                    },
                })
        if row.get("admission") == "conditional":
            guards.append({"if": kind_guard, "then": {"anyOf": [g for a, g in branches if a != "deny"]}})
    result = {
        "registered_execution_shape": execution_schema(registry),
        "registered_admission_shape": {
            "$comment": "Generated from canonical event_kind_registry.admission_variants; do not hand-edit. Semantic authority verification is additional.",
            "allOf": guards,
        },
        "shared_event_envelope": {
            "$comment": "A complete producer Event from an authority-committed visibility stream. Consumers verify the producer proof and the matching StreamCommit plus authority chain.",
            "allOf": [
                {"$ref": "#"},
                {"properties": {"kind": {"enum": sorted(durable)}}, "required": ["kind"]},
            ],
        },
    }
    return {
        name: owned_projection(node, OVERLAY_FILE, "") if name == "registered_admission_shape"
        else owned_projection(node, "event-envelope.schema.json", f"/$defs/{name}")
        for name, node in result.items()
    }


def admission_overlay(definition: dict) -> dict:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"https://arkret.org/v1/schemas/{OVERLAY_FILE}",
        "title": "Event admission overlay",
        "description": "Registry-derived Event admission shape. The Event schema applies it in addition to its envelope and payload constraints.",
        **definition,
    }


def planned_event_schema(registry: dict) -> dict:
    install_kinds = {"ak.applet.registration", "ak.capability.grant"}
    rows = [
        row for row in registry["event_kinds"]
        if row["event_kind"] in install_kinds
        and row.get("status") == "active"
        and row.get("wire_scope") == "durable_event"
    ]
    if {row["event_kind"] for row in rows} != install_kinds:
        raise ValueError("Applet install requires active durable registration and capability grant Events")
    node={
        'type':'object','required':['event_kind','payload'],
        'properties':{
            'event_kind':{'enum':sorted(row['event_kind'] for row in rows)},
            'payload':{'type':'object'},
            'semantic_refs':{'type':'array','minItems':1,'maxItems':128,'uniqueItems':True,
                             'items':{'$ref':'./event-envelope.schema.json#/$defs/semantic_ref'}},
        },
        'additionalProperties':False,
        'allOf':[{'if':{'properties':{'event_kind':{'const':row['event_kind']}},'required':['event_kind']},
                  'then':{'properties':{'payload':{'$ref': '#/$defs/planned_registration_projection' if row['event_kind'] == 'ak.applet.registration' else row['payload_schema_ref'].replace('schemas/','./',1)}}}}
                 for row in rows],
        '$comment':'Generated registration/grant projection of contract-registry.json event_kind_registry. The plan carries unsigned events.',
        'x-arkret-name-role':'planned_event',
    }
    return owned_projection(node,'applet-install-plan.schema.json','/$defs/planned_event')


def synchronize_root_kind(schema: dict, registry: dict, *, check: bool) -> None:
    file = "event-envelope.schema.json"
    rows = [row for row in registry["event_kinds"] if row["status"] == "active"]
    expected = {row["event_kind"]: row["payload_schema_ref"].replace("schemas/", "./", 1) for row in rows}
    if len(expected) != len(rows):
        raise ValueError("Duplicate active Event kind in the canonical registry")
    kind = schema["properties"]["kind"]
    projected = owned_projection({**kind, "enum": sorted(expected)}, file, "/properties/kind")
    if check:
        checks = [("/properties/kind/enum", kind.get("enum"))]
        if isinstance(kind.get("x-arkret-value-ownership"), dict) and "values" in kind["x-arkret-value-ownership"]:
            checks.append(
                ("/properties/kind/x-arkret-value-ownership/values",
                 kind["x-arkret-value-ownership"].get("values"))
            )
        for pointer, actual in checks:
            if actual != projected["enum"]:
                actual = actual or []
                raise ValueError(
                    f"{file}#{pointer}: Event kind projection drift; "
                    f"missing={sorted(set(expected) - set(actual))}; "
                    f"extra={sorted(set(actual) - set(expected))}; "
                    f"duplicates={sorted({k for k in actual if actual.count(k) > 1})}"
                )
    else:
        schema["properties"]["kind"] = projected
    actual_refs = {}
    for index, branch in enumerate(schema["allOf"]):
        ref = branch.get("then", {}).get("properties", {}).get("payload", {}).get("$ref")
        if ref is None:
            continue
        guard = branch.get("if", {})
        event_kind = guard.get("properties", {}).get("kind", {}).get("const")
        pointer = f"/allOf/{index}"
        if (not isinstance(event_kind, str) or guard.get("required") != ["kind"]
                or event_kind in actual_refs or expected.get(event_kind) != ref):
            raise ValueError(f"{file}#{pointer}: invalid Event payload dispatch {event_kind!r} -> {ref!r}")
        actual_refs[event_kind] = ref
    if actual_refs != expected:
        raise ValueError(f"{file}#/allOf: missing Event payload dispatch: {sorted(set(expected) - set(actual_refs))}")


def synchronize(root: Path, *, check: bool) -> None:
    artifacts = root / "spec/v1/artifacts"
    registry = json.loads((artifacts / "registry/contract-registry.json").read_text(encoding="utf-8"))["event_kind_registry"]
    path = artifacts / "schemas/event-envelope.schema.json"
    schema = json.loads(path.read_text(encoding="utf-8"))
    synchronize_root_kind(schema, registry, check=check)
    definitions = schema_definitions(registry)
    overlay = admission_overlay(definitions.pop("registered_admission_shape"))
    overlay_path = path.with_name(OVERLAY_FILE)
    plan_path=artifacts/'schemas/applet-install-plan.schema.json'
    plan=json.loads(plan_path.read_text(encoding='utf-8'))
    planned=planned_event_schema(registry)
    if check:
        if plan['$defs'].get('planned_event') != planned:
            raise ValueError('PlannedEvent kind/payload projection drift; run artifact_pipeline.py generate')
    else:
        plan['$defs']['planned_event']=planned
        plan_path.write_text(json.dumps(plan,ensure_ascii=False,indent=2)+'\n',encoding='utf-8',newline='\n')
    references = [OVERLAY_REFERENCE, {"$ref": "#/$defs/registered_execution_shape"}]
    if check:
        if (
            not overlay_path.is_file()
            or json.loads(overlay_path.read_text(encoding="utf-8")) != overlay
            or "registered_admission_shape" in schema["$defs"]
            or any(schema["allOf"].count(ref) != 1 for ref in references)
            or any(schema["$defs"].get(k) != v for k, v in definitions.items())
        ):
            raise ValueError("Event admission schema projection drift; run artifact_pipeline.py generate")
    else:
        overlay_path.write_text(json.dumps(overlay, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        schema["$defs"].update(definitions)
        for reference in references:
            if reference not in schema["allOf"]:
                schema["allOf"].append(reference)
        path.write_text(json.dumps(schema, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    for binding in registry["authority_commit_admission_contract"]["consumer_schema_bindings"]:
        target_path = artifacts / binding["schema"]
        document = json.loads(target_path.read_text(encoding="utf-8"))
        tokens = [token.replace("~1", "/").replace("~0", "~") for token in binding["pointer"].strip("/").split("/")]
        target = document
        for token in tokens[:-1]:
            target = target[int(token)] if isinstance(target, list) else target[token]
        shared_ref = "./event-envelope.schema.json#/$defs/shared_event_envelope"
        if check:
            if target[tokens[-1]] != shared_ref:
                raise ValueError(f"authority-committed consumer drift: {binding}")
        elif target[tokens[-1]] != shared_ref:
            target[tokens[-1]] = shared_ref
            target_path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
