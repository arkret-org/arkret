"""Round-trip the snapshot projection and check every field against its canonical owner."""
import unittest

from tools.formal import artifact
from tools.artifact_lint.core import resolve_json_pointer


def restore(plan, shape, selector, realm):
    bindings = {}
    for key, source in plan["restore"].items():
        if source == "constant":
            bindings[key] = shape["properties"][key]["const"]
        elif source == "enclosing_realm_id":
            bindings[key] = realm
        else:
            value = {"selector": selector}
            for part in source.split("."):
                value = value[part]
            bindings[key] = value
    return bindings


def expand(bindings, value):
    if bindings.keys() & value.keys():
        raise ValueError("shadowed selector or implicit member")
    return {**bindings, **value}


def compact(bindings, materialized):
    if any(key not in materialized or materialized[key] != value for key, value in bindings.items()):
        raise ValueError("materialized value belongs to another selector")
    return {k: v for k, v in materialized.items() if k not in bindings}


class SnapshotProjection(unittest.TestCase):
    def test_every_projection_is_a_partition_of_the_materialized_shape(self):
        registry = artifact("registry/contract-registry.json")["current_state_registry"]
        definitions = artifact("schemas/current-state.schema.json")["$defs"]
        plans = registry["snapshot_projections"]
        self.assertTrue(plans)
        for kind, plan in plans.items():
            with self.subTest(kind=kind):
                path, _, pointer = plan["materialized_schema"].partition("#")
                owner = artifact("schemas/" + (path.removeprefix("./") or "current-state.schema.json"))
                shape = resolve_json_pointer(owner, "#" + pointer)
                projected = definitions[kind + "_state_value"]
                removed = plan["restore"].keys()
                fields = projected["properties"]
                self.assertTrue(removed)
                self.assertFalse(removed & fields.keys())
                self.assertEqual(removed | fields.keys(), shape["properties"].keys())
                required = set(shape["required"]) - removed
                if kind == "relation":
                    # The create shape omits the event-derived id. Every current
                    # projection, including both terminal shapes, must retain it.
                    required.add("id")
                self.assertEqual(set(projected["required"]), required)
                self.assertFalse(projected["additionalProperties"])
                base = path + "#" + pointer
                for name, field in fields.items():
                    self.assertEqual(field, {"$ref": base + "/properties/" + name})
                selector = {}
                for source in plan["restore"].values():
                    if source.startswith("selector."):
                        target = selector
                        parts = source.split(".")[1:]
                        for part in parts[:-1]:
                            target = target.setdefault(part, {})
                        target[parts[-1]] = source
                bound = restore(plan, shape, selector, "realm")
                payload = {k: k for k in fields}
                original = expand(bound, payload)
                self.assertEqual(compact(bound, original), payload)
                for key in bound:
                    with self.assertRaises(ValueError):
                        expand(bound, {**payload, key: bound[key]})
                    with self.assertRaises(ValueError):
                        compact(bound, {**original, key: "tampered"})

    def test_scope_must_be_present_before_expansion(self):
        registry = artifact("registry/contract-registry.json")["current_state_registry"]
        plan = registry["snapshot_projections"]["mls_group"]
        with self.assertRaises(KeyError):
            restore(plan, {}, {}, "realm")
