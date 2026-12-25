"""Bind derived enum annotations to the exact generated declaration owner."""
from __future__ import annotations

import json
import re


def owned_projection(node, file_name: str, pointer: str):
    from tools.artifact_lint.naming_contracts import infer_owned_value_class
    result = json.loads(json.dumps(node))

    def walk(value, here):
        if isinstance(value, dict):
            for key, child in list(value.items()):
                if key not in ("x-arkret-value-ownership", "x-arkret-value-source"):
                    walk(child, here + "/" + key.replace("~", "~0").replace("/", "~1"))
            if "enum" in value or "const" in value:
                owner = file_name + "#" + here
                values = value.get("enum", [value.get("const")])
                previous = value.get("x-arkret-value-ownership")
                if isinstance(previous, dict):
                    kind = previous.get("class")
                    authority = previous.get("authority")
                    prev_owner = previous.get("owner")
                    if kind in {"external_literal", "registered_literal"}:
                        value["x-arkret-value-ownership"] = {"class": kind, "authority": authority}
                    elif authority and prev_owner and authority != prev_owner:
                        value.pop("x-arkret-value-ownership", None)
                        value["x-arkret-value-source"] = authority
                    else:
                        value.pop("x-arkret-value-ownership", None)
                elif "x-arkret-value-source" not in value:
                    if infer_owned_value_class(values, owner) is None:
                        raise ValueError(f"generated enum requires an explicit source authority: {owner}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, here + "/" + str(index))
    walk(result, pointer)
    return result
