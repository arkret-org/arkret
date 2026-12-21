"""Project root schema requiredness into both common-field references."""
import json
from pathlib import Path

OBJECTS = ("Realm", "Space", "Strand", "Message", "Relation", "Policy", "Blob meta",
           "Capability Grant", "Invite", "Read Cursor", "Notification", "Actor Profile", "Sidecar")
FIELDS = {"Universal": ("id", "schema", "realm_id"), "Authorship": ("created_by", "created_at",
          "updated_by", "updated_at"), "Lifecycle": ("state", "state_changed_at"),
          "Progress": ("stage", "stage_changed_at")}


def matrix_rows(root):
    docs = {}
    for label in OBJECTS:
        stem = label.lower().replace(" ", "-") if label != "Blob meta" else "blob"
        path = root / "spec/v1/artifacts/schemas" / (stem + ".schema.json")
        docs[label] = json.loads(path.read_text(encoding="utf-8"))
    fields = [(group, name) for group, values in FIELDS.items() for name in values]
    fields.extend([("Universal", "labels"), ("Universal", "fields")])
    rows = []
    for group, name in fields:
        heading = "`fields` / `metadata.fields`" if name == "fields" else f"`{name}`"
        row = {"字段": heading, "组": group}
        for label, doc in docs.items():
            props = doc["properties"]
            value = "—"
            if name in props:
                value = "Y" if name in doc.get("required", []) else "O"
            elif name == "fields" and "metadata" in props:
                nested = props["metadata"]
                if nested.get("$ref", "").startswith("#/$defs/"):
                    nested = doc["$defs"][nested["$ref"].split("/")[-1]]
                if "fields" in nested.get("properties", {}):
                    value = "O (`metadata.fields`)"
            row[label] = value
        rows.append(row)
    return rows


def synchronize(root):
    path = root / "tools/data/naming/common-object-field-matrix.json"
    matrix = json.loads(path.read_text(encoding="utf-8"))
    matrix["headers"] = ["字段", "组", *OBJECTS]
    matrix["rows"] = matrix_rows(root)
    path.write_text(json.dumps(matrix, ensure_ascii=False, indent=2) + chr(10), encoding="utf-8", newline=chr(10))
    p = root / "spec/v1/zh/models/common-fields.md"
    lines = p.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("| 字段 | 组 | Realm |"))
    end = next(i for i in range(start, len(lines)) if not lines[i].startswith("|"))
    table = [matrix["headers"], ["---"] * len(matrix["headers"]), *(list(row.values()) for row in matrix["rows"])]
    lines[start:end] = ["| " + " | ".join(row) + " |" for row in table]
    p.write_text(chr(10).join(lines) + chr(10), encoding="utf-8", newline=chr(10))
