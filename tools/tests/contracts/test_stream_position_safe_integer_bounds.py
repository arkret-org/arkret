from __future__ import annotations

import json
import unittest

import yaml
from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, build_schema_registry, resolve_json_pointer
from tools.artifact_lint.schemas import (
    JSON_MAX_SAFE_INTEGER,
    JSON_MIN_SAFE_INTEGER,
    integer_node_bounds_errors,
)


def allocate_contiguous_stream_positions(next_position: int, unit_commit_count: int) -> list[int]:
    if unit_commit_count < 1:
        raise ValueError("atomic unit must commit at least one Event")
    if next_position < 0 or next_position > JSON_MAX_SAFE_INTEGER:
        raise ValueError("next_position outside safe stream_position domain")
    last_position = next_position + unit_commit_count - 1
    if last_position > JSON_MAX_SAFE_INTEGER:
        raise ValueError("stream_position exhausted; zero writes permitted")
    return list(range(next_position, next_position + unit_commit_count))


class StreamPositionSafeIntegerBoundsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()

    def test_six_stream_position_sites_enforce_closed_safe_integer_bounds(self) -> None:
        sites = [
            ("stream-commit.schema.json", "/properties/stream_position"),
            ("stream-commit.schema.json", "/$defs/stream_head/properties/stream_position"),
            (
                "authority-commit-operations.schema.json",
                "/$defs/committed_event_ref/properties/stream_position",
            ),
            (
                "authority-commit-operations.schema.json",
                "/$defs/project_head_freshness/properties/heads/items/oneOf/0/properties/stream_position",
            ),
            ("current-state.schema.json", "/$defs/revision/properties/stream_position"),
            (
                "signer-key-operations.schema.json",
                "/$defs/query_signing_key/properties/revision_anchor/properties/stream_position",
            ),
        ]
        for file_name, pointer in sites:
            doc = json.loads((ARTIFACTS / "schemas" / file_name).read_text(encoding="utf-8"))
            node = resolve_json_pointer(doc, "#" + pointer)
            self.assertEqual(node["minimum"], 0, f"{file_name}#{pointer}")
            self.assertEqual(node["maximum"], JSON_MAX_SAFE_INTEGER, f"{file_name}#{pointer}")
            validator = Draft202012Validator(
                {"$ref": doc["$id"] + "#" + pointer},
                registry=self.registry,
            )
            for valid in (0, 1, JSON_MAX_SAFE_INTEGER):
                self.assertTrue(validator.is_valid(valid), f"{file_name}#{pointer} valid={valid}")
            for invalid in (
                -1,
                "0",
                str(JSON_MAX_SAFE_INTEGER),
                JSON_MAX_SAFE_INTEGER + 1,
                JSON_MAX_SAFE_INTEGER + 2,
                True,
            ):
                self.assertFalse(
                    validator.is_valid(invalid), f"{file_name}#{pointer} invalid={invalid!r}"
                )

    def test_terminal_single_commit_and_multi_commit_atomic_exhaustion_and_replay(self) -> None:
        # Terminal single commit at 9007199254740991 succeeds.
        self.assertEqual(
            allocate_contiguous_stream_positions(JSON_MAX_SAFE_INTEGER, 1),
            [JSON_MAX_SAFE_INTEGER],
        )
        # Multi-commit atomic unit crossing 9007199254740991 fails closed with zero allocation.
        with self.assertRaises(ValueError):
            allocate_contiguous_stream_positions(JSON_MAX_SAFE_INTEGER, 2)
        with self.assertRaises(ValueError):
            allocate_contiguous_stream_positions(JSON_MAX_SAFE_INTEGER - 1, 3)
        # Contiguous multi-commit finishing exactly at 9007199254740991 succeeds, and any subsequent write rejects.
        self.assertEqual(
            allocate_contiguous_stream_positions(JSON_MAX_SAFE_INTEGER - 1, 2),
            [JSON_MAX_SAFE_INTEGER - 1, JSON_MAX_SAFE_INTEGER],
        )
        with self.assertRaises(ValueError):
            allocate_contiguous_stream_positions(JSON_MAX_SAFE_INTEGER + 1, 1)

    def test_all_schema_and_openapi_integers_have_explicit_safe_bounds(self) -> None:
        errors: list[str] = []
        targets = sorted((ARTIFACTS / "schemas").glob("*.json")) + sorted(
            (ARTIFACTS / "openapi").glob("*.yaml")
        )
        for path in targets:
            doc = (
                yaml.safe_load(path.read_text(encoding="utf-8"))
                if path.suffix == ".yaml"
                else json.loads(path.read_text(encoding="utf-8"))
            )

            def walk(node: object, pointer: str = "") -> None:
                if isinstance(node, dict):
                    for err in integer_node_bounds_errors(node, pointer):
                        errors.append(f"{path.name}{err}")
                    for k, v in node.items():
                        escaped = str(k).replace("~", "~0").replace("/", "~1")
                        walk(v, f"{pointer}/{escaped}")
                elif isinstance(node, list):
                    for idx, v in enumerate(node):
                        walk(v, f"{pointer}/{idx}")

            walk(doc)

        self.assertEqual(errors, [])
        self.assertTrue(integer_node_bounds_errors({"type": "integer", "minimum": 0}, "/p"))
        self.assertTrue(
            integer_node_bounds_errors(
                {"type": "integer", "minimum": 0, "maximum": JSON_MAX_SAFE_INTEGER + 1},
                "/p",
            )
        )
        self.assertTrue(
            integer_node_bounds_errors(
                {"type": "integer", "minimum": JSON_MIN_SAFE_INTEGER - 1, "maximum": 0},
                "/p",
            )
        )


if __name__ == "__main__":
    unittest.main()
