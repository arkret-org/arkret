"""Reverse closure between artifacts/schemas and the schema registry (ruling 2026-09-05-0245).

The forward check proves every registry row points at an existing file. A
renamed or newly added schema file that no row names still has a `$id` and a
`$ref` audience, but no `schema_id`, so registry-walking consumers never see
it; three such files shipped before this gate existed. The test pins that an
unregistered file fails and that the shipped tree is clean.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint import foundation
from tools.artifact_lint.core import Lint, resolve_json_pointer

SCHEMAS = ROOT / "spec" / "v1" / "artifacts" / "schemas"
SCHEMA_REGISTRY = ROOT / "spec" / "v1" / "artifacts" / "registry" / "schema-registry.json"


def _registered_files() -> set[str]:
    registry = json.loads(SCHEMA_REGISTRY.read_text(encoding="utf-8"))
    return {row["file"] for row in registry["schemas"]}


class SchemaRegistryReverseCoverageTest(unittest.TestCase):
    def test_every_schema_file_has_a_registry_row(self) -> None:
        registered = _registered_files()
        missing = sorted(
            f"schemas/{path.name}"
            for path in SCHEMAS.glob("*.schema.json")
            if f"schemas/{path.name}" not in registered
        )
        self.assertEqual(missing, [])

    def test_previously_unregistered_files_now_have_rows(self) -> None:
        registered = _registered_files()
        for name in (
            "schemas/presence-preference.schema.json",
            "schemas/presence-visibility.schema.json",
        ):
            self.assertIn(name, registered)

    def test_unregistered_schema_file_fails_the_gate(self) -> None:
        # Preserve the entire live inventory. Only this test process sees the
        # additional file, so concurrent registry readers never see a partial tree.
        with tempfile.TemporaryDirectory() as directory:
            probe_dir = Path(directory)
            stray = probe_dir / "zz-reverse-coverage-probe.schema.json"
            stray.write_text(
                '{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object"}\n',
                encoding="utf-8",
            )
            glob = Path.glob

            def with_probe(path, pattern, **kwargs):
                yield from glob(path, pattern, **kwargs)
                if path == SCHEMAS:
                    yield from glob(probe_dir, pattern, **kwargs)

            lint = Lint()
            with patch.object(Path, "glob", with_probe):
                foundation.check_registries(lint)
            errors = [str(error) for error in lint.errors]
        self.assertTrue(
            any("zz-reverse-coverage-probe.schema.json" in error and "no schema-registry row" in error for error in errors),
            errors,
        )

    def test_generated_bindings_match_the_canonical_table(self) -> None:
        source = json.loads((SCHEMA_REGISTRY.parent / "contract-registry.json").read_text(encoding="utf-8"))
        rows = json.loads(SCHEMA_REGISTRY.read_text(encoding="utf-8"))["schemas"]
        self.assertEqual(source["schema_registry"]["schemas"], rows)
        by_id = {row["schema_id"]: row for row in rows}
        self.assertEqual(len(by_id), len(rows))
        for name, stem in (("device_pairing_operations", "device-pairing"),
                           ("realm_actor_create", "realm-actor")):
            binding = by_id[f"ak.schema.{name}.v1"]
            self.assertEqual(binding["file"], f"schemas/{stem}.schema.json")
            self.assertNotIn("fragment", binding)

    def test_duplicate_roots_and_missing_fragments_are_rejected(self) -> None:
        registry = json.loads(SCHEMA_REGISTRY.read_text(encoding="utf-8"))
        root = next(row for row in registry["schemas"] if "fragment" not in row)
        registry["schemas"].extend([
            dict(root, schema_id="ak.schema.duplicate_root.v1"),
            dict(root, schema_id="ak.schema.null_fragment.v1", fragment=None),
            dict(root, schema_id="ak.schema.missing_fragment.v1", fragment="#/$defs/missing_fragment_probe"),
        ])
        original = foundation.load_json

        def load(lint, path, *args, **kwargs):
            if path == SCHEMA_REGISTRY:
                return registry
            return original(lint, path, *args, **kwargs)

        lint = Lint()
        with patch.object(foundation, "load_json", load):
            foundation.check_registries(lint)
        self.assertTrue(any("duplicate_root.v1 duplicates effective schema reference" in str(e) for e in lint.errors))
        self.assertTrue(any("null_fragment.v1 fragment must start" in str(e) for e in lint.errors))
        self.assertTrue(any("missing_fragment.v1 fragment does not resolve" in str(e) for e in lint.errors))

    def test_pointer_array_indices_are_canonical_and_in_range(self) -> None:
        document = {"a/b~": [False, True], "bad~2": True}
        self.assertIs(resolve_json_pointer(document, "#/a~1b~0/0"), False)
        for index in ("-1", "+1", "01", " 1", "2", "9999999999999999999999"):
            with self.subTest(index=index), self.assertRaises((KeyError, ValueError)):
                resolve_json_pointer(document, f"#/a~1b~0/{index}")
        with self.assertRaises(ValueError):
            resolve_json_pointer(document, "#/bad~2")

    def test_shipped_registry_passes_the_gate(self) -> None:
        lint = Lint()
        foundation.check_registries(lint)
        errors = [str(error) for error in lint.errors if "no schema-registry row" in str(error)]
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
