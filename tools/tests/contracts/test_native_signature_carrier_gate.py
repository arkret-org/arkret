from __future__ import annotations

import sys
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint import safety
from tools.artifact_lint.core import ARTIFACTS, Lint


class NativeSignatureCarrierGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.artifacts = Path(self.temporary.name) / "artifacts"
        for relative in (
            "registry/signature-alg-registry.json",
            "schemas/applet-package.schema.json",
            "schemas/event-envelope.schema.json",
            "schemas/websocket-dpop-proof.schema.json",
        ):
            target = self.artifacts / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ARTIFACTS / relative, target)
        fixture_path = self.artifacts / "fixtures/example.json"
        fixture_path.parent.mkdir(parents=True, exist_ok=True)
        fixture_path.write_text(
            json.dumps({"proof": {"signature": "A" * 86}}, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_gate(self) -> list[str]:
        lint = Lint()
        with patch.object(safety, "ARTIFACTS", self.artifacts):
            safety.check_alg_registry(lint)
        return lint.errors

    def mutate_fixture_jws(self, value: str) -> None:
        path = self.artifacts / "fixtures/example.json"
        path.write_text(
            json.dumps({"proof": {"jws": value}}, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    def test_native_signature(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_jws_is_never_native(self) -> None:
        for value in ("e30.." + "A" * 86, "invalid", ""):
            with self.subTest(value=value):
                self.mutate_fixture_jws(value)
                self.assertIn("unexpected native proof carrier", str(self.run_gate()))

    def test_schema_rejects_jws(self) -> None:
        path = self.artifacts / "schemas/event-envelope.schema.json"
        data = json.loads(path.read_bytes())
        data["$defs"]["proof"]["properties"]["jws"] = {"type": "string"}
        path.write_text(json.dumps(data), encoding="utf-8")
        self.assertIn("unexpected native proof carrier", str(self.run_gate()))
