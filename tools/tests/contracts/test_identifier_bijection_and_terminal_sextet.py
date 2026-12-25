"""Verify identifier namespace bijection, zero hyphenated ak.* symbols, and 64 terminal sextets."""
from __future__ import annotations

import base64
import json
import unittest
from pathlib import Path

from tools.artifact_lint.core import ARTIFACTS, Lint
from tools.artifact_lint.fixtures import check_tagged_digest_terminal_sextet_fixture
from tools.artifact_lint.foundation import check_zero_hyphenated_ak_symbols
from tools.artifact_lint.naming_contracts import check_identifier_value_categories


class IdentifierBijectionAndTerminalSextetTests(unittest.TestCase):
    def test_identifier_value_categories_and_zero_hyphenated_ak_symbols_pass(self) -> None:
        lint = Lint()
        check_zero_hyphenated_ak_symbols(lint)
        check_identifier_value_categories(lint)
        self.assertEqual([], lint.errors)

    def test_id_kinds_and_special_forms_are_disjoint_with_content_addressed_only_blob(self) -> None:
        reg = json.loads((ARTIFACTS / "registry/id-kind-registry.json").read_text(encoding="utf-8"))
        id_kinds = {r["kind"] for r in reg["id_kinds"]}
        special_forms = {r["kind"] for r in reg["special_forms"]}
        self.assertTrue(id_kinds.isdisjoint(special_forms))
        self.assertNotIn("blob_record", id_kinds)
        self.assertIn("device_pairing_request", id_kinds)
        self.assertNotIn("blob", id_kinds)
        self.assertIn("blob", special_forms)
        self.assertNotIn("applet_fence", special_forms)

    def test_all_64_tagged_digest_terminal_sextets_and_pad_bit_negatives(self) -> None:
        lint = Lint()
        check_tagged_digest_terminal_sextet_fixture(lint)
        self.assertEqual([], lint.errors)
        doc = json.loads(
            (ARTIFACTS / "fixtures/tagged-digest-terminal-sextet-fixture.json").read_text(encoding="utf-8")
        )
        sextets = [c for c in doc["cases"] if c["case_id"].startswith("terminal_sextet_")]
        self.assertEqual(64, len(sextets))
        for idx, row in enumerate(sextets):
            decoded = base64.urlsafe_b64decode(row["token"] + "==")
            self.assertEqual(33, len(decoded))
            self.assertEqual(1, decoded[0])
            self.assertEqual(idx, decoded[32])


if __name__ == "__main__":
    unittest.main()
