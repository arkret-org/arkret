"""Boundary witnesses for manifest paging. Synthetic rows exercise arithmetic only."""
import unittest

from tools.checks import snapshot_pages as s
from tools.generators.lib.reference_json import jcs_bytes


def source(row):
    return {"kind": "realm"}


def row(index, size):
    value = {"selector": {"kind": "pin", "id": index}, "value": ""}
    value["value"] = "a" * (size - len(jcs_bytes(value)))
    return value


def transfer(parts):
    manifest = dict(page_digests=list(map(s.digest, parts)), total_entry_count=str(sum(map(len, parts))))
    packets = [dict(page_index=i, entries=entries) for i, entries in enumerate(parts)]
    for packet in packets[:-1]:
        packet["next_cursor"] = "opaque"
    return manifest, packets


class SnapshotPages(unittest.TestCase):
    def test_page_from_other_snapshot(self):
        manifest, packets = transfer([[row(1, 100)]])
        manifest["snapshot_id"] = "first"
        packets[0]["snapshot_id"] = "second"
        with self.assertRaisesRegex(ValueError, "snapshot identity"):
            s.verify(manifest, packets, source)

    def test_sidecar_call_charges(self):
        before = s.charged_weight(30, 0, private=True)
        live = s.charged_weight(30, 1, private=True)
        ended = s.charged_weight(30 + 500, 0, private=True)
        self.assertEqual(live - before, 9_428_579)
        self.assertEqual(live - ended, 9_428_579 - 500)
        self.assertEqual(s.charged_weight(0, 16, private=True), 150_857_264)
        with self.assertRaises(ValueError):
            s.charged_weight(0, 17, private=True)

    def test_capacity(self):
        self.assertTrue(s.admitted(0, s.NORMAL))
        self.assertFalse(s.admitted(s.NORMAL, s.NORMAL + 1))
        self.assertTrue(s.admitted(s.NORMAL, s.MAXIMUM, safety=True))
        self.assertTrue(s.admitted(s.MAXIMUM, s.MAXIMUM))
        self.assertFalse(s.admitted(s.MAXIMUM, s.MAXIMUM + 1, safety=True))
        self.assertEqual(s.charged_weight(0, 16) - s.charged_weight(0, 0), 150_857_264)
        self.assertEqual(s.charged_weight(1, 0, private=True), 1)
        with self.assertRaises(ValueError):
            s.charged_weight(0, 17)
        self.assertLessEqual(350_000 + 1000 * 3823 + 4500, s.CALL_ROW)

    def test_maximal_page(self):
        rows = [row(i, s.ROW - 1) for i in range(3)] + [row(3, s.ROW - 2), row(4, 100)]
        parts = list(s.pages(rows, source))
        self.assertEqual(len(jcs_bytes(parts[0])), s.PAGE)
        self.assertEqual(list(map(len, parts)), [4, 1])
        manifest, packets = transfer(parts)
        s.verify(manifest, packets, source)
        with self.assertRaisesRegex(ValueError, "missing"):
            s.verify(manifest, packets[:1], source)
        packets[-1]["entries"][0]["value"] = "changed"
        with self.assertRaisesRegex(ValueError, "bytes"):
            s.verify(manifest, packets, source)

    def test_empty_and_noncanonical(self):
        s.verify(*transfer(list(s.pages([], source))), source)
        a, b = row(1, 100), row(2, 100)
        for parts in ([[a], [b]], [[a, a]], [[b, a]], [[], []], [[a], []]):
            with self.assertRaises(ValueError):
                s.verify(*transfer(parts), source)
        a["selector"]["kind"] = "message_revision"
        with self.assertRaisesRegex(ValueError, "timeline"):
            s.verify(*transfer([[a]]), source)
