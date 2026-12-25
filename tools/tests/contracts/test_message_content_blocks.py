"""Structural contracts at ordinary and nested content boundaries."""

import json
import unittest

from tools.artifact_lint.core import ARTIFACTS, schema_validator


class MessageContentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.block = schema_validator(ARTIFACTS / "schemas/message.schema.json", "#/$defs/content_block")
        cls.fixtures = ARTIFACTS / "fixtures"

    def test_forwarded_and_poll_boundaries(self):
        cases = json.loads((self.fixtures / "message-forwarded-content-fixture.json").read_text("utf-8"))["cases"]
        for case in cases:
            if "content" in case:
                self.assertEqual(self.block.is_valid(case["content"]), case["expected"]["schema_valid"], case["case"])
        forwarded = next(case["content"] for case in cases if case["case"] == "composite_snapshot")
        composite = dict(kind="ak.content.composite", body="card", parts=[forwarded])
        self.block.validate(composite)
        text = dict(kind="ak.content.text", body="x")
        poll = dict(kind="disclosed", max_selection_count=1, question=text, answers=[dict(option_key="a", text=text)])
        block = dict(kind="ak.content.poll", body="vote", poll=poll)
        self.block.validate(block)
        self.assertFalse(self.block.is_valid(dict(block, poll=dict(poll, question=composite))))
        self.assertFalse(self.block.is_valid(dict(block, poll=dict(poll, answers=[dict(option_key="a", text=composite)]))))
        self.block.validate(dict(forwarded, comment=text))
        self.assertFalse(self.block.is_valid(dict(forwarded, comment=dict(text, attachments=[]))))

    def test_media_roles_are_exclusive(self):
        history = json.loads((self.fixtures / "content-history-fixture.json").read_text("utf-8"))
        parts = history["attachment_key_receive"]["parent_plaintext"]["parts"]
        main, preview = (part["attachment"] for part in parts)
        for kind in ("image", "audio", "video", "file"):
            base = dict(kind="ak.content." + kind, body="x")
            self.assertFalse(self.block.is_valid(base))
            mime = "application/pdf" if kind == "file" else kind + "/example"
            plain = dict(base, blob_ref=main["blob_ref"], media_type=mime)
            if kind == "file":
                self.assertFalse(self.block.is_valid(plain))
                base["filename"] = plain["filename"] = "file.pdf"
            encrypted = dict(base, attachment=dict(main, media_type=mime))
            self.block.validate(plain)
            self.block.validate(encrypted)
            for extra in (dict(blob_ref=main["blob_ref"]), dict(media_type=mime), dict(size_bytes=0),
                          dict(mime_type=mime), dict(thumbnail={})):
                self.assertFalse(self.block.is_valid(dict(encrypted, **extra)))
            if kind == "audio":
                self.block.validate(dict(plain, waveform=[0, 100]))
                for sample in (-1, 101, 0.5):
                    self.assertFalse(self.block.is_valid(dict(plain, waveform=[sample])))
            if kind in ("image", "video"):
                thumb = dict(source_blob_ref=main["blob_ref"], width=1, height=1, visibility="realm_bound",
                             derivation_profile="ak.profile.thumbnail.v1", attachment=dict(preview, media_type="image/png"))
                self.block.validate(dict(encrypted, thumbnails=[thumb]))
                self.assertFalse(self.block.is_valid(dict(plain, thumbnails=[thumb])))
                self.assertFalse(self.block.is_valid(dict(encrypted, thumbnails=[dict(thumb, media_type="image/png")])))
