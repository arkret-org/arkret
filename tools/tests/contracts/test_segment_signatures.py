"""Exercise projected stream anchors and audit classifications on generated signed chains."""

from hashlib import sha256
import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.generators.lib.content_history import unb64
from tools.generators.regenerate_detached_object_signature_kat import content_addressed_id, jcs, make_signature

ROOT = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
CONTEXT = "ak.stream_commit_signature.v1"


def read(name):
    return json.loads((ROOT / name).read_text(encoding="utf8"))


def chain(template, branch, length, seed):
    rows = []
    for i in range(length):
        core = dict(template, stream_position=i, previous_commit_id=rows[-1]["commit_id"] if i else None)
        if i:
            core["event_id"] = content_addressed_id("event", {"branch": branch, "index": i})
        rows.append(dict(core, commit_id=content_addressed_id("stream_commit", core)))
    rows[-1]["signature"] = make_signature(CONTEXT, rows[-1], "did:webvh:z6mkfixturestationa:station-a.example#assertion-fixture", seed)[0]
    return rows


def audit(left, right, key, *, history=True, authorized=True):
    # Both branches share the same verified stream and original tenure in this fixture.
    for rows in (left, right):
        prev = None
        for position, row in enumerate(rows):
            core = {k: v for k, v in row.items() if k not in ("commit_id", "signature")}
            if position != row["stream_position"] or row["previous_commit_id"] != prev:
                return "insufficient_evidence"
            prev = content_addressed_id("stream_commit", core)
            if prev != row["commit_id"]:
                return "reject"
        if "signature" not in row:
            return "provisional_conflict"
        if not history:
            return "insufficient_evidence"
        if not authorized:
            return "unauthorized_signer_unproven_origin"
        sig = row["signature"]
        envelope = dict(context=CONTEXT, signature_algorithm="Ed25519", created_at=sig["created_at"],
                        verification_method=sig["verification_method"],
                        signed_digest="sha256:" + sha256(jcs(core)).hexdigest())
        try:
            key.verify(unb64(sig["signature"]), CONTEXT.encode() + b"\n" + jcs(envelope))
        except InvalidSignature:
            return "reject"
    for first, second in zip(left, right):
        if first["commit_id"] != second["commit_id"]:
            return "provable_equivocation"
    return "no_conflict"


class SegmentSignatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = read("fixtures/authority-commit-fixture.json")["segment_signatures"]
        cls.kat = read("fixtures/detached-object-signature-kat-fixture.json")["cases"][0]

    def test_segment_coverage(self):
        for case in self.cases["deliveries"]:
            last = {}
            for index, (stream, generation, position) in enumerate(case["segments"]):
                last[stream, generation] = index
            expected = [case["segments"][i] for i in sorted(last.values())]
            self.assertEqual(expected, case["expected_tails"])
            for invalid in self.cases["invalid_tails"].values():
                self.assertNotEqual(invalid, expected)

    def test_anchor_wire(self):
        schema = read("schemas/committed-event-subscribe-frame.schema.json")
        sources = (json.loads(p.read_text(encoding="utf8")) for p in (ROOT / "schemas").glob("*.schema.json"))
        registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in sources)
        validate = Draft202012Validator(schema, registry=registry).is_valid
        tail = {k: self.kat["host_object"][k] for k in schema["$defs"]["anchored_stream_commit"]["required"]}
        for kind in ("checkpoint", "catchup_complete"):
            frame = dict(kind=kind, cursor="ak:cursor:" + "A" * 64, anchored_stream_commits=[tail])
            self.assertTrue(validate(frame))
            for malformed in ([], [tail, tail], [dict(tail, extra=True)], [dict(tail, signature=None)]):
                self.assertFalse(validate(dict(frame, anchored_stream_commits=malformed)))
            self.assertFalse(validate(dict(frame, stream_heads=[])))
            self.assertFalse(validate({"kind": "heartbeat", "anchored_stream_commits": [tail]}))

    def test_independent_audit(self):
        seed = bytes(range(32))
        key = Ed25519PrivateKey.from_private_bytes(seed).public_key()
        for case in self.cases["audit_cases"]:
            name = case["scenario"]
            left = chain(self.kat["unsigned_projection"], "a", 3, seed)
            right = chain(self.kat["unsigned_projection"], "a" if name == "different_heights_same_chain" else "b", 4, seed)
            if name == "missing_predecessor":
                del right[2]
            if name == "invalid_signature":
                right[-1]["signature"]["signature"] = left[-1]["signature"]["signature"]
            if name == "disconnect_before_anchor":
                del left[-1]["signature"]
            self.assertEqual(audit(left, right, key, history=name != "missing_history",
                                   authorized=name != "unauthorized_key"), case["expected"], name)
