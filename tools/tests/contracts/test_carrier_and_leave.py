"""Verified projection tests for message carriers and governing Station leaves."""

import json
import unittest
from copy import deepcopy

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.artifact_lint.core import ARTIFACTS, schema_validator
from tools.generators.lib.native_proof import Ed25519PublicKey
from tools.generators.lib.realm_actor_contract import token
from tools.generators.lib.recovery_commit_kat import SERVICE_VM, b64u, digest, jcs, typed, unb64


def fixture(name):
    return json.loads((ARTIFACTS / "fixtures" / f"{name}-fixture.json").read_text(encoding="utf-8"))


def validator(name, fragment=""):
    return schema_validator(ARTIFACTS / "schemas" / f"{name}.schema.json", fragment)


def project(head, carrier, *, floor, eligible=True, disclosed=True, retained=True,
            redacted=False, first_seen=None, proof=True, predecessor=True):
    if not (eligible and disclosed and retained) or redacted or not head:
        return "not_found"
    if carrier["stream"] != head["stream"] or carrier["position"] < floor:
        return "not_found"
    if not (proof and predecessor) or carrier != head:
        return "pending"
    if first_seen is not None and first_seen != carrier["payload"]["creation_context"]:
        return "reject"
    return "present"


class CarrierFloor(unittest.TestCase):
    def test_current_row_and_signed_event(self):
        cases = {c["case_id"]: c["input"] for c in fixture("event-acceptance")["event_cases"]}
        revise = cases["message_revise"]["payload"]
        cipher = cases["message_create"]["payload"]["encrypted_content"]
        row = validator("current-state", "#/$defs/current_message_revision")
        for key, body in (("content", revise["content"]), ("encrypted_content", cipher)):
            for strand in (token("strand", 1), token("strand", 2)):
                context = dict(revise["creation_context"], strand_id=strand)
                payload = dict(
                    message_id=revise["message_id"],
                    expected_commit_id=revise["expected_commit_id"],
                    creation_context=context,
                )
                payload[key] = body
                current = dict(selector=dict(kind="message_revision", message_id=payload["message_id"]),
                               revision=dict(commit_id=token("stream_commit"), stream_position=7),
                               value=payload)
                row.validate(current)
                for field in context:
                    bad = deepcopy(current)
                    del bad["value"]["creation_context"][field]
                    self.assertFalse(row.is_valid(bad))
                head = dict(stream="realm", position=7, event_id=token("event", 2),
                            commit_id=current["revision"]["commit_id"], payload=payload)
                self.assertEqual(project(head, head, floor=7), "present")
                self.assertEqual(project(head, head, floor=7, first_seen=context), "present")
                for field, value in (("strand_id", token("strand", 3)), ("created_by", {}),
                                     ("created_at", "2026-11-09T00:00:00.000Z")):
                    forged = dict(context, **{field: value})
                    self.assertEqual(project(head, head, floor=7, first_seen=forged), "reject")
                for gate in ("predecessor", "proof"):
                    self.assertEqual(project(head, head, floor=7, **{gate: False}), "pending")
                for gate in ("eligible", "disclosed", "retained", "redacted"):
                    self.assertEqual(project(head, head, floor=7, **{gate: gate == "redacted"}),
                                     "not_found")
                for field in ("event_id", "commit_id"):
                    self.assertEqual(project(head, dict(head, **{field: "other"}), floor=7), "pending")
                self.assertEqual(project(head, dict(head, stream="other"), floor=7), "not_found")
                self.assertEqual(project(head, head, floor=8), "not_found")
                creation = dict(head, position=2, event_id=token("event", 1))
                self.assertEqual(project(creation, creation, floor=7), "not_found")
                self.assertEqual(project(head, creation, floor=7), "not_found")
                self.assertEqual(project(creation, creation, floor=1), "present")
                self.assertEqual(project(head, creation, floor=1), "pending")

    def test_reaction_page_precedes_authorized_carrier(self):
        page = {"original_tag": 3}
        floor = 7
        carrier = dict(stream="realm", position=7)
        downloaded = set()

        def visible(**gates):
            if 7 in downloaded and project(carrier, carrier, floor=floor, **gates) == "present":
                return set(page)
            return set()

        self.assertFalse(visible())
        downloaded.add(7)
        self.assertEqual(visible(), {"original_tag"})
        self.assertNotIn(page["original_tag"], downloaded)
        self.assertFalse(visible(redacted=True))
        self.assertFalse(visible(eligible=False))
        del page["original_tag"]
        self.assertFalse(visible())


class GovernorLeave(unittest.TestCase):
    def test_native_signer_at_original_cut(self):
        row = next(r for r in fixture("call-current")["original_rows"]
                   if r["event"]["payload"].get("roster_delta", {}).get("operation") == "leave")
        body = {k: v for k, v in row["event"].items() if k not in ("event_id", "producer_proof")}
        governor = dict(kind="service", service_id="ak:did_core:web:station.example")
        body["actor_id"] = governor
        event_id = typed("event", body)
        signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        public = b64u(signer.public_key().public_bytes_raw())
        key = dict(public_key_base64url=public, governance_generation="1")
        accepted = row["commit"]["committed_at"]
        fact = dict(kind="call_service", event_id=event_id, actor=governor,
                    verification_method=SERVICE_VM, key=key, accepted_at=accepted)
        check = validator("authority-commit-operations", "#/$defs/call_service_historical_signer_fact")
        check.validate(fact)
        transcript = dict(context="ak.event_proof.v1", event_digest=digest(body),
                          actor_id=governor, verification_method=SERVICE_VM, created_at=body["created_at"])
        signature = signer.sign(b"ak.event_proof.v1\n" + jcs(transcript))
        proof = dict(verification_method=SERVICE_VM, created_at=body["created_at"],
                     signature=b64u(signature))
        validator("event-envelope").validate(dict(body, event_id=event_id, producer_proof=proof))

        def install(candidate, *, station=governor, generation="1", at=accepted, raw=signature,
                    expected=digest(fact), event=body):
            if not candidate or not check.is_valid(candidate) or digest(candidate) != expected:
                return False
            source = candidate["key"]
            if (candidate["actor"] != station or candidate["accepted_at"] != at or
                    source.get("governance_generation") != generation or "media_assignment_ref" in source or
                    candidate["verification_method"] != SERVICE_VM or source["public_key_base64url"] != public or
                    candidate["event_id"] != typed("event", event) or event["actor_id"] != station or
                    set(event["payload"]) != {"call_id", "roster_delta"}):
                return False
            try:
                Ed25519PublicKey.from_public_bytes(unb64(public)).verify(raw, b"ak.event_proof.v1\n" + jcs(transcript))
            except InvalidSignature:
                return False
            return True

        self.assertTrue(install(fact))
        self.assertFalse(install(None))
        for changes in (dict(station=dict(kind="service", service_id="ak:did_core:web:source.example")),
                        dict(generation="2"), dict(at="2026-09-21T00:00:00.000Z"),
                        dict(expected=digest(key)), dict(raw=bytes(64))):
            self.assertFalse(install(fact, **changes))
        assignment = dict(event_id=token("event"), commit_id=token("stream_commit"),
                          stream_ref=body["scope_ref"], stream_position=2)
        for patch in (dict(media_assignment_ref=assignment), dict(public_key_base64url=b64u(bytes(32)))):
            forged = dict(fact, key=dict(key, **patch))
            check.validate(forged)
            self.assertFalse(install(forged, expected=digest(forged)))
        modified = dict(body, payload=dict(body["payload"], recording={}))
        mixed = dict(fact, event_id=typed("event", modified))
        self.assertFalse(install(mixed, expected=digest(mixed), event=modified))
