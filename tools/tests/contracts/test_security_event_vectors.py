"""Signature and state gates under a pinned, already authorized producer key."""
import hashlib
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.checks.event_authority import authorize, snapshots
from tools.tests.contracts.authority_mutations import mutations
from tools.checks.check_event_kind_vector_gaps import collect_event_evidence
from tools.generators.lib.content_history import b64, unb64
from tools.generators.lib.transcript import pointer, canonical
from tools.tests.contracts.test_transcript_descriptors import ART, document


def verify_event(event, public):
    body = {k: v for k, v in event.items() if k not in ("event_id", "producer_proof", "unsigned")}
    digest = hashlib.sha256(canonical(body)).digest()
    identity = "ak:event:" + b64(b"\x01" + digest)
    if identity != event["event_id"]:
        raise ValueError("identity")
    proof = event["producer_proof"]
    header, detached, signature = proof["jws"].split(".")
    if detached or unb64(header) != b'{"alg":"Ed25519"}':
        raise ValueError("protected header")
    binding = {"context": "ak.event_proof.v1", "actor_id": event["actor_id"],
               "event_digest": "sha256:" + digest.hex(), "created_at": proof["created_at"],
               "verification_method": proof["verification_method"]}
    public.verify(unb64(signature), (header + "." + b64(canonical(binding))).encode())
    return identity


def apply(event, public, position, accepted, cut=None):
    identity = verify_event(event, public)
    if identity in accepted:
        return position
    branch = {"ak.device.push_route": "actor_private_event", "ak.device.authorize": "self_authored_proof",
              "ak.device.reanchor": "pcr_recovery", "ak.mls.commit": "capability_gated"}[event["kind"]]
    authorize(event, public.public_bytes_raw().hex(), branch, snapshots()[event["kind"]] if cut is None else cut)
    payload = event["payload"]
    if event["kind"] == "ak.mls.commit":
        before, after = int(payload["previous_epoch"]), int(payload["next_epoch"])
        for field in ("base_group_state_event_id", "previous_epoch", "next_epoch"):
            if payload[field] != payload["governance_binding"][field]:
                raise ValueError("MLS binding")
    elif event["kind"] == "ak.device.authorize":
        before, after = 0, payload["authorized_device_generation"]
        if payload["authorization_binding_kind"] != "registration_anchor":
            raise ValueError("registration anchor required")
    elif event["kind"] == "ak.device.reanchor":
        before, after = payload["previous_device_generation"], payload["new_device_generation"]
    elif event["kind"] == "ak.device.push_route":
        before = payload["expected_server_revision"]
        after = before + 1
        if payload["account_id"] != event["actor_id"]["account_id"] or not payload["revoked"]:
            raise ValueError("wrong owner or missing tombstone")
    else:
        raise ValueError("unregistered event")
    if before != position or after != position + 1:
        raise ValueError("stale predecessor")
    accepted.add(identity)
    return after


class SecurityEventVectors(unittest.TestCase):
    def test_four_roots(self):
        schemas = [document(path) for path in (ART / "schemas").glob("*.json")]
        registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
        validator = Draft202012Validator(document("schemas/event-envelope.schema.json"), registry=registry)
        cases = document("fixtures/crypto-signature-fixture.json")["event_cases"]
        coverage = collect_event_evidence(ART)
        self.assertEqual({c["event_kind"] for c in cases}, {
            "ak.device.authorize", "ak.device.reanchor", "ak.device.push_route", "ak.mls.commit"})
        for row in cases:
            kind = row["event_kind"]
            with self.subTest(kind=kind):
                self.assertEqual(coverage[kind]["tiers"], {
                    "shape_only", "cryptographic_proof", "admission_and_state"})
                source, path = row["source"].split("#")
                obj = pointer(document(source), path)
                actor = obj.get("actor_id") or {"kind": "account", "account_id": obj["account_id"]}
                proof = {"verification_method": row["verification_method"],
                         "created_at": row["created_at"], "jws": row["expected_signature"]}
                event = dict(actor_id=actor, kind=kind, scope_ref=row["scope_ref"],
                             created_at=row["created_at"], payload=obj.get("payload", obj),
                             event_id=row["expected_event_id"], producer_proof=proof)
                validator.validate(event)
                public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(row["public_key_hex"]))
                accepted = set()
                before, after = row["prestate"], row["expected_state"]
                self.assertEqual(row["expected_effects"], [
                    "advance", "exact_retry", "reject_stale", "reject_bad_proof"])
                for mutation, altered in mutations(event, snapshots()[kind]):
                    with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                        apply(event, public, before, accepted, altered)
                    self.assertFalse(accepted)
                with self.assertRaisesRegex(ValueError, "stale predecessor"):
                    apply(event, public, after, accepted)
                head, sig = proof["jws"].split("..")
                raw = unb64(sig)
                bad = dict(proof, jws=head + ".." + b64(bytes([raw[0] ^ 1]) + raw[1:]))
                with self.assertRaises(InvalidSignature):
                    apply(dict(event, producer_proof=bad), public, before, accepted)
                self.assertFalse(accepted)
                self.assertEqual(apply(event, public, before, accepted), after)
                self.assertEqual(apply(event, public, after, accepted), after)
                self.assertEqual(accepted, {event["event_id"]})
