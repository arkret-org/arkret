"""Recovery session state keeps the authoritative PCR snapshot, without a DID head.

zh/crypto-media/device-lifecycle.md section 14 requires the four authoritative
snapshot fields on every persisted recovery session, and separately forbids a
basic ``pcr_policy`` recovery from demanding ``registry_head``, current DID
updateKeys, a ``did_recovery_anchor`` ref, an old ``payload.did_version_id`` or
any DID publication: the session schema carries no ``registry_head`` at all, so
an unreachable DID service cannot block policy recovery. Both halves are guarded
here so neither can regress into the other.
"""

import base64
import hashlib
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SCHEMA = ROOT / "spec/v1/artifacts/schemas/recovery-session.schema.json"
FORBIDDEN_DID_PUBLICATION_FIELDS = {
    "registry_head",
    "did_recovery_anchor",
    "did_version_id",
    "update_keys",
}


class RecoverySessionStateContractTest(unittest.TestCase):
    def setUp(self) -> None:
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        self.state = schema["$defs"]["recovery_session_state"]

    def test_recovery_status_must_disclose_original_and_omit_inactive_cut(self) -> None:
        from tools.artifact_lint.call_current import ARTIFACTS, schema_validator

        validator = schema_validator(ARTIFACTS / "schemas/recovery-policy.schema.json",
                                     "#/$defs/recovery_policy_status_view")
        cases = json.loads((ARTIFACTS / "fixtures/key-backup-fixture.json").read_text("utf-8"))
        view = next(case["instance"] for case in cases["schema_validation_cases"]
                    if case["case_id"] == "recovery_status_evidence_anchor")
        validator.validate(view)
        del view["active_policy"]["policy"]
        self.assertFalse(validator.is_valid(view))
        validator.validate({"active_policy": None})
        for name in ("evaluated_at", "authority_stream_head", "current_endpoint_auth_bundle",
                     "policy_signer_capability_path"):
            self.assertFalse(validator.is_valid({"active_policy": None, name: view[name]}))

    def test_authoritative_pcr_snapshot_fields_are_required_and_non_nullable(self) -> None:
        required = set(self.state["required"])
        snapshot_fields = {
            "current_device_generation",
            "realm_stream_head",
        }
        self.assertLessEqual(snapshot_fields, required)
        for field in sorted(snapshot_fields):
            self.assertNotIn(
                "null", json.dumps(self.state["properties"][field], ensure_ascii=False), field
            )

    def test_state_carries_no_did_publication_field(self) -> None:
        present = FORBIDDEN_DID_PUBLICATION_FIELDS & set(self.state["properties"])
        self.assertEqual(present, set())
        self.assertEqual(FORBIDDEN_DID_PUBLICATION_FIELDS & set(self.state["required"]), set())


    def test_pairing_signatures_are_single_canonical_ed25519_carriers(self):
        from jsonschema import Draft202012Validator
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.exceptions import InvalidSignature
        from tools.generators.lib.content_history import b64, unb64

        def definitions(name):
            path = SCHEMA.with_name(name + ".schema.json")
            return json.loads(path.read_text(encoding="utf-8"))["$defs"]

        profile = Draft202012Validator(definitions("string-profiles")["ed25519_signature"])
        for schema, name in [("device-pairing", "device_pairing_target_proof"),
                             ("event-payload", "device_authorize_payload"),
                             ("current-state", "device_authorization_value")]:
            field = definitions(schema)[name]["properties"]["device_signature"]
            self.assertEqual(field["$ref"], "./string-profiles.schema.json#/$defs/ed25519_signature")
        key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        message = b"ak.device_authorize_accepted_device_possession_proof.v1\n{}"
        signature = b64(key.sign(message))
        profile.validate(signature)
        for invalid in [signature + "=", signature[:-1], signature[:-1] + "B",
                        {"alg": "ed25519", "signature": signature}]:
            self.assertFalse(profile.is_valid(invalid))
        with self.assertRaises(InvalidSignature):
            Ed25519PrivateKey.from_private_bytes(bytes(32)).public_key().verify(
                unb64(signature), message)

    def test_inline_transcript_digest_and_retry_precedence(self):
        from hashlib import sha256
        from tools.generators.lib.transcript import canonical
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        definitions = json.loads(SCHEMA.read_text(encoding="utf-8"))["$defs"]
        transcript = definitions["inline_recovery_transcript"]
        self.assertEqual(set(transcript["required"]), set(transcript["properties"]))
        self.assertEqual(set(transcript["required"]) - {"possession"},
                         set(definitions["inline_recovery_proof"]["required"]) - {"signature"})
        self.assertEqual(transcript["properties"]["possession"]["required"],
                         ["expected_recovery_policy_ref"])
        for kind in ("did_root", "recovery_unlock", "trusted_recovery_service"):
            key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
            body = {"kind": kind, "possession": {"request_id": "request"},
                    "client_nonce": "A" * 43}
            canonical_body = canonical(body)
            signing = b"ak.identity.inline_recovery_proof.v1\n" + canonical_body
            key.public_key().verify(key.sign(signing), signing)
            summary = {"kind": kind, "proof_digest": "sha256:" + sha256(canonical_body).hexdigest()}
            self.assertNotEqual(summary["proof_digest"], "sha256:" + sha256(signing).hexdigest())
            outcomes, spent = {}, set()

            def create(request_id, digest, live=True):
                if not live:
                    return 401
                if request_id in outcomes:
                    original, response = outcomes[request_id]
                    return response if digest == original else 409
                if body["client_nonce"] in spent:
                    return 409
                response = (201, {"state": "verified", "proof_summary": summary,
                                  "challenge": "server-issued", "recovery_session_id": "session"})
                outcomes[request_id] = digest, response
                spent.add(body["client_nonce"])
                return response

            original = create("request", canonical_body)
            self.assertEqual(original[0], 201)
            self.assertEqual(create("request", canonical_body), original)
            self.assertEqual(create("request", canonical_body, live=False), 401)
            self.assertEqual(create("request", b"other"), 409)
            self.assertEqual(create("other", canonical_body), 409)
            self.assertEqual(len(spent), 1)

    def test_attempt_identity_and_replay(self):
        registry = SCHEMA.parents[1] / "registry/operation-registry.json"
        operations = json.loads(registry.read_text(encoding="utf-8"))["operations"]
        submit, = (op for op in operations if
                   op["operation_id"] == "ak.self.recovery_session.proof.command.submit.v1")
        self.assertEqual(submit["idempotency_mechanism"], "canonical_hash")
        self.assertEqual(submit["canonical_hash_input"], "full_body")
        self.assertTrue(submit["retry_safe"])
        self.assertEqual(submit["uncertain_outcome"], {
            "strategy": "replay_same_operation",
            "operation_id": submit["operation_id"],
            "requires_same_request_identity_and_canonical_intent": True,
        })
        self.assertEqual(submit["http_binding"]["x-arkret-session-grant-kind"], "recovery_session")
        self.assertEqual(submit["http_binding"]["security"], [{"SessionGrantAuth": [], "DpopProof": []}])

    def test_proof_attempt_vectors(self):
        from tools.generators.lib.recovery_commit_kat import digest

        fixture = SCHEMA.parents[1] / "fixtures/recovery-transcript-fixture.json"
        cases = json.loads(fixture.read_text(encoding="utf-8"))["cases"]
        proofs = {row["kind"]: row["source_proof"] for row in cases}
        self.assertEqual(len(proofs), 4)
        valid = {"proof": proofs["did_root"]}
        wrong = {"proof": {**valid["proof"], "challenge": "C" * 42 + "A"}}
        other = {"proof": {**valid["proof"], "challenge": "B" * 42 + "A"}}
        self.assertEqual(len({digest(body) for body in (valid, wrong, other)}), 3)
        self.assertEqual(digest(valid), digest({"proof": dict(reversed(list(valid["proof"].items())))}))

        # A local limit of two keeps both terminal paths in the compact model.
        for initial, attempts in (
            ("pending", [(wrong, "mismatch"), (wrong, "mismatch"), (valid, 200),
                         (valid, 200), (wrong, "mismatch"), (other, 409)]),
            ("pending", [(wrong, "mismatch"), (other, "mismatch"), (other, "mismatch"), (valid, 409)]),
            ("verified", [(valid, 409)]),  # inline create has no asynchronous attempt
        ):
            with self.subTest(initial=initial):
                state = initial
                outcomes = {}

                def submit(body, *, live=True, jkt="jkt"):
                    nonlocal state
                    if not live or jkt != "jkt":
                        return 401
                    key = ("session", "grant", jkt, digest(body))
                    if key in outcomes:
                        return outcomes[key]
                    if state != "pending":
                        return 409
                    if body["proof"]["challenge"] == valid["proof"]["challenge"]:
                        state = "verified"
                        outcomes[key] = 200
                    else:
                        outcomes[key] = "mismatch"
                        if len(outcomes) == 2:
                            state = "rejected"
                    return outcomes[key]

                for body, expected in attempts:
                    self.assertEqual(submit(body), expected)
                    self.assertEqual(submit(body, live=False), 401)
                    self.assertEqual(submit(body, jkt="other"), 401)
                if initial == "pending" and state == "verified":
                    state = "completed"
                    self.assertEqual(submit(valid), 200)
                    self.assertEqual(submit(other), 409)


    def test_recovery_checkpoint_requires_closed_realm_stream_head(self) -> None:
        from tools.artifact_lint.fixtures import ARTIFACTS, Lint, check_json_instance_against_schema
        head = {
            "stream_ref": {"kind": "realm", "realm_id": "ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD"},
            "stream_position": 7,
            "commit_id": "ak:stream_commit:" + base64.urlsafe_b64encode(bytes([1]) + bytes([3]) * 32).decode(),
        }
        def errors(value):
            lint = Lint()
            check_json_instance_against_schema(lint, ARTIFACTS / "schemas/recovery-policy.schema.json",
                "checkpoint", "schemas/recovery-policy.schema.json#/$defs/authority_stream_head", value)
            return lint.errors

        self.assertFalse(errors(head))
        for bad in [{}, {"event_ids": []}, dict(head, observed_at="2026-10-01T00:00:00.000Z"),
                    dict(head, stream_ref=dict(head["stream_ref"], kind="realm_control")),
                    *[{k: v for k, v in head.items() if k != field} for field in head]]:
            self.assertTrue(errors(bad), bad)

    def test_publication_snapshot_agrees_with_sdk_vectors(self) -> None:
        # This fixture contains only ASCII strings and small integers, so
        # compact sorted JSON equals its RFC 8785 canonical encoding.
        scope = {"kind": "realm", "realm_id": "ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD"}
        basis = "ak:stream_commit:" + base64.urlsafe_b64encode(bytes([1]) + bytes([3]) * 32).decode()
        did = "did:webvh:z6mkfixture:alice.example#"
        actions = ["ak.device.reanchor"]

        def digest(methods):
            rules = []
            for kind, methods_for_kind in sorted(methods.items()):
                quorum = kind == "device_quorum"
                rules.append({
                    "rule_id": kind,
                    "issuer_role": "accepted_device" if quorum else "identity_recovery",
                    "allowed_actions": actions,
                    "issuers": [{"verification_method": key} for key in sorted(set(methods_for_kind))],
                    "min_signature_count": 2 if quorum else 1,
                })
            context = {
                "authority_commit_id": basis,
                "scope_ref": scope,
                "allowed_actions": actions,
                "authority_set_policy": {
                    "schema": "ak.schema.authority_set_policy.v1",
                    "authority_set_id": "ak.authority_set.recovery.identity_reanchor.v1",
                    "policy_kind": "principal_control",
                    "scope_ref": scope,
                    "source_commit_id": basis,
                    "authorization_rules": rules,
                },
            }
            encoded = json.dumps(context, sort_keys=True, separators=(",", ":")).encode()
            return hashlib.sha256(encoded).hexdigest()

        methods = {"recovery_unlock": [did + "recovery-key-1"]}
        self.assertEqual(digest(methods), "1771dadf5e8cb3164a8491407957a186583f7be61060f27b0e6ca13e7a655782")
        methods.update({
            "trusted_recovery_service": ["did:web:b.example#recovery", "did:web:a.example#recovery"],
            "did_root": [did + "root"],
            "device_quorum": [did + "ak:device:0198ff00-0000-7000-8000-00000000000" + n for n in "ba"],
        })
        self.assertEqual(digest(methods), "801ae609bce3b548943c24afcec45272f3b6f76d99f1cfa1c548fa0a34eec8d5")


if __name__ == "__main__":
    unittest.main()
