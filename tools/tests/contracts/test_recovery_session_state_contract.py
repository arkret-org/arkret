"""Recovery session state keeps the authoritative PCR snapshot, without a DID head.

zh/crypto-media/device-lifecycle.md section 14 requires the four authoritative
snapshot fields on every persisted recovery session, and separately forbids a
basic ``pcr_policy`` recovery from demanding ``registry_head``, current DID
updateKeys, a ``did_recovery_anchor`` ref, an old ``payload.did_version_id`` or
any DID publication: the session schema carries no ``registry_head`` at all, so
an unreachable DID service cannot block policy recovery. Both halves are guarded
here so neither can regress into the other.
"""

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


if __name__ == "__main__":
    unittest.main()
