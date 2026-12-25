"""The Contact lineage key is named `contact_round_id`, and only that.

An earlier revision called it the "basis". The rename to `contact_round`
reached the wire schemas and `identity/contact-and-direct-conversation.md`, but
left nine sites behind in descriptions and in one registered conformance
vector, two of which named a field -- `basis_id` -- that no schema in the
repository defines. `ak.vector.contact.next_prepare_input.v1` and
`conformance/conformance-vectors.md` section on it both told an implementer to
copy `basis_id` verbatim into the prepare phase, where the closed
`contact_next_prepare_input` has no such member and `additionalProperties` is
false: following the vector produced a request the schema rejects.

Nothing mechanical caught it. A description is prose to every gate, and the
vector registry carries no field names a schema can be diffed against. These
propositions are the check that does not exist otherwise.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

SPEC = ROOT / "spec" / "v1"
ARTIFACTS = SPEC / "artifacts"

CONTACT_KINDS = (
    "ak.contact.requested",
    "ak.contact.accepted",
    "ak.contact.rejected",
    "ak.contact.scope.update",
    "ak.contact.tombstone",
)

LINEAGE_CURSOR_MEMBERS = ["contact_round_digest", "predecessor_event_id", "revision"]


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class ContactRoundVocabularyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = _load(ARTIFACTS / "registry" / "contract-registry.json")
        cls.vectors = _load(ARTIFACTS / "registry" / "vector-registry.json")
        cls.contact_ops = _load(ARTIFACTS / "schemas" / "contact-operations.schema.json")
        cls.payloads = _load(ARTIFACTS / "schemas" / "event-payload.schema.json")
        cls.rows = {
            row["event_kind"]: row
            for row in cls.registry["event_kind_registry"]["event_kinds"]
            if row["event_kind"] in CONTACT_KINDS
        }

    # ---- the retired name ------------------------------------------------

    def test_no_artifact_names_a_basis_id_field(self) -> None:
        """`basis_id` is not a member of any schema, so no text may promise it."""
        offenders = [
            path.relative_to(ROOT).as_posix()
            for path in sorted(SPEC.rglob("*"))
            if path.is_file()
            and path.suffix in {".json", ".md", ".yaml"}
            and "basis_id" in path.read_text(encoding="utf-8")
        ]
        self.assertEqual(offenders, [])

    def test_the_contact_surface_does_not_say_basis(self) -> None:
        """The five kinds and the cursor describe the same thing one way."""
        texts = [row["payload"] for row in self.rows.values()]
        texts.append(self.contact_ops["$defs"]["contact_next_prepare_input"]["description"])
        for name in (
            "contact_requested_payload",
            "contact_accepted_payload",
            "contact_rejected_payload",
            "contact_tombstoned_payload",
        ):
            texts.append(self.payloads["$defs"][name].get("description", ""))
        self.assertEqual([text for text in texts if "basis" in text], [])

    # ---- the live name ---------------------------------------------------

    def test_the_cursor_carries_exactly_the_three_live_names(self) -> None:
        cursor = self.contact_ops["$defs"]["contact_next_prepare_input"]
        self.assertEqual(sorted(cursor["required"]), LINEAGE_CURSOR_MEMBERS)
        self.assertEqual(sorted(cursor["properties"]), LINEAGE_CURSOR_MEMBERS)
        self.assertFalse(cursor["additionalProperties"])

    def test_the_vector_names_the_members_the_schema_defines(self) -> None:
        """The vector tells an implementer to copy these verbatim.

        Verbatim is the whole content of the rule, so a name the vector prints
        that the closed object does not define is not a wording slip: it is an
        instruction to build a rejected request.
        """
        vector = next(
            row
            for row in self.vectors["vectors"]
            if row["vector"] == "ak.vector.contact.next_prepare_input.v1"
        )
        description = vector["description"]
        for member in LINEAGE_CURSOR_MEMBERS:
            self.assertIn(member, description, member)

    def test_the_lineage_key_reaches_the_three_successor_payloads(self) -> None:
        """accepted / scope.update / tombstone carry the key; request does not.

        The asymmetry is load-bearing -- a request precedes the round that is
        derived from it -- and it is the reason the cursor is absent from a
        pending row rather than carrying a placeholder.
        """
        for name in (
            "contact_accepted_payload",
            "contact_scope_update_payload",
            "contact_tombstoned_payload",
        ):
            node = self.payloads["$defs"][name]
            target = self.contact_ops["$defs"][name] if "$ref" in node else node
            self.assertIn("contact_round_digest", target["required"], name)
        self.assertNotIn(
            "contact_round_digest",
            self.payloads["$defs"]["contact_requested_payload"]["properties"],
        )

    # ---- the vocabularies that were deliberately left alone --------------

    def test_the_unrelated_basis_vocabularies_survive(self) -> None:
        """`basis` is a live word elsewhere; this was a rename, not a purge."""
        self.assertIn(
            "direct_conversation_authorization_basis", self.payloads["$defs"]
        )
        self.assertIn("contact_initial_identity", self.contact_ops["$defs"])
        self.assertNotIn("bilateral_continuity_checkpoint_core", self.contact_ops["$defs"])


class ContactRouteResponses(unittest.TestCase):
    """Exercise the closed route branches with full nested wire objects."""

    @classmethod
    def setUpClass(cls):
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource

        schemas = ARTIFACTS / "schemas"
        docs = [_load(path) for path in schemas.glob("*.schema.json")]
        registry = Registry().with_resources(
            (doc["$id"], Resource.from_contents(doc)) for doc in docs if "$id" in doc
        )
        root = _load(schemas / "contact-operations.schema.json")
        cls.validator = Draft202012Validator(root, registry=registry)
        fixtures = ARTIFACTS / "fixtures"
        cls.proof = _load(fixtures / "contact-current-state-fixture.json")["signed_current"]
        cls.digest = "sha256:" + "a" * 64

    def check_branch(self, name, payload, expected):
        definition = self.validator.schema["$defs"][name]
        branches = definition["oneOf"]
        actual = [i for i, branch in enumerate(branches)
                  if self.validator.evolve(schema=branch).is_valid(payload)]
        self.assertEqual(actual, [] if expected is None else [expected], (name, payload))

    def test_contact_route_minimal_and_mixed(self):
        receipt = {"acceptance_receipt_digest": self.digest}
        head = {"head_event_id": self.proof["head_event_id"], "revision": 1}
        failed = {"status": "failed", "reason_code": "contact_round_conflict"}
        for route, fields in (
            ("request", receipt), ("respond", head | receipt), ("reject", receipt),
            ("scope_update", head), ("tombstone", head),
        ):
            name = f"contact_{route}_response_body"
            accepted = {"status": "accepted", **fields}
            self.check_branch(name, accepted, 0)
            self.check_branch(name, failed, 1)
            self.check_branch(name, failed | fields, None)
            self.check_branch(name, accepted | {"reason_code": failed["reason_code"]}, None)
            for payload in [accepted, failed]:
                self.check_branch(name, payload | {"operation_kind": route}, None)
            for key in fields:
                self.check_branch(name, {k: v for k, v in accepted.items() if k != key}, None)
            for key, value in (head | receipt).items():
                if key not in fields:
                    self.check_branch(name, accepted | {key: value}, None)

    def test_contact_route_peer_proof_matrix(self):
        name = "peer_contact_submit_response_body"
        proof = self.proof
        base = {
            "request_digest": self.digest, "issuer_id": proof["issuer_id"],
            "received_at": proof["issued_at"], "signature": proof["signature"],
            "recipient_id": proof["peer"]["account_id"]["station_id"],
        }
        for status in ("accepted", "duplicate", "deferred"):
            mirror = dict(base, signed_event_id=proof["head_event_id"], outcome=status)
            for kind in ("request", "response", "reject", "scope_update", "tombstone"):
                event = dict(operation_kind=kind, status=status, mirror_receipt=mirror)
                required = status != "deferred" and kind in ("scope_update", "tombstone")
                forbidden = status == "deferred" or kind == "reject"
                self.check_branch(name, event, None if required else 0)
                self.check_branch(name, dict(event, current_proof=proof), None if forbidden else 0)
                self.check_branch(name, dict(event, request_kind="current_refresh"), None)
                self.check_branch(name, dict(event, retry_after_ms=0), 0 if status == "deferred" else None)

        fixtures = ARTIFACTS / "fixtures"
        events = _load(fixtures / "event-acceptance-fixture.json")["event_cases"]
        request = next(case["input"] for case in events if case["case_id"] == "contact_requested")
        receipts = _load(fixtures / "contact-round-kat.json")["producer_signer_kat"]["cases"]
        receipt = next(case["signed_object"] for case in receipts if case["name"] == "request_0")
        material = {
            "head_operation": dict(kind="request", signed_event=request, request_receipt=receipt),
            "scope_grants": [], "historical_intervals": [], "current_proof": proof,
        }
        control = dict(base, request_kind="current_refresh")
        refresh = dict(operation_kind="current_refresh", status="accepted", material=material,
                       control_receipt=dict(control, outcome="accepted", control_material_digest=self.digest))
        deferred = dict(operation_kind="control_deferred", status="deferred", request_kind="current_refresh",
                        control_receipt=dict(control, outcome="deferred"))
        self.check_branch(name, refresh, 1)
        self.check_branch(name, deferred, 2)
        for status in ("accepted", "duplicate"):
            for outcome in ("accepted", "duplicate", "deferred"):
                receipt_with_digest = dict(control, outcome=outcome, control_material_digest=self.digest)
                receipt_without_digest = dict(control, outcome=outcome)
                expected_branch = 1 if status == outcome else None
                self.check_branch(
                    name,
                    dict(operation_kind="current_refresh", status=status, material=material,
                         control_receipt=receipt_with_digest),
                    expected_branch,
                )
                self.check_branch(
                    name,
                    dict(operation_kind="current_refresh", status=status, material=material,
                         control_receipt=receipt_without_digest),
                    None,
                )
        self.check_branch(
            name,
            dict(deferred, control_receipt=dict(control, outcome="deferred", control_material_digest=self.digest)),
            None,
        )
        self.check_branch(name, dict(deferred, material=material), None)
        self.check_branch(name, dict(refresh, request_kind="current_refresh"), None)
        for payload in (refresh, deferred):
            self.check_branch(name, dict(payload, current_proof=proof), None)
            self.check_branch(name, dict(payload, mirror_receipt=mirror), None)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
