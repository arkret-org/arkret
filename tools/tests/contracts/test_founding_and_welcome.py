"""Founding, signed Welcome lookup and receiver-side disclosure boundaries."""
import base64
import hashlib
import unittest

from jsonschema import Draft202012Validator

from tools.formal import artifact
from tools.generators.lib.reference_json import jcs_bytes


def fixture(name):
    return artifact(f"fixtures/{name}-fixture.json")


def lookup(row, maximum):
    if row.get("second_signed_commit"):
        return "freeze"
    if row.get("position", 7) < row.get("floor", 0) or not all(
        row.get(key, True) for key in ("full", "signed", "endpoint", "scan", "can_release", "same_session")
    ):
        return "stop"
    if not all(row.get(key, True) for key in ("baseline", "continuous", "roster")):
        position = row.get("position", 7)
        if "before_position" in row:
            if row["before_position"] != (None if position == maximum else position + 1) or row["limit"] != 1:
                return "stop"
        return "scan"
    return "install"


class FoundingAndWelcome(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.defs = artifact("schemas/authority-commit-operations.schema.json")["$defs"]

    def test_direct_founding_transcript(self):
        given = fixture("registered-atomic-units")["given"]["direct_founding"]
        ids = given["event_ids"]
        self.assertEqual(given["positions"], list(range(5)))
        self.assertEqual(len(set(ids)), 5)
        self.assertEqual(ids[3].replace("ak:event:", "ak:strand:"), given["main_strand_id"])

        def commitment(events):
            data = b"ak.direct-conversation.founding-unit.v1\n" + jcs_bytes({"event_ids": events})
            return "sha256:" + hashlib.sha256(data).hexdigest()

        self.assertEqual(commitment(ids), given["founding_unit_digest"])
        for i in range(5):
            self.assertNotEqual(commitment(ids[:i] + ids[i+1:]), given["founding_unit_digest"])
        slots = artifact("registry/contract-registry.json")["realm_bootstrap_registry"]["direct_conversation"]["ordered_slots"]
        kinds = [s["event_kind"] for s in slots]
        self.assertEqual(kinds, ["ak.realm.create", "ak.member.state", "ak.member.state",
                                 "ak.strand.create", "ak.mls.genesis"])
        rules = artifact("registry/operation-registry.json")["direct_conversation_admission_mappings"]["rules"]
        mask = next(rule["masked_actions"] for rule in rules if "masked_actions" in rule)
        self.assertEqual(set(mask["founding"]), set(kinds))
        self.assertEqual(mask["materialization"], ["ak.mls.commit"])
        for rule in fixture("direct-conversation-admission")["rules"]:
            row = rule["positive"]
            if row.get("carrier") == "direct_conversation_founding_unit_submission":
                self.assertEqual(row["ordered_kinds"], kinds)
                self.assertEqual(row["founder_leaves"], 1)

    def test_inline_only_on_final_slot(self):
        bounds = fixture("federation-authority-forward-mls-material")["world"]["direct_founding_material"]
        self.assertEqual(bounds["slot"], 4)
        self.assertFalse(bounds["replicate_inline"])
        self.assertEqual(bounds["max_decoded_bytes"], 65536)
        unit = self.defs["direct_conversation_founding_unit_submission"]
        rows = unit["properties"]["events"]["prefixItems"]
        for row in rows[:4]:
            schema = self.defs[row["$ref"].split("/")[-1]]
            self.assertIn({"not": {"required": ["mls_group_state_material"]}}, schema["allOf"])
        last = self.defs[rows[4]["$ref"].split("/")[-1]]
        self.assertEqual(set(last["required"]), {"event", "mls_group_state_material"})
        material = last["properties"]["mls_group_state_material"]
        for field in ("group_info_base64url", "ratchet_tree_base64url"):
            limit = material["properties"][field]["maxLength"]
            self.assertEqual(bounds["max_encoded_chars"], limit)
            for size in (65536, 65537):
                encoded = base64.urlsafe_b64encode(bytes(size)).rstrip(b"=")
                self.assertEqual(len(encoded) <= limit, size == 65536)
        replica = self.defs["committed_direct_conversation_mls_genesis"]["allOf"][1]
        self.assertIn("mls_group_state_material", replica["properties"]["event_submission"]["not"]["required"])

    def test_signed_lookup(self):
        operations = artifact("registry/operation-registry.json")["operations"]
        get = next(op for op in operations if op["operation_id"] == "ak.self.committed_event.resource.get.v1")
        query = {p["name"] for p in get["http_binding"]["parameters"] if p["in"] == "query"}
        self.assertTrue({"include_payload", "include_authority_signatures"} <= query)
        before = self.defs["stream_scan_request_body"]["properties"]["before_position"]
        validator = Draft202012Validator(before)
        maximum = 2**53 - 1
        self.assertTrue(validator.is_valid(None))
        self.assertFalse(validator.is_valid(maximum + 1))
        for row in fixture("mls-cross-station-welcome-replication")["welcome_lookup"]:
            with self.subTest(row["scenario"]):
                self.assertEqual(lookup(row, maximum), row["expect"])

    def test_join_cut_and_disclosure_precede_grant_diagnostics(self):
        intake = artifact("schemas/realm-join-intake.schema.json")["$defs"]
        for shape in ("public_preview", "self_prepare_response_body"):
            self.assertIn("mls_activated", intake[shape]["required"])
            self.assertEqual(intake[shape]["properties"]["mls_activated"]["type"], "boolean")
        self.assertEqual(set(intake["public_preview"]["required"]), {
            "realm_id", "join_rule", "history_access", "governance_generation", "mls_activated"
        })
        roster = fixture("mls-roster-authority")
        kinds = {row["event"]["kind"] for row in roster["invite_admissions"]}
        kinds.add(roster["signed_member_event"]["kind"])
        self.assertEqual(kinds, {"ak.member.state", "ak.invite.accept", "ak.realm_invite_link.accept"})
        reasons = {row["code"]: row for row in artifact("registry/error-code-registry.json")["reason_codes"]}
        mappings = artifact("registry/operations-error-mapping.json")["operations"]
        for op in ("ak.self.events.command.submit.v1", "ak.peer.events.command.submit.v1"):
            allowed = next(row["operation_specific"] for row in mappings if row["operation_id"] == op)
            for reason in ("mls_join_grant_required", "mls_join_grant_not_applicable"):
                self.assertIn(reason, allowed)
                self.assertEqual(reasons[reason]["problem_code"], "failed_precondition")
                self.assertEqual(reasons[reason]["response_status"], 409)

        def submit(visible, eligible, joined, active, grant):
            if not visible or not eligible:
                return "not_found", 0
            if grant != (active and joined):
                return ("mls_join_grant_not_applicable" if grant else "mls_join_grant_required"), 0
            return "accepted", int(joined)

        for kind in kinds:
            with self.subTest(kind):
                self.assertEqual(submit(True, True, True, True, True), ("accepted", 1))
                self.assertEqual(submit(True, True, True, True, False), ("mls_join_grant_required", 0))
                self.assertEqual(submit(True, True, True, False, True), ("mls_join_grant_not_applicable", 0))
                for grant in (False, True):
                    self.assertEqual(submit(False, True, True, True, grant), ("not_found", 0))
                    self.assertEqual(submit(True, False, True, True, grant), ("not_found", 0))
        self.assertEqual(submit(True, True, False, True, False), ("accepted", 0))
        self.assertEqual(submit(True, True, False, True, True), ("mls_join_grant_not_applicable", 0))

    def test_routing_hints_are_local_to_self(self):
        peer = self.defs["peer_submit_request_body"]["properties"]["event_submission"]["allOf"][0]
        replica = self.defs["committed_event_submission"]["properties"]["event_submission"]
        for carrier in (peer, replica):
            self.assertIn({"not": {"required": ["authority_locator_hints"]}}, carrier["allOf"])
        upload = artifact("schemas/keypackage-operations.schema.json")["$defs"]
        self.assertNotIn("rejections", upload["keypackages_upload_response_body"]["properties"])
        self.assertFalse({"expires_at", "strand_id", "mls_group_id"} &
                         upload["keypackages_upload_request_body"]["properties"].keys())
        revoke_failure = upload["keypackages_revoke_response_body"]["properties"]["failures"]["items"]
        self.assertIn(revoke_failure["$ref"].split("/")[-1], upload)
