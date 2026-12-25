"""Independent locator transcripts and authenticated self-query slot vectors."""
import base64
import hashlib
import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ART = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def canonical(value):
    # The vectors contain only ASCII keys, strings, integers and booleans.
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class InviteAndSigner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = [read(p) for p in (ART / "schemas").glob("*.schema.json")]
        cls.registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)
        cls.loc = read(ART / "fixtures/invite-new-source-quota-fixture.json")["locator_delivery"]
        cls.batch = read(ART / "fixtures/signer-key-historical-coordinate-fixture.json")

    def schema(self, name, part):
        return Draft202012Validator(
            {"$ref": f"https://arkret.org/v1/schemas/{name}.schema.json#/$defs/{part}"},
            registry=self.registry)

    def test_original_and_peer_projection(self):
        station = Ed25519PublicKey.from_public_bytes(decode(self.loc["station_public_key"]))
        peer = self.schema("invite-delivery-request", "introduction_evidence")
        own = self.schema("invite-delivery-request", "self_invite_dispatch_request_body")
        a, b = self.loc["same_account"]
        self.assertEqual(a["original"]["account_id"], b["original"]["account_id"])
        self.assertNotEqual(a["introduction_evidence_digest"], b["introduction_evidence_digest"])
        for case in (a, b):
            body = case["original"].copy()
            proof = body.pop("proofs")[0]["proof"].copy()
            signature = decode(proof.pop("signature"))
            self.assertEqual(proof["payload_digest"], digest(body))
            binding = dict(context="ak.principal_locator_proof.v1", account_id=body["account_id"], **proof)
            self.assertEqual(binding, case["transcript"])
            station.verify(signature, canonical(binding))
            with self.assertRaises(InvalidSignature):
                station.verify(signature, canonical(body))
            evidence = dict(kind="locator_ref", principal_locator_digest=digest(case["original"]))
            self.assertEqual(evidence, case["delivery"])
            self.assertNotEqual(evidence["principal_locator_digest"], body["locator_ref_digest"])
            self.assertNotEqual(digest(body), evidence["principal_locator_digest"])
            self.assertEqual(digest(evidence), case["introduction_evidence_digest"])
            source = dict(kind="locator_ref", principal_locator=case["original"])
            retry = dict(schema="ak.schema.invite_delivery_request.v1",
                         invite_address=dict(account_id=body["account_id"]),
                         introduction_evidence=source, invite_id="ak:invite:AQ" + "A" * 42)
            own.validate(retry)
            peer.validate(evidence)
            for bad in (source, dict(kind="locator_ref"), dict(evidence, **{"principal_locator": case["original"]}),
                        dict(evidence, locator_ref_digest=body["locator_ref_digest"])):
                self.assertFalse(peer.is_valid(bad))
            self.assertFalse(own.is_valid(dict(retry, introduction_evidence=evidence)))
            self.assertFalse(own.is_valid(dict(retry, service_resolution=body["service_resolution"])))

    def test_token_floor(self):
        resolve = self.schema("principal-locator", "principal_locator_resolve_request_body")
        self.assertFalse(resolve.is_valid(dict(locator_token="a" * 31)))
        resolve.validate(dict(locator_token="a" * 32))

    def test_manageable_locator_pages(self):
        fixture = read(ART / "fixtures/invite-locator-list-fixture.json")
        validator = self.schema("principal-locator", "invite_locator_list_response_body")
        for case in fixture["schema_validation_cases"]:
            self.assertEqual(case["expect_valid"], validator.is_valid(case["instance"]), case["case_id"])
        sample = fixture["schema_validation_cases"][0]["instance"]["locators"][0]
        rows = [dict(sample, locator_id=sample["locator_id"][:-3] + f"{i:03x}") for i in range(65)]
        validator.validate(dict(locators=rows[:64], has_more=True, next_cursor="ak:cursor:QQ"))
        self.assertFalse(validator.is_valid(dict(locators=rows, has_more=False)))

    def test_locator_continuation_rechecks_current_eligibility(self):
        fixture = read(ART / "fixtures/invite-locator-list-fixture.json")
        owner = ("alice", "home")
        # Two equal deadlines, a later deadline, an expired row and two foreign accounts.
        rows = [(10, "a", owner), (10, "b", owner), (11, "c", owner),
                (9, "d", owner), (11, "e", ("alice", "other")), (11, "f", ("bob", "home"))]
        for case in fixture["continuation_cases"]:
            boundary = (10, case["after"])
            visible = [(expiry, key) for expiry, key, account in rows
                       if account == owner and expiry > 9 and (expiry, key) > boundary
                       and key not in case["revoked"] and key not in case["bound"]]
            self.assertEqual(case["expected"], [key for _, key in sorted(visible)], case["case_id"])

    def test_rotation(self):
        issue = self.schema("principal-locator", "invite_locator_issue_request_body")
        issue.validate({})
        self.assertFalse(issue.is_valid(dict(display_hint=None)))
        issue.validate(dict(replaces_locator_id="ak:invite_locator:01964137-0000-7000-8000-000000000001",
                            display_hint=None))

    def test_one_time_durable_binding(self):
        for trace in self.loc["single_use_traces"]:
            issued = revoked = denied = False
            owner = None
            writes = quota = 0
            for step in trace["steps"]:
                if step == "resolve":
                    self.assertFalse(issued or revoked)
                    issued = True
                elif step == "revoke":
                    revoked = True
                elif step.startswith("bind_"):
                    if issued and not revoked and owner is None:
                        owner = step[-1]
                elif step == "policy_deny":
                    denied = True
                elif step.startswith("commit_"):
                    if owner == step[-1] and not denied and not writes:
                        quota += 1
                        writes += 1
                else:
                    self.assertIn(step, {"sign_failure", "resolve_loser", "token_digest_as_D",
                                        "wrong_station", "no_route", "cold_verified_route",
                                        "crash", "retry_A", "stale_proxy", "expired_proxy",
                                        "lost_receipt", "reconcile_A", "new_nonce_A", "new_key_A"})
            self.assertEqual((writes, quota), (trace["writes"], trace["quota"]), trace)

    def test_authenticated_slots(self):
        v = self.batch["self_query_correlation"]
        request, response = v["request"], v["response"]
        self.schema("signer-key-operations", "query_request_body").validate(request)
        check = self.schema("signer-key-operations", "query_response_body")
        check.validate(response)
        results = response["resolutions"]
        selectors = request["queries"]
        self.assertNotEqual(results[0], results[2])
        self.assertEqual(results[1], results[3])
        self.assertNotEqual(selectors[1], selectors[3])
        for case in v["permutations"]:
            slots = [results[i] for i in case["order"]]
            check.validate(dict(response, resolutions=slots))
            # Independently frozen prior endpoint facts, never supplied by a response.
            matches = len(slots) == len(selectors)
            for index, row in enumerate(slots[:len(selectors)]):
                if row["status"] == "resolved":
                    device = int(selectors[index]["device_id"][-1])
                    matches &= row["endpoint_bundle_ref"] == "ak:endpoint_bundle:" + base64.urlsafe_b64encode(b"\x01" + bytes.fromhex(str(device)*64)).rstrip(b"=").decode("ascii")
            self.assertEqual(matches, case["accept"])
        for i in range(len(results)):
            slots = results.copy()
            slots[i] = dict(results[i], selector=selectors[i])
            self.assertFalse(check.is_valid(dict(response, resolutions=slots)))
