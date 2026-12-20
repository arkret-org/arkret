"""Signed recovery publications must satisfy both Event and self-submit schemas."""
import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.artifact_lint.call_current import verify_producer
from tools.artifact_lint.core import ARTIFACTS, schema_validator
from tools.generators.lib import recovery_commit_kat as kat
from tools.generators.regenerate_crypto_signature_fixture import refresh_jws_input


def validator(name, pointer="#"):
    return schema_validator(ARTIFACTS / "schemas" / (name + ".schema.json"), pointer)


def publication(previous=None):
    device = Ed25519PrivateKey.from_private_bytes(kat.SEED)
    revision = 1 if previous is None else 2
    policy = dict(schema="ak.schema.recovery_policy.v1", policy_id=kat.POLICY,
                  account_id=kat.ACCOUNT, policy_revision=revision,
                  supersedes_id=None if previous is None else previous["policy_id"],
                  trust_domain="ak:trust_domain:single-submit-recovery",
                  issued_at=kat.T, methods=[{"kind": "did_root"}])
    signature = device.sign(b"ak.identity.recovery_policy.signature.v1\n" + kat.jcs(policy))
    policy["signature_proof"] = dict(verification_method=kat.VM, signature_algorithm="Ed25519",
                                     signature=kat.b64u(signature))
    payload = dict(policy_id=kat.POLICY, value=policy)

    def projection(value):
        return dict(policy_revision=value["policy_revision"], policy_digest=kat.digest(value),
                    custody_mode="self_custodial", methods=value["methods"], cooldown_ms=0,
                    not_before=value["issued_at"], expires_at=None)

    if previous:
        root = Ed25519PrivateKey.from_private_bytes(bytes(range(65, 97)))
        cert = dict(account_id=kat.ACCOUNT, device_generation=1,
                    previous_policy_digest=kat.digest(projection(previous)), policy=projection(policy),
                    authority_proof=dict(method="did_root", signer_kids=[kat.METHOD_DID + "#root"],
                                         device_witnesses=[]))
        message = b"ak.endpoint_auth.recovery_policy_cert.v1\n" + kat.jcs(cert)
        cert["authority_proof"]["signatures"] = [kat.b64u(root.sign(message))]
        payload["recovery_policy_certificate"] = cert
    event = kat.signed_event("ak.policy.set", payload)
    authority = Ed25519PrivateKey.from_private_bytes(kat.SERVICE_SEED)
    core = dict(approval_id="019ba000-0000-7000-8000-000000000007", account_id=kat.ACCOUNT,
                session_grant_ref=dict(issuer_id=kat.ACCOUNT["station_id"],
                                       id="ak:session_grant:019ba000-0000-7000-8000-000000000006"),
                device_id=kat.DEVICE, holder_jkt="A" * 43, issued_at=kat.T,
                expires_at="2026-11-14T12:01:00.000Z", verification_method=kat.SERVICE_VM,
                target=dict(realm_id=kat.REALM, event_id=event["event_id"], event_digest=kat.digest(event)))
    signing = refresh_jws_input({"protected_header": {"alg": "Ed25519"}},
                                b"ak.recovery_policy_approval.signature.v1\n" + kat.jcs(core))
    signature = signing.decode().split(".")[0] + ".." + kat.b64u(authority.sign(signing))
    return dict(event=event, recovery_policy_approval=dict(core=core, signature=signature))


class PolicyPublicationTest(unittest.TestCase):
    def test_publication_and_transport(self):
        envelope = validator("event-envelope")
        submit = validator("authority-commit-operations", "#/$defs/self_submit_request_body")
        initial = publication()
        successor = publication(initial["event"]["payload"]["value"])
        key = kat.b64u(Ed25519PrivateKey.from_private_bytes(kat.SEED).public_key().public_bytes_raw())
        for body in (initial, successor):
            event = body["event"]
            verify_producer(event, key)
            envelope.validate(event)
            submit.validate(body)
            self.assertFalse(submit.is_valid({"event": event}))
        cert = successor["event"]["payload"]["recovery_policy_certificate"]
        for field in ("null", "alias", "nested", "cas", "malformed"):
            changed = copy.deepcopy(successor)
            payload = changed["event"]["payload"]
            del payload["recovery_policy_certificate"]
            if field == "null":
                payload["recovery_policy_certificate"] = None
            elif field == "alias":
                payload["policy_cert"] = cert
            elif field == "nested":
                payload["value"]["recovery_policy_certificate"] = cert
            elif field == "cas":
                payload["expected_commit_id"] = None
            else:
                payload["recovery_policy_certificate"] = {}
            self.assertFalse(envelope.is_valid(changed["event"]), field)
            self.assertFalse(submit.is_valid(changed), field)
        del successor["event"]["payload"]["recovery_policy_certificate"]
        with self.assertRaisesRegex(ValueError, "Event ID"):
            verify_producer(successor["event"], key)

    def test_search_interval(self):
        search = validator("query", "#/$defs/search_request_body")
        for interval in ({"not_before": kat.T}, {"expires_at": kat.END},
                         {"not_before": kat.T, "expires_at": kat.END}):
            search.validate(dict(query="abc", time_range=interval))
        for interval in ({}, {"not_before": None}, {"expires_at": 0}, {"start": kat.T}):
            self.assertFalse(search.is_valid(dict(query="abc", time_range=interval)))

    def test_closed_grant_members(self):
        for path, value in (("recurrence", {"frequency": "daily"}),
                            ("condition", {"kind": "always"}),
                            ("required_claims/items", dict(claim_kind="role",
                                                          issuer_id=kat.ACCOUNT["station_id"],
                                                          value_constraints={"role": "manager"}))):
            member = validator("grant-constraint", "#/properties/" + path)
            member.validate(value)
            self.assertFalse(member.is_valid(dict(value, unknown=True)))

    def test_bundle_rejects_missing_identity_and_receipts(self):
        prefix = "#/properties/identity/properties/"
        for pointer in (prefix + "identity", prefix + "registration_receipt",
                        "#/properties/receipt_chains/items"):
            checked = validator("service-identity-bundle", pointer)
            self.assertFalse(checked.is_valid({}))
            self.assertFalse(checked.is_valid({"private_key": "forbidden"}))
