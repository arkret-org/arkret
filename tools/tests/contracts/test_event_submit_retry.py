"""Event-submit transport controls, evaluated after independent business authorization."""

import base64
import hashlib
import json
import re
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.artifact_lint.core import ARTIFACTS
from tools.checks.fixture_peer import atomic_retry
from tools.generators.lib.native_proof import Ed25519PublicKey


KEY = "019a0000-0000-7000-8000-00000000000b"
OTHER = "019a0000-0000-7000-8000-00000000000c"
BRANCHES = {
    "self": {"mls": "client_mls_commit_submission", "bootstrap": "ordinary_realm_bootstrap",
             "direct": "direct_conversation_founding"},
    "peer": {"mls": "mls_submission", "direct": "direct_conversation_founding_forward"},
}


def transcript(components, route, key, nonce):
    # This isolates RFC 9421 component binding. No role receives new admission privileges.
    values = {"@method": "POST", "@authority": "target.example", "@target-uri": "https://target.example" + route,
              "source-service-id": "ak:did_core:web:source.example",
              "destination-service-id": "ak:did_core:web:target.example",
              "arkret-managed-device": "device", "arkret-realm-actor-control": "control",
              "content-digest": "sha-256=:" + base64.b64encode(hashlib.sha256(b"{}").digest()).decode() + ":",
              "idempotency-key": key}
    lines = [f'"{name}": {values[name]}' for name in components]
    covered = " ".join(f'"{name}"' for name in components)
    lines.append(f'"@signature-params": ({covered});created=1700000000;expires=1700000010;keyid="test";alg="ed25519";nonce="{nonce}"')
    return "\n".join(lines).encode()


class EventSubmitRetry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        registry = ARTIFACTS / "registry"
        cls.signatures = json.loads((registry / "contract-registry.json").read_text("utf8"))["http_signature_contract_registry"]
        cls.operations = {op["operation_id"]: op for op in json.loads(
            (registry / "operation-registry.json").read_text("utf8"))["operations"]}

    def test_branch_key_matrix(self):
        for surface, branches in BRANCHES.items():
            op = self.operations[f"ak.{surface}.events.command.submit.v1"]
            header, = [p for p in op["http_binding"]["parameters"] if p["name"] == "Idempotency-Key"]
            self.assertFalse(header["required"])
            for kind, wire in branches.items():
                with self.subTest(surface=surface, branch=wire):
                    if kind != "mls" or surface == "peer":
                        self.assertIn(wire, header["description"])
                    for value in (KEY, None, KEY.upper(), KEY.replace("-7", "-4"), KEY.replace("-8", "-c"),
                                  KEY.replace("-", ""), KEY + "," + KEY, KEY + " "):
                        valid = value == KEY
                        if value is not None:
                            self.assertEqual(bool(re.fullmatch(header["schema"]["pattern"], value)), valid)
                        probe = dict(surface=surface, kind=kind, key=value, signed_key=value)
                        self.assertEqual(atomic_retry(probe), "accepted_once" if valid else "rejected_zero_writes")
        for kind in ("bootstrap", "replication", "event"):
            for value in (KEY, None) if kind == "bootstrap" else (KEY,):
                self.assertEqual(atomic_retry(dict(surface="peer", kind=kind, key=value, signed_key=value)),
                                 "rejected_zero_writes")

    def test_conditionally_covered_component(self):
        for scenario in ("applet_managed_device", "realm_actor_direct", "service_to_service"):
            row, = [s for s in self.signatures["scenarios"]
                    if s["scenario_id"] == f"ak.http_signature.scenario.{scenario}.v1"]
            component, = [c for c in row["conditional_covered_components"] if c["component"] == "idempotency-key"]
            self.assertIn("operation or selected branch requires Idempotency-Key or the request carries it",
                          component["condition"])
            surface = "peer" if scenario == "service_to_service" else "self"
            operation = f"ak.{surface}.events.command.submit.v1"
            self.assertIn(operation, row["operations"])
            route = self.operations[operation]["http"].split()[1]
            covered = self.signatures["common_contract"]["covered_components"] + row["additional_covered_components"]
            covered += ["content-digest", component["component"]]
            signer = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(scenario.encode()).digest())
            verifier = Ed25519PublicKey.from_public_bytes(signer.public_key().public_bytes_raw())
            with self.subTest(scenario=scenario):
                for nonce in ("first", "renewed"):
                    required = transcript(covered, route, KEY, nonce)
                    signature = signer.sign(required)
                    verifier.verify(signature, required)
                    with self.assertRaises(InvalidSignature):
                        verifier.verify(signature, transcript(covered, route, OTHER, nonce))
                    with self.assertRaises(InvalidSignature):
                        verifier.verify(signer.sign(transcript(covered[:-1], route, KEY, nonce)), required)
