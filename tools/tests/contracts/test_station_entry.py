"""Station discovery, pre-session holder proof and durable quota examples."""

import json
import unittest
from copy import deepcopy

from tools.artifact_lint.core import ARTIFACTS

EXCHANGE = "ak.gate.station.endpoint_reconfirmation.command.exchange.v1"
REGISTER = "ak.self.endpoint_reconfirmation.command.register.v1"


class UploadLedger:
    """One serialized account or scope ledger. The map is durable across restarts."""

    def __init__(self, ledger, limit=100, slots=2):
        self.ledger, self.limit, self.slots = ledger, limit, slots

    def reserve(self, key, size):
        if key in self.ledger:
            return self.ledger[key] in (("pending", size), ("stored", size))
        if sum(n for _, n in self.ledger.values()) + size > self.limit:
            return False
        if sum(state == "pending" for state, _ in self.ledger.values()) >= self.slots:
            return False
        self.ledger[key] = ("pending", size)
        return True

    def finish(self, key, *, valid=True, retryable=False):
        state, size = self.ledger[key]
        if state != "pending":
            return False
        if valid:
            self.ledger[key] = ("stored", size)
        elif not retryable:
            self.ledger[key] = ("closed", 0)
        return valid

    def reclaim(self, key, hold):
        if not hold and self.ledger[key][0] == "stored":
            self.ledger[key] = ("closed", 0)


class StationEntry(unittest.TestCase):
    def test_exchange_is_owned_by_station(self):
        registry = json.loads((ARTIFACTS / "registry/contract-registry.json").read_text("utf8"))["operation_registry"]
        operations = {row["operation_id"]: row for row in registry["operations"]}
        self.assertEqual(len(operations), len(registry["operations"]))
        path = "/_arkret/gate/station/endpoint-reconfirmations/exchange"
        self.assertEqual([row["http"] for row in operations.values()
                          if row["http"].endswith("/endpoint-reconfirmations/exchange")], ["POST " + path])
        op = operations[EXCHANGE]
        self.assertEqual(op["http"], "POST " + path)
        self.assertEqual(op["idempotency_mechanism"], "idempotency_key")
        self.assertTrue(op["http_binding"]["x-arkret-auth"]["proof_in_body"])
        self.assertEqual(op["http_binding"]["security"], [])
        members = [bundle["operation_bundle_id"] for bundle in registry["operation_bundles"]
                   for member in bundle["members"] if member["operation_id"] == EXCHANGE]
        self.assertEqual(members, ["ak.operation_bundle.station.core_base.v1"])
        for account in ("https://login.example", "https://host.example/auth"):
            station = "https://host.example/chat"
            for name in (EXCHANGE, REGISTER, "ak.gate.account.command.register.v1"):
                route = operations[name]["http"].split()[1]
                base = account if route.startswith("/_arkret/gate/account/") else station
                self.assertTrue((base + route).startswith((account if name.startswith("ak.gate.account.") else station) + "/_arkret/"))
        schema = json.loads((ARTIFACTS / "schemas/endpoint-auth-bundle.schema.json").read_text("utf8"))
        required = schema["$defs"]["endpoint_reconfirmation_exchange_request_body"]["required"]
        self.assertTrue({"holder_signature", "nonce", "issued_at"}.issubset(required))

    def test_reservation_restart_expiry_and_late_patch(self):
        ledger = UploadLedger({})
        self.assertTrue(ledger.reserve("a", 60))
        self.assertTrue(ledger.reserve("a", 60))
        self.assertFalse(ledger.reserve("a", 61))
        self.assertFalse(ledger.reserve("b", 60))
        ledger.finish("a", valid=False, retryable=True)
        ledger = UploadLedger(deepcopy(ledger.ledger))
        self.assertFalse(ledger.reserve("b", 60))
        self.assertTrue(ledger.reserve("empty", 0))
        self.assertFalse(ledger.reserve("c", 1))
        self.assertTrue(ledger.finish("empty"))
        ledger.finish("a", valid=False)
        self.assertFalse(ledger.finish("a"))
        self.assertTrue(ledger.reserve("b", 60))
        self.assertTrue(ledger.finish("b"))
        self.assertFalse(ledger.finish("b", valid=False))
        ledger.reclaim("b", hold=True)
        self.assertFalse(ledger.reserve("c", 60))
        ledger.reclaim("b", hold=False)
        self.assertTrue(ledger.reserve("c", 60))
