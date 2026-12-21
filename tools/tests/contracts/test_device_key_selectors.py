"""Directory request shape and cross-entry invariants for both wire surfaces."""

from copy import deepcopy
import json
import unittest

from tools.artifact_lint.core import ARTIFACTS, Lint, jsonschema_errors
from tools.generators.lib.reference_json import jcs_bytes


FIXTURE = ARTIFACTS / "fixtures/keypackage-lifecycle-fixture.json"
FIELD = "device_key_selectors"


def accepts(request, destination=None):
    prefix = "peer_" if destination else ""
    ref = f"schemas/keys-operations.schema.json#/$defs/{prefix}keys_query_request_body"
    if jsonschema_errors(Lint(), FIXTURE, ref, request):
        return False
    keys = [jcs_bytes(item["account_id"]) for item in request[FIELD]]
    return keys == sorted(set(keys)) and all(
        not destination or item["account_id"]["station_id"] == destination
        for item in request[FIELD]
    )


class DirectorySelectors(unittest.TestCase):
    def test_request_matrix(self):
        cases = json.loads(FIXTURE.read_text("utf8"))["schema_validation_cases"]
        peer = next(c["instance"] for c in cases if c["name"] == "realm_peer_lookup_valid")
        station = peer[FIELD][0]["account_id"]["station_id"]
        entries = [
            dict(account_id=dict(principal_id=f"ak:did_core:web:p{i:02}.example", station_id=station),
                 device_ids=[f"ak:device:0196419b-0000-7000-8000-{i:012}"])
            for i in range(17)
        ]
        devices = [f"ak:device:0196419b-0000-7000-8000-{i:012}" for i in range(33)]
        for base, target in (({}, None), (peer, station)):
            request = dict(base, device_key_selectors=entries[:2])
            for count in (2, 16):
                self.assertTrue(accepts(dict(request, device_key_selectors=entries[:count]), target))
            self.assertTrue(accepts(dict(request, device_key_selectors=[
                dict(entries[0], device_ids=devices[:32])]), target))
            for bad in ([], entries, entries[0], entries[1::-1], entries[:1] * 2,
                        [entries[0], dict(entries[0], device_ids=devices[1:2])],
                        *([dict(entries[0], device_ids=ids)] for ids in ([], devices, devices[:1] * 2))):
                self.assertFalse(accepts(dict(request, device_key_selectors=bad), target))
            for alias in ("device_keys", "device_key_selector"):
                altered = deepcopy(request)
                altered[alias] = altered[FIELD]
                self.assertFalse(accepts(altered, target))
                del altered[FIELD]
                self.assertFalse(accepts(altered, target))
        self.assertFalse(accepts(peer, "ak:did_core:web:elsewhere.example"))
