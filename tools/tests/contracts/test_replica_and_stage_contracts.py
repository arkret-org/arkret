"""Receipt signature and optional-field contract regressions."""

import base64
import hashlib
import json
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tools.artifact_lint.core import ARTIFACTS, Lint, schema_validator
from tools.artifact_lint.schemas import check_presence_contract


def canonical(value):
    # This vector uses only ASCII strings and safe integers.
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class ReplicaAndStageContracts(unittest.TestCase):
    def test_receipt_rotation_and_digest(self):
        data = json.loads((ARTIFACTS / "fixtures/account-status-issuer-ledger-fixture.json").read_text("utf-8"))
        vector = data["receipt_kat"]
        record = data["ledger"]["records"][2]["record"]
        receipt = vector["accepted"]["receipt"].copy()
        proof = receipt.pop("proof")
        self.assertEqual(receipt["record_digest"], digest(record))
        self.assertEqual(proof["payload_digest"], digest(receipt))
        self.assertEqual(proof["created_at"], receipt["accepted_at"])
        self.assertLess(record["issued_at"], vector["rotation_at"])
        self.assertLess(vector["rotation_at"], receipt["accepted_at"])
        header, empty, signature = proof.pop("jws").split(".")
        self.assertEqual(empty, "")
        binding = dict(proof, context="ak.account_status_replication_receipt_proof.v1")
        self.assertEqual(binding, vector["binding"])
        signed = header.encode() + b"." + base64.urlsafe_b64encode(canonical(binding)).rstrip(b"=")
        Ed25519PublicKey.from_public_bytes(decode(vector["after_public_key"])).verify(decode(signature), signed)
        with self.assertRaises(InvalidSignature):
            Ed25519PublicKey.from_public_bytes(decode(vector["before_public_key"])).verify(decode(signature), signed)

    def test_reference_presence(self):
        lint = Lint()
        path = ARTIFACTS / "schemas/event-payload.schema.json"
        for ref in ("#/$defs/nullable_timestamp", "./time.schema.json#/$defs/nullable_timestamp"):
            check_presence_contract(lint, path, "$", {"type": "object", "properties": {"t": {"$ref": ref}}})
        self.assertEqual(len(lint.errors), 2)

    def test_stage_pair(self):
        for file, name in (("service-operation-dtos", "StrandView"), ("strand", ""), ("current-state", "strand_state_value")):
            path = ARTIFACTS / ("schemas/" + file + ".schema.json")
            schema = json.loads(path.read_text("utf-8"))
            node = schema["$defs"][name] if name else schema
            self.assertEqual(node["dependentRequired"]["stage"], ["stage_changed_at"])
            self.assertEqual(node["dependentRequired"]["stage_changed_at"], ["stage"])
            for member in ("stage", "stage_changed_at"):
                fragment = "#/" + ("$defs/" + name + "/" if name else "") + "properties/" + member
                self.assertFalse(schema_validator(path, fragment).is_valid(None))

    def test_read_models_and_create_example(self):
        text = (ARTIFACTS.parent / "zh/models/strand-and-message.md").read_text("utf-8")

        def example(section):
            return json.loads(text.split(section, 1)[1].split("\n```json", 1)[1].split("\n", 1)[1].split("\n```")[0])

        def validator(name, key=""):
            return schema_validator(ARTIFACTS / ("schemas/" + name + ".schema.json"), "#/$defs/" + key if key else "")

        strand = example("### 3.1")
        payload = example("### 9.4")[0]["payload"]
        validator("event-payload", "strand_create_payload").validate(payload)
        view = dict(realm_id=strand["realm_id"], strand_id=strand["id"], state="active", default_strand=False)
        current = {k: strand[k] for k in ("created_at", "created_by", "tracks")}
        for check, obj in ((validator("strand"), strand), (validator("current-state", "strand_state_value"), current),
                           (validator("service-operation-dtos", "StrandView"), view)):
            for stage in ("absent", "in_progress", None):
                for time in ("absent", strand["stage_changed_at"], None):
                    row = dict(obj, stage=stage, stage_changed_at=time)
                    row = {k: v for k, v in row.items() if v != "absent"}
                    expected = stage is not None and time is not None and (stage == "absent") == (time == "absent")
                    self.assertEqual(check.is_valid(row), expected, row)
        space = dict(realm_id=strand["realm_id"], space_id="ak:space:ATqrupSFYozzL7O90hPaSlvHmLnxxSRiRUZA4RgeuZpD",
                     kind="folder", title="Folder", state="active")
        for key, obj in (("SpaceView", space), ("StrandView", view)):
            check = validator("service-operation-dtos", key)
            check.validate(obj)
            for name in ("state_changed_at", "created_at", "updated_at"):
                self.assertFalse(check.is_valid(dict(obj, **{name: None})))
                check.validate(dict(obj, **{name: strand["created_at"]}))
