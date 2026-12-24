"""Validate HPKE transcript separation using the published envelope bytes."""

import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidTag

from tools.generators.lib.content_history import hpke_open, hpke_seal, jcs, unb64

ROOT = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def read(name):
    return json.loads((ROOT / name).read_text(encoding="utf8"))


def backup_kind(envelope):
    if (envelope["actor_id"]["kind"] == "account" and "device_id" in envelope["signature_proof"]
            and any(item["item_kind"] == "content_epoch_root" for item in envelope["contents"])):
        return "content_epoch_root_deposit"
    return "secret_storage"


def backup_aad(envelope):
    value = {"schema": "ak.schema.key_backup.v1", "backup_kind": backup_kind(envelope), **{name: envelope[name] for name in ("actor_id", "backup_version", "created_at")}}
    value.update(device_id=envelope.get("device_id"),
        item_kinds=sorted({item["item_kind"] for item in envelope["contents"]}, key=lambda x: x.encode()),
        recipient_kind=envelope["encryption"]["recipient_kind"])
    if "recipient_key_ref" in envelope["encryption"]:
        value["recipient_key_ref"] = envelope["encryption"]["recipient_key_ref"]
    return jcs(value)


def backup_info(envelope):
    return jcs(dict(backup_kind=backup_kind(envelope), **{name: envelope[name] for name in ("backup_id", "series_id", "series_sequence", "actor_id", "backup_version", "created_at")}))


class EncryptionSurfaces(unittest.TestCase):
    def test_split_transcripts(self):
        personal = read("fixtures/content-history-fixture.json")
        policies = read("registry/hpke-suite-registry.json")["surface_profiles"]
        fixture = read("fixtures/hpke-suite-fixture.json")["surface_cases"]
        expected = {r["surface_id"] for r in policies if not r["info_equals_aad"]}
        self.assertEqual(expected, set(fixture["split_inputs_required"]))
        transcripts = {}
        for name, packet, private in (
            ("key_backup_recovery_public_key", personal["root_backup"]["envelope"],
             personal["hpke_grant"]["recipient_private_hex"]),
        ):
            ciphertext = unb64(packet["encryption"]["aead"]["enc"]) + unb64(packet["ciphertext"])
            transcripts[name] = private, ciphertext, backup_info(packet), backup_aad(packet)
        self.assertEqual(set(transcripts), expected)
        for name, (private, ciphertext, info, aad) in transcripts.items():
            with self.subTest(surface=name):
                secret = bytes.fromhex(private)
                self.assertNotEqual(info, aad)
                self.assertTrue(hpke_open(secret, ciphertext, info, aad))
                for duplicate in (info, aad):
                    with self.assertRaises(InvalidTag):
                        hpke_open(secret, ciphertext, duplicate, duplicate)
                wrong = hpke_seal(bytes(range(32)), public_key(secret), info, b"test", info)
                with self.assertRaises(InvalidTag):
                    hpke_open(secret, wrong, info, aad)

    def test_file_transfer_envelope(self):
        fixture = read("fixtures/hpke-suite-fixture.json")
        case = fixture["surface_cases"]["file_transfer_key_envelope"]
        keys = fixture["vectors"][0]
        header = jcs(case["header"])
        sealed = bytes.fromhex(case["sealed_hex"])
        sk = bytes.fromhex(keys["skRm_hex"])
        self.assertEqual(hpke_open(sk, sealed, header, header), bytes(range(32)))
        with self.assertRaises(InvalidTag):
            hpke_open(sk, sealed, header, jcs(dict(case["header"], sent_at="unexpected")))


def public_key(private):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return X25519PrivateKey.from_private_bytes(private).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
