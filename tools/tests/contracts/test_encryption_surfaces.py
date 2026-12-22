"""Validate HPKE transcript separation using the published envelope bytes."""

import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidTag

from tools.generators.lib.content_history import hpke_open, hpke_seal, jcs, unb64
from tools.generators.lib.realm_actor_backup_contract import backup_info, backup_aad, handover_info

ROOT = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def read(name):
    return json.loads((ROOT / name).read_text(encoding="utf8"))


class EncryptionSurfaces(unittest.TestCase):
    def test_split_transcripts(self):
        native = read("fixtures/realm-actor-content-backup-fixture.json")
        personal = read("fixtures/content-history-fixture.json")
        handover = native["private_handover"]["sealed"]
        policies = read("registry/hpke-suite-registry.json")["surface_profiles"]
        fixture = read("fixtures/hpke-suite-fixture.json")["surface_cases"]
        expected = {r["surface_id"] for r in policies if not r["info_equals_aad"]}
        self.assertEqual(expected, set(fixture["split_inputs_required"]))
        transcripts = {}
        for name, packet, private in (
            ("key_backup_recovery_public_key", personal["root_backup"]["envelope"],
             personal["hpke_grant"]["recipient_private_hex"]),
            ("key_backup_realm_actor_recovery", native["native_packet"],
             native["test_material"]["archive_private_hex"]),
        ):
            ciphertext = unb64(packet["encryption"]["aead"]["enc"]) + unb64(packet["ciphertext"])
            transcripts[name] = private, ciphertext, backup_info(packet), backup_aad(packet)
        transcripts["realm_actor_content_backup_sealed_handover"] = (
            native["test_material"]["next_archive_private_hex"],
            unb64(handover["enc"]) + unb64(handover["ciphertext_base64url"]),
            handover_info(handover["offer"]), jcs(handover["offer"]),
        )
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
