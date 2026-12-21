"""Native Arkret proofs. Use vetted point validation before checking signatures."""

import base64
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from nacl.bindings import crypto_core_ed25519_is_valid_point
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey


class Ed25519PublicKey:
    """Require a canonical nonidentity prime-subgroup A before use."""

    @classmethod
    def from_public_bytes(cls, raw):
        return cls(raw)

    def __init__(self, raw):
        if len(raw) != 32:
            raise ValueError("invalid native signing key width")
        if not crypto_core_ed25519_is_valid_point(raw):
            raise InvalidSignature
        self._key = VerifyKey(raw)

    def verify(self, signature, message):
        # libsodium checks canonical S, small-order R and the uncofactored
        # equation. No second subgroup check on R is required.
        if len(signature) != 64:
            raise InvalidSignature
        try:
            self._key.verify(message, signature)
        except BadSignatureError as exc:
            raise InvalidSignature from exc

    def public_bytes(self, encoding, format):
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        if encoding != Encoding.Raw or format != PublicFormat.Raw:
            raise ValueError("raw encoding required")
        return bytes(self._key)

    def public_bytes_raw(self):
        return bytes(self._key)


def verify_es256(key, jws, payload):
    header = b"eyJhbGciOiJFUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19"
    prefix, sep, encoded = jws.encode("ascii").partition(b"..")
    if not isinstance(key.curve, ec.SECP256R1) or prefix != header or not sep or len(encoded) != 86:
        raise InvalidSignature
    if not re.fullmatch(rb"[A-Za-z0-9_-]{85}[AQgw]", encoded):
        raise InvalidSignature
    raw = base64.b64decode(encoded + b"==", altchars=b"-_", validate=True)
    if len(raw) != 64 or base64.urlsafe_b64encode(raw).rstrip(b"=") != encoded:
        raise InvalidSignature
    r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    if not (0 < r < key.curve.group_order and 0 < s <= key.curve.group_order // 2):
        raise InvalidSignature
    key.verify(utils.encode_dss_signature(r, s), header + b"." + payload, ec.ECDSA(hashes.SHA256()))


def offline_result(proof, payload, algorithm, key, *, required_purpose, authorized_purposes):
    """Evaluate the native carrier projection after host-specific schema validation."""
    if not isinstance(proof, dict) or set(proof) not in ({"signature"}, {"jws"}):
        return "schema_violation"
    field, value = next(iter(proof.items()))
    pattern = (r"[A-Za-z0-9_-]{85}[AQgw]" if field == "signature" else
               r"eyJhbGciOiJFUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19\.\.[A-Za-z0-9_-]{85}[AQgw]")
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        return "schema_violation"
    if algorithm not in ("Ed25519", "ES256"):
        return "unsupported_signature_algorithm"
    if (field == "signature") != (algorithm == "Ed25519"):
        return "signature_carrier_mismatch"
    if required_purpose not in authorized_purposes:
        return "key_purpose_mismatch"
    try:
        if algorithm == "Ed25519":
            if isinstance(key, bytes):
                key = Ed25519PublicKey.from_public_bytes(key)
            if not isinstance(key, Ed25519PublicKey):
                raise InvalidSignature
            key.verify(base64.urlsafe_b64decode(value + "=="), payload)
        else:
            if not isinstance(key, ec.EllipticCurvePublicKey):
                raise InvalidSignature
            verify_es256(key, value, payload)
    except (InvalidSignature, ValueError):
        return "signature_verification_failed"
    return None
