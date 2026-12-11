"""Construct authenticator data and verify hardware responses at the bridge boundary."""
from __future__ import annotations

import hashlib
import struct

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils


def registration_data(rp: str, counter: int, aaguid: bytes, credential: bytes, x: bytes, y: bytes) -> bytes:
    cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: x, -3: y}, canonical=True)
    prefix = hashlib.sha256(rp.encode()).digest() + struct.pack(">BI", 0x45, counter)
    return prefix + aaguid + struct.pack(">H", len(credential)) + credential + cose


def verified_signature(x: bytes, y: bytes, digest: bytes, signature: bytes) -> bytes:
    """Return the DER signature only if the supplied P-256 point verifies it."""
    if len(signature) != 64 or len(x) != 32 or len(y) != 32:
        raise ValueError("invalid ES256 field length")
    key = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    der = utils.encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    try:
        key.verify(der, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except InvalidSignature as exc:
        raise ValueError("phone signature did not verify") from exc
    return der
