#!/usr/bin/env python3
"""Interactive Phase 2 hardware check. Install python-fido2 2.x in the test environment."""
import argparse
import hashlib
import secrets

from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.hid import open_device

RP = "phase2.ukey.test"
AAGUID = bytes.fromhex("fa83a1a960d94daabc6c092271928a11")


def verify_user(auth):
    if auth.rp_id_hash != hashlib.sha256(RP.encode()).digest():
        raise ValueError("Unexpected relying party")
    if not auth.is_user_present() or not auth.is_user_verified():
        raise ValueError("Missing user presence or verification")


def check(ctap, expected):
    if bytes(ctap.info.aaguid) != AAGUID:
        raise ValueError("Select the uKey hidraw node reported by ukey doctor")
    challenge = secrets.token_bytes(32)
    print("1. Approve the registration for " + RP, flush=True)
    registration = ctap.make_credential(challenge, {"id": RP}, {"id": secrets.token_bytes(16)},
                                        [{"type": "public-key", "alg": -7}])
    auth = registration.auth_data
    verify_user(auth)
    cred = auth.credential_data
    if cred is None or registration.fmt != expected:
        raise ValueError("Unexpected registration format or missing credential")
    if expected == "packed":
        if registration.att_stmt.get("alg") != -7:
            raise ValueError("Expected ES256")
        cred.public_key.verify(auth + challenge, registration.att_stmt["sig"])
    elif registration.att_stmt:
        raise ValueError("Expected an empty attestation statement")

    allow = [{"type": "public-key", "id": cred.credential_id}]
    print("2. Approve signing for " + RP, flush=True)
    challenge = secrets.token_bytes(32)
    signed = ctap.get_assertion(RP, challenge, allow)
    verify_user(signed.auth_data)
    if signed.credential["id"] != cred.credential_id or signed.auth_data.counter <= auth.counter:
        raise ValueError("Unexpected credential or counter")
    cred.public_key.verify(signed.auth_data + challenge, signed.signature)

    print("3. Tap Cancel on the phone for the next signing request", flush=True)
    try:
        ctap.get_assertion(RP, secrets.token_bytes(32), allow)
    except CtapError as exc:
        if exc.code not in (CtapError.ERR.KEEPALIVE_CANCEL, CtapError.ERR.OPERATION_DENIED):
            raise
    else:
        raise ValueError("The request expected to be denied produced a signature")
    print(f"Verified {expected} registration, fresh signature and phone denial.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hidraw", help="uKey hidraw path from ukey doctor")
    parser.add_argument("--format", choices=("packed", "none"), required=True)
    args = parser.parse_args()
    with open_device(args.hidraw) as device:
        check(Ctap2(device), args.format)
