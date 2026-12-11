"""Use the field check unchanged with a software phone on the real encrypted bridge."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "daemon"), str(ROOT / "scripts")]
from bridge_fixture import connect_client
from mock_signer import MockSigner
from ukey_daemon import Ctap2Engine, SignerBridge
from ukey_pairing import PairingManager

try:
    from fido2.hid import CAPABILITY, CTAPHID
    from check_phone import Ctap2, check
except ModuleNotFoundError as exc:
    if exc.name != "fido2":
        raise
    Ctap2 = None


@unittest.skipIf(Ctap2 is None, "install python-fido2 to run the field-check integration")
class PhoneCheckTests(unittest.TestCase):
    def exercise(self, mode, expected):
        with tempfile.TemporaryDirectory() as tmp:
            pairing = PairingManager(Path(tmp) / "pairing.json")
            bridge = SignerBridge("127.0.0.1", 0, pairing_manager=pairing)
            bridge.start()
            self.addCleanup(bridge.stop)
            engine = Ctap2Engine(bridge, attestation=mode, cred_file=str(Path(tmp) / "credentials.json"))

            class LocalDevice:
                capabilities = CAPABILITY.CBOR

                def call(self, command, payload, event, keepalive):
                    if command != CTAPHID.CBOR:
                        raise ValueError("unexpected HID command")
                    return engine.handle(payload, event or threading.Event(), lambda: None)

            invitation = pairing.get_or_create_pin()
            with connect_client(bridge) as client, client.makefile("rb") as reader:
                client.settimeout(5)
                client.sendall(json.dumps({"action": "pair", "pin": invitation}).encode() + b"\n")
                self.assertEqual(json.loads(reader.readline())["status"], "ok")
                phone = MockSigner()

                def approve_then_deny():
                    for approve in (True, True, False):
                        request = json.loads(reader.readline())
                        reply = phone.handle(request) if approve else {"id": request["id"], "error": "user_cancelled"}
                        client.sendall(json.dumps(reply).encode() + b"\n")

                with ThreadPoolExecutor(1) as pool, redirect_stdout(io.StringIO()):
                    responses = pool.submit(approve_then_deny)
                    check(Ctap2(LocalDevice()), expected)
                    responses.result(5)

    def test_packed_registration_signing_and_denial(self):
        self.exercise("self", "packed")

    def test_none_registration_signing_and_denial(self):
        self.exercise("none", "none")
