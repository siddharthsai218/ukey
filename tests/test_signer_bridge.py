#!/usr/bin/env python3
"""Tests for SignerBridge authentication handshake and master pause toggle."""

from __future__ import annotations

import json
import shutil
import socket
import tempfile
import threading
import time
import unittest
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daemon"))

from bridge_fixture import connect_client
from ukey_pairing import PairingManager
from ukey_daemon import (
    SignerBridge,
    Ctap2Engine,
    CtapError,
    CTAP2_ERR_NO_CREDENTIALS,
)


class TestSignerBridgeHandshake(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp())
        self.pairing_file = self.temp_dir / "pairing.json"
        self.pairing = PairingManager(path=self.pairing_file)

        self.bridge = SignerBridge(
            host="127.0.0.1",
            port=0,
            pairing_manager=self.pairing,
        )
        self.bridge.start()
        self.pairing.get_or_create_pin()

    def tearDown(self) -> None:
        self.bridge.stop()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_unauthenticated_client_rejected_and_dropped(self) -> None:
        """Unauthenticated clients that send no handshake or credentials are rejected and dropped."""
        client = connect_client(self.bridge)
        try:
            # Client sends nothing; bridge should drop it after handshake timeout
            time.sleep(3.2)
            self.assertFalse(self.bridge.connected)
        finally:
            client.close()

    def test_successful_pairing_handshake(self) -> None:
        pin = self.pairing.get_or_create_pin()
        client = connect_client(self.bridge)
        try:
            payload = json.dumps({"action": "pair", "pin": pin, "device_name": "Pixel 7"}).encode() + b"\n"
            client.sendall(payload)

            client.settimeout(2.0)
            resp_line = client.makefile().readline()
            data = json.loads(resp_line)

            self.assertEqual(data.get("status"), "ok")
            self.assertIn("token", data)
            self.assertEqual(len(data["token"]), 64)

            time.sleep(0.1)
            self.assertTrue(self.bridge.connected)
            self.assertTrue(self.pairing.verify_token(data["token"]))
        finally:
            client.close()

    def test_invalid_pin_rejected_and_dropped(self) -> None:
        self.pairing.get_or_create_pin()
        client = connect_client(self.bridge)
        try:
            payload = json.dumps({"action": "pair", "pin": "000000", "device_name": "Rogue Phone"}).encode() + b"\n"
            client.sendall(payload)

            client.settimeout(2.0)
            resp_line = client.makefile().readline()
            data = json.loads(resp_line)

            self.assertEqual(data.get("status"), "error")
            self.assertEqual(data.get("error"), "invalid_pin")

            time.sleep(0.1)
            self.assertFalse(self.bridge.connected)
        finally:
            client.close()

    def test_subsequent_token_auth_handshake(self) -> None:
        pin = self.pairing.get_or_create_pin()
        token = self.pairing.pair_with_pin(pin, device_name="Galaxy S24")
        self.assertIsNotNone(token)

        client = connect_client(self.bridge)
        try:
            payload = json.dumps({"action": "auth", "token": token, "device_name": "Galaxy S24"}).encode() + b"\n"
            client.sendall(payload)

            client.settimeout(2.0)
            resp_line = client.makefile().readline()
            data = json.loads(resp_line)

            self.assertEqual(data.get("status"), "ok")
            time.sleep(0.1)
            self.assertTrue(self.bridge.connected)
        finally:
            client.close()

    def test_revoke_terminates_authenticated_request(self) -> None:
        token = self.pairing.pair_with_pin(self.pairing.get_or_create_pin(), "phone")
        with connect_client(self.bridge) as client, client.makefile("rb") as stream:
            client.sendall(json.dumps({"action": "auth", "token": token}).encode() + b"\n")
            self.assertEqual(json.loads(stream.readline())["status"], "ok")
            self.assertTrue(self.bridge.revoke(self.pairing.list_devices()[0]["id"]))
            self.assertEqual(stream.readline(), b"")
            self.assertFalse(self.pairing.verify_token(token))

    def test_certificate_change_rejected(self) -> None:
        import ssl
        with self.assertRaises(ssl.SSLCertVerificationError):
            connect_client(self.bridge, "00" * 32)
        self.assertFalse(self.bridge.connected)

    def test_signed_request_and_cancel_use_only_the_current_session(self) -> None:
        from ukey_bridge import SignerCancelled
        from concurrent.futures import ThreadPoolExecutor
        cancel = threading.Event()
        token = self.pairing.pair_with_pin(self.pairing.get_or_create_pin(), "phone")
        with connect_client(self.bridge) as client, client.makefile("rb") as stream, ThreadPoolExecutor(1) as pool:
            client.sendall(json.dumps({"action":"auth","token":token}).encode() + b"\n")
            self.assertEqual(json.loads(stream.readline())["status"], "ok")
            result = pool.submit(self.bridge.request, {"action":"test"}, cancel, lambda: None, 2)
            request = json.loads(stream.readline())
            client.sendall(json.dumps({"id":request["id"],"result":"approved"}).encode() + b"\n")
            self.assertEqual(result.result(3)["result"], "approved")
            result = pool.submit(self.bridge.request, {"action":"test"}, cancel, lambda: None, 2)
            json.loads(stream.readline())
            cancel.set()
            with self.assertRaises(SignerCancelled):
                result.result(3)
            self.assertFalse(self.bridge.connected)

    def test_wifi_probe_does_not_complete_a_pending_request(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        token = self.pairing.pair_with_pin(self.pairing.get_or_create_pin(), "phone")
        with connect_client(self.bridge) as client, client.makefile("rb") as stream, ThreadPoolExecutor(1) as pool:
            client.sendall(json.dumps({"action": "auth", "token": token}).encode() + b"\n")
            self.assertTrue(json.loads(stream.readline())["heartbeat"])
            future = pool.submit(self.bridge.request, {"action": "test"}, threading.Event(), lambda: None, 3)
            request = json.loads(stream.readline())
            client.sendall(b'{"ping":123}\n')
            self.assertEqual(json.loads(stream.readline()), {"pong": 123})
            self.assertFalse(future.done())
            client.sendall(json.dumps({"id": request["id"], "value": True}).encode() + b"\n")
            self.assertTrue(future.result(3)["value"])

    def test_invalid_token_rejected(self) -> None:
        client = connect_client(self.bridge)
        try:
            payload = json.dumps({"action": "auth", "token": "invalid" * 8, "device_name": "Hacker Phone"}).encode() + b"\n"
            client.sendall(payload)

            client.settimeout(2.0)
            resp_line = client.makefile().readline()
            data = json.loads(resp_line)

            self.assertEqual(data.get("status"), "error")
            self.assertEqual(data.get("error"), "unauthorized")

            time.sleep(0.1)
            self.assertFalse(self.bridge.connected)
        finally:
            client.close()


class TestMasterToggleInterception(unittest.TestCase):
    def test_get_assertion_bypassed_when_disabled(self) -> None:
        enabled = False
        ctap = Ctap2Engine(
            signer=None,  # type: ignore
            is_enabled=lambda: enabled,
        )

        cancel = threading.Event()
        with self.assertRaises(CtapError) as ctx:
            ctap._get_assertion({1: "example.com", 2: b"\x00" * 32}, cancel, lambda: None)
        self.assertEqual(ctx.exception.code, CTAP2_ERR_NO_CREDENTIALS)


if __name__ == "__main__":
    unittest.main()
