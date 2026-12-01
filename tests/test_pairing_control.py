"""Exercise terminal pairing over its private Unix socket without a running Fedora service."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import socket
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daemon"))

import ukey_control
from ukey_pairing import PairingManager


class PairingControlTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        env = patch.dict(os.environ, {"XDG_RUNTIME_DIR": temp.name,
                                      "UKEY_PAIRING_PATH": str(self.root / "state" / "pairing.json")})
        env.start()
        self.addCleanup(env.stop)
        self.manager = PairingManager()
        self.directory = self.root / "ukey"

        def invite(rotate):
            return {"v": 1, "ip": "127.0.0.1", "port": 8443, "fp": "a" * 64,
                    "pin": self.manager.get_or_create_pin(rotate), "name": "Test laptop"}

        self.control = ukey_control.PairingControl(invite, self.manager.revoke_device,
                                                  self.manager.list_devices)
        self.addCleanup(self.control.stop)
        self.cli = runpy.run_path(str(ROOT / "scripts/ukeyctl"))["main"]

    def cli_call(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = self.cli(list(args))
        return status, out.getvalue(), err.getvalue()

    def test_cli_never_issues_an_invitation_with_daemon_offline(self):
        code, out, err = self.cli_call("pair", "--new")
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("Start the updated service", err)
        self.assertFalse(self.manager.path.exists())

    def test_private_socket_drives_the_live_managers_pair_and_revoke(self):
        self.control.start()
        self.assertEqual(0o700, stat.S_IMODE(self.directory.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE((self.directory / "control.sock").stat().st_mode))
        first = json.loads(self.cli_call("pair", "--json")[1])
        second = json.loads(self.cli_call("pair", "--json")[1])
        self.assertEqual(first, second)
        invitation = json.loads(self.cli_call("pair", "--new", "--json")[1])
        self.assertNotEqual(first["pin"], invitation["pin"])
        self.assertEqual(set(invitation), {"v", "ip", "port", "fp", "pin", "name"})
        self.assertIsNone(self.manager.pair_with_pin(first["pin"]))
        token = self.manager.pair_with_pin(invitation["pin"], "Android")
        self.assertIsNotNone(token)
        device = self.manager.list_devices()[0]
        self.assertIn(device["id"], self.cli_call("devices")[1])
        self.assertEqual(0, self.cli_call("devices", "revoke", device["id"])[0])
        self.assertFalse(self.manager.verify_token(token))
        self.assertNotEqual(0, self.cli_call("devices", "revoke", device["id"])[0])

    def test_cli_actions_use_daemon_decisions_and_match_android_json(self):
        with patch.dict(self.cli.__globals__, {
            "pairing_request": lambda action, **args: self.control.dispatch({"action": action, **args})
        }):
            first = json.loads(self.cli_call("pair", "--json")[1])
            second = json.loads(self.cli_call("pair", "--new", "--json")[1])
            self.assertEqual(len(second["fp"]), 64)
            self.assertNotEqual(first["pin"], second["pin"])
            self.assertIsNone(self.manager.pair_with_pin(first["pin"]))
            token = self.manager.pair_with_pin(second["pin"])
            device_id = self.manager.list_devices()[0]["id"]
            self.assertIn(device_id, self.cli_call("devices")[1])
            self.assertEqual(0, self.cli_call("devices", "revoke", device_id)[0])
            self.assertFalse(self.manager.verify_token(token))

    def test_owner_identity_and_framing_on_a_unix_stream(self):
        client, server = socket.socketpair()
        with client, server:
            self.assertTrue(ukey_control._owned_peer(client))
            client.sendall(b'{"action":"pair","new":true}\n')
            ukey_control._Handler(server, None, SimpleNamespace(control=self.control))
            with client.makefile("rb") as stream:
                response = ukey_control._read(stream, 4096)
            self.assertEqual(response["invitation"]["pin"], self.manager.get_or_create_pin())

    def test_requires_matching_peer_uid(self):
        with patch.object(ukey_control.os, "getuid", return_value=17):
            fake = unittest.mock.Mock()
            fake.getsockopt.return_value = ukey_control.struct.pack("3i", 1, 18, 0)
            self.assertFalse(ukey_control._owned_peer(fake))
            fake.getsockopt.return_value = ukey_control.struct.pack("3i", 1, 17, 0)
            self.assertTrue(ukey_control._owned_peer(fake))

    def test_private_socket_refuses_unknown_actions_and_invalid_arguments(self):
        self.control.start()
        for action, args in [("unknown", {}), ("revoke", {"id": ""}), ("pair", {"new": "yes"})]:
            with self.subTest(action=action), self.assertRaises(ukey_control.ControlError):
                ukey_control.pairing_request(action, **args)
        self.assertFalse(self.manager.path.exists())

    def test_second_daemon_cannot_displace_a_running_control_server(self):
        self.control.start()
        other = ukey_control.PairingControl(self.fail, self.fail, self.fail)
        self.addCleanup(other.stop)
        with self.assertRaises(ukey_control.ControlError):
            other.start()
        self.assertEqual(ukey_control.pairing_request("devices"), {"devices": []})
        self.control.stop()
        other.start()
        self.assertTrue((self.directory / "control.sock").exists())

    def test_refuses_an_unsafe_directory(self):
        self.directory.mkdir(mode=0o700)
        self.directory.chmod(0o755)
        with self.assertRaises(ukey_control.ControlError):
            self.control.start()
        self.assertFalse((self.directory / "control.sock").exists())
