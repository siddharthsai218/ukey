"""Drive the production HTTP handler over in-memory requests without a Fedora login."""
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daemon"))
from ukey_control import PairingControl
from ukey_web import UKeyWebServer, DashboardHandler


class HttpRequest:
    def __init__(self, data):
        self.input = io.BytesIO(data)
        self.output = io.BytesIO()

    def makefile(self, *args):
        return self.input

    def settimeout(self, timeout):
        pass

    def sendall(self, data):
        self.output.write(data)


class HubTests(unittest.TestCase):
    def setUp(self):
        self.invitation = {"v": 1, "ip": "192.0.2.1", "port": 8443, "pin": "ab" * 16,
                           "fp": "cd" * 32, "name": "Fedora"}
        self.wifi = Mock()
        self.controls = PairingControl(lambda rotate: self.invitation, Mock(), lambda: [],
                                      set_wireless=self.wifi, status=lambda: {"enabled": False})
        self.hub = UKeyWebServer(self.controls)
        self.hub.server = Mock(hub=self.hub)

    def call(self, path, payload=None, token=None, origin="http://127.0.0.1:8444"):
        body = json.dumps(payload).encode() if payload is not None else b""
        method = "POST" if payload is not None else "GET"
        headers = [f"{method} {path} HTTP/1.0", "Host: 127.0.0.1:8444", f"Origin: {origin}",
                   "Content-Type: application/json", f"Content-Length: {len(body)}"]
        if token:
            headers.append("Authorization: Bearer " + token)
        request = HttpRequest(("\r\n".join(headers) + "\r\n\r\n").encode() + body)
        DashboardHandler(request, ("127.0.0.1", 1), self.hub.server)
        header, _, response = request.output.getvalue().partition(b"\r\n\r\n")
        return int(header.split()[1]), json.loads(response)

    def test_one_time_launch_controls_and_logout(self):
        code = self.hub.issue_link().split("#open=")[1]
        status, result = self.call("/api/session", {"code": code})
        self.assertEqual(status, 200)
        token = result["session"]
        self.assertEqual(self.call("/api/session", {"code": code})[0], 403)
        self.assertEqual(self.call("/api/status", token=token), (200, {"enabled": False}))
        self.assertEqual(self.call("/api/wireless", {"enabled": True}, token)[0], 200)
        self.wifi.assert_called_once_with(True)
        status, result = self.call("/api/pair", {"new": True}, token)
        self.assertEqual(status, 200)
        self.assertEqual(result["invitation"], self.invitation)
        self.assertEqual(self.call("/api/logout", {}, token)[0], 200)
        self.assertEqual(self.call("/api/status", token=token)[0], 401)

    def test_pair_and_settings_require_the_local_owner(self):
        self.assertEqual(self.call("/api/pair", {})[0], 401)
        self.assertEqual(self.call("/api/status")[0], 401)
        code = self.hub.issue_link().split("#open=")[1]
        token = self.call("/api/session", {"code": code})[1]["session"]
        self.assertEqual(self.call("/api/wireless", {"enabled": True}, token, "https://example.test")[0], 403)
        self.wifi.assert_not_called()
