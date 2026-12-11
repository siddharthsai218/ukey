import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "daemon"))
from ukey_bridge import SignerBridge
from ukey_discovery import ServicePublisher, lan_address


class DiscoveryTests(unittest.TestCase):
    def test_advertisement_carries_only_public_identity(self):
        identity = "a" * 64
        with patch("ukey_discovery.subprocess.Popen") as spawn:
            proc = spawn.return_value
            proc.poll.return_value = None
            publisher = ServicePublisher()
            publisher.refresh(18443, identity)
            publisher.refresh(18443, identity)
            self.assertEqual(spawn.call_count, 1)
            self.assertEqual(spawn.call_args.args[0][-3:], ["_ukey._tcp", "18443", "fp=" + identity])
            self.assertEqual(publisher.status, "available")
            publisher.stop()
            proc.terminate.assert_called_once()
            proc.wait.assert_called_once()

    def test_retry_after_avahi_is_available(self):
        with patch("ukey_discovery.subprocess.Popen", side_effect=[FileNotFoundError(), Mock()]) as spawn:
            publisher = ServicePublisher()
            with patch("ukey_discovery.time.monotonic", side_effect=[10, 11, 16]):
                publisher.refresh(8443, "b" * 64)
                self.assertEqual(publisher.status, "unavailable")
                publisher.refresh(8443, "b" * 64)
                publisher.refresh(8443, "b" * 64)
            self.assertEqual(spawn.call_count, 2)

    def test_invitation_address_does_not_need_an_internet_route(self):
        output = [{"ifname": "wlan0", "addr_info": [{"scope": "global", "local": "192.168.5.2"}]}]
        with patch("ukey_discovery.subprocess.run", return_value=types.SimpleNamespace(stdout=json.dumps(output))):
            self.assertEqual(lan_address(), "192.168.5.2")
        with patch("ukey_discovery.subprocess.run", side_effect=OSError()), patch("socket.gethostname", return_value="fedora"):
            self.assertEqual(lan_address(), "fedora.local")

    def test_usb_only_closes_previous_listener_and_remote_connection(self):
        manager = Mock(accepting=True)
        bridge = SignerBridge("0.0.0.0", 18443, pairing_manager=manager)
        bridge._server, bridge._conn = old_server, phone = Mock(), Mock()
        bridge.peer_ip = "192.168.5.8"
        with patch("ukey_bridge.socket.create_server") as create:
            bridge.rebind("127.0.0.1")
        self.assertEqual(create.call_args.args[0], ("127.0.0.1", 18443))
        old_server.close.assert_called_once()
        phone.close.assert_called_once()
        self.assertFalse(bridge.connected)

    def test_switching_mode_without_a_pair_or_invitation_keeps_the_listener_closed(self):
        bridge = SignerBridge("127.0.0.1", 8443, pairing_manager=Mock(accepting=False))
        with patch("ukey_bridge.socket.create_server") as create:
            bridge.rebind("0.0.0.0")
            create.assert_not_called()
        self.assertEqual(bridge.host, "0.0.0.0")
