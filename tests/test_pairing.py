#!/usr/bin/env python3
"""Unit tests for the uKey device pairing and token authentication system."""

import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from daemon.ukey_pairing import PairingManager


class TestPairingManager(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp())
        self.pairing_file = self.temp_dir / "pairing.json"
        self.manager = PairingManager(path=self.pairing_file)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_pin_generation_and_persistence(self) -> None:
        pin = self.manager.get_or_create_pin()
        self.assertRegex(pin, r"^[0-9a-f]{32}$")

        # Calling again should return the same active PIN
        pin2 = self.manager.get_or_create_pin()
        self.assertEqual(pin, pin2)

        # Force new PIN
        pin3 = self.manager.get_or_create_pin(force_new=True)
        self.assertNotEqual(pin3, pin)

    def test_successful_pairing_flow(self) -> None:
        pin = self.manager.get_or_create_pin()
        token = self.manager.pair_with_pin(pin, device_name="Test Phone Pixel 8")

        self.assertIsNotNone(token)
        self.assertEqual(len(token), 64)  # 32 bytes in hex

        # Token should now verify successfully
        self.assertTrue(self.manager.verify_token(token))

        # Re-using the same PIN must fail (single-use)
        second_attempt = self.manager.pair_with_pin(pin, device_name="Attacker Phone")
        self.assertIsNone(second_attempt)

    def test_invalid_pin_rejection(self) -> None:
        self.manager.get_or_create_pin()
        result = self.manager.pair_with_pin("000000", device_name="Rogue Device")
        self.assertIsNone(result)

    def test_pin_brute_force_lockout(self) -> None:
        valid_pin = self.manager.get_or_create_pin()
        # 4 failed attempts should not lock out
        for _ in range(4):
            self.assertIsNone(self.manager.pair_with_pin("999999", device_name="Attacker"))
        # 5th failed attempt triggers lockout and invalidates PIN
        self.assertIsNone(self.manager.pair_with_pin("999999", device_name="Attacker"))
        # Even the original valid PIN must now be rejected during lockout
        self.assertIsNone(self.manager.pair_with_pin(valid_pin, device_name="Legit Device"))

    def test_invitation_and_bearer_token_are_absent_from_diagnostics(self):
        with self.assertLogs("ukey.pairing", level="DEBUG") as logs:
            invitation = self.manager.get_or_create_pin()
            token = self.manager.pair_with_pin(invitation, "Test phone")
            self.assertTrue(self.manager.verify_token(token))
            self.assertTrue(self.manager.revoke_device(self.manager.list_devices()[0]["id"]))
        for secret in (invitation, token):
            self.assertNotIn(secret, "\n".join(logs.output))

    def test_expired_invitation(self) -> None:
        pin = self.manager.get_or_create_pin()
        self.manager._pin_created_at -= 900
        self.assertIsNone(self.manager.pair_with_pin(pin))

    def test_legacy_tokens_are_retired(self) -> None:
        import json
        old_pin = self.manager.get_or_create_pin()
        old_token = self.manager.pair_with_pin(old_pin)
        state = json.loads(self.pairing_file.read_text())
        del state["version"]
        self.pairing_file.write_text(json.dumps(state))
        upgraded = PairingManager(path=self.pairing_file)
        self.assertFalse(upgraded.verify_token(old_token))
        self.assertEqual(upgraded.list_devices(), [])
        self.assertEqual(json.loads(self.pairing_file.read_text())["version"], 2)

    def test_failed_save_does_not_consume_invitation(self) -> None:
        pin = self.manager.get_or_create_pin()
        with patch("os.replace", side_effect=OSError("full disk")), self.assertRaises(OSError):
            self.manager.pair_with_pin(pin)
        self.assertEqual(self.manager.paired_count, 0)
        self.assertEqual(self.manager.get_or_create_pin(), pin)
        self.assertTrue(self.manager.pair_with_pin(pin))

    def test_unknown_token_rejection(self) -> None:
        self.assertFalse(self.manager.verify_token("deadbeef" * 8))
        self.assertFalse(self.manager.verify_token(""))

    def test_device_persistence_across_reloads(self) -> None:
        pin = self.manager.get_or_create_pin()
        token = self.manager.pair_with_pin(pin, device_name="Galaxy S24")
        self.assertIsNotNone(token)

        # Reload manager from disk
        reloaded = PairingManager(path=self.pairing_file)
        self.assertEqual(reloaded.paired_count, 1)
        self.assertTrue(reloaded.verify_token(token))

        devices = reloaded.list_devices()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["device_name"], "Galaxy S24")

    def test_device_revocation(self) -> None:
        pin = self.manager.get_or_create_pin()
        token = self.manager.pair_with_pin(pin, device_name="Old Phone")
        self.assertTrue(self.manager.verify_token(token))

        devices = self.manager.list_devices()
        dev_id = devices[0]["id"]

        self.assertTrue(self.manager.revoke_device(dev_id))
        self.assertFalse(self.manager.verify_token(token))
        self.assertEqual(self.manager.paired_count, 0)

    def test_lockout_persists_across_reloads(self) -> None:
        valid_pin = self.manager.get_or_create_pin()
        # 5 failed attempts trigger lockout
        for _ in range(5):
            self.assertIsNone(self.manager.pair_with_pin("000000", device_name="Attacker"))

        # Re-instantiate PairingManager from the same file
        reloaded = PairingManager(path=self.pairing_file)
        self.assertEqual(reloaded._failed_pin_attempts, 5)
        self.assertGreater(reloaded._pin_lockout_until, time.time())
        # Even the original PIN or a new attempt must be rejected on the reloaded instance
        self.assertIsNone(reloaded.pair_with_pin(valid_pin, device_name="Legit"))



if __name__ == "__main__":
    unittest.main()
