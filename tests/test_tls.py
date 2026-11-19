#!/usr/bin/env python3
"""Unit tests for uKey TLS 1.3 transport security module."""

import os
import shutil
import ssl
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daemon"))

import ukey_tls


class TestUKeyTls(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp())

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_cert_generation_and_fingerprint(self) -> None:
        cert_path, key_path, fp = ukey_tls.get_or_create_tls_cert(self.temp_dir)
        self.assertTrue(cert_path.exists())
        self.assertTrue(key_path.exists())
        self.assertEqual(len(fp), 64)  # 32 bytes in hex

        # Check file permissions on key
        stat_info = os.stat(key_path)
        self.assertEqual(stat_info.st_mode & 0o777, 0o600)

        # Formatting
        formatted = ukey_tls.format_fingerprint(fp)
        self.assertIn(":", formatted)
        self.assertEqual(len(formatted.split(":")), 32)

        # Re-loading existing certificate preserves fingerprint
        cert2, key2, fp2 = ukey_tls.get_or_create_tls_cert(self.temp_dir)
        self.assertEqual(fp, fp2)

    def test_server_ssl_context_creation(self) -> None:
        cert_path, key_path, _ = ukey_tls.get_or_create_tls_cert(self.temp_dir)
        ctx = ukey_tls.create_server_ssl_context(cert_path, key_path)
        self.assertIsInstance(ctx, ssl.SSLContext)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)


if __name__ == "__main__":
    unittest.main()
