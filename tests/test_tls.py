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
        self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_3)

    def test_certificate_is_pinned_before_application_data(self) -> None:
        cert, key, pin = ukey_tls.get_or_create_tls_cert(self.temp_dir)
        server_ctx = ukey_tls.create_server_ssl_context(cert, key)
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE
        client_in, client_out, server_in, server_out = [ssl.MemoryBIO() for _ in range(4)]
        client = client_ctx.wrap_bio(client_in, client_out)
        server = server_ctx.wrap_bio(server_in, server_out, server_side=True)
        for _ in range(8):
            done = 0
            for peer, outbox, inbox in ((client, client_out, server_in), (server, server_out, client_in)):
                try:
                    peer.do_handshake()
                    done += 1
                except ssl.SSLWantReadError:
                    pass
                inbox.write(outbox.read())
            if done == 2:
                break
        self.assertEqual(done, 2)
        self.assertEqual(client.version(), "TLSv1.3")
        leaf = client.getpeercert(binary_form=True)
        ukey_tls.verify_peer_pin(leaf, pin)
        with self.assertRaises(ssl.SSLCertVerificationError):
            ukey_tls.verify_peer_pin(leaf, "00" * 32)


if __name__ == "__main__":
    unittest.main()
