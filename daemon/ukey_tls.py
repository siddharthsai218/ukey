#!/usr/bin/env python3
"""TLS 1.3 Transport Security for uKey daemon and clients.

The Android client verifies the daemon certificate before sending an invitation
or a saved device token. The mock signer verifies the same certificate pin.
"""

from __future__ import annotations

import datetime
import fcntl
import hashlib
import hmac
import ipaddress
import logging
import os
import socket
import ssl
import subprocess
import tempfile
from pathlib import Path
from typing import Optional, Tuple

LOG = logging.getLogger("ukey.tls")

DEFAULT_CERT_DIR = "~/.config/ukey"
CERT_FILENAME = "daemon_cert.pem"
KEY_FILENAME = "daemon_key.pem"


def format_fingerprint(fp_hex: str) -> str:
    """Format a 64-character hex string as colon-separated uppercase pairs."""
    clean = fp_hex.replace(":", "").replace(" ", "").upper()
    return ":".join(clean[i : i + 2] for i in range(0, len(clean), 2))


def get_cert_fingerprint(cert_pem_bytes: bytes) -> str:
    """Calculate the SHA-256 fingerprint of a DER-encoded X.509 certificate."""
    der = ssl.PEM_cert_to_DER_cert(cert_pem_bytes.decode("ascii"))
    return hashlib.sha256(der).hexdigest()


def generate_self_signed_cert(cert_path: Path, key_path: Path) -> str:
    """Generate an EC P-256 self-signed certificate and private key.

    Returns the lowercase SHA-256 fingerprint of the generated certificate.
    """
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        cert_path.parent.chmod(0o700)
    except OSError:
        pass

    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        key = ec.generate_private_key(ec.SECP256R1())
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, "ukey-daemon"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "uKey"),
            ]
        )

        alt_names = [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            x509.IPAddress(ipaddress.ip_address("::1")),
        ]

        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName(alt_names), critical=False)
            .sign(key, hashes.SHA256())
        )

        key_bytes = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cert_bytes = cert.public_bytes(serialization.Encoding.PEM)

        # Write key with 0600 permissions
        with open(key_path, "wb") as f:
            f.write(key_bytes)
        os.chmod(key_path, 0o600)

        with open(cert_path, "wb") as f:
            f.write(cert_bytes)
        os.chmod(cert_path, 0o600)

        fp = cert.fingerprint(hashes.SHA256()).hex().lower()
        LOG.info("Generated new self-signed TLS certificate (fingerprint: %s)", format_fingerprint(fp))
        return fp

    except ImportError:
        # Fallback to openssl CLI
        LOG.info("Generating self-signed certificate via OpenSSL CLI")
        cmd = [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-days",
            "3650",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-subj",
            "/CN=ukey-daemon/O=uKey",
        ]
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.chmod(key_path, 0o600)
        os.chmod(cert_path, 0o600)
        with open(cert_path, "rb") as f:
            return get_cert_fingerprint(f.read())


def get_or_create_tls_cert(
    cert_dir: Optional[Path | str] = None,
) -> Tuple[Path, Path, str]:
    """Load or generate the daemon's TLS credentials.

    Returns:
        (cert_path, key_path, sha256_fingerprint_hex)
    """
    directory = Path(cert_dir).expanduser() if cert_dir else Path(DEFAULT_CERT_DIR).expanduser()
    cert_path = directory / CERT_FILENAME
    key_path = directory / KEY_FILENAME

    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (directory / ".tls.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if cert_path.exists() and key_path.exists():
            return cert_path, key_path, get_cert_fingerprint(cert_path.read_bytes())
        if cert_path.exists() or key_path.exists():
            raise ValueError("Incomplete uKey TLS identity; restore the matching key and certificate")
        with tempfile.TemporaryDirectory(dir=directory) as staging:
            cert = Path(staging) / CERT_FILENAME
            key = Path(staging) / KEY_FILENAME
            fingerprint = generate_self_signed_cert(cert, key)
            os.replace(key, key_path)
            os.replace(cert, cert_path)
        return cert_path, key_path, fingerprint


def create_server_ssl_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return ctx


def verify_peer_pin(peer_der: bytes, fingerprint: str) -> None:
    pin = bytes.fromhex(fingerprint.replace(":", ""))
    if len(pin) != 32:
        raise ValueError("Expected a SHA-256 certificate fingerprint")
    if not peer_der or not hmac.compare_digest(hashlib.sha256(peer_der).digest(), pin):
        raise ssl.SSLCertVerificationError("Laptop certificate differs from the saved fingerprint")


def pin_socket(raw: socket.socket, host: str, fingerprint: str) -> ssl.SSLSocket:
    """TLS takes ownership of raw; release it if the trusted fingerprint does not match."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    conn = context.wrap_socket(raw, server_hostname=host)
    try:
        verify_peer_pin(conn.getpeercert(binary_form=True), fingerprint)
    except (ValueError, ssl.SSLError):
        conn.close()
        raise
    return conn


def pinned_connection(host: str, port: int, fingerprint: str, timeout: float = 5.0) -> ssl.SSLSocket:
    with socket.create_connection((host, port), timeout=timeout) as raw:
        return pin_socket(raw, host, fingerprint)
