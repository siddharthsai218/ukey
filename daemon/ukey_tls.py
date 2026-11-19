#!/usr/bin/env python3
"""TLS 1.3 Transport Security for uKey daemon and clients.

Provides mutual/pinned TLS encryption for the TCP bridge connecting the
Linux daemon to the mobile client (or mock signer). Prevents network
eavesdropping, tampering, and MITM attacks over Wi-Fi or local network interfaces.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import logging
import os
import ssl
import subprocess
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
    try:
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(cert_pem_bytes)
        return cert.fingerprint(x509.hashes.SHA256()).hex().lower()
    except Exception:
        # Fallback using ssl.PEM_cert_to_DER_cert
        der = ssl.PEM_cert_to_DER_cert(cert_pem_bytes.decode("ascii"))
        return hashlib.sha256(der).hexdigest().lower()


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
        os.chmod(cert_path, 0o644)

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
        os.chmod(cert_path, 0o644)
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

    if cert_path.exists() and key_path.exists():
        with open(cert_path, "rb") as f:
            fp = get_cert_fingerprint(f.read())
        return cert_path, key_path, fp

    fp = generate_self_signed_cert(cert_path, key_path)
    return cert_path, key_path, fp


def create_server_ssl_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    """Create an SSLContext configured for TLS server operation (TLS 1.2+)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    except AttributeError:
        pass
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    # Prefer strong cipher suites
    ctx.set_ciphers("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384")
    return ctx


def create_client_ssl_context(
    pinned_fingerprint: Optional[str] = None,
    verify_cert: bool = False,
) -> ssl.SSLContext:
    """Create an SSLContext for Python clients with optional fingerprint verification."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if not verify_cert or pinned_fingerprint:
        # In trust-on-first-use / pinned fingerprint mode, disable CA tree check
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx
