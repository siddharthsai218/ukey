#!/usr/bin/env python3
"""Single-use pairing invitations and hashed credentials for the pinned TLS bridge."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import tempfile
import threading
import time
from functools import wraps
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Optional

LOG = logging.getLogger("ukey.pairing")

DEFAULT_PAIRING_PATH = "~/.config/ukey/pairing.json"


def synchronized(method):
    @wraps(method)
    def locked(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return locked


def persist_change(method):
    """Roll back uncommitted state if an atomic write fails before replacement."""
    @wraps(method)
    def transaction(self, *args, **kwargs):
        with self._lock:
            before = (self._pin, self._pin_created_at, self._failed_pin_attempts,
                      self._pin_lockout_until, self._paired_devices.copy())
            try:
                return method(self, *args, **kwargs)
            except OSError:
                (self._pin, self._pin_created_at, self._failed_pin_attempts,
                 self._pin_lockout_until, self._paired_devices) = before
                # If replacement already happened, durable state is authoritative.
                if self.path.exists():
                    self.load()
                raise
    return transaction


@dataclass
class PairedDevice:
    device_name: str
    token_hash: str
    created_at: float
    last_seen_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PairingManager:
    """Owns the invitation and device registration records for one daemon."""

    def __init__(self, path: Optional[Path | str] = None) -> None:
        if path is None:
            self.path = Path(os.environ.get("UKEY_PAIRING_PATH", DEFAULT_PAIRING_PATH)).expanduser()
        else:
            self.path = Path(path).expanduser()

        self._lock = threading.RLock()
        self._pin: str = ""
        self._pin_created_at: float = 0.0
        self._failed_pin_attempts: int = 0
        self._pin_lockout_until: float = 0.0
        self._paired_devices: dict[str, PairedDevice] = {}  # token_hash -> PairedDevice
        self.load()

    @property
    @synchronized
    def paired_count(self) -> int:
        return len(self._paired_devices)

    @property
    @synchronized
    def accepting(self) -> bool:
        return bool(self._paired_devices or (self._pin and 0 <= time.time() - self._pin_created_at < 900))

    @synchronized
    def load(self) -> None:
        """Load paired devices and active PIN from disk."""
        if not self.path.exists():
            return
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if data.get("version", 1) == 1:
                # Older tokens and invitations were exchanged over plaintext.
                self.save()
                LOG.info("Please pair again to upgrade the signer connection to TLS")
                return
            if data.get("version") != 2:
                raise ValueError("unrecognized pairing file version")
            self._pin = data.get("active_pin", "")
            self._pin_created_at = float(data.get("pin_created_at", 0.0))
            self._failed_pin_attempts = int(data.get("failed_pin_attempts", 0))
            self._pin_lockout_until = float(data.get("pin_lockout_until", 0.0))
            self._paired_devices.clear()
            for thash, dev in data.get("paired_devices", {}).items():
                self._paired_devices[thash] = PairedDevice(
                    device_name=dev.get("device_name", "Unknown Phone"),
                    token_hash=thash,
                    created_at=float(dev.get("created_at", 0.0)),
                    last_seen_at=float(dev.get("last_seen_at", 0.0)),
                )
        except Exception as exc:
            raise ValueError(f"Cannot load pairing data from {self.path}") from exc

    @synchronized
    def save(self) -> None:
        """Atomically persist pairing data to disk."""
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        payload = {
            "version": 2,
            "active_pin": self._pin,
            "pin_created_at": self._pin_created_at,
            "failed_pin_attempts": self._failed_pin_attempts,
            "pin_lockout_until": self._pin_lockout_until,
            "paired_devices": {thash: dev.to_dict() for thash, dev in self._paired_devices.items()},
        }
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", dir=self.path.parent, delete=False, encoding="utf-8") as output:
                temp_path = Path(output.name)
                json.dump(payload, output, indent=2)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temp_path, self.path)
            dir_fd = os.open(self.path.parent, os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)

    @persist_change
    def get_or_create_pin(self, force_new: bool = False) -> str:
        """Return the active single-use invitation, generating one if needed."""
        now = time.time()
        if now < self._pin_lockout_until:
            return ""
        if force_new or not self._pin or not 0 <= now - self._pin_created_at < 900:
            self._pin = secrets.token_hex(16)
            self._pin_created_at = now
            self._failed_pin_attempts = 0
            self._pin_lockout_until = 0.0
            self.save()
            LOG.info("Created a pairing invitation")
        return self._pin

    @staticmethod
    def hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @persist_change
    def pair_with_pin(self, pin: str, device_name: str = "Android Device") -> Optional[str]:
        """Redeem a live invitation and issue an independently revocable device token."""
        now = time.time()
        if now < self._pin_lockout_until:
            LOG.warning("Pairing attempt rejected: PIN entry temporarily locked out due to failed attempts")
            return None

        clean_pin = pin.strip().replace(" ", "")
        if not self._pin or not 0 <= now - self._pin_created_at < 900:
            return None
        if not clean_pin.isascii() or not hmac.compare_digest(clean_pin, self._pin):
            self._failed_pin_attempts += 1
            if self._failed_pin_attempts >= 5:
                self._pin_lockout_until = now + 60.0  # Lock out for 60 seconds
                self._pin = ""
                self._pin_created_at = 0.0
                self.save()
                LOG.warning("5 consecutive invalid PIN attempts! PIN invalidated and locked out for 60s")
            else:
                self.save()
                LOG.warning("Pairing attempt failed: invalid PIN provided (attempt %d/5)", self._failed_pin_attempts)
            return None

        # Reset failed attempts on success
        self._failed_pin_attempts = 0
        self._pin_lockout_until = 0.0

        # Expire the PIN once used for security
        self._pin = ""
        self._pin_created_at = 0.0

        # Generate persistent 256-bit device token
        raw_token = secrets.token_hex(32)
        thash = self.hash_token(raw_token)

        self._paired_devices[thash] = PairedDevice(
            device_name=device_name[:64],
            token_hash=thash,
            created_at=time.time(),
            last_seen_at=time.time(),
        )
        self.save()
        LOG.info("Successfully paired new device '%s' (hash: %s...)", device_name, thash[:8])
        return raw_token

    @synchronized
    def verify_token(self, token: str) -> bool:
        """Check if the provided device token is authorized."""
        if not token or not isinstance(token, str):
            return False
        thash = self.hash_token(token.strip())
        device = self._paired_devices.get(thash)
        if device is not None:
            device.last_seen_at = time.time()
            # Do not fsync on every single request, but update in memory
            return True
        return False

    @persist_change
    def revoke_device(self, token_prefix: str) -> bool:
        """Revoke authorization for a device by token hash prefix."""
        for thash in list(self._paired_devices.keys()):
            if token_prefix == thash[:12]:
                del self._paired_devices[thash]
                self.save()
                LOG.info("Revoked authorization for device with hash prefix %s", token_prefix)
                return True
        return False

    @persist_change
    def revoke_all(self) -> None:
        """Revoke all paired devices."""
        self._paired_devices.clear()
        self.save()
        LOG.info("Revoked all paired devices")

    @synchronized
    def list_devices(self) -> list[dict[str, Any]]:
        """Return a user-facing list of authorized devices."""
        result = []
        for thash, dev in self._paired_devices.items():
            result.append({
                "device_name": dev.device_name,
                "id": thash[:12],
                "created_at": dev.created_at,
                "last_seen_at": dev.last_seen_at,
            })
        return sorted(result, key=lambda x: x["created_at"], reverse=True)
