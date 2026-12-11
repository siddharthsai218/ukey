"""Publish a reachable TLS signer through the system Avahi daemon."""
import ipaddress
import json
from pathlib import Path
import re
import socket
import subprocess
import time


def lan_address():
    """Prefer the Wi-Fi adapter even when a VPN owns the default route."""
    try:
        result = subprocess.run(["ip", "-j", "-4", "addr", "show", "up", "scope", "global"],
                                capture_output=True, timeout=1, check=True)
        candidates = []
        for interface in json.loads(result.stdout):
            name = interface["ifname"]
            sysfs = Path("/sys/class/net") / name
            rank = 0 if (sysfs / "wireless").exists() else 1 if (sysfs / "device").exists() else 2
            for info in interface.get("addr_info", []):
                address = ipaddress.IPv4Address(info["local"])
                if info.get("scope") == "global" and not address.is_loopback:
                    candidates.append((rank, str(address)))
        if candidates:
            return min(candidates)[1]
    except (OSError, subprocess.SubprocessError, KeyError, ValueError):
        pass
    return socket.gethostname().split(".")[0] + ".local"


class ServicePublisher:
    """Accessed under the bridge's listener lock. Avahi tracks interface changes."""
    def __init__(self):
        self.process = None
        self.retry_at = 0.0
        self.status = "waiting"

    def refresh(self, port, fingerprint):
        if self.process is not None and self.process.poll() is None:
            self.status = "available"
            return
        if self.process is not None:
            self.status = "unavailable"
        self.process = None
        now = time.monotonic()
        if now < self.retry_at:
            return
        self.retry_at = now + 5
        label = "uKey " + re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname())[:52]
        try:
            self.process = subprocess.Popen(
                ["avahi-publish-service", "--", label, "_ukey._tcp", str(port), "fp=" + fingerprint],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            self.status = "waiting"
        except OSError:
            self.status = "unavailable"

    def stop(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
            self.process = None
        self.retry_at = 0.0
        self.status = "waiting"
