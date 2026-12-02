"""Owner-only local pairing controls for the Fedora daemon and ukey CLI."""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import stat
import struct
import threading
from typing import Callable


class ControlError(RuntimeError):
    """An actionable local control or transport error."""


def control_directory() -> Path:
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        return Path(runtime) / "ukey"
    runtime_path = Path(f"/run/user/{os.getuid()}")
    if runtime_path.is_dir():
        return runtime_path / "ukey"
    return Path(f"/tmp/ukey-control-{os.getuid()}")


def _check_directory(directory: Path) -> None:
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ControlError(f"Expected an owner-only control directory at {directory}")


def _owned_peer(sock: socket.socket) -> bool:
    credentials = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", credentials)[1] == os.getuid()


def _encode(data: dict) -> bytes:
    return (json.dumps(data, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n").encode()


def _read(stream, limit: int) -> dict:
    line = stream.readline(limit + 1)
    if len(line) > limit or not line.endswith(b"\n"):
        raise ValueError("Incomplete control message")
    value = json.loads(line)
    if not isinstance(value, dict):
        raise ValueError("Invalid control message")
    return value


class _LocalServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def verify_request(self, request, client_address) -> bool:
        return _owned_peer(request)


class _Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.connection.settimeout(4)
        try:
            request = _read(self.rfile, 2048)
            response = self.server.control.dispatch(request)
        except ControlError as exc:
            response = {"error": str(exc)}
        except (ValueError, UnicodeError, RecursionError):
            response = {"error": "Invalid control request"}
        except (RuntimeError, OSError):
            response = {"error": "The daemon could not complete the request. Check ukey logs."}
        try:
            self.wfile.write(_encode(response))
        except OSError:
            pass  # The terminal closed before the reply.


class PairingControl:
    def __init__(self, create_invitation: Callable, revoke_signer: Callable, list_devices: Callable,
                 directory: Path | None = None, *, status: Callable | None = None,
                 set_enabled: Callable | None = None, set_auto_lock: Callable | None = None,
                 set_wireless: Callable | None = None, browser_link: Callable | None = None) -> None:
        self.invite = create_invitation
        self.revoke = revoke_signer
        self.devices = list_devices
        self.status = status
        self.settings = {"toggle": set_enabled, "auto-lock": set_auto_lock, "wireless": set_wireless}
        self.browser_link = browser_link
        self.directory = directory or control_directory()
        self._server = None
        self._lockfile = None
        self._thread = None

    def dispatch(self, request: dict) -> dict:
        action = request.get("action")
        if action == "browser" and self.browser_link:
            return {"url": self.browser_link()}
        if action == "status" and self.status:
            return self.status()
        if isinstance(action, str) and action in self.settings:
            value = request.get("enabled")
            if type(value) is not bool or self.settings[action] is None:
                raise ControlError("Expected an available setting and a boolean value")
            self.settings[action](value)
            return {"enabled": value}
        if action == "pair":
            rotate = request.get("new", False)
            if type(rotate) is not bool:
                raise ControlError("Expected a boolean rotation flag")
            try:
                invitation = self.invite(rotate)
            except ValueError as exc:
                raise ControlError("Pairing is unavailable. Wait one minute before retrying.") from exc
            return {"invitation": invitation}
        if action == "devices":
            return {"devices": self.devices()}
        if action == "revoke":
            device_id = request.get("id")
            if not isinstance(device_id, str) or not re.fullmatch(r"[a-f0-9]{12}", device_id):
                raise ControlError("Use the 12-character ID from ukey devices")
            if not self.revoke(device_id):
                raise ControlError("This device is no longer paired")
            return {"revoked": True}
        raise ControlError("Unknown local pairing control")

    def start(self) -> None:
        directory = self.directory
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _check_directory(directory)
        lock = (directory / "control.lock").open("a")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            lock.close()
            raise ControlError("Another daemon already owns the uKey control socket")
        self._lockfile = lock
        path = directory / "control.sock"
        try:
            if path.exists() or path.is_symlink():
                if not stat.S_ISSOCK(path.lstat().st_mode):
                    raise ControlError(f"Unexpected file at {path}")
                path.unlink()
            self._server = _LocalServer(str(path), _Handler)
            self._server.control = self
            path.chmod(0o600)
            thread = threading.Thread(target=self._server.serve_forever, args=(0.1,),
                                      name="ukey-pairing-control", daemon=True)
            thread.start()
            self._thread = thread
        except BaseException:
            self.stop()
            raise

    def stop(self) -> None:
        if self._server:
            if self._thread:
                self._server.shutdown()
                self._thread.join()
                self._thread = None
            self._server.server_close()
            (self.directory / "control.sock").unlink(missing_ok=True)
            self._server = None
        if self._lockfile:
            self._lockfile.close()
            self._lockfile = None


def pairing_request(action: str, **args) -> dict:
    directory = control_directory()
    try:
        _check_directory(directory)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(5)
            connection.connect(str(directory / "control.sock"))
            if not _owned_peer(connection):
                raise ControlError("The control server belongs to a different Linux user")
            connection.sendall(_encode({"action": action, **args}))
            with connection.makefile("rb") as stream:
                response = _read(stream, 1024 * 1024)
    except (OSError, ValueError) as exc:
        raise ControlError("Pairing controls are unavailable. Check systemctl --user status ukey.service "
                           "and ukey logs. Start the updated service, then retry.") from exc
    if "error" in response:
        raise ControlError(response["error"])
    return response
