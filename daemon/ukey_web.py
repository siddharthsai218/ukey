"""Authenticated, loopback-only uKey hub. Launch links come from private local IPC."""
from __future__ import annotations

import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
from pathlib import Path
import secrets
import threading
import time

from ukey_control import ControlError, PairingControl

LOG = logging.getLogger("ukey.web")
ASSETS = Path(__file__).with_name("hub")
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/hub.js": ("hub.js", "text/javascript; charset=utf-8"),
    "/hub.css": ("hub.css", "text/css; charset=utf-8"),
}
ACTIONS = {"/api/pair": "pair", "/api/devices/revoke": "revoke", "/api/toggle": "toggle",
           "/api/auto-lock": "auto-lock", "/api/wireless": "wireless"}


def invitation_qr(invitation: dict) -> list[list[bool]] | None:
    """Return a local QR matrix; manual entry remains available without the renderer."""
    try:
        import qrcode
    except ImportError:
        return None
    code = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=4)
    code.add_data(json.dumps(invitation, separators=(",", ":"), ensure_ascii=True))
    code.make(fit=True)
    return code.get_matrix()


class UKeyWebServer:
    def __init__(self, control: PairingControl, port: int = 8444):
        self.control = control
        self.port = port
        self.server = None
        self._links: dict[str, float] = {}
        self._sessions: dict[str, float] = {}
        self._guard = threading.Lock()

    def get_status_payload(self) -> dict:
        return self.control.dispatch({"action": "status"})

    @staticmethod
    def _issue(store: dict[str, float], ttl: int) -> str:
        now = time.monotonic()
        for key in list(store):
            if store[key] <= now:
                del store[key]
        if len(store) >= 32:
            del store[next(iter(store))]
        secret = secrets.token_urlsafe(32)
        store[secret] = now + ttl
        return secret

    def issue_link(self) -> str:
        with self._guard:
            if self.server is None:
                raise ControlError("Browser hub unavailable. Use ukey menu or ukey pair.")
            code = self._issue(self._links, 60)
            return f"http://127.0.0.1:{self.port}/#open={code}"

    def exchange(self, code: str) -> str | None:
        with self._guard:
            if self._links.pop(code, 0) > time.monotonic():
                return self._issue(self._sessions, 8 * 3600)
            return None

    def authorized(self, session: str) -> bool:
        with self._guard:
            return self._sessions.get(session, 0) > time.monotonic()

    def logout(self, session: str) -> None:
        with self._guard:
            self._sessions.pop(session, None)

    def start(self) -> None:
        try:
            try:
                server = ThreadingHTTPServer(("127.0.0.1", self.port), DashboardHandler)
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE:
                    raise
                # Other Unix users or services can own the default port.
                server = ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler)
            server.hub = self
            self.port = server.server_port
            threading.Thread(target=server.serve_forever, args=(0.1,),
                             name="ukey-web", daemon=True).start()
            with self._guard:
                self.server = server
        except OSError as exc:
            LOG.warning("Hub unavailable (%s). Use terminal controls.", exc)

    def stop(self) -> None:
        with self._guard:
            server, self.server = self.server, None
            self._links.clear()
            self._sessions.clear()
        if server:
            server.shutdown()
            server.server_close()


class DashboardHandler(BaseHTTPRequestHandler):
    def setup(self) -> None:
        self.request.settimeout(5)
        super().setup()

    def log_message(self, format: str, *args) -> None:
        pass

    @property
    def hub(self) -> UKeyWebServer:
        return self.server.hub

    def respond(self, status: int, body: bytes, mime: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status: int, data: dict) -> None:
        self.respond(status, json.dumps(data).encode(), "application/json")

    def local(self, *, mutation: bool = False) -> bool:
        host = self.headers.get("Host", "")
        valid = host in {f"127.0.0.1:{self.hub.port}", f"localhost:{self.hub.port}"}
        if mutation:
            valid = valid and self.headers.get("Origin") == "http://" + host
            valid = valid and self.headers.get("Sec-Fetch-Site", "same-origin") == "same-origin"
        if not valid:
            self.send_json(403, {"error": "Open the hub from this laptop using ukey hub."})
        return valid

    def session(self) -> str:
        auth = self.headers.get("Authorization", "").split(" ", 1)
        if len(auth) == 2 and auth[0] == "Bearer" and self.hub.authorized(auth[1]):
            return auth[1]
        self.send_json(401, {"error": "Unlock this hub with ukey hub."})
        return ""

    def do_GET(self) -> None:
        if not self.local():
            return
        if self.path in FILES:
            path, mime = FILES[self.path]
            self.respond(200, (ASSETS / path).read_bytes(), mime)
        elif self.path == "/api/status":
            if self.session():
                self.send_json(200, self.hub.get_status_payload())
        else:
            self.send_json(404, {"error": "Unknown page"})

    def do_POST(self) -> None:
        if not self.local(mutation=True):
            return
        session = ""
        if self.path != "/api/session":
            session = self.session()
            if not session:
                return
        try:
            length = int(self.headers.get("Content-Length", ""))
            if not 0 < length <= 2048 or self.headers.get_content_type() != "application/json":
                raise ValueError
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError
        except (ValueError, UnicodeError, RecursionError):
            self.send_json(400, {"error": "Expected a JSON control request"})
            return
        if self.path == "/api/session":
            code = data.get("code")
            token = self.hub.exchange(code) if isinstance(code, str) else None
            if token:
                self.send_json(200, {"session": token})
            else:
                self.send_json(403, {"error": "Launch link expired. Run ukey hub again."})
            return
        if self.path == "/api/logout":
            self.hub.logout(session)
            self.send_json(200, {"locked": True})
            return
        action = ACTIONS.get(self.path)
        if action is None:
            self.send_json(404, {"error": "Unknown control"})
            return
        try:
            result = self.hub.control.dispatch({**data, "action": action})
            if action == "pair":
                result["qr"] = invitation_qr(result["invitation"])
        except ControlError as exc:
            self.send_json(400, {"error": str(exc)})
        except (ValueError, RuntimeError, OSError):
            self.send_json(503, {"error": "Could not apply that change. Run ukey doctor on the laptop."})
        else:
            self.send_json(200, result)
