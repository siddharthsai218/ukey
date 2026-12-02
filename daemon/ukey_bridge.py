"""Pinned TLS signer transport and request lifecycle."""
import json
import logging
import select
import socket
import threading
import time
from typing import Any, Callable, Optional

from ukey_discovery import ServicePublisher
from ukey_pairing import PairingManager
from ukey_tls import create_server_ssl_context, get_or_create_tls_cert

LOG = logging.getLogger("ukey.bridge")


class SignerError(Exception):
    pass


class SignerCancelled(Exception):
    pass


class SignerBridge:
    def __init__(
        self, host: str, port: int, connect_timeout: float = 8.0, *,
        pairing_manager: PairingManager,
        on_disconnect: Optional[Callable[[], None]] = None,
        on_connect: Optional[Callable[[], None]] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.connect_timeout = connect_timeout
        self.pairing_manager = pairing_manager
        self.on_disconnect = on_disconnect
        self.on_connect = on_connect
        self.peer_ip = ""
        self.peer_device_name = ""
        self.fingerprint = ""
        self._peer_id = ""
        self._server = None
        self.publisher = ServicePublisher()
        self._context = None
        self._conn = None
        self._conn_cond = threading.Condition()
        self._io_lock = threading.Lock()
        self._tls_io = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._request_id = 0
        self._response = None
        self._pending_id = None

    @property
    def connected(self) -> bool:
        with self._conn_cond:
            return self._conn is not None

    def start(self) -> None:
        cert, key, self.fingerprint = get_or_create_tls_cert(self.pairing_manager.path.parent)
        self._context = create_server_ssl_context(cert, key)
        if self.pairing_manager.accepting:
            self.open_listener()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True, name="signer-accept")
        self._thread.start()

    def open_listener(self) -> None:
        with self._conn_cond:
            if self._server is not None:
                return
            server = socket.create_server((self.host, self.port), backlog=8)
            server.settimeout(0.5)
            self._server = server
            self._conn_cond.notify_all()

    def _close_listener(self):
        if self._server is not None:
            self._close(self._server)
            self._server = None
        self.publisher.stop()

    def rebind(self, host):
        with self._conn_cond:
            if host == self.host:
                return
            original = self.host
            self._close_listener()
            self.host = host
            try:
                if self.pairing_manager.accepting:
                    self.open_listener()
            except OSError:
                self.host = original
                if self.pairing_manager.accepting:
                    self.open_listener()
                raise
            if host == "127.0.0.1" and self.peer_ip != host:
                self._drop_conn(self._conn)
            self._conn_cond.notify_all()

    def _authenticate(self, conn, addr, listener=None) -> None:
        msg = bytearray()
        deadline = time.monotonic() + 3
        while b"\n" not in msg and len(msg) < 4096:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            conn.settimeout(remaining)
            chunk = conn.recv(min(1024, 4096 - len(msg)))
            if not chunk:
                return
            msg.extend(chunk)
        if not msg.endswith(b"\n"):
            return
        request = json.loads(msg)
        if not isinstance(request, dict):
            return
        name = request.get("device_name", "Android Phone")
        if not isinstance(name, str):
            return
        name = "".join(c for c in name if c.isprintable())[:64]
        with self._conn_cond:
            if self._stop.is_set() or (listener is not None and self._server is not listener):
                return
            action = request.get("action")
            if action == "pair" and isinstance(request.get("pin"), str):
                token = self.pairing_manager.pair_with_pin(request["pin"], name)
                reply = {"status": "ok", "token": token} if token else {"status": "error", "error": "invalid_pin"}
            elif action == "auth":
                token = request.get("token")
                if self.pairing_manager.verify_token(token):
                    reply = {"status": "ok"}
                else:
                    token = None
                    reply = {"status": "error", "error": "unauthorized"}
            else:
                return
            if token:
                reply["heartbeat"] = True
            conn.sendall(json.dumps(reply).encode() + b"\n")
            if not token:
                return
            old = self._conn
            self._conn = conn
            self._pending_id = None
            self.peer_ip = addr[0]
            self.peer_device_name = name
            self._peer_id = self.pairing_manager.hash_token(token)[:12]
            self._response = None
            self._conn_cond.notify_all()
        if old:
            self._close(old)
        conn.settimeout(2)
        threading.Thread(target=self._read_replies, args=(conn,), daemon=True, name="signer-reader").start()
        if self.on_connect:
            self.on_connect()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            with self._conn_cond:
                server = self._server
                if server is None:
                    self._conn_cond.wait(0.5)
                    continue
                if not self.pairing_manager.accepting:
                    self._close_listener()
                    continue
                if self.host == "0.0.0.0":
                    self.publisher.refresh(server.getsockname()[1], self.fingerprint)
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    return
                continue
            self._admit(conn, addr, server)

    def _admit(self, raw, addr, listener=None) -> None:
        conn = raw
        try:
            raw.settimeout(3)
            if raw.family in (socket.AF_INET, socket.AF_INET6):
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn = self._context.wrap_socket(raw, server_side=True)
            self._authenticate(conn, addr, listener)
        except (OSError, ValueError, UnicodeError, RecursionError):
            LOG.debug("Rejected incomplete signer connection")
        finally:
            with self._conn_cond:
                if self._conn is not conn:
                    conn.close()

    def _read_replies(self, conn) -> None:
        buffer = bytearray()
        try:
            while not self._stop.is_set():
                with self._tls_io:
                    pending = conn.pending()
                if not pending and not select.select([conn], [], [], 0.5)[0]:
                    continue
                with self._tls_io:
                    chunk = conn.recv(8192)
                if not chunk:
                    return
                buffer.extend(chunk)
                if len(buffer) > 65536:
                    return
                while b"\n" in buffer:
                    line, _, tail = buffer.partition(b"\n")
                    buffer = bytearray(tail)
                    response = json.loads(line)
                    if not isinstance(response, dict):
                        return
                    if set(response) == {"ping"} and type(response["ping"]) is int:
                        with self._tls_io:
                            conn.sendall(json.dumps({"pong": response["ping"]}).encode() + b"\n")
                        continue
                    with self._conn_cond:
                        if self._conn is not conn:
                            return
                        if self._pending_id is not None and response.get("id") == self._pending_id:
                            self._response = response
                            self._conn_cond.notify_all()
        except (ValueError, OSError, UnicodeError, RecursionError):
            pass
        finally:
            self._drop_conn(conn)

    @staticmethod
    def _close(conn):
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        conn.close()

    def _drop_conn(self, conn) -> None:
        with self._conn_cond:
            if conn is None or self._conn is not conn:
                return
            self._conn = None
            self.peer_ip = self.peer_device_name = self._peer_id = ""
            self._pending_id = None
            self._response = None
            self._conn_cond.notify_all()
        self._close(conn)
        if self.on_disconnect:
            self.on_disconnect()

    def revoke(self, device_id: str) -> bool:
        with self._conn_cond:
            if not self.pairing_manager.revoke_device(device_id):
                return False
            if self._peer_id == device_id:
                self._drop_conn(self._conn)
            return True

    def request(self, payload: dict[str, Any], cancel: threading.Event, keepalive: Callable,
                timeout: float = 30.0) -> dict[str, Any]:
        with self._io_lock:
            deadline = time.monotonic() + self.connect_timeout
            with self._conn_cond:
                while self._conn is None:
                    if cancel.is_set():
                        raise SignerCancelled()
                    if self._stop.is_set() or time.monotonic() >= deadline:
                        raise SignerError("no signer connected")
                    keepalive()
                    self._conn_cond.wait(0.1)
                conn = self._conn
                self._request_id += 1
                self._pending_id = self._request_id
                self._response = None
            try:
                with self._tls_io:
                    conn.sendall(json.dumps(dict(payload, id=self._request_id)).encode() + b"\n")
                deadline = time.monotonic() + timeout
                with self._conn_cond:
                    while self._conn is conn:
                        if cancel.is_set():
                            raise SignerCancelled()
                        if self._response is not None:
                            response, self._response = self._response, None
                            self._pending_id = None
                            break
                        if time.monotonic() >= deadline:
                            raise SignerError("timed out waiting for phone approval")
                        keepalive()
                        self._conn_cond.wait(0.1)
                    else:
                        raise SignerError("phone disconnected")
            except (OSError, SignerCancelled, SignerError) as exc:
                self._drop_conn(conn)
                if isinstance(exc, OSError):
                    raise SignerError("phone disconnected") from exc
                raise
            if "error" in response:
                if response["error"] == "user_cancelled":
                    raise SignerCancelled()
                raise SignerError("phone declined the signing request")
            return response

    def stop(self) -> None:
        self._stop.set()
        with self._conn_cond:
            self._close_listener()
            self._conn_cond.notify_all()
            self._drop_conn(self._conn)
        if self._thread:
            self._thread.join(timeout=1)
