"""TLS fixtures for normal hosts and test runners without IP socket access."""
import io
import os
import select
import socket
import ssl
import threading

from ukey_tls import pinned_connection, verify_peer_pin


class PipeEndpoint:
    """One direction of each of two anonymous pipes, with socket-like timeouts."""

    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.timeout = 3

    def recv(self, size):
        if not select.select([self.reader], [], [], self.timeout)[0]:
            raise TimeoutError()
        return os.read(self.reader, size)

    def sendall(self, data):
        remaining = memoryview(data)
        while remaining:
            remaining = remaining[os.write(self.writer, remaining):]

    def fileno(self):
        return self.reader

    def settimeout(self, timeout):
        self.timeout = timeout

    def shutdown(self, how):
        if self.writer >= 0:
            os.close(self.writer)
            self.writer = -1

    def close(self):
        self.shutdown(socket.SHUT_WR)
        if self.reader >= 0:
            os.close(self.reader)
            self.reader = -1


class BioStream:
    """Transport OpenSSL MemoryBIO records over an anonymous kernel stream pair."""

    def __init__(self, raw, context, server):
        self.raw = raw
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.ssl = context.wrap_bio(self.incoming, self.outgoing, server_side=server)

    def _flush(self):
        while self.outgoing.pending:
            self.raw.sendall(self.outgoing.read())

    def _call(self, operation, *args):
        while True:
            try:
                value = operation(*args)
                self._flush()
                return value
            except ssl.SSLWantReadError:
                self._flush()
                data = self.raw.recv(16384)
                if data:
                    self.incoming.write(data)
                else:
                    self.incoming.write_eof()

    def recv(self, size):
        try:
            return self._call(self.ssl.read, size)
        except ssl.SSLEOFError:
            return b""

    def sendall(self, data):
        self._call(self.ssl.write, data)

    def pending(self):
        return self.ssl.pending()

    def fileno(self):
        return self.raw.fileno()

    def settimeout(self, timeout):
        self.raw.settimeout(timeout)

    def shutdown(self, how):
        self.raw.shutdown(how)

    def close(self):
        self.raw.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def makefile(self, mode="r"):
        peer = self

        class Reader(io.RawIOBase):
            def readable(self):
                return True

            def readinto(self, array):
                data = peer.recv(len(array))
                array[:len(data)] = data
                return len(data)

        return io.BufferedReader(Reader())


def connect_client(bridge, pin=None):
    fingerprint = pin or bridge.fingerprint
    try:
        bridge.open_listener()
    except PermissionError:
        # Some runners deny AF_INET and the SO_TYPE call made by SSLSocket.
        # Exercise real TLS records and the production authentication/RPC
        # handlers on a pair of anonymous streams in that environment.
        to_client, from_server = os.pipe()
        to_server, from_client = os.pipe()
        raw = PipeEndpoint(to_client, from_client)
        peer = PipeEndpoint(to_server, from_server)
        raw.settimeout(3)
        peer.settimeout(3)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        client = BioStream(raw, ctx, False)
        server = BioStream(peer, bridge._context, True)

        def handshake():
            try:
                server._call(server.ssl.do_handshake)
                bridge._authenticate(server, ("localhost", 0))
            except (OSError, ValueError):
                pass
            finally:
                with bridge._conn_cond:
                    if bridge._conn is not server:
                        server.close()

        threading.Thread(target=handshake, daemon=True).start()
        try:
            client._call(client.ssl.do_handshake)
            verify_peer_pin(client.ssl.getpeercert(binary_form=True), fingerprint)
            return client
        except BaseException:
            client.close()
            raise
    return pinned_connection("127.0.0.1", bridge._server.getsockname()[1], fingerprint, 3)
