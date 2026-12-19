#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

"""Server-side MyStorage bridge for encrypted Vaultwerk backups."""

from contextlib import closing
from http.client import HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlencode, urlsplit
import hmac
import os
import re
import socket
import threading


BUCKET = "vaultwerk-backups"
MAX_BACKUP = 528 * 1024 * 1024
CHUNK_BYTES = 65536
KDBX_SIGNATURE = bytes.fromhex("03d9a29a67fb4bb5")
BACKUP_NAME = re.compile(r"Vaultwerk-[A-Za-z0-9-]{1,100}\.vwbak")
# Total time a client may take to send its request line and headers, and then to finish the
# whole authenticated transfer. Per-operation socket timeouts alone let a client that trickles
# one byte at a time hold a concurrency slot forever.
HEADER_DEADLINE = 30
REQUEST_DEADLINE = 30 * 60


def backup_route(method, raw_target):
    target = urlsplit(raw_target)
    if target.scheme or target.netloc or target.fragment:
        return None
    if method == "GET" and target.path == "/v1/status" and not target.query:
        return target.path
    if method == "GET" and target.path == "/v1/list":
        items = parse_qsl(target.query, keep_blank_values=True, max_num_fields=6)
        params = dict(items)
        if (
            len(params) != len(items)
            or params.get("bucket") != BUCKET
            or set(params) - {"bucket", "limit", "cursor"}
            or not re.fullmatch(r"[1-9][0-9]{0,2}", params.get("limit", "100"))
            or len(params.get("cursor", "")) > 1024
        ):
            return None
        return target.path + "?" + urlencode(params)
    prefix = f"/v1/o/{BUCKET}/"
    if (
        method in {"GET", "PUT"}
        and not target.query
        and target.path.startswith(prefix)
        and BACKUP_NAME.fullmatch(target.path[len(prefix):])
    ):
        return target.path
    return None


class BackupGateway(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        # The reverse proxy can log status and duration without authorization.
        return

    def do_GET(self):
        self.transfer()

    def do_PUT(self):
        self.transfer()

    def setup(self):
        self.request.settimeout(45)
        self._deadline = None
        self.arm_deadline(getattr(self.server, "header_deadline", HEADER_DEADLINE))
        super().setup()

    def finish(self):
        try:
            super().finish()
        finally:
            self.arm_deadline(None)

    def arm_deadline(self, seconds):
        """Cut the connection once the deadline passes, interrupting any blocked read or write."""
        if self._deadline is not None:
            self._deadline.cancel()
            self._deadline = None
        if seconds is not None:
            self._deadline = threading.Timer(seconds, self.expire)
            self._deadline.daemon = True
            self._deadline.start()

    def expire(self):
        try:
            self.request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def transfer(self):
        headers = self.headers.get_all("Authorization", [])
        authorization = headers[0].encode("utf-8") if len(headers) == 1 else b""
        if not hmac.compare_digest(authorization, self.server.desktop_key):
            self.send_error(401)
            return
        self.arm_deadline(getattr(self.server, "request_deadline", REQUEST_DEADLINE))

        try:
            route = backup_route(self.command, self.path)
        except ValueError:
            route = None
        if route is None:
            self.send_error(404)
            return
        if self.headers.get_all("Transfer-Encoding"):
            self.send_error(400)
            return

        count = 0
        prefix = b""
        if self.command == "GET":
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) > 1 or (len(lengths) == 1 and lengths[0].strip() != "0"):
                self.send_error(400)
                return
        elif self.command == "PUT":
            lengths = self.headers.get_all("Content-Length", [])
            size = lengths[0] if len(lengths) == 1 else ""
            if not re.fullmatch(r"[0-9]{1,10}", size):
                self.send_error(411)
                return
            count = int(size)
            if not len(KDBX_SIGNATURE) < count <= MAX_BACKUP:
                self.send_error(413)
                return
            prefix = self.rfile.read(len(KDBX_SIGNATURE))
            if prefix != KDBX_SIGNATURE:
                self.send_error(415)
                return
            # Backups are write-once: never replace an existing name. Check first, and also send
            # If-None-Match: * so a store that supports conditional writes rejects a racing upload.
            try:
                exists = self.backup_exists(route)
            except (HTTPException, OSError, ValueError):
                exists = None
            if exists is None:
                self.send_error(502)
                return
            if exists:
                self.send_error(409)
                return

        sent_response = False
        try:
            with closing(HTTPSConnection(self.server.upstream_host, self.server.upstream_port, timeout=45)) as upstream:
                upstream.putrequest(self.command, route, skip_accept_encoding=True)
                upstream.putheader("Authorization", self.server.upstream_key)
                if self.command == "PUT":
                    upstream.putheader("Content-Type", "application/octet-stream")
                    upstream.putheader("X-Visibility", "private")
                    upstream.putheader("If-None-Match", "*")
                    upstream.putheader("Content-Length", str(count))
                upstream.endheaders()
                if prefix:
                    upstream.send(prefix)
                    remaining = count - len(prefix)
                    while remaining:
                        block = self.rfile.read(min(remaining, CHUNK_BYTES))
                        if not block:
                            return
                        upstream.send(block)
                        remaining -= len(block)
                result = upstream.getresponse()
                if self.command == "PUT" and result.status in (409, 412):
                    self.send_error(409)
                    return
                if result.status < 200 or result.status >= 300:
                    self.send_error(502 if result.status < 400 or result.status >= 500 else result.status)
                    return
                lengths = result.headers.get_all("Content-Length", [])
                download = self.command == "GET" and route.startswith(f"/v1/o/{BUCKET}/")
                limit = MAX_BACKUP if download else 1024 * 1024
                buffered = None
                if lengths:
                    if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]) or int(lengths[0]) > limit:
                        self.send_error(502)
                        return
                    length = int(lengths[0])
                elif download:
                    self.send_error(502)
                    return
                else:
                    buffered = result.read(limit + 1)
                    if len(buffered) > limit:
                        self.send_error(502)
                        return
                    length = len(buffered)
                self.send_response(result.status)
                self.send_header("Content-Type", "application/octet-stream" if download else "application/json")
                self.send_header("Content-Length", str(length))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                sent_response = True
                if buffered is not None:
                    self.wfile.write(buffered)
                    return
                remaining = length
                while remaining:
                    block = result.read(min(remaining, CHUNK_BYTES))
                    if not block:
                        break
                    self.wfile.write(block)
                    remaining -= len(block)
        except (HTTPException, OSError, ValueError):
            if not sent_response:
                self.send_error(502)

    def backup_exists(self, route):
        """Return True or False for an upstream object, or None when the store cannot say."""
        with closing(HTTPSConnection(self.server.upstream_host, self.server.upstream_port, timeout=45)) as upstream:
            upstream.putrequest("GET", route, skip_accept_encoding=True)
            upstream.putheader("Authorization", self.server.upstream_key)
            upstream.endheaders()
            status = upstream.getresponse().status
        if status == 404:
            return False
        if 200 <= status < 300:
            return True
        return None


class BoundedGatewayServer(ThreadingHTTPServer):
    daemon_threads = True
    header_deadline = HEADER_DEADLINE
    request_deadline = REQUEST_DEADLINE

    def __init__(self, server_address, handler_class, max_concurrency=16):
        super().__init__(server_address, handler_class)
        self._slots = threading.BoundedSemaphore(max_concurrency)

    def process_request(self, request, client_address):
        # Take a slot before a handler thread exists, so excess connections cost no thread and
        # are closed at once instead of queueing behind slow clients.
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def main():
    url = urlsplit(os.environ.get("MYSTORAGE_URL", ""))
    upstream = os.environ.get("MYSTORAGE_TOKEN", "")
    desktop = os.environ.get("VAULTWERK_GATEWAY_KEY", "")
    if (
        url.scheme != "https" or not url.hostname or url.username or url.password
        or url.path not in ("", "/") or url.query or url.fragment
        or not upstream or len(desktop) < 32 or not upstream.isascii() or not desktop.isascii()
        or hmac.compare_digest(upstream, desktop) or any(character.isspace() for character in upstream + desktop)
    ):
        raise SystemExit("Configure the MyStorage HTTPS origin and two separate gateway credentials.")
    port = int(os.environ.get("VAULTWERK_GATEWAY_PORT", "8793"))
    with BoundedGatewayServer(("127.0.0.1", port), BackupGateway) as server:
        server.upstream_host = url.hostname
        server.upstream_port = url.port
        server.upstream_key = "Bearer " + upstream
        server.desktop_key = ("Bearer " + desktop).encode("utf-8")
        server.serve_forever()


if __name__ == "__main__":
    main()
