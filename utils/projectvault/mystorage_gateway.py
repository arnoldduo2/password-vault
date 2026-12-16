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
import threading


BUCKET = "vaultwerk-backups"
MAX_BACKUP = 528 * 1024 * 1024
CHUNK_BYTES = 65536
KDBX_SIGNATURE = bytes.fromhex("03d9a29a67fb4bb5")
BACKUP_NAME = re.compile(r"Vaultwerk-[A-Za-z0-9-]{1,100}\.vwbak")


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
        super().setup()

    def transfer(self):
        headers = self.headers.get_all("Authorization", [])
        authorization = headers[0].encode("utf-8") if len(headers) == 1 else b""
        if not hmac.compare_digest(authorization, self.server.desktop_key):
            self.send_error(401)
            return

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

        sent_response = False
        try:
            with closing(HTTPSConnection(self.server.upstream_host, self.server.upstream_port, timeout=45)) as upstream:
                upstream.putrequest(self.command, route, skip_accept_encoding=True)
                upstream.putheader("Authorization", self.server.upstream_key)
                if self.command == "PUT":
                    upstream.putheader("Content-Type", "application/octet-stream")
                    upstream.putheader("X-Visibility", "private")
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


class BoundedGatewayServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, handler_class, max_concurrency=16):
        super().__init__(server_address, handler_class)
        self._slots = threading.Semaphore(max_concurrency)

    def process_request_thread(self, request, client_address):
        with self._slots:
            super().process_request_thread(request, client_address)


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
