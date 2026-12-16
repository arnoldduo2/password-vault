#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

import runpy
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from http.client import HTTPConnection, IncompleteRead
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch


gateway = runpy.run_path(str(Path(__file__).resolve().parents[2] / "utils/projectvault/mystorage_gateway.py"))
route = gateway["backup_route"]
path = "/v1/o/vaultwerk-backups/Vaultwerk-20261216-100101-example.vwbak"
desktop_key = "Bearer synthetic-desktop-key"
storage_key = "Bearer synthetic-storage-key"


@contextmanager
def serve(handler, tls=None, **options):
    with HTTPServer(("127.0.0.1", 0), handler) as server:
        for name, value in options.items():
            setattr(server, name, value)
        if tls is not None:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join(timeout=3)


class FakeStorage(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        return

    def reply(self, status, body, content_type="application/octet-stream"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body) + self.server.missing_bytes))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        self.server.last_headers = self.headers
        self.server.uploaded_path = self.path
        self.server.backup = self.rfile.read(int(self.headers["Content-Length"]))
        self.reply(201, b"{}", "application/json")

    def do_GET(self):
        self.server.last_headers = self.headers
        if self.path.startswith("/v1/list?"):
            name = getattr(self.server, "uploaded_path", path).rsplit("/", 1)[-1]
            self.reply(200, json.dumps({"items": [{"key": name}]}).encode(), "application/json")
        elif not self.server.backup:
            self.reply(404, b"")
        else:
            self.reply(200, self.server.backup)


def closed_by_peer(connection):
    try:
        return connection.recv(1) == b""
    except (ConnectionResetError, ConnectionAbortedError):
        return True


class BackupGatewayTests(unittest.TestCase):
    def test_valid_backup_requires_named_private_bucket(self):
        self.assertEqual(route("GET", path), path)
        self.assertEqual(route("PUT", path), path)
        self.assertIsNone(route("DELETE", path))
        self.assertIsNone(route("GET", path.replace("vaultwerk-backups", "other-bucket")))

    def test_list_normalizes_query_and_rejects_duplicate_bucket(self):
        path = "/v1/list?bucket=vaultwerk-backups&limit=100&cursor=example%3D"
        self.assertEqual(route("GET", path), path)
        self.assertIsNone(route("GET", path + "&bucket=other"))
        self.assertIsNone(route("GET", path + "&visibility=public"))

    def test_rejects_absolute_and_traversal_targets(self):
        self.assertIsNone(route("GET", "https://localhost/v1/status"))
        self.assertIsNone(route("GET", "/v1/o/vaultwerk-backups/%2e%2e/Vaultwerk-a.vwbak"))
        self.assertIsNone(route("GET", "/v1/sign"))

    def test_authenticated_private_backup_round_trip(self):
        blob = gateway["KDBX_SIGNATURE"] + bytes(range(256)) * 1024
        with serve(FakeStorage, backup=b"", missing_bytes=0) as storage:
            with self.connect_gateway(storage) as client:
                client.request("PUT", path, body=blob, headers={"Authorization": desktop_key, "X-Visibility": "public"})
                response = client.getresponse()
                self.assertEqual(response.status, 201)
                response.read()
                self.assertEqual(storage.backup, blob)
                self.assertEqual(storage.last_headers["Authorization"], storage_key)
                self.assertEqual(storage.last_headers["X-Visibility"], "private")
                self.assertEqual(storage.last_headers["If-None-Match"], "*")
                client.request("GET", "/v1/list?bucket=vaultwerk-backups&limit=1", headers={"Authorization": desktop_key})
                response = client.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(json.load(response)["items"][0]["key"], path.rsplit("/", 1)[-1])
                client.request("GET", path, headers={"Authorization": desktop_key})
                response = client.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), blob)

    def test_upload_never_replaces_an_existing_backup(self):
        original = gateway["KDBX_SIGNATURE"] + b"original-backup"
        with serve(FakeStorage, backup=original, missing_bytes=0) as storage:
            with self.connect_gateway(storage) as client:
                client.request("PUT", path, body=gateway["KDBX_SIGNATURE"] + b"replacement",
                               headers={"Authorization": desktop_key})
                response = client.getresponse()
                self.assertEqual(response.status, 409)
                response.read()
            self.assertEqual(storage.backup, original)
            self.assertFalse(hasattr(storage, "uploaded_path"))

    def test_slow_clients_cannot_hold_every_slot(self):
        bounded = gateway["BoundedGatewayServer"]
        with bounded(("127.0.0.1", 0), gateway["BackupGateway"], max_concurrency=1) as bridge:
            bridge.header_deadline = 0.5
            bridge.desktop_key = desktop_key.encode("ascii")
            worker = threading.Thread(target=bridge.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            worker.start()
            try:
                address = ("127.0.0.1", bridge.server_port)
                with socket.create_connection(address, timeout=5) as slow:
                    slow.sendall(b"GET /v1/status HTTP/1.1\r\n")
                    time.sleep(0.2)
                    with socket.create_connection(address, timeout=5) as excess:
                        self.assertTrue(closed_by_peer(excess), "a full gateway must refuse instead of queueing")
                    started = time.monotonic()
                    self.assertTrue(closed_by_peer(slow), "the header deadline must cut a trickling client")
                    self.assertLess(time.monotonic() - started, 4)
                time.sleep(0.1)
                client = HTTPConnection(*address, timeout=4)
                try:
                    client.request("GET", "/v1/status")
                    response = client.getresponse()
                    self.assertEqual(response.status, 401)
                    response.read()
                finally:
                    client.close()
            finally:
                bridge.shutdown()
                worker.join(timeout=3)

    def test_truncated_upstream_download_is_not_reported_as_complete(self):
        with serve(FakeStorage, backup=gateway["KDBX_SIGNATURE"] + b"synthetic", missing_bytes=12) as storage:
            with self.connect_gateway(storage) as client:
                client.request("GET", path, headers={"Authorization": desktop_key})
                response = client.getresponse()
                self.assertEqual(response.status, 200)
                with self.assertRaises(IncompleteRead):
                    response.read()

    def test_unauthorized_request_never_reaches_storage(self):
        with serve(FakeStorage, backup=b"", missing_bytes=0) as storage:
            with self.connect_gateway(storage) as client:
                client.request("GET", path, headers={"Authorization": "Bearer incorrect"})
                response = client.getresponse()
                self.assertEqual(response.status, 401)
                response.read()
                self.assertFalse(hasattr(storage, "last_headers"))

    def test_rejects_empty_transfer_encoding_and_get_body(self):
        with serve(FakeStorage, backup=b"", missing_bytes=0) as storage:
            with self.connect_gateway(storage) as client:
                client.putrequest("GET", path)
                client.putheader("Authorization", desktop_key)
                client.putheader("Transfer-Encoding", "")
                client.putheader("Transfer-Encoding", "chunked")
                client.endheaders()
                response = client.getresponse()
                self.assertEqual(response.status, 400)
                response.read()
            with self.connect_gateway(storage) as client:
                client.request("GET", path, headers={"Authorization": desktop_key, "Content-Length": "5"})
                response = client.getresponse()
                self.assertEqual(response.status, 400)
                response.read()
            self.assertFalse(hasattr(storage, "last_headers"))

    def test_emits_fixed_content_type_for_routes(self):
        blob = gateway["KDBX_SIGNATURE"] + b"synthetic-backup"
        with serve(FakeStorage, backup=blob, missing_bytes=0) as storage:
            with self.connect_gateway(storage) as client:
                client.request("GET", "/v1/list?bucket=vaultwerk-backups&limit=1", headers={"Authorization": desktop_key})
                response = client.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader("Content-Type"), "application/json")
                response.read()
            with self.connect_gateway(storage) as client:
                client.request("GET", path, headers={"Authorization": desktop_key})
                response = client.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader("Content-Type"), "application/octet-stream")
                self.assertEqual(response.read(), blob)

    @contextmanager
    def connect_gateway(self, storage):
        handler = gateway["BackupGateway"]
        # The production connector always uses verified HTTPS. Replace only
        # that transport so a fixture can run on loopback without a trust-store change.
        with patch.dict(handler.transfer.__globals__, {"HTTPSConnection": HTTPConnection}):
            with serve(handler, upstream_host="127.0.0.1", upstream_port=storage.server_port,
                       upstream_key=storage_key, desktop_key=desktop_key.encode("ascii")) as bridge:
                client = HTTPConnection("127.0.0.1", bridge.server_port, timeout=4)
                try:
                    yield client
                finally:
                    client.close()


def native_round_trip(executable, openssl):
    with tempfile.TemporaryDirectory(prefix="vaultwerk-cloud-test-") as directory:
        cert = Path(directory) / "loopback.pem"
        key = Path(directory) / "loopback.key"
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True, timeout=20,
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        handler = gateway["BackupGateway"]
        with serve(FakeStorage, backup=b"", missing_bytes=0) as storage:
            with patch.dict(handler.transfer.__globals__, {"HTTPSConnection": HTTPConnection}):
                with serve(handler, tls=tls, upstream_host="127.0.0.1", upstream_port=storage.server_port,
                           upstream_key=storage_key, desktop_key=desktop_key.encode("ascii")) as bridge:
                    subprocess.run(
                        [executable, f"https://127.0.0.1:{bridge.server_port}", str(cert)],
                        env=dict(os.environ, QT_QPA_PLATFORM="offscreen"), check=True, timeout=45,
                    )


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--native":
        native_round_trip(sys.argv[2], sys.argv[3])
    else:
        unittest.main()
