"""Hardening tests for the control plane and the recording proxy."""

from __future__ import annotations

import http.client
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from mizan.proxy import MAX_REQUEST_BODY_BYTES, RecordingProxy
from mizan.server import MAX_BODY_BYTES, create_app, validate_target


def _app(root: Path, users: dict[str, tuple[str, str]]):
    return create_app(root / "api.sqlite", users=users, bundle_root=root / "bundles")


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _create_scan(client: TestClient, token: str, **extra: Any) -> str:
    response = client.post(
        "/scans",
        json={"target": "http://127.0.0.1:8000/openapi.json", **extra},
        headers=_auth(token),
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


# --------------------------------------------------------------------------- #
# Control plane
# --------------------------------------------------------------------------- #


def test_scan_ids_are_unique_even_within_one_millisecond(tmp_path: Path) -> None:
    token = "token-alice"
    app = _app(tmp_path, {"alice": (token, "user")})
    with TestClient(app) as client:
        ids = {_create_scan(client, token) for _ in range(25)}
    assert len(ids) == 25


def test_the_spec_url_obeys_the_same_target_rules(tmp_path: Path) -> None:
    token = "token-alice"
    app = _app(tmp_path, {"alice": (token, "user")})
    with TestClient(app) as client:
        response = client.post(
            "/scans",
            json={"target": "http://127.0.0.1:8000/x", "spec": "http://169.254.169.254/latest/meta-data/"},
            headers=_auth(token),
        )
        assert response.status_code == 400
        assert "not allowed" in response.json()["detail"]
        assert client.get("/scans", headers=_auth(token)).json() == []


def test_an_oversized_request_body_is_rejected(tmp_path: Path) -> None:
    token = "token-alice"
    app = _app(tmp_path, {"alice": (token, "user")})
    with TestClient(app) as client:
        response = client.post(
            "/scans",
            content=b"x" * (MAX_BODY_BYTES + 1),
            headers={**_auth(token), "Content-Type": "application/json"},
        )
        assert response.status_code == 413


def test_a_body_just_under_the_limit_still_works(tmp_path: Path) -> None:
    token = "token-alice"
    app = _app(tmp_path, {"alice": (token, "user")})
    with TestClient(app) as client:
        scan_id = _create_scan(client, token)
        response = client.post(
            f"/scans/{scan_id}/findings",
            json={"law": "L2", "title": "t", "severity": "high", "evidence": {"x": "a" * 500}},
            headers=_auth(token),
        )
        assert response.status_code == 201


def test_oversized_evidence_is_rejected_and_nothing_is_counted(tmp_path: Path) -> None:
    token = "token-alice"
    app = _app(tmp_path, {"alice": (token, "user")})
    with TestClient(app) as client:
        scan_id = _create_scan(client, token)
        response = client.post(
            f"/scans/{scan_id}/findings",
            json={"law": "L2", "title": "t", "severity": "high", "evidence": {"x": "a" * 11_000}},
            headers=_auth(token),
        )
        assert response.status_code == 413
        assert client.get("/scans", headers=_auth(token)).json()[0]["findings"] == 0
        assert client.get(f"/scans/{scan_id}/findings", headers=_auth(token)).json() == []


def test_non_finite_evidence_is_rejected_as_invalid_json(tmp_path: Path) -> None:
    token = "token-alice"
    app = _app(tmp_path, {"alice": (token, "user")})
    with TestClient(app) as client:
        scan_id = _create_scan(client, token)
        response = client.post(
            f"/scans/{scan_id}/findings",
            content=b'{"law":"L2","title":"t","severity":"high","evidence":{"x":NaN}}',
            headers={**_auth(token), "Content-Type": "application/json"},
        )
        assert response.status_code == 422
        assert client.get(f"/scans/{scan_id}/findings", headers=_auth(token)).json() == []


def test_a_stored_finding_keeps_valid_evidence_json(tmp_path: Path) -> None:
    import sqlite3

    token = "token-alice"
    app = _app(tmp_path, {"alice": (token, "user")})
    with TestClient(app) as client:
        scan_id = _create_scan(client, token)
        evidence = {"matrix": {"alice": ["read", "write"]}, "note": "ميزان"}
        response = client.post(
            f"/scans/{scan_id}/findings",
            json={"law": "L2", "title": "t", "severity": "high", "evidence": evidence},
            headers=_auth(token),
        )
        assert response.status_code == 201
        stored = client.get("/scans", headers=_auth(token)).json()[0]
        assert stored["findings"] == 1
    connection = sqlite3.connect(tmp_path / "api.sqlite")
    try:
        raw = connection.execute("SELECT evidence FROM findings").fetchone()[0]
    finally:
        connection.close()
    assert json.loads(raw) == evidence


def test_recreating_the_app_rotates_the_configured_token(tmp_path: Path) -> None:
    database = tmp_path / "api.sqlite"
    old_token, new_token = "old-token", "new-token"
    first = create_app(database, users={"alice": (old_token, "user")})
    with TestClient(first) as client:
        assert client.get("/scans", headers=_auth(old_token)).status_code == 200

    second = create_app(database, users={"alice": (new_token, "user")})
    with TestClient(second) as client:
        assert client.get("/scans", headers=_auth(old_token)).status_code == 401
        assert client.get("/scans", headers=_auth(new_token)).status_code == 200


def test_the_default_port_is_used_when_the_target_omits_one(monkeypatch: pytest.MonkeyPatch) -> None:
    import mizan.server as server

    monkeypatch.setattr(server, "ALLOWED_TARGET_PORTS", (80,))
    assert validate_target("http://127.0.0.1/openapi.json")
    with pytest.raises(Exception, match="not allowed"):
        validate_target("https://127.0.0.1/openapi.json")


def test_an_existing_database_directory_is_created(tmp_path: Path) -> None:
    token = "token-alice"
    app = _app(tmp_path / "nested" / "deeper", {"alice": (token, "user")})
    with TestClient(app) as client:
        assert client.get("/scans", headers=_auth(token)).status_code == 200


# --------------------------------------------------------------------------- #
# Recording proxy
# --------------------------------------------------------------------------- #


class _Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    requests: list[tuple[str, str, bytes]] = []
    redirects = False

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def _reply(self) -> None:
        type(self).requests.append((self.command, self.path, self._read()))
        if type(self).redirects and self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/target")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        payload = json.dumps({"path": self.path}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read(self) -> bytes:
        encoding = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in encoding:
            chunks = b""
            while True:
                line = self.rfile.readline()
                size = int(line.split(b";", 1)[0].strip(), 16)
                if size == 0:
                    self.rfile.readline()
                    break
                chunks += self.rfile.read(size)
                self.rfile.read(2)
            return chunks
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    do_GET = _reply
    do_POST = _reply


@pytest.fixture()
def upstream():
    _Upstream.requests = []
    _Upstream.redirects = False
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", _Upstream
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_the_proxy_rejects_absolute_form_targets(upstream, tmp_path: Path) -> None:
    upstream_url, handler = upstream
    with RecordingProxy(upstream_url, tmp_path / "traffic.jsonl") as proxy:
        connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
        try:
            connection.request("GET", "http://example.invalid/steal")
            response = connection.getresponse()
            response.read()
        finally:
            connection.close()
    assert response.status == 400
    assert handler.requests == [], "the proxy forwarded an absolute-form request"


def test_the_proxy_does_not_follow_redirects(upstream, tmp_path: Path) -> None:
    upstream_url, handler = upstream
    handler.redirects = True
    with RecordingProxy(upstream_url, tmp_path / "traffic.jsonl") as proxy:
        connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
        try:
            connection.request("GET", "/redirect")
            response = connection.getresponse()
            response.read()
        finally:
            connection.close()
    assert response.status == 302
    assert response.getheader("Location") == "/target"
    assert [path for _method, path, _body in handler.requests] == ["/redirect"]


def test_the_proxy_forwards_chunked_request_bodies(upstream, tmp_path: Path) -> None:
    upstream_url, handler = upstream
    with RecordingProxy(upstream_url, tmp_path / "traffic.jsonl") as proxy:
        connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
        try:
            connection.request(
                "POST",
                "/echo",
                body=iter([b'{"name":', b'"mizan"}']),
                headers={"Content-Type": "application/json"},
                encode_chunked=True,
            )
            response = connection.getresponse()
            payload = json.loads(response.read())
        finally:
            connection.close()
    assert response.status == 200
    assert payload == {"path": "/echo"}
    assert handler.requests == [("POST", "/echo", b'{"name":"mizan"}')]
    lines = (tmp_path / "traffic.jsonl").read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[-1])
    assert record["body"] == {"name": "mizan"}


def test_the_proxy_rejects_an_invalid_content_length(upstream, tmp_path: Path) -> None:
    upstream_url, handler = upstream
    with RecordingProxy(upstream_url, tmp_path / "traffic.jsonl") as proxy:
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=10) as sock:
            sock.sendall(b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: nope\r\n\r\n")
            response = sock.recv(4096)
    assert b"400" in response.split(b"\r\n", 1)[0]
    assert handler.requests == []


def test_the_proxy_rejects_a_body_over_its_limit(upstream, tmp_path: Path) -> None:
    upstream_url, handler = upstream
    with RecordingProxy(upstream_url, tmp_path / "traffic.jsonl") as proxy:
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=10) as sock:
            sock.sendall(
                b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: "
                + str(MAX_REQUEST_BODY_BYTES + 1).encode("ascii")
                + b"\r\n\r\n"
            )
            response = sock.recv(4096)
    assert b"400" in response.split(b"\r\n", 1)[0]
    assert handler.requests == []
