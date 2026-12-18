"""Authentication lifecycle and rate limiting for the control plane."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from mizan.server import create_app, hash_token


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _jwt(secret: str, payload: dict[str, Any], *, algorithm: str = "HS256", tamper: bool = False) -> str:
    header = _b64(json.dumps({"alg": algorithm, "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    body = _b64(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = _b64(hmac.new(secret.encode("utf-8"), f"{header}.{body}".encode("ascii"), hashlib.sha256).digest())
    if tamper:
        # Flip a byte of the decoded MAC: changing the last base64url
        # character can only touch padding bits and decode to the same bytes.
        raw = bytearray(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)))
        raw[0] ^= 0x01
        signature = _b64(bytes(raw))
    return f"{header}.{body}.{signature}"


def test_a_token_expires_after_its_configured_lifetime(tmp_path: Path) -> None:
    app = create_app(
        tmp_path / "api.sqlite",
        users={"alice": ("token-alice", "user")},
        token_ttl=0.5,
    )
    with TestClient(app) as client:
        assert client.get("/scans", headers=_auth("token-alice")).status_code == 200
        time.sleep(0.6)
        assert client.get("/scans", headers=_auth("token-alice")).status_code == 401


def test_malformed_token_ttl_environment_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MIZAN_SERVER_TOKEN_TTL", "soon")
    with pytest.raises(ValueError, match="MIZAN_SERVER_TOKEN_TTL"):
        create_app(tmp_path / "api.sqlite", users={})


def test_an_admin_can_rotate_a_users_token(tmp_path: Path) -> None:
    database = tmp_path / "api.sqlite"
    app = create_app(
        database,
        users={"root": ("token-root", "admin"), "alice": ("token-alice", "user")},
    )
    with TestClient(app) as client:
        assert client.post("/users/alice/rotate", headers=_auth("token-alice")).status_code == 403
        rotated = client.post("/users/alice/rotate", headers=_auth("token-root"))
        assert rotated.status_code == 200
        new_token = rotated.json()["token"]
        assert new_token != "token-alice"
        assert client.get("/scans", headers=_auth("token-alice")).status_code == 401
        assert client.get("/scans", headers=_auth(new_token)).status_code == 200
        assert client.post("/users/nobody/rotate", headers=_auth("token-root")).status_code == 404
    connection = sqlite3.connect(database)
    try:
        stored = connection.execute("SELECT token_hash FROM users WHERE id = 'alice'").fetchone()[0]
    finally:
        connection.close()
    assert stored == hash_token(new_token)
    assert stored != new_token


def test_a_rotated_token_inherits_the_configured_ttl(tmp_path: Path) -> None:
    app = create_app(
        tmp_path / "api.sqlite",
        users={"root": ("token-root", "admin"), "alice": ("token-alice", "user")},
        token_ttl=0.2,
    )
    with TestClient(app) as client:
        rotated = client.post("/users/alice/rotate", headers=_auth("token-root"))
        assert rotated.status_code == 200
        assert rotated.json()["expires_in_seconds"] == pytest.approx(0.2)
        new_token = rotated.json()["token"]
        assert client.get("/scans", headers=_auth(new_token)).status_code == 200
        time.sleep(0.25)
        assert client.get("/scans", headers=_auth(new_token)).status_code == 401


def test_an_admin_can_revoke_a_users_token(tmp_path: Path) -> None:
    app = create_app(
        tmp_path / "api.sqlite",
        users={"root": ("token-root", "admin"), "alice": ("token-alice", "user")},
    )
    with TestClient(app) as client:
        assert client.post("/users/alice/revoke", headers=_auth("token-alice")).status_code == 403
        revoked = client.post("/users/alice/revoke", headers=_auth("token-root"))
        assert revoked.status_code == 200
        assert revoked.json()["revoked"] is True
        assert client.get("/scans", headers=_auth("token-alice")).status_code == 401
        assert client.post("/users/nobody/revoke", headers=_auth("token-root")).status_code == 404


def test_scan_submissions_are_rate_limited_per_user(tmp_path: Path) -> None:
    app = create_app(
        tmp_path / "api.sqlite",
        users={"alice": ("token-alice", "user"), "bob": ("token-bob", "user")},
        rate_limit_per_minute=2,
        rate_limit_window=0.3,
    )
    with TestClient(app) as client:
        body = {"target": "http://127.0.0.1:8000/openapi.json"}
        assert client.post("/scans", json=body, headers=_auth("token-alice")).status_code == 201
        assert client.post("/scans", json=body, headers=_auth("token-alice")).status_code == 201
        limited = client.post("/scans", json=body, headers=_auth("token-alice"))
        assert limited.status_code == 429
        assert limited.json()["detail"] == "scan rate limit exceeded"
        assert int(limited.headers["Retry-After"]) >= 1
        # Another user is not affected by alice's limit.
        assert client.post("/scans", json=body, headers=_auth("token-bob")).status_code == 201
        time.sleep(0.35)
        assert client.post("/scans", json=body, headers=_auth("token-alice")).status_code == 201


def test_a_signed_hs256_jwt_is_accepted_when_a_secret_is_configured(tmp_path: Path) -> None:
    secret = "unit-test-secret"
    app = create_app(tmp_path / "api.sqlite", users={}, jwt_secret=secret)
    now = time.time()
    valid = _jwt(secret, {"sub": "jwt-alice", "role": "user", "exp": now + 60, "nbf": now - 1})
    with TestClient(app) as client:
        assert client.get("/scans", headers=_auth(valid)).status_code == 200
        created = client.post(
            "/scans",
            json={"target": "http://127.0.0.1:8000/openapi.json"},
            headers=_auth(valid),
        )
        assert created.status_code == 201
        scans = client.get("/scans", headers=_auth(valid)).json()
        assert scans[0]["owner_id"] == "jwt-alice"


def test_invalid_jwts_are_rejected(tmp_path: Path) -> None:
    secret = "unit-test-secret"
    app = create_app(tmp_path / "api.sqlite", users={}, jwt_secret=secret)
    now = time.time()
    valid_payload = {"sub": "alice", "role": "user", "exp": now + 60}
    bad_tokens = [
        _jwt("wrong-secret", valid_payload),
        _jwt(secret, valid_payload, tamper=True),
        _jwt(secret, {"sub": "alice", "role": "user", "exp": now - 1}),
        _jwt(secret, {"sub": "alice", "role": "user", "nbf": now + 60}),
        _jwt(secret, {"sub": "alice", "role": "user"}, algorithm="none"),
        _jwt(secret, {"sub": 123, "role": "user"}),
        "not-a-jwt",
    ]
    with TestClient(app) as client:
        for token in bad_tokens:
            assert client.get("/scans", headers=_auth(token)).status_code == 401, token


def test_jwts_are_not_accepted_without_a_configured_secret(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MIZAN_SERVER_JWT_SECRET", raising=False)
    app = create_app(tmp_path / "api.sqlite", users={})
    token = _jwt("anything", {"sub": "alice", "role": "user"})
    with TestClient(app) as client:
        assert client.get("/scans", headers=_auth(token)).status_code == 401
