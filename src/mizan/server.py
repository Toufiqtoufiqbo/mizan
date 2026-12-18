"""The MÄ«zÄn control plane - a small HTTP API around the engine.

MÄ«zÄn is a tool, but a tool that other systems call needs an API. This is
that API: it starts scans, lists the findings and hands out proof bundles.

It is also MÄ«zÄn's own first user. The API is deliberately ordinary - the kind
of service a security team would write - so that MÄ«zÄn can be pointed at it
with the twin, and any finding it reports is a real defect in this project.

    python -m mizan.server --port 8000

Security decisions worth stating:

* **Authentication** - opaque random tokens, stored as a hash. There is no
  default credential: the users are injected explicitly
  (``MIZAN_SERVER_USERS=alice=secret``). This is a *development* mechanism;
  it is not a production identity provider and it says so.
* **Authorisation** - every read and write is scoped to the caller. A scan that
  belongs to somebody else is a 404, not a 403: the existence of the object is
  itself information.
* **Mass assignment** - the request models are closed. A field the model does
  not declare is rejected, not ignored. There is no ``owner_id`` to set.
* **No SSRF** - a scan target is restricted to an allow-list of hosts and
  schemes. The server is the one making requests, so an unrestricted target
  would let a caller use it to reach services that are only reachable from here.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from collections import deque
from collections.abc import Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    from fastapi import Depends, FastAPI, HTTPException, Request
    from fastapi.responses import JSONResponse
    from pydantic import BaseModel, ConfigDict, Field
except ImportError as exc:  # pragma: no cover - optional dependency
    raise SystemExit("the Mizan server needs FastAPI: pip install 'mizan[server]'") from exc

from mizan.scan_worker import (
    DEFAULT_SCAN_BUDGET,
    MAX_EVIDENCE_BYTES,
    ScanWorker,
    scan_tokens_from_environment,
)

_scan_tokens_from_environment = scan_tokens_from_environment

#: The hosts the server may scan. Anything else is refused.
ALLOWED_TARGET_HOSTS = tuple(
    host.strip().lower()
    for host in os.environ.get("MIZAN_ALLOWED_TARGETS", "127.0.0.1,localhost").split(",")
    if host.strip()
)

#: The schemes the server may scan.
ALLOWED_TARGET_SCHEMES = ("http", "https")

#: The ports the server may scan. Empty means "any port on an allowed host".
ALLOWED_TARGET_PORTS = tuple(
    int(port) for port in os.environ.get("MIZAN_ALLOWED_TARGET_PORTS", "").split(",") if port.strip().isdigit()
)

DEFAULT_DB = os.environ.get("MIZAN_SERVER_DB", "mizan-server.sqlite")

#: Where the proof bundles live.
DEFAULT_BUNDLE_ROOT = os.environ.get("MIZAN_BUNDLE_ROOT", "mizan-proofs")

#: Optional HS256 signing secret for externally issued bearer JWTs.
JWT_SECRET_ENV = "MIZAN_SERVER_JWT_SECRET"

#: Lifetime of server-issued tokens in seconds. Empty or zero means no expiry.
TOKEN_TTL_ENV = "MIZAN_SERVER_TOKEN_TTL"

#: Default per-user scan creation limit for ``python -m mizan.server``.
SCAN_RATE_LIMIT_ENV = "MIZAN_SCAN_RATE_LIMIT"


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def verify_hs256_jwt(token: str, secret: str) -> tuple[str, str] | None:
    """Verify a compact HS256 JWT and return ``(subject, role)``.

    Only HS256 is accepted; ``alg: none`` and every other algorithm are
    rejected. The comparison is constant-time and ``exp``/``nbf`` are checked
    when present.
    """
    parts = token.split(".")
    if len(parts) != 3 or not secret:
        return None
    header_segment, payload_segment, signature_segment = parts
    try:
        header = json.loads(_b64url_decode(header_segment))
        payload = json.loads(_b64url_decode(payload_segment))
        signature = _b64url_decode(signature_segment)
    except (ValueError, binascii.Error, UnicodeDecodeError, RecursionError):
        return None
    if not isinstance(header, dict) or header.get("alg") != "HS256":
        return None
    if not isinstance(payload, dict):
        return None
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii", errors="ignore")
    expected = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, signature):
        return None
    now = time.time()
    expiry = payload.get("exp")
    if expiry is not None:
        if not isinstance(expiry, (int, float)) or isinstance(expiry, bool) or expiry <= now:
            return None
    not_before = payload.get("nbf")
    if not_before is not None:
        if not isinstance(not_before, (int, float)) or isinstance(not_before, bool) or not_before > now:
            return None
    subject = payload.get("sub") or payload.get("user_id")
    if not isinstance(subject, str) or not subject:
        return None
    role = payload.get("role") or "user"
    if not isinstance(role, str) or not role:
        role = "user"
    return subject, role


def _token_ttl_from_environment() -> float:
    raw = os.environ.get(TOKEN_TTL_ENV, "").strip()
    if not raw:
        return 0.0
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{TOKEN_TTL_ENV} must be a number of seconds") from None
    if value < 0:
        raise ValueError(f"{TOKEN_TTL_ENV} must not be negative")
    return value


#: The maximum size of a request body the server accepts.
MAX_BODY_BYTES = 64 * 1024


#: The default port for the allowed schemes, used when the target omits one.
DEFAULT_TARGET_PORTS = {"http": 80, "https": 443}


def hash_token(token: str) -> str:
    """The stored form of a token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class DevAuth:
    """Development authentication: opaque random tokens, stored as a hash.

    This exists so that the control plane can be exercised locally and in CI.
    It is **not** production authentication: the tokens never expire, there is
    no rotation, and the secret is a plain environment variable.
    """

    def __init__(self) -> None:
        self._tokens: dict[str, str] = {}

    def issue(self, user_id: str) -> str:
        """A new random token for a user. The value is returned once."""
        token = secrets.token_urlsafe(32)
        self._tokens[self._hash(token)] = user_id
        return token

    def user_for(self, token: str) -> str | None:
        return self._tokens.get(self._hash(token))

    @staticmethod
    def _hash(token: str) -> str:
        return hash_token(token)

    def forget(self) -> None:
        """Drop every token."""
        self._tokens.clear()


@dataclass
class Store:
    """A tiny SQLite store. It holds users, scans and findings."""

    path: Path

    def connect(self) -> sqlite3.Connection:
        # Autocommit: the migration manages its own transaction explicitly.
        connection = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        connection.row_factory = sqlite3.Row
        return connection

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """An explicit write transaction.

        ``connect()`` uses autocommit, so ``with connection:`` would not open
        a transaction at all. Multi-statement writes use this helper instead,
        and take the write lock up front (``BEGIN IMMEDIATE``) so concurrent
        writers queue cleanly instead of failing midway.
        """
        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except BaseException:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise
            else:
                connection.execute("COMMIT")
        finally:
            connection.close()

    def migrate(self) -> list[str]:
        """Bring an older database up to the current schema.

        The user table used to store the token itself. A database created by an
        older version still has that column and no ``token_hash``, and
        ``CREATE TABLE IF NOT EXISTS`` would not notice. The migration hashes the
        existing tokens, keeps the user ids and the roles, and leaves no
        plaintext token behind.

        It is idempotent: a second run finds the current schema and does
        nothing.
        """
        notes: list[str] = []
        connection = self.connect()
        try:
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(users)")}
            if "token_hash" in columns:
                return notes
            if "token" not in columns:
                # Nothing to migrate: a fresh database.
                return notes
            rows = connection.execute("SELECT id, token, role FROM users").fetchall()
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    CREATE TABLE users_migrated (
                        id TEXT PRIMARY KEY,
                        token_hash TEXT UNIQUE NOT NULL,
                        role TEXT NOT NULL DEFAULT 'user'
                    )
                    """
                )
                for row in rows:
                    connection.execute(
                        "INSERT INTO users_migrated (id, token_hash, role) VALUES (?, ?, ?)",
                        (row["id"], hash_token(row["token"]), row["role"]),
                    )
                connection.execute("DROP TABLE users")
                connection.execute("ALTER TABLE users_migrated RENAME TO users")
                connection.execute("COMMIT")
            except Exception as exc:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise RuntimeError(f"the user table could not be migrated safely: {exc}") from exc
            notes.append(f"migrated {len(rows)} user(s) from a plaintext token column")
        finally:
            connection.close()
        return notes

    def initialise(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.migrate()
        with self.transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    token_hash TEXT UNIQUE NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    created_at REAL,
                    expires_at REAL,
                    revoked INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            user_columns = {row["name"] for row in connection.execute("PRAGMA table_info(users)")}
            for column, definition in (
                ("created_at", "REAL"),
                ("expires_at", "REAL"),
                ("revoked", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if column not in user_columns:
                    connection.execute(f"ALTER TABLE users ADD COLUMN {column} {definition}")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    spec TEXT,
                    mode TEXT NOT NULL DEFAULT 'probes',
                    status TEXT NOT NULL DEFAULT 'queued',
                    findings INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    started_at REAL,
                    finished_at REAL,
                    error TEXT
                )
                """
            )
            # Older databases predate the worker lifecycle columns. Add them
            # in place instead of recreating the table (which would lose scans).
            scan_columns = {row["name"] for row in connection.execute("PRAGMA table_info(scans)")}
            for column, definition in (
                ("started_at", "REAL"),
                ("finished_at", "REAL"),
                ("error", "TEXT"),
            ):
                if column not in scan_columns:
                    connection.execute(f"ALTER TABLE scans ADD COLUMN {column} {definition}")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    law TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    resource TEXT,
                    evidence TEXT NOT NULL DEFAULT '{}'
                )
                """
            )

    def ensure_user(
        self,
        user_id: str,
        token: str,
        role: str = "user",
        *,
        ttl_seconds: float = 0.0,
    ) -> None:
        """Add a user, or rotate the token and role of an existing one.

        Only the hash of the token is stored. Updating on conflict means that
        changing ``MIZAN_SERVER_USERS`` really rotates the configured secret
        instead of silently keeping the old one in the database. A positive
        ``ttl_seconds`` sets an expiry; zero means the token does not expire.
        """
        now = time.time()
        expires_at = now + ttl_seconds if ttl_seconds and ttl_seconds > 0 else None
        with self.transaction() as connection:
            connection.execute(
                "INSERT INTO users (id, token_hash, role, created_at, expires_at, revoked)"
                " VALUES (?, ?, ?, ?, ?, 0)"
                " ON CONFLICT(id) DO UPDATE SET token_hash = excluded.token_hash, role = excluded.role,"
                " created_at = excluded.created_at, expires_at = excluded.expires_at, revoked = 0",
                (user_id, hash_token(token), role, now, expires_at),
            )

    def user_for_token(self, token: str) -> tuple[str, str] | None:
        connection = self.connect()
        try:
            row = connection.execute(
                "SELECT id, role, expires_at, revoked FROM users WHERE token_hash = ?", (hash_token(token),)
            ).fetchone()
        finally:
            connection.close()
        if not row:
            return None
        if int(row["revoked"] or 0):
            return None
        expires_at = row["expires_at"]
        if expires_at is not None and float(expires_at) <= time.time():
            return None
        return (row["id"], row["role"])

    def rotate_token(self, user_id: str, *, ttl_seconds: float = 0.0) -> str | None:
        """Issue a fresh random token for an existing user. Returns it once."""
        token = secrets.token_urlsafe(32)
        now = time.time()
        expires_at = now + ttl_seconds if ttl_seconds and ttl_seconds > 0 else None
        with self.transaction() as connection:
            cursor = connection.execute(
                "UPDATE users SET token_hash = ?, created_at = ?, expires_at = ?, revoked = 0 WHERE id = ?",
                (hash_token(token), now, expires_at, user_id),
            )
            if cursor.rowcount == 0:
                return None
        return token

    def revoke_user(self, user_id: str) -> bool:
        """Revoke every token currently issued to a user."""
        with self.transaction() as connection:
            cursor = connection.execute("UPDATE users SET revoked = 1 WHERE id = ?", (user_id,))
            return cursor.rowcount > 0

    def recover_interrupted_scans(self) -> int:
        """Fail scans that a previous worker process left ``running``.

        A scan whose worker died mid-flight is not running any more. Marking
        it failed is honest: the caller sees an error instead of a scan that
        stays ``running`` forever, and no half-written result is claimed.
        """
        now = time.time()
        with self.transaction() as connection:
            cursor = connection.execute(
                "UPDATE scans SET status = 'failed', finished_at = ?,"
                " error = 'the worker restarted while this scan was running'"
                " WHERE status = 'running'",
                (now,),
            )
            return int(cursor.rowcount)


class StrictModel(BaseModel):
    """A request model that rejects fields it does not know."""

    model_config = ConfigDict(extra="forbid")


class ScanRequest(StrictModel):
    """The body of a scan request.

    Only these fields exist. Anything else a client sends is rejected, so the
    client cannot decide who owns the scan or what state it starts in.
    """

    target: str = Field(
        min_length=1,
        max_length=500,
        examples=["http://127.0.0.1:8000/openapi.json"],
    )
    spec: str | None = Field(
        default=None,
        max_length=500,
        examples=["http://127.0.0.1:8000/openapi.json"],
    )
    mode: str = Field(default="probes", pattern="^(probes|guided)$")


class FindingRequest(StrictModel):
    """The body of a finding submission.

    The examples matter: a client (and Mizan's own learning phase) reads the
    specification to find out what a valid body looks like.
    """

    law: str = Field(min_length=1, max_length=20, pattern=r"^L[0-9]+$", examples=["L2"])
    title: str = Field(min_length=1, max_length=200, examples=["an example finding"])
    severity: str = Field(
        min_length=1,
        max_length=20,
        pattern=r"^(critical|high|medium|low|info)$",
        examples=["high"],
    )
    resource: str | None = Field(default=None, max_length=200)
    evidence: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str
    law: str
    title: str
    severity: str
    resource: str | None = None
    owner_id: str


class Scan(BaseModel):
    id: str
    owner_id: str
    target: str
    spec: str | None = None
    mode: str
    status: str
    findings: int
    created_at: float
    started_at: float | None = None
    finished_at: float | None = None
    error: str | None = None


def validate_target(target: str) -> str:
    """Check that a target may be scanned.

    The server makes the request, so the target has to be one the operator
    allowed: an allowed scheme, an allowed host, an allowed port, and no
    credentials hidden in the URL.
    """
    parts = urlsplit(target)
    if parts.scheme.lower() not in ALLOWED_TARGET_SCHEMES:
        raise HTTPException(status_code=400, detail=f"scheme is not allowed: {parts.scheme}")
    if not parts.hostname:
        raise HTTPException(status_code=400, detail="the target has no host")
    if parts.username or parts.password:
        raise HTTPException(status_code=400, detail="the target must not carry credentials")
    host = (parts.hostname or "").lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host not in ALLOWED_TARGET_HOSTS:
        raise HTTPException(status_code=400, detail=f"target host is not allowed: {host}")
    try:
        port = parts.port
    except ValueError:
        # urlsplit rejects a non-numeric or out-of-range port by raising; a bad
        # target is a client error (400), not an unhandled server error (500).
        raise HTTPException(status_code=400, detail="target port is not allowed") from None
    if ALLOWED_TARGET_PORTS:
        effective_port = port if port is not None else DEFAULT_TARGET_PORTS.get(parts.scheme.lower())
        if effective_port not in ALLOWED_TARGET_PORTS:
            raise HTTPException(status_code=400, detail=f"target port is not allowed: {port}")
    return target


def create_app(
    db_path: str | Path = DEFAULT_DB,
    *,
    seed_users: bool = True,
    vulnerable: bool = False,
    bundle_root: str | Path = DEFAULT_BUNDLE_ROOT,
    users: dict[str, tuple[str, str]] | None = None,
    worker: bool = False,
    scan_tokens: dict[str, str] | None = None,
    scan_budget: int = DEFAULT_SCAN_BUDGET,
    poll_interval: float = 0.25,
    token_ttl: float | None = None,
    rate_limit_per_minute: int = 0,
    rate_limit_window: float = 60.0,
    jwt_secret: str | None = None,
) -> FastAPI:
    """Build the application.

    ``vulnerable=True`` removes the ownership check on one endpoint. It exists
    for one purpose: the self-scan runs against both variants, so the check is
    known to *bite* and not merely to stay silent.

    ``users`` maps a user id to ``(token, role)``. There is no default
    credential - the caller has to inject one.

    ``worker=True`` starts the background scan worker with the app's lifespan.
    It is off by default for embedded/test use; ``mizan.server`` enables it.
    ``scan_tokens`` maps target principals to their bearer tokens (read from
    ``MIZAN_SCAN_TOKENS`` when omitted).

    ``token_ttl`` expires seeded tokens after the given seconds (``None`` reads
    ``MIZAN_SERVER_TOKEN_TTL``). ``rate_limit_per_minute`` bounds scan
    submissions per user inside ``rate_limit_window`` seconds; zero disables
    it. ``jwt_secret`` enables optional HS256 bearer JWTs (``None`` reads
    ``MIZAN_SERVER_JWT_SECRET``).
    """
    store = Store(Path(db_path))
    store.initialise()
    ttl = _token_ttl_from_environment() if token_ttl is None else max(0.0, float(token_ttl))
    if seed_users:
        # Two ordinary users and an administrator: a cross-identity read needs
        # two ordinary users, and an administrator must not be attacked.
        injected = users if users is not None else _users_from_environment()
        for user_id, (token, role) in injected.items():
            store.ensure_user(user_id, token, role, ttl_seconds=ttl)
    resolved_jwt_secret = jwt_secret if jwt_secret is not None else (os.environ.get(JWT_SECRET_ENV) or None)
    rate_lock = threading.Lock()
    rate_events: dict[str, deque[float]] = {}

    def enforce_scan_rate_limit(owner_id: str) -> None:
        if rate_limit_per_minute <= 0:
            return
        now = time.time()
        with rate_lock:
            events = rate_events.setdefault(owner_id, deque())
            while events and now - events[0] >= rate_limit_window:
                events.popleft()
            if len(events) >= rate_limit_per_minute:
                retry_after = max(1, int(rate_limit_window - (now - events[0])) + 1)
                raise HTTPException(
                    status_code=429,
                    detail="scan rate limit exceeded",
                    headers={"Retry-After": str(retry_after)},
                )
            events.append(now)

    bundle_root_path = Path(bundle_root)
    configured_tokens = (
        dict(scan_tokens) if scan_tokens is not None else (_scan_tokens_from_environment() if worker else {})
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> Any:
        scan_worker: ScanWorker | None = None
        if worker:
            scan_worker = ScanWorker(
                store,
                bundle_root_path,
                configured_tokens,
                budget=scan_budget,
                poll_interval=poll_interval,
                validator=validate_target,
            )
            application.state.worker = scan_worker
            scan_worker.start()
        try:
            yield
        finally:
            if scan_worker is not None:
                scan_worker.stop()

    app = FastAPI(
        title="Mizan",
        version="1.0.0",
        description="Law-driven API security testing.",
        lifespan=lifespan,
    )
    app.state.store = store
    app.state.bundle_root = bundle_root_path
    app.state.worker = None

    @app.middleware("http")
    async def limit_request_body(request: Request, call_next: Any) -> Any:
        """Refuse oversized bodies before they reach the handlers.

        The declared ``Content-Length`` is checked first, then the body that
        actually arrived: a chunked request can omit the header and still be
        arbitrarily large.
        """
        declared = request.headers.get("content-length")
        if declared is not None:
            try:
                if int(declared) > MAX_BODY_BYTES:
                    return JSONResponse({"detail": "request body is too large"}, status_code=413)
            except ValueError:
                return JSONResponse({"detail": "invalid Content-Length header"}, status_code=400)
        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            return JSONResponse({"detail": "request body is too large"}, status_code=413)
        return await call_next(request)

    def current_user(request: Request) -> tuple[str, str]:
        header = request.headers.get("authorization", "")
        if not header.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="missing bearer token")
        token = header[len("Bearer ") :].strip()
        identity = store.user_for_token(token)
        if identity is None and resolved_jwt_secret:
            identity = verify_hs256_jwt(token, resolved_jwt_secret)
        if identity is None:
            raise HTTPException(status_code=401, detail="unknown token")
        return identity

    def require_admin(user: tuple[str, str] = Depends(current_user)) -> tuple[str, str]:
        if user[1] != "admin":
            raise HTTPException(status_code=403, detail="admin role required")
        return user

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/users/{user_id}/rotate")
    def rotate_user_token(user_id: str, _admin: tuple[str, str] = Depends(require_admin)) -> dict[str, Any]:
        """Issue a new token for a user; the old token stops working."""
        token = store.rotate_token(user_id, ttl_seconds=ttl)
        if token is None:
            raise HTTPException(status_code=404, detail="user not found")
        return {"user_id": user_id, "token": token, "expires_in_seconds": ttl or None}

    @app.post("/users/{user_id}/revoke")
    def revoke_user_token(user_id: str, _admin: tuple[str, str] = Depends(require_admin)) -> dict[str, Any]:
        """Revoke a user's current token."""
        if not store.revoke_user(user_id):
            raise HTTPException(status_code=404, detail="user not found")
        return {"user_id": user_id, "revoked": True}

    @app.get("/metrics")
    def metrics(_user: tuple[str, str] = Depends(current_user)) -> dict[str, Any]:
        """Small operational summary: scans per status, findings and durations."""
        connection = store.connect()
        try:
            status_rows = connection.execute(
                "SELECT status, COUNT(*) AS count, AVG(finished_at - started_at) AS average_seconds"
                " FROM scans GROUP BY status"
            ).fetchall()
            findings_total = connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        finally:
            connection.close()
        scans = {str(row["status"]): int(row["count"]) for row in status_rows}
        durations = {
            str(row["status"]): round(float(row["average_seconds"]), 3)
            for row in status_rows
            if row["average_seconds"] is not None
        }
        return {
            "scans": scans,
            "scans_total": sum(scans.values()),
            "findings_total": int(findings_total),
            "average_finished_seconds": durations,
        }

    @app.post("/scans", status_code=201)
    def create_scan(payload: ScanRequest, user: tuple[str, str] = Depends(current_user)) -> dict[str, Any]:
        owner_id, _role = user
        validate_target(payload.target)
        if payload.spec is not None:
            # The spec is fetched server-side too, so it obeys the same rules.
            validate_target(payload.spec)
        enforce_scan_rate_limit(owner_id)
        scan_id = f"scan-{secrets.token_hex(8)}"
        with store.transaction() as connection:
            connection.execute(
                "INSERT INTO scans (id, owner_id, target, spec, mode, status, findings, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
                (scan_id, owner_id, payload.target, payload.spec, payload.mode, "queued", time.time()),
            )
        return {"id": scan_id, "status": "queued"}

    @app.get("/scans")
    def list_scans(user: tuple[str, str] = Depends(current_user)) -> list[Scan]:
        owner_id, _role = user
        connection = store.connect()
        try:
            rows = connection.execute(
                "SELECT * FROM scans WHERE owner_id = ? ORDER BY created_at DESC", (owner_id,)
            ).fetchall()
        finally:
            connection.close()
        return [Scan(**dict(row)) for row in rows]

    @app.get("/scans/{scan_id}")
    def get_scan(scan_id: str, user: tuple[str, str] = Depends(current_user)) -> Scan:
        owner_id, _role = user
        connection = store.connect()
        try:
            row = connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        finally:
            connection.close()
        if row is None or row["owner_id"] != owner_id:
            # 404, not 403: the existence of the scan is not the caller's business.
            raise HTTPException(status_code=404, detail="scan not found")
        return Scan(**dict(row))

    @app.post("/scans/{scan_id}/cancel")
    def cancel_scan(scan_id: str, user: tuple[str, str] = Depends(current_user)) -> dict[str, str]:
        """Cancel a scan that has not started yet."""
        owner_id, _role = user
        with store.transaction() as connection:
            row = connection.execute("SELECT owner_id, status FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if row is None or row["owner_id"] != owner_id:
                raise HTTPException(status_code=404, detail="scan not found")
            if row["status"] != "queued":
                raise HTTPException(status_code=409, detail=f"scan is already {row['status']}")
            connection.execute(
                "UPDATE scans SET status = 'cancelled', finished_at = ? WHERE id = ? AND status = 'queued'",
                (time.time(), scan_id),
            )
        return {"id": scan_id, "status": "cancelled"}

    @app.get("/scans/{scan_id}/findings")
    def list_findings(scan_id: str, user: tuple[str, str] = Depends(current_user)) -> list[Finding]:
        owner_id, _role = user
        connection = store.connect()
        try:
            if vulnerable:
                rows = connection.execute("SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM findings WHERE scan_id = ? AND owner_id = ? ORDER BY id", (scan_id, owner_id)
                ).fetchall()
        finally:
            connection.close()
        return [
            Finding(
                id=row["id"],
                law=row["law"],
                title=row["title"],
                severity=row["severity"],
                resource=row["resource"],
                owner_id=row["owner_id"],
            )
            for row in rows
        ]

    @app.post("/scans/{scan_id}/findings", status_code=201)
    def record_finding(
        scan_id: str, payload: FindingRequest, user: tuple[str, str] = Depends(current_user)
    ) -> dict[str, str]:
        owner_id, _role = user
        try:
            evidence = json.dumps(payload.evidence, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="finding evidence must be valid JSON") from None
        if len(evidence.encode("utf-8")) > MAX_EVIDENCE_BYTES:
            # Truncating JSON would store an unparseable string; reject instead.
            raise HTTPException(status_code=413, detail="finding evidence is too large")
        finding_id = f"finding-{secrets.token_hex(8)}"
        with store.transaction() as connection:
            row = connection.execute("SELECT owner_id FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if row is None or row["owner_id"] != owner_id:
                raise HTTPException(status_code=404, detail="scan not found")
            connection.execute(
                "INSERT INTO findings (id, scan_id, owner_id, law, title, severity, resource, evidence)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    finding_id,
                    scan_id,
                    owner_id,
                    payload.law,
                    payload.title[:200],
                    payload.severity,
                    payload.resource,
                    evidence,
                ),
            )
            connection.execute("UPDATE scans SET findings = findings + 1 WHERE id = ?", (scan_id,))
        return {"id": finding_id}

    @app.get("/scans/{scan_id}/bundle")
    def get_bundle(scan_id: str, user: tuple[str, str] = Depends(current_user)) -> JSONResponse:
        """The proof bundle of a scan, as it was written to disk."""
        owner_id, _role = user
        connection = store.connect()
        try:
            row = connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        finally:
            connection.close()
        if row is None or row["owner_id"] != owner_id:
            raise HTTPException(status_code=404, detail="scan not found")
        # The path must stay inside the configured root: a scan id is not
        # allowed to walk out of it.
        root = Path(app.state.bundle_root).resolve()
        directory = (root / scan_id).resolve()
        if root != directory and root not in directory.parents:
            raise HTTPException(status_code=404, detail="no bundle for this scan")
        replay = directory / "replay.json"
        if not replay.exists() or not replay.is_file():
            raise HTTPException(status_code=404, detail="no bundle for this scan")
        try:
            document = json.loads(replay.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise HTTPException(status_code=500, detail="the stored bundle is not valid JSON") from None
        if not isinstance(document, dict):
            raise HTTPException(status_code=500, detail="the stored bundle is not a JSON object")
        return JSONResponse(document)

    return app


def _users_from_environment() -> dict[str, tuple[str, str]]:
    """The users to create, injected explicitly.

    ``MIZAN_SERVER_USERS=alice=secret,root=secret:admin``
    """
    raw = os.environ.get("MIZAN_SERVER_USERS", "")
    users: dict[str, tuple[str, str]] = {}
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        name, _, secret = entry.partition("=")
        role = "user"
        if ":" in secret:
            secret, _, role = secret.partition(":")
        if name and secret:
            users[name] = (secret, role)
    return users


def issue_tokens(users: dict[str, tuple[str, str]]) -> dict[str, str]:
    """A random token per user - for development and tests."""
    auth = DevAuth()
    return {name: auth.issue(name) for name in users}


def main() -> None:  # pragma: no cover - the entry point
    import argparse

    parser = argparse.ArgumentParser(description="Run the Mizan control plane")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--db", default=DEFAULT_DB)
    parser.add_argument("--bundles", default=DEFAULT_BUNDLE_ROOT)
    parser.add_argument("--vulnerable", action="store_true", help="Disable the ownership check (self-test only).")
    parser.add_argument("--no-worker", action="store_true", help="Do not start the background scan worker.")
    parser.add_argument(
        "--scan-budget", type=int, default=DEFAULT_SCAN_BUDGET, help="HTTP request budget for each scan."
    )
    arguments = parser.parse_args()

    import uvicorn

    worker = os.environ.get("MIZAN_SERVER_WORKER", "1") != "0" and not arguments.no_worker
    raw_limit = os.environ.get(SCAN_RATE_LIMIT_ENV, "60").strip() or "60"
    try:
        rate_limit = int(raw_limit)
    except ValueError:
        parser.error(f"{SCAN_RATE_LIMIT_ENV} must be an integer (0 disables scan rate limiting)")
    uvicorn.run(
        create_app(
            arguments.db,
            vulnerable=arguments.vulnerable,
            bundle_root=arguments.bundles,
            worker=worker,
            scan_budget=arguments.scan_budget,
            rate_limit_per_minute=max(0, rate_limit),
        ),
        host=arguments.host,
        port=arguments.port,
        log_level="warning",
    )


if __name__ == "__main__":  # pragma: no cover
    main()
