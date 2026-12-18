"""The Mīzān control plane - a small HTTP API around the engine.

Mīzān is a tool, but a tool that other systems call needs an API. This is
that API: it starts scans, lists the findings and hands out proof bundles.

It is also Mīzān's own first user. The API is deliberately ordinary - the kind
of service a security team would write - so that Mīzān can be pointed at it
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

import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

try:
    from fastapi import Depends, FastAPI, HTTPException, Request
    from fastapi.responses import JSONResponse
    from pydantic import BaseModel, ConfigDict, Field
except ImportError as exc:  # pragma: no cover - optional dependency
    raise SystemExit("the Mizan server needs FastAPI: pip install 'mizan[server]'") from exc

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

#: The maximum size of a request body the server accepts.
MAX_BODY_BYTES = 64 * 1024

#: The maximum serialized size of a finding's evidence object.
MAX_EVIDENCE_BYTES = 10_000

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
                    role TEXT NOT NULL DEFAULT 'user'
                )
                """
            )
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

    def ensure_user(self, user_id: str, token: str, role: str = "user") -> None:
        """Add a user, or rotate the token and role of an existing one.

        Only the hash of the token is stored. Updating on conflict means that
        changing ``MIZAN_SERVER_USERS`` really rotates the configured secret
        instead of silently keeping the old one in the database.
        """
        with self.transaction() as connection:
            connection.execute(
                "INSERT INTO users (id, token_hash, role) VALUES (?, ?, ?)"
                " ON CONFLICT(id) DO UPDATE SET token_hash = excluded.token_hash, role = excluded.role",
                (user_id, hash_token(token), role),
            )

    def user_for_token(self, token: str) -> tuple[str, str] | None:
        connection = self.connect()
        try:
            row = connection.execute("SELECT id, role FROM users WHERE token_hash = ?", (hash_token(token),)).fetchone()
        finally:
            connection.close()
        return (row["id"], row["role"]) if row else None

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


# --------------------------------------------------------------------------- #
# Background scan worker
# --------------------------------------------------------------------------- #

#: JSON object mapping principal names to the target application's tokens.
#: Like the CLI's MIZAN_TOKENS, the tokens are read from the environment and
#: are never stored in the control-plane database or returned by the API.
SCAN_TOKENS_ENV = "MIZAN_SCAN_TOKENS"

#: How many HTTP requests one scan may send.
DEFAULT_SCAN_BUDGET = 200

#: The stored error message is capped so a failure cannot bloat the row.
MAX_SCAN_ERROR_CHARS = 500


class ScanError(RuntimeError):
    """A scan could not run; the message is stored on the scan row."""


def _scan_tokens_from_environment() -> dict[str, str]:
    """Read target scan identities from ``MIZAN_SCAN_TOKENS``.

    Fail closed: a set-but-unreadable variable is an error, never an empty
    map that would silently make every scan fail later. Error messages name
    the variable only, never a token value.
    """
    raw = os.environ.get(SCAN_TOKENS_ENV, "")
    if not raw.strip():
        return {}
    try:
        loaded = json.loads(raw)
    except ValueError:
        raise ValueError(f"{SCAN_TOKENS_ENV} must be a JSON object mapping principals to target tokens") from None
    if not isinstance(loaded, dict):
        raise ValueError(f"{SCAN_TOKENS_ENV} must be a JSON object mapping principals to target tokens")
    return {
        str(name).strip(): str(token)
        for name, token in loaded.items()
        if str(name).strip() and isinstance(token, str) and token
    }


def _scan_endpoints(target: str, spec: str | None) -> tuple[str, str]:
    """The API base URL and the OpenAPI document URL for a scan request.

    ``target`` may be the API base URL (``http://host:port``) or the document
    itself (``http://host:port/openapi.json``). An explicit ``spec`` always
    wins as the document URL; the base URL is still derived from ``target``.
    """
    parts = urlsplit(target)
    if parts.path.lower().endswith((".json", ".yaml", ".yml")):
        base_path = parts.path.rsplit("/", 1)[0]
        base_url = urlunsplit((parts.scheme, parts.netloc, base_path, "", "")).rstrip("/")
        return base_url, spec or target
    base_url = target.rstrip("/")
    return base_url, spec or base_url + "/openapi.json"


def _fetch_spec(spec_url: str) -> dict[str, Any]:
    import requests

    try:
        # Redirects are not followed: the URL passed target validation, and a
        # 302 could point the server at a host the operator did not allow.
        response = requests.get(spec_url, timeout=15, allow_redirects=False)
    except requests.RequestException as exc:
        raise ScanError(f"the specification could not be fetched: {type(exc).__name__}") from None
    if 300 <= response.status_code < 400:
        raise ScanError("the specification URL redirected; redirects are not followed")
    if response.status_code != 200:
        raise ScanError(f"the specification returned HTTP {response.status_code}")
    try:
        document = response.json()
    except ValueError:
        raise ScanError("the specification is not valid JSON") from None
    if not isinstance(document, dict) or not ("openapi" in document or "swagger" in document):
        raise ScanError("the response is not an OpenAPI document")
    return document


def run_scan_job(
    scan: dict[str, Any],
    *,
    bundle_root: Path,
    tokens: dict[str, str],
    budget: int,
) -> list[dict[str, Any]]:
    """Execute one queued scan and return its findings for the store.

    The scan learns normal traffic from the target's OpenAPI document through
    the recording proxy, learns the laws from that traffic, attacks them and
    writes a proof-bundle directory plus a replay manifest under
    ``bundle_root/<scan_id>/``.
    """
    from mizan.core import Principal
    from mizan.engine import Mizan, Target
    from mizan.identity import decode_token
    from mizan.learning import learn_from_spec
    from mizan.proxy import RecordingProxy

    scan_id = str(scan["id"])
    target = str(scan["target"])
    try:
        validate_target(target)
        base_url, spec_url = _scan_endpoints(target, scan.get("spec"))
        validate_target(spec_url)
    except HTTPException as exc:
        raise ScanError(f"the stored target is not allowed: {exc.detail}") from None
    if not tokens:
        raise ScanError(
            f"no scan identities are configured; set {SCAN_TOKENS_ENV} to a JSON object mapping principals to tokens"
        )

    document = _fetch_spec(spec_url)
    workspace = Path(tempfile.mkdtemp(prefix=f"mizan-scan-{scan_id}-"))
    traffic_path = workspace / "traffic.jsonl"
    identity_map = {token: name for name, token in tokens.items()}
    proxy = RecordingProxy(base_url, traffic_path, identity_map=identity_map)
    try:
        proxy.start()
        learn_from_spec(document, proxy.base_url, identities=dict(tokens), exclude_paths=("/login",))
        principals: list[Any] = []
        for name, token in tokens.items():
            claims = decode_token(token)
            roles = tuple(claims.roles) if claims is not None and claims.roles else ("user",)
            principals.append(Principal(id=name, roles=roles, token=token))
        engine = Mizan(
            Target(base_url=proxy.base_url, principals=principals),
            traffic_path=traffic_path,
            spec_document=document,
            request_budget=budget,
        )
        engine.learn()
        if str(scan.get("mode") or "probes") == "guided":
            from mizan.search import GuidedSearch

            violations = GuidedSearch(engine, budget=budget).run().violations
        else:
            violations = engine.attack()
    finally:
        proxy.stop()
        shutil.rmtree(workspace, ignore_errors=True)

    directory = Path(bundle_root) / scan_id
    directory.mkdir(parents=True, exist_ok=True)
    bundle_dirs = engine.write_bundles(violations, directory)
    manifest = {
        "scan_id": scan_id,
        "status": "completed",
        "target": target,
        "mode": str(scan.get("mode") or "probes"),
        "findings": [violation.to_dict() for violation in violations],
        "bundles": [str(Path(path).relative_to(directory)) for path in bundle_dirs],
    }
    (directory / "replay.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False, default=str), encoding="utf-8"
    )

    records: list[dict[str, Any]] = []
    severities = {"critical", "high", "medium", "low", "info"}
    for violation in violations:
        evidence = json.dumps(violation.evidence, ensure_ascii=False, default=str)
        if len(evidence.encode("utf-8")) > MAX_EVIDENCE_BYTES:
            evidence = json.dumps({"truncated": True, "law": violation.law})
        records.append(
            {
                "law": (violation.law or "L0")[:20],
                "title": (violation.title or violation.law or "finding")[:200],
                "severity": violation.severity if violation.severity in severities else "high",
                "resource": violation.resource[:200] if violation.resource else None,
                "evidence": evidence,
            }
        )
    return records


class ScanWorker:
    """Consume queued scans from the store until stopped.

    The worker runs in a daemon thread next to the web server. SQLite's
    ``BEGIN IMMEDIATE`` transaction claims each scan exactly once, so running
    more than one worker process is safe.
    """

    def __init__(
        self,
        store: Store,
        bundle_root: str | Path,
        tokens: dict[str, str],
        *,
        budget: int = DEFAULT_SCAN_BUDGET,
        poll_interval: float = 0.25,
    ) -> None:
        self.store = store
        self.bundle_root = Path(bundle_root)
        self.tokens = dict(tokens)
        self.budget = max(1, int(budget))
        self.poll_interval = max(0.01, float(poll_interval))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self.store.recover_interrupted_scans()
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="mizan-scan-worker", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        thread = self._thread
        self._thread = None
        if thread is not None:
            thread.join(timeout=timeout)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                worked = self.run_once()
            except Exception:
                # A store failure must not kill the worker loop; the scan row
                # stays honest (queued/running) and is retried or recovered.
                worked = False
            if not worked:
                self._stop.wait(self.poll_interval)

    def claim_next(self) -> dict[str, Any] | None:
        """Atomically move the oldest queued scan to ``running``."""
        with self.store.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM scans WHERE status = 'queued' ORDER BY created_at, id LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            connection.execute(
                "UPDATE scans SET status = 'running', started_at = ?, finished_at = NULL, error = NULL"
                " WHERE id = ? AND status = 'queued'",
                (time.time(), row["id"]),
            )
            scan = dict(row)
            scan["status"] = "running"
            return scan

    def run_once(self) -> bool:
        """Claim and execute one scan. Returns False when the queue is empty."""
        scan = self.claim_next()
        if scan is None:
            return False
        scan_id = str(scan["id"])
        try:
            records = run_scan_job(scan, bundle_root=self.bundle_root, tokens=self.tokens, budget=self.budget)
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"[:MAX_SCAN_ERROR_CHARS]
            with self.store.transaction() as connection:
                connection.execute(
                    "UPDATE scans SET status = 'failed', finished_at = ?, error = ?, findings = 0"
                    " WHERE id = ? AND status = 'running'",
                    (time.time(), message, scan_id),
                )
            return True
        with self.store.transaction() as connection:
            row = connection.execute("SELECT owner_id, status FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if row is None or row["status"] != "running":
                return True
            for record in records:
                connection.execute(
                    "INSERT INTO findings (id, scan_id, owner_id, law, title, severity, resource, evidence)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        f"finding-{secrets.token_hex(8)}",
                        scan_id,
                        row["owner_id"],
                        record["law"],
                        record["title"],
                        record["severity"],
                        record["resource"],
                        record["evidence"],
                    ),
                )
            connection.execute(
                "UPDATE scans SET status = 'completed', findings = ?, finished_at = ?, error = NULL WHERE id = ?",
                (len(records), time.time(), scan_id),
            )
        return True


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
    """
    store = Store(Path(db_path))
    store.initialise()
    if seed_users:
        # Two ordinary users and an administrator: a cross-identity read needs
        # two ordinary users, and an administrator must not be attacked.
        injected = users if users is not None else _users_from_environment()
        for user_id, (token, role) in injected.items():
            store.ensure_user(user_id, token, role)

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
        version="0.2.2",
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
        identity = store.user_for_token(header[len("Bearer ") :].strip())
        if identity is None:
            raise HTTPException(status_code=401, detail="unknown token")
        return identity

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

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
    uvicorn.run(
        create_app(
            arguments.db,
            vulnerable=arguments.vulnerable,
            bundle_root=arguments.bundles,
            worker=worker,
            scan_budget=arguments.scan_budget,
        ),
        host=arguments.host,
        port=arguments.port,
        log_level="warning",
    )


if __name__ == "__main__":  # pragma: no cover
    main()
