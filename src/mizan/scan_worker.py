"""Background scan worker for the Mīzān control plane.

The control plane only queues scans; this module turns a queued row into a
complete scan: fetch the OpenAPI document, learn normal traffic through the
recording proxy, learn the laws, attack them, store the findings and write the
proof bundles under ``bundle_root/<scan_id>/``.

The worker is intentionally independent from FastAPI so the execution logic can
be tested and reused without the web layer. Target validation is injected by
the caller (the control plane's ``validate_target``).
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

#: JSON object mapping principal names to the target application's tokens.
#: Like the CLI's MIZAN_TOKENS, the tokens are read from the environment and
#: are never stored in the control-plane database or returned by the API.
SCAN_TOKENS_ENV = "MIZAN_SCAN_TOKENS"

#: How many HTTP requests one scan may send.
DEFAULT_SCAN_BUDGET = 200

#: The maximum serialized size of a finding's evidence object.
MAX_EVIDENCE_BYTES = 10_000

#: The stored error message is capped so a failure cannot bloat the row.
MAX_SCAN_ERROR_CHARS = 500


class ScanError(RuntimeError):
    """A scan could not run; the message is stored on the scan row."""


def scan_tokens_from_environment() -> dict[str, str]:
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


def scan_endpoints(target: str, spec: str | None) -> tuple[str, str]:
    """The API base URL and the OpenAPI document URL for a scan request.

    ``target`` may be the API base URL (``http://host:port``) or the document
    itself (``http://host:port/openapi.json``). An explicit ``spec`` always
    wins as the document URL; the base URL is still derived from ``target``.
    """
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(target)
    if parts.path.lower().endswith((".json", ".yaml", ".yml")):
        base_path = parts.path.rsplit("/", 1)[0]
        base_url = urlunsplit((parts.scheme, parts.netloc, base_path, "", "")).rstrip("/")
        return base_url, spec or target
    base_url = target.rstrip("/")
    return base_url, spec or base_url + "/openapi.json"


def fetch_spec(spec_url: str) -> dict[str, Any]:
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
    validator: Callable[[str], Any] | None = None,
) -> list[dict[str, Any]]:
    """Execute one queued scan and return its findings for the store."""
    from mizan.core import Principal
    from mizan.engine import Mizan, Target
    from mizan.identity import decode_token
    from mizan.learning import learn_from_spec
    from mizan.proxy import RecordingProxy

    if validator is None:
        raise ScanError("no target validator is configured for the scan worker")
    scan_id = str(scan["id"])
    target = str(scan["target"])
    try:
        validator(target)
        base_url, spec_url = scan_endpoints(target, scan.get("spec"))
        validator(spec_url)
    except Exception as exc:
        detail = getattr(exc, "detail", str(exc))
        raise ScanError(f"the stored target is not allowed: {detail}") from None
    if not tokens:
        raise ScanError(
            f"no scan identities are configured; set {SCAN_TOKENS_ENV} to a JSON object mapping principals to tokens"
        )

    document = fetch_spec(spec_url)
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
        store: Any,
        bundle_root: str | Path,
        tokens: dict[str, str],
        *,
        budget: int = DEFAULT_SCAN_BUDGET,
        poll_interval: float = 0.25,
        validator: Callable[[str], Any] | None = None,
    ) -> None:
        self.store = store
        self.bundle_root = Path(bundle_root)
        self.tokens = dict(tokens)
        self.budget = max(1, int(budget))
        self.poll_interval = max(0.01, float(poll_interval))
        self.validator = validator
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
            records = run_scan_job(
                scan,
                bundle_root=self.bundle_root,
                tokens=self.tokens,
                budget=self.budget,
                validator=self.validator,
            )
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
