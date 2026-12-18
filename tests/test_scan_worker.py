"""Tests for the background scan worker and scan lifecycle."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from mizan.server import ScanWorker, Store, create_app

DEMO_SPEC = Path(__file__).resolve().parents[1] / "src" / "mizan" / "demo" / "openapi.json"


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _wait_for_status(client: TestClient, token: str, scan_id: str, statuses: set[str], timeout: float = 30.0) -> dict:
    deadline = time.time() + timeout
    last: dict[str, Any] = {}
    while time.time() < deadline:
        response = client.get(f"/scans/{scan_id}", headers=_auth(token))
        assert response.status_code == 200, response.text
        last = response.json()
        if last["status"] in statuses:
            return last
        time.sleep(0.1)
    raise AssertionError(f"scan {scan_id} stayed {last.get('status')!r}; last={last}")


def test_a_scan_without_configured_identities_fails_honestly(tmp_path: Path) -> None:
    token = "token-alice"
    app = create_app(
        tmp_path / "api.sqlite",
        users={"alice": (token, "user")},
        bundle_root=tmp_path / "bundles",
        worker=True,
        scan_tokens={},
        poll_interval=0.05,
    )
    with TestClient(app) as client:
        created = client.post(
            "/scans",
            json={"target": "http://127.0.0.1:8000/openapi.json"},
            headers=_auth(token),
        )
        assert created.status_code == 201
        scan_id = created.json()["id"]
        scan = _wait_for_status(client, token, scan_id, {"failed"}, timeout=10)
        assert scan["findings"] == 0
        assert "no scan identities" in scan["error"]
        assert scan["started_at"] is not None
        assert scan["finished_at"] is not None
        assert client.get(f"/scans/{scan_id}/findings", headers=_auth(token)).json() == []


def test_a_queued_scan_can_be_cancelled_and_is_never_claimed(tmp_path: Path) -> None:
    token = "token-alice"
    app = create_app(
        tmp_path / "api.sqlite",
        users={"alice": (token, "user")},
        bundle_root=tmp_path / "bundles",
    )
    with TestClient(app) as client:
        created = client.post(
            "/scans",
            json={"target": "http://127.0.0.1:8000/openapi.json"},
            headers=_auth(token),
        )
        scan_id = created.json()["id"]
        cancelled = client.post(f"/scans/{scan_id}/cancel", headers=_auth(token))
        assert cancelled.status_code == 200
        assert cancelled.json() == {"id": scan_id, "status": "cancelled"}
        assert client.get(f"/scans/{scan_id}", headers=_auth(token)).json()["status"] == "cancelled"
        assert client.post(f"/scans/{scan_id}/cancel", headers=_auth(token)).status_code == 409
        worker = ScanWorker(app.state.store, tmp_path / "bundles", {})
        assert worker.claim_next() is None


def test_cancelling_another_users_scan_is_a_404(tmp_path: Path) -> None:
    app = create_app(
        tmp_path / "api.sqlite",
        users={"alice": ("token-alice", "user"), "bob": ("token-bob", "user")},
    )
    with TestClient(app) as client:
        created = client.post(
            "/scans",
            json={"target": "http://127.0.0.1:8000/openapi.json"},
            headers=_auth("token-alice"),
        )
        scan_id = created.json()["id"]
        assert client.post(f"/scans/{scan_id}/cancel", headers=_auth("token-bob")).status_code == 404


def test_a_scan_left_running_by_a_dead_worker_is_failed_on_restart(tmp_path: Path) -> None:
    app = create_app(tmp_path / "api.sqlite", users={"alice": ("token-alice", "user")})
    store: Store = app.state.store
    with store.transaction() as connection:
        connection.execute(
            "INSERT INTO scans (id, owner_id, target, spec, mode, status, findings, created_at, started_at)"
            " VALUES ('scan-stuck', 'alice', 'http://127.0.0.1:8000/openapi.json', NULL, 'probes',"
            " 'running', 0, 1.0, 1.0)"
        )
    worker = ScanWorker(store, tmp_path / "bundles", {}, poll_interval=0.05)
    worker.start()
    try:
        connection = sqlite3.connect(tmp_path / "api.sqlite")
        connection.row_factory = sqlite3.Row
        try:
            row = connection.execute("SELECT * FROM scans WHERE id = 'scan-stuck'").fetchone()
        finally:
            connection.close()
    finally:
        worker.stop()
    assert row["status"] == "failed"
    assert "restarted" in row["error"]
    assert row["finished_at"] is not None


def test_malformed_scan_tokens_environment_is_rejected(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MIZAN_SCAN_TOKENS", "not json")
    with pytest.raises(ValueError, match="MIZAN_SCAN_TOKENS"):
        create_app(tmp_path / "api.sqlite", users={}, worker=True)
    monkeypatch.setenv("MIZAN_SCAN_TOKENS", '["alice"]')
    with pytest.raises(ValueError, match="MIZAN_SCAN_TOKENS"):
        create_app(tmp_path / "api.sqlite", users={}, worker=True)


class _WithSpec:
    """Serve the demo OpenAPI document next to the demo WSGI application."""

    def __init__(self, app: Any, spec: dict[str, Any]) -> None:
        self.app = app
        self.spec = spec

    def __call__(self, environ: dict[str, Any], start_response: Any) -> Any:
        if environ.get("PATH_INFO") == "/openapi.json":
            payload = json.dumps(self.spec).encode("utf-8")
            start_response(
                "200 OK",
                [("Content-Type", "application/json"), ("Content-Length", str(len(payload)))],
            )
            return [payload]
        return self.app(environ, start_response)


def test_the_worker_scans_the_demo_application_end_to_end(tmp_path: Path) -> None:
    from mizan.demo.app import DemoApp, serve
    from mizan.tokens import make_token as demo_token

    demo = DemoApp(tmp_path / "demo.sqlite")
    spec = json.loads(DEMO_SPEC.read_text(encoding="utf-8"))
    server, port, _thread = serve(_WithSpec(demo, spec))
    token = "token-alice"
    try:
        app = create_app(
            tmp_path / "api.sqlite",
            users={"alice": (token, "user")},
            bundle_root=tmp_path / "bundles",
            worker=True,
            scan_tokens={"alice": demo_token("alice", "user"), "bob": demo_token("bob", "user")},
            scan_budget=120,
            poll_interval=0.05,
        )
        with TestClient(app) as client:
            created = client.post(
                "/scans",
                json={"target": f"http://127.0.0.1:{port}"},
                headers=_auth(token),
            )
            assert created.status_code == 201, created.text
            scan_id = created.json()["id"]
            scan = _wait_for_status(client, token, scan_id, {"completed", "failed"}, timeout=90)
            assert scan["status"] == "completed", scan
            assert scan["error"] is None
            assert scan["findings"] >= 1
            findings = client.get(f"/scans/{scan_id}/findings", headers=_auth(token)).json()
            assert len(findings) == scan["findings"]
            assert {finding["law"] for finding in findings} & {"L2", "L4"}
            bundle = client.get(f"/scans/{scan_id}/bundle", headers=_auth(token))
            assert bundle.status_code == 200
            manifest = bundle.json()
            assert manifest["scan_id"] == scan_id
            assert manifest["status"] == "completed"
            assert len(manifest["findings"]) == scan["findings"]
            assert manifest["bundles"]
            for relative in manifest["bundles"]:
                assert (tmp_path / "bundles" / scan_id / relative / "replay.json").is_file()
    finally:
        server.shutdown()
        server.server_close()


def test_the_metrics_endpoint_summarises_scans(tmp_path: Path) -> None:
    token = "token-alice"
    app = create_app(
        tmp_path / "api.sqlite",
        users={"alice": (token, "user")},
        bundle_root=tmp_path / "bundles",
    )
    with TestClient(app) as client:
        assert client.get("/metrics").status_code == 401
        for _ in range(2):
            client.post(
                "/scans",
                json={"target": "http://127.0.0.1:8000/openapi.json"},
                headers=_auth(token),
            )
        metrics = client.get("/metrics", headers=_auth(token))
        assert metrics.status_code == 200
        payload = metrics.json()
        assert payload["scans"] == {"queued": 2}
        assert payload["scans_total"] == 2
        assert payload["findings_total"] == 0


def test_the_server_entry_point_offers_worker_controls() -> None:
    import subprocess
    import sys

    completed = subprocess.run(
        [sys.executable, "-m", "mizan.server", "--help"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 0
    assert "--no-worker" in completed.stdout
    assert "--scan-budget" in completed.stdout
