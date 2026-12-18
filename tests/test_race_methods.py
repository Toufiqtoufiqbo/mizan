"""L5 race probes for PUT, PATCH and DELETE on single-use operations."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from mizan.core import Principal
from mizan.engine import Mizan, Target
from mizan.search import GuidedSearch
from mizan.traffic import TrafficLog, TrafficRecord


class _RaceApp(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    vulnerable = True
    state = "pending"
    lock = threading.Lock()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        cls = type(self)
        if cls.vulnerable:
            observed = cls.state
            time.sleep(0.08)
            if observed == "pending":
                cls.state = "approved"
                status = 200
            else:
                status = 409
        else:
            with cls.lock:
                if cls.state == "pending":
                    cls.state = "approved"
                    status = 200
                else:
                    status = 409
        payload = json.dumps({"id": "o1", "owner_id": "alice", "status": cls.state}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_PATCH = _handle
    do_PUT = _handle
    do_DELETE = _handle


@pytest.fixture()
def race_server():
    _RaceApp.vulnerable = True
    _RaceApp.state = "pending"
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RaceApp)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", _RaceApp
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _run(
    tmp_path: Path,
    base_url: str,
    method: str,
    *,
    path: str = "/orders/o1/approve",
    template: str = "/orders/{id}/approve",
    body: Any = None,
) -> tuple[Mizan, list[Any]]:
    traffic = tmp_path / "traffic.jsonl"
    TrafficLog(traffic).append(
        TrafficRecord(
            method=method,
            path=path,
            template=template,
            status=200,
            principal="alice",
            body=body,
            response={"id": "o1", "owner_id": "alice", "status": "pending"},
            resource_type="orders",
            resource_id="o1",
            resource_owner="alice",
        )
    )
    engine = Mizan(
        Target(base_url=base_url, principals=[Principal(id="alice", roles=("user",), token="token-alice")]),
        traffic_path=traffic,
    )
    engine.learn()
    violations = engine.attack(groups=["L5"])
    return engine, violations


@pytest.mark.parametrize("method", ["PATCH", "PUT", "DELETE"])
def test_single_use_race_is_detected_for_each_method(race_server, tmp_path: Path, method: str) -> None:
    base_url, _app = race_server
    _engine, violations = _run(tmp_path, base_url, method, body={"status": "approved"} if method != "DELETE" else None)
    assert violations, f"{method} race was not detected"
    assert any(violation.law in {"L5", "L6"} for violation in violations)


@pytest.mark.parametrize("method", ["PATCH", "PUT", "DELETE"])
def test_an_atomic_guard_blocks_each_method_and_produces_no_finding(race_server, tmp_path: Path, method: str) -> None:
    base_url, app = race_server
    app.vulnerable = False
    _engine, violations = _run(tmp_path, base_url, method, body={"status": "approved"} if method != "DELETE" else None)
    assert violations == []


@pytest.mark.parametrize("method", ["PATCH", "PUT"])
def test_an_idempotent_update_is_not_treated_as_a_race(race_server, tmp_path: Path, method: str) -> None:
    base_url, _app = race_server
    engine, violations = _run(
        tmp_path, base_url, method, path="/orders/o1", template="/orders/{id}", body={"status": "paid"}
    )
    assert violations == []
    assert engine.requests == 0, "an idempotent update was probed as a race"


def test_guided_search_offers_delete_race_variants() -> None:
    engine = SimpleNamespace(policy=SimpleNamespace(resources={"orders:o1": SimpleNamespace(id="o1", owner="alice")}))
    search = GuidedSearch(engine)
    variants = search._race_variants("DELETE", "/orders/{id}/approve", "/orders/o1/approve", None, "alice")
    assert [variant.repeat for variant in variants] == [2]
    assert variants[0].method == "DELETE"
