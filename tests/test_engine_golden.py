"""Golden behaviour snapshot for engine learn/attack output.

The golden file records the exact evidence, outcome, inconclusive and coverage
shape produced by a deterministic SQLite application. Pure refactoring of the
engine must keep this snapshot byte-for-byte equivalent after URL/request-id
normalisation.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from flask import Flask, jsonify, request
from werkzeug.serving import make_server

from mizan.attribution import SqliteAttributor
from mizan.core import Principal
from mizan.engine import Mizan, Target
from mizan.ownership import RelationshipContract
from mizan.tokens import make_token
from mizan.traffic import TrafficRecord

GOLDEN = Path(__file__).resolve().parent / "fixtures" / "golden" / "engine_l2_l3.json"
TOKENS = {"alice": make_token("alice"), "bob": make_token("bob")}


def _app(database: Path) -> Flask:
    app = Flask(__name__)

    def caller() -> str | None:
        from mizan.identity import decode_token

        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        claims = decode_token(header[7:])
        return claims.subject if claims else None

    @app.get("/me")
    def me():
        actor = caller()
        if actor is None:
            return jsonify({"error": "unauthorized"}), 401
        return jsonify({"id": actor, "owner_id": actor})

    @app.get("/orders/<order_id>")
    def read_order(order_id: str):
        actor = caller()
        if actor is None:
            return jsonify({"error": "unauthorized"}), 401
        connection = sqlite3.connect(database)
        try:
            row = connection.execute(
                "SELECT id, owner_id, sku, quantity, status, created_at FROM orders WHERE id = ?", (order_id,)
            ).fetchone()
        finally:
            connection.close()
        if row is None:
            return jsonify({"error": "not found"}), 404
        # Deliberately vulnerable read: any authenticated caller sees the order.
        return jsonify(
            {
                "id": row[0],
                "owner_id": row[1],
                "sku": row[2],
                "quantity": row[3],
                "status": row[4],
                "created_at": row[5],
            }
        )

    @app.put("/orders/<order_id>")
    def update_order(order_id: str):
        actor = caller()
        if actor is None:
            return jsonify({"error": "unauthorized"}), 401
        body = request.get_json(silent=True) or {}
        connection = sqlite3.connect(database)
        try:
            row = connection.execute("SELECT owner_id, status FROM orders WHERE id = ?", (order_id,)).fetchone()
            if row is None:
                return jsonify({"error": "not found"}), 404
            status = body.get("status") if isinstance(body.get("status"), str) else row[1]
            connection.execute("UPDATE orders SET status = ? WHERE id = ?", (status, order_id))
            connection.commit()
            return jsonify({"id": order_id, "owner_id": row[0], "status": status})
        finally:
            connection.close()

    return app


def _scan() -> dict[str, Any]:
    with TemporaryDirectory() as directory:
        root = Path(directory)
        database = root / "app.sqlite"
        connection = sqlite3.connect(database)
        connection.executescript(
            """
            CREATE TABLE users (id TEXT PRIMARY KEY, role TEXT NOT NULL);
            CREATE TABLE orders (
                id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id),
                sku TEXT NOT NULL, quantity INTEGER NOT NULL, status TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            INSERT INTO users VALUES ('alice', 'user');
            INSERT INTO users VALUES ('bob', 'user');
            INSERT INTO orders VALUES ('o1', 'alice', 'SKU-1', 1, 'created', 100.0);
            INSERT INTO orders VALUES ('o2', 'bob', 'SKU-2', 2, 'created', 200.0);
            """
        )
        connection.commit()
        connection.close()
        provider = SqliteAttributor(database)
        server = make_server("127.0.0.1", 0, _app(database))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            contract = RelationshipContract.from_dict(
                {
                    "version": 1,
                    "identity": {"endpoint": "/me", "field": "id"},
                    "ownership": {
                        "orders": {"source": "database_foreign_key", "column": "owner_id", "table": "orders"}
                    },
                },
                strict=True,
            )
            engine = Mizan(
                Target(
                    base_url=f"http://127.0.0.1:{server.server_port}",
                    principals=[
                        Principal(id="alice", roles=("user",), token=TOKENS["alice"]),
                        Principal(id="bob", roles=("user",), token=TOKENS["bob"]),
                    ],
                ),
                attributor=provider,
                relationship_contract=contract,
            )
            engine.traffic.records = [
                TrafficRecord(
                    method="GET",
                    path="/me",
                    status=200,
                    principal="alice",
                    response={"id": "alice", "owner_id": "alice"},
                ),
                TrafficRecord(
                    method="GET",
                    path="/orders/o1",
                    status=200,
                    principal="alice",
                    response={"id": "o1", "owner_id": "alice", "sku": "SKU-1", "quantity": 1, "status": "created"},
                    resource_type="orders",
                    resource_id="o1",
                    resource_owner="alice",
                ),
                TrafficRecord(
                    method="PUT",
                    path="/orders/o1",
                    status=200,
                    principal="alice",
                    body={"status": "created"},
                    response={"id": "o1", "owner_id": "alice", "status": "created"},
                    resource_type="orders",
                    resource_id="o1",
                    resource_owner="alice",
                ),
            ]
            engine.learn()
            violations = engine.attack(groups=["L2", "L3"])
        finally:
            server.shutdown()
            thread.join(timeout=5)
        return {
            "violations": [violation.to_dict() for violation in violations],
            "outcomes": list(engine.outcomes),
            "inconclusive": list(engine.inconclusive_checks),
            "coverage": engine.coverage().to_dict(),
        }


def _normalize(snapshot: dict[str, Any]) -> dict[str, Any]:
    text = json.dumps(snapshot, sort_keys=True, ensure_ascii=False, default=str)
    text = re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:PORT", text)
    text = re.sub(r"[0-9a-f]{32}", "<uuid>", text)
    return json.loads(text)


def test_engine_output_matches_the_golden_snapshot() -> None:
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    expected = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert _normalize(_scan()) == expected
