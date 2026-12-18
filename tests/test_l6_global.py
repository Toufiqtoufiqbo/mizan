"""L6 global cardinality bounds counted across every principal."""

from __future__ import annotations

import sqlite3
import threading
import uuid
from pathlib import Path

from flask import Flask, jsonify, request

from mizan.attribution import SqliteAttributor
from mizan.core import Principal
from mizan.engine import Mizan, Target
from mizan.ownership import RelationshipContract
from mizan.tokens import make_token
from mizan.traffic import TrafficRecord


def _global_app(database: Path) -> Flask:
    app = Flask(__name__)

    @app.post("/items")
    def create_item():
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return jsonify({"error": "unauthorized"}), 401
        from mizan.identity import decode_token

        claims = decode_token(header[7:])
        if claims is None or not claims.subject:
            return jsonify({"error": "unauthorized"}), 401
        item_id = f"item-{uuid.uuid4().hex[:8]}"
        connection = sqlite3.connect(database)
        try:
            connection.execute(
                "INSERT INTO items (item_ref, owner_id, label) VALUES (?,?,?)",
                (item_id, claims.subject, "mizan"),
            )
            connection.commit()
        finally:
            connection.close()
        return jsonify({"item_ref": item_id, "label": "mizan", "owner_id": claims.subject}), 201

    return app


def test_a_global_bound_counts_every_principals_rows(tmp_path: Path) -> None:
    from werkzeug.serving import make_server

    database = tmp_path / "app.sqlite"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE items (item_ref TEXT PRIMARY KEY, owner_id TEXT, label TEXT)")
    # Bob already owns two rows; the global bound is three, and the
    # application itself only enforces a per-principal cap of three.
    connection.execute("INSERT INTO items VALUES ('b1', 'bob', 'seed')")
    connection.execute("INSERT INTO items VALUES ('b2', 'bob', 'seed')")
    connection.commit()
    connection.close()

    server = make_server("127.0.0.1", 0, _global_app(database))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        contract = RelationshipContract.from_dict(
            {
                "version": 1,
                "ownership": {
                    "items": {"source": "database_foreign_key", "column": "owner_id", "table": "items"},
                },
                "cardinality": [
                    {
                        "resource_type": "items",
                        "bound": 3,
                        "scope": "global",
                        "unit": "objects",
                        "source": "trusted_contract",
                        "enforcement": "reject_beyond",
                        "table": "items",
                    }
                ],
            },
            strict=True,
        )
        engine = Mizan(
            Target(
                base_url=f"http://127.0.0.1:{server.server_port}",
                principals=[
                    Principal(id="alice", roles=("user",), token=make_token("alice")),
                    Principal(id="bob", roles=("user",), token=make_token("bob")),
                ],
            ),
            attributor=SqliteAttributor(database),
            relationship_contract=contract,
        )
        engine.traffic.records = [
            TrafficRecord(
                method="POST",
                path="/items",
                status=201,
                principal="alice",
                body={"label": "mizan"},
                response={"item_ref": "seed", "owner_id": "alice"},
                resource_type="items",
                resource_id="seed",
            )
        ]
        engine.learn()
        violations = [item for item in engine.attack(groups=["L6"]) if item.law == "L6"]
    finally:
        server.shutdown()
        thread.join(timeout=5)

    assert violations, "the global bound was not enforced when one principal stayed under its own share"
    violation = violations[0]
    assert violation.evidence["scope"] == "global"
    assert violation.evidence["initial_count"] == 2
    assert violation.evidence["final_count"] > 3
    assert violation.evidence["bound"] == 3
