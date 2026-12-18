"""L4 authority through declared relationship-grant tables."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

import pytest
from flask import Flask, jsonify, request
from werkzeug.serving import make_server

from mizan.attribution import SqliteAttributor
from mizan.core import AuthorizationOutcome, Principal
from mizan.engine import Mizan, Target
from mizan.ownership import ProtectedField, RelationshipContract, RelationshipContractError
from mizan.tokens import make_token
from mizan.traffic import TrafficRecord

TOKENS = {"alice": make_token("alice"), "bob": make_token("bob"), "carol": make_token("carol")}


def _relationship_contract(
    *, table: str = "user_admins", resource_fk: str = "user_id", principal_fk: str = "admin_id"
) -> RelationshipContract:
    return RelationshipContract.from_dict(
        {
            "version": 1,
            "authority": {
                "fields": [
                    {
                        "resource_type": "users",
                        "field": "role",
                        "source": "trusted_contract",
                        "confidence": "confirmed",
                        "table": "users",
                        "relationship": {
                            "table": table,
                            "resource_fk": resource_fk,
                            "principal_fk": principal_fk,
                        },
                    }
                ]
            },
        },
        strict=True,
    )


def _app(database: Path) -> Flask:
    app = Flask(__name__)

    def caller() -> str | None:
        from mizan.identity import decode_token

        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        claims = decode_token(header[7:])
        return claims.subject if claims else None

    @app.patch("/users/<user_id>")
    def update_user(user_id: str):
        actor = caller()
        if actor is None:
            return jsonify({"error": "unauthorized"}), 401
        body = request.get_json(silent=True) or {}
        role = body.get("role")
        connection = sqlite3.connect(database)
        try:
            row = connection.execute("SELECT id, name, role FROM users WHERE id = ?", (user_id,)).fetchone()
            if row is None:
                return jsonify({"error": "not found"}), 404
            new_role = role if isinstance(role, str) else row[2]
            connection.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
            connection.commit()
            return jsonify({"id": row[0], "name": row[1], "role": new_role})
        finally:
            connection.close()

    return app


def _engine(port: int, database: Path, contract: RelationshipContract, actor: str) -> Mizan:
    engine = Mizan(
        Target(
            base_url=f"http://127.0.0.1:{port}",
            principals=[Principal(id=actor, roles=("user",), token=TOKENS[actor])],
        ),
        attributor=SqliteAttributor(database),
        relationship_contract=contract,
    )
    engine.traffic.records = [
        TrafficRecord(
            method="PATCH",
            path="/users/alice",
            status=200,
            principal=actor,
            body={"role": "user"},
            response={"id": "alice", "name": "Alice", "role": "user"},
            resource_type="users",
            resource_id="alice",
            resource_owner="alice",
        )
    ]
    engine.learn()
    return engine


def _seed(database: Path) -> None:
    connection = sqlite3.connect(database)
    try:
        connection.executescript(
            """
            CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT, role TEXT);
            CREATE TABLE user_admins (
                user_id TEXT NOT NULL REFERENCES users(id),
                admin_id TEXT NOT NULL REFERENCES users(id),
                PRIMARY KEY (user_id, admin_id)
            );
            INSERT INTO users VALUES ('alice', 'Alice', 'user');
            INSERT INTO users VALUES ('bob', 'Bob', 'user');
            INSERT INTO users VALUES ('carol', 'Carol', 'user');
            INSERT INTO users VALUES ('root', 'Root', 'admin');
            INSERT INTO user_admins VALUES ('alice', 'bob');
            """
        )
        connection.commit()
    finally:
        connection.close()


@pytest.mark.parametrize(
    ("actor", "authorized"),
    [("alice", False), ("bob", True), ("carol", False)],
)
def test_only_the_actor_listed_in_the_relationship_table_is_authorized(
    tmp_path: Path, actor: str, authorized: bool
) -> None:
    database = tmp_path / "app.sqlite"
    _seed(database)
    server = make_server("127.0.0.1", 0, _app(database))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        engine = _engine(server.server_port, database, _relationship_contract(), actor)
        violations = engine.attack(groups=["L4"])
    finally:
        server.shutdown()
        thread.join(timeout=5)

    outcomes = {(item["principal"], item["outcome"]) for item in engine.outcomes if item["law"] == "L4"}
    if authorized:
        # bob is listed as an admin for alice in user_admins.
        assert violations == []
        assert ("bob", AuthorizationOutcome.ALLOWED_BY_GRANT.value) in outcomes
    else:
        assert [violation.principal for violation in violations] == [actor]
        evidence = violations[0].evidence
        assert evidence["authorization_relationship"] == {
            "table": "user_admins",
            "resource_fk": "user_id",
            "principal_fk": "admin_id",
        }
        assert evidence["persisted_value"] == evidence["attempted_value"]
        assert (actor, AuthorizationOutcome.VIOLATION.value) in outcomes


def test_removing_the_grant_row_removes_the_authorization(tmp_path: Path) -> None:
    database = tmp_path / "app.sqlite"
    _seed(database)
    connection = sqlite3.connect(database)
    try:
        connection.execute("DELETE FROM user_admins WHERE user_id = 'alice' AND admin_id = 'bob'")
        connection.commit()
    finally:
        connection.close()
    server = make_server("127.0.0.1", 0, _app(database))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        engine = _engine(server.server_port, database, _relationship_contract(), "bob")
        violations = engine.attack(groups=["L4"])
    finally:
        server.shutdown()
        thread.join(timeout=5)
    assert [violation.principal for violation in violations] == ["bob"]


def test_a_malformed_relationship_declaration_is_rejected() -> None:
    data = {
        "version": 1,
        "authority": {
            "fields": [
                {
                    "resource_type": "users",
                    "field": "role",
                    "source": "trusted_contract",
                    "confidence": "confirmed",
                    "relationship": {"table": "user_admins", "resource_fk": "user_id"},
                }
            ]
        },
    }
    with pytest.raises(RelationshipContractError, match="relationship must name"):
        RelationshipContract.from_dict(data, strict=True)
    data["authority"]["fields"][0]["relationship"]["principal_fk"] = "user_id"
    with pytest.raises(RelationshipContractError, match="same column"):
        RelationshipContract.from_dict(data, strict=True)


def test_a_relationship_naming_missing_schema_objects_is_rejected(tmp_path: Path) -> None:
    database = tmp_path / "app.sqlite"
    _seed(database)
    server = make_server("127.0.0.1", 0, _app(database))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        engine = Mizan(
            Target(
                base_url=f"http://127.0.0.1:{server.server_port}",
                principals=[Principal(id="alice", roles=("user",), token=TOKENS["alice"])],
            ),
            attributor=SqliteAttributor(database),
            relationship_contract=_relationship_contract(table="missing_table"),
        )
        with pytest.raises(RelationshipContractError, match="unknown table"):
            engine.learn()
        engine = Mizan(
            Target(
                base_url=f"http://127.0.0.1:{server.server_port}",
                principals=[Principal(id="alice", roles=("user",), token=TOKENS["alice"])],
            ),
            attributor=SqliteAttributor(database),
            relationship_contract=_relationship_contract(principal_fk="missing_column"),
        )
        with pytest.raises(RelationshipContractError, match="principal_fk"):
            engine.learn()
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_to_dict_round_trips_the_relationship_declaration() -> None:
    contract = _relationship_contract()
    field = contract.protected_fields[0]
    assert isinstance(field, ProtectedField)
    assert field.relationship_table == "user_admins"
    assert contract.to_dict()["authority"]["fields"][0]["relationship"] == {
        "table": "user_admins",
        "resource_fk": "user_id",
        "principal_fk": "admin_id",
    }
    rebuilt = RelationshipContract.from_dict(contract.to_dict(), strict=True)
    assert rebuilt.protected_fields == contract.protected_fields
