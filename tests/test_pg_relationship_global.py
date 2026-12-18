"""PostgreSQL integration for L4 relationship grants and L6 global bounds.

The SQLite tests in ``test_l4_relationship.py`` and ``test_l6_global.py``
exercise the same engine paths against ``SqliteAttributor``. These tests
exercise them against ``PostgresAttributor`` with a real PostgreSQL server, so
the capability matrix's PostgreSQL column has direct evidence.
"""

from __future__ import annotations

import os
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any

import pytest
from flask import Flask, jsonify, request
from werkzeug.serving import make_server

from mizan.core import AuthorizationOutcome, Principal
from mizan.engine import Mizan, Target
from mizan.ownership import RelationshipContract
from mizan.postgres_attribution import PostgresAttributor
from mizan.tokens import make_token
from mizan.traffic import TrafficRecord

DSN_ENV = "MIZAN_PG_RELATIONSHIP_TEST_DSN"
TOKENS = {"alice": make_token("alice"), "bob": make_token("bob"), "carol": make_token("carol")}


@pytest.fixture(scope="module")
def dsn():
    value = os.environ.get(DSN_ENV) or os.environ.get("MIZAN_TEST_POSTGRES_DSN")
    if value:
        dsn_value = value if "connect_timeout" in value else value + "?connect_timeout=15"
    else:
        pgserver = pytest.importorskip("pgserver", reason="a real PostgreSQL is required for integration tests")
        dsn_value = pgserver.get_server(
            pgdata=Path(tempfile.mkdtemp(prefix="mizan-pg-rel-")), cleanup_mode="delete"
        ).get_uri()
    os.environ[DSN_ENV] = dsn_value
    return dsn_value


def _admin(dsn: str):
    import psycopg

    return psycopg.connect(dsn, autocommit=True)


def _reset_schema(dsn: str, schema: str, statements: list[str]) -> None:
    from psycopg import sql

    admin = _admin(dsn)
    try:
        with admin.cursor() as cursor:
            cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            for statement in statements:
                cursor.execute(statement.format(schema=schema))
    finally:
        admin.close()


def _drop_schema(dsn: str, schema: str) -> None:
    from psycopg import sql

    admin = _admin(dsn)
    try:
        with admin.cursor() as cursor:
            cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
    finally:
        admin.close()


def _caller() -> str | None:
    from mizan.identity import decode_token

    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    claims = decode_token(header[7:])
    return claims.subject if claims else None


def _context(cursor: Any, principal: str, correlation: str) -> None:
    cursor.execute("SELECT set_config('mizan.principal', %s, true)", (principal,))
    cursor.execute("SELECT set_config('mizan.request_id', %s, true)", (correlation,))


def _relationship_contract() -> RelationshipContract:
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
                            "table": "user_admins",
                            "resource_fk": "user_id",
                            "principal_fk": "admin_id",
                        },
                    }
                ]
            },
        },
        strict=True,
    )


def _relationship_app(dsn: str, schema: str) -> Flask:
    import psycopg

    app = Flask(__name__)

    @app.patch("/users/<user_id>")
    def update_user(user_id: str):
        actor = _caller()
        if actor is None:
            return jsonify({"error": "unauthorized"}), 401
        body = request.get_json(silent=True) or {}
        role = body.get("role")
        connection = psycopg.connect(dsn)
        try:
            with connection.cursor() as cursor:
                _context(cursor, actor, request.headers.get("X-Mizan-Request-Id", ""))
                cursor.execute(f'SELECT id, name, role FROM "{schema}".users WHERE id = %s', (user_id,))
                row = cursor.fetchone()
                if row is None:
                    return jsonify({"error": "not found"}), 404
                new_role = role if isinstance(role, str) else row[2]
                cursor.execute(
                    f'UPDATE "{schema}".users SET role = %s WHERE id = %s',
                    (new_role, user_id),
                )
            connection.commit()
            return jsonify({"id": row[0], "name": row[1], "role": new_role})
        finally:
            connection.close()

    return app


def _global_app(dsn: str, schema: str, *, enforce: bool) -> Flask:
    import psycopg

    app = Flask(__name__)

    @app.post("/items")
    def create_item():
        actor = _caller()
        if actor is None:
            return jsonify({"error": "unauthorized"}), 401
        body = request.get_json(silent=True) or {}
        label = body.get("label") if isinstance(body.get("label"), str) else "mizan"
        connection = psycopg.connect(dsn)
        try:
            with connection.cursor() as cursor:
                _context(cursor, actor, request.headers.get("X-Mizan-Request-Id", ""))
                cursor.execute(f'SELECT count(*) FROM "{schema}".items')
                current = int(cursor.fetchone()[0])
                if enforce and current >= 3:
                    return jsonify({"error": "quota exceeded"}), 409
                item_ref = f"item-{uuid.uuid4().hex[:8]}"
                cursor.execute(
                    f'INSERT INTO "{schema}".items (item_ref, owner_id, label) VALUES (%s, %s, %s)',
                    (item_ref, actor, label),
                )
            connection.commit()
            return jsonify({"item_ref": item_ref, "label": label, "owner_id": actor}), 201
        finally:
            connection.close()

    return app


def _serve(app: Flask):
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _provider(dsn: str, schema: str) -> PostgresAttributor:
    import psycopg

    connection = psycopg.connect(dsn, autocommit=True)
    provider = PostgresAttributor(connection, schemas=(schema,), audit_schema=schema)
    provider.auditor.install()
    return provider


def _seed_relationship(dsn: str, schema: str, *, grants: list[tuple[str, str]] | None = None) -> None:
    import psycopg

    connection = psycopg.connect(dsn)
    try:
        with connection.cursor() as cursor:
            for user_id, name, role in (
                ("alice", "Alice", "user"),
                ("bob", "Bob", "user"),
                ("carol", "Carol", "user"),
                ("root", "Root", "admin"),
            ):
                cursor.execute(
                    f'INSERT INTO "{schema}".users (id, name, role) VALUES (%s, %s, %s)',
                    (user_id, name, role),
                )
            for user_id, admin_id in grants if grants is not None else [("alice", "bob")]:
                cursor.execute(
                    f'INSERT INTO "{schema}".user_admins (user_id, admin_id) VALUES (%s, %s)',
                    (user_id, admin_id),
                )
        connection.commit()
    finally:
        connection.close()


def _relationship_engine(port: int, dsn: str, schema: str, provider: PostgresAttributor, actor: str) -> Mizan:
    engine = Mizan(
        Target(
            base_url=f"http://127.0.0.1:{port}",
            principals=[Principal(id=actor, roles=("user",), token=TOKENS[actor])],
        ),
        attributor=provider,
        relationship_contract=_relationship_contract(),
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


@pytest.mark.postgres_integration
@pytest.mark.parametrize(("actor", "authorized"), [("alice", False), ("bob", True), ("carol", False)])
def test_pg_only_the_actor_listed_in_the_grant_table_is_authorized(dsn, actor: str, authorized: bool) -> None:
    schema = "pgrel"
    _reset_schema(
        dsn,
        schema,
        [
            "CREATE TABLE {schema}.users (id TEXT PRIMARY KEY, name TEXT, role TEXT)",
            "CREATE TABLE {schema}.user_admins ("
            "user_id TEXT NOT NULL REFERENCES {schema}.users(id), "
            "admin_id TEXT NOT NULL REFERENCES {schema}.users(id), "
            "PRIMARY KEY (user_id, admin_id))",
        ],
    )
    try:
        _seed_relationship(dsn, schema)
        provider = _provider(dsn, schema)
        server, thread = _serve(_relationship_app(dsn, schema))
        try:
            engine = _relationship_engine(server.server_port, dsn, schema, provider, actor)
            violations = engine.attack(groups=["L4"])
        finally:
            server.shutdown()
            thread.join(timeout=5)
            provider.connection.close()

        outcomes = {(item["principal"], item["outcome"]) for item in engine.outcomes if item["law"] == "L4"}
        if authorized:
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
    finally:
        _drop_schema(dsn, schema)


@pytest.mark.postgres_integration
def test_pg_removing_the_grant_row_removes_the_authorization(dsn) -> None:
    schema = "pgrel"
    _reset_schema(
        dsn,
        schema,
        [
            "CREATE TABLE {schema}.users (id TEXT PRIMARY KEY, name TEXT, role TEXT)",
            "CREATE TABLE {schema}.user_admins ("
            "user_id TEXT NOT NULL REFERENCES {schema}.users(id), "
            "admin_id TEXT NOT NULL REFERENCES {schema}.users(id), "
            "PRIMARY KEY (user_id, admin_id))",
        ],
    )
    try:
        _seed_relationship(dsn, schema, grants=[])
        provider = _provider(dsn, schema)
        server, thread = _serve(_relationship_app(dsn, schema))
        try:
            engine = _relationship_engine(server.server_port, dsn, schema, provider, "bob")
            violations = engine.attack(groups=["L4"])
        finally:
            server.shutdown()
            thread.join(timeout=5)
            provider.connection.close()
        assert [violation.principal for violation in violations] == ["bob"]
    finally:
        _drop_schema(dsn, schema)


def _global_contract(*, bound: int = 3) -> RelationshipContract:
    return RelationshipContract.from_dict(
        {
            "version": 1,
            "ownership": {
                "items": {"source": "database_foreign_key", "column": "owner_id", "table": "items"},
            },
            "cardinality": [
                {
                    "resource_type": "items",
                    "bound": bound,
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


def _seed_items(dsn: str, schema: str) -> None:
    import psycopg

    connection = psycopg.connect(dsn)
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                f'INSERT INTO "{schema}".items (item_ref, owner_id, label) VALUES (%s, %s, %s)', ("b1", "bob", "seed")
            )
            cursor.execute(
                f'INSERT INTO "{schema}".items (item_ref, owner_id, label) VALUES (%s, %s, %s)', ("b2", "bob", "seed")
            )
        connection.commit()
    finally:
        connection.close()


def _global_engine(port: int, provider: PostgresAttributor) -> Mizan:
    engine = Mizan(
        Target(
            base_url=f"http://127.0.0.1:{port}",
            principals=[
                Principal(id="alice", roles=("user",), token=TOKENS["alice"]),
                Principal(id="bob", roles=("user",), token=TOKENS["bob"]),
            ],
        ),
        attributor=provider,
        relationship_contract=_global_contract(),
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
    return engine


@pytest.mark.postgres_integration
def test_pg_a_global_bound_counts_every_principals_rows(dsn) -> None:
    schema = "pgglobal"
    _reset_schema(
        dsn,
        schema,
        ["CREATE TABLE {schema}.items (item_ref TEXT PRIMARY KEY, owner_id TEXT, label TEXT)"],
    )
    try:
        _seed_items(dsn, schema)
        provider = _provider(dsn, schema)
        server, thread = _serve(_global_app(dsn, schema, enforce=False))
        try:
            engine = _global_engine(server.server_port, provider)
            violations = [item for item in engine.attack(groups=["L6"]) if item.law == "L6"]
        finally:
            server.shutdown()
            thread.join(timeout=5)
            provider.connection.close()

        assert violations, "the global bound was not enforced when one principal stayed under its own share"
        evidence = violations[0].evidence
        assert evidence["scope"] == "global"
        assert evidence["initial_count"] == 2
        assert evidence["final_count"] > 3
        assert evidence["bound"] == 3
        assert evidence["verification"] == "database row count"
        assert evidence["table"] == "items"
    finally:
        _drop_schema(dsn, schema)


@pytest.mark.postgres_integration
def test_pg_global_bound_enforced_returns_no_finding(dsn) -> None:
    schema = "pgglobal"
    _reset_schema(
        dsn,
        schema,
        ["CREATE TABLE {schema}.items (item_ref TEXT PRIMARY KEY, owner_id TEXT, label TEXT)"],
    )
    try:
        _seed_items(dsn, schema)
        provider = _provider(dsn, schema)
        server, thread = _serve(_global_app(dsn, schema, enforce=True))
        try:
            engine = _global_engine(server.server_port, provider)
            violations = [item for item in engine.attack(groups=["L6"]) if item.law == "L6"]
        finally:
            server.shutdown()
            thread.join(timeout=5)
            provider.connection.close()
        assert violations == []
    finally:
        _drop_schema(dsn, schema)
