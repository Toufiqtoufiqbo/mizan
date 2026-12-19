"""Generalized external fixture for L3 path-identifier / natural-key writes.

The application is independent of Mizan: it has its own opaque-token
authentication, SQLite schema with a numeric surrogate primary key and unique
natural keys (``accounts.username``, ``notes.slug``), and an OpenAPI document.

The password endpoint returns HTTP 204 with an empty body and carries the
target account only in the path identifier, never in a response representation.
Variants exercise the positive and negative L3 patterns:

``clean``       - cross-user password updates are rejected (403), self updates work.
``cross_write`` - cross-user updates mutate the target account row (real L3 bug).
``self_service``- the path username is ignored and the caller's own row changes.
``noop``        - returns 204 for every request but mutates nothing.
``unrelated``   - changes the caller's own email row instead of the target account.
``no_owner``    - cross-user update mutates the target row, but the account
                  representation omits ownership evidence (cannot confirm L3
                  without another declared semantic signal).
``no_owner_self`` - same omitted ownership, but the caller's own row changes.
"""

from __future__ import annotations

import argparse
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    marker TEXT NOT NULL DEFAULT 'seed'
);
CREATE TABLE IF NOT EXISTS tokens (
    token TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    issued_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE,
    owner_id TEXT NOT NULL,
    body TEXT NOT NULL
);
"""

VARIANTS = ("clean", "cross_write", "self_service", "noop", "unrelated", "no_owner", "no_owner_self")
USERS = (
    ("alice", "alice-secret", "alice@example.test"),
    ("bob", "bob-secret", "bob@example.test"),
)


def create_app(database: str | Path, *, variant: str = "clean") -> Flask:
    if variant not in VARIANTS:
        raise ValueError(f"unknown variant {variant!r}")
    app = Flask(__name__)
    app.config["DATABASE"] = str(database)
    app.config["VARIANT"] = variant

    def connect() -> sqlite3.Connection:
        connection = sqlite3.connect(app.config["DATABASE"], timeout=15)
        connection.row_factory = sqlite3.Row
        return connection

    def initialise() -> None:
        connection = connect()
        with connection:
            connection.executescript(SCHEMA)
            for username, password, email in USERS:
                connection.execute(
                    "INSERT OR IGNORE INTO accounts (username, password, email) VALUES (?, ?, ?)",
                    (username, password, email),
                )
                connection.execute(
                    "INSERT OR IGNORE INTO notes (slug, owner_id, body) VALUES (?, ?, ?)",
                    (f"note-{username}", username, f"{username} private note"),
                )
        connection.close()

    initialise()

    def caller() -> str | None:
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        token = header[len("Bearer ") :].strip()
        connection = connect()
        try:
            row = connection.execute("SELECT username FROM tokens WHERE token = ?", (token,)).fetchone()
        finally:
            connection.close()
        return row["username"] if row else None

    def account_json(row: sqlite3.Row) -> dict[str, Any]:
        document: dict[str, Any] = {"username": row["username"], "email": row["email"]}
        if app.config["VARIANT"] not in {"no_owner", "no_owner_self"}:
            document["owner_id"] = row["username"]
        return document

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @app.post("/login")
    def login():
        body = request.get_json(silent=True) or {}
        username, password = body.get("username"), body.get("password")
        connection = connect()
        try:
            row = connection.execute(
                "SELECT username FROM accounts WHERE username = ? AND password = ?", (username, password)
            ).fetchone()
        finally:
            connection.close()
        if row is None:
            return jsonify({"error": "invalid credentials"}), 401
        token = secrets.token_urlsafe(24)
        connection = connect()
        with connection:
            connection.execute(
                "INSERT INTO tokens (token, username, issued_at) VALUES (?, ?, ?)",
                (token, row["username"], time.time()),
            )
        connection.close()
        return jsonify({"token": token})

    @app.get("/me")
    def me():
        username = caller()
        if username is None:
            return jsonify({"error": "unauthorized"}), 401
        return jsonify({"username": username})

    @app.get("/accounts")
    def list_accounts():
        if caller() is None:
            return jsonify({"error": "unauthorized"}), 401
        connection = connect()
        try:
            rows = connection.execute("SELECT username FROM accounts ORDER BY username").fetchall()
        finally:
            connection.close()
        return jsonify({"accounts": [{"username": row["username"]} for row in rows]})

    @app.get("/accounts/<username>")
    def read_account(username: str):
        actor = caller()
        if actor is None:
            return jsonify({"error": "unauthorized"}), 401
        if actor != username:
            return jsonify({"error": "forbidden"}), 403
        connection = connect()
        try:
            row = connection.execute("SELECT * FROM accounts WHERE username = ?", (username,)).fetchone()
        finally:
            connection.close()
        if row is None:
            return jsonify({"error": "not found"}), 404
        return jsonify(account_json(row))

    @app.put("/accounts/<username>/password")
    def update_password(username: str):
        actor = caller()
        if actor is None:
            return jsonify({"error": "unauthorized"}), 401
        body = request.get_json(silent=True) or {}
        new_password = body.get("password")
        if not isinstance(new_password, str) or not new_password:
            return jsonify({"error": "password is required"}), 400
        variant = app.config["VARIANT"]
        if variant == "noop":
            return "", 204
        connection = connect()
        with connection:
            target = connection.execute("SELECT * FROM accounts WHERE username = ?", (username,)).fetchone()
            if target is None:
                return jsonify({"error": "not found"}), 404
            if variant == "clean":
                if actor != username:
                    return jsonify({"error": "forbidden"}), 403
                connection.execute("UPDATE accounts SET password = ? WHERE username = ?", (new_password, actor))
            elif variant == "cross_write":
                connection.execute("UPDATE accounts SET password = ? WHERE username = ?", (new_password, username))
            elif variant == "self_service":
                # The path identifier is ignored; the caller's own row changes.
                connection.execute("UPDATE accounts SET password = ? WHERE username = ?", (new_password, actor))
            elif variant == "unrelated":
                # A different resource (the caller's own email) changes.
                connection.execute(
                    "UPDATE accounts SET email = ? WHERE username = ?", (f"{actor}+mizan@example.test", actor)
                )
            elif variant == "no_owner":
                connection.execute("UPDATE accounts SET password = ? WHERE username = ?", (new_password, username))
            elif variant == "no_owner_self":
                connection.execute("UPDATE accounts SET password = ? WHERE username = ?", (new_password, actor))
        connection.close()
        return "", 204

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the generalized L3 account fixture")
    parser.add_argument("--db", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--variant", default="clean", choices=VARIANTS)
    arguments = parser.parse_args()
    application = create_app(arguments.db, variant=arguments.variant)
    from socketserver import ThreadingMixIn
    from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

    class _Threaded(ThreadingMixIn, WSGIServer):
        daemon_threads = True

    class _Quiet(WSGIRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    server = make_server("127.0.0.1", arguments.port, application, server_class=_Threaded, handler_class=_Quiet)
    server.serve_forever()


if __name__ == "__main__":
    main()
