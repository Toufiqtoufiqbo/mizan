"""Direct PostgreSQL snapshot-diff attribution tests (no audit triggers)."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

from mizan.postgres_attribution import PostgresSnapshotAttributor


@pytest.fixture(scope="module")
def dsn():
    value = os.environ.get("MIZAN_TEST_POSTGRES_DSN")
    if value:
        dsn_value = value if "connect_timeout" in value else value + "?connect_timeout=15"
    else:
        pgserver = pytest.importorskip("pgserver", reason="a real PostgreSQL is required for integration tests")
        pgdata = Path(tempfile.mkdtemp(prefix="mizan-pg-snapshot-"))
        dsn_value = pgserver.get_server(pgdata=pgdata, cleanup_mode="delete").get_uri()
    return dsn_value


@pytest.mark.postgres_integration
def test_snapshot_attributor_tracks_insert_update_and_delete_without_triggers(dsn) -> None:
    import psycopg
    from psycopg import sql

    admin = psycopg.connect(dsn, autocommit=True, connect_timeout=15)
    provider = None
    try:
        with admin.cursor() as cursor:
            cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier("pgsnap")))
            cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier("pgsnap")))
            cursor.execute(
                "CREATE TABLE pgsnap.items (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, value TEXT NOT NULL)"
            )
            cursor.execute("SELECT to_regclass('pgsnap.mizan_audit')")
            assert cursor.fetchone()[0] is None, "snapshot attribution must not need an audit table"
        provider = PostgresSnapshotAttributor(dsn, schemas=("pgsnap",))

        before = provider.snapshot()
        with admin.cursor() as cursor:
            cursor.execute("INSERT INTO pgsnap.items (id, owner_id, value) VALUES ('i1', 'alice', 'v1')")
        inserted = provider.diff(before, principal="alice", method="POST", path="/items")
        assert len(inserted) == 1
        event = inserted[0]
        assert event.table == "pgsnap.items"
        assert event.row_id == "i1"
        assert event.row_key == "i1"
        assert event.row_owner == "alice"
        assert event.method == "POST"
        assert event.attribution == "confirmed"

        before = provider.snapshot()
        with admin.cursor() as cursor:
            cursor.execute("UPDATE pgsnap.items SET value = 'v2' WHERE id = 'i1'")
        updated = provider.diff(before, principal="alice", method="PUT", path="/items/i1")
        assert len(updated) == 1
        assert updated[0].columns == {"value": "v2"}
        assert updated[0].row_owner == "alice"

        before = provider.snapshot()
        with admin.cursor() as cursor:
            cursor.execute("DELETE FROM pgsnap.items WHERE id = 'i1'")
        deleted = provider.diff(before, principal="alice", method="DELETE", path="/items/i1")
        assert len(deleted) == 1
        assert deleted[0].columns == {"id": None, "owner_id": None, "value": None}
        assert deleted[0].row_owner == "alice"

        before = provider.snapshot()
        assert provider.diff(before, principal="alice", method="PUT", path="/items/i1") == []
    finally:
        if provider is not None:
            provider.close()
        with admin.cursor() as cursor:
            cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier("pgsnap")))
        admin.close()
