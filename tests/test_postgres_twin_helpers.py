"""Unit tests for the PostgreSQL Twin's pure parsing and safety helpers."""

from __future__ import annotations

import signal
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from mizan.postgres_twin import (
    CancellationToken,
    ConnectionTarget,
    OwnershipError,
    PartialCleanupError,
    RunInterrupted,
    SourceProtectionError,
    TwinLifecycleError,
    _conninfo,
    app_session_identity,
    control_session_identity,
    database_dsn,
    expected_seed_name,
    expected_worker_name,
    generated_name,
    parse_generated_name,
    password_file,
    redact,
    require_generated_name,
    require_psycopg,
)

RUN = "0123456789ab"


def test_redact_hides_explicit_secrets_and_dsn_passwords() -> None:
    assert redact("token=abc123 and postgresql://user:s3cret@db:5432/app", ["abc123"]) == (
        "token=*** and postgresql://user:***@db:5432/app"
    )
    assert redact("nothing to hide", ["", "absent"]) == "nothing to hide"


def test_generated_names_are_validated_and_round_trip() -> None:
    assert generated_name(RUN, "seed") == f"mizan_v61_{RUN}_seed"
    assert expected_seed_name(RUN) == generated_name(RUN, "seed")
    assert expected_worker_name(RUN, "w0") == f"mizan_v61_{RUN}_worker_w0"
    assert parse_generated_name(f"mizan_v61_{RUN}_seed") == (RUN, "seed", "")
    assert parse_generated_name(f"mizan_v61_{RUN}_worker_w0") == (RUN, "worker", "w0")
    assert parse_generated_name(f"mizan_v61_{RUN}_seed_w0") is None
    assert parse_generated_name(f"mizan_v61_{RUN}_worker") is None
    assert parse_generated_name("not_generated") is None
    with pytest.raises(OwnershipError, match="unknown database kind"):
        generated_name(RUN, "other")
    with pytest.raises(OwnershipError, match="run id"):
        generated_name("not-hex", "seed")
    with pytest.raises(OwnershipError, match="seed database has no worker id"):
        generated_name(RUN, "seed", "w0")
    with pytest.raises(OwnershipError, match="invalid worker id"):
        generated_name(RUN, "worker", "bad worker!")
    require_generated_name(f"mizan_v61_{RUN}_seed", run_id=RUN, kind="seed")
    with pytest.raises(OwnershipError, match="expected generated name"):
        require_generated_name("other", run_id=RUN, kind="seed")


def test_session_identities_name_run_and_worker() -> None:
    assert app_session_identity(RUN, "w0").endswith(f"{RUN}:w0")
    assert control_session_identity(RUN, "w1").endswith(f"{RUN}:w1")


def test_cancellation_token_raises_and_restores_handlers() -> None:
    token = CancellationToken()
    token.check()  # no signal received yet
    before = signal.getsignal(signal.SIGINT)
    with token:
        assert signal.getsignal(signal.SIGINT) == token._handle
    assert signal.getsignal(signal.SIGINT) == before
    token.signal_number = signal.SIGINT
    with pytest.raises(RunInterrupted, match="interrupted by signal"):
        token.check()
    with pytest.raises(RunInterrupted, match="interrupted by signal"):
        token._handle(signal.SIGTERM, None)
    assert token.signal_number == int(signal.SIGTERM)


def test_require_psycopg_reports_the_optional_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "psycopg", None)
    with pytest.raises(TwinLifecycleError, match=r"\[postgres\]"):
        require_psycopg()


def test_conninfo_rejects_an_unparseable_dsn() -> None:
    with pytest.raises(SourceProtectionError, match="could not be parsed"):
        _conninfo("not a dsn")


def test_connection_target_parses_hides_passwords_and_encodes_values() -> None:
    target = ConnectionTarget.parse(
        "postgresql://alice:p%40ss%3Aword@127.0.0.1:5433/shop?sslmode=require&connect_timeout=5"
    )
    assert target.host == "127.0.0.1"
    assert target.port == "5433"
    assert target.user == "alice"
    assert target.dbname == "shop"
    assert target.password == "p@ss:word"
    assert dict(target.query) == {"sslmode": "require", "connect_timeout": "5"}
    public = target.dsn(include_password=False)
    assert "p%40ss" not in public and "alice@127.0.0.1" in public
    private = target.dsn("worker", application_name="mizan-test")
    query = parse_qs(urlsplit(private).query)
    assert query["application_name"] == ["mizan-test"]
    assert urlsplit(private).path == "/worker"
    assert "***" not in private
    assert target.password_line("shop") == r"127.0.0.1:5433:shop:alice:p@ss\:word"
    no_password = ConnectionTarget.parse("postgresql://alice@localhost/shop")
    assert no_password.password_line("shop") == ""
    assert "alice@localhost" in no_password.dsn()


def test_connection_target_child_environment_strips_secrets_and_maps_ssl() -> None:
    target = ConnectionTarget.parse(
        "postgresql://alice:secret@db.example:5433/shop?sslmode=verify-full&connect_timeout=7"
    )
    env = target.child_environment(database="worker", passfile="/tmp/pgpass")
    assert "PGPASSWORD" not in env
    assert env["PGHOST"] == "db.example"
    assert env["PGPORT"] == "5433"
    assert env["PGUSER"] == "alice"
    assert env["PGDATABASE"] == "worker"
    assert env["PGSSLMODE"] == "verify-full"
    assert env["PGCONNECT_TIMEOUT"] == "7"
    assert env["PGPASSFILE"] == "/tmp/pgpass"
    assert "secret" not in env["PGHOST"] and "secret" not in env["PGUSER"]


def test_password_file_is_private_temporary_and_cleaned_up(tmp_path: Path) -> None:
    target = ConnectionTarget.parse("postgresql://alice:secret@localhost/shop")
    with password_file(target, database="worker", directory=tmp_path) as path:
        assert path is not None
        written = Path(path)
        assert written.read_text(encoding="utf-8") == "localhost:5432:worker:alice:secret\n"
        if sys.platform != "win32":
            assert written.stat().st_mode & 0o777 == 0o600
    assert not Path(path).exists()
    target_without_password = ConnectionTarget.parse("postgresql://alice@localhost/shop")
    with password_file(target_without_password, database="worker", directory=tmp_path) as none_path:
        assert none_path is None


def test_database_dsn_preserves_query_for_uris_and_keyword_dsns() -> None:
    uri = database_dsn("postgresql://user:pass@host:5432/source?sslmode=require", "worker", application_name="x")
    parts = urlsplit(uri)
    assert parts.path == "/worker"
    assert parse_qs(parts.query) == {"application_name": ["x"], "sslmode": ["require"]}
    keyword = database_dsn("host=127.0.0.1 port=5432 user=alice dbname=source", "worker")
    assert urlsplit(keyword).path == "/worker"


def test_partial_cleanup_error_reports_both_sides() -> None:
    error = PartialCleanupError(["a", "b"], ["c"], ["c: active session"])
    assert error.cleaned == ["a", "b"]
    assert error.remaining == ["c"]
    assert "2 deleted" in str(error) and "1 remaining" in str(error)
