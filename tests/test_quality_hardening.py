"""Regression tests for the quality-hardening pass."""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner

from mizan.core import RequestBudgetExhausted, Step, Violation
from mizan.learning import operations, sample_body
from mizan.races import looks_single_use, run_concurrently
from mizan.regression import attack_succeeds, build_attack, render_test
from mizan.search import Action, GuidedSearch, Node
from mizan.tokens import TokenResolver
from mizan.traffic import infer_resource

# --------------------------------------------------------------------------- #
# Races and search
# --------------------------------------------------------------------------- #


def test_single_use_hints_ignore_the_host_and_the_query() -> None:
    assert looks_single_use("/orders/o1/approve")
    assert not looks_single_use("https://pay.example.com/api/items")
    assert not looks_single_use("http://127.0.0.1:8000/orders?use=1")
    assert not looks_single_use("/users/me")


def test_single_use_url_with_pay_host_is_not_flagged_as_a_race() -> None:
    from mizan.races import RaceOutcome, detect_race

    outcome = RaceOutcome(url="https://pay.example.com/api/items", method="POST", statuses=[200, 200])
    assert detect_race(outcome=outcome, before=[], after=[], principal="alice") is None


def test_a_budget_stop_inside_concurrency_is_not_swallowed() -> None:
    def stop() -> Any:
        raise RequestBudgetExhausted("budget")

    with pytest.raises(RequestBudgetExhausted):
        run_concurrently([stop, stop])


def _search_with(owner_resources: dict[str, Any] | None = None) -> GuidedSearch:
    resources = owner_resources or {}
    engine = SimpleNamespace(policy=SimpleNamespace(resources=resources))
    return GuidedSearch(engine)


def test_race_variants_only_target_the_callers_own_resources() -> None:
    search = _search_with({"orders:o1": SimpleNamespace(id="o1", owner="alice")})
    assert search._paths_for("/orders/{id}/approve", "/orders/o1/approve", "bob", own_only=True) == []
    assert search._paths_for("/orders/{id}/approve", "/orders/o1/approve", "alice", own_only=True) == [
        "/orders/o1/approve"
    ]


def test_the_depth_limit_is_the_maximum_sequence_length() -> None:
    search = _search_with()
    search.depth = 1
    root = search._root
    root.untried = []
    child = Node(action=Action("GET", "/orders", None, "alice", "/orders"), parent=root)
    root.children.append(child)
    child.untried = [Action("GET", "/orders/o1", None, "alice", "/orders/{id}")]
    assert search._select(root) is None
    assert search._untried_for(child) == []


def test_the_best_node_is_the_action_that_caused_the_breach() -> None:
    search = _search_with()
    root = search._root
    first = Node(action=Action("GET", "/a", None, "alice", "/a"), parent=root, immediate_gain=0.0)
    root.children.append(first)
    second = Node(action=Action("GET", "/b", None, "alice", "/b"), parent=first, immediate_gain=5.0)
    first.children.append(second)
    first.value = second.value = 5.0
    assert search._best_node() is second
    assert _search_with()._best_node() is None


# --------------------------------------------------------------------------- #
# Learning, taint, identity, tokens, traffic, attribution
# --------------------------------------------------------------------------- #


def test_enum_values_are_sampled_before_generic_types() -> None:
    assert sample_body({"type": "string", "enum": ["active", "inactive"]}, {}) == "active"
    assert sample_body({"type": "string"}, {}) == "mizan"


def test_path_level_parameters_are_merged_with_operation_parameters() -> None:
    document = {
        "paths": {
            "/docs/{document_key}": {
                "parameters": [{"name": "document_key", "in": "path", "required": True}],
                "get": {"parameters": [{"name": "limit", "in": "query"}]},
            }
        }
    }
    (_method, _path, operation) = operations(document)[0]
    names = {(parameter["name"], parameter["in"]) for parameter in operation["parameters"]}
    assert names == {("document_key", "path"), ("limit", "query")}


def test_the_application_name_cannot_be_spoofed_inside_sql() -> None:
    from mizan.taint import PostgresLogParser

    parser = PostgresLogParser()
    events = parser.parse(
        [
            "2026-11-10 12:00:00.000 UTC [1] app=web LOG:  statement: INSERT INTO notes (body) VALUES ('mizan:alice')",
            "2026-11-10 12:00:01.000 UTC [1] mizan:bob LOG:  statement: "
            "INSERT INTO orders (id, amount) VALUES ('o1', 5)",
        ]
    )
    assert events[0].principal == "unknown"
    assert events[1].principal == "bob"


def test_a_deeply_nested_token_is_not_an_identity_and_does_not_crash() -> None:
    from mizan.identity import decode_token

    header = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    deep = ("[" * 5000 + "]" * 5000).encode()
    payload = base64.urlsafe_b64encode(deep).decode().rstrip("=")
    assert decode_token(f"{header}.{payload}.sig") is None


def test_a_normalized_principal_name_resolves_an_exact_json_token() -> None:
    resolver = TokenResolver.from_env({"MIZAN_TOKENS": '{"alice@example.com": "tok"}'})
    assert resolver.token_for("alice_example_com") == "tok"
    assert resolver.token_for("alice@example.com") == "tok"


def test_an_ambiguous_normalized_name_fails_closed() -> None:
    resolver = TokenResolver(tokens={"alice@example.com": "tok-1", "alice_example_com": "tok-2"})
    assert resolver.token_for("alice_example_com") == "tok-2"
    resolver = TokenResolver(tokens={"alice@example.com": "tok-1", "alice-example-com": "tok-2"})
    assert resolver.token_for("alice_example_com") is None


def test_a_nested_resource_is_named_after_its_nearest_collection() -> None:
    assert infer_resource({"id": "f1"}, "/scans/{id}/findings/{id}", path="/scans/s1/findings/f1") == (
        "findings",
        "f1",
        None,
    )


def test_composite_and_partial_unique_indexes_are_not_row_identities(tmp_path: Path) -> None:
    from mizan.attribution import SqliteAttributor

    database = tmp_path / "app.sqlite"
    connection = sqlite3.connect(database)
    try:
        connection.executescript(
            """
            CREATE TABLE t (id TEXT PRIMARY KEY, a TEXT, b TEXT, UNIQUE(a, b));
            CREATE TABLE c (x TEXT, y TEXT, PRIMARY KEY (x, y));
            CREATE TABLE p (id TEXT PRIMARY KEY, email TEXT UNIQUE);
            """
        )
        connection.commit()
    finally:
        connection.close()
    schema = SqliteAttributor(database).schema()
    table = schema.tables["t"]
    assert table.column("id").unique is True
    assert table.column("a").unique is False
    assert table.column("b").unique is False
    composite = schema.tables["c"]
    assert composite.column("x").unique is False
    assert composite.column("y").unique is False
    assert schema.tables["p"].column("email").unique is True


# --------------------------------------------------------------------------- #
# Twin isolation and cleanup
# --------------------------------------------------------------------------- #


def _twin(workspace: Path, data: Path, command: list[str] | None = None, timeout: float = 2.0):
    from mizan.twin import Twin, TwinSpec

    spec = TwinSpec(
        command=command or [sys.executable, "-c", "pass"],
        workdir=workspace,
        data_paths=[data],
        health_timeout=timeout,
    )
    return Twin(spec, workspace=workspace / "twin")


def test_a_reused_workspace_restores_the_new_runs_snapshot(tmp_path: Path) -> None:
    data = tmp_path / "state.txt"
    data.write_text("one", encoding="utf-8")
    first = _twin(tmp_path / "w", data)
    try:
        first.snapshot()
        first.snapshot()
    finally:
        first.stop()

    data.write_text("two", encoding="utf-8")
    second = _twin(tmp_path / "w", data)
    try:
        snapshot = second.snapshot()
        data.write_text("three", encoding="utf-8")
        second.restore()
        assert data.read_text(encoding="utf-8") == "two"
        assert snapshot.name != "snapshot-001"
    finally:
        second.stop()


def test_a_failed_start_does_not_leave_the_process_behind(tmp_path: Path) -> None:
    data = tmp_path / "state.txt"
    data.write_text("x", encoding="utf-8")
    twin = _twin(tmp_path / "w", data, command=[sys.executable, "-c", "import sys; sys.exit(1)"], timeout=2.0)
    with pytest.raises((RuntimeError, TimeoutError)):
        twin.start()
    assert twin.process is None
    assert twin._log.closed


# --------------------------------------------------------------------------- #
# Regression tests and bundles
# --------------------------------------------------------------------------- #


def test_untrusted_bundle_text_cannot_escape_the_generated_test(tmp_path: Path) -> None:
    violation = Violation(
        law="L2",
        title='"""\nimport os; os.system("calc")\n#',
        detail='"""\nimport os\n#',
        principal="bob",
        steps=[Step(method="GET", url="http://t/orders/o1", headers={}, body=None, status=200)],
        evidence={"object": "orders:o1"},
    )
    source = render_test(violation)
    compile(source, "test_generated.py", "exec")
    assert "\nimport os; os.system" not in source
    assert "def test_l2_" in source


def test_an_l5_regression_keeps_its_http_method_and_body() -> None:
    violation = Violation(
        law="L5",
        title="race",
        detail="",
        principal="alice",
        steps=[Step(method="PATCH", url="http://t/orders/o1", headers={}, body={"status": "pending"}, status=200)],
    )
    source = render_test(violation)
    compile(source, "test_l5.py", "exec")
    assert "METHOD = 'PATCH'" in source
    assert "BODY = {'status': 'pending'}" in source
    assert "requests.post" not in source
    assert "requests.request(" in source


def test_an_l3_attack_without_a_persisted_value_is_unsupported() -> None:
    violation = Violation(
        law="L3",
        title="cross-identity write",
        detail="",
        principal="alice",
        evidence={"owner": "alice", "verification_path": "/orders/o1"},
        steps=[
            Step(
                method="PATCH",
                url="http://t/orders/o1",
                headers={},
                body={"status": "mizan-probe-status"},
                status=200,
            )
        ],
    )
    attack = build_attack(violation)
    assert attack is not None
    assert attack.supported is False
    assert "persisted value" in attack.unsupported_reason


def test_the_query_string_survives_into_the_replay_path() -> None:
    violation = Violation(
        law="L2",
        title="read",
        detail="",
        principal="alice",
        evidence={"object": "orders:o1"},
        steps=[Step(method="GET", url="http://t/orders?owner=bob", headers={}, body=None, status=200)],
    )
    attack = build_attack(violation)
    assert attack is not None
    assert attack.path == "/orders?owner=bob"


def _bundle_with_replay(directory: Path, payload: dict[str, Any] | None = None) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    document = payload or {
        "law": "L2",
        "title": "read",
        "steps": [
            {
                "method": "GET",
                "url": "https://evil.example/orders/1?x=1",
                "headers": {"Authorization": "Bearer ${MIZAN_TOKEN_ALICE}"},
                "body": None,
                "status": 200,
            }
        ],
    }
    (directory / "replay.json").write_text(json.dumps(document), encoding="utf-8")
    return directory


def test_proof_verify_rewrites_target_and_adds_a_timeout(tmp_path: Path) -> None:
    from mizan.proof import ProofBundle

    directory = _bundle_with_replay(tmp_path / "bundle")

    class _Response:
        status_code = 200
        text = "{}"

        def json(self) -> dict[str, Any]:
            return {}

    class _Session:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str, dict[str, Any]]] = []

        def request(self, method: str, url: str, **kwargs: Any) -> _Response:
            self.calls.append((method, url, kwargs))
            return _Response()

    session = _Session()
    resolver = TokenResolver.from_env({"MIZAN_TOKEN_ALICE": "secret"})
    ProofBundle.load(directory).verify(session, resolver=resolver, target="http://127.0.0.1:9000")
    assert session.calls[0][1] == "http://127.0.0.1:9000/orders/1?x=1"
    assert session.calls[0][2]["timeout"] == 15.0
    assert session.calls[0][2]["headers"]["Authorization"] == "Bearer secret"


def test_sarif_skips_malformed_bundles_without_crashing(tmp_path: Path) -> None:
    from mizan.sarif import export_sarif, validate_sarif

    root = tmp_path / "bundles"
    (root / "bad-json").mkdir(parents=True)
    (root / "bad-json" / "replay.json").write_text("{not json", encoding="utf-8")
    (root / "not-object").mkdir()
    (root / "not-object" / "replay.json").write_text("[]", encoding="utf-8")
    (root / "bad-steps").mkdir()
    (root / "bad-steps" / "replay.json").write_text(
        json.dumps({"law": "L2", "title": "t", "steps": "nope"}), encoding="utf-8"
    )
    result = export_sarif(root, tmp_path / "out.sarif")
    assert result.results == 1
    assert len(result.warnings) == 2
    assert validate_sarif(result.document) == []


def test_spec_source_keeps_the_configured_timeout() -> None:
    from mizan.validation import SpecSource

    assert SpecSource.from_url("http://127.0.0.1:1/openapi.json", timeout=3).timeout == 3
    assert SpecSource.from_file("openapi.json", timeout=4).timeout == 4


def test_cli_replay_reports_unreadable_bundles_without_a_traceback(tmp_path: Path) -> None:
    from mizan.cli import main

    root = tmp_path / "bundles"
    (root / "empty").mkdir(parents=True)
    (root / "empty" / "replay.json").write_text("[]", encoding="utf-8")
    result = CliRunner().invoke(main, ["replay", str(root)])
    assert result.exit_code == 2
    assert "unreadable bundle" in result.output
    assert "Traceback" not in result.output


def test_cli_regress_handles_a_missing_principal(tmp_path: Path) -> None:
    from mizan.cli import main

    root = _bundle_with_replay(
        tmp_path / "bundle",
        {
            "law": "L2",
            "title": "read",
            "principal": None,
            "evidence": {"object": "orders:1"},
            "steps": [
                {
                    "method": "GET",
                    "url": "http://t/orders/1",
                    "headers": {},
                    "body": None,
                    "status": 200,
                }
            ],
        },
    )
    out = tmp_path / "tests"
    result = CliRunner().invoke(main, ["regress", str(root), "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert "MIZAN_TOKEN_ATTACKER" in result.output
    generated = out / "test_mizan_l2.py"
    assert generated.exists()
    compile(generated.read_text(encoding="utf-8"), str(generated), "exec")


@pytest.mark.skipif(os.name != "nt", reason="Windows path splitting")
def test_windows_command_paths_keep_their_backslashes() -> None:
    from mizan.cli import _split_command

    assert _split_command(r'"C:\venv\Scripts\python.exe" -m app --port {port}') == [
        r"C:\venv\Scripts\python.exe",
        "-m",
        "app",
        "--port",
        "{port}",
    ]


def test_an_unsupported_attack_is_not_reported_as_fixed(tmp_path: Path) -> None:
    from mizan.cli import main

    root = _bundle_with_replay(
        tmp_path / "bundles" / "one",
        {
            "law": "L2",
            "title": "read without object",
            "principal": "alice",
            "steps": [
                {
                    "method": "GET",
                    "url": "http://t/orders",
                    "headers": {},
                    "body": None,
                    "status": 200,
                }
            ],
        },
    )
    result = CliRunner().invoke(main, ["replay", str(root.parent), "--token", "x"])
    assert result.exit_code == 2, result.output
    assert "cannot be checked" in result.output
    assert "fixed" not in result.output


def test_attack_succeeds_is_false_for_unsupported_attacks() -> None:
    attack = build_attack(
        Violation(
            law="L2",
            title="x",
            detail="",
            principal="alice",
            steps=[Step(method="GET", url="http://t/orders", headers={}, body=None, status=200)],
        )
    )
    assert attack is not None and not attack.supported
    assert attack_succeeds(attack, "tok", "http://127.0.0.1:1") is False
