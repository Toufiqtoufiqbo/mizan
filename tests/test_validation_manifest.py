"""Validation harness hardening: strict manifests, explicit identities, fail-closed gates."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from mizan.validation import (
    DEFAULT_EXPECTED,
    LaunchSpec,
    SpecResolutionError,
    SpecSource,
    ValidationManifestError,
    build_command,
    environment_for,
    expected_variants,
    load_validation_manifest,
    resolve_spec,
    scan_application,
    validate_application,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "external_apps"
FLASK = FIXTURES / "flask_store"


def _base_manifest() -> dict:
    return {
        "version": 1,
        "launch": {
            "command": [
                "{python}",
                "{fixture}/app.py",
                "--db",
                "{database}",
                "--port",
                "{port}",
                "--vulnerability",
                "{variant}",
            ],
            "environment": {"MIZAN_VARIANT": "{variant}"},
            "health_path": "/health",
            "health_timeout": 30,
            "database": {"backend": "sqlite", "filename": "application.sqlite"},
        },
        "spec": {"kind": "file", "path": "{fixture}/openapi.json"},
        "variants": {"clean": [], "read": ["L2"], "write": ["L3"], "both": ["L2", "L3"]},
        "identities": {
            "alice": {"username": "alice", "password": "alice-secret", "roles": ["user"]},
            "bob": {"username": "bob", "password": "bob-secret", "roles": ["user"]},
            "root": {"username": "root", "password": "root-secret", "roles": ["admin"]},
        },
    }


def _write_manifest(directory: Path, data: object) -> None:
    (directory / "mizan-validation.json").write_text(json.dumps(data), encoding="utf-8")


# --------------------------------------------------------------------------- #
# Strict variants manifests
# --------------------------------------------------------------------------- #


def test_a_missing_variants_manifest_uses_the_standard_contract(tmp_path: Path) -> None:
    assert expected_variants(tmp_path) == DEFAULT_EXPECTED


def test_a_valid_variants_manifest_is_parsed(tmp_path: Path) -> None:
    (tmp_path / "variants.json").write_text('{"clean": [], "read": ["L2"]}', encoding="utf-8")
    assert expected_variants(tmp_path) == {"clean": (), "read": ("L2",)}


@pytest.mark.parametrize(
    "payload",
    [
        "{not valid json",
        "[]",
        "{}",
        '{"clean": "L2"}',
        '{"clean": [1]}',
        '{"clean": ["L9"]}',
        '{"clean": ["L2", "L2"]}',
        '{"": []}',
    ],
)
def test_a_malformed_variants_manifest_is_a_clear_error_not_a_default_fallback(tmp_path: Path, payload: str) -> None:
    (tmp_path / "variants.json").write_text(payload, encoding="utf-8")
    with pytest.raises(ValidationManifestError, match="variants|unknown laws|variant"):
        expected_variants(tmp_path)


# --------------------------------------------------------------------------- #
# Manifest extension: launch, spec, identities and roles
# --------------------------------------------------------------------------- #


def test_a_valid_manifest_is_loaded_and_renders_placeholders(tmp_path: Path) -> None:
    data = _base_manifest()
    _write_manifest(tmp_path, data)
    manifest = load_validation_manifest(tmp_path)
    assert manifest is not None
    assert manifest.variants == {"clean": (), "read": ("L2",), "write": ("L3",), "both": ("L2", "L3")}
    assert manifest.identities["root"].roles == ("admin",)
    assert manifest.required_identities == ("alice", "bob")
    assert manifest.launch.placeholders is True
    assert manifest.launch.database_backend == "sqlite"
    command = build_command(manifest.launch, tmp_path, tmp_path / "app.sqlite", "read")
    assert command[0].endswith("python.exe") or "python" in Path(command[0]).name.lower()
    assert Path(command[1]) == tmp_path / "app.py"
    assert "--db" in command
    assert command[command.index("--db") + 1] == str(tmp_path / "app.sqlite")
    assert command[command.index("--vulnerability") + 1] == "read"
    assert "{port}" in command
    environment = environment_for(
        manifest.launch, fixture_dir=tmp_path, database=tmp_path / "app.sqlite", variant="read"
    )
    assert environment["MIZAN_VARIANT"] == "read"


def test_a_manifest_supports_a_postgres_database_and_explicit_identities(tmp_path: Path) -> None:
    data = _base_manifest()
    data["launch"]["database"] = {"backend": "postgres", "env": "APP_DATABASE_URL", "schema": "app"}
    data["variants"] = {"clean": []}
    data["required_identities"] = ["alice"]
    _write_manifest(tmp_path, data)
    manifest = load_validation_manifest(tmp_path)
    assert manifest is not None
    assert manifest.launch.database_backend == "postgres"
    assert manifest.launch.database_env == "APP_DATABASE_URL"
    assert manifest.launch.database_schema == "app"
    assert manifest.required_identities == ("alice",)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda data: data.update({"version": 2}),
        lambda data: data.update({"unknown": True}),
        lambda data: data.pop("identities"),
        lambda data: data.pop("launch"),
        lambda data: data.pop("spec"),
        lambda data: data.pop("variants"),
        lambda data: data["launch"].update({"command": []}),
        lambda data: data["launch"].update({"health_path": "health"}),
        lambda data: data["launch"].update({"health_timeout": 0}),
        lambda data: data["launch"]["database"].update({"filename": "../escape.sqlite"}),
        lambda data: data["launch"]["database"].update({"backend": "mysql"}),
        lambda data: data["launch"]["database"].update({"backend": "postgres", "env": "not a name!"}),
        lambda data: data["spec"].update({"kind": "ftp"}),
        lambda data: data["spec"].update({"kind": "url"}),
        lambda data: data["spec"].update({"extra": 1}),
        lambda data: data["variants"].update({"clean": ["L99"]}),
        lambda data: data["identities"]["alice"].update({"roles": []}),
        lambda data: data["identities"].pop("bob"),
        lambda data: data["identities"]["alice"].update({"password": ""}),
        lambda data: data["identities"]["alice"].update({"role": "user"}),
        lambda data: data.update({"required_identities": ["alice", "carol"]}),
    ],
)
def test_a_malformed_validation_manifest_raises_a_clear_error(tmp_path: Path, mutate) -> None:
    data = _base_manifest()
    mutate(data)
    _write_manifest(tmp_path, data)
    with pytest.raises(ValidationManifestError):
        load_validation_manifest(tmp_path)


def test_an_unreadable_validation_manifest_raises_a_clear_error(tmp_path: Path) -> None:
    (tmp_path / "mizan-validation.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ValidationManifestError, match="cannot read validation manifest"):
        load_validation_manifest(tmp_path)


def test_a_malformed_manifest_is_a_setup_error_when_scanning_and_a_gate_failure(tmp_path: Path) -> None:
    _write_manifest(tmp_path, {"version": 1, "variants": {"clean": ["L99"]}})
    result = scan_application(tmp_path, variant="clean", budget=5)
    assert result.setup_error is not None
    assert "validation manifest error" in result.setup_error
    assert result.clean is False
    assert result.finding_count == 0

    gate = validate_application(tmp_path, budget=5, expected={"clean": ()})
    assert gate["passed"] is False
    assert any("setup error" in item["check"] for item in gate["checks"] if not item["passed"])


def test_a_manifest_declared_fixture_runs_without_a_code_registry_entry(tmp_path: Path) -> None:
    fixture = tmp_path / "independent_copy"
    fixture.mkdir()
    shutil.copy2(FLASK / "app.py", fixture / "app.py")
    shutil.copy2(FLASK / "openapi.json", fixture / "openapi.json")
    _write_manifest(fixture, _base_manifest())
    result = scan_application(fixture, variant="clean", budget=60)
    assert result.error is None, result.error
    assert result.setup_error is None, result.setup_error
    assert result.clean is True, result.to_dict()
    assert result.law_types == []


# --------------------------------------------------------------------------- #
# Fail-closed credentials and the validation gate
# --------------------------------------------------------------------------- #


def test_explicit_empty_credentials_do_not_fall_back_to_defaults() -> None:
    result = scan_application(FLASK, variant="clean", budget=20, credentials={})
    assert result.setup_error is not None
    assert "alice" in result.setup_error and "bob" in result.setup_error
    assert result.requests.bootstrap == 0, "no login may be sent when no credentials were supplied"
    assert result.clean is False
    assert result.finding_count == 0


def test_the_gate_rejects_a_budget_exhausted_inconclusive_scan() -> None:
    gate = validate_application(FLASK, budget=1, expected={"clean": ()})
    assert gate["passed"] is False
    failed = {item["check"] for item in gate["checks"] if not item["passed"]}
    assert any("budget was not exhausted" in name for name in failed), failed
    variant = gate["variants"]["clean"]
    assert variant["inconclusive"] is True
    assert variant["requests"]["budget_exhausted"] is True


def test_an_explicit_empty_expected_mapping_is_rejected() -> None:
    with pytest.raises(ValidationManifestError, match="expected-variants"):
        validate_application(FLASK, budget=5, expected={})


# --------------------------------------------------------------------------- #
# SpecSource resolution hardening
# --------------------------------------------------------------------------- #


def test_a_non_http_spec_url_is_rejected(tmp_path: Path) -> None:
    for url in ("ftp://127.0.0.1/openapi.json", "file:///etc/passwd", "not-a-url"):
        with pytest.raises(SpecResolutionError):
            resolve_spec(SpecSource.from_url(url), base_url="http://127.0.0.1:9")


def test_a_relative_spec_url_without_a_base_url_is_rejected() -> None:
    with pytest.raises(SpecResolutionError, match="no base URL"):
        resolve_spec(SpecSource.from_url("/openapi.json"))


def test_a_spec_path_cannot_escape_the_fixture_directory() -> None:
    with pytest.raises(SpecResolutionError, match="escapes the fixture directory"):
        resolve_spec(
            SpecSource.from_file("{fixture}/../fastapi_store/openapi.json"),
            fixture_dir=FLASK,
        )


def test_legacy_launch_specs_still_work_without_manifest_placeholders() -> None:
    launch = LaunchSpec(command=["python", "{fixture}/app.py"])
    command = build_command(launch, FLASK, Path("db.sqlite"), "clean")
    assert command[2:4] == ["--db", "db.sqlite"]
    assert command[-2:] == ["--vulnerability", "clean"]
    assert "{port}" in command
    assert command.count("--vulnerability") == 1


# --------------------------------------------------------------------------- #
# Phase 3 manifest extensions: auth contract, exclusions, workdir, port env
# --------------------------------------------------------------------------- #


def test_a_manifest_declares_an_auth_contract_exclusions_and_launch_details(tmp_path: Path) -> None:
    from mizan.validation import _provision_database, _resolve_workdir

    data = _base_manifest()
    data["variants"] = {"secure": [], "vulnerable": ["L2"]}
    data["launch"]["database"] = {"backend": "sqlite", "path": "{fixture}/database/database.db"}
    data["launch"]["workdir"] = "{fixture}"
    data["launch"]["port_env"] = "port"
    data["launch"]["environment"] = {"vulnerable": "{variant}", "tokentimetolive": "3600"}
    data["launch"]["variant_values"] = {"secure": "0", "vulnerable": "1"}
    data["auth"] = {
        "login_path": "/users/v1/login",
        "method": "POST",
        "username_field": "username",
        "password_field": "password",
        "token_field": "auth_token",
        "header_name": "X-Session",
        "scheme": "Token",
    }
    data["exclude_paths"] = ["/createdb", "/users/v1/login", "/users/v1/_debug", "/users/v1/register"]
    _write_manifest(tmp_path, data)
    manifest = load_validation_manifest(tmp_path)
    assert manifest is not None
    assert manifest.auth.login_path == "/users/v1/login"
    assert manifest.auth.token_field == "auth_token"
    assert manifest.auth.header_name == "X-Session"
    assert manifest.auth.scheme == "Token"
    assert manifest.auth.authorization_value("abc") == "Token abc"
    assert manifest.exclude_paths == ("/createdb", "/users/v1/login", "/users/v1/_debug", "/users/v1/register")
    assert manifest.launch.workdir == "{fixture}"
    assert manifest.launch.port_env == "port"
    assert manifest.launch.variant_value("vulnerable") == "1"
    env = environment_for(manifest.launch, fixture_dir=tmp_path, database="db", variant="secure")
    assert env["vulnerable"] == "0"
    command = build_command(manifest.launch, tmp_path, "db", "vulnerable")
    assert command[command.index("--vulnerability") + 1] == "1"
    fixture = tmp_path / "fixture"
    (fixture / "database").mkdir(parents=True)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    assert _resolve_workdir(manifest.launch, fixture, workspace) == fixture
    with _provision_database(manifest.launch, workspace, fixture) as provision:
        assert Path(provision.text) == fixture / "database" / "database.db"
        assert provision.data_paths == [fixture / "database" / "database.db"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda data: data.update({"auth": []}),
        lambda data: data.update({"auth": {"unknown": "x"}}),
        lambda data: data.update({"auth": {"login_path": "login"}}),
        lambda data: data.update({"auth": {"login_path": "/log in"}}),
        lambda data: data.update({"auth": {"method": "GET"}}),
        lambda data: data.update({"auth": {"username_field": ""}}),
        lambda data: data.update({"auth": {"password_field": "bad field"}}),
        lambda data: data.update({"auth": {"token_field": "bad token"}}),
        lambda data: data.update({"auth": {"header_name": "bad header"}}),
        lambda data: data.update({"auth": {"scheme": "bad scheme"}}),
        lambda data: data.update({"exclude_paths": "/login"}),
        lambda data: data.update({"exclude_paths": ["login"]}),
        lambda data: data.update({"exclude_paths": ["/a", "/a"]}),
        lambda data: data.update({"exclude_paths": [1]}),
        lambda data: data["launch"].update({"workdir": "/tmp"}),
        lambda data: data["launch"].update({"workdir": "{fixture}/../escape"}),
        lambda data: data["launch"].update({"workdir": "{workspace}/../escape"}),
        lambda data: data["launch"].update({"workdir": "relative"}),
        lambda data: data["launch"].update({"port_env": "9PORT"}),
        lambda data: data["launch"].update({"port_env": "not a name"}),
        lambda data: data["launch"].update({"variant_values": {"clean": "1"}}),
        lambda data: data["launch"].update({"variant_values": {"clean": "1", "extra": "2"}}),
        lambda data: data["launch"].update({"variant_values": {"clean": ""}}),
        lambda data: data["launch"].update({"database": {"backend": "sqlite", "path": "{fixture}"}}),
        lambda data: data["launch"].update({"database": {"backend": "sqlite", "path": "{fixture}/../escape.sqlite"}}),
        lambda data: data["launch"].update({"database": {"backend": "sqlite", "path": "/absolute.sqlite"}}),
        lambda data: data["launch"].update(
            {"database": {"backend": "sqlite", "path": "{fixture}/a.sqlite", "filename": "a.sqlite"}}
        ),
        lambda data: data["launch"].update({"database": {"backend": "sqlite", "path": "{fixture}/C:/escape.sqlite"}}),
    ],
)
def test_malformed_phase3_manifest_extensions_raise_a_clear_error(tmp_path: Path, mutate) -> None:
    data = _base_manifest()
    mutate(data)
    _write_manifest(tmp_path, data)
    with pytest.raises(ValidationManifestError):
        load_validation_manifest(tmp_path)


def test_an_auth_contract_reads_a_nested_token_and_uses_the_declared_session(monkeypatch: pytest.MonkeyPatch) -> None:
    from mizan.core import Principal
    from mizan.target import Target
    from mizan.validation import AuthContract, _login

    contract = AuthContract(
        login_path="/users/v1/login",
        method="POST",
        username_field="user",
        password_field="pass",
        token_field="auth.data.token",
        header_name="X-Session",
        scheme="Token",
    )
    seen: list[tuple[str, str, object]] = []

    class Response:
        status_code = 200

        def json(self):
            return {"auth": {"data": {"token": "issued-token"}}}

    def fake_request(method, url, json=None, timeout=None):
        seen.append((method, url, json))
        return Response()

    monkeypatch.setattr("requests.request", fake_request)
    assert _login("http://127.0.0.1:9", "alice", "secret", auth=contract) == "issued-token"
    assert seen == [("POST", "http://127.0.0.1:9/users/v1/login", {"user": "alice", "pass": "secret"})]

    target = Target(
        base_url="http://127.0.0.1:9",
        principals=[Principal(id="alice", token="t")],
        auth_header_name="X-Session",
        auth_scheme="Token",
    )
    session = target.session_for(target.principals[0])
    try:
        assert session.headers["X-Session"] == "Token t"
        assert "Authorization" not in session.headers
    finally:
        session.close()


def test_learning_uses_the_declared_auth_header_and_exclusions() -> None:
    from mizan.learning import learn_from_spec

    calls: list[tuple[str, str, dict]] = []

    class DummyResponse:
        status_code = 200
        text = ""

        def json(self):
            return {"ok": True}

    class DummySession:
        def request(self, method, url, headers=None, timeout=None, json=None):
            calls.append((method, url, dict(headers or {})))
            return DummyResponse()

    document = {
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1"},
        "paths": {"/login": {"post": {}}, "/items": {"get": {}}},
    }
    learn_from_spec(
        document,
        "http://127.0.0.1:9",
        identities={"alice": "tok"},
        session=DummySession(),
        exclude_paths=("/login",),
        auth_header_name="X-Session",
        auth_scheme="Token",
    )
    assert [call[1] for call in calls] == ["http://127.0.0.1:9/items"]
    assert calls[0][2]["X-Session"] == "Token tok"
    assert "Authorization" not in calls[0][2]


def test_a_yaml_openapi_document_is_resolved_and_validated(tmp_path: Path) -> None:
    spec = tmp_path / "openapi.yaml"
    spec.write_text(
        "openapi: 3.0.1\ninfo:\n  title: yaml\n  version: '1'\npaths:\n  /health:\n    get: {}\n",
        encoding="utf-8",
    )
    document = resolve_spec(SpecSource.from_file(str(spec)))
    assert document["openapi"] == "3.0.1"
    assert "/health" in document["paths"]

    from mizan.learning import load_spec

    assert load_spec(spec)["paths"]["/health"] == {"get": {}}

    broken = tmp_path / "broken.yaml"
    broken.write_text("openapi: [unterminated\n", encoding="utf-8")
    with pytest.raises(SpecResolutionError, match="not valid YAML"):
        resolve_spec(SpecSource.from_file(str(broken)))
