"""Mizan against an independently implemented Django REST Framework application.

The fixture in ``tests/fixtures/external_apps/django_store`` has:

* a different framework (Django + Django REST Framework);
* a different persistence layer (Django ORM on a disposable PostgreSQL database);
* its own authentication (Django users + DRF opaque tokens, ``Bearer`` keyword);
* its own explicit validation manifest with identities and roles;
* no import of Mizan and no Mizan-specific database instrumentation - writes
  are attributed by before/after table snapshots.

Every variant is checked for the exact law classification, evidence, replay of
every confirmed finding, and absence of false positives.
"""

from __future__ import annotations

import ast
import runpy
from pathlib import Path

import pytest

from mizan.validation import (
    _login,
    load_validation_manifest,
    scan_application,
    validate_application,
    validate_finding,
)

APP = Path(__file__).resolve().parent / "fixtures" / "external_apps" / "django_store"

pytestmark = pytest.mark.postgres_integration


@pytest.fixture(scope="module")
def validation() -> dict:
    return validate_application(APP, budget=60, replay_findings=True)


def test_the_clean_variant_is_clean_and_conclusive(validation: dict) -> None:
    clean = validation["variants"]["clean"]
    assert clean["setup_error"] is None, clean["setup_error"]
    assert clean["error"] is None, clean["error"]
    assert clean["requests"]["total"] > 0
    assert clean["requests"]["budget_exhausted"] is False
    assert clean["coverage"]["budget_exhausted"] is False
    assert clean["verdict"] == "CLEAN"
    assert clean["finding_count"] == 0
    assert clean["law_types"] == []


def test_the_read_variant_produces_only_l2(validation: dict) -> None:
    read = validation["variants"]["read"]
    assert read["verdict"] == "FINDINGS"
    assert read["law_types"] == ["L2"]
    assert read["finding_count"] == 1


def test_the_write_variant_produces_only_l3(validation: dict) -> None:
    write = validation["variants"]["write"]
    assert write["verdict"] == "FINDINGS"
    assert write["law_types"] == ["L3"]
    assert write["finding_count"] == 1


def test_the_both_variant_produces_l2_and_l3(validation: dict) -> None:
    both = validation["variants"]["both"]
    assert both["verdict"] == "FINDINGS"
    assert both["law_types"] == ["L2", "L3"]
    assert both["finding_count"] == 2


def test_every_validation_gate_check_passes(validation: dict) -> None:
    failed = [item for item in validation["checks"] if not item["passed"]]
    assert not failed, failed
    assert validation["passed"] is True


def test_every_finding_is_complete_and_names_a_different_owner(validation: dict) -> None:
    for variant in ("read", "write", "both"):
        for finding in validation["variants"][variant]["findings"]:
            assert not validate_finding(finding), (variant, validate_finding(finding))
            assert finding["principal"] in {"alice", "bob"}
            evidence = finding["evidence"]
            owner = evidence.get("owner") or evidence.get("row_owner")
            assert owner
            assert owner != finding["principal"]
            steps = finding["steps"]
            assert steps
            assert all(step["method"] and step["url"] for step in steps)


def test_every_confirmed_finding_replays(validation: dict) -> None:
    for variant in ("clean", "read", "write", "both"):
        data = validation["variants"][variant]
        assert len(data["replays"]) == data["finding_count"]
        for replay in data["replays"]:
            assert replay["reproduced"] is True, (variant, replay)
    assert validation["variants"]["clean"]["replays"] == []
    assert len(validation["variants"]["both"]["replays"]) == 2


def test_the_application_does_not_import_mizan() -> None:
    imported: list[str] = []
    for path in APP.rglob("*.py"):
        if "migrations" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
    assert not [name for name in imported if name.split(".")[0] == "mizan"], imported


def test_the_manifest_declares_explicit_identities_and_a_postgres_database() -> None:
    manifest = load_validation_manifest(APP)
    assert manifest is not None
    assert manifest.launch.database_backend == "postgres"
    assert manifest.identities["alice"].roles == ("user",)
    assert manifest.identities["bob"].roles == ("user",)
    assert manifest.identities["root"].roles == ("admin",)
    assert manifest.required_identities == ("alice", "bob")
    settings = (APP / "store_project" / "settings.py").read_text(encoding="utf-8")
    assert "django.db.backends.postgresql" in settings
    assert manifest.launch.environment is not None
    assert manifest.launch.environment["DJANGO_SETTINGS_MODULE"] == "store_project.settings"


def test_settings_accept_tcp_and_unix_socket_database_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    settings_path = str(APP / "store_project" / "settings.py")

    monkeypatch.setenv("MIZAN_APP_DATABASE_URL", "postgresql://postgres:@/store?host=/tmp/mizan-pg")
    unix = runpy.run_path(settings_path)["DATABASES"]["default"]
    assert unix["NAME"] == "store"
    assert unix["HOST"] == "/tmp/mizan-pg"
    assert unix["PORT"] == ""

    monkeypatch.setenv("MIZAN_APP_DATABASE_URL", "postgresql://postgres:secret@127.0.0.1:55432/store")
    tcp = runpy.run_path(settings_path)["DATABASES"]["default"]
    assert tcp["NAME"] == "store"
    assert tcp["HOST"] == "127.0.0.1"
    assert tcp["PORT"] == "55432"
    assert tcp["PASSWORD"] == "secret"


def test_the_application_issues_its_own_opaque_tokens() -> None:
    seen: dict[str, object] = {}

    def observe(twin: object) -> None:
        base_url = twin.base_url  # type: ignore[attr-defined]
        seen["token"] = _login(base_url, "alice", "alice-secret")
        seen["wrong"] = _login(base_url, "alice", "wrong-password")

    result = scan_application(APP, variant="clean", budget=30, observer=observe)
    assert result.setup_error is None, result.setup_error
    assert result.error is None, result.error
    token = seen["token"]
    assert isinstance(token, str) and len(token) >= 20
    assert "." not in token, "the application must not issue JWT-shaped tokens"
    assert seen["wrong"] is None
