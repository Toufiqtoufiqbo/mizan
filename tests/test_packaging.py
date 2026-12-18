"""Packaging and documentation consistency for the optional PostgreSQL backend."""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _project() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_base_install_does_not_require_the_postgres_driver() -> None:
    project = _project()
    assert not any("psycopg" in dependency.lower() for dependency in project["project"]["dependencies"])


def test_optional_postgres_group_declares_the_driver() -> None:
    extras = _project()["project"]["optional-dependencies"]
    assert any(dependency.startswith("psycopg") for dependency in extras["postgres"])


def _extras() -> dict:
    return _project()["project"]["optional-dependencies"]


def test_base_install_does_not_require_server_or_database_drivers() -> None:
    dependencies = [dependency.lower() for dependency in _project()["project"]["dependencies"]]
    assert not any(dependency.startswith(("fastapi", "uvicorn", "psycopg", "redis")) for dependency in dependencies)


def test_server_extra_declares_fastapi_and_uvicorn() -> None:
    """The control plane tells users to install ``mizan[server]`` - it must exist."""
    server = [dependency.lower() for dependency in _extras()["server"]]
    assert any(dependency.startswith("fastapi") for dependency in server)
    assert any(dependency.startswith("uvicorn") for dependency in server)


def test_optional_extras_do_not_imply_each_other() -> None:
    """Installing one optional backend must not pull in another backend."""
    extras = {name: [dependency.lower() for dependency in dependencies] for name, dependencies in _extras().items()}
    for name in ("postgres", "redis", "server"):
        assert name in extras, f"the {name!r} extra is not declared"
    assert not any(d.startswith(("redis", "fastapi", "uvicorn")) for d in extras["postgres"])
    assert not any(d.startswith(("psycopg", "fastapi", "uvicorn")) for d in extras["redis"])
    assert not any(d.startswith(("psycopg", "redis")) for d in extras["server"])


def test_documented_and_code_referenced_extras_exist() -> None:
    """Every extra named in the README or in an error message must be declared."""
    declared = set(_extras())
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    documented = set(re.findall(r"\.\[([a-z]+)\]", readme))
    assert documented <= declared, f"README names undeclared extras: {sorted(documented - declared)}"
    assert {"postgres", "redis", "server", "dev"} <= documented

    server_source = (ROOT / "src" / "mizan" / "server.py").read_text(encoding="utf-8")
    referenced = set(re.findall(r"mizan\[([a-z]+)\]", server_source))
    assert referenced <= declared, f"server.py names undeclared extras: {sorted(referenced - declared)}"

    postgres_source = (ROOT / "src" / "mizan" / "postgres_twin.py").read_text(encoding="utf-8")
    referenced_postgres = set(re.findall(r"\.\[([a-z]+)\]", postgres_source))
    assert referenced_postgres <= declared


def test_version_matches_the_documented_release_history() -> None:
    # reports/MIZAN_0.2.2_EXTERNAL_VALIDATION.md is the historical external
    # validation record; RELEASE_NOTES_1.0.0.md is the current release record.
    assert (ROOT / "reports" / "MIZAN_0.2.2_EXTERNAL_VALIDATION.md").exists()
    assert (ROOT / "RELEASE_NOTES_1.0.0.md").exists()
    assert _project()["project"]["version"] == "1.0.0"


def test_runtime_version_matches_the_package_metadata() -> None:
    """``mizan.__version__`` and the built distribution must never disagree."""
    import mizan

    assert mizan.__version__ == _project()["project"]["version"]


def test_the_package_ships_a_typed_marker() -> None:
    assert (ROOT / "src" / "mizan" / "py.typed").exists()
    package_data = _project()["tool"]["setuptools"]["package-data"]
    assert "py.typed" in package_data["mizan"]


def test_missing_driver_produces_an_actionable_error(monkeypatch: pytest.MonkeyPatch) -> None:
    from mizan.postgres_twin import TwinLifecycleError, _conninfo

    monkeypatch.setitem(sys.modules, "psycopg", None)
    with pytest.raises(TwinLifecycleError, match=r"\[postgres\]"):
        _conninfo("postgresql://user@localhost/db")


def test_readme_documents_install_backend_and_capability_matrix() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "pip install -e '.[postgres]'" in readme
    assert "mizan.principal" in readme
    assert "not trusted authentication evidence" in readme
    assert "| L4 (field-based) | SUPPORTED | SUPPORTED |" in readme
    assert "| L6 (bounds + single-use) | SUPPORTED | SUPPORTED |" in readme
    assert "| L7 cache | SUPPORTED | SUPPORTED |" in readme
    assert "| L7 queue | SUPPORTED | SUPPORTED |" in readme
    assert "MIZAN_V1_SCOPE.md" in readme
    assert "replicated" in readme
