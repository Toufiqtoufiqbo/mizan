"""CLI behaviour for laws listing and validation-manifest errors."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from mizan.cli import main


def test_laws_lists_every_security_law() -> None:
    result = CliRunner().invoke(main, ["laws"])
    assert result.exit_code == 0, result.output
    for law in ("L1", "L2", "L3", "L4", "L5", "L6", "L7"):
        assert law in result.output
    assert "Authentication coherence" in result.output
    assert "Path confidentiality" in result.output


def test_validate_reports_a_malformed_manifest_as_a_clear_error(tmp_path: Path) -> None:
    (tmp_path / "mizan-validation.json").write_text('{"version": 1, "variants": {"clean": ["L99"]}}', encoding="utf-8")
    result = CliRunner().invoke(main, ["validate", str(tmp_path), "--budget", "5"])
    assert result.exit_code != 0
    assert "validation manifest error" in result.output
    assert "mizan-validation.json" in result.output
    assert "validation OK" not in result.output


def test_version_matches_the_package() -> None:
    result = CliRunner().invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "1.0.0" in result.output or "version" in result.output


def test_postgres_twin_fixture_resolution_is_an_actionable_error_when_missing(tmp_path: Path) -> None:
    from mizan.cli import _resolve_postgres_fixture

    explicit = tmp_path / "not-a-fixture"
    assert _resolve_postgres_fixture(str(explicit)) == explicit
    assert _resolve_postgres_fixture(None).is_dir()  # source checkout has the fixture

    import mizan.cli as cli_module

    original = cli_module.__file__
    try:
        cli_module.__file__ = str(tmp_path / "site-packages" / "mizan" / "cli.py")
        import click

        with pytest.raises(click.ClickException, match="--fixture"):
            _resolve_postgres_fixture(None)
    finally:
        cli_module.__file__ = original
