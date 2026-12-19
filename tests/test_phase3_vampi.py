"""Offline regression tests for the Phase 3 VAmPI evaluation harness."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from benchmarks.external_validation.vampi.run import (
    GROUND_TRUTH,
    SENSITIVE_KEYS,
    TARGET_COMMIT,
    TEMPLATE,
    compare_with_ground_truth,
    load_manifest_template,
    redact,
    secret_free_manifest,
)
from mizan.validation import load_validation_manifest

VAMPI_HARNESS = Path(__file__).resolve().parents[1] / "benchmarks" / "external_validation" / "vampi"


def test_the_vampi_manifest_template_is_a_valid_strict_manifest(tmp_path: Path) -> None:
    shutil.copy2(TEMPLATE, tmp_path / "mizan-validation.json")
    manifest = load_validation_manifest(tmp_path)
    assert manifest is not None
    assert manifest.auth.login_path == "/users/v1/login"
    assert manifest.auth.token_field == "auth_token"
    assert manifest.auth.header_name == "Authorization"
    assert manifest.auth.scheme == "Bearer"
    assert manifest.exclude_paths == (
        "/createdb",
        "/users/v1/login",
        "/users/v1/_debug",
        "/users/v1/register",
    )
    assert manifest.launch.workdir == "{fixture}"
    assert manifest.launch.port_env == "port"
    assert manifest.launch.variant_value("secure") == "0"
    assert manifest.launch.variant_value("vulnerable") == "1"
    assert manifest.launch.database_path == "{fixture}/database/database.db"
    assert manifest.launch.spec_source is not None
    assert manifest.launch.spec_source.path == "{fixture}/openapi_specs/openapi3.yml"
    assert set(manifest.variants) == {"secure", "vulnerable"}


def test_the_manifest_template_substitutes_only_declared_placeholders() -> None:
    target_python = Path("C:/disposable/venv/Scripts/python.exe")
    rendered = load_manifest_template(target_python, {"alice": "pw-a", "bob": "pw-b"})
    assert rendered["launch"]["command"][0] == str(target_python)
    assert rendered["identities"]["alice"]["password"] == "pw-a"
    assert rendered["identities"]["bob"]["password"] == "pw-b"
    assert rendered["identities"]["alice"]["username"] == "alice"
    display = secret_free_manifest(rendered, target_python)
    assert display["launch"]["command"][0] == "{target_python}"
    assert display["identities"]["alice"]["password"] == "[REDACTED]"
    assert "pw-a" not in json.dumps(display)
    assert "pw-b" not in json.dumps(display)


def test_the_ground_truth_matrix_is_pinned_and_scoped() -> None:
    ground_truth = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    assert ground_truth["target"]["commit"] == TARGET_COMMIT
    assert ground_truth["target"]["license"] == "MIT"
    assert ground_truth["defined_before_scan"] is True
    secure = ground_truth["variants"]["secure"]["decisions"]
    vulnerable = ground_truth["variants"]["vulnerable"]["decisions"]
    assert {decision["id"] for decision in secure} == {
        "secure-book-read",
        "secure-book-read-reverse",
        "secure-password-write",
    }
    assert {decision["id"] for decision in vulnerable} == {
        "vulnerable-book-read",
        "vulnerable-book-read-reverse",
        "vulnerable-password-write",
    }
    assert all(decision["expected_violation"] is False for decision in secure)
    assert [(decision["id"], decision["expected_law"]) for decision in vulnerable] == [
        ("vulnerable-book-read", "L2"),
        ("vulnerable-book-read-reverse", "L2"),
        ("vulnerable-password-write", "L3"),
    ]
    assert ground_truth["not_evaluated"]
    assert any(item["law"] == "L4" and item["status"] == "NOT EVALUATED" for item in ground_truth["not_evaluated"])


def _finding(law: str, principal: str, resource: str, url: str) -> dict:
    return {
        "law": law,
        "principal": principal,
        "resource": resource,
        "action": "read",
        "steps": [{"method": "GET", "url": url}],
    }


def test_comparison_reports_raw_tp_fp_fn_tn_for_the_scoped_matrix() -> None:
    ground_truth = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    findings = [
        _finding("L2", "alice", "{id}:bob-vampi-book-1", "http://127.0.0.1:9/books/v1/bob-vampi-book-1"),
        _finding("L2", "bob", "{id}:alice-vampi-book-1", "http://127.0.0.1:9/books/v1/alice-vampi-book-1"),
    ]
    result = {
        "findings": findings,
        "replays": [{"reproduced": True}, {"reproduced": True}],
    }
    comparison = compare_with_ground_truth("vulnerable", ground_truth, result)
    assert comparison["counts"] == {"TP": 2, "FP": 0, "FN": 1, "TN": 0, "unexpected_findings": 0}
    outcomes = {item["id"]: item["outcome"] for item in comparison["decisions"]}
    assert outcomes == {
        "vulnerable-book-read": "TP",
        "vulnerable-book-read-reverse": "TP",
        "vulnerable-password-write": "FN",
    }
    assert all(item["matched_findings"][0]["replay_reproduced"] is True for item in comparison["decisions"][:2])


def test_comparison_counts_unexpected_findings_and_false_positives() -> None:
    ground_truth = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    secure = compare_with_ground_truth("secure", ground_truth, {"findings": [], "replays": []})
    assert secure["counts"] == {"TP": 0, "FP": 0, "FN": 0, "TN": 3, "unexpected_findings": 0}

    leaked = _finding("L2", "alice", "{id}:bob-vampi-book-1", "http://127.0.0.1:9/books/v1/bob-vampi-book-1")
    false_positive = compare_with_ground_truth("secure", ground_truth, {"findings": [leaked], "replays": [{}]})
    assert false_positive["counts"]["FP"] == 1
    assert false_positive["counts"]["unexpected_findings"] == 0
    assert false_positive["counts"]["TN"] == 2

    unrelated = _finding("L2", "alice", "orders:o1", "http://127.0.0.1:9/orders/o1")
    unexpected = compare_with_ground_truth("vulnerable", ground_truth, {"findings": [unrelated], "replays": [{}]})
    assert unexpected["counts"]["unexpected_findings"] == 1
    assert unexpected["counts"]["FP"] == 1
    assert unexpected["counts"]["FN"] == 3


def test_redaction_removes_credentials_and_jwts_without_touching_booleans() -> None:
    payload = {
        "password": "secret-value",
        "authorization": "Bearer abc",
        "token": "unique-token-value",
        "secret_content": "hidden",
        "secret_returned": True,
        "authorization_outcomes": [{"law": "L2", "outcome": "DECIDED"}],
        "nested": {
            "auth_token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.signaturevalue",
            "safe": "keep",
            "header": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.signaturevalue",
        },
    }
    redacted = redact(payload)
    rendered = json.dumps(redacted)
    assert "secret-value" not in rendered
    assert "hidden" not in rendered
    assert "unique-token-value" not in rendered
    assert "signaturevalue" not in rendered
    assert redacted["secret_returned"] is True
    assert redacted["authorization_outcomes"] == [{"law": "L2", "outcome": "DECIDED"}]
    assert redacted["nested"]["safe"] == "keep"
    assert all(payload[key] != "" for key in SENSITIVE_KEYS if key in payload)
    assert "password" in SENSITIVE_KEYS


def test_vampi_harness_files_live_outside_the_target_source() -> None:
    assert (VAMPI_HARNESS / "run.py").exists()
    assert (VAMPI_HARNESS / "ground_truth.json").exists()
    template = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    assert template["spec"]["path"].endswith("openapi_specs/openapi3.yml")
    assert template["launch"]["database"]["path"].endswith("database/database.db")
