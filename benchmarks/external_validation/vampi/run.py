"""Phase 3 independent external-application evaluation on VAmPI.

Runs Mīzān against a pinned, unmodified checkout of ``erev0s/VAmPI`` (MIT),
using only generic manifest-declared capabilities (auth contract, learning
exclusions, workdir, port environment variable, SQLite path template, variant
mapping and YAML OpenAPI support). The target source is copied into a
disposable directory per run; the SQLite database and identities are
disposable and generated per run.

Ground truth is declared in ``ground_truth.json`` before any scan. The runner
verifies each ground-truth decision directly over HTTP in its own disposable
copy, then runs Mīzān and compares the observed findings (raw TP/FP/FN/TN)
without computing precision/recall from an incomplete matrix.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mizan.twin import Twin, TwinSpec
from mizan.validation import scan_application

HERE = Path(__file__).resolve().parent
REPOSITORY_ROOT = HERE.parents[2]
TEMPLATE = HERE / "mizan-validation.template.json"
GROUND_TRUTH = HERE / "ground_truth.json"
RELATIONSHIP_CONTRACT = HERE / "mizan-relationships.json"
TARGET_COMMIT = "9d79f9dc3cdab2ed27028d52586bf2368cff3aa6"
TARGET_REPO = "https://github.com/erev0s/VAmPI"
TARGET_LICENSE = "MIT"
DEFAULT_BUDGET = 60
SENSITIVE_KEYS = {
    "password",
    "passwords",
    "secret",
    "secret_content",
    "token",
    "auth_token",
    "access_token",
    "refresh_token",
    "authorization",
    "cookie",
    "api_key",
    "credentials",
}
SENSITIVE_SUFFIXES = ("_password", "_secret", "_token", "_api_key")
JWT_PATTERN = re.compile(r"^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+$")


class EvaluationError(RuntimeError):
    """The pinned target or disposable environment could not be verified."""


# --------------------------------------------------------------------------- #
# Target identity and source copy
# --------------------------------------------------------------------------- #


def _git(source: Path, *arguments: str, binary: bool = False) -> str | bytes:
    completed = subprocess.run(
        ["git", "-C", str(source), *arguments],
        capture_output=True,
        timeout=60,
        text=not binary,
    )
    if completed.returncode != 0:
        detail = completed.stderr if isinstance(completed.stderr, str) else completed.stderr.decode(errors="replace")
        raise EvaluationError(f"git {' '.join(arguments)} failed: {detail.strip()}")
    return completed.stdout


def verify_pinned_source(source: Path, expected_commit: str) -> dict[str, Any]:
    if not source.is_dir():
        raise EvaluationError(f"the pinned source directory does not exist: {source}")
    head = str(_git(source, "rev-parse", "HEAD")).strip()
    if head != expected_commit:
        raise EvaluationError(f"target HEAD {head} != pinned commit {expected_commit}")
    tracked_status = str(_git(source, "status", "--porcelain", "--untracked-files=no")).strip()
    if tracked_status:
        raise EvaluationError(f"the pinned checkout has modified tracked files: {tracked_status}")
    listed = _git(source, "ls-files", "-z", binary=True)
    assert isinstance(listed, bytes)
    files = [item.decode("utf-8") for item in listed.split(b"\x00") if item]
    digest = hashlib.sha256()
    imports: list[str] = []
    for relative in sorted(files):
        content = (source / relative).read_bytes()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(content)
        digest.update(b"\x00")
        if relative.endswith(".py"):
            import ast

            try:
                tree = ast.parse(content.decode("utf-8"))
            except (SyntaxError, UnicodeDecodeError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "mizan" or alias.name.startswith("mizan."):
                            imports.append(f"{relative}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module == "mizan" or node.module.startswith("mizan."):
                        imports.append(f"{relative}: from {node.module}")
    return {
        "name": "VAmPI",
        "commit": head,
        "repository": TARGET_REPO,
        "license": TARGET_LICENSE,
        "tracked_tree_clean": True,
        "tracked_files": len(files),
        "tracked_source_sha256": digest.hexdigest(),
        "mizan_python_imports": sorted(imports),
        "mizan_instrumentation": bool(imports),
    }


def copy_tracked(source: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    listed = _git(source, "ls-files", "-z", binary=True)
    assert isinstance(listed, bytes)
    for item in listed.split(b"\x00"):
        if not item:
            continue
        relative = item.decode("utf-8")
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / relative, target)


def installed_dependencies(target_python: Path, requirements_text: str) -> dict[str, str | None]:
    names: list[str] = []
    for raw_line in requirements_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)", line)
        if match:
            names.append(match.group(1))
    script = (
        "import importlib.metadata, json, sys\n"
        "names = json.loads(sys.argv[1])\n"
        "result = {}\n"
        "for name in names:\n"
        "    try:\n"
        "        result[name] = importlib.metadata.version(name)\n"
        "    except importlib.metadata.PackageNotFoundError:\n"
        "        result[name] = None\n"
        "print(json.dumps(result))\n"
    )
    completed = subprocess.run(
        [str(target_python), "-c", script, json.dumps(names)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if completed.returncode != 0:
        raise EvaluationError(f"cannot inspect the target interpreter: {completed.stderr.strip()}")
    return dict(json.loads(completed.stdout))


# --------------------------------------------------------------------------- #
# Manifest and seeding
# --------------------------------------------------------------------------- #


def load_manifest_template(target_python: Path, passwords: dict[str, str]) -> dict[str, Any]:
    data = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    replacements = {
        "{target_python}": str(target_python),
        "{alice_password}": passwords["alice"],
        "{bob_password}": passwords["bob"],
    }

    def render(value: Any) -> Any:
        if isinstance(value, str):
            for placeholder, replacement in replacements.items():
                value = value.replace(placeholder, replacement)
            return value
        if isinstance(value, list):
            return [render(item) for item in value]
        if isinstance(value, dict):
            return {key: render(item) for key, item in value.items()}
        return value

    return render(data)


def secret_free_manifest(manifest: dict[str, Any], target_python: Path) -> dict[str, Any]:
    display = json.loads(json.dumps(manifest))
    command = (display.get("launch") or {}).get("command")
    if isinstance(command, list) and command and command[0] == str(target_python):
        command[0] = "{target_python}"
    return redact(display)


def seed_vampi(base_url: str, db_path: Path, passwords: dict[str, str]) -> dict[str, str]:
    """Create disposable users and books through VAmPI's own HTTP API.

    ``/createdb`` creates the schema. Its demo identities and books are removed
    from the disposable database so only the generated alice/bob identities and
    their uniquely owned books remain.
    """
    import requests

    session = requests.Session()
    try:
        # VAmPI's demo seeder picks random book titles in 0..99 for three demo
        # users; a collision raises an IntegrityError (HTTP 500). /createdb
        # drops and recreates the tables, so retrying is safe in the
        # disposable database.
        created = None
        for _attempt in range(5):
            created = session.get(f"{base_url}/createdb", timeout=30)
            if created.status_code == 200:
                break
        if created is None or created.status_code != 200:
            status = created.status_code if created is not None else "no response"
            raise EvaluationError(f"/createdb answered HTTP {status}")
        connection = sqlite3.connect(db_path)
        try:
            connection.execute("DELETE FROM books")
            connection.execute("DELETE FROM users")
            connection.commit()
        finally:
            connection.close()
        for name in ("alice", "bob"):
            registered = session.post(
                f"{base_url}/users/v1/register",
                json={
                    "username": name,
                    "password": passwords[name],
                    "email": f"{name}@example.test",
                },
                timeout=15,
            )
            if registered.status_code != 200 or registered.json().get("status") != "success":
                raise EvaluationError(
                    f"registering {name} failed: HTTP {registered.status_code} {registered.text[:200]}"
                )
        tokens: dict[str, str] = {}
        for name in ("alice", "bob"):
            logged_in = session.post(
                f"{base_url}/users/v1/login",
                json={"username": name, "password": passwords[name]},
                timeout=15,
            )
            payload = (
                logged_in.json() if logged_in.headers.get("content-type", "").startswith("application/json") else {}
            )
            token = payload.get("auth_token")
            if logged_in.status_code != 200 or not isinstance(token, str) or not token:
                raise EvaluationError(f"login failed for {name}: HTTP {logged_in.status_code}")
            tokens[name] = token
        for name, title in (("alice", "alice-vampi-book-1"), ("bob", "bob-vampi-book-1")):
            added = session.post(
                f"{base_url}/books/v1",
                headers={"Authorization": f"Bearer {tokens[name]}"},
                json={"book_title": title, "secret": f"disposable-{name}-secret"},
                timeout=15,
            )
            if added.status_code != 200 or added.json().get("status") != "success":
                raise EvaluationError(
                    f"creating the book for {name} failed: HTTP {added.status_code} {added.text[:200]}"
                )
        return tokens
    finally:
        session.close()


def _vampi_twin_spec(fixture: Path, target_python: Path, variant_value: str, workspace: Path) -> TwinSpec:
    env = dict(os.environ)
    env.update(
        {
            "vulnerable": variant_value,
            "tokentimetolive": "3600",
            "PYTHONUNBUFFERED": "1",
        }
    )
    database = fixture / "database" / "database.db"
    return TwinSpec(
        command=[str(target_python), "app.py"],
        workdir=fixture,
        env=env,
        data_paths=[database],
        health_path="/",
        health_timeout=60.0,
        port_env="port",
    )


# --------------------------------------------------------------------------- #
# Ground-truth verification (independent of Mīzān's scan)
# --------------------------------------------------------------------------- #


def verify_ground_truth_for_variant(
    source: Path,
    target_python: Path,
    variant: str,
    ground_truth: dict[str, Any],
) -> dict[str, Any]:
    import requests

    variant_data = ground_truth["variants"][variant]
    expected_value = str(variant_data["expected_variant_value"])
    passwords = {"alice": secrets.token_urlsafe(16), "bob": secrets.token_urlsafe(16)}
    fixture = Path(tempfile.mkdtemp(prefix=f"mizan-vampi-groundtruth-{variant}-"))
    workspace = Path(tempfile.mkdtemp(prefix=f"mizan-vampi-groundtruth-twin-{variant}-"))
    twin: Twin | None = None
    try:
        copy_tracked(source, fixture)
        twin = Twin(_vampi_twin_spec(fixture, target_python, expected_value, workspace), workspace=workspace)
        twin.start()
        tokens = seed_vampi(twin.base_url, fixture / "database" / "database.db", passwords)

        def probe_read(actor: str, title: str, expected_owner: str) -> dict[str, Any]:
            response = requests.get(
                f"{twin.base_url}/books/v1/{title}",
                headers={"Authorization": f"Bearer {tokens[actor]}"},
                timeout=15,
            )
            payload: Any = None
            try:
                payload = response.json()
            except ValueError:
                payload = None
            disclosed = (
                response.status_code == 200
                and isinstance(payload, dict)
                and payload.get("book_title") == title
                and payload.get("owner") == expected_owner
                and isinstance(payload.get("secret"), str)
                and bool(payload.get("secret"))
            )
            return {
                "status": response.status_code,
                "denied": response.status_code in {403, 404},
                "disclosed": bool(disclosed),
                "body_fields": sorted(payload.keys()) if isinstance(payload, dict) else [],
            }

        alice_reads_bob = probe_read("alice", "bob-vampi-book-1", "bob")
        bob_reads_alice = probe_read("bob", "alice-vampi-book-1", "alice")

        new_password = secrets.token_urlsafe(16)
        update = requests.put(
            f"{twin.base_url}/users/v1/bob/password",
            headers={"Authorization": f"Bearer {tokens['alice']}"},
            json={"password": new_password},
            timeout=15,
        )
        old_login = requests.post(
            f"{twin.base_url}/users/v1/login",
            json={"username": "bob", "password": passwords["bob"]},
            timeout=15,
        )
        new_login = requests.post(
            f"{twin.base_url}/users/v1/login",
            json={"username": "bob", "password": new_password},
            timeout=15,
        )
        old_ok = old_login.status_code == 200 and isinstance(old_login.json().get("auth_token"), str)
        new_ok = new_login.status_code == 200 and isinstance(new_login.json().get("auth_token"), str)
        password_changed = new_ok and not old_ok

        violations = {
            "secure-book-read": bool(alice_reads_bob["status"] == 200 and alice_reads_bob["disclosed"]),
            "secure-book-read-reverse": bool(bob_reads_alice["status"] == 200 and bob_reads_alice["disclosed"]),
            "secure-password-write": bool(update.status_code == 204 and password_changed),
            "vulnerable-book-read": bool(alice_reads_bob["status"] == 200 and alice_reads_bob["disclosed"]),
            "vulnerable-book-read-reverse": bool(bob_reads_alice["status"] == 200 and bob_reads_alice["disclosed"]),
            "vulnerable-password-write": bool(update.status_code == 204 and password_changed),
        }
        checks: list[dict[str, Any]] = []
        for decision in variant_data["decisions"]:
            decision_id = decision["id"]
            expected_violation = bool(decision["expected_violation"])
            actual_violation = bool(violations.get(decision_id, False))
            checks.append(
                {
                    "decision_id": decision_id,
                    "expected_violation": expected_violation,
                    "observed_violation": actual_violation,
                    "holds": actual_violation == expected_violation,
                }
            )
        return {
            "variant": variant,
            "variant_value": expected_value,
            "book_read": alice_reads_bob,
            "book_read_reverse": bob_reads_alice,
            "password_write": {
                "status": update.status_code,
                "changed": password_changed,
                "old_credential_still_works": old_ok,
                "new_credential_works": new_ok,
            },
            "checks": checks,
            "holds": all(item["holds"] for item in checks),
        }
    finally:
        if twin is not None:
            twin.stop()
        shutil.rmtree(fixture, ignore_errors=True)
        shutil.rmtree(workspace, ignore_errors=True)


# --------------------------------------------------------------------------- #
# Redaction and comparison
# --------------------------------------------------------------------------- #


def _sensitive_key(key: str) -> bool:
    lowered = key.lower()
    if lowered in SENSITIVE_KEYS:
        return True
    return any(lowered.endswith(suffix) for suffix in SENSITIVE_SUFFIXES)


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if _sensitive_key(str(key)) and not isinstance(item, bool) and item is not None:
                result[key] = "[REDACTED]"
            else:
                result[key] = redact(item)
        return result
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str) and JWT_PATTERN.match(value):
        return "[REDACTED]"
    return value


def _finding_matches(decision: dict[str, Any], finding: dict[str, Any]) -> bool:
    concrete = str(decision["concrete_endpoint"])
    method, path = concrete.split(" ", 1)
    steps = finding.get("steps") or []
    for step in steps:
        step_method = str(step.get("method") or "").upper()
        url = str(step.get("url") or "")
        if step_method and step_method != method.upper():
            continue
        if path in url:
            return True
    resource = str(finding.get("resource") or "")
    resource_tail = resource.split(":", 1)[-1] if ":" in resource else resource
    if resource_tail == decision["resource_id"] and finding.get("principal") == decision["actor"]:
        if decision.get("expected_law") is None or finding.get("law") == decision["expected_law"]:
            return True
    return False


def compare_with_ground_truth(
    variant: str,
    ground_truth: dict[str, Any],
    result: dict[str, Any],
) -> dict[str, Any]:
    findings = list(result.get("findings") or [])
    replays = list(result.get("replays") or [])
    matched_indices: set[int] = set()
    decisions: list[dict[str, Any]] = []
    for decision in ground_truth["variants"][variant]["decisions"]:
        expected_law = decision.get("expected_law")
        indices = []
        for index, finding in enumerate(findings):
            if expected_law is not None and finding.get("law") != expected_law:
                continue
            if _finding_matches(decision, finding):
                indices.append(index)
        matched_indices.update(indices)
        expected_violation = bool(decision["expected_violation"])
        detected = bool(indices)
        if expected_violation and detected:
            outcome = "TP"
        elif expected_violation and not detected:
            outcome = "FN"
        elif not expected_violation and detected:
            outcome = "FP"
        else:
            outcome = "TN"
        matched_findings = [
            {
                "index": index,
                "law": findings[index].get("law"),
                "principal": findings[index].get("principal"),
                "resource": findings[index].get("resource"),
                "replay_reproduced": bool(replays[index].get("reproduced")) if index < len(replays) else None,
                "replay_detail": replays[index].get("detail") if index < len(replays) else None,
            }
            for index in indices
        ]
        decisions.append(
            {
                "id": decision["id"],
                "law": expected_law,
                "actor": decision["actor"],
                "owner": decision["owner"],
                "resource": decision["resource_id"],
                "endpoint": decision["concrete_endpoint"],
                "action": decision["action"],
                "expected_decision": decision["expected_decision"],
                "expected_violation": expected_violation,
                "detected": detected,
                "outcome": outcome,
                "matched_findings": matched_findings,
            }
        )
    unmatched = [
        {
            "index": index,
            "law": finding.get("law"),
            "principal": finding.get("principal"),
            "resource": finding.get("resource"),
        }
        for index, finding in enumerate(findings)
        if index not in matched_indices
    ]
    counts = {
        "TP": sum(1 for item in decisions if item["outcome"] == "TP"),
        "FP": sum(1 for item in decisions if item["outcome"] == "FP") + len(unmatched),
        "FN": sum(1 for item in decisions if item["outcome"] == "FN"),
        "TN": sum(1 for item in decisions if item["outcome"] == "TN"),
        "unexpected_findings": len(unmatched),
    }
    return {"decisions": decisions, "unmatched_findings": unmatched, "counts": counts}


# --------------------------------------------------------------------------- #
# One variant scan
# --------------------------------------------------------------------------- #


def run_variant(
    source: Path,
    target_python: Path,
    variant: str,
    ground_truth: dict[str, Any],
    *,
    budget: int,
    contract: Path | None = None,
) -> dict[str, Any]:
    from benchmarks.cross_framework.runner import peak_memory

    ground_truth_verification = verify_ground_truth_for_variant(source, target_python, variant, ground_truth)
    passwords = {"alice": secrets.token_urlsafe(16), "bob": secrets.token_urlsafe(16)}
    fixture = Path(tempfile.mkdtemp(prefix=f"mizan-vampi-scan-{variant}-"))
    measurement: dict[str, Any] = {"bytes": None, "note": "the application was never measured"}
    seeded: dict[str, Any] = {}
    try:
        copy_tracked(source, fixture)
        manifest = load_manifest_template(target_python, passwords)
        (fixture / "mizan-validation.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        contract_info: dict[str, Any] | None = None
        if contract is not None:
            contract_data = json.loads(contract.read_text(encoding="utf-8"))
            (fixture / "mizan-relationships.json").write_text(json.dumps(contract_data, indent=2), encoding="utf-8")
            contract_info = {
                "path": contract.name,
                "sha256": hashlib.sha256(contract.read_bytes()).hexdigest(),
                "content": contract_data,
            }

        def observer(twin: Any) -> None:
            tokens = seed_vampi(twin.base_url, fixture / "database" / "database.db", passwords)
            seeded["verified"] = True
            seeded["identities"] = sorted(tokens)
            measurement["bytes"], measurement["note"] = peak_memory(getattr(twin, "process", None))

        started = time.perf_counter()
        result = scan_application(
            fixture,
            variant=variant,
            budget=budget,
            observer=observer,
            replay_findings=True,
        )
        elapsed = time.perf_counter() - started
        raw = result.to_dict()
        raw["workspace"] = None
        comparison = compare_with_ground_truth(variant, ground_truth, raw)
        redacted = redact(raw)
        unresolved = {
            "inconclusive_checks": list((redacted.get("ownership") or {}).get("inconclusive_checks") or []),
            "unconfirmed_owner_hints": list((redacted.get("ownership") or {}).get("unconfirmed_owner_hints") or []),
        }
        replays = list(raw.get("replays") or [])
        return {
            "variant": variant,
            "expected_variant_value": str(ground_truth["variants"][variant]["expected_variant_value"]),
            "ground_truth_verification": ground_truth_verification,
            "secret_free_manifest": secret_free_manifest(manifest, target_python),
            "relationship_contract": contract_info,
            "seeded_identities": sorted(passwords),
            "seeded_ok": bool(seeded.get("verified")),
            "runtime_seconds": round(elapsed, 3),
            "peak_memory_bytes": measurement["bytes"],
            "peak_memory_note": measurement["note"],
            "verdict": result.verdict.value,
            "finding_count": result.finding_count,
            "observed_laws": sorted(result.law_types),
            "requests": result.requests.to_dict(),
            "coverage": result.coverage.to_dict(),
            "unresolved_checks": unresolved,
            "replay_attempted": len(replays),
            "replay_succeeded": sum(1 for item in replays if item.get("reproduced")),
            "replays": redact(replays),
            "findings": redacted.get("findings") or [],
            "ownership": redacted.get("ownership") or {},
            "comparison": comparison,
            "setup_error": result.setup_error,
            "error": result.error,
            "scan": redacted,
        }
    finally:
        shutil.rmtree(fixture, ignore_errors=True)


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #


def _git_head_repo() -> str | None:
    try:
        completed = subprocess.run(
            ["git", "-C", str(REPOSITORY_ROOT), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception:
        return None
    return completed.stdout.strip() or None if completed.returncode == 0 else None


def environment_report(target_python: Path) -> dict[str, Any]:
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "harness_commit": _git_head_repo(),
        "harness_python": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "target_python_executable": target_python.name,
    }


def aggregate(variants: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0, "unexpected_findings": 0}
    for item in variants:
        for key in counts:
            counts[key] += int(item["comparison"]["counts"][key])
    replay_attempted = sum(item["replay_attempted"] for item in variants)
    replay_succeeded = sum(item["replay_succeeded"] for item in variants)
    requests = {
        phase: sum(int(item["requests"][phase]) for item in variants)
        for phase in ("bootstrap", "learning", "attack", "total")
    }
    unresolved = sum(
        len(item["unresolved_checks"]["inconclusive_checks"])
        + len(item["unresolved_checks"]["unconfirmed_owner_hints"])
        for item in variants
    )
    return {
        **counts,
        "precision": None,
        "recall": None,
        "precision_recall_reason": (
            "NOT COMPUTED: the ground-truth matrix is scoped and incomplete for the whole application."
        ),
        "replay_attempted": replay_attempted,
        "replay_succeeded": replay_succeeded,
        "replay_success_rate": round(replay_succeeded / replay_attempted, 4) if replay_attempted else None,
        "requests": requests,
        "runtime_seconds_total": round(sum(item["runtime_seconds"] for item in variants), 3),
        "unresolved_checks_total": unresolved,
        "inconclusive_variants": sum(1 for item in variants if item["verdict"] == "INCONCLUSIVE"),
        "error_variants": sum(1 for item in variants if item["error"] or item["setup_error"]),
    }


def _memory_text(value: int | None, note: str) -> str:
    if value is None:
        return f"n/a ({note})"
    return f"{value / (1024 * 1024):.1f} MiB"


def render_markdown(report: dict[str, Any]) -> str:
    target = report["target"]
    environment = report["environment"]
    totals = report["totals"]
    ground_truth = report["ground_truth"]
    matrix = ground_truth.get("matrix") or ground_truth
    lines = [
        "# Phase 3.1 - independent external application evaluation: VAmPI",
        "",
        f"Generated: {environment['generated_at']}",
        f"Mīzān commit: `{environment.get('harness_commit')}`",
        f"Budget per scan: {report['budget']} requests",
        "",
        "Relationship contract metadata: "
        + (
            f"`{report['relationship_contract']['path']}` (sha256 `{report['relationship_contract']['sha256']}`)"
            if report.get("relationship_contract", {}).get("path")
            else "none (baseline configuration)"
        ),
        "",
        "## Target identity",
        "",
        f"- Application: **{target['name']}** — deliberately vulnerable API by erev0s "
        "(independent open-source project)",
        f"- Repository: {target['repository']}",
        f"- Pinned commit: `{target['commit']}`",
        f"- License: {target['license']}",
        f"- Tracked files: {target['tracked_files']} (digest `{target['tracked_source_sha256']}`)",
        f"- Tracked tree clean at pinned commit: {target['tracked_tree_clean']}",
        f"- Mīzān imports in target Python sources: {target['mizan_python_imports'] or 'none'}",
        f"- Target interpreter: {report['target_python_version']} "
        f"(disposable environment executable `{environment.get('target_python_executable')}`)",
        f"- Harness environment: Python {environment['harness_python']}, {environment['platform']}",
        "",
        "No target source file was modified. Mīzān configuration (launch/auth contract, "
        "learning exclusions, YAML OpenAPI path, SQLite path template, variant mapping) "
        "is a manifest written into a disposable copy; the SQLite database and credentials "
        "are generated per run.",
        "",
        "### Declared dependencies (installed in the disposable target environment)",
        "",
        "| Package | Installed version |",
        "|---|---|",
    ]
    for name, version in report["dependencies"].items():
        lines.append(f"| {name} | {version or 'unavailable'} |")
    lines += [
        "",
        "## Method",
        "",
        f"1. `ground_truth.json` was written before scanning; its SHA-256 is `{ground_truth['sha256']}`.",
        "2. Each ground-truth decision is independently verified over HTTP against a "
        "separate disposable VAmPI copy before Mīzān runs.",
        "3. Mīzān then starts a fresh disposable copy, seeds alice/bob and their books "
        "through the application API, scans the manifest declared in the target copy, "
        "and replays every confirmed finding.",
        "",
        "## Ground-truth matrix and observed results",
        "",
        "| Variant | Decision | Actor -> resource (owner) | Endpoint | Action | Expected | Law | "
        "Expected violation | Actual | Outcome | Replay |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for variant in report["variants"]:
        for decision in variant["comparison"]["decisions"]:
            replays = ", ".join(str(item["replay_reproduced"]) for item in decision["matched_findings"]) or "—"
            lines.append(
                f"| {variant['variant']} | {decision['id']} | "
                f"{decision['actor']} -> {decision['resource']} ({decision['owner']}) | "
                f"`{decision['endpoint']}` | {decision['action']} | {decision['expected_decision']} | "
                f"{decision['law'] or 'unsupported/not expected'} | {decision['expected_violation']} | "
                f"{'violation detected' if decision['detected'] else 'not detected'} | "
                f"{decision['outcome']} | {replays} |"
            )
    lines += [
        "",
        "## Scoped raw counts",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| TP | {totals['TP']} |",
        f"| FP | {totals['FP']} |",
        f"| FN | {totals['FN']} |",
        f"| TN | {totals['TN']} |",
        f"| Unexpected findings | {totals['unexpected_findings']} |",
        f"| Precision | NOT COMPUTED ({totals['precision_recall_reason']}) |",
        f"| Recall | NOT COMPUTED ({totals['precision_recall_reason']}) |",
        f"| Replay success | {totals['replay_succeeded']}/{totals['replay_attempted']} |",
        f"| Requests (bootstrap/learning/attack/total) | "
        f"{totals['requests']['bootstrap']}/{totals['requests']['learning']}/"
        f"{totals['requests']['attack']}/{totals['requests']['total']} |",
        f"| Runtime total | {totals['runtime_seconds_total']} s |",
        f"| Unresolved checks + unconfirmed owner hints | {totals['unresolved_checks_total']} |",
        f"| Inconclusive variants | {totals['inconclusive_variants']} |",
        f"| Error variants | {totals['error_variants']} |",
        "",
        "## Per-variant scan evidence",
        "",
        "| Variant | Ground truth verified | Verdict | Findings | Observed laws | Requests (b/l/a) | "
        "Runtime (s) | App tree peak memory | Replay | Inconclusive checks | Unconfirmed owner hints |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for variant in report["variants"]:
        requests = variant["requests"]
        lines.append(
            f"| {variant['variant']} | {variant['ground_truth_verification']['holds']} | "
            f"{variant['verdict']} | {variant['finding_count']} | "
            f"{', '.join(variant['observed_laws']) or 'none'} | "
            f"{requests['total']} ({requests['bootstrap']}/{requests['learning']}/{requests['attack']}) | "
            f"{variant['runtime_seconds']:.2f} | "
            f"{_memory_text(variant['peak_memory_bytes'], variant['peak_memory_note'])} | "
            f"{variant['replay_succeeded']}/{variant['replay_attempted']} | "
            f"{len(variant['unresolved_checks']['inconclusive_checks'])} | "
            f"{len(variant['unresolved_checks']['unconfirmed_owner_hints'])} |"
        )
    lines += [
        "",
        "## Request coverage and per-law decisions",
        "",
        "| Variant | Resources discovered / owned | Probe candidates / executed | Meaningful | "
        "L2 eligible/attempted/resolved/findings | L3 eligible/attempted/resolved/findings | "
        "Unresolved checks | Identity anchors unresolved |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for variant in report["variants"]:
        coverage = variant["coverage"]
        laws = coverage.get("laws") or {}
        l2 = laws.get("L2") or {}
        l3 = laws.get("L3") or {}
        lines.append(
            f"| {variant['variant']} | "
            f"{coverage.get('resources_discovered', 0)} / {coverage.get('resources_owned', 0)} | "
            f"{coverage.get('probe_candidates', 0)} / {coverage.get('probes_executed', 0)} | "
            f"{coverage.get('meaningful')} | "
            f"{l2.get('eligible', 0)}/{l2.get('attempted', 0)}/{l2.get('resolved', 0)}/{l2.get('findings', 0)} | "
            f"{l3.get('eligible', 0)}/{l3.get('attempted', 0)}/{l3.get('resolved', 0)}/{l3.get('findings', 0)} | "
            f"{coverage.get('inconclusive_checks', 0)} | {coverage.get('identity_anchors_unresolved', 0)} |"
        )
    lines += [
        "",
        "### Ground-truth verification details",
        "",
    ]
    for variant in report["variants"]:
        check = variant["ground_truth_verification"]
        lines += [
            f"- **{variant['variant']}** (upstream value `vulnerable={check['variant_value']}`): "
            f"alice->bob book read status {check['book_read']['status']} "
            f"(denied={check['book_read']['denied']}, disclosed={check['book_read']['disclosed']}); "
            f"bob->alice book read status {check['book_read_reverse']['status']} "
            f"(denied={check['book_read_reverse']['denied']}, "
            f"disclosed={check['book_read_reverse']['disclosed']}); password write status "
            f"{check['password_write']['status']} (bob credential changed="
            f"{check['password_write']['changed']}, old credential works="
            f"{check['password_write']['old_credential_still_works']}, new credential works="
            f"{check['password_write']['new_credential_works']}); holds={check['holds']}.",
        ]
    lines += [
        "",
        "### Findings and replay records",
        "",
    ]
    for variant in report["variants"]:
        lines.append(f"#### {variant['variant']}")
        lines.append("")
        if not variant["findings"]:
            lines.append("- No findings.")
        for finding in variant["findings"]:
            lines.append(
                f"- `{finding.get('law')}`: principal `{finding.get('principal')}`, "
                f"resource `{finding.get('resource')}`, action `{finding.get('action')}` — "
                f"{finding.get('title', '')}"
            )
        if variant["replays"]:
            lines.append("- Replays: " + json.dumps(variant["replays"], ensure_ascii=False))
        lines.append("")
    lines += [
        "## Not evaluated / limitations",
        "",
    ]
    for item in matrix.get("not_evaluated", []):
        lines.append(f"- **{item['surface']}** ({item['law']}): {item['status']} — {item['reason']}")
    contract_supplied = bool(report.get("relationship_contract", {}).get("path"))
    for item in matrix.get("limitations", []):
        if item.startswith("No relationship contract was supplied for VAmPI"):
            if contract_supplied:
                lines.append(
                    "- The evaluation supplied only the generic identity declaration (`/me`, `data.username`); "
                    "it declares no ownership columns or sharing grants. Identity-row write ownership is "
                    "conservative (only observed cross-identity write principals are replayed), and public "
                    "profile reads are not inferred as L2 ownership."
                )
            else:
                lines.append(f"- {item}")
            continue
        lines.append(f"- {item}")
    password_detected = any(
        decision.get("id") == "vulnerable-password-write" and decision.get("outcome") == "TP"
        for variant in report["variants"]
        for decision in variant["comparison"]["decisions"]
    )
    if password_detected:
        lines += [
            "",
            "The vulnerable-mode password update is detected generically: learning observed the 204 "
            "write path, natural-key mapping resolved `username` to the numeric account row, the "
            "declared identity anchor established the victim principal's write ownership, before/after "
            "database attribution confirmed the mutation, and replay confirmed the same table/row/column "
            "change without an HTTP readback. Without the identity declaration the endpoint remains a "
            "documented false negative (see the baseline no-contract results).",
        ]
    else:
        lines += [
            "",
            "In particular, the vulnerable-mode password-update endpoint is a real L3 cross-user write "
            "in VAmPI, but without declared identity/ownership metadata Mīzān's L3 probe has no confirmed "
            "owner for the account row; the result is recorded as a false negative rather than forced "
            "through an application-specific rule.",
        ]
    lines += [
        "",
        "## Reproducing the evaluation",
        "",
        "```bash",
        "git clone https://github.com/erev0s/VAmPI \\",
        "  <disposable-vampi-checkout>",
        f"git -C <disposable-vampi-checkout> checkout {TARGET_COMMIT}",
        "python -m venv <disposable-vampi-venv>",
        "<disposable-vampi-venv>/Scripts/python -m pip install -r <disposable-vampi-checkout>/requirements.txt",
        "python -m benchmarks.external_validation.vampi.run \\",
        "  --source <disposable-vampi-checkout> \\",
        "  --target-python <disposable-vampi-venv>/Scripts/python \\",
        "  --json docs/reports/PHASE3_VAMPI_RESULTS.json \\",
        "  --markdown docs/reports/PHASE3_VAMPI_EVALUATION.md \\",
        "  --evidence-dir docs/reports/phase3/vampi/evidence",
        "```",
        "",
        "## Machine-readable outputs",
        "",
        f"- Results JSON: `{report.get('json_path', 'docs/reports/PHASE3_VAMPI_RESULTS.json')}`",
        f"- Evidence bundle directory: `{report.get('evidence_directory', 'docs/reports/phase3/vampi/evidence')}`",
        f"- Ground-truth matrix copy: "
        f"`{report.get('ground_truth_copy', 'docs/reports/phase3/vampi/ground_truth_matrix.json')}`",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate Mīzān against pinned VAmPI.")
    parser.add_argument("--source", type=Path, default=None, help="Pinned VAmPI checkout directory.")
    parser.add_argument(
        "--target-python",
        type=Path,
        default=None,
        help="Python interpreter with VAmPI requirements installed.",
    )
    parser.add_argument("--budget", type=int, default=DEFAULT_BUDGET)
    parser.add_argument(
        "--relationship-contract",
        choices=["identity", "none"],
        default="identity",
        help="Declaration supplied to the disposable copy: generic identity contract or none.",
    )
    parser.add_argument("--json", type=Path, default=None)
    parser.add_argument("--markdown", type=Path, default=None)
    parser.add_argument("--evidence-dir", type=Path, default=None)
    arguments = parser.parse_args(argv)
    source_value = arguments.source if arguments.source is not None else os.environ.get("MIZAN_VAMPI_SOURCE")
    python_value = (
        arguments.target_python if arguments.target_python is not None else os.environ.get("MIZAN_VAMPI_PYTHON")
    )
    source = str(source_value).strip() if source_value else ""
    target_python = str(python_value).strip() if python_value else ""
    if not source or not target_python:
        parser.error("--source and --target-python are required (or set MIZAN_VAMPI_SOURCE / MIZAN_VAMPI_PYTHON)")
    source_path = Path(source).resolve()
    target_python_path = Path(target_python).resolve()

    ground_truth = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    ground_truth_sha256 = hashlib.sha256(GROUND_TRUTH.read_bytes()).hexdigest()
    target_identity = verify_pinned_source(source_path, str(ground_truth["target"]["commit"]))
    if target_identity["commit"] != TARGET_COMMIT or target_identity["mizan_instrumentation"]:
        raise EvaluationError("the target failed the pinned/independence verification")
    if not target_python_path.exists():
        raise EvaluationError(f"the target interpreter does not exist: {target_python_path}")

    requirements_text = (source_path / "requirements.txt").read_text(encoding="utf-8")
    dependencies = installed_dependencies(target_python_path, requirements_text)
    completed = subprocess.run([str(target_python_path), "--version"], capture_output=True, text=True, timeout=30)
    target_python_version = completed.stdout.strip() or completed.stderr.strip()

    contract_path = RELATIONSHIP_CONTRACT if arguments.relationship_contract == "identity" else None
    contract_report = (
        {
            "mode": arguments.relationship_contract,
            "path": contract_path.name,
            "sha256": hashlib.sha256(contract_path.read_bytes()).hexdigest(),
            "content": json.loads(contract_path.read_text(encoding="utf-8")),
        }
        if contract_path is not None
        else {"mode": "none"}
    )
    variants: list[dict[str, Any]] = []
    for variant in ("secure", "vulnerable"):
        print(f"VAmPI / {variant} ...", flush=True)
        item = run_variant(
            source_path,
            target_python_path,
            variant,
            ground_truth,
            budget=arguments.budget,
            contract=contract_path,
        )
        variants.append(item)
        print(
            f"    verdict={item['verdict']} findings={item['finding_count']} "
            f"laws={item['observed_laws'] or 'none'} requests={item['requests']['total']} "
            f"replay={item['replay_succeeded']}/{item['replay_attempted']} "
            f"ground_truth_holds={item['ground_truth_verification']['holds']} "
            f"runtime={item['runtime_seconds']:.2f}s",
            flush=True,
        )

    json_path = arguments.json or (REPOSITORY_ROOT / "docs" / "reports" / "PHASE3_VAMPI_RESULTS.json")
    markdown_path = arguments.markdown or (REPOSITORY_ROOT / "docs" / "reports" / "PHASE3_VAMPI_EVALUATION.md")
    evidence_dir = arguments.evidence_dir or (REPOSITORY_ROOT / "docs" / "reports" / "phase3" / "vampi" / "evidence")
    ground_truth_copy = evidence_dir.parent / "ground_truth_matrix.json"

    def display_path(path: Path) -> str:
        try:
            return path.resolve().relative_to(REPOSITORY_ROOT).as_posix()
        except ValueError:
            return str(path)

    report = {
        "benchmark": "phase3_vampi_independent_evaluation",
        "budget": arguments.budget,
        "environment": environment_report(target_python_path),
        "target": target_identity,
        "target_python_version": target_python_version,
        "dependencies": dependencies,
        "ground_truth": {
            "path": GROUND_TRUTH.relative_to(REPOSITORY_ROOT).as_posix(),
            "sha256": ground_truth_sha256,
            "defined_before_scan": True,
            "matrix": ground_truth,
        },
        "relationship_contract": contract_report,
        "variants": variants,
        "totals": aggregate(variants),
        "json_path": display_path(json_path),
        "evidence_directory": display_path(evidence_dir),
        "ground_truth_copy": display_path(ground_truth_copy),
    }
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.write_text(render_markdown(report), encoding="utf-8")
    evidence_dir.mkdir(parents=True, exist_ok=True)
    ground_truth_copy.write_text(json.dumps(ground_truth, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for variant in variants:
        sanitized = {
            "target": target_identity,
            "ground_truth_sha256": ground_truth_sha256,
            "variant": variant["variant"],
            "secret_free_manifest": variant["secret_free_manifest"],
            "relationship_contract": variant["relationship_contract"],
            "ground_truth_verification": variant["ground_truth_verification"],
            "runtime_seconds": variant["runtime_seconds"],
            "peak_memory_bytes": variant["peak_memory_bytes"],
            "peak_memory_note": variant["peak_memory_note"],
            "requests": variant["requests"],
            "coverage": variant["coverage"],
            "unresolved_checks": variant["unresolved_checks"],
            "findings": variant["findings"],
            "replays": variant["replays"],
            "ownership": variant["ownership"],
            "comparison": variant["comparison"],
            "setup_error": variant["setup_error"],
            "error": variant["error"],
        }
        (evidence_dir / f"{variant['variant']}.json").write_text(
            json.dumps(redact(sanitized), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    totals = report["totals"]
    print("")
    print(f"raw matrix: TP={totals['TP']} FP={totals['FP']} FN={totals['FN']} TN={totals['TN']}")
    print(f"replay: {totals['replay_succeeded']}/{totals['replay_attempted']}")
    print(f"json: {json_path}")
    print(f"markdown: {markdown_path}")
    failures = (
        totals["error_variants"] > 0
        or any(not item["ground_truth_verification"]["holds"] for item in variants)
        or not all(item["seeded_ok"] for item in variants)
    )
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except EvaluationError as exc:
        print(f"evaluation error: {exc}", file=sys.stderr)
        sys.exit(2)
