"""Independent external-validation benchmark.

Runs every variant of every external fixture (Flask, FastAPI, Express and the
Django REST Framework + PostgreSQL application), collects detection results,
request accounting, runtime, peak application memory and replay results, and
writes a reproducible JSON + Markdown report.

The corpus is a controlled set of independently implemented fixtures. It is
not a statistical sample of real-world applications and the report says so.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mizan.validation import LAUNCH_EXPRESS, LAUNCH_FASTAPI, LAUNCH_FLASK, scan_application

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = REPOSITORY_ROOT / "tests" / "fixtures" / "external_apps"
DEFAULT_BUDGET = 60
VARIANTS = ("clean", "read", "write", "both")
EXPECTED: dict[str, tuple[str, ...]] = {
    "clean": (),
    "read": ("L2",),
    "write": ("L3",),
    "both": ("L2", "L3"),
}


def _apps() -> list[dict[str, Any]]:
    return [
        {
            "name": "flask",
            "display": "Flask",
            "directory": FIXTURES / "flask_store",
            "launch": LAUNCH_FLASK,
        },
        {
            "name": "fastapi",
            "display": "FastAPI",
            "directory": FIXTURES / "fastapi_store",
            "launch": LAUNCH_FASTAPI,
        },
        {
            "name": "express",
            "display": "Express",
            "directory": FIXTURES / "express_store",
            "launch": LAUNCH_EXPRESS,
        },
        {
            "name": "django",
            "display": "Django REST Framework",
            "directory": FIXTURES / "django_store",
            "launch": None,
        },
    ]


def _version(package: str) -> str | None:
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return None


def _node_version() -> str | None:
    node = os.environ.get("MIZAN_NODE") or shutil.which("node")
    if not node:
        return None
    try:
        completed = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=30)
    except Exception:
        return None
    return completed.stdout.strip() or None


def _express_version() -> str | None:
    package = FIXTURES / "express_store" / "package.json"
    try:
        data = json.loads(package.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    dependencies = data.get("dependencies") or {}
    value = dependencies.get("express")
    return str(value) if value else None


def _postgres_version() -> str | None:
    try:
        import pgserver
        import psycopg

        pgdata = Path(tempfile.mkdtemp(prefix="mizan-bench-pg-"))
        server = pgserver.get_server(pgdata=pgdata, cleanup_mode="delete")
        try:
            connection = psycopg.connect(server.get_uri(), connect_timeout=15)
            try:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT version()")
                    row = cursor.fetchone()
                return str(row[0]) if row else None
            finally:
                connection.close()
        finally:
            server.cleanup()
            shutil.rmtree(pgdata, ignore_errors=True)
    except Exception:
        return None


def _git(*arguments: str) -> str | None:
    git = shutil.which("git")
    if not git:
        return None
    try:
        completed = subprocess.run(
            [git, "-C", str(REPOSITORY_ROOT), *arguments],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception:
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout.strip()


def environment_report() -> dict[str, Any]:
    commit = _git("rev-parse", "HEAD")
    status = _git("status", "--porcelain", "--untracked-files=no")
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "commit": commit,
        "worktree_dirty": bool(status),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "node": _node_version(),
        "postgres": _postgres_version(),
        "frameworks": {
            "flask": _version("flask"),
            "fastapi": _version("fastapi"),
            "express": _express_version(),
            "django": _version("django"),
            "djangorestframework": _version("djangorestframework"),
            "psycopg": _version("psycopg"),
            "pgserver": _version("pgserver"),
        },
    }


def _peak_memory(twin: Any) -> tuple[int | None, str]:
    from benchmarks.cross_framework.runner import peak_memory

    return peak_memory(getattr(twin, "process", None))


def run_scenario(app: dict[str, Any], variant: str, *, budget: int) -> dict[str, Any]:
    measurement: dict[str, Any] = {"bytes": None, "note": "the application was never measured"}

    def observer(twin: Any) -> None:
        measurement["bytes"], measurement["note"] = _peak_memory(twin)

    started = time.perf_counter()
    result = scan_application(
        app["directory"],
        variant=variant,
        budget=budget,
        launch=app["launch"],
        observer=observer,
        replay_findings=True,
    )
    elapsed = time.perf_counter() - started

    expected = list(EXPECTED[variant])
    observed = sorted(set(result.law_types))
    true_positives = sum(1 for law in expected if law in observed)
    false_positives = sum(1 for law in observed if law not in expected)
    false_negatives = sum(1 for law in expected if law not in observed)
    expected_verdict = "CLEAN" if not expected else "FINDINGS"
    verdict_matches = result.verdict.value == expected_verdict
    replays = list(result.replays)
    replay_succeeded = sum(1 for item in replays if item.get("reproduced"))
    replay_attempted = result.finding_count
    if result.setup_error or result.error:
        outcome = "error"
    elif observed == sorted(expected) and verdict_matches and replay_succeeded == replay_attempted:
        outcome = "expected"
    else:
        outcome = "unexpected"
    return {
        "application": app["name"],
        "display": app["display"],
        "variant": variant,
        "outcome": outcome,
        "verdict": result.verdict.value,
        "expected_verdict": expected_verdict,
        "verdict_matches": verdict_matches,
        "expected_findings": expected,
        "observed_findings": observed,
        "finding_count": result.finding_count,
        "true_positives": true_positives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "precision": _ratio(true_positives, true_positives + false_positives),
        "recall": _ratio(true_positives, true_positives + false_negatives),
        "requests": result.requests.to_dict(),
        "runtime_seconds": round(elapsed, 3),
        "peak_memory_bytes": measurement["bytes"],
        "peak_memory_note": measurement["note"],
        "building": {
            "traffic_lines": result.traffic_lines,
            "replays": replays,
            "replay_succeeded": replay_succeeded,
            "replay_attempted": replay_attempted,
        },
        "setup_error": result.setup_error,
        "error": result.error,
    }


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def aggregate(scenarios: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(item["true_positives"] for item in scenarios)
    fp = sum(item["false_positives"] for item in scenarios)
    fn = sum(item["false_negatives"] for item in scenarios)
    replay_attempted = sum(item["building"]["replay_attempted"] for item in scenarios)
    replay_succeeded = sum(item["building"]["replay_succeeded"] for item in scenarios)
    total_requests = sum(item["requests"]["total"] for item in scenarios)
    runtimes = [item["runtime_seconds"] for item in scenarios]
    return {
        "scenarios": len(scenarios),
        "scenarios_expected": sum(1 for item in scenarios if item["outcome"] == "expected"),
        "scenarios_unexpected": sum(1 for item in scenarios if item["outcome"] == "unexpected"),
        "scenarios_error": sum(1 for item in scenarios if item["outcome"] == "error"),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "replay_attempted": replay_attempted,
        "replay_succeeded": replay_succeeded,
        "replay_success_rate": _ratio(replay_succeeded, replay_attempted),
        "requests_total": total_requests,
        "runtime_seconds_total": round(sum(runtimes), 3),
        "runtime_seconds_median": round(sorted(runtimes)[len(runtimes) // 2], 3) if runtimes else None,
    }


def _memory_text(item: dict[str, Any]) -> str:
    value = item.get("peak_memory_bytes")
    if value is None:
        return f"n/a ({item.get('peak_memory_note', 'unavailable')})"
    return f"{value / (1024 * 1024):.1f} MiB"


def render_markdown(report: dict[str, Any]) -> str:
    environment = report["environment"]
    totals = report["totals"]
    lines = [
        "# External validation benchmark (Phase 2)",
        "",
        f"Generated: {environment['generated_at']}",
        f"Repository commit: `{environment.get('commit')}` (dirty={environment.get('worktree_dirty')})",
        f"Budget per scenario: {report['budget']} requests",
        "",
        "## Scope and limitation",
        "",
        "This report runs Mīzān against four independently implemented fixtures "
        "(Flask, FastAPI, Express and Django REST Framework on PostgreSQL), each "
        "with the same four controlled variants (`clean`, `read`, `write`, `both`): "
        f"{totals['scenarios']} scenarios and {totals['true_positives'] + totals['false_negatives']} "
        "expected law findings. The applications have their own authentication, "
        "persistence and authorization logic and do not import Mīzān. This is a "
        "controlled corpus, not a statistical sample: do not generalise these "
        "counts into a general real-world detection rate.",
        "",
        "## Environment",
        "",
        "| Component | Version / value |",
        "|---|---|",
        f"| Python | {environment['python']} |",
        f"| Platform | {environment['platform']} ({environment['machine']}, {environment['cpu_count']} CPUs) |",
        f"| Node.js | {environment.get('node') or 'unavailable'} |",
        f"| PostgreSQL | {environment.get('postgres') or 'unavailable'} |",
    ]
    for name, version in (environment.get("frameworks") or {}).items():
        lines.append(f"| {name} | {version or 'unavailable'} |")
    lines += [
        "",
        "## Results per scenario",
        "",
        "| Application | Variant | Expected | Observed | Verdict | TP | FP | FN | Requests "
        "(bootstrap/learning/attack) | Runtime (s) | App tree peak memory | Replay |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for item in report["scenarios"]:
        requests = item["requests"]
        lines.append(
            f"| {item['display']} | {item['variant']} | "
            f"{', '.join(item['expected_findings']) or 'none'} | "
            f"{', '.join(item['observed_findings']) or 'none'} | {item['verdict']} | "
            f"{item['true_positives']} | {item['false_positives']} | {item['false_negatives']} | "
            f"{requests['total']} ({requests['bootstrap']}/{requests['learning']}/{requests['attack']}) | "
            f"{item['runtime_seconds']:.2f} | {_memory_text(item)} | "
            f"{item['building']['replay_succeeded']}/{item['building']['replay_attempted']} |"
        )
    lines += [
        "",
        "## Totals",
        "",
        f"- Scenarios as expected: {totals['scenarios_expected']}/{totals['scenarios']} "
        f"(unexpected: {totals['scenarios_unexpected']}, errors: {totals['scenarios_error']})",
        f"- True positives: {totals['true_positives']}",
        f"- False positives: {totals['false_positives']}",
        f"- False negatives: {totals['false_negatives']}",
        f"- Precision: {totals['true_positives']}/{totals['true_positives'] + totals['false_positives']}"
        f" = {totals['precision']}",
        f"- Recall: {totals['true_positives']}/{totals['true_positives'] + totals['false_negatives']}"
        f" = {totals['recall']}",
        f"- Replay success: {totals['replay_succeeded']}/{totals['replay_attempted']}"
        f" = {totals['replay_success_rate']}",
        f"- Total requests: {totals['requests_total']}",
        f"- Total runtime: {totals['runtime_seconds_total']} s (median scenario: {totals['runtime_seconds_median']} s)",
        "",
        "Memory is the summed peak working set (or resident set size) of the application "
        "process tree - the started process and its live descendants, including a Python "
        "virtual-environment launcher when one is used - measured while it was running. "
        "The sum of peaks is an upper bound on the simultaneous footprint. Where the "
        "platform does not expose it, the cell says so rather than reporting zero.",
        "",
        "## Reproduction",
        "",
        "```bash",
        "python -m benchmarks.external_validation.run \\",
        "  --json docs/reports/PHASE2_EXTERNAL_BENCHMARK.json \\",
        "  --markdown docs/reports/PHASE2_EXTERNAL_BENCHMARK.md",
        "```",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the external validation benchmark.")
    parser.add_argument("--budget", type=int, default=DEFAULT_BUDGET)
    parser.add_argument("--json", type=Path, default=None, help="write the JSON report here")
    parser.add_argument("--markdown", type=Path, default=None, help="write the Markdown report here")
    parser.add_argument(
        "--app",
        action="append",
        choices=[app["name"] for app in _apps()],
        help="restrict to one application (may be repeated)",
    )
    arguments = parser.parse_args(argv)

    apps = [app for app in _apps() if not arguments.app or app["name"] in arguments.app]
    scenarios = []
    for app in apps:
        for variant in VARIANTS:
            print(f"{app['name']} / {variant} ...", flush=True)
            item = run_scenario(app, variant, budget=arguments.budget)
            scenarios.append(item)
            print(
                f"    outcome={item['outcome']} verdict={item['verdict']} "
                f"observed={item['observed_findings'] or 'none'} "
                f"requests={item['requests']['total']} "
                f"replay={item['building']['replay_succeeded']}/{item['building']['replay_attempted']} "
                f"runtime={item['runtime_seconds']:.2f}s",
                flush=True,
            )

    report = {
        "benchmark": "external_validation",
        "budget": arguments.budget,
        "variants": list(VARIANTS),
        "environment": environment_report(),
        "scenarios": scenarios,
        "totals": aggregate(scenarios),
    }
    if arguments.json is not None:
        arguments.json.parent.mkdir(parents=True, exist_ok=True)
        arguments.json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if arguments.markdown is not None:
        arguments.markdown.parent.mkdir(parents=True, exist_ok=True)
        arguments.markdown.write_text(render_markdown(report), encoding="utf-8")

    totals = report["totals"]
    print("")
    print(f"scenarios as expected: {totals['scenarios_expected']}/{totals['scenarios']}")
    print(
        f"TP={totals['true_positives']} FP={totals['false_positives']} FN={totals['false_negatives']} "
        f"precision={totals['precision']} recall={totals['recall']}"
    )
    print(f"replay: {totals['replay_succeeded']}/{totals['replay_attempted']}")
    if arguments.markdown is not None:
        print(f"markdown: {arguments.markdown}")
    if arguments.json is not None:
        print(f"json: {arguments.json}")
    return (
        0
        if (
            totals["scenarios_unexpected"] == 0
            and totals["scenarios_error"] == 0
            and totals["replay_succeeded"] == totals["replay_attempted"]
        )
        else 1
    )


if __name__ == "__main__":
    sys.exit(main())
