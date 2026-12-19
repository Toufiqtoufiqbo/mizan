# Phase 2 — external validation implementation report

Date: 2026-12-19
Baseline: `main` at `de36cb94d5bd715a3961c9b59c5368cb6d5ef525` (v1.0.0 lineage).
Benchmark report commit: `902d4e7a34e81d4a02b46225fb89b90a944795ae` (branch
`feat/phase2-external-validation`, clean worktree; contains all code fixes
below plus the refreshed benchmark output).

## Phase 0 — baseline audit

- Verified the baseline `main` CI run: all ten mandatory stages passed
  (optional external-target job skipped by design). `ruff`, formatting and
  `mypy` were clean at baseline.
- Capability matrix and debt were re-read. The v1.0.0 capability claims were
  intact, but the validation harness itself had stale assumptions and gaps:
  - `expected_variants()` silently returned `DEFAULT_EXPECTED` when a
    `variants.json` existed but was malformed or unreadable;
  - `scan_application()` used `credentials or defaults`, so an explicit empty
    credentials mapping silently fell back to the documented default test
    credentials instead of failing closed;
  - the validation gate checked law lists and evidence, but did not require a
    conclusive verdict matching the scenario, did not reject a budget-exhausted
    scan explicitly, did not require recorded traffic, and did not replay
    confirmed findings;
  - `SpecSource` accepted any string starting with `http` and did not guard
    `{fixture}` spec paths against escaping the fixture directory;
  - `LaunchSpec` always appended the legacy `--db/--port/--vulnerability` flags
    and fixtures had to be added to a hard-coded registry, with default
    identities/roles hard-coded in the harness;
  - `scan_application()` always constructed a `SqliteAttributor`; PostgreSQL
    applications and PostgreSQL attribution were not supported by the
    validation harness;
  - the engine treated a collection-level `POST` creation endpoint as a
    cross-identity write candidate, producing a false `INCONCLUSIVE` L3 check on
    clean external scans (caught while exercising the new fixture and the
    existing Flask fixture);
  - `engine.py` still carried the `Target` dataclass and had no golden
    behaviour snapshot for pure refactoring.
- Documentation was updated where it had become inaccurate: the README
  independent-validation section now names the four fixtures and the manifest
  mechanism; `ROADMAP.md` marks the multi-stack corpus and Phase 2 validation
  work; `POST_V1_TECHNICAL_DEBT.md` records that the Django fixture is still
  author-controlled and that snapshot attribution reads full tables.

## Phase 1 — validation harness hardening

All findings above were fixed with regression tests:

- `ValidationManifestError` is raised for malformed/unreadable `variants.json`
  and `mizan-validation.json`; a malformed manifest becomes a clear setup error
  in `scan_application` and a clear CLI error in `mizan validate`.
- New manifest extension `mizan-validation.json` declares launch command
  placeholders, environment, health check, OpenAPI source, expected variants,
  explicit test identities and roles, and the database backend (`sqlite` or
  `postgres`). A fixture can be added without changing code in `mizan`; the
  existing fixtures keep working with the legacy registry and `variants.json`.
- `LaunchSpec` supports placeholder commands/environment and PostgreSQL
  database references; legacy fixtures keep their original flags and tests.
- Explicit empty credentials are a setup error; manifest identities and roles
  are used for principals when no explicit mapping is supplied.
- `SpecSource` rejects non-http(s) URLs, relative URLs without a base URL, and
  `{fixture}` paths that escape the fixture directory.
- The validation gate now requires: no setup/execution error, requests and
  recorded traffic, no budget exhaustion, exact expected/unexpected law sets,
  complete finding evidence, and (when requested) successful replay. A
  non-empty expected law set must end in `FINDINGS`; an empty expected set may
  end in `CLEAN` or in an explicitly inconclusive zero-finding scan (for
  fixtures whose own ground truth is `INCONCLUSIVE`, e.g. ambiguity), while
  budget exhaustion and errors always fail the gate.
- `replay_finding()` replays each L2/L3 finding's decisive request against the
  running application and verifies a disclosure (L2) or persisted change via
  owner readback (L3). `validate_application(..., replay_findings=True)` exposes
  the raw replay records in each variant result.
- `PostgresSnapshotAttributor` attributes PostgreSQL writes by before/after
  table snapshots using the same diff routine as SQLite; it needs no audit
  table, trigger or application cooperation. The existing audit-trigger
  provider remains the production path.
- Collection-level `POST` creation endpoints are skipped by the L3
  cross-identity write probe and its eligibility accounting; clean Flask and
  Django scans now report `CLEAN` with no spurious inconclusive check.
- The Django fixture parses its database URL with libpq's own rule parser
  (`psycopg.conninfo.conninfo_to_dict`) instead of splitting the URL by hand.
  On POSIX, `pgserver` listens only on a Unix socket encoded as `?host=...`;
  hand parsing silently fell back to `127.0.0.1` and the application failed to
  start on Linux CI. The fixture also sets `TIME_ZONE = None` so Django does not
  issue a `SET TIME ZONE` during connection setup on platforms whose bundled
  PostgreSQL defaults may differ.

Regression tests added: `tests/test_validation_manifest.py` (43 tests covering
strict variants, every manifest rejection path, placeholder rendering,
fail-closed credentials, budget-exhausted gate failure, spec URL/path
hardening and manifest-driven scan), `tests/test_postgres_snapshot_attribution.py`
(insert/update/delete/no-change without audit tables),
`tests/test_django_validation.py` (11 tests, including TCP and Unix-socket DSN
parsing) and `tests/test_cli_validation_commands.py` (CLI laws listing,
malformed manifest error, version).

## Phase 2 — independent Django REST Framework + PostgreSQL fixture

Added `tests/fixtures/external_apps/django_store/`:

- **Framework**: Django 5.2.20 + Django REST Framework 3.18.3.
- **Persistence**: Django ORM on a disposable PostgreSQL 16.2 database created
  by the harness per scan (`pgserver` locally/CI; or
  `MIZAN_VALIDATION_POSTGRES_DSN`).
- **Authentication**: the fixture's own Django user model + DRF token model,
  opaque 40-character tokens issued by `/login`, `Bearer` token authentication;
  no import of Mīzān and no Mīzān header or trigger instrumentation.
- **Authorization variants**: `clean`, `read`, `write`, `both`, controlled by
  `MIZAN_APP_VARIANT`; listing stays owner-scoped in every variant.
- **Attribution**: `PostgresSnapshotAttributor` compares application tables
  around each request; no audit schema or application hooks.
- **Explicit identities**: `mizan-validation.json` declares `alice`/`bob`
  (`user`) and `root` (`admin`), required identities `alice`/`bob`, launch
  command, Postgres env variable and OpenAPI source.
- **Isolation**: the harness creates a fresh database per scan and drops it
  after stopping the application; it never connects to a public target.

Independence checks in `tests/test_django_validation.py` include AST scanning
all fixture Python sources for `mizan` imports, asserting PostgreSQL backend
configuration, explicit manifest identities/roles, and issuing own opaque
tokens (not JWT-shaped).

The fixture is still authored in this repository. It proves that the harness
supports a genuinely different framework and database without instrumenting
the application; it is **not** an external adopter and does not close the
v0.4 "second user" item.

## Phase 3 — evidence and correctness

Per scenario ground truth is explicit in the fixture manifest / benchmark:
`clean -> []`, `read -> [L2]`, `write -> [L3]`, `both -> [L2, L3]`.

For the Django fixture suite (module-scoped validation, budget 60):

- exact law classification for all four variants;
- every finding checked by `validate_finding()` for principal, resource,
  action, method, URL and evidence, with owner named and different from the
  attacker;
- every confirmed finding replayed against the running application: 1/1 read,
  1/1 write, 2/2 both; clean has no findings and `CLEAN` verdict;
- setup errors, execution errors, budget exhaustion and inconclusive scans are
  distinct gate checks; the budget=1 regression test proves a truncated scan
  fails the gate as inconclusive;
- clean variants produce no false positives, and the L3 collection-POST fix was
  verified against both Flask and Django clean variants.

Cross-framework benchmark (evidence of the same checks across four fixtures) is
in `docs/reports/PHASE2_EXTERNAL_BENCHMARK.md` and `.json`.

## Phase 4 — independent benchmark results

Command:

```bash
python -m benchmarks.external_validation.run \
  --json docs/reports/PHASE2_EXTERNAL_BENCHMARK.json \
  --markdown docs/reports/PHASE2_EXTERNAL_BENCHMARK.md
```

Measured on Windows 10/11, Python 3.12.16, Node 26.15.0, PostgreSQL 16.2
(pgserver), commit `902d4e7a...` (worktree clean), budget 60 requests/scenario:

| Metric | Raw counts |
|---|---|
| Applications | 4 (Flask 3.1.3, FastAPI 0.168.1, Express 4.21.2, Django 5.2.20 + DRF 3.18.3) |
| Scenarios | 16 (4 applications × clean/read/write/both) |
| Scenarios as expected | 16 / 16 (unexpected 0, errors 0) |
| True positives | 16 |
| False positives | 0 |
| False negatives | 0 |
| Precision | 16 / 16 = 1.0 |
| Recall | 16 / 16 = 1.0 |
| Replay success | 16 / 16 confirmed findings reproduced |
| Requests | 208 total (12–14 per scenario; bootstrap/learning/attack recorded per row) |
| Runtime | 91.65 s total; median scenario 2.10 s; Django 16.65–18.37 s per scenario including migrations |
| Peak application-tree memory | 48–51 MiB (Flask/FastAPI/Node), 65.1–65.4 MiB (Django); sum of peak working sets of the started process and its live descendants, an upper bound |

Memory is measured over the whole application process tree because on Windows
a Python virtual environment starts the interpreter through a small launcher
process; measuring only the started PID reported the launcher's ~4 MiB instead
of the application. The fix and its regression test are in commit `54affc4`.

**Limitation**: this is a controlled corpus of 4 author-maintained fixtures and
16 scenarios covering L2/L3 variants only. It is not a statistical sample of
real applications and must not be reported as a general real-world detection
rate. L4–L7 external scenarios are not exercised by this benchmark.

## Phase 5 — architecture, CLI and integration coverage

- Extracted `Target` from `engine.py` into `mizan/target.py`; public imports
  (`mizan.Target`, `mizan.engine.Target`) are preserved and tested in
  `tests/test_target.py`.
- Added a deterministic golden behaviour snapshot
  (`tests/fixtures/golden/engine_l2_l3.json`, `tests/test_engine_golden.py`)
  and verified it passes before and after the `Target` extraction. Golden
  normalisation replaces only ephemeral port and request UUID values.
- `engine.py` pure helpers were already extracted in Phase 1b
  (`mizan/engine_helpers.py`); the engine continues to shrink incrementally with
  no behaviour changes.
- CLI: `mizan validate` now reports a malformed manifest as a clear
  `ClickException` instead of an unhandled traceback; CLI coverage added in
  `tests/test_cli_validation_commands.py`.
- PostgreSQL Twin integration: added direct snapshot-attributor integration test
  and B2 CI wiring for it; existing Twin lifecycle suite remains in B2.
- CI: Stage F now runs `tests/test_django_validation.py` and includes it in the
  no-skip gate; Stage B2 runs the snapshot attributor with the PostgreSQL law
  expansion tests; Stage G runs the external validation benchmark across all
  four fixtures.
- Benchmark memory measurement now sums the peak working set / resident set
  size of the running application process tree (started process plus live
  descendants), with a regression test that would fail on the Windows venv
  launcher under-report (`tests/test_cross_framework_benchmark.py`).

## Acceptance criteria status

| Criterion | Status |
|---|---|
| All mandatory CI stages pass | Yes: PR #22 CI run `50482386411` on code commit `527c012` passed all ten mandatory stages on Linux, including Stage F (Django DRF + PostgreSQL suite, no-skip gate) and Stage G (four-application external validation benchmark). Earlier CI runs exposed Linux-only Django fixture failures (hand-parsed database URL lost pgserver's POSIX Unix socket), fixed in `d737f6f`/`a7d184b` with regression tests. |
| No skipped mandatory integration tests | New tests are added to explicit no-skip steps in Stage B2/F |
| External validation genuinely independent of Mizan | Yes for framework/auth/persistence/HTTP; fixture is author-controlled, not an external adopter (explicit limitation) |
| Ground-truth expectations explicit | Yes: manifest variants + benchmark EXPECTED table |
| Findings reproducible | Yes: 16/16 benchmark replays succeeded; every Django finding replayed |
| Clean variants produce no false positives | Yes: 4 clean scenarios `CLEAN`, 0 findings; FP=0 |
| Missing evidence never becomes a confirmed finding | Existing fail-closed paths kept; gate enforces evidence and replay checks |
| Documentation accurately reflects tested capabilities | Capability matrix/README/scope/debt updated; report states limits |
| Known limitations explicit | Yes: corpus size, author-controlled fixture, snapshot attribution full-table scan, L4–L7 external scenarios absent |

## Local test evidence

Commands run on the branch:

- `tests/test_validation_manifest.py`: 43 passed.
- `tests/test_django_validation.py`: 11 passed (module-scoped validation
  across four variants, independence checks, token test and DSN parsing).
- `tests/test_postgres_snapshot_attribution.py`: 1 passed.
- `tests/test_external_validation.py`, `test_validation_fail_closed.py`,
  `test_validation_launch.py`, `test_request_accounting.py`: 54 passed.
- `tests/test_phase_v2_1_soundness.py`, `test_phase_v2_2_coverage.py`,
  `test_phase_v2_3_soundness.py`, `test_quality_hardening.py`,
  `test_request_accounting.py`: 124 passed.
- `tests/test_express_validation.py`: 37 passed.
- `tests/test_linked_store.py::test_the_real_cli_validates_all_six_variants`:
  passed.
- `tests/test_cli_validation_commands.py`, `test_target.py`,
  `test_engine_golden.py`, `test_packaging.py`,
  `test_cross_framework_benchmark.py::test_peak_memory_measures_the_whole_application_process_tree`:
  passed.
- `python -m benchmarks.external_validation.run`: 16/16 scenarios as expected.
- `ruff check src tests benchmarks`, `ruff format --check`,
  `mypy`: clean.

## Remaining risks

- No external adopter has reviewed or used the tool yet; the Django fixture is
  independent in implementation but authored here.
- Snapshot-diff attribution for PostgreSQL reads all allowlisted tables around
  each request; it is suitable for small/medium validation fixtures, not large
  production databases. Production PostgreSQL attribution remains the
  audit-trigger provider.
- Benchmark coverage is limited to L2/L3 scenarios on four fixtures; no claim
  about L4–L7 external detection rates.
- `pgserver` listens on a Unix socket on POSIX and TCP on Windows, and its
  server timezone defaults can differ across platforms. The Django fixture now
  parses the DSN through `psycopg.conninfo` and avoids `SET TIME ZONE`
  (`TIME_ZONE = None`); this is a fixture environment detail, not a Mizan
  dependency.
- Runtime for Django scenarios (~17 s each) is dominated by Django migrations
  and PostgreSQL startup in the disposable fixture; it is not a scan of a
  long-running production service. One earlier run showed a 64 s outlier for a
  single Windows scenario, so single-run wall times are variable.
