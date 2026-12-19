# Changelog

## Unreleased

### Fixes
- Alphabetic resource identifiers (no digit, such as an all-letter
  `token_hex(3)` suffix) are now recognized as identifiers from the
  request/response pair, so the resource type is the collection (`assets`)
  rather than the identifier itself. Previously this rare case left ownership
  unresolved and turned an otherwise clean adversarial-store scan into
  `INCONCLUSIVE` in CI.

### Verification
- PostgreSQL integration tests for L4 relationship-grant tables and L6 global
  bounds (`tests/test_pg_relationship_global.py`), and CI wiring for
  `tests/test_pg_l4_l6.py` (previously collected but not run by any stage).
- Test-harness stability under load: longer PostgreSQL connect timeouts for
  tests, bounded teardown wait for closing backends and wider thread
  synchronization deadlines (production cleanup safeguards unchanged; P1
  transient flake remains tracked).
- L7 logs and metrics are now verification-backed through the fixture
  application's real `/logs` and `/metrics` HTTP operations, and
  `provider_from_evidence` can reconstruct both providers for replay; the
  capability matrix no longer reports them partial.

### Refactoring
- Extracted the engine's pure helpers (object matching, identifier discovery,
  path normalization, body perturbation, payload digest, deduplication,
  truncation, schema property resolution) into `mizan.engine_helpers` with
  direct unit tests; `mizan.engine` re-exports the existing names so internal
  and external imports are unchanged.
- Added direct unit tests for the PostgreSQL Twin's pure safety helpers (DSN
  parsing/redaction, generated database names, cancellation token handlers and
  passfile lifecycle) in `tests/test_postgres_twin_helpers.py`.
- Closed the P1 intermittent PostgreSQL Twin test item after five consecutive
  green CI runs on the mitigated tree (root cause not reproduced; mitigation
  documented in `POST_V1_TECHNICAL_DEBT.md`). Phase 1 evidence is summarised in
  `docs/reports/PHASE1_VERIFICATION_REPORT.md`.

### Validation harness and external validation
- Strict validation manifests: a malformed or unreadable `variants.json` or
  `mizan-validation.json` raises `ValidationManifestError` (or becomes a
  setup error in `scan_application`), never a silent fallback to the default
  scenario matrix.
- New manifest extension `mizan-validation.json` with launch command
  placeholders, OpenAPI source, expected variants, explicit identities/roles
  and SQLite or PostgreSQL database backend; no fixture registry edit is needed.
- Explicit empty credentials no longer fall back to default credentials; the
  validation gate now requires no budget exhaustion, recorded traffic, complete
  evidence, optional replay of every confirmed finding and a verdict matching
  the expected law set (`FINDINGS` for non-empty sets; `CLEAN` or an explicitly
  inconclusive zero-finding scan for empty sets).
- `SpecSource` rejects non-http(s) URLs and fixture path traversal; `LaunchSpec`
  supports placeholder commands/environment and PostgreSQL database references.
- L3 collection-level POST creation endpoints are no longer treated as
  cross-identity writes, so clean external scans are `CLEAN` instead of falsely
  inconclusive.
- Added `PostgresSnapshotAttributor` (snapshot-diff attribution on PostgreSQL
  without audit triggers or application instrumentation) and an independent
  Django 5 + Django REST Framework + PostgreSQL validation fixture with its own
  authentication/persistence and manifest; CI stage F now runs its suite.
- Added `benchmarks.external_validation.run` for the four-application external
  validation benchmark (TP/FP/FN, precision/recall, requests, runtime, peak
  memory and replay success), with the Django fixture's database URL parsed
  through libpq `conninfo` so POSIX Unix-socket DSNs work, and process-tree
  peak-memory measurement (includes Windows venv launcher + interpreter).
- Extracted `Target` into `mizan.target` (public imports preserved) with a
  deterministic L2/L3 golden snapshot and CLI validation coverage; generated
  `docs/reports/PHASE2_EXTERNAL_VALIDATION_REPORT.md` and
  `docs/reports/PHASE2_EXTERNAL_BENCHMARK.md`/`.json`.

## 1.0.0 — 2026-12-18

First release delivering the frozen v1 scope (`MIZAN_V1_SCOPE.md`) plus the
quality-hardening extensions below. See `RELEASE_NOTES_1.0.0.md`.

### Control plane (`mizan.server`)
- Background scan worker executes queued scans end-to-end (learn → attack →
  findings + proof bundles) with a real lifecycle:
  `queued → running → completed | failed | cancelled`.
- `POST /scans/{id}/cancel` cancels a scan that has not started yet.
- Interrupted scans left `running` by a dead worker are failed on restart.
- `GET /metrics` reports scan counts, findings and average durations.
- `MIZAN_SCAN_TOKENS` supplies target tokens from the environment only; a scan
  without configured identities fails explicitly instead of reporting clean.
- Unique scan/finding IDs, explicit SQLite transactions, request-body and
  evidence size limits, `spec` URL validation, default-port handling and
  optional redirect-free specification fetching.
- Authentication lifecycle: token expiry (`MIZAN_SERVER_TOKEN_TTL`), admin
  token rotation/revocation (`/users/{id}/rotate`, `/users/{id}/revoke`),
  optional HS256 JWT bearer tokens (`MIZAN_SERVER_JWT_SECRET`) and per-user scan
  rate limiting (`MIZAN_SCAN_RATE_LIMIT`, `rate_limit_per_minute`).
- CLI options `--no-worker` and `--scan-budget`; worker is on by default when
  running `python -m mizan.server`.

### Proxy, recorder and twin
- Recording proxy: origin-form targets only, chunked request bodies,
  redirects passed through, environment proxies ignored and body size limits.
- WSGI recorder restores the request body and replays one-shot responses.
- Twin stops children after failed starts, isolates snapshots across reused
  workspaces, and worker pools clean up partially started workers.
- Parallel pool directories and explicitly supplied validation workspaces are
  no longer deleted.

### Engine and detection
- L5 race probes cover PUT/PATCH/DELETE in addition to POST for single-use
  operations; idempotent updates are not flagged. Guided search offers the same
  race variants.
- L6 global cardinality bounds count every row across principals; bounded
  inputs without a declared ownership column are inconclusive instead of clean.
- L4 protected fields can declare relationship grant tables
  (`authority.fields[].relationship`); live rows authorize matching actors and
  other actors remain findings.
- L7 logs and metrics provider support (PostgreSQL `l7_events` observer).
- Fixed: non-object L7 payloads, malformed OpenAPI documents, L4/L3 record
  selection, visible budget exhaustion in race probes, single-use matching on
  URL paths only, guided search depth and best-sequence selection.
- Learning samples `enum` values and merges path-level parameters.
- Postgres log parser cannot be spoofed through SQL literals.
- L1 eligible counts share the probe's principal guard.

### Replay, regression and reporting
- Generated regression tests escape untrusted bundle text, keep HTTP
  method/body for L5, keep query strings and use owner tokens for readback.
- Unsupported or malformed bundles are never reported as "fixed".
- `ProofBundle.verify` rewrites recorded URLs to the explicit target and uses a
  timeout.
- SARIF export skips malformed bundles without crashing.

### Tooling and documentation
- Historical phase/mission reports moved to `docs/reports/`.
- `pytest-cov` and `pytest-xdist` added to the dev extra with coverage config.
- New test suites: control-plane/proxy hardening, scan worker, server auth,
  race methods, L6 global bounds, L4 relationship grants and scan quality
  hardening.
- Packaging metadata declares the MIT license (SPDX) and ships `LICENSE`;
  `mizan.__version__` now matches the package version, and `py.typed` marks the
  package as typed for consumers.
