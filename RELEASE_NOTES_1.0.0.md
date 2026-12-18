# Mizan 1.0.0 — release notes

Released 2026-12-18.

Mizan 1.0.0 is the first release that delivers the frozen v1 product scope in
`MIZAN_V1_SCOPE.md`: law-driven API authorization testing (L1-L7) with
replayable proof bundles, a real control plane and two database backends
(SQLite and PostgreSQL).

## Highlights

### Control plane (`mizan.server`)
- Background scan worker executes queued scans end-to-end (learn, attack,
  findings and proof bundles) with a real lifecycle:
  `queued -> running -> completed | failed | cancelled`.
- `POST /scans/{id}/cancel` cancels a scan that has not started; interrupted
  scans left `running` by a dead worker are failed on restart.
- `GET /metrics` reports scan counts, findings and average durations.
- `MIZAN_SCAN_TOKENS` supplies target tokens from the environment only; a scan
  without configured identities fails explicitly instead of reporting clean.
- Authentication lifecycle: token expiry (`MIZAN_SERVER_TOKEN_TTL`), admin
  token rotation/revocation (`/users/{id}/rotate`, `/users/{id}/revoke`),
  optional HS256 JWT bearer tokens (`MIZAN_SERVER_JWT_SECRET`) and per-user scan
  rate limiting (`MIZAN_SCAN_RATE_LIMIT`).

### Detection
- **L4 relationship authority**: protected fields can declare a relationship
  grant table (`authority.fields[].relationship`); live rows authorize the
  matching actor and other actors remain findings.
- **L5 race methods**: PUT/PATCH/DELETE are probed for single-use operations
  (idempotent updates are not flagged).
- **L6 global bounds**: contract-declared global bounds count rows across every
  principal; bounded inputs without a declared ownership column are
  inconclusive instead of clean.
- **L7 logs & metrics providers**: PostgreSQL application-event providers
  (`PostgresLogsProvider`, `PostgresMetricsProvider`) observe `log_*` and
  `metric_*` operations in the `l7_events` stream (provider-level support).
- L1 eligible counts share the probe's principal guard; learning samples
  `enum` values and merges path-level parameters; the PostgreSQL log parser
  cannot be spoofed through SQL literals.

### Hardening
- Recording proxy: origin-form targets only, chunked request bodies, redirects
  passed through instead of followed, environment proxies ignored, body size
  limits.
- WSGI recorder preserves the wrapped application's request/response streams.
- Twin: failed starts stop their child process; reused workspaces no longer
  restore stale snapshots; partially started worker pools are cleaned up.
- Generated regression tests escape untrusted bundle text, keep HTTP
  method/body for L5, keep query strings and use owner tokens for readback.
- Unsupported or malformed bundles are never reported as "fixed"; `ProofBundle`
  replay rewrites recorded URLs to the explicit target and uses a timeout.
- SARIF export skips malformed bundles without crashing.

### Packaging and tooling
- Version metadata is consistent (`mizan.__version__`, package metadata and
  control-plane version all report `1.0.0`).
- Package ships `py.typed` and declares the MIT license with SPDX metadata and
  `LICENSE` in distributions.
- Historical reports moved to `docs/reports/`.
- `pytest-cov`, `pytest-xdist` and `mypy` added to the dev extra; CI enforces
  mypy on the core identity/token modules and a coverage floor.
- Test suite collects 931 tests; the fast non-integration selection is
  805 tests (126 deselected by the real PostgreSQL/Redis integration markers,
  which run in CI).

## Verified scope

| Law | Generic / SQLite | PostgreSQL | Notes |
|---|---|---|---|
| L1 | supported | supported | trusted identity endpoint |
| L2 | supported | supported | confirmed ownership evidence |
| L3 | supported | supported | confirmed attributed write |
| L4 field-based | supported | supported | declared protected-field policy |
| L4 relationship grants | supported | partial | SQLite integration-tested; PostgreSQL shares the engine path (no dedicated PG integration test yet) |
| L5 races | supported | partial | POST plus PUT/PATCH/DELETE for single-use operations |
| L6 bounds + single-use | supported | supported | per-principal, global and single-use invariants verified from state; PostgreSQL global bounds use the shared engine path |
| L7 cache | supported | supported | PostgreSQL fixture and Redis fixture (`.[redis]`) |
| L7 queue | supported | supported | PostgreSQL and Redis fixture; visibility/read semantics only |
| L7 logs / metrics | unsupported | partial | PostgreSQL provider-level support in `l7_events`; no dedicated fixture application yet |
| L7 background jobs | unsupported | unsupported | deferred |

The current capability matrix is `MIZAN_V1_CAPABILITY_MATRIX.md`. Details and
known debt are tracked in `POST_V1_TECHNICAL_DEBT.md`.

## Verification

The full CI suite (ten mandatory stages, including real PostgreSQL and Redis
services, benchmarks, self-scan, independent Flask application and the
cross-framework gate) must pass on the release commit; see the GitHub Actions
run for this tag. Local pre-release checks on the release branch: `ruff check`,
`ruff format --check` and `mypy` clean, packaging tests green, and the targeted
unit suites green. The full unit suite and the real PostgreSQL/Redis
integration suites run in CI on the release pull request.

## Not claimed in 1.0.0

- Background-job confidentiality analysis or a dedicated logs/metrics fixture
  application.
- RabbitMQ/Kafka or other event sources beyond the PostgreSQL `l7_events`
  stream and Redis streams.
- Full relationship-graph authority analysis beyond explicitly declared grant
  tables.
- OpenAPI `maxItems` input bounds and remaining bounded-counter cases.
- Distributed/partitioned scanning: V1 parallel mode is replicated isolated
  workers.
- A second external user, PR/Jira triage integrations, web UI or Docker image
  (post-v1 product work).
- New external validation beyond the historical 0.2.2 record in
  `reports/MIZAN_0.2.2_EXTERNAL_VALIDATION.md`.

## Known issues

- Intermittent PostgreSQL Twin lifecycle tests under concurrent load are
  tracked as P1 in `POST_V1_TECHNICAL_DEBT.md` (ownership and destructive-drop
  safeguards are unchanged; failures are never hidden by retries).
- L7 logs/metrics support is PostgreSQL provider-level only; the generic/SQLite
  backend reports it unsupported.
- L4 relationship grants and L6 global bounds are integration-tested on SQLite;
  PostgreSQL uses the same engine/attributor path but has no dedicated
  integration test for these two extensions yet.

## Installation

```bash
python -m pip install mizan==1.0.0
# optional extras
python -m pip install 'mizan[postgres]'
python -m pip install 'mizan[redis]'
python -m pip install 'mizan[server]'
```

Requires Python 3.11 or newer.

```bash
mizan laws
mizan demo --out mizan-proofs
mizan replay mizan-proofs --target http://127.0.0.1:8000
python -m mizan.server --port 8000   # with [server]
```
