# Phase 1 verification report (post-1.0.0)

Date: 2026-12-18

Goal: before adding larger v2 capabilities, close the verification gaps behind
the v1.0.0 claims, stabilize the integration suite, and start reducing the
engine monolith without changing behaviour.

## Delivered

| PR | Change | Evidence |
|---|---|---|
| #18 | Real PostgreSQL tests for L4 relationship grants and L6 global bounds (`tests/test_pg_relationship_global.py`) | 6 passed locally on real PostgreSQL; matrix/README/scope now mark both supported |
| #18 | CI wiring for `tests/test_pg_l4_l6.py` plus the new file in Stage B2 with a no-skip gate | That file was previously collected but never executed by any CI stage |
| #18 | L7 logs/metrics made application-backed: fixture `/logs` and `/metrics` HTTP operations, `provider_from_evidence` reconstructs both providers | `tests/test_l7_application_backed.py` covers cache/queue/logs/metrics (37 passed with `test_confidentiality.py`) |
| #18 | P1 integration-test stability mitigations (test-only): connect timeout 5s→15s, bounded 10s teardown wait, wider thread deadlines | 4 repeated overlapping runs passed; production `cleanup_run` unchanged; no retries/xfail |
| #19 | Extracted engine pure helpers to `mizan.engine_helpers` with re-exports and direct tests | 77 targeted tests passed; no behaviour change |
| #20 | Unit tests for PostgreSQL Twin pure safety helpers (DSN parsing/redaction, generated names, cancellation token, passfile) | 11 passed |

## CI

All ten mandatory stages passed on each PR and on `main` after merge. Five
consecutive green runs on the mitigated tree (`4095fc0`, `8affee9`, `9fe7681`,
`07dd859`, `0afa17b`) showed no recurrence of the P1 PostgreSQL Twin tests,
closing that tracked item per its exit criterion. The root cause was not
reproduced; the closure is based on the recorded mitigation and green runs.

## Capability claims changed

- L4 relationship grants: PostgreSQL moved from `partial` to `supported`.
- L6 global bounds: PostgreSQL evidence now includes direct integration tests.
- L7 logs/metrics: moved from `partial` (provider-level only) to `supported`
  on PostgreSQL via real fixture-application HTTP operations; replay
  reconstructs both providers. Generic/SQLite remains `unsupported`.

## Remaining (next phase)

- Real external-user validation on applications outside this repository
  (v0.4 "second user"); existing Flask/FastAPI/Express fixtures run in CI
  stages F/G but are not a substitute for an external user.
- Deeper coverage of `cli.py` and integration-only `postgres_twin.py` paths
  (the pure helper paths are now directly tested).
- Further incremental split of `engine.py` beyond the extracted pure helpers,
  with golden checks before each step.
- `POST_V1_TECHNICAL_DEBT.md` P2 items (`maxItems`, L5 heuristic scope,
  distributed scanning, background jobs) remain as documented.
