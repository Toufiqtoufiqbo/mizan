# Mīzān v1 — verified capability matrix

Statuses: `supported` (implemented and verified by vulnerable+secure tests),
`partial`, `unsupported`. `supported_not_exercised` describes a single scan.

| Law / category | Generic / SQLite | PostgreSQL | Evidence |
|---|---|---|---|
| L1 | supported | supported | trusted identity endpoint |
| L2 | supported | supported | confirmed ownership |
| L3 | supported | supported | confirmed attributed write |
| L4 (field-based) | supported | supported | trusted protected-field policy + persisted state (`tests/test_sqlite_l4.py`, `tests/test_pg_l4_l6.py`) |
| L4 (relationship grants) | supported | supported | declared grant table + live rows (`tests/test_l4_relationship.py`, `tests/test_pg_relationship_global.py`) |
| L5 (races) | supported | partial | POST plus PUT/PATCH/DELETE for single-use operations (`tests/test_race_methods.py`); deterministic barrier |
| L6 (collection bounds) | supported | supported | declared bound + persisted row counts (`tests/test_sqlite_l6.py`, `tests/test_pg_l4_l6.py`); declared global bounds across principals (`tests/test_l6_global.py` and `tests/test_pg_relationship_global.py`) |
| L6 (single-use) | supported | supported | declared single-use + persisted consumption |
| L7 cache | supported | supported | application-backed HTTP probe + application events (PostgreSQL fixture, and Redis fixture via `.[redis]`) |
| L7 queue | supported | supported | application-backed HTTP probe + application events (PostgreSQL fixture, and Redis fixture via `.[redis]`; queue visibility/read semantics) |
| L7 logs | unsupported | supported | application-backed HTTP probe + application events (PostgreSQL fixture: `tests/test_l7_application_backed.py`) |
| L7 metrics | unsupported | supported | application-backed HTTP probe + application events (PostgreSQL fixture: `tests/test_l7_application_backed.py`) |
| L7 background jobs | unsupported | unsupported | deferred from v1 |

Scope boundaries: L4 covers field-based mass assignment and explicitly
declared relationship grant tables, not arbitrary relationship graphs; L6
covers declared per-principal/global bounds and single-use capabilities, not
OpenAPI `maxItems` input bounds; L5 PostgreSQL remains partial.

## External validation coverage (Phase 2)

The validation harness (`mizan validate`, `mizan-validation.json`) has been
exercised end-to-end against an independently implemented Django REST
Framework application on a disposable PostgreSQL database
(`tests/fixtures/external_apps/django_store`), with its own Django user model
and opaque tokens, Django ORM and manifest-declared identities/roles:

- Externally verified inside the harness (exact classification, finding
  evidence, owner readback, replay): L2 and L3 on the Django/PostgreSQL fixture,
  and the same four variants on the Flask, FastAPI and Express fixtures
  (`docs/reports/PHASE2_EXTERNAL_BENCHMARK.md`).
- PostgreSQL write attribution in that fixture uses
  `PostgresSnapshotAttributor` (before/after table snapshots, no triggers or
  application hooks); the production audit-trigger provider remains
  `PostgresAttributor`.
- Not externally validated by that harness: L1 and L4–L7 variant scenarios.
  Those rows above rest on the repository integration tests listed in the
  Evidence column.
- The Django fixture is authored in this repository; it is not an independent
  adopter and does not close the "second user" roadmap item.

## Independent application evaluation (Phase 3 — VAmPI)

`benchmarks/external_validation/vampi/` evaluates pinned, unmodified
`erev0s/VAmPI` (MIT, commit `9d79f9dc3cdab2ed27028d52586bf2368cff3aa6`) via a
manifest-declared auth contract, learning exclusions, workdir, lowercase port
variable, SQLite path template, variant-value mapping and YAML OpenAPI support.
The pre-defined scoped L2/L3 ground-truth matrix (two cross-user reads and one
cross-user password write per variant) was independently verified over HTTP.

- Observed raw counts in Phase 3: TP=2, FP=0, FN=1, TN=3; replay 2/2.
- Phase 3.1 added generic natural-key row mapping, version-aware path/resource
  inference, conservative path-only write-target resolution, identity-row write
  ownership via declared identity metadata, credential redaction and
  database-diff replay. Updated VAmPI evaluation (same ground truth, generic
  `/me` identity declaration): TP=3, FP=0, FN=0, TN=3; replay 3/3; without the
  identity declaration the baseline retains the documented L3 FN and explicit
  unresolved ownership checks.
- Write-only effects require a supported evidence provider and baseline
  restore; identity-row write probing is conservative (observed cross-identity
  writing principals only, no inferred L2 profile ownership).
- L1 and L4-L7 are `NOT EVALUATED`; precision/recall are `NOT COMPUTED` from
  the incomplete/scoped matrix.
- This is independent application evaluation, not independent adopter
  validation (that remains `BLOCKED`). Details:
  `docs/reports/PHASE3_VAMPI_EVALUATION.md` and
  `docs/reports/PHASE3_INDEPENDENT_ADOPTION_REPORT.md`.

External validation therefore supports L2 and L3 (with the documented generic
probe boundary) across the controlled fixtures and VAmPI; it does not validate
L1/L4-L7 or claim statistical real-world detection rates.

L7 `supported` here means: a real HTTP operation executed by the fixture
application, evidence recorded by the application, and both authorized and
unauthorized consumers verified. It does **not** mean a mock/synthetic artifact
was accepted (none is). **RabbitMQ/Kafka, Redis logs/metrics and background
jobs are not supported.** Cache, queue, log and metric categories are verified
against real PostgreSQL fixture applications (log/metric HTTP operations in
`tests/test_l7_application_backed.py`); cache and queue additionally have a
real Redis fixture (`pip install .[redis]`, CI stage H); Redis support is not a
claim of RabbitMQ or other queues. Queue `supported` means queue *visibility /
read* confidentiality, not destructive consumption. Only the newest 512 Redis
stream events are observable; older events fail closed. See
`MIZAN_V1_SCOPE.md`, `V2_REAL_EVENT_SOURCE_REPORT.md`,
`POST_V1_TECHNICAL_DEBT.md`.
