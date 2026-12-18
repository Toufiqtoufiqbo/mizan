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
