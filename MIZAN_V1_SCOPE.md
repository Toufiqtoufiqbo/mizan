# Mizan v1 — product scope (v1.0.0)

Baseline: merged `main`. The frozen v1 scope was unchanged by PR #14
(`8aef41886d442b3361df91be5b79fdaa5553d240`, PR #14 merge) and by PR #15
Redis L7 verification (merge `665b5e8caea4c41fce83846a97a24d1dae3dcd70`).
The v1.0.0 quality-hardening release completes that scope and adds the
extensions listed below; no previously declared capability was removed or
weakened. CI must succeed on merged main; a known transient PostgreSQL flake
under load is tracked in `POST_V1_TECHNICAL_DEBT.md`, not hidden or retried
away.

## In scope

| Law | v1 capability |
|---|---|
| L1 | Authentication coherence |
| L2 | Read authorization / BOLA |
| L3 | Write authorization |
| L4 | Field-based authority creation / mass assignment, on both backends |
| L5 | Atomicity / TOCTOU on supported methods (POST) |
| L6 | Per-principal collection bounds and single-use capabilities, on both backends |
| L7 | Cache and queue path confidentiality via real application HTTP operations (real PostgreSQL and real Redis backends; cache and queue only) |

Providers and backends must report capability per category, not as a single
umbrella claim.

## Extensions shipped in 1.0.0 beyond the frozen baseline

- **L4 relationship grants**: a protected field may declare a relationship grant
  table (`authority.fields[].relationship = {table, resource_fk,
  principal_fk}`); live rows authorize the matching actor. Validated against the
  database schema; integration-tested on SQLite and PostgreSQL
  (`tests/test_l4_relationship.py`, `tests/test_pg_relationship_global.py`).
- **L5 race methods**: PUT/PATCH/DELETE are also probed for operations that look
  single-use; idempotent updates are not flagged. PostgreSQL L5 remains
  `partial` as before.
- **L6 global bounds**: contract-declared bounds with `scope: global` count
  rows across every principal. Integration-tested on SQLite and PostgreSQL
  (`tests/test_l6_global.py`, `tests/test_pg_relationship_global.py`).
- **L7 logs / metrics**: PostgreSQL application-event providers
  (`PostgresLogsProvider`, `PostgresMetricsProvider`) observe `log_*` and
  `metric_*` operations in the `l7_events` stream, verified through real
  fixture-application HTTP operations (`/logs`, `/metrics`) in
  `tests/test_l7_application_backed.py`. Background jobs remain unsupported.

## Deferred (not advertised in v1)

- Background-job confidentiality analysis.
- RabbitMQ/Kafka or other event sources beyond the PostgreSQL `l7_events`
  stream and Redis streams.
- Full relationship-graph authority analysis beyond explicitly declared grant
  tables.
- OpenAPI `maxItems` input bounds and remaining bounded-counter cases.
- Arbitrary application-specific security inference.
- Distributed high-performance parallel scanning (V1 parallel mode is
  replicated isolated workers, not partitioned scanning).
- A second external user, PR/Jira triage integrations, web UI and Docker image.

## Safety invariants

Never weaken: database ownership/cluster/OID checks, durable deletion intents,
session verification, bounded waits, fail-closed cleanup, disposable namespaces,
and proof integrity. Missing evidence is never a confirmed finding.
