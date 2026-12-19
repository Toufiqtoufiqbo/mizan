# Post-v1 tracked technical debt

## P1 — Intermittent PostgreSQL Twin lifecycle tests (resolved in the post-1.0.0 verification pass)

`tests/test_postgres_twin.py::test_session_that_disappears_during_preflight_allows_cleanup`
and `::test_valid_cleaned_intent_and_cleaned_record_are_idempotent` failed once
while the Phase VIII benchmark ran concurrently, passed in isolation and in a
clean sequential batch. Post-merge CI #291 initially failed an unrelated
adversarial-store case and succeeded on rerun; no safety check was weakened.
Impact: possible resource contention under parallel load; ownership and
destructive-drop safeguards were not changed. Reproduce with concurrent
benchmark + full suite; do not mask with retries. PR #15 also documented 6
transient failures in a PostgreSQL-heavy batch under load that passed on a
clean rerun (see `docs/reports/PR15_REDIS_SAFETY_REPORT.md` §11).

Status after the post-1.0.0 verification pass: **not reproduced.** Four repeated
runs of the two named tests overlapped with
`python -m benchmarks.postgres_engine.run` all passed (2 passed each run).
Test-only mitigations were applied: PostgreSQL test DSN `connect_timeout`
raised from 5s to 15s, a bounded 10s wait for closing backends in the test
`_drop_database` teardown helper, and wider thread-wait deadlines in the
vanishing-session test. Production `cleanup_run` and its bounded 5s drain are
unchanged; no retry rule, skip or `xfail` was added. Five consecutive green CI
runs on the mitigated tree (`4095fc0`, `8affee9`, `9fe7681`, `07dd859`,
`0afa17b`) had no recurrence, so the item is closed. Reopen if the flake
returns; the root cause was never reproduced and the fix is mitigation, not a
proven repair.

## P2 — L5 race heuristic scope

Concurrent probes cover POST (a one-shot-looking path or a body carrying a
state field) and PUT/PATCH/DELETE only when the operation path looks
single-use; idempotent updates are deliberately not flagged. The generic
engine implements this for both SQLite and PostgreSQL runs.

## P2 — L6 bounded inputs

Cardinality invariants declared in the relationship contract support both
`principal` and `global` scope (the global bound counts every row in the
table). OpenAPI `maxItems` semantics are still deferred.

## P1 — L7 fixture backend scope

L7 cache/queue detection is verified through real HTTP operations of
independent fixture applications whose storage is PostgreSQL or Redis
(`RedisCacheProvider` / `RedisQueueProvider`, `pip install .[redis]`, CI stage
H; PR #15). It is not a general RabbitMQ/Kafka integration; a production
application needs an equivalent trusted event source. Queue support means queue
*visibility / read* confidentiality, not destructive consumption. Only the
newest 512 Redis stream events are observable; older events fail closed. Redis
test cleanup is namespace-scoped (`SCAN MATCH <namespace>:*`); no database-wide
deletion command is used, and missing ownership metadata fails closed (403).

## P2 — L7 additional categories

`PostgresLogsProvider` and `PostgresMetricsProvider` observe application-owned
`log_write`/`log_read` and `metric_write`/`metric_read` events in the same
`l7_events` table as cache/queue. The L7 fixture application now serves real
HTTP log and metric operations (`/logs`, `/metrics`), and the providers are
reconstructible for replay (`provider_from_evidence`), verified in
`tests/test_l7_application_backed.py`. Background-job providers remain
deferred; Redis and RabbitMQ/Kafka are not claimed for logs/metrics.

## P2 — L4 relationship-based authority

Protected fields can declare a relationship grant table
(`authority.fields[].relationship = {table, resource_fk, principal_fk}`). The
table and columns are validated against the database schema, and live rows are
checked at probe time: a row matching the target resource and the actor
authorizes the write (`ALLOWED_BY_GRANT`); any other actor is still a finding.
Tenant membership is supported through the same declaration when the
membership table follows this shape.

## P2 — Distributed parallel scanning

Current parallel mode is replicated worker isolation, not partitioned scanning.

## P2 — External validation fixture scope

The Django REST Framework fixture (`tests/fixtures/external_apps/django_store`)
is independently implemented and uses PostgreSQL snapshot-diff attribution, but
it is still authored and maintained in this repository. It proves the harness
supports a genuinely different framework and database without application
instrumentation; it is not an external adopter and does not close the v0.4
"second user" item.

Phase 3 also evaluated an independently maintained open-source target, VAmPI
(MIT, pinned commit `9d79f9dc3cdab2ed27028d52586bf2368cff3aa6`), using only
generic manifest capabilities and a disposable copy/database. That establishes
independent application evaluation, not independent adopter validation (no
unaffiliated developer participated; the latter remains BLOCKED). Phase 3.1 (`docs/reports/PHASE3_1_VERIFICATION_REPORT.md`) added generic L3
natural-key mapping, version-aware path inference, conservative path-only
write-target resolution, declared-identity-row write ownership, credential
redaction and database-diff replay with a pre-probe Twin baseline. The updated
VAmPI evaluation (same target/ground truth; generic `/me` identity declaration
supplied) reports TP=3, FP=0, FN=0, TN=3, replay 3/3; without the identity
declaration the original password-update false negative remains documented and
unowned natural-key profile resources become explicit unresolved checks.
Known remaining limitations:

- The generic L3 probe requires a learned successful write target and an owned
  or declared identity-row resource. VAmPI's password endpoint is fixed only
  with the generic identity metadata declaration; no special-case engine code
  exists for VAmPI routes/tables.
- Identity-row write probing is conservative: only principals observed making a
  successful cross-identity write to that identity row are replayed, and public
  profile reads are not inferred as L2 ownership.
- Write-only effects (204/empty response) require a supported attributor and
  baseline restore for replay; without an evidence provider they fail closed.
- Resource-type inference skips conventional version segments such as `v1`;
  complex nested shapes may still map imperfectly, and L1/L4-L7 remain
  `NOT EVALUATED` for VAmPI.

`PostgresSnapshotAttributor` reads every allowlisted table before and after a
request. That is appropriate for validation fixtures and small/medium databases;
the production PostgreSQL path remains the audit-trigger `PostgresAttributor`,
which needs explicit application transaction context. The snapshot provider
does not install triggers and does not mutate the application schema.

## Resolved in the quality-hardening pass (v1.0.0)

The following defects were fixed with regression tests; they are listed here so
the debt file keeps an accurate history:

- Control plane: unique scan/finding IDs, explicit atomic SQLite transactions,
  request-body and evidence size limits, validation of the `spec` URL, token
  rotation on restart, default-port handling and safe bundle JSON errors.
- Recording proxy: origin-form targets only, chunked request bodies, no
  redirect following, environment proxies ignored and body size limits.
- WSGI recorder no longer exhausts the wrapped application's request or
  response streams.
- Twin: failed starts stop their child process; reused workspaces no longer
  restore stale snapshots; partially started worker pools are cleaned up.
- Engine/search: non-object L7 payloads, malformed OpenAPI documents, L4/L3
  record selection, cardinality scope precedence, visible budget exhaustion in
  race probes, single-use matching against the URL path only, and depth-limited
  guided search with correct best-sequence selection.
- Learning samples `enum` values and merges path-level OpenAPI parameters.
- Postgres log parser only reads the application name from the log prefix
  (SQL literals can no longer spoof a principal).
- Identity decoding tolerates deeply nested JSON; normalized token names fail
  closed on collisions; nested resources take the nearest collection name;
  composite/partial unique indexes are not treated as row identities.
- Regression generation escapes untrusted bundle text, keeps HTTP method/body
  for L5, keeps query strings, marks unverifiable L3/L7 attacks unsupported,
  and the CLI no longer reports unsupported or malformed bundles as fixed.
- `ProofBundle.verify` rewrites URLs to an explicit target; SARIF export skips
  malformed bundles without crashing; explicit validation workspaces and
  parallel pool directories are no longer leaked.
- Control plane authentication: seeded tokens can expire, admins can rotate or
  revoke tokens, HS256 signed JWTs are optional, and scan submissions are rate
  limited per user.
- L1 eligible counts and the probe share one principal guard; L4 relationship
  grants and L7 logs/metrics providers are implemented as described above.
