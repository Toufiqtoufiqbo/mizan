# Mizan

> **لا نبحث عن ثغرات… نكسر قوانين تطبيقك.**

Mizan is a law-driven API security tool. It learns the security laws of an
application from the application's own normal behaviour, then tries to break
them, and reports only what it can prove.

It is built **on top of [Schemathesis](https://github.com/schemathesis/schemathesis)**
(MIT): Schemathesis already explores APIs with Hypothesis, performs stateful
testing, and covers the *read* side of object-level authorization. Mizan adds
the part that is still missing in the ecosystem:

| Layer | What Mizan adds |
|---|---|
| **Write side** (L3) | Attributes every database write to the principal that caused it and checks it against the row's owner - cross-identity writes (IDOR on write) are invisible to HTTP-level scanners |
| **Authority** (L4) | Detects mass assignment: a client that may set `role`, `tenant_id`, `owner_id`, `permissions`, ... |
| **Concurrency** (L5, L6) | Releases two identical requests through a barrier and proves a check-then-act race |
| **Proof** | Every finding ships as a replayable bundle: the exact requests, the evidence, the matrix diff, an optional patch and a regression test |
| **Algebra** | Observed access matrix vs. permitted access matrix; the residual and its norm show how far each identity strayed |

## Install

Prerequisite: Python 3.11 or newer. Only scan applications you own or are
authorised to test.

Choose the install for what you run — the extras are independent, and
installing one does not install another backend:

| Use | Install |
|---|---|
| CLI (`demo`, `learn`, `attack`, `replay`, generic/SQLite `twin`) | `pip install -e .` or `pip install .` |
| PostgreSQL support | `pip install -e '.[postgres]'` or `pip install '.[postgres]'` |
| Redis L7 evidence | `pip install -e '.[redis]'` or `pip install '.[redis]'` |
| Control plane (`mizan.server`) and `mizan self-scan` | `pip install -e '.[server]'` or `pip install '.[server]'` |
| Development / full test suite | `pip install -e '.[dev]'` |

The base installation pulls in no database driver and no web server. It
declares `PyYAML` so OpenAPI JSON and YAML documents can both be read. A
clean non-editable install from a built wheel or sdist is verified in
`docs/reports/PHASE3_CLEAN_INSTALL_REPORT.md`; adopter documentation starts at
`docs/adoption/QUICKSTART.md`.
PostgreSQL support is an optional extra:

```bash
pip install -e '.[postgres]'
```

Missing driver produces an actionable error naming that command rather than a
bare `ImportError`.

Redis support is a separate optional extra; PostgreSQL and Redis do not imply
each other:

```bash
pip install -e '.[redis]'
```

The Redis L7 fixture uses a real Redis server reachable through
`MIZAN_TEST_REDIS_DSN` (or a local `MIZAN_REDIS_SERVER` binary for fixture
tests). Its keys live under a per-test-session namespace
(`MIZAN_REDIS_NAMESPACE`), and cleanup deletes only that namespace. See
`V2_REAL_EVENT_SOURCE_REPORT.md` for the verified scope and limitations.

The control plane is a separate optional extra. There is no default
credential, and its built-in tokens are a development mechanism, not a
production identity provider:

```bash
pip install -e '.[server]'
MIZAN_SERVER_USERS='alice=change-me' \
MIZAN_SCAN_TOKENS='{"alice":"<target-alice-token>","bob":"<target-bob-token>"}' \
python -m mizan.server --port 8000
```

The server runs a background scan worker by default (`--no-worker` or
`MIZAN_SERVER_WORKER=0` disables it). `POST /scans` queues a scan of `target`
(a base URL, or the OpenAPI document URL itself); the worker fetches the
document, learns normal traffic through the recording proxy, attacks the
learned laws, stores the findings and writes the proof bundles under
`bundle_root/<scan_id>/`. `MIZAN_SCAN_TOKENS` holds the target application's
bearer tokens and is read from the environment only - it is never stored in
the control-plane database. Without configured identities a scan fails with an
explicit error instead of reporting an empty result. Scan status moves through
`queued`, `running` and `completed`, `failed` or `cancelled`;
`POST /scans/{id}/cancel` cancels a scan that has not started yet. When
embedding the app, pass `create_app(..., worker=True, scan_tokens=...)`.

Scan targets are restricted by `MIZAN_ALLOWED_TARGETS` (loopback by default)
and optionally `MIZAN_ALLOWED_TARGET_PORTS`; widen those lists only
deliberately, for targets you own.

Authentication options for the control plane:

| Setting | Purpose |
|---|---|
| `MIZAN_SERVER_USERS` | Seed users, e.g. `alice=secret,root=secret:admin` |
| `MIZAN_SERVER_TOKEN_TTL` | Lifetime in seconds for seeded/rotated tokens (`0` = no expiry) |
| `MIZAN_SERVER_JWT_SECRET` | Optional HS256 secret for externally issued bearer JWTs (`exp`/`nbf` checked) |
| `MIZAN_SCAN_RATE_LIMIT` | Per-user scan submissions per minute for `mizan.server` (default `60`, `0` disables) |

Admins can rotate or revoke a user's token:
`POST /users/{id}/rotate` (returns the new token once) and
`POST /users/{id}/revoke`. Only token hashes are stored in the database.

If an optional feature stops with its install command in the error — for
example `pip install 'mizan[server]'` or the PostgreSQL `'.[postgres]'`
message — install that extra; the base install omits it on purpose.

## v1 quickstart

```bash
pip install -e '.[dev]'
python -m pytest -q                      # full suite (PostgreSQL via pgserver)
python -m pytest -q -n auto -m "not postgres_integration and not redis_integration"  # fast unit suite
mizan demo --out mizan-proofs            # learn, attack, write proof bundles
mizan replay mizan-proofs --target http://127.0.0.1:8000
mizan regress mizan-proofs/L4-... --out tests/
```

The fast unit suite with coverage (`pytest --cov=mizan --cov-report=term-missing`)
currently measures above 60% on the non-integration tests; CI enforces that
floor, and `mypy` checks `core.py`, `identity.py` and `tokens.py`.

PostgreSQL example: `mizan twin --backend postgres --allow-disposable --schema
pgstore --spec openapi.json --relationship-contract contract.json --token
alice=... --workdir run --out proofs`. L7 providers use a disposable PostgreSQL
namespace; set `MIZAN_L7_DSN` to replay or regenerate an L7 finding. See
`MIZAN_V1_SCOPE.md` for the frozen scope and deferred capabilities.

## Try it in 30 seconds

```bash
mizan demo
```

This starts the bundled deliberately vulnerable API, produces normal traffic
against it, learns its laws, attacks them and writes a proof bundle per
finding:

```
Learned 3 resources, 6 rules from 7 traffic records and 3 writes

Found 7 proven violation(s):
  [high    ] L5 The same state transition was applied twice
  [high    ] L2 bob read an object owned by alice
  [high    ] L2 alice read an object owned by bob
  [high    ] L3 bob wrote into an object owned by alice
  [high    ] L3 alice wrote into an object owned by bob
  [critical] L4 alice created authority by writing `role`
  [critical] L4 bob created authority by writing `role`

Access matrix: 8 observed cells, 4 outside the permitted space,
residual norm {'bob': 1.41, 'alice': 1.41}
```

## The twin - a private copy of your app, without Docker

The usual way to test an application safely is a container. Mizan does not need
one. It needs a process, a temporary directory and a copy of the data:

```bash
mizan twin \
  --command "python -m myapp --port {port}" \
  --data data/app.db \
  --spec openapi.json \
  --token alice=eyJhbGciOi... \
  --token bob=eyJhbGciOi... \
  --out mizan-proofs
```

What happens:

| Step | Who does it |
|---|---|
| the application starts on a free port | `mizan.twin.Twin` |
| the pristine state is snapshotted | `mizan.twin` (a copy of the data files) |
| every request is recorded | `mizan.proxy.RecordingProxy` - the app is **not** modified |
| the writes are attributed | `mizan.attribution.SqliteAttributor` - the database diff is the ledger |
| the laws are learned | `mizan.engine.Mizan.learn()` |
| the laws are attacked | every probe restores the state first, so the findings do not depend on the order of the probes |
| the findings are written | one proof bundle per finding, with a regression test |

The result on the bundled vulnerable application, with **no change to the
application at all**:

```
application started on http://127.0.0.1:56543
recorded 19 requests
learned 4 resources and 3 rules

Found 11 proven violation(s):
  [high    ] L5 The same state transition was applied twice
  [high    ] L2 bob read an object owned by alice
  [high    ] L2 alice read an object owned by bob
  [high    ] L3 bob wrote into an object owned by alice
  [high    ] L3 alice wrote into an object owned by bob
  [critical] L4 alice created authority by writing `role`
```

Two things make this possible without touching the application:

* the **recording proxy** - traffic is observed from the outside;
* the **data-level attribution** - the difference between two snapshots of the
  database is the write, attributed to the identity that made the request.

### Attacking in parallel

`--workers N` starts N isolated copies of the application, each with its own
copy of the data and its own port, and splits the probes between them:

```bash
mizan twin ... --workers 4
# attacked with 4 isolated copies: L5, L2, L4, L1, L3, T
```

The result is the same as a serial run - the copies are isolated, so a probe
cannot hide a finding from another one.

### The CI gate

Every proof bundle carries the attack that found it. `mizan replay` replays
them all against a target and fails when an attack still works:

```bash
mizan replay mizan-proofs --target https://staging.example.com
#   ✗ L4 alice created authority by writing `role` - STILL REPRODUCIBLE
#   ✓ L2 bob read an object owned by alice - fixed
```

That is the gate for a pull request: a fixed vulnerability cannot come back.

> A race (L5/L6) needs a fresh instance to reproduce - the first replay consumes
> the resource. Run the gate against a twin (`mizan twin --keep`) or a fresh
> staging deployment, not against a long-lived environment.

## Two ways to attack

| | fixed probes | guided search |
|---|---|---|
| what it does | runs the hypotheses a human wrote down | searches for the request that breaks a law |
| how | one probe per law, over every candidate | UCT over executed actions, a bandit over the templates, and a prior taken from the learned policy |
| on AuthzBugs-50 | 10/10 breaches, 49.4 requests per app | **10/10 breaches, 20.6 requests per app** |
| finds a race | yes | yes (two identical requests at the same time, on the caller's own resource) |
| chains requests | no | yes - identifiers found in a response are offered back to the templates |

```bash
mizan compare --size 10
# | mode | average requests | breaches found |
# | probes | 49.4 | 10 |
# | guided | 20.6 | 10 |
```

The search is not a replacement for the probes: the probes are predictable, the
search explores. Run both - `mizan twin --guided` runs the search, and the
probes are one command away.

## Independent validation

Mīzān is tested against an application that knows nothing about it:
`tests/fixtures/external_apps/flask_store/` - a standalone Flask application
with its own authentication, its own database and its own OpenAPI document.

```bash
mizan validate tests/fixtures/external_apps/flask_store
```

The fixture has four variants, and each one changes exactly one thing - the
listing of orders stays scoped to the caller in every variant:

| Variant | The read check | The write check | Result |
|---|---|---|---|
| clean | on | on | **0 findings** |
| `read` | **off** | on | **1 finding** - `L2` (cross-user read) only |
| `write` | on | **off** | **1 finding** - `L3` (cross-user write) only |
| `both` | **off** | **off** | **2 findings** - `L2` and `L3` |

Every finding names the principal, the method, the endpoint, the resource, the
owner and the reproduction - and the reproduction is the request that was
actually sent, verified by replaying it. The gate is a CI stage, and it fails
when the suite is skipped or when a variant reports a law it should not.

The same harness also runs independently implemented fixtures in FastAPI,
Express and Django REST Framework on a disposable PostgreSQL database. A
fixture can declare everything through `mizan-validation.json` (launch command,
OpenAPI source, expected variants, explicit identities and their roles, and
the database backend) without changing the validation code. Malformed or
unreadable manifests are setup errors; they never silently fall back to the
default variant matrix. A manifest can also declare an authentication contract (login path,
method/body fields, token field, header name/scheme), learning exclusions,
workdir, port environment variable, variant-value mapping and a contained
SQLite database path; YAML OpenAPI documents are supported. Adoption docs are
in `docs/adoption/`.

The current external validation records are
`docs/reports/PHASE2_EXTERNAL_VALIDATION_REPORT.md` (Phase 2 benchmark) and
`docs/reports/PHASE3_INDEPENDENT_ADOPTION_REPORT.md` (Phase 3 clean install,
independent VAmPI application evaluation and adoption verdict). Phase 3 ran
Mizan against pinned, unmodified VAmPI (MIT) using a disposable copy/database:
scoped L2/L3 matrix raw counts were TP=2, FP=0, FN=1, TN=3; replay 2/2.
Phase 3.1 fixed the generic L3 path/natural-key/204 gap: with a generic
declared identity contract the updated VAmPI evaluation reports TP=3, FP=0,
FN=0, TN=3 and replay 3/3; without that metadata the original false negative
remains documented. See `docs/reports/PHASE3_1_VERIFICATION_REPORT.md`.
Unsupported laws are `NOT EVALUATED`. Independent adopter validation (an
unaffiliated developer using Mizan) remains `BLOCKED`.

Testing somebody else's application is what exposed six real defects in the
engine - among them a false positive on every successful request, and a blind
spot against applications that do not use JWTs. The historical validation
record is `reports/MIZAN_0.2.2_EXTERNAL_VALIDATION.md`; the current release
record is `RELEASE_NOTES_1.0.0.md`.

---

## SARIF

Findings can be written as SARIF 2.1.0, the format code-scanning tools read:

```bash
mizan export-sarif mizan-proofs --out findings.sarif
```

Every law has a stable rule identifier (`MIZAN-L2`), the evidence travels as
properties, and no source location is invented - Mīzān does not know where in
your code the flaw is, and it does not pretend to.

---

## Mīzān scans itself

Mīzān has a small control plane of its own (`mizan.server`): it starts scans,
lists findings and hands out proof bundles. That API is Mīzān's **first user**.

```bash
mizan self-scan
# clean:
#   findings: 0
#   law types: []
#   requests: 6
# weakened:
#   findings: 2
#   law types: ['L2']
#   requests: 6
# self-scan OK: the real API is clean, the weakened one is not
```

The scan runs twice: against the real API, which must produce nothing, and
against a deliberately weakened twin, which must produce something. Without the
second half, "no findings" would mean nothing.

**Using ourselves found four real defects in the engine** - the kind that only
a real application exposes:

| What the self-scan exposed | Consequence |
|---|---|
| the learning phase ignored the examples in a specification | it sent invalid requests and got `400`s |
| a listing response taught the engine nothing | list endpoints were invisible |
| the learning phase read back objects with the wrong identity | ownership was never learned, so no probe fired |
| **a `200` with an empty list was reported as a disclosure** | **a false positive on every successful request** |

The last one is the reason to dogfood: it would have hit every user of the
tool, and no synthetic test had caught it.

---

## The laws

| ID | Law | Severity | Breaks |
|---|---|---|---|
| L1 | Authentication coherence | critical | the server acts as a different identity than the token claims |
| L2 | Read authorization (read-taint) | high | IDOR / BOLA on reads |
| L3 | Write authorization (write-taint) | high | IDOR on writes, writes to somebody else's row |
| L4 | No authority creation | critical | mass assignment of `role`, `tenant_id`, `owner_id`, `permissions` |
| L5 | Atomicity (TOCTOU) | high | check-then-act without an atomic guard |
| L6 | Cardinality and bounds | medium | single-use resources consumed twice |
| L7 | Path confidentiality | medium | data leaving the system outside the caller's authority |

## AuthzBugs-50 - the benchmark

Nobody publishes a measurement for this class of bugs, so Mizan ships its own.
**AuthzBugs-50** is 50 applications with exactly one labelled vulnerability each
(10 per law), plus a *patched twin* of every application.

```bash
mizan benchmark --size 50 --controls 5 --out authzbugs-report
```

| metric | value |
|---|---|
| detection rate | **100%** (50/50) |
| false positives on patched twins | **0** / 55 apps |
| unexpected findings on buggy apps | 0 |
| regression tests valid | **100%** (290 attacks reproduce before the fix, 290 are blocked after it) |

The third metric is the one that matters for trust: an attack that reproduces on
the vulnerable application and is rejected by the patched one proves that both
the finding *and* the fix are real.

## Proof bundles and regression tests

Every finding is a directory:

```
mizan-proofs/L4-alice-created-authority-by-writing-role/
    replay.json        # the exact requests, in order
    violation.md       # which law broke, and why
    evidence.json      # machine-readable evidence
    matrix.json        # observed vs permitted access matrix
    patch.diff         # the shape of the fix (a template, adapted to your code)
    regression.test    # a pytest that fails today and passes after the fix
```

The regression test is standard pytest and talks to the target through the
environment, so it drops into any CI:

```bash
mizan regress mizan-proofs/L4-alice-created-authority-by-writing-role --out tests/

MIZAN_TARGET=https://staging.example.com \
MIZAN_TOKEN_ALICE=... \
pytest tests/test_mizan_l4.py
```

## Workflow

```bash
# 1. Learn the laws from normal traffic and a ledger of attributed writes
mizan learn --traffic traffic.jsonl --ledger ledger.jsonl --out mizan-policy.json

# 2. Attack them
mizan attack --target http://127.0.0.1:8000 \
             --traffic traffic.jsonl --ledger ledger.jsonl \
             --spec openapi.json --out mizan-proofs

# 3. Replay any finding against a live target
mizan verify mizan-proofs/L3-bob-wrote-into-an-object-owned-by-alice
```

## Where the ledger comes from

The write ledger is the one input Mizan cannot invent. There are three ways to
get one, and none of them requires a container:

**1. The data itself (no cooperation needed).** `mizan.attribution.SqliteAttributor`
compares two snapshots of the database around a request; the difference is the
write, attributed to the identity that made it. This is what the twin uses.

**2. Postgres.** `mizan.postgres_audit.PostgresAuditor` installs an audit table
and a trigger on every table of the schemas you point it at. The primary
transaction-local principal mechanism is `mizan.principal`:

```sql
SELECT set_config('mizan.principal', current_user_id, true);
```

`SET LOCAL`/`set_config(..., true)` is transaction-scoped, so a pooled
connection cannot carry one user's identity into another user's work.

Legacy deployments may still expose the acting principal through
`application_name`:

```sql
SET LOCAL application_name = 'mizan:' || current_user_id;
```

That form is accepted only for backwards compatibility. `application_name` is
connection metadata, **not trusted authentication evidence**: any client that
can set it can claim any identity. It is never treated as proof of who made a
write.

The auditor needs to own the tables it instruments (creating a trigger requires
it), and it keeps both the row before and after the change, so the changed
columns are computed exactly instead of guessed.

Primary keys are read from the catalog: `id`, UUID, text and composite keys all
work. A table without a primary key is recorded but reported as unidentified -
it is never given a made-up identity, and its writes are never reported as
breaches.

```python
import psycopg

from mizan.postgres_audit import PostgresAuditor

with psycopg.connect("postgresql://localhost/app") as connection:
    auditor = PostgresAuditor(connection, schemas=("public",))
    auditor.install()
    ...
    auditor.refresh()  # after a migration
    events = auditor.read()
```

.. warning::

    ``application_name`` is metadata, not authentication. Anyone who can run
    SQL on that connection can claim any identity. The attribution is only as
    trustworthy as the application's ability to control its own database
    connections - which is the assumption an audit of *your own* application
    rests on. A write whose author cannot be established is recorded with the
    principal ``unknown`` and is **never** reported as a confirmed breach.

.. note::

    Mass assignment cannot be proven from the database alone: the database
    cannot tell whether a field was sent by the client or set by the server.
    Use an application ledger (`source_fields`) for that check - Mizan does.

**3. The application itself.** A ledger is a JSONL file of attributed writes:

```json
{"ts": 1794311241.68, "request_id": "req-8", "principal": "alice",
 "method": "PUT", "path": "/orders/o1", "table": "orders", "row_id": "o1",
 "columns": {"status": "paid"}, "source_fields": ["status"], "row_owner": "alice"}
```

* **Postgres logs** - set `log_statement = 'all'` and tag connections with
  `SET application_name = 'mizan:<principal>'`. `mizan.taint.PostgresLogParser`
  turns the log into ledger events.
* **An ORM hook / middleware** - write one line per transaction.
* **The demo app** - `mizan.demo.app.DemoApp` shows the smallest possible
  implementation.

## Recording the traffic

`mizan.recorder.Recorder` is a WSGI middleware that writes the traffic log:

```python
from mizan.recorder import Recorder

application = Recorder(app, "traffic.jsonl")
```

For applications you cannot wrap, use the recording proxy instead - it needs no
cooperation from the application at all:

```python
from mizan.proxy import RecordingProxy

proxy = RecordingProxy("http://127.0.0.1:8000", "traffic.jsonl")
proxy.start()
```

### Who is the caller?

Mīzān attributes a request to an identity only when it can point at the source
of that identity. There are exactly three sources:

1. **A configured token mapping.** Opaque tokens carry no readable identity, so
   the operator says who owns what - in a JSON file that holds only
   *environment-variable names*, never token values:

   ```json
   {"version": 1, "principals": {"alice": {"token_env": "MIZAN_TOKEN_ALICE"}}}
   ```

   ```bash
   export MIZAN_TOKEN_ALICE=...        # the token itself never touches a file
   mizan twin --identity-map identity-map.json --command "python app.py --port {port}"
   ```

2. **A readable JWT subject.** The `sub` claim is *extracted*, not verified -
   Mīzān never claims that a JWT signature was checked.

3. **A trusted reverse proxy.** Some deployments authenticate the caller in a
   proxy and assert the identity in a header. That assertion is believed only
   when the request came from an explicitly trusted proxy range:

   ```python
   from mizan.recorder import Recorder

   application = Recorder(app, "traffic.jsonl", trusted_proxy_cidrs=["10.10.0.0/24"])
   ```

   ```bash
   export MIZAN_TRUSTED_PROXY_CIDRS=10.10.0.0/24   # for the proxy and the MITM addon
   ```

   The list is empty by default: **no proxy is trusted**, so an `X-User-Id`
   header on its own is not an identity - any client can send one.

The rules the recorders follow, identically:

- An `Authorization` header that is present decides on its own. `Basic`, an
  empty value, a malformed value or an unknown opaque token all yield **no**
  identity - and never fall back to another header.
- `X-User-Id` is believed only when the **immediate peer** (the socket the
  request arrived on: `REMOTE_ADDR` for the middleware, the accepted socket
  address for the proxy) is inside a trusted range. `X-Forwarded-For` is
  written by the client and is never used as proof of trust.
- If the peer address is unknown, Mīzān trusts nobody.

> The trusted proxy **must** strip any client-supplied `X-User-Id` and
> overwrite it with the authenticated identity. A proxy that forwards the
> client's header unchanged lets every caller become whoever they please.

## Using the law checks inside Schemathesis

```bash
export SCHEMATHESIS_HOOKS=mizan.schemathesis_hooks
export MIZAN_POLICY=mizan-policy.json
export MIZAN_LEDGER=ledger.jsonl
schemathesis run http://127.0.0.1:8000/openapi.json --checks MizanLawCheck
```

## Proof bundle

```
mizan-proofs/L4-alice-created-authority-by-writing-role/
    replay.json        # the exact requests, in order
    violation.md       # which law broke, and why
    evidence.json      # machine-readable evidence
    matrix.json        # observed vs permitted access matrix
```

## Tests

```bash
python -m pytest
```

The end-to-end test runs the real engine against the real demo application -
no mocks, and the vulnerabilities are genuine. The twin tests start a real
process, record it through a real proxy and diff a real database.

## Status

The vertical slice works end to end: learn -> attack -> prove -> regress. Five of
the seven laws are implemented and measured; L6 is partially covered and L7 is
not yet. See `ROADMAP.md` for what comes next.

## License

MIT.


## PostgreSQL ownership evidence (Phase VI)

PostgreSQL now supplies the same ownership-evidence inputs as SQLite:
schema-qualified introspection (including composite keys), row access, a
monotonic audit cursor, and request-level correlation. The data feeds the
existing ownership graph and L2/L3 evidence paths; there is no second ownership
engine.

```bash
export MIZAN_DATABASE_URL='postgresql://user:password@host/database'
mizan postgres-evidence \
  --dsn-env MIZAN_DATABASE_URL \
  --schema app \
  --schema audit \
  --relationship-contract app/contract.json
```

The DSN is read from an environment variable, never printed, and database
objects are only created with the explicit `--install-audit` opt-in. Trigger
installation is limited to the allowlisted schemas.

Three capabilities must not be confused:

- **Write auditing** — trigger records with transaction-local identity and
  request correlation.
- **Ownership-graph evidence** — schema/rows/cursor supplied to the existing
  graph; candidate, unknown and contradictory ownership remain unresolved.
- **End-to-end attack support** — available only through the dedicated
  `mizan postgres-twin --allow-disposable` command (Phase VI.1/VI.2). The
  generic `scan`/`attack` path is not wired to a disposable PostgreSQL clone and
  fails closed. The `postgres-evidence` command remains read-only and reports
  `INCONCLUSIVE` because it runs no authorization probes.

Unattributed, missing-correlation and ambiguously attributed writes are
reported as inconclusive outcomes, never as confirmed L3 violations.


## PostgreSQL disposable Twin (Phase VI.1/VI.2)

`mizan postgres-twin` prepares an immutable, schema-allowlisted seed from the
configured source, clones one disposable database per worker, verifies each
worker against a canonical baseline digest, executes L2/L3 probes on an isolated
clone, and cleans up every database through verified ownership.

```bash
export MIZAN_DATABASE_URL='postgresql://user:password@host/source'
mizan postgres-twin --dsn-env MIZAN_DATABASE_URL --schema app \
  --allow-disposable --workers 2 --exercise
mizan postgres-twin --dsn-env MIZAN_DATABASE_URL --cleanup-run RUN_ID
```

`--cleanup-run` reports `CLEANED`, `PREFLIGHT_FAILED`, `PARTIAL_CLEANUP`,
`OWNERSHIP_UNPROVABLE` or `CLEANUP_FAILED`; only `CLEANED` means every resource
was verified absent. Phase VI.2.2 makes `--workspace` mandatory for recovery: a
registry is never created during cleanup, and a missing registry fails closed.
Every owned deletion is journaled durably before its `DROP DATABASE`. VI.2.3
adds `complete_deletion()`: one atomic registry replacement marks both the
intent and the ownership record CLEANED.

`--dry-run` validates the DSN, tools, allowlist and fingerprint **without
creating any database** and reports `DRY_RUN_OK` (never `VERIFIED`).
`--workers N` provisions N isolated databases and processes; `--exercise`
executes the L2/L3 probes against worker `w0` only. `--cleanup-run RUN_ID`
recovers databases left by an interrupted run. The source DSN is never printed;
passwords and tokens never appear in CLI arguments, logs, reports or proof
bundles — `pg_dump`/`psql` receive credentials through a temporary `PGPASSFILE`.
`--allow-disposable` is mandatory before any database is created.

The source database is never an attack target, never receives audit triggers,
and its canonical fingerprint is asserted before and after the run. Only the
configured schemas are dumped, fingerprinted and cloned. The label
`mizan:<run_id>:<worker_id>` is client-controlled metadata, not a credential:
Mīzān never terminates a session because of it. A restore stops the application
and observes its exit, closes this run's connections, lets the backends
disconnect on their own and refuses the drop if any session remains, re-clones
from the seed, reinstalls audit infrastructure, restarts the application and
only then marks the worker READY. An unrelated session — even one copying the
exact label — aborts the drop and is never terminated.

Cleanup requires a local record **and** a server-side database marker that agree
on run, kind, worker, source, cluster identity (`pg_control_system()`), owner
role and nonce. **Every** database in the run is verified before the first
deletion; one invalid marker rejects the entire run. A local JSON record alone
never authorizes deletion, no `DROP DATABASE ... WITH (FORCE)` is used, and
cleanup is idempotent. PostgreSQL cannot drop several databases in one
transaction, so a later operational failure is reported as `PARTIAL_CLEANUP`
with the exact completed and remaining databases and is recoverable by retry.
The final status is emitted only after cleanup; a failure exits non-zero with
`cleanup_failed` and preserves the records for `--cleanup-run`.

Still unsupported: arbitrary production databases without the required
privileges, cluster-wide role/tablespace/extension changes, and non-disposable
target execution. A skipped external target is always reported as SKIPPED, not
PASSED.

### PostgreSQL as a generic engine backend (Phase VII)

The same `Mizan` engine now runs against both SQLite and PostgreSQL. Select the
backend on the generic command:

```bash
mizan twin --backend postgres \
  --command "python tests/fixtures/external_apps/postgres_store/app.py --port {port}" \
  --dsn-env MIZAN_DATABASE_URL --schema pgstore \
  --allow-disposable --workers 4 --spec app/openapi.json \
  --token alice=twin-alice --token bob=twin-bob \
  --workdir mizan-run --out mizan-proofs
```

`--backend postgres` uses the verified disposable Twin: an immutable seed, one
database and process per worker, schema allowlisting, the existing
`PostgresAttributor` for ownership evidence, the normal probe/law/proof/replay
path, and the full verified cleanup lifecycle. The source database is never
attacked or modified. `postgres-evidence` and `postgres-twin` remain available.

Law capability matrix (honest reporting; missing evidence is never clean):

| Law | Generic/SQLite | PostgreSQL | Notes |
|---|---|---|---|
| L1 | SUPPORTED | SUPPORTED | identity coherence from a trusted identity endpoint |
| L2 | SUPPORTED | SUPPORTED | confirmed ownership evidence required |
| L3 | SUPPORTED | SUPPORTED | confirmed transaction-local attribution required |
| L4 (field-based) | SUPPORTED | SUPPORTED | trusted protected-field policy + persisted mutation (`MIZAN_V1_CAPABILITY_MATRIX.md`) |
| L4 (relationship grants) | SUPPORTED | SUPPORTED | declared grant table + live rows (`tests/test_l4_relationship.py`, `tests/test_pg_relationship_global.py`) |
| L5 | SUPPORTED | PARTIAL | race probe (POST, plus PUT/PATCH/DELETE for one-shot paths), executed on an isolated worker |
| L6 (bounds + single-use) | SUPPORTED | SUPPORTED | explicit scoped invariants verified from database state (per-principal and declared global bounds) |
| L7 cache | SUPPORTED | SUPPORTED | PostgreSQL-backed cache evidence provider, and Redis fixture via `.[redis]` |
| L7 queue | SUPPORTED | SUPPORTED | PostgreSQL-backed queue evidence provider, and Redis fixture via `.[redis]` (queue visibility/read semantics) |
| L7 logs / metrics | UNSUPPORTED | SUPPORTED | application-backed HTTP probe + application events (PostgreSQL fixture: `tests/test_l7_application_backed.py`) |

`mizan replay` re-executes the recorded producer/consumer HTTP sequence against
the target and recomputes the result; generated L7 regressions verify the same
application flow. Evidence comes from operations the application performed, not
from Mīzān-created artifacts. See `docs/reports/PHASE_IX_L7_PROVIDER_ARCHITECTURE.md` and
`MIZAN_V1_SCOPE.md`.

`SUPPORTED` for PostgreSQL L4/L6 means a declared invariant is exercised and its
violation is confirmed from persisted database evidence (see
`tests/test_pg_l4_l6.py`). It does not mean every possible authority field or
bound is covered: the declaration must name the field or invariant, its source
and its confidence. A field name alone is never evidence.

External validation status (Phase 2): the `mizan validate` harness was run
against the independent Django REST Framework + PostgreSQL fixture (plus Flask,
FastAPI and Express) for L2/L3 variants; see
`docs/reports/PHASE2_EXTERNAL_VALIDATION_REPORT.md`. The fixture is
author-maintained, and L1/L4–L7 are not yet part of an external variant matrix.

The 1.0.0 extensions follow the same evidence rule: relationship grants and
global bounds are integration-tested on SQLite and PostgreSQL
(`tests/test_pg_relationship_global.py`); L7 logs/metrics are verified through
real fixture-application HTTP operations and application records on PostgreSQL
(`tests/test_l7_application_backed.py`), while the generic backend reports
them unsupported.

The command prints a machine-readable `postgres backend status` line. Its
`laws_executed` field is derived from recorded probe executions, never from a
hardcoded law list or from the existence of a finding; `laws_by_status` reports
`unsupported`, `supported_not_exercised`, `eligible`, `attempted`, `executed`,
`inconclusive` and `skipped` separately.

`benchmarks/postgres_engine/run.py` sends real traffic through
`learn_from_spec`, runs the real attack pipeline and fails on an empty or
incomplete workload. Parallel mode is **replicated**: every isolated worker
runs the whole workload, so the benchmark reports worker isolation and
normalized finding equivalence, not a speedup claim.
