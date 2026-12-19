# Roadmap

## Now (v0.1 - done)

- [x] Law model, policy inference, access matrix with residual
- [x] Write taint: ledger, Postgres log parser, cross-identity write detection
- [x] Authority creation (mass assignment) detection
- [x] Deterministic race harness (L5/L6)
- [x] Identity coherence (L1): the token claims one subject, the server acts as another
- [x] Proof bundles with replayable steps, evidence and the access-matrix diff
- [x] Patch suggestions: the shape of the fix per law, as a diff template
- [x] Regression tests: a pytest per finding that fails before the fix and passes after it
- [x] Schemathesis integration (`SCHEMATHESIS_HOOKS=mizan.schemathesis_hooks`)
- [x] **AuthzBugs-50**: 50 labelled applications, 5 laws x 10, with patched twins
- [x] **Guided search**: UCT over executed actions, a bandit over the templates,
      a prior taken from the learned policy, concurrent pairs for races and
      identifiers chained from responses - 10/10 breaches with 20.6 requests per
      application, against 49.4 for the fixed probes
- [x] End-to-end tests (57 passing)

### Measured on AuthzBugs-50

| metric | value |
|---|---|
| detection rate | 100% (50/50) |
| false positives on patched twins | 0 / 55 apps |
| unexpected findings on buggy apps | 0 |
| regression tests valid | 100% (reproduce before the fix, blocked after it) |

## Next (v0.2 - the twin, without Docker)

- [x] **Twin**: start the application as a local process on a free port, wait
      until it answers, snapshot and restore its state
- [x] **Recording proxy**: the traffic log without changing the application
- [x] **Data-level attribution**: the write ledger from the difference between
      two snapshots of the database - no instrumentation, no triggers
- [x] **Restore between probes**: the findings no longer depend on the order
      the probes ran in (proven by a test)
- [x] **Active learning**: discover the endpoints and their identifiers from
      the OpenAPI document, then exercise them
- [x] **Parallel probing**: N isolated copies of the application, each with its
      own data and port, split the probes between them
- [x] **CI gate**: `mizan replay` replays every proven attack against a target
      and fails when one still works
- [x] **Postgres auditor**: an audit table and a trigger, with the principal in
      the transaction-local `mizan.principal` setting (legacy
      `application_name` principals still accepted); the session label is
      client-controlled metadata and never a principal or cleanup authority; primary keys read from the catalog (`id`, UUID, text,
      composite); tables without a key are unidentified, never misattributed;
      `SET LOCAL` keeps the identity inside the transaction; the round trip is
      covered by real-server tests (in CI and locally)
- [x] **PostgreSQL ownership evidence**: schema-qualified introspection,
      composite keys, a monotonic audit cursor, request correlation and an
      explicit attribution state feed the existing ownership graph and L2/L3
      evidence paths (Phase VI)
- [x] **PostgreSQL disposable-target restoration**: schema-allowlisted
      immutable seed plus per-worker template clones, canonical fingerprint,
      verified ownership (local record + server marker + cluster identity +
      owner + nonce), mandatory process shutdown and safe cleanup (Phase VI.1,
      hardened in VI.2); Phase VI.2.1 added whole-run cleanup preflight and
      removed session termination by `application_name`; Phase VI.2.2 added a
      durable deletion journal, real process-crash recovery and read-only orphan
      diagnostics; VI.2.3 added strict missing-intent recovery and atomic
      intent/record completion; PostgreSQL attack/twin mode is available only
      with explicit `--allow-disposable` authorization
- [x] **PostgreSQL generic engine backend**: `mizan twin --backend postgres`
      runs the existing `Mizan` learn/attack/prove/replay path against the
      disposable Twin, with PostgreSQL ownership evidence (Phase VII)
- [ ] **Parallel PostgreSQL worker databases**: isolated worker databases and
      processes are started and cleaned; deterministic serial/parallel
      equivalence reporting is documented as PARTIAL pending broader workloads
- [ ] **Separate PostgreSQL data directories/clusters per worker**: out of
      scope; the current Twin uses isolated databases in one cluster
- [x] **PostgreSQL L4**: trusted protected-field declarations plus attributed
      persisted-state verification (Phase VIII)
- [x] **PostgreSQL L6**: explicit scoped cardinality invariants verified from
      database state, independent of L5 execution accounting (Phase VIII)
- [x] **v1 law scope closed**: generic/SQLite L4 and L6 reach verified parity;
      L7 cache and queue providers are implemented with real PostgreSQL state
      and a real Redis backend (`.[redis]`, PR #15; queue visibility/read
      semantics; `POST_V1_TECHNICAL_DEBT.md`)
- [ ] **Full L7 coverage**: logs, metrics and background jobs remain deferred
      (see `MIZAN_V1_SCOPE.md`)
- [ ] **Multi-stack independent PostgreSQL validation**: only one independent
      PostgreSQL-backed fixture exists today
- [x] **An identity map in the CLI** (`--identity-map`): already implemented
      with dedicated tests (`tests/test_identity_map.py`); this entry was stale
- [x] **Proof bundles carry no secrets**: the bearer token is a placeholder,
      resolved from the environment when the bundle is replayed
- [x] **A write without an author is not a finding**: missing or malformed
      identities are recorded as `unknown` and never reported as a breach
- [ ] **Parallel Postgres**: the same isolation for a Postgres data directory
- [ ] **Attack regression**: re-run every proven attack on each pull request
      (the pieces exist: `mizan replay` plus the GitHub Action)

## 0.2.2 (done - independent validation)

- [x] **The self-scan is trustworthy**: isolated workspaces, accurate counts,
      fail-closed gate, a real request budget, `--out` writes the bundles
- [x] **Independent application validation**: a standalone Flask target with a
      clean and a vulnerable variant; the clean one produces nothing, the
      vulnerable one produces L2 and L3
- [x] **Control-plane security**: opaque random tokens stored as a hash, no
      default credential, strict request models, a full ownership boundary,
      target validation (scheme, host, port, credentials in the URL)
- [x] **SARIF 2.1.0 export** with stable rule identifiers and a validator
- [x] **Ten CI stages (A, B, B2, C, D, E, F, G, H, S)**, every mandatory stage
      failing when its suite is skipped; optional external-target job may skip
- [x] **Native Windows measurements** (`reports/MIZAN_0.2.2_WINDOWS_PERFORMANCE.md`)

Testing somebody else's application found six real defects in the engine, among
them a false positive on every successful request.

## 0.2.2.1 (done - PR #6 remediation)

- [x] **Independent variants** of the external application: clean, read-only,
      write-only and combined - the listing stays owner-scoped in all of them
- [x] **Evidence integrity**: the write probe records the body it sent, the
      read probe records the method it sent, every finding is validated
      individually, and the replay reproduces the finding
- [x] **Request accounting**: bootstrap, learning, attack and total are counted
      separately; one budget covers learning and attack; exhaustion is reported
- [x] **Database migration**: a control-plane database from the previous
      version is migrated safely (the plaintext tokens are hashed, the users and
      their roles are kept, the migration is transactional and idempotent)
- [x] **Fail-closed validation**: a missing identity is a setup error, never a
      clean scan
- [x] **Control-plane audit**: the bundle endpoint cannot walk out of its root,
      the IPv6 form of a target is understood, the SARIF validator says it is
      structural
- [x] **CI**: every mandatory stage fails when its suite is skipped

## 1.0.0 (done - quality hardening)

- [x] **Background scan worker**: queued control-plane scans run end-to-end
      with a real lifecycle (`queued/running/completed/failed/cancelled`),
      crash recovery, cancellation of queued scans and `/metrics`
- [x] **Control-plane auth lifecycle**: token expiry, admin rotation and
      revocation, optional HS256 JWT authentication and per-user scan rate
      limiting
- [x] **L5 race methods**: PUT/PATCH/DELETE supported for single-use
      operations (idempotent updates are not flagged)
- [x] **L4 relationship authority**: protected fields can declare a grant
      table whose live rows authorize the matching actor
- [x] **L6 global bounds**: contract-declared global bounds count rows across
      every principal
- [x] **L7 logs & metrics providers**: PostgreSQL application-event providers
      for `log_*` and `metric_*` operations (provider-level support)
- [x] **Quality tooling**: reports archived under `docs/reports/`, coverage
      and xdist in the dev extra, mypy gate on the core identity/token modules,
      `CHANGELOG.md`

## Next (v0.4 - the second user)

- [ ] **A second, external user**: the self-scan proves the tool works on us;
      it does not prove it works on somebody else's codebase. The Django REST
      Framework fixture is independently implemented but still authored in this
      repository, so it does not close this item. Phase 3 evaluated pinned,
      unmodified VAmPI as an independent *application*, but no unaffiliated
      developer has adopted the tool yet, so **independent adopter validation is
      BLOCKED** (see `docs/reports/PHASE3_INDEPENDENT_ADOPTION_REPORT.md`).
- [ ] **Triage format**: SARIF and a pull-request comment, so findings land in
      the workflow the team already uses
- [x] **The corpus across stacks**: Flask, FastAPI, Express and Django REST
      Framework + PostgreSQL fixtures, with `mizan-validation.json` so third
      parties can add cases without code changes

## 1.1 (in progress - external validation)

- [x] Validation harness hardening: strict manifests, manifest extension with
      explicit identities/roles, fail-closed credentials, conclusive gate and
      finding replay, spec source/path checks
- [x] Django REST Framework + PostgreSQL external fixture with snapshot-diff
      attribution and replay of every confirmed finding
- [x] External validation benchmark report (4 applications x 4 variants)
- [x] Phase 3 adoption package (`docs/adoption/`), clean wheel/sdist install
      verification, and manifest extensions for auth contracts, learning
      exclusions, workdir, port env, variant mapping, SQLite path templates and
      YAML OpenAPI documents
- [x] Independent application evaluation of pinned, unmodified VAmPI (MIT):
      Phase 3 scoped L2/L3 raw TP=2, FP=0, FN=1, TN=3; replay 2/2;
      Phase 3.1 fixed the L3 false negative generically for natural-key/204
      path writes with declared identity metadata: updated VAmPI evaluation
      raw TP=3, FP=0, FN=0, TN=3; replay 3/3; baseline without metadata keeps
      documented FN. L1/L4-L7 remain `NOT EVALUATED`
      (`docs/reports/PHASE3_1_VERIFICATION_REPORT.md`)
- [ ] Independent external adopter and review (v0.4 second user) - **BLOCKED**:
      no unaffiliated developer has participated; an author-run evaluation of
      an external application is not independent adopter validation
- [ ] Further engine extraction with golden tests and CLI/Twin integration
      coverage (Target extraction, the L2/L3 golden snapshot and CLI validation
      coverage landed in Phase 2; further extraction continues in the next
      iteration)
## Later (v0.3 - the rest of the laws)

- [ ] **L6** - OpenAPI `maxItems` input bounds and remaining bounded-counter
      cases (per-principal, global and single-use scopes shipped in 1.0.0)
- [ ] **Process mining** - derive the state machine from event logs and report
      workflow violations (shipping before payment, approving twice, ...)
- [ ] **Authorization matrix** - subject x resource x action, mined from traces
- [ ] **LLM planner** - suggest schema-valid actions that break a law, next to
      the UCT search that explores blindly today
- [ ] **Deeper search** - replay the path of a branch instead of evaluating
      every action in the current state, so the search can rely on the effects
      of the steps before it
- [ ] **Larger benchmark** - extend AuthzBugs-50 to 100+ applications in several
      stacks (Node, Python, Java, Go) and publish the corpus openly

## Non-goals

- Replacing a scanner: Mizan reports a narrow class of findings, but reports
  them with proof.
- Running against systems you are not authorized to test: the default target
  is a local twin of code you own.
