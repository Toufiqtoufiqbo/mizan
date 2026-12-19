# Phase 3.1 — L3 write-authorization soundness verification report

Date: 2026-12-19
Working branch: `phase3.1/l3-write-authorization-soundness`
Implementation commit: `03e134b8992d3bb678d7cd41b9ead4746e323f54`
Evaluation/docs commit: `9ef5a1312127e23861dbb0fe1d63515a77f0d9c6`
Draft follow-up PR: https://github.com/Toufiqtoufiqbo/mizan/pull/25
(stacked on PR #24; PR #24 is unchanged and nothing is merged into `main`).
Baseline branch: `phase3/independent-adoption-readiness` at
`31e40f507ac398a454e26fd7f6597cb03ecbb2e0` (PR #24; all mandatory CI jobs
successful, run `50498963602`, head verified unchanged before branching).
Target: VAmPI `9d79f9dc3cdab2ed27028d52586bf2368cff3aa6` (MIT), disposable
copy/database and generated identities.

## Verdict

**PARTIAL FIX** — the original VAmPI L3 false negative is detected generically
when a generic declared identity contract is supplied, with generalized
positive/negative regression coverage and no ground-truth matrix changes. The
exact Phase 3 configuration without identity metadata still records a
documented false negative; identity-row write probing is conservative and L3
coverage is not claimed to be complete.

Deliverables:

- Root-cause analysis: `docs/reports/PHASE3_1_ROOT_CAUSE_ANALYSIS.md`
- Generic design proposal: `docs/reports/PHASE3_1_DESIGN_PROPOSAL.md`
- Updated VAmPI evaluation: `docs/reports/PHASE3_VAMPI_EVALUATION.md`,
  `docs/reports/PHASE3_VAMPI_RESULTS.json`, redacted evidence under
  `docs/reports/phase3/vampi/evidence/`, unchanged ground-truth copy at
  `docs/reports/phase3/vampi/ground_truth_matrix.json`
- Baseline no-contract VAmPI evaluation:
  `docs/reports/phase3.1/VAMPI_BASELINE_NO_CONTRACT.md` / `.json`
- General L3 regression suite and fixture:
  `tests/test_phase3_1_l3_soundness.py`,
  `tests/fixtures/external_apps/account_store/`
- VAmPI identity metadata declaration (disposable copy only):
  `benchmarks/external_validation/vampi/mizan-relationships.json`

## Root cause (confirmed with a pinned-target diagnostic)

The Phase 3 password-update request was **learned and accepted**: the traffic
log contained `PUT /users/v1/bob/password` by `alice`, HTTP 204, empty
response. A manual attributed request produced a confirmed `WriteEvent` on
`users` row `2` changing `password`, yet the engine reported `INCONCLUSIVE`
because the row did not map to an API resource. The exact linked failure
stages were:

1. **Empty/204 write responses** give `infer_resource()` no body from which to
   infer a resource (`TrafficRecord.resource = None`).
2. **Digit-bearing version segments** (`v1`) matched the identifier heuristic
   in `to_template()`; resource types became `{id}` instead of `users`/`books`,
   so the L3 collection type hint (`v1`) matched no policy resource in
   `_candidate_urls()` — zero eligible candidates.
3. **Natural keys** (`users.username`) were not mapped by `_find_rows()`, which
   accepted only declared primary keys (`users.id` numeric `1`/`2`), so
   `graph.row_to_resource("users", ("2",))` failed.
4. **No ownership metadata** was supplied in Phase 3: VAmPI's account response
   has no conventional owner field and `/me` returns nested `data.username`;
   without a declared identity contract, inferring that `username=bob` owns
   the row would be an unsound guess.
5. **Replay** assumed an HTTP owner readback; a password field has no readable
   representation, and validation had not taken a Twin baseline snapshot.

See the root-cause report for code paths and additional endpoint patterns
affected by the same class.

## Implemented generic improvements

- `ownership._find_rows()`: complete primary-key match first, then a
  conservative single-column UNIQUE natural-key fallback that stores the
  actual PK tuple; multiple matches across rows/tables/columns stay ambiguous;
  composite/partial/expression indexes are never identities.
- `engine_helpers`/`traffic`: version-like segments (`v1`, `v2`, `v1.0`) are
  not identifiers; collection type inference and `normalize_path` skip them.
- `engine._l3_candidate_urls()`: successful concrete path traffic resolves
  single-placeholder write targets to exactly one matching resource; failed or
  unknown/ambiguous path identifiers are skipped rather than guessed.
- `engine._identity_write_owner()`: a declared identity endpoint/field
  (`mizan-relationships.json` `identity`) with unique confirmed `MEMBER_OF`
  anchors may establish **write** ownership of a mapped identity row. It does
  not infer L2 read ownership; identity-row targets replay only principals
  already observed making a successful cross-identity write. Unresolved
  identity-row reads are not turned into fabricated L2 findings.
- `engine._probe_write_authorization()`: distinguishes ownership graph,
  declared identity-row and legacy bases; still requires confirmed attributed
  DB mutation, unique API mapping, non-self owner, absence of write grant, and
  validates exact finding evidence.
- Credential redaction: sensitive fields (`password`, `secret`, `token`,
  `credential`, `api_key`, etc.) have values replaced with `[REDACTED]` in
  finding evidence and recorded probe bodies while column/field names stay
  visible for verification.
- `validation.scan_application()` takes a Twin snapshot after learning and
  before probing; `replay_finding()` for L3 falls back to a baseline-restored
  attributed before/after DB diff when HTTP readback cannot confirm a
  write-only effect. Non-matching or unconfirmed diffs return
  `reproduced=false`.
- `benchmarks/external_validation/vampi/`: optional `--relationship-contract`
  metadata mode (`identity` default in Phase 3.1, `none` for baseline); contract
  hash/content recorded in reports/evidence; no target source changes and no
  VAmPI route/table branches in the engine.

## Regression test matrix and exact results

`tests/fixtures/external_apps/account_store/` provides an independent
SQLite/Flask API with opaque tokens, numeric surrogate PKs, unique natural keys
(`accounts.username`, `notes.slug`), an empty HTTP 204 path-parameter write and
variants for every required pattern.

| Requirement | Coverage / observed result |
|---|---|
| Unauthorized cross-user write via path identifier | `cross_write`: 2 L3 findings (both directions), owners differ from principals |
| HTTP 204 response | findings record status 204; mutation proven from DB diff |
| Target identifier absent from response body | PUT returns empty 204; target resolved from successful concrete path |
| Natural key instead of numeric PK | `accounts.username` -> row PK `1`/`2`; resource mapping verified |
| Authorized self-service update | `self_service`: CLEAN, 0 findings, L3 decided=2 |
| Unauthorized request rejected without mutation | `clean`: CLEAN, 0 findings, L3 decided=2 |
| Success response with no mutation | `noop`: CLEAN, 0 findings, L3 decided=2 |
| Write to unrelated resource | `unrelated`: CLEAN, 0 findings, L3 decided=2 |
| Confirmed mutation reproducible | `cross_write` replay: 2/2 reproduced via DB diff |
| Replay establishes same unauthorized effect | replay requires same table/row/changed columns + confirmed attribution |
| Missing ownership evidence not a finding | `no_owner`: INCONCLUSIVE, 0 findings, 0 confirmed ownership; with identity metadata `no_owner` detects L3 and `no_owner_self` is CLEAN |
| Ambiguous target identifiers no fabricated ownership | `_find_rows` returns two matches for shared natural key; `_identity_write_owner` returns `None` with conflicting anchors; candidate resolver skips unknown/ambiguous ids |
| Evidence does not expose plaintext credentials | event columns/body assert `{"password": "[REDACTED]"}`; seeded/real credential strings absent |
| Failed verification not proof of safety | replay tests reject no event, wrong row, wrong column and unconfirmed attribution |

Focused L3/ownership suites:

```text
.venv\Scripts\python.exe -m pytest -q tests/test_phase3_1_l3_soundness.py
20 passed in 26.02s

.venv\Scripts\python.exe -m pytest -q tests/test_phase_v2_1_soundness.py tests/test_phase_v2_2_coverage.py tests/test_phase_v2_3_soundness.py tests/test_adversarial_store.py tests/test_linked_store.py tests/test_evidence_integrity.py tests/test_request_accounting.py tests/test_phase3_vampi.py tests/test_phase3_1_l3_soundness.py
162 passed in 195.25s
```

Broader validation groups (all run after only code/test/fixture changes; no
timeout was counted as a pass):

```text
.venv\Scripts\python.exe -m pytest -q tests/test_external_validation.py tests/test_fastapi_validation.py tests/test_express_validation.py tests/test_django_validation.py tests/test_engine_golden.py tests/test_mizan.py tests/test_search.py tests/test_quality_hardening.py tests/test_phase_v2_integration.py tests/test_l4_relationship.py tests/test_l6_global.py tests/test_sqlite_l4.py tests/test_sqlite_l6.py tests/test_ownership_graph.py tests/test_ownership_semantics.py tests/test_target.py tests/test_tokens.py
236 passed in 224.97s

.venv\Scripts\python.exe -m pytest -q tests/test_postgres_snapshot_attribution.py tests/test_postgres_attribution.py tests/test_postgres_ownership_integration.py tests/test_postgres_engine_integration.py tests/test_postgres_roundtrip.py
48 passed in 199.36s

.venv\Scripts\python.exe -m pytest -q tests/test_l7_redis_source.py tests/test_l7_application_backed.py -rs
33 passed, 12 skipped in 33.95s
# 12 skipped because no real Redis server/DSN is available in this environment;
# test_l7_application_backed PostgreSQL L7 tests passed.

.venv\Scripts\python.exe -m pytest -q tests/test_engine_helpers.py tests/test_validation_manifest.py tests/test_validation_launch.py tests/test_validation_fail_closed.py tests/test_packaging.py tests/test_cli_validation_commands.py tests/test_regression.py tests/test_search_benchmark.py tests/test_recorder.py tests/test_opaque_cli.py tests/test_parallel.py
178 passed in 119.30s

.venv\Scripts\python.exe -m pytest -q tests/test_benchmark.py ... (20 remaining unit/CLI/server files)
262 passed, 1 failed in 95.59s
```

The single failure was `tests/test_server_auth.py::test_a_rotated_token_inherits_the_configured_ttl`
(0.2s token TTL under batch load); it passed in isolation and the complete file
then passed:

```text
.venv\Scripts\python.exe -m pytest -q tests/test_server_auth.py
9 passed, 1 warning in 4.09s
```

It is an existing timing-sensitive server test unrelated to the L3 code.
Static checks:

```text
ruff format --check .            -> 250 files already formatted
ruff check .                     -> All checks passed!
mypy                             -> Success: no issues found in 3 source files
```

## VAmPI before/after metrics (same pinned target, unchanged ground truth)

Ground-truth matrix SHA-256 was unchanged:
`8018806b64726f0b5029a1e7bf986497320bcf404f07aa58f19c53382e6267ab`.
Target source remained clean/unmodified; no Mīzān imports.

| Metric | Phase 3 baseline (old code, no contract) | Phase 3.1 no-contract | Phase 3.1 with declared identity metadata |
|---|---|---|---|
| TP / FP / FN / TN | 2 / 0 / 1 / 3 | 2 / 0 / 1 / 3 | **3 / 0 / 0 / 3** |
| Replay success | 2 / 2 | 2 / 2 | **3 / 3** |
| Secure verdict | CLEAN | INCONCLUSIVE (2 unresolved L2 checks) | **CLEAN** |
| Vulnerable verdict / laws | FINDINGS / L2 | FINDINGS / L2 | **FINDINGS / L2, L3** |
| L3 eligible/attempted/resolved/findings (secure) | 0/0/0/0 | 0/0/0/0 | **2/2/2/0** |
| L3 eligible/attempted/resolved/findings (vulnerable) | 0/0/0/0 | 0/0/0/0 | **1/1/1/1** |
| Requests (bootstrap/learning/attack/total) | 4/42/6/52 | 4/42/6/52 | **4/42/14/60** |
| Runtime total | 16.789 s | 8.633 s | **8.921 s** |
| Peak app-tree memory secure/vulnerable | 136.40 / 135.77 MiB | 135.90 / 136.02 MiB | **136.18 / 136.29 MiB** |
| Unresolved checks + unconfirmed hints | 0 | 4 | **0** |
| Inconclusive / error variants | 0 / 0 | 1 / 0 | **0 / 0** |

Phase 3.1 with identity metadata per variant:

- **secure**: CLEAN, 0 findings, requests 29 (2/21/6), runtime 4.409 s,
  peak 136.18 MiB, L2 decided 1, L3 decided 2, no unresolved.
- **vulnerable**: FINDINGS, 3 findings (L2 ×2 + L3 ×1), requests 31 (2/21/8),
  runtime 4.512 s, peak 136.29 MiB, L2 findings 2, L3 findings 1, replay 3/3.
  L3 finding: principal `alice`, owner `bob`, evidence basis
  `declared_identity_row`, event table `users` row_key `2`, changed column
  `password` with `[REDACTED]` value, `resource_mapping.api_resource =
  users:bob`; replay detail: `the write persisted in database table 'users'
  (row '2'); no HTTP readback was required`.

The no-contract Phase 3.1 baseline intentionally differs from old Phase 3 in
verdict only because natural-key mapping now exposes previously unmapped
user-profile resources as explicit unresolved L2 checks — fail-closed behavior,
with identical finding counts. Supplying the generic identity declaration
resolves the false negative and preserves secure CLEAN.

Precision/recall remain **NOT COMPUTED** (scoped incomplete ground truth).
L1 and L4–L7 remain **NOT EVALUATED**; VAmPI's admin mass assignment, debug
credential disclosure, SQLi/enumeration, and admin deletion are not evaluated.

## Limitations / remaining blind spots

- Identity-row write ownership requires an explicit declared identity
  endpoint/field; without metadata the original VAmPI password-update FN
  remains. No ownership is guessed from usernames/path names.
- Declared-identity-row probing is conservative: only principals already
  observed making a successful write to the identity row are replayed; endpoints
  learned only through self-writes may not be tested cross-user by this rule.
- L3 replay for 204/write-only effects requires an attributor and a restorable
  baseline; without an evidence provider it fails closed (never reports success).
- Write endpoints not exercised successfully during learning are not probed;
  complex nested/multiple-placeholder path targets keep conservative historical
  substitution or are skipped when ambiguous.
- L3 coverage is not complete; no claim is made for arbitrary business
  operations outside observed HTTP resource writes.
- Redis L7 integration tests were skipped locally for lack of a Redis server;
  PostgreSQL integration groups passed locally.
