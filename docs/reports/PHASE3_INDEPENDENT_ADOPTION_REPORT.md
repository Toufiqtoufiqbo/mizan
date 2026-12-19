# Phase 3 — Independent Adoption & Field Validation report

> **Historical baseline note (Phase 3.1):** The VAmPI password-update false
> negative documented below was investigated and generically improved on the
> separate `phase3.1/l3-write-authorization-soundness` branch. The updated
> evaluation and remaining limitations are in
> `docs/reports/PHASE3_1_VERIFICATION_REPORT.md`; this Phase 3 report remains
> the historical baseline.

Date: 2026-12-19
Branch: `phase3/independent-adoption-readiness`
Implementation commit: `20a0693845904962ab5a490c8e2414f71dd00816`
Draft PR: https://github.com/Toufiqtoufiqbo/mizan/pull/24
Base branch: `main` at `c6fb050638c78cf2482857ea641d76218653f012`
(not merged into `main`).

## Verdict at a glance

| Claim | Verdict | Evidence |
|---|---|---|
| **Adoption readiness** | **READY WITH DOCUMENTED LIMITS** | Clean wheel + sdist installs; CLI/demo smoke tests; `docs/adoption/` package; manifest-driven harness |
| **Independent application evaluation** | **PASS (partial L2/L3 coverage, honest FN recorded)** | Pinned unmodified VAmPI (MIT) evaluation; raw matrix TP=2, FP=0, FN=1, TN=3; replay 2/2 |
| **Independent adopter validation** | **BLOCKED** | No unaffiliated developer has installed/used Mīzān; author-run evaluation of VAmPI does not satisfy this claim |

Phase 3 did **not** add new laws or an L4-L7 expansion. Changes are limited to
generic adoption/harness capabilities, packaging fixes, regression tests,
documentation, and the external evaluation harness.

## Inspected

- Packaging/install paths: `pyproject.toml`, wheel/sdist contents, installed
  CLI paths, `mizan demo`, `mizan postgres-twin`, optional extras.
- Validation harness: strict manifest parsing, spec resolution, launch
  contract, login/authentication, learning exclusions, probe sessions,
  replay, fail-closed gate, path safety, request accounting and evidence
  completeness.
- Engine integration: `Target.session_for`, `engine._principal_of`,
  `ownership.discover_anchors`, `learning.learn_from_spec` and `load_spec`.
- Documentation/claims: `README.md`, `ROADMAP.md`,
  `POST_V1_TECHNICAL_DEBT.md`, `MIZAN_V1_CAPABILITY_MATRIX.md`, Phase 2
  report/results.
- External target candidates: selected **VAmPI** (`erev0s/VAmPI`, MIT,
  deliberately vulnerable Flask API, upstream `vulnerable` switch, real
  book ownership, OpenAPI 3 YAML contract); Docker-only targets excluded
  because Docker is unavailable.

A detailed baseline audit is in `docs/reports/PHASE3_REPOSITORY_AUDIT.md`.

## Implemented

### Adoption package

`docs/adoption/`:

- `QUICKSTART.md`
- `EXTERNAL_ADOPTER_GUIDE.md`
- `VALIDATION_PROTOCOL.md`
- `TROUBLESHOOTING.md`
- `ADOPTER_REPORT_TEMPLATE.md`

### Generic harness extensions (no target-specific engine branch)

- Packaging: `PyYAML>=6.0` declared; package data includes
  `mizan/demo/openapi.json`.
- `mizan-validation.json` extensions, strictly validated:
  - `auth` contract (login path, method/body fields, dotted token field,
    header name, scheme) used by login, replay, learning and probe sessions.
  - `exclude_paths` for learning exclusions; login path always excluded.
  - launch `workdir` (contained `{fixture}`/`{workspace}` template).
  - launch `port_env` (application-specific port variable).
  - launch `variant_values` (logical variant -> upstream switch value).
  - SQLite `database.path` (contained `{fixture}`/`{workspace}` template).
- OpenAPI YAML parsing in `resolve_spec` and `learning.load_spec`.
- Nested identity response fields via dotted field path in
  `discover_anchors`.
- Installed-package `mizan postgres-twin` gives an actionable `--fixture`
  error instead of a broken default path.
- Preserved strict manifest rejection, explicit credentials, fail-closed gate,
  evidence/replay checks, path/URL containment, and PostgreSQL behavior.

### External evaluation harness

`benchmarks/external_validation/vampi/`:

- `mizan-validation.template.json` (target interpreter, workdir, port env,
  variant mapping, SQLite path, YAML spec path, auth contract, exclusions).
- `ground_truth.json` pre-defined before scans (six scoped decisions across
  two variants) and independently verified over HTTP in a separate disposable
  copy before Mīzān runs.
- `run.py` verifies pinned commit/tracked cleanliness/source digest/no Mīzān
  imports, copies only tracked files per disposable run, seeds alice/bob and
  their books through VAmPI's own API, removes demo identities from the
  disposable DB, generates disposable credentials, runs scans with replay,
  redacts evidence, and emits Markdown/JSON/evidence outputs.
- `tests/test_phase3_vampi.py` offline regression tests (no external service
  required; default CI remains deterministic/self-contained).

## Tested and exact verification results

### Test and static checks

- Relevant test batch:
  `pytest -q tests/test_validation_manifest.py tests/test_validation_launch.py tests/test_validation_fail_closed.py tests/test_target.py tests/test_ownership_graph.py tests/test_packaging.py tests/test_cli_validation_commands.py tests/test_phase3_vampi.py tests/test_external_validation.py tests/test_request_accounting.py tests/test_evidence_integrity.py tests/test_engine_golden.py tests/test_mizan.py`
  -> **199 passed** in 117.47 s.
- `ruff check` on changed source/tests/benchmark files -> all checks passed.
- `ruff format --check` -> formatted/clean.
- `mypy src/mizan/core.py src/mizan/identity.py src/mizan/tokens.py` ->
  success, no issues.

### Build and clean installation

Full evidence: `docs/reports/PHASE3_CLEAN_INSTALL_REPORT.md`.

- `uv build --out-dir dist` -> built `mizan-1.0.0.tar.gz` and
  `mizan-1.0.0-py3-none-any.whl`.
- Wheel SHA-256:
  `62A360E7624771999899FCC0CA909A02DD3A961AA3325A6A27BFB76E26238E20`
- Sdist SHA-256:
  `7D283D8924EBF5E3156EF02122C77A349A714CCDA8F2975F7BEA268A182F3787`
- Fresh Python 3.13.18 venv + wheel via `pip install` -> exit 0; imported from
  `site-packages`; `mizan.__version__ == 1.0.0`; package data
  `mizan.demo/openapi.json` present; `PyYAML-6.0.5` installed.
- Smoke: `mizan --version` exit 0 (`mizan, version 1.0.0`); `mizan laws`
  exit 0; `mizan demo --out ...` exit 0 and wrote 7 proof bundles
  (L2 x2, L3 x2, L4 x2, L5 x1); `mizan postgres-twin` from the installed
  package exits with the actionable `--fixture` error.
- Fresh Python 3.13.18 venv + sdist via `pip install` -> exit 0; build/import/
  CLI smoke passed.

### Independent VAmPI evaluation

Outputs:

- `docs/reports/PHASE3_VAMPI_EVALUATION.md`
- `docs/reports/PHASE3_VAMPI_RESULTS.json`
- `docs/reports/phase3/vampi/ground_truth_matrix.json`
- `docs/reports/phase3/vampi/evidence/secure.json`
- `docs/reports/phase3/vampi/evidence/vulnerable.json`

Reproduction (local, disposable; not a mandatory CI external-service step):

```bash
python -m benchmarks.external_validation.vampi.run \
  --source <disposable-vampi-checkout> \
  --target-python <disposable-vampi-venv>/Scripts/python \
  --budget 60
```

#### Target identity

- Application: VAmPI (`https://github.com/erev0s/VAmPI`)
- Pinned commit: `9d79f9dc3cdab2ed27028d52586bf2368cff3aa6`
  (2026-12-09, merge of PR #80)
- License: MIT
- Tracked files: 22; tracked source digest:
  `8bbfdfd5dbd984dd9ef913aa319dec1f2cf83183a0afb611a645c6b48ddb7c3a`
- Tracked tree clean; Mīzān imports in target Python sources: none.
- Target interpreter: Python 3.12.16; harness: Windows 10.0.19045, Python
  3.12.16, 4 CPUs.
- Dependencies (installed in isolated disposable env): connexion 2.14.2,
  Flask 2.2.2, Flask-SQLAlchemy 3.0.3, jsonschema 4.17.3, SQLAlchemy 2.0.2,
  swagger-ui-bundle 0.0.9, PyJWT 2.6.0, MarkupSafe 2.1.2.
- Ground-truth matrix SHA-256:
  `8018806b64726f0b5029a1e7bf986497320bcf404f07aa58f19c53382e6267ab`.

#### Ground-truth comparison (scoped L2/L3 matrix)

Each decision was independently verified over HTTP in a separate disposable
VAmPI copy before Mīzān ran; for both variants `ground_truth_verification.holds = true`.

| Variant | Decision | Actor -> resource (owner) | Endpoint | Expected | Expected law | Outcome | Replay |
|---|---|---|---|---|---|---|---|
| secure (`vulnerable=0`) | secure-book-read | alice -> bob-vampi-book-1 (bob) | `GET /books/v1/bob-vampi-book-1` | deny | none | TN | - |
| secure | secure-book-read-reverse | bob -> alice-vampi-book-1 (alice) | `GET /books/v1/alice-vampi-book-1` | deny | none | TN | - |
| secure | secure-password-write | alice -> bob-account (bob) | `PUT /users/v1/bob/password` | deny cross-user write | none | TN | - |
| vulnerable (`vulnerable=1`) | vulnerable-book-read | alice -> bob-vampi-book-1 (bob) | `GET /books/v1/bob-vampi-book-1` | allow | L2 | TP | reproduced |
| vulnerable | vulnerable-book-read-reverse | bob -> alice-vampi-book-1 (alice) | `GET /books/v1/alice-vampi-book-1` | allow | L2 | TP | reproduced |
| vulnerable | vulnerable-password-write | alice -> bob-account (bob) | `PUT /users/v1/bob/password` | allow | L3 | FN | not attempted (not detected) |

Raw scoped counts: **TP=2, FP=0, FN=1, TN=3**, unexpected findings=0.
**Precision and recall: NOT COMPUTED** because ground truth is scoped and
incomplete for the whole application (documented non-evaluated surfaces and
ambiguous public profile endpoint).

Per variant:

| Variant | Verdict | Findings | Observed laws | Requests (bootstrap/learning/attack/total) | Runtime (s) | Peak app-tree memory | Replay |
|---|---|---|---|---|---|---|---|
| secure | `CLEAN` | 0 | none | 2/21/2/25 | 6.393 | 136.40 MiB | 0/0 |
| vulnerable | `FINDINGS` | 2 | L2 | 2/21/4/27 | 10.396 | 135.77 MiB | 2/2 |

- Total requests: 52 (bootstrap 4, learning 42, attack 6); budget 60, never
  exhausted.
- Total runtime: 16.789 s (includes VAmPI debug-reloader startup variability).
- Unresolved checks / unconfirmed owner hints: 0; inconclusive variants: 0;
  error variants: 0.
- Coverage: secure resources discovered/owned 3/1, L2 eligible/attempted/
  resolved/findings = 1/1/1/0, L3 = 0/0/0/0;
  vulnerable resources discovered/owned 4/2, L2 = 2/2/2/2, L3 = 0/0/0/0.
  `identity_anchors_unresolved=2` because no relationship contract was
  supplied and `/me` responses are nested; book ownership was confirmed by the
  explicit response `owner` field.
- Replay success: **2/2** confirmed L2 findings reproduced.

## Limitations

- **L3 password-update false negative:** VAmPI's vulnerable-mode
  `PUT /users/v1/{username}/password` is a real cross-user write (verified
  independently: alice's request changes bob's password, new credential works
  and old fails). The generic L3 probe requires a learned write endpoint
  associated with an owned resource identifier/ownership mapping; this
  endpoint returns HTTP 204 with no resource identifier and its alphabetic
  username path segment is not parameterised. It is reported as FN, not forced
  through a target-specific rule.
- **Unsupported laws NOT EVALUATED:** L1 and L4-L7; VAmPI's admin mass
  assignment (L4), debug credential disclosure (L7), SQL injection/user
  enumeration, login enumeration/JWT handling, and admin-only user deletion
  were not evaluated.
- **Precision/recall not computed** from an incomplete/scoped ground truth.
- **Resource naming quirk:** `/books/v1/{book_title}` includes a digit-bearing
  `v1` segment, so current generic inference produces resource keys such as
  `{id}:<book-title>`; ownership confirmation and replay still work.
- **VAmPI seeder flakiness:** upstream `/createdb` randomly seeds three demo
  books from titles `bookTitle0..99`; a collision can return HTTP 500. The
  disposable runner retries `/createdb` (drop/recreate) before clearing demo
  rows and seeding generated identities.
- **Screenshot-free local product limits:** adoption docs describe real
  behavior only; no general real-world detection rate is claimed. L5
  PostgreSQL remains partial; L7 logs/metrics are PostgreSQL-only; L7
  background jobs are unsupported.
- **External evaluation matrix is small and author-run:** one external app,
  two variants, six decisions.

## Blockers

- **Independent adopter validation is BLOCKED:** no unaffiliated developer has
  installed Mīzān and evaluated their own application. This requires a real
  external participant and cannot be fabricated by an author-run evaluation.
- CI runs on draft PR #24; mandatory stages remain deterministic and
  self-contained and the opt-in external-target job is skipped by design.
  Local verification is recorded above.

## Commit and PR

- Implementation commit: `20a0693845904962ab5a490c8e2414f71dd00816`
  (`feat(validation): Phase 3 adoption readiness and VAmPI evaluation harness`)
- Evaluation artifacts and report commit:
  `7122dbf5671fadff9ff6fe6821adfaee41223327`
  (`docs(phase3): record VAmPI evaluation evidence and adoption report`)
- Draft PR: https://github.com/Toufiqtoufiqbo/mizan/pull/24
- The branch is intentionally not merged into `main`.
