# Phase 3 — repository adoption audit

Date: 2026-12-19
Branch: `phase3/independent-adoption-readiness`
Baseline: `main` at `c6fb050638c78cf2482857ea641d76218653f012`.
Scope: audit the repository for adoption blockers, fix harness defects with
regression tests, and prepare the independent external-application evaluation.
No new laws or engine features were added beyond the minimal generic harness
capabilities required by the external target.

## What was inspected

- Packaging and installation: `pyproject.toml`, package data, wheel/sdist
  contents, installed-package CLI paths, `mizan demo`, optional extras.
- Validation harness: manifest schema and strict validation, spec resolution,
  launch contract, authentication, learning exclusions, replay, gate checks,
  path safety, request accounting and evidence/replay completeness.
- Engine/target integration: `Target` sessions, `engine._principal_of` header
  handling, ownership discovery identity anchors, `learn_from_spec` headers and
  exclusions.
- Documentation and claims: `README.md`, `ROADMAP.md`,
  `POST_V1_TECHNICAL_DEBT.md`, `MIZAN_V1_CAPABILITY_MATRIX.md`, Phase 2 report
  and benchmark outputs, CI stages.
- Candidate external targets: evaluated VAmPI (`erev0s/VAmPI`) as an
  independently maintained, MIT-licensed, deliberately vulnerable Flask API
  with real ownership (`books.user_id -> users.id`), an upstream vulnerability
  switch and an OpenAPI 3 YAML contract. Docker-only candidates were excluded
  because Docker is unavailable in this environment.

## Defects and adoption gaps found

1. **Installed package omitted `mizan/demo/openapi.json`**, so a clean wheel
   install could fail when `mizan demo` needed the bundled specification.
2. **No non-editable clean-install path was documented or verified**; README
   only showed editable installs and there was no `docs/adoption/` package.
3. **Installed `mizan postgres-twin` default fixture path pointed outside the
   installed package** and failed with a generic error.
4. **Validation authentication was hard-coded**: `_login` assumed
   `POST /login` with `{username, password}` returning `token`; replay and
   learning sessions hard-coded `Authorization: Bearer`; `Target.session_for`
   and `engine._principal_of` assumed the same. This blocked applications with
   different login paths, token field names, header names or schemes.
5. **Learning exclusions were hard-coded to `("/login",)`** in
   `scan_application`; a manifest could not exclude seed/reset, debug or
   registration endpoints that would destroy seeded identities or leak
   credentials into traffic.
6. **Launch contract lacked generic path/environment controls** needed by
   applications that resolve files relative to their checkout, read a
   non-uppercase port variable, hard-code their SQLite path, or map a logical
   variant to an upstream switch value (`vulnerable=0/1`).
7. **OpenAPI YAML was not supported** by `resolve_spec` (only JSON); VAmPI
   publishes `openapi_specs/openapi3.yml`. `learning.load_spec` handled YAML
   only by suffix and did not fall back for JSON-named YAML files.
8. **Nested identity response fields were not supported** in
   `discover_anchors`: the contract identity field only read a top-level key,
   while VAmPI's `/me` returns `{"data": {"username": ...}}`.
9. **Evidence and reporting were missing a Phase 3 adoption/evaluation
   package**: no ground-truth matrix, redacted evidence bundle, VAmPI runner,
   or adopter-facing protocol/template/troubleshooting docs.

## Fixes implemented (generic, no target-specific engine branch)

- `pyproject.toml`: declared `PyYAML>=6.0` and included
  `demo/openapi.json` in package data.
- `src/mizan/validation.py`:
  - `resolve_spec` / `_parse_openapi_text` parse JSON or YAML for file and URL
    specs, with explicit errors for malformed documents.
  - Manifest schema additions: `auth` contract, `exclude_paths`; launch fields
    `workdir`, `port_env`, `variant_values`, SQLite `database.path`; strict
    validation for every field, unknown-field rejection, exact variant mapping
    keys, and contained path-template checks for `{fixture}`/`{workspace}`
    (rejecting `..`, drive letters and absolute escapes).
  - `_login`, `_authenticate`, `replay_finding`, `scan_application`,
    `Target` construction and learning use the declared auth contract; the
    login path plus manifest `exclude_paths` are excluded from learning.
  - SQLite path provisioning resolves and verifies contained `{fixture}` or
    `{workspace}` templates; launch `workdir`, `port_env`, `variant_values`
    are applied; PostgreSQL behavior is unchanged.
  - `Builder`/`LaunchSpec.with_environment` preserves new fields.
- `src/mizan/learning.py`: auth header/scheme parameters (defaults unchanged)
  and YAML fallback in `load_spec`.
- `src/mizan/target.py` + `src/mizan/engine.py`: configurable auth header and
  scheme for authenticated sessions and identity attribution; defaults keep
  `Authorization: Bearer`.
- `src/mizan/ownership.py`: dotted identity field path support in
  `discover_anchors` (e.g. `data.username`).
- `src/mizan/cli.py`: extracted `_resolve_postgres_fixture`; installed package
  gives an actionable `--fixture` error instead of an undocumented missing
  path.
- `benchmarks/external_validation/vampi/`: pinned target runner, manifest
  template, pre-defined ground-truth matrix, independent HTTP verification of
  ground truth, redacted evidence generation, machine-readable JSON and
  Markdown report.
- `docs/adoption/`: `QUICKSTART.md`, `EXTERNAL_ADOPTER_GUIDE.md`,
  `VALIDATION_PROTOCOL.md`, `TROUBLESHOOTING.md`, `ADOPTER_REPORT_TEMPLATE.md`.
- Reports: this audit, clean-install report, VAmPI evaluation report and raw
  results, Phase 3 independent-adoption report, plus roadmap/debt/capability
  updates.

## Regression tests added

- `tests/test_validation_manifest.py`: strict manifest parsing for `auth`,
  `exclude_paths`, `workdir`, `port_env`, `variant_values`, SQLite `path`
  security (traversal/absolute/both-fields/allow-root), auth login/nested
  token extraction, target session header, learning auth header and
  exclusions, YAML resolution and YAML loader, malformed YAML errors.
- `tests/test_target.py`: custom auth header/scheme session construction.
- `tests/test_ownership_graph.py`: dotted identity field anchor test.
- `tests/test_cli_validation_commands.py`: installed/missing PostgreSQL
  fixture resolution error is actionable.
- `tests/test_phase3_vampi.py`: offline tests for the manifest template,
  placeholder substitution/redaction, pinned ground-truth matrix shape, raw
  TP/FP/FN/TN comparison including unexpected findings, JWT/secret redaction,
  and harness location outside target source.
- Existing launch/manifest/fail-closed/packaging tests continue to pass.

## Determinism and safety preserved

- No new mandatory external-service CI stage was added; VAmPI evaluation is an
  explicit optional local command. Default CI remains deterministic and
  self-contained.
- Path containment, explicit credentials, fail-closed setup errors, budget
  accounting, evidence validation, replay and PostgreSQL behavior were kept;
  no hidden defaults were introduced.
- Evidence redaction removes tokens, passwords, secrets, cookies, credentials
  and JWT-shaped strings; generated disposable credentials are never written to
  checked-in outputs.
- The VAmPI target source is copied from tracked files only and verified clean
  at the pinned commit before each evaluation.
