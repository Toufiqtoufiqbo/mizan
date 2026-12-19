# Troubleshooting

Every failure below should stop the scan loudly. A setup or execution error is
never a clean security result.

## Manifest / CLI errors

**`validation manifest error: ... unknown top-level fields`**
The manifest is strict. Check for typos or unsupported fields. Supported
top-level fields are `version`, `launch`, `spec`, `variants`, `identities`,
`required_identities`, `auth`, `exclude_paths`.

**`required identities are not declared`**
Every name in `required_identities` (default `alice`, `bob`) must exist under
`identities`.

**`validation manifest error: ... launch.variant_values must name exactly ...`**
When `variant_values` is present it must contain every declared variant name
and no others, with non-empty string values.

**`validation manifest error: ... must start with '{fixture}' or '{workspace}'`**
`launch.workdir`, `launch.database.path` and `spec.path` placeholders must stay
inside the fixture/workspace. Do not use absolute paths, drive letters or
`..` to escape.

**`the default PostgreSQL fixture exists only in a source checkout; pass --fixture ...`**
The `postgres-twin` demo fixture is not shipped in the wheel. Install from a
source checkout or pass `--fixture <path-to-postgres-store>` explicitly.

## Build / install

**`ModuleNotFoundError: yaml`**
Reinstall Mīzān so its declared `PyYAML` dependency is installed. In editable
development installs run `python -m pip install -e .`.

**`mizan demo` cannot find `demo/openapi.json`**
Use a current wheel/sdist (the demo OpenAPI document is package data) or an
editable source install. Rebuild with `uv build`/`python -m build` after
changing package data.

**`{python}` starts the wrong interpreter**
`{python}` is the interpreter running Mīzān, not necessarily the target
application's virtual environment. For a target with separate dependencies,
put the target interpreter's path in the manifest command (as the VAmPI
evaluation harness does) or run the harness from the target environment.

## Launch and health

**`the application did not answer on ... within ...s`**
Check the command, `workdir` and `health_path`. Because `workdir` defaults to
the temporary workspace, applications that resolve files relative to their
checkout must set `"workdir": "{fixture}"`. Increase `health_timeout` for slow
starters.

**Application listens on the wrong port**
Set `port_env` to the exact variable the application reads (environment
variables are case-sensitive; the VAmPI target reads lowercase `port`). The
twin also exports `MIZAN_PORT`; if the application supports neither, use a
command-line `{port}` placeholder instead.

**SQLite database not found or wrong location**
By default the database is `<workspace>/<filename>`. If the application hard
codes its database path, use `"database": {"backend": "sqlite", "path":
"{fixture}/relative/database.db"}`. The parent directory is created and the
path must stay inside `{fixture}` or `{workspace}`.

**PostgreSQL target does not connect**
Use `{"backend": "postgres", "env": "YOUR_DSN_VARIABLE", "schema": "public"}`.
The harness creates one disposable database per scan and sets the named
environment variable. Install the driver with `pip install '.[postgres]'`, or
ensure `pgserver` is available; `MIZAN_VALIDATION_POSTGRES_DSN` can point at a
disposable local server.

## Authentication

**`could not authenticate: alice, bob` / missing identities**
The manifest credentials must match a real login on the target. Wrong
passwords are a setup error, not a clean result. Verify that the target has
seeded the declared identities before `scan_application` authenticates them
(use the `observer` callback).

**Login path or payload differs from `/login`**
Declare the `auth` contract: `login_path`, `method`, `username_field`,
`password_field`, `token_field`, `header_name`, `scheme`. The token field may
be a dotted path (`data.token`) for envelope responses. Set `scheme` to the
exact prefix the application expects; use `""` only for a raw token header.

**Tokens expire during a long scan**
Short-lived tokens can expire between bootstrap and attack/replay. For a
disposable local target configure a longer lifetime in the manifest
environment (for example VAmPI's `tokentimetolive`), without modifying the
target source.

**Target ignores the Authorization header**
Check `auth.header_name` and `auth.scheme`. The same contract is used for
learning requests, probes and replay, so fixing the manifest fixes all three.

## Learning and exclusions

**Learning wipes the database or leaks credentials into traffic**
Add the endpoint's OpenAPI path template to `exclude_paths` (for example
`/createdb`, `/users/v1/_debug`, `/users/v1/register`). The login path is
excluded automatically. Excluded paths are not learned and therefore not
probed.

**Learning changes identities or creates records**
Learning exercises operations that take no required path parameters. Destructive
`DELETE` operations are skipped by default. If a creating operation is not
appropriate for learning, exclude it or make sure the disposable state can
tolerate it. Never run against production data.

## Findings, replay and coverage

**No findings but verdict is `INCONCLUSIVE`**
The scan could not establish enough coverage: no eligible checks, unresolved
ownership, an inconclusive check, or a budget that ran out. Inspect
`coverage`, `ownership.inconclusive_checks` and
`ownership.unconfirmed_owner_hints`. Do not report an inconclusive scan as
clean.

**A finding is reported but replay does not reproduce**
Check that the target state was not changed between the scan and replay
(`replay_findings=True` replays against the running twin before it is
stopped), that the owner identity is usable, and that the finding's evidence
is complete. Replay failures must be reported, not hidden.

**A known vulnerability is not reported (false negative)**
The generic L2/L3 probes need learned traffic with an owned resource
identifier and (for L3) a persisted write mapped to that resource. Endpoints
that return no resource identifier/owner mapping, or that are excluded from
learning, cannot be probed. For identity/account rows, declare an identity
endpoint/field in `mizan-relationships.json`; write ownership is then
established only for unique mapped identity rows and only observed
cross-identity write principals are replayed. Record missing metadata or
unmapped operations as false negatives/inconclusive limitations; do not add
an application-specific branch to the engine.

**Replay says the write was not confirmed for a 204 endpoint**
L3 replay first tries an HTTP readback as the owner. If the endpoint has no
readable representation, it restores the pre-attack Twin baseline and verifies
the same table/row/column change through the database attributor. Ensure the
scan has a baseline snapshot/attributor (validation runs do); a target without
a supported evidence provider cannot confirm write-only effects and fails
closed.

**Resource names look unusual**
Templates are inferred from paths; conventional version segments such as `v1`
are no longer treated as identifiers, so `/books/v1/{id}` names the `books`
collection. More complex nested resource shapes may still map imperfectly;
resource naming is a generic inference heuristic, not a full API model.

**`relationship contract error`**
The supplied `mizan-relationships.json` is present and malformed; strict
validation fails closed instead of silently ignoring it. Check declared
tables/columns against the schema and use a dotted `field` if the identity
endpoint is nested.

## Evidence and reporting

**Passwords or tokens in reports**
Use the harness redaction helpers or build the evidence bundle from redacted
fields. Never copy raw traffic logs, database files, `.env` files or
un-redacted manifests into a repository or ticket. Rotate any disposable
credential that leaks into a log anyway.

**What can I claim from my run?**
See `VALIDATION_PROTOCOL.md`: report raw TP/FP/FN/TN, inconclusive checks,
request coverage, replay, runtime, peak memory and unresolved checks. Leave
precision/recall as `NOT COMPUTED` when ground truth is incomplete or
ambiguous, mark unsupported laws `NOT EVALUATED`, and do not claim independent
adopter validation without an unaffiliated developer's participation.
