# External adopter guide

Mizan's validation harness takes an application that was not written for
Mizan, starts it in a disposable workspace, authenticates explicit test
identities, learns normal traffic through a recording proxy, attacks the L2/L3
authorization laws, and replays every confirmed finding. The application does
not import Mizan and needs no hooks, triggers or source changes. Test
configuration is declarative and lives in `mizan-validation.json` in the
application copy.

## Independence rules

An external evaluation is only meaningful if all of these hold:

1. The target is an independently maintained application, pinned to an exact
   release/commit.
2. Its source is unmodified. Mizan reads its OpenAPI document, speaks ordinary
   HTTP to it, and reads its database file (or before/after PostgreSQL table
   snapshots) for attribution.
3. The target has no Mizan import, middleware, hook or trigger. Record an AST
   check of its Python sources when reporting Python targets.
4. The run uses a disposable copy, a disposable database and generated
   disposable identities. Do not point the harness at production data.
5. The target and its test dependencies are installed in an isolated
   environment. Record the exact version and license in the report.

## Manifest reference (`mizan-validation.json`)

Unknown fields are rejected. Validation happens before the application starts;
a malformed manifest is a setup error, never a silent fallback.

| Field | Required | Meaning |
|---|---|---|
| `version` | yes | Must be `1`. |
| `launch` | yes | How to start, wait for and locate the target database. |
| `spec` | yes | OpenAPI source (`file` or `url`), JSON or YAML. |
| `variants` | yes | Variant name -> expected law identifiers (`[]` for clean). Unknown laws are rejected. |
| `identities` | yes | Explicit test identities: `username`, `password`, non-empty `roles`. |
| `required_identities` | no | Identities that must authenticate; default `["alice", "bob"]`. |
| `auth` | no | Authentication contract; defaults to `POST /login` with `username`/`password` JSON -> `token`. |
| `exclude_paths` | no | OpenAPI path templates that learning must not call. |

### `launch`

| Field | Meaning |
|---|---|
| `command` | Non-empty argument list. Placeholders: `{fixture}` (the application directory), `{database}` (provisioned database), `{variant}` (mapped variant value), `{python}` (the harness Python interpreter), `{port}` (the free port chosen by the twin). |
| `environment` | String -> string overrides. Placeholders are rendered. Ambient variables are inherited. |
| `workdir` | Optional process working directory. Must be `{fixture}` or `{workspace}`, optionally followed by a contained relative subdirectory. Default is the temporary workspace. Use `{fixture}` for applications that resolve files relative to their checkout. |
| `port_env` | Environment variable that receives the chosen port. Default `PORT`; use the exact name the application reads (for example lowercase `port`). |
| `health_path` | Endpoint polled until it answers with a status below 500. Default `/health`. |
| `health_timeout` | Startup timeout in seconds. Must be positive. |
| `variant_values` | Optional mapping from every declared variant name to the string substituted for `{variant}`. Keys must match `variants` exactly. Useful for upstream switches such as `{"secure": "0", "vulnerable": "1"}`. |
| `database` | `{"backend": "sqlite", "filename": "application.sqlite"}` by default, or `{"backend": "sqlite", "path": "{fixture}/database/database.db"}` for an application that hardcodes its database path, or `{"backend": "postgres", "env": "APP_DATABASE_URL", "schema": "public"}`. |

Path-safety rules:

- SQLite `filename` must be a plain file name inside the workspace.
- SQLite `path` and `workdir` must start with `{fixture}` or `{workspace}` and
  may not traverse out with `..`, drive letters or absolute paths. Both are
  checked again when resolved.
- A SQLite path's parent directory is created if needed; replay restores the
  same file.
- `spec.path` with `{fixture}` must stay inside the fixture directory.
- A `url` spec must be an absolute `http(s)` URL or a path relative to the
  running target base URL.

### `spec`

```json
{"kind": "file", "path": "{fixture}/openapi_specs/openapi3.yml"}
```

or

```json
{"kind": "url", "url": "/openapi.json", "timeout": 30}
```

YAML (`.yaml`/`.yml`) and JSON are both accepted. A missing, unreachable,
malformed or non-OpenAPI document is a setup error.

### `auth`

The default contract is:

```json
{
  "login_path": "/login",
  "method": "POST",
  "username_field": "username",
  "password_field": "password",
  "token_field": "token",
  "header_name": "Authorization",
  "scheme": "Bearer"
}
```

- `login_path` must start with `/`.
- `method` is `POST`, `PUT` or `PATCH`.
- `username_field` / `password_field` are the JSON body keys.
- `token_field` may be a dotted path (`data.token`) for enveloped responses.
  A response without a non-empty string token is a failed login.
- `header_name` and `scheme` describe the authenticated session header. The
  same contract is used for bootstrap login, learning requests, authenticated
  probe sessions, replay and owner readback. The login path is automatically
  excluded from learning even if `exclude_paths` does not repeat it.

### `exclude_paths`

List of absolute OpenAPI path templates that learning must not call. Examples:

```json
["/createdb", "/users/v1/login", "/users/v1/_debug", "/users/v1/register"]
```

Use exclusions for seed/reset endpoints, credential exchange, debug endpoints
that disclose secrets, registration endpoints and any endpoint that must not
be mutated during learning. Because probes are driven by learned traffic,
excluded paths are not probed either. Be explicit in the report about which
endpoints were excluded.

### `identities` and `required_identities`

Each identity supplies a username, password and non-empty list of roles. Roles
such as `admin` are treated as privileged and are not used as attackers.
`alice` and `bob` are the default required cross-user identities; a scan that
cannot authenticate every required identity is a setup error (exit non-zero in
`mizan validate`). Passwords in a reported evidence bundle must be redacted;
do not commit real credentials.

### Trusted relationship contract (`mizan-relationships.json`)

Optional metadata can declare an identity endpoint and field, ownership
columns, sharing grants, protected fields and cardinality invariants. For
example, a nested identity field uses a dotted path:

```json
{
  "version": 1,
  "identity": {"endpoint": "/me", "field": "data.username"},
  "ownership": {
    "books": {"source": "database_foreign_key", "column": "user_id", "table": "books"}
  }
}
```

A contract that is present and malformed stops the scan. A contract is trusted
operator metadata, not application instrumentation.

## Running the harness

Directly from Python:

```python
from mizan.validation import scan_application, validate_application

result = scan_application("path/to/app", variant="clean", budget=60, replay_findings=True)
print(result.verdict.value, result.law_types, result.requests.to_dict())
print(result.replays)
```

Gate across all variants:

```python
report = validate_application("path/to/app", budget=60, replay_findings=True)
assert report["passed"], report["checks"]
```

CLI:

```bash
mizan validate path/to/app --budget 60
```

The gate checks: no manifest/setup/execution error, requests were sent, traffic
was recorded, the budget was not exhausted, the expected/unexpected law sets
match exactly, every finding carries complete evidence, and the verdict matches
the scenario. Use `replay_findings=True` in programmatic runs to verify each L2
finding's disclosure and each L3 finding's persisted write.

## What "clean" means

`CLEAN` requires meaningful coverage and every relevant eligible L2/L3 check
resolved to a decision. Zero findings alone is not enough: a scan with no
learned resources, no eligible checks, a truncated budget, or unresolved
ownership is `INCONCLUSIVE` or `ERROR`. Never describe a setup error or an
inconclusive result as a pass.

## Reporting honestly

- Define ground truth independently before scanning, including actor, role,
  ownership, expected decision, law, expected evidence and expected replay.
- Report raw TP/FP/FN/TN, inconclusive results, request coverage, replay
  success, runtime, peak memory and unresolved checks.
- Do not compute precision/recall from incomplete or ambiguous ground truth.
- Mark laws or surfaces you did not evaluate `NOT EVALUATED`.
- Redact tokens, passwords, secrets, cookies and JWTs from reports and evidence
  bundles.
- Distinguish **adoption readiness** (the tooling/docs are usable),
  **independent application evaluation** (Mizan was run against an
  unmodified third-party app) and **independent adopter validation** (an
  unaffiliated developer actually used it). The last cannot be claimed without
  a real unaffiliated participant.

## Known current limits

- External verification in Phases 2-3 covers L2 (read authorization) and L3
  (write authorization). L1 and L4-L7 are `NOT EVALUATED` for external targets
  unless separately configured and tested.
- A generic L3 probe needs a learned write endpoint associated with an owned
  resource identifier/ownership mapping. Natural-key identifiers (username,
  slug), path-only targets, empty/204 write responses and replay through an
  attributed database diff are supported when ownership is confirmed. An
  identity-row target can be write-owned through an explicit
  `identity` declaration in `mizan-relationships.json` (for example
  `{"identity": {"endpoint": "/me", "field": "data.username"}}`); only a
  principal already observed making a successful cross-identity write to that
  target is replayed. Without a confirmed owner or declared identity metadata,
  the endpoint remains a false negative or an explicit inconclusive check; do
  not add a target-specific rule to force detection.
- Without declared identity/ownership metadata, mapping a natural-key resource
  to a database row can turn an otherwise silent unowned profile resource into
  an explicit unresolved L2/L3 check (verdict `INCONCLUSIVE`), which is the
  fail-closed behavior; supply the semantic metadata when appropriate.
- Path templates infer resource type from the nearest collection segment,
  skipping conventional version segments such as `v1`. More complex nested
  resource shapes may still map imperfectly; resource naming is a generic
  inference heuristic, not a complete API model.
- The validation harness has been exercised on Windows locally; CI keeps the
  optional external-service targets optional while default tests stay
  deterministic and self-contained.
