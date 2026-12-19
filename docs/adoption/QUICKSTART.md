# Quickstart

This guide gets a new user from a clean Python environment to a verified install
and a first validation run. Only scan applications you own or are authorised to
test.

## 1. Install

Prerequisite: Python 3.11 or newer. From a source checkout:

```bash
python -m venv .venv
# Windows: .venv\Scripts\python -m pip install .
# POSIX:   .venv/bin/python -m pip install .
```

Or install a built wheel/sdist:

```bash
python -m pip install dist/mizan-1.0.0-py3-none-any.whl
```

The base install includes `click`, `requests`, `PyYAML` and `schemathesis` and
does not install a database driver or web server. Add extras only for the
feature you use:

```bash
python -m pip install '.[postgres]'   # PostgreSQL backend
python -m pip install '.[redis]'      # Redis L7 evidence
python -m pip install '.[server]'     # control plane and self-scan
```

Verify the install:

```bash
mizan --version
mizan laws
mizan demo --out mizan-proofs
```

`mizan demo` runs against the bundled deliberately vulnerable API and writes
one proof bundle per proven finding. It does not need a network connection.

## 2. Validate an application with a manifest

The validation harness starts the application itself, authenticates declared
test identities, learns normal traffic, probes L2/L3, and can replay every
finding. Add `mizan-validation.json` next to the application (or point
`--fixture`/the validate command at the directory that contains it). A minimal
manifest:

```json
{
  "version": 1,
  "launch": {
    "command": ["{python}", "{fixture}/app.py", "--port", "{port}"],
    "workdir": "{fixture}",
    "port_env": "port",
    "health_path": "/health",
    "health_timeout": 30,
    "database": {"backend": "sqlite", "filename": "application.sqlite"}
  },
  "spec": {"kind": "file", "path": "{fixture}/openapi.json"},
  "variants": {"clean": [], "read": ["L2"], "write": ["L3"]},
  "identities": {
    "alice": {"username": "alice", "password": "alice-secret", "roles": ["user"]},
    "bob": {"username": "bob", "password": "bob-secret", "roles": ["user"]}
  },
  "required_identities": ["alice", "bob"]
}
```

The file above is an example only: never use shared or production credentials.
Generate disposable identities and a disposable database for every run.

Run the gate:

```bash
mizan validate <application-directory> --budget 60
```

A malformed manifest, a failed login, a missing OpenAPI document, an escaped
path, an exhausted budget or an unresolved required check is a setup error or
an inconclusive result - never a clean pass.

## 3. Where to go next

- [EXTERNAL_ADOPTER_GUIDE.md](EXTERNAL_ADOPTER_GUIDE.md) - full manifest
  reference, authentication contracts, exclusions, YAML specs and safety rules.
- [VALIDATION_PROTOCOL.md](VALIDATION_PROTOCOL.md) - how to define ground truth
  and report results honestly.
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md) - common setup errors and fixes.
- [ADOPTER_REPORT_TEMPLATE.md](ADOPTER_REPORT_TEMPLATE.md) - a report template
  for an independent adopter.
- `docs/reports/PHASE3_INDEPENDENT_ADOPTION_REPORT.md` - the Phase 3 evidence
  and verdict.
