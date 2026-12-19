# Phase 3 — clean installation verification report

Date: 2026-12-19
Branch: `phase3/independent-adoption-readiness`
Host: Windows 10.0.19045, PowerShell; build tool `uv 0.13.15`; clean virtual
environments created with Python 3.13.18 (fresh interpreter, no repository
checkout on `sys.path`).

## Build

Commands:

```powershell
uv build --out-dir dist
Get-FileHash dist\mizan-1.0.0-py3-none-any.whl -Algorithm SHA256
Get-FileHash dist\mizan-1.0.0.tar.gz -Algorithm SHA256
```

Results:

```text
Successfully built dist\mizan-1.0.0.tar.gz
Successfully built dist\mizan-1.0.0-py3-none-any.whl

Wheel SHA-256: 62A360E7624771999899FCC0CA909A02DD3A961AA3325A6A27BFB76E26238E20
Sdist SHA-256: 7D283D8924EBF5E3156EF02122C77A349A714CCDA8F2975F7BEA268A182F3787
```

Wheel contents were inspected for the demo OpenAPI document:
`mizan/demo/openapi.json` is present; `mizan/py.typed` is present.

## Wheel clean install (fresh venv, no editable install)

Commands (from a temporary directory outside the repository):

```powershell
$base = "$env:TEMP\opencode\mizan-clean-install"
uv venv --seed $base
& "$base\Scripts\python.exe" -m pip install "dist\mizan-1.0.0-py3-none-any.whl"
```

Result: exit code `0`; installed `mizan-1.0.0` with base dependencies
`PyYAML-6.0.5`, `click-8.5.1`, `requests-2.34.2`, `schemathesis-4.36.4` and
their dependencies (no database driver or server extra installed).

Smoke checks (run from a fresh temporary directory, not the repository):

| Check | Command | Exit | Result |
|---|---|---|---|
| Interpreter | `python --version` | 0 | `Python 3.13.18` |
| Imported from venv | `python -c "import mizan, importlib.metadata, importlib.resources, yaml; print(mizan.__file__); print(importlib.metadata.version('mizan')); print(importlib.resources.files('mizan.demo').joinpath('openapi.json').is_file())"` | 0 | `...\site-packages\mizan\__init__.py`; `1.0.0`; `True` |
| CLI version | `mizan --version` | 0 | `mizan, version 1.0.0` |
| Laws | `mizan laws` | 0 | lists L1-L7 with names/descriptions |
| Demo | `mizan demo --out <temp>\proofs` | 0 | ran bundled demo; 7 proof bundles written (`L2` x2, `L3` x2, `L4` x2, `L5` x1); proof directories exist |
| Installed `postgres-twin` default fixture | `mizan postgres-twin --schema public --allow-disposable` | nonzero | clear Click error: "the default PostgreSQL fixture exists only in a source checkout; pass --fixture <path-to-fixture-directory> explicitly" |

The demo proof directory contained:

```text
L2-alice-read-an-object-owned-by-bob
L2-bob-read-an-object-owned-by-alice
L3-alice-wrote-a-row-owned-by-bob
L3-bob-wrote-a-row-owned-by-alice
L4-alice-created-authority-by-writing-role
L4-bob-created-authority-by-writing-role
L5-the-same-state-transition-was-applied-twice
```

## Sdist clean install (fresh venv)

Commands:

```powershell
$base2 = "$env:TEMP\opencode\mizan-clean-install-sdist"
uv venv --seed $base2
& "$base2\Scripts\python.exe" -m pip install "dist\mizan-1.0.0.tar.gz"
& "$base2\Scripts\python.exe" -c "import mizan, importlib.resources; print(mizan.__version__); print(importlib.resources.files('mizan.demo').joinpath('openapi.json').is_file())"
& "$base2\Scripts\mizan.exe" --version
```

Results: pip built the wheel from the sdist and installed successfully (exit
`0`); import printed `1.0.0` and `True`; CLI printed `mizan, version 1.0.0`.

## Clean-install verdict

- **Wheel install:** PASS (base install, no editable link, bundled demo data
  present, CLI smoke checks pass, installed-package fixture error actionable).
- **Sdist install:** PASS (builds and imports; bundled demo data present; CLI
  works).
- **Reproducibility:** the build command and artifact SHA-256 values are
  recorded above; `PyYAML>=6.0` is declared in wheel metadata and installed
  automatically.
- **Not covered by this report:** optional extras (`postgres`, `redis`,
  `server`) were not installed in the clean venvs; their behavior remains
  covered by the existing packaging/integration tests. CI remains
  deterministic and does not require this external install step.
