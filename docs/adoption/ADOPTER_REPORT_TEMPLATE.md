# Independent adopter report template

Use this template when reporting an external evaluation or adopter experience.
Copy it into your own repository/report; do not commit secrets or raw traffic.

## 1. Claim classification

Choose exactly what is being claimed:

- [ ] Adoption readiness (install/run evidence only)
- [ ] Independent application evaluation (third-party app, unmodified)
- [ ] Independent adopter validation (unaffiliated developer used it)
- [ ] Blocked (state which evidence is missing)

## 2. Environment

| Item | Value |
|---|---|
| Mīzān version / commit | |
| Installation method (wheel/sdist/editable) and Python version | |
| Operating system / architecture | |
| Target application and version/commit | |
| Target license | |
| Target runtime and dependency versions | |
| Target source digest / independence check | |
| Exact commands run (or script path) | |

## 3. Independence checklist

- [ ] Target is independently maintained and pinned to an exact commit/release.
- [ ] Target source was not modified; no Mīzān imports, hooks, middleware,
      triggers or instrumentation.
- [ ] Disposable copy, disposable database and generated disposable identities.
- [ ] No production credentials or data used.
- [ ] No secrets in the repository, logs, reports or evidence bundle.

## 4. Manifest summary (redact credentials)

```json
{
  "version": 1,
  "launch": {
    "command": ["..."],
    "environment": {},
    "workdir": "{fixture}",
    "port_env": "PORT",
    "health_path": "/health",
    "database": {"backend": "sqlite", "filename": "application.sqlite"}
  },
  "spec": {"kind": "file", "path": "{fixture}/openapi.json"},
  "variants": {},
  "auth": {},
  "exclude_paths": [],
  "identities": {"alice": {"username": "alice", "password": "[REDACTED]", "roles": ["user"]}},
  "required_identities": ["alice", "bob"]
}
```

Record any relationship contract (`mizan-relationships.json`), excluded
endpoints and why they were excluded.

## 5. Ground-truth matrix (defined before scanning)

| Decision ID | Variant | Actor (role) | Resource (owner) | Endpoint | Action | Expected decision | Expected law | Expected violation | Expected evidence | Expected replay |
|---|---|---|---|---|---|---|---|---|---|---|
| | | | | | | | | | | |

Independently verify each row before scanning (describe method and result).

Out of scope / ambiguous surfaces:

| Surface | Law | Status (`NOT EVALUATED` / ambiguous) | Reason |
|---|---|---|---|
| | | | |

## 6. Results

### Per variant

| Variant | Verdict | Findings | Law types | Requests (bootstrap/learning/attack/total) | Budget exhausted | Runtime (s) | Peak app-tree memory | Replay (success/attempted) | Inconclusive checks | Unconfirmed owner hints |
|---|---|---|---|---|---|---|---|---|---|---|
| | | | | | | | | | | |

### Per-law coverage

| Variant | Law | Eligible | Attempted | Resolved | Findings | Inconclusive | Skipped/not exercised reason |
|---|---|---|---|---|---|---|---|
| | L2 | | | | | | |
| | L3 | | | | | | |

### Ground-truth comparison (raw counts)

| Metric | Count |
|---|---|
| TP | |
| FP | |
| FN | |
| TN | |
| Unexpected findings | |
| Inconclusive variants | |
| Replay success | |
| Unresolved checks | |
| Precision | NOT COMPUTED / value (only if ground truth is complete and unambiguous) |
| Recall | NOT COMPUTED / value (only if ground truth is complete and unambiguous) |

For each FP/FN, record the decision ID, observed behavior, expected behavior and
limitation/root cause.

## 7. Limitations and blockers

- Supported laws/scenarios evaluated:
- Unsupported/unexercised laws (`NOT EVALUATED`):
- Known probe/model limitations observed:
- Ambiguities in ground truth:
- Blocker for independent adopter validation (if any):

## 8. Evidence bundle

List paths and SHA-256 hashes:

- [ ] Results JSON:
- [ ] Ground-truth matrix JSON:
- [ ] Redacted evidence per variant:
- [ ] Report Markdown:
- [ ] Clean-install/build evidence:
- [ ] Redaction check performed (command/result):

## 9. Verdict

- Adoption readiness: PASS / FAIL / NOT CLAIMED - reason
- Independent application evaluation: PASS / PARTIAL / FAIL - reason (raw counts, no overclaim)
- Independent adopter validation: PASS / BLOCKED - reason
- Overall Phase 3 / evaluation verdict:
- Commit SHA / PR URL:
