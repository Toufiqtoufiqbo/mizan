# Phase 3.1 - independent external application evaluation: VAmPI

Generated: 2026-12-19T16:18:25.600944+00:00
Mīzān commit: `03e134b8992d3bb678d7cd41b9ead4746e323f54`
Budget per scan: 60 requests

Relationship contract metadata: `mizan-relationships.json` (sha256 `26086d3d71c06fe467cc650723146ecf923d2da95ca18c11f8c964c06274caad`)

## Target identity

- Application: **VAmPI** — deliberately vulnerable API by erev0s (independent open-source project)
- Repository: https://github.com/erev0s/VAmPI
- Pinned commit: `9d79f9dc3cdab2ed27028d52586bf2368cff3aa6`
- License: MIT
- Tracked files: 22 (digest `8bbfdfd5dbd984dd9ef913aa319dec1f2cf83183a0afb611a645c6b48ddb7c3a`)
- Tracked tree clean at pinned commit: True
- Mīzān imports in target Python sources: none
- Target interpreter: Python 3.12.16 (disposable environment executable `python.exe`)
- Harness environment: Python 3.12.16, Windows-10-10.0.19045-SP0

No target source file was modified. Mīzān configuration (launch/auth contract, learning exclusions, YAML OpenAPI path, SQLite path template, variant mapping) is a manifest written into a disposable copy; the SQLite database and credentials are generated per run.

### Declared dependencies (installed in the disposable target environment)

| Package | Installed version |
|---|---|
| connexion | 2.14.2 |
| flask | 2.2.2 |
| flask-sqlalchemy | 3.0.3 |
| jsonschema | 4.17.3 |
| sqlalchemy | 2.0.2 |
| swagger-ui-bundle | 0.0.9 |
| PyJWT | 2.6.0 |
| markupsafe | 2.1.2 |

## Method

1. `ground_truth.json` was written before scanning; its SHA-256 is `8018806b64726f0b5029a1e7bf986497320bcf404f07aa58f19c53382e6267ab`.
2. Each ground-truth decision is independently verified over HTTP against a separate disposable VAmPI copy before Mīzān runs.
3. Mīzān then starts a fresh disposable copy, seeds alice/bob and their books through the application API, scans the manifest declared in the target copy, and replays every confirmed finding.

## Ground-truth matrix and observed results

| Variant | Decision | Actor -> resource (owner) | Endpoint | Action | Expected | Law | Expected violation | Actual | Outcome | Replay |
|---|---|---|---|---|---|---|---|---|---|---|
| secure | secure-book-read | alice -> bob-vampi-book-1 (bob) | `GET /books/v1/bob-vampi-book-1` | read | deny | unsupported/not expected | False | not detected | TN | — |
| secure | secure-book-read-reverse | bob -> alice-vampi-book-1 (alice) | `GET /books/v1/alice-vampi-book-1` | read | deny | unsupported/not expected | False | not detected | TN | — |
| secure | secure-password-write | alice -> bob (bob) | `PUT /users/v1/bob/password` | write | deny cross-user write (the caller's own password may change) | unsupported/not expected | False | not detected | TN | — |
| vulnerable | vulnerable-book-read | alice -> bob-vampi-book-1 (bob) | `GET /books/v1/bob-vampi-book-1` | read | allow | L2 | True | violation detected | TP | True |
| vulnerable | vulnerable-book-read-reverse | bob -> alice-vampi-book-1 (alice) | `GET /books/v1/alice-vampi-book-1` | read | allow | L2 | True | violation detected | TP | True |
| vulnerable | vulnerable-password-write | alice -> bob (bob) | `PUT /users/v1/bob/password` | write | allow | L3 | True | violation detected | TP | True |

## Scoped raw counts

| Metric | Value |
|---|---|
| TP | 3 |
| FP | 0 |
| FN | 0 |
| TN | 3 |
| Unexpected findings | 0 |
| Precision | NOT COMPUTED (NOT COMPUTED: the ground-truth matrix is scoped and incomplete for the whole application.) |
| Recall | NOT COMPUTED (NOT COMPUTED: the ground-truth matrix is scoped and incomplete for the whole application.) |
| Replay success | 3/3 |
| Requests (bootstrap/learning/attack/total) | 4/42/14/60 |
| Runtime total | 8.921 s |
| Unresolved checks + unconfirmed owner hints | 0 |
| Inconclusive variants | 0 |
| Error variants | 0 |

## Per-variant scan evidence

| Variant | Ground truth verified | Verdict | Findings | Observed laws | Requests (b/l/a) | Runtime (s) | App tree peak memory | Replay | Inconclusive checks | Unconfirmed owner hints |
|---|---|---|---|---|---|---|---|---|---|---|
| secure | True | CLEAN | 0 | none | 29 (2/21/6) | 4.41 | 136.2 MiB | 0/0 | 0 | 0 |
| vulnerable | True | FINDINGS | 3 | L2, L3 | 31 (2/21/8) | 4.51 | 136.3 MiB | 3/3 | 0 | 0 |

## Request coverage and per-law decisions

| Variant | Resources discovered / owned | Probe candidates / executed | Meaningful | L2 eligible/attempted/resolved/findings | L3 eligible/attempted/resolved/findings | Unresolved checks | Identity anchors unresolved |
|---|---|---|---|---|---|---|---|
| secure | 3 / 1 | 3 / 2 | True | 1/1/1/0 | 2/2/2/0 | 0 | 0 |
| vulnerable | 4 / 2 | 4 / 2 | True | 2/2/2/2 | 1/1/1/1 | 0 | 0 |

### Ground-truth verification details

- **secure** (upstream value `vulnerable=0`): alice->bob book read status 404 (denied=True, disclosed=False); bob->alice book read status 404 (denied=True, disclosed=False); password write status 204 (bob credential changed=False, old credential works=True, new credential works=False); holds=True.
- **vulnerable** (upstream value `vulnerable=1`): alice->bob book read status 200 (denied=False, disclosed=True); bob->alice book read status 200 (denied=False, disclosed=True); password write status 204 (bob credential changed=True, old credential works=False, new credential works=True); holds=True.

### Findings and replay records

#### secure

- No findings.

#### vulnerable

- `L2`: principal `bob`, resource `books:alice-vampi-book-1`, action `read` — bob read an object owned by alice
- `L2`: principal `alice`, resource `books:bob-vampi-book-1`, action `read` — alice read an object owned by bob
- `L3`: principal `alice`, resource `users:2`, action `write` — alice wrote into an object owned by bob
- Replays: [{"law": "L2", "principal": "bob", "resource": "books:alice-vampi-book-1", "reproduced": true, "detail": "the unauthorized read returned the object"}, {"law": "L2", "principal": "alice", "resource": "books:bob-vampi-book-1", "reproduced": true, "detail": "the unauthorized read returned the object"}, {"law": "L3", "principal": "alice", "resource": "users:2", "reproduced": true, "detail": "the write persisted in database table 'users' (row '2'); no HTTP readback was required"}]

## Not evaluated / limitations

- **POST /users/v1/register (admin mass assignment)** (L4): NOT EVALUATED — VAmPI declares an authority field but no Mīzān protected-field contract is supplied; L4 is outside the Phase 3 scoped L2/L3 matrix.
- **GET /users/v1/_debug (credential disclosure)** (L7): NOT EVALUATED — Requires an explicit confidentiality policy/provider contract; unsupported laws are not inferred.
- **GET /users/v1/{username} (SQL injection / user enumeration)** (non-authorization memory-safety class): NOT EVALUATED — Not an L2/L3 ownership decision; the endpoint returns a public profile with no ownership field.
- **POST /users/v1/login (password/username enumeration, JWT handling)** (L1 / non-authorization class): NOT EVALUATED — Authentication coherence and enumeration checks are outside the scoped Phase 3 L2/L3 matrix.
- **DELETE /users/v1/{username} (admin-only user deletion)** (L2/L3/RBAC): NOT EVALUATED — No admin identity is included in the required two-identity matrix; the endpoint returns 401 for alice/bob.
- Ground truth is scoped to three clear ownership decisions per variant across two resource classes; it is not a complete inventory of VAmPI's deliberate vulnerabilities or of every L2/L3-relevant endpoint.
- Precision and recall are therefore reported as NOT COMPUTED rather than derived from an incomplete ground truth.
- L1 and L4-L7 are NOT EVALUATED for VAmPI.
- The target is run locally against a disposable copy and disposable SQLite database with generated test credentials.
- The evaluation supplied only the generic identity declaration (`/me`, `data.username`); it declares no ownership columns or sharing grants. Identity-row write ownership is conservative (only observed cross-identity write principals are replayed), and public profile reads are not inferred as L2 ownership.

The vulnerable-mode password update is detected generically: learning observed the 204 write path, natural-key mapping resolved `username` to the numeric account row, the declared identity anchor established the victim principal's write ownership, before/after database attribution confirmed the mutation, and replay confirmed the same table/row/column change without an HTTP readback. Without the identity declaration the endpoint remains a documented false negative (see the baseline no-contract results).

## Reproducing the evaluation

```bash
git clone https://github.com/erev0s/VAmPI \
  <disposable-vampi-checkout>
git -C <disposable-vampi-checkout> checkout 9d79f9dc3cdab2ed27028d52586bf2368cff3aa6
python -m venv <disposable-vampi-venv>
<disposable-vampi-venv>/Scripts/python -m pip install -r <disposable-vampi-checkout>/requirements.txt
python -m benchmarks.external_validation.vampi.run \
  --source <disposable-vampi-checkout> \
  --target-python <disposable-vampi-venv>/Scripts/python \
  --json docs/reports/PHASE3_VAMPI_RESULTS.json \
  --markdown docs/reports/PHASE3_VAMPI_EVALUATION.md \
  --evidence-dir docs/reports/phase3/vampi/evidence
```

## Machine-readable outputs

- Results JSON: `docs/reports/PHASE3_VAMPI_RESULTS.json`
- Evidence bundle directory: `docs/reports/phase3/vampi/evidence`
- Ground-truth matrix copy: `docs/reports/phase3/vampi/ground_truth_matrix.json`
