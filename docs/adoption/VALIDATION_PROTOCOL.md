# Validation protocol

This protocol defines how a Mīzān external evaluation is designed and reported.
Its purpose is to keep claims honest: a finding is only real when it is proven,
a clean scan is only clean when the required checks ran and were decided, and
a "result" is never manufactured from an incomplete ground truth.

## 1. Classify the claim

Use three distinct labels in every report:

| Label | What it means | Can it be claimed by an in-repo maintainer? |
|---|---|---|
| **Adoption readiness** | Installation, documentation, manifests, replay and gating work for an external target. | Yes, with clean-install and evaluation evidence. |
| **Independent application evaluation** | Mīzān was run against an unmodified, independently maintained third-party application. | Yes, when the target is external, pinned and unmodified. |
| **Independent adopter validation** | An unaffiliated developer independently installed Mīzān and used it on their own application. | Only with evidence of that developer's participation; otherwise mark `BLOCKED`. |

An author-run evaluation of an open-source application is independent
*application evaluation*, not independent *adopter validation*.

## 2. Pin and inspect the target

Before running:

1. Record repository URL, license, exact commit SHA and date.
2. Verify the checkout HEAD equals the pinned commit and tracked files are
   unmodified.
3. Record the target runtime and exact dependency versions.
4. Check that the target contains no Mīzān import, hook, middleware, trigger
   or instrumentation. For Python, inspect the AST of all `.py` files.
5. Record a digest of tracked source files.
6. Record or copy only into a disposable location; never modify the pinned
   checkout.
7. State the target's own upstream switch/mode (for example an environment
   variable) and how variant names map to it.

## 3. Define ground truth before scanning

Create a ground-truth file before running the scan. For every scoped decision
record:

- unique decision ID;
- variant/environment mode;
- actor identity and role;
- resource type and public identifier;
- authoritative owner;
- endpoint (OpenAPI template and concrete request);
- action (`read`, `write`);
- expected decision (allow/deny);
- expected law (`L2`, `L3`, or none);
- whether a violation is expected;
- expected evidence (status code, fields, persisted state);
- expected replay behavior;
- rationale/source of truth.

Also record what is out of scope or ambiguous. Verify each ground-truth
decision independently (for example with a direct HTTP script against a
separate disposable copy) before running Mīzān. The verification must use the
application's own HTTP contract and disposable data, not Mīzān internals.

Never edit ground truth after observing scan results. If the matrix was
incomplete, label the run exploratory and restart with a fresh evaluation run
and a complete, independently justified matrix.

## 4. Run the evaluation safely

- Use a disposable copy of the target and a disposable database per variant.
- Generate disposable credentials per run; do not commit them.
- Declare authentication and exclusions in the manifest; never add
  target-specific branches to the engine.
- Keep the scan within an explicit request budget; record bootstrap, learning
  and attack counts separately.
- Request finding replay (`replay_findings=True`) and record every replay.
- Collect runtime and peak application-tree memory while the target is alive.
- Record actual commands, exit codes, Mīzān commit, target commit, platform and
  Python versions.
- Redact evidence bundles: remove tokens, passwords, secrets, cookies,
  credentials and JWT-shaped strings; avoid committing raw traffic logs or
  database files.

## 5. Compare and report

Report these raw quantities:

| Quantity | Definition |
|---|---|
| TP | Expected violation present and detected with matching law/endpoint/principal. |
| FP | Violation reported where ground truth expects none, or a finding not corresponding to a true expected violation. |
| FN | Expected violation present but not detected. |
| TN | Expected non-violation and no finding reported for it. |
| Inconclusive | Scan/check could not reach a decision; never counted as clean. |
| Request coverage | Bootstrap / learning / attack / total requests, budget exhaustion, resources discovered/owned, eligible/attempted/resolved checks per law. |
| Replay success | Confirmed findings that reproduced / replay attempts. |
| Runtime | Per-variant and total wall-clock seconds. |
| Peak memory | Summed peak process-tree working set/RSS with the measurement note. |
| Unresolved checks | Inconclusive checks and unconfirmed ownership hints, with reasons. |

Rules:

- Do **not** compute precision or recall when ground truth is incomplete,
  ambiguous, or scoped to a subset of the application's surfaces. Report
  `NOT COMPUTED` and the reason; raw TP/FP/FN/TN for the scoped matrix is
  still required.
- Mark every law not exercised as `NOT EVALUATED` (for example L1 and L4-L7 on
  an L2/L3-only evaluation).
- Explain each FP/FN honestly. A real vulnerability that the generic probe
  cannot model is a false negative and a coverage limitation; do not add a
  target-specific rule to force detection.
- State blockers separately. If no unaffiliated developer participated,
  independent adopter validation is `BLOCKED`.

## 6. Minimum evidence bundle

A reproducible evaluation directory contains:

- target identity JSON/record (repo, commit, license, dependency versions,
  source digest, independence check);
- ground-truth matrix (machine-readable) and its SHA-256;
- per-variant results JSON with manifest configuration (secrets redacted),
  requests, coverage, verdict, findings, replays, ownership/inconclusive
  checks, runtime and memory;
- redacted evidence files per variant;
- report in Markdown with reproduction commands;
- clean-install/build evidence if adoption readiness is claimed.

## 7. Phase 3 reference implementation

The VAmPI evaluation in `benchmarks/external_validation/vampi/` implements this
protocol. Its outputs are:

- `docs/reports/PHASE3_VAMPI_EVALUATION.md`
- `docs/reports/PHASE3_VAMPI_RESULTS.json`
- `docs/reports/phase3/vampi/ground_truth_matrix.json`
- `docs/reports/phase3/vampi/evidence/secure.json`
- `docs/reports/phase3/vampi/evidence/vulnerable.json`
