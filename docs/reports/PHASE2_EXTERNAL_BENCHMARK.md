# External validation benchmark (Phase 2)

Generated: 2026-12-19T11:31:35.035857+00:00
Repository commit: `54affc46fa88eb6a8a1b80d776e7e8e73efde764` (dirty=True)
Budget per scenario: 60 requests

## Scope and limitation

This report runs Mīzān against four independently implemented fixtures (Flask, FastAPI, Express and Django REST Framework on PostgreSQL), each with the same four controlled variants (`clean`, `read`, `write`, `both`): 16 scenarios and 16 expected law findings. The applications have their own authentication, persistence and authorization logic and do not import Mīzān. This is a controlled corpus, not a statistical sample: do not generalise these counts into a general real-world detection rate.

## Environment

| Component | Version / value |
|---|---|
| Python | 3.12.16 |
| Platform | Windows-10-10.0.19045-SP0 (AMD64, 4 CPUs) |
| Node.js | v26.15.0 |
| PostgreSQL | PostgreSQL 16.2 on x86_64-pc-mingw64, compiled by gcc.exe (x86_64-posix-seh-rev2, Built by MinGW-W64 project) 12.2.0, 64-bit |
| flask | 3.1.3 |
| fastapi | 0.168.1 |
| express | 4.21.2 |
| django | 5.2.20 |
| djangorestframework | 3.18.3 |
| psycopg | 3.3.10 |
| pgserver | 0.1.4 |

## Results per scenario

| Application | Variant | Expected | Observed | Verdict | TP | FP | FN | Requests (bootstrap/learning/attack) | Runtime (s) | App tree peak memory | Replay |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Flask | clean | none | none | CLEAN | 0 | 0 | 0 | 12 (2/7/3) | 1.63 | 47.9 MiB | 0/0 |
| Flask | read | L2 | L2 | FINDINGS | 1 | 0 | 0 | 12 (2/7/3) | 2.07 | 48.1 MiB | 1/1 |
| Flask | write | L3 | L3 | FINDINGS | 1 | 0 | 0 | 12 (2/7/3) | 2.08 | 48.0 MiB | 1/1 |
| Flask | both | L2, L3 | L2, L3 | FINDINGS | 2 | 0 | 0 | 12 (2/7/3) | 2.08 | 47.9 MiB | 2/2 |
| FastAPI | clean | none | none | CLEAN | 0 | 0 | 0 | 13 (2/8/3) | 2.23 | 50.9 MiB | 0/0 |
| FastAPI | read | L2 | L2 | FINDINGS | 1 | 0 | 0 | 13 (2/8/3) | 2.68 | 51.0 MiB | 1/1 |
| FastAPI | write | L3 | L3 | FINDINGS | 1 | 0 | 0 | 13 (2/8/3) | 2.82 | 50.9 MiB | 1/1 |
| FastAPI | both | L2, L3 | L2, L3 | FINDINGS | 2 | 0 | 0 | 13 (2/8/3) | 2.69 | 50.9 MiB | 2/2 |
| Express | clean | none | none | CLEAN | 0 | 0 | 0 | 13 (2/8/3) | 1.56 | 50.0 MiB | 0/0 |
| Express | read | L2 | L2 | FINDINGS | 1 | 0 | 0 | 13 (2/8/3) | 1.45 | 49.8 MiB | 1/1 |
| Express | write | L3 | L3 | FINDINGS | 1 | 0 | 0 | 13 (2/8/3) | 1.53 | 49.9 MiB | 1/1 |
| Express | both | L2, L3 | L2, L3 | FINDINGS | 2 | 0 | 0 | 13 (2/8/3) | 1.50 | 49.7 MiB | 2/2 |
| Django REST Framework | clean | none | none | CLEAN | 0 | 0 | 0 | 14 (2/7/5) | 21.28 | 65.3 MiB | 0/0 |
| Django REST Framework | read | L2 | L2 | FINDINGS | 1 | 0 | 0 | 14 (2/7/5) | 64.03 | 65.5 MiB | 1/1 |
| Django REST Framework | write | L3 | L3 | FINDINGS | 1 | 0 | 0 | 14 (2/7/5) | 18.78 | 65.2 MiB | 1/1 |
| Django REST Framework | both | L2, L3 | L2, L3 | FINDINGS | 2 | 0 | 0 | 14 (2/7/5) | 17.50 | 65.5 MiB | 2/2 |

## Totals

- Scenarios as expected: 16/16 (unexpected: 0, errors: 0)
- True positives: 16
- False positives: 0
- False negatives: 0
- Precision: 16/16 = 1.0
- Recall: 16/16 = 1.0
- Replay success: 16/16 = 1.0
- Total requests: 208
- Total runtime: 145.924 s (median scenario: 2.227 s)

Memory is the summed peak working set (or resident set size) of the application process tree - the started process and its live descendants, including a Python virtual-environment launcher when one is used - measured while it was running. The sum of peaks is an upper bound on the simultaneous footprint. Where the platform does not expose it, the cell says so rather than reporting zero.

## Reproduction

```bash
python -m benchmarks.external_validation.run \
  --json docs/reports/PHASE2_EXTERNAL_BENCHMARK.json \
  --markdown docs/reports/PHASE2_EXTERNAL_BENCHMARK.md
```
