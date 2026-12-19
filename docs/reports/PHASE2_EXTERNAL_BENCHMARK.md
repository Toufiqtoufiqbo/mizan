# External validation benchmark (Phase 2)

Generated: 2026-12-19T11:33:38.774778+00:00
Repository commit: `902d4e7a34e81d4a02b46225fb89b90a944795ae` (dirty=False)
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
| Flask | clean | none | none | CLEAN | 0 | 0 | 0 | 12 (2/7/3) | 1.70 | 48.0 MiB | 0/0 |
| Flask | read | L2 | L2 | FINDINGS | 1 | 0 | 0 | 12 (2/7/3) | 1.94 | 48.1 MiB | 1/1 |
| Flask | write | L3 | L3 | FINDINGS | 1 | 0 | 0 | 12 (2/7/3) | 1.54 | 48.2 MiB | 1/1 |
| Flask | both | L2, L3 | L2, L3 | FINDINGS | 2 | 0 | 0 | 12 (2/7/3) | 2.10 | 48.1 MiB | 2/2 |
| FastAPI | clean | none | none | CLEAN | 0 | 0 | 0 | 13 (2/8/3) | 2.73 | 50.9 MiB | 0/0 |
| FastAPI | read | L2 | L2 | FINDINGS | 1 | 0 | 0 | 13 (2/8/3) | 2.21 | 51.2 MiB | 1/1 |
| FastAPI | write | L3 | L3 | FINDINGS | 1 | 0 | 0 | 13 (2/8/3) | 2.05 | 50.8 MiB | 1/1 |
| FastAPI | both | L2, L3 | L2, L3 | FINDINGS | 2 | 0 | 0 | 13 (2/8/3) | 2.18 | 50.8 MiB | 2/2 |
| Express | clean | none | none | CLEAN | 0 | 0 | 0 | 13 (2/8/3) | 1.64 | 50.0 MiB | 0/0 |
| Express | read | L2 | L2 | FINDINGS | 1 | 0 | 0 | 13 (2/8/3) | 1.55 | 49.5 MiB | 1/1 |
| Express | write | L3 | L3 | FINDINGS | 1 | 0 | 0 | 13 (2/8/3) | 1.65 | 49.9 MiB | 1/1 |
| Express | both | L2, L3 | L2, L3 | FINDINGS | 2 | 0 | 0 | 13 (2/8/3) | 1.62 | 49.7 MiB | 2/2 |
| Django REST Framework | clean | none | none | CLEAN | 0 | 0 | 0 | 14 (2/7/5) | 16.82 | 65.4 MiB | 0/0 |
| Django REST Framework | read | L2 | L2 | FINDINGS | 1 | 0 | 0 | 14 (2/7/5) | 16.90 | 65.2 MiB | 1/1 |
| Django REST Framework | write | L3 | L3 | FINDINGS | 1 | 0 | 0 | 14 (2/7/5) | 16.65 | 65.1 MiB | 1/1 |
| Django REST Framework | both | L2, L3 | L2, L3 | FINDINGS | 2 | 0 | 0 | 14 (2/7/5) | 18.37 | 65.3 MiB | 2/2 |

## Totals

- Scenarios as expected: 16/16 (unexpected: 0, errors: 0)
- True positives: 16
- False positives: 0
- False negatives: 0
- Precision: 16/16 = 1.0
- Recall: 16/16 = 1.0
- Replay success: 16/16 = 1.0
- Total requests: 208
- Total runtime: 91.648 s (median scenario: 2.102 s)

Memory is the summed peak working set (or resident set size) of the application process tree - the started process and its live descendants, including a Python virtual-environment launcher when one is used - measured while it was running. The sum of peaks is an upper bound on the simultaneous footprint. Where the platform does not expose it, the cell says so rather than reporting zero.

## Reproduction

```bash
python -m benchmarks.external_validation.run \
  --json docs/reports/PHASE2_EXTERNAL_BENCHMARK.json \
  --markdown docs/reports/PHASE2_EXTERNAL_BENCHMARK.md
```
