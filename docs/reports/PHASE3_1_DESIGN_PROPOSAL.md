# Phase 3.1 — generic design proposal

The design below is intentionally bounded. It does not try to detect every
write endpoint and does not weaken the existing L3 confirmation standard.

## 1. Soundness invariant (unchanged)

A confirmed L3 finding still requires: an attributed database mutation by the
attacker's request, a unique mapping of that row to an API resource, a
confirmed owner different from the attacker, no applicable write grant, and a
reproducible unauthorized effect. HTTP 2xx/204 alone is never proof.

## 2. Changes

### 2.1 Natural-key row identity

`ownership._find_rows()` first preserves the existing complete-primary-key
match. If no PK matches, it accepts a fallback match on a **single-column
unique constraint** (declared primary key, `PRAGMA index_list` unique index, or
UNIQUE column understood by the existing schema introspection) with the
following constraints:

- tables without a declared primary key are skipped;
- only exact string equality is used;
- matches on multiple rows/tables/columns are returned as multiple matches
  and therefore remain ambiguous (no owner, no mapping, no finding);
- the matched row's actual primary-key tuple is stored in
  `graph.resource_rows`, so later ledger events keyed by the surrogate PK map
  back to the natural-key API resource.

Tests cover unique natural keys, ambiguous natural keys, composite/partial
unique indexes, and unchanged PK behavior.

### 2.2 Version-aware path templates and resource types

`traffic.to_template()` no longer replaces version-like segments
(`v1`, `v2`, `v1.0`) with `{id}`. `infer_resource()` skips version-like
segments when walking back to the collection name (`/books/v1/{id}` ->
resource type `books`, `/users/v1/{id}` -> `users`). The same helper is used
by `engine._candidate_urls()` to derive the resource type hint. Existing
non-versioned paths keep their previous behavior.

### 2.3 Conservative write-target resolution

For L3, candidate targets are derived from **successful concrete traffic**
observed for the write template, rather than blindly substituting every known
resource into every write URL:

- only successful (2xx/3xx) learning records contribute target identifiers;
- the concrete path segment at the placeholder position must equal a known
  resource id and match the template's collection type hint;
- ambiguous matches are skipped, not guessed;
- endpoints with multiple placeholders fall back to the existing candidate
  logic unless they can be resolved unambiguously.

This prevents arbitrary writes to resources never observed on the endpoint
and keeps the write probe aligned with learned traffic. Self-service endpoints
that accept another id in the path are still evaluated against the **actual
changed row**, not against the path identifier.

### 2.4 Identity-row write ownership (declared metadata only)

Existing `mizan-relationships.json` already lets an operator declare an
identity endpoint and field:

```json
{"version": 1, "identity": {"endpoint": "/me", "field": "data.username"}}
```

When that declaration produces a confirmed `MEMBER_OF` anchor from principal
P to an identity-row table/column/value, and an API resource maps to that exact
unique row, the engine may use P as the write-authorization owner of that
identity row for L3 checks. This rule:

- requires explicit declared identity metadata (no guessing from field names
  or matching values);
- requires a unique row mapping (PK or natural key) and a unique anchor;
- is used for write authorization; it does **not** turn public profile reads
  into inferred L2 ownership findings; for such identity-row targets only a
  principal already observed making a successful cross-identity write in
  learning is replayed, so the scanner does not invent new write attempts;
- still honours sharing grants and self-write checks.

Without the declaration, a natural-key row mapping with no ownership evidence
remains unresolved and can make a scan `INCONCLUSIVE` (fail-closed).

VAmPI's evaluation gains the smallest generic metadata file declaring `/me`
`data.username`; the target source and ground truth remain unchanged. A
baseline run without the contract is recorded separately so the effect of the
metadata is explicit.

### 2.5 Evidence redaction

Credential-like column/body values (`password`, `secret`, `token`,
`credential`, `api_key`, etc.) are replaced with `[REDACTED]` in finding
evidence and recorded probe bodies. The column names, row identity and
ownership evidence remain available for verification; plaintext credentials
never enter findings, proof bundles or redacted evidence.

### 2.6 Baseline restore and database-diff replay

`scan_application()` takes a Twin snapshot after learning and before probing
so existing probe/replay restore semantics are real for SQLite validation
targets. Replay for L3 keeps the existing HTTP readback verification when it
is valid. If readback cannot confirm the change (for example 204/empty
response or write-only credential fields), replay:

1. restores the pre-attack baseline;
2. snapshots the database through the existing attributor;
3. sends the recorded decisive request;
4. confirms a confirmed attributed diff event for the same table, row key and
   changed columns.

A missing diff, wrong table/row/columns, or non-confirmed attribution makes
replay fail (`reproduced=false`), never a false positive. If no attributor is
available, replay remains inconclusive/failed for that path rather than
claiming success.

## 3. Explicit non-goals / remaining blind spots

- No arbitrary inference of ownership from user-like path segments without
  declared identity metadata or another semantic ownership signal.
- No HTTP readback assumption for write-only fields.
- No automatic recovery of a write effect when no supported evidence provider
  can observe the database change.
- No detection of endpoints that learning could not exercise successfully
  (e.g., only rejected requests observed means there is no successful write
  template to probe).
- No claim of complete L3 coverage; endpoints whose target cannot be mapped,
  whose ownership is unresolved, or whose operation is not a resource write
  remain `INCONCLUSIVE` or unevaluated.
