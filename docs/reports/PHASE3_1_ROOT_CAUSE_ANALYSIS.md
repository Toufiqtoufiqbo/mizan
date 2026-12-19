# Phase 3.1 — L3 false-negative root-cause analysis

Date: 2026-12-19
Branch: `phase3.1/l3-write-authorization-soundness`
Baseline: Phase 3 branch `phase3/independent-adoption-readiness` at
`31e40f507ac398a454e26fd7f6597cb03ecbb2e0` (PR #24 CI: all mandatory jobs
successful; head unchanged at branch creation).
Target: VAmPI `9d79f9dc3cdab2ed27028d52586bf2368cff3aa6` (MIT), disposable
copy/database and generated identities.

## 1. Reproduction and observed state

A diagnostic scan was run against the pinned VAmPI vulnerable mode with the
same manifest as Phase 3 (auth contract, learning exclusions, workdir, `port`
env, SQLite path template, variant mapping, YAML OpenAPI). It reproduced the
Phase 3 result:

- `L2` findings: 2 (the two cross-user book reads).
- `L3` findings: 0.
- L3 coverage: `eligible=0`, `attempted=0`, `resolved=0`.
- Learned write traffic **did contain** the password update request:
  `PUT /users/v1/bob/password` by `alice`, HTTP 204, body
  `{"password": "pass4"}`, empty response body.
- A manual attributed `PUT /users/v1/bob/password` by `alice` after learning
  produced a confirmed `WriteEvent` on `users` row id 2 (`row_key="2"`,
  changed column `password`), but the graph-backed analyzer classified it as
  `INCONCLUSIVE`: `"the changed database row does not map uniquely to an API
  resource"`.

The failure is therefore not that learning failed to call the endpoint. The
request was learned, accepted, and the write was attributed by before/after
database snapshots. Detection failed in four linked places between learning
and confirmation.

## 2. Exact failure stages and code paths

### Stage A — response-less write has no resource in traffic

`proxy.py::RecordingProxy.record()` calls
`traffic.infer_resource(response_json, template, path=...)`. VAmPI returns
HTTP 204 with an empty body for password/email updates. With no id field and
no response value matching the path identifier, `infer_resource` returns
`(None, None, None)`. The resulting `TrafficRecord` for
`PUT /users/v1/bob/password` has `resource=None`.

### Stage B — digit-bearing version segments corrupt resource inference

`traffic.to_template()` treats any segment matching `_ID_SEGMENT`
(`(?=.*\d)...`) as an identifier. In `/users/v1/...` and `/books/v1/...`,
the literal version segment `v1` becomes `{id}`. This caused:
- initial templates such as `/users/{id}/bob/password`;
- `infer_resource` to derive a resource type from a bogus placeholder
  (`{id}`) rather than the real collection (`users`/`books`);
- learned resources to be keyed `{id}:<name>` rather than `users:<name>` /
  `books:<name>`.

After `Mizan._normalize_templates()` replaced known identifiers, concrete
`PUT /users/v1/bob/password` became `/users/v1/{id}/password`, but resources
still had type `{id}`.

### Stage C — L3 eligibility and candidate generation could not match the write

`engine._eligible_probe_targets()` and
`engine._probe_write_authorization()` both call `engine._candidate_urls()`.
For template `/users/v1/{id}/password`:

- `prefix = template.split("{id}")[0].rstrip("/")` -> `/users/v1`;
- `type_hint = prefix.split("/")[-1]` -> `v1`;
- every policy resource has type `{id}` (or, after a version fix, `users`),
  never `v1`; therefore **zero candidates** were returned.

`_probe_write_authorization` also requires `resource.owner` to be truthy.
User resources discovered from `GET /users/v1/alice` / `/bob` had no owner:
- the response is `{"username": ..., "email": ...}` with no conventional
  owner field (`owner_id`/`user_id`/`owner`/...);
- no `mizan-relationships.json` was supplied in the Phase 3 evaluation, so
  `/me` (`{"data": {"username": ...}}`) was not declared as an identity
  endpoint and no principal→identity-row anchor existed.

So even with a corrected type hint, L3 skipped user targets for lack of a
confirmed owner. This is deliberate soundness behavior, not an accidental
omission.

### Stage D — natural-key rows could not be mapped to resources

`ownership._find_rows()` checks only complete **declared primary keys**.
VAmPI's `users.id` and `books.id` are numeric primary keys (`1`, `2`), while
public API identifiers are natural keys (`username="bob"`,
`book_title="alice-vampi-book-1"`). For resource `{id}:bob`,
`_find_rows("bob", ...)` found no row. Therefore `graph.resource_rows` was
empty and `graph.row_to_resource("users", ("2",))` returned `None`. The
attributed password-change event on `users:2` was unmappable, producing the
observed `INCONCLUSIVE` result (and no `L3` confirmation).

### Stage E — evidence/replay path for opaque writes

The existing L3 validation replay (`validation.replay_finding`) confirms a
persisted change by GET-reading the decisive endpoint as the owner and
comparing response fields with the event's changed columns. For a password
update endpoint this is unsafe/not available: the resource has no HTTP
representation exposing the password, GET on the write path is not an
authorized state read, and a 204 response has no representation at all.
Additionally, `scan_application` never took a Twin snapshot before probing,
so `Twin.restore()` was a no-op during validation probes and replay could
not establish a clean pre-attack state.

## 3. Assumptions that were not satisfied

1. **Path template identifiers and resource types match the concrete path's
   collection name.** Broken by versioned prefixes (`/v1/`) whose digits match
   the identifier heuristic.
2. **The write response carries enough information to infer the target
   resource.** Broken by 204/empty responses and by endpoints that only carry
   the target identifier in the path.
3. **A public identifier is the database primary key.** Broken by natural-key
   resources (unique `username`, `book_title`, slug, handle).
4. **Ownership can be inferred from a conventional response field or an
   explicit relationship contract.** For VAmPI's user representation there is
   neither an owner field nor a declared identity endpoint in the Phase 3
   manifest.
5. **L3 replay can verify the effect through an HTTP readback.** Broken for
   write-only fields such as credentials.
6. **Probe target identifiers are known to the engine and safe to write.**
   `_candidate_urls` previously tried every resource of a type without tying
   candidates to concrete successful traffic; for a path-only endpoint this
   is both incomplete (type mismatch) and unsafe to broaden blindly.

## 4. Classification

The failure is a combination of:

- **Algorithmic:** digit-bearing version segments in `to_template` /
  `infer_resource`; PK-only row mapping; missing path-only target resolution;
  L3 replay requiring HTTP readback.
- **Architectural:** L3 probing requires a confirmed owner before attempting a
  write; identity-row write ownership is not represented unless an explicit
  relationship contract anchors the principal to its identity row; the
  validation harness did not snapshot/restore the Twin for probe isolation.
- **Missing application metadata:** the Phase 3 VAmPI configuration supplied
  no relationship contract declaring `/me` and its nested `data.username`
  identity field. Without that declaration, treating `username=bob` as proof
  that the row belongs to principal `bob` would be an unsound heuristic.

## 5. Other endpoint patterns affected

The same failure class applies to other APIs with:
- write endpoints returning 204/empty bodies (`PUT`/`PATCH` password, email,
  profile settings, flag toggles);
- resources addressed by slug/username/email/name natural keys backed by
  numeric or surrogate primary keys;
- versioned base paths (`/v1/`, `/api/v2/`) where the version contains digits;
- operations whose target resource is only present in the path and only
  evidenced by the database mutation;
- self-service endpoints where the path may name another account but the
  implementation updates the caller's own record (a critical false-positive
  trap if the path is trusted without checking the changed row).

## 6. Evidence required for a safe generic solution

A confirmed L3 finding must still demonstrate all of:

1. **Accepted request:** attacker request returned HTTP 2xx (not authoritative
   alone).
2. **Attributed mutation:** before/after database attribution records a
   confirmed change authored by the attacker's request id/principal.
3. **Target mapping:** the changed row maps uniquely to an API resource via a
   declared PK or a complete single-column unique natural key; ambiguity
   rejects the mapping.
4. **Ownership:** the mapped target has a confirmed owner that differs from
   the attacker, either from existing semantic ownership evidence (declared
   ownership contract, corroborated response owner claim, explicit sharing
   grant) or from an explicitly declared identity endpoint/field anchoring the
   principal to its identity row for **write** authorization.
5. **Non-self-service check:** if the write actually changed the attacker's
   own row (self-service endpoint ignoring the path identifier), the target
   is the changed row and no violation is reported.
6. **Grant check:** a confirmed action-scoped write grant (if present)
   explains the access; read-only grants do not.
7. **Replay:** replay restores the pre-attack baseline, sends the same
   decisive request, and independently confirms the same table/row/column
   mutation through the attribution provider; an HTTP readback is used only
   when it is a valid representation, never assumed for write-only fields.
8. **No secrets:** finding evidence redacts values of credential-like
   columns/bodies; plaintext credentials never enter findings or replays.
