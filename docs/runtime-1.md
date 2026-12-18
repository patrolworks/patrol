# runtime/1 — execution-backend contract (English, v1 — review candidate 2026-12-18)

**Status:** review candidate for contract version `runtime/1` v1 (card R3.1.0). It freezes only after the review
verdict on the exact head and the merge; until then every rule below is normative *for the purpose of review* and
may still change. A change after freeze requires PM `ok`, a new contract version (`runtime/2`, `v: 2`) and a
regenerated corpus.

**Scope:** how the Patrol shell talks to an execution backend (local worktree, terminal-multiplexer backend, sandbox
provider). It defines transport, envelope, closed error codes, identifiers, the canonical fingerprint projection,
idempotency, operations, states, the absence/fence protocol, receipts, limits and sanitization. It does **not** define
Patrol workflow state, the effect outbox schema, the CLI, the HTTP API or any database layout; those stay in the
shell.

**Companion docs:** [docs/STANDARDS.md](STANDARDS.md), [docs/OPERATIONS.md](OPERATIONS.md),
[docs/R3.1.0.md](R3.1.0.md) (pinned copies, drift, platform mechanisms, sandbox gate requirements) and
[spec/runtime-1/README.md](../spec/runtime-1/README.md) (fixtures, scenarios, golden values, manifest).

## 1. Purpose, versioning and scope boundaries

### 1.1 Contract version

- The protocol string is `runtime/1`; its numeric version is `1`. Every request carries `v: 1`.
- A backend MUST accept requests whose `v` equals its own contract version and MUST refuse any other `v` with
  `version_unsupported` **before** interpreting `op`/`params` (no partial parsing, no best-effort downgrade).
- Response `v` MUST echo the request `v` when that version is supported. The single exception is
  `version_unsupported`: because the request version is not supported, the response MUST carry the backend's own
  highest supported version (`1`), so the caller can tell what to retry with.
- Compatibility is negotiated only through `hello` (§5). A backend that cannot serve a requested operation at the
  requested capability version MUST refuse with `capability_missing`; it MUST NOT emulate, alias or fall back
  silently to another backend (for example sandbox → local).
- Additive optional fields inside `result` MUST be ignorable by an older caller. Removing/renaming a field, changing
  a state name, an error code, a limit, a fingerprint projection or a receipt field is a breaking change and needs a
  new contract version.

### 1.2 Normative language

`MUST`/`MUST NOT` are mandatory for every implementation and are the review baseline. `SHOULD` is a documented
deviation: an implementation that deviates MUST record why in its own `docs/`. §15 is the acceptance matrix for
adapter PRs.

### 1.3 Relationship to the effect protocol and to other contract families

- `turn.start` is an **effect** (it can spend quota/money once real harnesses land). The runtime call is the
  *publish* step of the shell effect protocol: the shell commits its window/claim/fence/outbox state **before** the
  call and **never inside a write transaction** (§10.1).
- `runtime/1` has **no** `run_id`, round or stage concept. Public run/round publication belongs to the `trace/1`
  family; the shell maps turns to its own run identifiers. A receipt never claims a `run_id`, and adapters MUST NOT
  invent one.
- `runtime/1` defines its own turn/workspace lifecycle. Workflow semantics MUST NOT be smuggled into `params` as
  free-form blobs.

## 2. Transport

### 2.1 NDJSON over stdio

Out-of-process backends speak **NDJSON on stdio**: exactly one JSON object per line (`\n` terminated), each line a
complete envelope (§3).

- `stdout` is **exclusive** to protocol envelopes. A backend MUST NOT write logs, banners, progress, warnings or
  debug output to `stdout`; every non-envelope byte on `stdout` is a protocol violation and the caller MUST treat the
  connection as failed (`backend_unavailable`).
- `stderr` carries sanitized diagnostics only: no secrets, prompts, tokens, artifact content, PII or machine paths
  (§12). Diagnostics are not part of the contract and a caller MUST NOT parse them.
- Lines are UTF-8, `\n` only (no `\r`), no BOM, no blank lines, no trailing whitespace after the object.
- A line MUST NOT exceed `limits.max_line_bytes` (§11). A caller MUST refuse to send an oversized line
  (`oversize`) and a backend MUST answer `oversize`; if the backend cannot resynchronize framing after that response
  it MUST close the connection (§2.2).
- Responses are correlated by `id`, never by order; a backend MAY answer concurrently in-flight requests out of
  order.

### 2.2 Framing failures, response `id` and closing

- A backend echoes `id` only when it decoded a value that satisfies the §3.1 grammar (`[A-Za-z0-9_-]{8,64}`). An
  `id` that fails the grammar, is not a string, or cannot be decoded at all (malformed JSON, oversize line cut short,
  truncated UTF-8) is **not** echoed: the backend MUST respond with
  `{"v":1,"id":null,"error":{"code":"invalid_request"|"oversize","retryable":false}}` and close the connection
  immediately. `id: null` is legal only in that situation; a backend never echoes an arbitrary or partially decoded
  string.
- A caller that receives `id: null` MUST treat the connection as failed, MUST NOT correlate that response to a
  request and MUST reconnect (a new `hello` is required).
- After any response that precedes a close, the caller MUST assume all other in-flight requests are unresolved and
  reconcile them with `workspace.get`/`turn.get`.
- `id: null` is invalid for any other operation response; a caller that receives it from a decodable request treats
  the backend as defective (`internal`) and reconnects.

### 2.3 No unsolicited push

- A backend MUST NOT send any envelope that does not answer a request. There are **no notifications** in `runtime/1`.
- Progress, events and logs are pulled explicitly with `turn.events` (§6.12). The stdio channel is never multiplexed
  with a push stream, which keeps backpressure trivial and makes re-attach after restart possible.
- A caller MUST ignore (and at most count) unsolicited lines; an unsolicited line is never merged into
  `turn.events` state.

### 2.4 EOF, close and connection lifecycle

- The adapter process is **stateless per connection**. EOF/SIGPIPE MUST terminate only the adapter session; it MUST
  NOT terminate, signal or garbage-collect the backend's workspaces, detached turns, supervisors or receipts. State
  that must survive EOF lives in the backend (worktree/sandbox), never in the adapter's memory.
- After EOF, `workspace.get`/`turn.get` (§6.4, §6.11) are the only authoritative way to learn what happened; a
  reconnect starts with `hello` again.
- A caller SHOULD close by closing stdin and waiting `limits.close_grace_ms`; after that it MAY terminate the
  adapter.
- A backend MAY close an idle connection (no in-flight request) after `limits.idle_close_ms`; it MUST NOT close while
  an in-flight request is outstanding and MUST NOT abandon a detached turn.

### 2.5 In-process port (same semantics)

- Backends linked into the same process (local worktree runtime, terminal-multiplexer adapter) MUST expose the same
  operations, projections, results, states, error codes and limits through a synchronous/polling port with an
  explicit deadline argument. The NDJSON envelope is a serialization of the same DTOs.
- The port MUST be called **outside** any write transaction and MUST NOT be called while holding a shell lock the
  backend could re-enter.
- In-process calls obey the same `max_inflight` cap per logical connection and the same deadline rules.
- No implementation may gain a capability in-process that it does not declare in `hello`.

## 3. Envelope

### 3.1 Request

```json
{"v":1,"id":"req-7d5c1a2b4e6f","op":"workspace.get","params":{"workspace_id":"ws-1a2b3c4d5e6f7a8b"}}
```

| Field | Type | Rule |
| --- | --- | --- |
| `v` | integer | Contract version; MUST be `1`. |
| `id` | string | Transport/attempt id, unique per connection, 8..64 chars of `[A-Za-z0-9_-]`. Never a secret, never a machine path. Reused only to correlate one request with its response. |
| `op` | string | One closed operation name from §6. No aliases. |
| `params` | object | Operation parameters; `{}` allowed, but MUST be present and an object. |

### 3.2 Response

Exactly one line per request, one of:

```json
{"v":1,"id":"req-7d5c1a2b4e6f","result":{}}
{"v":1,"id":"req-7d5c1a2b4e6f","error":{"code":"not_found","retryable":false}}
```

- `v` echoes the request version (except `version_unsupported`, §1.1); `id` echoes the request `id` verbatim, or is
  `null` only for an undecodable line (§2.2).
- `result` and `error` are mutually exclusive; exactly one MUST be present.
- An unknown `op` is `invalid_request`; `not_found` is reserved for durable entities.

### 3.3 Error object and closed codes

```json
{"code":"conflict","retryable":false,"param":"input_fingerprint"}
```

| Field | Rule |
| --- | --- |
| `code` | Closed set of §3.3.1. |
| `retryable` | Boolean; MUST match the table in §3.4. |
| `param` | OPTIONAL. Name of the offending request parameter, from the closed parameter names of the operation. |

- `error` MUST NOT carry free-form text, values, digests, paths, prompts, IDs, stack traces or timings. Sanitized
  diagnostics belong on `stderr` (§12).
- A backend MUST NOT invent codes. An unexpected internal failure maps to `internal`; an unknown/indeterminate
  outcome maps to `uncertain`; `uncertain` is never allowed to become an absence claim.

#### 3.3.1 Closed code set

| Code | Meaning |
| --- | --- |
| `invalid_request` | Malformed envelope/params, unknown `op`, unknown field, wrong order (`hello` not first), framing violation. |
| `version_unsupported` | `v` or protocol/capability version not supported by the backend. |
| `capability_missing` | Operation/feature not offered (or offered at a different version) and required by the caller. |
| `workspace_unavailable` | Workspace exists but cannot serve the operation right now (teardown in progress, provider state lost without proof of absence). |
| `backend_unavailable` | Backend or its required provider/CLI is absent, unreachable or incompatible. |
| `not_found` | Durable entity is known not to exist to this owner/namespace. Never an absence claim by itself (§8). |
| `conflict` | Same identifier with a different fingerprint/ownership/labels/intent (`mode`, stale fence, stale epoch), or an ambiguous recreation attempt. |
| `ownership_mismatch` | Ownership/namespace/labels of the entity do not match the request; the backend refuses rather than adopts. |
| `boundary_mismatch` | Requested trust boundary differs from the backend's declared `boundary`. |
| `rate_limited` | Backend/provider quota or concurrency limit. |
| `oversize` | A declared limit in §11 was exceeded. |
| `timeout` | Deadline elapsed. Says nothing about whether an effect happened (§10.3). |
| `cancelled` | The request was cancelled by an explicit `workspace.stop`/`turn.stop` or by caller cancellation. |
| `uncertain` | Outcome cannot be proven; requires reconciliation (§8, §10.3). |
| `internal` | Defect or unexpected state. Never `retryable`. |

### 3.4 Retryability and what `retryable` does **not** authorize

`retryable: true` means only this: repeating the same **logical request** — same stable `request_id`, same entity
ids and, where the operation has a fingerprint, a byte-identical `input_fingerprint` — may resolve the situation
without creating anything new. It never authorizes a new identity, a new `turn_id`, a fresh publish or a dispatch.

| Code | `retryable` | Additional condition |
| --- | --- | --- |
| `rate_limited`, `backend_unavailable` | `true` | Reconnect/replay after backoff. |
| `timeout`, `uncertain` | `true` | **Reconcile first** with `workspace.get`/`turn.get`; only an identical replay is allowed afterwards. |
| `internal` | `false` | Retrying hides a defect. |
| all other codes | `false` | |

`timeout`/`uncertain` never authorize repeating the publish step of §10.1. Until reconciliation proves the intent
did not start (`absence_kind: never_launched`, §8.3), the caller MUST NOT re-issue a creating call under a new
identity.

## 4. Identifiers, fingerprints and replay

### 4.1 Identifier families

| Identifier | Owner | Meaning |
| --- | --- | --- |
| envelope `id` | caller | Transport/attempt correlation, unique per connection. Changes on every reconnect/retry. |
| `request_id` | caller | Stable logical request id, identical across transport attempts of the same intent. |
| `workspace_id` | caller | Durable id of one execution workspace. |
| `turn_id` | caller | Durable id of one turn inside a workspace. |
| `dispatch_ref` | caller | Durable id of one dispatch decision (the shell's dispatch key). The wire name is `dispatch_ref` to keep the field free of credential-looking names. |

- These are **separate families**. They MUST NOT be derived from one another and MUST NOT be treated as
  interchangeable. A backend MUST NOT derive a `turn_id` from a `workspace_id` (or vice versa).
- Identifiers are opaque: 1..128 chars of `[A-Za-z0-9_.:-]`, not a secret, not a machine path, not a URL. The backend
  MUST echo them exactly and MUST NOT canonicalize, hash or truncate them.
- On a transport retry the caller MUST keep `request_id` and change only the envelope `id`; that is what makes
  "replay" verifiable (§4.4).

### 4.2 Canonical fingerprint projection (closed per operation)

`input_fingerprint` is the lowercase hex SHA-256 of the **canonical JSON of the operation's projection**, never of
the whole `params`. The projection is a closed field list per operation; everything else in `params` is attempt
metadata and MUST NOT affect the digest.

| Operation | Fingerprint | Projection (exact fields, absent fields omitted) |
| --- | --- | --- |
| `workspace.create` | yes | `workspace_id`, `ownership`, `base`, `root_ref`, `required_boundary` |
| `workspace.stop` | no | — idempotent by `(workspace_id, ownership, request_id)` |
| `workspace.delete` | no | — idempotent by `(workspace_id, ownership, request_id)` |
| `artifact.put` | yes | `workspace_id`, `artifact_id`, `ownership`, `kind`, `digest` |
| `artifact.get`, `artifact.list` | no | — read-only |
| `turn.start` | yes | `workspace_id`, `turn_id`, `ownership`, `dispatch_ref`, `input`, `required_boundary` |
| `turn.get`, `turn.events` | no | — read-only |
| `turn.stop` | no | — idempotent by `(workspace_id, turn_id, ownership, request_id)`; `mode` is intent, not key |

Rules:

- The projection NEVER contains `input_fingerprint` itself, `request_id`, the envelope `id`, `deadline_ms`, or inline
  artifact bytes. This kills the circularity: the digest input is fully determined before the digest exists.
- For `artifact.put`, the content identity is `digest` (SHA-256 of the decoded bytes). Both `content.data` (inline
  bytes) and `staging_ref` (a transport reference to the same bytes) are excluded, so the same bytes always produce
  the same fingerprint no matter how they were delivered. A golden vector asserts that inline and staging requests
  with identical bytes share one digest.
- When a field is absent it MUST be omitted from the projection (never serialized as `null`), so
  "absent" and "explicit null" are different inputs; an explicit `null` for a defined field is `invalid_request`.
- The projection is computed over the values the caller intends to send, before adding `input_fingerprint`. The
  backend MUST recompute it from the received fields and MUST refuse a mismatch with `conflict`.

Canonical JSON rules (deliberately narrow so every language agrees byte-for-byte):

- UTF-8, no BOM, no trailing newline; object keys sorted ascending by UTF-8 byte order; separators `,` and `:`
  (no insignificant whitespace): `{"a":1,"b":[true,null]}`.
- Values limited to: object, array, string, integer, boolean. **Floats are forbidden** (a float is `invalid_request`);
  quantities are integers with the unit in the field name. Integers MUST fit in signed 64-bit.
- Strings use minimal escaping: only `"`, `\` and control characters below U+0020 as `\u00XX` (only `\n`, `\r`,
  `\t`, `\b`, `\f` use their short forms); all other characters, including non-ASCII, are emitted literally. Lone
  surrogates are `invalid_request`.
- No duplicate keys: duplicates are `invalid_request`, never "last wins".
- Golden coverage for this algorithm is
  [spec/runtime-1/golden/fingerprint-vectors.json](../spec/runtime-1/golden/fingerprint-vectors.json): vectors are
  derived from real fixture requests plus ordering/escape/integer-range edge cases, so the golden can be recomputed
  from the fixtures themselves.

### 4.3 Idempotency and replay

- Every creating/mutating operation is idempotent under its key from §4.2: the fingerprint when declared, otherwise
  the stable `request_id` together with the entity id. The key identifies *which* logical request this is.
- Intent is compared **after** the key: the projected input (for fingerprint operations) or the closed intent field
  (for `turn.stop`, `mode`). Same key + same intent is a replay; same key + a different intent is `conflict` and
  mutates nothing. `mode` is therefore never part of the idempotency key.
- Replay with the same key and identical projected input MUST return the **current authoritative state** of that
  entity: `running`/`exited{receipt}` — never a second creation and never a second execution. A replay after the turn
  finished returns `exited` with the original receipt unchanged; a replay while it runs returns `running`.
- Replay with the same key and a **different** projected input is `conflict` and mutates nothing (a different
  `turn.stop` mode is also `conflict`).
- Replay MUST survive a lost acknowledgement, an adapter restart, a reconnect and a provider reconnect.
- Concurrent requests for the same key MUST be serialized by the backend: exactly one wins; the other observes the
  winner (`running`/`exited`) or `conflict`. No interleaving may leave a half-created entity that a later `get`
  reports as healthy.
- `hello`, `health`, `artifact.get`, `artifact.list` and `turn.events` are read-only and MUST NOT mutate durable
  state (internal cursor bookkeeping is allowed but not observable).
- **Exception — fenced absence probes.** `workspace.get`/`turn.get` with an `absence_fence` are *not* read-only: they
  perform a durable compare-and-set that advances the namespace watermark before answering (§8.3/§8.6). A repeated
  probe is idempotent only when it matches every recorded identity field (`op`, ids, ownership, `request_id`, `epoch`,
  `fence`); otherwise it is `conflict`. The same call without a fence stays read-only.

### 4.4 Identifier non-reuse

- An id that was ever created MUST NOT be reused for a different entity: not after `stop`, not after `delete`, not
  after a backend/provider restart.
- The reuse authority is the shell ledger plus the backend's durable create-only anchor/tombstone (§8.2). A backend
  that cannot prove non-reuse MUST refuse creation with `conflict`; it never recreates an id "fresh".
- Ambiguous recreation is always refused: never adopt an entity of unknown provenance, never overwrite an anchor,
  never reuse a torn-down provider name for a different intent.

## 5. Handshake — `hello`

### 5.1 Rules

- `hello` MUST be the first request on every connection (including after reconnect). Any other operation before a
  successful `hello` MUST fail with `invalid_request` and MUST NOT be partially served.
- A second `hello` may only renegotiate; it MUST NOT reset workspace/turn state.
- `hello` is the only operation that exposes capability/limit metadata. It MUST be side-effect free and secret-free.

### 5.2 `hello` response

```json
{
  "v": 1,
  "id": "req-0a1b2c3d4e5f",
  "result": {
    "protocol": "runtime/1",
    "protocol_version": 1,
    "backend": {"name": "local", "version": "0.1.0"},
    "boundary": "local-trusted",
    "instance_id": "inst-5f4e3d2c1b0a",
    "capabilities": {
      "hello": {"version": 1, "features": []},
      "workspace.create": {"version": 1, "features": ["labels", "base-sha", "ownership"]},
      "turn.events": {"version": 1, "features": ["cursor", "gap-detection", "expiry"]}
    },
    "limits": {
      "max_line_bytes": 262144,
      "max_inflight": 8,
      "max_events_per_poll": 256,
      "max_event_bytes": 8192,
      "max_events_bytes_per_poll": 262144,
      "max_artifact_bytes": 262144,
      "max_input_bytes": 262144,
      "max_list_limit": 256,
      "default_deadline_ms": 30000,
      "max_deadline_ms": 300000,
      "stale_after_ms": 120000,
      "event_retention_events": 4096,
      "event_retention_ms": 86400000,
      "close_grace_ms": 5000,
      "idle_close_ms": 600000
    }
  }
}
```

- `protocol` MUST be exactly `runtime/1`; `protocol_version` MUST be an integer.
- `backend.name`/`backend.version` identify the implementation (not the machine, not a path, not a token). Receipts
  echo them (§9).
- `boundary` MUST be `local-trusted` or `sandbox`. `local-trusted` means same-UID with no isolation claim; `sandbox`
  means a declared isolation boundary with its own provider and credentials. A caller that requires a boundary MUST
  refuse the other one with `boundary_mismatch`; a backend MUST NOT claim a stronger boundary than it has.
- `instance_id` is an opaque, non-secret identifier of the backend instance. It changes on restart and MUST NOT be
  used as proof of presence or absence.
- `capabilities` lists only operations the backend can serve, each with a `version` and a closed `features` list
  (§5.3). Absence means "not supported"; a backend MUST NOT list an operation it can only partially serve.
- `limits` MUST be present and numeric; a backend MUST NOT exceed the contract maxima of §11 and MUST publish the
  values it actually enforces. Lower values are allowed and take precedence.

### 5.3 Closed feature names

`features` is a closed vocabulary per operation; an unknown feature name is a defect (a backend MUST NOT invent
one) and an unknown feature in a caller requirement is `invalid_request`.

| Operation | Features |
| --- | --- |
| `workspace.create` | `labels`, `base-sha`, `ownership`, `tombstone`, `publish-gate` |
| `workspace.get` | `authoritative-absence`, `tombstone`, `running-evidence` |
| `workspace.stop` | `cancel`, `group-proof` |
| `workspace.delete` | `tombstone`, `teardown-status` |
| `artifact.put` | `digest`, `staging-allowlist` |
| `artifact.get` | `digest`, `staging-ref` |
| `artifact.list` | (none) |
| `turn.start` | `detached`, `create-only-marker`, `heartbeat`, `publish-gate` |
| `turn.get` | `authoritative-absence`, `heartbeat`, `tombstone` |
| `turn.events` | `cursor`, `gap-detection`, `expiry`, `post-exit` |
| `turn.stop` | `cancel`, `interrupt`, `group-proof` |
| `health`, `hello` | (none) |

### 5.4 Capability negotiation and refusal (no fallback)

- The caller declares its required operations/features out of band (shell admission policy). A missing or
  differently versioned required capability refuses admission with `capability_missing` — the caller MUST NOT
  dispatch to another backend implicitly.
- An **optional** capability that is missing degrades observably: the caller records the degradation and never
  simulates the missing result.
- A backend that discovers at call time that it cannot honour a declared capability MUST return
  `capability_missing` (or `backend_unavailable` if its provider vanished) and MUST NOT serve a weaker
  approximation.
- A fake/test backend MUST NOT advertise capabilities the real provider does not have; conformance must be runnable
  against the fake without implying real availability.
- `required_boundary` (§6.3) is validated by the caller **before** publishing the effect; the backend validates it
  again and refuses with `boundary_mismatch`. No path in this contract falls back to a weaker boundary.

## 6. Operations

Every operation takes a `params` object with closed fields; an unknown field is `invalid_request`. Every operation
that touches an existing entity requires the caller's `ownership` object (`owner`, `namespace`, optional `labels`)
so the backend can validate it instead of guessing; a mismatch is `ownership_mismatch` and a foreign entity is
`not_found` without leaking metadata. Deadlines are integer milliseconds, `1 <= deadline_ms <= limits.max_deadline_ms`.

### 6.1 `hello`

See §5. No parameters. Read-only.

### 6.2 `health`

`params: {}` → `result: {"status":"ok"|"degraded","capabilities_digest":"<sha256-hex of canonical capabilities>"}`

- `ok` means every operation listed in `hello` can be served now; `degraded` means at least one listed capability
  currently cannot, and the caller MUST stop using it (and re-read `hello` after reconnect).
- `health` MUST NOT create/stop/adopt anything and MUST NOT be used to infer presence or absence.

### 6.3 `workspace.create`

```json
{
  "workspace_id": "ws-1a2b3c4d5e6f7a8b",
  "request_id": "req-7d5c1a2b4e6f",
  "input_fingerprint": "…64 hex…",
  "ownership": {"owner": "patrol", "namespace": "rt1-ns-a1b2", "labels": {"card": "r3.1.1"}},
  "base": {"base_sha": "…40 hex…", "branch": "feat/r3.1.1-runtime1-local"},
  "root_ref": "allowlist-ref-7f3e",
  "required_boundary": "local-trusted",
  "publish_gate": {"fence": 42, "issued_at_ms": 1765900000000}
}
```

→ `result: {"workspace_id":"…","state":"running","workspace_ref":"opaque non-path handle"}`

MUST:

- be idempotent under the §4.2 key; a replay returns `running`, or `exited` **with the workspace receipt** if the
  workspace already ended, for the same entity;
- validate `ownership`/`namespace`/`labels` and refuse a foreign or relabeled entity (`ownership_mismatch`);
- refuse `required_boundary` that differs from its own `boundary` (`boundary_mismatch`) before creating anything;
- register `base_sha`/`branch`/ownership before any process starts and expose them through `workspace.get`;
- keep the workspace inside its declared root policy: no host path traversal, no symlinked root, no artifact outside
  the allowlist (§6.7);
- return `workspace_unavailable` when the provider knows the workspace but cannot serve it now;
- satisfy §8.6: validate `publish_gate.fence` strictly above the durable watermark and persist it atomically with the
  anchor, refusing a stale fence with `conflict` before creating anything.

MUST NOT: start a turn, run a harness, read a secret, or infer absence because a CLI is missing.

### 6.4 `workspace.get`

`params: {"workspace_id","ownership","request_id","absence_fence"?}` →
`result: {"workspace_id","state":"running"|"exited"|"absent_authoritative"|"unknown", …}`

- `running` carries `evidence` (`{"kind":"marker+provider","checked_at_ms":…}` or `{"kind":"registered"}`);
- `exited` carries a workspace receipt (§9);
- `absent_authoritative` carries `absence_kind` (`never_launched`|`retired`), `anchor: "absent"`, `checked_at_ms`
  and, for `retired`, the `tombstone` object; it is only reachable with a valid `absence_fence` (§8);
- `unknown` means the backend cannot prove presence or absence; it MUST NOT be downgraded to absence.
- `not_found` is returned for a foreign id and MUST NOT leak existence, metadata or a receipt.
- A deleted workspace is `absent_authoritative` with `absence_kind: "retired"` and a completed teardown, never a bare
  `not_found`.

### 6.5 `workspace.stop`

`params: {"workspace_id","ownership","request_id","mode":"cancel","deadline_ms":30000}` →
`result: {"workspace_id","state":"exited","receipt":{…}}` or error `uncertain`.

- `mode` is closed to `cancel` for a whole workspace: interrupting a single step is a `turn.stop` concern, so a
  workspace cannot be left half-alive by a stop.
- Idempotent by `(workspace_id, ownership, request_id)`; a replay returns the same receipt and a different `mode`
  value is `invalid_request`.
- MUST signal only entities whose identity it can prove (§13.2); with no proof it MUST return `uncertain` and MUST
  NOT signal anything.
- MUST NOT claim the workspace ended because a supervisor/CLI died (§8.4).

### 6.6 `workspace.delete`

`params: {"workspace_id","ownership","request_id"}` →
`result: {"workspace_id","deleted":true,"tombstone_id":"ts-…","teardown":"complete"}`

- Idempotent; a replay returns the same `tombstone_id`.
- Deletes only its own worktree/sandbox (ownership, identity, root policy). A foreign or unproven entity yields
  `ownership_mismatch`/`uncertain`, never a best-effort deletion.
- Writes the tombstone **before** teardown and reports `teardown: "complete"` only after teardown is proven;
  otherwise it returns `workspace_unavailable` with `teardown: "pending"` semantics (the tombstone exists, the
  removal does not). A pending teardown is never reported as authoritative absence.

### 6.7 `artifact.put`

```json
{
  "workspace_id": "ws-1a2b3c4d5e6f7a8b",
  "artifact_id": "art-9a8b7c6d5e4f",
  "request_id": "req-…",
  "ownership": {"owner": "patrol", "namespace": "rt1-ns-a1b2"},
  "input_fingerprint": "…64 hex…",
  "kind": "input"|"output",
  "digest": "…64 hex sha-256 of the decoded bytes…",
  "content": {"encoding": "base64", "data": "…"},
  "staging_ref": "allowlist-ref-7f3e"
}
```

`content` XOR `staging_ref` (exactly one) → `result: {"artifact_id","digest","bytes"}`

MUST:

- accept only bounded inline base64 (`max_artifact_bytes` decoded) or an allowlisted **regular file** reference;
  refuse symlinks, hardlinks, devices, sockets, FIFOs, directories and paths outside the allowlist with
  `invalid_request` (§12);
- recompute SHA-256 and refuse a mismatch with `conflict` (never store a mislabeled artifact);
- enforce `max_line_bytes` on the encoded envelope: if base64+JSON overhead would exceed the line cap, the put is
  `oversize` even when the decoded size fits;
- be idempotent per `artifact_id` (§4.2 projection): same digest returns the stored metadata, a different digest is
  `conflict` and never overwrites;
- never store secrets. A prompt is a bounded input artifact, always separate from any secret material.

### 6.8 `artifact.get`

`params: {"workspace_id","artifact_id","ownership","digest"?,"content_mode":"inline"|"staging_ref","request_id"}` →

- `content_mode: "inline"` (default) → `result: {"artifact_id","digest","bytes","encoding":"base64","data":"…"}`;
  if the inline envelope would exceed `max_line_bytes` the backend MUST return `oversize` (it MUST NOT truncate).
- `content_mode: "staging_ref"` → `result: {"artifact_id","digest","bytes","staging_ref":"allowlist-ref-…"}`,
  written into the backend's staging allowlist as an owner/mode/no-follow regular file.
- `artifact.get` is the **only** operation allowed to carry artifact bytes (§12); every other channel is
  metadata-only.
- A digest mismatch inside the backend is `uncertain` (corruption), never a silently repaired value; an absent
  artifact is `not_found`.

### 6.9 `artifact.list`

`params: {"workspace_id","ownership","cursor"?,"limit"?<=limits.max_list_limit,"request_id"}` →
`result: {"artifacts":[{"artifact_id","kind","digest","bytes"}],"next_cursor":"…"|null}`

- Deterministic stable order (creation order, ties by `artifact_id` bytes). The name is unique: no
  `artifact.follow`/`artifact.stream` alias.
- `artifact.list` is read-only and independent of the workspace state machine: it is answerable while the workspace
  is `running` or `exited` (until teardown) and `not_found` afterwards.

### 6.10 `turn.start`

```json
{
  "workspace_id": "ws-1a2b3c4d5e6f7a8b",
  "turn_id": "turn-2b3c4d5e6f7a",
  "request_id": "req-…",
  "ownership": {"owner": "patrol", "namespace": "rt1-ns-a1b2"},
  "dispatch_ref": "dk-0001",
  "input_fingerprint": "…64 hex…",
  "input": {"artifact_id": "art-9a8b7c6d5e4f", "digest": "…64 hex…"},
  "deadline_ms": 30000,
  "required_boundary": "local-trusted",
  "publish_gate": {"fence": 43, "issued_at_ms": 1765900001000}
}
```

→ `result: {"workspace_id","turn_id","state":"running","marker_id":"mk-…","evidence":{…}}`, or
`{"workspace_id","turn_id","state":"exited","receipt":{…}}` for a replay of a finished turn, or
`{"workspace_id","turn_id","state":"unknown"}` when a replay finds the anchor but can prove neither liveness nor
exit. A **fresh** launch never answers `unknown`.

MUST:

- be idempotent under the §4.2 key; a replay returns the current authoritative state (`running`|`exited{receipt}`),
  never `absent_authoritative` — absence is not a `turn.start` outcome;
- a `running` result (fresh or replay) MUST carry `evidence` with the same shape as `turn.get` (§8.5): a start that
  cannot prove liveness answers `unknown` through `turn.get` and MUST NOT be reported as `running`;
- write a **create-only anchor** for `turn_id` inside the workspace/sandbox **before** launching anything; the anchor
  is the durability evidence for §8;
- launch detached from the adapter: the turn's process/state survives EOF and adapter death (§2.4);
- accept the input only through a bounded input artifact, never as inline prompt text on argv, never in an
  environment variable, never as a secret;
- refuse a foreign/unknown workspace (`not_found`/`ownership_mismatch`), a boundary mismatch, and a fingerprint
  mismatch (`conflict`);
- satisfy §8.6 before launching: validate `publish_gate.fence` strictly above the durable watermark, persist it with
  the anchor, and refuse a stale fence with `conflict` (a stale publish never launches).

MUST NOT: execute twice for the same key; treat a missing anchor as permission to relaunch; promise exactly-once
across a `timeout` (§10.3).

### 6.11 `turn.get`

`params: {"workspace_id","turn_id","ownership","request_id","absence_fence"?}` →
`result: {"workspace_id","turn_id","state":…, …}`

- `running` MUST carry `evidence` (§8.5). A readable anchor without a heartbeat or live identity proof is **not**
  `running`: it is `unknown`, because an anchor written before launch does not prove the turn runs.
- `exited` MUST carry the turn receipt (§9).
- `absent_authoritative` requires a valid `absence_fence` and carries `absence_kind` (`never_launched`|`retired`),
  `anchor: "absent"`, `checked_at_ms` and, for `retired`, the `tombstone`; **only `absence_kind: "never_launched"`
  permits a Retry of the same `turn_id`** (§8.3).
- `unknown` (IO error, provider unreachable, unreadable anchor, adapter cannot reconcile) MUST NOT enable
  redispatch and never becomes absence.

### 6.12 `turn.events`

`params: {"workspace_id","turn_id","ownership","request_id","since_cursor":"…"|null,"max_events":N,"max_bytes":N,"deadline_ms":N}` →
`result: {"events":[{"seq":1,"cursor":"c-0001","at_ms":1234,"kind":"stdout"|"stderr"|"exit"|"marker"|"receipt","bytes":N,"digest":"…64 hex…","truncated":false}],"next_cursor":"…"|null,"gap":false,"expired":false,"eof":false}`

MUST:

- be a **pull** with a bounded cursor: `max_events <= limits.max_events_per_poll`, cumulative event bytes
  `<= max_bytes` (default and ceiling `limits.max_events_bytes_per_poll`), per-event bytes `<= limits.max_event_bytes`;
- return events strictly after `since_cursor` in a total order with an opaque monotonic `next_cursor`;
- send **metadata only** — no event body on the wire. `digest`/`bytes` describe the body, which lives in the
  workspace log artifact and is read with `artifact.get` (§6.8). `truncated: true` is allowed only for a `stderr`
  event whose body exceeded `max_event_bytes` when it was written to the log;
- signal `gap: true` when the requested cursor was evicted, `expired: true` when retention is over, `eof: true` when
  no further events will be produced; after `eof` the log stays readable with `artifact.get` until teardown;
- be re-attachable: a fresh connection plus `hello` plus `turn.events` with a stored `next_cursor` resumes the same
  stream (or reports `gap`/`expired` honestly);
- be aliased by no other name (`follow`/`stream` are not operations).

### 6.13 `turn.stop`

`params: {"workspace_id","turn_id","ownership","request_id","mode":"cancel"|"interrupt","deadline_ms":N}` →
`result: {"workspace_id","turn_id","state":"exited","receipt":{…}}` (mode `cancel`) or
`result: {"workspace_id","turn_id","state":"running","interrupt":"delivered","evidence":{…}}` (mode `interrupt`,
turn record preserved) or error `uncertain`.

- Idempotent by `(workspace_id, turn_id, ownership, request_id)`; `mode` is intent and is compared after the key
  (§4.3): the same `request_id` with a different `mode` is `conflict`, never a second key.
- MUST signal only on proven identity (§13.2); otherwise `uncertain` and no signal.
- MUST NOT infer that a turn never ran from a dead CLI, a missing anchor, a deleted sandbox or a `not_found` (§8.4).

## 7. States and matrices

### 7.1 Workspace states

| State | Produced by | Meaning | Allowed next |
| --- | --- | --- | --- |
| `running` | `create`, `get` | Registered and usable. | `turn.start`, `stop`, `delete`, `get` |
| `exited` | `get`, `stop` | Workspace ended; workspace receipt present. | `delete`, `get` (replay) |
| `absent_authoritative` | `get` (with fence) | Proven absent, `never_launched` or `retired` (teardown complete). | `create` with a **new** id only |
| `unknown` | `get` | Presence/absence cannot be proven. | `get` only; never `create`/`turn.start` |

### 7.2 Turn states

| State | Produced by | Meaning | Allowed next |
| --- | --- | --- | --- |
| `running` | `start`, `start` replay, `get` with evidence | Anchor plus heartbeat or live identity proof. | `get`, `events`, `stop` |
| `unknown` (start replay) | `start` replay | Anchor exists but neither liveness nor exit is provable. | `get` only; no relaunch |
| `exited` | `get`, `stop`, `start` replay of a finished turn | Terminal; turn receipt present. | `get` replay, `events` until expiry |
| `absent_authoritative` | `get` (with fence) | `never_launched` (Retry allowed) or `retired` (no Retry). | Retry only for `never_launched` |
| `unknown` | `get` | Cannot prove running/exited/absent. | `get` only; **no redispatch** |

### 7.3 Operation matrix

Common transport-level codes, available to every operation regardless of row: `invalid_request`,
`version_unsupported` (handshake), `oversize`, `rate_limited`, `backend_unavailable`, `timeout`, `cancelled`,
`internal`. Rows add the operation-specific codes; a backend MUST NOT return a code outside "common ∪ row".

| Operation | Mutating | Idempotency key | Deadline | Additional codes |
| --- | --- | --- | --- | --- |
| `hello` | no | — | 30 s | — |
| `health` | no | — | 30 s | — |
| `workspace.create` | yes | fingerprint (§4.2) | 30 s | `capability_missing`, `workspace_unavailable`, `conflict`, `ownership_mismatch`, `boundary_mismatch`, `uncertain` |
| `workspace.get` | no | — | 30 s | `capability_missing`, `not_found`, `ownership_mismatch`, `workspace_unavailable`, `conflict`, `uncertain` |
| `workspace.stop` | yes | `(workspace_id, ownership, request_id)` | 30 s | `capability_missing`, `not_found`, `ownership_mismatch`, `uncertain` |
| `workspace.delete` | yes | `(workspace_id, ownership, request_id)` | 60 s | `capability_missing`, `not_found`, `ownership_mismatch`, `workspace_unavailable`, `uncertain` |
| `artifact.put` | yes | fingerprint (§4.2) | 30 s | `capability_missing`, `not_found`, `ownership_mismatch`, `conflict`, `uncertain` |
| `artifact.get` | no | — | 30 s | `capability_missing`, `not_found`, `ownership_mismatch`, `uncertain` |
| `artifact.list` | no | — | 30 s | `capability_missing`, `not_found`, `ownership_mismatch` |
| `turn.start` | yes (effect) | fingerprint (§4.2) | 30 s | `capability_missing`, `workspace_unavailable`, `not_found`, `conflict`, `ownership_mismatch`, `boundary_mismatch`, `uncertain` |
| `turn.get` | no | — | 30 s | `capability_missing`, `not_found`, `ownership_mismatch`, `workspace_unavailable`, `conflict`, `uncertain` |
| `turn.events` | no | — | 30 s | `capability_missing`, `not_found`, `ownership_mismatch` |
| `turn.stop` | yes | `(workspace_id, turn_id, ownership, request_id)` | 30 s | `capability_missing`, `not_found`, `ownership_mismatch`, `conflict`, `uncertain` |

Notes:

- `not_found` never carries an absence claim: authoritative absence is a `get` **state**, reachable only with a
  fence (§8.3).
- `timeout` is available to every operation and always means "unknown outcome", never "did not happen".
- `health` may legitimately answer `degraded` while one capability is `rate_limited`; a degraded capability is
  reported by the operation itself, so no row-specific `rate_limited` is needed (it is common).

## 8. Absence, fences and reconciliation

### 8.1 Why this is normative

`turn.start` is an effect and `timeout` is not an outcome. A shell that must decide "retry or not" needs a claim it
can trust, and a backend without the shell's database cannot manufacture that claim by itself.

### 8.2 Who is authoritative for what

| Fact | Authority |
| --- | --- |
| Which ids were ever issued and for which intent | shell ledger (its own write transaction) |
| Whether a publication window for an id is closed | shell (it owns the publish step, §10.1) |
| Whether an anchor/tombstone exists in the backend and what it says | backend (durable files/provider labels) |
| Freshness of that observation | backend (`checked_at_ms`) |
| Whether "never launched" is provable overall | **both**: shell asserts the closed window; backend asserts the anchor is absent and it saw no create/start for that id after the fence instant |

The shell MUST validate the fence inside its own write transaction before it closes an effect as not-started. The
backend MUST refuse to answer authoritative absence without the fence and MUST compare the fence instant against
every create/start it has observed for that workspace.

### 8.3 `absence_fence` and `absence_kind`

`absence_fence` (optional in `get`, required for any authoritative absence):

```json
{"epoch": "pe-0001", "window": "closed", "fence": 41, "fenced_at_ms": 1765900000000}
```

`publish_gate` (required on every publishing operation: `workspace.create`, `turn.start`):

```json
{"epoch": "pe-0001", "fence": 42, "issued_at_ms": 1765900000000}
```

The `fence` is a monotonic integer minted by the shell and `epoch` identifies the shell's ledger generation. The backend
keeps **one durable namespace state object** — `{epoch, watermark, last_absence?}` — and enforces it with a
compare-and-set in **every** operation that reads or advances it (publish and fenced `get`, §8.6). Audit timestamps
(`fenced_at_ms`/`issued_at_ms`) are never the barrier: a timestamp cannot exclude a request that is delivered later.

`workspace.get`/`turn.get` rules:

1. Without `absence_fence` (or with `window != "closed"`), the backend MUST NOT return `absent_authoritative`; it
   returns `unknown`.
2. With a fence, the backend MAY return `absent_authoritative` only through **one serializable compare-and-set** that
   reads the namespace state and the anchor/tombstone, validates, advances the watermark and commits **before** the
   answer is emitted. All of these must hold inside that single step:
   - `absence_fence.epoch` equals the recorded `epoch` of the namespace (a mismatch, including an older or unknown
     generation, is `conflict`);
   - `absence_fence.fence` is strictly greater than the recorded `watermark`, so no accepted publish can be older
     than the fence;
   - no anchor exists for the id, or a tombstone exists with `teardown: "complete"`;
   - ownership matches and `checked_at_ms` is generated in this step (fresh, not older than
     `limits.stale_after_ms`);
   - the CAS commits `watermark = fence` and a **fully identified** `last_absence` durably:
     `{op, workspace_id, turn_id?, ownership{owner,namespace}, request_id, fence, epoch, kind, checked_at_ms}`; the
     answer is emitted only after the commit. A CAS failure (a concurrent publish or another probe won) is `conflict`,
     never absence.
3. `last_absence` is replayable **only** by a request that matches every recorded field exactly: `op`, `workspace_id`,
   `turn_id` (for turn probes), `ownership` (owner and namespace), `request_id`, `epoch` and `fence`. Any difference —
   another workspace/turn id, another owner/namespace, another `request_id`, another epoch — is **not** a replay:
   - a probe for a **different** entity with `fence <= watermark` is `conflict` (stale fence), never an inherited
     absence, so an absence proven for A can never authorize a Retry of B;
   - the same entity with a **higher** fence re-probes with a new CAS;
   - the same entity with a lower fence, or with the same fence but a different `request_id`, is `conflict`.
   A replay must therefore be requested by the same logical request that produced the original answer (§4.1), which is
   what makes a double Retry impossible: two distinct retries carry distinct `request_id`s.
4. The result MUST carry `absence_kind`:
   - `never_launched` — no anchor was ever written and no create/start was observed: the **only** kind that permits
     a Retry of the same id;
   - `retired` — a tombstone with `teardown: "complete"` proves a previous entity was removed: the id is burnt and
     MUST NOT be retried or reused.
5. A tombstone with `teardown: "pending"` is **not** absence: the backend returns `workspace_unavailable` (the id is
   known, the removal is unproven) and the caller MUST wait/reconcile.
6. After a backend or provider restart with no readable anchor, tombstone **or** namespace state, the answer is `unknown`
   — never absence; and a publishing call is refused (`backend_unavailable`) rather than launched unguarded.

Only committed state is observable: a publish that has not completed its CAS is invisible to a probe, so a probe
never "sees" an in-flight request and never infers absence from a race it cannot observe. Conversely, a probe
fence that is not strictly above the watermark (including the same fence used by a publish that already
committed) is `conflict`.

None of the following is sufficient, alone or in combination: a missing anchor, a dead CLI/supervisor, a provider
`get`/`list` returning nothing, `not_found`, an empty directory, a stopped adapter, a restarted backend, or an IO
error.

### 8.4 Dead process is not absence (and not failure either)

A dead supervisor, a reaped child or a vanished CLI proves only that *something* died. It never proves a turn never
started, never proves a turn ended, and never authorizes a signal or a redispatch. Only an anchor plus receipt (or
the shell ledger) may.

### 8.5 `running` evidence

- `running` MUST carry `evidence`: `{"kind":"heartbeat","heartbeat_at_ms":N}` (fresh within
  `limits.stale_after_ms`) or `{"kind":"live-identity","pgid":N,"leader_start":{…}}` for a local backend that can
  prove the process is alive.
- An anchor without heartbeat or live identity proof is `unknown`, never `running`: the anchor is written before
  launch, so its presence alone proves only "a start was attempted".
- `heartbeat_at_ms` is provider/backend metadata, not an event, and MUST NOT be used as proof of completion.

### 8.6 `publish_gate`: monotonic fence checked atomically before any launch

A timestamp cannot exclude a request that is delivered later. The barrier is therefore a **durable monotonic fence**,
not a clock:

- The shell mints `publish_gate.fence` as a strictly increasing integer per namespace and sends it with every
  publishing call (`workspace.create`, `turn.start`). It is part of the request, not of the fingerprint (§4.2).
- The backend keeps one durable **namespace state** `{epoch, watermark, last_absence?}` (with `last_absence` carrying
  the full identity of §8.3 rule 2) and performs an atomic
  compare-and-set **before** launching anything: accept only when `publish_gate.epoch` equals the recorded epoch (or
  the namespace is in bootstrap) and `publish_gate.fence > watermark`; then persist `watermark = fence` together with
  the anchor in the same durable step. Publishing and fenced `get` (§8.3) use the **same** CAS over the same object,
  so their interleavings are linearizable:
  - probe wins first: it commits `watermark = fence`, answers absence, and a publish minted with a lower fence then
    fails its CAS (`conflict`) and never launches;
  - publish wins first: it commits `watermark` and writes the anchor, so a later probe sees the anchor and cannot
    answer absence.
- A backend MUST NOT answer an absence or launch a publish before the CAS commit is durable; it MUST NOT reuse a
  watermark it failed to persist (unreadable/unwritable state is `backend_unavailable` for publish, `unknown` for
  absence).
- A publish with `fence <= watermark` is **stale**: it is refused with `conflict` (param `publish_gate`) and nothing is
  launched. This holds for a request that arrives after an absence answer, after a replay, after an adapter restart,
  or after another publish: the ordering, not the arrival time, decides.
- Answering an authoritative absence also persists `watermark = absence_fence.fence` (§8.3 rule 2). Any in-flight
  publish minted before that fence is therefore stale when it finally arrives, which closes the window between the
  absence answer and a late launch.
- A legitimate retry after `never_launched` mints `fence > watermark`; it is a new attempt of the same id and the
  only case where the same `turn_id` may launch again.
- Replay resolution comes first: if an anchor already exists for the key with the same intent, the backend returns
  the current state (`running`/`exited`) regardless of the fence, because no launch is needed.
- Restart: the namespace state MUST be durable across backend/provider restarts. If it cannot be read, publishing is
  refused (`backend_unavailable`) and absence answers `unknown`; an unguarded launch is never allowed.
- **Epoch bootstrap and restore.** A namespace with no recorded state is in bootstrap: the first publishing call (or
  fenced probe) records the presented epoch and fence. Afterwards an epoch mismatch is `conflict`, including a newer
  epoch produced by a shell restore — the backend cannot verify a restore by itself. Recovery is an explicit,
  auditable reset: `publish_gate: {"epoch": "pe-0002", "fence": 57, "reset_of": "pe-0001"}` is accepted only when
  `reset_of` equals the recorded epoch **and** `fence > watermark`, and the CAS records the new epoch with the new
  fence. A reset never lowers the watermark and never revives a retired id; an epoch that differs from the recorded
  one without `reset_of` is `conflict`.
- **Capability.** A backend/provider that cannot provide a durable per-namespace CAS barrier MUST NOT claim
  `publish-gate`: publishing refuses with `capability_missing`, absence answers `unknown`, and the gap is escalated
  before any extra persistence is added. A provider label alone, without a compare-and-set, is not a barrier.
- Quiescence is an alternative only when a provider can prove a drained namespace (no in-flight create/exec); a
  backend that uses it MUST state so and still answer `unknown` when the proof is missing.

## 9. Receipts

A receipt is typed evidence about an ended entity. It is **evidence, not a cryptographic proof**: it is written by
the same UID/boundary as the execution and a compromised local-trusted actor could forge it. Consumers MUST treat it
as an audit record, never as a signature.

`receipt.kind` is a closed union of two shapes.

Turn receipt (`kind: "turn"`):

```json
{
  "kind": "turn",
  "receipt_version": 1,
  "backend": {"name": "local", "version": "0.1.0"},
  "boundary": "local-trusted",
  "workspace_id": "ws-1a2b3c4d5e6f7a8b",
  "turn_id": "turn-2b3c4d5e6f7a",
  "request_id": "req-7d5c1a2b4e6f",
  "dispatch_ref": "dk-0001",
  "input_digest": "…64 hex…",
  "artifacts": [{"artifact_id": "art-9a8b7c6d5e4f", "kind": "output", "digest": "…64 hex…", "bytes": 512}],
  "outcome": "succeeded",
  "exit_code": 0,
  "started_at_ms": 1765900000000,
  "ended_at_ms": 1765900042000,
  "provider_proof": {"kind": "process-group", "pgid": 41234, "leader_start": {"mechanism": "starttime", "value": "9876543"}, "worktree_ref": "allowlist-ref-7f3e"}
}
```

Workspace receipt (`kind: "workspace"`): `receipt_version`, `backend`, `boundary`, `workspace_id`, `request_id`,
`outcome`, `ended_at_ms`, `provider_proof`. It carries **no** `turn_id`, `dispatch_ref`, `input_digest` or `artifacts`
fields, because a workspace is not a turn (a receipt that carried them would be lying).

Rules:

- `outcome` is closed: `succeeded|failed|cancelled|uncertain`.
- `provider_proof` is a closed union: `{"kind":"process-group", pgid, leader_start, worktree_ref}`,
  `{"kind":"sandbox", name, labels, owner}` or `{"kind":"none"}`. A local-trusted receipt MUST NOT claim a sandbox
  proof and vice versa.
- `exit_code`/timings are included only when provable; a value is never fabricated.
- No secret, prompt text, transcript, terminal screen content, environment dump, raw stderr, absolute path or PII.
- Receipts are **immutable**: the same ended entity always returns byte-identical receipt content on replay, and an
  existing receipt is never edited in place.
- `uncertain` is a valid outcome and is terminal until new evidence appears. When new evidence proves the outcome, the
  backend publishes a **new** receipt for the same entity carrying `supersedes_ref` (the SHA-256 of the previous
  receipt's canonical JSON) and the new `outcome`; a receipt is never rewritten, and a new receipt without
  `supersedes_ref` for an entity that already had one is `internal`.
- **Retention of superseded receipts:** the backend keeps superseded receipts for the entity's retention window and
  lists them as `superseded_receipts: [{sha256, outcome}]` (metadata only) in the `get` result; the full previous
  receipt stays with the shell that consumed it. Without that retention a supersede is refused (`internal`), so an
  audit trail is never silently lost.

## 10. Effect semantics

### 10.1 Publish step, never inside a write transaction

1. The shell commits its effect window/claim/fence/open-window and the strict outbox entry **before** the runtime
   call.
2. The runtime call is the *publish* step; it MUST be made outside any write transaction and outside any lock the
   backend could need.
3. The backend executes outside the transaction too; a backend that shares the shell's database is out of contract.
4. A crash between step 1 and step 2 leaves an open window the shell reconciles with `turn.get` (§8).

### 10.2 At most one execution per turn key

- `turn_id` plus the §4.2 projection identifies one execution intent. The backend MUST NOT execute it twice,
  including after EOF, adapter restart, replay or a lost acknowledgement.
- A second intent needs a new `turn_id` and the shell's own evidence that the first one is closed.

### 10.3 Timeout is not an outcome

- A `timeout` says nothing about whether the turn started, is running or ended. `runtime/1` therefore promises *at
  most one execution for a given key* plus *authoritative reconciliation*, never exactly-once.
- After any timeout the caller MUST reconcile with `turn.get` before deciding. `unknown`/IO → `uncertain` and **no**
  redispatch.
- Only `absence_kind: "never_launched"` (§8.3) permits a Retry of the same `turn_id`; a new attempt under a new
  `turn_id` is a shell decision recorded in the shell, never a backend fallback.

## 11. Limits

| Limit | Value | Enforced on |
| --- | --- | --- |
| `max_line_bytes` | 262144 (256 KiB) | every NDJSON line, request and response, including newline |
| `max_inflight` | 8 | concurrent unanswered requests per connection |
| `max_events_per_poll` | 256 | `turn.events` `max_events` |
| `max_events_bytes_per_poll` | 262144 | cumulative `bytes` in one `turn.events` result |
| `max_event_bytes` | 8192 | a single event body (metadata `bytes` field) |
| `max_artifact_bytes` | 262144 | decoded artifact bytes (`artifact.put`/`artifact.get`) |
| `max_input_bytes` | 262144 | a turn's input artifact |
| `max_list_limit` | 256 | `artifact.list` `limit` |
| `default_deadline_ms` | 30000 | any operation without an explicit deadline |
| `max_deadline_ms` | 300000 | explicit `deadline_ms` |
| `stale_after_ms` | 120000 | freshness of `running` heartbeat evidence and of `checked_at_ms` |
| `event_retention_events` | 4096 | event retention (beyond it a cursor is `gap: true`) |
| `event_retention_ms` | 86400000 | event retention in time (beyond it `expired: true`) |
| `close_grace_ms` | 5000 | orderly adapter shutdown after stdin close |
| `idle_close_ms` | 600000 | backend may close an idle connection |

- Exceeding a size limit → `oversize`; exceeding `max_inflight` → `rate_limited`; exceeding a deadline → `timeout`;
  exceeding `max_list_limit`, unknown fields or wrong types → `invalid_request`.
- Base64/JSON overhead counts against `max_line_bytes`: a payload whose *decoded* size fits but whose *encoded*
  envelope does not is `oversize`.
- Limits are published in `hello`; a backend MUST reject with the exact code, never truncate silently. The only
  truncation allowed is a `stderr` event body at write time, flagged `truncated: true` (§6.12).

## 12. Secrets, sanitization and files

- **Nothing secret on the wire.** No secret, token, cookie, key, canary, credential or provider config in `params`,
  `result`, `error`, `stderr`, receipts or logs. Prompts travel only as a bounded input artifact, kept separate from
  any secret material.
- **Artifact bytes have exactly one channel:** `artifact.get` (§6.8), inline or by `staging_ref`. Every other
  channel — events, receipts, errors, `stderr`, diagnostics — is metadata-only (`digest`/`bytes`), and MUST NOT
  carry artifact content.
- **No secret in argv/env.** A backend MUST NOT pass secrets or prompts as command-line arguments or environment
  variables and MUST NOT accept them from an inherited environment. Provider auto-setup flags, environment
  injection flags and driver-config blobs are forbidden (§13.3).
- **No raw transcript by default.** No terminal screen scraping, no PTY transcript, no raw terminal read as a result
  channel. Results come from a structured wrapper file written by the backend into the workspace.
- **Files:** artifacts are regular files validated by owner/mode/no-follow/link-count; symlinks, hardlinks, device
  nodes, FIFOs, sockets and directories are refused (`invalid_request`). Roots are real paths without traversal.
- **Redaction before emit:** redact before writing `stderr`, receipts, events and errors. Closed error codes carry
  no values; this is the primary anti-leak mechanism and MUST be tested negatively.
- **PII:** fixtures, examples and logs are synthetic. A backend MUST NOT echo prompt content, artifact content or
  machine paths into any emitted field.

## 13. Backend profiles

### 13.1 `local-trusted`

Same UID as the shell: not a sandbox, no isolation claim. The receipt declares `boundary: "local-trusted"` and a
`process-group` provider proof. Documented limit: a descendant that calls `setsid` escapes the controlled group; the
backend MUST declare that limit and MUST report `uncertain`, not success, when its identity proof is missing (for
example after a restart with no verifiable start instant).

### 13.2 Process identity (platform mechanisms)

- Linux: process-group id plus the kernel per-process `starttime` of the leader.
- macOS: process-group id plus `ps -o pid=,pgid=,lstart=`. Because `lstart` has 1-second resolution, the identity
  MUST be combined with the `turn_id` in the supervisor's non-secret argv and with the durable anchor; otherwise a
  reused PID/PGID inside the same second is ambiguous.
- A check-then-signal sequence has an inherent TOCTOU window: signalling MUST be performed by a supervisor that keeps
  the leader/group under its ownership, and a reused PID/PGID MUST NOT be signalled. Without proof, return
  `uncertain` and signal nothing.

### 13.3 Sandbox provider (no native detached turn)

Normative requirements for a sandbox backend. They are stated without provider-specific private names so the public
contract stays implementation-neutral.

- **Explicit local target.** Every action names its gateway/workspace explicitly on the command line or in config
  passed by the operator; no implicit default target and no remote machine.
- **Manual approval.** Provider configuration, policy/image selection and credential provisioning are operator
  actions performed with explicit PM approval; the adapter never configures a gateway or a provider by itself.
- **Image and policy pinned by digest.** The image reference and the policy bundle are pinned by digest and recorded
  in the workspace anchor; an unpinned reference is `invalid_request`.
- **Provider auto-setup disabled.** The non-interactive provider bootstrap MUST be disabled, and the adapter MUST
  refuse to run without it. Flags that inherit the caller's environment, auto-create a provider from local
  credentials, or inject a driver config blob are **forbidden** (the adapter MUST reject them and MUST NOT emulate
  them by another route).
- **Sanitized environment.** The provider child process receives a minimal explicit environment; nothing from the
  adapter's environment is inherited except a closed allowlist of non-secret variables.
- **Workspace idempotency.** Deterministic sandbox name derived from `workspace_id` + namespace plus ownership
  labels; `create` on an existing name validates labels and yields `conflict`/`ownership_mismatch` on divergence,
  never adoption.
- **Turn = upload + anchor + detached supervisor.** Input via the bounded staging allowlist (regular file,
  digest-verified), a create-only anchor for `turn_id` written inside the sandbox **before** launch, and a detached
  supervisor writing log, exit status, heartbeat and receipt. `turn.get` reads anchor/exit/receipt/heartbeat;
  `turn.events` reads the log by byte offset.
- **CLI discipline.** Non-interactive execution (no PTY, no transcript) with an explicit timeout. That timeout bounds
  the CLI call; it does not prove the detached supervisor ended.
- **Ownership before action.** Machine-readable `get`/`list` output is validated for owner/namespace before any
  action; a foreign or unlabelled sandbox is refused.
- **Fail closed.** If the provider loses state or an anchor cannot be read, return `unknown`/`uncertain`; never infer
  absence from a dead CLI, an empty `list` or a missing file.
- **No local database.** Identity lives in provider labels/names/anchors plus the shell; if an implementation finds
  it needs additional local persistence (for example tombstones beyond the anchor), it stops and escalates instead of
  adding storage.
- **Fake vs real.** The fake provider used in tests models create/get/list/exec/stop/ownership/lost-ack/late-exec/
  anchor semantics and never advertises real sandbox availability. A real-provider smoke test is a separate,
  PM-gated step which proves detach/stop/late-exec/restore/ownership before any real capability is announced.

### 13.4 Terminal-multiplexer backend

- Pins the provider schema/version in `hello`; terminal control operations sit behind the same port, but results and
  receipts come only from the structured wrapper file in the workspace — never from a terminal read.
- Unprovable identity or capability → `backend_unavailable`/`uncertain`; opt-in and `local-trusted`; no global
  configuration, no remote machine, no shared database.

## 14. Conformance

- [spec/runtime-1/](../spec/runtime-1/README.md) holds the synthetic corpus: replayable request/response fixtures,
  stateful scenarios (setup, crash, restart, provider loss, late request, fence, tombstone, non-reuse, concurrency),
  golden fingerprint vectors derived from the fixtures, and manifests.
- [spec/runtime-1/MANIFEST.sha256](../spec/runtime-1/MANIFEST.sha256) pins every fixture by SHA-256;
  [spec/runtime-1/CONTRACT.sha256](../spec/runtime-1/CONTRACT.sha256) pins this document, so a contract edit cannot
  ship without a corpus/manifest change. Both are `sha256sum`-checkable.
- Consumers copy the corpus verbatim, verify both manifests, and MUST fail a drift test on missing, extra, modified
  or version-mismatched entries (§3 of [docs/R3.1.0.md](R3.1.0.md)).
- An adapter PR MUST add negative/mutation proofs for every invariant it implements: missing required capability,
  boundary mismatch, ownership mismatch, replay conflict, oversize, timeout → `uncertain`, fence-less absence
  refusal, `retired` no-retry, non-reuse refusal.

## 15. Implementer checklist

- [ ] `hello` first, refused otherwise; `protocol: "runtime/1"`, `boundary`, closed capability features, numeric
      limits including `max_list_limit`/`stale_after_ms`/retention.
- [ ] Envelope `v`/`id`/`op`/`params` → `result` XOR `error`; `v` echoes the request except `version_unsupported`;
      `id: null` only for an undecodable line, followed by close.
- [ ] Closed codes with the fixed `retryable` table; `retryable` never authorizes a fresh publish.
- [ ] Logical `request_id` stable across transport attempts; envelope `id` new per attempt.
- [ ] Fingerprint computed over the closed per-operation projection only (no `input_fingerprint`, `request_id`,
      `deadline_ms` or inline bytes); non-projected fields never change the digest.
- [ ] Replay returns the current authoritative state (`running`/`exited{receipt}`), never a second execution; a
      different projected input is `conflict`.
- [ ] `absent_authoritative` only with a valid `absence_fence`; `absence_kind` distinguishes `never_launched` from
      `retired`; only `never_launched` permits Retry; pending teardown is not absence.
- [ ] `running` only with heartbeat or live identity evidence; an anchor alone is `unknown`.
- [ ] Ownership validated on every entity operation; foreign entities are `not_found` without metadata.
- [ ] `publish_gate.fence` compared atomically with the durable watermark before any launch; a stale fence is
      `conflict` and never launches; an absence answer also advances the watermark.
- [ ] Stop/delete/`turn.stop` idempotency key excludes `mode`; a different intent under the same key is `conflict`.
- [ ] `artifact.put` fingerprint is identical for the same bytes delivered inline or by staging reference.
- [ ] Receipts are immutable; a corrected outcome is a new receipt with `supersedes_ref`.
- [ ] Create-only anchor before launch; detached supervisor; heartbeat/log/exit/receipt written by the backend.
- [ ] Receipts use the closed `kind` union with a typed provider proof, no secret/prompt/transcript/path.
- [ ] Event stream is metadata-only with `digest`/`bytes`; bodies are fetched through `artifact.get`.
- [ ] `artifact.get` is the only content channel; inline overflow is `oversize`, `staging_ref` is the alternative.
- [ ] Limits enforced with `oversize`/`rate_limited`/`timeout`; base64+JSON overhead counted.
- [ ] Sandbox: explicit target, manual approval, digest-pinned image/policy, auto-setup disabled, forbidden flags
      rejected, sanitized environment, ownership validated, fail-closed, smoke only with PM approval.
- [ ] Missing required capability refuses (`capability_missing`); no fallback, no stronger boundary claim.
- [ ] Corpus verified against both manifests; drift test present where the contract is copied.
