# runtime/1 — execution-backend contract (English, v1 — frozen 2026-12-18)

**Status:** normative, frozen contract version `runtime/1` v1 (card R3.1.0 `#95`). Changes require PM `ok`, a new
contract version and an updated fixture manifest. This document is the single source of truth for the wire protocol
and for the in-process port.

**Scope:** how the Patrol shell talks to an execution backend (local worktree, terminal-multiplexer backend, sandbox
provider). It defines transport, envelope, closed error codes, identifiers, idempotency, operations, states, receipts,
limits and sanitization. It does **not** define Patrol workflow state, the effect outbox schema, the CLI, the HTTP API
or any database layout; those stay in the shell.

**Companion docs:** [docs/STANDARDS.md](STANDARDS.md) (common rules), [docs/OPERATIONS.md](OPERATIONS.md),
[docs/R3.1.0.md](R3.1.0.md) (how each backend pins this contract copy and which platform mechanisms it uses), and
[spec/runtime-1/README.md](../spec/runtime-1/README.md) (fixtures, golden values, manifest and drift check).

## 1. Purpose, versioning and scope boundaries

### 1.1 Contract version

- The protocol string is `runtime/1`; its numeric version is `1`. Every request and response carries `v: 1`.
- A backend MUST accept requests with `v` equal to its own contract version and MUST refuse any other `v` with
  `version_unsupported` **before** interpreting `op`/`params` (no partial parsing, no best-effort downgrade).
- Compatibility is negotiated only through `hello` (§5). A backend that cannot serve a requested operation at the
  requested capability version MUST refuse with `capability_missing`; it MUST NOT emulate, alias or fall back
  silently to another backend (for example sandbox → local).
- Additive optional fields inside `result` MUST be ignorable by an older caller; a caller MUST NOT rely on absent
  optional fields. Removing/renaming a field, changing a state name, changing an error code, or changing a limit is a
  breaking change and needs a new contract version.

### 1.2 Normative language

`MUST`/`MUST NOT` are mandatory for every implementation and are the review baseline. `SHOULD` is a documented
deviation: an implementation that deviates MUST record why in its `docs/` contract note. Checklists in §15 are the
acceptance matrix for adapter PRs.

### 1.3 Relationship to the effect protocol and to other contract families

- `turn.start` is an **effect** (it can spend quota/money once real harnesses land). The runtime call is the
  *publish* step of the shell effect protocol: the shell commits its window/claim/fence/outbox state **before** the
  call and **never inside a write transaction** (§10.1).
- `runtime/1` has **no** `run_id` and no notion of public rounds, stages or scoring. Public run/round publication is
  the `trace/1` family; the shell maps `runtime/1` turns to its own run identifiers. A receipt (§9) never claims a
  `run_id` and adapters MUST NOT invent one.
- `runtime/1` defines its own turn/workspace lifecycle. It MUST NOT be read as a workflow contract, and workflow
  contracts MUST NOT be smuggled into `params` as free-form blobs.

## 2. Transport

### 2.1 NDJSON over stdio

Out-of-process backends speak **NDJSON on stdio**: exactly one JSON object per line (`\n` terminated), each line a
complete envelope (§3).

- `stdout` is **exclusive** to protocol envelopes. A backend MUST NOT write logs, banners, progress, warnings or
  debug output to `stdout`; every non-envelope byte on `stdout` is a protocol violation and the caller MUST treat the
  connection as failed (`backend_unavailable`).
- `stderr` carries sanitized diagnostics only: no secrets, prompts, tokens, artifact content, PII or machine paths
  (§12). Diagnostics are not part of the contract; a caller MUST NOT parse them.
- Lines use UTF-8, `\n` only (no `\r`), no BOM, no blank lines, no trailing whitespace after the object.
- A line MUST NOT exceed `limits.max_line_bytes` (§11). A caller MUST refuse to send an oversized line
  (`oversize`); a backend MUST respond `oversize` (and close the connection if it cannot resynchronize framing).
- Message ordering: a backend MUST reply to each request line in a single response line, and MAY interleave replies
  to concurrently in-flight requests (§2.4). Responses are correlated by `id`, never by order.

### 2.2 No unsolicited push

- A backend MUST NOT send any envelope that does not answer a request. There are **no notifications** in `runtime/1`.
- Progress, events and logs are pulled explicitly with `turn.events` (§6.12); the stdio channel is never multiplexed
  with a push stream. This keeps backpressure trivial and makes re-attach after restart possible.
- A caller MUST ignore (and log at most a sanitized counter for) unsolicited lines; an unsolicited line is not an
  event and MUST NOT be merged into `turn.events` state.

### 2.3 EOF, close and connection lifecycle

- The adapter process is **stateless per connection**. EOF/SIGPIPE on the transport MUST terminate only the adapter
  session; it MUST NOT terminate, signal or garbage-collect the backend's workspaces, detached turns, supervisors or
  receipts. State that must survive EOF lives in the backend (worktree/sandbox), never in the adapter's memory.
- After EOF, `workspace.get`/`turn.get` (§6.4, §6.11) remain the only authoritative way to learn what happened; a
  reconnect starts with `hello` again.
- A caller SHOULD close by closing stdin and waiting `limits.close_grace_ms` for the backend to exit; after that it
  MAY terminate the adapter.
- A backend MAY close an idle connection (no in-flight request) after `limits.idle_close_ms`; it MUST NOT close while
  an in-flight request is outstanding, and it MUST NOT abandon a detached turn.
- `close_grace_ms`, `idle_close_ms` are declared in `hello` and are advisory for scheduling only; they never imply a
  turn outcome.

### 2.4 In-process port (same semantics)

- Backends linked into the same process (local worktree runtime, terminal-multiplexer adapter) MUST expose the same
  operations, parameters, results, states, error codes and limits through a synchronous/polling port with an explicit
  deadline argument. The port is the same contract: the NDJSON envelope is the serialization of the same DTOs.
- The port MUST be called **outside** any write transaction and MUST NOT be called while holding a shell lock that
  the backend could re-enter.
- In-process calls are subject to the same `max_inflight` cap per logical connection and the same deadline rules.
- No implementation may gain a capability in-process that it does not declare in `hello`.

## 3. Envelope

### 3.1 Request

```json
{"v":1,"id":"req-7d5c1a2b4e6f","op":"workspace.get","params":{"workspace_id":"ws-1a2b3c4d5e6f"}}
```

| Field | Type | Rule |
| --- | --- | --- |
| `v` | integer | Contract version; MUST be `1`. |
| `id` | string | Transport/request id, unique per connection, 8..64 chars of `[A-Za-z0-9_-]`. Never a secret, never a machine path, never reused for a different request on the same connection. |
| `op` | string | One closed operation name from §6. No aliases. |
| `params` | object | Operation parameters; may be `{}` but MUST be present and MUST be an object. |

`id` is **not** an identity of any durable entity: it never appears in receipts as `request_id` unless the caller
chose to send the same value there (§4.1).

### 3.2 Response

Exactly one line per request, one of:

```json
{"v":1,"id":"req-7d5c1a2b4e6f","result":{}}
{"v":1,"id":"req-7d5c1a2b4e6f","error":{"code":"not_found","retryable":false}}
```

- `v` echoes the request version; `id` echoes the request `id` verbatim.
- `result` and `error` are mutually exclusive and exactly one MUST be present.
- Unknown operations yield `invalid_request` (not `not_found`): `not_found` is reserved for durable entities.

### 3.3 Error object and closed codes

```json
{"code":"conflict","retryable":false,"param":"input_fingerprint"}
```

| Field | Rule |
| --- | --- |
| `code` | Closed set of §3.3.1. |
| `retryable` | Boolean, MUST match the table in §3.4. |
| `param` | OPTIONAL. Name of the offending request parameter, from the closed parameter names of the operation. |

- `error` MUST NOT carry free-form text, values, digests, paths, prompts, IDs, stack traces or timings. Sanitized
  diagnostics belong on `stderr` (§12).
- A backend MUST NOT invent codes. An unexpected internal failure maps to `internal`; an unknown/indeterminate
  outcome maps to `uncertain`; `uncertain` is never allowed to become an absence claim.

#### 3.3.1 Closed code set

| Code | Meaning |
| --- | --- |
| `invalid_request` | Malformed envelope/params, unknown `op`, unknown field, wrong order (`hello` not sent first), framing violation. |
| `version_unsupported` | `v` or protocol/capability version not supported by the backend. |
| `capability_missing` | Operation/feature not offered (or offered at a different version) and required by the caller. |
| `workspace_unavailable` | Workspace exists but cannot serve the operation (stopped/deleting/teardown in progress, provider lost the sandbox state in a way that is not proof of absence). |
| `backend_unavailable` | Backend or its required provider/CLI is absent, unreachable or incompatible. |
| `not_found` | Durable entity (workspace, turn, artifact) is known not to exist **and** the backend can prove freshness (§8). |
| `conflict` | Same identifier with a different `input_fingerprint`/ownership/labels, or an ambiguous recreation attempt. |
| `ownership_mismatch` | Ownership/namespace/labels of the entity do not match the request; the backend MUST refuse rather than adopt it. |
| `boundary_mismatch` | Requested trust boundary differs from the backend's declared `boundary`. |
| `rate_limited` | Backend/provider quota or concurrency limit; retry (with the same ids) only after backoff. |
| `oversize` | A declared limit in §11 was exceeded. |
| `timeout` | Deadline elapsed. Says nothing about whether an effect happened (§10.3). |
| `cancelled` | The request was cancelled by an explicit `turn.stop`/`workspace.stop` or by caller cancellation. |
| `uncertain` | Outcome cannot be proven; requires reconciliation (§8, §10.3). |
| `internal` | Defect or unexpected state. Never `retryable`. |

### 3.4 Retryability

`retryable: true` means: repeating the *same* request (same `request_id`, same ids, byte-identical `input_fingerprint`)
is safe and may resolve the situation. It never authorizes a new identity or a fresh dispatch.

| Code | `retryable` |
| --- | --- |
| `rate_limited`, `backend_unavailable` | `true` |
| `timeout`, `uncertain` | `true` (only as idempotent replay of the same ids; see §10.3) |
| `internal` | `false` |
| all other codes | `false` |

## 4. Identifiers and fingerprints

### 4.1 Identifier families

| Identifier | Owner | Meaning |
| --- | --- | --- |
| `request_id` | caller | Durable id of one logical request, stable across retries and across adapters. |
| `workspace_id` | caller | Durable id of one execution workspace (worktree or sandbox). |
| `turn_id` | caller | Durable id of one turn inside a workspace. |
| `dispatch_key` | caller | Durable id of one dispatch decision; may span retries/attempts of the same intent. |
| `id` (envelope) | caller | Transport correlation only, per connection (§3.1). |

- `request_id`, `workspace_id`, `turn_id` and `dispatch_key` are **separate families**. They MUST NOT be derived
  from each other, MAY appear together, and MUST NOT be treated as interchangeable. A backend MUST NOT invent a
  `turn_id` derived from a `workspace_id` (or vice versa), because two different intents could then collide.
- These identifiers are opaque to the backend: 1..128 chars of `[A-Za-z0-9_.:-]`, not a secret, not a machine path,
  not a URL. The backend MUST echo them exactly and MUST NOT canonicalize, hash or truncate them.
- `request_id`/`workspace_id`/`turn_id`/`dispatch_key` MUST be included verbatim in the receipt (§9) so a receipt can
  be tied to the shell's own records.

### 4.2 `input_fingerprint` (canonical)

`input_fingerprint` is the lowercase hex SHA-256 of the **canonical JSON** of the operation's declared input object.

Canonical JSON rules (deliberately narrow so every language agrees byte-for-byte):

- UTF-8, no BOM, no trailing newline; object keys sorted ascending by UTF-8 byte order; no insignificant
  whitespace: separators are `,` and `:`, as in `{"a":1,"b":[true,null]}`.
- Values limited to: object, array, string, integer, boolean, `null`. **Floats are forbidden** in fingerprint inputs
  (a float is `invalid_request`); quantities are integers with an explicit unit in the field name.
- Strings use minimal escaping: only `"` `\` and the control characters below U+0020 as `\u00XX` (only `\n`, `\r`,
  `\t`, `\b`, `\f` use their short forms); all other characters, including non-ASCII, are emitted literally.
  Lone surrogates are `invalid_request`.
- No duplicate keys; duplicate keys are `invalid_request`, never "last wins".
- The backend MUST recompute the fingerprint when it needs one and MUST refuse a mismatch with `conflict`. The
  caller MUST compute it from exactly the bytes it intends to send.

The **fingerprint input object** is the operation's `params` with `request_id` removed (it correlates attempts, it is
not intent) and nothing else added or defaulted:

| Operation | Fingerprint input object |
| --- | --- |
| `workspace.create` | `params` without `request_id` |
| `workspace.delete` | `params` without `request_id` |
| `artifact.put` | `params` without `request_id` |
| `turn.start` | `params` without `request_id` |
| `turn.stop` | `params` without `request_id` |

Golden vectors for this algorithm are in
[spec/runtime-1/golden/fingerprint-vectors.json](../spec/runtime-1/golden/fingerprint-vectors.json).

### 4.3 Idempotency and replay

- Every creating/mutating operation (`workspace.create`, `workspace.stop`, `workspace.delete`, `artifact.put`,
  `turn.start`, `turn.stop`) is **idempotent per identifier + fingerprint**.
- Replay with identical ids and an identical fingerprint MUST return the original outcome (same state, same receipt,
  same `artifact_id`), including after a lost acknowledgement, an adapter restart or an EOF. Replay MUST NOT create a
  second workspace/turn/artifact and MUST NOT re-execute an effect.
- Replay with the same id and a **different** fingerprint MUST fail with `conflict` and MUST NOT mutate anything.
- Concurrent requests that create the same id MUST be serialized by the backend: exactly one wins, the other
  observes the winner's outcome (or `conflict` for a different fingerprint). No interleaving may half-create an
  entity that a later `get` reports as `running`.
- `workspace.get`, `turn.get`, `health`, `artifact.get`, `artifact.list`, `turn.events` and `hello` are read-only and
  MUST NOT mutate durable state (cursor bookkeeping inside the backend is allowed but is not observable).

### 4.4 Identifier non-reuse

- A `workspace_id`/`turn_id`/`artifact_id` that was ever created MUST NOT be reused for a different entity, not after
  `stop`, not after `delete`, not after a backend restart, not after a provider restart.
- The reuse authority is the shell ledger plus the backend's durable create-only marker (§8.2). A backend that cannot
  prove non-reuse for an id MUST refuse to create it (`conflict`), never recreate it "fresh".
- Ambiguous recreation is always refused: never silently adopt an existing entity of unknown provenance, never
  overwrite a marker, never reuse a torn-down provider name for a different intent.

## 5. Handshake — `hello`

### 5.1 Rules

- `hello` MUST be the first request on every connection (including after reconnect). Any other operation before a
  successful `hello` MUST fail with `invalid_request` and MUST NOT be partially served.
- A second `hello` on the same connection is allowed only to renegotiate; it MUST NOT reset workspace/turn state.
- `hello` is the only operation allowed to expose capability/limit metadata. It MUST be answerable without side
  effects and without secrets.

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
      "workspace.create": {"version": 1, "features": ["labels", "base-sha"]},
      "turn.events": {"version": 1, "features": ["cursor", "gap-detection"]}
    },
    "limits": {
      "max_line_bytes": 262144,
      "max_inflight": 8,
      "max_events_per_poll": 256,
      "max_event_bytes": 8192,
      "max_events_bytes_per_poll": 262144,
      "max_artifact_bytes": 262144,
      "max_input_bytes": 262144,
      "default_deadline_ms": 30000,
      "max_deadline_ms": 300000,
      "close_grace_ms": 5000,
      "idle_close_ms": 600000
    }
  }
}
```

- `protocol` MUST be exactly `runtime/1`; `protocol_version` MUST be an integer.
- `backend.name`/`backend.version` identify the implementation (not the machine, not a path, not a token). Receipts
  echo them (§9).
- `boundary` MUST be `local-trusted` or `sandbox`. `local-trusted` means same-UID, no isolation claim; `sandbox`
  means a declared isolation boundary with its own provider/credentials. A caller that requires one boundary MUST
  refuse the other with `boundary_mismatch`; the backend MUST NOT claim a stronger boundary than it has.
- `instance_id` is an opaque, non-secret identifier of this backend instance; a changed value after restart is
  expected and MUST NOT be used as proof of absence.
- `capabilities` lists only operations the backend actually supports, each with a `version` and a closed list of
  `features`. Absence means "not supported"; the backend MUST NOT list an operation it can only partially serve.
- `limits` MUST be present and numeric; a backend MUST NOT exceed the contract maxima in §11 and MUST publish values
  it enforces (not aspirational ones). Values below the maxima are allowed and take precedence.

### 5.3 Capability negotiation and refusal (no fallback)

- The caller declares its required operations/features out of band (shell admission policy). When a required
  capability is missing or offered at an unsupported version, the caller MUST refuse admission with
  `capability_missing` and MUST NOT dispatch to another backend implicitly.
- An **optional** capability that is missing degrades observably: the caller records the degradation and never
  simulates the missing result.
- A backend that discovers at call time that it cannot honour a declared capability MUST return `capability_missing`
  (or `backend_unavailable` if its provider vanished) and MUST NOT serve a weaker approximation.
- A fake/test backend MUST NOT advertise capabilities that the real provider does not have; conformance fixtures
  must be runnable against the fake without implying real availability.

## 6. Operations

All operations take a `params` object. Unknown fields are `invalid_request` (closed params). All IDs are opaque
strings (§4.1). Deadlines are integers in milliseconds and MUST be `<= limits.max_deadline_ms`.

### 6.1 `hello`

See §5. No parameters. Read-only.

### 6.2 `health`

`params: {}` → `result: {"status":"ok"|"degraded","capabilities_digest":"<sha256-hex of canonical capabilities>"}`.

- `ok` means the contract operations listed in `hello` can be served now; `degraded` means at least one listed
  capability currently cannot (the caller MUST stop using it).
- `health` MUST NOT create/stop/adopt anything and MUST NOT be used to infer absence of a workspace or turn.

### 6.3 `workspace.create`

```json
{
  "workspace_id": "ws-1a2b3c4d5e6f",
  "request_id": "req-7d5c1a2b4e6f",
  "input_fingerprint": "…64 hex…",
  "ownership": {"owner": "patrol", "namespace": "rt1-ns-a1b2", "labels": {"card": "r3.1.1"}},
  "base": {"base_sha": "…40 hex…", "branch": "feat/r3.1.1-runtime1-local"},
  "root_ref": "allowlist-ref-7f3e",
  "required_boundary": "local-trusted"
}
```

`required_boundary` is OPTIONAL: when present it MUST equal the backend's declared `boundary`, otherwise the call is
`boundary_mismatch` and nothing is created. Absent means "no boundary requirement".

→ `result: {"workspace_id": "...", "state": "running", "workspace_ref": "opaque non-path handle"}`

MUST:

- be idempotent per `workspace_id` + `input_fingerprint` (§4.3); the fingerprint covers the canonical input including
  `ownership`, `base` and `root_ref`;
- validate `ownership`/`namespace`/`labels` and refuse a foreign namespace or label set with `ownership_mismatch`
  (never adopt or relabel an existing entity);
- refuse when its own trust boundary differs from the caller's requirement (`boundary_mismatch`);
- register `base_sha`/`branch`/ownership before any process starts, and expose them through `workspace.get`;
- keep the workspace inside its declared root policy: no host path traversal, no symlinked root, no artifact outside
  the allowlist (§6.7);
- return `workspace_unavailable` when the provider knows the workspace but cannot serve it (teardown in progress,
  provider state lost without proof of absence).

MUST NOT: start a turn, run a harness, read a secret, or infer that a workspace is absent because a CLI is missing.

### 6.4 `workspace.get`

`params: {"workspace_id": "...", "request_id": "..."}` →
`result: {"workspace_id": "...", "state": "running"|"absent_authoritative"|"unknown"|"exited", "receipt": {...}?}`

- Authority rules are in §8. `absent_authoritative` requires the historical proof of §8.3; `unknown` means the
  backend cannot prove presence or absence and MUST NOT be downgraded to absence.
- `exited` carries the workspace receipt; a stopped workspace is `exited` with a `cancelled`/`succeeded` outcome in
  the receipt, not `absent_authoritative`.
- A deleted workspace is reported as `absent_authoritative` **with** `tombstone_id` (§6.6) — not as a bare
  `not_found`.
- `workspace.get` MUST validate ownership and MUST NOT report the state of a foreign workspace (`not_found` for a
  foreign id, never a leak of its existence/metadata).

### 6.5 `workspace.stop`

`params: {"workspace_id": "...", "request_id": "...", "mode": "cancel"|"interrupt", "deadline_ms": 30000}` →
`result: {"workspace_id": "...", "state": "exited", "receipt": {...}}` or error `uncertain`.

- Idempotent: repeating `stop` on an already-exited workspace returns the original receipt.
- MUST signal only entities whose identity it can prove (§13.2); with no proof it MUST return `uncertain` and MUST
  NOT signal anything.
- MUST NOT claim the turn/workspace ended just because a supervisor/CLI process died (§8.4).

### 6.6 `workspace.delete`

`params: {"workspace_id": "...", "request_id": "..."}` →
`result: {"workspace_id": "...", "deleted": true, "tombstone_id": "ts-..."}`

- Idempotent: replay returns the same `tombstone_id`.
- Deletes only its own worktree/sandbox (by ownership, identity and root policy). A foreign or unproven entity yields
  `ownership_mismatch`/`uncertain`, never a best-effort deletion.
- Records the tombstone **before** teardown so the id can never be recreated (§4.4). After delete, `workspace.get`
  reports `absent_authoritative` with that `tombstone_id`.
- MUST NOT delete anything the shell did not create through `workspace.create` with the same namespace/owner.

### 6.7 `artifact.put`

```json
{
  "workspace_id": "ws-1a2b3c4d5e6f",
  "artifact_id": "art-9a8b7c6d5e4f",
  "request_id": "req-…",
  "input_fingerprint": "…64 hex…",
  "kind": "input"|"output",
  "digest": "…64 hex sha-256 of the decoded bytes…",
  "content": {"encoding": "base64", "data": "…"} ,
  "staging_ref": "allowlist-ref-7f3e"
}
```

`content` XOR `staging_ref` (exactly one). →
`result: {"artifact_id": "...", "digest": "...", "bytes": 1234}`

MUST:

- accept only bounded inline base64 (`max_artifact_bytes` decoded) or an allowlisted **regular file** reference;
  refuse symlinks, hardlinks, devices, sockets, FIFOs, directories and paths outside the allowlist, with
  `invalid_request` (§12);
- recompute SHA-256 and refuse a mismatch with `conflict` (never store a mislabeled artifact);
- enforce `max_line_bytes` on the encoded envelope: if base64+JSON overhead would exceed the line cap, the put is
  `oversize` even when the decoded size fits;
- be idempotent per `artifact_id`: replay with the same digest returns the stored metadata; a different digest is
  `conflict` and never overwrites;
- never store secrets. A shell that must pass a prompt passes it as a bounded input artifact **separate from any
  secret material**, and secrets never travel on the wire, in argv or in the artifact (§12).

### 6.8 `artifact.get`

`params: {"workspace_id","artifact_id","digest"?,"request_id"}` →
`result: {"artifact_id","digest","bytes","encoding":"base64","data":"…"}`

- Returns only artifacts of that workspace, verified by digest on read. A digest mismatch inside the backend is
  `uncertain` (corruption), never a silently repaired value.
- Absent artifact → `not_found` (with the same freshness rules as entities the backend can prove).
- A caller SHOULD prefer file references over inline base64 for large payloads; both are bounded by §11.

### 6.9 `artifact.list`

`params: {"workspace_id","cursor"?,"limit"?<=256}` →
`result: {"artifacts":[{"artifact_id","kind","digest","bytes"}],"next_cursor":"…"|null}`

- Deterministic, stable order (creation order, ties broken by `artifact_id` bytes). The name is unique: there is no
  `artifact.follow`/`artifact.stream` alias.

### 6.10 `turn.start`

```json
{
  "workspace_id": "ws-1a2b3c4d5e6f",
  "turn_id": "turn-2b3c4d5e6f7a",
  "request_id": "req-…",
  "dispatch_key": "dk-8c9d0e1f2a3b",
  "input_fingerprint": "…64 hex…",
  "input": {"artifact_id": "art-9a8b7c6d5e4f", "digest": "…64 hex…"},
  "deadline_ms": 30000,
  "required_boundary": "local-trusted"
}
```

`required_boundary` on `turn.start` behaves exactly as in §6.3 (optional, must match the backend boundary).

→ `result: {"workspace_id","turn_id","state":"running","marker_id":"mk-…"}`

MUST:

- be idempotent per `turn_id` + `input_fingerprint`; replay returns the original `state`/receipt (§4.3);
- write a **create-only marker** for `turn_id` inside the workspace/sandbox **before** launching any process (the
  marker is the durability anchor for §8.2 and for `absent_authoritative`);
- launch detached from the adapter: the turn's process/state must survive EOF and adapter death (§2.3);
- accept the input **only** through a bounded input artifact/file, never as inline prompt text on argv, never as an
  environment variable, never as a secret;
- refuse `unknown`/foreign workspace with `not_found`/`ownership_mismatch`, and refuse a boundary mismatch;
- return `rate_limited`/`backend_unavailable`/`oversize` when the provider or the declared limits say so — with no
  fallback and no implicit retry.

MUST NOT: execute twice for the same `turn_id`/fingerprint; treat a missing marker as permission to relaunch; or
promise exactly-once execution across a `timeout` (§10.3).

### 6.11 `turn.get`

`params: {"workspace_id","turn_id","request_id"}` →
`result: {"workspace_id","turn_id","state":"absent_authoritative"|"running"|"exited"|"unknown","receipt":{...}?}`

- `absent_authoritative` is the **only** state that permits a Retry of the same `turn_id` (§8.3). It requires the
  historical proof below, not merely a missing marker, a dead CLI or a `not_found` from a get.
- `running` carries no receipt; `exited` MUST carry the typed receipt (§9).
- `unknown` (IO error, provider unreachable, marker unreadable, adapter cannot reconcile) MUST be reported as
  `unknown`/`uncertain` and MUST NOT enable redispatch.
- A turn of a foreign workspace is `not_found`, never leaked.

### 6.12 `turn.events`

`params: {"workspace_id","turn_id","since_cursor":"…"|null,"max_events":N,"max_bytes":N,"deadline_ms":N}` →
`result: {"events":[{"seq":1,"cursor":"…","at_ms":1234,"kind":"stdout"|"stderr"|"exit","bytes":N,"digest":"…"}],"next_cursor":"…"|null,"gap":false,"expired":false,"eof":false}`

MUST:

- be a **pull** with a bounded cursor: `max_events <= 256`, cumulative event bytes `<= max_bytes` (default and
  ceiling 262144), per-event bytes `<= limits.max_event_bytes`;
- return events strictly after `since_cursor` in a total order; `next_cursor` is opaque and monotonic;
- signal `gap: true` when the requested cursor was evicted (retention window), `expired: true` when the turn/workspace
  retention window is over, `eof: true` when the turn has exited and no further events will be produced;
- NEVER push events on stdio, never multiplex responses with events, and never alias this operation as
  `turn.follow`/`turn.stream`;
- be re-attachable: a fresh connection plus `hello` plus `turn.events` with a stored `next_cursor` MUST resume the
  same stream (or report `gap`/`expired` honestly);
- keep event payloads sanitized: event bodies are bounded and MUST NOT contain secrets; a backend that cannot
  sanitize MUST truncate and set a closed `truncated: true` flag rather than leak.

### 6.13 `turn.stop`

`params: {"workspace_id","turn_id","request_id","mode":"cancel"|"interrupt","deadline_ms":N}` →
`result: {"state":"exited","receipt":{...}}` or error `uncertain`.

- Idempotent; replay returns the same receipt.
- MUST signal only on proven identity (§13.2); otherwise `uncertain` and no signal.
- MUST NOT infer that a turn never ran from a dead CLI, a missing marker, a deleted sandbox or a `not_found` (§8.4).
- `cancel`/`interrupt` semantics are `MUST`: `cancel` asks for cooperative termination then escalates under
  `deadline_ms`; `interrupt` interrupts the current step without ending the turn's record. Both end in either a
  receipt or `uncertain`.

## 7. State and result tables

### 7.1 Workspace

| State | Produced by | Meaning | Allowed next |
| --- | --- | --- | --- |
| `running` | `create`, `get` | Workspace registered and usable. | `turn.start`, `stop`, `delete`, `get` |
| `exited` | `get`, `stop` | Workspace ended; receipt present. | `delete`, `get` (replay) |
| `absent_authoritative` | `get` after `delete` | Proven not to exist; tombstoned id; never reusable. | `create` **for a new id only** |
| `unknown` | `get` | Presence/absence cannot be proven. | `get` only (reconcile); never `create`/`turn.start` |

### 7.2 Turn

| State | Produced by | Meaning | Allowed next |
| --- | --- | --- | --- |
| `absent_authoritative` | `start` (fresh), `get` | Proven never created (fence closed, ledger/marker authoritative). | Retry of the same `turn_id` |
| `running` | `start` replay, `get` | Turn marker exists and the turn is not reconciled as exited. | `turn.get`, `turn.events`, `turn.stop` |
| `exited` | `get`, `stop` | Terminal; receipt present. | `get` replay only |
| `unknown` | `get` | Cannot prove running/exited/absent. | `get` only; **no redispatch** |

### 7.3 Operation matrix

| Operation | Mutating | Idempotency key | Required capability | Default deadline | Codes it can return |
| --- | --- | --- | --- | --- | --- |
| `hello` | no | — | — | 30 s | `invalid_request`, `internal` |
| `health` | no | — | — | 30 s | `invalid_request`, `backend_unavailable`, `internal` |
| `workspace.create` | yes | `workspace_id`+`input_fingerprint` | `workspace.create` | 30 s | `invalid_request`, `version_unsupported`, `capability_missing`, `workspace_unavailable`, `backend_unavailable`, `conflict`, `ownership_mismatch`, `boundary_mismatch`, `rate_limited`, `oversize`, `timeout`, `uncertain`, `internal` |
| `workspace.get` | no | — | `workspace.get` | 30 s | `invalid_request`, `capability_missing`, `not_found`, `backend_unavailable`, `timeout`, `uncertain`, `internal` |
| `workspace.stop` | yes | `workspace_id`+`request_id` | `workspace.stop` | 30 s | `invalid_request`, `capability_missing`, `not_found`, `ownership_mismatch`, `backend_unavailable`, `timeout`, `cancelled`, `uncertain`, `internal` |
| `workspace.delete` | yes | `workspace_id`+`request_id` | `workspace.delete` | 60 s | `invalid_request`, `capability_missing`, `not_found`, `ownership_mismatch`, `backend_unavailable`, `timeout`, `uncertain`, `internal` |
| `artifact.put` | yes | `artifact_id`+`digest` | `artifact.put` | 30 s | `invalid_request`, `capability_missing`, `not_found`, `conflict`, `oversize`, `backend_unavailable`, `timeout`, `uncertain`, `internal` |
| `artifact.get` | no | — | `artifact.get` | 30 s | `invalid_request`, `capability_missing`, `not_found`, `oversize`, `backend_unavailable`, `timeout`, `uncertain`, `internal` |
| `artifact.list` | no | — | `artifact.list` | 30 s | `invalid_request`, `capability_missing`, `not_found`, `oversize`, `backend_unavailable`, `timeout`, `internal` |
| `turn.start` | yes (effect) | `turn_id`+`input_fingerprint` | `turn.start` | 30 s | `invalid_request`, `version_unsupported`, `capability_missing`, `workspace_unavailable`, `backend_unavailable`, `not_found`, `conflict`, `ownership_mismatch`, `boundary_mismatch`, `rate_limited`, `oversize`, `timeout`, `cancelled`, `uncertain`, `internal` |
| `turn.get` | no | — | `turn.get` | 30 s | `invalid_request`, `capability_missing`, `not_found`, `backend_unavailable`, `timeout`, `uncertain`, `internal` |
| `turn.events` | no | — | `turn.events` | 30 s | `invalid_request`, `capability_missing`, `not_found`, `oversize`, `backend_unavailable`, `timeout`, `internal` |
| `turn.stop` | yes | `turn_id`+`request_id` | `turn.stop` | 30 s | `invalid_request`, `capability_missing`, `not_found`, `ownership_mismatch`, `backend_unavailable`, `timeout`, `cancelled`, `uncertain`, `internal` |

Rules for the matrix:

- A backend MUST NOT return a code outside the row for that operation.
- `not_found` from `workspace.get`/`turn.get` is **not** an authority claim; only the explicit
  `absent_authoritative` state is (§8.3).
- Deadline behaviour: on expiry the backend MUST answer `timeout` (it MAY still be working internally) and MUST keep
  enough state for `get` to reconcile.

## 8. Authoritative absence, fences and reconciliation

### 8.1 Why this section is normative

`turn.start` is an effect and `timeout` is not an outcome. A shell that must decide "retry or not" needs a claim it
can trust. Therefore the backend must be able to prove **history**, not just a current view.

### 8.2 Durable anchors

- `turn.start` writes a create-only marker for `turn_id` (plus `workspace_id`, `dispatch_key`,
  `input_fingerprint`) **before** launching anything. The marker is the anchor that makes "never created" provable.
- `workspace.create` registers the workspace identity (ownership/namespace/labels/base) before any process starts.
- `workspace.delete` writes a tombstone before teardown.
- The shell keeps the reuse ledger and the effect window/claim/fence. Where the backend cannot carry a durable
  anchor, the shell's ledger is the authority and the backend reports `unknown` rather than absence.

### 8.3 Requirements for `absent_authoritative`

A backend MAY report `absent_authoritative` only when **all** hold:

1. the publication window for that identifier is **closed** (no create/start request for that id can still be in
   flight, including a stale request that reached the provider late);
2. the durable anchor is readable and proves the id was never created, **or** a durable tombstone proves it was
   removed with its identity retired;
3. the identity ledger for the id is available and shows the id was not handed to a different intent;
4. the check is fresh (performed for this response, not a cached snapshot older than the declared freshness bound).

None of the following is sufficient, alone or in combination:

- a missing marker file, a dead CLI/supervisor process, a provider `get`/`list` returning nothing, a `not_found`, an
  empty directory, a stopped adapter, a restarted backend, or an "I cannot see it" IO error.

After `delete` or a backend/provider restart without a readable tombstone, the backend MUST NOT report
`absent_authoritative` for that id; it reports `unknown` and the shell reconciles manually.

### 8.4 Dead process ≠ absence

A dead supervisor, a reaped child or a vanished CLI proves only that *something* died. It never proves a turn never
started, never proves a turn ended, and never authorizes a signal or a redispatch. Only a marker + receipt pair (or
the shell's ledger) may.

## 9. Receipt

A receipt is the typed evidence a backend returns for an exited workspace/turn. It is **evidence, not a
cryptographic proof**: it is written by the same UID/boundary as the execution and can be forged by a compromised
local-trusted actor. Consumers MUST treat it as an audit record, never as a signature.

```json
{
  "receipt_version": 1,
  "backend": {"name": "local", "version": "0.1.0"},
  "boundary": "local-trusted",
  "workspace_id": "ws-1a2b3c4d5e6f",
  "turn_id": "turn-2b3c4d5e6f7a",
  "request_id": "req-7d5c1a2b4e6f",
  "dispatch_key": "dk-8c9d0e1f2a3b",
  "input_digest": "…64 hex…",
  "artifacts": [{"artifact_id": "art-9a8b7c6d5e4f", "kind": "output", "digest": "…64 hex…", "bytes": 512}],
  "outcome": "succeeded",
  "exit_code": 0,
  "started_at_ms": 1765900000000,
  "ended_at_ms": 1765900042000,
  "provider_proof": {"kind": "sandbox", "name": "rt1-ws-1a2b3c4d5e6f", "labels": {"owner": "patrol", "namespace": "rt1-ns-a1b2"}}
}
```

MUST:

- include `backend`, `backend_version` (inside `backend`), `boundary`, `workspace_id`, `turn_id`, `request_id`,
  `dispatch_key`, `input_digest`, artifact digests, `outcome`;
- use the closed outcome set `succeeded|failed|cancelled|uncertain`;
- include `exit_code`/timings only when they are provable ("when probable"), never a fabricated value;
- include a `provider_proof` naming the durable identity it can prove (sandbox name/labels/owner, or local
  PGID/PID + start instant + worktree identity), and MUST say `"kind": "none"` when it cannot;
- contain no secret, prompt text, transcript, terminal screen content, environment dump, raw stderr, absolute path or
  PII;
- be stable across replays (same receipt bytes for the same turn).

`uncertain` is a valid receipt outcome: it is the honest answer when the effect may have happened but cannot be
proven. A receipt MUST NOT be upgraded from `uncertain` to `succeeded`/`failed` without new evidence.

## 10. Effect semantics

### 10.1 Publish step, never inside a write transaction

1. The shell commits its effect window/claim/fence/open-window and the strict outbox entry **before** the runtime
   call.
2. The runtime call is the *publish* step. It MUST be made outside any write transaction and outside any lock the
   backend could need.
3. The backend executes outside the transaction too; a backend that shares the shell's database is out of contract.
4. A crash after step 1 and before step 2 leaves an open window the shell must reconcile with `turn.get`.

### 10.2 Exactly-at-most-one execution per `turn_id`

- `turn_id` + `input_fingerprint` identifies one execution intent. The backend MUST NOT execute it twice, including
  after EOF, adapter restart, replay, or a lost acknowledgement.
- A second intent needs a new `turn_id` (and the shell's own evidence for why the first one is closed).

### 10.3 Timeout is not an outcome

- A `timeout` (error or deadline expiry) says nothing about whether the turn started, is running or ended. Therefore
  `runtime/1` does **not** promise exactly-once execution across a timeout; it promises *at most one execution for a
  given id* plus *authoritative reconciliation*.
- After any timeout the caller MUST reconcile with `turn.get` before any decision. `unknown`/IO errors → `uncertain`
  and **no** redispatch.
- Only `absent_authoritative` (§8.3) permits Retry of the same `turn_id`; a new attempt under a new `turn_id` is a
  shell decision recorded in the shell, never a backend fallback.

## 11. Limits

| Limit | Value | Enforced on |
| --- | --- | --- |
| `max_line_bytes` | 262144 (256 KiB) | every NDJSON line, request and response, including newline |
| `max_inflight` | 8 | concurrent unanswered requests per connection |
| `max_events_per_poll` | 256 | `turn.events` |
| `max_events_bytes_per_poll` | 262144 | cumulative `bytes` in one `turn.events` result |
| `max_event_bytes` | 8192 | a single event |
| `max_artifact_bytes` | 262144 | decoded artifact bytes (`artifact.put`/`get`) |
| `max_input_bytes` | 262144 | a turn's input artifact |
| `max_list_limit` | 256 | `artifact.list` `limit` |
| `default_deadline_ms` | 30000 | any operation without an explicit deadline |
| `max_deadline_ms` | 300000 | explicit `deadline_ms` |
| `close_grace_ms` | 5000 | orderly adapter shutdown after stdin close |
| `idle_close_ms` | 600000 | backend may close an idle connection |

- Exceeding a size limit → `oversize`. Exceeding `max_inflight` → `rate_limited`. Exceeding a deadline → `timeout`.
  Exceeding `max_list_limit`/unknown fields/wrong types → `invalid_request`.
- Base64/JSON overhead counts against `max_line_bytes`: a payload whose *decoded* size fits but whose *encoded
  envelope* does not is `oversize` (it is the envelope that must fit on one line).
- Limits are published in `hello`; a backend MUST reject with the exact code above, never truncate silently. The
  only allowed truncation is inside a sanitized event body, flagged `truncated: true`.

## 12. Secrets, sanitization and files

- **Nothing secret on the wire.** No secret, token, cookie, key, canary, credential or provider config in `params`,
  `result`, `error`, `stderr`, receipts or logs. Prompts travel only as a bounded input artifact/file, kept separate
  from any secret material.
- **No secret in argv/env.** A backend MUST NOT pass secrets or prompts as command-line arguments or environment
  variables, and MUST NOT accept them from inherited environment (`--env-from`-style flags are forbidden, as is
  auto-creating a provider from local credentials, and passing a driver config blob).
- **No raw transcript by default.** No terminal screen scraping, no PTY transcript, no raw terminal read as a result
  channel. Results come from a structured wrapper file written by the backend into the workspace.
- **Files:** artifacts are regular files validated by owner/mode/no-follow/link-count; symlinks, hardlinks, device
  nodes, FIFOs, sockets and directories are refused (`invalid_request`). Roots are real paths without traversal.
- **Redaction before emit:** a backend MUST redact before writing `stderr`, receipts, events and errors. Closed error
  codes carry no values; this is the primary anti-leak mechanism and MUST be tested negatively.
- **PII:** fixtures, examples and logs are synthetic. A backend MUST NOT echo prompt content, artifact content or
  machine paths into any emitted field.

## 13. Backend profiles (what each adapter MUST guarantee)

### 13.1 `local-trusted`

Same UID as the shell: **not** a sandbox, no isolation claim. The receipt MUST declare `boundary: "local-trusted"` and
its `provider_proof` identifies the process group and worktree identity. Documented limit: a descendant that calls
`setsid` escapes the controlled group; the backend MUST declare that limit and MUST report `uncertain`, not success,
when its identity proof is missing (for example after a restart with no verifiable start instant).

### 13.2 Process identity (platform mechanisms)

- Linux: process-group id plus start time from the kernel's per-process `starttime` field.
- macOS: process-group id plus `ps -o pid=,pgid=,lstart=` (1-second resolution) combined with the `turn_id` in the
  supervisor's non-secret argv and the durable marker, because a 1-second resolution alone is ambiguous.
- A check-then-signal sequence has an inherent TOCTOU window: signalling MUST be done by a supervisor that keeps the
  leader/group under its ownership, and a reused PID/PGID MUST NOT be signalled. Without a proof, return `uncertain`
  and do not signal.

### 13.3 Sandbox provider without a native detached turn

Some providers have sandboxes but no native turn identity. Then:

- workspace idempotency = deterministic sandbox name + ownership labels/namespace; `create` on an existing name MUST
  validate labels and report `conflict`/`ownership_mismatch` on divergence, never adopt;
- a turn = bounded input upload through the staging allowlist + **create-only durable marker inside the sandbox** +
  detached supervisor that writes log/exit/receipt files; `turn.get` reads the marker/exit/receipt; `turn.events`
  reads the log by byte offset;
- the provider CLI MUST run non-interactively (no PTY) with an explicit timeout; that timeout bounds the CLI call, it
  does **not** prove the detached supervisor ended;
- ownership MUST be validated before any action; if the provider loses state, the backend fails closed
  (`unknown`/`uncertain`) rather than assuming absence;
- a fake/test provider MUST NOT advertise real sandbox availability; a real-provider smoke test is a separate gate.

### 13.4 Terminal-multiplexer backend

- Terminal control operations (send/keys/read) are **not** a result channel. Results and receipts come only from the
  structured wrapper file in the workspace.
- The adapter pins the provider's schema/version in `hello`; an unprovable identity or capability is
  `backend_unavailable` or `uncertain`, never a silent local fallback.

## 14. Conformance

- [spec/runtime-1/](../spec/runtime-1/README.md) holds the synthetic fixtures and golden values for every operation,
  positive and negative. They are the shared acceptance corpus for every adapter and MUST be consumed as data (not
  regenerated) by implementations.
- [spec/runtime-1/MANIFEST.sha256](../spec/runtime-1/MANIFEST.sha256) pins each fixture by SHA-256 and records the
  contract version. A consumer MUST verify the manifest before trusting a copy, and a mismatch is a hard failure.
- Pinned copies in other repositories MUST be synced by a declared script and verified by a drift test; a hand-edited
  copy is a review blocker (§14 of [docs/R3.1.0.md](R3.1.0.md)).
- An adapter PR MUST add at least one negative/mutation proof per invariant it implements: refusal of a missing
  required capability, boundary mismatch, ownership mismatch, replay conflict, oversize, timeout → `uncertain`,
  absence proof, and ID-reuse refusal.

## 15. Implementer checklist

- [ ] `hello` first, refused otherwise; `protocol: "runtime/1"`, `boundary`, capabilities per op+version, numeric
      limits.
- [ ] Envelope exactly `v`/`id`/`op`/`params` → `result` XOR `error`; closed codes only; no free text in `error`.
- [ ] `stdout` protocol-only; `stderr` sanitized; no unsolicited envelope; EOF survives detached state.
- [ ] IDs from separate families, echoed verbatim; canonical `input_fingerprint`; `conflict` on divergence.
- [ ] Replay returns the original outcome (including lost ack and adapter restart).
- [ ] `absent_authoritative` only with closed window + readable anchor/tombstone + ledger + freshness; dead process
      is never absence.
- [ ] Create-only marker before launch; detached supervisor; exit/receipt/log-offset events.
- [ ] Receipt typed, non-cryptographic, no secret/prompt/transcript/path; `uncertain` is honest and terminal until new
      evidence.
- [ ] Limits enforced with `oversize`/`rate_limited`/`timeout`; base64+JSON overhead counted against the line cap.
- [ ] Artifacts: bounded, regular file only, digest-verified, no secret; symlink/hardlink refused.
- [ ] No secrets/prompts in argv/env/wire/logs; no PTY transcript; no screen scraping.
- [ ] Missing required capability refuses (`capability_missing`); no fallback, no silently stronger boundary claim.
- [ ] Fixtures/manifest verified against [spec/runtime-1/](../spec/runtime-1/README.md); drift test present where the
      contract is copied.
