---
name: patrol-operation
description: >
  Declare one capability with defineOperation so HTTP, MCP and the client are
  derived from it, and run it through the write envelope and the module port.
  Use when adding or changing an operation, route, MCP tool, error,
  idempotency key, or public API contract.
metadata:
  author: patrolworks
  version: "2.0"
---

# One capability, one descriptor

Every repository that serves callers declares each capability once. Use
`defineOperation` where the repository has it, or the descriptor type it
already derives its surfaces from; the rules on names, validation, errors and
lists apply to either. A repository with no operation
surface does not gain one inside another task. Converting hand-written
routes is its own planned change, as `patrol-repository` says. A protocol
somebody else defines (OTLP ingestion, a signed webhook) is served as that
protocol says, not as an operation.

A capability is declared once with `defineOperation` in the owning module's
`contracts/`. The HTTP adapter, the MCP adapter, the web client and the proxy
allowlist are derived from that list. An adapter that names an operation is
a bug. A route, a tool, or a component that decides a business outcome is a
bug: the rule lives in the module, and the handler calls the port.

## Descriptor

```ts
export const listNotes = defineOperation({
  id: "notes.listNotes",
  access: "read",
  input: z.object({ cursor: z.string().optional() }),
  output: z.object({
    items: z.array(noteSchema),
    nextCursor: z.string().nullable(),
  }),
  http: { method: "GET", path: "/notes" },
  mcp: {
    name: "list_notes",
    description: "List notes in the caller's scope. Refuses another scope.",
  },
});
```

`defineOperation` already refuses a bad shape. Match it:

| Field | Rule |
| --- | --- |
| `id` | `<module>.<camelCaseName>`, and the module id is the prefix |
| `access` | `read` or `write` |
| `http` | A new `read` is `GET`, or `POST` when its input does not fit a query string; it still writes nothing. A `GET` cannot write. Path is `/kebab/:param`. A published route keeps its method: the contract prevails over this default |
| `mcp` | `snake_case`. The description says what it does and what it refuses |
| `destructive` | `true` only on a write that removes or reverses a record |

A read cannot be destructive. An operation that is not inside one tenant
may only read.

`http: null` and `mcp: null` together mean the operation is not a public
HTTP or MCP surface. A protocol the product already chose owns that effect.
Do not also publish a REST or MCP write for the same effect.

When the product's architecture says the MCP surface is read-only, a fitness
test fails if a write publishes `mcp`. Keep that test when you add a tool.

## Names

| Layer | Rule | Example |
| --- | --- | --- |
| Operation id | `<module>.<verb><Resource>` | `notes.listNotes` |
| MCP tool | `<verb>_<resource>`, served at `/mcp/<module>` | `list_notes` |
| HTTP | `/<resources>` in kebab-case; a state change is `/:id/<verb>` | `/notes/:id/archive` |

The verb starts the tool name, and it is the verb that the module already uses
for that effect. A new verb is a deliberate addition. One effect keeps one verb.

The HTTP surface is `/v1/...`, mounted under `/api` when the API shares an
origin with the UI.

## Public contract

The published contract is the reference: the document and the fixtures in the
module's `contract/` directory, and the version the release matrix lists. When
an operation changes, the contract changes with it — HTTP paths and methods,
MCP tool names, accepted inputs and defaults, response fields and semantics,
error codes — and the adapter is exercised through the real surface, not only
through the descriptor. A request the contract shows keeps working: a
`list_notes` call that omits `cursor` still returns a page.

A shape the contract does not describe is a bug, not a variant: there is one
shape per operation, and the descriptor is the only place that names it.

## Envelope

The envelope in `core` runs every operation: authorization, and for a write
the transaction, idempotent replay and audit. A module does not open a
transaction, write `audit_events`, or touch idempotency. A write that records
no audit event is refused.

The handler receives the scope and the parsed input. It calls the port with
`scope.handle` first. It returns the value that matches `output`. The host
validates that value before sending it.

Writes carry an idempotency key: the `Idempotency-Key` header on HTTP, the
`idempotencyKey` field on MCP. A replay returns the stored result and writes
nothing. A destructive MCP tool also requires `confirmation: "confirm"`.
The tool input includes the scope id, and it must equal the credential's
scope. Tools do not take SQL, an ORM filter, or another scope's id.

## Errors and lists

Throw a subclass of the product's kernel error. The constructor takes a
stable `code`, a message, an HTTP status and optional `details`. One mapper
turns it into `{ status, code, message, details }` on every surface. An
unexpected error is a 500 and the message is withheld.

A list is `{ items, nextCursor }`, with `nextCursor` null at the end; an
answer with several lists names each one and has one `nextCursor` for them
all. Read it by cursor. Do not return the whole table. A result that was cut
by a limit says so. Output is described by a schema, as input is.

`GET /health` checks the database. `GET /health/live` answers when the
process is up.

Inbound calls signed by a provider are not operations. They live in
`webhooks/`, verify the signature first, and are idempotent by the
provider's event id.

## Gotchas

- Input is the query string for `GET` and the JSON body otherwise. Do not invent a third place.
- When the repository freezes the public MCP catalog, update that test in the same change as the tool. Do not add a hand-written second contract beside the descriptors.
- OpenAPI, when the repository generates it, comes from the descriptors.
