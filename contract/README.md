# Patrol telemetry and memory contract

**Contract version:** `1`. The source and the examples live in the `contract/` directory of the
[`patrol`](https://github.com/patrolworks/patrol) repository; each module has a versioned copy. The producer validates
the shape it emits and TracePatrol validates the examples it receives.

Conventions: OpenTelemetry GenAI (`open-telemetry/semantic-conventions-genai`, commit `81b5d438`).

## Common rules

- **Writing:** OTLP/HTTP only, `POST /v1/traces`, `/v1/logs`, `/v1/metrics`, in protobuf or JSON.
- **Authentication:** `Authorization: Bearer <credentialId>.<secret>`, never in the URL.
- **Scope:** one per repository, `^[a-z0-9][a-z0-9_-]{0,63}$`, in `service.namespace`. Nothing crosses scopes.
- **Session:** `gen_ai.conversation.id`, then `session.id`; a span without them is grouped by `traceId`. A log without
  them joins, at read time, the session of its trace.
- **Acceptance:** 200 means durably stored by the profile's storage: the PostgreSQL commit in the `standard` profile,
  the JetStream ack in the `scale` profile. In `standard` the read is immediate; in `scale` it is eventual.
  `partialSuccess` counts what was rejected and must not be resent. Resending an already accepted batch duplicates
  nothing at read time.
- **Absent is absent:** what the producer does not know, it does not send. Never zero in place of "not informed".
- **Types:** each item is checked against the official `.proto`, in JSON and protobuf. A known field with the wrong
  type, or a `null` element in a list, rejects the item (counted in `partialSuccess`); an unknown field is ignored. The
  value's type is part of the identity: integer `1` and text `"1"` are different things.
- **`.proto` rules:** a repeated attribute key, a malformed `parentSpanId` or exemplar id, a sum or histogram without
  `aggregationTemporality`, buckets that do not add up to `count`, and bounds or quantiles out of order reject the
  item.
- **Tokens** count only when sent as `intValue`.
- **Limits:** service name, environment and library up to 1024 characters; metric name and unit up to 255. The HTTP
  body is capped by `TRACEPATROL_MAX_BODY_BYTES` (4 MiB by default, 1 KiB–64 MiB); after decode, one request's records
  add up to at most 64 MiB (each one carries its resource), beyond that 413.
- **A record too large** for the storage (in `scale`, for a queue message): the item is rejected and counted once; if
  only the content derived from a span does not fit, the span is accepted and the response carries a warning
  (`partialSuccess` with zero rejected).
- **Bytes** are read as text before masking; if they contain a secret, the whole value becomes `[redacted]`. Text in
  UTF-8, UTF-16 and UTF-32 is recognized; compressed, encrypted or otherwise encoded content is not opened.
- **Fields with meaning** (session, ids, names, model, tokens) are only read from the right type: bytes or a large
  integer never stand in for text. An absence marker carries no values nor exemplars.
- **The mask protects against accidental leakage,** by recognizing known secret formats (see [Redaction](#redaction)).
  It is not a barrier against someone who wants to hide it.
- **Identifiers** (session, an evaluation's `gen_ai.response.id`, memory id) that look like a secret reject the record:
  masking them would merge different things.
- **Secrets** are masked before writing. **Content** (prompts, arguments and tool results) is stored when the producer
  sends it: prompt/output messages become inference-detail logs, and arbitrary log bodies and memory content are kept
  as sent.
- Resending the same identity replaces it: span (`traceId`, `spanId`); evaluation (`traceId`, `spanId`, name); log
  (origin, nanosecond time and content); point (series and nanosecond time).

## Redaction

One policy for the four repositories: [`redact/`](../contract/redact/) — `redact.ts`, its test and `version`, copied into each
module as `contract/redact/` by `redactContract`. A format enters `SECRET_SHAPES` and nowhere else; the list is named so
whoever reports a masked value can say which format matched. (The `check-secrets` scanners of the repositories keep their
own stricter thresholds, because a mask wants recall and a scanner that fails a build wants precision.)

- **The marker is `[redacted]`,** once, in every repository. A log is searched for that.
- **Text:** `redactText` masks the closed list below, in free text, and leaves everything else untouched. It is
  idempotent: masking a masked text changes nothing.
- **Structure:** `redactValue` applies the same names to object keys and walks arrays; a JSON document is masked field
  by field and stays valid, with every number as it was written. A key named `__proto__` is a key, not a prototype.
- **Bytes that cannot be rewritten:** `holdsSecret` answers whether the mask would hide something. The caller drops the
  whole value; the policy never decodes a compressed or encrypted payload.
- **Values the caller already knows:** `maskKnown` masks an environment value, a secret from a `*secrets.env`, or a
  database URL in the forms a log or a URL uses (raw, JSON-escaped, URI-encoded, base64).
- **The closed list:** private key and certificate (a key cut off before its end is masked to the end), AWS access key
  and secret, GitHub token and fine-grained token, `sk-`/`pk-` keys (OpenAI, Anthropic, Langfuse), Slack, Google, the
  `Bearer` and `Basic` schemes, JWT, a URL with a password (the credential goes whole, user included), and `name = value` /
  `name: value` for `password`, `secret`, `token` (with its prefixed forms), `api_key`, `authorization`, `cookie`,
  `credential`, `_authToken`, `AccountKey` and the like — including the whole-name form of an environment line.
- **Exceptions:** the OpenTelemetry GenAI attributes that name a token kind (`gen_ai.token.type`,
  `gen_ai.token.modality`) are not credentials and are left alone.
- **Cost:** every pattern takes time in proportion to the text, and the tests hold that with adversarial input for each
  format.

## Spans

| `gen_ai.operation.name`                           | Kind     | What it carries                                                                                                                                   |
| ------------------------------------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `invoke_agent`                                    | CLIENT   | **the execution's record:** `agent.name`, `provider.name`, `request.model`, `response.model`, `finish_reasons`, usage and `error.type` on failure |
| `invoke_workflow`                                 | INTERNAL | one phase; the name in `gen_ai.agent.name`; decisions as events                                                                                   |
| `execute_tool`                                    | INTERNAL | `tool.name`, `tool.type`, `tool.call.id`, `agent.name`, `error.type`                                                                              |
| `upsert_memory`, `create_memory`, `update_memory` | CLIENT   | `gen_ai.memory.records` and `memory.record.id`                                                                                                    |

`execute_tool` is a **child** (`parentSpanId`) of the `invoke_agent` that used it: that is how the tool counts for the
execution.

**Usage** (only on the span that consumed it): `gen_ai.usage.input_tokens` (with the cache), `output_tokens` (with the
reasoning), `cache_read.input_tokens`, `cache_write.input_tokens`, `reasoning.output_tokens`. The producer that emits
the record does **not** emit `chat` spans; inference spans from other producers are accepted like any span.

**Gateway extensions** (optional):

- `tracepatrol.usage.cost`: the value the producer says it paid, in USD, for reference only;
- `tracepatrol.usage.cache_write.1h_input_tokens`: part of `cache_write` kept for 1 hour.

The producer's own attributes use its prefix (`patrol.harness`, `patrol.stage`, ...) and are preserved.

The Patrol producer sends `patrol.instance`, `patrol.issue`, `patrol.card`, `patrol.stage`, `patrol.attempt` and
`patrol.slot` on the `invoke_agent`. The session is `<instance>-<epoch>/P-<n>` (see `correlation.md`).

## Cost

The gateway computes the cost of every span with a model (`response.model`, otherwise `request.model`) and the input
and output totals, through a versioned table of list prices, with source and date. It is the equivalent API cost.
Without a price or without the totals, the cost is unknown, never zero. It is also unknown if the cache read and
written exceeds the input.

## Memory

One document per `gen_ai.memory.records` item, stored in PostgreSQL in both profiles. It can be read as soon as it is
stored, without an external index: in `standard`, when the gateway answers 200; in `scale`, when the ingester writes.

`recall_memories` reads **one** scope and requires every requested tag. There is no `scopes[]`, `minScore`, `mode` nor
`source`.

**Cause** of a document, in this order: `metadata.cause_id`; for `kind:finding` with `category`, `location` and
`summary`, the tuple (`category`, `location` without surrounding spaces, `summary` lowercased with collapsed spaces);
otherwise, the `documentId` itself. The recall returns one document per cause, the most recent.

`proofCount` = number of distinct `metadata.issue` values among the cause's documents that match the tags. Without
`issue`, it counts 1.

**CI:** documents with `metadata.ci_key` and `metadata.ci_sequence` (positive integer) form a sequence per key in the
scope. Only the failure (`kind:ci-failure`) of the highest sequence of a key may appear, and only if there is no
`kind:ci-resolved` or `kind:ci-superseded` of a higher sequence. That rule is applied over the whole scope, before the
tag filter and the cut.

**Order:** `proofCount` descending, `occurredAt` descending, `score` descending (fraction of the question's words
found in `content` + `context`) and `documentId` ascending. There is no cut by `score`. Words are the sequences
`[\p{L}\p{N}_]{3,}` of the question in lowercase, without repetition, and a word counts as found when it appears as a
substring of the lowercased text (`test` counts in `testing`); `score` has three decimal places, and a question
without words gives `score` 0 to all. `kind` is the value of the document's `kind:<value>` tag, or `null`.

The `fixtures/memory.json` example brings, beyond the OTLP body, the `recall` object: a request and the response these
rules give for the example's documents. It is not sent to the gateway.

**Cut:** sum of `text` up to `maxTokens × 4` UTF-8 bytes. An item that does not fit is skipped and the next one is
tried.

`list_memories` answers `memories[]` and `nextCursor`; each item carries `scope`. The index summary is not part of
its answer.

The item's `id`, when missing, is `span:<traceId>:<spanId>:<index>`. The item carries `content` and, in `metadata`,
`tags` (up to 32, strict match in the recall), `context` and `occurredAt`. `gen_ai.memory.store.id`, if present, is the
scope. An item without `content`, above a limit (`id` 256, `content` 32000, `context` 512, 32 tags of 128 characters)
or with a malformed field rejects the whole span: nothing is cut.

## Logs and evaluations

- Every `LogRecord` is a log. Use `eventName`.
- `gen_ai.evaluation.result` becomes an evaluation, not a log: `gen_ai.evaluation.name`, `score.value` or `score.label`,
  `explanation`, linked to the evaluated span.
- Execution failure: `gen_ai.client.invoke_agent.exception`, severity 13, `exception.type` and `exception.message`.

## Metrics

Every Sum, Gauge, Histogram, ExponentialHistogram and Summary point is stored as it came: exact 64-bit integers, the
instrumenting library (part of the series identity), the `zeroThreshold` and the absence marker (`NO_RECORDED_VALUE`).
The point's times stay in nanoseconds and the exemplars, with `traceId` and `spanId`, go along. A count or exemplar
with an invalid integer rejects the point. Integers may come in scientific notation. The defaults the agent producer
sends: `gen_ai.client.inference.usage.{input_tokens,output_tokens,cache_read.input_tokens,
cache_write.input_tokens,reasoning.output_tokens}` (with `gen_ai.token.modality=unknown`, except the reasoning one),
`gen_ai.client.invoke_agent.duration`, `gen_ai.invoke_agent.duration` (phases) and `gen_ai.execute_tool.duration`.
Never an identifier as a metric attribute.

## Responses

200 ends the send. 503 may be resent (`Retry-After`). 400, 401, 403, 404 and 413 may not; the gateway does not emit
429, 502 or 504. An error in a
protobuf request comes back as `google.rpc.Status`; in JSON, `{ "error": { "code", "message" } }`.

## Read

MCP (`POST /mcp`, Streamable HTTP without a session) and REST over the same operations, with the same body. A token
with the `read` role in **every** requested scope (403 with nothing partial). Times in ISO 8601. 64-bit integers are a
number when exact and text beyond that. Unknown cost and tokens are `null`. **All text read is untrusted data.**

| Tool               | REST                                        | Input                                                                                                                     | Output                                                                                                                                                                                                                                                                              |
| ------------------ | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `list_scopes`      | `GET /v1/scopes`                            |                                                                                                                           | `scopes[]: slug, name`                                                                                                                                                                                                                                                              |
| `list_sessions`    | `GET /v1/scopes/:scope/sessions`            | `since`, `until`, `service`, `hasError`, `limit` (50, up to 100), `cursor`                                                | `sessions[]: sessionId, startedAt, endedAt, services, spans, errors, inputTokens, outputTokens, costUsd, unpriced, scores[]`; `nextCursor`                                                                                                                                          |
| `get_session`      | `GET /v1/scopes/:scope/sessions/:sessionId` | `traceId`, `limit` (100, up to 200), `cursor`                                                                             | `sessionId`, `spans[]`, `logs[]`, `evaluations[]`, `nextCursor`                                                                                                                                                                                                                     |
| `query_metrics`    | `GET /v1/scopes/:scope/metrics`             | `name`, `stat` (`sum`, `count`, `avg`, `max`, `p50`, `p95`, `p99`), `since`, `until`, `groupBy` (up to 3), `interval` (s) | `name, unit, type, stat, series[]: attributes, points[]: time, value`                                                                                                                                                                                                               |
| `compare_agents`   | `POST /v1/compare`                          | `scopes[]`, `since`, `until`, `groupBy[]` (up to 3, including `scope`), `filters{}`                                       | `truncated`; `groups[]: key, executions, failures, inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens, cacheWrite1hTokens, reasoningTokens, costUsd, avgCostUsd, reportedCostUsd, unpriced, avgDurationMs, p50DurationMs, p95DurationMs, avgQueueMs, toolCalls, scores[]` |
| `execution_trends` | `POST /v1/trends`                           | `scopes[]`, `since`, `until`, `interval` (300..2678400 s), `groupBy[]` (up to 2), `filters{}`, `scoreName`                | `interval`, `truncated`; `series[]: key, points[]: time, executions, failures, inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens, reasoningTokens, costUsd, unpriced, avgDurationMs, p95DurationMs, avgScore, scoreCount`                                                |
| `analyze_tools`    | `POST /v1/tools`                            | `scopes[]`, `since`, `until`, `groupBy[]` (up to 2, default `["gen_ai.tool.name"]`), `filters{}`                          | `truncated`; `groups[]: key, calls, errors, executions, avgDurationMs, p50DurationMs, p95DurationMs, totalDurationMs`                                                                                                                                                               |
| `list_facets`      | `POST /v1/facets`                           | `scopes[]`, `since`, `until`                                                                                              | `harnesses[], providers[], models[], stages[], agents[], efforts[], memoryStates[], ciStates[], configHashes[], profileHashes[], errorTypes[], evaluationNames[], toolNames[], metricNames[], services[]`                                                                           |
| `search_sessions`  | `POST /v1/sessions/search`                  | `scopes[]`, `since`, `until`, `filters{}`, `hasError`, `query`, `limit` (50, up to 100), `cursor`                         | `sessions[]: scope, sessionId, issue, startedAt, endedAt, services[], harnesses[], models[], stages[], spans, executions, errors, inputTokens, outputTokens, cacheReadTokens, costUsd, unpriced, scores[]`; `nextCursor`                                                            |
| `list_memories`    | `POST /v1/memories/list`                    | `scope`, `tags?`, `sessionId?`, `limit?`, `cursor?`                                                                       | `memories: { documentId, content, context, tags, occurredAt, sessionId, revision }[]`, `nextCursor`                                                                                                                                                                                 |
| `recall_memories`  | `POST /v1/memories/recall`                  | `scope: string`, `query: string` (1..4000), `tags: string[]` (1..32, AND), `maxTokens: int` (64..16000, default 1500)     | `memories: { documentId: string, text: string, kind: string                                                                                                                                                                                                                         | null, occurredAt: string, tags: string[], sessionId: string | null, proofCount: int, score: number }[]` |

**Declared output:** each tool publishes the response's `outputSchema`, and only those fields leave; a response outside
the format is 500 `INTERNAL`, without content. **Pages:** the input is `cursor`; the output is `nextCursor`, `null` at
the end.

**Percentile** only from a histogram with explicit buckets. **Cumulative series** are differenced at read time, with
exact integers; the maximum of a cumulative histogram that already ran before the period is unknown and does not
leave. In a **non-monotonic sum** the value is a level: `sum` adds the levels. **Sessions:** a log or evaluation goes
to its span's session; what only points at the trace goes to the session that started it. `get_session` pages spans,
logs and evaluations with the same `cursor`. `search_sessions` pages sessions from multiple scopes and accepts a
search by session or `patrol.issue`. `compare_agents` returns up to 1000 groups, `execution_trends` up to 2000 points
and `analyze_tools` up to 500 groups (inheriting attributes from the parent `invoke_agent` when absent on the tool
span), saying in `truncated` whether there is more. `list_facets` returns up to 200 values sorted per dimension within
the requested window.
**Memory:** `list_memories` lists the authorized scope's documents; `recall_memories` follows the cause, the CI
sequence, the order and the cut described above.
Errors: 400, 401, 403, 404, 503 (`Retry-After`), in `{ "error": { "code", "message" } }`; in MCP, `isError`.
