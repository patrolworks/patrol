# Architecture

This repository is the Patrol core. This document describes the implemented modules, the current vertical slice
and the boundaries that later phases extend.

## Boundaries

Patrol is the independent orchestrator: cards and board, declarative workflows (for example `Spec -> Plan -> Build`
with several candidate agents per phase), blind review scored against a rubric, deterministic selection, handoff,
operator commands, personas/skills, harness adapters, forge (local, GitHub, Forgejo; optional mirror), store,
stats, and later the API/UI and deploy. It runs without any extension.

Extensions are optional and replace one local default each:

- **OmniPatrol:** the OpenShell runtime port (`RuntimePort`), sandbox lifecycle, image and policy.
- **TracePatrol:** telemetry export (`TelemetryPort`) and memory recall.
- **ContextPatrol:** repository context (`ContextPort`): deterministic analysis, graph, impact, mirror and MCP.

The core defaults are local: a disposable worktree/runtime with ownership, phase write-ahead, cancellation and
operator-attested abandon; local receipts/store for telemetry and empty recall; and the deterministic `context/1`
package. A missing or failed optional extension never blocks a turn; a capability explicitly required by a workflow
refuses at `start`. No extension calls another extension, and the operator UI talks only to Patrol.

## Implemented core modules

- `packages/contracts`: TypeScript interfaces and versioned JSON Schemas for `TaskEnvelope`, `ProducerResult`,
  `ScoreResult`, `Rubric` (`patrol.rubric.v1`) and documented placeholder port contracts (`runtime/1`, `trace/1`,
  `context/1`, `module/1`), with valid and invalid fixtures and a dependency-free schema validator. The rubric
  schema accepts omitted `tie_margin`, `required_sections` and `max_bytes` defaults, shares the category id pattern
  `^[a-z][a-z0-9_]{1,30}$` with the kernel, keeps the canonical nine-gate list and order, and has no per-category
  `anchors` field (the score anchors are kernel constants). `ScoreResult` is one closed `oneOf` union with one shape
  per status: `scored` requires `prerequisite: null`, `categories` and `findings` present, with integer 0–4 scores,
  evidence, finding categories and a nullable relative location; `blocked` requires a non-empty `prerequisite`
  string and forbids the `categories` and `findings` keys (even empty values). `candidate` is an opaque string
  matching `^[A-Za-z0-9_-]{1,64}$`, not a slot enum. The schema walker implements `oneOf` (exactly one branch
  matches) and propagates the root schema into branches so `#/$defs/input` and `#/$defs/output` resolve inside the
  union; it does not rely on `if`/`then` or `uniqueItems`.
- `packages/config`: strict YAML loading with native `Bun.YAML`. Validates workflows (`default`/`fast` style,
  stages `Spec|Plan|Build`, 1–3 candidates, reviewer and fallback harness separation, rubric, handoff, attempts,
  retries, `enabled_through`), per-harness `workflow_limits`, runtime timeouts/`max_active`, local `repos` and
  optional `extensions`; errors name the file, key path and workflow.
- `packages/kernel`: pure workflow model and transitions (`workflow.ts`), operator command intents
  (`commands.ts`), round and scheduler logic (`rounds.ts`, `foundation/scheduler.ts`), typed problems
  (`problems.ts`), and the decision kernel: `patrol.rubric.v1` rubric parsing (`rubrics.ts`), kernel gates
  (`gates.ts`), score validation/formula (`scoring.ts`) and deterministic selection (`selection.ts`).
  `commands.ts` owns the single card-state model: the canonical nine `CardState` values (`backlog`, `running`,
  `awaiting-approval`, `blocked`, `ready`, `deploying`, `done`, `stopped`, `discarded`), the single
  state-to-column map (`COLUMN_OF_STATE`/`columnOf`, with `deploying` projected to `running` and `stopped` to
  `blocked`), and `CardCursor = {state, stage}` where `stage` is the canonical contracts `Stage` or `null`. The
  unified `applyIntent(intent, cursor)` accepts operator `Command`s plus `enter-stage` (running only; replaces the
  stage), `finish-stage` (`running` with a non-null stage; `done`/`blocked`, preserves the stage) and
  `await-approval` (`running` with a non-null stage; `awaiting-approval`, preserves the stage for manual handoff),
  returns `{ok, intent, from, to}` or `{ok:false, intent, reason}`, and preserves the stage for commands except
  `discard`, which clears it to `null`. Stop commands are allowed from any non-terminal state (`backlog`, `ready`,
  `running`, `awaiting-approval`, `blocked`, `deploying`) and refused from `done`, `stopped` and `discarded`;
  `approve` moves `awaiting-approval` to `running`, `retry` moves `blocked`/`stopped` to `running`, `revise` moves
  `awaiting-approval`/`blocked`/`ready`/`stopped` to `running`, and `restart` moves
  `running`/`awaiting-approval`/`blocked`/`ready`/`stopped`/`deploying` to `running`; `discard` moves any
  non-terminal card to `discarded`. Every other command keeps its original state rules. The older
  `checkState`/`transition` helpers are internal and not exported. The engine has no `moveCard` and no direct card
  `UPDATE`: every state/stage change is computed through `applyIntent` and written by one `transitionCard` call.
  Rubric defaults are applied when omitted (`tie_margin=0`, `required_sections=[]`, `max_bytes=null`); unknown
  fields are refused and `null` is accepted only for `max_bytes`. The rubric digest is canonical over the
  normalized object (stable key order, lowercased/sorted sections, defaults applied), not over the YAML bytes, so
  an omitted default and its explicit value produce the same digest. Contract and kernel rubric validation differ
  only on the closed list of section collision after trim/lowercase, empty section after trim, and `question`
  shorter than 10 characters after trim. The canonical gate set is the same nine ids in the same order in
  contracts and kernel; `contract_valid` passes only with the engine's validated-producer fact, and
  `requirements_covered`/`tasks_have_tests` fail closed with a detail when their fact is absent, as do patch,
  checks and any other missing fact. `total` rounds half to even at one decimal with exact integer arithmetic
  (`56.25 -> 56.2`, `18.75 -> 18.8`) and refuses a blocked result. The rubric digest is over the normalized rubric
  object, not the YAML file bytes, so it is not comparable byte-for-byte with a raw file SHA-256. The canonical
  `ScoreResult` parser validates one shape per status and checks identity against the caller's expectation
  (`expectedCandidate`, execution id, review stage, inputs and `observed_head_sha` equal to the reviewer
  envelope's `expected_head_sha` — a valid but different 40-hex SHA is refused), checks
  `rubric.stage == phaseOf(stage)` through the contracts helper, and compares `rubric_sha256` with the
  receipt-owned digest without recomputing it. A scored result may lower a 4 to 3 when a finding names its
  category; `adjusted` is returned only on the internal parsed type and never on the wire document. A blocked
  result has a non-empty prerequisite, no categories/findings and no total. Selection marks a blocked review
  ineligible with reason `review blocked: <prerequisite>` without calling `total`. The contract validator checks
  shape and the generic finding rules; the closed contract/kernel difference list is rubric-context coverage/extra
  categories, caller identity (`rubric_sha256`, candidate, execution, stage, inputs, observed head),
  `rubric.stage` versus `phaseOf(stage)`, relative location format, and the score ≤2 finding requirement (kept out
  of `scoreSemantics`). The kernel source tree allows only relative imports plus the exact statement
  `import { createHash } from "node:crypto"`; aliases, defaults, namespaces, random crypto APIs,
  `node:crypto/promises`, global `crypto.`, `node:fs`/`path`/`os`/`child_process`, `bun:*`, `require`, dynamic
  imports, clocks and filesystem calls are refused.
- `packages/store`: SQLite (`bun:sqlite`, WAL, single writer lock, numbered migrations) for cards, requests,
  executions (unique `dispatch_key`, one running execution per slot), immutable artifacts, receipts, scores,
  selections (unique card/round), outbox, quotas and problems. `cards` stores the canonical `state`, an adjacent
  `stage` (`null` or one of the six contracts stages) and `column_name` as a derived cache; the schema carries
  checks for the 9 states, 6 stages and 7 columns, and only the store writes `column_name`, always through the
  kernel's `columnOf(state)`. `CardRow` exposes `state`, `stage` and `columnName`; `putCard`/`ensureCard` create
  a card in `backlog` with `stage = null` and never reset an existing card's cursor, and `transitionCard(key,
  cursor)` validates the cursor through the kernel and writes state, stage, derived column and timestamp in one
  statement (there is no `moveCard`). Migration `0002_card_state_stage` rebuilds `cards` while preserving rows,
  child rows and `cards_board_idx`, and raises `schemaVersion` to 2: a closed list of the nine canonical states
  plus `idle` is accepted from v1 (`idle` derives its canonical state from the old column, any other state text or
  invalid old column fails with `StoreError("migration")`); the column is recalculated by `columnOf(state)`; and
  `stage` is derived from the exact executions of each card's `dispatch_key` (`<cardKey>/<generation>/<stage>/
  <candidateId>/1`, stage segment counted from the right and matched exactly as `spec` or `spec-review`, failed
  and cancelled executions included; any `spec-review` wins, else any `spec`, else `null`; any other stage
  segment fails the migration). The migration runner takes an explicit `rebuild` flag, turns `foreign_keys` off
  outside the transaction, runs the migration and `foreign_key_check` before commit (a violation rolls back and
  fails with `StoreError("migration")`), and restores and verifies `foreign_keys = 1` on success and failure. The
  pre-0002 schema is not supported beyond this migration.
  Reading has its own layer. `openStoreReader(path, { busyTimeoutMs })` opens a **read-only** connection
  (`new Database(path, { readonly: true })`) when the file exists and returns `null` when it does not, so callers
  keep their `[]`/`null` and no file is ever created. The reader takes **no writer lock**, runs **no migration**
  and writes nothing; its only pragma is `busy_timeout`, which configures how long that connection waits (the
  shared default `DEFAULT_BUSY_TIMEOUT_MS = 2000`, the same constant the writer uses; a custom value is accepted on
  both). The expected schema version is derived from `MIGRATIONS`, never written as a literal, and an absent,
  older or unknown schema fails closed with `StoreError("migration")` whose message states the version found, the
  version expected and how to migrate (open the store through a Patrol write path such as `patrol add` or
  `patrol start`); the handle is closed before the error escapes and nothing is written.
  Every getter (`board`, `boardByColumn`, `cardView`, `receiptForExecution`) runs the schema check and all of its
  SELECTs inside **one `BEGIN DEFERRED` read transaction** (`COMMIT`, or `ROLLBACK` on failure, in `finally`), so a
  board or a card view is one snapshot and a writer committing between two queries cannot produce a torn view; the
  schema check is the first query precisely because that is where SQLite fixes the snapshot. `boardByColumn` is
  derived from the same board read. The writer `Store` exposes the same four getters over the same projection
  functions (`packages/store/src/views.ts` is the only implementation of the mappings, the ordering and the JSON
  fallback to `null` for an unparsable payload); called inside an open transaction they read that snapshot instead
  of opening a nested `BEGIN`. `packages/engine/src/read.ts` is a thin wrapper over `openStoreReader` plus those
  getters and re-exports the view types: it holds no SQL, no driver and no schema records of its own. A read-only
  connection also reads a WAL store while its `-wal` and `-shm` files are still present.
- `packages/plugins`: Agent Plugins 1.0 manifest/skills validation plus persona agent files, digest and
  `skills_used`. Personas are agent markdown files; skills are cohesive reusable themes. The seven product
  personas ship one per plugin (`plugins/patrol-<persona>/`) over ten unique themes, with shared themes copied
  byte for byte into each plugin that names them.
- `packages/harness`: deterministic in-process fake producer and blind fake reviewer (`fake.ts`), with results
  derived from the card key, repository, title, slot and artifact. The reviewer emits the canonical score wire
  using the reviewer TaskEnvelope from the blind request (`execution_id`, `stage`, `inputs`, `observed_head_sha`
  from `expected_head_sha`) and the receipt-owned rubric digest, never the old `patrol.score.v1` shape or producer
  details; an empty artifact produces a blocked result with a prerequisite. Scores are label-free: they derive
  only from the artifact digest and the category id, never from the candidate id, so the same artifact earns the
  same score under any opaque label (the identity echo and cited evidence may still name the opaque id). No spawn
  or network is used in this slice.
- Reading and failure records have their own rules. `Store.setQuota` is monotonic: the expiry only moves later, so
  a second failure never shortens a hold someone recorded, while the reason and `seen_at` come from the newest write;
  `quotaFor` returns `{harness, expiresAt, reason, seenAt}` and `listQuotas` is ordered by harness, with a hold
  active only while `expiresAt > now`. `Store.recordProblemOnce` deduplicates by identity: with an execution the key
  is `(execution, kind, signature)`, without one it is `(card, kind, summary)` where the caller writes a canonical
  summary carrying generation, round and slot, so two skips in the same round are distinct rows, another round is
  another row and a replay adds nothing; `problemsForCard` returns the raw rows in insertion order. The engine
  classifies a dependency failure by its **origin**, never by its text: an exception whose message starts with
  `quota:` is `quota`, any other dependency exception is `infra`, and a validation failure is `contract`; the message
  written to the store is a fixed template (`quota: harness <h> held`, `infra: <role> failed`, `contract: <validation>`,
  `producer blocked: prerequisite reported`), where `<h>` is the harness label (for example `fake` or `http`), never
  the slot, so a provider message, a secret or a path never reaches `execution.reason`, `quota.reason`,
  `problem.summary`, the selection feedback, JSON or the CLI. A producer `blocked` result is validated for schema and
  identity before it is treated as blocked: valid blocked records a `blocked` problem, finishes the execution failed
  without a receipt or artifact and deliberately **does not persist or display** its prerequisite (it is free text
  from an untrusted turn), while an invalid blocked result is a `contract` problem without prerequisite text. Fields
  the contract already validated keep their content: a reviewer `blocked` keeps `review blocked: <prerequisite>` in
  the selection and the raw/normalised score in the reviewer receipt. Every dependency/validation/blocked failure
  finishes the execution `failed` and records its problem once in one transaction; the kernel `classify` helper
  recognizes only explicit `blocked`/`producer blocked` prefixes as `blocked` (an `infra:` reason that mentions the
  word stays `infra`). `runSpec`, `executeSpecRound`, `executeCommand`/`drainCommandRequests`/enqueue accept an
  injected `now` clock and the store-opening paths forward it to `openStore` (default `Date.now`, no CLI flag), so
  tests pin the clock.
- `packages/engine`: the vertical runner. It opens the store at `<state>/patrol.db`, loads strict config, plugins
  and the rubric YAML, validates the rubric once through the kernel `parseRubric` path, resolves the one to three
  candidate/reviewer personas, runs the fake Spec candidates sequentially, stores the immutable spec artifacts and
  receipts, and reads the rubric digest back from each producer receipt. Every card change is computed through
  kernel `applyIntent` calls chained in memory and persisted with one `transitionCard` call, so no intermediate
  cursor is observable (for example start plus `enter-stage("spec")` writes `running/spec` once; a command plus
  `enter-stage("spec")` writes one final cursor). The Spec flow records `running/spec` on start/restart,
  `running/spec-review` when review starts, and on the final intent `done` (automatic handoff) or
  `awaiting-approval` (manual handoff, stage `spec-review` preserved) for a winner, or `blocked` with the stage
  preserved when there is no eligible winner. `startSpec` requires `state = backlog`/column `backlog`; repeated
  `start` with an existing selection is idempotent, while resuming stopped, blocked or running cards uses the
  `retry`/`restart`/`revise` commands (clear refusal messages point there); setup errors leave the card in
  backlog. The CLI writes one `kind: "command"` request (card key and payload `{command, configPath?,
  pluginDirs?, workflowName?}`) and calls the engine drain; `drainCommandRequests` claims each request atomically
  once, executes the command and completes it with `outcome: "ok"` or `outcome: "error: <reason>"` and
  `handled_at`, so replaying the drain never reapplies an effect. Invalid payloads/usage errors never stay
  pending (usage errors do not enqueue) and a claimed row left without outcome by a crashed consumer is closed as
  interrupted rather than reapplied. `approve` requires the existing selection id of the card with a non-null
  winner and keeps the stage; no Plan dispatch happens before R3. `retry`, `revise` and `restart spec` execute a new
  Spec round `N+1`: the round is taken from the max persisted round, dispatch keys are unique per round/attempt
  (round 1 attempt 1 keeps the replay-compatible suffix `1`, later rounds use `<round>.<attempt>`), and old
  executions, artifacts, receipts, scores and selections are preserved. `revise` copies its feedback into
  producer and reviewer `TaskEnvelope.feedback` and receipt payloads; `restart plan|build` fails closed with a
  phase error and leaves the card unchanged. Before executing a new round, running executions orphaned by a crash
  are finished as `failed` with a stale-round reason and the card transitions in the same `store.transaction`. A
  producer that fails or comes back blocked only excludes its own slot; when no producer reaches the review, one
  transaction finishes every failed producer execution and blocks the card as `blocked/spec` with no spec-review
  stage, no reviewer rows and no selection, and the motives stay in the failed producer executions. Reviews run
  sequentially in opaque order with one reviewer execution per eligible candidate (`dispatch_key
  <card>/<gen>/spec-review/<opaqueId>/<round suffix>`, reviewer slot, `candidate = <opaqueId>`); a review or score
  error only excludes its own slot and leaves no running execution. Gate failures never exclude: gates run after
  the review and their feedback is persisted in the round selection. Persisted receipts and scores keep the opaque
  id; the kernel receives an internal copy of each score with `candidate` set back to the slot after the parser
  validates it against the expected opaque id, so a divergent claim is refused without overwriting it, and the
  final A<B<C tiebreak is an engine-documented decision. `stop` and `discard` cancel running executions and
  transition the card (`stopped` with stage preserved, or `discarded` with stage null) in one transaction; every
  owner transition that combines `finishExecution` and `transitionCard` is atomic. The N1 test seam exposes
  `SPEC_CHECKPOINTS` and `SimulatedCrash`: a crash at any write-ahead point (before/after producer artifact,
  receipt, execution accept, reviewer start, review/score, selection and transition) leaves the exact partial
  state, and reopening the state directory followed by `restart spec` or `retry` completes with no stale running
  execution and no duplicate dispatch key, receipt, score or selection round. N2 is enforced for producer and
  reviewer turns in single/multi-candidate runs and new rounds: `startExecution` is always called before
  dispatching `deps.produce`/`deps.review`.
- Blind identity: producer slots never reach the reviewer. Each state directory holds one installation-local
  `blind.key` (32 random bytes, regular file, owner-only `0600`, created once race-safely; a missing, corrupt,
  unreadable or loosely-permissioned key fails closed without ever exposing the value). Opaque ids are
  `c-` plus 64 bits of HMAC-SHA256 over card, generation, round, rubric digest and slot, so the same key
  recomputes the same mapping after a restart while another state directory (or key) yields different ids, and a
  public hash over the envelope material cannot recover the slot. The audit trail links each review back through
  its artifact inputs, never through a persisted slot on the reviewer side. Threat model is local-trusted: the
  blindness holds against recomputation from the envelope, not against the disk — a real reviewer process with
  state-directory access could read the key, and the engine never hands it the key path; strong isolation against
  that reader (OS sandboxing, an isolated runtime) belongs to a later phase.
- Spec-only rounds: the `default` workflow runs two Spec candidates and `fast` runs one, both
  `enabled_through: Spec` and selectable via `--workflow`; any other `enabled_through` stays fail-closed.
  Producer and reviewer executions run sequentially in the foreground loop (one running row at a time); the
  global slot limit stays a later phase. The engine passes the validated-producer `contract_valid` fact
  to `runGates`; gates without facts fail closed. It also provides `add`/`stop` and the read-only board/card
  projections. State databases older than schema version 2 are not supported beyond migration `0002`, and
  receipts from the earlier pre-canonical score contract are not migrated or read for compatibility: `show`
  operates on a database in this contract generation.
- `apps/cli`: the `patrol` binary (`apps/cli/src/main.ts`, `bin.patrol` in `package.json`) with `add`, `approve`,
  `retry`, `revise`, `restart`, `discard`, `stop`, `board`, `show`, `start`, `status`, `help` and `version`,
  `--state`, `--config`, `--plugins`, `--selection`, `--feedback`, `--reason`, card flags, `--json` and non-zero
  exit codes with human errors. The operator commands `approve` (`--selection <id>`), `retry`, `revise`
  (`--feedback <text>`), `restart` (`<spec|plan|build>`), `discard` (`[--reason <text>]`) and `stop` enqueue a
  `command` request through the engine and drain it, printing the resulting card/round/selection or the error;
  `--config`/`--plugins` (and `--workflow`) apply to `start`/`retry`/`revise`/`restart`. `MAX_FEEDBACK` (16 KiB) and
  `MAX_DISCARD_REASON` (500 bytes, single line) are enforced before enqueueing, and `--json` prints the view plus
  the request id/outcome and cancelled execution ids. `board`, `show` and `status` render `state`, `stage`,
  executions, selections and the newest round in text and JSON; `show` includes a `Requests` section and
  `show --json`/`status --json` expose the card's requests with their payload/outcome/handled status, executions and
  selections with rounds (for example `C-1: done/done stage=spec-review`).

## Current vertical slice

The implemented workflow is one card through the Spec phase:

1. `add` writes a card to the backlog column with canonical state `backlog` and `stage = null`.
2. `start` validates the workflow (`enabled_through: Spec`, one to three candidates), installs or loads the
   installation-local `blind.key`, loads plugins/rubric, runs the fake producers sequentially, validates
   `TaskEnvelope`/`ProducerResult` with the contracts and stores each spec artifact and producer receipt. In one
   store transition the card enters `running` with stage `spec`; a producer that fails or comes back blocked only
   excludes its slot, and with zero producers reaching the review one transaction finishes the failed producer
   executions and blocks the card as `blocked/spec` with no further rows.
3. The engine enters stage `spec-review` and reviews every eligible candidate once in opaque order, giving the
   blind fake reviewer only the artifact, the parsed rubric, the opaque candidate id, the receipt's rubric
   digest and that reviewer's envelope. The kernel validates the canonical `ScoreResult` shape and identity
   context against the expected opaque id. Producer and reviewer executions are registered with
   `startExecution` before their turn is dispatched (N2).
4. Kernel gates run after the review and one `select` call decides the winner (or blocked with no eligible
   candidate / `review blocked: <prerequisite>` / per-slot motives); the engine passes the `contract_valid` fact
   from its producer-result validation and persists scores (normalized, none for blocked), each reviewer receipt
   (raw and normalized wire score, no internal `adjusted` field), one round selection (`winnerExecution`,
   `reason`, audit `digests`) and transitions the card: `done` for automatic handoff, `awaiting-approval` for
   manual handoff (both with stage `spec-review` preserved), or `blocked` when there is no winner.
5. Repeating `start` on a card with a persisted decision returns the same execution/artifact/selection without
   writing duplicates; reopening the state reads the same rows from SQLite.
6. Operator commands flow through `kind: "command"` requests consumed once by the engine drain:
   - `approve <key> --selection <id>` validates the winning selection of an `awaiting-approval` card and moves it to
     `running` with the stage preserved (Plan dispatch is R3); invalid or missing selections and wrong states are
     refused without mutation.
   - `retry <key>`, `revise <key> --feedback <text>` and `restart <key> spec` start a new Spec round `N+1` from the
     allowed states (`blocked`/`stopped`, `awaiting-approval`/`blocked`/`ready`/`stopped`, and
     `running`/`awaiting-approval`/`blocked`/`ready`/`stopped`/`deploying` respectively). Old executions/artifacts/
     receipts/scores/selections stay intact, stale running executions from a crash are finished failed in the same
     transaction as the new round's transition, dispatch keys include round/attempt, the new selection has round
     `N+1`, and `show`/`status` read the latest selection. `revise` carries its feedback into the new round's
     producer/reviewer envelopes and receipts. `restart plan|build` fails closed with a phase error and changes
     nothing.
   - `discard <key> [--reason <text>]` moves any non-terminal card to `discarded` with stage null; `stop <key>` moves
     any non-terminal card (`backlog`, `ready`, `running`, `awaiting-approval`, `blocked`, `deploying`) to
     `stopped` in the `blocked` column with the last stage preserved. Both cancel running executions and transition
     the card in one transaction and preserve artifacts and selections; `stop` refuses `done`/`stopped`/`discarded`
     cards and `discard` refuses `done`/`discarded` cards as their kernel rules require.
   - Requests are completed with `ok` or `error: <reason>` and handled timestamps; invalid/error requests never stay
     pending, usage errors do not enqueue, and replaying the drain does not reapply an effect. A crash at any
     write-ahead point (`SPEC_CHECKPOINTS`/`SimulatedCrash`) leaves a recoverable state: reopening and running
     `restart spec` or `retry` completes without duplicate dispatch keys, receipts, scores or selection rounds and
     without stale running executions.

Contracts (interfaces and JSON schemas for the ports, tasks, results, rubrics and module manifests) are a versioned
package in this repository; extensions consume it without copied contract trees or SHA pins. See
[SECURITY.md](SECURITY.md) for the trust boundaries and secret rules, and [PLUGINS.md](PLUGINS.md) for the plugin
format.
