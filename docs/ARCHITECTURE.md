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
  stage) and `finish-stage` (`running` with a non-null stage; `done`/`blocked`, preserves the stage), returns
  `{ok, intent, from, to}` or `{ok:false, intent, reason}`, and preserves the stage for commands except `discard`,
  which clears it to `null`. Stop commands are allowed from any non-terminal state (`backlog`, `ready`, `running`,
  `awaiting-approval`, `blocked`, `deploying`) and refused from `done`, `stopped` and `discarded`; every other
  command keeps its original state rules. The older `checkState`/`transition` helpers are internal and not exported.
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
  details; an empty artifact produces a blocked result with a prerequisite. No spawn or network is used in this
  slice.
- `packages/engine`: the vertical runner. It opens the store at `<state>/patrol.db`, loads strict config, plugins
  and the rubric YAML, validates the rubric once through the kernel `parseRubric` path, resolves the
  candidate/reviewer personas, runs the single fake Spec candidate, stores the immutable spec artifact and
  receipts, and reads the rubric digest back from the producer receipt. Every card change is computed through
  kernel `applyIntent` calls chained in memory and persisted with one `transitionCard` call, so no intermediate
  cursor is observable (for example start plus `enter-stage("spec")` writes `running/spec` once). The Spec flow
  records `running/spec` on start, `running/spec-review` when review starts, and `done` or `blocked` with the
  stage preserved on the final intent. `startSpec` requires `state = backlog`/column `backlog` and refuses
  `stopped` (resuming a stopped card with dispatch, round and idempotency is R2.3), `running`, `done` and other
  non-backlog cards; setup errors leave the card in backlog, while a producer failure before acceptance marks the
  execution failed and applies `finish-stage("blocked")` in one card write (`blocked/spec`), and a failure after
  acceptance blocks the card preserving `spec-review`. For review it starts the reviewer
  execution before invoking the reviewer or parsing its score, builds a reviewer `TaskEnvelope` (`stage:
  spec-review`, the reviewer `execution_id`, `inputs: [{kind:"spec", id: artifact.id, sha256: artifact.sha256}]`,
  and `observed_head_sha`/`expected_head_sha` from the deterministic 40-hex repository head, never zeros), passes
  only that reviewer envelope in the blind request, refuses identity divergence without overwriting claims, and
  marks the reviewer execution failed on any review or score error (leaving no running execution). It runs gates
  and selection, stores the reviewer receipt with both the raw and normalized score wire documents, writes the
  normalized category scores (with 4→3 applied) to the store for scored results, skips scores/total for blocked
  results, and persists the decision idempotently. The engine passes the validated-producer `contract_valid` fact
  to `runGates`; gates without facts fail closed. It also provides `add`/`stop` and the read-only board/card
  projections. State databases older than schema version 2 are not supported beyond migration `0002`, and
  receipts from the earlier pre-canonical score contract are not migrated or read for compatibility: `show`
  operates on a database in this contract generation.
- `apps/cli`: the `patrol` binary (`apps/cli/src/main.ts`, `bin.patrol` in `package.json`) with `add`, `board`,
  `show`, `start`, `status`, `stop`, `help` and `version`, `--state`, `--config`, `--plugins`, card flags,
  `--json` and non-zero exit codes with human errors. `board`, `show` and `status` render `stage` in their text
  output and in their JSON payloads (for example `C-1: done/done stage=spec-review`).

## Current vertical slice

The implemented workflow is one card through the Spec phase:

1. `add` writes a card to the backlog column with canonical state `backlog` and `stage = null`.
2. `start` validates the workflow (`enabled_through: Spec`, one candidate), loads plugins/rubric, runs the fake
   producer, validates `TaskEnvelope`/`ProducerResult` with the contracts and stores the spec artifact and
   producer receipt. In one store transition the card enters `running` with stage `spec`; a pre-accept producer
   failure marks the execution failed and blocks the card as `blocked/spec`.
3. The engine starts the reviewer execution, enters stage `spec-review`, builds the reviewer TaskEnvelope and
   gives the blind fake reviewer only the artifact, the parsed rubric, the candidate id, the receipt's rubric
   digest and that reviewer envelope. The kernel validates the canonical `ScoreResult` shape and identity
   context.
4. Kernel gates + selection decide the winner (or blocked with no eligible candidate / `review blocked:
   <prerequisite>`); the engine passes the `contract_valid` fact from its producer-result validation and persists
   scores (normalized, none for blocked), the reviewer receipt (raw and normalized wire score, no internal
   `adjusted` field), selection (`winner`, `reason`, `digests`) and transitions the card to `done` or `blocked`
   with stage `spec-review` preserved.
5. Repeating `start` on a card with a persisted decision returns the same execution/artifact/selection without
   writing duplicates; reopening the state reads the same rows from SQLite.

`stop` moves any non-terminal card (`backlog`, `ready`, `running`, `awaiting-approval`, `blocked`, `deploying`)
to state `stopped` in the `blocked` column, preserves the last stage, cancels a running execution if present and
preserves artifacts and selections; terminal `done`, `stopped` and `discarded` cards are refused.

Contracts (interfaces and JSON schemas for the ports, tasks, results, rubrics and module manifests) are a versioned
package in this repository; extensions consume it without copied contract trees or SHA pins. See
[SECURITY.md](SECURITY.md) for the trust boundaries and secret rules, and [PLUGINS.md](PLUGINS.md) for the plugin
format.
