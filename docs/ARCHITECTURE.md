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
  `context/1`, `module/1`), with valid and invalid fixtures and a dependency-free schema validator.
- `packages/config`: strict YAML loading with native `Bun.YAML`. Validates workflows (`default`/`fast` style,
  stages `Spec|Plan|Build`, 1–3 candidates, reviewer and fallback harness separation, rubric, handoff, attempts,
  retries, `enabled_through`), per-harness `workflow_limits`, runtime timeouts/`max_active`, local `repos` and
  optional `extensions`; errors name the file, key path and workflow.
- `packages/kernel`: pure workflow model and transitions (`workflow.ts`), operator command intents
  (`commands.ts`), round and scheduler logic (`rounds.ts`, `foundation/scheduler.ts`), typed problems
  (`problems.ts`), and the R1.2 decision kernel: `patrol.rubric.v1` rubric parsing (`rubrics.ts`), kernel gates
  (`gates.ts`), score validation/formula (`scoring.ts`) and deterministic selection (`selection.ts`). No I/O is
  allowed in the kernel source tree except pure `node:crypto` hashing.
- `packages/store`: SQLite (`bun:sqlite`, WAL, single writer lock, numbered migrations) for cards, requests,
  executions (unique `dispatch_key`, one running execution per slot), immutable artifacts, receipts, scores,
  selections (unique card/round), outbox, quotas and problems.
- `packages/plugins`: Agent Plugins 1.0 manifest/skills validation plus persona agent files, digest and
  `skills_used`. Personas are agent markdown files; skills are cohesive reusable themes. `plugins/patrol-workflow`
  ships the seven product personas and ten themes.
- `packages/harness`: deterministic in-process fake producer and blind fake reviewer (`fake.ts`), with results
  derived from the card key, repository, title, slot and artifact. No spawn or network is used in this slice.
- `packages/engine`: the vertical runner. It opens the store at `<state>/patrol.db`, loads strict config, plugins
  and the rubric YAML, resolves the candidate/reviewer personas, runs the single fake Spec candidate, stores the
  immutable spec artifact and receipts, builds a blind review request (artifact, rubric, candidate id and the
  rubric digest read back from the producer receipt), validates the score with the kernel, runs gates and
  selection, and persists scores, decision and selection idempotently. It also provides `add`/`stop` and the
  read-only board/card projections.
- `apps/cli`: the `patrol` binary (`apps/cli/src/main.ts`, `bin.patrol` in `package.json`) with `add`, `board`,
  `show`, `start`, `status`, `stop`, `help` and `version`, `--state`, `--config`, `--plugins`, card flags,
  `--json` and non-zero exit codes with human errors.

## Current vertical slice

The implemented workflow is one card through the Spec phase:

1. `add` writes a card to the backlog column.
2. `start` validates the workflow (`enabled_through: Spec`, one candidate), loads plugins/rubric, runs the fake
   producer, validates `TaskEnvelope`/`ProducerResult` with the contracts and stores the spec artifact and
   producer receipt.
3. The blind fake reviewer receives only the artifact, the parsed rubric, the candidate id and the receipt's
   rubric digest; the kernel validates its `ScoreResult`.
4. Kernel gates + selection decide the winner (or blocked with no eligible candidate); the engine persists scores,
   reviewer receipt, selection (`winner`, `reason`, `digests`) and moves the card to `done` or `blocked`.
5. Repeating `start` on a card with a persisted decision returns the same execution/artifact/selection without
   writing duplicates; reopening the state reads the same rows from SQLite.

`stop` moves any non-terminal card to `blocked`/`stopped`, cancels a running execution if present and preserves
artifacts and selections; terminal `done`, `stopped` and `discarded` cards are refused.

Contracts (interfaces and JSON schemas for the ports, tasks, results, rubrics and module manifests) are a versioned
package in this repository; extensions consume it without copied contract trees or SHA pins. See
[SECURITY.md](SECURITY.md) for the trust boundaries and secret rules, and [PLUGINS.md](PLUGINS.md) for the plugin
format.
