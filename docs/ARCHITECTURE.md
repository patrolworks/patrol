# Architecture

This repository is the fresh Patrol core. The initial bootstrap carries only the repository skeleton and CI; the
sections below state the target architecture that the incremental phases implement and keep tested.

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

## Planned core modules

- `packages/kernel`: pure workflow, rounds, scheduling, rubric scoring, gates, selection, commands and problems.
- `packages/config`: strict YAML configuration for workflows, repositories, limits, harnesses and extensions.
- `packages/engine`: reconcile loop, requests, commands, round/selection, handoff, outbox and events.
- `packages/store`: SQLite (`bun:sqlite`, WAL, single writer) for board/outbox/artifacts/decisions plus
  per-turn runtime state files under the git directory.
- `packages/plugins`: Agent Plugins 1.0 manifest/skills validation plus persona agent files, digest and
  `skills_used`. Personas are agent markdown files; skills are cohesive reusable themes.
- `packages/harness`: deterministic fake in CI, the HTTP review adapter, and CLI adapters with fixtures.
- `packages/forge`: local bare/branch publishing and remote forge adapters (no automatic merge).
- `packages/runtime`: `RuntimePort` and the local worktree runtime.
- `apps/cli`, `apps/api`, `apps/ui`: operator surfaces; later the shell UI and deploy live in this repository.

Contracts (interfaces and JSON schemas for the ports, tasks, results, rubrics and module manifests) are a versioned
package in this repository; extensions consume it without copied contract trees or SHA pins. See
[SECURITY.md](SECURITY.md) for the trust boundaries and secret rules.
