# AGENTS.md

This repository is one of the Patrolworks projects. The rules below are common to every project and are intentionally
lean. Details and checklists are normative in the linked docs.

## Read first

1. `README.md` — overview, quickstart and layout.
2. `docs/STANDARDS.md` — common structure, directory, documentation, testing and security standards.
3. Project docs when present: `docs/CONTRACT.md` (normative interfaces), `docs/ARCHITECTURE.md`/`docs/ADRs/`,
   `docs/OPERATIONS.md` (runbooks/commands), `docs/TESTING.md`, `docs/SECURITY.md`.
4. Internal contributors: the private logbook `patrolworks/patrol-logbook` (`README.md`, `HANDOFF.md`,
   `docs/PADROES.md`, `docs/DECISOES.md`, active card). PM decisions override.

## Non-negotiable rules (details in `docs/STANDARDS.md`)

- **Scope:** Rust backend, local-first/loopback, macOS + Linux; no desktop/mobile/PTY/Tauri/Leptos; the archived
  TypeScript implementation is reference/golden only, never active code.
- **Workflow:** one card = one PR = one independent reviewer = one isolated worktree; base `main`; never
  commit/merge/tag/push `main`; risk cards need an approved approach gate; reviewer verdict on the exact SHA + CI
  Ubuntu green + local macOS gate; macOS hosted waiver only by PM/SHA; squash pinned by the lead; PM owns
  scope/cards/merge/tag/credentials/paid calls (`ok`).
- **Structure/directories:** root keeps only standard files (`README.md`, `AGENTS.md`, `LICENSE`,
  `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, build/lint config); code in `src/` or `crates/`; tests in `tests/`,
  fixtures in `tests/fixtures/`; scripts in `scripts/`; official docs in `docs/`. No `target/`, ad-hoc outputs,
  secrets, machine paths, archives/legacy copies, or logbook files in product repos.
- **Documentation:** official docs live in this repo `docs/` and are written in **English**; single source (no
  duplicate/stale copies); docs-as-code in the same PR as behavior/CLI/contract changes; verified commands/examples
  and relative links; no docs without normative rules/checklists. Root docs are limited to the allowed files.
- **Tests/CI:** deterministic synthetic fixtures; no network, paid calls, real credentials, wall-clock/random
  flakiness; negative and mutation proofs for invariants; run the repo gates (`fmt`, `clippy -D warnings`, workspace
  tests `--locked`, build/doc/release, hygiene: gitleaks, machine-paths, deps/licenses, repo scripts); CI Ubuntu +
  local macOS; flaky tests are bugs (no blind retry or sleep); concurrency/timer tests 20x isolated + 3 parallel
  suites.
- **Security:** never commit or print secrets, tokens, canaries, PII or machine paths in code/docs/fixtures/tests/
  logs/DTO/errors/argv/env/body/PR; keys/token files 0600 (owner/nlink/nofollow); declare `local-trusted` vs
  `sandbox`; no silent fallback (missing required capability refuses at admission); no `unsafe`, new deps,
  schema/migration changes, global config, third-party plugins or proxies without PM `ok`; pins + lockfile +
  licenses.
- **Stop/escalate:** if a requirement conflicts or needs schema/dependency/Cargo feature/paid/global/secret
  decisions, stop and ask the lead/PM; never widen scope.
- **Reporting:** report head SHA, evidence (commands/results), mutations/negatives, limitations, clean worktree and
  feedback v2.12 (1–3 bullets).

## Patrol specifics

- Rust workspace: `crates/patrol-{kernel,contracts,store,auth,engine,server,cli}`. Kernel is pure/synchronous
  (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, no I/O deps); transactions never cross `await`;
  tokio only at edges; SQLite is owned by a single daemon/writer thread (`patrol.lock`).
- Frozen until PM `ok`: `crates/patrol-store/migrations/0001_initial.sql`, `patrol-kernel`, `patrol-contracts`,
  `conformance/`, `scripts/conformance/reference-proof.mjs`, `.github`. Schema changes require explicit PM approval.
- Project docs: `README.md`, `docs/STANDARDS.md`, `docs/OPERATIONS.md`, `docs/R2.1.*.md`,
  `docs/runtime-1.md` + `spec/runtime-1/` (R3.1.0), contracts under `docs/`/`spec/`.
- Public repo: no secrets, machine paths, private logbook content, or extension/module names; do not import the
  archived TypeScript implementation as active code.
