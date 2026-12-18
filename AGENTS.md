# AGENTS.md

This repository is one of the Patrolworks projects. The rules below are common to every project and are intentionally
lean. Details and checklists are normative in the linked docs.

## Read first

1. [README.md](README.md) — overview, quickstart and layout.
2. [docs/STANDARDS.md](docs/STANDARDS.md) — common structure, directory, documentation, testing and security standards.
3. Project docs when present: `docs/CONTRACT.md` (normative interfaces), `docs/ARCHITECTURE.md`/`docs/ADRs/`,
   `docs/TESTING.md`, `docs/SECURITY.md` (not present at this head; future cards add them when applicable).
4. Internal contributors: the private logbook `patrolworks/patrol-logbook` (README, HANDOFF, `docs/PADROES.md`,
   `docs/DECISOES.md`, active card). PM decisions override.

## Non-negotiable rules (details in `docs/STANDARDS.md`)

- **Scope:** Rust backend, local-first/loopback, macOS + Linux; no desktop/mobile/PTY/Tauri/Leptos; the archived
  TypeScript implementation is reference/golden only, never active code.
- **Workflow:** one card = one PR = one independent reviewer = one isolated DEV worktree; reviewer uses a separate
  read-only clone/worktree; base `main`; never commit/merge/tag/push `main`; risk cards need an approved approach
  gate; reviewer verdict on the exact SHA; squash pins `--match-head-commit` to the approved SHA; PM owns
  scope/cards/merge/tag/credentials/paid calls (`ok`).
- **Structure/directories:** root keeps only standard files (`README.md`, `AGENTS.md`, `LICENSE`,
  `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, `.gitattributes`, `.gitignore`, `.gitleaks.toml`, tooling/CI config);
  code in `src/` or `crates/`; tests in `tests/` or `crates/<crate>/tests/`, fixtures in `tests/fixtures/`; scripts
  in `scripts/`; official docs in `docs/`, approved specs in `spec/`, frozen conformance in `conformance/` when
  present. Do not version `target/`, `node_modules/`, build outputs or logs (gates generate local `target/`); a
  committed `dist/` only when explicitly approved with manifest/hash. No secrets, machine paths, archives/legacy
  copies, or logbook files in product repos.
- **Documentation:** official docs live in this repo `docs/`; new and updated official docs are written in
  **English** (translation of legacy PT docs is tracked separately in project docs card, not required here); single
  source (no duplicate/stale copies); docs-as-code in the same PR as behavior/CLI/contract changes; verified
  commands/examples and relative links; no docs without normative rules/checklists. Root docs limited to allowed
  files.
- **Tests/CI:** deterministic synthetic fixtures; no external network/live services, paid model calls or real
  credentials in tests; loopback (`127.0.0.1`/`::1`) is allowed where required; CI may acquire pinned/verified
  toolchain/deps/tools (pins/checksums; offline where applicable). Negative and mutation proofs for invariants;
  run CI-exact commands (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace --locked`, repo scripts/ci) plus local supplementary build/doc/release when applicable,
  hygiene (gitleaks, machine-paths, deps/licenses); CI Ubuntu green on head and on `main` after merge; flaky tests
  are bugs (no blind retry or sleep); concurrency/timer tests 20x isolated + 3 parallel suites; no tiered/
  `continue-on-error`/unauthorized self-hosted CI.
- **Security:** never commit or print secrets, tokens, canaries, PII or machine paths in code/docs/fixtures/tests/
  logs/DTO/errors/argv/env/body/PR; keys/token files 0600 (owner/nlink/nofollow); declare `local-trusted` vs
  `sandbox`; no silent fallback (missing required capability refuses at admission); no `unsafe`, new deps,
  schema/migration changes, global config, third-party plugins or proxies without PM `ok`; pins + lockfile +
  licenses.
- **Waiver:** a PM/SHA waiver applies only to pending/queued hosted macOS jobs (never to failed steps); Ubuntu CI
  must be green on the exact head; after squash, green `main` CI is verified before the next merge.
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
- Project docs: [README.md](README.md), [AGENTS.md](AGENTS.md), [docs/STANDARDS.md](docs/STANDARDS.md),
  [docs/OPERATIONS.md](docs/OPERATIONS.md), [docs/R2.1.1.md](docs/R2.1.1.md),
  [docs/R2.1.2.md](docs/R2.1.2.md), [docs/R2.1.3.md](docs/R2.1.3.md), [docs/runtime-1.md](docs/runtime-1.md),
  [docs/R3.1.0.md](docs/R3.1.0.md), [spec/runtime-1/](spec/runtime-1/README.md); `docs/CONTRACT.md`/`docs/ARCHITECTURE.md`/ADRs/
  `docs/TESTING.md`/`docs/SECURITY.md` when present.
- Public repo: no secrets, machine paths, private logbook content, or extension/module names; do not import the
  archived TypeScript implementation as active code.
