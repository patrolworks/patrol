# AGENTS.md — patrol (Rust rewrite)

- Read the active cycle docs in `patrolworks/patrol-logbook` (`main`): README, docs/PREMISSA, docs/DECISOES,
  docs/ARQUITETURA, docs/ROADMAP, docs/FASES, docs/PADROES, HANDOFF, and the card in `docs/cards/<R#.#>.md`.
- One card = one PR = one reviewer; worktree isolated; base main; CI green on macOS + Linux (`cargo fmt --check`,
  `clippy -D warnings`, `cargo test`, gitleaks, machine-paths) before/after squash pinado; no merge/tag/push main without PM.
- Kernel is pure/synchronous (`no_std` + alloc or forbidden-list clippy negative test; no I/O deps); transactions never
  cross `await`; tokio only at edges; SQLite is owned by a single daemon/writer thread.
- No secrets, machine paths, or extension/module names in this public repo. Do not import or copy the old TypeScript
  implementation as active code; archived behavior/fixtures are reference/golden only (archive/ts-pre-rust).
- Feedback de processo/personas no relatório final do PR (v2.12).
