# patrol

Greenfield Rust rewrite of the Patrol core (orchestration lives here; `omnipatrol` will be only the OpenShell
`runtime/1` provider; `contextpatrol`/`tracepatrol` remain separate extensions). Planning, decisions, waves and cards:
`patrolworks/patrol-logbook` (new Rust `main`, Project #1 “Patrol”). Old TypeScript implementation is archived/frozen in
branch `archive/ts-pre-rust` (and PR/branch `feat/r2.4a1-store-problems`); do not use it as active code.

- Backend: Rust (Cargo workspace; pure synchronous kernel/store; tokio only at I/O edges; SQLite `rusqlite` bundled WAL
  single-writer; single daemon owns the database; multi-operator auth from R1).
- Front: SPA React/TypeScript/Vite served in loopback (hybrid build; no desktop/mobile/Tauri/Leptos).
- Platforms: macOS + Linux. No secrets, machine paths, or extension/module names in this public repo.
