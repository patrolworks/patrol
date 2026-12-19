# Architecture — functional core and imperative shell (R2.7.1)

This document defines the normative boundaries of `patrol-engine` and the server shell after
R2.7.1. It applies to all new code and is enforced by
`crates/patrol-engine/tests/repo_policy.rs` in the normal workspace test run (CI Ubuntu and local
macOS); no workflow change is required.

## 1. Dependency direction (MUST)

- **`patrol-engine` allowlist:** `patrol-kernel`, `patrol-contracts`, `hmac = "=0.12.1"` and
  `sha2 = "=0.10.9"` are the only direct dependencies in normal dependencies. Dev/build/target
  dependencies, dependency aliases (`package =`), optional dependencies, workspace inheritance and
  `[features]` tables are forbidden in the engine manifest.
- **Forbidden directions:** `patrol-engine` MUST NOT depend on or import `patrol-server`,
  `patrol-cli`, `patrol-store` or `patrol-auth`; `patrol-store` and `patrol-auth` MUST NOT depend on
  `patrol-engine`, `patrol-server` or `patrol-cli`. The workspace dependency graph (manifests and
  `Cargo.lock`) MUST stay acyclic.
- **Required direction:** `patrol-server` MUST depend on `patrol-engine` in normal dependencies and
  composes the engine decisions with store/auth/HTTP/witness adapters. `patrol-cli` stays a thin
  edge over server/store/auth.
- **Engine source purity:** production engine source under `crates/patrol-engine/src` MUST NOT
  import `std::fs`, `std::net`, `std::process`, `std::time`, `std::env`, `std::thread`, `std::os`,
  `std::io`, `tokio`, `rusqlite`, `hyper`, `serde`, `getrandom`, `patrol_store`, `patrol_server`,
  `patrol_cli`, `patrol_auth` or any network/async runtime; `unsafe` is forbidden. Pure data
  structures (`std::collections`, `std::fmt`, `std::error`, `std::str`, `std::sync::Mutex` for
  in-memory test/event fixtures) are allowed. Comments and string literals do not count as imports.
- **No external code inclusion:** `#[path = ...]` attributes (including `cfg_attr(..., path = ...)`)
  are forbidden anywhere in `patrol-engine`. The identifiers `include`, `include_str` and
  `include_bytes` are forbidden in **any** position outside comments/strings (including `use ... as`
  aliases, attributes, macro wrappers and non-macro uses). The only exception is a direct
  `include_str!`/`include_bytes!` invocation with any Rust call delimiter (`()`, `[]`, `{}`) and a
  literal path resolving under `crates/patrol-engine/src/`, `crates/patrol-engine/catalog/` or the
  frozen `conformance/kernel/fixtures/` (existing R2.1.1 catalog data); paths escaping those roots,
  non-literal arguments, aliases and any `include!`/`#[path]` fail the policy. The source scan covers
  every `.rs` file under `crates/patrol-engine/src` recursively.

## 2. Functional core / imperative shell (MUST)

- **Shell owns durability:** `patrol-server` (composition) exclusively owns `Store::write` /
  `WriteTxn`, `patrol.lock`, the single `effect_gate -> Store::write` lock order, short
  transactions, filesystem witness/evidence publication (`patrol-server::witness`) and external I/O.
  `patrol-store` remains the typed SQLite adapter; `patrol-auth` authenticates/revalidates
  credentials in the same `WriteTxn`.
- **No mirror ports:** the engine MUST NOT define a `StorePort` mirror of `WriteTxn`,
  `EvidencePort`, `Connection`, `WriteTxn` or `effect_gate` inside the engine. Evidence/witness
  adapters are reachable only from the shell and never inside a transaction closure.
- **Pure decisions inside the same transaction:** `patrol-engine::decisions::{spec,effect,recovery}`
  expose synchronous functions over closed DTOs. The shell calls them inside the same `WriteTxn`
  closure after credential/actor revalidation and replay checks and before/alongside CAS, mutation,
  audit and `card_events` insertion. Never read -> decide -> independent writes.
- **Injected values:** time (`now_ms`) and deadlines are explicit parameters supplied by the shell
  through a `Clock` adapter; the engine never reads the system clock. Runtime calls/results never
  occur inside `WriteTxn`.
- **Post-commit events:** `EventSink` receives only committed minimal card-change DTOs; the shell
  emits after `Store::write` returns. No event is emitted from inside an uncommitted transaction and
  no per-candidate blind event is produced.

## 3. Ports (R2.7.1 minimum)

- **`patrol_engine::clock::{Clock, FixedClock, add_ms}`:** injected milliseconds clock and checked
  deadline arithmetic. `patrol-server::ports::SystemClock` is the wall-clock adapter used by the
  shell worker/startup; engine tests use `FixedClock`.
- **`patrol_engine::events::{EngineCardEvent, EventSink}`:** post-commit notification boundary;
  `patrol-server::events::EventHub` implements `EventSink` through the server adapter.
- **`patrol_engine::runtime::{RuntimePort, RuntimeTicket, RuntimeReceipt, ...}`:** synchronous,
  poll-based port with explicit deadlines, typed tickets/receipts, backend identity, stop and
  reconcile. **Stability: unstable until the R3.1 `runtime/1` contract.** It performs no I/O and has
  no async runtime in the core; `patrol-server::ports::FakeRuntimePort` is the deterministic
  in-memory adapter reusing the existing fake plan/outcome. Real runtime adapters are R3.1 only.

## 4. Pure decision modules

- **Spec (`decisions::spec`):** card-update event visibility/kind classification (including blind
  internal `spec.score`/`admin.quota` no-event policy), CAS input/format/blind/version rules
  (`decide_spec_cas`), stop reveal decision (`decide_stop_reveal`), deterministic fake plan outcome
  selection (`decide_spec_execution_outcome`) and fake result terminal classification
  (`decide_fake_result`).
- **Effect (`decisions::effect`):** pure fake-witness field validation/checksum/result digest
  (`validate_fake_witness`), witness observation classification distinguishing `Absent`, `Valid`,
  `Forged` and `IoError`, and strict effect recovery observation/decision classification
  (`classify_strict_recovery`) preserving R2.1.3 NeverOpened/window/absence/forgery/I/O behavior.
- **Recovery (`decisions::recovery`):** pending/claimed strict recovery decisions and reasons
  (`decide_pending_strict_recovery`, `decide_claimed_strict_recovery`) and legacy fake
  execution/witness recovery decisions (`decide_legacy_recovery`), including close/requeue/uncertain
  branches.

## 5. Real production path exercised in R2.7.1

- Spec/Fake HTTP paths call `classify_card_update_event` inside `card_update_spec` and
  `decide_spec_cas`/`decide_stop_reveal` inside `verify_cas`/`stop_spec_txn` while
  `AuthService::execute_operation` holds the `WriteTxn` with credential/actor revalidation and
  replay-before-CAS; the shell maps decisions through `patrol-server::ports` and appends audit,
  card mutation and `card_events` in that same transaction.
- The legacy fake worker/recovery path calls `decide_fake_result` inside `settle_record_txn` and
  `decide_legacy_recovery` inside the recovery `WriteTxn`; strict recovery calls
  `classify_strict_recovery` + `decide_pending_strict_recovery`/`decide_claimed_strict_recovery`
  over store observations, with witness classification/validation pure in the engine and file I/O
  in the server witness adapter.
- `EngineCore::with_event_sink` (and `with_events`) emits only after the durable commit; a custom
  observing sink test proves a separate reader sees the committed card version/state at emit time.

## 6. Verification and limits

- `cargo test --workspace --locked` runs `crates/patrol-engine/tests/repo_policy.rs`, which parses
  `Cargo.toml`/`Cargo.lock` offline, scans engine production imports, proves required/prohibited
  edges and runs synthetic negative mutants for normal/dev/build/target/alias/features/imports.
- R2.7.2 (migrating the remaining worker/witness/recovery orchestration incrementally) is **not** a
  prerequisite for R3.1 and is decided in the R3.1 approach with a call/ownership map. R2.7.1 does
  not move the full orchestration, change behavior, schema, dependencies, frozen files, `.github`, or
  add network/paid/real harness effects.
