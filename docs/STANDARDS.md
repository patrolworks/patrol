# Standards — common project rules (English, v1.1 — 2026-12-18)

Normative rules shared by all Patrolworks project repositories. Project-specific docs live in each repo's `docs/`
and are linked from its [AGENTS.md](../AGENTS.md); see [README.md](../README.md), [STANDARDS.md](STANDARDS.md) and
[OPERATIONS.md](OPERATIONS.md) here. Process/logbook docs are separate and remain pt-BR.

## 1. Scope and architecture

- **Language/platform:** Rust backend; local-first and loopback-only by default; macOS + Linux. No desktop/mobile/
  PTY/Tauri/Leptos. The archived TypeScript implementation is reference/golden only and must not be imported as
  active code.
- **Boundaries:** each project owns its database/state; extensions never read another project's DB; contracts are
  versioned ports (`runtime/1`, `context/1`, `trace/1`). A missing required capability refuses at admission; an
  optional extension failure degrades observably; never fall back silently (e.g. OpenShell → local/herdr).
- **Invariants:** single writer / short transactions / effect ordering / redaction before leaving / closed errors
  are specified in the repo's contract docs and must be tested; no schema or contract change without PM `ok` and an
  updated contract. When `docs/ARCHITECTURE.md` exists, follow its module boundaries; otherwise follow the existing
  README/code layout and record a new ADR when a boundary changes.

## 2. Repository layout and directories

- **Root (versioned allowed files):** `README.md`, `AGENTS.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md`,
  `CHANGELOG.md`, `.gitattributes`, `.gitignore`, `.gitleaks.toml`, build/lint/tooling config (`Cargo.toml`,
  `Cargo.lock`, `rust-toolchain.toml`), `.github/`. No ad-hoc docs or scripts in root.
- **Code/specs:** `src/` (single crate) or `crates/<crate>/src/`; approved specs/contracts under `spec/` or `docs/`
  (e.g. `spec/runtime-1/`, the frozen `runtime/1` conformance corpus); frozen legacy assets under `conformance/`
  where present (do not move/rename frozen paths). Existing directories/files with approved names (e.g.
  `conformance/`, `.gitattributes`, `crates/<crate>/tests/`) are exceptions to any default naming rule.
- **Tests:** integration tests in `tests/` or `crates/<crate>/tests/`; synthetic fixtures in `tests/fixtures/`; no
  real payloads, secrets, PII or machine paths; fixtures are deterministic and small.
- **Scripts/CI:** reproducible checks in `scripts/` (and `scripts/ci/`); CI invokes repo scripts; local runs use the
  same commands; no external network/live services in tests (loopback `127.0.0.1`/`::1` allowed where required);
  CI may acquire pinned/verified toolchains/deps/tools with pins/checksums.
- **Docs:** official docs in `docs/`; required set when applicable: `CONTRACT.md`, `ARCHITECTURE.md`,
  `OPERATIONS.md`, `ADAPTERS.md`, `PATROL-EVENTS.md`, `TESTING.md`, `SECURITY.md`, `ADRs/NNNN-title.md` (only the
  ones present at this head are links from AGENTS; the others are created by their cards). Root docs limited to
  `README.md`, `AGENTS.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`.
- **Forbidden versioning in product repos:** `target/`, `node_modules/`, local build outputs, logs, archives/legacy
  copies, private logbook files, secrets, machine paths. Gates generate local `target/`; committed `dist/` only when
  explicitly approved with manifest/hash.
- **Naming:** standard root/docs names are uppercase (`README.md`, `AGENTS.md`, `LICENSE`, `CHANGELOG.md`,
  `THIRD_PARTY_NOTICES.md`, `STANDARDS.md`, `CONTRACT.md`, `ARCHITECTURE.md`, `OPERATIONS.md`, `ADAPTERS.md`,
  `PATROL-EVENTS.md`, `TESTING.md`, `SECURITY.md`); existing contract docs may use project IDs like `R2.1.1.md`
  (do not rename existing/frozen docs); new ad-hoc docs/scripts use lowercase kebab-case; ADRs `NNNN-title.md`
  (uppercase `ADRs/` directory only when adopted); Rust modules/files snake_case; relative links only.

## 3. Documentation standard

- **Language:** new and updated official project docs are **English** (README, docs/, contracts/specs, help/error
  texts, field/JSON names, fixtures docs). Translation of existing legacy PT docs is tracked separately in the
  project docs card (e.g. Patrol R2.8 `#74`) and is not required by unrelated PRs. Process logbook docs remain
  pt-BR.
- **Source of truth:** official docs live in the project repo; do not duplicate them in the logbook or between
  projects. Cross-project docs pin copies with checksum/manifest and a drift test; never hand-edit pinned copies.
- **Docs-as-code:** update docs in the same PR whenever behavior, CLI flags, endpoints, schemas, errors, limits or
  contracts change; stale/contradictory docs are a review blocker.
- **Structure:** every official doc starts with a short purpose/scope and states normative rules as MUST/SHOULD or
  checklists; no narrative-only docs without standards/acceptance criteria. Required content when the doc exists:
  - [README.md](../README.md): overview, requirements, quickstart, verified commands, layout, links to docs.
  - `docs/CONTRACT.md`: normative interfaces, formats, envelopes, errors, limits, idempotency/compatibility.
  - [docs/OPERATIONS.md](OPERATIONS.md): build/test/run, config/permissions, backup/restore/recovery,
    troubleshooting with verified commands.
  - `docs/ARCHITECTURE.md` / `docs/ADRs/NNNN-title.md`: boundaries/data flow/invariants; ADR has Context, Decision,
    Alternatives, Consequences.
  - `docs/TESTING.md` / `docs/SECURITY.md` (when present): repo-specific gates/threat model supplementing this file.
- **Quality checks:** relative links resolve (use Markdown links for existing files; mark future/conditional files
  in backticks with "when present"); commands/examples are executed/verified; no secrets/PII/machine paths; no
  duplicated facts (link instead), no legacy/stale statements; version/compatibility and deprecation noted; update
  indexes/briefs when adding/removing official docs.
- **Review:** doc changes are reviewed like code (1 reviewer/card); doc drift, dead links, unverified commands or
  missing normative rules block.

## 4. Testing and CI

- **Deterministic:** synthetic fixtures and fixed clocks/IDs when needed; no external network/live services, paid
  model calls or real credentials in tests; loopback (`127.0.0.1`/`::1`) is allowed where required (e.g. HTTP/SSE
  tests); offline behavior required where applicable; tests pass without external services.
- **Layers:** unit + integration/conformance + negative/error/limit tests + mutation proofs for invariants (each
  critical guard/refusal has a negative test that fails when the guard is removed); blind/security canaries where
  applicable.
- **Exact CI vs local gate:** CI workflow is authoritative; e.g. it runs `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, and repo scripts/ci
  (hygiene, machine-paths, gitleaks, deps/licenses, fixtures/manifests). Local supplementary gate may also run
  `cargo build --locked`, `cargo doc --no-deps`, release/`--version`; do not claim `--all-features` unless the repo
  CI/scripts use it. CI `ubuntu-latest` must be green on the reviewed head; local matching macOS gate required;
  hosted macOS waiver only with PM/SHA recorded.
- **Waiver/failed steps:** a PM/SHA waiver applies only to pending/queued hosted macOS jobs, never to a failed step;
  Ubuntu CI must be green on the exact head; after squash, wait/verify green CI on the new `main` SHA before the
  next merge; never merge with red/cancelled main CI.
- **Flaky policy:** flakes are bugs/cards, never masked by blind retries or sleeps; concurrency/timer tests run 20x
  isolated + 3 full parallel suites; tests must not weaken assertions to pass.
- **Change safety:** test changes accompany behavior changes; new dependencies/features/schema/CI workflow changes
  require PM `ok`; no tiered/`continue-on-error`/unauthorized self-hosted CI; pinned/verified toolchain/deps/tool
  acquisition in CI is allowed with pins/checksums, offline where applicable.

## 5. Security, secrets and dependencies

- **Secrets/PII:** never commit or expose secrets, tokens, cookies, keys, canaries, prompts, raw payloads, PII or
  machine paths in code, docs, fixtures, tests, logs, errors, DTOs, argv, env, screens or PR/commit bodies.
- **Files:** key/token files 0600, owner/nlink/nofollow validated, never logged/echoed; 0700 state dirs; redact
  before hashing/persisting/sending; closed error codes without value echo.
- **Trust boundary:** declare `local-trusted` vs `sandbox`; same UID is not a sandbox; local-trusted limits
  documented and tested; missing required capability refuses, no fallback; no proxy/token-injection/global config.
- **Dependencies:** exact pins + committed lockfile; licenses/THIRD_PARTY_NOTICES; no network at build/test runtime
  (except loopback tests) and no network/lifecycle scripts in dependencies; no new deps/`unsafe`/schema
  changes/global config/third-party plugins/proxies without PM `ok`.
- **Hygiene:** gitleaks (dir + git history) and machine-path scan clean; synthetic canaries generated at runtime;
  no credentials/keys in CI; paid calls only with explicit PM gate/preflight/teto.
- **Forbidden-name exception (R6.3.2, lead/PM decision):** `scripts/ci/check-machine-paths.sh` removes only the
  exact, case-sensitive wire tokens of the receiver `patrol.v1` profile contract before scanning for extension
  names: the attribute keys `profile`, `visibility`, `card_ref`, `stage`, `run_id`, `project`, `repository`, `issue`,
  `pr`, `step`, `token.type` under the receiver prefix, and the capabilities schema `capabilities/1`. Any other use
  of an extension name (bare name, other suffix or case, same line with a bare name) remains forbidden in this public
  repo; `scripts/ci/check-machine-paths-selftest.sh` proves both sides.

## 6. Workflow and PR evidence

- One card = one PR = one independent reviewer = one isolated DEV worktree; reviewer works in a separate read-only
  clone/worktree; branch never `main`; base `main`; do not merge/tag/push `main` from dev. Risk work requires an
  approved approach gate before coding.
- Reviewer inspects exact head SHA, base/main health, CI Ubuntu on head, local macOS gate/waiver (pending/queued
  only; never failed), scope/diff, frozen paths intact, security/hygiene, tests/mutations/negatives; verdict on
  exact SHA; any new commit invalidates the verdict.
- PR/body evidence: head SHA, base SHA, scope summary, test/mutation/probe table, gates/CI links, limitations,
  clean worktree, feedback v2.12 (1–3 bullets); lead squash-pins with `--match-head-commit <SHA>` to the approved
  SHA and verifies CI green on the new `main` SHA before the next merge.
- Stop and escalate on conflicts or when a requirement needs schema/dependency/feature/paid/global/secret approval.
