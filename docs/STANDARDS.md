# Standards — common project rules (English, v1 — 2026-12-18)

Normative rules shared by all Patrolworks project repositories. Project-specific details live in each repo's
`docs/` (`CONTRACT.md`, `ARCHITECTURE.md`, `OPERATIONS.md`, `ADAPTERS.md`, `PATROL-EVENTS.md`, `R2.1.*`,
`docs/runtime-1.md` + `spec/runtime-1/`). Process/logbook docs are separate and remain pt-BR.

## 1. Scope and architecture

- **Language/platform:** Rust backend; local-first and loopback-only by default; macOS + Linux. No desktop/mobile/
  PTY/Tauri/Leptos. The archived TypeScript implementation is reference/golden only and must not be imported as
  active code.
- **Boundaries:** each project owns its database/state; extensions never read another project's DB; contracts are
  versioned ports (`runtime/1`, `context/1`, `trace/1`). A missing required capability refuses at admission; an
  optional extension failure degrades observably; never fall back silently (e.g. OpenShell → local/herdr).
- **Invariants:** single writer / short transactions / effect ordering / redaction before leaving / closed errors
  are specified in the repo's contract docs and must be tested; no schema or contract change without PM `ok` and an
  updated contract.

## 2. Repository layout and directories

- **Root:** only `README.md`, `AGENTS.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, build/lint/tooling
  config (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.github/`, `.gitleaks.toml`, `.gitignore`, formatter/
  linter config). No ad-hoc docs or scripts in root.
- **Code:** `src/` (single crate) or `crates/<crate>/src/`; keep module boundaries from `docs/ARCHITECTURE.md`;
  no extension DB access; no unsafe without explicit PM/card approval.
- **Tests/fixtures:** integration tests in `tests/`; synthetic fixtures in `tests/fixtures/`; no real payloads,
  secrets, PII or machine paths; fixtures are deterministic and small.
- **Scripts/CI:** reproducible checks in `scripts/` (and `scripts/ci/`); CI invokes repo scripts; local runs use the
  same commands; no network/paid calls in tests/CI.
- **Docs:** official docs in `docs/`; required set when applicable: `CONTRACT.md`, `ARCHITECTURE.md`,
  `OPERATIONS.md`, `ADAPTERS.md`, `PATROL-EVENTS.md`, `ADRs/NNNN-title.md`; project-specific specs under
  `docs/`/`spec/`. Root docs limited to `README.md`, `AGENTS.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md`,
  `CHANGELOG.md`.
- **Forbidden in product repos:** `target/`, `node_modules/`, build outputs (unless a committed dist is explicitly
  approved with manifest/hash), archives/legacy copies, private logbook files, secrets, machine paths, logs.
- **Naming:** lowercase kebab-case for docs/scripts paths, snake_case for Rust modules/files, `tests/<area>.rs` /
  descriptive test files, `docs/ADRs/NNNN-title.md`; relative links only.

## 3. Documentation standard

- **Language:** official project docs are **English** (README, docs/, contracts/specs, help/error texts, field/JSON
  names, fixtures docs). Process logbook/docs remain pt-BR.
- **Source of truth:** official docs live in the project repo; do not duplicate them in the logbook or between
  projects. Cross-project docs pin copies with checksum/manifest and a drift test; never hand-edit pinned copies.
- **Docs-as-code:** update docs in the same PR whenever behavior, CLI flags, endpoints, schemas, errors, limits or
  contracts change; stale/contradictory docs are a review blocker.
- **Structure:** every official doc starts with a short purpose/scope and states normative rules as MUST/SHOULD or
  checklists; no narrative-only docs without standards/acceptance criteria. Required content:
  - `README.md`: overview, requirements, quickstart, commands verified, layout, links to docs.
  - `docs/CONTRACT.md`: normative interfaces, formats, envelopes, errors, limits, idempotency/compatibility.
  - `docs/OPERATIONS.md`: build/test/run, config/permissions, backup/restore/recovery, troubleshooting with verified
    commands.
  - `docs/ARCHITECTURE.md` / `docs/ADRs/NNNN-title.md`: boundaries/data flow/invariants; ADR has Context, Decision,
    Alternatives, Consequences.
  - `docs/TESTING.md` / `docs/SECURITY.md` (when present): repo-specific gates/threat model supplementing this file.
- **Quality checks:** relative links resolve; commands/examples are executed/verified; no secrets/PII/machine paths;
  no duplicated facts (link instead), no legacy/stale statements; version/compatibility and deprecation noted;
  update indexes/briefs when adding/removing official docs.
- **Review:** doc changes are reviewed like code (1 reviewer/card); doc drift, dead links, unverified commands or
  missing normative rules block.

## 4. Testing and CI

- **Deterministic:** synthetic fixtures and fixed clocks/IDs when needed; no real network/paid model calls/real
  credentials/random or wall-clock flakiness; tests must pass without external services.
- **Layers:** unit + integration/conformance + negative/error/limit tests + mutation proofs for invariants (each
  critical guard/refusal has a negative test that fails when the guard is removed); blind/security canaries where
  applicable.
- **Gates:** run repo equivalents of `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
  `cargo test --workspace --locked`, `cargo build --locked`, `cargo doc --no-deps`, release/`--version`, repo
  scripts/CI (hygiene, machine paths, gitleaks, deps/licenses, fixtures/manifests). CI `ubuntu-latest` must be green
  on the reviewed SHA; run the matching local macOS gate; hosted macOS waiver only with PM/SHA recorded.
- **Flaky policy:** flakes are bugs/cards, never masked by blind retries or sleeps; concurrency/timer tests run 20x
  isolated + 3 full parallel suites; tests must not weaken assertions to pass.
- **Change safety:** test changes accompany behavior changes; new dependencies/features/schema/CI workflow changes
  require PM `ok`; no `continue-on-error`/tiered skips without approval.

## 5. Security, secrets and dependencies

- **Secrets/PII:** never commit or expose secrets, tokens, cookies, keys, canaries, prompts, raw payloads, PII or
  machine paths in code, docs, fixtures, tests, logs, errors, DTOs, argv, env, screens or PR/commit bodies.
- **Files:** key/token files 0600, owner/nlink/nofollow validated, never logged/echoed; 0700 state dirs; redact
  before hashing/persisting/sending; closed error codes without value echo.
- **Trust boundary:** declare `local-trusted` vs `sandbox`; same UID is not a sandbox; local-trusted limits
  documented and tested; missing required capability refuses, no fallback; no proxy/token-injection/global config.
- **Dependencies:** exact pins + committed lockfile; licenses/THIRD_PARTY_NOTICES; no network/lifecycle scripts in
  build/tests; no new deps/`unsafe`/schema changes/global config/third-party plugins/proxies without PM `ok`.
- **Hygiene:** gitleaks (dir + git history) and machine-path scan clean; synthetic canaries generated at runtime;
  no credentials/keys in CI; paid calls only with explicit PM gate/preflight/teto.

## 6. Workflow and PR evidence

- One card = one PR = one independent reviewer = one isolated worktree; branch never `main`; base `main`; do not
  merge/tag/push `main` from dev. Risk work requires an approved approach gate before coding.
- Reviewer inspects exact head SHA, base/main health, CI Ubuntu on head, local macOS gate/waiver, scope/diff, frozen
  paths, security/hygiene, tests/mutations/negatives; verdict on exact SHA; changes invalidate verdict.
- PR/body evidence: head SHA, base SHA, scope summary, test/mutation/probe table, gates/CI links, limitations,
  worktree clean, feedback v2.12 (1–3 bullets); lead squash-pins the approved SHA.
- Stop and escalate on conflicts or when a requirement needs schema/dependency/feature/paid/global/secret approval.
