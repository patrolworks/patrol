# patrol

Greenfield Rust implementation of the Patrol core. Planning, decisions, waves and cards live in the private
`patrolworks/patrol-logbook` repository; the historical TypeScript implementation is frozen in git history and is not
active code.

## Workspace

Cargo workspace (resolver 2, Rust toolchain pinned to 1.95.0 in `rust-toolchain.toml`):

| Crate | Path | Role in this foundation |
| --- | --- | --- |
| `patrol-contracts` | `crates/patrol-contracts` | Wire validation, JSON/YAML→kernel conversions, canonical JSON/SHA-256, JSONL codec and golden conformance harness (`conformance/`) |
| `patrol-kernel` | `crates/patrol-kernel` | Pure `#![no_std]` + `extern crate alloc` kernel: ordered `Value`, rubric/scoring, gates, selection and problems with no I/O dependencies |
| `patrol-store` | `crates/patrol-store` | Storage skeleton (SQLite backend arrives in its own card) |
| `patrol-auth` | `crates/patrol-auth` | Authentication core: authorization policy, Argon2id passwords, sessions/CSRF, PAT, throttle and admin key proof |
| `patrol-engine` | `crates/patrol-engine` | Orchestration skeleton; config/plugin modules stay internal until a second consumer |
| `patrol-server` | `crates/patrol-server` | Loopback HTTP/1.1 daemon lib/bin: auth wire, cards add/show/board, limits/timeouts, graceful shutdown |
| `patrol-cli` | `crates/patrol-cli` | `patrol` binary: offline bootstrap/init/recover/PAT/doctor and online login/add/show/board over loopback HTTP |

This foundation card intentionally implements no domain logic, database, auth, daemon HTTP API, SPA, or extension
crates. Dependency and implementation growth belongs to later cards.

## Commands

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
cargo check -p patrol-kernel --target thumbv7em-none-eabi --locked
cargo run --locked -p patrol-cli -- --version
bash scripts/ci/check-kernel-purity.sh
bash scripts/ci/check-machine-paths.sh
```

`Cargo.lock` is versioned. GitHub Actions uses public actions and crates only; it makes no paid model calls.

## Conformance corpus

`conformance/` contains the neutral core golden corpus extracted from the frozen TypeScript reference before the
port: contract schemas/fixtures, kernel decision vectors, canonical JSON/SHA-256 digest vectors and JSONL event/parse
vectors, with per-file hashes, provenance and proof results recorded in `conformance/manifest.json`. The Rust harness
in `crates/patrol-contracts/tests/conformance.rs` verifies manifest coverage, hashes, provenance, category coverage,
JSONL framing and canonical digests offline as part of `cargo test --workspace --locked`. See
`conformance/README.md` for layout and the reproducible reference proof command.

## Contracts, canonical JSON and YAML notes

- JS helpers (`js_trim`, `js_utf16_cmp`, `js_number_string`, `is_js_whitespace`) live in the kernel and are reused by
  `patrol-contracts` (no duplicate copies).
- Canonical JSON number formatting follows JS. In extremely rare exact decimal ties at or above `1e14` (for example
  `1879031663156945.2` in JS vs `.3` in Rust; 8 of 59,988 sampled numbers) the last digit can differ from a JS engine;
  none occur in rubric `threshold` (0..=100) or `tie_margin` (0..=20), so rubric digests are unaffected.
- YAML `1e400` is kept as text (non-finite forms are not converted to numbers). The YAML decoder is intentionally
  fail-closed on duplicate keys, aliases, tags, deep nesting (>128), multiple documents and ambiguous numeric scalars
  (`0x1F`, `0o17`, `010`, `00`, `.inf`, `.nan`, overflowing integers). A small fraction of corrupted YAML texts that
  Bun rejects can still parse here (57 of 40,000 mutations in review); whenever both accept a rubric, the canonical
  digest matches.
- `requirement_ids` scans each line start like the reference global regex; pathological input with
  tens of thousands of empty lines is quadratic (50,000 newlines ~0.33 s in release and ~2.6 s in the
  reference JS). `max_size` is an independent gate, so callers should bound candidate text size.

## CI

`.github/workflows/ci.yml` runs the same format, clippy (`-D warnings`), test, build, kernel purity/no_std target check,
machine-path and gitleaks checks on `ubuntu-latest` and `macos-latest`. The toolchain is pinned to Rust 1.95.0. Gitleaks
is installed as a pinned, checksum-verified CLI, runs a synthetic self-test, scans the checked-out repository tree and
scans the PR commits with `gitleaks git` (`fetch-depth: 0`). The CLI version is smoke-tested in CI as well.

## Kernel purity

`patrol-kernel` carries `#![no_std]`, `extern crate alloc;`, and `#![forbid(unsafe_code)]`; its `Cargo.toml` has no
dependencies. Its source may use `core` and `alloc` only and must not reference `std`, file/network/process/clock I/O,
or `unsafe`. `scripts/ci/check-kernel-purity.sh` enforces this locally and in CI (including `cargo tree` dependency verification),
the kernel also compiles for the `thumbv7em-none-eabi` no-std target, and the Rust integration tests exercise the pure
function and source/manifest invariants. Kernel logic is synchronous and pure; I/O stays at explicit edges in other
crates.

## Public repository rules

- Never commit secrets, tokens, credentials, or machine-specific paths (home or temporary directories) in code, docs,
  tests, CI or commits. `scripts/ci/check-machine-paths.sh` rejects them in file contents and file names locally and in
  CI, along with forbidden extension/module names that do not belong in this public core repository; gitleaks scans
  both the tree and the PR commit range.
- This public core repository stays independent of optional extensions; extensions live in separate repositories and
  must not be named or linked here as crates.
- Do not import or copy the old TypeScript implementation as active code; archived behavior and fixtures are reference
  or golden inputs only.
- Supported platforms are macOS and Linux.

### Store typed API notes

`ReadView` methods each run their own short read transaction; they are not a multi-call snapshot
across separate method calls. Session/token creation requires strictly future expiry deadlines
when a deadline is supplied; updating `last_seen_at`/`last_used_at` belongs to the R1.5 auth
handlers. `reconcile_outbox` only writes an audit row when it actually changes expired claims.

Auth helper commits: `create_first_admin` succeeds only while there are zero users;
`set_user_password`, `set_user_role` and `disable_user` revoke active sessions/tokens in the same
transaction and refuse removing/disabling the last active admin with `StoreError::Denied`;
`rehash_password_hash` is conditional on the exact previous PHC and user activity and updates only
the hash (it does not revoke sessions/tokens). `touch_session`/`touch_token` update timestamps at
most once per `TOUCH_INTERVAL_MS`, only forward in time, and are intentionally not audited.
`WriteTxn` exposes typed auth reads for same-transaction revalidation without raw SQL/Connection.

### Auth core notes

`patrol-auth` depends on `patrol-store`, keeps `#![forbid(unsafe_code)]` and uses pinned Argon2id/SHA-256/hex/
CSPRNG/subtle/zeroize crates. `authorize(&Principal, Action, repo)` is pure and exhaustive; web operators need a
per-session CSRF token derived from the canonical Host and raw session token; `AdminProof` is only issued by the
server-side verifier that checks the ephemeral `admin.key` (32 CSPRNG bytes, 0600 in the state directory) and an
active admin PAT. Web cookies are host-only `patrol_session_<port>` with absolute 12h/idle 60min expiry; PATs are
`patrol_pat_` plus 64 lowercase hex with mandatory expiry (default and maximum 90 days). Login and own-password
throttling is in-memory and bounded with pre-Argon2 reservations (5 failures/15min per account, 60/min global, at most
2 concurrent Argon2id hashes); own-password verification uses a separate throttle key from login. Login writes
credentials only after revalidating the verified PHC in the writer transaction, rereads and verifies once on
divergence, and denied actions are audited in a separate commit with origin derived from the credential kind.
Known R1.6 contract debt: `StoreError::ReaderLimit` from concurrent readers propagates as `AuthError::Store` (503);
the HTTP layer must retry/translate it.

### Offline CLI and local-trusted doctor

`patrol` keeps `--version`/`--help` and adds offline local-trusted commands:

- `patrol bootstrap --state-dir <DIR> --username <NAME> [--id <ID>]` — creates the first admin
  atomically through `create_first_admin` under `patrol.lock`, only when the database has zero users,
  with Argon2id default parameters and a system audit row in the same transaction. The password is
  prompted twice on a TTY with echo disabled (`rpassword =7.5.5`); it is never accepted from argv or
  environment variables.
- `patrol recover --state-dir <DIR> --username <NAME>` — offline active-admin recovery while the
  daemon is stopped (`patrol.lock` held returns `Locked`); resets the password and revokes all
  sessions/PATs in the same transaction, audited as `system`/`recover_admin`. Anyone who has this OS
  account/UID or the state files can recover an admin — local-trusted is not a sandbox.
- `patrol token create --state-dir <DIR> --user-id <ID> --label <LABEL> --token-file <PATH>` —
  issues a 90-day PAT offline, writes it via a 0600 temporary file plus atomic rename to the explicit
  path (no home-directory default; refuses loose modes, symlinks, hardlinks; rejects reserved final
  basenames and, inside the state directory, reserved internal components and non-ASCII/control
  names; reserved names include `patrol.db`, `patrol.db-journal`, `patrol.db-wal`, `patrol.db-shm`,
  `patrol.lock`, `admin.key`, `blind.key`, `backups`; an existing destination is only replaced when
  its whole content is one valid PAT line), prints the raw token once, and never logs/stores it in
  audit. `token list` prints one structured metadata line
  per token (`token-id=... | user-id=... | label=... | expires-at=... | status=...`) with control
  characters/line separators visibly escaped and no raw tabs/control bytes (never raw token/hash);
  `token revoke --token-id <ID>` and `token revoke-all --user-id <ID>` revoke offline.
  Except for `bootstrap`, offline commands require an existing 0700 state directory with a valid
  `patrol.db`/`patrol.lock` and never create missing state directories, databases, locks or files.
- `patrol doctor --state-dir <DIR> [--token-file <PATH>]` — prints the local-trusted runtime text
  (`runtime: local-trusted`, `same-uid`, `sandbox`, `readable-by-local-agent: database, token files,
  admin.key, blind.key`), warns that loopback HTTP is not TLS, cookies are visible to other local
  ports/services and loopback is not authentication, and validates 0700 state/backups directories and
  0600 database/store/token/admin.key/backup files without printing paths or secrets.

All offline commands (`bootstrap`, `recover`, `token`, `doctor`) refuse to run with effective UID 0
(root) before touching the filesystem. Root refusal uses `rustix =1.1.4` with only the `process`
feature (safe `geteuid` API; no direct `libc`/`unsafe` in workspace crates); `rpassword =7.5.5` is used
only by `patrol-cli`.

### Loopback daemon and online CLI (R1.6.1)

`patrol-server` is a loopback HTTP/1.1 daemon (`hyper` directly; no axum, no TLS, no CORS):

- Startup order: refuse effective UID 0 before any side effect (`rustix geteuid`) -> `Store::open`
  (acquires `patrol.lock`, second daemon refused) -> bind loopback `127.0.0.1` (or `[::1]`) on the
  explicit `--port` -> rotate 32-byte `admin.key` (invalidates prior admin proofs; user sessions/PATs
  remain) -> `AuthService::new` -> serve. SIGINT/SIGTERM stops accepting, drains connections and
  releases `patrol.lock`. Logs never contain tokens, passwords, cookies or `admin.key`.
- Fixed limits: 64 KiB request body (413), 64 headers / 16 KiB aggregate header limit (hyper 431/400),
  configured hyper timer with 2 s header-read timeout, 5 s body timeout and connection deadline;
  a documented `MAX_CONCURRENT_CONNECTIONS = 128` connection semaphore closes excess connections
  immediately (releasing permits as connections end); every request that can touch store/auth is
  admitted before `spawn_blocking` by a job semaphore sized to `max_readers` (StoreConfig default 4)
  with a bounded queue wait (5 s default) that returns 503 + `Retry-After` (1 s) before the 30 s
  connection deadline and inside the CLI's 10 s request budget, instead of ever letting normal
  operations surface `ReaderLimit`; `GET /api/health` is stateless and not queued; validation
  errors return a generic `validation failed` (no SQLite constraint/trigger text);
  explicit JSON errors map `AuthError::status_code` (401/403/404/409/429/500/503) and only the closed
  409 codes `version_mismatch`/`request_mismatch`/`invalid_transition` are emitted from typed
  pre-checks (no text matching on `StoreError::Conflict`).
- Routes: `GET /api/health` (valid canonical Host only, no auth, exact `{"status":"ok"}`);
  `POST /api/auth/login` (web: JSON/Host/exact Origin, rotates prior session cookie, sets
  `patrol_session_<port>` host-only HttpOnly SameSite=Strict, returns derived CSRF, never emits PAT);
  `POST /api/auth/cli/login` (JSON/Host + `X-Patrol-Client: cli`, rejects Origin/Cookie/Auth, issues a
  90-day PAT once without cookie); web login builds its response/cookie from the `WebLogin` values
  captured in the same transaction (no post-login `read_view`, so a successful login never becomes
  401 or leaves an active session without a delivered cookie); `POST /api/auth/logout`, `GET /api/auth/session`,
  `POST /api/auth/change-password`, own token list/revoke/revoke-all; `POST /api/cards` (add),
  `GET /api/cards/{id}` (show: card + `executions: []` + null `selection_id`/`digest`/`revision`),
  `GET /api/board?repo=...&limit=...` (limit 1..=100, narrow rows). Bearer CLI requests require
  canonical Host + JSON Content-Type and reject any Origin or Cookie mix; web mutations require exact
  Origin + derived CSRF; `OPTIONS` preflight is rejected without CORS headers.
- Admin wire: `X-Patrol-Admin-Key: <64 hex>` is decoded into zeroized bytes and verified in constant
  time together with a single admin Bearer PAT via `authenticate_admin_wire`/
  `authenticate_admin_cli`; `AdminProof` is created only by that verifier and never via Cookie,
  Origin, header alone or non-Admin routes. Business admin routes belong to R1.6.3.
- Card add idempotency: typed DTO (`deny_unknown_fields`, no `expected_version`/`card_id`,
  `actor_id` ignored from body and taken from the authenticated Principal) serialized in fixed order
  plus route/target/payload; replay of the same `(actor, request_id)` returns the stored result and
  IDs without duplicating card/audit/request; divergent intent returns 409 `request_mismatch`; the
  request row, result and card are persisted in one `WriteTxn` (`WriteTxn::record_card_add`), with a
  typed `invalid_transition` snapshot for an existing repo/key. Viewer `add` is denied and audited.
- Online CLI: `patrol init` is a thin alias of offline `bootstrap`; `patrol login --url --username
  --token-file` prompts once on a TTY (no echo, never argv/env/log/error), stores the 90-day PAT via
  the R1.5.3 atomic 0600 helper, prints it once and, if publication fails after issuance, revokes it
  through authenticated `POST /api/auth/logout` without printing it. `patrol add/show/board` use
  Bearer HTTP only and never accept `--state-dir`; `add` preserves `request_id` across its single
  transport retry, displays 409 card state/version, and includes the generated `request_id=` in
  error messages so a failed request can be retried explicitly with `--request-id`. Online JSON
  outputs (`add`/`show`/`board`) escape C0/C1, line separators, bidi and zero-width/invisible
  characters as JSON `\uXXXX` escapes; `serde_json` enables `arbitrary_precision` so large
  integers and legitimate floats in card payloads are preserved exactly. `online.rs` has no
  storage/SQLite dependency.
  `--url` accepts only literal `http://127.0.0.1:<port>` or `http://[::1]:<port>` (no localhost, DNS,
  non-loopback, userinfo, path/query/fragment or invalid port); `ureq =3.6.0` is built with
  `default-features = false` and disables environment proxies and redirects in code (tested with
  proxy/redirect listeners receiving zero requests).
- Known R1.6.1 boundary: start/stop/retry/approve + fake engine/outbox/reconcile are R1.6.2; admin
  business routes, admin online CLI and SSE are R1.6.3. Nit #32 fixes are included:
  `validate_host` returns `ValidatedHost`; `doctor` reports a missing `patrol.lock` without creating
  it; `token list` visibly escapes `|` plus bidi controls; tests cover bidi controls, reserved
  lowercase internal state-dir path components and `Origin::System` cleanup revocation audits.

### Store restore hardening debt

`patrol-store` restores only autonomous backups produced by the backup API (adjacent SQLite sidecars are rejected), checks migration history/integrity/FKs and revokes sessions/tokens before publishing. Comparing `sqlite_master` audit triggers against the frozen migration content during restore remains documented hardening debt for a future migration/reinforcement card.
