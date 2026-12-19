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
| `patrol-store` | `crates/patrol-store` | SQLite single-writer/WAL store, migrations, cards/requests/executions/outbox/approvals/audit and typed auth APIs |
| `patrol-auth` | `crates/patrol-auth` | Authentication core: authorization policy, Argon2id passwords, sessions/CSRF, PAT, throttle and admin key proof |
| `patrol-engine` | `crates/patrol-engine` | Pure deterministic fake engine, HMAC blind ids (`blind`) and embedded data-only plugin/rubric catalog (`catalog`) with no SQLite/tokio/filesystem/clock runtime loading plus R2.7.1 pure decisions/Clock/EventSink/RuntimePort |
| `patrol-server` | `crates/patrol-server` | Loopback HTTP/1.1 daemon lib/bin: auth wire, cards add/show/board/start/stop/retry/approve, admin online API, minimal SSE events, fake engine worker/outbox/witness/recovery, limits/timeouts, graceful shutdown |
| `patrol-cli` | `crates/patrol-cli` | `patrol` binary: offline bootstrap/init/recover/PAT/doctor and online login/add/show/board/start/stop/retry/approve/admin user/session/token over loopback HTTP |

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
machine-path and gitleaks checks on `ubuntu-latest`. The hosted `macos-latest` job is temporarily disabled by the PM
decision of 2026-12-18: the matrix still lists the runner and excludes it (`exclude: - os: macos-latest`), so the
documented shape of the workflow is preserved while only Ubuntu runs. The local macOS gate remains required for every PR
and hosted macOS is re-enabled in logbook issue `#98`. The toolchain is pinned to Rust 1.95.0. Gitleaks is installed as
a pinned, checksum-verified CLI, runs a synthetic self-test, scans the checked-out repository tree and scans the PR
commits with `gitleaks git` (`fetch-depth: 0`). The CLI version is smoke-tested in CI as well.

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
  with Argon2id default parameters and a system audit row in the same transaction; it also creates
  the strict `blind.key` once under the same lock and records the `blind.key.init` audit marker. The password is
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
  `patrol.lock`, `admin.key`, `blind.key`, `backups`, `fake-effects`; an existing destination is only replaced when
  its whole content is one valid PAT line), prints the raw token once, and never logs/stores it in
  audit. `token list` prints one structured metadata line
  per token (`token-id=... | user-id=... | label=... | expires-at=... | status=...`) with control
  characters/line separators visibly escaped and no raw tabs/control bytes (never raw token/hash);
  `token revoke --token-id <ID>` and `token revoke-all --user-id <ID>` revoke offline.
  Except for `bootstrap`, offline commands require an existing 0700 state directory with a valid
  `patrol.db`/`patrol.lock` and never create missing state directories, databases, locks or files.
- `patrol doctor --state-dir <DIR> [--token-file <PATH>]` — prints the local-trusted runtime text
  (`runtime: local-trusted`, `same-uid`, `sandbox`, `readable-by-local-agent: database, token files,
  admin.key, blind.key, trace_export.key`, then `trace_export_key: ok|absent|invalid`), warns that loopback HTTP is not TLS, cookies are visible to other local
  ports/services and loopback is not authentication, and validates 0700 state/backups/fake-effects
  directories and 0600 database/store/token/admin.key/blind.key/backup/fake-effect files (no
  symlinks, no hardlinks; a present `blind.key` must be a 32-byte regular single-link owner-only
  file; when absent, doctor accepts only a new/legacy state without key marker or execution state
  and fails closed once initialized/execution state exists) without printing paths or secrets.

All offline commands (`bootstrap`, `recover`, `token`, `doctor`) refuse to run with effective UID 0
(root) before touching the filesystem. Root refusal uses `rustix =1.1.4` with only the `process`
feature (safe `geteuid` API; no direct `libc`/`unsafe` in workspace crates); `rpassword =7.5.5` is used
only by `patrol-cli`.

### Loopback daemon and online CLI (R1.6.1–R1.6.3)

`patrol-server` is a loopback HTTP/1.1 daemon (`hyper` directly; no axum, no TLS, no CORS):

- Startup order: refuse effective UID 0 before any side effect (`rustix geteuid`) -> `Store::open`
  (acquires `patrol.lock`, second daemon refused) -> bind loopback `127.0.0.1` (or `[::1]`) on the
  explicit `--port` -> load strict `blind.key` (0600, CSPRNG, fsync file+dir; fail-closed if an
  existing key is invalid; no rotation); if absent, create/migrate once only for a state without
  key marker/execution state and record the audited marker (`blind.key.create` or
  `blind.key.migrate_r1`) -> rotate 32-byte `admin.key` (invalidates prior admin proofs; user
  sessions/PATs remain) -> `AuthService::new` -> serve. SIGINT/SIGTERM stops accepting, drains connections and
  releases `patrol.lock`. Logs never contain tokens, passwords, cookies or `admin.key`.
- Fixed limits: 64 KiB request body (413), 64 headers / 16 KiB aggregate header limit (hyper 431/400),
  configured hyper timer with 2 s header-read timeout, 5 s body timeout and connection deadline;
  a documented `MAX_CONCURRENT_CONNECTIONS = 128` connection semaphore closes excess connections
  immediately (releasing permits as connections end); every request that can touch store/auth is
  admitted before `spawn_blocking` by a job semaphore sized to `max_readers` (default 4; the store
  gets one extra reader slot for the engine worker so normal operations never surface `ReaderLimit`)
  with a bounded queue wait (5 s default) that returns 503 + `Retry-After` (1 s) before the 30 s
  connection deadline and inside the CLI's 10 s request budget; `GET /api/health` is stateless and
  not queued; the idle engine worker checks pending outbox rows read-only and opens no writer
  transaction when empty, so an external SQLite writer lock only blocks real writes up to the 2 s
  store busy timeout (tests validate semantic 503/Busy/timeout behavior without absolute wall-clock
  assertions because this environment's sleeps are inflated 2–8x; nominal limits remain SQLite busy
  2 s, admission 5 s, connection 30 s and CLI 10 s); validation errors return a generic
  `validation failed` (no SQLite constraint/trigger text); explicit JSON errors map
  `AuthError::status_code` (401/403/404/409/429/500/503), and `StoreError::Busy` 503 includes
  `Retry-After: 1`; only the closed 409 codes
  `request_mismatch`/`version_mismatch`/`invalid_transition`/`execution_active`/`execution_uncertain`/
  `execution_mismatch` are emitted from typed pre-checks (no text matching on `StoreError::Conflict`).
- Routes: `GET /api/health` (valid canonical Host only, no auth, exact `{"status":"ok"}`);
  `POST /api/auth/login` (web: JSON/Host/exact Origin, rotates prior session cookie, sets
  `patrol_session_<port>` host-only HttpOnly SameSite=Strict, returns derived CSRF, never emits PAT);
  `POST /api/auth/cli/login` (JSON/Host + `X-Patrol-Client: cli`, rejects Origin/Cookie/Auth, issues a
  90-day PAT once without cookie); web login builds its response/cookie from the `WebLogin` values
  captured in the same transaction (no post-login `read_view`, so a successful login never becomes
  401 or leaves an active session without a delivered cookie); `POST /api/auth/logout`, `GET /api/auth/session`,
  `POST /api/auth/change-password`, own token list/revoke/revoke-all; `POST /api/cards` (add),
  `GET /api/cards/{id}` (show: card + `executions` + current `selection_id`/`digest`/`revision`),
  `GET /api/board?repo=...&limit=...` (limit 1..=100, narrow rows), plus R1.6.2
  `POST /api/cards/{id}/start|stop|retry|approve`. Bearer CLI requests require canonical Host + JSON
  Content-Type and reject any Origin or Cookie mix; web mutations require exact Origin + derived CSRF;
  `OPTIONS` preflight is rejected without CORS headers.
- Admin wire: `X-Patrol-Admin-Key: <64 hex>` is decoded into zeroized bytes and verified in constant
  time together with a single admin Bearer PAT via `authenticate_admin_wire`/
  `authenticate_admin_cli`; `AdminProof` is created only by that verifier and never via Cookie,
  Origin, header alone or non-Admin routes. All `/api/admin/*` routes require exactly that CLI wire
  (Host canonical + JSON Content-Type, no Origin/Cookie, one Authorization + one admin key header);
  wrong/malformed/duplicate/mixed/non-admin header shapes (Host/Origin/Content-Type/Cookie/
  Authorization) are 403 and included in the aggregated `auth.admin_cli` denied audit with reason
  `invalid_admin_headers`; invalid admin key/PAT values are 403 and aggregated-audited by the auth
  service as `invalid_admin_key`/`invalid_admin_pat`; no key/PAT/header material is stored. The
  `authorizations.len() != 1` check in `admin.rs` is declared defense-in-depth redundant with
  `parse_bearer`'s own single-value check. `admin.key` rotates on each daemon start (old key fails;
  user PATs/sessions remain). Every route goes through `AuthService::execute_operation` with
  `Action::AdminUsers`/`AdminSessions`/`AdminTokens`, revalidating admin role + `AdminProof`
  fingerprint inside the `WriteTxn`; denials are audited in a separate commit. All mutations take a
  `request_id` and deterministic canonical intent that excludes the password and every fast
  derivative (no raw password, SHA-256/HMAC/prefix hash is persisted in requests/audit/DB/errors;
  only Argon2id PHC in `users.password_hash`). Admin user creation hashes the password with
  Argon2id outside the writer; replay verifies the supplied password via Argon2id against the
  user's stored PHC (common path read-only outside the writer; rare fresh-race inside txn) so same
  request_id + same password replays the stored result 200 and a different password returns 409
  `request_mismatch` without any password derivative storage. If the user's password is changed
  later, replay with the old password returns 409; the new current password matches the stored
  PHC and replays stored metadata with no effect (documented). Raw PAT is never stored/replayed;
  replay returns stored result 200 with no duplicate effect/audit, 409 `request_mismatch` on
  divergent intent, 400 validation for typed DTO/role/password/expiry errors and 403 for
  last-active-admin protection; responses/audits/errors never contain admin.key, admin PAT,
  target password or password/PAT hashes. Routes/DTOs (JSON, `deny_unknown_fields`):
  - `GET /api/admin/users` -> `{"users":[{id,username,role,disabled_at,created_at}]}`;
    `POST /api/admin/users` `{request_id,username,role,password}` -> `{"user":{...}}`;
  - `POST /api/admin/user/{id}/role` `{request_id,role}` -> `{"user":{...}}`;
    `POST /api/admin/user/{id}/disable` `{request_id}` -> `{"user":{...}}`;
  - `POST /api/admin/user/{id}/sessions/revoke` `{request_id}` ->
    `{"user_id":"...","revoked":N}`; `POST /api/admin/user/{id}/tokens/revoke` `{request_id}` ->
    `{"user_id":"...","revoked":N}`;
  - `POST /api/admin/user/{id}/tokens` `{request_id,label,expires_at?}` -> first response includes
    `{user_id,token_id,label,expires_at,token_type:"Bearer",token:"<raw PAT once>"}`; replay returns
    the same metadata with `"token":null` (raw PAT never persisted/repeated);
  - `GET /api/admin/sessions?user_id=...` -> `{"sessions":[{id,user_id,created_at,last_seen_at,
    expires_at,revoked_at}]}`; `POST /api/admin/sessions/{id}/revoke` `{request_id}` ->
    `{"session":{...}}`;
  - `GET /api/admin/tokens?user_id=...` -> `{"tokens":[{id,user_id,label,created_at,expires_at,
    revoked_at,last_used_at}]}`; `POST /api/admin/tokens/{id}/revoke` `{request_id}` ->
    `{"token":{...}}`.
    Optional `user_id` query must be non-empty (unknown/duplicate query params 400); known admin paths
    with wrong methods return 405, unknown admin paths 404. Role changes/disable revoke target
    sessions/tokens (store behavior); last-active-admin demote/disable is 403.
- SSE por cursor autenticado (`R2.2.1`, `GET /api/events` e `GET /api/events/head`): web session
  cookie `patrol_session_<port>` + canonical Host only; Origin absent accepted, present must match
  exact `http://<host>` (divergent/`null`/duplicate 403); Authorization/Admin-Key/mixed
  Cookie+Bearer rejected 403 (missing cookie 401). Durable source of truth is `card_events`
  (migration 0002, `seq` AUTOINCREMENT, `cursor_id` 16-byte CSPRNG UNIQUE, `UNIQUE(card_id,version)`,
  `visibility` blind_public/public, `kind` state_transition/barrier/reveal/collective, immutable
  `repo`, index `(repo,seq)`) plus `stream_epoch` singleton; no generic trigger, no backfill
  (head starts at 0), no prune in MVP. `WriteTxn::append_public_card_event` is the single choke
  point in the same transaction as card/audit (rollback/replay/recovery never duplicate); internal
  blind mutations (score/quota/hold/checkpoint/review) do not emit events even though
  `cards.version` may bump (clients never infer from version gaps; always refetch). During blind
  SSE frames are always `{card_id, changed:true}` without version/seq/candidate; outside blind the
  R1 shape `{card_id, version}` is kept and stale rows are reprojected at send time. Cursor wire
  token is opaque `v1.<epoch>.<cursor_id>.<MAC>`: hex lowercase, no seq/version, HMAC-SHA256 with
  `blind.key` (never `admin.key`), domain `patrol-sse-cursor:v1`, framing domain/epoch/scope(repo
  or global)/cursor_id. `GET /api/events?cursor=<token>&repo=<repo optional>`: no cursor starts at
  current scope head (compat R1); `Last-Event-ID` has precedence over the initial query cursor;
  malformed/nonexistent/ahead/scope-conflict -> 400 `invalid_cursor`; epoch mismatch -> 410
  `cursor_expired` (never off-by-one); authenticated sentinel head=0 is valid while no prune exists.
  `GET /api/events/head?cursor=...&repo=...` (cookie Read) validates cursor/epoch/scope and returns
  only `{requires_resnapshot: bool, cursor: <opaque head>}` (no numbers/counts/identities; fixed
  body shape independent of event count). Board/card snapshots include an opaque `cursor` signed
  for the same repo scope in the same read snapshot. Replay reads `seq > last` in bounded pages;
  `EventHub` is only a wake signal plus 50 ms bounded safety poll (lost wake/lag inclusive), wake
  subscribed before head read, so replay->live has no gap/duplicate. Revalidation stays read-only
  (`SSE_REVALIDATION_INTERVAL` = 200 ms) before each page/frame without `touch_session`; logout,
  revocation, disable, role change, expiry and shutdown drop pending frames and close promptly.
  Caps are preserved: `MAX_CONCURRENT_SSE_CONNECTIONS = 8` (excess 503 `unavailable` +
  `Retry-After: 1` pre-auth), `MAX_CONCURRENT_SSE_PER_USER = 4`, `SSE_CHANNEL_CAPACITY = 16`,
  `SSE_FLUSH_TIMEOUT = 2 s`, heartbeat 1 s; slow clients are closed without blocking API/store/
  writer and resume from their last processed cursor. Client mechanism is EventSource +
  validate/head in `web/sse-cursor-client.mjs` (401/403 reauth+clear, 400/410/epoch/resnapshot via
  board/card snapshot cursor, bounded transient retry with last processed cursor, delayed GET
  discard, serialized reducer, dedup, blind-state clear on reconnect/logout; no auth in storage/
  URL). Tests cover 500-event bursts, two sessions, replay->live race, 10 ev/s for 60 s (600 real
  writes/persisted/delivered), slow full-queue close/resume, 400/410/sentinel/ahead/scope, restart
  preserving epoch/cursor and restore rotating epoch -> old cursor 410. Migration/epoch details,
  backup/restore coherence and limitations are in `docs/R2.2.1.md`; SPA/Playwright/Chromium remain
  R2.2.2.x.
- Supervisor shutdown contract: `RunningServer::shutdown` signals shutdown, stops the worker, waits
  for accept-loop/connection drain with an internal 30 s timeout then aborts the loop, and then awaits
  the worker join via `spawn_blocking` with no internal timeout (worker polls stop every <=50 ms and
  should exit; a supervisor must apply its own outer timeout/kill if an external test hook blocks it).
- Card add idempotency: typed DTO (`deny_unknown_fields`, no `expected_version`/`card_id`,
  `actor_id` ignored from body and taken from the authenticated Principal) serialized in fixed order
  plus route/target/payload; replay of the same `(actor, request_id)` returns the stored result and
  IDs without duplicating card/audit/request; divergent intent returns 409 `request_mismatch`; the
  request row, result and card are persisted in one `WriteTxn` (`WriteTxn::record_card_add`), with a
  typed `invalid_transition` snapshot for an existing repo/key. Viewer `add` is denied and audited.
- Online CLI: `patrol init` is a thin alias of offline `bootstrap`; `patrol login --url --username
  --token-file` prompts once on a TTY (no echo, never argv/env/log/error), stores the 90-day PAT via
  the R1.5.3 atomic 0600 helper, prints it once and, if publication fails after issuance, revokes it
  through authenticated `POST /api/auth/logout` without printing it.
  `patrol add/show/board/start/stop/retry/approve` use Bearer HTTP only and never accept
  `--state-dir`; `add` preserves `request_id` across its single transport retry, displays 409 card
  state/version, and includes the generated `request_id=` in error messages so a failed request can
  be retried explicitly with `--request-id`. `start`/`retry`/`stop`/`approve` accept `--request-id`,
  `--expected-version` (alias `--version`), `--card-id` (alias `--id`), stop optionally
  `--execution-id`, and approve `--selection-id`/`--digest`; they preserve `request_id` across the
  single transport retry and add `(request_id=...)` on errors. Online JSON outputs
  (`add`/`show`/`board`/`start`/`stop`/`retry`/`approve`) escape C0/C1, line separators, bidi and
  zero-width/invisible characters (including U+00AD, U+061C, U+180E, U+FFF9 and U+E0000–U+E007F) as
  valid JSON `\uXXXX`/surrogate escapes; the response body is capped at 1 MiB via `ureq`
  `BodyExceedsLimit`; `ONLINE_REQUEST_TIMEOUT` (10 s) is applied to the `ureq` agent.
  `serde_json` `arbitrary_precision` is not enabled: raw JSON numbers outside i64/u64 integers,
  non-finite/underflowing decimals, extreme exponents (i32 bounds / outside safe range), or
  decimal/exponent literals that do not match the f64 rendered with the same number of significant
  digits (`format!("{:.*e}", n-1, value)`) are rejected before parsing with checked exponent
  arithmetic (HTTP 400 validation; CLI payload error; no panic/wrap). This accepts exact short and
  tie forms such as `1.10`/`1.50`/`0.1`, `811212085039910.2` and `2.9802322387695312e-08`, while
  or the shortest `f64::to_string()` form (covering rare exact power-of-two shortest forms such as
  `7.120236347223045e-307`) while rejecting real precision loss such as `9007199254740993.0` and
  `0.1234567890123456789`; significant digits above 64 are rejected by an explicit cap (tested);
  JSON objects (including the old private-number sentinel shape) remain supported. `online.rs` has no
  storage/SQLite dependency.
  Admin online CLI uses the same binary/online module (no `patrol_store` import, never `--state-dir`):
  `patrol admin user create --url --token-file --admin-key-file --username --role [--request-id]`
  (password prompted twice on TTY, no echo), `admin user list`, `admin user role --user-id --role`,
  `admin user disable --user-id`, `admin user revoke-sessions --user-id`,
  `admin user revoke-tokens --user-id`, `admin session list [--user-id]`,
  `admin session revoke --session-id`, `admin token create --user-id --label [--expires-at]`
  (prints JSON with the raw new PAT once), `admin token list [--user-id]`,
  `admin token revoke --token-id`; `--request-id` is preserved across the single transport retry and
  included in errors. `--admin-key-file` must be a 0600 32-byte regular single-owner file read from
  disk (never argv/env/log), opened with `O_NOFOLLOW` and verified by `fstat` (`dev`/`ino`/regular/
  nlink=1/owner/0600/32 bytes) against the pre-open `lstat` so a symlink/hardlink/path swap fails
  with no path/secret in the error, and the 32 raw bytes are zeroized after hex encoding; admin key
  header/PAT header/body buffers are zeroized after use; errors never print keys/PATs/passwords;
  `token create` replay omits the raw PAT (`"token":null`) and the CLI treats that retry/replay as
  a non-zero error on stderr naming the `token_id` to revoke and recreate (never a silent success,
  never printing the token).
  `--url` accepts only literal `http://127.0.0.1:<port>` or `http://[::1]:<port>` (no localhost, DNS,
  non-loopback, userinfo, path/query/fragment or invalid port); `ureq =3.6.0` is built with
  `default-features = false` and disables environment proxies and redirects in code (tested with
  proxy/redirect listeners receiving zero requests).
- R1.6.2 engine/commands boundary:
  - `patrol-engine` is pure (`patrol-contracts` + `patrol-kernel` only): constants harness/model `fake`,
    stage `spec`, slot `fake`, effect type `fake`; `dispatch_key = <card_id>:spec:a<attempt>:fake`;
    attempt is `max existing attempt for the card/stage + 1` (0 when none). The deterministic fake
    result is `fake:<accepted|failed>:<dispatch_key>`; revision is the dispatch key, revision digest
    is SHA-256(revision) and selection digest is SHA-256(result). Failed branch triggers are parsed
    from the top-level card payload JSON object: string field `"fake_outcome":"failed"` (all
    attempts) or exact integer field `"fake_fail_attempt":<attempt>` (only that attempt, so retry
    succeeds; prefix values like `10` never match attempt `1`, and strings do not match).
  - `POST /api/cards/{id}/start` (`card.start`) and `/retry` (`card.retry`) use typed
    `deny_unknown_fields` DTOs (`request_id`, `expected_version`), `apply_intent` Start/Retry +
    `EnterStage(spec)` and one `update_card` (`running, stage=spec, version+1`) plus request row,
    `intent` execution and `pending` outbox atomically; same `(actor, request_id)` replays the stored
    result without duplicates, divergent intent returns 409 `request_mismatch`; start/retry reject
    any non-terminal execution in any attempt with 409 `execution_active` or `execution_uncertain`
    (including when the card is stopped), other closed conflicts are `version_mismatch` (with card
    snapshot) and `invalid_transition`. `retry` is accepted only from `blocked`/`stopped` and always
    allocates the next attempt/dispatch key.
  - `POST /api/cards/{id}/stop` (`card.stop`) accepts optional `execution_id`; under the shared
    effect gate it stops the card (`Stop`, version+1) and cancels a non-terminal active execution
    (`cancelled`) with outbox `done` result `"cancelled"` in the same transaction; `awaiting-approval`
    may be stopped; an `uncertain` execution/outbox remains `uncertain` while the card becomes
    `stopped` (stopping never invents a second effect). When the card has any non-terminal
    execution, a supplied `execution_id` must identify that execution: citing an old terminal
    execution or a divergent id returns 409 `execution_mismatch` before any write, leaving
    card/executions/outbox/audit/request untouched so the active execution is never orphaned;
    when no non-terminal execution exists, stop follows the normal card-state rule (an existing
    terminal id may be cited and is echoed in the response). `POST /api/cards/{id}/approve` (`card.approve`)
    requires `expected_version`, current `selection_id` and `digest`; under `AuthService` `Action::Approve`
    it applies kernel `Approve(selection_id)` + `FinishStage(done)` with a single card update
    (`done`, version+1), approves the selection bound to the current accepted execution of the
    card's current attempt (obsolete selection or divergent digest -> typed 409 `invalid_transition`),
    and records `self_approved = approver_id == selection.initiator_id`.
  - `GET /api/cards/{id}` returns `executions` (`id`, `state`, `dispatch_key`, attempt/stage/harness/
    model/slot/timestamps) plus current `selection_id`/`digest`/`revision`; `GET /api/board` keeps its
    narrow rows. `GET /api/health` remains stateless and bypasses the admission queue; a 503 `Busy`
    from the store includes `Retry-After: 1`; reader permits are `max_readers` full HTTP jobs plus one
    extra `StoreConfig` reader reserved for the background engine worker so busier test bursts never
    surface `ReaderLimit`.
  - Worker (`EngineCore`) uses only `Store::write` with actor `system`/`Origin::System` and never
    bumps `cards.version` on execution steps: claim accepts `intent/creating/provisioning/running`
    (`intent -> creating` in the claim commit; other states continue unchanged), then separate commits
    `creating -> provisioning -> running -> collecting`; `reconcile_outbox` is never used. Claims use
    an instance-prefixed claim id (`inst_<hex>:<seq>`) and a short 2 s lease; periodic recovery runs
    under the effect gate every worker poll (50 ms) and treats foreign-instance or expired-lease claims
    as stale.
  - Witness: `state_dir/fake-effects/` is 0700, reserved for `--token-file` paths and validated by
    `patrol doctor` like `backups` (directory no-symlink/0700, child files 0600, no hardlinks;
    a crash-recoverable temp+final `nlink=2` pair is reported as an interrupted publication and
    instructs to start `patrol-server` once for boot recovery, while other hardlinks fail —
    including `nlink=2` pairs without `.tmp-*`, `.tmp-*` pairs whose sibling is not a valid 64-hex
    final name, and symlinks inside `fake-effects`, all tested).
    Publication creates a unique `.tmp-*` with `create_new` 0600, writes the complete versioned JSON
    record (`magic`, `version`, `dispatch_key`, `execution_id`, `result`, `result_sha256`, `checksum`),
    fsyncs, `hard_link`s it to final `fake-effects/<sha256(dispatch_key)>` (create-only), fsyncs the
    directory and removes the temp; existing valid final is reused with no second effect, invalid
    final -> `indeterminate`; classification is proven `Absent` (temps ignored), `Valid` (regular
    0600/nlink 1/owner/checksum/length) or `Indeterminate` (symlink/truncated/corrupt/hardlinked/wrong
    owner or mode). The final is never edited.
  - Fixed lock order is `effect_gate -> Store::write` for worker, stop and periodic recovery. The
    worker acquires the gate, re-verifies card not stopped/execution `running`/outbox claimed with the
    current claim, publishes the witness outside any store transaction and inside the gate, then
    commits `collecting` and terminal settlement (accepted: card awaiting-approval version+1 +
    execution accepted + outbox done + selection with `initiator_id` read from the persisted start/retry
    request and worker audit `system`; failed: card blocked via `FinishStage(blocked)` version+1 +
    execution failed + outbox done). If stop wins the gate first the worker publishes nothing; if
    publication wins the witness exists once and concurrent stop sees the advanced version/state with
    no late conclusion. Terminal settlement with a card already stopped closes only execution/outbox
    (no card update, no selection).
  - Boot recovery runs under `patrol.lock` after Store open and before HTTP acceptance/worker start:
    it cleans all `.tmp-*` first (so a kill between `hard_link` and temp removal leaves final nlink=2
    temporarily, then boot cleanup restores nlink=1 and settles accepted/one effect/doctor ok), then
    every claimed outbox from a previous instance (regardless of future lease) follows the rev.3 table:
    `intent/creating/provisioning` -> requeue pending preserving execution state; `running` with absent
    witness -> requeue to publish once; valid witness result is parsed strictly
    (`fake:accepted:<dispatch_key>` -> full accepted settlement with selection;
    `fake:failed:<dispatch_key>` -> failed settlement: execution failed, outbox done/failed,
    card blocked via `FinishStage(blocked)`, zero selections), while an unparseable result,
    mismatched `record.execution_id`, or indeterminate witness -> `uncertain`; `collecting` valid
    uses the same parsed accepted/failed settlement, absent/indeterminate -> `uncertain`; live
    settlement propagates the real uncertain reason (`initiator_missing`, `card_transition_failed`,
    `witness_result_invalid`, `witness_execution_mismatch`, ...); terminal
    `accepted/failed/cancelled` + claimed outbox -> close outbox done/result without effect;
    `uncertain` is never auto-claimed or retried (no resolution route in R1.6; declared R2.1 limit).
    After boot/periodic reconciliation there is zero orphan `running` and at most one witness per
    dispatch key.
  - Declared fail-closed limits: an invalid `.tmp-*` entry (directory/symlink/wrong owner) in
    `fake-effects` aborts boot with a clear non-path error naming the cause (`engine recovery
    failed: fake-effects has an invalid .tmp entry ... fail-closed`) until fixed; a witness
    publication failure with proven zero effect (for example `fake-effects` mode 0500 with zero
    child files) marks execution/outbox `uncertain` (`witness_publish_failed`) and blocks
    start/retry with `execution_uncertain` (no resolution route in R1.6; R2.1), requiring the
    operator to repair permissions before R2.1 resolution.
  - Crash tests use in-process `EngineHooks` checkpoints (start/retry/stop/approve commits, every
    worker step with both accepted and failed payload sweeps, gate pause before/after, witness
    mid-write/before-link/after-link, recovery before/after step) closing/reopening Store, plus
    real child-process SIGKILL tests with READY pipe at mid-write, before-link, after-link valid
    and after-link corrupted-final windows; production `ServerConfig::new` uses `NoopHooks` and the
    production binary has no environment failpoints.
  - Known boundaries: admin business routes/online admin CLI/SSE are delivered above in R1.6.3;
    explicit `uncertain` resolution, full Spec engine and external outbox are R2.1; ACL/OIDC/2FA/TLS/Unix socket/PTY,
    paid model calls, and frozen `0001`/kernel/contracts/conformance/proof/.github changes are out of
    scope. Nit #32 fixes remain included (`validate_host` returns `ValidatedHost`; `doctor` reports a
    missing `patrol.lock` without creating it; `token list` visibly escapes `|` plus bidi controls;
    tests cover bidi controls, reserved lowercase internal state-dir path components and
    `Origin::System` cleanup revocation audits).
- Declared redundant checks (covered by another layer/test): (1) the handler-level `MAX_BODY_BYTES`
  recheck in `handle_sync` is defense-in-depth after the HTTP body reader already enforces 413 at
  64 KiB; (2) URL userinfo is rejected explicitly by the CLI parser and also unreachable through the
  literal loopback host grammar; (3) multiple `Authorization` headers on admin wire are rejected by
  the generic single-value bearer/header validation before admin proof; (4) the `action` equality in
  store add replay is fixed by the server route DTO but still asserted in the store test; (5) the
  explicit header-count/header-bytes checks in `server.rs` are redundant with hyper's configured
  `max_headers`/`max_header_size` limits and remain as defense-in-depth.

### Store restore hardening debt

`patrol-store` restores only autonomous backups produced by the backup API (adjacent SQLite sidecars are rejected), checks migration history/integrity/FKs and revokes sessions/tokens before publishing. Comparing `sqlite_master` audit triggers against the frozen migration content during restore remains documented hardening debt for a future migration/reinforcement card.


### R2.1.1 catalog, blind key/HMAC and projection layer

See `docs/R2.1.1.md` for the full notes. Summary:

- **Catalog as data:** `patrol-engine` embeds 7 archived MIT plugins (32 files / 36,992 bytes /
  18 `SKILL.md` / 10 unique themes) from `patrolworks/patrol` branch `archive/ts-pre-rust` commit
  `58e56cc504e5e082cbf4a0606185dfda731a1f7e` plus 3 byte-identical `r2.0a1-{spec,plan,build}`
  rubric copies via `include_str!` only (no runtime filesystem/network/global config/plugin
  loader). The typed `patrol_engine::catalog` parser enforces a closed schema, size/depth/path
  limits, regular non-executable `100644` inputs, no traversal/symlink/orphan references, exact
  counts, SHA-256 provenance (`crates/patrol-engine/catalog/provenance.json`,
  `crates/patrol-engine/catalog/NOTICE.md`, root `THIRD_PARTY_NOTICES.md`) and pinned archive tree
  digest `83480092e45d563701b02cf238cf56644ec5deb853f97b032c12636a8c164401`. Frozen
  `conformance/` stays untouched.
- **Blind ids/HMAC:** `hmac = "=0.12.1"` (`default-features = false`) is the only new crate (with
  already-pinned `sha2`/`getrandom`/`zeroize`). `patrol_engine::blind` implements the archived
  candidate framing `patrol-candidate:v1:<cardKey>:<generation>:<round>:<rubricDigest>:<slot>`
  (strict `cardKey`, canonical decimal `u64`, lowercase 64-hex digest, slot A/B/C) -> `c-` + 16
  lowercase hex, collision detection, RFC 4231 primitive tests, golden vectors, truncated constant
  time `verify_truncated_left` verification (never `verify_slice` on 8 bytes), additive opaque
  review ids (`r-` + 16 hex) and public `v1:<16hex>` key fingerprint/kid.
- **`blind.key` lifecycle:** `patrol init`/`bootstrap` creates the key once under the store
  `patrol.lock` with `patrol_server::blind_key` (32 CSPRNG bytes `getrandom`, `0600`, owner UID,
  `nlink=1`, regular, `O_NOFOLLOW` + `fstat`, `open wx`, fsync file and state dir, `Zeroizing`) and
  records audit marker `blind.key.init`, so `init -> doctor` works with no manual fixture. Server
  startup loads strictly fail-closed (missing/short/long/corrupt/`0644`/symlink/hardlink/wrong-owner/
  swap) and never regenerates/overwrites; if the key is absent it creates/migrates once only when
  the read-only store inspection finds no key marker and no execution state (auditing
  `blind.key.create` or `blind.key.migrate_r1`), otherwise startup fails closed. No rotation in
  R2.1; `patrol doctor` validates a present key and distinguishes creatable new/legacy states from
  initialized/execution state missing-key errors; no key bytes in logs/errors/DTO/argv/env/fixtures.
  Full DB+key/effect backup/restore remains R2.1.3.
- **Projection layer:** `patrol_server::projection` provides opaque id validation/ordering,
  blind card/board/execution/review/problem/outbox/audit/conflict/error/SSE views that omit
  identity/lateral fields while preserving principal actor identity and internal audit, a single
  audited reveal helper (`blind.reveal`, no re-blind after reveal) and the declared local-trusted
  boundary (same UID/DB/key is not a sandbox). Audit projection uses a target-type allowlist and
  drops free-form `reason` in the blind window; problem summaries are generated from closed problem
  kinds; projected errors/conflicts use the closed `BlindErrorCode` enum. The closed surface list
  is documented in `docs/R2.1.1.md`; route/CLI/SSE integration, multicandidate/score/selection
  changes, the blind-window CAS/version token contract (`BlindCardView` omits version while
  commands require `expected_version`) and A/B/C canary acceptance remain R2.1.2.


### R2.1.2 Spec vertical, blind CAS and projection integration

See `docs/R2.1.2.md` and `docs/cards/R2.1.2-contract.md` (logbook). `spec-multi-v1` opt-in adds
A/B/C fake producers, blind `spec-review`, explicit kernel winner selection, manual handoff
`done/spec-review`, typed immutable artifacts, opaque HMAC CAS `version_token`, fake quota
hold/release/close/fallback admin actions, problems/stats/audit projections, SSE blind
`{card_id,changed:true}`, CLI `--expected-version-token`/review/score/problems/stats/audit/admin quota,
and n8 marker backfill. R1 legacy cards, frozen contract/kernel/conformance and existing single-slot
fake behavior remain unchanged. Blind SSE coalescing/frame-count side channel is deferred to R2.2;
audit/problems list endpoints cap `limit` at 100 (default 50) and `offset` at 10000.


### R2.1.3 Strict fake-effect outbox, admin resolution and offline bundle backup/restore

See `docs/R2.1.3.md` and `docs/OPERATIONS.md` (logbook contract in `docs/cards/R2.1.3-contract.md`).
New automatic `spec-multi-v1` fake producer/reviewer enqueues use `outbox.effect_type =
spec-effect-v2` with a closed per-execution origin artifact in the same enqueue transaction, a
one-way window marker committed under the effect gate before any I/O, explicit fence attempts and
a single create-only `patrol-spec-effect-v2` ledger in `fake-effects/`. Proof is validated inside
the strict writer methods; legacy mutators/selectors are type-armed to reject v2 while R1 `fake`
and R2.1.2 `spec-fake-v1` rows keep their legacy path. Recovery/stop distinguish proven
NeverOpened pre-window absence from post-window/possible effects (which become `uncertain` and are
never auto-retried). Admin dual-credential `patrol admin outbox show|resolve` exposes only blind
`requires_resolution` + CAS token during blind, opaque `e-16hex` refs after reveal, replay-before-CAS
and closed 409 codes; Done validates the real ledger in the writer and Retry requires positive
pre-window absence/exclusion/no restore. Offline `patrol backup --state-dir DIR --destination PATH`
and `patrol restore --bundle PATH --state-dir DIR` implement a private atomic bundle
(DB+blind.key+archival evidence+closed manifest), global restore quarantine marker, recovery-only
guard for v2 installations and fail-closed DB-only refusal for strict/blind snapshots. No schema,
dependency, frozen file or real/network effect changes; SSE coalescing/R6.3 remain out of scope.

### R2.2.1 Durable SSE cursor stream (migration 0002)

Adds `card_events` + `stream_epoch` migration 0002 (0001 byte-for-byte untouched), the single
`WriteTxn::append_public_card_event` choke point with blind coalescing and no generic trigger,
opaque HMAC-scoped cursor tokens (sentinel head=0, no prune, no backfill), `Last-Event-ID`
precedence, durable paginated replay + live wake/safety poll with blind-safe payload reprojection,
`GET /api/events/head` JSON validation without counts, snapshot cursors in board/card, read-only
revalidation/caps preserved, restore epoch rotation (old cursor 410), doctor schema/epoch, and the
EventSource+validate/head web client with Node tests. 600/500-event persistence and sustained
10 ev/s x 60 s tests prove no loss/duplication; SPA and Playwright/Chromium remain R2.2.2.x.

### R2.7.1 Engine pure decisions, Clock/RuntimePort minimum and repo policy

See `docs/ARCHITECTURE.md` and `docs/R2.7.1.md`. `patrol-engine` now owns pure synchronous
decisions for spec/effect/recovery (event/visibility classification, CAS input rules, stop reveal,
fake plan/result settlement, witness field validation and Absent/Valid/Forged/I/O classification,
strict and legacy recovery decisions), an injected `Clock`, a post-commit `EventSink` port and a
synchronous unstable `RuntimePort` (typed tickets/receipts, explicit deadlines, stop/reconcile; fake
adapter in `patrol-server`). The shell retains exclusive ownership of `Store::write`/`WriteTxn`,
`patrol.lock`, `effect_gate -> Store::write`, witness/evidence I/O and HTTP/SSE; pure decisions are
called inside the same `WriteTxn` after auth/actor revalidation and replay-before-CAS, and
`EventSink` receives committed events only after `Store::write` returns. `repo_policy.rs` enforces
the engine dependency allowlist (`patrol-kernel`, `patrol-contracts`, `hmac = "=0.12.1"`,
`sha2 = "=0.10.9"`), forbidden directions/imports/unsafe and acyclic workspace graph offline in the
normal test run, with synthetic mutants. No behavior/schema/dependency/frozen/`.github` changes;
R2.7.2 remains a later incremental card decided in R3.1.

### R6.3.2 trace/1 exporter (`patrol.v1` profile)

See `docs/R6.3.2.md` and `docs/OPERATIONS.md`. The daemon exports only durable `public` card events
(captured in the same `WriteTxn`, handed off after commit) as `trace/1` NDJSON to a loopback trace
receiver configured in `<state>/trace_export.json`; ids are HMAC pseudonyms from
`<state>/trace_export.key` (`patrol trace-key rotate --state-dir <DIR>`), stats are at
`GET /api/trace/stats`, bundles are `patrol-bundle-v3` (v2 still restorable). Rework reveals are now
`public`. No schema, migration or dependency change.
