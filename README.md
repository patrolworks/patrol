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
| `patrol-server` | `crates/patrol-server` | Minimal server lib/bin skeleton |
| `patrol-cli` | `crates/patrol-cli` | `patrol` binary with offline bootstrap/recover/PAT/doctor commands and `--version` |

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

Known R1.6 scope: daemon HTTP routes/Bearer/SSE/admin socket and daemon root refusal are not part of
the offline CLI.

### Store restore hardening debt

`patrol-store` restores only autonomous backups produced by the backup API (adjacent SQLite sidecars are rejected), checks migration history/integrity/FKs and revokes sessions/tokens before publishing. Comparing `sqlite_master` audit triggers against the frozen migration content during restore remains documented hardening debt for a future migration/reinforcement card.
