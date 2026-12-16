# patrol

Greenfield Rust implementation of the Patrol core. Planning, decisions, waves and cards live in the private
`patrolworks/patrol-logbook` repository; the historical TypeScript implementation is frozen in git history and is not
active code.

## Workspace

Cargo workspace (resolver 2, stable toolchain pinned in `rust-toolchain.toml`):

| Crate | Path | Role in this foundation |
| --- | --- | --- |
| `patrol-contracts` | `crates/patrol-contracts` | Versioned contract placeholder (domain schemas arrive in later cards) |
| `patrol-kernel` | `crates/patrol-kernel` | Pure `#![no_std]` + `extern crate alloc` kernel with no I/O dependencies |
| `patrol-store` | `crates/patrol-store` | Storage skeleton (SQLite backend arrives in its own card) |
| `patrol-engine` | `crates/patrol-engine` | Orchestration skeleton; config/plugin modules stay internal until a second consumer |
| `patrol-server` | `crates/patrol-server` | Minimal server lib/bin skeleton |
| `patrol-cli` | `crates/patrol-cli` | `patrol` binary with `--version` |

This foundation card intentionally implements no domain logic, database, auth, daemon HTTP API, SPA, or extension
crates. Dependency and implementation growth belongs to later cards.

## Commands

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
cargo run --locked -p patrol-cli -- --version
bash scripts/ci/check-kernel-purity.sh
bash scripts/ci/check-machine-paths.sh
```

`Cargo.lock` is versioned. GitHub Actions uses public actions and crates only; it makes no paid model calls.

## CI

`.github/workflows/ci.yml` runs the same format, clippy (`-D warnings`), test, build, kernel purity, machine-path and
gitleaks checks on `ubuntu-latest` and `macos-15-intel` (`macos-latest` currently maps to capacity-constrained arm64
runners; the Intel image keeps macOS coverage stable). Gitleaks is installed as a pinned, checksum-verified CLI, runs a
synthetic self-test, and scans the checked-out repository. The CLI version is smoke-tested in CI as well.

## Kernel purity

`patrol-kernel` carries `#![no_std]`, `extern crate alloc;`, and `#![forbid(unsafe_code)]`; its `Cargo.toml` has no
dependencies. Its source may use `core` and `alloc` only and must not reference `std`, file/network/process/clock I/O,
or `unsafe`. `scripts/ci/check-kernel-purity.sh` enforces this locally and in CI, and the Rust integration tests also
exercise the pure function and source invariants. Kernel logic is synchronous and pure; I/O stays at explicit edges
in other crates.

## Public repository rules

- Never commit secrets, tokens, credentials, or machine-specific paths (home or temporary directories) in code, docs,
  tests, CI or commits. `scripts/ci/check-machine-paths.sh` rejects them locally and in CI, along with forbidden
  extension/module names that do not belong in this public core repository.
- This public core repository stays independent of optional extensions; extensions live in separate repositories and
  must not be named or linked here as crates.
- Do not import or copy the old TypeScript implementation as active code; archived behavior and fixtures are reference
  or golden inputs only.
- Supported platforms are macOS and Linux.
