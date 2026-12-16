# patrol

Greenfield Rust implementation of the Patrol core. Planning, decisions, waves and cards live in the private
`patrolworks/patrol-logbook` repository; the historical TypeScript implementation is frozen in git history and is not
active code.

## Workspace

Cargo workspace (resolver 2, Rust toolchain pinned to 1.95.0 in `rust-toolchain.toml`):

| Crate | Path | Role in this foundation |
| --- | --- | --- |
| `patrol-contracts` | `crates/patrol-contracts` | Versioned contract placeholder plus the neutral golden conformance corpus harness (`conformance/`) |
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
