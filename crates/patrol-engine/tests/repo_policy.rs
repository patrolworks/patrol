//! Repository-level invariants checked by the normal workspace test run.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn read(relative: &str) -> String {
    let path = repo_root().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!("cannot read {}: {error}", path.display());
    })
}

#[test]
fn workspace_manifest_and_lockfile_cover_the_initial_crates() {
    let root_manifest = read("Cargo.toml");
    assert!(
        root_manifest.contains("resolver = \"2\""),
        "workspace must use Cargo resolver 2"
    );
    let toolchain = read("rust-toolchain.toml");
    assert!(
        toolchain.contains("channel = \"stable\""),
        "rust-toolchain.toml must pin the stable channel"
    );
    let members = [
        "patrol-contracts",
        "patrol-kernel",
        "patrol-store",
        "patrol-engine",
        "patrol-server",
        "patrol-cli",
    ];
    let lockfile = read("Cargo.lock");
    for member in members {
        let member_dir = repo_root().join("crates").join(member);
        assert!(
            member_dir.join("Cargo.toml").is_file(),
            "missing workspace member crate {member}"
        );
        assert!(
            root_manifest.contains(&format!("\"crates/{member}\"")),
            "workspace manifest must list crates/{member}"
        );
        assert!(
            lockfile.contains(&format!("name = \"{member}\"")),
            "Cargo.lock must contain the workspace member {member}"
        );
    }
}

#[test]
fn ci_workflow_enforces_the_quality_matrix_and_scanners() {
    let workflow = read(".github/workflows/ci.yml");
    for required in [
        "ubuntu-latest",
        "macos-latest",
        "cargo fmt --all -- --check",
        "cargo clippy --workspace --all-targets -- -D warnings",
        "cargo test --workspace --locked",
        "cargo build --workspace --locked",
        "scripts/ci/check-kernel-purity.sh",
        "scripts/ci/check-machine-paths.sh",
        "gitleaks",
        "rustup toolchain install stable",
    ] {
        assert!(
            workflow.contains(required),
            "CI workflow must contain: {required}"
        );
    }
}

#[test]
fn ci_scripts_are_executable_and_kernel_stays_pure() {
    for script in [
        "scripts/ci/check-kernel-purity.sh",
        "scripts/ci/check-machine-paths.sh",
    ] {
        let metadata = fs::metadata(repo_root().join(script))
            .unwrap_or_else(|error| panic!("missing {script}: {error}"));
        assert!(
            metadata.permissions().mode() & 0o111 != 0,
            "{script} must be executable"
        );
    }

    let kernel_lib = read("crates/patrol-kernel/src/lib.rs");
    assert!(kernel_lib.contains("#![no_std]"));
    assert!(kernel_lib.contains("#![forbid(unsafe_code)]"));
    assert!(kernel_lib.contains("extern crate alloc;"));
    assert!(!kernel_lib.contains("std::"));
    assert!(!kernel_lib.contains("unsafe {") && !kernel_lib.contains("unsafe{"));

    let kernel_manifest = read("crates/patrol-kernel/Cargo.toml");
    let dependencies = kernel_manifest
        .split("[dependencies]")
        .nth(1)
        .expect("kernel manifest must declare [dependencies]");
    for line in dependencies.lines() {
        let trimmed = line.trim();
        assert!(
            trimmed.is_empty() || trimmed.starts_with('#'),
            "kernel must not declare dependencies: {trimmed}"
        );
    }
}
