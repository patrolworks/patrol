//! Smoke tests for the `patrol` binary.

use std::process::Command;

#[test]
fn version_flag_prints_package_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .arg("--version")
        .output()
        .expect("run patrol --version");
    assert!(output.status.success(), "patrol --version must succeed");
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert_eq!(
        stdout.trim(),
        format!("patrol {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn unknown_flag_fails_with_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .arg("--not-a-flag")
        .output()
        .expect("run patrol with unknown flag");
    assert!(!output.status.success(), "unknown flag must fail");
    assert_eq!(output.status.code(), Some(2));
}
