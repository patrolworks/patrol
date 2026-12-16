//! Integration tests for the pure kernel crate.

#[test]
fn pure_stage_order_is_deterministic() {
    assert_eq!(
        patrol_kernel::ordered_stages(),
        vec!["spec", "plan", "build"]
    );
    assert_eq!(
        patrol_kernel::ordered_stages(),
        patrol_kernel::ordered_stages()
    );
}

#[test]
fn kernel_source_keeps_purity_contract() {
    let lib = include_str!("../src/lib.rs");
    assert!(lib.contains("#![no_std]"), "kernel must stay no_std");
    assert!(
        lib.contains("#![forbid(unsafe_code)]"),
        "kernel must forbid unsafe code"
    );
    assert!(
        lib.contains("extern crate alloc;"),
        "kernel must declare extern crate alloc"
    );
    assert!(!lib.contains("std::"), "kernel must not reference std");
    assert!(
        !lib.contains("unsafe {") && !lib.contains("unsafe{"),
        "kernel must not contain unsafe blocks"
    );
    let manifest = include_str!("../Cargo.toml");
    let deps = manifest
        .split("[dependencies]")
        .nth(1)
        .expect("kernel manifest must declare [dependencies]");
    for line in deps.lines() {
        let trimmed = line.trim();
        assert!(
            trimmed.is_empty() || trimmed.starts_with('#'),
            "kernel must not declare dependencies: {trimmed}"
        );
    }
}
