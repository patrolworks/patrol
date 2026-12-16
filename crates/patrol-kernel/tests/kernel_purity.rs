//! Integration tests for the pure kernel crate.

fn strip_rust_comments(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    let mut block_depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while index < chars.len() {
        let current = chars[index];
        let next = chars.get(index + 1).copied();
        if block_depth > 0 {
            if current == '/' && next == Some('*') {
                block_depth += 1;
                index += 2;
                continue;
            }
            if current == '*' && next == Some('/') {
                block_depth -= 1;
                index += 2;
                continue;
            }
            if current == '\n' {
                out.push('\n');
            }
            index += 1;
            continue;
        }
        if in_string {
            out.push(current);
            if escaped {
                escaped = false;
            } else if current == '\\' {
                escaped = true;
            } else if current == '"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if current == '/' && next == Some('/') {
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            continue;
        }
        if current == '/' && next == Some('*') {
            block_depth = 1;
            index += 2;
            continue;
        }
        if current == '"' {
            in_string = true;
            out.push(current);
            index += 1;
            continue;
        }
        out.push(current);
        index += 1;
    }
    out
}

fn has_active_line(source: &str, line: &str) -> bool {
    strip_rust_comments(source)
        .lines()
        .any(|entry| entry.trim() == line)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && active == '"' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '#' => return &line[..index],
            _ => {}
        }
    }
    line
}

fn dependency_violations(manifest: &str) -> Vec<String> {
    let dependency_keys = [
        "dependencies",
        "dev-dependencies",
        "dev_dependencies",
        "build-dependencies",
        "build_dependencies",
    ];
    let mut violations = Vec::new();
    let mut in_dependencies = false;
    for raw in manifest.lines() {
        let code = strip_toml_comment(raw).trim();
        if code.is_empty() {
            continue;
        }
        if code.starts_with('[') {
            if !code.starts_with("[[") && code.ends_with(']') {
                let inner = &code[1..code.len() - 1];
                let normalized: String = inner
                    .chars()
                    .filter(|ch| !ch.is_whitespace() && *ch != '"' && *ch != '\'')
                    .collect();
                in_dependencies = normalized
                    .split('.')
                    .any(|part| dependency_keys.contains(&part));
            } else {
                in_dependencies = false;
            }
            continue;
        }
        if in_dependencies {
            violations.push(code.to_string());
            continue;
        }
        if let Some((key, _)) = code.split_once('=') {
            let trimmed = key.trim().trim_matches('"').trim_matches('\'');
            if dependency_keys.contains(&trimmed) {
                violations.push(code.to_string());
            }
        }
    }
    violations
}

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
    let lib_source = include_str!("../src/lib.rs");
    assert!(
        has_active_line(lib_source, "#![no_std]"),
        "kernel must keep an active #![no_std] attribute"
    );
    assert!(
        has_active_line(lib_source, "#![forbid(unsafe_code)]"),
        "kernel must keep an active #![forbid(unsafe_code)] attribute"
    );
    assert!(
        has_active_line(lib_source, "extern crate alloc;"),
        "kernel must keep an active extern crate alloc;"
    );
    let code = strip_rust_comments(lib_source);
    assert!(!code.contains("std::"), "kernel must not reference std");
    assert!(
        !code.contains("unsafe {") && !code.contains("unsafe{"),
        "kernel must not contain unsafe blocks"
    );
    assert!(
        !code.contains("println!") && !code.contains("eprintln!"),
        "kernel must not print or do I/O"
    );
    let manifest = include_str!("../Cargo.toml");
    let violations = dependency_violations(manifest);
    assert!(
        violations.is_empty(),
        "kernel must not declare dependencies: {violations:?}"
    );
}

#[test]
fn commented_attributes_do_not_satisfy_purity() {
    let commented = "// #![no_std]\n/* #![forbid(unsafe_code)] */\n//! extern crate alloc;\n";
    assert!(!has_active_line(commented, "#![no_std]"));
    assert!(!has_active_line(commented, "#![forbid(unsafe_code)]"));
    assert!(!has_active_line(commented, "extern crate alloc;"));
    let active = "//! docs\n#![no_std]\n#![forbid(unsafe_code)]\nextern crate alloc;\n";
    assert!(has_active_line(active, "#![no_std]"));
    assert!(has_active_line(active, "#![forbid(unsafe_code)]"));
    assert!(has_active_line(active, "extern crate alloc;"));
    assert!(!has_active_line(
        "const ATTR: &str = \"#![no_std]\";\n",
        "#![no_std]"
    ));
}

#[test]
fn dependency_tables_in_every_form_are_rejected() {
    for manifest in [
        "[dependencies]\nio = \"0.1\"\n",
        "[dependencies.io]\npath = \"../io\"\n",
        "[dev-dependencies]\nfoo = \"1\"\n",
        "[dev-dependencies.foo]\npath = \"../foo\"\n",
        "[build-dependencies]\nbar = \"1\"\n",
        "[build-dependencies.bar]\npath = \"../bar\"\n",
        "[target.'cfg(unix)'.dependencies]\nio = \"0.1\"\n",
        "[target.'cfg(unix)'.dependencies.io]\npath = \"../io\"\n",
        "[\"dependencies\".\"io\"]\npath = \"../io\"\n",
        "dependencies = { io = \"0.1\" }\n",
    ] {
        assert!(
            !dependency_violations(manifest).is_empty(),
            "dependency table must be rejected:\n{manifest}"
        );
    }
    assert!(dependency_violations("[dependencies]\n# empty\n").is_empty());
    assert!(
        dependency_violations("[package]\nname = \"patrol-kernel\"\n[dependencies]\n").is_empty()
    );
}
