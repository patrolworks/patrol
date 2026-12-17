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

fn strip_yaml_comment(line: &str) -> &str {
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

const ALLOWED_PLATFORM_GUARD: &str = "if: runner.os == 'Linux'";
const ALLOWED_PLATFORM_GUARD_LINE: &str = "        if: runner.os == 'Linux'";

fn ci_policy_violations(workflow: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (index, raw) in workflow.lines().enumerate() {
        let raw_trimmed = raw.trim();
        let code = strip_yaml_comment(raw).trim();
        if code.is_empty() {
            continue;
        }
        let compact: String = code
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        if compact.contains("continue-on-error") {
            violations.push(format!(
                "line {}: continue-on-error is forbidden in ci.yml",
                index + 1
            ));
        }
        if compact.contains("self-hosted") {
            violations.push(format!(
                "line {}: self-hosted runners are forbidden in ci.yml",
                index + 1
            ));
        }
        let key_candidate = compact.trim_start_matches('-');
        let unquoted = key_candidate
            .strip_prefix("\"if\"")
            .or_else(|| key_candidate.strip_prefix("'if'"))
            .or_else(|| key_candidate.strip_prefix("if"));
        if let Some(rest) = unquoted {
            if rest.trim_start().starts_with(':') && raw != ALLOWED_PLATFORM_GUARD_LINE {
                violations.push(format!(
                    "line {}: any if condition is forbidden in ci.yml except the exact 8-space step-level platform guard (found: {raw_trimmed})",
                    index + 1
                ));
            }
        }
    }
    violations
}

fn has_exact_run(workflow: &str, command: &str) -> bool {
    let expected = format!("run: {command}");
    workflow.lines().any(|line| line.trim() == expected)
}

fn has_exact_line(workflow: &str, expected: &str) -> bool {
    workflow.lines().any(|line| line.trim() == expected)
}

fn ci_matrix_violations(workflow: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for required in [
        "os: [ubuntu-latest, macos-latest]",
        "fail-fast: false",
        "name: check (${{ matrix.os }})",
        "runs-on: ${{ matrix.os }}",
    ] {
        if !has_exact_line(workflow, required) {
            violations.push(format!("ci.yml must contain exact line: {required}"));
        }
    }
    violations
}

fn ci_step_blocks(workflow: &str) -> Vec<(String, Vec<String>)> {
    let mut steps: Vec<(String, Vec<String>)> = Vec::new();
    for raw in workflow.lines() {
        if let Some(rest) = raw.strip_prefix("      - name:") {
            steps.push((rest.trim().to_string(), Vec::new()));
            continue;
        }
        if let Some((_, attrs)) = steps.last_mut() {
            if let Some(rest) = raw.strip_prefix("        ") {
                if !rest.is_empty() && !rest.starts_with(' ') {
                    attrs.push(rest.to_string());
                }
            }
        }
    }
    steps
}

fn ci_platform_guard_violations(workflow: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let steps = ci_step_blocks(workflow);
    let expected = [
        ("Checkout", false),
        ("Install Rust toolchain", false),
        ("Format", false),
        ("Clippy", false),
        ("Test", false),
        ("Build", false),
        ("CLI version smoke", false),
        ("Install kernel target", true),
        ("Kernel purity", true),
        ("Kernel no_std check", true),
        ("Machine paths", true),
        ("Install gitleaks (pinned, checksum verified)", true),
        ("Gitleaks self-test", true),
        ("Gitleaks tree", true),
        ("Gitleaks range", true),
    ];
    if steps.len() != expected.len() {
        violations.push(format!(
            "ci.yml must define exactly {} steps, found {}",
            expected.len(),
            steps.len()
        ));
    }
    for (index, (name, attrs)) in steps.iter().enumerate() {
        let Some((expected_name, linux_only)) = expected.get(index) else {
            violations.push(format!("unexpected extra step: {name}"));
            continue;
        };
        if name != expected_name {
            violations.push(format!(
                "step {}: expected {expected_name}, found {name}",
                index + 1
            ));
        }
        let guards: Vec<&str> = attrs
            .iter()
            .filter_map(|attr| -> Option<&str> {
                let raw_attr = attr.as_str();
                let code = strip_yaml_comment(raw_attr).trim();
                let compact: String = code
                    .chars()
                    .filter(|ch| !ch.is_whitespace())
                    .collect::<String>()
                    .to_ascii_lowercase();
                let key_candidate = compact.trim_start_matches('-');
                let unquoted = key_candidate
                    .strip_prefix("\"if\"")
                    .or_else(|| key_candidate.strip_prefix("'if'"))
                    .or_else(|| key_candidate.strip_prefix("if"));
                unquoted.and_then(|rest| rest.trim_start().starts_with(':').then_some(raw_attr))
            })
            .collect();
        if *linux_only {
            if guards != vec![ALLOWED_PLATFORM_GUARD] {
                violations.push(format!(
                    "step '{name}' must have exactly {ALLOWED_PLATFORM_GUARD}, found {guards:?}"
                ));
            }
        } else if !guards.is_empty() {
            violations.push(format!(
                "step '{name}' must not have an if condition, found {guards:?}"
            ));
        }
    }
    violations
}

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
fn workspace_manifest_and_lockfile_cover_the_initial_crates() {
    let root_manifest = read("Cargo.toml");
    assert!(
        root_manifest.contains("resolver = \"2\""),
        "workspace must use Cargo resolver 2"
    );
    let toolchain = read("rust-toolchain.toml");
    assert!(
        has_exact_line(&toolchain, "channel = \"1.95.0\""),
        "rust-toolchain.toml must pin Rust 1.95.0"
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
    for command in [
        "cargo fmt --all -- --check",
        "cargo clippy --workspace --all-targets -- -D warnings",
        "cargo test --workspace --locked",
        "cargo build --workspace --locked",
        "cargo check -p patrol-kernel --target thumbv7em-none-eabi --locked",
        "bash scripts/ci/check-kernel-purity.sh",
        "bash scripts/ci/check-machine-paths.sh",
    ] {
        assert!(
            has_exact_run(&workflow, command),
            "CI workflow must have an exact run line: run: {command}"
        );
    }
    for required in [
        "os: [ubuntu-latest, macos-latest]",
        "rustup toolchain install 1.95.0 --profile minimal --component rustfmt --component clippy",
        "rustup default 1.95.0",
        "- name: Install kernel target",
        "run: rustup target add thumbv7em-none-eabi --toolchain 1.95.0",
        "if: runner.os == 'Linux'",
        "out=\"$(cargo run --quiet --locked -p patrol-cli -- --version)\"",
        "- name: Gitleaks self-test",
        "- name: Gitleaks tree",
        "- name: Gitleaks range",
        "\"$RUNNER_TEMP/gitleaks/gitleaks\" dir . --config .gitleaks.toml --redact --no-banner --exit-code 1",
        "\"$RUNNER_TEMP/gitleaks/gitleaks\" git . --config .gitleaks.toml --log-opts=\"$range\" --redact --no-banner --exit-code 1",
    ] {
        assert!(
            has_exact_line(&workflow, required),
            "CI workflow must contain the exact line: {required}"
        );
    }
    assert!(
        !workflow.lines().any(|line| {
            line.trim_start()
                .starts_with("rustup toolchain install 1.95.0")
                && line.contains("--target")
        }),
        "toolchain install must not embed --target"
    );
    let matrix_violations = ci_matrix_violations(&workflow);
    assert!(
        matrix_violations.is_empty(),
        "CI matrix/job invariants changed: {matrix_violations:?}"
    );
    let guard_violations = ci_platform_guard_violations(&workflow);
    assert!(
        guard_violations.is_empty(),
        "CI platform guards are wrong: {guard_violations:?}"
    );
    // Negative guards: Linux-only steps require the exact guard; behavior steps forbid any guard.
    let missing_guard = workflow.replacen(
        "      - name: Kernel purity\n        if: runner.os == 'Linux'\n",
        "      - name: Kernel purity\n",
        1,
    );
    assert!(!ci_platform_guard_violations(&missing_guard).is_empty());
    let wrong_guard = workflow.replacen(
        "        if: runner.os == 'Linux'",
        "        if: runner.os == 'Windows'",
        1,
    );
    assert!(!ci_platform_guard_violations(&wrong_guard).is_empty());
    let behavior_guard = workflow.replacen(
        "      - name: Format\n",
        "      - name: Format\n        if: runner.os == 'Linux'\n",
        1,
    );
    assert!(!ci_platform_guard_violations(&behavior_guard).is_empty());
    let trailing_guard = workflow.replacen(
        "        if: runner.os == 'Linux'",
        "        if: runner.os == 'Linux' ",
        1,
    );
    assert!(!ci_platform_guard_violations(&trailing_guard).is_empty());
    assert!(!ci_policy_violations(&trailing_guard).is_empty());
    // Job-level guard at 4 spaces (and every non-step indentation) is refused even when the
    // text equals the allowed guard; only the exact 8-space step-level line is allowed.
    let job_level_guard = "jobs:\n  check:\n    if: runner.os == 'Linux'\n    steps:\n      - name: Checkout\n        run: x\n";
    let job_violations = ci_policy_violations(job_level_guard);
    assert!(
        job_violations
            .iter()
            .any(|violation| violation.contains("step-level platform guard")),
        "{job_violations:?}"
    );
    let step_level_guard = "jobs:\n  check:\n    steps:\n      - name: Checkout\n        if: runner.os == 'Linux'\n        run: x\n";
    assert!(ci_policy_violations(step_level_guard).is_empty());
}

#[test]
fn ci_policy_rejects_disabled_or_soft_steps() {
    let workflow = read(".github/workflows/ci.yml");
    let violations = ci_policy_violations(&workflow);
    assert!(
        violations.is_empty(),
        "ci.yml must not disable steps or use continue-on-error: {violations:?}"
    );

    for (synthetic, expected) in [
        ("      - if: false\n", "any if condition"),
        ("      - \"if\": false\n", "any if condition"),
        ("      - 'if': 0\n", "any if condition"),
        ("        if: ${{ 1 == 2 }}\n", "any if condition"),
        ("        if: ${{ false && true }}\n", "any if condition"),
        ("        if: github.ref == 'x'\n", "any if condition"),
        ("        if: >-\n          false\n", "any if condition"),
        ("        continue-on-error: true\n", "continue-on-error"),
        ("        continue-on-error: false\n", "continue-on-error"),
        ("      - if: false # sneaky\n", "any if condition"),
        (
            "        if: runner.os == 'Linux' && false\n",
            "any if condition",
        ),
        ("        if: runner.os == 'Windows'\n", "any if condition"),
        (
            "        if: ${{ runner.os == 'Linux' }}\n",
            "any if condition",
        ),
        (
            "        if: >-\n          runner.os == 'Linux'\n",
            "any if condition",
        ),
        ("        if : runner.os == 'Linux'\n", "any if condition"),
        ("        \"if\": runner.os == 'Linux'\n", "any if condition"),
        (
            "        if: runner.os == 'Linux' # sneaky\n",
            "any if condition",
        ),
        ("        runs-on: [self-hosted, linux]\n", "self-hosted"),
        ("  if: runner.os == 'Linux'\n", "step-level platform guard"),
        (
            "    if: runner.os == 'Linux'\n",
            "step-level platform guard",
        ),
        (
            "      if: runner.os == 'Linux'\n",
            "step-level platform guard",
        ),
        (
            "       if: runner.os == 'Linux'\n",
            "step-level platform guard",
        ),
        (
            "         if: runner.os == 'Linux'\n",
            "step-level platform guard",
        ),
        (
            "      - if: runner.os == 'Linux'\n",
            "step-level platform guard",
        ),
        (
            "        - if: runner.os == 'Linux'\n",
            "step-level platform guard",
        ),
        ("\tif: runner.os == 'Linux'\n", "step-level platform guard"),
        (
            "        if:  runner.os == 'Linux'\n",
            "step-level platform guard",
        ),
        (
            "        if: runner.os == 'Linux' \n",
            "step-level platform guard",
        ),
        (
            "        if: runner.os == 'Linux'\t\n",
            "step-level platform guard",
        ),
        (
            "        if: runner.os == 'Linux' # trailing\n",
            "step-level platform guard",
        ),
        (
            "        if: runner.os == 'Linux' && false\n",
            "step-level platform guard",
        ),
        (
            "        if: runner.os == 'MacOS'\n",
            "step-level platform guard",
        ),
        (
            "        \"if\": runner.os == 'Linux'\n",
            "step-level platform guard",
        ),
        (
            "        if : runner.os == 'Linux'\n",
            "step-level platform guard",
        ),
        (
            "        if: ${{ runner.os == 'Linux' }}\n",
            "any if condition",
        ),
        (
            "        if: >-\n          runner.os == 'Linux'\n",
            "step-level platform guard",
        ),
    ] {
        let violations = ci_policy_violations(synthetic);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains(expected)),
            "synthetic CI line must be refused ({expected}): {synthetic:?}"
        );
    }
    assert!(ci_policy_violations("        if: runner.os == 'Linux'\n").is_empty());
    assert!(ci_policy_violations("      # if: false\n").is_empty());
    assert!(
        ci_policy_violations("      run: |\n        if [ -z x ]; then echo y; fi\n").is_empty()
    );
    // Altered/softened matrix shapes must be rejected.
    let altered_matrix = "jobs:\n  check:\n    name: check (${{ matrix.os }})\n    strategy:\n      fail-fast: false\n      matrix:\n        os: [ubuntu-latest, macos-latest, windows-latest]\n    runs-on: ${{ matrix.os }}\n";
    let matrix_violations = ci_matrix_violations(altered_matrix);
    assert!(
        matrix_violations
            .iter()
            .any(|violation| violation.contains("os: [ubuntu-latest, macos-latest]")),
        "altered matrix must be refused: {matrix_violations:?}"
    );
    let soft_fail = "jobs:\n  check:\n    name: check (${{ matrix.os }})\n    strategy:\n      fail-fast: true\n      matrix:\n        os: [ubuntu-latest, macos-latest]\n    runs-on: ${{ matrix.os }}\n";
    let soft_violations = ci_matrix_violations(soft_fail);
    assert!(
        soft_violations
            .iter()
            .any(|violation| violation.contains("fail-fast: false")),
        "non-false fail-fast must be refused: {soft_violations:?}"
    );
}

#[test]
fn ci_policy_rejects_neutralized_steps() {
    let neutralized = "        run: echo skip # cargo fmt --all -- --check\n";
    assert!(!has_exact_run(neutralized, "cargo fmt --all -- --check"));
    assert!(!has_exact_run(
        "        run: cargo fmt --all\n",
        "cargo fmt --all -- --check"
    ));
    assert!(has_exact_run(
        "        run: cargo fmt --all -- --check\n",
        "cargo fmt --all -- --check"
    ));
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
    assert!(has_active_line(&kernel_lib, "#![no_std]"));
    assert!(has_active_line(&kernel_lib, "#![forbid(unsafe_code)]"));
    assert!(has_active_line(&kernel_lib, "extern crate alloc;"));
    let code = strip_rust_comments(&kernel_lib);
    assert!(!code.contains("std::"));
    assert!(!code.contains("unsafe {") && !code.contains("unsafe{"));
    assert!(!code.contains("println!") && !code.contains("eprintln!"));

    let kernel_manifest = read("crates/patrol-kernel/Cargo.toml");
    let violations = dependency_violations(&kernel_manifest);
    assert!(
        violations.is_empty(),
        "kernel must not declare dependencies: {violations:?}"
    );
}

#[test]
fn purity_parsers_reject_comment_and_dependency_evasions() {
    assert!(!has_active_line("// #![no_std]\n", "#![no_std]"));
    assert!(!has_active_line("/* #![no_std] */\n", "#![no_std]"));
    assert!(!has_active_line(
        "/* outer /* inner */ #![no_std] */\n",
        "#![no_std]"
    ));
    assert!(!has_active_line(
        "const ATTR: &str = \"#![no_std]\";\n",
        "#![no_std]"
    ));
    assert!(has_active_line("#![no_std]\n", "#![no_std]"));
    for manifest in [
        "[dependencies]\nio = \"0.1\"\n",
        "[dependencies.io]\npath = \"../io\"\n",
        "[dev-dependencies.io]\npath = \"../io\"\n",
        "[build-dependencies.io]\npath = \"../io\"\n",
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
}
