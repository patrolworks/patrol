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

// ---------------- R2.7 engine architecture / repository policy ----------------

use std::collections::{BTreeMap, BTreeSet};

const ENGINE_ALLOWED_DEPS: [&str; 4] = ["patrol-contracts", "patrol-kernel", "hmac", "sha2"];
const WORKSPACE_MEMBERS: [&str; 7] = [
    "patrol-contracts",
    "patrol-kernel",
    "patrol-store",
    "patrol-auth",
    "patrol-engine",
    "patrol-server",
    "patrol-cli",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DepSection {
    Normal,
    NormalTable,
    Dev,
    Build,
    Target,
    Features,
    Other,
}

#[derive(Clone, Debug)]
struct ManifestDep {
    declared_name: String,
    section: DepSection,
    fields: BTreeMap<String, String>,
}

impl ManifestDep {
    fn package_name(&self) -> String {
        self.fields
            .get("package")
            .cloned()
            .unwrap_or_else(|| self.declared_name.clone())
    }
}

#[derive(Clone, Debug, Default)]
struct ParsedManifest {
    deps: Vec<ManifestDep>,
    features_section: bool,
    package_build_script: bool,
    duplicate_keys: Vec<String>,
}

fn quote_trimmed(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn split_top_level(value: &str, separator: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut depth = 0usize;
    for ch in value.chars() {
        if let Some(active) = quote {
            current.push(ch);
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
            '"' | '\'' => {
                quote = Some(ch);
                current.push(ch);
            }
            '{' | '[' => {
                depth += 1;
                current.push(ch);
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            _ if ch == separator && depth == 0 => {
                parts.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        parts.push(current.trim().to_string());
    }
    parts
}

fn parse_value_fields(value: &str) -> BTreeMap<String, String> {
    let trimmed = value.trim();
    let mut fields = BTreeMap::new();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        let inner = &trimmed[1..trimmed.len() - 1];
        for item in split_top_level(inner, ',') {
            if item.is_empty() {
                continue;
            }
            if let Some((key, raw)) = item.split_once('=') {
                fields.insert(quote_trimmed(key), quote_trimmed(raw));
            } else {
                fields.insert(item, String::new());
            }
        }
    } else {
        fields.insert("version".to_string(), quote_trimmed(trimmed));
    }
    fields
}

fn bracket_balance(line: &str) -> i32 {
    let mut balance = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in line.chars() {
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
            '{' | '[' => balance += 1,
            '}' | ']' => balance -= 1,
            _ => {}
        }
    }
    balance
}

fn logical_toml_lines(manifest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut balance = 0i32;
    for raw in manifest.lines() {
        let code = strip_toml_comment(raw).trim();
        if code.is_empty() {
            continue;
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(code);
        balance += bracket_balance(code);
        if balance <= 0 {
            out.push(std::mem::take(&mut current));
            balance = 0;
        }
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    out
}

fn classify_header(header: &str) -> (DepSection, Option<String>) {
    let trimmed = header
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    let parts: Vec<String> = split_top_level(trimmed, '.')
        .into_iter()
        .map(|part| quote_trimmed(&part).to_ascii_lowercase())
        .collect();
    if parts.is_empty() {
        return (DepSection::Other, None);
    }
    if parts[0] == "features" {
        return (DepSection::Features, None);
    }
    let dep_index = parts.iter().position(|part| {
        matches!(
            part.as_str(),
            "dependencies"
                | "dev-dependencies"
                | "build-dependencies"
                | "dev_dependencies"
                | "build_dependencies"
        )
    });
    let Some(index) = dep_index else {
        return (DepSection::Other, None);
    };
    let kind = parts[index].as_str();
    let section = if parts[..index].iter().any(|part| part == "target") {
        DepSection::Target
    } else if matches!(kind, "dev-dependencies" | "dev_dependencies") {
        DepSection::Dev
    } else if matches!(kind, "build-dependencies" | "build_dependencies") {
        DepSection::Build
    } else if index + 1 < parts.len() {
        return (DepSection::NormalTable, Some(parts[index + 1].clone()));
    } else {
        DepSection::Normal
    };
    (section, None)
}

fn parse_manifest(manifest: &str) -> ParsedManifest {
    let mut parsed = ParsedManifest::default();
    let mut current_section = DepSection::Other;
    let mut in_package = false;
    let mut current_table_dep: Option<String> = None;
    let mut table_deps: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut normal_deps: Vec<ManifestDep> = Vec::new();
    for line in logical_toml_lines(manifest) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') && !trimmed.starts_with("[[") {
            in_package = trimmed.trim_matches(&['[', ']'][..]).trim() == "package";
            let (section, table_dep) = classify_header(trimmed);
            current_section = section;
            current_table_dep = table_dep;
            if matches!(section, DepSection::Features) {
                parsed.features_section = true;
            }
            continue;
        }
        if trimmed.starts_with("[[") {
            current_section = DepSection::Other;
            in_package = false;
            current_table_dep = None;
            continue;
        }
        if in_package {
            if let Some((key, _)) = trimmed.split_once('=') {
                let key = quote_trimmed(key);
                if matches!(key.as_str(), "build" | "links") {
                    parsed.package_build_script = true;
                }
            }
            continue;
        }
        match current_section {
            DepSection::Normal => {
                if let Some((key, raw)) = trimmed.split_once('=') {
                    let name = quote_trimmed(key);
                    normal_deps.push(ManifestDep {
                        declared_name: name,
                        section: DepSection::Normal,
                        fields: parse_value_fields(raw),
                    });
                }
            }
            DepSection::NormalTable => {
                if let Some(name) = current_table_dep.clone() {
                    if let Some((key, raw)) = trimmed.split_once('=') {
                        table_deps
                            .entry(name)
                            .or_default()
                            .insert(quote_trimmed(key), quote_trimmed(raw));
                    }
                }
            }
            DepSection::Dev | DepSection::Build | DepSection::Target => {
                if let Some((key, raw)) = trimmed.split_once('=') {
                    parsed.deps.push(ManifestDep {
                        declared_name: quote_trimmed(key),
                        section: current_section,
                        fields: parse_value_fields(raw),
                    });
                }
            }
            DepSection::Features | DepSection::Other => {}
        }
    }
    for dep in normal_deps {
        if parsed
            .deps
            .iter()
            .any(|existing| existing.declared_name == dep.declared_name)
        {
            parsed.duplicate_keys.push(dep.declared_name.clone());
        }
        parsed.deps.push(dep);
    }
    for (name, fields) in table_deps {
        if parsed
            .deps
            .iter()
            .any(|existing| existing.declared_name == name)
        {
            parsed.duplicate_keys.push(name.clone());
        }
        parsed.deps.push(ManifestDep {
            declared_name: name,
            section: DepSection::NormalTable,
            fields,
        });
    }
    parsed
}

fn validate_engine_fields(
    name: &str,
    fields: &BTreeMap<String, String>,
    violations: &mut Vec<String>,
) {
    let expected_fields: &[(&str, &str)] = match name {
        "patrol-contracts" => &[("path", "../patrol-contracts")],
        "patrol-kernel" => &[("path", "../patrol-kernel")],
        "hmac" => &[("version", "=0.12.1"), ("default-features", "false")],
        "sha2" => &[("version", "=0.10.9")],
        _ => return,
    };
    for (key, value) in fields {
        if key == "features"
            || key == "package"
            || key == "optional"
            || key == "workspace"
            || key == "git"
            || key == "branch"
            || key == "tag"
            || key == "rev"
        {
            violations.push(format!(
                "engine dependency {name} uses forbidden field {key}"
            ));
            continue;
        }
        match expected_fields
            .iter()
            .find(|(expected, _)| *expected == key)
        {
            Some((_, expected_value)) if expected_value == value => {}
            _ => violations.push(format!(
                "engine dependency {name} has unexpected field {key}={value}"
            )),
        }
    }
    for (key, _) in expected_fields {
        if !fields.contains_key(*key) {
            violations.push(format!(
                "engine dependency {name} missing required field {key}"
            ));
        }
    }
}

fn engine_dependency_violations(manifest: &str) -> Vec<String> {
    let parsed = parse_manifest(manifest);
    let mut violations = Vec::new();
    if parsed.features_section {
        violations.push("engine manifest must not define [features]".to_string());
    }
    if parsed.package_build_script {
        violations.push("engine manifest must not declare build/links script".to_string());
    }
    for duplicate in &parsed.duplicate_keys {
        violations.push(format!("duplicate engine dependency entry: {duplicate}"));
    }
    let mut seen = BTreeSet::new();
    for dep in &parsed.deps {
        if dep.section != DepSection::Normal && dep.section != DepSection::NormalTable {
            violations.push(format!(
                "engine dependency {} in forbidden section {:?}",
                dep.declared_name, dep.section
            ));
            continue;
        }
        if !ENGINE_ALLOWED_DEPS.contains(&dep.declared_name.as_str()) {
            violations.push(format!(
                "engine dependency not in allowlist: {}",
                dep.declared_name
            ));
            continue;
        }
        if !seen.insert(dep.declared_name.clone()) {
            violations.push(format!(
                "duplicate engine dependency: {}",
                dep.declared_name
            ));
        }
        validate_engine_fields(&dep.declared_name, &dep.fields, &mut violations);
    }
    for allowed in ENGINE_ALLOWED_DEPS {
        if !seen.contains(allowed) {
            violations.push(format!(
                "engine dependency allowlist entry missing: {allowed}"
            ));
        }
    }
    violations
}

fn lock_packages(lock: &str) -> BTreeMap<String, (String, Vec<String>)> {
    let mut packages = BTreeMap::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut deps: Vec<String> = Vec::new();
    let mut in_deps = false;
    let mut flush =
        |name: &mut Option<String>, version: &mut Option<String>, deps: &mut Vec<String>| {
            if let Some(package_name) = name.take() {
                packages.insert(
                    package_name,
                    (version.take().unwrap_or_default(), std::mem::take(deps)),
                );
            }
            version.take();
            deps.clear();
        };
    for raw in lock.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            flush(&mut name, &mut version, &mut deps);
            in_deps = false;
            continue;
        }
        if in_deps {
            let mut chars = line.chars().peekable();
            while let Some(ch) = chars.next() {
                if ch == '"' {
                    let mut text = String::new();
                    for inner in chars.by_ref() {
                        if inner == '"' {
                            break;
                        }
                        text.push(inner);
                    }
                    deps.push(text);
                }
            }
            if line.contains(']') {
                in_deps = false;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = ") {
            name = Some(quote_trimmed(rest));
        } else if let Some(rest) = line.strip_prefix("version = ") {
            version = Some(quote_trimmed(rest));
        } else if let Some(rest) = line.strip_prefix("dependencies = ") {
            let rest = rest.trim();
            if let Some(stripped) = rest.strip_prefix('[') {
                in_deps = !rest.contains(']');
                let inner = stripped.strip_suffix(']').unwrap_or(stripped);
                for piece in split_top_level(inner, ',') {
                    let text = quote_trimmed(&piece);
                    if !text.is_empty() {
                        deps.push(text);
                    }
                }
                if rest.ends_with(']') {
                    in_deps = false;
                }
            }
        }
    }
    flush(&mut name, &mut version, &mut deps);
    packages
}

fn lock_dependency_violations(lock: &str) -> Vec<String> {
    let packages = lock_packages(lock);
    let mut violations = Vec::new();
    let get = |name: &str, violations: &mut Vec<String>| -> Vec<String> {
        match packages.get(name) {
            Some((_, deps)) => deps.clone(),
            None => {
                violations.push(format!("Cargo.lock missing workspace package {name}"));
                Vec::new()
            }
        }
    };
    let engine_deps: BTreeSet<String> = get("patrol-engine", &mut violations).into_iter().collect();
    let allowed: BTreeSet<String> = ENGINE_ALLOWED_DEPS.iter().map(|s| s.to_string()).collect();
    if engine_deps != allowed {
        violations.push(format!(
            "Cargo.lock patrol-engine deps must be exactly {allowed:?}, found {engine_deps:?}"
        ));
    }
    for (name, expected) in [("hmac", "0.12.1"), ("sha2", "0.10.9")] {
        match packages.get(name) {
            Some((version, _)) if version == expected => {}
            other => violations.push(format!(
                "Cargo.lock {name} version/shape invalid: {other:?}"
            )),
        }
    }
    for (crate_name, forbidden) in [
        ("patrol-store", "patrol-engine"),
        ("patrol-auth", "patrol-engine"),
        ("patrol-store", "patrol-server"),
        ("patrol-store", "patrol-cli"),
        ("patrol-auth", "patrol-server"),
        ("patrol-auth", "patrol-cli"),
    ] {
        let deps = get(crate_name, &mut violations);
        if deps.iter().any(|dep| dep == forbidden) {
            violations.push(format!(
                "Cargo.lock forbidden edge {crate_name} -> {forbidden}"
            ));
        }
    }
    let server_deps = get("patrol-server", &mut violations);
    if !server_deps.iter().any(|dep| dep == "patrol-engine") {
        violations.push("Cargo.lock patrol-server must depend on patrol-engine".to_string());
    }
    // Workspace dependency graph must remain acyclic (only workspace member edges).
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for member in WORKSPACE_MEMBERS {
        let deps = get(member, &mut violations);
        graph.insert(
            member.to_string(),
            deps.into_iter()
                .filter(|dep| WORKSPACE_MEMBERS.contains(&dep.as_str()))
                .collect(),
        );
    }
    fn visit(
        node: &str,
        graph: &BTreeMap<String, BTreeSet<String>>,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        violations: &mut Vec<String>,
    ) {
        if visited.contains(node) {
            return;
        }
        if !visiting.insert(node.to_string()) {
            violations.push(format!("workspace dependency cycle involving {node}"));
            return;
        }
        if let Some(deps) = graph.get(node) {
            for dep in deps {
                visit(dep, graph, visiting, visited, violations);
            }
        }
        visiting.remove(node);
        visited.insert(node.to_string());
    }
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    for member in WORKSPACE_MEMBERS {
        visit(member, &graph, &mut visiting, &mut visited, &mut violations);
    }
    violations
}

fn workspace_manifest_violations(manifests: &[(&str, &str)]) -> Vec<String> {
    let mut violations = Vec::new();
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut server_has_engine_normal = false;
    for (crate_name, manifest) in manifests {
        let parsed = parse_manifest(manifest);
        let mut edges = BTreeSet::new();
        for dep in &parsed.deps {
            let package = dep.package_name();
            if package.starts_with("patrol-") {
                edges.insert(package.clone());
            }
            if *crate_name == "patrol-engine" {
                // Engine dependency policy is validated by engine_dependency_violations; also
                // verify here so workspace graph mutants fail closed.
                if !ENGINE_ALLOWED_DEPS.contains(&package.as_str())
                    || !matches!(dep.section, DepSection::Normal | DepSection::NormalTable)
                {
                    violations.push(format!(
                        "engine graph edge forbidden: {} -> {package} ({:?})",
                        dep.declared_name, dep.section
                    ));
                }
            }
            if matches!(*crate_name, "patrol-store" | "patrol-auth")
                && matches!(
                    package.as_str(),
                    "patrol-engine" | "patrol-server" | "patrol-cli"
                )
            {
                violations.push(format!(
                    "forbidden reverse edge {crate_name} -> {package} (declared {})",
                    dep.declared_name
                ));
            }
            if *crate_name == "patrol-server"
                && dep.section == DepSection::Normal
                && package == "patrol-engine"
            {
                server_has_engine_normal = true;
            }
        }
        graph.insert((*crate_name).to_string(), edges);
    }
    if !server_has_engine_normal {
        violations.push("patrol-server must declare patrol-engine in [dependencies]".to_string());
    }
    // Cycle check across workspace edges.
    fn visit(
        node: &str,
        graph: &BTreeMap<String, BTreeSet<String>>,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        violations: &mut Vec<String>,
    ) {
        if visited.contains(node) {
            return;
        }
        if !visiting.insert(node.to_string()) {
            violations.push(format!("workspace manifest cycle involving {node}"));
            return;
        }
        if let Some(deps) = graph.get(node) {
            for dep in deps {
                if graph.contains_key(dep) {
                    visit(dep, graph, visiting, visited, violations);
                }
            }
        }
        visiting.remove(node);
        visited.insert(node.to_string());
    }
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    for member in WORKSPACE_MEMBERS {
        if graph.contains_key(member) {
            visit(member, &graph, &mut visiting, &mut visited, &mut violations);
        }
    }
    violations
}

fn strip_rust_comments_and_strings(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut index = 0usize;
    let mut block_depth = 0usize;
    while index < chars.len() {
        let current = chars[index];
        let next = chars.get(index + 1).copied();
        if block_depth > 0 {
            if current == '/' && next == Some('*') {
                block_depth += 1;
                index += 2;
            } else if current == '*' && next == Some('/') {
                block_depth -= 1;
                index += 2;
            } else {
                if current == '\n' {
                    out.push('\n');
                }
                index += 1;
            }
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
        // Raw strings r"..." / r#"..."# (and br#"..."#).
        let raw_prefix = if current == 'r' {
            Some(index + 1)
        } else if current == 'b' && next == Some('r') {
            Some(index + 2)
        } else {
            None
        };
        if let Some(mut cursor) = raw_prefix {
            let mut hashes = 0usize;
            while chars.get(cursor) == Some(&'#') {
                hashes += 1;
                cursor += 1;
            }
            if chars.get(cursor) == Some(&'"') {
                cursor += 1;
                while cursor < chars.len() {
                    if chars[cursor] == '"' {
                        let mut end_hashes = 0usize;
                        while chars.get(cursor + 1 + end_hashes) == Some(&'#') {
                            end_hashes += 1;
                        }
                        if end_hashes >= hashes {
                            cursor += 1 + hashes;
                            break;
                        }
                    }
                    if chars[cursor] == '\n' {
                        out.push('\n');
                    }
                    cursor += 1;
                }
                out.push(' ');
                index = cursor;
                continue;
            }
        }
        if current == '"' {
            index += 1;
            let mut escaped = false;
            while index < chars.len() {
                let ch = chars[index];
                if ch == '\n' {
                    out.push('\n');
                }
                index += 1;
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    break;
                }
            }
            out.push(' ');
            continue;
        }
        if current == '\'' {
            // Char/byte literal vs lifetime: only consume when a closing quote is adjacent.
            if next == Some('\\') {
                let mut cursor = index + 2;
                while cursor < chars.len() && chars[cursor] != '\'' {
                    cursor += 1;
                }
                if cursor < chars.len() {
                    index = cursor + 1;
                    out.push(' ');
                    continue;
                }
            } else if next.is_some() && chars.get(index + 2) == Some(&'\'') {
                index += 3;
                out.push(' ');
                continue;
            }
        }
        out.push(current);
        index += 1;
    }
    out
}

fn tokenize_rust(sanitized: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = sanitized.chars().collect();
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = index;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric() || chars[index] == '_')
            {
                index += 1;
            }
            tokens.push(chars[start..index].iter().collect());
            continue;
        }
        if ch == ':' && chars.get(index + 1) == Some(&':') {
            tokens.push("::".to_string());
            index += 2;
            continue;
        }
        if matches!(
            ch,
            '#' | '[' | ']' | '(' | ')' | '{' | '}' | '!' | '=' | ',' | ';'
        ) {
            tokens.push(ch.to_string());
            index += 1;
            continue;
        }
        index += 1;
    }
    tokens
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum IncludeKind {
    Code,
    Data,
}

#[derive(Clone, Debug)]
struct IncludeUse {
    kind: IncludeKind,
    literal: Option<String>,
    non_literal: bool,
}

fn skip_ws_and_comments(chars: &[char], mut index: usize) -> usize {
    loop {
        while index < chars.len() && chars[index].is_whitespace() {
            index += 1;
        }
        if chars.get(index) == Some(&'/') && chars.get(index + 1) == Some(&'/') {
            index += 2;
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            continue;
        }
        if chars.get(index) == Some(&'/') && chars.get(index + 1) == Some(&'*') {
            index += 2;
            let mut depth = 1usize;
            while index < chars.len() && depth > 0 {
                if chars[index] == '/' && chars.get(index + 1) == Some(&'*') {
                    depth += 1;
                    index += 2;
                } else if chars[index] == '*' && chars.get(index + 1) == Some(&'/') {
                    depth -= 1;
                    index += 2;
                } else {
                    index += 1;
                }
            }
            continue;
        }
        break;
    }
    index
}

fn parse_rust_string_literal(chars: &[char], start: usize) -> Option<(String, usize)> {
    let mut index = skip_ws_and_comments(chars, start);
    let mut byte_prefix = false;
    if chars.get(index) == Some(&'b') {
        byte_prefix = true;
        index += 1;
    }
    // Raw string r"..." / r#"..."# (and br#"..."#).
    if chars.get(index) == Some(&'r') {
        let mut cursor = index + 1;
        let mut hashes = 0usize;
        while chars.get(cursor) == Some(&'#') {
            hashes += 1;
            cursor += 1;
        }
        if chars.get(cursor) == Some(&'"') {
            cursor += 1;
            let content_start = cursor;
            while cursor < chars.len() {
                if chars[cursor] == '"' {
                    let mut end_hashes = 0usize;
                    while chars.get(cursor + 1 + end_hashes) == Some(&'#') {
                        end_hashes += 1;
                    }
                    if end_hashes >= hashes {
                        let text: String = chars[content_start..cursor].iter().collect();
                        return Some((text, cursor + 1 + hashes));
                    }
                }
                cursor += 1;
            }
            return None;
        }
        if byte_prefix {
            return None;
        }
    }
    if chars.get(index) == Some(&'"') {
        index += 1;
        let mut text = String::new();
        let mut escaped = false;
        while index < chars.len() {
            let ch = chars[index];
            index += 1;
            if escaped {
                text.push(match ch {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    '\\' => '\\',
                    '"' => '"',
                    other => other,
                });
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return Some((text, index));
            } else {
                text.push(ch);
            }
        }
    }
    None
}

fn normalize_include_path(source_file: &str, include: &str) -> Option<String> {
    if include.is_empty() || include.starts_with('/') || include.contains('\\') {
        return None;
    }
    let mut parts: Vec<&str> = source_file.split('/').collect();
    parts.pop();
    for segment in include.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn include_path_allowed(resolved: &str) -> bool {
    resolved.starts_with("crates/patrol-engine/src/")
        || resolved.starts_with("crates/patrol-engine/catalog/")
        || resolved.starts_with("conformance/kernel/fixtures/")
}

/// Scan source for `include!`/`include_str!`/`include_bytes!` invocations outside comments and
/// string literals, preserving the literal argument so paths can be resolved against `source_file`.
fn collect_include_uses(source: &str) -> Vec<IncludeUse> {
    let chars: Vec<char> = source.chars().collect();
    let mut uses = Vec::new();
    let mut index = 0usize;
    while index < chars.len() {
        let current = chars[index];
        let next = chars.get(index + 1).copied();
        if current == '/' && next == Some('/') {
            index += 2;
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            continue;
        }
        if current == '/' && next == Some('*') {
            index += 2;
            let mut depth = 1usize;
            while index < chars.len() && depth > 0 {
                if chars[index] == '/' && chars.get(index + 1) == Some(&'*') {
                    depth += 1;
                    index += 2;
                } else if chars[index] == '*' && chars.get(index + 1) == Some(&'/') {
                    depth -= 1;
                    index += 2;
                } else {
                    index += 1;
                }
            }
            continue;
        }
        let raw_prefix = if current == 'r' {
            Some(index + 1)
        } else if current == 'b' && next == Some('r') {
            Some(index + 2)
        } else {
            None
        };
        if let Some(mut cursor) = raw_prefix {
            let mut hashes = 0usize;
            while chars.get(cursor) == Some(&'#') {
                hashes += 1;
                cursor += 1;
            }
            if chars.get(cursor) == Some(&'"') {
                cursor += 1;
                while cursor < chars.len() {
                    if chars[cursor] == '"' {
                        let mut end_hashes = 0usize;
                        while chars.get(cursor + 1 + end_hashes) == Some(&'#') {
                            end_hashes += 1;
                        }
                        if end_hashes >= hashes {
                            cursor += 1 + hashes;
                            break;
                        }
                    }
                    cursor += 1;
                }
                index = cursor;
                continue;
            }
        }
        if current == '"' {
            index += 1;
            let mut escaped = false;
            while index < chars.len() {
                let ch = chars[index];
                index += 1;
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    break;
                }
            }
            continue;
        }
        if current == '\'' {
            if next == Some('\\') {
                let mut cursor = index + 2;
                while cursor < chars.len() && chars[cursor] != '\'' {
                    cursor += 1;
                }
                if cursor < chars.len() {
                    index = cursor + 1;
                    continue;
                }
            } else if next.is_some() && chars.get(index + 2) == Some(&'\'') {
                index += 3;
                continue;
            }
        }
        if current.is_ascii_alphabetic() || current == '_' {
            let start = index;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric() || chars[index] == '_')
            {
                index += 1;
            }
            let ident: String = chars[start..index].iter().collect();
            let kind = match ident.as_str() {
                "include" => Some(IncludeKind::Code),
                "include_str" | "include_bytes" => Some(IncludeKind::Data),
                _ => None,
            };
            let Some(kind) = kind else {
                continue;
            };
            if kind == IncludeKind::Code {
                // Forbid the identifier `include` in any position (direct call, `use … as`
                // alias, attribute, macro wrapper, or unusual delimiter).
                uses.push(IncludeUse {
                    kind,
                    literal: None,
                    non_literal: false,
                });
                continue;
            }
            let bang = skip_ws_and_comments(&chars, index);
            if chars.get(bang) != Some(&'!') {
                // `include_str`/`include_bytes` used as an identifier/import/alias outside a
                // direct macro invocation is forbidden too.
                uses.push(IncludeUse {
                    kind,
                    literal: None,
                    non_literal: true,
                });
                continue;
            }
            let open = skip_ws_and_comments(&chars, bang + 1);
            let delimiter = chars.get(open).copied();
            if !matches!(delimiter, Some('(') | Some('[') | Some('{')) {
                uses.push(IncludeUse {
                    kind,
                    literal: None,
                    non_literal: true,
                });
                continue;
            }
            let arg_start = skip_ws_and_comments(&chars, open + 1);
            match parse_rust_string_literal(&chars, arg_start) {
                Some((literal, after)) => {
                    uses.push(IncludeUse {
                        kind,
                        literal: Some(literal),
                        non_literal: false,
                    });
                    index = after;
                }
                None => {
                    uses.push(IncludeUse {
                        kind,
                        literal: None,
                        non_literal: true,
                    });
                    index = arg_start;
                }
            }
            continue;
        }
        index += 1;
    }
    uses
}

fn include_macro_violations(source_file: &str, source: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for used in collect_include_uses(source) {
        if used.kind == IncludeKind::Code {
            violations.push("forbidden engine include! macro".to_string());
            continue;
        }
        if used.non_literal {
            violations.push(
                "engine include_str/include_bytes identifier must be a direct literal macro call"
                    .to_string(),
            );
            continue;
        }
        let Some(literal) = used.literal else {
            violations.push(
                "engine include_str/include_bytes identifier must be a direct literal macro call"
                    .to_string(),
            );
            continue;
        };
        let Some(resolved) = normalize_include_path(source_file, &literal) else {
            violations.push("engine include path escapes allowed roots".to_string());
            continue;
        };
        if !include_path_allowed(&resolved) {
            violations.push(format!(
                "engine include path outside allowed roots: {resolved}"
            ));
        }
    }
    violations
}

fn attribute_path_violations(tokens: &[String]) -> Vec<String> {
    let mut violations = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        if tokens[index] == "#" {
            let mut cursor = index + 1;
            if tokens.get(cursor).map(String::as_str) == Some("!") {
                cursor += 1;
            }
            if tokens.get(cursor).map(String::as_str) == Some("[") {
                let mut depth = 0usize;
                cursor += 1;
                while cursor < tokens.len() {
                    match tokens[cursor].as_str() {
                        "[" => depth += 1,
                        "]" => {
                            if depth == 0 {
                                break;
                            }
                            depth -= 1;
                        }
                        "path" => {
                            violations.push(
                                "forbidden engine #[path]/cfg_attr(path) attribute".to_string(),
                            );
                        }
                        _ => {}
                    }
                    cursor += 1;
                }
                index = cursor;
                continue;
            }
        }
        index += 1;
    }
    violations
}

fn engine_import_violations_for(source_file: &str, source: &str) -> Vec<String> {
    const FORBIDDEN_CRATES: [&str; 19] = [
        "tokio",
        "rusqlite",
        "hyper",
        "hyper_util",
        "http_body_util",
        "serde",
        "serde_json",
        "getrandom",
        "rustix",
        "reqwest",
        "axum",
        "tower",
        "parking_lot",
        "async_std",
        "smol",
        "futures",
        "patrol_store",
        "patrol_server",
        "patrol_cli",
    ];
    const FORBIDDEN_STD_MODULES: [&str; 8] =
        ["fs", "net", "process", "time", "env", "thread", "os", "io"];
    const FORBIDDEN_TOKENS: [&str; 9] = [
        "unsafe",
        "WriteTxn",
        "StorePort",
        "EvidencePort",
        "Connection",
        "effect_gate",
        "patrol_auth",
        "unsafe_code",
        "Store",
    ];
    let mut sanitized = strip_rust_comments_and_strings(source);
    sanitized = sanitized.replace("#![forbid(unsafe_code)]", " ");
    let tokens = tokenize_rust(&sanitized);
    let mut violations = vec![];
    violations.extend(attribute_path_violations(&tokens));
    violations.extend(include_macro_violations(source_file, source));
    for token in &tokens {
        if FORBIDDEN_CRATES.contains(&token.as_str()) {
            violations.push(format!("forbidden engine crate/import: {token}"));
        }
        if FORBIDDEN_TOKENS.contains(&token.as_str()) {
            violations.push(format!("forbidden engine token: {token}"));
        }
    }
    for window in tokens.windows(3) {
        if window[0] == "std"
            && window[1] == "::"
            && FORBIDDEN_STD_MODULES.contains(&window[2].as_str())
        {
            violations.push(format!("forbidden engine std import: std::{}", window[2]));
        }
    }
    for (index, token) in tokens.iter().enumerate() {
        if token == "std"
            && tokens.get(index + 1).map(String::as_str) == Some("::")
            && tokens.get(index + 2).map(String::as_str) == Some("{")
        {
            let mut cursor = index + 3;
            while cursor < tokens.len() && tokens[cursor] != "}" && tokens[cursor] != ";" {
                if FORBIDDEN_STD_MODULES.contains(&tokens[cursor].as_str()) {
                    violations.push(format!(
                        "forbidden engine std group import: std::{{..{}..}}",
                        tokens[cursor]
                    ));
                }
                cursor += 1;
            }
        }
        if token == "extern" && tokens.get(index + 1).map(String::as_str) == Some("crate") {
            if let Some(crate_name) = tokens.get(index + 2) {
                if !matches!(
                    crate_name.as_str(),
                    "hmac" | "sha2" | "patrol_contracts" | "patrol_kernel"
                ) {
                    violations.push(format!("forbidden engine extern crate: {crate_name}"));
                }
            }
        }
    }
    violations.sort();
    violations.dedup();
    violations
}

fn engine_import_violations(source: &str) -> Vec<String> {
    engine_import_violations_for("crates/patrol-engine/src/lib.rs", source)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
    {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|value| value.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn actual_manifests() -> Vec<(String, String)> {
    WORKSPACE_MEMBERS
        .iter()
        .map(|member| {
            let manifest = read(&format!("crates/{member}/Cargo.toml"));
            ((*member).to_string(), manifest)
        })
        .collect()
}

#[test]
fn engine_dependency_allowlist_and_workspace_graph_are_enforced() {
    let manifests = actual_manifests();
    let engine_manifest = read("crates/patrol-engine/Cargo.toml");
    let violations = engine_dependency_violations(&engine_manifest);
    assert!(
        violations.is_empty(),
        "engine Cargo.toml violates allowlist: {violations:?}"
    );
    let manifest_pairs: Vec<(&str, &str)> = manifests
        .iter()
        .map(|(name, manifest)| (name.as_str(), manifest.as_str()))
        .collect();
    let graph_violations = workspace_manifest_violations(&manifest_pairs);
    assert!(
        graph_violations.is_empty(),
        "workspace dependency graph violations: {graph_violations:?}"
    );
    let lock = read("Cargo.lock");
    let lock_violations = lock_dependency_violations(&lock);
    assert!(
        lock_violations.is_empty(),
        "Cargo.lock dependency graph violations: {lock_violations:?}"
    );
    // server -> engine is the necessary direction and is present in source too.
    let server_manifest = read("crates/patrol-server/Cargo.toml");
    assert!(server_manifest.contains("patrol-engine = { path = \"../patrol-engine\" }"));
    assert!(read("crates/patrol-server/src/engine_core.rs").contains("patrol_engine::"));
    assert!(read("crates/patrol-server/src/ports.rs").contains("patrol_engine::"));
    for forbidden_source in [
        "crates/patrol-store/src/lib.rs",
        "crates/patrol-auth/src/lib.rs",
    ] {
        assert!(!read(forbidden_source).contains("patrol_engine"));
    }
}

#[test]
fn engine_dependency_manifest_mutants_are_rejected() {
    let valid = read("crates/patrol-engine/Cargo.toml");
    assert!(engine_dependency_violations(&valid).is_empty());
    for (label, mutant) in [
        (
            "normal forbidden dep",
            format!("{valid}\ntokio = \"=1.54.2\"\n"),
        ),
        (
            "forbidden path dep",
            valid.replace(
                "sha2 = \"=0.10.9\"",
                "sha2 = \"=0.10.9\"\npatrol-store = { path = \"../patrol-store\" }",
            ),
        ),
        (
            "dev dependency",
            format!("{valid}\n[dev-dependencies]\ntokio = \"=1.54.2\"\n"),
        ),
        (
            "build dependency",
            format!("{valid}\n[build-dependencies]\ncc = \"=1.0.0\"\n"),
        ),
        (
            "target dependency",
            format!("{valid}\n[target.'cfg(unix)'.dependencies]\ntokio = \"=1.54.2\"\n"),
        ),
        (
            "alias package",
            valid.replace(
                "sha2 = \"=0.10.9\"",
                "sha2 = \"=0.10.9\"\nfake = { package = \"hmac\", version = \"=0.12.1\" }",
            ),
        ),
        (
            "dependency features",
            valid.replace(
                "sha2 = \"=0.10.9\"",
                "sha2 = { version = \"=0.10.9\", features = [\"std\"] }",
            ),
        ),
        (
            "hmac extra features",
            valid.replace(
                "hmac = { version = \"=0.12.1\", default-features = false }",
                "hmac = { version = \"=0.12.1\", default-features = false, features = [\"std\"] }",
            ),
        ),
        (
            "optional dependency",
            valid.replace(
                "sha2 = \"=0.10.9\"",
                "sha2 = { version = \"=0.10.9\", optional = true }",
            ),
        ),
        (
            "workspace inheritance",
            valid.replace("sha2 = \"=0.10.9\"", "sha2 = { workspace = true }"),
        ),
        ("features table", format!("{valid}\n[features]\nfoo = []\n")),
        (
            "build script declaration",
            valid.replace(
                "name = \"patrol-engine\"",
                "name = \"patrol-engine\"\nbuild = \"build.rs\"",
            ),
        ),
        (
            "links declaration",
            valid.replace(
                "name = \"patrol-engine\"",
                "name = \"patrol-engine\"\nlinks = \"patrol\"",
            ),
        ),
        (
            "table dependency form",
            format!("{valid}\n[dependencies.patrol-store]\npath = \"../patrol-store\"\n"),
        ),
        ("wrong hmac version", valid.replace("=0.12.1", "=0.12.2")),
        ("wrong sha2 version", valid.replace("=0.10.9", "=0.10.10")),
        (
            "patrol-engine missing allowed sha2",
            valid.replace("sha2 = \"=0.10.9\"", ""),
        ),
    ] {
        let violations = engine_dependency_violations(&mutant);
        assert!(
            !violations.is_empty(),
            "{label}: engine manifest mutant must be rejected:\n{mutant}"
        );
    }
}

#[test]
fn workspace_and_lockfile_direction_mutants_are_rejected() {
    let manifests = actual_manifests();
    let base: Vec<(String, String)> = manifests;
    fn render(pairs: &[(String, String)]) -> Vec<(&str, &str)> {
        pairs
            .iter()
            .map(|(name, manifest)| (name.as_str(), manifest.as_str()))
            .collect()
    }
    let mutate = |crate_name: &str, replacement: &str| -> Vec<(String, String)> {
        base.iter()
            .map(|(name, manifest)| {
                if name == crate_name {
                    (name.clone(), replacement.to_string())
                } else {
                    (name.clone(), manifest.clone())
                }
            })
            .collect()
    };
    let raw: Vec<(&str, &str)> = render(&base);
    assert!(workspace_manifest_violations(&raw).is_empty());

    let store = base
        .iter()
        .find(|(name, _)| name == "patrol-store")
        .unwrap()
        .1
        .clone();
    let auth = base
        .iter()
        .find(|(name, _)| name == "patrol-auth")
        .unwrap()
        .1
        .clone();
    let server = base
        .iter()
        .find(|(name, _)| name == "patrol-server")
        .unwrap()
        .1
        .clone();

    // store -> engine normal, alias and dev dependency are all forbidden.
    for mutant in [
        format!("{store}\n[dev-dependencies]\npatrol-engine = {{ path = \"../patrol-engine\" }}\n"),
        format!("{store}\n[build-dependencies]\npatrol-engine = {{ path = \"../patrol-engine\" }}\n"),
        format!(
            "{store}\n[dependencies]\nrelabeled = {{ package = \"patrol-engine\", path = \"../patrol-engine\" }}\n"
        ),
        format!(
            "{store}\n[target.'cfg(unix)'.dependencies]\npatrol-engine = {{ path = \"../patrol-engine\" }}\n"
        ),
    ] {
        let pairs = mutate("patrol-store", &mutant);
        assert!(
            !workspace_manifest_violations(&render(&pairs)).is_empty(),
            "store->engine mutant must fail:\n{mutant}"
        );
    }
    // auth -> engine forbidden.
    let pairs = mutate(
        "patrol-auth",
        &format!("{auth}\n[dev-dependencies]\npatrol-engine = {{ path = \"../patrol-engine\" }}\n"),
    );
    assert!(!workspace_manifest_violations(&render(&pairs)).is_empty());
    // server -> engine must stay present in normal dependencies.
    let server_without_engine =
        server.replace("patrol-engine = { path = \"../patrol-engine\" }\n", "");
    let pairs = mutate("patrol-server", &server_without_engine);
    assert!(!workspace_manifest_violations(&render(&pairs)).is_empty());
    // store -> auth would close a cycle auth -> store.
    let pairs = mutate(
        "patrol-store",
        &format!("{store}\n[dev-dependencies]\npatrol-auth = {{ path = \"../patrol-auth\" }}\n"),
    );
    assert!(!workspace_manifest_violations(&render(&pairs)).is_empty());

    // Lockfile graph mutants.
    let lock = read("Cargo.lock");
    assert!(lock_dependency_violations(&lock).is_empty());
    let engine_block = "name = \"patrol-engine\"\nversion = \"0.1.0\"\ndependencies = [\n \"hmac\",\n \"patrol-contracts\",\n \"patrol-kernel\",\n \"sha2\",\n]";
    assert!(lock.contains(engine_block));
    for (label, mutant) in [
        (
            "lock engine extra dep",
            lock.replacen(engine_block, &engine_block.replace(" \"sha2\",", " \"sha2\",\n \"patrol-store\","), 1),
        ),
        (
            "lock store->engine",
            lock.replacen(
                "name = \"patrol-store\"\nversion = \"0.1.0\"\ndependencies = [\n",
                "name = \"patrol-store\"\nversion = \"0.1.0\"\ndependencies = [\n \"patrol-engine\",\n",
                1,
            ),
        ),
        (
            "lock auth->engine",
            lock.replacen(
                "name = \"patrol-auth\"\nversion = \"0.1.0\"\ndependencies = [\n",
                "name = \"patrol-auth\"\nversion = \"0.1.0\"\ndependencies = [\n \"patrol-engine\",\n",
                1,
            ),
        ),
        (
            "lock server missing engine",
            lock.replacen(" \"patrol-engine\",\n", "", 1),
        ),
        (
            "lock hmac pin drift",
            lock.replace("name = \"hmac\"\nversion = \"0.12.1\"", "name = \"hmac\"\nversion = \"0.12.2\""),
        ),
    ] {
        assert!(
            !lock_dependency_violations(&mutant).is_empty(),
            "{label}: lockfile mutant must be rejected"
        );
    }
}

#[test]
fn engine_source_imports_forbid_io_clock_crates_store_and_unsafe_mutants() {
    let mut files = Vec::new();
    collect_rs_files(&repo_root().join("crates/patrol-engine/src"), &mut files);
    files.sort();
    assert!(files.len() >= 8, "expected engine source files: {files:?}");
    let root = repo_root();
    for file in &files {
        let text = fs::read_to_string(file).unwrap();
        let relative = file
            .strip_prefix(&root)
            .unwrap_or(file)
            .to_string_lossy()
            .replace('\\', "/");
        let violations = engine_import_violations_for(&relative, &text);
        assert!(
            violations.is_empty(),
            "{} violates engine purity: {violations:?}",
            file.display()
        );
    }
    let lib = read("crates/patrol-engine/src/lib.rs");
    assert!(has_active_line(&lib, "#![forbid(unsafe_code)]"));
    assert!(
        !repo_root().join("crates/patrol-engine/build.rs").exists(),
        "patrol-engine must not ship a build.rs script"
    );
    for crate_name in ["patrol-store", "patrol-auth"] {
        let mut crate_files = Vec::new();
        collect_rs_files(
            &repo_root().join("crates").join(crate_name).join("src"),
            &mut crate_files,
        );
        crate_files.sort();
        for file in crate_files {
            let text = fs::read_to_string(&file).unwrap();
            let sanitized = strip_rust_comments_and_strings(&text);
            let tokens = tokenize_rust(&sanitized);
            for forbidden in ["patrol_engine", "patrol_server", "patrol_cli"] {
                assert!(
                    !tokens.iter().any(|token| token == forbidden),
                    "{} must not import {forbidden}",
                    file.display()
                );
            }
        }
    }
    let server_source = read("crates/patrol-server/src/engine_core.rs");
    assert!(server_source.contains("patrol_engine::decisions::"));
    assert!(server_source.contains("Store::write") || server_source.contains(".store.write("));
    // Synthetic forbidden imports/APIs must fail closed; comments/strings must not false-positive.
    for (label, source) in [
        ("std::fs", "use std::fs::File;\n"),
        ("std::net", "use std::net::TcpStream;\n"),
        ("std::process", "use std::process::Command;\n"),
        ("std::time", "use std::time::Instant;\n"),
        (
            "std::time SystemTime",
            "fn f() -> std::time::SystemTime { todo!() }\n",
        ),
        ("std::env", "use std::env;\n"),
        ("std::thread", "use std::thread;\n"),
        ("std::os", "use std::os::unix::fs::FileExt;\n"),
        ("std::io", "use std::io::Read;\n"),
        ("std group", "use std::{fs, net};\n"),
        ("tokio", "use tokio::runtime::Runtime;\n"),
        ("tokio direct", "fn f() { let _ = tokio::time::sleep; }\n"),
        ("rusqlite", "use rusqlite::Connection;\n"),
        ("hyper", "use hyper::Request;\n"),
        ("serde", "use serde::Serialize;\n"),
        ("getrandom", "pub fn f() { let _ = getrandom::fill; }\n"),
        ("patrol-store", "use patrol_store::Store;\n"),
        ("patrol-server", "use patrol_server::EngineCore;\n"),
        ("patrol-cli", "use patrol_cli::run;\n"),
        ("patrol-auth", "use patrol_auth::AuthError;\n"),
        ("store port", "pub trait StorePort {}\n"),
        ("evidence port", "pub trait EvidencePort {}\n"),
        ("write txn", "pub struct WriteTxn;\n"),
        ("connection", "pub struct Connection;\n"),
        ("effect gate", "pub static effect_gate: () = ();\n"),
        ("unsafe fn", "pub unsafe fn f() {}\n"),
        ("unsafe block", "pub fn f() { unsafe { } }\n"),
        ("extern forbidden", "extern crate tokio;\n"),
        (
            "path attribute",
            "#[path = \"../../patrol-store/src/zz_probe.rs\"]\nmod zz_probe;\n",
        ),
        (
            "path attribute raw string",
            "#[path = r#\"../../patrol-store/src/zz_probe.rs\"#]\nmod zz_probe;\n",
        ),
        (
            "cfg_attr path attribute",
            "#[cfg_attr(any(), path = \"../../patrol-store/src/zz_probe.rs\")]\nmod zz_probe;\n",
        ),
        (
            "include macro",
            "include!(\"../../patrol-store/src/zz_probe.rs\");\n",
        ),
        (
            "include_str outside engine",
            "pub const P: &str = include_str!(\"../../patrol-store/src/zz_probe.rs\");\n",
        ),
        (
            "include_bytes outside engine",
            "pub const P: &[u8] = include_bytes!(\"../../patrol-store/src/zz_probe.rs\");\n",
        ),
        (
            "include non-literal",
            "include!(concat!(\"../../patrol-store/src/\", \"zz_probe.rs\"));\n",
        ),
        (
            "include_str non-literal",
            "pub const P: &str = include_str!(concat!(\"../catalog/\", \"x\"));\n",
        ),
        (
            "include alias use",
            "use std::include as inc;\ninc!(\"../../patrol-store/src/zz_probe.rs\");\n",
        ),
        (
            "include brace delimiter",
            "mod zz { include!{\"../../patrol-store/src/zz_probe.rs\"} }\n",
        ),
        (
            "include bracket delimiter",
            "mod zz { include![\"../../patrol-store/src/zz_probe.rs\"]; }\n",
        ),
        (
            "include_str alias use",
            "use std::include_str as inc;\npub const P: &str = inc!(\"../../patrol-store/src/zz_probe.rs\");\n",
        ),
        (
            "include_bytes alias use",
            "use std::include_bytes as inc;\npub const P: &[u8] = inc!(\"../../patrol-store/src/zz_probe.rs\");\n",
        ),
        (
            "include_str identifier outside macro",
            "fn f() { let _ = include_str; }\n",
        ),
        (
            "include in attribute",
            "#[allow(include)]\nfn f() {}\n",
        ),
        (
            "include wrapper macro",
            "macro_rules! wrap { () => { include!(\"../../patrol-store/src/zz_probe.rs\") } }\nwrap!();\n",
        ),
    ] {
        assert!(
            !engine_import_violations(source).is_empty(),
            "{label}: forbidden engine source must fail:\n{source}"
        );
    }
    let benign = "// use std::fs::File; tokio rusqlite patrol_store\npub fn f() -> &'static str { \"std::fs tokio patrol_store unsafe\" }\n";
    assert!(
        engine_import_violations(benign).is_empty(),
        "comments/strings must not false-positive"
    );
    assert!(engine_import_violations("#![forbid(unsafe_code)]\npub fn f() {}\n").is_empty());
    assert!(engine_import_violations(
        "// #[path = \"../../x.rs\"] include!(\"../../x.rs\")\npub const S: &str = \"include!(x) #[path]\";\n"
    )
    .is_empty());
    // Approved R2.1.1 data includes stay allowed only inside engine crate/approved fixtures,
    // including the three call delimiters.
    assert!(engine_import_violations(
        "pub const C: &str = include_str!(\"../catalog/plugins/p/plugin.json\");\n"
    )
    .is_empty());
    assert!(engine_import_violations(
        "pub const C: &str = include_str! { \"../catalog/plugins/p/plugin.json\" };\n"
    )
    .is_empty());
    assert!(engine_import_violations(
        "pub const C: &[u8] = include_bytes![\"../catalog/plugins/p/plugin.json\"];\n"
    )
    .is_empty());
    let catalog = "crates/patrol-engine/src/catalog_data.rs";
    assert!(engine_import_violations_for(
        catalog,
        "pub const C: &str = include_str!(\"../../../conformance/kernel/fixtures/x.yaml\");\n"
    )
    .is_empty());
    for escaped in [
        "include_str!(\"../../../crates/patrol-store/src/zz_probe.rs\");\n",
        "include_bytes!(\"/etc/passwd\");\n",
        "include_str!(\"../../../../outside\");\n",
    ] {
        assert!(
            !engine_import_violations_for(catalog, escaped).is_empty(),
            "escaped include must fail: {escaped}"
        );
    }
}
