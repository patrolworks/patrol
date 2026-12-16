//! Pure kernel gates: heading/requirement/diff checks, patch/checks/fact gates and all-nine runner.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::rubric::Rubric;
use crate::value::is_js_whitespace;

/// Check state vocabulary for `required_checks_pass`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckState {
    Success,
    Failure,
    Pending,
    Infra,
}

impl CheckState {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckState::Success => "success",
            CheckState::Failure => "failure",
            CheckState::Pending => "pending",
            CheckState::Infra => "infra",
        }
    }

    pub fn parse(text: &str) -> Option<CheckState> {
        match text {
            "success" => Some(CheckState::Success),
            "failure" => Some(CheckState::Failure),
            "pending" => Some(CheckState::Pending),
            "infra" => Some(CheckState::Infra),
            _ => None,
        }
    }
}

/// One gate result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateResult {
    pub id: String,
    pub passed: bool,
    pub detail: String,
}

impl GateResult {
    pub fn new(id: impl Into<String>, passed: bool, detail: impl Into<String>) -> Self {
        GateResult {
            id: id.into(),
            passed,
            detail: detail.into(),
        }
    }
}

/// Facts available to the gates for one candidate artifact.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ArtifactFacts<'a> {
    pub text: &'a str,
    pub patch_applies: Option<bool>,
    pub checks: Option<CheckState>,
    pub contract_valid: Option<bool>,
    pub requirements_covered: Option<bool>,
    pub tasks_have_tests: Option<bool>,
}

/// Gate execution failure (unknown gate id in a manually built rubric).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateError {
    pub message: String,
}

impl GateError {
    pub fn new(message: impl Into<String>) -> Self {
        GateError {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl core::fmt::Display for GateError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(&self.message)
    }
}

fn is_line_terminator(ch: char) -> bool {
    matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

fn is_line_start(chars: &[char], index: usize) -> bool {
    index == 0 || is_line_terminator(chars[index - 1])
}

fn starts_with(chars: &[char], index: usize, needle: &str) -> bool {
    for (position, expected) in (index..).zip(needle.chars()) {
        if chars.get(position) != Some(&expected) {
            return false;
        }
    }
    true
}

/// Match `^#{1,3}\s+(.+?)\s*$` at one line start; returns (end, capture).
fn match_heading(chars: &[char], start: usize) -> Option<(usize, String)> {
    if !is_line_start(chars, start) {
        return None;
    }
    let mut index = start;
    let mut hashes = 0;
    while index < chars.len() && chars[index] == '#' && hashes < 3 {
        hashes += 1;
        index += 1;
    }
    if hashes == 0 || index >= chars.len() || !is_js_whitespace(chars[index]) {
        return None;
    }
    let whitespace_start = index;
    while index < chars.len() && is_js_whitespace(chars[index]) {
        index += 1;
    }
    let whitespace_len = index - whitespace_start;
    // `\s+` is greedy but may give back whitespace so `(.+?)` can capture trailing spaces
    // (reference `"#  "` captures one space).
    for kept in (1..=whitespace_len).rev() {
        let capture_start = whitespace_start + kept;
        let mut capture_end = capture_start;
        while capture_end < chars.len() {
            let ch = chars[capture_end];
            if is_line_terminator(ch) {
                break;
            }
            capture_end += 1;
            if capture_end <= capture_start {
                continue;
            }
            // `(.+?)` lazy: try \s*$ with greedy whitespace and backtracking.
            let mut whitespace_end = capture_end;
            while whitespace_end < chars.len() && is_js_whitespace(chars[whitespace_end]) {
                whitespace_end += 1;
            }
            let mut end = whitespace_end;
            loop {
                let dollar =
                    end == chars.len() || (end < chars.len() && is_line_terminator(chars[end]));
                if dollar {
                    let capture: String = chars[capture_start..capture_end].iter().collect();
                    return Some((end, capture));
                }
                if end == capture_end {
                    break;
                }
                end -= 1;
                // Only positions inside the whitespace run are valid backtracking points.
                if end < capture_start {
                    break;
                }
            }
        }
    }
    None
}

fn match_requirement(chars: &[char], start: usize) -> Option<(usize, String)> {
    if !is_line_start(chars, start) {
        return None;
    }
    let mut index = start;
    while index < chars.len() && is_js_whitespace(chars[index]) {
        index += 1;
    }
    if index < chars.len() && matches!(chars[index], '-' | '*') {
        let marker = index;
        let mut next = index + 1;
        let mut whitespace = 0usize;
        while next < chars.len() && is_js_whitespace(chars[next]) {
            next += 1;
            whitespace += 1;
        }
        if whitespace > 0 {
            index = next;
        } else {
            index = marker;
        }
    }
    if index + 1 < chars.len() && chars[index] == '*' && chars[index + 1] == '*' {
        index += 2;
    }
    if index >= chars.len() || chars[index] != 'R' {
        return None;
    }
    index += 1;
    let digits_start = index;
    while index < chars.len() && chars[index].is_ascii_digit() {
        index += 1;
    }
    if index == digits_start {
        return None;
    }
    let capture: String = chars[digits_start - 1..index].iter().collect();
    if index + 1 < chars.len() && chars[index] == '*' && chars[index + 1] == '*' {
        index += 2;
    }
    while index < chars.len() && is_js_whitespace(chars[index]) {
        index += 1;
    }
    if index < chars.len() && matches!(chars[index], ':' | '.' | ')') {
        Some((index + 1, capture))
    } else {
        None
    }
}

/// Extract heading section names lowercased (matching the reference `HEADING` regex).
pub fn heading_sections(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut sections = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if let Some((end, capture)) = match_heading(&chars, index) {
            sections.push(capture.to_lowercase());
            index = if end > index { end } else { index + 1 };
        } else {
            index += 1;
        }
    }
    sections
}

/// `required_sections` gate.
pub fn sections_gate(text: &str, required: &[String]) -> GateResult {
    let have = heading_sections(text);
    let missing: Vec<String> = required
        .iter()
        .filter(|section| {
            let lowered = section.to_lowercase();
            !have.iter().any(|entry| entry == &lowered)
        })
        .cloned()
        .collect();
    let passed = missing.is_empty();
    let detail = if passed {
        String::new()
    } else {
        format!("missing: {}", missing.join(", "))
    };
    GateResult::new("required_sections", passed, detail)
}

/// Requirement ids sorted numerically (stable; matching reference `requirementIds`).
pub fn requirement_ids(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut seen: Vec<String> = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if let Some((end, capture)) = match_requirement(&chars, index) {
            if !seen.iter().any(|entry| entry == &capture) {
                seen.push(capture);
            }
            index = if end > index { end } else { index + 1 };
        } else {
            index += 1;
        }
    }
    let numeric = |id: &str| -> f64 {
        id.get(1..)
            .and_then(|digits| digits.parse::<f64>().ok())
            .unwrap_or(f64::INFINITY)
    };
    seen.sort_by(|left, right| {
        let left_value = numeric(left);
        let right_value = numeric(right);
        if left_value < right_value {
            core::cmp::Ordering::Less
        } else if left_value > right_value {
            core::cmp::Ordering::Greater
        } else {
            core::cmp::Ordering::Equal
        }
    });
    seen
}

/// `requirement_ids` gate.
pub fn requirements_gate(text: &str) -> GateResult {
    let ids = requirement_ids(text);
    let passed = !ids.is_empty();
    GateResult::new(
        "requirement_ids",
        passed,
        if passed {
            ""
        } else {
            "no requirement written as `R1: ...`"
        },
    )
}

/// `max_size` gate (UTF-8 byte length).
pub fn max_size_gate(text: &str, max_bytes: Option<i64>) -> GateResult {
    let bytes = text.len() as i64;
    let passed = match max_bytes {
        None => true,
        Some(limit) => bytes <= limit,
    };
    let detail = match (passed, max_bytes) {
        (true, _) | (false, None) => String::new(),
        (false, Some(limit)) => format!("{bytes} bytes > {limit}"),
    };
    GateResult::new("max_size", passed, detail)
}

/// `patch_applies` gate.
pub fn patch_gate(applies: bool, why_not: &str) -> GateResult {
    let passed = applies;
    let detail = if passed {
        String::new()
    } else if why_not.is_empty() {
        String::from("the patch does not apply")
    } else {
        String::from(why_not)
    };
    GateResult::new("patch_applies", passed, detail)
}

/// `required_checks_pass` gate.
pub fn checks_gate(checks: CheckState) -> GateResult {
    let passed = checks == CheckState::Success;
    GateResult::new(
        "required_checks_pass",
        passed,
        if passed {
            String::new()
        } else {
            format!("required checks: {}", checks.as_str())
        },
    )
}

fn match_deleted(chars: &[char], start: usize) -> Option<(usize, String)> {
    if !is_line_start(chars, start) || !starts_with(chars, start, "diff --git a/") {
        return None;
    }
    let mut index = start + "diff --git a/".len();
    let capture_start = index;
    while index < chars.len() && !is_js_whitespace(chars[index]) {
        index += 1;
    }
    if index == capture_start {
        return None;
    }
    let capture: String = chars[capture_start..index].iter().collect();
    if !starts_with(chars, index, " b/") {
        return None;
    }
    index += 3;
    let path_start = index;
    while index < chars.len() && !is_js_whitespace(chars[index]) {
        index += 1;
    }
    if index == path_start {
        return None;
    }
    if index >= chars.len() || chars[index] != '\n' {
        return None;
    }
    index += 1;
    loop {
        let prefix = if starts_with(chars, index, "old mode ") {
            Some("old mode ".len())
        } else if starts_with(chars, index, "new mode ") {
            Some("new mode ".len())
        } else {
            None
        };
        let Some(prefix_len) = prefix else {
            break;
        };
        let mut line_end = index + prefix_len;
        while line_end < chars.len() && !is_line_terminator(chars[line_end]) {
            line_end += 1;
        }
        if line_end < chars.len() && chars[line_end] == '\n' {
            index = line_end + 1;
        } else {
            break;
        }
    }
    if starts_with(chars, index, "deleted file mode") {
        Some((index + "deleted file mode".len(), capture))
    } else {
        None
    }
}

fn is_test_path(path: &str) -> bool {
    if path.starts_with("test/")
        || path.starts_with("tests/")
        || path.contains("/test/")
        || path.contains("/tests/")
    {
        return true;
    }
    let last_segment = path.rsplit('/').next().unwrap_or(path);
    if last_segment.starts_with("test_") && last_segment.ends_with(".py") {
        return true;
    }
    if path.ends_with("_test.py") || path.ends_with("_test.go") {
        return true;
    }
    [
        ".test.js",
        ".test.jsx",
        ".test.ts",
        ".test.tsx",
        ".spec.js",
        ".spec.jsx",
        ".spec.ts",
        ".spec.tsx",
    ]
    .iter()
    .any(|suffix| path.ends_with(suffix))
}

/// Deleted test paths matching the reference diff regex and test-path pattern.
pub fn deleted_test_paths(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut paths = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if let Some((end, capture)) = match_deleted(&chars, index) {
            if is_test_path(&capture) {
                paths.push(capture);
            }
            index = if end > index { end } else { index + 1 };
        } else {
            index += 1;
        }
    }
    paths
}

/// `no_tests_deleted` gate (detail lists at most the first five deleted test paths).
pub fn deleted_tests_gate(text: &str) -> GateResult {
    let deleted = deleted_test_paths(text);
    if deleted.is_empty() {
        GateResult::new("no_tests_deleted", true, "")
    } else {
        let listed = deleted
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        GateResult::new("no_tests_deleted", false, format!("deletes {listed}"))
    }
}

fn fact_gate(id: &str, fact: Option<bool>, missing: &str, failed: &str) -> GateResult {
    match fact {
        None => GateResult::new(id, false, missing),
        Some(true) => GateResult::new(id, true, ""),
        Some(false) => GateResult::new(id, false, failed),
    }
}

/// Run the gates requested by the rubric, in rubric order.
pub fn run_gates(rubric: &Rubric, facts: &ArtifactFacts<'_>) -> Result<Vec<GateResult>, GateError> {
    let mut results = Vec::with_capacity(rubric.gates.len());
    for id in &rubric.gates {
        let result = match id.as_str() {
            "contract_valid" => fact_gate(
                "contract_valid",
                facts.contract_valid,
                "the producer result was not validated",
                "the producer result failed the contract",
            ),
            "required_sections" => sections_gate(facts.text, &rubric.required_sections),
            "requirement_ids" => requirements_gate(facts.text),
            "max_size" => max_size_gate(facts.text, rubric.max_bytes),
            "requirements_covered" => fact_gate(
                "requirements_covered",
                facts.requirements_covered,
                "the requirement coverage was not checked",
                "the plan does not cover every requirement",
            ),
            "tasks_have_tests" => fact_gate(
                "tasks_have_tests",
                facts.tasks_have_tests,
                "the task tests were not checked",
                "a task has no test",
            ),
            "patch_applies" => match facts.patch_applies {
                None => GateResult::new("patch_applies", false, "the patch was not checked"),
                Some(applies) => patch_gate(applies, ""),
            },
            "required_checks_pass" => match facts.checks {
                None => GateResult::new(
                    "required_checks_pass",
                    false,
                    "the checks were not reported",
                ),
                Some(checks) => checks_gate(checks),
            },
            "no_tests_deleted" => deleted_tests_gate(facts.text),
            other => {
                return Err(GateError::new(format!("unknown gate {other}")));
            }
        };
        results.push(result);
    }
    Ok(results)
}

/// Failed gate results only.
pub fn failed_gates(results: &[GateResult]) -> Vec<GateResult> {
    results
        .iter()
        .filter(|result| !result.passed)
        .cloned()
        .collect()
}

/// Semicolon summary of failed gates.
pub fn gate_summary(results: &[GateResult]) -> String {
    failed_gates(results)
        .iter()
        .map(|result| {
            if result.detail.is_empty() {
                result.id.clone()
            } else {
                format!("{}: {}", result.id, result.detail)
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}
