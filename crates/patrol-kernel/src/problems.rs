//! Typed problems: signature normalization, classification and deterministic grouping.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::value::{is_js_whitespace, js_trim, js_utf16_cmp, slice_utf16_prefix, Number};

/// Versioned problem schema identifier.
pub const PROBLEM_SCHEMA: &str = "patrol.problem.v1";

/// Known problem kinds in registry order.
pub const PROBLEM_KINDS: &[&str] = &[
    "quota",
    "infra",
    "contract",
    "checkout",
    "ineligible",
    "ci",
    "blocked",
];

/// Typed problem kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProblemKind {
    Quota,
    Infra,
    Contract,
    Checkout,
    Ineligible,
    Ci,
    Blocked,
}

impl ProblemKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ProblemKind::Quota => "quota",
            ProblemKind::Infra => "infra",
            ProblemKind::Contract => "contract",
            ProblemKind::Checkout => "checkout",
            ProblemKind::Ineligible => "ineligible",
            ProblemKind::Ci => "ci",
            ProblemKind::Blocked => "blocked",
        }
    }

    pub fn parse(text: &str) -> Option<ProblemKind> {
        match text {
            "quota" => Some(ProblemKind::Quota),
            "infra" => Some(ProblemKind::Infra),
            "contract" => Some(ProblemKind::Contract),
            "checkout" => Some(ProblemKind::Checkout),
            "ineligible" => Some(ProblemKind::Ineligible),
            "ci" => Some(ProblemKind::Ci),
            "blocked" => Some(ProblemKind::Blocked),
            _ => None,
        }
    }
}

/// Definition of one problem kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProblemDefinition {
    pub retryable: bool,
    pub description: &'static str,
}

/// Registry lookup total over all problem kinds.
pub fn problem_definition(kind: ProblemKind) -> ProblemDefinition {
    match kind {
        ProblemKind::Quota => ProblemDefinition {
            retryable: true,
            description: "Provider usage or rate limit reached.",
        },
        ProblemKind::Infra => ProblemDefinition {
            retryable: true,
            description: "Runtime, harness or environment failed before a result.",
        },
        ProblemKind::Contract => ProblemDefinition {
            retryable: false,
            description: "A task or result did not satisfy the contract.",
        },
        ProblemKind::Checkout => ProblemDefinition {
            retryable: false,
            description: "The expected checkout or commit could not be observed.",
        },
        ProblemKind::Ineligible => ProblemDefinition {
            retryable: false,
            description: "No candidate reached the review bar.",
        },
        ProblemKind::Ci => ProblemDefinition {
            retryable: true,
            description: "A required check failed or could not finish cleanly.",
        },
        ProblemKind::Blocked => ProblemDefinition {
            retryable: false,
            description: "The workflow needs an operator decision or prerequisite.",
        },
    }
}

/// Registry keys sorted like JS `Object.keys(...).sort()`.
pub fn sorted_registry_keys() -> Vec<&'static str> {
    let mut keys = PROBLEM_KINDS.to_vec();
    keys.sort_by(|left, right| js_utf16_cmp(left, right));
    keys
}

/// Whether a string names a known problem kind.
pub fn is_problem_kind(value: &str) -> bool {
    PROBLEM_KINDS.contains(&value)
}

fn is_lower_hex(ch: char) -> bool {
    ch.is_ascii_digit() || ('a'..='f').contains(&ch)
}

fn is_word(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn boundary(chars: &[char], index: usize) -> bool {
    let before = index > 0 && is_word(chars[index - 1]);
    let after = index < chars.len() && is_word(chars[index]);
    before != after
}

fn starts_with(chars: &[char], index: usize, needle: &str) -> bool {
    for (position, expected) in (index..).zip(needle.chars()) {
        if chars.get(position) != Some(&expected) {
            return false;
        }
    }
    true
}

fn digits_at(chars: &[char], index: usize, count: usize) -> bool {
    (0..count).all(|offset| {
        chars
            .get(index + offset)
            .map(|ch| ch.is_ascii_digit())
            .unwrap_or(false)
    })
}

fn match_rest_time(chars: &[char], mut index: usize) -> Option<usize> {
    if starts_with(chars, index, "st")
        || starts_with(chars, index, "nd")
        || starts_with(chars, index, "rd")
        || starts_with(chars, index, "th")
    {
        index += 2;
    }
    if chars.get(index) != Some(&',') {
        return None;
    }
    index += 1;
    if chars.get(index) != Some(&' ') {
        return None;
    }
    index += 1;
    if !digits_at(chars, index, 4) {
        return None;
    }
    index += 4;
    if chars.get(index) == Some(&',') {
        index += 1;
    }
    if chars.get(index) != Some(&' ') {
        return None;
    }
    index += 1;
    let hour_len = if digits_at(chars, index, 2) && chars.get(index + 2) == Some(&':') {
        2
    } else if digits_at(chars, index, 1) && chars.get(index + 1) == Some(&':') {
        1
    } else {
        return None;
    };
    index += hour_len;
    if chars.get(index) != Some(&':') {
        return None;
    }
    index += 1;
    if !digits_at(chars, index, 2) {
        return None;
    }
    index += 2;
    if chars.get(index) == Some(&' ') {
        index += 1;
    }
    if !matches!(chars.get(index), Some('a') | Some('p')) {
        return None;
    }
    index += 1;
    if chars.get(index) != Some(&'m') {
        return None;
    }
    index += 1;
    if !boundary(chars, index) {
        return None;
    }
    Some(index)
}

fn match_time(chars: &[char], pos: usize) -> Option<usize> {
    if !boundary(chars, pos) {
        return None;
    }
    if !(0..3).all(|offset| {
        chars
            .get(pos + offset)
            .map(|ch| ch.is_ascii_lowercase())
            .unwrap_or(false)
    }) {
        return None;
    }
    let index = pos + 3;
    if chars.get(index) != Some(&' ') {
        return None;
    }
    let day_start = index + 1;
    for day_len in [2usize, 1usize] {
        if digits_at(chars, day_start, day_len) {
            if let Some(end) = match_rest_time(chars, day_start + day_len) {
                return Some(end);
            }
        }
    }
    None
}

fn match_hex_id(chars: &[char], start: usize) -> Option<usize> {
    let mut run = 0usize;
    while start + run < chars.len() && is_lower_hex(chars[start + run]) {
        run += 1;
    }
    if !(7..=64).contains(&run) {
        return None;
    }
    let end = start + run;
    if boundary(chars, end) {
        Some(end)
    } else {
        None
    }
}

fn match_id(chars: &[char], pos: usize) -> Option<usize> {
    if !boundary(chars, pos) {
        return None;
    }
    let has_prefix = chars
        .get(pos)
        .map(|ch| ch.is_ascii_lowercase())
        .unwrap_or(false)
        && chars.get(pos + 1) == Some(&'-');
    if has_prefix {
        if let Some(end) = match_hex_id(chars, pos + 2) {
            return Some(end);
        }
    }
    match_hex_id(chars, pos)
}

fn match_url(chars: &[char], pos: usize) -> Option<usize> {
    let prefix = if starts_with(chars, pos, "https://") {
        8
    } else if starts_with(chars, pos, "http://") {
        7
    } else {
        return None;
    };
    let mut index = pos + prefix;
    let start = index;
    while index < chars.len() && !is_js_whitespace(chars[index]) {
        index += 1;
    }
    if index == start {
        None
    } else {
        Some(index)
    }
}

fn replace_by<F>(text: &str, matcher: F, replacement: &str) -> String
where
    F: Fn(&[char], usize) -> Option<usize>,
{
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        if let Some(end) = matcher(&chars, index) {
            if end > index {
                out.push_str(replacement);
                index = end;
                continue;
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

fn replace_ascii_digits(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index].is_ascii_digit() {
            out.push('#');
            while index < chars.len() && chars[index].is_ascii_digit() {
                index += 1;
            }
        } else {
            out.push(chars[index]);
            index += 1;
        }
    }
    out
}

fn replace_js_whitespace(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        if is_js_whitespace(chars[index]) {
            out.push(' ');
            while index < chars.len() && is_js_whitespace(chars[index]) {
                index += 1;
            }
        } else {
            out.push(chars[index]);
            index += 1;
        }
    }
    out
}

/// Normalize one problem summary (lowercase, trim, regex noise replacement, UTF-16 cut 200).
pub fn signature(summary: &str) -> String {
    let lowered = summary.to_lowercase();
    let trimmed = js_trim(&lowered);
    let mut text = String::from(trimmed);
    text = replace_by(&text, match_time, "<time>");
    text = replace_by(&text, match_id, "<id>");
    text = replace_by(&text, match_url, "<url>");
    text = replace_ascii_digits(&text);
    text = replace_js_whitespace(&text);
    slice_utf16_prefix(&text, 200)
}

/// Classify a reason string into a typed problem kind.
pub fn classify(reason: &str) -> ProblemKind {
    if reason.starts_with("quota: ") {
        return ProblemKind::Quota;
    }
    if reason.starts_with("invalid result")
        || reason.starts_with("result observed")
        || reason.contains("final message")
    {
        return ProblemKind::Contract;
    }
    if reason.starts_with("checkout") {
        return ProblemKind::Checkout;
    }
    let lower = reason.to_lowercase();
    if lower.contains("no eligible") || lower.contains("ineligible") {
        return ProblemKind::Ineligible;
    }
    if lower.contains("ci ") {
        return ProblemKind::Ci;
    }
    ProblemKind::Infra
}

/// One problem row for grouping.
#[derive(Clone, Debug, PartialEq)]
pub struct ProblemRow {
    pub card_id: String,
    pub issue: String,
    pub execution_id: Option<String>,
    pub kind: ProblemKind,
    pub signature: String,
    pub summary: String,
    pub at: Number,
}

/// One grouped problem summary.
#[derive(Clone, Debug, PartialEq)]
pub struct ProblemGroup {
    pub kind: ProblemKind,
    pub signature: String,
    pub count: usize,
    pub issues: Vec<String>,
    pub last: Number,
    pub example: String,
}

/// Group repeated problems deterministically by kind+signature (count desc, last desc).
pub fn group(rows: &[ProblemRow]) -> Vec<ProblemGroup> {
    let mut buckets: Vec<(String, Vec<&ProblemRow>)> = Vec::new();
    for row in rows {
        let key = format!("{}\0{}", row.kind.as_str(), row.signature);
        if let Some((_, list)) = buckets.iter_mut().find(|(existing, _)| existing == &key) {
            list.push(row);
        } else {
            buckets.push((key, alloc::vec![row]));
        }
    }
    let mut out: Vec<ProblemGroup> = Vec::new();
    for (_, list) in buckets {
        let mut last = list[0];
        for row in list.iter().skip(1) {
            if number_ge(row.at, last.at) {
                last = row;
            }
        }
        let mut issues: Vec<String> = Vec::new();
        for row in &list {
            if !issues.iter().any(|existing| existing == &row.issue) {
                issues.push(row.issue.clone());
            }
        }
        issues.sort_by(|left, right| js_utf16_cmp(left, right));
        out.push(ProblemGroup {
            kind: last.kind,
            signature: last.signature.clone(),
            count: list.len(),
            issues,
            last: last.at,
            example: last.summary.clone(),
        });
    }
    out.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| number_cmp(right.last, left.last))
    });
    out
}

fn number_cmp(left: Number, right: Number) -> Ordering {
    let a = left.as_f64();
    let b = right.as_f64();
    if a < b {
        Ordering::Less
    } else if a > b {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

fn number_ge(left: Number, right: Number) -> bool {
    left.as_f64() >= right.as_f64()
}
