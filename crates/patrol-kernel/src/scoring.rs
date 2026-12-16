//! Strict score-result parsing, normalization, weighted totals (integer half-even) and helpers.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::rubric::{category_by_id, total_weight, Rubric, RubricError};
use crate::stage::{ReviewStage, Stage};
use crate::value::{
    is_candidate, is_filename, is_git_sha, is_js_trim_whitespace, is_sha256_hex, js_trim,
    js_utf16_cmp, utf16_len, Value,
};

/// Score error (`code = "score"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoreError {
    pub message: String,
}

impl ScoreError {
    pub fn new(message: impl Into<String>) -> Self {
        ScoreError {
            message: message.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        "score"
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl core::fmt::Display for ScoreError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// Finding severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Blocking,
    Major,
    Minor,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Blocking => "blocking",
            Severity::Major => "major",
            Severity::Minor => "minor",
        }
    }

    pub fn parse(text: &str) -> Option<Severity> {
        match text {
            "blocking" => Some(Severity::Blocking),
            "major" => Some(Severity::Major),
            "minor" => Some(Severity::Minor),
            _ => None,
        }
    }
}

/// Input artifact reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputRef {
    pub kind: String,
    pub id: String,
    pub sha256: String,
}

/// Output artifact reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputRef {
    pub kind: String,
    pub filename: String,
}

/// Review score status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScoreStatus {
    Scored,
    Blocked,
}

impl ScoreStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ScoreStatus::Scored => "scored",
            ScoreStatus::Blocked => "blocked",
        }
    }
}

/// One finding in a scored result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub category: String,
    pub severity: Severity,
    pub summary: String,
    pub location: Option<String>,
}

/// One category score.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CategoryScore {
    pub score: i64,
    pub evidence: String,
}

/// Caller-owned expectation against which a score's identity claims are checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoreExpectation {
    pub expected_candidate: String,
    pub expected_execution_id: String,
    pub expected_stage: ReviewStage,
    pub expected_inputs: Vec<InputRef>,
    pub expected_head_sha: String,
    pub rubric_digest: String,
}

/// Parsed, normalized score result.
#[derive(Clone, Debug, PartialEq)]
pub struct ScoreResult {
    pub execution_id: String,
    pub stage: ReviewStage,
    pub summary: String,
    pub observed_head_sha: String,
    pub inputs: Vec<InputRef>,
    pub outputs: Option<Vec<OutputRef>>,
    pub skills_used: Option<Vec<String>>,
    pub candidate: String,
    pub rubric_sha256: String,
    pub status: ScoreStatus,
    pub prerequisite: Option<String>,
    pub categories: Vec<(String, CategoryScore)>,
    pub findings: Vec<Finding>,
    pub adjusted: Vec<String>,
}

impl ScoreResult {
    pub fn is_blocked(&self) -> bool {
        self.status == ScoreStatus::Blocked
    }

    pub fn category_score(&self, id: &str) -> Option<i64> {
        self.categories
            .iter()
            .find(|(category_id, _)| category_id == id)
            .map(|(_, score)| score.score)
    }

    pub fn category_entry(&self, id: &str) -> Option<&CategoryScore> {
        self.categories
            .iter()
            .find(|(category_id, _)| category_id == id)
            .map(|(_, score)| score)
    }
}

const COMMON_KEYS: &[&str] = &[
    "schema_version",
    "execution_id",
    "stage",
    "summary",
    "observed_head_sha",
    "inputs",
    "outputs",
    "prerequisite",
    "skills_used",
    "status",
    "candidate",
    "rubric_sha256",
];
const COMMON_REQUIRED: &[&str] = &[
    "schema_version",
    "execution_id",
    "stage",
    "summary",
    "observed_head_sha",
    "inputs",
    "prerequisite",
    "status",
    "candidate",
    "rubric_sha256",
];
const SCORED_EXTRA_KEYS: &[&str] = &["categories", "findings"];
const SCORED_EXTRA_REQUIRED: &[&str] = &["categories", "findings"];

fn check_keys(
    value: &Value,
    allowed: &[&str],
    required: &[&str],
    where_: &str,
) -> Result<(), ScoreError> {
    let entries = value
        .as_object()
        .ok_or_else(|| ScoreError::new(format!("{where_}: must be an object")))?;
    for (key, _) in entries {
        if !allowed.contains(&key.as_str()) {
            return Err(ScoreError::new(format!("{where_}: unknown field {key}")));
        }
    }
    for key in required {
        if !value.has_key(key) {
            return Err(ScoreError::new(format!("{where_}: missing field {key}")));
        }
    }
    Ok(())
}

fn raw_string(value: Option<&Value>, where_: &str) -> Result<String, ScoreError> {
    match value {
        Some(Value::String(text)) if utf16_len(text) > 0 => Ok(text.clone()),
        _ => Err(ScoreError::new(format!(
            "{where_}: must be a non-empty string"
        ))),
    }
}

fn pattern_string(
    value: Option<&Value>,
    matcher: fn(&str) -> bool,
    where_: &str,
    label: &str,
) -> Result<String, ScoreError> {
    match value {
        Some(Value::String(text)) if matcher(text) => Ok(text.clone()),
        _ => Err(ScoreError::new(format!("{where_}: must be {label}"))),
    }
}

fn review_stage_of(value: Option<&Value>, where_: &str) -> Result<ReviewStage, ScoreError> {
    match value.and_then(Value::as_str) {
        Some(text) => ReviewStage::parse(text)
            .ok_or_else(|| ScoreError::new(format!("{where_}: must be a review stage"))),
        None => Err(ScoreError::new(format!("{where_}: must be a review stage"))),
    }
}

fn parse_inputs(value: Option<&Value>, where_: &str) -> Result<Vec<InputRef>, ScoreError> {
    let Some(Value::Array(items)) = value else {
        return Err(ScoreError::new(format!("{where_}: must be a list")));
    };
    let mut inputs = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let item_path = format!("{where_}[{index}]");
        if item.as_object().is_none() {
            return Err(ScoreError::new(format!("{item_path}: must be an object")));
        }
        check_keys(
            item,
            &["kind", "id", "sha256"],
            &["kind", "id", "sha256"],
            &item_path,
        )?;
        let kind = raw_string(item.get("kind"), &format!("{item_path}.kind"))?;
        let id = raw_string(item.get("id"), &format!("{item_path}.id"))?;
        let sha256 = pattern_string(
            item.get("sha256"),
            is_sha256_hex,
            &format!("{item_path}.sha256"),
            "a 64-hex sha",
        )?;
        inputs.push(InputRef { kind, id, sha256 });
    }
    Ok(inputs)
}

fn parse_outputs(value: Option<&Value>, where_: &str) -> Result<Vec<OutputRef>, ScoreError> {
    let Some(Value::Array(items)) = value else {
        return Err(ScoreError::new(format!("{where_}: must be a list")));
    };
    let mut outputs = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let item_path = format!("{where_}[{index}]");
        if item.as_object().is_none() {
            return Err(ScoreError::new(format!("{item_path}: must be an object")));
        }
        check_keys(
            item,
            &["kind", "filename"],
            &["kind", "filename"],
            &item_path,
        )?;
        let kind = raw_string(item.get("kind"), &format!("{item_path}.kind"))?;
        let filename = pattern_string(
            item.get("filename"),
            is_filename,
            &format!("{item_path}.filename"),
            "a filename",
        )?;
        outputs.push(OutputRef { kind, filename });
    }
    Ok(outputs)
}

fn parse_skills(value: Option<&Value>, where_: &str) -> Result<Vec<String>, ScoreError> {
    let Some(Value::Array(items)) = value else {
        return Err(ScoreError::new(format!("{where_}: must be a list")));
    };
    let mut skills = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        match item {
            Value::String(text) => skills.push(text.clone()),
            _ => {
                return Err(ScoreError::new(format!(
                    "{where_}[{index}]: must be a string"
                )));
            }
        }
    }
    Ok(skills)
}

fn input_sort_key(input: &InputRef) -> (&str, &str, &str) {
    (&input.kind, &input.id, &input.sha256)
}

fn compare_inputs(left: &InputRef, right: &InputRef) -> core::cmp::Ordering {
    let (left_kind, left_id, left_sha) = input_sort_key(left);
    let (right_kind, right_id, right_sha) = input_sort_key(right);
    js_utf16_cmp(left_kind, right_kind)
        .then_with(|| js_utf16_cmp(left_id, right_id))
        .then_with(|| js_utf16_cmp(left_sha, right_sha))
}

fn same_inputs(left: &[InputRef], right: &[InputRef]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut a = left.to_vec();
    let mut b = right.to_vec();
    a.sort_by(compare_inputs);
    b.sort_by(compare_inputs);
    a == b
}

fn is_location(text: &str) -> bool {
    if text.starts_with('/') || text.contains("..") {
        return false;
    }
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 2 && parts.len() != 3 {
        return false;
    }
    let path = parts[0];
    if path.is_empty() || path.chars().any(is_js_trim_whitespace) {
        return false;
    }
    for part in &parts[1..] {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
    }
    true
}

fn parse_finding(value: &Value, rubric: &Rubric, index: usize) -> Result<Finding, ScoreError> {
    let where_ = format!("score.findings[{index}]");
    if value.as_object().is_none() {
        return Err(ScoreError::new(format!("{where_}: must be an object")));
    }
    check_keys(
        value,
        &["category", "severity", "summary", "location"],
        &["category", "severity", "summary"],
        &where_,
    )?;
    let category = raw_string(value.get("category"), &format!("{where_}.category"))?;
    if !rubric.categories.iter().any(|entry| entry.id == category) {
        return Err(ScoreError::new(format!(
            "{where_}.category: is not a category of the rubric"
        )));
    }
    let severity = match value.get("severity").and_then(Value::as_str) {
        Some(text) => Severity::parse(text).ok_or_else(|| {
            ScoreError::new(format!(
                "{where_}.severity: must be blocking, major or minor"
            ))
        })?,
        None => {
            return Err(ScoreError::new(format!(
                "{where_}.severity: must be blocking, major or minor"
            )));
        }
    };
    let summary = raw_string(value.get("summary"), &format!("{where_}.summary"))?;
    let mut location: Option<String> = None;
    if let Some(location_value) = value.get("location") {
        if !location_value.is_null() {
            match location_value {
                Value::String(text) if !text.is_empty() => {
                    if !is_location(text) {
                        return Err(ScoreError::new(format!(
                            "{where_}.location: must look like a relative path:line"
                        )));
                    }
                    location = Some(text.clone());
                }
                _ => {
                    return Err(ScoreError::new(format!(
                        "{where_}.location: must be a non-empty string"
                    )));
                }
            }
        }
    }
    if severity == Severity::Blocking && location.is_none() {
        return Err(ScoreError::new(format!(
            "{where_}: a blocking finding needs a location"
        )));
    }
    Ok(Finding {
        category,
        severity,
        summary,
        location,
    })
}

fn parse_categories(
    value: Option<&Value>,
    rubric: &Rubric,
) -> Result<Vec<(String, CategoryScore)>, ScoreError> {
    let Some(Value::Object(entries)) = value else {
        return Err(ScoreError::new("score.categories: must be an object"));
    };
    let mut categories = Vec::with_capacity(rubric.categories.len());
    for category in &rubric.categories {
        let raw = entries
            .iter()
            .find(|(key, _)| key == &category.id)
            .map(|(_, value)| value);
        let Some(raw) = raw else {
            return Err(ScoreError::new(format!(
                "score.categories.{}: is missing",
                category.id
            )));
        };
        if raw.as_object().is_none() {
            return Err(ScoreError::new(format!(
                "score.categories.{}: must be an object",
                category.id
            )));
        }
        let category_path = format!("score.categories.{}", category.id);
        check_keys(
            raw,
            &["score", "evidence"],
            &["score", "evidence"],
            &category_path,
        )?;
        let score = match raw.get("score") {
            Some(Value::Number(number)) if number.is_integer() => match number.as_i64() {
                Some(score) if (0..=4).contains(&score) => score,
                _ => {
                    return Err(ScoreError::new(format!(
                        "{category_path}.score: must be an integer 0-4"
                    )));
                }
            },
            _ => {
                return Err(ScoreError::new(format!(
                    "{category_path}.score: must be an integer 0-4"
                )));
            }
        };
        let evidence = raw_string(raw.get("evidence"), &format!("{category_path}.evidence"))?;
        categories.push((category.id.clone(), CategoryScore { score, evidence }));
    }
    for (key, _) in entries {
        if !rubric.categories.iter().any(|category| &category.id == key) {
            return Err(ScoreError::new(format!(
                "score.categories.{key}: is not a category of the rubric"
            )));
        }
    }
    Ok(categories)
}

fn parse_expectation(
    expected: &Value,
    rubric_digest: &str,
) -> Result<ScoreExpectation, ScoreError> {
    if expected.as_object().is_none() {
        return Err(ScoreError::new("score.expected: expectation is required"));
    }
    let expected_candidate = raw_string(
        expected.get("expectedCandidate"),
        "score.expected.expectedCandidate",
    )?;
    let expected_execution_id = raw_string(
        expected.get("expectedExecutionId"),
        "score.expected.expectedExecutionId",
    )?;
    let expected_stage = review_stage_of(
        expected.get("expectedStage"),
        "score.expected.expectedStage",
    )?;
    match expected.get("expectedInputs") {
        Some(Value::Array(_)) => {}
        _ => {
            return Err(ScoreError::new(
                "score.expected.expectedInputs: must be a list",
            ));
        }
    }
    let expected_inputs = parse_inputs(
        expected.get("expectedInputs"),
        "score.expected.expectedInputs",
    )?;
    let expected_head_sha = pattern_string(
        expected.get("expectedHeadSha"),
        is_git_sha,
        "score.expected.expectedHeadSha",
        "a 40-hex expected head sha",
    )?;
    if !is_sha256_hex(rubric_digest) {
        return Err(ScoreError::new(
            "score.expected.rubricDigest: must be a 64-hex digest",
        ));
    }
    Ok(ScoreExpectation {
        expected_candidate,
        expected_execution_id,
        expected_stage,
        expected_inputs,
        expected_head_sha,
        rubric_digest: String::from(rubric_digest),
    })
}

/// Strictly parse and normalize one reviewer score against the rubric and caller expectation.
pub fn parse_score_result(
    rubric: &Rubric,
    rubric_digest: &str,
    value: &Value,
    expected: &Value,
) -> Result<ScoreResult, ScoreError> {
    if value.as_object().is_none() {
        return Err(ScoreError::new("score: must be an object"));
    }
    let status_text = match value.get("status").and_then(Value::as_str) {
        Some("scored") => "scored",
        Some("blocked") => "blocked",
        _ => {
            return Err(ScoreError::new("score.status: must be scored or blocked"));
        }
    };
    let mut allowed: Vec<&str> = COMMON_KEYS.to_vec();
    let mut required: Vec<&str> = COMMON_REQUIRED.to_vec();
    if status_text == "scored" {
        allowed.extend_from_slice(SCORED_EXTRA_KEYS);
        required.extend_from_slice(SCORED_EXTRA_REQUIRED);
    }
    check_keys(value, &allowed, &required, "score")?;
    let expectation = parse_expectation(expected, rubric_digest)?;

    let schema_version_ok = matches!(
        value.get("schema_version"),
        Some(Value::Number(number)) if number.as_f64() == 1.0
    );
    if !schema_version_ok {
        return Err(ScoreError::new("score.schema_version: must be 1"));
    }
    let execution_id = raw_string(value.get("execution_id"), "score.execution_id")?;
    if execution_id != expectation.expected_execution_id {
        return Err(ScoreError::new(
            "score.execution_id: does not match the expected execution",
        ));
    }
    let stage = review_stage_of(value.get("stage"), "score.stage")?;
    if stage != expectation.expected_stage {
        return Err(ScoreError::new(
            "score.stage: does not match the expected stage",
        ));
    }
    if rubric.stage != stage.phase() {
        return Err(ScoreError::new(
            "score.stage: does not match the rubric stage",
        ));
    }
    let summary = raw_string(value.get("summary"), "score.summary")?;
    let observed_head_sha = pattern_string(
        value.get("observed_head_sha"),
        is_git_sha,
        "score.observed_head_sha",
        "a 40-hex sha",
    )?;
    if observed_head_sha != expectation.expected_head_sha {
        return Err(ScoreError::new(
            "score.observed_head_sha: does not match expected_head_sha",
        ));
    }
    let inputs = parse_inputs(value.get("inputs"), "score.inputs")?;
    if !same_inputs(&inputs, &expectation.expected_inputs) {
        return Err(ScoreError::new(
            "score.inputs: do not match the expected inputs",
        ));
    }
    let outputs = if value.has_key("outputs") {
        Some(parse_outputs(value.get("outputs"), "score.outputs")?)
    } else {
        None
    };
    let skills_used = if value.has_key("skills_used") {
        Some(parse_skills(value.get("skills_used"), "score.skills_used")?)
    } else {
        None
    };
    let candidate = raw_string(value.get("candidate"), "score.candidate")?;
    if !is_candidate(&candidate) {
        return Err(ScoreError::new(
            "score.candidate: must match ^[A-Za-z0-9_-]{1,64}$",
        ));
    }
    if candidate != expectation.expected_candidate {
        return Err(ScoreError::new(
            "score.candidate: belongs to another candidate",
        ));
    }
    let claimed = pattern_string(
        value.get("rubric_sha256"),
        is_sha256_hex,
        "score.rubric_sha256",
        "a 64-hex sha",
    )?;
    if claimed != rubric_digest {
        return Err(ScoreError::new(
            "score.rubric_sha256: does not match the rubric in this run",
        ));
    }

    if status_text == "blocked" {
        let prerequisite = value.get("prerequisite").and_then(Value::as_str);
        match prerequisite {
            Some(text) if utf16_len(js_trim(text)) > 0 => {
                return Ok(ScoreResult {
                    execution_id,
                    stage,
                    summary,
                    observed_head_sha,
                    inputs,
                    outputs,
                    skills_used,
                    candidate,
                    rubric_sha256: claimed,
                    status: ScoreStatus::Blocked,
                    prerequisite: Some(String::from(text)),
                    categories: Vec::new(),
                    findings: Vec::new(),
                    adjusted: Vec::new(),
                });
            }
            _ => {
                return Err(ScoreError::new(
                    "score.prerequisite: blocked result needs a non-empty prerequisite",
                ));
            }
        }
    }

    if !matches!(value.get("prerequisite"), Some(Value::Null)) {
        return Err(ScoreError::new(
            "score.prerequisite: scored result must set prerequisite to null",
        ));
    }
    let mut categories = parse_categories(value.get("categories"), rubric)?;
    let Some(Value::Array(finding_values)) = value.get("findings") else {
        return Err(ScoreError::new("score.findings: must be a list"));
    };
    let mut findings = Vec::with_capacity(finding_values.len());
    for (index, finding) in finding_values.iter().enumerate() {
        findings.push(parse_finding(finding, rubric, index)?);
    }
    let mut adjusted: Vec<String> = Vec::new();
    for category in &rubric.categories {
        let own_count = findings
            .iter()
            .filter(|finding| finding.category == category.id)
            .count();
        let Some((_, entry)) = categories.iter_mut().find(|(id, _)| id == &category.id) else {
            continue;
        };
        if entry.score <= 2 && own_count == 0 {
            let score = entry.score;
            return Err(ScoreError::new(format!(
                "score.categories.{}: a score of {score} needs a finding in that category",
                category.id
            )));
        }
        if entry.score == 4 && own_count > 0 {
            entry.score = 3;
            adjusted.push(category.id.clone());
        }
    }
    adjusted.sort_by(|left, right| js_utf16_cmp(left, right));
    Ok(ScoreResult {
        execution_id,
        stage,
        summary,
        observed_head_sha,
        inputs,
        outputs,
        skills_used,
        candidate,
        rubric_sha256: claimed,
        status: ScoreStatus::Scored,
        prerequisite: None,
        categories,
        findings,
        adjusted,
    })
}

/// Weighted total in tenths of a point, rounded half to even with exact integer arithmetic.
pub fn total_tenths(rubric: &Rubric, score: &ScoreResult) -> Result<i64, ScoreError> {
    if score.is_blocked() {
        return Err(ScoreError::new("score: a blocked result has no total"));
    }
    let weights = total_weight(rubric);
    if weights == 0 {
        return Err(ScoreError::new("score: rubric has no total weight"));
    }
    let mut points: i64 = 0;
    for category in &rubric.categories {
        let category_score = score.category_score(&category.id).unwrap_or(0);
        points += category.weight * category_score;
    }
    let numerator = 1000 * points;
    let denominator = 4 * weights;
    let mut rounded = numerator / denominator;
    let remainder = numerator % denominator;
    if 2 * remainder > denominator || (2 * remainder == denominator && rounded % 2 == 1) {
        rounded += 1;
    }
    Ok(rounded)
}

/// Score of one category, validating that the category exists.
pub fn category_score(score: &ScoreResult, rubric: &Rubric, id: &str) -> Result<i64, RubricError> {
    category_by_id(rubric, id)?;
    if score.is_blocked() {
        return Ok(0);
    }
    Ok(score.category_score(id).unwrap_or(0))
}

/// Findings with blocking severity.
pub fn blocking_findings(score: &ScoreResult) -> Vec<&Finding> {
    if score.is_blocked() {
        return Vec::new();
    }
    score
        .findings
        .iter()
        .filter(|finding| finding.severity == Severity::Blocking)
        .collect()
}

/// Findings with major severity.
pub fn major_findings(score: &ScoreResult) -> Vec<&Finding> {
    if score.is_blocked() {
        return Vec::new();
    }
    score
        .findings
        .iter()
        .filter(|finding| finding.severity == Severity::Major)
        .collect()
}

/// Categories whose score is below the rubric floor.
pub fn below_floor(rubric: &Rubric, score: &ScoreResult) -> Vec<String> {
    if score.is_blocked() {
        return Vec::new();
    }
    rubric
        .categories
        .iter()
        .filter(|category| score.category_score(&category.id).unwrap_or(0) < category.floor)
        .map(|category| category.id.clone())
        .collect()
}

/// Parse a severity string.
pub fn is_severity(value: &str) -> bool {
    Severity::parse(value).is_some()
}

/// Stage of a score result.
pub fn score_stage(score: &ScoreResult) -> Stage {
    score.stage.stage()
}

/// Validate a 64-hex digest string.
pub fn is_digest(text: &str) -> bool {
    is_sha256_hex(text)
}
