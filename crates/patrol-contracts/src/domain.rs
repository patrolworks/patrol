//! Conversions between wire JSON documents and the pure kernel gate/selection/problem types.

use std::fmt;

use patrol_kernel::{
    parse_score_result, ArtifactFacts, CandidateEvidence, CheckState, Decision, GateResult, Number,
    ProblemGroup, ProblemKind, ProblemRow, Rubric, ScoreResult,
};
use serde_json::{Map, Value};

use crate::convert::{json_to_value, value_to_json};

/// Conversion failure from a wire JSON value to a kernel type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversionError {
    pub message: String,
}

impl ConversionError {
    pub fn new(message: impl Into<String>) -> Self {
        ConversionError {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ConversionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ConversionError {}

fn required_string<'a>(
    object: &'a Map<String, Value>,
    field: &str,
    where_: &str,
) -> Result<&'a str, ConversionError> {
    object
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| ConversionError::new(format!("{where_}.{field}: must be a string")))
}

fn required_number(
    object: &Map<String, Value>,
    field: &str,
    where_: &str,
) -> Result<Number, ConversionError> {
    let value = object
        .get(field)
        .ok_or_else(|| ConversionError::new(format!("{where_}.{field}: is required")))?;
    match json_to_value(value) {
        patrol_kernel::Value::Number(number) => Ok(number),
        _ => Err(ConversionError::new(format!(
            "{where_}.{field}: must be a number"
        ))),
    }
}

fn optional_bool(
    object: &Map<String, Value>,
    field: &str,
    where_: &str,
) -> Result<Option<bool>, ConversionError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => Err(ConversionError::new(format!(
            "{where_}.{field}: must be a boolean"
        ))),
    }
}

/// Parse one wire gate result object.
pub fn gate_result_from_value(value: &Value) -> Result<GateResult, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("gate: must be an object"))?;
    let id = required_string(object, "id", "gate")?;
    let passed = object
        .get("passed")
        .and_then(Value::as_bool)
        .ok_or_else(|| ConversionError::new("gate.passed: must be a boolean"))?;
    let detail = required_string(object, "detail", "gate")?;
    Ok(GateResult::new(id, passed, detail))
}

/// Convert one kernel gate result into its wire JSON object.
pub fn gate_result_to_value(result: &GateResult) -> Value {
    let mut object = Map::new();
    object.insert("id".to_string(), Value::String(result.id.clone()));
    object.insert("passed".to_string(), Value::Bool(result.passed));
    object.insert("detail".to_string(), Value::String(result.detail.clone()));
    Value::Object(object)
}

/// Parse wire artifact facts for `run_gates`.
pub fn artifact_facts_from_value(value: &Value) -> Result<ArtifactFacts<'_>, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("facts: must be an object"))?;
    let text = required_string(object, "text", "facts")?;
    let checks = match object.get("checks") {
        None | Some(Value::Null) => None,
        Some(Value::String(name)) => Some(CheckState::parse(name).ok_or_else(|| {
            ConversionError::new(format!("facts.checks: unknown check state {name}"))
        })?),
        Some(_) => {
            return Err(ConversionError::new(
                "facts.checks: must be a check state string",
            ));
        }
    };
    Ok(ArtifactFacts {
        text,
        patch_applies: optional_bool(object, "patchApplies", "facts")?,
        checks,
        contract_valid: optional_bool(object, "contractValid", "facts")?,
        requirements_covered: optional_bool(object, "requirementsCovered", "facts")?,
        tasks_have_tests: optional_bool(object, "tasksHaveTests", "facts")?,
    })
}

/// Parse one candidate evidence wire object, including its optional raw score.
///
/// Selection golden vectors parse each candidate score against the score's own candidate claim so
/// that a score written for another slot reaches `select` and is rejected there as a selection
/// error (matching the reference selection test).
pub fn candidate_evidence_from_value(
    rubric: &Rubric,
    digest: &str,
    expectation: &Value,
    value: &Value,
) -> Result<CandidateEvidence, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("candidate: must be an object"))?;
    let slot = required_string(object, "slot", "candidate")?;
    let candidate_digest = required_string(object, "digest", "candidate")?;
    let gates_value = object
        .get("gates")
        .and_then(Value::as_array)
        .ok_or_else(|| ConversionError::new("candidate.gates: must be a list"))?;
    let mut gates = Vec::with_capacity(gates_value.len());
    for gate in gates_value {
        gates.push(gate_result_from_value(gate)?);
    }
    let score = match object.get("score") {
        None | Some(Value::Null) => None,
        Some(Value::Object(score_object)) => {
            let mut context = expectation
                .as_object()
                .ok_or_else(|| ConversionError::new("candidate expectation must be an object"))?
                .clone();
            if let Some(candidate) = score_object.get("candidate").and_then(Value::as_str) {
                context.insert(
                    "expectedCandidate".to_string(),
                    Value::String(candidate.to_string()),
                );
            }
            let parsed = parse_score_result(
                rubric,
                digest,
                &json_to_value(&Value::Object(score_object.clone())),
                &json_to_value(&Value::Object(context)),
            )
            .map_err(|error| {
                ConversionError::new(format!("candidate score: {}", error.message()))
            })?;
            Some(parsed)
        }
        Some(_) => {
            return Err(ConversionError::new(
                "candidate.score: must be an object or null",
            ));
        }
    };
    let review_failed = match object.get("reviewFailed") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => {
            return Err(ConversionError::new(
                "candidate.reviewFailed: must be a string or null",
            ));
        }
    };
    let tokens = required_number(object, "tokens", "candidate")?;
    let latency_seconds = required_number(object, "latencySeconds", "candidate")?;
    let size = required_number(object, "size", "candidate")?;
    Ok(CandidateEvidence {
        slot: slot.to_string(),
        digest: candidate_digest.to_string(),
        gates,
        score,
        review_failed,
        tokens,
        latency_seconds,
        size,
    })
}

/// Convert a selection decision into its wire JSON object.
pub fn decision_to_value(decision: &Decision) -> Value {
    let mut object = Map::new();
    object.insert(
        "winner".to_string(),
        match &decision.winner {
            Some(slot) => Value::String(slot.clone()),
            None => Value::Null,
        },
    );
    let mut eligible = Map::new();
    for (slot, value) in &decision.eligible {
        eligible.insert(slot.clone(), Value::Bool(*value));
    }
    object.insert("eligible".to_string(), Value::Object(eligible));
    let mut totals = Map::new();
    for (slot, number) in &decision.totals {
        totals.insert(
            slot.clone(),
            value_to_json(&patrol_kernel::Value::Number(*number)),
        );
    }
    object.insert("totals".to_string(), Value::Object(totals));
    let mut checks = Map::new();
    for (slot, gates) in &decision.checks {
        checks.insert(
            slot.clone(),
            Value::Array(gates.iter().map(gate_result_to_value).collect()),
        );
    }
    object.insert("checks".to_string(), Value::Object(checks));
    let mut reasons = Map::new();
    for (slot, reason) in &decision.reasons {
        reasons.insert(slot.clone(), Value::String(reason.clone()));
    }
    object.insert("reasons".to_string(), Value::Object(reasons));
    object.insert(
        "tiebreak".to_string(),
        match &decision.tiebreak {
            Some(name) => Value::String(name.clone()),
            None => Value::Null,
        },
    );
    let mut digests = Map::new();
    for (slot, digest) in &decision.digests {
        digests.insert(slot.clone(), Value::String(digest.clone()));
    }
    object.insert("digests".to_string(), Value::Object(digests));
    let mut feedback = Map::new();
    for (slot, entries) in &decision.feedback {
        feedback.insert(
            slot.clone(),
            Value::Array(entries.iter().cloned().map(Value::String).collect()),
        );
    }
    object.insert("feedback".to_string(), Value::Object(feedback));
    Value::Object(object)
}

/// Parse one wire problem row.
pub fn problem_row_from_value(value: &Value) -> Result<ProblemRow, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("problem row: must be an object"))?;
    let card_id = required_string(object, "card_id", "row")?;
    let issue = required_string(object, "issue", "row")?;
    let execution_id = match object.get("execution_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => {
            return Err(ConversionError::new(
                "row.execution_id: must be a string or null",
            ));
        }
    };
    let kind_name = required_string(object, "kind", "row")?;
    let kind = ProblemKind::parse(kind_name)
        .ok_or_else(|| ConversionError::new(format!("row.kind: unknown kind {kind_name}")))?;
    let signature = required_string(object, "signature", "row")?;
    let summary = required_string(object, "summary", "row")?;
    let at = required_number(object, "at", "row")?;
    Ok(ProblemRow {
        card_id: card_id.to_string(),
        issue: issue.to_string(),
        execution_id,
        kind,
        signature: signature.to_string(),
        summary: summary.to_string(),
        at,
    })
}

/// Convert one grouped problem into its wire JSON object.
pub fn problem_group_to_value(group: &ProblemGroup) -> Value {
    let mut object = Map::new();
    object.insert(
        "kind".to_string(),
        Value::String(group.kind.as_str().to_string()),
    );
    object.insert(
        "signature".to_string(),
        Value::String(group.signature.clone()),
    );
    object.insert("count".to_string(), Value::from(group.count as u64));
    object.insert(
        "issues".to_string(),
        Value::Array(group.issues.iter().cloned().map(Value::String).collect()),
    );
    object.insert(
        "last".to_string(),
        value_to_json(&patrol_kernel::Value::Number(group.last)),
    );
    object.insert("example".to_string(), Value::String(group.example.clone()));
    Value::Object(object)
}

/// Parse one score wire document into the kernel result (convenience re-export).
pub fn score_from_value(
    rubric: &Rubric,
    digest: &str,
    score: &Value,
    expectation: &Value,
) -> Result<ScoreResult, ConversionError> {
    parse_score_result(
        rubric,
        digest,
        &json_to_value(score),
        &json_to_value(expectation),
    )
    .map_err(|error| ConversionError::new(error.message().to_string()))
}
