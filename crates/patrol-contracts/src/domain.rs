//! Conversions between wire JSON documents and the pure kernel gate/selection/problem types.

use std::fmt;

use patrol_kernel::{
    parse_score_result, AgentSpec, ArtifactFacts, BuildExecution, BuildQuotaHold, BuildQuotaView,
    CandidateEvidence, CandidateSpec, CardCursor, CardIntent, CardIntentResult, CardState,
    CheckState, CiState, Command, CommandKind, Comment, Cursor, Decision, ExecState, GateResult,
    Handoff, Number, Outcome, Pending, Phase, ProblemGroup, ProblemKind, ProblemRow,
    RoundExecution, RoundView, Rubric, Rules, ScoreResult, SlotResult, Stage, StageSpec, Want,
    WorkflowDecision, WorkflowSpec,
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
/// The caller-provided `expectation` is enforced as-is: the score candidate must match the
/// caller's `expectedCandidate`. Tests that need a per-candidate expectation (for example the
/// reference selection vectors) build it in the test, never in production.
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
            if expectation.as_object().is_none() {
                return Err(ConversionError::new(
                    "candidate expectation must be an object",
                ));
            }
            let parsed = parse_score_result(
                rubric,
                digest,
                &json_to_value(&Value::Object(score_object.clone())),
                &json_to_value(expectation),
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

/// Read an integer wire field strictly: JSON integer tokens are accepted, while float tokens such as
/// `1.0` are rejected even when numerically integral (the schema layer is responsible for JS-style
/// integral-number normalization where needed).
fn required_i64(
    object: &Map<String, Value>,
    field: &str,
    where_: &str,
) -> Result<i64, ConversionError> {
    object
        .get(field)
        .and_then(Value::as_i64)
        .ok_or_else(|| ConversionError::new(format!("{where_}.{field}: must be an integer")))
}

fn required_bool(
    object: &Map<String, Value>,
    field: &str,
    where_: &str,
) -> Result<bool, ConversionError> {
    object
        .get(field)
        .and_then(Value::as_bool)
        .ok_or_else(|| ConversionError::new(format!("{where_}.{field}: must be a boolean")))
}

fn required_array<'a>(
    object: &'a Map<String, Value>,
    field: &str,
    where_: &str,
) -> Result<&'a Vec<Value>, ConversionError> {
    object
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| ConversionError::new(format!("{where_}.{field}: must be a list")))
}

fn string_array_from_value(value: &Value) -> Result<Vec<String>, ConversionError> {
    let items = value
        .as_array()
        .ok_or_else(|| ConversionError::new("expected a list of strings"))?;
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_string)
                .ok_or_else(|| ConversionError::new("list item must be a string"))
        })
        .collect()
}

fn parse_phase(text: &str) -> Result<Phase, ConversionError> {
    Phase::parse(text).ok_or_else(|| ConversionError::new(format!("unknown phase {text}")))
}

fn parse_stage(text: &str) -> Result<Stage, ConversionError> {
    Stage::parse(text).ok_or_else(|| ConversionError::new(format!("unknown stage {text}")))
}

// ---------------- scheduler ----------------

/// Parse one pending dispatch item.
pub fn pending_from_value(value: &Value) -> Result<Pending, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("pending: must be an object"))?;
    Ok(Pending {
        card_id: required_string(object, "card_id", "pending")?.to_string(),
        order: required_i64(object, "order", "pending")?,
        reviewer: required_bool(object, "reviewer", "pending")?,
        slot: required_string(object, "slot", "pending")?.to_string(),
        harness: required_string(object, "harness", "pending")?.to_string(),
    })
}

/// Convert one pending dispatch item to JSON.
pub fn pending_to_value(pending: &Pending) -> Value {
    let mut object = Map::new();
    object.insert(
        "card_id".to_string(),
        Value::String(pending.card_id.clone()),
    );
    object.insert("slot".to_string(), Value::String(pending.slot.clone()));
    object.insert(
        "harness".to_string(),
        Value::String(pending.harness.clone()),
    );
    object.insert("reviewer".to_string(), Value::Bool(pending.reviewer));
    object.insert("order".to_string(), Value::from(pending.order));
    Value::Object(object)
}

/// Parse a string-to-integer count map (running/limits).
pub fn count_map_from_value(value: &Value) -> Result<Vec<(String, i64)>, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("count map: must be an object"))?;
    let mut entries = Vec::new();
    for (key, item) in object {
        let number = item
            .as_i64()
            .ok_or_else(|| ConversionError::new(format!("count map.{key}: must be an integer")))?;
        entries.push((key.clone(), number));
    }
    Ok(entries)
}

// ---------------- rounds ----------------

/// Parse one round/build execution row preserving candidate_sha presence.
pub fn round_execution_from_value(value: &Value) -> Result<RoundExecution, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("execution: must be an object"))?;
    let state_name = required_string(object, "state", "execution")?;
    let state = ExecState::parse(state_name).ok_or_else(|| {
        ConversionError::new(format!("execution.state: unknown state {state_name}"))
    })?;
    let result_status = match object.get("result_status") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => {
            return Err(ConversionError::new(
                "execution.result_status: must be a string or null",
            ));
        }
    };
    let has_candidate_sha = object.contains_key("candidate_sha");
    let candidate_sha = match object.get("candidate_sha") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => {
            return Err(ConversionError::new(
                "execution.candidate_sha: must be a string or null",
            ));
        }
    };
    Ok(RoundExecution {
        slot: required_string(object, "slot", "execution")?.to_string(),
        infra_retry: required_i64(object, "infra_retry", "execution")?,
        state,
        reason: required_string(object, "reason", "execution")?.to_string(),
        result_status,
        candidate_sha,
        has_candidate_sha,
    })
}

/// Convert one round/build execution row to JSON.
pub fn round_execution_to_value(execution: &RoundExecution) -> Value {
    let mut object = Map::new();
    object.insert("slot".to_string(), Value::String(execution.slot.clone()));
    object.insert(
        "infra_retry".to_string(),
        Value::from(execution.infra_retry),
    );
    object.insert(
        "state".to_string(),
        Value::String(execution.state.as_str().to_string()),
    );
    object.insert(
        "reason".to_string(),
        Value::String(execution.reason.clone()),
    );
    object.insert(
        "result_status".to_string(),
        match &execution.result_status {
            Some(status) => Value::String(status.clone()),
            None => Value::Null,
        },
    );
    if execution.has_candidate_sha {
        object.insert(
            "candidate_sha".to_string(),
            match &execution.candidate_sha {
                Some(sha) => Value::String(sha.clone()),
                None => Value::Null,
            },
        );
    }
    Value::Object(object)
}

fn want_from_value(value: &Value) -> Result<Want, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("dispatch: must be an object"))?;
    Ok(Want {
        stage: parse_stage(required_string(object, "stage", "dispatch")?)?,
        slot: required_string(object, "slot", "dispatch")?.to_string(),
        infra_retry: required_i64(object, "infra_retry", "dispatch")?,
    })
}

fn want_to_value(want: &Want) -> Value {
    let mut object = Map::new();
    object.insert(
        "stage".to_string(),
        Value::String(want.stage.as_str().to_string()),
    );
    object.insert("slot".to_string(), Value::String(want.slot.clone()));
    object.insert("infra_retry".to_string(), Value::from(want.infra_retry));
    Value::Object(object)
}

/// Parse one slot result.
pub fn slot_result_from_value(value: &Value) -> Result<SlotResult, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("slot result: must be an object"))?;
    let execution = match object.get("execution") {
        None | Some(Value::Null) => None,
        Some(inner) => Some(round_execution_from_value(inner)?),
    };
    Ok(SlotResult {
        slot: required_string(object, "slot", "slot result")?.to_string(),
        status: required_string(object, "status", "slot result")?.to_string(),
        execution,
        reason: required_string(object, "reason", "slot result")?.to_string(),
    })
}

/// Convert one slot result to JSON.
pub fn slot_result_to_value(result: &SlotResult) -> Value {
    let mut object = Map::new();
    object.insert("slot".to_string(), Value::String(result.slot.clone()));
    object.insert("status".to_string(), Value::String(result.status.clone()));
    object.insert(
        "execution".to_string(),
        match &result.execution {
            Some(execution) => round_execution_to_value(execution),
            None => Value::Null,
        },
    );
    object.insert("reason".to_string(), Value::String(result.reason.clone()));
    Value::Object(object)
}

/// Parse a round view (dispatch/running/waiting/results/done).
pub fn round_view_from_value(value: &Value) -> Result<RoundView, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("round view: must be an object"))?;
    let dispatch = required_array(object, "dispatch", "round view")?
        .iter()
        .map(want_from_value)
        .collect::<Result<Vec<_>, _>>()?;
    let running = string_array_from_value(
        object
            .get("running")
            .ok_or_else(|| ConversionError::new("round view.running: is required"))?,
    )?;
    let waiting = string_array_from_value(
        object
            .get("waiting")
            .ok_or_else(|| ConversionError::new("round view.waiting: is required"))?,
    )?;
    let results = required_array(object, "results", "round view")?
        .iter()
        .map(slot_result_from_value)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RoundView {
        dispatch,
        running,
        waiting,
        results,
        done: required_bool(object, "done", "round view")?,
    })
}

/// Convert a round view to JSON.
pub fn round_view_to_value(view: &RoundView) -> Value {
    let mut object = Map::new();
    object.insert(
        "dispatch".to_string(),
        Value::Array(view.dispatch.iter().map(want_to_value).collect()),
    );
    object.insert(
        "running".to_string(),
        Value::Array(view.running.iter().cloned().map(Value::String).collect()),
    );
    object.insert(
        "waiting".to_string(),
        Value::Array(view.waiting.iter().cloned().map(Value::String).collect()),
    );
    object.insert(
        "results".to_string(),
        Value::Array(view.results.iter().map(slot_result_to_value).collect()),
    );
    object.insert("done".to_string(), Value::Bool(view.done));
    Value::Object(object)
}

/// Parse a build execution row (same wire shape as a round execution with candidate_sha).
pub fn build_execution_from_value(value: &Value) -> Result<BuildExecution, ConversionError> {
    round_execution_from_value(value)
}

/// Parse a build quota hold/closure.
pub fn build_quota_hold_from_value(value: &Value) -> Result<BuildQuotaHold, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("quota hold: must be an object"))?;
    Ok(BuildQuotaHold {
        slot: required_string(object, "slot", "quota hold")?.to_string(),
        infra_retry: required_i64(object, "infra_retry", "quota hold")?,
        harness: required_string(object, "harness", "quota hold")?.to_string(),
        reason: required_string(object, "reason", "quota hold")?.to_string(),
        until: required_i64(object, "until", "quota hold")?,
    })
}

/// Convert a build quota hold/closure to JSON.
pub fn build_quota_hold_to_value(hold: &BuildQuotaHold) -> Value {
    let mut object = Map::new();
    object.insert("slot".to_string(), Value::String(hold.slot.clone()));
    object.insert("infra_retry".to_string(), Value::from(hold.infra_retry));
    object.insert("harness".to_string(), Value::String(hold.harness.clone()));
    object.insert("reason".to_string(), Value::String(hold.reason.clone()));
    object.insert("until".to_string(), Value::from(hold.until));
    Value::Object(object)
}

/// Convert a build quota view to JSON.
pub fn build_quota_view_to_value(view: &BuildQuotaView) -> Value {
    let mut object = Map::new();
    object.insert(
        "dispatch".to_string(),
        Value::Array(view.dispatch.iter().map(want_to_value).collect()),
    );
    object.insert(
        "running".to_string(),
        Value::Array(view.running.iter().cloned().map(Value::String).collect()),
    );
    object.insert(
        "waiting".to_string(),
        Value::Array(view.waiting.iter().cloned().map(Value::String).collect()),
    );
    object.insert(
        "results".to_string(),
        Value::Array(view.results.iter().map(slot_result_to_value).collect()),
    );
    object.insert(
        "quotaWaits".to_string(),
        Value::Array(
            view.quota_waits
                .iter()
                .map(build_quota_hold_to_value)
                .collect(),
        ),
    );
    object.insert(
        "proposedClosures".to_string(),
        Value::Array(
            view.proposed_closures
                .iter()
                .map(build_quota_hold_to_value)
                .collect(),
        ),
    );
    object.insert("done".to_string(), Value::Bool(view.done));
    Value::Object(object)
}

/// Convert a workflow outcome to JSON.
pub fn outcome_to_value(outcome: &Outcome) -> Value {
    let mut object = Map::new();
    object.insert(
        "kind".to_string(),
        Value::String(outcome.kind_name().to_string()),
    );
    match outcome {
        Outcome::StepBlocked { reason } => {
            object.insert("reason".to_string(), Value::String(reason.clone()));
        }
        Outcome::BuildVerdict { ci, reason } => {
            object.insert("ci".to_string(), Value::String(ci.as_str().to_string()));
            if let Some(reason) = reason {
                object.insert("reason".to_string(), Value::String(reason.clone()));
            }
        }
        Outcome::Merged { compliant } => {
            object.insert("compliant".to_string(), Value::Bool(*compliant));
        }
        Outcome::ProducerSucceeded
        | Outcome::ReviewApproved
        | Outcome::ChangesRequested
        | Outcome::ClosedUnmerged => {}
    }
    Value::Object(object)
}

// ---------------- commands / card intents ----------------

/// Parse a command object (`kind`, optional `arg`).
pub fn command_from_value(value: &Value) -> Result<Command, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("command: must be an object"))?;
    let kind_name = required_string(object, "kind", "command")?;
    let kind = CommandKind::parse(kind_name)
        .ok_or_else(|| ConversionError::new(format!("command.kind: unknown kind {kind_name}")))?;
    let arg = match object.get("arg") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => {
            return Err(ConversionError::new(
                "command.arg: must be a string or null",
            ));
        }
    };
    Ok(Command { kind, arg })
}

/// Convert a command to JSON.
pub fn command_to_value(command: &Command) -> Value {
    let mut object = Map::new();
    object.insert(
        "kind".to_string(),
        Value::String(command.kind.as_str().to_string()),
    );
    object.insert(
        "arg".to_string(),
        match &command.arg {
            Some(arg) => Value::String(arg.clone()),
            None => Value::Null,
        },
    );
    Value::Object(object)
}

/// Parse a comment object for `authorize`.
pub fn comment_from_value(value: &Value) -> Result<Comment, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("comment: must be an object"))?;
    Ok(Comment {
        id: required_i64(object, "id", "comment")?,
        author: required_string(object, "author", "comment")?.to_string(),
        author_is_bot: required_bool(object, "author_is_bot", "comment")?,
        body: required_string(object, "body", "comment")?.to_string(),
        created_at: required_i64(object, "created_at", "comment")?,
        updated_at: required_i64(object, "updated_at", "comment")?,
    })
}

/// Parse a card cursor (`state`, nullable `stage`).
pub fn card_cursor_from_value(value: &Value) -> Result<CardCursor, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("card: must be an object"))?;
    let state_name = required_string(object, "state", "card")?;
    let state = CardState::parse(state_name)
        .ok_or_else(|| ConversionError::new(format!("card.state: unknown state {state_name}")))?;
    let stage = match object.get("stage") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(parse_stage(text)?),
        Some(_) => {
            return Err(ConversionError::new(
                "card.stage: must be a stage string or null",
            ));
        }
    };
    Ok(CardCursor { state, stage })
}

/// Convert a card cursor to JSON.
pub fn card_cursor_to_value(cursor: &CardCursor) -> Value {
    let mut object = Map::new();
    object.insert(
        "state".to_string(),
        Value::String(cursor.state.as_str().to_string()),
    );
    object.insert(
        "stage".to_string(),
        match cursor.stage {
            Some(stage) => Value::String(stage.as_str().to_string()),
            None => Value::Null,
        },
    );
    Value::Object(object)
}

/// Parse a card intent (command, enter-stage, finish-stage or await-approval).
pub fn card_intent_from_value(value: &Value) -> Result<CardIntent, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("intent: must be an object"))?;
    let kind = required_string(object, "kind", "intent")?;
    match kind {
        "enter-stage" => Ok(CardIntent::EnterStage {
            stage: required_string(object, "stage", "intent")?.to_string(),
        }),
        "finish-stage" => Ok(CardIntent::FinishStage {
            outcome: required_string(object, "outcome", "intent")?.to_string(),
        }),
        "await-approval" => Ok(CardIntent::AwaitApproval),
        other => {
            let parsed_kind = CommandKind::parse(other).ok_or_else(|| {
                ConversionError::new(format!("intent.kind: unknown kind {other}"))
            })?;
            let arg = match object.get("arg") {
                None | Some(Value::Null) => None,
                Some(Value::String(text)) => Some(text.clone()),
                Some(_) => {
                    return Err(ConversionError::new("intent.arg: must be a string or null"));
                }
            };
            Ok(CardIntent::Command(Command {
                kind: parsed_kind,
                arg,
            }))
        }
    }
}

/// Convert a card intent to JSON.
pub fn card_intent_to_value(intent: &CardIntent) -> Value {
    match intent {
        CardIntent::Command(command) => command_to_value(command),
        CardIntent::EnterStage { stage } => json_object(vec![
            ("kind", Value::String("enter-stage".to_string())),
            ("stage", Value::String(stage.clone())),
        ]),
        CardIntent::FinishStage { outcome } => json_object(vec![
            ("kind", Value::String("finish-stage".to_string())),
            ("outcome", Value::String(outcome.clone())),
        ]),
        CardIntent::AwaitApproval => {
            json_object(vec![("kind", Value::String("await-approval".to_string()))])
        }
    }
}

fn json_object(entries: Vec<(&str, Value)>) -> Value {
    let mut object = Map::new();
    for (key, value) in entries {
        object.insert(key.to_string(), value);
    }
    Value::Object(object)
}

/// Convert a card intent result to JSON.
pub fn card_intent_result_to_value(result: &CardIntentResult) -> Value {
    match result {
        CardIntentResult::Ok { intent, from, to } => json_object(vec![
            ("ok", Value::Bool(true)),
            ("intent", card_intent_to_value(intent)),
            ("from", card_cursor_to_value(from)),
            ("to", card_cursor_to_value(to)),
        ]),
        CardIntentResult::Err { intent, reason } => json_object(vec![
            ("ok", Value::Bool(false)),
            ("intent", card_intent_to_value(intent)),
            ("reason", Value::String(reason.clone())),
        ]),
    }
}

// ---------------- workflow ----------------

fn agent_spec_from_value(value: &Value) -> Result<AgentSpec, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("agent: must be an object"))?;
    let effort = match object.get("effort") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => {
            return Err(ConversionError::new(
                "agent.effort: must be a string or null",
            ));
        }
    };
    let contexts = string_array_from_value(
        object
            .get("contexts")
            .ok_or_else(|| ConversionError::new("agent.contexts: is required"))?,
    )?;
    Ok(AgentSpec {
        agent: required_string(object, "agent", "agent")?.to_string(),
        harness: required_string(object, "harness", "agent")?.to_string(),
        model: required_string(object, "model", "agent")?.to_string(),
        effort,
        contexts,
    })
}

fn candidate_spec_from_value(value: &Value) -> Result<CandidateSpec, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("candidate: must be an object"))?;
    Ok(CandidateSpec {
        agent: agent_spec_from_value(value)?,
        slot: required_string(object, "slot", "candidate")?.to_string(),
    })
}

fn stage_spec_from_value(value: &Value) -> Result<StageSpec, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("workflow stage: must be an object"))?;
    let phase = parse_phase(required_string(object, "phase", "workflow stage")?)?;
    let candidates = required_array(object, "candidates", "workflow stage")?
        .iter()
        .map(candidate_spec_from_value)
        .collect::<Result<Vec<_>, _>>()?;
    let reviewer = agent_spec_from_value(
        object
            .get("reviewer")
            .ok_or_else(|| ConversionError::new("workflow stage.reviewer: is required"))?,
    )?;
    let reviewer_fallback = match object.get("reviewerFallback") {
        None | Some(Value::Null) => None,
        Some(inner) => Some(agent_spec_from_value(inner)?),
    };
    Ok(StageSpec {
        phase,
        candidates,
        reviewer,
        reviewer_fallback,
        rubric: required_string(object, "rubric", "workflow stage")?.to_string(),
    })
}

/// Parse a workflow model object.
pub fn workflow_spec_from_value(value: &Value) -> Result<WorkflowSpec, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("workflow: must be an object"))?;
    let handoff_name = required_string(object, "handoff", "workflow")?;
    let handoff = Handoff::parse(handoff_name)
        .ok_or_else(|| ConversionError::new(format!("workflow.handoff: unknown {handoff_name}")))?;
    let stages = object
        .get("stages")
        .and_then(Value::as_object)
        .ok_or_else(|| ConversionError::new("workflow.stages: must be an object"))?;
    let stage_for = |phase: &str| -> Result<StageSpec, ConversionError> {
        let value = stages
            .get(phase)
            .ok_or_else(|| ConversionError::new(format!("workflow.stages.{phase}: missing")))?;
        stage_spec_from_value(value)
    };
    Ok(WorkflowSpec {
        name: required_string(object, "name", "workflow")?.to_string(),
        default: required_bool(object, "default", "workflow")?,
        description: required_string(object, "description", "workflow")?.to_string(),
        handoff,
        max_review_attempts: required_i64(object, "maxReviewAttempts", "workflow")?,
        max_infra_retries: required_i64(object, "maxInfraRetries", "workflow")?,
        enabled_through: parse_phase(required_string(object, "enabledThrough", "workflow")?)?,
        spec_stage: stage_for("Spec")?,
        plan_stage: stage_for("Plan")?,
        build_stage: stage_for("Build")?,
    })
}

fn agent_spec_to_value(agent: &AgentSpec) -> Value {
    let mut object = Map::new();
    object.insert("agent".to_string(), Value::String(agent.agent.clone()));
    object.insert("harness".to_string(), Value::String(agent.harness.clone()));
    object.insert("model".to_string(), Value::String(agent.model.clone()));
    object.insert(
        "effort".to_string(),
        match &agent.effort {
            Some(effort) => Value::String(effort.clone()),
            None => Value::Null,
        },
    );
    object.insert(
        "contexts".to_string(),
        Value::Array(agent.contexts.iter().cloned().map(Value::String).collect()),
    );
    Value::Object(object)
}

fn candidate_spec_to_value(candidate: &CandidateSpec) -> Value {
    let mut object = match agent_spec_to_value(&candidate.agent) {
        Value::Object(object) => object,
        _ => Map::new(),
    };
    object.insert("slot".to_string(), Value::String(candidate.slot.clone()));
    Value::Object(object)
}

fn stage_spec_to_value(stage: &StageSpec) -> Value {
    let mut object = Map::new();
    object.insert(
        "phase".to_string(),
        Value::String(stage.phase.as_str().to_string()),
    );
    object.insert(
        "candidates".to_string(),
        Value::Array(
            stage
                .candidates
                .iter()
                .map(candidate_spec_to_value)
                .collect(),
        ),
    );
    object.insert("reviewer".to_string(), agent_spec_to_value(&stage.reviewer));
    object.insert(
        "reviewerFallback".to_string(),
        match &stage.reviewer_fallback {
            Some(fallback) => agent_spec_to_value(fallback),
            None => Value::Null,
        },
    );
    object.insert("rubric".to_string(), Value::String(stage.rubric.clone()));
    Value::Object(object)
}

/// Convert a workflow model back to its wire JSON shape.
pub fn workflow_spec_to_value(workflow: &WorkflowSpec) -> Value {
    let mut stages = Map::new();
    stages.insert(
        "Spec".to_string(),
        stage_spec_to_value(&workflow.spec_stage),
    );
    stages.insert(
        "Plan".to_string(),
        stage_spec_to_value(&workflow.plan_stage),
    );
    stages.insert(
        "Build".to_string(),
        stage_spec_to_value(&workflow.build_stage),
    );
    let mut object = Map::new();
    object.insert("name".to_string(), Value::String(workflow.name.clone()));
    object.insert("default".to_string(), Value::Bool(workflow.default));
    object.insert(
        "description".to_string(),
        Value::String(workflow.description.clone()),
    );
    object.insert(
        "handoff".to_string(),
        Value::String(workflow.handoff.as_str().to_string()),
    );
    object.insert(
        "maxReviewAttempts".to_string(),
        Value::from(workflow.max_review_attempts),
    );
    object.insert(
        "maxInfraRetries".to_string(),
        Value::from(workflow.max_infra_retries),
    );
    object.insert(
        "enabledThrough".to_string(),
        Value::String(workflow.enabled_through.as_str().to_string()),
    );
    object.insert("stages".to_string(), Value::Object(stages));
    Value::Object(object)
}

/// Parse workflow rules (`handoff`, `maxReviewAttempts`).
pub fn rules_from_value(value: &Value) -> Result<Rules, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("rules: must be an object"))?;
    let handoff_name = required_string(object, "handoff", "rules")?;
    let handoff = Handoff::parse(handoff_name)
        .ok_or_else(|| ConversionError::new(format!("rules.handoff: unknown {handoff_name}")))?;
    Ok(Rules {
        handoff,
        max_review_attempts: required_i64(object, "maxReviewAttempts", "rules")?,
    })
}

/// Convert workflow rules to JSON.
pub fn rules_to_value(rules: &Rules) -> Value {
    json_object(vec![
        ("handoff", Value::String(rules.handoff.as_str().to_string())),
        ("maxReviewAttempts", Value::from(rules.max_review_attempts)),
    ])
}

/// Parse a workflow cursor (`stage`, `attempt`).
pub fn cursor_from_value(value: &Value) -> Result<Cursor, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("cursor: must be an object"))?;
    Ok(Cursor {
        stage: parse_stage(required_string(object, "stage", "cursor")?)?,
        attempt: required_i64(object, "attempt", "cursor")?,
    })
}

/// Convert a workflow cursor to JSON.
pub fn cursor_to_value(cursor: &Cursor) -> Value {
    json_object(vec![
        ("stage", Value::String(cursor.stage.as_str().to_string())),
        ("attempt", Value::from(cursor.attempt)),
    ])
}

/// Parse a workflow outcome object.
pub fn outcome_from_value(value: &Value) -> Result<Outcome, ConversionError> {
    let object = value
        .as_object()
        .ok_or_else(|| ConversionError::new("outcome: must be an object"))?;
    let kind = required_string(object, "kind", "outcome")?;
    match kind {
        "ProducerSucceeded" => Ok(Outcome::ProducerSucceeded),
        "ReviewApproved" => Ok(Outcome::ReviewApproved),
        "ChangesRequested" => Ok(Outcome::ChangesRequested),
        "StepBlocked" => Ok(Outcome::StepBlocked {
            reason: required_string(object, "reason", "outcome")?.to_string(),
        }),
        "BuildVerdict" => {
            let ci_name = required_string(object, "ci", "outcome")?;
            let ci = CiState::parse(ci_name)
                .ok_or_else(|| ConversionError::new(format!("outcome.ci: unknown {ci_name}")))?;
            let reason = match object.get("reason") {
                None | Some(Value::Null) => None,
                Some(Value::String(text)) => Some(text.clone()),
                Some(_) => {
                    return Err(ConversionError::new(
                        "outcome.reason: must be a string or null",
                    ));
                }
            };
            Ok(Outcome::BuildVerdict { ci, reason })
        }
        "Merged" => Ok(Outcome::Merged {
            compliant: required_bool(object, "compliant", "outcome")?,
        }),
        "ClosedUnmerged" => Ok(Outcome::ClosedUnmerged),
        other => Err(ConversionError::new(format!(
            "outcome.kind: unknown {other}"
        ))),
    }
}

/// Convert a workflow decision to JSON.
pub fn workflow_decision_to_value(decision: &WorkflowDecision) -> Value {
    match decision {
        WorkflowDecision::Dispatch { stage, attempt } => json_object(vec![
            ("kind", Value::String("Dispatch".to_string())),
            ("stage", Value::String(stage.as_str().to_string())),
            ("attempt", Value::from(*attempt)),
        ]),
        WorkflowDecision::AwaitApproval { phase } => json_object(vec![
            ("kind", Value::String("AwaitApproval".to_string())),
            ("phase", Value::String(phase.as_str().to_string())),
        ]),
        WorkflowDecision::AwaitCi => {
            json_object(vec![("kind", Value::String("AwaitCi".to_string()))])
        }
        WorkflowDecision::MarkReady => {
            json_object(vec![("kind", Value::String("MarkReady".to_string()))])
        }
        WorkflowDecision::Block { reason } => json_object(vec![
            ("kind", Value::String("Block".to_string())),
            ("reason", Value::String(reason.clone())),
        ]),
        WorkflowDecision::Done => json_object(vec![("kind", Value::String("Done".to_string()))]),
        WorkflowDecision::RecordViolation { reason } => json_object(vec![
            ("kind", Value::String("RecordViolation".to_string())),
            ("reason", Value::String(reason.clone())),
        ]),
    }
}

/// Convert a phase to its canonical name.
pub fn phase_name(phase: Phase) -> &'static str {
    phase.as_str()
}
