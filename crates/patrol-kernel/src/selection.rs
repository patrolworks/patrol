//! Pure deterministic selection of one round winner (tie-break, threshold and tie margin).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::gates::GateResult;
use crate::rubric::Rubric;
use crate::scoring::{
    below_floor, blocking_findings, major_findings, total_tenths, Finding, ScoreResult,
    ScoreStatus, Severity,
};
use crate::value::{js_number_string, js_utf16_cmp, Number};

/// Selection failure (`code = "selection"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectionError {
    pub message: String,
}

impl SelectionError {
    pub fn new(message: impl Into<String>) -> Self {
        SelectionError {
            message: message.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        "selection"
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl core::fmt::Display for SelectionError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// Evidence for one candidate in a round.
#[derive(Clone, Debug, PartialEq)]
pub struct CandidateEvidence {
    pub slot: String,
    pub digest: String,
    pub gates: Vec<GateResult>,
    pub score: Option<ScoreResult>,
    pub review_failed: Option<String>,
    pub tokens: Number,
    pub latency_seconds: Number,
    pub size: Number,
}

/// Tie-break names in order.
pub const TIEBREAK_ORDER: &[&str] = &[
    "fewer major findings",
    "higher score in the heaviest categories",
    "fewer tokens",
    "lower latency",
    "smaller output",
    "earlier slot",
];

/// Explicit decision of one round.
#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub winner: Option<String>,
    pub eligible: Vec<(String, bool)>,
    pub totals: Vec<(String, Number)>,
    pub checks: Vec<(String, Vec<GateResult>)>,
    pub reasons: Vec<(String, String)>,
    pub tiebreak: Option<String>,
    pub digests: Vec<(String, String)>,
    pub feedback: Vec<(String, Vec<String>)>,
}

fn tenths_to_number(tenths: i64) -> Number {
    if tenths % 10 == 0 {
        Number::Integer(tenths / 10)
    } else {
        Number::Float(tenths as f64 / 10.0)
    }
}

fn number_compare(left: Number, right: Number) -> Ordering {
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

fn failed_gates_text(gates: &[GateResult]) -> String {
    gates
        .iter()
        .filter(|gate| !gate.passed)
        .map(|gate| {
            if gate.detail.is_empty() {
                format!("gate {} failed", gate.id)
            } else {
                format!("gate {} failed: {}", gate.id, gate.detail)
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn score_scored(score: &Option<ScoreResult>) -> Option<&ScoreResult> {
    score
        .as_ref()
        .filter(|score| score.status == ScoreStatus::Scored)
}

fn reason_of(rubric: &Rubric, evidence: &CandidateEvidence) -> String {
    let failed = failed_gates_text(&evidence.gates);
    if !failed.is_empty() {
        return failed;
    }
    if let Some(review_failed) = &evidence.review_failed {
        return format!("review failed: {review_failed}");
    }
    let Some(score) = &evidence.score else {
        return String::from("not reviewed");
    };
    if score.is_blocked() {
        return format!(
            "review blocked: {}",
            score.prerequisite.clone().unwrap_or_default()
        );
    }
    if !blocking_findings(score).is_empty() {
        return String::from("blocking finding");
    }
    let floor = below_floor(rubric, score);
    if !floor.is_empty() {
        return format!("below the floor in {}", floor.join(", "));
    }
    match total_tenths(rubric, score) {
        Ok(tenths) => {
            let points = tenths as f64 / 10.0;
            if points < rubric.threshold.as_f64() {
                format!("total below {}", js_number_string(rubric.threshold))
            } else {
                String::new()
            }
        }
        Err(_) => String::from("not reviewed"),
    }
}

fn finding_feedback(finding: &Finding) -> String {
    let location = finding
        .location
        .as_ref()
        .map(|location| format!(" ({location})"))
        .unwrap_or_default();
    format!(
        "[{}] {}: {}{}",
        finding.severity.as_str(),
        finding.category,
        finding.summary,
        location
    )
}

fn feedback_of(rubric: &Rubric, evidence: &CandidateEvidence) -> Vec<String> {
    let mut out: Vec<String> = evidence
        .gates
        .iter()
        .filter(|gate| !gate.passed)
        .map(|gate| {
            let detail = if gate.detail.is_empty() {
                "see the rubric"
            } else {
                gate.detail.as_str()
            };
            format!("Gate {} failed: {detail}", gate.id)
        })
        .collect();
    let Some(score) = &evidence.score else {
        return out;
    };
    if score.is_blocked() {
        out.push(format!(
            "Review blocked: {}",
            score.prerequisite.clone().unwrap_or_default()
        ));
        return out;
    }
    for finding in &score.findings {
        if matches!(finding.severity, Severity::Blocking | Severity::Major) {
            out.push(finding_feedback(finding));
        }
    }
    let floor = below_floor(rubric, score);
    if !floor.is_empty() {
        out.push(format!("Below the floor in {}", floor.join(", ")));
    }
    if let Ok(tenths) = total_tenths(rubric, score) {
        let total_number = tenths_to_number(tenths);
        let points = tenths as f64 / 10.0;
        if points < rubric.threshold.as_f64() {
            out.push(format!(
                "Total {} is below {}",
                js_number_string(total_number),
                js_number_string(rubric.threshold)
            ));
        }
    }
    out
}

enum TieValue {
    Number(Number),
    Text(String),
}

fn compare_tie_value(left: &TieValue, right: &TieValue) -> Ordering {
    match (left, right) {
        (TieValue::Number(a), TieValue::Number(b)) => number_compare(*a, *b),
        (TieValue::Text(a), TieValue::Text(b)) => js_utf16_cmp(a, b),
        _ => Ordering::Equal,
    }
}

fn compare_tie_keys(left: &[TieValue], right: &[TieValue]) -> Ordering {
    let size = left.len().max(right.len());
    for index in 0..size {
        let Some(a) = left.get(index) else {
            continue;
        };
        let Some(b) = right.get(index) else {
            continue;
        };
        let ordering = compare_tie_value(a, b);
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    Ordering::Equal
}

fn tie_key(rubric: &Rubric, evidence: &CandidateEvidence) -> Vec<TieValue> {
    let scored = score_scored(&evidence.score);
    let majors = scored
        .map(|score| major_findings(score).len() as i64)
        .unwrap_or(0);
    let heaviest = rubric
        .categories
        .iter()
        .map(|category| category.weight)
        .max()
        .unwrap_or(0);
    let heavy_points = match scored {
        Some(score) => rubric
            .categories
            .iter()
            .filter(|category| category.weight == heaviest)
            .map(|category| score.category_score(&category.id).unwrap_or(0))
            .sum::<i64>(),
        None => 0,
    };
    vec![
        TieValue::Number(Number::Integer(majors)),
        TieValue::Number(Number::Integer(-heavy_points)),
        TieValue::Number(evidence.tokens),
        TieValue::Number(evidence.latency_seconds),
        TieValue::Number(evidence.size),
        TieValue::Text(evidence.slot.clone()),
    ]
}

fn tie_keys_equal(left: &[TieValue], right: &[TieValue]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter().zip(right).all(|(a, b)| match (a, b) {
        (TieValue::Number(x), TieValue::Number(y)) => x.as_f64() == y.as_f64(),
        (TieValue::Text(x), TieValue::Text(y)) => x == y,
        _ => false,
    })
}

/// Select the winner of one round deterministically.
pub fn select(
    rubric: &Rubric,
    candidates: &[CandidateEvidence],
) -> Result<Decision, SelectionError> {
    let mut seen: Vec<&str> = Vec::new();
    for candidate in candidates {
        if seen.contains(&candidate.slot.as_str()) {
            return Err(SelectionError::new(format!(
                "two candidates share the slot {}",
                candidate.slot
            )));
        }
        seen.push(&candidate.slot);
        if let Some(score) = &candidate.score {
            if score.candidate != candidate.slot {
                return Err(SelectionError::new(format!(
                    "the score of slot {} belongs to {}",
                    candidate.slot, score.candidate
                )));
            }
        }
    }
    let mut totals_tenths: Vec<(String, i64)> = Vec::new();
    let mut checks: Vec<(String, Vec<GateResult>)> = Vec::new();
    let mut digests: Vec<(String, String)> = Vec::new();
    for candidate in candidates {
        if let Some(score) = score_scored(&candidate.score) {
            if let Ok(tenths) = total_tenths(rubric, score) {
                totals_tenths.push((candidate.slot.clone(), tenths));
            }
        }
        checks.push((candidate.slot.clone(), candidate.gates.clone()));
        digests.push((candidate.slot.clone(), candidate.digest.clone()));
    }
    let mut reasons: Vec<(String, String)> = Vec::new();
    let mut eligible: Vec<(String, bool)> = Vec::new();
    for candidate in candidates {
        let reason = reason_of(rubric, candidate);
        eligible.push((candidate.slot.clone(), reason.is_empty()));
        reasons.push((candidate.slot.clone(), reason));
    }
    let totals: Vec<(String, Number)> = totals_tenths
        .iter()
        .map(|(slot, tenths)| (slot.clone(), tenths_to_number(*tenths)))
        .collect();
    let pool: Vec<&CandidateEvidence> = candidates
        .iter()
        .filter(|candidate| {
            eligible
                .iter()
                .find(|(slot, _)| slot == &candidate.slot)
                .map(|(_, value)| *value)
                .unwrap_or(false)
        })
        .collect();
    if pool.is_empty() {
        let feedback: Vec<(String, Vec<String>)> = candidates
            .iter()
            .map(|candidate| (candidate.slot.clone(), feedback_of(rubric, candidate)))
            .collect();
        return Ok(Decision {
            winner: None,
            eligible,
            totals,
            checks,
            reasons,
            tiebreak: None,
            digests,
            feedback,
        });
    }
    let total_for = |slot: &str| -> i64 {
        totals_tenths
            .iter()
            .find(|(candidate_slot, _)| candidate_slot == slot)
            .map(|(_, tenths)| *tenths)
            .unwrap_or(0)
    };
    let best = pool
        .iter()
        .map(|candidate| total_for(&candidate.slot))
        .max()
        .unwrap_or(0);
    let margin = rubric.tie_margin.as_f64();
    let mut in_margin: Vec<&CandidateEvidence> = pool
        .iter()
        .copied()
        .filter(|candidate| {
            (total_for(&candidate.slot) as f64 / 10.0) >= (best as f64 / 10.0) - margin
        })
        .collect();
    in_margin
        .sort_by(|left, right| compare_tie_keys(&tie_key(rubric, left), &tie_key(rubric, right)));
    let Some(winner) = in_margin.first().copied() else {
        return Ok(Decision {
            winner: None,
            eligible,
            totals,
            checks,
            reasons,
            tiebreak: None,
            digests,
            feedback: Vec::new(),
        });
    };
    let tiebreak = in_margin.get(1).and_then(|runner_up| {
        let left = tie_key(rubric, winner);
        let right = tie_key(rubric, runner_up);
        if tie_keys_equal(&left, &right) {
            return None;
        }
        let index = left
            .iter()
            .zip(right.iter())
            .position(|(a, b)| compare_tie_value(a, b) != Ordering::Equal)?;
        TIEBREAK_ORDER.get(index).map(|name| String::from(*name))
    });
    let feedback: Vec<(String, Vec<String>)> = candidates
        .iter()
        .filter(|candidate| candidate.slot != winner.slot)
        .map(|candidate| (candidate.slot.clone(), feedback_of(rubric, candidate)))
        .collect();
    Ok(Decision {
        winner: Some(winner.slot.clone()),
        eligible,
        totals,
        checks,
        reasons,
        tiebreak,
        digests,
        feedback,
    })
}
