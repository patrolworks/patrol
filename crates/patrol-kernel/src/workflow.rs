//! Pure workflow model and stage transitions.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::stage::{Phase, Stage};

/// Handoff mode between phases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handoff {
    Automatic,
    Manual,
}

impl Handoff {
    pub fn as_str(self) -> &'static str {
        match self {
            Handoff::Automatic => "automatic",
            Handoff::Manual => "manual",
        }
    }

    pub fn parse(text: &str) -> Option<Handoff> {
        match text {
            "automatic" => Some(Handoff::Automatic),
            "manual" => Some(Handoff::Manual),
            _ => None,
        }
    }
}

/// One agent configuration in a workflow stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentSpec {
    pub agent: String,
    pub harness: String,
    pub model: String,
    pub effort: Option<String>,
    pub contexts: Vec<String>,
}

/// One candidate slot configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateSpec {
    pub agent: AgentSpec,
    pub slot: String,
}

/// Configuration of one phase stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageSpec {
    pub phase: Phase,
    pub candidates: Vec<CandidateSpec>,
    pub reviewer: AgentSpec,
    pub reviewer_fallback: Option<AgentSpec>,
    pub rubric: String,
}

/// Workflow configuration with its three phase stages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowSpec {
    pub name: String,
    pub default: bool,
    pub description: String,
    pub handoff: Handoff,
    pub max_review_attempts: i64,
    pub max_infra_retries: i64,
    pub enabled_through: Phase,
    pub spec_stage: StageSpec,
    pub plan_stage: StageSpec,
    pub build_stage: StageSpec,
}

impl WorkflowSpec {
    pub fn stage_spec(&self, phase: Phase) -> &StageSpec {
        match phase {
            Phase::Spec => &self.spec_stage,
            Phase::Plan => &self.plan_stage,
            Phase::Build => &self.build_stage,
        }
    }
}

/// Decision rules extracted from a workflow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    pub handoff: Handoff,
    pub max_review_attempts: i64,
}

/// Cursor identifying the current stage attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub stage: Stage,
    pub attempt: i64,
}

/// CI state in a build verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CiState {
    Success,
    Failure,
    Pending,
    Infra,
}

impl CiState {
    pub fn as_str(self) -> &'static str {
        match self {
            CiState::Success => "success",
            CiState::Failure => "failure",
            CiState::Pending => "pending",
            CiState::Infra => "infra",
        }
    }

    pub fn parse(text: &str) -> Option<CiState> {
        match text {
            "success" => Some(CiState::Success),
            "failure" => Some(CiState::Failure),
            "pending" => Some(CiState::Pending),
            "infra" => Some(CiState::Infra),
            _ => None,
        }
    }
}

/// Stage outcome fed to `decide`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    ProducerSucceeded,
    ReviewApproved,
    ChangesRequested,
    StepBlocked { reason: String },
    BuildVerdict { ci: CiState, reason: Option<String> },
    Merged { compliant: bool },
    ClosedUnmerged,
}

impl Outcome {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Outcome::ProducerSucceeded => "ProducerSucceeded",
            Outcome::ReviewApproved => "ReviewApproved",
            Outcome::ChangesRequested => "ChangesRequested",
            Outcome::StepBlocked { .. } => "StepBlocked",
            Outcome::BuildVerdict { .. } => "BuildVerdict",
            Outcome::Merged { .. } => "Merged",
            Outcome::ClosedUnmerged => "ClosedUnmerged",
        }
    }
}

/// Decision produced by `decide`/`approve_handoff`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Dispatch { stage: Stage, attempt: i64 },
    AwaitApproval { phase: Phase },
    AwaitCi,
    MarkReady,
    Block { reason: String },
    Done,
    RecordViolation { reason: String },
}

/// Extract decision rules from a workflow.
pub fn rules_of(workflow: &WorkflowSpec) -> Rules {
    Rules {
        handoff: workflow.handoff,
        max_review_attempts: workflow.max_review_attempts,
    }
}

/// Next phase in Spec -> Plan -> Build order.
pub fn next_phase_of(phase: Phase) -> Option<Phase> {
    phase.next()
}

/// Look up a stage spec by phase or stage name.
pub fn stage_of<'a>(workflow: &'a WorkflowSpec, name: &str) -> Option<&'a StageSpec> {
    let phase = Phase::parse(name).or_else(|| Stage::parse(name).map(|stage| stage.phase()))?;
    Some(workflow.stage_spec(phase))
}

/// Candidate spec for a producer stage and slot.
pub fn candidate_for<'a>(
    workflow: &'a WorkflowSpec,
    stage: Stage,
    slot: &str,
) -> Option<&'a CandidateSpec> {
    if stage.is_review() {
        return None;
    }
    workflow
        .stage_spec(stage.phase())
        .candidates
        .iter()
        .find(|candidate| candidate.slot == slot)
}

/// Blind reviewer for a review stage, honoring harness avoidance and fallback.
pub fn reviewer_for<'a>(
    workflow: &'a WorkflowSpec,
    stage: Stage,
    avoid_harnesses: &[String],
) -> Option<&'a AgentSpec> {
    if !stage.is_review() {
        return None;
    }
    let spec = workflow.stage_spec(stage.phase());
    if !avoid_harnesses
        .iter()
        .any(|harness| harness == &spec.reviewer.harness)
    {
        return Some(&spec.reviewer);
    }
    match &spec.reviewer_fallback {
        Some(fallback)
            if !avoid_harnesses
                .iter()
                .any(|harness| harness == &fallback.harness) =>
        {
            Some(fallback)
        }
        _ => None,
    }
}

/// Producer stage for a phase.
pub fn producer_stage_for(phase: Phase) -> Stage {
    phase.producer_stage()
}

/// Review stage for a phase.
pub fn review_stage_for(phase: Phase) -> Stage {
    phase.review_stage()
}

/// After a manual handoff approval, the following phase starts at attempt 1.
pub fn approve_handoff(phase: Phase) -> Decision {
    match phase.next() {
        None => Decision::Block {
            reason: format!("no phase after {}", phase.as_str()),
        },
        Some(following) => Decision::Dispatch {
            stage: producer_stage_for(following),
            attempt: 1,
        },
    }
}

fn rework(cursor: Cursor, rules: Rules, why: &str) -> Decision {
    if cursor.attempt >= rules.max_review_attempts {
        Decision::Block {
            reason: format!(
                "review limit reached ({}): {why}",
                rules.max_review_attempts
            ),
        }
    } else {
        Decision::Dispatch {
            stage: producer_stage_for(cursor.stage.phase()),
            attempt: cursor.attempt.saturating_add(1),
        }
    }
}

/// Deterministic workflow decision for one stage outcome.
pub fn decide(cursor: Cursor, outcome: &Outcome, rules: Rules) -> Decision {
    let phase = cursor.stage.phase();
    let reviewing = cursor.stage.is_review();
    let mismatch = || Decision::Block {
        reason: format!(
            "outcome {} is not valid for {}",
            outcome.kind_name(),
            cursor.stage.as_str()
        ),
    };
    match outcome {
        Outcome::StepBlocked { reason } => Decision::Block {
            reason: reason.clone(),
        },
        Outcome::ProducerSucceeded => {
            if reviewing {
                mismatch()
            } else {
                Decision::Dispatch {
                    stage: review_stage_for(phase),
                    attempt: cursor.attempt,
                }
            }
        }
        Outcome::ReviewApproved => {
            if !reviewing {
                return mismatch();
            }
            if phase == Phase::Build {
                return Decision::AwaitCi;
            }
            let Some(following) = phase.next() else {
                return Decision::Block {
                    reason: format!("no phase after {}", phase.as_str()),
                };
            };
            match rules.handoff {
                Handoff::Manual => Decision::AwaitApproval { phase },
                Handoff::Automatic => Decision::Dispatch {
                    stage: producer_stage_for(following),
                    attempt: 1,
                },
            }
        }
        Outcome::ChangesRequested => {
            if reviewing {
                rework(cursor, rules, "no candidate reached the bar")
            } else {
                mismatch()
            }
        }
        Outcome::BuildVerdict { ci, reason } => {
            if cursor.stage != Stage::BuildReview {
                return mismatch();
            }
            match ci {
                CiState::Success => Decision::MarkReady,
                CiState::Pending => Decision::AwaitCi,
                CiState::Infra => Decision::Block {
                    reason: match reason {
                        Some(text) if !text.is_empty() => text.clone(),
                        _ => String::from("CI infrastructure failure"),
                    },
                },
                CiState::Failure => rework(cursor, rules, "CI failed"),
            }
        }
        Outcome::Merged { compliant } => {
            if *compliant {
                Decision::Done
            } else {
                Decision::RecordViolation {
                    reason: String::from("pull request merged outside the approved candidate"),
                }
            }
        }
        Outcome::ClosedUnmerged => Decision::Block {
            reason: String::from("pull request closed without merge"),
        },
    }
}
