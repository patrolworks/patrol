//! Pure round planning: dispatch, retries, quota holds and outcomes.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::stage::Stage;
use crate::workflow::Outcome;

/// Prefix marking quota failures.
pub const QUOTA_PREFIX: &str = "quota: ";
/// Maximum quota failures per slot before it becomes terminal.
pub const MAX_QUOTA_FAILURES: usize = 24;

/// Execution state vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecState {
    Intent,
    Creating,
    Provisioning,
    Running,
    Collecting,
    Accepted,
    Failed,
    Cancelled,
    Uncertain,
}

impl ExecState {
    pub fn as_str(self) -> &'static str {
        match self {
            ExecState::Intent => "intent",
            ExecState::Creating => "creating",
            ExecState::Provisioning => "provisioning",
            ExecState::Running => "running",
            ExecState::Collecting => "collecting",
            ExecState::Accepted => "accepted",
            ExecState::Failed => "failed",
            ExecState::Cancelled => "cancelled",
            ExecState::Uncertain => "uncertain",
        }
    }

    pub fn parse(text: &str) -> Option<ExecState> {
        match text {
            "intent" => Some(ExecState::Intent),
            "creating" => Some(ExecState::Creating),
            "provisioning" => Some(ExecState::Provisioning),
            "running" => Some(ExecState::Running),
            "collecting" => Some(ExecState::Collecting),
            "accepted" => Some(ExecState::Accepted),
            "failed" => Some(ExecState::Failed),
            "cancelled" => Some(ExecState::Cancelled),
            "uncertain" => Some(ExecState::Uncertain),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            ExecState::Accepted | ExecState::Failed | ExecState::Cancelled
        )
    }
}

/// Fields a round reads from one execution row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundExecution {
    pub slot: String,
    pub infra_retry: i64,
    pub state: ExecState,
    pub reason: String,
    pub result_status: Option<String>,
    /// Build-stage executions carry a candidate commit; plain round reads leave this `None`.
    pub candidate_sha: Option<String>,
    /// Whether the wire row carried the `candidate_sha` key (including a nullable value), so a
    /// build-quota view can preserve the exact row shape it was handed.
    pub has_candidate_sha: bool,
}

/// Alias for build-stage executions carrying a candidate SHA.
pub type BuildExecution = RoundExecution;

/// One dispatch request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Want {
    pub stage: Stage,
    pub slot: String,
    pub infra_retry: i64,
}

/// Result of one slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotResult {
    pub slot: String,
    pub status: String,
    pub execution: Option<RoundExecution>,
    pub reason: String,
}

/// Round view used by dispatch and build-quota helpers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundView {
    pub dispatch: Vec<Want>,
    pub running: Vec<String>,
    pub waiting: Vec<String>,
    pub results: Vec<SlotResult>,
    pub done: bool,
}

/// Build quota hold/closure entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildQuotaHold {
    pub slot: String,
    pub infra_retry: i64,
    pub harness: String,
    pub reason: String,
    pub until: i64,
}

/// Build quota view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildQuotaView {
    pub dispatch: Vec<Want>,
    pub running: Vec<String>,
    pub waiting: Vec<String>,
    pub results: Vec<SlotResult>,
    pub quota_waits: Vec<BuildQuotaHold>,
    pub proposed_closures: Vec<BuildQuotaHold>,
    pub done: bool,
}

/// Whether a build execution is a successful delivery with a candidate commit.
pub fn is_build_delivery(execution: &BuildExecution) -> bool {
    execution.state == ExecState::Accepted
        && execution.result_status.as_deref() == Some("succeeded")
        && execution.candidate_sha.is_some()
}

/// Whether an execution failed because of quota.
pub fn is_quota(execution: &RoundExecution) -> bool {
    execution.state == ExecState::Failed && execution.reason.starts_with(QUOTA_PREFIX)
}

fn can_retry(last: &RoundExecution, mine: &[&RoundExecution], max_infra_retries: i64) -> bool {
    if is_quota(last) {
        return mine.iter().filter(|execution| is_quota(execution)).count() < MAX_QUOTA_FAILURES;
    }
    let spent = mine
        .iter()
        .filter(|execution| execution.state == ExecState::Failed && !is_quota(execution))
        .count() as i64;
    last.state == ExecState::Failed && spent <= max_infra_retries
}

/// Compute what to dispatch and whether a round is over.
pub fn view(
    stage: Stage,
    slots: &[String],
    executions: &[RoundExecution],
    max_infra_retries: i64,
    waiting: &[String],
) -> RoundView {
    let mut dispatch: Vec<Want> = Vec::new();
    let mut running: Vec<String> = Vec::new();
    let mut held: Vec<String> = Vec::new();
    let mut results: Vec<SlotResult> = Vec::new();
    for slot in slots {
        let mine: Vec<&RoundExecution> = executions
            .iter()
            .filter(|execution| &execution.slot == slot)
            .collect();
        let mut last: Option<&RoundExecution> = None;
        for execution in &mine {
            last = match last {
                None => Some(execution),
                Some(best) if execution.infra_retry > best.infra_retry => Some(execution),
                Some(best) => Some(best),
            };
        }
        match last {
            None => {
                if waiting.iter().any(|entry| entry == slot) {
                    held.push(slot.clone());
                } else {
                    dispatch.push(Want {
                        stage,
                        slot: slot.clone(),
                        infra_retry: 0,
                    });
                }
            }
            Some(last) => {
                if !last.state.is_terminal() {
                    running.push(slot.clone());
                } else if last.state == ExecState::Accepted {
                    let status = match &last.result_status {
                        Some(status) if !status.is_empty() => status.clone(),
                        _ => String::from("succeeded"),
                    };
                    results.push(SlotResult {
                        slot: slot.clone(),
                        status,
                        execution: Some(last.clone()),
                        reason: last.reason.clone(),
                    });
                } else if can_retry(last, &mine, max_infra_retries) {
                    dispatch.push(Want {
                        stage,
                        slot: slot.clone(),
                        infra_retry: last.infra_retry.saturating_add(1),
                    });
                } else {
                    let reason = if last.reason.is_empty() {
                        String::from(last.state.as_str())
                    } else {
                        last.reason.clone()
                    };
                    results.push(SlotResult {
                        slot: slot.clone(),
                        status: String::from("failed"),
                        execution: Some(last.clone()),
                        reason,
                    });
                }
            }
        }
    }
    let done = dispatch.is_empty() && running.is_empty() && held.is_empty();
    RoundView {
        dispatch,
        running,
        waiting: held,
        results,
        done,
    }
}

/// Apply build quota holds and closures on top of a round view.
pub fn build_quota_view(
    base: &RoundView,
    executions: &[BuildExecution],
    holds: &[BuildQuotaHold],
    closures: &[BuildQuotaHold],
) -> BuildQuotaView {
    let mut dispatch: Vec<Want> = Vec::new();
    let waiting = base.waiting.clone();
    let mut results = base.results.clone();
    let mut quota_waits: Vec<BuildQuotaHold> = Vec::new();
    let mut proposed_closures: Vec<BuildQuotaHold> = Vec::new();
    let deliveries: Vec<&BuildExecution> = executions
        .iter()
        .filter(|execution| is_build_delivery(execution))
        .collect();
    let mut waiting = waiting;
    for want in &base.dispatch {
        let matches =
            |hold: &BuildQuotaHold| hold.slot == want.slot && hold.infra_retry == want.infra_retry;
        let closed = closures.iter().find(|hold| matches(hold));
        let held = holds.iter().find(|hold| matches(hold));
        if let Some(closed) = closed {
            let previous_retry = want.infra_retry as i128 - 1;
            let previous = executions.iter().find(|execution| {
                execution.slot == want.slot && execution.infra_retry as i128 == previous_retry
            });
            results.push(SlotResult {
                slot: want.slot.clone(),
                status: String::from("skipped_quota"),
                execution: previous.cloned(),
                reason: closed.reason.clone(),
            });
        } else if let Some(held) = held {
            waiting.push(want.slot.clone());
            quota_waits.push(held.clone());
            if deliveries
                .iter()
                .any(|execution| execution.slot != want.slot)
            {
                proposed_closures.push(held.clone());
            }
        } else {
            dispatch.push(want.clone());
        }
    }
    let done = dispatch.is_empty() && base.running.is_empty() && waiting.is_empty();
    BuildQuotaView {
        dispatch,
        running: base.running.clone(),
        waiting,
        results,
        quota_waits,
        proposed_closures,
        done,
    }
}

/// Convert producer slot results into a workflow outcome.
pub fn producer_outcome(results: &[SlotResult]) -> Outcome {
    if results.iter().any(|result| result.status == "succeeded") {
        return Outcome::ProducerSucceeded;
    }
    let blocked: Vec<&SlotResult> = results
        .iter()
        .filter(|result| result.status == "blocked")
        .collect();
    if !blocked.is_empty() {
        let reason = blocked
            .iter()
            .map(|result| format!("candidate {}: {}", result.slot, result.reason))
            .collect::<Vec<_>>()
            .join("; ");
        return Outcome::StepBlocked { reason };
    }
    let reason = format!(
        "all candidates failed: {}",
        results
            .iter()
            .map(|result| format!("{}: {}", result.slot, result.reason))
            .collect::<Vec<_>>()
            .join("; ")
    );
    Outcome::StepBlocked { reason }
}

/// Slots whose producer result succeeded.
pub fn review_slots(producer_results: &[SlotResult]) -> Vec<String> {
    producer_results
        .iter()
        .filter(|result| result.status == "succeeded")
        .map(|result| result.slot.clone())
        .collect()
}
