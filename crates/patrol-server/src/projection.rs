//! Blind-review projection layer (types/helpers/fixtures; end-to-end A/B/C wiring is R2.1.2).
//!
//! During a blind review window all public reads must use opaque candidate/review ids, order by
//! opaque id and omit identity/lateral fields (`execution_id`, `slot`, `harness`, `model`,
//! `dispatch_key`, `candidate_sha`, timestamps, artifact size, attempts/infra_retry, SSE order/seq
//! and correlating metadata) while preserving the principal/actor identity and internal audit.
//! The boundary is **local-trusted**: the same UID, database and `blind.key` are not a sandbox;
//! projection protects API/CLI/SSE readers, not a local process that can read state files.
#![forbid(unsafe_code)]

use serde::Serialize;

use patrol_engine::blind::validate_opaque_id;
use patrol_kernel::ProblemKind;
use patrol_store::{AuditEntry, Card, Execution, OutboxEntry, Problem};

use crate::events::CardEvent;

/// Declared local-trusted boundary text (also documented in `docs/R2.1.1.md` and README).
pub const LOCAL_TRUSTED_BOUNDARY: &str = "local-trusted: the same UID, database and blind.key are not a sandbox; blind projection protects API/CLI/SSE readers, not local state-file access";

/// Closed list of surfaces audited/projected by the blind layer (documented in `docs/R2.1.1.md`).
pub const CLOSED_SURFACES: [&str; 14] = [
    "routes",
    "DTOs",
    "CLI",
    "409",
    "replay",
    "errors",
    "SSE",
    "stats",
    "problems",
    "audit-list",
    "card",
    "board",
    "execution",
    "outbox",
];

/// Single audited reveal action name.
pub const REVEAL_AUDIT_ACTION: &str = "blind.reveal";

/// Target types whose `target_id` may be shown during a blind window (allowlist). Every other
/// target type (execution/outbox/artifact/score/receipt/selection/approval/problem/request/quota/
/// blind_key/unknown) is redacted to an opaque id or omitted.
pub const BLIND_AUDIT_VISIBLE_TARGET_TYPES: [&str; 5] =
    ["card", "user", "session", "token", "auth"];

/// Closed error/conflict codes for projected errors; no free-form message from callers is echoed
/// during a blind window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlindErrorCode {
    Forbidden,
    NotFound,
    Validation,
    InvalidCredentials,
    Throttled,
    PayloadTooLarge,
    MethodNotAllowed,
    RequestMismatch,
    VersionMismatch,
    InvalidTransition,
    ExecutionActive,
    ExecutionUncertain,
    ExecutionMismatch,
    Unavailable,
    Internal,
}

impl BlindErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            BlindErrorCode::Forbidden => "forbidden",
            BlindErrorCode::NotFound => "not_found",
            BlindErrorCode::Validation => "validation",
            BlindErrorCode::InvalidCredentials => "invalid_credentials",
            BlindErrorCode::Throttled => "throttled",
            BlindErrorCode::PayloadTooLarge => "payload_too_large",
            BlindErrorCode::MethodNotAllowed => "method_not_allowed",
            BlindErrorCode::RequestMismatch => "request_mismatch",
            BlindErrorCode::VersionMismatch => "version_mismatch",
            BlindErrorCode::InvalidTransition => "invalid_transition",
            BlindErrorCode::ExecutionActive => "execution_active",
            BlindErrorCode::ExecutionUncertain => "execution_uncertain",
            BlindErrorCode::ExecutionMismatch => "execution_mismatch",
            BlindErrorCode::Unavailable => "unavailable",
            BlindErrorCode::Internal => "internal",
        }
    }
}

/// Blind review window phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlindPhase {
    PreBlind,
    Blind,
    Revealed,
}

impl BlindPhase {
    pub fn is_blind(self) -> bool {
        matches!(self, BlindPhase::Blind)
    }
}

/// Safe projection error (no identity/lateral values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectionError {
    InvalidOpaqueId,
    EmptyActor,
    EmptyTarget,
    InvalidTransition,
    NotBlind,
    AlreadyRevealed,
    WindowClosed,
}

impl std::fmt::Display for ProjectionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            ProjectionError::InvalidOpaqueId => "opaque id must be c-/r- followed by 16 hex",
            ProjectionError::EmptyActor => "actor id must not be empty",
            ProjectionError::EmptyTarget => "reveal target id must not be empty",
            ProjectionError::InvalidTransition => "invalid blind window transition",
            ProjectionError::NotBlind => "reveal requires an active blind window",
            ProjectionError::AlreadyRevealed => "blind window was already revealed once",
            ProjectionError::WindowClosed => "blind window is closed after reveal",
        })
    }
}

impl std::error::Error for ProjectionError {}

/// Window helper: blind starts at the first candidate dispatch and ends at the single audited
/// reveal (`Blind -> Revealed`). A revealed window cannot re-enter blind (no second review in the
/// same round after reveal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlindWindow {
    phase: BlindPhase,
}

impl BlindWindow {
    pub const fn pre_blind() -> Self {
        Self {
            phase: BlindPhase::PreBlind,
        }
    }

    pub const fn blind() -> Self {
        Self {
            phase: BlindPhase::Blind,
        }
    }

    pub const fn revealed() -> Self {
        Self {
            phase: BlindPhase::Revealed,
        }
    }

    pub const fn phase(self) -> BlindPhase {
        self.phase
    }

    /// Start the single blind window on the first candidate dispatch.
    pub fn begin_blind(&mut self) -> Result<(), ProjectionError> {
        match self.phase {
            BlindPhase::PreBlind => {
                self.phase = BlindPhase::Blind;
                Ok(())
            }
            BlindPhase::Blind => Err(ProjectionError::InvalidTransition),
            BlindPhase::Revealed => Err(ProjectionError::WindowClosed),
        }
    }

    /// Reveal helper: one action/audit record, only from an active blind window. Repeated reveal
    /// returns `AlreadyRevealed` and produces no second audit action.
    pub fn reveal(
        &mut self,
        target_id: &str,
        actor_id: &str,
    ) -> Result<RevealAuditAction, ProjectionError> {
        if target_id.trim().is_empty() {
            return Err(ProjectionError::EmptyTarget);
        }
        if actor_id.trim().is_empty() {
            return Err(ProjectionError::EmptyActor);
        }
        match self.phase {
            BlindPhase::Blind => {
                self.phase = BlindPhase::Revealed;
                Ok(RevealAuditAction {
                    action: REVEAL_AUDIT_ACTION,
                    target_type: "card",
                    target_id: target_id.to_string(),
                    actor_id: actor_id.to_string(),
                    result: "ok",
                })
            }
            BlindPhase::Revealed => Err(ProjectionError::AlreadyRevealed),
            BlindPhase::PreBlind => Err(ProjectionError::NotBlind),
        }
    }
}

/// Single audited reveal action (persist in the same decision/selection transaction in R2.1.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RevealAuditAction {
    pub action: &'static str,
    pub target_type: &'static str,
    pub target_id: String,
    pub actor_id: String,
    pub result: &'static str,
}

fn validate_candidate_id(id: &str) -> Result<(), ProjectionError> {
    validate_opaque_id('c', id).map_err(|_| ProjectionError::InvalidOpaqueId)
}

fn validate_review_id(id: &str) -> Result<(), ProjectionError> {
    validate_opaque_id('r', id).map_err(|_| ProjectionError::InvalidOpaqueId)
}

/// Order a slice by opaque id (ascending), never by slot/creation order.
pub fn sort_by_opaque_id<T, F>(items: &mut [T], opaque_id: F)
where
    F: for<'a> Fn(&'a T) -> &'a str,
{
    items.sort_by(|left, right| opaque_id(left).cmp(opaque_id(right)));
}

/// Blind card view: preserves card navigation and the creating principal actor, omits lateral
/// timestamps/attempt/version metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlindCardView {
    pub id: String,
    pub repo: String,
    pub key: String,
    pub parent_id: Option<String>,
    pub kind: String,
    pub title: String,
    pub state: String,
    pub stage: Option<String>,
    pub workflow: Option<String>,
    pub created_by: String,
}

pub fn project_card(card: &Card) -> BlindCardView {
    BlindCardView {
        id: card.id.clone(),
        repo: card.repo.clone(),
        key: card.key.clone(),
        parent_id: card.parent_id.clone(),
        kind: card.kind.as_str().to_string(),
        title: card.title.clone(),
        state: card.state.as_str().to_string(),
        stage: card.stage.map(|stage| stage.as_str().to_string()),
        workflow: card.workflow.clone(),
        created_by: card.created_by.clone(),
    }
}

/// Blind board row: narrow view without version/timestamps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlindBoardCardView {
    pub id: String,
    pub repo: String,
    pub key: String,
    pub parent_id: Option<String>,
    pub kind: String,
    pub state: String,
    pub stage: Option<String>,
}

pub fn project_board_card(card: &Card) -> BlindBoardCardView {
    BlindBoardCardView {
        id: card.id.clone(),
        repo: card.repo.clone(),
        key: card.key.clone(),
        parent_id: card.parent_id.clone(),
        kind: card.kind.as_str().to_string(),
        state: card.state.as_str().to_string(),
        stage: card.stage.map(|stage| stage.as_str().to_string()),
    }
}

/// Blind execution view: only opaque id and non-identifying lifecycle fields. Never carries
/// `execution_id`, `card_id`, slot, harness, model, attempt, `infra_retry`, `dispatch_key`,
/// `candidate_sha` or timestamps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlindExecutionView {
    pub opaque_id: String,
    pub stage: String,
    pub state: String,
    pub result_status: Option<String>,
}

pub fn project_execution(
    execution: &Execution,
    opaque_id: &str,
) -> Result<BlindExecutionView, ProjectionError> {
    validate_candidate_id(opaque_id)?;
    Ok(BlindExecutionView {
        opaque_id: opaque_id.to_string(),
        stage: execution.stage.as_str().to_string(),
        state: execution.state.as_str().to_string(),
        result_status: execution.result_status.clone(),
    })
}

/// Blind review execution view: opaque review id + opaque candidate id + preserved reviewer actor,
/// no internal execution/slot/harness/model/timestamps/attempt metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlindReviewView {
    pub opaque_id: String,
    pub candidate_id: String,
    pub round: String,
    pub stage: String,
    pub state: String,
    pub result_status: Option<String>,
    pub actor_id: String,
}

pub fn project_review_execution(
    execution: &Execution,
    candidate_id: &str,
    review_id: &str,
    round: &str,
    actor_id: &str,
) -> Result<BlindReviewView, ProjectionError> {
    validate_candidate_id(candidate_id)?;
    validate_review_id(review_id)?;
    if actor_id.trim().is_empty() {
        return Err(ProjectionError::EmptyActor);
    }
    Ok(BlindReviewView {
        opaque_id: review_id.to_string(),
        candidate_id: candidate_id.to_string(),
        round: round.to_string(),
        stage: execution.stage.as_str().to_string(),
        state: execution.state.as_str().to_string(),
        result_status: execution.result_status.clone(),
        actor_id: actor_id.to_string(),
    })
}

/// Blind problem view: opaque id/kind/summary only; omits execution/card ids, payload and time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlindProblemView {
    pub opaque_id: String,
    pub kind: String,
    pub summary: String,
}

pub fn project_problem(
    problem: &Problem,
    opaque_id: &str,
) -> Result<BlindProblemView, ProjectionError> {
    validate_candidate_id(opaque_id)?;
    // `summary` is generated from a closed problem-kind code; free-form stored text is never
    // echoed in the blind window because it may cite a harness/model/execution.
    let kind = ProblemKind::parse(&problem.kind)
        .map(|kind| kind.as_str())
        .unwrap_or("unknown");
    Ok(BlindProblemView {
        opaque_id: opaque_id.to_string(),
        kind: kind.to_string(),
        summary: format!("problem:{kind}"),
    })
}

/// Blind outbox view: only status; omits internal dispatch key/payload/result/claims/lease/attempts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlindOutboxView {
    pub status: String,
}

pub fn project_outbox(entry: &OutboxEntry) -> BlindOutboxView {
    BlindOutboxView {
        status: entry.status.as_str().to_string(),
    }
}

/// Blind audit-list entry: preserves actor/principal identity and internal audit action, redacts
/// execution/outbox target ids to opaque ids (or `None` without one), omits lateral timestamps,
/// card version and request correlation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlindAuditEntry {
    pub id: String,
    pub actor_id: String,
    pub actor_kind: String,
    pub session_or_token_id: Option<String>,
    pub action: String,
    pub target_type: String,
    pub target_id: Option<String>,
    pub result: String,
    pub reason: Option<String>,
    pub origin: &'static str,
}

pub fn project_audit_entry(
    phase: BlindPhase,
    entry: &AuditEntry,
    opaque_target: Option<&str>,
) -> Result<BlindAuditEntry, ProjectionError> {
    let (target_id, reason) = if phase.is_blind() {
        let target_id = if BLIND_AUDIT_VISIBLE_TARGET_TYPES.contains(&entry.target_type.as_str()) {
            entry.target_id.clone()
        } else {
            match opaque_target {
                Some(id) => {
                    validate_candidate_id(id)?;
                    Some(id.to_string())
                }
                None => None,
            }
        };
        (target_id, None)
    } else {
        (entry.target_id.clone(), entry.reason.clone())
    };
    Ok(BlindAuditEntry {
        id: entry.id.clone(),
        actor_id: entry.actor_id.clone(),
        actor_kind: entry.actor_kind.as_str().to_string(),
        session_or_token_id: entry.session_or_token_id.clone(),
        action: entry.action.clone(),
        target_type: entry.target_type.clone(),
        target_id,
        result: entry.result.clone(),
        reason,
        origin: entry.origin.as_str(),
    })
}

/// Blind 409/conflict view: closed code/message + narrow card snapshot without version/timestamps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlindConflictCard {
    pub id: String,
    pub state: String,
    pub stage: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlindConflictView {
    pub code: String,
    pub message: String,
    pub card: Option<BlindConflictCard>,
}

pub fn project_conflict(code: BlindErrorCode, card: Option<&Card>) -> BlindConflictView {
    BlindConflictView {
        code: code.as_str().to_string(),
        message: code.as_str().to_string(),
        card: card.map(|card| BlindConflictCard {
            id: card.id.clone(),
            state: card.state.as_str().to_string(),
            stage: card.stage.map(|stage| stage.as_str().to_string()),
        }),
    }
}

/// Generic projected error view (closed code/message only; no internal details).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlindErrorView {
    pub code: String,
    pub message: String,
}

pub fn project_error(code: BlindErrorCode) -> BlindErrorView {
    BlindErrorView {
        code: code.as_str().to_string(),
        message: code.as_str().to_string(),
    }
}

/// SSE event projection: blind phase omits version/order/seq and emits only the card id; outside
/// the blind phase the revealed event keeps its version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum SseEventProjection {
    Blind { card_id: String, changed: bool },
    Revealed { card_id: String, version: i64 },
}

pub fn project_sse_event(phase: BlindPhase, event: &CardEvent) -> SseEventProjection {
    if phase.is_blind() {
        SseEventProjection::Blind {
            card_id: event.card_id.clone(),
            changed: true,
        }
    } else {
        SseEventProjection::Revealed {
            card_id: event.card_id.clone(),
            version: event.version,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use patrol_store::{ActorKind, CardKind, CardState, ExecState, Origin, OutboxStatus, Stage};

    const OP_A: &str = "c-0123456789abcde1";
    const OP_B: &str = "c-0f1e2d3c4b5a6978";
    const OP_C: &str = "c-fedcba9876543210";
    const OP_REVIEW: &str = "r-a1b2c3d4e5f60718";

    fn fixture_card() -> Card {
        Card {
            id: "card-canary-id".to_string(),
            repo: "repo".to_string(),
            key: "C-1".to_string(),
            parent_id: None,
            kind: CardKind::Card,
            title: "title".to_string(),
            state: CardState::Running,
            stage: Some(Stage::Spec),
            attempt: Some(7),
            workflow: Some("workflow".to_string()),
            version: 9,
            payload: "{}".to_string(),
            created_by: "actor-alice".to_string(),
            created_at: 111_111,
            updated_at: 222_222,
        }
    }

    fn fixture_execution() -> Execution {
        Execution {
            id: "exec-canary-id".to_string(),
            card_id: "card-canary-id".to_string(),
            stage: Stage::Spec,
            slot: "A".to_string(),
            harness: "harness-canary".to_string(),
            model: "model-canary".to_string(),
            attempt: 7,
            infra_retry: 5,
            result_status: Some("accepted".to_string()),
            candidate_sha: Some("candidate-sha-canary".to_string()),
            state: ExecState::Accepted,
            dispatch_key: "dispatch-canary".to_string(),
            created_at: 111_111,
            updated_at: 222_222,
        }
    }

    #[test]
    fn projected_views_omit_canaries_identity_and_lateral_fields() {
        let card = fixture_card();
        let card_json = serde_json::to_value(project_card(&card)).unwrap();
        let card_text = card_json.to_string();
        for forbidden in ["created_at", "updated_at", "attempt", "version", "payload"] {
            assert!(
                !card_json.as_object().unwrap().contains_key(forbidden),
                "{forbidden}"
            );
        }
        assert!(!card_text.contains("111111"));
        assert!(!card_text.contains("222222"));
        assert_eq!(card_json["created_by"], "actor-alice");

        let board_json = serde_json::to_value(project_board_card(&card)).unwrap();
        assert!(!board_json.as_object().unwrap().contains_key("version"));
        assert!(!board_json.as_object().unwrap().contains_key("created_at"));

        let execution = fixture_execution();
        let view = project_execution(&execution, OP_A).unwrap();
        let json = serde_json::to_value(&view).unwrap();
        let text = json.to_string();
        assert_eq!(json["opaque_id"], OP_A);
        for forbidden_key in [
            "id",
            "execution_id",
            "card_id",
            "slot",
            "harness",
            "model",
            "attempt",
            "infra_retry",
            "dispatch_key",
            "candidate_sha",
            "created_at",
            "updated_at",
        ] {
            assert!(
                !json.as_object().unwrap().contains_key(forbidden_key),
                "forbidden key {forbidden_key} in {text}"
            );
        }
        for canary in [
            "exec-canary-id",
            "harness-canary",
            "model-canary",
            "dispatch-canary",
            "candidate-sha-canary",
            "111111",
            "222222",
        ] {
            assert!(!text.contains(canary), "canary {canary} leaked in {text}");
        }
        assert!(project_execution(&execution, "c-bad").is_err());
        assert!(project_execution(&execution, "exec-canary-id").is_err());

        let review =
            project_review_execution(&execution, OP_A, OP_REVIEW, "2", "actor-reviewer").unwrap();
        let review_json = serde_json::to_value(&review).unwrap();
        let review_text = review_json.to_string();
        assert_eq!(review_json["opaque_id"], OP_REVIEW);
        assert_eq!(review_json["candidate_id"], OP_A);
        assert_eq!(review_json["actor_id"], "actor-reviewer");
        for canary in [
            "exec-canary-id",
            "harness-canary",
            "model-canary",
            "dispatch-canary",
            "candidate-sha-canary",
            "111111",
            "222222",
        ] {
            assert!(
                !review_text.contains(canary),
                "canary {canary} leaked in {review_text}"
            );
        }
        assert!(project_review_execution(&execution, "bad", OP_REVIEW, "2", "a").is_err());
        assert!(project_review_execution(&execution, OP_A, "bad", "2", "a").is_err());
        assert!(project_review_execution(&execution, OP_A, OP_REVIEW, "2", " ").is_err());

        let problem = Problem {
            id: "problem-canary".to_string(),
            card_id: Some("card-canary-id".to_string()),
            execution_id: Some("exec-canary-id".to_string()),
            kind: "infra".to_string(),
            signature: "sig".to_string(),
            summary: "summary-harness-canary model-canary exec-canary-id".to_string(),
            payload: "{\"harness\":\"harness-canary\"}".to_string(),
            created_at: 111_111,
        };
        let problem_json = serde_json::to_value(project_problem(&problem, OP_B).unwrap()).unwrap();
        let problem_text = problem_json.to_string();
        assert_eq!(problem_json["opaque_id"], OP_B);
        assert_eq!(problem_json["kind"], "infra");
        assert_eq!(problem_json["summary"], "problem:infra");
        for canary in [
            "problem-canary",
            "exec-canary-id",
            "harness-canary",
            "model-canary",
            "summary-harness-canary",
            "111111",
        ] {
            assert!(!problem_text.contains(canary), "{problem_text}");
        }

        let outbox = OutboxEntry {
            id: "outbox-canary".to_string(),
            dispatch_key: "dispatch-canary".to_string(),
            effect_type: "fake".to_string(),
            payload: "{}".to_string(),
            status: OutboxStatus::Pending,
            claim_id: Some("claim-canary".to_string()),
            claimed_at: Some(1),
            lease_until: Some(2),
            attempts: 5,
            result: Some("result-canary".to_string()),
            created_at: 111,
            updated_at: 222,
        };
        let outbox_json = serde_json::to_value(project_outbox(&outbox)).unwrap();
        let outbox_text = outbox_json.to_string();
        assert_eq!(outbox_json, serde_json::json!({"status": "pending"}));
        for canary in [
            "outbox-canary",
            "dispatch-canary",
            "claim-canary",
            "result-canary",
        ] {
            assert!(!outbox_text.contains(canary));
        }

        let audit = AuditEntry {
            id: "audit-1".to_string(),
            actor_id: "actor-alice".to_string(),
            actor_kind: ActorKind::Human,
            session_or_token_id: Some("token-1".to_string()),
            action: "card.show".to_string(),
            target_type: "execution".to_string(),
            target_id: Some("exec-canary-id".to_string()),
            repo: Some("repo".to_string()),
            card_version: Some(9),
            request_id: Some("request-canary".to_string()),
            result: "ok".to_string(),
            reason: Some("reason-harness-canary model-canary exec-canary-id".to_string()),
            origin: Origin::Cli,
            created_at: 111_111,
        };
        let blind_audit = project_audit_entry(BlindPhase::Blind, &audit, Some(OP_C)).unwrap();
        let blind_json = serde_json::to_value(&blind_audit).unwrap();
        let blind_text = blind_json.to_string();
        assert_eq!(blind_json["actor_id"], "actor-alice");
        assert_eq!(blind_json["target_id"], OP_C);
        assert!(blind_audit.reason.is_none());
        for canary in [
            "exec-canary-id",
            "request-canary",
            "reason-harness-canary",
            "model-canary",
            "111111",
        ] {
            assert!(!blind_text.contains(canary), "{blind_text}");
        }
        // Non-allowlisted correlation target types are redacted/omitted in the blind window.
        for target_type in [
            "artifact",
            "score",
            "receipt",
            "selection",
            "approval",
            "problem",
            "request",
            "quota",
            "blind_key",
            "outbox",
        ] {
            let mut other = audit.clone();
            other.target_type = target_type.to_string();
            other.target_id = Some(format!("{target_type}-canary-id"));
            let projected = project_audit_entry(BlindPhase::Blind, &other, None).unwrap();
            assert!(projected.target_id.is_none(), "{target_type}");
            assert!(projected.reason.is_none(), "{target_type}");
            assert!(!serde_json::to_string(&projected)
                .unwrap()
                .contains("canary"));
        }
        // Allowlisted card/user/session/token/auth targets and actor identity remain visible.
        let mut card_audit = audit.clone();
        card_audit.target_type = "card".to_string();
        card_audit.target_id = Some("card-1".to_string());
        let card_projected = project_audit_entry(BlindPhase::Blind, &card_audit, None).unwrap();
        assert_eq!(card_projected.target_id.as_deref(), Some("card-1"));
        assert_eq!(card_projected.actor_id, "actor-alice");
        assert!(card_projected.reason.is_none());
        let redacted = project_audit_entry(BlindPhase::Blind, &audit, None).unwrap();
        assert!(redacted.target_id.is_none());
        let revealed = project_audit_entry(BlindPhase::Revealed, &audit, None).unwrap();
        assert_eq!(revealed.target_id.as_deref(), Some("exec-canary-id"));
        assert!(revealed.reason.is_some());
        assert!(project_audit_entry(BlindPhase::Blind, &audit, Some("exec-canary-id")).is_err());

        let conflict = project_conflict(BlindErrorCode::ExecutionActive, Some(&card));
        let conflict_json = serde_json::to_value(&conflict).unwrap();
        assert_eq!(conflict_json["code"], "execution_active");
        assert_eq!(conflict_json["message"], "execution_active");
        assert!(!conflict_json["card"]
            .as_object()
            .unwrap()
            .contains_key("version"));
        assert!(!conflict_json.to_string().contains("111111"));
        let error = project_error(BlindErrorCode::Forbidden);
        assert_eq!(
            serde_json::to_value(error).unwrap(),
            serde_json::json!({"code":"forbidden","message":"forbidden"})
        );
        for code in [
            BlindErrorCode::Forbidden,
            BlindErrorCode::NotFound,
            BlindErrorCode::Validation,
            BlindErrorCode::InvalidCredentials,
            BlindErrorCode::Throttled,
            BlindErrorCode::PayloadTooLarge,
            BlindErrorCode::MethodNotAllowed,
            BlindErrorCode::RequestMismatch,
            BlindErrorCode::VersionMismatch,
            BlindErrorCode::InvalidTransition,
            BlindErrorCode::ExecutionActive,
            BlindErrorCode::ExecutionUncertain,
            BlindErrorCode::ExecutionMismatch,
            BlindErrorCode::Unavailable,
            BlindErrorCode::Internal,
        ] {
            let projected = project_error(code);
            assert_eq!(projected.code, code.as_str());
            assert_eq!(projected.message, code.as_str());
        }
    }

    #[test]
    fn ordering_uses_only_the_opaque_id_regardless_of_input_permutation() {
        let mut rows = vec![(OP_C, "C"), (OP_A, "A"), (OP_B, "B")];
        let mut other = vec![(OP_B, "B"), (OP_C, "C"), (OP_A, "A")];
        sort_by_opaque_id(&mut rows, |row| row.0);
        sort_by_opaque_id(&mut other, |row| row.0);
        assert_eq!(rows, other);
        assert_eq!(
            rows.iter().map(|row| row.0).collect::<Vec<_>>(),
            vec![OP_A, OP_B, OP_C]
        );
        // Same opaque ids always yield identical order regardless of the input permutation.
        let mut third = vec![(OP_B, "x"), (OP_A, "y"), (OP_C, "z")];
        sort_by_opaque_id(&mut third, |row| row.0);
        assert_eq!(
            third.iter().map(|row| row.0).collect::<Vec<_>>(),
            vec![OP_A, OP_B, OP_C]
        );
    }

    #[test]
    fn reveal_is_a_single_audited_action_and_window_never_reblinds() {
        let mut window = BlindWindow::pre_blind();
        assert_eq!(window.phase(), BlindPhase::PreBlind);
        assert!(matches!(
            window.reveal("card-1", "actor-alice"),
            Err(ProjectionError::NotBlind)
        ));
        assert_eq!(window.phase(), BlindPhase::PreBlind);
        window.begin_blind().unwrap();
        assert!(window.phase().is_blind());
        assert!(matches!(
            window.begin_blind(),
            Err(ProjectionError::InvalidTransition)
        ));
        let action = window.reveal("card-1", "actor-alice").unwrap();
        assert_eq!(action.action, "blind.reveal");
        assert_eq!(action.target_type, "card");
        assert_eq!(action.target_id, "card-1");
        assert_eq!(action.actor_id, "actor-alice");
        assert_eq!(action.result, "ok");
        assert_eq!(window.phase(), BlindPhase::Revealed);
        let second = window.reveal("card-1", "actor-alice");
        assert!(matches!(second, Err(ProjectionError::AlreadyRevealed)));
        assert!(matches!(
            window.begin_blind(),
            Err(ProjectionError::WindowClosed)
        ));
        let mut window2 = BlindWindow::blind();
        assert!(matches!(
            window2.reveal("", "actor"),
            Err(ProjectionError::EmptyTarget)
        ));
        assert!(matches!(
            window2.reveal("card", " "),
            Err(ProjectionError::EmptyActor)
        ));
        let json = serde_json::to_value(&action).unwrap();
        assert_eq!(json["action"], "blind.reveal");
        assert_eq!(json["actor_id"], "actor-alice");
    }

    #[test]
    fn sse_projection_omits_version_in_blind_phase_and_restores_after_reveal() {
        let event = CardEvent::new("card-1", 9);
        let blind = project_sse_event(BlindPhase::Blind, &event);
        let blind_json = serde_json::to_value(&blind).unwrap();
        assert_eq!(
            blind_json,
            serde_json::json!({"card_id": "card-1", "changed": true})
        );
        assert!(!blind_json.as_object().unwrap().contains_key("version"));
        assert!(!blind_json.as_object().unwrap().contains_key("seq"));
        let revealed = project_sse_event(BlindPhase::Revealed, &event);
        assert_eq!(
            serde_json::to_value(&revealed).unwrap(),
            serde_json::json!({"card_id": "card-1", "version": 9})
        );
        let pre = project_sse_event(BlindPhase::PreBlind, &event);
        assert_eq!(
            serde_json::to_value(&pre).unwrap(),
            serde_json::json!({"card_id": "card-1", "version": 9})
        );
    }

    #[test]
    fn boundary_text_and_closed_surface_list_are_declared_in_docs() {
        assert!(LOCAL_TRUSTED_BOUNDARY.contains("not a sandbox"));
        assert!(LOCAL_TRUSTED_BOUNDARY.contains("same UID"));
        assert!(LOCAL_TRUSTED_BOUNDARY.contains("blind.key"));
        let docs = include_str!("../../../docs/R2.1.1.md");
        let normalized = docs.split_whitespace().collect::<Vec<_>>().join(" ");
        for surface in CLOSED_SURFACES {
            assert!(
                normalized.contains(surface),
                "closed surface `{surface}` missing from docs/R2.1.1.md"
            );
        }
        assert!(normalized.contains("same UID"));
        assert!(normalized.contains("not a sandbox"));
        assert!(normalized.contains("BlindErrorCode"));
        assert!(normalized.contains("expected_version"));
        assert!(normalized.contains("opaque CAS"));
    }
}
