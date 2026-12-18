//! Typed store models, inputs and domain enums (store remains independent of kernel/contracts).

use std::fmt;
use std::vec::Vec;

/// Kind of actor recorded in audit/auth rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActorKind {
    Human,
    Service,
    Harness,
    System,
    Other(String),
}

impl ActorKind {
    pub fn as_str(&self) -> &str {
        match self {
            ActorKind::Human => "human",
            ActorKind::Service => "service",
            ActorKind::Harness => "harness",
            ActorKind::System => "system",
            ActorKind::Other(value) => value,
        }
    }

    pub fn parse(text: &str) -> Self {
        match text {
            "human" => ActorKind::Human,
            "service" => ActorKind::Service,
            "harness" => ActorKind::Harness,
            "system" => ActorKind::System,
            other => ActorKind::Other(other.to_string()),
        }
    }
}

/// Interaction origin; maps to the schema CHECK values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Web,
    Cli,
    System,
}

impl Origin {
    pub fn as_str(self) -> &'static str {
        match self {
            Origin::Web => "web",
            Origin::Cli => "cli",
            Origin::System => "system",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "web" => Some(Origin::Web),
            "cli" => Some(Origin::Cli),
            "system" => Some(Origin::System),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardKind {
    Wave,
    Card,
}

impl CardKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CardKind::Wave => "wave",
            CardKind::Card => "card",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "wave" => Some(CardKind::Wave),
            "card" => Some(CardKind::Card),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardState {
    Backlog,
    Running,
    AwaitingApproval,
    Blocked,
    Ready,
    Deploying,
    Done,
    Stopped,
    Discarded,
}

impl CardState {
    pub fn as_str(self) -> &'static str {
        match self {
            CardState::Backlog => "backlog",
            CardState::Running => "running",
            CardState::AwaitingApproval => "awaiting-approval",
            CardState::Blocked => "blocked",
            CardState::Ready => "ready",
            CardState::Deploying => "deploying",
            CardState::Done => "done",
            CardState::Stopped => "stopped",
            CardState::Discarded => "discarded",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "backlog" => Some(CardState::Backlog),
            "running" => Some(CardState::Running),
            "awaiting-approval" => Some(CardState::AwaitingApproval),
            "blocked" => Some(CardState::Blocked),
            "ready" => Some(CardState::Ready),
            "deploying" => Some(CardState::Deploying),
            "done" => Some(CardState::Done),
            "stopped" => Some(CardState::Stopped),
            "discarded" => Some(CardState::Discarded),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Spec,
    SpecReview,
    Plan,
    PlanReview,
    Build,
    BuildReview,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Spec => "spec",
            Stage::SpecReview => "spec-review",
            Stage::Plan => "plan",
            Stage::PlanReview => "plan-review",
            Stage::Build => "build",
            Stage::BuildReview => "build-review",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "spec" => Some(Stage::Spec),
            "spec-review" => Some(Stage::SpecReview),
            "plan" => Some(Stage::Plan),
            "plan-review" => Some(Stage::PlanReview),
            "build" => Some(Stage::Build),
            "build-review" => Some(Stage::BuildReview),
            _ => None,
        }
    }
}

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

    pub fn parse(text: &str) -> Option<Self> {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboxStatus {
    Pending,
    Claimed,
    Done,
    Uncertain,
}

impl OutboxStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            OutboxStatus::Pending => "pending",
            OutboxStatus::Claimed => "claimed",
            OutboxStatus::Done => "done",
            OutboxStatus::Uncertain => "uncertain",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "pending" => Some(OutboxStatus::Pending),
            "claimed" => Some(OutboxStatus::Claimed),
            "done" => Some(OutboxStatus::Done),
            "uncertain" => Some(OutboxStatus::Uncertain),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserRole {
    Viewer,
    Operator,
    Admin,
}

impl UserRole {
    pub fn as_str(self) -> &'static str {
        match self {
            UserRole::Viewer => "viewer",
            UserRole::Operator => "operator",
            UserRole::Admin => "admin",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "viewer" => Some(UserRole::Viewer),
            "operator" => Some(UserRole::Operator),
            "admin" => Some(UserRole::Admin),
            _ => None,
        }
    }
}

/// Actor identity and scope attached structurally to every write transaction/audit row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActorContext {
    pub actor_id: String,
    pub actor_kind: ActorKind,
    pub origin: Origin,
    pub session_or_token_id: Option<String>,
    pub request_id: Option<String>,
    pub repo: Option<String>,
}

impl ActorContext {
    pub fn new(actor_id: impl Into<String>, actor_kind: ActorKind, origin: Origin) -> Self {
        Self {
            actor_id: actor_id.into(),
            actor_kind,
            origin,
            session_or_token_id: None,
            request_id: None,
            repo: None,
        }
    }

    pub fn validate(&self) -> Result<(), crate::StoreError> {
        validate_non_empty("actor_id", &self.actor_id)?;
        validate_non_empty("actor_kind", self.actor_kind.as_str())?;
        if let Some(value) = &self.session_or_token_id {
            validate_non_empty("session_or_token_id", value)?;
            if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(crate::StoreError::Validation(
                    "session_or_token_id must be an opaque id, not a 64-char hex hash".to_string(),
                ));
            }
        }
        if let Some(value) = &self.request_id {
            validate_non_empty("request_id", value)?;
        }
        if let Some(value) = &self.repo {
            validate_non_empty("repo", value)?;
        }
        Ok(())
    }
}

/// Audit payload accompanying a mutation; inserted in the same transaction as the effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    pub id: String,
    pub action: String,
    pub target_type: String,
    pub target_id: Option<String>,
    pub result: String,
    pub reason: Option<String>,
    pub card_version: Option<i64>,
}

impl AuditRecord {
    pub fn new(
        id: impl Into<String>,
        action: impl Into<String>,
        target_type: impl Into<String>,
        result: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            action: action.into(),
            target_type: target_type.into(),
            target_id: None,
            result: result.into(),
            reason: None,
            card_version: None,
        }
    }

    pub fn validate(&self) -> Result<(), crate::StoreError> {
        validate_non_empty("audit.id", &self.id)?;
        validate_non_empty("audit.action", &self.action)?;
        validate_non_empty("audit.target_type", &self.target_type)?;
        validate_non_empty("audit.result", &self.result)?;
        if let Some(reason) = &self.reason {
            if reason.len() > crate::MAX_AUDIT_REASON_BYTES as usize {
                return Err(crate::StoreError::Validation(
                    "audit.reason exceeds 500 UTF-8 bytes".to_string(),
                ));
            }
        }
        if let Some(target_id) = &self.target_id {
            validate_non_empty("audit.target_id", target_id)?;
        }
        Ok(())
    }
}

pub(crate) fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), crate::StoreError> {
    if value.is_empty() {
        return Err(crate::StoreError::Validation(format!(
            "{field} must not be empty"
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub id: String,
    pub repo: String,
    pub key: String,
    pub parent_id: Option<String>,
    pub kind: CardKind,
    pub title: String,
    pub state: CardState,
    pub stage: Option<Stage>,
    pub attempt: Option<i64>,
    pub workflow: Option<String>,
    pub version: i64,
    pub payload: String,
    pub created_by: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCard {
    pub id: String,
    pub repo: String,
    pub key: String,
    pub parent_id: Option<String>,
    pub kind: CardKind,
    pub title: String,
    pub state: CardState,
    pub stage: Option<Stage>,
    pub attempt: Option<i64>,
    pub workflow: Option<String>,
    pub version: i64,
    pub payload: String,
}

impl NewCard {
    pub fn new(
        id: impl Into<String>,
        repo: impl Into<String>,
        key: impl Into<String>,
        kind: CardKind,
    ) -> Self {
        Self {
            id: id.into(),
            repo: repo.into(),
            key: key.into(),
            parent_id: None,
            kind,
            title: String::new(),
            state: CardState::Backlog,
            stage: None,
            attempt: None,
            workflow: None,
            version: 1,
            payload: "{}".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardUpdate {
    pub id: String,
    pub expected_version: i64,
    pub title: String,
    pub state: CardState,
    pub stage: Option<Stage>,
    pub attempt: Option<i64>,
    pub workflow: Option<String>,
    pub payload: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestInput {
    pub id: String,
    pub request_id: String,
    pub card_id: Option<String>,
    pub action: String,
    pub expected_version: Option<i64>,
    pub payload: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestRecord {
    pub id: String,
    pub actor_id: String,
    pub request_id: String,
    pub payload_sha256: String,
    pub card_id: Option<String>,
    pub action: String,
    pub expected_version: Option<i64>,
    pub payload: String,
    pub result: Option<String>,
    pub status: String,
    pub origin: Origin,
    pub created_at: i64,
    pub completed_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestOutcome {
    pub request: RequestRecord,
    pub replayed: bool,
}

/// Typed outcome of an atomic add-card request. `RequestMismatch` and `DuplicateCard` are typed
/// pre-check outcomes (no writes) so callers never branch on `StoreError::Conflict` text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddCardOutcome {
    Created {
        request: Box<RequestRecord>,
        card: Box<Card>,
    },
    Replayed(Box<RequestRecord>),
    RequestMismatch,
    DuplicateCard(Box<Card>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxEntry {
    pub id: String,
    pub dispatch_key: String,
    pub effect_type: String,
    pub payload: String,
    pub status: OutboxStatus,
    pub claim_id: Option<String>,
    pub claimed_at: Option<i64>,
    pub lease_until: Option<i64>,
    pub attempts: i64,
    pub result: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewOutbox {
    pub id: String,
    pub dispatch_key: String,
    pub effect_type: String,
    pub payload: String,
}

/// Explicit resolution of an `uncertain` outbox entry after reconciliation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboxResolution {
    Done { result: String },
    Retry,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ArtifactMeta {
    pub id: String,
    pub execution_id: Option<String>,
    pub card_id: String,
    pub kind: String,
    pub digest: String,
    pub sha256: String,
    pub size: i64,
    pub metadata: String,
    pub created_at: i64,
}

impl fmt::Debug for ArtifactMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactMeta")
            .field("id", &self.id)
            .field("execution_id", &self.execution_id)
            .field("card_id", &self.card_id)
            .field("kind", &self.kind)
            .field("digest", &"<redacted>")
            .field("sha256", &"<redacted>")
            .field("size", &self.size)
            .field("metadata", &self.metadata)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Artifact {
    pub meta: ArtifactMeta,
    pub content: Vec<u8>,
}

impl fmt::Debug for Artifact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Artifact")
            .field("meta", &self.meta)
            .field("content_len", &self.content.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct NewArtifact {
    pub id: String,
    pub execution_id: Option<String>,
    pub card_id: String,
    pub kind: String,
    pub digest: String,
    pub content: Vec<u8>,
    pub metadata: String,
}

impl fmt::Debug for NewArtifact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewArtifact")
            .field("id", &self.id)
            .field("execution_id", &self.execution_id)
            .field("card_id", &self.card_id)
            .field("kind", &self.kind)
            .field("digest", &"<redacted>")
            .field("content_len", &self.content.len())
            .field("metadata", &self.metadata)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub id: String,
    pub card_id: String,
    pub actor_id: String,
    pub initiator_id: String,
    pub approver_id: Option<String>,
    pub revision: String,
    pub revision_sha256: String,
    pub digest: String,
    pub self_approved: Option<bool>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSelection {
    pub id: String,
    pub card_id: String,
    /// Explicit requester/initiator actor id (human who started/retried, read from the request
    /// record; never derived from the system worker transaction actor).
    pub initiator_id: String,
    pub revision: String,
    pub revision_sha256: String,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub id: String,
    pub selection_id: String,
    pub card_id: String,
    pub revision: String,
    pub revision_sha256: String,
    pub digest: String,
    pub initiator_id: String,
    pub approver_id: String,
    pub self_approved: bool,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewApproval {
    pub id: String,
    pub selection_id: String,
    pub card_id: String,
    pub revision: String,
    pub revision_sha256: String,
    pub digest: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct User {
    pub id: String,
    pub username: String,
    pub(crate) password_hash: String,
    pub role: UserRole,
    pub disabled_at: Option<i64>,
    pub created_at: i64,
}

impl User {
    pub fn password_hash(&self) -> &str {
        &self.password_hash
    }
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password_hash", &"<redacted>")
            .field("role", &self.role)
            .field("disabled_at", &self.disabled_at)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct NewUser {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub role: UserRole,
    pub disabled_at: Option<i64>,
}

impl fmt::Debug for NewUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewUser")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password_hash", &"<redacted>")
            .field("role", &self.role)
            .field("disabled_at", &self.disabled_at)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct NewFirstAdmin {
    pub id: String,
    pub username: String,
    pub password_hash: String,
}

impl fmt::Debug for NewFirstAdmin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewFirstAdmin")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password_hash", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub user_id: String,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct NewSession {
    pub id: String,
    pub session_hash: String,
    pub user_id: String,
    pub expires_at: i64,
}

impl fmt::Debug for NewSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewSession")
            .field("id", &self.id)
            .field("session_hash", &"<redacted>")
            .field("user_id", &self.user_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub id: String,
    pub user_id: String,
    pub label: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub last_used_at: Option<i64>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct NewToken {
    pub id: String,
    pub token_hash: String,
    pub user_id: String,
    pub label: String,
    pub expires_at: Option<i64>,
}

impl fmt::Debug for NewToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewToken")
            .field("id", &self.id)
            .field("token_hash", &"<redacted>")
            .field("user_id", &self.user_id)
            .field("label", &self.label)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Execution {
    pub id: String,
    pub card_id: String,
    pub stage: Stage,
    pub slot: String,
    pub harness: String,
    pub model: String,
    pub attempt: i64,
    pub infra_retry: i64,
    pub result_status: Option<String>,
    pub candidate_sha: Option<String>,
    pub state: ExecState,
    pub dispatch_key: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewExecution {
    pub id: String,
    pub card_id: String,
    pub stage: Stage,
    pub slot: String,
    pub harness: String,
    pub model: String,
    pub attempt: i64,
    pub infra_retry: i64,
    pub result_status: Option<String>,
    pub candidate_sha: Option<String>,
    pub state: ExecState,
    pub dispatch_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionUpdate {
    pub id: String,
    pub expected_state: ExecState,
    pub state: ExecState,
    pub result_status: Option<String>,
    pub candidate_sha: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub id: String,
    pub execution_id: String,
    pub card_id: String,
    pub status: String,
    pub payload: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewReceipt {
    pub id: String,
    pub execution_id: String,
    pub card_id: String,
    pub status: String,
    pub payload: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Score {
    pub id: String,
    pub execution_id: String,
    pub card_id: String,
    pub category: String,
    pub score: i64,
    pub evidence: String,
    pub payload: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewScore {
    pub id: String,
    pub execution_id: String,
    pub card_id: String,
    pub category: String,
    pub score: i64,
    pub evidence: String,
    pub payload: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub id: String,
    pub card_id: Option<String>,
    pub execution_id: Option<String>,
    pub kind: String,
    pub signature: String,
    pub summary: String,
    pub payload: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewProblem {
    pub id: String,
    pub card_id: Option<String>,
    pub execution_id: Option<String>,
    pub kind: String,
    pub signature: String,
    pub summary: String,
    pub payload: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quota {
    pub id: String,
    pub harness: String,
    pub period_start: i64,
    pub period_end: Option<i64>,
    pub reason: String,
    pub payload: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewQuota {
    pub id: String,
    pub harness: String,
    pub period_start: i64,
    pub period_end: Option<i64>,
    pub reason: String,
    pub payload: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaHold {
    pub id: String,
    pub card_id: String,
    pub stage: Stage,
    pub attempt: i64,
    pub slot: String,
    pub harness: String,
    pub infra_retry: i64,
    pub reason: String,
    pub until: i64,
    pub created_at: i64,
    pub released_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewQuotaHold {
    pub id: String,
    pub card_id: String,
    pub stage: Stage,
    pub attempt: i64,
    pub slot: String,
    pub harness: String,
    pub infra_retry: i64,
    pub reason: String,
    pub until: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaClosure {
    pub id: String,
    pub card_id: String,
    pub stage: Stage,
    pub attempt: i64,
    pub slot: String,
    pub harness: String,
    pub infra_retry: i64,
    pub reason: String,
    pub until: i64,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewQuotaClosure {
    pub id: String,
    pub card_id: String,
    pub stage: Stage,
    pub attempt: i64,
    pub slot: String,
    pub harness: String,
    pub infra_retry: i64,
    pub reason: String,
    pub until: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: String,
    pub actor_id: String,
    pub actor_kind: ActorKind,
    pub session_or_token_id: Option<String>,
    pub action: String,
    pub target_type: String,
    pub target_id: Option<String>,
    pub repo: Option<String>,
    pub card_version: Option<i64>,
    pub request_id: Option<String>,
    pub result: String,
    pub reason: Option<String>,
    pub origin: Origin,
    pub created_at: i64,
}

/// Closed SSE/card-event visibility classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardEventVisibility {
    BlindPublic,
    Public,
}

impl CardEventVisibility {
    pub fn as_str(self) -> &'static str {
        match self {
            CardEventVisibility::BlindPublic => "blind_public",
            CardEventVisibility::Public => "public",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "blind_public" => Some(CardEventVisibility::BlindPublic),
            "public" => Some(CardEventVisibility::Public),
            _ => None,
        }
    }
}

/// Closed public-event kind classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardEventKind {
    StateTransition,
    Barrier,
    Reveal,
    Collective,
}

impl CardEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CardEventKind::StateTransition => "state_transition",
            CardEventKind::Barrier => "barrier",
            CardEventKind::Reveal => "reveal",
            CardEventKind::Collective => "collective",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "state_transition" => Some(CardEventKind::StateTransition),
            "barrier" => Some(CardEventKind::Barrier),
            "reveal" => Some(CardEventKind::Reveal),
            "collective" => Some(CardEventKind::Collective),
            _ => None,
        }
    }

    pub(crate) fn priority(self) -> u8 {
        match self {
            CardEventKind::StateTransition => 0,
            CardEventKind::Barrier => 1,
            CardEventKind::Collective => 2,
            CardEventKind::Reveal => 3,
        }
    }
}

/// Durable public card event row used for SSE cursor replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardEventRecord {
    pub seq: i64,
    pub card_id: String,
    pub version: i64,
    pub cursor_id: [u8; 16],
    pub visibility: CardEventVisibility,
    pub kind: CardEventKind,
    pub repo: String,
    pub created_at: i64,
}
