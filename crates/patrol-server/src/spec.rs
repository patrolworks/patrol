//! R2.1.2 Spec multi-candidate vertical (A/B/C producers -> spec-review -> explicit winner ->
//! manual handoff) backed by typed immutable artifacts in existing tables, plus blind projection,
//! opaque CAS tokens, fake quota/fallback, problems/stats/audit and SSE helpers.
#![forbid(unsafe_code)]
#![allow(
    clippy::too_many_arguments,
    clippy::redundant_field_names,
    clippy::map_identity,
    clippy::to_string_in_format_args,
    clippy::unnecessary_map_or,
    clippy::useless_format,
    clippy::needless_borrow
)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use patrol_auth::random_hex_bytes;
use patrol_engine::blind::Slot;
use patrol_engine::catalog::{catalog, Catalog};
use patrol_engine::contracts::{
    canonical_rubric_json, json_to_value, rubric_sha256, sha256_hex, validate_score_result,
};
use patrol_kernel::{
    apply_intent, parse_score_result, run_gates, select, ArtifactFacts, CandidateEvidence,
    CardCursor, CardIntent, CardState as KCardState, Command, CommandKind, Phase, ProblemKind,
    Rubric, ScoreResult, ScoreStatus, Stage as KStage, WorkflowSpec,
};
use patrol_store::{
    Approval, Artifact, ArtifactMeta, AuditEntry, AuditRecord, Card, CardState, CardUpdate,
    ExecState, Execution, ExecutionUpdate, NewApproval, NewArtifact, NewExecution, NewOutbox,
    NewProblem, NewQuota, NewQuotaClosure, NewQuotaHold, NewReceipt, NewScore, NewSelection,
    OutboxEntry, OutboxStatus, Problem, QuotaClosure, QuotaHold, ReadView, Receipt, Score,
    Selection, Stage, Store, StoreError, UserRole, WriteTxn,
};

use crate::blind_key::BlindKey;
use crate::events::CardEvent;
use crate::projection::{
    project_audit_entry, project_card, project_conflict, project_sse_event, BlindErrorCode,
    BlindPhase, SseEventProjection,
};

pub const SPEC_WORKFLOW: &str = "spec-multi-v1";
pub const HARNESS_A: &str = "fake-a";
pub const HARNESS_B: &str = "fake-b";
pub const HARNESS_C: &str = "fake-c";
pub const HARNESS_REVIEW: &str = "fake-review";
pub const HARNESS_RESERVE: &str = "fake-reserve";
pub const MODEL_NAME: &str = "fake";
pub const MAX_REVIEW_ATTEMPTS: i64 = 3;
pub const MAX_INFRA_RETRIES: i64 = 2;
pub const MAX_QUOTA_FAILURES: i64 = 24;
pub const DEFAULT_QUOTA_MS: i64 = 60_000;
pub const MAX_QUOTA_MS: i64 = 24 * 60 * 60 * 1000;
pub const MAX_PAGE_LIMIT: usize = 100;
pub const DEFAULT_PAGE_LIMIT: usize = 50;
pub const MAX_PAGE_OFFSET: usize = 10_000;
pub const KIND_SNAPSHOT: &str = "spec-snapshot-v1";
pub const KIND_ROUND: &str = "spec-round-v1";
pub const KIND_BIND: &str = "spec-execution-bind-v1";
pub const KIND_CANDIDATE: &str = "spec-candidate-v1";
pub const KIND_DECISION: &str = "spec-decision-v1";
pub const SCHEMA_SNAPSHOT: &str = "patrol.spec.snapshot.v1";
pub const SCHEMA_ROUND: &str = "patrol.spec.round.v1";
pub const SCHEMA_BIND: &str = "patrol.spec.bind.v1";
pub const SCHEMA_CANDIDATE: &str = "patrol.spec.candidate.v1";
pub const SCHEMA_DECISION: &str = "patrol.spec.decision.v1";
pub const EFFECT_SPEC_FAKE: &str = "spec-fake-v1";
pub const EFFECT_STRICT_V2: &str = "spec-effect-v2";
pub const KIND_EFFECT_ORIGIN: &str = "effect-origin-v2";

#[derive(Debug)]
pub enum SpecError {
    Validation(String),
    Forbidden,
    NotFound,
    Conflict(String),
    BlindKey,
    Store(StoreError),
}

impl From<StoreError> for SpecError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound(_) => SpecError::NotFound,
            StoreError::Denied(_) => SpecError::Forbidden,
            StoreError::Conflict(message) => SpecError::Conflict(message),
            StoreError::Validation(message) => SpecError::Validation(message),
            other => SpecError::Store(other),
        }
    }
}

pub fn new_id(prefix: &str) -> Result<String, SpecError> {
    let hex = random_hex_bytes(16).map_err(|_| SpecError::BlindKey)?;
    Ok(format!("{prefix}_{hex}"))
}

fn new_audit_record(
    action: &str,
    target_type: &str,
    target_id: Option<&str>,
) -> Result<AuditRecord, SpecError> {
    let mut record = AuditRecord::new(new_id("aud")?, action, target_type, "ok");
    record.target_id = target_id.map(str::to_string);
    Ok(record)
}

fn spec_event(id: impl Into<String>, version: i64) -> CardEvent {
    CardEvent::new(id, version).with_spec()
}

pub fn is_spec_card(card: &Card) -> bool {
    card.workflow.as_deref() == Some(SPEC_WORKFLOW)
}

// ---------------- fixture / workflow ----------------

fn default_slots() -> BTreeMap<String, String> {
    [("A", "succeeded"), ("B", "succeeded"), ("C", "succeeded")]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn default_reviews() -> BTreeMap<String, String> {
    [("A", "scored"), ("B", "scored"), ("C", "scored")]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn default_scores() -> BTreeMap<String, i64> {
    [("A", 3), ("B", 3), ("C", 3)]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecFixture {
    #[serde(default = "default_slots")]
    pub outcome: BTreeMap<String, String>,
    #[serde(default = "default_reviews")]
    pub review_outcome: BTreeMap<String, String>,
    #[serde(default = "default_scores")]
    pub scores: BTreeMap<String, i64>,
    #[serde(default = "default_mode")]
    pub review_mode: String,
    #[serde(default)]
    pub reviewer_actor_id: Option<String>,
    #[serde(default)]
    pub quota_ms: Option<i64>,
}

fn default_mode() -> String {
    "fake-auto".to_string()
}

impl SpecFixture {
    pub fn default_fixture() -> Self {
        Self {
            outcome: default_slots(),
            review_outcome: default_reviews(),
            scores: default_scores(),
            review_mode: default_mode(),
            reviewer_actor_id: None,
            quota_ms: None,
        }
    }

    pub fn quota_window_ms(&self) -> i64 {
        self.quota_ms.unwrap_or(DEFAULT_QUOTA_MS)
    }
}

fn validate_fixture(fixture: &mut SpecFixture) -> Result<(), SpecError> {
    for slot in ["A", "B", "C"] {
        if !fixture.outcome.contains_key(slot) {
            fixture
                .outcome
                .insert(slot.to_string(), "succeeded".to_string());
        }
        if !fixture.review_outcome.contains_key(slot) {
            fixture
                .review_outcome
                .insert(slot.to_string(), "scored".to_string());
        }
        if !fixture.scores.contains_key(slot) {
            fixture.scores.insert(slot.to_string(), 3);
        }
    }
    if fixture.outcome.len() != 3
        || fixture.review_outcome.len() != 3
        || fixture.scores.len() != 3
        || fixture
            .outcome
            .keys()
            .any(|k| !matches!(k.as_str(), "A" | "B" | "C"))
        || fixture
            .review_outcome
            .keys()
            .any(|k| !matches!(k.as_str(), "A" | "B" | "C"))
        || fixture
            .scores
            .keys()
            .any(|k| !matches!(k.as_str(), "A" | "B" | "C"))
    {
        return Err(SpecError::Validation(
            "fixture slots must be exactly A, B, C".to_string(),
        ));
    }
    for value in fixture.outcome.values() {
        if !matches!(
            value.as_str(),
            "succeeded" | "failed" | "blocked" | "infra" | "quota" | "contract"
        ) {
            return Err(SpecError::Validation("invalid fixture outcome".to_string()));
        }
    }
    for value in fixture.review_outcome.values() {
        if !matches!(value.as_str(), "scored" | "blocked" | "infra" | "quota") {
            return Err(SpecError::Validation(
                "invalid fixture review outcome".to_string(),
            ));
        }
    }
    if fixture
        .scores
        .values()
        .any(|score| !(0..=4).contains(score))
    {
        return Err(SpecError::Validation(
            "fixture scores must be 0..=4".to_string(),
        ));
    }
    if !matches!(
        fixture.review_mode.as_str(),
        "fake-auto" | "operator-submit"
    ) {
        return Err(SpecError::Validation("invalid review_mode".to_string()));
    }
    if let Some(actor) = &fixture.reviewer_actor_id {
        if actor.is_empty() || actor.len() > 64 || actor.chars().any(|ch| ch.is_control()) {
            return Err(SpecError::Validation(
                "invalid reviewer_actor_id".to_string(),
            ));
        }
    }
    if let Some(quota_ms) = fixture.quota_ms {
        if !(1..=MAX_QUOTA_MS).contains(&quota_ms) {
            return Err(SpecError::Validation("invalid quota_ms".to_string()));
        }
    }
    Ok(())
}

pub fn normalize_fixture(payload_text: &str) -> Result<SpecFixture, SpecError> {
    let value: Value = serde_json::from_str(payload_text)
        .map_err(|_| SpecError::Validation("invalid card payload".to_string()))?;
    if !value.is_object() {
        return Err(SpecError::Validation(
            "spec payload must be an object".to_string(),
        ));
    }
    let object = value.as_object().unwrap();
    if object.keys().any(|key| key != "fixture") {
        return Err(SpecError::Validation(
            "unknown spec payload field".to_string(),
        ));
    }
    let mut fixture: SpecFixture = match object.get("fixture") {
        None => SpecFixture::default_fixture(),
        Some(inner) => serde_json::from_value(inner.clone())
            .map_err(|_| SpecError::Validation("invalid fixture schema".to_string()))?,
    };
    validate_fixture(&mut fixture)?;
    Ok(fixture)
}

pub fn workflow_spec() -> WorkflowSpec {
    let candidate = |slot: &str, harness: &str| patrol_kernel::CandidateSpec {
        agent: patrol_kernel::AgentSpec {
            agent: "patrol-analyst:analyst".to_string(),
            harness: harness.to_string(),
            model: MODEL_NAME.to_string(),
            effort: None,
            contexts: vec![],
        },
        slot: slot.to_string(),
    };
    let reviewer = |harness: &str| patrol_kernel::AgentSpec {
        agent: "patrol-spec-reviewer:spec-reviewer".to_string(),
        harness: harness.to_string(),
        model: MODEL_NAME.to_string(),
        effort: None,
        contexts: vec![],
    };
    let spec_stage = patrol_kernel::StageSpec {
        phase: Phase::Spec,
        candidates: vec![
            candidate("A", HARNESS_A),
            candidate("B", HARNESS_B),
            candidate("C", HARNESS_C),
        ],
        reviewer: reviewer(HARNESS_REVIEW),
        reviewer_fallback: Some(reviewer(HARNESS_RESERVE)),
        rubric: "r2.0a1-spec".to_string(),
    };
    let placeholder = |phase: Phase, rubric: &str| patrol_kernel::StageSpec {
        phase,
        candidates: vec![],
        reviewer: reviewer(HARNESS_REVIEW),
        reviewer_fallback: Some(reviewer(HARNESS_RESERVE)),
        rubric: rubric.to_string(),
    };
    WorkflowSpec {
        name: SPEC_WORKFLOW.to_string(),
        default: false,
        description:
            "Spec multicandidate blind workflow (fake local fixtures; Plan/Build data only)."
                .to_string(),
        handoff: patrol_kernel::Handoff::Manual,
        max_review_attempts: MAX_REVIEW_ATTEMPTS,
        max_infra_retries: MAX_INFRA_RETRIES,
        enabled_through: Phase::Spec,
        spec_stage,
        plan_stage: placeholder(Phase::Plan, "r2.0a1-plan"),
        build_stage: placeholder(Phase::Build, "r2.0a1-build"),
    }
}

fn workflow_value() -> Result<Value, SpecError> {
    let w = workflow_spec();
    let stage = |s: &patrol_kernel::StageSpec| {
        json!({
            "phase": s.phase.as_str(),
            "rubric": s.rubric,
            "candidates": s.candidates.iter().map(|c| json!({
                "slot": c.slot,
                "agent": c.agent.agent,
                "harness": c.agent.harness,
                "model": c.agent.model,
                "effort": c.agent.effort,
                "contexts": c.agent.contexts,
            })).collect::<Vec<_>>(),
            "reviewer": {
                "agent": s.reviewer.agent,
                "harness": s.reviewer.harness,
                "model": s.reviewer.model,
                "effort": s.reviewer.effort,
                "contexts": s.reviewer.contexts,
            },
            "reviewer_fallback": s.reviewer_fallback.as_ref().map(|r| json!({
                "agent": r.agent,
                "harness": r.harness,
                "model": r.model,
                "effort": r.effort,
                "contexts": r.contexts,
            })),
        })
    };
    Ok(json!({
        "name": w.name,
        "default": w.default,
        "description": w.description,
        "handoff": w.handoff.as_str(),
        "max_review_attempts": w.max_review_attempts,
        "max_infra_retries": w.max_infra_retries,
        "enabled_through": w.enabled_through.as_str(),
        "spec": stage(&w.spec_stage),
        "plan": stage(&w.plan_stage),
        "build": stage(&w.build_stage),
    }))
}

pub fn validate_spec_payload(payload_text: &str) -> Result<(), SpecError> {
    normalize_fixture(payload_text).map(|_| ())
}

pub fn spec_rubric(catalog: &Catalog) -> Result<(Rubric, String, String, Vec<Value>), SpecError> {
    let spec = catalog
        .rubrics
        .iter()
        .find(|r| r.id == "r2.0a1-spec")
        .ok_or(SpecError::BlindKey)?;
    let canonical = canonical_rubric_json(&spec.rubric);
    let digest = rubric_sha256(&spec.rubric);
    if digest != spec.canonical_digest {
        return Err(SpecError::BlindKey);
    }
    let refs = catalog
        .rubrics
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "stage": r.stage,
                "canonical_digest": r.canonical_digest,
                "raw_sha256": r.raw_sha256,
            })
        })
        .collect();
    Ok((spec.rubric.clone(), canonical, digest, refs))
}

pub fn card_key(repo: &str, card_id: &str) -> String {
    let repo_bytes = repo.as_bytes();
    let card_bytes = card_id.as_bytes();
    let mut material = Vec::with_capacity(4 + repo_bytes.len() + 4 + card_bytes.len());
    material.extend_from_slice(&(repo_bytes.len() as u32).to_be_bytes());
    material.extend_from_slice(repo_bytes);
    material.extend_from_slice(&(card_bytes.len() as u32).to_be_bytes());
    material.extend_from_slice(card_bytes);
    sha256_hex(&material)
}

// ---------------- artifacts / context ----------------

pub trait SpecRead {
    fn card_by_id_spec(&self, id: &str) -> Result<Option<Card>, StoreError>;
    fn executions_spec(&self, card_id: &str) -> Result<Vec<Execution>, StoreError>;
    fn artifacts_spec(&self, card_id: &str) -> Result<Vec<ArtifactMeta>, StoreError>;
    fn artifact_spec(&self, id: &str) -> Result<Option<Artifact>, StoreError>;
    fn receipts_spec(&self, card_id: &str) -> Result<Vec<Receipt>, StoreError>;
    fn scores_spec(&self, execution_id: &str) -> Result<Vec<Score>, StoreError>;
    fn problems_spec(&self, card_id: &str) -> Result<Vec<Problem>, StoreError>;
    fn holds_spec(&self, card_id: &str) -> Result<Vec<QuotaHold>, StoreError>;
    fn closures_spec(&self, card_id: &str) -> Result<Vec<QuotaClosure>, StoreError>;
    fn selections_spec(&self, card_id: &str) -> Result<Vec<Selection>, StoreError>;
    fn approval_for_selection_spec(&self, id: &str) -> Result<Option<Approval>, StoreError>;
    fn user_by_id_spec(&self, id: &str) -> Result<Option<patrol_store::User>, StoreError>;
    fn request_by_actor_request_spec(
        &self,
        actor_id: &str,
        request_id: &str,
    ) -> Result<Option<patrol_store::RequestRecord>, StoreError>;
    fn outbox_by_dispatch_spec(&self, dk: &str) -> Result<Option<OutboxEntry>, StoreError>;
    fn audit_entries_spec(&self) -> Result<Vec<AuditEntry>, StoreError>;
}

impl SpecRead for ReadView<'_> {
    fn card_by_id_spec(&self, id: &str) -> Result<Option<Card>, StoreError> {
        self.card_by_id(id)
    }
    fn executions_spec(&self, card_id: &str) -> Result<Vec<Execution>, StoreError> {
        self.executions_by_card(card_id)
    }
    fn artifacts_spec(&self, card_id: &str) -> Result<Vec<ArtifactMeta>, StoreError> {
        self.artifacts_for_card(card_id)
    }
    fn artifact_spec(&self, id: &str) -> Result<Option<Artifact>, StoreError> {
        self.artifact(id)
    }
    fn receipts_spec(&self, card_id: &str) -> Result<Vec<Receipt>, StoreError> {
        self.receipts_by_card(card_id)
    }
    fn scores_spec(&self, execution_id: &str) -> Result<Vec<Score>, StoreError> {
        self.scores_by_execution(execution_id)
    }
    fn problems_spec(&self, card_id: &str) -> Result<Vec<Problem>, StoreError> {
        self.problems_by_card(card_id)
    }
    fn holds_spec(&self, card_id: &str) -> Result<Vec<QuotaHold>, StoreError> {
        self.quota_holds_for_card(card_id)
    }
    fn closures_spec(&self, card_id: &str) -> Result<Vec<QuotaClosure>, StoreError> {
        self.quota_closures_for_card(card_id)
    }
    fn selections_spec(&self, card_id: &str) -> Result<Vec<Selection>, StoreError> {
        self.selections_for_card(card_id)
    }
    fn approval_for_selection_spec(&self, id: &str) -> Result<Option<Approval>, StoreError> {
        self.approval_for_selection(id)
    }
    fn user_by_id_spec(&self, id: &str) -> Result<Option<patrol_store::User>, StoreError> {
        self.user_by_id(id)
    }
    fn request_by_actor_request_spec(
        &self,
        actor_id: &str,
        request_id: &str,
    ) -> Result<Option<patrol_store::RequestRecord>, StoreError> {
        self.request_by_actor_request(actor_id, request_id)
    }
    fn outbox_by_dispatch_spec(&self, dk: &str) -> Result<Option<OutboxEntry>, StoreError> {
        self.outbox_by_dispatch_key(dk)
    }
    fn audit_entries_spec(&self) -> Result<Vec<AuditEntry>, StoreError> {
        self.audit_entries()
    }
}

impl SpecRead for WriteTxn<'_> {
    fn card_by_id_spec(&self, id: &str) -> Result<Option<Card>, StoreError> {
        self.card_by_id(id)
    }
    fn executions_spec(&self, card_id: &str) -> Result<Vec<Execution>, StoreError> {
        self.executions_by_card(card_id)
    }
    fn artifacts_spec(&self, card_id: &str) -> Result<Vec<ArtifactMeta>, StoreError> {
        self.artifacts_for_card(card_id)
    }
    fn artifact_spec(&self, id: &str) -> Result<Option<Artifact>, StoreError> {
        self.artifact_by_id(id)
    }
    fn receipts_spec(&self, card_id: &str) -> Result<Vec<Receipt>, StoreError> {
        self.receipts_by_card(card_id)
    }
    fn scores_spec(&self, execution_id: &str) -> Result<Vec<Score>, StoreError> {
        self.scores_by_execution(execution_id)
    }
    fn problems_spec(&self, card_id: &str) -> Result<Vec<Problem>, StoreError> {
        self.problems_by_card(card_id)
    }
    fn holds_spec(&self, card_id: &str) -> Result<Vec<QuotaHold>, StoreError> {
        self.quota_holds_for_card(card_id)
    }
    fn closures_spec(&self, card_id: &str) -> Result<Vec<QuotaClosure>, StoreError> {
        self.quota_closures_for_card(card_id)
    }
    fn selections_spec(&self, card_id: &str) -> Result<Vec<Selection>, StoreError> {
        self.selections_for_card(card_id)
    }
    fn approval_for_selection_spec(&self, id: &str) -> Result<Option<Approval>, StoreError> {
        self.approval_for_selection(id)
    }
    fn user_by_id_spec(&self, id: &str) -> Result<Option<patrol_store::User>, StoreError> {
        self.user_by_id(id)
    }
    fn request_by_actor_request_spec(
        &self,
        actor_id: &str,
        request_id: &str,
    ) -> Result<Option<patrol_store::RequestRecord>, StoreError> {
        let _ = actor_id;
        self.request_by_actor_request(request_id)
    }
    fn outbox_by_dispatch_spec(&self, dk: &str) -> Result<Option<OutboxEntry>, StoreError> {
        self.outbox_by_dispatch_key(dk)
    }
    fn audit_entries_spec(&self) -> Result<Vec<AuditEntry>, StoreError> {
        self.audit_entries()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecSnapshot {
    pub schema: String,
    pub card_id: String,
    pub repo: String,
    pub card_key: String,
    pub generation: i64,
    pub attempt: i64,
    pub initiator_id: String,
    pub request_id: String,
    pub workflow: Value,
    pub catalog_digest: String,
    pub catalog_version: String,
    pub catalog_source_commit: String,
    pub rubric_canonical: String,
    pub rubric_digest: String,
    pub rubrics: Vec<Value>,
    pub fixture: SpecFixture,
    pub kid: String,
    pub fingerprint: String,
    pub key_version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecRound {
    pub schema: String,
    pub snapshot_id: String,
    pub snapshot_digest: String,
    pub generation: i64,
    pub round: i64,
    pub attempt: i64,
    pub candidates: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecBind {
    pub schema: String,
    pub execution_id: String,
    pub round_id: String,
    pub round_digest: String,
    pub snapshot_id: String,
    pub snapshot_digest: String,
    pub generation: i64,
    pub round: i64,
    pub attempt: i64,
    pub stage: String,
    pub slot: String,
    pub infra_retry: i64,
    pub candidate_id: String,
    pub review_id: Option<String>,
    pub reviewer_actor_id: Option<String>,
    pub review_mode: Option<String>,
    pub candidate_artifact_id: Option<String>,
    pub candidate_artifact_digest: Option<String>,
    pub candidate_content_sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateArtifact {
    pub schema: String,
    pub candidate_id: String,
    pub content: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionWinner {
    pub slot: String,
    pub candidate_id: String,
    pub execution_id: String,
    pub dispatch_key: String,
    pub artifact_id: String,
    pub artifact_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionReview {
    pub candidate_id: String,
    pub review_id: String,
    pub review_execution_id: String,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecDecision {
    pub schema: String,
    pub card_id: String,
    pub generation: i64,
    pub round: i64,
    pub attempt: i64,
    pub decision: String,
    pub winner: Option<DecisionWinner>,
    pub selection_id: Option<String>,
    pub selection_digest: Option<String>,
    pub selection_revision: Option<String>,
    pub reviews: Vec<DecisionReview>,
    pub feedback: Vec<String>,
    pub reason: String,
    pub revealed: bool,
}

#[derive(Clone, Debug)]
pub struct SpecArtifact {
    pub meta: ArtifactMeta,
    pub content: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct SpecContext {
    pub snapshot: Option<(SpecArtifact, SpecSnapshot)>,
    pub round: Option<(SpecArtifact, SpecRound)>,
    pub decision: Option<(SpecArtifact, SpecDecision)>,
    pub binds: Vec<(SpecArtifact, SpecBind)>,
    pub phase: BlindPhase,
    pub generation: i64,
    pub round_number: i64,
}

impl SpecContext {
    pub fn snapshot(&self) -> Option<&SpecSnapshot> {
        self.snapshot.as_ref().map(|(_, s)| s)
    }
    pub fn round(&self) -> Option<&SpecRound> {
        self.round.as_ref().map(|(_, s)| s)
    }
    pub fn decision(&self) -> Option<&SpecDecision> {
        self.decision.as_ref().map(|(_, s)| s)
    }
    pub fn bind_for_execution(&self, id: &str) -> Option<&SpecBind> {
        self.binds
            .iter()
            .find(|(_, b)| b.execution_id == id)
            .map(|(_, b)| b)
    }
}

fn artifact_bytes<R: SpecRead>(read: &R, meta: &ArtifactMeta) -> Result<Vec<u8>, SpecError> {
    read.artifact_spec(&meta.id)?
        .map(|artifact| artifact.content)
        .ok_or(SpecError::BlindKey)
}

fn parse_json_bytes<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, SpecError> {
    serde_json::from_slice(bytes).map_err(|_| SpecError::BlindKey)
}

pub fn load_context<R: SpecRead>(
    read: &R,
    card: &Card,
    key: &BlindKey,
) -> Result<SpecContext, SpecError> {
    let metas = read.artifacts_spec(&card.id)?;
    let mut snapshots = Vec::new();
    let mut rounds = Vec::new();
    let mut decisions = Vec::new();
    let mut binds = Vec::new();
    for meta in metas {
        if !matches!(
            meta.kind.as_str(),
            KIND_SNAPSHOT | KIND_ROUND | KIND_DECISION | KIND_BIND
        ) {
            continue;
        }
        let content = artifact_bytes(read, &meta)?;
        let artifact = SpecArtifact {
            meta: meta.clone(),
            content: content.clone(),
        };
        match meta.kind.as_str() {
            KIND_SNAPSHOT => {
                let value: SpecSnapshot = parse_json_bytes(&content)?;
                if value.schema != SCHEMA_SNAPSHOT
                    || value.card_id != card.id
                    || value.repo != card.repo
                    || value.card_key != card_key(&card.repo, &card.id)
                    || value.generation < 1
                    || value.attempt < 1
                    || value.kid != key.key_id()
                    || value.fingerprint != key.fingerprint()
                    || value.key_version != "v1"
                {
                    return Err(SpecError::BlindKey);
                }
                validate_fixture_value(&value.fixture)?;
                if value.workflow != workflow_value()? {
                    return Err(SpecError::BlindKey);
                }
                let catalog = catalog();
                if value.catalog_digest != catalog.digest
                    || value.catalog_version != catalog.version
                    || value.catalog_source_commit != patrol_engine::catalog::CATALOG_SOURCE_COMMIT
                {
                    return Err(SpecError::BlindKey);
                }
                let (_, canonical, digest, refs) = spec_rubric(&catalog)?;
                if value.rubric_canonical != canonical
                    || value.rubric_digest != digest
                    || value.rubrics != refs
                {
                    return Err(SpecError::BlindKey);
                }
                snapshots.push((artifact, value));
            }
            KIND_ROUND => {
                let value: SpecRound = parse_json_bytes(&content)?;
                if value.schema != SCHEMA_ROUND
                    || value.generation < 1
                    || !(1..=MAX_REVIEW_ATTEMPTS).contains(&value.round)
                    || value.attempt < 1
                    || value.candidates.len() != 3
                {
                    return Err(SpecError::BlindKey);
                }
                rounds.push((artifact, value));
            }
            KIND_DECISION => {
                let value: SpecDecision = parse_json_bytes(&content)?;
                if value.schema != SCHEMA_DECISION || value.card_id != card.id || !value.revealed {
                    return Err(SpecError::BlindKey);
                }
                decisions.push((artifact, value));
            }
            KIND_BIND => {
                let value: SpecBind = parse_json_bytes(&content)?;
                if value.schema != SCHEMA_BIND || !value.execution_id.is_empty() {
                    // full validation after snapshot/round loads
                }
                binds.push((artifact, value));
            }
            _ => {}
        }
    }
    snapshots.sort_by_key(|(_, s)| s.generation);
    if snapshots.is_empty() {
        if is_spec_card(card)
            && (card.attempt.is_some()
                || matches!(
                    card.state,
                    CardState::Running | CardState::AwaitingApproval | CardState::Blocked
                ))
        {
            return Err(SpecError::BlindKey);
        }
        return Ok(SpecContext {
            snapshot: None,
            round: None,
            decision: None,
            binds: Vec::new(),
            phase: BlindPhase::PreBlind,
            generation: 0,
            round_number: 0,
        });
    }
    // generation must be unique and monotonically ordered; latest snapshot is authoritative.
    if snapshots
        .windows(2)
        .any(|w| w[0].1.generation == w[1].1.generation)
    {
        return Err(SpecError::BlindKey);
    }
    let (snapshot_art, snapshot) = snapshots.pop().unwrap();
    let mut gen_rounds: Vec<(SpecArtifact, SpecRound)> = rounds
        .into_iter()
        .filter(|(_, r)| {
            r.snapshot_id == snapshot_art.meta.id && r.snapshot_digest == snapshot_art.meta.digest
        })
        .collect();
    gen_rounds.sort_by_key(|(_, r)| r.round);
    if gen_rounds.is_empty() {
        return Err(SpecError::BlindKey);
    }
    if gen_rounds.windows(2).any(|w| w[0].1.round == w[1].1.round) {
        return Err(SpecError::BlindKey);
    }
    let (round_art, round) = gen_rounds.pop().unwrap();
    if round.generation != snapshot.generation
        || round.attempt < snapshot.attempt
        || round.round < 1
    {
        return Err(SpecError::BlindKey);
    }
    // Verify opaque ids/MACs against key and detect collisions.
    let rubric_digest = snapshot.rubric_digest.as_str();
    let mut seen = BTreeSet::new();
    for slot in ["A", "B", "C"] {
        let id = round.candidates.get(slot).ok_or(SpecError::BlindKey)?;
        let computed = key
            .opaque_candidate_id(&patrol_engine::blind::OpaqueIdInput {
                card_key: &snapshot.card_key,
                generation: &snapshot.generation.to_string(),
                round: &round.round.to_string(),
                rubric_digest: rubric_digest,
                slot,
            })
            .map_err(|_| SpecError::BlindKey)?;
        if computed != *id || !seen.insert(id.clone()) {
            return Err(SpecError::BlindKey);
        }
    }
    let mut verified_binds = Vec::new();
    for (art, bind) in binds {
        if bind.round_id != round_art.meta.id
            || bind.round_digest != round_art.meta.digest
            || bind.snapshot_id != snapshot_art.meta.id
            || bind.snapshot_digest != snapshot_art.meta.digest
        {
            continue;
        }
        if bind.generation != snapshot.generation
            || bind.round != round.round
            || bind.attempt != round.attempt
            || !matches!(bind.slot.as_str(), "A" | "B" | "C")
            || bind.infra_retry < 0
            || bind.candidate_id
                != *round
                    .candidates
                    .get(&bind.slot)
                    .ok_or(SpecError::BlindKey)?
            || !matches!(bind.stage.as_str(), "spec" | "spec-review")
        {
            return Err(SpecError::BlindKey);
        }
        if let Some(review_id) = &bind.review_id {
            let computed = key
                .opaque_review_id(&patrol_engine::blind::OpaqueReviewInput {
                    card_key: &snapshot.card_key,
                    generation: &snapshot.generation.to_string(),
                    round: &round.round.to_string(),
                    rubric_digest: rubric_digest,
                    review_key: &bind.execution_id,
                })
                .map_err(|_| SpecError::BlindKey)?;
            if computed != *review_id {
                return Err(SpecError::BlindKey);
            }
        }
        verified_binds.push((art, bind));
    }
    // Exactly one decision artifact per (generation, round), and only for terminal rounds.
    let round_decisions: Vec<(SpecArtifact, SpecDecision)> = decisions
        .into_iter()
        .filter(|(_, d)| d.generation == snapshot.generation && d.round == round.round)
        .collect();
    if round_decisions.len() > 1 {
        return Err(SpecError::BlindKey);
    }
    let decision = round_decisions.into_iter().next();
    if let Some((_, d)) = &decision {
        if d.attempt != round.attempt {
            return Err(SpecError::BlindKey);
        }
    }
    let phase = if decision.is_some() {
        BlindPhase::Revealed
    } else {
        BlindPhase::Blind
    };
    Ok(SpecContext {
        generation: snapshot.generation,
        round_number: round.round,
        snapshot: Some((snapshot_art, snapshot)),
        round: Some((round_art, round)),
        decision,
        binds: verified_binds,
        phase,
    })
}

fn validate_fixture_value(fixture: &SpecFixture) -> Result<(), SpecError> {
    let mut copy = fixture.clone();
    validate_fixture(&mut copy)?;
    if &copy != fixture {
        return Err(SpecError::BlindKey);
    }
    Ok(())
}

fn phase_str(phase: BlindPhase) -> &'static str {
    match phase {
        BlindPhase::PreBlind => "pre",
        BlindPhase::Blind => "blind",
        BlindPhase::Revealed => "revealed",
    }
}

pub fn version_token<R: SpecRead>(
    read: &R,
    card: &Card,
    key: &BlindKey,
) -> Result<(BlindPhase, i64, i64, String), SpecError> {
    let ctx = load_context(read, card, key)?;
    let token = key
        .card_version_token(
            &card.id,
            card.version,
            ctx.generation,
            ctx.round_number,
            phase_str(ctx.phase),
        )
        .map_err(|_| SpecError::BlindKey)?;
    Ok((ctx.phase, ctx.generation, ctx.round_number, token))
}

pub fn verify_cas<R: SpecRead>(
    read: &R,
    card: &Card,
    key: &BlindKey,
    token: Option<&str>,
    numeric: Option<i64>,
) -> Result<(SpecContext, String), SpecError> {
    let ctx = load_context(read, card, key)?;
    let phase = ctx.phase;
    let token_result = match (token, numeric) {
        (Some(_), Some(_)) | (None, None) => {
            return Err(SpecError::Validation(
                "exactly one of expected_version or expected_version_token is required".to_string(),
            ));
        }
        (Some(token), None) => {
            if token.is_empty() || patrol_engine::blind::validate_cas_token_shape(token).is_err() {
                return Err(SpecError::Validation(
                    "invalid expected_version_token".to_string(),
                ));
            }
            let ok = key
                .verify_card_version_token(
                    &card.id,
                    card.version,
                    ctx.generation,
                    ctx.round_number,
                    phase_str(phase),
                    token,
                )
                .map_err(|_| SpecError::BlindKey)?;
            if !ok {
                return Err(SpecError::Conflict("version_mismatch".to_string()));
            }
            token.to_string()
        }
        (None, Some(version)) => {
            if phase.is_blind() {
                return Err(SpecError::Validation(
                    "blind phase requires expected_version_token".to_string(),
                ));
            }
            if version < 0 {
                return Err(SpecError::Validation(
                    "expected_version must be non-negative".to_string(),
                ));
            }
            if version != card.version {
                return Err(SpecError::Conflict("version_mismatch".to_string()));
            }
            key.card_version_token(
                &card.id,
                card.version,
                ctx.generation,
                ctx.round_number,
                phase_str(phase),
            )
            .map_err(|_| SpecError::BlindKey)?
        }
    };
    Ok((ctx, token_result))
}

fn insert_artifact_txn(
    txn: &mut WriteTxn<'_>,
    card_id: &str,
    execution_id: Option<&str>,
    kind: &str,
    value: &impl Serialize,
    action: &str,
) -> Result<ArtifactMeta, SpecError> {
    let content = serde_json::to_vec(value).map_err(|_| SpecError::BlindKey)?;
    if content.len() > patrol_store::MAX_ARTIFACT_BYTES as usize {
        return Err(SpecError::BlindKey);
    }
    let digest = sha256_hex(&content);
    let id = new_id("art")?;
    let audit = new_audit_record(action, "artifact", Some(&id))?;
    let meta = txn.insert_artifact(
        &audit,
        NewArtifact {
            id,
            execution_id: execution_id.map(str::to_string),
            card_id: card_id.to_string(),
            kind: kind.to_string(),
            digest,
            content,
            metadata: "{}".to_string(),
        },
    )?;
    Ok(meta)
}

// ---------------- scheduling / transitions ----------------

fn harness_for_slot(slot: &str) -> &'static str {
    match slot {
        "A" => HARNESS_A,
        "B" => HARNESS_B,
        _ => HARNESS_C,
    }
}

pub fn dispatch_key(
    card_key_value: &str,
    generation: i64,
    round: i64,
    stage: &str,
    slot: &str,
    infra_retry: i64,
) -> String {
    format!("spec-v1:{card_key_value}:g{generation}:r{round}:{stage}:{slot}:i{infra_retry}")
}

fn candidate_content(_snapshot: &SpecSnapshot, candidate_id: &str) -> String {
    format!(
        "# Goal\n\nSynthetic sealed specification candidate {candidate_id}.\n\n## Requirements\n\nR1: Define deterministic synthetic behavior with an explicit acceptance test.\n\n## Out of scope\n\nPlan and Build execution.\n\n## Acceptance\n\nR1 verified by the sealed local fixture.\n"
    )
}

fn candidate_artifact_content(snapshot: &SpecSnapshot, candidate_id: &str) -> Vec<u8> {
    serde_json::to_vec(&CandidateArtifact {
        schema: SCHEMA_CANDIDATE.to_string(),
        candidate_id: candidate_id.to_string(),
        content: candidate_content(snapshot, candidate_id),
    })
    .unwrap_or_default()
}

fn common_head_sha(snapshot: &SpecSnapshot, round: i64) -> String {
    let material = format!(
        "patrol-spec-common-head-v1:{}:{}:{}",
        snapshot.card_key, snapshot.generation, round
    );
    sha256_hex(material.as_bytes())[..40].to_string()
}

fn bound_executions<'a>(
    ctx: &'a SpecContext,
    executions: &'a [Execution],
) -> Vec<(&'a Execution, &'a SpecBind)> {
    let by_id: BTreeMap<&str, &SpecBind> = ctx
        .binds
        .iter()
        .map(|(_, b)| (b.execution_id.as_str(), b))
        .collect();
    executions
        .iter()
        .filter_map(|e| by_id.get(e.id.as_str()).map(|b| (e, *b)))
        .collect()
}

fn latest_execution<'a>(
    items: &'a [(&'a Execution, &'a SpecBind)],
    stage: &str,
    slot: &str,
) -> Option<(&'a Execution, &'a SpecBind)> {
    let mut best: Option<(&Execution, &SpecBind)> = None;
    for (e, b) in items {
        if e.stage.as_str() != stage || b.slot != slot || b.stage != stage {
            continue;
        }
        let replace = match best {
            None => true,
            Some((_cur, cb)) => b.infra_retry > cb.infra_retry,
        };
        if replace {
            best = Some((*e, *b));
        }
    }
    best
}

fn cursor_of(card: &Card) -> CardCursor {
    CardCursor {
        state: match card.state {
            CardState::Backlog => KCardState::Backlog,
            CardState::Running => KCardState::Running,
            CardState::AwaitingApproval => KCardState::AwaitingApproval,
            CardState::Blocked => KCardState::Blocked,
            CardState::Ready => KCardState::Ready,
            CardState::Deploying => KCardState::Deploying,
            CardState::Done => KCardState::Done,
            CardState::Stopped => KCardState::Stopped,
            CardState::Discarded => KCardState::Discarded,
        },
        stage: card.stage.map(|s| match s {
            Stage::Spec => KStage::Spec,
            Stage::SpecReview => KStage::SpecReview,
            Stage::Plan => KStage::Plan,
            Stage::PlanReview => KStage::PlanReview,
            Stage::Build => KStage::Build,
            Stage::BuildReview => KStage::BuildReview,
        }),
    }
}

fn store_state(s: KCardState) -> CardState {
    match s {
        KCardState::Backlog => CardState::Backlog,
        KCardState::Running => CardState::Running,
        KCardState::AwaitingApproval => CardState::AwaitingApproval,
        KCardState::Blocked => CardState::Blocked,
        KCardState::Ready => CardState::Ready,
        KCardState::Deploying => CardState::Deploying,
        KCardState::Done => CardState::Done,
        KCardState::Stopped => CardState::Stopped,
        KCardState::Discarded => CardState::Discarded,
    }
}

fn store_stage(s: KStage) -> Stage {
    match s {
        KStage::Spec => Stage::Spec,
        KStage::SpecReview => Stage::SpecReview,
        KStage::Plan => Stage::Plan,
        KStage::PlanReview => Stage::PlanReview,
        KStage::Build => Stage::Build,
        KStage::BuildReview => Stage::BuildReview,
    }
}

pub struct SpecStartResult {
    pub card: Card,
    pub event: CardEvent,
}

pub fn start_or_retry(
    txn: &mut WriteTxn<'_>,
    card: &Card,
    actor_id: &str,
    request_id: &str,
    action: &str,
    retry: bool,
    now: i64,
    key: &BlindKey,
) -> Result<SpecStartResult, SpecError> {
    let command_kind = if retry {
        CommandKind::Retry
    } else {
        CommandKind::Start
    };
    let cursor = cursor_of(card);
    let started = match apply_intent(
        &CardIntent::Command(Command {
            kind: command_kind,
            arg: None,
        }),
        &cursor,
    ) {
        patrol_kernel::CardIntentResult::Ok { to, .. } => to,
        patrol_kernel::CardIntentResult::Err { .. } => {
            return Err(SpecError::Conflict("invalid_transition".to_string()));
        }
    };
    let staged = match apply_intent(
        &CardIntent::EnterStage {
            stage: "spec".to_string(),
        },
        &started,
    ) {
        patrol_kernel::CardIntentResult::Ok { to, .. } => to,
        patrol_kernel::CardIntentResult::Err { .. } => {
            return Err(SpecError::Conflict("invalid_transition".to_string()));
        }
    };
    let executions = txn.executions_spec(&card.id)?;
    if executions.iter().any(|e| e.state == ExecState::Uncertain) {
        return Err(SpecError::Conflict("execution_uncertain".to_string()));
    }
    if executions.iter().any(|e| !e.state.is_terminal()) {
        return Err(SpecError::Conflict("execution_active".to_string()));
    }
    let mut fixture = normalize_fixture(&card.payload)?;
    let reviewer_actor = match fixture.review_mode.as_str() {
        "operator-submit" => fixture
            .reviewer_actor_id
            .clone()
            .unwrap_or_else(|| actor_id.to_string()),
        _ => actor_id.to_string(),
    };
    if fixture.review_mode == "operator-submit" {
        let Some(user) = txn.user_by_id_spec(&reviewer_actor)? else {
            return Err(SpecError::Validation(
                "reviewer_actor_id was not found".to_string(),
            ));
        };
        if user.disabled_at.is_some() || !matches!(user.role, UserRole::Operator | UserRole::Admin)
        {
            return Err(SpecError::Validation(
                "reviewer_actor_id must be an active operator or admin".to_string(),
            ));
        }
        fixture.reviewer_actor_id = Some(reviewer_actor.clone());
    } else {
        fixture.reviewer_actor_id = None;
    }
    let generation = match txn
        .artifacts_spec(&card.id)?
        .into_iter()
        .filter(|a| a.kind == KIND_SNAPSHOT)
        .count()
    {
        0 => 1,
        count => i64::try_from(count)
            .ok()
            .and_then(|c| c.checked_add(1))
            .ok_or(SpecError::BlindKey)?,
    };
    let max_attempt = executions.iter().map(|e| e.attempt).max().unwrap_or(0);
    let attempt = max_attempt.checked_add(1).ok_or(SpecError::BlindKey)?;
    if attempt < 1 {
        return Err(SpecError::BlindKey);
    }
    let catalog = catalog();
    let (_, canonical, digest, refs) = spec_rubric(&catalog)?;
    let snapshot = SpecSnapshot {
        schema: SCHEMA_SNAPSHOT.to_string(),
        card_id: card.id.clone(),
        repo: card.repo.clone(),
        card_key: card_key(&card.repo, &card.id),
        generation,
        attempt,
        initiator_id: actor_id.to_string(),
        request_id: request_id.to_string(),
        workflow: workflow_value()?,
        catalog_digest: catalog.digest.clone(),
        catalog_version: catalog.version.clone(),
        catalog_source_commit: patrol_engine::catalog::CATALOG_SOURCE_COMMIT.to_string(),
        rubric_canonical: canonical,
        rubric_digest: digest.clone(),
        rubrics: refs,
        fixture: fixture.clone(),
        kid: key.key_id(),
        fingerprint: key.fingerprint(),
        key_version: "v1".to_string(),
    };
    let snapshot_meta = insert_artifact_txn(
        txn,
        &card.id,
        None,
        KIND_SNAPSHOT,
        &snapshot,
        "spec.snapshot",
    )?;
    txn.set_request_id(request_id)?;
    let card_audit = new_audit_record(action, "card", Some(&card.id))?;
    let updated_card = txn.update_card(
        &card_audit,
        CardUpdate {
            id: card.id.clone(),
            expected_version: card.version,
            title: card.title.clone(),
            state: store_state(staged.state),
            stage: staged.stage.map(store_stage),
            attempt: Some(attempt),
            workflow: card.workflow.clone(),
            payload: card.payload.clone(),
        },
    )?;
    txn.append_public_card_event(
        &updated_card.id,
        patrol_store::CardEventVisibility::BlindPublic,
        patrol_store::CardEventKind::StateTransition,
    )?;
    let _ = round_for(
        txn,
        &updated_card,
        &snapshot,
        &snapshot_meta,
        &fixture,
        1,
        attempt,
        now,
        key,
    )?;
    Ok(SpecStartResult {
        event: spec_event(updated_card.id.clone(), updated_card.version),
        card: updated_card,
    })
}

#[allow(clippy::too_many_arguments)]
fn round_for(
    txn: &mut WriteTxn<'_>,
    card: &Card,
    snapshot: &SpecSnapshot,
    snapshot_meta: &ArtifactMeta,
    fixture: &SpecFixture,
    round_number: i64,
    attempt: i64,
    now: i64,
    key: &BlindKey,
) -> Result<ArtifactMeta, SpecError> {
    let ids = key
        .opaque_ids_for_slots(
            &patrol_engine::blind::OpaqueBatchInput {
                card_key: &snapshot.card_key,
                generation: &snapshot.generation.to_string(),
                round: &round_number.to_string(),
                rubric_digest: &snapshot.rubric_digest,
            },
            &Slot::ALL,
        )
        .map_err(|_| SpecError::BlindKey)?;
    let candidates: BTreeMap<String, String> = ids
        .iter()
        .map(|(slot, id)| (slot.as_str().to_string(), id.clone()))
        .collect();
    let round = SpecRound {
        schema: SCHEMA_ROUND.to_string(),
        snapshot_id: snapshot_meta.id.clone(),
        snapshot_digest: snapshot_meta.digest.clone(),
        generation: snapshot.generation,
        round: round_number,
        attempt,
        candidates,
    };
    let round_meta = insert_artifact_txn(txn, &card.id, None, KIND_ROUND, &round, "spec.round")?;
    for slot in ["A", "B", "C"] {
        let candidate_id = round
            .candidates
            .get(slot)
            .ok_or(SpecError::BlindKey)?
            .clone();
        let dk = dispatch_key(
            &snapshot.card_key,
            snapshot.generation,
            round_number,
            "spec",
            slot,
            0,
        );
        let exec_id = new_id("exec")?;
        let bind = SpecBind {
            schema: SCHEMA_BIND.to_string(),
            execution_id: exec_id.clone(),
            round_id: round_meta.id.clone(),
            round_digest: round_meta.digest.clone(),
            snapshot_id: snapshot_meta.id.clone(),
            snapshot_digest: snapshot_meta.digest.clone(),
            generation: snapshot.generation,
            round: round_number,
            attempt,
            stage: "spec".to_string(),
            slot: slot.to_string(),
            infra_retry: 0,
            candidate_id: candidate_id.clone(),
            review_id: None,
            reviewer_actor_id: None,
            review_mode: None,
            candidate_artifact_id: None,
            candidate_artifact_digest: None,
            candidate_content_sha256: None,
        };
        let execution_audit =
            new_audit_record("engine.execution.create", "execution", Some(&exec_id))?;
        txn.create_execution(
            &execution_audit,
            NewExecution {
                id: exec_id.clone(),
                card_id: card.id.clone(),
                stage: Stage::Spec,
                slot: slot.to_string(),
                harness: harness_for_slot(slot).to_string(),
                model: MODEL_NAME.to_string(),
                attempt,
                infra_retry: 0,
                result_status: None,
                candidate_sha: None,
                state: ExecState::Intent,
                dispatch_key: dk.clone(),
            },
        )?;
        let bind_meta =
            insert_artifact_txn(txn, &card.id, Some(&exec_id), KIND_BIND, &bind, "spec.bind")?;
        enqueue_spec_outbox(
            txn,
            &card.id,
            &dk,
            &exec_id,
            snapshot,
            &snapshot_meta.digest,
            &bind,
            &bind_meta.digest,
            &round,
            fixture,
            key,
        )?;
    }
    let _ = (now, fixture);
    Ok(round_meta)
}

fn build_spec_plan(
    execution_id: &str,
    dispatch_key: &str,
    bind_digest: &str,
    stage: &str,
    outcome: &str,
    generation: i64,
    round: i64,
    attempt: i64,
) -> Result<String, SpecError> {
    serde_json::to_string(&json!({
        "schema": "patrol.spec.plan.v1",
        "dispatch_key": dispatch_key,
        "execution_id": execution_id,
        "bind_digest": bind_digest,
        "stage": stage,
        "outcome": outcome,
        "generation": generation,
        "round": round,
        "attempt": attempt,
    }))
    .map_err(|_| SpecError::BlindKey)
}

#[allow(clippy::too_many_arguments)]
fn enqueue_strict_outbox(
    txn: &mut WriteTxn<'_>,
    card_id: &str,
    dispatch_key: &str,
    execution_id: &str,
    payload: String,
    snapshot: &SpecSnapshot,
    snapshot_digest: &str,
    bind: &SpecBind,
    bind_digest: &str,
    round: &SpecRound,
    key: &BlindKey,
) -> Result<(), SpecError> {
    let outcome = if bind.stage == "spec" {
        snapshot
            .fixture
            .outcome
            .get(&bind.slot)
            .cloned()
            .unwrap_or_else(|| "succeeded".to_string())
    } else {
        snapshot
            .fixture
            .review_outcome
            .get(&bind.slot)
            .cloned()
            .unwrap_or_else(|| "scored".to_string())
    };
    let expected_result = build_spec_plan(
        execution_id,
        dispatch_key,
        bind_digest,
        &bind.stage,
        &outcome,
        round.generation,
        round.round,
        round.attempt,
    )?;
    let outbox_id = new_id("out")?;
    let origin = patrol_store::effect::OriginV2 {
        effect_type: EFFECT_STRICT_V2.to_string(),
        dispatch_key: dispatch_key.to_string(),
        outbox_id: outbox_id.clone(),
        execution_id: execution_id.to_string(),
        card_id: card_id.to_string(),
        snapshot_digest: snapshot_digest.to_string(),
        bind_digest: bind_digest.to_string(),
        payload_sha256: sha256_hex(payload.as_bytes()),
        expected_result_sha256: sha256_hex(expected_result.as_bytes()),
        expected_result: expected_result.into_bytes(),
        kid: key.key_id(),
        key_version: "v1".to_string(),
    };
    let content = patrol_store::effect::encode_origin(&origin).map_err(|_| SpecError::BlindKey)?;
    let artifact = NewArtifact {
        id: patrol_store::effect::origin_artifact_id(dispatch_key),
        execution_id: Some(execution_id.to_string()),
        card_id: card_id.to_string(),
        kind: KIND_EFFECT_ORIGIN.to_string(),
        digest: sha256_hex(&content),
        content,
        metadata: "{}".to_string(),
    };
    let mut audit = new_audit_record("effect.origin", "outbox", Some(&outbox_id))?;
    audit.card_version = None;
    txn.enqueue_strict_effect(
        &audit,
        NewOutbox {
            id: outbox_id,
            dispatch_key: dispatch_key.to_string(),
            effect_type: EFFECT_STRICT_V2.to_string(),
            payload,
        },
        artifact,
    )
    .map_err(SpecError::from)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn enqueue_spec_outbox(
    txn: &mut WriteTxn<'_>,
    card_id: &str,
    dk: &str,
    exec_id: &str,
    snapshot: &SpecSnapshot,
    snapshot_digest: &str,
    bind: &SpecBind,
    bind_digest: &str,
    round: &SpecRound,
    fixture: &SpecFixture,
    key: &BlindKey,
) -> Result<(), SpecError> {
    let payload = json!({
        "schema": "patrol.spec.outbox.v1",
        "card_id": card_id,
        "execution_id": exec_id,
        "dispatch_key": dk,
        "generation": snapshot.generation,
        "execution_attempt": snapshot.attempt,
        "outcome_map": fixture.outcome,
    })
    .to_string();
    enqueue_strict_outbox(
        txn,
        card_id,
        dk,
        exec_id,
        payload,
        snapshot,
        snapshot_digest,
        bind,
        bind_digest,
        round,
        key,
    )
}

#[allow(clippy::too_many_arguments)]
fn enqueue_review_outbox(
    txn: &mut WriteTxn<'_>,
    card_id: &str,
    dk: &str,
    exec_id: &str,
    snapshot: &SpecSnapshot,
    snapshot_digest: &str,
    bind: &SpecBind,
    bind_digest: &str,
    round: &SpecRound,
    fixture: &SpecFixture,
    key: &BlindKey,
) -> Result<(), SpecError> {
    let payload = json!({
        "schema": "patrol.spec.outbox.v1",
        "card_id": card_id,
        "execution_id": exec_id,
        "dispatch_key": dk,
        "generation": snapshot.generation,
        "execution_attempt": snapshot.attempt,
        "review_outcome_map": fixture.review_outcome,
        "scores": fixture.scores,
    })
    .to_string();
    enqueue_strict_outbox(
        txn,
        card_id,
        dk,
        exec_id,
        payload,
        snapshot,
        snapshot_digest,
        bind,
        bind_digest,
        round,
        key,
    )
}

fn create_retry_producer(
    txn: &mut WriteTxn<'_>,
    card: &Card,
    ctx: &SpecContext,
    slot: &str,
    infra_retry: i64,
    key: &BlindKey,
) -> Result<String, SpecError> {
    let snapshot = ctx.snapshot().ok_or(SpecError::BlindKey)?;
    let round_meta = &ctx.round.as_ref().ok_or(SpecError::BlindKey)?.0;
    let round = ctx.round().ok_or(SpecError::BlindKey)?;
    let candidate_id = round
        .candidates
        .get(slot)
        .ok_or(SpecError::BlindKey)?
        .clone();
    let dk = dispatch_key(
        &snapshot.card_key,
        snapshot.generation,
        round.round,
        "spec",
        slot,
        infra_retry,
    );
    let exec_id = new_id("exec")?;
    let bind = SpecBind {
        schema: SCHEMA_BIND.to_string(),
        execution_id: exec_id.clone(),
        round_id: round_meta.meta.id.clone(),
        round_digest: round_meta.meta.digest.clone(),
        snapshot_id: ctx.snapshot.as_ref().unwrap().0.meta.id.clone(),
        snapshot_digest: ctx.snapshot.as_ref().unwrap().0.meta.digest.clone(),
        generation: snapshot.generation,
        round: round.round,
        attempt: round.attempt,
        stage: "spec".to_string(),
        slot: slot.to_string(),
        infra_retry,
        candidate_id,
        review_id: None,
        reviewer_actor_id: None,
        review_mode: None,
        candidate_artifact_id: None,
        candidate_artifact_digest: None,
        candidate_content_sha256: None,
    };
    let audit = new_audit_record("engine.execution.create", "execution", Some(&exec_id))?;
    let execution = txn.create_execution(
        &audit,
        NewExecution {
            id: exec_id.clone(),
            card_id: card.id.clone(),
            stage: Stage::Spec,
            slot: slot.to_string(),
            harness: harness_for_slot(slot).to_string(),
            model: MODEL_NAME.to_string(),
            attempt: round.attempt,
            infra_retry,
            result_status: None,
            candidate_sha: None,
            state: ExecState::Intent,
            dispatch_key: dk.clone(),
        },
    )?;
    let _ = execution;
    let bind_meta =
        insert_artifact_txn(txn, &card.id, Some(&exec_id), KIND_BIND, &bind, "spec.bind")?;
    let snapshot_meta = &ctx.snapshot.as_ref().ok_or(SpecError::BlindKey)?.0;
    enqueue_spec_outbox(
        txn,
        &card.id,
        &dk,
        &exec_id,
        snapshot,
        &snapshot_meta.meta.digest,
        &bind,
        &bind_meta.digest,
        round,
        &snapshot.fixture,
        key,
    )?;
    Ok(dk)
}

// The active-key variant is used by all callers below.
fn review_id_for(
    key: &BlindKey,
    snapshot: &SpecSnapshot,
    round: i64,
    exec_id: &str,
) -> Result<String, SpecError> {
    key.opaque_review_id(&patrol_engine::blind::OpaqueReviewInput {
        card_key: &snapshot.card_key,
        generation: &snapshot.generation.to_string(),
        round: &round.to_string(),
        rubric_digest: &snapshot.rubric_digest,
        review_key: exec_id,
    })
    .map_err(|_| SpecError::BlindKey)
}

fn create_review_execution_keyed(
    txn: &mut WriteTxn<'_>,
    card: &Card,
    ctx: &SpecContext,
    slot: &str,
    candidate_id: &str,
    candidate_artifact_id: &str,
    candidate_artifact_digest: &str,
    candidate_content_sha256: &str,
    infra_retry: i64,
    harness: &str,
    key: &BlindKey,
) -> Result<String, SpecError> {
    let snapshot = ctx.snapshot().ok_or(SpecError::BlindKey)?;
    let round_meta = &ctx.round.as_ref().ok_or(SpecError::BlindKey)?.0;
    let round = ctx.round().ok_or(SpecError::BlindKey)?;
    let exec_id = new_id("exec")?;
    let review_id = review_id_for(key, snapshot, round.round, &exec_id)?;
    let dk = dispatch_key(
        &snapshot.card_key,
        snapshot.generation,
        round.round,
        "spec-review",
        slot,
        infra_retry,
    );
    let reviewer_actor_id = snapshot
        .fixture
        .reviewer_actor_id
        .clone()
        .unwrap_or_else(|| snapshot.initiator_id.clone());
    let bind = SpecBind {
        schema: SCHEMA_BIND.to_string(),
        execution_id: exec_id.clone(),
        round_id: round_meta.meta.id.clone(),
        round_digest: round_meta.meta.digest.clone(),
        snapshot_id: ctx.snapshot.as_ref().unwrap().0.meta.id.clone(),
        snapshot_digest: ctx.snapshot.as_ref().unwrap().0.meta.digest.clone(),
        generation: snapshot.generation,
        round: round.round,
        attempt: round.attempt,
        stage: "spec-review".to_string(),
        slot: slot.to_string(),
        infra_retry,
        candidate_id: candidate_id.to_string(),
        review_id: Some(review_id),
        reviewer_actor_id: Some(reviewer_actor_id),
        review_mode: Some(snapshot.fixture.review_mode.clone()),
        candidate_artifact_id: Some(candidate_artifact_id.to_string()),
        candidate_artifact_digest: Some(candidate_artifact_digest.to_string()),
        candidate_content_sha256: Some(candidate_content_sha256.to_string()),
    };
    let audit = new_audit_record("engine.execution.create", "execution", Some(&exec_id))?;
    txn.create_execution(
        &audit,
        NewExecution {
            id: exec_id.clone(),
            card_id: card.id.clone(),
            stage: Stage::SpecReview,
            slot: slot.to_string(),
            harness: harness.to_string(),
            model: MODEL_NAME.to_string(),
            attempt: round.attempt,
            infra_retry,
            result_status: None,
            candidate_sha: None,
            state: ExecState::Intent,
            dispatch_key: dk.clone(),
        },
    )?;
    let bind_meta =
        insert_artifact_txn(txn, &card.id, Some(&exec_id), KIND_BIND, &bind, "spec.bind")?;
    if snapshot.fixture.review_mode == "fake-auto" {
        let snapshot_meta = &ctx.snapshot.as_ref().ok_or(SpecError::BlindKey)?.0;
        enqueue_review_outbox(
            txn,
            &card.id,
            &dk,
            &exec_id,
            snapshot,
            &snapshot_meta.meta.digest,
            &bind,
            &bind_meta.digest,
            round,
            &snapshot.fixture,
            key,
        )?;
    }
    Ok(exec_id)
}

fn outcome_code(value: &str) -> &'static str {
    match value {
        "succeeded" | "scored" => "succeeded",
        "quota" => "quota",
        "infra" => "infra",
        "blocked" => "blocked",
        "contract" | "failed" => "contract",
        _ => "contract",
    }
}

fn problem_kind_for(outcome: &str) -> ProblemKind {
    match outcome {
        "quota" => ProblemKind::Quota,
        "infra" => ProblemKind::Infra,
        "blocked" => ProblemKind::Blocked,
        "contract" | "failed" => ProblemKind::Contract,
        _ => ProblemKind::Blocked,
    }
}

fn problem_summary(kind: ProblemKind) -> &'static str {
    match kind {
        ProblemKind::Quota => "quota",
        ProblemKind::Infra => "infra",
        ProblemKind::Contract => "contract",
        ProblemKind::Checkout => "checkout",
        ProblemKind::Ineligible => "ineligible",
        ProblemKind::Ci => "ci",
        ProblemKind::Blocked => "blocked",
    }
}

fn insert_problem(
    txn: &mut WriteTxn<'_>,
    card_id: &str,
    execution_id: Option<&str>,
    kind: ProblemKind,
) -> Result<(), SpecError> {
    let audit = new_audit_record("spec.problem", "problem", None)?;
    let id = new_id("prob")?;
    txn.create_problem(
        &audit,
        NewProblem {
            id,
            card_id: Some(card_id.to_string()),
            execution_id: execution_id.map(str::to_string),
            kind: kind.as_str().to_string(),
            signature: format!("{}:fixture", kind.as_str()),
            summary: problem_summary(kind).to_string(),
            payload: "{}".to_string(),
        },
    )?;
    Ok(())
}

fn ensure_quota_hold(
    txn: &mut WriteTxn<'_>,
    card_id: &str,
    stage: Stage,
    attempt: i64,
    slot: &str,
    harness: &str,
    infra_retry: i64,
    until: i64,
    now: i64,
) -> Result<(), SpecError> {
    let holds = txn.holds_spec(card_id)?;
    if holds.iter().any(|h| {
        h.stage == stage
            && h.attempt == attempt
            && h.slot == slot
            && h.infra_retry == infra_retry
            && h.released_at.is_none()
    }) {
        return Ok(());
    }
    let closures = txn.closures_spec(card_id)?;
    if closures.iter().any(|c| {
        c.stage == stage && c.attempt == attempt && c.slot == slot && c.infra_retry == infra_retry
    }) {
        return Ok(());
    }
    // Reject overlapping fake quota periods for the same harness.
    if let Some(quotas) = txn_quotas_for_harness(txn, harness)? {
        for quota in quotas {
            let end = quota.period_end.unwrap_or(i64::MAX);
            if quota.period_start < until && end > now {
                return Err(SpecError::Conflict("quota_overlap".to_string()));
            }
        }
    }
    let quota_audit = new_audit_record("quota.create", "quota", None)?;
    txn.create_quota(
        &quota_audit,
        NewQuota {
            id: new_id("quota")?,
            harness: harness.to_string(),
            period_start: now,
            period_end: Some(until),
            reason: "fixture_quota".to_string(),
            payload: "{}".to_string(),
        },
    )?;
    let hold_audit = new_audit_record("quota.hold", "quota_hold", None)?;
    txn.create_quota_hold(
        &hold_audit,
        NewQuotaHold {
            id: new_id("hold")?,
            card_id: card_id.to_string(),
            stage,
            attempt,
            slot: slot.to_string(),
            harness: harness.to_string(),
            infra_retry,
            reason: "quota_hold".to_string(),
            until,
        },
    )?;
    Ok(())
}

// WriteTxn has no public all-quotas read; a focused helper is added in store below.
fn txn_quotas_for_harness(
    txn: &WriteTxn<'_>,
    harness: &str,
) -> Result<Option<Vec<patrol_store::Quota>>, SpecError> {
    // The store exposes a typed helper; query via a clean error if the closure cannot access it.
    txn.quotas_for_harness(harness)
        .map(Some)
        .map_err(SpecError::from)
}

fn wire_for_fixture(
    snapshot: &SpecSnapshot,
    round: &SpecRound,
    bind: &SpecBind,
    score: i64,
    blocked: bool,
) -> Result<Value, SpecError> {
    let review_id = bind.review_id.clone().ok_or(SpecError::BlindKey)?;
    let head = common_head_sha(snapshot, round.round);
    let input_sha = bind
        .candidate_content_sha256
        .clone()
        .ok_or(SpecError::BlindKey)?;
    let inputs = json!([{
        "kind": "spec-candidate-v1",
        "id": bind.candidate_id,
        "sha256": input_sha,
    }]);
    if blocked {
        return Ok(json!({
            "schema_version": 1,
            "execution_id": review_id,
            "stage": "spec-review",
            "summary": "Synthetic review blocked by fixture.",
            "observed_head_sha": head,
            "inputs": inputs,
            "prerequisite": "fixture_blocked",
            "status": "blocked",
            "candidate": bind.candidate_id,
            "rubric_sha256": snapshot.rubric_digest,
        }));
    }
    let catalog = catalog();
    let (rubric, _, _, _) = spec_rubric(&catalog)?;
    let mut categories = serde_json::Map::new();
    let mut findings = Vec::new();
    for category in &rubric.categories {
        categories.insert(
            category.id.clone(),
            json!({"score": score, "evidence": format!("Synthetic fixture evidence for {}", category.id)}),
        );
        if score <= 2 {
            findings.push(json!({
                "category": category.id,
                "severity": "minor",
                "summary": "Synthetic fixture finding.",
            }));
        }
    }
    Ok(json!({
        "schema_version": 1,
        "execution_id": review_id,
        "stage": "spec-review",
        "summary": "Synthetic sealed review fixture.",
        "observed_head_sha": head,
        "inputs": inputs,
        "outputs": [],
        "skills_used": [],
        "candidate": bind.candidate_id,
        "rubric_sha256": snapshot.rubric_digest,
        "status": "scored",
        "prerequisite": null,
        "categories": Value::Object(categories),
        "findings": findings,
    }))
}

pub fn expectation_for(
    snapshot: &SpecSnapshot,
    round: &SpecRound,
    bind: &SpecBind,
) -> Result<Value, SpecError> {
    let review_id = bind.review_id.clone().ok_or(SpecError::BlindKey)?;
    let input_sha = bind
        .candidate_content_sha256
        .clone()
        .ok_or(SpecError::BlindKey)?;
    Ok(json!({
        "expectedCandidate": bind.candidate_id,
        "expectedExecutionId": review_id,
        "expectedStage": "spec-review",
        "expectedInputs": [{
            "kind": "spec-candidate-v1",
            "id": bind.candidate_id,
            "sha256": input_sha,
        }],
        "expectedHeadSha": common_head_sha(snapshot, round.round),
        "rubricDigest": snapshot.rubric_digest,
    }))
}

fn validate_review_wire_and_store(
    txn: &mut WriteTxn<'_>,
    card: &Card,
    snapshot: &SpecSnapshot,
    round: &SpecRound,
    bind: &SpecBind,
    execution: &Execution,
    wire: &Value,
) -> Result<(String, Option<ScoreResult>), SpecError> {
    if !validate_score_result(wire).is_empty() {
        return Err(SpecError::Validation(
            "invalid score-result wire".to_string(),
        ));
    }
    let catalog = catalog();
    let (rubric, _, _, _) = spec_rubric(&catalog)?;
    let expectation = expectation_for(snapshot, round, bind)?;
    let kernel_wire = json_to_value(wire);
    let kernel_expectation = json_to_value(&expectation);
    let parsed = parse_score_result(
        &rubric,
        &snapshot.rubric_digest,
        &kernel_wire,
        &kernel_expectation,
    )
    .map_err(|_| SpecError::Validation("invalid score-result semantics".to_string()))?;
    if parsed.execution_id != bind.review_id.clone().unwrap_or_default()
        || parsed.candidate != bind.candidate_id
        || parsed.stage != patrol_kernel::ReviewStage::SpecReview
    {
        return Err(SpecError::Validation(
            "score-result binding mismatch".to_string(),
        ));
    }
    if txn.receipt_by_execution(&execution.id)?.is_some() {
        return Err(SpecError::Conflict("already_scored".to_string()));
    }
    let status = parsed.status.as_str().to_string();
    let canonical_wire = serde_json::to_string(wire).map_err(|_| SpecError::BlindKey)?;
    let receipt_payload = json!({
        "schema": "patrol.spec.receipt.v1",
        "execution_id": execution.id,
        "review_id": bind.review_id,
        "candidate_id": bind.candidate_id,
        "candidate_artifact_id": bind.candidate_artifact_id,
        "candidate_artifact_digest": bind.candidate_artifact_digest,
        "snapshot_digest": bind.snapshot_digest,
        "round_digest": bind.round_digest,
        "rubric_digest": snapshot.rubric_digest,
        "status": status,
        "wire_score": wire,
    })
    .to_string();
    let receipt_audit = new_audit_record("spec.receipt", "receipt", None)?;
    txn.create_receipt(
        &receipt_audit,
        NewReceipt {
            id: new_id("rcpt")?,
            execution_id: execution.id.clone(),
            card_id: card.id.clone(),
            status: status.clone(),
            payload: receipt_payload,
        },
    )?;
    if parsed.status == ScoreStatus::Scored {
        for (category, entry) in &parsed.categories {
            let score_audit = new_audit_record("spec.score", "score", None)?;
            txn.create_score(
                &score_audit,
                NewScore {
                    id: new_id("score")?,
                    execution_id: execution.id.clone(),
                    card_id: card.id.clone(),
                    category: category.clone(),
                    score: entry.score,
                    evidence: entry.evidence.clone(),
                    payload: canonical_wire.clone(),
                },
            )?;
        }
        Ok((status, Some(parsed)))
    } else {
        insert_problem(txn, &card.id, Some(&execution.id), ProblemKind::Ineligible)?;
        Ok((status, Some(parsed)))
    }
}

fn store_producer_receipt(
    txn: &mut WriteTxn<'_>,
    card: &Card,
    snapshot: &SpecSnapshot,
    round: &SpecRound,
    bind: &SpecBind,
    execution: &Execution,
    outcome: &str,
    artifact: Option<&ArtifactMeta>,
) -> Result<(), SpecError> {
    let canonical = json!({
        "schema": "patrol.spec.producer-receipt.v1",
        "execution_id": execution.id,
        "candidate_id": bind.candidate_id,
        "snapshot_digest": bind.snapshot_digest,
        "round_digest": bind.round_digest,
        "rubric_digest": snapshot.rubric_digest,
        "generation": snapshot.generation,
        "round": round.round,
        "attempt": round.attempt,
        "slot_binding": bind.slot,
        "outcome": outcome,
        "candidate_artifact_id": artifact.map(|a| a.id.clone()),
        "candidate_artifact_digest": artifact.map(|a| a.digest.clone()),
    })
    .to_string();
    let receipt_audit = new_audit_record("spec.receipt", "receipt", None)?;
    txn.create_receipt(
        &receipt_audit,
        NewReceipt {
            id: new_id("rcpt")?,
            execution_id: execution.id.clone(),
            card_id: card.id.clone(),
            status: outcome.to_string(),
            payload: canonical,
        },
    )?;
    Ok(())
}

pub fn spec_plan_for_execution<R: SpecRead>(
    read: &R,
    card_id: &str,
    execution_id: &str,
    key: &BlindKey,
) -> Result<String, SpecError> {
    let card = read.card_by_id_spec(card_id)?.ok_or(SpecError::NotFound)?;
    let ctx = load_context(read, &card, key)?;
    let executions = read.executions_spec(card_id)?;
    let execution = executions
        .iter()
        .find(|e| e.id == execution_id)
        .ok_or(SpecError::NotFound)?;
    let snapshot = ctx.snapshot().ok_or(SpecError::BlindKey)?;
    let round = ctx.round().ok_or(SpecError::BlindKey)?;
    let bind = ctx
        .bind_for_execution(execution_id)
        .ok_or(SpecError::BlindKey)?;
    let outcome = if execution.stage == Stage::Spec {
        snapshot
            .fixture
            .outcome
            .get(&bind.slot)
            .cloned()
            .unwrap_or_else(|| "succeeded".to_string())
    } else {
        snapshot
            .fixture
            .review_outcome
            .get(&bind.slot)
            .cloned()
            .unwrap_or_else(|| "scored".to_string())
    };
    let bind_digest = ctx
        .binds
        .iter()
        .find(|(_, b)| b.execution_id == execution_id)
        .map(|(a, _)| a.meta.digest.clone())
        .unwrap_or_default();
    build_spec_plan(
        &execution.id,
        &execution.dispatch_key,
        &bind_digest,
        execution.stage.as_str(),
        &outcome,
        round.generation,
        round.round,
        round.attempt,
    )
}

fn mark_outbox_done(
    txn: &mut WriteTxn<'_>,
    dispatch_key: &str,
    claim_id: Option<&str>,
    result: &str,
) -> Result<(), SpecError> {
    let Some(outbox) = txn.outbox_by_dispatch_spec(dispatch_key)? else {
        return Ok(());
    };
    if outbox.effect_type == EFFECT_STRICT_V2 {
        if outbox.status == OutboxStatus::Done {
            return Ok(());
        }
        return Err(SpecError::Conflict("strict_effect_required".to_string()));
    }
    if outbox.status == OutboxStatus::Done {
        return Ok(());
    }
    if outbox.status != OutboxStatus::Claimed {
        return Err(SpecError::Conflict("outbox_not_claimed".to_string()));
    }
    if let Some(expected) = claim_id {
        if outbox.claim_id.as_deref() != Some(expected) {
            return Err(SpecError::Conflict("stale_claim".to_string()));
        }
    }
    let audit = new_audit_record("engine.outbox.done", "outbox", Some(&outbox.id))?;
    txn.settle_outbox(&audit, dispatch_key, claim_id, result)?;
    Ok(())
}

fn settle_update_execution(
    txn: &mut WriteTxn<'_>,
    execution: &Execution,
    audit: &patrol_store::AuditRecord,
    update: ExecutionUpdate,
) -> Result<(), SpecError> {
    let strict = txn
        .outbox_by_dispatch_spec(&execution.dispatch_key)?
        .is_some_and(|o| o.effect_type == EFFECT_STRICT_V2);
    if strict {
        txn.settle_strict_execution_state(
            audit,
            &execution.dispatch_key,
            update.expected_state,
            update.state,
            update.result_status.as_deref(),
        )?;
    } else {
        txn.update_execution(audit, update)?;
    }
    Ok(())
}

pub fn settle_spec_execution(
    txn: &mut WriteTxn<'_>,
    card_id: &str,
    execution_id: &str,
    witness_result: &str,
    claim_id: Option<&str>,
    now: i64,
    key: &BlindKey,
) -> Result<Option<CardEvent>, SpecError> {
    let card = txn.card_by_id_spec(card_id)?.ok_or(SpecError::NotFound)?;
    let ctx = load_context(txn, &card, key)?;
    let snapshot = ctx.snapshot().ok_or(SpecError::BlindKey)?;
    let round = ctx.round().ok_or(SpecError::BlindKey)?;
    let executions = txn.executions_spec(card_id)?;
    let execution = executions
        .iter()
        .find(|e| e.id == execution_id)
        .ok_or(SpecError::NotFound)?;
    let bind = ctx
        .bind_for_execution(execution_id)
        .ok_or(SpecError::BlindKey)?;
    let plan: Value = serde_json::from_str(witness_result).map_err(|_| SpecError::BlindKey)?;
    if plan.get("schema").and_then(Value::as_str) != Some("patrol.spec.plan.v1")
        || plan.get("dispatch_key").and_then(Value::as_str) != Some(execution.dispatch_key.as_str())
        || plan.get("execution_id").and_then(Value::as_str) != Some(execution.id.as_str())
        || plan.get("outcome").and_then(Value::as_str).is_none()
    {
        return Err(SpecError::BlindKey);
    }
    let outcome = plan
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or("contract")
        .to_string();
    // Idempotent replay: a completed execution with a receipt is not settled twice.
    if execution.state.is_terminal() || txn.receipt_by_execution(execution_id)?.is_some() {
        mark_outbox_done(txn, &execution.dispatch_key, None, witness_result).ok();
        return Ok(None);
    }
    if execution.stage == Stage::Spec {
        let expected_outcome = snapshot
            .fixture
            .outcome
            .get(&bind.slot)
            .cloned()
            .unwrap_or_else(|| "succeeded".to_string());
        if outcome != expected_outcome {
            return Err(SpecError::BlindKey);
        }
        let code = outcome_code(&outcome);
        let mut artifact_meta: Option<ArtifactMeta> = None;
        if code == "succeeded" {
            let content = candidate_artifact_content(snapshot, &bind.candidate_id);
            let digest = sha256_hex(&content);
            let art_audit = new_audit_record("spec.candidate", "artifact", None)?;
            let meta = txn.insert_artifact(
                &art_audit,
                NewArtifact {
                    id: new_id("art")?,
                    execution_id: Some(execution.id.clone()),
                    card_id: card.id.clone(),
                    kind: KIND_CANDIDATE.to_string(),
                    digest,
                    content,
                    metadata: "{}".to_string(),
                },
            )?;
            artifact_meta = Some(meta);
        }
        store_producer_receipt(
            txn,
            &card,
            snapshot,
            round,
            bind,
            execution,
            code,
            artifact_meta.as_ref(),
        )?;
        let exec_audit =
            new_audit_record("engine.execution.settle", "execution", Some(&execution.id))?;
        let next_state = if code == "succeeded" {
            ExecState::Accepted
        } else {
            ExecState::Failed
        };
        settle_update_execution(
            txn,
            execution,
            &exec_audit,
            ExecutionUpdate {
                id: execution.id.clone(),
                expected_state: execution.state,
                state: next_state,
                result_status: Some(code.to_string()),
                candidate_sha: None,
            },
        )?;
        if code != "succeeded" {
            let kind = problem_kind_for(&outcome);
            insert_problem(txn, &card.id, Some(&execution.id), kind)?;
            if code == "quota" {
                let prior = bound_executions(&ctx, &executions)
                    .into_iter()
                    .filter(|(e, b)| {
                        e.stage == Stage::Spec
                            && b.slot == bind.slot
                            && e.result_status.as_deref() == Some("quota")
                    })
                    .count() as i64
                    + 1;
                if prior < MAX_QUOTA_FAILURES {
                    let until = now
                        .checked_add(snapshot.fixture.quota_window_ms())
                        .ok_or(SpecError::BlindKey)?;
                    ensure_quota_hold(
                        txn,
                        &card.id,
                        Stage::Spec,
                        round.attempt,
                        &bind.slot,
                        harness_for_slot(&bind.slot),
                        execution.infra_retry + 1,
                        until,
                        now,
                    )?;
                }
            }
        }
        mark_outbox_done(txn, &execution.dispatch_key, claim_id, witness_result)?;
        return advance_spec_txn(txn, card_id, now, key);
    }
    // spec-review settlement
    let expected_outcome = snapshot
        .fixture
        .review_outcome
        .get(&bind.slot)
        .cloned()
        .unwrap_or_else(|| "scored".to_string());
    if outcome != expected_outcome {
        return Err(SpecError::BlindKey);
    }
    if matches!(outcome.as_str(), "scored" | "blocked") {
        let score = fixture_score(snapshot, &bind.slot)?;
        let wire = wire_for_fixture(snapshot, round, bind, score, outcome == "blocked")?;
        let (status, _parsed) =
            validate_review_wire_and_store(txn, &card, snapshot, round, bind, execution, &wire)?;
        let exec_audit =
            new_audit_record("engine.execution.settle", "execution", Some(&execution.id))?;
        settle_update_execution(
            txn,
            execution,
            &exec_audit,
            ExecutionUpdate {
                id: execution.id.clone(),
                expected_state: execution.state,
                state: ExecState::Accepted,
                result_status: Some(status),
                candidate_sha: None,
            },
        )?;
        mark_outbox_done(txn, &execution.dispatch_key, claim_id, witness_result)?;
        return advance_spec_txn(txn, card_id, now, key);
    }
    let code = outcome_code(&outcome);
    let failed_bind = bind.clone();
    let receipt_payload = json!({
        "schema": "patrol.spec.receipt.v1",
        "execution_id": execution.id,
        "review_id": failed_bind.review_id,
        "candidate_id": failed_bind.candidate_id,
        "snapshot_digest": failed_bind.snapshot_digest,
        "round_digest": failed_bind.round_digest,
        "status": code,
    })
    .to_string();
    let receipt_audit = new_audit_record("spec.receipt", "receipt", None)?;
    txn.create_receipt(
        &receipt_audit,
        NewReceipt {
            id: new_id("rcpt")?,
            execution_id: execution.id.clone(),
            card_id: card.id.clone(),
            status: code.to_string(),
            payload: receipt_payload,
        },
    )?;
    let exec_audit = new_audit_record("engine.execution.settle", "execution", Some(&execution.id))?;
    settle_update_execution(
        txn,
        execution,
        &exec_audit,
        ExecutionUpdate {
            id: execution.id.clone(),
            expected_state: execution.state,
            state: ExecState::Failed,
            result_status: Some(code.to_string()),
            candidate_sha: None,
        },
    )?;
    let kind = problem_kind_for(&outcome);
    insert_problem(txn, &card.id, Some(&execution.id), kind)?;
    if code == "quota" {
        let before = bound_executions(&ctx, &executions)
            .into_iter()
            .filter(|(e, b)| {
                e.stage == Stage::SpecReview
                    && b.slot == bind.slot
                    && e.result_status.as_deref() == Some("quota")
            })
            .count() as i64;
        if before + 1 < MAX_QUOTA_FAILURES {
            let until = now
                .checked_add(snapshot.fixture.quota_window_ms())
                .ok_or(SpecError::BlindKey)?;
            ensure_quota_hold(
                txn,
                &card.id,
                Stage::SpecReview,
                round.attempt,
                &bind.slot,
                HARNESS_REVIEW,
                execution.infra_retry + 1,
                until,
                now,
            )?;
        }
    }
    mark_outbox_done(txn, &execution.dispatch_key, claim_id, witness_result)?;
    advance_spec_txn(txn, card_id, now, key)
}

fn fixture_score(snapshot: &SpecSnapshot, slot: &str) -> Result<i64, SpecError> {
    snapshot
        .fixture
        .scores
        .get(slot)
        .copied()
        .ok_or(SpecError::BlindKey)
}

fn card_update_spec(
    txn: &mut WriteTxn<'_>,
    card: &Card,
    state: CardState,
    stage: Stage,
    attempt: Option<i64>,
    action: &str,
) -> Result<Card, SpecError> {
    use patrol_store::{CardEventKind, CardEventVisibility};
    let audit = new_audit_record(action, "card", Some(&card.id))?;
    let updated = txn.update_card(
        &audit,
        CardUpdate {
            id: card.id.clone(),
            expected_version: card.version,
            title: card.title.clone(),
            state,
            stage: Some(stage),
            attempt,
            workflow: card.workflow.clone(),
            payload: card.payload.clone(),
        },
    )?;
    let classified = match action {
        // Internal blind mutations that only bump cards.version without changing the public
        // projection never create an event/seq (clients never infer from version gaps).
        "spec.score" | "admin.quota" => None,
        "spec.barrier" => Some((CardEventVisibility::BlindPublic, CardEventKind::Barrier)),
        "spec.decision" => Some((CardEventVisibility::Public, CardEventKind::Reveal)),
        "spec.decision.rework" => Some((CardEventVisibility::BlindPublic, CardEventKind::Reveal)),
        "card.unblock" => Some((
            CardEventVisibility::BlindPublic,
            CardEventKind::StateTransition,
        )),
        "card.stop" => Some((CardEventVisibility::Public, CardEventKind::StateTransition)),
        // Approval finalizes the collective selection action (public action event).
        "card.approve" => Some((CardEventVisibility::Public, CardEventKind::Collective)),
        _ => Some((CardEventVisibility::Public, CardEventKind::StateTransition)),
    };
    if let Some((visibility, kind)) = classified {
        txn.append_public_card_event(&updated.id, visibility, kind)?;
    }
    Ok(updated)
}

fn record_reveal(txn: &mut WriteTxn<'_>, card_id: &str) -> Result<(), SpecError> {
    let mut reveal = AuditRecord::new(new_id("aud")?, "blind.reveal", "card", "ok");
    reveal.target_id = Some(card_id.to_string());
    txn.record_audit_only(&reveal)?;
    Ok(())
}

fn parse_decision_insert(
    txn: &mut WriteTxn<'_>,
    card_id: &str,
    decision: &SpecDecision,
) -> Result<ArtifactMeta, SpecError> {
    insert_artifact_txn(txn, card_id, None, KIND_DECISION, decision, "spec.decision")
}

fn review_resolution_status(
    _txn: &WriteTxn<'_>,
    execution: &Execution,
) -> Result<String, SpecError> {
    Ok(execution
        .result_status
        .clone()
        .unwrap_or_else(|| "failed".to_string()))
}

pub fn advance_spec_txn(
    txn: &mut WriteTxn<'_>,
    card_id: &str,
    now: i64,
    key: &BlindKey,
) -> Result<Option<CardEvent>, SpecError> {
    // Release expired quota holds first (clock is injected; a released hold never resurrects).
    let holds = txn.holds_spec(card_id)?;
    for hold in holds {
        if hold.released_at.is_none() && hold.until <= now {
            let audit = new_audit_record("quota.expire", "quota_hold", None)?;
            txn.release_quota_hold(&audit, &hold.id)?;
        }
    }
    let mut card = txn.card_by_id_spec(card_id)?.ok_or(SpecError::NotFound)?;
    if !is_spec_card(&card)
        || card.state != CardState::Running
        || !matches!(card.stage, Some(Stage::Spec) | Some(Stage::SpecReview))
    {
        return Ok(None);
    }
    let ctx = load_context(txn, &card, key)?;
    if ctx.decision.is_some() {
        return Ok(None);
    }
    let snapshot = ctx.snapshot().ok_or(SpecError::BlindKey)?.clone();
    let round = ctx.round().ok_or(SpecError::BlindKey)?.clone();
    let executions = txn.executions_spec(card_id)?;
    let items = bound_executions(&ctx, &executions);
    if card.stage == Some(Stage::Spec) {
        let mut wants = false;
        let mut pending = false;
        let mut succeeded_slots = Vec::new();
        for slot in ["A", "B", "C"] {
            match latest_execution(&items, "spec", slot) {
                None => {
                    create_retry_producer(txn, &card, &ctx, slot, 0, key)?;
                    wants = true;
                }
                Some((exec, bind)) => {
                    if !exec.state.is_terminal() {
                        pending = true;
                        continue;
                    }
                    if exec.state == ExecState::Accepted
                        && exec.result_status.as_deref() == Some("succeeded")
                    {
                        succeeded_slots.push(slot.to_string());
                        continue;
                    }
                    if exec.state == ExecState::Cancelled {
                        continue;
                    }
                    let result = exec.result_status.as_deref().unwrap_or("contract");
                    let next_retry = exec.infra_retry + 1;
                    let closure = txn.closures_spec(card_id)?.into_iter().find(|c| {
                        c.stage == Stage::Spec
                            && c.attempt == round.attempt
                            && c.slot == slot
                            && c.infra_retry == next_retry
                    });
                    if closure.is_some() {
                        continue;
                    }
                    let hold = txn.holds_spec(card_id)?.into_iter().find(|h| {
                        h.stage == Stage::Spec
                            && h.attempt == round.attempt
                            && h.slot == slot
                            && h.infra_retry == next_retry
                            && h.released_at.is_none()
                    });
                    if hold.is_some() {
                        pending = true;
                        continue;
                    }
                    if result == "quota" {
                        let quota_count = items
                            .iter()
                            .filter(|(e, b)| {
                                e.stage == Stage::Spec
                                    && b.slot == slot
                                    && e.result_status.as_deref() == Some("quota")
                            })
                            .count() as i64;
                        if quota_count >= MAX_QUOTA_FAILURES {
                            continue;
                        }
                        let until = now
                            .checked_add(snapshot.fixture.quota_window_ms())
                            .ok_or(SpecError::BlindKey)?;
                        ensure_quota_hold(
                            txn,
                            card_id,
                            Stage::Spec,
                            round.attempt,
                            slot,
                            harness_for_slot(slot),
                            next_retry,
                            until,
                            now,
                        )?;
                        pending = true;
                    } else if result == "infra" {
                        let infra_count = items
                            .iter()
                            .filter(|(e, b)| {
                                e.stage == Stage::Spec
                                    && b.slot == slot
                                    && e.state == ExecState::Failed
                                    && e.result_status.as_deref() != Some("quota")
                            })
                            .count() as i64;
                        if infra_count <= MAX_INFRA_RETRIES {
                            create_retry_producer(txn, &card, &ctx, slot, next_retry, key)?;
                            wants = true;
                        }
                    }
                    let _ = bind;
                }
            }
        }
        if wants || pending {
            return Ok(None);
        }
        if !succeeded_slots.is_empty() {
            card = card_update_spec(
                txn,
                &card,
                CardState::Running,
                Stage::SpecReview,
                Some(round.attempt),
                "spec.barrier",
            )?;
            let artifacts = txn.artifacts_spec(card_id)?;
            for slot in succeeded_slots {
                let Some((producer_exec, _)) = latest_execution(&items, "spec", &slot) else {
                    return Err(SpecError::BlindKey);
                };
                let candidate_art = artifacts
                    .iter()
                    .find(|a| {
                        a.kind == KIND_CANDIDATE
                            && a.execution_id.as_deref() == Some(producer_exec.id.as_str())
                    })
                    .ok_or(SpecError::BlindKey)?;
                let artifact = txn
                    .artifact_spec(&candidate_art.id)?
                    .ok_or(SpecError::BlindKey)?;
                let parsed: CandidateArtifact = parse_json_bytes(&artifact.content)?;
                let content_sha = sha256_hex(parsed.content.as_bytes());
                let candidate_id = round
                    .candidates
                    .get(&slot)
                    .ok_or(SpecError::BlindKey)?
                    .clone();
                create_review_execution_keyed(
                    txn,
                    &card,
                    &ctx,
                    &slot,
                    &candidate_id,
                    &candidate_art.id,
                    &candidate_art.digest,
                    &content_sha,
                    0,
                    HARNESS_REVIEW,
                    key,
                )?;
            }
            return Ok(Some(spec_event(card.id.clone(), card.version)));
        }
        // No producer succeeded: terminal no-winner + single reveal audit.
        let decision = SpecDecision {
            schema: SCHEMA_DECISION.to_string(),
            card_id: card.id.clone(),
            generation: snapshot.generation,
            round: round.round,
            attempt: round.attempt,
            decision: "no_winner".to_string(),
            winner: None,
            selection_id: None,
            selection_digest: None,
            selection_revision: None,
            reviews: vec![],
            feedback: vec!["producer stage produced no eligible candidate".to_string()],
            reason: "producer_no_winner".to_string(),
            revealed: true,
        };
        parse_decision_insert(txn, card_id, &decision)?;
        record_reveal(txn, card_id)?;
        insert_problem(txn, card_id, None, ProblemKind::Ineligible)?;
        let updated = card_update_spec(
            txn,
            &card,
            CardState::Blocked,
            Stage::Spec,
            Some(round.attempt),
            "spec.decision",
        )?;
        return Ok(Some(spec_event(updated.id, updated.version)));
    }
    // spec-review scheduler and final selection
    let mut review_pending = false;
    let mut review_wants = false;
    let mut resolved_slots: BTreeMap<String, (Execution, SpecBind, String)> = BTreeMap::new();
    let artifacts = txn.artifacts_spec(card_id)?;
    for slot in ["A", "B", "C"] {
        // Only candidates with a succeeded producer in this round require review.
        let Some((producer_exec, _)) = latest_execution(&items, "spec", slot) else {
            continue;
        };
        if producer_exec.state != ExecState::Accepted
            || producer_exec.result_status.as_deref() != Some("succeeded")
        {
            continue;
        }
        match latest_execution(&items, "spec-review", slot) {
            None => {
                let candidate_art = artifacts
                    .iter()
                    .find(|a| {
                        a.kind == KIND_CANDIDATE
                            && a.execution_id.as_deref() == Some(producer_exec.id.as_str())
                    })
                    .ok_or(SpecError::BlindKey)?;
                let artifact = txn
                    .artifact_spec(&candidate_art.id)?
                    .ok_or(SpecError::BlindKey)?;
                let parsed: CandidateArtifact = parse_json_bytes(&artifact.content)?;
                let content_sha = sha256_hex(parsed.content.as_bytes());
                let candidate_id = round
                    .candidates
                    .get(slot)
                    .ok_or(SpecError::BlindKey)?
                    .clone();
                create_review_execution_keyed(
                    txn,
                    &card,
                    &ctx,
                    slot,
                    &candidate_id,
                    &candidate_art.id,
                    &candidate_art.digest,
                    &content_sha,
                    0,
                    HARNESS_REVIEW,
                    key,
                )?;
                review_wants = true;
            }
            Some((review_exec, review_bind)) => {
                if !review_exec.state.is_terminal() {
                    review_pending = true;
                    continue;
                }
                if review_exec.state == ExecState::Accepted {
                    let status = review_resolution_status(txn, review_exec)?;
                    resolved_slots.insert(
                        slot.to_string(),
                        (review_exec.clone(), review_bind.clone(), status),
                    );
                    continue;
                }
                if review_exec.state == ExecState::Cancelled {
                    continue;
                }
                let result = review_exec.result_status.as_deref().unwrap_or("contract");
                let next_retry = review_exec.infra_retry + 1;
                let closure = txn.closures_spec(card_id)?.into_iter().find(|c| {
                    c.stage == Stage::SpecReview
                        && c.attempt == round.attempt
                        && c.slot == slot
                        && c.infra_retry == next_retry
                });
                if closure.is_some() {
                    resolved_slots.insert(
                        slot.to_string(),
                        (
                            review_exec.clone(),
                            review_bind.clone(),
                            "failed".to_string(),
                        ),
                    );
                    continue;
                }
                let hold = txn.holds_spec(card_id)?.into_iter().find(|h| {
                    h.stage == Stage::SpecReview
                        && h.attempt == round.attempt
                        && h.slot == slot
                        && h.infra_retry == next_retry
                        && h.released_at.is_none()
                });
                if hold.is_some() {
                    review_pending = true;
                    continue;
                }
                if result == "quota" {
                    let count = items
                        .iter()
                        .filter(|(e, b)| {
                            e.stage == Stage::SpecReview
                                && b.slot == slot
                                && e.result_status.as_deref() == Some("quota")
                        })
                        .count() as i64;
                    if count >= MAX_QUOTA_FAILURES {
                        resolved_slots.insert(
                            slot.to_string(),
                            (
                                review_exec.clone(),
                                review_bind.clone(),
                                "failed".to_string(),
                            ),
                        );
                        continue;
                    }
                    let until = now
                        .checked_add(snapshot.fixture.quota_window_ms())
                        .ok_or(SpecError::BlindKey)?;
                    ensure_quota_hold(
                        txn,
                        card_id,
                        Stage::SpecReview,
                        round.attempt,
                        slot,
                        HARNESS_REVIEW,
                        next_retry,
                        until,
                        now,
                    )?;
                    review_pending = true;
                } else if result == "infra" {
                    let infra_count = items
                        .iter()
                        .filter(|(e, b)| {
                            e.stage == Stage::SpecReview
                                && b.slot == slot
                                && e.state == ExecState::Failed
                                && e.result_status.as_deref() != Some("quota")
                        })
                        .count() as i64;
                    if infra_count <= MAX_INFRA_RETRIES {
                        create_review_execution_keyed(
                            txn,
                            &card,
                            &ctx,
                            slot,
                            &review_bind.candidate_id,
                            review_bind.candidate_artifact_id.as_deref().unwrap_or(""),
                            review_bind
                                .candidate_artifact_digest
                                .as_deref()
                                .unwrap_or(""),
                            review_bind
                                .candidate_content_sha256
                                .as_deref()
                                .unwrap_or(""),
                            next_retry,
                            HARNESS_REVIEW,
                            key,
                        )?;
                        review_wants = true;
                    } else {
                        resolved_slots.insert(
                            slot.to_string(),
                            (
                                review_exec.clone(),
                                review_bind.clone(),
                                "failed".to_string(),
                            ),
                        );
                    }
                } else {
                    resolved_slots.insert(
                        slot.to_string(),
                        (
                            review_exec.clone(),
                            review_bind.clone(),
                            "failed".to_string(),
                        ),
                    );
                }
            }
        }
    }
    if review_pending || review_wants {
        return Ok(None);
    }
    // All required candidate reviews resolved: deterministic kernel selection.
    let catalog = catalog();
    let (rubric, _, _, _) = spec_rubric(&catalog)?;
    let mut evidence = Vec::new();
    let mut review_decisions = Vec::new();
    for slot in ["A", "B", "C"] {
        if !resolved_slots.contains_key(slot) {
            continue;
        }
        let Some((producer_exec, _)) = latest_execution(&items, "spec", slot) else {
            continue;
        };
        let candidate_art = artifacts
            .iter()
            .find(|a| {
                a.kind == KIND_CANDIDATE
                    && a.execution_id.as_deref() == Some(producer_exec.id.as_str())
            })
            .ok_or(SpecError::BlindKey)?;
        let artifact = txn
            .artifact_spec(&candidate_art.id)?
            .ok_or(SpecError::BlindKey)?;
        let parsed: CandidateArtifact = parse_json_bytes(&artifact.content)?;
        let gate_results = run_gates(
            &rubric,
            &ArtifactFacts {
                text: &parsed.content,
                contract_valid: Some(true),
                ..ArtifactFacts::default()
            },
        )
        .map_err(|_| SpecError::BlindKey)?;
        let (review_exec, review_bind, status) = resolved_slots
            .get(slot)
            .cloned()
            .ok_or(SpecError::BlindKey)?;
        let review_id = review_bind.review_id.clone().ok_or(SpecError::BlindKey)?;
        let mut score: Option<ScoreResult> = None;
        let mut review_failed: Option<String> = None;
        if review_exec.state == ExecState::Accepted {
            let receipt = txn
                .receipt_by_execution(&review_exec.id)?
                .ok_or(SpecError::BlindKey)?;
            let payload: Value =
                serde_json::from_str(&receipt.payload).map_err(|_| SpecError::BlindKey)?;
            let wire = payload.get("wire_score").ok_or(SpecError::BlindKey)?;
            let expectation = expectation_for(&snapshot, &round, &review_bind)?;
            let kernel_wire = json_to_value(wire);
            let kernel_expectation = json_to_value(&expectation);
            let mut parsed_score = parse_score_result(
                &rubric,
                &snapshot.rubric_digest,
                &kernel_wire,
                &kernel_expectation,
            )
            .map_err(|_| SpecError::BlindKey)?;
            parsed_score.candidate = slot.to_string();
            score = Some(parsed_score);
        } else {
            review_failed = Some("review failed".to_string());
        }
        let _ = status;
        review_decisions.push(DecisionReview {
            candidate_id: review_bind.candidate_id.clone(),
            review_id,
            review_execution_id: review_exec.id.clone(),
            status: if review_exec.state == ExecState::Accepted {
                review_resolution_status(txn, &review_exec)?
            } else {
                "failed".to_string()
            },
        });
        evidence.push(CandidateEvidence {
            slot: slot.to_string(),
            digest: candidate_art.digest.clone(),
            gates: gate_results,
            score,
            review_failed,
            tokens: patrol_kernel::Number::Integer(0),
            latency_seconds: patrol_kernel::Number::Integer(0),
            size: patrol_kernel::Number::Integer(0),
        });
    }
    let decision = select(&rubric, &evidence).map_err(|_| SpecError::BlindKey)?;
    let sanitized_feedback: Vec<String> = decision
        .feedback
        .iter()
        .map(|(_, messages)| {
            if messages.is_empty() {
                "eligible".to_string()
            } else {
                "review below bar".to_string()
            }
        })
        .collect();
    if let Some(winner_slot) = decision.winner.clone() {
        let (producer_exec, producer_bind) =
            latest_execution(&items, "spec", &winner_slot).ok_or(SpecError::BlindKey)?;
        let candidate_art = artifacts
            .iter()
            .find(|a| {
                a.kind == KIND_CANDIDATE
                    && a.execution_id.as_deref() == Some(producer_exec.id.as_str())
            })
            .ok_or(SpecError::BlindKey)?;
        let selection_id = new_id("sel")?;
        let revision = producer_exec.dispatch_key.clone();
        let revision_sha256 = sha256_hex(revision.as_bytes());
        let sel_audit = new_audit_record("spec.selection", "selection", Some(&selection_id))?;
        txn.create_selection(
            &sel_audit,
            NewSelection {
                id: selection_id.clone(),
                card_id: card.id.clone(),
                initiator_id: snapshot.initiator_id.clone(),
                revision: revision.clone(),
                revision_sha256,
                digest: candidate_art.digest.clone(),
            },
        )?;
        let decision_artifact = SpecDecision {
            schema: SCHEMA_DECISION.to_string(),
            card_id: card.id.clone(),
            generation: snapshot.generation,
            round: round.round,
            attempt: round.attempt,
            decision: "winner".to_string(),
            winner: Some(DecisionWinner {
                slot: winner_slot,
                candidate_id: producer_bind.candidate_id.clone(),
                execution_id: producer_exec.id.clone(),
                dispatch_key: revision.clone(),
                artifact_id: candidate_art.id.clone(),
                artifact_digest: candidate_art.digest.clone(),
            }),
            selection_id: Some(selection_id.clone()),
            selection_digest: Some(candidate_art.digest.clone()),
            selection_revision: Some(revision),
            reviews: review_decisions,
            feedback: sanitized_feedback,
            reason: "winner".to_string(),
            revealed: true,
        };
        parse_decision_insert(txn, card_id, &decision_artifact)?;
        record_reveal(txn, card_id)?;
        let updated = card_update_spec(
            txn,
            &card,
            CardState::AwaitingApproval,
            Stage::SpecReview,
            Some(round.attempt),
            "spec.decision",
        )?;
        return Ok(Some(spec_event(updated.id, updated.version)));
    }
    let decision_artifact = SpecDecision {
        schema: SCHEMA_DECISION.to_string(),
        card_id: card.id.clone(),
        generation: snapshot.generation,
        round: round.round,
        attempt: round.attempt,
        decision: "no_winner".to_string(),
        winner: None,
        selection_id: None,
        selection_digest: None,
        selection_revision: None,
        reviews: review_decisions,
        feedback: sanitized_feedback,
        reason: "no_candidate_reached_bar".to_string(),
        revealed: true,
    };
    parse_decision_insert(txn, card_id, &decision_artifact)?;
    record_reveal(txn, card_id)?;
    if round.round < MAX_REVIEW_ATTEMPTS {
        let max_attempt = txn
            .executions_spec(card_id)?
            .iter()
            .map(|e| e.attempt)
            .max()
            .unwrap_or(round.attempt);
        let next_attempt = max_attempt.checked_add(1).ok_or(SpecError::BlindKey)?;
        let snapshot_meta = ctx.snapshot.as_ref().unwrap().0.meta.clone();
        let updated = card_update_spec(
            txn,
            &card,
            CardState::Running,
            Stage::Spec,
            Some(next_attempt),
            "spec.decision.rework",
        )?;
        round_for(
            txn,
            &updated,
            &snapshot,
            &snapshot_meta,
            &snapshot.fixture,
            round.round + 1,
            next_attempt,
            now,
            key,
        )?;
        return Ok(Some(spec_event(updated.id, updated.version)));
    }
    insert_problem(txn, card_id, None, ProblemKind::Ineligible)?;
    let updated = card_update_spec(
        txn,
        &card,
        CardState::Blocked,
        Stage::SpecReview,
        Some(round.attempt),
        "spec.decision",
    )?;
    Ok(Some(spec_event(updated.id, updated.version)))
}

pub fn stop_spec_txn(
    txn: &mut WriteTxn<'_>,
    card: &Card,
    now: i64,
    key: &BlindKey,
) -> Result<Card, SpecError> {
    let cursor = cursor_of(card);
    let stopped = match apply_intent(
        &CardIntent::Command(Command {
            kind: CommandKind::Stop,
            arg: None,
        }),
        &cursor,
    ) {
        patrol_kernel::CardIntentResult::Ok { to, .. } => to,
        patrol_kernel::CardIntentResult::Err { .. } => {
            return Err(SpecError::Conflict("invalid_transition".to_string()));
        }
    };
    let ctx = load_context(txn, card, key)?;
    let executions = txn.executions_spec(&card.id)?;
    for execution in executions {
        if execution.state.is_terminal() || execution.state == ExecState::Uncertain {
            continue;
        }
        if let Some(outbox) = txn.outbox_by_dispatch_spec(&execution.dispatch_key)? {
            if outbox.effect_type == EFFECT_STRICT_V2 {
                let audit = new_audit_record("effect.stop", "outbox", Some(&outbox.id))?;
                if outbox.status == OutboxStatus::Uncertain {
                    continue;
                }
                if matches!(outbox.status, OutboxStatus::Pending | OutboxStatus::Claimed) {
                    let state = txn.strict_recovery_state(&execution.dispatch_key)?;
                    match state {
                        patrol_store::effect::StrictRecoveryState::NeverOpenedAbsent => {
                            txn.cancel_strict_before_publish(&audit, &execution.dispatch_key)?;
                        }
                        patrol_store::effect::StrictRecoveryState::WindowLedgerValid
                            if outbox.status == OutboxStatus::Claimed =>
                        {
                            let claim = outbox.claim_id.as_deref().ok_or_else(|| {
                                SpecError::Conflict("invalid_transition".to_string())
                            })?;
                            let confirm = txn.confirm_strict_effect(
                                &audit,
                                &execution.dispatch_key,
                                claim,
                                outbox.attempts,
                            )?;
                            let _ =
                                txn.finalize_strict_late(&execution.dispatch_key, &confirm.result)?;
                        }
                        _ => {
                            txn.mark_strict_uncertain(
                                &audit,
                                &execution.dispatch_key,
                                "effect_possible",
                                outbox.claim_id.as_deref(),
                                Some(outbox.attempts),
                            )
                            .map_err(|_| SpecError::Conflict("invalid_transition".to_string()))?;
                        }
                    }
                    continue;
                }
                if outbox.status == OutboxStatus::Done {
                    if let Some(result) = outbox.result.as_deref() {
                        let _ = txn.finalize_strict_late(&execution.dispatch_key, result);
                    }
                }
                continue;
            }
            let audit =
                new_audit_record("engine.execution.cancel", "execution", Some(&execution.id))?;
            txn.update_execution(
                &audit,
                patrol_store::ExecutionUpdate {
                    id: execution.id.clone(),
                    expected_state: execution.state,
                    state: ExecState::Cancelled,
                    result_status: Some("cancelled".to_string()),
                    candidate_sha: None,
                },
            )?;
            if matches!(outbox.status, OutboxStatus::Pending | OutboxStatus::Claimed) {
                let oa = new_audit_record("engine.outbox.cancel", "outbox", Some(&outbox.id))?;
                let _ = txn.cancel_outbox(&oa, &execution.dispatch_key, "cancelled");
            }
        } else {
            let audit =
                new_audit_record("engine.execution.cancel", "execution", Some(&execution.id))?;
            txn.update_execution(
                &audit,
                patrol_store::ExecutionUpdate {
                    id: execution.id.clone(),
                    expected_state: execution.state,
                    state: ExecState::Cancelled,
                    result_status: Some("cancelled".to_string()),
                    candidate_sha: None,
                },
            )?;
        }
    }
    for hold in txn.holds_spec(&card.id)? {
        if hold.released_at.is_none() {
            let audit = new_audit_record("quota.release", "quota_hold", None)?;
            txn.release_quota_hold(&audit, &hold.id)?;
        }
    }
    if let (Some(snapshot), Some(round)) = (ctx.snapshot(), ctx.round()) {
        if ctx.decision.is_none() {
            let decision = SpecDecision {
                schema: SCHEMA_DECISION.to_string(),
                card_id: card.id.clone(),
                generation: snapshot.generation,
                round: round.round,
                attempt: round.attempt,
                decision: "stopped".to_string(),
                winner: None,
                selection_id: None,
                selection_digest: None,
                selection_revision: None,
                reviews: vec![],
                feedback: vec!["stopped".to_string()],
                reason: "stopped".to_string(),
                revealed: true,
            };
            parse_decision_insert(txn, &card.id, &decision)?;
            record_reveal(txn, &card.id)?;
        }
    }
    let authoritative = txn
        .card_by_id_spec(&card.id)?
        .unwrap_or_else(|| card.clone());
    let updated = card_update_spec(
        txn,
        &authoritative,
        store_state(stopped.state),
        stopped
            .stage
            .map(store_stage)
            .or(card.stage)
            .unwrap_or(Stage::Spec),
        card.attempt,
        "card.stop",
    )?;
    // avoid unused warning for now
    let _ = (now, stopped);
    Ok(updated)
}

/// Unblock a card that was moved to `blocked` only because a strict effect became uncertain,
/// returning it to `running` with CAS/version increment before applying the `.2` settler in the
/// same admin-resolution WriteTxn.
pub fn unblock_spec_txn(txn: &mut WriteTxn<'_>, card: &Card) -> Result<Card, SpecError> {
    if card.state != CardState::Blocked
        || !matches!(card.stage, Some(Stage::Spec) | Some(Stage::SpecReview))
    {
        return Err(SpecError::Conflict("invalid_transition".to_string()));
    }
    card_update_spec(
        txn,
        card,
        CardState::Running,
        card.stage.unwrap_or(Stage::Spec),
        card.attempt,
        "card.unblock",
    )
}

pub fn approve_spec_txn(
    txn: &mut WriteTxn<'_>,
    card: &Card,
    selection_id: &str,
    digest: &str,
    now: i64,
    key: &BlindKey,
) -> Result<(Selection, Approval, Card), SpecError> {
    let ctx = load_context(txn, card, key)?;
    let decision = ctx
        .decision()
        .ok_or(SpecError::Conflict("invalid_transition".to_string()))?;
    if decision.decision != "winner" {
        return Err(SpecError::Conflict("invalid_transition".to_string()));
    }
    if decision.selection_id.as_deref() != Some(selection_id)
        || decision.selection_digest.as_deref() != Some(digest)
    {
        return Err(SpecError::Conflict("invalid_transition".to_string()));
    }
    let selection = txn
        .selection_by_id(selection_id)?
        .ok_or(SpecError::Conflict("invalid_transition".to_string()))?;
    if selection.card_id != card.id
        || selection.digest != digest
        || selection.approver_id.is_some()
        || txn.approval_for_selection_spec(selection_id)?.is_some()
    {
        return Err(SpecError::Conflict("invalid_transition".to_string()));
    }
    let cursor = cursor_of(card);
    let approved = match apply_intent(
        &CardIntent::Command(Command {
            kind: CommandKind::Approve,
            arg: Some(selection_id.to_string()),
        }),
        &cursor,
    ) {
        patrol_kernel::CardIntentResult::Ok { to, .. } => to,
        patrol_kernel::CardIntentResult::Err { .. } => {
            return Err(SpecError::Conflict("invalid_transition".to_string()));
        }
    };
    let finished = match apply_intent(
        &CardIntent::FinishStage {
            outcome: "done".to_string(),
        },
        &approved,
    ) {
        patrol_kernel::CardIntentResult::Ok { to, .. } => to,
        patrol_kernel::CardIntentResult::Err { .. } => {
            return Err(SpecError::Conflict("invalid_transition".to_string()));
        }
    };
    let _ = finished;
    let updated = card_update_spec(
        txn,
        card,
        CardState::Done,
        Stage::SpecReview,
        card.attempt,
        "card.approve",
    )?;
    let approval_id = new_id("appr")?;
    let approval_audit =
        new_audit_record("engine.approval.create", "approval", Some(&approval_id))?;
    let approval = txn.approve_selection(
        &approval_audit,
        NewApproval {
            id: approval_id,
            selection_id: selection.id.clone(),
            card_id: card.id.clone(),
            revision: selection.revision.clone(),
            revision_sha256: selection.revision_sha256.clone(),
            digest: selection.digest.clone(),
        },
    )?;
    let _ = now;
    Ok((selection, approval, updated))
}

pub fn submit_manual_score_txn(
    txn: &mut WriteTxn<'_>,
    card: &Card,
    actor_id: &str,
    candidate_id: &str,
    review_id: &str,
    rubric_digest: &str,
    wire: &Value,
    now: i64,
    key: &BlindKey,
) -> Result<Option<CardEvent>, SpecError> {
    let ctx = load_context(txn, card, key)?;
    if !ctx.phase.is_blind() {
        return Err(SpecError::Conflict("invalid_transition".to_string()));
    }
    let snapshot = ctx.snapshot().ok_or(SpecError::BlindKey)?;
    let round = ctx.round().ok_or(SpecError::BlindKey)?;
    if snapshot.fixture.review_mode != "operator-submit" {
        return Err(SpecError::Forbidden);
    }
    if rubric_digest != snapshot.rubric_digest {
        return Err(SpecError::Validation("rubric digest mismatch".to_string()));
    }
    let bind = ctx
        .binds
        .iter()
        .find(|(_, b)| {
            b.stage == "spec-review"
                && b.candidate_id == candidate_id
                && b.review_id.as_deref() == Some(review_id)
        })
        .map(|(_, b)| b.clone())
        .ok_or(SpecError::NotFound)?;
    if bind.reviewer_actor_id.as_deref() != Some(actor_id) {
        return Err(SpecError::Forbidden);
    }
    let executions = txn.executions_spec(&card.id)?;
    let execution = executions
        .iter()
        .find(|e| e.id == bind.execution_id)
        .ok_or(SpecError::NotFound)?;
    if execution.stage != Stage::SpecReview || execution.state != ExecState::Intent {
        return Err(SpecError::Conflict("invalid_transition".to_string()));
    }
    let (status, _) =
        validate_review_wire_and_store(txn, card, snapshot, round, &bind, execution, wire)?;
    let exec_audit = new_audit_record("engine.execution.settle", "execution", Some(&execution.id))?;
    txn.update_execution(
        &exec_audit,
        patrol_store::ExecutionUpdate {
            id: execution.id.clone(),
            expected_state: ExecState::Intent,
            state: ExecState::Accepted,
            result_status: Some(status),
            candidate_sha: None,
        },
    )?;
    let event = advance_spec_txn(txn, &card.id, now, key)?;
    if event.is_none() {
        let current = txn
            .card_by_id_spec(&card.id)?
            .unwrap_or_else(|| card.clone());
        let updated = card_update_spec(
            txn,
            &current,
            current.state,
            current.stage.unwrap_or(Stage::SpecReview),
            current.attempt,
            "spec.score",
        )?;
        return Ok(Some(spec_event(updated.id, updated.version)));
    }
    Ok(event)
}

pub fn admin_quota_txn(
    txn: &mut WriteTxn<'_>,
    card: &Card,
    action: &str,
    candidate_id: Option<&str>,
    review_id: Option<&str>,
    until_ms: Option<i64>,
    now: i64,
    key: &BlindKey,
) -> Result<Option<CardEvent>, SpecError> {
    let ctx = load_context(txn, card, key)?;
    let snapshot = ctx.snapshot().ok_or(SpecError::BlindKey)?.clone();
    let round = ctx.round().ok_or(SpecError::BlindKey)?.clone();
    if ctx.decision.is_some() {
        return Err(SpecError::Conflict("invalid_transition".to_string()));
    }
    let candidate = candidate_id
        .ok_or_else(|| SpecError::Validation("candidate_id is required".to_string()))?;
    let review_bind = ctx
        .binds
        .iter()
        .find(|(_, b)| b.stage == "spec-review" && b.candidate_id == candidate)
        .map(|(_, b)| b.clone());
    let producer_bind = ctx
        .binds
        .iter()
        .find(|(_, b)| b.stage == "spec" && b.candidate_id == candidate)
        .map(|(_, b)| b.clone());
    let (stage, slot, harness) = if let Some(b) = &review_bind {
        if review_id.is_some() && b.review_id.as_deref() != review_id {
            return Err(SpecError::NotFound);
        }
        (
            Stage::SpecReview,
            b.slot.clone(),
            HARNESS_REVIEW.to_string(),
        )
    } else if let Some(b) = &producer_bind {
        (
            Stage::Spec,
            b.slot.clone(),
            harness_for_slot(&b.slot).to_string(),
        )
    } else {
        return Err(SpecError::NotFound);
    };
    let executions = txn.executions_spec(&card.id)?;
    let items = bound_executions(&ctx, &executions);
    let latest = latest_execution(
        &items,
        if stage == Stage::Spec {
            "spec"
        } else {
            "spec-review"
        },
        &slot,
    )
    .map(|(e, _)| e.clone())
    .ok_or(SpecError::BlindKey)?;
    match action {
        "hold" => {
            let until = until_ms.unwrap_or(now + snapshot.fixture.quota_window_ms());
            if until <= now || until > now.saturating_add(MAX_QUOTA_MS) {
                return Err(SpecError::Validation("invalid until_ms".to_string()));
            }
            let next = latest
                .infra_retry
                .checked_add(1)
                .ok_or(SpecError::BlindKey)?;
            ensure_quota_hold(
                txn,
                &card.id,
                stage,
                round.attempt,
                &slot,
                &harness,
                next,
                until,
                now,
            )?;
        }
        "release" => {
            let hold = txn
                .holds_spec(&card.id)?
                .into_iter()
                .find(|h| {
                    h.stage == stage
                        && h.attempt == round.attempt
                        && h.slot == slot
                        && h.released_at.is_none()
                })
                .ok_or_else(|| SpecError::Conflict("quota_not_held".to_string()))?;
            let audit = new_audit_record("quota.release", "quota_hold", None)?;
            txn.release_quota_hold(&audit, &hold.id)?;
        }
        "close" => {
            let hold = txn.holds_spec(&card.id)?.into_iter().find(|h| {
                h.stage == stage
                    && h.attempt == round.attempt
                    && h.slot == slot
                    && h.released_at.is_none()
            });
            let next_retry = hold
                .as_ref()
                .map(|h| h.infra_retry)
                .unwrap_or(latest.infra_retry + 1);
            if let Some(hold) = hold {
                let audit = new_audit_record("quota.release", "quota_hold", None)?;
                txn.release_quota_hold(&audit, &hold.id)?;
            }
            let closure_audit = new_audit_record("quota.close", "quota_closure", None)?;
            txn.create_quota_closure(
                &closure_audit,
                NewQuotaClosure {
                    id: new_id("close")?,
                    card_id: card.id.clone(),
                    stage,
                    attempt: round.attempt,
                    slot: slot.clone(),
                    harness: harness.clone(),
                    infra_retry: next_retry,
                    reason: "quota_closed".to_string(),
                    until: now,
                },
            )?;
        }
        "fallback" => {
            if stage != Stage::SpecReview {
                return Err(SpecError::Conflict("invalid_transition".to_string()));
            }
            for hold in txn.holds_spec(&card.id)? {
                if hold.stage == Stage::SpecReview
                    && hold.attempt == round.attempt
                    && hold.slot == slot
                    && hold.released_at.is_none()
                {
                    let audit = new_audit_record("quota.release", "quota_hold", None)?;
                    txn.release_quota_hold(&audit, &hold.id)?;
                }
            }
            if !latest.state.is_terminal() {
                return Err(SpecError::Conflict("execution_active".to_string()));
            }
            let bind = review_bind.ok_or(SpecError::NotFound)?;
            let next = latest
                .infra_retry
                .checked_add(1)
                .ok_or(SpecError::BlindKey)?;
            create_review_execution_keyed(
                txn,
                card,
                &ctx,
                &slot,
                &bind.candidate_id,
                bind.candidate_artifact_id.as_deref().unwrap_or(""),
                bind.candidate_artifact_digest.as_deref().unwrap_or(""),
                bind.candidate_content_sha256.as_deref().unwrap_or(""),
                next,
                HARNESS_RESERVE,
                key,
            )?;
        }
        _ => return Err(SpecError::Validation("invalid quota action".to_string())),
    }
    let current = txn
        .card_by_id_spec(&card.id)?
        .unwrap_or_else(|| card.clone());
    let updated = card_update_spec(
        txn,
        &current,
        current.state,
        current.stage.unwrap_or(Stage::Spec),
        current.attempt,
        "admin.quota",
    )?;
    let event = advance_spec_txn(txn, &card.id, now, key)?;
    Ok(event.or(Some(spec_event(updated.id, updated.version))))
}

// ---------------- projections / read responses ----------------

fn sorted_opaque_values<'a>(values: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut out: Vec<String> = values.cloned().collect();
    out.sort();
    out
}

pub fn blind_card_json(card: &Card, token: &str, ctx: &SpecContext) -> Value {
    match ctx.phase {
        BlindPhase::Blind => {
            let candidates = sorted_opaque_values(
                ctx.round()
                    .map(|r| r.candidates.values())
                    .into_iter()
                    .flatten(),
            );
            let reviews =
                sorted_opaque_values(ctx.binds.iter().filter_map(|(_, b)| b.review_id.as_ref()));
            json!({
                "blind": true,
                "card": {
                    "id": card.id,
                    "repo": card.repo,
                    "key": card.key,
                    "parent_id": card.parent_id,
                    "kind": card.kind.as_str(),
                    "title": card.title,
                    "state": card.state.as_str(),
                    "stage": card.stage.map(|s| s.as_str()),
                    "workflow": card.workflow,
                    "created_by": card.created_by,
                },
                "version_token": token,
                "round": {
                    "status": "blind",
                    "candidates": candidates.iter().map(|id| json!({"candidate_id": id})).collect::<Vec<_>>(),
                    "reviews": reviews.iter().map(|id| json!({"review_id": id})).collect::<Vec<_>>(),
                },
                "projection": "blind",
            })
        }
        BlindPhase::PreBlind => json!({
            "blind": true,
            "card": project_card(card),
            "version": card.version,
            "version_token": token,
            "projection": "pre",
        }),
        BlindPhase::Revealed => {
            let mut out = json!({
                "blind": false,
                "card": {
                    "id": card.id,
                    "repo": card.repo,
                    "key": card.key,
                    "parent_id": card.parent_id,
                    "parent": card.parent_id,
                    "kind": card.kind.as_str(),
                    "title": card.title,
                    "state": card.state.as_str(),
                    "stage": card.stage.map(|s| s.as_str()),
                    "attempt": card.attempt,
                    "workflow": card.workflow,
                    "version": card.version,
                    "created_by": card.created_by,
                    "created_at": card.created_at,
                    "updated_at": card.updated_at,
                },
                "version_token": token,
                "projection": "revealed",
            });
            if let Some(decision) = ctx.decision() {
                let winner = decision.winner.as_ref().map(|w| {
                    json!({
                        "candidate_id": w.candidate_id,
                        "selection_id": decision.selection_id,
                        "digest": w.artifact_digest,
                        "revision": decision.selection_revision,
                        "slot": w.slot,
                    })
                });
                out["decision"] = json!({
                    "decision": decision.decision,
                    "winner": winner,
                    "feedback": decision.feedback,
                });
                out["selection_id"] = json!(decision.selection_id);
                out["digest"] = json!(decision.selection_digest);
                out["revision"] = json!(decision.selection_revision);
            }
            out
        }
    }
}

pub fn board_row_json(card: &Card, token: &str, phase: BlindPhase) -> Value {
    if phase.is_blind() {
        json!({
            "id": card.id,
            "repo": card.repo,
            "key": card.key,
            "parent_id": card.parent_id,
            "kind": card.kind.as_str(),
            "state": card.state.as_str(),
            "stage": card.stage.map(|s| s.as_str()),
            "version_token": token,
        })
    } else {
        json!({
            "id": card.id,
            "repo": card.repo,
            "key": card.key,
            "parent_id": card.parent_id,
            "parent": card.parent_id,
            "kind": card.kind.as_str(),
            "state": card.state.as_str(),
            "stage": card.stage.map(|s| s.as_str()),
            "version": card.version,
            "version_token": token,
        })
    }
}

pub fn conflict_json(
    read: &impl SpecRead,
    code: BlindErrorCode,
    card: &Card,
    key: &BlindKey,
) -> Value {
    let context = load_context(read, card, key);
    match context {
        Ok(ctx) => {
            let token = key
                .card_version_token(
                    &card.id,
                    card.version,
                    ctx.generation,
                    ctx.round_number,
                    phase_str(ctx.phase),
                )
                .unwrap_or_default();
            if ctx.phase.is_blind() {
                json!({
                    "error": {"code": code.as_str(), "message": code.as_str()},
                    "card": {
                        "id": card.id,
                        "state": card.state.as_str(),
                        "stage": card.stage.map(|s| s.as_str()),
                        "version_token": token,
                    }
                })
            } else {
                json!({
                    "error": {"code": code.as_str(), "message": code.as_str()},
                    "card": {
                        "id": card.id,
                        "state": card.state.as_str(),
                        "stage": card.stage.map(|s| s.as_str()),
                        "version": card.version,
                        "version_token": token,
                    }
                })
            }
        }
        Err(_) => {
            let projected = project_conflict(code, Some(card));
            json!({"error": {"code": projected.code, "message": projected.message}, "card": projected.card})
        }
    }
}

pub fn review_get_projection(
    read: &impl SpecRead,
    card: &Card,
    key: &BlindKey,
    candidate_id: Option<&str>,
    review_id: Option<&str>,
    actor_id: &str,
) -> Result<Value, SpecError> {
    let ctx = load_context(read, card, key)?;
    let token = key
        .card_version_token(
            &card.id,
            card.version,
            ctx.generation,
            ctx.round_number,
            phase_str(ctx.phase),
        )
        .map_err(|_| SpecError::BlindKey)?;
    if ctx.phase == BlindPhase::Revealed || ctx.phase == BlindPhase::PreBlind {
        return Ok(json!({
            "blind": false,
            "card_id": card.id,
            "state": card.state.as_str(),
            "stage": card.stage.map(|s| s.as_str()),
            "version_token": token,
            "decision": ctx.decision().map(|d| json!({
                "decision": d.decision,
                "selection_id": d.selection_id,
                "digest": d.selection_digest,
                "revision": d.selection_revision,
                "winner_candidate_id": d.winner.as_ref().map(|w| w.candidate_id.clone()),
            })),
        }));
    }
    let snapshot = ctx.snapshot().ok_or(SpecError::BlindKey)?;
    let round = ctx.round().ok_or(SpecError::BlindKey)?;
    match (candidate_id, review_id) {
        (Some(candidate), Some(review)) => {
            let bind = ctx
                .binds
                .iter()
                .find(|(_, b)| {
                    b.stage == "spec-review"
                        && b.candidate_id == candidate
                        && b.review_id.as_deref() == Some(review)
                })
                .map(|(_, b)| b.clone())
                .ok_or(SpecError::NotFound)?;
            if snapshot.fixture.review_mode != "operator-submit" {
                return Err(SpecError::Conflict("review_auto_only".to_string()));
            }
            if bind.reviewer_actor_id.as_deref() != Some(actor_id) {
                return Err(SpecError::Forbidden);
            }
            let artifact_id = bind
                .candidate_artifact_id
                .as_deref()
                .ok_or(SpecError::BlindKey)?;
            let artifact = read
                .artifact_spec(artifact_id)?
                .ok_or(SpecError::BlindKey)?;
            let parsed: CandidateArtifact =
                parse_json_bytes(&artifact.content).map_err(|_| SpecError::BlindKey)?;
            let expectation = expectation_for(snapshot, round, &bind)?;
            let review_mode = bind.review_mode.clone().unwrap_or_default();
            Ok(json!({
                "blind": true,
                "candidate_id": bind.candidate_id,
                "review_id": bind.review_id,
                "stage": "spec-review",
                "rubric_digest": snapshot.rubric_digest,
                "round": round.round,
                "review_mode": review_mode,
                "content": parsed.content,
                "expectation": expectation,
                "version_token": token,
            }))
        }
        (None, None) => {
            let candidates = sorted_opaque_values(round.candidates.values());
            let reviews =
                sorted_opaque_values(ctx.binds.iter().filter_map(|(_, b)| b.review_id.as_ref()));
            Ok(json!({
                "blind": true,
                "card_id": card.id,
                "version_token": token,
                "candidates": candidates.iter().map(|id| json!({"candidate_id": id})).collect::<Vec<_>>(),
                "reviews": reviews.iter().map(|id| json!({"review_id": id})).collect::<Vec<_>>(),
            }))
        }
        _ => Err(SpecError::Validation(
            "candidate and review must be provided together".to_string(),
        )),
    }
}

pub fn problems_projection(
    read: &impl SpecRead,
    card: &Card,
    key: &BlindKey,
    limit: usize,
    offset: usize,
) -> Result<Value, SpecError> {
    let ctx = load_context(read, card, key)?;
    if ctx.phase.is_blind() {
        return Ok(json!({
            "blind": true,
            "projection": "pending",
            "groups": [],
        }));
    }
    let mut groups: BTreeMap<(String, String), (String, usize)> = BTreeMap::new();
    for problem in read.problems_spec(&card.id)? {
        let kind = ProblemKind::parse(&problem.kind)
            .map(|k| k.as_str().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let summary = format!("problem:{kind}");
        let signature = format!("{}:{}", kind, sha256_hex(kind.as_bytes())[..16].to_string());
        let entry = groups.entry((kind, signature)).or_insert((summary, 0));
        entry.1 += 1;
    }
    let total = groups.len();
    let rows: Vec<Value> = groups
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|((kind, signature), (summary, count))| {
            json!({"kind": kind, "signature": signature, "summary": summary, "count": count})
        })
        .collect();
    Ok(json!({
        "blind": false,
        "total": total,
        "limit": limit,
        "offset": offset,
        "groups": rows,
    }))
}

pub fn stats_projection(
    read: &impl SpecRead,
    card: &Card,
    key: &BlindKey,
) -> Result<Value, SpecError> {
    let ctx = load_context(read, card, key)?;
    if ctx.phase.is_blind() {
        return Ok(json!({
            "blind": true,
            "projection": "pending",
            "card_id": card.id,
        }));
    }
    let artifacts = read.artifacts_spec(&card.id)?;
    let executions = read.executions_spec(&card.id)?;
    let receipts = read.receipts_spec(&card.id)?;
    let holds = read.holds_spec(&card.id)?;
    let closures = read.closures_spec(&card.id)?;
    let problems = read.problems_spec(&card.id)?;
    let mut decisions: Vec<(ArtifactMeta, SpecDecision)> = Vec::new();
    for meta in &artifacts {
        if meta.kind != KIND_DECISION {
            continue;
        }
        if let Some(artifact) = read.artifact_spec(&meta.id)? {
            if let Ok(d) = serde_json::from_slice::<SpecDecision>(&artifact.content) {
                decisions.push((meta.clone(), d));
            }
        }
    }
    decisions.sort_by_key(|(_, d)| (d.generation, d.round));
    let rounds_total = decisions.len() as i64;
    let rounds_with_winner = decisions.iter().filter(|(_, d)| d.winner.is_some()).count() as i64;
    let rounds_no_winner = rounds_total - rounds_with_winner;
    let producer_slots_total = rounds_total * 3;
    // Bind artifacts let us count per-round slots deterministically.
    let mut binds: Vec<SpecBind> = Vec::new();
    for meta in &artifacts {
        if meta.kind != KIND_BIND {
            continue;
        }
        if let Some(artifact) = read.artifact_spec(&meta.id)? {
            if let Ok(b) = serde_json::from_slice::<SpecBind>(&artifact.content) {
                binds.push(b);
            }
        }
    }
    let mut producer_slots_succeeded = 0i64;
    let mut reviews_expected = 0i64;
    let mut reviews_scored = 0i64;
    let mut reviews_blocked_or_failed = 0i64;
    for (_, d) in &decisions {
        let round_binds: Vec<&SpecBind> = binds
            .iter()
            .filter(|b| b.generation == d.generation && b.round == d.round)
            .collect();
        for slot in ["A", "B", "C"] {
            let producer_execs: Vec<&Execution> = executions
                .iter()
                .filter(|e| {
                    e.stage == Stage::Spec
                        && round_binds
                            .iter()
                            .any(|b| b.execution_id == e.id && b.slot == slot)
                })
                .collect();
            let latest = producer_execs.iter().max_by_key(|e| e.infra_retry);
            if let Some(exec) = latest {
                if exec.state == ExecState::Accepted
                    && exec.result_status.as_deref() == Some("succeeded")
                {
                    producer_slots_succeeded += 1;
                    reviews_expected += 1;
                    let review_execs: Vec<&Execution> = executions
                        .iter()
                        .filter(|e| {
                            e.stage == Stage::SpecReview
                                && round_binds
                                    .iter()
                                    .any(|b| b.execution_id == e.id && b.slot == slot)
                        })
                        .collect();
                    if let Some(review) = review_execs.iter().max_by_key(|e| e.infra_retry) {
                        if review.state == ExecState::Accepted {
                            if review.result_status.as_deref() == Some("scored") {
                                reviews_scored += 1;
                            } else {
                                reviews_blocked_or_failed += 1;
                            }
                        } else if review.state == ExecState::Failed {
                            reviews_blocked_or_failed += 1;
                        }
                    }
                }
            }
        }
    }
    let infra_retries = executions
        .iter()
        .filter(|e| {
            e.infra_retry > 0
                && e.state == ExecState::Failed
                && e.result_status.as_deref() != Some("quota")
        })
        .count() as i64;
    let quota_failures = executions
        .iter()
        .filter(|e| e.state == ExecState::Failed && e.result_status.as_deref() == Some("quota"))
        .count() as i64;
    let holds_created = holds.len() as i64;
    let holds_released = holds.iter().filter(|h| h.released_at.is_some()).count() as i64;
    let holds_closed = closures.len() as i64;
    let _ = receipts;
    Ok(json!({
        "blind": false,
        "card_id": card.id,
        "rounds_total": rounds_total,
        "rounds_with_winner": rounds_with_winner,
        "rounds_no_winner": rounds_no_winner,
        "producer_slots_total": producer_slots_total,
        "producer_slots_succeeded": producer_slots_succeeded,
        "reviews_expected": reviews_expected,
        "reviews_scored": reviews_scored,
        "reviews_blocked_or_failed": reviews_blocked_or_failed,
        "infra_retries": infra_retries,
        "quota_failures": quota_failures,
        "holds_created": holds_created,
        "holds_released": holds_released,
        "holds_closed": holds_closed,
        "problems_total": problems.len() as i64,
        "winner_rate": {
            "numerator": rounds_with_winner,
            "denominator": rounds_total,
            "value": if rounds_total > 0 { Some(rounds_with_winner as f64 / rounds_total as f64) } else { None },
        },
    }))
}

pub fn audit_projection(
    read: &impl SpecRead,
    card: &Card,
    key: &BlindKey,
    limit: usize,
    offset: usize,
) -> Result<Value, SpecError> {
    let ctx = load_context(read, card, key)?;
    let executions = read.executions_spec(&card.id)?;
    let artifacts = read.artifacts_spec(&card.id)?;
    let selections = read.selections_spec(&card.id)?;
    let mut ids: BTreeSet<String> = BTreeSet::new();
    ids.insert(card.id.clone());
    for e in &executions {
        ids.insert(e.id.clone());
        ids.insert(e.dispatch_key.clone());
        if let Some(outbox) = read.outbox_by_dispatch_spec(&e.dispatch_key)? {
            ids.insert(outbox.id.clone());
        }
    }
    for a in &artifacts {
        ids.insert(a.id.clone());
    }
    for s in &selections {
        ids.insert(s.id.clone());
    }
    let all = read.audit_entries_spec()?;
    let related: Vec<AuditEntry> = all
        .into_iter()
        .filter(|entry| {
            (entry.target_type == "card" && entry.target_id.as_deref() == Some(card.id.as_str()))
                || entry
                    .target_id
                    .as_deref()
                    .is_some_and(|id| ids.contains(id))
        })
        .collect();
    if ctx.phase.is_blind() {
        let allow = [
            "card.add",
            "card.start",
            "card.retry",
            "card.stop",
            "card.approve",
        ];
        let mut rows: Vec<Value> = related
            .into_iter()
            .filter(|entry| {
                allow.contains(&entry.action.as_str())
                    && !matches!(entry.actor_id.as_str(), "system")
            })
            .map(|entry| {
                json!({
                    "action": entry.action,
                    "actor_id": entry.actor_id,
                    "actor_kind": entry.actor_kind.as_str(),
                    "result": entry.result,
                    "origin": entry.origin.as_str(),
                })
            })
            .collect();
        rows.sort_by(|a, b| {
            a["action"]
                .as_str()
                .cmp(&b["action"].as_str())
                .then(a["actor_id"].as_str().cmp(&b["actor_id"].as_str()))
        });
        rows.dedup_by(|a, b| a["action"] == b["action"] && a["actor_id"] == b["actor_id"]);
        let total = rows.len();
        let rows: Vec<Value> = rows.into_iter().skip(offset).take(limit).collect();
        return Ok(json!({
            "blind": true,
            "total": total,
            "limit": limit,
            "offset": offset,
            "entries": rows,
        }));
    }
    let mut entries: Vec<Value> =
        related
            .iter()
            .map(|entry| {
                let projected = project_audit_entry(BlindPhase::Revealed, entry, None)
                    .unwrap_or_else(|_| crate::projection::BlindAuditEntry {
                        id: entry.id.clone(),
                        actor_id: entry.actor_id.clone(),
                        actor_kind: entry.actor_kind.as_str().to_string(),
                        session_or_token_id: None,
                        action: entry.action.clone(),
                        target_type: entry.target_type.clone(),
                        target_id: entry.target_id.clone(),
                        result: entry.result.clone(),
                        reason: None,
                        origin: entry.origin.as_str(),
                    });
                json!({
                    "id": projected.id,
                    "actor_id": projected.actor_id,
                    "actor_kind": projected.actor_kind,
                    "action": projected.action,
                    "target_type": projected.target_type,
                    "target_id": projected.target_id,
                    "result": projected.result,
                    "reason": if entry.action.starts_with("effect.resolve") { Value::Null } else { json!(projected.reason) },
                    "origin": projected.origin,
                    "created_at": entry.created_at,
                })
            })
            .collect();
    entries.sort_by(|a, b| {
        a["created_at"]
            .as_i64()
            .cmp(&b["created_at"].as_i64())
            .then(a["id"].as_str().cmp(&b["id"].as_str()))
    });
    let total = entries.len();
    let rows: Vec<Value> = entries.into_iter().skip(offset).take(limit).collect();
    Ok(json!({
        "blind": false,
        "total": total,
        "limit": limit,
        "offset": offset,
        "entries": rows,
    }))
}

pub fn project_event_for_store(
    store: &Store,
    event: &CardEvent,
    key: &BlindKey,
) -> Result<SseEventProjection, SpecError> {
    let read = store.read_view()?;
    let Some(card) = read.card_by_id_spec(&event.card_id)? else {
        return Ok(SseEventProjection::Revealed {
            card_id: event.card_id.clone(),
            version: event.version,
        });
    };
    if !is_spec_card(&card) {
        return Ok(project_sse_event(BlindPhase::Revealed, event));
    }
    let phase = load_context(&read, &card, key)?.phase;
    if phase.is_blind() {
        Ok(SseEventProjection::Blind {
            card_id: event.card_id.clone(),
            changed: true,
        })
    } else {
        Ok(SseEventProjection::Revealed {
            card_id: event.card_id.clone(),
            version: event.version,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blind_opaque_lists_sort_by_opaque_id_independent_of_slot_order() {
        // Slot order A,B,C yields opaque ids in deliberately unsorted order; the blind
        // projection must always emit ascending opaque ids, never slot order.
        let mut candidates = BTreeMap::new();
        candidates.insert("A".to_string(), "c-ffffffffffffffff".to_string());
        candidates.insert("B".to_string(), "c-0000000000000001".to_string());
        candidates.insert("C".to_string(), "c-aaaaaaaaaaaaaaaa".to_string());
        let sorted = sorted_opaque_values(candidates.values());
        assert_eq!(
            sorted,
            vec![
                "c-0000000000000001".to_string(),
                "c-aaaaaaaaaaaaaaaa".to_string(),
                "c-ffffffffffffffff".to_string(),
            ]
        );
        let mut reversed = BTreeMap::new();
        reversed.insert("A".to_string(), "c-0000000000000001".to_string());
        reversed.insert("B".to_string(), "c-aaaaaaaaaaaaaaaa".to_string());
        reversed.insert("C".to_string(), "c-ffffffffffffffff".to_string());
        assert_eq!(sorted_opaque_values(reversed.values()), sorted);
        let reviews = [
            Some("r-ffffffffffffffff".to_string()),
            Some("r-0000000000000001".to_string()),
            Some("r-aaaaaaaaaaaaaaaa".to_string()),
        ];
        assert_eq!(
            sorted_opaque_values(reviews.iter().flatten()),
            vec![
                "r-0000000000000001".to_string(),
                "r-aaaaaaaaaaaaaaaa".to_string(),
                "r-ffffffffffffffff".to_string(),
            ]
        );
    }
}
