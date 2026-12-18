//! Durable fake engine orchestration: claim/steps, atomic witness publication under a shared
//! effect gate, terminal settlement, stop fencing and boot/periodic recovery.
//!
//! All store transactions use the system actor (`ActorContext("system", System, System)`) and
//! never `AuthService::execute_operation`; human initiator identity is read from the persisted
//! start/retry request row. Lock order is always `effect_gate -> Store::write`.

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::Value;

use patrol_auth::random_hex_bytes;
use patrol_kernel::{
    apply_intent, CardCursor, CardIntent, CardState as KernelCardState, Stage as KernelStage,
};
use patrol_store::{
    ActorContext, ActorKind as StoreActorKind, AuditRecord, Card, CardUpdate, ExecState, Execution,
    ExecutionUpdate, NewSelection, Origin, OutboxEntry, OutboxStatus, Stage as StoreStage, Store,
    StoreError, WriteTxn,
};

use crate::blind_key::BlindKey;
use crate::events::{CardEvent, EventHub};
use crate::hooks::{EngineCheckpoint, EngineHooks, HookAction};
use crate::spec;
use crate::witness::{
    EffectWitness, PublishOutcome, PublishOutcomeV2, WitnessError, WitnessRecord, WitnessState,
};

pub const ENGINE_LEASE_MS: i64 = 2_000;

#[derive(Debug)]
pub enum EngineError {
    Store(StoreError),
    Witness(WitnessError),
    Invalid(String),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngineError::Store(error) => write!(f, "engine store error: {error}"),
            EngineError::Witness(error) => write!(f, "engine witness error: {error}"),
            EngineError::Invalid(message) => write!(f, "engine invalid state: {message}"),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<StoreError> for EngineError {
    fn from(error: StoreError) -> Self {
        EngineError::Store(error)
    }
}

impl From<WitnessError> for EngineError {
    fn from(error: WitnessError) -> Self {
        EngineError::Witness(error)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub cleaned_temps: usize,
    pub requeued: usize,
    pub settled: usize,
    pub uncertain: usize,
    pub closed: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcessOutcome {
    Idle,
    Completed {
        dispatch_key: String,
        execution_id: String,
        state: String,
        result: String,
    },
    Uncertain {
        dispatch_key: String,
        reason: String,
    },
    Stopped,
    Aborted,
}

struct ClaimWork {
    dispatch_key: String,
    execution_id: String,
    claim_id: String,
    fence: i64,
    state: ExecState,
    effect_type: String,
}

enum SettlementResult {
    Settled {
        result: String,
        card: Option<CardEvent>,
    },
    Uncertain {
        reason: String,
    },
    Stale,
}

enum RecoveryAction {
    Requeued,
    Settled(Option<CardEvent>),
    Uncertain,
    Closed,
    Skipped,
}

fn system_actor() -> ActorContext {
    ActorContext::new("system", StoreActorKind::System, Origin::System)
}

fn new_id(prefix: &str) -> Result<String, StoreError> {
    let hex =
        random_hex_bytes(16).map_err(|_| StoreError::Database("id generation".to_string()))?;
    Ok(format!("{prefix}_{hex}"))
}

fn new_audit(
    action: &str,
    target_type: &str,
    target_id: Option<&str>,
    result: &str,
    reason: Option<&str>,
) -> Result<AuditRecord, StoreError> {
    let id = new_id("aud")?;
    let mut audit = AuditRecord::new(id, action, target_type, result);
    audit.target_id = target_id.map(str::to_string);
    audit.reason = reason.map(str::to_string);
    Ok(audit)
}

fn kernel_state(state: patrol_store::CardState) -> KernelCardState {
    match state {
        patrol_store::CardState::Backlog => KernelCardState::Backlog,
        patrol_store::CardState::Running => KernelCardState::Running,
        patrol_store::CardState::AwaitingApproval => KernelCardState::AwaitingApproval,
        patrol_store::CardState::Blocked => KernelCardState::Blocked,
        patrol_store::CardState::Ready => KernelCardState::Ready,
        patrol_store::CardState::Deploying => KernelCardState::Deploying,
        patrol_store::CardState::Done => KernelCardState::Done,
        patrol_store::CardState::Stopped => KernelCardState::Stopped,
        patrol_store::CardState::Discarded => KernelCardState::Discarded,
    }
}

fn store_state(state: KernelCardState) -> patrol_store::CardState {
    match state {
        KernelCardState::Backlog => patrol_store::CardState::Backlog,
        KernelCardState::Running => patrol_store::CardState::Running,
        KernelCardState::AwaitingApproval => patrol_store::CardState::AwaitingApproval,
        KernelCardState::Blocked => patrol_store::CardState::Blocked,
        KernelCardState::Ready => patrol_store::CardState::Ready,
        KernelCardState::Deploying => patrol_store::CardState::Deploying,
        KernelCardState::Done => patrol_store::CardState::Done,
        KernelCardState::Stopped => patrol_store::CardState::Stopped,
        KernelCardState::Discarded => patrol_store::CardState::Discarded,
    }
}

fn kernel_stage(stage: StoreStage) -> KernelStage {
    match stage {
        StoreStage::Spec => KernelStage::Spec,
        StoreStage::SpecReview => KernelStage::SpecReview,
        StoreStage::Plan => KernelStage::Plan,
        StoreStage::PlanReview => KernelStage::PlanReview,
        StoreStage::Build => KernelStage::Build,
        StoreStage::BuildReview => KernelStage::BuildReview,
    }
}

fn store_stage(stage: KernelStage) -> StoreStage {
    match stage {
        KernelStage::Spec => StoreStage::Spec,
        KernelStage::SpecReview => StoreStage::SpecReview,
        KernelStage::Plan => StoreStage::Plan,
        KernelStage::PlanReview => StoreStage::PlanReview,
        KernelStage::Build => StoreStage::Build,
        KernelStage::BuildReview => StoreStage::BuildReview,
    }
}

fn cursor_of(card: &Card) -> CardCursor {
    CardCursor {
        state: kernel_state(card.state),
        stage: card.stage.map(kernel_stage),
    }
}

fn find_initiator(
    txn: &WriteTxn<'_>,
    card_id: &str,
    execution_id: &str,
    dispatch_key: &str,
) -> Result<Option<String>, StoreError> {
    for request in txn.requests_for_card(card_id)? {
        if request.actor_id == "system" {
            continue;
        }
        if request.action != "card.start" && request.action != "card.retry" {
            continue;
        }
        let Some(result) = request.result.as_deref() else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(result) else {
            continue;
        };
        let top_exec = value.get("execution_id").and_then(Value::as_str);
        let nested_exec = value.pointer("/execution/id").and_then(Value::as_str);
        let top_key = value.get("dispatch_key").and_then(Value::as_str);
        let nested_key = value
            .pointer("/execution/dispatch_key")
            .and_then(Value::as_str);
        let matches_exec = top_exec == Some(execution_id) || nested_exec == Some(execution_id);
        let matches_key = top_key == Some(dispatch_key) || nested_key == Some(dispatch_key);
        if matches_exec && (matches_key || nested_exec.is_none() && nested_key.is_none()) {
            return Ok(Some(request.actor_id));
        }
        if matches_key && (matches_exec || top_exec.is_none() && nested_exec.is_none()) {
            return Ok(Some(request.actor_id));
        }
    }
    Ok(None)
}

fn update_execution_txn(
    txn: &mut WriteTxn<'_>,
    execution_id: &str,
    expected_state: ExecState,
    next_state: ExecState,
    result_status: Option<&str>,
) -> Result<Execution, StoreError> {
    let audit = new_audit(
        "engine.execution",
        "execution",
        Some(execution_id),
        next_state.as_str(),
        None,
    )?;
    txn.update_execution(
        &audit,
        ExecutionUpdate {
            id: execution_id.to_string(),
            expected_state,
            state: next_state,
            result_status: result_status.map(str::to_string),
            candidate_sha: None,
        },
    )
}

fn mark_uncertain_txn(
    txn: &mut WriteTxn<'_>,
    execution_id: &str,
    expected_state: ExecState,
    dispatch_key: &str,
    expected_claim_id: Option<&str>,
    reason: &str,
) -> Result<SettlementResult, StoreError> {
    if let Some(expected_claim) = expected_claim_id {
        let Some(outbox) = txn.outbox_by_dispatch_key(dispatch_key)? else {
            return Ok(SettlementResult::Stale);
        };
        if outbox.status != OutboxStatus::Claimed
            || outbox.claim_id.as_deref() != Some(expected_claim)
        {
            return Ok(SettlementResult::Stale);
        }
    }
    let Some(execution) = txn.execution_by_dispatch_key(dispatch_key)? else {
        return Ok(SettlementResult::Stale);
    };
    if execution.id != execution_id || execution.state != expected_state {
        return Ok(SettlementResult::Stale);
    }
    if !expected_state.is_terminal() {
        let _ = update_execution_txn(
            txn,
            execution_id,
            expected_state,
            ExecState::Uncertain,
            Some("uncertain"),
        )?;
    }
    let outbox_audit = new_audit(
        "engine.outbox.uncertain",
        "outbox",
        Some(dispatch_key),
        "uncertain",
        Some(reason),
    )?;
    txn.mark_outbox_uncertain(&outbox_audit, dispatch_key, reason)?;
    Ok(SettlementResult::Uncertain {
        reason: reason.to_string(),
    })
}

/// Settle a durable accepted witness inside the current transaction. `expected_claim_id` fences
/// live completion; recovery passes the stale claim id being recovered. Card stopped settlements
/// close execution/outbox only (no card change, no selection).
fn settle_done_txn(
    txn: &mut WriteTxn<'_>,
    execution_id: &str,
    expected_exec_state: ExecState,
    expected_claim_id: &str,
    record: &WitnessRecord,
) -> Result<SettlementResult, StoreError> {
    let Some(outbox) = txn.outbox_by_dispatch_key(&record.dispatch_key)? else {
        return Ok(SettlementResult::Stale);
    };
    if outbox.status != OutboxStatus::Claimed
        || outbox.claim_id.as_deref() != Some(expected_claim_id)
    {
        return Ok(SettlementResult::Stale);
    }
    let Some(execution) = txn.execution_by_dispatch_key(&record.dispatch_key)? else {
        return Ok(SettlementResult::Stale);
    };
    if execution.id != execution_id || execution.state != expected_exec_state {
        return Ok(SettlementResult::Stale);
    }
    let Some(card) = txn.card_by_id(&execution.card_id)? else {
        return Ok(SettlementResult::Stale);
    };
    match card.state {
        patrol_store::CardState::Stopped => {
            let _ = update_execution_txn(
                txn,
                execution_id,
                expected_exec_state,
                ExecState::Accepted,
                Some("accepted"),
            )?;
            let outbox_audit = new_audit(
                "engine.outbox.done",
                "outbox",
                Some(&record.dispatch_key),
                "ok",
                None,
            )?;
            txn.settle_outbox(
                &outbox_audit,
                &record.dispatch_key,
                Some(expected_claim_id),
                &record.result,
            )?;
            Ok(SettlementResult::Settled {
                result: record.result.clone(),
                card: None,
            })
        }
        patrol_store::CardState::Running => {
            let Some(initiator_id) =
                find_initiator(txn, &card.id, execution_id, &record.dispatch_key)?
            else {
                return mark_uncertain_txn(
                    txn,
                    execution_id,
                    expected_exec_state,
                    &record.dispatch_key,
                    Some(expected_claim_id),
                    "initiator_missing",
                );
            };
            let cursor = cursor_of(&card);
            let enter = apply_intent(
                &CardIntent::EnterStage {
                    stage: "spec".to_string(),
                },
                &cursor,
            );
            let enter_to = match enter {
                patrol_kernel::CardIntentResult::Ok { to, .. } => to,
                patrol_kernel::CardIntentResult::Err { .. } => {
                    return mark_uncertain_txn(
                        txn,
                        execution_id,
                        expected_exec_state,
                        &record.dispatch_key,
                        Some(expected_claim_id),
                        "card_transition_failed",
                    );
                }
            };
            let awaited = match apply_intent(&CardIntent::AwaitApproval, &enter_to) {
                patrol_kernel::CardIntentResult::Ok { to, .. } => to,
                patrol_kernel::CardIntentResult::Err { .. } => {
                    return mark_uncertain_txn(
                        txn,
                        execution_id,
                        expected_exec_state,
                        &record.dispatch_key,
                        Some(expected_claim_id),
                        "card_transition_failed",
                    );
                }
            };
            let card_audit = new_audit(
                "engine.settle",
                "card",
                Some(&card.id),
                "awaiting-approval",
                None,
            )?;
            let updated_card = txn.update_card(
                &card_audit,
                CardUpdate {
                    id: card.id.clone(),
                    expected_version: card.version,
                    title: card.title.clone(),
                    state: store_state(awaited.state),
                    stage: awaited.stage.map(store_stage),
                    attempt: card.attempt,
                    workflow: card.workflow.clone(),
                    payload: card.payload.clone(),
                },
            )?;
            let _ = update_execution_txn(
                txn,
                execution_id,
                expected_exec_state,
                ExecState::Accepted,
                Some("accepted"),
            )?;
            let selection_id = new_id("sel")?;
            let revision = record.dispatch_key.clone();
            let revision_sha256 = patrol_store::sha256_hex(revision.as_bytes());
            let digest = patrol_store::sha256_hex(record.result.as_bytes());
            let selection_audit = new_audit(
                "engine.selection.create",
                "selection",
                Some(&selection_id),
                "ok",
                None,
            )?;
            txn.create_selection(
                &selection_audit,
                NewSelection {
                    id: selection_id.clone(),
                    card_id: card.id.clone(),
                    initiator_id,
                    revision,
                    revision_sha256,
                    digest,
                },
            )?;
            let outbox_audit = new_audit(
                "engine.outbox.done",
                "outbox",
                Some(&record.dispatch_key),
                "ok",
                None,
            )?;
            txn.settle_outbox(
                &outbox_audit,
                &record.dispatch_key,
                Some(expected_claim_id),
                &record.result,
            )?;
            Ok(SettlementResult::Settled {
                result: record.result.clone(),
                card: Some(CardEvent::new(updated_card.id, updated_card.version)),
            })
        }
        _ => mark_uncertain_txn(
            txn,
            execution_id,
            expected_exec_state,
            &record.dispatch_key,
            Some(expected_claim_id),
            "card_unexpected_state",
        ),
    }
}

/// Settle the failed terminal branch: execution failed, outbox done, card running->blocked via
/// kernel FinishStage(blocked) (unless card already stopped: then execution/outbox only).
fn settle_failed_txn(
    txn: &mut WriteTxn<'_>,
    execution_id: &str,
    expected_exec_state: ExecState,
    expected_claim_id: &str,
    record: &WitnessRecord,
) -> Result<SettlementResult, StoreError> {
    let Some(outbox) = txn.outbox_by_dispatch_key(&record.dispatch_key)? else {
        return Ok(SettlementResult::Stale);
    };
    if outbox.status != OutboxStatus::Claimed
        || outbox.claim_id.as_deref() != Some(expected_claim_id)
    {
        return Ok(SettlementResult::Stale);
    }
    let Some(execution) = txn.execution_by_dispatch_key(&record.dispatch_key)? else {
        return Ok(SettlementResult::Stale);
    };
    if execution.id != execution_id || execution.state != expected_exec_state {
        return Ok(SettlementResult::Stale);
    }
    let Some(card) = txn.card_by_id(&execution.card_id)? else {
        return Ok(SettlementResult::Stale);
    };
    match card.state {
        patrol_store::CardState::Stopped => {
            let _ = update_execution_txn(
                txn,
                execution_id,
                expected_exec_state,
                ExecState::Failed,
                Some("failed"),
            )?;
            let outbox_audit = new_audit(
                "engine.outbox.done",
                "outbox",
                Some(&record.dispatch_key),
                "failed",
                None,
            )?;
            txn.settle_outbox(
                &outbox_audit,
                &record.dispatch_key,
                Some(expected_claim_id),
                &record.result,
            )?;
            Ok(SettlementResult::Settled {
                result: record.result.clone(),
                card: None,
            })
        }
        patrol_store::CardState::Running => {
            let cursor = cursor_of(&card);
            let finished = match apply_intent(
                &CardIntent::FinishStage {
                    outcome: "blocked".to_string(),
                },
                &cursor,
            ) {
                patrol_kernel::CardIntentResult::Ok { to, .. } => to,
                patrol_kernel::CardIntentResult::Err { .. } => {
                    return mark_uncertain_txn(
                        txn,
                        execution_id,
                        expected_exec_state,
                        &record.dispatch_key,
                        Some(expected_claim_id),
                        "card_transition_failed",
                    );
                }
            };
            let card_audit = new_audit("engine.settle", "card", Some(&card.id), "blocked", None)?;
            let updated_card = txn.update_card(
                &card_audit,
                CardUpdate {
                    id: card.id.clone(),
                    expected_version: card.version,
                    title: card.title.clone(),
                    state: store_state(finished.state),
                    stage: finished.stage.map(store_stage),
                    attempt: card.attempt,
                    workflow: card.workflow.clone(),
                    payload: card.payload.clone(),
                },
            )?;
            let _ = update_execution_txn(
                txn,
                execution_id,
                expected_exec_state,
                ExecState::Failed,
                Some("failed"),
            )?;
            let outbox_audit = new_audit(
                "engine.outbox.done",
                "outbox",
                Some(&record.dispatch_key),
                "failed",
                None,
            )?;
            txn.settle_outbox(
                &outbox_audit,
                &record.dispatch_key,
                Some(expected_claim_id),
                &record.result,
            )?;
            Ok(SettlementResult::Settled {
                result: record.result.clone(),
                card: Some(CardEvent::new(updated_card.id, updated_card.version)),
            })
        }
        _ => mark_uncertain_txn(
            txn,
            execution_id,
            expected_exec_state,
            &record.dispatch_key,
            Some(expected_claim_id),
            "card_unexpected_state",
        ),
    }
}

/// Settle a validated witness record according to its parsed result, never from execution
/// status alone: accepted -> awaiting-approval + selection; failed -> blocked + no selection.
/// A valid checksum with an unparseable/divergent fake result stays uncertain.
fn settle_record_txn(
    txn: &mut WriteTxn<'_>,
    execution_id: &str,
    expected_exec_state: ExecState,
    expected_claim_id: &str,
    record: &WitnessRecord,
    key: Option<&BlindKey>,
) -> Result<SettlementResult, StoreError> {
    if record.execution_id != execution_id {
        return mark_uncertain_txn(
            txn,
            execution_id,
            expected_exec_state,
            &record.dispatch_key,
            Some(expected_claim_id),
            "witness_execution_mismatch",
        );
    }
    if let Some(execution) = txn.execution_by_dispatch_key(&record.dispatch_key)? {
        if let Some(card) = txn.card_by_id(&execution.card_id)? {
            if card.workflow.as_deref() == Some(spec::SPEC_WORKFLOW) {
                let Some(key) = key else {
                    return mark_uncertain_txn(
                        txn,
                        execution_id,
                        expected_exec_state,
                        &record.dispatch_key,
                        Some(expected_claim_id),
                        "blind_key_unavailable",
                    );
                };
                let Some(outbox) = txn.outbox_by_dispatch_key(&record.dispatch_key)? else {
                    return Ok(SettlementResult::Stale);
                };
                if outbox.status != OutboxStatus::Claimed
                    || outbox.claim_id.as_deref() != Some(expected_claim_id)
                {
                    return Ok(SettlementResult::Stale);
                }
                return match spec::settle_spec_execution(
                    txn,
                    &card.id,
                    execution_id,
                    &record.result,
                    Some(expected_claim_id),
                    txn.now(),
                    key,
                ) {
                    Ok(event) => Ok(SettlementResult::Settled {
                        result: record.result.clone(),
                        card: event,
                    }),
                    Err(_) => mark_uncertain_txn(
                        txn,
                        execution_id,
                        expected_exec_state,
                        &record.dispatch_key,
                        Some(expected_claim_id),
                        "spec_settle_failed",
                    ),
                };
            }
        }
    }
    match patrol_engine::outcome_from_result(&record.dispatch_key, &record.result) {
        Some(patrol_engine::FakeOutcome::Accepted) => settle_done_txn(
            txn,
            execution_id,
            expected_exec_state,
            expected_claim_id,
            record,
        ),
        Some(patrol_engine::FakeOutcome::Failed) => settle_failed_txn(
            txn,
            execution_id,
            expected_exec_state,
            expected_claim_id,
            record,
        ),
        None => mark_uncertain_txn(
            txn,
            execution_id,
            expected_exec_state,
            &record.dispatch_key,
            Some(expected_claim_id),
            "witness_result_invalid",
        ),
    }
}

pub struct EngineCore {
    store: Arc<Store>,
    witness: EffectWitness,
    hooks: Arc<dyn EngineHooks>,
    instance_id: String,
    lease_ms: i64,
    effect_gate: Arc<Mutex<()>>,
    claim_seq: AtomicU64,
    events: Option<Arc<EventHub>>,
    blind_key: Option<Arc<BlindKey>>,
}

impl EngineCore {
    pub fn new(
        store: Arc<Store>,
        uid: u32,
        hooks: Arc<dyn EngineHooks>,
        instance_id: String,
        lease_ms: i64,
    ) -> Self {
        let state_dir: PathBuf = store.state_dir().to_path_buf();
        Self {
            witness: EffectWitness::new(&state_dir, uid),
            store,
            hooks,
            instance_id,
            lease_ms: lease_ms.max(1),
            effect_gate: Arc::new(Mutex::new(())),
            claim_seq: AtomicU64::new(0),
            events: None,
            blind_key: None,
        }
    }

    /// Attach the server card-change broadcast hub (optional; direct engine tests stay silent).
    pub fn with_events(mut self, events: Arc<EventHub>) -> Self {
        self.events = Some(events);
        self
    }

    /// Attach the daemon blind key for Spec vertical fake jobs.
    pub fn with_blind_key(mut self, key: Arc<BlindKey>) -> Self {
        self.blind_key = Some(key);
        self
    }

    fn publish_event(&self, event: CardEvent) {
        if let Some(events) = &self.events {
            events.publish(event);
        }
    }

    pub fn with_default_instance(
        store: Arc<Store>,
        uid: u32,
        hooks: Arc<dyn EngineHooks>,
    ) -> Result<Self, EngineError> {
        Self::new_with_instance(store, uid, hooks, ENGINE_LEASE_MS)
    }

    pub fn new_with_instance(
        store: Arc<Store>,
        uid: u32,
        hooks: Arc<dyn EngineHooks>,
        lease_ms: i64,
    ) -> Result<Self, EngineError> {
        let hex =
            random_hex_bytes(8).map_err(|_| EngineError::Invalid("instance id".to_string()))?;
        Ok(Self::new(
            store,
            uid,
            hooks,
            format!("inst_{hex}"),
            lease_ms,
        ))
    }

    pub fn effect_gate(&self) -> &Mutex<()> {
        &self.effect_gate
    }

    pub fn hooks(&self) -> &Arc<dyn EngineHooks> {
        &self.hooks
    }

    pub fn witness(&self) -> &EffectWitness {
        &self.witness
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    fn lock_gate(&self) -> MutexGuard<'_, ()> {
        self.effect_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn checkpoint(&self, point: EngineCheckpoint) -> bool {
        self.hooks.checkpoint(point) == HookAction::Continue
    }

    fn next_claim_id(&self) -> String {
        let sequence = self.claim_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("{}:{sequence}", self.instance_id)
    }

    fn is_stale_for_periodic(&self, entry: &OutboxEntry, now: i64) -> bool {
        let prefix = format!("{}:", self.instance_id);
        let claim_owner_current = entry
            .claim_id
            .as_deref()
            .is_some_and(|claim| claim.starts_with(&prefix));
        let lease_expired = entry.lease_until.is_none_or(|lease| lease <= now);
        !claim_owner_current || lease_expired
    }

    /// Boot recovery under `patrol.lock`, before HTTP/worker start: clean all `.tmp-*` first
    /// (avoids nlink=2 making a valid final indeterminate), then process every claimed outbox row
    /// as stale (old instance claim is stale regardless of lease_until).
    pub fn recover_on_boot(&self, now: i64) -> Result<RecoveryReport, EngineError> {
        let _gate = self.lock_gate();
        let cleaned_temps = self.witness.cleanup_temps()?;
        let mut report = RecoveryReport {
            cleaned_temps,
            ..RecoveryReport::default()
        };
        if !self.checkpoint(EngineCheckpoint::BeforeRecovery) {
            return Ok(report);
        }
        self.recover_pass(now, true, &mut report)?;
        Ok(report)
    }

    /// Periodic recovery under the effect gate: stale claims from other instances or expired
    /// leases follow the same table; never uses `reconcile_outbox`.
    pub fn reconcile_periodic(&self, now: i64) -> Result<RecoveryReport, EngineError> {
        let _gate = self.lock_gate();
        let mut report = RecoveryReport::default();
        self.recover_pass(now, false, &mut report)?;
        Ok(report)
    }

    fn recover_pass(
        &self,
        now: i64,
        boot: bool,
        report: &mut RecoveryReport,
    ) -> Result<(), EngineError> {
        let mut processed: HashSet<String> = HashSet::new();
        self.recover_pending_strict(now, report)?;
        loop {
            let claimed = self
                .store
                .read_view()
                .map_err(EngineError::Store)?
                .outbox_by_status(OutboxStatus::Claimed)
                .map_err(EngineError::Store)?;
            let next = claimed.into_iter().find(|entry| {
                (boot || self.is_stale_for_periodic(entry, now))
                    && !processed.contains(&entry.dispatch_key)
            });
            let Some(entry) = next else {
                break;
            };
            processed.insert(entry.dispatch_key.clone());
            let action = self.process_recovery_entry(&entry, now, boot)?;
            match action {
                RecoveryAction::Requeued => report.requeued += 1,
                RecoveryAction::Settled(_) => report.settled += 1,
                RecoveryAction::Uncertain => report.uncertain += 1,
                RecoveryAction::Closed => report.closed += 1,
                RecoveryAction::Skipped => {}
            }
            if !self.checkpoint(EngineCheckpoint::AfterRecoveryStep) {
                break;
            }
        }
        Ok(())
    }

    fn recover_pending_strict(
        &self,
        now: i64,
        report: &mut RecoveryReport,
    ) -> Result<(), EngineError> {
        let pending = self
            .store
            .read_view()
            .map_err(EngineError::Store)?
            .outbox_pending()
            .map_err(EngineError::Store)?;
        for entry in pending
            .into_iter()
            .filter(|e| e.effect_type == spec::EFFECT_STRICT_V2)
        {
            let dk = entry.dispatch_key.clone();
            let actor = system_actor();
            let action = self
                .store
                .write(actor, now, move |txn| {
                    let Some(ob) = txn.outbox_by_dispatch_key(&dk)? else {
                        return Ok(RecoveryAction::Skipped);
                    };
                    if ob.effect_type != spec::EFFECT_STRICT_V2
                        || ob.status != OutboxStatus::Pending
                    {
                        return Ok(RecoveryAction::Skipped);
                    }
                    if txn.is_restore_quarantined()? {
                        let audit = new_audit(
                            "effect.uncertain",
                            "outbox",
                            Some(&ob.id),
                            "uncertain",
                            None,
                        )?;
                        let _ = txn.mark_strict_uncertain(
                            &audit,
                            &dk,
                            "restore_quarantined",
                            None,
                            Some(ob.attempts),
                        );
                        return Ok(RecoveryAction::Uncertain);
                    }
                    let state = txn.strict_recovery_state(&dk)?;
                    match state {
                        patrol_store::effect::StrictRecoveryState::NeverOpenedAbsent => {
                            Ok(RecoveryAction::Skipped)
                        }
                        _ => {
                            let audit = new_audit(
                                "effect.uncertain",
                                "outbox",
                                Some(&ob.id),
                                "uncertain",
                                None,
                            )?;
                            let _ = txn.mark_strict_uncertain(
                                &audit,
                                &dk,
                                "effect_state_invalid",
                                None,
                                Some(ob.attempts),
                            );
                            Ok(RecoveryAction::Uncertain)
                        }
                    }
                })
                .unwrap_or(RecoveryAction::Skipped);
            if matches!(action, RecoveryAction::Uncertain) {
                report.uncertain += 1;
            }
        }
        Ok(())
    }

    fn process_recovery_strict(
        &self,
        entry: &OutboxEntry,
        now: i64,
        boot: bool,
    ) -> Result<RecoveryAction, EngineError> {
        let dk = entry.dispatch_key.clone();
        let claim_id = entry.claim_id.clone().unwrap_or_default();
        let fence = entry.attempts;
        let actor = system_actor();
        let key = self.blind_key.clone();
        let dk_effect = dk.clone();
        let claim_effect = claim_id.clone();
        let result = self.store.write(actor, now, move |txn| {
            let Some(ob) = txn.outbox_by_dispatch_key(&dk_effect)? else {
                return Ok(RecoveryAction::Skipped);
            };
            if ob.effect_type != spec::EFFECT_STRICT_V2
                || ob.status != OutboxStatus::Claimed
                || ob.claim_id.as_deref() != Some(claim_effect.as_str())
                || ob.attempts != fence
            {
                return Ok(RecoveryAction::Skipped);
            }
            if txn.is_restore_quarantined()? {
                let audit = new_audit(
                    "effect.uncertain",
                    "outbox",
                    Some(&ob.id),
                    "uncertain",
                    None,
                )?;
                let _ = txn.mark_strict_uncertain(
                    &audit,
                    &dk_effect,
                    "restore_quarantined",
                    Some(&claim_effect),
                    Some(fence),
                )?;
                return Ok(RecoveryAction::Uncertain);
            }
            let state = txn.strict_recovery_state(&dk_effect)?;
            match state {
                patrol_store::effect::StrictRecoveryState::NeverOpenedAbsent => {
                    if boot {
                        let audit =
                            new_audit("effect.requeue", "outbox", Some(&ob.id), "requeued", None)?;
                        txn.requeue_strict_pre_window_boot(
                            &audit,
                            &dk_effect,
                            &claim_effect,
                            fence,
                        )?;
                        Ok(RecoveryAction::Requeued)
                    } else if ob.lease_until.is_none_or(|deadline| deadline <= now) {
                        let audit =
                            new_audit("effect.requeue", "outbox", Some(&ob.id), "requeued", None)?;
                        txn.requeue_strict_pre_window(&audit, &dk_effect, &claim_effect, fence)?;
                        Ok(RecoveryAction::Requeued)
                    } else {
                        Ok(RecoveryAction::Skipped)
                    }
                }
                patrol_store::effect::StrictRecoveryState::WindowLedgerValid => {
                    let audit = new_audit(
                        "effect.confirmed",
                        "outbox",
                        Some(&ob.id),
                        "confirmed",
                        None,
                    )?;
                    let confirm =
                        txn.confirm_strict_effect(&audit, &dk_effect, &claim_effect, fence)?;
                    let exec = txn
                        .execution_by_dispatch_key(&dk_effect)?
                        .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
                    let card = txn
                        .card_by_id(&exec.card_id)?
                        .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
                    let key = key
                        .as_ref()
                        .ok_or_else(|| StoreError::Conflict("blind_key".to_string()))?;
                    let event = spec::settle_spec_execution(
                        txn,
                        &card.id,
                        &exec.id,
                        &confirm.result,
                        Some(&claim_effect),
                        now,
                        key.as_ref(),
                    )
                    .map_err(|_| StoreError::Conflict("spec_settle_failed".to_string()))?;
                    Ok(RecoveryAction::Settled(event))
                }
                patrol_store::effect::StrictRecoveryState::NotStrict => Ok(RecoveryAction::Skipped),
                other => {
                    let reason = match other {
                        patrol_store::effect::StrictRecoveryState::OriginInvalid => {
                            "origin_invalid"
                        }
                        patrol_store::effect::StrictRecoveryState::WindowInvalid => {
                            "window_invalid"
                        }
                        patrol_store::effect::StrictRecoveryState::NeverOpenedLedgerPresent => {
                            "unexpected_ledger"
                        }
                        patrol_store::effect::StrictRecoveryState::NeverOpenedIo => {
                            "ledger_indeterminate"
                        }
                        patrol_store::effect::StrictRecoveryState::WindowAbsent => {
                            "witness_missing"
                        }
                        patrol_store::effect::StrictRecoveryState::WindowLedgerInvalid => {
                            "witness_indeterminate"
                        }
                        _ => "effect_state_invalid",
                    };
                    let audit = new_audit(
                        "effect.uncertain",
                        "outbox",
                        Some(&ob.id),
                        "uncertain",
                        None,
                    )?;
                    let _ = txn.mark_strict_uncertain(
                        &audit,
                        &dk_effect,
                        reason,
                        Some(&claim_effect),
                        Some(fence),
                    )?;
                    Ok(RecoveryAction::Uncertain)
                }
            }
        });
        match result {
            Ok(action) => {
                if let RecoveryAction::Settled(Some(event)) = &action {
                    self.publish_event(event.clone());
                }
                Ok(action)
            }
            Err(StoreError::Conflict(code))
                if matches!(code.as_str(), "recovery_only" | "stale_claim") =>
            {
                Ok(RecoveryAction::Skipped)
            }
            Err(_) => {
                let dk2 = dk;
                let claim2 = claim_id;
                let actor = system_actor();
                let action = self
                    .store
                    .write(actor, now, move |txn| {
                        let Some(ob) = txn.outbox_by_dispatch_key(&dk2)? else {
                            return Ok(RecoveryAction::Skipped);
                        };
                        if ob.effect_type != spec::EFFECT_STRICT_V2
                            || ob.status != OutboxStatus::Claimed
                            || ob.claim_id.as_deref() != Some(claim2.as_str())
                            || ob.attempts != fence
                        {
                            return Ok(RecoveryAction::Skipped);
                        }
                        let audit = new_audit(
                            "effect.uncertain",
                            "outbox",
                            Some(&ob.id),
                            "uncertain",
                            None,
                        )?;
                        match txn.mark_strict_uncertain(
                            &audit,
                            &dk2,
                            "spec_settle_failed",
                            Some(&claim2),
                            Some(fence),
                        ) {
                            Ok(_) => Ok(RecoveryAction::Uncertain),
                            Err(_) => Ok(RecoveryAction::Skipped),
                        }
                    })
                    .map_err(EngineError::Store)?;
                Ok(action)
            }
        }
    }

    fn process_recovery_entry(
        &self,
        entry: &OutboxEntry,
        now: i64,
        boot: bool,
    ) -> Result<RecoveryAction, EngineError> {
        if entry.effect_type == spec::EFFECT_STRICT_V2 {
            return self.process_recovery_strict(entry, now, boot);
        }
        let dispatch_key = entry.dispatch_key.clone();
        let claim_id = entry.claim_id.clone().unwrap_or_default();
        let execution = self
            .store
            .read_view()
            .map_err(EngineError::Store)?
            .execution_by_dispatch_key(&dispatch_key)
            .map_err(EngineError::Store)?;
        let execution = match execution {
            Some(execution) => execution,
            None => {
                let audit = new_audit(
                    "engine.recover.uncertain",
                    "outbox",
                    Some(&dispatch_key),
                    "uncertain",
                    Some("execution_missing"),
                )?;
                let actor = system_actor();
                let dk = dispatch_key.clone();
                let action = self
                    .store
                    .write(actor, now, move |txn| {
                        let Some(outbox) = txn.outbox_by_dispatch_key(&dk)? else {
                            return Ok(RecoveryAction::Skipped);
                        };
                        if outbox.status != OutboxStatus::Claimed
                            || outbox.claim_id.as_deref() != Some(claim_id.as_str())
                        {
                            return Ok(RecoveryAction::Skipped);
                        }
                        txn.mark_outbox_uncertain(&audit, &dk, "execution_missing")?;
                        Ok(RecoveryAction::Uncertain)
                    })
                    .map_err(EngineError::Store)?;
                return Ok(action);
            }
        };
        let witness_state = match execution.state {
            ExecState::Running | ExecState::Collecting => self.witness.classify(&dispatch_key),
            _ => WitnessState::Absent,
        };
        let execution_id = execution.id.clone();
        let expected_state = execution.state;
        let actor = system_actor();
        let dk = dispatch_key.clone();
        let key = self.blind_key.clone();
        let action = self
            .store
            .write(actor, now, move |txn| {
                let Some(outbox) = txn.outbox_by_dispatch_key(&dk)? else {
                    return Ok(RecoveryAction::Skipped);
                };
                if outbox.status != OutboxStatus::Claimed
                    || outbox.claim_id.as_deref() != Some(claim_id.as_str())
                {
                    return Ok(RecoveryAction::Skipped);
                }
                let Some(current_exec) = txn.execution_by_dispatch_key(&dk)? else {
                    let audit = new_audit(
                        "engine.recover.uncertain",
                        "outbox",
                        Some(&dk),
                        "uncertain",
                        Some("execution_missing"),
                    )?;
                    txn.mark_outbox_uncertain(&audit, &dk, "execution_missing")?;
                    return Ok(RecoveryAction::Uncertain);
                };
                if current_exec.id != execution_id || current_exec.state != expected_state {
                    return Ok(RecoveryAction::Skipped);
                }
                match current_exec.state {
                    ExecState::Intent | ExecState::Creating | ExecState::Provisioning => {
                        let audit = new_audit(
                            "engine.recover.requeue",
                            "outbox",
                            Some(&dk),
                            "pending",
                            Some("stale_claim"),
                        )?;
                        txn.requeue_claimed_outbox(&audit, &dk, Some(&claim_id))?;
                        Ok(RecoveryAction::Requeued)
                    }
                    ExecState::Running => match witness_state {
                        WitnessState::Absent => {
                            let audit = new_audit(
                                "engine.recover.requeue",
                                "outbox",
                                Some(&dk),
                                "pending",
                                Some("witness_absent_retry"),
                            )?;
                            txn.requeue_claimed_outbox(&audit, &dk, Some(&claim_id))?;
                            Ok(RecoveryAction::Requeued)
                        }
                        WitnessState::Valid(record) => {
                            match settle_record_txn(
                                txn,
                                &execution_id,
                                ExecState::Running,
                                &claim_id,
                                &record,
                                key.as_deref(),
                            )? {
                                SettlementResult::Settled { card, .. } => {
                                    Ok(RecoveryAction::Settled(card))
                                }
                                SettlementResult::Uncertain { .. } => Ok(RecoveryAction::Uncertain),
                                SettlementResult::Stale => Ok(RecoveryAction::Skipped),
                            }
                        }
                        WitnessState::Indeterminate => {
                            match mark_uncertain_txn(
                                txn,
                                &execution_id,
                                ExecState::Running,
                                &dk,
                                Some(&claim_id),
                                "witness_indeterminate",
                            )? {
                                SettlementResult::Uncertain { .. } => Ok(RecoveryAction::Uncertain),
                                _ => Ok(RecoveryAction::Skipped),
                            }
                        }
                    },
                    ExecState::Collecting => match witness_state {
                        WitnessState::Valid(record) => {
                            match settle_record_txn(
                                txn,
                                &execution_id,
                                ExecState::Collecting,
                                &claim_id,
                                &record,
                                key.as_deref(),
                            )? {
                                SettlementResult::Settled { card, .. } => {
                                    Ok(RecoveryAction::Settled(card))
                                }
                                SettlementResult::Uncertain { .. } => Ok(RecoveryAction::Uncertain),
                                SettlementResult::Stale => Ok(RecoveryAction::Skipped),
                            }
                        }
                        WitnessState::Absent => {
                            match mark_uncertain_txn(
                                txn,
                                &execution_id,
                                ExecState::Collecting,
                                &dk,
                                Some(&claim_id),
                                "witness_missing",
                            )? {
                                SettlementResult::Uncertain { .. } => Ok(RecoveryAction::Uncertain),
                                _ => Ok(RecoveryAction::Skipped),
                            }
                        }
                        WitnessState::Indeterminate => {
                            match mark_uncertain_txn(
                                txn,
                                &execution_id,
                                ExecState::Collecting,
                                &dk,
                                Some(&claim_id),
                                "witness_indeterminate",
                            )? {
                                SettlementResult::Uncertain { .. } => Ok(RecoveryAction::Uncertain),
                                _ => Ok(RecoveryAction::Skipped),
                            }
                        }
                    },
                    ExecState::Accepted | ExecState::Failed | ExecState::Cancelled => {
                        let result = current_exec.state.as_str();
                        let audit = new_audit(
                            "engine.recover.outbox_close",
                            "outbox",
                            Some(&dk),
                            result,
                            None,
                        )?;
                        txn.settle_outbox(&audit, &dk, Some(&claim_id), result)?;
                        Ok(RecoveryAction::Closed)
                    }
                    ExecState::Uncertain => {
                        let audit = new_audit(
                            "engine.recover.uncertain",
                            "outbox",
                            Some(&dk),
                            "uncertain",
                            Some("execution_uncertain"),
                        )?;
                        txn.mark_outbox_uncertain(&audit, &dk, "execution_uncertain")?;
                        Ok(RecoveryAction::Uncertain)
                    }
                }
            })
            .map_err(EngineError::Store)?;
        if let RecoveryAction::Settled(Some(event)) = &action {
            self.publish_event(event.clone());
        }
        Ok(action)
    }

    /// Process at most one pending outbox job completely (claim, steps, witness, terminal) or stop
    /// early at a stop/abort/uncertain boundary.
    pub fn process_next(&self, now: i64) -> Result<ProcessOutcome, EngineError> {
        let Some(claim) = self.claim_next(now)? else {
            return Ok(ProcessOutcome::Idle);
        };
        if !self.checkpoint(EngineCheckpoint::AfterClaimCommit) {
            return Ok(ProcessOutcome::Aborted);
        }
        let mut state = claim.state;
        while matches!(state, ExecState::Creating | ExecState::Provisioning) {
            let (next_state, checkpoint) = if state == ExecState::Creating {
                (
                    ExecState::Provisioning,
                    EngineCheckpoint::AfterCreatingToProvisioning,
                )
            } else {
                (
                    ExecState::Running,
                    EngineCheckpoint::AfterProvisioningToRunning,
                )
            };
            let advanced = self.advance_step(&claim, state, next_state, now)?;
            match advanced {
                StepOutcome::Advanced => {}
                StepOutcome::Stopped => return Ok(ProcessOutcome::Stopped),
            }
            state = next_state;
            if !self.checkpoint(checkpoint) {
                return Ok(ProcessOutcome::Aborted);
            }
        }
        if state != ExecState::Running {
            return Ok(ProcessOutcome::Stopped);
        }

        if !self.checkpoint(EngineCheckpoint::BeforeEffectGate) {
            return Ok(ProcessOutcome::Aborted);
        }
        let _gate = self.lock_gate();
        if !self.checkpoint(EngineCheckpoint::AfterEffectGate) {
            return Ok(ProcessOutcome::Aborted);
        }
        if claim.effect_type == spec::EFFECT_STRICT_V2 {
            return self.process_strict_live(&claim, now);
        }
        let verified = self.verify_running(&claim, now)?;
        let Some(card_payload) = verified else {
            return Ok(ProcessOutcome::Stopped);
        };
        let spec_result: Option<String> = if claim.effect_type == spec::EFFECT_SPEC_FAKE {
            let key = self
                .blind_key
                .as_ref()
                .ok_or_else(|| EngineError::Invalid("blind key unavailable".to_string()))?;
            let read = self.store.read_view().map_err(EngineError::Store)?;
            let execution = read
                .execution_by_dispatch_key(&claim.dispatch_key)
                .map_err(EngineError::Store)?
                .ok_or_else(|| EngineError::Invalid("execution missing".to_string()))?;
            Some(
                spec::spec_plan_for_execution(&read, &execution.card_id, &claim.execution_id, key)
                    .map_err(|_| EngineError::Invalid("spec plan failed".to_string()))?,
            )
        } else {
            None
        };
        let plan_result = match (&spec_result, claim.effect_type.as_str()) {
            (Some(result), _) => result.clone(),
            (None, _) => patrol_engine::plan(&claim.dispatch_key, &card_payload).result,
        };
        let publication = match self.witness.publish(
            &claim.dispatch_key,
            &claim.execution_id,
            &plan_result,
            self.hooks.as_ref(),
        ) {
            Ok(outcome) => outcome,
            Err(_) => {
                let _ = self.mark_live_uncertain(
                    &claim,
                    ExecState::Running,
                    "witness_publish_failed",
                    now,
                )?;
                return Ok(ProcessOutcome::Uncertain {
                    dispatch_key: claim.dispatch_key.clone(),
                    reason: "witness_publish_failed".to_string(),
                });
            }
        };
        let record = match publication {
            PublishOutcome::Aborted => return Ok(ProcessOutcome::Aborted),
            PublishOutcome::Indeterminate => {
                let _ = self.mark_live_uncertain(
                    &claim,
                    ExecState::Running,
                    "witness_indeterminate",
                    now,
                )?;
                return Ok(ProcessOutcome::Uncertain {
                    dispatch_key: claim.dispatch_key.clone(),
                    reason: "witness_indeterminate".to_string(),
                });
            }
            PublishOutcome::Published(record) | PublishOutcome::ExistingValid(record) => record,
        };

        if !self.commit_running_to_collecting(&claim, now)? {
            return Ok(ProcessOutcome::Stopped);
        }
        if !self.checkpoint(EngineCheckpoint::AfterRunningToCollecting) {
            return Ok(ProcessOutcome::Aborted);
        }

        let terminal = self.live_terminal(&claim, &record, now)?;
        drop(_gate);
        if !self.checkpoint(EngineCheckpoint::AfterTerminalCommit) {
            return Ok(ProcessOutcome::Aborted);
        }
        Ok(terminal)
    }

    fn process_strict_live(
        &self,
        claim: &ClaimWork,
        now: i64,
    ) -> Result<ProcessOutcome, EngineError> {
        let key = self
            .blind_key
            .as_ref()
            .ok_or_else(|| EngineError::Invalid("blind key unavailable".to_string()))?;
        let read = self.store.read_view().map_err(EngineError::Store)?;
        let execution = read
            .execution_by_dispatch_key(&claim.dispatch_key)
            .map_err(EngineError::Store)?
            .ok_or_else(|| EngineError::Invalid("execution missing".to_string()))?;
        let plan_result =
            spec::spec_plan_for_execution(&read, &execution.card_id, &claim.execution_id, key)
                .map_err(|_| EngineError::Invalid("spec plan failed".to_string()))?;
        let expected_sha = patrol_store::sha256_hex(plan_result.as_bytes());
        let dk = claim.dispatch_key.clone();
        let claim_id = claim.claim_id.clone();
        let fence = claim.fence;
        let expected_for_open = expected_sha.clone();
        let actor = system_actor();
        let open_result = self.store.write(actor, now, move |txn| {
            let audit = new_audit("effect.window_opened", "outbox", None, "open", None)?;
            txn.open_effect_window(&audit, &dk, &claim_id, fence, &expected_for_open)?;
            txn.strict_ledger_bytes(&dk, &claim_id, fence)
        });
        let ledger_bytes = match open_result {
            Ok(bytes) => bytes,
            Err(StoreError::Conflict(code))
                if matches!(
                    code.as_str(),
                    "recovery_only" | "stale_claim" | "card_not_running" | "strict_not_running"
                ) =>
            {
                return Ok(ProcessOutcome::Stopped);
            }
            Err(_) => {
                let _ = self.mark_live_uncertain(
                    claim,
                    ExecState::Running,
                    "effect_window_failed",
                    now,
                )?;
                return Ok(ProcessOutcome::Uncertain {
                    dispatch_key: claim.dispatch_key.clone(),
                    reason: "effect_window_failed".to_string(),
                });
            }
        };
        let publication =
            self.witness
                .publish_v2(&claim.dispatch_key, &ledger_bytes, self.hooks.as_ref());
        match publication {
            Ok(PublishOutcomeV2::Published) | Ok(PublishOutcomeV2::ExistingValid) => {}
            Ok(PublishOutcomeV2::Aborted) => {
                return Ok(ProcessOutcome::Aborted);
            }
            Ok(PublishOutcomeV2::Indeterminate) | Err(_) => {
                let _ = self.mark_live_uncertain(
                    claim,
                    ExecState::Running,
                    "witness_indeterminate",
                    now,
                )?;
                return Ok(ProcessOutcome::Uncertain {
                    dispatch_key: claim.dispatch_key.clone(),
                    reason: "witness_indeterminate".to_string(),
                });
            }
        }
        if !self.checkpoint(EngineCheckpoint::AfterRunningToCollecting) {
            return Ok(ProcessOutcome::Aborted);
        }
        let actor = system_actor();
        let dk = claim.dispatch_key.clone();
        let execution_id = claim.execution_id.clone();
        let claim_id = claim.claim_id.clone();
        let key = self.blind_key.clone();
        let settle_result = self.store.write(actor, now, move |txn| {
            let audit = new_audit("effect.confirmed", "outbox", None, "confirmed", None)?;
            let confirm = txn.confirm_strict_effect(&audit, &dk, &claim_id, fence)?;
            let exec = txn
                .execution_by_dispatch_key(&dk)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
            let card = txn
                .card_by_id(&exec.card_id)?
                .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
            let key = key
                .as_ref()
                .ok_or_else(|| StoreError::Conflict("blind_key".to_string()))?;
            let event = spec::settle_spec_execution(
                txn,
                &card.id,
                &exec.id,
                &confirm.result,
                Some(&claim_id),
                now,
                key.as_ref(),
            )
            .map_err(|_| StoreError::Conflict("spec_settle_failed".to_string()))?;
            Ok((confirm, event))
        });
        let (confirm, event) = match settle_result {
            Ok(value) => value,
            Err(_) => {
                let _ =
                    self.mark_live_uncertain(claim, ExecState::Running, "spec_settle_failed", now)?;
                return Ok(ProcessOutcome::Uncertain {
                    dispatch_key: claim.dispatch_key.clone(),
                    reason: "spec_settle_failed".to_string(),
                });
            }
        };
        if let Some(event) = event {
            self.publish_event(event);
        }
        if !self.checkpoint(EngineCheckpoint::AfterTerminalCommit) {
            return Ok(ProcessOutcome::Aborted);
        }
        let outcome = if confirm.result.contains("\"outcome\":\"succeeded\"")
            || confirm.result.contains("\"outcome\": \"succeeded\"")
            || confirm.result.contains("\"outcome\":\"scored\"")
            || confirm.result.contains("\"outcome\": \"scored\"")
        {
            "accepted"
        } else {
            "failed"
        };
        Ok(ProcessOutcome::Completed {
            dispatch_key: claim.dispatch_key.clone(),
            execution_id,
            state: outcome.to_string(),
            result: confirm.result,
        })
    }

    fn claim_next(&self, now: i64) -> Result<Option<ClaimWork>, EngineError> {
        let _gate = self.lock_gate();
        // Idle workers must not queue an empty write transaction every poll: a read-only WAL
        // check avoids blocking the single writer behind an external SQLite writer lock while
        // preserving `effect_gate -> Store::write` when there is actual pending outbox work.
        let pending = self
            .store
            .read_view()
            .map_err(EngineError::Store)?
            .outbox_pending()
            .map_err(EngineError::Store)?;
        if pending.is_empty() {
            return Ok(None);
        }
        if !self.checkpoint(EngineCheckpoint::BeforeClaimWrite) {
            return Ok(None);
        }
        let claim_id = self.next_claim_id();
        let lease_ms = self.lease_ms;
        let actor = system_actor();
        let claim = self
            .store
            .write(actor, now, move |txn| {
                let pending = txn.outbox_pending()?;
                for entry in pending {
                    let Some(execution) = txn.execution_by_dispatch_key(&entry.dispatch_key)?
                    else {
                        continue;
                    };
                    if !matches!(
                        execution.state,
                        ExecState::Intent
                            | ExecState::Creating
                            | ExecState::Provisioning
                            | ExecState::Running
                    ) {
                        continue;
                    }
                    if entry.effect_type == spec::EFFECT_STRICT_V2 {
                        let claim_audit =
                            new_audit("effect.claim", "outbox", Some(&entry.id), "claimed", None)?;
                        match txn.claim_strict_effect(&claim_audit, &entry.id, &claim_id, lease_ms)
                        {
                            Ok(claimed) => {
                                let state = if execution.state == ExecState::Intent {
                                    ExecState::Creating
                                } else {
                                    execution.state
                                };
                                return Ok(Some(ClaimWork {
                                    dispatch_key: entry.dispatch_key,
                                    execution_id: execution.id,
                                    claim_id: claim_id.clone(),
                                    fence: claimed.attempts,
                                    state,
                                    effect_type: entry.effect_type,
                                }));
                            }
                            Err(StoreError::Conflict(code))
                                if matches!(
                                    code.as_str(),
                                    "recovery_only"
                                        | "strict_not_claimable"
                                        | "card_not_running"
                                        | "origin_invalid"
                                        | "window_already_open"
                                ) =>
                            {
                                continue;
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    let claim_audit =
                        new_audit("engine.outbox.claim", "outbox", Some(&entry.id), "ok", None)?;
                    let claimed = txn.claim_outbox(&claim_audit, &entry.id, &claim_id, lease_ms)?;
                    let state = if execution.state == ExecState::Intent {
                        let step_audit = new_audit(
                            "engine.execution",
                            "execution",
                            Some(&execution.id),
                            "creating",
                            None,
                        )?;
                        txn.update_execution(
                            &step_audit,
                            ExecutionUpdate {
                                id: execution.id.clone(),
                                expected_state: ExecState::Intent,
                                state: ExecState::Creating,
                                result_status: None,
                                candidate_sha: None,
                            },
                        )?;
                        ExecState::Creating
                    } else {
                        execution.state
                    };
                    return Ok(Some(ClaimWork {
                        dispatch_key: entry.dispatch_key,
                        execution_id: execution.id,
                        claim_id: claim_id.clone(),
                        fence: claimed.attempts,
                        state,
                        effect_type: entry.effect_type,
                    }));
                }
                Ok(None)
            })
            .map_err(EngineError::Store)?;
        Ok(claim)
    }

    fn advance_step(
        &self,
        claim: &ClaimWork,
        from: ExecState,
        to: ExecState,
        now: i64,
    ) -> Result<StepOutcome, EngineError> {
        let _gate = self.lock_gate();
        let actor = system_actor();
        let dispatch_key = claim.dispatch_key.clone();
        let execution_id = claim.execution_id.clone();
        let claim_id = claim.claim_id.clone();
        let strict = claim.effect_type == spec::EFFECT_STRICT_V2;
        let fence = claim.fence;
        let result = self
            .store
            .write(actor, now, move |txn| {
                let Some(outbox) = txn.outbox_by_dispatch_key(&dispatch_key)? else {
                    return Ok(StepOutcome::Stopped);
                };
                if outbox.status != OutboxStatus::Claimed
                    || outbox.claim_id.as_deref() != Some(claim_id.as_str())
                {
                    return Ok(StepOutcome::Stopped);
                }
                let Some(execution) = txn.execution_by_dispatch_key(&dispatch_key)? else {
                    return Ok(StepOutcome::Stopped);
                };
                if execution.id != execution_id || execution.state != from {
                    return Ok(StepOutcome::Stopped);
                }
                let Some(card) = txn.card_by_id(&execution.card_id)? else {
                    return Ok(StepOutcome::Stopped);
                };
                if card.state == patrol_store::CardState::Stopped {
                    return Ok(StepOutcome::Stopped);
                }
                if strict {
                    let step_audit = new_audit(
                        "engine.execution",
                        "execution",
                        Some(&execution_id),
                        to.as_str(),
                        None,
                    )?;
                    match txn.advance_strict_execution(
                        &step_audit,
                        &dispatch_key,
                        &claim_id,
                        fence,
                        from,
                        to,
                    ) {
                        Ok(_) => Ok(StepOutcome::Advanced),
                        Err(StoreError::StaleClaim) | Err(StoreError::Conflict(_)) => {
                            Ok(StepOutcome::Stopped)
                        }
                        Err(error) => Err(error),
                    }
                } else {
                    let _ = update_execution_txn(txn, &execution_id, from, to, None)?;
                    Ok(StepOutcome::Advanced)
                }
            })
            .map_err(EngineError::Store)?;
        Ok(result)
    }

    fn verify_running(&self, claim: &ClaimWork, now: i64) -> Result<Option<String>, EngineError> {
        let actor = system_actor();
        let dispatch_key = claim.dispatch_key.clone();
        let execution_id = claim.execution_id.clone();
        let claim_id = claim.claim_id.clone();
        let result = self
            .store
            .write(actor, now, move |txn| {
                let Some(outbox) = txn.outbox_by_dispatch_key(&dispatch_key)? else {
                    return Ok(None);
                };
                if outbox.status != OutboxStatus::Claimed
                    || outbox.claim_id.as_deref() != Some(claim_id.as_str())
                {
                    return Ok(None);
                }
                let Some(execution) = txn.execution_by_dispatch_key(&dispatch_key)? else {
                    return Ok(None);
                };
                if execution.id != execution_id || execution.state != ExecState::Running {
                    return Ok(None);
                }
                let Some(card) = txn.card_by_id(&execution.card_id)? else {
                    return Ok(None);
                };
                if card.state != patrol_store::CardState::Running {
                    return Ok(None);
                }
                Ok(Some(card.payload))
            })
            .map_err(EngineError::Store)?;
        Ok(result)
    }

    fn commit_running_to_collecting(
        &self,
        claim: &ClaimWork,
        now: i64,
    ) -> Result<bool, EngineError> {
        let actor = system_actor();
        let dispatch_key = claim.dispatch_key.clone();
        let execution_id = claim.execution_id.clone();
        let claim_id = claim.claim_id.clone();
        let committed = self
            .store
            .write(actor, now, move |txn| {
                let Some(outbox) = txn.outbox_by_dispatch_key(&dispatch_key)? else {
                    return Ok(false);
                };
                if outbox.status != OutboxStatus::Claimed
                    || outbox.claim_id.as_deref() != Some(claim_id.as_str())
                {
                    return Ok(false);
                }
                let Some(execution) = txn.execution_by_dispatch_key(&dispatch_key)? else {
                    return Ok(false);
                };
                if execution.id != execution_id || execution.state != ExecState::Running {
                    return Ok(false);
                }
                let Some(card) = txn.card_by_id(&execution.card_id)? else {
                    return Ok(false);
                };
                if card.state != patrol_store::CardState::Running {
                    return Ok(false);
                }
                let _ = update_execution_txn(
                    txn,
                    &execution_id,
                    ExecState::Running,
                    ExecState::Collecting,
                    None,
                )?;
                Ok(true)
            })
            .map_err(EngineError::Store)?;
        Ok(committed)
    }

    fn live_terminal(
        &self,
        claim: &ClaimWork,
        record: &WitnessRecord,
        now: i64,
    ) -> Result<ProcessOutcome, EngineError> {
        let actor = system_actor();
        let dispatch_key = claim.dispatch_key.clone();
        let execution_id = claim.execution_id.clone();
        let claim_id = claim.claim_id.clone();
        let record = record.clone();
        let key = self.blind_key.clone();
        let spec_job = claim.effect_type == spec::EFFECT_SPEC_FAKE;
        let result = self
            .store
            .write(actor, now, move |txn| {
                let settled = settle_record_txn(
                    txn,
                    &execution_id,
                    ExecState::Collecting,
                    &claim_id,
                    &record,
                    key.as_deref(),
                )?;
                let outcome = if spec_job {
                    Some(patrol_engine::FakeOutcome::Accepted)
                } else {
                    patrol_engine::outcome_from_result(&record.dispatch_key, &record.result)
                };
                Ok(match settled {
                    SettlementResult::Settled { result, card } => (
                        ProcessOutcome::Completed {
                            dispatch_key,
                            execution_id,
                            state: outcome
                                .map(|value| value.as_str().to_string())
                                .unwrap_or_else(|| "uncertain".to_string()),
                            result,
                        },
                        card,
                    ),
                    SettlementResult::Uncertain { reason } => (
                        ProcessOutcome::Uncertain {
                            dispatch_key,
                            reason,
                        },
                        None,
                    ),
                    SettlementResult::Stale => (ProcessOutcome::Stopped, None),
                })
            })
            .map_err(EngineError::Store)?;
        if let Some(event) = result.1 {
            self.publish_event(event);
        }
        Ok(result.0)
    }

    fn mark_live_uncertain(
        &self,
        claim: &ClaimWork,
        expected_state: ExecState,
        reason: &str,
        now: i64,
    ) -> Result<bool, EngineError> {
        let actor = system_actor();
        let dispatch_key = claim.dispatch_key.clone();
        let execution_id = claim.execution_id.clone();
        let claim_id = claim.claim_id.clone();
        let reason = reason.to_string();
        let strict = claim.effect_type == spec::EFFECT_STRICT_V2;
        let fence = claim.fence;
        let result = self
            .store
            .write(actor, now, move |txn| {
                if strict {
                    let audit = new_audit("effect.uncertain", "outbox", None, &reason, None)?;
                    txn.mark_strict_uncertain(
                        &audit,
                        &dispatch_key,
                        &reason,
                        Some(&claim_id),
                        Some(fence),
                    )?;
                    return Ok(true);
                }
                match mark_uncertain_txn(
                    txn,
                    &execution_id,
                    expected_state,
                    &dispatch_key,
                    Some(&claim_id),
                    &reason,
                )? {
                    SettlementResult::Uncertain { .. } => Ok(true),
                    _ => Ok(false),
                }
            })
            .map_err(EngineError::Store)?;
        Ok(result)
    }
}

enum StepOutcome {
    Advanced,
    Stopped,
}
