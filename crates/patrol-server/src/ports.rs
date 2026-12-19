//! Composition/adapters for the pure `patrol-engine` ports.
//!
//! Only the server shell owns SQLite (`Store::write`/`WriteTxn`), `patrol.lock`, `effect_gate`,
//! filesystem witness/evidence I/O and tokio/HTTP transport. This module provides the concrete
//! `Clock`, `EventSink` and unstable `RuntimePort` fake adapters plus closed conversion helpers
//! for engine decisions. No engine code can reach these implementations inside a transaction.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use patrol_engine::clock::Clock;
use patrol_engine::decisions::effect::StrictRecoveryDecision;
use patrol_engine::decisions::recovery::LegacyRecoveryPhase;
use patrol_engine::decisions::spec::{SpecEventKind, SpecEventVisibility, SpecExecutionStage};
use patrol_engine::events::{EngineCardEvent, EventSink};
use patrol_engine::runtime::{
    decide_runtime_deadline, fake_runtime_outcome, fake_runtime_plan, validate_receipt,
    validate_start_request, validate_ticket, RuntimeBackend, RuntimeDeadlineState,
    RuntimePollResult, RuntimePort, RuntimePortError, RuntimeReceipt, RuntimeReconcileOutcome,
    RuntimeStartRequest, RuntimeStopReason, RuntimeStopResult, RuntimeTicket,
};
use patrol_store::effect::{
    NeverOpenedLedgerObservation, OpenWindowLedgerObservation, StrictRecoveryObservation,
};
use patrol_store::{CardEventKind, CardEventVisibility, ExecState, Stage};

use crate::events::{CardEvent, EventHub};

/// System wall-clock adapter for the injected `Clock` port. Engine code never calls this.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        crate::server::system_now_ms()
    }
}

impl EventSink for EventHub {
    fn emit(&self, event: EngineCardEvent) {
        self.publish(CardEvent::new(event.card_id, event.version));
    }
}

/// Server-side conversion from the pure spec event decision to store column enums.
pub fn map_spec_event(
    decision: patrol_engine::decisions::spec::SpecEventDecision,
) -> (CardEventVisibility, CardEventKind) {
    let visibility = match decision.visibility {
        SpecEventVisibility::BlindPublic => CardEventVisibility::BlindPublic,
        SpecEventVisibility::Public => CardEventVisibility::Public,
    };
    let kind = match decision.kind {
        SpecEventKind::StateTransition => CardEventKind::StateTransition,
        SpecEventKind::Barrier => CardEventKind::Barrier,
        SpecEventKind::Reveal => CardEventKind::Reveal,
        SpecEventKind::Collective => CardEventKind::Collective,
    };
    (visibility, kind)
}

/// Store observation -> pure engine observation; policy stays in the engine classifier.
pub fn map_strict_observation(
    observation: StrictRecoveryObservation,
) -> patrol_engine::decisions::effect::StrictEffectObservation {
    use patrol_engine::decisions::effect::{
        NeverOpenedLedgerObservation as EngineNever, OpenWindowLedgerObservation as EngineWindow,
        StrictEffectObservation as EngineObservation,
    };
    match observation {
        StrictRecoveryObservation::NotStrict => EngineObservation::NotStrict,
        StrictRecoveryObservation::OriginInvalid => EngineObservation::OriginInvalid,
        StrictRecoveryObservation::WindowInvalid => EngineObservation::WindowInvalid,
        StrictRecoveryObservation::NeverOpened(observation) => {
            EngineObservation::NeverOpened(match observation {
                NeverOpenedLedgerObservation::Absent => EngineNever::Absent,
                NeverOpenedLedgerObservation::Present => EngineNever::Present,
                NeverOpenedLedgerObservation::IoError => EngineNever::IoError,
            })
        }
        StrictRecoveryObservation::WindowOpen(observation) => {
            EngineObservation::WindowOpen(match observation {
                OpenWindowLedgerObservation::Absent => EngineWindow::Absent,
                OpenWindowLedgerObservation::Valid => EngineWindow::Valid,
                OpenWindowLedgerObservation::Forged => EngineWindow::Forged,
                OpenWindowLedgerObservation::IoError => EngineWindow::IoError,
            })
        }
    }
}

pub fn classify_strict_observation(
    observation: StrictRecoveryObservation,
) -> StrictRecoveryDecision {
    patrol_engine::decisions::effect::classify_strict_recovery(map_strict_observation(observation))
}

/// Server execution state -> pure legacy recovery phase.
pub fn map_legacy_recovery_phase(state: ExecState) -> LegacyRecoveryPhase {
    match state {
        ExecState::Intent | ExecState::Creating | ExecState::Provisioning => {
            LegacyRecoveryPhase::PreRun
        }
        ExecState::Running => LegacyRecoveryPhase::Running,
        ExecState::Collecting => LegacyRecoveryPhase::Collecting,
        ExecState::Accepted => LegacyRecoveryPhase::Accepted,
        ExecState::Failed => LegacyRecoveryPhase::Failed,
        ExecState::Cancelled => LegacyRecoveryPhase::Cancelled,
        ExecState::Uncertain => LegacyRecoveryPhase::Uncertain,
    }
}

pub fn map_spec_execution_stage(stage: Stage) -> SpecExecutionStage {
    match stage {
        Stage::Spec => SpecExecutionStage::Producer,
        Stage::SpecReview | Stage::Plan | Stage::PlanReview | Stage::Build | Stage::BuildReview => {
            SpecExecutionStage::Review
        }
    }
}

/// Deterministic in-memory fake `RuntimePort` for the existing fake engine outcome.
///
/// Stability: **unstable until R3.1 runtime/1**. It performs no filesystem/network/process I/O,
/// uses explicit injected deadlines and validates ticket/receipt binding on every call. Real
/// runtime adapters will replace this adapter without changing the synchronous port shape.
#[derive(Debug, Default)]
pub struct FakeRuntimePort {
    state: Mutex<BTreeMap<(String, String), FakeRuntimeState>>,
}

#[derive(Clone, Debug)]
struct FakeRuntimeState {
    ticket: RuntimeTicket,
    payload: String,
    receipt: Option<RuntimeReceipt>,
}

impl FakeRuntimePort {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_state(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(String, String), FakeRuntimeState>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn fake_ticket_id(dispatch_key: &str, execution_id: &str) -> String {
    let digest = patrol_store::sha256_hex(
        format!("patrol-fake-runtime-v1\0{dispatch_key}\0{execution_id}").as_bytes(),
    );
    format!("fake-{}", &digest[..32])
}

impl RuntimePort for FakeRuntimePort {
    fn start(
        &self,
        request: &RuntimeStartRequest,
        now_ms: i64,
    ) -> Result<RuntimeTicket, RuntimePortError> {
        validate_start_request(request, now_ms)?;
        let ticket = RuntimeTicket {
            ticket_id: fake_ticket_id(&request.dispatch_key, &request.execution_id),
            dispatch_key: request.dispatch_key.clone(),
            execution_id: request.execution_id.clone(),
            card_id: request.card_id.clone(),
            attempt: request.attempt,
            backend: RuntimeBackend::fake(),
            issued_at_ms: now_ms,
            deadline_ms: request.deadline_ms,
        };
        validate_ticket(&ticket)?;
        let key = (ticket.dispatch_key.clone(), ticket.execution_id.clone());
        let mut state = self.lock_state();
        if let Some(existing) = state.get(&key) {
            let same_request = existing.payload == request.payload
                && existing.ticket.card_id == ticket.card_id
                && existing.ticket.attempt == ticket.attempt
                && existing.ticket.deadline_ms == ticket.deadline_ms
                && existing.ticket.backend == ticket.backend;
            if same_request {
                return Ok(existing.ticket.clone());
            }
            return Err(RuntimePortError::TicketMismatch);
        }
        state.insert(
            key,
            FakeRuntimeState {
                ticket: ticket.clone(),
                payload: request.payload.clone(),
                receipt: None,
            },
        );
        Ok(ticket)
    }

    fn poll(
        &self,
        ticket: &RuntimeTicket,
        now_ms: i64,
    ) -> Result<RuntimePollResult, RuntimePortError> {
        validate_ticket(ticket)?;
        let key = (ticket.dispatch_key.clone(), ticket.execution_id.clone());
        let mut state = self.lock_state();
        let Some(entry) = state.get_mut(&key) else {
            return Err(RuntimePortError::InvalidTicket);
        };
        if entry.ticket.ticket_id != ticket.ticket_id
            || entry.ticket.backend != ticket.backend
            || entry.ticket.deadline_ms != ticket.deadline_ms
        {
            return Err(RuntimePortError::TicketMismatch);
        }
        if let Some(receipt) = &entry.receipt {
            validate_receipt(&entry.ticket, receipt)?;
            return Ok(RuntimePollResult::Completed(receipt.clone()));
        }
        match decide_runtime_deadline(&entry.ticket, now_ms)? {
            RuntimeDeadlineState::BeforeDeadline => Ok(RuntimePollResult::Pending),
            RuntimeDeadlineState::AtOrAfterDeadline => {
                let plan = fake_runtime_plan(&entry.ticket.dispatch_key, &entry.payload);
                let receipt = RuntimeReceipt {
                    ticket_id: entry.ticket.ticket_id.clone(),
                    dispatch_key: entry.ticket.dispatch_key.clone(),
                    execution_id: entry.ticket.execution_id.clone(),
                    backend: entry.ticket.backend.clone(),
                    outcome: fake_runtime_outcome(&plan),
                    result: plan.result,
                    completed_at_ms: now_ms,
                };
                validate_receipt(&entry.ticket, &receipt)?;
                entry.receipt = Some(receipt.clone());
                Ok(RuntimePollResult::Completed(receipt))
            }
        }
    }

    fn stop(
        &self,
        ticket: &RuntimeTicket,
        _reason: RuntimeStopReason,
        now_ms: i64,
    ) -> Result<RuntimeStopResult, RuntimePortError> {
        validate_ticket(ticket)?;
        let key = (ticket.dispatch_key.clone(), ticket.execution_id.clone());
        let mut state = self.lock_state();
        let Some(entry) = state.get_mut(&key) else {
            return Ok(RuntimeStopResult::NotFound);
        };
        if entry.ticket.ticket_id != ticket.ticket_id || entry.ticket.backend != ticket.backend {
            return Err(RuntimePortError::TicketMismatch);
        }
        if let Some(receipt) = &entry.receipt {
            validate_receipt(&entry.ticket, receipt)?;
            return Ok(RuntimeStopResult::AlreadyTerminal(receipt.clone()));
        }
        let receipt = RuntimeReceipt {
            ticket_id: entry.ticket.ticket_id.clone(),
            dispatch_key: entry.ticket.dispatch_key.clone(),
            execution_id: entry.ticket.execution_id.clone(),
            backend: entry.ticket.backend.clone(),
            outcome: patrol_engine::runtime::RuntimeOutcome::Cancelled,
            result: format!("fake:cancelled:{}", entry.ticket.dispatch_key),
            completed_at_ms: now_ms,
        };
        validate_receipt(&entry.ticket, &receipt)?;
        entry.receipt = Some(receipt.clone());
        Ok(RuntimeStopResult::Stopped(receipt))
    }

    fn reconcile(
        &self,
        dispatch_key: &str,
        execution_id: &str,
        now_ms: i64,
    ) -> Result<RuntimeReconcileOutcome, RuntimePortError> {
        if dispatch_key.is_empty() || execution_id.is_empty() {
            return Err(RuntimePortError::InvalidRequest);
        }
        let key = (dispatch_key.to_string(), execution_id.to_string());
        let mut state = self.lock_state();
        let Some(entry) = state.get_mut(&key) else {
            return Ok(RuntimeReconcileOutcome::NotFound);
        };
        if let Some(receipt) = &entry.receipt {
            validate_receipt(&entry.ticket, receipt)?;
            return Ok(RuntimeReconcileOutcome::Completed(receipt.clone()));
        }
        match decide_runtime_deadline(&entry.ticket, now_ms)? {
            RuntimeDeadlineState::BeforeDeadline => {
                Ok(RuntimeReconcileOutcome::InProgress(entry.ticket.clone()))
            }
            RuntimeDeadlineState::AtOrAfterDeadline => {
                let receipt = RuntimeReceipt {
                    ticket_id: entry.ticket.ticket_id.clone(),
                    dispatch_key: entry.ticket.dispatch_key.clone(),
                    execution_id: entry.ticket.execution_id.clone(),
                    backend: entry.ticket.backend.clone(),
                    outcome: patrol_engine::runtime::RuntimeOutcome::Uncertain,
                    result: "runtime_deadline_expired".to_string(),
                    completed_at_ms: now_ms,
                };
                validate_receipt(&entry.ticket, &receipt)?;
                entry.receipt = Some(receipt.clone());
                Ok(RuntimeReconcileOutcome::Uncertain(receipt))
            }
        }
    }
}

/// Fake runtime port shared by engine tests/adapters; kept behind `Arc` for trait-object use.
pub type SharedRuntimePort = Arc<dyn RuntimePort>;

pub fn fake_runtime_port() -> SharedRuntimePort {
    Arc::new(FakeRuntimePort::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start_request() -> RuntimeStartRequest {
        RuntimeStartRequest {
            dispatch_key: "card-1:spec:a0:fake".to_string(),
            execution_id: "exec-1".to_string(),
            card_id: "card-1".to_string(),
            attempt: 0,
            payload: "{}".to_string(),
            deadline_ms: 200,
        }
    }

    #[test]
    fn fake_runtime_port_handles_tickets_receipts_deadline_stop_and_reconcile() {
        let port = FakeRuntimePort::new();
        let request = start_request();
        let ticket = port.start(&request, 100).unwrap();
        assert_eq!(ticket.backend, RuntimeBackend::fake());
        assert_eq!(ticket.issued_at_ms, 100);
        assert_eq!(ticket.deadline_ms, 200);
        assert!(ticket.ticket_id.starts_with("fake-"));
        assert_eq!(
            port.start(&request, 101).unwrap(),
            port.start(&request, 100).unwrap(),
            "same ticket deterministic"
        );
        assert_eq!(port.poll(&ticket, 199).unwrap(), RuntimePollResult::Pending);
        assert_eq!(
            port.reconcile(&request.dispatch_key, &request.execution_id, 150)
                .unwrap(),
            RuntimeReconcileOutcome::InProgress(ticket.clone())
        );
        // At the explicit deadline the poll completes deterministically via the fake plan.
        let completed = match port.poll(&ticket, 200).unwrap() {
            RuntimePollResult::Completed(receipt) => receipt,
            other => panic!("unexpected poll: {other:?}"),
        };
        assert_eq!(
            completed.outcome,
            patrol_engine::runtime::RuntimeOutcome::Accepted
        );
        assert_eq!(completed.result, "fake:accepted:card-1:spec:a0:fake");
        assert_eq!(completed.completed_at_ms, 200);
        assert_eq!(
            port.reconcile(&request.dispatch_key, &request.execution_id, 201)
                .unwrap(),
            RuntimeReconcileOutcome::Completed(completed.clone())
        );
        assert_eq!(
            port.stop(&ticket, RuntimeStopReason::StopCommand, 202)
                .unwrap(),
            RuntimeStopResult::AlreadyTerminal(completed)
        );
        // Failed fake outcome also maps without I/O.
        let failed_request = RuntimeStartRequest {
            dispatch_key: "card-2:spec:a0:fake".to_string(),
            execution_id: "exec-2".to_string(),
            card_id: "card-2".to_string(),
            payload: r#"{"fake_outcome":"failed"}"#.to_string(),
            deadline_ms: 400,
            ..request.clone()
        };
        let failed_ticket = port.start(&failed_request, 300).unwrap();
        let failed = match port.poll(&failed_ticket, 400).unwrap() {
            RuntimePollResult::Completed(receipt) => receipt,
            other => panic!("unexpected poll: {other:?}"),
        };
        assert_eq!(
            failed.outcome,
            patrol_engine::runtime::RuntimeOutcome::Failed
        );
        // Stop before completion, idempotent stop, and reconcile after stopping.
        let cancelled_request = RuntimeStartRequest {
            dispatch_key: "card-3:spec:a0:fake".to_string(),
            execution_id: "exec-3".to_string(),
            card_id: "card-3".to_string(),
            deadline_ms: 500,
            ..request.clone()
        };
        let cancelled_ticket = port.start(&cancelled_request, 400).unwrap();
        let stopped = match port
            .stop(&cancelled_ticket, RuntimeStopReason::LeaseExpired, 450)
            .unwrap()
        {
            RuntimeStopResult::Stopped(receipt) => receipt,
            other => panic!("unexpected stop: {other:?}"),
        };
        assert_eq!(
            stopped.outcome,
            patrol_engine::runtime::RuntimeOutcome::Cancelled
        );
        assert_eq!(
            port.stop(&cancelled_ticket, RuntimeStopReason::LeaseExpired, 460)
                .unwrap(),
            RuntimeStopResult::AlreadyTerminal(stopped.clone())
        );
        assert_eq!(
            port.reconcile(
                &cancelled_request.dispatch_key,
                &cancelled_request.execution_id,
                470
            )
            .unwrap(),
            RuntimeReconcileOutcome::Completed(stopped)
        );
        // Unknown reconcile is NotFound; deadline expiry without poll is Uncertain, never absent.
        assert_eq!(
            port.reconcile("missing", "exec-missing", 500).unwrap(),
            RuntimeReconcileOutcome::NotFound
        );
        let expired_request = RuntimeStartRequest {
            dispatch_key: "card-4:spec:a0:fake".to_string(),
            execution_id: "exec-4".to_string(),
            card_id: "card-4".to_string(),
            deadline_ms: 600,
            ..request.clone()
        };
        let _expired_ticket = port.start(&expired_request, 500).unwrap();
        match port
            .reconcile(
                &expired_request.dispatch_key,
                &expired_request.execution_id,
                700,
            )
            .unwrap()
        {
            RuntimeReconcileOutcome::Uncertain(receipt) => {
                assert_eq!(
                    receipt.outcome,
                    patrol_engine::runtime::RuntimeOutcome::Uncertain
                );
                assert_eq!(receipt.result, "runtime_deadline_expired");
            }
            other => panic!("unexpected reconcile: {other:?}"),
        }
    }

    #[test]
    fn fake_runtime_port_rejects_invalid_deadline_and_mismatched_ticket() {
        let port = FakeRuntimePort::new();
        let request = start_request();
        assert_eq!(
            port.start(&request, 200).unwrap_err(),
            RuntimePortError::InvalidDeadline
        );
        let ticket = port.start(&request, 100).unwrap();
        let mut wrong = ticket.clone();
        wrong.backend.version = String::new();
        assert_eq!(
            port.poll(&wrong, 150).unwrap_err(),
            RuntimePortError::InvalidTicket
        );
        let mut wrong_id = ticket.clone();
        wrong_id.ticket_id = "fake-other".to_string();
        assert_eq!(
            port.poll(&wrong_id, 150).unwrap_err(),
            RuntimePortError::TicketMismatch
        );
        assert_eq!(
            port.stop(&ticket, RuntimeStopReason::StopCommand, 150)
                .unwrap()
                .clone(),
            {
                let receipt = RuntimeReceipt {
                    ticket_id: ticket.ticket_id.clone(),
                    dispatch_key: ticket.dispatch_key.clone(),
                    execution_id: ticket.execution_id.clone(),
                    backend: ticket.backend.clone(),
                    outcome: patrol_engine::runtime::RuntimeOutcome::Cancelled,
                    result: format!("fake:cancelled:{}", ticket.dispatch_key),
                    completed_at_ms: 150,
                };
                RuntimeStopResult::Stopped(receipt)
            }
        );
    }

    #[test]
    fn server_clock_and_event_sink_adapters_preserve_contract() {
        let clock = SystemClock;
        assert!(clock.now_ms() > 0);
        let fixed = patrol_engine::clock::FixedClock::new(42);
        assert_eq!(fixed.now_ms(), 42);
        let hub = EventHub::new();
        let mut receiver = hub.subscribe();
        hub.emit(EngineCardEvent::new("card-1", 7));
        assert_eq!(receiver.try_recv().unwrap(), CardEvent::new("card-1", 7));
        assert_eq!(
            map_spec_event(patrol_engine::decisions::spec::SpecEventDecision {
                visibility: SpecEventVisibility::Public,
                kind: SpecEventKind::StateTransition,
            }),
            (CardEventVisibility::Public, CardEventKind::StateTransition)
        );
        assert_eq!(
            map_legacy_recovery_phase(ExecState::Running),
            LegacyRecoveryPhase::Running
        );
        let decision = classify_strict_observation(StrictRecoveryObservation::NeverOpened(
            NeverOpenedLedgerObservation::IoError,
        ));
        assert_eq!(decision, StrictRecoveryDecision::NeverOpenedIo);
    }
}
