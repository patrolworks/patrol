//! Minimal synchronous `RuntimePort` prepared for R3.1 `runtime/1`.
//!
//! **Stability: unstable until the R3.1 approach fixes the runtime/1 contract.** The port is
//! synchronous/poll-based with explicit caller-injected deadlines; it has no async runtime, no
//! filesystem/network/process I/O and no hidden clock read. The fake adapter lives in the shell
//! (`patrol-server`) and reuses the existing deterministic fake plan/outcome.

use crate::{FakeOutcome, FakePlan};

/// Stability marker for readers/adapters.
pub const RUNTIME_PORT_STABILITY: &str = "unstable until R3.1 runtime/1";

/// Closed runtime backend identity reported on tickets/receipts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeBackend {
    pub name: String,
    pub version: String,
}

impl RuntimeBackend {
    pub fn fake() -> Self {
        Self {
            name: crate::FAKE_HARNESS.to_string(),
            version: "1".to_string(),
        }
    }

    pub fn is_valid(&self) -> bool {
        !self.name.is_empty()
            && self.name.len() <= 64
            && !self.version.is_empty()
            && self.version.len() <= 64
            && self
                .name
                .bytes()
                .chain(self.version.bytes())
                .all(|byte| byte.is_ascii_graphic() && byte != 0)
    }
}

/// Request to start/resume a fake/runtime ticket. `deadline_ms` is an absolute injected
/// deadline (strictly after `now_ms` at start time).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeStartRequest {
    pub dispatch_key: String,
    pub execution_id: String,
    pub card_id: String,
    pub attempt: i64,
    /// Opaque fake task payload (bounded); real runtime/1 will carry a typed task reference.
    pub payload: String,
    pub deadline_ms: i64,
}

/// Typed runtime ticket. `ticket_id` is derived deterministically by the adapter for the fake
/// backend; the port contract only requires non-empty identifiers and exact receipt binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeTicket {
    pub ticket_id: String,
    pub dispatch_key: String,
    pub execution_id: String,
    pub card_id: String,
    pub attempt: i64,
    pub backend: RuntimeBackend,
    pub issued_at_ms: i64,
    pub deadline_ms: i64,
}

/// Closed runtime outcome; no silent fallback to another backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeOutcome {
    Accepted,
    Failed,
    Cancelled,
    Uncertain,
}

impl RuntimeOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            RuntimeOutcome::Accepted => "accepted",
            RuntimeOutcome::Failed => "failed",
            RuntimeOutcome::Cancelled => "cancelled",
            RuntimeOutcome::Uncertain => "uncertain",
        }
    }
}

/// Typed receipt bound to the exact ticket/execution and backend identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeReceipt {
    pub ticket_id: String,
    pub dispatch_key: String,
    pub execution_id: String,
    pub backend: RuntimeBackend,
    pub outcome: RuntimeOutcome,
    pub result: String,
    pub completed_at_ms: i64,
}

/// Result of polling a ticket with an injected timestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimePollResult {
    Pending,
    Completed(RuntimeReceipt),
    TimedOut,
}

/// Reason a runtime ticket is being stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeStopReason {
    StopCommand,
    LeaseExpired,
    CancelBeforePublish,
}

/// Result of stopping a ticket (idempotent for already terminal tickets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeStopResult {
    Stopped(RuntimeReceipt),
    AlreadyTerminal(RuntimeReceipt),
    NotFound,
}

/// Reconciliation outcome after a crash/restart, without claiming unproven absence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeReconcileOutcome {
    NotFound,
    InProgress(RuntimeTicket),
    Completed(RuntimeReceipt),
    Uncertain(RuntimeReceipt),
}

/// Closed runtime-port errors (no paths, credentials or backend internals).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimePortError {
    InvalidRequest,
    InvalidTicket,
    TicketMismatch,
    InvalidDeadline,
    BackendUnsupported,
    Internal,
}

impl RuntimePortError {
    pub const fn code(self) -> &'static str {
        match self {
            RuntimePortError::InvalidRequest => "invalid_request",
            RuntimePortError::InvalidTicket => "invalid_ticket",
            RuntimePortError::TicketMismatch => "ticket_mismatch",
            RuntimePortError::InvalidDeadline => "invalid_deadline",
            RuntimePortError::BackendUnsupported => "backend_unsupported",
            RuntimePortError::Internal => "internal",
        }
    }
}

/// Minimal synchronous runtime port. Implementations do their own I/O outside the engine core;
/// the engine only calls the trait boundary through shells/adapters.
pub trait RuntimePort: Send + Sync {
    fn start(
        &self,
        request: &RuntimeStartRequest,
        now_ms: i64,
    ) -> Result<RuntimeTicket, RuntimePortError>;

    fn poll(
        &self,
        ticket: &RuntimeTicket,
        now_ms: i64,
    ) -> Result<RuntimePollResult, RuntimePortError>;

    fn stop(
        &self,
        ticket: &RuntimeTicket,
        reason: RuntimeStopReason,
        now_ms: i64,
    ) -> Result<RuntimeStopResult, RuntimePortError>;

    fn reconcile(
        &self,
        dispatch_key: &str,
        execution_id: &str,
        now_ms: i64,
    ) -> Result<RuntimeReconcileOutcome, RuntimePortError>;
}

/// Pure validation for start requests and explicit deadlines.
pub fn validate_start_request(
    request: &RuntimeStartRequest,
    now_ms: i64,
) -> Result<(), RuntimePortError> {
    if request.dispatch_key.is_empty()
        || request.dispatch_key.len() > 512
        || request.execution_id.is_empty()
        || request.execution_id.len() > 256
        || request.card_id.is_empty()
        || request.card_id.len() > 256
        || request.attempt < 0
        || request.payload.len() > 64 * 1024
    {
        return Err(RuntimePortError::InvalidRequest);
    }
    if request.deadline_ms <= now_ms {
        return Err(RuntimePortError::InvalidDeadline);
    }
    Ok(())
}

/// Pure ticket validation (shape/bounds, no I/O).
pub fn validate_ticket(ticket: &RuntimeTicket) -> Result<(), RuntimePortError> {
    if ticket.ticket_id.is_empty()
        || ticket.ticket_id.len() > 256
        || ticket.dispatch_key.is_empty()
        || ticket.execution_id.is_empty()
        || ticket.card_id.is_empty()
        || ticket.attempt < 0
        || !ticket.backend.is_valid()
    {
        return Err(RuntimePortError::InvalidTicket);
    }
    if ticket.deadline_ms <= ticket.issued_at_ms {
        return Err(RuntimePortError::InvalidDeadline);
    }
    Ok(())
}

/// Pure receipt/ticket binding validation.
pub fn validate_receipt(
    ticket: &RuntimeTicket,
    receipt: &RuntimeReceipt,
) -> Result<(), RuntimePortError> {
    validate_ticket(ticket)?;
    if receipt.ticket_id != ticket.ticket_id
        || receipt.dispatch_key != ticket.dispatch_key
        || receipt.execution_id != ticket.execution_id
        || receipt.backend != ticket.backend
    {
        return Err(RuntimePortError::TicketMismatch);
    }
    if receipt.result.is_empty() || receipt.result.len() > 8192 {
        return Err(RuntimePortError::InvalidRequest);
    }
    if receipt.outcome == RuntimeOutcome::Uncertain && receipt.result.trim().is_empty() {
        return Err(RuntimePortError::InvalidRequest);
    }
    Ok(())
}

/// Pure deadline classification for poll/stop decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeDeadlineState {
    BeforeDeadline,
    AtOrAfterDeadline,
}

pub fn decide_runtime_deadline(
    ticket: &RuntimeTicket,
    now_ms: i64,
) -> Result<RuntimeDeadlineState, RuntimePortError> {
    validate_ticket(ticket)?;
    if now_ms >= ticket.deadline_ms {
        Ok(RuntimeDeadlineState::AtOrAfterDeadline)
    } else {
        Ok(RuntimeDeadlineState::BeforeDeadline)
    }
}

/// Pure outcome mapping from the existing deterministic fake plan. No I/O/clock/network.
pub fn fake_runtime_plan(dispatch_key: &str, card_payload: &str) -> FakePlan {
    crate::plan(dispatch_key, card_payload)
}

pub fn fake_runtime_outcome(plan: &FakePlan) -> RuntimeOutcome {
    match plan.outcome {
        FakeOutcome::Accepted => RuntimeOutcome::Accepted,
        FakeOutcome::Failed => RuntimeOutcome::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket() -> RuntimeTicket {
        RuntimeTicket {
            ticket_id: "ticket-1".to_string(),
            dispatch_key: "dk-1".to_string(),
            execution_id: "exec-1".to_string(),
            card_id: "card-1".to_string(),
            attempt: 0,
            backend: RuntimeBackend::fake(),
            issued_at_ms: 100,
            deadline_ms: 200,
        }
    }

    #[test]
    fn ticket_receipt_and_deadline_decisions_are_typed_and_strict() {
        let request = RuntimeStartRequest {
            dispatch_key: "dk-1".to_string(),
            execution_id: "exec-1".to_string(),
            card_id: "card-1".to_string(),
            attempt: 0,
            payload: "{}".to_string(),
            deadline_ms: 200,
        };
        assert_eq!(validate_start_request(&request, 100), Ok(()));
        assert_eq!(
            validate_start_request(&request, 200),
            Err(RuntimePortError::InvalidDeadline)
        );
        assert_eq!(
            validate_start_request(
                &RuntimeStartRequest {
                    dispatch_key: String::new(),
                    ..request.clone()
                },
                100
            ),
            Err(RuntimePortError::InvalidRequest)
        );
        let ticket = ticket();
        assert_eq!(validate_ticket(&ticket), Ok(()));
        assert_eq!(
            decide_runtime_deadline(&ticket, 199),
            Ok(RuntimeDeadlineState::BeforeDeadline)
        );
        assert_eq!(
            decide_runtime_deadline(&ticket, 200),
            Ok(RuntimeDeadlineState::AtOrAfterDeadline)
        );
        let mut receipt = RuntimeReceipt {
            ticket_id: ticket.ticket_id.clone(),
            dispatch_key: ticket.dispatch_key.clone(),
            execution_id: ticket.execution_id.clone(),
            backend: ticket.backend.clone(),
            outcome: RuntimeOutcome::Accepted,
            result: "fake:accepted:dk-1".to_string(),
            completed_at_ms: 200,
        };
        assert_eq!(validate_receipt(&ticket, &receipt), Ok(()));
        receipt.execution_id = "other".to_string();
        assert_eq!(
            validate_receipt(&ticket, &receipt),
            Err(RuntimePortError::TicketMismatch)
        );
        receipt.execution_id = ticket.execution_id.clone();
        receipt.result.clear();
        assert_eq!(
            validate_receipt(&ticket, &receipt),
            Err(RuntimePortError::InvalidRequest)
        );
        assert_eq!(RUNTIME_PORT_STABILITY, "unstable until R3.1 runtime/1");
    }

    #[test]
    fn fake_runtime_plan_reuses_existing_deterministic_outcome() {
        let accepted = fake_runtime_plan("card:spec:a0:fake", "{}");
        assert_eq!(fake_runtime_outcome(&accepted), RuntimeOutcome::Accepted);
        let failed = fake_runtime_plan("card:spec:a0:fake", r#"{"fake_outcome":"failed"}"#);
        assert_eq!(fake_runtime_outcome(&failed), RuntimeOutcome::Failed);
        assert_eq!(failed.result, "fake:failed:card:spec:a0:fake");
    }
}
