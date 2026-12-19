//! Typed write transactions: structural ActorContext + AuditRecord, CAS, requests, outbox,
//! artifacts, selections/approvals, credentials and audit-only denial commits.

use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension, Row};
use sha2::{Digest, Sha256};

use crate::error::map_sqlite;
use crate::model::{
    is_sha256_hex, ActorContext, AddCardOutcome, Approval, Artifact, ArtifactMeta, AuditEntry,
    AuditRecord, Card, CardEventKind, CardEventRecord, CardEventVisibility, CardUpdate, Execution,
    ExecutionUpdate, NewApproval, NewArtifact, NewCard, NewExecution, NewFirstAdmin, NewOutbox,
    NewProblem, NewQuota, NewQuotaClosure, NewQuotaHold, NewReceipt, NewScore, NewSelection,
    NewSession, NewToken, NewUser, OutboxEntry, OutboxResolution, OutboxStatus, Problem, Quota,
    QuotaClosure, QuotaHold, Receipt, RequestInput, RequestOutcome, RequestRecord, Score,
    Selection, Session, Token, User, UserRole,
};
use crate::read::{
    approval_from_row, artifact_meta_from_row, audit_from_row, card_from_row, execution_from_row,
    fetch_active_admin_count, fetch_active_admin_count_excluding, fetch_session_active_by_hash,
    fetch_session_active_by_id, fetch_session_by_hash, fetch_session_by_id,
    fetch_sessions_for_user, fetch_token_active_by_hash, fetch_token_active_by_id,
    fetch_token_by_hash, fetch_token_by_id, fetch_tokens_for_user, fetch_user_by_id,
    fetch_user_by_username, fetch_users_by_disabled, outbox_from_row, problem_from_row,
    quota_closure_from_row, quota_from_row, quota_hold_from_row, receipt_from_row,
    request_from_row, score_from_row, selection_from_row, session_from_row, token_from_row,
    user_from_row, validate_hash_lookup, APPROVAL_COLUMNS, ARTIFACT_META_COLUMNS, AUDIT_COLUMNS,
    CARD_COLUMNS, EXECUTION_COLUMNS, OUTBOX_COLUMNS, PROBLEM_COLUMNS, QUOTA_CLOSURE_COLUMNS,
    QUOTA_COLUMNS, QUOTA_HOLD_COLUMNS, RECEIPT_COLUMNS, REQUEST_COLUMNS, SCORE_COLUMNS,
    SELECTION_COLUMNS, SESSION_COLUMNS, TOKEN_COLUMNS, USER_COLUMNS,
};
use crate::{Store, StoreError, TOUCH_INTERVAL_MS};

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub(crate) fn sql_error(error: rusqlite::Error) -> StoreError {
    let extended = error.sqlite_extended_error_code();
    match map_sqlite(error) {
        StoreError::Constraint(message) => match extended {
            Some(rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY) => StoreError::NotFound(message),
            Some(rusqlite::ffi::SQLITE_CONSTRAINT_CHECK)
            | Some(rusqlite::ffi::SQLITE_CONSTRAINT_NOTNULL)
            | Some(rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER) => StoreError::Validation(message),
            Some(rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE)
            | Some(rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY) => StoreError::Conflict(message),
            _ => StoreError::Conflict(message),
        },
        other => other,
    }
}

fn validation(message: &str) -> StoreError {
    StoreError::Validation(message.to_string())
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), StoreError> {
    if value.is_empty() {
        return Err(StoreError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_card_key(key: &str) -> Result<(), StoreError> {
    if key.is_empty() || key.trim() != key || key.chars().any(char::is_whitespace) {
        return Err(validation(
            "card key must be non-empty without whitespace characters",
        ));
    }
    Ok(())
}

fn validate_hash(field: &str, hash: &str) -> Result<(), StoreError> {
    if !is_sha256_hex(hash) {
        return Err(StoreError::Validation(format!(
            "{field} must be lowercase SHA-256 hex"
        )));
    }
    Ok(())
}

fn validate_attempt_and_retry(
    attempt: Option<i64>,
    infra_retry: Option<i64>,
) -> Result<(), StoreError> {
    if attempt.is_some_and(|value| value < 0) {
        return Err(validation("attempt must be non-negative"));
    }
    if infra_retry.is_some_and(|value| value < 0) {
        return Err(validation("infra_retry must be non-negative"));
    }
    Ok(())
}

pub(crate) fn fetch_card(conn: &Connection, id: &str) -> Result<Option<Card>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {CARD_COLUMNS} FROM cards WHERE id = ?1"),
        params![id],
        card_from_row,
    )
}

pub(crate) fn fetch_execution(
    conn: &Connection,
    id: &str,
) -> Result<Option<Execution>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {EXECUTION_COLUMNS} FROM executions WHERE id = ?1"),
        params![id],
        execution_from_row,
    )
}

fn fetch_request_by_id(conn: &Connection, id: &str) -> Result<Option<RequestRecord>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {REQUEST_COLUMNS} FROM requests WHERE id = ?1"),
        params![id],
        request_from_row,
    )
}

pub(crate) fn fetch_outbox_by_id(
    conn: &Connection,
    id: &str,
) -> Result<Option<OutboxEntry>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {OUTBOX_COLUMNS} FROM outbox WHERE id = ?1"),
        params![id],
        outbox_from_row,
    )
}

pub(crate) fn fetch_outbox_by_key(
    conn: &Connection,
    dispatch_key: &str,
) -> Result<Option<OutboxEntry>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {OUTBOX_COLUMNS} FROM outbox WHERE dispatch_key = ?1"),
        params![dispatch_key],
        outbox_from_row,
    )
}

fn fetch_selection(conn: &Connection, id: &str) -> Result<Option<Selection>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {SELECTION_COLUMNS} FROM selections WHERE id = ?1"),
        params![id],
        selection_from_row,
    )
}

fn fetch_approval_for_selection(
    conn: &Connection,
    selection_id: &str,
) -> Result<Option<Approval>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {APPROVAL_COLUMNS} FROM approvals WHERE selection_id = ?1 ORDER BY created_at, id LIMIT 1"),
        params![selection_id],
        approval_from_row,
    )
}

fn fetch_user(conn: &Connection, id: &str) -> Result<Option<User>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {USER_COLUMNS} FROM users WHERE id = ?1"),
        params![id],
        user_from_row,
    )
}

fn fetch_session(conn: &Connection, id: &str) -> Result<Option<Session>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {SESSION_COLUMNS} FROM sessions WHERE id = ?1"),
        params![id],
        session_from_row,
    )
}

fn fetch_token(conn: &Connection, id: &str) -> Result<Option<Token>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {TOKEN_COLUMNS} FROM tokens WHERE id = ?1"),
        params![id],
        token_from_row,
    )
}

fn fetch_quota_hold(conn: &Connection, id: &str) -> Result<Option<QuotaHold>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {QUOTA_HOLD_COLUMNS} FROM quota_holds WHERE id = ?1"),
        params![id],
        quota_hold_from_row,
    )
}

fn validate_execution_card(
    conn: &Connection,
    execution_id: &str,
    card_id: &str,
    link_name: &str,
) -> Result<Execution, StoreError> {
    let execution = fetch_execution(conn, execution_id)?
        .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
    if execution.card_id != card_id {
        return Err(StoreError::Conflict(format!(
            "{link_name} execution_id does not belong to card"
        )));
    }
    Ok(execution)
}

fn id_string_from_row(row: &Row<'_>) -> rusqlite::Result<String> {
    row.get(0)
}

pub(crate) fn insert_audit(
    conn: &Connection,
    actor: &ActorContext,
    now: i64,
    audit: &AuditRecord,
) -> Result<(), StoreError> {
    actor.validate()?;
    audit.validate()?;
    conn.execute(
        "INSERT INTO audit_log (id, actor_id, actor_kind, session_or_token_id, action, target_type, target_id, repo, card_version, request_id, result, reason, origin, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
        params![
            audit.id,
            actor.actor_id,
            actor.actor_kind.as_str(),
            actor.session_or_token_id,
            audit.action,
            audit.target_type,
            audit.target_id,
            actor.repo,
            audit.card_version,
            actor.request_id,
            audit.result,
            audit.reason,
            actor.origin.as_str(),
            now
        ],
    )
    .map_err(sql_error)?;
    Ok(())
}

fn audit_with_version(audit: &AuditRecord, version: i64) -> AuditRecord {
    let mut effective = audit.clone();
    if effective.card_version.is_none() {
        effective.card_version = Some(version);
    }
    effective
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingCardEvent {
    card_id: String,
    version: i64,
    repo: String,
    visibility: CardEventVisibility,
    kind: CardEventKind,
}

impl PendingCardEvent {
    fn merge(&mut self, visibility: CardEventVisibility, kind: CardEventKind) {
        if visibility == CardEventVisibility::Public {
            self.visibility = CardEventVisibility::Public;
        }
        if kind.priority() > self.kind.priority() {
            self.kind = kind;
        }
    }
}

fn flush_pending_events(
    conn: &Connection,
    now: i64,
    pending: &[PendingCardEvent],
) -> Result<Vec<CardEventRecord>, StoreError> {
    let mut out = Vec::with_capacity(pending.len());
    for event in pending {
        let cursor_id = crate::rand::random_16()?;
        conn.execute(
            "INSERT INTO card_events (card_id, version, cursor_id, visibility, kind, repo, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                event.card_id,
                event.version,
                cursor_id.as_slice(),
                event.visibility.as_str(),
                event.kind.as_str(),
                event.repo,
                now
            ],
        )
        .map_err(sql_error)?;
        let seq = conn.last_insert_rowid();
        out.push(CardEventRecord {
            seq,
            card_id: event.card_id.clone(),
            version: event.version,
            cursor_id,
            visibility: event.visibility,
            kind: event.kind,
            repo: event.repo.clone(),
            created_at: now,
        });
    }
    Ok(out)
}

/// Typed transaction handle. Constructed only by `Store::write`; it never exposes rusqlite types
/// and every effect method requires an `AuditRecord` alongside the transaction's `ActorContext`.
pub struct WriteTxn<'a> {
    pub(crate) conn: &'a mut Connection,
    pub(crate) actor: ActorContext,
    pub(crate) now: i64,
    pub(crate) failed: bool,
    pub(crate) state_dir: PathBuf,
    uid: u32,
    pending_events: Vec<PendingCardEvent>,
}

impl WriteTxn<'_> {
    pub fn actor(&self) -> &ActorContext {
        &self.actor
    }

    /// Attach a `request_id` to subsequent audit rows written through this transaction.
    pub fn set_request_id(&mut self, request_id: &str) -> Result<(), StoreError> {
        validate_non_empty("request.request_id", request_id)?;
        self.actor.request_id = Some(request_id.to_string());
        Ok(())
    }

    pub fn now(&self) -> i64 {
        self.now
    }

    pub(crate) fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub(crate) fn uid(&self) -> u32 {
        self.uid
    }

    /// Single explicit choke point for public card events. Events are staged per card in this
    /// `WriteTxn` (coalescing to one row per card/transaction at the final logical version) and
    /// flushed into `card_events` before COMMIT; rollback never creates a row. No SQL trigger is
    /// used and internal blind/score/hold/checkpoint mutations simply do not call this method.
    pub fn append_public_card_event(
        &mut self,
        card_id: &str,
        visibility: CardEventVisibility,
        kind: CardEventKind,
    ) -> Result<(), StoreError> {
        self.ensure_readable()?;
        validate_non_empty("event.card_id", card_id)?;
        let card = fetch_card(self.conn, card_id)?
            .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
        // Duplicate publication at the same logical version coalesces into one row.
        if let Some(existing) = self
            .pending_events
            .iter_mut()
            .find(|pending| pending.card_id == card.id && pending.version == card.version)
        {
            existing.merge(visibility, kind);
            return Ok(());
        }
        if visibility == CardEventVisibility::BlindPublic {
            // During a blind window only the public projection threshold is observable: a single
            // coalesced row per card/transaction at the final version.
            let mut merged = PendingCardEvent {
                card_id: card.id.clone(),
                version: card.version,
                repo: card.repo.clone(),
                visibility,
                kind,
            };
            let mut retain = Vec::with_capacity(self.pending_events.len());
            for pending in self.pending_events.drain(..) {
                if pending.card_id == card.id
                    && pending.visibility == CardEventVisibility::BlindPublic
                {
                    merged.merge(pending.visibility, pending.kind);
                } else {
                    retain.push(pending);
                }
            }
            self.pending_events = retain;
            self.pending_events.push(merged);
            return Ok(());
        }
        self.pending_events.push(PendingCardEvent {
            card_id: card.id,
            version: card.version,
            repo: card.repo,
            visibility,
            kind,
        });
        Ok(())
    }

    /// R6.3.2 A1: phase of a `spec-multi-v1` card in this transaction (blind round open, latest
    /// revealed attempt, public rework count). Non-spec cards report the default (not blind).
    pub fn spec_round_phase(
        &self,
        card_id: &str,
    ) -> Result<crate::public_capture::SpecRoundPhase, StoreError> {
        self.ensure_readable()?;
        let card = fetch_card(self.conn, card_id)?
            .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
        if card.workflow.as_deref() != Some(crate::public_capture::SPEC_WORKFLOW) {
            return Ok(crate::public_capture::SpecRoundPhase::default());
        }
        crate::public_capture::spec_round_phase(self.conn, card_id)
    }

    pub fn event_head(&self, repo: Option<&str>) -> Result<Option<CardEventRecord>, StoreError> {
        self.ensure_readable()?;
        crate::read::fetch_event_head(self.conn, repo)
    }

    pub fn stream_epoch(&self) -> Result<[u8; 16], StoreError> {
        self.ensure_readable()?;
        crate::read::fetch_stream_epoch(self.conn)
    }

    pub fn is_failed(&self) -> bool {
        self.failed
    }

    pub(crate) fn run_op<T>(
        &mut self,
        operation: impl FnOnce(&mut WriteTxn<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        if self.failed {
            return Err(StoreError::TransactionFailed);
        }
        let outcome = catch_unwind(AssertUnwindSafe(|| operation(self)));
        match outcome {
            Ok(Ok(value)) => {
                if self.failed {
                    Err(StoreError::TransactionFailed)
                } else {
                    Ok(value)
                }
            }
            Ok(Err(error)) => {
                self.failed = true;
                Err(error)
            }
            Err(payload) => {
                self.failed = true;
                resume_unwind(payload);
            }
        }
    }

    fn run_effect(
        &mut self,
        effect: impl FnOnce(&mut WriteTxn<'_>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        if self.failed {
            return Err(StoreError::TransactionFailed);
        }
        let outcome = catch_unwind(AssertUnwindSafe(|| effect(self)));
        match outcome {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                self.failed = true;
                Err(error)
            }
            Err(payload) => {
                self.failed = true;
                resume_unwind(payload);
            }
        }
    }

    fn ensure_readable(&self) -> Result<(), StoreError> {
        if self.failed {
            Err(StoreError::TransactionFailed)
        } else {
            Ok(())
        }
    }

    // ---------------- typed reads inside the write transaction ----------------

    pub fn user_by_id(&self, id: &str) -> Result<Option<User>, StoreError> {
        self.ensure_readable()?;
        fetch_user_by_id(self.conn, id)
    }

    pub fn user_by_username(&self, username: &str) -> Result<Option<User>, StoreError> {
        self.ensure_readable()?;
        fetch_user_by_username(self.conn, username)
    }

    pub fn users_by_disabled(&self, disabled: bool) -> Result<Vec<User>, StoreError> {
        self.ensure_readable()?;
        fetch_users_by_disabled(self.conn, disabled)
    }

    pub fn active_admin_count(&self) -> Result<i64, StoreError> {
        self.ensure_readable()?;
        fetch_active_admin_count(self.conn)
    }

    pub fn active_admin_count_excluding(&self, user_id: &str) -> Result<i64, StoreError> {
        self.ensure_readable()?;
        fetch_active_admin_count_excluding(self.conn, user_id)
    }

    pub fn session_by_id(&self, id: &str) -> Result<Option<Session>, StoreError> {
        self.ensure_readable()?;
        fetch_session_by_id(self.conn, id)
    }

    pub fn session_by_hash(&self, session_hash: &str) -> Result<Option<Session>, StoreError> {
        self.ensure_readable()?;
        validate_hash_lookup(session_hash)?;
        fetch_session_by_hash(self.conn, session_hash)
    }

    pub fn session_active_by_id(
        &self,
        session_id: &str,
        now: i64,
    ) -> Result<Option<Session>, StoreError> {
        self.ensure_readable()?;
        fetch_session_active_by_id(self.conn, session_id, now)
    }

    pub fn session_active_by_hash(
        &self,
        session_hash: &str,
        now: i64,
    ) -> Result<Option<Session>, StoreError> {
        self.ensure_readable()?;
        validate_hash_lookup(session_hash)?;
        fetch_session_active_by_hash(self.conn, session_hash, now)
    }

    pub fn sessions_for_user(&self, user_id: &str) -> Result<Vec<Session>, StoreError> {
        self.ensure_readable()?;
        fetch_sessions_for_user(self.conn, user_id)
    }

    pub fn token_by_id(&self, id: &str) -> Result<Option<Token>, StoreError> {
        self.ensure_readable()?;
        fetch_token_by_id(self.conn, id)
    }

    pub fn token_by_hash(&self, token_hash: &str) -> Result<Option<Token>, StoreError> {
        self.ensure_readable()?;
        validate_hash_lookup(token_hash)?;
        fetch_token_by_hash(self.conn, token_hash)
    }

    pub fn token_active_by_id(
        &self,
        token_id: &str,
        now: i64,
    ) -> Result<Option<Token>, StoreError> {
        self.ensure_readable()?;
        fetch_token_active_by_id(self.conn, token_id, now)
    }

    pub fn token_active_by_hash(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<Token>, StoreError> {
        self.ensure_readable()?;
        validate_hash_lookup(token_hash)?;
        fetch_token_active_by_hash(self.conn, token_hash, now)
    }

    pub fn tokens_for_user(&self, user_id: &str) -> Result<Vec<Token>, StoreError> {
        self.ensure_readable()?;
        fetch_tokens_for_user(self.conn, user_id)
    }

    /// Look up a request by the transaction actor's `(actor_id, request_id)` idempotency key.
    pub fn request_by_actor_request(
        &self,
        request_id: &str,
    ) -> Result<Option<RequestRecord>, StoreError> {
        self.ensure_readable()?;
        validate_non_empty("request.request_id", request_id)?;
        crate::read::query_optional(
            self.conn,
            &format!(
                "SELECT {REQUEST_COLUMNS} FROM requests WHERE actor_id = ?1 AND request_id = ?2"
            ),
            params![self.actor.actor_id, request_id],
            request_from_row,
        )
    }

    pub fn requests_for_card(&self, card_id: &str) -> Result<Vec<RequestRecord>, StoreError> {
        self.ensure_readable()?;
        crate::read::query_all(
            self.conn,
            &format!(
                "SELECT {REQUEST_COLUMNS} FROM requests WHERE card_id = ?1 ORDER BY created_at, id"
            ),
            params![card_id],
            request_from_row,
        )
    }

    /// Persist a fresh completed request row with its precomputed result inside the current
    /// transaction (no audit/no replay check; callers must pre-check the request gate first).
    pub fn insert_request_result(
        &mut self,
        input: RequestInput,
        result: &str,
    ) -> Result<RequestRecord, StoreError> {
        self.ensure_readable()?;
        validate_non_empty("request.id", &input.id)?;
        validate_non_empty("request.request_id", &input.request_id)?;
        validate_non_empty("request.action", &input.action)?;
        validate_non_empty("request.result", result)?;
        if input.card_id.is_some() != input.expected_version.is_some() {
            return Err(validation(
                "request.card_id and expected_version must be provided together",
            ));
        }
        if input.expected_version.is_some_and(|version| version < 0) {
            return Err(validation("request.expected_version must be non-negative"));
        }
        let payload_sha256 = sha256_hex(input.payload.as_bytes());
        self.conn
            .execute(
                "INSERT INTO requests (id, actor_id, request_id, payload_sha256, card_id, action, expected_version, payload, result, status, origin, created_at, completed_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'done',?10,?11,?11)",
                params![
                    input.id,
                    self.actor.actor_id,
                    input.request_id,
                    payload_sha256,
                    input.card_id,
                    input.action,
                    input.expected_version,
                    input.payload,
                    result,
                    self.actor.origin.as_str(),
                    self.now
                ],
            )
            .map_err(sql_error)?;
        fetch_request_by_id(self.conn, &input.id)?
            .ok_or_else(|| StoreError::NotFound("request".to_string()))
    }

    pub fn card_by_id(&self, id: &str) -> Result<Option<Card>, StoreError> {
        self.ensure_readable()?;
        fetch_card(self.conn, id)
    }

    pub fn card_by_repo_key(&self, repo: &str, key: &str) -> Result<Option<Card>, StoreError> {
        self.ensure_readable()?;
        crate::read::query_optional(
            self.conn,
            &format!("SELECT {CARD_COLUMNS} FROM cards WHERE repo = ?1 AND key = ?2"),
            params![repo, key],
            card_from_row,
        )
    }

    pub fn cards_by_repo(&self, repo: &str) -> Result<Vec<Card>, StoreError> {
        self.ensure_readable()?;
        crate::read::query_all(
            self.conn,
            &format!("SELECT {CARD_COLUMNS} FROM cards WHERE repo = ?1 ORDER BY key, id"),
            params![repo],
            card_from_row,
        )
    }

    pub fn executions_by_card(&self, card_id: &str) -> Result<Vec<Execution>, StoreError> {
        self.ensure_readable()?;
        crate::read::query_all(
            self.conn,
            &format!(
                "SELECT {EXECUTION_COLUMNS} FROM executions WHERE card_id = ?1 ORDER BY created_at, id"
            ),
            params![card_id],
            execution_from_row,
        )
    }

    pub fn execution_by_dispatch_key(
        &self,
        dispatch_key: &str,
    ) -> Result<Option<Execution>, StoreError> {
        self.ensure_readable()?;
        crate::read::query_optional(
            self.conn,
            &format!("SELECT {EXECUTION_COLUMNS} FROM executions WHERE dispatch_key = ?1"),
            params![dispatch_key],
            execution_from_row,
        )
    }

    pub fn outbox_by_dispatch_key(
        &self,
        dispatch_key: &str,
    ) -> Result<Option<OutboxEntry>, StoreError> {
        self.ensure_readable()?;
        fetch_outbox_by_key(self.conn, dispatch_key)
    }

    pub fn outbox_pending(&self) -> Result<Vec<OutboxEntry>, StoreError> {
        self.ensure_readable()?;
        crate::read::query_all(
            self.conn,
            &format!(
                "SELECT {OUTBOX_COLUMNS} FROM outbox WHERE status = 'pending' ORDER BY created_at, id"
            ),
            [],
            outbox_from_row,
        )
    }

    pub fn selection_by_id(&self, id: &str) -> Result<Option<Selection>, StoreError> {
        self.ensure_readable()?;
        fetch_selection(self.conn, id)
    }

    pub fn selections_for_card(&self, card_id: &str) -> Result<Vec<Selection>, StoreError> {
        self.ensure_readable()?;
        crate::read::query_all(
            self.conn,
            &format!(
                "SELECT {SELECTION_COLUMNS} FROM selections WHERE card_id = ?1 ORDER BY created_at, id"
            ),
            params![card_id],
            selection_from_row,
        )
    }

    pub fn approval_for_selection(
        &self,
        selection_id: &str,
    ) -> Result<Option<Approval>, StoreError> {
        self.ensure_readable()?;
        fetch_approval_for_selection(self.conn, selection_id)
    }

    // ---------------- cards ----------------

    pub fn create_card(&mut self, audit: &AuditRecord, card: NewCard) -> Result<Card, StoreError> {
        self.run_op(|txn| txn.create_card_inner(audit, card))
    }

    fn create_card_inner(
        &mut self,
        audit: &AuditRecord,
        card: NewCard,
    ) -> Result<Card, StoreError> {
        validate_non_empty("card.id", &card.id)?;
        validate_non_empty("card.repo", &card.repo)?;
        validate_card_key(&card.key)?;
        validate_attempt_and_retry(card.attempt, None)?;
        if card.version < 0 {
            return Err(validation("card version must be non-negative"));
        }
        if let Some(parent_id) = &card.parent_id {
            if fetch_card(self.conn, parent_id)?.is_none() {
                return Err(StoreError::NotFound("parent card".to_string()));
            }
        }
        let effective_audit = audit_with_version(audit, card.version);
        insert_audit(self.conn, &self.actor, self.now, &effective_audit)?;
        // Plain INSERT only: never INSERT OR REPLACE for cards (would bypass UPDATE triggers).
        self.conn
            .execute(
                "INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?14)",
                params![
                    card.id,
                    card.repo,
                    card.key,
                    card.parent_id,
                    card.kind.as_str(),
                    card.title,
                    card.state.as_str(),
                    card.stage.map(|stage| stage.as_str()),
                    card.attempt,
                    card.workflow,
                    card.version,
                    card.payload,
                    self.actor.actor_id,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        let created = Card {
            id: card.id,
            repo: card.repo,
            key: card.key,
            parent_id: card.parent_id,
            kind: card.kind,
            title: card.title,
            state: card.state,
            stage: card.stage,
            attempt: card.attempt,
            workflow: card.workflow,
            version: card.version,
            payload: card.payload,
            created_by: self.actor.actor_id.clone(),
            created_at: self.now,
            updated_at: self.now,
        };
        self.append_public_card_event(
            &created.id,
            CardEventVisibility::Public,
            CardEventKind::StateTransition,
        )?;
        Ok(created)
    }

    /// Atomically record an add-card request, persist its result, create the card and write one
    /// success audit row. Existing `(actor_id, request_id)` with the same action/payload hash is a
    /// replay (no writes); a divergent intent is a typed `RequestMismatch`; an existing `(repo,key)`
    /// or card id is a typed `DuplicateCard` (no writes/audit). All fresh writes share this txn.
    pub fn record_card_add(
        &mut self,
        audit: &AuditRecord,
        input: RequestInput,
        result: &str,
        card: NewCard,
    ) -> Result<AddCardOutcome, StoreError> {
        self.run_op(|txn| txn.record_card_add_inner(audit, input, result, card))
    }

    fn record_card_add_inner(
        &mut self,
        audit: &AuditRecord,
        input: RequestInput,
        result: &str,
        card: NewCard,
    ) -> Result<AddCardOutcome, StoreError> {
        audit.validate()?;
        validate_non_empty("request.id", &input.id)?;
        validate_non_empty("request.request_id", &input.request_id)?;
        validate_non_empty("request.action", &input.action)?;
        if input.card_id.is_some() || input.expected_version.is_some() {
            return Err(validation(
                "add request must not carry card_id or expected_version",
            ));
        }
        validate_non_empty("request.result", result)?;
        validate_non_empty("card.id", &card.id)?;
        validate_non_empty("card.repo", &card.repo)?;
        validate_card_key(&card.key)?;
        validate_non_empty("card.title", &card.title)?;
        validate_attempt_and_retry(card.attempt, None)?;
        if card.version < 0 {
            return Err(validation("card version must be non-negative"));
        }
        if let Some(parent_id) = &card.parent_id {
            if fetch_card(self.conn, parent_id)?.is_none() {
                return Err(StoreError::NotFound("parent card".to_string()));
            }
        }
        let payload_sha256 = sha256_hex(input.payload.as_bytes());
        if let Some(existing) = crate::read::query_optional(
            self.conn,
            &format!(
                "SELECT {REQUEST_COLUMNS} FROM requests WHERE actor_id = ?1 AND request_id = ?2"
            ),
            params![self.actor.actor_id, input.request_id],
            request_from_row,
        )? {
            let same_intent = existing.action == input.action
                && existing.card_id.is_none()
                && existing.expected_version.is_none()
                && existing.payload_sha256 == payload_sha256;
            return Ok(if same_intent {
                AddCardOutcome::Replayed(Box::new(existing))
            } else {
                AddCardOutcome::RequestMismatch
            });
        }
        if let Some(existing) = fetch_card(self.conn, &card.id)? {
            return Ok(AddCardOutcome::DuplicateCard(Box::new(existing)));
        }
        if let Some(existing) = crate::read::query_optional(
            self.conn,
            &format!("SELECT {CARD_COLUMNS} FROM cards WHERE repo = ?1 AND key = ?2"),
            params![card.repo, card.key],
            card_from_row,
        )? {
            return Ok(AddCardOutcome::DuplicateCard(Box::new(existing)));
        }
        self.conn
            .execute(
                "INSERT INTO requests (id, actor_id, request_id, payload_sha256, card_id, action, expected_version, payload, result, status, origin, created_at, completed_at) VALUES (?1,?2,?3,?4,NULL,?5,NULL,?6,?7,'done',?8,?9,?9)",
                params![
                    input.id,
                    self.actor.actor_id,
                    input.request_id,
                    payload_sha256,
                    input.action,
                    input.payload,
                    result,
                    self.actor.origin.as_str(),
                    self.now
                ],
            )
            .map_err(sql_error)?;
        self.conn
            .execute(
                "INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?14)",
                params![
                    card.id,
                    card.repo,
                    card.key,
                    card.parent_id,
                    card.kind.as_str(),
                    card.title,
                    card.state.as_str(),
                    card.stage.map(|stage| stage.as_str()),
                    card.attempt,
                    card.workflow,
                    card.version,
                    card.payload,
                    self.actor.actor_id,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        let mut request_actor = self.actor.clone();
        request_actor.request_id = Some(input.request_id.clone());
        let mut effective_audit = audit_with_version(audit, card.version);
        if effective_audit.target_id.is_none() {
            effective_audit.target_id = Some(card.id.clone());
        }
        insert_audit(self.conn, &request_actor, self.now, &effective_audit)?;
        let request = fetch_request_by_id(self.conn, &input.id)?
            .ok_or_else(|| StoreError::NotFound("request".to_string()))?;
        let created = fetch_card(self.conn, &card.id)?
            .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
        self.append_public_card_event(
            &created.id,
            CardEventVisibility::Public,
            CardEventKind::StateTransition,
        )?;
        Ok(AddCardOutcome::Created {
            request: Box::new(request),
            card: Box::new(created),
        })
    }

    pub fn update_card(
        &mut self,
        audit: &AuditRecord,
        update: CardUpdate,
    ) -> Result<Card, StoreError> {
        self.run_op(|txn| txn.update_card_inner(audit, update))
    }

    fn update_card_inner(
        &mut self,
        audit: &AuditRecord,
        update: CardUpdate,
    ) -> Result<Card, StoreError> {
        validate_attempt_and_retry(update.attempt, None)?;
        if update.expected_version < 0 {
            return Err(validation("expected_version must be non-negative"));
        }
        let new_version = update
            .expected_version
            .checked_add(1)
            .ok_or_else(|| StoreError::Conflict("card version overflow".to_string()))?;
        let changed = self
            .conn
            .execute(
                "UPDATE cards SET title = ?1, state = ?2, stage = ?3, attempt = ?4, workflow = ?5, payload = ?6, version = ?7, updated_at = ?8 WHERE id = ?9 AND version = ?10",
                params![
                    update.title,
                    update.state.as_str(),
                    update.stage.map(|stage| stage.as_str()),
                    update.attempt,
                    update.workflow,
                    update.payload,
                    new_version,
                    self.now,
                    update.id,
                    update.expected_version
                ],
            )
            .map_err(sql_error)?;
        if changed == 0 {
            let exists: Option<i64> = self
                .conn
                .query_row(
                    "SELECT version FROM cards WHERE id = ?1",
                    params![update.id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sqlite)?;
            return match exists {
                Some(_) => Err(StoreError::Conflict("card version mismatch".to_string())),
                None => Err(StoreError::NotFound("card".to_string())),
            };
        }
        let effective_audit = audit_with_version(audit, new_version);
        insert_audit(self.conn, &self.actor, self.now, &effective_audit)?;
        let updated = fetch_card(self.conn, &update.id)?
            .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
        if updated.workflow.as_deref() != Some("spec-multi-v1") {
            self.append_public_card_event(
                &updated.id,
                CardEventVisibility::Public,
                CardEventKind::StateTransition,
            )?;
        }
        Ok(updated)
    }

    // ---------------- requests / idempotency ----------------

    pub fn execute_request<F>(
        &mut self,
        audit: &AuditRecord,
        input: RequestInput,
        result: &str,
        change: Option<CardUpdate>,
        effect: F,
    ) -> Result<RequestOutcome, StoreError>
    where
        F: FnOnce(&mut WriteTxn<'_>) -> Result<(), StoreError>,
    {
        self.run_op(|txn| txn.execute_request_inner(audit, input, result, change, effect))
    }

    fn execute_request_inner<F>(
        &mut self,
        audit: &AuditRecord,
        input: RequestInput,
        result: &str,
        change: Option<CardUpdate>,
        effect: F,
    ) -> Result<RequestOutcome, StoreError>
    where
        F: FnOnce(&mut WriteTxn<'_>) -> Result<(), StoreError>,
    {
        audit.validate()?;
        validate_non_empty("request.id", &input.id)?;
        validate_non_empty("request.request_id", &input.request_id)?;
        validate_non_empty("request.action", &input.action)?;
        if let Some(card_id) = &input.card_id {
            validate_non_empty("request.card_id", card_id)?;
        }
        if input.expected_version.is_some_and(|value| value < 0) {
            return Err(validation("request.expected_version must be non-negative"));
        }
        if input.card_id.is_some() != input.expected_version.is_some() {
            return Err(validation(
                "request.card_id and expected_version must be provided together",
            ));
        }
        validate_non_empty("request.result", result)?;
        if let Some(context_request_id) = &self.actor.request_id {
            if context_request_id != &input.request_id {
                return Err(validation("actor.request_id must match request.request_id"));
            }
        }
        if let Some(change) = &change {
            match (&input.card_id, input.expected_version) {
                (Some(card_id), Some(expected_version))
                    if card_id == &change.id && expected_version == change.expected_version => {}
                _ => {
                    return Err(validation(
                        "request change must match request.card_id and expected_version",
                    ));
                }
            }
            validate_attempt_and_retry(change.attempt, None)?;
        }
        let payload_sha256 = sha256_hex(input.payload.as_bytes());
        if let Some(existing) = crate::read::query_optional(
            self.conn,
            &format!(
                "SELECT {REQUEST_COLUMNS} FROM requests WHERE actor_id = ?1 AND request_id = ?2"
            ),
            params![self.actor.actor_id, input.request_id],
            request_from_row,
        )? {
            let same_intent = existing.card_id == input.card_id
                && existing.action == input.action
                && existing.expected_version == input.expected_version
                && existing.payload_sha256 == payload_sha256;
            if !same_intent {
                return Err(StoreError::Conflict(
                    "request_id already used with a different intent".to_string(),
                ));
            }
            // Replay returns the persisted result without CAS, audit or effect closure.
            return Ok(RequestOutcome {
                request: existing,
                replayed: true,
            });
        }

        // Fresh request: optional CAS increment of the card; never replaces card payload
        // unless the caller supplied an explicit CardUpdate in `change`.
        let mut new_version: Option<i64> = None;
        if let (Some(card_id), Some(expected_version)) = (&input.card_id, input.expected_version) {
            let next = expected_version
                .checked_add(1)
                .ok_or_else(|| StoreError::Conflict("card version overflow".to_string()))?;
            let changed = if let Some(change) = &change {
                self.conn
                    .execute(
                        "UPDATE cards SET title = ?1, state = ?2, stage = ?3, attempt = ?4, workflow = ?5, payload = ?6, version = ?7, updated_at = ?8 WHERE id = ?9 AND version = ?10",
                        params![
                            change.title,
                            change.state.as_str(),
                            change.stage.map(|stage| stage.as_str()),
                            change.attempt,
                            change.workflow,
                            change.payload,
                            next,
                            self.now,
                            card_id,
                            expected_version
                        ],
                    )
                    .map_err(sql_error)?
            } else {
                self.conn
                    .execute(
                        "UPDATE cards SET version = ?1, updated_at = ?2 WHERE id = ?3 AND version = ?4",
                        params![next, self.now, card_id, expected_version],
                    )
                    .map_err(sql_error)?
            };
            if changed == 0 {
                let exists: Option<i64> = self
                    .conn
                    .query_row(
                        "SELECT version FROM cards WHERE id = ?1",
                        params![card_id],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(map_sqlite)?;
                return match exists {
                    Some(_) => Err(StoreError::Conflict("card version mismatch".to_string())),
                    None => Err(StoreError::NotFound("card".to_string())),
                };
            }
            new_version = Some(next);
        }

        self.conn
            .execute(
                "INSERT INTO requests (id, actor_id, request_id, payload_sha256, card_id, action, expected_version, payload, result, status, origin, created_at, completed_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'done',?10,?11,?11)",
                params![
                    input.id,
                    self.actor.actor_id,
                    input.request_id,
                    payload_sha256,
                    input.card_id,
                    input.action,
                    input.expected_version,
                    input.payload,
                    result,
                    self.actor.origin.as_str(),
                    self.now
                ],
            )
            .map_err(sql_error)?;
        self.run_effect(effect)?;
        if self.failed {
            return Err(StoreError::TransactionFailed);
        }
        let effective_audit = match new_version {
            Some(version) => audit_with_version(audit, version),
            None => audit.clone(),
        };
        let mut request_actor = self.actor.clone();
        request_actor.request_id = Some(input.request_id.clone());
        insert_audit(self.conn, &request_actor, self.now, &effective_audit)?;
        if new_version.is_some() {
            if let Some(card_id) = input.card_id.as_deref() {
                let card = fetch_card(self.conn, card_id)?
                    .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
                // R6.3.2 A1: spec cards are blind only while their latest round is open.
                let visibility = crate::public_capture::phase_visibility(self.conn, &card.id)?;
                self.append_public_card_event(
                    &card.id,
                    visibility,
                    CardEventKind::StateTransition,
                )?;
            }
        }
        let request = fetch_request_by_id(self.conn, &input.id)?
            .ok_or_else(|| StoreError::NotFound("request".to_string()))?;
        Ok(RequestOutcome {
            request,
            replayed: false,
        })
    }
    // ---------------- outbox ----------------

    pub fn enqueue_outbox(
        &mut self,
        audit: &AuditRecord,
        outbox: NewOutbox,
    ) -> Result<OutboxEntry, StoreError> {
        if outbox.effect_type == crate::effect::EFFECT_STRICT_V2 {
            return Err(StoreError::Conflict("strict_effect_required".to_string()));
        }
        self.run_op(|txn| txn.enqueue_outbox_inner(audit, outbox))
    }

    pub(crate) fn enqueue_outbox_inner(
        &mut self,
        audit: &AuditRecord,
        outbox: NewOutbox,
    ) -> Result<OutboxEntry, StoreError> {
        validate_non_empty("outbox.id", &outbox.id)?;
        validate_non_empty("outbox.dispatch_key", &outbox.dispatch_key)?;
        validate_non_empty("outbox.effect_type", &outbox.effect_type)?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO outbox (id, dispatch_key, effect_type, payload, status, claim_id, claimed_at, lease_until, attempts, result, created_at, updated_at) VALUES (?1,?2,?3,?4,'pending',NULL,NULL,NULL,0,NULL,?5,?5)",
                params![
                    outbox.id,
                    outbox.dispatch_key,
                    outbox.effect_type,
                    outbox.payload,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        fetch_outbox_by_id(self.conn, &outbox.id)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
    }

    pub fn claim_next_outbox(
        &mut self,
        audit: &AuditRecord,
        claim_id: &str,
        lease_ms: i64,
    ) -> Result<Option<OutboxEntry>, StoreError> {
        self.run_op(|txn| txn.claim_next_outbox_inner(audit, claim_id, lease_ms))
    }

    fn claim_next_outbox_inner(
        &mut self,
        audit: &AuditRecord,
        claim_id: &str,
        lease_ms: i64,
    ) -> Result<Option<OutboxEntry>, StoreError> {
        validate_non_empty("claim_id", claim_id)?;
        if lease_ms <= 0 {
            return Err(validation("lease_ms must be positive"));
        }
        let lease_until = self
            .now
            .checked_add(lease_ms)
            .ok_or_else(|| validation("lease deadline overflow"))?;
        audit.validate()?;
        let id: Option<String> = self
            .conn
            .query_row(
                "SELECT id FROM outbox WHERE status = 'pending' AND effect_type <> 'spec-effect-v2' ORDER BY created_at, id LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite)?;
        let Some(id) = id else {
            return Ok(None);
        };
        let changed = self
            .conn
            .execute(
                "UPDATE outbox SET status = 'claimed', claim_id = ?1, claimed_at = ?2, lease_until = ?3, attempts = attempts + 1, updated_at = ?2 WHERE id = ?4 AND status = 'pending'",
                params![claim_id, self.now, lease_until, id],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(StoreError::Conflict(
                "outbox row changed while claiming".to_string(),
            ));
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        fetch_outbox_by_id(self.conn, &id)
    }

    fn verify_current_claim(
        &self,
        dispatch_key: &str,
        claim_id: &str,
    ) -> Result<OutboxEntry, StoreError> {
        validate_non_empty("claim_id", claim_id)?;
        let entry = fetch_outbox_by_key(self.conn, dispatch_key)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
        if entry.status != OutboxStatus::Claimed {
            return Err(StoreError::Conflict(
                "outbox is not in claimed state".to_string(),
            ));
        }
        if entry.claim_id.as_deref() != Some(claim_id) {
            return Err(StoreError::StaleClaim);
        }
        match entry.lease_until {
            Some(deadline) if self.now < deadline => Ok(entry),
            _ => Err(StoreError::StaleClaim),
        }
    }

    /// Claim one specific pending outbox row (caller already checked eligibility).
    pub fn claim_outbox(
        &mut self,
        audit: &AuditRecord,
        outbox_id: &str,
        claim_id: &str,
        lease_ms: i64,
    ) -> Result<OutboxEntry, StoreError> {
        self.run_op(|txn| txn.claim_outbox_inner(audit, outbox_id, claim_id, lease_ms))
    }

    fn claim_outbox_inner(
        &mut self,
        audit: &AuditRecord,
        outbox_id: &str,
        claim_id: &str,
        lease_ms: i64,
    ) -> Result<OutboxEntry, StoreError> {
        validate_non_empty("outbox.id", outbox_id)?;
        validate_non_empty("claim_id", claim_id)?;
        if lease_ms <= 0 {
            return Err(validation("lease_ms must be positive"));
        }
        let lease_until = self
            .now
            .checked_add(lease_ms)
            .ok_or_else(|| validation("lease deadline overflow"))?;
        audit.validate()?;
        if crate::effect::is_strict_outbox_id(self, outbox_id)? {
            return Err(StoreError::Conflict("strict_effect_required".to_string()));
        }
        let changed = self
            .conn
            .execute(
                "UPDATE outbox SET status = 'claimed', claim_id = ?1, claimed_at = ?2, lease_until = ?3, attempts = attempts + 1, updated_at = ?2 WHERE id = ?4 AND status = 'pending' AND effect_type <> 'spec-effect-v2'",
                params![claim_id, self.now, lease_until, outbox_id],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(StoreError::Conflict(
                "outbox row is not pending".to_string(),
            ));
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        fetch_outbox_by_id(self.conn, outbox_id)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
    }

    /// Requeue a claimed outbox row (stale claim recovery): status pending, claim/lease/result
    /// cleared. Optional expected claim id fences against concurrent claim changes.
    pub fn requeue_claimed_outbox(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        expected_claim_id: Option<&str>,
    ) -> Result<OutboxEntry, StoreError> {
        self.run_op(|txn| txn.requeue_claimed_outbox_inner(audit, dispatch_key, expected_claim_id))
    }

    fn requeue_claimed_outbox_inner(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        expected_claim_id: Option<&str>,
    ) -> Result<OutboxEntry, StoreError> {
        audit.validate()?;
        let entry = fetch_outbox_by_key(self.conn, dispatch_key)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
        if entry.effect_type == crate::effect::EFFECT_STRICT_V2 {
            return Err(StoreError::Conflict("strict_effect_required".to_string()));
        }
        if entry.status != OutboxStatus::Claimed {
            return Err(StoreError::Conflict(
                "outbox is not in claimed state".to_string(),
            ));
        }
        if let Some(expected) = expected_claim_id {
            if entry.claim_id.as_deref() != Some(expected) {
                return Err(StoreError::StaleClaim);
            }
        }
        let changed = self
            .conn
            .execute(
                "UPDATE outbox SET status = 'pending', claim_id = NULL, claimed_at = NULL, lease_until = NULL, result = NULL, updated_at = ?1 WHERE id = ?2 AND status = 'claimed'",
                params![self.now, entry.id],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(StoreError::StaleClaim);
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        fetch_outbox_by_id(self.conn, &entry.id)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
    }

    /// Mark a pending/claimed outbox row uncertain; uncertain stays uncertain (idempotent no-op
    /// with return of current row, only audits on actual transition).
    pub fn mark_outbox_uncertain(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        reason: &str,
    ) -> Result<OutboxEntry, StoreError> {
        self.run_op(|txn| txn.mark_outbox_uncertain_inner(audit, dispatch_key, reason))
    }

    fn mark_outbox_uncertain_inner(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        reason: &str,
    ) -> Result<OutboxEntry, StoreError> {
        validate_non_empty("outbox.reason", reason)?;
        audit.validate()?;
        let entry = fetch_outbox_by_key(self.conn, dispatch_key)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
        if entry.effect_type == crate::effect::EFFECT_STRICT_V2 {
            return Err(StoreError::Conflict("strict_effect_required".to_string()));
        }
        if entry.status == OutboxStatus::Uncertain || entry.status == OutboxStatus::Done {
            return Ok(entry);
        }
        let changed = self
            .conn
            .execute(
                "UPDATE outbox SET status = 'uncertain', result = ?1, updated_at = ?2 WHERE id = ?3 AND status IN ('pending','claimed')",
                params![reason, self.now, entry.id],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(StoreError::Conflict(
                "outbox state changed while marking uncertain".to_string(),
            ));
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        fetch_outbox_by_id(self.conn, &entry.id)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
    }

    /// Close an outbox row as done. With `expected_claim_id` requires that exact current claim
    /// (live worker fence, lease still validated by `complete_outbox` is separate); with `None`
    /// allows pending/claimed settlement during recovery. Already done is returned unchanged.
    pub fn settle_outbox(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        expected_claim_id: Option<&str>,
        result: &str,
    ) -> Result<OutboxEntry, StoreError> {
        self.run_op(|txn| txn.settle_outbox_inner(audit, dispatch_key, expected_claim_id, result))
    }

    fn settle_outbox_inner(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        expected_claim_id: Option<&str>,
        result: &str,
    ) -> Result<OutboxEntry, StoreError> {
        validate_non_empty("outbox.result", result)?;
        audit.validate()?;
        let entry = fetch_outbox_by_key(self.conn, dispatch_key)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
        if entry.effect_type == crate::effect::EFFECT_STRICT_V2 {
            return Err(StoreError::Conflict("strict_effect_required".to_string()));
        }
        if let Some(expected) = expected_claim_id {
            if entry.status != OutboxStatus::Claimed || entry.claim_id.as_deref() != Some(expected)
            {
                return Err(StoreError::StaleClaim);
            }
        }
        if entry.status == OutboxStatus::Done {
            return Ok(entry);
        }
        if entry.status == OutboxStatus::Uncertain {
            return Err(StoreError::Conflict(
                "uncertain outbox requires explicit resolution".to_string(),
            ));
        }
        let changed = self
            .conn
            .execute(
                "UPDATE outbox SET status = 'done', result = ?1, updated_at = ?2 WHERE id = ?3 AND status IN ('pending','claimed')",
                params![result, self.now, entry.id],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(StoreError::Conflict(
                "outbox state changed while settling".to_string(),
            ));
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        fetch_outbox_by_id(self.conn, &entry.id)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
    }

    /// Stop cancellation: pending/claimed outbox becomes done with result "cancelled"; done and
    /// uncertain stay unchanged (stop with uncertain keeps uncertain visible/blocked).
    pub fn cancel_outbox(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        result: &str,
    ) -> Result<OutboxEntry, StoreError> {
        self.run_op(|txn| txn.cancel_outbox_inner(audit, dispatch_key, result))
    }

    fn cancel_outbox_inner(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        result: &str,
    ) -> Result<OutboxEntry, StoreError> {
        validate_non_empty("outbox.result", result)?;
        audit.validate()?;
        let entry = fetch_outbox_by_key(self.conn, dispatch_key)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
        if entry.effect_type == crate::effect::EFFECT_STRICT_V2 {
            return Err(StoreError::Conflict("strict_effect_required".to_string()));
        }
        if entry.status == OutboxStatus::Done || entry.status == OutboxStatus::Uncertain {
            return Ok(entry);
        }
        let changed = self
            .conn
            .execute(
                "UPDATE outbox SET status = 'done', result = ?1, updated_at = ?2 WHERE id = ?3 AND status IN ('pending','claimed')",
                params![result, self.now, entry.id],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(StoreError::Conflict(
                "outbox state changed while cancelling".to_string(),
            ));
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        fetch_outbox_by_id(self.conn, &entry.id)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
    }

    pub fn complete_outbox(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        claim_id: &str,
        result: &str,
    ) -> Result<OutboxEntry, StoreError> {
        self.run_op(|txn| txn.complete_outbox_inner(audit, dispatch_key, claim_id, result))
    }

    fn complete_outbox_inner(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        claim_id: &str,
        result: &str,
    ) -> Result<OutboxEntry, StoreError> {
        audit.validate()?;
        let entry = self.verify_current_claim(dispatch_key, claim_id)?;
        if entry.effect_type == crate::effect::EFFECT_STRICT_V2 {
            return Err(StoreError::Conflict("strict_effect_required".to_string()));
        }
        let changed = self
            .conn
            .execute(
                "UPDATE outbox SET status = 'done', result = ?1, updated_at = ?2 WHERE id = ?3 AND status = 'claimed' AND claim_id = ?4 AND lease_until > ?2",
                params![result, self.now, entry.id, claim_id],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(StoreError::StaleClaim);
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        fetch_outbox_by_id(self.conn, &entry.id)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
    }

    pub fn fail_outbox(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        claim_id: &str,
        reason: &str,
    ) -> Result<OutboxEntry, StoreError> {
        self.run_op(|txn| txn.fail_outbox_inner(audit, dispatch_key, claim_id, reason))
    }

    fn fail_outbox_inner(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        claim_id: &str,
        reason: &str,
    ) -> Result<OutboxEntry, StoreError> {
        audit.validate()?;
        let entry = self.verify_current_claim(dispatch_key, claim_id)?;
        if entry.effect_type == crate::effect::EFFECT_STRICT_V2 {
            return Err(StoreError::Conflict("strict_effect_required".to_string()));
        }
        let changed = self
            .conn
            .execute(
                "UPDATE outbox SET status = 'uncertain', result = ?1, updated_at = ?2 WHERE id = ?3 AND status = 'claimed' AND claim_id = ?4 AND lease_until > ?2",
                params![reason, self.now, entry.id, claim_id],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(StoreError::StaleClaim);
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        fetch_outbox_by_id(self.conn, &entry.id)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
    }

    pub fn reconcile_outbox(
        &mut self,
        audit: &AuditRecord,
    ) -> Result<Vec<OutboxEntry>, StoreError> {
        self.run_op(|txn| txn.reconcile_outbox_inner(audit))
    }

    fn reconcile_outbox_inner(
        &mut self,
        audit: &AuditRecord,
    ) -> Result<Vec<OutboxEntry>, StoreError> {
        audit.validate()?;
        let ids: Vec<String> = crate::read::query_all(
            self.conn,
            "SELECT id FROM outbox WHERE status = 'claimed' AND effect_type <> 'spec-effect-v2' AND lease_until IS NOT NULL AND lease_until <= ?1 ORDER BY id",
            params![self.now],
            id_string_from_row,
        )?;
        let mut updated = Vec::new();
        for id in &ids {
            let changed = self
                .conn
                .execute(
                    "UPDATE outbox SET status = 'uncertain', result = COALESCE(result, 'lease expired'), updated_at = ?1 WHERE id = ?2 AND status = 'claimed'",
                    params![self.now, id],
                )
                .map_err(sql_error)?;
            if changed == 1 {
                if let Some(entry) = fetch_outbox_by_id(self.conn, id)? {
                    updated.push(entry);
                }
            }
        }
        if updated.is_empty() {
            return Ok(updated);
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        Ok(updated)
    }

    pub fn resolve_uncertain(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        resolution: OutboxResolution,
    ) -> Result<OutboxEntry, StoreError> {
        self.run_op(|txn| txn.resolve_uncertain_inner(audit, dispatch_key, resolution))
    }

    fn resolve_uncertain_inner(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        resolution: OutboxResolution,
    ) -> Result<OutboxEntry, StoreError> {
        validate_non_empty("outbox.dispatch_key", dispatch_key)?;
        let entry = fetch_outbox_by_key(self.conn, dispatch_key)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
        if entry.effect_type == crate::effect::EFFECT_STRICT_V2 {
            return Err(StoreError::Conflict("strict_effect_required".to_string()));
        }
        if entry.status != OutboxStatus::Uncertain {
            return Err(StoreError::Conflict(
                "outbox is not in uncertain state".to_string(),
            ));
        }
        let changed = match resolution {
            OutboxResolution::Done { result } => self
                .conn
                .execute(
                    "UPDATE outbox SET status = 'done', result = ?1, updated_at = ?2 WHERE id = ?3 AND status = 'uncertain'",
                    params![result, self.now, entry.id],
                )
                .map_err(sql_error)?,
            OutboxResolution::Retry => self
                .conn
                .execute(
                    "UPDATE outbox SET status = 'pending', claim_id = NULL, claimed_at = NULL, lease_until = NULL, result = NULL, updated_at = ?1 WHERE id = ?2 AND status = 'uncertain'",
                    params![self.now, entry.id],
                )
                .map_err(sql_error)?,
        };
        if changed != 1 {
            return Err(StoreError::Conflict(
                "outbox resolution did not match uncertain state".to_string(),
            ));
        }
        let resolved = fetch_outbox_by_id(self.conn, &entry.id)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        Ok(resolved)
    }

    // ---------------- artifacts ----------------

    pub fn insert_artifact(
        &mut self,
        audit: &AuditRecord,
        artifact: NewArtifact,
    ) -> Result<ArtifactMeta, StoreError> {
        self.run_op(|txn| txn.insert_artifact_inner(audit, artifact))
    }

    pub(crate) fn insert_artifact_inner(
        &mut self,
        audit: &AuditRecord,
        artifact: NewArtifact,
    ) -> Result<ArtifactMeta, StoreError> {
        if matches!(
            artifact.kind.as_str(),
            "effect-origin-v2" | "effect-window-v2" | "effect-proof-v2"
        ) {
            return Err(validation(
                "effect artifacts require strict effect writer methods",
            ));
        }
        self.insert_artifact_row(audit, artifact)
    }

    pub(crate) fn insert_effect_artifact_inner(
        &mut self,
        audit: &AuditRecord,
        artifact: NewArtifact,
    ) -> Result<ArtifactMeta, StoreError> {
        if !matches!(
            artifact.kind.as_str(),
            "effect-origin-v2" | "effect-window-v2" | "effect-proof-v2"
        ) {
            return Err(validation("not an effect artifact kind"));
        }
        self.insert_artifact_row(audit, artifact)
    }

    fn insert_artifact_row(
        &mut self,
        audit: &AuditRecord,
        artifact: NewArtifact,
    ) -> Result<ArtifactMeta, StoreError> {
        validate_non_empty("artifact.id", &artifact.id)?;
        validate_non_empty("artifact.card_id", &artifact.card_id)?;
        validate_non_empty("artifact.kind", &artifact.kind)?;
        validate_hash("artifact.digest", &artifact.digest)?;
        if artifact.content.len() > crate::MAX_ARTIFACT_BYTES as usize {
            return Err(validation("artifact content exceeds 1 MiB"));
        }
        let computed = sha256_hex(&artifact.content);
        if artifact.digest != computed {
            return Err(validation("artifact digest does not match content"));
        }
        let size = artifact.content.len() as i64;
        if let Some(execution_id) = &artifact.execution_id {
            validate_execution_card(self.conn, execution_id, &artifact.card_id, "artifact")?;
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO artifacts (id, execution_id, card_id, kind, digest, sha256, size, content, metadata, created_at) VALUES (?1,?2,?3,?4,?5,?5,?6,?7,?8,?9)",
                params![
                    artifact.id,
                    artifact.execution_id,
                    artifact.card_id,
                    artifact.kind,
                    artifact.digest,
                    size,
                    artifact.content,
                    artifact.metadata,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        Ok(ArtifactMeta {
            id: artifact.id,
            execution_id: artifact.execution_id,
            card_id: artifact.card_id,
            kind: artifact.kind,
            digest: artifact.digest.clone(),
            sha256: artifact.digest,
            size,
            metadata: artifact.metadata,
            created_at: self.now,
        })
    }

    // ---------------- selections / approvals ----------------

    pub fn create_selection(
        &mut self,
        audit: &AuditRecord,
        selection: NewSelection,
    ) -> Result<Selection, StoreError> {
        self.run_op(|txn| txn.create_selection_inner(audit, selection))
    }

    fn create_selection_inner(
        &mut self,
        audit: &AuditRecord,
        selection: NewSelection,
    ) -> Result<Selection, StoreError> {
        validate_non_empty("selection.id", &selection.id)?;
        validate_non_empty("selection.card_id", &selection.card_id)?;
        validate_non_empty("selection.initiator_id", &selection.initiator_id)?;
        validate_non_empty("selection.revision", &selection.revision)?;
        validate_non_empty("selection.revision_sha256", &selection.revision_sha256)?;
        validate_non_empty("selection.digest", &selection.digest)?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO selections (id, card_id, actor_id, initiator_id, approver_id, revision, revision_sha256, digest, self_approved, created_at, updated_at) VALUES (?1,?2,?3,?4,NULL,?5,?6,?7,NULL,?8,?8)",
                params![
                    selection.id,
                    selection.card_id,
                    self.actor.actor_id,
                    selection.initiator_id,
                    selection.revision,
                    selection.revision_sha256,
                    selection.digest,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        Ok(Selection {
            id: selection.id,
            card_id: selection.card_id,
            actor_id: self.actor.actor_id.clone(),
            initiator_id: selection.initiator_id,
            approver_id: None,
            revision: selection.revision,
            revision_sha256: selection.revision_sha256,
            digest: selection.digest,
            self_approved: None,
            created_at: self.now,
            updated_at: self.now,
        })
    }
    pub fn approve_selection(
        &mut self,
        audit: &AuditRecord,
        approval: NewApproval,
    ) -> Result<Approval, StoreError> {
        self.run_op(|txn| txn.approve_selection_inner(audit, approval))
    }

    fn approve_selection_inner(
        &mut self,
        audit: &AuditRecord,
        approval: NewApproval,
    ) -> Result<Approval, StoreError> {
        validate_non_empty("approval.id", &approval.id)?;
        validate_non_empty("approval.selection_id", &approval.selection_id)?;
        validate_non_empty("approval.card_id", &approval.card_id)?;
        validate_non_empty("approval.revision", &approval.revision)?;
        validate_non_empty("approval.revision_sha256", &approval.revision_sha256)?;
        validate_non_empty("approval.digest", &approval.digest)?;
        let selection = fetch_selection(self.conn, &approval.selection_id)?
            .ok_or_else(|| StoreError::NotFound("selection".to_string()))?;
        if approval.card_id != selection.card_id
            || approval.revision != selection.revision
            || approval.revision_sha256 != selection.revision_sha256
            || approval.digest != selection.digest
        {
            return Err(StoreError::Conflict(
                "approval link does not match selection".to_string(),
            ));
        }
        if fetch_approval_for_selection(self.conn, &approval.selection_id)?.is_some()
            || selection.approver_id.is_some()
        {
            return Err(StoreError::Conflict(
                "selection is already approved".to_string(),
            ));
        }
        let approver_id = self.actor.actor_id.clone();
        let self_approved = approver_id == selection.initiator_id;
        let initiator_id = selection.initiator_id.clone();
        let self_value = if self_approved { 1_i64 } else { 0_i64 };
        self.conn
            .execute(
                "INSERT INTO approvals (id, selection_id, card_id, revision, revision_sha256, digest, initiator_id, approver_id, self_approved, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    approval.id,
                    approval.selection_id,
                    approval.card_id,
                    approval.revision,
                    approval.revision_sha256,
                    approval.digest,
                    initiator_id,
                    approver_id,
                    self_value,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        self.conn
            .execute(
                "UPDATE selections SET approver_id = ?1, self_approved = ?2, updated_at = ?3 WHERE id = ?4",
                params![
                    approver_id,
                    self_value,
                    self.now,
                    approval.selection_id
                ],
            )
            .map_err(sql_error)?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        Ok(Approval {
            id: approval.id,
            selection_id: approval.selection_id,
            card_id: approval.card_id,
            revision: approval.revision,
            revision_sha256: approval.revision_sha256,
            digest: approval.digest,
            initiator_id,
            approver_id,
            self_approved,
            created_at: self.now,
        })
    }
    // ---------------- users / sessions / tokens ----------------

    pub fn create_first_admin(
        &mut self,
        audit: &AuditRecord,
        admin: NewFirstAdmin,
    ) -> Result<User, StoreError> {
        self.run_op(|txn| txn.create_first_admin_inner(audit, admin))
    }

    fn create_first_admin_inner(
        &mut self,
        audit: &AuditRecord,
        admin: NewFirstAdmin,
    ) -> Result<User, StoreError> {
        validate_non_empty("admin.id", &admin.id)?;
        validate_non_empty("admin.username", &admin.username)?;
        validate_non_empty("admin.password_hash", &admin.password_hash)?;
        let existing_users: i64 = self
            .conn
            .query_row("SELECT count(*) FROM users", [], |row| row.get(0))
            .map_err(map_sqlite)?;
        if existing_users != 0 {
            return Err(StoreError::Conflict(
                "first admin already exists".to_string(),
            ));
        }
        self.conn
            .execute(
                "INSERT INTO users (id, username, password_hash, role, disabled_at, created_at) VALUES (?1,?2,?3,'admin',NULL,?4)",
                params![
                    admin.id,
                    admin.username,
                    admin.password_hash,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        Ok(User {
            id: admin.id,
            username: admin.username,
            password_hash: admin.password_hash,
            role: UserRole::Admin,
            disabled_at: None,
            created_at: self.now,
        })
    }

    pub fn set_user_password(
        &mut self,
        audit: &AuditRecord,
        user_id: &str,
        new_password_hash: &str,
    ) -> Result<User, StoreError> {
        self.run_op(|txn| txn.set_user_password_inner(audit, user_id, new_password_hash))
    }

    fn set_user_password_inner(
        &mut self,
        audit: &AuditRecord,
        user_id: &str,
        new_password_hash: &str,
    ) -> Result<User, StoreError> {
        validate_non_empty("user.id", user_id)?;
        validate_non_empty("user.password_hash", new_password_hash)?;
        let existing = fetch_user(self.conn, user_id)?
            .ok_or_else(|| StoreError::NotFound("user".to_string()))?;
        self.conn
            .execute(
                "UPDATE users SET password_hash = ?1 WHERE id = ?2",
                params![new_password_hash, user_id],
            )
            .map_err(sql_error)?;
        self.conn
            .execute(
                "UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                params![self.now, user_id],
            )
            .map_err(sql_error)?;
        self.conn
            .execute(
                "UPDATE tokens SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                params![self.now, user_id],
            )
            .map_err(sql_error)?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        Ok(User {
            password_hash: new_password_hash.to_string(),
            ..existing
        })
    }

    pub fn rehash_password_hash(
        &mut self,
        audit: &AuditRecord,
        user_id: &str,
        expected_old_phc: &str,
        new_phc: &str,
    ) -> Result<User, StoreError> {
        self.run_op(|txn| txn.rehash_password_hash_inner(audit, user_id, expected_old_phc, new_phc))
    }

    fn rehash_password_hash_inner(
        &mut self,
        audit: &AuditRecord,
        user_id: &str,
        expected_old_phc: &str,
        new_phc: &str,
    ) -> Result<User, StoreError> {
        validate_non_empty("user.id", user_id)?;
        validate_non_empty("user.password_hash", new_phc)?;
        let existing = fetch_user(self.conn, user_id)?
            .ok_or_else(|| StoreError::NotFound("user".to_string()))?;
        if existing.disabled_at.is_some() {
            return Err(StoreError::Denied("user is disabled".to_string()));
        }
        if existing.password_hash != expected_old_phc {
            return Err(StoreError::Conflict("password hash mismatch".to_string()));
        }
        let changed = self
            .conn
            .execute(
                "UPDATE users SET password_hash = ?1 WHERE id = ?2 AND password_hash = ?3 AND disabled_at IS NULL",
                params![new_phc, user_id, expected_old_phc],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(StoreError::Conflict("password hash changed".to_string()));
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        Ok(User {
            password_hash: new_phc.to_string(),
            ..existing
        })
    }

    pub fn create_user(&mut self, audit: &AuditRecord, user: NewUser) -> Result<User, StoreError> {
        self.run_op(|txn| txn.create_user_inner(audit, user))
    }

    fn create_user_inner(
        &mut self,
        audit: &AuditRecord,
        user: NewUser,
    ) -> Result<User, StoreError> {
        validate_non_empty("user.id", &user.id)?;
        validate_non_empty("user.username", &user.username)?;
        validate_non_empty("user.password_hash", &user.password_hash)?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO users (id, username, password_hash, role, disabled_at, created_at) VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    user.id,
                    user.username,
                    user.password_hash,
                    user.role.as_str(),
                    user.disabled_at,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        Ok(User {
            id: user.id,
            username: user.username,
            password_hash: user.password_hash,
            role: user.role,
            disabled_at: user.disabled_at,
            created_at: self.now,
        })
    }

    pub fn set_user_disabled(
        &mut self,
        audit: &AuditRecord,
        user_id: &str,
        disabled_at: Option<i64>,
    ) -> Result<User, StoreError> {
        self.run_op(|txn| txn.set_user_disabled_inner(audit, user_id, disabled_at))
    }

    fn set_user_disabled_inner(
        &mut self,
        audit: &AuditRecord,
        user_id: &str,
        disabled_at: Option<i64>,
    ) -> Result<User, StoreError> {
        let existing = fetch_user(self.conn, user_id)?
            .ok_or_else(|| StoreError::NotFound("user".to_string()))?;
        if disabled_at.is_some()
            && existing.role == UserRole::Admin
            && existing.disabled_at.is_none()
            && fetch_active_admin_count_excluding(self.conn, user_id)? == 0
        {
            return Err(StoreError::Denied(
                "cannot disable the last active admin".to_string(),
            ));
        }
        self.conn
            .execute(
                "UPDATE users SET disabled_at = ?1 WHERE id = ?2",
                params![disabled_at, user_id],
            )
            .map_err(sql_error)?;
        if disabled_at.is_some() {
            self.conn
                .execute(
                    "UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                    params![self.now, user_id],
                )
                .map_err(sql_error)?;
            self.conn
                .execute(
                    "UPDATE tokens SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                    params![self.now, user_id],
                )
                .map_err(sql_error)?;
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        Ok(User {
            disabled_at,
            ..existing
        })
    }

    pub fn disable_user(&mut self, audit: &AuditRecord, user_id: &str) -> Result<User, StoreError> {
        self.run_op(|txn| {
            let disabled_at = Some(txn.now);
            txn.set_user_disabled_inner(audit, user_id, disabled_at)
        })
    }

    pub fn set_user_role(
        &mut self,
        audit: &AuditRecord,
        user_id: &str,
        new_role: UserRole,
    ) -> Result<User, StoreError> {
        self.run_op(|txn| txn.set_user_role_inner(audit, user_id, new_role))
    }

    fn set_user_role_inner(
        &mut self,
        audit: &AuditRecord,
        user_id: &str,
        new_role: UserRole,
    ) -> Result<User, StoreError> {
        validate_non_empty("user.id", user_id)?;
        let existing = fetch_user(self.conn, user_id)?
            .ok_or_else(|| StoreError::NotFound("user".to_string()))?;
        if existing.role == new_role {
            return Err(validation("user already has this role"));
        }
        if existing.role == UserRole::Admin
            && existing.disabled_at.is_none()
            && new_role != UserRole::Admin
            && fetch_active_admin_count_excluding(self.conn, user_id)? == 0
        {
            return Err(StoreError::Denied(
                "cannot remove the last active admin".to_string(),
            ));
        }
        self.conn
            .execute(
                "UPDATE users SET role = ?1 WHERE id = ?2",
                params![new_role.as_str(), user_id],
            )
            .map_err(sql_error)?;
        self.conn
            .execute(
                "UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                params![self.now, user_id],
            )
            .map_err(sql_error)?;
        self.conn
            .execute(
                "UPDATE tokens SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                params![self.now, user_id],
            )
            .map_err(sql_error)?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        Ok(User {
            role: new_role,
            ..existing
        })
    }

    /// Create a hashed session; `expires_at` must be strictly in the future. Updating
    /// `last_seen_at` is an auth-handler concern (R1.5) and intentionally not exposed here.
    pub fn create_session(
        &mut self,
        audit: &AuditRecord,
        session: NewSession,
    ) -> Result<Session, StoreError> {
        self.run_op(|txn| txn.create_session_inner(audit, session))
    }

    fn create_session_inner(
        &mut self,
        audit: &AuditRecord,
        session: NewSession,
    ) -> Result<Session, StoreError> {
        validate_non_empty("session.id", &session.id)?;
        validate_non_empty("session.user_id", &session.user_id)?;
        validate_hash("session.session_hash", &session.session_hash)?;
        if session.expires_at <= self.now {
            return Err(validation("session.expires_at must be in the future"));
        }
        let user = fetch_user(self.conn, &session.user_id)?
            .ok_or_else(|| StoreError::NotFound("user".to_string()))?;
        if user.disabled_at.is_some() {
            return Err(StoreError::Conflict("user is disabled".to_string()));
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO sessions (id, session_hash, user_id, created_at, last_seen_at, expires_at, revoked_at) VALUES (?1,?2,?3,?4,NULL,?5,NULL)",
                params![
                    session.id,
                    session.session_hash,
                    session.user_id,
                    self.now,
                    session.expires_at
                ],
            )
            .map_err(sql_error)?;
        Ok(Session {
            id: session.id,
            user_id: session.user_id,
            created_at: self.now,
            last_seen_at: None,
            expires_at: session.expires_at,
            revoked_at: None,
        })
    }

    pub fn revoke_session(
        &mut self,
        audit: &AuditRecord,
        session_id: &str,
    ) -> Result<Session, StoreError> {
        self.run_op(|txn| txn.revoke_session_inner(audit, session_id))
    }

    fn revoke_session_inner(
        &mut self,
        audit: &AuditRecord,
        session_id: &str,
    ) -> Result<Session, StoreError> {
        let existing = fetch_session(self.conn, session_id)?
            .ok_or_else(|| StoreError::NotFound("session".to_string()))?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        if existing.revoked_at.is_none() {
            self.conn
                .execute(
                    "UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                    params![self.now, session_id],
                )
                .map_err(sql_error)?;
            Ok(Session {
                revoked_at: Some(self.now),
                ..existing
            })
        } else {
            Ok(existing)
        }
    }

    pub fn revoke_all_user_sessions(
        &mut self,
        audit: &AuditRecord,
        user_id: &str,
    ) -> Result<usize, StoreError> {
        self.run_op(|txn| txn.revoke_all_user_sessions_inner(audit, user_id))
    }

    fn revoke_all_user_sessions_inner(
        &mut self,
        audit: &AuditRecord,
        user_id: &str,
    ) -> Result<usize, StoreError> {
        if fetch_user(self.conn, user_id)?.is_none() {
            return Err(StoreError::NotFound("user".to_string()));
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                params![self.now, user_id],
            )
            .map_err(sql_error)
    }

    /// Create a hashed token; an explicit `expires_at` must be strictly in the future. Updating
    /// `last_used_at` is an auth-handler concern (R1.5) and intentionally not exposed here.
    pub fn create_token(
        &mut self,
        audit: &AuditRecord,
        token: NewToken,
    ) -> Result<Token, StoreError> {
        self.run_op(|txn| txn.create_token_inner(audit, token))
    }

    fn create_token_inner(
        &mut self,
        audit: &AuditRecord,
        token: NewToken,
    ) -> Result<Token, StoreError> {
        validate_non_empty("token.id", &token.id)?;
        validate_non_empty("token.user_id", &token.user_id)?;
        validate_non_empty("token.label", &token.label)?;
        validate_hash("token.token_hash", &token.token_hash)?;
        if token
            .expires_at
            .is_some_and(|deadline| deadline <= self.now)
        {
            return Err(validation("token.expires_at must be in the future"));
        }
        let user = fetch_user(self.conn, &token.user_id)?
            .ok_or_else(|| StoreError::NotFound("user".to_string()))?;
        if user.disabled_at.is_some() {
            return Err(StoreError::Conflict("user is disabled".to_string()));
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO tokens (id, token_hash, user_id, label, created_at, expires_at, revoked_at, last_used_at) VALUES (?1,?2,?3,?4,?5,?6,NULL,NULL)",
                params![
                    token.id,
                    token.token_hash,
                    token.user_id,
                    token.label,
                    self.now,
                    token.expires_at
                ],
            )
            .map_err(sql_error)?;
        Ok(Token {
            id: token.id,
            user_id: token.user_id,
            label: token.label,
            created_at: self.now,
            expires_at: token.expires_at,
            revoked_at: None,
            last_used_at: None,
        })
    }

    pub fn revoke_token(
        &mut self,
        audit: &AuditRecord,
        token_id: &str,
    ) -> Result<Token, StoreError> {
        self.run_op(|txn| txn.revoke_token_inner(audit, token_id))
    }

    fn revoke_token_inner(
        &mut self,
        audit: &AuditRecord,
        token_id: &str,
    ) -> Result<Token, StoreError> {
        let existing = fetch_token(self.conn, token_id)?
            .ok_or_else(|| StoreError::NotFound("token".to_string()))?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        if existing.revoked_at.is_none() {
            self.conn
                .execute(
                    "UPDATE tokens SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                    params![self.now, token_id],
                )
                .map_err(sql_error)?;
            Ok(Token {
                revoked_at: Some(self.now),
                ..existing
            })
        } else {
            Ok(existing)
        }
    }

    pub fn revoke_all_user_tokens(
        &mut self,
        audit: &AuditRecord,
        user_id: &str,
    ) -> Result<usize, StoreError> {
        self.run_op(|txn| txn.revoke_all_user_tokens_inner(audit, user_id))
    }

    fn revoke_all_user_tokens_inner(
        &mut self,
        audit: &AuditRecord,
        user_id: &str,
    ) -> Result<usize, StoreError> {
        if fetch_user(self.conn, user_id)?.is_none() {
            return Err(StoreError::NotFound("user".to_string()));
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "UPDATE tokens SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                params![self.now, user_id],
            )
            .map_err(sql_error)
    }

    /// Update `last_seen_at` at most once per `TOUCH_INTERVAL_MS`, only forward in time
    /// (`now` must be greater than the previous timestamp); intentionally NOT audited.
    pub fn touch_session(&mut self, session_id: &str) -> Result<Session, StoreError> {
        self.run_op(|txn| txn.touch_session_inner(session_id))
    }

    fn touch_session_inner(&mut self, session_id: &str) -> Result<Session, StoreError> {
        validate_non_empty("session.id", session_id)?;
        let existing = fetch_session(self.conn, session_id)?
            .ok_or_else(|| StoreError::NotFound("session".to_string()))?;
        if existing.revoked_at.is_some() {
            return Err(StoreError::Denied("session is revoked".to_string()));
        }
        if existing.expires_at <= self.now {
            return Err(StoreError::Denied("session is expired".to_string()));
        }
        if fetch_user(self.conn, &existing.user_id)?.is_none_or(|user| user.disabled_at.is_some()) {
            return Err(StoreError::Denied("user is disabled".to_string()));
        }
        let base = existing.last_seen_at.unwrap_or(existing.created_at);
        if self.now > base
            && self
                .now
                .checked_sub(base)
                .is_some_and(|elapsed| elapsed >= TOUCH_INTERVAL_MS)
        {
            let changed = self
                .conn
                .execute(
                    "UPDATE sessions SET last_seen_at = ?1 WHERE id = ?2 AND (last_seen_at IS NULL OR last_seen_at < ?1)",
                    params![self.now, session_id],
                )
                .map_err(sql_error)?;
            if changed == 1 {
                let mut touched = existing;
                touched.last_seen_at = Some(self.now);
                return Ok(touched);
            }
        }
        Ok(existing)
    }

    /// Update `last_used_at` at most once per `TOUCH_INTERVAL_MS`, only forward in time
    /// (`now` must be greater than the previous timestamp); intentionally NOT audited.
    pub fn touch_token(&mut self, token_id: &str) -> Result<Token, StoreError> {
        self.run_op(|txn| txn.touch_token_inner(token_id))
    }

    fn touch_token_inner(&mut self, token_id: &str) -> Result<Token, StoreError> {
        validate_non_empty("token.id", token_id)?;
        let existing = fetch_token(self.conn, token_id)?
            .ok_or_else(|| StoreError::NotFound("token".to_string()))?;
        if existing.revoked_at.is_some() {
            return Err(StoreError::Denied("token is revoked".to_string()));
        }
        if existing
            .expires_at
            .is_some_and(|deadline| deadline <= self.now)
        {
            return Err(StoreError::Denied("token is expired".to_string()));
        }
        if fetch_user(self.conn, &existing.user_id)?.is_none_or(|user| user.disabled_at.is_some()) {
            return Err(StoreError::Denied("user is disabled".to_string()));
        }
        let base = existing.last_used_at.unwrap_or(existing.created_at);
        if self.now > base
            && self
                .now
                .checked_sub(base)
                .is_some_and(|elapsed| elapsed >= TOUCH_INTERVAL_MS)
        {
            let changed = self
                .conn
                .execute(
                    "UPDATE tokens SET last_used_at = ?1 WHERE id = ?2 AND (last_used_at IS NULL OR last_used_at < ?1)",
                    params![self.now, token_id],
                )
                .map_err(sql_error)?;
            if changed == 1 {
                let mut touched = existing;
                touched.last_used_at = Some(self.now);
                return Ok(touched);
            }
        }
        Ok(existing)
    }

    // ---------------- executions / receipts / scores / problems / quotas ----------------

    pub fn create_execution(
        &mut self,
        audit: &AuditRecord,
        execution: NewExecution,
    ) -> Result<Execution, StoreError> {
        self.run_op(|txn| txn.create_execution_inner(audit, execution))
    }

    fn create_execution_inner(
        &mut self,
        audit: &AuditRecord,
        execution: NewExecution,
    ) -> Result<Execution, StoreError> {
        validate_non_empty("execution.id", &execution.id)?;
        validate_non_empty("execution.card_id", &execution.card_id)?;
        validate_non_empty("execution.slot", &execution.slot)?;
        validate_non_empty("execution.harness", &execution.harness)?;
        validate_non_empty("execution.model", &execution.model)?;
        validate_non_empty("execution.dispatch_key", &execution.dispatch_key)?;
        validate_attempt_and_retry(Some(execution.attempt), Some(execution.infra_retry))?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO executions (id, card_id, stage, slot, harness, model, attempt, infra_retry, result_status, candidate_sha, state, dispatch_key, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?13)",
                params![
                    execution.id,
                    execution.card_id,
                    execution.stage.as_str(),
                    execution.slot,
                    execution.harness,
                    execution.model,
                    execution.attempt,
                    execution.infra_retry,
                    execution.result_status,
                    execution.candidate_sha,
                    execution.state.as_str(),
                    execution.dispatch_key,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        Ok(Execution {
            id: execution.id,
            card_id: execution.card_id,
            stage: execution.stage,
            slot: execution.slot,
            harness: execution.harness,
            model: execution.model,
            attempt: execution.attempt,
            infra_retry: execution.infra_retry,
            result_status: execution.result_status,
            candidate_sha: execution.candidate_sha,
            state: execution.state,
            dispatch_key: execution.dispatch_key,
            created_at: self.now,
            updated_at: self.now,
        })
    }

    pub fn update_execution(
        &mut self,
        audit: &AuditRecord,
        update: ExecutionUpdate,
    ) -> Result<Execution, StoreError> {
        self.run_op(|txn| txn.update_execution_inner(audit, update))
    }

    fn update_execution_inner(
        &mut self,
        audit: &AuditRecord,
        update: ExecutionUpdate,
    ) -> Result<Execution, StoreError> {
        crate::effect::reject_execution_strict(self, &update.id)?;
        validate_non_empty("execution.id", &update.id)?;
        if update.expected_state.is_terminal() {
            return Err(validation(
                "execution is in terminal state and cannot change",
            ));
        }
        let changed = self
            .conn
            .execute(
                "UPDATE executions SET state = ?1, result_status = ?2, candidate_sha = COALESCE(?3, candidate_sha), updated_at = ?4 WHERE id = ?5 AND state = ?6",
                params![
                    update.state.as_str(),
                    update.result_status,
                    update.candidate_sha,
                    self.now,
                    update.id,
                    update.expected_state.as_str()
                ],
            )
            .map_err(sql_error)?;
        if changed == 0 {
            let exists: Option<i64> = self
                .conn
                .query_row(
                    "SELECT 1 FROM executions WHERE id = ?1",
                    params![update.id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sqlite)?;
            return match exists {
                Some(_) => Err(StoreError::Conflict("execution state mismatch".to_string())),
                None => Err(StoreError::NotFound("execution".to_string())),
            };
        }
        let execution = fetch_execution(self.conn, &update.id)?
            .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        Ok(execution)
    }

    pub fn create_receipt(
        &mut self,
        audit: &AuditRecord,
        receipt: NewReceipt,
    ) -> Result<Receipt, StoreError> {
        self.run_op(|txn| txn.create_receipt_inner(audit, receipt))
    }

    fn create_receipt_inner(
        &mut self,
        audit: &AuditRecord,
        receipt: NewReceipt,
    ) -> Result<Receipt, StoreError> {
        validate_non_empty("receipt.id", &receipt.id)?;
        validate_non_empty("receipt.execution_id", &receipt.execution_id)?;
        validate_non_empty("receipt.card_id", &receipt.card_id)?;
        validate_execution_card(
            self.conn,
            &receipt.execution_id,
            &receipt.card_id,
            "receipt",
        )?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO receipts (id, execution_id, card_id, status, payload, created_at) VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    receipt.id,
                    receipt.execution_id,
                    receipt.card_id,
                    receipt.status,
                    receipt.payload,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        Ok(Receipt {
            id: receipt.id,
            execution_id: receipt.execution_id,
            card_id: receipt.card_id,
            status: receipt.status,
            payload: receipt.payload,
            created_at: self.now,
        })
    }

    pub fn create_score(
        &mut self,
        audit: &AuditRecord,
        score: NewScore,
    ) -> Result<Score, StoreError> {
        self.run_op(|txn| txn.create_score_inner(audit, score))
    }

    fn create_score_inner(
        &mut self,
        audit: &AuditRecord,
        score: NewScore,
    ) -> Result<Score, StoreError> {
        validate_non_empty("score.id", &score.id)?;
        validate_non_empty("score.execution_id", &score.execution_id)?;
        validate_non_empty("score.card_id", &score.card_id)?;
        validate_non_empty("score.category", &score.category)?;
        validate_execution_card(self.conn, &score.execution_id, &score.card_id, "score")?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO scores (id, execution_id, card_id, category, score, evidence, payload, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    score.id,
                    score.execution_id,
                    score.card_id,
                    score.category,
                    score.score,
                    score.evidence,
                    score.payload,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        Ok(Score {
            id: score.id,
            execution_id: score.execution_id,
            card_id: score.card_id,
            category: score.category,
            score: score.score,
            evidence: score.evidence,
            payload: score.payload,
            created_at: self.now,
        })
    }

    pub fn create_problem(
        &mut self,
        audit: &AuditRecord,
        problem: NewProblem,
    ) -> Result<Problem, StoreError> {
        self.run_op(|txn| txn.create_problem_inner(audit, problem))
    }

    fn create_problem_inner(
        &mut self,
        audit: &AuditRecord,
        problem: NewProblem,
    ) -> Result<Problem, StoreError> {
        validate_non_empty("problem.id", &problem.id)?;
        validate_non_empty("problem.kind", &problem.kind)?;
        validate_non_empty("problem.signature", &problem.signature)?;
        validate_non_empty("problem.summary", &problem.summary)?;
        if let Some(execution_id) = &problem.execution_id {
            let execution = fetch_execution(self.conn, execution_id)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
            if problem.card_id.as_deref() != Some(execution.card_id.as_str()) {
                return Err(StoreError::Conflict(
                    "problem execution_id does not belong to card".to_string(),
                ));
            }
        }
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO problems (id, card_id, execution_id, kind, signature, summary, payload, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    problem.id,
                    problem.card_id,
                    problem.execution_id,
                    problem.kind,
                    problem.signature,
                    problem.summary,
                    problem.payload,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        Ok(Problem {
            id: problem.id,
            card_id: problem.card_id,
            execution_id: problem.execution_id,
            kind: problem.kind,
            signature: problem.signature,
            summary: problem.summary,
            payload: problem.payload,
            created_at: self.now,
        })
    }

    pub fn create_quota(
        &mut self,
        audit: &AuditRecord,
        quota: NewQuota,
    ) -> Result<Quota, StoreError> {
        self.run_op(|txn| txn.create_quota_inner(audit, quota))
    }

    fn create_quota_inner(
        &mut self,
        audit: &AuditRecord,
        quota: NewQuota,
    ) -> Result<Quota, StoreError> {
        validate_non_empty("quota.id", &quota.id)?;
        validate_non_empty("quota.harness", &quota.harness)?;
        validate_non_empty("quota.reason", &quota.reason)?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO quotas (id, harness, period_start, period_end, reason, payload, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?7)",
                params![
                    quota.id,
                    quota.harness,
                    quota.period_start,
                    quota.period_end,
                    quota.reason,
                    quota.payload,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        Ok(Quota {
            id: quota.id,
            harness: quota.harness,
            period_start: quota.period_start,
            period_end: quota.period_end,
            reason: quota.reason,
            payload: quota.payload,
            created_at: self.now,
            updated_at: self.now,
        })
    }

    pub fn create_quota_hold(
        &mut self,
        audit: &AuditRecord,
        hold: NewQuotaHold,
    ) -> Result<QuotaHold, StoreError> {
        self.run_op(|txn| txn.create_quota_hold_inner(audit, hold))
    }

    fn create_quota_hold_inner(
        &mut self,
        audit: &AuditRecord,
        hold: NewQuotaHold,
    ) -> Result<QuotaHold, StoreError> {
        validate_non_empty("quota_hold.id", &hold.id)?;
        validate_non_empty("quota_hold.card_id", &hold.card_id)?;
        validate_non_empty("quota_hold.slot", &hold.slot)?;
        validate_non_empty("quota_hold.harness", &hold.harness)?;
        validate_attempt_and_retry(Some(hold.attempt), Some(hold.infra_retry))?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO quota_holds (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at, released_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,NULL)",
                params![
                    hold.id,
                    hold.card_id,
                    hold.stage.as_str(),
                    hold.attempt,
                    hold.slot,
                    hold.harness,
                    hold.infra_retry,
                    hold.reason,
                    hold.until,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        Ok(QuotaHold {
            id: hold.id,
            card_id: hold.card_id,
            stage: hold.stage,
            attempt: hold.attempt,
            slot: hold.slot,
            harness: hold.harness,
            infra_retry: hold.infra_retry,
            reason: hold.reason,
            until: hold.until,
            created_at: self.now,
            released_at: None,
        })
    }

    pub fn release_quota_hold(
        &mut self,
        audit: &AuditRecord,
        hold_id: &str,
    ) -> Result<QuotaHold, StoreError> {
        self.run_op(|txn| txn.release_quota_hold_inner(audit, hold_id))
    }

    fn release_quota_hold_inner(
        &mut self,
        audit: &AuditRecord,
        hold_id: &str,
    ) -> Result<QuotaHold, StoreError> {
        let existing = fetch_quota_hold(self.conn, hold_id)?
            .ok_or_else(|| StoreError::NotFound("quota hold".to_string()))?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        if existing.released_at.is_none() {
            self.conn
                .execute(
                    "UPDATE quota_holds SET released_at = ?1 WHERE id = ?2 AND released_at IS NULL",
                    params![self.now, hold_id],
                )
                .map_err(sql_error)?;
            Ok(QuotaHold {
                released_at: Some(self.now),
                ..existing
            })
        } else {
            Ok(existing)
        }
    }

    pub fn create_quota_closure(
        &mut self,
        audit: &AuditRecord,
        closure: NewQuotaClosure,
    ) -> Result<QuotaClosure, StoreError> {
        self.run_op(|txn| txn.create_quota_closure_inner(audit, closure))
    }

    fn create_quota_closure_inner(
        &mut self,
        audit: &AuditRecord,
        closure: NewQuotaClosure,
    ) -> Result<QuotaClosure, StoreError> {
        validate_non_empty("quota_closure.id", &closure.id)?;
        validate_non_empty("quota_closure.card_id", &closure.card_id)?;
        validate_non_empty("quota_closure.slot", &closure.slot)?;
        validate_non_empty("quota_closure.harness", &closure.harness)?;
        validate_attempt_and_retry(Some(closure.attempt), Some(closure.infra_retry))?;
        insert_audit(self.conn, &self.actor, self.now, audit)?;
        self.conn
            .execute(
                "INSERT INTO quota_closures (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    closure.id,
                    closure.card_id,
                    closure.stage.as_str(),
                    closure.attempt,
                    closure.slot,
                    closure.harness,
                    closure.infra_retry,
                    closure.reason,
                    closure.until,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        Ok(QuotaClosure {
            id: closure.id,
            card_id: closure.card_id,
            stage: closure.stage,
            attempt: closure.attempt,
            slot: closure.slot,
            harness: closure.harness,
            infra_retry: closure.infra_retry,
            reason: closure.reason,
            until: closure.until,
            created_at: self.now,
        })
    }

    /// Append an audit-only row in this same transaction (used by reveal/decision and other
    /// effects that must keep audit and state atomic).
    pub fn record_audit_only(&mut self, audit: &AuditRecord) -> Result<(), StoreError> {
        if self.failed {
            return Err(StoreError::TransactionFailed);
        }
        match insert_audit(self.conn, &self.actor, self.now, audit) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.failed = true;
                Err(error)
            }
        }
    }

    // Read-only helpers over the same transaction snapshot (used by stage-aware orchestration).
    pub fn artifacts_for_execution(
        &self,
        execution_id: &str,
    ) -> Result<Vec<ArtifactMeta>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {ARTIFACT_META_COLUMNS} FROM artifacts WHERE execution_id = ?1 ORDER BY created_at, id"
            ))
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![execution_id], artifact_meta_from_row)
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite)?);
        }
        Ok(out)
    }

    pub fn artifact_by_id(&self, id: &str) -> Result<Option<Artifact>, StoreError> {
        self.conn
            .query_row(
                "SELECT id, execution_id, card_id, kind, digest, sha256, size, content, metadata, created_at FROM artifacts WHERE id = ?1",
                params![id],
                |row| {
                    Ok(Artifact {
                        meta: ArtifactMeta {
                            id: row.get(0)?,
                            execution_id: row.get(1)?,
                            card_id: row.get(2)?,
                            kind: row.get(3)?,
                            digest: row.get(4)?,
                            sha256: row.get(5)?,
                            size: row.get(6)?,
                            metadata: row.get(8)?,
                            created_at: row.get(9)?,
                        },
                        content: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(map_sqlite)
    }

    pub fn artifacts_for_card(&self, card_id: &str) -> Result<Vec<ArtifactMeta>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {ARTIFACT_META_COLUMNS} FROM artifacts WHERE card_id = ?1 ORDER BY created_at, id"
            ))
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![card_id], artifact_meta_from_row)
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite)?);
        }
        Ok(out)
    }

    pub fn receipt_by_execution(&self, execution_id: &str) -> Result<Option<Receipt>, StoreError> {
        self.conn
            .query_row(
                &format!("SELECT {RECEIPT_COLUMNS} FROM receipts WHERE execution_id = ?1"),
                params![execution_id],
                receipt_from_row,
            )
            .optional()
            .map_err(map_sqlite)
    }

    pub fn receipts_by_card(&self, card_id: &str) -> Result<Vec<Receipt>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {RECEIPT_COLUMNS} FROM receipts WHERE card_id = ?1 ORDER BY created_at, id"
            ))
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![card_id], receipt_from_row)
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite)?);
        }
        Ok(out)
    }

    pub fn scores_by_execution(&self, execution_id: &str) -> Result<Vec<Score>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {SCORE_COLUMNS} FROM scores WHERE execution_id = ?1 ORDER BY category, id"
            ))
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![execution_id], score_from_row)
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite)?);
        }
        Ok(out)
    }

    pub fn scores_by_card(&self, card_id: &str) -> Result<Vec<Score>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {SCORE_COLUMNS} FROM scores WHERE card_id = ?1 ORDER BY created_at, id"
            ))
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![card_id], score_from_row)
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite)?);
        }
        Ok(out)
    }

    pub fn problems_by_card(&self, card_id: &str) -> Result<Vec<Problem>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {PROBLEM_COLUMNS} FROM problems WHERE card_id = ?1 ORDER BY created_at, id"
            ))
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![card_id], problem_from_row)
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite)?);
        }
        Ok(out)
    }

    pub fn quota_holds_for_card(&self, card_id: &str) -> Result<Vec<QuotaHold>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {QUOTA_HOLD_COLUMNS} FROM quota_holds WHERE card_id = ?1 ORDER BY created_at, id"
            ))
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![card_id], quota_hold_from_row)
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite)?);
        }
        Ok(out)
    }

    pub fn quota_closures_for_card(&self, card_id: &str) -> Result<Vec<QuotaClosure>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {QUOTA_CLOSURE_COLUMNS} FROM quota_closures WHERE card_id = ?1 ORDER BY created_at, id"
            ))
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![card_id], quota_closure_from_row)
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite)?);
        }
        Ok(out)
    }

    pub fn quotas_for_harness(&self, harness: &str) -> Result<Vec<Quota>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {QUOTA_COLUMNS} FROM quotas WHERE harness = ?1 ORDER BY period_start, id"
            ))
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![harness], quota_from_row)
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite)?);
        }
        Ok(out)
    }

    pub fn audit_entries(&self) -> Result<Vec<AuditEntry>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {AUDIT_COLUMNS} FROM audit_log ORDER BY created_at, id"
            ))
            .map_err(map_sqlite)?;
        let rows = stmt.query_map([], audit_from_row).map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite)?);
        }
        Ok(out)
    }

    pub fn approvals_for_card(&self, card_id: &str) -> Result<Vec<Approval>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {APPROVAL_COLUMNS} FROM approvals WHERE card_id = ?1 ORDER BY created_at, id"
            ))
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![card_id], approval_from_row)
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite)?);
        }
        Ok(out)
    }
}

impl Store {
    /// Run one typed write transaction on the single writer thread. The closure receives a
    /// [`WriteTxn`] bound to `actor` and `now`; returning `Ok` commits atomically, returning `Err`
    /// or panicking rolls back all effects/audits/outbox rows together.
    pub fn write<T, F>(&self, actor: ActorContext, now: i64, operation: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut WriteTxn<'_>) -> Result<T, StoreError> + Send + 'static,
    {
        actor.validate()?;
        let state_dir_effect = self.state_dir.clone();
        let uid_effect = self.uid;
        // R6.3.2 A2: the tap (if any) is sampled once per transaction; public projections are
        // materialized after the flush inside this transaction and handed off only after COMMIT.
        let tap = self.public_tap.current();
        let tap_counter = std::sync::Arc::clone(&self.public_tap);
        self.run_writer(move |conn| {
            if !conn.is_autocommit() {
                return Err(StoreError::Database(
                    "writer connection already in a transaction".to_string(),
                ));
            }
            conn.execute_batch("BEGIN IMMEDIATE").map_err(map_sqlite)?;
            let (result, failed, pending_events) = {
                let mut txn = WriteTxn {
                    conn: &mut *conn,
                    actor: actor.clone(),
                    now,
                    failed: false,
                    state_dir: state_dir_effect.clone(),
                    uid: uid_effect,
                    pending_events: Vec::new(),
                };
                let result = operation(&mut txn);
                (result, txn.failed, std::mem::take(&mut txn.pending_events))
            };
            match result {
                Ok(value) => {
                    if failed {
                        let _ = conn.execute_batch("ROLLBACK");
                        return Err(StoreError::TransactionFailed);
                    }
                    let records = match flush_pending_events(conn, now, &pending_events) {
                        Ok(records) => records,
                        Err(error) => {
                            let _ = conn.execute_batch("ROLLBACK");
                            return Err(error);
                        }
                    };
                    let captures = match &tap {
                        Some(_) => match crate::public_capture::capture_public(conn, &records) {
                            Ok(captures) => captures,
                            Err(error) => {
                                let _ = conn.execute_batch("ROLLBACK");
                                return Err(error);
                            }
                        },
                        None => Vec::new(),
                    };
                    match conn.execute_batch("COMMIT") {
                        Ok(()) => {
                            // Post-commit, non-blocking hand-off; a crash before this point loses
                            // the capture (declared loss, never re-scanned).
                            if let Some(sender) = &tap {
                                let dropped = crate::public_capture::offer(sender, captures);
                                if dropped > 0 {
                                    tap_counter.add_dropped(dropped);
                                }
                            }
                            Ok(value)
                        }
                        Err(error) => {
                            let _ = conn.execute_batch("ROLLBACK");
                            Err(map_sqlite(error))
                        }
                    }
                }
                Err(error) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(error)
                }
            }
        })
    }

    fn record_audit_only_commit(
        &self,
        actor: ActorContext,
        now: i64,
        audit: &AuditRecord,
    ) -> Result<(), StoreError> {
        actor.validate()?;
        audit.validate()?;
        let audit = audit.clone();
        self.run_writer(move |conn| {
            if !conn.is_autocommit() {
                return Err(StoreError::Database(
                    "writer connection already in a transaction".to_string(),
                ));
            }
            conn.execute_batch("BEGIN IMMEDIATE").map_err(map_sqlite)?;
            let result = insert_audit(conn, &actor, now, &audit);
            match result {
                Ok(()) => match conn.execute_batch("COMMIT") {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        let _ = conn.execute_batch("ROLLBACK");
                        Err(map_sqlite(error))
                    }
                },
                Err(error) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(error)
                }
            }
        })
    }

    /// Record an audit-only append-only event in its own transaction with no domain effect
    /// (used for blind-key lifecycle markers).
    pub fn record_audit_event(
        &self,
        actor: ActorContext,
        now: i64,
        audit: &AuditRecord,
    ) -> Result<(), StoreError> {
        self.record_audit_only_commit(actor, now, audit)
    }

    /// Record an audited denial in its own transaction with no domain effect.
    pub fn record_denial(
        &self,
        actor: ActorContext,
        now: i64,
        audit: &AuditRecord,
    ) -> Result<(), StoreError> {
        self.record_audit_only_commit(actor, now, audit)
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use crate::model::{ActorKind, Origin};
    use std::panic::{catch_unwind, AssertUnwindSafe};

    fn dummy_connection() -> Connection {
        Connection::open_in_memory().expect("in-memory sqlite")
    }

    #[test]
    fn run_op_marks_failed_before_resuming_panic() {
        let mut conn = dummy_connection();
        let actor = ActorContext::new("unit-actor", ActorKind::Human, Origin::Cli);
        let mut txn = WriteTxn {
            conn: &mut conn,
            actor: actor.clone(),
            now: 0,
            failed: false,
            state_dir: std::path::PathBuf::new(),
            uid: 0,
            pending_events: Vec::new(),
        };
        let caught = catch_unwind(AssertUnwindSafe(|| {
            let _ = txn.run_op::<()>(|_| panic!("operation panic"));
        }));
        assert!(caught.is_err());
        assert!(txn.is_failed());
        let after: Result<(), StoreError> =
            txn.run_op(|_| panic!("must not execute after failure"));
        assert!(matches!(after, Err(StoreError::TransactionFailed)));
    }

    #[test]
    fn run_effect_marks_failed_before_resuming_panic() {
        let mut conn = dummy_connection();
        let actor = ActorContext::new("unit-actor", ActorKind::Human, Origin::Cli);
        let mut txn = WriteTxn {
            conn: &mut conn,
            actor: actor.clone(),
            now: 0,
            failed: false,
            state_dir: std::path::PathBuf::new(),
            uid: 0,
            pending_events: Vec::new(),
        };
        let caught = catch_unwind(AssertUnwindSafe(|| {
            let _ = txn.run_effect(|_| panic!("effect panic"));
        }));
        assert!(caught.is_err());
        assert!(txn.is_failed());
        let after = txn.run_effect(|_| Ok(()));
        assert!(matches!(after, Err(StoreError::TransactionFailed)));
    }

    #[test]
    fn reject_execution_strict_propagates_query_errors_instead_of_fail_open() {
        let mut conn = dummy_connection();
        let actor = ActorContext::new("unit-actor", ActorKind::Human, Origin::Cli);
        let txn = WriteTxn {
            conn: &mut conn,
            actor,
            now: 0,
            failed: false,
            state_dir: std::path::PathBuf::new(),
            uid: 0,
            pending_events: Vec::new(),
        };
        let result = crate::effect::reject_execution_strict(&txn, "exec-missing-table");
        assert!(
            matches!(result, Err(StoreError::Database(_))),
            "SQL error must propagate fail-closed, got {result:?}"
        );
    }

    #[test]
    fn sql_error_maps_not_null_constraint_to_validation() {
        let conn = dummy_connection();
        conn.execute_batch("CREATE TABLE t (v TEXT NOT NULL) STRICT;")
            .expect("create table");
        let error = conn
            .execute(
                "INSERT INTO t (v) VALUES (?1)",
                params![Option::<String>::None],
            )
            .expect_err("NOT NULL must fail");
        assert!(matches!(sql_error(error), StoreError::Validation(_)));
    }
}
