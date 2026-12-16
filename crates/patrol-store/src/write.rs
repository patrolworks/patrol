//! Typed write transactions: structural ActorContext + AuditRecord, CAS, requests, outbox,
//! artifacts, selections/approvals, credentials and audit-only denial commits.

use rusqlite::{params, Connection, OptionalExtension, Row};
use sha2::{Digest, Sha256};

use crate::error::map_sqlite;
use crate::model::{
    is_sha256_hex, ActorContext, Approval, ArtifactMeta, AuditRecord, Card, CardUpdate, Execution,
    NewApproval, NewArtifact, NewCard, NewExecution, NewOutbox, NewProblem, NewQuota,
    NewQuotaClosure, NewQuotaHold, NewReceipt, NewScore, NewSelection, NewSession, NewToken,
    NewUser, OutboxEntry, OutboxStatus, Problem, Quota, QuotaClosure, QuotaHold, Receipt,
    RequestInput, RequestOutcome, RequestRecord, Score, Selection, Session, Token, User,
};
use crate::read::{
    approval_from_row, card_from_row, outbox_from_row, quota_hold_from_row, request_from_row,
    selection_from_row, session_from_row, token_from_row, user_from_row, APPROVAL_COLUMNS,
    CARD_COLUMNS, OUTBOX_COLUMNS, QUOTA_HOLD_COLUMNS, REQUEST_COLUMNS, SELECTION_COLUMNS,
    SESSION_COLUMNS, TOKEN_COLUMNS, USER_COLUMNS,
};
use crate::{Store, StoreError};

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn sql_error(error: rusqlite::Error) -> StoreError {
    match map_sqlite(error) {
        StoreError::Constraint(message) => StoreError::Conflict(message),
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

fn fetch_card(conn: &Connection, id: &str) -> Result<Option<Card>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {CARD_COLUMNS} FROM cards WHERE id = ?1"),
        params![id],
        card_from_row,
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

fn fetch_outbox_by_id(conn: &Connection, id: &str) -> Result<Option<OutboxEntry>, StoreError> {
    crate::read::query_optional(
        conn,
        &format!("SELECT {OUTBOX_COLUMNS} FROM outbox WHERE id = ?1"),
        params![id],
        outbox_from_row,
    )
}

fn fetch_outbox_by_key(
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

fn id_string_from_row(row: &Row<'_>) -> rusqlite::Result<String> {
    row.get(0)
}

fn insert_audit(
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

/// Typed transaction handle. Constructed only by `Store::write`; it never exposes rusqlite types
/// and every effect method requires an `AuditRecord` alongside the transaction's `ActorContext`.
pub struct WriteTxn<'a> {
    conn: &'a mut Connection,
    actor: &'a ActorContext,
    now: i64,
}

impl WriteTxn<'_> {
    pub fn actor(&self) -> &ActorContext {
        self.actor
    }

    pub fn now(&self) -> i64 {
        self.now
    }

    // ---------------- cards ----------------

    pub fn create_card(&mut self, audit: &AuditRecord, card: NewCard) -> Result<Card, StoreError> {
        validate_card_key(&card.key)?;
        validate_attempt_and_retry(card.attempt, None)?;
        if card.version < 0 {
            return Err(validation("card version must be non-negative"));
        }
        let effective_audit = audit_with_version(audit, card.version);
        insert_audit(self.conn, self.actor, self.now, &effective_audit)?;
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
        Ok(Card {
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
        })
    }

    pub fn update_card(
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
        insert_audit(self.conn, self.actor, self.now, &effective_audit)?;
        fetch_card(self.conn, &update.id)?.ok_or_else(|| StoreError::NotFound("card".to_string()))
    }

    // ---------------- requests / idempotency ----------------

    pub fn execute_request(
        &mut self,
        audit: &AuditRecord,
        input: RequestInput,
    ) -> Result<RequestOutcome, StoreError> {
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
            return Ok(RequestOutcome {
                request: existing,
                replayed: true,
            });
        }

        let mut new_version: Option<i64> = None;
        let result_text = if let (Some(card_id), Some(expected_version)) =
            (&input.card_id, input.expected_version)
        {
            let next = expected_version
                .checked_add(1)
                .ok_or_else(|| StoreError::Conflict("card version overflow".to_string()))?;
            let changed = self
                .conn
                .execute(
                    "UPDATE cards SET payload = ?1, version = ?2, updated_at = ?3 WHERE id = ?4 AND version = ?5",
                    params![input.payload, next, self.now, card_id, expected_version],
                )
                .map_err(sql_error)?;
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
            format!("version={next}")
        } else {
            "ok".to_string()
        };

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
                    result_text,
                    self.actor.origin.as_str(),
                    self.now
                ],
            )
            .map_err(sql_error)?;
        let effective_audit = match new_version {
            Some(version) => audit_with_version(audit, version),
            None => audit.clone(),
        };
        insert_audit(self.conn, self.actor, self.now, &effective_audit)?;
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
        validate_non_empty("outbox.id", &outbox.id)?;
        validate_non_empty("outbox.dispatch_key", &outbox.dispatch_key)?;
        validate_non_empty("outbox.effect_type", &outbox.effect_type)?;
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
                "SELECT id FROM outbox WHERE status = 'pending' ORDER BY created_at, id LIMIT 1",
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
        insert_audit(self.conn, self.actor, self.now, audit)?;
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

    pub fn complete_outbox(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        claim_id: &str,
        result: &str,
    ) -> Result<OutboxEntry, StoreError> {
        audit.validate()?;
        let entry = self.verify_current_claim(dispatch_key, claim_id)?;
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
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        audit.validate()?;
        let entry = self.verify_current_claim(dispatch_key, claim_id)?;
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
        insert_audit(self.conn, self.actor, self.now, audit)?;
        fetch_outbox_by_id(self.conn, &entry.id)?
            .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
    }

    pub fn reconcile_outbox(
        &mut self,
        audit: &AuditRecord,
    ) -> Result<Vec<OutboxEntry>, StoreError> {
        audit.validate()?;
        let ids: Vec<String> = crate::read::query_all(
            self.conn,
            "SELECT id FROM outbox WHERE status = 'claimed' AND lease_until IS NOT NULL AND lease_until <= ?1 ORDER BY id",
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
        insert_audit(self.conn, self.actor, self.now, audit)?;
        Ok(updated)
    }

    // ---------------- artifacts ----------------

    pub fn insert_artifact(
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
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        validate_non_empty("selection.id", &selection.id)?;
        validate_non_empty("selection.card_id", &selection.card_id)?;
        validate_non_empty("selection.initiator_id", &selection.initiator_id)?;
        validate_non_empty("selection.revision", &selection.revision)?;
        validate_non_empty("selection.revision_sha256", &selection.revision_sha256)?;
        validate_non_empty("selection.digest", &selection.digest)?;
        match (&selection.approver_id, selection.self_approved) {
            (None, None) => {}
            (Some(approver), Some(flag)) => {
                validate_non_empty("selection.approver_id", approver)?;
                let expected = approver == &selection.initiator_id;
                if flag != expected {
                    return Err(validation(
                        "self_approved must match approver_id == initiator_id",
                    ));
                }
            }
            _ => {
                return Err(validation(
                    "approver_id and self_approved must both be set or both be null",
                ));
            }
        }
        insert_audit(self.conn, self.actor, self.now, audit)?;
        let self_value = selection
            .self_approved
            .map(|flag| if flag { 1_i64 } else { 0_i64 });
        self.conn
            .execute(
                "INSERT INTO selections (id, card_id, actor_id, initiator_id, approver_id, revision, revision_sha256, digest, self_approved, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10)",
                params![
                    selection.id,
                    selection.card_id,
                    self.actor.actor_id,
                    selection.initiator_id,
                    selection.approver_id,
                    selection.revision,
                    selection.revision_sha256,
                    selection.digest,
                    self_value,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        Ok(Selection {
            id: selection.id,
            card_id: selection.card_id,
            actor_id: self.actor.actor_id.clone(),
            initiator_id: selection.initiator_id,
            approver_id: selection.approver_id,
            revision: selection.revision,
            revision_sha256: selection.revision_sha256,
            digest: selection.digest,
            self_approved: selection.self_approved,
            created_at: self.now,
            updated_at: self.now,
        })
    }

    pub fn approve_selection(
        &mut self,
        audit: &AuditRecord,
        approval: NewApproval,
    ) -> Result<Approval, StoreError> {
        validate_non_empty("approval.id", &approval.id)?;
        validate_non_empty("approval.selection_id", &approval.selection_id)?;
        validate_non_empty("approval.card_id", &approval.card_id)?;
        validate_non_empty("approval.initiator_id", &approval.initiator_id)?;
        validate_non_empty("approval.approver_id", &approval.approver_id)?;
        validate_non_empty("approval.revision", &approval.revision)?;
        validate_non_empty("approval.revision_sha256", &approval.revision_sha256)?;
        validate_non_empty("approval.digest", &approval.digest)?;
        let expected_self = approval.approver_id == approval.initiator_id;
        if approval.self_approved != expected_self {
            return Err(validation(
                "self_approved must match approver_id == initiator_id",
            ));
        }
        let selection = fetch_selection(self.conn, &approval.selection_id)?
            .ok_or_else(|| StoreError::NotFound("selection".to_string()))?;
        if approval.card_id != selection.card_id
            || approval.initiator_id != selection.initiator_id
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
        insert_audit(self.conn, self.actor, self.now, audit)?;
        let self_value = if approval.self_approved { 1_i64 } else { 0_i64 };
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
                    approval.initiator_id,
                    approval.approver_id,
                    self_value,
                    self.now
                ],
            )
            .map_err(sql_error)?;
        self.conn
            .execute(
                "UPDATE selections SET approver_id = ?1, self_approved = ?2, updated_at = ?3 WHERE id = ?4",
                params![
                    approval.approver_id,
                    self_value,
                    self.now,
                    approval.selection_id
                ],
            )
            .map_err(sql_error)?;
        Ok(Approval {
            id: approval.id,
            selection_id: approval.selection_id,
            card_id: approval.card_id,
            revision: approval.revision,
            revision_sha256: approval.revision_sha256,
            digest: approval.digest,
            initiator_id: approval.initiator_id,
            approver_id: approval.approver_id,
            self_approved: approval.self_approved,
            created_at: self.now,
        })
    }

    // ---------------- users / sessions / tokens ----------------

    pub fn create_user(&mut self, audit: &AuditRecord, user: NewUser) -> Result<User, StoreError> {
        validate_non_empty("user.id", &user.id)?;
        validate_non_empty("user.username", &user.username)?;
        validate_non_empty("user.password_hash", &user.password_hash)?;
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        let existing = fetch_user(self.conn, user_id)?
            .ok_or_else(|| StoreError::NotFound("user".to_string()))?;
        insert_audit(self.conn, self.actor, self.now, audit)?;
        self.conn
            .execute(
                "UPDATE users SET disabled_at = ?1 WHERE id = ?2",
                params![disabled_at, user_id],
            )
            .map_err(sql_error)?;
        Ok(User {
            disabled_at,
            ..existing
        })
    }

    pub fn disable_user(&mut self, audit: &AuditRecord, user_id: &str) -> Result<User, StoreError> {
        self.set_user_disabled(audit, user_id, Some(self.now))
    }

    pub fn create_session(
        &mut self,
        audit: &AuditRecord,
        session: NewSession,
    ) -> Result<Session, StoreError> {
        validate_non_empty("session.id", &session.id)?;
        validate_non_empty("session.user_id", &session.user_id)?;
        validate_hash("session.session_hash", &session.session_hash)?;
        let user = fetch_user(self.conn, &session.user_id)?
            .ok_or_else(|| StoreError::NotFound("user".to_string()))?;
        if user.disabled_at.is_some() {
            return Err(StoreError::Conflict("user is disabled".to_string()));
        }
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        let existing = fetch_session(self.conn, session_id)?
            .ok_or_else(|| StoreError::NotFound("session".to_string()))?;
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        if fetch_user(self.conn, user_id)?.is_none() {
            return Err(StoreError::NotFound("user".to_string()));
        }
        insert_audit(self.conn, self.actor, self.now, audit)?;
        self.conn
            .execute(
                "UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                params![self.now, user_id],
            )
            .map_err(sql_error)
    }

    pub fn create_token(
        &mut self,
        audit: &AuditRecord,
        token: NewToken,
    ) -> Result<Token, StoreError> {
        validate_non_empty("token.id", &token.id)?;
        validate_non_empty("token.user_id", &token.user_id)?;
        validate_non_empty("token.label", &token.label)?;
        validate_hash("token.token_hash", &token.token_hash)?;
        let user = fetch_user(self.conn, &token.user_id)?
            .ok_or_else(|| StoreError::NotFound("user".to_string()))?;
        if user.disabled_at.is_some() {
            return Err(StoreError::Conflict("user is disabled".to_string()));
        }
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        let existing = fetch_token(self.conn, token_id)?
            .ok_or_else(|| StoreError::NotFound("token".to_string()))?;
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        if fetch_user(self.conn, user_id)?.is_none() {
            return Err(StoreError::NotFound("user".to_string()));
        }
        insert_audit(self.conn, self.actor, self.now, audit)?;
        self.conn
            .execute(
                "UPDATE tokens SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                params![self.now, user_id],
            )
            .map_err(sql_error)
    }

    // ---------------- executions / receipts / scores / problems / quotas ----------------

    pub fn create_execution(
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
        insert_audit(self.conn, self.actor, self.now, audit)?;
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

    pub fn create_receipt(
        &mut self,
        audit: &AuditRecord,
        receipt: NewReceipt,
    ) -> Result<Receipt, StoreError> {
        validate_non_empty("receipt.id", &receipt.id)?;
        validate_non_empty("receipt.execution_id", &receipt.execution_id)?;
        validate_non_empty("receipt.card_id", &receipt.card_id)?;
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        validate_non_empty("score.id", &score.id)?;
        validate_non_empty("score.execution_id", &score.execution_id)?;
        validate_non_empty("score.card_id", &score.card_id)?;
        validate_non_empty("score.category", &score.category)?;
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        validate_non_empty("problem.id", &problem.id)?;
        validate_non_empty("problem.kind", &problem.kind)?;
        validate_non_empty("problem.signature", &problem.signature)?;
        validate_non_empty("problem.summary", &problem.summary)?;
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        validate_non_empty("quota.id", &quota.id)?;
        validate_non_empty("quota.harness", &quota.harness)?;
        validate_non_empty("quota.reason", &quota.reason)?;
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        validate_non_empty("quota_hold.id", &hold.id)?;
        validate_non_empty("quota_hold.card_id", &hold.card_id)?;
        validate_non_empty("quota_hold.slot", &hold.slot)?;
        validate_non_empty("quota_hold.harness", &hold.harness)?;
        validate_attempt_and_retry(Some(hold.attempt), Some(hold.infra_retry))?;
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        let existing = fetch_quota_hold(self.conn, hold_id)?
            .ok_or_else(|| StoreError::NotFound("quota hold".to_string()))?;
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        validate_non_empty("quota_closure.id", &closure.id)?;
        validate_non_empty("quota_closure.card_id", &closure.card_id)?;
        validate_non_empty("quota_closure.slot", &closure.slot)?;
        validate_non_empty("quota_closure.harness", &closure.harness)?;
        validate_attempt_and_retry(Some(closure.attempt), Some(closure.infra_retry))?;
        insert_audit(self.conn, self.actor, self.now, audit)?;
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
        self.run_writer(move |conn| {
            if !conn.is_autocommit() {
                return Err(StoreError::Database(
                    "writer connection already in a transaction".to_string(),
                ));
            }
            conn.execute_batch("BEGIN IMMEDIATE").map_err(map_sqlite)?;
            let result = {
                let mut txn = WriteTxn {
                    conn,
                    actor: &actor,
                    now,
                };
                operation(&mut txn)
            };
            match result {
                Ok(value) => match conn.execute_batch("COMMIT") {
                    Ok(()) => Ok(value),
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

    /// Record an audited denial in its own transaction with no domain effect.
    pub fn record_denial(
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
}
