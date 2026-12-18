//! Typed, read-only queries over an opaque `Reader`/`ReadView` snapshot.

use rusqlite::{params, Connection, OptionalExtension, Params, Row};

use crate::error::map_sqlite;
use crate::model::{
    is_sha256_hex, ActorKind, Approval, Artifact, ArtifactMeta, AuditEntry, Card, CardEventKind,
    CardEventRecord, CardEventVisibility, CardKind, CardState, ExecState, Execution, Origin,
    OutboxEntry, OutboxStatus, Problem, Quota, QuotaClosure, QuotaHold, Receipt, RequestRecord,
    Score, Selection, Session, Stage, Token, User, UserRole,
};
use crate::{Reader, StoreError};

fn invalid_enum(column: &str) -> rusqlite::Error {
    rusqlite::Error::InvalidColumnName(format!("invalid enum value in {column}"))
}

pub(crate) fn query_optional<T, P>(
    conn: &Connection,
    sql: &str,
    parameters: P,
    mapper: fn(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Option<T>, StoreError>
where
    P: Params,
{
    conn.query_row(sql, parameters, mapper)
        .optional()
        .map_err(map_sqlite)
}

pub(crate) fn query_all<T, P>(
    conn: &Connection,
    sql: &str,
    parameters: P,
    mapper: fn(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, StoreError>
where
    P: Params,
{
    let mut statement = conn.prepare(sql).map_err(map_sqlite)?;
    let rows = statement
        .query_map(parameters, mapper)
        .map_err(map_sqlite)?;
    let mut values = Vec::new();
    for row in rows {
        values.push(row.map_err(map_sqlite)?);
    }
    Ok(values)
}

pub(crate) const CARD_COLUMNS: &str = "id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at";

pub(crate) fn card_from_row(row: &Row<'_>) -> rusqlite::Result<Card> {
    let kind: String = row.get(4)?;
    let state: String = row.get(6)?;
    let stage: Option<String> = row.get(7)?;
    Ok(Card {
        id: row.get(0)?,
        repo: row.get(1)?,
        key: row.get(2)?,
        parent_id: row.get(3)?,
        kind: CardKind::parse(&kind).ok_or_else(|| invalid_enum("cards.kind"))?,
        title: row.get(5)?,
        state: CardState::parse(&state).ok_or_else(|| invalid_enum("cards.state"))?,
        stage: match stage {
            Some(value) => Some(Stage::parse(&value).ok_or_else(|| invalid_enum("cards.stage"))?),
            None => None,
        },
        attempt: row.get(8)?,
        workflow: row.get(9)?,
        version: row.get(10)?,
        payload: row.get(11)?,
        created_by: row.get(12)?,
        created_at: row.get(13)?,
        updated_at: row.get(14)?,
    })
}

pub(crate) const REQUEST_COLUMNS: &str = "id, actor_id, request_id, payload_sha256, card_id, action, expected_version, payload, result, status, origin, created_at, completed_at";

pub(crate) fn request_from_row(row: &Row<'_>) -> rusqlite::Result<RequestRecord> {
    let origin: String = row.get(10)?;
    Ok(RequestRecord {
        id: row.get(0)?,
        actor_id: row.get(1)?,
        request_id: row.get(2)?,
        payload_sha256: row.get(3)?,
        card_id: row.get(4)?,
        action: row.get(5)?,
        expected_version: row.get(6)?,
        payload: row.get(7)?,
        result: row.get(8)?,
        status: row.get(9)?,
        origin: Origin::parse(&origin).ok_or_else(|| invalid_enum("requests.origin"))?,
        created_at: row.get(11)?,
        completed_at: row.get(12)?,
    })
}

pub(crate) const EXECUTION_COLUMNS: &str = "id, card_id, stage, slot, harness, model, attempt, infra_retry, result_status, candidate_sha, state, dispatch_key, created_at, updated_at";

pub(crate) fn execution_from_row(row: &Row<'_>) -> rusqlite::Result<Execution> {
    let stage: String = row.get(2)?;
    let state: String = row.get(10)?;
    Ok(Execution {
        id: row.get(0)?,
        card_id: row.get(1)?,
        stage: Stage::parse(&stage).ok_or_else(|| invalid_enum("executions.stage"))?,
        slot: row.get(3)?,
        harness: row.get(4)?,
        model: row.get(5)?,
        attempt: row.get(6)?,
        infra_retry: row.get(7)?,
        result_status: row.get(8)?,
        candidate_sha: row.get(9)?,
        state: ExecState::parse(&state).ok_or_else(|| invalid_enum("executions.state"))?,
        dispatch_key: row.get(11)?,
        created_at: row.get(12)?,
        updated_at: row.get(13)?,
    })
}

pub(crate) const ARTIFACT_META_COLUMNS: &str =
    "id, execution_id, card_id, kind, digest, sha256, size, metadata, created_at";

pub(crate) fn artifact_meta_from_row(row: &Row<'_>) -> rusqlite::Result<ArtifactMeta> {
    Ok(ArtifactMeta {
        id: row.get(0)?,
        execution_id: row.get(1)?,
        card_id: row.get(2)?,
        kind: row.get(3)?,
        digest: row.get(4)?,
        sha256: row.get(5)?,
        size: row.get(6)?,
        metadata: row.get(7)?,
        created_at: row.get(8)?,
    })
}

pub(crate) const RECEIPT_COLUMNS: &str = "id, execution_id, card_id, status, payload, created_at";

pub(crate) fn receipt_from_row(row: &Row<'_>) -> rusqlite::Result<Receipt> {
    Ok(Receipt {
        id: row.get(0)?,
        execution_id: row.get(1)?,
        card_id: row.get(2)?,
        status: row.get(3)?,
        payload: row.get(4)?,
        created_at: row.get(5)?,
    })
}

pub(crate) const SCORE_COLUMNS: &str =
    "id, execution_id, card_id, category, score, evidence, payload, created_at";

pub(crate) fn score_from_row(row: &Row<'_>) -> rusqlite::Result<Score> {
    Ok(Score {
        id: row.get(0)?,
        execution_id: row.get(1)?,
        card_id: row.get(2)?,
        category: row.get(3)?,
        score: row.get(4)?,
        evidence: row.get(5)?,
        payload: row.get(6)?,
        created_at: row.get(7)?,
    })
}

pub(crate) const PROBLEM_COLUMNS: &str =
    "id, card_id, execution_id, kind, signature, summary, payload, created_at";

pub(crate) fn problem_from_row(row: &Row<'_>) -> rusqlite::Result<Problem> {
    Ok(Problem {
        id: row.get(0)?,
        card_id: row.get(1)?,
        execution_id: row.get(2)?,
        kind: row.get(3)?,
        signature: row.get(4)?,
        summary: row.get(5)?,
        payload: row.get(6)?,
        created_at: row.get(7)?,
    })
}

pub(crate) const QUOTA_COLUMNS: &str =
    "id, harness, period_start, period_end, reason, payload, created_at, updated_at";

pub(crate) fn quota_from_row(row: &Row<'_>) -> rusqlite::Result<Quota> {
    Ok(Quota {
        id: row.get(0)?,
        harness: row.get(1)?,
        period_start: row.get(2)?,
        period_end: row.get(3)?,
        reason: row.get(4)?,
        payload: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

pub(crate) const QUOTA_HOLD_COLUMNS: &str =
    "id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at, released_at";

pub(crate) fn quota_hold_from_row(row: &Row<'_>) -> rusqlite::Result<QuotaHold> {
    let stage: String = row.get(2)?;
    Ok(QuotaHold {
        id: row.get(0)?,
        card_id: row.get(1)?,
        stage: Stage::parse(&stage).ok_or_else(|| invalid_enum("quota_holds.stage"))?,
        attempt: row.get(3)?,
        slot: row.get(4)?,
        harness: row.get(5)?,
        infra_retry: row.get(6)?,
        reason: row.get(7)?,
        until: row.get(8)?,
        created_at: row.get(9)?,
        released_at: row.get(10)?,
    })
}

pub(crate) const QUOTA_CLOSURE_COLUMNS: &str =
    "id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at";

pub(crate) fn quota_closure_from_row(row: &Row<'_>) -> rusqlite::Result<QuotaClosure> {
    let stage: String = row.get(2)?;
    Ok(QuotaClosure {
        id: row.get(0)?,
        card_id: row.get(1)?,
        stage: Stage::parse(&stage).ok_or_else(|| invalid_enum("quota_closures.stage"))?,
        attempt: row.get(3)?,
        slot: row.get(4)?,
        harness: row.get(5)?,
        infra_retry: row.get(6)?,
        reason: row.get(7)?,
        until: row.get(8)?,
        created_at: row.get(9)?,
    })
}

pub(crate) const SELECTION_COLUMNS: &str = "id, card_id, actor_id, initiator_id, approver_id, revision, revision_sha256, digest, self_approved, created_at, updated_at";

pub(crate) fn selection_from_row(row: &Row<'_>) -> rusqlite::Result<Selection> {
    let approved: Option<i64> = row.get(8)?;
    Ok(Selection {
        id: row.get(0)?,
        card_id: row.get(1)?,
        actor_id: row.get(2)?,
        initiator_id: row.get(3)?,
        approver_id: row.get(4)?,
        revision: row.get(5)?,
        revision_sha256: row.get(6)?,
        digest: row.get(7)?,
        self_approved: approved.map(|value| value != 0),
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

pub(crate) const APPROVAL_COLUMNS: &str = "id, selection_id, card_id, revision, revision_sha256, digest, initiator_id, approver_id, self_approved, created_at";

pub(crate) fn approval_from_row(row: &Row<'_>) -> rusqlite::Result<Approval> {
    let self_approved: i64 = row.get(8)?;
    Ok(Approval {
        id: row.get(0)?,
        selection_id: row.get(1)?,
        card_id: row.get(2)?,
        revision: row.get(3)?,
        revision_sha256: row.get(4)?,
        digest: row.get(5)?,
        initiator_id: row.get(6)?,
        approver_id: row.get(7)?,
        self_approved: self_approved != 0,
        created_at: row.get(9)?,
    })
}

pub(crate) const OUTBOX_COLUMNS: &str = "id, dispatch_key, effect_type, payload, status, claim_id, claimed_at, lease_until, attempts, result, created_at, updated_at";

pub(crate) fn outbox_from_row(row: &Row<'_>) -> rusqlite::Result<OutboxEntry> {
    let status: String = row.get(4)?;
    Ok(OutboxEntry {
        id: row.get(0)?,
        dispatch_key: row.get(1)?,
        effect_type: row.get(2)?,
        payload: row.get(3)?,
        status: OutboxStatus::parse(&status).ok_or_else(|| invalid_enum("outbox.status"))?,
        claim_id: row.get(5)?,
        claimed_at: row.get(6)?,
        lease_until: row.get(7)?,
        attempts: row.get(8)?,
        result: row.get(9)?,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

pub(crate) const USER_COLUMNS: &str = "id, username, password_hash, role, disabled_at, created_at";

pub(crate) fn user_from_row(row: &Row<'_>) -> rusqlite::Result<User> {
    let role: String = row.get(3)?;
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        password_hash: row.get(2)?,
        role: UserRole::parse(&role).ok_or_else(|| invalid_enum("users.role"))?,
        disabled_at: row.get(4)?,
        created_at: row.get(5)?,
    })
}

pub(crate) const SESSION_COLUMNS: &str =
    "id, user_id, created_at, last_seen_at, expires_at, revoked_at";

pub(crate) fn session_from_row(row: &Row<'_>) -> rusqlite::Result<Session> {
    Ok(Session {
        id: row.get(0)?,
        user_id: row.get(1)?,
        created_at: row.get(2)?,
        last_seen_at: row.get(3)?,
        expires_at: row.get(4)?,
        revoked_at: row.get(5)?,
    })
}

pub(crate) const TOKEN_COLUMNS: &str =
    "id, user_id, label, created_at, expires_at, revoked_at, last_used_at";

pub(crate) fn token_from_row(row: &Row<'_>) -> rusqlite::Result<Token> {
    Ok(Token {
        id: row.get(0)?,
        user_id: row.get(1)?,
        label: row.get(2)?,
        created_at: row.get(3)?,
        expires_at: row.get(4)?,
        revoked_at: row.get(5)?,
        last_used_at: row.get(6)?,
    })
}

pub(crate) const AUDIT_COLUMNS: &str = "id, actor_id, actor_kind, session_or_token_id, action, target_type, target_id, repo, card_version, request_id, result, reason, origin, created_at";

pub(crate) fn audit_from_row(row: &Row<'_>) -> rusqlite::Result<AuditEntry> {
    let actor_kind: String = row.get(2)?;
    let origin: String = row.get(12)?;
    Ok(AuditEntry {
        id: row.get(0)?,
        actor_id: row.get(1)?,
        actor_kind: ActorKind::parse(&actor_kind),
        session_or_token_id: row.get(3)?,
        action: row.get(4)?,
        target_type: row.get(5)?,
        target_id: row.get(6)?,
        repo: row.get(7)?,
        card_version: row.get(8)?,
        request_id: row.get(9)?,
        result: row.get(10)?,
        reason: row.get(11)?,
        origin: Origin::parse(&origin).ok_or_else(|| invalid_enum("audit_log.origin"))?,
        created_at: row.get(13)?,
    })
}

// Each typed read method below runs a short BEGIN DEFERRED/COMMIT/ROLLBACK transaction
// individually; it is not a multi-call snapshot across method invocations.
impl Reader<'_> {
    fn with_read<T>(
        &self,
        operation: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.conn
            .execute_batch("BEGIN DEFERRED")
            .map_err(map_sqlite)?;
        match operation(&self.conn) {
            Ok(value) => {
                if let Err(error) = self.conn.execute_batch("COMMIT") {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    return Err(map_sqlite(error));
                }
                Ok(value)
            }
            Err(error) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    // ---------------- cards ----------------

    pub fn card_by_id(&self, id: &str) -> Result<Option<Card>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {CARD_COLUMNS} FROM cards WHERE id = ?1"),
                params![id],
                card_from_row,
            )
        })
    }

    pub fn card_by_repo_key(&self, repo: &str, key: &str) -> Result<Option<Card>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {CARD_COLUMNS} FROM cards WHERE repo = ?1 AND key = ?2"),
                params![repo, key],
                card_from_row,
            )
        })
    }

    pub fn cards_by_repo(&self, repo: &str) -> Result<Vec<Card>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!("SELECT {CARD_COLUMNS} FROM cards WHERE repo = ?1 ORDER BY key, id"),
                params![repo],
                card_from_row,
            )
        })
    }

    pub fn cards_by_parent(&self, parent_id: &str) -> Result<Vec<Card>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!("SELECT {CARD_COLUMNS} FROM cards WHERE parent_id = ?1 ORDER BY key, id"),
                params![parent_id],
                card_from_row,
            )
        })
    }

    pub fn card_children(&self, parent_id: &str) -> Result<Vec<Card>, StoreError> {
        self.cards_by_parent(parent_id)
    }

    pub fn cards_by_state(&self, repo: &str, state: CardState) -> Result<Vec<Card>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {CARD_COLUMNS} FROM cards WHERE repo = ?1 AND state = ?2 ORDER BY key, id"
                ),
                params![repo, state.as_str()],
                card_from_row,
            )
        })
    }

    pub fn cards_by_version(&self, repo: &str, version: i64) -> Result<Vec<Card>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {CARD_COLUMNS} FROM cards WHERE repo = ?1 AND version = ?2 ORDER BY key, id"
                ),
                params![repo, version],
                card_from_row,
            )
        })
    }

    pub fn card_tree(&self, root_id: &str) -> Result<Vec<Card>, StoreError> {
        self.with_read(|conn| {
            let sql = format!(
                "WITH RECURSIVE tree(id) AS (SELECT id FROM cards WHERE id = ?1 UNION ALL SELECT c.id FROM cards c JOIN tree t ON c.parent_id = t.id) SELECT {CARD_COLUMNS} FROM cards WHERE id IN (SELECT id FROM tree) ORDER BY key, id"
            );
            let mut statement = conn.prepare(&sql).map_err(map_sqlite)?;
            let rows = statement
                .query_map(params![root_id], card_from_row)
                .map_err(map_sqlite)?;
            let mut cards = Vec::new();
            for row in rows {
                cards.push(row.map_err(map_sqlite)?);
            }
            Ok(cards)
        })
    }

    // ---------------- requests ----------------

    pub fn request_by_id(&self, id: &str) -> Result<Option<RequestRecord>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {REQUEST_COLUMNS} FROM requests WHERE id = ?1"),
                params![id],
                request_from_row,
            )
        })
    }

    pub fn request_by_actor_request(
        &self,
        actor_id: &str,
        request_id: &str,
    ) -> Result<Option<RequestRecord>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!(
                    "SELECT {REQUEST_COLUMNS} FROM requests WHERE actor_id = ?1 AND request_id = ?2"
                ),
                params![actor_id, request_id],
                request_from_row,
            )
        })
    }

    pub fn requests_by_actor(&self, actor_id: &str) -> Result<Vec<RequestRecord>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {REQUEST_COLUMNS} FROM requests WHERE actor_id = ?1 ORDER BY created_at, id"
                ),
                params![actor_id],
                request_from_row,
            )
        })
    }

    pub fn requests_for_card(&self, card_id: &str) -> Result<Vec<RequestRecord>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {REQUEST_COLUMNS} FROM requests WHERE card_id = ?1 ORDER BY created_at, id"
                ),
                params![card_id],
                request_from_row,
            )
        })
    }

    // ---------------- executions ----------------

    pub fn execution_by_id(&self, id: &str) -> Result<Option<Execution>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {EXECUTION_COLUMNS} FROM executions WHERE id = ?1"),
                params![id],
                execution_from_row,
            )
        })
    }

    pub fn execution_by_dispatch_key(
        &self,
        dispatch_key: &str,
    ) -> Result<Option<Execution>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {EXECUTION_COLUMNS} FROM executions WHERE dispatch_key = ?1"),
                params![dispatch_key],
                execution_from_row,
            )
        })
    }

    pub fn executions_by_card(&self, card_id: &str) -> Result<Vec<Execution>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {EXECUTION_COLUMNS} FROM executions WHERE card_id = ?1 ORDER BY created_at, id"
                ),
                params![card_id],
                execution_from_row,
            )
        })
    }

    pub fn active_execution(
        &self,
        card_id: &str,
        stage: Stage,
        attempt: i64,
        slot: &str,
    ) -> Result<Option<Execution>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!(
                    "SELECT {EXECUTION_COLUMNS} FROM executions WHERE card_id = ?1 AND stage = ?2 AND attempt = ?3 AND slot = ?4 AND state NOT IN ('accepted','failed','cancelled')"
                ),
                params![card_id, stage.as_str(), attempt, slot],
                execution_from_row,
            )
        })
    }

    pub fn active_executions_for_card(&self, card_id: &str) -> Result<Vec<Execution>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {EXECUTION_COLUMNS} FROM executions WHERE card_id = ?1 AND state NOT IN ('accepted','failed','cancelled') ORDER BY created_at, id"
                ),
                params![card_id],
                execution_from_row,
            )
        })
    }

    // ---------------- artifacts ----------------

    pub fn artifact_meta(&self, id: &str) -> Result<Option<ArtifactMeta>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {ARTIFACT_META_COLUMNS} FROM artifacts WHERE id = ?1"),
                params![id],
                artifact_meta_from_row,
            )
        })
    }

    pub fn artifact_content(&self, id: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.with_read(|conn| {
            conn.query_row(
                "SELECT content FROM artifacts WHERE id = ?1",
                params![id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(map_sqlite)
        })
    }

    pub fn artifact(&self, id: &str) -> Result<Option<Artifact>, StoreError> {
        self.with_read(|conn| {
            conn.query_row(
                "SELECT id, execution_id, card_id, kind, digest, sha256, size, content, metadata, created_at FROM artifacts WHERE id = ?1",
                params![id],
                |row| {
                    let meta = ArtifactMeta {
                        id: row.get(0)?,
                        execution_id: row.get(1)?,
                        card_id: row.get(2)?,
                        kind: row.get(3)?,
                        digest: row.get(4)?,
                        sha256: row.get(5)?,
                        size: row.get(6)?,
                        metadata: row.get(8)?,
                        created_at: row.get(9)?,
                    };
                    Ok(Artifact {
                        meta,
                        content: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(map_sqlite)
        })
    }

    pub fn artifacts_for_card(&self, card_id: &str) -> Result<Vec<ArtifactMeta>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {ARTIFACT_META_COLUMNS} FROM artifacts WHERE card_id = ?1 ORDER BY created_at, id"
                ),
                params![card_id],
                artifact_meta_from_row,
            )
        })
    }

    pub fn artifacts_for_execution(
        &self,
        execution_id: &str,
    ) -> Result<Vec<ArtifactMeta>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {ARTIFACT_META_COLUMNS} FROM artifacts WHERE execution_id = ?1 ORDER BY created_at, id"
                ),
                params![execution_id],
                artifact_meta_from_row,
            )
        })
    }

    // ---------------- receipts / scores / problems ----------------

    pub fn receipt_by_id(&self, id: &str) -> Result<Option<Receipt>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {RECEIPT_COLUMNS} FROM receipts WHERE id = ?1"),
                params![id],
                receipt_from_row,
            )
        })
    }

    pub fn receipt_by_execution(&self, execution_id: &str) -> Result<Option<Receipt>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {RECEIPT_COLUMNS} FROM receipts WHERE execution_id = ?1"),
                params![execution_id],
                receipt_from_row,
            )
        })
    }

    pub fn receipts_by_card(&self, card_id: &str) -> Result<Vec<Receipt>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {RECEIPT_COLUMNS} FROM receipts WHERE card_id = ?1 ORDER BY created_at, id"
                ),
                params![card_id],
                receipt_from_row,
            )
        })
    }

    pub fn score_by_id(&self, id: &str) -> Result<Option<Score>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {SCORE_COLUMNS} FROM scores WHERE id = ?1"),
                params![id],
                score_from_row,
            )
        })
    }

    pub fn score_by_execution_category(
        &self,
        execution_id: &str,
        category: &str,
    ) -> Result<Option<Score>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!(
                    "SELECT {SCORE_COLUMNS} FROM scores WHERE execution_id = ?1 AND category = ?2"
                ),
                params![execution_id, category],
                score_from_row,
            )
        })
    }

    pub fn scores_by_card(&self, card_id: &str) -> Result<Vec<Score>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {SCORE_COLUMNS} FROM scores WHERE card_id = ?1 ORDER BY created_at, id"
                ),
                params![card_id],
                score_from_row,
            )
        })
    }

    pub fn scores_by_execution(&self, execution_id: &str) -> Result<Vec<Score>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {SCORE_COLUMNS} FROM scores WHERE execution_id = ?1 ORDER BY category, id"
                ),
                params![execution_id],
                score_from_row,
            )
        })
    }

    pub fn problem_by_id(&self, id: &str) -> Result<Option<Problem>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {PROBLEM_COLUMNS} FROM problems WHERE id = ?1"),
                params![id],
                problem_from_row,
            )
        })
    }

    pub fn problems_by_card(&self, card_id: &str) -> Result<Vec<Problem>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {PROBLEM_COLUMNS} FROM problems WHERE card_id = ?1 ORDER BY created_at, id"
                ),
                params![card_id],
                problem_from_row,
            )
        })
    }

    pub fn problems_by_signature(&self, signature: &str) -> Result<Vec<Problem>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {PROBLEM_COLUMNS} FROM problems WHERE signature = ?1 ORDER BY created_at, id"
                ),
                params![signature],
                problem_from_row,
            )
        })
    }

    // ---------------- quotas / holds / closures ----------------

    pub fn quota_by_harness_period(
        &self,
        harness: &str,
        period_start: i64,
    ) -> Result<Option<Quota>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!(
                    "SELECT {QUOTA_COLUMNS} FROM quotas WHERE harness = ?1 AND period_start = ?2"
                ),
                params![harness, period_start],
                quota_from_row,
            )
        })
    }

    pub fn quota_holds_for_card(&self, card_id: &str) -> Result<Vec<QuotaHold>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {QUOTA_HOLD_COLUMNS} FROM quota_holds WHERE card_id = ?1 ORDER BY created_at, id"
                ),
                params![card_id],
                quota_hold_from_row,
            )
        })
    }

    pub fn quota_hold_active(
        &self,
        card_id: &str,
        stage: Stage,
        attempt: i64,
        slot: &str,
        infra_retry: i64,
    ) -> Result<Option<QuotaHold>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!(
                    "SELECT {QUOTA_HOLD_COLUMNS} FROM quota_holds WHERE card_id = ?1 AND stage = ?2 AND attempt = ?3 AND slot = ?4 AND infra_retry = ?5 AND released_at IS NULL"
                ),
                params![card_id, stage.as_str(), attempt, slot, infra_retry],
                quota_hold_from_row,
            )
        })
    }

    pub fn quota_closures_for_card(&self, card_id: &str) -> Result<Vec<QuotaClosure>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {QUOTA_CLOSURE_COLUMNS} FROM quota_closures WHERE card_id = ?1 ORDER BY created_at, id"
                ),
                params![card_id],
                quota_closure_from_row,
            )
        })
    }

    pub fn quota_closure(
        &self,
        card_id: &str,
        stage: Stage,
        attempt: i64,
        slot: &str,
        infra_retry: i64,
    ) -> Result<Option<QuotaClosure>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!(
                    "SELECT {QUOTA_CLOSURE_COLUMNS} FROM quota_closures WHERE card_id = ?1 AND stage = ?2 AND attempt = ?3 AND slot = ?4 AND infra_retry = ?5"
                ),
                params![card_id, stage.as_str(), attempt, slot, infra_retry],
                quota_closure_from_row,
            )
        })
    }

    // ---------------- selections / approvals ----------------

    pub fn selection_by_id(&self, id: &str) -> Result<Option<Selection>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {SELECTION_COLUMNS} FROM selections WHERE id = ?1"),
                params![id],
                selection_from_row,
            )
        })
    }

    pub fn selections_for_card(&self, card_id: &str) -> Result<Vec<Selection>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {SELECTION_COLUMNS} FROM selections WHERE card_id = ?1 ORDER BY created_at, id"
                ),
                params![card_id],
                selection_from_row,
            )
        })
    }

    pub fn approval_by_id(&self, id: &str) -> Result<Option<Approval>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {APPROVAL_COLUMNS} FROM approvals WHERE id = ?1"),
                params![id],
                approval_from_row,
            )
        })
    }

    pub fn approval_for_selection(
        &self,
        selection_id: &str,
    ) -> Result<Option<Approval>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!(
                    "SELECT {APPROVAL_COLUMNS} FROM approvals WHERE selection_id = ?1 ORDER BY created_at, id LIMIT 1"
                ),
                params![selection_id],
                approval_from_row,
            )
        })
    }

    pub fn approvals_for_card(&self, card_id: &str) -> Result<Vec<Approval>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {APPROVAL_COLUMNS} FROM approvals WHERE card_id = ?1 ORDER BY created_at, id"
                ),
                params![card_id],
                approval_from_row,
            )
        })
    }

    // ---------------- outbox ----------------

    pub fn outbox_by_id(&self, id: &str) -> Result<Option<OutboxEntry>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {OUTBOX_COLUMNS} FROM outbox WHERE id = ?1"),
                params![id],
                outbox_from_row,
            )
        })
    }

    pub fn outbox_by_dispatch_key(
        &self,
        dispatch_key: &str,
    ) -> Result<Option<OutboxEntry>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {OUTBOX_COLUMNS} FROM outbox WHERE dispatch_key = ?1"),
                params![dispatch_key],
                outbox_from_row,
            )
        })
    }

    pub fn outbox_by_status(&self, status: OutboxStatus) -> Result<Vec<OutboxEntry>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {OUTBOX_COLUMNS} FROM outbox WHERE status = ?1 ORDER BY created_at, id"
                ),
                params![status.as_str()],
                outbox_from_row,
            )
        })
    }

    pub fn outbox_pending(&self) -> Result<Vec<OutboxEntry>, StoreError> {
        self.outbox_by_status(OutboxStatus::Pending)
    }

    // ---------------- users / sessions / tokens ----------------

    pub fn user_by_id(&self, id: &str) -> Result<Option<User>, StoreError> {
        self.with_read(|conn| fetch_user_by_id(conn, id))
    }

    pub fn user_by_username(&self, username: &str) -> Result<Option<User>, StoreError> {
        self.with_read(|conn| fetch_user_by_username(conn, username))
    }

    pub fn users(&self) -> Result<Vec<User>, StoreError> {
        self.with_read(fetch_users)
    }

    pub fn users_by_disabled(&self, disabled: bool) -> Result<Vec<User>, StoreError> {
        self.with_read(|conn| fetch_users_by_disabled(conn, disabled))
    }

    pub fn active_admin_count(&self) -> Result<i64, StoreError> {
        self.with_read(fetch_active_admin_count)
    }

    pub fn active_admin_count_excluding(&self, user_id: &str) -> Result<i64, StoreError> {
        self.with_read(|conn| fetch_active_admin_count_excluding(conn, user_id))
    }

    pub fn session_by_id(&self, id: &str) -> Result<Option<Session>, StoreError> {
        self.with_read(|conn| fetch_session_by_id(conn, id))
    }

    pub fn session_by_hash(&self, session_hash: &str) -> Result<Option<Session>, StoreError> {
        validate_hash_lookup(session_hash)?;
        self.with_read(|conn| fetch_session_by_hash(conn, session_hash))
    }

    pub fn session_active_by_id(
        &self,
        session_id: &str,
        now: i64,
    ) -> Result<Option<Session>, StoreError> {
        self.with_read(|conn| fetch_session_active_by_id(conn, session_id, now))
    }

    pub fn session_active_by_hash(
        &self,
        session_hash: &str,
        now: i64,
    ) -> Result<Option<Session>, StoreError> {
        validate_hash_lookup(session_hash)?;
        self.with_read(|conn| fetch_session_active_by_hash(conn, session_hash, now))
    }

    pub fn sessions_for_user(&self, user_id: &str) -> Result<Vec<Session>, StoreError> {
        self.with_read(|conn| fetch_sessions_for_user(conn, user_id))
    }

    pub fn token_by_id(&self, id: &str) -> Result<Option<Token>, StoreError> {
        self.with_read(|conn| fetch_token_by_id(conn, id))
    }

    pub fn token_by_hash(&self, token_hash: &str) -> Result<Option<Token>, StoreError> {
        validate_hash_lookup(token_hash)?;
        self.with_read(|conn| fetch_token_by_hash(conn, token_hash))
    }

    pub fn token_active_by_id(
        &self,
        token_id: &str,
        now: i64,
    ) -> Result<Option<Token>, StoreError> {
        self.with_read(|conn| fetch_token_active_by_id(conn, token_id, now))
    }

    pub fn token_active_by_hash(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<Token>, StoreError> {
        validate_hash_lookup(token_hash)?;
        self.with_read(|conn| fetch_token_active_by_hash(conn, token_hash, now))
    }

    pub fn tokens_for_user(&self, user_id: &str) -> Result<Vec<Token>, StoreError> {
        self.with_read(|conn| fetch_tokens_for_user(conn, user_id))
    }

    // ---------------- audit ----------------

    pub fn audit_entry(&self, id: &str) -> Result<Option<AuditEntry>, StoreError> {
        self.with_read(|conn| {
            query_optional(
                conn,
                &format!("SELECT {AUDIT_COLUMNS} FROM audit_log WHERE id = ?1"),
                params![id],
                audit_from_row,
            )
        })
    }

    pub fn audit_entries(&self) -> Result<Vec<AuditEntry>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!("SELECT {AUDIT_COLUMNS} FROM audit_log ORDER BY created_at, id"),
                [],
                audit_from_row,
            )
        })
    }

    pub fn audit_entries_for_actor(&self, actor_id: &str) -> Result<Vec<AuditEntry>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {AUDIT_COLUMNS} FROM audit_log WHERE actor_id = ?1 ORDER BY created_at, id"
                ),
                params![actor_id],
                audit_from_row,
            )
        })
    }

    pub fn audit_entries_for_target(
        &self,
        target_type: &str,
        target_id: &str,
    ) -> Result<Vec<AuditEntry>, StoreError> {
        self.with_read(|conn| {
            query_all(
                conn,
                &format!(
                    "SELECT {AUDIT_COLUMNS} FROM audit_log WHERE target_type = ?1 AND target_id = ?2 ORDER BY created_at, id"
                ),
                params![target_type, target_id],
                audit_from_row,
            )
        })
    }
    pub fn event_head(&self, repo: Option<&str>) -> Result<Option<CardEventRecord>, StoreError> {
        self.with_read(|conn| fetch_event_head(conn, repo))
    }

    pub fn event_by_cursor_id(
        &self,
        cursor_id: &[u8; 16],
    ) -> Result<Option<CardEventRecord>, StoreError> {
        self.with_read(|conn| fetch_event_by_cursor_id(conn, cursor_id))
    }

    pub fn events_after(
        &self,
        seq: i64,
        repo: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CardEventRecord>, StoreError> {
        self.with_read(|conn| fetch_events_after(conn, seq, repo, limit))
    }

    pub fn stream_epoch(&self) -> Result<[u8; 16], StoreError> {
        self.with_read(fetch_stream_epoch)
    }
}

pub(crate) const CARD_EVENT_COLUMNS: &str =
    "seq, card_id, version, cursor_id, visibility, kind, repo, created_at";

pub(crate) fn card_event_from_row(row: &Row<'_>) -> rusqlite::Result<CardEventRecord> {
    let cursor: Vec<u8> = row.get(3)?;
    let visibility: String = row.get(4)?;
    let kind: String = row.get(5)?;
    let mut cursor_id = [0u8; 16];
    if cursor.len() != 16 {
        return Err(invalid_enum("card_events.cursor_id"));
    }
    cursor_id.copy_from_slice(&cursor);
    Ok(CardEventRecord {
        seq: row.get(0)?,
        card_id: row.get(1)?,
        version: row.get(2)?,
        cursor_id,
        visibility: CardEventVisibility::parse(&visibility)
            .ok_or_else(|| invalid_enum("card_events.visibility"))?,
        kind: CardEventKind::parse(&kind).ok_or_else(|| invalid_enum("card_events.kind"))?,
        repo: row.get(6)?,
        created_at: row.get(7)?,
    })
}

pub(crate) fn fetch_event_head(
    conn: &Connection,
    repo: Option<&str>,
) -> Result<Option<CardEventRecord>, StoreError> {
    match repo {
        Some(repo) => query_optional(
            conn,
            &format!(
                "SELECT {CARD_EVENT_COLUMNS} FROM card_events WHERE repo = ?1 ORDER BY seq DESC LIMIT 1"
            ),
            params![repo],
            card_event_from_row,
        ),
        None => query_optional(
            conn,
            &format!("SELECT {CARD_EVENT_COLUMNS} FROM card_events ORDER BY seq DESC LIMIT 1"),
            [],
            card_event_from_row,
        ),
    }
}

pub(crate) fn fetch_event_by_cursor_id(
    conn: &Connection,
    cursor_id: &[u8],
) -> Result<Option<CardEventRecord>, StoreError> {
    if cursor_id.len() != 16 {
        return Err(StoreError::Validation(
            "cursor_id must be 16 bytes".to_string(),
        ));
    }
    query_optional(
        conn,
        &format!("SELECT {CARD_EVENT_COLUMNS} FROM card_events WHERE cursor_id = ?1"),
        params![cursor_id],
        card_event_from_row,
    )
}

pub(crate) fn fetch_events_after(
    conn: &Connection,
    seq: i64,
    repo: Option<&str>,
    limit: usize,
) -> Result<Vec<CardEventRecord>, StoreError> {
    if seq < 0 {
        return Err(StoreError::Validation(
            "event cursor sequence must be non-negative".to_string(),
        ));
    }
    let limit = limit.clamp(1, 512) as i64;
    match repo {
        Some(repo) => query_all(
            conn,
            &format!(
                "SELECT {CARD_EVENT_COLUMNS} FROM card_events WHERE seq > ?1 AND repo = ?2 ORDER BY seq ASC LIMIT ?3"
            ),
            params![seq, repo, limit],
            card_event_from_row,
        ),
        None => query_all(
            conn,
            &format!(
                "SELECT {CARD_EVENT_COLUMNS} FROM card_events WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2"
            ),
            params![seq, limit],
            card_event_from_row,
        ),
    }
}

pub(crate) fn fetch_stream_epoch(conn: &Connection) -> Result<[u8; 16], StoreError> {
    let epoch: Vec<u8> = conn
        .query_row("SELECT epoch FROM stream_epoch WHERE id = 1", [], |row| {
            row.get(0)
        })
        .map_err(|_| StoreError::Corrupt("stream_epoch missing".to_string()))?;
    if epoch.len() != 16 {
        return Err(StoreError::Corrupt(
            "stream_epoch length invalid".to_string(),
        ));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&epoch);
    Ok(out)
}

pub(crate) fn validate_hash_lookup(hash: &str) -> Result<(), StoreError> {
    if !is_sha256_hex(hash) {
        return Err(StoreError::Validation(
            "hash must be lowercase SHA-256 hex".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn fetch_user_by_id(conn: &Connection, id: &str) -> Result<Option<User>, StoreError> {
    query_optional(
        conn,
        &format!("SELECT {USER_COLUMNS} FROM users WHERE id = ?1"),
        params![id],
        user_from_row,
    )
}

pub(crate) fn fetch_user_by_username(
    conn: &Connection,
    username: &str,
) -> Result<Option<User>, StoreError> {
    query_optional(
        conn,
        &format!("SELECT {USER_COLUMNS} FROM users WHERE username = ?1 COLLATE NOCASE"),
        params![username],
        user_from_row,
    )
}

pub(crate) fn fetch_users(conn: &Connection) -> Result<Vec<User>, StoreError> {
    query_all(
        conn,
        &format!("SELECT {USER_COLUMNS} FROM users ORDER BY username COLLATE NOCASE, id"),
        [],
        user_from_row,
    )
}

pub(crate) fn fetch_users_by_disabled(
    conn: &Connection,
    disabled: bool,
) -> Result<Vec<User>, StoreError> {
    let sql = if disabled {
        format!(
            "SELECT {USER_COLUMNS} FROM users WHERE disabled_at IS NOT NULL ORDER BY username COLLATE NOCASE, id"
        )
    } else {
        format!(
            "SELECT {USER_COLUMNS} FROM users WHERE disabled_at IS NULL ORDER BY username COLLATE NOCASE, id"
        )
    };
    query_all(conn, &sql, [], user_from_row)
}

pub(crate) fn fetch_active_admin_count(conn: &Connection) -> Result<i64, StoreError> {
    conn.query_row(
        "SELECT count(*) FROM users WHERE role = 'admin' AND disabled_at IS NULL",
        [],
        |row| row.get(0),
    )
    .map_err(map_sqlite)
}

pub(crate) fn fetch_active_admin_count_excluding(
    conn: &Connection,
    user_id: &str,
) -> Result<i64, StoreError> {
    conn.query_row(
        "SELECT count(*) FROM users WHERE role = 'admin' AND disabled_at IS NULL AND id <> ?1",
        params![user_id],
        |row| row.get(0),
    )
    .map_err(map_sqlite)
}

pub(crate) fn fetch_session_by_id(
    conn: &Connection,
    id: &str,
) -> Result<Option<Session>, StoreError> {
    query_optional(
        conn,
        &format!("SELECT {SESSION_COLUMNS} FROM sessions WHERE id = ?1"),
        params![id],
        session_from_row,
    )
}

pub(crate) fn fetch_session_by_hash(
    conn: &Connection,
    session_hash: &str,
) -> Result<Option<Session>, StoreError> {
    query_optional(
        conn,
        &format!("SELECT {SESSION_COLUMNS} FROM sessions WHERE session_hash = ?1"),
        params![session_hash],
        session_from_row,
    )
}

pub(crate) fn fetch_session_active_by_id(
    conn: &Connection,
    session_id: &str,
    now: i64,
) -> Result<Option<Session>, StoreError> {
    query_optional(
        conn,
        "SELECT s.id, s.user_id, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?1 AND s.revoked_at IS NULL AND s.expires_at > ?2 AND u.disabled_at IS NULL",
        params![session_id, now],
        session_from_row,
    )
}

pub(crate) fn fetch_session_active_by_hash(
    conn: &Connection,
    session_hash: &str,
    now: i64,
) -> Result<Option<Session>, StoreError> {
    query_optional(
        conn,
        "SELECT s.id, s.user_id, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.session_hash = ?1 AND s.revoked_at IS NULL AND s.expires_at > ?2 AND u.disabled_at IS NULL",
        params![session_hash, now],
        session_from_row,
    )
}

pub(crate) fn fetch_sessions_for_user(
    conn: &Connection,
    user_id: &str,
) -> Result<Vec<Session>, StoreError> {
    query_all(
        conn,
        &format!(
            "SELECT {SESSION_COLUMNS} FROM sessions WHERE user_id = ?1 ORDER BY created_at, id"
        ),
        params![user_id],
        session_from_row,
    )
}

pub(crate) fn fetch_token_by_id(conn: &Connection, id: &str) -> Result<Option<Token>, StoreError> {
    query_optional(
        conn,
        &format!("SELECT {TOKEN_COLUMNS} FROM tokens WHERE id = ?1"),
        params![id],
        token_from_row,
    )
}

pub(crate) fn fetch_token_by_hash(
    conn: &Connection,
    token_hash: &str,
) -> Result<Option<Token>, StoreError> {
    query_optional(
        conn,
        &format!("SELECT {TOKEN_COLUMNS} FROM tokens WHERE token_hash = ?1"),
        params![token_hash],
        token_from_row,
    )
}

pub(crate) fn fetch_token_active_by_id(
    conn: &Connection,
    token_id: &str,
    now: i64,
) -> Result<Option<Token>, StoreError> {
    query_optional(
        conn,
        "SELECT t.id, t.user_id, t.label, t.created_at, t.expires_at, t.revoked_at, t.last_used_at FROM tokens t JOIN users u ON u.id = t.user_id WHERE t.id = ?1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > ?2) AND u.disabled_at IS NULL",
        params![token_id, now],
        token_from_row,
    )
}

pub(crate) fn fetch_token_active_by_hash(
    conn: &Connection,
    token_hash: &str,
    now: i64,
) -> Result<Option<Token>, StoreError> {
    query_optional(
        conn,
        "SELECT t.id, t.user_id, t.label, t.created_at, t.expires_at, t.revoked_at, t.last_used_at FROM tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > ?2) AND u.disabled_at IS NULL",
        params![token_hash, now],
        token_from_row,
    )
}

pub(crate) fn fetch_tokens_for_user(
    conn: &Connection,
    user_id: &str,
) -> Result<Vec<Token>, StoreError> {
    query_all(
        conn,
        &format!("SELECT {TOKEN_COLUMNS} FROM tokens WHERE user_id = ?1 ORDER BY created_at, id"),
        params![user_id],
        token_from_row,
    )
}
