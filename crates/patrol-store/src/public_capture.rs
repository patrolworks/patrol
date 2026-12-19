//! R6.3.2 public event capture (A1/A2).
//!
//! The store knows nothing about trace/HTTP/DTO/HMAC. It offers two narrow things:
//!
//! 1. [`spec_round_phase`]: the phase of a `spec-multi-v1` card derived inside the current
//!    `WriteTxn` from its immutable spec round/decision artifacts (blind round open or not, the
//!    latest revealed round attempt and the public rework count).
//! 2. A post-commit tap: when installed, `Store::write` materializes a minimal public projection
//!    for every `card_events` row with `visibility='public'` flushed by the single choke point, in
//!    the same transaction (after the flush, before `COMMIT`), drops it on rollback, and only after
//!    a successful `COMMIT` hands the immutable batch to the tap with a non-blocking `try_send`.
//!    `blind_public` rows are never materialized. Nothing here ever re-reads historical rows,
//!    `audit_log` or the outbox.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::Mutex;

use rusqlite::{params, Connection};

use crate::error::map_sqlite;
use crate::model::{CardEventKind, CardEventRecord, CardEventVisibility, CardState, Stage};
use crate::StoreError;

/// Workflow name of blind spec cards.
pub const SPEC_WORKFLOW: &str = "spec-multi-v1";
const KIND_ROUND: &str = "spec-round-v1";
const KIND_DECISION: &str = "spec-decision-v1";

/// Phase of a spec card computed from its round/decision artifacts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpecRoundPhase {
    /// The latest round (max generation, round) has no decision artifact yet: blind window.
    /// Fail-closed: an unparseable round/decision artifact also reports `true`.
    pub blind_round_open: bool,
    /// `attempt` of the latest revealed decision (max generation, round), if any.
    pub latest_revealed_attempt: Option<i64>,
    /// Revealed `no_winner` decisions followed by another round of the same generation.
    pub rework_count: u64,
}

/// Public card metrics materialized at capture time (gauges; denominator = one card).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicCardMetrics {
    /// Capture time minus card creation time, in milliseconds (never negative).
    pub duration_ms: u64,
    /// Public review rework rounds at capture (spec: revealed `no_winner` decisions that led to a
    /// new round; non-spec cards: 0).
    pub rework_count: u64,
    /// Executions of the card in a terminal state (`accepted`/`failed`/`cancelled`) at capture.
    pub execution_count: u64,
}

/// Immutable public projection of one `card_events` row with `visibility='public'`, captured in
/// the same `WriteTxn` that flushed it. `card_id` is the raw internal id: it stays in-process and
/// is only ever used by the server as HMAC input (never logged, never exported).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicEventCapture {
    pub seq: i64,
    pub card_id: String,
    pub repo: String,
    pub version: i64,
    pub kind: CardEventKind,
    pub cursor_id: [u8; 16],
    pub stream_epoch: [u8; 16],
    pub created_at: i64,
    pub state: CardState,
    pub stage: Option<Stage>,
    /// Provable public round: spec cards use the latest revealed decision attempt (none before
    /// the first reveal); other cards use `cards.attempt` when present.
    pub public_round: Option<u64>,
    pub metrics: PublicCardMetrics,
}

impl fmt::Debug for PublicEventCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicEventCapture")
            .field("seq", &self.seq)
            .field("kind", &self.kind)
            .field("state", &self.state)
            .field("stage", &self.stage)
            .field("public_round", &self.public_round)
            .finish_non_exhaustive()
    }
}

/// Post-commit tap: bounded channel sender plus a drop counter for full/disconnected channels.
#[derive(Default)]
pub(crate) struct PublicTap {
    sender: Mutex<Option<SyncSender<Vec<PublicEventCapture>>>>,
    dropped: AtomicU64,
}

impl PublicTap {
    pub(crate) fn install(&self, sender: SyncSender<Vec<PublicEventCapture>>) {
        if let Ok(mut guard) = self.sender.lock() {
            *guard = Some(sender);
        }
    }

    pub(crate) fn remove(&self) {
        if let Ok(mut guard) = self.sender.lock() {
            *guard = None;
        }
    }

    pub(crate) fn current(&self) -> Option<SyncSender<Vec<PublicEventCapture>>> {
        self.sender.lock().ok().and_then(|guard| guard.clone())
    }

    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub(crate) fn add_dropped(&self, count: u64) {
        self.dropped.fetch_add(count, Ordering::Relaxed);
    }
}

/// Non-blocking post-commit hand-off. Never blocks the writer; a full or closed channel drops the
/// batch and counts each event as dropped (declared loss, never retried from the database).
pub(crate) fn offer(
    sender: &SyncSender<Vec<PublicEventCapture>>,
    batch: Vec<PublicEventCapture>,
) -> u64 {
    if batch.is_empty() {
        return 0;
    }
    let count = batch.len() as u64;
    match sender.try_send(batch) {
        Ok(()) => 0,
        Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => count,
    }
}

pub(crate) fn extract_json_string(content: &[u8], field: &str) -> Option<String> {
    let text = std::str::from_utf8(content).ok()?;
    let needle = format!("\"{field}\"");
    let mut from = 0usize;
    while let Some(relative) = text[from..].find(&needle) {
        let start = from + relative;
        let after = text[start + needle.len()..].trim_start();
        if let Some(value) = after.strip_prefix(':') {
            if let Some(rest) = value.trim_start().strip_prefix('"') {
                let end = rest.find('"')?;
                let candidate = &rest[..end];
                if !candidate.contains('\\') {
                    return Some(candidate.to_string());
                }
                return None;
            }
        }
        from = start + needle.len();
    }
    None
}

/// Phase of a spec card from its immutable artifacts (same connection/transaction as the caller).
pub(crate) fn spec_round_phase(
    conn: &Connection,
    card_id: &str,
) -> Result<SpecRoundPhase, StoreError> {
    let mut stmt = conn
        .prepare("SELECT kind, content FROM artifacts WHERE card_id = ?1 AND kind IN (?2, ?3)")
        .map_err(map_sqlite)?;
    let rows = stmt
        .query_map(params![card_id, KIND_ROUND, KIND_DECISION], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(map_sqlite)?;
    let mut rounds: Vec<(i64, i64)> = Vec::new();
    let mut decisions: Vec<(i64, i64, i64, bool)> = Vec::new();
    let mut malformed = false;
    for row in rows {
        let (kind, content) = row.map_err(map_sqlite)?;
        let generation = crate::effect::extract_json_u64(&content, "generation");
        let round = crate::effect::extract_json_u64(&content, "round");
        match (kind.as_str(), generation, round) {
            (KIND_ROUND, Some(g), Some(r)) => rounds.push((g, r)),
            (KIND_DECISION, Some(g), Some(r)) => {
                let attempt = crate::effect::extract_json_u64(&content, "attempt");
                let no_winner =
                    extract_json_string(&content, "decision").as_deref() == Some("no_winner");
                match attempt {
                    Some(a) => decisions.push((g, r, a, no_winner)),
                    None => malformed = true,
                }
            }
            _ => malformed = true,
        }
    }
    let latest_round = rounds.iter().copied().max();
    let blind_round_open = malformed
        || match latest_round {
            Some((g, r)) => !decisions.iter().any(|d| d.0 == g && d.1 == r),
            None => false,
        };
    let latest_revealed_attempt = decisions.iter().max_by_key(|d| (d.0, d.1)).map(|d| d.2);
    let rework_count = decisions
        .iter()
        .filter(|d| d.3 && rounds.iter().any(|r| r.0 == d.0 && r.1 == d.1 + 1))
        .count() as u64;
    Ok(SpecRoundPhase {
        blind_round_open,
        latest_revealed_attempt,
        rework_count,
    })
}

/// `true` when `card_id` is a spec card whose latest round is still blind (or unreadable).
pub(crate) fn card_blind_round_open(conn: &Connection, card_id: &str) -> Result<bool, StoreError> {
    let workflow: Option<String> = conn
        .query_row(
            "SELECT workflow FROM cards WHERE id = ?1",
            params![card_id],
            |row| row.get(0),
        )
        .map_err(map_sqlite)?;
    if workflow.as_deref() != Some(SPEC_WORKFLOW) {
        return Ok(false);
    }
    Ok(spec_round_phase(conn, card_id)?.blind_round_open)
}

/// Phase-aware visibility for paths that historically always published `blind_public` for spec
/// cards (A1): blind while the latest spec round is open, public otherwise.
pub(crate) fn phase_visibility(
    conn: &Connection,
    card_id: &str,
) -> Result<CardEventVisibility, StoreError> {
    if card_blind_round_open(conn, card_id)? {
        Ok(CardEventVisibility::BlindPublic)
    } else {
        Ok(CardEventVisibility::Public)
    }
}

/// Materialize the public projection for every flushed `public` row (same transaction).
pub(crate) fn capture_public(
    conn: &Connection,
    records: &[CardEventRecord],
) -> Result<Vec<PublicEventCapture>, StoreError> {
    let public: Vec<&CardEventRecord> = records
        .iter()
        .filter(|record| record.visibility == CardEventVisibility::Public)
        .collect();
    if public.is_empty() {
        return Ok(Vec::new());
    }
    let stream_epoch = crate::read::fetch_stream_epoch(conn)?;
    let mut out = Vec::with_capacity(public.len());
    for record in public {
        let card = crate::write::fetch_card(conn, &record.card_id)?
            .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
        let execution_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM executions WHERE card_id = ?1 AND state IN ('accepted','failed','cancelled')",
                params![card.id],
                |row| row.get(0),
            )
            .map_err(map_sqlite)?;
        let (public_round, rework_count) = if card.workflow.as_deref() == Some(SPEC_WORKFLOW) {
            let phase = spec_round_phase(conn, &card.id)?;
            (
                phase
                    .latest_revealed_attempt
                    .and_then(|attempt| u64::try_from(attempt).ok()),
                phase.rework_count,
            )
        } else {
            (card.attempt.and_then(|a| u64::try_from(a).ok()), 0)
        };
        out.push(PublicEventCapture {
            seq: record.seq,
            card_id: card.id.clone(),
            repo: record.repo.clone(),
            version: record.version,
            kind: record.kind,
            cursor_id: record.cursor_id,
            stream_epoch,
            created_at: record.created_at,
            state: card.state,
            stage: card.stage,
            public_round,
            metrics: PublicCardMetrics {
                duration_ms: u64::try_from(record.created_at.saturating_sub(card.created_at))
                    .unwrap_or(0),
                rework_count,
                execution_count: u64::try_from(execution_count).unwrap_or(0),
            },
        });
    }
    Ok(out)
}
