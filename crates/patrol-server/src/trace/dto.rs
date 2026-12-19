//! Frozen `trace/1` DTOs in the closed `patrol.v1` profile, built from one immutable store
//! capture. The DTO carries only: profile/visibility, the mapped `(project, repository)`, the
//! opaque `card_ref`, the per-round `run_id`, the closed stage enum and, on decision/terminal
//! events, the three exact gauges. No raw card id/key/title/payload, prompts, artifacts, actors,
//! harness, links, versions, internal ids or secrets. Bytes and `id` are computed once and reused
//! verbatim by every retry.

use patrol_engine::trace_ids::{self, TraceEventPart};
use patrol_store::{CardEventKind, CardState, PublicEventCapture, Stage};
use serde_json::{json, Map, Value};

use super::config::TracePair;
use super::key::TraceKey;

/// Exact profile metric names, units (all gauges, no temporality).
pub const METRICS: [(&str, &str); 3] = [
    ("patrol.card.duration_ms", "ms"),
    ("patrol.review.rework_count", "1"),
    ("patrol.execution.count", "1"),
];

/// One frozen wire event: NDJSON line (with trailing `\n`) and its wire `id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrozenEvent {
    pub id: String,
    pub bytes: Vec<u8>,
}

/// Why a capture produced no DTO (counted, never exported).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// No provable public round (e.g. creation event, spec card before its first reveal).
    NoRound,
    /// Card repo is not in `allowed_pairs`.
    UnmappedRepo,
    /// HMAC derivation failed (invalid key/input).
    Derivation,
}

/// Closed stage enum of the profile.
pub fn stage_label(stage: Option<Stage>) -> &'static str {
    match stage {
        Some(stage) => stage.as_str(),
        None => "other",
    }
}

/// Metrics are emitted on decision events (reveal/collective) and when the card reaches a
/// terminal state; plain transitions carry only the log record.
pub fn carries_metrics(capture: &PublicEventCapture) -> bool {
    matches!(
        capture.kind,
        CardEventKind::Reveal | CardEventKind::Collective
    ) || matches!(
        capture.state,
        CardState::Done | CardState::Stopped | CardState::Discarded
    )
}

fn kind_label(kind: CardEventKind) -> &'static str {
    kind.as_str()
}

/// Build the frozen events for one capture (1 log + 0 or 3 gauges, distinct ids).
pub fn build(
    key: &TraceKey,
    pairs: &[TracePair],
    capture: &PublicEventCapture,
) -> Result<Vec<FrozenEvent>, SkipReason> {
    let pair = pairs
        .iter()
        .find(|pair| pair.repo == capture.repo)
        .ok_or(SkipReason::UnmappedRepo)?;
    let round = capture.public_round.ok_or(SkipReason::NoRound)?;
    let card_ref = trace_ids::card_ref(key.bytes(), &capture.repo, &capture.card_id)
        .map_err(|_| SkipReason::Derivation)?;
    let run_id = trace_ids::run_id(key.bytes(), &capture.repo, &capture.card_id, round)
        .map_err(|_| SkipReason::Derivation)?;
    let base_time = u64::try_from(capture.created_at)
        .ok()
        .and_then(|ms| ms.checked_mul(1_000_000))
        .ok_or(SkipReason::Derivation)?;
    let kind = kind_label(capture.kind);
    let mut attributes = Map::new();
    attributes.insert("tracepatrol.profile".into(), json!("patrol.v1"));
    attributes.insert("tracepatrol.visibility".into(), json!("public"));
    attributes.insert("tracepatrol.card_ref".into(), json!(card_ref));
    attributes.insert(
        "tracepatrol.stage".into(),
        json!(stage_label(capture.stage)),
    );
    attributes.insert("tracepatrol.run_id".into(), json!(run_id));
    let id_for = |part: TraceEventPart<'_>| {
        trace_ids::event_id(
            key.bytes(),
            &pair.project,
            &pair.repository,
            &capture.stream_epoch,
            &capture.cursor_id,
            kind,
            part,
        )
        .map_err(|_| SkipReason::Derivation)
    };
    let mut out = Vec::with_capacity(4);
    let log_id = id_for(TraceEventPart::Log)?;
    let log = json!({
        "schema": "trace/1",
        "project": pair.project,
        "repository": pair.repository,
        "kind": "log",
        "event_time": base_time,
        "id": log_id,
        "attributes": Value::Object(attributes.clone()),
    });
    out.push(freeze(log_id, &log));
    if carries_metrics(capture) {
        let values = [
            capture.metrics.duration_ms,
            capture.metrics.rework_count,
            capture.metrics.execution_count,
        ];
        for ((name, unit), value) in METRICS.iter().zip(values) {
            let id = id_for(TraceEventPart::Metric(name))?;
            let metric = json!({
                "schema": "trace/1",
                "project": pair.project,
                "repository": pair.repository,
                "kind": "metric",
                "event_time": base_time,
                "id": id,
                "metric_name": name,
                "instrument": "gauge",
                "unit": unit,
                "value": value,
                "attributes": Value::Object(attributes.clone()),
            });
            out.push(freeze(id, &metric));
        }
    }
    Ok(out)
}

fn freeze(id: String, value: &Value) -> FrozenEvent {
    let mut bytes = serde_json::to_vec(value).unwrap_or_default();
    bytes.push(b'\n');
    FrozenEvent { id, bytes }
}
