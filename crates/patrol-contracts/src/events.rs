//! JSONL event codec: framing, JSON parsing, required fields, event type, contiguous `seq`
//! and basic outcome/shape checks. Command/workflow/problem semantics belong to the kernel cards.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Event types present in the frozen core event stream.
pub const EVENT_TYPES: &[&str] = &[
    "command-parse",
    "command-validate",
    "card-intent",
    "workflow-decision",
    "problem-classify",
    "problem-signature",
];

/// One decoded JSONL event line.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EventRecord {
    pub seq: u64,
    pub id: String,
    pub category: String,
    pub event_type: String,
    pub outcome: String,
    pub input: Value,
    pub expected: Value,
    pub source: Value,
    pub raw: Value,
}

/// Codec failure with line and field context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventCodecError {
    pub line: usize,
    pub field: Option<&'static str>,
    pub message: String,
}

impl fmt::Display for EventCodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.field {
            Some(field) => write!(
                formatter,
                "events line {} ({}): {}",
                self.line, field, self.message
            ),
            None => write!(formatter, "events line {}: {}", self.line, self.message),
        }
    }
}

impl std::error::Error for EventCodecError {}

fn codec_error(
    line: usize,
    field: Option<&'static str>,
    message: impl Into<String>,
) -> EventCodecError {
    EventCodecError {
        line,
        field,
        message: message.into(),
    }
}

/// Parse a JSONL event stream, requiring contiguous `seq` starting at 1.
pub fn parse_events_jsonl(text: &str) -> Result<Vec<EventRecord>, EventCodecError> {
    if text.trim().is_empty() {
        return Err(codec_error(0, None, "empty event stream"));
    }
    let mut records = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        if line.trim().is_empty() {
            return Err(codec_error(line_number, None, "empty event line"));
        }
        if line.contains('\u{001b}') {
            return Err(codec_error(
                line_number,
                None,
                "raw ANSI escape is not allowed in event lines",
            ));
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|error| codec_error(line_number, None, format!("invalid JSON: {error}")))?;
        let Some(object) = value.as_object() else {
            return Err(codec_error(
                line_number,
                None,
                "event line must be a JSON object",
            ));
        };
        for required in [
            "seq", "id", "category", "type", "input", "expected", "outcome", "source",
        ] {
            if !object.contains_key(required) {
                return Err(codec_error(
                    line_number,
                    Some(required),
                    format!("missing required field {required}"),
                ));
            }
        }
        let seq = object.get("seq").and_then(Value::as_u64).ok_or_else(|| {
            codec_error(
                line_number,
                Some("seq"),
                "seq must be a non-negative integer",
            )
        })?;
        let expected_seq = (records.len() as u64) + 1;
        if seq != expected_seq {
            return Err(codec_error(
                line_number,
                Some("seq"),
                format!("seq must be contiguous: expected {expected_seq}, got {seq}"),
            ));
        }
        let id = required_non_empty_string(object, "id", line_number)?;
        let category = required_non_empty_string(object, "category", line_number)?;
        let event_type = required_non_empty_string(object, "type", line_number)?;
        if !EVENT_TYPES.contains(&event_type.as_str()) {
            return Err(codec_error(
                line_number,
                Some("type"),
                format!("unknown event type {event_type}"),
            ));
        }
        let outcome = required_non_empty_string(object, "outcome", line_number)?;
        if outcome != "ok" && outcome != "error" {
            return Err(codec_error(
                line_number,
                Some("outcome"),
                format!("outcome must be ok or error, got {outcome}"),
            ));
        }
        let input = required_object(object, "input", line_number)?;
        let expected = required_object(object, "expected", line_number)?;
        let source = required_object(object, "source", line_number)?;
        for source_key in ["archive_commit", "path"] {
            let source_object = source.as_object().expect("source was checked as object");
            match source_object.get(source_key).and_then(Value::as_str) {
                Some(text) if !text.is_empty() => {}
                _ => {
                    return Err(codec_error(
                        line_number,
                        Some("source"),
                        format!("source.{source_key} must be a non-empty string"),
                    ));
                }
            }
        }
        records.push(EventRecord {
            seq,
            id,
            category,
            event_type,
            outcome,
            input,
            expected,
            source,
            raw: value,
        });
    }
    if records.is_empty() {
        return Err(codec_error(0, None, "empty event stream"));
    }
    Ok(records)
}

fn required_non_empty_string(
    object: &serde_json::Map<String, Value>,
    field: &'static str,
    line: usize,
) -> Result<String, EventCodecError> {
    match object.get(field) {
        Some(Value::String(text)) if !text.is_empty() => Ok(text.clone()),
        Some(Value::String(_)) => Err(codec_error(
            line,
            Some(field),
            format!("{field} must be a non-empty string"),
        )),
        _ => Err(codec_error(
            line,
            Some(field),
            format!("{field} must be a string"),
        )),
    }
}

fn required_object(
    object: &serde_json::Map<String, Value>,
    field: &'static str,
    line: usize,
) -> Result<Value, EventCodecError> {
    match object.get(field) {
        Some(value) if value.is_object() => Ok(value.clone()),
        _ => Err(codec_error(
            line,
            Some(field),
            format!("{field} must be an object"),
        )),
    }
}
