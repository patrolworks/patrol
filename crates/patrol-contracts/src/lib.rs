//! Versioned contract wire validation and JSONL event codec for the Patrol core.
//!
//! The crate validates the four core contract documents against the committed JSON Schemas and
//! decodes the core JSONL event stream. Kernel/rubric/scoring semantics arrive in later cards.
#![forbid(unsafe_code)]

mod events;
mod wire;

pub use events::{parse_events_jsonl, EventCodecError, EventRecord, EVENT_TYPES};
pub use wire::{
    validate_producer_result, validate_rubric, validate_score_result, validate_task_envelope,
    validate_with_schema, SchemaName, SCHEMA_DRAFT,
};

/// Version of the contract skeleton currently shipped in this crate.
pub const CONTRACT_API_VERSION: &str = "0.1";
