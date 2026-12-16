//! Versioned contract wire validation, conversions, canonical JSON and JSONL event codec.
//!
//! The crate validates the four core contract documents against the committed JSON Schemas,
//! converts JSON/YAML documents into the ordered kernel value model, computes canonical rubric
//! JSON/SHA-256 digests and decodes the core JSONL event stream.
#![forbid(unsafe_code)]

mod canonical;
mod convert;
mod domain;
mod events;
mod wire;
mod yaml;

pub use canonical::{
    canonical_json, canonical_rubric_json, canonical_rubric_value, rubric_from_json,
    rubric_from_yaml, rubric_sha256, score_wire_value, sha256_hex,
};
pub use convert::{json_to_value, parse_json_value, value_to_json};
pub use domain::{
    artifact_facts_from_value, build_execution_from_value, build_quota_hold_from_value,
    build_quota_hold_to_value, build_quota_view_to_value, candidate_evidence_from_value,
    card_cursor_from_value, card_cursor_to_value, card_intent_from_value,
    card_intent_result_to_value, card_intent_to_value, command_from_value, command_to_value,
    comment_from_value, count_map_from_value, cursor_from_value, cursor_to_value,
    decision_to_value, gate_result_from_value, gate_result_to_value, outcome_from_value,
    outcome_to_value, pending_from_value, pending_to_value, phase_name, problem_group_to_value,
    problem_row_from_value, round_execution_from_value, round_execution_to_value,
    round_view_from_value, round_view_to_value, rules_from_value, rules_to_value, score_from_value,
    slot_result_from_value, slot_result_to_value, workflow_decision_to_value,
    workflow_spec_from_value, workflow_spec_to_value, ConversionError,
};
pub use events::{parse_events_jsonl, EventCodecError, EventRecord, EVENT_TYPES};
pub use wire::{
    validate_producer_result, validate_rubric, validate_score_result, validate_task_envelope,
    validate_with_schema, SchemaName, SCHEMA_DRAFT,
};
pub use yaml::{parse_yaml_value, YamlError};

/// Error from parsing YAML into a rubric (YAML or kernel rubric validation layer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RubricFromYamlError {
    Yaml(YamlError),
    Rubric(patrol_kernel::RubricError),
}

impl From<YamlError> for RubricFromYamlError {
    fn from(error: YamlError) -> Self {
        RubricFromYamlError::Yaml(error)
    }
}

impl From<patrol_kernel::RubricError> for RubricFromYamlError {
    fn from(error: patrol_kernel::RubricError) -> Self {
        RubricFromYamlError::Rubric(error)
    }
}

impl std::fmt::Display for RubricFromYamlError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RubricFromYamlError::Yaml(error) => write!(formatter, "{error}"),
            RubricFromYamlError::Rubric(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for RubricFromYamlError {}

/// Version of the contract skeleton currently shipped in this crate.
pub const CONTRACT_API_VERSION: &str = "0.1";
