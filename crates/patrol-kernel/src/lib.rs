//! Pure, synchronous kernel foundation: ordered values, rubric parsing and scoring.
//!
//! The kernel uses only `core` and `alloc`: no `std`, no I/O, no clock, no JSON/YAML, no SHA-256 and
//! no unsafe code.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod commands;
pub mod gates;
pub mod problems;
pub mod rounds;
pub mod rubric;
pub mod scheduler;
pub mod scoring;
pub mod selection;
pub mod stage;
pub mod value;
pub mod workflow;

pub use commands::{
    apply_intent, authorize, column_of, has_write_permission, is_card_state, is_stage, parse,
    validate, validate_card_cursor, CardColumn, CardCursor, CardIntent, CardIntentResult,
    CardState, Command, CommandKind, Comment, CARD_COLUMNS, CARD_STATES, MAX_DISCARD_REASON,
    MAX_FEEDBACK,
};
pub use gates::{
    checks_gate, deleted_test_paths, deleted_tests_gate, failed_gates, gate_summary,
    heading_sections, max_size_gate, patch_gate, requirement_ids, requirements_gate, run_gates,
    sections_gate, ArtifactFacts, CheckState, GateError, GateResult,
};
pub use problems::{
    classify, group, is_problem_kind, problem_definition, signature, sorted_registry_keys,
    ProblemDefinition, ProblemGroup, ProblemKind, ProblemRow, PROBLEM_KINDS, PROBLEM_SCHEMA,
};
pub use rounds::{
    build_quota_view, is_build_delivery, is_quota, producer_outcome, review_slots, view,
    BuildExecution, BuildQuotaHold, BuildQuotaView, ExecState, RoundExecution, RoundView,
    SlotResult, Want, MAX_QUOTA_FAILURES, QUOTA_PREFIX,
};
pub use rubric::{
    category_by_id, parse_rubric, total_weight, Rubric, RubricCategory, RubricError, GATE_IDS,
    RUBRIC_SCHEMA,
};
pub use scheduler::{plan_dispatch, Pending};
pub use scoring::{
    below_floor, blocking_findings, category_score, is_digest, is_severity, major_findings,
    parse_score_result, score_stage, total_tenths, CategoryScore, Finding, InputRef, OutputRef,
    ScoreError, ScoreExpectation, ScoreResult, ScoreStatus, Severity,
};
pub use selection::{select, CandidateEvidence, Decision, SelectionError, TIEBREAK_ORDER};
pub use stage::{Phase, ReviewStage, Stage};
pub use value::{
    is_js_whitespace, js_number_string, js_trim, js_utf16_cmp, slice_utf16_prefix, Number, Value,
};
pub use workflow::{
    approve_handoff, candidate_for, decide, next_phase_of, producer_stage_for, review_stage_for,
    reviewer_for, rules_of, stage_of, AgentSpec, CandidateSpec, CiState, Cursor,
    Decision as WorkflowDecision, Handoff, Outcome, Rules, StageSpec, WorkflowSpec,
};

use alloc::vec::Vec;

/// Returns the canonical workflow phase order.
///
/// This function is intentionally pure and deterministic: the same call always returns the same list and it reads
/// no external state.
pub fn ordered_stages() -> Vec<&'static str> {
    alloc::vec!["spec", "plan", "build"]
}
