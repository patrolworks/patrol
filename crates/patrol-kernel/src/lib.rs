//! Pure, synchronous kernel foundation: ordered values, rubric parsing and scoring.
//!
//! The kernel uses only `core` and `alloc`: no `std`, no I/O, no clock, no JSON/YAML, no SHA-256 and
//! no unsafe code.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod rubric;
pub mod scoring;
pub mod stage;
pub mod value;

pub use rubric::{
    category_by_id, parse_rubric, total_weight, Rubric, RubricCategory, RubricError, GATE_IDS,
    RUBRIC_SCHEMA,
};
pub use scoring::{
    below_floor, blocking_findings, category_score, is_digest, is_severity, major_findings,
    parse_score_result, score_stage, total_tenths, CategoryScore, Finding, InputRef, OutputRef,
    ScoreError, ScoreExpectation, ScoreResult, ScoreStatus, Severity,
};
pub use stage::{Phase, ReviewStage, Stage};
pub use value::{Number, Value};

use alloc::vec::Vec;

/// Returns the canonical workflow phase order.
///
/// This function is intentionally pure and deterministic: the same call always returns the same list and it reads
/// no external state.
pub fn ordered_stages() -> Vec<&'static str> {
    alloc::vec!["spec", "plan", "build"]
}
