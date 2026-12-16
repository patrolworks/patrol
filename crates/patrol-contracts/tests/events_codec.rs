//! JSONL event codec tests over the frozen 15-line core event stream.
//!
//! The codec checks framing, JSON, required fields, known type, contiguous `seq`, outcome and
//! basic object structure only; command/workflow/problem semantics belong to later cards.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use patrol_contracts::{parse_events_jsonl, EVENT_TYPES};
use serde_json::Value;

fn events_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("conformance")
        .join("events")
        .join("vectors.jsonl")
}

fn events_text() -> String {
    let path = events_path();
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

#[test]
fn codec_decodes_all_fifteen_frozen_events() {
    let text = events_text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 15, "frozen event stream must contain 15 lines");
    let records = parse_events_jsonl(&text).expect("frozen event stream must decode");
    assert_eq!(records.len(), 15);
    let mut types: BTreeMap<String, usize> = BTreeMap::new();
    for (index, record) in records.iter().enumerate() {
        assert_eq!(record.seq, (index + 1) as u64);
        assert_eq!(record.category, "events");
        assert!(record.outcome == "ok" || record.outcome == "error");
        let raw_line: Value =
            serde_json::from_str(lines[index]).expect("frozen line must be valid JSON");
        assert_eq!(record.raw, raw_line);
        assert_eq!(record.id, raw_line["id"]);
        assert_eq!(record.event_type, raw_line["type"]);
        assert_eq!(record.input, raw_line["input"]);
        assert_eq!(record.expected, raw_line["expected"]);
        *types.entry(record.event_type.clone()).or_insert(0) += 1;
    }
    assert_eq!(types.get("command-parse"), Some(&3));
    assert_eq!(types.get("command-validate"), Some(&2));
    assert_eq!(types.get("card-intent"), Some(&3));
    assert_eq!(types.get("workflow-decision"), Some(&2));
    assert_eq!(types.get("problem-classify"), Some(&4));
    assert_eq!(types.get("problem-signature"), Some(&1));
    assert_eq!(types.len(), EVENT_TYPES.len());
}

#[test]
fn codec_rejects_non_contiguous_seq() {
    let text = events_text().replacen("\"seq\":2", "\"seq\":3", 1);
    let error = parse_events_jsonl(&text).expect_err("non-contiguous seq must fail");
    assert_eq!(error.line, 2);
    assert_eq!(error.field, Some("seq"));
    assert!(error.message.contains("contiguous"), "{error}");
}

#[test]
fn codec_rejects_unknown_type_bad_outcome_and_truncation() {
    let unknown_type =
        events_text().replacen("\"type\":\"command-parse\"", "\"type\":\"unknown-kind\"", 1);
    let error = parse_events_jsonl(&unknown_type).expect_err("unknown type must fail");
    assert_eq!(error.line, 1);
    assert_eq!(error.field, Some("type"));
    assert!(error.message.contains("unknown event type"), "{error}");

    let bad_outcome = events_text().replacen("\"outcome\":\"ok\"", "\"outcome\":\"maybe\"", 1);
    let error = parse_events_jsonl(&bad_outcome).expect_err("bad outcome must fail");
    assert_eq!(error.line, 1);
    assert_eq!(error.field, Some("outcome"));
    assert!(
        error.message.contains("outcome must be ok or error"),
        "{error}"
    );

    let mut truncated = events_text();
    truncated.pop();
    if truncated.ends_with('}') {
        truncated.pop();
    }
    let error = parse_events_jsonl(&truncated).expect_err("truncated line must fail");
    assert_eq!(error.line, 15);
    assert!(error.message.contains("invalid JSON"), "{error}");
}

#[test]
fn codec_rejects_missing_fields_wrong_shapes_and_blank_lines() {
    let missing_outcome = events_text().replacen("\"outcome\":\"ok\",", "", 1);
    let error = parse_events_jsonl(&missing_outcome).expect_err("missing field must fail");
    assert_eq!(error.field, Some("outcome"));
    assert!(
        error.message.contains("missing required field outcome"),
        "{error}"
    );

    let non_object_line = format!(
        "[]\n{}",
        events_text().lines().skip(1).collect::<Vec<_>>().join("\n")
    );
    let error = parse_events_jsonl(&non_object_line).expect_err("non-object line must fail");
    assert_eq!(error.line, 1);
    assert!(error.message.contains("JSON object"), "{error}");

    let mut blank = events_text();
    blank.insert(blank.find('\n').expect("first newline") + 1, '\n');
    let error = parse_events_jsonl(&blank).expect_err("blank line must fail");
    assert_eq!(error.line, 2);
    assert!(error.message.contains("empty event line"), "{error}");

    let error = parse_events_jsonl("  \n\t").expect_err("empty stream must fail");
    assert_eq!(error.line, 0);

    let bad_input = events_text().replacen("\"input\":{\"body\":\"/stop\"}", "\"input\":[]", 1);
    let error = parse_events_jsonl(&bad_input).expect_err("non-object input must fail");
    assert_eq!(error.field, Some("input"));
    assert!(error.message.contains("input must be an object"), "{error}");
}
