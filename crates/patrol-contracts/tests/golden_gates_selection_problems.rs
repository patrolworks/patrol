//! Golden consumption for gates (22), selection (20), problems (14) and problem events 11–15.
//!
//! Counts and IDs are fixed post-R1.3.1; all 22 supplement IDs in these categories execute through
//! production code, every expected key is compared, and every expected list is compared item by
//! item (not just outcome). The golden corpus is read-only.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use patrol_contracts::{
    artifact_facts_from_value, candidate_evidence_from_value, decision_to_value,
    gate_result_to_value, problem_group_to_value, problem_row_from_value, rubric_from_json,
    rubric_sha256,
};
use patrol_kernel::{
    classify, group, is_problem_kind, max_size_gate, problem_definition, requirement_ids,
    requirements_gate, rubric::Rubric, run_gates, sections_gate, select as select_candidates,
    signature, sorted_registry_keys, total_tenths, GateResult, ProblemKind, ScoreStatus,
    PROBLEM_KINDS, PROBLEM_SCHEMA,
};
use serde_json::{json, Map, Value};

const GATE_IDS: &[&str] = &[
    "kernel/gates/required-sections-pass",
    "kernel/gates/required-sections-missing",
    "kernel/gates/requirement-ids-sorted",
    "kernel/gates/requirement-ids-missing",
    "kernel/gates/max-size-pass",
    "kernel/gates/max-size-fail",
    "kernel/gates/patch-applies-missing-fails-closed",
    "kernel/gates/no-tests-deleted-blocks-test-deletion",
    "kernel/gates/no-tests-deleted-allows-source-deletion",
    "kernel/gates/all-nine-missing-facts-fail-closed",
    "kernel/gates/all-nine-present-pass",
    "supplement/gates/heading-feFF-whitespace",
    "supplement/gates/heading-nel-not-whitespace",
    "supplement/gates/heading-depth-and-leading-space",
    "supplement/gates/heading-multibyte-case",
    "supplement/gates/requirement-ids-feFF-and-bold",
    "supplement/gates/requirement-ids-nel-not-whitespace",
    "supplement/gates/deleted-tests-old-new-mode",
    "supplement/gates/deleted-tests-path-patterns",
    "supplement/edge/gates/requirement-ids-non-ascii-digit",
    "supplement/edge/gates/max-size-multibyte-bytes",
    "supplement/edge/gates/no-tests-deleted-six-files-caps-five",
];

const SELECTION_IDS: &[&str] = &[
    "kernel/selection/higher-total-wins",
    "kernel/selection/same-evidence-same-decision",
    "kernel/selection/tiebreak-fewer-majors",
    "kernel/selection/tiebreak-fewer-tokens",
    "kernel/selection/tiebreak-lower-latency",
    "kernel/selection/tiebreak-smaller-output",
    "kernel/selection/tiebreak-earlier-slot",
    "kernel/selection/heaviest-categories-before-tokens",
    "kernel/selection/below-floor-ineligible",
    "kernel/selection/blocking-finding-ineligible",
    "kernel/selection/failed-gate-ineligible",
    "kernel/selection/review-failed-ineligible",
    "kernel/selection/below-threshold-ineligible",
    "kernel/selection/blocked-review-ineligible",
    "kernel/selection/tie-margin-widens-pool",
    "kernel/selection/tie-margin-7-prefers-fewer-majors",
    "kernel/selection/stolen-score-error",
    "kernel/selection/duplicate-slot-error",
    "kernel/selection/threshold-cut-half-even-56.2",
    "supplement/selection/fractional-threshold-equality",
];

const PROBLEM_IDS: &[&str] = &[
    "kernel/problems/signature-normalizes-ids-and-dates",
    "kernel/problems/classify-maps-reasons",
    "kernel/problems/registry-is-total",
    "kernel/problems/group-counts-repetitions",
    "supplement/problems/signature-feFF-and-nel-whitespace",
    "supplement/problems/signature-feFF-nel-internal-text",
    "supplement/problems/signature-cut-200-ascii",
    "supplement/problems/signature-cut-200-bmp-multibyte",
    "supplement/problems/signature-cut-200-astral-pair-boundary",
    "supplement/problems/classify-feFF-nel-boundaries",
    "supplement/edge/problems/signature-url-replacement",
    "supplement/edge/problems/signature-ascii-word-boundary",
    "supplement/edge/problems/signature-ascii-digits",
    "supplement/edge/problems/group-sort-issues-utf16-surrogate",
];

const SUPPLEMENT_IDS: &[&str] = &[
    "supplement/selection/fractional-threshold-equality",
    "supplement/gates/heading-feFF-whitespace",
    "supplement/gates/heading-nel-not-whitespace",
    "supplement/gates/heading-depth-and-leading-space",
    "supplement/gates/heading-multibyte-case",
    "supplement/gates/requirement-ids-feFF-and-bold",
    "supplement/gates/requirement-ids-nel-not-whitespace",
    "supplement/gates/deleted-tests-old-new-mode",
    "supplement/gates/deleted-tests-path-patterns",
    "supplement/problems/signature-feFF-and-nel-whitespace",
    "supplement/problems/signature-feFF-nel-internal-text",
    "supplement/problems/signature-cut-200-ascii",
    "supplement/problems/signature-cut-200-bmp-multibyte",
    "supplement/problems/signature-cut-200-astral-pair-boundary",
    "supplement/problems/classify-feFF-nel-boundaries",
    "supplement/edge/problems/signature-url-replacement",
    "supplement/edge/problems/signature-ascii-word-boundary",
    "supplement/edge/problems/signature-ascii-digits",
    "supplement/edge/problems/group-sort-issues-utf16-surrogate",
    "supplement/edge/gates/requirement-ids-non-ascii-digit",
    "supplement/edge/gates/max-size-multibyte-bytes",
    "supplement/edge/gates/no-tests-deleted-six-files-caps-five",
];

const PROBLEM_EVENT_IDS: &[&str] = &[
    "events/11-problem-classify-ok",
    "events/12-problem-classify-ok",
    "events/13-problem-classify-ok",
    "events/14-problem-classify-ok",
    "events/15-problem-signature-ok",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn read_vectors(relative: &str) -> Vec<Value> {
    let path = repo_root().join(relative);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    serde_json::from_str::<Value>(&text)
        .unwrap_or_else(|error| panic!("invalid JSON {}: {error}", path.display()))
        .as_array()
        .unwrap_or_else(|| panic!("{} must be an array", path.display()))
        .clone()
}

fn all_kernel_vectors() -> Vec<Value> {
    let mut vectors = read_vectors("conformance/kernel/vectors.json");
    vectors.extend(read_vectors("conformance/supplement/kernel-vectors.json"));
    vectors.extend(read_vectors(
        "conformance/supplement/edge-kernel-vectors.json",
    ));
    vectors
}

fn filter_category<'a>(vectors: &'a [Value], category: &str) -> Vec<&'a Value> {
    vectors
        .iter()
        .filter(|vector| vector.get("category").and_then(Value::as_str) == Some(category))
        .collect()
}

fn id_of(vector: &Value) -> &str {
    vector.get("id").and_then(Value::as_str).expect("id")
}

fn input_of(vector: &Value) -> &Value {
    vector.get("input").expect("input")
}

fn expected_of(vector: &Value) -> &Value {
    vector.get("expected").expect("expected")
}

fn assert_json_matches(actual: &Value, expected: &Value, path: &str) {
    match (actual, expected) {
        (Value::Object(actual_map), Value::Object(expected_map)) => {
            assert_eq!(
                actual_map.len(),
                expected_map.len(),
                "{path}: object key count mismatch: actual={actual:?} expected={expected:?}"
            );
            for (key, expected_value) in expected_map {
                let actual_value = actual_map
                    .get(key)
                    .unwrap_or_else(|| panic!("{path}: missing key {key} in {actual:?}"));
                assert_json_matches(actual_value, expected_value, &format!("{path}.{key}"));
            }
        }
        (Value::Array(actual_items), Value::Array(expected_items)) => {
            assert_eq!(
                actual_items.len(),
                expected_items.len(),
                "{path}: list length mismatch"
            );
            for (index, (actual_item, expected_item)) in
                actual_items.iter().zip(expected_items).enumerate()
            {
                assert_json_matches(actual_item, expected_item, &format!("{path}[{index}]"));
            }
        }
        _ => assert_eq!(actual, expected, "{path}: value mismatch"),
    }
}

fn expect_ok(actual: Value, expected: &Value, label: &str) {
    assert_json_matches(&actual, expected, label);
}

fn expected_tenths(value: &Value) -> i64 {
    let number = value.as_f64().expect("expected total number");
    (number * 10.0).round() as i64
}

fn parse_max_bytes(value: &Value) -> Option<i64> {
    match value {
        Value::Null => None,
        Value::Number(number) => Some(number.as_i64().expect("integer maxBytes")),
        _ => panic!("maxBytes must be integer or null"),
    }
}

fn execute_gate_vector(vector: &Value) -> Value {
    let input = input_of(vector);
    let object = input.as_object().expect("gate input object");
    let op = object.get("op").and_then(Value::as_str).expect("op");
    match op {
        "sectionsGate" => {
            let text = object.get("text").and_then(Value::as_str).expect("text");
            let required: Vec<String> = object
                .get("required")
                .and_then(Value::as_array)
                .expect("required")
                .iter()
                .map(|item| item.as_str().expect("required string").to_string())
                .collect();
            gate_result_to_value(&sections_gate(text, &required))
        }
        "requirementIds" => {
            let text = object.get("text").and_then(Value::as_str).expect("text");
            json!({
                "ids": requirement_ids(text),
                "gate": gate_result_to_value(&requirements_gate(text))
            })
        }
        "requirementsGate" => {
            let text = object.get("text").and_then(Value::as_str).expect("text");
            gate_result_to_value(&requirements_gate(text))
        }
        "maxSizeGate" => {
            let text = object.get("text").and_then(Value::as_str).expect("text");
            let max_bytes = parse_max_bytes(object.get("maxBytes").expect("maxBytes"));
            gate_result_to_value(&max_size_gate(text, max_bytes))
        }
        "runGates" => {
            let rubric: Rubric =
                rubric_from_json(object.get("rubric").expect("rubric")).expect("rubric");
            let facts_value = object.get("facts").expect("facts");
            let facts = artifact_facts_from_value(facts_value).expect("facts conversion");
            let results = run_gates(&rubric, &facts).expect("gates");
            Value::Array(results.iter().map(gate_result_to_value).collect())
        }
        other => panic!("unhandled gate op {other}"),
    }
}

fn execute_selection_vector(vector: &Value) -> Value {
    let id = id_of(vector);
    let input = input_of(vector);
    let expected = expected_of(vector);
    let object = input.as_object().expect("selection input object");
    let rubric: Rubric = rubric_from_json(object.get("rubric").expect("rubric"))
        .unwrap_or_else(|e| panic!("{id}: {e}"));
    let digest = object
        .get("rubric_digest")
        .and_then(Value::as_str)
        .expect("rubric_digest");
    assert_eq!(
        rubric_sha256(&rubric),
        digest,
        "{id}: rubric digest must match the golden rubric digest"
    );
    let expectation = object.get("expectation").expect("expectation");
    let candidates: Vec<patrol_kernel::CandidateEvidence> = object
        .get("candidates")
        .and_then(Value::as_array)
        .expect("candidates")
        .iter()
        .map(|candidate| {
            candidate_evidence_from_value(&rubric, digest, expectation, candidate)
                .unwrap_or_else(|error| panic!("{id}: {error}"))
        })
        .collect();
    match select_candidates(&rubric, &candidates) {
        Err(error) => {
            assert_eq!(error.code(), "selection", "{id}");
            let expected_error = expected
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("{id}: unexpected selection error {}", error.message()));
            assert_eq!(expected_error, error.code(), "{id}: error code");
            assert_eq!(
                expected.get("message").and_then(Value::as_str),
                Some(error.message()),
                "{id}: error message"
            );
            json!({"error": error.code(), "message": error.message()})
        }
        Ok(decision) => {
            let mut actual = decision_to_value(&decision);
            let actual_object = actual.as_object_mut().expect("decision object");
            if let Some(expected_total) = expected.get("total") {
                let first_score = candidates
                    .iter()
                    .find_map(|candidate| candidate.score.as_ref())
                    .unwrap_or_else(|| panic!("{id}: total key without scored candidate"));
                assert_eq!(first_score.status, ScoreStatus::Scored, "{id}");
                let tenths = total_tenths(&rubric, first_score).expect("total");
                actual_object.insert("total".to_string(), json!(tenths as f64 / 10.0));
                assert_eq!(
                    tenths,
                    expected_tenths(expected_total),
                    "{id}: total tenths"
                );
            }
            Value::Object(actual_object.clone())
        }
    }
}

fn execute_problem_vector(vector: &Value) -> Value {
    let input = input_of(vector);
    let object = input.as_object().expect("problem input object");
    match object.get("op").and_then(Value::as_str).expect("op") {
        "signature" => {
            let summaries = object
                .get("summaries")
                .and_then(Value::as_array)
                .expect("summaries");
            let a = signature(summaries[0].as_str().expect("summary"));
            let b = signature(summaries[1].as_str().expect("summary"));
            json!({"a": a, "b": b, "equal": a == b})
        }
        "classify-many" => {
            let reasons = object
                .get("reasons")
                .and_then(Value::as_array)
                .expect("reasons");
            let kinds: Vec<&str> = reasons
                .iter()
                .map(|reason| classify(reason.as_str().expect("reason")).as_str())
                .collect();
            json!({"kinds": kinds})
        }
        "registry" => {
            let mut retryable = Map::new();
            for kind_name in PROBLEM_KINDS {
                let kind = ProblemKind::parse(kind_name).expect("known problem kind");
                retryable.insert(
                    (*kind_name).to_string(),
                    Value::Bool(problem_definition(kind).retryable),
                );
            }
            json!({
                "schema": PROBLEM_SCHEMA,
                "kinds": PROBLEM_KINDS,
                "registryKeys": sorted_registry_keys(),
                "retryable": Value::Object(retryable),
                "isUnknown": is_problem_kind("unknown")
            })
        }
        "group" => {
            let rows = object
                .get("rows")
                .and_then(Value::as_array)
                .expect("rows")
                .iter()
                .map(|row| problem_row_from_value(row).expect("problem row"))
                .collect::<Vec<_>>();
            let groups = group(&rows);
            Value::Array(groups.iter().map(problem_group_to_value).collect())
        }
        other => panic!("unhandled problem op {other}"),
    }
}

#[test]
fn golden_gate_selection_problem_counts_and_ids_are_fixed() {
    let vectors = all_kernel_vectors();
    let gates = filter_category(&vectors, "gates");
    let selection = filter_category(&vectors, "selection");
    let problems = filter_category(&vectors, "problems");
    assert_eq!(gates.len(), 22);
    assert_eq!(selection.len(), 20);
    assert_eq!(problems.len(), 14);
    assert_eq!(
        gates.iter().map(|vector| id_of(vector)).collect::<Vec<_>>(),
        GATE_IDS
    );
    assert_eq!(
        selection
            .iter()
            .map(|vector| id_of(vector))
            .collect::<Vec<_>>(),
        SELECTION_IDS
    );
    assert_eq!(
        problems
            .iter()
            .map(|vector| id_of(vector))
            .collect::<Vec<_>>(),
        PROBLEM_IDS
    );
    let all_ids: BTreeSet<&str> = gates
        .iter()
        .chain(selection.iter())
        .chain(problems.iter())
        .map(|vector| id_of(vector))
        .collect();
    assert_eq!(all_ids.len(), 22 + 20 + 14);
    for supplement_id in SUPPLEMENT_IDS {
        assert!(
            all_ids.contains(supplement_id),
            "supplement ID must be present and executed: {supplement_id}"
        );
    }
    assert_eq!(SUPPLEMENT_IDS.len(), 22);
    let supplement_in_categories = gates
        .iter()
        .chain(selection.iter())
        .chain(problems.iter())
        .filter(|vector| id_of(vector).starts_with("supplement/"))
        .count();
    assert_eq!(supplement_in_categories, 22);
}

#[test]
fn golden_gates_vectors_execute_item_by_item() {
    let vectors = all_kernel_vectors();
    let gates = filter_category(&vectors, "gates");
    assert_eq!(gates.len(), 22);
    let mut executed = BTreeSet::new();
    for vector in gates {
        let id = id_of(vector);
        executed.insert(id.to_string());
        assert_eq!(
            vector.get("outcome").and_then(Value::as_str),
            Some("ok"),
            "{id}"
        );
        let actual = execute_gate_vector(vector);
        expect_ok(actual, expected_of(vector), id);
    }
    let expected: BTreeSet<String> = GATE_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(executed, expected, "all 22 gates vectors must execute");
}

#[test]
fn golden_selection_vectors_execute() {
    let vectors = all_kernel_vectors();
    let selection = filter_category(&vectors, "selection");
    assert_eq!(selection.len(), 20);
    let mut executed = BTreeSet::new();
    for vector in selection {
        let id = id_of(vector);
        executed.insert(id.to_string());
        let expected = expected_of(vector);
        if expected.get("error").is_some() {
            let actual = execute_selection_vector(vector);
            assert_json_matches(&actual, expected, id);
        } else {
            assert_eq!(
                vector.get("outcome").and_then(Value::as_str),
                Some("ok"),
                "{id}"
            );
            let actual = execute_selection_vector(vector);
            let actual_object = actual.as_object().expect("decision object");
            let expected_object = expected.as_object().expect("expected object");
            let mut expected_keys: BTreeSet<&str> =
                expected_object.keys().map(String::as_str).collect();
            if expected_keys.remove("total") {
                assert_eq!(
                    actual_object["total"], expected_object["total"],
                    "{id}: total"
                );
            }
            let actual_keys: BTreeSet<&str> = actual_object
                .keys()
                .map(String::as_str)
                .filter(|key| *key != "total")
                .collect();
            assert_eq!(
                expected_keys, actual_keys,
                "{id}: decision key set must match expected"
            );
            for key in expected_keys {
                assert_json_matches(
                    &actual_object[key],
                    &expected_object[key],
                    &format!("{id}.{key}"),
                );
            }
        }
    }
    let expected: BTreeSet<String> = SELECTION_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(executed, expected, "all 20 selection vectors must execute");
}

#[test]
fn golden_problems_vectors_execute_item_by_item() {
    let vectors = all_kernel_vectors();
    let problems = filter_category(&vectors, "problems");
    assert_eq!(problems.len(), 14);
    let mut executed = BTreeSet::new();
    for vector in problems {
        let id = id_of(vector);
        executed.insert(id.to_string());
        assert_eq!(
            vector.get("outcome").and_then(Value::as_str),
            Some("ok"),
            "{id}"
        );
        let actual = execute_problem_vector(vector);
        expect_ok(actual, expected_of(vector), id);
    }
    let expected: BTreeSet<String> = PROBLEM_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(executed, expected, "all 14 problems vectors must execute");
}

#[test]
fn golden_problem_events_11_to_15_execute_in_production() {
    let path = repo_root().join("conformance/events/vectors.jsonl");
    let text = fs::read_to_string(&path).expect("events file");
    let events: Vec<Value> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("event JSON"))
        .collect();
    assert_eq!(events.len(), 15);
    let problem_events: Vec<&Value> = events
        .iter()
        .filter(|event| {
            matches!(
                event.get("type").and_then(Value::as_str),
                Some("problem-classify") | Some("problem-signature")
            )
        })
        .collect();
    assert_eq!(problem_events.len(), 5);
    let mut executed = Vec::new();
    for event in problem_events {
        let id = event.get("id").and_then(Value::as_str).expect("event id");
        executed.push(id.to_string());
        let seq = event.get("seq").and_then(Value::as_u64).expect("seq");
        assert!((11..=15).contains(&seq), "{id}: seq {seq}");
        let input = event.get("input").expect("event input");
        let expected = event.get("expected").expect("event expected");
        match event.get("type").and_then(Value::as_str).expect("type") {
            "problem-classify" => {
                let reason = input.get("reason").and_then(Value::as_str).expect("reason");
                let actual = json!({"kind": classify(reason).as_str()});
                assert_json_matches(&actual, expected, id);
            }
            "problem-signature" => {
                let summary = input
                    .get("summary")
                    .and_then(Value::as_str)
                    .expect("summary");
                let actual = json!({"signature": signature(summary)});
                assert_json_matches(&actual, expected, id);
            }
            other => panic!("unexpected problem event type {other}"),
        }
    }
    assert_eq!(
        executed,
        PROBLEM_EVENT_IDS
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>(),
        "problem events 11–15 must be exactly the executed set"
    );
}

#[test]
fn signature_midpoint_cut_uses_documented_before_pair_rule() {
    let input = format!("a{}", "😀".repeat(120));
    let output = signature(&input);
    assert_eq!(output, format!("a{}", "😀".repeat(99)));
    assert_eq!(output.encode_utf16().count(), 199);
    assert!(!output.contains('\u{FFFD}'));
}

#[test]
fn gate_helper_structs_compare_all_fields() {
    let result = GateResult::new("required_sections", false, "missing: goal");
    let actual = gate_result_to_value(&result);
    assert_json_matches(
        &actual,
        &json!({"id": "required_sections", "passed": false, "detail": "missing: goal"}),
        "gate result",
    );
}
