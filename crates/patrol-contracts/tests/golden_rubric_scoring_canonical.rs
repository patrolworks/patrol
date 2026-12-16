//! Golden consumption for rubric-parse (12), scoring (17) and canonical (17) vectors.
//!
//! Counts and IDs are fixed post-R1.3.1; all 15 supplement IDs are executed by production code
//! (conversion + kernel parse/scoring + contracts canonical). Every expected key is compared
//! explicitly and an unexpected key fails the test. The golden corpus is read-only.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use patrol_contracts::{
    canonical_rubric_json, json_to_value, parse_yaml_value, rubric_sha256, score_wire_value,
    value_to_json,
};
use patrol_kernel::{
    below_floor, blocking_findings, category_by_id, major_findings, parse_rubric,
    parse_score_result, total_tenths, total_weight, Number, Phase, ReviewStage, Rubric,
    ScoreResult, ScoreStatus, Value as KernelValue,
};
use serde_json::{json, Value};

const RUBRIC_PARSE_IDS: &[&str] = &[
    "kernel/rubric-parse/spec",
    "kernel/rubric-parse/defaults",
    "kernel/rubric-parse/r2.0a1-spec-yaml",
    "kernel/rubric-parse/r1.5-invalid-single-category",
    "kernel/rubric-parse/duplicate-category",
    "kernel/rubric-parse/unknown-category-key",
    "kernel/rubric-parse/unknown-gate",
    "supplement/rubric-parse/threshold-70.0-and-tie-margin-5.0-format",
    "supplement/rubric-parse/threshold-70.5-and-tie-margin-4.5",
    "supplement/edge/rubric-parse/trim-feFF-edges",
    "supplement/edge/rubric-parse/trim-nel-edges",
    "supplement/edge/rubric-parse/sort-sections-utf16-surrogate",
];

const SCORING_IDS: &[&str] = &[
    "kernel/scoring/half-even-87.5",
    "kernel/scoring/perfect-100",
    "kernel/scoring/zero-0",
    "kernel/scoring/half-even-56.25-to-56.2",
    "kernel/scoring/half-even-18.75-to-18.8",
    "kernel/scoring/four-with-finding-lowered-and-adjusted",
    "kernel/scoring/blocked-has-no-total",
    "kernel/scoring/low-score-needs-own-finding",
    "kernel/scoring/blocking-finding-needs-location",
    "kernel/scoring/finding-location-relative-only",
    "kernel/scoring/candidate-must-match-context",
    "kernel/scoring/observed-head-must-match",
    "kernel/scoring/below-floor-read-from-rubric",
    "supplement/scoring/fractional-threshold-and-tie-margin",
    "supplement/scoring/threshold-70.0-and-tie-margin-5.0-format",
    "supplement/edge/scoring/sort-sections-utf16-surrogate",
    "supplement/edge/scoring/blocked-prerequisite-feFF-only",
];

const CANONICAL_IDS: &[&str] = &[
    "canonical/base-rubric",
    "canonical/category-order-independent",
    "canonical/sections-case-space-order-normalized",
    "canonical/omitted-defaults",
    "canonical/explicit-defaults",
    "canonical/gates-sorted",
    "canonical/unicode-question-trimmed",
    "canonical/r2.0a1-spec-yaml",
    "canonical/r2.0a1-plan-yaml",
    "canonical/input-key-order-independent",
    "canonical/sections-non-ascii-normalized",
    "supplement/canonical/threshold-70.0-and-tie-margin-5.0-format",
    "supplement/canonical/threshold-70.5-and-tie-margin-4.5",
    "supplement/canonical/threshold-70.25-and-tie-margin-0.75",
    "supplement/edge/canonical/trim-feFF-edges",
    "supplement/edge/canonical/trim-nel-edges",
    "supplement/edge/canonical/sort-sections-utf16-surrogate",
];

const SUPPLEMENT_IDS: &[&str] = &[
    "supplement/rubric-parse/threshold-70.0-and-tie-margin-5.0-format",
    "supplement/rubric-parse/threshold-70.5-and-tie-margin-4.5",
    "supplement/scoring/fractional-threshold-and-tie-margin",
    "supplement/scoring/threshold-70.0-and-tie-margin-5.0-format",
    "supplement/edge/scoring/sort-sections-utf16-surrogate",
    "supplement/edge/scoring/blocked-prerequisite-feFF-only",
    "supplement/edge/rubric-parse/trim-feFF-edges",
    "supplement/edge/rubric-parse/trim-nel-edges",
    "supplement/edge/rubric-parse/sort-sections-utf16-surrogate",
    "supplement/canonical/threshold-70.0-and-tie-margin-5.0-format",
    "supplement/canonical/threshold-70.5-and-tie-margin-4.5",
    "supplement/canonical/threshold-70.25-and-tie-margin-0.75",
    "supplement/edge/canonical/trim-feFF-edges",
    "supplement/edge/canonical/trim-nel-edges",
    "supplement/edge/canonical/sort-sections-utf16-surrogate",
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

fn all_canonical_vectors() -> Vec<Value> {
    let mut vectors = read_vectors("conformance/canonical/vectors.json");
    vectors.extend(read_vectors(
        "conformance/supplement/canonical-vectors.json",
    ));
    vectors.extend(read_vectors(
        "conformance/supplement/edge-canonical-vectors.json",
    ));
    vectors
}

fn select<'a>(vectors: &'a [Value], category: &str) -> Vec<&'a Value> {
    vectors
        .iter()
        .filter(|vector| vector.get("category").and_then(Value::as_str) == Some(category))
        .collect()
}

fn id_of(vector: &Value) -> &str {
    vector.get("id").and_then(Value::as_str).expect("vector id")
}

fn outcome_of(vector: &Value) -> &str {
    vector
        .get("outcome")
        .and_then(Value::as_str)
        .expect("vector outcome")
}

fn expected_of(vector: &Value) -> &Value {
    vector.get("expected").expect("vector expected")
}

fn input_of(vector: &Value) -> &Value {
    vector.get("input").expect("vector input")
}

fn number_value(number: Number) -> Value {
    value_to_json(&KernelValue::Number(number))
}

fn expected_tenths(value: &Value) -> i64 {
    let number = value.as_f64().expect("expected total number");
    (number * 10.0).round() as i64
}

fn check_rubric_parse_vector(vector: &Value, executed: &mut BTreeSet<String>) {
    let id = id_of(vector);
    executed.insert(id.to_string());
    let input = input_of(vector);
    let expected = expected_of(vector);
    let kernel_input = json_to_value(input);
    if outcome_of(vector) == "error" {
        let error =
            parse_rubric(&kernel_input).expect_err(&format!("{id}: expected rubric parse error"));
        assert_eq!(error.code(), "rubric", "{id}");
        assert_eq!(
            expected.get("error").and_then(Value::as_str),
            Some(error.code()),
            "{id}: error code"
        );
        assert_eq!(
            expected.get("message").and_then(Value::as_str),
            Some(error.message()),
            "{id}: error message"
        );
        return;
    }
    let rubric = parse_rubric(&kernel_input).unwrap_or_else(|error| panic!("{id}: {error}"));
    // The canonical digest validates the full normalized rubric object (all keys/values).
    let digest = rubric_sha256(&rubric);
    for (key, expected_value) in expected.as_object().expect("expected object") {
        let actual = match key.as_str() {
            "stage" => json!(rubric.stage.as_str()),
            "tieMargin" => number_value(rubric.tie_margin),
            "threshold" => number_value(rubric.threshold),
            "requiredSections" => json!(rubric.required_sections),
            "questions" => json!(rubric
                .categories
                .iter()
                .map(|category| category.question.clone())
                .collect::<Vec<_>>()),
            "maxBytes" => match rubric.max_bytes {
                Some(max_bytes) => json!(max_bytes),
                None => Value::Null,
            },
            "totalWeight" => json!(total_weight(&rubric)),
            "categoryIds" => json!(rubric
                .categories
                .iter()
                .map(|category| category.id.clone())
                .collect::<Vec<_>>()),
            "scopeWeight" => json!(
                category_by_id(&rubric, "scope")
                    .expect("scope category")
                    .weight
            ),
            "digest" => json!(digest),
            "fixture" => {
                let fixture_path = expected_value.as_str().expect("fixture path string");
                let text = fs::read_to_string(repo_root().join("conformance").join(fixture_path))
                    .unwrap_or_else(|error| panic!("{id}: fixture {fixture_path}: {error}"));
                let fixture_value = parse_yaml_value(&text)
                    .unwrap_or_else(|error| panic!("{id}: fixture YAML: {error}"));
                assert_eq!(
                    fixture_value, kernel_input,
                    "{id}: fixture file must match input"
                );
                json!(fixture_path)
            }
            other => panic!("{id}: unhandled rubric-parse expected key {other}"),
        };
        assert_eq!(&actual, expected_value, "{id}: expected key {key}");
    }
}

fn check_scoring_vector(vector: &Value, executed: &mut BTreeSet<String>) {
    let id = id_of(vector);
    executed.insert(id.to_string());
    let input = input_of(vector);
    let expected = expected_of(vector);
    assert_eq!(
        input.get("op").and_then(Value::as_str),
        Some("parse-and-total"),
        "{id}: op"
    );
    let rubric_value = json_to_value(input.get("rubric").expect("rubric"));
    let rubric = parse_rubric(&rubric_value).unwrap_or_else(|error| panic!("{id}: {error}"));
    let digest = rubric_sha256(&rubric);
    let score_value = json_to_value(input.get("score").expect("score"));
    let context_value = json_to_value(input.get("context").expect("context"));
    let parsed = parse_score_result(&rubric, &digest, &score_value, &context_value);

    if expected.get("error").is_some() {
        let error = parsed.expect_err(&format!("{id}: expected score error"));
        assert_eq!(error.code(), "score", "{id}");
        assert_eq!(
            expected.get("error").and_then(Value::as_str),
            Some(error.code()),
            "{id}: error code"
        );
        assert_eq!(
            expected.get("message").and_then(Value::as_str),
            Some(error.message()),
            "{id}: error message"
        );
        return;
    }
    let score = parsed.unwrap_or_else(|error| panic!("{id}: {error}"));
    if expected.get("status").is_some() {
        assert_eq!(
            expected.get("status").and_then(Value::as_str),
            Some("blocked"),
            "{id}: expected status"
        );
        assert_eq!(score.status, ScoreStatus::Blocked, "{id}");
        let total_error = expected.get("totalError").expect("blocked totalError");
        let error = total_tenths(&rubric, &score).expect_err(&format!("{id}: blocked total"));
        assert_eq!(error.code(), "score", "{id}");
        assert_eq!(
            total_error.get("error").and_then(Value::as_str),
            Some(error.code()),
            "{id}: total error code"
        );
        assert_eq!(
            total_error.get("message").and_then(Value::as_str),
            Some(error.message()),
            "{id}: total error message"
        );
        return;
    }
    assert_eq!(score.status, ScoreStatus::Scored, "{id}");
    let wire = score_wire_value(&score);
    let tenths = total_tenths(&rubric, &score).unwrap_or_else(|error| panic!("{id}: {error}"));
    for (key, expected_value) in expected.as_object().expect("expected object") {
        match key.as_str() {
            "total" => assert_eq!(
                tenths,
                expected_tenths(expected_value),
                "{id}: total tenths"
            ),
            "adjusted" => assert_eq!(json!(score.adjusted), *expected_value, "{id}: adjusted"),
            "threshold" => assert_eq!(
                number_value(rubric.threshold),
                *expected_value,
                "{id}: threshold"
            ),
            "tieMargin" => assert_eq!(
                number_value(rubric.tie_margin),
                *expected_value,
                "{id}: tieMargin"
            ),
            "requiredSections" => assert_eq!(
                json!(rubric.required_sections),
                *expected_value,
                "{id}: requiredSections"
            ),
            "digest" => assert_eq!(json!(digest), *expected_value, "{id}: digest"),
            "clarityScore" => assert_eq!(
                json!(score.category_score("clarity").unwrap_or(0)),
                *expected_value,
                "{id}: clarityScore"
            ),
            "wireClarityScore" => {
                let wire_score = wire
                    .get("categories")
                    .and_then(|categories| categories.get("clarity"))
                    .and_then(|category| category.get("score"))
                    .expect("wire clarity score");
                let wire_score = value_to_json(wire_score);
                assert_eq!(&wire_score, expected_value, "{id}: wireClarityScore");
            }
            "wireHasAdjusted" => assert_eq!(
                json!(wire.has_key("adjusted")),
                *expected_value,
                "{id}: wireHasAdjusted"
            ),
            "belowFloor" => assert_eq!(
                json!(below_floor(&rubric, &score)),
                *expected_value,
                "{id}: belowFloor"
            ),
            "blocking" => assert_eq!(
                json!(blocking_findings(&score).len()),
                *expected_value,
                "{id}: blocking"
            ),
            "major" => assert_eq!(
                json!(major_findings(&score).len()),
                *expected_value,
                "{id}: major"
            ),
            other => panic!("{id}: unhandled scoring expected key {other}"),
        }
    }
}

fn check_canonical_vector(vector: &Value, executed: &mut BTreeSet<String>) {
    let id = id_of(vector);
    executed.insert(id.to_string());
    assert_eq!(outcome_of(vector), "ok", "{id}");
    let input = input_of(vector);
    let expected = expected_of(vector);
    let rubric: Rubric =
        patrol_contracts::rubric_from_json(input).unwrap_or_else(|error| panic!("{id}: {error}"));
    let canonical = canonical_rubric_json(&rubric);
    let digest = rubric_sha256(&rubric);
    for (key, expected_value) in expected.as_object().expect("expected object") {
        let actual = match key.as_str() {
            "canonical" => json!(canonical),
            "digest" => json!(digest),
            other => panic!("{id}: unhandled canonical expected key {other}"),
        };
        assert_eq!(&actual, expected_value, "{id}: expected key {key}");
    }
}

#[test]
fn golden_counts_and_ids_are_fixed_post_r1_3_1() {
    let kernel_vectors = all_kernel_vectors();
    let canonical_vectors = all_canonical_vectors();
    let rubric = select(&kernel_vectors, "rubric-parse");
    let scoring = select(&kernel_vectors, "scoring");
    let canonical = select(&canonical_vectors, "canonical-json");
    assert_eq!(rubric.len(), 12);
    assert_eq!(scoring.len(), 17);
    assert_eq!(canonical.len(), 17);
    assert_eq!(
        rubric
            .iter()
            .map(|vector| id_of(vector))
            .collect::<Vec<_>>(),
        RUBRIC_PARSE_IDS
    );
    assert_eq!(
        scoring
            .iter()
            .map(|vector| id_of(vector))
            .collect::<Vec<_>>(),
        SCORING_IDS
    );
    assert_eq!(
        canonical
            .iter()
            .map(|vector| id_of(vector))
            .collect::<Vec<_>>(),
        CANONICAL_IDS
    );
    let all_ids: BTreeSet<&str> = rubric
        .iter()
        .chain(scoring.iter())
        .chain(canonical.iter())
        .map(|vector| id_of(vector))
        .collect();
    assert_eq!(all_ids.len(), 12 + 17 + 17);
    for supplement_id in SUPPLEMENT_IDS {
        assert!(
            all_ids.contains(supplement_id),
            "supplement ID must be present and executed: {supplement_id}"
        );
    }
    assert_eq!(SUPPLEMENT_IDS.len(), 15);
    let supplement_in_categories = rubric
        .iter()
        .chain(scoring.iter())
        .chain(canonical.iter())
        .filter(|vector| id_of(vector).starts_with("supplement/"))
        .count();
    assert_eq!(supplement_in_categories, 15);
}

#[test]
fn golden_rubric_parse_vectors_execute_in_production() {
    let kernel_vectors = all_kernel_vectors();
    let vectors = select(&kernel_vectors, "rubric-parse");
    assert_eq!(vectors.len(), 12);
    let mut executed = BTreeSet::new();
    for vector in vectors {
        check_rubric_parse_vector(vector, &mut executed);
    }
    let expected: BTreeSet<String> = RUBRIC_PARSE_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(
        executed, expected,
        "all 12 rubric-parse vectors must execute"
    );
}

#[test]
fn golden_scoring_vectors_execute_in_production() {
    let kernel_vectors = all_kernel_vectors();
    let vectors = select(&kernel_vectors, "scoring");
    assert_eq!(vectors.len(), 17);
    let mut executed = BTreeSet::new();
    for vector in vectors {
        check_scoring_vector(vector, &mut executed);
    }
    let expected: BTreeSet<String> = SCORING_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(executed, expected, "all 17 scoring vectors must execute");
}

#[test]
fn golden_canonical_vectors_execute_in_production() {
    let canonical_vectors = all_canonical_vectors();
    let vectors = select(&canonical_vectors, "canonical-json");
    assert_eq!(vectors.len(), 17);
    let mut executed = BTreeSet::new();
    for vector in vectors {
        check_canonical_vector(vector, &mut executed);
    }
    let expected: BTreeSet<String> = CANONICAL_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(executed, expected, "all 17 canonical vectors must execute");
}

#[test]
fn kernel_rejects_unknown_finding_category_and_duplicate_gates() {
    let kernel_vectors = all_kernel_vectors();
    let scoring = select(&kernel_vectors, "scoring");
    let vector = scoring
        .iter()
        .find(|vector| id_of(vector) == "kernel/scoring/below-floor-read-from-rubric")
        .expect("scoring vector");
    let input = input_of(vector);
    let rubric =
        parse_rubric(&json_to_value(input.get("rubric").expect("rubric"))).expect("rubric parses");
    let digest = rubric_sha256(&rubric);
    let mut score = input.get("score").expect("score").clone();
    score["findings"] = json!([
        {
            "category": "ghost",
            "severity": "minor",
            "summary": "unknown category",
            "location": "spec.md:1"
        }
    ]);
    let error = parse_score_result(
        &rubric,
        &digest,
        &json_to_value(&score),
        &json_to_value(input.get("context").expect("context")),
    )
    .expect_err("unknown finding category must be rejected");
    assert_eq!(
        error.message(),
        "score.findings[0].category: is not a category of the rubric"
    );

    let mut rubric_value = json!({
        "schema": "patrol.rubric.v1",
        "stage": "Spec",
        "threshold": 70,
        "gates": ["contract_valid", "contract_valid"],
        "categories": [
            {
                "id": "clarity",
                "weight": 3,
                "floor": 2,
                "question": "Is every requirement checkable by a test?"
            },
            {
                "id": "scope",
                "weight": 1,
                "floor": 1,
                "question": "Is the scope the smallest that solves the issue?"
            }
        ]
    });
    let error = parse_rubric(&json_to_value(&rubric_value))
        .expect_err("duplicate gate must be rejected by kernel");
    assert_eq!(
        error.message(),
        "rubric.gates: duplicate gate contract_valid"
    );
    rubric_value["gates"] = json!(["contract_valid"]);
    rubric_value["required_sections"] = json!(["Goal", " goal "]);
    let error = parse_rubric(&json_to_value(&rubric_value))
        .expect_err("duplicate required section must be rejected by kernel");
    assert_eq!(
        error.message(),
        "rubric.required_sections: duplicate section"
    );
}

fn sample_rubric_value() -> Value {
    json!({
        "schema": "patrol.rubric.v1",
        "stage": "Spec",
        "categories": [
            {
                "id": "clarity",
                "weight": 3,
                "floor": 2,
                "question": "Is every requirement checkable by a test?"
            },
            {
                "id": "scope",
                "weight": 1,
                "floor": 1,
                "question": "Is the scope the smallest that solves the issue?"
            }
        ],
        "gates": ["required_sections"],
        "threshold": 70,
        "tie_margin": 4,
        "required_sections": ["Goal"],
        "max_bytes": 4096
    })
}

fn sample_scoring_case() -> (Rubric, String, Value, Value) {
    let rubric = parse_rubric(&json_to_value(&sample_rubric_value())).expect("sample rubric");
    let digest = rubric_sha256(&rubric);
    let head = "a".repeat(40);
    let input = json!({"kind": "spec", "id": "spec-1", "sha256": "e".repeat(64)});
    let context = json!({
        "expectedCandidate": "candidate-a",
        "expectedExecutionId": "exec-1",
        "expectedStage": "spec-review",
        "expectedInputs": [input],
        "expectedHeadSha": head
    });
    let score = json!({
        "schema_version": 1,
        "execution_id": "exec-1",
        "stage": "spec-review",
        "summary": "Reviewed candidate against the rubric.",
        "observed_head_sha": head,
        "inputs": [input],
        "prerequisite": null,
        "status": "scored",
        "candidate": "candidate-a",
        "rubric_sha256": digest,
        "categories": {
            "clarity": {"score": 3, "evidence": "checked the requirements"},
            "scope": {"score": 2, "evidence": "checked the scope"}
        },
        "findings": [
            {"category": "scope", "severity": "major", "summary": "drops the path", "location": "spec.md:12"}
        ]
    });
    (rubric, digest, score, context)
}

fn scoring_error_message(rubric: &Rubric, digest: &str, score: &Value, context: &Value) -> String {
    parse_score_result(
        rubric,
        digest,
        &json_to_value(score),
        &json_to_value(context),
    )
    .expect_err("score must be rejected")
    .message()
    .to_string()
}

#[test]
fn score_identity_checks_have_exact_messages() {
    let (rubric, digest, score, context) = sample_scoring_case();
    assert!(parse_score_result(
        &rubric,
        &digest,
        &json_to_value(&score),
        &json_to_value(&context)
    )
    .is_ok());

    let mut execution = score.clone();
    execution["execution_id"] = json!("exec-2");
    assert_eq!(
        scoring_error_message(&rubric, &digest, &execution, &context),
        "score.execution_id: does not match the expected execution"
    );

    let mut stage = score.clone();
    stage["stage"] = json!("plan-review");
    assert_eq!(
        scoring_error_message(&rubric, &digest, &stage, &context),
        "score.stage: does not match the expected stage"
    );

    let mut rubric_stage = score.clone();
    rubric_stage["stage"] = json!("plan-review");
    let mut plan_context = context.clone();
    plan_context["expectedStage"] = json!("plan-review");
    assert_eq!(
        scoring_error_message(&rubric, &digest, &rubric_stage, &plan_context),
        "score.stage: does not match the rubric stage"
    );

    let mut inputs = score.clone();
    inputs["inputs"][0]["id"] = json!("spec-2");
    assert_eq!(
        scoring_error_message(&rubric, &digest, &inputs, &context),
        "score.inputs: do not match the expected inputs"
    );

    let mut rubric_digest = score.clone();
    rubric_digest["rubric_sha256"] = json!("d".repeat(64));
    assert_eq!(
        scoring_error_message(&rubric, &digest, &rubric_digest, &context),
        "score.rubric_sha256: does not match the rubric in this run"
    );
}

#[test]
fn kernel_weight_threshold_limits_and_extra_category_errors() {
    for weight in [0, 11] {
        let mut value = sample_rubric_value();
        value["categories"][0]["weight"] = json!(weight);
        let error = parse_rubric(&json_to_value(&value))
            .expect_err("weight outside 1..=10 must be rejected");
        assert_eq!(
            error.message(),
            "rubric.categories[0].weight: must be an integer between 1 and 10"
        );
    }
    for weight in [1, 10] {
        let mut value = sample_rubric_value();
        value["categories"][0]["weight"] = json!(weight);
        assert!(parse_rubric(&json_to_value(&value)).is_ok());
    }
    for threshold in [-0.1, 100.1] {
        let mut value = sample_rubric_value();
        value["threshold"] = json!(threshold);
        let error = parse_rubric(&json_to_value(&value))
            .expect_err("threshold outside 0..=100 must be rejected");
        assert_eq!(
            error.message(),
            "rubric.threshold: must be a number between 0 and 100"
        );
    }
    for threshold in [0, 100] {
        let mut value = sample_rubric_value();
        value["threshold"] = json!(threshold);
        assert!(parse_rubric(&json_to_value(&value)).is_ok());
    }

    let (rubric, digest, mut score, context) = sample_scoring_case();
    score["categories"]["extra"] = json!({"score": 4, "evidence": "not in rubric"});
    assert_eq!(
        scoring_error_message(&rubric, &digest, &score, &context),
        "score.categories.extra: is not a category of the rubric"
    );
}

#[test]
fn total_tenths_empty_rubric_does_not_divide_by_zero() {
    let rubric = Rubric {
        schema: "patrol.rubric.v1".to_string(),
        stage: Phase::Spec,
        categories: Vec::new(),
        gates: Vec::new(),
        threshold: Number::Integer(70),
        tie_margin: Number::Integer(0),
        required_sections: Vec::new(),
        max_bytes: None,
    };
    let score = ScoreResult {
        execution_id: "exec-1".to_string(),
        stage: ReviewStage::SpecReview,
        summary: "summary".to_string(),
        observed_head_sha: "a".repeat(40),
        inputs: Vec::new(),
        outputs: None,
        skills_used: None,
        candidate: "candidate-a".to_string(),
        rubric_sha256: "c".repeat(64),
        status: ScoreStatus::Scored,
        prerequisite: None,
        categories: Vec::new(),
        findings: Vec::new(),
        adjusted: Vec::new(),
    };
    let error = total_tenths(&rubric, &score).expect_err("empty rubric must not divide by zero");
    assert_eq!(error.code(), "score");
    assert_eq!(error.message(), "score: rubric has no total weight");
}

#[test]
fn js_string_formats_numbers_like_javascript_in_gate_errors() {
    let number = KernelValue::Number(Number::Float(1e-7));
    assert_eq!(number.js_string(), "1e-7");
    assert_eq!(
        KernelValue::Number(Number::Float(1e-6)).js_string(),
        "0.000001"
    );
    assert_eq!(
        KernelValue::Number(Number::Float(1e21)).js_string(),
        "1e+21"
    );
    let mut value = sample_rubric_value();
    value["gates"] = json!([1e-7]);
    let error = parse_rubric(&json_to_value(&value))
        .expect_err("numeric gate must be rejected with JS number text");
    assert_eq!(error.message(), "rubric.gates: unknown gate 1e-7");
}
