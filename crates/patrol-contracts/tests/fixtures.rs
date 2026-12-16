//! Wire/schema fixture decisions for the four versioned contracts.
//!
//! This card decides 30 of the 32 fixtures: 7 valid and 23 invalid. Exactly two invalid fixtures
//! stay deferred to the kernel/rubric card: rubric-duplicate-category (semantic rubric rule) and
//! score-result-blocking-location (score/rubric context). The decision table is intentionally
//! fixed here: adding/removing a deferred fixture or accepting a decided invalid fixture fails.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use patrol_contracts::{
    validate_producer_result, validate_rubric, validate_score_result, validate_task_envelope,
    SchemaName, SCHEMA_DRAFT,
};
use serde_json::{json, Value};

const SCHEMA_COUNT: usize = 4;
const VALID_COUNT: usize = 7;
const INVALID_COUNT: usize = 25;
const DECIDED_COUNT: usize = 30;

const DEFERRED: &[&str] = &[
    "rubric-duplicate-category.json",
    "score-result-blocking-location.json",
];

const EXPECTED_INVALID: &[(&str, &str)] = &[
    (
        "producer-result-bad-output.json",
        "outputs[0].filename: must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
    ),
    (
        "producer-result-blocked-no-prerequisite.json",
        "prerequisite: blocked needs a concrete prerequisite",
    ),
    (
        "producer-result-review-stage.json",
        "stage: must be one of \"spec\", \"plan\", \"build\"",
    ),
    ("rubric-anchors.json", "categories[0].anchors: unknown key"),
    (
        "rubric-single-category.json",
        "categories: must have at least 2 items",
    ),
    ("rubric-unknown-key.json", "unexpected: unknown key"),
    ("score-result-adjusted.json", "adjusted: unknown key"),
    (
        "score-result-bad-candidate.json",
        "candidate: must match ^[A-Za-z0-9_-]{1,64}$",
    ),
    (
        "score-result-blocked-categories-empty.json",
        "categories: unknown key",
    ),
    (
        "score-result-blocked-categories-nonempty.json",
        "categories: unknown key",
    ),
    (
        "score-result-blocked-empty-prerequisite.json",
        "prerequisite: must match \\S",
    ),
    (
        "score-result-blocked-findings-empty.json",
        "findings: unknown key",
    ),
    (
        "score-result-blocked-findings-nonempty.json",
        "findings: unknown key",
    ),
    (
        "score-result-blocked-missing-prerequisite.json",
        "prerequisite: is required",
    ),
    (
        "score-result-range.json",
        "categories.correctness.score: must be <= 4",
    ),
    (
        "score-result-scored-missing-categories.json",
        "categories: is required",
    ),
    (
        "score-result-scored-missing-findings.json",
        "findings: is required",
    ),
    (
        "score-result-scored-missing-prerequisite.json",
        "prerequisite: is required",
    ),
    (
        "score-result-scored-prerequisite-nonnull.json",
        "prerequisite: must be null",
    ),
    ("score-result-unknown-key.json", "extra: unknown key"),
    (
        "task-envelope-bad-candidate.json",
        "candidate: must match ^[A-Za-z0-9_-]{1,64}$",
    ),
    (
        "task-envelope-bad-sha.json",
        "issue.snapshot_sha256: must match ^[0-9a-f]{64}$",
    ),
    ("task-envelope-unknown-key.json", "extra: unknown key"),
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn fixture_dir(class: &str) -> PathBuf {
    repo_root()
        .join("conformance")
        .join("contracts")
        .join("fixtures")
        .join(class)
}

fn schema_dir() -> PathBuf {
    repo_root()
        .join("conformance")
        .join("contracts")
        .join("schemas")
}

fn json_files(directory: &Path) -> Vec<String> {
    let mut names = fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("cannot list {}: {error}", directory.display()))
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                path.file_name()
                    .map(|name| name.to_string_lossy().to_string())
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn load_fixture(class: &str, name: &str) -> Value {
    let path = fixture_dir(class).join(name);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("invalid fixture JSON {}: {error}", path.display()))
}

fn validate_fixture(name: &str, value: &Value) -> Vec<String> {
    if name.starts_with("task-envelope") {
        validate_task_envelope(value)
    } else if name.starts_with("producer-result") {
        validate_producer_result(value)
    } else if name.starts_with("score-result") {
        validate_score_result(value)
    } else {
        validate_rubric(value)
    }
}

#[test]
fn schema_and_fixture_counts_are_fixed() {
    let schemas = json_files(&schema_dir());
    assert_eq!(
        schemas.len(),
        SCHEMA_COUNT,
        "contract schema count must stay fixed at 4"
    );
    assert_eq!(
        schemas,
        vec![
            "producer-result.schema.json",
            "rubric.schema.json",
            "score-result.schema.json",
            "task.schema.json"
        ]
    );
    assert_eq!(
        json_files(&fixture_dir("valid")).len(),
        VALID_COUNT,
        "valid contract fixture count must stay fixed at 7"
    );
    assert_eq!(
        json_files(&fixture_dir("invalid")).len(),
        INVALID_COUNT,
        "invalid contract fixture count must stay fixed at 25"
    );
    for name in [
        SchemaName::TaskEnvelope,
        SchemaName::ProducerResult,
        SchemaName::Rubric,
        SchemaName::ScoreResult,
    ] {
        let committed = fs::read_to_string(schema_dir().join(name.file_name()))
            .unwrap_or_else(|error| panic!("cannot read schema {}: {error}", name.file_name()));
        assert_eq!(
            name.schema_text(),
            committed,
            "embedded schema {} must match the committed conformance schema",
            name.file_name()
        );
        let parsed: Value = serde_json::from_str(name.schema_text())
            .unwrap_or_else(|error| panic!("embedded schema is invalid JSON: {error}"));
        assert_eq!(
            parsed.get("$schema").and_then(Value::as_str),
            Some(SCHEMA_DRAFT)
        );
    }
}

#[test]
fn valid_fixtures_are_accepted() {
    let valid = json_files(&fixture_dir("valid"));
    assert_eq!(valid.len(), VALID_COUNT);
    for name in &valid {
        let value = load_fixture("valid", name);
        let errors = validate_fixture(name, &value);
        assert!(
            errors.is_empty(),
            "valid fixture {name} must be accepted, got {errors:?}"
        );
    }
}

#[test]
fn invalid_fixtures_are_decided_or_explicitly_deferred() {
    assert_eq!(
        DEFERRED,
        &[
            "rubric-duplicate-category.json",
            "score-result-blocking-location.json"
        ],
        "the deferred list must stay exactly the two rubric-context fixtures"
    );
    let invalid = json_files(&fixture_dir("invalid"));
    assert_eq!(invalid.len(), INVALID_COUNT);

    let expected: BTreeMap<&str, &str> = EXPECTED_INVALID.iter().copied().collect();
    assert_eq!(
        expected.len(),
        EXPECTED_INVALID.len(),
        "expected invalid table must not contain duplicate fixtures"
    );
    assert_eq!(
        expected.len(),
        INVALID_COUNT - DEFERRED.len(),
        "expected invalid table must cover all decided invalid fixtures (23)"
    );

    let mut decided_invalid = 0usize;
    let mut deferred_seen = 0usize;
    for name in &invalid {
        let value = load_fixture("invalid", name);
        let errors = validate_fixture(name, &value);
        if DEFERRED.contains(&name.as_str()) {
            deferred_seen += 1;
            assert!(
                errors.is_empty(),
                "deferred fixture {name} is expected to pass wire validation in this card, got {errors:?}"
            );
            continue;
        }
        let identifier = expected.get(name.as_str()).unwrap_or_else(|| {
            panic!("invalid fixture {name} is neither deferred nor in the expected reason table")
        });
        assert!(
            errors.iter().any(|error| error.contains(identifier)),
            "invalid fixture {name} must be rejected with identifier {identifier:?}, got {errors:?}"
        );
        decided_invalid += 1;
    }
    assert_eq!(deferred_seen, DEFERRED.len());
    assert_eq!(decided_invalid, expected.len());
    assert_eq!(
        VALID_COUNT + decided_invalid,
        DECIDED_COUNT,
        "this card must decide 30 of the 32 fixtures"
    );
    for deferred in DEFERRED {
        assert!(
            invalid.iter().any(|name| name == deferred),
            "deferred fixture missing: {deferred}"
        );
    }
}

#[test]
fn producer_result_semantics_match_the_reference() {
    let head = "b".repeat(40);
    let blocked_without_prerequisite = json!({
        "schema_version": 1,
        "execution_id": "ex-1",
        "stage": "build",
        "summary": "Blocked without prerequisite.",
        "observed_head_sha": head.as_str(),
        "inputs": [],
        "status": "blocked"
    });
    let errors = validate_producer_result(&blocked_without_prerequisite);
    assert!(
        errors
            .iter()
            .any(|error| error == "prerequisite: blocked needs a concrete prerequisite"),
        "blocked result without prerequisite must fail with the frozen semantic error, got {errors:?}"
    );

    let blocked_with_prerequisite = json!({
        "schema_version": 1,
        "execution_id": "ex-1",
        "stage": "build",
        "summary": "Blocked with prerequisite.",
        "observed_head_sha": head.as_str(),
        "inputs": [],
        "prerequisite": "need a plan",
        "status": "blocked"
    });
    assert!(validate_producer_result(&blocked_with_prerequisite).is_empty());

    let plan_empty_scope_and_wrong_outputs = json!({
        "schema_version": 1,
        "execution_id": "ex-1",
        "stage": "plan",
        "summary": "Plan without outputs or scope.",
        "observed_head_sha": head.as_str(),
        "inputs": [],
        "outputs": [],
        "scope": [],
        "status": "succeeded"
    });
    let errors = validate_producer_result(&plan_empty_scope_and_wrong_outputs);
    assert!(errors
        .iter()
        .any(|error| error == "outputs: must be exactly {\"plan\":\"plan.md\"}"));
    assert!(errors
        .iter()
        .any(|error| error == "scope: plan requires a non-empty scope"));

    let build_wrong_outputs = json!({
        "schema_version": 1,
        "execution_id": "ex-1",
        "stage": "build",
        "summary": "Build with only a patch.",
        "observed_head_sha": head.as_str(),
        "inputs": [],
        "outputs": [{"kind": "patch", "filename": "changes.patch.txt"}],
        "prerequisite": null,
        "status": "succeeded"
    });
    let errors = validate_producer_result(&build_wrong_outputs);
    assert!(errors.iter().any(|error| error
        == "outputs: must be exactly {\"patch\":\"changes.patch.txt\",\"build-report\":\"build-report.md\"}"));
}

#[test]
fn malformed_inputs_do_not_panic() {
    let values = [
        Value::Null,
        json!(true),
        json!(1),
        json!(1.5),
        json!("text"),
        json!([]),
        json!([{"x": 1}]),
        json!({}),
        json!({"schema_version": null, "inputs": "bad", "categories": {}}),
    ];
    for value in &values {
        let _ = validate_task_envelope(value);
        let _ = validate_producer_result(value);
        let _ = validate_rubric(value);
        let _ = validate_score_result(value);
    }
}
