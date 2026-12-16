//! Wire/schema and contract-semantic fixture decisions for the four versioned contracts.
//!
//! R1.3.3 closes all 32 fixtures (7 valid + 25 invalid): the contract layer responds with its
//! schema + semantic messages, while the kernel strict parser also rejects the rubric/score
//! semantic cases with its own messages (see kernel_responds_to_former_deferred_fixtures).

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
const DECIDED_COUNT: usize = 32;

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
    (
        "rubric-duplicate-category.json",
        "categories: category ids must be unique",
    ),
    ("rubric-anchors.json", "categories[0].anchors: unknown key"),
    (
        "rubric-single-category.json",
        "categories: must have at least 2 items",
    ),
    ("rubric-unknown-key.json", "unexpected: unknown key"),
    ("score-result-adjusted.json", "adjusted: unknown key"),
    (
        "score-result-blocking-location.json",
        "findings[0].location: a blocking finding needs a location",
    ),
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
fn invalid_fixtures_are_all_decided_by_the_contract_layer() {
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
        INVALID_COUNT,
        "expected invalid table must cover all 25 invalid fixtures"
    );

    let mut decided_invalid = 0usize;
    for name in &invalid {
        let value = load_fixture("invalid", name);
        let errors = validate_fixture(name, &value);
        let identifier = expected.get(name.as_str()).unwrap_or_else(|| {
            panic!("invalid fixture {name} is missing from the expected reason table")
        });
        assert!(
            errors.iter().any(|error| error.contains(identifier)),
            "invalid fixture {name} must be rejected with identifier {identifier:?}, got {errors:?}"
        );
        decided_invalid += 1;
    }
    assert_eq!(decided_invalid, INVALID_COUNT);
    assert_eq!(
        VALID_COUNT + decided_invalid,
        DECIDED_COUNT,
        "this card must decide all 32 fixtures"
    );
    assert_eq!(
        json_files(&fixture_dir("valid")).len() + invalid.len(),
        DECIDED_COUNT
    );
}

#[test]
fn kernel_responds_to_former_deferred_fixtures_with_kernel_messages() {
    let rubric_fixture = load_fixture("invalid", "rubric-duplicate-category.json");
    let kernel_value = patrol_contracts::json_to_value(&rubric_fixture);
    let error = patrol_kernel::parse_rubric(&kernel_value)
        .expect_err("kernel must reject duplicate rubric categories");
    assert_eq!(error.code(), "rubric");
    assert_eq!(error.message(), "rubric.categories: duplicate id fidelity");

    let score_fixture = load_fixture("invalid", "score-result-blocking-location.json");
    let rubric = patrol_kernel::Rubric {
        schema: "patrol.rubric.v1".to_string(),
        stage: patrol_kernel::Phase::Build,
        categories: vec![patrol_kernel::RubricCategory {
            id: "correctness".to_string(),
            weight: 4,
            floor: 2,
            question: "Does the change do what the plan asks without breaking existing behaviour?"
                .to_string(),
        }],
        gates: vec!["contract_valid".to_string()],
        threshold: patrol_kernel::Number::Integer(70),
        tie_margin: patrol_kernel::Number::Integer(0),
        required_sections: Vec::new(),
        max_bytes: None,
    };
    let score_value = patrol_contracts::json_to_value(&score_fixture);
    let expected = patrol_contracts::json_to_value(&json!({
        "expectedCandidate": "A",
        "expectedExecutionId": "ex-2",
        "expectedStage": "build-review",
        "expectedInputs": [],
        "expectedHeadSha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    }));
    let digest = "c".repeat(64);
    let error = patrol_kernel::parse_score_result(&rubric, &digest, &score_value, &expected)
        .expect_err("kernel must reject blocking finding without location");
    assert_eq!(error.code(), "score");
    assert_eq!(
        error.message(),
        "score.findings[0]: a blocking finding needs a location"
    );
}

#[test]
fn contract_semantic_rules_without_fixtures() {
    let valid_rubric = json!({
        "schema": "patrol.rubric.v1",
        "stage": "Spec",
        "threshold": 70,
        "gates": ["contract_valid", "required_sections"],
        "required_sections": ["Goal"],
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
    assert!(validate_rubric(&valid_rubric).is_empty());

    let mut duplicate_gates = valid_rubric.clone();
    duplicate_gates["gates"] = json!(["contract_valid", "required_sections", "required_sections"]);
    let errors = validate_rubric(&duplicate_gates);
    assert!(
        errors
            .iter()
            .any(|error| error == "gates: items must be unique"),
        "{errors:?}"
    );

    let mut duplicate_sections = valid_rubric.clone();
    duplicate_sections["required_sections"] = json!(["Goal", "Goal"]);
    let errors = validate_rubric(&duplicate_sections);
    assert!(
        errors
            .iter()
            .any(|error| error == "required_sections: items must be unique"),
        "{errors:?}"
    );

    let mut duplicate_category = valid_rubric.clone();
    duplicate_category["categories"][1]["id"] = json!("clarity");
    let errors = validate_rubric(&duplicate_category);
    assert!(
        errors
            .iter()
            .any(|error| error == "categories: category ids must be unique"),
        "{errors:?}"
    );

    let valid_score = load_fixture("valid", "score-result.json");
    assert!(validate_score_result(&valid_score).is_empty());
    let mut unknown_finding_category = valid_score.clone();
    unknown_finding_category["findings"] = json!([
        {
            "severity": "minor",
            "category": "ghost",
            "summary": "unknown category",
            "location": "spec.md:1"
        }
    ]);
    let errors = validate_score_result(&unknown_finding_category);
    assert!(
        errors
            .iter()
            .any(|error| { error == "findings[0].category: unknown category \"ghost\"" }),
        "{errors:?}"
    );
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
