//! YAML decoding, duplicate-key rejection, JSON/YAML ordering and rubric conversion tests.

use std::fs;
use std::path::{Path, PathBuf};

use patrol_contracts::{
    canonical_rubric_json, json_to_value, parse_json_value, parse_yaml_value, rubric_sha256,
    validate_rubric, value_to_json, RubricFromYamlError, YamlError,
};
use patrol_kernel::parse_rubric;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn fixtures_dir() -> PathBuf {
    repo_root()
        .join("conformance")
        .join("kernel")
        .join("fixtures")
}

fn load_rubric_vectors() -> Vec<serde_json::Value> {
    let mut vectors: Vec<serde_json::Value> = Vec::new();
    for relative in [
        "conformance/canonical/vectors.json",
        "conformance/supplement/canonical-vectors.json",
        "conformance/supplement/edge-canonical-vectors.json",
    ] {
        let text = fs::read_to_string(repo_root().join(relative)).expect("canonical vectors");
        let values: Vec<serde_json::Value> = serde_json::from_str(&text).expect("JSON vectors");
        vectors.extend(values);
    }
    vectors
}

#[test]
fn json_and_yaml_preserve_object_key_order() {
    let json_value =
        parse_json_value(r#"{"b":1,"a":2,"c":{"z":true,"y":false}}"#).expect("JSON parses");
    let object = json_value.as_object().expect("object");
    assert_eq!(object[0].0, "b");
    assert_eq!(object[1].0, "a");
    assert_eq!(object[2].0, "c");
    let nested = object[2].1.as_object().expect("nested object");
    assert_eq!(nested[0].0, "z");
    assert_eq!(nested[1].0, "y");
    assert_eq!(
        json_to_value(&serde_json::json!({"second": 2, "first": 1}))
            .as_object()
            .expect("object")
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<Vec<_>>(),
        vec!["second", "first"]
    );

    let yaml_value = parse_yaml_value("second: 2\nfirst: 1\nnested:\n  beta: b\n  alpha: a\n")
        .expect("YAML parses");
    let entries = yaml_value.as_object().expect("object");
    assert_eq!(
        entries
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<Vec<_>>(),
        vec!["second", "first", "nested"]
    );
    let nested = entries[2].1.as_object().expect("nested object");
    assert_eq!(
        nested
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<Vec<_>>(),
        vec!["beta", "alpha"]
    );
    let back = value_to_json(&yaml_value);
    assert_eq!(
        back.as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec!["second", "first", "nested"]
    );
}

#[test]
fn canonical_json_number_formatting_matches_javascript() {
    use patrol_kernel::Value as KernelValue;
    let canonical = |number: patrol_kernel::Number| {
        patrol_contracts::canonical_json(&KernelValue::Number(number))
    };
    assert_eq!(canonical(patrol_kernel::Number::Integer(70)), "70");
    assert_eq!(canonical(patrol_kernel::Number::Float(-0.0)), "0");
    assert_eq!(canonical(patrol_kernel::Number::Float(70.5)), "70.5");
    assert_eq!(canonical(patrol_kernel::Number::Float(0.75)), "0.75");
    assert_eq!(canonical(patrol_kernel::Number::Float(1e-7)), "1e-7");
    assert_eq!(canonical(patrol_kernel::Number::Float(1e-6)), "0.000001");
    assert_eq!(
        canonical(patrol_kernel::Number::Float(1e20)),
        "100000000000000000000"
    );
    assert_eq!(canonical(patrol_kernel::Number::Float(1e21)), "1e+21");
}

#[test]
fn yaml_duplicate_keys_are_rejected_not_last_wins() {
    let top_level = parse_yaml_value("schema: patrol.rubric.v1\nschema: patrol.rubric.v1\n")
        .expect_err("duplicate top-level key must fail");
    assert!(
        top_level.message().contains("duplicate YAML key: schema"),
        "{top_level}"
    );
    let nested = parse_yaml_value("root:\n  key: 1\n  key: 2\n")
        .expect_err("duplicate nested key must fail");
    assert!(
        nested.message().contains("duplicate YAML key: key"),
        "{nested}"
    );
    let duplicate_in_flow =
        parse_yaml_value("categories: [{ id: clarity, weight: 1, weight: 2 }]\n")
            .expect_err("duplicate flow key must fail");
    assert!(
        duplicate_in_flow
            .message()
            .contains("duplicate YAML key: weight"),
        "{duplicate_in_flow}"
    );
    assert!(matches!(
        parse_yaml_value("- a\n- b\n"),
        Ok(patrol_kernel::Value::Array(_))
    ));
    assert!(matches!(
        parse_yaml_value("---\na: 1\n---\nb: 2\n"),
        Err(YamlError { .. })
    ));
}

#[test]
fn yaml_rubric_fixtures_convert_and_invalid_is_refused() {
    let fixtures = fixtures_dir();
    let mut names: Vec<String> = fs::read_dir(&fixtures)
        .expect("fixtures dir")
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            (path.extension().and_then(|ext| ext.to_str()) == Some("yaml"))
                .then(|| {
                    path.file_name()
                        .map(|name| name.to_string_lossy().to_string())
                })
                .flatten()
        })
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "r1.5-blocked.rubric.yaml",
            "r1.5-invalid.rubric.yaml",
            "r1.5-spec.rubric.yaml",
            "r2.0a1-build.rubric.yaml",
            "r2.0a1-plan.rubric.yaml",
            "r2.0a1-spec.rubric.yaml",
            "r2.2-spec.rubric.yaml",
        ]
    );
    let mut valid_digests = Vec::new();
    for name in &names {
        let text = fs::read_to_string(fixtures.join(name)).expect("fixture read");
        let value = parse_yaml_value(&text).unwrap_or_else(|error| panic!("{name}: {error}"));
        if name == "r1.5-invalid.rubric.yaml" {
            let error = parse_rubric(&value)
                .expect_err("r1.5-invalid.rubric.yaml must be refused by kernel parser");
            assert_eq!(
                error.message(),
                "rubric.categories: at least two categories"
            );
            let errors = validate_rubric(&value_to_json(&value));
            assert!(
                errors
                    .iter()
                    .any(|error| error == "categories: must have at least 2 items"),
                "{name}: contract errors: {errors:?}"
            );
            continue;
        }
        let rubric = parse_rubric(&value)
            .unwrap_or_else(|error| panic!("{name} must be a valid rubric: {error}"));
        valid_digests.push((name.clone(), rubric_sha256(&rubric)));
        let canonical = canonical_rubric_json(&rubric);
        assert!(canonical.contains("patrol.rubric.v1"));
    }
    assert_eq!(valid_digests.len(), 6);
    let find_digest = |name: &str| {
        valid_digests
            .iter()
            .find(|(fixture, _)| fixture == name)
            .map(|(_, digest)| digest.clone())
            .expect("named fixture")
    };
    assert_eq!(
        find_digest("r1.5-spec.rubric.yaml"),
        find_digest("r2.2-spec.rubric.yaml"),
        "r1.5-spec and r2.2-spec are byte-identical fixtures"
    );

    let vectors = load_rubric_vectors();
    for (name, vector_id) in [
        ("r2.0a1-spec.rubric.yaml", "canonical/r2.0a1-spec-yaml"),
        ("r2.0a1-plan.rubric.yaml", "canonical/r2.0a1-plan-yaml"),
    ] {
        let vector = vectors
            .iter()
            .find(|vector| vector.get("id").and_then(serde_json::Value::as_str) == Some(vector_id))
            .expect("canonical YAML vector");
        let expected_digest = vector["expected"]["digest"]
            .as_str()
            .expect("expected digest");
        assert_eq!(
            find_digest(name),
            expected_digest,
            "{name}: canonical digest must match golden vector"
        );
    }

    let error = patrol_contracts::rubric_from_yaml("schema: [unterminated\n")
        .expect_err("malformed YAML must fail");
    assert!(matches!(error, RubricFromYamlError::Yaml(_)));
    let error =
        patrol_contracts::rubric_from_yaml("schema: patrol.rubric.v1\nschema: patrol.rubric.v1\n")
            .expect_err("duplicate key YAML must fail before rubric parse");
    assert!(matches!(error, RubricFromYamlError::Yaml(_)));
}
