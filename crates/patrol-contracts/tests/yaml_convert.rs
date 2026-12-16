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
fn shared_js_helpers_are_reused_without_duplicates() {
    use patrol_kernel::{js_number_string, js_trim, js_utf16_cmp, Number, Value as KernelValue};
    let number = KernelValue::Number(Number::Float(1e-7));
    assert_eq!(
        patrol_contracts::canonical_json(&number),
        js_number_string(Number::Float(1e-7))
    );
    assert_eq!(js_number_string(Number::Float(1e6)), "1000000");
    assert_eq!(js_number_string(Number::Float(1e21)), "1e+21");
    assert_eq!(js_trim("\u{FEFF} x \u{0085}"), "x \u{0085}");
    assert_eq!(js_trim("\u{0085}x"), "\u{0085}x");
    assert!(js_utf16_cmp("😀", "～") == std::cmp::Ordering::Less);

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for relative in ["src/canonical.rs", "src/wire.rs"] {
        let text = fs::read_to_string(root.join(relative)).expect("contracts source");
        for duplicate in [
            "fn js_trim(",
            "fn js_utf16_cmp(",
            "fn js_number_text(",
            "fn number_text(",
            "fn is_js_regex_whitespace(",
        ] {
            assert!(
                !text.contains(duplicate),
                "{relative} must reuse kernel JS helpers, found duplicate {duplicate}"
            );
        }
    }
}

#[test]
fn yaml_deep_nesting_is_rejected_without_abort() {
    for depth in [1000usize, 30_000usize] {
        let deep = format!("{}1\n", "- ".repeat(depth));
        let error = parse_yaml_value(&deep).expect_err("deep YAML must fail closed");
        assert!(
            error.message().contains("nesting depth") || error.message().contains("invalid YAML"),
            "depth {depth}: {error}"
        );
        let error = patrol_contracts::rubric_from_yaml(&deep)
            .expect_err("deep YAML rubric must fail closed");
        assert!(matches!(error, RubricFromYamlError::Yaml(_)));
    }
    for flow in ["[[[", "{a: {a: 1", &"[".repeat(200)] {
        assert!(
            parse_yaml_value(flow).is_err(),
            "flow input must fail closed: {flow:.20}"
        );
    }
    let deep_flow = format!("{}1{}", "[".repeat(300), "]".repeat(300));
    let error = parse_yaml_value(&deep_flow).expect_err("deep flow sequence must fail");
    assert!(
        error.message().contains("nesting depth")
            || error.message().contains("recursion limit")
            || error.message().contains("invalid YAML"),
        "{error}"
    );
}

#[test]
fn yaml_alias_and_tag_are_rejected() {
    let alias = parse_yaml_value("defaults: &d\n  a: 1\ncopy: *d\n")
        .expect_err("YAML alias must be rejected");
    assert!(alias.message().contains("aliases"), "{alias}");
    let tag = parse_yaml_value("schema: !!str patrol.rubric.v1\n")
        .expect_err("YAML tag must be rejected");
    assert!(tag.message().contains("tags"), "{tag}");
    let custom_tag =
        parse_yaml_value("value: !custom x\n").expect_err("custom YAML tag must be rejected");
    assert!(
        custom_tag.message().contains("tags") || custom_tag.message().contains("invalid YAML"),
        "{custom_tag}"
    );
}

#[test]
fn yaml_ambiguous_numeric_scalars_fail_closed() {
    for scalar in [
        "0x1F",
        "0o17",
        "0b101",
        "010",
        "00",
        "-010",
        ".inf",
        "-.inf",
        ".nan",
        "9223372036854775808",
    ] {
        let input = format!("value: {scalar}\n");
        let error =
            parse_yaml_value(&input).expect_err(&format!("{scalar} must be refused as ambiguous"));
        assert!(
            error.message().contains("ambiguous YAML numeric scalar"),
            "{scalar}: {error}"
        );
    }
}

#[test]
fn json_and_yaml_long_fractions_have_reference_digest() {
    let cases = [
        (
            "97.80808356590569",
            "e058535af4be895e7e4513c83fb5e17a7fc6a57e28ea3c6c4714f938432dff4b",
        ),
        (
            "2.867",
            "e6e16e94495b6f793e810ac50dc8e9a70c7565f7076437ea664eec29088430ae",
        ),
        (
            "29.999",
            "b22ede287d5081cefbe2d9119b4b1191f83894ff1de0c98f4518137773173b48",
        ),
        (
            "70.12345678901234",
            "9c66d1436bc2b761f732e29878d2b5a1a882242028ffd82185c82bb5f98f0d50",
        ),
        (
            "1.23456789123e-7",
            "36d2f463e63e4fce928b773248f8f2e14bfc20e80ab6f3c40eb61a2113d739ce",
        ),
    ];
    for (literal, expected_digest) in cases {
        let json_text = format!(
            r#"{{"schema":"patrol.rubric.v1","stage":"Spec","threshold":{literal},"tie_margin":4,"max_bytes":4096,"required_sections":["Goal"],"gates":["required_sections"],"categories":[{{"id":"clarity","weight":3,"floor":2,"question":"Is every requirement checkable by a test?"}},{{"id":"scope","weight":1,"floor":1,"question":"Is the scope the smallest that solves the issue?"}}]}}"#
        );
        let yaml_text = format!(
            "schema: patrol.rubric.v1\nstage: Spec\nthreshold: {literal}\ntie_margin: 4\nmax_bytes: 4096\nrequired_sections: [Goal]\ngates: [required_sections]\ncategories:\n  - {{ id: clarity, weight: 3, floor: 2, question: \"Is every requirement checkable by a test?\" }}\n  - {{ id: scope, weight: 1, floor: 1, question: \"Is the scope the smallest that solves the issue?\" }}\n"
        );
        let from_json = patrol_contracts::rubric_from_json(
            &serde_json::from_str(&json_text).expect("JSON parses"),
        )
        .unwrap_or_else(|error| panic!("{literal} JSON: {error}"));
        let from_yaml = patrol_contracts::rubric_from_yaml(&yaml_text)
            .unwrap_or_else(|error| panic!("{literal} YAML: {error}"));
        assert_eq!(
            canonical_rubric_json(&from_json),
            canonical_rubric_json(&from_yaml),
            "{literal}: JSON and YAML canonical JSON must match"
        );
        assert_eq!(
            rubric_sha256(&from_json),
            expected_digest,
            "{literal}: JSON digest must match reference"
        );
        assert_eq!(
            rubric_sha256(&from_yaml),
            expected_digest,
            "{literal}: YAML digest must match reference"
        );
    }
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
