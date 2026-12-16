//! Per-rule tests for the wire JSON Schema validator and schema keyword coverage.

use std::collections::BTreeSet;

use patrol_contracts::{validate_with_schema, SchemaName};
use serde_json::{json, Value};

const SUPPORTED_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "type",
    "additionalProperties",
    "required",
    "properties",
    "const",
    "enum",
    "minLength",
    "maxLength",
    "pattern",
    "minimum",
    "maximum",
    "anyOf",
    "oneOf",
    "allOf",
    "$ref",
    "$defs",
    "items",
    "minItems",
    "maxItems",
    "propertyNames",
];

const SUPPORTED_PATTERNS: &[&str] = &[
    "^[0-9a-f]{64}$",
    "^[0-9a-f]{40}$",
    "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
    "^[a-z][a-z0-9_]{1,30}$",
    "^[A-Za-z0-9_-]{1,64}$",
    "\\S",
];

fn errors(schema: &Value, value: &Value) -> Vec<String> {
    validate_with_schema(schema, value)
}

#[test]
fn min_length_is_enforced() {
    let schema = json!({"type": "string", "minLength": 2});
    assert!(!errors(&schema, &json!("a")).is_empty());
    assert!(errors(&schema, &json!("ab")).is_empty());
}

#[test]
fn max_length_is_enforced() {
    let schema = json!({"type": "string", "maxLength": 2});
    assert!(!errors(&schema, &json!("abc")).is_empty());
    assert!(errors(&schema, &json!("ab")).is_empty());
}

#[test]
fn string_length_counts_utf16_code_units() {
    let max_one = json!({"type": "string", "maxLength": 1});
    assert!(
        !errors(&max_one, &json!("😀")).is_empty(),
        "emoji is two UTF-16 code units"
    );
    assert!(errors(&max_one, &json!("é")).is_empty());
    let min_two = json!({"type": "string", "minLength": 2});
    assert!(errors(&min_two, &json!("😀")).is_empty());
    assert!(!errors(&min_two, &json!("a")).is_empty());
}

#[test]
fn minimum_is_enforced() {
    let schema = json!({"type": "number", "minimum": 2});
    assert!(!errors(&schema, &json!(1)).is_empty());
    assert!(errors(&schema, &json!(2)).is_empty());
    assert!(errors(&schema, &json!(2.5)).is_empty());
}

#[test]
fn max_items_is_enforced() {
    let schema = json!({"type": "array", "maxItems": 1, "items": {"type": "integer"}});
    assert!(!errors(&schema, &json!([1, 2])).is_empty());
    assert!(errors(&schema, &json!([1])).is_empty());
}

#[test]
fn property_names_are_enforced() {
    let schema = json!({
        "type": "object",
        "propertyNames": {"type": "string", "pattern": "^[a-z][a-z0-9_]{1,30}$"}
    });
    assert!(!errors(&schema, &json!({"BAD": 1})).is_empty());
    assert!(errors(&schema, &json!({"good": 1})).is_empty());
}

#[test]
fn integer_rejects_fractions_and_accepts_integral_numbers() {
    let schema = json!({"type": "integer"});
    assert!(!errors(&schema, &json!(1.5)).is_empty());
    let integral: Value = serde_json::from_str("1.0").expect("JSON number");
    assert!(errors(&schema, &integral).is_empty());
    assert!(errors(&schema, &json!(1)).is_empty());
}

#[test]
fn one_of_rejects_more_than_one_matching_branch() {
    let schema = json!({"oneOf": [{"type": "number"}, {"type": "integer"}]});
    let failures = errors(&schema, &json!(1));
    assert!(
        failures
            .iter()
            .any(|error| error.contains("(matched 2 branches)")),
        "{failures:?}"
    );
    assert!(errors(&schema, &json!(1.5)).is_empty());
    assert!(!errors(&schema, &json!("x")).is_empty());
}

#[test]
fn hex40_pattern_is_enforced() {
    let schema = json!({"type": "string", "pattern": "^[0-9a-f]{40}$"});
    assert!(errors(&schema, &json!("a".repeat(40))).is_empty());
    assert!(!errors(&schema, &json!("a".repeat(39))).is_empty());
    assert!(!errors(&schema, &json!("A".repeat(40))).is_empty());
}

#[test]
fn unknown_pattern_fails_closed() {
    let schema = json!({"type": "string", "pattern": "^[0-9]+$"});
    assert!(!errors(&schema, &json!("123")).is_empty());
}

#[test]
fn unresolved_ref_fails_closed() {
    let schema = json!({"$ref": "#/$defs/missing"});
    let failures = errors(&schema, &json!({"x": 1}));
    assert!(
        failures
            .iter()
            .any(|error| error.contains("unresolved schema reference #/$defs/missing")),
        "{failures:?}"
    );
}

#[test]
fn non_empty_pattern_uses_javascript_whitespace() {
    let schema = json!({"type": "string", "pattern": "\\S"});
    assert!(
        !errors(&schema, &json!("\u{FEFF}")).is_empty(),
        "U+FEFF is JS whitespace"
    );
    assert!(
        errors(&schema, &json!("\u{0085}")).is_empty(),
        "U+0085 is not JS \\s"
    );
    assert!(!errors(&schema, &json!("   ")).is_empty());
    assert!(errors(&schema, &json!("é")).is_empty());
}

fn collect_keywords(schema: &Value, keywords: &mut BTreeSet<String>) {
    let Some(object) = schema.as_object() else {
        return;
    };
    for (key, value) in object {
        keywords.insert(key.clone());
        match key.as_str() {
            "properties" | "$defs" => {
                if let Some(map) = value.as_object() {
                    for child in map.values() {
                        collect_keywords(child, keywords);
                    }
                }
            }
            "items" | "additionalProperties" | "propertyNames" | "not" => {
                collect_keywords(value, keywords)
            }
            "oneOf" | "anyOf" | "allOf" => {
                if let Some(items) = value.as_array() {
                    for child in items {
                        collect_keywords(child, keywords);
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_patterns(schema: &Value, patterns: &mut BTreeSet<String>) {
    match schema {
        Value::Object(object) => {
            if let Some(pattern) = object.get("pattern").and_then(Value::as_str) {
                patterns.insert(pattern.to_string());
            }
            for value in object.values() {
                collect_patterns(value, patterns);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_patterns(item, patterns);
            }
        }
        _ => {}
    }
}

#[test]
fn committed_schemas_only_use_supported_keywords_and_patterns() {
    let mut keywords = BTreeSet::new();
    let mut patterns = BTreeSet::new();
    for name in [
        SchemaName::TaskEnvelope,
        SchemaName::ProducerResult,
        SchemaName::Rubric,
        SchemaName::ScoreResult,
    ] {
        let schema: Value = serde_json::from_str(name.schema_text()).expect("schema JSON");
        collect_keywords(&schema, &mut keywords);
        collect_patterns(&schema, &mut patterns);
    }
    for keyword in &keywords {
        assert!(
            SUPPORTED_KEYWORDS.contains(&keyword.as_str()),
            "schema keyword not listed as supported: {keyword}"
        );
    }
    for required in [
        "$schema",
        "type",
        "additionalProperties",
        "required",
        "properties",
        "const",
        "enum",
        "minLength",
        "pattern",
        "minimum",
        "maximum",
        "anyOf",
        "oneOf",
        "$defs",
        "$ref",
        "items",
        "minItems",
        "propertyNames",
    ] {
        assert!(
            keywords.contains(required),
            "expected schema keyword missing from committed schemas: {required}"
        );
    }
    for pattern in &patterns {
        assert!(
            SUPPORTED_PATTERNS.contains(&pattern.as_str()),
            "schema pattern is not supported by the fail-closed matcher: {pattern}"
        );
    }
    assert_eq!(
        patterns.len(),
        SUPPORTED_PATTERNS.len(),
        "all supported patterns must be exercised by committed schemas"
    );
}
