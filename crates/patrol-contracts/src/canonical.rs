//! Canonical JSON serialization and SHA-256 digest for normalized rubrics and score wire docs.
//!
//! Number formatting reuses the kernel JS formatter (`js_number_string`). In extremely rare exact
//! decimal ties at or above 1e14 (e.g. `1879031663156945.2` in JS vs `.3` in Rust; 8 of 59,988
//! sampled numbers, none in the rubric 0..=100 / tie-margin 0..=20 range) the last digit can
//! differ from a JS engine; rubrics are unaffected. String trimming and UTF-16 ordering also reuse
//! the kernel helpers (`js_trim`, `js_utf16_cmp`).

use patrol_kernel::{
    js_number_string, js_trim, js_utf16_cmp, Number, Rubric, ScoreResult, ScoreStatus, Value,
};
use sha2::{Digest, Sha256};

use crate::convert::json_to_value;

/// SHA-256 hex digest of bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Serialize a kernel value as compact JSON with deterministic key order (JS `JSON.stringify`).
pub fn canonical_json(value: &Value) -> String {
    let mut output = String::new();
    write_value(&mut output, value);
    output
}

fn write_value(output: &mut String, value: &Value) {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(true) => output.push_str("true"),
        Value::Bool(false) => output.push_str("false"),
        Value::Number(number) => output.push_str(&js_number_string(*number)),
        Value::String(text) => write_string(output, text),
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_value(output, item);
            }
            output.push(']');
        }
        Value::Object(entries) => {
            output.push('{');
            for (index, (key, item)) in entries.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_string(output, key);
                output.push(':');
                write_value(output, item);
            }
            output.push('}');
        }
    }
}

fn write_string(output: &mut String, text: &str) {
    output.push('"');
    for ch in text.chars() {
        match ch {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0008}' => output.push_str("\\b"),
            '\u{000C}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            ch if (ch as u32) < 0x20 => {
                output.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => output.push(ch),
        }
    }
    output.push('"');
}

/// Build the canonical normalized rubric object in the reference key order.
pub fn canonical_rubric_value(rubric: &Rubric) -> Value {
    let mut categories = rubric.categories.clone();
    categories.sort_by(|left, right| js_utf16_cmp(&left.id, &right.id));
    let category_values = categories
        .into_iter()
        .map(|category| {
            Value::Object(vec![
                ("id".to_string(), Value::String(category.id)),
                (
                    "weight".to_string(),
                    Value::Number(Number::Integer(category.weight)),
                ),
                (
                    "floor".to_string(),
                    Value::Number(Number::Integer(category.floor)),
                ),
                (
                    "question".to_string(),
                    Value::String(js_trim(&category.question).to_string()),
                ),
            ])
        })
        .collect();
    let mut gates = rubric.gates.clone();
    gates.sort_by(|left, right| js_utf16_cmp(left, right));
    let mut sections: Vec<String> = rubric
        .required_sections
        .iter()
        .map(|section| js_trim(section).to_lowercase())
        .collect();
    sections.sort_by(|left, right| js_utf16_cmp(left, right));
    let max_bytes = match rubric.max_bytes {
        Some(max_bytes) => Value::Number(Number::Integer(max_bytes)),
        None => Value::Null,
    };
    Value::Object(vec![
        ("schema".to_string(), Value::String(rubric.schema.clone())),
        (
            "stage".to_string(),
            Value::String(rubric.stage.as_str().to_string()),
        ),
        ("categories".to_string(), Value::Array(category_values)),
        (
            "gates".to_string(),
            Value::Array(gates.into_iter().map(Value::String).collect()),
        ),
        ("threshold".to_string(), Value::Number(rubric.threshold)),
        ("tie_margin".to_string(), Value::Number(rubric.tie_margin)),
        (
            "required_sections".to_string(),
            Value::Array(sections.into_iter().map(Value::String).collect()),
        ),
        ("max_bytes".to_string(), max_bytes),
    ])
}

/// Canonical JSON string of the normalized rubric.
pub fn canonical_rubric_json(rubric: &Rubric) -> String {
    canonical_json(&canonical_rubric_value(rubric))
}

/// SHA-256 digest of the canonical normalized rubric JSON.
pub fn rubric_sha256(rubric: &Rubric) -> String {
    sha256_hex(canonical_rubric_json(rubric).as_bytes())
}

/// Canonical wire document of a parsed score (normalized, without the internal `adjusted` field).
pub fn score_wire_value(score: &ScoreResult) -> Value {
    let mut entries: Vec<(String, Value)> = vec![
        (
            "schema_version".to_string(),
            Value::Number(Number::Integer(1)),
        ),
        (
            "execution_id".to_string(),
            Value::String(score.execution_id.clone()),
        ),
        (
            "stage".to_string(),
            Value::String(score.stage.as_str().to_string()),
        ),
        ("summary".to_string(), Value::String(score.summary.clone())),
        (
            "observed_head_sha".to_string(),
            Value::String(score.observed_head_sha.clone()),
        ),
        (
            "inputs".to_string(),
            Value::Array(
                score
                    .inputs
                    .iter()
                    .map(|input| {
                        Value::Object(vec![
                            ("kind".to_string(), Value::String(input.kind.clone())),
                            ("id".to_string(), Value::String(input.id.clone())),
                            ("sha256".to_string(), Value::String(input.sha256.clone())),
                        ])
                    })
                    .collect(),
            ),
        ),
    ];
    if let Some(outputs) = &score.outputs {
        entries.push((
            "outputs".to_string(),
            Value::Array(
                outputs
                    .iter()
                    .map(|output| {
                        Value::Object(vec![
                            ("kind".to_string(), Value::String(output.kind.clone())),
                            (
                                "filename".to_string(),
                                Value::String(output.filename.clone()),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    if let Some(skills) = &score.skills_used {
        entries.push((
            "skills_used".to_string(),
            Value::Array(skills.iter().cloned().map(Value::String).collect()),
        ));
    }
    entries.push((
        "candidate".to_string(),
        Value::String(score.candidate.clone()),
    ));
    entries.push((
        "rubric_sha256".to_string(),
        Value::String(score.rubric_sha256.clone()),
    ));
    if score.status == ScoreStatus::Blocked {
        entries.push((
            "prerequisite".to_string(),
            Value::String(score.prerequisite.clone().unwrap_or_default()),
        ));
        entries.push(("status".to_string(), Value::String("blocked".to_string())));
    } else {
        entries.push(("prerequisite".to_string(), Value::Null));
        entries.push(("status".to_string(), Value::String("scored".to_string())));
        entries.push((
            "categories".to_string(),
            Value::Object(
                score
                    .categories
                    .iter()
                    .map(|(id, category)| {
                        (
                            id.clone(),
                            Value::Object(vec![
                                (
                                    "score".to_string(),
                                    Value::Number(Number::Integer(category.score)),
                                ),
                                (
                                    "evidence".to_string(),
                                    Value::String(category.evidence.clone()),
                                ),
                            ]),
                        )
                    })
                    .collect(),
            ),
        ));
        entries.push((
            "findings".to_string(),
            Value::Array(
                score
                    .findings
                    .iter()
                    .map(|finding| {
                        Value::Object(vec![
                            (
                                "category".to_string(),
                                Value::String(finding.category.clone()),
                            ),
                            (
                                "severity".to_string(),
                                Value::String(finding.severity.as_str().to_string()),
                            ),
                            (
                                "summary".to_string(),
                                Value::String(finding.summary.clone()),
                            ),
                            (
                                "location".to_string(),
                                match &finding.location {
                                    Some(location) => Value::String(location.clone()),
                                    None => Value::Null,
                                },
                            ),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    Value::Object(entries)
}

/// Convert a serde_json document to a kernel value and parse it as a rubric.
pub fn rubric_from_json(value: &serde_json::Value) -> Result<Rubric, patrol_kernel::RubricError> {
    patrol_kernel::parse_rubric(&json_to_value(value))
}

/// Parse YAML text into a kernel value and parse it as a rubric.
pub fn rubric_from_yaml(text: &str) -> Result<Rubric, crate::RubricFromYamlError> {
    let value = crate::parse_yaml_value(text)?;
    patrol_kernel::parse_rubric(&value).map_err(crate::RubricFromYamlError::from)
}
