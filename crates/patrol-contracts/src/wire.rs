//! Wire/schema validation for the four versioned core contract documents.
//!
//! The validator implements the JSON Schema 2020-12 subset used by the committed schemas and the
//! archive-compatible wire semantics that do not require rubric context. Rubric parsing/scoring
//! semantics arrive later; the two fixtures that depend on them stay explicitly deferred in tests.

use std::cmp::Ordering;

use serde_json::Value;

/// JSON Schema draft used by the committed contract schemas.
pub const SCHEMA_DRAFT: &str = "https://json-schema.org/draft/2020-12/schema";

/// Versioned contract schema documents shipped as data with the crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemaName {
    TaskEnvelope,
    ProducerResult,
    Rubric,
    ScoreResult,
}

impl SchemaName {
    /// File name of the schema under `conformance/contracts/schemas/`.
    pub fn file_name(self) -> &'static str {
        match self {
            SchemaName::TaskEnvelope => "task.schema.json",
            SchemaName::ProducerResult => "producer-result.schema.json",
            SchemaName::Rubric => "rubric.schema.json",
            SchemaName::ScoreResult => "score-result.schema.json",
        }
    }

    /// Schema document as committed JSON data.
    pub fn schema_text(self) -> &'static str {
        match self {
            SchemaName::TaskEnvelope => {
                include_str!("../../../conformance/contracts/schemas/task.schema.json")
            }
            SchemaName::ProducerResult => {
                include_str!("../../../conformance/contracts/schemas/producer-result.schema.json")
            }
            SchemaName::Rubric => {
                include_str!("../../../conformance/contracts/schemas/rubric.schema.json")
            }
            SchemaName::ScoreResult => {
                include_str!("../../../conformance/contracts/schemas/score-result.schema.json")
            }
        }
    }
}

fn schema_value(name: SchemaName) -> Value {
    serde_json::from_str(name.schema_text()).expect("embedded contract schema must be valid JSON")
}

/// Validate one JSON document against the supported JSON Schema subset.
pub fn validate_with_schema(schema: &Value, value: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    validate_node(schema, value, "", schema, &mut errors);
    errors
}

/// Validate a `TaskEnvelope` wire document.
pub fn validate_task_envelope(value: &Value) -> Vec<String> {
    validate_with_schema(&schema_value(SchemaName::TaskEnvelope), value)
}

/// Validate a `ProducerResult` wire document, including its non-rubric semantic rules.
pub fn validate_producer_result(value: &Value) -> Vec<String> {
    let mut errors = validate_with_schema(&schema_value(SchemaName::ProducerResult), value);
    if !errors.is_empty() {
        return errors;
    }
    producer_semantics(value, &mut errors);
    errors
}

/// Validate a `Rubric` wire document against its schema and contract semantic uniqueness rules.
pub fn validate_rubric(value: &Value) -> Vec<String> {
    let mut errors = validate_with_schema(&schema_value(SchemaName::Rubric), value);
    if !errors.is_empty() {
        return errors;
    }
    let Some(object) = value.as_object() else {
        return errors;
    };
    if let Some(categories) = object.get("categories").and_then(Value::as_array) {
        let mut ids: Vec<&str> = Vec::new();
        for category in categories {
            if let Some(id) = category.get("id").and_then(Value::as_str) {
                if ids.contains(&id) {
                    errors.push("categories: category ids must be unique".to_string());
                    break;
                }
                ids.push(id);
            }
        }
    }
    for field in ["required_sections", "gates"] {
        if let Some(items) = object.get(field).and_then(Value::as_array) {
            let mut seen: Vec<&str> = Vec::new();
            let mut duplicate = false;
            for item in items {
                if let Some(text) = item.as_str() {
                    if seen.contains(&text) {
                        duplicate = true;
                        break;
                    }
                    seen.push(text);
                }
            }
            if duplicate {
                errors.push(format!("{field}: items must be unique"));
            }
        }
    }
    errors
}

/// Validate a `ScoreResult` wire document against its closed `scored`/`blocked` schema union and
/// contract semantic rules (blocked prerequisite, finding category membership, blocking location).
pub fn validate_score_result(value: &Value) -> Vec<String> {
    let mut errors = validate_with_schema(&schema_value(SchemaName::ScoreResult), value);
    if !errors.is_empty() {
        return errors;
    }
    let Some(object) = value.as_object() else {
        return errors;
    };
    let status = object.get("status").and_then(Value::as_str).unwrap_or("");
    if status == "blocked" {
        let prerequisite = object
            .get("prerequisite")
            .and_then(Value::as_str)
            .unwrap_or("");
        if js_trim(prerequisite).is_empty() {
            errors.push("prerequisite: blocked needs a concrete prerequisite".to_string());
        }
        return errors;
    }
    let categories = object.get("categories").and_then(Value::as_object);
    if let Some(findings) = object.get("findings").and_then(Value::as_array) {
        for (index, finding) in findings.iter().enumerate() {
            let category = finding
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or("");
            let known = categories
                .map(|entries| entries.contains_key(category))
                .unwrap_or(false);
            if !known {
                let quoted =
                    serde_json::to_string(category).unwrap_or_else(|_| format!("\"{}\"", category));
                errors.push(format!(
                    "findings[{index}].category: unknown category {quoted}"
                ));
            }
            if finding.get("severity").and_then(Value::as_str) == Some("blocking") {
                let has_location = match finding.get("location") {
                    Some(Value::String(location)) => !location.is_empty(),
                    _ => false,
                };
                if !has_location {
                    errors.push(format!(
                        "findings[{index}].location: a blocking finding needs a location"
                    ));
                }
            }
        }
    }
    errors
}

fn js_trim(text: &str) -> &str {
    text.trim_matches(is_js_regex_whitespace)
}

fn producer_semantics(value: &Value, errors: &mut Vec<String>) {
    let Some(object) = value.as_object() else {
        return;
    };
    let status = object.get("status").and_then(Value::as_str).unwrap_or("");
    if status == "blocked" {
        let has_prerequisite = matches!(
            object.get("prerequisite"),
            Some(Value::String(prerequisite)) if !prerequisite.is_empty()
        );
        if !has_prerequisite {
            errors.push("prerequisite: blocked needs a concrete prerequisite".to_string());
        }
        return;
    }
    let stage = object.get("stage").and_then(Value::as_str).unwrap_or("");
    let expected: &[(&str, &str)] = match stage {
        "spec" => &[("spec", "spec.md")],
        "plan" => &[("plan", "plan.md")],
        "build" => &[
            ("patch", "changes.patch.txt"),
            ("build-report", "build-report.md"),
        ],
        _ => &[],
    };
    let expected_json = match stage {
        "spec" => "{\"spec\":\"spec.md\"}",
        "plan" => "{\"plan\":\"plan.md\"}",
        "build" => "{\"patch\":\"changes.patch.txt\",\"build-report\":\"build-report.md\"}",
        _ => "{}",
    };
    let mut got: Vec<String> = object
        .get("outputs")
        .and_then(Value::as_array)
        .map(|outputs| {
            outputs
                .iter()
                .filter_map(|output| {
                    let entry = output.as_object()?;
                    let kind = entry.get("kind")?.as_str()?;
                    let filename = entry.get("filename")?.as_str()?;
                    Some(format!("{kind}\0{filename}"))
                })
                .collect()
        })
        .unwrap_or_default();
    got.sort_by(|left, right| js_utf16_cmp(left, right));
    let mut want: Vec<String> = expected
        .iter()
        .map(|(kind, filename)| format!("{kind}\0{filename}"))
        .collect();
    want.sort_by(|left, right| js_utf16_cmp(left, right));
    if got != want {
        errors.push(format!("outputs: must be exactly {expected_json}"));
    }
    if stage == "plan" {
        let scope_length = object
            .get("scope")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        if scope_length == 0 {
            errors.push("scope: plan requires a non-empty scope".to_string());
        }
    }
}

fn validate_node(
    schema: &Value,
    value: &Value,
    path: &str,
    root: &Value,
    errors: &mut Vec<String>,
) {
    let Some(schema_object) = schema.as_object() else {
        errors.push(format!("{}: invalid schema node", location(path)));
        return;
    };
    if let Some(reference) = schema_object.get("$ref").and_then(Value::as_str) {
        match resolve_ref(root, reference) {
            Some(target) => validate_node(target, value, path, root, errors),
            None => errors.push(format!(
                "{}: unresolved schema reference {}",
                location(path),
                reference
            )),
        }
        return;
    }
    if let Some(one_of) = schema_object.get("oneOf").and_then(Value::as_array) {
        let mut matches = 0usize;
        let mut branch_errors = Vec::new();
        for branch in one_of.iter().filter(|branch| branch.is_object()) {
            let mut local = Vec::new();
            validate_node(branch, value, path, root, &mut local);
            if local.is_empty() {
                matches += 1;
            } else {
                branch_errors.extend(local);
            }
        }
        if matches != 1 {
            let detail = if matches > 1 {
                format!(" (matched {matches} branches)")
            } else {
                String::new()
            };
            errors.push(format!(
                "{}: must match exactly one allowed shape{}",
                location(path),
                detail
            ));
            if matches == 0 {
                let mut seen = Vec::new();
                for branch_error in branch_errors {
                    if !seen.contains(&branch_error) {
                        seen.push(branch_error.clone());
                        errors.push(branch_error);
                    }
                }
            }
        }
        return;
    }
    if let Some(any_of) = schema_object.get("anyOf").and_then(Value::as_array) {
        let matched = any_of
            .iter()
            .filter(|branch| branch.is_object())
            .any(|branch| {
                let mut local = Vec::new();
                validate_node(branch, value, path, root, &mut local);
                local.is_empty()
            });
        if !matched {
            errors.push(format!(
                "{}: does not match any allowed shape",
                location(path)
            ));
        }
        return;
    }
    if let Some(all_of) = schema_object.get("allOf").and_then(Value::as_array) {
        for branch in all_of.iter().filter(|branch| branch.is_object()) {
            validate_node(branch, value, path, root, errors);
        }
    }
    if let Some(constant) = schema_object.get("const") {
        if !same_value(value, constant) {
            errors.push(format!(
                "{}: must be {}",
                location(path),
                describe(constant)
            ));
            return;
        }
    }
    if let Some(variants) = schema_object.get("enum").and_then(Value::as_array) {
        if !variants.iter().any(|variant| same_value(value, variant)) {
            let expected = variants.iter().map(describe).collect::<Vec<_>>().join(", ");
            errors.push(format!("{}: must be one of {}", location(path), expected));
            return;
        }
    }
    if let Some(schema_type) = schema_object.get("type") {
        let types: Vec<&str> = match schema_type {
            Value::String(name) => vec![name.as_str()],
            Value::Array(names) => names.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !types.iter().any(|name| matches_type(name, value)) {
            errors.push(format!(
                "{}: must be {}",
                location(path),
                types.join(" or ")
            ));
            return;
        }
    }
    if let Some(text) = value.as_str() {
        validate_string(schema_object, text, path, errors);
    }
    if value.is_number() {
        validate_number(schema_object, value, path, errors);
    }
    if let Some(items) = value.as_array() {
        validate_array(schema_object, items, path, root, errors);
    }
    if let Some(object) = value.as_object() {
        validate_object(schema_object, object, path, root, errors);
    }
}

fn validate_string(
    schema: &serde_json::Map<String, Value>,
    value: &str,
    path: &str,
    errors: &mut Vec<String>,
) {
    let length = value.encode_utf16().count();
    if let Some(minimum) = schema.get("minLength").and_then(Value::as_u64) {
        if (length as u64) < minimum {
            errors.push(format!(
                "{}: must be at least {} characters",
                location(path),
                minimum
            ));
        }
    }
    if let Some(maximum) = schema.get("maxLength").and_then(Value::as_u64) {
        if (length as u64) > maximum {
            errors.push(format!(
                "{}: must be at most {} characters",
                location(path),
                maximum
            ));
        }
    }
    if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
        if !pattern_matches(pattern, value) {
            errors.push(format!("{}: must match {}", location(path), pattern));
        }
    }
}

fn validate_number(
    schema: &serde_json::Map<String, Value>,
    value: &Value,
    path: &str,
    errors: &mut Vec<String>,
) {
    if schema.get("type").and_then(Value::as_str) == Some("integer") {
        if let Some(number) = value.as_number() {
            if !number_is_integer(number) {
                errors.push(format!("{}: must be integer", location(path)));
            }
        }
    }
    let Some(number) = value.as_f64() else {
        return;
    };
    if let Some(minimum) = schema.get("minimum") {
        if let Some(bound) = minimum.as_f64() {
            if number < bound {
                errors.push(format!(
                    "{}: must be >= {}",
                    location(path),
                    describe_number(minimum)
                ));
            }
        }
    }
    if let Some(maximum) = schema.get("maximum") {
        if let Some(bound) = maximum.as_f64() {
            if number > bound {
                errors.push(format!(
                    "{}: must be <= {}",
                    location(path),
                    describe_number(maximum)
                ));
            }
        }
    }
}

fn validate_array(
    schema: &serde_json::Map<String, Value>,
    value: &[Value],
    path: &str,
    root: &Value,
    errors: &mut Vec<String>,
) {
    if let Some(minimum) = schema.get("minItems").and_then(Value::as_u64) {
        if (value.len() as u64) < minimum {
            errors.push(format!(
                "{}: must have at least {} items",
                location(path),
                minimum
            ));
        }
    }
    if let Some(maximum) = schema.get("maxItems").and_then(Value::as_u64) {
        if (value.len() as u64) > maximum {
            errors.push(format!(
                "{}: must have at most {} items",
                location(path),
                maximum
            ));
        }
    }
    if let Some(items) = schema.get("items").filter(|items| items.is_object()) {
        for (index, item) in value.iter().enumerate() {
            validate_node(items, item, &format!("{path}[{index}]"), root, errors);
        }
    }
}

fn validate_object(
    schema: &serde_json::Map<String, Value>,
    value: &serde_json::Map<String, Value>,
    path: &str,
    root: &Value,
    errors: &mut Vec<String>,
) {
    let properties = schema.get("properties").and_then(Value::as_object);
    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for key in required.iter().filter_map(Value::as_str) {
            if !value.contains_key(key) {
                errors.push(format!("{}: is required", location(&join_path(path, key))));
            }
        }
    }
    if let Some(property_names) = schema
        .get("propertyNames")
        .filter(|names| names.is_object())
    {
        for key in value.keys() {
            validate_node(
                property_names,
                &Value::String(key.clone()),
                &join_path(path, key),
                root,
                errors,
            );
        }
    }
    for (key, item) in value {
        let property_path = join_path(path, key);
        if let Some(property_schema) = properties
            .and_then(|properties| properties.get(key))
            .filter(|property| property.is_object())
        {
            validate_node(property_schema, item, &property_path, root, errors);
            continue;
        }
        match schema.get("additionalProperties") {
            Some(Value::Bool(false)) => {
                errors.push(format!("{}: unknown key", location(&property_path)));
            }
            Some(additional) if additional.is_object() => {
                validate_node(additional, item, &property_path, root, errors);
            }
            _ => {}
        }
    }
}

fn matches_type(schema_type: &str, value: &Value) -> bool {
    match schema_type {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.as_number().map(number_is_integer).unwrap_or(false),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => false,
    }
}

fn number_is_integer(number: &serde_json::Number) -> bool {
    if number.is_i64() || number.is_u64() {
        return true;
    }
    number
        .as_f64()
        .map(|float| float.is_finite() && float.fract() == 0.0)
        .unwrap_or(false)
}

fn pattern_matches(pattern: &str, value: &str) -> bool {
    match pattern {
        "^[0-9a-f]{64}$" => {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        }
        "^[0-9a-f]{40}$" => {
            value.len() == 40
                && value
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        }
        "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$" => {
            let mut chars = value.chars();
            match chars.next() {
                Some(first) if first.is_ascii_alphanumeric() => {
                    let rest = chars.collect::<Vec<_>>();
                    rest.len() <= 127
                        && rest
                            .iter()
                            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
                }
                _ => false,
            }
        }
        "^[a-z][a-z0-9_]{1,30}$" => {
            let mut chars = value.chars();
            match chars.next() {
                Some(first) if first.is_ascii_lowercase() => {
                    let rest = chars.collect::<Vec<_>>();
                    (1..=30).contains(&rest.len())
                        && rest
                            .iter()
                            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || *ch == '_')
                }
                _ => false,
            }
        }
        "^[A-Za-z0-9_-]{1,64}$" => {
            let chars = value.chars().collect::<Vec<_>>();
            (1..=64).contains(&chars.len())
                && chars
                    .iter()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
        }
        "\\S" => value.chars().any(|ch| !is_js_regex_whitespace(ch)),
        _ => false,
    }
}

fn is_js_regex_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\u{0009}'..='\u{000D}'
            | ' '
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

fn resolve_ref<'a>(root: &'a Value, reference: &str) -> Option<&'a Value> {
    let pointer = reference.strip_prefix("#/")?;
    let mut node = root;
    for part in pointer.split('/') {
        node = node.as_object()?.get(part)?;
    }
    node.is_object().then_some(node)
}

fn same_value(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same_value(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b.iter())
                    .all(|((ka, va), (kb, vb))| ka == kb && same_value(va, vb))
        }
        _ => false,
    }
}

fn describe(value: &Value) -> String {
    match value {
        Value::String(text) => serde_json::to_string(text)
            .unwrap_or_else(|_| format!("\"{}\"", text.replace('"', "\\\""))),
        Value::Null => "null".to_string(),
        Value::Bool(value) => value.to_string(),
        Value::Number(number) => number.to_string(),
        Value::Array(items) => items
            .iter()
            .map(describe_js_string)
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

fn describe_js_string(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => describe(other),
    }
}

fn describe_number(value: &Value) -> String {
    value
        .as_number()
        .map(ToString::to_string)
        .unwrap_or_else(|| describe(value))
}

fn join_path(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

fn location(path: &str) -> &str {
    if path.is_empty() {
        "$"
    } else {
        path
    }
}

fn js_utf16_cmp(left: &str, right: &str) -> Ordering {
    let mut left_units = left.encode_utf16();
    let mut right_units = right.encode_utf16();
    loop {
        match (left_units.next(), right_units.next()) {
            (Some(a), Some(b)) => {
                if a != b {
                    return a.cmp(&b);
                }
            }
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => return Ordering::Equal,
        }
    }
}
