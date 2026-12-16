//! Strict rubric parsing, defaults and normalization for `patrol.rubric.v1`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::stage::Phase;
use crate::value::{is_category_id, js_trim, utf16_len, Number, Value};

/// Versioned rubric schema identifier.
pub const RUBRIC_SCHEMA: &str = "patrol.rubric.v1";

/// Canonical gate ids in their documented order.
pub const GATE_IDS: &[&str] = &[
    "contract_valid",
    "required_sections",
    "requirement_ids",
    "max_size",
    "requirements_covered",
    "tasks_have_tests",
    "patch_applies",
    "required_checks_pass",
    "no_tests_deleted",
];

const RUBRIC_KEYS: &[&str] = &[
    "schema",
    "stage",
    "categories",
    "gates",
    "threshold",
    "tie_margin",
    "required_sections",
    "max_bytes",
];
const REQUIRED_RUBRIC_KEYS: &[&str] = &["schema", "stage", "categories", "gates", "threshold"];
const CATEGORY_KEYS: &[&str] = &["id", "weight", "floor", "question"];

/// Rubric parse/validation failure (`code = "rubric"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RubricError {
    pub message: String,
}

impl RubricError {
    pub fn new(message: impl Into<String>) -> Self {
        RubricError {
            message: message.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        "rubric"
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl core::fmt::Display for RubricError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// One validated rubric category.
#[derive(Clone, Debug, PartialEq)]
pub struct RubricCategory {
    pub id: String,
    pub weight: i64,
    pub floor: i64,
    pub question: String,
}

/// Normalized rubric document.
#[derive(Clone, Debug, PartialEq)]
pub struct Rubric {
    pub schema: String,
    pub stage: Phase,
    pub categories: Vec<RubricCategory>,
    pub gates: Vec<String>,
    pub threshold: Number,
    pub tie_margin: Number,
    pub required_sections: Vec<String>,
    pub max_bytes: Option<i64>,
}

fn exact_keys(
    value: &Value,
    allowed: &[&str],
    required: &[&str],
    where_: &str,
) -> Result<(), RubricError> {
    let entries = value
        .as_object()
        .ok_or_else(|| RubricError::new(format!("{where_}: must be an object")))?;
    for (key, _) in entries {
        if !allowed.contains(&key.as_str()) {
            return Err(RubricError::new(format!("{where_}: unknown field {key}")));
        }
    }
    for key in required {
        if !value.has_key(key) {
            return Err(RubricError::new(format!("{where_}: missing field {key}")));
        }
    }
    Ok(())
}

fn integer(value: &Value, where_: &str, minimum: i64, maximum: i64) -> Result<i64, RubricError> {
    let Some(number) = value.as_number() else {
        return Err(RubricError::new(format!(
            "{where_}: must be an integer between {minimum} and {maximum}"
        )));
    };
    if !number.is_integer() {
        return Err(RubricError::new(format!(
            "{where_}: must be an integer between {minimum} and {maximum}"
        )));
    }
    let Some(integer) = number.as_i64() else {
        return Err(RubricError::new(format!(
            "{where_}: must be an integer between {minimum} and {maximum}"
        )));
    };
    if integer < minimum || integer > maximum {
        return Err(RubricError::new(format!(
            "{where_}: must be an integer between {minimum} and {maximum}"
        )));
    }
    Ok(integer)
}

fn number(value: &Value, where_: &str, minimum: f64, maximum: f64) -> Result<Number, RubricError> {
    let Some(number) = value.as_number() else {
        return Err(RubricError::new(format!(
            "{where_}: must be a number between {minimum} and {maximum}"
        )));
    };
    if !number.is_finite() {
        return Err(RubricError::new(format!(
            "{where_}: must be a number between {minimum} and {maximum}"
        )));
    }
    let float = number.as_f64();
    if float < minimum || float > maximum {
        return Err(RubricError::new(format!(
            "{where_}: must be a number between {minimum} and {maximum}"
        )));
    }
    Ok(number)
}

fn text(value: &Value, where_: &str, minimum: usize) -> Result<String, RubricError> {
    let Some(raw) = value.as_str() else {
        return Err(RubricError::new(format!(
            "{where_}: must be a string of at least {minimum} characters"
        )));
    };
    let trimmed = js_trim(raw);
    if utf16_len(trimmed) < minimum {
        return Err(RubricError::new(format!(
            "{where_}: must be a string of at least {minimum} characters"
        )));
    }
    Ok(String::from(trimmed))
}

fn parse_category(value: &Value, where_: &str) -> Result<RubricCategory, RubricError> {
    if value.as_object().is_none() {
        return Err(RubricError::new(format!(
            "{where_}: a category must be an object"
        )));
    }
    exact_keys(value, CATEGORY_KEYS, CATEGORY_KEYS, where_)?;
    let Some(id_value) = value.get("id") else {
        return Err(RubricError::new(format!(
            "{where_}.id: must be a string of at least 2 characters"
        )));
    };
    let Some(id_raw) = id_value.as_str() else {
        return Err(RubricError::new(format!(
            "{where_}.id: must be a string of at least 2 characters"
        )));
    };
    if utf16_len(id_raw) < 2 {
        return Err(RubricError::new(format!(
            "{where_}.id: must be a string of at least 2 characters"
        )));
    }
    if !is_category_id(id_raw) {
        return Err(RubricError::new(format!(
            "{where_}.id: must look like a category name"
        )));
    }
    let Some(weight_value) = value.get("weight") else {
        return Err(RubricError::new(format!(
            "{where_}.weight: must be an integer between 1 and 10"
        )));
    };
    let weight = integer(weight_value, &format!("{where_}.weight"), 1, 10)?;
    let Some(floor_value) = value.get("floor") else {
        return Err(RubricError::new(format!(
            "{where_}.floor: must be an integer between 0 and 4"
        )));
    };
    let floor = integer(floor_value, &format!("{where_}.floor"), 0, 4)?;
    let Some(question_value) = value.get("question") else {
        return Err(RubricError::new(format!(
            "{where_}.question: must be a string of at least 10 characters"
        )));
    };
    let question = text(question_value, &format!("{where_}.question"), 10)?;
    Ok(RubricCategory {
        id: String::from(id_raw),
        weight,
        floor,
        question,
    })
}

/// Strictly parse and normalize a rubric value.
pub fn parse_rubric(value: &Value) -> Result<Rubric, RubricError> {
    if value.as_object().is_none() {
        return Err(RubricError::new("rubric: must be an object"));
    }
    exact_keys(value, RUBRIC_KEYS, REQUIRED_RUBRIC_KEYS, "rubric")?;

    match value.get("schema") {
        Some(Value::String(schema)) if schema == RUBRIC_SCHEMA => {}
        _ => {
            return Err(RubricError::new(format!(
                "rubric.schema: must be {RUBRIC_SCHEMA}"
            )));
        }
    }

    let stage = match value.get("stage").and_then(Value::as_str) {
        Some(text) => Phase::parse(text)
            .ok_or_else(|| RubricError::new("rubric.stage: must be Spec, Plan or Build"))?,
        None => {
            return Err(RubricError::new(
                "rubric.stage: must be Spec, Plan or Build",
            ))
        }
    };

    let Some(categories_value) = value.get("categories") else {
        return Err(RubricError::new("rubric.categories: must be a list"));
    };
    let Some(category_values) = categories_value.as_array() else {
        return Err(RubricError::new("rubric.categories: must be a list"));
    };
    let mut categories = Vec::with_capacity(category_values.len());
    for (index, category) in category_values.iter().enumerate() {
        categories.push(parse_category(
            category,
            &format!("rubric.categories[{index}]"),
        )?);
    }
    if categories.len() < 2 {
        return Err(RubricError::new(
            "rubric.categories: at least two categories",
        ));
    }
    for (index, category) in categories.iter().enumerate() {
        for previous in &categories[..index] {
            if previous.id == category.id {
                return Err(RubricError::new(format!(
                    "rubric.categories: duplicate id {}",
                    category.id
                )));
            }
        }
    }

    let Some(gates_value) = value.get("gates") else {
        return Err(RubricError::new("rubric.gates: must be a list"));
    };
    let Some(gate_values) = gates_value.as_array() else {
        return Err(RubricError::new("rubric.gates: must be a list"));
    };
    let mut gates = Vec::with_capacity(gate_values.len());
    for gate in gate_values {
        let Some(name) = gate.as_str() else {
            return Err(RubricError::new(format!(
                "rubric.gates: unknown gate {}",
                gate.js_string()
            )));
        };
        if !GATE_IDS.contains(&name) {
            return Err(RubricError::new(format!(
                "rubric.gates: unknown gate {name}"
            )));
        }
        if gates.iter().any(|existing| existing == name) {
            return Err(RubricError::new(format!(
                "rubric.gates: duplicate gate {name}"
            )));
        }
        gates.push(String::from(name));
    }

    let Some(threshold_value) = value.get("threshold") else {
        return Err(RubricError::new(
            "rubric.threshold: must be a number between 0 and 100",
        ));
    };
    let threshold = number(threshold_value, "rubric.threshold", 0.0, 100.0)?;

    let tie_margin = if value.has_key("tie_margin") {
        let Some(tie_value) = value.get("tie_margin") else {
            return Err(RubricError::new(
                "rubric.tie_margin: must be a number between 0 and 20",
            ));
        };
        number(tie_value, "rubric.tie_margin", 0.0, 20.0)?
    } else {
        Number::Integer(0)
    };

    let mut required_sections: Vec<String> = Vec::new();
    if value.has_key("required_sections") {
        let Some(sections_value) = value.get("required_sections") else {
            return Err(RubricError::new("rubric.required_sections: must be a list"));
        };
        let Some(section_values) = sections_value.as_array() else {
            return Err(RubricError::new("rubric.required_sections: must be a list"));
        };
        for (index, section) in section_values.iter().enumerate() {
            let normalized =
                text(section, &format!("rubric.required_sections[{index}]"), 1)?.to_lowercase();
            required_sections.push(normalized);
        }
        for (index, section) in required_sections.iter().enumerate() {
            if required_sections[..index]
                .iter()
                .any(|previous| previous == section)
            {
                return Err(RubricError::new(
                    "rubric.required_sections: duplicate section",
                ));
            }
        }
    }

    let max_bytes = if value.has_key("max_bytes") {
        match value.get("max_bytes") {
            Some(Value::Null) | None => None,
            Some(max_value) => Some(integer(
                max_value,
                "rubric.max_bytes",
                1,
                9_007_199_254_740_991,
            )?),
        }
    } else {
        None
    };

    Ok(Rubric {
        schema: String::from(RUBRIC_SCHEMA),
        stage,
        categories,
        gates,
        threshold,
        tie_margin,
        required_sections,
        max_bytes,
    })
}

/// Sum of category weights.
pub fn total_weight(rubric: &Rubric) -> i64 {
    rubric
        .categories
        .iter()
        .map(|category| category.weight)
        .sum()
}

/// Look up one rubric category by id.
pub fn category_by_id<'a>(rubric: &'a Rubric, id: &str) -> Result<&'a RubricCategory, RubricError> {
    rubric
        .categories
        .iter()
        .find(|category| category.id == id)
        .ok_or_else(|| RubricError::new(format!("rubric: no category {id}")))
}
