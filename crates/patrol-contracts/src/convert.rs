//! Conversions between serde_json JSON documents and the ordered kernel `Value`.

use patrol_kernel::{Number, Value};
use serde_json::{Map, Number as JsonNumber};

/// Convert a JSON value into the ordered kernel value model.
pub fn json_to_value(value: &serde_json::Value) -> Value {
    match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(flag) => Value::Bool(*flag),
        serde_json::Value::Number(number) => Value::Number(json_number_to_kernel(number)),
        serde_json::Value::String(text) => Value::String(text.clone()),
        serde_json::Value::Array(items) => Value::Array(items.iter().map(json_to_value).collect()),
        serde_json::Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(key, item)| (key.clone(), json_to_value(item)))
                .collect(),
        ),
    }
}

/// Parse JSON text into the ordered kernel value model.
pub fn parse_json_value(text: &str) -> Result<Value, serde_json::Error> {
    let value: serde_json::Value = serde_json::from_str(text)?;
    Ok(json_to_value(&value))
}

/// Convert a kernel value back into a JSON value, preserving object entry order.
pub fn value_to_json(value: &Value) -> serde_json::Value {
    match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(flag) => serde_json::Value::Bool(*flag),
        Value::Number(number) => serde_json::Value::Number(kernel_number_to_json(*number)),
        Value::String(text) => serde_json::Value::String(text.clone()),
        Value::Array(items) => serde_json::Value::Array(items.iter().map(value_to_json).collect()),
        Value::Object(entries) => {
            let mut object = Map::new();
            for (key, item) in entries {
                object.insert(key.clone(), value_to_json(item));
            }
            serde_json::Value::Object(object)
        }
    }
}

fn json_number_to_kernel(number: &JsonNumber) -> Number {
    if let Some(integer) = number.as_i64() {
        return Number::Integer(integer);
    }
    if let Some(integer) = number.as_u64() {
        if integer <= i64::MAX as u64 {
            return Number::Integer(integer as i64);
        }
    }
    let float = number.as_f64().unwrap_or(0.0);
    if float.is_finite()
        && (-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&float)
        && float == float.trunc()
    {
        Number::Integer(float as i64)
    } else {
        Number::Float(float)
    }
}

fn kernel_number_to_json(number: Number) -> JsonNumber {
    match number {
        Number::Integer(integer) => JsonNumber::from(integer),
        Number::Float(float) => JsonNumber::from_f64(float).unwrap_or_else(|| JsonNumber::from(0)),
    }
}
