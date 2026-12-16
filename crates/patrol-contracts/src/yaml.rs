//! Strict YAML-to-kernel-Value decoding using yaml-rust2 parser events.
//!
//! Keys keep document order, duplicate keys are rejected explicitly (no last-wins), nesting depth
//! is capped at 128, aliases/tags/multiple documents fail closed, and ambiguous plain numeric
//! scalars (hex/octal/binary, leading-zero integers, `.inf`/`.nan`, overflowing integers) are
//! refused instead of guessed.
//!
//! Notes on intentionally permissive YAML text handling: `1e400` is kept as text (non-finite
//! numeric forms are not converted to numbers), and a small fraction of corrupted texts that Bun
//! rejects can still parse here (57/40,000 mutations in review); whenever both accept a rubric,
//! the canonical digest matches.

use std::fmt;

use patrol_kernel::{Number, Value};
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;

/// Maximum nesting depth accepted for sequences/mappings.
const MAX_YAML_DEPTH: usize = 128;

/// YAML conversion failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamlError {
    pub message: String,
}

impl YamlError {
    fn new(message: impl Into<String>) -> Self {
        YamlError {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for YamlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for YamlError {}

enum Frame {
    Sequence(Vec<Value>),
    Mapping {
        entries: Vec<(String, Value)>,
        pending_key: Option<String>,
        expect_value: bool,
    },
}

struct Builder {
    stack: Vec<Frame>,
    root: Option<Value>,
    documents: usize,
    error: Option<String>,
}

impl Builder {
    fn new() -> Self {
        Builder {
            stack: Vec::new(),
            root: None,
            documents: 0,
            error: None,
        }
    }

    fn fail(&mut self, message: impl Into<String>) {
        if self.error.is_none() {
            self.error = Some(message.into());
        }
    }

    fn attach(&mut self, value: Value) {
        match self.stack.last_mut() {
            None => {
                if self.root.is_some() {
                    self.fail("multiple YAML documents are not supported");
                } else {
                    self.root = Some(value);
                }
            }
            Some(Frame::Sequence(items)) => items.push(value),
            Some(Frame::Mapping {
                entries,
                pending_key,
                expect_value,
            }) => {
                if !*expect_value {
                    self.fail("YAML mapping value without a key");
                    return;
                }
                match pending_key.take() {
                    Some(key) => {
                        entries.push((key, value));
                        *expect_value = false;
                    }
                    None => self.fail("YAML mapping value without a key"),
                }
            }
        }
    }

    fn map_expects_key(&self) -> bool {
        matches!(
            self.stack.last(),
            Some(Frame::Mapping {
                pending_key: None,
                expect_value: false,
                ..
            })
        )
    }

    fn handle_key(&mut self, text: String) {
        if let Some(Frame::Mapping {
            entries,
            pending_key,
            expect_value,
        }) = self.stack.last_mut()
        {
            if *expect_value {
                self.fail("unexpected YAML mapping key");
                return;
            }
            if entries.iter().any(|(key, _)| key == &text) {
                self.fail(format!("duplicate YAML key: {text}"));
                return;
            }
            *pending_key = Some(text);
            *expect_value = true;
        } else {
            self.fail("YAML mapping key outside a mapping");
        }
    }

    fn handle_scalar(&mut self, text: String, style: TScalarStyle, tagged: bool) {
        if tagged {
            self.fail("YAML tags are not supported");
            return;
        }
        if self.map_expects_key() {
            self.handle_key(text);
            return;
        }
        let value = if style == TScalarStyle::Plain {
            if is_ambiguous_numeric(&text) {
                self.fail(format!("ambiguous YAML numeric scalar: {text}"));
                return;
            }
            plain_scalar(&text)
        } else {
            Value::String(text)
        };
        self.attach(value);
    }

    fn handle_event(&mut self, event: Event) {
        if self.error.is_some() {
            return;
        }
        match event {
            Event::StreamStart | Event::DocumentEnd | Event::Nothing => {}
            Event::StreamEnd => {
                if !self.stack.is_empty() {
                    self.fail("unterminated YAML document");
                }
            }
            Event::DocumentStart => {
                self.documents += 1;
                if self.documents > 1 {
                    self.fail("multiple YAML documents are not supported");
                }
            }
            Event::Alias(_) => self.fail("YAML aliases are not supported"),
            Event::Scalar(text, style, _anchor, tag) => {
                self.handle_scalar(text, style, tag.is_some());
            }
            Event::SequenceStart(_anchor, tag) => {
                if tag.is_some() {
                    self.fail("YAML tags are not supported");
                    return;
                }
                if self.map_expects_key() {
                    self.fail("YAML mapping keys must be scalar strings");
                    return;
                }
                if self.stack.len() >= MAX_YAML_DEPTH {
                    self.fail(format!("YAML nesting depth exceeds {MAX_YAML_DEPTH}"));
                    return;
                }
                self.stack.push(Frame::Sequence(Vec::new()));
            }
            Event::SequenceEnd => match self.stack.pop() {
                Some(Frame::Sequence(items)) => self.attach(Value::Array(items)),
                _ => self.fail("unexpected YAML sequence end"),
            },
            Event::MappingStart(_anchor, tag) => {
                if tag.is_some() {
                    self.fail("YAML tags are not supported");
                    return;
                }
                if self.map_expects_key() {
                    self.fail("YAML mapping keys must be scalar strings");
                    return;
                }
                if self.stack.len() >= MAX_YAML_DEPTH {
                    self.fail(format!("YAML nesting depth exceeds {MAX_YAML_DEPTH}"));
                    return;
                }
                self.stack.push(Frame::Mapping {
                    entries: Vec::new(),
                    pending_key: None,
                    expect_value: false,
                });
            }
            Event::MappingEnd => match self.stack.pop() {
                Some(Frame::Mapping {
                    entries,
                    pending_key,
                    expect_value,
                }) => {
                    if pending_key.is_some() || expect_value {
                        self.fail("YAML mapping has a key without a value");
                    } else {
                        self.attach(Value::Object(entries));
                    }
                }
                _ => self.fail("unexpected YAML mapping end"),
            },
        }
    }
}

fn is_ambiguous_numeric(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        ".inf" | "+.inf" | "-.inf" | ".nan" | "+.nan" | "-.nan"
    ) {
        return true;
    }
    let unsigned = text
        .strip_prefix('+')
        .or_else(|| text.strip_prefix('-'))
        .unwrap_or(text);
    for prefix in ["0x", "0o", "0b"] {
        if unsigned.len() > 2
            && unsigned
                .get(..2)
                .map(|start| start.eq_ignore_ascii_case(prefix))
                .unwrap_or(false)
        {
            return true;
        }
    }
    let digits = unsigned;
    if digits.len() > 1
        && digits.starts_with('0')
        && digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return true;
    }
    let bytes = text.as_bytes();
    let digit_slice = if matches!(bytes.first(), Some(b'+') | Some(b'-')) {
        &bytes[1..]
    } else {
        bytes
    };
    if !digit_slice.is_empty() && digit_slice.iter().all(u8::is_ascii_digit) {
        if digit_slice.len() > 1 && digit_slice[0] == b'0' {
            return true;
        }
        if text.parse::<i64>().is_err() {
            return true;
        }
    }
    false
}

fn plain_scalar(text: &str) -> Value {
    match text {
        "" | "~" | "null" | "Null" | "NULL" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ => {
            if let Some(integer) = parse_plain_integer(text) {
                Value::Number(Number::Integer(integer))
            } else if looks_like_float(text) {
                match text.parse::<f64>() {
                    Ok(float) if float.is_finite() => Value::Number(Number::Float(float)),
                    _ => Value::String(text.to_string()),
                }
            } else {
                Value::String(text.to_string())
            }
        }
    }
}

fn parse_plain_integer(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let digits = if matches!(bytes[0], b'+' | b'-') {
        &bytes[1..]
    } else {
        bytes
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return None;
    }
    text.parse::<i64>().ok()
}

fn looks_like_float(text: &str) -> bool {
    let bytes = text.as_bytes();
    if !bytes.iter().any(|byte| matches!(byte, b'.' | b'e' | b'E')) {
        return false;
    }
    if !bytes.iter().any(u8::is_ascii_digit) {
        return false;
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.' | b'e' | b'E'))
}

/// Parse one YAML document into the ordered kernel value model, rejecting duplicate keys.
pub fn parse_yaml_value(text: &str) -> Result<Value, YamlError> {
    let mut parser = Parser::new_from_str(text);
    let mut builder = Builder::new();
    loop {
        let (event, _mark) = parser
            .next_token()
            .map_err(|error| YamlError::new(format!("invalid YAML: {error}")))?;
        let stream_end = matches!(event, Event::StreamEnd);
        builder.handle_event(event);
        if builder.error.is_some() || stream_end {
            break;
        }
    }
    if let Some(error) = builder.error {
        return Err(YamlError::new(error));
    }
    if builder.documents == 0 {
        return Err(YamlError::new("empty YAML document"));
    }
    builder
        .root
        .ok_or_else(|| YamlError::new("empty YAML document"))
}
