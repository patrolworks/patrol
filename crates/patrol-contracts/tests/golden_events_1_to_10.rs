//! Golden consumption for events 1–10 through production kernel code.
//!
//! Events 1–10 cover command parse (3), command validate (2), card intent (3) and workflow decision
//! (2). Every expected key and list item is compared recursively. The event stream is read-only.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use patrol_contracts::{
    card_cursor_from_value, card_intent_from_value, card_intent_result_to_value,
    command_from_value, command_to_value, cursor_from_value, outcome_from_value, rules_from_value,
    workflow_decision_to_value,
};
use patrol_kernel::{apply_intent, decide, parse, validate};
use serde_json::{json, Value};

const EVENT_1_TO_10_IDS: &[&str] = &[
    "events/01-command-parse-ok",
    "events/02-command-parse-ok",
    "events/03-command-parse-error",
    "events/04-command-validate-error",
    "events/05-command-validate-error",
    "events/06-card-intent-ok",
    "events/07-card-intent-ok",
    "events/08-card-intent-error",
    "events/09-workflow-decision-ok",
    "events/10-workflow-decision-ok",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn assert_json_matches(actual: &Value, expected: &Value, path: &str) {
    match (actual, expected) {
        (Value::Object(actual_map), Value::Object(expected_map)) => {
            assert_eq!(
                actual_map.len(),
                expected_map.len(),
                "{path}: object key count mismatch: actual={actual:?} expected={expected:?}"
            );
            for (key, expected_value) in expected_map {
                let actual_value = actual_map
                    .get(key)
                    .unwrap_or_else(|| panic!("{path}: missing key {key} in {actual:?}"));
                assert_json_matches(actual_value, expected_value, &format!("{path}.{key}"));
            }
        }
        (Value::Array(actual_items), Value::Array(expected_items)) => {
            assert_eq!(
                actual_items.len(),
                expected_items.len(),
                "{path}: list length mismatch"
            );
            for (index, (actual_item, expected_item)) in
                actual_items.iter().zip(expected_items).enumerate()
            {
                assert_json_matches(actual_item, expected_item, &format!("{path}[{index}]"));
            }
        }
        _ => assert_eq!(actual, expected, "{path}: value mismatch"),
    }
}

#[test]
fn golden_events_1_to_10_execute_in_production() {
    let path = repo_root().join("conformance/events/vectors.jsonl");
    let text = fs::read_to_string(&path).expect("events file");
    let events: Vec<Value> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("event JSON"))
        .collect();
    assert_eq!(events.len(), 15);
    let first_ten: Vec<&Value> = events
        .iter()
        .filter(|event| {
            matches!(
                event.get("type").and_then(Value::as_str),
                Some("command-parse")
                    | Some("command-validate")
                    | Some("card-intent")
                    | Some("workflow-decision")
            )
        })
        .collect();
    assert_eq!(first_ten.len(), 10, "events 1–10 must be exactly ten");

    let mut executed = Vec::new();
    let mut type_counts = std::collections::BTreeMap::<String, usize>::new();
    for event in first_ten {
        let id = event.get("id").and_then(Value::as_str).expect("event id");
        executed.push(id.to_string());
        let seq = event.get("seq").and_then(Value::as_u64).expect("seq");
        assert!((1..=10).contains(&seq), "{id}: seq {seq}");
        let event_type = event.get("type").and_then(Value::as_str).expect("type");
        *type_counts.entry(event_type.to_string()).or_insert(0) += 1;
        let input = event.get("input").expect("event input");
        let expected = event.get("expected").expect("event expected");
        let outcome = event
            .get("outcome")
            .and_then(Value::as_str)
            .expect("outcome");
        let (actual, derived_outcome) = match event_type {
            "command-parse" => {
                let body = input.get("body").and_then(Value::as_str).expect("body");
                let command = parse(body);
                let derived = if command.is_none() { "error" } else { "ok" };
                let value = match command {
                    Some(command) => command_to_value(&command),
                    None => Value::Null,
                };
                (json!({"command": value}), derived)
            }
            "command-validate" => {
                let command =
                    command_from_value(input.get("command").expect("command")).expect("command");
                let error = validate(&command);
                let derived = if error.is_some() { "error" } else { "ok" };
                let value = match error {
                    Some(error) => Value::String(error),
                    None => Value::Null,
                };
                (json!({"error": value}), derived)
            }
            "card-intent" => {
                let intent =
                    card_intent_from_value(input.get("intent").expect("intent")).expect("intent");
                let card = card_cursor_from_value(input.get("card").expect("card")).expect("card");
                let result = apply_intent(&intent, &card);
                let derived = match &result {
                    patrol_kernel::CardIntentResult::Ok { .. } => "ok",
                    patrol_kernel::CardIntentResult::Err { .. } => "error",
                };
                (
                    json!({"result": card_intent_result_to_value(&result)}),
                    derived,
                )
            }
            "workflow-decision" => {
                let cursor =
                    cursor_from_value(input.get("cursor").expect("cursor")).expect("cursor");
                let outcome =
                    outcome_from_value(input.get("outcome").expect("outcome")).expect("outcome");
                let rules = rules_from_value(input.get("rules").expect("rules")).expect("rules");
                let decision = decide(cursor, &outcome, rules);
                (
                    json!({"decision": workflow_decision_to_value(&decision)}),
                    "ok",
                )
            }
            other => panic!("{id}: unexpected event type {other}"),
        };
        assert_eq!(
            outcome, derived_outcome,
            "{id}: derived event outcome must match"
        );
        assert_json_matches(&actual, expected, id);
    }
    assert_eq!(
        executed,
        EVENT_1_TO_10_IDS
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>(),
        "events 1–10 must be exactly the executed set"
    );
    assert_eq!(type_counts.get("command-parse"), Some(&3));
    assert_eq!(type_counts.get("command-validate"), Some(&2));
    assert_eq!(type_counts.get("card-intent"), Some(&3));
    assert_eq!(type_counts.get("workflow-decision"), Some(&2));
    let ids: BTreeSet<&str> = executed.iter().map(String::as_str).collect();
    assert_eq!(ids.len(), 10);
}
