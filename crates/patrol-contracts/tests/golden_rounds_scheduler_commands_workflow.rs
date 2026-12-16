//! Golden consumption for rounds (10), scheduler (4), commands (26) and workflow (24).
//!
//! Counts and IDs are fixed post-R1.3.1; all 15 supplement command IDs execute through production
//! code, every expected key is compared, and every expected list is compared item by item. The
//! golden corpus is read-only.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use patrol_contracts::{
    build_execution_from_value, build_quota_hold_from_value, build_quota_view_to_value,
    card_cursor_from_value, card_cursor_to_value, card_intent_from_value,
    card_intent_result_to_value, card_intent_to_value, command_from_value, command_to_value,
    comment_from_value, count_map_from_value, cursor_from_value, cursor_to_value,
    outcome_from_value, outcome_to_value, pending_from_value, pending_to_value,
    round_execution_from_value, round_execution_to_value, round_view_from_value,
    round_view_to_value, rules_from_value, rules_to_value, slot_result_from_value,
    workflow_decision_to_value, workflow_spec_from_value, workflow_spec_to_value,
};
use patrol_kernel::{
    apply_intent, approve_handoff, authorize, build_quota_view, candidate_for, column_of, decide,
    is_quota, next_phase_of, parse, plan_dispatch, producer_outcome, producer_stage_for,
    review_slots, review_stage_for, reviewer_for, rules_of, stage_of, validate,
    validate_card_cursor, view, CardCursor, CardIntent, CardState, Command, CommandKind, Phase,
    Stage, CARD_COLUMNS, CARD_STATES, MAX_DISCARD_REASON, MAX_FEEDBACK,
};
use serde_json::{json, Map, Value};

const ROUNDS_IDS: &[&str] = &[
    "kernel/rounds/quota-does-not-spend-retry",
    "kernel/rounds/infra-failures-run-out",
    "kernel/rounds/fresh-round-dispatches-slots",
    "kernel/rounds/is-quota-prefix",
    "kernel/rounds/endless-quota-failures-end-slot",
    "kernel/rounds/waiting-slot-not-dispatched",
    "kernel/rounds/accepted-and-running",
    "kernel/rounds/producer-outcome-and-review-slots",
    "kernel/rounds/build-quota-view-holds-slot",
    "kernel/rounds/build-quota-closure-skips-slot",
];

const SCHEDULER_IDS: &[&str] = &[
    "kernel/scheduler/quota-blocked-harness-skipped",
    "kernel/scheduler/without-quota-block-both-start",
    "kernel/scheduler/limits-max-active-and-order",
    "kernel/scheduler/order-and-tie-breaks",
];

const COMMAND_IDS: &[&str] = &[
    "kernel/commands/parse-exact-forms",
    "kernel/commands/parse-discard-first-line",
    "kernel/commands/parse-crlf-and-multiline",
    "kernel/commands/parse-rejects-noncommands",
    "kernel/commands/validate-errors",
    "kernel/commands/authorize-rules",
    "kernel/commands/apply-approve-refused-wrong-state",
    "kernel/commands/apply-approve-allowed",
    "kernel/commands/lifecycle-transitions",
    "kernel/commands/apply-intent-stage-intents",
    "kernel/commands/state-column-map",
    "supplement/commands/parse-trim-feFF-trailing-space-and-tabs",
    "supplement/commands/parse-nel-not-trimmed",
    "supplement/commands/parse-nel-preserved-inside-argument",
    "supplement/commands/parse-trim-multibyte-and-crlf",
    "supplement/commands/validate-discard-utf8-500-ok",
    "supplement/commands/validate-discard-utf8-500-over",
    "supplement/commands/validate-feedback-16k-utf8-ok",
    "supplement/commands/validate-feedback-16k-utf8-over",
    "supplement/commands/parse-feedback-16k-utf8-ok",
    "supplement/commands/parse-feedback-16k-utf8-over",
    "supplement/edge/commands/parse-start-argument-u0085",
    "supplement/edge/commands/parse-start-argument-feFF",
    "supplement/edge/commands/parse-approve-argument-u0085",
    "supplement/edge/commands/parse-approve-argument-feFF",
    "supplement/edge/commands/parse-feFF-unknown-command",
];

const WORKFLOW_IDS: &[&str] = &[
    "kernel/workflow/decide-01-producersucceeded",
    "kernel/workflow/decide-02-producersucceeded",
    "kernel/workflow/decide-03-reviewapproved",
    "kernel/workflow/decide-04-reviewapproved",
    "kernel/workflow/decide-05-reviewapproved",
    "kernel/workflow/decide-06-reviewapproved",
    "kernel/workflow/decide-07-reviewapproved",
    "kernel/workflow/decide-08-changesrequested",
    "kernel/workflow/decide-09-changesrequested",
    "kernel/workflow/decide-10-changesrequested",
    "kernel/workflow/decide-11-buildverdict",
    "kernel/workflow/decide-12-buildverdict",
    "kernel/workflow/decide-13-buildverdict",
    "kernel/workflow/decide-14-buildverdict",
    "kernel/workflow/decide-15-buildverdict",
    "kernel/workflow/decide-16-merged",
    "kernel/workflow/decide-17-merged",
    "kernel/workflow/decide-18-closedunmerged",
    "kernel/workflow/decide-19-producersucceeded",
    "kernel/workflow/decide-20-changesrequested",
    "kernel/workflow/decide-21-buildverdict",
    "kernel/workflow/decide-22-stepblocked",
    "kernel/workflow/approve-handoff",
    "kernel/workflow/model-lookups",
];

const SUPPLEMENT_COMMAND_IDS: &[&str] = &[
    "supplement/commands/parse-trim-feFF-trailing-space-and-tabs",
    "supplement/commands/parse-nel-not-trimmed",
    "supplement/commands/parse-nel-preserved-inside-argument",
    "supplement/commands/parse-trim-multibyte-and-crlf",
    "supplement/commands/validate-discard-utf8-500-ok",
    "supplement/commands/validate-discard-utf8-500-over",
    "supplement/commands/validate-feedback-16k-utf8-ok",
    "supplement/commands/validate-feedback-16k-utf8-over",
    "supplement/commands/parse-feedback-16k-utf8-ok",
    "supplement/commands/parse-feedback-16k-utf8-over",
    "supplement/edge/commands/parse-start-argument-u0085",
    "supplement/edge/commands/parse-start-argument-feFF",
    "supplement/edge/commands/parse-approve-argument-u0085",
    "supplement/edge/commands/parse-approve-argument-feFF",
    "supplement/edge/commands/parse-feFF-unknown-command",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn read_vectors(relative: &str) -> Vec<Value> {
    let path = repo_root().join(relative);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    serde_json::from_str::<Value>(&text)
        .unwrap_or_else(|error| panic!("invalid JSON {}: {error}", path.display()))
        .as_array()
        .unwrap_or_else(|| panic!("{} must be an array", path.display()))
        .clone()
}

fn all_kernel_vectors() -> Vec<Value> {
    let mut vectors = read_vectors("conformance/kernel/vectors.json");
    vectors.extend(read_vectors("conformance/supplement/kernel-vectors.json"));
    vectors.extend(read_vectors(
        "conformance/supplement/edge-kernel-vectors.json",
    ));
    vectors
}

fn filter_category<'a>(vectors: &'a [Value], category: &str) -> Vec<&'a Value> {
    vectors
        .iter()
        .filter(|vector| vector.get("category").and_then(Value::as_str) == Some(category))
        .collect()
}

fn id_of(vector: &Value) -> &str {
    vector.get("id").and_then(Value::as_str).expect("id")
}

fn input_of(vector: &Value) -> &Value {
    vector.get("input").expect("input")
}

fn expected_of(vector: &Value) -> &Value {
    vector.get("expected").expect("expected")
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

fn string_list(object: &Map<String, Value>, field: &str) -> Vec<String> {
    object
        .get(field)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("{field}: must be a list"))
        .iter()
        .map(|item| {
            item.as_str()
                .unwrap_or_else(|| panic!("{field}: item must be a string"))
                .to_string()
        })
        .collect()
}

fn execute_rounds_vector(vector: &Value) -> Value {
    let id = id_of(vector);
    let input = input_of(vector);
    let object = input.as_object().expect("rounds input object");
    match object.get("op").and_then(Value::as_str).expect("op") {
        "view" => {
            let stage = Stage::parse(object.get("stage").and_then(Value::as_str).expect("stage"))
                .expect("stage");
            let slots = string_list(object, "slots");
            let executions = object
                .get("executions")
                .and_then(Value::as_array)
                .expect("executions")
                .iter()
                .map(|row| round_execution_from_value(row).expect("execution"))
                .collect::<Vec<_>>();
            let max_infra_retries = object
                .get("maxInfraRetries")
                .and_then(Value::as_i64)
                .expect("maxInfraRetries");
            let waiting = object
                .get("waiting")
                .map(|_| string_list(object, "waiting"))
                .unwrap_or_default();
            let result = view(stage, &slots, &executions, max_infra_retries, &waiting);
            round_view_to_value(&result)
        }
        "isQuota" => {
            let rows = object
                .get("executions")
                .and_then(Value::as_array)
                .expect("executions")
                .iter()
                .map(|row| round_execution_from_value(row).expect("execution"))
                .collect::<Vec<_>>();
            let results: Vec<Value> = rows.iter().map(|row| Value::Bool(is_quota(row))).collect();
            json!({"results": results})
        }
        "outcomes" => {
            let sets = object.get("sets").and_then(Value::as_array).expect("sets");
            assert_eq!(sets.len(), 4, "{id}: outcome sets");
            let parsed_sets: Vec<Vec<_>> = sets
                .iter()
                .map(|set| {
                    set.as_array()
                        .expect("set list")
                        .iter()
                        .map(|item| slot_result_from_value(item).expect("slot result"))
                        .collect()
                })
                .collect();
            json!({
                "succeeded": outcome_to_value(&producer_outcome(&parsed_sets[0])),
                "blocked": outcome_to_value(&producer_outcome(&parsed_sets[1])),
                "failed": outcome_to_value(&producer_outcome(&parsed_sets[2])),
                "reviewSlots": review_slots(&parsed_sets[3]),
            })
        }
        "buildQuotaView" => {
            let base = round_view_from_value(object.get("base").expect("base")).expect("base");
            let executions = object
                .get("executions")
                .and_then(Value::as_array)
                .expect("executions")
                .iter()
                .map(|row| build_execution_from_value(row).expect("build execution"))
                .collect::<Vec<_>>();
            let holds = object
                .get("holds")
                .and_then(Value::as_array)
                .expect("holds")
                .iter()
                .map(|row| build_quota_hold_from_value(row).expect("hold"))
                .collect::<Vec<_>>();
            let closures = object
                .get("closures")
                .and_then(Value::as_array)
                .expect("closures")
                .iter()
                .map(|row| build_quota_hold_from_value(row).expect("closure"))
                .collect::<Vec<_>>();
            let result = build_quota_view(&base, &executions, &holds, &closures);
            build_quota_view_to_value(&result)
        }
        other => panic!("{id}: unhandled rounds op {other}"),
    }
}

fn execute_scheduler_vector(vector: &Value) -> Value {
    let id = id_of(vector);
    let input = input_of(vector);
    let object = input.as_object().expect("scheduler input object");
    let pending = object
        .get("pending")
        .and_then(Value::as_array)
        .expect("pending")
        .iter()
        .map(|item| pending_from_value(item).expect("pending item"))
        .collect::<Vec<_>>();
    let running = count_map_from_value(object.get("running").expect("running")).expect("running");
    let limits = count_map_from_value(object.get("limits").expect("limits")).expect("limits");
    let max_active = object
        .get("maxActive")
        .and_then(Value::as_i64)
        .expect("maxActive");
    let active = object
        .get("active")
        .and_then(Value::as_i64)
        .expect("active");
    let blocked = object
        .get("blocked")
        .map(|_| string_list(object, "blocked"))
        .unwrap_or_default();
    let planned = plan_dispatch(&pending, &running, &limits, max_active, active, &blocked);
    let _ = id;
    Value::Array(planned.iter().map(pending_to_value).collect())
}

fn execute_commands_vector(vector: &Value) -> Value {
    let id = id_of(vector);
    let input = input_of(vector);
    let object = input.as_object().expect("commands input object");
    match object.get("op").and_then(Value::as_str).expect("op") {
        "parse-many" => {
            let bodies = string_list(object, "bodies");
            let parsed: Vec<Option<Command>> = bodies.iter().map(|body| parse(body)).collect();
            let any_missing = parsed.iter().any(Option::is_none);
            let derived_outcome = if any_missing { "error" } else { "ok" };
            assert_eq!(
                vector.get("outcome").and_then(Value::as_str),
                Some(derived_outcome),
                "{id}: derived parse outcome"
            );
            let commands: Vec<Value> = parsed
                .iter()
                .map(|command| match command {
                    Some(command) => command_to_value(command),
                    None => Value::Null,
                })
                .collect();
            if derived_outcome == "error" {
                json!({"commands": commands, "error": "not-a-command"})
            } else {
                json!({"commands": commands})
            }
        }
        "validate-many" => {
            let commands = object
                .get("commands")
                .and_then(Value::as_array)
                .expect("commands")
                .iter()
                .map(|item| command_from_value(item).expect("command"))
                .collect::<Vec<_>>();
            let errors: Vec<Value> = commands
                .iter()
                .map(|command| match validate(command) {
                    Some(error) => Value::String(error),
                    None => Value::Null,
                })
                .collect();
            let any_error = errors.iter().any(|error| !error.is_null());
            let derived_outcome = if any_error { "error" } else { "ok" };
            assert_eq!(
                vector.get("outcome").and_then(Value::as_str),
                Some(derived_outcome),
                "{id}: derived validate outcome"
            );
            json!({"errors": errors})
        }
        "authorize-many" => {
            let operators = string_list(object, "operators");
            let bot_login = object
                .get("botLogin")
                .and_then(Value::as_str)
                .expect("botLogin");
            let cases = object
                .get("cases")
                .and_then(Value::as_array)
                .expect("cases");
            let results: Vec<Value> = cases
                .iter()
                .map(|entry| {
                    let comment = comment_from_value(entry.get("comment").expect("comment"))
                        .expect("comment");
                    let permission = entry
                        .get("permission")
                        .and_then(Value::as_str)
                        .expect("permission");
                    Value::Bool(authorize(&comment, &operators, permission, bot_login))
                })
                .collect();
            json!({"results": results})
        }
        "applyIntent" => {
            let intent =
                card_intent_from_value(object.get("intent").expect("intent")).expect("intent");
            let card = card_cursor_from_value(object.get("card").expect("card")).expect("card");
            let result = apply_intent(&intent, &card);
            let derived_outcome = match &result {
                patrol_kernel::CardIntentResult::Ok { .. } => "ok",
                patrol_kernel::CardIntentResult::Err { .. } => "error",
            };
            assert_eq!(
                vector.get("outcome").and_then(Value::as_str),
                Some(derived_outcome),
                "{id}: derived applyIntent outcome"
            );
            card_intent_result_to_value(&result)
        }
        "applyIntent-many" => {
            let cases = object
                .get("cases")
                .and_then(Value::as_array)
                .expect("cases");
            let mut any_error = false;
            let results: Vec<Value> = cases
                .iter()
                .map(|entry| {
                    let intent = card_intent_from_value(entry.get("intent").expect("intent"))
                        .expect("intent");
                    let card =
                        card_cursor_from_value(entry.get("card").expect("card")).expect("card");
                    let result = apply_intent(&intent, &card);
                    if matches!(result, patrol_kernel::CardIntentResult::Err { .. }) {
                        any_error = true;
                    }
                    card_intent_result_to_value(&result)
                })
                .collect();
            let derived_outcome = if any_error { "error" } else { "ok" };
            assert_eq!(
                vector.get("outcome").and_then(Value::as_str),
                Some(derived_outcome),
                "{id}: derived applyIntent-many outcome"
            );
            json!({"results": results})
        }
        "state-columns" => {
            let states = string_list(object, "states");
            let columns: Vec<Value> = states
                .iter()
                .map(|name| {
                    let state = CardState::parse(name)
                        .unwrap_or_else(|| panic!("{id}: unknown state {name}"));
                    Value::String(column_of(state).as_str().to_string())
                })
                .collect();
            json!({
                "columns": columns,
                "cardStates": CARD_STATES,
                "cardColumns": CARD_COLUMNS,
            })
        }
        other => panic!("{id}: unhandled commands op {other}"),
    }
}

fn phase_name_or_null(phase: Option<Phase>) -> Value {
    match phase {
        Some(phase) => Value::String(phase.as_str().to_string()),
        None => Value::Null,
    }
}

fn execute_workflow_vector(vector: &Value) -> Value {
    let id = id_of(vector);
    let input = input_of(vector);
    let object = input.as_object().expect("workflow input object");
    match object.get("op").and_then(Value::as_str).expect("op") {
        "decide" => {
            let cursor = cursor_from_value(object.get("cursor").expect("cursor")).expect("cursor");
            let outcome =
                outcome_from_value(object.get("outcome").expect("outcome")).expect("outcome");
            let rules = rules_from_value(object.get("rules").expect("rules")).expect("rules");
            let decision = decide(cursor, &outcome, rules);
            workflow_decision_to_value(&decision)
        }
        "approveHandoff-many" => {
            let phases = string_list(object, "phases");
            let results: Vec<Value> = phases
                .iter()
                .map(|name| {
                    let phase =
                        Phase::parse(name).unwrap_or_else(|| panic!("{id}: unknown phase {name}"));
                    workflow_decision_to_value(&approve_handoff(phase))
                })
                .collect();
            json!({"results": results})
        }
        "model" => {
            let workflow = workflow_spec_from_value(object.get("model").expect("model"))
                .expect("workflow model");
            let rules = rules_to_value(&rules_of(&workflow));
            let next_phase = [
                phase_name_or_null(next_phase_of(Phase::Spec)),
                phase_name_or_null(next_phase_of(Phase::Plan)),
                phase_name_or_null(next_phase_of(Phase::Build)),
            ];
            let stage_review = stage_of(&workflow, "spec-review").expect("stage review");
            let stage_plan = stage_of(&workflow, "Plan").expect("stage plan");
            let candidate_build_a = candidate_for(&workflow, Stage::Build, "A")
                .map(|candidate| Value::String(candidate.agent.agent.clone()))
                .unwrap_or(Value::Null);
            let candidate_build_b = candidate_for(&workflow, Stage::Build, "B")
                .map(|_| json!({"present": true}))
                .unwrap_or(Value::Null);
            let candidate_build_review_a = candidate_for(&workflow, Stage::BuildReview, "A")
                .map(|_| json!({"present": true}))
                .unwrap_or(Value::Null);
            let reviewer_spec = reviewer_for(&workflow, Stage::Spec, &[])
                .map(|agent| json!(agent.harness))
                .unwrap_or(Value::Null);
            let reviewer_spec_review = reviewer_for(&workflow, Stage::SpecReview, &[])
                .map(|agent| json!(agent.harness))
                .unwrap_or(Value::Null);
            let harness_c = vec!["harness_c".to_string()];
            let harness_cd = vec!["harness_c".to_string(), "harness_d".to_string()];
            let reviewer_spec_review_avoid_c =
                reviewer_for(&workflow, Stage::SpecReview, &harness_c)
                    .map(|agent| json!(agent.harness))
                    .unwrap_or(Value::Null);
            let reviewer_spec_review_avoid_both =
                reviewer_for(&workflow, Stage::SpecReview, &harness_cd)
                    .map(|agent| json!(agent.harness))
                    .unwrap_or(Value::Null);
            let reviewer_plan_review_avoid_c =
                reviewer_for(&workflow, Stage::PlanReview, &harness_c)
                    .map(|agent| json!(agent.harness))
                    .unwrap_or(Value::Null);
            let reviewer_spec_avoid_c = reviewer_for(&workflow, Stage::Spec, &harness_c)
                .map(|agent| json!(agent.harness))
                .unwrap_or(Value::Null);
            json!({
                "rules": rules,
                "nextPhase": next_phase,
                "stageOfReview": stage_review.phase.as_str(),
                "stageOfPlanRubric": stage_plan.rubric,
                "candidateBuildA": candidate_build_a,
                "candidateBuildB": candidate_build_b,
                "candidateBuildReviewA": candidate_build_review_a,
                "reviewerSpec": reviewer_spec,
                "reviewerSpecReview": reviewer_spec_review,
                "reviewerSpecReviewAvoidC": reviewer_spec_review_avoid_c,
                "reviewerSpecReviewAvoidBoth": reviewer_spec_review_avoid_both,
                "reviewerPlanReviewAvoidC": reviewer_plan_review_avoid_c,
                "reviewerSpecAvoidC": reviewer_spec_avoid_c,
                "producerStageSpec": producer_stage_for(Phase::Spec).as_str(),
                "reviewStageSpec": review_stage_for(Phase::Spec).as_str(),
            })
        }
        other => panic!("{id}: unhandled workflow op {other}"),
    }
}

#[test]
fn golden_rounds_scheduler_commands_workflow_counts_and_ids_are_fixed() {
    let vectors = all_kernel_vectors();
    let rounds = filter_category(&vectors, "rounds");
    let scheduler = filter_category(&vectors, "scheduler");
    let commands = filter_category(&vectors, "commands");
    let workflow = filter_category(&vectors, "workflow");
    assert_eq!(rounds.len(), 10);
    assert_eq!(scheduler.len(), 4);
    assert_eq!(commands.len(), 26);
    assert_eq!(workflow.len(), 24);
    assert_eq!(
        rounds
            .iter()
            .map(|vector| id_of(vector))
            .collect::<Vec<_>>(),
        ROUNDS_IDS
    );
    assert_eq!(
        scheduler
            .iter()
            .map(|vector| id_of(vector))
            .collect::<Vec<_>>(),
        SCHEDULER_IDS
    );
    assert_eq!(
        commands
            .iter()
            .map(|vector| id_of(vector))
            .collect::<Vec<_>>(),
        COMMAND_IDS
    );
    assert_eq!(
        workflow
            .iter()
            .map(|vector| id_of(vector))
            .collect::<Vec<_>>(),
        WORKFLOW_IDS
    );
    let all_ids: BTreeSet<&str> = rounds
        .iter()
        .chain(scheduler.iter())
        .chain(commands.iter())
        .chain(workflow.iter())
        .map(|vector| id_of(vector))
        .collect();
    assert_eq!(all_ids.len(), 10 + 4 + 26 + 24);
    for supplement_id in SUPPLEMENT_COMMAND_IDS {
        assert!(
            all_ids.contains(supplement_id),
            "supplement ID must be present and executed: {supplement_id}"
        );
    }
    assert_eq!(SUPPLEMENT_COMMAND_IDS.len(), 15);
    let supplement_commands = commands
        .iter()
        .filter(|vector| id_of(vector).starts_with("supplement/"))
        .count();
    assert_eq!(supplement_commands, 15);
}

#[test]
fn golden_rounds_vectors_execute_item_by_item() {
    let vectors = all_kernel_vectors();
    let rounds = filter_category(&vectors, "rounds");
    assert_eq!(rounds.len(), 10);
    let mut executed = BTreeSet::new();
    for vector in rounds {
        let id = id_of(vector);
        executed.insert(id.to_string());
        assert_eq!(
            vector.get("outcome").and_then(Value::as_str),
            Some("ok"),
            "{id}"
        );
        let actual = execute_rounds_vector(vector);
        assert_json_matches(&actual, expected_of(vector), id);
    }
    let expected: BTreeSet<String> = ROUNDS_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(executed, expected, "all 10 rounds vectors must execute");
}

#[test]
fn golden_scheduler_vectors_execute_item_by_item() {
    let vectors = all_kernel_vectors();
    let scheduler = filter_category(&vectors, "scheduler");
    assert_eq!(scheduler.len(), 4);
    let mut executed = BTreeSet::new();
    for vector in scheduler {
        let id = id_of(vector);
        executed.insert(id.to_string());
        assert_eq!(
            vector.get("outcome").and_then(Value::as_str),
            Some("ok"),
            "{id}"
        );
        let actual = execute_scheduler_vector(vector);
        assert_json_matches(&actual, expected_of(vector), id);
    }
    let expected: BTreeSet<String> = SCHEDULER_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(executed, expected, "all 4 scheduler vectors must execute");
}

#[test]
fn golden_commands_vectors_execute_item_by_item() {
    let vectors = all_kernel_vectors();
    let commands = filter_category(&vectors, "commands");
    assert_eq!(commands.len(), 26);
    let mut executed = BTreeSet::new();
    for vector in commands {
        let id = id_of(vector);
        executed.insert(id.to_string());
        let actual = execute_commands_vector(vector);
        assert_json_matches(&actual, expected_of(vector), id);
    }
    let expected: BTreeSet<String> = COMMAND_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(executed, expected, "all 26 commands vectors must execute");
}

#[test]
fn golden_workflow_vectors_execute_item_by_item() {
    let vectors = all_kernel_vectors();
    let workflow = filter_category(&vectors, "workflow");
    assert_eq!(workflow.len(), 24);
    let mut executed = BTreeSet::new();
    for vector in workflow {
        let id = id_of(vector);
        executed.insert(id.to_string());
        assert_eq!(
            vector.get("outcome").and_then(Value::as_str),
            Some("ok"),
            "{id}"
        );
        let actual = execute_workflow_vector(vector);
        assert_json_matches(&actual, expected_of(vector), id);
    }
    let expected: BTreeSet<String> = WORKFLOW_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(executed, expected, "all 24 workflow vectors must execute");
}

#[test]
fn command_limits_both_sides_and_utf8_bytes() {
    let discard_ok = Command {
        kind: CommandKind::Discard,
        arg: Some("é".repeat(250)),
    };
    assert_eq!(discard_ok.arg.as_ref().unwrap().len(), MAX_DISCARD_REASON);
    assert_eq!(validate(&discard_ok), None);
    let discard_over = Command {
        kind: CommandKind::Discard,
        arg: Some("é".repeat(250) + "a"),
    };
    assert_eq!(
        discard_over.arg.as_ref().unwrap().len(),
        MAX_DISCARD_REASON + 1
    );
    assert_eq!(
        validate(&discard_over).as_deref(),
        Some("discard reason is over 500 bytes")
    );
    let discard_ascii_ok = Command {
        kind: CommandKind::Discard,
        arg: Some("x".repeat(MAX_DISCARD_REASON)),
    };
    assert_eq!(validate(&discard_ascii_ok), None);
    let discard_ascii_over = Command {
        kind: CommandKind::Discard,
        arg: Some("x".repeat(MAX_DISCARD_REASON + 1)),
    };
    assert_eq!(
        validate(&discard_ascii_over).as_deref(),
        Some("discard reason is over 500 bytes")
    );

    for kind in [CommandKind::Revise, CommandKind::Fix, CommandKind::Improve] {
        let at_limit = Command {
            kind,
            arg: Some("é".repeat(MAX_FEEDBACK / 2)),
        };
        assert_eq!(at_limit.arg.as_ref().unwrap().len(), MAX_FEEDBACK);
        assert_eq!(validate(&at_limit), None, "{kind:?} at 16 KiB");
        let over_limit = Command {
            kind,
            arg: Some("é".repeat(MAX_FEEDBACK / 2) + "a"),
        };
        assert_eq!(over_limit.arg.as_ref().unwrap().len(), MAX_FEEDBACK + 1);
        assert!(validate(&over_limit).is_some(), "{kind:?} over 16 KiB");
        let ascii_at_limit = Command {
            kind,
            arg: Some("x".repeat(MAX_FEEDBACK)),
        };
        assert_eq!(validate(&ascii_at_limit), None, "{kind:?} ascii at 16 KiB");
        let ascii_over_limit = Command {
            kind,
            arg: Some("x".repeat(MAX_FEEDBACK + 1)),
        };
        assert!(
            validate(&ascii_over_limit).is_some(),
            "{kind:?} ascii over 16 KiB"
        );
    }
}

#[test]
fn command_whitespace_feff_trimmed_and_nel_not() {
    assert_eq!(
        parse("/stop\u{FEFF}").map(|command| command_to_value(&command)),
        Some(json!({"kind": "stop", "arg": null}))
    );
    assert_eq!(parse("/stop\u{0085}"), None);
    assert_eq!(
        parse("/discard  reason\u{0085}").map(|command| command_to_value(&command)),
        Some(json!({"kind": "discard", "arg": "reason\u{0085}"}))
    );
    assert_eq!(
        parse("/revise\n  only body  \u{FEFF}").map(|command| command_to_value(&command)),
        Some(json!({"kind": "revise", "arg": "only body"}))
    );
    assert_eq!(
        parse("/start a\u{0085}b").map(|command| command_to_value(&command)),
        Some(json!({"kind": "start", "arg": "a\u{0085}b"}))
    );
    assert_eq!(parse("/start a\u{FEFF}b"), None);
    assert_eq!(parse("/approve r\u{FEFF}1"), None);
    assert_eq!(parse("/start\u{FEFF}fast"), None);
    assert_eq!(
        validate(&Command {
            kind: CommandKind::Start,
            arg: Some("a\u{FEFF}b".to_string()),
        }),
        Some("start takes at most one workflow name".to_string())
    );
    assert_eq!(
        validate(&Command {
            kind: CommandKind::Start,
            arg: Some("a\u{0085}b".to_string()),
        }),
        None
    );
}

#[test]
fn command_cursor_and_intent_conversion_round_trip() {
    let cursor =
        card_cursor_from_value(&json!({"state": "running", "stage": "spec"})).expect("cursor");
    let intent = card_intent_from_value(&json!({"kind": "approve", "arg": "r-1"})).expect("intent");
    assert_eq!(
        intent,
        CardIntent::Command(Command {
            kind: CommandKind::Approve,
            arg: Some("r-1".to_string()),
        })
    );
    assert_eq!(
        cursor,
        CardCursor {
            state: CardState::Running,
            stage: Some(Stage::Spec),
        }
    );
    assert_eq!(validate_card_cursor("running", Some("spec")), None);
    assert_eq!(validate_card_cursor("running", None), None);
    assert_eq!(
        validate_card_cursor("bogus", None).as_deref(),
        Some("invalid card state \"bogus\"")
    );
    assert_eq!(
        validate_card_cursor("running", Some("review")).as_deref(),
        Some("invalid card stage \"review\"")
    );
}

#[test]
fn conversion_round_trips_rounds_scheduler_commands_workflow() {
    let plain_execution = json!({
        "slot": "A",
        "infra_retry": 0,
        "state": "failed",
        "reason": "boom",
        "result_status": null
    });
    let parsed = round_execution_from_value(&plain_execution).expect("plain execution");
    assert_json_matches(
        &round_execution_to_value(&parsed),
        &plain_execution,
        "plain execution",
    );
    let build_execution = json!({
        "slot": "B",
        "infra_retry": 1,
        "state": "accepted",
        "reason": "",
        "result_status": "succeeded",
        "candidate_sha": null
    });
    let parsed_build = round_execution_from_value(&build_execution).expect("build execution");
    assert_json_matches(
        &round_execution_to_value(&parsed_build),
        &build_execution,
        "build execution",
    );

    let round_view = json!({
        "dispatch": [{"stage": "build", "slot": "B", "infra_retry": 1}],
        "running": ["C"],
        "waiting": ["A"],
        "results": [{
            "slot": "A",
            "status": "succeeded",
            "execution": plain_execution,
            "reason": ""
        }],
        "done": false
    });
    let parsed_view = round_view_from_value(&round_view).expect("round view");
    assert_json_matches(
        &round_view_to_value(&parsed_view),
        &round_view,
        "round view",
    );

    let pending = json!({
        "card_id": "w",
        "slot": "B",
        "harness": "h_b",
        "reviewer": false,
        "order": 1
    });
    let parsed_pending = pending_from_value(&pending).expect("pending");
    assert_json_matches(&pending_to_value(&parsed_pending), &pending, "pending");

    let command = json!({"kind": "revise", "arg": "first\nsecond"});
    let parsed_command = command_from_value(&command).expect("command");
    assert_json_matches(&command_to_value(&parsed_command), &command, "command");

    let cursor = json!({"state": "running", "stage": "spec"});
    let parsed_cursor = card_cursor_from_value(&cursor).expect("card cursor");
    assert_json_matches(
        &card_cursor_to_value(&parsed_cursor),
        &cursor,
        "card cursor",
    );

    for intent in [
        json!({"kind": "stop", "arg": null}),
        json!({"kind": "approve", "arg": "r-1"}),
        json!({"kind": "enter-stage", "stage": "plan-review"}),
        json!({"kind": "finish-stage", "outcome": "done"}),
        json!({"kind": "await-approval"}),
    ] {
        let parsed = card_intent_from_value(&intent).expect("intent");
        assert_json_matches(&card_intent_to_value(&parsed), &intent, "card intent");
    }

    let rules = json!({"handoff": "manual", "maxReviewAttempts": 3});
    let parsed_rules = rules_from_value(&rules).expect("rules");
    assert_json_matches(&rules_to_value(&parsed_rules), &rules, "rules");

    let workflow_cursor = json!({"stage": "spec-review", "attempt": 2});
    let parsed_workflow_cursor = cursor_from_value(&workflow_cursor).expect("workflow cursor");
    assert_json_matches(
        &cursor_to_value(&parsed_workflow_cursor),
        &workflow_cursor,
        "workflow cursor",
    );

    for outcome in [
        json!({"kind": "ProducerSucceeded"}),
        json!({"kind": "ReviewApproved"}),
        json!({"kind": "ChangesRequested"}),
        json!({"kind": "StepBlocked", "reason": "need a plan"}),
        json!({"kind": "BuildVerdict", "ci": "infra", "reason": "CI unavailable"}),
        json!({"kind": "BuildVerdict", "ci": "pending"}),
        json!({"kind": "Merged", "compliant": false}),
        json!({"kind": "ClosedUnmerged"}),
    ] {
        let parsed = outcome_from_value(&outcome).expect("outcome");
        assert_json_matches(&outcome_to_value(&parsed), &outcome, "workflow outcome");
    }

    let vectors = all_kernel_vectors();
    let model_vector = filter_category(&vectors, "workflow")
        .into_iter()
        .find(|vector| id_of(vector) == "kernel/workflow/model-lookups")
        .expect("model vector");
    let model_value = input_of(model_vector).get("model").expect("model");
    let parsed_model = workflow_spec_from_value(model_value).expect("workflow spec");
    assert_json_matches(
        &workflow_spec_to_value(&parsed_model),
        model_value,
        "workflow spec",
    );
}

#[test]
fn conversion_rejects_malformed_documents_without_panic() {
    let malformed = [
        Value::Null,
        Value::Bool(true),
        json!(42),
        json!("text"),
        json!([]),
        json!({}),
        json!({"unexpected": true}),
    ];
    for value in &malformed {
        assert!(round_execution_from_value(value).is_err());
        assert!(round_view_from_value(value).is_err());
        assert!(build_execution_from_value(value).is_err());
        assert!(build_quota_hold_from_value(value).is_err());
        assert!(pending_from_value(value).is_err());
        if value.as_object().is_some_and(Map::is_empty) {
            assert!(count_map_from_value(value)
                .expect("empty count map")
                .is_empty());
        } else {
            assert!(count_map_from_value(value).is_err());
        }
        assert!(command_from_value(value).is_err());
        assert!(comment_from_value(value).is_err());
        assert!(card_cursor_from_value(value).is_err());
        assert!(card_intent_from_value(value).is_err());
        assert!(workflow_spec_from_value(value).is_err());
        assert!(rules_from_value(value).is_err());
        assert!(cursor_from_value(value).is_err());
        assert!(outcome_from_value(value).is_err());
    }

    let bad_executions = [
        json!({"slot": "A", "infra_retry": 0, "state": "bogus", "reason": "", "result_status": null}),
        json!({"slot": "A", "infra_retry": "0", "state": "failed", "reason": "", "result_status": null}),
        json!({"slot": "A", "infra_retry": 0, "state": "failed", "reason": 1, "result_status": null}),
        json!({"slot": "A", "infra_retry": 0, "state": "failed", "reason": "", "result_status": 3}),
        json!({"slot": "A", "infra_retry": 0, "state": "failed", "reason": "", "result_status": null, "candidate_sha": 3}),
    ];
    for value in &bad_executions {
        assert!(round_execution_from_value(value).is_err(), "{value}");
    }

    let bad_commands = [
        json!({"kind": "bogus", "arg": null}),
        json!({"kind": "stop", "arg": 3}),
        json!({"kind": 3, "arg": null}),
    ];
    for value in &bad_commands {
        assert!(command_from_value(value).is_err(), "{value}");
    }

    let bad_intents = [
        json!({"kind": "bogus"}),
        json!({"kind": "enter-stage", "stage": 3}),
        json!({"kind": "finish-stage", "outcome": null}),
        json!({"kind": "await-approval", "arg": "unexpected"}),
    ];
    for value in &bad_intents {
        let _ = card_intent_from_value(value);
    }
    assert!(card_intent_from_value(&json!({"kind": "bogus"})).is_err());
    assert!(card_intent_from_value(&json!({"kind": "enter-stage", "stage": 3})).is_err());
    assert!(card_intent_from_value(&json!({"kind": "finish-stage", "outcome": null})).is_err());

    let bad_cursors = [
        json!({"state": "bogus", "stage": null}),
        json!({"state": "running", "stage": "review"}),
        json!({"state": "running", "stage": 3}),
    ];
    for value in &bad_cursors {
        assert!(card_cursor_from_value(value).is_err(), "{value}");
    }

    let bad_outcomes = [
        json!({"kind": "bogus"}),
        json!({"kind": "StepBlocked"}),
        json!({"kind": "BuildVerdict", "ci": "bogus"}),
        json!({"kind": "BuildVerdict", "ci": "failure", "reason": 3}),
        json!({"kind": "Merged"}),
    ];
    for value in &bad_outcomes {
        assert!(outcome_from_value(value).is_err(), "{value}");
    }

    let malformed_rules = json!({"handoff": "manual", "maxReviewAttempts": "3"});
    assert!(rules_from_value(&malformed_rules).is_err());
    let malformed_cursor = json!({"stage": "review", "attempt": 1});
    assert!(cursor_from_value(&malformed_cursor).is_err());

    let malformed_decision = patrol_kernel::WorkflowDecision::Block {
        reason: "why".to_string(),
    };
    assert_json_matches(
        &workflow_decision_to_value(&malformed_decision),
        &json!({"kind": "Block", "reason": "why"}),
        "block decision",
    );
}

#[test]
fn scheduler_numeric_limit_boundaries_both_sides() {
    let pending = |slot: &str| {
        pending_from_value(&json!({
            "card_id": "c",
            "slot": slot,
            "harness": "h",
            "reviewer": false,
            "order": 1
        }))
        .expect("pending")
    };
    let items = [pending("A"), pending("B")];

    // Harness limit 1 stops the second item; limit 2 allows both.
    let limit_one = [("h".to_string(), 1)];
    let limit_two = [("h".to_string(), 2)];
    let planned_one = plan_dispatch(&items, &[], &limit_one, 10, 0, &[]);
    assert_eq!(planned_one.len(), 1);
    assert_eq!(planned_one[0].slot, "A");
    let planned_two = plan_dispatch(&items, &[], &limit_two, 10, 0, &[]);
    assert_eq!(planned_two.len(), 2);
    assert_eq!(planned_two[0].slot, "A");
    assert_eq!(planned_two[1].slot, "B");

    // maxActive boundary: active == maxActive - 1 allows one, active == maxActive allows none.
    let planned_last = plan_dispatch(&items, &[], &limit_two, 2, 1, &[]);
    assert_eq!(planned_last.len(), 1);
    let planned_full = plan_dispatch(&items, &[], &limit_two, 2, 2, &[]);
    assert_eq!(planned_full.len(), 0);
    let planned_zero = plan_dispatch(&items, &[], &limit_two, 0, 0, &[]);
    assert_eq!(planned_zero.len(), 0);

    // running count at limit stops the harness; one below allows exactly one.
    let running_at_limit = [("h".to_string(), 2)];
    assert!(plan_dispatch(&items, &running_at_limit, &limit_two, 10, 0, &[]).is_empty());
    let running_below = [("h".to_string(), 1)];
    let planned_below = plan_dispatch(&items, &running_below, &limit_two, 10, 0, &[]);
    assert_eq!(planned_below.len(), 1);
    assert_eq!(planned_below[0].slot, "A");
}

#[test]
fn rounds_numeric_retry_and_quota_boundaries_both_sides() {
    let failure = |slot: &str, retry: i64, state: &str, reason: &str| {
        round_execution_from_value(&json!({
            "slot": slot,
            "infra_retry": retry,
            "state": state,
            "reason": reason,
            "result_status": null
        }))
        .expect("execution")
    };
    let slots = ["A".to_string()];

    // Infra retry budget: maxInfraRetries=0 refuses retry after one failure; =1 dispatches.
    let one_infra = [failure("A", 0, "failed", "boom")];
    let no_retry = view(Stage::Spec, &slots, &one_infra, 0, &[]);
    assert!(no_retry.dispatch.is_empty());
    assert!(no_retry.done);
    assert_eq!(no_retry.results.len(), 1);
    let one_retry = view(Stage::Spec, &slots, &one_infra, 1, &[]);
    assert_eq!(one_retry.dispatch.len(), 1);
    assert_eq!(one_retry.dispatch[0].infra_retry, 1);
    assert!(!one_retry.done);

    // Quota cap: 23 quota failures still dispatch retry 23; 24 end the slot.
    let quota_rows = |count: i64| -> Vec<_> {
        (0..count)
            .map(|retry| failure("A", retry, "failed", "quota: limit"))
            .collect()
    };
    let under_cap = view(Stage::Spec, &slots, &quota_rows(23), 0, &[]);
    assert_eq!(under_cap.dispatch.len(), 1);
    assert_eq!(under_cap.dispatch[0].infra_retry, 23);
    let at_cap = view(Stage::Spec, &slots, &quota_rows(24), 2, &[]);
    assert!(at_cap.dispatch.is_empty());
    assert!(at_cap.done);
    assert_eq!(at_cap.results.len(), 1);
    assert_eq!(at_cap.results[0].status, "failed");
    assert_eq!(at_cap.results[0].reason, "quota: limit");
}

#[test]
fn workflow_decision_edge_fallbacks() {
    let rules = rules_from_value(&json!({
        "handoff": "automatic",
        "maxReviewAttempts": 3
    }))
    .expect("rules");
    let cursor = cursor_from_value(&json!({
        "stage": "build-review",
        "attempt": 1
    }))
    .expect("cursor");

    for (outcome, expected) in [
        (
            json!({"kind": "BuildVerdict", "ci": "infra"}),
            json!({"kind": "Block", "reason": "CI infrastructure failure"}),
        ),
        (
            json!({"kind": "BuildVerdict", "ci": "infra", "reason": ""}),
            json!({"kind": "Block", "reason": "CI infrastructure failure"}),
        ),
        (
            json!({"kind": "BuildVerdict", "ci": "infra", "reason": "CI unavailable"}),
            json!({"kind": "Block", "reason": "CI unavailable"}),
        ),
        (
            json!({"kind": "BuildVerdict", "ci": "failure"}),
            json!({"kind": "Dispatch", "stage": "build", "attempt": 2}),
        ),
    ] {
        let parsed_outcome = outcome_from_value(&outcome).expect("outcome");
        let decision = decide(cursor, &parsed_outcome, rules);
        assert_json_matches(
            &workflow_decision_to_value(&decision),
            &expected,
            "workflow edge",
        );
    }

    let producer_cursor = cursor_from_value(&json!({
        "stage": "plan",
        "attempt": 2
    }))
    .expect("cursor");
    let review_outcome = outcome_from_value(&json!({"kind": "ReviewApproved"})).expect("outcome");
    let decision = decide(producer_cursor, &review_outcome, rules);
    assert_json_matches(
        &workflow_decision_to_value(&decision),
        &json!({"kind": "Block", "reason": "outcome ReviewApproved is not valid for plan"}),
        "workflow mismatch",
    );
}
