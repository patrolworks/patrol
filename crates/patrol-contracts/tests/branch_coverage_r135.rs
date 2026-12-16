//! Branch-level coverage for R1.3.5 kernel rounds, scheduler, commands and card intents.
//!
//! These tests pin literal reference behavior for branches that are not distinguished by the
//! frozen golden vectors alone (for example scheduler `order` and UTF-16 tie-breaks, the full
//! card-command state table, and byte/whitespace boundaries).

use patrol_contracts::{
    build_execution_from_value, build_quota_hold_from_value, build_quota_view_to_value,
    card_intent_result_to_value, command_to_value, comment_from_value, pending_from_value,
    round_execution_from_value, round_view_from_value, round_view_to_value,
};
use patrol_kernel::{
    apply_intent, authorize, build_quota_view, is_build_delivery, parse, plan_dispatch, validate,
    view, CardCursor, CardIntent, CardState, Command, CommandKind, Stage, CARD_STATES,
};
use serde_json::{json, Value};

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

fn round_row(
    slot: &str,
    infra_retry: i64,
    state: &str,
    reason: &str,
    result_status: Option<&str>,
) -> Value {
    json!({
        "slot": slot,
        "infra_retry": infra_retry,
        "state": state,
        "reason": reason,
        "result_status": result_status
    })
}

fn parse_executions(rows: &[Value]) -> Vec<patrol_kernel::RoundExecution> {
    rows.iter()
        .map(|row| round_execution_from_value(row).expect("round execution"))
        .collect()
}

fn build_execution(
    slot: &str,
    infra_retry: i64,
    state: &str,
    reason: &str,
    result_status: Option<&str>,
    candidate_sha: Option<&str>,
) -> patrol_kernel::BuildExecution {
    build_execution_from_value(&json!({
        "slot": slot,
        "infra_retry": infra_retry,
        "state": state,
        "reason": reason,
        "result_status": result_status,
        "candidate_sha": candidate_sha
    }))
    .expect("build execution")
}

fn hold(slot: &str, infra_retry: i64) -> patrol_kernel::BuildQuotaHold {
    build_quota_hold_from_value(&json!({
        "slot": slot,
        "infra_retry": infra_retry,
        "harness": "h",
        "reason": "usage limit",
        "until": 42
    }))
    .expect("quota hold")
}

fn base_build_dispatch(slot: &str, infra_retry: i64) -> patrol_kernel::RoundView {
    round_view_from_value(&json!({
        "dispatch": [{"stage": "build", "slot": slot, "infra_retry": infra_retry}],
        "running": [],
        "waiting": [],
        "results": [],
        "done": false
    }))
    .expect("base view")
}

fn pending(card_id: &str, order: i64, slot: &str, harness: &str) -> patrol_kernel::Pending {
    pending_from_value(&json!({
        "card_id": card_id,
        "slot": slot,
        "harness": harness,
        "reviewer": false,
        "order": order
    }))
    .expect("pending")
}

fn pending_json(card_id: &str, order: i64, slot: &str, harness: &str) -> Value {
    json!({
        "card_id": card_id,
        "slot": slot,
        "harness": harness,
        "reviewer": false,
        "order": order
    })
}

#[test]
fn rounds_can_retry_quota_budget_and_cancelled() {
    let slots = ["A".to_string()];
    let quota_then_boom = parse_executions(&[
        round_row("A", 0, "failed", "quota: usage limit", None),
        round_row("A", 1, "failed", "boom", None),
    ]);

    // maxInfraRetries=1: only the non-quota failure spends the infra budget, so retry 2 is
    // dispatched.
    let with_budget = view(Stage::Spec, &slots, &quota_then_boom, 1, &[]);
    assert_json_matches(
        &round_view_to_value(&with_budget),
        &json!({
            "dispatch": [{"stage": "spec", "slot": "A", "infra_retry": 2}],
            "running": [],
            "waiting": [],
            "results": [],
            "done": false
        }),
        "quota then boom maxInfraRetries=1",
    );

    // Same failures with maxInfraRetries=0: the one non-quota failure exceeds the budget.
    let without_budget = view(Stage::Spec, &slots, &quota_then_boom, 0, &[]);
    assert_json_matches(
        &round_view_to_value(&without_budget),
        &json!({
            "dispatch": [],
            "running": [],
            "waiting": [],
            "results": [{
                "slot": "A",
                "status": "failed",
                "execution": round_row("A", 1, "failed", "boom", None),
                "reason": "boom"
            }],
            "done": true
        }),
        "quota then boom maxInfraRetries=0",
    );

    // cancelled is terminal and never retried, even with a large retry budget and empty reason.
    let cancelled = parse_executions(&[round_row("A", 0, "cancelled", "", None)]);
    let cancelled_view = view(Stage::Spec, &slots, &cancelled, 3, &[]);
    assert_json_matches(
        &round_view_to_value(&cancelled_view),
        &json!({
            "dispatch": [],
            "running": [],
            "waiting": [],
            "results": [{
                "slot": "A",
                "status": "failed",
                "execution": round_row("A", 0, "cancelled", "", None),
                "reason": "cancelled"
            }],
            "done": true
        }),
        "cancelled is terminal",
    );
}

#[test]
fn rounds_terminal_uncertain_status_fallbacks_and_duplicate_retry() {
    let slots_a = ["A".to_string()];

    // uncertain is not terminal: it keeps the slot running.
    let uncertain = parse_executions(&[round_row("A", 0, "uncertain", "", None)]);
    let uncertain_view = view(Stage::Spec, &slots_a, &uncertain, 3, &[]);
    assert_json_matches(
        &round_view_to_value(&uncertain_view),
        &json!({
            "dispatch": [],
            "running": ["A"],
            "waiting": [],
            "results": [],
            "done": false
        }),
        "uncertain is running",
    );

    // accepted rows without a usable result_status fall back to "succeeded".
    let slots_ab = ["A".to_string(), "B".to_string()];
    let accepted_fallbacks = parse_executions(&[
        round_row("A", 0, "accepted", "", None),
        round_row("B", 0, "accepted", "kept", Some("")),
    ]);
    let fallback_view = view(Stage::Spec, &slots_ab, &accepted_fallbacks, 1, &[]);
    assert_json_matches(
        &round_view_to_value(&fallback_view),
        &json!({
            "dispatch": [],
            "running": [],
            "waiting": [],
            "results": [
                {
                    "slot": "A",
                    "status": "succeeded",
                    "execution": round_row("A", 0, "accepted", "", None),
                    "reason": ""
                },
                {
                    "slot": "B",
                    "status": "succeeded",
                    "execution": round_row("B", 0, "accepted", "kept", Some("")),
                    "reason": "kept"
                }
            ],
            "done": true
        }),
        "accepted fallback status",
    );

    // failed without a reason uses the state name as the result reason.
    let failed_no_reason = parse_executions(&[round_row("A", 0, "failed", "", None)]);
    let failed_view = view(Stage::Spec, &slots_a, &failed_no_reason, 0, &[]);
    assert_json_matches(
        &round_view_to_value(&failed_view),
        &json!({
            "dispatch": [],
            "running": [],
            "waiting": [],
            "results": [{
                "slot": "A",
                "status": "failed",
                "execution": round_row("A", 0, "failed", "", None),
                "reason": "failed"
            }],
            "done": true
        }),
        "failed empty reason uses state name",
    );

    // Two rows with the same infra_retry: the first row wins.
    let duplicate_retry = parse_executions(&[
        round_row("A", 0, "failed", "first", None),
        round_row("A", 0, "accepted", "second", Some("succeeded")),
    ]);
    let duplicate_view = view(Stage::Spec, &slots_a, &duplicate_retry, 0, &[]);
    assert_json_matches(
        &round_view_to_value(&duplicate_view),
        &json!({
            "dispatch": [],
            "running": [],
            "waiting": [],
            "results": [{
                "slot": "A",
                "status": "failed",
                "execution": round_row("A", 0, "failed", "first", None),
                "reason": "first"
            }],
            "done": true
        }),
        "duplicate infra_retry keeps first",
    );
}

#[test]
fn rounds_build_delivery_and_quota_matching_branches() {
    // isBuildDelivery requires accepted + succeeded + non-null candidate_sha.
    assert!(is_build_delivery(&build_execution(
        "A",
        0,
        "accepted",
        "",
        Some("succeeded"),
        Some("commit")
    )));
    assert!(!is_build_delivery(&build_execution(
        "A",
        0,
        "accepted",
        "",
        Some("succeeded"),
        None
    )));
    assert!(!is_build_delivery(&build_execution(
        "A",
        0,
        "accepted",
        "",
        Some("blocked"),
        Some("commit")
    )));
    assert!(!is_build_delivery(&build_execution(
        "A",
        0,
        "failed",
        "",
        Some("succeeded"),
        Some("commit")
    )));

    // Hold matching compares both slot and infra_retry; a retry-0 hold never holds retry 1.
    let base = base_build_dispatch("B", 1);
    let non_matching_hold = build_quota_view(&base, &[], &[hold("B", 0)], &[]);
    assert_json_matches(
        &build_quota_view_to_value(&non_matching_hold),
        &json!({
            "dispatch": [{"stage": "build", "slot": "B", "infra_retry": 1}],
            "running": [],
            "waiting": [],
            "results": [],
            "quotaWaits": [],
            "proposedClosures": [],
            "done": false
        }),
        "hold must match infra_retry",
    );
    let matching_hold = build_quota_view(&base, &[], &[hold("B", 1)], &[]);
    assert_json_matches(
        &build_quota_view_to_value(&matching_hold),
        &json!({
            "dispatch": [],
            "running": [],
            "waiting": ["B"],
            "results": [],
            "quotaWaits": [{
                "slot": "B", "infra_retry": 1, "harness": "h",
                "reason": "usage limit", "until": 42
            }],
            "proposedClosures": [],
            "done": false
        }),
        "matching hold waits",
    );

    // Closure matching also compares infra_retry.
    let non_matching_closure = build_quota_view(&base, &[], &[], &[hold("B", 0)]);
    assert_json_matches(
        &build_quota_view_to_value(&non_matching_closure),
        &json!({
            "dispatch": [{"stage": "build", "slot": "B", "infra_retry": 1}],
            "running": [],
            "waiting": [],
            "results": [],
            "quotaWaits": [],
            "proposedClosures": [],
            "done": false
        }),
        "closure must match infra_retry",
    );
    let matching_closure = build_quota_view(&base, &[], &[], &[hold("B", 1)]);
    assert_json_matches(
        &build_quota_view_to_value(&matching_closure),
        &json!({
            "dispatch": [],
            "running": [],
            "waiting": [],
            "results": [{
                "slot": "B",
                "status": "skipped_quota",
                "execution": null,
                "reason": "usage limit"
            }],
            "quotaWaits": [],
            "proposedClosures": [],
            "done": true
        }),
        "matching closure skips",
    );

    // A delivery from the held slot itself does not propose closing that same slot.
    let own_delivery = build_execution("B", 0, "accepted", "", Some("succeeded"), Some("commit"));
    let own_delivery_view = build_quota_view(&base, &[own_delivery], &[hold("B", 1)], &[]);
    assert_json_matches(
        &build_quota_view_to_value(&own_delivery_view),
        &json!({
            "dispatch": [],
            "running": [],
            "waiting": ["B"],
            "results": [],
            "quotaWaits": [{
                "slot": "B", "infra_retry": 1, "harness": "h",
                "reason": "usage limit", "until": 42
            }],
            "proposedClosures": [],
            "done": false
        }),
        "own slot delivery does not propose closure",
    );

    // A delivery from another slot does propose closure.
    let other_delivery = build_execution("A", 0, "accepted", "", Some("succeeded"), Some("commit"));
    let other_delivery_view = build_quota_view(&base, &[other_delivery], &[hold("B", 1)], &[]);
    assert_json_matches(
        &build_quota_view_to_value(&other_delivery_view),
        &json!({
            "dispatch": [],
            "running": [],
            "waiting": ["B"],
            "results": [],
            "quotaWaits": [{
                "slot": "B", "infra_retry": 1, "harness": "h",
                "reason": "usage limit", "until": 42
            }],
            "proposedClosures": [{
                "slot": "B", "infra_retry": 1, "harness": "h",
                "reason": "usage limit", "until": 42
            }],
            "done": false
        }),
        "other slot delivery proposes closure",
    );

    // Non-deliveries (null candidate_sha or non-succeeded status) do not propose closures.
    let null_sha = build_execution("A", 0, "accepted", "", Some("succeeded"), None);
    let null_sha_view = build_quota_view(&base, &[null_sha], &[hold("B", 1)], &[]);
    assert_json_matches(
        &build_quota_view_to_value(&null_sha_view),
        &json!({
            "dispatch": [],
            "running": [],
            "waiting": ["B"],
            "results": [],
            "quotaWaits": [{
                "slot": "B", "infra_retry": 1, "harness": "h",
                "reason": "usage limit", "until": 42
            }],
            "proposedClosures": [],
            "done": false
        }),
        "null candidate_sha is not delivery",
    );
    let blocked_delivery = build_execution("A", 0, "accepted", "", Some("blocked"), Some("commit"));
    let blocked_view = build_quota_view(&base, &[blocked_delivery], &[hold("B", 1)], &[]);
    assert_json_matches(
        &build_quota_view_to_value(&blocked_view),
        &json!({
            "dispatch": [],
            "running": [],
            "waiting": ["B"],
            "results": [],
            "quotaWaits": [{
                "slot": "B", "infra_retry": 1, "harness": "h",
                "reason": "usage limit", "until": 42
            }],
            "proposedClosures": [],
            "done": false
        }),
        "non-succeeded status is not delivery",
    );
}

#[test]
fn scheduler_order_default_limit_and_utf16_tie_breaks() {
    // order is the primary key, independent of input order and card_id.
    let ordered = plan_dispatch(
        &[
            pending("a", 2, "A", "h_a"),
            pending("b", 1, "B", "h_b"),
            pending("c", 0, "C", "h_c"),
        ],
        &[],
        &[
            ("h_a".to_string(), 5),
            ("h_b".to_string(), 5),
            ("h_c".to_string(), 5),
        ],
        10,
        0,
        &[],
    );
    assert_json_matches(
        &Value::Array(ordered.iter().map(pending_contract).collect()),
        &json!([
            pending_json("c", 0, "C", "h_c"),
            pending_json("b", 1, "B", "h_b"),
            pending_json("a", 2, "A", "h_a")
        ]),
        "scheduler order primary key",
    );

    // A harness with no declared limit defaults to one active item.
    let default_limit = plan_dispatch(
        &[
            pending("a", 0, "A", "h_unknown"),
            pending("b", 1, "B", "h_unknown"),
        ],
        &[],
        &[],
        10,
        0,
        &[],
    );
    assert_json_matches(
        &Value::Array(default_limit.iter().map(pending_contract).collect()),
        &json!([pending_json("a", 0, "A", "h_unknown")]),
        "scheduler default harness limit 1",
    );

    // Equal order: JS UTF-16 code units put U+1F600 (surrogates D83D DE00) before U+FF5E.
    let tied = plan_dispatch(
        &[pending("～", 1, "A", "h"), pending("😀", 1, "A", "h")],
        &[],
        &[("h".to_string(), 5)],
        10,
        0,
        &[],
    );
    assert_json_matches(
        &Value::Array(tied.iter().map(pending_contract).collect()),
        &json!([
            pending_json("😀", 1, "A", "h"),
            pending_json("～", 1, "A", "h")
        ]),
        "scheduler UTF-16 card_id tie-break",
    );
}

fn pending_contract(item: &patrol_kernel::Pending) -> Value {
    patrol_contracts::pending_to_value(item)
}

#[test]
fn commands_authorize_bot_and_argument_validation_boundaries() {
    // The bot login is refused even when it also appears in operators.
    let bot_comment = comment_from_value(&json!({
        "id": 1,
        "author": "patrol[bot]",
        "author_is_bot": false,
        "body": "/stop",
        "created_at": 1,
        "updated_at": 1
    }))
    .expect("comment");
    assert!(!authorize(
        &bot_comment,
        &["patrol[bot]".to_string(), "alice".to_string()],
        "write",
        "patrol[bot]"
    ));
    // Case-insensitive bot comparison still refuses.
    assert!(!authorize(
        &bot_comment,
        &["PATROL[BOT]".to_string()],
        "admin",
        "patrol[bot]"
    ));
    // A non-bot operator is authorized.
    let human_comment = comment_from_value(&json!({
        "id": 2,
        "author": "alice",
        "author_is_bot": false,
        "body": "/stop",
        "created_at": 1,
        "updated_at": 1
    }))
    .expect("comment");
    assert!(authorize(
        &human_comment,
        &["Alice".to_string()],
        "write",
        "patrol[bot]"
    ));

    // start/approve: the empty string is rejected, non-empty single tokens accepted.
    assert_eq!(
        validate(&Command {
            kind: CommandKind::Start,
            arg: Some(String::new()),
        })
        .as_deref(),
        Some("start takes at most one workflow name")
    );
    assert_eq!(
        validate(&Command {
            kind: CommandKind::Start,
            arg: None,
        }),
        None
    );
    assert_eq!(
        validate(&Command {
            kind: CommandKind::Start,
            arg: Some("fast".to_string()),
        }),
        None
    );
    assert_eq!(
        validate(&Command {
            kind: CommandKind::Start,
            arg: Some("two words".to_string()),
        })
        .as_deref(),
        Some("start takes at most one workflow name")
    );
    assert_eq!(
        validate(&Command {
            kind: CommandKind::Approve,
            arg: Some(String::new()),
        })
        .as_deref(),
        Some("approve needs a selection id")
    );
    assert_eq!(
        validate(&Command {
            kind: CommandKind::Approve,
            arg: Some("r-1".to_string()),
        }),
        None
    );
    assert_eq!(
        validate(&Command {
            kind: CommandKind::Approve,
            arg: None,
        })
        .as_deref(),
        Some("approve needs a selection id")
    );

    // restart accepts exactly spec, plan and build.
    for accepted in ["spec", "plan", "build"] {
        assert_eq!(
            validate(&Command {
                kind: CommandKind::Restart,
                arg: Some(accepted.to_string()),
            }),
            None,
            "restart {accepted}"
        );
    }
    for rejected in ["deploy", "Build", ""] {
        assert_eq!(
            validate(&Command {
                kind: CommandKind::Restart,
                arg: Some(rejected.to_string()),
            })
            .as_deref(),
            Some("restart needs spec, plan or build"),
            "restart {rejected}"
        );
    }
    assert_eq!(
        validate(&Command {
            kind: CommandKind::Restart,
            arg: None,
        })
        .as_deref(),
        Some("restart needs spec, plan or build")
    );
    assert_eq!(
        parse("/restart build").map(|command| command_to_value(&command)),
        Some(json!({"kind": "restart", "arg": "build"}))
    );
    assert_eq!(parse("/restart deploy"), None);

    // CRLF is normalized throughout a multiline revise body, not just at the first boundary.
    let multiline = "/revise first\r\nsecond\r\nthird";
    assert_eq!(
        parse(multiline).map(|command| command_to_value(&command)),
        Some(json!({"kind": "revise", "arg": "first\nsecond\nthird"}))
    );
    let multiline_body = "/revise\nfirst\r\nsecond\r\nthird";
    assert_eq!(
        parse(multiline_body).map(|command| command_to_value(&command)),
        Some(json!({"kind": "revise", "arg": "first\nsecond\nthird"}))
    );
}

#[test]
fn card_intent_stage_transitions_and_command_validation() {
    let run_intent = |intent: Value, card: Value| {
        let parsed_intent = patrol_contracts::card_intent_from_value(&intent).expect("intent");
        let parsed_card = patrol_contracts::card_cursor_from_value(&card).expect("card");
        card_intent_result_to_value(&apply_intent(&parsed_intent, &parsed_card))
    };

    // enter-stage valid.
    assert_json_matches(
        &run_intent(
            json!({"kind": "enter-stage", "stage": "spec-review"}),
            json!({"state": "running", "stage": "spec"}),
        ),
        &json!({
            "ok": true,
            "intent": {"kind": "enter-stage", "stage": "spec-review"},
            "from": {"state": "running", "stage": "spec"},
            "to": {"state": "running", "stage": "spec-review"}
        }),
        "enter-stage valid",
    );
    // enter-stage invalid stage.
    assert_json_matches(
        &run_intent(
            json!({"kind": "enter-stage", "stage": "review"}),
            json!({"state": "running", "stage": "spec"}),
        ),
        &json!({
            "ok": false,
            "intent": {"kind": "enter-stage", "stage": "review"},
            "reason": "enter-stage needs a valid stage"
        }),
        "enter-stage invalid",
    );
    // enter-stage outside running.
    for state in ["done", "blocked", "awaiting-approval", "backlog"] {
        assert_json_matches(
            &run_intent(
                json!({"kind": "enter-stage", "stage": "plan"}),
                json!({"state": state, "stage": "spec"}),
            ),
            &json!({
                "ok": false,
                "intent": {"kind": "enter-stage", "stage": "plan"},
                "reason": format!("enter-stage is not allowed in state {state}")
            }),
            &format!("enter-stage outside running {state}"),
        );
    }

    // finish-stage done and blocked preserve the stage and map to distinct states.
    assert_json_matches(
        &run_intent(
            json!({"kind": "finish-stage", "outcome": "done"}),
            json!({"state": "running", "stage": "spec-review"}),
        ),
        &json!({
            "ok": true,
            "intent": {"kind": "finish-stage", "outcome": "done"},
            "from": {"state": "running", "stage": "spec-review"},
            "to": {"state": "done", "stage": "spec-review"}
        }),
        "finish-stage done",
    );
    assert_json_matches(
        &run_intent(
            json!({"kind": "finish-stage", "outcome": "blocked"}),
            json!({"state": "running", "stage": "spec-review"}),
        ),
        &json!({
            "ok": true,
            "intent": {"kind": "finish-stage", "outcome": "blocked"},
            "from": {"state": "running", "stage": "spec-review"},
            "to": {"state": "blocked", "stage": "spec-review"}
        }),
        "finish-stage blocked",
    );
    // finish-stage invalid outcome.
    assert_json_matches(
        &run_intent(
            json!({"kind": "finish-stage", "outcome": "failed"}),
            json!({"state": "running", "stage": "spec-review"}),
        ),
        &json!({
            "ok": false,
            "intent": {"kind": "finish-stage", "outcome": "failed"},
            "reason": "finish-stage needs outcome done or blocked"
        }),
        "finish-stage invalid outcome",
    );
    // finish-stage outside running.
    assert_json_matches(
        &run_intent(
            json!({"kind": "finish-stage", "outcome": "done"}),
            json!({"state": "blocked", "stage": "spec-review"}),
        ),
        &json!({
            "ok": false,
            "intent": {"kind": "finish-stage", "outcome": "done"},
            "reason": "finish-stage is not allowed in state blocked"
        }),
        "finish-stage outside running",
    );
    // finish-stage requires a stage.
    assert_json_matches(
        &run_intent(
            json!({"kind": "finish-stage", "outcome": "done"}),
            json!({"state": "running", "stage": null}),
        ),
        &json!({
            "ok": false,
            "intent": {"kind": "finish-stage", "outcome": "done"},
            "reason": "finish-stage requires a stage in state running"
        }),
        "finish-stage missing stage",
    );

    // await-approval valid, missing stage, and outside running.
    assert_json_matches(
        &run_intent(
            json!({"kind": "await-approval"}),
            json!({"state": "running", "stage": "spec-review"}),
        ),
        &json!({
            "ok": true,
            "intent": {"kind": "await-approval"},
            "from": {"state": "running", "stage": "spec-review"},
            "to": {"state": "awaiting-approval", "stage": "spec-review"}
        }),
        "await-approval valid",
    );
    assert_json_matches(
        &run_intent(
            json!({"kind": "await-approval"}),
            json!({"state": "running", "stage": null}),
        ),
        &json!({
            "ok": false,
            "intent": {"kind": "await-approval"},
            "reason": "await-approval requires a stage in state running"
        }),
        "await-approval missing stage",
    );
    assert_json_matches(
        &run_intent(
            json!({"kind": "await-approval"}),
            json!({"state": "blocked", "stage": "spec-review"}),
        ),
        &json!({
            "ok": false,
            "intent": {"kind": "await-approval"},
            "reason": "await-approval is not allowed in state blocked"
        }),
        "await-approval outside running",
    );

    // Commands are validated before state rules: invalid start is refused even in backlog (where
    // a valid start would be accepted).
    assert_json_matches(
        &run_intent(
            json!({"kind": "start", "arg": "two words"}),
            json!({"state": "backlog", "stage": null}),
        ),
        &json!({
            "ok": false,
            "intent": {"kind": "start", "arg": "two words"},
            "reason": "start takes at most one workflow name"
        }),
        "apply_intent validates start",
    );
    assert_json_matches(
        &run_intent(
            json!({"kind": "approve", "arg": null}),
            json!({"state": "awaiting-approval", "stage": "spec"}),
        ),
        &json!({
            "ok": false,
            "intent": {"kind": "approve", "arg": null},
            "reason": "approve needs a selection id"
        }),
        "apply_intent validates approve",
    );
}

struct CommandStateCase {
    kind: CommandKind,
    arg: Option<&'static str>,
    allowed: &'static [&'static str],
    next: &'static str,
}

#[test]
fn commands_state_rule_table_all_13_commands_by_9_states() {
    let cases = [
        CommandStateCase {
            kind: CommandKind::Add,
            arg: None,
            allowed: &["backlog"],
            next: "backlog",
        },
        CommandStateCase {
            kind: CommandKind::Start,
            arg: Some("fast"),
            allowed: &["backlog", "stopped"],
            next: "running",
        },
        CommandStateCase {
            kind: CommandKind::Approve,
            arg: Some("r-1"),
            allowed: &["awaiting-approval"],
            next: "running",
        },
        CommandStateCase {
            kind: CommandKind::Retry,
            arg: None,
            allowed: &["blocked", "stopped"],
            next: "running",
        },
        CommandStateCase {
            kind: CommandKind::Revise,
            arg: Some("do it"),
            allowed: &["awaiting-approval", "blocked", "ready", "stopped"],
            next: "running",
        },
        CommandStateCase {
            kind: CommandKind::Restart,
            arg: Some("spec"),
            allowed: &[
                "running",
                "awaiting-approval",
                "blocked",
                "ready",
                "stopped",
                "deploying",
            ],
            next: "running",
        },
        CommandStateCase {
            kind: CommandKind::Stop,
            arg: None,
            allowed: &[
                "backlog",
                "ready",
                "running",
                "awaiting-approval",
                "blocked",
                "deploying",
            ],
            next: "stopped",
        },
        CommandStateCase {
            kind: CommandKind::Discard,
            arg: None,
            allowed: &[
                "backlog",
                "running",
                "awaiting-approval",
                "blocked",
                "ready",
                "stopped",
                "deploying",
            ],
            next: "discarded",
        },
        CommandStateCase {
            kind: CommandKind::Review,
            arg: None,
            allowed: &["ready", "done"],
            next: "same",
        },
        CommandStateCase {
            kind: CommandKind::Fix,
            arg: None,
            allowed: &["ready", "done"],
            next: "running",
        },
        CommandStateCase {
            kind: CommandKind::Improve,
            arg: None,
            allowed: &["backlog", "done"],
            next: "running",
        },
        CommandStateCase {
            kind: CommandKind::Deploy,
            arg: Some("confirm"),
            allowed: &["done"],
            next: "deploying",
        },
        CommandStateCase {
            kind: CommandKind::DeployConfirm,
            arg: None,
            allowed: &["deploying"],
            next: "done",
        },
    ];
    assert_eq!(cases.len(), 13);
    assert_eq!(CARD_STATES.len(), 9);

    for case in &cases {
        for state_name in CARD_STATES {
            let state = CardState::parse(state_name).expect("card state");
            let command = Command {
                kind: case.kind,
                arg: case.arg.map(str::to_string),
            };
            let intent = CardIntent::Command(command);
            let card = CardCursor {
                state,
                stage: Some(Stage::Spec),
            };
            let actual = card_intent_result_to_value(&apply_intent(&intent, &card));
            let arg_value = match case.arg {
                Some(arg) => json!(arg),
                None => Value::Null,
            };
            let expected = if case.allowed.contains(state_name) {
                let next_state = if case.next == "same" {
                    state_name
                } else {
                    case.next
                };
                let next_stage = if case.kind == CommandKind::Discard {
                    Value::Null
                } else {
                    json!("spec")
                };
                json!({
                    "ok": true,
                    "intent": {"kind": case.kind.as_str(), "arg": arg_value},
                    "from": {"state": state_name, "stage": "spec"},
                    "to": {"state": next_state, "stage": next_stage}
                })
            } else {
                json!({
                    "ok": false,
                    "intent": {"kind": case.kind.as_str(), "arg": arg_value},
                    "reason": format!(
                        "{} is not allowed in state {} (allowed: {})",
                        case.kind.as_str(),
                        state_name,
                        case.allowed.join(", ")
                    )
                })
            };
            assert_json_matches(
                &actual,
                &expected,
                &format!("state table {} in {}", case.kind.as_str(), state_name),
            );
        }
    }
}
