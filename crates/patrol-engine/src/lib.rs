//! Deterministic fake engine core (pure: no SQLite, filesystem, network, tokio or clock).
//!
//! The server orchestrates durable transactions and the external create-only witness; this crate
//! only defines the fake spec constants, deterministic attempt/dispatch-key derivation and the
//! deterministic accepted/failed plan (result, revision and digests).
#![forbid(unsafe_code)]

pub use patrol_contracts as contracts;

pub mod blind;
pub mod catalog;
mod catalog_data;
pub mod clock;
pub mod decisions;
pub mod events;
pub mod runtime;
pub mod trace_ids;

/// Fake harness identifier stored in `executions.harness`.
pub const FAKE_HARNESS: &str = "fake";
/// Fake model identifier stored in `executions.model`.
pub const FAKE_MODEL: &str = "fake";
/// Single fake stage (`spec`); fake constants fit the frozen schema CHECKs.
pub const FAKE_STAGE: &str = "spec";
/// Initial attempt number; retry/restart derives `max existing attempt + 1`.
pub const FAKE_INITIAL_ATTEMPT: i64 = 0;
/// Single fake slot identifier stored in `executions.slot`.
pub const FAKE_SLOT: &str = "fake";
/// Outbox effect type for the fake engine.
pub const FAKE_EFFECT_TYPE: &str = "fake";
/// Checkpoint order after claim: each transition is its own commit; the external witness is
/// published after `running` and before `collecting`.
pub const FAKE_STEPS: [&str; 4] = ["creating", "provisioning", "running", "collecting"];
/// Deterministic payload field selecting the failed terminal branch on every attempt when its
/// top-level JSON value is the string `"failed"`.
pub const FAILED_PAYLOAD_FIELD: &str = "fake_outcome";
/// Deterministic payload field selecting the failed branch only for the exact integer attempt
/// number, e.g. `{"fake_fail_attempt":0}` fails attempt 0 and lets retry attempt 1 succeed.
pub const FAILED_ATTEMPT_FIELD: &str = "fake_fail_attempt";

/// Terminal outcome of the deterministic fake plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FakeOutcome {
    Accepted,
    Failed,
}

impl FakeOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            FakeOutcome::Accepted => "accepted",
            FakeOutcome::Failed => "failed",
        }
    }
}

/// Deterministic fake result and digests derived from `dispatch_key` and the card payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakePlan {
    pub outcome: FakeOutcome,
    pub result: String,
    pub revision: String,
    pub revision_sha256: String,
    pub digest: String,
}

/// Next attempt for a new execution: max existing attempt for the card/stage + 1, or 0 when none
/// exist. Returns `None` on negative input or i64 overflow instead of panicking.
pub fn next_attempt(max_existing: Option<i64>) -> Option<i64> {
    match max_existing {
        None => Some(FAKE_INITIAL_ATTEMPT),
        Some(value) if value < 0 => None,
        Some(value) => value.checked_add(1),
    }
}

/// Stable dispatch key `<card_id>:spec:a<attempt>:fake` (UNIQUE in executions and outbox).
pub fn dispatch_key(card_id: &str, attempt: i64) -> String {
    format!("{card_id}:{FAKE_STAGE}:a{attempt}:{FAKE_SLOT}")
}

/// Canonical fake result string for a validated dispatch key/outcome.
pub fn result_for(dispatch_key: &str, outcome: FakeOutcome) -> String {
    format!("fake:{}:{dispatch_key}", outcome.as_str())
}

/// Strictly parse a validated witness result (`fake:accepted:<dispatch_key>` or
/// `fake:failed:<dispatch_key>`). Any other result string is rejected so recovery never guesses
/// the terminal branch from status or defaults.
pub fn outcome_from_result(dispatch_key: &str, result: &str) -> Option<FakeOutcome> {
    [FakeOutcome::Accepted, FakeOutcome::Failed]
        .into_iter()
        .find(|outcome| result == result_for(dispatch_key, *outcome))
}

/// Deterministic fake plan: accepted by default; card payload containing the exact canonical
/// trigger `"fake_outcome":"failed"` selects the failed terminal branch. `result` is
/// `fake:<outcome>:<dispatch_key>`, `revision` is the dispatch key, `revision_sha256` is
/// SHA-256(revision) and `digest` is SHA-256(result).
fn dispatch_attempt(dispatch_key: &str) -> Option<i64> {
    let rest = dispatch_key.strip_suffix(":fake")?;
    let marker = rest.rfind(":a")?;
    rest.get(marker + 2..)?.parse::<i64>().ok()
}

fn payload_triggers(card_payload: &str, attempt: Option<i64>) -> (bool, bool) {
    let Ok(value) = patrol_contracts::parse_json_value(card_payload) else {
        return (false, false);
    };
    let Some(entries) = value.as_object() else {
        return (false, false);
    };
    let mut outcome_failed = false;
    let mut attempt_failed = false;
    for (key, value) in entries {
        if key == FAILED_PAYLOAD_FIELD {
            if matches!(value, patrol_kernel::Value::String(text) if text == "failed") {
                outcome_failed = true;
            }
        } else if key == FAILED_ATTEMPT_FIELD {
            let matched = match value {
                patrol_kernel::Value::Number(patrol_kernel::Number::Integer(number)) => {
                    Some(*number) == attempt
                }
                patrol_kernel::Value::Number(patrol_kernel::Number::Float(number)) => {
                    number.is_finite()
                        && number.fract() == 0.0
                        && attempt.is_some_and(|attempt| *number == attempt as f64)
                }
                _ => false,
            };
            if matched {
                attempt_failed = true;
            }
        }
    }
    (outcome_failed, attempt_failed)
}

pub fn plan(dispatch_key: &str, card_payload: &str) -> FakePlan {
    let attempt = dispatch_attempt(dispatch_key);
    let (outcome_failed, attempt_failed) = payload_triggers(card_payload, attempt);
    let outcome = if outcome_failed || attempt_failed {
        FakeOutcome::Failed
    } else {
        FakeOutcome::Accepted
    };
    let revision = dispatch_key.to_string();
    let revision_sha256 = patrol_contracts::sha256_hex(revision.as_bytes());
    let result = result_for(dispatch_key, outcome);
    let digest = patrol_contracts::sha256_hex(result.as_bytes());
    FakePlan {
        outcome,
        result,
        revision,
        revision_sha256,
        digest,
    }
}

/// Fake harness/model/stage/slot constants bundled for callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FakeSpec;

impl FakeSpec {
    pub const HARNESS: &'static str = FAKE_HARNESS;
    pub const MODEL: &'static str = FAKE_MODEL;
    pub const STAGE: &'static str = FAKE_STAGE;
    pub const SLOT: &'static str = FAKE_SLOT;
    pub const INITIAL_ATTEMPT: i64 = FAKE_INITIAL_ATTEMPT;
    pub const EFFECT_TYPE: &'static str = FAKE_EFFECT_TYPE;
    pub const STEPS: [&'static str; 4] = FAKE_STEPS;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_frozen_schema_and_steps_are_deterministic() {
        assert_eq!(FakeSpec::HARNESS, "fake");
        assert_eq!(FakeSpec::MODEL, "fake");
        assert_eq!(FakeSpec::STAGE, "spec");
        assert_eq!(FakeSpec::SLOT, "fake");
        assert_eq!(FakeSpec::INITIAL_ATTEMPT, 0);
        assert_eq!(FakeSpec::EFFECT_TYPE, "fake");
        assert_eq!(
            FakeSpec::STEPS,
            ["creating", "provisioning", "running", "collecting"]
        );
    }

    #[test]
    fn attempt_dispatch_key_plan_and_digests_are_pure_and_deterministic() {
        assert_eq!(next_attempt(None), Some(0));
        assert_eq!(next_attempt(Some(0)), Some(1));
        assert_eq!(next_attempt(Some(41)), Some(42));
        assert_eq!(next_attempt(Some(-1)), None);
        assert_eq!(next_attempt(Some(i64::MAX)), None);
        assert_eq!(dispatch_key("card_abc", 0), "card_abc:spec:a0:fake");
        assert_eq!(dispatch_key("card_abc", 3), "card_abc:spec:a3:fake");

        let key = dispatch_key("card_abc", 2);
        assert_eq!(
            outcome_from_result(&key, &result_for(&key, FakeOutcome::Accepted)),
            Some(FakeOutcome::Accepted)
        );
        assert_eq!(
            outcome_from_result(&key, &result_for(&key, FakeOutcome::Failed)),
            Some(FakeOutcome::Failed)
        );
        assert_eq!(outcome_from_result(&key, "result"), None);
        assert_eq!(outcome_from_result(&key, "fake:accepted:other"), None);
        assert_eq!(
            outcome_from_result(&key, &format!("fake:failed:{key}:extra")),
            None
        );
        let accepted = plan(&key, "{}");
        let accepted_again = plan(&key, "{}");
        assert_eq!(accepted, accepted_again);
        assert_eq!(accepted.outcome, FakeOutcome::Accepted);
        assert_eq!(accepted.revision, key);
        assert_eq!(accepted.result, format!("fake:accepted:{key}"));
        assert_eq!(
            accepted.revision_sha256,
            patrol_contracts::sha256_hex(key.as_bytes())
        );
        assert_eq!(
            accepted.digest,
            patrol_contracts::sha256_hex(accepted.result.as_bytes())
        );

        let failed = plan(&key, r#"{"fake_outcome":"failed"}"#);
        assert_eq!(failed.outcome, FakeOutcome::Failed);
        assert_eq!(failed.result, format!("fake:failed:{key}"));
        assert_ne!(failed.digest, accepted.digest);
        assert_eq!(
            failed.digest,
            patrol_contracts::sha256_hex(failed.result.as_bytes())
        );
        // Parsed top-level JSON fields: whitespace/key order are fine, strings/nested keys are not.
        assert_eq!(
            plan(&key, r#"{"fake_outcome": "failed"}"#).outcome,
            FakeOutcome::Failed
        );
        assert_eq!(
            plan(&key, r#"{"x":"fake:failed"}"#).outcome,
            FakeOutcome::Accepted
        );
        assert_eq!(
            plan(&key, r#"{"x":{"fake_outcome":"failed"}}"#).outcome,
            FakeOutcome::Accepted
        );
        assert_eq!(
            plan(&key, r#"{"fake_outcome":true}"#).outcome,
            FakeOutcome::Accepted
        );
        assert_eq!(plan(&key, "not json").outcome, FakeOutcome::Accepted);
        assert_eq!(
            plan(&key, r#"{"fake_fail_attempt":2}"#).outcome,
            FakeOutcome::Failed
        );
        let retry_key = dispatch_key("card_abc", 3);
        assert_eq!(
            plan(&retry_key, r#"{"fake_fail_attempt":0}"#).outcome,
            FakeOutcome::Accepted
        );
        assert_eq!(
            plan(&retry_key, r#"{"fake_fail_attempt":3}"#).outcome,
            FakeOutcome::Failed
        );
        // Exact numeric field match: attempt 1 must not match "10" by prefix; strings do not match.
        let attempt_one_key = dispatch_key("card_abc", 1);
        assert_eq!(
            plan(&attempt_one_key, r#"{"fake_fail_attempt":10}"#).outcome,
            FakeOutcome::Accepted
        );
        assert_eq!(
            plan(&attempt_one_key, r#"{"fake_fail_attempt":1}"#).outcome,
            FakeOutcome::Failed
        );
        assert_eq!(
            plan(&attempt_one_key, r#"{"fake_fail_attempt":"1"}"#).outcome,
            FakeOutcome::Accepted
        );
        let attempt_ten_key = dispatch_key("card_abc", 10);
        assert_eq!(
            plan(&attempt_ten_key, r#"{"fake_fail_attempt":10}"#).outcome,
            FakeOutcome::Failed
        );
    }
}
