//! Pure spec/fake policy decisions used by the server shell inside `WriteTxn` and by read-only
//! fake planning helpers.

use crate::blind::validate_cas_token_shape;

/// Public event visibility classification for a card mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecEventVisibility {
    BlindPublic,
    Public,
}

/// Public event kind classification for a card mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecEventKind {
    StateTransition,
    Barrier,
    Reveal,
    Collective,
}

/// Classified event to be appended by the shell's single choke point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpecEventDecision {
    pub visibility: SpecEventVisibility,
    pub kind: SpecEventKind,
}

/// Pure classification of spec card actions. Internal blind mutations (`spec.score`,
/// `admin.quota`) return `None`: `cards.version` may advance without an event, and clients never
/// infer state from version gaps.
///
/// R6.3.2 A1 (classification by phase): `blind_round_open` is the shell's answer to "does the
/// card's latest spec round still lack its decision artifact?" evaluated inside the same
/// `WriteTxn`. `card.unblock` is `blind_public` only while that blind round is open and `public`
/// after the reveal; `spec.decision.rework` is always emitted right after the round-N decision was
/// revealed in the same transaction, so it is a public reveal (the next blind round has no public
/// event of its own until its barrier/decision).
pub fn classify_card_update_event(
    action: &str,
    blind_round_open: bool,
) -> Option<SpecEventDecision> {
    use SpecEventKind::{Barrier, Collective, Reveal, StateTransition};
    use SpecEventVisibility::{BlindPublic, Public};
    match action {
        "spec.score" | "admin.quota" => None,
        "spec.barrier" => Some(SpecEventDecision {
            visibility: BlindPublic,
            kind: Barrier,
        }),
        "spec.decision" => Some(SpecEventDecision {
            visibility: Public,
            kind: Reveal,
        }),
        "spec.decision.rework" => Some(SpecEventDecision {
            visibility: Public,
            kind: Reveal,
        }),
        "card.unblock" => Some(SpecEventDecision {
            visibility: if blind_round_open {
                BlindPublic
            } else {
                Public
            },
            kind: StateTransition,
        }),
        "card.stop" => Some(SpecEventDecision {
            visibility: Public,
            kind: StateTransition,
        }),
        "card.approve" => Some(SpecEventDecision {
            visibility: Public,
            kind: Collective,
        }),
        _ => Some(SpecEventDecision {
            visibility: Public,
            kind: StateTransition,
        }),
    }
}

/// Error returned by the pure CAS input decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecCasError {
    ExactlyOneRequired,
    InvalidTokenShape,
    BlindRequiresToken,
    NegativeVersion,
    VersionMismatch,
}

/// Pure CAS input selection: the shell still verifies the HMAC token with the injected blind
/// key and generates the new token, but the ordering/format/version rules are decided here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecCasDecision {
    VerifyToken,
    VerifyNumeric,
}

pub fn decide_spec_cas(
    blind: bool,
    token: Option<&str>,
    numeric: Option<i64>,
    card_version: i64,
) -> Result<SpecCasDecision, SpecCasError> {
    match (token, numeric) {
        (Some(_), Some(_)) | (None, None) => Err(SpecCasError::ExactlyOneRequired),
        (Some(token), None) => {
            if token.is_empty() || validate_cas_token_shape(token).is_err() {
                return Err(SpecCasError::InvalidTokenShape);
            }
            Ok(SpecCasDecision::VerifyToken)
        }
        (None, Some(version)) => {
            if blind {
                return Err(SpecCasError::BlindRequiresToken);
            }
            if version < 0 {
                return Err(SpecCasError::NegativeVersion);
            }
            if version != card_version {
                return Err(SpecCasError::VersionMismatch);
            }
            Ok(SpecCasDecision::VerifyNumeric)
        }
    }
}

/// Pure decision whether a spec stop must emit the synthetic stopped decision/reveal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopRevealDecision {
    InsertStoppedDecision,
    AlreadyDecided,
    NoRound,
}

pub fn decide_stop_reveal(
    has_snapshot: bool,
    has_round: bool,
    has_decision: bool,
) -> StopRevealDecision {
    if !has_snapshot || !has_round {
        StopRevealDecision::NoRound
    } else if has_decision {
        StopRevealDecision::AlreadyDecided
    } else {
        StopRevealDecision::InsertStoppedDecision
    }
}

/// Stage used to select the deterministic fake spec plan outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecExecutionStage {
    Producer,
    Review,
}

/// Pure outcome selection for a fake spec execution plan (defaults match the spec workflow).
pub fn decide_spec_execution_outcome(
    stage: SpecExecutionStage,
    producer_outcome: Option<&str>,
    review_outcome: Option<&str>,
) -> String {
    match stage {
        SpecExecutionStage::Producer => producer_outcome.unwrap_or("succeeded").to_string(),
        SpecExecutionStage::Review => review_outcome.unwrap_or("scored").to_string(),
    }
}

/// Typed settlement outcome for a legacy fake witness result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FakeResultDecision {
    Accepted,
    Failed,
    Forged,
}

/// Pure strict parsing of the legacy fake witness result; unknown/forged results never default
/// to accepted or failed.
pub fn decide_fake_result(dispatch_key: &str, result: &str) -> FakeResultDecision {
    match crate::outcome_from_result(dispatch_key, result) {
        Some(crate::FakeOutcome::Accepted) => FakeResultDecision::Accepted,
        Some(crate::FakeOutcome::Failed) => FakeResultDecision::Failed,
        None => FakeResultDecision::Forged,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_update_event_classification_preserves_blind_and_public_policy() {
        for open in [true, false] {
            for action in ["spec.score", "admin.quota"] {
                assert_eq!(classify_card_update_event(action, open), None);
            }
            let barrier = classify_card_update_event("spec.barrier", open).unwrap();
            assert_eq!(barrier.visibility, SpecEventVisibility::BlindPublic);
            assert_eq!(barrier.kind, SpecEventKind::Barrier);
            let reveal = classify_card_update_event("spec.decision", open).unwrap();
            assert_eq!(reveal.visibility, SpecEventVisibility::Public);
            assert_eq!(reveal.kind, SpecEventKind::Reveal);
            // A1: rework is the public reveal of round N (never blind).
            let rework = classify_card_update_event("spec.decision.rework", open).unwrap();
            assert_eq!(rework.visibility, SpecEventVisibility::Public);
            assert_eq!(rework.kind, SpecEventKind::Reveal);
            let stop = classify_card_update_event("card.stop", open).unwrap();
            assert_eq!(stop.visibility, SpecEventVisibility::Public);
            assert_eq!(stop.kind, SpecEventKind::StateTransition);
            let approve = classify_card_update_event("card.approve", open).unwrap();
            assert_eq!(approve.visibility, SpecEventVisibility::Public);
            assert_eq!(approve.kind, SpecEventKind::Collective);
            let other = classify_card_update_event("card.start", open).unwrap();
            assert_eq!(other.visibility, SpecEventVisibility::Public);
            assert_eq!(other.kind, SpecEventKind::StateTransition);
        }
        // A1: unblock follows the phase of the card's latest round.
        let blind = classify_card_update_event("card.unblock", true).unwrap();
        assert_eq!(blind.visibility, SpecEventVisibility::BlindPublic);
        assert_eq!(blind.kind, SpecEventKind::StateTransition);
        let public = classify_card_update_event("card.unblock", false).unwrap();
        assert_eq!(public.visibility, SpecEventVisibility::Public);
        assert_eq!(public.kind, SpecEventKind::StateTransition);
    }

    #[test]
    fn spec_cas_decision_enforces_exactly_one_shape_blind_and_version() {
        let token = format!("v1.{}", "a".repeat(64));
        assert_eq!(
            decide_spec_cas(false, None, None, 0),
            Err(SpecCasError::ExactlyOneRequired)
        );
        assert_eq!(
            decide_spec_cas(false, Some(&token), Some(0), 0),
            Err(SpecCasError::ExactlyOneRequired)
        );
        assert_eq!(
            decide_spec_cas(false, Some("bad"), None, 0),
            Err(SpecCasError::InvalidTokenShape)
        );
        assert_eq!(
            decide_spec_cas(false, Some(&token), None, 0),
            Ok(SpecCasDecision::VerifyToken)
        );
        assert_eq!(
            decide_spec_cas(true, None, Some(0), 0),
            Err(SpecCasError::BlindRequiresToken)
        );
        assert_eq!(
            decide_spec_cas(false, None, Some(-1), 0),
            Err(SpecCasError::NegativeVersion)
        );
        assert_eq!(
            decide_spec_cas(false, None, Some(2), 1),
            Err(SpecCasError::VersionMismatch)
        );
        assert_eq!(
            decide_spec_cas(false, None, Some(1), 1),
            Ok(SpecCasDecision::VerifyNumeric)
        );
    }

    #[test]
    fn stop_reveal_plan_outcome_and_fake_result_decisions_are_stable() {
        assert_eq!(
            decide_stop_reveal(true, true, false),
            StopRevealDecision::InsertStoppedDecision
        );
        assert_eq!(
            decide_stop_reveal(true, true, true),
            StopRevealDecision::AlreadyDecided
        );
        assert_eq!(
            decide_stop_reveal(false, true, false),
            StopRevealDecision::NoRound
        );
        assert_eq!(
            decide_spec_execution_outcome(SpecExecutionStage::Producer, Some("blocked"), Some("x")),
            "blocked"
        );
        assert_eq!(
            decide_spec_execution_outcome(SpecExecutionStage::Producer, None, Some("x")),
            "succeeded"
        );
        assert_eq!(
            decide_spec_execution_outcome(SpecExecutionStage::Review, Some("x"), Some("quota")),
            "quota"
        );
        assert_eq!(
            decide_spec_execution_outcome(SpecExecutionStage::Review, Some("x"), None),
            "scored"
        );
        let dk = crate::dispatch_key("card-1", 0);
        assert_eq!(
            decide_fake_result(&dk, &format!("fake:accepted:{dk}")),
            FakeResultDecision::Accepted
        );
        assert_eq!(
            decide_fake_result(&dk, &format!("fake:failed:{dk}")),
            FakeResultDecision::Failed
        );
        assert_eq!(decide_fake_result(&dk, "other"), FakeResultDecision::Forged);
    }
}
