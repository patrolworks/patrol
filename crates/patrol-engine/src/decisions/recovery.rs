//! Pure recovery policy decisions: strict effect states and legacy fake execution/witness
//! combinations map to closed actions/reasons; the shell still performs all SQLite writes,
//! audit ids, strict proof revalidation and witness I/O.

use super::effect::{StrictRecoveryDecision, WitnessClassification};

/// Closed strict-recovery uncertain reason mapped to the existing audit reason codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrictUncertainReason {
    RestoreQuarantined,
    OriginInvalid,
    WindowInvalid,
    UnexpectedLedger,
    LedgerIndeterminate,
    WitnessMissing,
    WitnessIndeterminate,
    EffectStateInvalid,
}

impl StrictUncertainReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            StrictUncertainReason::RestoreQuarantined => "restore_quarantined",
            StrictUncertainReason::OriginInvalid => "origin_invalid",
            StrictUncertainReason::WindowInvalid => "window_invalid",
            StrictUncertainReason::UnexpectedLedger => "unexpected_ledger",
            StrictUncertainReason::LedgerIndeterminate => "ledger_indeterminate",
            StrictUncertainReason::WitnessMissing => "witness_missing",
            StrictUncertainReason::WitnessIndeterminate => "witness_indeterminate",
            StrictUncertainReason::EffectStateInvalid => "effect_state_invalid",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrictPendingDecision {
    Skip,
    Uncertain(StrictUncertainReason),
}

pub fn decide_pending_strict_recovery(
    restore_quarantined: bool,
    decision: StrictRecoveryDecision,
) -> StrictPendingDecision {
    if restore_quarantined {
        return StrictPendingDecision::Uncertain(StrictUncertainReason::RestoreQuarantined);
    }
    match decision {
        StrictRecoveryDecision::NeverOpenedAbsent => StrictPendingDecision::Skip,
        _ => StrictPendingDecision::Uncertain(StrictUncertainReason::EffectStateInvalid),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrictClaimedDecision {
    Requeue,
    ConfirmAndSettle,
    Skip,
    Uncertain(StrictUncertainReason),
}

pub fn decide_claimed_strict_recovery(
    restore_quarantined: bool,
    decision: StrictRecoveryDecision,
    boot: bool,
    lease_expired: bool,
) -> StrictClaimedDecision {
    if restore_quarantined {
        return StrictClaimedDecision::Uncertain(StrictUncertainReason::RestoreQuarantined);
    }
    match decision {
        StrictRecoveryDecision::NeverOpenedAbsent => {
            if boot || lease_expired {
                StrictClaimedDecision::Requeue
            } else {
                StrictClaimedDecision::Skip
            }
        }
        StrictRecoveryDecision::WindowLedgerValid => StrictClaimedDecision::ConfirmAndSettle,
        StrictRecoveryDecision::NotStrict => StrictClaimedDecision::Skip,
        StrictRecoveryDecision::OriginInvalid => {
            StrictClaimedDecision::Uncertain(StrictUncertainReason::OriginInvalid)
        }
        StrictRecoveryDecision::WindowInvalid => {
            StrictClaimedDecision::Uncertain(StrictUncertainReason::WindowInvalid)
        }
        StrictRecoveryDecision::NeverOpenedLedgerPresent => {
            StrictClaimedDecision::Uncertain(StrictUncertainReason::UnexpectedLedger)
        }
        StrictRecoveryDecision::NeverOpenedIo => {
            StrictClaimedDecision::Uncertain(StrictUncertainReason::LedgerIndeterminate)
        }
        StrictRecoveryDecision::WindowAbsent => {
            StrictClaimedDecision::Uncertain(StrictUncertainReason::WitnessMissing)
        }
        StrictRecoveryDecision::WindowLedgerInvalid => {
            StrictClaimedDecision::Uncertain(StrictUncertainReason::WitnessIndeterminate)
        }
    }
}

/// Phase of a legacy fake execution relevant to recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyRecoveryPhase {
    PreRun,
    Running,
    Collecting,
    Accepted,
    Failed,
    Cancelled,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyRecoveryReason {
    WitnessMissing,
    WitnessIndeterminate,
}

impl LegacyRecoveryReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            LegacyRecoveryReason::WitnessMissing => "witness_missing",
            LegacyRecoveryReason::WitnessIndeterminate => "witness_indeterminate",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyRecoveryDecision {
    RequeueStaleClaim,
    RequeueWitnessAbsent,
    SettleValidWitness,
    MarkUncertain(LegacyRecoveryReason),
    MarkOutboxUncertain,
    CloseOutbox,
}

pub fn decide_legacy_recovery(
    phase: LegacyRecoveryPhase,
    witness: WitnessClassification,
) -> LegacyRecoveryDecision {
    match phase {
        LegacyRecoveryPhase::PreRun => LegacyRecoveryDecision::RequeueStaleClaim,
        LegacyRecoveryPhase::Running => match witness {
            WitnessClassification::Absent => LegacyRecoveryDecision::RequeueWitnessAbsent,
            WitnessClassification::Valid => LegacyRecoveryDecision::SettleValidWitness,
            WitnessClassification::Forged | WitnessClassification::IoError => {
                LegacyRecoveryDecision::MarkUncertain(LegacyRecoveryReason::WitnessIndeterminate)
            }
        },
        LegacyRecoveryPhase::Collecting => match witness {
            WitnessClassification::Valid => LegacyRecoveryDecision::SettleValidWitness,
            WitnessClassification::Absent => {
                LegacyRecoveryDecision::MarkUncertain(LegacyRecoveryReason::WitnessMissing)
            }
            WitnessClassification::Forged | WitnessClassification::IoError => {
                LegacyRecoveryDecision::MarkUncertain(LegacyRecoveryReason::WitnessIndeterminate)
            }
        },
        LegacyRecoveryPhase::Accepted
        | LegacyRecoveryPhase::Failed
        | LegacyRecoveryPhase::Cancelled => LegacyRecoveryDecision::CloseOutbox,
        LegacyRecoveryPhase::Uncertain => LegacyRecoveryDecision::MarkOutboxUncertain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decisions::effect::{
        NeverOpenedLedgerObservation, OpenWindowLedgerObservation, StrictEffectObservation,
    };

    #[test]
    fn pending_and_claimed_strict_decisions_preserve_r213_matrix() {
        use StrictRecoveryDecision::*;
        assert_eq!(
            decide_pending_strict_recovery(true, NotStrict),
            StrictPendingDecision::Uncertain(StrictUncertainReason::RestoreQuarantined)
        );
        assert_eq!(
            decide_pending_strict_recovery(false, NeverOpenedAbsent),
            StrictPendingDecision::Skip
        );
        assert_eq!(
            decide_pending_strict_recovery(false, WindowLedgerValid),
            StrictPendingDecision::Uncertain(StrictUncertainReason::EffectStateInvalid)
        );
        assert_eq!(
            decide_claimed_strict_recovery(true, WindowLedgerValid, true, true),
            StrictClaimedDecision::Uncertain(StrictUncertainReason::RestoreQuarantined)
        );
        assert_eq!(
            decide_claimed_strict_recovery(false, NeverOpenedAbsent, true, false),
            StrictClaimedDecision::Requeue
        );
        assert_eq!(
            decide_claimed_strict_recovery(false, NeverOpenedAbsent, false, true),
            StrictClaimedDecision::Requeue
        );
        assert_eq!(
            decide_claimed_strict_recovery(false, NeverOpenedAbsent, false, false),
            StrictClaimedDecision::Skip
        );
        assert_eq!(
            decide_claimed_strict_recovery(false, WindowLedgerValid, false, false),
            StrictClaimedDecision::ConfirmAndSettle
        );
        for (decision, reason) in [
            (OriginInvalid, StrictUncertainReason::OriginInvalid),
            (WindowInvalid, StrictUncertainReason::WindowInvalid),
            (
                NeverOpenedLedgerPresent,
                StrictUncertainReason::UnexpectedLedger,
            ),
            (NeverOpenedIo, StrictUncertainReason::LedgerIndeterminate),
            (WindowAbsent, StrictUncertainReason::WitnessMissing),
            (
                WindowLedgerInvalid,
                StrictUncertainReason::WitnessIndeterminate,
            ),
        ] {
            assert_eq!(
                decide_claimed_strict_recovery(false, decision, true, true),
                StrictClaimedDecision::Uncertain(reason)
            );
        }
        assert_eq!(reason_text(), "restore_quarantined");
    }

    fn reason_text() -> &'static str {
        StrictUncertainReason::RestoreQuarantined.as_str()
    }

    #[test]
    fn pending_strict_decision_exhaustive_table_covers_every_variant() {
        use StrictRecoveryDecision::*;
        let all = [
            NotStrict,
            OriginInvalid,
            WindowInvalid,
            NeverOpenedAbsent,
            NeverOpenedLedgerPresent,
            NeverOpenedIo,
            WindowLedgerValid,
            WindowLedgerInvalid,
            WindowAbsent,
        ];
        for decision in all {
            assert_eq!(
                decide_pending_strict_recovery(true, decision),
                StrictPendingDecision::Uncertain(StrictUncertainReason::RestoreQuarantined),
                "restore quarantined must dominate {decision:?}"
            );
            let expected = if decision == NeverOpenedAbsent {
                StrictPendingDecision::Skip
            } else {
                StrictPendingDecision::Uncertain(StrictUncertainReason::EffectStateInvalid)
            };
            assert_eq!(
                decide_pending_strict_recovery(false, decision),
                expected,
                "pending decision mismatch for {decision:?}"
            );
        }
    }

    #[test]
    fn strict_classification_feeds_claimed_decision_end_to_end() {
        let decision = crate::decisions::effect::classify_strict_recovery(
            StrictEffectObservation::NeverOpened(NeverOpenedLedgerObservation::IoError),
        );
        assert_eq!(
            decide_claimed_strict_recovery(false, decision, true, true),
            StrictClaimedDecision::Uncertain(StrictUncertainReason::LedgerIndeterminate)
        );
        let decision = crate::decisions::effect::classify_strict_recovery(
            StrictEffectObservation::WindowOpen(OpenWindowLedgerObservation::Forged),
        );
        assert_eq!(
            decide_claimed_strict_recovery(false, decision, true, true),
            StrictClaimedDecision::Uncertain(StrictUncertainReason::WitnessIndeterminate)
        );
    }

    #[test]
    fn legacy_recovery_decision_matrix_distinguishes_absent_io_and_forged() {
        use LegacyRecoveryDecision::*;
        use LegacyRecoveryPhase::*;
        use WitnessClassification::*;
        assert_eq!(decide_legacy_recovery(PreRun, Forged), RequeueStaleClaim);
        assert_eq!(
            decide_legacy_recovery(Running, Absent),
            RequeueWitnessAbsent
        );
        assert_eq!(decide_legacy_recovery(Running, Valid), SettleValidWitness);
        for witness in [Forged, IoError] {
            assert_eq!(
                decide_legacy_recovery(Running, witness),
                MarkUncertain(LegacyRecoveryReason::WitnessIndeterminate)
            );
            assert_eq!(
                decide_legacy_recovery(Collecting, witness),
                MarkUncertain(LegacyRecoveryReason::WitnessIndeterminate)
            );
        }
        assert_eq!(
            decide_legacy_recovery(Collecting, Absent),
            MarkUncertain(LegacyRecoveryReason::WitnessMissing)
        );
        assert_eq!(
            decide_legacy_recovery(Collecting, Valid),
            SettleValidWitness
        );
        for phase in [Accepted, Failed, Cancelled] {
            assert_eq!(decide_legacy_recovery(phase, Absent), CloseOutbox);
        }
        assert_eq!(
            decide_legacy_recovery(Uncertain, Valid),
            MarkOutboxUncertain
        );
        assert_eq!(
            LegacyRecoveryReason::WitnessMissing.as_str(),
            "witness_missing"
        );
        assert_eq!(
            LegacyRecoveryReason::WitnessIndeterminate.as_str(),
            "witness_indeterminate"
        );
    }
}
