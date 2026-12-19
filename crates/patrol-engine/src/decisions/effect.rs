//! Pure effect/witness policy decisions moved out of store/server policy paths.

/// Closed validation errors for the legacy fake witness fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessFieldError {
    MagicOrVersion,
    Bounds,
    DispatchKeyMismatch,
    DigestMismatch,
    ChecksumMismatch,
}

pub const FAKE_WITNESS_MAGIC: &str = "patrol-fake-effect-v1";
pub const FAKE_WITNESS_VERSION: u32 = 1;
pub const MAX_FAKE_WITNESS_DISPATCH_KEY_BYTES: usize = 512;
pub const MAX_FAKE_WITNESS_EXECUTION_ID_BYTES: usize = 256;
pub const MAX_FAKE_WITNESS_RESULT_BYTES: usize = 8192;

/// Borrowed witness fields for pure validation; adapter handles JSON/FS.
#[derive(Clone, Copy, Debug)]
pub struct FakeWitnessFields<'a> {
    pub version: u32,
    pub magic: &'a str,
    pub dispatch_key: &'a str,
    pub execution_id: &'a str,
    pub result: &'a str,
    pub result_sha256: &'a str,
    pub checksum: &'a str,
    pub expected_dispatch_key: &'a str,
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn fake_witness_result_sha256(result: &str) -> String {
    patrol_contracts::sha256_hex(result.as_bytes())
}

pub fn fake_witness_checksum(
    dispatch_key: &str,
    execution_id: &str,
    result: &str,
    result_sha256: &str,
) -> String {
    let material = format!(
        "{FAKE_WITNESS_MAGIC}\0{FAKE_WITNESS_VERSION}\0{dispatch_key}\0{execution_id}\0{result}\0{result_sha256}"
    );
    patrol_contracts::sha256_hex(material.as_bytes())
}

/// Pure validation used by the server witness adapter before accepting a final record.
pub fn validate_fake_witness(fields: &FakeWitnessFields<'_>) -> Result<(), WitnessFieldError> {
    if fields.version != FAKE_WITNESS_VERSION || fields.magic != FAKE_WITNESS_MAGIC {
        return Err(WitnessFieldError::MagicOrVersion);
    }
    if fields.dispatch_key.is_empty()
        || fields.dispatch_key.len() > MAX_FAKE_WITNESS_DISPATCH_KEY_BYTES
        || fields.execution_id.is_empty()
        || fields.execution_id.len() > MAX_FAKE_WITNESS_EXECUTION_ID_BYTES
        || fields.result.is_empty()
        || fields.result.len() > MAX_FAKE_WITNESS_RESULT_BYTES
    {
        return Err(WitnessFieldError::Bounds);
    }
    if fields.dispatch_key != fields.expected_dispatch_key {
        return Err(WitnessFieldError::DispatchKeyMismatch);
    }
    if !is_lower_hex_64(fields.result_sha256)
        || fields.result_sha256 != fake_witness_result_sha256(fields.result)
    {
        return Err(WitnessFieldError::DigestMismatch);
    }
    let expected = fake_witness_checksum(
        fields.dispatch_key,
        fields.execution_id,
        fields.result,
        fields.result_sha256,
    );
    if !is_lower_hex_64(fields.checksum) || fields.checksum != expected {
        return Err(WitnessFieldError::ChecksumMismatch);
    }
    Ok(())
}

/// Raw observation gathered by the shell witness adapter (filesystem metadata/read/parse).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessObservation {
    Absent,
    PresentValid,
    PresentInvalid,
    IoError,
}

/// Pure classification of an observed witness final path. Absent, forged/present-invalid and I/O
/// errors remain distinct; callers never turn I/O or forgery into absence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessClassification {
    Absent,
    Valid,
    Forged,
    IoError,
}

pub fn classify_witness(observation: WitnessObservation) -> WitnessClassification {
    match observation {
        WitnessObservation::Absent => WitnessClassification::Absent,
        WitnessObservation::PresentValid => WitnessClassification::Valid,
        WitnessObservation::PresentInvalid => WitnessClassification::Forged,
        WitnessObservation::IoError => WitnessClassification::IoError,
    }
}

/// Ledger observation when no window artifact exists yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeverOpenedLedgerObservation {
    Absent,
    Present,
    IoError,
}

/// Ledger observation after a window artifact exists (binding already validated by the store
/// observation adapter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenWindowLedgerObservation {
    Absent,
    Valid,
    Forged,
    IoError,
}

/// Pure observation supplied by the store adapter; no policy is decided in the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrictEffectObservation {
    NotStrict,
    OriginInvalid,
    WindowInvalid,
    NeverOpened(NeverOpenedLedgerObservation),
    WindowOpen(OpenWindowLedgerObservation),
}

/// Pure strict-effect recovery decision (same behavior as R2.1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrictRecoveryDecision {
    NotStrict,
    OriginInvalid,
    WindowInvalid,
    NeverOpenedAbsent,
    NeverOpenedLedgerPresent,
    NeverOpenedIo,
    WindowLedgerValid,
    WindowLedgerInvalid,
    WindowAbsent,
}

pub fn classify_strict_recovery(observation: StrictEffectObservation) -> StrictRecoveryDecision {
    match observation {
        StrictEffectObservation::NotStrict => StrictRecoveryDecision::NotStrict,
        StrictEffectObservation::OriginInvalid => StrictRecoveryDecision::OriginInvalid,
        StrictEffectObservation::WindowInvalid => StrictRecoveryDecision::WindowInvalid,
        StrictEffectObservation::NeverOpened(NeverOpenedLedgerObservation::Absent) => {
            StrictRecoveryDecision::NeverOpenedAbsent
        }
        StrictEffectObservation::NeverOpened(NeverOpenedLedgerObservation::Present) => {
            StrictRecoveryDecision::NeverOpenedLedgerPresent
        }
        StrictEffectObservation::NeverOpened(NeverOpenedLedgerObservation::IoError) => {
            StrictRecoveryDecision::NeverOpenedIo
        }
        StrictEffectObservation::WindowOpen(OpenWindowLedgerObservation::Valid) => {
            StrictRecoveryDecision::WindowLedgerValid
        }
        StrictEffectObservation::WindowOpen(OpenWindowLedgerObservation::Forged)
        | StrictEffectObservation::WindowOpen(OpenWindowLedgerObservation::IoError) => {
            StrictRecoveryDecision::WindowLedgerInvalid
        }
        StrictEffectObservation::WindowOpen(OpenWindowLedgerObservation::Absent) => {
            StrictRecoveryDecision::WindowAbsent
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_fields<'a>(
        dispatch_key: &'a str,
        execution_id: &'a str,
        result: &'a str,
        result_sha: &'a str,
        checksum: &'a str,
    ) -> FakeWitnessFields<'a> {
        FakeWitnessFields {
            version: FAKE_WITNESS_VERSION,
            magic: FAKE_WITNESS_MAGIC,
            dispatch_key,
            execution_id,
            result,
            result_sha256: result_sha,
            checksum,
            expected_dispatch_key: dispatch_key,
        }
    }

    #[test]
    fn witness_classification_keeps_absent_io_and_forged_distinct() {
        assert_eq!(
            classify_witness(WitnessObservation::Absent),
            WitnessClassification::Absent
        );
        assert_eq!(
            classify_witness(WitnessObservation::PresentValid),
            WitnessClassification::Valid
        );
        assert_eq!(
            classify_witness(WitnessObservation::PresentInvalid),
            WitnessClassification::Forged
        );
        assert_eq!(
            classify_witness(WitnessObservation::IoError),
            WitnessClassification::IoError
        );
    }

    #[test]
    fn fake_witness_validation_rejects_forgery_and_bounds() {
        let dk = "card-1:spec:a0:fake";
        let exec = "exec-1";
        let result = "fake:accepted:card-1:spec:a0:fake";
        let sha = fake_witness_result_sha256(result);
        let checksum = fake_witness_checksum(dk, exec, result, &sha);
        let valid = valid_fields(dk, exec, result, &sha, &checksum);
        assert_eq!(validate_fake_witness(&valid), Ok(()));

        let bad_sha = "0".repeat(64);
        let forged = valid_fields(dk, exec, result, &bad_sha, &checksum);
        assert_eq!(
            validate_fake_witness(&forged),
            Err(WitnessFieldError::DigestMismatch)
        );
        let forged = valid_fields(dk, exec, result, &sha, &bad_sha);
        assert_eq!(
            validate_fake_witness(&forged),
            Err(WitnessFieldError::ChecksumMismatch)
        );
        let forged = valid_fields(dk, exec, result, &sha, &checksum);
        assert_eq!(
            validate_fake_witness(&FakeWitnessFields {
                version: 2,
                ..forged
            }),
            Err(WitnessFieldError::MagicOrVersion)
        );
        assert_eq!(
            validate_fake_witness(&FakeWitnessFields {
                magic: "other",
                ..forged
            }),
            Err(WitnessFieldError::MagicOrVersion)
        );
        assert_eq!(
            validate_fake_witness(&FakeWitnessFields {
                expected_dispatch_key: "other",
                ..forged
            }),
            Err(WitnessFieldError::DispatchKeyMismatch)
        );
        let empty_result = "";
        let empty_sha = fake_witness_result_sha256(empty_result);
        let empty_checksum = fake_witness_checksum(dk, exec, empty_result, &empty_sha);
        assert_eq!(
            validate_fake_witness(&valid_fields(
                dk,
                exec,
                empty_result,
                &empty_sha,
                &empty_checksum
            )),
            Err(WitnessFieldError::Bounds)
        );
        let long = "x".repeat(MAX_FAKE_WITNESS_RESULT_BYTES + 1);
        let long_sha = fake_witness_result_sha256(&long);
        let long_checksum = fake_witness_checksum(dk, exec, &long, &long_sha);
        assert_eq!(
            validate_fake_witness(&valid_fields(dk, exec, &long, &long_sha, &long_checksum)),
            Err(WitnessFieldError::Bounds)
        );
    }

    #[test]
    fn strict_recovery_classification_covers_absent_io_forged_and_valid() {
        use NeverOpenedLedgerObservation::{Absent, IoError, Present};
        use OpenWindowLedgerObservation::{Absent as WindowAbsent, Forged, Valid};
        assert_eq!(
            classify_strict_recovery(StrictEffectObservation::NotStrict),
            StrictRecoveryDecision::NotStrict
        );
        assert_eq!(
            classify_strict_recovery(StrictEffectObservation::OriginInvalid),
            StrictRecoveryDecision::OriginInvalid
        );
        assert_eq!(
            classify_strict_recovery(StrictEffectObservation::WindowInvalid),
            StrictRecoveryDecision::WindowInvalid
        );
        assert_eq!(
            classify_strict_recovery(StrictEffectObservation::NeverOpened(Absent)),
            StrictRecoveryDecision::NeverOpenedAbsent
        );
        assert_eq!(
            classify_strict_recovery(StrictEffectObservation::NeverOpened(Present)),
            StrictRecoveryDecision::NeverOpenedLedgerPresent
        );
        assert_eq!(
            classify_strict_recovery(StrictEffectObservation::NeverOpened(IoError)),
            StrictRecoveryDecision::NeverOpenedIo
        );
        assert_eq!(
            classify_strict_recovery(StrictEffectObservation::WindowOpen(Valid)),
            StrictRecoveryDecision::WindowLedgerValid
        );
        assert_eq!(
            classify_strict_recovery(StrictEffectObservation::WindowOpen(Forged)),
            StrictRecoveryDecision::WindowLedgerInvalid
        );
        assert_eq!(
            classify_strict_recovery(StrictEffectObservation::WindowOpen(
                OpenWindowLedgerObservation::IoError
            )),
            StrictRecoveryDecision::WindowLedgerInvalid
        );
        assert_eq!(
            classify_strict_recovery(StrictEffectObservation::WindowOpen(WindowAbsent)),
            StrictRecoveryDecision::WindowAbsent
        );
    }
}
