//! Atomic create-only fake-effect witness under `state_dir/fake-effects/`.
//!
//! Final file name is `sha256(dispatch_key)` (64 lowercase hex); publication writes a complete
//! JSON record to a `.tmp-*` 0600 file (fsync), hard-links it to the final path (atomic
//! create-only), fsyncs the directory and removes the temp. Final files are never edited.
//! Classification distinguishes proven absent (temps don't count), valid, and indeterminate
//! (any present unreadable/invalid/truncated/hard-linked/symlink final).

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::hooks::{EngineHooks, HookAction};

pub const EFFECTS_DIRNAME: &str = "fake-effects";
pub const RECORD_MAGIC: &str = patrol_engine::decisions::effect::FAKE_WITNESS_MAGIC;
pub const RECORD_VERSION: u32 = patrol_engine::decisions::effect::FAKE_WITNESS_VERSION;
pub const MAX_RECORD_BYTES: u64 = 64 * 1024;

#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64"
    ))
))]
compile_error!("unsupported Linux architecture for witness O_NOFOLLOW");
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("unsupported target OS for witness");

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WitnessError {
    Io,
    InvalidDirectory,
    InvalidTemporary,
    InvalidRecord,
}

impl std::fmt::Display for WitnessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WitnessError::Io => write!(f, "witness I/O failed"),
            WitnessError::InvalidDirectory => write!(f, "witness directory invalid"),
            WitnessError::InvalidTemporary => {
                write!(f, "invalid temporary witness entry in fake-effects")
            }
            WitnessError::InvalidRecord => write!(f, "witness record invalid"),
        }
    }
}

impl std::error::Error for WitnessError {}

/// Durable fake effect record persisted once per dispatch key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessRecord {
    pub version: u32,
    pub magic: String,
    pub dispatch_key: String,
    pub execution_id: String,
    pub result: String,
    pub result_sha256: String,
    pub checksum: String,
}

/// Classification of a witness final path. Absent means the final path does not exist (residual
/// temps are ignored); Indeterminate means a final entry exists but is not a valid record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WitnessState {
    Absent,
    Valid(WitnessRecord),
    Indeterminate,
}

/// Pure engine classification plus the parsed valid record (if Valid).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessDecision {
    pub classification: patrol_engine::decisions::effect::WitnessClassification,
    pub record: Option<WitnessRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    Published(WitnessRecord),
    ExistingValid(WitnessRecord),
    Indeterminate,
    Aborted,
}

/// Outcome of publishing/verifying the closed v2 ledger bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishOutcomeV2 {
    Published,
    ExistingValid,
    Indeterminate,
    Aborted,
}

fn record_checksum(
    dispatch_key: &str,
    execution_id: &str,
    result: &str,
    result_sha256: &str,
) -> String {
    patrol_engine::decisions::effect::fake_witness_checksum(
        dispatch_key,
        execution_id,
        result,
        result_sha256,
    )
}

impl WitnessRecord {
    pub fn new(dispatch_key: &str, execution_id: &str, result: &str) -> Self {
        let result_sha256 = patrol_engine::decisions::effect::fake_witness_result_sha256(result);
        let checksum = record_checksum(dispatch_key, execution_id, result, &result_sha256);
        Self {
            version: RECORD_VERSION,
            magic: RECORD_MAGIC.to_string(),
            dispatch_key: dispatch_key.to_string(),
            execution_id: execution_id.to_string(),
            result: result.to_string(),
            result_sha256,
            checksum,
        }
    }

    pub fn is_valid_for(&self, expected_dispatch_key: &str) -> bool {
        let fields = patrol_engine::decisions::effect::FakeWitnessFields {
            version: self.version,
            magic: &self.magic,
            dispatch_key: &self.dispatch_key,
            execution_id: &self.execution_id,
            result: &self.result,
            result_sha256: &self.result_sha256,
            checksum: &self.checksum,
            expected_dispatch_key,
        };
        patrol_engine::decisions::effect::validate_fake_witness(&fields).is_ok()
    }
}

#[derive(Clone, Debug)]
pub struct EffectWitness {
    state_dir: PathBuf,
    uid: u32,
}

impl EffectWitness {
    pub fn new(state_dir: &Path, uid: u32) -> Self {
        Self {
            state_dir: state_dir.to_path_buf(),
            uid,
        }
    }

    pub fn dir(&self) -> PathBuf {
        self.state_dir.join(EFFECTS_DIRNAME)
    }

    pub fn final_path(&self, dispatch_key: &str) -> PathBuf {
        self.dir()
            .join(patrol_store::sha256_hex(dispatch_key.as_bytes()))
    }

    fn validate_state_dir(&self) -> Result<(), WitnessError> {
        let meta =
            fs::symlink_metadata(&self.state_dir).map_err(|_| WitnessError::InvalidDirectory)?;
        if meta.file_type().is_symlink()
            || !meta.is_dir()
            || meta.permissions().mode() & 0o777 != 0o700
            || meta.uid() != self.uid
        {
            return Err(WitnessError::InvalidDirectory);
        }
        Ok(())
    }

    fn validate_dir_meta(&self, path: &Path) -> Result<(), WitnessError> {
        let meta = fs::symlink_metadata(path).map_err(|_| WitnessError::InvalidDirectory)?;
        if meta.file_type().is_symlink()
            || !meta.is_dir()
            || meta.permissions().mode() & 0o777 != 0o700
            || meta.uid() != self.uid
        {
            return Err(WitnessError::InvalidDirectory);
        }
        Ok(())
    }

    fn ensure_dir(&self) -> Result<PathBuf, WitnessError> {
        self.validate_state_dir()?;
        let dir = self.dir();
        match fs::symlink_metadata(&dir) {
            Ok(_) => self.validate_dir_meta(&dir)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = DirBuilder::new();
                builder.mode(0o700);
                match builder.create(&dir) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(_) => return Err(WitnessError::Io),
                }
                self.validate_dir_meta(&dir)?;
            }
            Err(_) => return Err(WitnessError::InvalidDirectory),
        }
        Ok(dir)
    }

    /// Clean residual `.tmp-*` files at boot under `patrol.lock` before classifying finals.
    /// Returns the number of temp files removed; an absent effects dir is already clean.
    pub fn cleanup_temps(&self) -> Result<usize, WitnessError> {
        self.validate_state_dir()?;
        let dir = self.dir();
        match fs::symlink_metadata(&dir) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(_) => return Err(WitnessError::InvalidDirectory),
        }
        self.validate_dir_meta(&dir)?;
        let mut removed = 0usize;
        let entries = fs::read_dir(&dir).map_err(|_| WitnessError::InvalidDirectory)?;
        for entry in entries {
            let entry = entry.map_err(|_| WitnessError::Io)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if !name.starts_with(".tmp-") {
                continue;
            }
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|_| WitnessError::Io)?;
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.uid() != self.uid
                || meta.permissions().mode() & 0o777 != 0o600
            {
                return Err(WitnessError::InvalidTemporary);
            }
            fs::remove_file(&path).map_err(|_| WitnessError::Io)?;
            removed += 1;
        }
        if removed > 0 {
            let dir_file = File::open(&dir).map_err(|_| WitnessError::Io)?;
            dir_file.sync_all().map_err(|_| WitnessError::Io)?;
        }
        Ok(removed)
    }

    /// Classify the final witness path using the pure engine classification (Absent vs forged
    /// vs I/O error) and return the parsed valid record when applicable.
    pub fn classify_decision(&self, dispatch_key: &str) -> WitnessDecision {
        use patrol_engine::decisions::effect::{
            classify_witness, WitnessClassification, WitnessObservation,
        };
        let observation = |classification: WitnessClassification| WitnessDecision {
            classification,
            record: None,
        };
        if self.validate_state_dir().is_err() {
            return observation(classify_witness(WitnessObservation::IoError));
        }
        let dir = self.dir();
        match fs::symlink_metadata(&dir) {
            Ok(_) => {
                if self.validate_dir_meta(&dir).is_err() {
                    return observation(classify_witness(WitnessObservation::IoError));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return observation(classify_witness(WitnessObservation::Absent));
            }
            Err(_) => return observation(classify_witness(WitnessObservation::IoError)),
        }
        let path = self.final_path(dispatch_key);
        let before = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return observation(classify_witness(WitnessObservation::Absent));
            }
            Err(_) => return observation(classify_witness(WitnessObservation::IoError)),
        };
        if before.file_type().is_symlink()
            || !before.is_file()
            || before.permissions().mode() & 0o777 != 0o600
            || before.uid() != self.uid
            || before.nlink() != 1
            || before.len() > MAX_RECORD_BYTES
        {
            return observation(classify_witness(WitnessObservation::PresentInvalid));
        }
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(&path)
        {
            Ok(file) => file,
            Err(_) => return observation(classify_witness(WitnessObservation::IoError)),
        };
        let after = match file.metadata() {
            Ok(meta) => meta,
            Err(_) => return observation(classify_witness(WitnessObservation::IoError)),
        };
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || after.nlink() != 1
            || after.permissions().mode() & 0o777 != 0o600
            || after.uid() != self.uid
            || after.len() > MAX_RECORD_BYTES
        {
            return observation(classify_witness(WitnessObservation::PresentInvalid));
        }
        let mut bytes = Vec::new();
        if Read::take(&mut file, MAX_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_err()
        {
            return observation(classify_witness(WitnessObservation::IoError));
        }
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return observation(classify_witness(WitnessObservation::PresentInvalid));
        }
        match serde_json::from_slice::<WitnessRecord>(&bytes) {
            Ok(record) if record.is_valid_for(dispatch_key) => WitnessDecision {
                classification: classify_witness(WitnessObservation::PresentValid),
                record: Some(record),
            },
            _ => observation(classify_witness(WitnessObservation::PresentInvalid)),
        }
    }

    /// Classify the final witness path for `dispatch_key`.
    pub fn classify(&self, dispatch_key: &str) -> WitnessState {
        use patrol_engine::decisions::effect::WitnessClassification;
        let decision = self.classify_decision(dispatch_key);
        match decision.classification {
            WitnessClassification::Absent => WitnessState::Absent,
            WitnessClassification::Valid => decision
                .record
                .map(WitnessState::Valid)
                .unwrap_or(WitnessState::Indeterminate),
            WitnessClassification::Forged | WitnessClassification::IoError => {
                WitnessState::Indeterminate
            }
        }
    }

    /// Publish the witness atomically/create-only. The caller holds the shared effect gate and
    /// performs no SQLite transaction during publication. Hooks let tests pause/abort at exact
    /// write/link boundaries; production hooks always continue.
    pub fn publish(
        &self,
        dispatch_key: &str,
        execution_id: &str,
        result: &str,
        hooks: &dyn EngineHooks,
    ) -> Result<PublishOutcome, WitnessError> {
        let dir = self.ensure_dir()?;
        let record = WitnessRecord::new(dispatch_key, execution_id, result);
        if !record.is_valid_for(dispatch_key) {
            return Err(WitnessError::InvalidRecord);
        }
        let bytes = serde_json::to_vec(&record).map_err(|_| WitnessError::InvalidRecord)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(WitnessError::InvalidRecord);
        }
        let final_path = self.final_path(dispatch_key);
        let mut temp_path = None;
        for _ in 0..8 {
            let suffix = patrol_auth::random_hex_bytes(8).map_err(|_| WitnessError::Io)?;
            let candidate = dir.join(format!(".tmp-{}-{suffix}", std::process::id()));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(O_NOFOLLOW)
                .open(&candidate)
            {
                Ok(file) => {
                    temp_path = Some((candidate, file));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(WitnessError::Io),
            }
        }
        let Some((temp_path, mut file)) = temp_path else {
            return Err(WitnessError::Io);
        };
        let meta = file.metadata().map_err(|_| WitnessError::Io)?;
        if !meta.is_file()
            || meta.permissions().mode() & 0o777 != 0o600
            || meta.nlink() != 1
            || meta.uid() != self.uid
        {
            let _ = fs::remove_file(&temp_path);
            return Err(WitnessError::InvalidDirectory);
        }
        let mid = bytes.len() / 2;
        if file.write_all(&bytes[..mid]).is_err() || file.flush().is_err() {
            drop(file);
            let _ = fs::remove_file(&temp_path);
            return Err(WitnessError::Io);
        }
        match hooks.witness_mid_write(&temp_path, &final_path) {
            HookAction::Continue => {}
            HookAction::Abort => return Ok(PublishOutcome::Aborted),
        }
        if file.write_all(&bytes[mid..]).is_err() || file.sync_all().is_err() {
            drop(file);
            let _ = fs::remove_file(&temp_path);
            return Err(WitnessError::Io);
        }
        drop(file);
        match hooks.witness_before_link(&temp_path, &final_path) {
            HookAction::Continue => {}
            HookAction::Abort => return Ok(PublishOutcome::Aborted),
        }
        match fs::hard_link(&temp_path, &final_path) {
            Ok(()) => {
                match hooks.witness_after_link(&temp_path, &final_path) {
                    HookAction::Continue => {}
                    HookAction::Abort => return Ok(PublishOutcome::Aborted),
                }
                if let Ok(dir_file) = File::open(&dir) {
                    let _ = dir_file.sync_all();
                }
                let _ = fs::remove_file(&temp_path);
                Ok(PublishOutcome::Published(record))
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let classification = self.classify(dispatch_key);
                let _ = fs::remove_file(&temp_path);
                match classification {
                    WitnessState::Valid(existing) => Ok(PublishOutcome::ExistingValid(existing)),
                    _ => Ok(PublishOutcome::Indeterminate),
                }
            }
            Err(_) => {
                let _ = fs::remove_file(&temp_path);
                Err(WitnessError::Io)
            }
        }
    }
}

impl EffectWitness {
    fn ensure_dir_synced(&self) -> Result<PathBuf, WitnessError> {
        self.validate_state_dir()?;
        let dir = self.dir();
        match fs::symlink_metadata(&dir) {
            Ok(_) => {
                self.validate_dir_meta(&dir)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = DirBuilder::new();
                builder.mode(0o700);
                match builder.create(&dir) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(_) => return Err(WitnessError::Io),
                }
                self.validate_dir_meta(&dir)?;
                File::open(&self.state_dir)
                    .map_err(|_| WitnessError::Io)?
                    .sync_all()
                    .map_err(|_| WitnessError::Io)?;
            }
            Err(_) => return Err(WitnessError::InvalidDirectory),
        }
        Ok(dir)
    }

    fn validate_final_bytes(
        &self,
        dispatch_key: &str,
        expected: &[u8],
    ) -> Result<Option<Vec<u8>>, WitnessError> {
        self.validate_state_dir()?;
        let dir = self.dir();
        match fs::symlink_metadata(&dir) {
            Ok(_) => self.validate_dir_meta(&dir)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(WitnessError::InvalidDirectory),
        }
        let path = self.final_path(dispatch_key);
        let before = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(WitnessError::Io),
        };
        if before.file_type().is_symlink()
            || !before.is_file()
            || before.permissions().mode() & 0o777 != 0o600
            || before.uid() != self.uid
            || before.nlink() != 1
            || before.len() != expected.len() as u64
            || before.len() as u64 > MAX_RECORD_BYTES
        {
            return Err(WitnessError::InvalidRecord);
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(&path)
            .map_err(|_| WitnessError::Io)?;
        let after = file.metadata().map_err(|_| WitnessError::Io)?;
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || after.nlink() != 1
            || after.permissions().mode() & 0o777 != 0o600
            || after.uid() != self.uid
            || after.len() != before.len()
        {
            return Err(WitnessError::InvalidRecord);
        }
        let mut bytes = Vec::new();
        Read::take(&mut file, MAX_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| WitnessError::Io)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(WitnessError::InvalidRecord);
        }
        Ok(Some(bytes))
    }

    fn remove_own_temp_and_sync(&self, dir: &Path, temp_path: &Path) -> Result<(), WitnessError> {
        let meta = fs::symlink_metadata(temp_path).map_err(|_| WitnessError::Io)?;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.uid() != self.uid
            || meta.permissions().mode() & 0o777 != 0o600
        {
            return Err(WitnessError::InvalidTemporary);
        }
        fs::remove_file(temp_path).map_err(|_| WitnessError::Io)?;
        File::open(dir)
            .map_err(|_| WitnessError::Io)?
            .sync_all()
            .map_err(|_| WitnessError::Io)?;
        Ok(())
    }

    /// Publish closed v2 ledger bytes create-only. Unlike R1, every fsync/cleanup failure is
    /// surfaced (never ignored); EEXIST only validates exact equality and never overwrites.
    pub fn publish_v2(
        &self,
        dispatch_key: &str,
        bytes: &[u8],
        hooks: &dyn EngineHooks,
    ) -> Result<PublishOutcomeV2, WitnessError> {
        let decoded =
            patrol_store::effect::decode_ledger(bytes).map_err(|_| WitnessError::InvalidRecord)?;
        if decoded.dispatch_key != dispatch_key
            || bytes.is_empty()
            || bytes.len() > MAX_RECORD_BYTES as usize
        {
            return Err(WitnessError::InvalidRecord);
        }
        let dir = self.ensure_dir_synced()?;
        let final_path = self.final_path(dispatch_key);
        if let Ok(Some(existing)) = self.validate_final_bytes(dispatch_key, bytes) {
            return Ok(if existing == bytes {
                PublishOutcomeV2::ExistingValid
            } else {
                PublishOutcomeV2::Indeterminate
            });
        }
        if fs::symlink_metadata(&final_path).is_ok() {
            return Ok(PublishOutcomeV2::Indeterminate);
        }
        let mut temp_path = None;
        for _ in 0..8 {
            let suffix = patrol_auth::random_hex_bytes(8).map_err(|_| WitnessError::Io)?;
            let candidate = dir.join(format!(".tmp-{}-{suffix}", std::process::id()));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(O_NOFOLLOW)
                .open(&candidate)
            {
                Ok(file) => {
                    temp_path = Some((candidate, file));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(WitnessError::Io),
            }
        }
        let Some((temp_path, mut file)) = temp_path else {
            return Err(WitnessError::Io);
        };
        let meta = file.metadata().map_err(|_| WitnessError::Io)?;
        if !meta.is_file()
            || meta.permissions().mode() & 0o777 != 0o600
            || meta.nlink() != 1
            || meta.uid() != self.uid
        {
            let _ = fs::remove_file(&temp_path);
            return Err(WitnessError::InvalidDirectory);
        }
        let mid = bytes.len() / 2;
        if file.write_all(&bytes[..mid]).is_err() || file.flush().is_err() {
            drop(file);
            let _ = fs::remove_file(&temp_path);
            return Err(WitnessError::Io);
        }
        match hooks.witness_mid_write(&temp_path, &final_path) {
            HookAction::Continue => {}
            HookAction::Abort => return Ok(PublishOutcomeV2::Aborted),
        }
        if file.write_all(&bytes[mid..]).is_err() || file.sync_all().is_err() {
            drop(file);
            let _ = fs::remove_file(&temp_path);
            return Err(WitnessError::Io);
        }
        drop(file);
        match hooks.witness_before_link(&temp_path, &final_path) {
            HookAction::Continue => {}
            HookAction::Abort => return Ok(PublishOutcomeV2::Aborted),
        }
        match fs::hard_link(&temp_path, &final_path) {
            Ok(()) => {
                match hooks.witness_after_link(&temp_path, &final_path) {
                    HookAction::Continue => {}
                    HookAction::Abort => return Ok(PublishOutcomeV2::Aborted),
                }
                self.remove_own_temp_and_sync(&dir, &temp_path)?;
                match hooks.witness_after_dir_sync(&temp_path, &final_path) {
                    HookAction::Continue => {}
                    HookAction::Abort => return Ok(PublishOutcomeV2::Aborted),
                }
                match self.validate_final_bytes(dispatch_key, bytes)? {
                    Some(actual) if actual == bytes => Ok(PublishOutcomeV2::Published),
                    _ => Ok(PublishOutcomeV2::Indeterminate),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = self.validate_final_bytes(dispatch_key, bytes);
                self.remove_own_temp_and_sync(&dir, &temp_path)?;
                match existing {
                    Ok(Some(actual)) if actual == bytes => Ok(PublishOutcomeV2::ExistingValid),
                    _ => Ok(PublishOutcomeV2::Indeterminate),
                }
            }
            Err(_) => {
                let _ = fs::remove_file(&temp_path);
                Err(WitnessError::Io)
            }
        }
    }
}
