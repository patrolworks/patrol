//! Strict `blind.key` lifecycle at the `patrol-server` edge.
//!
//! `blind.key` is 32 CSPRNG bytes, owner-only `0600`, single-link regular file in the state
//! directory, created once under the store `patrol.lock` with `open wx`, fsync of the file and
//! fsync of the state directory. `patrol init`/`bootstrap` creates it and records the
//! `blind.key.init` audit marker; server startup only creates/migrates it once when absent on a
//! state without marker/execution state (recording `blind.key.create`/`blind.key.migrate_r1`), and
//! fails closed on missing key for initialized/execution state. Strict loading fails closed on
//! missing/loose/symlink/hardlink/wrong-owner/wrong-length/corrupt/changed files and never
//! regenerates or overwrites an existing key. Key bytes are held in `Zeroizing` memory, never
//! shown in Debug/Display/errors, argv, environment, logs, DTOs or fixtures. No rotation in R2.1.
#![forbid(unsafe_code)]

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;

use patrol_auth::random_hex_bytes;
use patrol_engine::blind::{
    blind_key_fingerprint, blind_key_id, card_version_token, opaque_candidate_id,
    opaque_ids_for_slots, opaque_review_id, verify_card_version_token, verify_opaque_candidate_id,
    BlindError, OpaqueBatchInput, OpaqueIdInput, OpaqueReviewInput, Slot,
};
use patrol_store::{
    ActorContext, ActorKind as StoreActorKind, AuditRecord, Origin, Store, BLIND_KEY_MARKER_ACTIONS,
};
use zeroize::{Zeroize, Zeroizing};

/// Fixed state-directory key file name.
pub const BLIND_KEY_FILENAME: &str = "blind.key";
/// Fixed mode of `blind.key`.
pub const BLIND_KEY_MODE: u32 = 0o600;
/// Fixed key length in bytes.
pub const BLIND_KEY_BYTES: usize = patrol_engine::blind::BLIND_KEY_BYTES;
/// Audit action recorded when `init`/`bootstrap` creates the key for a new state.
pub const BLIND_KEY_ACTION_INIT: &str = "blind.key.init";
/// Audit action recorded when a fresh server state creates the key.
pub const BLIND_KEY_ACTION_CREATE: &str = "blind.key.create";
/// Audit action recorded when an R1 state without execution state migrates to a key.
pub const BLIND_KEY_ACTION_MIGRATE_R1: &str = "blind.key.migrate_r1";
/// Fixed state-directory mode required for key operations.
const STATE_DIR_MODE: u32 = 0o700;

#[cfg(target_os = "macos")]
pub(crate) const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
pub(crate) const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
pub(crate) const O_NOFOLLOW: i32 = 0x8000;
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
compile_error!("unsupported Linux architecture for blind.key");
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("unsupported target OS for blind.key");

/// Serializes in-process key creation; cross-process startup is serialized by the store
/// `patrol.lock` held before `ensure_in_state_dir` is called.
static ENSURE_LOCK: Mutex<()> = Mutex::new(());

/// Safe key error (static text only; never contains key bytes, state-directory paths or I/O
/// details).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlindKeyError {
    StateDirMissing,
    StateDirSymlink,
    StateDirNotDirectory,
    StateDirPermissions,
    StateDirOwner,
    Missing,
    Symlink,
    NotRegular,
    Permissions,
    Owner,
    HardLink,
    Length,
    Corrupt,
    Changed,
    Unreadable,
    Create,
    Write,
    Sync,
    Crypto,
    Marker,
}

impl fmt::Display for BlindKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            BlindKeyError::StateDirMissing => "state directory is missing",
            BlindKeyError::StateDirSymlink => "state directory must not be a symlink",
            BlindKeyError::StateDirNotDirectory => "state directory must be a directory",
            BlindKeyError::StateDirPermissions => "state directory permissions must be 0700",
            BlindKeyError::StateDirOwner => "state directory owner mismatch",
            BlindKeyError::Missing => "blind key is missing",
            BlindKeyError::Symlink => "blind key must not be a symlink",
            BlindKeyError::NotRegular => "blind key must be a regular file",
            BlindKeyError::Permissions => "blind key permissions must be 0600",
            BlindKeyError::Owner => "blind key owner mismatch",
            BlindKeyError::HardLink => "blind key must not be hard linked",
            BlindKeyError::Length => "blind key must be exactly 32 bytes",
            BlindKeyError::Corrupt => "blind key is corrupt",
            BlindKeyError::Changed => "blind key changed while opening",
            BlindKeyError::Unreadable => "blind key is unreadable",
            BlindKeyError::Create => "blind key cannot be created",
            BlindKeyError::Write => "blind key cannot be written",
            BlindKeyError::Sync => "blind key cannot be synced",
            BlindKeyError::Crypto => "blind key cryptographic operation failed",
            BlindKeyError::Marker => "blind key lifecycle marker failed",
        })
    }
}

impl std::error::Error for BlindKeyError {}

impl From<BlindError> for BlindKeyError {
    fn from(error: BlindError) -> Self {
        match error {
            BlindError::Crypto => BlindKeyError::Crypto,
            _ => BlindKeyError::Corrupt,
        }
    }
}

/// In-memory 32-byte blind key. Bytes are zeroized on drop and redacted in Debug.
pub struct BlindKey {
    bytes: Zeroizing<[u8; BLIND_KEY_BYTES]>,
}

impl fmt::Debug for BlindKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BlindKey(<redacted>)")
    }
}

impl PartialEq for BlindKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes[..] == other.bytes[..]
    }
}

impl Eq for BlindKey {}

fn validate_state_dir(state_dir: &Path, expected_uid: u32) -> Result<(), BlindKeyError> {
    let meta = match fs::symlink_metadata(state_dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(BlindKeyError::StateDirMissing);
        }
        Err(_) => return Err(BlindKeyError::Unreadable),
    };
    if meta.file_type().is_symlink() {
        return Err(BlindKeyError::StateDirSymlink);
    }
    if !meta.is_dir() {
        return Err(BlindKeyError::StateDirNotDirectory);
    }
    if meta.permissions().mode() & 0o777 != STATE_DIR_MODE {
        return Err(BlindKeyError::StateDirPermissions);
    }
    if meta.uid() != expected_uid {
        return Err(BlindKeyError::StateDirOwner);
    }
    Ok(())
}

fn validate_metadata(
    meta: &fs::Metadata,
    expected_uid: u32,
    check_length: bool,
) -> Result<(), BlindKeyError> {
    if meta.file_type().is_symlink() {
        return Err(BlindKeyError::Symlink);
    }
    if !meta.is_file() {
        return Err(BlindKeyError::NotRegular);
    }
    if meta.permissions().mode() & 0o777 != BLIND_KEY_MODE {
        return Err(BlindKeyError::Permissions);
    }
    if meta.uid() != expected_uid {
        return Err(BlindKeyError::Owner);
    }
    if meta.nlink() != 1 {
        return Err(BlindKeyError::HardLink);
    }
    if check_length && meta.len() != BLIND_KEY_BYTES as u64 {
        return Err(BlindKeyError::Length);
    }
    Ok(())
}

fn read_key_with_hook<F>(
    state_dir: &Path,
    expected_uid: u32,
    after_metadata: F,
) -> Result<BlindKey, BlindKeyError>
where
    F: FnOnce(&Path) -> Result<(), BlindKeyError>,
{
    validate_state_dir(state_dir, expected_uid)?;
    let path = state_dir.join(BLIND_KEY_FILENAME);
    let before = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(BlindKeyError::Missing);
        }
        Err(_) => return Err(BlindKeyError::Unreadable),
    };
    if before.file_type().is_symlink() {
        return Err(BlindKeyError::Symlink);
    }
    validate_metadata(&before, expected_uid, true)?;
    after_metadata(&path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(&path)
        .map_err(|_| BlindKeyError::Unreadable)?;
    let after = file.metadata().map_err(|_| BlindKeyError::Unreadable)?;
    if before.dev() != after.dev() || before.ino() != after.ino() {
        return Err(BlindKeyError::Changed);
    }
    validate_metadata(&after, expected_uid, true)?;
    let mut bytes = Zeroizing::new([0u8; BLIND_KEY_BYTES]);
    file.read_exact(&mut *bytes)
        .map_err(|_| BlindKeyError::Length)?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra).unwrap_or(0) != 0 {
        return Err(BlindKeyError::Length);
    }
    let final_meta = file.metadata().map_err(|_| BlindKeyError::Unreadable)?;
    validate_metadata(&final_meta, expected_uid, true)?;
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(BlindKeyError::Corrupt);
    }
    Ok(BlindKey { bytes })
}

fn finish_created_key(
    mut file: File,
    bytes: &Zeroizing<[u8; BLIND_KEY_BYTES]>,
    state_dir: &Path,
    expected_uid: u32,
) -> Result<BlindKey, BlindKeyError> {
    file.write_all(&bytes[..])
        .map_err(|_| BlindKeyError::Write)?;
    file.sync_all().map_err(|_| BlindKeyError::Sync)?;
    let meta = file.metadata().map_err(|_| BlindKeyError::Write)?;
    validate_metadata(&meta, expected_uid, true)?;
    drop(file);
    let dir = File::open(state_dir).map_err(|_| BlindKeyError::Sync)?;
    dir.sync_all().map_err(|_| BlindKeyError::Sync)?;
    read_key_with_hook(state_dir, expected_uid, |_| Ok(()))
}

fn create_key(state_dir: &Path, expected_uid: u32) -> Result<BlindKey, BlindKeyError> {
    let path = state_dir.join(BLIND_KEY_FILENAME);
    let mut bytes = Zeroizing::new([0u8; BLIND_KEY_BYTES]);
    getrandom::fill(&mut bytes[..]).map_err(|_| BlindKeyError::Crypto)?;
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(BLIND_KEY_MODE)
        .custom_flags(O_NOFOLLOW)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return read_key_with_hook(state_dir, expected_uid, |_| Ok(()));
        }
        Err(_) => return Err(BlindKeyError::Create),
    };
    let created_meta = match file.metadata() {
        Ok(meta) => meta,
        Err(_) => {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(BlindKeyError::Create);
        }
    };
    if let Err(error) = validate_metadata(&created_meta, expected_uid, false) {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    let result = finish_created_key(file, &bytes, state_dir, expected_uid);
    if result.is_err() {
        // Only remove the file created here; revalidate the inode to avoid touching a swap.
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.dev() == created_meta.dev()
                && meta.ino() == created_meta.ino()
                && meta.nlink() == 1
                && !meta.file_type().is_symlink()
                && meta.is_file()
            {
                let _ = fs::remove_file(&path);
            }
        }
    }
    bytes.zeroize();
    result
}

impl BlindKey {
    /// Strict loader: never creates, never regenerates, never overwrites. Fails closed on any
    /// deviation from the 32-byte `0600` owner-only single-link regular-file contract.
    pub fn load_from_state_dir(state_dir: &Path, expected_uid: u32) -> Result<Self, BlindKeyError> {
        read_key_with_hook(state_dir, expected_uid, |_| Ok(()))
    }

    /// Create the key once with `open wx 0600`, write, fsync file, fsync directory; if the file
    /// already exists load it strictly and fail closed on corruption. Must be called while the
    /// store writer/instance lock is held (server startup order).
    pub fn ensure_in_state_dir(state_dir: &Path, expected_uid: u32) -> Result<Self, BlindKeyError> {
        let _guard = ENSURE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        validate_state_dir(state_dir, expected_uid)?;
        let path = state_dir.join(BLIND_KEY_FILENAME);
        match fs::symlink_metadata(&path) {
            Ok(_) => Self::load_from_state_dir(state_dir, expected_uid),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_key(state_dir, expected_uid)
            }
            Err(_) => Err(BlindKeyError::Unreadable),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test_bytes(bytes: [u8; BLIND_KEY_BYTES]) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Public short fingerprint (`16` lowercase hex); never secret.
    pub fn fingerprint(&self) -> String {
        blind_key_fingerprint(&self.bytes[..]).expect("validated 32-byte key")
    }

    /// Public versioned `kid` (`v1:<fingerprint>`); never secret.
    pub fn key_id(&self) -> String {
        blind_key_id(&self.bytes[..]).expect("validated 32-byte key")
    }

    /// Opaque candidate id via `patrol_engine::blind`.
    pub fn opaque_candidate_id(&self, input: &OpaqueIdInput<'_>) -> Result<String, BlindError> {
        opaque_candidate_id(&self.bytes[..], input)
    }

    /// Opaque candidate ids for requested slots with collision detection.
    pub fn opaque_ids_for_slots(
        &self,
        input: &OpaqueBatchInput<'_>,
        slots: &[Slot],
    ) -> Result<std::collections::BTreeMap<Slot, String>, BlindError> {
        opaque_ids_for_slots(&self.bytes[..], input, slots)
    }

    /// Additive opaque review id.
    pub fn opaque_review_id(&self, input: &OpaqueReviewInput<'_>) -> Result<String, BlindError> {
        opaque_review_id(&self.bytes[..], input)
    }

    /// Verify a presented opaque candidate id using the truncated constant-time helper.
    pub fn verify_opaque_candidate_id(
        &self,
        input: &OpaqueIdInput<'_>,
        candidate_id: &str,
    ) -> Result<bool, BlindError> {
        verify_opaque_candidate_id(&self.bytes[..], input, candidate_id)
    }

    /// Full HMAC-SHA256 CAS version token for the current card snapshot (not a credential).
    pub fn card_version_token(
        &self,
        card_id: &str,
        version: i64,
        generation: i64,
        round: i64,
        phase: &str,
    ) -> Result<String, BlindError> {
        card_version_token(&self.bytes[..], card_id, version, generation, round, phase)
    }

    /// Constant-time full-tag verification of a CAS version token.
    pub fn verify_card_version_token(
        &self,
        card_id: &str,
        version: i64,
        generation: i64,
        round: i64,
        phase: &str,
        token: &str,
    ) -> Result<bool, BlindError> {
        verify_card_version_token(
            &self.bytes[..],
            card_id,
            version,
            generation,
            round,
            phase,
            token,
        )
    }

    /// Opaque admin outbox ref (`e-16hex`) bound to card/round/outbox id.
    pub fn effect_admin_ref(
        &self,
        card_id: &str,
        round: i64,
        outbox_id: &str,
    ) -> Result<String, BlindError> {
        patrol_engine::blind::effect_admin_ref(&self.bytes[..], card_id, round, outbox_id)
    }

    /// Opaque SSE cursor token bound to epoch/scope/cursor_id (never admin.key).
    pub fn sse_cursor_token(
        &self,
        epoch: &[u8; 16],
        scope: &str,
        cursor_id: &[u8; 16],
    ) -> Result<String, BlindError> {
        patrol_engine::blind::sse_cursor_token(&self.bytes[..], epoch, scope, cursor_id)
    }

    pub fn verify_sse_cursor_token(
        &self,
        scope: &str,
        token: &str,
    ) -> Result<patrol_engine::blind::SseCursorToken, BlindError> {
        patrol_engine::blind::verify_sse_cursor_token(&self.bytes[..], scope, token)
    }
}

/// Record a durable blind-key lifecycle marker in the append-only audit log (under the same
/// store lock as the key file) so a later missing key is fail-closed instead of regenerated.
pub fn record_lifecycle_marker(store: &Store, action: &str, now: i64) -> Result<(), BlindKeyError> {
    if !BLIND_KEY_MARKER_ACTIONS.contains(&action) {
        return Err(BlindKeyError::Marker);
    }
    let hex = random_hex_bytes(16).map_err(|_| BlindKeyError::Marker)?;
    let mut audit = AuditRecord::new(format!("aud_{hex}"), action, "blind_key", "ok");
    audit.target_id = Some("blind.key".to_string());
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    store
        .record_audit_event(actor, now, &audit)
        .map_err(|_| BlindKeyError::Marker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Barrier;
    use std::thread;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir {
        path: PathBuf,
        uid: u32,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "patrol-blind-key-{label}-{}-{counter}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            let uid = fs::symlink_metadata(&path).unwrap().uid();
            Self { path, uid }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn key_path(dir: &TestDir) -> PathBuf {
        dir.path.join(BLIND_KEY_FILENAME)
    }

    #[test]
    fn ensure_creates_once_0600_and_strict_load_reuses_same_key() {
        let dir = TestDir::new("create");
        let key = BlindKey::ensure_in_state_dir(&dir.path, dir.uid).unwrap();
        let path = key_path(&dir);
        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_file());
        assert!(!meta.file_type().is_symlink());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.uid(), dir.uid);
        assert_eq!(meta.nlink(), 1);
        assert_eq!(meta.len(), 32);
        let raw = fs::read(&path).unwrap();
        assert_eq!(raw.len(), 32);
        assert!(raw.iter().any(|byte| *byte != 0));
        let inode = meta.ino();
        let loaded = BlindKey::load_from_state_dir(&dir.path, dir.uid).unwrap();
        assert_eq!(fs::read(&path).unwrap(), raw);
        let ensured = BlindKey::ensure_in_state_dir(&dir.path, dir.uid).unwrap();
        assert_eq!(fs::read(&path).unwrap(), raw);
        assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), inode);
        assert_eq!(key.fingerprint(), loaded.fingerprint());
        assert_eq!(key.key_id(), ensured.key_id());
        assert_eq!(
            validate_metadata(&meta, dir.uid.wrapping_add(1), true),
            Err(BlindKeyError::Owner)
        );
        assert!(key.key_id().starts_with("v1:"));
        assert_eq!(key.key_id().len(), 19);
        let raw_hex = raw
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let debug = format!("{key:?}");
        assert!(!debug.contains(&raw_hex));
        assert_eq!(debug, "BlindKey(<redacted>)");
        assert!(!key.key_id().contains(&raw_hex));
    }

    #[test]
    fn strict_load_never_creates_and_rejects_invalid_files() {
        let dir = TestDir::new("invalid");
        assert_eq!(
            BlindKey::load_from_state_dir(&dir.path, dir.uid),
            Err(BlindKeyError::Missing)
        );
        assert!(!key_path(&dir).exists());

        let valid = [0x42u8; 32];
        let write_raw = |bytes: &[u8], mode: u32| {
            let _ = fs::remove_file(key_path(&dir));
            fs::write(key_path(&dir), bytes).unwrap();
            fs::set_permissions(key_path(&dir), fs::Permissions::from_mode(mode)).unwrap();
        };

        // 0644 loose mode fails closed; fix and load works.
        write_raw(&valid, 0o644);
        assert_eq!(
            BlindKey::load_from_state_dir(&dir.path, dir.uid),
            Err(BlindKeyError::Permissions)
        );
        assert_eq!(
            BlindKey::ensure_in_state_dir(&dir.path, dir.uid),
            Err(BlindKeyError::Permissions)
        );
        assert_eq!(fs::read(key_path(&dir)).unwrap(), valid);

        // Short, long, zero (corrupt) files fail closed.
        for (bytes, expected) in [
            (&[7u8; 16][..], BlindKeyError::Length),
            (&[7u8; 33][..], BlindKeyError::Length),
            (&[0u8; 32][..], BlindKeyError::Corrupt),
        ] {
            write_raw(bytes, 0o600);
            assert_eq!(
                BlindKey::load_from_state_dir(&dir.path, dir.uid),
                Err(expected)
            );
            assert_eq!(
                BlindKey::ensure_in_state_dir(&dir.path, dir.uid),
                Err(expected)
            );
            assert_eq!(fs::read(key_path(&dir)).unwrap(), bytes);
        }

        // Wrong owner fails closed.
        write_raw(&valid, 0o600);
        assert_eq!(
            BlindKey::load_from_state_dir(&dir.path, dir.uid.wrapping_add(1)),
            Err(BlindKeyError::StateDirOwner)
        );
        // Symlink fails closed.
        let target = dir.path.join("target");
        fs::write(&target, valid).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(key_path(&dir)).unwrap();
        symlink(&target, key_path(&dir)).unwrap();
        assert_eq!(
            BlindKey::load_from_state_dir(&dir.path, dir.uid),
            Err(BlindKeyError::Symlink)
        );
        assert_eq!(
            BlindKey::ensure_in_state_dir(&dir.path, dir.uid),
            Err(BlindKeyError::Symlink)
        );
        fs::remove_file(key_path(&dir)).unwrap();
        // Hardlink fails closed.
        let hard = dir.path.join("hard-copy");
        fs::hard_link(&target, &hard).unwrap();
        fs::rename(&hard, key_path(&dir)).unwrap();
        assert_eq!(
            BlindKey::load_from_state_dir(&dir.path, dir.uid),
            Err(BlindKeyError::HardLink)
        );
        assert_eq!(fs::read(key_path(&dir)).unwrap(), valid);
        fs::remove_file(key_path(&dir)).unwrap();
        // Directory in place of key is not regular.
        fs::create_dir(key_path(&dir)).unwrap();
        assert_eq!(
            BlindKey::load_from_state_dir(&dir.path, dir.uid),
            Err(BlindKeyError::NotRegular)
        );
        fs::remove_dir(key_path(&dir)).unwrap();
        // Unreadable/missing parent and state-dir contract.
        assert_eq!(
            BlindKey::load_from_state_dir(&dir.path.join("nope"), dir.uid),
            Err(BlindKeyError::StateDirMissing)
        );
        let loose_dir = TestDir::new("loose-dir");
        fs::set_permissions(&loose_dir.path, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            BlindKey::ensure_in_state_dir(&loose_dir.path, loose_dir.uid),
            Err(BlindKeyError::StateDirPermissions)
        );
        // Error strings never expose a key value.
        let error = BlindKey::load_from_state_dir(&dir.path, dir.uid).unwrap_err();
        assert!(!error.to_string().contains("42"));
        assert!(!error.to_string().contains("blind.key-"));
    }

    #[test]
    fn swapped_file_between_validation_and_open_fails_closed() {
        let dir = TestDir::new("swap");
        BlindKey::ensure_in_state_dir(&dir.path, dir.uid).unwrap();
        let replacement = dir.path.join("replacement");
        fs::write(&replacement, [0x24u8; 32]).unwrap();
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
        let result = read_key_with_hook(&dir.path, dir.uid, |path| {
            fs::rename(&replacement, path).map_err(|_| BlindKeyError::Unreadable)
        });
        assert_eq!(result, Err(BlindKeyError::Changed));
    }

    #[test]
    fn concurrent_ensure_is_race_safe_and_returns_one_key() {
        let dir = TestDir::new("race");
        let threads = 8usize;
        let barrier = std::sync::Arc::new(Barrier::new(threads));
        let mut handles = Vec::new();
        for _ in 0..threads {
            let path = dir.path.clone();
            let uid = dir.uid;
            let barrier = std::sync::Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                BlindKey::ensure_in_state_dir(&path, uid).map(|key| key.key_id())
            }));
        }
        let mut ids = Vec::new();
        for handle in handles {
            ids.push(handle.join().unwrap().unwrap());
        }
        assert!(ids.iter().all(|id| id == &ids[0]));
        let entries: Vec<_> = fs::read_dir(&dir.path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec![BLIND_KEY_FILENAME.to_string()]);
        let meta = fs::symlink_metadata(key_path(&dir)).unwrap();
        assert_eq!(meta.len(), 32);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.nlink(), 1);
    }

    #[test]
    fn blind_key_wrappers_expose_only_opaque_ids_and_public_kid() {
        let dir = TestDir::new("ids");
        let key = BlindKey::ensure_in_state_dir(&dir.path, dir.uid).unwrap();
        let input = OpaqueIdInput {
            card_key: "C-1",
            generation: "1",
            round: "1",
            rubric_digest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            slot: "A",
        };
        let id = key.opaque_candidate_id(&input).unwrap();
        assert!(id.starts_with("c-"));
        assert!(key.verify_opaque_candidate_id(&input, &id).unwrap());
        let batch = OpaqueBatchInput {
            card_key: "C-1",
            generation: "1",
            round: "1",
            rubric_digest: input.rubric_digest,
        };
        let ids = key.opaque_ids_for_slots(&batch, &Slot::ALL).unwrap();
        assert_eq!(ids.len(), 3);
        assert_eq!(ids[&Slot::A], id);
        let review = key
            .opaque_review_id(&OpaqueReviewInput {
                card_key: "C-1",
                generation: "1",
                round: "1",
                rubric_digest: input.rubric_digest,
                review_key: "exec-review-1",
            })
            .unwrap();
        assert!(review.starts_with("r-"));
        assert!(!format!("{key:?}").contains(&id));
    }
}
