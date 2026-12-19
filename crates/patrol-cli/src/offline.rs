//! Offline local-trusted administration: bootstrap, admin recovery and PAT file/DB operations.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::{CliContext, CliError};
use patrol_auth::{
    generate_pat_token, hash_password, hash_token, is_valid_pat, random_hex_bytes,
    validate_password, AuthError, PAT_DEFAULT_TTL_MS, PAT_PREFIX,
};
use patrol_server::blind_key::{
    record_lifecycle_marker, BlindKey, BlindKeyError, BLIND_KEY_ACTION_INIT,
};
use patrol_store::{
    ActorContext, ActorKind as StoreActorKind, AuditRecord, NewFirstAdmin, NewToken, Origin, Store,
    StoreConfig, StoreError, UserRole,
};

const TOKEN_TMP_PREFIX: &str = ".patrol-token-tmp-";
const PAT_FILE_LEN: usize = 11 + 64 + 1;
const RESERVED_STATE_NAMES: [&str; 11] = [
    "patrol.db",
    "patrol.db-journal",
    "patrol.db-wal",
    "patrol.db-shm",
    "patrol.lock",
    "admin.key",
    "blind.key",
    "backups",
    "fake-effects",
    "trace_export.key",
    "trace_export.json",
];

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
compile_error!("unsupported Linux architecture for O_NOFOLLOW");
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("unsupported target OS for offline token files");

fn normalize_absolute_path(path: &Path) -> Result<PathBuf, CliError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| CliError::Failed("cannot resolve current directory".to_string()))?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            std::path::Component::RootDir => normalized.push(component.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::Normal(part) => normalized.push(part),
        }
    }
    Ok(normalized)
}

fn relative_inside_state_dir(state_dir: &Path, path: &Path) -> Result<Option<PathBuf>, CliError> {
    let state_abs = normalize_absolute_path(state_dir)?;
    let path_abs = normalize_absolute_path(path)?;
    if let Ok(relative) = path_abs.strip_prefix(&state_abs) {
        return Ok(Some(relative.to_path_buf()));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let (Ok(canonical_state), Ok(canonical_parent)) =
        (fs::canonicalize(state_dir), fs::canonicalize(parent))
    {
        if let Some(file_name) = path.file_name() {
            let canonical_dest = canonical_parent.join(file_name);
            if let Ok(relative) = canonical_dest.strip_prefix(&canonical_state) {
                return Ok(Some(relative.to_path_buf()));
            }
        }
    }
    Ok(None)
}

fn validate_token_final_name(path: &Path) -> Result<(), CliError> {
    let Some(final_name) = path.file_name() else {
        return Err(CliError::Failed(
            "an explicit token file path is required".to_string(),
        ));
    };
    if path.as_os_str().is_empty() {
        return Err(CliError::Failed(
            "an explicit token file path is required".to_string(),
        ));
    }
    let final_text = final_name.to_string_lossy();
    let final_lower = final_text.to_ascii_lowercase();
    if RESERVED_STATE_NAMES.contains(&final_lower.as_str()) {
        return Err(CliError::Failed(
            "token file path uses a reserved Patrol state name".to_string(),
        ));
    }
    Ok(())
}

/// Online commands have no state directory: only the reserved final basename rule applies.
pub(crate) fn validate_online_token_destination(path: &Path) -> Result<(), CliError> {
    validate_token_final_name(path)
}

fn validate_token_destination_path(state_dir: &Path, path: &Path) -> Result<(), CliError> {
    validate_token_final_name(path)?;
    if let Some(relative) = relative_inside_state_dir(state_dir, path)? {
        for component in relative.components() {
            let std::path::Component::Normal(name) = component else {
                return Err(CliError::Failed(
                    "token file path inside the state directory is invalid".to_string(),
                ));
            };
            let text = name.to_string_lossy();
            if !text.is_ascii() || text.bytes().any(|byte| byte.is_ascii_control()) {
                return Err(CliError::Failed(
                    "token file path inside the state directory must use ASCII names".to_string(),
                ));
            }
            let lower = text.to_ascii_lowercase();
            if RESERVED_STATE_NAMES.contains(&lower.as_str()) {
                return Err(CliError::Failed(
                    "token file path uses a reserved Patrol state name".to_string(),
                ));
            }
        }
    }
    Ok(())
}

pub fn ensure_not_root(euid: u32) -> Result<(), CliError> {
    if euid == 0 {
        Err(CliError::Failed(
            "offline commands refuse to run as root".to_string(),
        ))
    } else {
        Ok(())
    }
}

pub(crate) fn require_tty(tty: bool) -> Result<(), CliError> {
    if tty {
        Ok(())
    } else {
        Err(CliError::Failed(
            "password prompt requires a TTY (stdin and stderr must be terminals)".to_string(),
        ))
    }
}

fn map_store_error(error: StoreError) -> CliError {
    let message = match error {
        StoreError::Locked => {
            "offline store lock is held (Locked); stop the daemon before offline commands"
                .to_string()
        }
        StoreError::StateDirSymlink => "state directory must not be a symlink".to_string(),
        StoreError::StateDirNotDirectory => "state path is not a directory".to_string(),
        StoreError::StateDirPermissions { mode } => {
            format!("state directory permissions must be 0700 (found {mode:04o})")
        }
        StoreError::StateDirOwner { .. }
        | StoreError::ExpectedUidMismatch { .. }
        | StoreError::ManagedFileOwner { .. } => "state file owner mismatch".to_string(),
        StoreError::ManagedFilePermissions { mode } => {
            format!("state file permissions must be 0600 (found {mode:04o})")
        }
        StoreError::ManagedFileSymlink => "state file must not be a symlink".to_string(),
        StoreError::ManagedFileHardlink { links } => {
            format!("state file must not be hard linked (links {links})")
        }
        StoreError::ManagedFileNotFile => "state file must be a regular file".to_string(),
        StoreError::NotFound(entity) => format!("{entity} was not found"),
        StoreError::Conflict(message) => format!("conflict: {message}"),
        StoreError::Validation(message) => format!("validation failed: {message}"),
        StoreError::Denied(message) => format!("denied: {message}"),
        StoreError::Io(_) => "I/O error accessing state files".to_string(),
        other => format!("store error: {other}"),
    };
    CliError::Failed(message)
}

fn map_auth_error(error: AuthError) -> CliError {
    match error {
        AuthError::Validation(message) => CliError::Failed(message),
        AuthError::Store(error) => map_store_error(error),
        AuthError::Crypto => CliError::Failed("cryptographic operation failed".to_string()),
        _ => CliError::Failed("authentication operation failed".to_string()),
    }
}

fn open_store(state_dir: &Path, now: i64) -> Result<Store, CliError> {
    Store::open(StoreConfig::new(state_dir), now).map_err(map_store_error)
}

fn validate_existing_store_file(
    path: &Path,
    expected_uid: u32,
    label: &str,
) -> Result<(), CliError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(CliError::Failed(format!("{label} is missing")));
        }
        Err(_) => return Err(CliError::Failed(format!("{label} unavailable"))),
    };
    if meta.file_type().is_symlink() {
        return Err(CliError::Failed(format!("{label} must not be a symlink")));
    }
    if !meta.is_file() {
        return Err(CliError::Failed(format!("{label} must be a regular file")));
    }
    if meta.nlink() != 1 {
        return Err(CliError::Failed(format!("{label} must not be hard linked")));
    }
    if meta.uid() != expected_uid {
        return Err(CliError::Failed(format!("{label} owner mismatch")));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(CliError::Failed(format!(
            "{label} permissions must be 0600 (found {mode:04o})"
        )));
    }
    Ok(())
}

fn validate_existing_store(state_dir: &Path, expected_uid: u32) -> Result<(), CliError> {
    let meta = match fs::symlink_metadata(state_dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(CliError::Failed(
                "state directory does not exist".to_string(),
            ));
        }
        Err(_) => return Err(CliError::Failed("state directory unavailable".to_string())),
    };
    if meta.file_type().is_symlink() {
        return Err(CliError::Failed(
            "state directory must not be a symlink".to_string(),
        ));
    }
    if !meta.is_dir() {
        return Err(CliError::Failed(
            "state path is not a directory".to_string(),
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o700 {
        return Err(CliError::Failed(format!(
            "state directory permissions must be 0700 (found {mode:04o})"
        )));
    }
    if meta.uid() != expected_uid {
        return Err(CliError::Failed(
            "state directory owner mismatch".to_string(),
        ));
    }
    let db_path = state_dir.join("patrol.db");
    validate_existing_store_file(&db_path, expected_uid, "database file")?;
    validate_existing_store_file(
        &state_dir.join("patrol.lock"),
        expected_uid,
        "store lock file",
    )?;
    for sidecar in ["patrol.db-wal", "patrol.db-shm"] {
        let path = state_dir.join(sidecar);
        match fs::symlink_metadata(&path) {
            Ok(_) => validate_existing_store_file(&path, expected_uid, "store file")?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(CliError::Failed("store file unavailable".to_string())),
        }
    }
    let before = fs::symlink_metadata(&db_path)
        .map_err(|_| CliError::Failed("database file unavailable".to_string()))?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(&db_path)
        .map_err(|_| CliError::Failed("cannot open database file".to_string()))?;
    let after = file
        .metadata()
        .map_err(|_| CliError::Failed("database file metadata unavailable".to_string()))?;
    if before.dev() != after.dev() || before.ino() != after.ino() {
        return Err(CliError::Failed(
            "database file changed while opening".to_string(),
        ));
    }
    let mut header = [0u8; 16];
    file.read_exact(&mut header).map_err(|_| {
        CliError::Failed("database file is not a valid Patrol database".to_string())
    })?;
    if &header != b"SQLite format 3\0" {
        return Err(CliError::Failed(
            "database file is not a valid Patrol database".to_string(),
        ));
    }
    Ok(())
}

fn open_existing_store(state_dir: &Path, now: i64, expected_uid: u32) -> Result<Store, CliError> {
    validate_existing_store(state_dir, expected_uid)?;
    Store::open(StoreConfig::new(state_dir), now).map_err(map_store_error)
}

fn new_audit_id(prefix: &str) -> Result<String, CliError> {
    let random = random_hex_bytes(16).map_err(map_auth_error)?;
    Ok(format!("{prefix}_{random}"))
}

fn escape_output_field(value: &str) -> String {
    let mut escaped = String::new();
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '|' => escaped.push_str("\\|"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control()
                || matches!(
                    c,
                    '\u{2028}' | '\u{2029}'
                        | '\u{200e}' | '\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                ) =>
            {
                escaped.push_str(&format!("\\u{{{:x}}}", ch as u32));
            }
            c => escaped.push(c),
        }
    }
    escaped
}

fn validate_identifier(field: &str, value: &str) -> Result<(), CliError> {
    if value.trim().is_empty() {
        return Err(CliError::Failed(format!("{field} must not be empty")));
    }
    Ok(())
}

fn write_line(out: &mut dyn Write, line: &str) -> Result<(), CliError> {
    writeln!(out, "{line}").map_err(|_| CliError::Failed("cannot write output".to_string()))
}

fn flush_out(out: &mut dyn Write) -> Result<(), CliError> {
    out.flush()
        .map_err(|_| CliError::Failed("cannot write output".to_string()))
}

pub(crate) fn prompt_passwords(
    ctx: &mut CliContext<'_>,
    first_label: &str,
    second_label: &str,
) -> Result<String, CliError> {
    require_tty(ctx.tty)?;
    let first = (ctx.prompt)(first_label)?;
    let second = (ctx.prompt)(second_label)?;
    if first != second {
        return Err(CliError::Failed("passwords do not match".to_string()));
    }
    validate_password(&first).map_err(map_auth_error)?;
    let mut second_bytes = second.into_bytes();
    second_bytes.fill(0);
    Ok(first)
}

fn initialize_bootstrap_blind_key(store: &Store, euid: u32, now: i64) -> Result<(), CliError> {
    let failed = || CliError::Failed("blind key initialization failed; fail-closed".to_string());
    match BlindKey::load_from_state_dir(store.state_dir(), euid) {
        Ok(_key) => {
            let info = patrol_store::inspect_state(store.state_dir()).map_err(|_| failed())?;
            if !info.blind_key_marker {
                record_lifecycle_marker(store, BLIND_KEY_ACTION_INIT, now).map_err(|_| failed())?;
            }
            Ok(())
        }
        Err(BlindKeyError::Missing) => {
            let info = patrol_store::inspect_state(store.state_dir()).map_err(|_| failed())?;
            if info.requires_blind_key() {
                return Err(failed());
            }
            let _key =
                BlindKey::ensure_in_state_dir(store.state_dir(), euid).map_err(|_| failed())?;
            record_lifecycle_marker(store, BLIND_KEY_ACTION_INIT, now).map_err(|_| failed())?;
            Ok(())
        }
        Err(_) => Err(failed()),
    }
}

/// R6.3.2: a new state gets its own `trace_export.key` (separate from `blind.key`/`admin.key`).
/// An existing valid key is kept; an invalid one fails closed (use `trace-key rotate`).
fn initialize_trace_key(store: &Store, euid: u32) -> Result<(), CliError> {
    use patrol_server::trace::{TraceKey, TraceKeyError};
    match TraceKey::load(store.state_dir(), euid) {
        Ok(_) => Ok(()),
        Err(TraceKeyError::Missing) => TraceKey::create_new(store.state_dir(), euid)
            .map(|_| ())
            .map_err(|_| CliError::Failed("trace export key initialization failed".to_string())),
        Err(_) => Err(CliError::Failed(
            "trace export key is invalid; run trace-key rotate".to_string(),
        )),
    }
}

/// `patrol trace-key rotate`: explicit offline rotation under `patrol.lock`. A fresh random key
/// replaces any previous (valid, corrupt or absent) key; new `card_ref`/`run_id`/`id` values follow
/// and nothing already exported is reclassified.
pub fn trace_key_rotate(ctx: &mut CliContext<'_>, state_dir: &Path) -> Result<(), CliError> {
    let uid = ctx.euid;
    validate_existing_store(state_dir, uid)?;
    let store = open_existing_store(state_dir, ctx.now, uid)?;
    let key = patrol_server::trace::TraceKey::rotate(store.state_dir(), uid)
        .map_err(|_| CliError::Failed("trace export key rotation failed".to_string()))?;
    drop(store);
    write_line(ctx.out, &format!("trace-key: rotated {}", key.key_id()))?;
    flush_out(ctx.out)
}

pub fn bootstrap(
    ctx: &mut CliContext<'_>,
    state_dir: &Path,
    username: &str,
    id: Option<&str>,
) -> Result<(), CliError> {
    ensure_not_root(ctx.euid)?;
    validate_identifier("username", username)?;
    let id = id.unwrap_or(username);
    validate_identifier("id", id)?;
    require_tty(ctx.tty)?;
    let now = ctx.now;
    let store = open_store(state_dir, now)?;
    let users = store
        .read_view()
        .map_err(map_store_error)?
        .users()
        .map_err(map_store_error)?;
    if !users.is_empty() {
        return Err(CliError::Failed(
            "bootstrap requires an empty database (users already exist)".to_string(),
        ));
    }
    let password = prompt_passwords(ctx, "First admin password: ", "Confirm password: ")?;
    let password_hash = hash_password(&password).map_err(map_auth_error)?;
    let mut password_bytes = password.into_bytes();
    password_bytes.fill(0);
    initialize_bootstrap_blind_key(&store, ctx.euid, now)?;
    initialize_trace_key(&store, ctx.euid)?;
    let audit_id = new_audit_id("aud")?;
    let audit = AuditRecord::new(audit_id, "bootstrap.first_admin", "user", "ok");
    let mut audit = audit;
    audit.target_id = Some(id.to_string());
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    let admin_id = id.to_string();
    let username_owned = username.to_string();
    store
        .write(actor, now, move |txn| {
            txn.create_first_admin(
                &audit,
                NewFirstAdmin {
                    id: admin_id,
                    username: username_owned,
                    password_hash,
                },
            )
        })
        .map_err(|error| match error {
            StoreError::Conflict(_) => {
                CliError::Failed("bootstrap failed: database is no longer empty".to_string())
            }
            other => map_store_error(other),
        })?;
    write_line(ctx.out, "bootstrap: admin created")?;
    flush_out(ctx.out)
}

pub fn recover(ctx: &mut CliContext<'_>, state_dir: &Path, username: &str) -> Result<(), CliError> {
    ensure_not_root(ctx.euid)?;
    validate_identifier("username", username)?;
    require_tty(ctx.tty)?;
    let now = ctx.now;
    let store = open_existing_store(state_dir, now, ctx.euid)?;
    let user = store
        .read_view()
        .map_err(map_store_error)?
        .user_by_username(username)
        .map_err(map_store_error)?
        .ok_or_else(|| CliError::Failed("admin user was not found".to_string()))?;
    if user.role != UserRole::Admin {
        return Err(CliError::Failed(
            "recover only resets an active admin password".to_string(),
        ));
    }
    if user.disabled_at.is_some() {
        return Err(CliError::Failed(
            "recover only resets an active admin password".to_string(),
        ));
    }
    let password = prompt_passwords(ctx, "New admin password: ", "Confirm password: ")?;
    let password_hash = hash_password(&password).map_err(map_auth_error)?;
    let mut password_bytes = password.into_bytes();
    password_bytes.fill(0);
    let audit_id = new_audit_id("aud")?;
    let mut audit = AuditRecord::new(audit_id, "recover_admin", "user", "ok");
    audit.target_id = Some(user.id.clone());
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    let user_id = user.id.clone();
    store
        .write(actor, now, move |txn| {
            let Some(current) = txn.user_by_id(&user_id)? else {
                return Err(StoreError::Denied("admin user was not found".to_string()));
            };
            if current.role != UserRole::Admin || current.disabled_at.is_some() {
                return Err(StoreError::Denied(
                    "recover only resets an active admin password".to_string(),
                ));
            }
            txn.set_user_password(&audit, &user_id, &password_hash)
        })
        .map_err(map_store_error)?;
    write_line(
        ctx.out,
        "recover: admin password reset; sessions and tokens revoked",
    )?;
    flush_out(ctx.out)
}

pub fn validate_token_file_permissions(path: &Path, expected_uid: u32) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "token file unavailable".to_string())?;
    if meta.file_type().is_symlink() {
        return Err("token file must not be a symlink".to_string());
    }
    if !meta.is_file() {
        return Err("token file must be a regular file".to_string());
    }
    if meta.nlink() != 1 {
        return Err("token file must not be hard linked".to_string());
    }
    if meta.uid() != expected_uid {
        return Err("token file owner mismatch".to_string());
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(format!(
            "token file permissions must be 0600 (found {mode:04o})"
        ));
    }
    Ok(())
}

/// Validate an existing destination: it must be a regular 0600 single-link file owned by the
/// current user whose entire content is one valid PAT line (`patrol_pat_` + 64 lowercase hex + LF).
/// Returns its `(dev, ino)` fingerprint, or `None` when the destination does not exist yet.
fn read_existing_pat_target(
    path: &Path,
    expected_uid: u32,
) -> Result<Option<(u64, u64)>, CliError> {
    let before = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(CliError::Failed(
                "cannot inspect token file destination".to_string(),
            ))
        }
    };
    validate_token_file_permissions(path, expected_uid).map_err(CliError::Failed)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|_| CliError::Failed("cannot open existing token file".to_string()))?;
    let after = file
        .metadata()
        .map_err(|_| CliError::Failed("existing token file metadata unavailable".to_string()))?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || !after.is_file()
        || after.nlink() != 1
        || after.uid() != expected_uid
        || after.permissions().mode() & 0o777 != 0o600
    {
        return Err(CliError::Failed(
            "existing token file changed while opening".to_string(),
        ));
    }
    if after.len() != PAT_FILE_LEN as u64 {
        return Err(CliError::Failed(
            "existing token file does not contain a valid PAT".to_string(),
        ));
    }
    let mut bytes = [0u8; PAT_FILE_LEN];
    file.read_exact(&mut bytes)
        .map_err(|_| CliError::Failed("existing token file unreadable".to_string()))?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra).unwrap_or(0) != 0 {
        return Err(CliError::Failed(
            "existing token file does not contain a valid PAT".to_string(),
        ));
    }
    let text = std::str::from_utf8(&bytes[..PAT_FILE_LEN - 1]).map_err(|_| {
        CliError::Failed("existing token file does not contain a valid PAT".to_string())
    })?;
    if bytes[PAT_FILE_LEN - 1] != b'\n' || !text.starts_with(PAT_PREFIX) || !is_valid_pat(text) {
        return Err(CliError::Failed(
            "existing token file does not contain a valid PAT".to_string(),
        ));
    }
    Ok(Some((after.dev(), after.ino())))
}

/// Read and validate an existing explicit PAT file: regular 0600 single-link file owned by
/// `expected_uid` whose entire content is one `patrol_pat_` + 64 lowercase hex line.
pub(crate) fn read_pat_file(path: &Path, expected_uid: u32) -> Result<String, CliError> {
    let before = fs::symlink_metadata(path)
        .map_err(|_| CliError::Failed("token file unavailable".to_string()))?;
    validate_token_file_permissions(path, expected_uid).map_err(CliError::Failed)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|_| CliError::Failed("cannot open token file".to_string()))?;
    let after = file
        .metadata()
        .map_err(|_| CliError::Failed("token file metadata unavailable".to_string()))?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || !after.is_file()
        || after.nlink() != 1
        || after.uid() != expected_uid
        || after.permissions().mode() & 0o777 != 0o600
    {
        return Err(CliError::Failed(
            "token file changed while opening".to_string(),
        ));
    }
    if after.len() != PAT_FILE_LEN as u64 {
        return Err(CliError::Failed(
            "token file does not contain a valid PAT".to_string(),
        ));
    }
    let mut bytes = [0u8; PAT_FILE_LEN];
    file.read_exact(&mut bytes)
        .map_err(|_| CliError::Failed("token file unreadable".to_string()))?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra).unwrap_or(0) != 0 {
        return Err(CliError::Failed(
            "token file does not contain a valid PAT".to_string(),
        ));
    }
    let text = std::str::from_utf8(&bytes[..PAT_FILE_LEN - 1])
        .map_err(|_| CliError::Failed("token file does not contain a valid PAT".to_string()))?;
    if bytes[PAT_FILE_LEN - 1] != b'\n' || !text.starts_with(PAT_PREFIX) || !is_valid_pat(text) {
        return Err(CliError::Failed(
            "token file does not contain a valid PAT".to_string(),
        ));
    }
    Ok(text.to_string())
}

pub(crate) struct TokenFileWrite {
    temp_path: Option<PathBuf>,
    final_path: PathBuf,
    parent: PathBuf,
    expected_uid: u32,
    existing_fingerprint: Option<(u64, u64)>,
}

impl TokenFileWrite {
    pub(crate) fn prepare(
        state_dir: Option<&Path>,
        path: &Path,
        raw_token: &str,
        expected_uid: u32,
    ) -> Result<Self, CliError> {
        if path.as_os_str().is_empty() || path.file_name().is_none() {
            return Err(CliError::Failed(
                "an explicit token file path is required".to_string(),
            ));
        }
        match state_dir {
            Some(state_dir) => validate_token_destination_path(state_dir, path)?,
            None => validate_token_final_name(path)?,
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent_meta = fs::metadata(parent)
            .map_err(|_| CliError::Failed("token file directory unavailable".to_string()))?;
        if !parent_meta.is_dir() {
            return Err(CliError::Failed(
                "token file parent is not a directory".to_string(),
            ));
        }
        let existing_fingerprint = read_existing_pat_target(path, expected_uid)?;
        for _ in 0..8 {
            let suffix = random_hex_bytes(8).map_err(map_auth_error)?;
            let temp_path = parent.join(format!(
                "{TOKEN_TMP_PREFIX}{}-{}",
                std::process::id(),
                suffix
            ));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp_path)
            {
                Ok(mut file) => {
                    let result = (|| -> Result<(), CliError> {
                        file.write_all(raw_token.as_bytes())
                            .and_then(|_| file.write_all(b"\n"))
                            .map_err(|_| CliError::Failed("cannot write token file".to_string()))?;
                        file.sync_all()
                            .map_err(|_| CliError::Failed("cannot sync token file".to_string()))?;
                        let meta = file.metadata().map_err(|_| {
                            CliError::Failed("token file metadata unavailable".to_string())
                        })?;
                        if !meta.is_file()
                            || meta.permissions().mode() & 0o777 != 0o600
                            || meta.nlink() != 1
                            || meta.uid() != expected_uid
                        {
                            return Err(CliError::Failed(
                                "temporary token file security validation failed".to_string(),
                            ));
                        }
                        drop(file);
                        Ok(())
                    })();
                    if let Err(error) = result {
                        let _ = fs::remove_file(&temp_path);
                        return Err(error);
                    }
                    return Ok(Self {
                        temp_path: Some(temp_path),
                        final_path: path.to_path_buf(),
                        parent: parent.to_path_buf(),
                        expected_uid,
                        existing_fingerprint,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => break,
            }
        }
        Err(CliError::Failed(
            "cannot create temporary token file".to_string(),
        ))
    }

    pub(crate) fn commit(mut self) -> Result<(), CliError> {
        let temp = self
            .temp_path
            .take()
            .ok_or_else(|| CliError::Failed("token file was not prepared".to_string()))?;
        let current = match read_existing_pat_target(&self.final_path, self.expected_uid) {
            Ok(current) => current,
            Err(error) => {
                let _ = fs::remove_file(&temp);
                return Err(error);
            }
        };
        if current != self.existing_fingerprint {
            let _ = fs::remove_file(&temp);
            return Err(CliError::Failed(
                "token file destination changed before publish".to_string(),
            ));
        }
        if fs::rename(&temp, &self.final_path).is_err() {
            let _ = fs::remove_file(&temp);
            return Err(CliError::Failed("cannot publish token file".to_string()));
        }
        let final_meta = match fs::symlink_metadata(&self.final_path) {
            Ok(meta) => meta,
            Err(_) => {
                let _ = fs::remove_file(&self.final_path);
                return Err(CliError::Failed(
                    "token file verification failed".to_string(),
                ));
            }
        };
        if final_meta.file_type().is_symlink()
            || !final_meta.is_file()
            || final_meta.nlink() != 1
            || final_meta.uid() != self.expected_uid
            || final_meta.permissions().mode() & 0o777 != 0o600
        {
            let _ = fs::remove_file(&self.final_path);
            return Err(CliError::Failed(
                "published token file security validation failed".to_string(),
            ));
        }
        if let Ok(dir) = File::open(&self.parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

impl Drop for TokenFileWrite {
    fn drop(&mut self) {
        if let Some(temp) = self.temp_path.take() {
            let _ = fs::remove_file(temp);
        }
    }
}

pub fn token_create(
    ctx: &mut CliContext<'_>,
    state_dir: &Path,
    user_id: &str,
    label: &str,
    token_file: &Path,
) -> Result<(), CliError> {
    token_create_with_hook(ctx, state_dir, user_id, label, token_file, || {})
}

fn token_create_with_hook<AfterDbCreate>(
    ctx: &mut CliContext<'_>,
    state_dir: &Path,
    user_id: &str,
    label: &str,
    token_file: &Path,
    after_db_create: AfterDbCreate,
) -> Result<(), CliError>
where
    AfterDbCreate: FnOnce(),
{
    ensure_not_root(ctx.euid)?;
    validate_identifier("user-id", user_id)?;
    validate_identifier("label", label)?;
    validate_token_destination_path(state_dir, token_file)?;
    let now = ctx.now;
    let euid = ctx.euid;
    let store = open_existing_store(state_dir, now, ctx.euid)?;
    let user = store
        .read_view()
        .map_err(map_store_error)?
        .user_by_id(user_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CliError::Failed("user was not found".to_string()))?;
    if user.disabled_at.is_some() {
        return Err(CliError::Failed("user is disabled".to_string()));
    }
    let expiry = now
        .checked_add(PAT_DEFAULT_TTL_MS)
        .ok_or_else(|| CliError::Failed("timestamp overflow".to_string()))?;
    let raw_token = generate_pat_token().map_err(map_auth_error)?;
    let token_hash = hash_token(raw_token.expose());
    let token_id = format!("tok_{}", random_hex_bytes(16).map_err(map_auth_error)?);
    let file_write =
        TokenFileWrite::prepare(Some(state_dir), token_file, raw_token.expose(), euid)?;
    let audit_id = new_audit_id("aud")?;
    let mut audit = AuditRecord::new(audit_id, "auth.pat.create", "token", "ok");
    audit.target_id = Some(token_id.clone());
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    let token_id_owned = token_id.clone();
    let user_id_owned = user_id.to_string();
    let label_owned = label.to_string();
    let create_result = store.write(actor, now, move |txn| {
        txn.create_token(
            &audit,
            NewToken {
                id: token_id_owned,
                token_hash,
                user_id: user_id_owned,
                label: label_owned,
                expires_at: Some(expiry),
            },
        )
    });
    if let Err(error) = create_result {
        return Err(map_store_error(error));
    }
    after_db_create();
    if let Err(error) = file_write.commit() {
        // Best-effort revocation so a token that was never displayed cannot remain active.
        let revoke_audit =
            AuditRecord::new(new_audit_id("aud")?, "auth.pat.revoke", "token", "denied");
        let mut revoke_audit = revoke_audit;
        revoke_audit.target_id = Some(token_id.clone());
        let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
        let token_id_cleanup = token_id.clone();
        let _cleanup_result = store.write(actor, now, move |txn| {
            txn.revoke_token(&revoke_audit, &token_id_cleanup)
        });
        return Err(error);
    }
    write_line(ctx.out, &format!("token-id: {token_id}"))?;
    write_line(ctx.out, &format!("expires-at: {expiry}"))?;
    write_line(ctx.out, raw_token.expose())?;
    flush_out(ctx.out)
}

pub fn token_list(
    ctx: &mut CliContext<'_>,
    state_dir: &Path,
    user_id: &str,
) -> Result<(), CliError> {
    ensure_not_root(ctx.euid)?;
    validate_identifier("user-id", user_id)?;
    let now = ctx.now;
    let store = open_existing_store(state_dir, now, ctx.euid)?;
    let view = store.read_view().map_err(map_store_error)?;
    if view.user_by_id(user_id).map_err(map_store_error)?.is_none() {
        return Err(CliError::Failed("user was not found".to_string()));
    }
    let tokens = view.tokens_for_user(user_id).map_err(map_store_error)?;
    drop(view);
    for token in tokens {
        let status = if token.revoked_at.is_some() {
            "revoked"
        } else if token.expires_at.is_some_and(|expiry| now >= expiry) {
            "expired"
        } else {
            "active"
        };
        let expires = token
            .expires_at
            .map_or_else(|| "never".to_string(), |expiry| expiry.to_string());
        write_line(
            ctx.out,
            &format!(
                "token-id={} | user-id={} | label={} | expires-at={} | status={}",
                escape_output_field(&token.id),
                escape_output_field(&token.user_id),
                escape_output_field(&token.label),
                escape_output_field(&expires),
                escape_output_field(status),
            ),
        )?;
    }
    flush_out(ctx.out)
}

pub fn token_revoke(
    ctx: &mut CliContext<'_>,
    state_dir: &Path,
    token_id: &str,
) -> Result<(), CliError> {
    ensure_not_root(ctx.euid)?;
    validate_identifier("token-id", token_id)?;
    let now = ctx.now;
    let store = open_existing_store(state_dir, now, ctx.euid)?;
    let audit_id = new_audit_id("aud")?;
    let mut audit = AuditRecord::new(audit_id, "auth.pat.revoke", "token", "ok");
    audit.target_id = Some(token_id.to_string());
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    let token_id_owned = token_id.to_string();
    store
        .write(actor, now, move |txn| {
            txn.revoke_token(&audit, &token_id_owned)
        })
        .map_err(map_store_error)?;
    write_line(ctx.out, &format!("revoked token: {token_id}"))?;
    flush_out(ctx.out)
}

pub fn token_revoke_all(
    ctx: &mut CliContext<'_>,
    state_dir: &Path,
    user_id: &str,
) -> Result<(), CliError> {
    ensure_not_root(ctx.euid)?;
    validate_identifier("user-id", user_id)?;
    let now = ctx.now;
    let store = open_existing_store(state_dir, now, ctx.euid)?;
    let audit_id = new_audit_id("aud")?;
    let mut audit = AuditRecord::new(audit_id, "auth.pat.revoke_all", "user", "ok");
    audit.target_id = Some(user_id.to_string());
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    let user_id_owned = user_id.to_string();
    let revoked = store
        .write(actor, now, move |txn| {
            txn.revoke_all_user_tokens(&audit, &user_id_owned)
        })
        .map_err(map_store_error)?;
    write_line(ctx.out, &format!("revoked tokens: {revoked}"))?;
    flush_out(ctx.out)
}

// ---------------- R2.1.3 offline bundle backup / restore ----------------

fn sha256_file(path: &Path) -> Result<(Vec<u8>, String), CliError> {
    let bytes =
        fs::read(path).map_err(|_| CliError::Failed("bundle file unreadable".to_string()))?;
    let digest = patrol_store::sha256_hex(&bytes);
    Ok((bytes, digest))
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_hex16(text: &str) -> bool {
    text.len() == 16 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_bundle_file(path: &Path, expected_uid: u32, max_bytes: u64) -> Result<u64, CliError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| CliError::Failed("bundle file missing".to_string()))?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != expected_uid
        || meta.permissions().mode() & 0o777 != 0o600
        || meta.len() > max_bytes
    {
        return Err(CliError::Failed("bundle file metadata invalid".to_string()));
    }
    Ok(meta.len())
}

fn exact_keys(object: &serde_json::Map<String, Value>, keys: &[&str]) -> bool {
    object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
}

fn parse_bundle_manifest(
    bundle_dir: &Path,
    expected_uid: u32,
) -> Result<patrol_store::BundleRestoreInput, CliError> {
    let manifest_path = bundle_dir.join("manifest.json");
    validate_bundle_file(&manifest_path, expected_uid, 1024 * 1024)?;
    let manifest_bytes = fs::read(&manifest_path)
        .map_err(|_| CliError::Failed("manifest unreadable".to_string()))?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| CliError::Failed("manifest invalid".to_string()))?;
    let top = manifest
        .as_object()
        .ok_or_else(|| CliError::Failed("manifest invalid".to_string()))?;
    // R6.3.2: v3 adds the closed `trace_key` entry (object or null); v2 is still accepted.
    let v2_keys: &[&str] = &[
        "format",
        "schema_version",
        "database",
        "key",
        "evidence",
        "refs",
    ];
    let v3_keys: &[&str] = &[
        "format",
        "schema_version",
        "database",
        "key",
        "trace_key",
        "evidence",
        "refs",
    ];
    let is_v3 = match top.get("format").and_then(Value::as_str) {
        Some("patrol-bundle-v2") if exact_keys(top, v2_keys) => false,
        Some("patrol-bundle-v3") if exact_keys(top, v3_keys) => true,
        _ => return Err(CliError::Failed("manifest format invalid".to_string())),
    };
    if top["schema_version"].as_i64() != Some(1) {
        return Err(CliError::Failed("manifest format invalid".to_string()));
    }
    let database = top["database"]
        .as_object()
        .ok_or_else(|| CliError::Failed("manifest database invalid".to_string()))?;
    if !exact_keys(database, &["file", "sha256", "size", "schema_version"])
        || database["file"].as_str() != Some("patrol.db")
        || database["sha256"].as_str().is_none_or(|s| !is_hex64(s))
        || database["schema_version"].as_i64().is_none_or(|v| v < 1)
    {
        return Err(CliError::Failed("manifest database invalid".to_string()));
    }
    let db_size = database["size"]
        .as_u64()
        .ok_or_else(|| CliError::Failed("manifest database invalid".to_string()))?;
    let db_path = bundle_dir.join("patrol.db");
    let actual_db_size = validate_bundle_file(&db_path, expected_uid, 256 * 1024 * 1024)?;
    if actual_db_size != db_size {
        return Err(CliError::Failed(
            "bundle database size mismatch".to_string(),
        ));
    }
    let (_, db_sha) = sha256_file(&db_path)?;
    if Some(db_sha.as_str()) != database["sha256"].as_str() {
        return Err(CliError::Failed(
            "bundle database digest mismatch".to_string(),
        ));
    }
    let key = top["key"]
        .as_object()
        .ok_or_else(|| CliError::Failed("manifest key invalid".to_string()))?;
    if !exact_keys(key, &["file", "sha256", "size", "kid", "fingerprint"])
        || key["file"].as_str() != Some("blind.key")
        || key["size"].as_u64() != Some(32)
        || key["sha256"].as_str().is_none_or(|s| !is_hex64(s))
        || key["kid"].as_str().is_none()
        || key["fingerprint"].as_str().is_none_or(|s| !is_hex16(s))
    {
        return Err(CliError::Failed("manifest key invalid".to_string()));
    }
    let key_path = bundle_dir.join("blind.key");
    validate_bundle_file(&key_path, expected_uid, 32)?;
    let loaded_key = BlindKey::load_from_state_dir(bundle_dir, expected_uid)
        .map_err(|_| CliError::Failed("bundle blind key invalid".to_string()))?;
    let fingerprint = key["fingerprint"].as_str().unwrap().to_string();
    let kid = key["kid"].as_str().unwrap().to_string();
    if loaded_key.fingerprint() != fingerprint
        || loaded_key.key_id() != kid
        || kid != format!("v1:{fingerprint}")
    {
        return Err(CliError::Failed(
            "bundle blind key metadata mismatch".to_string(),
        ));
    }
    let (_, key_sha) = sha256_file(&key_path)?;
    if Some(key_sha.as_str()) != key["sha256"].as_str() {
        return Err(CliError::Failed(
            "bundle blind key digest mismatch".to_string(),
        ));
    }
    let evidence_entries = top["evidence"]
        .as_array()
        .ok_or_else(|| CliError::Failed("manifest evidence invalid".to_string()))?;
    if evidence_entries.len() > 4096 {
        return Err(CliError::Failed(
            "manifest evidence exceeds cap".to_string(),
        ));
    }
    let evidence_dir = bundle_dir.join("evidence");
    let evidence_meta = fs::symlink_metadata(&evidence_dir)
        .map_err(|_| CliError::Failed("bundle evidence directory missing".to_string()))?;
    if evidence_meta.file_type().is_symlink()
        || !evidence_meta.is_dir()
        || evidence_meta.uid() != expected_uid
        || evidence_meta.permissions().mode() & 0o777 != 0o700
    {
        return Err(CliError::Failed(
            "bundle evidence directory invalid".to_string(),
        ));
    }
    let mut evidence_files: Vec<(PathBuf, String)> = Vec::new();
    let mut seen_names = std::collections::BTreeSet::new();
    for entry in evidence_entries {
        let obj = entry
            .as_object()
            .ok_or_else(|| CliError::Failed("manifest evidence invalid".to_string()))?;
        if !exact_keys(obj, &["file", "sha256", "size"]) {
            return Err(CliError::Failed("manifest evidence invalid".to_string()));
        }
        let file = obj["file"]
            .as_str()
            .ok_or_else(|| CliError::Failed("manifest evidence invalid".to_string()))?;
        let Some(name) = file.strip_prefix("evidence/") else {
            return Err(CliError::Failed("manifest evidence invalid".to_string()));
        };
        if !is_hex64(name) || !seen_names.insert(name.to_string()) {
            return Err(CliError::Failed("manifest evidence invalid".to_string()));
        }
        let size = obj["size"]
            .as_u64()
            .ok_or_else(|| CliError::Failed("manifest evidence invalid".to_string()))?;
        let sha = obj["sha256"]
            .as_str()
            .ok_or_else(|| CliError::Failed("manifest evidence invalid".to_string()))?;
        if !is_hex64(sha) || size == 0 || size > 64 * 1024 {
            return Err(CliError::Failed("manifest evidence invalid".to_string()));
        }
        let path = bundle_dir.join(file);
        let actual = validate_bundle_file(&path, expected_uid, 64 * 1024)?;
        if actual != size {
            return Err(CliError::Failed(
                "bundle evidence size mismatch".to_string(),
            ));
        }
        let (_, digest) = sha256_file(&path)?;
        if digest != sha {
            return Err(CliError::Failed(
                "bundle evidence digest mismatch".to_string(),
            ));
        }
        evidence_files.push((path, name.to_string()));
    }
    let dir_entries = fs::read_dir(&evidence_dir)
        .map_err(|_| CliError::Failed("bundle evidence unreadable".to_string()))?;
    let mut dir_names = std::collections::BTreeSet::new();
    for entry in dir_entries {
        let entry =
            entry.map_err(|_| CliError::Failed("bundle evidence unreadable".to_string()))?;
        let entry_name = entry
            .file_name()
            .into_string()
            .map_err(|_| CliError::Failed("bundle evidence invalid".to_string()))?;
        if !dir_names.insert(entry_name) {
            return Err(CliError::Failed("bundle evidence invalid".to_string()));
        }
    }
    if dir_names != seen_names {
        return Err(CliError::Failed("bundle evidence set mismatch".to_string()));
    }
    let refs = top["refs"]
        .as_array()
        .ok_or_else(|| CliError::Failed("manifest refs invalid".to_string()))?;
    let mut ref_present = std::collections::BTreeMap::new();
    for entry in refs {
        let obj = entry
            .as_object()
            .ok_or_else(|| CliError::Failed("manifest refs invalid".to_string()))?;
        if !exact_keys(obj, &["ref", "present"]) {
            return Err(CliError::Failed("manifest refs invalid".to_string()));
        }
        let r = obj["ref"]
            .as_str()
            .ok_or_else(|| CliError::Failed("manifest refs invalid".to_string()))?;
        let present = obj["present"]
            .as_bool()
            .ok_or_else(|| CliError::Failed("manifest refs invalid".to_string()))?;
        if !is_hex64(r) || ref_present.insert(r.to_string(), present).is_some() {
            return Err(CliError::Failed("manifest refs invalid".to_string()));
        }
    }
    let present_set: std::collections::BTreeSet<String> = ref_present
        .iter()
        .filter(|(_, present)| **present)
        .map(|(name, _)| name.clone())
        .collect();
    if present_set != seen_names {
        return Err(CliError::Failed("manifest refs mismatch".to_string()));
    }
    let trace_key_file = if is_v3 {
        parse_trace_key_entry(bundle_dir, expected_uid, &top["trace_key"], &key_path)?
    } else {
        None
    };
    // A key file the manifest does not declare (v2, or v3 with `trace_key: null`) is refused.
    if trace_key_file.is_none()
        && fs::symlink_metadata(bundle_dir.join(patrol_store::TRACE_KEY_FILENAME)).is_ok()
    {
        return Err(CliError::Failed(
            "bundle trace key not declared".to_string(),
        ));
    }
    Ok(patrol_store::BundleRestoreInput {
        database_file: db_path,
        key_file: key_path,
        key_fingerprint: fingerprint,
        key_id: kid,
        evidence_files,
        trace_key_file,
    })
}

/// Closed v3 `trace_key` entry: `null` or exactly `{file:"trace_export.key", sha256, size:32}`
/// with a matching protected file whose bytes differ from `blind.key`.
fn parse_trace_key_entry(
    bundle_dir: &Path,
    expected_uid: u32,
    entry: &Value,
    blind_key_path: &Path,
) -> Result<Option<PathBuf>, CliError> {
    if entry.is_null() {
        return Ok(None);
    }
    let invalid = || CliError::Failed("manifest trace key invalid".to_string());
    let obj = entry.as_object().ok_or_else(invalid)?;
    if !exact_keys(obj, &["file", "sha256", "size"])
        || obj["file"].as_str() != Some(patrol_store::TRACE_KEY_FILENAME)
        || obj["size"].as_u64() != Some(32)
        || obj["sha256"].as_str().is_none_or(|s| !is_hex64(s))
    {
        return Err(invalid());
    }
    let path = bundle_dir.join(patrol_store::TRACE_KEY_FILENAME);
    validate_bundle_file(&path, expected_uid, 32)?;
    let (bytes, digest) = sha256_file(&path)?;
    let (blind_bytes, _) = sha256_file(blind_key_path)?;
    let same_as_blind = bytes == blind_bytes;
    let all_zero = bytes.len() != 32 || bytes.iter().all(|byte| *byte == 0);
    let mut wipe = bytes;
    wipe.fill(0);
    let mut wipe_blind = blind_bytes;
    wipe_blind.fill(0);
    if Some(digest.as_str()) != obj["sha256"].as_str() {
        return Err(CliError::Failed(
            "bundle trace key digest mismatch".to_string(),
        ));
    }
    if same_as_blind || all_zero {
        return Err(invalid());
    }
    Ok(Some(path))
}

pub fn backup(
    ctx: &mut CliContext<'_>,
    state_dir: &Path,
    destination: &Path,
) -> Result<(), CliError> {
    let uid = ctx.euid;
    validate_existing_store(state_dir, uid)?;
    let key = BlindKey::load_from_state_dir(state_dir, uid)
        .map_err(|_| CliError::Failed("blind key is missing or invalid".to_string()))?;
    let key_path = state_dir.join("blind.key");
    let mut raw_key =
        fs::read(&key_path).map_err(|_| CliError::Failed("blind key is unreadable".to_string()))?;
    if raw_key.len() != 32 {
        raw_key.fill(0);
        return Err(CliError::Failed("blind key length invalid".to_string()));
    }
    let fingerprint = key.fingerprint();
    let kid = key.key_id();
    // R6.3.2: include `trace_export.key` when present; a present but invalid key fails the
    // backup (fail-closed), an absent key yields `trace_key: null`.
    let trace_key = match patrol_server::trace::TraceKey::load(state_dir, uid) {
        Ok(key) => Some(key),
        Err(patrol_server::trace::TraceKeyError::Missing) => None,
        Err(_) => {
            raw_key.fill(0);
            return Err(CliError::Failed("trace export key is invalid".to_string()));
        }
    };
    let mut trace_raw = match &trace_key {
        Some(_) => {
            let bytes = fs::read(state_dir.join(patrol_store::TRACE_KEY_FILENAME))
                .map_err(|_| CliError::Failed("trace export key is unreadable".to_string()));
            match bytes {
                Ok(bytes) => Some(bytes),
                Err(error) => {
                    raw_key.fill(0);
                    return Err(error);
                }
            }
        }
        None => None,
    };
    let store = open_existing_store(state_dir, ctx.now, uid)?;
    let result = store
        .backup_bundle(
            destination,
            ctx.now,
            &raw_key,
            &fingerprint,
            &kid,
            trace_raw.as_deref(),
        )
        .map_err(map_store_error);
    raw_key.fill(0);
    if let Some(bytes) = trace_raw.as_mut() {
        bytes.fill(0);
    }
    let report = result?;
    let line = serde_json::json!({
        "backup": "ok",
        "schema_version": report.schema_version,
        "files": report.files,
        "evidence": report.evidence,
        "database_bytes": report.database_bytes,
    })
    .to_string();
    crate::write_line(ctx.out, &line)?;
    crate::write_line(ctx.out, "")
}

pub fn restore(ctx: &mut CliContext<'_>, bundle: &Path, state_dir: &Path) -> Result<(), CliError> {
    let uid = ctx.euid;
    let bundle_abs = normalize_absolute_path(bundle)?;
    let meta = fs::symlink_metadata(&bundle_abs)
        .map_err(|_| CliError::Failed("bundle directory missing".to_string()))?;
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.uid() != uid
        || meta.permissions().mode() & 0o777 != 0o700
    {
        return Err(CliError::Failed(
            "bundle directory metadata invalid".to_string(),
        ));
    }
    let entries: std::collections::BTreeSet<String> = fs::read_dir(&bundle_abs)
        .map_err(|_| CliError::Failed("bundle directory unreadable".to_string()))?
        .map(|entry| {
            entry
                .map_err(|_| CliError::Failed("bundle directory unreadable".to_string()))?
                .file_name()
                .into_string()
                .map_err(|_| CliError::Failed("bundle entry invalid".to_string()))
        })
        .collect::<Result<_, _>>()?;
    let mut expected_entries: std::collections::BTreeSet<String> =
        ["manifest.json", "patrol.db", "blind.key", "evidence"]
            .into_iter()
            .map(str::to_string)
            .collect();
    if entries.contains(patrol_store::TRACE_KEY_FILENAME) {
        expected_entries.insert(patrol_store::TRACE_KEY_FILENAME.to_string());
    }
    if entries != expected_entries {
        return Err(CliError::Failed("bundle entry set invalid".to_string()));
    }
    let input = parse_bundle_manifest(&bundle_abs, uid)?;
    let target_abs = normalize_absolute_path(state_dir)?;
    if target_abs == bundle_abs {
        return Err(CliError::Failed(
            "restore target must differ from bundle".to_string(),
        ));
    }
    let canonical_bundle = fs::canonicalize(&bundle_abs)
        .map_err(|_| CliError::Failed("bundle path invalid".to_string()))?;
    if let Ok(canonical_target) = fs::canonicalize(&target_abs) {
        if canonical_target == canonical_bundle
            || canonical_target.starts_with(&canonical_bundle)
            || canonical_bundle.starts_with(&canonical_target)
        {
            return Err(CliError::Failed(
                "restore target aliases bundle".to_string(),
            ));
        }
    } else if target_abs.starts_with(&bundle_abs) || bundle_abs.starts_with(&target_abs) {
        return Err(CliError::Failed(
            "restore target aliases bundle".to_string(),
        ));
    }
    let report =
        patrol_store::restore_bundle(&input, &target_abs, ctx.now).map_err(map_store_error)?;
    let line = serde_json::json!({
        "restore": "ok",
        "revoked_sessions": report.revoked_sessions,
        "revoked_tokens": report.revoked_tokens,
        "quarantined_outbox": report.quarantined_outbox,
    })
    .to_string();
    crate::write_line(ctx.out, &line)?;
    crate::write_line(ctx.out, "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    const NOW: i64 = 1_700_000_000_000;
    static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestState {
        root: PathBuf,
        state: PathBuf,
        uid: u32,
    }

    impl TestState {
        fn new() -> Self {
            let counter = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "patrol-cli-offline-unit-{}-{}",
                std::process::id(),
                counter
            ));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .expect("temp root");
            let state = root.join("state");
            let store = Store::open(StoreConfig::new(&state), NOW).expect("store");
            let audit = AuditRecord::new("aud-unit-admin", "bootstrap.first_admin", "user", "ok");
            let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
            store
                .write(actor, NOW, move |txn| {
                    txn.create_first_admin(
                        &audit,
                        NewFirstAdmin {
                            id: "admin".to_string(),
                            username: "admin".to_string(),
                            password_hash: "phc-unused".to_string(),
                        },
                    )
                })
                .expect("first admin");
            drop(store);
            let uid = fs::symlink_metadata(&state).expect("state meta").uid();
            Self { root, state, uid }
        }
    }

    impl Drop for TestState {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn write_mode(path: &Path, mode: u32, contents: &[u8]) {
        fs::write(path, contents).expect("write");
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode");
    }

    fn run_token_create<F>(
        state: &TestState,
        target: &Path,
        hook: F,
    ) -> (Result<(), CliError>, String)
    where
        F: FnOnce(),
    {
        let mut output = Vec::new();
        let mut prompt = |_label: &str| -> Result<String, CliError> {
            Err(CliError::Failed("unexpected prompt".to_string()))
        };
        let result = {
            let mut ctx = CliContext {
                euid: state.uid,
                tty: false,
                now: NOW,
                out: &mut output,
                prompt: &mut prompt,
            };
            token_create_with_hook(&mut ctx, &state.state, "admin", "unit-token", target, hook)
        };
        (result, String::from_utf8(output).expect("utf8"))
    }

    #[test]
    fn token_create_revokes_token_when_file_publish_fails() {
        let env = TestState::new();
        let target = env.root.join("publish-fail.token");
        let target_for_hook = target.clone();
        let (result, output) = run_token_create(&env, &target, move || {
            write_mode(&target_for_hook, 0o600, b"swapped-non-pat\n");
        });
        assert!(matches!(result, Err(CliError::Failed(_))), "{result:?}");
        assert!(format!("{result:?}").contains("valid PAT"));
        assert!(
            output.is_empty(),
            "raw token must not be printed on failure"
        );
        assert_eq!(fs::read(&target).unwrap(), b"swapped-non-pat\n");
        assert!(fs::read_dir(&env.root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .all(|name| !name.starts_with(".patrol-token-tmp-")));
        let store = Store::open(StoreConfig::new(&env.state), NOW).expect("reopen");
        let view = store.read_view().expect("view");
        let tokens = view.tokens_for_user("admin").expect("tokens");
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].revoked_at, Some(NOW));
        assert!(view
            .token_active_by_id(&tokens[0].id, NOW)
            .expect("active lookup")
            .is_none());
        let audits = view.audit_entries().expect("audits");
        assert!(audits
            .iter()
            .any(|entry| entry.action == "auth.pat.create" && entry.result == "ok"));
        let cleanup = audits
            .iter()
            .find(|entry| entry.action == "auth.pat.revoke" && entry.result == "denied")
            .expect("cleanup revocation audit");
        assert_eq!(cleanup.target_id.as_deref(), Some(tokens[0].id.as_str()));
        assert_eq!(cleanup.actor_id, "system");
        assert_eq!(cleanup.actor_kind, StoreActorKind::System);
        assert_eq!(cleanup.origin, Origin::System);
    }

    #[test]
    fn token_create_rejects_destination_swapped_between_check_and_rename() {
        let env = TestState::new();
        let target = env.root.join("swapped.token");
        let old_pat = format!("patrol_pat_{}\n", "a".repeat(64));
        let new_pat = format!("patrol_pat_{}\n", "b".repeat(64));
        write_mode(&target, 0o600, old_pat.as_bytes());
        // Create the replacement while the old inode still exists so the swap file is guaranteed
        // to have a different (dev, ino) fingerprint even on filesystems that reuse freed inodes.
        let replacement = env.root.join("replacement.token");
        write_mode(&replacement, 0o600, new_pat.as_bytes());
        let target_for_hook = target.clone();
        let (result, output) = run_token_create(&env, &target, move || {
            fs::rename(&replacement, &target_for_hook).expect("swap destination atomically");
        });
        assert!(matches!(result, Err(CliError::Failed(_))), "{result:?}");
        assert!(
            format!("{result:?}").contains("changed before publish"),
            "{result:?}"
        );
        assert!(output.is_empty());
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            new_pat,
            "swapped destination must not be replaced"
        );
        let store = Store::open(StoreConfig::new(&env.state), NOW).expect("reopen");
        let view = store.read_view().expect("view");
        let tokens = view.tokens_for_user("admin").expect("tokens");
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].revoked_at, Some(NOW));
        assert!(view
            .token_active_by_id(&tokens[0].id, NOW)
            .expect("active lookup")
            .is_none());
        drop(view);
        drop(store);
        assert!(fs::read_dir(&env.root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .all(|name| !name.starts_with(".patrol-token-tmp-")));
    }
}
