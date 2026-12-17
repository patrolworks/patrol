//! Offline local-trusted administration: bootstrap, admin recovery and PAT file/DB operations.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::{CliContext, CliError};
use patrol_auth::{
    generate_pat_token, hash_password, hash_token, is_valid_pat, random_hex_bytes,
    validate_password, AuthError, PAT_DEFAULT_TTL_MS, PAT_PREFIX,
};
use patrol_store::{
    ActorContext, ActorKind as StoreActorKind, AuditRecord, NewFirstAdmin, NewToken, Origin, Store,
    StoreConfig, StoreError, UserRole,
};

const TOKEN_TMP_PREFIX: &str = ".patrol-token-tmp-";
const PAT_FILE_LEN: usize = 11 + 64 + 1;
const RESERVED_STATE_NAMES: [&str; 7] = [
    "patrol.db",
    "patrol.db-wal",
    "patrol.db-shm",
    "patrol.lock",
    "admin.key",
    "blind.key",
    "backups",
];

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
compile_error!("unsupported Linux architecture for O_NOFOLLOW");
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("unsupported target OS for offline token files");

fn component_is_reserved(component: &std::ffi::OsStr) -> bool {
    let lowered = component.to_string_lossy().to_lowercase();
    RESERVED_STATE_NAMES.contains(&lowered.as_str())
}

fn validate_reserved_token_path(path: &Path) -> Result<(), CliError> {
    for component in path.components() {
        if let std::path::Component::Normal(name) = component {
            if component_is_reserved(name) {
                return Err(CliError::Failed(
                    "token file path uses a reserved Patrol state name".to_string(),
                ));
            }
        }
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(canonical_parent) = fs::canonicalize(parent) {
        for component in canonical_parent.components() {
            if let std::path::Component::Normal(name) = component {
                if component_is_reserved(name) {
                    return Err(CliError::Failed(
                        "token file path uses a reserved Patrol state name".to_string(),
                    ));
                }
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

fn require_tty(tty: bool) -> Result<(), CliError> {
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

fn prompt_passwords(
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

struct TokenFileWrite {
    temp_path: Option<PathBuf>,
    final_path: PathBuf,
    parent: PathBuf,
    expected_uid: u32,
    existing_fingerprint: Option<(u64, u64)>,
}

impl TokenFileWrite {
    fn prepare(path: &Path, raw_token: &str, expected_uid: u32) -> Result<Self, CliError> {
        if path.as_os_str().is_empty() || path.file_name().is_none() {
            return Err(CliError::Failed(
                "an explicit token file path is required".to_string(),
            ));
        }
        validate_reserved_token_path(path)?;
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

    fn commit(mut self) -> Result<(), CliError> {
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
    ensure_not_root(ctx.euid)?;
    validate_identifier("user-id", user_id)?;
    validate_identifier("label", label)?;
    validate_reserved_token_path(token_file)?;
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
    let file_write = TokenFileWrite::prepare(token_file, raw_token.expose(), euid)?;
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
