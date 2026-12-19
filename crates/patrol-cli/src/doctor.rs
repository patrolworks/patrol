//! `patrol doctor`: local-trusted runtime limits and state-file permission checks.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::offline::{ensure_not_root, validate_token_file_permissions};
use crate::CliError;

pub const LOCAL_TRUSTED_LINES: [&str; 7] = [
    "runtime: local-trusted",
    "same-uid: the daemon and the operators share one OS account",
    "sandbox: the worktree and this process are not a sandbox",
    "readable-by-local-agent: database, token files, admin.key, blind.key, trace_export.key",
    "http: loopback HTTP is not TLS",
    "cookie: session cookies are visible to other local ports and services on the same host",
    "loopback: loopback is not authentication",
];

/// Print the fixed local-trusted text, then validate state-directory permissions. Output/errors
/// never include the state-directory path or file secrets.
pub fn run_doctor(
    state_dir: &Path,
    token_file: Option<&Path>,
    euid: u32,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    ensure_not_root(euid)?;
    for line in LOCAL_TRUSTED_LINES {
        writeln!(out, "{line}")
            .map_err(|_| CliError::Failed("cannot write doctor output".to_string()))?;
    }
    out.flush()
        .map_err(|_| CliError::Failed("cannot write doctor output".to_string()))?;
    validate_state_permissions(state_dir, token_file, euid)
        .map_err(|issue| CliError::Failed(format!("doctor permission check failed: {issue}")))?;
    let inspection = patrol_store::inspect_state(state_dir)
        .map_err(|_| CliError::Failed("doctor schema inspection failed".to_string()))?;
    if inspection.valid_database {
        writeln!(out, "schema: v{}", inspection.schema_version)
            .map_err(|_| CliError::Failed("cannot write doctor output".to_string()))?;
        match inspection.stream_epoch {
            Some(epoch) => {
                let text: String = epoch.iter().map(|byte| format!("{byte:02x}")).collect();
                writeln!(out, "stream_epoch: {text}")
                    .map_err(|_| CliError::Failed("cannot write doctor output".to_string()))?;
            }
            None if inspection.schema_version >= 2 => {
                return Err(CliError::Failed(
                    "stream_epoch is missing for schema v2".to_string(),
                ));
            }
            None => {
                writeln!(out, "stream_epoch: absent")
                    .map_err(|_| CliError::Failed("cannot write doctor output".to_string()))?;
            }
        }
    }
    // R6.3.2: export key state without secrets (fingerprint only); absence or invalidity only
    // disables export, so it is reported rather than failing the doctor.
    let trace_line = match patrol_server::trace::TraceKey::status(state_dir, euid) {
        patrol_server::trace::TraceKeyStatus::Ok(kid) => format!("trace_export_key: ok {kid}"),
        patrol_server::trace::TraceKeyStatus::Absent => {
            "trace_export_key: absent (export disabled until trace-key rotate)".to_string()
        }
        patrol_server::trace::TraceKeyStatus::Invalid(reason) => {
            format!("trace_export_key: invalid {reason} (export disabled; fail-closed)")
        }
    };
    writeln!(out, "{trace_line}")
        .map_err(|_| CliError::Failed("cannot write doctor output".to_string()))?;
    writeln!(out, "permissions: ok")
        .map_err(|_| CliError::Failed("cannot write doctor output".to_string()))?;
    Ok(())
}

fn mode_text(mode: u32) -> String {
    format!("{mode:04o}")
}

fn validate_dir_meta(path: &Path, expected_uid: u32, label: &str) -> Result<(), String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!("{label} does not exist"));
        }
        Err(_) => return Err(format!("{label} unavailable")),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("{label} must not be a symlink"));
    }
    if !meta.is_dir() {
        return Err(format!("{label} must be a directory"));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o700 {
        return Err(format!(
            "{label} permissions must be 0700 (found {})",
            mode_text(mode)
        ));
    }
    if meta.uid() != expected_uid {
        return Err(format!("{label} owner mismatch"));
    }
    Ok(())
}

fn validate_file_meta(path: &Path, expected_uid: u32, label: &str) -> Result<u32, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| format!("{label} unavailable"))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{label} must not be a symlink"));
    }
    if !meta.is_file() {
        return Err(format!("{label} must be a regular file"));
    }
    if meta.nlink() != 1 {
        return Err(format!("{label} must not be hard linked"));
    }
    if meta.uid() != expected_uid {
        return Err(format!("{label} owner mismatch"));
    }
    Ok(meta.permissions().mode() & 0o777)
}

fn validate_state_subdir(
    dir: &Path,
    expected_uid: u32,
    label: &str,
    child_label: &str,
) -> Result<(), String> {
    validate_dir_meta(dir, expected_uid, &format!("{label} directory"))?;
    let unreadable = format!("{label} directory unreadable");
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|_| unreadable.clone())?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| unreadable.clone())?;
    entries.sort();
    for entry in entries {
        let mode = validate_file_meta(&entry, expected_uid, child_label)?;
        if mode != 0o600 {
            return Err(format!(
                "{child_label} permissions must be 0600 (found {})",
                mode_text(mode)
            ));
        }
    }
    Ok(())
}

fn validate_fake_effects(dir: &Path, expected_uid: u32) -> Result<(), String> {
    validate_dir_meta(dir, expected_uid, "fake-effects directory")?;
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|_| "fake-effects directory unreadable".to_string())?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "fake-effects directory unreadable".to_string())?;
    entries.sort();
    struct EffectEntry {
        dev: u64,
        ino: u64,
        nlink: u64,
        is_tmp: bool,
        is_final: bool,
    }
    let mut infos = Vec::new();
    for entry in entries {
        let meta =
            fs::symlink_metadata(&entry).map_err(|_| "fake-effect file unavailable".to_string())?;
        if meta.file_type().is_symlink() {
            return Err("fake-effect file must not be a symlink".to_string());
        }
        if !meta.is_file() {
            return Err("fake-effect file must be a regular file".to_string());
        }
        if meta.uid() != expected_uid {
            return Err("fake-effect file owner mismatch".to_string());
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(format!(
                "fake-effect file permissions must be 0600 (found {})",
                mode_text(mode)
            ));
        }
        let name = entry
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| "fake-effect file name is not valid UTF-8".to_string())?;
        let is_final = name.len() == 64
            && name
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        infos.push(EffectEntry {
            dev: meta.dev(),
            ino: meta.ino(),
            nlink: meta.nlink(),
            is_tmp: name.starts_with(".tmp-"),
            is_final,
        });
    }
    let mut interrupted = false;
    for info in &infos {
        if info.nlink == 1 {
            continue;
        }
        if info.nlink == 2 {
            let siblings: Vec<&EffectEntry> = infos
                .iter()
                .filter(|other| other.dev == info.dev && other.ino == info.ino)
                .collect();
            if siblings.len() == 2
                && siblings.iter().any(|other| other.is_tmp)
                && siblings.iter().any(|other| other.is_final)
            {
                interrupted = true;
                continue;
            }
        }
        return Err("fake-effect file must not be hard linked".to_string());
    }
    if interrupted {
        return Err(
            "fake-effects contains an interrupted publication (temp/final hard link); \
             start patrol-server once to run boot recovery"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_blind_key(state_dir: &Path, expected_uid: u32) -> Result<(), String> {
    let path = state_dir.join("blind.key");
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let required = patrol_store::inspect_state(state_dir)
                .map(|info| info.requires_blind_key())
                .unwrap_or(true);
            if required {
                return Err("blind.key is missing for existing state".to_string());
            }
            return Ok(());
        }
        Err(_) => return Err("blind.key unavailable".to_string()),
    };
    if meta.file_type().is_symlink() {
        return Err("blind.key must not be a symlink".to_string());
    }
    if !meta.is_file() {
        return Err("blind.key must be a regular file".to_string());
    }
    if meta.nlink() != 1 {
        return Err("blind.key must not be hard linked".to_string());
    }
    if meta.uid() != expected_uid {
        return Err("blind.key owner mismatch".to_string());
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(format!(
            "blind.key permissions must be 0600 (found {})",
            mode_text(mode)
        ));
    }
    if meta.len() != 32 {
        return Err("blind.key must be exactly 32 bytes".to_string());
    }
    Ok(())
}

fn validate_state_permissions(
    state_dir: &Path,
    token_file: Option<&Path>,
    euid: u32,
) -> Result<(), String> {
    validate_dir_meta(state_dir, euid, "state directory")?;
    match fs::symlink_metadata(state_dir.join("patrol.db")) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err("database file is missing".to_string());
        }
        Err(_) => return Err("database file unavailable".to_string()),
    }
    // A manually copied state dir can contain patrol.db without the store lock; point it out
    // without creating anything.
    match fs::symlink_metadata(state_dir.join("patrol.lock")) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err("store lock file patrol.lock is missing".to_string());
        }
        Err(_) => return Err("store lock file patrol.lock is unavailable".to_string()),
    }
    validate_blind_key(state_dir, euid)?;
    if let Some(token_file) = token_file {
        validate_token_file_permissions(token_file, euid)?;
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(state_dir)
        .map_err(|_| "state directory unreadable".to_string())?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "state directory unreadable".to_string())?;
    entries.sort();
    for entry in entries {
        let name = entry
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| "state entry name is not valid UTF-8".to_string())?;
        if name == "backups" {
            validate_state_subdir(&entry, euid, "backups", "backup file")?;
            continue;
        }
        if name == "fake-effects" {
            validate_fake_effects(&entry, euid)?;
            continue;
        }
        let label = match name {
            "patrol.db" => "database",
            "admin.key" => "admin.key",
            "blind.key" => "blind.key",
            "trace_export.key" => "trace_export.key",
            "trace_export.json" => "trace_export.json",
            "patrol.db-wal" | "patrol.db-shm" | "patrol.lock" => "store file",
            _ => "token/state file",
        };
        let mode = validate_file_meta(&entry, euid, label)?;
        if mode != 0o600 {
            return Err(format!(
                "{label} permissions must be 0600 (found {})",
                mode_text(mode)
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "patrol-doctor-blind-{label}-{}-{count}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn write_key(dir: &Path, bytes: &[u8], mode: u32) {
        let path = dir.join("blind.key");
        let _ = fs::remove_file(&path);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn validate_blind_key_checks_mode_owner_type_links_length() {
        let dir = temp_dir("validate");
        let uid = fs::symlink_metadata(&dir).unwrap().uid();
        // Empty/new state without marker or execution state: missing key is creatable.
        validate_blind_key(&dir, uid).unwrap();
        write_key(&dir, &[0x5a; 32], 0o600);
        validate_blind_key(&dir, uid).unwrap();
        assert_eq!(
            validate_blind_key(&dir, uid.wrapping_add(1)).unwrap_err(),
            "blind.key owner mismatch"
        );
        write_key(&dir, &[0x5a; 32], 0o644);
        assert_eq!(
            validate_blind_key(&dir, uid).unwrap_err(),
            "blind.key permissions must be 0600 (found 0644)"
        );
        write_key(&dir, &[0x5a; 16], 0o600);
        assert_eq!(
            validate_blind_key(&dir, uid).unwrap_err(),
            "blind.key must be exactly 32 bytes"
        );
        let target = dir.join("target");
        fs::write(&target, [0x5a; 32]).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(dir.join("blind.key")).unwrap();
        std::os::unix::fs::symlink(&target, dir.join("blind.key")).unwrap();
        assert_eq!(
            validate_blind_key(&dir, uid).unwrap_err(),
            "blind.key must not be a symlink"
        );
        fs::remove_file(dir.join("blind.key")).unwrap();
        let hard = dir.join("hard");
        fs::hard_link(&target, &hard).unwrap();
        fs::rename(&hard, dir.join("blind.key")).unwrap();
        assert_eq!(
            validate_blind_key(&dir, uid).unwrap_err(),
            "blind.key must not be hard linked"
        );
        fs::remove_file(dir.join("blind.key")).unwrap();
        fs::create_dir(dir.join("blind.key")).unwrap();
        assert_eq!(
            validate_blind_key(&dir, uid).unwrap_err(),
            "blind.key must be a regular file"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
