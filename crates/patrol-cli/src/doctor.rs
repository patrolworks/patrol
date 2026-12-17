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
    "readable-by-local-agent: database, token files, admin.key, blind.key",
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
