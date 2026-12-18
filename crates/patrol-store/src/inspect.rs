//! Read-only state inspection used by the blind key lifecycle at the CLI/server edges.
//!
//! This module never writes or migrates the database: it opens the existing SQLite file read-only
//! and reports whether it carries execution state or a blind-key lifecycle marker. A missing or
//! non-SQLite file (for example a placeholder in permission-only fixtures) reports an empty state.
#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use crate::StoreError;

/// Audit actions that durably mark a state directory as having initialized/migrated its blind key.
pub const BLIND_KEY_MARKER_ACTIONS: [&str; 3] =
    ["blind.key.init", "blind.key.create", "blind.key.migrate_r1"];

const PERSISTED_TABLES: [&str; 17] = [
    "users",
    "sessions",
    "tokens",
    "cards",
    "requests",
    "executions",
    "artifacts",
    "receipts",
    "scores",
    "problems",
    "quotas",
    "quota_holds",
    "quota_closures",
    "selections",
    "approvals",
    "outbox",
    "audit_log",
];

const EXECUTION_TABLES: [&str; 8] = [
    "executions",
    "artifacts",
    "receipts",
    "scores",
    "problems",
    "outbox",
    "selections",
    "approvals",
];

/// Read-only summary of persisted state relevant to `blind.key` lifecycle decisions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StateInspection {
    pub valid_database: bool,
    pub blind_key_marker: bool,
    pub execution_state: bool,
    pub persisted_state: bool,
    pub schema_version: i64,
    pub stream_epoch: Option<[u8; 16]>,
}

impl StateInspection {
    /// A missing key is fail-closed once the state directory was initialized for blind work or
    /// carries execution state; an empty/legacy pre-execution state may create/migrate once.
    pub fn requires_blind_key(self) -> bool {
        self.blind_key_marker || self.execution_state
    }
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [table],
        |row| row.get::<_, i64>(0).map(|value| value != 0),
    )
}

fn table_has_row(conn: &Connection, table: &str) -> Result<bool, rusqlite::Error> {
    if !table_exists(conn, table)? {
        return Ok(false);
    }
    let sql = format!("SELECT EXISTS(SELECT 1 FROM \"{table}\" LIMIT 1)");
    conn.query_row(&sql, [], |row| row.get::<_, i64>(0).map(|value| value != 0))
}

/// Inspect persisted execution state and blind-key markers without creating or modifying files.
/// Returns an empty (default) inspection when no database exists or the file is not SQLite.
pub fn inspect_state(state_dir: &Path) -> Result<StateInspection, StoreError> {
    let db_path = state_dir.join("patrol.db");
    let meta = match fs::symlink_metadata(&db_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(StateInspection::default());
        }
        Err(error) => return Err(StoreError::Io(error)),
    };
    if meta.file_type().is_symlink() {
        return Err(StoreError::ManagedFileSymlink);
    }
    if !meta.is_file() {
        return Err(StoreError::ManagedFileNotFile);
    }
    let mut file = File::open(&db_path).map_err(StoreError::Io)?;
    let mut header = [0u8; 16];
    let mut read = 0usize;
    while read < 16 {
        match file.read(&mut header[read..]) {
            Ok(0) => break,
            Ok(count) => read += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(StoreError::Io(error)),
        }
    }
    if read != 16 || &header != b"SQLite format 3\0" {
        return Ok(StateInspection::default());
    }
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| StoreError::Database("state inspection failed".to_string()))?;
    let mut inspection = StateInspection {
        valid_database: true,
        ..StateInspection::default()
    };
    for table in PERSISTED_TABLES {
        if table_has_row(&conn, table)
            .map_err(|_| StoreError::Database("state inspection failed".to_string()))?
        {
            inspection.persisted_state = true;
            break;
        }
    }
    for table in EXECUTION_TABLES {
        if table_has_row(&conn, table)
            .map_err(|_| StoreError::Database("state inspection failed".to_string()))?
        {
            inspection.execution_state = true;
            break;
        }
    }
    if table_exists(&conn, "schema_migrations")
        .map_err(|_| StoreError::Database("state inspection failed".to_string()))?
    {
        inspection.schema_version = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::Database("state inspection failed".to_string()))?;
    }
    if table_exists(&conn, "stream_epoch")
        .map_err(|_| StoreError::Database("state inspection failed".to_string()))?
    {
        let epoch: Vec<u8> = conn
            .query_row("SELECT epoch FROM stream_epoch WHERE id = 1", [], |row| {
                row.get(0)
            })
            .map_err(|_| StoreError::Database("state inspection failed".to_string()))?;
        if epoch.len() == 16 {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&epoch);
            inspection.stream_epoch = Some(bytes);
        }
    }
    if table_exists(&conn, "audit_log")
        .map_err(|_| StoreError::Database("state inspection failed".to_string()))?
    {
        inspection.blind_key_marker = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM audit_log WHERE action IN (?1, ?2, ?3) LIMIT 1)",
                rusqlite::params![
                    BLIND_KEY_MARKER_ACTIONS[0],
                    BLIND_KEY_MARKER_ACTIONS[1],
                    BLIND_KEY_MARKER_ACTIONS[2]
                ],
                |row| row.get::<_, i64>(0).map(|value| value != 0),
            )
            .map_err(|_| StoreError::Database("state inspection failed".to_string()))?;
    }
    Ok(inspection)
}
