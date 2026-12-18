//! Embedded SQL migrations, SHA-256 checksums and transactional application.

use std::path::Path;

use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

use crate::backup;
use crate::error::map_sqlite;
use crate::StoreError;

#[derive(Clone, Copy)]
pub(crate) struct Migration {
    pub version: i64,
    pub sql: &'static str,
}

pub(crate) const INITIAL_SQL: &str = include_str!("../migrations/0001_initial.sql");
pub(crate) const CARD_EVENTS_SQL: &str = include_str!("../migrations/0002_card_events.sql");

pub(crate) const EMPTY_RESTORE_HISTORY: &str = "backup has no applied schema migrations";

pub(crate) const EMBEDDED_MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        sql: INITIAL_SQL,
    },
    Migration {
        version: 2,
        sql: CARD_EVENTS_SQL,
    },
];

const CREATE_SCHEMA_MIGRATIONS: &str = "CREATE TABLE schema_migrations (\n  version INTEGER PRIMARY KEY,\n  checksum TEXT NOT NULL,\n  applied_at INTEGER NOT NULL\n) STRICT";

pub(crate) fn checksum(sql: &str) -> String {
    hex::encode(Sha256::digest(sql.as_bytes()))
}

fn list_user_tables(conn: &Connection) -> Result<Vec<String>, StoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .map_err(map_sqlite)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(map_sqlite)?;
    let mut tables = Vec::new();
    for row in rows {
        tables.push(row.map_err(map_sqlite)?);
    }
    Ok(tables)
}

fn foreign_key_violation_count(conn: &Connection) -> Result<usize, StoreError> {
    let mut stmt = conn
        .prepare("PRAGMA foreign_key_check")
        .map_err(map_sqlite)?;
    let mut rows = stmt.query([]).map_err(map_sqlite)?;
    let mut count = 0usize;
    while rows.next().map_err(map_sqlite)?.is_some() {
        count += 1;
    }
    Ok(count)
}

pub(crate) fn validate_history(
    conn: &Connection,
    migrations: &[Migration],
) -> Result<(bool, Vec<i64>, Vec<String>), StoreError> {
    let tables = list_user_tables(conn)?;
    let has_history = tables.iter().any(|name| name == "schema_migrations");
    let other_tables: Vec<&String> = tables
        .iter()
        .filter(|name| name.as_str() != "schema_migrations")
        .collect();
    if !has_history {
        if !other_tables.is_empty() {
            return Err(StoreError::MigrationHistoryMissing);
        }
        return Ok((
            false,
            Vec::new(),
            other_tables.into_iter().cloned().collect(),
        ));
    }

    let mut stmt = conn
        .prepare("SELECT version, checksum FROM schema_migrations ORDER BY version")
        .map_err(|error| StoreError::MigrationHistoryCorrupt(error.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|error| StoreError::MigrationHistoryCorrupt(error.to_string()))?;
    let max_supported = migrations
        .last()
        .map(|migration| migration.version)
        .unwrap_or(0);
    let mut applied = Vec::new();
    for row in rows {
        let (version, stored_checksum) =
            row.map_err(|error| StoreError::MigrationHistoryCorrupt(error.to_string()))?;
        if version > max_supported {
            return Err(StoreError::MigrationFuture {
                version,
                supported: max_supported,
            });
        }
        let expected_version = applied.len() as i64 + 1;
        if version != expected_version {
            return Err(StoreError::MigrationGap {
                expected: expected_version,
                found: version,
            });
        }
        let index = (version - 1) as usize;
        let Some(migration) = migrations.get(index) else {
            return Err(StoreError::MigrationGap {
                expected: expected_version,
                found: version,
            });
        };
        let expected_checksum = checksum(migration.sql);
        if stored_checksum != expected_checksum {
            return Err(StoreError::MigrationChecksumMismatch { version });
        }
        applied.push(version);
    }
    if applied.is_empty() && !other_tables.is_empty() {
        return Err(StoreError::MigrationHistoryMissing);
    }
    Ok((true, applied, other_tables.into_iter().cloned().collect()))
}

fn seed_stream_epoch_if_needed(conn: &Connection) -> Result<(), StoreError> {
    let exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='stream_epoch'",
            [],
            |row| row.get(0),
        )
        .map_err(map_sqlite)?;
    if exists == 0 {
        return Ok(());
    }
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM stream_epoch", [], |row| row.get(0))
        .map_err(map_sqlite)?;
    if count == 0 {
        let epoch = crate::rand::random_16()?;
        conn.execute(
            "INSERT INTO stream_epoch (id, epoch) VALUES (1, ?1)",
            params![epoch.as_slice()],
        )
        .map_err(map_sqlite)?;
    }
    Ok(())
}

/// Apply pending migrations to a restore staging database (no automatic backup), then validate
/// the latest history. Used for explicit restore 0001 -> 0002 migration before epoch rotation.
pub(crate) fn migrate_staging_to_latest(conn: &Connection, now: i64) -> Result<(), StoreError> {
    let (mut history_exists, applied, _) = validate_history(conn, EMBEDDED_MIGRATIONS)?;
    let applied_count = applied.len();
    let pending = EMBEDDED_MIGRATIONS.get(applied_count..).unwrap_or(&[]);
    for migration in pending {
        conn.execute_batch("BEGIN IMMEDIATE").map_err(map_sqlite)?;
        let step = (|| -> Result<(), StoreError> {
            if !history_exists {
                conn.execute_batch(CREATE_SCHEMA_MIGRATIONS)
                    .map_err(map_sqlite)?;
            }
            conn.execute_batch(migration.sql).map_err(map_sqlite)?;
            seed_stream_epoch_if_needed(conn)?;
            let violations = foreign_key_violation_count(conn)?;
            if violations > 0 {
                return Err(StoreError::MigrationForeignKeyViolation {
                    version: migration.version,
                    count: violations,
                });
            }
            conn.execute(
                "INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (?1, ?2, ?3)",
                params![migration.version, checksum(migration.sql), now],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })();
        match step {
            Ok(()) => {
                conn.execute_batch("COMMIT").map_err(map_sqlite)?;
                history_exists = true;
            }
            Err(error) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(wrap_migration_error(migration.version, error));
            }
        }
    }
    Ok(())
}

pub(crate) fn rotate_stream_epoch(conn: &Connection) -> Result<(), StoreError> {
    let epoch = crate::rand::random_16()?;
    let changed = conn
        .execute(
            "UPDATE stream_epoch SET epoch = ?1 WHERE id = 1",
            params![epoch.as_slice()],
        )
        .map_err(map_sqlite)?;
    if changed != 1 {
        return Err(StoreError::RestoreInvalidBackup(
            "stream_epoch singleton missing".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_stream_epoch(conn: &Connection) -> Result<(), StoreError> {
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM stream_epoch", [], |row| row.get(0))
        .map_err(|_| {
            StoreError::RestoreInvalidBackup("stream_epoch missing or invalid".to_string())
        })?;
    if count != 1 {
        return Err(StoreError::RestoreInvalidBackup(
            "stream_epoch singleton invalid".to_string(),
        ));
    }
    let epoch: Vec<u8> = conn
        .query_row("SELECT epoch FROM stream_epoch WHERE id = 1", [], |row| {
            row.get(0)
        })
        .map_err(|_| {
            StoreError::RestoreInvalidBackup("stream_epoch missing or invalid".to_string())
        })?;
    if epoch.len() != 16 || epoch.iter().all(|byte| *byte == 0) {
        return Err(StoreError::RestoreInvalidBackup(
            "stream_epoch length/content invalid".to_string(),
        ));
    }
    Ok(())
}

fn wrap_migration_error(version: i64, error: StoreError) -> StoreError {
    match error {
        StoreError::MigrationForeignKeyViolation { .. }
        | StoreError::MigrationChecksumMismatch { .. }
        | StoreError::MigrationFuture { .. }
        | StoreError::MigrationGap { .. }
        | StoreError::MigrationFailed { .. }
        | StoreError::MigrationHistoryCorrupt(_) => error,
        other => StoreError::MigrationFailed {
            version,
            message: other.to_string(),
        },
    }
}

pub(crate) fn apply_migrations(
    conn: &Connection,
    state_dir: &Path,
    uid: u32,
    now: i64,
    migrations: &[Migration],
) -> Result<(), StoreError> {
    let (mut history_exists, applied, _) = validate_history(conn, migrations)?;
    let applied_count = applied.len();
    let pending = migrations.get(applied_count..).unwrap_or(&[]);
    if pending.is_empty() {
        return Ok(());
    }
    if applied_count > 0 {
        let from_version = applied.last().copied().unwrap_or(0);
        let to_version = migrations
            .last()
            .map(|migration| migration.version)
            .unwrap_or(0);
        backup::automatic_backup(conn, state_dir, uid, from_version, to_version)?;
    }
    for migration in pending {
        conn.execute_batch("BEGIN IMMEDIATE").map_err(map_sqlite)?;
        let step = (|| -> Result<(), StoreError> {
            if !history_exists {
                conn.execute_batch(CREATE_SCHEMA_MIGRATIONS)
                    .map_err(map_sqlite)?;
            }
            conn.execute_batch(migration.sql).map_err(map_sqlite)?;
            seed_stream_epoch_if_needed(conn)?;
            let violations = foreign_key_violation_count(conn)?;
            if violations > 0 {
                return Err(StoreError::MigrationForeignKeyViolation {
                    version: migration.version,
                    count: violations,
                });
            }
            conn.execute(
                "INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (?1, ?2, ?3)",
                params![migration.version, checksum(migration.sql), now],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })();
        match step {
            Ok(()) => {
                conn.execute_batch("COMMIT").map_err(map_sqlite)?;
                history_exists = true;
            }
            Err(error) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(wrap_migration_error(migration.version, error));
            }
        }
    }
    Ok(())
}
