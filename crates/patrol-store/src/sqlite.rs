//! SQLite connection setup, single writer thread and reader connections.

use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::mpsc::{self, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};

use crate::error::map_sqlite;
use crate::security;
use crate::StoreError;

pub(crate) fn configure_writer(
    conn: &mut Connection,
    busy_timeout_ms: u64,
) -> Result<(), StoreError> {
    let timeout = i32::try_from(busy_timeout_ms).map_err(|_| {
        StoreError::InvalidConfig("busy_timeout_ms exceeds SQLite limit".to_string())
    })?;
    conn.busy_timeout(Duration::from_millis(busy_timeout_ms))
        .map_err(map_sqlite)?;
    let journal: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .map_err(map_sqlite)?;
    if !journal.eq_ignore_ascii_case("wal") {
        return Err(StoreError::Database(format!(
            "journal_mode did not become WAL (got {journal})"
        )));
    }
    conn.execute_batch(
        "PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON; PRAGMA synchronous = FULL;",
    )
    .map_err(map_sqlite)?;
    let foreign_keys: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .map_err(map_sqlite)?;
    let recursive_triggers: i64 = conn
        .query_row("PRAGMA recursive_triggers", [], |row| row.get(0))
        .map_err(map_sqlite)?;
    let synchronous: i64 = conn
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .map_err(map_sqlite)?;
    if foreign_keys != 1 || recursive_triggers != 1 || synchronous != 2 {
        return Err(StoreError::Database(format!(
            "unexpected writer pragmas (foreign_keys={foreign_keys}, recursive_triggers={recursive_triggers}, synchronous={synchronous})"
        )));
    }
    let timeout_actual: i64 = conn
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .map_err(map_sqlite)?;
    if timeout_actual != i64::from(timeout) {
        return Err(StoreError::Database(
            "busy_timeout did not apply".to_string(),
        ));
    }
    #[cfg(target_os = "macos")]
    {
        conn.execute_batch("PRAGMA fullfsync = ON")
            .map_err(map_sqlite)?;
        let fullfsync: i64 = conn
            .query_row("PRAGMA fullfsync", [], |row| row.get(0))
            .map_err(map_sqlite)?;
        if fullfsync != 1 {
            return Err(StoreError::Database(
                "fullfsync did not enable on macOS".to_string(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn open_writer_connection_raw(db_path: &Path) -> Result<Connection, StoreError> {
    Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(map_sqlite)
}

pub(crate) fn open_reader_connection(
    db_path: &Path,
    busy_timeout_ms: u64,
) -> Result<Connection, StoreError> {
    let _ = i32::try_from(busy_timeout_ms).map_err(|_| {
        StoreError::InvalidConfig("busy_timeout_ms exceeds SQLite limit".to_string())
    })?;
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(map_sqlite)?;
    conn.busy_timeout(Duration::from_millis(busy_timeout_ms))
        .map_err(map_sqlite)?;
    conn.execute_batch("PRAGMA query_only = ON")
        .map_err(map_sqlite)?;
    let query_only: i64 = conn
        .query_row("PRAGMA query_only", [], |row| row.get(0))
        .map_err(map_sqlite)?;
    if query_only != 1 {
        return Err(StoreError::Database(
            "reader query_only did not enable".to_string(),
        ));
    }
    Ok(conn)
}

type JobFn =
    Box<dyn FnOnce(&mut Connection) -> Result<Box<dyn Any + Send>, StoreError> + Send + 'static>;

enum WriterCommand {
    Run(JobFn, Sender<Result<Box<dyn Any + Send>, StoreError>>),
    Shutdown(Sender<Result<(), StoreError>>),
}

pub(crate) struct WriterHandle {
    sender: Sender<WriterCommand>,
    join: Option<JoinHandle<()>>,
    state_dir: std::path::PathBuf,
    uid: u32,
}

fn rollback_if_needed(conn: &Connection) {
    if !conn.is_autocommit() {
        let _ = conn.execute_batch("ROLLBACK");
    }
}

impl WriterHandle {
    pub(crate) fn start(
        conn: Connection,
        state_dir: std::path::PathBuf,
        uid: u32,
    ) -> Result<Self, StoreError> {
        let (sender, receiver) = mpsc::channel::<WriterCommand>();
        let thread_state_dir = state_dir.clone();
        let join = thread::Builder::new()
            .name("patrol-store-writer".to_string())
            .spawn(move || {
                let mut conn = conn;
                while let Ok(command) = receiver.recv() {
                    match command {
                        WriterCommand::Shutdown(reply) => {
                            let _ = reply.send(Ok(()));
                            break;
                        }
                        WriterCommand::Run(job, reply) => {
                            if let Err(error) =
                                security::validate_sidecars_security(&thread_state_dir, uid)
                            {
                                let _ = reply.send(Err(error));
                                continue;
                            }
                            let outcome = catch_unwind(AssertUnwindSafe(|| job(&mut conn)));
                            match outcome {
                                Ok(Ok(value)) => {
                                    if conn.is_autocommit() {
                                        // Never turn an already committed Ok into an error; the
                                        // next job revalidates sidecars before doing any work.
                                        let _ = security::secure_sidecars(&thread_state_dir, uid);
                                        let _ = reply.send(Ok(value));
                                    } else {
                                        rollback_if_needed(&conn);
                                        let _ = security::secure_sidecars(&thread_state_dir, uid);
                                        let _ = reply.send(Err(StoreError::WriterTransactionOpen));
                                    }
                                }
                                Ok(Err(error)) => {
                                    rollback_if_needed(&conn);
                                    let _ = security::secure_sidecars(&thread_state_dir, uid);
                                    let _ = reply.send(Err(error));
                                }
                                Err(_) => {
                                    rollback_if_needed(&conn);
                                    let _ = security::secure_sidecars(&thread_state_dir, uid);
                                    let _ = reply.send(Err(StoreError::WriterPanic));
                                }
                            }
                        }
                    }
                }
            })
            .map_err(StoreError::Io)?;
        Ok(Self {
            sender,
            join: Some(join),
            state_dir,
            uid,
        })
    }

    pub(crate) fn call<T, F>(&self, task: F) -> Result<T, StoreError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
        T: Send + 'static,
    {
        let (reply, receiver) = mpsc::channel();
        let job: JobFn =
            Box::new(move |conn| task(conn).map(|value| Box::new(value) as Box<dyn Any + Send>));
        self.sender
            .send(WriterCommand::Run(job, reply))
            .map_err(|_| StoreError::WriterClosed)?;
        let result = receiver.recv().map_err(|_| StoreError::WriterClosed)?;
        match result {
            Ok(value) => match value.downcast::<T>() {
                Ok(value) => Ok(*value),
                Err(_) => Err(StoreError::WriterClosed),
            },
            Err(error) => Err(error),
        }
    }

    pub(crate) fn shutdown(&mut self) {
        if let Some(join) = self.join.take() {
            let (reply, receiver) = mpsc::channel();
            if self.sender.send(WriterCommand::Shutdown(reply)).is_ok() {
                let _ = receiver.recv();
            }
            let _ = join.join();
            let _ = security::secure_sidecars(&self.state_dir, self.uid);
        }
    }
}

impl Drop for WriterHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}
