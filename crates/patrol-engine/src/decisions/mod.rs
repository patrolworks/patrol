//! Pure policy functions shared by the durable shell.
//!
//! These functions are synchronous, allocation-bounded and free of SQLite, filesystem, network,
//! process spawning, async runtimes and system clock reads. The shell calls them inside the same
//! durable transaction (`WriteTxn`) that performs credential/actor revalidation, replay checks,
//! CAS, mutation, audit and card events; witness/evidence I/O stays in shell adapters outside the
//! transaction.

pub mod effect;
pub mod recovery;
pub mod spec;
