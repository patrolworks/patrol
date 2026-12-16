//! Pure, synchronous kernel foundation.
//!
//! The kernel uses only `core` and `alloc`: no `std`, no I/O, no clock and no unsafe code.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

/// Returns the canonical workflow phase order.
///
/// This function is intentionally pure and deterministic: the same call always returns the same list and it reads
/// no external state.
pub fn ordered_stages() -> Vec<&'static str> {
    alloc::vec!["spec", "plan", "build"]
}
