//! Injected clock port for the functional core.
//!
//! The engine never reads the operating-system clock: shells obtain milliseconds through a
//! `Clock` adapter and pass the value into pure decisions/commands. `FixedClock` is the
//! deterministic adapter used by tests and replay tools.

/// Milliseconds since the Unix epoch, supplied by the shell.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
}

/// Deterministic clock for pure tests and replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedClock {
    now_ms: i64,
}

impl FixedClock {
    pub const fn new(now_ms: i64) -> Self {
        Self { now_ms }
    }

    pub const fn value(&self) -> i64 {
        self.now_ms
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> i64 {
        self.now_ms
    }
}

/// Pure checked time addition for explicit deadlines (no clock read, no panic).
pub fn add_ms(now_ms: i64, delta_ms: i64) -> Option<i64> {
    if delta_ms <= 0 {
        return None;
    }
    now_ms.checked_add(delta_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_and_checked_deadline_arithmetic_are_pure() {
        let clock = FixedClock::new(1_000);
        assert_eq!(clock.now_ms(), 1_000);
        assert_eq!(clock.value(), 1_000);
        assert_eq!(add_ms(1_000, 250), Some(1_250));
        assert_eq!(add_ms(1_000, 0), None);
        assert_eq!(add_ms(1_000, -1), None);
        assert_eq!(add_ms(i64::MAX, 1), None);
    }
}
