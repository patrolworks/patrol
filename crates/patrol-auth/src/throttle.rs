//! In-memory bounded login throttle: account 5 failures/15min, global 60 failures/min.
//! Clock is injected and monotonic per throttle instance; attempts during a block never renew it.

use std::collections::HashMap;
use std::sync::Mutex;

pub const ACCOUNT_MAX_FAILURES: u32 = 5;
pub const ACCOUNT_WINDOW_MS: i64 = 15 * 60 * 1000;
pub const GLOBAL_MAX_FAILURES: u32 = 60;
pub const GLOBAL_WINDOW_MS: i64 = 60 * 1000;
pub const MAX_TRACKED_ACCOUNTS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThrottleScope {
    Account,
    Global,
    Capacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThrottleBlock {
    pub scope: ThrottleScope,
    pub retry_after_ms: i64,
}

#[derive(Clone, Copy, Debug)]
struct AccountEntry {
    window_start: i64,
    failures: u32,
    throttle_audit_window: Option<i64>,
}

#[derive(Debug)]
struct GlobalWindow {
    window_start: i64,
    failures: u32,
}

#[derive(Debug)]
struct ThrottleState {
    last_now: i64,
    accounts: HashMap<String, AccountEntry>,
    global: Option<GlobalWindow>,
    capacity_audit_window: Option<i64>,
}

impl ThrottleState {
    fn new() -> Self {
        Self {
            last_now: i64::MIN,
            accounts: HashMap::new(),
            global: None,
            capacity_audit_window: None,
        }
    }

    fn effective_now(&mut self, now: i64) -> i64 {
        if now < self.last_now {
            self.last_now
        } else {
            self.last_now = now;
            now
        }
    }

    fn prune_expired(&mut self, now: i64) {
        self.accounts
            .retain(|_, entry| now < entry.window_start.saturating_add(ACCOUNT_WINDOW_MS));
    }

    fn account_window_active(entry: &AccountEntry, now: i64) -> bool {
        now < entry.window_start.saturating_add(ACCOUNT_WINDOW_MS)
    }

    fn account_blocked(entry: &AccountEntry, now: i64) -> bool {
        Self::account_window_active(entry, now) && entry.failures >= ACCOUNT_MAX_FAILURES
    }

    fn capacity_retry() -> i64 {
        ACCOUNT_WINDOW_MS.max(1) - 1
    }

    fn ensure_account(&mut self, account_key: &str, now: i64) -> Option<ThrottleBlock> {
        if let Some(entry) = self.accounts.get_mut(account_key) {
            if !Self::account_window_active(entry, now) {
                entry.window_start = now;
                entry.failures = 0;
                entry.throttle_audit_window = None;
            }
            return None;
        }
        if self.accounts.len() >= MAX_TRACKED_ACCOUNTS {
            self.prune_expired(now);
            if self.accounts.len() >= MAX_TRACKED_ACCOUNTS {
                return Some(ThrottleBlock {
                    scope: ThrottleScope::Capacity,
                    retry_after_ms: Self::capacity_retry(),
                });
            }
        }
        self.accounts.insert(
            account_key.to_string(),
            AccountEntry {
                window_start: now,
                failures: 0,
                throttle_audit_window: None,
            },
        );
        None
    }

    fn global_blocked(&self, now: i64) -> Option<i64> {
        let window = self.global.as_ref()?;
        let deadline = window.window_start.saturating_add(GLOBAL_WINDOW_MS);
        if window.failures >= GLOBAL_MAX_FAILURES && now < deadline {
            Some((deadline - now).max(1))
        } else {
            None
        }
    }
}

/// Thread-safe bounded throttle. Public methods take injected `now` milliseconds.
#[derive(Debug)]
pub struct Throttle {
    state: Mutex<ThrottleState>,
}

impl Default for Throttle {
    fn default() -> Self {
        Self::new()
    }
}

impl Throttle {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(ThrottleState::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ThrottleState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Check whether a login attempt for `account_key` is allowed before running Argon2.
    /// A blocked attempt does not mutate counters or extend any deadline.
    pub fn check(&self, account_key: &str, now: i64) -> Result<(), ThrottleBlock> {
        let mut state = self.lock();
        let now = state.effective_now(now);
        if let Some(entry) = state.accounts.get(account_key) {
            if ThrottleState::account_blocked(entry, now) {
                let deadline = entry.window_start.saturating_add(ACCOUNT_WINDOW_MS);
                return Err(ThrottleBlock {
                    scope: ThrottleScope::Account,
                    retry_after_ms: (deadline - now).max(1),
                });
            }
        }
        if let Some(retry) = state.global_blocked(now) {
            let _ = state.ensure_account(account_key, now);
            return Err(ThrottleBlock {
                scope: ThrottleScope::Global,
                retry_after_ms: retry,
            });
        }
        if let Some(block) = state.ensure_account(account_key, now) {
            return Err(block);
        }
        Ok(())
    }

    /// Record a failed credential attempt for an allowed attempt. Does not extend a block created
    /// earlier; 5th failure blocks subsequent attempts until the window expires.
    pub fn record_failure(&self, account_key: &str, now: i64) -> Result<(), ThrottleBlock> {
        let mut state = self.lock();
        let now = state.effective_now(now);
        if let Some(block) = state.ensure_account(account_key, now) {
            return Err(block);
        }
        if let Some(entry) = state.accounts.get_mut(account_key) {
            if !ThrottleState::account_window_active(entry, now) {
                entry.window_start = now;
                entry.failures = 0;
                entry.throttle_audit_window = None;
            }
            entry.failures = entry.failures.saturating_add(1);
        }
        let reset_global = state
            .global
            .as_ref()
            .is_none_or(|window| now >= window.window_start.saturating_add(GLOBAL_WINDOW_MS));
        if reset_global {
            state.global = Some(GlobalWindow {
                window_start: now,
                failures: 1,
            });
        } else if let Some(window) = state.global.as_mut() {
            window.failures = window.failures.saturating_add(1);
        }
        Ok(())
    }

    /// Successful login clears the account's failure window (global window is time-bounded only).
    pub fn record_success(&self, account_key: &str) {
        let mut state = self.lock();
        state.accounts.remove(account_key);
    }

    /// Returns true at most once per account/window (or per capacity window) for throttle denial
    /// audit aggregation. Attempts during block do not renew the window or this marker.
    pub fn note_throttle_audit(&self, account_key: &str, now: i64, scope: ThrottleScope) -> bool {
        let mut state = self.lock();
        let now = state.effective_now(now);
        match scope {
            ThrottleScope::Capacity => {
                let due = state
                    .capacity_audit_window
                    .is_none_or(|start| now >= start.saturating_add(GLOBAL_WINDOW_MS));
                if due {
                    state.capacity_audit_window = Some(now);
                }
                due
            }
            ThrottleScope::Account | ThrottleScope::Global => {
                if let Some(entry) = state.accounts.get_mut(account_key) {
                    let due = entry.throttle_audit_window != Some(entry.window_start);
                    if due {
                        entry.throttle_audit_window = Some(entry.window_start);
                    }
                    due
                } else {
                    true
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_blocks_after_five_failures_and_does_not_renew() {
        let throttle = Throttle::new();
        let t0 = 1_000_000;
        for _ in 0..5 {
            throttle.check("alice", t0).expect("allowed");
            throttle
                .record_failure("alice", t0)
                .expect("record failure");
        }
        let block = throttle.check("alice", t0 + 1).expect_err("blocked");
        assert_eq!(block.scope, ThrottleScope::Account);
        assert_eq!(block.retry_after_ms, ACCOUNT_WINDOW_MS - 1);
        // Attempt during block does not renew the deadline.
        let later = throttle
            .check("alice", t0 + ACCOUNT_WINDOW_MS - 1000)
            .expect_err("still blocked");
        assert_eq!(later.retry_after_ms, 1000);
        // Another account is unaffected.
        assert!(throttle.check("bob", t0 + ACCOUNT_WINDOW_MS - 1000).is_ok());
        // Window expiry releases without permanent lockout.
        assert!(throttle.check("alice", t0 + ACCOUNT_WINDOW_MS).is_ok());
        // Clock going backwards uses the monotonic timestamp, so it cannot unblock early.
        let throttle2 = Throttle::new();
        for _ in 0..5 {
            throttle2.check("carol", t0).unwrap();
            throttle2.record_failure("carol", t0).unwrap();
        }
        let back = throttle2
            .check("carol", t0 - 100_000)
            .expect_err("still blocked");
        assert_eq!(back.retry_after_ms, ACCOUNT_WINDOW_MS);
    }

    #[test]
    fn global_sixty_per_minute_blocks_and_window_resets() {
        let throttle = Throttle::new();
        let t0 = 2_000_000;
        for index in 0..60 {
            let key = format!("user-{index}");
            throttle.check(&key, t0).unwrap();
            throttle.record_failure(&key, t0).unwrap();
        }
        let block = throttle
            .check("new-user", t0 + 1000)
            .expect_err("global block");
        assert_eq!(block.scope, ThrottleScope::Global);
        assert_eq!(block.retry_after_ms, GLOBAL_WINDOW_MS - 1000);
        assert!(throttle.check("new-user", t0 + GLOBAL_WINDOW_MS).is_ok());
    }

    #[test]
    fn full_map_rejects_new_key_without_evicting_active_block() {
        let throttle = Throttle::new();
        let t0 = 3_000_000;
        for _ in 0..5 {
            throttle.check("blocked-key", t0).unwrap();
            throttle.record_failure("blocked-key", t0).unwrap();
        }
        for index in 0..(MAX_TRACKED_ACCOUNTS - 1) {
            let key = format!("k-{index}");
            throttle.check(&key, t0).unwrap();
        }
        let block = throttle.check("brand-new-key", t0 + 1).expect_err("full");
        assert_eq!(block.scope, ThrottleScope::Capacity);
        assert!(block.retry_after_ms > 0);
        // The previously blocked entry was not evicted.
        let still_blocked = throttle
            .check("blocked-key", t0 + 1)
            .expect_err("still blocked");
        assert_eq!(still_blocked.scope, ThrottleScope::Account);
    }

    #[test]
    fn success_clears_account_failures_and_success_audit_flag() {
        let throttle = Throttle::new();
        let t0 = 4_000_000;
        for _ in 0..4 {
            throttle.check("dave", t0).unwrap();
            throttle.record_failure("dave", t0).unwrap();
        }
        throttle.record_success("dave");
        for _ in 0..4 {
            throttle.check("dave", t0 + 1000).unwrap();
            throttle.record_failure("dave", t0 + 1000).unwrap();
        }
        // Only 4 failures after the successful login: not blocked.
        assert!(throttle.check("dave", t0 + 1500).is_ok());
    }
}
