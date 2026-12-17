//! In-memory bounded login throttle: account 5 failures/15min, global 60 failures/min.
//! Clock is injected and monotonic per throttle instance; attempts during a block never renew it.
//! Reservations count in-progress attempts together with failures under the same lock so parallel
//! callers cannot exceed the limits before a failure is recorded; a dropped permit releases the
//! reservation without counting a failure.

use std::collections::HashMap;
use std::sync::Mutex;

pub const ACCOUNT_MAX_FAILURES: u32 = 5;
pub const ACCOUNT_WINDOW_MS: i64 = 15 * 60 * 1000;
pub const GLOBAL_MAX_FAILURES: u32 = 60;
pub const GLOBAL_WINDOW_MS: i64 = 60 * 1000;
pub const MAX_TRACKED_ACCOUNTS: usize = 4096;
/// Short retry hint when a request is blocked only by in-progress attempts (no failures at limit).
pub const IN_PROGRESS_RETRY_AFTER_MS: i64 = 1_000;

/// Typed throttle namespace so login usernames and own-password user IDs can never collide even
/// when their raw text happens to match (for example a user named `own-password:bob`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ThrottleKey {
    Login(String),
    OwnPassword(String),
}

impl ThrottleKey {
    pub fn login(username: &str) -> Self {
        Self::Login(username.to_ascii_lowercase())
    }

    pub fn own_password(user_id: &str) -> Self {
        Self::OwnPassword(user_id.to_string())
    }
}

impl From<&str> for ThrottleKey {
    fn from(value: &str) -> Self {
        Self::login(value)
    }
}

impl From<String> for ThrottleKey {
    fn from(value: String) -> Self {
        Self::Login(value.to_ascii_lowercase())
    }
}

impl From<&String> for ThrottleKey {
    fn from(value: &String) -> Self {
        Self::login(value)
    }
}

impl From<&ThrottleKey> for ThrottleKey {
    fn from(value: &ThrottleKey) -> Self {
        value.clone()
    }
}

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
    in_progress: u32,
    throttle_audit_window: Option<i64>,
}

#[derive(Debug)]
struct GlobalWindow {
    window_start: i64,
    failures: u32,
    in_progress: u32,
}

#[derive(Debug)]
struct ThrottleState {
    last_now: i64,
    accounts: HashMap<ThrottleKey, AccountEntry>,
    global: Option<GlobalWindow>,
    global_audit_window: Option<i64>,
    capacity_audit_window: Option<i64>,
}

impl ThrottleState {
    fn new() -> Self {
        Self {
            last_now: i64::MIN,
            accounts: HashMap::new(),
            global: None,
            global_audit_window: None,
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
            .retain(|_, entry| Self::account_window_active(entry, now) || entry.in_progress > 0);
    }

    fn discard_idle_entries(&mut self) {
        self.accounts
            .retain(|_, entry| entry.failures > 0 || entry.in_progress > 0);
    }

    fn account_window_active(entry: &AccountEntry, now: i64) -> bool {
        now < entry.window_start.saturating_add(ACCOUNT_WINDOW_MS)
    }

    fn global_window_active(window: &GlobalWindow, now: i64) -> bool {
        now < window.window_start.saturating_add(GLOBAL_WINDOW_MS)
    }

    fn account_blocked(entry: &AccountEntry, now: i64) -> bool {
        Self::account_window_active(entry, now)
            && u64::from(entry.failures) + u64::from(entry.in_progress)
                >= u64::from(ACCOUNT_MAX_FAILURES)
    }

    fn global_blocked(window: &GlobalWindow, now: i64) -> Option<ThrottleBlock> {
        if Self::global_window_active(window, now)
            && u64::from(window.failures) + u64::from(window.in_progress)
                >= u64::from(GLOBAL_MAX_FAILURES)
        {
            let retry_after_ms = if window.failures >= GLOBAL_MAX_FAILURES {
                let deadline = window.window_start.saturating_add(GLOBAL_WINDOW_MS);
                (deadline - now).max(1)
            } else {
                IN_PROGRESS_RETRY_AFTER_MS
            };
            Some(ThrottleBlock {
                scope: ThrottleScope::Global,
                retry_after_ms,
            })
        } else {
            None
        }
    }

    fn ensure_account(&mut self, account_key: &ThrottleKey, now: i64) -> Result<(), ThrottleBlock> {
        if let Some(entry) = self.accounts.get_mut(account_key) {
            if !Self::account_window_active(entry, now) {
                entry.window_start = now;
                entry.failures = 0;
            }
            return Ok(());
        }
        if self.accounts.len() >= MAX_TRACKED_ACCOUNTS {
            self.prune_expired(now);
            if self.accounts.len() >= MAX_TRACKED_ACCOUNTS {
                self.discard_idle_entries();
            }
            if self.accounts.len() >= MAX_TRACKED_ACCOUNTS {
                return Err(ThrottleBlock {
                    scope: ThrottleScope::Capacity,
                    retry_after_ms: ACCOUNT_WINDOW_MS.max(1) - 1,
                });
            }
        }
        self.accounts.insert(
            account_key.clone(),
            AccountEntry {
                window_start: now,
                failures: 0,
                in_progress: 0,
                throttle_audit_window: None,
            },
        );
        Ok(())
    }

    fn release_in_progress(&mut self, account_key: &ThrottleKey, global_window_start: i64) {
        if let Some(entry) = self.accounts.get_mut(account_key) {
            entry.in_progress = entry.in_progress.saturating_sub(1);
        }
        if let Some(window) = self.global.as_mut() {
            if window.window_start == global_window_start {
                window.in_progress = window.in_progress.saturating_sub(1);
            }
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

/// A reserved in-progress attempt. Consume it with `confirm_failure` after an invalid credential;
/// dropping it (error/panic/before completion) releases the reservation without counting a failure.
pub struct ThrottlePermit<'a> {
    throttle: &'a Throttle,
    account_key: Option<ThrottleKey>,
    global_window_start: i64,
    reserved_at: i64,
}

impl std::fmt::Debug for ThrottlePermit<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ThrottlePermit(<reserved>)")
    }
}

impl ThrottlePermit<'_> {
    /// Confirm the reserved attempt failed as an invalid credential.
    pub fn confirm_failure(mut self) {
        let Some(account_key) = self.account_key.take() else {
            return;
        };
        let mut state = self.throttle.lock();
        let now = state.effective_now(self.reserved_at);
        if let Some(entry) = state.accounts.get_mut(&account_key) {
            entry.in_progress = entry.in_progress.saturating_sub(1);
            if !ThrottleState::account_window_active(entry, now) {
                entry.window_start = now;
                entry.failures = 0;
            }
            entry.failures = entry.failures.saturating_add(1);
        } else {
            state.accounts.insert(
                account_key,
                AccountEntry {
                    window_start: now,
                    failures: 1,
                    in_progress: 0,
                    throttle_audit_window: None,
                },
            );
        }
        let mut replace_global = false;
        let mut count_global = false;
        if let Some(window) = state.global.as_ref() {
            if ThrottleState::global_window_active(window, now) {
                count_global = true;
            } else {
                replace_global = true;
            }
        } else {
            replace_global = true;
        }
        if replace_global {
            state.global = Some(GlobalWindow {
                window_start: now,
                failures: 1,
                in_progress: 0,
            });
        } else {
            if let Some(window) = state.global.as_mut() {
                if window.window_start == self.global_window_start {
                    window.in_progress = window.in_progress.saturating_sub(1);
                }
                if count_global {
                    window.failures = window.failures.saturating_add(1);
                }
            }
        }
    }

    /// Release the reservation without counting a failure (verification succeeded or caller is
    /// deferring the credential emission; failed verification before return must call
    /// `confirm_failure` explicitly).
    pub fn release(mut self) {
        if let Some(account_key) = self.account_key.take() {
            let mut state = self.throttle.lock();
            state.release_in_progress(&account_key, self.global_window_start);
        }
    }
}

impl Drop for ThrottlePermit<'_> {
    fn drop(&mut self) {
        if let Some(account_key) = self.account_key.take() {
            let mut state = self.throttle.lock();
            state.release_in_progress(&account_key, self.global_window_start);
        }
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

    /// Reserve an attempt before running Argon2. Fails with Account/Global/Capacity without
    /// creating an account entry during a global block. On success the permit holds one
    /// in-progress slot for the account and globally until confirmed or dropped.
    pub fn reserve(
        &self,
        account_key: impl Into<ThrottleKey>,
        now: i64,
    ) -> Result<ThrottlePermit<'_>, ThrottleBlock> {
        let account_key = account_key.into();
        let mut state = self.lock();
        let now = state.effective_now(now);
        if let Some(entry) = state.accounts.get(&account_key) {
            if ThrottleState::account_blocked(entry, now) {
                let retry_after_ms = if entry.failures >= ACCOUNT_MAX_FAILURES {
                    let deadline = entry.window_start.saturating_add(ACCOUNT_WINDOW_MS);
                    (deadline - now).max(1)
                } else {
                    IN_PROGRESS_RETRY_AFTER_MS
                };
                return Err(ThrottleBlock {
                    scope: ThrottleScope::Account,
                    retry_after_ms,
                });
            }
        }
        if let Some(window) = state.global.as_ref() {
            if let Some(block) = ThrottleState::global_blocked(window, now) {
                return Err(block);
            }
        }
        state.ensure_account(&account_key, now)?;
        let global_expired = state
            .global
            .as_ref()
            .is_none_or(|window| !ThrottleState::global_window_active(window, now));
        if global_expired {
            state.global = Some(GlobalWindow {
                window_start: now,
                failures: 0,
                in_progress: 0,
            });
        }
        let global_window_start = {
            let window = state.global.as_mut().expect("global window ensured");
            window.in_progress = window.in_progress.saturating_add(1);
            window.window_start
        };
        if let Some(entry) = state.accounts.get_mut(&account_key) {
            entry.in_progress = entry.in_progress.saturating_add(1);
        }
        Ok(ThrottlePermit {
            throttle: self,
            account_key: Some(account_key),
            global_window_start,
            reserved_at: now,
        })
    }

    /// Successful authentication clears the account's failure window (global is time-bounded only).
    pub fn record_success(&self, account_key: impl Into<ThrottleKey>) {
        let account_key = account_key.into();
        let mut state = self.lock();
        if let Some(entry) = state.accounts.get_mut(&account_key) {
            entry.failures = 0;
            entry.throttle_audit_window = None;
            if entry.in_progress == 0 {
                state.accounts.remove(&account_key);
            }
        }
    }

    /// Returns true at most once per account/window, per global window, or per capacity window for
    /// throttle denial audit aggregation. Attempts during a block do not renew the window or this
    /// marker.
    pub fn note_throttle_audit(
        &self,
        account_key: impl Into<ThrottleKey>,
        now: i64,
        scope: ThrottleScope,
    ) -> bool {
        let account_key = account_key.into();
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
            ThrottleScope::Global => {
                let Some(window) = state.global.as_ref() else {
                    return false;
                };
                if !ThrottleState::global_window_active(window, now) {
                    return false;
                }
                let window_start = window.window_start;
                let due = state.global_audit_window != Some(window_start);
                if due {
                    state.global_audit_window = Some(window_start);
                }
                due
            }
            ThrottleScope::Account => {
                if let Some(entry) = state.accounts.get_mut(&account_key) {
                    if !ThrottleState::account_window_active(entry, now) {
                        return false;
                    }
                    let due = entry.throttle_audit_window != Some(entry.window_start);
                    if due {
                        entry.throttle_audit_window = Some(entry.window_start);
                    }
                    due
                } else {
                    false
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fail_attempt(throttle: &Throttle, key: &str, now: i64) {
        throttle
            .reserve(key, now)
            .expect("allowed")
            .confirm_failure();
    }

    #[test]
    fn account_blocks_after_five_failures_and_does_not_renew() {
        let throttle = Throttle::new();
        let t0 = 1_000_000;
        for _ in 0..5 {
            fail_attempt(&throttle, "alice", t0);
        }
        let block = throttle.reserve("alice", t0 + 1).expect_err("blocked");
        assert_eq!(block.scope, ThrottleScope::Account);
        assert_eq!(block.retry_after_ms, ACCOUNT_WINDOW_MS - 1);
        // Attempt during block does not renew the deadline or create new reservations.
        let later = throttle
            .reserve("alice", t0 + ACCOUNT_WINDOW_MS - 1000)
            .expect_err("still blocked");
        assert_eq!(later.retry_after_ms, 1000);
        // Another account is unaffected.
        assert!(throttle
            .reserve("bob", t0 + ACCOUNT_WINDOW_MS - 1000)
            .is_ok());
        // Window expiry releases without permanent lockout.
        assert!(throttle.reserve("alice", t0 + ACCOUNT_WINDOW_MS).is_ok());
        // Clock going backwards uses the monotonic timestamp, so it cannot unblock early.
        let throttle2 = Throttle::new();
        for _ in 0..5 {
            fail_attempt(&throttle2, "carol", t0);
        }
        let back = throttle2
            .reserve("carol", t0 - 100_000)
            .expect_err("still blocked");
        assert_eq!(back.retry_after_ms, ACCOUNT_WINDOW_MS);
    }

    #[test]
    fn in_progress_reservations_count_against_account_and_release_on_drop_or_error() {
        let throttle = Throttle::new();
        let t0 = 1_500_000;
        for _ in 0..4 {
            fail_attempt(&throttle, "dana", t0);
        }
        let permit = throttle.reserve("dana", t0).expect("fifth slot");
        let blocked = throttle.reserve("dana", t0).expect_err("5/5 in progress");
        assert_eq!(blocked.scope, ThrottleScope::Account);
        drop(permit);
        let permit = throttle.reserve("dana", t0).expect("released slot usable");
        permit.release();
        // Four failures + one released permit allows another reservation, then blocks at 5.
        let fifth = throttle.reserve("dana", t0).expect("slot after release");
        assert_eq!(
            throttle
                .reserve("dana", t0)
                .expect_err("blocked at 5")
                .scope,
            ThrottleScope::Account
        );
        fifth.confirm_failure();
        assert_eq!(
            throttle
                .reserve("dana", t0 + 1)
                .expect_err("blocked after confirmation")
                .scope,
            ThrottleScope::Account
        );
    }

    #[test]
    fn global_sixty_per_minute_blocks_and_window_resets() {
        let throttle = Throttle::new();
        let t0 = 2_000_000;
        for index in 0..60 {
            fail_attempt(&throttle, &format!("user-{index}"), t0);
        }
        let block = throttle
            .reserve("new-user", t0 + 1000)
            .expect_err("global block");
        assert_eq!(block.scope, ThrottleScope::Global);
        assert_eq!(block.retry_after_ms, GLOBAL_WINDOW_MS - 1000);
        // A globally blocked attempt does not create an account entry.
        assert!(!throttle
            .lock()
            .accounts
            .contains_key(&ThrottleKey::Login("new-user".to_string())));
        assert!(throttle.reserve("new-user", t0 + GLOBAL_WINDOW_MS).is_ok());
    }

    #[test]
    fn global_in_progress_reservations_count_against_global_limit() {
        let throttle = Throttle::new();
        let t0 = 2_500_000;
        let mut permits = Vec::new();
        for index in 0..60 {
            permits.push(
                throttle
                    .reserve(format!("reserved-{index}"), t0)
                    .expect("slot"),
            );
        }
        let block = throttle
            .reserve("reserved-overflow", t0)
            .expect_err("global in-progress block");
        assert_eq!(block.scope, ThrottleScope::Global);
        drop(permits.pop());
        assert!(throttle.reserve("reserved-after-drop", t0).is_ok());
    }

    #[test]
    fn full_map_discards_idle_entries_and_rejects_only_when_no_idle_entries() {
        let throttle = Throttle::new();
        let t0 = 3_000_000;
        for _ in 0..5 {
            fail_attempt(&throttle, "blocked-key", t0);
        }
        for index in 0..(MAX_TRACKED_ACCOUNTS - 1) {
            let key = format!("idle-{index}");
            throttle.reserve(&key, t0).expect("slot").release();
        }
        // The map is full of idle (zero-failure) entries; a new key discards them and proceeds.
        let permit = throttle.reserve("brand-new-key", t0 + 1).expect("new key");
        permit.release();
        // The previously blocked entry was not evicted.
        let still_blocked = throttle
            .reserve("blocked-key", t0 + 1)
            .expect_err("still blocked");
        assert_eq!(still_blocked.scope, ThrottleScope::Account);
        // Capacity rejection remains when every entry has failures and no idle entry can be freed.
        let full = Throttle::new();
        {
            let mut state = full.lock();
            for index in 0..MAX_TRACKED_ACCOUNTS {
                state.accounts.insert(
                    ThrottleKey::Login(format!("retained-{index}")),
                    AccountEntry {
                        window_start: t0,
                        failures: 1,
                        in_progress: 0,
                        throttle_audit_window: None,
                    },
                );
            }
        }
        let capacity = full.reserve("overflow", t0).expect_err("capacity");
        assert_eq!(capacity.scope, ThrottleScope::Capacity);
        assert!(capacity.retry_after_ms > 0);
        assert!(full.note_throttle_audit("overflow", t0, ThrottleScope::Capacity));
        assert!(!full.note_throttle_audit("overflow", t0 + 1, ThrottleScope::Capacity));
    }

    #[test]
    fn success_clears_account_failures_and_audit_aggregation_is_per_window() {
        let throttle = Throttle::new();
        let t0 = 4_000_000;
        for _ in 0..4 {
            fail_attempt(&throttle, "dave", t0);
        }
        assert!(throttle.reserve("dave", t0).is_ok());
        throttle.record_success("dave");
        for _ in 0..4 {
            fail_attempt(&throttle, "dave", t0 + 1000);
        }
        // Only 4 failures after the successful login: not blocked.
        assert!(throttle.reserve("dave", t0 + 1500).is_ok());

        // Account audit is once per account/window; a fresh window emits again.
        let t1 = 5_000_000;
        for _ in 0..5 {
            fail_attempt(&throttle, "erin", t1);
        }
        assert!(throttle.note_throttle_audit("erin", t1 + 1, ThrottleScope::Account));
        assert!(!throttle.note_throttle_audit("erin", t1 + 2, ThrottleScope::Account));
        let t1_next = t1 + ACCOUNT_WINDOW_MS;
        for _ in 0..5 {
            fail_attempt(&throttle, "erin", t1_next);
        }
        assert!(throttle.note_throttle_audit("erin", t1_next + 1, ThrottleScope::Account));

        // Global audit is once per global window regardless of how many accounts are tried.
        let t2 = 6_000_000;
        for index in 0..60 {
            fail_attempt(&throttle, &format!("g-{index}"), t2);
        }
        assert!(throttle.note_throttle_audit("g-new", t2 + 1, ThrottleScope::Global));
        assert!(!throttle.note_throttle_audit("g-other", t2 + 2, ThrottleScope::Global));
        assert!(!throttle.note_throttle_audit("g-third", t2 + 59_999, ThrottleScope::Global));
        let next = t2 + GLOBAL_WINDOW_MS;
        fail_attempt(&throttle, "g-new-window-0", next);
        for index in 1..60 {
            fail_attempt(&throttle, &format!("g-new-window-{index}"), next);
        }
        assert!(throttle.note_throttle_audit("g-new", next + 1, ThrottleScope::Global));
    }

    #[test]
    fn expired_entries_are_pruned_when_map_is_full() {
        let throttle = Throttle::new();
        let t0 = 7_000_000;
        {
            let mut state = throttle.lock();
            for index in 0..MAX_TRACKED_ACCOUNTS {
                state.accounts.insert(
                    ThrottleKey::Login(format!("expired-{index}")),
                    AccountEntry {
                        window_start: t0,
                        failures: 1,
                        in_progress: 0,
                        throttle_audit_window: None,
                    },
                );
            }
        }
        let at = t0 + ACCOUNT_WINDOW_MS;
        throttle
            .reserve("fresh-after-expiry", at)
            .expect("expired entries pruned from full map")
            .release();
        let state = throttle.lock();
        assert_eq!(state.accounts.len(), 1);
        assert!(state
            .accounts
            .contains_key(&ThrottleKey::Login("fresh-after-expiry".to_string())));
    }

    #[test]
    fn account_window_resets_failures_and_audits_at_exact_boundary() {
        let throttle = Throttle::new();
        let t0 = 8_000_000;
        for _ in 0..5 {
            fail_attempt(&throttle, "alice", t0);
        }
        assert!(throttle.note_throttle_audit("alice", t0 + 1, ThrottleScope::Account));
        assert!(!throttle.note_throttle_audit("alice", t0 + 2, ThrottleScope::Account));
        let exact = t0 + ACCOUNT_WINDOW_MS;
        throttle
            .reserve("alice", exact)
            .expect("exact boundary releases account window")
            .confirm_failure();
        for _ in 0..3 {
            fail_attempt(&throttle, "alice", exact);
        }
        throttle
            .reserve("alice", exact)
            .expect("fifth slot in new window")
            .confirm_failure();
        assert_eq!(
            throttle
                .reserve("alice", exact + 1)
                .expect_err("blocked after five new failures")
                .scope,
            ThrottleScope::Account
        );
        assert!(throttle.note_throttle_audit("alice", exact + 1, ThrottleScope::Account));
        assert!(!throttle.note_throttle_audit("alice", exact + 2, ThrottleScope::Account));
    }

    #[test]
    fn global_window_resets_at_exact_boundary_and_audits_new_window() {
        let throttle = Throttle::new();
        let t0 = 9_000_000;
        for index in 0..60 {
            fail_attempt(&throttle, &format!("old-{index}"), t0);
        }
        let last = throttle
            .reserve("old-overflow", t0 + GLOBAL_WINDOW_MS - 1)
            .expect_err("blocked until boundary");
        assert_eq!(last.retry_after_ms, 1);
        assert!(throttle.note_throttle_audit("old-overflow", t0, ThrottleScope::Global));
        assert!(!throttle.note_throttle_audit("old-other", t0 + 1, ThrottleScope::Global));
        let next = t0 + GLOBAL_WINDOW_MS;
        throttle
            .reserve("new-0", next)
            .expect("exact boundary starts new global window")
            .confirm_failure();
        for index in 1..60 {
            fail_attempt(&throttle, &format!("new-{index}"), next);
        }
        let block = throttle
            .reserve("new-overflow", next + 1)
            .expect_err("sixty failures in new window block");
        assert_eq!(block.scope, ThrottleScope::Global);
        assert!(throttle.note_throttle_audit("new-overflow", next + 1, ThrottleScope::Global));
        assert!(!throttle.note_throttle_audit("new-other", next + 2, ThrottleScope::Global));
    }

    #[test]
    fn login_and_own_password_keys_are_independent() {
        let throttle = Throttle::new();
        let t0 = 10_000_000;
        let login = ThrottleKey::login("own-password:bob");
        let own = ThrottleKey::own_password("bob");
        for _ in 0..5 {
            throttle
                .reserve(&login, t0)
                .expect("login slot")
                .confirm_failure();
        }
        assert_eq!(
            throttle
                .reserve(&login, t0 + 1)
                .expect_err("login blocked")
                .scope,
            ThrottleScope::Account
        );
        throttle
            .reserve(&own, t0 + 1)
            .expect("own-password key unaffected by login key")
            .confirm_failure();
        for _ in 0..4 {
            throttle
                .reserve(&own, t0 + 1)
                .expect("own slot")
                .confirm_failure();
        }
        assert_eq!(
            throttle
                .reserve(&own, t0 + 2)
                .expect_err("own password blocked independently")
                .scope,
            ThrottleScope::Account
        );
    }

    #[test]
    fn in_progress_only_blocks_report_short_retry() {
        let throttle = Throttle::new();
        let t0 = 11_000_000;
        for _ in 0..4 {
            throttle
                .reserve("alice", t0)
                .expect("slot")
                .confirm_failure();
        }
        let held = throttle.reserve("alice", t0).expect("in-progress slot");
        let block = throttle
            .reserve("alice", t0 + 1)
            .expect_err("blocked only by in-progress");
        assert_eq!(block.scope, ThrottleScope::Account);
        assert_eq!(block.retry_after_ms, IN_PROGRESS_RETRY_AFTER_MS);
        assert!(block.retry_after_ms < ACCOUNT_WINDOW_MS);
        drop(held);
        throttle
            .reserve("alice", t0 + 2)
            .expect("slot released")
            .release();

        let global = Throttle::new();
        for index in 0..59 {
            global
                .reserve(format!("g-{index}"), t0)
                .expect("slot")
                .confirm_failure();
        }
        let held = global.reserve("g-held", t0).expect("in-progress slot");
        let block = global
            .reserve("g-blocked", t0 + 1)
            .expect_err("global blocked only by in-progress");
        assert_eq!(block.scope, ThrottleScope::Global);
        assert_eq!(block.retry_after_ms, IN_PROGRESS_RETRY_AFTER_MS);
        assert!(block.retry_after_ms < GLOBAL_WINDOW_MS);
        drop(held);
        global
            .reserve("g-ok", t0 + 2)
            .expect("slot released")
            .release();
    }
}
