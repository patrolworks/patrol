//! Argon2id password hashing/verification with fixed policy and a global concurrency gate.

use std::sync::{Condvar, Mutex, OnceLock};

use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::{Zeroize, Zeroizing};

use crate::error::AuthError;

pub const ARGON2_M_COST_KIB: u32 = 19_456;
pub const ARGON2_T_COST: u32 = 2;
pub const ARGON2_P_COST: u32 = 1;
pub const SALT_BYTES: usize = 16;
pub const PASSWORD_HASH_BYTES: usize = 32;
pub const PASSWORD_MIN_BYTES: usize = 12;
pub const PASSWORD_MAX_BYTES: usize = 1024;
pub const MAX_CONCURRENT_ARGON2: usize = 2;

/// Fixed Argon2id parameter set (memory KiB, iterations, parallelism).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Config {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl Argon2Config {
    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, AuthError> {
        Params::new(m_cost_kib, t_cost, p_cost, Some(PASSWORD_HASH_BYTES))
            .map_err(|_| AuthError::Validation("invalid argon2 parameters".to_string()))?;
        Ok(Self {
            m_cost_kib,
            t_cost,
            p_cost,
        })
    }

    pub const fn m_cost_kib(self) -> u32 {
        self.m_cost_kib
    }

    pub const fn t_cost(self) -> u32 {
        self.t_cost
    }

    pub const fn p_cost(self) -> u32 {
        self.p_cost
    }

    fn params(self) -> Result<Params, AuthError> {
        Params::new(
            self.m_cost_kib,
            self.t_cost,
            self.p_cost,
            Some(PASSWORD_HASH_BYTES),
        )
        .map_err(|_| AuthError::Crypto)
    }
}

impl Default for Argon2Config {
    fn default() -> Self {
        Self {
            m_cost_kib: ARGON2_M_COST_KIB,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
        }
    }
}

struct GateState {
    active: usize,
}

struct Argon2Gate {
    state: Mutex<GateState>,
    available: Condvar,
}

impl Argon2Gate {
    fn new() -> Self {
        Self {
            state: Mutex::new(GateState { active: 0 }),
            available: Condvar::new(),
        }
    }

    fn acquire(&'static self) -> Argon2Permit {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while state.active >= MAX_CONCURRENT_ARGON2 {
            state = self
                .available
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        state.active += 1;
        Argon2Permit { gate: self }
    }

    #[cfg(test)]
    fn try_acquire(&'static self) -> Option<Argon2Permit> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.active >= MAX_CONCURRENT_ARGON2 {
            return None;
        }
        state.active += 1;
        Some(Argon2Permit { gate: self })
    }
}

struct Argon2Permit {
    gate: &'static Argon2Gate,
}

impl Drop for Argon2Permit {
    fn drop(&mut self) {
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active = state.active.saturating_sub(1);
        self.gate.available.notify_one();
    }
}

#[cfg(test)]
thread_local! {
    static VERIFY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_verify_calls() {
    VERIFY_CALLS.with(|calls| calls.set(0));
}

#[cfg(test)]
pub(crate) fn verify_call_count() -> usize {
    VERIFY_CALLS.with(|calls| calls.get())
}

#[cfg(test)]
fn record_verify_call() {
    VERIFY_CALLS.with(|calls| calls.set(calls.get().saturating_add(1)));
}

fn gate() -> &'static Argon2Gate {
    static GATE: OnceLock<Argon2Gate> = OnceLock::new();
    GATE.get_or_init(Argon2Gate::new)
}

/// Validate password policy before any hashing: 12..=1024 UTF-8 bytes and no NUL byte.
pub fn validate_password(password: &str) -> Result<(), AuthError> {
    let bytes = password.as_bytes();
    if bytes.len() < PASSWORD_MIN_BYTES {
        return Err(AuthError::Validation(
            "password must be at least 12 UTF-8 bytes".to_string(),
        ));
    }
    if bytes.len() > PASSWORD_MAX_BYTES {
        return Err(AuthError::Validation(
            "password must be at most 1024 UTF-8 bytes".to_string(),
        ));
    }
    if bytes.contains(&0) {
        return Err(AuthError::Validation(
            "password must not contain NUL".to_string(),
        ));
    }
    Ok(())
}

/// Argon2id password hasher bound to a parameter set (defaults are the fixed production values).
#[derive(Clone, Debug, Default)]
pub struct PasswordHasher {
    config: Argon2Config,
}

impl PasswordHasher {
    pub fn new(config: Argon2Config) -> Self {
        Self { config }
    }

    pub fn config(&self) -> Argon2Config {
        self.config
    }

    pub fn hash(&self, password: &str) -> Result<String, AuthError> {
        validate_password(password)?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, self.config.params()?);
        let mut secret = Zeroizing::new(password.as_bytes().to_vec());
        let mut salt_bytes = [0u8; SALT_BYTES];
        getrandom::fill(&mut salt_bytes).map_err(|_| AuthError::Crypto)?;
        let salt = SaltString::encode_b64(&salt_bytes).map_err(|_| AuthError::Crypto)?;
        let _permit = gate().acquire();
        let hash = argon2
            .hash_password(secret.as_slice(), &salt)
            .map_err(|_| AuthError::Crypto)?;
        let encoded = hash.to_string();
        zeroize_secret(&mut secret);
        zeroize_secret(&mut salt_bytes);
        Ok(encoded)
    }

    /// Verify a password against a PHC string. Malformed/unsupported hashes and policy-invalid
    /// passwords return `Ok(false)` without panicking or leaking details.
    pub fn verify(&self, password: &str, phc: &str) -> Result<bool, AuthError> {
        if validate_password(password).is_err() {
            return Ok(false);
        }
        let Ok(parsed) = PasswordHash::new(phc) else {
            return Ok(false);
        };
        if parsed.algorithm.as_str() != "argon2id"
            || parsed.version != Some(19)
            || parsed.salt.is_none()
            || parsed.hash.is_none()
        {
            return Ok(false);
        }
        let mut secret = Zeroizing::new(password.as_bytes().to_vec());
        #[cfg(test)]
        record_verify_call();
        let _permit = gate().acquire();
        let verified = Argon2::default()
            .verify_password(secret.as_slice(), &parsed)
            .is_ok();
        zeroize_secret(&mut secret);
        Ok(verified)
    }

    /// True when a stored PHC does not use the current fixed parameters/output/salt shape.
    pub fn needs_rehash(&self, phc: &str) -> bool {
        let Ok(parsed) = PasswordHash::new(phc) else {
            return true;
        };
        if parsed.algorithm.as_str() != "argon2id" || parsed.version != Some(19) {
            return true;
        }
        let Ok(params) = Params::try_from(&parsed) else {
            return true;
        };
        if params.m_cost() != self.config.m_cost_kib
            || params.t_cost() != self.config.t_cost
            || params.p_cost() != self.config.p_cost
            || params.output_len() != Some(PASSWORD_HASH_BYTES)
        {
            return true;
        }
        let Some(salt) = parsed.salt else {
            return true;
        };
        let mut decoded = [0u8; SALT_BYTES];
        match salt.decode_b64(&mut decoded) {
            Ok(bytes) => bytes.len() != SALT_BYTES,
            Err(_) => true,
        }
    }
}

fn zeroize_secret(secret: &mut [u8]) {
    secret.zeroize();
}

pub fn hash_password(password: &str) -> Result<String, AuthError> {
    PasswordHasher::default().hash(password)
}

pub fn verify_password(password: &str, phc: &str) -> Result<bool, AuthError> {
    PasswordHasher::default().verify(password, phc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_gate_allows_at_most_two_concurrent_permits() {
        let test_gate: &'static Argon2Gate = Box::leak(Box::new(Argon2Gate::new()));
        let first = test_gate.acquire();
        let second = test_gate.acquire();
        assert!(test_gate.try_acquire().is_none());
        drop(first);
        let third = test_gate.try_acquire().expect("permit after release");
        drop(second);
        drop(third);
    }

    #[test]
    fn hash_and_verify_both_wait_for_global_argon2_gate() {
        use std::sync::mpsc;
        use std::thread;
        use std::time::Duration;
        let config = Argon2Config::new(8, 1, 1).expect("config");
        let hasher = PasswordHasher::new(config);
        let phc = hasher.hash("gate-test-password-123").expect("phc");
        let first = gate().acquire();
        let second = gate().acquire();
        let (tx, rx) = mpsc::channel();
        let hash_hasher = hasher.clone();
        let hash_thread = thread::spawn(move || {
            let ok = hash_hasher
                .hash("gate-test-password-456")
                .map(|value| !value.is_empty())
                .unwrap_or(false);
            tx.send(ok).expect("send hash");
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "hash must wait while both Argon2 permits are held"
        );
        drop(first);
        assert!(rx
            .recv_timeout(Duration::from_secs(10))
            .expect("hash completes after one permit is released"));
        hash_thread.join().expect("join hash");
        let third = gate().acquire();
        let (tx, rx) = mpsc::channel();
        let verify_hasher = hasher.clone();
        let verify_phc = phc.clone();
        let verify_thread = thread::spawn(move || {
            let ok = verify_hasher
                .verify("gate-test-password-123", &verify_phc)
                .unwrap_or(false);
            tx.send(ok).expect("send verify");
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "verify must wait while both Argon2 permits are held"
        );
        drop(second);
        assert!(rx
            .recv_timeout(Duration::from_secs(10))
            .expect("verify completes after one permit is released"));
        verify_thread.join().expect("join verify");
        drop(third);
    }

    #[test]
    fn zeroize_secret_wipes_sensitive_buffers() {
        let mut buffer = [0x42u8; 32];
        zeroize_secret(&mut buffer);
        assert!(buffer.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn hash_uses_fixed_argon2id_params_and_rejects_malformed_without_panic() {
        let config = Argon2Config::new(8, 1, 1).expect("minimal test config");
        let hasher = PasswordHasher::new(config);
        let phc = hasher.hash("correct horse battery").expect("hash");
        assert!(phc.starts_with("$argon2id$v=19$m=8,t=1,p=1$"));
        assert!(hasher.verify("correct horse battery", &phc).unwrap());
        assert!(!hasher.verify("wrong password!", &phc).unwrap());
        assert!(!hasher
            .verify("correct horse battery", "$argon2id$broken")
            .unwrap());
        assert!(!hasher.verify("correct horse battery", "").unwrap());
        assert!(!hasher.needs_rehash(&phc));
        assert!(hasher.needs_rehash("not-a-phc"));
        let default_hasher = PasswordHasher::default();
        assert!(default_hasher.needs_rehash(&phc));
    }
}
