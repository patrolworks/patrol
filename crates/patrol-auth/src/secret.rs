//! Redacted secret wrapper that zeroizes on drop.

use std::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Opaque secret (raw session token, raw PAT, CSRF value). Debug/Display never reveal content.
pub struct SecretString {
    inner: Zeroizing<String>,
}

impl SecretString {
    pub fn new(value: String) -> Self {
        Self {
            inner: Zeroizing::new(value),
        }
    }

    /// Explicitly reveal the secret to the caller that needs to hand it to a client/header.
    pub fn expose(&self) -> &str {
        &self.inner
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.inner.as_bytes().ct_eq(other.inner.as_bytes()))
    }
}

impl Eq for SecretString {}
