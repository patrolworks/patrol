//! Pure opaque identifier derivation for the R6.3.2 `trace/1` exporter (`patrol.v1` profile).
//!
//! Every identifier is `HMAC-SHA256(trace_export.key, material)` where `material` starts with a
//! fixed ASCII domain followed by length-prefixed fields (`u32` big-endian length + bytes, the same
//! framing as the blind-key derivations). Fixed-size binary fields (`stream_epoch`, `cursor_id`,
//! the public round) are appended raw. The key is never the blind or admin key and never leaves
//! the caller; this module performs no I/O.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

/// Required trace export key length in bytes.
pub const TRACE_KEY_BYTES: usize = 32;
/// Domain for `tracepatrol.card_ref` (`cr-<32hex>`).
pub const CARD_DOMAIN: &[u8] = b"patrol-trace-card:v1";
/// Domain for `tracepatrol.run_id` (`<32hex>`), one per `(repo, card, public round)`.
pub const RUN_DOMAIN: &[u8] = b"patrol-trace-run:v1";
/// Domain for the wire `id` (`<64hex>`), one per logical exported event.
pub const EVENT_DOMAIN: &[u8] = b"patrol-trace-event:v1";
/// Domain for the public key fingerprint reported by `doctor` (never a secret).
pub const KEY_ID_DOMAIN: &[u8] = b"patrol-trace-kid:v1";

/// Safe derivation error (static, no key material).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceIdError {
    InvalidKey,
    InvalidInput,
}

impl core::fmt::Display for TraceIdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            TraceIdError::InvalidKey => "trace export key invalid",
            TraceIdError::InvalidInput => "trace id input invalid",
        })
    }
}

/// Logical event discriminator: one wire `id` per exported log or metric point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceEventPart<'a> {
    /// The single log record derived from a public card event (`kind` = transition kind).
    Log,
    /// One gauge point derived from the same public card event, by exact metric name.
    Metric(&'a str),
}

fn validate_key(key: &[u8]) -> Result<(), TraceIdError> {
    if key.len() != TRACE_KEY_BYTES || key.iter().all(|byte| *byte == 0) {
        return Err(TraceIdError::InvalidKey);
    }
    Ok(())
}

fn frame(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TraceIdError> {
    if bytes.is_empty() {
        return Err(TraceIdError::InvalidInput);
    }
    let length = u32::try_from(bytes.len()).map_err(|_| TraceIdError::InvalidInput)?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn mac(key: &[u8], material: &[u8]) -> Result<[u8; 32], TraceIdError> {
    validate_key(key)?;
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| TraceIdError::InvalidKey)?;
    mac.update(material);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// `tracepatrol.card_ref` = `cr-` + first 16 bytes (32 hex) of
/// `HMAC(key, "patrol-trace-card:v1" || len(repo)||repo || len(card_id)||card_id)`.
pub fn card_ref(key: &[u8], repo: &str, card_id: &str) -> Result<String, TraceIdError> {
    let mut material = CARD_DOMAIN.to_vec();
    frame(&mut material, repo.as_bytes())?;
    frame(&mut material, card_id.as_bytes())?;
    let digest = mac(key, &material)?;
    Ok(format!("cr-{}", hex(&digest[..16])))
}

/// `tracepatrol.run_id` = first 16 bytes (32 hex) of
/// `HMAC(key, "patrol-trace-run:v1" || len(repo)||repo || len(card_id)||card_id || u64_be(round))`.
/// No stage is part of the material: one run id per `(repo, card, public round)`.
pub fn run_id(
    key: &[u8],
    repo: &str,
    card_id: &str,
    public_round: u64,
) -> Result<String, TraceIdError> {
    let mut material = RUN_DOMAIN.to_vec();
    frame(&mut material, repo.as_bytes())?;
    frame(&mut material, card_id.as_bytes())?;
    material.extend_from_slice(&public_round.to_be_bytes());
    let digest = mac(key, &material)?;
    Ok(hex(&digest[..16]))
}

/// Wire `id` (64 hex) = `HMAC(key, "patrol-trace-event:v1" || len(project)||project ||
/// len(repository)||repository || stream_epoch(16B) || cursor_id(16B) || len(kind)||kind ||
/// len(part)||part)` where `part` is `log` or `metric:<name>`. Distinct parts of the same
/// `card_events` row therefore never share an id, and a restore (new epoch) or a new row (new
/// random cursor) never reuses one.
pub fn event_id(
    key: &[u8],
    project: &str,
    repository: &str,
    stream_epoch: &[u8; 16],
    cursor_id: &[u8; 16],
    kind: &str,
    part: TraceEventPart<'_>,
) -> Result<String, TraceIdError> {
    let mut material = EVENT_DOMAIN.to_vec();
    frame(&mut material, project.as_bytes())?;
    frame(&mut material, repository.as_bytes())?;
    material.extend_from_slice(stream_epoch);
    material.extend_from_slice(cursor_id);
    frame(&mut material, kind.as_bytes())?;
    let discriminator = match part {
        TraceEventPart::Log => "log".to_string(),
        TraceEventPart::Metric(name) => {
            if name.is_empty() {
                return Err(TraceIdError::InvalidInput);
            }
            format!("metric:{name}")
        }
    };
    frame(&mut material, discriminator.as_bytes())?;
    Ok(hex(&mac(key, &material)?))
}

/// Public key fingerprint `t1:<16hex>` (SHA-256 of a fixed domain and the key; one-way, never
/// the key) so operators can see that a rotation happened without exposing secret bytes.
pub fn key_id(key: &[u8]) -> Result<String, TraceIdError> {
    validate_key(key)?;
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_DOMAIN);
    hasher.update(key);
    Ok(format!("t1:{}", hex(&hasher.finalize()[..8])))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7u8; 32];
    const OTHER: [u8; 32] = [9u8; 32];
    const EPOCH: [u8; 16] = [1u8; 16];
    const CURSOR: [u8; 16] = [2u8; 16];

    #[test]
    fn shapes_are_closed_and_deterministic() {
        let card = card_ref(&KEY, "repo", "card-1").unwrap();
        assert_eq!(card.len(), 35);
        assert!(card.starts_with("cr-"));
        assert!(card[3..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(card, card_ref(&KEY, "repo", "card-1").unwrap());
        let run = run_id(&KEY, "repo", "card-1", 1).unwrap();
        assert_eq!(run.len(), 32);
        assert_eq!(run, run_id(&KEY, "repo", "card-1", 1).unwrap());
        let id = event_id(
            &KEY,
            "p",
            "r",
            &EPOCH,
            &CURSOR,
            "reveal",
            TraceEventPart::Log,
        )
        .unwrap();
        assert_eq!(id.len(), 64);
    }

    #[test]
    fn domains_rounds_parts_epochs_and_keys_separate_ids() {
        let log = event_id(&KEY, "p", "r", &EPOCH, &CURSOR, "k", TraceEventPart::Log).unwrap();
        let names = [
            "patrol.card.duration_ms",
            "patrol.review.rework_count",
            "patrol.execution.count",
        ];
        let mut ids: Vec<String> = names
            .iter()
            .map(|n| {
                event_id(
                    &KEY,
                    "p",
                    "r",
                    &EPOCH,
                    &CURSOR,
                    "k",
                    TraceEventPart::Metric(n),
                )
                .unwrap()
            })
            .collect();
        ids.push(log.clone());
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 4, "multi-metric rows need distinct ids");
        let other_epoch = event_id(
            &KEY,
            "p",
            "r",
            &[3u8; 16],
            &CURSOR,
            "k",
            TraceEventPart::Log,
        );
        assert_ne!(other_epoch.unwrap(), log);
        let other_cursor = event_id(&KEY, "p", "r", &EPOCH, &[4u8; 16], "k", TraceEventPart::Log);
        assert_ne!(other_cursor.unwrap(), log);
        assert_ne!(
            event_id(&OTHER, "p", "r", &EPOCH, &CURSOR, "k", TraceEventPart::Log).unwrap(),
            log
        );
        assert_ne!(
            run_id(&KEY, "repo", "card-1", 1).unwrap(),
            run_id(&KEY, "repo", "card-1", 2).unwrap()
        );
        assert_ne!(
            run_id(&KEY, "repo", "card-1", 1).unwrap(),
            run_id(&KEY, "repo", "card-2", 1).unwrap()
        );
        assert_ne!(
            card_ref(&KEY, "repo", "card-1").unwrap(),
            card_ref(&OTHER, "repo", "card-1").unwrap()
        );
        // Framing prevents ambiguity between ("ab","c") and ("a","bc").
        assert_ne!(
            card_ref(&KEY, "ab", "c").unwrap(),
            card_ref(&KEY, "a", "bc").unwrap()
        );
        // Card and run domains differ even for identical material prefixes.
        let card_hex = card_ref(&KEY, "repo", "card-1").unwrap()[3..].to_string();
        assert_ne!(card_hex, run_id(&KEY, "repo", "card-1", 0).unwrap());
    }

    #[test]
    fn invalid_keys_and_inputs_fail_closed() {
        assert_eq!(
            card_ref(&[0u8; 32], "r", "c"),
            Err(TraceIdError::InvalidKey)
        );
        assert_eq!(
            card_ref(&[1u8; 31], "r", "c"),
            Err(TraceIdError::InvalidKey)
        );
        assert_eq!(card_ref(&KEY, "", "c"), Err(TraceIdError::InvalidInput));
        assert_eq!(
            event_id(
                &KEY,
                "p",
                "r",
                &EPOCH,
                &CURSOR,
                "k",
                TraceEventPart::Metric("")
            ),
            Err(TraceIdError::InvalidInput)
        );
        let kid = key_id(&KEY).unwrap();
        assert!(kid.starts_with("t1:") && kid.len() == 19);
        assert_ne!(kid, key_id(&OTHER).unwrap());
    }
}
