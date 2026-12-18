//! Pure blind-review identity primitives: HMAC-SHA256 opaque candidate/review ids and public key ids.
//!
//! The candidate framing is the archived reference algorithm (`packages/engine/src/blind.ts` at
//! commit `58e56cc504e5e082cbf4a0606185dfda731a1f7e`):
//! `patrol-candidate:v1:<cardKey>:<generation>:<round>:<rubricDigest>:<slot>`, where every field is
//! validated strictly so the `:`-joined framing is unambiguous. The blind key itself is never
//! accepted, stored, formatted or returned by this module: callers pass its 32 bytes only to
//! compute opaque outputs; key file I/O lives at the `patrol-server` edge.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

/// HMAC domain for opaque candidate ids (`patrol-candidate:v1`).
pub const CANDIDATE_DOMAIN: &str = "patrol-candidate:v1";
/// HMAC domain for opaque review execution ids (`patrol-review:v1`), an additive R2.1.1 layer.
pub const REVIEW_DOMAIN: &str = "patrol-review:v1";
/// Exact blind key length in bytes.
pub const BLIND_KEY_BYTES: usize = 32;
/// Number of hex characters kept from the HMAC-SHA256 digest (64 bits / 8 bytes).
pub const OPAQUE_HEX_CHARS: usize = 16;
/// Full HMAC-SHA256 CAS token domain for blind-window version preconditions.
pub const CARD_CAS_DOMAIN: &str = "patrol-card-cas:v1";
/// HMAC domain for opaque SSE cursor tokens (`patrol-sse-cursor:v1`).
pub const SSE_CURSOR_DOMAIN: &str = "patrol-sse-cursor:v1";
/// HMAC domain for opaque admin outbox resolution refs (`e-` + 16 hex).
pub const EFFECT_ADMIN_DOMAIN: &str = "patrol-effect-admin:v1";
/// Public key-id/fingerprint version tag (never secret).
pub const BLIND_KEY_ID_VERSION: &str = "v1";
/// Domain separator for the public key fingerprint.
const KEY_ID_DOMAIN: &[u8] = b"patrol-blind-key-id:v1:";
/// Maximum card key length in UTF-8 bytes (documented domain limit).
pub const MAX_CARD_KEY_BYTES: usize = 256;
/// Maximum internal review key length in UTF-8 bytes.
pub const MAX_REVIEW_KEY_BYTES: usize = 256;

/// Candidate slot restricted to `A`, `B` or `C`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Slot {
    A,
    B,
    C,
}

impl Slot {
    pub const ALL: [Slot; 3] = [Slot::A, Slot::B, Slot::C];

    pub const fn as_str(self) -> &'static str {
        match self {
            Slot::A => "A",
            Slot::B => "B",
            Slot::C => "C",
        }
    }

    pub fn parse(text: &str) -> Result<Self, BlindError> {
        match text {
            "A" => Ok(Slot::A),
            "B" => Ok(Slot::B),
            "C" => Ok(Slot::C),
            _ => Err(BlindError::InvalidSlot),
        }
    }
}

/// Strict candidate opaque-id input. `generation`/`round` are decimal strings so canonical
/// no-leading-zero validation is explicit and testable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpaqueIdInput<'a> {
    pub card_key: &'a str,
    pub generation: &'a str,
    pub round: &'a str,
    pub rubric_digest: &'a str,
    pub slot: &'a str,
}

/// Input with all slots for collision-checked batch derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpaqueBatchInput<'a> {
    pub card_key: &'a str,
    pub generation: &'a str,
    pub round: &'a str,
    pub rubric_digest: &'a str,
}

/// Strict input for the additive opaque review id (internal review key never leaves the server).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpaqueReviewInput<'a> {
    pub card_key: &'a str,
    pub generation: &'a str,
    pub round: &'a str,
    pub rubric_digest: &'a str,
    pub review_key: &'a str,
}

/// Safe blind error without key bytes, card text or secret material. Messages are static.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlindError {
    KeyLength,
    InvalidCardKey,
    InvalidReviewKey,
    InvalidGeneration,
    InvalidRound,
    InvalidRubricDigest,
    InvalidSlot,
    InvalidOpaqueId,
    Collision,
    Crypto,
}

impl fmt::Display for BlindError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            BlindError::KeyLength => "blind key must be exactly 32 bytes",
            BlindError::InvalidCardKey => {
                "card key must be non-empty without ':'/whitespace/control"
            }
            BlindError::InvalidReviewKey => {
                "review key must be non-empty without ':'/whitespace/control"
            }
            BlindError::InvalidGeneration => "generation must be canonical decimal u64",
            BlindError::InvalidRound => "round must be canonical decimal u64",
            BlindError::InvalidRubricDigest => "rubric digest must be 64 lowercase hex characters",
            BlindError::InvalidSlot => "slot must be A, B or C",
            BlindError::InvalidOpaqueId => "opaque id must be c- followed by 16 lowercase hex",
            BlindError::Collision => "opaque candidate ids collide for different slots",
            BlindError::Crypto => "blind identity cryptographic operation failed",
        })
    }
}

impl std::error::Error for BlindError {}

fn validate_key(key: &[u8]) -> Result<(), BlindError> {
    if key.len() != BLIND_KEY_BYTES {
        return Err(BlindError::KeyLength);
    }
    Ok(())
}

fn validate_identifier(text: &str, max_bytes: usize, error: BlindError) -> Result<(), BlindError> {
    if text.is_empty() || text.len() > max_bytes {
        return Err(error);
    }
    if text
        .chars()
        .any(|ch| ch == ':' || ch.is_whitespace() || ch.is_control())
    {
        return Err(error);
    }
    Ok(())
}

/// Validate a strict canonical decimal `u64` (digits only, no leading zero except `0`).
pub fn parse_canonical_u64(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    text.parse::<u64>().ok()
}

fn validate_canonical(text: &str, error: BlindError) -> Result<(), BlindError> {
    if parse_canonical_u64(text).is_none() {
        return Err(error);
    }
    Ok(())
}

/// Validate a SHA-256 rubric digest: exactly 64 lowercase hex characters.
pub fn validate_rubric_digest(digest: &str) -> Result<(), BlindError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(BlindError::InvalidRubricDigest);
    }
    Ok(())
}

fn validate_common(
    card_key: &str,
    generation: &str,
    round: &str,
    rubric_digest: &str,
) -> Result<(), BlindError> {
    validate_identifier(card_key, MAX_CARD_KEY_BYTES, BlindError::InvalidCardKey)?;
    validate_canonical(generation, BlindError::InvalidGeneration)?;
    validate_canonical(round, BlindError::InvalidRound)?;
    validate_rubric_digest(rubric_digest)?;
    Ok(())
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_lower_hex_8(text: &str) -> Option<[u8; 8]> {
    if text.len() != 16 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; 8];
    for index in 0..8 {
        let hi = lower_hex_value(bytes[index * 2])?;
        let lo = lower_hex_value(bytes[index * 2 + 1])?;
        out[index] = (hi << 4) | lo;
    }
    Some(out)
}

fn lower_hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn hmac_tag_bytes(key: &[u8], material: &[u8]) -> Result<[u8; 32], BlindError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| BlindError::Crypto)?;
    mac.update(material);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn hmac_full_tag(key: &[u8], material: &str) -> Result<[u8; 32], BlindError> {
    hmac_tag_bytes(key, material.as_bytes())
}

/// Full HMAC-SHA256 primitive exposed for RFC 4231 primitive tests (never used on truncated tags).
pub fn hmac_sha256_full(key: &[u8], message: &[u8]) -> Result<[u8; 32], BlindError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| BlindError::Crypto)?;
    mac.update(message);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn candidate_material(input: &OpaqueIdInput<'_>, slot: Slot) -> Result<String, BlindError> {
    validate_common(
        input.card_key,
        input.generation,
        input.round,
        input.rubric_digest,
    )?;
    if input.slot != slot.as_str() {
        return Err(BlindError::InvalidSlot);
    }
    Ok(format!(
        "{CANDIDATE_DOMAIN}:{}:{}:{}:{}:{}",
        input.card_key,
        input.generation,
        input.round,
        input.rubric_digest,
        slot.as_str()
    ))
}

/// Derive the opaque candidate id `c-` + 16 lowercase hex (first 8 bytes of HMAC-SHA256).
pub fn opaque_candidate_id(key: &[u8], input: &OpaqueIdInput<'_>) -> Result<String, BlindError> {
    validate_key(key)?;
    let slot = Slot::parse(input.slot)?;
    let material = candidate_material(input, slot)?;
    let tag = hmac_full_tag(key, &material)?;
    Ok(format!("c-{}", encode_lower_hex(&tag[..8])))
}

/// Derive ids for every requested slot, failing explicitly when two different slots collide.
pub fn opaque_ids_for_slots(
    key: &[u8],
    input: &OpaqueBatchInput<'_>,
    slots: &[Slot],
) -> Result<BTreeMap<Slot, String>, BlindError> {
    validate_key(key)?;
    if slots.is_empty() {
        return Err(BlindError::InvalidSlot);
    }
    if slots
        .iter()
        .any(|slot| slots.iter().filter(|other| *other == slot).count() > 1)
    {
        return Err(BlindError::InvalidSlot);
    }
    collect_unique_slot_ids(slots, |slot| {
        let candidate_input = OpaqueIdInput {
            card_key: input.card_key,
            generation: input.generation,
            round: input.round,
            rubric_digest: input.rubric_digest,
            slot: slot.as_str(),
        };
        opaque_candidate_id(key, &candidate_input)
    })
}

/// Derive ids for A/B/C using a caller-supplied id function (test seam for collision branch).
fn collect_unique_slot_ids<F>(
    slots: &[Slot],
    mut derive: F,
) -> Result<BTreeMap<Slot, String>, BlindError>
where
    F: FnMut(Slot) -> Result<String, BlindError>,
{
    let mut out = BTreeMap::new();
    let mut seen: BTreeMap<String, Slot> = BTreeMap::new();
    for slot in slots {
        let id = derive(*slot)?;
        if out.contains_key(slot) {
            return Err(BlindError::InvalidSlot);
        }
        if let Some(existing) = seen.get(&id) {
            if existing != slot {
                return Err(BlindError::Collision);
            }
        }
        seen.insert(id.clone(), *slot);
        out.insert(*slot, id);
    }
    Ok(out)
}

#[cfg(test)]
fn opaque_ids_with<F>(slots: &[Slot], derive: F) -> Result<BTreeMap<Slot, String>, BlindError>
where
    F: FnMut(Slot) -> Result<String, BlindError>,
{
    collect_unique_slot_ids(slots, derive)
}

/// Derive the additive opaque review execution id `r-` + 16 lowercase hex. The internal review
/// key is typically the internal execution id; it is validated as an opaque stable key and never
/// appears in the output.
pub fn opaque_review_id(key: &[u8], input: &OpaqueReviewInput<'_>) -> Result<String, BlindError> {
    validate_key(key)?;
    validate_common(
        input.card_key,
        input.generation,
        input.round,
        input.rubric_digest,
    )?;
    validate_identifier(
        input.review_key,
        MAX_REVIEW_KEY_BYTES,
        BlindError::InvalidReviewKey,
    )?;
    let material = format!(
        "{REVIEW_DOMAIN}:{}:{}:{}:{}:{}",
        input.card_key, input.generation, input.round, input.rubric_digest, input.review_key
    );
    let tag = hmac_full_tag(key, &material)?;
    Ok(format!("r-{}", encode_lower_hex(&tag[..8])))
}

/// Validate the public opaque id format (`c-`/`r-` plus 16 lowercase hex characters).
pub fn validate_opaque_id(prefix: char, text: &str) -> Result<(), BlindError> {
    let expected_prefix = match prefix {
        'c' => "c-",
        'r' => "r-",
        _ => return Err(BlindError::InvalidOpaqueId),
    };
    let Some(hex) = text.strip_prefix(expected_prefix) else {
        return Err(BlindError::InvalidOpaqueId);
    };
    if decode_lower_hex_8(hex).is_none() {
        return Err(BlindError::InvalidOpaqueId);
    }
    Ok(())
}

/// Verify a presented opaque candidate id against the recomputed HMAC tag using the truncated
/// constant-time comparison (`verify_truncated_left`). Never calls `verify_slice` on 8 bytes.
pub fn verify_opaque_candidate_id(
    key: &[u8],
    input: &OpaqueIdInput<'_>,
    candidate_id: &str,
) -> Result<bool, BlindError> {
    validate_key(key)?;
    let slot = Slot::parse(input.slot)?;
    let material = candidate_material(input, slot)?;
    validate_opaque_id('c', candidate_id)?;
    let provided = decode_lower_hex_8(&candidate_id[2..]).ok_or(BlindError::InvalidOpaqueId)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| BlindError::Crypto)?;
    mac.update(material.as_bytes());
    Ok(mac.verify_truncated_left(&provided).is_ok())
}

/// Public key fingerprint: 16 lowercase hex of SHA-256 over a versioned domain separator plus
/// the key. Public metadata (never secret); the raw key is never included in the output.
pub fn blind_key_fingerprint(key: &[u8]) -> Result<String, BlindError> {
    validate_key(key)?;
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_DOMAIN);
    hasher.update(key);
    let digest = hasher.finalize();
    Ok(encode_lower_hex(&digest[..8]))
}

/// Public `kid` combining the version tag and short fingerprint (`v1:<16hex>`).
pub fn blind_key_id(key: &[u8]) -> Result<String, BlindError> {
    let fingerprint = blind_key_fingerprint(key)?;
    Ok(format!("{BLIND_KEY_ID_VERSION}:{fingerprint}"))
}

fn framing_field(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), BlindError> {
    let length = u32::try_from(bytes.len()).map_err(|_| BlindError::Crypto)?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn card_cas_material(
    card_id: &str,
    version: i64,
    generation: i64,
    round: i64,
    phase: &str,
) -> Result<Vec<u8>, BlindError> {
    if card_id.is_empty()
        || card_id.len() > 256
        || card_id.chars().any(|ch| ch.is_control())
        || version < 0
        || generation < 0
        || round < 0
        || !matches!(phase, "pre" | "blind" | "revealed" | "legacy")
    {
        return Err(BlindError::InvalidCardKey);
    }
    let mut out = Vec::new();
    framing_field(&mut out, CARD_CAS_DOMAIN.as_bytes())?;
    framing_field(&mut out, card_id.as_bytes())?;
    framing_field(&mut out, version.to_string().as_bytes())?;
    framing_field(&mut out, generation.to_string().as_bytes())?;
    framing_field(&mut out, round.to_string().as_bytes())?;
    framing_field(&mut out, phase.as_bytes())?;
    Ok(out)
}

/// Full 32-byte HMAC-SHA256 CAS token (`v1.<64 lowercase hex>`) with length-prefixed framing.
/// The token is deterministic per card/version/generation/round/phase and is not a credential.
pub fn card_version_token(
    key: &[u8],
    card_id: &str,
    version: i64,
    generation: i64,
    round: i64,
    phase: &str,
) -> Result<String, BlindError> {
    validate_key(key)?;
    let material = card_cas_material(card_id, version, generation, round, phase)?;
    let tag = hmac_tag_bytes(key, &material)?;
    Ok(format!("v1.{}", encode_lower_hex(&tag)))
}

/// Verify a full-length CAS token in constant time (`verify_slice` over the full 32-byte tag, never
/// a truncated 8-byte comparison).
pub fn verify_card_version_token(
    key: &[u8],
    card_id: &str,
    version: i64,
    generation: i64,
    round: i64,
    phase: &str,
    token: &str,
) -> Result<bool, BlindError> {
    validate_key(key)?;
    validate_cas_token_shape(token)?;
    let material = card_cas_material(card_id, version, generation, round, phase)?;
    let provided = decode_lower_hex_bytes(&token[3..]).ok_or(BlindError::InvalidOpaqueId)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| BlindError::Crypto)?;
    mac.update(&material);
    Ok(mac.verify_slice(&provided).is_ok())
}

/// Opaque admin outbox ref `e-` + 16 lowercase hex bound to card/round/outbox id. It is never
/// a credential; the server maps it back to the single unresolved item for that card.
pub fn effect_admin_ref(
    key: &[u8],
    card_id: &str,
    round: i64,
    outbox_id: &str,
) -> Result<String, BlindError> {
    validate_key(key)?;
    if card_id.is_empty()
        || card_id.len() > 256
        || outbox_id.is_empty()
        || outbox_id.len() > 256
        || round < 0
    {
        return Err(BlindError::InvalidCardKey);
    }
    let mut material = Vec::new();
    framing_field(&mut material, EFFECT_ADMIN_DOMAIN.as_bytes())?;
    framing_field(&mut material, card_id.as_bytes())?;
    framing_field(&mut material, round.to_string().as_bytes())?;
    framing_field(&mut material, outbox_id.as_bytes())?;
    let tag = hmac_tag_bytes(key, &material)?;
    Ok(format!("e-{}", encode_lower_hex(&tag[..8])))
}

/// Strict shape check for admin effect refs (`e-` + 16 lowercase hex).
pub fn validate_effect_admin_ref(text: &str) -> Result<(), BlindError> {
    let Some(hex) = text.strip_prefix("e-") else {
        return Err(BlindError::InvalidOpaqueId);
    };
    if decode_lower_hex_8(hex).is_none() {
        return Err(BlindError::InvalidOpaqueId);
    }
    Ok(())
}

/// Parsed/verified opaque SSE cursor token parts (never contains seq/version).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SseCursorToken {
    pub epoch: [u8; 16],
    pub cursor_id: [u8; 16],
}

fn sse_cursor_material(
    epoch: &[u8; 16],
    scope: &str,
    cursor_id: &[u8; 16],
) -> Result<Vec<u8>, BlindError> {
    if scope.is_empty()
        || scope.len() > 600
        || scope.bytes().any(|b| b.is_ascii_control() || b == 0)
        || epoch.iter().all(|b| *b == 0)
    {
        return Err(BlindError::InvalidCardKey);
    }
    let mut out = Vec::new();
    framing_field(&mut out, SSE_CURSOR_DOMAIN.as_bytes())?;
    framing_field(&mut out, epoch)?;
    framing_field(&mut out, scope.as_bytes())?;
    framing_field(&mut out, cursor_id)?;
    Ok(out)
}

fn decode_hex_n<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; N];
    for index in 0..N {
        let hi = lower_hex_value(bytes[index * 2])?;
        let lo = lower_hex_value(bytes[index * 2 + 1])?;
        out[index] = (hi << 4) | lo;
    }
    Some(out)
}

/// Create an opaque SSE cursor token `v1.<epoch hex>.<cursor_id hex>.<MAC hex>` with full
/// HMAC-SHA256 over length-prefixed domain/epoch/scope/cursor_id using `blind.key` (never
/// `admin.key`). The token contains no sequence/version numbers.
pub fn sse_cursor_token(
    key: &[u8],
    epoch: &[u8; 16],
    scope: &str,
    cursor_id: &[u8; 16],
) -> Result<String, BlindError> {
    validate_key(key)?;
    let material = sse_cursor_material(epoch, scope, cursor_id)?;
    let tag = hmac_tag_bytes(key, &material)?;
    Ok(format!(
        "v1.{}.{}.{}",
        encode_lower_hex(epoch),
        encode_lower_hex(cursor_id),
        encode_lower_hex(&tag)
    ))
}

/// Verify an opaque SSE cursor token in constant time for the exact scope. Rejects malformed
/// shape/hex/MAC before any database lookup.
pub fn verify_sse_cursor_token(
    key: &[u8],
    scope: &str,
    token: &str,
) -> Result<SseCursorToken, BlindError> {
    validate_key(key)?;
    let mut parts = token.split('.');
    let version = parts.next().ok_or(BlindError::InvalidOpaqueId)?;
    let epoch_hex = parts.next().ok_or(BlindError::InvalidOpaqueId)?;
    let cursor_hex = parts.next().ok_or(BlindError::InvalidOpaqueId)?;
    let mac_hex = parts.next().ok_or(BlindError::InvalidOpaqueId)?;
    if version != "v1" || parts.next().is_some() {
        return Err(BlindError::InvalidOpaqueId);
    }
    let epoch = decode_hex_n::<16>(epoch_hex).ok_or(BlindError::InvalidOpaqueId)?;
    let cursor_id = decode_hex_n::<16>(cursor_hex).ok_or(BlindError::InvalidOpaqueId)?;
    let mac = decode_hex_n::<32>(mac_hex).ok_or(BlindError::InvalidOpaqueId)?;
    let material = sse_cursor_material(&epoch, scope, &cursor_id)?;
    let mut hmac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| BlindError::Crypto)?;
    hmac.update(&material);
    hmac.verify_slice(&mac)
        .map_err(|_| BlindError::InvalidOpaqueId)?;
    Ok(SseCursorToken { epoch, cursor_id })
}

/// Strict shape check for write APIs: `v1.` plus 64 lowercase hex characters.
pub fn validate_cas_token_shape(token: &str) -> Result<(), BlindError> {
    let Some(hex) = token.strip_prefix("v1.") else {
        return Err(BlindError::InvalidOpaqueId);
    };
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(BlindError::InvalidOpaqueId);
    }
    Ok(())
}

fn decode_lower_hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = lower_hex_value(pair[0])?;
        let lo = lower_hex_value(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        encode_lower_hex(bytes)
    }

    #[test]
    fn hmac_sha256_full_matches_rfc4231_vectors() {
        // RFC 4231 cases 1, 2, 3, 4, 6 and 7 (full 32-byte HMAC-SHA256 tags).
        let case1_key = [0x0b; 20];
        let case1_msg = b"Hi There";
        assert_eq!(
            hex(&hmac_sha256_full(&case1_key, case1_msg).unwrap()),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        let case2_key = b"Jefe";
        let case2_msg = b"what do ya want for nothing?";
        assert_eq!(
            hex(&hmac_sha256_full(case2_key, case2_msg).unwrap()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let case3_key = [0xaa; 20];
        let case3_msg = [0xdd; 50];
        assert_eq!(
            hex(&hmac_sha256_full(&case3_key, &case3_msg).unwrap()),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );

        let case4_key = [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
            25,
        ];
        let case4_msg = [0xcd; 50];
        assert_eq!(
            hex(&hmac_sha256_full(&case4_key, &case4_msg).unwrap()),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );

        let case6_key = [0xaa; 131];
        let case6_msg = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hex(&hmac_sha256_full(&case6_key, case6_msg).unwrap()),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        let case7_key = [0xaa; 131];
        let case7_msg = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        assert_eq!(
            hex(&hmac_sha256_full(&case7_key, case7_msg).unwrap()),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    const RUBRIC: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn golden_candidate_ids_follow_the_archived_framing() {
        let key: Vec<u8> = (0u8..32).collect();
        let base = OpaqueIdInput {
            card_key: "C-1",
            generation: "1",
            round: "1",
            rubric_digest: RUBRIC,
            slot: "A",
        };
        assert_eq!(
            opaque_candidate_id(&key, &base).unwrap(),
            "c-ce20f87e7aa5678a"
        );
        let mut input = base;
        input.slot = "B";
        assert_eq!(
            opaque_candidate_id(&key, &input).unwrap(),
            "c-6149625025cb7cff"
        );
        input.slot = "C";
        assert_eq!(
            opaque_candidate_id(&key, &input).unwrap(),
            "c-b4842f11d3cb7135"
        );
        let mut input = base;
        input.generation = "2";
        assert_eq!(
            opaque_candidate_id(&key, &input).unwrap(),
            "c-b1a40c0fe392d7db"
        );
        let mut input = base;
        input.round = "2";
        assert_eq!(
            opaque_candidate_id(&key, &input).unwrap(),
            "c-471c554d4e02bff4"
        );
        let digest_a = "a".repeat(64);
        let mut input = base;
        input.rubric_digest = &digest_a;
        assert_eq!(
            opaque_candidate_id(&key, &input).unwrap(),
            "c-0eb34a8e7eb7ca73"
        );
        let digest_zero = "0".repeat(64);
        let mut input = base;
        input.card_key = "repo/card_abc";
        input.generation = "0";
        input.round = "0";
        input.rubric_digest = &digest_zero;
        input.slot = "B";
        assert_eq!(
            opaque_candidate_id(&key, &input).unwrap(),
            "c-272fc17912d079e6"
        );
        // Different key yields different id; round/retry/rubric change the id.
        let other_key: Vec<u8> = (1u8..33).collect();
        assert_ne!(
            opaque_candidate_id(&other_key, &base).unwrap(),
            opaque_candidate_id(&key, &base).unwrap()
        );
        assert_eq!(
            opaque_review_id(
                &key,
                &OpaqueReviewInput {
                    card_key: "C-1",
                    generation: "1",
                    round: "1",
                    rubric_digest: RUBRIC,
                    review_key: "exec-review-1",
                }
            )
            .unwrap(),
            "r-afa07a68229c826b"
        );
        assert_eq!(blind_key_fingerprint(&key).unwrap(), "e8ac62866acd879c");
        assert_eq!(blind_key_id(&key).unwrap(), "v1:e8ac62866acd879c");
        // A public sha256 over the material cannot recover the slot.
        let public_digest =
            Sha256::digest(format!("patrol-candidate:v1:C-1:1:1:{RUBRIC}:B").as_bytes());
        assert_ne!(
            format!("c-{}", encode_lower_hex(&public_digest[..8])),
            opaque_candidate_id(&key, &{
                let mut b = base;
                b.slot = "B";
                b
            })
            .unwrap()
        );
        // Public key id and fingerprint never contain raw key hex.
        let raw_hex = encode_lower_hex(&key);
        let kid = blind_key_id(&key).unwrap();
        assert!(!kid.contains(&raw_hex));
        assert_eq!(kid.len(), 3 + 16);
    }

    #[test]
    fn strict_input_validation_rejects_malformed_fields() {
        let key: Vec<u8> = (0u8..32).collect();
        let base = OpaqueIdInput {
            card_key: "C-1",
            generation: "1",
            round: "1",
            rubric_digest: RUBRIC,
            slot: "A",
        };
        assert_eq!(
            opaque_candidate_id(&[0u8; 31], &base),
            Err(BlindError::KeyLength)
        );
        assert_eq!(
            opaque_candidate_id(&[0u8; 33], &base),
            Err(BlindError::KeyLength)
        );
        for bad_card in ["", "C:1", "C 1", "C\n1", "C\t1", " C", "C\u{7f}", "C\u{85}"] {
            let mut input = base;
            input.card_key = bad_card;
            assert_eq!(
                opaque_candidate_id(&key, &input),
                Err(BlindError::InvalidCardKey),
                "{bad_card:?}"
            );
        }
        let too_long = "x".repeat(MAX_CARD_KEY_BYTES + 1);
        let mut input = base;
        input.card_key = &too_long;
        assert_eq!(
            opaque_candidate_id(&key, &input),
            Err(BlindError::InvalidCardKey)
        );
        for bad_gen in [
            "",
            "01",
            "00",
            "-1",
            "+1",
            "1.0",
            " 1",
            "18446744073709551616",
            "abc",
        ] {
            let mut input = base;
            input.generation = bad_gen;
            assert_eq!(
                opaque_candidate_id(&key, &input),
                Err(BlindError::InvalidGeneration),
                "{bad_gen:?}"
            );
        }
        for bad_round in [
            "",
            "01",
            "00",
            "-1",
            "+1",
            "1.0",
            " 1",
            "18446744073709551616",
            "abc",
        ] {
            let mut input = base;
            input.round = bad_round;
            assert_eq!(
                opaque_candidate_id(&key, &input),
                Err(BlindError::InvalidRound),
                "{bad_round:?}"
            );
        }
        let mut input = base;
        input.generation = "0";
        input.round = "0";
        assert!(opaque_candidate_id(&key, &input).is_ok());
        let mut input = base;
        input.generation = "18446744073709551615";
        assert!(opaque_candidate_id(&key, &input).is_ok());
        for bad_digest in [
            "".to_string(),
            "r".repeat(63),
            "r".repeat(65),
            "R".repeat(64),
            "A".repeat(64),
            format!("{}g", "a".repeat(63)),
        ] {
            let mut input = base;
            input.rubric_digest = &bad_digest;
            assert_eq!(
                opaque_candidate_id(&key, &input),
                Err(BlindError::InvalidRubricDigest),
                "{bad_digest:?}"
            );
        }
        for bad_slot in ["", "D", "a", "AB", "reviewer"] {
            let mut input = base;
            input.slot = bad_slot;
            assert_eq!(
                opaque_candidate_id(&key, &input),
                Err(BlindError::InvalidSlot),
                "{bad_slot:?}"
            );
        }
        let review = OpaqueReviewInput {
            card_key: "C-1",
            generation: "1",
            round: "1",
            rubric_digest: RUBRIC,
            review_key: "exec:review",
        };
        assert_eq!(
            opaque_review_id(&key, &review),
            Err(BlindError::InvalidReviewKey)
        );
    }

    #[test]
    fn batch_derivation_detects_collisions_without_overwriting() {
        let key: Vec<u8> = (0u8..32).collect();
        let batch = OpaqueBatchInput {
            card_key: "C-1",
            generation: "1",
            round: "1",
            rubric_digest: RUBRIC,
        };
        let ids = opaque_ids_for_slots(&key, &batch, &Slot::ALL).unwrap();
        assert_eq!(ids.len(), 3);
        assert_ne!(ids[&Slot::A], ids[&Slot::B]);
        assert_eq!(ids[&Slot::A], "c-ce20f87e7aa5678a");
        assert_eq!(ids[&Slot::C], "c-b4842f11d3cb7135");
        // Duplicate slot list is rejected, never silently overwritten.
        assert_eq!(
            opaque_ids_for_slots(&key, &batch, &[Slot::A, Slot::A]),
            Err(BlindError::InvalidSlot)
        );
        // Forced collision: two slots map to the same id => explicit Collision error.
        let collision = opaque_ids_with(&[Slot::A, Slot::B], |slot| match slot {
            Slot::A => Ok("c-0000000000000000".to_string()),
            Slot::B => Ok("c-0000000000000000".to_string()),
            Slot::C => Ok("c-ffffffffffffffff".to_string()),
        });
        assert_eq!(collision, Err(BlindError::Collision));
        // Distinct ids succeed through the same seam.
        let distinct = opaque_ids_with(&[Slot::A, Slot::B], |slot| match slot {
            Slot::A => Ok("c-0000000000000000".to_string()),
            Slot::B => Ok("c-1111111111111111".to_string()),
            Slot::C => Ok("c-ffffffffffffffff".to_string()),
        });
        assert_eq!(distinct.unwrap().len(), 2);
    }

    #[test]
    fn truncated_mac_verification_is_constant_time_helper_and_strict() {
        let key: Vec<u8> = (0u8..32).collect();
        let input = OpaqueIdInput {
            card_key: "C-1",
            generation: "1",
            round: "1",
            rubric_digest: RUBRIC,
            slot: "A",
        };
        let id = opaque_candidate_id(&key, &input).unwrap();
        assert!(verify_opaque_candidate_id(&key, &input, &id).unwrap());
        // Near miss differing only in the last hex digit is still rejected.
        let mut last = id.clone().into_bytes();
        let last_index = last.len() - 1;
        last[last_index] = if last[last_index] == b'0' { b'1' } else { b'0' };
        let near_miss = String::from_utf8(last).unwrap();
        assert!(!verify_opaque_candidate_id(&key, &input, &near_miss).unwrap());
        assert!(!verify_opaque_candidate_id(&key, &input, "c-0000000000000000").unwrap());
        assert_eq!(
            verify_opaque_candidate_id(&key, &input, "c-CE20F87E7AA5678A"),
            Err(BlindError::InvalidOpaqueId)
        );
        assert_eq!(
            verify_opaque_candidate_id(&key, &input, "c-ce20f87e7aa5678"),
            Err(BlindError::InvalidOpaqueId)
        );
        assert_eq!(
            verify_opaque_candidate_id(&key, &input, "x-ce20f87e7aa5678a"),
            Err(BlindError::InvalidOpaqueId)
        );
        // Static guard: only verify_truncated_left is used for the 8-byte tag.
        let source = include_str!("blind.rs");
        let code: String = source
            .split("mod tests")
            .next()
            .unwrap_or("")
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(code.contains("verify_truncated_left"));
        let truncated_fn = code
            .split("pub fn verify_opaque_candidate_id")
            .nth(1)
            .unwrap_or("")
            .split("pub fn blind_key_fingerprint")
            .next()
            .unwrap_or("");
        assert!(!truncated_fn.contains("verify_slice"));
    }

    #[test]
    fn key_fingerprint_is_public_versioned_and_changes_with_key() {
        let key_a: Vec<u8> = (0u8..32).collect();
        let key_b: Vec<u8> = (1u8..33).collect();
        let fp_a = blind_key_fingerprint(&key_a).unwrap();
        assert_eq!(fp_a.len(), 16);
        assert!(fp_a.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(fp_a, blind_key_fingerprint(&key_b).unwrap());
        assert_eq!(blind_key_fingerprint(&key_a).unwrap(), fp_a);
        assert_eq!(blind_key_id(&key_a).unwrap(), format!("v1:{fp_a}"));
        assert_eq!(
            blind_key_fingerprint(&[0u8; 31]),
            Err(BlindError::KeyLength)
        );
        let raw_hex = encode_lower_hex(&key_a);
        assert!(!blind_key_id(&key_a).unwrap().contains(&raw_hex));
    }
    #[test]
    fn card_version_token_is_full_hmac_length_prefixed_and_verified() {
        let key: Vec<u8> = (0u8..32).collect();
        let first = card_version_token(&key, "card-1", 7, 2, 1, "blind").unwrap();
        assert!(first.starts_with("v1."));
        assert_eq!(first.len(), 3 + 64);
        assert!(first[3..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(verify_card_version_token(&key, "card-1", 7, 2, 1, "blind", &first).unwrap());
        // Version, generation, round, phase and card are bound into the token.
        for (card, version, gen, round, phase) in [
            ("card-2", 7, 2, 1, "blind"),
            ("card-1", 8, 2, 1, "blind"),
            ("card-1", 7, 3, 1, "blind"),
            ("card-1", 7, 2, 2, "blind"),
            ("card-1", 7, 2, 1, "revealed"),
        ] {
            assert!(
                !verify_card_version_token(&key, card, version, gen, round, phase, &first).unwrap()
            );
            assert_ne!(
                card_version_token(&key, card, version, gen, round, phase).unwrap(),
                first
            );
        }
        // Deterministic per snapshot and different key changes token.
        assert_eq!(
            card_version_token(&key, "card-1", 7, 2, 1, "blind").unwrap(),
            first
        );
        let other: Vec<u8> = (1u8..33).collect();
        assert_ne!(
            card_version_token(&other, "card-1", 7, 2, 1, "blind").unwrap(),
            first
        );
        // Strict shape negatives.
        for bad in [
            "",
            "v1.",
            "v2.0000000000000000000000000000000000000000000000000000000000000000",
            &format!("v1.{}", "A".repeat(64)),
            &format!("v1.{}", "a".repeat(63)),
        ] {
            assert_eq!(
                verify_card_version_token(&key, "card-1", 7, 2, 1, "blind", bad),
                Err(BlindError::InvalidOpaqueId)
            );
        }
        assert_eq!(
            card_version_token(
                &key, "bad
card", 1, 0, 0, "legacy"
            ),
            Err(BlindError::InvalidCardKey)
        );
        // Length-prefixed framing: fields cannot be shifted between card id and version.
        let shifted = card_version_token(&key, "card-17", 0, 0, 0, "legacy").unwrap();
        let other_split = card_version_token(&key, "card-1", 70, 0, 0, "legacy").unwrap();
        assert_ne!(shifted, other_split);
    }

    #[test]
    fn sse_cursor_token_is_opaque_hmac_scoped_and_strict() {
        let key: Vec<u8> = (0u8..32).collect();
        let other: Vec<u8> = (1u8..33).collect();
        let epoch = [0x11u8; 16];
        let cursor = [0x22u8; 16];
        let token = sse_cursor_token(&key, &epoch, "global", &cursor).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0], "v1");
        assert_eq!(parts[1], "11".repeat(16));
        assert_eq!(parts[2], "22".repeat(16));
        assert_eq!(parts[3].len(), 64);
        assert!(parts.iter().skip(1).all(|part| part
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))));
        assert!(!token.contains("seq"));
        assert!(!token.contains("version"));
        let verified = verify_sse_cursor_token(&key, "global", &token).unwrap();
        assert_eq!(verified.epoch, epoch);
        assert_eq!(verified.cursor_id, cursor);
        // Scope binding: repo/global material is part of the length-prefixed MAC input.
        for scope in ["repo:a", "repo:global", "repo:repo:a", "GLOBAL"] {
            assert_eq!(
                verify_sse_cursor_token(&key, scope, &token),
                Err(BlindError::InvalidOpaqueId)
            );
        }
        assert_eq!(
            verify_sse_cursor_token(&key, "", &token),
            Err(BlindError::InvalidCardKey)
        );
        let repo_token = sse_cursor_token(&key, &epoch, "repo:a", &cursor).unwrap();
        assert_ne!(repo_token, token);
        assert!(verify_sse_cursor_token(&key, "repo:a", &repo_token).is_ok());
        assert_eq!(
            verify_sse_cursor_token(&key, "repo:ab", &repo_token),
            Err(BlindError::InvalidOpaqueId)
        );
        // Different blind key (admin key cannot sign/verify cursor tokens).
        assert_eq!(
            verify_sse_cursor_token(&other, "global", &token),
            Err(BlindError::InvalidOpaqueId)
        );
        assert_ne!(
            sse_cursor_token(&other, &epoch, "global", &cursor).unwrap(),
            token
        );
        // Zero epoch and invalid/control scopes are rejected.
        assert_eq!(
            sse_cursor_token(&key, &[0u8; 16], "global", &cursor),
            Err(BlindError::InvalidCardKey)
        );
        for scope in ["", "bad\nscope", "bad\u{0}scope"] {
            assert_eq!(
                sse_cursor_token(&key, &epoch, scope, &cursor),
                Err(BlindError::InvalidCardKey)
            );
        }
        // Strict wire shape negatives (uppercase, wrong lengths, extra fields, version).
        for bad in [
            format!("v2.{}", &token[3..]),
            token.replace("11", "AA"),
            format!("{token}.x"),
            format!(
                "v1.{}.{}.{}",
                "11".repeat(16),
                "22".repeat(16),
                "00".repeat(32)
            ),
            format!("v1.{}.{}.{}", "12".repeat(16), "22".repeat(16), &parts[3]),
            format!("v1.{}.{}.{}", "11".repeat(16), "23".repeat(16), &parts[3]),
        ] {
            assert_eq!(
                verify_sse_cursor_token(&key, "global", &bad),
                Err(BlindError::InvalidOpaqueId),
                "{bad}"
            );
        }
    }
}
