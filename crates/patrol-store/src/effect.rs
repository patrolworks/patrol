//! Strict R2.1.3 outbox effect v2 protocol: closed binary codecs, durable origin/window
//! artifacts, type-armed strict writer methods and bounded filesystem proof.
#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::error::map_sqlite;
use crate::model::{
    ArtifactMeta, AuditRecord, CardState, ExecState, Execution, NewArtifact, NewOutbox,
    OutboxEntry, OutboxStatus, Stage,
};
use crate::write::{fetch_outbox_by_id, fetch_outbox_by_key, insert_audit, sql_error, WriteTxn};
use crate::StoreError;

pub const EFFECT_STRICT_V2: &str = "spec-effect-v2";
pub const KIND_ORIGIN_V2: &str = "effect-origin-v2";
pub const KIND_WINDOW_V2: &str = "effect-window-v2";
pub const KIND_PROOF_V2: &str = "effect-proof-v2";
pub const EFFECTS_DIRNAME: &str = "fake-effects";
pub const MAX_EFFECT_BYTES: usize = 64 * 1024;
const ORIGIN_MAGIC: &[u8] = b"patrol-effect-origin-v2";
const WINDOW_MAGIC: &[u8] = b"patrol-effect-window-v2";
const LEDGER_MAGIC: &[u8] = b"patrol-spec-effect-v2";
const LEDGER_VERSION: u32 = 2;
const MAX_FIELD_BYTES: usize = 8192;
const MAX_RESULT_BYTES: usize = 8192;

static AUDIT_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64"
    ))
))]
compile_error!("unsupported Linux architecture for strict effect O_NOFOLLOW");

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginV2 {
    pub effect_type: String,
    pub dispatch_key: String,
    pub outbox_id: String,
    pub execution_id: String,
    pub card_id: String,
    pub snapshot_digest: String,
    pub bind_digest: String,
    pub payload_sha256: String,
    pub expected_result_sha256: String,
    pub expected_result: Vec<u8>,
    pub kid: String,
    pub key_version: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowV2 {
    pub origin_digest: String,
    pub dispatch_key: String,
    pub outbox_id: String,
    pub execution_id: String,
    pub card_id: String,
    pub claim_id: String,
    pub fence: u64,
    pub payload_sha256: String,
    pub expected_result_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerV2 {
    pub dispatch_key: String,
    pub execution_id: String,
    pub card_id: String,
    pub outbox_id: String,
    pub origin_digest: String,
    pub window_digest: String,
    pub claim_id: String,
    pub fence: u64,
    pub payload_sha256: String,
    pub result: Vec<u8>,
    pub result_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrictConfirm {
    pub dispatch_key: String,
    pub execution_id: String,
    pub card_id: String,
    pub result: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrictResolution {
    Done,
    Retry,
}

/// Ledger observation before any effect window artifact exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeverOpenedLedgerObservation {
    Absent,
    Present,
    IoError,
}

/// Ledger observation after a valid window artifact (binding checked by the store adapter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenWindowLedgerObservation {
    Absent,
    Valid,
    Forged,
    IoError,
}

/// Read-only evidence facts supplied to the pure engine classifier. Policy decisions live in
/// `patrol-engine`; the store only observes durable artifacts/ledger bytes without mutating them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrictRecoveryObservation {
    NotStrict,
    OriginInvalid,
    WindowInvalid,
    NeverOpened(NeverOpenedLedgerObservation),
    WindowOpen(OpenWindowLedgerObservation),
}

fn fail(message: &str) -> StoreError {
    StoreError::Validation(message.to_string())
}

fn conflict(message: &str) -> StoreError {
    StoreError::Conflict(message.to_string())
}

fn checked_len(len: usize) -> Result<(), StoreError> {
    if len > MAX_FIELD_BYTES {
        return Err(fail("strict effect field too large"));
    }
    Ok(())
}

fn push_field(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), StoreError> {
    checked_len(bytes.len())?;
    let len = u32::try_from(bytes.len()).map_err(|_| fail("strict effect length"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn take_field<'a>(input: &'a [u8], offset: &mut usize) -> Result<&'a [u8], StoreError> {
    if input.len().saturating_sub(*offset) < 4 {
        return Err(fail("strict effect truncated"));
    }
    let len = u32::from_be_bytes(input[*offset..*offset + 4].try_into().unwrap()) as usize;
    *offset += 4;
    if len > MAX_FIELD_BYTES || input.len().saturating_sub(*offset) < len {
        return Err(fail("strict effect truncated"));
    }
    let slice = &input[*offset..*offset + len];
    *offset += len;
    Ok(slice)
}

fn take_string(input: &[u8], offset: &mut usize) -> Result<String, StoreError> {
    let bytes = take_field(input, offset)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| fail("strict effect non-utf8"))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn validate_hex64(value: &str, field: &str) -> Result<(), StoreError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(fail(&format!("{field} must be sha256 hex")));
    }
    Ok(())
}

pub fn origin_artifact_id(dispatch_key: &str) -> String {
    format!(
        "art_{}",
        &sha256_hex(format!("patrol-effect-id-v2\0origin\0{dispatch_key}").as_bytes())[..48]
    )
}

pub fn window_artifact_id(dispatch_key: &str) -> String {
    format!(
        "art_{}",
        &sha256_hex(format!("patrol-effect-id-v2\0window\0{dispatch_key}").as_bytes())[..48]
    )
}

pub fn encode_origin(fields: &OriginV2) -> Result<Vec<u8>, StoreError> {
    if fields.effect_type != EFFECT_STRICT_V2
        || fields.dispatch_key.is_empty()
        || fields.dispatch_key.len() > 512
        || fields.outbox_id.is_empty()
        || fields.execution_id.is_empty()
        || fields.execution_id.len() > 256
        || fields.card_id.is_empty()
        || fields.kid.is_empty()
        || fields.key_version != "v1"
    {
        return Err(fail("origin fields invalid"));
    }
    validate_hex64(&fields.payload_sha256, "origin payload digest")?;
    validate_hex64(&fields.snapshot_digest, "origin snapshot digest")?;
    validate_hex64(&fields.bind_digest, "origin bind digest")?;
    validate_hex64(&fields.expected_result_sha256, "origin result digest")?;
    if fields.expected_result.is_empty()
        || fields.expected_result.len() > MAX_RESULT_BYTES
        || fields.expected_result_sha256 != sha256_hex(&fields.expected_result)
    {
        return Err(fail("origin expected result invalid"));
    }
    let mut out = Vec::new();
    out.extend_from_slice(ORIGIN_MAGIC);
    out.extend_from_slice(&1u32.to_be_bytes());
    for value in [
        &fields.effect_type,
        &fields.dispatch_key,
        &fields.outbox_id,
        &fields.execution_id,
        &fields.card_id,
        &fields.snapshot_digest,
        &fields.bind_digest,
        &fields.payload_sha256,
        &fields.expected_result_sha256,
        &fields.kid,
        &fields.key_version,
    ] {
        push_field(&mut out, value.as_bytes())?;
    }
    push_field(&mut out, &fields.expected_result)?;
    let checksum = Sha256::digest(&out);
    out.extend_from_slice(&checksum);
    if out.len() > MAX_EFFECT_BYTES {
        return Err(fail("origin artifact too large"));
    }
    Ok(out)
}

pub fn decode_origin(bytes: &[u8]) -> Result<OriginV2, StoreError> {
    if bytes.len() < ORIGIN_MAGIC.len() + 4 + 32 || bytes.len() > MAX_EFFECT_BYTES {
        return Err(fail("origin artifact invalid"));
    }
    let (body, tag) = bytes.split_at(bytes.len() - 32);
    if Sha256::digest(body).as_slice() != tag {
        return Err(fail("origin artifact checksum invalid"));
    }
    if !body.starts_with(ORIGIN_MAGIC) {
        return Err(fail("origin artifact magic invalid"));
    }
    let mut offset = ORIGIN_MAGIC.len();
    let version = u32::from_be_bytes(body[offset..offset + 4].try_into().unwrap());
    offset += 4;
    if version != 1 {
        return Err(fail("origin artifact version invalid"));
    }
    let effect_type = take_string(body, &mut offset)?;
    let dispatch_key = take_string(body, &mut offset)?;
    let outbox_id = take_string(body, &mut offset)?;
    let execution_id = take_string(body, &mut offset)?;
    let card_id = take_string(body, &mut offset)?;
    let snapshot_digest = take_string(body, &mut offset)?;
    let bind_digest = take_string(body, &mut offset)?;
    let payload_sha256 = take_string(body, &mut offset)?;
    let expected_result_sha256 = take_string(body, &mut offset)?;
    let kid = take_string(body, &mut offset)?;
    let key_version = take_string(body, &mut offset)?;
    let expected_result = take_field(body, &mut offset)?.to_vec();
    if offset != body.len() {
        return Err(fail("origin artifact trailing bytes"));
    }
    let origin = OriginV2 {
        effect_type,
        dispatch_key,
        outbox_id,
        execution_id,
        card_id,
        snapshot_digest,
        bind_digest,
        payload_sha256,
        expected_result_sha256,
        expected_result,
        kid,
        key_version,
    };
    // Re-encode via structural checks only (no recursive encode).
    if origin.effect_type != EFFECT_STRICT_V2
        || origin.dispatch_key.is_empty()
        || origin.dispatch_key.len() > 512
        || origin.outbox_id.is_empty()
        || origin.execution_id.is_empty()
        || origin.execution_id.len() > 256
        || origin.card_id.is_empty()
        || origin.kid.is_empty()
        || origin.key_version != "v1"
        || origin.expected_result.is_empty()
        || origin.expected_result.len() > MAX_RESULT_BYTES
        || origin.expected_result_sha256 != sha256_hex(&origin.expected_result)
    {
        return Err(fail("origin artifact fields invalid"));
    }
    validate_hex64(&origin.payload_sha256, "origin payload digest")?;
    validate_hex64(&origin.snapshot_digest, "origin snapshot digest")?;
    validate_hex64(&origin.bind_digest, "origin bind digest")?;
    validate_hex64(&origin.expected_result_sha256, "origin result digest")?;
    Ok(origin)
}

fn encode_window(fields: &WindowV2) -> Result<Vec<u8>, StoreError> {
    if fields.dispatch_key.is_empty()
        || fields.outbox_id.is_empty()
        || fields.execution_id.is_empty()
        || fields.card_id.is_empty()
        || fields.claim_id.is_empty()
        || fields.fence == 0
    {
        return Err(fail("window fields invalid"));
    }
    validate_hex64(&fields.origin_digest, "window origin digest")?;
    validate_hex64(&fields.payload_sha256, "window payload digest")?;
    validate_hex64(&fields.expected_result_sha256, "window result digest")?;
    let mut out = Vec::new();
    out.extend_from_slice(WINDOW_MAGIC);
    out.extend_from_slice(&1u32.to_be_bytes());
    for value in [
        &fields.origin_digest,
        &fields.dispatch_key,
        &fields.outbox_id,
        &fields.execution_id,
        &fields.card_id,
        &fields.claim_id,
        &fields.payload_sha256,
        &fields.expected_result_sha256,
    ] {
        push_field(&mut out, value.as_bytes())?;
    }
    out.extend_from_slice(&fields.fence.to_be_bytes());
    let checksum = Sha256::digest(&out);
    out.extend_from_slice(&checksum);
    if out.len() > MAX_EFFECT_BYTES {
        return Err(fail("window artifact too large"));
    }
    Ok(out)
}

pub fn decode_window(bytes: &[u8]) -> Result<WindowV2, StoreError> {
    if bytes.len() < WINDOW_MAGIC.len() + 4 + 32 || bytes.len() > MAX_EFFECT_BYTES {
        return Err(fail("window artifact invalid"));
    }
    let (body, tag) = bytes.split_at(bytes.len() - 32);
    if Sha256::digest(body).as_slice() != tag || !body.starts_with(WINDOW_MAGIC) {
        return Err(fail("window artifact checksum invalid"));
    }
    let mut offset = WINDOW_MAGIC.len();
    let version = u32::from_be_bytes(body[offset..offset + 4].try_into().unwrap());
    offset += 4;
    if version != 1 {
        return Err(fail("window artifact version invalid"));
    }
    let origin_digest = take_string(body, &mut offset)?;
    let dispatch_key = take_string(body, &mut offset)?;
    let outbox_id = take_string(body, &mut offset)?;
    let execution_id = take_string(body, &mut offset)?;
    let card_id = take_string(body, &mut offset)?;
    let claim_id = take_string(body, &mut offset)?;
    let payload_sha256 = take_string(body, &mut offset)?;
    let expected_result_sha256 = take_string(body, &mut offset)?;
    if body.len().saturating_sub(offset) != 8 {
        return Err(fail("window artifact fence missing"));
    }
    let fence = u64::from_be_bytes(body[offset..offset + 8].try_into().unwrap());
    if dispatch_key.is_empty()
        || outbox_id.is_empty()
        || execution_id.is_empty()
        || card_id.is_empty()
        || claim_id.is_empty()
        || fence == 0
    {
        return Err(fail("window artifact fields invalid"));
    }
    validate_hex64(&origin_digest, "window origin digest")?;
    validate_hex64(&payload_sha256, "window payload digest")?;
    validate_hex64(&expected_result_sha256, "window result digest")?;
    Ok(WindowV2 {
        origin_digest,
        dispatch_key,
        outbox_id,
        execution_id,
        card_id,
        claim_id,
        fence,
        payload_sha256,
        expected_result_sha256,
    })
}

pub fn encode_ledger(fields: &LedgerV2) -> Result<Vec<u8>, StoreError> {
    if fields.dispatch_key.is_empty()
        || fields.execution_id.is_empty()
        || fields.card_id.is_empty()
        || fields.outbox_id.is_empty()
        || fields.claim_id.is_empty()
        || fields.fence == 0
        || fields.result.is_empty()
        || fields.result.len() > MAX_RESULT_BYTES
        || fields.result_sha256 != sha256_hex(&fields.result)
    {
        return Err(fail("ledger v2 fields invalid"));
    }
    for (value, field) in [
        (&fields.origin_digest, "ledger origin digest"),
        (&fields.window_digest, "ledger window digest"),
        (&fields.payload_sha256, "ledger payload digest"),
    ] {
        validate_hex64(value, field)?;
    }
    let mut out = Vec::new();
    out.extend_from_slice(LEDGER_MAGIC);
    out.extend_from_slice(&LEDGER_VERSION.to_be_bytes());
    for value in [
        &fields.dispatch_key,
        &fields.execution_id,
        &fields.card_id,
        &fields.outbox_id,
        &fields.origin_digest,
        &fields.window_digest,
        &fields.claim_id,
        &fields.payload_sha256,
        &fields.result_sha256,
    ] {
        push_field(&mut out, value.as_bytes())?;
    }
    out.extend_from_slice(&fields.fence.to_be_bytes());
    push_field(&mut out, &fields.result)?;
    let checksum = Sha256::digest(&out);
    out.extend_from_slice(&checksum);
    if out.len() > MAX_EFFECT_BYTES {
        return Err(fail("ledger v2 too large"));
    }
    Ok(out)
}

pub fn decode_ledger(bytes: &[u8]) -> Result<LedgerV2, StoreError> {
    if bytes.len() < LEDGER_MAGIC.len() + 4 + 32 || bytes.len() > MAX_EFFECT_BYTES {
        return Err(fail("ledger v2 invalid"));
    }
    let (body, tag) = bytes.split_at(bytes.len() - 32);
    if Sha256::digest(body).as_slice() != tag || !body.starts_with(LEDGER_MAGIC) {
        return Err(fail("ledger v2 checksum invalid"));
    }
    let mut offset = LEDGER_MAGIC.len();
    let version = u32::from_be_bytes(body[offset..offset + 4].try_into().unwrap());
    offset += 4;
    if version != LEDGER_VERSION {
        return Err(fail("ledger v2 version invalid"));
    }
    let dispatch_key = take_string(body, &mut offset)?;
    let execution_id = take_string(body, &mut offset)?;
    let card_id = take_string(body, &mut offset)?;
    let outbox_id = take_string(body, &mut offset)?;
    let origin_digest = take_string(body, &mut offset)?;
    let window_digest = take_string(body, &mut offset)?;
    let claim_id = take_string(body, &mut offset)?;
    let payload_sha256 = take_string(body, &mut offset)?;
    let result_sha256 = take_string(body, &mut offset)?;
    if body.len().saturating_sub(offset) < 8 {
        return Err(fail("ledger v2 fence missing"));
    }
    let fence = u64::from_be_bytes(body[offset..offset + 8].try_into().unwrap());
    offset += 8;
    let result = take_field(body, &mut offset)?.to_vec();
    if offset != body.len()
        || dispatch_key.is_empty()
        || execution_id.is_empty()
        || card_id.is_empty()
        || outbox_id.is_empty()
        || claim_id.is_empty()
        || fence == 0
        || result.is_empty()
        || result.len() > MAX_RESULT_BYTES
        || result_sha256 != sha256_hex(&result)
    {
        return Err(fail("ledger v2 result invalid"));
    }
    validate_hex64(&origin_digest, "ledger origin digest")?;
    validate_hex64(&window_digest, "ledger window digest")?;
    validate_hex64(&payload_sha256, "ledger payload digest")?;
    validate_hex64(&result_sha256, "ledger result digest")?;
    Ok(LedgerV2 {
        dispatch_key,
        execution_id,
        card_id,
        outbox_id,
        origin_digest,
        window_digest,
        claim_id,
        fence,
        payload_sha256,
        result,
        result_sha256,
    })
}

fn new_audit(audit: &AuditRecord, action: &str, target_id: &str, result: &str) -> AuditRecord {
    let mut out = audit.clone();
    let counter = AUDIT_COUNTER.fetch_add(1, Ordering::Relaxed);
    if out.id.is_empty() {
        out.id = format!(
            "aud_{}",
            &sha256_hex(
                format!("effect-v2-audit\0{action}\0{target_id}\0{result}\0{counter}").as_bytes()
            )[..32]
        );
    }
    out.action = action.to_string();
    out.target_type = "outbox".to_string();
    out.target_id = Some(target_id.to_string());
    out.result = result.to_string();
    out.reason = None;
    out
}

fn validate_reason(reason: &str) -> Result<(), StoreError> {
    if reason.trim().is_empty()
        || reason.len() > 512
        || reason.len() > crate::MAX_AUDIT_REASON_BYTES as usize
        || reason.chars().any(|ch| ch.is_control())
    {
        return Err(fail("reason invalid"));
    }
    Ok(())
}

fn validate_closed_reason(reason: &str) -> Result<(), StoreError> {
    if reason.is_empty()
        || reason.len() > 64
        || !reason
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
    {
        return Err(fail("reason code invalid"));
    }
    Ok(())
}

fn validate_dir(path: &Path, uid: u32, label: &str) -> Result<bool, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_dir()
                || meta.permissions().mode() & 0o777 != 0o700
                || meta.uid() != uid
            {
                return Err(conflict("ledger_indeterminate"));
            }
            let _ = label;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(conflict("ledger_indeterminate")),
    }
}

fn read_ledger_file(
    state_dir: &Path,
    uid: u32,
    dispatch_key: &str,
) -> Result<Option<Vec<u8>>, StoreError> {
    if dispatch_key.is_empty() || dispatch_key.len() > 512 {
        return Err(conflict("ledger_indeterminate"));
    }
    if !validate_dir(state_dir, uid, "state")? {
        return Err(conflict("ledger_indeterminate"));
    }
    let dir = state_dir.join(EFFECTS_DIRNAME);
    if !validate_dir(&dir, uid, "effects")? {
        return Ok(None);
    }
    let path = dir.join(sha256_hex(dispatch_key.as_bytes()));
    let before = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(conflict("ledger_indeterminate")),
    };
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.permissions().mode() & 0o777 != 0o600
        || before.uid() != uid
        || before.nlink() != 1
        || before.len() == 0
        || before.len() > MAX_EFFECT_BYTES as u64
    {
        return Err(conflict("ledger_indeterminate"));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(&path)
        .map_err(|_| conflict("ledger_indeterminate"))?;
    let after = file
        .metadata()
        .map_err(|_| conflict("ledger_indeterminate"))?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || !after.is_file()
        || after.permissions().mode() & 0o777 != 0o600
        || after.uid() != uid
        || after.nlink() != 1
        || after.len() != before.len()
        || after.len() > MAX_EFFECT_BYTES as u64
    {
        return Err(conflict("ledger_indeterminate"));
    }
    let mut bytes = Vec::new();
    Read::take(&mut file, (MAX_EFFECT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| conflict("ledger_indeterminate"))?;
    let final_meta = file
        .metadata()
        .map_err(|_| conflict("ledger_indeterminate"))?;
    if bytes.is_empty()
        || bytes.len() > MAX_EFFECT_BYTES
        || final_meta.dev() != before.dev()
        || final_meta.ino() != before.ino()
        || final_meta.nlink() != 1
        || final_meta.len() != bytes.len() as u64
    {
        return Err(conflict("ledger_indeterminate"));
    }
    Ok(Some(bytes))
}

/// Public bundle helper: classify a final v2 ledger file without opening a transaction.
pub fn read_bundle_evidence(
    state_dir: &Path,
    uid: u32,
    dispatch_key: &str,
) -> Result<Option<Vec<u8>>, StoreError> {
    let bytes = read_ledger_file(state_dir, uid, dispatch_key)?;
    if let Some(value) = &bytes {
        decode_ledger(value).map_err(|_| conflict("ledger_indeterminate"))?;
    }
    Ok(bytes)
}

fn artifact_content(
    txn: &WriteTxn<'_>,
    id: &str,
) -> Result<Option<(ArtifactMeta, Vec<u8>)>, StoreError> {
    let Some(artifact) = txn.artifact_by_id(id)? else {
        return Ok(None);
    };
    if artifact.meta.kind != KIND_ORIGIN_V2
        && artifact.meta.kind != KIND_WINDOW_V2
        && artifact.meta.kind != KIND_PROOF_V2
    {
        return Err(conflict("effect_artifact_invalid"));
    }
    if artifact.meta.digest != sha256_hex(&artifact.content)
        || artifact.meta.sha256 != artifact.meta.digest
        || artifact.meta.size != artifact.content.len() as i64
    {
        return Err(conflict("effect_artifact_corrupt"));
    }
    Ok(Some((artifact.meta, artifact.content)))
}

fn origin_for_execution(
    txn: &WriteTxn<'_>,
    outbox: &OutboxEntry,
    execution: &Execution,
) -> Result<(ArtifactMeta, OriginV2), StoreError> {
    let metas = txn.artifacts_for_execution(&execution.id)?;
    let origins: Vec<ArtifactMeta> = metas
        .into_iter()
        .filter(|meta| meta.kind == KIND_ORIGIN_V2)
        .collect();
    if origins.len() != 1 {
        return Err(conflict("origin_invalid"));
    }
    let meta = origins[0].clone();
    let (meta, content) =
        artifact_content(txn, &meta.id)?.ok_or_else(|| conflict("origin_invalid"))?;
    let origin = decode_origin(&content).map_err(|_| conflict("origin_invalid"))?;
    if origin.effect_type != EFFECT_STRICT_V2
        || outbox.effect_type != EFFECT_STRICT_V2
        || origin.dispatch_key != outbox.dispatch_key
        || origin.outbox_id != outbox.id
        || origin.execution_id != execution.id
        || origin.card_id != execution.card_id
        || meta.execution_id.as_deref() != Some(execution.id.as_str())
        || meta.card_id != execution.card_id
        || meta.id != origin_artifact_id(&outbox.dispatch_key)
        || origin.payload_sha256 != sha256_hex(outbox.payload.as_bytes())
        || origin.snapshot_digest.is_empty()
        || origin.bind_digest.is_empty()
        || origin.kid.is_empty()
        || origin.key_version != "v1"
    {
        return Err(conflict("origin_invalid"));
    }
    Ok((meta, origin))
}

fn window_for_execution(
    txn: &WriteTxn<'_>,
    execution: &Execution,
) -> Result<Option<(ArtifactMeta, WindowV2)>, StoreError> {
    let metas = txn.artifacts_for_execution(&execution.id)?;
    let windows: Vec<ArtifactMeta> = metas
        .into_iter()
        .filter(|meta| meta.kind == KIND_WINDOW_V2)
        .collect();
    if windows.is_empty() {
        return Ok(None);
    }
    if windows.len() > 1 {
        return Err(conflict("window_duplicate"));
    }
    let meta = windows[0].clone();
    let (meta, content) =
        artifact_content(txn, &meta.id)?.ok_or_else(|| conflict("window_invalid"))?;
    let window = decode_window(&content).map_err(|_| conflict("window_invalid"))?;
    if meta.id != window_artifact_id(&window.dispatch_key)
        || meta.execution_id.as_deref() != Some(execution.id.as_str())
        || meta.card_id != execution.card_id
    {
        return Err(conflict("window_invalid"));
    }
    Ok(Some((meta, window)))
}

fn validate_window_binding(
    outbox: &OutboxEntry,
    execution: &Execution,
    origin_meta: &ArtifactMeta,
    origin: &OriginV2,
    window_meta: &ArtifactMeta,
    window: &WindowV2,
) -> Result<(), StoreError> {
    if window.dispatch_key != outbox.dispatch_key
        || window.outbox_id != outbox.id
        || window.execution_id != execution.id
        || window.card_id != execution.card_id
        || window.origin_digest != origin_meta.digest
        || window_meta.digest != window_meta.sha256
        || window.payload_sha256 != origin.payload_sha256
        || window.expected_result_sha256 != origin.expected_result_sha256
    {
        return Err(conflict("window_invalid"));
    }
    Ok(())
}

fn expected_ledger(
    outbox: &OutboxEntry,
    execution: &Execution,
    origin_meta: &ArtifactMeta,
    origin: &OriginV2,
    window_meta: &ArtifactMeta,
    window: &WindowV2,
) -> Result<(Vec<u8>, LedgerV2), StoreError> {
    validate_window_binding(outbox, execution, origin_meta, origin, window_meta, window)?;
    if window.fence != outbox.attempts as u64
        || outbox.claim_id.as_deref() != Some(window.claim_id.as_str())
    {
        return Err(conflict("window_invalid"));
    }
    let ledger = LedgerV2 {
        dispatch_key: outbox.dispatch_key.clone(),
        execution_id: execution.id.clone(),
        card_id: execution.card_id.clone(),
        outbox_id: outbox.id.clone(),
        origin_digest: origin_meta.digest.clone(),
        window_digest: window_meta.digest.clone(),
        claim_id: window.claim_id.clone(),
        fence: window.fence,
        payload_sha256: origin.payload_sha256.clone(),
        result: origin.expected_result.clone(),
        result_sha256: origin.expected_result_sha256.clone(),
    };
    let bytes = encode_ledger(&ledger)?;
    Ok((bytes, ledger))
}

pub(crate) fn extract_json_u64(content: &[u8], field: &str) -> Option<i64> {
    // Artifacts in this store are internally generated closed JSON; parse the quoted field key
    // with optional whitespace around `:` and require a complete non-negative integer token
    // followed by a JSON delimiter (comma/closing brace/whitespace).
    let text = std::str::from_utf8(content).ok()?;
    let needle = format!("\"{field}\"");
    let mut from = 0usize;
    while let Some(relative) = text[from..].find(&needle) {
        let start = from + relative;
        let after = &text[start + needle.len()..];
        let trimmed = after.trim_start();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            let value = after_colon.trim_start();
            let end = value
                .find(|ch: char| !ch.is_ascii_digit())
                .unwrap_or(value.len());
            if end > 0 {
                let digits = &value[..end];
                let tail = &value[end..];
                let valid_tail = tail.starts_with([',', '}', ' ', '\n', '\r', '\t']);
                if valid_tail && digits.len() <= 19 {
                    if let Ok(parsed) = digits.parse::<i64>() {
                        return Some(parsed);
                    }
                }
            }
        }
        from = start + needle.len();
    }
    None
}

fn current_round_has_decision(
    txn: &WriteTxn<'_>,
    card_id: &str,
    execution_id: &str,
) -> Result<bool, StoreError> {
    let metas = txn.artifacts_for_execution(execution_id)?;
    let Some(bind_meta) = metas
        .iter()
        .find(|meta| meta.kind == "spec-execution-bind-v1")
    else {
        return Err(conflict("evidence_insufficient"));
    };
    let bind = txn
        .artifact_by_id(&bind_meta.id)?
        .ok_or_else(|| conflict("evidence_insufficient"))?;
    if bind.meta.digest != sha256_hex(&bind.content)
        || bind.meta.sha256 != bind.meta.digest
        || bind.meta.size != bind.content.len() as i64
    {
        return Err(conflict("evidence_insufficient"));
    }
    let generation = extract_json_u64(&bind.content, "generation")
        .ok_or_else(|| conflict("evidence_insufficient"))?;
    let round = extract_json_u64(&bind.content, "round")
        .ok_or_else(|| conflict("evidence_insufficient"))?;
    for meta in txn
        .artifacts_for_card(card_id)?
        .into_iter()
        .filter(|meta| meta.kind == "spec-decision-v1")
    {
        let decision = txn
            .artifact_by_id(&meta.id)?
            .ok_or_else(|| conflict("evidence_insufficient"))?;
        if decision.meta.digest != sha256_hex(&decision.content)
            || decision.meta.sha256 != decision.meta.digest
            || decision.meta.size != decision.content.len() as i64
        {
            return Err(conflict("evidence_insufficient"));
        }
        if extract_json_u64(&decision.content, "generation") == Some(generation)
            && extract_json_u64(&decision.content, "round") == Some(round)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn restore_quarantined(txn: &WriteTxn<'_>) -> Result<bool, StoreError> {
    let count: i64 = txn
        .conn
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'effect.restore.quarantine'",
            [],
            |row| row.get(0),
        )
        .map_err(map_sqlite)?;
    Ok(count > 0)
}

fn update_outbox_uncertain_txn(
    txn: &mut WriteTxn<'_>,
    entry: &OutboxEntry,
    reason: &str,
) -> Result<OutboxEntry, StoreError> {
    let execution = txn
        .execution_by_dispatch_key(&entry.dispatch_key)?
        .ok_or_else(|| conflict("execution_missing"))?;
    if execution.state == ExecState::Accepted
        || execution.state == ExecState::Failed
        || execution.state == ExecState::Cancelled
    {
        return Err(conflict("execution_terminal"));
    }
    let changed = txn
        .conn
        .execute(
            "UPDATE outbox SET status='uncertain', result=?1, updated_at=?2 WHERE id=?3 AND status IN ('pending','claimed')",
            params![reason, txn.now, entry.id],
        )
        .map_err(sql_error)?;
    if changed != 1 {
        return Err(conflict("strict_uncertain_race"));
    }
    txn.conn
        .execute(
            "UPDATE executions SET state='uncertain', result_status=?1, updated_at=?2 WHERE id=?3 AND state NOT IN ('accepted','failed','cancelled')",
            params![reason, txn.now, execution.id],
        )
        .map_err(sql_error)?;
    if let Some(card) = txn.card_by_id(&execution.card_id)? {
        if !matches!(
            card.state,
            CardState::Stopped
                | CardState::Done
                | CardState::Discarded
                | CardState::AwaitingApproval
                | CardState::Blocked
        ) {
            let changed_card = txn
                .conn
                .execute(
                    "UPDATE cards SET state='blocked', version=version+1, updated_at=?1 WHERE id=?2 AND version=?3",
                    params![txn.now, card.id, card.version],
                )
                .map_err(sql_error)?;
            if changed_card != 1 {
                return Err(conflict("card_version_mismatch"));
            }
            // R6.3.2 A1: blind only while the spec card's latest round is open.
            let visibility = crate::public_capture::phase_visibility(txn.conn, &card.id)?;
            txn.append_public_card_event(
                &card.id,
                visibility,
                crate::model::CardEventKind::StateTransition,
            )?;
        } else if card.state == CardState::Blocked {
            // Already blocked: leave version stable.
        }
        let problem_id = format!(
            "prob_{}",
            &sha256_hex(
                format!(
                    "patrol-effect-problem-v2\0{}\0{}\0{}",
                    entry.dispatch_key, entry.attempts, reason
                )
                .as_bytes()
            )[..32]
        );
        txn.conn
            .execute(
                "INSERT OR IGNORE INTO problems (id, card_id, execution_id, kind, signature, summary, payload, created_at) VALUES (?1,?2,?3,'blocked','effect:uncertain','blocked','{}',?4)",
                params![problem_id, execution.card_id, execution.id, txn.now],
            )
            .map_err(sql_error)?;
    }
    fetch_outbox_by_id(txn.conn, &entry.id)?
        .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
}

impl WriteTxn<'_> {
    pub fn is_restore_quarantined(&self) -> Result<bool, StoreError> {
        restore_quarantined(self)
    }

    pub fn effect_window_exists(&self, execution_id: &str) -> Result<bool, StoreError> {
        let metas = self.artifacts_for_execution(execution_id)?;
        Ok(metas.iter().any(|meta| meta.kind == KIND_WINDOW_V2))
    }

    pub fn effect_origin_valid(&self, execution_id: &str) -> Result<bool, StoreError> {
        let metas = self.artifacts_for_execution(execution_id)?;
        let origins: Vec<_> = metas
            .into_iter()
            .filter(|meta| meta.kind == KIND_ORIGIN_V2)
            .collect();
        if origins.len() != 1 {
            return Ok(false);
        }
        match artifact_content(self, &origins[0].id) {
            Ok(Some((_, content))) => Ok(decode_origin(&content).is_ok()),
            _ => Ok(false),
        }
    }

    pub fn enqueue_strict_effect(
        &mut self,
        audit: &AuditRecord,
        outbox: NewOutbox,
        origin: NewArtifact,
    ) -> Result<(OutboxEntry, ArtifactMeta), StoreError> {
        if outbox.effect_type != EFFECT_STRICT_V2 || origin.kind != KIND_ORIGIN_V2 {
            return Err(fail("strict effect kind mismatch"));
        }
        if origin.id != origin_artifact_id(&outbox.dispatch_key) {
            return Err(fail("strict origin id mismatch"));
        }
        let parsed = decode_origin(&origin.content)?;
        if parsed.effect_type != EFFECT_STRICT_V2
            || parsed.dispatch_key != outbox.dispatch_key
            || parsed.outbox_id != outbox.id
            || parsed.payload_sha256 != sha256_hex(outbox.payload.as_bytes())
            || origin.execution_id.as_deref() != Some(parsed.execution_id.as_str())
            || origin.card_id != parsed.card_id
            || origin.digest != sha256_hex(&origin.content)
        {
            return Err(fail("strict origin binding invalid"));
        }
        self.run_op(|txn| {
            if restore_quarantined(txn)? {
                return Err(conflict("recovery_only"));
            }
            let execution = txn
                .execution_by_dispatch_key(&outbox.dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
            if execution.id != parsed.execution_id || execution.card_id != parsed.card_id {
                return Err(fail("strict origin execution mismatch"));
            }
            if txn.card_by_id(&parsed.card_id)?.is_none() {
                return Err(StoreError::NotFound("card".to_string()));
            }
            let existing_origins: i64 = txn
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM artifacts WHERE execution_id = ?1 AND kind = ?2",
                    params![execution.id, KIND_ORIGIN_V2],
                    |row| row.get(0),
                )
                .map_err(map_sqlite)?;
            if existing_origins != 0 {
                return Err(conflict("origin_duplicate"));
            }
            let origin_audit = new_audit(audit, "effect.origin", &outbox.id, "origin");
            let entry = txn.enqueue_outbox_inner(&origin_audit, outbox)?;
            let content_len = origin.content.len() as i64;
            txn.conn
                .execute(
                    "INSERT INTO artifacts (id, execution_id, card_id, kind, digest, sha256, size, content, metadata, created_at) VALUES (?1,?2,?3,?4,?5,?5,?6,?7,?8,?9)",
                    params![
                        origin.id,
                        origin.execution_id,
                        origin.card_id,
                        origin.kind,
                        origin.digest,
                        content_len,
                        origin.content,
                        origin.metadata,
                        txn.now
                    ],
                )
                .map_err(sql_error)?;
            let meta = ArtifactMeta {
                id: origin.id,
                execution_id: origin.execution_id,
                card_id: origin.card_id,
                kind: origin.kind,
                digest: origin.digest.clone(),
                sha256: origin.digest,
                size: content_len,
                metadata: origin.metadata,
                created_at: txn.now,
            };
            Ok((entry, meta))
        })
    }

    pub fn claim_strict_effect(
        &mut self,
        audit: &AuditRecord,
        outbox_id: &str,
        claim_id: &str,
        lease_ms: i64,
    ) -> Result<OutboxEntry, StoreError> {
        if lease_ms <= 0 || claim_id.is_empty() {
            return Err(fail("invalid strict claim"));
        }
        self.run_op(|txn| {
            if restore_quarantined(txn)? {
                return Err(conflict("recovery_only"));
            }
            let entry = fetch_outbox_by_id(txn.conn, outbox_id)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
            if entry.effect_type != EFFECT_STRICT_V2 || entry.status != OutboxStatus::Pending {
                return Err(conflict("strict_not_pending"));
            }
            let execution = txn
                .execution_by_dispatch_key(&entry.dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
            let origin = origin_for_execution(txn, &entry, &execution)?;
            if origin.1.kid.is_empty() {
                return Err(conflict("origin_invalid"));
            }
            if window_for_execution(txn, &execution)?.is_some() {
                return Err(conflict("window_already_open"));
            }
            if !matches!(
                execution.state,
                ExecState::Intent
                    | ExecState::Creating
                    | ExecState::Provisioning
                    | ExecState::Running
            ) {
                return Err(conflict("strict_not_claimable"));
            }
            let card = txn
                .card_by_id(&execution.card_id)?
                .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
            if card.state != CardState::Running
                || !matches!(card.stage, Some(Stage::Spec) | Some(Stage::SpecReview))
            {
                return Err(conflict("card_not_running"));
            }
            let fence = entry
                .attempts
                .checked_add(1)
                .ok_or_else(|| fail("strict fence overflow"))?;
            let lease_until = txn
                .now
                .checked_add(lease_ms)
                .ok_or_else(|| fail("strict lease overflow"))?;
            let changed = txn
                .conn
                .execute(
                    "UPDATE outbox SET status='claimed', claim_id=?1, claimed_at=?2, lease_until=?3, attempts=?4, updated_at=?2 WHERE id=?5 AND status='pending' AND attempts=?6 AND effect_type=?7",
                    params![claim_id, txn.now, lease_until, fence, entry.id, entry.attempts, EFFECT_STRICT_V2],
                )
                .map_err(sql_error)?;
            if changed != 1 {
                return Err(conflict("strict_claim_race"));
            }
            if execution.state == ExecState::Intent {
                txn.conn
                    .execute(
                        "UPDATE executions SET state='creating', updated_at=?1 WHERE id=?2 AND state='intent'",
                        params![txn.now, execution.id],
                    )
                    .map_err(sql_error)?;
            }
            let claim_audit = new_audit(audit, "effect.claim", &entry.id, "claimed");
            insert_audit(txn.conn, &txn.actor, txn.now, &claim_audit)?;
            fetch_outbox_by_id(txn.conn, &entry.id)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
        })
    }

    pub fn advance_strict_execution(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        claim_id: &str,
        fence: i64,
        from: ExecState,
        to: ExecState,
    ) -> Result<Execution, StoreError> {
        self.run_op(|txn| {
            let entry = fetch_outbox_by_key(txn.conn, dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
            if entry.effect_type != EFFECT_STRICT_V2
                || entry.status != OutboxStatus::Claimed
                || entry.claim_id.as_deref() != Some(claim_id)
                || entry.attempts != fence
                || entry.lease_until.is_none_or(|deadline| txn.now >= deadline)
            {
                return Err(StoreError::StaleClaim);
            }
            let execution = txn
                .execution_by_dispatch_key(dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
            let origin = origin_for_execution(txn, &entry, &execution)?;
            let _ = origin;
            if window_for_execution(txn, &execution)?.is_some() {
                return Err(conflict("window_already_open"));
            }
            if execution.state != from {
                return Err(StoreError::StaleClaim);
            }
            let changed = txn
                .conn
                .execute(
                    "UPDATE executions SET state=?1, updated_at=?2 WHERE id=?3 AND state=?4",
                    params![to.as_str(), txn.now, execution.id, from.as_str()],
                )
                .map_err(sql_error)?;
            if changed != 1 {
                return Err(StoreError::StaleClaim);
            }
            let mut step_audit = audit.clone();
            step_audit.target_type = "execution".to_string();
            step_audit.target_id = Some(execution.id.clone());
            insert_audit(txn.conn, &txn.actor, txn.now, &step_audit)?;
            txn.execution_by_dispatch_key(dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))
        })
    }

    pub fn open_effect_window(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        claim_id: &str,
        fence: i64,
        expected_result_sha256: &str,
    ) -> Result<ArtifactMeta, StoreError> {
        self.run_op(|txn| {
            if restore_quarantined(txn)? {
                return Err(conflict("recovery_only"));
            }
            let entry = fetch_outbox_by_key(txn.conn, dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
            if entry.effect_type != EFFECT_STRICT_V2 {
                return Err(conflict("strict_effect_required"));
            }
            if entry.status != OutboxStatus::Claimed
                || entry.claim_id.as_deref() != Some(claim_id)
                || entry.attempts != fence
                || entry.lease_until.is_none_or(|deadline| txn.now >= deadline)
            {
                return Err(conflict("stale_claim"));
            }
            let execution = txn
                .execution_by_dispatch_key(dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
            if execution.state != ExecState::Running {
                return Err(conflict("strict_not_running"));
            }
            let card = txn
                .card_by_id(&execution.card_id)?
                .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
            if card.state != CardState::Running {
                return Err(conflict("card_not_running"));
            }
            let origin = origin_for_execution(txn, &entry, &execution)?;
            if window_for_execution(txn, &execution)?.is_some() {
                return Err(conflict("window_already_open"));
            }
            if origin.1.expected_result_sha256 != expected_result_sha256 {
                return Err(conflict("expected_result_mismatch"));
            }
            if read_ledger_file(txn.state_dir(), txn.uid(), dispatch_key)?.is_some() {
                return Err(conflict("ledger_already_present"));
            }
            let window = WindowV2 {
                origin_digest: origin.0.digest.clone(),
                dispatch_key: dispatch_key.to_string(),
                outbox_id: entry.id.clone(),
                execution_id: execution.id.clone(),
                card_id: execution.card_id.clone(),
                claim_id: claim_id.to_string(),
                fence: fence as u64,
                payload_sha256: origin.1.payload_sha256.clone(),
                expected_result_sha256: expected_result_sha256.to_string(),
            };
            let content = encode_window(&window)?;
            let meta = NewArtifact {
                id: window_artifact_id(dispatch_key),
                execution_id: Some(execution.id.clone()),
                card_id: execution.card_id.clone(),
                kind: KIND_WINDOW_V2.to_string(),
                digest: sha256_hex(&content),
                content,
                metadata: "{}".to_string(),
            };
            let window_audit = new_audit(audit, "effect.window_opened", &entry.id, "open");
            txn.insert_effect_artifact_inner(&window_audit, meta)
        })
    }

    pub fn strict_ledger_bytes(
        &mut self,
        dispatch_key: &str,
        claim_id: &str,
        fence: i64,
    ) -> Result<Vec<u8>, StoreError> {
        self.run_op(|txn| {
            let entry = fetch_outbox_by_key(txn.conn, dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
            if entry.effect_type != EFFECT_STRICT_V2 {
                return Err(conflict("strict_effect_required"));
            }
            if entry.status != OutboxStatus::Claimed
                || entry.claim_id.as_deref() != Some(claim_id)
                || entry.attempts != fence
            {
                return Err(conflict("stale_claim"));
            }
            let execution = txn
                .execution_by_dispatch_key(dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
            let origin = origin_for_execution(txn, &entry, &execution)?;
            let window =
                window_for_execution(txn, &execution)?.ok_or_else(|| conflict("window_missing"))?;
            if window.1.claim_id != claim_id || window.1.fence != fence as u64 {
                return Err(conflict("stale_claim"));
            }
            let (bytes, _) = expected_ledger(
                &entry, &execution, &origin.0, &origin.1, &window.0, &window.1,
            )?;
            Ok(bytes)
        })
    }

    pub fn strict_recovery_observation(
        &mut self,
        dispatch_key: &str,
    ) -> Result<StrictRecoveryObservation, StoreError> {
        self.run_op(|txn| {
            let Some(entry) = fetch_outbox_by_key(txn.conn, dispatch_key)? else {
                return Ok(StrictRecoveryObservation::NotStrict);
            };
            if entry.effect_type != EFFECT_STRICT_V2 {
                return Ok(StrictRecoveryObservation::NotStrict);
            }
            let Some(execution) = txn.execution_by_dispatch_key(dispatch_key)? else {
                return Ok(StrictRecoveryObservation::OriginInvalid);
            };
            let origin = match origin_for_execution(txn, &entry, &execution) {
                Ok(value) => value,
                Err(_) => return Ok(StrictRecoveryObservation::OriginInvalid),
            };
            let window = match window_for_execution(txn, &execution) {
                Ok(value) => value,
                Err(_) => return Ok(StrictRecoveryObservation::WindowInvalid),
            };
            match window {
                None => Ok(StrictRecoveryObservation::NeverOpened(
                    match read_ledger_file(txn.state_dir(), txn.uid(), dispatch_key) {
                        Ok(None) => NeverOpenedLedgerObservation::Absent,
                        Ok(Some(_)) => NeverOpenedLedgerObservation::Present,
                        Err(_) => NeverOpenedLedgerObservation::IoError,
                    },
                )),
                Some((window_meta, window)) => {
                    if validate_window_binding(
                        &entry,
                        &execution,
                        &origin.0,
                        &origin.1,
                        &window_meta,
                        &window,
                    )
                    .is_err()
                    {
                        return Ok(StrictRecoveryObservation::WindowInvalid);
                    }
                    let expected = expected_ledger(
                        &entry,
                        &execution,
                        &origin.0,
                        &origin.1,
                        &window_meta,
                        &window,
                    );
                    let Ok((expected_bytes, ledger)) = expected else {
                        return Ok(StrictRecoveryObservation::WindowInvalid);
                    };
                    Ok(StrictRecoveryObservation::WindowOpen(
                        match read_ledger_file(txn.state_dir(), txn.uid(), dispatch_key) {
                            Ok(Some(actual)) => {
                                if actual == expected_bytes
                                    && decode_ledger(&actual).ok().as_ref() == Some(&ledger)
                                {
                                    OpenWindowLedgerObservation::Valid
                                } else {
                                    OpenWindowLedgerObservation::Forged
                                }
                            }
                            Ok(None) => OpenWindowLedgerObservation::Absent,
                            Err(_) => OpenWindowLedgerObservation::IoError,
                        },
                    ))
                }
            }
        })
    }

    pub fn confirm_strict_effect(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        claim_id: &str,
        fence: i64,
    ) -> Result<StrictConfirm, StoreError> {
        self.run_op(|txn| {
            let entry = fetch_outbox_by_key(txn.conn, dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
            if entry.effect_type != EFFECT_STRICT_V2 {
                return Err(conflict("strict_effect_required"));
            }
            if entry.status != OutboxStatus::Claimed
                || entry.claim_id.as_deref() != Some(claim_id)
                || entry.attempts != fence
            {
                return Err(conflict("stale_claim"));
            }
            let execution = txn
                .execution_by_dispatch_key(dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
            if !matches!(
                execution.state,
                ExecState::Running | ExecState::Collecting
            ) {
                return Err(conflict("strict_not_running"));
            }
            let origin = origin_for_execution(txn, &entry, &execution)?;
            let window = window_for_execution(txn, &execution)?
                .ok_or_else(|| conflict("window_missing"))?;
            let (expected, ledger) = expected_ledger(
                &entry, &execution, &origin.0, &origin.1, &window.0, &window.1,
            )?;
            let Some(actual) = read_ledger_file(txn.state_dir(), txn.uid(), dispatch_key)?
            else {
                return Err(conflict("evidence_insufficient"));
            };
            if actual != expected {
                return Err(conflict("evidence_insufficient"));
            }
            let decoded =
                decode_ledger(&actual).map_err(|_| conflict("evidence_insufficient"))?;
            if decoded != ledger {
                return Err(conflict("evidence_insufficient"));
            }
            let result = String::from_utf8(decoded.result.clone())
                .map_err(|_| conflict("evidence_insufficient"))?;
            let changed = txn
                .conn
                .execute(
                    "UPDATE outbox SET status='done', result=?1, updated_at=?2 WHERE id=?3 AND status='claimed' AND claim_id=?4 AND attempts=?5",
                    params![result, txn.now, entry.id, claim_id, fence],
                )
                .map_err(sql_error)?;
            if changed != 1 {
                return Err(conflict("stale_claim"));
            }
            txn.conn
                .execute(
                    "UPDATE executions SET state='collecting', updated_at=?1 WHERE id=?2 AND state IN ('running','collecting')",
                    params![txn.now, execution.id],
                )
                .map_err(sql_error)?;
            let confirmed_audit = new_audit(audit, "effect.confirmed", &entry.id, "confirmed");
            insert_audit(txn.conn, &txn.actor, txn.now, &confirmed_audit)?;
            Ok(StrictConfirm {
                dispatch_key: dispatch_key.to_string(),
                execution_id: execution.id,
                card_id: execution.card_id,
                result,
            })
        })
    }

    /// Settler-only transition for a strict execution after `confirm_strict_effect` committed the
    /// verified ledger/outbox in the same transaction. Legacy `update_execution` never accepts v2.
    pub fn settle_strict_execution_state(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        from: ExecState,
        to: ExecState,
        result_status: Option<&str>,
    ) -> Result<Execution, StoreError> {
        self.run_op(|txn| {
            let entry = fetch_outbox_by_key(txn.conn, dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
            if entry.effect_type != EFFECT_STRICT_V2 || entry.status != OutboxStatus::Done {
                return Err(conflict("strict_not_confirmed"));
            }
            if from.is_terminal() || to.is_terminal() && to == ExecState::Cancelled {
                // terminal transitions are allowed from collecting; only from terminal rejected
            }
            let execution = txn
                .execution_by_dispatch_key(dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
            if execution.state != from || from.is_terminal() {
                return Err(conflict("execution_state_mismatch"));
            }
            let changed = txn
                .conn
                .execute(
                    "UPDATE executions SET state=?1, result_status=?2, updated_at=?3 WHERE id=?4 AND state=?5",
                    params![to.as_str(), result_status, txn.now, execution.id, from.as_str()],
                )
                .map_err(sql_error)?;
            if changed != 1 {
                return Err(conflict("execution_state_mismatch"));
            }
            let mut settle_audit = audit.clone();
            if settle_audit.action == "effect.confirmed" || settle_audit.action == "effect.claim" {
                settle_audit.action = "engine.execution.settle".to_string();
            }
            settle_audit.target_type = "execution".to_string();
            settle_audit.target_id = Some(execution.id.clone());
            settle_audit.result = to.as_str().to_string();
            insert_audit(txn.conn, &txn.actor, txn.now, &settle_audit)?;
            txn.execution_by_dispatch_key(dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))
        })
    }

    pub fn mark_strict_uncertain(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        reason: &str,
        expected_claim: Option<&str>,
        expected_fence: Option<i64>,
    ) -> Result<OutboxEntry, StoreError> {
        validate_closed_reason(reason)?;
        self.run_op(|txn| {
            let entry = fetch_outbox_by_key(txn.conn, dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
            if entry.effect_type != EFFECT_STRICT_V2 {
                return Err(conflict("strict_effect_required"));
            }
            if let Some(claim) = expected_claim {
                if entry.claim_id.as_deref() != Some(claim) {
                    return Err(StoreError::StaleClaim);
                }
            }
            if let Some(fence) = expected_fence {
                if entry.attempts != fence {
                    return Err(StoreError::StaleClaim);
                }
            }
            if entry.status == OutboxStatus::Done || entry.status == OutboxStatus::Uncertain {
                return Ok(entry);
            }
            if entry.status != OutboxStatus::Pending && entry.status != OutboxStatus::Claimed {
                return Err(conflict("invalid_transition"));
            }
            let updated = update_outbox_uncertain_txn(txn, &entry, reason)?;
            let uncertain_audit = new_audit(audit, "effect.uncertain", &entry.id, reason);
            insert_audit(txn.conn, &txn.actor, txn.now, &uncertain_audit)?;
            Ok(updated)
        })
    }

    pub fn requeue_strict_pre_window(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        expected_claim: &str,
        expected_fence: i64,
    ) -> Result<OutboxEntry, StoreError> {
        self.requeue_strict_inner(audit, dispatch_key, expected_claim, expected_fence, false)
    }

    /// Boot-only variant under `patrol.lock` after the previous process died; the instance lock
    /// proves old-worker exclusion even if the persisted lease timestamp is still in the future.
    /// Admin Retry never uses this method.
    pub fn requeue_strict_pre_window_boot(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        expected_claim: &str,
        expected_fence: i64,
    ) -> Result<OutboxEntry, StoreError> {
        self.requeue_strict_inner(audit, dispatch_key, expected_claim, expected_fence, true)
    }

    fn requeue_strict_inner(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        expected_claim: &str,
        expected_fence: i64,
        boot_exclusion: bool,
    ) -> Result<OutboxEntry, StoreError> {
        self.run_op(|txn| {
            let entry = fetch_outbox_by_key(txn.conn, dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
            if entry.effect_type != EFFECT_STRICT_V2 {
                return Err(conflict("strict_effect_required"));
            }
            if entry.status != OutboxStatus::Claimed
                || entry.claim_id.as_deref() != Some(expected_claim)
                || entry.attempts != expected_fence
            {
                return Err(conflict("evidence_insufficient"));
            }
            if !boot_exclusion
                && entry.lease_until.is_none_or(|deadline| deadline > txn.now)
            {
                return Err(conflict("evidence_insufficient"));
            }
            if restore_quarantined(txn)? {
                return Err(conflict("recovery_only"));
            }
            let execution = txn
                .execution_by_dispatch_key(dispatch_key)?
                .ok_or_else(|| conflict("evidence_insufficient"))?;
            let origin = origin_for_execution(txn, &entry, &execution)
                .map_err(|_| conflict("evidence_insufficient"))?;
            let _ = origin;
            if window_for_execution(txn, &execution)?.is_some() {
                return Err(conflict("evidence_insufficient"));
            }
            if read_ledger_file(txn.state_dir(), txn.uid(), dispatch_key)?.is_some() {
                return Err(conflict("evidence_insufficient"));
            }
            let card = txn
                .card_by_id(&execution.card_id)?
                .ok_or_else(|| conflict("evidence_insufficient"))?;
            if card.state != CardState::Running {
                return Err(conflict("evidence_insufficient"));
            }
            if !matches!(
                execution.state,
                ExecState::Intent
                    | ExecState::Creating
                    | ExecState::Provisioning
                    | ExecState::Running
            ) {
                return Err(conflict("evidence_insufficient"));
            }
            let fence = entry
                .attempts
                .checked_add(1)
                .ok_or_else(|| fail("strict fence overflow"))?;
            let changed = txn
                .conn
                .execute(
                    "UPDATE outbox SET status='pending', claim_id=NULL, claimed_at=NULL, lease_until=NULL, result=NULL, attempts=?1, updated_at=?2 WHERE id=?3 AND status='claimed' AND claim_id=?4 AND attempts=?5",
                    params![fence, txn.now, entry.id, expected_claim, expected_fence],
                )
                .map_err(sql_error)?;
            if changed != 1 {
                return Err(conflict("stale_claim"));
            }
            txn.conn
                .execute(
                    "UPDATE executions SET state='intent', result_status=NULL, updated_at=?1 WHERE id=?2 AND state=?3",
                    params![txn.now, execution.id, execution.state.as_str()],
                )
                .map_err(sql_error)?;
            let requeue_audit = new_audit(audit, "effect.requeue", &entry.id, "requeued");
            insert_audit(txn.conn, &txn.actor, txn.now, &requeue_audit)?;
            fetch_outbox_by_id(txn.conn, &entry.id)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
        })
    }

    pub fn cancel_strict_before_publish(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
    ) -> Result<OutboxEntry, StoreError> {
        self.run_op(|txn| {
            let entry = fetch_outbox_by_key(txn.conn, dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
            if entry.effect_type != EFFECT_STRICT_V2
                || !matches!(entry.status, OutboxStatus::Pending | OutboxStatus::Claimed)
            {
                return Err(conflict("invalid_transition"));
            }
            let execution = txn
                .execution_by_dispatch_key(dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
            if !matches!(
                execution.state,
                ExecState::Intent
                    | ExecState::Creating
                    | ExecState::Provisioning
                    | ExecState::Running
            ) {
                return Err(conflict("invalid_transition"));
            }
            let origin = origin_for_execution(txn, &entry, &execution)
                .map_err(|_| conflict("evidence_insufficient"))?;
            let _ = origin;
            if window_for_execution(txn, &execution)?.is_some() {
                return Err(conflict("window_open"));
            }
            if read_ledger_file(txn.state_dir(), txn.uid(), dispatch_key)?.is_some() {
                return Err(conflict("evidence_present"));
            }
            let fence = entry
                .attempts
                .checked_add(1)
                .ok_or_else(|| fail("strict fence overflow"))?;
            let changed = txn
                .conn
                .execute(
                    "UPDATE outbox SET status='done', result='cancelled_before_publish', attempts=?1, claim_id=NULL, claimed_at=NULL, lease_until=NULL, updated_at=?2 WHERE id=?3 AND status IN ('pending','claimed')",
                    params![fence, txn.now, entry.id],
                )
                .map_err(sql_error)?;
            if changed != 1 {
                return Err(conflict("invalid_transition"));
            }
            txn.conn
                .execute(
                    "UPDATE executions SET state='cancelled', result_status='cancelled', updated_at=?1 WHERE id=?2 AND state NOT IN ('accepted','failed','cancelled','uncertain')",
                    params![txn.now, execution.id],
                )
                .map_err(sql_error)?;
            let cancel_audit = new_audit(
                audit,
                "effect.cancel_before_publish",
                &entry.id,
                "cancelled_before_publish",
            );
            insert_audit(txn.conn, &txn.actor, txn.now, &cancel_audit)?;
            fetch_outbox_by_id(txn.conn, &entry.id)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))
        })
    }

    pub fn resolve_strict_uncertain(
        &mut self,
        audit: &AuditRecord,
        dispatch_key: &str,
        resolution: StrictResolution,
        reason: &str,
    ) -> Result<StrictConfirm, StoreError> {
        validate_reason(reason)?;
        self.run_op(|txn| {
            let entry = fetch_outbox_by_key(txn.conn, dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
            if entry.effect_type != EFFECT_STRICT_V2 || entry.status != OutboxStatus::Uncertain {
                return Err(conflict("invalid_transition"));
            }
            let execution = txn
                .execution_by_dispatch_key(dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
            let origin = origin_for_execution(txn, &entry, &execution)
                .map_err(|_| conflict("evidence_insufficient"))?;
            match resolution {
                StrictResolution::Done => {
                    if execution.state != ExecState::Uncertain {
                        return Err(conflict("evidence_insufficient"));
                    }
                    let window = window_for_execution(txn, &execution)?
                        .ok_or_else(|| conflict("evidence_insufficient"))?;
                    let (expected, ledger) = expected_ledger(
                        &entry, &execution, &origin.0, &origin.1, &window.0, &window.1,
                    )
                    .map_err(|_| conflict("evidence_insufficient"))?;
                    let actual = read_ledger_file(txn.state_dir(), txn.uid(), dispatch_key)?
                        .ok_or_else(|| conflict("evidence_insufficient"))?;
                    if actual != expected
                        || decode_ledger(&actual)
                            .map_err(|_| conflict("evidence_insufficient"))?
                            != ledger
                    {
                        return Err(conflict("evidence_insufficient"));
                    }
                    let result = String::from_utf8(ledger.result.clone())
                        .map_err(|_| conflict("evidence_insufficient"))?;
                    let changed = txn
                        .conn
                        .execute(
                            "UPDATE outbox SET status='done', result=?1, updated_at=?2 WHERE id=?3 AND status='uncertain'",
                            params![result, txn.now, entry.id],
                        )
                        .map_err(sql_error)?;
                    if changed != 1 {
                        return Err(conflict("invalid_transition"));
                    }
                    txn.conn
                        .execute(
                            "UPDATE executions SET state='collecting', result_status=NULL, updated_at=?1 WHERE id=?2 AND state='uncertain'",
                            params![txn.now, execution.id],
                        )
                        .map_err(sql_error)?;
                    let mut done_audit = new_audit(audit, "effect.resolve.done", &entry.id, "confirmed");
                    done_audit.card_version = audit.card_version;
                    done_audit.reason = Some(reason.to_string());
                    insert_audit(txn.conn, &txn.actor, txn.now, &done_audit)?;
                    Ok(StrictConfirm {
                        dispatch_key: dispatch_key.to_string(),
                        execution_id: execution.id,
                        card_id: execution.card_id,
                        result,
                    })
                }
                StrictResolution::Retry => {
                    if restore_quarantined(txn)? {
                        return Err(conflict("evidence_insufficient"));
                    }
                    if window_for_execution(txn, &execution)?.is_some() {
                        return Err(conflict("evidence_insufficient"));
                    }
                    if read_ledger_file(txn.state_dir(), txn.uid(), dispatch_key)?.is_some() {
                        return Err(conflict("evidence_insufficient"));
                    }
                    if entry
                        .lease_until
                        .is_some_and(|deadline| deadline > txn.now)
                    {
                        return Err(conflict("evidence_insufficient"));
                    }
                    let card = txn
                        .card_by_id(&execution.card_id)?
                        .ok_or_else(|| conflict("evidence_insufficient"))?;
                    if !matches!(card.state, CardState::Running | CardState::Blocked)
                        || !matches!(card.stage, Some(Stage::Spec) | Some(Stage::SpecReview))
                        || execution.state != ExecState::Uncertain
                    {
                        return Err(conflict("evidence_insufficient"));
                    }
                    // Retry must target the single unresolved strict uncertain and only an active
                    // round (no decision/reveal for its current generation/round); a Blocked card
                    // is unblocked only when this uncertain is the sole cause.
                    let uncertain_count: i64 = txn
                        .conn
                        .query_row(
                            "SELECT COUNT(*) FROM outbox o JOIN executions x ON x.dispatch_key = o.dispatch_key WHERE x.card_id = ?1 AND o.effect_type = ?2 AND o.status = 'uncertain'",
                            params![card.id, EFFECT_STRICT_V2],
                            |row| row.get(0),
                        )
                        .map_err(map_sqlite)?;
                    if uncertain_count != 1
                        || current_round_has_decision(txn, &card.id, &execution.id)?
                    {
                        return Err(conflict("evidence_insufficient"));
                    }
                    if card.state == CardState::Blocked {
                        let changed_card = txn
                            .conn
                            .execute(
                                "UPDATE cards SET state='running', version=version+1, updated_at=?1 WHERE id=?2 AND version=?3 AND state='blocked'",
                                params![txn.now, card.id, card.version],
                            )
                            .map_err(sql_error)?;
                        if changed_card != 1 {
                            return Err(conflict("evidence_insufficient"));
                        }
                        // R6.3.2 A1: the retry only targets an active (undecided) round, so the
                        // phase predicate classifies it as blind; it never guesses from the action.
                        let visibility = crate::public_capture::phase_visibility(txn.conn, &card.id)?;
                        txn.append_public_card_event(
                            &card.id,
                            visibility,
                            crate::model::CardEventKind::StateTransition,
                        )?;
                    }
                    let fence = entry
                        .attempts
                        .checked_add(1)
                        .ok_or_else(|| fail("strict fence overflow"))?;
                    let changed = txn
                        .conn
                        .execute(
                            "UPDATE outbox SET status='pending', claim_id=NULL, claimed_at=NULL, lease_until=NULL, result=NULL, attempts=?1, updated_at=?2 WHERE id=?3 AND status='uncertain'",
                            params![fence, txn.now, entry.id],
                        )
                        .map_err(sql_error)?;
                    if changed != 1 {
                        return Err(conflict("invalid_transition"));
                    }
                    txn.conn
                        .execute(
                            "UPDATE executions SET state='intent', result_status=NULL, updated_at=?1 WHERE id=?2 AND state='uncertain'",
                            params![txn.now, execution.id],
                        )
                        .map_err(sql_error)?;
                    let mut retry_audit = new_audit(audit, "effect.resolve.retry", &entry.id, "requeued");
                    retry_audit.card_version = audit.card_version;
                    retry_audit.reason = Some(reason.to_string());
                    insert_audit(txn.conn, &txn.actor, txn.now, &retry_audit)?;
                    Ok(StrictConfirm {
                        dispatch_key: dispatch_key.to_string(),
                        execution_id: execution.id,
                        card_id: execution.card_id,
                        result: String::new(),
                    })
                }
            }
        })
    }

    /// Late confirmation for an already stopped/revealed/blocked card: records the confirmed
    /// physical terminal state on the execution without reopening workflow/score/selection.
    pub fn finalize_strict_late(
        &mut self,
        dispatch_key: &str,
        result: &str,
    ) -> Result<Execution, StoreError> {
        self.run_op(|txn| {
            let entry = fetch_outbox_by_key(txn.conn, dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("outbox".to_string()))?;
            if entry.effect_type != EFFECT_STRICT_V2 || entry.status != OutboxStatus::Done {
                return Err(conflict("strict_not_confirmed"));
            }
            let execution = txn
                .execution_by_dispatch_key(dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))?;
            if execution.state.is_terminal() {
                return Ok(execution);
            }
            let outcome = extract_plan_outcome(result).ok_or_else(|| conflict("evidence_insufficient"))?;
            let (state, status) = match outcome.as_str() {
                "succeeded" | "scored" => (ExecState::Accepted, outcome.clone()),
                _ => (ExecState::Failed, outcome.clone()),
            };
            let changed = txn
                .conn
                .execute(
                    "UPDATE executions SET state=?1, result_status=?2, updated_at=?3 WHERE id=?4 AND state NOT IN ('accepted','failed','cancelled')",
                    params![state.as_str(), status, txn.now, execution.id],
                )
                .map_err(sql_error)?;
            if changed != 1 {
                return Err(conflict("execution_state_mismatch"));
            }
            txn.execution_by_dispatch_key(dispatch_key)?
                .ok_or_else(|| StoreError::NotFound("execution".to_string()))
        })
    }
}

fn extract_plan_outcome(plan: &str) -> Option<String> {
    for marker in ["\"outcome\":\"", "\"outcome\": \""] {
        if let Some(start) = plan.find(marker) {
            let rest = &plan[start + marker.len()..];
            let end = rest.find('"')?;
            let value = &rest[..end];
            if !value.is_empty()
                && value.len() <= 32
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Bundle-restore validation: verify a strict `done` ledger against the DB outbox,
/// execution, origin and window rows without needing a WriteTxn (codec + semantic binding).
pub(crate) fn validate_ledger_for_db(
    conn: &rusqlite::Connection,
    dispatch_key: &str,
    bytes: &[u8],
) -> Result<(), StoreError> {
    let outbox =
        fetch_outbox_by_key(conn, dispatch_key)?.ok_or_else(|| conflict("outbox_missing"))?;
    if outbox.effect_type != EFFECT_STRICT_V2 {
        return Err(conflict("strict_effect_required"));
    }
    let execution: Execution = conn
        .query_row(
            &format!(
                "SELECT {} FROM executions WHERE dispatch_key = ?1",
                crate::read::EXECUTION_COLUMNS
            ),
            params![dispatch_key],
            crate::read::execution_from_row,
        )
        .map_err(map_sqlite)?;
    let artifact_for = |kind: &str| -> Result<(ArtifactMeta, Vec<u8>), StoreError> {
        let mut stmt = conn
            .prepare(
                "SELECT id, execution_id, card_id, kind, digest, sha256, size, content, metadata, created_at FROM artifacts WHERE execution_id = ?1 AND kind = ?2",
            )
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![execution.id, kind], |row| {
                Ok((
                    ArtifactMeta {
                        id: row.get(0)?,
                        execution_id: row.get(1)?,
                        card_id: row.get(2)?,
                        kind: row.get(3)?,
                        digest: row.get(4)?,
                        sha256: row.get(5)?,
                        size: row.get(6)?,
                        metadata: row.get(8)?,
                        created_at: row.get(9)?,
                    },
                    row.get::<_, Vec<u8>>(7)?,
                ))
            })
            .map_err(map_sqlite)?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row.map_err(map_sqlite)?);
        }
        if items.len() != 1 {
            return Err(conflict("effect_artifact_invalid"));
        }
        let (meta, content) = items.remove(0);
        if meta.kind != kind
            || meta.digest != sha256_hex(&content)
            || meta.sha256 != meta.digest
            || meta.size != content.len() as i64
        {
            return Err(conflict("effect_artifact_corrupt"));
        }
        Ok((meta, content))
    };
    let (origin_meta, origin_content) = artifact_for(KIND_ORIGIN_V2)?;
    let origin = decode_origin(&origin_content).map_err(|_| conflict("origin_invalid"))?;
    if origin.effect_type != EFFECT_STRICT_V2
        || origin.dispatch_key != outbox.dispatch_key
        || origin.outbox_id != outbox.id
        || origin.execution_id != execution.id
        || origin.card_id != execution.card_id
        || origin_meta.execution_id.as_deref() != Some(execution.id.as_str())
        || origin_meta.card_id != execution.card_id
        || origin_meta.id != origin_artifact_id(&outbox.dispatch_key)
        || origin.payload_sha256 != sha256_hex(outbox.payload.as_bytes())
        || origin.snapshot_digest.is_empty()
        || origin.bind_digest.is_empty()
        || origin.kid.is_empty()
        || origin.key_version != "v1"
    {
        return Err(conflict("origin_invalid"));
    }
    let (window_meta, window_content) = artifact_for(KIND_WINDOW_V2)?;
    let window = decode_window(&window_content).map_err(|_| conflict("window_invalid"))?;
    if window_meta.id != window_artifact_id(&window.dispatch_key)
        || window_meta.execution_id.as_deref() != Some(execution.id.as_str())
        || window_meta.card_id != execution.card_id
    {
        return Err(conflict("window_invalid"));
    }
    let (expected, ledger) = expected_ledger(
        &outbox,
        &execution,
        &origin_meta,
        &origin,
        &window_meta,
        &window,
    )?;
    if bytes != expected.as_slice() {
        return Err(conflict("evidence_insufficient"));
    }
    let decoded = decode_ledger(bytes).map_err(|_| conflict("evidence_insufficient"))?;
    if decoded != ledger {
        return Err(conflict("evidence_insufficient"));
    }
    Ok(())
}

// Legacy type-armed checks used by write.rs.
pub(crate) fn is_strict_outbox_id(txn: &WriteTxn<'_>, id: &str) -> Result<bool, StoreError> {
    Ok(
        fetch_outbox_by_id(txn.conn, id)?
            .is_some_and(|entry| entry.effect_type == EFFECT_STRICT_V2),
    )
}

pub(crate) fn reject_execution_strict(
    txn: &WriteTxn<'_>,
    execution_id: &str,
) -> Result<(), StoreError> {
    let strict: Option<i64> = txn
        .conn
        .query_row(
            "SELECT 1 FROM outbox o JOIN executions e ON e.dispatch_key = o.dispatch_key WHERE e.id = ?1 AND o.effect_type = ?2",
            params![execution_id, EFFECT_STRICT_V2],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sqlite)?;
    if strict.is_some() {
        return Err(conflict("strict_effect_required"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_origin() -> OriginV2 {
        OriginV2 {
            effect_type: EFFECT_STRICT_V2.to_string(),
            dispatch_key: "dk-test".to_string(),
            outbox_id: "out-1".to_string(),
            execution_id: "exec-1".to_string(),
            card_id: "card-1".to_string(),
            snapshot_digest: "a".repeat(64),
            bind_digest: "b".repeat(64),
            payload_sha256: sha256_hex(b"{\"x\":1}"),
            expected_result_sha256: sha256_hex(br#"{"outcome":"succeeded"}"#),
            expected_result: br#"{"outcome":"succeeded"}"#.to_vec(),
            kid: "v1:0123456789abcdef".to_string(),
            key_version: "v1".to_string(),
        }
    }

    #[test]
    fn strict_codecs_roundtrip_and_reject_tamper_and_legacy_json() {
        let origin = fixture_origin();
        let encoded = encode_origin(&origin).unwrap();
        assert!(encoded.starts_with(ORIGIN_MAGIC));
        assert_eq!(decode_origin(&encoded).unwrap(), origin);
        let mut corrupt = encoded.clone();
        corrupt[10] ^= 0xff;
        assert!(decode_origin(&corrupt).is_err());
        // R1 JSON is never accepted as v2.
        assert!(decode_origin(br#"{"version":1,"magic":"patrol-fake-effect-v1"}"#).is_err());

        let ledger = LedgerV2 {
            dispatch_key: "dk-test".to_string(),
            execution_id: "exec-1".to_string(),
            card_id: "card-1".to_string(),
            outbox_id: "out-1".to_string(),
            origin_digest: "a".repeat(64),
            window_digest: "b".repeat(64),
            claim_id: "claim-1".to_string(),
            fence: 3,
            payload_sha256: origin.payload_sha256.clone(),
            result: origin.expected_result.clone(),
            result_sha256: origin.expected_result_sha256.clone(),
        };
        let bytes = encode_ledger(&ledger).unwrap();
        assert!(bytes.starts_with(LEDGER_MAGIC));
        assert_eq!(decode_ledger(&bytes).unwrap(), ledger);
        let mut bad = bytes.clone();
        bad[5] ^= 1;
        assert!(decode_ledger(&bad).is_err());
        assert!(decode_ledger(br#"{"version":1}"#).is_err());
    }

    #[test]
    fn json_field_extractor_is_strict_about_whitespace_and_delimiters() {
        assert_eq!(
            extract_json_u64(br#"{"generation":1,"round":2}"#, "generation"),
            Some(1)
        );
        assert_eq!(
            extract_json_u64(br#"{"generation":1,"round":2}"#, "round"),
            Some(2)
        );
        assert_eq!(
            extract_json_u64(b"{ \"generation\" : 12 , \"round\" : 0 }", "generation"),
            Some(12)
        );
        assert_eq!(
            extract_json_u64(b"{ \"generation\" : 12 , \"round\" : 0 }", "round"),
            Some(0)
        );
        assert_eq!(
            extract_json_u64(br#"{"generation":-1}"#, "generation"),
            None
        );
        assert_eq!(
            extract_json_u64(br#"{"generation":1.5}"#, "generation"),
            None
        );
        assert_eq!(
            extract_json_u64(br#"{"generation":abc}"#, "generation"),
            None
        );
        assert_eq!(
            extract_json_u64(br#"{"generation":99999999999999999999}"#, "generation"),
            None
        );
        assert_eq!(extract_json_u64(br#"{"other":1}"#, "generation"), None);
        assert_eq!(extract_json_u64(br#"{"generation":1"#, "generation"), None);
        // A quoted key inside a JSON string value is not mistaken for the real field.
        assert_eq!(
            extract_json_u64(br#"{"note":"x","round":2}"#, "round"),
            Some(2)
        );
    }
}

#[cfg(test)]
mod protocol_tests {
    use super::*;
    use crate::model::{
        ActorContext, ActorKind, AuditRecord, CardKind, CardState, ExecState, NewArtifact, NewCard,
        NewExecution, NewOutbox, Origin, Stage,
    };
    use crate::{Store, StoreConfig, StoreError};
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    static AUDIT_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        root: PathBuf,
        state: PathBuf,
        store: Store,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn audit(action: &str, target: &str) -> AuditRecord {
        let seq = AUDIT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut a = AuditRecord::new(
            format!("aud-{action}-{target}-{seq}"),
            action,
            "outbox",
            "ok",
        );
        a.target_id = Some(target.to_string());
        a
    }

    fn actor() -> ActorContext {
        ActorContext::new("system", ActorKind::System, Origin::System)
    }

    fn setup(label: &str) -> (Fixture, String, String, String, NewArtifact, String, String) {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "patrol-effect-protocol-{label}-{}-{counter}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let mut b = fs::DirBuilder::new();
        b.mode(0o700);
        b.create(&root).unwrap();
        let state = root.join("state");
        let mut b = fs::DirBuilder::new();
        b.mode(0o700);
        b.create(&state).unwrap();
        let store = Store::open(StoreConfig::new(&state), 100).unwrap();
        let dk = "card_key:spec:1:spec:A:0".to_string();
        let plan = br#"{"attempt":1,"bind_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","dispatch_key":"card_key:spec:1:spec:A:0","execution_id":"exec-1","generation":1,"outcome":"succeeded","round":1,"schema":"patrol.spec.plan.v1","stage":"spec"}"#.to_vec();
        let payload = "{\"canonical\":true}".to_string();
        let origin = OriginV2 {
            effect_type: EFFECT_STRICT_V2.to_string(),
            dispatch_key: dk.clone(),
            outbox_id: "out-1".to_string(),
            execution_id: "exec-1".to_string(),
            card_id: "card-1".to_string(),
            snapshot_digest: "a".repeat(64),
            bind_digest: "b".repeat(64),
            payload_sha256: sha256_hex(payload.as_bytes()),
            expected_result_sha256: sha256_hex(&plan),
            expected_result: plan.clone(),
            kid: "v1:0000000000000000".to_string(),
            key_version: "v1".to_string(),
        };
        let content = encode_origin(&origin).unwrap();
        let artifact = NewArtifact {
            id: origin_artifact_id(&dk),
            execution_id: Some("exec-1".to_string()),
            card_id: "card-1".to_string(),
            kind: KIND_ORIGIN_V2.to_string(),
            digest: sha256_hex(&content),
            content,
            metadata: "{}".to_string(),
        };
        let payload_sha = sha256_hex(payload.as_bytes());
        (
            Fixture { root, state, store },
            dk,
            payload,
            payload_sha,
            artifact,
            sha256_hex(&plan),
            plan.into_iter().map(char::from).collect(),
        )
    }

    fn enqueue_fixture(fx: &Fixture, dk: &str, payload: &str, artifact: NewArtifact) {
        let dk_owned = dk.to_string();
        let payload = payload.to_string();
        let card_audit = audit("card.create", "card-1");
        let exec_audit = audit("execution.create", "exec-1");
        let origin_audit = audit("effect.origin", "out-1");
        fx.store
            .write(actor(), 100, move |txn| {
                let mut card = NewCard::new("card-1", "repo", "C-1", CardKind::Card);
                card.state = CardState::Running;
                card.stage = Some(Stage::Spec);
                card.workflow = Some("spec-multi-v1".to_string());
                txn.create_card(&card_audit, card)?;
                txn.create_execution(
                    &exec_audit,
                    NewExecution {
                        id: "exec-1".to_string(),
                        card_id: "card-1".to_string(),
                        stage: Stage::Spec,
                        slot: "A".to_string(),
                        harness: "fake-a".to_string(),
                        model: "fake".to_string(),
                        attempt: 1,
                        infra_retry: 0,
                        result_status: None,
                        candidate_sha: None,
                        state: ExecState::Intent,
                        dispatch_key: dk_owned.clone(),
                    },
                )?;
                txn.enqueue_strict_effect(
                    &origin_audit,
                    NewOutbox {
                        id: "out-1".to_string(),
                        dispatch_key: dk_owned,
                        effect_type: EFFECT_STRICT_V2.to_string(),
                        payload,
                    },
                    artifact,
                )?;
                Ok(())
            })
            .unwrap();
    }

    fn write_final(state: &std::path::Path, dispatch_key: &str, bytes: &[u8]) {
        let dir = state.join(EFFECTS_DIRNAME);
        if !dir.exists() {
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b.create(&dir).unwrap();
        }
        let path = dir.join(sha256_hex(dispatch_key.as_bytes()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        use std::io::Write;
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }

    #[test]
    fn strict_enqueue_is_atomic_and_all_legacy_mutators_reject_v2() {
        let (fx, dk, payload, _payload_sha, artifact, expected_sha, _plan) = setup("armed");
        // Enqueue with payload/outbox mismatch is rejected atomically.
        {
            let mut bad_artifact = artifact.clone();
            let mut bad_origin = decode_origin(&bad_artifact.content).unwrap();
            bad_origin.outbox_id = "out-wrong".to_string();
            let bad_content = encode_origin(&bad_origin).unwrap();
            bad_artifact.digest = sha256_hex(&bad_content);
            bad_artifact.content = bad_content;
            let payload_bad = payload.clone();
            let bad = fx.store.write(actor(), 100, move |txn| {
                txn.enqueue_strict_effect(
                    &audit("effect.origin", "out-1"),
                    NewOutbox {
                        id: "out-1".to_string(),
                        dispatch_key: "card_key:spec:1:spec:A:0".to_string(),
                        effect_type: EFFECT_STRICT_V2.to_string(),
                        payload: payload_bad,
                    },
                    bad_artifact,
                )
            });
            assert!(matches!(
                bad,
                Err(StoreError::Validation(_)) | Err(StoreError::Conflict(_))
            ));
            let view = fx.store.read_view().unwrap();
            assert!(view.outbox_by_dispatch_key(&dk).unwrap().is_none());
            assert!(view
                .artifact_meta(&origin_artifact_id(&dk))
                .unwrap()
                .is_none());
        }
        enqueue_fixture(&fx, &dk, &payload, artifact);
        let view = fx.store.read_view().unwrap();
        let outbox = view.outbox_by_dispatch_key(&dk).unwrap().unwrap();
        assert_eq!(outbox.status, OutboxStatus::Pending);
        assert_eq!(
            view.executions_by_card("card-1").unwrap()[0].state,
            ExecState::Intent
        );
        let metas = view.artifacts_for_execution("exec-1").unwrap();
        assert_eq!(metas.iter().filter(|m| m.kind == KIND_ORIGIN_V2).count(), 1);
        assert!(view
            .audit_entries()
            .unwrap()
            .iter()
            .any(|e| e.action == "effect.origin"));
        drop(view);

        // Generic enqueue rejects v2.
        let generic = fx.store.write(actor(), 100, move |txn| {
            txn.enqueue_outbox(
                &audit("legacy", "out-x"),
                NewOutbox {
                    id: "out-x".to_string(),
                    dispatch_key: "other".to_string(),
                    effect_type: EFFECT_STRICT_V2.to_string(),
                    payload: "{}".to_string(),
                },
            )
        });
        assert!(matches!(generic, Err(StoreError::Conflict(_))));
        // Generic claim_next never selects v2.
        let claimed_next = fx.store.write(actor(), 100, move |txn| {
            txn.claim_next_outbox(&audit("claim", "out-1"), "legacy-claim", 500)
        });
        assert!(matches!(claimed_next, Ok(None)));
        // Legacy direct claim/settle/cancel/mark/complete/fail/requeue reject v2.
        let outbox_id = "out-1".to_string();
        let claim_by_id = {
            let outbox_id = outbox_id.clone();
            fx.store.write(actor(), 100, move |txn| {
                txn.claim_outbox(&audit("claim", &outbox_id), &outbox_id, "legacy-claim", 500)
            })
        };
        assert!(matches!(claim_by_id, Err(StoreError::Conflict(_))));
        let dk1 = dk.clone();
        let settle = fx.store.write(actor(), 100, move |txn| {
            txn.settle_outbox(&audit("settle", &dk1), &dk1, None, "legacy")
        });
        assert!(matches!(settle, Err(StoreError::Conflict(_))));
        let dk2 = dk.clone();
        let cancel = fx.store.write(actor(), 100, move |txn| {
            txn.cancel_outbox(&audit("cancel", &dk2), &dk2, "legacy")
        });
        assert!(matches!(cancel, Err(StoreError::Conflict(_))));
        let dk3 = dk.clone();
        let mark = fx.store.write(actor(), 100, move |txn| {
            txn.mark_outbox_uncertain(&audit("uncertain", &dk3), &dk3, "legacy")
        });
        assert!(matches!(mark, Err(StoreError::Conflict(_))));

        // Strict claim works and legacy update_execution/requeue/complete/fail reject it.
        let claimed = fx
            .store
            .write(actor(), 100, move |txn| {
                txn.claim_strict_effect(&audit("claim", "out-1"), "out-1", "claim-1", 500)
            })
            .unwrap();
        assert_eq!(claimed.attempts, 1);
        let legacy_update = fx.store.write(actor(), 100, move |txn| {
            txn.update_execution(
                &audit("exec", "exec-1"),
                crate::model::ExecutionUpdate {
                    id: "exec-1".to_string(),
                    expected_state: ExecState::Creating,
                    state: ExecState::Provisioning,
                    result_status: None,
                    candidate_sha: None,
                },
            )
        });
        assert!(matches!(legacy_update, Err(StoreError::Conflict(_))));
        let dk5 = dk.clone();
        let legacy_requeue = fx.store.write(actor(), 100, move |txn| {
            txn.requeue_claimed_outbox(&audit("requeue", &dk5), &dk5, Some("claim-1"))
        });
        assert!(matches!(legacy_requeue, Err(StoreError::Conflict(_))));
        let dk6 = dk.clone();
        let legacy_complete = fx.store.write(actor(), 100, move |txn| {
            txn.complete_outbox(&audit("complete", &dk6), &dk6, "claim-1", "x")
        });
        assert!(matches!(legacy_complete, Err(StoreError::Conflict(_))));
        let dk7 = dk.clone();
        let legacy_fail = fx.store.write(actor(), 100, move |txn| {
            txn.fail_outbox(&audit("fail", &dk7), &dk7, "claim-1", "x")
        });
        assert!(matches!(legacy_fail, Err(StoreError::Conflict(_))));

        // Advance strict checkpoints and open window; a forged pre-existing final blocks open.
        let dk_adv = dk.clone();
        fx.store
            .write(actor(), 100, move |txn| {
                txn.advance_strict_execution(
                    &audit("step", "exec-1"),
                    &dk_adv,
                    "claim-1",
                    1,
                    ExecState::Creating,
                    ExecState::Provisioning,
                )?;
                txn.advance_strict_execution(
                    &audit("step", "exec-1"),
                    &dk_adv,
                    "claim-1",
                    1,
                    ExecState::Provisioning,
                    ExecState::Running,
                )?;
                Ok(())
            })
            .unwrap();
        write_final(&fx.state, &dk, b"forged");
        let dk_open = dk.clone();
        let expected = expected_sha.clone();
        let open_forged = fx.store.write(actor(), 100, move |txn| {
            txn.open_effect_window(&audit("window", "out-1"), &dk_open, "claim-1", 1, &expected)
        });
        assert!(matches!(open_forged, Err(StoreError::Conflict(_))));
        let view = fx.store.read_view().unwrap();
        assert!(!view
            .artifacts_for_execution("exec-1")
            .unwrap()
            .iter()
            .any(|m| m.kind == KIND_WINDOW_V2));
        drop(view);
        // Remove forged final and open legitimately; write expected ledger and confirm.
        fs::remove_file(
            fx.state
                .join(EFFECTS_DIRNAME)
                .join(sha256_hex(dk.as_bytes())),
        )
        .unwrap();
        let dk_open = dk.clone();
        let expected2 = expected_sha;
        fx.store
            .write(actor(), 100, move |txn| {
                txn.open_effect_window(
                    &audit("window", "out-1"),
                    &dk_open,
                    "claim-1",
                    1,
                    &expected2,
                )
            })
            .unwrap();
        let dk_ledger = dk.clone();
        let ledger_bytes = fx
            .store
            .write(actor(), 100, move |txn| {
                txn.strict_ledger_bytes(&dk_ledger, "claim-1", 1)
            })
            .unwrap();
        // A checksum-valid ledger with forged result bytes must be rejected by the strict method
        // even though codec framing/checksum are recomputed correctly.
        let mut forged_ledger = decode_ledger(&ledger_bytes).unwrap();
        let forged_result = br#"{"outcome":"blocked"}"#.to_vec();
        forged_ledger.result_sha256 = sha256_hex(&forged_result);
        forged_ledger.result = forged_result;
        let forged_bytes = encode_ledger(&forged_ledger).unwrap();
        write_final(&fx.state, &dk, &forged_bytes);
        let dk_forged = dk.clone();
        let forged_confirm = fx.store.write(actor(), 100, move |txn| {
            txn.confirm_strict_effect(&audit("confirmed", "out-1"), &dk_forged, "claim-1", 1)
        });
        assert!(matches!(forged_confirm, Err(StoreError::Conflict(_))));
        fs::remove_file(
            fx.state
                .join(EFFECTS_DIRNAME)
                .join(sha256_hex(dk.as_bytes())),
        )
        .unwrap();
        // Legacy mark_outbox_uncertain still rejects strict.
        let dk8 = dk.clone();
        let mark2 = fx.store.write(actor(), 100, move |txn| {
            txn.mark_outbox_uncertain(&audit("uncertain", &dk8), &dk8, "legacy")
        });
        assert!(matches!(mark2, Err(StoreError::Conflict(_))));
        write_final(&fx.state, &dk, &ledger_bytes);
        let dk_confirm = dk.clone();
        let confirm = fx
            .store
            .write(actor(), 100, move |txn| {
                txn.confirm_strict_effect(&audit("confirmed", "out-1"), &dk_confirm, "claim-1", 1)
            })
            .unwrap();
        assert_eq!(confirm.dispatch_key, dk);
        assert!(confirm.result.contains("\"outcome\":\"succeeded\""));
        let dk_settle = dk.clone();
        fx.store
            .write(actor(), 100, move |txn| {
                txn.settle_strict_execution_state(
                    &audit("engine.execution.settle", "exec-1"),
                    &dk_settle,
                    ExecState::Collecting,
                    ExecState::Accepted,
                    Some("succeeded"),
                )
            })
            .unwrap();
        let legacy_update_closed = fx.store.write(actor(), 100, move |txn| {
            txn.update_execution(
                &audit("exec", "exec-1"),
                crate::model::ExecutionUpdate {
                    id: "exec-1".to_string(),
                    expected_state: ExecState::Accepted,
                    state: ExecState::Failed,
                    result_status: None,
                    candidate_sha: None,
                },
            )
        });
        assert!(matches!(legacy_update_closed, Err(StoreError::Conflict(_))));
        let dk_resolve = dk.clone();
        let legacy_resolve = fx.store.write(actor(), 100, move |txn| {
            txn.resolve_uncertain(
                &audit("resolve", &dk_resolve),
                &dk_resolve,
                crate::model::OutboxResolution::Retry,
            )
        });
        assert!(matches!(legacy_resolve, Err(StoreError::Conflict(_))));
    }

    #[test]
    fn strict_retry_requires_never_opened_absence_lease_expiry_and_no_restore() {
        let (fx, dk, payload, _payload_sha, artifact, _expected_sha, _plan) = setup("retry");
        enqueue_fixture(&fx, &dk, &payload, artifact);
        let dk_adv = dk.clone();
        fx.store
            .write(actor(), 100, move |txn| {
                txn.claim_strict_effect(&audit("claim", "out-1"), "out-1", "claim-1", 500)?;
                txn.advance_strict_execution(
                    &audit("step", "exec-1"),
                    &dk_adv,
                    "claim-1",
                    1,
                    ExecState::Creating,
                    ExecState::Provisioning,
                )?;
                txn.advance_strict_execution(
                    &audit("step", "exec-1"),
                    &dk_adv,
                    "claim-1",
                    1,
                    ExecState::Provisioning,
                    ExecState::Running,
                )?;
                Ok(())
            })
            .unwrap();
        let bind_content = br#"{"generation":1,"round":1}"#.to_vec();
        let bind = NewArtifact {
            id: "bind-retry".to_string(),
            execution_id: Some("exec-1".to_string()),
            card_id: "card-1".to_string(),
            kind: "spec-execution-bind-v1".to_string(),
            digest: sha256_hex(&bind_content),
            content: bind_content,
            metadata: "{}".to_string(),
        };
        fx.store
            .write(actor(), 100, move |txn| {
                txn.insert_artifact(&audit("bind", "exec-1"), bind)?;
                Ok(())
            })
            .unwrap();
        // Mark uncertain before opening any window (never-opened positive, no final present).
        let dk_mark = dk.clone();
        fx.store
            .write(actor(), 150, move |txn| {
                txn.mark_strict_uncertain(
                    &audit("uncertain", "out-1"),
                    &dk_mark,
                    "operator_review",
                    Some("claim-1"),
                    Some(1),
                )
            })
            .unwrap();
        // Active historical lease is not enough for admin Retry.
        let dk_early = dk.clone();
        let active_lease = fx.store.write(actor(), 200, move |txn| {
            txn.resolve_strict_uncertain(
                &audit("effect.resolve.retry", "out-1"),
                &dk_early,
                StrictResolution::Retry,
                "verified absence",
            )
        });
        assert!(matches!(active_lease, Err(StoreError::Conflict(_))));

        // Restore quarantine forbids Retry even after lease expiry.
        let restore_audit = AuditRecord::new(
            "aud-restore-q",
            "effect.restore.quarantine",
            "installation",
            "quarantined",
        );
        fx.store
            .record_audit_event(actor(), 200, &restore_audit)
            .unwrap();
        let dk_restore = dk.clone();
        let restored_retry = fx.store.write(actor(), 1000, move |txn| {
            txn.resolve_strict_uncertain(
                &audit("effect.resolve.retry", "out-1"),
                &dk_restore,
                StrictResolution::Retry,
                "verified absence",
            )
        });
        assert!(matches!(restored_retry, Err(StoreError::Conflict(_))));
        // New strict enqueue is also blocked on the restored installation.
        let (fx2, dk2, payload2, _ps, artifact2, _es, _plan2) = setup("restore-enqueue");
        let restore_audit2 = AuditRecord::new(
            "aud-restore-q2",
            "effect.restore.quarantine",
            "installation",
            "quarantined",
        );
        fx2.store
            .record_audit_event(actor(), 200, &restore_audit2)
            .unwrap();
        let mut artifact2 = artifact2;
        let origin2 = decode_origin(&artifact2.content).unwrap();
        let extra = OriginV2 {
            dispatch_key: "card_key:spec:1:spec:B:0".to_string(),
            outbox_id: "out-2".to_string(),
            ..origin2
        };
        let content2 = encode_origin(&extra).unwrap();
        artifact2.content = content2.clone();
        artifact2.digest = sha256_hex(&content2);
        artifact2.id = origin_artifact_id("card_key:spec:1:spec:B:0");
        let enq = fx2.store.write(actor(), 200, move |txn| {
            let card_audit = audit("card.create", "card-1");
            let exec_audit = audit("execution.create", "exec-1");
            txn.create_card(&card_audit, {
                let mut card = NewCard::new("card-1", "repo", "C-1", CardKind::Card);
                card.state = CardState::Running;
                card.stage = Some(Stage::Spec);
                card.workflow = Some("spec-multi-v1".to_string());
                card
            })?;
            txn.create_execution(
                &exec_audit,
                NewExecution {
                    id: "exec-1".to_string(),
                    card_id: "card-1".to_string(),
                    stage: Stage::Spec,
                    slot: "B".to_string(),
                    harness: "fake-b".to_string(),
                    model: "fake".to_string(),
                    attempt: 1,
                    infra_retry: 0,
                    result_status: None,
                    candidate_sha: None,
                    state: ExecState::Intent,
                    dispatch_key: "card_key:spec:1:spec:B:0".to_string(),
                },
            )?;
            txn.enqueue_strict_effect(
                &audit("effect.origin", "out-2"),
                NewOutbox {
                    id: "out-2".to_string(),
                    dispatch_key: "card_key:spec:1:spec:B:0".to_string(),
                    effect_type: EFFECT_STRICT_V2.to_string(),
                    payload: payload2,
                },
                artifact2,
            )
        });
        assert!(matches!(enq, Err(StoreError::Conflict(_))));
        let _ = dk2;
    }

    fn ready_running(label: &str) -> (Fixture, String, String) {
        let (fx, dk, payload, _payload_sha, artifact, expected_sha, _plan) = setup(label);
        enqueue_fixture(&fx, &dk, &payload, artifact);
        let dk_adv = dk.clone();
        fx.store
            .write(actor(), 100, move |txn| {
                txn.claim_strict_effect(&audit("claim", "out-1"), "out-1", "claim-1", 500)?;
                txn.advance_strict_execution(
                    &audit("step", "exec-1"),
                    &dk_adv,
                    "claim-1",
                    1,
                    ExecState::Creating,
                    ExecState::Provisioning,
                )?;
                txn.advance_strict_execution(
                    &audit("step", "exec-1"),
                    &dk_adv,
                    "claim-1",
                    1,
                    ExecState::Provisioning,
                    ExecState::Running,
                )?;
                Ok(())
            })
            .unwrap();
        (fx, dk, expected_sha)
    }

    #[test]
    fn strict_cancel_requires_never_opened_and_real_absence() {
        // Open window (even with no ledger yet) blocks pre-publication cancel.
        let (fx, dk, expected) = ready_running("cancel-window");
        let dk_open = dk.clone();
        let exp = expected.clone();
        fx.store
            .write(actor(), 100, move |txn| {
                txn.open_effect_window(&audit("window", "out-1"), &dk_open, "claim-1", 1, &exp)
            })
            .unwrap();
        let dk_cancel = dk.clone();
        let canceled = fx.store.write(actor(), 100, move |txn| {
            txn.cancel_strict_before_publish(&audit("cancel", "out-1"), &dk_cancel)
        });
        assert!(matches!(canceled, Err(StoreError::Conflict(_))));
        let view = fx.store.read_view().unwrap();
        assert_eq!(
            view.outbox_by_dispatch_key(&dk).unwrap().unwrap().status,
            OutboxStatus::Claimed
        );
        assert_eq!(
            view.audit_entries()
                .unwrap()
                .iter()
                .filter(|e| e.action == "effect.cancel_before_publish")
                .count(),
            0
        );
        assert!(view
            .artifacts_for_execution("exec-1")
            .unwrap()
            .iter()
            .any(|m| m.kind == KIND_WINDOW_V2));
        drop(view);

        // A present final ledger (even with window still closed) blocks cancel.
        let (fx, dk, _) = ready_running("cancel-ledger");
        write_final(&fx.state, &dk, b"present-ledger");
        let dk_cancel = dk.clone();
        let canceled = fx.store.write(actor(), 100, move |txn| {
            txn.cancel_strict_before_publish(&audit("cancel", "out-1"), &dk_cancel)
        });
        assert!(matches!(canceled, Err(StoreError::Conflict(_))));
        let view = fx.store.read_view().unwrap();
        assert_eq!(
            view.outbox_by_dispatch_key(&dk).unwrap().unwrap().status,
            OutboxStatus::Claimed
        );
        drop(view);

        // Positive control: NeverOpened + real absence cancels without any final.
        let (fx, dk, _) = ready_running("cancel-clean");
        let dk_cancel = dk.clone();
        let outbox = fx
            .store
            .write(actor(), 100, move |txn| {
                txn.cancel_strict_before_publish(&audit("cancel", "out-1"), &dk_cancel)
            })
            .unwrap();
        assert_eq!(outbox.status, OutboxStatus::Done);
        assert_eq!(outbox.result.as_deref(), Some("cancelled_before_publish"));
        let view = fx.store.read_view().unwrap();
        assert_eq!(
            view.execution_by_dispatch_key(&dk).unwrap().unwrap().state,
            ExecState::Cancelled
        );
        assert_eq!(
            view.audit_entries()
                .unwrap()
                .iter()
                .filter(|e| e.action == "effect.cancel_before_publish")
                .count(),
            1
        );
    }

    #[test]
    fn strict_requeue_requires_never_opened_absence_and_no_window() {
        // Window open (no ledger): requeue is rejected even with expired lease.
        let (fx, dk, expected) = ready_running("requeue-window");
        let dk_open = dk.clone();
        fx.store
            .write(actor(), 100, move |txn| {
                txn.open_effect_window(&audit("window", "out-1"), &dk_open, "claim-1", 1, &expected)
            })
            .unwrap();
        let dk_req = dk.clone();
        let res = fx.store.write(actor(), 1000, move |txn| {
            txn.requeue_strict_pre_window(&audit("requeue", "out-1"), &dk_req, "claim-1", 1)
        });
        assert!(matches!(res, Err(StoreError::Conflict(_))));
        let view = fx.store.read_view().unwrap();
        assert_eq!(
            view.outbox_by_dispatch_key(&dk).unwrap().unwrap().status,
            OutboxStatus::Claimed
        );
        drop(view);

        // Final ledger present without window: requeue is rejected.
        let (fx, dk, _) = ready_running("requeue-ledger");
        write_final(&fx.state, &dk, b"present-ledger");
        let dk_req = dk.clone();
        let res = fx.store.write(actor(), 1000, move |txn| {
            txn.requeue_strict_pre_window(&audit("requeue", "out-1"), &dk_req, "claim-1", 1)
        });
        assert!(matches!(res, Err(StoreError::Conflict(_))));
        let view = fx.store.read_view().unwrap();
        assert_eq!(
            view.outbox_by_dispatch_key(&dk).unwrap().unwrap().status,
            OutboxStatus::Claimed
        );
        drop(view);

        // Positive control: NeverOpened + absence + expired lease requeues same key/fence+1.
        let (fx, dk, _) = ready_running("requeue-clean");
        let dk_req = dk.clone();
        let outbox = fx
            .store
            .write(actor(), 1000, move |txn| {
                txn.requeue_strict_pre_window(&audit("requeue", "out-1"), &dk_req, "claim-1", 1)
            })
            .unwrap();
        assert_eq!(outbox.status, OutboxStatus::Pending);
        assert_eq!(outbox.claim_id, None);
        assert_eq!(outbox.attempts, 2);
        let view = fx.store.read_view().unwrap();
        assert_eq!(
            view.execution_by_dispatch_key(&dk).unwrap().unwrap().state,
            ExecState::Intent
        );
        assert_eq!(
            view.audit_entries()
                .unwrap()
                .iter()
                .filter(|e| e.action == "effect.requeue")
                .count(),
            1
        );
    }

    #[test]
    fn strict_retry_rejects_decision_and_multiple_uncertain() {
        // Decision/reveal for the current round blocks Retry even on a blocked card.
        let (fx, dk, _) = ready_running("retry-decision");
        let bind_content = br#"{"generation":1,"round":1}"#.to_vec();
        let bind = NewArtifact {
            id: "bind-1".to_string(),
            execution_id: Some("exec-1".to_string()),
            card_id: "card-1".to_string(),
            kind: "spec-execution-bind-v1".to_string(),
            digest: sha256_hex(&bind_content),
            content: bind_content,
            metadata: "{}".to_string(),
        };
        fx.store
            .write(actor(), 100, move |txn| {
                txn.insert_artifact(&audit("bind", "exec-1"), bind)?;
                Ok(())
            })
            .unwrap();
        let dk_mark = dk.clone();
        fx.store
            .write(actor(), 150, move |txn| {
                txn.mark_strict_uncertain(
                    &audit("uncertain", "out-1"),
                    &dk_mark,
                    "operator_review",
                    Some("claim-1"),
                    Some(1),
                )
            })
            .unwrap();
        let decision_content = br#"{"generation":1,"round":1}"#.to_vec();
        let decision = NewArtifact {
            id: "decision-1".to_string(),
            execution_id: None,
            card_id: "card-1".to_string(),
            kind: "spec-decision-v1".to_string(),
            digest: sha256_hex(&decision_content),
            content: decision_content,
            metadata: "{}".to_string(),
        };
        fx.store
            .write(actor(), 160, move |txn| {
                txn.insert_artifact(&audit("decision", "card-1"), decision)?;
                Ok(())
            })
            .unwrap();
        let dk_retry = dk.clone();
        let res = fx.store.write(actor(), 2000, move |txn| {
            txn.resolve_strict_uncertain(
                &audit("retry", "out-1"),
                &dk_retry,
                StrictResolution::Retry,
                "verified pre-window absence",
            )
        });
        assert!(matches!(res, Err(StoreError::Conflict(_))));
        let view = fx.store.read_view().unwrap();
        assert_eq!(
            view.outbox_by_dispatch_key(&dk).unwrap().unwrap().status,
            OutboxStatus::Uncertain
        );
        assert_eq!(
            view.card_by_id("card-1").unwrap().unwrap().state,
            CardState::Blocked
        );
        drop(view);

        // A second strict uncertain on the same card blocks Retry (not the sole blocked cause).
        let (fx, dk, _) = ready_running("retry-multi");
        let bind_content = br#"{"generation":1,"round":1}"#.to_vec();
        let bind = NewArtifact {
            id: "bind-multi".to_string(),
            execution_id: Some("exec-1".to_string()),
            card_id: "card-1".to_string(),
            kind: "spec-execution-bind-v1".to_string(),
            digest: sha256_hex(&bind_content),
            content: bind_content,
            metadata: "{}".to_string(),
        };
        fx.store
            .write(actor(), 100, move |txn| {
                txn.insert_artifact(&audit("bind", "exec-1"), bind)?;
                Ok(())
            })
            .unwrap();
        let origin_bytes = {
            let view = fx.store.read_view().unwrap();
            view.artifact_content(&origin_artifact_id(&dk))
                .unwrap()
                .unwrap()
        };
        let origin1 = decode_origin(&origin_bytes).unwrap();
        let dk2 = "card_key:spec:1:spec:B:0".to_string();
        let plan2 = br#"{"outcome":"succeeded"}"#.to_vec();
        let payload2 = "{\"second\":true}".to_string();
        let origin2 = OriginV2 {
            effect_type: EFFECT_STRICT_V2.to_string(),
            dispatch_key: dk2.clone(),
            outbox_id: "out-2".to_string(),
            execution_id: "exec-2".to_string(),
            card_id: "card-1".to_string(),
            snapshot_digest: origin1.snapshot_digest.clone(),
            bind_digest: origin1.bind_digest.clone(),
            payload_sha256: sha256_hex(payload2.as_bytes()),
            expected_result_sha256: sha256_hex(&plan2),
            expected_result: plan2,
            kid: origin1.kid.clone(),
            key_version: "v1".to_string(),
        };
        let content2 = encode_origin(&origin2).unwrap();
        let artifact2 = NewArtifact {
            id: origin_artifact_id(&dk2),
            execution_id: Some("exec-2".to_string()),
            card_id: "card-1".to_string(),
            kind: KIND_ORIGIN_V2.to_string(),
            digest: sha256_hex(&content2),
            content: content2,
            metadata: "{}".to_string(),
        };
        let dk2_owned = dk2.clone();
        fx.store
            .write(actor(), 100, move |txn| {
                txn.create_execution(
                    &audit("execution.create", "exec-2"),
                    NewExecution {
                        id: "exec-2".to_string(),
                        card_id: "card-1".to_string(),
                        stage: Stage::Spec,
                        slot: "B".to_string(),
                        harness: "fake-b".to_string(),
                        model: "fake".to_string(),
                        attempt: 1,
                        infra_retry: 0,
                        result_status: None,
                        candidate_sha: None,
                        state: ExecState::Intent,
                        dispatch_key: dk2_owned.clone(),
                    },
                )?;
                txn.enqueue_strict_effect(
                    &audit("effect.origin", "out-2"),
                    NewOutbox {
                        id: "out-2".to_string(),
                        dispatch_key: dk2_owned.clone(),
                        effect_type: EFFECT_STRICT_V2.to_string(),
                        payload: payload2,
                    },
                    artifact2,
                )?;
                txn.mark_strict_uncertain(
                    &audit("uncertain", "out-2"),
                    &dk2_owned,
                    "operator_review",
                    None,
                    Some(0),
                )?;
                Ok(())
            })
            .unwrap();
        let dk_mark = dk.clone();
        fx.store
            .write(actor(), 150, move |txn| {
                txn.mark_strict_uncertain(
                    &audit("uncertain", "out-1"),
                    &dk_mark,
                    "operator_review",
                    Some("claim-1"),
                    Some(1),
                )
            })
            .unwrap();
        let dk_retry = dk.clone();
        let res = fx.store.write(actor(), 2000, move |txn| {
            txn.resolve_strict_uncertain(
                &audit("retry-multi", "out-1"),
                &dk_retry,
                StrictResolution::Retry,
                "verified pre-window absence",
            )
        });
        assert!(matches!(res, Err(StoreError::Conflict(_))));
        let view = fx.store.read_view().unwrap();
        let count = view
            .executions_by_card("card-1")
            .unwrap()
            .into_iter()
            .filter(|e| {
                view.outbox_by_dispatch_key(&e.dispatch_key)
                    .unwrap()
                    .is_some_and(|o| o.status == OutboxStatus::Uncertain)
            })
            .count();
        assert_eq!(count, 2);
    }

    #[test]
    fn generic_insert_artifact_rejects_effect_marker_kinds() {
        let (fx, dk, payload, _ps, artifact, _es, _plan) = setup("artifact-gate");
        enqueue_fixture(&fx, &dk, &payload, artifact);
        let origin_count = fx
            .store
            .read_view()
            .unwrap()
            .artifacts_for_execution("exec-1")
            .unwrap()
            .len();
        for (kind, id) in [
            ("effect-origin-v2", "forged-origin"),
            ("effect-window-v2", "forged-window"),
            ("effect-proof-v2", "forged-proof"),
        ] {
            let content = b"forged-effect-marker".to_vec();
            let digest = sha256_hex(&content);
            let forged = NewArtifact {
                id: id.to_string(),
                execution_id: Some("exec-1".to_string()),
                card_id: "card-1".to_string(),
                kind: kind.to_string(),
                digest,
                content,
                metadata: "{}".to_string(),
            };
            let result = fx.store.write(actor(), 100, move |txn| {
                txn.insert_artifact(&audit("forge", id), forged)
            });
            assert!(
                matches!(result, Err(StoreError::Validation(_))),
                "{kind} must be rejected via generic insert_artifact"
            );
        }
        let view = fx.store.read_view().unwrap();
        assert_eq!(
            view.artifacts_for_execution("exec-1").unwrap().len(),
            origin_count
        );
    }
}
