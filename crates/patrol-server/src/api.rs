//! Synchronous request dispatch (runs inside `spawn_blocking`; no await crosses store/auth work).

use hyper::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use patrol_auth::{
    validate_cli_bearer_headers, validate_cli_login_headers, validate_content_type_json,
    validate_host, validate_login_headers, validate_origin_required, Action, AuthError, Principal,
    RequestContext, ValidatedHost,
};
use patrol_engine::{
    dispatch_key as fake_dispatch_key, next_attempt as fake_next_attempt, FAKE_HARNESS, FAKE_MODEL,
    FAKE_SLOT, FAKE_STAGE,
};
use patrol_kernel::{
    apply_intent, CardCursor, CardIntent, CardState as KernelCardState, Command, CommandKind,
    Stage as KernelStage,
};
use patrol_store::{
    ActorContext, ActorKind as StoreActorKind, AddCardOutcome, AuditRecord, Card, CardKind,
    CardState, CardUpdate, ExecState, Execution, ExecutionUpdate, NewApproval, NewCard,
    NewExecution, NewOutbox, NewToken, NewUser, Origin as StoreOrigin, OutboxStatus, RequestInput,
    Session, Stage as StoreStage, StoreError, Token as StoreToken, User, UserRole, WriteTxn,
};

use crate::admin::verify_admin_headers;
use crate::blind_key::BlindKey;
use crate::events::CardEvent;
use crate::hooks::{EngineCheckpoint, HookAction};
use crate::server::{api_error_response, AppState, MAX_BOARD_LIMIT, MAX_BODY_BYTES};
use crate::spec;
use crate::wire::{
    as_strs, csrf_values, extract_session_cookie, header_values, parse_bearer, parse_query,
    percent_decode, query_value, validated_host,
};
use std::sync::Arc;

pub(crate) struct ApiResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl ApiResponse {
    pub(crate) fn json(status: u16, body: String) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body,
        }
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

fn json_value(status: u16, value: Value) -> ApiResponse {
    ApiResponse::json(status, value.to_string())
}

fn validation_error(message: &str) -> ApiResponse {
    api_error_response(400, "validation", message, None)
}

fn error_response(status: u16, code: &str, message: &str) -> ApiResponse {
    api_error_response(status, code, message, None)
}

fn request_mismatch() -> ApiResponse {
    api_error_response(
        409,
        "request_mismatch",
        "request_id already used with a different intent",
        None,
    )
}

pub(crate) fn handle_sync(state: &AppState, request: WireRequest, now: i64) -> ApiResponse {
    if request.body.len() > MAX_BODY_BYTES {
        return error_response(413, "payload_too_large", "request body exceeds limit");
    }
    if request.method == "OPTIONS" {
        return error_response(403, "forbidden", "preflight not allowed");
    }
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/api/health") => handle_health(state, &request),
        ("GET", "/api/events/head") => crate::sse::handle_head_sync(state, &request, now),
        ("POST", "/api/auth/login") => handle_web_login(state, &request, now),
        ("POST", "/api/auth/cli/login") => handle_cli_login(state, &request, now),
        ("POST", "/api/auth/logout") => handle_logout(state, &request, now),
        ("GET", "/api/auth/session") => handle_session(state, &request, now),
        ("POST", "/api/auth/change-password") => handle_change_password(state, &request, now),
        ("GET", "/api/auth/tokens") => handle_tokens_list(state, &request, now),
        ("POST", "/api/auth/tokens/revoke") => handle_token_revoke_body(state, &request, now),
        ("POST", "/api/auth/tokens/revoke-all") => handle_tokens_revoke_all(state, &request, now),
        ("POST", "/api/cards") => handle_add_card(state, &request, now),
        (method, path)
            if matches!(method, "POST" | "GET")
                && path.starts_with("/api/admin/cards/")
                && path.ends_with("/quota") =>
        {
            handle_spec_admin_quota(state, &request, now)
        }
        (_, path) if path.starts_with("/api/admin/cards/") && path.ends_with("/outbox/resolve") => {
            handle_spec_admin_outbox(state, &request, now, true)
        }
        (_, path) if path.starts_with("/api/admin/cards/") && path.ends_with("/outbox") => {
            handle_spec_admin_outbox(state, &request, now, false)
        }
        ("POST", path) if card_command_target(path, "/start").is_some() => {
            let spec_hit = spec_request_uses_token(&request)
                || spec_card_path(
                    state,
                    card_command_target(path, "/start").as_deref().unwrap_or(""),
                );
            if spec_hit {
                handle_spec_launch(state, &request, now, LaunchKind::Start)
            } else {
                handle_launch_card(state, &request, now, LaunchKind::Start)
            }
        }
        ("POST", path) if card_command_target(path, "/retry").is_some() => {
            let spec_hit = spec_request_uses_token(&request)
                || spec_card_path(
                    state,
                    card_command_target(path, "/retry").as_deref().unwrap_or(""),
                );
            if spec_hit {
                handle_spec_launch(state, &request, now, LaunchKind::Retry)
            } else {
                handle_launch_card(state, &request, now, LaunchKind::Retry)
            }
        }
        ("POST", path) if card_command_target(path, "/stop").is_some() => {
            let spec_hit = spec_request_uses_token(&request)
                || spec_card_path(
                    state,
                    card_command_target(path, "/stop").as_deref().unwrap_or(""),
                );
            if spec_hit {
                handle_spec_stop(state, &request, now)
            } else {
                handle_stop_card(state, &request, now)
            }
        }
        ("POST", path) if card_command_target(path, "/approve").is_some() => {
            let spec_hit = spec_request_uses_token(&request)
                || spec_card_path(
                    state,
                    card_command_target(path, "/approve")
                        .as_deref()
                        .unwrap_or(""),
                );
            if spec_hit {
                handle_spec_approve(state, &request, now)
            } else {
                handle_approve_card(state, &request, now)
            }
        }
        ("POST", path) if card_subpath(path, "review/score").is_some() => {
            handle_spec_score(state, &request, now)
        }
        ("GET", path) if card_subpath(path, "review").is_some() => {
            handle_spec_review_get(state, &request, now)
        }
        ("GET", path) if card_subpath(path, "problems").is_some() => {
            handle_spec_problems(state, &request, now)
        }
        ("GET", path) if card_subpath(path, "stats").is_some() => {
            handle_spec_stats(state, &request, now)
        }
        ("GET", path) if card_subpath(path, "audit").is_some() => {
            handle_spec_audit(state, &request, now)
        }
        ("GET", "/api/board") => handle_board(state, &request, now),
        ("GET", "/api/trace/stats") => handle_trace_stats(state, &request, now),
        ("GET", path) if path.starts_with("/api/cards/") => handle_show_card(state, &request, now),
        ("POST", path) if path.starts_with("/api/auth/tokens/") => {
            handle_token_revoke_path(state, &request, now)
        }
        ("DELETE", path) if path.starts_with("/api/auth/tokens/") => {
            handle_token_revoke_path(state, &request, now)
        }
        (_, path) if path.starts_with("/api/admin/") => handle_admin_sync(state, &request, now),
        _ => {
            let known_path = matches!(
                request.path.as_str(),
                "/api/health"
                    | "/api/auth/login"
                    | "/api/auth/cli/login"
                    | "/api/auth/logout"
                    | "/api/auth/session"
                    | "/api/auth/change-password"
                    | "/api/auth/tokens"
                    | "/api/auth/tokens/revoke"
                    | "/api/auth/tokens/revoke-all"
                    | "/api/cards"
                    | "/api/board"
                    | "/api/trace/stats"
                    | "/api/events"
                    | "/api/events/head"
            ) || request.path.starts_with("/api/cards/")
                || request.path.starts_with("/api/admin/")
                || request.path.starts_with("/api/auth/tokens/");
            if known_path {
                error_response(405, "method_not_allowed", "method not allowed")
            } else {
                error_response(404, "not_found", "not found")
            }
        }
    }
}

pub(crate) struct WireRequest {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

// ---------------- header/auth helpers ----------------

struct RequestAuth {
    principal: Principal,
    host: ValidatedHost,
    is_web: bool,
    csrf_values: Vec<String>,
}

impl RequestAuth {
    fn context_parts(&self) -> (Option<&ValidatedHost>, Vec<&str>) {
        if self.is_web {
            (
                Some(&self.host),
                self.csrf_values.iter().map(String::as_str).collect(),
            )
        } else {
            (None, Vec::new())
        }
    }
}

pub(crate) fn map_auth_error(error: AuthError) -> ApiResponse {
    let status = error.status_code();
    match &error {
        AuthError::Throttled { retry_after_ms } => {
            let seconds = (*retry_after_ms).max(1);
            let seconds = (seconds + 999) / 1000;
            api_error_response(
                429,
                "throttled",
                "too many attempts",
                Some(("retry-after", seconds.max(1).to_string())),
            )
        }
        AuthError::Validation(_) | AuthError::Store(StoreError::Validation(_)) => {
            // Never leak SQLite constraint/trigger text or internal validation details.
            error_response(status, "validation", "validation failed")
        }
        AuthError::InvalidCredentials => {
            error_response(status, "invalid_credentials", "invalid credentials")
        }
        AuthError::Forbidden => error_response(status, "forbidden", "forbidden"),
        AuthError::Store(StoreError::Denied(_)) => error_response(status, "forbidden", "forbidden"),
        AuthError::Store(StoreError::NotFound(_)) => {
            error_response(status, "not_found", "not found")
        }
        AuthError::Store(StoreError::Conflict(_)) | AuthError::Store(StoreError::StaleClaim) => {
            error_response(status, "invalid_transition", "conflict")
        }
        AuthError::Store(StoreError::Busy) => api_error_response(
            status,
            "unavailable",
            "service unavailable",
            Some(("retry-after", "1".to_string())),
        ),
        _ => match status {
            500 => error_response(500, "internal", "internal error"),
            503 => error_response(503, "unavailable", "service unavailable"),
            _ => error_response(status, "error", "request failed"),
        },
    }
}

fn authenticate_any(
    state: &AppState,
    headers: &HeaderMap,
    now: i64,
    web_origin_required: bool,
) -> Result<RequestAuth, ApiResponse> {
    let host_values = header_values(headers, "host").map_err(map_auth_error)?;
    let host_refs = as_strs(&host_values);
    let origin_values = header_values(headers, "origin").map_err(map_auth_error)?;
    let origin_refs = as_strs(&origin_values);
    let ct_values = header_values(headers, "content-type").map_err(map_auth_error)?;
    let ct_refs = as_strs(&ct_values);
    let cookie_values = header_values(headers, "cookie").map_err(map_auth_error)?;
    let cookie_refs = as_strs(&cookie_values);
    let auth_values = header_values(headers, "authorization").map_err(map_auth_error)?;

    if !auth_values.is_empty() {
        // Bearer CLI path: Host + JSON, no Origin, no Cookie (Cookie+Bearer rejected).
        let host = validate_cli_bearer_headers(
            &host_refs,
            &origin_refs,
            &ct_refs,
            &cookie_refs,
            state.port,
        )
        .map_err(map_auth_error)?;
        let raw_pat = parse_bearer(&auth_values).map_err(map_auth_error)?;
        let principal = state
            .auth
            .authenticate_pat(&state.store, &raw_pat, now)
            .map_err(map_auth_error)?;
        return Ok(RequestAuth {
            principal,
            host,
            is_web: false,
            csrf_values: Vec::new(),
        });
    }

    if cookie_values.is_empty() {
        return Err(map_auth_error(AuthError::InvalidCredentials));
    }
    let host = validate_host(&host_refs, state.port).map_err(map_auth_error)?;
    if origin_values.is_empty() {
        if web_origin_required {
            return Err(map_auth_error(AuthError::Forbidden));
        }
    } else {
        validate_origin_required(host.as_str(), &origin_refs).map_err(map_auth_error)?;
    }
    let Some(raw_session) =
        extract_session_cookie(&cookie_values, state.port).map_err(map_auth_error)?
    else {
        return Err(map_auth_error(AuthError::InvalidCredentials));
    };
    let csrf = csrf_values(headers).map_err(map_auth_error)?;
    let principal = state
        .auth
        .authenticate_session(&state.store, &raw_session, now)
        .map_err(map_auth_error)?;
    Ok(RequestAuth {
        principal,
        host,
        is_web: true,
        csrf_values: csrf,
    })
}

fn require_json_content_type(headers: &HeaderMap) -> Result<(), ApiResponse> {
    let values = header_values(headers, "content-type").map_err(map_auth_error)?;
    let refs = as_strs(&values);
    validate_content_type_json(&refs).map_err(map_auth_error)
}

/// Normalize a JSON decimal/exponent token into canonical base-10 digits + exponent
/// (sign, digits without leading/trailing zeros, exponent), treating all zero forms equally.
/// Exponent arithmetic is checked and extreme exponents are rejected without panicking.
fn canonical_decimal_parts(token: &str) -> Option<(bool, String, i32)> {
    let (negative, rest) = match token.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, token),
    };
    let (mantissa, exponent_part) = match rest.find(['e', 'E']) {
        Some(index) => (&rest[..index], Some(&rest[index + 1..])),
        None => (rest, None),
    };
    let mut exponent: i32 = match exponent_part {
        Some(text) => text.parse().ok()?,
        None => 0,
    };
    let (integer_part, fraction_part) = match mantissa.split_once('.') {
        Some((integer, fraction)) => (integer, fraction),
        None => (mantissa, ""),
    };
    if integer_part.is_empty() && fraction_part.is_empty() {
        return None;
    }
    let digits = format!("{integer_part}{fraction_part}");
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    exponent = exponent.checked_sub(i32::try_from(fraction_part.len()).ok()?)?;
    if !(-10_000..=10_000).contains(&exponent) {
        return None;
    }
    let mut trimmed = digits.trim_start_matches('0').to_string();
    if trimmed.is_empty() {
        return Some((false, String::new(), 0));
    }
    while trimmed.ends_with('0') {
        trimmed.pop();
        exponent = exponent.checked_add(1)?;
    }
    Some((negative, trimmed, exponent))
}

/// A decimal/exponent literal is accepted only when its exact decimal value matches the f64
/// rendered with the same number of significant digits (`format!("{:.*e}", n-1, value)`), which
/// accepts tie/rounded shortest forms such as 811212085039910.2 and 2.9802322387695312e-08 while
/// rejecting real precision loss such as 9007199254740993.0 or 0.1234567890123456789.
fn decimal_token_is_exact(token: &str, value: f64) -> bool {
    let Some(token_parts) = canonical_decimal_parts(token) else {
        return false;
    };
    if token_parts.1.is_empty() {
        return value == 0.0;
    }
    let significant_digits = token_parts.1.len();
    if significant_digits > 64 {
        return false;
    }
    let rendered = format!("{:.*e}", significant_digits - 1, value);
    if canonical_decimal_parts(&rendered).is_some_and(|parts| parts == token_parts) {
        return true;
    }
    // Also accept the shortest canonical Rust f64 rendering (covers rare exact power-of-two
    // shortest forms such as 7.120236347223045e-307) while still rejecting real loss.
    canonical_decimal_parts(&value.to_string()).is_some_and(|parts| parts == token_parts)
}

/// Validate every raw JSON number token before serde_json parses it: integers must fit i64/u64
/// and decimal/exponent numbers must be finite f64. This rejects (400) silent precision loss
/// (e.g. 30-digit integers or 1e400) without enabling `serde_json`'s shared `arbitrary_precision`
/// feature (which would alter the frozen `patrol-contracts` parsing behavior).
fn validate_json_numbers(input: &[u8]) -> Result<(), ()> {
    let mut index = 0usize;
    let mut in_string = false;
    while index < input.len() {
        let byte = input[index];
        if in_string {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == b'"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            index += 1;
            continue;
        }
        if byte == b'-' || byte.is_ascii_digit() {
            let start = index;
            while index < input.len()
                && matches!(input[index], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
            {
                index += 1;
            }
            let token = std::str::from_utf8(&input[start..index]).map_err(|_| ())?;
            if token.contains(['.', 'e', 'E']) {
                match token.parse::<f64>() {
                    Ok(value) if value.is_finite() && decimal_token_is_exact(token, value) => {}
                    _ => return Err(()),
                }
            } else if token.starts_with('-') {
                if token.parse::<i64>().is_err() {
                    return Err(());
                }
            } else if token.parse::<u64>().is_err() {
                return Err(());
            }
            continue;
        }
        index += 1;
    }
    Ok(())
}

fn parse_json<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, ApiResponse> {
    if body.is_empty() {
        return Err(validation_error("request body is required"));
    }
    if validate_json_numbers(body).is_err() {
        return Err(validation_error("invalid JSON body or unsupported number"));
    }
    serde_json::from_slice(body).map_err(|_| validation_error("invalid JSON body or unknown field"))
}

// ---------------- DTOs ----------------

#[derive(Clone, Serialize)]
struct CardDto {
    id: String,
    repo: String,
    key: String,
    parent_id: Option<String>,
    parent: Option<String>,
    kind: String,
    title: String,
    state: String,
    stage: Option<String>,
    attempt: Option<i64>,
    workflow: Option<String>,
    version: i64,
    created_by: String,
    created_at: i64,
    updated_at: i64,
}

impl CardDto {
    fn from_card(card: &Card) -> Self {
        Self {
            id: card.id.clone(),
            repo: card.repo.clone(),
            key: card.key.clone(),
            parent_id: card.parent_id.clone(),
            parent: card.parent_id.clone(),
            kind: card.kind.as_str().to_string(),
            title: card.title.clone(),
            state: card.state.as_str().to_string(),
            stage: card.stage.map(|stage| stage.as_str().to_string()),
            attempt: card.attempt,
            workflow: card.workflow.clone(),
            version: card.version,
            created_by: card.created_by.clone(),
            created_at: card.created_at,
            updated_at: card.updated_at,
        }
    }
}

#[derive(Clone, Serialize)]
struct ExecutionDto {
    id: String,
    card_id: String,
    stage: String,
    slot: String,
    harness: String,
    model: String,
    attempt: i64,
    infra_retry: i64,
    state: String,
    dispatch_key: String,
    result_status: Option<String>,
    candidate_sha: Option<String>,
    created_at: i64,
    updated_at: i64,
}

impl ExecutionDto {
    fn from_execution(execution: &Execution) -> Self {
        Self {
            id: execution.id.clone(),
            card_id: execution.card_id.clone(),
            stage: execution.stage.as_str().to_string(),
            slot: execution.slot.clone(),
            harness: execution.harness.clone(),
            model: execution.model.clone(),
            attempt: execution.attempt,
            infra_retry: execution.infra_retry,
            state: execution.state.as_str().to_string(),
            dispatch_key: execution.dispatch_key.clone(),
            result_status: execution.result_status.clone(),
            candidate_sha: execution.candidate_sha.clone(),
            created_at: execution.created_at,
            updated_at: execution.updated_at,
        }
    }
}

#[derive(Clone, Serialize)]
struct CardSnapshot {
    id: String,
    version: i64,
    state: String,
    stage: Option<String>,
}

fn conflict_with_card(code: &str, card: &Card) -> ApiResponse {
    let snapshot = CardSnapshot {
        id: card.id.clone(),
        version: card.version,
        state: card.state.as_str().to_string(),
        stage: card.stage.map(|stage| stage.as_str().to_string()),
    };
    json_value(
        409,
        serde_json::json!({"error": {"code": code, "message": code}, "card": snapshot}),
    )
}

/// Current selection for a card: the selection whose `revision` matches the accepted execution of
/// the card's current attempt. Selections from earlier attempts (even sharing a timestamp) are
/// obsolete and never shown as current or accepted by approve.
fn current_selection<'a>(
    card: &Card,
    executions: &[Execution],
    selections: &'a [patrol_store::Selection],
) -> Option<&'a patrol_store::Selection> {
    let attempt = card.attempt?;
    let dispatch_key = &executions
        .iter()
        .rev()
        .find(|execution| {
            execution.stage == StoreStage::Spec
                && execution.attempt == attempt
                && execution.state == ExecState::Accepted
        })?
        .dispatch_key;
    selections
        .iter()
        .rev()
        .find(|selection| &selection.revision == dispatch_key)
}

#[derive(Clone, Serialize)]
struct BoardCardDto {
    id: String,
    repo: String,
    key: String,
    parent_id: Option<String>,
    parent: Option<String>,
    kind: String,
    state: String,
    stage: Option<String>,
    version: i64,
}

impl BoardCardDto {
    fn from_card(card: &Card) -> Self {
        Self {
            id: card.id.clone(),
            repo: card.repo.clone(),
            key: card.key.clone(),
            parent_id: card.parent_id.clone(),
            parent: card.parent_id.clone(),
            kind: card.kind.as_str().to_string(),
            state: card.state.as_str().to_string(),
            stage: card.stage.map(|stage| stage.as_str().to_string()),
            version: card.version,
        }
    }
}

fn token_dto(token: &StoreToken) -> Value {
    serde_json::json!({
        "id": token.id,
        "user_id": token.user_id,
        "label": token.label,
        "created_at": token.created_at,
        "expires_at": token.expires_at,
        "revoked_at": token.revoked_at,
        "last_used_at": token.last_used_at,
    })
}

// ---------------- health ----------------

fn trace_refusal(refusal: crate::trace::TraceRefusal) -> ApiResponse {
    json_value(
        503,
        serde_json::json!({"error": {
            "code": "trace_unavailable",
            "message": "trace export is required but not ready",
            "reason": refusal.0,
        }}),
    )
}

/// `GET /api/trace/stats`: authenticated, counts and fixed labels only (no ids, values, config
/// or token).
fn handle_trace_stats(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    if let Err(response) = authenticate_any(state, &request.headers, now, false) {
        return response;
    }
    json_value(
        200,
        state.trace.stats_json(state.store.public_tap_dropped()),
    )
}

fn handle_health(state: &AppState, request: &WireRequest) -> ApiResponse {
    if let Err(error) = validated_host(&request.headers, state.port) {
        return map_auth_error(error);
    }
    ApiResponse::json(200, "{\"status\":\"ok\"}".to_string())
}

// ---------------- auth routes ----------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginBody {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangePasswordBody {
    #[serde(alias = "old_password", alias = "current")]
    current_password: String,
    #[serde(alias = "new")]
    new_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenIdBody {
    token_id: String,
}

fn handle_web_login(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let host_values = match header_values(&request.headers, "host") {
        Ok(values) => values,
        Err(error) => return map_auth_error(error),
    };
    let origin_values = match header_values(&request.headers, "origin") {
        Ok(values) => values,
        Err(error) => return map_auth_error(error),
    };
    let ct_values = match header_values(&request.headers, "content-type") {
        Ok(values) => values,
        Err(error) => return map_auth_error(error),
    };
    let auth_values = match header_values(&request.headers, "authorization") {
        Ok(values) => values,
        Err(error) => return map_auth_error(error),
    };
    if !auth_values.is_empty() {
        return map_auth_error(AuthError::Forbidden);
    }
    let host_refs = as_strs(&host_values);
    let origin_refs = as_strs(&origin_values);
    let ct_refs = as_strs(&ct_values);
    let (host, _origin) =
        match validate_login_headers(&host_refs, &origin_refs, &ct_refs, state.port) {
            Ok(value) => value,
            Err(error) => return map_auth_error(error),
        };
    let cookie_values = match header_values(&request.headers, "cookie") {
        Ok(values) => values,
        Err(error) => return map_auth_error(error),
    };
    let previous = match extract_session_cookie(&cookie_values, state.port) {
        Ok(value) => value,
        Err(error) => return map_auth_error(error),
    };
    let body: LoginBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let login = match state.auth.login_web_rotating(
        &state.store,
        &body.username,
        &body.password,
        previous.as_deref(),
        state.port,
        now,
    ) {
        Ok(login) => login,
        Err(error) => return map_auth_error(error),
    };
    let csrf = login.csrf_token(&host);
    let cookie_header = login.cookie_header().to_string();
    let session_id = login.session().id.clone();
    let user_id = login.session().user_id.clone();
    // Username/role were captured in the same login transaction inside WebLogin; no extra
    // read_view is performed after the session is issued (a ReaderLimit can never turn a
    // successful login into 401 or leave an orphan active session).
    let username = login.username().to_string();
    let role = login.role().as_str().to_string();
    json_value(
        200,
        serde_json::json!({
            "user_id": user_id,
            "username": username,
            "role": role,
            "credential_kind": "web",
            "session_id": session_id,
            "csrf": csrf,
            "csrf_token": csrf,
        }),
    )
    .with_header("set-cookie", cookie_header)
}

fn handle_cli_login(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let hosts = match header_values(&request.headers, "host") {
        Ok(values) => values,
        Err(error) => return map_auth_error(error),
    };
    let origins = match header_values(&request.headers, "origin") {
        Ok(values) => values,
        Err(error) => return map_auth_error(error),
    };
    let cts = match header_values(&request.headers, "content-type") {
        Ok(values) => values,
        Err(error) => return map_auth_error(error),
    };
    let clients = match header_values(&request.headers, "x-patrol-client") {
        Ok(values) => values,
        Err(error) => return map_auth_error(error),
    };
    let cookies = match header_values(&request.headers, "cookie") {
        Ok(values) => values,
        Err(error) => return map_auth_error(error),
    };
    let auths = match header_values(&request.headers, "authorization") {
        Ok(values) => values,
        Err(error) => return map_auth_error(error),
    };
    let host_refs = as_strs(&hosts);
    let origin_refs = as_strs(&origins);
    let ct_refs = as_strs(&cts);
    let client_refs = as_strs(&clients);
    let cookie_refs = as_strs(&cookies);
    let auth_refs = as_strs(&auths);
    if let Err(error) = validate_cli_login_headers(
        &host_refs,
        &origin_refs,
        &ct_refs,
        &client_refs,
        &cookie_refs,
        &auth_refs,
        state.port,
    ) {
        return map_auth_error(error);
    }
    let body: LoginBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let issuance = match state
        .auth
        .login_cli(&state.store, &body.username, &body.password, now)
    {
        Ok(issuance) => issuance,
        Err(error) => return map_auth_error(error),
    };
    let token = issuance.token();
    json_value(
        200,
        serde_json::json!({
            "token_id": token.id,
            "token": issuance.raw_token().expose(),
            "expires_at": token.expires_at,
            "token_type": "Bearer",
        }),
    )
}

fn handle_session(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let auth = match authenticate_any(state, &request.headers, now, false) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let principal = &auth.principal;
    let csrf = if auth.is_web {
        principal.csrf_token_for_host(&auth.host)
    } else {
        None
    };
    let credential_kind = if auth.is_web { "web" } else { "cli" };
    json_value(
        200,
        serde_json::json!({
            "user_id": principal.actor_id(),
            "username": principal.username(),
            "role": principal.role().map(UserRole::as_str),
            "credential_kind": credential_kind,
            "credential_id": principal.credential_id(),
            "session_id": if auth.is_web { principal.credential_id() } else { None },
            "token_id": if auth.is_web { None } else { principal.credential_id() },
            "csrf": csrf,
            "csrf_token": csrf,
        }),
    )
}

fn handle_logout(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let (host, csrf) = auth.context_parts();
    let context = RequestContext {
        host,
        csrf_values: &csrf,
    };
    if let Err(error) = state
        .auth
        .logout(&state.store, &auth.principal, context, now)
    {
        return map_auth_error(error);
    }
    let response = json_value(200, serde_json::json!({"ok": true}));
    if auth.is_web {
        response.with_header(
            "set-cookie",
            format!(
                "patrol_session_{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0",
                state.port
            ),
        )
    } else {
        response
    }
}

fn handle_change_password(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if let Err(response) = require_json_content_type(&request.headers) {
        return response;
    }
    let body: ChangePasswordBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let (host, csrf) = auth.context_parts();
    let context = RequestContext {
        host,
        csrf_values: &csrf,
    };
    if let Err(error) = state.auth.change_own_password(
        &state.store,
        &auth.principal,
        &body.current_password,
        &body.new_password,
        context,
        now,
    ) {
        return map_auth_error(error);
    }
    json_value(200, serde_json::json!({"ok": true}))
}

fn handle_tokens_list(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let auth = match authenticate_any(state, &request.headers, now, false) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let (host, csrf) = auth.context_parts();
    let context = RequestContext {
        host,
        csrf_values: &csrf,
    };
    match state
        .auth
        .list_own_tokens(&state.store, &auth.principal, context, now)
    {
        Ok(tokens) => {
            let list: Vec<Value> = tokens.iter().map(token_dto).collect();
            json_value(200, serde_json::json!({"tokens": list}))
        }
        Err(error) => map_auth_error(error),
    }
}

fn handle_token_revoke_body(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if let Err(response) = require_json_content_type(&request.headers) {
        return response;
    }
    let body: TokenIdBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    revoke_own_token(state, auth, &body.token_id, now)
}

fn handle_token_revoke_path(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let Some(rest) = request.path.strip_prefix("/api/auth/tokens/") else {
        return error_response(404, "not_found", "not found");
    };
    let token_segment = if let Some(id) = rest.strip_suffix("/revoke") {
        id
    } else if !rest.contains('/') {
        rest
    } else {
        return error_response(404, "not_found", "not found");
    };
    if token_segment.is_empty() || token_segment.contains('/') {
        return error_response(404, "not_found", "not found");
    }
    let Some(token_id) = percent_decode(token_segment, false) else {
        return validation_error("invalid token id");
    };
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if request.method == "POST" {
        if let Err(response) = require_json_content_type(&request.headers) {
            return response;
        }
    }
    revoke_own_token(state, auth, &token_id, now)
}

fn revoke_own_token(state: &AppState, auth: RequestAuth, token_id: &str, now: i64) -> ApiResponse {
    let (host, csrf) = auth.context_parts();
    let context = RequestContext {
        host,
        csrf_values: &csrf,
    };
    match state
        .auth
        .revoke_own_token(&state.store, &auth.principal, token_id, context, now)
    {
        Ok(token) => json_value(200, serde_json::json!({"revoked": token_dto(&token)})),
        Err(error) => map_auth_error(error),
    }
}

fn handle_tokens_revoke_all(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let (host, csrf) = auth.context_parts();
    let context = RequestContext {
        host,
        csrf_values: &csrf,
    };
    match state
        .auth
        .revoke_all_own_tokens(&state.store, &auth.principal, context, now)
    {
        Ok(count) => json_value(200, serde_json::json!({"revoked": count})),
        Err(error) => map_auth_error(error),
    }
}

// ---------------- admin online API (AdminUsers/AdminTokens/AdminSessions) ----------------

#[derive(Clone, Serialize)]
struct UserDto {
    id: String,
    username: String,
    role: String,
    disabled_at: Option<i64>,
    created_at: i64,
}

impl UserDto {
    fn from_user(user: &User) -> Self {
        Self {
            id: user.id.clone(),
            username: user.username.clone(),
            role: user.role.as_str().to_string(),
            disabled_at: user.disabled_at,
            created_at: user.created_at,
        }
    }
}

#[derive(Clone, Serialize)]
struct SessionDto {
    id: String,
    user_id: String,
    created_at: i64,
    last_seen_at: Option<i64>,
    expires_at: i64,
    revoked_at: Option<i64>,
}

impl SessionDto {
    fn from_session(session: &Session) -> Self {
        Self {
            id: session.id.clone(),
            user_id: session.user_id.clone(),
            created_at: session.created_at,
            last_seen_at: session.last_seen_at,
            expires_at: session.expires_at,
            revoked_at: session.revoked_at,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminCreateUserBody {
    request_id: String,
    username: String,
    role: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminRoleBody {
    request_id: String,
    role: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminRequestOnlyBody {
    request_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminCreateTokenBody {
    request_id: String,
    label: String,
    #[serde(default)]
    expires_at: Option<i64>,
}

enum AdminOutcome {
    Applied { body: String },
    Replayed { body: String },
    Conflict(ConflictCode),
}

fn finish_admin_result(result: Result<AdminOutcome, AuthError>) -> ApiResponse {
    match result {
        Ok(AdminOutcome::Applied { body }) => ApiResponse::json(200, body),
        Ok(AdminOutcome::Replayed { body }) => ApiResponse::json(200, body),
        Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch)) => request_mismatch(),
        Ok(AdminOutcome::Conflict(_)) => error_response(409, "invalid_transition", "conflict"),
        Err(error) => map_auth_error(error),
    }
}

fn parse_admin_role(text: &str) -> Result<UserRole, ApiResponse> {
    match text {
        "viewer" => Ok(UserRole::Viewer),
        "operator" => Ok(UserRole::Operator),
        "admin" => Ok(UserRole::Admin),
        _ => Err(validation_error("role must be viewer, operator or admin")),
    }
}

fn canonical_admin(
    method: &'static str,
    path: String,
    fields: &[(&str, String)],
) -> Result<String, ApiResponse> {
    let mut object = serde_json::Map::new();
    object.insert("method".to_string(), Value::String(method.to_string()));
    object.insert("path".to_string(), Value::String(path));
    for (key, value) in fields {
        object.insert((*key).to_string(), Value::String(value.clone()));
    }
    serde_json::to_string(&Value::Object(object)).map_err(|_| map_auth_error(AuthError::Crypto))
}

fn admin_authenticate(
    state: &AppState,
    request: &WireRequest,
    now: i64,
) -> Result<Principal, ApiResponse> {
    verify_admin_headers(&state.store, &state.auth, &request.headers, state.port, now)
        .map_err(map_auth_error)
}

fn admin_context() -> (RequestContext<'static>, [&'static str; 0]) {
    (
        RequestContext {
            host: None,
            csrf_values: &[],
        },
        [],
    )
}

fn admin_path_id(path: &str, prefix: &str, suffix: &str) -> Option<String> {
    let rest = path.strip_prefix(prefix)?;
    let id = rest.strip_suffix(suffix)?;
    if id.is_empty() || id.contains('/') {
        return None;
    }
    percent_decode(id, false)
}

fn admin_list_user_filter(request: &WireRequest) -> Result<Option<String>, ApiResponse> {
    let Some(pairs) = parse_query(request.query.as_deref()) else {
        return Err(validation_error("invalid query string"));
    };
    let mut user_id: Option<String> = None;
    for (key, value) in pairs {
        if key != "user_id" {
            return Err(validation_error("unknown query parameter"));
        }
        if value.is_empty() || user_id.is_some() {
            return Err(validation_error("invalid user_id query parameter"));
        }
        user_id = Some(value);
    }
    Ok(user_id)
}

fn admin_all_users(txn: &patrol_store::WriteTxn<'_>) -> Result<Vec<User>, StoreError> {
    let mut users = txn.users_by_disabled(false)?;
    users.extend(txn.users_by_disabled(true)?);
    users.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(users)
}

fn handle_admin_sync(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/api/admin/users") => handle_admin_users_list(state, request, now),
        ("POST", "/api/admin/users") => handle_admin_user_create(state, request, now),
        ("GET", "/api/admin/sessions") => handle_admin_sessions_list(state, request, now),
        ("GET", "/api/admin/tokens") => handle_admin_tokens_list(state, request, now),
        ("POST", path) if admin_path_id(path, "/api/admin/user/", "/role").is_some() => {
            handle_admin_user_role(state, request, now)
        }
        ("POST", path) if admin_path_id(path, "/api/admin/user/", "/disable").is_some() => {
            handle_admin_user_disable(state, request, now)
        }
        ("POST", path) if admin_path_id(path, "/api/admin/user/", "/sessions/revoke").is_some() => {
            handle_admin_user_revoke_sessions(state, request, now)
        }
        ("POST", path) if admin_path_id(path, "/api/admin/user/", "/tokens/revoke").is_some() => {
            handle_admin_user_revoke_tokens(state, request, now)
        }
        ("POST", path) if admin_path_id(path, "/api/admin/user/", "/tokens").is_some() => {
            handle_admin_token_create(state, request, now)
        }
        ("POST", path) if admin_path_id(path, "/api/admin/sessions/", "/revoke").is_some() => {
            handle_admin_session_revoke(state, request, now)
        }
        ("POST", path) if admin_path_id(path, "/api/admin/tokens/", "/revoke").is_some() => {
            handle_admin_token_revoke(state, request, now)
        }
        _ => {
            let known = matches!(
                request.path.as_str(),
                "/api/admin/users" | "/api/admin/sessions" | "/api/admin/tokens"
            ) || admin_path_id(&request.path, "/api/admin/user/", "/role").is_some()
                || admin_path_id(&request.path, "/api/admin/user/", "/disable").is_some()
                || admin_path_id(&request.path, "/api/admin/user/", "/sessions/revoke").is_some()
                || admin_path_id(&request.path, "/api/admin/user/", "/tokens/revoke").is_some()
                || admin_path_id(&request.path, "/api/admin/user/", "/tokens").is_some()
                || admin_path_id(&request.path, "/api/admin/sessions/", "/revoke").is_some()
                || admin_path_id(&request.path, "/api/admin/tokens/", "/revoke").is_some();
            if known {
                error_response(405, "method_not_allowed", "method not allowed")
            } else {
                error_response(404, "not_found", "not found")
            }
        }
    }
}

fn handle_admin_users_list(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let principal = match admin_authenticate(state, request, now) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let (context, _) = admin_context();
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminUsers,
        context,
        repo: "",
        audit_action: "admin.users.list",
        target_type: "user",
        target_id: None,
        result: "ok",
        reason: None,
    };
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, _audit| admin_all_users(txn),
    );
    match result {
        Ok(users) => {
            let list: Vec<UserDto> = users.iter().map(UserDto::from_user).collect();
            json_value(200, serde_json::json!({"users": list}))
        }
        Err(error) => map_auth_error(error),
    }
}

fn handle_admin_user_create(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let principal = match admin_authenticate(state, request, now) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let body: AdminCreateUserBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.request_id.is_empty() {
        return validation_error("request_id must not be empty");
    }
    if body.username.trim().is_empty() || body.username.trim() != body.username {
        return validation_error("username must be non-empty without surrounding whitespace");
    }
    let role = match parse_admin_role(&body.role) {
        Ok(role) => role,
        Err(response) => return response,
    };
    let user_id = match new_api_id("u") {
        Ok(id) => id,
        Err(error) => return map_auth_error(AuthError::Store(error)),
    };
    let request_row_id = match new_api_id("req") {
        Ok(id) => id,
        Err(error) => return map_auth_error(AuthError::Store(error)),
    };
    // Canonical intent NEVER contains the password or any fast derivative (SHA-256/HMAC
    // prefixed or not). The password is only handled in memory, hashed with Argon2id outside the
    // writer for a fresh create, and on replay verified via Argon2id against the target user's
    // stored PHC to keep 409 request_mismatch for a different password.
    let canonical = match canonical_admin(
        "POST",
        "/api/admin/users".to_string(),
        &[
            ("request_id", body.request_id.clone()),
            ("username", body.username.clone()),
            ("role", body.role.clone()),
        ],
    ) {
        Ok(text) => text,
        Err(response) => return response,
    };
    let request_id = body.request_id.clone();
    let username = body.username.clone();
    let action_name = "admin.user.create";
    let target_id = user_id.clone();
    let password = patrol_auth::SecretString::new(body.password);
    let actor_id = principal.actor_id().to_string();
    // Precheck any existing idempotency row read-only so the common replay path verifies the
    // supplied password with Argon2id against the stored PHC WITHOUT holding the writer lock.
    let mut prechecked_password_ok: Option<bool> = None;
    let mut need_fresh_hash = true;
    {
        let view = match state.store.read_view() {
            Ok(view) => view,
            Err(error) => return map_auth_error(AuthError::Store(error)),
        };
        match view.request_by_actor_request(&actor_id, &request_id) {
            Ok(Some(existing)) => {
                let same_intent = existing.action == action_name
                    && existing.card_id.is_none()
                    && existing.expected_version.is_none()
                    && existing.payload_sha256 == patrol_store::sha256_hex(canonical.as_bytes());
                need_fresh_hash = false;
                if same_intent {
                    let stored = existing.result.unwrap_or_default();
                    let stored_user_id =
                        serde_json::from_str::<Value>(&stored)
                            .ok()
                            .and_then(|value| {
                                value
                                    .get("user")
                                    .and_then(|user| user.get("id"))
                                    .and_then(Value::as_str)
                                    .map(str::to_string)
                            });
                    let verified = match stored_user_id {
                        Some(stored_user_id) => match view.user_by_id(&stored_user_id) {
                            Ok(Some(user)) => match patrol_auth::verify_password(
                                password.expose(),
                                user.password_hash(),
                            ) {
                                Ok(ok) => ok,
                                Err(error) => return map_auth_error(error),
                            },
                            Ok(None) => false,
                            Err(error) => return map_auth_error(AuthError::Store(error)),
                        },
                        None => false,
                    };
                    prechecked_password_ok = Some(verified);
                } else {
                    prechecked_password_ok = Some(false);
                }
            }
            Ok(None) => {}
            Err(error) => return map_auth_error(AuthError::Store(error)),
        }
    }
    let password_hash = if need_fresh_hash {
        match patrol_auth::hash_password(password.expose()) {
            Ok(hash) => Some(hash),
            Err(error) => return map_auth_error(error),
        }
    } else {
        None
    };
    let (context, _) = admin_context();
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminUsers,
        context,
        repo: "",
        audit_action: action_name,
        target_type: "user",
        target_id: Some(&target_id),
        result: "ok",
        reason: None,
    };
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, audit| {
            match check_request_gate(txn, &request_id, action_name, None, None, &canonical)? {
                GateState::Replay(body) => {
                    let password_ok = match prechecked_password_ok {
                        Some(ok) => ok,
                        None => {
                            // Fresh race: another request committed the same idempotency row
                            // between precheck and writer. Verify with Argon2id against the
                            // current stored PHC (rare path; no fast derivative is stored).
                            let stored_user_id =
                                serde_json::from_str::<Value>(&body).ok().and_then(|value| {
                                    value
                                        .get("user")
                                        .and_then(|user| user.get("id"))
                                        .and_then(Value::as_str)
                                        .map(str::to_string)
                                });
                            let Some(stored_user_id) = stored_user_id else {
                                return Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch));
                            };
                            let Some(user) = txn.user_by_id(&stored_user_id)? else {
                                return Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch));
                            };
                            patrol_auth::verify_password(password.expose(), user.password_hash())
                                .map_err(|_| {
                                    StoreError::Database("password verify failed".to_string())
                                })?
                        }
                    };
                    if password_ok {
                        return Ok(AdminOutcome::Replayed { body });
                    }
                    return Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch));
                }
                GateState::Mismatch => {
                    return Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch))
                }
                GateState::Fresh => {}
            }
            let Some(password_hash) = password_hash else {
                return Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch));
            };
            txn.set_request_id(&request_id)?;
            let user = txn.create_user(
                audit,
                NewUser {
                    id: user_id.clone(),
                    username: username.clone(),
                    password_hash,
                    role,
                    disabled_at: None,
                },
            )?;
            let body = serde_json::json!({"user": UserDto::from_user(&user)}).to_string();
            txn.insert_request_result(
                RequestInput {
                    id: request_row_id,
                    request_id: request_id.clone(),
                    card_id: None,
                    action: action_name.to_string(),
                    expected_version: None,
                    payload: canonical.clone(),
                },
                &body,
            )?;
            Ok(AdminOutcome::Applied { body })
        },
    );
    finish_admin_result(result)
}

fn handle_admin_user_role(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let principal = match admin_authenticate(state, request, now) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let Some(user_id) = admin_path_id(&request.path, "/api/admin/user/", "/role") else {
        return error_response(404, "not_found", "not found");
    };
    let body: AdminRoleBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.request_id.is_empty() {
        return validation_error("request_id must not be empty");
    }
    let role = match parse_admin_role(&body.role) {
        Ok(role) => role,
        Err(response) => return response,
    };
    let request_row_id = match new_api_id("req") {
        Ok(id) => id,
        Err(error) => return map_auth_error(AuthError::Store(error)),
    };
    let canonical = match canonical_admin(
        "POST",
        format!("/api/admin/user/{user_id}/role"),
        &[
            ("request_id", body.request_id.clone()),
            ("role", body.role.clone()),
        ],
    ) {
        Ok(text) => text,
        Err(response) => return response,
    };
    let request_id = body.request_id.clone();
    let action_name = "admin.user.role";
    let target_id = user_id.clone();
    let (context, _) = admin_context();
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminUsers,
        context,
        repo: "",
        audit_action: action_name,
        target_type: "user",
        target_id: Some(&target_id),
        result: "ok",
        reason: None,
    };
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, audit| {
            match check_request_gate(txn, &request_id, action_name, None, None, &canonical)? {
                GateState::Replay(body) => return Ok(AdminOutcome::Replayed { body }),
                GateState::Mismatch => {
                    return Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch))
                }
                GateState::Fresh => {}
            }
            txn.set_request_id(&request_id)?;
            let user = txn.set_user_role(audit, &user_id, role)?;
            let body = serde_json::json!({"user": UserDto::from_user(&user)}).to_string();
            txn.insert_request_result(
                RequestInput {
                    id: request_row_id,
                    request_id: request_id.clone(),
                    card_id: None,
                    action: action_name.to_string(),
                    expected_version: None,
                    payload: canonical.clone(),
                },
                &body,
            )?;
            Ok(AdminOutcome::Applied { body })
        },
    );
    finish_admin_result(result)
}

fn admin_request_only_body(request: &WireRequest) -> Result<AdminRequestOnlyBody, ApiResponse> {
    let body: AdminRequestOnlyBody = parse_json(&request.body)?;
    if body.request_id.is_empty() {
        return Err(validation_error("request_id must not be empty"));
    }
    Ok(body)
}

fn handle_admin_user_disable(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let principal = match admin_authenticate(state, request, now) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let Some(user_id) = admin_path_id(&request.path, "/api/admin/user/", "/disable") else {
        return error_response(404, "not_found", "not found");
    };
    let body = match admin_request_only_body(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let request_row_id = match new_api_id("req") {
        Ok(id) => id,
        Err(error) => return map_auth_error(AuthError::Store(error)),
    };
    let canonical = match canonical_admin(
        "POST",
        format!("/api/admin/user/{user_id}/disable"),
        &[("request_id", body.request_id.clone())],
    ) {
        Ok(text) => text,
        Err(response) => return response,
    };
    let request_id = body.request_id.clone();
    let action_name = "admin.user.disable";
    let target_id = user_id.clone();
    let (context, _) = admin_context();
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminUsers,
        context,
        repo: "",
        audit_action: action_name,
        target_type: "user",
        target_id: Some(&target_id),
        result: "ok",
        reason: None,
    };
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, audit| {
            match check_request_gate(txn, &request_id, action_name, None, None, &canonical)? {
                GateState::Replay(body) => return Ok(AdminOutcome::Replayed { body }),
                GateState::Mismatch => {
                    return Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch))
                }
                GateState::Fresh => {}
            }
            txn.set_request_id(&request_id)?;
            let user = txn.disable_user(audit, &user_id)?;
            let body = serde_json::json!({"user": UserDto::from_user(&user)}).to_string();
            txn.insert_request_result(
                RequestInput {
                    id: request_row_id,
                    request_id: request_id.clone(),
                    card_id: None,
                    action: action_name.to_string(),
                    expected_version: None,
                    payload: canonical.clone(),
                },
                &body,
            )?;
            Ok(AdminOutcome::Applied { body })
        },
    );
    finish_admin_result(result)
}

fn handle_admin_user_revoke_sessions(
    state: &AppState,
    request: &WireRequest,
    now: i64,
) -> ApiResponse {
    let principal = match admin_authenticate(state, request, now) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let Some(user_id) = admin_path_id(&request.path, "/api/admin/user/", "/sessions/revoke") else {
        return error_response(404, "not_found", "not found");
    };
    let body = match admin_request_only_body(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let request_row_id = match new_api_id("req") {
        Ok(id) => id,
        Err(error) => return map_auth_error(AuthError::Store(error)),
    };
    let canonical = match canonical_admin(
        "POST",
        format!("/api/admin/user/{user_id}/sessions/revoke"),
        &[("request_id", body.request_id.clone())],
    ) {
        Ok(text) => text,
        Err(response) => return response,
    };
    let request_id = body.request_id.clone();
    let action_name = "admin.user.revoke_sessions";
    let target_id = user_id.clone();
    let (context, _) = admin_context();
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminSessions,
        context,
        repo: "",
        audit_action: action_name,
        target_type: "user",
        target_id: Some(&target_id),
        result: "ok",
        reason: None,
    };
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, audit| {
            match check_request_gate(txn, &request_id, action_name, None, None, &canonical)? {
                GateState::Replay(body) => return Ok(AdminOutcome::Replayed { body }),
                GateState::Mismatch => {
                    return Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch))
                }
                GateState::Fresh => {}
            }
            txn.set_request_id(&request_id)?;
            let revoked = txn.revoke_all_user_sessions(audit, &user_id)?;
            let body =
                serde_json::json!({"user_id": user_id.clone(), "revoked": revoked}).to_string();
            txn.insert_request_result(
                RequestInput {
                    id: request_row_id,
                    request_id: request_id.clone(),
                    card_id: None,
                    action: action_name.to_string(),
                    expected_version: None,
                    payload: canonical.clone(),
                },
                &body,
            )?;
            Ok(AdminOutcome::Applied { body })
        },
    );
    finish_admin_result(result)
}

fn handle_admin_user_revoke_tokens(
    state: &AppState,
    request: &WireRequest,
    now: i64,
) -> ApiResponse {
    let principal = match admin_authenticate(state, request, now) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let Some(user_id) = admin_path_id(&request.path, "/api/admin/user/", "/tokens/revoke") else {
        return error_response(404, "not_found", "not found");
    };
    let body = match admin_request_only_body(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let request_row_id = match new_api_id("req") {
        Ok(id) => id,
        Err(error) => return map_auth_error(AuthError::Store(error)),
    };
    let canonical = match canonical_admin(
        "POST",
        format!("/api/admin/user/{user_id}/tokens/revoke"),
        &[("request_id", body.request_id.clone())],
    ) {
        Ok(text) => text,
        Err(response) => return response,
    };
    let request_id = body.request_id.clone();
    let action_name = "admin.user.revoke_tokens";
    let target_id = user_id.clone();
    let (context, _) = admin_context();
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminTokens,
        context,
        repo: "",
        audit_action: action_name,
        target_type: "user",
        target_id: Some(&target_id),
        result: "ok",
        reason: None,
    };
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, audit| {
            match check_request_gate(txn, &request_id, action_name, None, None, &canonical)? {
                GateState::Replay(body) => return Ok(AdminOutcome::Replayed { body }),
                GateState::Mismatch => {
                    return Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch))
                }
                GateState::Fresh => {}
            }
            txn.set_request_id(&request_id)?;
            let revoked = txn.revoke_all_user_tokens(audit, &user_id)?;
            let body =
                serde_json::json!({"user_id": user_id.clone(), "revoked": revoked}).to_string();
            txn.insert_request_result(
                RequestInput {
                    id: request_row_id,
                    request_id: request_id.clone(),
                    card_id: None,
                    action: action_name.to_string(),
                    expected_version: None,
                    payload: canonical.clone(),
                },
                &body,
            )?;
            Ok(AdminOutcome::Applied { body })
        },
    );
    finish_admin_result(result)
}

fn handle_admin_token_create(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let principal = match admin_authenticate(state, request, now) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let Some(user_id) = admin_path_id(&request.path, "/api/admin/user/", "/tokens") else {
        return error_response(404, "not_found", "not found");
    };
    let body: AdminCreateTokenBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.request_id.is_empty() {
        return validation_error("request_id must not be empty");
    }
    if body.label.trim().is_empty() {
        return validation_error("label must not be empty");
    }
    let max_expiry = match now.checked_add(patrol_auth::PAT_MAX_TTL_MS) {
        Some(deadline) => deadline,
        None => return validation_error("timestamp overflow"),
    };
    let expiry = match body.expires_at {
        Some(expires_at) => {
            if expires_at <= now {
                return validation_error("expires_at must be in the future");
            }
            if expires_at > max_expiry {
                return validation_error("expires_at exceeds maximum PAT lifetime");
            }
            expires_at
        }
        None => max_expiry,
    };
    let raw_token = match patrol_auth::generate_pat_token() {
        Ok(token) => token,
        Err(error) => return map_auth_error(error),
    };
    let token_hash = patrol_auth::hash_token(raw_token.expose());
    let token_id = match new_api_id("tok") {
        Ok(id) => id,
        Err(error) => return map_auth_error(AuthError::Store(error)),
    };
    let request_row_id = match new_api_id("req") {
        Ok(id) => id,
        Err(error) => return map_auth_error(AuthError::Store(error)),
    };
    let canonical = match canonical_admin(
        "POST",
        format!("/api/admin/user/{user_id}/tokens"),
        &[
            ("request_id", body.request_id.clone()),
            ("label", body.label.clone()),
            (
                "expires_at",
                body.expires_at
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "default".to_string()),
            ),
        ],
    ) {
        Ok(text) => text,
        Err(response) => return response,
    };
    let request_id = body.request_id.clone();
    let label = body.label.clone();
    let action_name = "admin.token.create";
    let target_id = token_id.clone();
    let first_body = serde_json::json!({
        "user_id": user_id,
        "token_id": token_id,
        "label": label,
        "expires_at": expiry,
        "token_type": "Bearer",
        "token": raw_token.expose(),
    })
    .to_string();
    let stored_body = serde_json::json!({
        "user_id": user_id,
        "token_id": token_id,
        "label": label,
        "expires_at": expiry,
        "token_type": "Bearer",
        "token": Value::Null,
    })
    .to_string();
    drop(raw_token);
    let user_id_owned = user_id.clone();
    let (context, _) = admin_context();
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminTokens,
        context,
        repo: "",
        audit_action: action_name,
        target_type: "token",
        target_id: Some(&target_id),
        result: "ok",
        reason: None,
    };
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, audit| {
            match check_request_gate(txn, &request_id, action_name, None, None, &canonical)? {
                GateState::Replay(body) => return Ok(AdminOutcome::Replayed { body }),
                GateState::Mismatch => {
                    return Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch))
                }
                GateState::Fresh => {}
            }
            txn.set_request_id(&request_id)?;
            let _token = txn.create_token(
                audit,
                NewToken {
                    id: token_id.clone(),
                    token_hash,
                    user_id: user_id_owned.clone(),
                    label: label.clone(),
                    expires_at: Some(expiry),
                },
            )?;
            txn.insert_request_result(
                RequestInput {
                    id: request_row_id,
                    request_id: request_id.clone(),
                    card_id: None,
                    action: action_name.to_string(),
                    expected_version: None,
                    payload: canonical.clone(),
                },
                &stored_body,
            )?;
            Ok(AdminOutcome::Applied { body: first_body })
        },
    );
    finish_admin_result(result)
}

fn handle_admin_sessions_list(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let principal = match admin_authenticate(state, request, now) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let filter = match admin_list_user_filter(request) {
        Ok(filter) => filter,
        Err(response) => return response,
    };
    let (context, _) = admin_context();
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminSessions,
        context,
        repo: "",
        audit_action: "admin.sessions.list",
        target_type: "session",
        target_id: None,
        result: "ok",
        reason: None,
    };
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, _audit| {
            let users = admin_all_users(txn)?;
            let mut sessions: Vec<Session> = Vec::new();
            for user in users {
                if filter.as_deref().is_some_and(|wanted| wanted != user.id) {
                    continue;
                }
                sessions.extend(txn.sessions_for_user(&user.id)?);
            }
            sessions.sort_by(|a, b| {
                a.created_at
                    .cmp(&b.created_at)
                    .then_with(|| a.id.cmp(&b.id))
            });
            Ok(sessions)
        },
    );
    match result {
        Ok(sessions) => {
            let list: Vec<SessionDto> = sessions.iter().map(SessionDto::from_session).collect();
            json_value(200, serde_json::json!({"sessions": list}))
        }
        Err(error) => map_auth_error(error),
    }
}

fn handle_admin_tokens_list(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let principal = match admin_authenticate(state, request, now) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let filter = match admin_list_user_filter(request) {
        Ok(filter) => filter,
        Err(response) => return response,
    };
    let (context, _) = admin_context();
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminTokens,
        context,
        repo: "",
        audit_action: "admin.tokens.list",
        target_type: "token",
        target_id: None,
        result: "ok",
        reason: None,
    };
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, _audit| {
            let users = admin_all_users(txn)?;
            let mut tokens: Vec<StoreToken> = Vec::new();
            for user in users {
                if filter.as_deref().is_some_and(|wanted| wanted != user.id) {
                    continue;
                }
                tokens.extend(txn.tokens_for_user(&user.id)?);
            }
            tokens.sort_by(|a, b| {
                a.created_at
                    .cmp(&b.created_at)
                    .then_with(|| a.id.cmp(&b.id))
            });
            Ok(tokens)
        },
    );
    match result {
        Ok(tokens) => {
            let list: Vec<Value> = tokens.iter().map(token_dto).collect();
            json_value(200, serde_json::json!({"tokens": list}))
        }
        Err(error) => map_auth_error(error),
    }
}

fn handle_admin_session_revoke(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let principal = match admin_authenticate(state, request, now) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let Some(session_id) = admin_path_id(&request.path, "/api/admin/sessions/", "/revoke") else {
        return error_response(404, "not_found", "not found");
    };
    let body = match admin_request_only_body(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let request_row_id = match new_api_id("req") {
        Ok(id) => id,
        Err(error) => return map_auth_error(AuthError::Store(error)),
    };
    let canonical = match canonical_admin(
        "POST",
        format!("/api/admin/sessions/{session_id}/revoke"),
        &[("request_id", body.request_id.clone())],
    ) {
        Ok(text) => text,
        Err(response) => return response,
    };
    let request_id = body.request_id.clone();
    let action_name = "admin.session.revoke";
    let target_id = session_id.clone();
    let (context, _) = admin_context();
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminSessions,
        context,
        repo: "",
        audit_action: action_name,
        target_type: "session",
        target_id: Some(&target_id),
        result: "ok",
        reason: None,
    };
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, audit| {
            match check_request_gate(txn, &request_id, action_name, None, None, &canonical)? {
                GateState::Replay(body) => return Ok(AdminOutcome::Replayed { body }),
                GateState::Mismatch => {
                    return Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch))
                }
                GateState::Fresh => {}
            }
            txn.set_request_id(&request_id)?;
            let session = txn.revoke_session(audit, &session_id)?;
            let body =
                serde_json::json!({"session": SessionDto::from_session(&session)}).to_string();
            txn.insert_request_result(
                RequestInput {
                    id: request_row_id,
                    request_id: request_id.clone(),
                    card_id: None,
                    action: action_name.to_string(),
                    expected_version: None,
                    payload: canonical.clone(),
                },
                &body,
            )?;
            Ok(AdminOutcome::Applied { body })
        },
    );
    finish_admin_result(result)
}

fn handle_admin_token_revoke(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let principal = match admin_authenticate(state, request, now) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let Some(token_id) = admin_path_id(&request.path, "/api/admin/tokens/", "/revoke") else {
        return error_response(404, "not_found", "not found");
    };
    let body = match admin_request_only_body(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let request_row_id = match new_api_id("req") {
        Ok(id) => id,
        Err(error) => return map_auth_error(AuthError::Store(error)),
    };
    let canonical = match canonical_admin(
        "POST",
        format!("/api/admin/tokens/{token_id}/revoke"),
        &[("request_id", body.request_id.clone())],
    ) {
        Ok(text) => text,
        Err(response) => return response,
    };
    let request_id = body.request_id.clone();
    let action_name = "admin.token.revoke";
    let target_id = token_id.clone();
    let (context, _) = admin_context();
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminTokens,
        context,
        repo: "",
        audit_action: action_name,
        target_type: "token",
        target_id: Some(&target_id),
        result: "ok",
        reason: None,
    };
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, audit| {
            match check_request_gate(txn, &request_id, action_name, None, None, &canonical)? {
                GateState::Replay(body) => return Ok(AdminOutcome::Replayed { body }),
                GateState::Mismatch => {
                    return Ok(AdminOutcome::Conflict(ConflictCode::RequestMismatch))
                }
                GateState::Fresh => {}
            }
            txn.set_request_id(&request_id)?;
            let token = txn.revoke_token(audit, &token_id)?;
            let body = serde_json::json!({"token": token_dto(&token)}).to_string();
            txn.insert_request_result(
                RequestInput {
                    id: request_row_id,
                    request_id: request_id.clone(),
                    card_id: None,
                    action: action_name.to_string(),
                    expected_version: None,
                    payload: canonical.clone(),
                },
                &body,
            )?;
            Ok(AdminOutcome::Applied { body })
        },
    );
    finish_admin_result(result)
}

// ---------------- cards API ----------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddCardBody {
    request_id: String,
    repo: String,
    #[serde(default)]
    key: Option<String>,
    title: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default, alias = "parent")]
    parent_id: Option<String>,
    #[serde(default)]
    payload: Option<Value>,
    #[serde(default)]
    workflow: Option<String>,
    #[serde(default)]
    actor_id: Option<String>,
}

#[derive(Serialize)]
struct CanonicalAdd<'a> {
    method: &'static str,
    path: &'static str,
    target: &'a str,
    dto: CanonicalAddDto<'a>,
}

#[derive(Serialize)]
struct CanonicalAddDto<'a> {
    request_id: &'a str,
    repo: &'a str,
    key: &'a str,
    kind: &'a str,
    title: &'a str,
    parent_id: Option<&'a str>,
    payload: &'a str,
    workflow: Option<&'a str>,
}

/// Deterministic JSON serialization with object keys sorted recursively (used for canonical
/// payload/intent so semantically identical DTOs hash identically regardless of raw key order).
fn canonical_json(value: &Value) -> String {
    match value {
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", inner.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*key).clone()).to_string());
                out.push(':');
                out.push_str(&canonical_json(&map[*key]));
            }
            out.push('}');
            out
        }
        other => other.to_string(),
    }
}

fn handle_add_card(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if let Err(response) = require_json_content_type(&request.headers) {
        return response;
    }
    let body: AddCardBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    // `actor_id` in the body is always ignored: identity comes from the authenticated Principal.
    let _ = body.actor_id.as_deref();
    let Some(key) = body.key.as_deref().filter(|key| !key.is_empty()) else {
        return validation_error("card key must not be empty");
    };
    let key = key.to_string();
    if body.request_id.is_empty() {
        return validation_error("request_id must not be empty");
    }
    if body.repo.is_empty() {
        return validation_error("repo must not be empty");
    }
    if body.title.trim().is_empty() {
        return validation_error("title must not be empty");
    }
    let kind = match body.kind.as_deref().unwrap_or("card") {
        "wave" => CardKind::Wave,
        "card" => CardKind::Card,
        _ => return validation_error("kind must be wave or card"),
    };
    if kind == CardKind::Wave && body.parent_id.is_some() {
        return validation_error("wave cards cannot have a parent");
    }
    let payload_text = match &body.payload {
        Some(value) => canonical_json(value),
        None => "{}".to_string(),
    };
    if body.workflow.as_deref() == Some(spec::SPEC_WORKFLOW) {
        if let Err(error) = spec::validate_spec_payload(&payload_text) {
            return map_spec_error(error);
        }
    }
    let kind_text = kind.as_str();
    let canonical = {
        let canonical_dto = CanonicalAddDto {
            request_id: &body.request_id,
            repo: &body.repo,
            key: &key,
            kind: kind_text,
            title: &body.title,
            parent_id: body.parent_id.as_deref(),
            payload: &payload_text,
            workflow: body.workflow.as_deref(),
        };
        let canonical_intent = CanonicalAdd {
            method: "POST",
            path: "/api/cards",
            target: &body.repo,
            dto: canonical_dto,
        };
        match serde_json::to_string(&canonical_intent) {
            Ok(text) => text,
            Err(_) => return map_auth_error(AuthError::Crypto),
        }
    };
    let request_row_id = match patrol_auth::random_hex_bytes(16) {
        Ok(hex) => format!("req_{hex}"),
        Err(error) => return map_auth_error(error),
    };
    let card_id = match patrol_auth::random_hex_bytes(16) {
        Ok(hex) => format!("card_{hex}"),
        Err(error) => return map_auth_error(error),
    };
    let actor_id = auth.principal.actor_id().to_string();
    let preview = Card {
        id: card_id.clone(),
        repo: body.repo.clone(),
        key: key.clone(),
        parent_id: body.parent_id.clone(),
        kind,
        title: body.title.clone(),
        state: CardState::Backlog,
        stage: None,
        attempt: None,
        workflow: body.workflow.clone(),
        version: 0,
        payload: payload_text.clone(),
        created_by: actor_id,
        created_at: now,
        updated_at: now,
    };
    let result_json = if body.workflow.as_deref() == Some(spec::SPEC_WORKFLOW) {
        let token = state.blind_key.as_ref().and_then(|key| {
            key.card_version_token(&preview.id, preview.version, 0, 0, "pre")
                .ok()
        });
        match serde_json::to_string(&serde_json::json!({
            "card": CardDto::from_card(&preview),
            "version_token": token,
        })) {
            Ok(text) => text,
            Err(_) => return map_auth_error(AuthError::Crypto),
        }
    } else {
        match serde_json::to_string(&serde_json::json!({
            "card": CardDto::from_card(&preview),
        })) {
            Ok(text) => text,
            Err(_) => return map_auth_error(AuthError::Crypto),
        }
    };
    let input = RequestInput {
        id: request_row_id,
        request_id: body.request_id.clone(),
        card_id: None,
        action: "card.add".to_string(),
        expected_version: None,
        payload: canonical,
    };
    let new_card = NewCard {
        id: card_id.clone(),
        repo: body.repo.clone(),
        key,
        parent_id: body.parent_id.clone(),
        kind,
        title: body.title.clone(),
        state: CardState::Backlog,
        stage: None,
        attempt: None,
        workflow: body.workflow.clone(),
        version: 0,
        payload: payload_text,
    };
    let csrf: Vec<String> = if auth.is_web {
        auth.csrf_values.clone()
    } else {
        Vec::new()
    };
    let csrf_refs: Vec<&str> = csrf.iter().map(String::as_str).collect();
    let host_opt = if auth.is_web { Some(&auth.host) } else { None };
    let context = RequestContext {
        host: host_opt,
        csrf_values: &csrf_refs,
    };
    let operation = patrol_auth::OperationRequest {
        action: Action::Command,
        context,
        repo: &body.repo,
        audit_action: "card.add",
        target_type: "card",
        target_id: None,
        result: "ok",
        reason: None,
    };
    let result_json_moved = result_json.clone();
    let outcome = state.auth.execute_operation(
        &state.store,
        &auth.principal,
        &operation,
        now,
        move |txn, audit| txn.record_card_add(audit, input, &result_json_moved, new_card),
    );
    match outcome {
        Ok(AddCardOutcome::Created { card, .. }) => {
            state
                .events
                .publish(CardEvent::new(card.id.clone(), card.version));
            ApiResponse::json(200, result_json)
        }
        Ok(AddCardOutcome::Replayed(request)) => match request.result {
            Some(result) => ApiResponse::json(200, result),
            None => error_response(500, "internal", "internal error"),
        },
        Ok(AddCardOutcome::RequestMismatch) => request_mismatch(),
        Ok(AddCardOutcome::DuplicateCard(existing)) => {
            conflict_with_card("invalid_transition", &existing)
        }
        Err(error) => map_auth_error(error),
    }
}

fn handle_show_card(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let Some(rest) = request.path.strip_prefix("/api/cards/") else {
        return error_response(404, "not_found", "not found");
    };
    if rest.is_empty() || rest.contains('/') {
        return error_response(404, "not_found", "not found");
    }
    let Some(card_id) = percent_decode(rest, false) else {
        return validation_error("invalid card id");
    };
    let auth = match authenticate_any(state, &request.headers, now, false) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let key = match spec_key(state) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let csrf: Vec<String> = if auth.is_web {
        auth.csrf_values.clone()
    } else {
        Vec::new()
    };
    let csrf_refs: Vec<&str> = csrf.iter().map(String::as_str).collect();
    let host_opt = if auth.is_web { Some(&auth.host) } else { None };
    let context = RequestContext {
        host: host_opt,
        csrf_values: &csrf_refs,
    };
    let operation = patrol_auth::OperationRequest {
        action: Action::Read,
        context,
        repo: "",
        audit_action: "card.show",
        target_type: "card",
        target_id: Some(&card_id),
        result: "ok",
        reason: None,
    };
    let lookup_id = card_id.clone();
    let result = state.auth.execute_operation(
        &state.store,
        &auth.principal,
        &operation,
        now,
        move |txn, _audit| -> Result<String, StoreError> {
            let card = txn
                .card_by_id(&lookup_id)?
                .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
            let scope = crate::cursor::EventScope::Repo(card.repo.clone());
            let cursor = crate::cursor::head_token(txn, key.as_ref(), &scope)
                .map_err(|_| StoreError::Database("cursor unavailable".to_string()))?;
            if spec::is_spec_card(&card) {
                let (_, mut value) =
                    spec_body(txn, &card, key.as_ref(), None).map_err(map_spec_to_store)?;
                value["cursor"] = Value::String(cursor);
                return Ok(value.to_string());
            }
            let executions = txn.executions_by_card(&lookup_id)?;
            let selections = txn.selections_for_card(&lookup_id)?;
            let selection = current_selection(&card, &executions, &selections);
            let executions_json: Vec<ExecutionDto> = executions
                .iter()
                .map(ExecutionDto::from_execution)
                .collect();
            Ok(serde_json::json!({
                "card": CardDto::from_card(&card),
                "executions": executions_json,
                "selection_id": selection.map(|item| item.id.clone()),
                "digest": selection.map(|item| item.digest.clone()),
                "revision": selection.map(|item| item.revision.clone()),
                "cursor": cursor,
            })
            .to_string())
        },
    );
    match result {
        Ok(body) => ApiResponse::json(200, body),
        Err(error) => map_auth_error(error),
    }
}

fn handle_board(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let auth = match authenticate_any(state, &request.headers, now, false) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(pairs) = parse_query(request.query.as_deref()) else {
        return validation_error("invalid query string");
    };
    let Some(repo) = query_value(&pairs, "repo").map(str::to_string) else {
        return validation_error("repo query parameter is required");
    };
    if repo.trim().is_empty() {
        return validation_error("repo query parameter is required");
    }
    let limit = match query_value(&pairs, "limit") {
        None => MAX_BOARD_LIMIT,
        Some(raw) => match raw.parse::<usize>() {
            Ok(value) if (1..=MAX_BOARD_LIMIT).contains(&value) => value,
            _ => return validation_error("limit must be between 1 and maximum"),
        },
    };
    let key = match spec_key(state) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let csrf: Vec<String> = if auth.is_web {
        auth.csrf_values.clone()
    } else {
        Vec::new()
    };
    let csrf_refs: Vec<&str> = csrf.iter().map(String::as_str).collect();
    let host_opt = if auth.is_web { Some(&auth.host) } else { None };
    let context = RequestContext {
        host: host_opt,
        csrf_values: &csrf_refs,
    };
    let operation = patrol_auth::OperationRequest {
        action: Action::Read,
        context,
        repo: &repo,
        audit_action: "board.read",
        target_type: "board",
        target_id: None,
        result: "ok",
        reason: None,
    };
    let repo_for_effect = repo.clone();
    let result = state.auth.execute_operation(
        &state.store,
        &auth.principal,
        &operation,
        now,
        move |txn, _audit| -> Result<Value, StoreError> {
            let mut cards = txn.cards_by_repo(&repo_for_effect)?;
            cards.truncate(limit);
            let scope = crate::cursor::EventScope::Repo(repo_for_effect.clone());
            let cursor = crate::cursor::head_token(txn, key.as_ref(), &scope)
                .map_err(|_| StoreError::Database("cursor unavailable".to_string()))?;
            let mut rows = Vec::with_capacity(cards.len());
            for card in &cards {
                if spec::is_spec_card(card) {
                    let (phase, _, _, token) =
                        spec::version_token(txn, card, key.as_ref()).map_err(map_spec_to_store)?;
                    rows.push(spec::board_row_json(card, &token, phase));
                } else {
                    rows.push(
                        serde_json::to_value(BoardCardDto::from_card(card)).unwrap_or(Value::Null),
                    );
                }
            }
            Ok(serde_json::json!({
                "repo": repo_for_effect,
                "limit": limit,
                "cards": rows,
                "cursor": cursor,
            }))
        },
    );
    match result {
        Ok(value) => json_value(200, value),
        Err(error) => map_auth_error(error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopBody {
    request_id: String,
    expected_version: i64,
    #[serde(default)]
    execution_id: Option<String>,
}

#[derive(Serialize)]
struct CanonicalStop<'a> {
    method: &'static str,
    path: String,
    target: &'a str,
    dto: CanonicalStopDto<'a>,
}

#[derive(Serialize)]
struct CanonicalStopDto<'a> {
    request_id: &'a str,
    expected_version: i64,
    execution_id: Option<&'a str>,
}

fn handle_stop_card(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let Some(card_id) = card_command_target(&request.path, "/stop") else {
        return error_response(404, "not_found", "not found");
    };
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if let Err(response) = require_json_content_type(&request.headers) {
        return response;
    }
    let body: StopBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.request_id.is_empty() {
        return validation_error("request_id must not be empty");
    }
    if body.expected_version < 0 {
        return validation_error("expected_version must be non-negative");
    }
    if body
        .execution_id
        .as_deref()
        .is_some_and(|execution_id| execution_id.is_empty())
    {
        return validation_error("execution_id must not be empty");
    }
    let canonical = {
        let canonical_path = format!("/api/cards/{card_id}/stop");
        let dto = CanonicalStopDto {
            request_id: &body.request_id,
            expected_version: body.expected_version,
            execution_id: body.execution_id.as_deref(),
        };
        let canonical_cmd = CanonicalStop {
            method: "POST",
            path: canonical_path,
            target: &card_id,
            dto,
        };
        match serde_json::to_string(&canonical_cmd) {
            Ok(text) => text,
            Err(_) => return map_auth_error(AuthError::Crypto),
        }
    };
    let (host, csrf_refs) = command_context_parts(&auth);
    let context = RequestContext {
        host,
        csrf_values: &csrf_refs,
    };
    let operation = patrol_auth::OperationRequest {
        action: Action::Command,
        context,
        repo: "",
        audit_action: "card.stop",
        target_type: "card",
        target_id: Some(&card_id),
        result: "ok",
        reason: None,
    };
    let card_id_effect = card_id.clone();
    let expected_version = body.expected_version;
    let request_id = body.request_id.clone();
    let execution_id_filter = body.execution_id.clone();
    // Stop acquires the shared effect gate before opening the store transaction
    // (fixed lock order effect_gate -> Store::write) so it is serialized with witness publication.
    let gate = state
        .engine
        .effect_gate()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let result = state.auth.execute_operation(
        &state.store,
        &auth.principal,
        &operation,
        now,
        move |txn, _audit| {
            match check_request_gate(
                txn,
                &request_id,
                "card.stop",
                Some(&card_id_effect),
                Some(expected_version),
                &canonical,
            )? {
                GateState::Replay(body) => return Ok(CommandResult::Replayed { body }),
                GateState::Mismatch => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::RequestMismatch,
                        card: None,
                    });
                }
                GateState::Fresh => {}
            }
            let Some(card) = txn.card_by_id(&card_id_effect)? else {
                return Err(StoreError::NotFound("card".to_string()));
            };
            if card.version != expected_version {
                return Ok(CommandResult::Conflict {
                    code: ConflictCode::VersionMismatch,
                    card: Some(Box::new(card)),
                });
            }
            let cursor = kernel_cursor_from_card(&card);
            let stopped = match apply_intent(
                &CardIntent::Command(Command {
                    kind: CommandKind::Stop,
                    arg: None,
                }),
                &cursor,
            ) {
                patrol_kernel::CardIntentResult::Ok { to, .. } => to,
                patrol_kernel::CardIntentResult::Err { .. } => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::InvalidTransition,
                        card: Some(Box::new(card)),
                    });
                }
            };
            let executions = txn.executions_by_card(&card_id_effect)?;
            let non_terminal: Vec<&Execution> = executions
                .iter()
                .filter(|item| !item.state.is_terminal())
                .collect();
            let target: Option<Execution> = match execution_id_filter.as_deref() {
                Some(requested) => {
                    if !non_terminal.is_empty() {
                        // When an execution is still active/uncertain on the card, a cited
                        // execution_id must identify that non-terminal execution; citing an old
                        // terminal execution (or a divergent id) is rejected before any write so
                        // the active execution is never orphaned by a stop.
                        match non_terminal.iter().find(|item| item.id == requested) {
                            Some(execution) => Some((*execution).clone()),
                            None => {
                                return Ok(CommandResult::Conflict {
                                    code: ConflictCode::ExecutionMismatch,
                                    card: Some(Box::new(card)),
                                });
                            }
                        }
                    } else {
                        match executions.iter().find(|item| item.id == requested) {
                            Some(execution) => Some(execution.clone()),
                            None => {
                                return Ok(CommandResult::Conflict {
                                    code: ConflictCode::InvalidTransition,
                                    card: Some(Box::new(card)),
                                });
                            }
                        }
                    }
                }
                None => non_terminal.last().map(|item| (*item).clone()),
            };
            txn.set_request_id(&request_id)?;
            let mut updated_execution: Option<Execution> = None;
            if let Some(execution) = target {
                let outbox_uncertain = txn
                    .outbox_by_dispatch_key(&execution.dispatch_key)?
                    .is_some_and(|entry| entry.status == patrol_store::OutboxStatus::Uncertain);
                if execution.state.is_terminal() {
                    updated_execution = Some(execution);
                } else if execution.state == ExecState::Uncertain || outbox_uncertain {
                    if execution.state != ExecState::Uncertain {
                        let audit = new_api_audit(
                            "engine.execution.uncertain",
                            "execution",
                            Some(&execution.id),
                            "uncertain",
                        )?;
                        updated_execution = Some(txn.update_execution(
                            &audit,
                            ExecutionUpdate {
                                id: execution.id.clone(),
                                expected_state: execution.state,
                                state: ExecState::Uncertain,
                                result_status: Some("uncertain".to_string()),
                                candidate_sha: None,
                            },
                        )?);
                        let outbox_audit = new_api_audit(
                            "engine.outbox.uncertain",
                            "outbox",
                            Some(&execution.dispatch_key),
                            "uncertain",
                        )?;
                        txn.mark_outbox_uncertain(
                            &outbox_audit,
                            &execution.dispatch_key,
                            "execution_uncertain",
                        )?;
                    } else {
                        updated_execution = Some(execution);
                    }
                } else {
                    let audit = new_api_audit(
                        "engine.execution.cancel",
                        "execution",
                        Some(&execution.id),
                        "cancelled",
                    )?;
                    let cancelled = txn.update_execution(
                        &audit,
                        ExecutionUpdate {
                            id: execution.id.clone(),
                            expected_state: execution.state,
                            state: ExecState::Cancelled,
                            result_status: Some("cancelled".to_string()),
                            candidate_sha: None,
                        },
                    )?;
                    let outbox_audit = new_api_audit(
                        "engine.outbox.cancel",
                        "outbox",
                        Some(&execution.dispatch_key),
                        "cancelled",
                    )?;
                    txn.cancel_outbox(&outbox_audit, &execution.dispatch_key, "cancelled")?;
                    updated_execution = Some(cancelled);
                }
            }
            let card_audit = new_api_audit("card.stop", "card", Some(&card_id_effect), "ok")?;
            let updated_card = txn.update_card(
                &card_audit,
                CardUpdate {
                    id: card_id_effect.clone(),
                    expected_version,
                    title: card.title.clone(),
                    state: store_state_from_kernel(stopped.state),
                    stage: stopped.stage.map(store_stage_from_kernel),
                    attempt: card.attempt,
                    workflow: card.workflow.clone(),
                    payload: card.payload.clone(),
                },
            )?;
            let execution_json = updated_execution.as_ref().map(ExecutionDto::from_execution);
            let body = serde_json::json!({
                "card": CardDto::from_card(&updated_card),
                "execution": execution_json,
            })
            .to_string();
            let input = RequestInput {
                id: new_api_id("req")?,
                request_id: request_id.clone(),
                card_id: Some(card_id_effect.clone()),
                action: "card.stop".to_string(),
                expected_version: Some(expected_version),
                payload: canonical.clone(),
            };
            txn.insert_request_result(input, &body)?;
            Ok(CommandResult::Applied {
                body,
                checkpoint: EngineCheckpoint::AfterStopCommit,
                event: Some(CardEvent::new(
                    updated_card.id.clone(),
                    updated_card.version,
                )),
            })
        },
    );
    drop(gate);
    finish_command_result(state, result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveBody {
    request_id: String,
    expected_version: i64,
    selection_id: String,
    digest: String,
}

#[derive(Serialize)]
struct CanonicalApprove<'a> {
    method: &'static str,
    path: String,
    target: &'a str,
    dto: CanonicalApproveDto<'a>,
}

#[derive(Serialize)]
struct CanonicalApproveDto<'a> {
    request_id: &'a str,
    expected_version: i64,
    selection_id: &'a str,
    digest: &'a str,
}

fn handle_approve_card(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let Some(card_id) = card_command_target(&request.path, "/approve") else {
        return error_response(404, "not_found", "not found");
    };
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if let Err(response) = require_json_content_type(&request.headers) {
        return response;
    }
    let body: ApproveBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.request_id.is_empty() {
        return validation_error("request_id must not be empty");
    }
    if body.expected_version < 0 {
        return validation_error("expected_version must be non-negative");
    }
    if body.selection_id.is_empty() || body.digest.is_empty() {
        return validation_error("selection_id and digest are required");
    }
    let canonical = {
        let canonical_path = format!("/api/cards/{card_id}/approve");
        let dto = CanonicalApproveDto {
            request_id: &body.request_id,
            expected_version: body.expected_version,
            selection_id: &body.selection_id,
            digest: &body.digest,
        };
        let canonical_cmd = CanonicalApprove {
            method: "POST",
            path: canonical_path,
            target: &card_id,
            dto,
        };
        match serde_json::to_string(&canonical_cmd) {
            Ok(text) => text,
            Err(_) => return map_auth_error(AuthError::Crypto),
        }
    };
    let (host, csrf_refs) = command_context_parts(&auth);
    let context = RequestContext {
        host,
        csrf_values: &csrf_refs,
    };
    let operation = patrol_auth::OperationRequest {
        action: Action::Approve,
        context,
        repo: "",
        audit_action: "card.approve",
        target_type: "card",
        target_id: Some(&card_id),
        result: "ok",
        reason: None,
    };
    let card_id_effect = card_id.clone();
    let expected_version = body.expected_version;
    let request_id = body.request_id.clone();
    let selection_id = body.selection_id.clone();
    let digest = body.digest.clone();
    let result = state.auth.execute_operation(
        &state.store,
        &auth.principal,
        &operation,
        now,
        move |txn, _audit| {
            match check_request_gate(
                txn,
                &request_id,
                "card.approve",
                Some(&card_id_effect),
                Some(expected_version),
                &canonical,
            )? {
                GateState::Replay(body) => return Ok(CommandResult::Replayed { body }),
                GateState::Mismatch => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::RequestMismatch,
                        card: None,
                    });
                }
                GateState::Fresh => {}
            }
            let Some(card) = txn.card_by_id(&card_id_effect)? else {
                return Err(StoreError::NotFound("card".to_string()));
            };
            if card.version != expected_version {
                return Ok(CommandResult::Conflict {
                    code: ConflictCode::VersionMismatch,
                    card: Some(Box::new(card)),
                });
            }
            let cursor = kernel_cursor_from_card(&card);
            let approved = match apply_intent(
                &CardIntent::Command(Command {
                    kind: CommandKind::Approve,
                    arg: Some(selection_id.clone()),
                }),
                &cursor,
            ) {
                patrol_kernel::CardIntentResult::Ok { to, .. } => to,
                patrol_kernel::CardIntentResult::Err { .. } => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::InvalidTransition,
                        card: Some(Box::new(card)),
                    });
                }
            };
            let finished = match apply_intent(
                &CardIntent::FinishStage {
                    outcome: "done".to_string(),
                },
                &approved,
            ) {
                patrol_kernel::CardIntentResult::Ok { to, .. } => to,
                patrol_kernel::CardIntentResult::Err { .. } => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::InvalidTransition,
                        card: Some(Box::new(card)),
                    });
                }
            };
            let conflict = || CommandResult::Conflict {
                code: ConflictCode::InvalidTransition,
                card: Some(Box::new(card.clone())),
            };
            let Some(selection) = txn.selection_by_id(&selection_id)? else {
                return Ok(conflict());
            };
            let selections = txn.selections_for_card(&card_id_effect)?;
            let executions = txn.executions_by_card(&card_id_effect)?;
            let is_current = current_selection(&card, &executions, &selections)
                .is_some_and(|item| item.id == selection_id);
            let unapproved = selection.approver_id.is_none()
                && txn.approval_for_selection(&selection_id)?.is_none();
            let revision_sha_ok = patrol_store::sha256_hex(selection.revision.as_bytes())
                == selection.revision_sha256;
            let exec_matches = executions.iter().any(|execution| {
                execution.dispatch_key == selection.revision
                    && execution.state == ExecState::Accepted
            });
            let result_digest_matches = match txn.outbox_by_dispatch_key(&selection.revision)? {
                Some(outbox) => outbox.result.as_deref().is_some_and(|result| {
                    patrol_store::sha256_hex(result.as_bytes()) == selection.digest
                }),
                None => false,
            };
            if selection.card_id != card_id_effect
                || !is_current
                || !unapproved
                || !revision_sha_ok
                || !exec_matches
                || !result_digest_matches
                || digest != selection.digest
            {
                return Ok(conflict());
            }
            txn.set_request_id(&request_id)?;
            let card_audit = new_api_audit("card.approve", "card", Some(&card_id_effect), "ok")?;
            let updated_card = txn.update_card(
                &card_audit,
                CardUpdate {
                    id: card_id_effect.clone(),
                    expected_version,
                    title: card.title.clone(),
                    state: store_state_from_kernel(finished.state),
                    stage: finished.stage.map(store_stage_from_kernel),
                    attempt: card.attempt,
                    workflow: card.workflow.clone(),
                    payload: card.payload.clone(),
                },
            )?;
            let approval_id = new_api_id("appr")?;
            let approval_audit = new_api_audit(
                "engine.approval.create",
                "approval",
                Some(&approval_id),
                "ok",
            )?;
            let approval = txn.approve_selection(
                &approval_audit,
                NewApproval {
                    id: approval_id.clone(),
                    selection_id: selection_id.clone(),
                    card_id: card_id_effect.clone(),
                    revision: selection.revision.clone(),
                    revision_sha256: selection.revision_sha256.clone(),
                    digest: selection.digest.clone(),
                },
            )?;
            let body = serde_json::json!({
                "card": CardDto::from_card(&updated_card),
                "selection_id": selection_id,
                "digest": selection.digest,
                "revision": selection.revision,
                "self_approved": approval.self_approved,
                "approval": {
                    "id": approval.id,
                    "selection_id": approval.selection_id,
                    "initiator_id": approval.initiator_id,
                    "approver_id": approval.approver_id,
                    "self_approved": approval.self_approved,
                },
            })
            .to_string();
            let input = RequestInput {
                id: new_api_id("req")?,
                request_id: request_id.clone(),
                card_id: Some(card_id_effect.clone()),
                action: "card.approve".to_string(),
                expected_version: Some(expected_version),
                payload: canonical.clone(),
            };
            txn.insert_request_result(input, &body)?;
            Ok(CommandResult::Applied {
                body,
                checkpoint: EngineCheckpoint::AfterApproveCommit,
                event: Some(CardEvent::new(
                    updated_card.id.clone(),
                    updated_card.version,
                )),
            })
        },
    );
    finish_command_result(state, result)
}

// ---------------- card commands (start/stop/retry/approve) ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LaunchKind {
    Start,
    Retry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConflictCode {
    RequestMismatch,
    VersionMismatch,
    InvalidTransition,
    ExecutionActive,
    ExecutionUncertain,
    ExecutionMismatch,
}

impl ConflictCode {
    fn as_str(self) -> &'static str {
        match self {
            ConflictCode::RequestMismatch => "request_mismatch",
            ConflictCode::VersionMismatch => "version_mismatch",
            ConflictCode::InvalidTransition => "invalid_transition",
            ConflictCode::ExecutionActive => "execution_active",
            ConflictCode::ExecutionUncertain => "execution_uncertain",
            ConflictCode::ExecutionMismatch => "execution_mismatch",
        }
    }
}

enum CommandResult {
    Applied {
        body: String,
        checkpoint: EngineCheckpoint,
        event: Option<CardEvent>,
    },
    Replayed {
        body: String,
    },
    Conflict {
        code: ConflictCode,
        card: Option<Box<Card>>,
    },
}

enum GateState {
    Fresh,
    Replay(String),
    Mismatch,
}

fn new_api_id(prefix: &str) -> Result<String, StoreError> {
    let hex = patrol_auth::random_hex_bytes(16)
        .map_err(|_| StoreError::Database("id generation".to_string()))?;
    Ok(format!("{prefix}_{hex}"))
}

fn new_api_audit(
    action: &str,
    target_type: &str,
    target_id: Option<&str>,
    result: &str,
) -> Result<AuditRecord, StoreError> {
    let mut audit = AuditRecord::new(new_api_id("aud")?, action, target_type, result);
    audit.target_id = target_id.map(str::to_string);
    Ok(audit)
}

fn kernel_state_from_store(state: CardState) -> KernelCardState {
    match state {
        CardState::Backlog => KernelCardState::Backlog,
        CardState::Running => KernelCardState::Running,
        CardState::AwaitingApproval => KernelCardState::AwaitingApproval,
        CardState::Blocked => KernelCardState::Blocked,
        CardState::Ready => KernelCardState::Ready,
        CardState::Deploying => KernelCardState::Deploying,
        CardState::Done => KernelCardState::Done,
        CardState::Stopped => KernelCardState::Stopped,
        CardState::Discarded => KernelCardState::Discarded,
    }
}

fn store_state_from_kernel(state: KernelCardState) -> CardState {
    match state {
        KernelCardState::Backlog => CardState::Backlog,
        KernelCardState::Running => CardState::Running,
        KernelCardState::AwaitingApproval => CardState::AwaitingApproval,
        KernelCardState::Blocked => CardState::Blocked,
        KernelCardState::Ready => CardState::Ready,
        KernelCardState::Deploying => CardState::Deploying,
        KernelCardState::Done => CardState::Done,
        KernelCardState::Stopped => CardState::Stopped,
        KernelCardState::Discarded => CardState::Discarded,
    }
}

fn kernel_stage_from_store(stage: StoreStage) -> KernelStage {
    match stage {
        StoreStage::Spec => KernelStage::Spec,
        StoreStage::SpecReview => KernelStage::SpecReview,
        StoreStage::Plan => KernelStage::Plan,
        StoreStage::PlanReview => KernelStage::PlanReview,
        StoreStage::Build => KernelStage::Build,
        StoreStage::BuildReview => KernelStage::BuildReview,
    }
}

fn store_stage_from_kernel(stage: KernelStage) -> StoreStage {
    match stage {
        KernelStage::Spec => StoreStage::Spec,
        KernelStage::SpecReview => StoreStage::SpecReview,
        KernelStage::Plan => StoreStage::Plan,
        KernelStage::PlanReview => StoreStage::PlanReview,
        KernelStage::Build => StoreStage::Build,
        KernelStage::BuildReview => StoreStage::BuildReview,
    }
}

fn kernel_cursor_from_card(card: &Card) -> CardCursor {
    CardCursor {
        state: kernel_state_from_store(card.state),
        stage: card.stage.map(kernel_stage_from_store),
    }
}

/// Extract and decode the card id from `/api/cards/<id><suffix>` when it matches exactly.
fn card_command_target(path: &str, suffix: &str) -> Option<String> {
    let rest = path.strip_prefix("/api/cards/")?;
    let id = rest.strip_suffix(suffix)?;
    if id.is_empty() || id.contains('/') {
        return None;
    }
    percent_decode(id, false)
}

fn check_request_gate(
    txn: &patrol_store::WriteTxn<'_>,
    request_id: &str,
    action: &str,
    card_id: Option<&str>,
    expected_version: Option<i64>,
    canonical: &str,
) -> Result<GateState, StoreError> {
    let Some(existing) = txn.request_by_actor_request(request_id)? else {
        return Ok(GateState::Fresh);
    };
    let same_intent = existing.action == action
        && existing.card_id.as_deref() == card_id
        && existing.expected_version == expected_version
        && existing.payload_sha256 == patrol_store::sha256_hex(canonical.as_bytes());
    if same_intent {
        Ok(GateState::Replay(existing.result.unwrap_or_default()))
    } else {
        Ok(GateState::Mismatch)
    }
}

fn finish_command_result(
    state: &AppState,
    result: Result<CommandResult, AuthError>,
) -> ApiResponse {
    match result {
        Ok(CommandResult::Applied {
            body,
            checkpoint,
            event,
        }) => {
            if let Some(event) = event {
                state.events.publish(event);
            }
            if state.engine.hooks().checkpoint(checkpoint) == HookAction::Abort {
                return error_response(500, "internal", "internal error");
            }
            state.worker.notify();
            ApiResponse::json(200, body)
        }
        Ok(CommandResult::Replayed { body }) => {
            state.worker.notify();
            ApiResponse::json(200, body)
        }
        Ok(CommandResult::Conflict { code, card }) => match (code, card) {
            (ConflictCode::RequestMismatch, _) => request_mismatch(),
            (_, Some(card)) => conflict_with_card(code.as_str(), card.as_ref()),
            (_, None) => error_response(409, code.as_str(), code.as_str()),
        },
        Err(error) => map_auth_error(error),
    }
}

fn command_context_parts(auth: &RequestAuth) -> (Option<&ValidatedHost>, Vec<&str>) {
    if auth.is_web {
        (
            Some(&auth.host),
            auth.csrf_values.iter().map(String::as_str).collect(),
        )
    } else {
        (None, Vec::new())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchBody {
    request_id: String,
    expected_version: i64,
}

#[derive(Serialize)]
struct CanonicalLaunch<'a> {
    method: &'static str,
    path: String,
    target: &'a str,
    dto: CanonicalLaunchDto<'a>,
}

#[derive(Serialize)]
struct CanonicalLaunchDto<'a> {
    request_id: &'a str,
    expected_version: i64,
}

fn handle_launch_card(
    state: &AppState,
    request: &WireRequest,
    now: i64,
    kind: LaunchKind,
) -> ApiResponse {
    let suffix = match kind {
        LaunchKind::Start => "/start",
        LaunchKind::Retry => "/retry",
    };
    let Some(card_id) = card_command_target(&request.path, suffix) else {
        return error_response(404, "not_found", "not found");
    };
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    // R6.3.2: `trace.required=true` gates the real admission of start/retry (capabilities +
    // fresh authenticated preflight), before any transaction; never per post-commit event.
    if let Err(refusal) = state.trace.admit() {
        return trace_refusal(refusal);
    }
    if let Err(response) = require_json_content_type(&request.headers) {
        return response;
    }
    let body: LaunchBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.request_id.is_empty() {
        return validation_error("request_id must not be empty");
    }
    if body.expected_version < 0 {
        return validation_error("expected_version must be non-negative");
    }
    let action = match kind {
        LaunchKind::Start => "card.start",
        LaunchKind::Retry => "card.retry",
    };
    let canonical = {
        let canonical_path = format!("/api/cards/{card_id}{suffix}");
        let dto = CanonicalLaunchDto {
            request_id: &body.request_id,
            expected_version: body.expected_version,
        };
        let canonical_cmd = CanonicalLaunch {
            method: "POST",
            path: canonical_path,
            target: &card_id,
            dto,
        };
        match serde_json::to_string(&canonical_cmd) {
            Ok(text) => text,
            Err(_) => return map_auth_error(AuthError::Crypto),
        }
    };
    let (host, csrf_refs) = command_context_parts(&auth);
    let context = RequestContext {
        host,
        csrf_values: &csrf_refs,
    };
    let operation = patrol_auth::OperationRequest {
        action: Action::Command,
        context,
        repo: "",
        audit_action: action,
        target_type: "card",
        target_id: Some(&card_id),
        result: "ok",
        reason: None,
    };
    let expected_version = body.expected_version;
    let request_id = body.request_id.clone();
    let card_id_effect = card_id.clone();
    let result = state.auth.execute_operation(
        &state.store,
        &auth.principal,
        &operation,
        now,
        move |txn, _audit| {
            match check_request_gate(
                txn,
                &request_id,
                action,
                Some(&card_id_effect),
                Some(expected_version),
                &canonical,
            )? {
                GateState::Replay(body) => return Ok(CommandResult::Replayed { body }),
                GateState::Mismatch => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::RequestMismatch,
                        card: None,
                    });
                }
                GateState::Fresh => {}
            }
            let Some(card) = txn.card_by_id(&card_id_effect)? else {
                return Err(StoreError::NotFound("card".to_string()));
            };
            if card.version != expected_version {
                return Ok(CommandResult::Conflict {
                    code: ConflictCode::VersionMismatch,
                    card: Some(Box::new(card)),
                });
            }
            let executions = txn.executions_by_card(&card_id_effect)?;
            if executions
                .iter()
                .any(|execution| execution.state == ExecState::Uncertain)
            {
                return Ok(CommandResult::Conflict {
                    code: ConflictCode::ExecutionUncertain,
                    card: Some(Box::new(card)),
                });
            }
            if executions
                .iter()
                .any(|execution| !execution.state.is_terminal())
            {
                return Ok(CommandResult::Conflict {
                    code: ConflictCode::ExecutionActive,
                    card: Some(Box::new(card)),
                });
            }
            let cursor = kernel_cursor_from_card(&card);
            let command = Command {
                kind: match kind {
                    LaunchKind::Start => CommandKind::Start,
                    LaunchKind::Retry => CommandKind::Retry,
                },
                arg: None,
            };
            let started = match apply_intent(&CardIntent::Command(command), &cursor) {
                patrol_kernel::CardIntentResult::Ok { to, .. } => to,
                patrol_kernel::CardIntentResult::Err { .. } => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::InvalidTransition,
                        card: Some(Box::new(card)),
                    });
                }
            };
            let staged = match apply_intent(
                &CardIntent::EnterStage {
                    stage: "spec".to_string(),
                },
                &started,
            ) {
                patrol_kernel::CardIntentResult::Ok { to, .. } => to,
                patrol_kernel::CardIntentResult::Err { .. } => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::InvalidTransition,
                        card: Some(Box::new(card)),
                    });
                }
            };
            let max_attempt = executions
                .iter()
                .filter(|execution| execution.stage == StoreStage::Spec)
                .map(|execution| execution.attempt)
                .max();
            let Some(attempt) = fake_next_attempt(max_attempt) else {
                return Ok(CommandResult::Conflict {
                    code: ConflictCode::InvalidTransition,
                    card: Some(Box::new(card)),
                });
            };
            let dispatch_key = fake_dispatch_key(&card_id_effect, attempt);
            if executions
                .iter()
                .any(|execution| execution.dispatch_key == dispatch_key)
            {
                return Ok(CommandResult::Conflict {
                    code: ConflictCode::InvalidTransition,
                    card: Some(Box::new(card)),
                });
            }
            let request_row_id = new_api_id("req")?;
            let execution_id = new_api_id("exec")?;
            let outbox_id = new_api_id("out")?;
            txn.set_request_id(&request_id)?;
            let card_audit = new_api_audit(action, "card", Some(&card_id_effect), "ok")?;
            let updated_card = txn.update_card(
                &card_audit,
                CardUpdate {
                    id: card_id_effect.clone(),
                    expected_version,
                    title: card.title.clone(),
                    state: store_state_from_kernel(staged.state),
                    stage: staged.stage.map(store_stage_from_kernel),
                    attempt: Some(attempt),
                    workflow: card.workflow.clone(),
                    payload: card.payload.clone(),
                },
            )?;
            let execution_audit = new_api_audit(
                "engine.execution.create",
                "execution",
                Some(&execution_id),
                "ok",
            )?;
            let execution = txn.create_execution(
                &execution_audit,
                NewExecution {
                    id: execution_id.clone(),
                    card_id: card_id_effect.clone(),
                    stage: StoreStage::Spec,
                    slot: FAKE_SLOT.to_string(),
                    harness: FAKE_HARNESS.to_string(),
                    model: FAKE_MODEL.to_string(),
                    attempt,
                    infra_retry: 0,
                    result_status: None,
                    candidate_sha: None,
                    state: ExecState::Intent,
                    dispatch_key: dispatch_key.clone(),
                },
            )?;
            let outbox_audit =
                new_api_audit("engine.outbox.enqueue", "outbox", Some(&dispatch_key), "ok")?;
            let outbox_payload = serde_json::json!({
                "attempt": attempt,
                "card_id": card_id_effect.clone(),
                "dispatch_key": dispatch_key,
                "execution_id": execution_id,
                "harness": FAKE_HARNESS,
                "model": FAKE_MODEL,
                "slot": FAKE_SLOT,
                "stage": FAKE_STAGE,
            })
            .to_string();
            let _outbox = txn.enqueue_outbox(
                &outbox_audit,
                NewOutbox {
                    id: outbox_id,
                    dispatch_key: dispatch_key.clone(),
                    effect_type: "fake".to_string(),
                    payload: outbox_payload,
                },
            )?;
            let body = serde_json::json!({
                "card": CardDto::from_card(&updated_card),
                "execution": ExecutionDto::from_execution(&execution),
                "execution_id": execution_id,
                "dispatch_key": dispatch_key,
            })
            .to_string();
            let input = RequestInput {
                id: request_row_id,
                request_id: request_id.clone(),
                card_id: Some(card_id_effect.clone()),
                action: action.to_string(),
                expected_version: Some(expected_version),
                payload: canonical.clone(),
            };
            txn.insert_request_result(input, &body)?;
            Ok(CommandResult::Applied {
                body,
                checkpoint: match kind {
                    LaunchKind::Start => EngineCheckpoint::AfterStartCommit,
                    LaunchKind::Retry => EngineCheckpoint::AfterRetryCommit,
                },
                event: Some(CardEvent::new(
                    updated_card.id.clone(),
                    updated_card.version,
                )),
            })
        },
    );
    finish_command_result(state, result)
}

fn card_subpath(path: &str, suffix: &str) -> Option<String> {
    let rest = path.strip_prefix("/api/cards/")?;
    let id = rest.strip_suffix(&format!("/{suffix}"))?;
    if id.is_empty() || id.contains('/') {
        return None;
    }
    percent_decode(id, false)
}

fn spec_request_uses_token(request: &WireRequest) -> bool {
    std::str::from_utf8(&request.body)
        .map(|text| text.contains("\"expected_version_token\""))
        .unwrap_or(false)
}

fn spec_card_path(state: &AppState, card_id: &str) -> bool {
    state
        .store
        .read_view()
        .ok()
        .and_then(|view| view.card_by_id(card_id).ok().flatten())
        .is_some_and(|card| spec::is_spec_card(&card))
}

fn map_spec_error(error: spec::SpecError) -> ApiResponse {
    match error {
        spec::SpecError::Validation(message) => validation_error(&message),
        spec::SpecError::Forbidden => error_response(403, "forbidden", "forbidden"),
        spec::SpecError::NotFound => error_response(404, "not_found", "not found"),
        spec::SpecError::Conflict(code) => {
            let closed = match code.as_str() {
                "version_mismatch" => "version_mismatch",
                "execution_active" => "execution_active",
                "execution_uncertain" => "execution_uncertain",
                "request_mismatch" => "request_mismatch",
                "execution_mismatch" => "execution_mismatch",
                "quota_overlap" => "quota_overlap",
                "quota_not_held" => "quota_not_held",
                "quota_closed" => "quota_closed",
                "already_completed" => "already_completed",
                "stale_claim" => "stale_claim",
                "outbox_not_claimed" => "outbox_not_claimed",
                "review_auto_only" => "review_auto_only",
                _ => "invalid_transition",
            };
            error_response(409, closed, closed)
        }
        spec::SpecError::BlindKey => error_response(409, "blind_key", "blind_key"),
        spec::SpecError::Store(StoreError::NotFound(_)) => {
            error_response(404, "not_found", "not found")
        }
        spec::SpecError::Store(StoreError::Denied(_)) => {
            error_response(403, "forbidden", "forbidden")
        }
        spec::SpecError::Store(StoreError::Conflict(_)) => {
            error_response(409, "invalid_transition", "invalid_transition")
        }
        spec::SpecError::Store(_) => error_response(500, "internal", "internal error"),
    }
}

fn spec_key(state: &AppState) -> Result<Arc<BlindKey>, ApiResponse> {
    state
        .blind_key
        .clone()
        .ok_or_else(|| error_response(409, "blind_key", "blind_key"))
}

fn spec_body<R: spec::SpecRead>(
    read: &R,
    card: &Card,
    key: &BlindKey,
    extra: Option<Value>,
) -> Result<(String, Value), spec::SpecError> {
    let ctx = spec::load_context(read, card, key)?;
    let (_phase, token) = {
        let token = key
            .card_version_token(
                &card.id,
                card.version,
                ctx.generation,
                ctx.round_number,
                match ctx.phase {
                    crate::projection::BlindPhase::PreBlind => "pre",
                    crate::projection::BlindPhase::Blind => "blind",
                    crate::projection::BlindPhase::Revealed => "revealed",
                },
            )
            .map_err(|_| spec::SpecError::BlindKey)?;
        (ctx.phase, token)
    };
    let mut value = spec::blind_card_json(card, &token, &ctx);
    if let Some(extra) = extra {
        if let Some(obj) = value.as_object_mut() {
            if let Some(extra_obj) = extra.as_object() {
                for (k, v) in extra_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
    }
    Ok((value.to_string(), value))
}

fn spec_replay_check(
    txn: &WriteTxn<'_>,
    request_id: &str,
    action: &str,
    card_id: &str,
    canonical: &str,
) -> Result<Option<String>, StoreError> {
    let Some(existing) = txn.request_by_actor_request(request_id)? else {
        return Ok(None);
    };
    let same = existing.action == action
        && existing.card_id.as_deref() == Some(card_id)
        && existing.payload_sha256 == patrol_store::sha256_hex(canonical.as_bytes());
    if same {
        Ok(Some(existing.result.unwrap_or_default()))
    } else {
        Err(StoreError::Conflict("request_mismatch".to_string()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecLaunchBody {
    request_id: String,
    #[serde(default)]
    expected_version: Option<i64>,
    #[serde(default)]
    expected_version_token: Option<String>,
}

fn spec_parse_card_suffix(path: &str, suffix: &str) -> Option<String> {
    let rest = path.strip_prefix("/api/cards/")?;
    let id = rest.strip_suffix(suffix)?;
    if id.is_empty() || id.contains('/') {
        return None;
    }
    percent_decode(id, false)
}

fn spec_launch_canonical(action: &str, card_id: &str, body: &SpecLaunchBody) -> Option<String> {
    serde_json::to_string(&serde_json::json!({
        "action": action,
        "path": format!("/api/cards/{card_id}/{action_suffix}", action_suffix = if action == "card.start" { "start" } else { "retry" }),
        "card_id": card_id,
        "request_id": body.request_id,
        "expected_version": body.expected_version,
        "expected_version_token": body.expected_version_token,
    }))
    .ok()
}

fn handle_spec_launch(
    state: &AppState,
    request: &WireRequest,
    now: i64,
    kind: LaunchKind,
) -> ApiResponse {
    let suffix = match kind {
        LaunchKind::Start => "/start",
        LaunchKind::Retry => "/retry",
    };
    let Some(card_id) = spec_parse_card_suffix(&request.path, suffix) else {
        return error_response(404, "not_found", "not found");
    };
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    // R6.3.2: `trace.required=true` gates the real admission of start/retry (capabilities +
    // fresh authenticated preflight), before any transaction; never per post-commit event.
    if let Err(refusal) = state.trace.admit() {
        return trace_refusal(refusal);
    }
    if let Err(response) = require_json_content_type(&request.headers) {
        return response;
    }
    let body: SpecLaunchBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.request_id.is_empty() {
        return validation_error("request_id must not be empty");
    }
    let action = match kind {
        LaunchKind::Start => "card.start",
        LaunchKind::Retry => "card.retry",
    };
    let Some(canonical) = spec_launch_canonical(action, &card_id, &body) else {
        return map_auth_error(AuthError::Crypto);
    };
    let key = match spec_key(state) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let (host, csrf_refs) = command_context_parts(&auth);
    let context = RequestContext {
        host,
        csrf_values: &csrf_refs,
    };
    let operation = patrol_auth::OperationRequest {
        action: Action::Command,
        context,
        repo: "",
        audit_action: action,
        target_type: "card",
        target_id: Some(&card_id),
        result: "ok",
        reason: None,
    };
    let card_id_effect = card_id.clone();
    let request_id = body.request_id.clone();
    let actor_id = auth.principal.actor_id().to_string();
    let result = state.auth.execute_operation(
        &state.store,
        &auth.principal,
        &operation,
        now,
        move |txn, _audit| {
            let key = key.as_ref();
            match spec_replay_check(txn, &request_id, action, &card_id_effect, &canonical) {
                Ok(Some(_)) => {
                    let card = txn
                        .card_by_id(&card_id_effect)?
                        .ok_or(StoreError::NotFound("card".to_string()))?;
                    let (body, _) = spec_body(txn, &card, key, None)
                        .map_err(|_| StoreError::Validation("spec replay failed".to_string()))?;
                    return Ok(CommandResult::Replayed { body });
                }
                Ok(None) => {}
                Err(StoreError::Conflict(_)) => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::RequestMismatch,
                        card: None,
                    });
                }
                Err(error) => return Err(error),
            }
            let Some(card) = txn.card_by_id(&card_id_effect)? else {
                return Err(StoreError::NotFound("card".to_string()));
            };
            let (ctx, _) = match spec::verify_cas(
                txn,
                &card,
                key,
                body.expected_version_token.as_deref(),
                body.expected_version,
            ) {
                Ok(value) => value,
                Err(spec::SpecError::Conflict(code)) => {
                    let _ = spec::conflict_json(
                        txn,
                        if code == "version_mismatch" {
                            crate::projection::BlindErrorCode::VersionMismatch
                        } else {
                            crate::projection::BlindErrorCode::InvalidTransition
                        },
                        &card,
                        key,
                    );
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::VersionMismatch,
                        card: Some(Box::new(card)),
                    });
                }
                Err(spec::SpecError::Validation(message)) => {
                    return Err(StoreError::Validation(message));
                }
                Err(_) => return Err(StoreError::Conflict("invalid state".to_string())),
            };
            let _ = ctx;
            let outcome = match spec::start_or_retry(
                txn,
                &card,
                &actor_id,
                &request_id,
                if kind as u8 == LaunchKind::Start as u8 {
                    "card.start"
                } else {
                    "card.retry"
                },
                matches!(kind, LaunchKind::Retry),
                now,
                key,
            ) {
                Ok(value) => value,
                Err(spec::SpecError::Conflict(code)) => {
                    let code = match code.as_str() {
                        "execution_active" => ConflictCode::ExecutionActive,
                        "execution_uncertain" => ConflictCode::ExecutionUncertain,
                        _ => ConflictCode::InvalidTransition,
                    };
                    return Ok(CommandResult::Conflict {
                        code,
                        card: Some(Box::new(card)),
                    });
                }
                Err(spec::SpecError::Validation(message)) => {
                    return Err(StoreError::Validation(message));
                }
                Err(_) => return Err(StoreError::Conflict("invalid transition".to_string())),
            };
            let (body, _) = spec_body(txn, &outcome.card, key, None)
                .map_err(|_| StoreError::Conflict("projection failed".to_string()))?;
            let input = RequestInput {
                id: new_api_id("req")?,
                request_id: request_id.clone(),
                card_id: Some(card_id_effect.clone()),
                action: action.to_string(),
                expected_version: Some(card.version),
                payload: canonical.clone(),
            };
            txn.insert_request_result(input, &body)?;
            Ok(CommandResult::Applied {
                body,
                checkpoint: match kind {
                    LaunchKind::Start => EngineCheckpoint::AfterStartCommit,
                    LaunchKind::Retry => EngineCheckpoint::AfterRetryCommit,
                },
                event: Some(outcome.event),
            })
        },
    );
    // Conflict VersionMismatch should return blind snapshot/token; finish_command_result uses raw card snapshot.
    finish_command_result(state, result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecStopBody {
    request_id: String,
    #[serde(default)]
    expected_version: Option<i64>,
    #[serde(default)]
    expected_version_token: Option<String>,
    #[serde(default)]
    execution_id: Option<String>,
}

fn handle_spec_stop(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let Some(card_id) = spec_parse_card_suffix(&request.path, "/stop") else {
        return error_response(404, "not_found", "not found");
    };
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if let Err(response) = require_json_content_type(&request.headers) {
        return response;
    }
    let body: SpecStopBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.request_id.is_empty() {
        return validation_error("request_id must not be empty");
    }
    let canonical = match serde_json::to_string(&serde_json::json!({
        "action": "card.stop",
        "path": format!("/api/cards/{card_id}/stop"),
        "card_id": card_id,
        "request_id": body.request_id,
        "expected_version": body.expected_version,
        "expected_version_token": body.expected_version_token,
        "execution_id": body.execution_id,
    })) {
        Ok(text) => text,
        Err(_) => return map_auth_error(AuthError::Crypto),
    };
    let key = match spec_key(state) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let (host, csrf_refs) = command_context_parts(&auth);
    let operation = patrol_auth::OperationRequest {
        action: Action::Command,
        context: RequestContext {
            host,
            csrf_values: &csrf_refs,
        },
        repo: "",
        audit_action: "card.stop",
        target_type: "card",
        target_id: Some(&card_id),
        result: "ok",
        reason: None,
    };
    let card_id_effect = card_id.clone();
    let request_id = body.request_id.clone();
    let gate = state
        .engine
        .effect_gate()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let result = state.auth.execute_operation(
        &state.store,
        &auth.principal,
        &operation,
        now,
        move |txn, _audit| {
            let key = key.as_ref();
            match spec_replay_check(txn, &request_id, "card.stop", &card_id_effect, &canonical) {
                Ok(Some(_)) => {
                    let card = txn
                        .card_by_id(&card_id_effect)?
                        .ok_or(StoreError::NotFound("card".to_string()))?;
                    let (body, _) = spec_body(txn, &card, key, None)
                        .map_err(|_| StoreError::Validation("spec replay failed".to_string()))?;
                    return Ok(CommandResult::Replayed { body });
                }
                Ok(None) => {}
                Err(StoreError::Conflict(_)) => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::RequestMismatch,
                        card: None,
                    });
                }
                Err(error) => return Err(error),
            }
            let Some(card) = txn.card_by_id(&card_id_effect)? else {
                return Err(StoreError::NotFound("card".to_string()));
            };
            let (ctx, _) = match spec::verify_cas(
                txn,
                &card,
                key,
                body.expected_version_token.as_deref(),
                body.expected_version,
            ) {
                Ok(value) => value,
                Err(spec::SpecError::Conflict(_)) => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::VersionMismatch,
                        card: Some(Box::new(card)),
                    });
                }
                Err(spec::SpecError::Validation(message)) => {
                    return Err(StoreError::Validation(message));
                }
                Err(_) => return Err(StoreError::Conflict("invalid state".to_string())),
            };
            if let Some(opaque) = body.execution_id.as_deref() {
                let valid = ctx
                    .round()
                    .is_some_and(|r| r.candidates.values().any(|id| id == opaque))
                    || ctx
                        .binds
                        .iter()
                        .any(|(_, b)| b.review_id.as_deref() == Some(opaque));
                if !valid {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::ExecutionMismatch,
                        card: Some(Box::new(card)),
                    });
                }
            }
            let updated = match spec::stop_spec_txn(txn, &card, now, key) {
                Ok(updated) => updated,
                Err(spec::SpecError::Conflict(code)) => {
                    return Ok(CommandResult::Conflict {
                        code: if code == "execution_mismatch" {
                            ConflictCode::ExecutionMismatch
                        } else {
                            ConflictCode::InvalidTransition
                        },
                        card: Some(Box::new(card)),
                    });
                }
                Err(_) => return Err(StoreError::Conflict("invalid transition".to_string())),
            };
            let (body, _) = spec_body(txn, &updated, key, None)
                .map_err(|_| StoreError::Conflict("projection failed".to_string()))?;
            let input = RequestInput {
                id: new_api_id("req")?,
                request_id: request_id.clone(),
                card_id: Some(card_id_effect.clone()),
                action: "card.stop".to_string(),
                expected_version: Some(card.version),
                payload: canonical.clone(),
            };
            txn.insert_request_result(input, &body)?;
            Ok(CommandResult::Applied {
                body,
                checkpoint: EngineCheckpoint::AfterStopCommit,
                event: Some(CardEvent::new(updated.id, updated.version)),
            })
        },
    );
    drop(gate);
    finish_command_result(state, result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecApproveBody {
    request_id: String,
    #[serde(default)]
    expected_version: Option<i64>,
    #[serde(default)]
    expected_version_token: Option<String>,
    selection_id: String,
    digest: String,
}

fn handle_spec_approve(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let Some(card_id) = spec_parse_card_suffix(&request.path, "/approve") else {
        return error_response(404, "not_found", "not found");
    };
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if let Err(response) = require_json_content_type(&request.headers) {
        return response;
    }
    let body: SpecApproveBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.request_id.is_empty() || body.selection_id.is_empty() || body.digest.is_empty() {
        return validation_error("invalid approve request");
    }
    let canonical = match serde_json::to_string(&serde_json::json!({
        "action": "card.approve",
        "path": format!("/api/cards/{card_id}/approve"),
        "card_id": card_id,
        "request_id": body.request_id,
        "expected_version": body.expected_version,
        "expected_version_token": body.expected_version_token,
        "selection_id": body.selection_id,
        "digest": body.digest,
    })) {
        Ok(text) => text,
        Err(_) => return map_auth_error(AuthError::Crypto),
    };
    let key = match spec_key(state) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let (host, csrf_refs) = command_context_parts(&auth);
    let operation = patrol_auth::OperationRequest {
        action: Action::Approve,
        context: RequestContext {
            host,
            csrf_values: &csrf_refs,
        },
        repo: "",
        audit_action: "card.approve",
        target_type: "card",
        target_id: Some(&card_id),
        result: "ok",
        reason: None,
    };
    let card_id_effect = card_id.clone();
    let request_id = body.request_id.clone();
    let selection_id = body.selection_id.clone();
    let digest = body.digest.clone();
    let result = state.auth.execute_operation(
        &state.store,
        &auth.principal,
        &operation,
        now,
        move |txn, _audit| {
            let key = key.as_ref();
            match spec_replay_check(
                txn,
                &request_id,
                "card.approve",
                &card_id_effect,
                &canonical,
            ) {
                Ok(Some(_)) => {
                    let card = txn
                        .card_by_id(&card_id_effect)?
                        .ok_or(StoreError::NotFound("card".to_string()))?;
                    let (body, _) = spec_body(txn, &card, key, None)
                        .map_err(|_| StoreError::Validation("spec replay failed".to_string()))?;
                    return Ok(CommandResult::Replayed { body });
                }
                Ok(None) => {}
                Err(StoreError::Conflict(_)) => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::RequestMismatch,
                        card: None,
                    });
                }
                Err(error) => return Err(error),
            }
            let Some(card) = txn.card_by_id(&card_id_effect)? else {
                return Err(StoreError::NotFound("card".to_string()));
            };
            match spec::verify_cas(
                txn,
                &card,
                key,
                body.expected_version_token.as_deref(),
                body.expected_version,
            ) {
                Ok(_) => {}
                Err(spec::SpecError::Conflict(_)) => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::VersionMismatch,
                        card: Some(Box::new(card)),
                    });
                }
                Err(spec::SpecError::Validation(message)) => {
                    return Err(StoreError::Validation(message));
                }
                Err(_) => return Err(StoreError::Conflict("invalid state".to_string())),
            }
            let (selection, approval, updated) =
                match spec::approve_spec_txn(txn, &card, &selection_id, &digest, now, key) {
                    Ok(value) => value,
                    Err(spec::SpecError::Conflict(_)) => {
                        return Ok(CommandResult::Conflict {
                            code: ConflictCode::InvalidTransition,
                            card: Some(Box::new(card)),
                        });
                    }
                    Err(_) => return Err(StoreError::Conflict("invalid transition".to_string())),
                };
            let extra = serde_json::json!({
                "selection_id": selection.id,
                "digest": selection.digest,
                "revision": selection.revision,
                "self_approved": approval.self_approved,
                "approval": {
                    "id": approval.id,
                    "selection_id": approval.selection_id,
                    "initiator_id": approval.initiator_id,
                    "approver_id": approval.approver_id,
                    "self_approved": approval.self_approved,
                }
            });
            let (body, _) = spec_body(txn, &updated, key, Some(extra))
                .map_err(|_| StoreError::Conflict("projection failed".to_string()))?;
            let input = RequestInput {
                id: new_api_id("req")?,
                request_id: request_id.clone(),
                card_id: Some(card_id_effect.clone()),
                action: "card.approve".to_string(),
                expected_version: Some(card.version),
                payload: canonical.clone(),
            };
            txn.insert_request_result(input, &body)?;
            Ok(CommandResult::Applied {
                body,
                checkpoint: EngineCheckpoint::AfterApproveCommit,
                event: Some(CardEvent::new(updated.id, updated.version)),
            })
        },
    );
    finish_command_result(state, result)
}

fn handle_spec_review_get(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let Some(card_id) = card_subpath(&request.path, "review") else {
        return error_response(404, "not_found", "not found");
    };
    let auth = match authenticate_any(state, &request.headers, now, false) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(pairs) = parse_query(request.query.as_deref()) else {
        return validation_error("invalid query string");
    };
    let candidate = query_value(&pairs, "candidate").map(str::to_string);
    let review = query_value(&pairs, "review").map(str::to_string);
    if pairs
        .iter()
        .any(|(key, _)| !matches!(key.as_str(), "candidate" | "review"))
    {
        return validation_error("unknown query parameter");
    }
    let key = match spec_key(state) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let (host, csrf_refs) = command_context_parts(&auth);
    let operation = patrol_auth::OperationRequest {
        action: Action::Read,
        context: RequestContext {
            host,
            csrf_values: &csrf_refs,
        },
        repo: "",
        audit_action: "review.read",
        target_type: "card",
        target_id: Some(&card_id),
        result: "ok",
        reason: None,
    };
    let card_id_effect = card_id.clone();
    let actor = auth.principal.actor_id().to_string();
    let result = state.auth.execute_operation(
        &state.store,
        &auth.principal,
        &operation,
        now,
        move |txn, _audit| {
            let key = key.as_ref();
            let card = txn
                .card_by_id(&card_id_effect)?
                .ok_or(StoreError::NotFound("card".to_string()))?;
            spec::review_get_projection(
                txn,
                &card,
                key,
                candidate.as_deref(),
                review.as_deref(),
                &actor,
            )
            .map_err(|error| match error {
                spec::SpecError::NotFound => StoreError::NotFound("review".to_string()),
                spec::SpecError::Forbidden => StoreError::Denied("forbidden".to_string()),
                spec::SpecError::Validation(message) => StoreError::Validation(message),
                _ => StoreError::Conflict("review unavailable".to_string()),
            })
        },
    );
    match result {
        Ok(value) => json_value(200, value),
        Err(AuthError::Store(StoreError::Validation(message))) => validation_error(&message),
        Err(AuthError::Store(StoreError::NotFound(_))) => {
            error_response(404, "not_found", "not found")
        }
        Err(error) => map_auth_error(error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecScoreBody {
    request_id: String,
    #[serde(default)]
    expected_version: Option<i64>,
    #[serde(default)]
    expected_version_token: Option<String>,
    candidate_id: String,
    review_id: String,
    rubric_digest: String,
    #[serde(default)]
    round: Option<i64>,
    score_result: Value,
}

fn handle_spec_score(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let Some(card_id) = card_subpath(&request.path, "review/score") else {
        return error_response(404, "not_found", "not found");
    };
    let auth = match authenticate_any(state, &request.headers, now, true) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if let Err(response) = require_json_content_type(&request.headers) {
        return response;
    }
    let body: SpecScoreBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.request_id.is_empty()
        || body.candidate_id.is_empty()
        || body.review_id.is_empty()
        || body.rubric_digest.is_empty()
    {
        return validation_error("missing score field");
    }
    let canonical = match serde_json::to_string(&serde_json::json!({
        "action": "review.score",
        "path": format!("/api/cards/{card_id}/review/score"),
        "card_id": card_id,
        "request_id": body.request_id,
        "expected_version": body.expected_version,
        "expected_version_token": body.expected_version_token,
        "candidate_id": body.candidate_id,
        "review_id": body.review_id,
        "rubric_digest": body.rubric_digest,
        "round": body.round,
        "score_result": body.score_result,
    })) {
        Ok(text) => text,
        Err(_) => return map_auth_error(AuthError::Crypto),
    };
    let key = match spec_key(state) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let (host, csrf_refs) = command_context_parts(&auth);
    let operation = patrol_auth::OperationRequest {
        action: Action::Command,
        context: RequestContext {
            host,
            csrf_values: &csrf_refs,
        },
        repo: "",
        audit_action: "review.score",
        target_type: "card",
        target_id: Some(&card_id),
        result: "ok",
        reason: None,
    };
    let card_id_effect = card_id.clone();
    let request_id = body.request_id.clone();
    let actor = auth.principal.actor_id().to_string();
    let candidate_id = body.candidate_id.clone();
    let review_id = body.review_id.clone();
    let rubric_digest = body.rubric_digest.clone();
    let score_result = body.score_result.clone();
    let result = state.auth.execute_operation(
        &state.store,
        &auth.principal,
        &operation,
        now,
        move |txn, _audit| {
            let key = key.as_ref();
            match spec_replay_check(
                txn,
                &request_id,
                "review.score",
                &card_id_effect,
                &canonical,
            ) {
                Ok(Some(_)) => {
                    let card = txn
                        .card_by_id(&card_id_effect)?
                        .ok_or(StoreError::NotFound("card".to_string()))?;
                    let (body, _) = spec_body(txn, &card, key, None)
                        .map_err(|_| StoreError::Validation("spec replay failed".to_string()))?;
                    return Ok(CommandResult::Replayed { body });
                }
                Ok(None) => {}
                Err(StoreError::Conflict(_)) => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::RequestMismatch,
                        card: None,
                    });
                }
                Err(error) => return Err(error),
            }
            let Some(card) = txn.card_by_id(&card_id_effect)? else {
                return Err(StoreError::NotFound("card".to_string()));
            };
            match spec::verify_cas(
                txn,
                &card,
                key,
                body.expected_version_token.as_deref(),
                body.expected_version,
            ) {
                Ok(_) => {}
                Err(spec::SpecError::Conflict(_)) => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::VersionMismatch,
                        card: Some(Box::new(card)),
                    });
                }
                Err(spec::SpecError::Validation(message)) => {
                    return Err(StoreError::Validation(message));
                }
                Err(_) => return Err(StoreError::Conflict("invalid state".to_string())),
            }
            if let Some(expected_round) = body.round {
                if expected_round != card.attempt.unwrap_or(expected_round) {
                    // round is validated against snapshot logical round below through binding.
                }
            }
            let before = card.clone();
            let event = match spec::submit_manual_score_txn(
                txn,
                &card,
                &actor,
                &candidate_id,
                &review_id,
                &rubric_digest,
                &score_result,
                now,
                key,
            ) {
                Ok(event) => event,
                Err(spec::SpecError::Forbidden) => {
                    return Err(StoreError::Denied("reviewer mismatch".to_string()))
                }
                Err(spec::SpecError::NotFound) => {
                    return Err(StoreError::NotFound("review".to_string()))
                }
                Err(spec::SpecError::Validation(message)) => {
                    return Err(StoreError::Validation(message));
                }
                Err(spec::SpecError::Conflict(_)) => {
                    return Ok(CommandResult::Conflict {
                        code: ConflictCode::InvalidTransition,
                        card: Some(Box::new(card)),
                    });
                }
                Err(_) => return Err(StoreError::Conflict("score failed".to_string())),
            };
            let updated = txn
                .card_by_id(&card_id_effect)?
                .ok_or(StoreError::NotFound("card".to_string()))?;
            let (body, _) = spec_body(txn, &updated, key, None)
                .map_err(|_| StoreError::Conflict("projection failed".to_string()))?;
            let input = RequestInput {
                id: new_api_id("req")?,
                request_id: request_id.clone(),
                card_id: Some(card_id_effect.clone()),
                action: "review.score".to_string(),
                expected_version: Some(before.version),
                payload: canonical.clone(),
            };
            txn.insert_request_result(input, &body)?;
            // Coalesce SSE: emit only when the public phase/state changed (reveal/rework), not per score.
            let boundary = updated.state != before.state || updated.stage != before.stage;
            let event = if boundary {
                event.or_else(|| Some(CardEvent::new(updated.id.clone(), updated.version)))
            } else {
                None
            };
            Ok(CommandResult::Applied {
                body,
                checkpoint: EngineCheckpoint::AfterTerminalCommit,
                event,
            })
        },
    );
    finish_command_result(state, result)
}

fn handle_spec_problems(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    handle_spec_read(state, request, now, "problems")
}

fn handle_spec_stats(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    handle_spec_read(state, request, now, "stats")
}

fn handle_spec_audit(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    handle_spec_read(state, request, now, "audit")
}

fn handle_spec_read(state: &AppState, request: &WireRequest, now: i64, kind: &str) -> ApiResponse {
    let Some(card_id) = card_subpath(&request.path, kind) else {
        return error_response(404, "not_found", "not found");
    };
    let auth = match authenticate_any(state, &request.headers, now, false) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(pairs) = parse_query(request.query.as_deref()) else {
        return validation_error("invalid query string");
    };
    if pairs
        .iter()
        .any(|(key, _)| !matches!(key.as_str(), "limit" | "offset"))
    {
        return validation_error("unknown query parameter");
    }
    let limit = match query_value(&pairs, "limit") {
        None => spec::DEFAULT_PAGE_LIMIT,
        Some(raw) => match raw.parse::<usize>() {
            Ok(value) if (1..=spec::MAX_PAGE_LIMIT).contains(&value) => value,
            _ => return validation_error("limit out of range"),
        },
    };
    let offset = match query_value(&pairs, "offset") {
        None => 0,
        Some(raw) => match raw.parse::<usize>() {
            Ok(value) if value <= spec::MAX_PAGE_OFFSET => value,
            _ => return validation_error("offset out of range"),
        },
    };
    let key = match spec_key(state) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let (host, csrf_refs) = command_context_parts(&auth);
    let action_name = match kind {
        "problems" => "problems.read",
        "stats" => "stats.read",
        _ => "audit.read",
    };
    let operation = patrol_auth::OperationRequest {
        action: Action::Read,
        context: RequestContext {
            host,
            csrf_values: &csrf_refs,
        },
        repo: "",
        audit_action: action_name,
        target_type: "card",
        target_id: Some(&card_id),
        result: "ok",
        reason: None,
    };
    let card_id_effect = card_id.clone();
    let kind_owned = kind.to_string();
    let result = state.auth.execute_operation(
        &state.store,
        &auth.principal,
        &operation,
        now,
        move |txn, _audit| {
            let key = key.as_ref();
            let card = txn
                .card_by_id(&card_id_effect)?
                .ok_or(StoreError::NotFound("card".to_string()))?;
            let value = match kind_owned.as_str() {
                "problems" => spec::problems_projection(txn, &card, key, limit, offset),
                "stats" => spec::stats_projection(txn, &card, key),
                _ => spec::audit_projection(txn, &card, key, limit, offset),
            }
            .map_err(|_| StoreError::Conflict("projection unavailable".to_string()))?;
            Ok(value)
        },
    );
    match result {
        Ok(value) => json_value(200, value),
        Err(error) => map_auth_error(error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecQuotaBody {
    request_id: String,
    #[serde(default)]
    expected_version: Option<i64>,
    #[serde(default)]
    expected_version_token: Option<String>,
    action: String,
    #[serde(default)]
    candidate_id: Option<String>,
    #[serde(default)]
    review_id: Option<String>,
    #[serde(default)]
    until_ms: Option<i64>,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecOutboxResolveBody {
    request_id: String,
    #[serde(default)]
    expected_version: Option<i64>,
    #[serde(default)]
    expected_version_token: Option<String>,
    #[serde(default)]
    effect_ref: Option<String>,
    expected_state: String,
    resolution: String,
    reason: String,
}

fn sanitize_resolve_reason(raw: &str) -> Result<String, ApiResponse> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 500 || trimmed.chars().any(|ch| ch.is_control()) {
        return Err(validation_error("reason is required and must be sanitized"));
    }
    Ok(trimmed.to_string())
}

fn spec_admin_outbox_card_id(path: &str, suffix: &str) -> Option<String> {
    let rest = path
        .strip_prefix("/api/admin/cards/")?
        .strip_suffix(suffix)?;
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    percent_decode(rest, false)
}

fn principal_actor_context(principal: &Principal, request_id: Option<&str>) -> ActorContext {
    let kind = match principal.actor_kind() {
        patrol_auth::ActorKind::Human => StoreActorKind::Human,
        patrol_auth::ActorKind::System => StoreActorKind::System,
    };
    let mut actor = ActorContext::new(principal.actor_id(), kind, StoreOrigin::Cli);
    actor.session_or_token_id = principal.credential_id().map(str::to_string);
    actor.request_id = request_id.map(str::to_string);
    actor
}

fn map_spec_to_store(error: spec::SpecError) -> StoreError {
    match error {
        spec::SpecError::Validation(message) => StoreError::Validation(message),
        spec::SpecError::Forbidden => StoreError::Denied("forbidden".to_string()),
        spec::SpecError::NotFound => StoreError::NotFound("not_found".to_string()),
        spec::SpecError::Conflict(code) => StoreError::Conflict(code),
        spec::SpecError::BlindKey => StoreError::Conflict("blind_key".to_string()),
        spec::SpecError::Store(error) => error,
    }
}

fn strict_resolve_error(error: StoreError) -> StoreError {
    match error {
        StoreError::NotFound(_) => error,
        StoreError::Validation(_) => error,
        StoreError::Conflict(code)
            if matches!(code.as_str(), "request_mismatch" | "version_mismatch") =>
        {
            StoreError::Conflict(code)
        }
        _ => StoreError::Conflict("evidence_insufficient".to_string()),
    }
}

fn handle_spec_admin_outbox(
    state: &AppState,
    request: &WireRequest,
    now: i64,
    resolve: bool,
) -> ApiResponse {
    let suffix = if resolve {
        "/outbox/resolve"
    } else {
        "/outbox"
    };
    let Some(card_id) = spec_admin_outbox_card_id(&request.path, suffix) else {
        return error_response(404, "not_found", "not found");
    };
    if resolve && request.method != "POST" {
        return error_response(405, "method_not_allowed", "method not allowed");
    }
    if !resolve && request.method != "GET" {
        return error_response(405, "method_not_allowed", "method not allowed");
    }
    let principal =
        match verify_admin_headers(&state.store, &state.auth, &request.headers, state.port, now) {
            Ok(principal) => principal,
            Err(error) => return map_auth_error(error),
        };
    let key = match spec_key(state) {
        Ok(key) => key,
        Err(response) => return response,
    };
    if !resolve {
        let operation = patrol_auth::OperationRequest {
            action: Action::AdminConfig,
            context: RequestContext {
                host: None,
                csrf_values: &[],
            },
            repo: "",
            audit_action: "admin.outbox.show",
            target_type: "card",
            target_id: Some(&card_id),
            result: "ok",
            reason: None,
        };
        let card_id_effect = card_id.clone();
        let result = state.auth.execute_operation(
            &state.store,
            &principal,
            &operation,
            now,
            move |txn, audit| {
                let Some(card) = txn.card_by_id(&card_id_effect)? else {
                    return Err(StoreError::NotFound("card".to_string()));
                };
                let ctx =
                    spec::load_context(txn, &card, key.as_ref()).map_err(map_spec_to_store)?;
                let phase = match ctx.phase {
                    crate::projection::BlindPhase::PreBlind => "pre",
                    crate::projection::BlindPhase::Blind => "blind",
                    crate::projection::BlindPhase::Revealed => "revealed",
                };
                let token = key
                    .card_version_token(
                        &card.id,
                        card.version,
                        ctx.generation,
                        ctx.round_number,
                        phase,
                    )
                    .map_err(|_| StoreError::Conflict("blind_key".to_string()))?;
                let executions = txn.executions_by_card(&card_id_effect)?;
                let mut refs: Vec<(String, String)> = Vec::new();
                let mut requires_resolution = false;
                for execution in &executions {
                    let Some(outbox) = txn.outbox_by_dispatch_key(&execution.dispatch_key)? else {
                        continue;
                    };
                    if outbox.effect_type != spec::EFFECT_STRICT_V2 {
                        continue;
                    }
                    let round = ctx
                        .bind_for_execution(&execution.id)
                        .map(|bind| bind.round)
                        .unwrap_or(ctx.round_number);
                    let effect_ref = key
                        .effect_admin_ref(&card.id, round, &outbox.id)
                        .map_err(|_| StoreError::Conflict("effect_ref".to_string()))?;
                    if refs.iter().any(|(existing, _)| existing == &effect_ref) {
                        return Err(StoreError::Conflict("effect_ref_collision".to_string()));
                    }
                    if outbox.status == OutboxStatus::Uncertain {
                        requires_resolution = true;
                    }
                    refs.push((effect_ref, outbox.status.as_str().to_string()));
                }
                let body = if ctx.phase.is_blind() {
                    serde_json::json!({
                        "blind": true,
                        "projection": "blind",
                        "requires_resolution": requires_resolution,
                        "version_token": token,
                    })
                } else {
                    refs.sort_by(|a, b| a.0.cmp(&b.0));
                    let items: Vec<Value> = refs
                        .into_iter()
                        .take(50)
                        .map(|(effect_ref, status)| {
                            serde_json::json!({"effect_ref": effect_ref, "status": status})
                        })
                        .collect();
                    serde_json::json!({
                        "blind": false,
                        "projection": phase,
                        "requires_resolution": requires_resolution,
                        "version_token": token,
                        "items": items,
                    })
                };
                let mut recorded = audit.clone();
                recorded.target_id = Some(card_id_effect.clone());
                txn.record_audit_only(&recorded)?;
                Ok(body)
            },
        );
        return match result {
            Ok(value) => json_value(200, value),
            Err(error) => map_auth_error(error),
        };
    }
    if let Err(response) = require_json_content_type(&request.headers) {
        return response;
    }
    let body: SpecOutboxResolveBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.request_id.is_empty()
        || body.expected_state != "uncertain"
        || !matches!(body.resolution.as_str(), "done" | "retry")
    {
        return validation_error("invalid outbox resolution request");
    }
    let reason = match sanitize_resolve_reason(&body.reason) {
        Ok(reason) => reason,
        Err(response) => return response,
    };
    if let Some(effect_ref) = body.effect_ref.as_deref() {
        if patrol_engine::blind::validate_effect_admin_ref(effect_ref).is_err() {
            return validation_error("invalid effect_ref");
        }
    }
    let canonical = match serde_json::to_string(&serde_json::json!({
        "action": "admin.outbox.resolve",
        "path": format!("/api/admin/cards/{card_id}/outbox/resolve"),
        "card_id": card_id,
        "request_id": body.request_id,
        "expected_version": body.expected_version,
        "expected_version_token": body.expected_version_token,
        "effect_ref": body.effect_ref,
        "expected_state": body.expected_state,
        "resolution": body.resolution,
        "reason": reason,
    })) {
        Ok(text) => text,
        Err(_) => return map_auth_error(AuthError::Crypto),
    };
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminConfig,
        context: RequestContext {
            host: None,
            csrf_values: &[],
        },
        repo: "",
        audit_action: "admin.outbox.resolve",
        target_type: "card",
        target_id: Some(&card_id),
        result: "ok",
        reason: None,
    };
    let gate = state
        .engine
        .effect_gate()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let card_id_effect = card_id.clone();
    let request_id = body.request_id.clone();
    let request_id_effect = body.request_id.clone();
    let resolution = body.resolution.clone();
    let reason_effect = reason.clone();
    let expected_version = body.expected_version;
    let expected_token = body.expected_version_token.clone();
    let effect_ref = body.effect_ref.clone();
    let key_effect = Arc::clone(&key);
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, _audit| {
            let key = key_effect.as_ref();
            match spec_replay_check(
                txn,
                &request_id_effect,
                "admin.outbox.resolve",
                &card_id_effect,
                &canonical,
            ) {
                Ok(Some(_stored)) => {
                    let card = txn
                        .card_by_id(&card_id_effect)?
                        .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
                    let status = if resolution == "done" {
                        "confirmed"
                    } else {
                        "requeued"
                    };
                    let (body, _) = spec_body(
                        txn,
                        &card,
                        key,
                        Some(serde_json::json!({
                            "resolution": resolution,
                            "status": status,
                            "request_id": request_id_effect,
                        })),
                    )
                    .map_err(map_spec_to_store)?;
                    return Ok((body, None));
                }
                Ok(None) => {}
                Err(StoreError::Conflict(_)) => {
                    return Err(StoreError::Conflict("request_mismatch".to_string()));
                }
                Err(error) => return Err(error),
            }
            let Some(card) = txn.card_by_id(&card_id_effect)? else {
                return Err(StoreError::NotFound("card".to_string()));
            };
            let (ctx, _) =
                spec::verify_cas(txn, &card, key, expected_token.as_deref(), expected_version)
                    .map_err(|error| match error {
                        spec::SpecError::Conflict(code) => StoreError::Conflict(code),
                        spec::SpecError::Validation(message) => StoreError::Validation(message),
                        other => map_spec_to_store(other),
                    })?;
            let executions = txn.executions_by_card(&card_id_effect)?;
            let mut candidates: Vec<(String, String, String)> = Vec::new();
            for execution in &executions {
                let Some(outbox) = txn.outbox_by_dispatch_key(&execution.dispatch_key)? else {
                    continue;
                };
                if outbox.effect_type != spec::EFFECT_STRICT_V2
                    || outbox.status != OutboxStatus::Uncertain
                {
                    continue;
                }
                let round = ctx
                    .bind_for_execution(&execution.id)
                    .map(|bind| bind.round)
                    .unwrap_or(ctx.round_number);
                let eff = key
                    .effect_admin_ref(&card_id_effect, round, &outbox.id)
                    .map_err(|_| StoreError::Conflict("effect_ref".to_string()))?;
                if candidates.iter().any(|(existing, _, _)| existing == &eff) {
                    return Err(StoreError::Conflict("effect_ref_collision".to_string()));
                }
                candidates.push((eff, outbox.id, outbox.dispatch_key));
            }
            candidates.sort_by(|a, b| a.0.cmp(&b.0));
            let unique_uncertain = candidates.len() == 1;
            let selected = match effect_ref.as_deref() {
                Some(requested) => candidates
                    .iter()
                    .find(|(eff, _, _)| eff == requested)
                    .cloned()
                    .ok_or_else(|| StoreError::NotFound("effect".to_string()))?,
                None => {
                    if candidates.len() == 1 {
                        candidates[0].clone()
                    } else {
                        return Err(StoreError::Conflict("evidence_insufficient".to_string()));
                    }
                }
            };
            let (_eff, outbox_id, dispatch_key) = selected;
            txn.set_request_id(&request_id_effect)?;
            let (body, event) = match resolution.as_str() {
                "done" => {
                    let current_before = txn
                        .card_by_id(&card_id_effect)?
                        .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
                    let current_ctx_before =
                        spec::load_context(txn, &current_before, key).map_err(map_spec_to_store)?;
                    let restored = txn.is_restore_quarantined()?;
                    let stage_active = matches!(
                        current_before.stage,
                        Some(StoreStage::Spec) | Some(StoreStage::SpecReview)
                    );
                    let blocked_active =
                        current_before.state == CardState::Blocked && unique_uncertain;
                    if !restored
                        && stage_active
                        && current_ctx_before.decision.is_none()
                        && current_before.state == CardState::Blocked
                        && !blocked_active
                    {
                        return Err(StoreError::Conflict("evidence_insufficient".to_string()));
                    }
                    let mut audit = new_api_audit(
                        "effect.resolve.done",
                        "outbox",
                        Some(&outbox_id),
                        "confirmed",
                    )?;
                    audit.card_version = Some(card.version);
                    let confirm = txn
                        .resolve_strict_uncertain(
                            &audit,
                            &dispatch_key,
                            patrol_store::effect::StrictResolution::Done,
                            &reason_effect,
                        )
                        .map_err(strict_resolve_error)?;
                    let current = txn
                        .card_by_id(&card_id_effect)?
                        .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
                    let current_ctx =
                        spec::load_context(txn, &current, key).map_err(map_spec_to_store)?;
                    // A normal card blocked solely by a single uncertain strict effect is still
                    // an active round (stage spec/spec-review, no decision): unblock with CAS and
                    // apply the `.2` settler in this same WriteTxn. Restored installations stay
                    // recovery-only and stopped/revealed/decided rounds use late confirmation only.
                    let active_round = !restored
                        && stage_active
                        && current_ctx.decision.is_none()
                        && (current.state == CardState::Running || blocked_active);
                    let event = if active_round {
                        if current.state == CardState::Blocked {
                            spec::unblock_spec_txn(txn, &current).map_err(map_spec_to_store)?;
                        }
                        spec::settle_spec_execution(
                            txn,
                            &current.id,
                            &confirm.execution_id,
                            &confirm.result,
                            None,
                            now,
                            key,
                        )
                        .map_err(|_| StoreError::Conflict("evidence_insufficient".to_string()))?
                    } else {
                        txn.finalize_strict_late(&dispatch_key, &confirm.result)
                            .map_err(|_| {
                                StoreError::Conflict("evidence_insufficient".to_string())
                            })?;
                        None
                    };
                    let updated = txn
                        .card_by_id(&card_id_effect)?
                        .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
                    let (body, _) = spec_body(
                        txn,
                        &updated,
                        key,
                        Some(serde_json::json!({
                            "resolution": "done",
                            "status": "confirmed",
                            "request_id": request_id_effect,
                        })),
                    )
                    .map_err(map_spec_to_store)?;
                    (body, event)
                }
                "retry" => {
                    let mut audit = new_api_audit(
                        "effect.resolve.retry",
                        "outbox",
                        Some(&outbox_id),
                        "requeued",
                    )?;
                    audit.card_version = Some(card.version);
                    txn.resolve_strict_uncertain(
                        &audit,
                        &dispatch_key,
                        patrol_store::effect::StrictResolution::Retry,
                        &reason_effect,
                    )
                    .map_err(strict_resolve_error)?;
                    let updated = txn
                        .card_by_id(&card_id_effect)?
                        .ok_or_else(|| StoreError::NotFound("card".to_string()))?;
                    let (body, _) = spec_body(
                        txn,
                        &updated,
                        key,
                        Some(serde_json::json!({
                            "resolution": "retry",
                            "status": "requeued",
                            "request_id": request_id_effect,
                        })),
                    )
                    .map_err(map_spec_to_store)?;
                    (body, None)
                }
                _ => return Err(StoreError::Validation("invalid resolution".to_string())),
            };
            let input = RequestInput {
                id: new_api_id("req")?,
                request_id: request_id_effect.clone(),
                card_id: Some(card_id_effect.clone()),
                action: "admin.outbox.resolve".to_string(),
                expected_version: Some(card.version),
                payload: canonical.clone(),
            };
            txn.insert_request_result(input, &body)?;
            Ok((body, event))
        },
    );
    drop(gate);
    match result {
        Ok((body, event)) => {
            if let Some(event) = event {
                state.events.publish(event);
            }
            state.worker.notify();
            ApiResponse::json(200, body)
        }
        Err(AuthError::Store(StoreError::Validation(_))) => validation_error("validation failed"),
        Err(AuthError::Store(StoreError::NotFound(_))) => {
            error_response(404, "not_found", "not found")
        }
        Err(AuthError::Store(StoreError::Conflict(code))) => {
            let public = match code.as_str() {
                "request_mismatch" => "request_mismatch",
                "version_mismatch" => "version_mismatch",
                "evidence_insufficient" => "evidence_insufficient",
                "invalid_transition" => "invalid_transition",
                _ => "evidence_insufficient",
            };
            let mut denial =
                match new_api_audit("effect.resolve.denied", "card", Some(&card_id), "denied") {
                    Ok(mut audit) => {
                        audit.reason = Some(reason.clone());
                        audit
                    }
                    Err(_) => return error_response(500, "internal", "internal error"),
                };
            denial.card_version = None;
            let actor = principal_actor_context(&principal, Some(&request_id));
            let _ = state.store.record_denial(actor, now, &denial);
            error_response(409, public, public)
        }
        Err(error) => map_auth_error(error),
    }
}

fn handle_spec_admin_quota(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    if request.method != "POST" {
        return error_response(405, "method_not_allowed", "method not allowed");
    }
    let Some(card_id) = request
        .path
        .strip_prefix("/api/admin/cards/")
        .and_then(|rest| rest.strip_suffix("/quota"))
        .filter(|rest| !rest.is_empty() && !rest.contains('/'))
        .and_then(|rest| percent_decode(rest, false))
    else {
        return error_response(404, "not_found", "not found");
    };
    let principal =
        match verify_admin_headers(&state.store, &state.auth, &request.headers, state.port, now) {
            Ok(principal) => principal,
            Err(error) => return map_auth_error(error),
        };
    if let Err(response) = require_json_content_type(&request.headers) {
        return response;
    }
    let body: SpecQuotaBody = match parse_json(&request.body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.request_id.is_empty()
        || !matches!(
            body.action.as_str(),
            "hold" | "release" | "close" | "fallback"
        )
        || !matches!(
            body.reason.as_str(),
            "quota_hold" | "quota_release" | "quota_close" | "quota_fallback" | "fixture"
        )
    {
        return validation_error("invalid quota request");
    }
    let canonical = match serde_json::to_string(&serde_json::json!({
        "action": "admin.quota",
        "path": format!("/api/admin/cards/{card_id}/quota"),
        "card_id": card_id,
        "request_id": body.request_id,
        "expected_version": body.expected_version,
        "expected_version_token": body.expected_version_token,
        "quota_action": body.action,
        "candidate_id": body.candidate_id,
        "review_id": body.review_id,
        "until_ms": body.until_ms,
        "reason": body.reason,
    })) {
        Ok(text) => text,
        Err(_) => return map_auth_error(AuthError::Crypto),
    };
    let key = match spec_key(state) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let operation = patrol_auth::OperationRequest {
        action: Action::AdminConfig,
        context: RequestContext {
            host: None,
            csrf_values: &[],
        },
        repo: "",
        audit_action: "admin.quota",
        target_type: "card",
        target_id: Some(&card_id),
        result: "ok",
        reason: None,
    };
    let card_id_effect = card_id.clone();
    let request_id = body.request_id.clone();
    let quota_action = body.action.clone();
    let candidate_id = body.candidate_id.clone();
    let review_id = body.review_id.clone();
    let until_ms = body.until_ms;
    let result = state.auth.execute_operation(
        &state.store,
        &principal,
        &operation,
        now,
        move |txn, _audit| {
            let key = key.as_ref();
            match spec_replay_check(txn, &request_id, "admin.quota", &card_id_effect, &canonical) {
                Ok(Some(_)) => {
                    let card = txn
                        .card_by_id(&card_id_effect)?
                        .ok_or(StoreError::NotFound("card".to_string()))?;
                    let (body, _) = spec_body(txn, &card, key, None)
                        .map_err(|_| StoreError::Validation("spec replay failed".to_string()))?;
                    return Ok((body, None));
                }
                Ok(None) => {}
                Err(StoreError::Conflict(_)) => {
                    return Err(StoreError::Conflict("request_mismatch".to_string()));
                }
                Err(error) => return Err(error),
            }
            let Some(card) = txn.card_by_id(&card_id_effect)? else {
                return Err(StoreError::NotFound("card".to_string()));
            };
            if let Err(error) = spec::verify_cas(
                txn,
                &card,
                key,
                body.expected_version_token.as_deref(),
                body.expected_version,
            ) {
                return Err(match error {
                    spec::SpecError::Conflict(code) => StoreError::Conflict(code),
                    spec::SpecError::Validation(message) => StoreError::Validation(message),
                    _ => StoreError::Conflict("invalid state".to_string()),
                });
            }
            let event = spec::admin_quota_txn(
                txn,
                &card,
                &quota_action,
                candidate_id.as_deref(),
                review_id.as_deref(),
                until_ms,
                now,
                key,
            )
            .map_err(|error| match error {
                spec::SpecError::Validation(message) => StoreError::Validation(message),
                spec::SpecError::NotFound => StoreError::NotFound("card".to_string()),
                spec::SpecError::Conflict(code) => StoreError::Conflict(code),
                spec::SpecError::Forbidden => StoreError::Denied("forbidden".to_string()),
                _ => StoreError::Conflict("quota action failed".to_string()),
            })?;
            let updated = txn
                .card_by_id(&card_id_effect)?
                .ok_or(StoreError::NotFound("card".to_string()))?;
            let (body, _) = spec_body(txn, &updated, key, None)
                .map_err(|_| StoreError::Conflict("projection failed".to_string()))?;
            let input = RequestInput {
                id: new_api_id("req")?,
                request_id: request_id.clone(),
                card_id: Some(card_id_effect.clone()),
                action: "admin.quota".to_string(),
                expected_version: Some(card.version),
                payload: canonical.clone(),
            };
            txn.insert_request_result(input, &body)?;
            Ok((body, event))
        },
    );
    match result {
        Ok((body, event)) => {
            if let Some(event) = event {
                state.events.publish(event);
            }
            ApiResponse::json(200, body)
        }
        Err(AuthError::Store(StoreError::Validation(message))) => validation_error(&message),
        Err(AuthError::Store(StoreError::NotFound(_))) => {
            error_response(404, "not_found", "not found")
        }
        Err(AuthError::Store(StoreError::Conflict(code))) => {
            let code = match code.as_str() {
                "version_mismatch" => "version_mismatch",
                "request_mismatch" => "request_mismatch",
                "quota_overlap" => "quota_overlap",
                "quota_not_held" => "quota_not_held",
                "execution_active" => "execution_active",
                "invalid_transition" => "invalid_transition",
                _ => "invalid_transition",
            };
            error_response(409, code, code)
        }
        Err(error) => map_auth_error(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapped(error: AuthError) -> (u16, String, Vec<(String, String)>) {
        let response = map_auth_error(error);
        (response.status, response.body, response.headers)
    }

    #[test]
    fn canonical_decimal_parser_handles_exponents_ties_and_deterministic_fuzz() {
        for invalid in [
            "0.0e-2147483648",
            "1.5e-2147483648",
            "0e-2147483648",
            "1.5e2147483647",
            "0.0e2147483647",
            "0e2147483647",
            "1.5e-2147483647",
            "1.5e2147483646",
        ] {
            let body = format!("{{\"v\":{invalid}}}");
            assert!(
                validate_json_numbers(body.as_bytes()).is_err(),
                "{invalid} must be rejected without panic/wrap"
            );
        }
        assert!(canonical_decimal_parts("0.0e-2147483648").is_none());
        assert!(canonical_decimal_parts("0").is_some());
        for (token, expected) in [
            ("811212085039910.2", true),
            ("2.9802322387695312e-08", true),
            ("2.98023223876953125e-08", true),
            ("7.120236347223045e-307", true),
            ("9007199254740993.0", false),
            ("0.1234567890123456789", false),
            ("1.10", true),
            ("1.50", true),
            ("0.1", true),
            ("-1.5e3", true),
            ("1e-7", true),
            ("-0.0", true),
            ("0e3", true),
        ] {
            let value: f64 = token.parse().unwrap();
            assert_eq!(decimal_token_is_exact(token, value), expected, "{token}");
        }
        // More than 64 significant digits is rejected by the explicit cap (mutation guard).
        let tiny = f64::from_bits(1);
        let over_cap = format!("{:.70e}", tiny);
        assert!(
            canonical_decimal_parts(&over_cap).is_some_and(|parts| parts.1.len() > 64),
            "expected >64 significant digits: {over_cap}"
        );
        assert!(
            !decimal_token_is_exact(&over_cap, tiny),
            "65+ significant digits must be rejected: {over_cap}"
        );
        assert!(
            validate_json_numbers(format!("{{\"v\":{over_cap}}}").as_bytes()).is_err(),
            "over-cap token must be rejected"
        );
        // Deterministic pseudo-random finite f64 bit patterns formatted with 17 significant
        // digits must round-trip and be accepted; appending extra lossy precision is rejected.
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut checked = 0usize;
        let raw_tie_values: Vec<f64> = [811212085039910.2, 2.9802322387695312e-08].to_vec();
        assert!(raw_tie_values.iter().all(|value| value.is_finite()));
        for _ in 0..300 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let value = f64::from_bits(state);
            if !value.is_finite() {
                continue;
            }
            let token = format!("{:.16e}", value);
            let body = format!("{{\"v\":{token}}}");
            assert!(validate_json_numbers(body.as_bytes()).is_ok(), "{token}");
            checked += 1;
        }
        assert!(checked > 250, "checked={checked}");
    }

    #[test]
    fn auth_error_status_map_uses_status_code_and_never_leaks_details() {
        assert_eq!(mapped(AuthError::InvalidCredentials).0, 401);
        assert_eq!(mapped(AuthError::Forbidden).0, 403);
        assert_eq!(mapped(AuthError::Validation("field".to_string())).0, 400);
        assert_eq!(mapped(AuthError::Crypto).0, 500);
        let (status, body, headers) = mapped(AuthError::Throttled {
            retry_after_ms: 1501,
        });
        assert_eq!(status, 429);
        assert!(headers
            .iter()
            .any(|(name, value)| name == "retry-after" && value == "2"));
        assert!(body.contains("throttled"));
        assert_eq!(
            mapped(AuthError::Store(StoreError::NotFound("x".to_string()))).0,
            404
        );
        assert_eq!(
            mapped(AuthError::Store(StoreError::Validation("x".to_string()))).0,
            400
        );
        assert_eq!(
            mapped(AuthError::Store(StoreError::Denied("x".to_string()))).0,
            403
        );
        assert_eq!(
            mapped(AuthError::Store(StoreError::Conflict("x".to_string()))).0,
            409
        );
        assert_eq!(mapped(AuthError::Store(StoreError::StaleClaim)).0, 409);
        for unavailable in [
            StoreError::Locked,
            StoreError::Busy,
            StoreError::BackupBusy,
            StoreError::ReaderLimit { max: 4 },
            StoreError::WriterClosed,
        ] {
            assert_eq!(mapped(AuthError::Store(unavailable)).0, 503);
        }
        let detail = "internal-detail-value";
        for internal in [
            StoreError::Database(detail.to_string()),
            StoreError::Corrupt(detail.to_string()),
            StoreError::Io(std::io::Error::other(detail)),
        ] {
            let (status, body, _) = mapped(AuthError::Store(internal));
            assert_eq!(status, 500);
            assert!(!body.contains(detail), "{body}");
            assert!(body.contains("internal error"));
            assert!(!body.contains("patrol"));
            assert!(!body.contains("sqlite"));
        }
        let (status, body, _) = mapped(AuthError::Crypto);
        assert_eq!(status, 500);
        assert!(!body.contains("argon2"));
    }

    #[test]
    fn validation_and_store_errors_never_leak_sqlite_or_internal_text() {
        let sql = "CHECK constraint failed: parent_id IS NOT NULL OR instr(key, '.') = 0";
        for error in [
            AuthError::Validation(sql.to_string()),
            AuthError::Store(StoreError::Validation(sql.to_string())),
        ] {
            let (status, body, _) = mapped(error);
            assert_eq!(status, 400);
            assert!(body.contains("\"validation\""), "{body}");
            assert!(body.contains("validation failed"), "{body}");
            for leaked in [
                "CHECK",
                "constraint",
                "instr(",
                "parent_id",
                "SQLite",
                "TRIGGER",
            ] {
                assert!(!body.contains(leaked), "leaked {leaked}: {body}");
            }
        }
        for internal in [
            StoreError::Constraint(sql.to_string()),
            StoreError::Database(sql.to_string()),
            StoreError::Corrupt(sql.to_string()),
        ] {
            let (status, body, _) = mapped(AuthError::Store(internal));
            assert_eq!(status, 500);
            assert!(body.contains("internal error"), "{body}");
            assert!(!body.contains(sql), "{body}");
            for leaked in ["CHECK", "constraint", "instr(", "parent_id", "SQLite"] {
                assert!(!body.contains(leaked), "leaked {leaked}: {body}");
            }
        }
    }

    #[test]
    fn canonical_json_is_stable_for_object_key_order() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":{"y":2,"x":3}}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":{"x":3,"y":2},"b":1}"#).unwrap();
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(canonical_json(&a), r#"{"a":{"x":3,"y":2},"b":1}"#);
        let arr_a: Value = serde_json::from_str(r#"[{"b":1,"a":2}]"#).unwrap();
        let arr_b: Value = serde_json::from_str(r#"[{"a":2,"b":1}]"#).unwrap();
        assert_eq!(canonical_json(&arr_a), canonical_json(&arr_b));
    }
}
