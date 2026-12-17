//! Synchronous request dispatch (runs inside `spawn_blocking`; no await crosses store/auth work).

use hyper::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use patrol_auth::{
    validate_cli_bearer_headers, validate_cli_login_headers, validate_content_type_json,
    validate_host, validate_login_headers, validate_origin_required, Action, AuthError, Principal,
    RequestContext, ValidatedHost,
};
use patrol_store::{
    AddCardOutcome, Card, CardKind, CardState, NewCard, RequestInput, StoreError,
    Token as StoreToken, UserRole,
};

use crate::server::{api_error_response, AppState, MAX_BOARD_LIMIT, MAX_BODY_BYTES};
use crate::wire::{
    as_strs, csrf_values, extract_session_cookie, header_values, parse_bearer, parse_query,
    percent_decode, query_value, validated_host,
};

pub(crate) struct ApiResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl ApiResponse {
    fn json(status: u16, body: String) -> Self {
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
        ("POST", "/api/auth/login") => handle_web_login(state, &request, now),
        ("POST", "/api/auth/cli/login") => handle_cli_login(state, &request, now),
        ("POST", "/api/auth/logout") => handle_logout(state, &request, now),
        ("GET", "/api/auth/session") => handle_session(state, &request, now),
        ("POST", "/api/auth/change-password") => handle_change_password(state, &request, now),
        ("GET", "/api/auth/tokens") => handle_tokens_list(state, &request, now),
        ("POST", "/api/auth/tokens/revoke") => handle_token_revoke_body(state, &request, now),
        ("POST", "/api/auth/tokens/revoke-all") => handle_tokens_revoke_all(state, &request, now),
        ("POST", "/api/cards") => handle_add_card(state, &request, now),
        ("GET", "/api/board") => handle_board(state, &request, now),
        ("GET", path) if path.starts_with("/api/cards/") => handle_show_card(state, &request, now),
        ("POST", path) if path.starts_with("/api/auth/tokens/") => {
            handle_token_revoke_path(state, &request, now)
        }
        ("DELETE", path) if path.starts_with("/api/auth/tokens/") => {
            handle_token_revoke_path(state, &request, now)
        }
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
            ) || request.path.starts_with("/api/cards/")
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

fn map_auth_error(error: AuthError) -> ApiResponse {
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

fn parse_json<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, ApiResponse> {
    if body.is_empty() {
        return Err(validation_error("request body is required"));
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
    let result_json = match serde_json::to_string(&serde_json::json!({
        "card": CardDto::from_card(&preview),
    })) {
        Ok(text) => text,
        Err(_) => return map_auth_error(AuthError::Crypto),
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
        Ok(AddCardOutcome::Created { .. }) => ApiResponse::json(200, result_json),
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
        move |txn, _audit| -> Result<Card, StoreError> {
            txn.card_by_id(&lookup_id)?
                .ok_or_else(|| StoreError::NotFound("card".to_string()))
        },
    );
    match result {
        Ok(card) => json_value(
            200,
            serde_json::json!({
                "card": CardDto::from_card(&card),
                "executions": [],
                "selection_id": Value::Null,
                "digest": Value::Null,
                "revision": Value::Null,
            }),
        ),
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
        move |txn, _audit| -> Result<Vec<Card>, StoreError> {
            let mut cards = txn.cards_by_repo(&repo_for_effect)?;
            cards.truncate(limit);
            Ok(cards)
        },
    );
    match result {
        Ok(cards) => {
            let rows: Vec<BoardCardDto> = cards.iter().map(BoardCardDto::from_card).collect();
            json_value(
                200,
                serde_json::json!({
                    "repo": repo,
                    "limit": limit,
                    "cards": rows,
                }),
            )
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
