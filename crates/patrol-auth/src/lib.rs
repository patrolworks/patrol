//! Patrol authentication core: policy, Argon2id passwords, sessions, PAT, CSRF, host/origin, throttle and admin proof.
#![forbid(unsafe_code)]

mod admin_key;
mod error;
mod headers;
mod password;
mod policy;
mod secret;
mod service;
mod throttle;
mod token;

pub use admin_key::{
    decode_admin_key_hex, AdminKey, ADMIN_KEY_BYTES, ADMIN_KEY_FILENAME, ADMIN_KEY_HEADER,
};
pub use error::AuthError;
pub use headers::{
    csrf_token, reject_preflight, validate_cli_bearer_headers, validate_cli_login_headers,
    validate_content_type_json, validate_host, validate_login_headers, validate_mutation_headers,
    validate_origin_optional_sse, validate_origin_required, validate_sse_headers, verify_csrf,
    ValidatedHost,
};
pub use password::{
    hash_password, validate_password, verify_password, Argon2Config, PasswordHasher,
    ARGON2_M_COST_KIB, ARGON2_P_COST, ARGON2_T_COST, MAX_CONCURRENT_ARGON2, PASSWORD_HASH_BYTES,
    PASSWORD_MAX_BYTES, PASSWORD_MIN_BYTES, SALT_BYTES,
};
pub use patrol_store::UserRole;
pub use policy::{authorize, Action, ActorKind, AdminProof, CredentialKind, Principal};
pub use secret::SecretString;
pub use service::{
    AuthService, NewPat, OperationRequest, PatIssuance, RequestContext, VerifiedLogin,
    VerifiedPasswordChange, WebLogin,
};
pub use throttle::{
    Throttle, ThrottleBlock, ThrottleKey, ThrottlePermit, ThrottleScope, ACCOUNT_MAX_FAILURES,
    ACCOUNT_WINDOW_MS, GLOBAL_MAX_FAILURES, GLOBAL_WINDOW_MS, IN_PROGRESS_RETRY_AFTER_MS,
    MAX_TRACKED_ACCOUNTS,
};
pub use token::{
    generate_pat_token, generate_session_token, hash_token, is_valid_pat, is_valid_session_token,
    random_hex_bytes, session_cookie_header, session_cookie_name, session_idle_expired,
    token_expiry_expired, MAX_SESSIONS_PER_USER, PAT_DEFAULT_TTL_MS, PAT_MAX_TTL_MS, PAT_PREFIX,
    SESSION_IDLE_TIMEOUT_MS, SESSION_TTL_MS,
};
