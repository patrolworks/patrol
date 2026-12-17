//! Authentication service: login/password race handling, sessions, PAT, admin proof verification,
//! throttling and the single authorized-operation path that revalidates inside `WriteTxn`.

use std::fmt;

use patrol_store::{
    ActorContext, ActorKind as StoreActorKind, AuditRecord, NewSession, NewToken, Origin, Session,
    Store, StoreError, Token, User, UserRole, WriteTxn, TOUCH_INTERVAL_MS,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::admin_key::AdminKey;
use crate::error::AuthError;
use crate::headers::verify_csrf;
use crate::password::{validate_password, Argon2Config, PasswordHasher};
use crate::policy::{
    authorize, authorize_parts, Action, ActorKind, AdminProof, CredentialKind, Principal,
};
use crate::secret::SecretString;
use crate::throttle::{Throttle, ThrottleScope};
use crate::token::{
    generate_pat_token, generate_session_token, hash_token, is_valid_pat, new_opaque_id,
    random_hex_bytes, session_cookie_header, session_idle_expired, MAX_SESSIONS_PER_USER,
    PAT_DEFAULT_TTL_MS, SESSION_TTL_MS,
};

/// Request security context for web/CLI operations. Web mutations require canonical `host` and the
/// CSRF header values bound to that host + raw session token.
#[derive(Clone, Copy, Debug)]
pub struct RequestContext<'a> {
    pub origin: Origin,
    pub host: Option<&'a str>,
    pub csrf_values: &'a [&'a str],
}

/// Parameters for one authorized operation via [`AuthService::execute_operation`].
#[derive(Clone, Debug)]
pub struct OperationRequest<'a> {
    pub action: Action,
    pub context: RequestContext<'a>,
    pub repo: &'a str,
    pub audit_action: &'a str,
    pub target_type: &'a str,
    pub target_id: Option<&'a str>,
    pub result: &'a str,
    pub reason: Option<&'a str>,
}

/// Parameters for issuing a PAT (admin action or CLI login).
#[derive(Clone, Debug)]
pub struct NewPat<'a> {
    pub user_id: &'a str,
    pub label: &'a str,
    pub expires_at: Option<i64>,
}

/// Web login issuance. Debug redacts the raw token and cookie value.
pub struct WebLogin {
    session: Session,
    raw_token: SecretString,
    cookie_header: String,
}

impl WebLogin {
    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn raw_token(&self) -> &SecretString {
        &self.raw_token
    }

    pub fn cookie_header(&self) -> &str {
        &self.cookie_header
    }

    pub fn csrf_token(&self, host: &str) -> String {
        crate::headers::csrf_token(host, self.raw_token.expose())
    }
}

impl fmt::Debug for WebLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebLogin")
            .field("session_id", &self.session.id)
            .field("raw_token", &"<redacted>")
            .field("cookie_header", &"<redacted>")
            .finish()
    }
}

/// PAT issuance: raw token is shown once; Debug never prints it.
pub struct PatIssuance {
    token: Token,
    raw_token: SecretString,
}

impl PatIssuance {
    pub fn token(&self) -> &Token {
        &self.token
    }

    pub fn raw_token(&self) -> &SecretString {
        &self.raw_token
    }
}

impl fmt::Debug for PatIssuance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PatIssuance")
            .field("token_id", &self.token.id)
            .field("raw_token", &"<redacted>")
            .finish()
    }
}

struct Revalidation {
    actor_id: String,
    actor_kind: ActorKind,
    role: Option<UserRole>,
    credential_kind: CredentialKind,
    credential_id: Option<String>,
    admin_proof_fingerprint: Option<[u8; 32]>,
    admin_key_fingerprint: [u8; 32],
}

/// Result of the Argon2id verification phase of login (Argon2 stays outside the writer).
/// Opaque: fields are private and only `AuthService` can construct it.
pub struct VerifiedLogin {
    origin: Origin,
    account_key: String,
    user_id: String,
    verified_phc: String,
    new_phc: Option<String>,
    password: Zeroizing<String>,
}

impl fmt::Debug for VerifiedLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedLogin")
            .field("user_id", &self.user_id)
            .field("verified_phc", &"<redacted>")
            .field("new_phc", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Verified current-password phase for own-password changes (Argon2 outside the writer).
pub struct VerifiedPasswordChange {
    user_id: String,
    verified_phc: String,
    new_phc: String,
}

impl fmt::Debug for VerifiedPasswordChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedPasswordChange")
            .field("user_id", &self.user_id)
            .field("verified_phc", &"<redacted>")
            .field("new_phc", &"<redacted>")
            .finish()
    }
}

/// Authentication service bound to one admin key generation and one Argon2id parameter set.
pub struct AuthService {
    hasher: PasswordHasher,
    throttle: Throttle,
    admin_key: AdminKey,
    dummy_phc: String,
}

impl AuthService {
    /// Build with fixed production Argon2id parameters (`m=19456 KiB, t=2, p=1`).
    pub fn new(admin_key: AdminKey) -> Result<Self, AuthError> {
        Self::with_config(admin_key, Argon2Config::default())
    }

    /// Build with injected Argon2id parameters (tests use a minimal cost; production uses default).
    pub fn with_config(admin_key: AdminKey, config: Argon2Config) -> Result<Self, AuthError> {
        let hasher = PasswordHasher::new(config);
        let dummy_phc = hasher.hash("dummy-password-not-used-by-anyone")?;
        Ok(Self {
            hasher,
            throttle: Throttle::new(),
            admin_key,
            dummy_phc,
        })
    }

    fn audit_record(
        action: &str,
        target_type: &str,
        target_id: Option<String>,
        result: &str,
        reason: Option<String>,
    ) -> Result<AuditRecord, AuthError> {
        let mut audit = AuditRecord::new(new_opaque_id("aud")?, action, target_type, result);
        audit.target_id = target_id;
        audit.reason = reason;
        Ok(audit)
    }

    fn principal_actor(principal: &Principal, origin: Origin, repo: &str) -> ActorContext {
        let kind = match principal.actor_kind() {
            ActorKind::Human => StoreActorKind::Human,
            ActorKind::System => StoreActorKind::System,
        };
        let mut actor = ActorContext::new(principal.actor_id().to_string(), kind, origin);
        actor.session_or_token_id = principal.credential_id().map(str::to_string);
        if !repo.is_empty() {
            actor.repo = Some(repo.to_string());
        }
        actor
    }

    fn record_operation_denial(
        &self,
        store: &Store,
        principal: &Principal,
        request: &OperationRequest<'_>,
        now: i64,
        reason: &str,
    ) -> Result<(), AuthError> {
        let actor = Self::principal_actor(principal, request.context.origin, request.repo);
        let audit = Self::audit_record(
            request.audit_action,
            request.target_type,
            request.target_id.map(str::to_string),
            "denied",
            Some(reason.to_string()),
        )?;
        store.record_denial(actor, now, &audit)?;
        Ok(())
    }

    fn record_login_denial(
        &self,
        store: &Store,
        origin: Origin,
        reason: &str,
        now: i64,
    ) -> Result<(), AuthError> {
        let actor = ActorContext::new("anonymous", StoreActorKind::System, origin);
        let audit = Self::audit_record(
            "auth.login",
            "login",
            None,
            "denied",
            Some(reason.to_string()),
        )?;
        store.record_denial(actor, now, &audit)?;
        Ok(())
    }

    /// Pure authorization plus the Web CSRF guard (when the action mutates) checked before any
    /// expensive work or writer transaction. A denial is audited in its own commit.
    fn check_operation_preconditions(
        &self,
        store: &Store,
        principal: &Principal,
        request: &OperationRequest<'_>,
        now: i64,
    ) -> Result<(), AuthError> {
        if authorize(principal, request.action, request.repo).is_err() {
            self.record_operation_denial(store, principal, request, now, "forbidden")?;
            return Err(AuthError::Forbidden);
        }
        if principal.credential_kind() == CredentialKind::WebSession
            && request.action.requires_web_csrf()
        {
            let Some(host) = request.context.host else {
                self.record_operation_denial(store, principal, request, now, "forbidden")?;
                return Err(AuthError::Forbidden);
            };
            let Some(raw_session_token) = principal.raw_session_token() else {
                self.record_operation_denial(store, principal, request, now, "forbidden")?;
                return Err(AuthError::Forbidden);
            };
            if verify_csrf(host, raw_session_token, request.context.csrf_values).is_err() {
                self.record_operation_denial(store, principal, request, now, "forbidden")?;
                return Err(AuthError::Forbidden);
            }
        }
        Ok(())
    }

    /// Single authorized-operation path: pure `authorize`, Web CSRF check, then one `WriteTxn` that
    /// revalidates credential/user/role/AdminProof and runs `effect`; `StoreError::Denied` rolls back
    /// and is audited via `record_denial` in a separate commit.
    pub fn execute_operation<T, F>(
        &self,
        store: &Store,
        principal: &Principal,
        request: &OperationRequest<'_>,
        now: i64,
        effect: F,
    ) -> Result<T, AuthError>
    where
        T: Send + 'static,
        F: FnOnce(&mut WriteTxn<'_>, &AuditRecord) -> Result<T, StoreError> + Send + 'static,
    {
        self.check_operation_preconditions(store, principal, request, now)?;
        let actor = Self::principal_actor(principal, request.context.origin, request.repo);
        let success_audit = {
            let mut audit = AuditRecord::new(
                new_opaque_id("aud")?,
                request.audit_action,
                request.target_type,
                request.result,
            );
            audit.target_id = request.target_id.map(str::to_string);
            audit.reason = request.reason.map(str::to_string);
            audit
        };
        let revalidation = Revalidation {
            actor_id: principal.actor_id().to_string(),
            actor_kind: principal.actor_kind(),
            role: principal.role(),
            credential_kind: principal.credential_kind(),
            credential_id: principal.credential_id().map(str::to_string),
            admin_proof_fingerprint: principal.admin_proof().map(AdminProof::fingerprint),
            admin_key_fingerprint: self.admin_key.fingerprint(),
        };
        let action = request.action;
        let repo = request.repo.to_string();
        let result = store.write(actor, now, move |txn| {
            revalidate_in_txn(txn, &revalidation, action, &repo, now)?;
            effect(txn, &success_audit)
        });
        match result {
            Ok(value) => Ok(value),
            Err(StoreError::Denied(_)) => {
                self.record_operation_denial(store, principal, request, now, "forbidden")?;
                Err(AuthError::Forbidden)
            }
            Err(error) => Err(AuthError::Store(error)),
        }
    }

    fn maybe_touch_session(
        &self,
        store: &Store,
        session: &Session,
        user_id: &str,
        now: i64,
    ) -> Result<(), AuthError> {
        let base = session.last_seen_at.unwrap_or(session.created_at);
        if now > base
            && now
                .checked_sub(base)
                .is_some_and(|elapsed| elapsed >= TOUCH_INTERVAL_MS)
        {
            let mut actor =
                ActorContext::new(user_id.to_string(), StoreActorKind::Human, Origin::Web);
            actor.session_or_token_id = Some(session.id.clone());
            let session_id = session.id.clone();
            match store.write(actor, now, move |txn| txn.touch_session(&session_id)) {
                Ok(_) => {}
                Err(StoreError::Denied(_)) => return Err(AuthError::InvalidCredentials),
                Err(error) => return Err(AuthError::Store(error)),
            }
        }
        Ok(())
    }

    fn maybe_touch_token(
        &self,
        store: &Store,
        token: &Token,
        user_id: &str,
        origin: Origin,
        now: i64,
    ) -> Result<(), AuthError> {
        let base = token.last_used_at.unwrap_or(token.created_at);
        if now > base
            && now
                .checked_sub(base)
                .is_some_and(|elapsed| elapsed >= TOUCH_INTERVAL_MS)
        {
            let mut actor = ActorContext::new(user_id.to_string(), StoreActorKind::Human, origin);
            actor.session_or_token_id = Some(token.id.clone());
            let token_id = token.id.clone();
            match store.write(actor, now, move |txn| txn.touch_token(&token_id)) {
                Ok(_) => {}
                Err(StoreError::Denied(_)) => return Err(AuthError::InvalidCredentials),
                Err(error) => return Err(AuthError::Store(error)),
            }
        }
        Ok(())
    }

    /// Authenticate a web session raw token and update `last_seen_at` (throttled to 1/minute).
    pub fn authenticate_session(
        &self,
        store: &Store,
        raw_session_token: &str,
        now: i64,
    ) -> Result<Principal, AuthError> {
        if raw_session_token.is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        let hash = hash_token(raw_session_token);
        let view = store.read_view().map_err(AuthError::Store)?;
        let session = view
            .session_active_by_hash(&hash, now)
            .map_err(AuthError::Store)?
            .ok_or(AuthError::InvalidCredentials)?;
        if session_idle_expired(session.created_at, session.last_seen_at, now) {
            return Err(AuthError::InvalidCredentials);
        }
        let user = view
            .user_by_id(&session.user_id)
            .map_err(AuthError::Store)?
            .ok_or(AuthError::InvalidCredentials)?;
        drop(view);
        if user.disabled_at.is_some() {
            return Err(AuthError::InvalidCredentials);
        }
        self.maybe_touch_session(store, &session, &user.id, now)?;
        Ok(Principal::human(
            user.id,
            user.username,
            user.role,
            CredentialKind::WebSession,
            session.id,
            Some(SecretString::new(raw_session_token.to_string())),
            None,
        ))
    }

    fn lookup_active_pat(
        &self,
        store: &Store,
        raw_pat: &str,
        now: i64,
    ) -> Result<(Token, User), AuthError> {
        if !is_valid_pat(raw_pat) {
            return Err(AuthError::InvalidCredentials);
        }
        let hash = hash_token(raw_pat);
        let view = store.read_view().map_err(AuthError::Store)?;
        let token = view
            .token_active_by_hash(&hash, now)
            .map_err(AuthError::Store)?
            .ok_or(AuthError::InvalidCredentials)?;
        let user = view
            .user_by_id(&token.user_id)
            .map_err(AuthError::Store)?
            .ok_or(AuthError::InvalidCredentials)?;
        drop(view);
        if user.disabled_at.is_some() {
            return Err(AuthError::InvalidCredentials);
        }
        Ok((token, user))
    }

    /// Authenticate a CLI PAT (never creates AdminProof) and update `last_used_at` (1/minute).
    pub fn authenticate_pat(
        &self,
        store: &Store,
        raw_pat: &str,
        now: i64,
    ) -> Result<Principal, AuthError> {
        let (token, user) = self.lookup_active_pat(store, raw_pat, now)?;
        self.maybe_touch_token(store, &token, &user.id, Origin::Cli, now)?;
        Ok(Principal::human(
            user.id,
            user.username,
            user.role,
            CredentialKind::CliToken,
            token.id,
            None,
            None,
        ))
    }

    /// Verify admin.key + PAT of an active admin account; only here is an `AdminProof` created.
    pub fn authenticate_admin_cli(
        &self,
        store: &Store,
        admin_key_candidate: &[u8],
        raw_pat: &str,
        now: i64,
    ) -> Result<Principal, AuthError> {
        if !self.admin_key.verify_candidate(admin_key_candidate) {
            return Err(AuthError::Forbidden);
        }
        let (token, user) = self.lookup_active_pat(store, raw_pat, now)?;
        if user.role != UserRole::Admin {
            return Err(AuthError::Forbidden);
        }
        self.maybe_touch_token(store, &token, &user.id, Origin::Cli, now)?;
        let proof = AdminProof::issue(self.admin_key.fingerprint());
        Ok(Principal::human(
            user.id,
            user.username,
            user.role,
            CredentialKind::AdminCli,
            token.id,
            None,
            Some(proof),
        ))
    }

    /// Phase 1 of login: throttle check (before Argon2), generic dummy verify, password verify and
    /// conditional new PHC computation. No credential is created and no writer transaction runs.
    pub fn verify_login(
        &self,
        store: &Store,
        username: &str,
        password: &str,
        origin: Origin,
        now: i64,
    ) -> Result<VerifiedLogin, AuthError> {
        let account_key = username.to_ascii_lowercase();
        if let Err(block) = self.throttle.check(&account_key, now) {
            if self
                .throttle
                .note_throttle_audit(&account_key, now, block.scope)
            {
                let reason = match block.scope {
                    ThrottleScope::Account => "throttled_account",
                    ThrottleScope::Global => "throttled_global",
                    ThrottleScope::Capacity => "throttled_capacity",
                };
                self.record_login_denial(store, origin, reason, now)?;
            }
            return Err(AuthError::Throttled {
                retry_after_ms: block.retry_after_ms,
            });
        }
        let user_opt = store
            .read_view()
            .map_err(AuthError::Store)?
            .user_by_username(username)
            .map_err(AuthError::Store)?;
        let active_user = match &user_opt {
            Some(user) if user.disabled_at.is_none() => Some(user.clone()),
            _ => None,
        };
        let (verified, verified_phc) = match &active_user {
            Some(user) => {
                let phc = user.password_hash().to_string();
                let verified = self.hasher.verify(password, &phc)?;
                (verified, Some(phc))
            }
            None => {
                let _ = self.hasher.verify(password, &self.dummy_phc)?;
                (false, None)
            }
        };
        if !verified || active_user.is_none() {
            if let Err(block) = self.throttle.record_failure(&account_key, now) {
                return Err(AuthError::Throttled {
                    retry_after_ms: block.retry_after_ms,
                });
            }
            self.record_login_denial(store, origin, "invalid_credentials", now)?;
            return Err(AuthError::InvalidCredentials);
        }
        let user = active_user.ok_or(AuthError::InvalidCredentials)?;
        let verified_phc = verified_phc.ok_or(AuthError::InvalidCredentials)?;
        let password_copy = Zeroizing::new(password.to_string());
        let new_phc = if self.hasher.needs_rehash(&verified_phc) {
            Some(self.hasher.hash(password_copy.as_str())?)
        } else {
            None
        };
        Ok(VerifiedLogin {
            origin,
            account_key,
            user_id: user.id,
            verified_phc,
            new_phc,
            password: password_copy,
        })
    }

    /// Phase 2 of login: opens the writer transaction, requires active user + exact verified PHC,
    /// optionally rehashes, rotates/limits sessions or issues PAT, all in that same transaction.
    fn complete_login_internal(
        &self,
        store: &Store,
        verified: VerifiedLogin,
        target: LoginTarget,
        previous_session_hash: Option<String>,
        now: i64,
    ) -> Result<LoginIssued, AuthError> {
        let VerifiedLogin {
            origin,
            account_key,
            user_id,
            verified_phc,
            new_phc,
            password,
        } = verified;
        let now_plus = |ttl: i64| -> Result<i64, AuthError> {
            now.checked_add(ttl)
                .ok_or_else(|| AuthError::Validation("timestamp overflow".to_string()))
        };
        let (credential_id, raw_token, token_hash, expiry, port_opt) = match target {
            LoginTarget::Web { port } => {
                let raw = generate_session_token()?;
                let hash = hash_token(raw.expose());
                let id = new_opaque_id("sess")?;
                let expiry = now_plus(SESSION_TTL_MS)?;
                (id, raw, hash, expiry, Some(port))
            }
            LoginTarget::Cli => {
                let raw = generate_pat_token()?;
                let hash = hash_token(raw.expose());
                let id = new_opaque_id("tok")?;
                let expiry = now_plus(PAT_DEFAULT_TTL_MS)?;
                (id, raw, hash, expiry, None)
            }
        };
        let mut actor = ActorContext::new(user_id.clone(), StoreActorKind::Human, origin);
        actor.session_or_token_id = Some(credential_id.clone());
        let user_id_closure = user_id.clone();
        let credential_id_closure = credential_id.clone();
        let verified_phc_closure = verified_phc.clone();
        let write_result = store.write(actor, now, move |txn| {
            let Some(current_user) = txn.user_by_id(&user_id_closure)? else {
                return Err(StoreError::Conflict("login_phc_mismatch".to_string()));
            };
            if current_user.disabled_at.is_some()
                || current_user.password_hash() != verified_phc_closure.as_str()
            {
                return Err(StoreError::Conflict("login_phc_mismatch".to_string()));
            }
            if let Some(new_phc) = new_phc {
                let audit = audit_record_inner(
                    "auth.login.rehash",
                    "user",
                    Some(user_id_closure.clone()),
                    "ok",
                    None,
                )?;
                match txn.rehash_password_hash(
                    &audit,
                    &user_id_closure,
                    &verified_phc_closure,
                    &new_phc,
                ) {
                    Ok(_) => {}
                    Err(StoreError::Conflict(_)) | Err(StoreError::Denied(_)) => {
                        return Err(StoreError::Conflict("login_phc_mismatch".to_string()));
                    }
                    Err(error) => return Err(error),
                }
            }
            if let Some(port) = port_opt {
                if let Some(previous_hash) = previous_session_hash {
                    if let Some(previous) = txn.session_by_hash(&previous_hash)? {
                        if previous.user_id == user_id_closure && previous.revoked_at.is_none() {
                            let rotate_audit = audit_record_inner(
                                "session.rotate.revoke",
                                "session",
                                Some(previous.id.clone()),
                                "ok",
                                None,
                            )?;
                            txn.revoke_session(&rotate_audit, &previous.id)?;
                        }
                    }
                }
                let sessions = txn.sessions_for_user(&user_id_closure)?;
                let non_revoked: Vec<Session> = sessions
                    .into_iter()
                    .filter(|session| session.revoked_at.is_none())
                    .collect();
                let excess = non_revoked
                    .len()
                    .saturating_sub(MAX_SESSIONS_PER_USER.saturating_sub(1));
                for old_session in non_revoked.iter().take(excess) {
                    let revoke_audit = audit_record_inner(
                        "session.revoke",
                        "session",
                        Some(old_session.id.clone()),
                        "ok",
                        None,
                    )?;
                    txn.revoke_session(&revoke_audit, &old_session.id)?;
                }
                let _ = port;
                let audit = audit_record_inner(
                    "auth.login.web",
                    "session",
                    Some(credential_id_closure.clone()),
                    "ok",
                    None,
                )?;
                let session = txn.create_session(
                    &audit,
                    NewSession {
                        id: credential_id_closure,
                        session_hash: token_hash,
                        user_id: user_id_closure,
                        expires_at: expiry,
                    },
                )?;
                Ok(LoginIssuedInternal::Web(session))
            } else {
                let audit = audit_record_inner(
                    "auth.login.cli",
                    "token",
                    Some(credential_id_closure.clone()),
                    "ok",
                    None,
                )?;
                let token = txn.create_token(
                    &audit,
                    NewToken {
                        id: credential_id_closure,
                        token_hash,
                        user_id: user_id_closure,
                        label: "cli-login".to_string(),
                        expires_at: Some(expiry),
                    },
                )?;
                Ok(LoginIssuedInternal::Cli(token))
            }
        });
        match write_result {
            Ok(LoginIssuedInternal::Web(session)) => {
                self.throttle.record_success(&account_key);
                let port = port_opt.ok_or(AuthError::Crypto)?;
                let cookie_header = session_cookie_header(port, raw_token.expose(), false)?;
                Ok(LoginIssued::Web(WebLogin {
                    session,
                    raw_token,
                    cookie_header,
                }))
            }
            Ok(LoginIssuedInternal::Cli(token)) => {
                self.throttle.record_success(&account_key);
                Ok(LoginIssued::Cli(PatIssuance { token, raw_token }))
            }
            Err(StoreError::Conflict(message)) if message == "login_phc_mismatch" => {
                // Divergence: reread user and verify the password once more. Always generic; never
                // counts as a throttle failure and never emits a credential/success audit.
                let current = store
                    .read_view()
                    .map_err(AuthError::Store)?
                    .user_by_id(&user_id)
                    .map_err(AuthError::Store)?;
                match current {
                    Some(current_user) if current_user.disabled_at.is_none() => {
                        let _ = self
                            .hasher
                            .verify(password.as_str(), current_user.password_hash())?;
                    }
                    _ => {
                        let _ = self.hasher.verify(password.as_str(), &self.dummy_phc)?;
                    }
                }
                self.record_login_denial(store, origin, "login_conflict", now)?;
                Err(AuthError::InvalidCredentials)
            }
            Err(StoreError::Denied(_)) => {
                self.record_login_denial(store, origin, "login_conflict", now)?;
                Err(AuthError::InvalidCredentials)
            }
            Err(error) => Err(AuthError::Store(error)),
        }
    }

    /// Complete a verified web login without a previous session token: revalidates in a writer
    /// transaction and issues a fresh session (cookie `patrol_session_<port>`, absolute 12h TTL,
    /// max 10 sessions/user).
    pub fn complete_login_web(
        &self,
        store: &Store,
        verified: VerifiedLogin,
        port: u16,
        now: i64,
    ) -> Result<WebLogin, AuthError> {
        self.complete_login_web_rotating(store, verified, None, port, now)
    }

    /// Complete a verified web login rotating an optional previous raw session token: if it maps
    /// to an active session of the same user it is revoked in the same transaction.
    pub fn complete_login_web_rotating(
        &self,
        store: &Store,
        verified: VerifiedLogin,
        previous_raw_session_token: Option<&str>,
        port: u16,
        now: i64,
    ) -> Result<WebLogin, AuthError> {
        if verified.origin != Origin::Web {
            return Err(AuthError::Validation("origin mismatch".to_string()));
        }
        let previous_hash = previous_raw_session_token.map(hash_token);
        match self.complete_login_internal(
            store,
            verified,
            LoginTarget::Web { port },
            previous_hash,
            now,
        )? {
            LoginIssued::Web(login) => Ok(login),
            LoginIssued::Cli(_) => Err(AuthError::Crypto),
        }
    }

    /// Complete a verified CLI login: revalidates in a writer transaction and emits a 90-day PAT.
    pub fn complete_login_cli(
        &self,
        store: &Store,
        verified: VerifiedLogin,
        now: i64,
    ) -> Result<PatIssuance, AuthError> {
        if verified.origin != Origin::Cli {
            return Err(AuthError::Validation("origin mismatch".to_string()));
        }
        match self.complete_login_internal(store, verified, LoginTarget::Cli, None, now)? {
            LoginIssued::Cli(issuance) => Ok(issuance),
            LoginIssued::Web(_) => Err(AuthError::Crypto),
        }
    }

    /// Web login: generic failure, throttle/dummy verify, conditional rehash and fresh session.
    pub fn login_web(
        &self,
        store: &Store,
        username: &str,
        password: &str,
        port: u16,
        now: i64,
    ) -> Result<WebLogin, AuthError> {
        let verified = self.verify_login(store, username, password, Origin::Web, now)?;
        self.complete_login_web(store, verified, port, now)
    }

    /// Web login that revokes an optional previous session token in the same transaction as the
    /// new session creation (session fixation/rotation defense).
    pub fn login_web_rotating(
        &self,
        store: &Store,
        username: &str,
        password: &str,
        previous_raw_session_token: Option<&str>,
        port: u16,
        now: i64,
    ) -> Result<WebLogin, AuthError> {
        let verified = self.verify_login(store, username, password, Origin::Web, now)?;
        self.complete_login_web_rotating(store, verified, previous_raw_session_token, port, now)
    }

    /// CLI login: emits a PAT (always with a 90-day expiry) under the same PHC revalidation rules.
    pub fn login_cli(
        &self,
        store: &Store,
        username: &str,
        password: &str,
        now: i64,
    ) -> Result<PatIssuance, AuthError> {
        let verified = self.verify_login(store, username, password, Origin::Cli, now)?;
        self.complete_login_cli(store, verified, now)
    }

    /// Logout: revokes the principal's current session/token in the same authorized transaction.
    pub fn logout(
        &self,
        store: &Store,
        principal: &Principal,
        context: RequestContext<'_>,
        now: i64,
    ) -> Result<(), AuthError> {
        let credential_id = principal
            .credential_id()
            .ok_or(AuthError::Forbidden)?
            .to_string();
        let credential_kind = principal.credential_kind();
        let request_target = credential_id.clone();
        let request = OperationRequest {
            action: Action::Logout,
            context,
            repo: "",
            audit_action: "auth.logout",
            target_type: if credential_kind == CredentialKind::WebSession {
                "session"
            } else {
                "token"
            },
            target_id: Some(&request_target),
            result: "ok",
            reason: None,
        };
        let credential_id_for_effect = credential_id;
        self.execute_operation(store, principal, &request, now, move |txn, audit| {
            match credential_kind {
                CredentialKind::WebSession => {
                    txn.revoke_session(audit, &credential_id_for_effect)?;
                }
                CredentialKind::CliToken | CredentialKind::AdminCli => {
                    txn.revoke_token(audit, &credential_id_for_effect)?;
                }
                CredentialKind::System => return Err(StoreError::Denied("forbidden".to_string())),
            }
            Ok(())
        })
    }

    /// Verify the current password and new-password policy outside the writer. No hash is written
    /// yet; the returned opaque value must be completed by [`AuthService::complete_password_change`].
    pub fn verify_password_change(
        &self,
        store: &Store,
        principal: &Principal,
        current_password: &str,
        new_password: &str,
        context: RequestContext<'_>,
        now: i64,
    ) -> Result<VerifiedPasswordChange, AuthError> {
        validate_password(new_password)?;
        let user_id = principal.actor_id().to_string();
        let request_target = user_id.clone();
        let request = OperationRequest {
            action: Action::ChangeOwnPassword,
            context,
            repo: "",
            audit_action: "auth.change_password",
            target_type: "user",
            target_id: Some(&request_target),
            result: "ok",
            reason: None,
        };
        self.check_operation_preconditions(store, principal, &request, now)?;
        let current_user = store
            .read_view()
            .map_err(AuthError::Store)?
            .user_by_id(&user_id)
            .map_err(AuthError::Store)?;
        let verified_phc = match current_user {
            Some(user) if user.disabled_at.is_none() => {
                let phc = user.password_hash().to_string();
                if !self.hasher.verify(current_password, &phc)? {
                    self.record_operation_denial(
                        store,
                        principal,
                        &request,
                        now,
                        "invalid_credentials",
                    )?;
                    return Err(AuthError::InvalidCredentials);
                }
                phc
            }
            _ => {
                let _ = self.hasher.verify(current_password, &self.dummy_phc)?;
                self.record_operation_denial(
                    store,
                    principal,
                    &request,
                    now,
                    "invalid_credentials",
                )?;
                return Err(AuthError::InvalidCredentials);
            }
        };
        let new_phc = self.hasher.hash(new_password)?;
        Ok(VerifiedPasswordChange {
            user_id,
            verified_phc,
            new_phc,
        })
    }

    /// Complete an own-password change in one authorized transaction: requires active user and
    /// current PHC strictly equal to the verified PHC, then sets the new hash and revokes all
    /// sessions/tokens atomically.
    pub fn complete_password_change(
        &self,
        store: &Store,
        principal: &Principal,
        verified: VerifiedPasswordChange,
        context: RequestContext<'_>,
        now: i64,
    ) -> Result<(), AuthError> {
        let VerifiedPasswordChange {
            user_id,
            verified_phc,
            new_phc,
        } = verified;
        let request_target = user_id.clone();
        let request = OperationRequest {
            action: Action::ChangeOwnPassword,
            context,
            repo: "",
            audit_action: "auth.change_password",
            target_type: "user",
            target_id: Some(&request_target),
            result: "ok",
            reason: None,
        };
        let result = self.execute_operation(store, principal, &request, now, move |txn, audit| {
            let Some(current_user) = txn.user_by_id(&user_id)? else {
                return Err(StoreError::Conflict("password hash mismatch".to_string()));
            };
            if current_user.disabled_at.is_some() || current_user.password_hash() != verified_phc {
                return Err(StoreError::Conflict("password hash mismatch".to_string()));
            }
            txn.set_user_password(audit, &user_id, &new_phc)?;
            Ok(())
        });
        match result {
            Ok(()) => Ok(()),
            Err(AuthError::Store(StoreError::Conflict(message)))
                if message == "password hash mismatch" =>
            {
                self.record_operation_denial(
                    store,
                    principal,
                    &request,
                    now,
                    "credential_conflict",
                )?;
                Err(AuthError::InvalidCredentials)
            }
            Err(error) => Err(error),
        }
    }

    /// Change own password: verify current password outside the writer, then revalidate exact PHC
    /// and revoke all credentials in the same writer transaction.
    pub fn change_own_password(
        &self,
        store: &Store,
        principal: &Principal,
        current_password: &str,
        new_password: &str,
        context: RequestContext<'_>,
        now: i64,
    ) -> Result<(), AuthError> {
        let verified = self.verify_password_change(
            store,
            principal,
            current_password,
            new_password,
            context,
            now,
        )?;
        self.complete_password_change(store, principal, verified, context, now)
    }

    /// List own PATs (no hash/raw token fields exist in `Token`).
    pub fn list_own_tokens(
        &self,
        store: &Store,
        principal: &Principal,
        context: RequestContext<'_>,
        now: i64,
    ) -> Result<Vec<Token>, AuthError> {
        let user_id = principal.actor_id().to_string();
        let request_target = user_id.clone();
        let request = OperationRequest {
            action: Action::ListOwnTokens,
            context,
            repo: "",
            audit_action: "auth.pat.list",
            target_type: "user",
            target_id: Some(&request_target),
            result: "ok",
            reason: None,
        };
        let user_id_for_effect = user_id;
        self.execute_operation(store, principal, &request, now, move |txn, _audit| {
            txn.tokens_for_user(&user_id_for_effect)
        })
    }

    /// Revoke one of the principal's own PATs. Another user's token is denied + audited.
    pub fn revoke_own_token(
        &self,
        store: &Store,
        principal: &Principal,
        token_id: &str,
        context: RequestContext<'_>,
        now: i64,
    ) -> Result<Token, AuthError> {
        let owner = principal.actor_id().to_string();
        let token_id_owned = token_id.to_string();
        let request = OperationRequest {
            action: Action::RevokeOwnToken,
            context,
            repo: "",
            audit_action: "auth.pat.revoke",
            target_type: "token",
            target_id: Some(token_id),
            result: "ok",
            reason: None,
        };
        self.execute_operation(store, principal, &request, now, move |txn, audit| {
            let Some(token) = txn.token_by_id(&token_id_owned)? else {
                return Err(StoreError::NotFound("token".to_string()));
            };
            if token.user_id != owner {
                return Err(StoreError::Denied("forbidden".to_string()));
            }
            txn.revoke_token(audit, &token_id_owned)
        })
    }

    /// Revoke all of the principal's own PATs.
    pub fn revoke_all_own_tokens(
        &self,
        store: &Store,
        principal: &Principal,
        context: RequestContext<'_>,
        now: i64,
    ) -> Result<usize, AuthError> {
        let owner = principal.actor_id().to_string();
        let request_target = owner.clone();
        let request = OperationRequest {
            action: Action::RevokeAllOwnTokens,
            context,
            repo: "",
            audit_action: "auth.pat.revoke_all",
            target_type: "user",
            target_id: Some(&request_target),
            result: "ok",
            reason: None,
        };
        let owner_for_effect = owner;
        self.execute_operation(store, principal, &request, now, move |txn, audit| {
            txn.revoke_all_user_tokens(audit, &owner_for_effect)
        })
    }

    /// Admin PAT issuance (`AdminTokens` + AdminProof; web sessions are never authorized).
    pub fn create_pat(
        &self,
        store: &Store,
        principal: &Principal,
        new_pat: &NewPat<'_>,
        context: RequestContext<'_>,
        now: i64,
    ) -> Result<PatIssuance, AuthError> {
        let user_id = new_pat.user_id.to_string();
        let label = new_pat.label.to_string();
        let expiry = match new_pat.expires_at {
            Some(expires_at) => {
                if expires_at <= now {
                    return Err(AuthError::Validation(
                        "expires_at must be in the future".to_string(),
                    ));
                }
                expires_at
            }
            None => now
                .checked_add(PAT_DEFAULT_TTL_MS)
                .ok_or_else(|| AuthError::Validation("timestamp overflow".to_string()))?,
        };
        let raw_token = generate_pat_token()?;
        let token_hash = hash_token(raw_token.expose());
        let token_id = new_opaque_id("tok")?;
        let request = OperationRequest {
            action: Action::AdminTokens,
            context,
            repo: "",
            audit_action: "auth.pat.create",
            target_type: "token",
            target_id: Some(&token_id),
            result: "ok",
            reason: None,
        };
        let token_id_closure = token_id.clone();
        let token =
            self.execute_operation(store, principal, &request, now, move |txn, audit| {
                txn.create_token(
                    audit,
                    NewToken {
                        id: token_id_closure,
                        token_hash,
                        user_id,
                        label,
                        expires_at: Some(expiry),
                    },
                )
            })?;
        Ok(PatIssuance { token, raw_token })
    }

    /// Admin role change (`AdminUsers`) through the same authorized/revalidated operation path.
    pub fn admin_set_user_role(
        &self,
        store: &Store,
        principal: &Principal,
        target_user_id: &str,
        new_role: UserRole,
        context: RequestContext<'_>,
        now: i64,
    ) -> Result<User, AuthError> {
        let target = target_user_id.to_string();
        let request = OperationRequest {
            action: Action::AdminUsers,
            context,
            repo: "",
            audit_action: "admin.user.role",
            target_type: "user",
            target_id: Some(target_user_id),
            result: "ok",
            reason: None,
        };
        self.execute_operation(store, principal, &request, now, move |txn, audit| {
            txn.set_user_role(audit, &target, new_role)
        })
    }

    /// Admin password reset (`AdminUsers`): revokes target sessions/tokens.
    pub fn admin_set_user_password(
        &self,
        store: &Store,
        principal: &Principal,
        target_user_id: &str,
        new_password: &str,
        context: RequestContext<'_>,
        now: i64,
    ) -> Result<User, AuthError> {
        validate_password(new_password)?;
        let new_phc = self.hasher.hash(new_password)?;
        let target = target_user_id.to_string();
        let request = OperationRequest {
            action: Action::AdminUsers,
            context,
            repo: "",
            audit_action: "admin.user.password",
            target_type: "user",
            target_id: Some(target_user_id),
            result: "ok",
            reason: None,
        };
        self.execute_operation(store, principal, &request, now, move |txn, audit| {
            txn.set_user_password(audit, &target, &new_phc)
        })
    }

    /// Admin disable (`AdminUsers`): refuses last active admin via store `Denied` → denial audit.
    pub fn admin_disable_user(
        &self,
        store: &Store,
        principal: &Principal,
        target_user_id: &str,
        context: RequestContext<'_>,
        now: i64,
    ) -> Result<User, AuthError> {
        let target = target_user_id.to_string();
        let request = OperationRequest {
            action: Action::AdminUsers,
            context,
            repo: "",
            audit_action: "admin.user.disable",
            target_type: "user",
            target_id: Some(target_user_id),
            result: "ok",
            reason: None,
        };
        self.execute_operation(store, principal, &request, now, move |txn, audit| {
            txn.disable_user(audit, &target)
        })
    }
}

enum LoginTarget {
    Web { port: u16 },
    Cli,
}

enum LoginIssuedInternal {
    Web(Session),
    Cli(Token),
}

enum LoginIssued {
    Web(WebLogin),
    Cli(PatIssuance),
}

fn audit_record_inner(
    action: &str,
    target_type: &str,
    target_id: Option<String>,
    result: &str,
    reason: Option<String>,
) -> Result<AuditRecord, StoreError> {
    let id = new_opaque_id("aud")
        .map_err(|_| StoreError::Database("audit id generation".to_string()))?;
    let mut audit = AuditRecord::new(id, action, target_type, result);
    audit.target_id = target_id;
    audit.reason = reason;
    Ok(audit)
}

fn revalidate_in_txn(
    txn: &mut WriteTxn<'_>,
    data: &Revalidation,
    action: Action,
    repo: &str,
    now: i64,
) -> Result<(), StoreError> {
    let deny = || StoreError::Denied("forbidden".to_string());
    match data.actor_kind {
        ActorKind::System => {
            if authorize_parts(
                ActorKind::System,
                None,
                CredentialKind::System,
                false,
                action,
                repo,
            )
            .is_err()
            {
                return Err(deny());
            }
            Ok(())
        }
        ActorKind::Human => match data.credential_kind {
            CredentialKind::WebSession => {
                if data.admin_proof_fingerprint.is_some() {
                    return Err(deny());
                }
                let session_id = data.credential_id.as_deref().ok_or_else(deny)?;
                let session = txn
                    .session_active_by_id(session_id, now)?
                    .ok_or_else(deny)?;
                if session.user_id != data.actor_id {
                    return Err(deny());
                }
                if session_idle_expired(session.created_at, session.last_seen_at, now) {
                    return Err(deny());
                }
                let user = txn.user_by_id(&data.actor_id)?.ok_or_else(deny)?;
                if user.disabled_at.is_some() || data.role != Some(user.role) {
                    return Err(deny());
                }
                if authorize_parts(
                    ActorKind::Human,
                    Some(user.role),
                    CredentialKind::WebSession,
                    false,
                    action,
                    repo,
                )
                .is_err()
                {
                    return Err(deny());
                }
                txn.touch_session(session_id)?;
                Ok(())
            }
            CredentialKind::CliToken | CredentialKind::AdminCli => {
                let token_id = data.credential_id.as_deref().ok_or_else(deny)?;
                let token = txn.token_active_by_id(token_id, now)?.ok_or_else(deny)?;
                if token.user_id != data.actor_id {
                    return Err(deny());
                }
                let user = txn.user_by_id(&data.actor_id)?.ok_or_else(deny)?;
                if user.disabled_at.is_some() || data.role != Some(user.role) {
                    return Err(deny());
                }
                let mut proof_valid = false;
                if data.credential_kind == CredentialKind::AdminCli {
                    if user.role != UserRole::Admin {
                        return Err(deny());
                    }
                    let Some(proof_fp) = data.admin_proof_fingerprint else {
                        return Err(deny());
                    };
                    if !bool::from(proof_fp.ct_eq(&data.admin_key_fingerprint)) {
                        return Err(deny());
                    }
                    proof_valid = true;
                } else if data.admin_proof_fingerprint.is_some() {
                    return Err(deny());
                }
                if authorize_parts(
                    ActorKind::Human,
                    Some(user.role),
                    data.credential_kind,
                    proof_valid,
                    action,
                    repo,
                )
                .is_err()
                {
                    return Err(deny());
                }
                txn.touch_token(token_id)?;
                Ok(())
            }
            CredentialKind::System => Err(deny()),
        },
    }
}

// Keep `random_hex_bytes` reachable for future auth helpers without widening the public API.
#[allow(dead_code)]
fn _random_hex_marker() -> Result<String, AuthError> {
    random_hex_bytes(1)
}
