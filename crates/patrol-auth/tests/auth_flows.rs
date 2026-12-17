//! External-crate auth flows: login/session/PAT/PAT-admin/throttle/CSRF/revalidation.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use patrol_auth::{
    authorize, Action, AdminKey, Argon2Config, AuthError, AuthService, CredentialKind, NewPat,
    OperationRequest, PasswordHasher, RequestContext, UserRole, ADMIN_KEY_FILENAME,
    PAT_DEFAULT_TTL_MS, SESSION_IDLE_TIMEOUT_MS, SESSION_TTL_MS,
};
use patrol_store::{
    ActorContext, ActorKind as StoreActorKind, AuditRecord, CardKind, NewApproval, NewCard,
    NewFirstAdmin, NewSelection, NewUser, Origin, Store, StoreConfig, StoreError, User,
    TOUCH_INTERVAL_MS,
};

const NOW: i64 = 1_700_000_000_000;
const PORT: u16 = 8080;
const HOST: &str = "localhost:8080";
const EMPTY_CSRF: &[&str] = &[];

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);
static AUDIT_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        loop {
            let counter = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "patrol-auth-flow-test-{}-{}",
                std::process::id(),
                counter
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self { path },
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create temp dir: {error}"),
            }
        }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct AuthEnv {
    store: Arc<Store>,
    service: Arc<AuthService>,
    key_bytes: Vec<u8>,
    state: PathBuf,
    config: Argon2Config,
    hasher: PasswordHasher,
    admin_id: String,
    admin_password: String,
    dir: TestDir,
}

impl AuthEnv {
    fn new() -> Self {
        let dir = TestDir::new();
        let state = dir.path.join("state");
        let store = Arc::new(Store::open(StoreConfig::new(&state), NOW).expect("open store"));
        let admin_key = AdminKey::generate_in_state_dir(&state).expect("admin key");
        let key_bytes = fs::read(state.join(ADMIN_KEY_FILENAME)).expect("read admin key");
        let config = Argon2Config::new(8, 1, 1).expect("test argon config");
        let hasher = PasswordHasher::new(config);
        let service = Arc::new(AuthService::with_config(admin_key, config).expect("auth service"));
        let admin_id = "u-admin".to_string();
        let admin_password = "admin-password-123".to_string();
        let admin_phc = hasher.hash(&admin_password).expect("admin hash");
        let audit = make_audit("bootstrap-admin", "bootstrap.first_admin");
        let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
        let admin_id_owned = admin_id.clone();
        store
            .write(actor, NOW, move |txn| {
                txn.create_first_admin(
                    &audit,
                    NewFirstAdmin {
                        id: admin_id_owned,
                        username: "admin".to_string(),
                        password_hash: admin_phc,
                    },
                )
            })
            .expect("first admin");
        Self {
            store,
            service,
            key_bytes,
            state,
            config,
            hasher,
            admin_id,
            admin_password,
            dir,
        }
    }

    fn create_user(&self, id: &str, username: &str, password: &str, role: UserRole) -> User {
        let phc = self.hasher.hash(password).expect("user hash");
        self.create_user_with_phc(id, username, &phc, role, None)
    }

    fn create_disabled_user(
        &self,
        id: &str,
        username: &str,
        password: &str,
        role: UserRole,
    ) -> User {
        let phc = self.hasher.hash(password).expect("user hash");
        self.create_user_with_phc(id, username, &phc, role, Some(NOW))
    }

    fn create_user_with_phc(
        &self,
        id: &str,
        username: &str,
        phc: &str,
        role: UserRole,
        disabled_at: Option<i64>,
    ) -> User {
        let audit = make_audit(&format!("create-{id}-{}", next_audit()), "user.create");
        let actor = ActorContext::new(self.admin_id.clone(), StoreActorKind::Human, Origin::System);
        let id_owned = id.to_string();
        let username_owned = username.to_string();
        let phc_owned = phc.to_string();
        self.store
            .write(actor, NOW, move |txn| {
                txn.create_user(
                    &audit,
                    NewUser {
                        id: id_owned,
                        username: username_owned,
                        password_hash: phc_owned,
                        role,
                        disabled_at,
                    },
                )
            })
            .expect("user")
    }

    fn admin_actor(&self) -> ActorContext {
        ActorContext::new(self.admin_id.clone(), StoreActorKind::Human, Origin::Cli)
    }
}

fn next_audit() -> u64 {
    AUDIT_COUNTER.fetch_add(1, Ordering::Relaxed)
}

fn make_audit(id: &str, action: &str) -> AuditRecord {
    AuditRecord::new(id, action, "test", "ok")
}

fn unique_audit(action: &str) -> AuditRecord {
    make_audit(&format!("audit-{}", next_audit()), action)
}

fn web_context<'a>(csrf: &'a [&'a str]) -> RequestContext<'a> {
    RequestContext {
        origin: Origin::Web,
        host: Some(HOST),
        csrf_values: csrf,
    }
}

fn cli_context<'a>(csrf: &'a [&'a str]) -> RequestContext<'a> {
    RequestContext {
        origin: Origin::Cli,
        host: None,
        csrf_values: csrf,
    }
}

fn audit_entries(env: &AuthEnv) -> Vec<patrol_store::AuditEntry> {
    env.store
        .read_view()
        .expect("read view")
        .audit_entries()
        .unwrap()
}

fn no_csrf() -> [&'static str; 0] {
    []
}

#[test]
fn web_and_cli_login_issue_hash_only_sessions_and_pat_with_audit() {
    let env = AuthEnv::new();
    let login = env
        .service
        .login_web(&env.store, "admin", &env.admin_password, PORT, NOW)
        .expect("web login");
    assert_eq!(login.session().user_id, env.admin_id);
    assert_eq!(login.session().created_at, NOW);
    assert_eq!(login.session().expires_at, NOW + SESSION_TTL_MS);
    assert_eq!(login.session().last_seen_at, None);
    assert_eq!(login.session().revoked_at, None);
    let raw = login.raw_token().expose();
    assert_eq!(raw.len(), 64);
    let raw_hash = patrol_auth::hash_token(raw);
    let view = env.store.read_view().unwrap();
    let stored = view.session_by_hash(&raw_hash).unwrap().unwrap();
    assert_eq!(stored.id, login.session().id);
    // Only the SHA-256 hash is stored; session model/Debug never exposes it or the raw token.
    assert!(!format!("{stored:?}").contains(&raw_hash));
    assert!(!format!("{stored:?}").contains(raw));
    drop(view);
    // Cookie is host-only loopback, port-bound, HttpOnly, SameSite=Strict, no Secure/Domain.
    let cookie = login.cookie_header();
    assert!(cookie.starts_with("patrol_session_8080="));
    assert!(cookie.contains("; Path=/"));
    assert!(cookie.contains("; HttpOnly"));
    assert!(cookie.contains("; SameSite=Strict"));
    assert!(!cookie.contains("Domain="));
    assert!(!cookie.contains("; Secure"));
    let debug_login = format!("{login:?}");
    assert!(!debug_login.contains(raw));
    assert!(debug_login.contains("redacted"));
    // CSRF derives from host + raw session token and rotates with session.
    let csrf = login.csrf_token(HOST);
    assert_eq!(csrf, patrol_auth::csrf_token(HOST, raw));
    let login_again = env
        .service
        .login_web(&env.store, "admin", &env.admin_password, 8081, NOW + 1)
        .expect("second web login");
    assert_ne!(login_again.raw_token().expose(), raw);
    assert_ne!(login_again.session().id, login.session().id);
    assert!(login_again
        .cookie_header()
        .starts_with("patrol_session_8081="));
    assert_ne!(login_again.csrf_token("localhost:8081"), csrf);

    // CLI login issues a PAT with mandatory 90-day expiry and hash-only storage.
    let pat = env
        .service
        .login_cli(&env.store, "admin", &env.admin_password, NOW)
        .expect("cli login");
    assert!(pat.raw_token().expose().starts_with("patrol_pat_"));
    assert_eq!(pat.raw_token().expose().len(), "patrol_pat_".len() + 64);
    assert_eq!(pat.token().user_id, env.admin_id);
    assert_eq!(pat.token().expires_at, Some(NOW + PAT_DEFAULT_TTL_MS));
    let pat_hash = patrol_auth::hash_token(pat.raw_token().expose());
    let view = env.store.read_view().unwrap();
    let stored_token = view.token_by_hash(&pat_hash).unwrap().unwrap();
    assert_eq!(stored_token.id, pat.token().id);
    drop(view);
    let debug_pat = format!("{pat:?}");
    assert!(!debug_pat.contains(pat.raw_token().expose()));
    assert!(debug_pat.contains("redacted"));

    let entries = audit_entries(&env);
    let web_audit = entries
        .iter()
        .find(|entry| entry.action == "auth.login.web")
        .expect("web login audit");
    assert_eq!(web_audit.actor_id, env.admin_id);
    assert_eq!(web_audit.origin, Origin::Web);
    assert_eq!(
        web_audit.session_or_token_id.as_deref(),
        Some(login.session().id.as_str())
    );
    assert_eq!(web_audit.result, "ok");
    let cli_audit = entries
        .iter()
        .find(|entry| entry.action == "auth.login.cli")
        .expect("cli login audit");
    assert_eq!(cli_audit.actor_id, env.admin_id);
    assert_eq!(cli_audit.origin, Origin::Cli);
    assert_eq!(
        cli_audit.target_id.as_deref(),
        Some(pat.token().id.as_str())
    );
    // No audit row contains raw tokens, token hashes or the password.
    let all_audit = format!("{entries:?}");
    assert!(!all_audit.contains(raw));
    assert!(!all_audit.contains(&raw_hash));
    assert!(!all_audit.contains(pat.raw_token().expose()));
    assert!(!all_audit.contains(&pat_hash));
    assert!(!all_audit.contains(&env.admin_password));
    let _ = &env.dir;
}

#[test]
fn login_failures_are_generic_throttled_and_audit_aggregated() {
    let env = AuthEnv::new();
    env.create_user("u-bob", "bob", "bob-password-123", UserRole::Operator);
    env.create_disabled_user("u-dan", "dana", "dana-password-123", UserRole::Operator);
    let errors = vec![
        env.service
            .login_web(&env.store, "bob", "wrong-password-123", PORT, NOW),
        env.service
            .login_web(&env.store, "missing-user", "wrong-password-123", PORT, NOW),
        env.service
            .login_web(&env.store, "dana", "dana-password-123", PORT, NOW),
    ];
    for error in errors {
        match error {
            Err(AuthError::InvalidCredentials) => {}
            other => panic!("expected generic InvalidCredentials: {other:?}"),
        }
    }
    // All failures are audited as anonymous/system/web with enum reason and no secret.
    let entries = audit_entries(&env);
    let failures: Vec<_> = entries
        .iter()
        .filter(|entry| entry.action == "auth.login" && entry.result == "denied")
        .collect();
    assert_eq!(failures.len(), 3);
    for entry in &failures {
        assert_eq!(entry.actor_id, "anonymous");
        assert_eq!(entry.actor_kind, StoreActorKind::System);
        assert_eq!(entry.origin, Origin::Web);
        assert_eq!(entry.reason.as_deref(), Some("invalid_credentials"));
        assert!(entry.reason.as_deref().unwrap().len() <= 500);
        assert!(entry.session_or_token_id.is_none());
    }
    let rendered_entries = format!("{failures:?}");
    assert!(!rendered_entries.contains("wrong-password-123"));
    assert!(!rendered_entries.contains("dana-password-123"));

    // Account throttle: 5 failures block well-known account; attempt during block does not renew;
    // correct password is still blocked until window expiry, then succeeds.
    let t0 = NOW + 10_000;
    env.create_user("u-alice", "Alice", "alice-password-123", UserRole::Operator);
    for index in 0..5 {
        let result = env.service.login_web(
            &env.store,
            if index % 2 == 0 { "alice" } else { "ALICE" },
            "wrong-alice-123",
            PORT,
            t0,
        );
        assert!(matches!(result, Err(AuthError::InvalidCredentials)));
    }
    let blocked = env
        .service
        .login_web(&env.store, "alice", "alice-password-123", PORT, t0 + 1000)
        .expect_err("blocked account");
    match blocked {
        AuthError::Throttled { retry_after_ms } => {
            assert!(retry_after_ms > 0 && retry_after_ms <= 15 * 60 * 1000);
        }
        other => panic!("expected Throttled: {other:?}"),
    }
    // Correct password blocked; repeated attempts at 14min do not renew and audit is aggregated.
    let entries_before = audit_entries(&env).len();
    for delta in [14 * 60 * 1000, 14 * 60 * 1000 + 1, 14 * 60 * 1000 + 2] {
        let err = env
            .service
            .login_web(&env.store, "alice", "alice-password-123", PORT, t0 + delta)
            .expect_err("still blocked");
        match err {
            AuthError::Throttled { retry_after_ms } => {
                assert!(retry_after_ms <= 60_000 + 2000 + 1000);
                assert!(retry_after_ms > 0);
            }
            other => panic!("expected Throttled: {other:?}"),
        }
    }
    let entries_after = audit_entries(&env);
    let throttled_audits: Vec<_> = entries_after
        .iter()
        .filter(|entry| entry.reason.as_deref() == Some("throttled_account"))
        .collect();
    assert_eq!(
        throttled_audits.len(),
        1,
        "one throttle audit per account/window"
    );
    assert_eq!(entries_before, entries_after.len());
    assert!(throttled_audits[0].reason.as_deref().unwrap().len() <= 500);
    // Window expiry releases; correct login succeeds and clears failures.
    let login = env
        .service
        .login_web(
            &env.store,
            "alice",
            "alice-password-123",
            PORT,
            t0 + 15 * 60 * 1000,
        )
        .expect("released after window");
    assert_eq!(login.session().user_id, "u-alice");

    // Account A blocked does not block B.
    env.create_user("u-carol", "carol", "carol-password-123", UserRole::Operator);
    assert!(env
        .service
        .login_web(&env.store, "carol", "carol-password-123", PORT, t0 + 1)
        .is_ok());

    // Nonexistent user counts the same; 5 failures on "ghost" throttle even after creation.
    for _ in 0..5 {
        assert!(matches!(
            env.service
                .login_web(&env.store, "ghost", "wrong-ghost-123", PORT, t0 + 20_000),
            Err(AuthError::InvalidCredentials)
        ));
    }
    env.create_user("u-ghost", "ghost", "ghost-password-123", UserRole::Viewer);
    assert!(matches!(
        env.service
            .login_web(&env.store, "ghost", "ghost-password-123", PORT, t0 + 21_000),
        Err(AuthError::Throttled { .. })
    ));

    // Global 60 failures/min blocks another account; retry_after decreases and resets after 60s.
    let global_t0 = NOW + 1_000_000;
    for index in 0..60 {
        let username = format!("ghost-{index}");
        let result =
            env.service
                .login_web(&env.store, &username, "wrong-global-123", PORT, global_t0);
        assert!(matches!(result, Err(AuthError::InvalidCredentials)));
    }
    let blocked_global = env
        .service
        .login_web(
            &env.store,
            "bob",
            "bob-password-123",
            PORT,
            global_t0 + 1000,
        )
        .expect_err("global block");
    match blocked_global {
        AuthError::Throttled { retry_after_ms } => {
            assert_eq!(retry_after_ms, 59_000);
        }
        other => panic!("expected global Throttled: {other:?}"),
    }
    let global_audits_before = audit_entries(&env)
        .iter()
        .filter(|entry| entry.reason.as_deref() == Some("throttled_global"))
        .count();
    let repeated = env
        .service
        .login_web(
            &env.store,
            "bob",
            "bob-password-123",
            PORT,
            global_t0 + 2000,
        )
        .expect_err("still global block");
    assert!(matches!(repeated, AuthError::Throttled { .. }));
    let global_audits_after = audit_entries(&env)
        .iter()
        .filter(|entry| entry.reason.as_deref() == Some("throttled_global"))
        .count();
    assert_eq!(global_audits_after, global_audits_before);
    assert!(env
        .service
        .login_web(
            &env.store,
            "bob",
            "bob-password-123",
            PORT,
            global_t0 + 60_000
        )
        .is_ok());
    let _ = &env.dir;
}

#[test]
fn session_validation_ttl_idle_touch_logout_rotation_and_max_ten_sessions() {
    let env = AuthEnv::new();
    let login = env
        .service
        .login_web(&env.store, "admin", &env.admin_password, PORT, NOW)
        .expect("login");
    let raw = login.raw_token().expose().to_string();
    let host = HOST;
    // Authenticate: web principal has no AdminProof; role admin still allowed operator actions.
    let principal = env
        .service
        .authenticate_session(&env.store, &raw, NOW + 1)
        .expect("authenticate");
    assert_eq!(principal.actor_id(), env.admin_id);
    assert_eq!(principal.credential_kind(), CredentialKind::WebSession);
    assert_eq!(principal.credential_id(), Some(login.session().id.as_str()));
    assert!(!principal.has_admin_proof());
    assert!(authorize(&principal, Action::Command, "repo").is_ok());
    assert!(authorize(&principal, Action::Approve, "repo").is_ok());
    assert!(authorize(&principal, Action::AdminUsers, "repo").is_err());
    assert_eq!(
        principal.csrf_token_for_host(host).as_deref(),
        Some(login.csrf_token(host).as_str())
    );
    assert!(!format!("{principal:?}").contains(&raw));
    // Touch at +1s does not write last_seen; +60s does without audit.
    let before_audit = audit_entries(&env).len();
    let view = env.store.read_view().unwrap();
    assert_eq!(
        view.session_by_id(login.session().id.as_str())
            .unwrap()
            .unwrap()
            .last_seen_at,
        None
    );
    drop(view);
    env.service
        .authenticate_session(&env.store, &raw, NOW + TOUCH_INTERVAL_MS)
        .unwrap();
    let view = env.store.read_view().unwrap();
    assert_eq!(
        view.session_by_id(login.session().id.as_str())
            .unwrap()
            .unwrap()
            .last_seen_at,
        Some(NOW + TOUCH_INTERVAL_MS)
    );
    drop(view);
    env.service
        .authenticate_session(&env.store, &raw, NOW + TOUCH_INTERVAL_MS + 1)
        .unwrap();
    let view = env.store.read_view().unwrap();
    assert_eq!(
        view.session_by_id(login.session().id.as_str())
            .unwrap()
            .unwrap()
            .last_seen_at,
        Some(NOW + TOUCH_INTERVAL_MS)
    );
    drop(view);
    assert_eq!(audit_entries(&env).len(), before_audit);

    // Absolute 12h expiry: keep the session active with touches every 50 minutes; expires_at ==
    // now is expired even with fresh activity.
    let abs_login = env
        .service
        .login_web(&env.store, "admin", &env.admin_password, PORT, NOW)
        .expect("absolute login");
    let abs_raw = abs_login.raw_token().expose().to_string();
    for step in 1..=15 {
        let at = NOW + step * 45 * 60 * 1000;
        assert!(env
            .service
            .authenticate_session(&env.store, &abs_raw, at)
            .is_ok());
    }
    assert!(env
        .service
        .authenticate_session(&env.store, &abs_raw, NOW + SESSION_TTL_MS - 1)
        .is_ok());
    assert!(matches!(
        env.service
            .authenticate_session(&env.store, &abs_raw, NOW + SESSION_TTL_MS),
        Err(AuthError::InvalidCredentials)
    ));

    // Idle 60min expiry: exact boundary expired; touch extends activity.
    let idle_login = env
        .service
        .login_web(&env.store, "admin", &env.admin_password, PORT, NOW)
        .expect("idle login");
    let idle_raw = idle_login.raw_token().expose().to_string();
    assert!(env
        .service
        .authenticate_session(&env.store, &idle_raw, NOW + 1)
        .is_ok());
    assert!(matches!(
        env.service
            .authenticate_session(&env.store, &idle_raw, NOW + SESSION_IDLE_TIMEOUT_MS),
        Err(AuthError::InvalidCredentials)
    ));
    let extended_login = env
        .service
        .login_web(&env.store, "admin", &env.admin_password, PORT, NOW)
        .expect("extended login");
    let extended_raw = extended_login.raw_token().expose().to_string();
    let touch_time = NOW + SESSION_IDLE_TIMEOUT_MS - 1;
    assert!(env
        .service
        .authenticate_session(&env.store, &extended_raw, touch_time)
        .is_ok());
    let view = env.store.read_view().unwrap();
    assert_eq!(
        view.session_by_id(extended_login.session().id.as_str())
            .unwrap()
            .unwrap()
            .last_seen_at,
        Some(touch_time)
    );
    drop(view);
    assert!(env
        .service
        .authenticate_session(
            &env.store,
            &extended_raw,
            touch_time + SESSION_IDLE_TIMEOUT_MS - 1
        )
        .is_ok());

    // Logout requires CSRF for web and invalidates the old session immediately.
    let logout_login = env
        .service
        .login_web(&env.store, "admin", &env.admin_password, PORT, NOW)
        .expect("logout login");
    let logout_principal = env
        .service
        .authenticate_session(&env.store, logout_login.raw_token().expose(), NOW + 1)
        .expect("logout principal");
    let empty = no_csrf();
    assert!(matches!(
        env.service
            .logout(&env.store, &logout_principal, web_context(&empty), NOW + 2),
        Err(AuthError::Forbidden)
    ));
    let csrf = logout_login.csrf_token(HOST);
    let csrf_values = [csrf.as_str()];
    env.service
        .logout(
            &env.store,
            &logout_principal,
            web_context(&csrf_values),
            NOW + 2,
        )
        .expect("logout");
    assert!(matches!(
        env.service
            .authenticate_session(&env.store, logout_login.raw_token().expose(), NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));
    // Reusing principal after logout is denied inside the transaction and audited.
    assert!(matches!(
        env.service.logout(
            &env.store,
            &logout_principal,
            web_context(&csrf_values),
            NOW + 4
        ),
        Err(AuthError::Forbidden)
    ));

    // Explicit login rotation revokes the previous session token atomically; a fresh token works.
    let rotate_old = env
        .service
        .login_web(&env.store, "admin", &env.admin_password, PORT, NOW + 100)
        .expect("rotate old login");
    let rotate_old_raw = rotate_old.raw_token().expose().to_string();
    let rotate_new = env
        .service
        .login_web_rotating(
            &env.store,
            "admin",
            &env.admin_password,
            Some(&rotate_old_raw),
            PORT,
            NOW + 101,
        )
        .expect("rotating login");
    assert_ne!(rotate_old.session().id, rotate_new.session().id);
    assert!(matches!(
        env.service
            .authenticate_session(&env.store, &rotate_old_raw, NOW + 102),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(env
        .service
        .authenticate_session(&env.store, rotate_new.raw_token().expose(), NOW + 102)
        .is_ok());
    let view = env.store.read_view().unwrap();
    assert_eq!(
        view.session_by_id(rotate_old.session().id.as_str())
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW + 101)
    );
    drop(view);
    assert!(audit_entries(&env).iter().any(|entry| {
        entry.action == "session.rotate.revoke"
            && entry.result == "ok"
            && entry.target_id.as_deref() == Some(rotate_old.session().id.as_str())
    }));

    // Max 10 sessions/user: 11th login revokes the oldest non-revoked session.
    env.create_user("u-multi", "multi", "multi-password-123", UserRole::Operator);
    let mut issued = Vec::new();
    for index in 0..10 {
        issued.push(
            env.service
                .login_web(
                    &env.store,
                    "multi",
                    "multi-password-123",
                    PORT,
                    NOW + index * 1000,
                )
                .expect("multi login"),
        );
    }
    let view = env.store.read_view().unwrap();
    let before_11: Vec<_> = view.sessions_for_user("u-multi").unwrap();
    assert_eq!(before_11.len(), 10);
    let oldest = before_11[0].id.clone();
    drop(view);
    let eleventh = env
        .service
        .login_web(
            &env.store,
            "multi",
            "multi-password-123",
            PORT,
            NOW + 20_000,
        )
        .expect("11th login");
    let view = env.store.read_view().unwrap();
    let after_11: Vec<_> = view.sessions_for_user("u-multi").unwrap();
    assert_eq!(after_11.len(), 11);
    let active_count = after_11.iter().filter(|s| s.revoked_at.is_none()).count();
    assert_eq!(active_count, 10);
    assert_eq!(
        view.session_by_id(&oldest).unwrap().unwrap().revoked_at,
        Some(NOW + 20_000)
    );
    assert_eq!(
        view.session_by_id(eleventh.session().id.as_str())
            .unwrap()
            .unwrap()
            .revoked_at,
        None
    );
    drop(view);
    assert!(matches!(
        env.service
            .authenticate_session(&env.store, issued[0].raw_token().expose(), NOW + 21_000),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(env
        .service
        .authenticate_session(&env.store, issued[1].raw_token().expose(), NOW + 21_000)
        .is_ok());
    let _ = &env.dir;
}

fn admin_cli_principal(env: &AuthEnv, now: i64) -> (patrol_auth::Principal, String) {
    let pat = env
        .service
        .login_cli(&env.store, "admin", &env.admin_password, now)
        .expect("admin cli login");
    let raw = pat.raw_token().expose().to_string();
    let principal = env
        .service
        .authenticate_admin_cli(&env.store, &env.key_bytes, &raw, now + 1)
        .expect("admin cli principal");
    (principal, raw)
}

#[test]
fn csrf_protects_web_mutations_and_revalidation_denies_revoked_credentials() {
    let env = AuthEnv::new();
    let login = env
        .service
        .login_web(&env.store, "admin", &env.admin_password, PORT, NOW)
        .expect("web login");
    let principal = env
        .service
        .authenticate_session(&env.store, login.raw_token().expose(), NOW + 1)
        .expect("principal");
    let other_login = env
        .service
        .login_web(&env.store, "admin", &env.admin_password, PORT, NOW + 1)
        .expect("other login");
    let csrf = login.csrf_token(HOST);
    let other_csrf = other_login.csrf_token(HOST);
    let cross_host_csrf = patrol_auth::csrf_token("127.0.0.1:8080", login.raw_token().expose());
    let attempts: Vec<(Option<&str>, Vec<&str>, &str)> = vec![
        (Some(HOST), vec![], "missing"),
        (Some(HOST), vec![""], "empty"),
        (Some(HOST), vec!["deadbeef"], "malformed"),
        (Some(HOST), vec![other_csrf.as_str()], "other session"),
        (Some(HOST), vec![cross_host_csrf.as_str()], "other host"),
        (None, vec![csrf.as_str()], "missing host"),
        (Some(HOST), vec![csrf.as_str(), csrf.as_str()], "duplicate"),
        (Some("127.0.0.1:8080"), vec![csrf.as_str()], "host mismatch"),
    ];
    let effect_calls = Arc::new(AtomicUsize::new(0));
    for (index, (host, values, label)) in attempts.iter().enumerate() {
        let request = OperationRequest {
            action: Action::Command,
            context: RequestContext {
                origin: Origin::Web,
                host: *host,
                csrf_values: values,
            },
            repo: "repo",
            audit_action: "card.create",
            target_type: "card",
            target_id: Some("csrf-denied-card"),
            result: "ok",
            reason: None,
        };
        let calls = Arc::clone(&effect_calls);
        let result = env.service.execute_operation(
            &env.store,
            &principal,
            &request,
            NOW + 2,
            move |txn, audit| {
                calls.fetch_add(1, Ordering::SeqCst);
                txn.create_card(
                    audit,
                    NewCard::new("csrf-denied-card", "repo", "CSRF-DENIED", CardKind::Wave),
                )?;
                Ok(())
            },
        );
        assert!(
            matches!(result, Err(AuthError::Forbidden)),
            "case {index} {label} must be Forbidden: {result:?}"
        );
    }
    assert_eq!(effect_calls.load(Ordering::SeqCst), 0);
    let view = env.store.read_view().unwrap();
    assert!(view.card_by_id("csrf-denied-card").unwrap().is_none());
    drop(view);
    let denied_audits = audit_entries(&env)
        .into_iter()
        .filter(|entry| entry.action == "card.create" && entry.result == "denied")
        .count();
    assert_eq!(denied_audits, attempts.len());
    let success_audits = audit_entries(&env)
        .into_iter()
        .filter(|entry| entry.action == "card.create" && entry.result == "ok")
        .count();
    assert_eq!(success_audits, 0);
    // Valid CSRF on the matching host succeeds and audits with actor/session/origin.
    let csrf_values = [csrf.as_str()];
    let request = OperationRequest {
        action: Action::Command,
        context: web_context(&csrf_values),
        repo: "repo",
        audit_action: "card.create",
        target_type: "card",
        target_id: Some("csrf-ok-card"),
        result: "ok",
        reason: None,
    };
    let calls = Arc::clone(&effect_calls);
    env.service
        .execute_operation(
            &env.store,
            &principal,
            &request,
            NOW + 3,
            move |txn, audit| {
                calls.fetch_add(1, Ordering::SeqCst);
                txn.create_card(
                    audit,
                    NewCard::new("csrf-ok-card", "repo", "CSRF-OK", CardKind::Wave),
                )?;
                Ok(())
            },
        )
        .expect("valid csrf mutation");
    assert_eq!(effect_calls.load(Ordering::SeqCst), 1);
    let view = env.store.read_view().unwrap();
    assert!(view.card_by_id("csrf-ok-card").unwrap().is_some());
    drop(view);
    let entries = audit_entries(&env);
    let ok_entry = entries
        .iter()
        .find(|entry| entry.action == "card.create" && entry.result == "ok")
        .expect("success audit");
    assert_eq!(ok_entry.actor_id, env.admin_id);
    assert_eq!(ok_entry.origin, Origin::Web);
    assert_eq!(
        ok_entry.session_or_token_id.as_deref(),
        Some(login.session().id.as_str())
    );
    assert_eq!(ok_entry.target_id.as_deref(), Some("csrf-ok-card"));

    // Read/list own tokens on web do not require CSRF (no mutation).
    let empty = no_csrf();
    let list_ctx = RequestContext {
        origin: Origin::Web,
        host: None,
        csrf_values: &empty,
    };
    assert!(env
        .service
        .list_own_tokens(&env.store, &principal, list_ctx, NOW + 4)
        .is_ok());

    // Barrier: pure authorize passes, credential revoked before the write transaction, operation is
    // denied with a separate denial audit commit and no effect/request/outbox/version change.
    env.create_user("u-reval", "reval", "reval-password-123", UserRole::Operator);
    let pat = env
        .service
        .login_cli(&env.store, "reval", "reval-password-123", NOW + 10)
        .expect("reval cli login");
    let raw_pat = pat.raw_token().expose().to_string();
    let reval_principal = env
        .service
        .authenticate_pat(&env.store, &raw_pat, NOW + 11)
        .expect("reval principal");
    assert!(authorize(&reval_principal, Action::Command, "repo").is_ok());
    let token_id = pat.token().id.clone();
    let barrier = Arc::new(Barrier::new(2));
    let store_for_revoke = Arc::clone(&env.store);
    let revoke_barrier = Arc::clone(&barrier);
    let revoke_thread = thread::spawn(move || {
        revoke_barrier.wait();
        let audit = unique_audit("token.revoke");
        let actor = ActorContext::new("u-admin", StoreActorKind::Human, Origin::Cli);
        store_for_revoke
            .write(actor, NOW + 12, move |txn| {
                txn.revoke_token(&audit, &token_id)
            })
            .expect("revoke token");
    });
    let service_for_exec = Arc::clone(&env.service);
    let store_for_exec = Arc::clone(&env.store);
    let exec_barrier = Arc::clone(&barrier);
    let barrier_calls = Arc::new(AtomicUsize::new(0));
    let calls_for_thread = Arc::clone(&barrier_calls);
    let exec_thread = thread::spawn(move || {
        exec_barrier.wait();
        revoke_thread.join().expect("join revoke");
        let empty = no_csrf();
        let request = OperationRequest {
            action: Action::Command,
            context: RequestContext {
                origin: Origin::Cli,
                host: None,
                csrf_values: &empty,
            },
            repo: "repo",
            audit_action: "card.create",
            target_type: "card",
            target_id: Some("barrier-denied-card"),
            result: "ok",
            reason: None,
        };
        service_for_exec
            .execute_operation(
                &store_for_exec,
                &reval_principal,
                &request,
                NOW + 13,
                move |txn, audit| {
                    calls_for_thread.fetch_add(1, Ordering::SeqCst);
                    txn.create_card(
                        audit,
                        NewCard::new("barrier-denied-card", "repo", "BARRIER", CardKind::Wave),
                    )?;
                    Ok(())
                },
            )
            .map(|_| ())
    });
    let result = exec_thread.join().expect("join exec");
    assert!(matches!(result, Err(AuthError::Forbidden)));
    assert_eq!(barrier_calls.load(Ordering::SeqCst), 0);
    let view = env.store.read_view().unwrap();
    assert!(view.card_by_id("barrier-denied-card").unwrap().is_none());
    assert!(view.requests_by_actor("reval").unwrap().is_empty());
    assert!(view.outbox_pending().unwrap().is_empty());
    drop(view);
    let entries = audit_entries(&env);
    let barrier_success = entries
        .iter()
        .filter(|entry| {
            entry.action == "card.create"
                && entry.result == "ok"
                && entry.target_id.as_deref() == Some("barrier-denied-card")
        })
        .count();
    assert_eq!(barrier_success, 0);
    let barrier_denial = entries
        .iter()
        .find(|entry| {
            entry.action == "card.create"
                && entry.result == "denied"
                && entry.target_id.as_deref() == Some("barrier-denied-card")
        })
        .expect("barrier denial audit");
    assert_eq!(barrier_denial.actor_id, "u-reval");
    assert_eq!(barrier_denial.origin, Origin::Cli);
    assert_eq!(
        barrier_denial.session_or_token_id.as_deref(),
        Some(pat.token().id.as_str())
    );
    let _ = &env.dir;
}

#[test]
fn admin_proof_requires_key_and_admin_pat_and_rotation_invalidates_proof() {
    let env = AuthEnv::new();
    // Web admin (cookie) never has AdminProof and behaves as operator; web cannot emit PAT.
    let web_login = env
        .service
        .login_web(&env.store, "admin", &env.admin_password, PORT, NOW)
        .expect("web login");
    let web_principal = env
        .service
        .authenticate_session(&env.store, web_login.raw_token().expose(), NOW + 1)
        .expect("web principal");
    assert!(!web_principal.has_admin_proof());
    assert_eq!(web_principal.credential_kind(), CredentialKind::WebSession);
    assert!(authorize(&web_principal, Action::Command, "repo").is_ok());
    assert!(authorize(&web_principal, Action::Approve, "repo").is_ok());
    assert!(authorize(&web_principal, Action::AdminUsers, "repo").is_err());
    assert!(authorize(&web_principal, Action::AdminTokens, "repo").is_err());
    let web_csrf = web_login.csrf_token(HOST);
    let web_csrf_values = [web_csrf.as_str()];
    let web_calls = Arc::new(AtomicUsize::new(0));
    let admin_id_for_token = env.admin_id.clone();
    let request = OperationRequest {
        action: Action::AdminTokens,
        context: web_context(&web_csrf_values),
        repo: "repo",
        audit_action: "auth.pat.create",
        target_type: "token",
        target_id: Some("web-pat"),
        result: "ok",
        reason: None,
    };
    let calls = Arc::clone(&web_calls);
    let denied = env.service.execute_operation(
        &env.store,
        &web_principal,
        &request,
        NOW + 2,
        move |txn, audit| {
            calls.fetch_add(1, Ordering::SeqCst);
            txn.create_token(
                audit,
                patrol_store::NewToken {
                    id: "web-pat".to_string(),
                    token_hash: "a".repeat(64),
                    user_id: admin_id_for_token,
                    label: "web".to_string(),
                    expires_at: Some(NOW + 1000),
                },
            )?;
            Ok(())
        },
    );
    assert!(matches!(denied, Err(AuthError::Forbidden)));
    assert_eq!(web_calls.load(Ordering::SeqCst), 0);
    let web_pat = env.service.create_pat(
        &env.store,
        &web_principal,
        &NewPat {
            user_id: &env.admin_id,
            label: "web",
            expires_at: None,
        },
        web_context(&web_csrf_values),
        NOW + 2,
    );
    assert!(matches!(web_pat, Err(AuthError::Forbidden)));

    // Admin PAT without admin.key is CliToken/operator; cannot perform Admin* actions.
    let admin_pat = env
        .service
        .login_cli(&env.store, "admin", &env.admin_password, NOW)
        .expect("admin pat login");
    let raw_admin_pat = admin_pat.raw_token().expose().to_string();
    let cli_operator = env
        .service
        .authenticate_pat(&env.store, &raw_admin_pat, NOW + 1)
        .expect("pat principal");
    assert_eq!(cli_operator.credential_kind(), CredentialKind::CliToken);
    assert!(!cli_operator.has_admin_proof());
    assert!(authorize(&cli_operator, Action::Command, "repo").is_ok());
    assert!(authorize(&cli_operator, Action::Approve, "repo").is_ok());
    assert!(authorize(&cli_operator, Action::AdminUsers, "repo").is_err());
    assert!(authorize(&cli_operator, Action::AdminTokens, "repo").is_err());
    let admin_create_denied = env.service.create_pat(
        &env.store,
        &cli_operator,
        &NewPat {
            user_id: &env.admin_id,
            label: "denied",
            expires_at: None,
        },
        cli_context(EMPTY_CSRF),
        NOW + 2,
    );
    assert!(matches!(admin_create_denied, Err(AuthError::Forbidden)));

    // Wrong admin.key candidate rejected; correct key + admin PAT yields AdminCli + AdminProof.
    let mut wrong_key = env.key_bytes.clone();
    wrong_key[0] ^= 0xff;
    assert!(matches!(
        env.service
            .authenticate_admin_cli(&env.store, &wrong_key, &raw_admin_pat, NOW + 1),
        Err(AuthError::Forbidden)
    ));
    assert!(matches!(
        env.service.authenticate_admin_cli(
            &env.store,
            &env.key_bytes[..31],
            &raw_admin_pat,
            NOW + 1
        ),
        Err(AuthError::Forbidden)
    ));
    // Non-admin PAT with correct admin key is rejected.
    env.create_user(
        "u-nonadmin",
        "nonadmin",
        "nonadmin-password-123",
        UserRole::Operator,
    );
    let op_pat = env
        .service
        .login_cli(&env.store, "nonadmin", "nonadmin-password-123", NOW + 2)
        .expect("op pat");
    assert!(matches!(
        env.service.authenticate_admin_cli(
            &env.store,
            &env.key_bytes,
            op_pat.raw_token().expose(),
            NOW + 3
        ),
        Err(AuthError::Forbidden)
    ));
    let admin_cli = env
        .service
        .authenticate_admin_cli(&env.store, &env.key_bytes, &raw_admin_pat, NOW + 1)
        .expect("admin cli principal");
    assert_eq!(admin_cli.credential_kind(), CredentialKind::AdminCli);
    assert!(admin_cli.has_admin_proof());
    for allowed in [
        Action::Read,
        Action::Command,
        Action::Approve,
        Action::AdminUsers,
        Action::AdminSessions,
        Action::AdminTokens,
        Action::AdminConfig,
    ] {
        assert!(
            authorize(&admin_cli, allowed, "repo").is_ok(),
            "{allowed:?}"
        );
    }
    assert!(admin_cli.csrf_token_for_host(HOST).is_none());
    assert!(authorize(&admin_cli, Action::Bootstrap, "repo").is_err());
    assert!(authorize(&admin_cli, Action::RecoverAdmin, "repo").is_err());
    for own in [
        Action::Logout,
        Action::ChangeOwnPassword,
        Action::ListOwnTokens,
        Action::RevokeOwnToken,
        Action::RevokeAllOwnTokens,
    ] {
        assert!(authorize(&admin_cli, own, "repo").is_ok(), "{own:?}");
    }
    let created = env
        .service
        .create_pat(
            &env.store,
            &admin_cli,
            &NewPat {
                user_id: "u-nonadmin",
                label: "issued",
                expires_at: None,
            },
            cli_context(EMPTY_CSRF),
            NOW + 4,
        )
        .expect("admin create pat");
    assert_eq!(
        created.token().expires_at,
        Some(NOW + 4 + PAT_DEFAULT_TTL_MS)
    );
    assert!(created.raw_token().expose().starts_with("patrol_pat_"));
    assert_eq!(created.token().user_id, "u-nonadmin");
    let expired_custom = env.service.create_pat(
        &env.store,
        &admin_cli,
        &NewPat {
            user_id: "u-nonadmin",
            label: "past",
            expires_at: Some(NOW + 1),
        },
        cli_context(EMPTY_CSRF),
        NOW + 4,
    );
    assert!(matches!(expired_custom, Err(AuthError::Validation(_))));

    // Admin role change through authorized operation audits actor/session and persists; target
    // sessions/tokens are revoked immediately.
    env.create_user(
        "u-target",
        "target",
        "target-password-123",
        UserRole::Operator,
    );
    let target_web_before = env
        .service
        .login_web(&env.store, "target", "target-password-123", PORT, NOW + 4)
        .expect("target web before role change");
    let target_pat_before = env
        .service
        .login_cli(&env.store, "target", "target-password-123", NOW + 4)
        .expect("target pat before role change");
    let target_pat_raw_before = target_pat_before.raw_token().expose().to_string();
    let role_changed = env
        .service
        .admin_set_user_role(
            &env.store,
            &admin_cli,
            "u-target",
            UserRole::Viewer,
            cli_context(EMPTY_CSRF),
            NOW + 5,
        )
        .expect("admin changes role");
    assert_eq!(role_changed.role, UserRole::Viewer);
    assert!(matches!(
        env.service.authenticate_session(
            &env.store,
            target_web_before.raw_token().expose(),
            NOW + 6
        ),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        env.service
            .authenticate_pat(&env.store, &target_pat_raw_before, NOW + 6),
        Err(AuthError::InvalidCredentials)
    ));
    // Admin password reset revokes target credentials; old password fails and new one works.
    let target_web_reset = env
        .service
        .login_web(&env.store, "target", "target-password-123", PORT, NOW + 7)
        .expect("target web before reset");
    let target_pat_reset = env
        .service
        .login_cli(&env.store, "target", "target-password-123", NOW + 7)
        .expect("target pat before reset");
    let reset_result = env
        .service
        .admin_set_user_password(
            &env.store,
            &admin_cli,
            "u-target",
            "target-new-password-123",
            cli_context(EMPTY_CSRF),
            NOW + 8,
        )
        .expect("admin resets password");
    assert_eq!(reset_result.id, "u-target");
    assert!(matches!(
        env.service.authenticate_session(
            &env.store,
            target_web_reset.raw_token().expose(),
            NOW + 9
        ),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        env.service
            .authenticate_pat(&env.store, target_pat_reset.raw_token().expose(), NOW + 9),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        env.service
            .login_web(&env.store, "target", "target-password-123", PORT, NOW + 10),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(env
        .service
        .login_web(
            &env.store,
            "target",
            "target-new-password-123",
            PORT,
            NOW + 11
        )
        .is_ok());
    let bad_reset = env.service.admin_set_user_password(
        &env.store,
        &admin_cli,
        "u-target",
        "short",
        cli_context(EMPTY_CSRF),
        NOW + 12,
    );
    assert!(matches!(bad_reset, Err(AuthError::Validation(_))));
    let entries = audit_entries(&env);
    let role_audit = entries
        .iter()
        .find(|entry| entry.action == "admin.user.role")
        .expect("role audit");
    assert_eq!(role_audit.actor_id, env.admin_id);
    assert_eq!(
        role_audit.session_or_token_id.as_deref(),
        Some(admin_pat.token().id.as_str())
    );
    assert_eq!(role_audit.target_id.as_deref(), Some("u-target"));
    assert_eq!(role_audit.result, "ok");

    // Key rotation: new start key/file invalidates old proof and old key candidate.
    let previous_key_bytes = env.key_bytes.clone();
    let new_key = AdminKey::generate_in_state_dir(&env.state).expect("new admin key");
    let new_key_bytes = fs::read(env.state.join(ADMIN_KEY_FILENAME)).unwrap();
    assert_ne!(previous_key_bytes, new_key_bytes);
    let new_service = Arc::new(AuthService::with_config(new_key, env.config).expect("new service"));
    assert!(matches!(
        new_service.authenticate_admin_cli(
            &env.store,
            &previous_key_bytes,
            &raw_admin_pat,
            NOW + 10
        ),
        Err(AuthError::Forbidden)
    ));
    assert!(new_service
        .authenticate_admin_cli(&env.store, &new_key_bytes, &raw_admin_pat, NOW + 10)
        .is_ok());
    let rotation_calls = Arc::new(AtomicUsize::new(0));
    let request = OperationRequest {
        action: Action::AdminUsers,
        context: cli_context(EMPTY_CSRF),
        repo: "repo",
        audit_action: "card.create",
        target_type: "card",
        target_id: Some("rotation-denied-card"),
        result: "ok",
        reason: None,
    };
    let calls = Arc::clone(&rotation_calls);
    let stale_proof = new_service.execute_operation(
        &env.store,
        &admin_cli,
        &request,
        NOW + 11,
        move |txn, audit| {
            calls.fetch_add(1, Ordering::SeqCst);
            txn.create_card(
                audit,
                NewCard::new("rotation-denied-card", "repo", "ROT", CardKind::Wave),
            )?;
            Ok(())
        },
    );
    assert!(matches!(stale_proof, Err(AuthError::Forbidden)));
    assert_eq!(rotation_calls.load(Ordering::SeqCst), 0);
    let audit_text = format!("{:?}", audit_entries(&env));
    assert!(!audit_text.contains(&raw_admin_pat));
    assert!(!audit_text.contains(&created.raw_token().expose().to_string()));
    let _ = &env.dir;
}

#[test]
fn denied_store_error_rolls_back_effect_and_writes_separate_denial_audit() {
    let env = AuthEnv::new();
    let (admin_cli, _raw_admin_pat) = admin_cli_principal(&env, NOW);
    let audits_before = audit_entries(&env).len();
    // Disabling the sole active admin is a StoreError::Denied from patrol-store.
    let result = env.service.admin_disable_user(
        &env.store,
        &admin_cli,
        &env.admin_id,
        cli_context(EMPTY_CSRF),
        NOW + 2,
    );
    assert!(matches!(result, Err(AuthError::Forbidden)));
    let view = env.store.read_view().unwrap();
    let admin = view.user_by_id(&env.admin_id).unwrap().unwrap();
    assert_eq!(admin.disabled_at, None);
    assert_eq!(view.active_admin_count().unwrap(), 1);
    drop(view);
    let entries = audit_entries(&env);
    assert_eq!(entries.len(), audits_before + 1);
    let denial = entries.last().unwrap();
    assert_eq!(denial.action, "admin.user.disable");
    assert_eq!(denial.result, "denied");
    assert_eq!(denial.reason.as_deref(), Some("forbidden"));
    assert_eq!(denial.actor_id, env.admin_id);
    assert!(entries
        .iter()
        .all(|entry| !(entry.action == "admin.user.disable" && entry.result == "ok")));

    // Custom effect performing a domain write then returning Denied rolls back all of it and
    // records the denial in its own commit.
    let audits_before = audit_entries(&env).len();
    let request = OperationRequest {
        action: Action::AdminUsers,
        context: cli_context(EMPTY_CSRF),
        repo: "repo",
        audit_action: "card.create",
        target_type: "card",
        target_id: Some("denied-effect-card"),
        result: "ok",
        reason: None,
    };
    let result: Result<(), AuthError> = env.service.execute_operation(
        &env.store,
        &admin_cli,
        &request,
        NOW + 3,
        move |txn, audit| {
            txn.create_card(
                audit,
                NewCard::new("denied-effect-card", "repo", "DENIED", CardKind::Wave),
            )?;
            Err(StoreError::Denied("explicit denial".to_string()))
        },
    );
    assert!(matches!(result, Err(AuthError::Forbidden)));
    let view = env.store.read_view().unwrap();
    assert!(view.card_by_id("denied-effect-card").unwrap().is_none());
    assert!(view.requests_by_actor(&env.admin_id).unwrap().is_empty());
    assert!(view.outbox_pending().unwrap().is_empty());
    drop(view);
    let entries = audit_entries(&env);
    assert_eq!(entries.len(), audits_before + 1);
    let denial = entries.last().unwrap();
    assert_eq!(denial.action, "card.create");
    assert_eq!(denial.result, "denied");
    assert_eq!(denial.target_id.as_deref(), Some("denied-effect-card"));
    assert!(entries.iter().all(|entry| {
        !(entry.action == "card.create"
            && entry.result == "ok"
            && entry.target_id.as_deref() == Some("denied-effect-card"))
    }));
    let _ = &env.dir;
}

#[test]
fn pat_create_list_revoke_ownership_expiry_disabled_and_secret_redaction() {
    let env = AuthEnv::new();
    env.create_user("u-op", "op", "op-password-123", UserRole::Operator);
    env.create_user("u-other", "other", "other-password-123", UserRole::Operator);
    env.create_user(
        "u-dis",
        "disabled-pat",
        "disabled-password-123",
        UserRole::Operator,
    );
    let (admin_cli, raw_admin_pat) = admin_cli_principal(&env, NOW);
    let admin_token_id = admin_cli.credential_id().unwrap().to_string();

    // Admin CLI (AdminTokens + AdminProof) issues a default 90-day PAT for another user.
    let issued = env
        .service
        .create_pat(
            &env.store,
            &admin_cli,
            &NewPat {
                user_id: "u-op",
                label: "admin-issued",
                expires_at: None,
            },
            cli_context(EMPTY_CSRF),
            NOW,
        )
        .expect("admin issues pat");
    assert_eq!(issued.token().user_id, "u-op");
    assert_eq!(issued.token().expires_at, Some(NOW + PAT_DEFAULT_TTL_MS));
    let raw_issued = issued.raw_token().expose().to_string();
    assert!(raw_issued.starts_with("patrol_pat_"));
    let issued_hash = patrol_auth::hash_token(&raw_issued);
    let view = env.store.read_view().unwrap();
    let stored = view.token_by_hash(&issued_hash).unwrap().unwrap();
    assert_eq!(stored.id, issued.token().id);
    drop(view);
    assert!(!format!("{issued:?}").contains(&raw_issued));
    assert!(!format!("{stored:?}").contains(&issued_hash));
    assert!(!format!("{stored:?}").contains(&raw_issued));
    let create_audit = audit_entries(&env)
        .into_iter()
        .find(|entry| entry.action == "auth.pat.create")
        .expect("pat create audit");
    assert_eq!(create_audit.actor_id, env.admin_id);
    assert_eq!(
        create_audit.session_or_token_id.as_deref(),
        Some(admin_token_id.as_str())
    );
    assert_eq!(
        create_audit.target_id.as_deref(),
        Some(issued.token().id.as_str())
    );
    let audit_text = format!("{:?}", audit_entries(&env));
    assert!(!audit_text.contains(&raw_issued));
    assert!(!audit_text.contains(&issued_hash));
    assert!(!audit_text.contains(&raw_admin_pat));

    // Explicit expiry boundary: valid at expires_at-1, invalid at expires_at and after.
    let short = env
        .service
        .create_pat(
            &env.store,
            &admin_cli,
            &NewPat {
                user_id: "u-op",
                label: "short",
                expires_at: Some(NOW + 100),
            },
            cli_context(EMPTY_CSRF),
            NOW,
        )
        .expect("short pat");
    let raw_short = short.raw_token().expose().to_string();
    assert!(env
        .service
        .authenticate_pat(&env.store, &raw_short, NOW + 99)
        .is_ok());
    assert!(matches!(
        env.service
            .authenticate_pat(&env.store, &raw_short, NOW + 100),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        env.service
            .authenticate_pat(&env.store, &raw_short, NOW + 101),
        Err(AuthError::InvalidCredentials)
    ));

    // User login_cli issues own PAT; listing own tokens works for CLI and web without CSRF.
    let own_pat = env
        .service
        .login_cli(&env.store, "op", "op-password-123", NOW)
        .expect("op cli login");
    let raw_own = own_pat.raw_token().expose().to_string();
    let op_principal = env
        .service
        .authenticate_pat(&env.store, &raw_own, NOW + 1)
        .expect("op principal");
    assert_eq!(op_principal.credential_kind(), CredentialKind::CliToken);
    assert!(authorize(&op_principal, Action::Read, "repo").is_ok());
    assert!(authorize(&op_principal, Action::Command, "repo").is_ok());
    assert!(authorize(&op_principal, Action::Approve, "repo").is_ok());
    assert!(authorize(&op_principal, Action::AdminTokens, "repo").is_err());
    let listed = env
        .service
        .list_own_tokens(&env.store, &op_principal, cli_context(EMPTY_CSRF), NOW + 2)
        .expect("list own tokens");
    assert!(listed.len() >= 3);
    assert!(listed.iter().all(|token| token.user_id == "u-op"));
    let listed_debug = format!("{listed:?}");
    assert!(!listed_debug.contains(&raw_issued));
    assert!(!listed_debug.contains(&issued_hash));
    assert!(!listed_debug.contains(&patrol_auth::hash_token(&raw_own)));
    // Web session own list does not require CSRF (read/list is not a mutation).
    let web_op = env
        .service
        .login_web(&env.store, "op", "op-password-123", PORT, NOW + 3)
        .expect("op web login");
    let web_op_principal = env
        .service
        .authenticate_session(&env.store, web_op.raw_token().expose(), NOW + 4)
        .expect("op web principal");
    let list_ctx = RequestContext {
        origin: Origin::Web,
        host: None,
        csrf_values: EMPTY_CSRF,
    };
    assert_eq!(
        env.service
            .list_own_tokens(&env.store, &web_op_principal, list_ctx, NOW + 5)
            .unwrap()
            .len(),
        listed.len()
    );

    // Ownership: u-op cannot revoke an admin token; denial audited and token stays active.
    let denied = env.service.revoke_own_token(
        &env.store,
        &op_principal,
        &admin_token_id,
        cli_context(EMPTY_CSRF),
        NOW + 6,
    );
    assert!(matches!(denied, Err(AuthError::Forbidden)));
    assert!(env
        .service
        .authenticate_pat(&env.store, &raw_admin_pat, NOW + 7)
        .is_ok());
    let denial = audit_entries(&env)
        .into_iter()
        .find(|entry| {
            entry.action == "auth.pat.revoke"
                && entry.result == "denied"
                && entry.target_id.as_deref() == Some(admin_token_id.as_str())
        })
        .expect("pat ownership denial audit");
    assert_eq!(denial.actor_id, "u-op");
    assert_eq!(denial.origin, Origin::Cli);
    // Revoke own token, then revoke all own tokens.
    let revoked = env
        .service
        .revoke_own_token(
            &env.store,
            &op_principal,
            own_pat.token().id.as_str(),
            cli_context(EMPTY_CSRF),
            NOW + 8,
        )
        .expect("revoke own token");
    assert_eq!(revoked.revoked_at, Some(NOW + 8));
    assert!(matches!(
        env.service.authenticate_pat(&env.store, &raw_own, NOW + 9),
        Err(AuthError::InvalidCredentials)
    ));
    // The revoked token principal cannot be reused; a fresh active credential revokes all others.
    assert!(matches!(
        env.service.revoke_all_own_tokens(
            &env.store,
            &op_principal,
            cli_context(EMPTY_CSRF),
            NOW + 9
        ),
        Err(AuthError::Forbidden)
    ));
    let fresh_pat = env
        .service
        .login_cli(&env.store, "op", "op-password-123", NOW + 9)
        .expect("fresh cli login");
    let fresh_raw = fresh_pat.raw_token().expose().to_string();
    let fresh_principal = env
        .service
        .authenticate_pat(&env.store, &fresh_raw, NOW + 10)
        .expect("fresh principal");
    let all_revoked = env
        .service
        .revoke_all_own_tokens(
            &env.store,
            &fresh_principal,
            cli_context(EMPTY_CSRF),
            NOW + 10,
        )
        .expect("revoke all own tokens");
    assert_eq!(all_revoked, 3, "short, admin-issued and fresh PATs revoked");
    let view = env.store.read_view().unwrap();
    assert!(view
        .tokens_for_user("u-op")
        .unwrap()
        .iter()
        .all(|token| token.revoked_at.is_some()));
    drop(view);
    assert!(matches!(
        env.service
            .authenticate_pat(&env.store, &raw_short, NOW + 11),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        env.service
            .authenticate_pat(&env.store, &raw_issued, NOW + 11),
        Err(AuthError::InvalidCredentials)
    ));
    let missing_login = env
        .service
        .login_cli(&env.store, "op", "op-password-123", NOW + 11)
        .expect("missing-check cli login");
    let missing_principal = env
        .service
        .authenticate_pat(&env.store, missing_login.raw_token().expose(), NOW + 12)
        .expect("missing-check principal");
    let missing = env.service.revoke_own_token(
        &env.store,
        &missing_principal,
        "tok-missing",
        cli_context(EMPTY_CSRF),
        NOW + 12,
    );
    assert!(matches!(
        missing,
        Err(AuthError::Store(StoreError::NotFound(_)))
    ));

    // Disabled user's PAT becomes invalid; admin cannot issue a new PAT to disabled user.
    let disabled_pat = env
        .service
        .create_pat(
            &env.store,
            &admin_cli,
            &NewPat {
                user_id: "u-dis",
                label: "before-disable",
                expires_at: None,
            },
            cli_context(EMPTY_CSRF),
            NOW + 20,
        )
        .expect("disabled user pat");
    let raw_disabled = disabled_pat.raw_token().expose().to_string();
    assert!(env
        .service
        .authenticate_pat(&env.store, &raw_disabled, NOW + 21)
        .is_ok());
    let disable_audit = unique_audit("user.disable");
    let admin_actor = env.admin_actor();
    env.store
        .write(admin_actor, NOW + 22, move |txn| {
            txn.disable_user(&disable_audit, "u-dis")
        })
        .expect("disable user");
    assert!(matches!(
        env.service
            .authenticate_pat(&env.store, &raw_disabled, NOW + 23),
        Err(AuthError::InvalidCredentials)
    ));
    let disabled_issue = env.service.create_pat(
        &env.store,
        &admin_cli,
        &NewPat {
            user_id: "u-dis",
            label: "disabled",
            expires_at: None,
        },
        cli_context(EMPTY_CSRF),
        NOW + 24,
    );
    assert!(matches!(
        disabled_issue,
        Err(AuthError::Store(StoreError::Conflict(_)))
    ));

    // Non-admin cannot create PATs; malformed PATs never panic.
    let op_issue = env.service.create_pat(
        &env.store,
        &op_principal,
        &NewPat {
            user_id: "u-other",
            label: "forbidden",
            expires_at: None,
        },
        cli_context(EMPTY_CSRF),
        NOW + 30,
    );
    assert!(matches!(op_issue, Err(AuthError::Forbidden)));
    for bad in [
        "",
        "patrol_pat_",
        "patrol_pat_short",
        &"A".repeat(75),
        &format!("patrol_pat_{}", "g".repeat(64)),
    ] {
        assert!(matches!(
            env.service.authenticate_pat(&env.store, bad, NOW + 31),
            Err(AuthError::InvalidCredentials)
        ));
    }
    let _ = &env.dir;
}

#[test]
fn change_own_password_requires_current_password_csrf_and_revokes_old_credentials() {
    let env = AuthEnv::new();
    env.create_user("u-cp", "cp", "cp-password-123", UserRole::Operator);
    let login = env
        .service
        .login_web(&env.store, "cp", "cp-password-123", PORT, NOW)
        .expect("cp web login");
    let raw_web = login.raw_token().expose().to_string();
    let principal = env
        .service
        .authenticate_session(&env.store, &raw_web, NOW + 1)
        .expect("cp principal");
    let csrf = login.csrf_token(HOST);
    let csrf_values = [csrf.as_str()];
    let old_pat = env
        .service
        .login_cli(&env.store, "cp", "cp-password-123", NOW + 1)
        .expect("cp pat");
    let raw_pat = old_pat.raw_token().expose().to_string();
    let old_hash = env
        .store
        .read_view()
        .unwrap()
        .user_by_id("u-cp")
        .unwrap()
        .unwrap()
        .password_hash()
        .to_string();

    // Missing CSRF on web mutation denied; no password change/session revocation.
    let denied_csrf = env.service.change_own_password(
        &env.store,
        &principal,
        "cp-password-123",
        "new-password-123",
        web_context(EMPTY_CSRF),
        NOW + 2,
    );
    assert!(matches!(denied_csrf, Err(AuthError::Forbidden)));
    assert_eq!(
        env.store
            .read_view()
            .unwrap()
            .user_by_id("u-cp")
            .unwrap()
            .unwrap()
            .password_hash(),
        old_hash
    );
    assert!(env
        .service
        .authenticate_session(&env.store, &raw_web, NOW + 3)
        .is_ok());

    // Wrong current password denied generically; no change and no success audit.
    let wrong_current = env.service.change_own_password(
        &env.store,
        &principal,
        "wrong-current-123",
        "new-password-123",
        web_context(&csrf_values),
        NOW + 4,
    );
    assert!(matches!(wrong_current, Err(AuthError::InvalidCredentials)));
    assert_eq!(
        env.store
            .read_view()
            .unwrap()
            .user_by_id("u-cp")
            .unwrap()
            .unwrap()
            .password_hash(),
        old_hash
    );
    assert!(env
        .service
        .authenticate_session(&env.store, &raw_web, NOW + 5)
        .is_ok());
    assert!(audit_entries(&env).iter().any(|entry| {
        entry.action == "auth.change_password"
            && entry.result == "denied"
            && entry.reason.as_deref() == Some("invalid_credentials")
    }));
    assert!(!audit_entries(&env)
        .iter()
        .any(|entry| { entry.action == "auth.change_password" && entry.result == "ok" }));

    // New password policy (11 bytes) rejected before any effect.
    let short_new = env.service.change_own_password(
        &env.store,
        &principal,
        "cp-password-123",
        "12345678901",
        web_context(&csrf_values),
        NOW + 6,
    );
    assert!(matches!(short_new, Err(AuthError::Validation(_))));
    assert_eq!(
        env.store
            .read_view()
            .unwrap()
            .user_by_id("u-cp")
            .unwrap()
            .unwrap()
            .password_hash(),
        old_hash
    );

    // Correct current password with valid CSRF changes hash and revokes old session + PAT.
    env.service
        .change_own_password(
            &env.store,
            &principal,
            "cp-password-123",
            "new-password-123",
            web_context(&csrf_values),
            NOW + 10,
        )
        .expect("change own password");
    let new_hash = env
        .store
        .read_view()
        .unwrap()
        .user_by_id("u-cp")
        .unwrap()
        .unwrap()
        .password_hash()
        .to_string();
    assert_ne!(new_hash, old_hash);
    assert!(env.hasher.verify("new-password-123", &new_hash).unwrap());
    assert!(!env.hasher.verify("cp-password-123", &new_hash).unwrap());
    assert!(matches!(
        env.service
            .authenticate_session(&env.store, &raw_web, NOW + 11),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        env.service.authenticate_pat(&env.store, &raw_pat, NOW + 11),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        env.service
            .login_web(&env.store, "cp", "cp-password-123", PORT, NOW + 12),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(env
        .service
        .login_web(&env.store, "cp", "new-password-123", PORT, NOW + 13)
        .is_ok());
    let success = audit_entries(&env)
        .into_iter()
        .find(|entry| entry.action == "auth.change_password" && entry.result == "ok")
        .expect("change password success audit");
    assert_eq!(success.actor_id, "u-cp");
    assert_eq!(success.target_id.as_deref(), Some("u-cp"));
    assert_eq!(
        success.session_or_token_id.as_deref(),
        Some(login.session().id.as_str())
    );

    // PHC divergence between verification and writer transaction: a concurrent conditional
    // rehash (same password, new PHC) keeps the session active, but completion rejects generically
    // without applying the new password or emitting a success audit.
    let divergent_login = env
        .service
        .login_web(&env.store, "cp", "new-password-123", PORT, NOW + 14)
        .expect("divergent web login");
    let divergent_principal = env
        .service
        .authenticate_session(&env.store, divergent_login.raw_token().expose(), NOW + 15)
        .expect("divergent principal");
    let divergent_csrf = divergent_login.csrf_token(HOST);
    let divergent_csrf_values = [divergent_csrf.as_str()];
    let verified_change = env
        .service
        .verify_password_change(
            &env.store,
            &divergent_principal,
            "new-password-123",
            "diverged-password-123",
            web_context(&divergent_csrf_values),
            NOW + 16,
        )
        .expect("verify password change");
    assert!(!format!("{verified_change:?}").contains("new-password-123"));
    assert!(!format!("{verified_change:?}").contains(&new_hash));
    let same_password_new_phc = env.hasher.hash("new-password-123").unwrap();
    let rehash_audit = unique_audit("user.rehash");
    let admin_actor = env.admin_actor();
    let expected_old = new_hash.clone();
    let rehashed_same = same_password_new_phc.clone();
    env.store
        .write(admin_actor, NOW + 17, move |txn| {
            txn.rehash_password_hash(&rehash_audit, "u-cp", &expected_old, &rehashed_same)
        })
        .expect("concurrent rehash");
    let success_before_divergence = audit_entries(&env)
        .iter()
        .filter(|entry| entry.action == "auth.change_password" && entry.result == "ok")
        .count();
    let diverged = env.service.complete_password_change(
        &env.store,
        &divergent_principal,
        verified_change,
        web_context(&divergent_csrf_values),
        NOW + 18,
    );
    assert!(matches!(diverged, Err(AuthError::InvalidCredentials)));
    let view = env.store.read_view().unwrap();
    assert_eq!(
        view.user_by_id("u-cp").unwrap().unwrap().password_hash(),
        same_password_new_phc
    );
    assert_eq!(
        view.session_by_id(divergent_login.session().id.as_str())
            .unwrap()
            .unwrap()
            .revoked_at,
        None
    );
    drop(view);
    assert_eq!(
        audit_entries(&env)
            .iter()
            .filter(|entry| entry.action == "auth.change_password" && entry.result == "ok")
            .count(),
        success_before_divergence
    );
    assert!(audit_entries(&env).iter().any(|entry| {
        entry.action == "auth.change_password"
            && entry.result == "denied"
            && entry.reason.as_deref() == Some("credential_conflict")
    }));

    // CLI PAT principal can change own password without CSRF and its token is revoked.
    let cli_login = env
        .service
        .login_cli(&env.store, "cp", "new-password-123", NOW + 20)
        .expect("cp cli login");
    let raw_cli = cli_login.raw_token().expose().to_string();
    let cli_principal = env
        .service
        .authenticate_pat(&env.store, &raw_cli, NOW + 21)
        .expect("cp cli principal");
    let wrong_cli = env.service.change_own_password(
        &env.store,
        &cli_principal,
        "wrong-cli-123",
        "final-password-123",
        cli_context(EMPTY_CSRF),
        NOW + 22,
    );
    assert!(matches!(wrong_cli, Err(AuthError::InvalidCredentials)));
    assert!(env
        .service
        .authenticate_pat(&env.store, &raw_cli, NOW + 23)
        .is_ok());
    env.service
        .change_own_password(
            &env.store,
            &cli_principal,
            "new-password-123",
            "final-password-123",
            cli_context(EMPTY_CSRF),
            NOW + 24,
        )
        .expect("cli change own password");
    assert!(matches!(
        env.service.authenticate_pat(&env.store, &raw_cli, NOW + 25),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(env
        .service
        .login_cli(&env.store, "cp", "final-password-123", NOW + 26)
        .is_ok());
    let all_audit = format!("{:?}", audit_entries(&env));
    assert!(!all_audit.contains("cp-password-123"));
    assert!(!all_audit.contains("new-password-123"));
    assert!(!all_audit.contains("final-password-123"));
    assert!(!all_audit.contains(&old_hash));
    assert!(!all_audit.contains(&new_hash));
    let _ = &env.dir;
}

#[test]
fn password_reset_race_before_and_after_emission_and_rehash_pending_rules() {
    let env = AuthEnv::new();
    let old_config = Argon2Config::new(9, 1, 1).expect("old config");
    let old_hasher = PasswordHasher::new(old_config);
    let old_phc = old_hasher.hash("race-password-123").expect("old phc");
    env.create_user_with_phc("u-race", "race", &old_phc, UserRole::Operator, None);
    let (admin_cli, _raw_admin) = admin_cli_principal(&env, NOW);
    let race_pat = env
        .service
        .create_pat(
            &env.store,
            &admin_cli,
            &NewPat {
                user_id: "u-race",
                label: "race-old",
                expires_at: None,
            },
            cli_context(EMPTY_CSRF),
            NOW,
        )
        .expect("race pat");
    let raw_race_pat = race_pat.raw_token().expose().to_string();
    assert!(env
        .service
        .authenticate_pat(&env.store, &raw_race_pat, NOW + 1)
        .is_ok());

    // (a) reset before credential emission: verified old PHC, then set_user_password; complete
    // fails generically, emits no session/PAT/rehash/success audit, rolls back everything.
    let verified = env
        .service
        .verify_login(&env.store, "race", "race-password-123", Origin::Web, NOW)
        .expect("verify old password");
    assert!(!format!("{verified:?}").contains("race-password-123"));
    assert!(!format!("{verified:?}").contains(&old_phc));
    let reset_phc = env.hasher.hash("reset-password-123").unwrap();
    let reset_audit = unique_audit("user.password");
    let admin_actor = env.admin_actor();
    let reset_phc_closure = reset_phc.clone();
    env.store
        .write(admin_actor, NOW + 1, move |txn| {
            txn.set_user_password(&reset_audit, "u-race", &reset_phc_closure)
        })
        .expect("reset password");
    let locked_out = env
        .service
        .complete_login_web(&env.store, verified, PORT, NOW + 2);
    assert!(matches!(locked_out, Err(AuthError::InvalidCredentials)));
    let view = env.store.read_view().unwrap();
    assert_eq!(
        view.user_by_id("u-race").unwrap().unwrap().password_hash(),
        reset_phc
    );
    assert!(view
        .sessions_for_user("u-race")
        .unwrap()
        .iter()
        .all(|session| session.revoked_at.is_some()));
    drop(view);
    let entries = audit_entries(&env);
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.action == "auth.login.web" && entry.result == "ok")
            .count(),
        0
    );
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.action == "auth.login.rehash" && entry.result == "ok")
            .count(),
        0
    );
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.reason.as_deref() == Some("login_conflict"))
            .count(),
        1
    );
    assert!(matches!(
        env.service
            .authenticate_pat(&env.store, &raw_race_pat, NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));

    // Divergence does not count as a throttle failure: 4 wrong attempts plus success works.
    for index in 0..4 {
        let result = env.service.login_web(
            &env.store,
            "race",
            "wrong-race-123",
            PORT,
            NOW + 100 + index,
        );
        assert!(matches!(result, Err(AuthError::InvalidCredentials)));
    }
    env.service
        .login_web(&env.store, "race", "reset-password-123", PORT, NOW + 500)
        .expect("divergence must not have consumed a throttle failure");

    // (b) emission after a pending rehash: rehash changes params in the same transaction,
    // login succeeds, existing PAT is preserved (rehash is not a password change).
    env.create_user_with_phc("u-rehash", "rehash", &old_phc, UserRole::Operator, None);
    let rehash_pat = env
        .service
        .create_pat(
            &env.store,
            &admin_cli,
            &NewPat {
                user_id: "u-rehash",
                label: "rehash-pat",
                expires_at: None,
            },
            cli_context(EMPTY_CSRF),
            NOW + 900,
        )
        .expect("rehash pat");
    let raw_rehash_pat = rehash_pat.raw_token().expose().to_string();
    let rehashed_login = env
        .service
        .login_web(&env.store, "rehash", "race-password-123", PORT, NOW + 1000)
        .expect("login with pending rehash");
    let rehashed_phc = env
        .store
        .read_view()
        .unwrap()
        .user_by_id("u-rehash")
        .unwrap()
        .unwrap()
        .password_hash()
        .to_string();
    assert_ne!(rehashed_phc, old_phc);
    assert!(rehashed_phc.starts_with("$argon2id$v=19$m=8,t=1,p=1$"));
    assert!(env
        .hasher
        .verify("race-password-123", &rehashed_phc)
        .unwrap());
    assert!(env
        .service
        .authenticate_pat(&env.store, &raw_rehash_pat, NOW + 1001)
        .is_ok());
    assert!(env
        .service
        .authenticate_session(&env.store, rehashed_login.raw_token().expose(), NOW + 1002)
        .is_ok());
    assert!(audit_entries(&env).iter().any(|entry| {
        entry.action == "auth.login.rehash"
            && entry.result == "ok"
            && entry.actor_id == "u-rehash"
            && entry.target_id.as_deref() == Some("u-rehash")
    }));

    // Reset before credential emission again with a rehash pending: new password is preserved.
    env.create_user_with_phc("u-rehash2", "rehash2", &old_phc, UserRole::Operator, None);
    let pending = env
        .service
        .verify_login(
            &env.store,
            "rehash2",
            "race-password-123",
            Origin::Cli,
            NOW + 1100,
        )
        .expect("verify rehash2");
    let fresh_phc = env.hasher.hash("brand-new-password-123").unwrap();
    let reset_audit = unique_audit("user.password");
    let admin_actor = env.admin_actor();
    let fresh_phc_closure = fresh_phc.clone();
    env.store
        .write(admin_actor, NOW + 1101, move |txn| {
            txn.set_user_password(&reset_audit, "u-rehash2", &fresh_phc_closure)
        })
        .expect("reset rehash2");
    assert!(matches!(
        env.service
            .complete_login_cli(&env.store, pending, NOW + 1102),
        Err(AuthError::InvalidCredentials)
    ));
    assert_eq!(
        env.store
            .read_view()
            .unwrap()
            .user_by_id("u-rehash2")
            .unwrap()
            .unwrap()
            .password_hash(),
        fresh_phc
    );

    // (c) two concurrent correct logins with a pending rehash: exactly one wins, the second
    // fails with the correct password (old verified PHC no longer matches).
    env.create_user_with_phc("u-race2", "race2", &old_phc, UserRole::Operator, None);
    let first_verified = env
        .service
        .verify_login(
            &env.store,
            "race2",
            "race-password-123",
            Origin::Web,
            NOW + 2000,
        )
        .expect("verify race2 first");
    let second_verified = env
        .service
        .verify_login(
            &env.store,
            "race2",
            "race-password-123",
            Origin::Web,
            NOW + 2000,
        )
        .expect("verify race2 second");
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for verified in [first_verified, second_verified] {
        let service = Arc::clone(&env.service);
        let store = Arc::clone(&env.store);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            service.complete_login_web(&store, verified, PORT, NOW + 2001)
        }));
    }
    let mut winners = 0usize;
    let mut failures = 0usize;
    for handle in handles {
        match handle.join().expect("join login") {
            Ok(_) => winners += 1,
            Err(AuthError::InvalidCredentials) => failures += 1,
            Err(other) => panic!("unexpected login race error: {other:?}"),
        }
    }
    assert_eq!((winners, failures), (1, 1));
    let view = env.store.read_view().unwrap();
    let race2_sessions: Vec<_> = view
        .sessions_for_user("u-race2")
        .unwrap()
        .into_iter()
        .filter(|session| session.revoked_at.is_none())
        .collect();
    assert_eq!(race2_sessions.len(), 1);
    let race2_phc = view
        .user_by_id("u-race2")
        .unwrap()
        .unwrap()
        .password_hash()
        .to_string();
    assert!(race2_phc.starts_with("$argon2id$v=19$m=8,t=1,p=1$"));
    assert!(env.hasher.verify("race-password-123", &race2_phc).unwrap());
    drop(view);
    let entries = audit_entries(&env);
    assert_eq!(
        entries
            .iter()
            .filter(|entry| {
                entry.action == "auth.login.web"
                    && entry.result == "ok"
                    && entry.actor_id == "u-race2"
            })
            .count(),
        1
    );
    assert_eq!(
        entries
            .iter()
            .filter(|entry| {
                entry.action == "auth.login.rehash"
                    && entry.result == "ok"
                    && entry.actor_id == "u-race2"
            })
            .count(),
        1
    );
    // Second login failure was divergence, not a throttle failure: 4 wrong tries + success works.
    for index in 0..4 {
        let at = NOW + 2100 + index;
        assert!(matches!(
            env.service
                .login_web(&env.store, "race2", "wrong-race2-123", PORT, at),
            Err(AuthError::InvalidCredentials)
        ));
    }
    assert!(env
        .service
        .login_web(&env.store, "race2", "race-password-123", PORT, NOW + 2500)
        .is_ok());
    let all_audit = format!("{:?}", audit_entries(&env));
    assert!(!all_audit.contains("race-password-123"));
    assert!(!all_audit.contains("reset-password-123"));
    assert!(!all_audit.contains("brand-new-password-123"));
    assert!(!all_audit.contains(&old_phc));
    assert!(!all_audit.contains(&fresh_phc));
    let _ = &env.dir;
}

#[test]
fn operator_approve_records_self_approval_and_viewer_is_denied_with_audit() {
    let env = AuthEnv::new();
    let admin_actor = env.admin_actor();
    let card_audit = unique_audit("card.create");
    let card_actor = admin_actor.clone();
    env.store
        .write(card_actor, NOW, move |txn| {
            txn.create_card(
                &card_audit,
                NewCard::new("approval-card", "repo", "APV", CardKind::Wave),
            )
        })
        .expect("card");
    env.create_user(
        "u-app",
        "approver",
        "approver-password-123",
        UserRole::Operator,
    );
    for (selection_id, selection_actor) in [
        (
            "selection-op",
            ActorContext::new("u-app", StoreActorKind::Human, Origin::Web),
        ),
        ("selection-viewer", admin_actor.clone()),
    ] {
        let audit = unique_audit("selection.create");
        let id = selection_id.to_string();
        env.store
            .write(selection_actor, NOW, move |txn| {
                txn.create_selection(
                    &audit,
                    NewSelection {
                        id,
                        card_id: "approval-card".to_string(),
                        revision: "rev-1".to_string(),
                        revision_sha256: "a".repeat(64),
                        digest: "b".repeat(64),
                    },
                )
            })
            .expect("selection");
    }
    let login = env
        .service
        .login_web(&env.store, "approver", "approver-password-123", PORT, NOW)
        .expect("operator login");
    let principal = env
        .service
        .authenticate_session(&env.store, login.raw_token().expose(), NOW + 1)
        .expect("operator principal");
    let csrf = login.csrf_token(HOST);
    let csrf_values = [csrf.as_str()];
    let request = OperationRequest {
        action: Action::Approve,
        context: web_context(&csrf_values),
        repo: "repo",
        audit_action: "selection.approve",
        target_type: "selection",
        target_id: Some("selection-op"),
        result: "ok",
        reason: None,
    };
    let approval = env
        .service
        .execute_operation(
            &env.store,
            &principal,
            &request,
            NOW + 2,
            move |txn, audit| {
                txn.approve_selection(
                    audit,
                    NewApproval {
                        id: "approval-op".to_string(),
                        selection_id: "selection-op".to_string(),
                        card_id: "approval-card".to_string(),
                        revision: "rev-1".to_string(),
                        revision_sha256: "a".repeat(64),
                        digest: "b".repeat(64),
                    },
                )
            },
        )
        .expect("operator approves");
    assert_eq!(approval.approver_id, "u-app");
    assert_eq!(approval.initiator_id, "u-app");
    assert!(approval.self_approved);
    let audit_ok = audit_entries(&env)
        .into_iter()
        .find(|entry| entry.action == "selection.approve" && entry.result == "ok")
        .expect("approve audit");
    assert_eq!(audit_ok.actor_id, "u-app");
    assert_eq!(
        audit_ok.session_or_token_id.as_deref(),
        Some(login.session().id.as_str())
    );
    assert_eq!(audit_ok.target_id.as_deref(), Some("selection-op"));

    // Viewer cannot approve; denial audited in its own commit and selection remains pending.
    env.create_user("u-view", "viewer", "viewer-password-123", UserRole::Viewer);
    let viewer_login = env
        .service
        .login_web(&env.store, "viewer", "viewer-password-123", PORT, NOW + 10)
        .expect("viewer login");
    let viewer = env
        .service
        .authenticate_session(&env.store, viewer_login.raw_token().expose(), NOW + 11)
        .expect("viewer principal");
    assert!(authorize(&viewer, Action::Read, "repo").is_ok());
    assert!(authorize(&viewer, Action::Command, "repo").is_err());
    assert!(authorize(&viewer, Action::Approve, "repo").is_err());
    for own in [
        Action::Logout,
        Action::ChangeOwnPassword,
        Action::ListOwnTokens,
        Action::RevokeOwnToken,
        Action::RevokeAllOwnTokens,
    ] {
        assert!(authorize(&viewer, own, "repo").is_ok(), "{own:?}");
    }
    assert!(authorize(&viewer, Action::Bootstrap, "repo").is_err());
    assert!(authorize(&viewer, Action::RecoverAdmin, "repo").is_err());
    let viewer_csrf = viewer_login.csrf_token(HOST);
    let viewer_csrf_values = [viewer_csrf.as_str()];
    let viewer_request = OperationRequest {
        action: Action::Approve,
        context: web_context(&viewer_csrf_values),
        repo: "repo",
        audit_action: "selection.approve",
        target_type: "selection",
        target_id: Some("selection-viewer"),
        result: "ok",
        reason: None,
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let denied = env.service.execute_operation(
        &env.store,
        &viewer,
        &viewer_request,
        NOW + 12,
        move |txn, audit| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            txn.approve_selection(
                audit,
                NewApproval {
                    id: "approval-viewer".to_string(),
                    selection_id: "selection-viewer".to_string(),
                    card_id: "approval-card".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                },
            )?;
            Ok(())
        },
    );
    assert!(matches!(denied, Err(AuthError::Forbidden)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let view = env.store.read_view().unwrap();
    assert!(view.approval_by_id("approval-viewer").unwrap().is_none());
    assert_eq!(
        view.selection_by_id("selection-viewer")
            .unwrap()
            .unwrap()
            .approver_id,
        None
    );
    assert_eq!(
        view.selection_by_id("selection-viewer")
            .unwrap()
            .unwrap()
            .self_approved,
        None
    );
    drop(view);
    let viewer_denial = audit_entries(&env)
        .into_iter()
        .find(|entry| {
            entry.action == "selection.approve"
                && entry.result == "denied"
                && entry.target_id.as_deref() == Some("selection-viewer")
        })
        .expect("viewer denial audit");
    assert_eq!(viewer_denial.actor_id, "u-view");
    assert_eq!(
        viewer_denial.session_or_token_id.as_deref(),
        Some(viewer_login.session().id.as_str())
    );
    let _ = &env.dir;
}

#[test]
fn extreme_timestamps_malformed_inputs_and_secret_redaction_never_panic() {
    let env = AuthEnv::new();
    env.create_user("u-ext", "ext", "ext-password-123", UserRole::Operator);
    let stored_phc = env
        .store
        .read_view()
        .unwrap()
        .user_by_id("u-ext")
        .unwrap()
        .unwrap()
        .password_hash()
        .to_string();
    // Login at i64::MAX overflows the 12h expiry -> typed Validation without panic/session/audit.
    let overflow = env
        .service
        .login_web(&env.store, "ext", "ext-password-123", PORT, i64::MAX);
    match overflow {
        Err(AuthError::Validation(message)) => {
            assert!(!message.contains("ext-password-123"));
        }
        other => panic!("expected overflow validation: {other:?}"),
    }
    let view = env.store.read_view().unwrap();
    assert!(view.sessions_for_user("u-ext").unwrap().is_empty());
    drop(view);
    // i64::MIN login works; validation at max returns generic invalid credentials without panic.
    let min_login = env
        .service
        .login_web(&env.store, "ext", "ext-password-123", PORT, i64::MIN)
        .expect("min-time login");
    assert_eq!(min_login.session().created_at, i64::MIN);
    assert_eq!(min_login.session().expires_at, i64::MIN + SESSION_TTL_MS);
    assert!(env
        .service
        .authenticate_session(&env.store, min_login.raw_token().expose(), i64::MIN)
        .is_ok());
    assert!(matches!(
        env.service
            .authenticate_session(&env.store, min_login.raw_token().expose(), i64::MAX),
        Err(AuthError::InvalidCredentials)
    ));
    // Explicit expiry at i64::MAX accepted only if in the future; at now == expiry invalid.
    // Issue an admin PAT that expires exactly at i64::MAX so it stays valid at the extreme.
    let admin_login_time = i64::MAX - PAT_DEFAULT_TTL_MS;
    let admin_near_max = env
        .service
        .login_cli(&env.store, "admin", &env.admin_password, admin_login_time)
        .expect("admin login near max");
    let raw_admin_near_max = admin_near_max.raw_token().expose().to_string();
    let admin_cli = env
        .service
        .authenticate_admin_cli(
            &env.store,
            &env.key_bytes,
            &raw_admin_near_max,
            admin_login_time + 1,
        )
        .expect("admin cli near max");
    let max_pat = env
        .service
        .create_pat(
            &env.store,
            &admin_cli,
            &NewPat {
                user_id: "u-ext",
                label: "max-expiry",
                expires_at: Some(i64::MAX),
            },
            cli_context(EMPTY_CSRF),
            i64::MAX - 1,
        )
        .expect("max expiry pat");
    let raw_max = max_pat.raw_token().expose().to_string();
    assert!(env
        .service
        .authenticate_pat(&env.store, &raw_max, i64::MAX - 1)
        .is_ok());
    assert!(matches!(
        env.service.authenticate_pat(&env.store, &raw_max, i64::MAX),
        Err(AuthError::InvalidCredentials)
    ));
    let overflow_pat = env.service.create_pat(
        &env.store,
        &admin_cli,
        &NewPat {
            user_id: "u-ext",
            label: "overflow",
            expires_at: None,
        },
        cli_context(EMPTY_CSRF),
        i64::MAX - 1,
    );
    assert!(matches!(overflow_pat, Err(AuthError::Validation(_))));
    // Malformed key candidates/PATs/credentials never panic.
    assert!(env
        .service
        .authenticate_admin_cli(&env.store, &[], &raw_max, i64::MAX - 1)
        .is_err());
    assert!(env
        .service
        .authenticate_admin_cli(&env.store, &[0u8; 31], &raw_max, i64::MAX - 1)
        .is_err());
    assert!(matches!(
        env.service.authenticate_pat(&env.store, "", i64::MAX - 1),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        env.service
            .login_web(&env.store, "", "", PORT, i64::MIN + 1),
        Err(AuthError::InvalidCredentials)
    ));

    // Debug/Display of errors and objects never contain password, hashes, tokens, CSRF or admin key.
    let verified = env
        .service
        .verify_login(
            &env.store,
            "ext",
            "ext-password-123",
            Origin::Web,
            i64::MIN + 100,
        )
        .expect("verify for debug");
    let csrf = min_login.csrf_token(HOST);
    let admin_key_hex = hex::encode(&env.key_bytes);
    let error_strings = [
        AuthError::InvalidCredentials,
        AuthError::Forbidden,
        AuthError::Throttled { retry_after_ms: 10 },
        AuthError::Validation("invalid input".to_string()),
        AuthError::Crypto,
        AuthError::Store(StoreError::Denied("denied".to_string())),
    ]
    .into_iter()
    .map(|error| format!("{error:?} {error}"))
    .collect::<Vec<_>>()
    .join("\n");
    let objects_debug = format!(
        "{:?} {:?} {:?} {:?} {:?}",
        min_login, max_pat, verified, env.key_bytes, admin_cli
    );
    let audit_text = format!("{:?}", audit_entries(&env));
    let combined = format!("{error_strings}\n{objects_debug}\n{audit_text}");
    for secret in [
        "ext-password-123",
        env.admin_password.as_str(),
        min_login.raw_token().expose(),
        max_pat.raw_token().expose(),
        stored_phc.as_str(),
        csrf.as_str(),
        admin_key_hex.as_str(),
        &patrol_auth::hash_token(min_login.raw_token().expose()),
        &patrol_auth::hash_token(max_pat.raw_token().expose()),
    ] {
        assert!(
            !combined.contains(secret),
            "secret leaked in debug/error/audit output: {secret}"
        );
    }
    let _ = &env.dir;
}

#[test]
fn admin_disable_revokes_sessions_tokens_and_audits_actor() {
    let env = AuthEnv::new();
    let (admin_cli, _raw_admin_pat) = admin_cli_principal(&env, NOW);
    env.create_user(
        "u-disable",
        "disable-me",
        "disable-password-123",
        UserRole::Operator,
    );
    let web = env
        .service
        .login_web(
            &env.store,
            "disable-me",
            "disable-password-123",
            PORT,
            NOW + 1,
        )
        .expect("web login");
    let pat = env
        .service
        .login_cli(&env.store, "disable-me", "disable-password-123", NOW + 1)
        .expect("cli login");
    let raw_pat = pat.raw_token().expose().to_string();
    assert!(env
        .service
        .authenticate_session(&env.store, web.raw_token().expose(), NOW + 2)
        .is_ok());
    assert!(env
        .service
        .authenticate_pat(&env.store, &raw_pat, NOW + 2)
        .is_ok());
    let disabled = env
        .service
        .admin_disable_user(
            &env.store,
            &admin_cli,
            "u-disable",
            cli_context(EMPTY_CSRF),
            NOW + 3,
        )
        .expect("admin disables user");
    assert!(disabled.disabled_at.is_some());
    assert!(matches!(
        env.service
            .authenticate_session(&env.store, web.raw_token().expose(), NOW + 4),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        env.service.authenticate_pat(&env.store, &raw_pat, NOW + 4),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        env.service.login_web(
            &env.store,
            "disable-me",
            "disable-password-123",
            PORT,
            NOW + 5
        ),
        Err(AuthError::InvalidCredentials)
    ));
    let view = env.store.read_view().unwrap();
    assert!(view
        .sessions_for_user("u-disable")
        .unwrap()
        .iter()
        .all(|session| session.revoked_at.is_some()));
    assert!(view
        .tokens_for_user("u-disable")
        .unwrap()
        .iter()
        .all(|token| token.revoked_at.is_some()));
    drop(view);
    let audit = audit_entries(&env)
        .into_iter()
        .find(|entry| entry.action == "admin.user.disable" && entry.result == "ok")
        .expect("disable success audit");
    assert_eq!(audit.actor_id, env.admin_id);
    assert_eq!(audit.target_id.as_deref(), Some("u-disable"));
    assert_eq!(audit.target_type, "user");
    assert!(audit
        .session_or_token_id
        .as_deref()
        .is_some_and(|id| id.starts_with("tok_")));
    // A disabled admin cannot use AdminCli privileges even with key + PAT.
    env.create_user("u-admin2", "admin2", "admin2-password-123", UserRole::Admin);
    let admin2_pat = env
        .service
        .login_cli(&env.store, "admin2", "admin2-password-123", NOW + 5)
        .expect("admin2 cli login");
    let raw_admin2 = admin2_pat.raw_token().expose().to_string();
    assert!(env
        .service
        .authenticate_admin_cli(&env.store, &env.key_bytes, &raw_admin2, NOW + 6)
        .is_ok());
    env.service
        .admin_disable_user(
            &env.store,
            &admin_cli,
            "u-admin2",
            cli_context(EMPTY_CSRF),
            NOW + 7,
        )
        .expect("disable second admin");
    assert!(matches!(
        env.service
            .authenticate_admin_cli(&env.store, &env.key_bytes, &raw_admin2, NOW + 8),
        Err(AuthError::InvalidCredentials)
    ));
    let _ = &env.dir;
}

#[test]
fn cli_logout_revokes_token_without_csrf_and_denies_reuse() {
    let env = AuthEnv::new();
    env.create_user(
        "u-cli-out",
        "cliout",
        "cliout-password-123",
        UserRole::Operator,
    );
    let pat = env
        .service
        .login_cli(&env.store, "cliout", "cliout-password-123", NOW)
        .expect("cli login");
    let raw = pat.raw_token().expose().to_string();
    let principal = env
        .service
        .authenticate_pat(&env.store, &raw, NOW + 1)
        .expect("cli principal");
    env.service
        .logout(&env.store, &principal, cli_context(EMPTY_CSRF), NOW + 2)
        .expect("cli logout");
    assert!(matches!(
        env.service.authenticate_pat(&env.store, &raw, NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        env.service
            .logout(&env.store, &principal, cli_context(EMPTY_CSRF), NOW + 3),
        Err(AuthError::Forbidden)
    ));
    let audit = audit_entries(&env)
        .into_iter()
        .find(|entry| entry.action == "auth.logout" && entry.result == "ok")
        .expect("logout audit");
    assert_eq!(audit.actor_id, "u-cli-out");
    assert_eq!(audit.target_type, "token");
    assert_eq!(audit.target_id.as_deref(), Some(pat.token().id.as_str()));
    assert_eq!(audit.origin, Origin::Cli);
    let _ = &env.dir;
}

#[test]
fn login_completion_rejects_user_disabled_between_verify_and_emit() {
    let env = AuthEnv::new();
    env.create_user(
        "u-dis-race",
        "disrace",
        "disrace-password-123",
        UserRole::Operator,
    );
    let verified = env
        .service
        .verify_login(
            &env.store,
            "disrace",
            "disrace-password-123",
            Origin::Web,
            NOW,
        )
        .expect("verify before disable");
    let audit = unique_audit("user.disable");
    let admin_actor = env.admin_actor();
    env.store
        .write(admin_actor, NOW + 1, move |txn| {
            txn.disable_user(&audit, "u-dis-race")
        })
        .expect("disable between verify and complete");
    let before = audit_entries(&env).len();
    let result = env
        .service
        .complete_login_web(&env.store, verified, PORT, NOW + 2);
    assert!(matches!(result, Err(AuthError::InvalidCredentials)));
    assert_eq!(audit_entries(&env).len(), before + 1);
    let entries = audit_entries(&env);
    assert!(entries.iter().any(|entry| {
        entry.action == "auth.login"
            && entry.result == "denied"
            && entry.reason.as_deref() == Some("login_conflict")
    }));
    assert!(!entries
        .iter()
        .any(|entry| { entry.action == "auth.login.web" && entry.result == "ok" }));
    let view = env.store.read_view().unwrap();
    assert!(view.sessions_for_user("u-dis-race").unwrap().is_empty());
    drop(view);

    // Same rule for CLI emission (PAT).
    env.create_user(
        "u-dis-race-cli",
        "disracecli",
        "disracecli-password-123",
        UserRole::Operator,
    );
    let verified_cli = env
        .service
        .verify_login(
            &env.store,
            "disracecli",
            "disracecli-password-123",
            Origin::Cli,
            NOW + 10,
        )
        .expect("verify cli before disable");
    let audit = unique_audit("user.disable");
    let admin_actor = env.admin_actor();
    env.store
        .write(admin_actor, NOW + 11, move |txn| {
            txn.disable_user(&audit, "u-dis-race-cli")
        })
        .expect("disable cli between verify and complete");
    assert!(matches!(
        env.service
            .complete_login_cli(&env.store, verified_cli, NOW + 12),
        Err(AuthError::InvalidCredentials)
    ));
    let view = env.store.read_view().unwrap();
    assert!(view.tokens_for_user("u-dis-race-cli").unwrap().is_empty());
    drop(view);
    let _ = &env.dir;
}

#[test]
fn login_completion_rejects_password_reset_without_pending_rehash() {
    let env = AuthEnv::new();
    env.create_user(
        "u-reset-current",
        "resetcurrent",
        "resetcurrent-password-123",
        UserRole::Operator,
    );
    // Stored PHC already uses the current config, so no rehash is pending; only the explicit
    // exact-PHC comparison in the writer transaction can reject a reset between phases.
    let verified = env
        .service
        .verify_login(
            &env.store,
            "resetcurrent",
            "resetcurrent-password-123",
            Origin::Web,
            NOW,
        )
        .expect("verify before reset");
    let reset_phc = env.hasher.hash("resetcurrent-new-password-123").unwrap();
    let audit = unique_audit("user.password");
    let admin_actor = env.admin_actor();
    let reset_phc_closure = reset_phc.clone();
    env.store
        .write(admin_actor, NOW + 1, move |txn| {
            txn.set_user_password(&audit, "u-reset-current", &reset_phc_closure)
        })
        .expect("reset between verify and complete");
    let before = audit_entries(&env).len();
    let result = env
        .service
        .complete_login_web(&env.store, verified, PORT, NOW + 2);
    assert!(matches!(result, Err(AuthError::InvalidCredentials)));
    assert_eq!(audit_entries(&env).len(), before + 1);
    let entries = audit_entries(&env);
    assert!(entries.iter().any(|entry| {
        entry.action == "auth.login"
            && entry.result == "denied"
            && entry.reason.as_deref() == Some("login_conflict")
    }));
    assert!(!entries
        .iter()
        .any(|entry| { entry.action == "auth.login.web" && entry.result == "ok" }));
    let view = env.store.read_view().unwrap();
    assert!(view
        .sessions_for_user("u-reset-current")
        .unwrap()
        .is_empty());
    assert_eq!(
        view.user_by_id("u-reset-current")
            .unwrap()
            .unwrap()
            .password_hash(),
        reset_phc
    );
    drop(view);
    let _ = &env.dir;
}
