//! Read-only SSE revalidation: active non-revoked/non-idle/same-role checks with no session
//! touch (does not renew idle timeout or last_seen_at).

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_auth::{
    hash_password, AdminKey, AuthError, AuthService, UserRole, SESSION_IDLE_TIMEOUT_MS,
    SESSION_TTL_MS,
};
use patrol_store::{ActorContext, ActorKind, AuditRecord, NewUser, Origin, Store, StoreConfig};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestEnv {
    root: PathBuf,
    store: Store,
    service: AuthService,
}

impl TestEnv {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "patrol-auth-sse-reval-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let state = root.join("state");
        let now = 1_700_000_000_000_i64;
        let store = Store::open(StoreConfig::new(&state), now).unwrap();
        let key = AdminKey::generate_in_state_dir(&state).unwrap();
        let service = AuthService::new(key).unwrap();
        let phc = hash_password("operator-password-123").unwrap();
        let audit = AuditRecord::new("aud-sse-user", "user.create", "user", "ok");
        let actor = ActorContext::new("system", ActorKind::System, Origin::System);
        store
            .write(actor, now, move |txn| {
                txn.create_user(
                    &audit,
                    NewUser {
                        id: "u-op".to_string(),
                        username: "operator".to_string(),
                        password_hash: phc,
                        role: UserRole::Operator,
                        disabled_at: None,
                    },
                )
            })
            .unwrap();
        Self {
            root,
            store,
            service,
        }
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn revalidate_sse_session_is_read_only_and_rejects_revoked_disabled_expired_and_role_mismatch() {
    let env = TestEnv::new();
    let now = 1_700_000_000_000_i64 + 120_000;
    // Login 70s before `now`: authenticate_session would touch (>=60s interval), but SSE
    // read-only revalidation must NOT touch/refresh last_seen_at.
    let login = env
        .service
        .login_web(
            &env.store,
            "operator",
            "operator-password-123",
            8080,
            now - 70_000,
        )
        .unwrap();
    let raw = login.raw_token().expose().to_string();
    let session_id = login.session().id.clone();
    let before = env
        .store
        .read_view()
        .unwrap()
        .session_by_id(&session_id)
        .unwrap()
        .unwrap();
    assert_eq!(before.last_seen_at, None);
    // Initial SSE authentication is also read-only (no touch on connect).
    let (sse_user, sse_role) = env
        .service
        .authenticate_sse_session(&env.store, &raw, now)
        .unwrap();
    assert_eq!(sse_user, "u-op");
    assert_eq!(sse_role, UserRole::Operator);
    for _ in 0..3 {
        env.service
            .revalidate_sse_session(&env.store, &raw, "u-op", UserRole::Operator, now)
            .unwrap();
    }
    let after = env
        .store
        .read_view()
        .unwrap()
        .session_by_id(&session_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        after.last_seen_at, None,
        "SSE revalidation must not touch/refresh last_seen_at or idle timeout"
    );
    assert_eq!(after.expires_at, before.expires_at);
    // Wrong identity/role/empty or malformed token fail closed.
    assert!(matches!(
        env.service
            .revalidate_sse_session(&env.store, &raw, "u-other", UserRole::Operator, now),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        env.service
            .revalidate_sse_session(&env.store, &raw, "u-op", UserRole::Viewer, now),
        Err(AuthError::InvalidCredentials)
    ));
    for bad in ["", "not-a-session"] {
        assert!(matches!(
            env.service
                .revalidate_sse_session(&env.store, bad, "u-op", UserRole::Operator, now),
            Err(AuthError::InvalidCredentials)
        ));
        assert!(matches!(
            env.service.authenticate_sse_session(&env.store, bad, now),
            Err(AuthError::InvalidCredentials)
        ));
    }
    // Contrast: authenticate_session would touch now (elapsed 70s >= TOUCH_INTERVAL_MS).
    let _ = env
        .service
        .authenticate_session(&env.store, &raw, now)
        .unwrap();
    let touched = env
        .store
        .read_view()
        .unwrap()
        .session_by_id(&session_id)
        .unwrap()
        .unwrap();
    assert!(
        touched.last_seen_at.is_some(),
        "authenticate_session touches while revalidate did not"
    );

    // Idle expiry and absolute expiry both fail read-only revalidation.
    let idle_login = env
        .service
        .login_web(&env.store, "operator", "operator-password-123", 8080, now)
        .unwrap();
    let idle_raw = idle_login.raw_token().expose().to_string();
    env.service
        .revalidate_sse_session(
            &env.store,
            &idle_raw,
            "u-op",
            UserRole::Operator,
            now + SESSION_IDLE_TIMEOUT_MS - 1,
        )
        .unwrap();
    assert!(matches!(
        env.service.revalidate_sse_session(
            &env.store,
            &idle_raw,
            "u-op",
            UserRole::Operator,
            now + SESSION_IDLE_TIMEOUT_MS,
        ),
        Err(AuthError::InvalidCredentials)
    ));
    let abs_login = env
        .service
        .login_web(&env.store, "operator", "operator-password-123", 8080, now)
        .unwrap();
    let abs_raw = abs_login.raw_token().expose().to_string();
    assert!(matches!(
        env.service.revalidate_sse_session(
            &env.store,
            &abs_raw,
            "u-op",
            UserRole::Operator,
            now + SESSION_TTL_MS,
        ),
        Err(AuthError::InvalidCredentials)
    ));

    // Revoked session fails.
    let revoked_login = env
        .service
        .login_web(&env.store, "operator", "operator-password-123", 8080, now)
        .unwrap();
    let revoked_raw = revoked_login.raw_token().expose().to_string();
    let revoked_id = revoked_login.session().id.clone();
    let audit = AuditRecord::new("aud-sse-revoke", "session.revoke", "session", "ok");
    let actor = ActorContext::new("u-op", ActorKind::Human, Origin::Web);
    env.store
        .write(actor, now + 1, move |txn| {
            txn.revoke_session(&audit, &revoked_id)
        })
        .unwrap();
    assert!(matches!(
        env.service.revalidate_sse_session(
            &env.store,
            &revoked_raw,
            "u-op",
            UserRole::Operator,
            now + 2
        ),
        Err(AuthError::InvalidCredentials)
    ));

    // Role change: a session created after demotion cannot revalidate for the old role.
    let audit = AuditRecord::new("aud-sse-role", "admin.user.role", "user", "ok");
    let actor = ActorContext::new("u-admin", ActorKind::Human, Origin::Cli);
    env.store
        .write(actor, now + 3, move |txn| {
            txn.set_user_role(&audit, "u-op", UserRole::Viewer)
        })
        .unwrap();
    let viewer_login = env
        .service
        .login_web(
            &env.store,
            "operator",
            "operator-password-123",
            8080,
            now + 4,
        )
        .unwrap();
    let viewer_raw = viewer_login.raw_token().expose().to_string();
    assert!(matches!(
        env.service.revalidate_sse_session(
            &env.store,
            &viewer_raw,
            "u-op",
            UserRole::Operator,
            now + 5
        ),
        Err(AuthError::InvalidCredentials)
    ));
    env.service
        .revalidate_sse_session(&env.store, &viewer_raw, "u-op", UserRole::Viewer, now + 5)
        .unwrap();

    // Disabled user fails even if a session row were still active (fresh session then disable).
    let audit = AuditRecord::new("aud-sse-role2", "admin.user.role", "user", "ok");
    let actor = ActorContext::new("u-admin", ActorKind::Human, Origin::Cli);
    env.store
        .write(actor, now + 6, move |txn| {
            txn.set_user_role(&audit, "u-op", UserRole::Operator)
        })
        .unwrap();
    let disable_login = env
        .service
        .login_web(
            &env.store,
            "operator",
            "operator-password-123",
            8080,
            now + 7,
        )
        .unwrap();
    let disable_raw = disable_login.raw_token().expose().to_string();
    let disable_id = disable_login.session().id.clone();
    let audit = AuditRecord::new("aud-sse-disable", "admin.user.disable", "user", "ok");
    let actor = ActorContext::new("u-admin", ActorKind::Human, Origin::Cli);
    let disabled = env
        .store
        .write(actor, now + 8, move |txn| txn.disable_user(&audit, "u-op"))
        .unwrap();
    assert!(disabled.disabled_at.is_some());
    assert!(matches!(
        env.service.revalidate_sse_session(
            &env.store,
            &disable_raw,
            "u-op",
            UserRole::Operator,
            now + 9
        ),
        Err(AuthError::InvalidCredentials)
    ));
    let _ = disable_id;
}
