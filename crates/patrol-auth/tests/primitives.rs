//! External-crate tests for pure primitives: passwords, headers, CSRF, cookies, PAT format,
//! admin.key file security, throttle, authorize policy and secret redaction.

use std::fs::{self, DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_store::StoreError;

use patrol_auth::{
    authorize, csrf_token, generate_pat_token, generate_session_token, hash_password, hash_token,
    is_valid_pat, is_valid_session_token, reject_preflight, session_cookie_header,
    session_cookie_name, session_idle_expired, token_expiry_expired, validate_content_type_json,
    validate_host, validate_login_headers, validate_mutation_headers, validate_origin_optional_sse,
    validate_origin_required, validate_password, validate_sse_headers, verify_csrf,
    verify_password, Action, ActorKind, AdminKey, Argon2Config, AuthError, PasswordHasher,
    Principal, Throttle, ThrottleScope, ValidatedHost, ACCOUNT_WINDOW_MS, ADMIN_KEY_BYTES,
    ADMIN_KEY_FILENAME, GLOBAL_WINDOW_MS, PAT_DEFAULT_TTL_MS, PAT_PREFIX, SESSION_IDLE_TIMEOUT_MS,
    SESSION_TTL_MS,
};

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        loop {
            let counter = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "patrol-auth-prim-test-{}-{}",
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

    fn state_dir(&self) -> PathBuf {
        let path = self.path.join("state");
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn minimal_hasher() -> PasswordHasher {
    let config = Argon2Config::new(8, 1, 1).expect("minimal config");
    PasswordHasher::new(config)
}

#[test]
fn password_policy_boundaries_nul_multibyte_and_no_secret_leak() {
    let hasher = minimal_hasher();
    // 11/12 bytes ASCII and multibyte UTF-8 counted by bytes.
    assert!(matches!(
        hasher.hash("12345678901").expect_err("11 bytes"),
        AuthError::Validation(_)
    ));
    let shortest = hasher.hash("123456789012").expect("12 bytes");
    assert!(hasher.verify("123456789012", &shortest).unwrap());
    // 1024 bytes accepted, 1025 rejected.
    let max_password = "a".repeat(1024);
    assert_eq!(max_password.len(), 1024);
    let max_hash = hasher.hash(&max_password).expect("1024 bytes");
    assert!(hasher.verify(&max_password, &max_hash).unwrap());
    let too_long = "a".repeat(1025);
    assert!(matches!(
        hasher.hash(&too_long).expect_err("1025 bytes"),
        AuthError::Validation(_)
    ));
    // Multibyte: 5*é = 10 bytes rejected, 6*é = 12 bytes accepted.
    assert!(hasher.hash(&"é".repeat(5)).is_err());
    let multibyte = hasher.hash(&"é".repeat(6)).expect("12 UTF-8 bytes");
    assert!(hasher.verify(&"é".repeat(6), &multibyte).unwrap());
    // NUL rejected even at valid length.
    let mut with_nul = "a".repeat(12);
    with_nul.push('\0');
    assert!(matches!(
        hasher.hash(&with_nul).expect_err("NUL"),
        AuthError::Validation(_)
    ));
    assert!(validate_password(&with_nul).is_err());
    // Errors/PHC never contain the password.
    assert!(!shortest.contains("123456789012"));
    let err = hasher.hash("tiny-secret").expect_err("too short");
    let rendered = format!("{err:?} {err}");
    assert!(!rendered.contains("tiny-secret"));
}

#[test]
fn password_real_argon2id_parameters_roundtrip_and_malformed_no_panic() {
    let hasher = PasswordHasher::default();
    let password = "real-params-password";
    let phc = hasher.hash(password).expect("default argon2id hash");
    assert!(
        phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "PHC was {phc}"
    );
    assert!(hasher.verify(password, &phc).unwrap());
    assert!(!hasher.verify("wrong-real-password", &phc).unwrap());
    assert!(!hasher.needs_rehash(&phc));
    // One-liner helpers exist with same defaults.
    let phc2 = hash_password(password).expect("helper hash");
    assert!(verify_password(password, &phc2).unwrap());
    // Malformed PHC inputs never panic.
    for bad in [
        "",
        "$",
        "$argon2id$",
        "$argon2id$v=19$m=1,t=1,p=1$bad",
        "plain",
    ] {
        assert!(!hasher.verify(password, bad).unwrap(), "bad PHC {bad}");
        assert!(hasher.needs_rehash(bad));
    }
    // Lowercase/other algorithm rejected without panic.
    let argon2i = phc.replacen("argon2id", "argon2i", 1);
    assert!(!hasher.verify(password, &argon2i).unwrap());
    // Config validation rejects invalid params.
    assert!(Argon2Config::new(0, 1, 1).is_err());
}

#[test]
fn host_origin_content_type_sse_and_no_cors_preflight() {
    for port in [8080_u16, 65535] {
        let suffix = if port == 8080 { "8080" } else { "65535" };
        let input = format!("127.0.0.1:{suffix}");
        assert_eq!(
            validate_host(&[input.as_str()], port).unwrap().as_str(),
            input
        );
    }
    let host_local = validate_host(&["localhost:8080"], 8080).unwrap();
    let host_ipv4 = validate_host(&["127.0.0.1:8080"], 8080).unwrap();
    let host_ipv6 = validate_host(&["[::1]:8080"], 8080).unwrap();
    assert_eq!(host_local.as_str(), "localhost:8080");
    assert_eq!(host_ipv4.as_str(), "127.0.0.1:8080");
    assert_eq!(host_ipv6.as_str(), "[::1]:8080");
    for bad_hosts in [
        vec![],
        vec!["localhost:8080", "127.0.0.1:8080"],
        vec!["localhost:8081"],
        vec!["localhost"],
        vec!["127.0.0.1"],
        vec!["evil.example:8080"],
        vec!["sub.localhost:8080"],
        vec!["localhost:8080, 127.0.0.1:8080"],
        vec![" localhost:8080"],
    ] {
        assert!(
            validate_host(&bad_hosts, 8080).is_err(),
            "host accepted: {bad_hosts:?}"
        );
    }
    assert_eq!(
        validate_origin_required(host_local.as_str(), &["http://localhost:8080"]).unwrap(),
        "http://localhost:8080"
    );
    assert_eq!(
        validate_origin_required(host_ipv6.as_str(), &["http://[::1]:8080"]).unwrap(),
        "http://[::1]:8080"
    );
    for (host, bad_origins) in [
        (host_local.as_str(), vec![]),
        (host_local.as_str(), vec!["null"]),
        (host_local.as_str(), vec!["https://localhost:8080"]),
        (host_local.as_str(), vec!["http://localhost:8081"]),
        (host_local.as_str(), vec!["http://127.0.0.1:8080"]),
        (host_local.as_str(), vec!["http://sub.localhost:8080"]),
        (host_local.as_str(), vec!["http://localhost:8080/"]),
        (host_local.as_str(), vec!["http://evil.example:8080"]),
    ] {
        for origin in bad_origins {
            assert!(
                validate_origin_required(host, &[origin]).is_err(),
                "origin accepted: host={host} origin={origin}"
            );
        }
    }
    // Empty values list and duplicated Origin header must be rejected for required origin.
    assert!(validate_origin_required(host_local.as_str(), &[]).is_err());
    assert!(validate_origin_required(
        host_local.as_str(),
        &["http://localhost:8080", "http://localhost:8080"]
    )
    .is_err());
    // SSE: absent Origin accepted; matching accepted; divergent/null/duplicate rejected.
    assert_eq!(
        validate_origin_optional_sse(host_local.as_str(), &[]).unwrap(),
        None
    );
    assert_eq!(
        validate_origin_optional_sse(host_local.as_str(), &["http://localhost:8080"]).unwrap(),
        Some("http://localhost:8080".to_string())
    );
    for bad in [
        vec!["null"],
        vec!["http://localhost:8081"],
        vec!["https://localhost:8080"],
        vec!["http://localhost:8080", "http://localhost:8080"],
    ] {
        assert!(validate_origin_optional_sse(host_local.as_str(), &bad).is_err());
    }
    assert_eq!(
        validate_sse_headers(&["localhost:8080"], &[], 8080).unwrap(),
        host_local
    );
    assert!(validate_sse_headers(&["localhost:8080"], &["null"], 8080).is_err());
    let (host, origin) = validate_login_headers(
        &["localhost:8080"],
        &["http://localhost:8080"],
        &["application/json"],
        8080,
    )
    .unwrap();
    assert_eq!(host.as_str(), "localhost:8080");
    assert_eq!(origin, "http://localhost:8080");
    assert!(validate_login_headers(
        &["localhost:8080"],
        &["http://localhost:8080"],
        &["application/json; charset=utf-8"],
        8080
    )
    .is_ok());
    for bad_ct in [
        vec![],
        vec!["text/plain"],
        vec!["application/x-www-form-urlencoded"],
        vec!["application/json", "application/json"],
    ] {
        assert!(validate_content_type_json(&bad_ct).is_err());
    }
    let (m_host, m_origin) =
        validate_mutation_headers(&["127.0.0.1:8080"], &["http://127.0.0.1:8080"], 8080).unwrap();
    assert_eq!(m_host.as_str(), "127.0.0.1:8080");
    assert_eq!(m_origin, "http://127.0.0.1:8080");
    assert!(
        validate_mutation_headers(&["127.0.0.1:8080"], &["http://localhost:8080"], 8080).is_err()
    );
    // No CORS preflight.
    assert!(reject_preflight("OPTIONS").is_err());
    assert!(reject_preflight("options").is_err());
    assert!(reject_preflight("POST").is_ok());
    assert!(reject_preflight("GET").is_ok());
}

#[test]
fn cli_header_validators_enforce_host_json_marker_and_reject_origin_cookie() {
    use patrol_auth::{
        decode_admin_key_hex, validate_cli_bearer_headers, validate_cli_login_headers,
    };
    // CLI login: canonical Host + JSON + exactly one X-Patrol-Client: cli; no Origin/Cookie/Auth.
    assert!(validate_cli_login_headers(
        &["127.0.0.1:8080"],
        &[],
        &["application/json"],
        &["cli"],
        &[],
        &[],
        8080
    )
    .is_ok());
    assert!(validate_cli_login_headers(
        &["[::1]:8080"],
        &[],
        &["application/json; charset=utf-8"],
        &["cli"],
        &[],
        &[],
        8080
    )
    .is_ok());
    for (hosts, origins, cts, clients, cookies, auths, label) in [
        (
            &["localhost:8081"][..],
            &[][..],
            &["application/json"][..],
            &["cli"][..],
            &[][..],
            &[][..],
            "bad host port",
        ),
        (
            &["127.0.0.1:8081"][..],
            &[][..],
            &["application/json"][..],
            &["cli"][..],
            &[][..],
            &[][..],
            "wrong port",
        ),
        (
            &["127.0.0.1:8080", "127.0.0.1:8080"][..],
            &[][..],
            &["application/json"][..],
            &["cli"][..],
            &[][..],
            &[][..],
            "dup host",
        ),
        (
            &["127.0.0.1:8080"][..],
            &["null"][..],
            &["application/json"][..],
            &["cli"][..],
            &[][..],
            &[][..],
            "origin null",
        ),
        (
            &["127.0.0.1:8080"][..],
            &["http://127.0.0.1:8080"][..],
            &["application/json"][..],
            &["cli"][..],
            &[][..],
            &[][..],
            "matching origin still rejected on cli login",
        ),
        (
            &["127.0.0.1:8080"][..],
            &[][..],
            &["text/plain"][..],
            &["cli"][..],
            &[][..],
            &[][..],
            "bad content-type",
        ),
        (
            &["127.0.0.1:8080"][..],
            &[][..],
            &["application/json"][..],
            &["cli", "cli"][..],
            &[][..],
            &[][..],
            "dup marker",
        ),
        (
            &["127.0.0.1:8080"][..],
            &[][..],
            &["application/json"][..],
            &["web"][..],
            &[][..],
            &[][..],
            "wrong marker",
        ),
        (
            &["127.0.0.1:8080"][..],
            &[][..],
            &["application/json"][..],
            &[][..],
            &[][..],
            &[][..],
            "missing marker",
        ),
        (
            &["127.0.0.1:8080"][..],
            &[][..],
            &["application/json"][..],
            &["cli"][..],
            &["x=1"][..],
            &[][..],
            "cookie",
        ),
        (
            &["127.0.0.1:8080"][..],
            &[][..],
            &["application/json"][..],
            &["cli"][..],
            &[][..],
            &["Bearer x"][..],
            "authorization",
        ),
    ] {
        assert!(
            validate_cli_login_headers(hosts, origins, cts, clients, cookies, auths, 8080).is_err(),
            "cli login accepted: {label}"
        );
    }
    // CLI bearer: Host + JSON, any Origin or Cookie rejected.
    assert!(validate_cli_bearer_headers(
        &["127.0.0.1:8080"],
        &[],
        &["application/json"],
        &[],
        8080
    )
    .is_ok());
    for (origins, cts, cookies, label) in [
        (
            &["http://127.0.0.1:8080"][..],
            &["application/json"][..],
            &[][..],
            "matching origin present",
        ),
        (
            &["null"][..],
            &["application/json"][..],
            &[][..],
            "origin null",
        ),
        (&[][..], &["text/plain"][..], &[][..], "non-json"),
        (
            &[][..],
            &["application/json"][..],
            &["patrol_session_8080=x"][..],
            "cookie mix",
        ),
    ] {
        assert!(
            validate_cli_bearer_headers(&["127.0.0.1:8080"], origins, cts, cookies, 8080).is_err(),
            "cli bearer accepted: {label}"
        );
    }
    // Admin key header decoding: exactly one 64-hex value into zeroized 32 bytes.
    let key_hex = "55".repeat(32);
    let decoded = decode_admin_key_hex(&[key_hex.as_str()]).expect("decode");
    assert_eq!(&decoded[..], &vec![0x55u8; 32][..]);
    let too_short = "55";
    let bad_hex = "zz".repeat(32);
    let long_hex = format!("{}5", "5".repeat(64));
    for bad in [
        vec![],
        vec![key_hex.as_str(), key_hex.as_str()],
        vec![too_short],
        vec![bad_hex.as_str()],
        vec![long_hex.as_str()],
    ] {
        assert!(decode_admin_key_hex(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn csrf_formula_is_bound_to_host_and_session_and_verified_constant_time() {
    use sha2::{Digest, Sha256};
    let host_value = "localhost:8080";
    let host = ValidatedHost::parse(host_value, 8080).expect("validated host");
    let other_host = ValidatedHost::parse("127.0.0.1:8080", 8080).expect("other host");
    let port_host = ValidatedHost::parse("localhost:8081", 8081).expect("other port host");
    let raw_session = "0123456789abcdef".repeat(4);
    let mut manual = Sha256::new();
    manual.update(b"patrol-csrf-v1\0");
    manual.update(host_value.as_bytes());
    manual.update(b"\0");
    manual.update(raw_session.as_bytes());
    let expected = hex::encode(manual.finalize());
    let token = csrf_token(&host, &raw_session);
    assert_eq!(token, expected);
    assert_eq!(token.len(), 64);
    assert!(verify_csrf(&host, &raw_session, &[token.as_str()]).is_ok());
    // Rotates with session and host.
    let other_raw = "abcdef0123456789".repeat(4);
    assert_ne!(token, csrf_token(&host, &other_raw));
    assert_ne!(token, csrf_token(&other_host, &raw_session));
    // Absent/empty/wrong/other session/other host/duplicate/non-hex rejected.
    let other_csrf = csrf_token(&host, &other_raw);
    let other_host_csrf = csrf_token(&port_host, &raw_session);
    let non_hex = "z".repeat(64);
    let wrong_digest = format!("{}00", "0123456789abcdef".repeat(4));
    let wrong_digest = &wrong_digest[..64];
    let values_list: Vec<Vec<&str>> = vec![
        vec![],
        vec![""],
        vec!["deadbeef"],
        vec![other_csrf.as_str()],
        vec![other_host_csrf.as_str()],
        vec![token.as_str(), token.as_str()],
        vec![non_hex.as_str()],
        vec![wrong_digest],
    ];
    for values in &values_list {
        assert!(
            verify_csrf(&host, &raw_session, values).is_err(),
            "CSRF accepted: {values:?}"
        );
    }
    assert!(verify_csrf(&host, &other_raw, &[token.as_str()]).is_err());
    // CSRF host cannot be an arbitrary unvalidated string.
    assert!(ValidatedHost::parse("evil.example", 8080).is_err());
    assert!(ValidatedHost::parse("localhost:8081", 8080).is_err());
}
#[test]
fn session_cookie_name_port_attributes_and_injection_rejection() {
    assert_eq!(session_cookie_name(8080), "patrol_session_8080");
    assert_ne!(session_cookie_name(8080), session_cookie_name(8081));
    let raw = generate_session_token().expect("token");
    assert!(is_valid_session_token(raw.expose()));
    assert_eq!(raw.expose().len(), 64);
    let header = session_cookie_header(8080, raw.expose(), false).expect("cookie");
    assert!(header.starts_with("patrol_session_8080="));
    assert!(header.contains("; Path=/"));
    assert!(header.contains("; HttpOnly"));
    assert!(header.contains("; SameSite=Strict"));
    assert!(!header.contains("Domain="));
    assert!(!header.contains("; Secure"));
    let secure = session_cookie_header(8080, raw.expose(), true).expect("secure cookie");
    assert!(secure.contains("; Secure"));
    let other = session_cookie_header(8081, raw.expose(), false).expect("cookie 8081");
    assert!(other.starts_with("patrol_session_8081="));
    for bad in ["", "a b", "a;b", "a,b", "a\r\nb", "a\nb"] {
        assert!(session_cookie_header(8080, bad, false).is_err());
    }
    // SecretString is redacted in Debug/Display.
    let secret = patrol_auth::SecretString::new("super-secret-token".to_string());
    assert!(!format!("{secret:?}").contains("super-secret-token"));
    assert!(!format!("{secret}").contains("super-secret-token"));
    assert!(format!("{secret:?}").contains("redacted"));
}

#[test]
fn pat_session_token_formats_hash_and_expiry_idle_predicates() {
    assert_eq!(SESSION_TTL_MS, 12 * 60 * 60 * 1000);
    assert_eq!(SESSION_IDLE_TIMEOUT_MS, 60 * 60 * 1000);
    assert_eq!(PAT_DEFAULT_TTL_MS, 90 * 24 * 60 * 60 * 1000);
    let a = generate_session_token().unwrap();
    let b = generate_session_token().unwrap();
    assert_ne!(a.expose(), b.expose());
    assert!(is_valid_session_token(a.expose()));
    assert!(!is_valid_session_token(""));
    assert!(!is_valid_session_token(&"A".repeat(64)));
    assert!(!is_valid_session_token(&"a".repeat(63)));
    let pat = generate_pat_token().unwrap();
    assert!(pat.expose().starts_with(PAT_PREFIX));
    assert_eq!(pat.expose().len(), PAT_PREFIX.len() + 64);
    assert!(is_valid_pat(pat.expose()));
    assert!(!is_valid_pat(&pat.expose().to_ascii_uppercase()));
    assert!(!is_valid_pat("patrol_pat_short"));
    assert!(!is_valid_pat(&format!("{PAT_PREFIX}{}", "g".repeat(64))));
    assert_ne!(hash_token("x"), "x");
    assert_eq!(hash_token("x").len(), 64);
    // Idle: exact 60 min expires; backwards clock does not regress.
    let created = 1_000_000;
    assert!(!session_idle_expired(
        created,
        None,
        created + SESSION_IDLE_TIMEOUT_MS - 1
    ));
    assert!(session_idle_expired(
        created,
        None,
        created + SESSION_IDLE_TIMEOUT_MS
    ));
    assert!(session_idle_expired(
        created,
        None,
        created + SESSION_IDLE_TIMEOUT_MS + 1
    ));
    assert!(!session_idle_expired(
        created,
        Some(created + 5000),
        created + 4000
    ));
    assert!(!token_expiry_expired(None, i64::MAX));
    assert!(!token_expiry_expired(Some(100), 99));
    assert!(token_expiry_expired(Some(100), 100));
    assert!(token_expiry_expired(Some(100), 101));
    assert!(session_idle_expired(i64::MIN, None, i64::MAX));
}

#[test]
fn admin_key_file_is_0600_single_link_32_bytes_and_rotation_invalidates_old_key() {
    let temp = TestDir::new();
    let state = temp.state_dir();
    let key1 = AdminKey::generate_in_state_dir(&state).expect("generate key");
    let path = state.join(ADMIN_KEY_FILENAME);
    let meta = fs::symlink_metadata(&path).expect("admin key metadata");
    assert!(meta.is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.len() as usize, ADMIN_KEY_BYTES);
    assert_eq!(meta.uid(), fs::symlink_metadata(&state).unwrap().uid());
    let bytes1 = fs::read(&path).unwrap();
    assert_eq!(bytes1.len(), 32);
    assert!(key1.verify_candidate(&bytes1));
    let mut wrong = bytes1.clone();
    wrong[0] ^= 0xff;
    assert!(!key1.verify_candidate(&wrong));
    assert!(!key1.verify_candidate(&bytes1[..31]));
    let rendered = format!("{key1:?}");
    assert!(rendered.contains("redacted"));
    assert!(!rendered.contains(&hex::encode(&bytes1)));
    let loaded1 = AdminKey::load_from_state_dir(&state).expect("load key");
    assert!(loaded1.verify_candidate(&bytes1));
    drop(key1);
    // New key on start replaces bytes and invalidates old key material.
    let key2 = AdminKey::generate_in_state_dir(&state).expect("rotate key");
    let bytes2 = fs::read(&path).unwrap();
    assert_ne!(bytes1, bytes2);
    assert!(key2.verify_candidate(&bytes2));
    assert!(!key2.verify_candidate(&bytes1));
    assert!(AdminKey::load_from_state_dir(&state)
        .unwrap()
        .verify_candidate(&bytes2));
    // File security negatives: symlink, loose mode, hardlink, wrong length, missing.
    let temp_bad = TestDir::new();
    let state_bad = temp_bad.state_dir();
    let target = temp_bad.path.join("target.key");
    fs::write(&target, [7u8; 32]).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&target, state_bad.join(ADMIN_KEY_FILENAME)).unwrap();
    assert!(AdminKey::load_from_state_dir(&state_bad).is_err());
    fs::remove_file(state_bad.join(ADMIN_KEY_FILENAME)).unwrap();
    let key_path = state_bad.join(ADMIN_KEY_FILENAME);
    fs::write(&key_path, [1u8; 32]).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(AdminKey::load_from_state_dir(&state_bad).is_err());
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    let hardlink = temp_bad.path.join("hard.key");
    fs::hard_link(&key_path, &hardlink).unwrap();
    assert!(AdminKey::load_from_state_dir(&state_bad).is_err());
    fs::remove_file(&hardlink).unwrap();
    fs::write(&key_path, [1u8; 31]).unwrap();
    assert!(AdminKey::load_from_state_dir(&state_bad).is_err());
    fs::remove_file(&key_path).unwrap();
    assert!(AdminKey::load_from_state_dir(&state_bad).is_err());
    // State dir that does not exist or is a file is rejected.
    assert!(AdminKey::generate_in_state_dir(&temp_bad.path.join("missing")).is_err());
    let file_path = temp_bad.path.join("not-dir");
    fs::write(&file_path, b"x").unwrap();
    assert!(AdminKey::generate_in_state_dir(&file_path).is_err());
    // Keep OpenOptions import used in this test's intent without warning.
    let _ = OpenOptions::new().read(true).mode(0o600);
}

#[test]
fn throttle_account_global_capacity_clock_back_and_audit_aggregation() {
    fn fail_attempt(throttle: &Throttle, key: &str, now: i64) {
        throttle
            .reserve(key, now)
            .expect("reserve")
            .confirm_failure();
    }
    let t0 = 5_000_000_i64;
    let throttle = Throttle::new();
    for _ in 0..5 {
        fail_attempt(&throttle, "alice", t0);
    }
    let block = throttle.reserve("alice", t0 + 1).expect_err("blocked");
    assert_eq!(block.scope, ThrottleScope::Account);
    assert_eq!(block.retry_after_ms, ACCOUNT_WINDOW_MS - 1);
    assert!(throttle.note_throttle_audit("alice", t0 + 1, ThrottleScope::Account));
    // Same block/window does not emit audit again and does not renew deadline.
    assert!(!throttle.note_throttle_audit("alice", t0 + 2, ThrottleScope::Account));
    let later = throttle
        .reserve("alice", t0 + 14 * 60 * 1000)
        .expect_err("still blocked");
    assert_eq!(later.retry_after_ms, 60 * 1000);
    // Other account not blocked by alice.
    throttle.reserve("bob", t0 + 1).expect("bob").release();
    // Window expiry releases.
    throttle
        .reserve("alice", t0 + ACCOUNT_WINDOW_MS)
        .expect("expired")
        .release();
    throttle.record_success("alice");
    // Clock back does not unblock early.
    let t1 = 9_000_000_i64;
    let throttle2 = Throttle::new();
    for _ in 0..5 {
        fail_attempt(&throttle2, "carol", t1);
    }
    let back = throttle2
        .reserve("carol", t1 - 500_000)
        .expect_err("monotonic");
    assert_eq!(back.scope, ThrottleScope::Account);
    assert_eq!(back.retry_after_ms, ACCOUNT_WINDOW_MS);
    // Global 60/min block and reset.
    let t2 = 12_000_000_i64;
    let throttle3 = Throttle::new();
    for index in 0..60 {
        fail_attempt(&throttle3, &format!("g-{index}"), t2);
    }
    let global = throttle3
        .reserve("g-new", t2 + 1000)
        .expect_err("global block");
    assert_eq!(global.scope, ThrottleScope::Global);
    assert_eq!(global.retry_after_ms, GLOBAL_WINDOW_MS - 1000);
    assert!(throttle3.note_throttle_audit("g-new", t2 + 1000, ThrottleScope::Global));
    assert!(!throttle3.note_throttle_audit("g-other", t2 + 1001, ThrottleScope::Global));
    throttle3
        .reserve("g-new", t2 + GLOBAL_WINDOW_MS)
        .expect("global reset")
        .release();
    // Full map: idle (zero-failure) entries are discarded for a new key; an active block is kept.
    let t3 = 15_000_000_i64;
    let throttle4 = Throttle::new();
    for _ in 0..5 {
        fail_attempt(&throttle4, "blocked", t3);
    }
    for index in 0..(patrol_auth::MAX_TRACKED_ACCOUNTS - 1) {
        let key = format!("idle-{index}");
        throttle4.reserve(&key, t3).expect("fill").release();
    }
    throttle4
        .reserve("brand-new", t3)
        .expect("idle entries discarded")
        .release();
    assert_eq!(
        throttle4.reserve("blocked", t3).expect_err("still").scope,
        ThrottleScope::Account
    );
}

#[test]
fn policy_system_principal_and_public_error_status_codes() {
    let system = Principal::system();
    assert_eq!(system.actor_kind(), ActorKind::System);
    assert!(authorize(&system, Action::Bootstrap, "repo").is_ok());
    assert!(authorize(&system, Action::RecoverAdmin, "repo").is_ok());
    for denied in [
        Action::Read,
        Action::Command,
        Action::Approve,
        Action::AdminUsers,
        Action::AdminSessions,
        Action::AdminTokens,
        Action::AdminConfig,
        Action::Logout,
        Action::ChangeOwnPassword,
        Action::ListOwnTokens,
        Action::RevokeOwnToken,
        Action::RevokeAllOwnTokens,
    ] {
        assert!(authorize(&system, denied, "repo").is_err(), "{denied:?}");
    }
    assert_eq!(AuthError::Forbidden.status_code(), 403);
    assert_eq!(AuthError::InvalidCredentials.status_code(), 401);
    assert_eq!(
        AuthError::Throttled { retry_after_ms: 1 }.status_code(),
        429
    );
    assert_eq!(AuthError::Validation("bad".to_string()).status_code(), 400);
    assert_eq!(AuthError::Crypto.status_code(), 500);
    // Store errors map to precise HTTP statuses instead of a blanket 500.
    assert_eq!(
        AuthError::Store(StoreError::NotFound("user".to_string())).status_code(),
        404
    );
    assert_eq!(
        AuthError::Store(StoreError::Validation("same role".to_string())).status_code(),
        400
    );
    assert_eq!(
        AuthError::Store(StoreError::Conflict("exists".to_string())).status_code(),
        409
    );
    assert_eq!(
        AuthError::Store(StoreError::Denied("forbidden".to_string())).status_code(),
        403
    );
    for unavailable in [
        StoreError::Locked,
        StoreError::Busy,
        StoreError::BackupBusy,
        StoreError::ReaderLimit { max: 4 },
        StoreError::WriterClosed,
    ] {
        assert_eq!(AuthError::Store(unavailable).status_code(), 503);
    }
    for internal in [
        StoreError::TransactionFailed,
        StoreError::WriterPanic,
        StoreError::Database("internal".to_string()),
        StoreError::Corrupt("internal".to_string()),
        StoreError::Io(std::io::Error::other("io")),
    ] {
        assert_eq!(AuthError::Store(internal).status_code(), 500);
    }
    // Complete table of CSRF requirements for web sessions over every closed Action variant.
    let all_actions = [
        Action::Read,
        Action::Command,
        Action::Approve,
        Action::AdminUsers,
        Action::AdminSessions,
        Action::AdminTokens,
        Action::AdminConfig,
        Action::Bootstrap,
        Action::RecoverAdmin,
        Action::Logout,
        Action::ChangeOwnPassword,
        Action::ListOwnTokens,
        Action::RevokeOwnToken,
        Action::RevokeAllOwnTokens,
    ];
    for action in all_actions {
        let expected = !matches!(action, Action::Read | Action::ListOwnTokens);
        assert_eq!(action.requires_web_csrf(), expected, "{action:?}");
    }
}
