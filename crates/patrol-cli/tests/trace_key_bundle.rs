//! R6.3.2 trace export key lifecycle through the CLI: bootstrap creates it (0600), doctor reports
//! ok/absent/invalid without bytes or paths, explicit rotation, bundle v3 carries it, a v2 bundle
//! restores without it, and every inconsistent trace key entry fails closed before the target
//! exists.

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use patrol_cli::{doctor, run, CliContext};
use serde_json::Value;
use support::*;

fn run_cli(args: &[&str], uid: u32) -> (Result<(), patrol_cli::CliError>, String) {
    let mut output = Vec::new();
    let mut answers = ["admin-password-123", "admin-password-123"].into_iter();
    let result = {
        let mut ctx = CliContext {
            euid: uid,
            tty: true,
            now: now_ms(),
            out: &mut output,
            prompt: &mut |_| Ok(answers.next().unwrap().to_string()),
        };
        run(args.iter().map(|s| s.to_string()).collect(), &mut ctx)
    };
    (result, String::from_utf8(output).expect("utf8"))
}

fn bootstrap(dir: &TestDir, state: &Path) -> u32 {
    let uid = dir.uid();
    let (result, _) = run_cli(
        &[
            "bootstrap",
            "--state-dir",
            state.to_str().unwrap(),
            "--username",
            "admin",
        ],
        uid,
    );
    assert!(result.is_ok(), "{result:?}");
    uid
}

fn doctor_line(state: &Path, uid: u32) -> String {
    let (result, out) = run_cli(&["doctor", "--state-dir", state.to_str().unwrap()], uid);
    let _ = result;
    out.lines()
        .find(|l| l.starts_with("trace_export_key:"))
        .unwrap_or_default()
        .to_string()
}

fn sha256_hex(bytes: &[u8]) -> String {
    patrol_store::sha256_hex(bytes)
}

fn restore(bundle: &Path, target: &Path, uid: u32) -> Result<(), patrol_cli::CliError> {
    run_cli(
        &[
            "restore",
            "--bundle",
            bundle.to_str().unwrap(),
            "--state-dir",
            target.to_str().unwrap(),
        ],
        uid,
    )
    .0
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    fs::set_permissions(to, fs::Permissions::from_mode(0o700)).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dest);
            continue;
        }
        fs::copy(entry.path(), &dest).unwrap();
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn manifest(bundle: &Path) -> Value {
    serde_json::from_slice(&fs::read(bundle.join("manifest.json")).unwrap()).unwrap()
}

fn write_manifest(bundle: &Path, value: &Value) {
    fs::write(
        bundle.join("manifest.json"),
        serde_json::to_vec_pretty(value).unwrap(),
    )
    .unwrap();
}

#[test]
fn bootstrap_doctor_and_explicit_rotation() {
    let dir = TestDir::new("trace-key-cli");
    let state = dir.path.join("state");
    let uid = bootstrap(&dir, &state);
    let key_path = state.join("trace_export.key");
    let meta = fs::metadata(&key_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.len(), 32);
    let original = fs::read(&key_path).unwrap();
    assert_ne!(original, fs::read(state.join("blind.key")).unwrap());
    let line = doctor_line(&state, uid);
    assert!(line.starts_with("trace_export_key: ok t1:"), "{line}");
    assert!(doctor::LOCAL_TRUSTED_LINES
        .iter()
        .any(|l| l.contains("trace_export.key")));
    // Re-running bootstrap-like init never regenerates silently.
    let (rotate, out) = run_cli(
        &[
            "trace-key",
            "rotate",
            "--state-dir",
            state.to_str().unwrap(),
        ],
        uid,
    );
    assert!(rotate.is_ok(), "{rotate:?}");
    assert!(out.starts_with("trace-key: rotated t1:"), "{out}");
    assert!(!out.contains(state.to_str().unwrap()));
    let rotated = fs::read(&key_path).unwrap();
    assert_ne!(rotated, original);
    assert_eq!(
        fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let new_line = doctor_line(&state, uid);
    assert_ne!(new_line, line, "doctor shows the new key id");
    assert!(out
        .trim_end()
        .ends_with(new_line.trim_start_matches("trace_export_key: ok ")));
    // Invalid states are reported fail-closed, never with key bytes or paths.
    // A loose mode fails the doctor's permission scan like any other secret file.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    let (loose, _) = run_cli(&["doctor", "--state-dir", state.to_str().unwrap()], uid);
    let loose_text = format!("{:?}", loose.unwrap_err());
    assert!(
        loose_text.contains("trace_export.key permissions must be 0600"),
        "{loose_text}"
    );
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&key_path, [0u8; 32]).unwrap();
    let invalid = doctor_line(&state, uid);
    assert!(
        invalid.starts_with("trace_export_key: invalid"),
        "{invalid}"
    );
    assert!(invalid.ends_with("(export disabled; fail-closed)"));
    assert!(!invalid.contains(state.to_str().unwrap()));
    fs::remove_file(&key_path).unwrap();
    assert_eq!(
        doctor_line(&state, uid),
        "trace_export_key: absent (export disabled until trace-key rotate)"
    );
    // Rotation recreates an absent key explicitly.
    let (rotate, _) = run_cli(
        &[
            "trace-key",
            "rotate",
            "--state-dir",
            state.to_str().unwrap(),
        ],
        uid,
    );
    assert!(rotate.is_ok());
    assert!(doctor_line(&state, uid).starts_with("trace_export_key: ok t1:"));
    // Missing state dir: refused, nothing created.
    let missing = dir.path.join("missing");
    let (rotate, _) = run_cli(
        &[
            "trace-key",
            "rotate",
            "--state-dir",
            missing.to_str().unwrap(),
        ],
        uid,
    );
    assert!(rotate.is_err());
    assert!(!missing.exists());
}

#[test]
fn bundle_v3_carries_key_and_v2_restores_without_it() {
    let dir = TestDir::new("trace-key-bundle");
    let source = dir.path.join("source");
    let uid = bootstrap(&dir, &source);
    let source_key = fs::read(source.join("trace_export.key")).unwrap();
    let bundle = dir.path.join("bundle");
    let (result, out) = run_cli(
        &[
            "backup",
            "--state-dir",
            source.to_str().unwrap(),
            "--destination",
            bundle.to_str().unwrap(),
        ],
        uid,
    );
    assert!(result.is_ok(), "{result:?}");
    assert!(
        !out.contains(&sha256_hex(&source_key)),
        "no key digest in output"
    );
    let m = manifest(&bundle);
    assert_eq!(m["format"], "patrol-bundle-v3");
    assert_eq!(m["trace_key"]["file"], "trace_export.key");
    assert_eq!(m["trace_key"]["size"], 32);
    assert_eq!(m["trace_key"]["sha256"], sha256_hex(&source_key));
    assert_eq!(
        fs::metadata(bundle.join("trace_export.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // v3 restore installs the identical key (same pseudonyms after restore), 0600.
    let restored = dir.path.join("restored");
    assert!(restore(&bundle, &restored, uid).is_ok());
    assert_eq!(
        fs::read(restored.join("trace_export.key")).unwrap(),
        source_key
    );
    assert_eq!(
        fs::metadata(restored.join("trace_export.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(doctor_line(&restored, uid).starts_with("trace_export_key: ok t1:"));

    // A v2 bundle (no trace_key field, no file) still restores: key absent → export disabled.
    let v2 = dir.path.join("bundle-v2");
    copy_dir(&bundle, &v2);
    fs::remove_file(v2.join("trace_export.key")).unwrap();
    let mut m2 = manifest(&v2);
    m2["format"] = Value::from("patrol-bundle-v2");
    m2.as_object_mut().unwrap().remove("trace_key");
    write_manifest(&v2, &m2);
    let from_v2 = dir.path.join("from-v2");
    assert!(
        restore(&v2, &from_v2, uid).is_ok(),
        "v2 bundles stay restorable"
    );
    assert!(!from_v2.join("trace_export.key").exists());
    assert_eq!(
        doctor_line(&from_v2, uid),
        "trace_export_key: absent (export disabled until trace-key rotate)"
    );

    // v3 with `trace_key: null` and no file also restores without a key.
    let null_ok = dir.path.join("bundle-null");
    copy_dir(&bundle, &null_ok);
    fs::remove_file(null_ok.join("trace_export.key")).unwrap();
    let mut mn = manifest(&null_ok);
    mn["trace_key"] = Value::Null;
    write_manifest(&null_ok, &mn);
    let from_null = dir.path.join("from-null");
    assert!(restore(&null_ok, &from_null, uid).is_ok());
    assert!(!from_null.join("trace_export.key").exists());
}

#[test]
fn inconsistent_trace_key_entries_fail_closed_before_target_exists() {
    let dir = TestDir::new("trace-key-tamper");
    let source = dir.path.join("source");
    let uid = bootstrap(&dir, &source);
    let bundle = dir.path.join("bundle");
    let (result, _) = run_cli(
        &[
            "backup",
            "--state-dir",
            source.to_str().unwrap(),
            "--destination",
            bundle.to_str().unwrap(),
        ],
        uid,
    );
    assert!(result.is_ok());
    let blind = fs::read(bundle.join("blind.key")).unwrap();
    type Mutation = Box<dyn Fn(&Path)>;
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "null-with-stray-file",
            Box::new(|b: &Path| {
                let mut m = manifest(b);
                m["trace_key"] = Value::Null;
                write_manifest(b, &m);
            }),
        ),
        (
            "v2-with-stray-file",
            Box::new(|b: &Path| {
                let mut m = manifest(b);
                m["format"] = Value::from("patrol-bundle-v2");
                m.as_object_mut().unwrap().remove("trace_key");
                write_manifest(b, &m);
            }),
        ),
        (
            "declared-but-missing",
            Box::new(|b: &Path| {
                fs::remove_file(b.join("trace_export.key")).unwrap();
            }),
        ),
        (
            "digest-mismatch",
            Box::new(|b: &Path| {
                fs::write(b.join("trace_export.key"), [7u8; 32]).unwrap();
            }),
        ),
        (
            "wrong-size",
            Box::new(|b: &Path| {
                let bytes = [7u8; 31];
                fs::write(b.join("trace_export.key"), bytes).unwrap();
                let mut m = manifest(b);
                m["trace_key"]["sha256"] = Value::from(sha256_hex(&bytes));
                m["trace_key"]["size"] = Value::from(31);
                write_manifest(b, &m);
            }),
        ),
        (
            "all-zero",
            Box::new(|b: &Path| {
                let bytes = [0u8; 32];
                fs::write(b.join("trace_export.key"), bytes).unwrap();
                let mut m = manifest(b);
                m["trace_key"]["sha256"] = Value::from(sha256_hex(&bytes));
                write_manifest(b, &m);
            }),
        ),
        ("equal-to-blind-key", {
            let blind = blind.clone();
            Box::new(move |b: &Path| {
                fs::write(b.join("trace_export.key"), &blind).unwrap();
                let mut m = manifest(b);
                m["trace_key"]["sha256"] = Value::from(sha256_hex(&blind));
                write_manifest(b, &m);
            })
        }),
        (
            "extra-field",
            Box::new(|b: &Path| {
                let mut m = manifest(b);
                m["trace_key"]["kid"] = Value::from("x");
                write_manifest(b, &m);
            }),
        ),
        (
            "wrong-file-name",
            Box::new(|b: &Path| {
                let mut m = manifest(b);
                m["trace_key"]["file"] = Value::from("../trace_export.key");
                write_manifest(b, &m);
            }),
        ),
        (
            "loose-mode",
            Box::new(|b: &Path| {
                fs::set_permissions(
                    b.join("trace_export.key"),
                    fs::Permissions::from_mode(0o644),
                )
                .unwrap();
            }),
        ),
    ];
    for (label, mutate) in cases {
        let copy = dir.path.join(format!("b-{label}"));
        copy_dir(&bundle, &copy);
        mutate(&copy);
        let target = dir.path.join(format!("t-{label}"));
        let result = restore(&copy, &target, uid);
        assert!(result.is_err(), "{label}: restore must fail closed");
        let text = format!("{:?}", result.unwrap_err());
        assert!(
            !text.contains(dir.path.to_str().unwrap()),
            "{label}: path leak {text}"
        );
        assert!(!target.exists(), "{label}: target must stay absent");
    }
}
