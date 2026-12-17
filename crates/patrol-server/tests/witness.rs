//! External tests for the atomic create-only fake-effects witness.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_server::hooks::NoopHooks;
use patrol_server::witness::{
    EffectWitness, PublishOutcome, WitnessError, WitnessRecord, WitnessState,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    root: PathBuf,
    state: PathBuf,
    uid: u32,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "patrol-witness-{label}-{}-{counter}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let state = root.join("state");
        DirBuilder::new().mode(0o700).create(&state).unwrap();
        let uid = fs::symlink_metadata(&state).unwrap().uid();
        Self { root, state, uid }
    }

    fn witness(&self) -> EffectWitness {
        EffectWitness::new(&self.state, self.uid)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn witness_absent_valid_indeterminate_and_create_only_existing() {
    let dir = TestDir::new("classify");
    let witness = dir.witness();
    let key = "card_abc:spec:a0:fake";
    assert_eq!(witness.classify(key), WitnessState::Absent);
    // A residual temp never counts as an effect.
    let effects = dir.state.join("fake-effects");
    DirBuilder::new().mode(0o700).create(&effects).unwrap();
    let temp = effects.join(".tmp-1-dead");
    fs::write(&temp, b"partial").unwrap();
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(witness.classify(key), WitnessState::Absent);
    assert_eq!(witness.cleanup_temps().unwrap(), 1);
    assert_eq!(witness.classify(key), WitnessState::Absent);

    let published = witness
        .publish(key, "exec_1", "fake:accepted:result", &NoopHooks)
        .unwrap();
    let record = match published {
        PublishOutcome::Published(record) => record,
        other => panic!("unexpected publish outcome {other:?}"),
    };
    assert_eq!(record.dispatch_key, key);
    assert_eq!(record.execution_id, "exec_1");
    assert_eq!(record.result, "fake:accepted:result");
    assert_eq!(
        record.result_sha256,
        patrol_store::sha256_hex(b"fake:accepted:result")
    );
    assert_eq!(witness.classify(key), WitnessState::Valid(record.clone()));
    let final_path = witness.final_path(key);
    let meta = fs::symlink_metadata(&final_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.uid(), dir.uid);
    // No temp left behind and final is never rewritten: second publish sees existing valid.
    let names: Vec<_> = fs::read_dir(&effects)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names, vec![patrol_store::sha256_hex(key.as_bytes())]);
    let before = fs::read(&final_path).unwrap();
    let again = witness
        .publish(key, "exec_1", "fake:accepted:result", &NoopHooks)
        .unwrap();
    assert_eq!(again, PublishOutcome::ExistingValid(record));
    assert_eq!(fs::read(&final_path).unwrap(), before);
    assert_eq!(fs::symlink_metadata(&final_path).unwrap().nlink(), 1);

    // Corrupt final (truncated/checksum mismatch) -> Indeterminate, never Absent; publish does
    // not overwrite or create a second effect.
    OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&final_path)
        .unwrap()
        .write_all(b"corrupt")
        .unwrap();
    assert_eq!(witness.classify(key), WitnessState::Indeterminate);
    assert_eq!(
        witness
            .publish(key, "exec_1", "fake:accepted:result", &NoopHooks)
            .unwrap(),
        PublishOutcome::Indeterminate
    );
    assert_eq!(fs::read(&final_path).unwrap(), b"corrupt");
    // Wrong dispatch key or nlink>1 or mode!=0600 also Indeterminate.
    fs::write(&final_path, &before).unwrap();
    fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600)).unwrap();
    let other_final = witness.final_path("other:key");
    fs::copy(&final_path, &other_final).unwrap();
    fs::set_permissions(&other_final, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(witness.classify("other:key"), WitnessState::Indeterminate);
    fs::remove_file(&other_final).unwrap();
    let hard = dir.root.join("hard");
    fs::hard_link(&final_path, &hard).unwrap();
    assert_eq!(witness.classify(key), WitnessState::Indeterminate);
    fs::remove_file(&hard).unwrap();
    fs::set_permissions(&final_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(witness.classify(key), WitnessState::Indeterminate);
}

#[test]
fn witness_rejects_symlink_directory_and_final_and_obeys_directory_modes() {
    let dir = TestDir::new("symlink");
    let witness = dir.witness();
    let key = "card_x:spec:a0:fake";
    // Symlink final path -> Indeterminate and publish never follows/replaces it.
    let effects = dir.state.join("fake-effects");
    DirBuilder::new().mode(0o700).create(&effects).unwrap();
    let target = dir.root.join("target");
    fs::write(&target, b"secret").unwrap();
    let final_path = witness.final_path(key);
    std::os::unix::fs::symlink(&target, &final_path).unwrap();
    assert_eq!(witness.classify(key), WitnessState::Indeterminate);
    assert_eq!(
        witness.publish(key, "exec", "result", &NoopHooks).unwrap(),
        PublishOutcome::Indeterminate
    );
    assert_eq!(fs::read(&target).unwrap(), b"secret");
    assert!(fs::symlink_metadata(&final_path)
        .unwrap()
        .file_type()
        .is_symlink());
    fs::remove_file(&final_path).unwrap();
    // Loose fake-effects dir mode rejected.
    fs::set_permissions(&effects, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        witness.publish(key, "exec", "result", &NoopHooks),
        Err(WitnessError::InvalidDirectory)
    ));
    assert_eq!(witness.classify(key), WitnessState::Indeterminate);
    // Symlink fake-effects dir rejected.
    fs::remove_dir(&effects).unwrap();
    let other = dir.root.join("other-effects");
    DirBuilder::new().mode(0o700).create(&other).unwrap();
    std::os::unix::fs::symlink(&other, &effects).unwrap();
    assert!(matches!(
        witness.publish(key, "exec", "result", &NoopHooks),
        Err(WitnessError::InvalidDirectory)
    ));
    assert_eq!(witness.classify(key), WitnessState::Indeterminate);
    assert!(matches!(
        witness.cleanup_temps(),
        Err(WitnessError::InvalidDirectory)
    ));
}

#[test]
fn witness_record_validation_rejects_tampered_fields_and_unknown_fields() {
    let record = WitnessRecord::new("dk", "exec", "result");
    assert!(record.is_valid_for("dk"));
    assert!(!record.is_valid_for("other"));
    let mut tampered = record.clone();
    tampered.result.push('x');
    assert!(!tampered.is_valid_for("dk"));
    let mut tampered = record.clone();
    tampered.checksum = "0".repeat(64);
    assert!(!tampered.is_valid_for("dk"));
    let mut tampered = record.clone();
    tampered.result_sha256 = "0".repeat(64);
    assert!(!tampered.is_valid_for("dk"));
    let mut tampered = record.clone();
    tampered.magic = "other".to_string();
    assert!(!tampered.is_valid_for("dk"));
    let mut tampered = record.clone();
    tampered.version = 2;
    assert!(!tampered.is_valid_for("dk"));
    let json = serde_json::to_value(&record).unwrap();
    let mut object = json.as_object().unwrap().clone();
    object.insert("extra".to_string(), serde_json::Value::Bool(true));
    let bytes = serde_json::to_vec(&serde_json::Value::Object(object)).unwrap();
    let dir = TestDir::new("record-extra");
    let witness = dir.witness();
    let effects = dir.state.join("fake-effects");
    DirBuilder::new().mode(0o700).create(&effects).unwrap();
    let final_path = witness.final_path("dk");
    fs::write(&final_path, bytes).unwrap();
    fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(witness.classify("dk"), WitnessState::Indeterminate);
}
