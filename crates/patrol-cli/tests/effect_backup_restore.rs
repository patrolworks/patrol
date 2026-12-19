mod support;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use patrol_cli::{run, CliContext};
use patrol_server::blind_key::BlindKey;
use patrol_store::effect::{
    decode_ledger, encode_origin, origin_artifact_id, OriginV2, StrictResolution, EFFECT_STRICT_V2,
};
use patrol_store::{
    ActorContext, ActorKind as StoreActorKind, AuditRecord, CardKind, CardState, ExecState,
    NewArtifact, NewCard, NewExecution, NewOutbox, Origin, OutboxStatus, Stage, Store, StoreConfig,
};
use support::*;

fn run_cli_quiet(args: &[String], uid: u32) -> (Result<(), patrol_cli::CliError>, String) {
    let mut output = Vec::new();
    let result = {
        let mut ctx = CliContext {
            euid: uid,
            tty: true,
            now: now_ms(),
            out: &mut output,
            prompt: &mut |_| Err(patrol_cli::CliError::Failed("no prompt".to_string())),
        };
        run(args.to_vec(), &mut ctx)
    };
    (result, String::from_utf8(output).expect("utf8"))
}

fn bootstrap_state(dir: &TestDir, state: &Path) -> u32 {
    let uid = dir.uid();
    let args: Vec<String> = [
        "bootstrap",
        "--state-dir",
        state.to_str().unwrap(),
        "--username",
        "admin",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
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
        run(args, &mut ctx)
    };
    assert!(result.is_ok(), "bootstrap failed: {result:?}");
    uid
}

fn system_actor() -> ActorContext {
    ActorContext::new("system", StoreActorKind::System, Origin::System)
}

fn admin_actor() -> ActorContext {
    ActorContext::new("u-admin", StoreActorKind::Human, Origin::Cli)
}

#[allow(clippy::too_many_arguments)]
fn create_strict_job(
    state: &Path,
    uid: u32,
    card_id: &str,
    card_key: &str,
    dispatch_key: &str,
    execution_id: &str,
    outbox_id: &str,
    now: i64,
) -> String {
    let key = BlindKey::load_from_state_dir(state, uid).unwrap();
    let plan = format!(
        "{{\"attempt\":1,\"bind_digest\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"dispatch_key\":\"{dispatch_key}\",\"execution_id\":\"{execution_id}\",\"generation\":1,\"outcome\":\"succeeded\",\"round\":1,\"schema\":\"patrol.spec.plan.v1\",\"stage\":\"spec\"}}"
    );
    let payload = format!(
        "{{\"schema\":\"patrol.spec.outbox.v1\",\"card_id\":\"{card_id}\",\"execution_id\":\"{execution_id}\",\"dispatch_key\":\"{dispatch_key}\"}}"
    );
    let origin = OriginV2 {
        effect_type: EFFECT_STRICT_V2.to_string(),
        dispatch_key: dispatch_key.to_string(),
        outbox_id: outbox_id.to_string(),
        execution_id: execution_id.to_string(),
        card_id: card_id.to_string(),
        snapshot_digest: patrol_store::sha256_hex(b"snap"),
        bind_digest: patrol_store::sha256_hex(b"bind"),
        payload_sha256: patrol_store::sha256_hex(payload.as_bytes()),
        expected_result_sha256: patrol_store::sha256_hex(plan.as_bytes()),
        expected_result: plan.clone().into_bytes(),
        kid: key.key_id(),
        key_version: "v1".to_string(),
    };
    let content = encode_origin(&origin).unwrap();
    let artifact = NewArtifact {
        id: origin_artifact_id(dispatch_key),
        execution_id: Some(execution_id.to_string()),
        card_id: card_id.to_string(),
        kind: "effect-origin-v2".to_string(),
        digest: patrol_store::sha256_hex(&content),
        content,
        metadata: "{}".to_string(),
    };
    let store = Store::open(StoreConfig::new(state), now).unwrap();
    let audit_seq = format!("{}-{}-{}", card_id, outbox_id, now);
    let card_id_owned = card_id.to_string();
    let card_key_owned = card_key.to_string();
    let dk = dispatch_key.to_string();
    let exec = execution_id.to_string();
    let out = outbox_id.to_string();
    let payload_owned = payload.clone();
    let audit = AuditRecord::new(format!("aud-card-{audit_seq}"), "card.create", "card", "ok");
    let exec_audit = AuditRecord::new(
        format!("aud-exec-{audit_seq}"),
        "execution.create",
        "execution",
        "ok",
    );
    let origin_audit = AuditRecord::new(
        format!("aud-origin-{audit_seq}"),
        "effect.origin",
        "outbox",
        "ok",
    );
    store
        .write(system_actor(), now, move |txn| {
            let mut card = NewCard::new(&card_id_owned, "repo", &card_key_owned, CardKind::Card);
            card.state = CardState::Running;
            card.stage = Some(Stage::Spec);
            card.workflow = Some("spec-multi-v1".to_string());
            card.payload = "{}".to_string();
            txn.create_card(&audit, card)?;
            txn.create_execution(
                &exec_audit,
                NewExecution {
                    id: exec.clone(),
                    card_id: card_id_owned.clone(),
                    stage: Stage::Spec,
                    slot: "A".to_string(),
                    harness: "fake-a".to_string(),
                    model: "fake".to_string(),
                    attempt: 1,
                    infra_retry: 0,
                    result_status: None,
                    candidate_sha: None,
                    state: ExecState::Intent,
                    dispatch_key: dk.clone(),
                },
            )?;
            txn.enqueue_strict_effect(
                &origin_audit,
                NewOutbox {
                    id: out,
                    dispatch_key: dk,
                    effect_type: EFFECT_STRICT_V2.to_string(),
                    payload: payload_owned,
                },
                artifact,
            )?;
            Ok(())
        })
        .unwrap();
    plan
}

fn write_ledger(state: &Path, dispatch_key: &str, bytes: &[u8]) -> PathBuf {
    let dir = state.join("fake-effects");
    if !dir.exists() {
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = dir.join(patrol_store::sha256_hex(dispatch_key.as_bytes()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    path
}

fn publish_job(
    state: &Path,
    outbox_id: &str,
    dispatch_key: &str,
    execution_id: &str,
    claim_id: &str,
    now: i64,
) -> PathBuf {
    let store = Store::open(StoreConfig::new(state), now).unwrap();
    let dk = dispatch_key.to_string();
    let dk2 = dk.clone();
    let out = outbox_id.to_string();
    let claim = claim_id.to_string();
    let expected = {
        let view = store.read_view().unwrap();
        let outbox = view.outbox_by_dispatch_key(dispatch_key).unwrap().unwrap();
        assert_eq!(outbox.id, outbox_id);
        let metas = view.artifacts_for_execution(execution_id).unwrap();
        let origin = metas.iter().find(|m| m.kind == "effect-origin-v2").unwrap();
        let bytes = view.artifact_content(&origin.id).unwrap().unwrap();
        let parsed = patrol_store::effect::decode_origin(&bytes).unwrap();
        parsed.expected_result_sha256
    };
    let ledger = store
        .write(system_actor(), now, move |txn| {
            txn.claim_strict_effect(
                &AuditRecord::new("aud-claim-test", "effect.claim", "outbox", "claimed"),
                &out,
                &claim,
                60_000,
            )?;
            txn.advance_strict_execution(
                &AuditRecord::new(
                    "aud-step-test-1",
                    "engine.execution",
                    "execution",
                    "provisioning",
                ),
                &dk,
                &claim,
                1,
                ExecState::Creating,
                ExecState::Provisioning,
            )?;
            txn.advance_strict_execution(
                &AuditRecord::new(
                    "aud-step-test-2",
                    "engine.execution",
                    "execution",
                    "running",
                ),
                &dk,
                &claim,
                1,
                ExecState::Provisioning,
                ExecState::Running,
            )?;
            txn.open_effect_window(
                &AuditRecord::new("aud-window-test", "effect.window_opened", "outbox", "open"),
                &dk,
                &claim,
                1,
                &expected,
            )?;
            txn.strict_ledger_bytes(&dk, &claim, 1)
        })
        .unwrap();
    let path = write_ledger(state, dispatch_key, &ledger);
    let _ = dk2;
    path
}

fn confirm_and_settle(state: &Path, outbox_id: &str, dispatch_key: &str, claim_id: &str, now: i64) {
    let store = Store::open(StoreConfig::new(state), now).unwrap();
    let dk = dispatch_key.to_string();
    let claim = claim_id.to_string();
    let out = outbox_id.to_string();
    store
        .write(system_actor(), now, move |txn| {
            let confirm = txn.confirm_strict_effect(
                &AuditRecord::new(
                    "aud-confirm-test",
                    "effect.confirmed",
                    "outbox",
                    "confirmed",
                ),
                &dk,
                &claim,
                1,
            )?;
            let _ = out;
            txn.settle_strict_execution_state(
                &AuditRecord::new(
                    "aud-settle-test",
                    "engine.execution.settle",
                    "execution",
                    "accepted",
                ),
                &dk,
                ExecState::Collecting,
                ExecState::Accepted,
                Some("succeeded"),
            )?;
            let _ = confirm;
            Ok(())
        })
        .unwrap();
}

fn backup_cmd(state: &Path, destination: &Path, uid: u32) -> String {
    let args: Vec<String> = [
        "backup",
        "--state-dir",
        state.to_str().unwrap(),
        "--destination",
        destination.to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (result, out) = run_cli_quiet(&args, uid);
    assert!(result.is_ok(), "backup failed: {result:?}");
    out
}

fn restore_cmd(bundle: &Path, state: &Path, uid: u32) -> String {
    let args: Vec<String> = [
        "restore",
        "--bundle",
        bundle.to_str().unwrap(),
        "--state-dir",
        state.to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (result, out) = run_cli_quiet(&args, uid);
    assert!(result.is_ok(), "restore failed: {result:?}");
    out
}

#[test]
fn backup_pre_effect_then_source_publish_then_restore_quarantines_and_blocks_retry() {
    let dir = TestDir::new("bundle-central");
    let source = dir.path.join("source");
    let uid = bootstrap_state(&dir, &source);
    let now = now_ms();
    let plan = create_strict_job(&source, uid, "card-1", "C1", "dk-1", "exec-1", "out-1", now);
    let bundle1 = dir.path.join("bundle1");
    let backup_out = backup_cmd(&source, &bundle1, uid);
    assert!(!backup_out.contains("source"));
    assert!(!backup_out.contains("bundle1"));
    let backup_json: serde_json::Value = serde_json::from_str(backup_out.trim()).unwrap();
    assert_eq!(backup_json["backup"], "ok");
    assert_eq!(backup_json["evidence"], 0);
    let manifest = bundle1.join("manifest.json");
    let meta = fs::symlink_metadata(&manifest).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let bundle_dir_meta = fs::symlink_metadata(&bundle1).unwrap();
    assert_eq!(bundle_dir_meta.permissions().mode() & 0o777, 0o700);

    // Source now opens the window, publishes exactly one final and settles done.
    let final_path = publish_job(&source, "out-1", "dk-1", "exec-1", "claim-1", now + 10);
    confirm_and_settle(&source, "out-1", "dk-1", "claim-1", now + 20);
    let source_store = Store::open(StoreConfig::new(&source), now + 30).unwrap();
    let source_view = source_store.read_view().unwrap();
    let source_outbox = source_view.outbox_by_dispatch_key("dk-1").unwrap().unwrap();
    assert_eq!(source_outbox.status, OutboxStatus::Done);
    assert_eq!(
        source_view
            .execution_by_dispatch_key("dk-1")
            .unwrap()
            .unwrap()
            .state,
        ExecState::Accepted
    );
    assert_eq!(
        fs::read_dir(source.join("fake-effects")).unwrap().count(),
        1
    );
    drop(source_view);
    drop(source_store);

    // Restore snapshot taken before the effect: target quarantines, zero publications, Retry 409.
    let target1 = dir.path.join("target1");
    let restore_out = restore_cmd(&bundle1, &target1, uid);
    assert!(!restore_out.contains("bundle1"));
    assert!(!restore_out.contains("target1"));
    let restore_json: serde_json::Value = serde_json::from_str(restore_out.trim()).unwrap();
    assert_eq!(restore_json["restore"], "ok");
    assert_eq!(restore_json["quarantined_outbox"], 1);
    let target_entries: std::collections::BTreeSet<String> = fs::read_dir(&target1)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    // R6.3.2: the v3 bundle carries the source trace_export.key (created by init).
    assert_eq!(
        target_entries,
        [
            "blind.key",
            "fake-effects",
            "patrol.db",
            "patrol.lock",
            "trace_export.key"
        ]
        .into_iter()
        .map(str::to_string)
        .collect()
    );
    let target_store = Store::open(StoreConfig::new(&target1), now + 100).unwrap();
    {
        let view = target_store.read_view().unwrap();
        let card = view.card_by_id("card-1").unwrap().unwrap();
        assert_eq!(card.state, CardState::Blocked);
        let outbox = view.outbox_by_dispatch_key("dk-1").unwrap().unwrap();
        assert_eq!(outbox.status, OutboxStatus::Uncertain);
        assert_eq!(outbox.result.as_deref(), Some("restore_quarantined"));
        assert_eq!(
            view.execution_by_dispatch_key("dk-1")
                .unwrap()
                .unwrap()
                .state,
            ExecState::Uncertain
        );
        assert_eq!(
            fs::read_dir(target1.join("fake-effects"))
                .map(|it| it.count())
                .unwrap_or(0),
            0
        );
        let audit = view.audit_entries().unwrap();
        assert!(audit
            .iter()
            .any(|e| e.action == "effect.restore.quarantine" && e.target_type == "installation"));
        assert!(audit
            .iter()
            .any(|e| e.action == "effect.restore.quarantine"
                && e.target_id.as_deref() == Some("out-1")));
    }
    // Admin Retry is rejected even with later time/new fence because the installation is restored.
    let dk = "dk-1".to_string();
    let retry = target_store.write(admin_actor(), now + 10_000, move |txn| {
        txn.resolve_strict_uncertain(
            &AuditRecord::new(
                "aud-retry-restore",
                "effect.resolve.retry",
                "outbox",
                "requeued",
            ),
            &dk,
            StrictResolution::Retry,
            "attempt after restore",
        )
    });
    assert!(matches!(retry, Err(patrol_store::StoreError::Conflict(_))));
    // New strict enqueues derived from restored history are also blocked.
    let restore_marker = target_store
        .read_view()
        .unwrap()
        .outbox_by_dispatch_key("dk-1")
        .unwrap()
        .unwrap();
    assert_eq!(restore_marker.status, OutboxStatus::Uncertain);
    drop(target_store);
    // Attempt a new strict enqueue in the restored target.
    let key = BlindKey::load_from_state_dir(&target1, uid).unwrap();
    let plan2 = "{\"outcome\":\"succeeded\"}".to_string();
    let payload2 = "{}".to_string();
    let origin2 = OriginV2 {
        effect_type: EFFECT_STRICT_V2.to_string(),
        dispatch_key: "dk-new".to_string(),
        outbox_id: "out-new".to_string(),
        execution_id: "exec-new".to_string(),
        card_id: "card-new".to_string(),
        snapshot_digest: patrol_store::sha256_hex(b"snap"),
        bind_digest: patrol_store::sha256_hex(b"bind"),
        payload_sha256: patrol_store::sha256_hex(payload2.as_bytes()),
        expected_result_sha256: patrol_store::sha256_hex(plan2.as_bytes()),
        expected_result: plan2.into_bytes(),
        kid: key.key_id(),
        key_version: "v1".to_string(),
    };
    let content2 = encode_origin(&origin2).unwrap();
    let artifact2 = NewArtifact {
        id: origin_artifact_id("dk-new"),
        execution_id: Some("exec-new".to_string()),
        card_id: "card-new".to_string(),
        kind: "effect-origin-v2".to_string(),
        digest: patrol_store::sha256_hex(&content2),
        content: content2,
        metadata: "{}".to_string(),
    };
    let target_store = Store::open(StoreConfig::new(&target1), now + 10_100).unwrap();
    let enq = target_store.write(system_actor(), now + 10_100, move |txn| {
        let mut card = NewCard::new("card-new", "repo", "CN", CardKind::Card);
        card.state = CardState::Running;
        card.stage = Some(Stage::Spec);
        card.workflow = Some("spec-multi-v1".to_string());
        txn.create_card(
            &AuditRecord::new("aud-card-new", "card.create", "card", "ok"),
            card,
        )?;
        txn.create_execution(
            &AuditRecord::new("aud-exec-new", "execution.create", "execution", "ok"),
            NewExecution {
                id: "exec-new".to_string(),
                card_id: "card-new".to_string(),
                stage: Stage::Spec,
                slot: "A".to_string(),
                harness: "fake-a".to_string(),
                model: "fake".to_string(),
                attempt: 1,
                infra_retry: 0,
                result_status: None,
                candidate_sha: None,
                state: ExecState::Intent,
                dispatch_key: "dk-new".to_string(),
            },
        )?;
        txn.enqueue_strict_effect(
            &AuditRecord::new("aud-origin-new", "effect.origin", "outbox", "ok"),
            NewOutbox {
                id: "out-new".to_string(),
                dispatch_key: "dk-new".to_string(),
                effect_type: EFFECT_STRICT_V2.to_string(),
                payload: payload2,
            },
            artifact2,
        )
    });
    assert!(matches!(enq, Err(patrol_store::StoreError::Conflict(_))));
    assert_eq!(
        fs::read_dir(source.join("fake-effects")).unwrap().count(),
        1,
        "source keeps its single published effect"
    );
    assert_eq!(
        decode_ledger(&fs::read(&final_path).unwrap())
            .unwrap()
            .dispatch_key,
        "dk-1"
    );
    let _ = plan;
}

#[test]
fn later_bundle_imports_valid_ledger_evidence_and_admin_done_never_republishes() {
    let dir = TestDir::new("bundle-later");
    let source = dir.path.join("source");
    let uid = bootstrap_state(&dir, &source);
    let now = now_ms();
    let _plan = create_strict_job(&source, uid, "card-1", "C1", "dk-1", "exec-1", "out-1", now);
    // Open window + write valid ledger, but leave outbox claimed/execution running (not settled).
    let source_final = publish_job(&source, "out-1", "dk-1", "exec-1", "claim-1", now + 10);
    let source_bytes = fs::read(&source_final).unwrap();
    let bundle = dir.path.join("bundle-later");
    let backup_out = backup_cmd(&source, &bundle, uid);
    let backup_json: serde_json::Value = serde_json::from_str(backup_out.trim()).unwrap();
    assert_eq!(backup_json["evidence"], 1);
    assert!(!backup_out.contains(&source_final.to_string_lossy().to_string()));

    let target = dir.path.join("target-later");
    let restore_out = restore_cmd(&bundle, &target, uid);
    let restore_json: serde_json::Value = serde_json::from_str(restore_out.trim()).unwrap();
    assert_eq!(restore_json["quarantined_outbox"], 1);
    let installed = target
        .join("fake-effects")
        .join(patrol_store::sha256_hex(b"dk-1"));
    assert_eq!(fs::read(&installed).unwrap(), source_bytes);
    let installed_meta = fs::symlink_metadata(&installed).unwrap();
    assert_eq!(installed_meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(installed_meta.nlink(), 1);
    let inode = installed_meta.ino();

    let target_store = Store::open(StoreConfig::new(&target), now + 100).unwrap();
    let dk = "dk-1".to_string();
    let confirm = target_store
        .write(admin_actor(), now + 200, move |txn| {
            txn.resolve_strict_uncertain(
                &AuditRecord::new(
                    "aud-done-evidence",
                    "effect.resolve.done",
                    "outbox",
                    "confirmed",
                ),
                &dk,
                StrictResolution::Done,
                "archival evidence imported by backup",
            )
        })
        .unwrap();
    assert_eq!(confirm.dispatch_key, "dk-1");
    assert!(confirm.result.contains("succeeded"));
    let view = target_store.read_view().unwrap();
    let outbox = view.outbox_by_dispatch_key("dk-1").unwrap().unwrap();
    assert_eq!(outbox.status, OutboxStatus::Done);
    assert_eq!(outbox.result.as_deref(), Some(confirm.result.as_str()));
    let after_meta = fs::symlink_metadata(&installed).unwrap();
    assert_eq!(
        after_meta.ino(),
        inode,
        "Done uses imported evidence, never publishes"
    );
    assert_eq!(fs::read(&installed).unwrap(), source_bytes);
    assert_eq!(
        fs::read_dir(target.join("fake-effects")).unwrap().count(),
        1
    );
    let audit = view.audit_entries().unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|e| e.action == "effect.resolve.done")
            .count(),
        1
    );
    assert_eq!(decode_ledger(&source_bytes).unwrap().dispatch_key, "dk-1");
}

#[test]
fn pre_enqueue_bundle_blocks_new_keys_and_manifest_tamper_fails_closed() {
    let dir = TestDir::new("bundle-preenq");
    let source = dir.path.join("source");
    let uid = bootstrap_state(&dir, &source);
    // Backup an empty (pre-enqueue) initialized state.
    let bundle = dir.path.join("bundle-empty");
    let backup_out = backup_cmd(&source, &bundle, uid);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(backup_out.trim()).unwrap()["evidence"],
        0
    );
    // Restored target blocks any new strict key derived later.
    let target = dir.path.join("target-empty");
    let _ = restore_cmd(&bundle, &target, uid);
    let key = BlindKey::load_from_state_dir(&target, uid).unwrap();
    let plan = "{\"outcome\":\"succeeded\"}".to_string();
    let payload = "{}".to_string();
    let origin = OriginV2 {
        effect_type: EFFECT_STRICT_V2.to_string(),
        dispatch_key: "dk-new".to_string(),
        outbox_id: "out-new".to_string(),
        execution_id: "exec-new".to_string(),
        card_id: "card-new".to_string(),
        snapshot_digest: patrol_store::sha256_hex(b"snap"),
        bind_digest: patrol_store::sha256_hex(b"bind"),
        payload_sha256: patrol_store::sha256_hex(payload.as_bytes()),
        expected_result_sha256: patrol_store::sha256_hex(plan.as_bytes()),
        expected_result: plan.into_bytes(),
        kid: key.key_id(),
        key_version: "v1".to_string(),
    };
    let content = encode_origin(&origin).unwrap();
    let artifact = NewArtifact {
        id: origin_artifact_id("dk-new"),
        execution_id: Some("exec-new".to_string()),
        card_id: "card-new".to_string(),
        kind: "effect-origin-v2".to_string(),
        digest: patrol_store::sha256_hex(&content),
        content,
        metadata: "{}".to_string(),
    };
    let store = Store::open(StoreConfig::new(&target), now_ms()).unwrap();
    let enq = store.write(system_actor(), now_ms(), move |txn| {
        let mut card = NewCard::new("card-new", "repo", "CN", CardKind::Card);
        card.state = CardState::Running;
        card.stage = Some(Stage::Spec);
        card.workflow = Some("spec-multi-v1".to_string());
        txn.create_card(
            &AuditRecord::new("aud-card-new", "card.create", "card", "ok"),
            card,
        )?;
        txn.create_execution(
            &AuditRecord::new("aud-exec-new", "execution.create", "execution", "ok"),
            NewExecution {
                id: "exec-new".to_string(),
                card_id: "card-new".to_string(),
                stage: Stage::Spec,
                slot: "A".to_string(),
                harness: "fake-a".to_string(),
                model: "fake".to_string(),
                attempt: 1,
                infra_retry: 0,
                result_status: None,
                candidate_sha: None,
                state: ExecState::Intent,
                dispatch_key: "dk-new".to_string(),
            },
        )?;
        txn.enqueue_strict_effect(
            &AuditRecord::new("aud-origin-new", "effect.origin", "outbox", "ok"),
            NewOutbox {
                id: "out-new".to_string(),
                dispatch_key: "dk-new".to_string(),
                effect_type: EFFECT_STRICT_V2.to_string(),
                payload,
            },
            artifact,
        )
    });
    assert!(matches!(enq, Err(patrol_store::StoreError::Conflict(_))));
    drop(store);

    // Manifest digest tamper fails closed and leaves target absent/untouched.
    let tampered = dir.path.join("bundle-tampered");
    fs::rename(&bundle, &tampered).unwrap();
    fs::write(tampered.join("blind.key"), [0u8; 32]).unwrap();
    let args: Vec<String> = [
        "restore",
        "--bundle",
        tampered.to_str().unwrap(),
        "--state-dir",
        dir.path.join("target-tampered").to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (result, _) = run_cli_quiet(&args, uid);
    assert!(result.is_err());
    assert!(!dir.path.join("target-tampered").exists());
}

#[test]
fn crash_before_publish_refuses_empty_boot_and_db_only_restore_is_fail_closed() {
    let dir = TestDir::new("bundle-crash");
    let source = dir.path.join("source");
    let uid = bootstrap_state(&dir, &source);
    let now = now_ms();
    let _plan = create_strict_job(&source, uid, "card-1", "C1", "dk-1", "exec-1", "out-1", now);
    let bundle = dir.path.join("bundle");
    let _ = backup_cmd(&source, &bundle, uid);
    let key = BlindKey::load_from_state_dir(&bundle, uid).unwrap();
    let input = patrol_store::BundleRestoreInput {
        database_file: bundle.join("patrol.db"),
        key_file: bundle.join("blind.key"),
        key_fingerprint: key.fingerprint(),
        key_id: key.key_id(),
        evidence_files: Vec::new(),
        trace_key_file: None,
    };
    // Crash after key install / marker but before DB publish: empty boot must be refused.
    let target_crash = dir.path.join("target-crash");
    let result = patrol_store::restore_bundle_with_hook(
        &input,
        &target_crash,
        now + 100,
        |phase, _target, _staging| {
            if phase == patrol_store::BundleRestorePhase::BeforeRename {
                Err(patrol_store::StoreError::RestoreFailed(
                    "simulated crash before rename".to_string(),
                ))
            } else {
                Ok(())
            }
        },
    );
    assert!(matches!(
        result,
        Err(patrol_store::StoreError::RestoreFailed(_))
    ));
    assert!(target_crash
        .join(patrol_store::RESTORE_PENDING_FILENAME)
        .exists());
    assert!(target_crash.join("blind.key").exists());
    assert!(!target_crash.join("patrol.db").exists());
    let refused = Store::open(StoreConfig::new(&target_crash), now + 101);
    assert!(
        matches!(refused, Err(patrol_store::StoreError::RestoreFailed(_))),
        "incomplete restore marker must refuse empty boot"
    );

    // Crash after rename: DB already contains quarantine and startup succeeds, clearing marker.
    let target_after = dir.path.join("target-after");
    let result = patrol_store::restore_bundle_with_hook(
        &input,
        &target_after,
        now + 100,
        |phase, _target, _staging| {
            if phase == patrol_store::BundleRestorePhase::AfterRename {
                Err(patrol_store::StoreError::RestoreFailed(
                    "simulated crash after rename".to_string(),
                ))
            } else {
                Ok(())
            }
        },
    );
    assert!(matches!(
        result,
        Err(patrol_store::StoreError::RestoreFailed(_))
    ));
    assert!(target_after.join("patrol.db").exists());
    assert!(target_after
        .join(patrol_store::RESTORE_PENDING_FILENAME)
        .exists());
    let store = Store::open(StoreConfig::new(&target_after), now + 200).unwrap();
    assert!(!target_after
        .join(patrol_store::RESTORE_PENDING_FILENAME)
        .exists());
    let view = store.read_view().unwrap();
    assert_eq!(
        view.outbox_by_dispatch_key("dk-1").unwrap().unwrap().status,
        OutboxStatus::Uncertain
    );
    assert_eq!(
        view.card_by_id("card-1").unwrap().unwrap().state,
        CardState::Blocked
    );
    drop(view);
    drop(store);

    // DB-only restore refuses snapshots carrying strict state before publishing.
    let target_dbonly = dir.path.join("target-dbonly");
    let db_only =
        patrol_store::restore_backup(&bundle.join("patrol.db"), &target_dbonly, now + 300);
    assert!(
        matches!(
            db_only,
            Err(patrol_store::StoreError::RestoreInvalidBackup(_))
        ),
        "strict backup requires bundle restore"
    );
    assert!(!target_dbonly.join("patrol.db").exists());

    // Legacy DB-only restore remains supported and records the global quarantine marker.
    let legacy_src = dir.path.join("legacy-src");
    let uid2 = bootstrap_state(&dir, &legacy_src);
    let legacy_db = dir.path.join("legacy.db");
    {
        let store = Store::open(StoreConfig::new(&legacy_src), now).unwrap();
        store
            .write(system_actor(), now, |txn| {
                let mut card = NewCard::new("legacy-card", "repo", "L1", CardKind::Card);
                card.state = CardState::Backlog;
                txn.create_card(
                    &AuditRecord::new("aud-legacy-card", "card.create", "card", "ok"),
                    card,
                )?;
                Ok(())
            })
            .unwrap();
        store.backup_to(&legacy_db).unwrap();
    }
    let legacy_target = dir.path.join("legacy-target");
    let report = patrol_store::restore_backup(&legacy_db, &legacy_target, now + 400).unwrap();
    assert_eq!(report.revoked_sessions, 0);
    assert_eq!(report.revoked_tokens, 0);
    let store = Store::open(StoreConfig::new(&legacy_target), now + 401).unwrap();
    let audit = store.read_view().unwrap().audit_entries().unwrap();
    assert!(audit
        .iter()
        .any(|e| e.action == "effect.restore.quarantine" && e.actor_id == "system"));
    assert_eq!(uid, uid2);
    let _ = decode_ledger(&[]).is_err();
}

fn backup_try(
    state: &Path,
    destination: &Path,
    uid: u32,
) -> (Result<(), patrol_cli::CliError>, String) {
    let args: Vec<String> = [
        "backup",
        "--state-dir",
        state.to_str().unwrap(),
        "--destination",
        destination.to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    run_cli_quiet(&args, uid)
}

#[test]
fn done_strict_bundle_rejects_missing_or_corrupt_evidence_and_backup_guards() {
    let dir = TestDir::new("bundle-evidence");
    let source = dir.path.join("source");
    let uid = bootstrap_state(&dir, &source);
    let now = now_ms();
    create_strict_job(&source, uid, "card-1", "C1", "dk-1", "exec-1", "out-1", now);
    let _ = publish_job(&source, "out-1", "dk-1", "exec-1", "claim-1", now + 10);
    confirm_and_settle(&source, "out-1", "dk-1", "claim-1", now + 20);
    let bundle = dir.path.join("bundle");
    let _ = backup_cmd(&source, &bundle, uid);
    let key = BlindKey::load_from_state_dir(&bundle, uid).unwrap();
    let name = patrol_store::sha256_hex(b"dk-1");
    let base_input = || patrol_store::BundleRestoreInput {
        database_file: bundle.join("patrol.db"),
        key_file: bundle.join("blind.key"),
        key_fingerprint: key.fingerprint(),
        key_id: key.key_id(),
        evidence_files: Vec::new(),
        trace_key_file: None,
    };
    let target_missing = dir.path.join("target-missing");
    let missing = patrol_store::restore_bundle(&base_input(), &target_missing, now + 100);
    assert!(
        matches!(
            missing,
            Err(patrol_store::StoreError::RestoreInvalidBackup(_))
        ),
        "done strict bundle without ledger evidence must fail closed"
    );
    assert!(!target_missing.join("patrol.db").exists());

    let corrupt_path = dir.path.join("corrupt-evidence");
    write_0600(&corrupt_path, "not-a-v2-ledger");
    let mut corrupt_input = base_input();
    corrupt_input.evidence_files = vec![(corrupt_path, name)];
    let target_corrupt = dir.path.join("target-corrupt");
    let corrupt = patrol_store::restore_bundle(&corrupt_input, &target_corrupt, now + 100);
    assert!(
        matches!(
            corrupt,
            Err(patrol_store::StoreError::RestoreInvalidBackup(_))
        ),
        "done strict bundle with corrupt ledger must fail closed"
    );
    assert!(!target_corrupt.join("patrol.db").exists());

    // Destination guards: existing, symlink, inside source, and source lock held.
    let existing = dir.path.join("existing-dest");
    write_0600(&existing, "x");
    let (res, out) = backup_try(&source, &existing, uid);
    assert!(res.is_err());
    assert!(!out.contains(&source.to_string_lossy().to_string()));
    let link = dir.path.join("symlink-dest");
    std::os::unix::fs::symlink(dir.path.join("nowhere"), &link).unwrap();
    assert!(backup_try(&source, &link, uid).0.is_err());
    let inside = source.join("backup-inside");
    assert!(backup_try(&source, &inside, uid).0.is_err());
    let hold = Store::open(StoreConfig::new(&source), now + 50).unwrap();
    let locked_dest = dir.path.join("locked-dest");
    let (locked_result, locked_out) = backup_try(&source, &locked_dest, uid);
    assert!(locked_result.is_err());
    assert!(!locked_out.contains("blind.key"));
    assert!(!locked_dest.exists());
    drop(hold);
}

#[test]
fn cli_admin_outbox_show_lists_sanitized_refs_after_reveal_and_resolve_has_no_target() {
    let dir = TestDir::new("cli-outbox-show");
    let state = dir.state();
    seed_users(&state);
    let daemon = Daemon::start(&state);
    let fx = fixture(&daemon);
    let addr = daemon.addr;
    let body = r#"{"request_id":"add-cli-outbox","repo":"repo","key":"CLI1","title":"T","workflow":"spec-multi-v1","payload":{"fixture":{"outcome":{"A":"succeeded","B":"succeeded","C":"succeeded"},"review_outcome":{"A":"scored","B":"scored","C":"scored"},"scores":{"A":3,"B":4,"C":3},"review_mode":"fake-auto"}}}"#;
    let add = post_json(addr, &fx.admin_pat, "/api/cards", body);
    assert_eq!(add.status, 200, "{}", add.body_text());
    let add_json = add.json();
    let card_id = add_json["card"]["id"].as_str().unwrap().to_string();
    let token = add_json["version_token"].as_str().unwrap().to_string();
    let start = post_json(
        addr,
        &fx.admin_pat,
        &format!("/api/cards/{card_id}/start"),
        &format!(r#"{{"request_id":"start-cli-outbox","expected_version_token":"{token}"}}"#),
    );
    assert_eq!(start.status, 200, "{}", start.body_text());
    let _ = wait_card_state(addr, &fx.admin_pat, &card_id, "awaiting-approval");
    let pat_file = dir.path.join("admin.pat");
    write_0600(&pat_file, &format!("{}\n", fx.admin_pat));
    let key_file = dir.path.join("admin.key");
    fs::copy(state.join("admin.key"), &key_file).unwrap();
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    let uid = dir.uid();
    let args: Vec<String> = [
        "admin",
        "outbox",
        "show",
        "--url",
        &daemon.url,
        "--token-file",
        pat_file.to_str().unwrap(),
        "--admin-key-file",
        key_file.to_str().unwrap(),
        "--card-id",
        &card_id,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (result, out) = run_cli_quiet(&args, uid);
    assert!(result.is_ok(), "admin outbox show failed: {result:?}");
    let shown: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(shown["blind"], false);
    assert_eq!(shown["requires_resolution"], false);
    let items = shown["items"].as_array().unwrap();
    assert_eq!(items.len(), 6);
    for item in items {
        let r = item["effect_ref"].as_str().unwrap();
        assert!(r.starts_with("e-") && r.len() == 18);
        assert_eq!(item["status"], "done");
    }
    for canary in ["exec_", "out_", "dispatch", "patrol-spec-effect", "outbox"] {
        assert!(!out.contains(canary), "{canary} leaked: {out}");
    }
    // Resolve has nothing uncertain; closed 409 evidence_insufficient with no target internals.
    let resolve_args: Vec<String> = [
        "admin",
        "outbox",
        "resolve",
        "--url",
        &daemon.url,
        "--token-file",
        pat_file.to_str().unwrap(),
        "--admin-key-file",
        key_file.to_str().unwrap(),
        "--card-id",
        &card_id,
        "--expected-version",
        "0",
        "--resolution",
        "done",
        "--reason",
        "no uncertain effect exists",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (resolve_result, resolve_out) = run_cli_quiet(&resolve_args, uid);
    assert!(resolve_result.is_err());
    assert!(!resolve_out.contains("exec_"));
    let mut daemon = daemon;
    let _ = daemon.terminate_graceful();
}

#[test]
fn bundle_backup_restore_rotates_stream_epoch_and_preserves_card_events() {
    let dir = TestDir::new("bundle-epoch");
    let source = dir.path.join("source");
    let uid = bootstrap_state(&dir, &source);
    let now = now_ms();
    let source_epoch = {
        let store = Store::open(StoreConfig::new(&source), now).unwrap();
        let epoch = store.read_view().unwrap().stream_epoch().unwrap();
        store
            .write(system_actor(), now + 1, move |txn| {
                let audit = AuditRecord::new("aud-bundle-epoch-card", "card.create", "card", "ok");
                let mut card = NewCard::new("card-epoch", "repo-e", "EPOCH1", CardKind::Card);
                card.title = "Epoch".to_string();
                card.version = 0;
                txn.create_card(&audit, card)
            })
            .unwrap();
        let view = store.read_view().unwrap();
        assert_eq!(view.events_after(0, Some("repo-e"), 10).unwrap().len(), 1);
        epoch
    };
    let bundle = dir.path.join("bundle-epoch");
    let backup_out = backup_cmd(&source, &bundle, uid);
    assert!(backup_out.contains("\"backup\":\"ok\"") || backup_out.contains("\"backup\": \"ok\""));
    let restored = dir.path.join("restored");
    let restore_out = restore_cmd(&bundle, &restored, uid);
    assert!(
        restore_out.contains("\"restore\":\"ok\"") || restore_out.contains("\"restore\": \"ok\"")
    );
    let store = Store::open(StoreConfig::new(&restored), now + 2).unwrap();
    let restored_epoch = store.read_view().unwrap().stream_epoch().unwrap();
    assert_ne!(
        restored_epoch, source_epoch,
        "restore must rotate stream epoch"
    );
    assert_ne!(restored_epoch, [0u8; 16]);
    let rows: Vec<_> = store
        .read_view()
        .unwrap()
        .events_after(0, Some("repo-e"), 10)
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].card_id, "card-epoch");
    assert_eq!(rows[0].version, 0);
}
