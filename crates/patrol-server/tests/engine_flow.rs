mod support;

use std::fs::DirBuilder;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use patrol_server::hooks::{EngineCheckpoint, EngineHooks, HookAction};
use patrol_server::{start, ServerConfig};
use patrol_store::{ExecState, OutboxStatus, Store, StoreConfig};
use support::*;

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn bearer(pat: &str) -> String {
    format!("Bearer {pat}")
}

fn post_json(addr: std::net::SocketAddr, pat: &str, path: &str, body: &str) -> HttpResponse {
    let auth = bearer(pat);
    request(
        addr,
        "POST",
        path,
        &[("Authorization", auth.as_str())],
        Some(body),
    )
}

fn get_json(addr: std::net::SocketAddr, pat: &str, path: &str) -> HttpResponse {
    let auth = bearer(pat);
    request(
        addr,
        "GET",
        path,
        &[
            ("Authorization", auth.as_str()),
            ("Content-Type", "application/json"),
        ],
        None,
    )
}

fn add_card(
    addr: std::net::SocketAddr,
    pat: &str,
    request_id: &str,
    key: &str,
    payload: Option<&str>,
) -> String {
    let body = match payload {
        Some(payload) => format!(
            r#"{{"request_id":"{request_id}","repo":"repo","key":"{key}","title":"T","payload":{payload}}}"#
        ),
        None => {
            format!(r#"{{"request_id":"{request_id}","repo":"repo","key":"{key}","title":"T"}}"#)
        }
    };
    let response = post_json(addr, pat, "/api/cards", &body);
    assert_eq!(response.status, 200, "{}", response.body_text());
    response.json()["card"]["id"].as_str().unwrap().to_string()
}

fn wait_card_state(
    addr: std::net::SocketAddr,
    pat: &str,
    card_id: &str,
    state: &str,
) -> HttpResponse {
    let started = Instant::now();
    loop {
        let show = get_json(addr, pat, &format!("/api/cards/{card_id}"));
        if show.status == 200 && show.json()["card"]["state"] == state {
            return show;
        }
        if started.elapsed() > Duration::from_secs(10) {
            panic!("timed out waiting for state {state}: {}", show.body_text());
        }
        std::thread::yield_now();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PausePoint {
    Checkpoint(EngineCheckpoint),
    WitnessMidWrite,
    WitnessBeforeLink,
    WitnessAfterLink,
}

struct PauseHooks {
    point: PausePoint,
    pause_on_hit: usize,
    hits: Mutex<usize>,
    entered: Arc<(Mutex<bool>, Condvar)>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

impl PauseHooks {
    fn new(point: PausePoint) -> Self {
        Self::nth(point, 1)
    }

    /// Pause only on the N-th hit of `point` (1-based); earlier hits continue immediately.
    fn nth(point: PausePoint, pause_on_hit: usize) -> Self {
        Self {
            point,
            pause_on_hit: pause_on_hit.max(1),
            hits: Mutex::new(0),
            entered: Arc::new((Mutex::new(false), Condvar::new())),
            release: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn wait_entered(&self) {
        let (lock, condvar) = &*self.entered;
        let started = Instant::now();
        let mut entered = lock.lock().unwrap_or_else(|p| p.into_inner());
        while !*entered {
            let remaining = Duration::from_secs(10).saturating_sub(started.elapsed());
            if remaining.is_zero() {
                panic!("hook point {:?} not reached", self.point);
            }
            let (next, _) = condvar
                .wait_timeout(entered, remaining)
                .unwrap_or_else(|p| p.into_inner());
            entered = next;
        }
    }

    fn release(&self) {
        let (lock, condvar) = &*self.release;
        let mut released = lock.lock().unwrap_or_else(|p| p.into_inner());
        *released = true;
        condvar.notify_all();
    }

    fn hit(&self, point: PausePoint) -> HookAction {
        if self.point == point {
            {
                let mut hits = self.hits.lock().unwrap_or_else(|p| p.into_inner());
                *hits += 1;
                if *hits < self.pause_on_hit {
                    return HookAction::Continue;
                }
            }
            let (lock, condvar) = &*self.entered;
            let mut entered = lock.lock().unwrap_or_else(|p| p.into_inner());
            *entered = true;
            condvar.notify_all();
            drop(entered);
            let (lock, condvar) = &*self.release;
            let mut released = lock.lock().unwrap_or_else(|p| p.into_inner());
            let deadline = Instant::now() + Duration::from_secs(10);
            while !*released {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let (next, _) = condvar
                    .wait_timeout(released, remaining)
                    .unwrap_or_else(|p| p.into_inner());
                released = next;
            }
        }
        HookAction::Continue
    }
}

impl EngineHooks for PauseHooks {
    fn checkpoint(&self, point: EngineCheckpoint) -> HookAction {
        self.hit(PausePoint::Checkpoint(point))
    }
    fn witness_mid_write(&self, _temp: &Path, _final_path: &Path) -> HookAction {
        self.hit(PausePoint::WitnessMidWrite)
    }
    fn witness_before_link(&self, _temp: &Path, _final_path: &Path) -> HookAction {
        self.hit(PausePoint::WitnessBeforeLink)
    }
    fn witness_after_link(&self, _temp: &Path, _final_path: &Path) -> HookAction {
        self.hit(PausePoint::WitnessAfterLink)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WitnessPoint {
    MidWrite,
    BeforeLink,
    AfterLink,
}

struct AbortHooks {
    checkpoints: Vec<EngineCheckpoint>,
    witness: Option<WitnessPoint>,
    corrupt_after_link: bool,
    entered: Arc<(Mutex<bool>, Condvar)>,
}

impl AbortHooks {
    fn new() -> Self {
        Self {
            checkpoints: Vec::new(),
            witness: None,
            corrupt_after_link: false,
            entered: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn checkpoint(mut self, point: EngineCheckpoint) -> Self {
        self.checkpoints.push(point);
        self
    }

    fn witness(mut self, point: WitnessPoint) -> Self {
        self.witness = Some(point);
        self
    }

    fn corrupt_after_link(mut self) -> Self {
        self.corrupt_after_link = true;
        self
    }

    fn signal(&self) {
        let (lock, condvar) = &*self.entered;
        let mut entered = lock.lock().unwrap_or_else(|p| p.into_inner());
        *entered = true;
        condvar.notify_all();
    }

    fn wait_entered(&self) {
        let (lock, condvar) = &*self.entered;
        let started = Instant::now();
        let mut entered = lock.lock().unwrap_or_else(|p| p.into_inner());
        while !*entered {
            let remaining = Duration::from_secs(10).saturating_sub(started.elapsed());
            if remaining.is_zero() {
                panic!("abort hook point not reached");
            }
            let (next, _) = condvar
                .wait_timeout(entered, remaining)
                .unwrap_or_else(|p| p.into_inner());
            entered = next;
        }
    }
}

impl EngineHooks for AbortHooks {
    fn checkpoint(&self, point: EngineCheckpoint) -> HookAction {
        if self.checkpoints.contains(&point) {
            self.signal();
            return HookAction::Abort;
        }
        HookAction::Continue
    }

    fn witness_mid_write(&self, _temp: &Path, _final_path: &Path) -> HookAction {
        if self.witness == Some(WitnessPoint::MidWrite) {
            self.signal();
            return HookAction::Abort;
        }
        HookAction::Continue
    }

    fn witness_before_link(&self, _temp: &Path, _final_path: &Path) -> HookAction {
        if self.witness == Some(WitnessPoint::BeforeLink) {
            self.signal();
            return HookAction::Abort;
        }
        HookAction::Continue
    }

    fn witness_after_link(&self, _temp: &Path, final_path: &Path) -> HookAction {
        if self.witness == Some(WitnessPoint::AfterLink) {
            if self.corrupt_after_link {
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(final_path)
                    .and_then(|mut file| std::io::Write::write_all(&mut file, b"corrupt"));
            }
            self.signal();
            return HookAction::Abort;
        }
        HookAction::Continue
    }
}

#[test]
fn accepted_flow_replay_approve_self_other_and_viewer_denied() {
    run_async(async {
        let dir = TestDir::new("engine-accepted");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let operator = pat_for(addr, "operator", "operator-password-123");
        let viewer = pat_for(addr, "viewer", "viewer-password-123");
        let card_id = add_card(addr, &admin, "add-a", "A", None);

        // Viewer cannot start/stop/retry/approve (all 403).
        let viewer_start = post_json(
            addr,
            &viewer,
            &format!("/api/cards/{card_id}/start"),
            r#"{"request_id":"v-start","expected_version":0}"#,
        );
        assert_eq!(viewer_start.status, 403, "{}", viewer_start.body_text());
        let viewer_stop = post_json(
            addr,
            &viewer,
            &format!("/api/cards/{card_id}/stop"),
            r#"{"request_id":"v-stop","expected_version":0}"#,
        );
        assert_eq!(viewer_stop.status, 403);
        let viewer_retry = post_json(
            addr,
            &viewer,
            &format!("/api/cards/{card_id}/retry"),
            r#"{"request_id":"v-retry","expected_version":0}"#,
        );
        assert_eq!(viewer_retry.status, 403);

        let start_body = r#"{"request_id":"start-a","expected_version":0}"#;
        let started = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            start_body,
        );
        assert_eq!(started.status, 200, "{}", started.body_text());
        let started_json = started.json();
        assert_eq!(started_json["card"]["state"], "running");
        assert_eq!(started_json["card"]["stage"], "spec");
        assert_eq!(started_json["card"]["attempt"], 0);
        assert_eq!(started_json["card"]["version"], 1);
        assert_eq!(started_json["execution"]["state"], "intent");
        assert_eq!(started_json["execution"]["harness"], "fake");
        assert_eq!(started_json["execution"]["model"], "fake");
        assert_eq!(started_json["execution"]["slot"], "fake");
        assert_eq!(started_json["execution"]["stage"], "spec");
        assert_eq!(
            started_json["dispatch_key"],
            format!("{card_id}:spec:a0:fake")
        );
        let execution_id = started_json["execution_id"].as_str().unwrap().to_string();
        let dispatch_key = started_json["dispatch_key"].as_str().unwrap().to_string();

        let awaiting = wait_card_state(addr, &admin, &card_id, "awaiting-approval");
        let awaiting_json = awaiting.json();
        assert_eq!(awaiting_json["card"]["version"], 2);
        assert_eq!(awaiting_json["card"]["stage"], "spec");
        let executions = awaiting_json["executions"].as_array().unwrap();
        assert_eq!(executions.len(), 1);
        assert_eq!(executions[0]["id"], execution_id.as_str());
        assert_eq!(executions[0]["state"], "accepted");
        assert_eq!(executions[0]["dispatch_key"], dispatch_key.as_str());
        let selection_id = awaiting_json["selection_id"].as_str().unwrap().to_string();
        let digest = awaiting_json["digest"].as_str().unwrap().to_string();
        let revision = awaiting_json["revision"].as_str().unwrap().to_string();
        assert_eq!(revision, dispatch_key);
        assert_eq!(digest.len(), 64);

        // Start replay after the card advanced returns the stored result/IDs, no second execution.
        let replay = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            start_body,
        );
        assert_eq!(replay.status, 200, "{}", replay.body_text());
        assert_eq!(replay.body_text(), started.body_text());
        let after_replay = get_json(addr, &admin, &format!("/api/cards/{card_id}"));
        assert_eq!(after_replay.json()["card"]["version"], 2);
        assert_eq!(
            after_replay.json()["executions"].as_array().unwrap().len(),
            1
        );

        // Start with same request_id but divergent expected_version -> request_mismatch.
        let mismatch = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            r#"{"request_id":"start-a","expected_version":1}"#,
        );
        assert_eq!(mismatch.status, 409, "{}", mismatch.body_text());
        assert_eq!(mismatch.json()["error"]["code"], "request_mismatch");
        assert!(mismatch.json().get("card").is_none());

        // Version mismatch has closed code + current card snapshot.
        let wrong_version = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/approve"),
            &format!(
                r#"{{"request_id":"ap-wrong-v","expected_version":1,"selection_id":"{selection_id}","digest":"{digest}"}}"#
            ),
        );
        assert_eq!(wrong_version.status, 409, "{}", wrong_version.body_text());
        assert_eq!(wrong_version.json()["error"]["code"], "version_mismatch");
        assert_eq!(wrong_version.json()["card"]["version"], 2);
        assert_eq!(wrong_version.json()["card"]["state"], "awaiting-approval");
        assert_eq!(wrong_version.json()["card"]["id"], card_id.as_str());

        // Digest mismatch and unknown selection -> typed 409 invalid_transition + snapshot.
        let wrong_digest = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/approve"),
            &format!(
                r#"{{"request_id":"ap-wrong-d","expected_version":2,"selection_id":"{selection_id}","digest":"{}"}}"#,
                "0".repeat(64)
            ),
        );
        assert_eq!(wrong_digest.status, 409, "{}", wrong_digest.body_text());
        assert_eq!(wrong_digest.json()["error"]["code"], "invalid_transition");
        assert_eq!(wrong_digest.json()["card"]["state"], "awaiting-approval");
        let unknown_selection = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/approve"),
            &format!(
                r#"{{"request_id":"ap-unknown-sel","expected_version":2,"selection_id":"sel_missing","digest":"{digest}"}}"#
            ),
        );
        assert_eq!(unknown_selection.status, 409);
        assert_eq!(
            unknown_selection.json()["error"]["code"],
            "invalid_transition"
        );

        // Viewer approve denied.
        let viewer_approve = post_json(
            addr,
            &viewer,
            &format!("/api/cards/{card_id}/approve"),
            &format!(
                r#"{{"request_id":"v-approve","expected_version":2,"selection_id":"{selection_id}","digest":"{digest}"}}"#
            ),
        );
        assert_eq!(viewer_approve.status, 403);

        // Another operator approves admin's selection: self_approved=false.
        let approve_body = format!(
            r#"{{"request_id":"approve-a","expected_version":2,"selection_id":"{selection_id}","digest":"{digest}"}}"#
        );
        let approved = post_json(
            addr,
            &operator,
            &format!("/api/cards/{card_id}/approve"),
            &approve_body,
        );
        assert_eq!(approved.status, 200, "{}", approved.body_text());
        let approved_json = approved.json();
        assert_eq!(approved_json["card"]["state"], "done");
        assert_eq!(approved_json["card"]["version"], 3);
        assert_eq!(approved_json["self_approved"], false);
        assert_eq!(approved_json["approval"]["initiator_id"], "u-admin");
        assert_eq!(approved_json["approval"]["approver_id"], "u-operator");
        assert_eq!(approved_json["approval"]["self_approved"], false);
        // Approve replay returns stored body without a new approval/audit.
        let replay_approve = post_json(
            addr,
            &operator,
            &format!("/api/cards/{card_id}/approve"),
            &approve_body,
        );
        assert_eq!(replay_approve.status, 200);
        assert_eq!(replay_approve.body_text(), approved.body_text());
        let final_show = get_json(addr, &admin, &format!("/api/cards/{card_id}"));
        assert_eq!(final_show.json()["card"]["state"], "done");
        assert_eq!(final_show.json()["selection_id"], selection_id.as_str());
        assert_eq!(final_show.json()["digest"], digest.as_str());
        assert_eq!(final_show.json()["revision"], dispatch_key.as_str());
        assert_eq!(final_show.json()["executions"][0]["state"], "accepted");

        // Self-approval: operator starts and approves own selection on a second card.
        let self_card = add_card(addr, &operator, "add-self", "SELF", None);
        let self_start = post_json(
            addr,
            &operator,
            &format!("/api/cards/{self_card}/start"),
            r#"{"request_id":"start-self","expected_version":0}"#,
        );
        assert_eq!(self_start.status, 200, "{}", self_start.body_text());
        let self_show = wait_card_state(addr, &operator, &self_card, "awaiting-approval");
        let self_sel = self_show.json()["selection_id"]
            .as_str()
            .unwrap()
            .to_string();
        let self_digest = self_show.json()["digest"].as_str().unwrap().to_string();
        let self_version = self_show.json()["card"]["version"].as_i64().unwrap();
        let self_approve = post_json(
            addr,
            &operator,
            &format!("/api/cards/{self_card}/approve"),
            &format!(
                r#"{{"request_id":"approve-self","expected_version":{self_version},"selection_id":"{self_sel}","digest":"{self_digest}"}}"#
            ),
        );
        assert_eq!(self_approve.status, 200, "{}", self_approve.body_text());
        assert_eq!(self_approve.json()["self_approved"], true);
        assert_eq!(
            self_approve.json()["approval"]["initiator_id"],
            "u-operator"
        );
        assert_eq!(self_approve.json()["approval"]["approver_id"], "u-operator");
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let audits = view.audit_entries().unwrap();
        for action in ["card.start", "card.stop", "card.retry", "card.approve"] {
            assert!(
                audits.iter().any(|entry| entry.action == action
                    && entry.result == "denied"
                    && entry.actor_id == "u-viewer"),
                "missing denied audit for {action}"
            );
        }
        let start_ok = audits
            .iter()
            .find(|entry| {
                entry.action == "card.start" && entry.request_id.as_deref() == Some("start-a")
            })
            .expect("start audit");
        assert_eq!(start_ok.actor_id, "u-admin");
        assert_eq!(start_ok.origin, patrol_store::Origin::Cli);
        assert_eq!(start_ok.target_id.as_deref(), Some(card_id.as_str()));
        let approve_ok = audits
            .iter()
            .find(|entry| {
                entry.action == "card.approve" && entry.request_id.as_deref() == Some("approve-a")
            })
            .expect("approve audit");
        assert_eq!(approve_ok.actor_id, "u-operator");
        let outbox = view.outbox_by_dispatch_key(&dispatch_key).unwrap().unwrap();
        assert_eq!(outbox.status, OutboxStatus::Done);
        assert_eq!(
            outbox.result.as_deref(),
            Some(format!("fake:accepted:{dispatch_key}").as_str())
        );
        assert_eq!(
            digest,
            patrol_store::sha256_hex(outbox.result.as_deref().unwrap().as_bytes())
        );
        let selections = view.selections_for_card(&card_id).unwrap();
        assert_eq!(selections.len(), 1);
        assert_eq!(selections[0].id, selection_id);
        assert_eq!(selections[0].initiator_id, "u-admin");
        assert_eq!(selections[0].approver_id.as_deref(), Some("u-operator"));
        assert_eq!(
            selections[0].revision_sha256,
            patrol_store::sha256_hex(dispatch_key.as_bytes())
        );
        let approval = view.approval_for_selection(&selection_id).unwrap().unwrap();
        assert!(!approval.self_approved);
        let effects_dir = state.join("fake-effects");
        let effects: Vec<_> = std::fs::read_dir(&effects_dir)
            .unwrap()
            .map(|e| e.unwrap())
            .collect();
        assert_eq!(effects.len(), 2, "one effect file per card");
        let card = view.card_by_id(&card_id).unwrap().unwrap();
        assert_eq!(card.state, patrol_store::CardState::Done);
        assert_eq!(card.version, 3);
        let executions = view.executions_by_card(&card_id).unwrap();
        assert_eq!(executions.len(), 1);
        assert_eq!(executions[0].state, ExecState::Accepted);
        drop(view);
        drop(store);
    });
}

#[test]
fn failed_terminal_retry_attempts_and_state_rules() {
    run_async(async {
        let dir = TestDir::new("engine-failed");
        let state = dir.state();
        seed_admin(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card_id = add_card(
            addr,
            &admin,
            "add-fail",
            "FAIL",
            Some(r#"{"fake_fail_attempt":0}"#),
        );
        let started = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            r#"{"request_id":"s-fail","expected_version":0}"#,
        );
        assert_eq!(started.status, 200, "{}", started.body_text());
        let blocked = wait_card_state(addr, &admin, &card_id, "blocked");
        let blocked_json = blocked.json();
        assert_eq!(blocked_json["card"]["version"], 2);
        assert_eq!(blocked_json["card"]["stage"], "spec");
        assert_eq!(blocked_json["card"]["attempt"], 0);
        assert!(blocked_json["selection_id"].is_null());
        assert!(blocked_json["digest"].is_null());
        assert!(blocked_json["revision"].is_null());
        let executions = blocked_json["executions"].as_array().unwrap();
        assert_eq!(executions.len(), 1);
        assert_eq!(executions[0]["state"], "failed");
        assert_eq!(executions[0]["attempt"], 0);
        assert_eq!(
            executions[0]["dispatch_key"],
            format!("{card_id}:spec:a0:fake")
        );
        // Failed terminal card cannot be approved.
        let no_selection = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/approve"),
            &format!(
                r#"{{"request_id":"ap-none","expected_version":2,"selection_id":"sel_x","digest":"{}"}}"#,
                "a".repeat(64)
            ),
        );
        assert_eq!(no_selection.status, 409);
        // Start replay still returns the stored start result (card running version1).
        let replay = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            r#"{"request_id":"s-fail","expected_version":0}"#,
        );
        assert_eq!(replay.status, 200);
        assert_eq!(replay.body_text(), started.body_text());
        // Retry blocked -> new attempt 1 -> attempt 1 succeeds (trigger only attempt 0).
        let retried = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/retry"),
            r#"{"request_id":"r-fail","expected_version":2}"#,
        );
        assert_eq!(retried.status, 200, "{}", retried.body_text());
        assert_eq!(retried.json()["card"]["state"], "running");
        assert_eq!(retried.json()["card"]["version"], 3);
        assert_eq!(retried.json()["card"]["attempt"], 1);
        assert_eq!(retried.json()["execution"]["attempt"], 1);
        assert_eq!(
            retried.json()["dispatch_key"],
            format!("{card_id}:spec:a1:fake")
        );
        let awaiting = wait_card_state(addr, &admin, &card_id, "awaiting-approval");
        assert_eq!(awaiting.json()["card"]["version"], 4);
        assert_eq!(
            awaiting.json()["revision"],
            format!("{card_id}:spec:a1:fake")
        );
        let awaiting_json = awaiting.json();
        let execs = awaiting_json["executions"].as_array().unwrap();
        assert_eq!(execs.len(), 2);
        assert_eq!(execs[0]["state"], "failed");
        assert_eq!(execs[1]["state"], "accepted");
        assert_eq!(execs[1]["attempt"], 1);
        let selection = awaiting.json()["selection_id"]
            .as_str()
            .unwrap()
            .to_string();
        let digest = awaiting.json()["digest"].as_str().unwrap().to_string();
        let approved = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/approve"),
            &format!(
                r#"{{"request_id":"ap-retry","expected_version":4,"selection_id":"{selection}" ,"digest":"{digest}"}}"#
            ),
        );
        assert_eq!(approved.status, 200, "{}", approved.body_text());
        assert_eq!(approved.json()["self_approved"], true);

        // Retry on invalid states without active execution: backlog and awaiting-approval/done.
        let backlog = add_card(addr, &admin, "add-backlog", "BACKLOG", None);
        let retry_backlog = post_json(
            addr,
            &admin,
            &format!("/api/cards/{backlog}/retry"),
            r#"{"request_id":"r-backlog","expected_version":0}"#,
        );
        assert_eq!(retry_backlog.status, 409, "{}", retry_backlog.body_text());
        assert_eq!(retry_backlog.json()["error"]["code"], "invalid_transition");
        let retry_done = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/retry"),
            r#"{"request_id":"r-done","expected_version":5}"#,
        );
        assert_eq!(retry_done.status, 409);
        assert_eq!(retry_done.json()["error"]["code"], "invalid_transition");
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn stop_awaiting_approval_start_new_attempt_and_obsolete_selection() {
    run_async(async {
        let dir = TestDir::new("engine-stop-start");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let operator = pat_for(addr, "operator", "operator-password-123");
        let card_id = add_card(addr, &admin, "add-ss", "SS", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card_id}/start"),
                r#"{"request_id":"s0","expected_version":0}"#
            )
            .status,
            200
        );
        let awaiting = wait_card_state(addr, &admin, &card_id, "awaiting-approval");
        let old_selection = awaiting.json()["selection_id"]
            .as_str()
            .unwrap()
            .to_string();
        let old_digest = awaiting.json()["digest"].as_str().unwrap().to_string();
        let old_key = awaiting.json()["revision"].as_str().unwrap().to_string();
        assert_eq!(old_key, format!("{card_id}:spec:a0:fake"));
        // Stop awaiting-approval is allowed; accepted execution stays accepted.
        let stopped = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/stop"),
            r#"{"request_id":"stop-await","expected_version":2}"#,
        );
        assert_eq!(stopped.status, 200, "{}", stopped.body_text());
        assert_eq!(stopped.json()["card"]["state"], "stopped");
        assert_eq!(stopped.json()["card"]["version"], 3);
        let stopped_show = get_json(addr, &admin, &format!("/api/cards/{card_id}"));
        assert_eq!(stopped_show.json()["card"]["state"], "stopped");
        assert_eq!(stopped_show.json()["executions"][0]["state"], "accepted");
        assert_eq!(stopped_show.json()["selection_id"], old_selection.as_str());
        // start on stopped -> attempt max+1 (1) with new dispatch key.
        let restarted = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            r#"{"request_id":"s1","expected_version":3}"#,
        );
        assert_eq!(restarted.status, 200, "{}", restarted.body_text());
        assert_eq!(restarted.json()["card"]["attempt"], 1);
        assert_eq!(restarted.json()["card"]["version"], 4);
        assert_eq!(
            restarted.json()["dispatch_key"],
            format!("{card_id}:spec:a1:fake")
        );
        let awaiting2 = wait_card_state(addr, &admin, &card_id, "awaiting-approval");
        assert_eq!(awaiting2.json()["card"]["version"], 5);
        assert!(awaiting2.json()["selection_id"].as_str().unwrap() != old_selection.as_str());
        assert_eq!(
            awaiting2.json()["revision"],
            format!("{card_id}:spec:a1:fake")
        );
        let new_selection = awaiting2.json()["selection_id"]
            .as_str()
            .unwrap()
            .to_string();
        let new_digest = awaiting2.json()["digest"].as_str().unwrap().to_string();
        // Old selection is obsolete -> 409 invalid_transition with card snapshot.
        let obsolete = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/approve"),
            &format!(
                r#"{{"request_id":"ap-old","expected_version":5,"selection_id":"{old_selection}","digest":"{old_digest}"}}"#
            ),
        );
        assert_eq!(obsolete.status, 409, "{}", obsolete.body_text());
        assert_eq!(obsolete.json()["error"]["code"], "invalid_transition");
        assert_eq!(obsolete.json()["card"]["state"], "awaiting-approval");
        // New selection approves by the other operator (initiator admin -> self_approved false).
        let approved = post_json(
            addr,
            &operator,
            &format!("/api/cards/{card_id}/approve"),
            &format!(
                r#"{{"request_id":"ap-new","expected_version":5,"selection_id":"{new_selection}","digest":"{new_digest}"}}"#
            ),
        );
        assert_eq!(approved.status, 200, "{}", approved.body_text());
        assert_eq!(approved.json()["self_approved"], false);
        assert_eq!(approved.json()["card"]["state"], "done");
        assert_eq!(approved.json()["card"]["version"], 6);
        let show = get_json(addr, &admin, &format!("/api/cards/{card_id}"));
        assert_eq!(show.json()["executions"].as_array().unwrap().len(), 2);
        assert_eq!(show.json()["selection_id"], new_selection.as_str());
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn stop_before_gate_zero_effect_and_publication_first_single_effect() {
    run_async(async {
        // Ordering 1: stop acquires the effect gate first -> worker publishes nothing.
        let dir = TestDir::new("engine-stop-before");
        let state = dir.state();
        seed_admin(&state);
        let hooks = Arc::new(PauseHooks::new(PausePoint::Checkpoint(
            EngineCheckpoint::BeforeEffectGate,
        )));
        let mut config = ServerConfig::new(&state, 0);
        config.hooks = hooks.clone();
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card_id = add_card(addr, &admin, "add-stop1", "STOP1", None);
        let started = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            r#"{"request_id":"s-before","expected_version":0}"#,
        );
        assert_eq!(started.status, 200);
        hooks.wait_entered();
        let stopped = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/stop"),
            r#"{"request_id":"stop-before","expected_version":1}"#,
        );
        assert_eq!(stopped.status, 200, "{}", stopped.body_text());
        assert_eq!(stopped.json()["card"]["state"], "stopped");
        assert_eq!(stopped.json()["execution"]["state"], "cancelled");
        hooks.release();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let card = view.card_by_id(&card_id).unwrap().unwrap();
        assert_eq!(card.state, patrol_store::CardState::Stopped);
        assert_eq!(card.version, 2);
        let execs = view.executions_by_card(&card_id).unwrap();
        assert_eq!(execs.len(), 1);
        assert_eq!(execs[0].state, ExecState::Cancelled);
        let outbox = view
            .outbox_by_dispatch_key(&execs[0].dispatch_key)
            .unwrap()
            .unwrap();
        assert_eq!(outbox.status, OutboxStatus::Done);
        assert_eq!(outbox.result.as_deref(), Some("cancelled"));
        assert!(view.selections_for_card(&card_id).unwrap().is_empty());
        let effects_dir = state.join("fake-effects");
        assert!(!effects_dir.exists() || std::fs::read_dir(&effects_dir).unwrap().next().is_none());
        drop(view);
        drop(store);

        // Ordering 2: worker holds effect gate and publishes first; stop waits and cannot cause
        // a second effect or late conclusion.
        let dir2 = TestDir::new("engine-stop-after");
        let state2 = dir2.state();
        seed_admin(&state2);
        let hooks2 = Arc::new(PauseHooks::new(PausePoint::Checkpoint(
            EngineCheckpoint::AfterEffectGate,
        )));
        let mut config2 = ServerConfig::new(&state2, 0);
        config2.hooks = hooks2.clone();
        let server2 = start(config2).await.unwrap();
        let addr2 = server2.local_addr();
        let admin2 = pat_for(addr2, "admin", "admin-password-123");
        let card2 = add_card(addr2, &admin2, "add-stop2", "STOP2", None);
        let started2 = post_json(
            addr2,
            &admin2,
            &format!("/api/cards/{card2}/start"),
            r#"{"request_id":"s-after","expected_version":0}"#,
        );
        assert_eq!(started2.status, 200);
        hooks2.wait_entered();
        let stop_addr = addr2;
        let stop_pat = admin2.clone();
        let stop_card = card2.clone();
        let stop_thread = std::thread::spawn(move || {
            post_json(
                stop_addr,
                &stop_pat,
                &format!("/api/cards/{stop_card}/stop"),
                r#"{"request_id":"stop-after","expected_version":1}"#,
            )
        });
        // Release worker: it publishes witness, commits collecting and terminal while holding
        // the gate; the concurrent stop must wait and then observe the advanced card version.
        hooks2.release();
        let stop_response = stop_thread.join().unwrap();
        assert_eq!(stop_response.status, 409, "{}", stop_response.body_text());
        assert_eq!(stop_response.json()["error"]["code"], "version_mismatch");
        assert_eq!(stop_response.json()["card"]["state"], "awaiting-approval");
        assert_eq!(stop_response.json()["card"]["version"], 2);
        let show = get_json(addr2, &admin2, &format!("/api/cards/{card2}"));
        assert_eq!(show.json()["card"]["state"], "awaiting-approval");
        assert_eq!(show.json()["executions"][0]["state"], "accepted");
        // Retry stop with current version -> card stopped; accepted execution not cancelled.
        let stop_retry = post_json(
            addr2,
            &admin2,
            &format!("/api/cards/{card2}/stop"),
            r#"{"request_id":"stop-after-2","expected_version":2}"#,
        );
        assert_eq!(stop_retry.status, 200, "{}", stop_retry.body_text());
        assert_eq!(stop_retry.json()["card"]["state"], "stopped");
        assert_eq!(stop_retry.json()["card"]["version"], 3);
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store2 = Store::open(StoreConfig::new(&state2), 1_700_000_000_000).unwrap();
        let view2 = store2.read_view().unwrap();
        let execs2 = view2.executions_by_card(&card2).unwrap();
        assert_eq!(execs2.len(), 1);
        assert_eq!(execs2[0].state, ExecState::Accepted);
        let outbox2 = view2
            .outbox_by_dispatch_key(&execs2[0].dispatch_key)
            .unwrap()
            .unwrap();
        assert_eq!(outbox2.status, OutboxStatus::Done);
        assert_eq!(
            outbox2.result.as_deref(),
            Some(format!("fake:accepted:{}", execs2[0].dispatch_key).as_str())
        );
        let effects2 = state2.join("fake-effects");
        let files: Vec<_> = std::fs::read_dir(&effects2)
            .unwrap()
            .map(|e| e.unwrap())
            .collect();
        assert_eq!(files.len(), 1, "exactly one witness effect");
        assert_eq!(view2.selections_for_card(&card2).unwrap().len(), 1);
        let card_final = view2.card_by_id(&card2).unwrap().unwrap();
        assert_eq!(card_final.state, patrol_store::CardState::Stopped);
        assert_eq!(card_final.version, 3);
        drop(view2);
        drop(store2);
    });
}

fn final_witness_entries(state: &Path) -> (usize, usize) {
    let dir = state.join("fake-effects");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return (0, 0);
    };
    let mut finals = 0;
    let mut temps = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(".tmp-") {
            temps += 1;
        } else {
            finals += 1;
        }
    }
    (finals, temps)
}

async fn crash_scenario(
    label: &str,
    checkpoint: Option<EngineCheckpoint>,
    witness: Option<WitnessPoint>,
    payload: Option<&str>,
    expect_failed: bool,
) {
    let dir = TestDir::new(label);
    let state = dir.state();
    seed_admin(&state);
    let mut hooks = AbortHooks::new();
    if let Some(checkpoint) = checkpoint {
        hooks = hooks.checkpoint(checkpoint);
    }
    if let Some(witness) = witness {
        hooks = hooks.witness(witness);
    }
    let hooks = Arc::new(hooks);
    let mut config = ServerConfig::new(&state, 0);
    config.hooks = hooks.clone();
    let server = start(config).await.unwrap();
    let addr = server.local_addr();
    let admin = pat_for(addr, "admin", "admin-password-123");
    let card_id = add_card(addr, &admin, "add-crash", "CRASH", payload);
    let start_resp = post_json(
        addr,
        &admin,
        &format!("/api/cards/{card_id}/start"),
        r#"{"request_id":"s-crash","expected_version":0}"#,
    );
    assert_eq!(
        start_resp.status,
        200,
        "{label}: {}",
        start_resp.body_text()
    );
    hooks.wait_entered();
    assert_eq!(
        server.shutdown().await,
        patrol_server::ShutdownOutcome::Graceful
    );

    let server2 = start(ServerConfig::new(&state, 0)).await.unwrap();
    let addr2 = server2.local_addr();
    let expected_state = if expect_failed {
        "blocked"
    } else {
        "awaiting-approval"
    };
    let show = wait_card_state(addr2, &admin, &card_id, expected_state);
    assert_eq!(show.json()["card"]["version"], 2, "{label}");
    assert_eq!(show.json()["card"]["stage"], "spec", "{label}");
    let show_json = show.json();
    let executions = show_json["executions"].as_array().unwrap();
    assert_eq!(executions.len(), 1, "{label}");
    assert_eq!(
        executions[0]["state"],
        if expect_failed { "failed" } else { "accepted" },
        "{label}"
    );
    assert_eq!(
        executions[0]["dispatch_key"],
        format!("{card_id}:spec:a0:fake"),
        "{label}"
    );
    assert_eq!(executions[0]["attempt"], 0, "{label}");
    if expect_failed {
        assert!(show_json["selection_id"].is_null(), "{label}");
        assert!(show_json["digest"].is_null(), "{label}");
        assert!(show_json["revision"].is_null(), "{label}");
    } else {
        assert!(show_json["selection_id"].is_string(), "{label}");
        assert_eq!(
            show_json["revision"],
            format!("{card_id}:spec:a0:fake"),
            "{label}"
        );
    }
    assert_eq!(
        server2.shutdown().await,
        patrol_server::ShutdownOutcome::Graceful
    );

    let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
    let view = store.read_view().unwrap();
    let cards = view.cards_by_repo("repo").unwrap();
    assert_eq!(cards.len(), 1, "{label}");
    assert_eq!(
        cards[0].state,
        if expect_failed {
            patrol_store::CardState::Blocked
        } else {
            patrol_store::CardState::AwaitingApproval
        },
        "{label}"
    );
    assert_eq!(cards[0].version, 2, "{label}");
    let execs = view.executions_by_card(&card_id).unwrap();
    assert_eq!(execs.len(), 1, "{label}");
    assert_eq!(
        execs[0].state,
        if expect_failed {
            ExecState::Failed
        } else {
            ExecState::Accepted
        },
        "{label}"
    );
    let outbox = view
        .outbox_by_dispatch_key(&execs[0].dispatch_key)
        .unwrap()
        .unwrap();
    assert_eq!(outbox.status, OutboxStatus::Done, "{label}");
    let expected_result = if expect_failed {
        format!("fake:failed:{}", execs[0].dispatch_key)
    } else {
        format!("fake:accepted:{}", execs[0].dispatch_key)
    };
    assert_eq!(
        outbox.result.as_deref(),
        Some(expected_result.as_str()),
        "{label}"
    );
    assert_eq!(
        view.selections_for_card(&card_id).unwrap().len(),
        if expect_failed { 0 } else { 1 },
        "{label}"
    );
    if expect_failed {
        assert!(!view
            .audit_entries()
            .unwrap()
            .iter()
            .any(|entry| entry.action == "engine.selection.create"));
    }
    assert_eq!(
        view.requests_by_actor("u-admin").unwrap().len(),
        2,
        "{label}: start request persisted once"
    );
    let (finals, temps) = final_witness_entries(&state);
    assert_eq!(finals, 1, "{label}: one witness");
    assert_eq!(temps, 0, "{label}: boot cleaned temp files");
    drop(view);
    drop(store);
}

#[test]
fn checkpoint_sweep_recovers_every_worker_checkpoint_without_duplicates_or_orphans() {
    run_async(async {
        crash_scenario(
            "crash-claim",
            Some(EngineCheckpoint::AfterClaimCommit),
            None,
            None,
            false,
        )
        .await;
        crash_scenario(
            "crash-creating-provisioning",
            Some(EngineCheckpoint::AfterCreatingToProvisioning),
            None,
            None,
            false,
        )
        .await;
        crash_scenario(
            "crash-provisioning-running",
            Some(EngineCheckpoint::AfterProvisioningToRunning),
            None,
            None,
            false,
        )
        .await;
        crash_scenario(
            "crash-before-gate",
            Some(EngineCheckpoint::BeforeEffectGate),
            None,
            None,
            false,
        )
        .await;
        crash_scenario(
            "crash-after-gate",
            Some(EngineCheckpoint::AfterEffectGate),
            None,
            None,
            false,
        )
        .await;
        crash_scenario(
            "crash-mid-write",
            None,
            Some(WitnessPoint::MidWrite),
            None,
            false,
        )
        .await;
        crash_scenario(
            "crash-before-link",
            None,
            Some(WitnessPoint::BeforeLink),
            None,
            false,
        )
        .await;
        crash_scenario(
            "crash-collecting",
            Some(EngineCheckpoint::AfterRunningToCollecting),
            None,
            None,
            false,
        )
        .await;
        crash_scenario(
            "crash-terminal",
            Some(EngineCheckpoint::AfterTerminalCommit),
            None,
            None,
            false,
        )
        .await;
    });
}

#[test]
fn failed_payload_crash_after_hard_link_collecting_and_checkpoint_sweep_recovers_blocked() {
    run_async(async {
        let failed_payload = Some(r#"{"fake_outcome":"failed"}"#);
        // (a) crash after hard_link leaves a valid failed witness + temp; boot cleanup + recovery
        // must settle failed/blocked, never accepted/awaiting-approval/selection.
        crash_scenario(
            "failed-after-hard-link",
            None,
            Some(WitnessPoint::AfterLink),
            failed_payload,
            true,
        )
        .await;
        // (b) crash after running->collecting commit; collecting recovery must also parse the
        // failed witness result and settle failed/blocked without selection.
        crash_scenario(
            "failed-collecting",
            Some(EngineCheckpoint::AfterRunningToCollecting),
            None,
            failed_payload,
            true,
        )
        .await;
        // Full worker checkpoint sweep with the failed payload; success sweep remains above.
        crash_scenario(
            "failed-crash-claim",
            Some(EngineCheckpoint::AfterClaimCommit),
            None,
            failed_payload,
            true,
        )
        .await;
        crash_scenario(
            "failed-crash-creating-provisioning",
            Some(EngineCheckpoint::AfterCreatingToProvisioning),
            None,
            failed_payload,
            true,
        )
        .await;
        crash_scenario(
            "failed-crash-provisioning-running",
            Some(EngineCheckpoint::AfterProvisioningToRunning),
            None,
            failed_payload,
            true,
        )
        .await;
        crash_scenario(
            "failed-crash-before-gate",
            Some(EngineCheckpoint::BeforeEffectGate),
            None,
            failed_payload,
            true,
        )
        .await;
        crash_scenario(
            "failed-crash-after-gate",
            Some(EngineCheckpoint::AfterEffectGate),
            None,
            failed_payload,
            true,
        )
        .await;
        crash_scenario(
            "failed-crash-mid-write",
            None,
            Some(WitnessPoint::MidWrite),
            failed_payload,
            true,
        )
        .await;
        crash_scenario(
            "failed-crash-before-link",
            None,
            Some(WitnessPoint::BeforeLink),
            failed_payload,
            true,
        )
        .await;
        crash_scenario(
            "failed-crash-terminal",
            Some(EngineCheckpoint::AfterTerminalCommit),
            None,
            failed_payload,
            true,
        )
        .await;
    });
}

#[test]
fn hard_link_then_abort_leaves_nlink_two_and_boot_cleans_temp_for_accepted_effect() {
    run_async(async {
        let dir = TestDir::new("engine-nlink2");
        let state = dir.state();
        seed_admin(&state);
        let hooks = Arc::new(AbortHooks::new().witness(WitnessPoint::AfterLink));
        let mut config = ServerConfig::new(&state, 0);
        config.hooks = hooks.clone();
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card_id = add_card(addr, &admin, "add-nlink", "NLINK", None);
        let start_resp = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            r#"{"request_id":"s-nlink","expected_version":0}"#,
        );
        assert_eq!(start_resp.status, 200);
        hooks.wait_entered();
        let dispatch_key = format!("{card_id}:spec:a0:fake");
        let final_path = state
            .join("fake-effects")
            .join(patrol_store::sha256_hex(dispatch_key.as_bytes()));
        let final_meta = std::fs::symlink_metadata(&final_path).expect("final linked");
        assert_eq!(
            final_meta.nlink(),
            2,
            "temp + final hard links before temp removal"
        );
        let (finals, temps) = final_witness_entries(&state);
        assert_eq!((finals, temps), (1, 1));
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let server2 = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr2 = server2.local_addr();
        let show = wait_card_state(addr2, &admin, &card_id, "awaiting-approval");
        let show_json = show.json();
        assert_eq!(show_json["executions"].as_array().unwrap().len(), 1);
        assert_eq!(show_json["executions"][0]["state"], "accepted");
        assert!(show_json["selection_id"].is_string());
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let (finals, temps) = final_witness_entries(&state);
        assert_eq!(
            (finals, temps),
            (1, 0),
            "boot cleaned temp and kept valid final"
        );
        let final_meta = std::fs::symlink_metadata(&final_path).unwrap();
        assert_eq!(final_meta.nlink(), 1);
        assert_eq!(final_meta.permissions().mode() & 0o777, 0o600);
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let execs = view.executions_by_card(&card_id).unwrap();
        assert_eq!(execs.len(), 1);
        assert_eq!(execs[0].state, ExecState::Accepted);
        let outbox = view.outbox_by_dispatch_key(&dispatch_key).unwrap().unwrap();
        assert_eq!(outbox.status, OutboxStatus::Done);
        assert_eq!(view.selections_for_card(&card_id).unwrap().len(), 1);
        drop(view);
        drop(store);
    });
}

#[test]
fn indeterminate_witness_recovery_keeps_uncertain_and_stop_preserves_it_blocking_commands() {
    run_async(async {
        let dir = TestDir::new("engine-indeterminate");
        let state = dir.state();
        seed_admin(&state);
        let hooks = Arc::new(
            AbortHooks::new()
                .witness(WitnessPoint::AfterLink)
                .corrupt_after_link(),
        );
        let mut config = ServerConfig::new(&state, 0);
        config.hooks = hooks.clone();
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card_id = add_card(addr, &admin, "add-uncertain", "UNC", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card_id}/start"),
                r#"{"request_id":"s-unc","expected_version":0}"#
            )
            .status,
            200
        );
        hooks.wait_entered();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let server2 = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr2 = server2.local_addr();
        // Boot recovery cleans temp, classifies final indeterminate -> execution/outbox uncertain.
        let started = Instant::now();
        let show = loop {
            let show = get_json(addr2, &admin, &format!("/api/cards/{card_id}"));
            if show.status == 200
                && show.json()["executions"]
                    .as_array()
                    .is_some_and(|execs| execs.len() == 1 && execs[0]["state"] == "uncertain")
            {
                break show;
            }
            if started.elapsed() > Duration::from_secs(10) {
                panic!("uncertain not reached: {}", show.body_text());
            }
            std::thread::yield_now();
        };
        assert_eq!(show.json()["card"]["state"], "running");
        assert_eq!(show.json()["card"]["version"], 1);
        assert!(show.json()["selection_id"].is_null());
        // Stop with uncertain execution/outbox: card stopped, execution/outbox stay uncertain.
        let stopped = post_json(
            addr2,
            &admin,
            &format!("/api/cards/{card_id}/stop"),
            r#"{"request_id":"stop-unc","expected_version":1}"#,
        );
        assert_eq!(stopped.status, 200, "{}", stopped.body_text());
        assert_eq!(stopped.json()["card"]["state"], "stopped");
        assert_eq!(stopped.json()["card"]["version"], 2);
        assert_eq!(stopped.json()["execution"]["state"], "uncertain");
        // start/retry blocked by uncertain execution with its own code (not invalid_transition).
        let start_blocked = post_json(
            addr2,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            r#"{"request_id":"s-again","expected_version":2}"#,
        );
        assert_eq!(start_blocked.status, 409, "{}", start_blocked.body_text());
        assert_eq!(start_blocked.json()["error"]["code"], "execution_uncertain");
        assert_eq!(start_blocked.json()["card"]["state"], "stopped");
        let retry_blocked = post_json(
            addr2,
            &admin,
            &format!("/api/cards/{card_id}/retry"),
            r#"{"request_id":"r-again","expected_version":2}"#,
        );
        assert_eq!(retry_blocked.status, 409);
        assert_eq!(retry_blocked.json()["error"]["code"], "execution_uncertain");
        let after = get_json(addr2, &admin, &format!("/api/cards/{card_id}"));
        assert_eq!(after.json()["executions"].as_array().unwrap().len(), 1);
        assert_eq!(after.json()["executions"][0]["state"], "uncertain");
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        // Restart again: existing uncertain execution/outbox is never auto-claimed or retried.
        let server3 = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr3 = server3.local_addr();
        std::thread::sleep(Duration::from_millis(120));
        let after_restart = get_json(addr3, &admin, &format!("/api/cards/{card_id}"));
        assert_eq!(after_restart.json()["card"]["state"], "stopped");
        assert_eq!(after_restart.json()["card"]["version"], 2);
        assert_eq!(
            after_restart.json()["executions"].as_array().unwrap().len(),
            1
        );
        assert_eq!(after_restart.json()["executions"][0]["state"], "uncertain");
        assert!(after_restart.json()["selection_id"].is_null());
        let (finals_restart, temps_restart) = final_witness_entries(&state);
        assert_eq!((finals_restart, temps_restart), (1, 0));
        assert_eq!(
            server3.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let execs = view.executions_by_card(&card_id).unwrap();
        assert_eq!(execs.len(), 1);
        assert_eq!(execs[0].state, ExecState::Uncertain);
        let outbox = view
            .outbox_by_dispatch_key(&execs[0].dispatch_key)
            .unwrap()
            .unwrap();
        assert_eq!(outbox.status, OutboxStatus::Uncertain);
        assert_eq!(view.selections_for_card(&card_id).unwrap().len(), 0);
        let (finals, temps) = final_witness_entries(&state);
        assert_eq!((finals, temps), (1, 0));
        drop(view);
        drop(store);
    });
}

#[test]
fn collecting_recovery_without_or_with_indeterminate_witness_becomes_uncertain() {
    run_async(async {
        for corrupt in [false, true] {
            let dir = TestDir::new(if corrupt {
                "engine-collecting-indeterminate"
            } else {
                "engine-collecting-absent"
            });
            let state = dir.state();
            seed_admin(&state);
            let hooks =
                Arc::new(AbortHooks::new().checkpoint(EngineCheckpoint::AfterRunningToCollecting));
            let mut config = ServerConfig::new(&state, 0);
            config.hooks = hooks.clone();
            let server = start(config).await.unwrap();
            let addr = server.local_addr();
            let admin = pat_for(addr, "admin", "admin-password-123");
            let card_id = add_card(addr, &admin, "add-col", "COL", None);
            let start_resp = post_json(
                addr,
                &admin,
                &format!("/api/cards/{card_id}/start"),
                r#"{"request_id":"s-col","expected_version":0}"#,
            );
            assert_eq!(start_resp.status, 200, "{}", start_resp.body_text());
            hooks.wait_entered();
            assert_eq!(
                server.shutdown().await,
                patrol_server::ShutdownOutcome::Graceful
            );
            let dispatch_key = format!("{card_id}:spec:a0:fake");
            let final_path = state
                .join("fake-effects")
                .join(patrol_store::sha256_hex(dispatch_key.as_bytes()));
            if corrupt {
                std::fs::write(&final_path, b"corrupt").unwrap();
            } else {
                std::fs::remove_file(&final_path).unwrap();
            }
            let server2 = start(ServerConfig::new(&state, 0)).await.unwrap();
            let addr2 = server2.local_addr();
            let started = Instant::now();
            loop {
                let show = get_json(addr2, &admin, &format!("/api/cards/{card_id}"));
                if show.status == 200
                    && show.json()["executions"]
                        .as_array()
                        .is_some_and(|execs| execs.len() == 1 && execs[0]["state"] == "uncertain")
                {
                    assert!(show.json()["selection_id"].is_null());
                    break;
                }
                if started.elapsed() > Duration::from_secs(10) {
                    panic!("collecting recovery not uncertain: {}", show.body_text());
                }
                std::thread::yield_now();
            }
            assert_eq!(
                server2.shutdown().await,
                patrol_server::ShutdownOutcome::Graceful
            );
            let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
            let view = store.read_view().unwrap();
            let execs = view.executions_by_card(&card_id).unwrap();
            assert_eq!(execs.len(), 1);
            assert_eq!(execs[0].state, ExecState::Uncertain);
            let outbox = view.outbox_by_dispatch_key(&dispatch_key).unwrap().unwrap();
            assert_eq!(outbox.status, OutboxStatus::Uncertain);
            assert_eq!(view.selections_for_card(&card_id).unwrap().len(), 0);
            drop(view);
            drop(store);
        }
    });
}

#[test]
fn settlement_with_stopped_card_closes_only_execution_and_outbox() {
    run_async(async {
        let dir = TestDir::new("engine-stopped-settlement");
        let state = dir.state();
        seed_admin(&state);
        let hooks = Arc::new(AbortHooks::new().witness(WitnessPoint::AfterLink));
        let mut config = ServerConfig::new(&state, 0);
        config.hooks = hooks.clone();
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card_id = add_card(addr, &admin, "add-stopped", "STP", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card_id}/start"),
                r#"{"request_id":"s-stopped","expected_version":0}"#
            )
            .status,
            200
        );
        hooks.wait_entered();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        // Simulate card already stopped while a claimed running execution + valid witness remain.
        {
            let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
            let actor = patrol_store::ActorContext::new(
                "system",
                patrol_store::ActorKind::System,
                patrol_store::Origin::System,
            );
            let audit =
                patrol_store::AuditRecord::new("aud-test-stop-card", "card.stop", "card", "ok");
            let card_id_for_txn = card_id.clone();
            store
                .write(actor, 1_700_000_000_001, move |txn| {
                    let card = txn.card_by_id(&card_id_for_txn)?.unwrap();
                    txn.update_card(
                        &audit,
                        patrol_store::CardUpdate {
                            id: card.id.clone(),
                            expected_version: card.version,
                            title: card.title.clone(),
                            state: patrol_store::CardState::Stopped,
                            stage: card.stage,
                            attempt: card.attempt,
                            workflow: card.workflow.clone(),
                            payload: card.payload.clone(),
                        },
                    )
                })
                .unwrap();
        }
        let server2 = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr2 = server2.local_addr();
        let started = Instant::now();
        loop {
            let show = get_json(addr2, &admin, &format!("/api/cards/{card_id}"));
            if show.status == 200
                && show.json()["executions"]
                    .as_array()
                    .is_some_and(|execs| execs.len() == 1 && execs[0]["state"] == "accepted")
            {
                assert_eq!(show.json()["card"]["state"], "stopped");
                assert_eq!(show.json()["card"]["version"], 2);
                assert!(show.json()["selection_id"].is_null());
                break;
            }
            if started.elapsed() > Duration::from_secs(10) {
                panic!("stopped settlement not applied: {}", show.body_text());
            }
            std::thread::yield_now();
        }
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let card = view.card_by_id(&card_id).unwrap().unwrap();
        assert_eq!(card.state, patrol_store::CardState::Stopped);
        assert_eq!(
            card.version, 2,
            "settlement must not bump stopped card version"
        );
        let execs = view.executions_by_card(&card_id).unwrap();
        assert_eq!(execs.len(), 1);
        assert_eq!(execs[0].state, ExecState::Accepted);
        let outbox = view
            .outbox_by_dispatch_key(&execs[0].dispatch_key)
            .unwrap()
            .unwrap();
        assert_eq!(outbox.status, OutboxStatus::Done);
        assert_eq!(
            outbox.result.as_deref(),
            Some(format!("fake:accepted:{}", execs[0].dispatch_key).as_str())
        );
        assert!(view.selections_for_card(&card_id).unwrap().is_empty());
        assert!(!view
            .audit_entries()
            .unwrap()
            .iter()
            .any(|entry| entry.action == "engine.selection.create"));
        let (finals, temps) = final_witness_entries(&state);
        assert_eq!((finals, temps), (1, 0));
        drop(view);
        drop(store);
    });
}

#[test]
fn recovery_closes_claimed_terminal_outboxes_without_effect() {
    use patrol_server::EngineCore;
    use patrol_server::NoopHooks;
    use std::sync::Arc;

    let dir = TestDir::new("engine-terminal-outbox");
    let state = dir.state();
    let store = Arc::new(Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap());
    let actor = patrol_store::ActorContext::new(
        "system",
        patrol_store::ActorKind::System,
        patrol_store::Origin::System,
    );
    let cases = [
        (ExecState::Accepted, "accepted"),
        (ExecState::Failed, "failed"),
        (ExecState::Cancelled, "cancelled"),
    ];
    for (index, (terminal, _expected_result)) in cases.into_iter().enumerate() {
        let card_id = format!("card_term_{index}");
        let dispatch_key = format!("{card_id}:spec:a0:fake");
        let execution_id = format!("exec_term_{index}");
        let outbox_id = format!("out_term_{index}");
        let card_id_moved = card_id.clone();
        let dispatch_key_moved = dispatch_key.clone();
        let execution_id_moved = execution_id.clone();
        let outbox_id_moved = outbox_id.clone();
        let idx = index as i64;
        store
            .write(actor.clone(), 1_700_000_000_000 + idx, move |txn| {
                let mut card = patrol_store::NewCard::new(
                    card_id_moved.clone(),
                    "repo",
                    format!("TERM{index}"),
                    patrol_store::CardKind::Card,
                );
                card.title = "T".to_string();
                card.state = patrol_store::CardState::Running;
                card.stage = Some(patrol_store::Stage::Spec);
                card.version = 1;
                let audit = patrol_store::AuditRecord::new(
                    format!("aud-term-card-{index}"),
                    "card.seed",
                    "card",
                    "ok",
                );
                txn.create_card(&audit, card)?;
                let audit_exec = patrol_store::AuditRecord::new(
                    format!("aud-term-exec-{index}"),
                    "engine.seed",
                    "execution",
                    "ok",
                );
                txn.create_execution(
                    &audit_exec,
                    patrol_store::NewExecution {
                        id: execution_id_moved.clone(),
                        card_id: card_id_moved.clone(),
                        stage: patrol_store::Stage::Spec,
                        slot: "fake".to_string(),
                        harness: "fake".to_string(),
                        model: "fake".to_string(),
                        attempt: 0,
                        infra_retry: 0,
                        result_status: None,
                        candidate_sha: None,
                        state: terminal,
                        dispatch_key: dispatch_key_moved.clone(),
                    },
                )?;
                let audit_out = patrol_store::AuditRecord::new(
                    format!("aud-term-out-{index}"),
                    "engine.seed",
                    "outbox",
                    "ok",
                );
                txn.enqueue_outbox(
                    &audit_out,
                    patrol_store::NewOutbox {
                        id: outbox_id_moved.clone(),
                        dispatch_key: dispatch_key_moved.clone(),
                        effect_type: "fake".to_string(),
                        payload: "{}".to_string(),
                    },
                )?;
                let audit_claim = patrol_store::AuditRecord::new(
                    format!("aud-term-claim-{index}"),
                    "engine.seed",
                    "outbox",
                    "ok",
                );
                txn.claim_outbox(
                    &audit_claim,
                    &outbox_id_moved,
                    &format!("oldinst:{index}"),
                    5_000,
                )?;
                Ok(())
            })
            .unwrap();
    }
    let uid = std::fs::symlink_metadata(&state).unwrap().uid();
    let engine =
        EngineCore::new_with_instance(Arc::clone(&store), uid, Arc::new(NoopHooks), 2_000).unwrap();
    let report = engine.recover_on_boot(1_700_000_001_000).unwrap();
    assert_eq!(report.closed, 3, "{report:?}");
    assert_eq!(report.settled, 0);
    assert_eq!(report.cleaned_temps, 0);
    let view = store.read_view().unwrap();
    for (index, (terminal, expected_result)) in cases.into_iter().enumerate() {
        let card_id = format!("card_term_{index}");
        let dispatch_key = format!("{card_id}:spec:a0:fake");
        let card = view.card_by_id(&card_id).unwrap().unwrap();
        assert_eq!(card.state, patrol_store::CardState::Running);
        assert_eq!(card.version, 1);
        let execs = view.executions_by_card(&card_id).unwrap();
        assert_eq!(execs.len(), 1);
        assert_eq!(execs[0].state, terminal);
        let outbox = view.outbox_by_dispatch_key(&dispatch_key).unwrap().unwrap();
        assert_eq!(outbox.status, OutboxStatus::Done);
        assert_eq!(outbox.result.as_deref(), Some(expected_result));
        assert!(view.selections_for_card(&card_id).unwrap().is_empty());
    }
    assert!(!state.join("fake-effects").exists());
    drop(view);
    drop(store);
}

#[test]
fn start_commit_crash_persists_result_and_concurrent_identical_starts_replay_once() {
    run_async(async {
        // Crash after start commit before response: request/result/card/exec/outbox committed.
        let dir = TestDir::new("engine-start-commit-crash");
        let state = dir.state();
        seed_admin(&state);
        let hooks = Arc::new(
            AbortHooks::new()
                .checkpoint(EngineCheckpoint::AfterStartCommit)
                .checkpoint(EngineCheckpoint::BeforeEffectGate),
        );
        let mut config = ServerConfig::new(&state, 0);
        config.hooks = hooks.clone();
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card_id = add_card(addr, &admin, "add-sc", "SC", None);
        let start_body = r#"{"request_id":"s-commit","expected_version":0}"#;
        let start_resp = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            start_body,
        );
        assert_eq!(
            start_resp.status, 500,
            "abort hook after commit returns 500"
        );
        hooks.wait_entered();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let server2 = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr2 = server2.local_addr();
        let awaiting = wait_card_state(addr2, &admin, &card_id, "awaiting-approval");
        assert_eq!(awaiting.json()["executions"].as_array().unwrap().len(), 1);
        // Replay after restart returns the stored start result with original IDs.
        let replay = post_json(
            addr2,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            start_body,
        );
        assert_eq!(replay.status, 200, "{}", replay.body_text());
        let replay_json = replay.json();
        assert_eq!(replay_json["card"]["state"], "running");
        assert_eq!(replay_json["card"]["version"], 1);
        let execution_id = replay_json["execution_id"].as_str().unwrap().to_string();
        // Concurrent identical starts: one creates execution/outbox, the other replays same body.
        let card2 = add_card(addr2, &admin, "add-sc2", "SC2", None);
        let body2 = r#"{"request_id":"s-concurrent","expected_version":0}"#;
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let responses: Vec<HttpResponse> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..2 {
                let barrier = barrier.clone();
                let admin = admin.clone();
                let path = format!("/api/cards/{card2}/start");
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    post_json(addr2, &admin, &path, body2)
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(responses[0].status, 200, "{}", responses[0].body_text());
        assert_eq!(responses[1].status, 200, "{}", responses[1].body_text());
        assert_eq!(responses[0].body_text(), responses[1].body_text());
        let _wait2 = wait_card_state(addr2, &admin, &card2, "awaiting-approval");
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let starts = view
            .requests_for_card(&card_id)
            .unwrap()
            .into_iter()
            .filter(|request| request.action == "card.start")
            .collect::<Vec<_>>();
        assert_eq!(starts.len(), 1);
        assert_eq!(starts[0].request_id, "s-commit");
        assert_eq!(
            starts[0].result.as_deref().unwrap(),
            replay.body_text(),
            "replay returns exact stored result"
        );
        assert_eq!(view.executions_by_card(&card_id).unwrap().len(), 1);
        assert_eq!(view.executions_by_card(&card2).unwrap().len(), 1);
        assert_eq!(
            view.requests_for_card(&card2)
                .unwrap()
                .iter()
                .filter(|request| request.action == "card.start")
                .count(),
            1
        );
        assert_eq!(
            view.audit_entries()
                .unwrap()
                .iter()
                .filter(|entry| entry.action == "card.start"
                    && entry.target_id.as_deref() == Some(card2.as_str()))
                .count(),
            1
        );
        let _ = execution_id;
        drop(view);
        drop(store);
    });
}

#[test]
fn restart_replays_stop_and_approve_without_duplicate_audit_or_approval() {
    run_async(async {
        let dir = TestDir::new("engine-restart-replay");
        let state = dir.state();
        seed_admin(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let stop_card = add_card(addr, &admin, "add-stopr", "STOPR", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{stop_card}/start"),
                r#"{"request_id":"s-stopr","expected_version":0}"#
            )
            .status,
            200
        );
        wait_card_state(addr, &admin, &stop_card, "awaiting-approval");
        let stop_body = r#"{"request_id":"stop-restart","expected_version":2}"#;
        let stop = post_json(
            addr,
            &admin,
            &format!("/api/cards/{stop_card}/stop"),
            stop_body,
        );
        assert_eq!(stop.status, 200, "{}", stop.body_text());

        let approve_card = add_card(addr, &admin, "add-apr", "APR", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{approve_card}/start"),
                r#"{"request_id":"s-apr","expected_version":0}"#
            )
            .status,
            200
        );
        let awaiting = wait_card_state(addr, &admin, &approve_card, "awaiting-approval");
        let selection = awaiting.json()["selection_id"]
            .as_str()
            .unwrap()
            .to_string();
        let digest = awaiting.json()["digest"].as_str().unwrap().to_string();
        let approve_body = format!(
            r#"{{"request_id":"ap-restart","expected_version":2,"selection_id":"{selection}","digest":"{digest}"}}"#
        );
        let approve = post_json(
            addr,
            &admin,
            &format!("/api/cards/{approve_card}/approve"),
            &approve_body,
        );
        assert_eq!(approve.status, 200, "{}", approve.body_text());
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let server2 = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr2 = server2.local_addr();
        let stop_replay = post_json(
            addr2,
            &admin,
            &format!("/api/cards/{stop_card}/stop"),
            stop_body,
        );
        assert_eq!(stop_replay.status, 200);
        assert_eq!(stop_replay.body_text(), stop.body_text());
        let approve_replay = post_json(
            addr2,
            &admin,
            &format!("/api/cards/{approve_card}/approve"),
            &approve_body,
        );
        assert_eq!(approve_replay.status, 200);
        assert_eq!(approve_replay.body_text(), approve.body_text());
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let audits = view.audit_entries().unwrap();
        assert_eq!(
            audits
                .iter()
                .filter(|entry| entry.action == "card.stop"
                    && entry.target_id.as_deref() == Some(stop_card.as_str()))
                .count(),
            1
        );
        assert_eq!(
            audits
                .iter()
                .filter(|entry| entry.action == "card.approve"
                    && entry.target_id.as_deref() == Some(approve_card.as_str()))
                .count(),
            1
        );
        assert_eq!(view.approvals_for_card(&approve_card).unwrap().len(), 1);
        drop(view);
        drop(store);
    });
}

#[test]
fn periodic_reconcile_requeues_foreign_claims_even_future_lease_and_expired_local_claims() {
    use patrol_server::EngineCore;
    use patrol_server::NoopHooks;
    use std::sync::Arc;

    let dir = TestDir::new("engine-periodic-reclaim");
    let state = dir.state();
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    let now = 1_700_000_000_000_i64;
    let store = Arc::new(Store::open(StoreConfig::new(&state), now).unwrap());
    let actor = patrol_store::ActorContext::new(
        "system",
        patrol_store::ActorKind::System,
        patrol_store::Origin::System,
    );
    let seed_claim = |index: usize, claim_id: &str, lease_until: i64| {
        let card_id = format!("card_periodic_{index}");
        let dispatch_key = format!("{card_id}:spec:a0:fake");
        let execution_id = format!("exec_periodic_{index}");
        let outbox_id = format!("out_periodic_{index}");
        let card_id_m = card_id.clone();
        let dispatch_key_m = dispatch_key.clone();
        let execution_id_m = execution_id.clone();
        let outbox_id_m = outbox_id.clone();
        let claim_id = claim_id.to_string();
        let idx = index as i64;
        store
            .write(actor.clone(), now + idx, move |txn| {
                let mut card = patrol_store::NewCard::new(
                    card_id_m.clone(),
                    "repo",
                    format!("PER{index}"),
                    patrol_store::CardKind::Card,
                );
                card.title = "T".to_string();
                card.state = patrol_store::CardState::Running;
                card.stage = Some(patrol_store::Stage::Spec);
                card.version = 1;
                let card_audit = patrol_store::AuditRecord::new(
                    format!("aud-periodic-card-{index}"),
                    "card.seed",
                    "card",
                    "ok",
                );
                txn.create_card(&card_audit, card)?;
                let exec_audit = patrol_store::AuditRecord::new(
                    format!("aud-periodic-exec-{index}"),
                    "engine.seed",
                    "execution",
                    "ok",
                );
                txn.create_execution(
                    &exec_audit,
                    patrol_store::NewExecution {
                        id: execution_id_m.clone(),
                        card_id: card_id_m.clone(),
                        stage: patrol_store::Stage::Spec,
                        slot: "fake".to_string(),
                        harness: "fake".to_string(),
                        model: "fake".to_string(),
                        attempt: 0,
                        infra_retry: 0,
                        result_status: None,
                        candidate_sha: None,
                        state: ExecState::Creating,
                        dispatch_key: dispatch_key_m.clone(),
                    },
                )?;
                let out_audit = patrol_store::AuditRecord::new(
                    format!("aud-periodic-out-{index}"),
                    "engine.seed",
                    "outbox",
                    "ok",
                );
                txn.enqueue_outbox(
                    &out_audit,
                    patrol_store::NewOutbox {
                        id: outbox_id_m.clone(),
                        dispatch_key: dispatch_key_m.clone(),
                        effect_type: "fake".to_string(),
                        payload: "{}".to_string(),
                    },
                )?;
                let claim_audit = patrol_store::AuditRecord::new(
                    format!("aud-periodic-claim-{index}"),
                    "engine.seed",
                    "outbox",
                    "ok",
                );
                let lease_ms = lease_until - (now + idx);
                let claimed =
                    txn.claim_outbox(&claim_audit, &outbox_id_m, &claim_id, lease_ms.max(1))?;
                // Override lease_until to the exact requested deadline via direct SQL is not
                // exposed; use a fresh store-level reclaim check with lease_ms chosen so the
                // deadline equals lease_until (now+idx+lease_ms).
                let _ = claimed;
                Ok(())
            })
            .unwrap();
    };

    // Foreign instance claim with future lease -> stale only for periodic because owner is old.
    seed_claim(0, "oldinst:1", now + 10_000);
    // Local instance claim with future lease -> not stale until lease expires.
    seed_claim(1, "inst:2", now + 1_000);
    let engine = EngineCore::new(
        Arc::clone(&store),
        std::fs::symlink_metadata(&state).unwrap().uid(),
        Arc::new(NoopHooks),
        "inst".to_string(),
        1_000,
    );
    let report = engine.reconcile_periodic(now).unwrap();
    assert_eq!(report.requeued, 1, "foreign claim requeued: {report:?}");
    let view = store.read_view().unwrap();
    let foreign_key = "card_periodic_0:spec:a0:fake";
    let local_key = "card_periodic_1:spec:a0:fake";
    let foreign = view.outbox_by_dispatch_key(foreign_key).unwrap().unwrap();
    assert_eq!(foreign.status, OutboxStatus::Pending);
    assert!(foreign.claim_id.is_none());
    let local = view.outbox_by_dispatch_key(local_key).unwrap().unwrap();
    assert_eq!(local.status, OutboxStatus::Claimed);
    drop(view);
    // Advance injected now past local lease -> stale and requeued (short lease semantics).
    let later = now + 10_000;
    let report2 = engine.reconcile_periodic(later).unwrap();
    assert_eq!(
        report2.requeued, 1,
        "expired local claim requeued: {report2:?}"
    );
    let view = store.read_view().unwrap();
    let local = view.outbox_by_dispatch_key(local_key).unwrap().unwrap();
    assert_eq!(local.status, OutboxStatus::Pending);
    assert!(local.claim_id.is_none());
    let exec = view.execution_by_dispatch_key(local_key).unwrap().unwrap();
    assert_eq!(
        exec.state,
        ExecState::Creating,
        "requeue preserves execution state"
    );
    drop(view);
    drop(store);
}

#[test]
fn retry_stop_and_approve_commit_crash_replay_after_restart() {
    run_async(async {
        // Retry commit hook: command committed, response aborted with 500; restart replays the
        // stored result and never duplicates execution/outbox/audit.
        let dir = TestDir::new("crash-retry-commit");
        let state = dir.state();
        seed_admin(&state);
        let hooks = Arc::new(AbortHooks::new().checkpoint(EngineCheckpoint::AfterRetryCommit));
        let mut config = ServerConfig::new(&state, 0);
        config.hooks = hooks.clone();
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card = add_card(
            addr,
            &admin,
            "add-retry-crash",
            "RETRYCRASH",
            Some(r#"{"fake_fail_attempt":0}"#),
        );
        let started = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/start"),
            r#"{"request_id":"start-retry-crash","expected_version":0}"#,
        );
        assert_eq!(started.status, 200, "{}", started.body_text());
        let blocked = wait_card_state(addr, &admin, &card, "blocked");
        assert_eq!(blocked.json()["card"]["version"], 2);
        let retry_body = r#"{"request_id":"retry-crash","expected_version":2}"#;
        let retry = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/retry"),
            retry_body,
        );
        assert_eq!(retry.status, 500, "abort after retry commit");
        hooks.wait_entered();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let server2 = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr2 = server2.local_addr();
        let awaiting = wait_card_state(addr2, &admin, &card, "awaiting-approval");
        assert_eq!(awaiting.json()["card"]["version"], 4);
        assert_eq!(awaiting.json()["card"]["attempt"], 1);
        let replay = post_json(
            addr2,
            &admin,
            &format!("/api/cards/{card}/retry"),
            retry_body,
        );
        assert_eq!(replay.status, 200, "{}", replay.body_text());
        let replay_json = replay.json();
        assert_eq!(replay_json["card"]["state"], "running");
        assert_eq!(replay_json["card"]["version"], 3);
        assert_eq!(replay_json["card"]["attempt"], 1);
        assert_eq!(replay_json["dispatch_key"], format!("{card}:spec:a1:fake"));
        let replay_again = post_json(
            addr2,
            &admin,
            &format!("/api/cards/{card}/retry"),
            retry_body,
        );
        assert_eq!(replay_again.status, 200);
        assert_eq!(replay_again.body_text(), replay.body_text());
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        assert_eq!(view.executions_by_card(&card).unwrap().len(), 2);
        assert_eq!(
            view.requests_by_actor("u-admin")
                .unwrap()
                .iter()
                .filter(|request| request.action == "card.retry")
                .count(),
            1
        );
        assert_eq!(
            view.audit_entries()
                .unwrap()
                .iter()
                .filter(|entry| entry.action == "card.retry" && entry.result == "ok")
                .count(),
            1
        );
        assert_eq!(view.selections_for_card(&card).unwrap().len(), 1);
        drop(view);
        drop(store);

        // Stop commit hook: stop committed then 500; replay after restart returns the stored body
        // without another card update/audit.
        let dir = TestDir::new("crash-stop-commit");
        let state = dir.state();
        seed_admin(&state);
        let hooks = Arc::new(AbortHooks::new().checkpoint(EngineCheckpoint::AfterStopCommit));
        let mut config = ServerConfig::new(&state, 0);
        config.hooks = hooks.clone();
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card = add_card(addr, &admin, "add-stop-crash", "STOPCRASH", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card}/start"),
                r#"{"request_id":"start-stop-crash","expected_version":0}"#
            )
            .status,
            200
        );
        wait_card_state(addr, &admin, &card, "awaiting-approval");
        let stop_body = r#"{"request_id":"stop-crash","expected_version":2}"#;
        let stop = post_json(addr, &admin, &format!("/api/cards/{card}/stop"), stop_body);
        assert_eq!(stop.status, 500, "abort after stop commit");
        hooks.wait_entered();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let server2 = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr2 = server2.local_addr();
        let replay = post_json(addr2, &admin, &format!("/api/cards/{card}/stop"), stop_body);
        assert_eq!(replay.status, 200, "{}", replay.body_text());
        assert_eq!(replay.json()["card"]["state"], "stopped");
        assert_eq!(replay.json()["card"]["version"], 3);
        let replay_again = post_json(addr2, &admin, &format!("/api/cards/{card}/stop"), stop_body);
        assert_eq!(replay_again.status, 200);
        assert_eq!(replay_again.body_text(), replay.body_text());
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let stopped = view.card_by_id(&card).unwrap().unwrap();
        assert_eq!(stopped.state, patrol_store::CardState::Stopped);
        assert_eq!(stopped.version, 3);
        assert_eq!(
            view.audit_entries()
                .unwrap()
                .iter()
                .filter(|entry| entry.action == "card.stop" && entry.result == "ok")
                .count(),
            1
        );
        assert_eq!(
            view.requests_by_actor("u-admin")
                .unwrap()
                .iter()
                .filter(|request| request.action == "card.stop")
                .count(),
            1
        );
        drop(view);
        drop(store);

        // Approve commit hook: approve committed then 500; replay after restart returns the stored
        // approval/done body without a second approval or audit.
        let dir = TestDir::new("crash-approve-commit");
        let state = dir.state();
        seed_admin(&state);
        let hooks = Arc::new(AbortHooks::new().checkpoint(EngineCheckpoint::AfterApproveCommit));
        let mut config = ServerConfig::new(&state, 0);
        config.hooks = hooks.clone();
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card = add_card(addr, &admin, "add-approve-crash", "APPROVECRASH", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card}/start"),
                r#"{"request_id":"start-approve-crash","expected_version":0}"#
            )
            .status,
            200
        );
        let awaiting = wait_card_state(addr, &admin, &card, "awaiting-approval");
        let selection = awaiting.json()["selection_id"]
            .as_str()
            .unwrap()
            .to_string();
        let digest = awaiting.json()["digest"].as_str().unwrap().to_string();
        let approve_body = format!(
            r#"{{"request_id":"approve-crash","expected_version":2,"selection_id":"{selection}","digest":"{digest}"}}"#
        );
        let approve = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/approve"),
            &approve_body,
        );
        assert_eq!(approve.status, 500, "abort after approve commit");
        hooks.wait_entered();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let server2 = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr2 = server2.local_addr();
        let replay = post_json(
            addr2,
            &admin,
            &format!("/api/cards/{card}/approve"),
            &approve_body,
        );
        assert_eq!(replay.status, 200, "{}", replay.body_text());
        assert_eq!(replay.json()["card"]["state"], "done");
        assert_eq!(replay.json()["card"]["version"], 3);
        assert_eq!(replay.json()["self_approved"], true);
        let replay_again = post_json(
            addr2,
            &admin,
            &format!("/api/cards/{card}/approve"),
            &approve_body,
        );
        assert_eq!(replay_again.status, 200);
        assert_eq!(replay_again.body_text(), replay.body_text());
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        assert_eq!(view.approvals_for_card(&card).unwrap().len(), 1);
        assert_eq!(
            view.audit_entries()
                .unwrap()
                .iter()
                .filter(|entry| entry.action == "card.approve" && entry.result == "ok")
                .count(),
            1
        );
        assert_eq!(
            view.requests_by_actor("u-admin")
                .unwrap()
                .iter()
                .filter(|request| request.action == "card.approve")
                .count(),
            1
        );
        drop(view);
        drop(store);
    });
}

#[test]
fn recovery_checkpoints_cleanup_temps_and_close_reopen_keep_claims() {
    use patrol_server::EngineCore;
    use patrol_server::NoopHooks;
    use std::sync::Arc;

    let dir = TestDir::new("recovery-hook-checkpoints");
    let state = dir.state();
    seed_admin(&state);
    let uid = dir.uid();
    let now = 1_700_000_000_000_i64;
    {
        let store = Arc::new(Store::open(StoreConfig::new(&state), now).unwrap());
        let actor = patrol_store::ActorContext::new(
            "system",
            patrol_store::ActorKind::System,
            patrol_store::Origin::System,
        );
        store
            .write(actor.clone(), now, move |txn| {
                for (index, exec_state) in
                    [(0usize, ExecState::Intent), (1usize, ExecState::Creating)]
                {
                    let card_id = format!("card_recover_{index}");
                    let dispatch_key = format!("{card_id}:spec:a0:fake");
                    let execution_id = format!("exec_recover_{index}");
                    let outbox_id = format!("out_recover_{index}");
                    let mut card = patrol_store::NewCard::new(
                        card_id.clone(),
                        "repo",
                        format!("REC{index}"),
                        patrol_store::CardKind::Card,
                    );
                    card.title = "T".to_string();
                    card.state = patrol_store::CardState::Running;
                    card.stage = Some(patrol_store::Stage::Spec);
                    card.attempt = Some(0);
                    card.version = 1;
                    let card_audit = patrol_store::AuditRecord::new(
                        format!("aud-recover-card-{index}"),
                        "card.seed",
                        "card",
                        "ok",
                    );
                    txn.create_card(&card_audit, card)?;
                    let exec_audit = patrol_store::AuditRecord::new(
                        format!("aud-recover-exec-{index}"),
                        "engine.seed",
                        "execution",
                        "ok",
                    );
                    txn.create_execution(
                        &exec_audit,
                        patrol_store::NewExecution {
                            id: execution_id,
                            card_id,
                            stage: patrol_store::Stage::Spec,
                            slot: "fake".to_string(),
                            harness: "fake".to_string(),
                            model: "fake".to_string(),
                            attempt: 0,
                            infra_retry: 0,
                            result_status: None,
                            candidate_sha: None,
                            state: exec_state,
                            dispatch_key: dispatch_key.clone(),
                        },
                    )?;
                    let out_audit = patrol_store::AuditRecord::new(
                        format!("aud-recover-out-{index}"),
                        "engine.seed",
                        "outbox",
                        "ok",
                    );
                    txn.enqueue_outbox(
                        &out_audit,
                        patrol_store::NewOutbox {
                            id: outbox_id.clone(),
                            dispatch_key,
                            effect_type: "fake".to_string(),
                            payload: "{}".to_string(),
                        },
                    )?;
                    let claim_audit = patrol_store::AuditRecord::new(
                        format!("aud-recover-claim-{index}"),
                        "engine.seed",
                        "outbox",
                        "ok",
                    );
                    txn.claim_outbox(
                        &claim_audit,
                        &outbox_id,
                        &format!("oldinst:{index}"),
                        600_000,
                    )?;
                }
                Ok(())
            })
            .unwrap();
    }
    // A residual .tmp-* must be cleaned before BeforeRecovery aborts recovery.
    let effects = state.join("fake-effects");
    DirBuilder::new().mode(0o700).create(&effects).unwrap();
    let temp = effects.join(".tmp-leftover");
    std::fs::write(&temp, b"partial").unwrap();
    std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600)).unwrap();

    let store = Arc::new(Store::open(StoreConfig::new(&state), now).unwrap());
    let first_hooks = Arc::new(AbortHooks::new().checkpoint(EngineCheckpoint::BeforeRecovery));
    let first =
        EngineCore::new_with_instance(Arc::clone(&store), uid, first_hooks.clone(), 2_000).unwrap();
    let report = first.recover_on_boot(now + 1).unwrap();
    assert_eq!(report.cleaned_temps, 1, "{report:?}");
    assert_eq!(
        report.requeued, 0,
        "BeforeRecovery aborts before claim recovery"
    );
    assert!(!temp.exists(), "temp cleanup happens before BeforeRecovery");
    first_hooks.wait_entered();
    drop(first);
    {
        let view = store.read_view().unwrap();
        for index in 0..2 {
            let key = format!("card_recover_{index}:spec:a0:fake");
            let outbox = view.outbox_by_dispatch_key(&key).unwrap().unwrap();
            assert_eq!(outbox.status, OutboxStatus::Claimed);
        }
    }
    drop(store);

    // AfterRecoveryStep: process one claim then abort the recovery loop; next boot finishes.
    let store = Arc::new(Store::open(StoreConfig::new(&state), now + 10).unwrap());
    let step_hooks = Arc::new(AbortHooks::new().checkpoint(EngineCheckpoint::AfterRecoveryStep));
    let second =
        EngineCore::new_with_instance(Arc::clone(&store), uid, step_hooks.clone(), 2_000).unwrap();
    let report = second.recover_on_boot(now + 11).unwrap();
    assert_eq!(
        report.requeued, 1,
        "one entry per recovery step: {report:?}"
    );
    step_hooks.wait_entered();
    let mut pending = 0;
    let mut claimed = 0;
    {
        let view = store.read_view().unwrap();
        for index in 0..2 {
            let key = format!("card_recover_{index}:spec:a0:fake");
            let outbox = view.outbox_by_dispatch_key(&key).unwrap().unwrap();
            match outbox.status {
                OutboxStatus::Pending => {
                    pending += 1;
                    assert!(outbox.claim_id.is_none());
                }
                OutboxStatus::Claimed => claimed += 1,
                other => panic!("unexpected outbox status {other:?}"),
            }
        }
    }
    assert_eq!((pending, claimed), (1, 1));
    drop(second);
    drop(store);

    let store = Arc::new(Store::open(StoreConfig::new(&state), now + 20).unwrap());
    let third =
        EngineCore::new_with_instance(Arc::clone(&store), uid, Arc::new(NoopHooks), 2_000).unwrap();
    let report = third.recover_on_boot(now + 21).unwrap();
    assert_eq!(report.requeued, 1, "{report:?}");
    let view = store.read_view().unwrap();
    for (index, exec_state) in [(0usize, ExecState::Intent), (1usize, ExecState::Creating)] {
        let card_id = format!("card_recover_{index}");
        let key = format!("{card_id}:spec:a0:fake");
        let outbox = view.outbox_by_dispatch_key(&key).unwrap().unwrap();
        assert_eq!(outbox.status, OutboxStatus::Pending);
        assert!(outbox.claim_id.is_none());
        let exec = view.execution_by_dispatch_key(&key).unwrap().unwrap();
        assert_eq!(exec.state, exec_state, "requeue preserves execution state");
    }
    assert_eq!(
        final_witness_entries(&state),
        (0, 0),
        "recovery does not create effects"
    );
    drop(view);
    drop(third);
    drop(store);
}

#[test]
fn execution_active_codes_and_retry_stopped_new_attempt() {
    run_async(async {
        let dir = TestDir::new("engine-active");
        let state = dir.state();
        seed_admin(&state);
        let hooks = Arc::new(PauseHooks::new(PausePoint::Checkpoint(
            EngineCheckpoint::BeforeEffectGate,
        )));
        let mut config = ServerConfig::new(&state, 0);
        config.hooks = hooks.clone();
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card = add_card(addr, &admin, "add-active", "ACTIVE", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card}/start"),
                r#"{"request_id":"start-active","expected_version":0}"#
            )
            .status,
            200
        );
        hooks.wait_entered();
        let active_start = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/start"),
            r#"{"request_id":"start-again","expected_version":1}"#,
        );
        assert_eq!(active_start.status, 409, "{}", active_start.body_text());
        assert_eq!(active_start.json()["error"]["code"], "execution_active");
        assert_eq!(active_start.json()["card"]["state"], "running");
        assert_eq!(active_start.json()["card"]["version"], 1);
        let active_retry = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/retry"),
            r#"{"request_id":"retry-while-active","expected_version":1}"#,
        );
        assert_eq!(active_retry.status, 409, "{}", active_retry.body_text());
        assert_eq!(active_retry.json()["error"]["code"], "execution_active");
        hooks.release();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        // retry is allowed on a stopped card and allocates the next attempt/dispatch key.
        let dir = TestDir::new("engine-retry-stopped");
        let state = dir.state();
        seed_admin(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card = add_card(addr, &admin, "add-retry-stop", "RETRYSTOP", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card}/start"),
                r#"{"request_id":"start-rs","expected_version":0}"#
            )
            .status,
            200
        );
        wait_card_state(addr, &admin, &card, "awaiting-approval");
        let stopped = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/stop"),
            r#"{"request_id":"stop-rs","expected_version":2}"#,
        );
        assert_eq!(stopped.status, 200, "{}", stopped.body_text());
        assert_eq!(stopped.json()["card"]["state"], "stopped");
        assert_eq!(stopped.json()["card"]["version"], 3);
        let retried = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/retry"),
            r#"{"request_id":"retry-rs","expected_version":3}"#,
        );
        assert_eq!(retried.status, 200, "{}", retried.body_text());
        assert_eq!(retried.json()["card"]["state"], "running");
        assert_eq!(retried.json()["card"]["version"], 4);
        assert_eq!(retried.json()["card"]["attempt"], 1);
        assert_eq!(retried.json()["execution"]["state"], "intent");
        assert_eq!(retried.json()["execution"]["attempt"], 1);
        assert_eq!(
            retried.json()["dispatch_key"],
            format!("{card}:spec:a1:fake")
        );
        let awaiting = wait_card_state(addr, &admin, &card, "awaiting-approval");
        assert_eq!(awaiting.json()["card"]["version"], 5);
        assert_eq!(awaiting.json()["revision"], format!("{card}:spec:a1:fake"));
        let awaiting_json = awaiting.json();
        let execs = awaiting_json["executions"].as_array().unwrap();
        assert_eq!(execs.len(), 2);
        assert_eq!(execs[0]["state"], "accepted");
        assert_eq!(execs[1]["state"], "accepted");
        assert_eq!(execs[1]["attempt"], 1);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn retry_initiator_comes_from_retry_request_and_worker_audits_are_system() {
    run_async(async {
        let dir = TestDir::new("engine-retry-initiator");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let operator = pat_for(addr, "operator", "operator-password-123");
        let card = add_card(
            addr,
            &admin,
            "add-retry-initiator",
            "RETRYINIT",
            Some(r#"{"fake_fail_attempt":0}"#),
        );
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card}/start"),
                r#"{"request_id":"start-ri","expected_version":0}"#
            )
            .status,
            200
        );
        let blocked = wait_card_state(addr, &admin, &card, "blocked");
        assert_eq!(blocked.json()["card"]["stage"], "spec");
        assert_eq!(blocked.json()["executions"][0]["state"], "failed");
        assert_eq!(
            blocked.json()["executions"][0]["dispatch_key"],
            format!("{card}:spec:a0:fake")
        );
        assert_eq!(
            post_json(
                addr,
                &operator,
                &format!("/api/cards/{card}/retry"),
                r#"{"request_id":"retry-ri","expected_version":2}"#
            )
            .status,
            200
        );
        let awaiting = wait_card_state(addr, &operator, &card, "awaiting-approval");
        let selection = awaiting.json()["selection_id"]
            .as_str()
            .unwrap()
            .to_string();
        let digest = awaiting.json()["digest"].as_str().unwrap().to_string();
        assert_eq!(awaiting.json()["card"]["version"], 4);
        let approved = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/approve"),
            &format!(
                r#"{{"request_id":"approve-ri","expected_version":4,"selection_id":"{selection}","digest":"{digest}"}}"#
            ),
        );
        assert_eq!(approved.status, 200, "{}", approved.body_text());
        assert_eq!(approved.json()["self_approved"], false);
        assert_eq!(approved.json()["approval"]["initiator_id"], "u-operator");
        assert_eq!(approved.json()["approval"]["approver_id"], "u-admin");
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let selections = view.selections_for_card(&card).unwrap();
        assert_eq!(selections.len(), 1);
        assert_eq!(selections[0].initiator_id, "u-operator");
        assert_eq!(selections[0].actor_id, "system");
        assert_eq!(selections[0].approver_id.as_deref(), Some("u-admin"));
        let approval = view.approval_for_selection(&selection).unwrap().unwrap();
        assert!(!approval.self_approved);
        assert_eq!(approval.initiator_id, "u-operator");
        assert_eq!(approval.approver_id, "u-admin");
        let failed_key = format!("{card}:spec:a0:fake");
        let accepted_key = format!("{card}:spec:a1:fake");
        let failed_outbox = view.outbox_by_dispatch_key(&failed_key).unwrap().unwrap();
        assert_eq!(failed_outbox.status, OutboxStatus::Done);
        assert_eq!(
            failed_outbox.result.as_deref(),
            Some(format!("fake:failed:{failed_key}").as_str())
        );
        let accepted_outbox = view.outbox_by_dispatch_key(&accepted_key).unwrap().unwrap();
        assert_eq!(accepted_outbox.status, OutboxStatus::Done);
        assert_eq!(
            accepted_outbox.result.as_deref(),
            Some(format!("fake:accepted:{accepted_key}").as_str())
        );
        let audits = view.audit_entries().unwrap();
        for action in [
            "engine.execution",
            "engine.settle",
            "engine.selection.create",
            "engine.outbox.done",
        ] {
            let worker_audits: Vec<_> = audits
                .iter()
                .filter(|entry| entry.action == action)
                .collect();
            assert!(!worker_audits.is_empty(), "missing {action}");
            for entry in worker_audits {
                assert_eq!(entry.actor_id, "system", "{action}: {entry:?}");
                assert_eq!(entry.origin, patrol_store::Origin::System, "{action}");
            }
        }
        drop(view);
        drop(store);
    });
}

#[test]
fn stop_with_terminal_execution_id_rejected_while_active_and_active_stop_cancels() {
    run_async(async {
        // Scenario 1: a0 failed, retry creates active a1 (paused before effect gate). Stop citing
        // old terminal a0 (or divergent id) -> 409 execution_mismatch with no card/exec/outbox/
        // audit/request changes; releasing worker lets a1 continue to accepted/selection.
        let dir = TestDir::new("stop-sequential-execs-reject");
        let state = dir.state();
        seed_admin(&state);
        let hooks = Arc::new(PauseHooks::nth(
            PausePoint::Checkpoint(EngineCheckpoint::BeforeEffectGate),
            2,
        ));
        let mut config = ServerConfig::new(&state, 0);
        config.hooks = hooks.clone();
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card = add_card(
            addr,
            &admin,
            "add-stop-seq",
            "STOPSEQ",
            Some(r#"{"fake_fail_attempt":0}"#),
        );
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card}/start"),
                r#"{"request_id":"start-seq","expected_version":0}"#
            )
            .status,
            200
        );
        let blocked = wait_card_state(addr, &admin, &card, "blocked");
        let a0 = blocked.json()["executions"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(blocked.json()["executions"][0]["state"], "failed");
        let retried = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/retry"),
            r#"{"request_id":"retry-seq","expected_version":2}"#,
        );
        assert_eq!(retried.status, 200, "{}", retried.body_text());
        let a1 = retried.json()["execution"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(a0, a1);
        hooks.wait_entered();

        // Both a0 (terminal) and a1 (non-terminal running) exist; stop must target a1.
        let stop_old = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/stop"),
            &format!(r#"{{"request_id":"stop-old","expected_version":3,"execution_id":"{a0}"}}"#),
        );
        assert_eq!(stop_old.status, 409, "{}", stop_old.body_text());
        assert_eq!(stop_old.json()["error"]["code"], "execution_mismatch");
        assert_eq!(stop_old.json()["card"]["id"], card.as_str());
        assert_eq!(stop_old.json()["card"]["state"], "running");
        assert_eq!(stop_old.json()["card"]["version"], 3);
        let stop_divergent = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/stop"),
            r#"{"request_id":"stop-divergent","expected_version":3,"execution_id":"exec_missing"}"#,
        );
        assert_eq!(stop_divergent.status, 409, "{}", stop_divergent.body_text());
        assert_eq!(stop_divergent.json()["error"]["code"], "execution_mismatch");
        let unchanged = get_json(addr, &admin, &format!("/api/cards/{card}"));
        assert_eq!(unchanged.json()["card"]["state"], "running");
        assert_eq!(unchanged.json()["card"]["version"], 3);
        assert_eq!(unchanged.json()["card"]["attempt"], 1);
        let unchanged_execs = unchanged.json()["executions"].as_array().unwrap().clone();
        assert_eq!(unchanged_execs.len(), 2);
        assert_eq!(unchanged_execs[0]["id"], a0.as_str());
        assert_eq!(unchanged_execs[0]["state"], "failed");
        assert_eq!(unchanged_execs[1]["id"], a1.as_str());
        assert_eq!(unchanged_execs[1]["state"], "running");
        assert!(unchanged.json()["selection_id"].is_null());

        // Release the worker: a1 continues and finishes accepted with a current selection.
        hooks.release();
        let awaiting = wait_card_state(addr, &admin, &card, "awaiting-approval");
        assert_eq!(awaiting.json()["card"]["version"], 4);
        let awaiting_json = awaiting.json();
        let awaiting_execs = awaiting_json["executions"].as_array().unwrap();
        assert_eq!(awaiting_execs.len(), 2);
        assert_eq!(awaiting_execs[1]["id"], a1.as_str());
        assert_eq!(awaiting_execs[1]["state"], "accepted");
        assert!(awaiting_json["selection_id"].is_string());
        // With no non-terminal execution left, stop of awaiting-approval may cite the terminal
        // a1 and stops the card per the normal rule (execution stays accepted).
        let stopped_terminal = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/stop"),
            &format!(
                r#"{{"request_id":"stop-terminal","expected_version":4,"execution_id":"{a1}"}}"#
            ),
        );
        assert_eq!(
            stopped_terminal.status,
            200,
            "{}",
            stopped_terminal.body_text()
        );
        assert_eq!(stopped_terminal.json()["card"]["state"], "stopped");
        assert_eq!(stopped_terminal.json()["card"]["version"], 5);
        assert_eq!(stopped_terminal.json()["execution"]["id"], a1.as_str());
        assert_eq!(stopped_terminal.json()["execution"]["state"], "accepted");
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        assert_eq!(
            view.audit_entries()
                .unwrap()
                .iter()
                .filter(|entry| entry.action == "card.stop" && entry.result == "ok")
                .count(),
            1,
            "only the valid stop writes a success audit; rejected stop ids wrote none"
        );
        assert_eq!(
            view.requests_by_actor("u-admin")
                .unwrap()
                .iter()
                .filter(|request| request.action == "card.stop")
                .count(),
            1,
            "rejected stop requests are not persisted"
        );
        let execs = view.executions_by_card(&card).unwrap();
        assert_eq!(execs.len(), 2);
        assert_eq!(execs[0].state, ExecState::Failed);
        assert_eq!(execs[1].state, ExecState::Accepted);
        drop(view);
        drop(store);

        // Scenario 2: a1 active paused; stop citing a1 cancels a1/outbox and stops card; release
        // worker publishes no witness and leaves no orphan running execution.
        let dir = TestDir::new("stop-active-a1-cancels");
        let state = dir.state();
        seed_admin(&state);
        let hooks = Arc::new(PauseHooks::nth(
            PausePoint::Checkpoint(EngineCheckpoint::BeforeEffectGate),
            2,
        ));
        let mut config = ServerConfig::new(&state, 0);
        config.hooks = hooks.clone();
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card = add_card(
            addr,
            &admin,
            "add-stop-a1",
            "STOPA1",
            Some(r#"{"fake_fail_attempt":0}"#),
        );
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card}/start"),
                r#"{"request_id":"start-a1","expected_version":0}"#
            )
            .status,
            200
        );
        let blocked = wait_card_state(addr, &admin, &card, "blocked");
        let a0 = blocked.json()["executions"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let retried = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/retry"),
            r#"{"request_id":"retry-a1","expected_version":2}"#,
        );
        assert_eq!(retried.status, 200, "{}", retried.body_text());
        let a1 = retried.json()["execution"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        hooks.wait_entered();
        let stop_a1 = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/stop"),
            &format!(r#"{{"request_id":"stop-a1","expected_version":3,"execution_id":"{a1}"}}"#),
        );
        assert_eq!(stop_a1.status, 200, "{}", stop_a1.body_text());
        assert_eq!(stop_a1.json()["card"]["state"], "stopped");
        assert_eq!(stop_a1.json()["card"]["version"], 4);
        assert_eq!(stop_a1.json()["execution"]["id"], a1.as_str());
        assert_eq!(stop_a1.json()["execution"]["state"], "cancelled");
        hooks.release();
        std::thread::sleep(Duration::from_millis(150));
        let after = get_json(addr, &admin, &format!("/api/cards/{card}"));
        assert_eq!(after.json()["card"]["state"], "stopped");
        assert_eq!(after.json()["card"]["version"], 4);
        let after_execs = after.json()["executions"].as_array().unwrap().clone();
        assert_eq!(after_execs.len(), 2);
        assert_eq!(after_execs[0]["id"], a0.as_str());
        assert_eq!(after_execs[0]["state"], "failed");
        assert_eq!(after_execs[1]["id"], a1.as_str());
        assert_eq!(after_execs[1]["state"], "cancelled");
        assert!(after.json()["selection_id"].is_null());
        let (finals, temps) = final_witness_entries(&state);
        assert_eq!(
            (finals, temps),
            (1, 0),
            "only the failed a0 witness exists; cancelled a1 publishes no effect"
        );
        let effects = state.join("fake-effects");
        assert!(!effects
            .join(patrol_store::sha256_hex(
                format!("{card}:spec:a1:fake").as_bytes()
            ))
            .exists());
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let execs = view.executions_by_card(&card).unwrap();
        assert_eq!(execs.len(), 2);
        assert_eq!(execs[0].state, ExecState::Failed);
        assert_eq!(execs[1].state, ExecState::Cancelled);
        let a0_key = format!("{card}:spec:a0:fake");
        let a1_key = format!("{card}:spec:a1:fake");
        let a0_outbox = view.outbox_by_dispatch_key(&a0_key).unwrap().unwrap();
        assert_eq!(a0_outbox.status, OutboxStatus::Done);
        assert_eq!(
            a0_outbox.result.as_deref(),
            Some(format!("fake:failed:{a0_key}").as_str())
        );
        let a1_outbox = view.outbox_by_dispatch_key(&a1_key).unwrap().unwrap();
        assert_eq!(a1_outbox.status, OutboxStatus::Done);
        assert_eq!(a1_outbox.result.as_deref(), Some("cancelled"));
        assert!(view.selections_for_card(&card).unwrap().is_empty());
        assert!(!view
            .audit_entries()
            .unwrap()
            .iter()
            .any(|entry| entry.action == "engine.selection.create"));
        drop(view);
        drop(store);
    });
}

#[test]
fn recovery_valid_checksum_with_unparseable_fake_result_stays_uncertain() {
    use patrol_server::witness::EffectWitness;
    use patrol_server::EngineCore;
    use patrol_server::NoopHooks;
    use std::sync::Arc;

    let dir = TestDir::new("recovery-invalid-result-parse");
    let state = dir.state();
    seed_admin(&state);
    let uid = dir.uid();
    let now = 1_700_000_000_000_i64;
    let card_id = "card_bad_result";
    let dispatch_key = format!("{card_id}:spec:a0:fake");
    let execution_id = "exec_bad_result";
    {
        let store = Store::open(StoreConfig::new(&state), now).unwrap();
        let actor = patrol_store::ActorContext::new(
            "system",
            patrol_store::ActorKind::System,
            patrol_store::Origin::System,
        );
        let card_id_owned = card_id.to_string();
        let dispatch_key_owned = dispatch_key.clone();
        let execution_id_owned = execution_id.to_string();
        store
            .write(actor, now, move |txn| {
                let mut card = patrol_store::NewCard::new(
                    card_id_owned.clone(),
                    "repo",
                    "BADRES",
                    patrol_store::CardKind::Card,
                );
                card.title = "T".to_string();
                card.state = patrol_store::CardState::Running;
                card.stage = Some(patrol_store::Stage::Spec);
                card.attempt = Some(0);
                card.version = 1;
                let card_audit =
                    patrol_store::AuditRecord::new("aud-bad-card", "card.seed", "card", "ok");
                txn.create_card(&card_audit, card)?;
                let exec_audit = patrol_store::AuditRecord::new(
                    "aud-bad-exec",
                    "engine.seed",
                    "execution",
                    "ok",
                );
                txn.create_execution(
                    &exec_audit,
                    patrol_store::NewExecution {
                        id: execution_id_owned,
                        card_id: card_id_owned,
                        stage: patrol_store::Stage::Spec,
                        slot: "fake".to_string(),
                        harness: "fake".to_string(),
                        model: "fake".to_string(),
                        attempt: 0,
                        infra_retry: 0,
                        result_status: None,
                        candidate_sha: None,
                        state: ExecState::Running,
                        dispatch_key: dispatch_key_owned.clone(),
                    },
                )?;
                let out_audit =
                    patrol_store::AuditRecord::new("aud-bad-out", "engine.seed", "outbox", "ok");
                txn.enqueue_outbox(
                    &out_audit,
                    patrol_store::NewOutbox {
                        id: "out_bad_result".to_string(),
                        dispatch_key: dispatch_key_owned,
                        effect_type: "fake".to_string(),
                        payload: "{}".to_string(),
                    },
                )?;
                let claim_audit =
                    patrol_store::AuditRecord::new("aud-bad-claim", "engine.seed", "outbox", "ok");
                txn.claim_outbox(&claim_audit, "out_bad_result", "oldinst:1", 600_000)?;
                Ok(())
            })
            .unwrap();
    }
    // A checksummed record whose result is not a canonical fake accepted/failed result is
    // published (the witness layer checks integrity/length, settlement must parse the result).
    let witness = EffectWitness::new(&state, uid);
    let published = witness
        .publish(&dispatch_key, execution_id, "garbage-result", &NoopHooks)
        .unwrap();
    assert!(matches!(
        published,
        patrol_server::witness::PublishOutcome::Published(_)
    ));
    let store = Arc::new(Store::open(StoreConfig::new(&state), now + 10).unwrap());
    let engine =
        EngineCore::new_with_instance(Arc::clone(&store), uid, Arc::new(NoopHooks), 2_000).unwrap();
    let report = engine.recover_on_boot(now + 11).unwrap();
    assert_eq!(report.uncertain, 1, "{report:?}");
    let view = store.read_view().unwrap();
    let card = view.card_by_id(card_id).unwrap().unwrap();
    assert_eq!(card.state, patrol_store::CardState::Running);
    assert_eq!(card.version, 1);
    let exec = view
        .execution_by_dispatch_key(&dispatch_key)
        .unwrap()
        .unwrap();
    assert_eq!(exec.state, ExecState::Uncertain);
    let outbox = view.outbox_by_dispatch_key(&dispatch_key).unwrap().unwrap();
    assert_eq!(outbox.status, OutboxStatus::Uncertain);
    assert!(view.selections_for_card(card_id).unwrap().is_empty());
    drop(view);
    drop(store);
}

#[allow(clippy::too_many_arguments)]
fn seed_direct_store(
    state: &Path,
    now: i64,
    card_id: &str,
    card_state: patrol_store::CardState,
    stage: Option<patrol_store::Stage>,
    card_version: i64,
    execution_id: &str,
    exec_state: ExecState,
    dispatch_key: &str,
    outbox_status: OutboxStatus,
) -> Arc<Store> {
    use std::sync::Arc;
    let store = Arc::new(Store::open(StoreConfig::new(state), now).unwrap());
    let actor = patrol_store::ActorContext::new(
        "system",
        patrol_store::ActorKind::System,
        patrol_store::Origin::System,
    );
    let card_id_owned = card_id.to_string();
    let execution_id_owned = execution_id.to_string();
    let dispatch_key_owned = dispatch_key.to_string();
    let outbox_id = format!("out_{execution_id}");
    store
        .write(actor, now, move |txn| {
            let mut card = patrol_store::NewCard::new(
                card_id_owned.clone(),
                "repo",
                "KEYS",
                patrol_store::CardKind::Card,
            );
            card.title = "T".to_string();
            card.state = card_state;
            card.stage = stage;
            card.attempt = Some(0);
            card.version = card_version;
            let card_audit = patrol_store::AuditRecord::new(
                format!("aud-card-{card_id_owned}"),
                "card.seed",
                "card",
                "ok",
            );
            txn.create_card(&card_audit, card)?;
            let exec_audit = patrol_store::AuditRecord::new(
                format!("aud-exec-{execution_id_owned}"),
                "engine.seed",
                "execution",
                "ok",
            );
            txn.create_execution(
                &exec_audit,
                patrol_store::NewExecution {
                    id: execution_id_owned.clone(),
                    card_id: card_id_owned.clone(),
                    stage: patrol_store::Stage::Spec,
                    slot: "fake".to_string(),
                    harness: "fake".to_string(),
                    model: "fake".to_string(),
                    attempt: 0,
                    infra_retry: 0,
                    result_status: None,
                    candidate_sha: None,
                    state: exec_state,
                    dispatch_key: dispatch_key_owned.clone(),
                },
            )?;
            let out_audit = patrol_store::AuditRecord::new(
                format!("aud-out-{execution_id_owned}"),
                "engine.seed",
                "outbox",
                "ok",
            );
            txn.enqueue_outbox(
                &out_audit,
                patrol_store::NewOutbox {
                    id: outbox_id.clone(),
                    dispatch_key: dispatch_key_owned,
                    effect_type: "fake".to_string(),
                    payload: "{}".to_string(),
                },
            )?;
            if outbox_status == OutboxStatus::Claimed {
                let claim_audit = patrol_store::AuditRecord::new(
                    format!("aud-claim-{execution_id_owned}"),
                    "engine.seed",
                    "outbox",
                    "ok",
                );
                txn.claim_outbox(&claim_audit, &outbox_id, "oldinst:1", 600_000)?;
            }
            Ok(())
        })
        .unwrap();
    store
}

#[test]
fn witness_execution_id_mismatch_recovery_is_uncertain_without_selection() {
    use patrol_server::witness::{EffectWitness, PublishOutcome};
    use patrol_server::EngineCore;
    use patrol_server::NoopHooks;
    use std::sync::Arc;

    let dir = TestDir::new("witness-exec-mismatch");
    let state = dir.state();
    seed_admin(&state);
    let uid = dir.uid();
    let now = 1_700_000_000_000_i64;
    let card_id = "card_exec_mismatch";
    let dispatch_key = format!("{card_id}:spec:a0:fake");
    let execution_id = "exec_expected";
    let store = seed_direct_store(
        &state,
        now,
        card_id,
        patrol_store::CardState::Running,
        Some(patrol_store::Stage::Spec),
        1,
        execution_id,
        ExecState::Running,
        &dispatch_key,
        OutboxStatus::Claimed,
    );
    let witness = EffectWitness::new(&state, uid);
    let result = patrol_engine::result_for(&dispatch_key, patrol_engine::FakeOutcome::Accepted);
    let outcome = witness
        .publish(&dispatch_key, "exec_someone_else", &result, &NoopHooks)
        .unwrap();
    assert!(matches!(outcome, PublishOutcome::Published(_)));
    let engine =
        EngineCore::new_with_instance(Arc::clone(&store), uid, Arc::new(NoopHooks), 2_000).unwrap();
    let report = engine.recover_on_boot(now + 1).unwrap();
    assert_eq!(report.uncertain, 1, "{report:?}");
    let view = store.read_view().unwrap();
    let card = view.card_by_id(card_id).unwrap().unwrap();
    assert_eq!(card.state, patrol_store::CardState::Running);
    assert_eq!(card.version, 1);
    let exec = view
        .execution_by_dispatch_key(&dispatch_key)
        .unwrap()
        .unwrap();
    assert_eq!(exec.id, execution_id);
    assert_eq!(exec.state, ExecState::Uncertain);
    let outbox = view.outbox_by_dispatch_key(&dispatch_key).unwrap().unwrap();
    assert_eq!(outbox.status, OutboxStatus::Uncertain);
    assert_eq!(outbox.result.as_deref(), Some("witness_execution_mismatch"));
    assert!(view.selections_for_card(card_id).unwrap().is_empty());
    drop(view);
    drop(store);
}

#[test]
fn live_settlement_propagates_uncertain_reason_from_origin() {
    use patrol_server::NoopHooks;
    use patrol_server::{EngineCore, ProcessOutcome};
    use std::sync::Arc;

    let dir = TestDir::new("live-uncertain-reason");
    let state = dir.state();
    seed_admin(&state);
    let uid = dir.uid();
    let now = 1_700_000_000_000_i64;
    let card_id = "card_reason";
    let dispatch_key = format!("{card_id}:spec:a0:fake");
    let execution_id = "exec_reason";
    // No persisted start/retry request -> accepted settlement fails at find_initiator and must
    // return ProcessOutcome::Uncertain with that real reason, not witness_result_invalid.
    let store = seed_direct_store(
        &state,
        now,
        card_id,
        patrol_store::CardState::Running,
        Some(patrol_store::Stage::Spec),
        1,
        execution_id,
        ExecState::Intent,
        &dispatch_key,
        OutboxStatus::Pending,
    );
    let engine =
        EngineCore::new_with_instance(Arc::clone(&store), uid, Arc::new(NoopHooks), 2_000).unwrap();
    let outcome = engine.process_next(now + 1).unwrap();
    match outcome {
        ProcessOutcome::Uncertain { reason, .. } => {
            assert_eq!(reason, "initiator_missing", "{reason}");
        }
        other => panic!("expected uncertain initiator_missing, got {other:?}"),
    }
    let view = store.read_view().unwrap();
    let card = view.card_by_id(card_id).unwrap().unwrap();
    assert_eq!(card.state, patrol_store::CardState::Running);
    assert_eq!(card.version, 1);
    let exec = view
        .execution_by_dispatch_key(&dispatch_key)
        .unwrap()
        .unwrap();
    assert_eq!(exec.state, ExecState::Uncertain);
    let outbox = view.outbox_by_dispatch_key(&dispatch_key).unwrap().unwrap();
    assert_eq!(outbox.status, OutboxStatus::Uncertain);
    assert_eq!(outbox.result.as_deref(), Some("initiator_missing"));
    assert!(view.selections_for_card(card_id).unwrap().is_empty());
    drop(view);
    drop(store);
}

#[test]
fn failed_settlement_with_stopped_card_closes_execution_and_outbox_only() {
    use patrol_server::witness::{EffectWitness, PublishOutcome};
    use patrol_server::EngineCore;
    use patrol_server::NoopHooks;
    use std::sync::Arc;

    let dir = TestDir::new("failed-stopped-card");
    let state = dir.state();
    seed_admin(&state);
    let uid = dir.uid();
    let now = 1_700_000_000_000_i64;
    let card_id = "card_failed_stopped";
    let dispatch_key = format!("{card_id}:spec:a0:fake");
    let execution_id = "exec_failed_stopped";
    let store = seed_direct_store(
        &state,
        now,
        card_id,
        patrol_store::CardState::Stopped,
        Some(patrol_store::Stage::Spec),
        2,
        execution_id,
        ExecState::Running,
        &dispatch_key,
        OutboxStatus::Claimed,
    );
    let witness = EffectWitness::new(&state, uid);
    let result = patrol_engine::result_for(&dispatch_key, patrol_engine::FakeOutcome::Failed);
    let outcome = witness
        .publish(&dispatch_key, execution_id, &result, &NoopHooks)
        .unwrap();
    assert!(matches!(outcome, PublishOutcome::Published(_)));
    let engine =
        EngineCore::new_with_instance(Arc::clone(&store), uid, Arc::new(NoopHooks), 2_000).unwrap();
    let report = engine.recover_on_boot(now + 1).unwrap();
    assert_eq!(report.settled, 1, "{report:?}");
    let view = store.read_view().unwrap();
    let card = view.card_by_id(card_id).unwrap().unwrap();
    assert_eq!(card.state, patrol_store::CardState::Stopped);
    assert_eq!(card.version, 2, "stopped card must not be updated");
    let exec = view
        .execution_by_dispatch_key(&dispatch_key)
        .unwrap()
        .unwrap();
    assert_eq!(exec.state, ExecState::Failed);
    let outbox = view.outbox_by_dispatch_key(&dispatch_key).unwrap().unwrap();
    assert_eq!(outbox.status, OutboxStatus::Done);
    assert_eq!(
        outbox.result.as_deref(),
        Some(format!("fake:failed:{dispatch_key}").as_str())
    );
    assert!(view.selections_for_card(card_id).unwrap().is_empty());
    assert!(!view
        .audit_entries()
        .unwrap()
        .iter()
        .any(|entry| entry.action == "engine.selection.create"));
    drop(view);
    drop(store);
}

#[test]
fn idle_engine_does_not_open_writer_transaction_before_pending_outbox() {
    use patrol_server::{EngineCore, ProcessOutcome};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct CountClaimWrites {
        count: Arc<AtomicUsize>,
    }
    impl EngineHooks for CountClaimWrites {
        fn checkpoint(&self, point: EngineCheckpoint) -> HookAction {
            if point == EngineCheckpoint::BeforeClaimWrite {
                self.count.fetch_add(1, Ordering::SeqCst);
            }
            HookAction::Continue
        }
    }

    let dir = TestDir::new("idle-no-writer");
    let state = dir.state();
    seed_admin(&state);
    let now = 1_700_000_000_000_i64;
    let store = Arc::new(Store::open(StoreConfig::new(&state), now).unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let engine = EngineCore::new_with_instance(
        Arc::clone(&store),
        dir.uid(),
        Arc::new(CountClaimWrites {
            count: Arc::clone(&count),
        }),
        2_000,
    )
    .unwrap();
    for tick in 0..5 {
        let outcome = engine.process_next(now + tick).unwrap();
        assert!(matches!(outcome, ProcessOutcome::Idle), "{outcome:?}");
    }
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "idle claim must not open a writer transaction"
    );
    drop(engine);
    drop(store);
}

#[test]
fn same_request_id_with_other_execution_id_or_digest_is_request_mismatch() {
    run_async(async {
        let dir = TestDir::new("request-payload-gate");
        let state = dir.state();
        seed_admin(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        // Stop: same request_id with a different execution_id is request_mismatch.
        let card = add_card(addr, &admin, "add-gate-stop", "GATESTOP", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card}/start"),
                r#"{"request_id":"start-gate-stop","expected_version":0}"#
            )
            .status,
            200
        );
        let awaiting = wait_card_state(addr, &admin, &card, "awaiting-approval");
        let a0 = awaiting.json()["executions"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let stop_body = format!(
            r#"{{"request_id":"stop-payload-gate","expected_version":2,"execution_id":"{a0}"}}"#
        );
        let stopped = post_json(addr, &admin, &format!("/api/cards/{card}/stop"), &stop_body);
        assert_eq!(stopped.status, 200, "{}", stopped.body_text());
        assert_eq!(stopped.json()["card"]["state"], "stopped");
        let replay = post_json(addr, &admin, &format!("/api/cards/{card}/stop"), &stop_body);
        assert_eq!(replay.status, 200);
        assert_eq!(replay.body_text(), stopped.body_text());
        for changed in [
            r#"{"request_id":"stop-payload-gate","expected_version":2,"execution_id":"exec_other"}"#.to_string(),
            r#"{"request_id":"stop-payload-gate","expected_version":2}"#.to_string(),
        ] {
            let mismatch = post_json(addr, &admin, &format!("/api/cards/{card}/stop"), &changed);
            assert_eq!(mismatch.status, 409, "{}", mismatch.body_text());
            assert_eq!(mismatch.json()["error"]["code"], "request_mismatch");
            assert!(mismatch.json().get("card").is_none());
        }
        let show_stop = get_json(addr, &admin, &format!("/api/cards/{card}"));
        assert_eq!(show_stop.json()["card"]["state"], "stopped");
        assert_eq!(show_stop.json()["card"]["version"], 3);

        // Approve: same request_id with a different digest or selection_id is request_mismatch.
        let card2 = add_card(addr, &admin, "add-gate-approve", "GATEAPPROVE", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card2}/start"),
                r#"{"request_id":"start-gate-approve","expected_version":0}"#
            )
            .status,
            200
        );
        let awaiting = wait_card_state(addr, &admin, &card2, "awaiting-approval");
        let selection = awaiting.json()["selection_id"]
            .as_str()
            .unwrap()
            .to_string();
        let digest = awaiting.json()["digest"].as_str().unwrap().to_string();
        let approve_body = format!(
            r#"{{"request_id":"approve-payload-gate","expected_version":2,"selection_id":"{selection}","digest":"{digest}"}}"#
        );
        let approved = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card2}/approve"),
            &approve_body,
        );
        assert_eq!(approved.status, 200, "{}", approved.body_text());
        assert_eq!(approved.json()["card"]["state"], "done");
        for changed in [
            format!(
                r#"{{"request_id":"approve-payload-gate","expected_version":2,"selection_id":"{selection}","digest":"{}"}}"#,
                "0".repeat(64)
            ),
            format!(
                r#"{{"request_id":"approve-payload-gate","expected_version":2,"selection_id":"sel_other","digest":"{digest}"}}"#
            ),
        ] {
            let mismatch = post_json(
                addr,
                &admin,
                &format!("/api/cards/{card2}/approve"),
                &changed,
            );
            assert_eq!(mismatch.status, 409, "{}", mismatch.body_text());
            assert_eq!(mismatch.json()["error"]["code"], "request_mismatch");
            assert!(mismatch.json().get("card").is_none());
        }
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        assert_eq!(view.approvals_for_card(&card2).unwrap().len(), 1);
        let audits = view.audit_entries().unwrap();
        assert_eq!(
            audits
                .iter()
                .filter(|entry| entry.action == "card.stop" && entry.result == "ok")
                .count(),
            1
        );
        assert_eq!(
            audits
                .iter()
                .filter(|entry| entry.action == "card.approve" && entry.result == "ok")
                .count(),
            1
        );
        // Outbox payload exposes the full dispatch context for the fake worker/gate.
        let key = format!("{card}:spec:a0:fake");
        let outbox = view.outbox_by_dispatch_key(&key).unwrap().unwrap();
        let payload: serde_json::Value = serde_json::from_str(&outbox.payload).unwrap();
        assert_eq!(payload["attempt"], 0);
        assert_eq!(payload["card_id"], card.as_str());
        assert_eq!(payload["dispatch_key"], key.as_str());
        assert_eq!(payload["execution_id"], a0.as_str());
        assert_eq!(payload["harness"], "fake");
        assert_eq!(payload["model"], "fake");
        assert_eq!(payload["slot"], "fake");
        assert_eq!(payload["stage"], "spec");
        drop(view);
        drop(store);
    });
}

#[test]
fn worker_loop_periodic_reconcile_requeues_foreign_claim_while_running() {
    run_async(async {
        let dir = TestDir::new("worker-periodic-wiring");
        let state = dir.state();
        seed_admin(&state);
        let hooks = Arc::new(PauseHooks::new(PausePoint::Checkpoint(
            EngineCheckpoint::BeforeEffectGate,
        )));
        let mut config = ServerConfig::new(&state, 0);
        config.hooks = hooks.clone();
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card = add_card(addr, &admin, "add-periodic-wire", "PERIODICWIRE", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card}/start"),
                r#"{"request_id":"start-periodic-wire","expected_version":0}"#
            )
            .status,
            200
        );
        hooks.wait_entered();
        let key = format!("{card}:spec:a0:fake");
        // Simulate a claim left by another daemon instance while this worker is paused before the
        // gate. Releasing lets the live worker loop recover it through periodic reconciliation
        // (not boot recovery, which already ran before the server accepted HTTP).
        let external = rusqlite::Connection::open(state.join("patrol.db")).unwrap();
        let changed = external
            .execute(
                "UPDATE outbox SET claim_id = 'oldinst:99' WHERE dispatch_key = ?1",
                [&key],
            )
            .unwrap();
        assert_eq!(changed, 1);
        drop(external);
        hooks.release();
        let awaiting = wait_card_state(addr, &admin, &card, "awaiting-approval");
        assert_eq!(awaiting.json()["card"]["version"], 2);
        let awaiting_json = awaiting.json();
        assert_eq!(awaiting_json["executions"][0]["state"], "accepted");
        assert!(awaiting_json["selection_id"].is_string());
        assert_eq!(awaiting_json["revision"], key.as_str());
        assert_eq!(final_witness_entries(&state), (1, 0));
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let exec = view.execution_by_dispatch_key(&key).unwrap().unwrap();
        assert_eq!(exec.state, ExecState::Accepted);
        let outbox = view.outbox_by_dispatch_key(&key).unwrap().unwrap();
        assert_eq!(outbox.status, OutboxStatus::Done);
        assert_eq!(
            outbox.result.as_deref(),
            Some(format!("fake:accepted:{key}").as_str())
        );
        assert_eq!(view.selections_for_card(&card).unwrap().len(), 1);
        drop(view);
        drop(store);
    });
}

#[test]
fn publication_failure_without_effect_marks_uncertain_and_blocks_commands() {
    run_async(async {
        let dir = TestDir::new("publish-fail-no-effect");
        let state = dir.state();
        seed_admin(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let effects = state.join("fake-effects");
        DirBuilder::new().mode(0o700).create(&effects).unwrap();
        std::fs::set_permissions(&effects, std::fs::Permissions::from_mode(0o500)).unwrap();
        let card = add_card(addr, &admin, "add-pub-fail", "PUBFAIL", None);
        assert_eq!(
            post_json(
                addr,
                &admin,
                &format!("/api/cards/{card}/start"),
                r#"{"request_id":"start-pub-fail","expected_version":0}"#
            )
            .status,
            200
        );
        let started = Instant::now();
        let show = loop {
            let show = get_json(addr, &admin, &format!("/api/cards/{card}"));
            if show.status == 200
                && show.json()["executions"]
                    .as_array()
                    .is_some_and(|execs| execs.len() == 1 && execs[0]["state"] == "uncertain")
            {
                break show;
            }
            if started.elapsed() > Duration::from_secs(10) {
                panic!(
                    "publish failure did not become uncertain: {}",
                    show.body_text()
                );
            }
            std::thread::yield_now();
        };
        assert_eq!(show.json()["card"]["state"], "running");
        assert_eq!(show.json()["card"]["version"], 1);
        assert!(show.json()["selection_id"].is_null());
        assert_eq!(show.json()["executions"][0]["state"], "uncertain");
        assert_eq!(show.json()["executions"][0]["result_status"], "uncertain");
        // Proven zero-effect directory (0500, 0 child files): no witness was published.
        assert_eq!(std::fs::read_dir(&effects).unwrap().count(), 0);
        let start_again = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/start"),
            r#"{"request_id":"start-pub-fail-2","expected_version":1}"#,
        );
        assert_eq!(start_again.status, 409);
        assert_eq!(start_again.json()["error"]["code"], "execution_uncertain");
        let retry_again = post_json(
            addr,
            &admin,
            &format!("/api/cards/{card}/retry"),
            r#"{"request_id":"retry-pub-fail","expected_version":1}"#,
        );
        assert_eq!(retry_again.status, 409);
        assert_eq!(retry_again.json()["error"]["code"], "execution_uncertain");
        std::fs::set_permissions(&effects, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let key = format!("{card}:spec:a0:fake");
        let exec = view.execution_by_dispatch_key(&key).unwrap().unwrap();
        assert_eq!(exec.state, ExecState::Uncertain);
        let outbox = view.outbox_by_dispatch_key(&key).unwrap().unwrap();
        assert_eq!(outbox.status, OutboxStatus::Uncertain);
        assert_eq!(outbox.result.as_deref(), Some("witness_publish_failed"));
        assert!(view.selections_for_card(&card).unwrap().is_empty());
        drop(view);
        drop(store);
    });
}

#[test]
fn boot_recovery_reports_invalid_tmp_entry_cause_and_recovers_after_fix() {
    run_async(async {
        for mode in ["directory", "symlink"] {
            let dir = TestDir::new(&format!("tmp-entry-{mode}"));
            let state = dir.state();
            seed_admin(&state);
            let effects = state.join("fake-effects");
            DirBuilder::new().mode(0o700).create(&effects).unwrap();
            let bad_temp = effects.join(".tmp-bad");
            if mode == "directory" {
                DirBuilder::new().mode(0o700).create(&bad_temp).unwrap();
            } else {
                let target = state.join("target");
                std::fs::write(&target, b"x").unwrap();
                std::os::unix::fs::symlink(&target, &bad_temp).unwrap();
            }
            let error = match start(ServerConfig::new(&state, 0)).await {
                Ok(server) => {
                    assert_eq!(
                        server.shutdown().await,
                        patrol_server::ShutdownOutcome::Graceful
                    );
                    panic!("{mode}: boot must fail-closed on invalid .tmp entry");
                }
                Err(error) => error,
            };
            let message = error.to_string();
            assert_eq!(error_code_label(&error), "engine");
            assert!(message.contains("engine recovery failed"), "{message}");
            assert!(message.contains("fake-effects"), "{message}");
            assert!(message.contains(".tmp"), "{message}");
            assert!(message.contains("fail-closed"), "{message}");
            assert!(!message.contains(&state.to_string_lossy().to_string()));
            // Fixing the invalid entry lets the daemon boot normally (fail-closed, not wedged).
            if mode == "symlink" {
                std::fs::remove_file(&bad_temp).unwrap();
            } else {
                std::fs::remove_dir(&bad_temp).unwrap();
            }
            let server = start(ServerConfig::new(&state, 0)).await.unwrap();
            assert_eq!(
                server.shutdown().await,
                patrol_server::ShutdownOutcome::Graceful
            );
        }
    });
}

fn error_code_label(error: &patrol_server::ServerError) -> &'static str {
    match error {
        patrol_server::ServerError::Engine(_) => "engine",
        patrol_server::ServerError::RootRefused => "root",
        patrol_server::ServerError::Store(_) => "store",
        patrol_server::ServerError::Bind(_) => "bind",
        patrol_server::ServerError::AdminKey => "admin_key",
        patrol_server::ServerError::BlindKey => "blind_key",
        patrol_server::ServerError::Auth => "auth",
        patrol_server::ServerError::TraceConfig(_) => "trace_config",
    }
}

#[test]
fn recovery_settlement_publishes_card_event_to_event_hub() {
    use patrol_server::events::{CardEvent, EventHub};
    use patrol_server::EngineCore;
    use patrol_server::NoopHooks;
    use patrol_store::{
        ActorContext, ActorKind as StoreActorKind, AuditRecord, CardKind, CardState, NewCard,
        NewExecution, NewOutbox, Origin, Stage,
    };
    let dir = TestDir::new("recovery-event-hub");
    let state = dir.state();
    seed_admin(&state);
    let now = 1_700_000_000_000i64;
    let store = Arc::new(Store::open(StoreConfig::new(&state), now).unwrap());
    let events = Arc::new(EventHub::new());
    let mut receiver = events.subscribe();
    let uid = std::fs::symlink_metadata(&state).unwrap().uid();
    let engine = EngineCore::new_with_instance(Arc::clone(&store), uid, Arc::new(NoopHooks), 5_000)
        .unwrap()
        .with_events(Arc::clone(&events));
    let card_id = "card_recovery_event".to_string();
    let dispatch_key = format!("{card_id}:spec:a0:fake");
    let execution_id = "exec_recovery_event".to_string();
    let outbox_id = "out_recovery_event".to_string();
    let dispatch_key_seed = dispatch_key.clone();
    let card_id_seed = card_id.clone();
    let execution_id_seed = execution_id.clone();
    let outbox_id_seed = outbox_id.clone();
    store
        .write(
            ActorContext::new("system", StoreActorKind::System, Origin::System),
            now,
            move |txn| {
                let mut card = NewCard::new(card_id_seed.clone(), "repo", "RECOV", CardKind::Card);
                card.title = "T".to_string();
                card.state = CardState::Running;
                card.stage = Some(Stage::Spec);
                card.attempt = Some(0);
                card.version = 0;
                card.payload = "{}".to_string();
                txn.create_card(
                    &AuditRecord::new("aud-rec-card", "card.seed", "card", "ok"),
                    card,
                )?;
                txn.create_execution(
                    &AuditRecord::new("aud-rec-exec", "engine.seed", "execution", "ok"),
                    NewExecution {
                        id: execution_id_seed.clone(),
                        card_id: card_id_seed.clone(),
                        stage: Stage::Spec,
                        slot: "fake".to_string(),
                        harness: "fake".to_string(),
                        model: "fake".to_string(),
                        attempt: 0,
                        infra_retry: 0,
                        result_status: None,
                        candidate_sha: None,
                        state: ExecState::Running,
                        dispatch_key: dispatch_key_seed.clone(),
                    },
                )?;
                txn.enqueue_outbox(
                    &AuditRecord::new("aud-rec-out", "engine.seed", "outbox", "ok"),
                    NewOutbox {
                        id: outbox_id_seed.clone(),
                        dispatch_key: dispatch_key_seed.clone(),
                        effect_type: "fake".to_string(),
                        payload: "{}".to_string(),
                    },
                )?;
                txn.claim_outbox(
                    &AuditRecord::new("aud-rec-claim", "engine.claim", "outbox", "ok"),
                    &outbox_id_seed,
                    "oldinst:1",
                    5_000,
                )?;
                Ok(())
            },
        )
        .unwrap();
    let result = patrol_engine::result_for(&dispatch_key, patrol_engine::FakeOutcome::Failed);
    engine
        .witness()
        .publish(
            &dispatch_key,
            &execution_id,
            &result,
            engine.hooks().as_ref(),
        )
        .unwrap();
    let report = engine.recover_on_boot(now + 10).unwrap();
    assert!(report.settled >= 1, "{report:?}");
    let event = receiver.try_recv().expect("recovery settlement event");
    assert_eq!(event, CardEvent::new(card_id.clone(), 1));
    let view = store.read_view().unwrap();
    let card = view.card_by_id(&card_id).unwrap().unwrap();
    assert_eq!(card.state, CardState::Blocked);
    assert_eq!(card.version, 1);
}

struct CommittedObservingSink {
    store: Arc<Store>,
    seen: Mutex<Vec<(String, i64, patrol_store::CardState, i64)>>,
}

impl patrol_engine::events::EventSink for CommittedObservingSink {
    fn emit(&self, event: patrol_engine::events::EngineCardEvent) {
        // A separate reader connection must already observe the committed card version/state:
        // emitting from inside the uncommitted WriteTxn would see the previous version.
        let observed = {
            let view = self.store.read_view().expect("read view during event emit");
            let card = view
                .card_by_id(&event.card_id)
                .expect("card read during event emit")
                .expect("card exists");
            (event.card_id, event.version, card.state, card.version)
        };
        self.seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(observed);
    }
}

#[test]
fn event_sink_is_called_only_after_durable_commit() {
    use patrol_server::EngineCore;
    use patrol_server::NoopHooks;
    let dir = TestDir::new("event-sink-postcommit");
    let state = dir.state();
    seed_admin(&state);
    let now = 1_700_000_000_000i64;
    let dispatch_key = "card_postcommit:spec:a0:fake";
    let store = seed_direct_store(
        &state,
        now,
        "card_postcommit",
        patrol_store::CardState::Running,
        Some(patrol_store::Stage::Spec),
        0,
        "exec_postcommit",
        ExecState::Running,
        dispatch_key,
        OutboxStatus::Claimed,
    );
    let sink = Arc::new(CommittedObservingSink {
        store: Arc::clone(&store),
        seen: Mutex::new(Vec::new()),
    });
    let uid = std::fs::symlink_metadata(&state).unwrap().uid();
    let engine = EngineCore::new_with_instance(Arc::clone(&store), uid, Arc::new(NoopHooks), 5_000)
        .unwrap()
        .with_event_sink(sink.clone());
    let result = patrol_engine::result_for(dispatch_key, patrol_engine::FakeOutcome::Failed);
    engine
        .witness()
        .publish(
            dispatch_key,
            "exec_postcommit",
            &result,
            engine.hooks().as_ref(),
        )
        .unwrap();
    let report = engine.recover_on_boot(now + 10).unwrap();
    assert!(report.settled >= 1, "{report:?}");
    let seen = sink
        .seen
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    assert_eq!(
        seen,
        vec![(
            "card_postcommit".to_string(),
            1,
            patrol_store::CardState::Blocked,
            1
        )],
        "EventSink must observe the committed card state/version"
    );
    let view = store.read_view().unwrap();
    let card = view.card_by_id("card_postcommit").unwrap().unwrap();
    assert_eq!(card.state, patrol_store::CardState::Blocked);
    assert_eq!(card.version, 1);
}
