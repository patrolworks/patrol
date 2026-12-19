//! R6.3.2 A1/A2 store seam: public-only capture inside the same `WriteTxn`, discarded on
//! rollback, handed off after COMMIT with a non-blocking `try_send`, immutable afterwards, and the
//! phase predicate derived from spec round/decision artifacts.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver};
use std::time::Duration;

use patrol_store::{
    sha256_hex, ActorContext, ActorKind, AuditRecord, CardEventKind, CardEventVisibility, CardKind,
    CardState, CardUpdate, NewArtifact, NewCard, Origin, PublicEventCapture, Stage, Store,
    StoreConfig, StoreError,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const T0: i64 = 1_700_000_000_000;

struct Fixture {
    root: PathBuf,
    store: Option<Store>,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "patrol-store-capture-{label}-{}-{counter}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let store = Store::open(StoreConfig::new(root.join("state")), T0).unwrap();
        Self {
            root,
            store: Some(store),
        }
    }

    fn store(&self) -> &Store {
        self.store.as_ref().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        drop(self.store.take());
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn system() -> ActorContext {
    ActorContext::new("system", ActorKind::System, Origin::System)
}

fn audit(id: &str, action: &str) -> AuditRecord {
    AuditRecord::new(id, action, "card", "ok")
}

fn create_card(store: &Store, id: &str, workflow: Option<&str>, now: i64) {
    let mut card = NewCard::new(id, "repo-a", id.to_uppercase(), CardKind::Card);
    card.workflow = workflow.map(str::to_string);
    let record = audit(&format!("aud-create-{id}"), "card.create");
    store
        .write(system(), now, move |txn| txn.create_card(&record, card))
        .unwrap();
}

fn update(store: &Store, id: &str, state: CardState, attempt: Option<i64>, now: i64) -> i64 {
    let id_owned = id.to_string();
    let record = audit(&format!("aud-up-{id}-{now}"), "card.update");
    store
        .write(system(), now, move |txn| {
            let card = txn.card_by_id(&id_owned)?.unwrap();
            let updated = txn.update_card(
                &record,
                CardUpdate {
                    id: card.id.clone(),
                    expected_version: card.version,
                    title: card.title.clone(),
                    state,
                    stage: Some(Stage::Build),
                    attempt,
                    workflow: card.workflow.clone(),
                    payload: card.payload.clone(),
                },
            )?;
            Ok(updated.version)
        })
        .unwrap()
}

/// Bump the version (spec cards are not auto-published) and publish one row in the same txn.
fn bump_and_publish(
    store: &Store,
    id: &str,
    state: CardState,
    attempt: Option<i64>,
    visibility: CardEventVisibility,
    kind: CardEventKind,
    now: i64,
) -> i64 {
    let id_owned = id.to_string();
    let record = audit(&format!("aud-pub-{id}-{now}"), "card.update");
    store
        .write(system(), now, move |txn| {
            let card = txn.card_by_id(&id_owned)?.unwrap();
            let updated = txn.update_card(
                &record,
                CardUpdate {
                    id: card.id.clone(),
                    expected_version: card.version,
                    title: card.title.clone(),
                    state,
                    stage: Some(Stage::Spec),
                    attempt,
                    workflow: card.workflow.clone(),
                    payload: card.payload.clone(),
                },
            )?;
            txn.append_public_card_event(&id_owned, visibility, kind)?;
            Ok(updated.version)
        })
        .unwrap()
}

fn recv(rx: &Receiver<Vec<PublicEventCapture>>) -> Vec<PublicEventCapture> {
    rx.recv_timeout(Duration::from_secs(2))
        .expect("capture batch")
}

fn artifact(store: &Store, card_id: &str, id: &str, kind: &str, content: &str, now: i64) {
    let content = content.as_bytes().to_vec();
    let digest = sha256_hex(&content);
    let new = NewArtifact {
        id: id.to_string(),
        execution_id: None,
        card_id: card_id.to_string(),
        kind: kind.to_string(),
        digest,
        content,
        metadata: "{}".to_string(),
    };
    let record = audit(&format!("aud-{id}"), "artifact.create");
    store
        .write(system(), now, move |txn| txn.insert_artifact(&record, new))
        .unwrap();
}

#[test]
fn without_tap_nothing_is_materialized_and_public_rows_capture_after_commit() {
    let fx = Fixture::new("basic");
    create_card(fx.store(), "c-before", None, T0);
    let (tx, rx) = sync_channel(8);
    fx.store().install_public_event_tap(tx);
    assert!(rx.try_recv().is_err(), "no retroactive capture/re-scan");
    create_card(fx.store(), "c-1", None, T0 + 10);
    let batch = recv(&rx);
    assert_eq!(batch.len(), 1);
    let capture = &batch[0];
    assert_eq!(capture.card_id, "c-1");
    assert_eq!(capture.repo, "repo-a");
    assert_eq!(capture.kind, CardEventKind::StateTransition);
    assert_eq!(capture.public_round, None, "no attempt: no provable round");
    assert_eq!(capture.metrics.duration_ms, 0);
    let debug = format!("{capture:?}");
    assert!(
        !debug.contains("c-1"),
        "Debug must not print the raw card id: {debug}"
    );
    // A later public transition carries the materialized round and duration.
    update(fx.store(), "c-1", CardState::Running, Some(2), T0 + 510);
    let later = recv(&rx);
    assert_eq!(later[0].public_round, Some(2));
    assert_eq!(later[0].state, CardState::Running);
    assert_eq!(later[0].stage, Some(Stage::Build));
    assert_eq!(later[0].metrics.duration_ms, 500);
    assert_ne!(later[0].cursor_id, capture.cursor_id);
    assert_eq!(later[0].stream_epoch, capture.stream_epoch);
    fx.store().remove_public_event_tap();
    update(fx.store(), "c-1", CardState::Ready, Some(2), T0 + 600);
    assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
}

#[test]
fn rollback_discards_capture_and_blind_rows_are_never_captured() {
    let fx = Fixture::new("rollback");
    let (tx, rx) = sync_channel(8);
    fx.store().install_public_event_tap(tx);
    let record = audit("aud-rb", "card.create");
    let result: Result<(), StoreError> = fx.store().write(system(), T0, move |txn| {
        txn.create_card(
            &record,
            NewCard::new("c-rb", "repo-a", "RB", CardKind::Card),
        )?;
        Err(StoreError::Conflict("forced rollback".to_string()))
    });
    assert!(result.is_err());
    assert!(
        rx.recv_timeout(Duration::from_millis(150)).is_err(),
        "rollback must not hand off a capture"
    );
    // Spec card: creation is public (pre-blind); a blind_public row is never materialized.
    create_card(fx.store(), "c-spec", Some("spec-multi-v1"), T0 + 1);
    assert_eq!(recv(&rx).len(), 1);
    let record = audit("aud-blind", "card.update");
    fx.store()
        .write(system(), T0 + 2, move |txn| {
            let card = txn.card_by_id("c-spec")?.unwrap();
            txn.update_card(
                &record,
                CardUpdate {
                    id: card.id.clone(),
                    expected_version: card.version,
                    title: card.title.clone(),
                    state: CardState::Running,
                    stage: Some(Stage::Spec),
                    attempt: Some(1),
                    workflow: card.workflow.clone(),
                    payload: card.payload.clone(),
                },
            )?;
            txn.append_public_card_event(
                "c-spec",
                CardEventVisibility::BlindPublic,
                CardEventKind::Barrier,
            )
        })
        .unwrap();
    assert!(
        rx.recv_timeout(Duration::from_millis(150)).is_err(),
        "blind_public row must never be captured"
    );
    let rows: i64 = {
        let view = fx.store().read_view().unwrap();
        view.events_after(0, None, 100).unwrap().len() as i64
    };
    assert!(rows >= 2, "blind row still exists for SSE: {rows}");
}

#[test]
fn full_tap_drops_without_blocking_and_capture_is_frozen_before_later_mutation() {
    let fx = Fixture::new("full");
    let (tx, rx) = sync_channel(1);
    fx.store().install_public_event_tap(tx);
    create_card(fx.store(), "c-a", None, T0);
    // Channel full: the next commit must still succeed and count one dropped event.
    create_card(fx.store(), "c-b", None, T0 + 1);
    assert_eq!(fx.store().public_tap_dropped(), 1);
    let first = recv(&rx);
    assert_eq!(first[0].card_id, "c-a");
    // Commit -> (concurrent mutation) -> enqueue: the capture reflects the committed txn only.
    update(fx.store(), "c-a", CardState::Running, Some(1), T0 + 10);
    update(fx.store(), "c-a", CardState::Done, Some(7), T0 + 20);
    let frozen = recv(&rx);
    assert_eq!(frozen[0].state, CardState::Running);
    assert_eq!(frozen[0].public_round, Some(1));
    assert_eq!(
        fx.store().public_tap_dropped(),
        2,
        "second update dropped (cap 1)"
    );
    // Disconnected receiver: commits keep succeeding, drops are counted.
    drop(rx);
    update(fx.store(), "c-a", CardState::Done, Some(7), T0 + 30);
    assert_eq!(fx.store().public_tap_dropped(), 3);
}

#[test]
fn spec_phase_predicate_tracks_open_round_reveal_and_rework() {
    let fx = Fixture::new("phase");
    create_card(fx.store(), "c-spec", Some("spec-multi-v1"), T0);
    let phase = |store: &Store| {
        store
            .write(system(), T0 + 99, |txn| txn.spec_round_phase("c-spec"))
            .unwrap()
    };
    let initial = phase(fx.store());
    assert!(!initial.blind_round_open, "pre-blind is not blind");
    assert_eq!(initial.latest_revealed_attempt, None);
    let round = |g: i64, r: i64, a: i64| {
        format!(r#"{{"schema":"patrol.spec.round.v1","generation":{g},"round":{r},"attempt":{a}}}"#)
    };
    let decision = |g: i64, r: i64, a: i64, d: &str| {
        format!(
            r#"{{"schema":"patrol.spec.decision.v1","generation":{g},"round":{r},"attempt":{a},"decision":"{d}","revealed":true}}"#
        )
    };
    artifact(
        fx.store(),
        "c-spec",
        "r-1-1",
        "spec-round-v1",
        &round(1, 1, 1),
        T0 + 1,
    );
    let blind = phase(fx.store());
    assert!(blind.blind_round_open);
    artifact(
        fx.store(),
        "c-spec",
        "d-1-1",
        "spec-decision-v1",
        &decision(1, 1, 1, "no_winner"),
        T0 + 2,
    );
    let revealed = phase(fx.store());
    assert!(!revealed.blind_round_open, "decided round is post-reveal");
    assert_eq!(revealed.latest_revealed_attempt, Some(1));
    assert_eq!(revealed.rework_count, 0, "no next round yet");
    artifact(
        fx.store(),
        "c-spec",
        "r-1-2",
        "spec-round-v1",
        &round(1, 2, 2),
        T0 + 3,
    );
    let rework = phase(fx.store());
    assert!(rework.blind_round_open, "next round is blind again");
    assert_eq!(rework.latest_revealed_attempt, Some(1));
    assert_eq!(rework.rework_count, 1);
    artifact(
        fx.store(),
        "c-spec",
        "d-1-2",
        "spec-decision-v1",
        &decision(1, 2, 2, "winner"),
        T0 + 4,
    );
    let done = phase(fx.store());
    assert!(!done.blind_round_open);
    assert_eq!(done.latest_revealed_attempt, Some(2));
    assert_eq!(done.rework_count, 1);
    // A new generation restarts at round 1 but keeps a monotonic attempt (run id input).
    artifact(
        fx.store(),
        "c-spec",
        "r-2-1",
        "spec-round-v1",
        &round(2, 1, 3),
        T0 + 5,
    );
    assert!(phase(fx.store()).blind_round_open);
    // Fail-closed: an unparseable round artifact is treated as blind.
    artifact(
        fx.store(),
        "c-spec",
        "d-2-1",
        "spec-decision-v1",
        &decision(2, 1, 3, "winner"),
        T0 + 6,
    );
    assert!(!phase(fx.store()).blind_round_open);
    artifact(
        fx.store(),
        "c-spec",
        "r-bad",
        "spec-round-v1",
        r#"{"schema":"x"}"#,
        T0 + 7,
    );
    assert!(
        phase(fx.store()).blind_round_open,
        "malformed artifact fails closed"
    );
    // Non-spec cards are never blind.
    create_card(fx.store(), "c-plain", None, T0 + 8);
    let plain = fx
        .store()
        .write(system(), T0 + 9, |txn| txn.spec_round_phase("c-plain"))
        .unwrap();
    assert!(!plain.blind_round_open);
}

#[test]
fn spec_capture_uses_latest_revealed_attempt_and_public_metrics() {
    let fx = Fixture::new("spec-capture");
    create_card(fx.store(), "c-spec", Some("spec-multi-v1"), T0);
    artifact(
        fx.store(),
        "c-spec",
        "r-1-1",
        "spec-round-v1",
        r#"{"generation":1,"round":1,"attempt":4}"#,
        T0 + 1,
    );
    let (tx, rx) = sync_channel(8);
    fx.store().install_public_event_tap(tx);
    // Public event while a round is still open (e.g. an explicitly public transition): no
    // provable round yet, so the capture carries no round and is never given a run id.
    bump_and_publish(
        fx.store(),
        "c-spec",
        CardState::Running,
        Some(4),
        CardEventVisibility::Public,
        CardEventKind::StateTransition,
        T0 + 2,
    );
    assert_eq!(recv(&rx)[0].public_round, None);
    artifact(
        fx.store(),
        "c-spec",
        "d-1-1",
        "spec-decision-v1",
        r#"{"generation":1,"round":1,"attempt":4,"decision":"winner"}"#,
        T0 + 3,
    );
    let version = bump_and_publish(
        fx.store(),
        "c-spec",
        CardState::AwaitingApproval,
        Some(4),
        CardEventVisibility::Public,
        CardEventKind::Reveal,
        T0 + 4,
    );
    let reveal = recv(&rx);
    assert_eq!(reveal[0].public_round, Some(4));
    assert_eq!(reveal[0].kind, CardEventKind::Reveal);
    assert_eq!(reveal[0].version, version);
    assert_eq!(reveal[0].metrics.rework_count, 0);
    assert_eq!(reveal[0].metrics.execution_count, 0);
}

fn request_with_change(store: &Store, id: &str, request: &str, state: CardState, now: i64) {
    let id_owned = id.to_string();
    let request_owned = request.to_string();
    store
        .write(system(), now, move |txn| {
            let card = txn.card_by_id(&id_owned)?.unwrap();
            let change = CardUpdate {
                id: card.id.clone(),
                expected_version: card.version,
                title: card.title.clone(),
                state,
                stage: Some(Stage::Spec),
                attempt: card.attempt,
                workflow: card.workflow.clone(),
                payload: card.payload.clone(),
            };
            txn.execute_request(
                &audit(&format!("aud-req-{request_owned}"), "card.request"),
                patrol_store::RequestInput {
                    id: format!("req-{request_owned}"),
                    request_id: request_owned.clone(),
                    card_id: Some(card.id.clone()),
                    action: "card.request".to_string(),
                    expected_version: Some(card.version),
                    payload: "{}".to_string(),
                },
                "ok",
                Some(change),
                |_| Ok(()),
            )
            .map(|_| ())
        })
        .unwrap();
}

#[test]
fn store_side_request_mutations_follow_the_round_phase() {
    // The request/strict paths of the store use the same phase predicate as the server: blind
    // (never captured) while the latest round is open, public after its decision.
    let fx = Fixture::new("request-phase");
    create_card(fx.store(), "c-req", Some("spec-multi-v1"), T0);
    artifact(
        fx.store(),
        "c-req",
        "r-1-1",
        "spec-round-v1",
        r#"{"generation":1,"round":1,"attempt":2}"#,
        T0 + 1,
    );
    let (tx, rx) = sync_channel(8);
    fx.store().install_public_event_tap(tx);
    request_with_change(fx.store(), "c-req", "blind-1", CardState::Running, T0 + 2);
    assert!(rx.try_recv().is_err(), "open round: nothing captured");
    artifact(
        fx.store(),
        "c-req",
        "d-1-1",
        "spec-decision-v1",
        r#"{"generation":1,"round":1,"attempt":2,"decision":"winner"}"#,
        T0 + 3,
    );
    request_with_change(
        fx.store(),
        "c-req",
        "public-1",
        CardState::AwaitingApproval,
        T0 + 4,
    );
    let captured = recv(&rx);
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].public_round, Some(2));
    let rows = fx
        .store()
        .read_view()
        .unwrap()
        .events_after(0, Some("repo-a"), 10)
        .unwrap();
    let visibilities: Vec<CardEventVisibility> = rows
        .iter()
        .filter(|r| r.card_id == "c-req")
        .map(|r| r.visibility)
        .collect();
    assert_eq!(
        &visibilities[visibilities.len() - 2..],
        &[
            CardEventVisibility::BlindPublic,
            CardEventVisibility::Public
        ]
    );
}
