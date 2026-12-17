//! External store API tests: add request must not carry card_id/expected_version.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_store::{
    ActorContext, ActorKind, AddCardOutcome, AuditRecord, CardKind, CardState, NewCard, Origin,
    RequestInput, Store, StoreConfig, StoreError, WriteTxn,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "patrol-store-add-validation-{}-{counter}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self { path }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn new_card(id: &str, key: &str) -> NewCard {
    let mut card = NewCard::new(id, "repo", key, CardKind::Card);
    card.title = "Title".to_string();
    card.version = 0;
    card
}

fn run_add(store: &Store, input: RequestInput) -> Result<AddCardOutcome, StoreError> {
    let actor = ActorContext::new("system", ActorKind::System, Origin::System);
    let audit = AuditRecord::new("aud-add-validation", "card.add", "card", "ok");
    let card = new_card("card-1", "K1");
    store.write(actor, 1_700_000_000_000, move |txn: &mut WriteTxn<'_>| {
        txn.record_card_add(&audit, input, r#"{"card":{"id":"card-1"}}"#, card)
    })
}

fn input(request_id: &str, card_id: Option<&str>, expected_version: Option<i64>) -> RequestInput {
    RequestInput {
        id: "req-1".to_string(),
        request_id: request_id.to_string(),
        card_id: card_id.map(str::to_string),
        action: "card.add".to_string(),
        expected_version,
        payload: "{}".to_string(),
    }
}

#[test]
fn store_record_card_add_rejects_card_id_or_expected_version_and_writes_nothing() {
    let dir = TestDir::new();
    let state = dir.path.join("state");
    let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
    for bad in [
        input("add-with-card", Some("card-x"), None),
        input("add-with-version", None, Some(0)),
        input("add-with-both", Some("card-x"), Some(0)),
    ] {
        let error = run_add(&store, bad).expect_err("card_id/expected_version must be rejected");
        assert!(matches!(error, StoreError::Validation(_)), "{error:?}");
    }
    {
        let view = store.read_view().unwrap();
        assert!(view.cards_by_repo("repo").unwrap().is_empty());
        assert!(view.requests_by_actor("system").unwrap().is_empty());
        assert!(view.audit_entries().unwrap().is_empty());
    }
    let outcome = run_add(&store, input("add-ok", None, None)).unwrap();
    match outcome {
        AddCardOutcome::Created { request, card } => {
            assert_eq!(request.request_id, "add-ok");
            assert_eq!(card.id, "card-1");
            assert_eq!(card.state, CardState::Backlog);
            assert_eq!(card.version, 0);
        }
        other => panic!("expected created outcome, got {other:?}"),
    }
    // Replay of the same valid add returns Replay; divergent intent returns RequestMismatch.
    let replay = run_add(&store, input("add-ok", None, None)).unwrap();
    assert!(matches!(replay, AddCardOutcome::Replayed(_)), "{replay:?}");
    let mismatch = run_add(&store, input("add-ok", Some("x"), None));
    assert!(
        matches!(mismatch, Err(StoreError::Validation(_))),
        "{mismatch:?}"
    );
    let view = store.read_view().unwrap();
    assert_eq!(view.cards_by_repo("repo").unwrap().len(), 1);
    assert_eq!(view.requests_by_actor("system").unwrap().len(), 1);
    assert_eq!(view.audit_entries().unwrap().len(), 1);
}
