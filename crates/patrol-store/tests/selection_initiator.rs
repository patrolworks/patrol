//! External store test: NewSelection explicit initiator is preserved while actor_id stays the writer.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_store::{
    ActorContext, ActorKind, AuditRecord, CardKind, NewCard, NewSelection, Origin, Store,
    StoreConfig,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

#[test]
fn selection_keeps_explicit_initiator_while_actor_id_is_the_system_writer() {
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root: PathBuf = std::env::temp_dir().join(format!(
        "patrol-store-selection-initiator-{}-{counter}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    DirBuilder::new().mode(0o700).create(&root).unwrap();
    let state = root.join("state");
    let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
    let system = ActorContext::new("system", ActorKind::System, Origin::System);
    let card = NewCard::new("card-sel", "repo", "SEL", CardKind::Card);
    let card_audit = AuditRecord::new("aud-card", "card.create", "card", "ok");
    store
        .write(system.clone(), 1_700_000_000_000, move |txn| {
            txn.create_card(&card_audit, card)
        })
        .unwrap();
    let audit = AuditRecord::new("aud-sel", "selection.create", "selection", "ok");
    let selection = store
        .write(system, 1_700_000_000_001, move |txn| {
            txn.create_selection(
                &audit,
                NewSelection {
                    id: "sel-1".to_string(),
                    card_id: "card-sel".to_string(),
                    initiator_id: "u-human".to_string(),
                    revision: "rev".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                },
            )
        })
        .unwrap();
    assert_eq!(selection.actor_id, "system");
    assert_eq!(selection.initiator_id, "u-human");
    let view = store.read_view().unwrap();
    let stored = view.selection_by_id("sel-1").unwrap().unwrap();
    assert_eq!(stored.actor_id, "system");
    assert_eq!(stored.initiator_id, "u-human");
    drop(view);
    drop(store);
    let _ = fs::remove_dir_all(&root);
}
