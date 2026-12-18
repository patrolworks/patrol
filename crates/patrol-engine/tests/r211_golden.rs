//! R2.1.1 public golden vectors: embedded catalog snapshot and blind HMAC/key-id outputs.

use patrol_engine::blind::{
    blind_key_fingerprint, blind_key_id, opaque_candidate_id, opaque_ids_for_slots,
    opaque_review_id, verify_opaque_candidate_id, BlindError, OpaqueBatchInput, OpaqueIdInput,
    OpaqueReviewInput, Slot,
};
use patrol_engine::catalog::{
    embedded_catalog, CATALOG_FILE_COUNT, CATALOG_LICENSE, CATALOG_PLUGIN_COUNT,
    CATALOG_RUBRIC_COUNT, CATALOG_SCHEMA, CATALOG_SKILL_FILE_COUNT, CATALOG_SOURCE_BRANCH,
    CATALOG_SOURCE_COMMIT, CATALOG_SOURCE_REPO, CATALOG_THEME_COUNT, CATALOG_TREE_SHA256,
};

const RUBRIC_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn catalog_golden_snapshot_has_provenance_counts_and_three_rubrics() {
    let catalog = embedded_catalog().expect("embedded catalog validates");
    assert_eq!(catalog.schema, CATALOG_SCHEMA);
    assert_eq!(catalog.source_commit, CATALOG_SOURCE_COMMIT);
    assert_eq!(catalog.digest, CATALOG_TREE_SHA256);
    assert_eq!(CATALOG_SOURCE_REPO, "patrolworks/patrol");
    assert_eq!(CATALOG_SOURCE_BRANCH, "archive/ts-pre-rust");
    assert_eq!(CATALOG_LICENSE, "MIT");
    assert_eq!(catalog.plugins.len(), CATALOG_PLUGIN_COUNT);
    assert_eq!(catalog.plugins.len(), 7);
    assert_eq!(catalog.themes.len(), CATALOG_THEME_COUNT);
    assert_eq!(catalog.themes.len(), 10);
    assert_eq!(catalog.rubrics.len(), CATALOG_RUBRIC_COUNT);
    assert_eq!(catalog.rubrics.len(), 3);
    let skills: usize = catalog.plugins.iter().map(|p| p.skills.len()).sum();
    assert_eq!(skills, CATALOG_SKILL_FILE_COUNT);
    assert_eq!(skills, 18);
    assert_eq!(CATALOG_FILE_COUNT, 32);

    let expected_plugins = [
        "patrol-analyst",
        "patrol-architect",
        "patrol-architecture-reviewer",
        "patrol-code-reviewer",
        "patrol-developer",
        "patrol-scout",
        "patrol-spec-reviewer",
    ];
    for (plugin, expected) in catalog.plugins.iter().zip(expected_plugins) {
        assert_eq!(plugin.id, expected);
        assert_eq!(plugin.license, "MIT");
        assert_eq!(plugin.author, "Patrol Works");
        assert_eq!(plugin.version, "0.2.0");
        assert!(!plugin.agent.content.is_empty());
        assert!(plugin.skills.iter().all(|skill| !skill.content.is_empty()));
    }
    let theme_names: Vec<&str> = catalog
        .themes
        .iter()
        .map(|theme| theme.theme.as_str())
        .collect();
    assert_eq!(
        theme_names,
        [
            "architecture-review",
            "code-review",
            "evidence",
            "implementation",
            "improvement-triage",
            "planning",
            "repository-conventions",
            "spec-review",
            "specification",
            "test-strategy",
        ]
    );
    let rubric_ids: Vec<&str> = catalog.rubrics.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(rubric_ids, ["r2.0a1-spec", "r2.0a1-plan", "r2.0a1-build"]);
    let stages: Vec<&str> = catalog.rubrics.iter().map(|r| r.stage.as_str()).collect();
    assert_eq!(stages, ["Spec", "Plan", "Build"]);
    assert_eq!(
        catalog.rubrics[0].raw_sha256,
        "b6e1ad4d322052720b8dcee6b69fc0e6ef75cc4da7410d0ce7dec1267cdb6562"
    );
    assert_eq!(
        catalog.rubrics[1].raw_sha256,
        "d3b22c049831c7e129dd40d106ccd3dfda22b3e00cf4640bc8cf4d7f78626a2f"
    );
    assert_eq!(
        catalog.rubrics[2].raw_sha256,
        "76249d62723306a00b98f4faa143fd75279fc132d6240fbb3c7d2f57beac8310"
    );
    assert!(catalog
        .rubrics
        .iter()
        .all(|rubric| rubric.canonical_digest.len() == 64));
    // Deterministic repeated load yields the same digest and contents.
    let again = embedded_catalog().expect("embedded catalog validates again");
    assert_eq!(catalog, again);
}

#[test]
fn blind_golden_vectors_and_negatives_through_public_api() {
    let key: Vec<u8> = (0u8..32).collect();
    let base = OpaqueIdInput {
        card_key: "C-1",
        generation: "1",
        round: "1",
        rubric_digest: RUBRIC_DIGEST,
        slot: "A",
    };
    let id_a = opaque_candidate_id(&key, &base).unwrap();
    assert_eq!(id_a, "c-ce20f87e7aa5678a");
    assert!(verify_opaque_candidate_id(&key, &base, &id_a).unwrap());
    let batch = OpaqueBatchInput {
        card_key: "C-1",
        generation: "1",
        round: "1",
        rubric_digest: RUBRIC_DIGEST,
    };
    let ids = opaque_ids_for_slots(&key, &batch, &Slot::ALL).unwrap();
    assert_eq!(ids[&Slot::A], "c-ce20f87e7aa5678a");
    assert_eq!(ids[&Slot::B], "c-6149625025cb7cff");
    assert_eq!(ids[&Slot::C], "c-b4842f11d3cb7135");

    let mut round2 = base;
    round2.round = "2";
    assert_eq!(
        opaque_candidate_id(&key, &round2).unwrap(),
        "c-471c554d4e02bff4"
    );
    let mut gen2 = base;
    gen2.generation = "2";
    assert_eq!(
        opaque_candidate_id(&key, &gen2).unwrap(),
        "c-b1a40c0fe392d7db"
    );
    let digest_a = "a".repeat(64);
    let mut other_rubric = base;
    other_rubric.rubric_digest = &digest_a;
    assert_eq!(
        opaque_candidate_id(&key, &other_rubric).unwrap(),
        "c-0eb34a8e7eb7ca73"
    );
    let review = opaque_review_id(
        &key,
        &OpaqueReviewInput {
            card_key: "C-1",
            generation: "1",
            round: "1",
            rubric_digest: RUBRIC_DIGEST,
            review_key: "exec-review-1",
        },
    )
    .unwrap();
    assert_eq!(review, "r-afa07a68229c826b");
    assert_eq!(blind_key_fingerprint(&key).unwrap(), "e8ac62866acd879c");
    assert_eq!(blind_key_id(&key).unwrap(), "v1:e8ac62866acd879c");

    // Near-miss tag differing only in last hex digit is rejected.
    let mut worst = id_a.clone().into_bytes();
    let last = worst.len() - 1;
    worst[last] = if worst[last] == b'0' { b'1' } else { b'0' };
    let worst = String::from_utf8(worst).unwrap();
    assert!(!verify_opaque_candidate_id(&key, &base, &worst).unwrap());

    // Strict negatives: ':' cardKey, leading-zero generation/round, bad slot, uppercase digest.
    let mut bad = base;
    bad.card_key = "repo:card";
    assert_eq!(
        opaque_candidate_id(&key, &bad),
        Err(BlindError::InvalidCardKey)
    );
    let mut bad = base;
    bad.generation = "01";
    assert_eq!(
        opaque_candidate_id(&key, &bad),
        Err(BlindError::InvalidGeneration)
    );
    let mut bad = base;
    bad.round = "00";
    assert_eq!(
        opaque_candidate_id(&key, &bad),
        Err(BlindError::InvalidRound)
    );
    let mut bad = base;
    bad.slot = "D";
    assert_eq!(
        opaque_candidate_id(&key, &bad),
        Err(BlindError::InvalidSlot)
    );
    let uppercase = "A".repeat(64);
    let mut bad = base;
    bad.rubric_digest = &uppercase;
    assert_eq!(
        opaque_candidate_id(&key, &bad),
        Err(BlindError::InvalidRubricDigest)
    );
    // Zero generation/round are canonical and valid.
    let mut zero = base;
    zero.generation = "0";
    zero.round = "0";
    assert!(opaque_candidate_id(&key, &zero).is_ok());
}
