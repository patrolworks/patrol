//! Golden conformance corpus integrity and consumption checks.
//!
//! These tests load the neutral corpus in `conformance/`, verify its manifest, hashes, provenance,
//! coverage, JSONL event framing and canonical JSON digests. They do not implement production
//! contracts or kernel behavior; those arrive in a later card.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

const ARCHIVE_COMMIT: &str = "58e56cc504e5e082cbf4a0606185dfda731a1f7e";
const MANIFEST_SCHEMA: &str = "patrol.conformance.manifest.v1";
const EVENT_TYPES: &[&str] = &[
    "command-parse",
    "command-validate",
    "card-intent",
    "workflow-decision",
    "problem-classify",
    "problem-signature",
];
const REQUIRED_CATEGORIES: &[(&str, usize)] = &[
    ("rubric-parse", 3),
    ("scoring", 5),
    ("canonical-json", 6),
    ("gates", 4),
    ("rounds", 4),
    ("commands", 5),
    ("selection", 5),
    ("workflow", 6),
    ("problems", 4),
    ("scheduler", 2),
    ("events", 8),
];
const REQUIRED_HALF_EVEN: &[(&str, f64)] = &[
    ("kernel/scoring/half-even-56.25-to-56.2", 56.2),
    ("kernel/scoring/half-even-18.75-to-18.8", 18.8),
];

fn conformance_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("conformance")
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&read_text(path))
        .unwrap_or_else(|error| panic!("invalid JSON in {}: {error}", path.display()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_neutral_relative_path(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('/')
        && !value.contains('\\')
        && !value.split('/').any(|part| part == ".." || part == ".")
        && !value.contains('\0')
}

fn source_ok(
    source: &Value,
    manifest_commit: &str,
    inventory: &BTreeMap<String, String>,
    label: &str,
) {
    let object = source
        .as_object()
        .unwrap_or_else(|| panic!("{label}: source must be an object"));
    assert_eq!(
        object.get("archive_commit").and_then(Value::as_str),
        Some(manifest_commit),
        "{label}: source.archive_commit must match the manifest archive commit"
    );
    let path = object
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{label}: source.path is required"));
    assert!(
        is_neutral_relative_path(path),
        "{label}: source.path must be a neutral relative path, got {path:?}"
    );
    let kind = inventory.get(path).unwrap_or_else(|| {
        panic!("{label}: source.path is not in manifest reference_sources: {path}")
    });
    assert!(
        matches!(kind.as_str(), "file" | "directory"),
        "{label}: reference source has unknown kind {kind}"
    );
}

fn derived_outcome(vector: &Value, label: &str) -> &'static str {
    let category = vector
        .get("category")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{label}: missing category"));
    let expected = vector
        .get("expected")
        .unwrap_or_else(|| panic!("{label}: missing expected"));
    let has_error = |key: &str| {
        expected
            .get(key)
            .map(|value| !value.is_null())
            .unwrap_or(false)
    };
    match category {
        "rubric-parse" | "scoring" | "selection"
            if has_error("error") || has_error("totalError") =>
        {
            "error"
        }
        "rubric-parse" | "scoring" | "selection" => "ok",
        "commands" => {
            if has_error("error") {
                return "error";
            }
            if let Some(errors) = expected.get("errors").and_then(Value::as_array) {
                if errors.iter().any(|value| !value.is_null()) {
                    return "error";
                }
            }
            if let Some(commands) = expected.get("commands").and_then(Value::as_array) {
                if commands.iter().any(Value::is_null) {
                    return "error";
                }
            }
            if expected.get("ok").and_then(Value::as_bool) == Some(false) {
                return "error";
            }
            if let Some(results) = expected.get("results").and_then(Value::as_array) {
                if results
                    .iter()
                    .any(|result| result.get("ok").and_then(Value::as_bool) == Some(false))
                {
                    return "error";
                }
            }
            "ok"
        }
        "gates" | "rounds" | "workflow" | "problems" | "scheduler" | "canonical-json" => "ok",
        "events" => {
            let event_type = vector.get("type").and_then(Value::as_str).unwrap_or("");
            match event_type {
                "command-parse" if expected.get("command").map(Value::is_null).unwrap_or(false) => {
                    "error"
                }
                "command-parse" => "ok",
                "command-validate" if has_error("error") => "error",
                "command-validate" => "ok",
                "card-intent"
                    if expected
                        .get("result")
                        .and_then(|result| result.get("ok"))
                        .and_then(Value::as_bool)
                        == Some(false) =>
                {
                    "error"
                }
                "card-intent" => "ok",
                "workflow-decision" | "problem-classify" | "problem-signature" => "ok",
                _ => "ok",
            }
        }
        _ => "ok",
    }
}

fn collect_files(root: &Path, current: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(current)
        .unwrap_or_else(|error| panic!("cannot list {}: {error}", current.display()))
    {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file() {
            out.push(path.strip_prefix(root).expect("under root").to_path_buf());
        }
    }
}

fn vector_categories(vectors: &[Value], label: &str) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for vector in vectors {
        let category = vector
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{label}: vector missing category"));
        *counts.entry(category.to_string()).or_insert(0) += 1;
    }
    counts
}

fn validate_vector(
    vector: &Value,
    manifest_commit: &str,
    inventory: &BTreeMap<String, String>,
    label: &str,
    seen_ids: &mut BTreeSet<String>,
) {
    let object = vector
        .as_object()
        .unwrap_or_else(|| panic!("{label}: vector must be an object"));
    let id = object
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{label}: vector missing id"));
    assert!(!id.is_empty(), "{label}: vector id must not be empty");
    assert!(
        seen_ids.insert(id.to_string()),
        "{label}: duplicate vector id {id}"
    );
    for required in ["id", "category", "input", "expected", "outcome", "source"] {
        assert!(
            object.contains_key(required),
            "{label} ({id}): vector missing field {required}"
        );
    }
    let category = object
        .get("category")
        .and_then(Value::as_str)
        .expect("category string");
    assert!(!category.is_empty(), "{label} ({id}): empty category");
    let outcome = object
        .get("outcome")
        .and_then(Value::as_str)
        .expect("outcome string");
    assert!(
        matches!(outcome, "ok" | "error"),
        "{label} ({id}): outcome must be ok or error"
    );
    let expected_outcome = derived_outcome(vector, &format!("{label} ({id})"));
    assert_eq!(
        outcome, expected_outcome,
        "{label} ({id}): outcome contradicts the vector result semantics"
    );
    if category == "rubric-parse" {
        if let Some(fixture) = object
            .get("expected")
            .and_then(|expected| expected.get("fixture"))
        {
            let fixture = fixture
                .as_str()
                .unwrap_or_else(|| panic!("{label} ({id}): fixture path must be a string"));
            assert!(
                fixture.starts_with("kernel/fixtures/") && is_neutral_relative_path(fixture),
                "{label} ({id}): fixture path must be under kernel/fixtures/"
            );
            assert!(
                conformance_root().join(fixture).is_file(),
                "{label} ({id}): fixture file does not exist: {fixture}"
            );
        }
    }
    source_ok(
        object.get("source").expect("source"),
        manifest_commit,
        inventory,
        &format!("{label} ({id})"),
    );
}

fn canonical_rubric_json(input: &Value) -> String {
    let rubric = input
        .as_object()
        .expect("canonical input must be an object");
    let text = |key: &str| -> String {
        rubric
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("canonical input missing string {key}"))
            .to_string()
    };
    let number = |value: &Value| -> String {
        value
            .as_number()
            .map(ToString::to_string)
            .expect("canonical number")
    };
    let categories = rubric
        .get("categories")
        .and_then(Value::as_array)
        .expect("canonical categories");
    let mut normalized_categories: Vec<(String, String, String, String)> = categories
        .iter()
        .map(|category| {
            let entry = category.as_object().expect("category object");
            let id = entry
                .get("id")
                .and_then(Value::as_str)
                .expect("category id")
                .to_string();
            let weight = number(entry.get("weight").expect("weight"));
            let floor = number(entry.get("floor").expect("floor"));
            let question = entry
                .get("question")
                .and_then(Value::as_str)
                .expect("question")
                .trim()
                .to_string();
            (id, weight, floor, question)
        })
        .collect();
    normalized_categories.sort_by(|left, right| left.0.cmp(&right.0));
    let mut gates: Vec<String> = rubric
        .get("gates")
        .and_then(Value::as_array)
        .expect("gates")
        .iter()
        .map(|gate| gate.as_str().expect("gate string").to_string())
        .collect();
    gates.sort();
    let mut sections: Vec<String> = rubric
        .get("required_sections")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .map(|entry| {
                    entry
                        .as_str()
                        .expect("section string")
                        .trim()
                        .to_lowercase()
                })
                .collect()
        })
        .unwrap_or_default();
    sections.sort();
    let tie_margin = rubric
        .get("tie_margin")
        .filter(|value| !value.is_null())
        .map(number)
        .unwrap_or_else(|| "0".to_string());
    let max_bytes = rubric
        .get("max_bytes")
        .filter(|value| !value.is_null())
        .map(number)
        .unwrap_or_else(|| "null".to_string());
    let json_string = |value: &str| serde_json::to_string(value).expect("json string");
    let category_text = normalized_categories
        .iter()
        .map(|(id, weight, floor, question)| {
            format!(
                "{{\"id\":{},\"weight\":{},\"floor\":{},\"question\":{}}}",
                json_string(id),
                weight,
                floor,
                json_string(question)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let gate_text = gates
        .iter()
        .map(|gate| json_string(gate))
        .collect::<Vec<_>>()
        .join(",");
    let section_text = sections
        .iter()
        .map(|section| json_string(section))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"schema\":{},\"stage\":{},\"categories\":[{}],\"gates\":[{}],\"threshold\":{},\"tie_margin\":{},\"required_sections\":[{}],\"max_bytes\":{}}}",
        json_string(&text("schema")),
        json_string(&text("stage")),
        category_text,
        gate_text,
        number(rubric.get("threshold").expect("threshold")),
        tie_margin,
        section_text,
        max_bytes,
    )
}

#[test]
fn manifest_hashes_cover_the_whole_corpus() {
    let root = conformance_root();
    let manifest_path = root.join("manifest.json");
    let manifest = read_json(&manifest_path);
    assert_eq!(
        manifest.get("schema").and_then(Value::as_str),
        Some(MANIFEST_SCHEMA)
    );
    let schema_commit = manifest
        .get("source")
        .and_then(|source| source.get("archive_commit"))
        .and_then(Value::as_str)
        .expect("manifest source.archive_commit");
    assert_eq!(schema_commit, ARCHIVE_COMMIT);
    assert_eq!(
        manifest
            .get("source")
            .and_then(|source| source.get("archive_branch"))
            .and_then(Value::as_str),
        Some("archive/ts-pre-rust")
    );

    let mut inventory: BTreeMap<String, String> = BTreeMap::new();
    let reference_sources = manifest
        .get("reference_sources")
        .and_then(Value::as_array)
        .expect("manifest reference_sources");
    assert!(
        !reference_sources.is_empty(),
        "manifest must list the archived reference sources"
    );
    for entry in reference_sources {
        let path = entry
            .get("path")
            .and_then(Value::as_str)
            .expect("reference_sources path");
        assert!(
            is_neutral_relative_path(path),
            "reference_sources path must be neutral and relative: {path:?}"
        );
        let kind = entry
            .get("kind")
            .and_then(Value::as_str)
            .expect("reference_sources kind");
        assert!(
            matches!(kind, "file" | "directory"),
            "{path}: reference source kind must be file or directory"
        );
        if kind == "file" {
            let hash = entry
                .get("sha256")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("{path}: reference file source needs sha256"));
            assert!(
                is_sha256_hex(hash),
                "{path}: reference source sha256 invalid"
            );
        }
        assert!(
            inventory
                .insert(path.to_string(), kind.to_string())
                .is_none(),
            "duplicate reference_sources entry {path}"
        );
    }

    let files = manifest
        .get("files")
        .and_then(Value::as_array)
        .expect("manifest files");
    assert!(!files.is_empty(), "manifest must list corpus files");
    let mut listed = BTreeSet::new();
    let mut category_counts: BTreeMap<String, usize> = BTreeMap::new();
    for entry in files {
        let path = entry
            .get("path")
            .and_then(Value::as_str)
            .expect("manifest file path");
        assert!(
            is_neutral_relative_path(path),
            "manifest path must be neutral and relative: {path:?}"
        );
        assert!(
            listed.insert(path.to_string()),
            "duplicate manifest file entry {path}"
        );
        let expected_hash = entry
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{path}: manifest sha256 missing"));
        assert!(
            is_sha256_hex(expected_hash),
            "{path}: manifest sha256 must be 64 lowercase hex"
        );
        let absolute = root.join(path);
        assert!(absolute.is_file(), "{path}: listed file is missing");
        let bytes = fs::read(&absolute).unwrap_or_else(|error| panic!("{path}: {error}"));
        assert_eq!(
            sha256_hex(&bytes),
            expected_hash,
            "{path}: content hash does not match the manifest"
        );
        let category = entry
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{path}: manifest category missing"));
        *category_counts.entry(category.to_string()).or_insert(0) += 1;
        let count = entry
            .get("count")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("{path}: manifest count missing"))
            as usize;
        assert!(count > 0, "{path}: manifest count must be positive");
        source_ok(
            entry.get("source").expect("manifest file source"),
            schema_commit,
            &inventory,
            path,
        );
    }

    // Every data file under conformance/ must be listed; README.md and manifest.json are metadata.
    let mut actual = Vec::new();
    collect_files(&root, &root, &mut actual);
    for relative in actual {
        let text = relative.to_string_lossy().replace('\\', "/");
        if text == "manifest.json" || text == "README.md" {
            continue;
        }
        assert!(
            listed.contains(&text),
            "unlisted corpus file: {text} (add it to manifest.json or remove it)"
        );
    }

    let expected_counts = manifest
        .get("expected_file_counts")
        .and_then(Value::as_object)
        .expect("manifest expected_file_counts");
    for (category, expected) in expected_counts {
        let expected = expected.as_u64().expect("expected count") as usize;
        assert_eq!(
            category_counts.get(category).copied().unwrap_or(0),
            expected,
            "file count mismatch for category {category}"
        );
    }
}

#[test]
fn manifest_records_reference_proof() {
    let manifest = read_json(&conformance_root().join("manifest.json"));
    let proof = manifest
        .get("proof")
        .and_then(Value::as_object)
        .expect("manifest proof section");
    assert_eq!(
        proof.get("verified").and_then(Value::as_bool),
        Some(true),
        "proof.verified must be true"
    );
    assert_eq!(
        proof.get("reference_commit").and_then(Value::as_str),
        Some(ARCHIVE_COMMIT),
        "proof.reference_commit must match the archive commit"
    );
    let runtime = proof
        .get("runtime")
        .and_then(Value::as_str)
        .expect("proof.runtime");
    assert!(!runtime.is_empty(), "proof.runtime must be recorded");
    for key in ["commands", "results"] {
        let entries = proof
            .get(key)
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("proof.{key} must be an array"));
        assert!(!entries.is_empty(), "proof.{key} must not be empty");
        for entry in entries {
            let text = entry
                .as_str()
                .unwrap_or_else(|| panic!("proof.{key} entries must be strings"));
            assert!(!text.trim().is_empty(), "proof.{key} entry is empty");
        }
    }
}

#[test]
fn corpus_vectors_are_well_formed_with_unique_ids_and_provenance() {
    let root = conformance_root();
    let manifest = read_json(&root.join("manifest.json"));
    let manifest_commit = manifest
        .get("source")
        .and_then(|source| source.get("archive_commit"))
        .and_then(Value::as_str)
        .expect("manifest commit")
        .to_string();
    let required = manifest
        .get("required_categories")
        .and_then(Value::as_object)
        .expect("manifest required_categories");
    let mut inventory: BTreeMap<String, String> = BTreeMap::new();
    for entry in manifest
        .get("reference_sources")
        .and_then(Value::as_array)
        .expect("manifest reference_sources")
    {
        let path = entry
            .get("path")
            .and_then(Value::as_str)
            .expect("reference_sources path");
        let kind = entry
            .get("kind")
            .and_then(Value::as_str)
            .expect("reference_sources kind");
        inventory.insert(path.to_string(), kind.to_string());
    }

    let kernel = read_json(&root.join("kernel/vectors.json"));
    let kernel_vectors = kernel.as_array().expect("kernel vectors array");
    let canonical = read_json(&root.join("canonical/vectors.json"));
    let canonical_vectors = canonical.as_array().expect("canonical vectors array");
    let event_text = read_text(&root.join("events/vectors.jsonl"));
    assert!(
        !event_text.contains('\u{1b}'),
        "event corpus must not contain raw ANSI escape bytes"
    );
    let event_vectors: Vec<Value> = event_text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .enumerate()
        .map(|(index, line)| {
            serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("events line {}: {error}", index + 1))
        })
        .collect();
    assert!(!event_vectors.is_empty(), "event stream must not be empty");

    let mut seen_ids = BTreeSet::new();
    for vector in kernel_vectors {
        validate_vector(
            vector,
            &manifest_commit,
            &inventory,
            "kernel",
            &mut seen_ids,
        );
    }
    for vector in canonical_vectors {
        validate_vector(
            vector,
            &manifest_commit,
            &inventory,
            "canonical",
            &mut seen_ids,
        );
    }
    for (index, event) in event_vectors.iter().enumerate() {
        validate_vector(event, &manifest_commit, &inventory, "events", &mut seen_ids);
        let object = event.as_object().expect("event object");
        assert_eq!(
            object.get("category").and_then(Value::as_str),
            Some("events"),
            "event line {} must use category events",
            index + 1
        );
        assert_eq!(
            object.get("seq").and_then(Value::as_u64),
            Some((index + 1) as u64),
            "event line {} must have contiguous seq {}",
            index + 1,
            index + 1
        );
        let kind = object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("event line {} missing type", index + 1));
        assert!(
            EVENT_TYPES.contains(&kind),
            "event line {} has unknown type {kind}",
            index + 1
        );
        let line = serde_json::to_string(event).expect("serialize event");
        assert!(
            !line.contains('\u{1b}') && !line.contains('\u{9b}'),
            "event line {} contains ANSI control data",
            index + 1
        );
    }

    let mut counts = vector_categories(kernel_vectors, "kernel");
    for (category, count) in vector_categories(canonical_vectors, "canonical") {
        *counts.entry(category).or_insert(0) += count;
    }
    for (category, count) in vector_categories(&event_vectors, "events") {
        *counts.entry(category).or_insert(0) += count;
    }
    for (category, minimum) in REQUIRED_CATEGORIES {
        let actual = counts.get(*category).copied().unwrap_or(0);
        assert!(
            actual >= *minimum,
            "coverage: category {category} has {actual} vectors, expected at least {minimum}"
        );
        let manifest_minimum = required
            .get(*category)
            .and_then(Value::as_u64)
            .unwrap_or_else(|| {
                panic!("coverage: manifest required_categories is missing {category}")
            }) as usize;
        assert!(
            manifest_minimum >= *minimum,
            "coverage: manifest minimum for {category} ({manifest_minimum}) weakens the fixed minimum ({minimum})"
        );
    }
    for (id, expected_total) in REQUIRED_HALF_EVEN {
        let found = kernel_vectors
            .iter()
            .find(|vector| vector.get("id").and_then(Value::as_str) == Some(id))
            .unwrap_or_else(|| panic!("coverage: mandatory half-even vector missing: {id}"));
        assert_eq!(
            found.get("category").and_then(Value::as_str),
            Some("scoring"),
            "coverage: {id} must remain in category scoring"
        );
        assert_eq!(
            found
                .get("expected")
                .and_then(|expected| expected.get("total"))
                .and_then(Value::as_f64),
            Some(*expected_total),
            "coverage: {id} expected total"
        );
    }

    // Check the manifest's recorded per-file category counts against the parsed data.
    let files = manifest
        .get("files")
        .and_then(Value::as_array)
        .expect("manifest files");
    for entry in files {
        let path = entry.get("path").and_then(Value::as_str).expect("path");
        let count = entry.get("count").and_then(Value::as_u64).expect("count") as usize;
        if let Some(recorded) = entry.get("categories").and_then(Value::as_object) {
            let actual: BTreeMap<String, usize> = match path {
                "kernel/vectors.json" => vector_categories(kernel_vectors, "kernel"),
                "canonical/vectors.json" => vector_categories(canonical_vectors, "canonical"),
                "events/vectors.jsonl" => vector_categories(&event_vectors, "events"),
                other => panic!("unexpected vector manifest path {other}"),
            };
            let recorded_map: BTreeMap<String, usize> = recorded
                .iter()
                .map(|(key, value)| (key.clone(), value.as_u64().expect("count") as usize))
                .collect();
            assert_eq!(actual, recorded_map, "{path}: category counts drifted");
        }
        match path {
            "kernel/vectors.json" => assert_eq!(count, kernel_vectors.len()),
            "canonical/vectors.json" => assert_eq!(count, canonical_vectors.len()),
            "events/vectors.jsonl" => assert_eq!(count, event_vectors.len()),
            _ => {}
        }
    }
}

#[test]
fn contract_fixtures_and_schemas_are_classified_and_well_formed() {
    let root = conformance_root();
    for class in ["valid", "invalid"] {
        let directory = root.join("contracts/fixtures").join(class);
        let mut files = Vec::new();
        collect_files(&directory, &directory, &mut files);
        files.sort();
        assert!(!files.is_empty(), "{class} fixtures must exist");
        for relative in files {
            let path = directory.join(&relative);
            let value = read_json(&path);
            let object = value
                .as_object()
                .unwrap_or_else(|| panic!("{}: fixture must be a JSON object", path.display()));
            assert!(
                object.contains_key("schema") || object.contains_key("schema_version"),
                "{}: fixture must carry schema or schema_version",
                path.display()
            );
            if class == "valid" {
                if object.get("schema").and_then(Value::as_str) == Some("patrol.rubric.v1") {
                    assert!(object.get("categories").is_some());
                } else {
                    assert_eq!(
                        object.get("schema_version").and_then(Value::as_u64),
                        Some(1),
                        "{}: valid result fixtures use schema_version 1",
                        path.display()
                    );
                }
            }
        }
    }
    let schema_dir = root.join("contracts/schemas");
    for name in [
        "rubric.schema.json",
        "score-result.schema.json",
        "task.schema.json",
        "producer-result.schema.json",
    ] {
        let schema = read_json(&schema_dir.join(name));
        assert_eq!(
            schema.get("$schema").and_then(Value::as_str),
            Some("https://json-schema.org/draft/2020-12/schema"),
            "{name}: draft 2020-12 schema"
        );
        let closed = if schema.get("oneOf").is_some() {
            schema
                .get("oneOf")
                .and_then(Value::as_array)
                .expect("oneOf")
                .iter()
                .all(|branch| {
                    branch.get("additionalProperties").and_then(Value::as_bool) == Some(false)
                })
        } else {
            schema.get("additionalProperties").and_then(Value::as_bool) == Some(false)
        };
        assert!(closed, "{name}: schema must be closed");
    }
}

#[test]
fn canonical_vectors_match_their_digests_and_canonical_form() {
    let canonical = read_json(&conformance_root().join("canonical/vectors.json"));
    let vectors = canonical.as_array().expect("canonical vectors");
    assert!(!vectors.is_empty());
    for vector in vectors {
        let id = vector.get("id").and_then(Value::as_str).expect("id");
        assert_eq!(
            vector.get("category").and_then(Value::as_str),
            Some("canonical-json"),
            "{id}: category"
        );
        let input = vector.get("input").expect("input");
        let expected = vector.get("expected").expect("expected");
        let canonical_text = expected
            .get("canonical")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{id}: expected.canonical missing"));
        let digest = expected
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{id}: expected.digest missing"));
        assert!(is_sha256_hex(digest), "{id}: digest must be 64 hex");
        let recomputed_canonical = canonical_rubric_json(input);
        assert_eq!(
            canonical_text, recomputed_canonical,
            "{id}: canonical JSON drifted (key order, whitespace or normalization)"
        );
        assert_eq!(
            sha256_hex(canonical_text.as_bytes()),
            digest,
            "{id}: canonical digest mismatch"
        );
        serde_json::from_str::<Value>(canonical_text)
            .unwrap_or_else(|error| panic!("{id}: canonical JSON is not valid JSON: {error}"));
    }
}

#[test]
fn rubric_fixtures_are_valid_yaml_data() {
    // YAML parsing itself is covered by the reference proof script and by the kernel vectors that
    // carry the parsed objects; the Rust harness checks the fixture set and schema marker.
    let fixtures = conformance_root().join("kernel/fixtures");
    for entry in fs::read_dir(&fixtures).expect("rubric fixtures directory") {
        let path = entry.expect("entry").path();
        assert!(
            path.extension().and_then(|value| value.to_str()) == Some("yaml"),
            "{}: rubric fixtures must be YAML",
            path.display()
        );
        let text = read_text(&path);
        assert!(
            text.contains("patrol.rubric.v1"),
            "{}: rubric fixture schema",
            path.display()
        );
    }
}
