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
const FINAL_CATEGORY_COUNTS: &[(&str, usize)] = &[
    ("rubric-parse", 12),
    ("scoring", 17),
    ("canonical-json", 17),
    ("gates", 22),
    ("rounds", 10),
    ("commands", 26),
    ("selection", 20),
    ("workflow", 24),
    ("problems", 14),
    ("scheduler", 4),
    ("events", 15),
];
const REQUIRED_SUPPLEMENT_IDS: &[&str] = &[
    "supplement/commands/parse-trim-feFF-trailing-space-and-tabs",
    "supplement/commands/parse-nel-not-trimmed",
    "supplement/commands/parse-nel-preserved-inside-argument",
    "supplement/commands/parse-trim-multibyte-and-crlf",
    "supplement/commands/validate-discard-utf8-500-ok",
    "supplement/commands/validate-discard-utf8-500-over",
    "supplement/commands/validate-feedback-16k-utf8-ok",
    "supplement/commands/validate-feedback-16k-utf8-over",
    "supplement/commands/parse-feedback-16k-utf8-ok",
    "supplement/commands/parse-feedback-16k-utf8-over",
    "supplement/rubric-parse/threshold-70.0-and-tie-margin-5.0-format",
    "supplement/rubric-parse/threshold-70.5-and-tie-margin-4.5",
    "supplement/scoring/fractional-threshold-and-tie-margin",
    "supplement/scoring/threshold-70.0-and-tie-margin-5.0-format",
    "supplement/selection/fractional-threshold-equality",
    "supplement/gates/heading-feFF-whitespace",
    "supplement/gates/heading-nel-not-whitespace",
    "supplement/gates/heading-depth-and-leading-space",
    "supplement/gates/heading-multibyte-case",
    "supplement/gates/requirement-ids-feFF-and-bold",
    "supplement/gates/requirement-ids-nel-not-whitespace",
    "supplement/gates/deleted-tests-old-new-mode",
    "supplement/gates/deleted-tests-path-patterns",
    "supplement/problems/signature-feFF-and-nel-whitespace",
    "supplement/problems/signature-feFF-nel-internal-text",
    "supplement/problems/signature-cut-200-ascii",
    "supplement/problems/signature-cut-200-bmp-multibyte",
    "supplement/problems/signature-cut-200-astral-pair-boundary",
    "supplement/problems/classify-feFF-nel-boundaries",
    "supplement/edge/commands/parse-start-argument-u0085",
    "supplement/edge/commands/parse-start-argument-feFF",
    "supplement/edge/commands/parse-approve-argument-u0085",
    "supplement/edge/commands/parse-approve-argument-feFF",
    "supplement/edge/commands/parse-feFF-unknown-command",
    "supplement/edge/rubric-parse/trim-feFF-edges",
    "supplement/edge/rubric-parse/trim-nel-edges",
    "supplement/edge/rubric-parse/sort-sections-utf16-surrogate",
    "supplement/edge/scoring/sort-sections-utf16-surrogate",
    "supplement/edge/scoring/blocked-prerequisite-feFF-only",
    "supplement/edge/problems/signature-url-replacement",
    "supplement/edge/problems/signature-ascii-word-boundary",
    "supplement/edge/problems/signature-ascii-digits",
    "supplement/edge/problems/group-sort-issues-utf16-surrogate",
    "supplement/edge/gates/requirement-ids-non-ascii-digit",
    "supplement/edge/gates/max-size-multibyte-bytes",
    "supplement/edge/gates/no-tests-deleted-six-files-caps-five",
    "supplement/canonical/threshold-70.0-and-tie-margin-5.0-format",
    "supplement/canonical/threshold-70.5-and-tie-margin-4.5",
    "supplement/canonical/threshold-70.25-and-tie-margin-0.75",
    "supplement/edge/canonical/trim-feFF-edges",
    "supplement/edge/canonical/trim-nel-edges",
    "supplement/edge/canonical/sort-sections-utf16-surrogate",
];
const EXPECTED_FILE_COUNTS: &[(&str, usize)] = &[
    ("contracts-schemas", 4),
    ("contracts-fixtures-valid", 7),
    ("contracts-fixtures-invalid", 25),
    ("rubric-fixtures", 7),
    ("supplement-kernel-vectors", 1),
    ("supplement-canonical-vectors", 1),
    ("supplement-edge-kernel-vectors", 1),
    ("supplement-edge-canonical-vectors", 1),
];
const SUPPLEMENT_VECTOR_SHA256: &[(&str, &str)] = &[
    (
        "supplement/kernel-vectors.json",
        "c341ff78dfda25f23eb9700586e6e15be7d1efcdb7f034b0a4be678d8e4d727e",
    ),
    (
        "supplement/canonical-vectors.json",
        "c5bce13c30d309ae2efae020c551d26a6400d898f49092c2ee227454e83f7386",
    ),
    (
        "supplement/edge-kernel-vectors.json",
        "15303a0569d962846493cffd69381ae3dddc63758f5e8d571101c72867865bc4",
    ),
    (
        "supplement/edge-canonical-vectors.json",
        "2e8162fd49baf694a493f69b14598513f7e9230c9afd15b037cdd9a6087bbfc4",
    ),
];
const OLD_VECTOR_SHA256: &[(&str, &str)] = &[
    (
        "kernel/vectors.json",
        "ed3e49ca749d8d275e18b1430049aadfefd409d15a41f81636078676b4a62b2f",
    ),
    (
        "canonical/vectors.json",
        "8292a783de9b73f870054bbd5d67cce65a248afa2da7ae9c9322bdbd91c3aa04",
    ),
    (
        "events/vectors.jsonl",
        "24bc2f99160065c3912a46a5042cd6f992231ccba7a88dd63461a2f66e46e0df",
    ),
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

fn is_js_trim_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\u{0009}'
            | '\u{000A}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000D}'
            | ' '
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

fn js_trim(text: &str) -> &str {
    text.trim_matches(is_js_trim_whitespace)
}

fn js_utf16_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    let mut left_units = left.encode_utf16();
    let mut right_units = right.encode_utf16();
    loop {
        match (left_units.next(), right_units.next()) {
            (Some(a), Some(b)) => {
                if a != b {
                    return a.cmp(&b);
                }
            }
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (None, None) => return std::cmp::Ordering::Equal,
        }
    }
}

fn js_number(value: &Value) -> String {
    let number = value.as_number().expect("canonical number");
    if let Some(integer) = number.as_i64() {
        return integer.to_string();
    }
    if let Some(integer) = number.as_u64() {
        return integer.to_string();
    }
    let float = number.as_f64().expect("finite number");
    if float.is_finite() && float.fract() == 0.0 && float.abs() < 1.0e15 {
        return format!("{float:.0}");
    }
    let text = number.to_string();
    text.strip_suffix(".0").unwrap_or(&text).to_string()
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
    let number = |value: &Value| -> String { js_number(value) };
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
            let question = js_trim(
                entry
                    .get("question")
                    .and_then(Value::as_str)
                    .expect("question"),
            )
            .to_string();
            (id, weight, floor, question)
        })
        .collect();
    normalized_categories.sort_by(|left, right| js_utf16_cmp(&left.0, &right.0));
    let mut gates: Vec<String> = rubric
        .get("gates")
        .and_then(Value::as_array)
        .expect("gates")
        .iter()
        .map(|gate| gate.as_str().expect("gate string").to_string())
        .collect();
    gates.sort_by(|left, right| js_utf16_cmp(left, right));
    let mut sections: Vec<String> = rubric
        .get("required_sections")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .map(|entry| js_trim(entry.as_str().expect("section string")).to_lowercase())
                .collect()
        })
        .unwrap_or_default();
    sections.sort_by(|left, right| js_utf16_cmp(left, right));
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
    assert_eq!(
        expected_counts.len(),
        EXPECTED_FILE_COUNTS.len(),
        "manifest expected_file_counts has unexpected keys"
    );
    for (category, expected) in EXPECTED_FILE_COUNTS {
        assert_eq!(
            expected_counts.get(*category).and_then(Value::as_u64),
            Some(*expected as u64),
            "file count manifest entry {category}"
        );
        assert_eq!(
            category_counts.get(*category).copied().unwrap_or(0),
            *expected,
            "file count category {category}"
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
    let supplement_kernel = read_json(&root.join("supplement/kernel-vectors.json"));
    let supplement_kernel_vectors = supplement_kernel
        .as_array()
        .expect("supplement kernel vectors array");
    let edge_kernel = read_json(&root.join("supplement/edge-kernel-vectors.json"));
    let edge_kernel_vectors = edge_kernel.as_array().expect("edge kernel vectors array");
    let canonical = read_json(&root.join("canonical/vectors.json"));
    let canonical_vectors = canonical.as_array().expect("canonical vectors array");
    let supplement_canonical = read_json(&root.join("supplement/canonical-vectors.json"));
    let supplement_canonical_vectors = supplement_canonical
        .as_array()
        .expect("supplement canonical vectors array");
    let edge_canonical = read_json(&root.join("supplement/edge-canonical-vectors.json"));
    let edge_canonical_vectors = edge_canonical
        .as_array()
        .expect("edge canonical vectors array");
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
    for vector in supplement_kernel_vectors {
        validate_vector(
            vector,
            &manifest_commit,
            &inventory,
            "supplement-kernel",
            &mut seen_ids,
        );
    }
    for vector in edge_kernel_vectors {
        validate_vector(
            vector,
            &manifest_commit,
            &inventory,
            "edge-kernel",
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
    for vector in supplement_canonical_vectors {
        validate_vector(
            vector,
            &manifest_commit,
            &inventory,
            "supplement-canonical",
            &mut seen_ids,
        );
    }
    for vector in edge_canonical_vectors {
        validate_vector(
            vector,
            &manifest_commit,
            &inventory,
            "edge-canonical",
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
    for (category, count) in vector_categories(supplement_kernel_vectors, "supplement-kernel") {
        *counts.entry(category).or_insert(0) += count;
    }
    for (category, count) in vector_categories(edge_kernel_vectors, "edge-kernel") {
        *counts.entry(category).or_insert(0) += count;
    }
    for (category, count) in vector_categories(canonical_vectors, "canonical") {
        *counts.entry(category).or_insert(0) += count;
    }
    for (category, count) in vector_categories(supplement_canonical_vectors, "supplement-canonical")
    {
        *counts.entry(category).or_insert(0) += count;
    }
    for (category, count) in vector_categories(edge_canonical_vectors, "edge-canonical") {
        *counts.entry(category).or_insert(0) += count;
    }
    for (category, count) in vector_categories(&event_vectors, "events") {
        *counts.entry(category).or_insert(0) += count;
    }
    for (category, expected) in FINAL_CATEGORY_COUNTS {
        let actual = counts.get(*category).copied().unwrap_or(0);
        assert_eq!(
            actual, *expected,
            "coverage: category {category} has {actual} vectors, expected exactly {expected}"
        );
        let manifest_minimum = required
            .get(*category)
            .and_then(Value::as_u64)
            .unwrap_or_else(|| {
                panic!("coverage: manifest required_categories is missing {category}")
            }) as usize;
        assert_eq!(
            manifest_minimum, *expected,
            "coverage: manifest minimum for {category} ({manifest_minimum}) does not match fixed final count ({expected})"
        );
    }
    assert_eq!(
        counts.len(),
        FINAL_CATEGORY_COUNTS.len(),
        "coverage: unexpected vector category present"
    );
    assert_eq!(
        required.len(),
        FINAL_CATEGORY_COUNTS.len(),
        "coverage: manifest required_categories has unexpected keys"
    );
    let supplement_all: Vec<&Value> = supplement_kernel_vectors
        .iter()
        .chain(edge_kernel_vectors.iter())
        .chain(supplement_canonical_vectors.iter())
        .chain(edge_canonical_vectors.iter())
        .collect();
    assert_eq!(
        supplement_all.len(),
        REQUIRED_SUPPLEMENT_IDS.len(),
        "coverage: supplement vector count"
    );
    let supplement_ids: BTreeSet<&str> = supplement_all
        .iter()
        .map(|vector| {
            vector
                .get("id")
                .and_then(Value::as_str)
                .expect("supplement id")
        })
        .collect();
    let expected_supplement_ids: BTreeSet<&str> = REQUIRED_SUPPLEMENT_IDS.iter().copied().collect();
    assert_eq!(
        supplement_ids, expected_supplement_ids,
        "coverage: supplement ids"
    );
    let manifest_supplement_ids: Vec<&str> = manifest
        .get("supplement_ids")
        .and_then(Value::as_array)
        .expect("manifest supplement_ids")
        .iter()
        .map(|item| item.as_str().expect("supplement id string"))
        .collect();
    assert_eq!(
        manifest_supplement_ids.len(),
        REQUIRED_SUPPLEMENT_IDS.len(),
        "coverage: manifest supplement_ids count"
    );
    assert_eq!(
        manifest_supplement_ids
            .into_iter()
            .collect::<BTreeSet<&str>>(),
        expected_supplement_ids,
        "coverage: manifest supplement_ids list"
    );
    let supplement_counts = manifest
        .get("supplement")
        .and_then(|supplement| supplement.get("counts_by_category"))
        .and_then(Value::as_object)
        .expect("manifest supplement counts_by_category");
    let mut actual_supplement_counts: BTreeMap<String, usize> = BTreeMap::new();
    for vector in &supplement_all {
        let category = vector
            .get("category")
            .and_then(Value::as_str)
            .expect("supplement category");
        *actual_supplement_counts
            .entry(category.to_string())
            .or_insert(0) += 1;
    }
    let recorded_supplement_counts: BTreeMap<String, usize> = supplement_counts
        .iter()
        .map(|(key, value)| (key.clone(), value.as_u64().expect("count") as usize))
        .collect();
    assert_eq!(
        actual_supplement_counts, recorded_supplement_counts,
        "coverage: manifest supplement counts_by_category"
    );
    assert_eq!(
        manifest
            .get("supplement")
            .and_then(|supplement| supplement.get("total"))
            .and_then(Value::as_u64),
        Some(supplement_all.len() as u64),
        "totals: manifest supplement total"
    );
    let totals = manifest.get("totals").expect("manifest totals");
    assert_eq!(
        totals
            .get("kernel_vectors")
            .and_then(|value| value.get("total"))
            .and_then(Value::as_u64),
        Some(
            (kernel_vectors.len() + supplement_kernel_vectors.len() + edge_kernel_vectors.len())
                as u64,
        ),
        "totals: kernel_vectors.total"
    );
    assert_eq!(
        totals.get("canonical_vectors").and_then(Value::as_u64),
        Some(
            (canonical_vectors.len()
                + supplement_canonical_vectors.len()
                + edge_canonical_vectors.len()) as u64,
        ),
        "totals: canonical_vectors"
    );
    assert_eq!(
        totals.get("event_vectors").and_then(Value::as_u64),
        Some(event_vectors.len() as u64),
        "totals: event_vectors"
    );
    assert_eq!(
        totals.get("all_vectors").and_then(Value::as_u64),
        Some((counts.values().sum::<usize>()) as u64),
        "totals: all_vectors"
    );
    assert_eq!(
        totals.get("supplement_vectors").and_then(Value::as_u64),
        Some(supplement_all.len() as u64),
        "totals: supplement_vectors"
    );
    for vector in supplement_kernel_vectors
        .iter()
        .chain(edge_kernel_vectors.iter())
    {
        let id = vector.get("id").and_then(Value::as_str).expect("id");
        if id.contains("/problems/signature-") {
            let expected = vector.get("expected").expect("expected");
            for key in ["a", "b"] {
                let text = expected
                    .get(key)
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| panic!("{id}: expected.{key}"));
                let units = text.encode_utf16().count();
                assert!(units <= 200, "{id}: signature cut exceeds 200 UTF-16 units");
                if id.contains("signature-cut-200") {
                    assert_eq!(
                        units, 200,
                        "{id}: signature cut must be exactly 200 UTF-16 units"
                    );
                }
                assert!(
                    !text.contains('\u{fffd}'),
                    "{id}: signature contains replacement character from a split surrogate pair"
                );
            }
        }
        if id == "supplement/edge/problems/group-sort-issues-utf16-surrogate" {
            let issues: Vec<String> = vector
                .get("expected")
                .and_then(Value::as_array)
                .and_then(|groups| groups.first())
                .and_then(|group| group.get("issues"))
                .and_then(Value::as_array)
                .expect("group issues")
                .iter()
                .map(|issue| issue.as_str().expect("issue string").to_string())
                .collect();
            let mut sorted = issues.clone();
            sorted.sort_by(|left, right| js_utf16_cmp(left, right));
            assert_eq!(
                issues, sorted,
                "{id}: issues must be sorted by JS UTF-16 units"
            );
            assert_eq!(
                issues,
                vec!["😀".to_string(), "～".to_string()],
                "{id}: issues order"
            );
        }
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
                "supplement/kernel-vectors.json" => {
                    vector_categories(supplement_kernel_vectors, "supplement-kernel")
                }
                "supplement/edge-kernel-vectors.json" => {
                    vector_categories(edge_kernel_vectors, "edge-kernel")
                }
                "canonical/vectors.json" => vector_categories(canonical_vectors, "canonical"),
                "supplement/canonical-vectors.json" => {
                    vector_categories(supplement_canonical_vectors, "supplement-canonical")
                }
                "supplement/edge-canonical-vectors.json" => {
                    vector_categories(edge_canonical_vectors, "edge-canonical")
                }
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
            "supplement/kernel-vectors.json" => assert_eq!(count, supplement_kernel_vectors.len()),
            "supplement/edge-kernel-vectors.json" => assert_eq!(count, edge_kernel_vectors.len()),
            "canonical/vectors.json" => assert_eq!(count, canonical_vectors.len()),
            "supplement/canonical-vectors.json" => {
                assert_eq!(count, supplement_canonical_vectors.len())
            }
            "supplement/edge-canonical-vectors.json" => {
                assert_eq!(count, edge_canonical_vectors.len())
            }
            "events/vectors.jsonl" => assert_eq!(count, event_vectors.len()),
            _ => {}
        }
    }
}

#[test]
fn contract_fixtures_and_schemas_are_classified_and_well_formed() {
    let root = conformance_root();
    let schema_files = fs::read_dir(root.join("contracts/schemas"))
        .expect("schemas directory")
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("json"))
        .count();
    assert_eq!(
        schema_files, 4,
        "contract schema count must stay fixed at 4"
    );
    for (class, expected_count) in [("valid", 7usize), ("invalid", 25usize)] {
        let directory = root.join("contracts/fixtures").join(class);
        let mut files = Vec::new();
        collect_files(&directory, &directory, &mut files);
        files.sort();
        assert_eq!(
            files.len(),
            expected_count,
            "{class} contract fixture count must stay fixed at {expected_count}"
        );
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
    let root = conformance_root();
    let canonical = read_json(&root.join("canonical/vectors.json"));
    let supplement = read_json(&root.join("supplement/canonical-vectors.json"));
    let edge = read_json(&root.join("supplement/edge-canonical-vectors.json"));
    let vectors: Vec<Value> = canonical
        .as_array()
        .expect("canonical vectors")
        .iter()
        .chain(
            supplement
                .as_array()
                .expect("supplement canonical vectors")
                .iter(),
        )
        .chain(edge.as_array().expect("edge canonical vectors").iter())
        .cloned()
        .collect();
    assert!(!vectors.is_empty());
    for vector in &vectors {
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
fn supplement_vector_data_files_remain_byte_identical() {
    let root = conformance_root();
    assert_eq!(
        SUPPLEMENT_VECTOR_SHA256.len(),
        4,
        "all four supplement data files must be pinned"
    );
    for (relative, expected_hash) in SUPPLEMENT_VECTOR_SHA256 {
        let bytes = fs::read(root.join(relative))
            .unwrap_or_else(|error| panic!("cannot read supplement data file {relative}: {error}"));
        assert_eq!(
            sha256_hex(&bytes),
            *expected_hash,
            "supplement data file {relative} must stay byte-identical (expected + manifest edits must fail)"
        );
    }
}

#[test]
fn old_vector_data_files_remain_byte_identical() {
    let root = conformance_root();
    for (relative, expected_hash) in OLD_VECTOR_SHA256 {
        let bytes = fs::read(root.join(relative))
            .unwrap_or_else(|error| panic!("cannot read old data file {relative}: {error}"));
        assert_eq!(
            sha256_hex(&bytes),
            *expected_hash,
            "regression: old data file {relative} must stay byte-identical to R1.2"
        );
    }
    let old_kernel = read_json(&root.join("kernel/vectors.json"));
    assert_eq!(
        old_kernel.as_array().expect("old kernel").len(),
        103,
        "regression: old kernel vector count"
    );
    let old_canonical = read_json(&root.join("canonical/vectors.json"));
    assert_eq!(
        old_canonical.as_array().expect("old canonical").len(),
        11,
        "regression: old canonical vector count"
    );
    let old_events = read_text(&root.join("events/vectors.jsonl"));
    assert_eq!(
        old_events
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count(),
        15,
        "regression: old event line count"
    );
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
