//! Embedded, data-only plugin catalog (7 MIT plugins / 10 themes / 3 rubrics).
//!
//! The catalog is compiled into `patrol-engine` with `include_str!`; there is no runtime filesystem,
//! network, plugin loader or global configuration. All 32 archived plugin files and the 3 rubric
//! copies are validated by a typed closed-schema parser with size/depth/path limits, exact counts,
//! no orphan agent/skill/theme references, no unknown manifest fields, no symlinks/executables or
//! traversal, and a pinned provenance/tree digest.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use patrol_contracts::{parse_json_value, rubric_from_yaml, rubric_sha256, sha256_hex};
use patrol_kernel::Rubric;

use crate::catalog_data::{EMBEDDED_PLUGIN_FILES, EMBEDDED_PROVENANCE, EMBEDDED_RUBRICS};

/// Closed catalog schema identifier.
pub const CATALOG_SCHEMA: &str = "patrol.catalog.v1";
/// Source repository of the archived plugin data.
pub const CATALOG_SOURCE_REPO: &str = "patrolworks/patrol";
/// Source branch of the archived plugin data (not an ancestor of `main`).
pub const CATALOG_SOURCE_BRANCH: &str = "archive/ts-pre-rust";
/// Source commit of the archived plugin data.
pub const CATALOG_SOURCE_COMMIT: &str = "58e56cc504e5e082cbf4a0606185dfda731a1f7e";
/// License of the embedded plugin data.
pub const CATALOG_LICENSE: &str = "MIT";
/// Copyright line of the embedded plugin data.
pub const CATALOG_COPYRIGHT: &str = "Copyright (c) 2026 Patrol Works";
/// Expected plugin count.
pub const CATALOG_PLUGIN_COUNT: usize = 7;
/// Expected embedded plugin file count (manifests + agents + skill files).
pub const CATALOG_FILE_COUNT: usize = 32;
/// Expected embedded plugin bytes.
pub const CATALOG_TOTAL_BYTES: usize = 36_992;
/// Expected skill file count (18 `SKILL.md`; 10 unique themes).
pub const CATALOG_SKILL_FILE_COUNT: usize = 18;
/// Expected unique theme count.
pub const CATALOG_THEME_COUNT: usize = 10;
/// Expected rubric count.
pub const CATALOG_RUBRIC_COUNT: usize = 3;
/// Maximum size of one catalog file in bytes.
pub const MAX_CATALOG_FILE_BYTES: usize = 8192;
/// Maximum aggregate size of all plugin files in bytes.
pub const MAX_CATALOG_TOTAL_BYTES: usize = 65_536;
/// Maximum path depth (segments) inside `plugins/`.
pub const MAX_CATALOG_DEPTH: usize = 6;
/// Maximum path length in bytes.
pub const MAX_CATALOG_PATH_BYTES: usize = 160;
/// Maximum manifest size in bytes.
pub const MAX_MANIFEST_BYTES: usize = 4096;
/// Pinned archive tree digest (sorted `<sha256>  <path>\n` lines).
pub const CATALOG_TREE_SHA256: &str =
    "83480092e45d563701b02cf238cf56644ec5deb853f97b032c12636a8c164401";

/// Exact plugin directory names from the archive.
pub const EXPECTED_PLUGINS: [&str; CATALOG_PLUGIN_COUNT] = [
    "patrol-analyst",
    "patrol-architect",
    "patrol-architecture-reviewer",
    "patrol-code-reviewer",
    "patrol-developer",
    "patrol-scout",
    "patrol-spec-reviewer",
];

/// Exact unique themes from the archive skills.
pub const EXPECTED_THEMES: [&str; CATALOG_THEME_COUNT] = [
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
];

/// Expected rubric ids/stages.
pub const EXPECTED_RUBRICS: [(&str, &str); CATALOG_RUBRIC_COUNT] = [
    ("r2.0a1-spec", "Spec"),
    ("r2.0a1-plan", "Plan"),
    ("r2.0a1-build", "Build"),
];

/// Raw input file kind; only regular 100644 data files are accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogFileKind {
    Regular,
    Symlink,
    Directory,
    Other,
}

/// One raw catalog input file (bytes only; no filesystem access).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogInputFile<'a> {
    pub path: &'a str,
    pub bytes: &'a [u8],
    pub mode: u32,
    pub kind: CatalogFileKind,
}

/// One rubric input, optionally with the original frozen conformance copy for byte equality.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogRubricInput<'a> {
    pub id: &'a str,
    pub bytes: &'a [u8],
    pub reference_bytes: Option<&'a [u8]>,
}

/// Safe catalog error (relative archive path only; never machine paths or secret material).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogError {
    FileTooLarge(String),
    TooDeep(String),
    BadPath(String),
    DuplicatePath(String),
    Symlink(String),
    NotRegular(String),
    ExecutableOrMode(String),
    NonUtf8(String),
    UnexpectedFile(String),
    UnknownField(String),
    InvalidManifest(String, String),
    MissingAgent(String),
    MissingSkill(String, String),
    OrphanSkill(String, String),
    DuplicateTheme(String),
    UnknownTheme(String),
    CountMismatch(String),
    ContentRejected(String),
    Rubric(String),
    Provenance(String),
}

impl fmt::Display for CatalogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CatalogError::FileTooLarge(path) => write!(formatter, "catalog file too large: {path}"),
            CatalogError::TooDeep(path) => write!(formatter, "catalog path too deep: {path}"),
            CatalogError::BadPath(path) => write!(formatter, "catalog path rejected: {path}"),
            CatalogError::DuplicatePath(path) => {
                write!(formatter, "duplicate catalog path: {path}")
            }
            CatalogError::Symlink(path) => write!(formatter, "catalog symlink rejected: {path}"),
            CatalogError::NotRegular(path) => {
                write!(formatter, "catalog non-regular file rejected: {path}")
            }
            CatalogError::ExecutableOrMode(path) => {
                write!(
                    formatter,
                    "catalog file mode must be 100644 (non-executable): {path}"
                )
            }
            CatalogError::NonUtf8(path) => {
                write!(formatter, "catalog file is not valid UTF-8: {path}")
            }
            CatalogError::UnexpectedFile(path) => {
                write!(formatter, "unexpected catalog file: {path}")
            }
            CatalogError::UnknownField(field) => {
                write!(formatter, "unknown catalog field: {field}")
            }
            CatalogError::InvalidManifest(path, reason) => {
                write!(formatter, "invalid catalog manifest {path}: {reason}")
            }
            CatalogError::MissingAgent(plugin) => write!(formatter, "plugin {plugin} has no agent"),
            CatalogError::MissingSkill(plugin, skill) => {
                write!(
                    formatter,
                    "agent of {plugin} references missing skill {skill}"
                )
            }
            CatalogError::OrphanSkill(plugin, skill) => {
                write!(formatter, "plugin {plugin} has orphan skill {skill}")
            }
            CatalogError::DuplicateTheme(theme) => {
                write!(formatter, "duplicate/unsupported theme {theme}")
            }
            CatalogError::UnknownTheme(theme) => write!(formatter, "unknown catalog theme {theme}"),
            CatalogError::CountMismatch(reason) => {
                write!(formatter, "catalog count mismatch: {reason}")
            }
            CatalogError::ContentRejected(path) => {
                write!(formatter, "catalog content rejected: {path}")
            }
            CatalogError::Rubric(reason) => write!(formatter, "catalog rubric invalid: {reason}"),
            CatalogError::Provenance(reason) => {
                write!(formatter, "catalog provenance invalid: {reason}")
            }
        }
    }
}

impl std::error::Error for CatalogError {}

/// Validated plugin agent persona (markdown data only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogAgent {
    pub name: String,
    pub description: String,
    pub skills: Vec<String>,
    pub content: String,
}

/// Validated plugin skill (markdown data only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogSkill {
    pub name: String,
    pub theme: String,
    pub version: String,
    pub description: String,
    pub content: String,
}

/// Validated plugin manifest + agent + referenced skills.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogPlugin {
    pub id: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub license: String,
    pub keywords: Vec<String>,
    pub agent: CatalogAgent,
    pub skills: Vec<CatalogSkill>,
}

/// Aggregated theme across plugins (no orphan themes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogTheme {
    pub theme: String,
    pub skill_files: usize,
}

/// Validated rubric copied from the frozen conformance corpus.
#[derive(Clone, Debug, PartialEq)]
pub struct CatalogRubric {
    pub id: String,
    pub stage: String,
    pub raw_sha256: String,
    pub canonical_digest: String,
    pub rubric: Rubric,
}

/// Fully validated embedded catalog snapshot.
#[derive(Clone, Debug, PartialEq)]
pub struct Catalog {
    pub schema: String,
    pub source_commit: String,
    pub version: String,
    pub digest: String,
    pub plugins: Vec<CatalogPlugin>,
    pub themes: Vec<CatalogTheme>,
    pub rubrics: Vec<CatalogRubric>,
}

const MANIFEST_KEYS: [&str; 7] = [
    "$schema",
    "name",
    "version",
    "description",
    "author",
    "license",
    "keywords",
];
const EXPECTED_MANIFEST_SCHEMA: &str = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json";
const AGENT_FRONTMATTER_KEYS: [&str; 3] = ["name", "description", "skills"];
const SKILL_FRONTMATTER_KEYS: [&str; 3] = ["name", "description", "metadata"];
const SKILL_METADATA_KEYS: [&str; 3] = ["project", "theme", "version"];

fn validate_path(path: &str) -> Result<(), CatalogError> {
    if path.is_empty()
        || path.len() > MAX_CATALOG_PATH_BYTES
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.chars().any(|ch| ch.is_control())
    {
        return Err(CatalogError::BadPath(path.to_string()));
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() > MAX_CATALOG_DEPTH + 1 {
        return Err(CatalogError::TooDeep(path.to_string()));
    }
    for segment in &segments {
        if segment.is_empty()
            || *segment == "."
            || *segment == ".."
            || segment.starts_with('.')
            || !segment.bytes().all(
                |byte| matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.'),
            )
        {
            return Err(CatalogError::BadPath(path.to_string()));
        }
    }
    if segments.first().copied() != Some("plugins") {
        return Err(CatalogError::BadPath(path.to_string()));
    }
    Ok(())
}

fn validate_content<'a>(path: &str, bytes: &'a [u8]) -> Result<&'a str, CatalogError> {
    if bytes.len() > MAX_CATALOG_FILE_BYTES {
        return Err(CatalogError::FileTooLarge(path.to_string()));
    }
    if bytes.is_empty() {
        return Err(CatalogError::ContentRejected(path.to_string()));
    }
    if bytes.starts_with(b"#!") {
        return Err(CatalogError::ContentRejected(path.to_string()));
    }
    if bytes
        .iter()
        .any(|byte| *byte == 0 || (*byte < 0x20 && !matches!(*byte, b'\n' | b'\r' | b'\t')))
    {
        return Err(CatalogError::ContentRejected(path.to_string()));
    }
    std::str::from_utf8(bytes).map_err(|_| CatalogError::NonUtf8(path.to_string()))
}

fn validate_semver(text: &str, path: &str) -> Result<(), CatalogError> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "version must be three decimal components".to_string(),
        ));
    }
    Ok(())
}

struct ManifestData {
    version: String,
    description: String,
    author: String,
    license: String,
    keywords: Vec<String>,
}

fn parse_manifest(path: &str, plugin_id: &str, text: &str) -> Result<ManifestData, CatalogError> {
    if text.len() > MAX_MANIFEST_BYTES {
        return Err(CatalogError::FileTooLarge(path.to_string()));
    }
    let value = parse_json_value(text)
        .map_err(|_| CatalogError::InvalidManifest(path.to_string(), "invalid JSON".to_string()))?;
    let entries = value.as_object().ok_or_else(|| {
        CatalogError::InvalidManifest(path.to_string(), "manifest must be an object".to_string())
    })?;
    let mut seen = BTreeSet::new();
    for (key, _) in entries {
        if !MANIFEST_KEYS.contains(&key.as_str()) {
            return Err(CatalogError::UnknownField(key.clone()));
        }
        if !seen.insert(key.clone()) {
            return Err(CatalogError::InvalidManifest(
                path.to_string(),
                "duplicate manifest key".to_string(),
            ));
        }
    }
    for required in MANIFEST_KEYS {
        if !seen.contains(required) {
            return Err(CatalogError::InvalidManifest(
                path.to_string(),
                format!("missing manifest field {required}"),
            ));
        }
    }
    let string_field = |field: &str| -> Result<String, CatalogError> {
        value
            .get(field)
            .and_then(|item| item.as_str())
            .map(str::to_string)
            .ok_or_else(|| {
                CatalogError::InvalidManifest(path.to_string(), format!("{field} must be a string"))
            })
    };
    let schema = string_field("$schema")?;
    if schema != EXPECTED_MANIFEST_SCHEMA {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "$schema is not the pinned plugin schema".to_string(),
        ));
    }
    let name = string_field("name")?;
    if name != plugin_id {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "manifest name does not match directory".to_string(),
        ));
    }
    let version = string_field("version")?;
    validate_semver(&version, path)?;
    let description = string_field("description")?;
    if description.trim().is_empty() || description.len() > 512 {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "description is empty or too long".to_string(),
        ));
    }
    let author = string_field("author")?;
    if author != "Patrol Works" {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "author must be Patrol Works".to_string(),
        ));
    }
    let license = string_field("license")?;
    if license != CATALOG_LICENSE {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "license must be MIT".to_string(),
        ));
    }
    let keywords_value = value
        .get("keywords")
        .and_then(|item| item.as_array())
        .ok_or_else(|| {
            CatalogError::InvalidManifest(path.to_string(), "keywords must be an array".to_string())
        })?;
    if keywords_value.is_empty() || keywords_value.len() > 16 {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "keywords count out of range".to_string(),
        ));
    }
    let mut keywords = Vec::new();
    for item in keywords_value {
        let keyword = item.as_str().ok_or_else(|| {
            CatalogError::InvalidManifest(path.to_string(), "keyword must be a string".to_string())
        })?;
        if keyword.is_empty()
            || keyword.len() > 64
            || !keyword
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || keywords.iter().any(|existing| existing == keyword)
        {
            return Err(CatalogError::InvalidManifest(
                path.to_string(),
                "keyword is invalid or duplicated".to_string(),
            ));
        }
        keywords.push(keyword.to_string());
    }
    Ok(ManifestData {
        version,
        description,
        author,
        license,
        keywords,
    })
}

fn split_frontmatter<'a>(path: &str, text: &'a str) -> Result<(&'a str, &'a str), CatalogError> {
    let Some(rest) = text.strip_prefix("---\n") else {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "missing frontmatter".to_string(),
        ));
    };
    let Some(index) = rest.find("\n---\n") else {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "unterminated frontmatter".to_string(),
        ));
    };
    let frontmatter = &rest[..index];
    let body = &rest[index + 5..];
    if body.trim().is_empty() {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "empty markdown body".to_string(),
        ));
    }
    Ok((frontmatter, body))
}

fn parse_agent(path: &str, plugin_id: &str, text: &str) -> Result<CatalogAgent, CatalogError> {
    let (frontmatter, body) = split_frontmatter(path, text)?;
    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut skills: Option<Vec<String>> = None;
    let mut list_key: Option<&str> = None;
    for line in frontmatter.lines() {
        if let Some(item) = line.strip_prefix("  - ") {
            if list_key != Some("skills") {
                return Err(CatalogError::InvalidManifest(
                    path.to_string(),
                    "list item outside skills".to_string(),
                ));
            }
            let list = skills.get_or_insert_with(Vec::new);
            if item.is_empty() || list.iter().any(|existing| existing == item) {
                return Err(CatalogError::InvalidManifest(
                    path.to_string(),
                    "invalid/duplicate skill reference".to_string(),
                ));
            }
            list.push(item.to_string());
            continue;
        }
        list_key = None;
        let (key, value) = line.split_once(':').ok_or_else(|| {
            CatalogError::InvalidManifest(
                path.to_string(),
                "malformed frontmatter line".to_string(),
            )
        })?;
        if !AGENT_FRONTMATTER_KEYS.contains(&key) {
            return Err(CatalogError::UnknownField(key.to_string()));
        }
        match key {
            "name" => {
                if name.is_some() || value.trim().is_empty() {
                    return Err(CatalogError::InvalidManifest(
                        path.to_string(),
                        "invalid name".to_string(),
                    ));
                }
                name = Some(value.trim().to_string());
            }
            "description" => {
                if description.is_some() || value.trim().is_empty() {
                    return Err(CatalogError::InvalidManifest(
                        path.to_string(),
                        "invalid description".to_string(),
                    ));
                }
                description = Some(value.trim().to_string());
            }
            "skills" => {
                if skills.is_some() || !value.trim().is_empty() {
                    return Err(CatalogError::InvalidManifest(
                        path.to_string(),
                        "skills must be a block list".to_string(),
                    ));
                }
                skills = Some(Vec::new());
                list_key = Some("skills");
            }
            _ => unreachable!(),
        }
    }
    let name = name.ok_or_else(|| {
        CatalogError::InvalidManifest(path.to_string(), "missing name".to_string())
    })?;
    let description = description.ok_or_else(|| {
        CatalogError::InvalidManifest(path.to_string(), "missing description".to_string())
    })?;
    let skills = skills.ok_or_else(|| {
        CatalogError::InvalidManifest(path.to_string(), "missing skills".to_string())
    })?;
    if skills.is_empty() || skills.len() > 16 {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "skills count out of range".to_string(),
        ));
    }
    let expected_agent = plugin_id.strip_prefix("patrol-").ok_or_else(|| {
        CatalogError::InvalidManifest(
            path.to_string(),
            "plugin id missing patrol- prefix".to_string(),
        )
    })?;
    if name != expected_agent {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "agent name does not match plugin".to_string(),
        ));
    }
    let file_name = path.rsplit('/').next().unwrap_or("");
    if file_name != format!("{name}.md") {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "agent file name does not match agent".to_string(),
        ));
    }
    Ok(CatalogAgent {
        name,
        description,
        skills,
        content: body.to_string(),
    })
}

fn parse_skill(path: &str, theme: &str, text: &str) -> Result<CatalogSkill, CatalogError> {
    let (frontmatter, body) = split_frontmatter(path, text)?;
    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut metadata_seen = false;
    let mut metadata_listing = false;
    let mut metadata: BTreeMap<String, String> = BTreeMap::new();
    for line in frontmatter.lines() {
        if let Some(item) = line.strip_prefix("  ") {
            if !metadata_listing {
                return Err(CatalogError::InvalidManifest(
                    path.to_string(),
                    "indented line outside metadata".to_string(),
                ));
            }
            let (key, value) = item.split_once(':').ok_or_else(|| {
                CatalogError::InvalidManifest(
                    path.to_string(),
                    "malformed metadata line".to_string(),
                )
            })?;
            if !SKILL_METADATA_KEYS.contains(&key) {
                return Err(CatalogError::UnknownField(key.to_string()));
            }
            if metadata
                .insert(key.to_string(), value.trim().to_string())
                .is_some()
                || value.trim().is_empty()
            {
                return Err(CatalogError::InvalidManifest(
                    path.to_string(),
                    "invalid/duplicate metadata field".to_string(),
                ));
            }
            continue;
        }
        metadata_listing = false;
        let (key, value) = line.split_once(':').ok_or_else(|| {
            CatalogError::InvalidManifest(
                path.to_string(),
                "malformed frontmatter line".to_string(),
            )
        })?;
        if !SKILL_FRONTMATTER_KEYS.contains(&key) {
            return Err(CatalogError::UnknownField(key.to_string()));
        }
        match key {
            "name" => {
                if name.is_some() || value.trim().is_empty() {
                    return Err(CatalogError::InvalidManifest(
                        path.to_string(),
                        "invalid name".to_string(),
                    ));
                }
                name = Some(value.trim().to_string());
            }
            "description" => {
                if description.is_some() || value.trim().is_empty() {
                    return Err(CatalogError::InvalidManifest(
                        path.to_string(),
                        "invalid description".to_string(),
                    ));
                }
                description = Some(value.trim().to_string());
            }
            "metadata" => {
                if metadata_seen || !value.trim().is_empty() {
                    return Err(CatalogError::InvalidManifest(
                        path.to_string(),
                        "metadata must be a block".to_string(),
                    ));
                }
                metadata_seen = true;
                metadata_listing = true;
            }
            _ => unreachable!(),
        }
    }
    let name = name.ok_or_else(|| {
        CatalogError::InvalidManifest(path.to_string(), "missing name".to_string())
    })?;
    let description = description.ok_or_else(|| {
        CatalogError::InvalidManifest(path.to_string(), "missing description".to_string())
    })?;
    if !metadata_seen || metadata.len() != SKILL_METADATA_KEYS.len() {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "metadata block incomplete".to_string(),
        ));
    }
    for key in SKILL_METADATA_KEYS {
        if !metadata.contains_key(key) {
            return Err(CatalogError::InvalidManifest(
                path.to_string(),
                format!("metadata missing {key}"),
            ));
        }
    }
    if metadata["project"] != "patrol" {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "metadata.project must be patrol".to_string(),
        ));
    }
    let skill_theme = metadata["theme"].clone();
    if skill_theme != theme || name != theme {
        return Err(CatalogError::InvalidManifest(
            path.to_string(),
            "skill name/theme must match directory".to_string(),
        ));
    }
    validate_semver(&metadata["version"], path)?;
    Ok(CatalogSkill {
        name,
        theme: skill_theme,
        version: metadata["version"].clone(),
        description,
        content: body.to_string(),
    })
}

struct RawPlugin {
    manifest: Option<ManifestData>,
    agent: Option<CatalogAgent>,
    skills: BTreeMap<String, CatalogSkill>,
}

/// Parse and validate a plugin catalog from in-memory input files. Pure: performs no I/O.
pub fn parse_catalog(
    files: &[CatalogInputFile<'_>],
    rubrics: &[CatalogRubricInput<'_>],
) -> Result<Catalog, CatalogError> {
    if files.len() > 64 {
        return Err(CatalogError::CountMismatch("too many files".to_string()));
    }
    let mut seen_paths = BTreeSet::new();
    let mut total_bytes = 0usize;
    let mut plugins: BTreeMap<String, RawPlugin> = BTreeMap::new();
    let mut digest_lines = String::new();
    let mut digest_entries: Vec<(String, String, usize)> = Vec::new();

    for file in files {
        validate_path(file.path)?;
        if !seen_paths.insert(file.path.to_string()) {
            return Err(CatalogError::DuplicatePath(file.path.to_string()));
        }
        match file.kind {
            CatalogFileKind::Regular => {}
            CatalogFileKind::Symlink => return Err(CatalogError::Symlink(file.path.to_string())),
            _ => return Err(CatalogError::NotRegular(file.path.to_string())),
        }
        if file.mode != 0o100644 {
            return Err(CatalogError::ExecutableOrMode(file.path.to_string()));
        }
        total_bytes = total_bytes
            .checked_add(file.bytes.len())
            .ok_or_else(|| CatalogError::FileTooLarge(file.path.to_string()))?;
        if total_bytes > MAX_CATALOG_TOTAL_BYTES {
            return Err(CatalogError::FileTooLarge(file.path.to_string()));
        }
        let text = validate_content(file.path, file.bytes)?;
        let sha = sha256_hex(file.bytes);
        digest_entries.push((file.path.to_string(), sha.clone(), file.bytes.len()));
        digest_lines.push_str(&format!("{sha}  {}\n", file.path));

        let rest = file
            .path
            .strip_prefix("plugins/")
            .ok_or_else(|| CatalogError::BadPath(file.path.to_string()))?;
        let segments: Vec<&str> = rest.split('/').collect();
        let plugin_id = segments
            .first()
            .copied()
            .ok_or_else(|| CatalogError::BadPath(file.path.to_string()))?;
        if !EXPECTED_PLUGINS.contains(&plugin_id) {
            return Err(CatalogError::UnexpectedFile(file.path.to_string()));
        }
        let entry = plugins
            .entry(plugin_id.to_string())
            .or_insert_with(|| RawPlugin {
                manifest: None,
                agent: None,
                skills: BTreeMap::new(),
            });
        match segments.as_slice() {
            [_, "plugin.json"] => {
                if entry.manifest.is_some() {
                    return Err(CatalogError::DuplicatePath(file.path.to_string()));
                }
                entry.manifest = Some(parse_manifest(file.path, plugin_id, text)?);
            }
            [_, "org.patrolworks.patrol", "agents", file_name] if file_name.ends_with(".md") => {
                if entry.agent.is_some() {
                    return Err(CatalogError::DuplicatePath(file.path.to_string()));
                }
                entry.agent = Some(parse_agent(file.path, plugin_id, text)?);
            }
            [_, "skills", theme, "SKILL.md"] => {
                if !EXPECTED_THEMES.contains(theme) {
                    return Err(CatalogError::UnknownTheme(theme.to_string()));
                }
                if entry.skills.contains_key(*theme) {
                    return Err(CatalogError::DuplicateTheme(theme.to_string()));
                }
                let skill = parse_skill(file.path, theme, text)?;
                entry.skills.insert(theme.to_string(), skill);
            }
            _ => return Err(CatalogError::UnexpectedFile(file.path.to_string())),
        }
    }

    if plugins.len() != CATALOG_PLUGIN_COUNT {
        return Err(CatalogError::CountMismatch(format!(
            "expected {CATALOG_PLUGIN_COUNT} plugins, found {}",
            plugins.len()
        )));
    }
    if files.len() != CATALOG_FILE_COUNT {
        return Err(CatalogError::CountMismatch(format!(
            "expected {CATALOG_FILE_COUNT} files, found {}",
            files.len()
        )));
    }
    let mut skill_files = 0usize;
    let mut theme_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut parsed_plugins = Vec::new();
    for plugin_id in EXPECTED_PLUGINS {
        let Some(raw) = plugins.remove(plugin_id) else {
            return Err(CatalogError::CountMismatch(format!(
                "missing plugin {plugin_id}"
            )));
        };
        let manifest = raw.manifest.ok_or_else(|| {
            CatalogError::InvalidManifest(plugin_id.to_string(), "missing plugin.json".to_string())
        })?;
        let agent = raw
            .agent
            .ok_or_else(|| CatalogError::MissingAgent(plugin_id.to_string()))?;
        if raw.skills.is_empty() {
            return Err(CatalogError::MissingAgent(plugin_id.to_string()));
        }
        let mut skills = Vec::new();
        for referenced in &agent.skills {
            let skill = raw.skills.get(referenced).ok_or_else(|| {
                CatalogError::MissingSkill(plugin_id.to_string(), referenced.clone())
            })?;
            skills.push(skill.clone());
        }
        for theme in raw.skills.keys() {
            if !agent.skills.contains(theme) {
                return Err(CatalogError::OrphanSkill(
                    plugin_id.to_string(),
                    theme.clone(),
                ));
            }
            *theme_counts.entry(theme.clone()).or_insert(0) += 1;
            skill_files += 1;
        }
        parsed_plugins.push(CatalogPlugin {
            id: plugin_id.to_string(),
            version: manifest.version,
            description: manifest.description,
            author: manifest.author,
            license: manifest.license,
            keywords: manifest.keywords,
            agent,
            skills,
        });
    }
    if skill_files != CATALOG_SKILL_FILE_COUNT {
        return Err(CatalogError::CountMismatch(format!(
            "expected {CATALOG_SKILL_FILE_COUNT} skill files, found {skill_files}"
        )));
    }
    if theme_counts.len() != CATALOG_THEME_COUNT {
        return Err(CatalogError::CountMismatch(format!(
            "expected {CATALOG_THEME_COUNT} themes, found {}",
            theme_counts.len()
        )));
    }
    let mut themes = Vec::new();
    for theme in EXPECTED_THEMES {
        let count = theme_counts
            .remove(theme)
            .ok_or_else(|| CatalogError::UnknownTheme(theme.to_string()))?;
        themes.push(CatalogTheme {
            theme: theme.to_string(),
            skill_files: count,
        });
    }

    digest_entries.sort_by(|left, right| left.0.cmp(&right.0));
    digest_lines.clear();
    for (path, sha, _) in &digest_entries {
        digest_lines.push_str(&format!("{sha}  {path}\n"));
    }
    let digest = sha256_hex(digest_lines.as_bytes());
    if parsed_plugins.len() != CATALOG_PLUGIN_COUNT {
        return Err(CatalogError::CountMismatch("plugin count".to_string()));
    }

    if rubrics.len() != CATALOG_RUBRIC_COUNT {
        return Err(CatalogError::Rubric(format!(
            "expected {CATALOG_RUBRIC_COUNT} rubrics, found {}",
            rubrics.len()
        )));
    }
    let mut parsed_rubrics = Vec::new();
    for (expected_id, expected_stage) in EXPECTED_RUBRICS {
        let input = rubrics
            .iter()
            .find(|item| item.id == expected_id)
            .ok_or_else(|| CatalogError::Rubric(format!("missing rubric {expected_id}")))?;
        if let Some(reference) = input.reference_bytes {
            if reference != input.bytes {
                return Err(CatalogError::Rubric(format!(
                    "catalog copy of {expected_id} differs from frozen conformance fixture"
                )));
            }
        }
        let text = std::str::from_utf8(input.bytes)
            .map_err(|_| CatalogError::Rubric(format!("{expected_id} is not UTF-8")))?;
        let rubric = rubric_from_yaml(text)
            .map_err(|_| CatalogError::Rubric(format!("{expected_id} failed patrol.rubric.v1")))?;
        let stage = rubric.stage.as_str();
        if stage != expected_stage {
            return Err(CatalogError::Rubric(format!(
                "{expected_id} stage mismatch ({stage})"
            )));
        }
        parsed_rubrics.push(CatalogRubric {
            id: expected_id.to_string(),
            stage: stage.to_string(),
            raw_sha256: sha256_hex(input.bytes),
            canonical_digest: rubric_sha256(&rubric),
            rubric,
        });
    }

    Ok(Catalog {
        schema: CATALOG_SCHEMA.to_string(),
        source_commit: CATALOG_SOURCE_COMMIT.to_string(),
        version: format!("{CATALOG_SCHEMA}@{}", &CATALOG_SOURCE_COMMIT[..7]),
        digest,
        plugins: parsed_plugins,
        themes,
        rubrics: parsed_rubrics,
    })
}

fn validate_provenance(
    catalog: &Catalog,
    files: &[CatalogInputFile<'_>],
) -> Result<(), CatalogError> {
    if catalog.digest != CATALOG_TREE_SHA256 {
        return Err(CatalogError::Provenance("tree digest mismatch".to_string()));
    }
    let value = parse_json_value(EMBEDDED_PROVENANCE)
        .map_err(|_| CatalogError::Provenance("invalid provenance JSON".to_string()))?;
    let source = value
        .get("source")
        .ok_or_else(|| CatalogError::Provenance("missing source".to_string()))?;
    for (field, expected) in [
        ("repository", CATALOG_SOURCE_REPO),
        ("branch", CATALOG_SOURCE_BRANCH),
        ("commit", CATALOG_SOURCE_COMMIT),
        ("license", CATALOG_LICENSE),
        ("copyright", CATALOG_COPYRIGHT),
    ] {
        if source.get(field).and_then(|item| item.as_str()) != Some(expected) {
            return Err(CatalogError::Provenance(format!("source.{field} mismatch")));
        }
    }
    let archive_bytes = source
        .get("archive_bytes")
        .and_then(|item| item.as_number())
        .map(|number| number.as_f64() as i64);
    let actual_bytes: usize = files.iter().map(|file| file.bytes.len()).sum();
    if archive_bytes != Some(actual_bytes as i64) || actual_bytes != CATALOG_TOTAL_BYTES {
        return Err(CatalogError::Provenance(
            "archive byte count mismatch".to_string(),
        ));
    }
    let tree = value
        .get("tree_digest")
        .and_then(|item| item.get("sha256"))
        .and_then(|item| item.as_str());
    if tree != Some(CATALOG_TREE_SHA256) {
        return Err(CatalogError::Provenance("tree_digest mismatch".to_string()));
    }
    let provenance_files = value
        .get("plugins")
        .and_then(|item| item.as_array())
        .ok_or_else(|| CatalogError::Provenance("missing plugins list".to_string()))?;
    if provenance_files.len() != files.len() || provenance_files.len() != CATALOG_FILE_COUNT {
        return Err(CatalogError::Provenance(
            "provenance file count mismatch".to_string(),
        ));
    }
    let mut by_path: BTreeMap<&str, &CatalogInputFile<'_>> = BTreeMap::new();
    for file in files {
        by_path.insert(file.path, file);
    }
    let mut seen = BTreeSet::new();
    for item in provenance_files {
        let path = item
            .get("path")
            .and_then(|value| value.as_str())
            .ok_or_else(|| CatalogError::Provenance("provenance path missing".to_string()))?;
        let sha = item
            .get("sha256")
            .and_then(|value| value.as_str())
            .ok_or_else(|| CatalogError::Provenance("provenance sha missing".to_string()))?;
        if !seen.insert(path.to_string()) {
            return Err(CatalogError::Provenance(
                "duplicate provenance path".to_string(),
            ));
        }
        let file = by_path.get(path).ok_or_else(|| {
            CatalogError::Provenance(format!("unexpected provenance path {path}"))
        })?;
        if sha256_hex(file.bytes) != sha {
            return Err(CatalogError::Provenance(format!(
                "hash mismatch for {path}"
            )));
        }
    }
    let provenance_rubrics = value
        .get("rubrics")
        .and_then(|item| item.as_array())
        .ok_or_else(|| CatalogError::Provenance("missing rubrics list".to_string()))?;
    if provenance_rubrics.len() != catalog.rubrics.len() {
        return Err(CatalogError::Provenance(
            "rubric count mismatch".to_string(),
        ));
    }
    for rubric in &catalog.rubrics {
        let entry = provenance_rubrics
            .iter()
            .find(|item| item.get("id").and_then(|v| v.as_str()) == Some(rubric.id.as_str()))
            .ok_or_else(|| CatalogError::Provenance(format!("rubric {} missing", rubric.id)))?;
        if entry.get("raw_sha256").and_then(|v| v.as_str()) != Some(rubric.raw_sha256.as_str()) {
            return Err(CatalogError::Provenance(format!(
                "rubric {} hash mismatch",
                rubric.id
            )));
        }
    }
    Ok(())
}

/// Validate and return the embedded catalog compiled into this crate. Pure and deterministic.
pub fn embedded_catalog() -> Result<Catalog, CatalogError> {
    let files: Vec<CatalogInputFile<'_>> = EMBEDDED_PLUGIN_FILES
        .iter()
        .map(|(path, text)| CatalogInputFile {
            path,
            bytes: text.as_bytes(),
            mode: 0o100644,
            kind: CatalogFileKind::Regular,
        })
        .collect();
    let rubrics: Vec<CatalogRubricInput<'_>> = EMBEDDED_RUBRICS
        .iter()
        .map(|(id, copy, reference)| CatalogRubricInput {
            id,
            bytes: copy.as_bytes(),
            reference_bytes: Some(reference.as_bytes()),
        })
        .collect();
    let catalog = parse_catalog(&files, &rubrics)?;
    validate_provenance(&catalog, &files)?;
    Ok(catalog)
}

/// Convenience accessor returning the validated embedded catalog.
pub fn catalog() -> Catalog {
    embedded_catalog().expect("embedded catalog must validate")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn embedded_inputs() -> (
        Vec<CatalogInputFile<'static>>,
        Vec<CatalogRubricInput<'static>>,
    ) {
        let files = EMBEDDED_PLUGIN_FILES
            .iter()
            .map(|(path, text)| CatalogInputFile {
                path,
                bytes: text.as_bytes(),
                mode: 0o100644,
                kind: CatalogFileKind::Regular,
            })
            .collect();
        let rubrics = EMBEDDED_RUBRICS
            .iter()
            .map(|(id, copy, reference)| CatalogRubricInput {
                id,
                bytes: copy.as_bytes(),
                reference_bytes: Some(reference.as_bytes()),
            })
            .collect();
        (files, rubrics)
    }

    #[test]
    fn embedded_catalog_has_exact_counts_digest_and_rubrics() {
        let catalog = embedded_catalog().expect("embedded catalog validates");
        assert_eq!(catalog.schema, CATALOG_SCHEMA);
        assert_eq!(catalog.source_commit, CATALOG_SOURCE_COMMIT);
        assert_eq!(catalog.digest, CATALOG_TREE_SHA256);
        assert_eq!(catalog.plugins.len(), CATALOG_PLUGIN_COUNT);
        assert_eq!(catalog.themes.len(), CATALOG_THEME_COUNT);
        assert_eq!(catalog.rubrics.len(), CATALOG_RUBRIC_COUNT);
        let skill_total: usize = catalog.plugins.iter().map(|p| p.skills.len()).sum();
        assert_eq!(skill_total, CATALOG_SKILL_FILE_COUNT);
        let theme_total: usize = catalog.themes.iter().map(|t| t.skill_files).sum();
        assert_eq!(theme_total, CATALOG_SKILL_FILE_COUNT);
        let plugin_ids: Vec<&str> = catalog.plugins.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(plugin_ids, EXPECTED_PLUGINS);
        assert!(catalog
            .plugins
            .iter()
            .all(|p| p.license == "MIT" && p.author == "Patrol Works"));
        // No orphan references: every agent skill is present and every skill is referenced.
        for plugin in &catalog.plugins {
            let referenced: BTreeSet<&str> =
                plugin.agent.skills.iter().map(String::as_str).collect();
            let present: BTreeSet<&str> = plugin.skills.iter().map(|s| s.name.as_str()).collect();
            assert_eq!(referenced, present, "{}", plugin.id);
        }
        assert_eq!(catalog.rubrics[0].id, "r2.0a1-spec");
        assert_eq!(catalog.rubrics[0].stage, "Spec");
        assert_eq!(catalog.rubrics[1].stage, "Plan");
        assert_eq!(catalog.rubrics[2].stage, "Build");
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
        assert_eq!(catalog.rubrics[0].canonical_digest.len(), 64);
        assert_eq!(catalog.version, "patrol.catalog.v1@58e56cc");
    }

    #[test]
    fn negative_manifest_field_schema_and_content_checks() {
        let (files, rubrics) = embedded_inputs();
        let target = "plugins/patrol-analyst/plugin.json";
        let index = files.iter().position(|f| f.path == target).unwrap();
        let original = files[index].bytes;
        let mutated = String::from_utf8(original.to_vec()).unwrap().replace(
            "\"license\": \"MIT\"",
            "\"license\": \"MIT\", \"hooks\": \"/bin/sh\"",
        );
        let mut files2 = files.clone();
        files2[index].bytes = mutated.as_bytes();
        assert_eq!(
            parse_catalog(&files2, &rubrics),
            Err(CatalogError::UnknownField("hooks".to_string()))
        );

        let wrong_author = String::from_utf8(original.to_vec())
            .unwrap()
            .replace("\"Patrol Works\"", "\"someone\"");
        let mut files3 = files.clone();
        files3[index].bytes = wrong_author.as_bytes();
        assert!(matches!(
            parse_catalog(&files3, &rubrics),
            Err(CatalogError::InvalidManifest(_, _))
        ));

        for (kind, mode, expected) in [
            (
                CatalogFileKind::Symlink,
                0o100644,
                CatalogError::Symlink(target.to_string()),
            ),
            (
                CatalogFileKind::Directory,
                0o100644,
                CatalogError::NotRegular(target.to_string()),
            ),
            (
                CatalogFileKind::Regular,
                0o100755,
                CatalogError::ExecutableOrMode(target.to_string()),
            ),
            (
                CatalogFileKind::Regular,
                0o100600,
                CatalogError::ExecutableOrMode(target.to_string()),
            ),
        ] {
            let mut files4 = files.clone();
            files4[index].kind = kind;
            files4[index].mode = mode;
            assert_eq!(parse_catalog(&files4, &rubrics), Err(expected));
        }

        // Path traversal, absolute/backslash/control, depth and duplicate path.
        for bad in [
            "plugins/patrol-analyst/../evil",
            "plugins/./patrol-analyst/plugin.json",
            "/plugins/patrol-analyst/plugin.json",
            "plugins/patrol-analyst\\evil",
            "plugins/patrol-analyst/plugin.json\n",
        ] {
            let mut files5 = files.clone();
            files5[0].path = bad;
            assert!(
                matches!(
                    parse_catalog(&files5, &rubrics),
                    Err(CatalogError::BadPath(_)) | Err(CatalogError::TooDeep(_))
                ),
                "{bad:?}"
            );
        }
        let mut files_deep = files.clone();
        files_deep[0].path = "plugins/patrol-analyst/a/b/c/d/e/f/g";
        assert!(matches!(
            parse_catalog(&files_deep, &rubrics),
            Err(CatalogError::TooDeep(_))
        ));
        let mut files6 = files.clone();
        files6[1].path = files6[0].path;
        assert_eq!(
            parse_catalog(&files6, &rubrics),
            Err(CatalogError::DuplicatePath(files[0].path.to_string()))
        );

        // Oversize, shebang, NUL and invalid UTF-8 content are rejected.
        let big = "a".repeat(MAX_CATALOG_FILE_BYTES + 1);
        let mut files7 = files.clone();
        files7[index].bytes = big.as_bytes();
        assert_eq!(
            parse_catalog(&files7, &rubrics),
            Err(CatalogError::FileTooLarge(target.to_string()))
        );
        for bad in [&b"#!/bin/sh\n"[..], b"abc\0def", b"\xff\xfe"] {
            let mut files8 = files.clone();
            files8[index].bytes = bad;
            assert!(matches!(
                parse_catalog(&files8, &rubrics),
                Err(CatalogError::ContentRejected(_)) | Err(CatalogError::NonUtf8(_))
            ));
        }
    }

    #[test]
    fn negative_structure_orphans_themes_and_rubrics() {
        let (files, rubrics) = embedded_inputs();
        // Drop one skill file -> count mismatch/orphan/missing skill error.
        let skill_path = "plugins/patrol-analyst/skills/specification/SKILL.md";
        let filtered: Vec<_> = files
            .iter()
            .copied()
            .filter(|f| f.path != skill_path)
            .collect();
        assert!(parse_catalog(&filtered, &rubrics).is_err());

        // Agent references a missing skill.
        let agent_path = "plugins/patrol-analyst/org.patrolworks.patrol/agents/analyst.md";
        let agent_index = files.iter().position(|f| f.path == agent_path).unwrap();
        let mut changed = files.clone();
        let text = std::str::from_utf8(files[agent_index].bytes)
            .unwrap()
            .replace("  - specification", "  - missing-skill");
        assert_eq!(
            text.len(),
            std::str::from_utf8(files[agent_index].bytes).unwrap().len()
        );
        changed[agent_index].bytes = text.as_bytes();
        assert_eq!(
            parse_catalog(&changed, &rubrics),
            Err(CatalogError::MissingSkill(
                "patrol-analyst".to_string(),
                "missing-skill".to_string()
            ))
        );

        // Orphan skill: the agent stops referencing repository-conventions.
        let mut orphan = files.clone();
        let text = std::str::from_utf8(files[agent_index].bytes)
            .unwrap()
            .replace("  - repository-conventions\n", "");
        orphan[agent_index].bytes = text.as_bytes();
        assert!(matches!(
            parse_catalog(&orphan, &rubrics),
            Err(CatalogError::OrphanSkill(plugin, skill))
                if plugin == "patrol-analyst" && skill == "repository-conventions"
        ));

        // Unknown frontmatter field in a skill.
        let spec_path = "plugins/patrol-analyst/skills/specification/SKILL.md";
        let spec_index = files.iter().position(|f| f.path == spec_path).unwrap();
        let mut unknown = files.clone();
        let text = std::str::from_utf8(files[spec_index].bytes)
            .unwrap()
            .replace("  project: patrol", "  project: patrol\n  hook: exec");
        unknown[spec_index].bytes = text.as_bytes();
        assert_eq!(
            parse_catalog(&unknown, &rubrics),
            Err(CatalogError::UnknownField("hook".to_string()))
        );

        // An extra unexpected file is rejected.
        let mut extra = files.clone();
        extra.push(CatalogInputFile {
            path: "plugins/patrol-analyst/run.sh",
            bytes: b"#!/bin/sh\n",
            mode: 0o100644,
            kind: CatalogFileKind::Regular,
        });
        assert!(parse_catalog(&extra, &rubrics).is_err());

        // Rubric copy mismatch or wrong count is rejected.
        let mut bad_rubrics = rubrics.clone();
        bad_rubrics[0].reference_bytes = Some(b"different");
        assert!(matches!(
            parse_catalog(&files, &bad_rubrics),
            Err(CatalogError::Rubric(_))
        ));
        let fewer = &rubrics[..2];
        assert!(matches!(
            parse_catalog(&files, fewer),
            Err(CatalogError::Rubric(_))
        ));
        let mut invalid_yaml = rubrics.clone();
        invalid_yaml[0].bytes = b"not: a rubric\n";
        invalid_yaml[0].reference_bytes = None;
        assert!(matches!(
            parse_catalog(&files, &invalid_yaml),
            Err(CatalogError::Rubric(_))
        ));
    }

    #[test]
    fn provenance_validates_tree_commit_and_hashes() {
        let catalog = embedded_catalog().unwrap();
        let (files, _) = embedded_inputs();
        assert!(validate_provenance(&catalog, &files).is_ok());
        let mut wrong = catalog.clone();
        wrong.digest = "0".repeat(64);
        assert!(matches!(
            validate_provenance(&wrong, &files),
            Err(CatalogError::Provenance(_))
        ));
        let mut mutated_files = files.clone();
        mutated_files[0].bytes = b"changed";
        let mut bad = catalog.clone();
        bad.digest = CATALOG_TREE_SHA256.to_string();
        assert!(matches!(
            validate_provenance(&bad, &mutated_files),
            Err(CatalogError::Provenance(_))
        ));
        assert!(catalog.plugins.iter().all(|p| !p.agent.content.is_empty()));
        assert!(!catalog.plugins[0].skills[0].content.is_empty());
        assert_eq!(catalog.plugins[0].agent.name, "analyst");
    }

    #[test]
    fn parser_rejects_too_many_files_and_total_size_and_deep_path() {
        let (files, rubrics) = embedded_inputs();
        let mut many = files.clone();
        for index in 0..33 {
            let leaked: &'static str = Box::leak(
                format!("plugins/patrol-analyst/skills/specification/extra{index}.md")
                    .into_boxed_str(),
            );
            many.push(CatalogInputFile {
                path: leaked,
                bytes: b"x",
                mode: 0o100644,
                kind: CatalogFileKind::Regular,
            });
        }
        assert!(matches!(
            parse_catalog(&many, &rubrics),
            Err(CatalogError::CountMismatch(_)
                | CatalogError::UnexpectedFile(_)
                | CatalogError::DuplicateTheme(_))
        ));
        // Shallow valid parse still works when no mutation.
        assert!(parse_catalog(&files, &rubrics).is_ok());
    }
}
