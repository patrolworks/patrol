# Neutral core conformance corpus

This directory holds the **core golden conformance corpus** extracted from the frozen TypeScript reference
(`patrolworks/patrol`, branch `archive/ts-pre-rust`, commit `58e56cc504e5e082cbf4a0606185dfda731a1f7e`) **before**
the Rust port. The corpus is data only (JSON, YAML, JSONL); it contains no active TypeScript implementation and no
golden was derived from the new Rust code. Planning and card details live in the private `patrolworks/patrol-logbook`
repository.

Domain-specific goldens (context, telemetry/trace, personas/security) are deferred to their own waves and are not
part of this core corpus.

## Layout

| Path | Kind | Contents |
| --- | --- | --- |
| `contracts/schemas/` | JSON Schema data | `rubric`, `score-result`, `task` and `producer-result` schemas (4 files) |
| `contracts/fixtures/valid/` | Contract fixtures | 7 valid fixtures (rubric, rubric defaults, score-result variants, task envelope, producer result) |
| `contracts/fixtures/invalid/` | Contract fixtures | 25 invalid fixtures preserving the archived valid/invalid classification |
| `kernel/fixtures/` | YAML rubric fixtures | 7 rubric YAML fixtures copied from archived `r1.5`, `r2.0a1` and `r2.2` fixture sets |
| `kernel/vectors.json` | Golden vectors | 103 kernel vectors: rubric parse/normalize, scoring half-even, gates, rounds, commands/applyIntent, selection, workflow, problems, scheduler |
| `canonical/vectors.json` | Canonical JSON/digest vectors | 10 vectors with the normalized rubric object's canonical JSON string and SHA-256 digest (key order, category order, sections case/whitespace, defaults, unicode, archived YAML rubrics) |
| `events/vectors.jsonl` | JSONL event/parse vectors | 15 neutral event/parse lines with contiguous `seq`, event types and core error outcomes (no ANSI control data or secrets) |
| `manifest.json` | Manifest | Source archive commit, required coverage/categories, reference proof record, per-file SHA-256 hashes, counts and provenance |

Every vector carries `id`, `category`, `input`, `expected`, `outcome` (`ok` or `error`) and a neutral `source`
(`archive_commit` + relative repository path + optional case detail). IDs are globally unique across all files.

Coverage categories required by the manifest: `rubric-parse`, `scoring` (including half-even rounding vectors),
`canonical-json`, `gates`, `rounds`, `commands`, `selection`, `workflow`, `problems`, `scheduler`, `events`.

## Harness

`crates/patrol-contracts/tests/conformance.rs` (dev-dependencies only: `serde_json`, `sha2`, `hex`) loads the
manifest and corpus and fails closed on:

- missing/extra corpus files or manifest entries (manifest must cover every file under `conformance/`);
- content hash mismatch for any listed file;
- missing proof record, archive commit mismatch, missing provenance/source or non-neutral source path;
- duplicate vector ID, malformed JSON/JSONL, non-contiguous event `seq`, unknown event type or ANSI control data;
- missing required category or category count below the manifest minimum;
- canonical JSON/digest mismatch (key order, whitespace, normalization or SHA-256 digest);
- fixture/schema classification or shape drift.

The corpus is deterministic and offline; no network or paid model calls run in CI.

## Proof against the frozen reference

The proof was executed **outside** the public repository against a temporary archive checkout of commit
`58e56cc5` using Bun `1.4.0` on macOS arm64 (local verification; the reviewer can reproduce it):

```sh
# Dump the frozen archive branch commit into a directory outside this public repo.
mkdir -p "$PATROL_REFERENCE_DIR"
git archive 58e56cc5 | tar -x -C "$PATROL_REFERENCE_DIR"
# Recompute fixtures, schemas, kernel, canonical and event vectors against the archived reference.
PATROL_REFERENCE_DIR="$PATROL_REFERENCE_DIR" bun scripts/conformance/reference-proof.mjs
```

Recorded result:

```text
reference-proof: ok (278 checks; 103 kernel vectors, 10 canonical vectors, 15 event lines; archive 58e56cc, bun 1.4.0)
```

The proof script also confirms that copied fixtures, schemas and YAML rubric data are byte-identical to the frozen
archive, that all valid fixtures are accepted and all invalid fixtures refused by the archived contract validators,
and that `schema` files match the archived `SCHEMAS` source of truth. The proof script is verification tooling only;
it imports the archived reference from `PATROL_REFERENCE_DIR` and does not contain or activate old TypeScript code.
