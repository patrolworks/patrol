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
| `kernel/fixtures/` | YAML rubric fixtures | 7 rubric YAML files copied from archived `r1.5`, `r2.0a1` and `r2.2` fixture sets; they represent **6 distinct rubrics** (`r1.5-spec.rubric.yaml` and `r2.2-spec.rubric.yaml` are byte-identical) |
| `kernel/vectors.json` | Golden vectors (R1.2, unchanged) | 103 original kernel vectors: rubric parse/normalize, scoring half-even, gates, rounds, commands/applyIntent, selection, workflow, problems, scheduler |
| `supplement/kernel-vectors.json` | Golden vectors (R1.3.1 supplement) | 29 JS×Rust edge vectors: commands 10, gates 8, problems 6, rubric-parse 2, scoring 2, selection 1 |
| `supplement/edge-kernel-vectors.json` | Golden vectors (R1.3.1 review r1 edge set) | 17 more edge vectors: commands 5, rubric-parse 3, scoring 2, problems 4, gates 3 |
| `canonical/vectors.json` | Canonical JSON/digest vectors (R1.2, unchanged) | 11 original vectors with normalized rubric canonical JSON and SHA-256 digest |
| `supplement/canonical-vectors.json` | Canonical JSON/digest vectors (R1.3.1 supplement) | 3 vectors for `70.0`/`5.0` number format, fractional threshold/tie_margin (`70.5`/`4.5`, `70.25`/`0.75`) |
| `supplement/edge-canonical-vectors.json` | Canonical JSON/digest vectors (R1.3.1 review r1 edge set) | 3 vectors for U+FEFF/U+0085 trim edges on `required_sections`/`question` and JS UTF-16 sorting of `["～","😀"]` |
| `events/vectors.jsonl` | JSONL event/parse vectors (R1.2, unchanged) | 15 neutral event/parse lines with contiguous `seq`, event types and core error outcomes (no ANSI control data or secrets) |
| `manifest.json` | Manifest | Source archive commit, final totals, required coverage/categories, supplement IDs, reference proof record, per-file SHA-256 hashes, counts and provenance |

Every vector carries `id`, `category`, `input`, `expected`, `outcome` (`ok` or `error`) and a neutral `source`
(`archive_commit` + relative repository path + optional case detail). IDs are globally unique across all files.

### `outcome` semantics

`outcome` is derived from the reference operation's result and is checked by both `reference-proof.mjs` and the Rust
harness:

- `ok` — the archived reference operation returns a normal result. This includes gate failures, ineligible or
  winner-null selections, blocked-score parsing (when the total is not requested), and workflow decisions such as
  `Block`, `RecordViolation`, `AwaitCi` or `AwaitApproval`.
- `error` — the archived reference operation fails or rejects: it throws `RubricError`, `ScoreError` or
  `SelectionError`; `commands.parse` returns `null`; `commands.validate` returns a non-null error string;
  `applyIntent` returns `{ok: false}` (aggregate vectors are `error` if any case is refused); or a blocked score has
  no total (`total()` throws).

Coverage categories and **exact final counts** are fixed in both `crates/patrol-contracts/tests/conformance.rs` and
`scripts/conformance/reference-proof.mjs` (not only in `manifest.json`), and the mandatory half-even IDs
(`kernel/scoring/half-even-56.25-to-56.2` → 56.2 and `kernel/scoring/half-even-18.75-to-18.8` → 18.8) are required.

## R1.3.1 JS×Rust supplement

The supplement lives in `conformance/supplement/`; the R1.2 data files (`kernel/vectors.json`,
`canonical/vectors.json`, `events/vectors.jsonl`, 32 fixtures, 4 schemas and 7 YAML files) are **byte-identical** to
R1.2 (their SHA-256 hashes are pinned in the Rust harness and in the proof script). Supplement cases are derived
from the frozen reference behavior:

- **commands** (`10`): `parse`/`validate` trim and `trimEnd` behavior for U+FEFF (trimmed/whitespace) and U+0085
  (not trimmed by JS `trim`/`trimEnd`, preserved inside arguments), CRLF/multibyte arguments, and UTF-8 byte limits
  at the exact boundary and one byte over for discard reasons (`500` bytes: 250×`é` = 500 bytes vs 501 bytes) and
  revise/fix/improve feedback (`16 KiB` = 16384 bytes: 8192×`é` vs 8193×`é` + ASCII 16385), including parse returning
  `null` over the limit and exact validation messages.
- **rubric-parse/scoring** (`2` + `2`): JSON number format `70.0`/`5.0` normalizing to `70`/`5` (same digest) and
  fractional `threshold`/`tie_margin` (`70.5`/`4.5`) with weighted half-even total and threshold equality selection
  (`68.8` total equals `68.8` threshold).
- **canonical-json** (`3`): canonical bytes/digest for literal `70.0`/`5.0` (same bytes as `70`/`5`), `70.5`/`4.5`
  and `70.25`/`0.75`; the Rust test-side canonicalizer formats JS numbers like the reference (`70.0` → `70`).
- **gates** (`8`): heading/requirement/diff regex edge cases — U+FEFF vs U+0085 in heading/requirement whitespace,
  four-hash/leading-space headings, multibyte headings, bold/list requirement IDs with numeric sort, old/new mode
  deleted test diffs, and `test_x.py`/`x_test.go`/`.test.ts`/`.spec.jsx` deletion patterns.
- **problems** (`6`): signature/classify with U+FEFF/U+0085, cut at **200 UTF-16 code units** for ASCII, BMP
  multibyte (`é`×200 is 400 UTF-8 bytes) and astral pairs (`ab` + 99 complete emoji = 200 UTF-16 units), plus
  classify prefixes with U+FEFF/U+0085.
- **selection** (`1`): fractional threshold equality (`68.8`).

### Review r1 edge set (`edge-kernel-vectors.json` 17 + `edge-canonical-vectors.json` 3)

The second supplement file set adds the JS×Rust cases requested in review r1 (old files, including the first 32
supplement vectors, remain byte-identical):

- **commands (5):** `\s` in arguments — `/start a<U+0085>b` accepted (`arg "a\u0085b"`), `/start a<U+FEFF>b` `null`;
  `/approve r<U+0085>1` accepted, `/approve r<U+FEFF>1` `null`; and a separate vector for
  `/start<U+FEFF>fast`/`/revise<U+FEFF>x` as unknown commands (no literal space; not a `\s` validation test).
- **rubric-parse (3) + scoring (2) + canonical (3):** JS `trim` edges for U+FEFF (trimmed) vs U+0085 (preserved) in
  `required_sections` and `question` with reference digests; JS UTF-16 `compareText` sorting of
  `required_sections: ["～", "😀"]` → canonical order `["😀", "～"]` with reference digest; scoring uses that rubric
  digest and blocked prerequisite containing only U+FEFF is refused (`score.prerequisite: blocked result needs a
  non-empty prerequisite`). The Rust canonical helper now implements JS trim and UTF-16 sort.
- **problems (4):** `signature` replaces `http(s)` URLs with `<url>`; `\b` is ASCII (accented letter `é` glued to a
  hex id still yields `é<id>`); `\d` is ASCII (`٣` U+0663 preserved, ASCII digits become `#`); `group` sorts issues
  by JS UTF-16 (`["😀", "～"]`).
- **gates (3):** requirement `\d` is ASCII (`R٣` does not match; only `R1`); `max_size` counts UTF-8 bytes (`é`×10 =
  20 bytes > 19); `no_tests_deleted` caps the detail at the first five of six deleted test paths.

### Signature cut 200 rule (documented JS×Rust deviation)

The reference `signature` returns `text.slice(0, 200)`, which counts **UTF-16 code units**. A cut at unit 200 can
land inside a surrogate pair, producing an isolated surrogate that a Rust `String` cannot represent. The agreed rule
is: **supplement vectors are kept away from such midpoint cuts**; when a future Rust implementation meets a 200-unit
boundary inside a surrogate pair, it cuts **before the pair** (199 units, still valid UTF-16/UTF-8). The astral vector
`supplement/problems/signature-cut-200-astral-pair-boundary` ends at 2 ASCII units + 99 complete emoji pairs = 200
units, and both the Rust harness and the proof reject any supplement signature vector containing a lone surrogate or
a cut length other than 200 for cut vectors.

### Final totals and supplement IDs (for R1.3.3/.4/.5 consumers)

| Category | R1.2 old | R1.3.1 supplement (first 32 + edge 20) | Final total |
| --- | ---: | ---: | ---: |
| `rubric-parse` | 7 | 5 (2 + 3) | **12** |
| `scoring` | 13 | 4 (2 + 2) | **17** |
| `canonical-json` | 11 | 6 (3 + 3) | **17** |
| `gates` | 11 | 11 (8 + 3) | **22** |
| `selection` | 19 | 1 (1 + 0) | **20** |
| `problems` | 4 | 10 (6 + 4) | **14** |
| `commands` | 11 | 15 (10 + 5) | **26** |
| `rounds` | 10 | 0 | **10** |
| `scheduler` | 4 | 0 | **4** |
| `workflow` | 24 | 0 | **24** |
| `events` (JSONL) | 15 | 0 | **15** |
| **All vectors** | **129** (103 kernel + 11 canonical + 15 events) | **52** (46 kernel + 6 canonical) | **181** (149 kernel + 17 canonical + 15 events) |

Contracts: 4 schemas, 7 valid fixtures, 25 invalid fixtures, 7 rubric YAML files (6 distinct rubrics).

Supplement IDs by consumer card:

- **R1.3.3 (rubric-parse/scoring/canonical-json — 15 supplement IDs):**
  - `supplement/rubric-parse/threshold-70.0-and-tie-margin-5.0-format`
  - `supplement/rubric-parse/threshold-70.5-and-tie-margin-4.5`
  - `supplement/scoring/fractional-threshold-and-tie-margin`
  - `supplement/scoring/threshold-70.0-and-tie-margin-5.0-format`
  - `supplement/canonical/threshold-70.0-and-tie-margin-5.0-format`
  - `supplement/canonical/threshold-70.5-and-tie-margin-4.5`
  - `supplement/canonical/threshold-70.25-and-tie-margin-0.75`
  - `supplement/edge/rubric-parse/trim-feFF-edges`
  - `supplement/edge/rubric-parse/trim-nel-edges`
  - `supplement/edge/rubric-parse/sort-sections-utf16-surrogate`
  - `supplement/edge/scoring/sort-sections-utf16-surrogate`
  - `supplement/edge/scoring/blocked-prerequisite-feFF-only`
  - `supplement/edge/canonical/trim-feFF-edges`
  - `supplement/edge/canonical/trim-nel-edges`
  - `supplement/edge/canonical/sort-sections-utf16-surrogate`
- **R1.3.4 (gates/selection/problems — 22 supplement IDs; events remain 15 old):**
  - `supplement/gates/heading-feFF-whitespace`
  - `supplement/gates/heading-nel-not-whitespace`
  - `supplement/gates/heading-depth-and-leading-space`
  - `supplement/gates/heading-multibyte-case`
  - `supplement/gates/requirement-ids-feFF-and-bold`
  - `supplement/gates/requirement-ids-nel-not-whitespace`
  - `supplement/gates/deleted-tests-old-new-mode`
  - `supplement/gates/deleted-tests-path-patterns`
  - `supplement/selection/fractional-threshold-equality`
  - `supplement/problems/signature-feFF-and-nel-whitespace`
  - `supplement/problems/signature-feFF-nel-internal-text`
  - `supplement/problems/signature-cut-200-ascii`
  - `supplement/problems/signature-cut-200-bmp-multibyte`
  - `supplement/problems/signature-cut-200-astral-pair-boundary`
  - `supplement/problems/classify-feFF-nel-boundaries`
  - `supplement/edge/gates/requirement-ids-non-ascii-digit`
  - `supplement/edge/gates/max-size-multibyte-bytes`
  - `supplement/edge/gates/no-tests-deleted-six-files-caps-five`
  - `supplement/edge/problems/signature-url-replacement`
  - `supplement/edge/problems/signature-ascii-word-boundary`
  - `supplement/edge/problems/signature-ascii-digits`
  - `supplement/edge/problems/group-sort-issues-utf16-surrogate`
- **R1.3.5 (commands — 15 supplement IDs; rounds/scheduler/workflow/events remain old):**
  - `supplement/commands/parse-trim-feFF-trailing-space-and-tabs`
  - `supplement/commands/parse-nel-not-trimmed`
  - `supplement/commands/parse-nel-preserved-inside-argument`
  - `supplement/commands/parse-trim-multibyte-and-crlf`
  - `supplement/commands/validate-discard-utf8-500-ok`
  - `supplement/commands/validate-discard-utf8-500-over`
  - `supplement/commands/validate-feedback-16k-utf8-ok`
  - `supplement/commands/validate-feedback-16k-utf8-over`
  - `supplement/commands/parse-feedback-16k-utf8-ok`
  - `supplement/commands/parse-feedback-16k-utf8-over`
  - `supplement/edge/commands/parse-start-argument-u0085`
  - `supplement/edge/commands/parse-start-argument-feFF`
  - `supplement/edge/commands/parse-approve-argument-u0085`
  - `supplement/edge/commands/parse-approve-argument-feFF`
  - `supplement/edge/commands/parse-feFF-unknown-command`

`manifest.json` publishes the same totals and `supplement_ids` list (52 IDs); the Rust harness and proof require the
exact list and final counts.

## Harness

`crates/patrol-contracts/tests/conformance.rs` (dev-dependencies only: `serde_json`, `sha2`, `hex`) loads the
manifest and corpus and fails closed on:

- missing/extra corpus files or manifest entries (manifest must cover every file under `conformance/`);
- content hash mismatch for any listed file;
- missing proof record, archive commit mismatch, missing provenance/source or non-neutral source path;
- duplicate vector ID, malformed JSON/JSONL, non-contiguous event `seq`, unknown event type or ANSI control data;
- missing required category, category count below the fixed minimum/required IDs, or a weakened manifest requirement;
- `outcome` contradicting the vector result semantics;
- `source.path` missing from the verified `reference_sources` inventory, or a referenced fixture file missing;
- canonical JSON/digest mismatch (key order, whitespace, normalization or SHA-256 digest, including JS number
  formatting `70.0`→`70` and fractional `threshold`/`tie_margin`);
- final category counts, mandatory half-even IDs, exact supplement ID list or manifest totals drifting;
- old R1.2 data files changing (pinned SHA-256 regression check for kernel/canonical/events vectors);
- supplement signature cut rule violated (wrong cut length or split surrogate pair) or `problems.group` issues not
  sorted by JS UTF-16 code units;
- JS trim/sort/number semantics drifting in the test-side canonicalizer (U+FEFF trimmed, U+0085 preserved, UTF-16
  `required_sections` sort, `70.0`→`70`);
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

Recorded result after the R1.3.1 supplement and review r1 edge set:

```text
reference-proof: ok (1563 checks; 149 kernel vectors (103 old + 46 supplement), 17 canonical vectors (11 old + 6 supplement), 15 event lines; archive 58e56cc, bun 1.4.0)
```

The proof script also confirms that copied fixtures, schemas and YAML rubric data are byte-identical to the frozen
archive, that all valid fixtures are accepted and all invalid fixtures refused by the archived contract validators,
that `schema` files match the archived `SCHEMAS` source of truth, that every `source.path` and manifest
`reference_sources` entry exists in the archive (file sources also match their recorded SHA-256), and that each
vector/event `outcome` is derived from the reference result and matches. For R1.3.1 the proof also recomputes every
supplement vector (including canonical fraction/format, trim/UTF-16 sort edges, signature regex/cut rules and gate
multibyte limits), verifies old data file hashes, exact final counts and the 52 supplement IDs. The proof script is verification tooling only; it imports the
archived reference from `PATROL_REFERENCE_DIR` and does not contain or activate old TypeScript code.
