# `spec/runtime-1/` — conformance corpus for `runtime/1` v1 (English)

Synthetic, deterministic fixtures for the execution-backend contract in [docs/runtime-1.md](../../docs/runtime-1.md).
They are the shared acceptance corpus for every adapter (local worktree, terminal multiplexer, sandbox provider).

- **Data only.** No code, no real payloads, no secrets, no PII, no machine paths. IDs, digests and timings are
  synthetic and stable.
- **Consumed, never regenerated.** An adapter copies or reads these files; it never rewrites them and never derives
  new golden values from its own implementation.
- **Pinned.** [MANIFEST.sha256](MANIFEST.sha256) pins every `*.json` file by SHA-256 and states the contract version.

## Layout

| Directory | Content |
| --- | --- |
| `hello/` | Handshake: full and partial capability maps, `version_unsupported`, `capability_missing`, operation before `hello`. |
| `workspace/` | `create` (positive, replay, conflict, ownership, boundary, unavailable), `get` (`running`, `exited`, `absent_authoritative`, `unknown`, foreign, after delete), `stop` (positive, replay, `uncertain`), `delete` (positive, replay, foreign). |
| `artifact/` | `put` (positive, replay, conflict, oversize, symlink refusal), `get` (positive, `not_found`), `list`. |
| `turn/` | `start` (positive, replay, lost ack, conflict, `rate_limited`, `uncertain`), `get` (`running`, `exited` with receipt, `absent_authoritative`, `unknown`), `events` (cursor, gap, expiry, oversize), `stop` (positive, idempotent, `uncertain`). |
| `errors/` | Closed error-code reference, unknown-field refusal, `internal` without values. |
| `limits/` | Line cap, in-flight cap, numeric-limit reference, deadline. |
| `golden/` | Canonical-JSON fingerprint vectors (input → canonical bytes → SHA-256). |

## Fixture schema

Replayable request/response fixture (`patrol.runtime1.fixture.v1`):

```json
{
  "schema": "patrol.runtime1.fixture.v1",
  "id": "rt1-ws-create-001",
  "contract": "runtime/1",
  "contract_version": 1,
  "operation": "workspace.create",
  "case": "positive",
  "description": "Create a workspace with ownership, base SHA, branch and an allowlist root reference.",
  "request": {"v": 1, "id": "req-ws-create-0001", "op": "workspace.create", "params": {}},
  "response": {"v": 1, "id": "req-ws-create-0001", "result": {}},
  "notes": "optional reviewer-facing clarification"
}
```

| Field | Rule |
| --- | --- |
| `id` | Globally unique in this corpus, `rt1-<area>-<NNN>-<slug>`. |
| `operation` | One of the closed operation names of the contract. |
| `case` | `positive` (a result), `negative` (an `error`), or `reference` for the two documentation fixtures. |
| `request` / `response` | Real NDJSON envelopes: exactly one line each, `v`/`id`/`op`/`params` → `result` XOR `error`. |
| `notes` | Optional, reviewer-facing, no secrets or paths. |

Non-envelope reference fixtures (`patrol.runtime1.reference.v1`) carry `kind` (`closed_error_codes`,
`numeric_limits`, `line_limit_case`) instead of `request`/`response`. They exist so a case cannot be expressed as a
fake envelope (for example a deliberately over-long line).

Golden file (`patrol.runtime1.golden.v1`): `algorithm` documents canonicalization and the vector input rule; every
vector carries `input`, `canonical_json` (exact bytes as text) and `sha256`.

## Validation

From the repository root:

```bash
# Manifest integrity (fixtures only; README.md and MANIFEST.sha256 are not hashed).
sh -c 'cd spec/runtime-1 && sha256sum -c MANIFEST.sha256'
sh -c 'cd spec/runtime-1 && sha256sum -c MANIFEST.sha256 --quiet'

# JSON validity for every fixture and golden file.
python3 - <<'PY'
import json, pathlib, sys
bad = []
for p in sorted(pathlib.Path("spec/runtime-1").rglob("*.json")):
    try:
        json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:  # reported, never raised
        bad.append(f"{p}: {exc}")
for line in bad:
    print(line)
print(f"json validity: {len(bad)} invalid file(s)")
sys.exit(1 if bad else 0)
PY

# Golden fingerprints recompute (canonical JSON -> SHA-256).
python3 - <<'PY'
import hashlib, json, pathlib, sys
spec = json.loads(pathlib.Path("spec/runtime-1/golden/fingerprint-vectors.json").read_text(encoding="utf-8"))
bad = 0
for vec in spec["vectors"]:
    canon = json.dumps(vec["input"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if canon != vec["canonical_json"] or hashlib.sha256(canon.encode()).hexdigest() != vec["sha256"]:
        bad += 1
print(f"fingerprint vectors: {len(spec['vectors'])} checked, {bad} mismatched")
sys.exit(1 if bad else 0)
PY
```

On macOS substitute `shasum -a 256 -c` for `sha256sum -c`; both read the same manifest format.

## Regenerating the manifest (only when the corpus changes)

The manifest is produced by this exact command and reviewed as a diff; it is never hand-edited:

```bash
cd spec/runtime-1
{ printf '# runtime/1 contract fixture manifest\n# contract: runtime/1\n# contract_version: 1\n# format: sha256sum (path relative to spec/runtime-1)\n';
  find . -type f -name '*.json' | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$f"; else shasum -a 256 "$f"; fi
  done
} > MANIFEST.sha256
```

## Pinned copies and drift

A consumer (any project implementing an adapter) copies these files verbatim plus its own lock file, and its tests
must fail when a copy diverges. See [docs/R3.1.0.md](../../docs/R3.1.0.md) §3 for the pin/sync/drift rules and
§9 for the local gate.
