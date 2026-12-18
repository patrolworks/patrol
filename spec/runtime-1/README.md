# `spec/runtime-1/` — conformance corpus for `runtime/1` v1 (English)

Synthetic, deterministic corpus for the execution-backend contract in [docs/runtime-1.md](../../docs/runtime-1.md).
It is the shared acceptance corpus for every adapter (local worktree, terminal multiplexer, sandbox provider).

- **Data only.** No code, no real payloads, no secrets, no PII, no machine paths. IDs, digests and timings are
  synthetic and stable.
- **Consumed, never regenerated.** An adapter copies or reads these files; it never rewrites them and never derives
  golden values from its own implementation.
- **Pinned twice.** [MANIFEST.sha256](MANIFEST.sha256) pins every fixture; [CONTRACT.sha256](CONTRACT.sha256) pins
  the contract document, so a contract edit cannot ship without a corpus change.

## Layout

| Path | Content |
| --- | --- |
| `hello/` | Handshake: full and partial capability maps, `version_unsupported`, `capability_missing`, operation before `hello`, undecodable line. |
| `workspace/` | `create` (positive, replays, conflict, ownership, boundary, unavailable), `get` (running, exited, absence with/without fence, retired, pending teardown, unknown, foreign, stale fence, after delete), `stop` (positive, replay, uncertain), `delete` (positive, replay, foreign). |
| `artifact/` | `put` (positive, replay, conflict, size case, symlink refusal), `get` (inline, staging ref, not found), `list` (page, invalid limit). |
| `turn/` | `start` (positive, replay running, replay exited, conflict, `rate_limited`, `uncertain`), `get` (heartbeat running, anchor-only unknown, exited, absence without/with fence, retired, IO unknown), `events` (cursor, gap, expiry, post-exit EOF, oversize), `stop` (cancel, interrupt, idempotent, mode conflict, uncertain). |
| `errors/` | Closed error-code reference, unknown-field refusal, `internal` without values. |
| `limits/` | Framing/line case, in-flight cap, numeric-limit reference, deadline. |
| `golden/` | Canonical-JSON fingerprint vectors: derived from real fixture requests plus ordering/escape/integer-range edges. |
| `scenarios/` | Stateful scenarios with setup, crash/restart, provider loss, late request, concurrency and an **oracle** step. |

## Fixture schema (replayable envelopes)

```json
{
  "schema": "patrol.runtime1.fixture.v1",
  "id": "rt1-ws-create-001",
  "contract": "runtime/1",
  "contract_version": 1,
  "operation": "workspace.create",
  "case": "positive",
  "description": "…",
  "request": {"v": 1, "id": "req-ws-create-0001", "op": "workspace.create", "params": {}},
  "response": {"v": 1, "id": "req-ws-create-0001", "result": {}},
  "notes": "optional reviewer-facing clarification"
}
```

| Field | Rule |
| --- | --- |
| `id` | Globally unique, `rt1-<area>-<NNN>`. |
| `operation` | One closed operation name of the contract. |
| `case` | `positive` (documented success path) or `negative` (refusal, or a deliberately non-success state such as `unknown`/`gap`/`expired`/`timeout`). |
| `request` / `response` | Real NDJSON envelopes: one line each, `v`/`id`/`op`/`params` → `result` XOR `error`. |
| `notes` | Optional, reviewer-facing, no secrets or paths. |

Replays keep the logical `request_id`, the same `input_fingerprint` and change only the transport `id`: that is what
makes a replay verifiable (contract §4.1/§4.3). Replay responses carry the **current authoritative state**
(`running`/`exited{receipt}`), never a second creation.

## Reference fixtures (`patrol.runtime1.reference.v1`)

Some cases cannot be expressed as an honest envelope; they are documented as data with a closed `kind`:

| `kind` | Content |
| --- | --- |
| `framing_case` | `case.raw_line`/`raw_line_bytes`, `recoverable_id`, `response_envelope` (may use `id: null`), `close_connection`, `caller_action`. |
| `size_case` | `case.operation`, decoded/encoded sizes, the caps involved, `verdict`, and the `error` object. |
| `closed_error_codes` | The closed code set with `retryable` and the retry `condition`. |
| `numeric_limits` | Contract maxima, overflow mapping and freshness bindings. |

## Scenario schema (`patrol.runtime1.scenario.v1`)

A scenario is an ordered list of steps with an oracle, so replay/restart/fence/tombstone behaviour is executable
rather than prose:

```json
{
  "schema": "patrol.runtime1.scenario.v1",
  "id": "rt1-sc-001",
  "contract_version": 1,
  "title": "…",
  "steps": [
    {"step": 1, "action": "request", "request": {}, "expect": {"result": {}, "dynamic": ["result.marker_id"]}},
    {"step": 2, "action": "crash_adapter"},
    {"step": 3, "action": "oracle", "oracle": {"executions": 1}}
  ]
}
```

Closed `action` set: `request`, `concurrent_request` (`requests[]`), `late_request`, `shell_action`
(`action_detail`), `crash_adapter`, `restart_adapter`, `crash_backend`, `restart_backend`, `crash_supervisor`,
`provider_loss`, `provider_restore`, `oracle`.

`expect` is `{"result": …}` XOR `{"error": …}` plus an optional `dynamic` list of dot paths: a dynamic path must be
present, of the same JSON type and non-empty, but its value is not compared (it covers `workspace_ref`, `marker_id`,
`tombstone_id`, cursors and timestamps). `one_of` is allowed for concurrency outcomes.

`oracle` is a closed set of counts/booleans an implementation must assert, for example `executions: 1`,
`replays: 1`, `anchors_for_id: 1`, `absence_claimed: false`, `retry_permitted: false`, `signals_sent: 0`,
`recreations: 0`, `late_requests_after_fence: 0`.

## Golden vectors

`golden/fingerprint-vectors.json` documents canonicalization and the closed projection. Vectors with
`source: "fixture:<path>"` are recomputable from that fixture's `request.params` through the projection table of
contract §4.2 — they are not self-consistent numbers. Other vectors cover key ordering, escapes and integer range.

## Validation

From the repository root (POSIX + Python 3, offline, deterministic):

```bash
# 1) Manifests: fixtures and the pinned contract document.
sh -c 'cd spec/runtime-1 && sha256sum -c MANIFEST.sha256'
sh -c 'cd spec/runtime-1 && sha256sum -c CONTRACT.sha256'

# 2) Exact coverage + contract version.
python3 - <<'PY'
import json, pathlib, re, sys
root = pathlib.Path("spec/runtime-1")
listed = {}
for line in (root / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
    if not line or line.startswith("#"):
        continue
    digest, path = line.split(maxsplit=1)
    listed[path.strip()] = digest
on_disk = {str(p.relative_to(root)) for p in root.rglob("*.json")}
missing = sorted(set(listed) - on_disk)
extra = sorted(on_disk - set(listed))
bad_version = [p for p in sorted(on_disk)
               if json.loads((root / p).read_text(encoding="utf-8")).get("contract_version") != 1]
for label, items in (("missing", missing), ("extra", extra), ("bad-version", bad_version)):
    for item in items:
        print(f"{label}: {item}")
print(f"coverage: {len(listed)} listed, {len(on_disk)} on disk, "
      f"{len(missing)} missing, {len(extra)} extra, {len(bad_version)} bad version")
sys.exit(1 if (missing or extra or bad_version) else 0)
PY

# 3) JSON validity for every fixture, scenario and golden file.
python3 - <<'PY'
import json, pathlib, sys
bad = []
for p in sorted(pathlib.Path("spec/runtime-1").rglob("*.json")):
    try:
        json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        bad.append(f"{p}: {exc}")
for line in bad:
    print(line)
print(f"json validity: {len(bad)} invalid file(s)")
sys.exit(1 if bad else 0)
PY

# 4) Golden vectors recomputed (fixture-derived vectors are recomputed from the fixtures).
python3 - <<'PY'
import hashlib, json, pathlib, sys

PROJECTIONS = {
    "workspace.create": ["workspace_id", "ownership", "base", "root_ref", "required_boundary"],
    "artifact.put": ["workspace_id", "artifact_id", "ownership", "kind", "digest", "staging_ref"],
    "turn.start": ["workspace_id", "turn_id", "ownership", "dispatch_ref", "input", "required_boundary"],
}
root = pathlib.Path("spec/runtime-1")
spec = json.loads((root / "golden/fingerprint-vectors.json").read_text(encoding="utf-8"))
bad = 0
for vec in spec["vectors"]:
    proj = vec["projection"]
    src = vec["source"]
    if src.startswith("fixture:"):
        fixture = json.loads((root / src.split(":", 1)[1]).read_text(encoding="utf-8"))
        params = fixture["request"]["params"]
        proj = {k: params[k] for k in PROJECTIONS[fixture["operation"]] if k in params}
        if fixture["operation"] in PROJECTIONS:
            expected = hashlib.sha256(json.dumps(proj, sort_keys=True, separators=(",", ":"),
                                                 ensure_ascii=False).encode()).hexdigest()
            if params.get("input_fingerprint") != expected:
                bad += 1
                print(f"fixture fingerprint mismatch: {src}")
    canon = json.dumps(proj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if canon != vec["canonical_json"] or hashlib.sha256(canon.encode()).hexdigest() != vec["sha256"]:
        bad += 1
        print(f"golden mismatch: {vec['id']}")
print(f"golden: {len(spec['vectors'])} vectors checked, {bad} mismatch(es)")
sys.exit(1 if bad else 0)
PY
```

# 5) Contract consistency: every envelope against the closed op/error/state/receipt/limit tables.
python3 - <<'PY'
import json, pathlib, sys

COMMON = {"invalid_request", "version_unsupported", "oversize", "rate_limited",
          "backend_unavailable", "timeout", "cancelled", "internal"}
MATRIX = {
    "hello": set(),
    "health": set(),
    "workspace.create": {"capability_missing", "workspace_unavailable", "conflict",
                         "ownership_mismatch", "boundary_mismatch", "uncertain"},
    "workspace.get": {"capability_missing", "not_found", "ownership_mismatch",
                      "workspace_unavailable", "conflict", "uncertain"},
    "workspace.stop": {"capability_missing", "not_found", "ownership_mismatch", "uncertain"},
    "workspace.delete": {"capability_missing", "not_found", "ownership_mismatch", "uncertain"},
    "artifact.put": {"capability_missing", "not_found", "ownership_mismatch", "conflict", "uncertain"},
    "artifact.get": {"capability_missing", "not_found", "ownership_mismatch", "uncertain"},
    "artifact.list": {"capability_missing", "not_found", "ownership_mismatch"},
    "turn.start": {"capability_missing", "workspace_unavailable", "not_found", "conflict",
                   "ownership_mismatch", "boundary_mismatch", "uncertain"},
    "turn.get": {"capability_missing", "not_found", "ownership_mismatch",
                 "workspace_unavailable", "conflict", "uncertain"},
    "turn.events": {"capability_missing", "not_found", "ownership_mismatch"},
    "turn.stop": {"capability_missing", "not_found", "ownership_mismatch", "conflict", "uncertain"},
}
RETRYABLE = {"backend_unavailable", "rate_limited", "timeout", "uncertain"}
LIMITS = {"max_line_bytes", "max_inflight", "max_events_per_poll", "max_event_bytes",
          "max_events_bytes_per_poll", "max_artifact_bytes", "max_input_bytes", "max_list_limit",
          "default_deadline_ms", "max_deadline_ms", "stale_after_ms", "event_retention_events",
          "event_retention_ms", "close_grace_ms", "idle_close_ms"}
SCENARIO_ACTIONS = {"request", "concurrent_request", "late_request", "shell_action", "crash_adapter",
                    "restart_adapter", "crash_backend", "restart_backend", "crash_supervisor",
                    "provider_loss", "provider_restore", "oracle"}
EVENT_KINDS = {"stdout", "stderr", "exit", "marker", "receipt"}
EVENT_FIELDS = {"seq", "cursor", "at_ms", "kind", "bytes", "digest", "truncated"}

root = pathlib.Path("spec/runtime-1")
errors, fixtures = [], 0

for path in sorted(root.rglob("*.json")):
    doc = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("schema") != "patrol.runtime1.fixture.v1":
        continue
    fixtures += 1
    op = doc["operation"]
    req, res = doc["request"], doc["response"]
    if op not in MATRIX:
        errors.append(f"{path}: unknown operation {op}")
    if doc["contract_version"] != 1:
        errors.append(f"{path}: contract_version != 1")
    if req["v"] != 1 and res.get("error", {}).get("code") != "version_unsupported":
        errors.append(f"{path}: request v != 1 outside a version_unsupported case")
    if res.get("error"):
        code = res["error"]["code"]
        if code not in COMMON | MATRIX.get(op, set()):
            errors.append(f"{path}: {code} not allowed for {op}")
        if res["error"]["retryable"] != (code in RETRYABLE):
            errors.append(f"{path}: retryable wrong for {code}")
        if res.get("v", 1) != req["v"] and code != "version_unsupported":
            errors.append(f"{path}: response v does not echo request v")
        if res["id"] != req["id"]:
            errors.append(f"{path}: response id does not echo request id")
    else:
        result = res["result"]
        state = result.get("state")
        if state:
            allowed = ({"running", "exited", "absent_authoritative", "unknown"}
                       if op.endswith(".get") else
                       {"running", "exited"} if op.endswith(".start") else
                       {"running", "exited"} if op.endswith(".stop") else
                       {"running", "exited", "absent_authoritative", "unknown"})
            if state not in allowed:
                errors.append(f"{path}: state {state} not allowed for {op}")
            if state == "absent_authoritative" and result.get("absence_kind") not in {"never_launched", "retired"}:
                errors.append(f"{path}: absence without absence_kind")
            if state == "running" and op == "turn.get" and "evidence" not in result:
                errors.append(f"{path}: running without evidence")
        if "receipt" in result:
            receipt = result["receipt"]
            if receipt.get("kind") not in {"turn", "workspace"}:
                errors.append(f"{path}: receipt without closed kind")
            required = {"kind", "receipt_version", "backend", "boundary", "outcome",
                        "ended_at_ms", "provider_proof"}
            if receipt.get("kind") == "turn":
                required |= {"workspace_id", "turn_id", "request_id", "dispatch_ref",
                             "input_digest", "artifacts", "started_at_ms"}
            else:
                required |= {"workspace_id", "request_id"}
                if {"turn_id", "dispatch_ref", "input_digest", "artifacts"} & set(receipt):
                    errors.append(f"{path}: workspace receipt carries turn fields")
            if required - set(receipt):
                errors.append(f"{path}: receipt missing {sorted(required - set(receipt))}")
            proof = receipt.get("provider_proof", {}).get("kind")
            if proof not in {"process-group", "sandbox", "none"}:
                errors.append(f"{path}: provider_proof kind not closed")
            if receipt.get("boundary") == "local-trusted" and proof == "sandbox":
                errors.append(f"{path}: local-trusted receipt claims a sandbox proof")
    if op == "hello" and "result" in res:
        missing = LIMITS - set(res["result"].get("limits", {}))
        if missing:
            errors.append(f"{path}: hello limits missing {sorted(missing)}")
    if op == "turn.events":
        for event in res.get("result", {}).get("events", []):
            if set(event) - EVENT_FIELDS:
                errors.append(f"{path}: event carries non-metadata fields")
            if event.get("kind") not in EVENT_KINDS:
                errors.append(f"{path}: event kind not closed")

scenarios = 0
for path in sorted((root / "scenarios").rglob("*.json")):
    doc = json.loads(path.read_text(encoding="utf-8"))
    scenarios += 1
    actions = {step["action"] for step in doc["steps"]}
    if actions - SCENARIO_ACTIONS:
        errors.append(f"{path}: unknown actions {sorted(actions - SCENARIO_ACTIONS)}")
    if "oracle" not in actions:
        errors.append(f"{path}: scenario without an oracle step")

print(f"consistency: {fixtures} fixtures, {scenarios} scenarios, {len(errors)} violation(s)")
for error in errors:
    print(" ", error)
sys.exit(1 if errors else 0)
PY

On macOS substitute `shasum -a 256 -c` for `sha256sum -c`; both read the same manifest format.

## Regenerating the manifests (only when the corpus changes)

`MANIFEST.sha256` is produced by this exact command and reviewed as a diff:

```bash
cd spec/runtime-1
{ printf '# runtime/1 contract fixture manifest\n# contract: runtime/1\n# contract_version: 1\n# format: sha256sum (path relative to spec/runtime-1)\n';
  find . -type f -name '*.json' | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$f"; else shasum -a 256 "$f"; fi
  done
} > MANIFEST.sha256
```

`CONTRACT.sha256` pins the contract document the corpus implements:

```bash
cd spec/runtime-1
{ printf '# runtime/1 contract document pin\n# contract: runtime/1\n# contract_version: 1\n';
  if command -v sha256sum >/dev/null 2>&1; then sha256sum ../../docs/runtime-1.md; else shasum -a 256 ../../docs/runtime-1.md; fi
} > CONTRACT.sha256
```

## Pinned copies and drift

A consumer copies these files verbatim plus its own lock, and its tests must fail on missing, extra, modified or
version-mismatched entries — a checksum-only pass over listed files silently accepts extras. See
[docs/R3.1.0.md](../../docs/R3.1.0.md) §3 for pin/sync/drift rules and §9 for the local gate.
