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

A scenario is executable and self-contained: a `prelude` declares the closed initial state — owner, namespace, the
ledger `{epoch, watermark}`, the first fence the runner may mint (`fence_start = watermark + 1`) and the entities that
already exist (`workspaces`/`artifacts`/`turns`) — so a step never touches an entity the prelude did not declare or a
previous step did not create. The first step is always `hello`; fault-dependent expectations have an explicit
`inject_fault`; the last step is an `oracle` with ground truth about effects (not just codes).

```json
{
  "schema": "patrol.runtime1.scenario.v1",
  "id": "rt1-sc-001",
  "contract_version": 1,
  "title": "…",
  "prelude": {
    "owner": "patrol",
    "namespace": "rt1-ns-…",
    "ledger": {"epoch": "pe-0001", "watermark": 40},
    "fence_start": 41,
    "entities": {"workspaces": [], "artifacts": [], "turns": []}
  },
  "steps": [
    {"step": 1, "action": "request", "request": {"v": 1, "id": "req-sc001-1", "op": "hello", "params": {}},
     "expect": {"result": {"protocol": "runtime/1", "protocol_version": 1}}, "capture": ["result.instance_id"]},
    {"step": 2, "action": "request", "request": {"v": 1, "id": "req-sc001-2", "op": "workspace.create", "params": {}},
     "expect": {"result": {"state": "running"}}, "capture": ["result.workspace_ref"]},
    {"step": 3, "action": "inject_fault", "fault": "adapter_eof", "target": "step-2"},
    {"step": 4, "action": "restart_adapter"},
    {"step": 5, "action": "request", "request": {"v": 1, "id": "req-sc001-5", "op": "hello", "params": {}},
     "expect": {"result": {"protocol": "runtime/1", "protocol_version": 1}}},
    {"step": 6, "action": "oracle", "oracle": {"workspaces_created": 1, "launches": 1, "recreations": 0}}
  ]
}
```

Closed `action` set: `request`, `concurrent_request` (`requests[]`, at least two), `late_request`, `shell_action`
(`action_detail`), `inject_fault` (`fault`), `crash_adapter`, `restart_adapter`, `crash_backend`, `restart_backend`,
`crash_supervisor`, `provider_loss`, `provider_restore`, `oracle`.

Closed `fault` set: `deadline_elapsed`, `provider_lost`, `supervisor_crash`, `adapter_eof`, `backend_crash`,
`teardown_interrupted`, `late_delivery`. A `target` of the form `step-N` names the step whose effect the fault
disrupts; a scenario that expects `timeout` must inject `deadline_elapsed` first.

`expect` is `{"result": …}` XOR `{"error": …}`, plus optional `dynamic` (dot paths listed in the step's own
`capture`) whose values must be present, of the same JSON type and non-empty but are not compared, and `one_of` for
concurrency. `capture` records values a later step may reuse through `{"$ref": "step-N.<path>"}`; the reference
resolves to the value captured at step `N`, so a replay comparison can reuse an id, a cursor, a marker or a receipt
instead of hard-coding it.

`publish_gate` values in scenarios carry the same `{epoch, fence}` pair the contract requires, so fence ordering is
checkable (`fence_start`, `watermark`, absence probes, retries and stale deliveries). `absence_fence` carries
`{epoch, window, fence, fenced_at_ms}` and must be strictly above the watermark.

`oracle` is a closed set of ground-truth counts/booleans, for example `executions`, `launches`, `anchors_for_id`,
`workspaces_created`, `tombstones_for_id`, `absence_claimed`, `retry_permitted`, `recreations`, `signals_sent`,
`reused_pid_signals`, `late_publishes_accepted`, `stale_publishes_rejected`, `replays_served`, `adapters_started`,
`conflicts`, `events_after_teardown`, `publishes_after_timeout`. Every scenario must assert at least one **effect**
fact (launches/executions/workspaces_created/recreations/absence_claimed/stale_publishes_rejected/signals_sent/
tombstones_for_id); checksums and error codes alone are not a conformance result.

## Golden vectors

`golden/fingerprint-vectors.json` documents canonicalization and the closed projection. Vectors with
`source: "fixture:<path>"` are recomputable from that fixture's `request.params` through the projection table of
contract §4.2 — they are not self-consistent numbers. Other vectors cover key ordering, escapes and integer range.

The projection never contains a transport reference (`staging_ref`) or inline artifact bytes: `art-put-001`
(inline) and `art-put-005` (staging reference) carry the same bytes and must therefore share one
`input_fingerprint`. The consistency gate below asserts that equality rather than trusting it.

## Validation

From the repository root (POSIX + Python 3, offline, deterministic). The manifest has **no comment lines**: the
contract version lives in [`VERSION`](VERSION), which is hashed like every other corpus file, so `sha256sum -c`
runs without warnings.

```bash
# 1) Manifests: corpus (fixtures, scenarios, golden, VERSION) and the pinned contract document.
sh -c 'cd spec/runtime-1 && sha256sum -c MANIFEST.sha256'
sh -c 'cd spec/runtime-1 && sha256sum -c CONTRACT.sha256'

# 2) Exact coverage + contract version (missing, extra and version, not only the listed checksums).
python3 - <<'PY'
import json, pathlib, sys
root = pathlib.Path("spec/runtime-1")
listed = {}
for line in (root / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    digest, path = line.split(maxsplit=1)
    listed[path.strip()] = digest
special = {"README.md", "MANIFEST.sha256", "CONTRACT.sha256"}
on_disk = {str(p.relative_to(root)) for p in root.rglob("*")
           if p.is_file() and str(p.relative_to(root)) not in special}
missing = sorted(set(listed) - on_disk)
extra = sorted(on_disk - set(listed))
bad_version = [p for p in sorted(listed)
               if p.endswith(".json")
               and json.loads((root / p).read_text(encoding="utf-8")).get("contract_version") != 1]
for label, items in (("missing", missing), ("extra", extra), ("bad-version", bad_version)):
    for item in items:
        print(f"{label}: {item}")
version = (root / "VERSION").read_text(encoding="utf-8").strip().replace("\n", " / ")
print(f"coverage: {len(listed)} listed, {len(on_disk)} on disk, "
      f"{len(missing)} missing, {len(extra)} extra, {len(bad_version)} bad version")
print(f"contract version: {version}")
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
    "artifact.put": ["workspace_id", "artifact_id", "ownership", "kind", "digest"],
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

# 5) Deterministic namespace-state simulator + contract checks. The same params/projection/state/evidence/
#    receipt/limit checks run on fixtures and on scenario steps, and every publish/probe is replayed against
#    the contract CAS rules (epoch, fence > watermark, replay-first, absence advancing the watermark,
#    retired ids never revived, stale fence never launching).
python3 - <<'PY'
import hashlib, json, pathlib, sys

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
    "workspace.delete": {"capability_missing", "not_found", "ownership_mismatch",
                         "workspace_unavailable", "uncertain"},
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
PARAMS = {
    "hello": set(), "health": set(),
    "workspace.create": {"workspace_id", "request_id", "input_fingerprint", "ownership", "base",
                         "root_ref", "required_boundary", "publish_gate"},
    "workspace.get": {"workspace_id", "ownership", "request_id", "absence_fence"},
    "workspace.stop": {"workspace_id", "ownership", "request_id", "mode", "deadline_ms"},
    "workspace.delete": {"workspace_id", "ownership", "request_id"},
    "artifact.put": {"workspace_id", "artifact_id", "ownership", "request_id", "input_fingerprint",
                     "kind", "digest", "content", "staging_ref"},
    "artifact.get": {"workspace_id", "artifact_id", "ownership", "digest", "content_mode", "request_id"},
    "artifact.list": {"workspace_id", "ownership", "cursor", "limit", "request_id"},
    "turn.start": {"workspace_id", "turn_id", "ownership", "request_id", "dispatch_ref",
                   "input_fingerprint", "input", "deadline_ms", "required_boundary", "publish_gate"},
    "turn.get": {"workspace_id", "turn_id", "ownership", "request_id", "absence_fence"},
    "turn.events": {"workspace_id", "turn_id", "ownership", "request_id", "since_cursor",
                    "max_events", "max_bytes", "deadline_ms"},
    "turn.stop": {"workspace_id", "turn_id", "ownership", "request_id", "mode", "deadline_ms"},
}
PROJECTIONS = {
    "workspace.create": ["workspace_id", "ownership", "base", "root_ref", "required_boundary"],
    "artifact.put": ["workspace_id", "artifact_id", "ownership", "kind", "digest"],
    "turn.start": ["workspace_id", "turn_id", "ownership", "dispatch_ref", "input", "required_boundary"],
}
PUBLISHERS = {"workspace.create", "turn.start"}
RETRYABLE = {"backend_unavailable", "rate_limited", "timeout", "uncertain"}
LIMITS = {"max_line_bytes", "max_inflight", "max_events_per_poll", "max_event_bytes",
          "max_events_bytes_per_poll", "max_artifact_bytes", "max_input_bytes", "max_list_limit",
          "default_deadline_ms", "max_deadline_ms", "stale_after_ms", "event_retention_events",
          "event_retention_ms", "close_grace_ms", "idle_close_ms"}
ACTIONS = {"request", "concurrent_request", "late_request", "shell_action", "inject_fault",
           "crash_adapter", "restart_adapter", "crash_backend", "restart_backend", "crash_supervisor",
           "provider_loss", "provider_restore", "effect_completed", "oracle"}
FAULTS = {"deadline_elapsed", "provider_lost", "supervisor_crash", "adapter_eof", "backend_crash",
          "teardown_interrupted", "late_delivery"}
ORACLE_KEYS = {"executions", "launches", "anchors_for_id", "workspaces_created", "tombstones_for_id",
               "absence_claimed", "retry_permitted", "recreations", "signals_sent",
               "late_publishes_accepted", "stale_publishes_rejected", "replays_served",
               "adapters_started", "conflicts", "events_after_teardown",
               "publishes_after_timeout", "reused_pid_signals"}
EFFECT_KEYS = {"launches", "executions", "workspaces_created", "recreations", "absence_claimed",
               "stale_publishes_rejected", "signals_sent", "tombstones_for_id"}
PRELUDE_KEYS = {"owner", "namespace", "ledger", "fence_start", "entities"}
LEDGER_KEYS = {"epoch", "watermark"}
ENTITY_KEYS = {"workspaces", "artifacts", "turns"}
EVENT_KINDS = {"stdout", "stderr", "exit", "marker", "receipt"}
EVENT_FIELDS = {"seq", "cursor", "at_ms", "kind", "bytes", "digest", "truncated"}

root = pathlib.Path("spec/runtime-1")
errors, fixtures, scenarios = [], 0, 0


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def fingerprint(op, params):
    projection = {k: params[k] for k in PROJECTIONS[op] if k in params}
    return hashlib.sha256(canon(projection).encode()).hexdigest()


class Backend:
    """Deterministic namespace-state simulator: one durable {epoch, watermark, last_absence}."""

    def __init__(self, ledger=None, anchors=(), tombstones=(), readable=True,
                 late_publish_fence=None, last_absence=None, receipt_available=False,
                 owner="patrol", namespace=None, boundary="local-trusted", provider_available=True,
                 rate_limited=False, uncertain_on_publish=False):
        self.rate_limited = rate_limited
        self.uncertain_on_publish = uncertain_on_publish
        self.owner = owner
        self.namespace = namespace
        self.boundary = boundary
        self.provider_available = provider_available
        self.epoch = (ledger or {}).get("epoch")
        self.watermark = (ledger or {}).get("watermark", 0)
        self.anchors = {a["id"]: {"fingerprint": a.get("fingerprint"),
                                  "state": a.get("state", "running")} for a in anchors}
        self.tombstones = list(tombstones)
        self.readable = readable
        self.late_publish_fence = late_publish_fence
        self.last_absence = last_absence
        self.receipt_available = receipt_available
        self.launches = 0
        self.rejections = 0

    # --- helpers
    def _identity(self, op, params, fence, epoch):
        return {"op": op, "workspace_id": params.get("workspace_id"),
                "turn_id": params.get("turn_id"), "ownership": params.get("ownership"),
                "request_id": params.get("request_id"), "fence": fence, "epoch": epoch}

    def _entity(self, op, params):
        return params.get("turn_id") if op.startswith("turn.") else params.get("workspace_id")

    # --- operations
    def publish(self, op, params, fault=None):
        entity = self._entity(op, params)
        gate = params.get("publish_gate") or {}
        ownership = params.get("ownership") or {}
        if ownership.get("owner") != self.owner or (
                self.namespace and ownership.get("namespace") != self.namespace):
            return {"error": "ownership_mismatch"}
        required = params.get("required_boundary")
        if required and required != self.boundary:
            return {"error": "boundary_mismatch"}
        if not self.provider_available:
            return {"error": "workspace_unavailable"}
        if self.rate_limited:
            return {"error": "rate_limited"}
        if self.uncertain_on_publish:
            return {"error": "uncertain"}
        if self.tombstones:
            # a retired or tearing-down id is never revived, whatever the fingerprint says
            return {"error": "conflict"}
        stored = self.anchors.get(entity)
        if stored and stored["fingerprint"] == "same":
            return {"state": stored["state"]}
        if stored and stored["fingerprint"] == "different":
            return {"error": "conflict"}
        if not self.readable:
            return {"error": "backend_unavailable"}
        if gate.get("epoch") != self.epoch:
            return {"error": "conflict"}
        if gate.get("fence", 0) <= self.watermark:
            return {"error": "conflict"}
        self.watermark = gate["fence"]
        self.anchors[entity] = {"fingerprint": "same", "state": "running"}
        self.launches += 1
        if fault == "deadline_elapsed":
            return {"error": "timeout"}
        return {"state": "running"}

    def probe(self, op, params, fault=None):
        entity = self._entity(op, params)
        fence = (params.get("absence_fence") or {}).get("fence", 0)
        epoch = (params.get("absence_fence") or {}).get("epoch")
        identity = self._identity(op, params, fence, epoch)
        if not self.readable:
            return {"state": "unknown"}
        if self.last_absence and {k: v for k, v in self.last_absence.items() if k != "kind"} == identity:
            return {"state": "absent_authoritative", "absence_kind": self.last_absence["kind"]}
        if fence <= self.watermark:
            return {"error": "conflict"}
        if self.late_publish_fence is not None and self.late_publish_fence <= fence:
            return {"error": "conflict"}
        pending = [t for t in self.tombstones if t.get("teardown") == "pending"]
        if pending:
            return {"error": "workspace_unavailable"}
        complete = [t for t in self.tombstones if t.get("teardown") == "complete"]
        if not complete and entity in self.anchors:
            return {"state": "not_absent"}
        kind = "retired" if complete else "never_launched"
        self.watermark = fence
        self.last_absence = dict(identity, kind=kind)
        return {"state": "absent_authoritative", "absence_kind": kind}

    def read(self, op, params):
        entity = self._entity(op, params)
        if not self.readable:
            return {"state": "unknown"}
        if entity in self.anchors:
            return {"state": self.anchors[entity]["state"]}
        return {"state": "unknown"}

    def apply(self, op, params, fault=None):
        from_request = params.get("absence_fence")
        if op in {"workspace.delete", "turn.delete"} and "uncertain" not in str(fault or ""):
            pending = [t for t in self.tombstones if t.get("teardown") == "pending"]
            if not pending:
                self.tombstones.append({"id": "ts-deleted", "teardown": "complete"})
        if op in PUBLISHERS:
            return self.publish(op, params, fault)
        if op in {"workspace.get", "turn.get"}:
            return self.probe(op, params, fault) if from_request else self.read(op, params)
        return None


def compare(where, expect, simulated):
    """Compare an expectation against the simulator outcome."""
    if simulated is None or "one_of" in expect:
        return
    if "error" in expect:
        want = expect["error"]["code"]
        got = simulated.get("error")
        if got is None:
            errors.append(f"{where}: expected {want}, simulator produced "
                          f"{simulated.get('state') or 'no state'}")
        elif got != want:
            errors.append(f"{where}: expected {want}, simulator says {got}")
        return
    want = expect.get("result", {}).get("state")
    got = simulated.get("state")
    if got == "not_absent":
        if want == "absent_authoritative":
            errors.append(f"{where}: absence claimed although the entity has an anchor")
        return
    if got is not None and want is not None and got != want:
        errors.append(f"{where}: expected state {want}, simulator says {got}")
    if want == "absent_authoritative":
        want_kind = expect["result"].get("absence_kind")
        if want_kind and simulated.get("absence_kind") != want_kind:
            errors.append(f"{where}: expected {want_kind}, simulator says {simulated.get('absence_kind')}")


def check_envelope(where, op, req, res):
    if op not in MATRIX:
        errors.append(f"{where}: unknown operation {op}")
        return
    extra = set(req.get("params", {})) - PARAMS.get(op, set())
    intentional = (res.get("error", {}).get("code") == "invalid_request"
                   and res.get("error", {}).get("param") in extra)
    if extra and not intentional:
        errors.append(f"{where}: params not closed for {op}: {sorted(extra)}")
    if op in PROJECTIONS and "input_fingerprint" in req.get("params", {}):
        if req["params"]["input_fingerprint"] != fingerprint(op, req["params"]):
            errors.append(f"{where}: input_fingerprint does not match the projection")
    if res.get("error"):
        code = res["error"]["code"]
        if code not in COMMON | MATRIX.get(op, set()):
            errors.append(f"{where}: {code} not allowed for {op}")
        if res["error"]["retryable"] != (code in RETRYABLE):
            errors.append(f"{where}: retryable wrong for {code}")
        return
    result = res["result"]
    state = result.get("state")
    if state:
        allowed = ({"running", "exited", "absent_authoritative", "unknown"}
                   if op.endswith(".get") else
                   {"running", "exited", "unknown"} if op.endswith(".start") else
                   {"running", "exited"} if op.endswith(".stop") else
                   {"running", "exited", "absent_authoritative", "unknown"})
        if state not in allowed:
            errors.append(f"{where}: state {state} not allowed for {op}")
        if state == "absent_authoritative" and result.get("absence_kind") not in {"never_launched", "retired"}:
            errors.append(f"{where}: absence without absence_kind")
        if state == "running" and op in {"turn.get", "turn.start", "workspace.get"} and "evidence" not in result:
            errors.append(f"{where}: running without evidence")
        if state == "running" and "evidence" in result:
            if result["evidence"].get("kind") not in {"heartbeat", "live-identity", "registered"}:
                errors.append(f"{where}: evidence kind not closed")
    if "receipt" in result:
        receipt = result["receipt"]
        if receipt.get("kind") not in {"turn", "workspace"}:
            errors.append(f"{where}: receipt without closed kind")
        required = {"kind", "receipt_version", "backend", "boundary", "outcome",
                    "ended_at_ms", "provider_proof"}
        if receipt.get("kind") == "turn":
            required |= {"workspace_id", "turn_id", "request_id", "dispatch_ref",
                         "input_digest", "artifacts", "started_at_ms"}
        else:
            required |= {"workspace_id", "request_id"}
            if {"turn_id", "dispatch_ref", "input_digest", "artifacts"} & set(receipt):
                errors.append(f"{where}: workspace receipt carries turn fields")
        if required - set(receipt):
            errors.append(f"{where}: receipt missing {sorted(required - set(receipt))}")
        if receipt.get("outcome") not in {"succeeded", "failed", "cancelled", "uncertain"}:
            errors.append(f"{where}: receipt outcome not closed")
        proof = receipt.get("provider_proof", {}).get("kind")
        if proof not in {"process-group", "sandbox", "none"}:
            errors.append(f"{where}: provider_proof kind not closed")
        if receipt.get("boundary") == "local-trusted" and proof == "sandbox":
            errors.append(f"{where}: local-trusted receipt claims a sandbox proof")
    if op == "hello" and "limits" in result:
        missing = LIMITS - set(result["limits"])
        if missing:
            errors.append(f"{where}: hello limits missing {sorted(missing)}")
    if op == "turn.events":
        for event in result.get("events", []):
            if set(event) - EVENT_FIELDS:
                errors.append(f"{where}: event carries non-metadata fields")
            if event.get("kind") not in EVENT_KINDS:
                errors.append(f"{where}: event kind not closed")
    if op in {"turn.get", "workspace.get"} and "absence_kind" in result:
        fence = req.get("params", {}).get("absence_fence")
        if not fence or fence.get("window") != "closed":
            errors.append(f"{where}: absence answer without a closed absence_fence")


# ------------------------------------------------------------------ fixtures
for path in sorted(root.rglob("*.json")):
    doc = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("schema") != "patrol.runtime1.fixture.v1":
        continue
    fixtures += 1
    req, res = doc["request"], doc["response"]
    if doc["contract_version"] != 1:
        errors.append(f"{path}: contract_version != 1")
    if req["v"] != 1 and res.get("error", {}).get("code") != "version_unsupported":
        errors.append(f"{path}: request v != 1 outside a version_unsupported case")
    if res.get("v", 1) != req["v"] and res.get("error", {}).get("code") != "version_unsupported":
        errors.append(f"{path}: response v does not echo request v")
    if res.get("id") != req["id"]:
        errors.append(f"{path}: response id does not echo request id")
    check_envelope(str(path), doc["operation"], req, res)
    params = req.get("params", {})
    if "publish_gate" in params or "absence_fence" in params:
        pre = doc.get("precondition")
        if not pre:
            errors.append(f"{path}: gate/fence fixture without a declared precondition")
            continue
        backend = Backend(ledger=pre.get("ledger"), anchors=pre.get("anchors", []),
                          tombstones=pre.get("tombstones", []),
                          readable=pre.get("state_readable", True),
                          late_publish_fence=pre.get("late_publish_fence"),
                          last_absence=pre.get("last_absence"),
                          receipt_available=pre.get("receipt_available", False),
                          namespace=pre.get("namespace", "rt1-ns-7a8b9c0d1e2f3a4b"),
                          provider_available=pre.get("provider_available", True),
                          rate_limited=pre.get("rate_limited", False),
                          uncertain_on_publish=pre.get("uncertain_on_publish", False))
        fault = "deadline_elapsed" if res.get("error", {}).get("code") == "timeout" else None
        simulated = backend.apply(doc["operation"], params, fault)
        compare(str(path), {"result": res["result"]} if "result" in res else {"error": res["error"]},
                simulated)

# transport invariance
inline = json.loads((root / "artifact/art-put-001-positive.json").read_text(encoding="utf-8"))
staged = json.loads((root / "artifact/art-put-005-symlink-refused.json").read_text(encoding="utf-8"))
if "staging_ref" in PROJECTIONS["artifact.put"]:
    errors.append("artifact.put projection must not contain the transport reference")
if inline["request"]["params"]["input_fingerprint"] != staged["request"]["params"]["input_fingerprint"]:
    errors.append("inline and staging artifact.put must share the same fingerprint")

# ----------------------------------------------------------------- scenarios
def walk_refs(value):
    if isinstance(value, dict):
        if set(value) == {"$ref"}:
            yield value["$ref"]
        for item in value.values():
            yield from walk_refs(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk_refs(item)


for path in sorted((root / "scenarios").rglob("*.json")):
    doc = json.loads(path.read_text(encoding="utf-8"))
    scenarios += 1
    steps = doc["steps"]
    if doc.get("schema") != "patrol.runtime1.scenario.v1":
        errors.append(f"{path}: wrong schema")
    if doc.get("contract") != "runtime/1" or doc.get("contract_version") != 1:
        errors.append(f"{path}: contract/version mismatch")
    prelude = doc.get("prelude", {})
    if set(prelude) != PRELUDE_KEYS:
        errors.append(f"{path}: prelude keys not closed: {sorted(set(prelude))}")
    ledger = prelude.get("ledger", {})
    if set(ledger) != LEDGER_KEYS:
        errors.append(f"{path}: prelude ledger keys not closed")
    if prelude.get("fence_start") != ledger.get("watermark", 0) + 1:
        errors.append(f"{path}: fence_start must be watermark + 1")
    entities = prelude.get("entities", {})
    if set(entities) != ENTITY_KEYS:
        errors.append(f"{path}: prelude entities keys not closed")
    if not steps or steps[0].get("action") != "request" or steps[0]["request"].get("op") != "hello":
        errors.append(f"{path}: scenario must start with a hello request")
    backend = Backend(ledger=ledger, namespace=prelude.get("namespace"),
                      anchors=[{"id": e, "fingerprint": "same", "state": "running"}
                               for e in entities.get("workspaces", []) + entities.get("turns", [])])
    captures, faults, actions = {}, [], set()
    pending_target = None
    for step in steps:
        action = step["action"]
        actions.add(action)
        if action not in ACTIONS:
            errors.append(f"{path}: unknown action {action}")
        if action == "inject_fault":
            if step.get("fault") not in FAULTS:
                errors.append(f"{path}: unknown fault {step.get('fault')}")
            faults.append(step.get("fault"))
            pending_target = step.get("fault")
            target = step.get("target")
            if not isinstance(target, str) or not target.startswith("step-"):
                errors.append(f"{path}: inject_fault without a step target")
            if step.get("fault") == "provider_lost":
                backend.readable = False
            if step.get("fault") == "teardown_interrupted":
                backend.tombstones.append({"id": "ts-pending", "teardown": "pending"})
            if step.get("fault") == "supervisor_crash":
                for anchor in backend.anchors.values():
                    anchor["state"] = "unknown"
        if action == "effect_completed":
            target = step.get("target", "")
            for anchor in backend.anchors.values():
                anchor["state"] = "exited"
        if action == "restart_backend" and "backend_crash" in faults:
            backend.readable = False
        if action == "provider_restore":
            backend.readable = True
        requests = []
        if action in {"request", "late_request"}:
            requests = [step["request"]]
        elif action == "concurrent_request":
            requests = step.get("requests", [])
            if len(requests) < 2:
                errors.append(f"{path}: concurrent step needs at least two requests")
        elif action == "shell_action" and not step.get("action_detail"):
            errors.append(f"{path}: shell_action without action_detail")
        if requests:
            expect = step.get("expect", {})
            if "one_of" in expect:
                pass
            elif ("result" in expect) == ("error" in expect):
                errors.append(f"{path}: step {step['step']} needs result XOR error")
            else:
                check_envelope(f"{path}#step{step['step']}", requests[0]["op"], requests[0],
                               {"result" if "result" in expect else "error":
                                expect.get("result") or expect.get("error"), "v": 1, "id": "x"})
            for request in requests:
                for ref_value in walk_refs(request):
                    if not isinstance(ref_value, str) or not ref_value.startswith("step-"):
                        errors.append(f"{path}: malformed $ref {ref_value}")
                        continue
                    head, _, capture = ref_value[5:].partition(".")
                    try:
                        step_number = int(head)
                    except ValueError:
                        errors.append(f"{path}: malformed $ref {ref_value}")
                        continue
                    if captures.get(capture) != step_number:
                        errors.append(f"{path}: unresolved $ref {ref_value}")
                capture_list = step.get("capture", [])
                for capture in capture_list:
                    captures[capture] = step["step"]
                for dyn in step.get("expect", {}).get("dynamic", []):
                    if dyn not in capture_list:
                        errors.append(f"{path}: step {step['step']} dynamic {dyn} not captured")
                fault = pending_target if action in {"request", "late_request"} else None
                simulated = backend.apply(request["op"], request.get("params", {}), fault)
                compare(f"{path}#step{step['step']}",
                        {"result": step["expect"].get("result")} if "result" in step["expect"]
                        else {"error": step["expect"].get("error")} if "error" in step["expect"]
                        else {"one_of": True}, simulated)
                if action == "request":
                    pending_target = None
        if action == "oracle":
            oracle = step.get("oracle", {})
            if not oracle:
                errors.append(f"{path}: empty oracle")
            unknown = set(oracle) - ORACLE_KEYS
            if unknown:
                errors.append(f"{path}: oracle keys not closed: {sorted(unknown)}")
    if "oracle" not in actions:
        errors.append(f"{path}: scenario without an oracle step")
    if not any(step["action"] == "oracle" and EFFECT_KEYS & set(step.get("oracle", {}))
               for step in steps):
        errors.append(f"{path}: oracle needs an effect ground truth")
    if any("timeout" == step.get("expect", {}).get("error", {}).get("code") for step in steps):
        if "deadline_elapsed" not in faults:
            errors.append(f"{path}: timeout expectation without a deadline_elapsed fault")
    for index, step in enumerate(steps):
        if step["action"] not in {"restart_adapter", "restart_backend"}:
            continue
        following = [s for s in steps[index + 1:] if s["action"] in {"request", "late_request"}]
        if not following or following[0]["request"]["op"] != "hello":
            errors.append(f"{path}: no hello before the next request after "
                          f"{step['action']} at step {step['step']}")

print(f"consistency+simulator: {fixtures} fixtures, {scenarios} scenarios, {len(errors)} violation(s)")
for error in errors:
    print(" ", error)
sys.exit(1 if errors else 0)
PY
```

## Regenerating the manifests (only when the corpus changes)

`MANIFEST.sha256` is produced by this exact command and reviewed as a diff:

```bash
cd spec/runtime-1
find . -type f \( -name '*.json' -o -name 'VERSION' \) | sed 's|^\./||' | LC_ALL=C sort \
  | while IFS= read -r f; do
      if command -v sha256sum >/dev/null 2>&1; then sha256sum "$f"; else shasum -a 256 "$f"; fi
    done > MANIFEST.sha256
```

`CONTRACT.sha256` pins the contract document the corpus implements:

```bash
cd spec/runtime-1
if command -v sha256sum >/dev/null 2>&1; then sha256sum ../../docs/runtime-1.md; \
  else shasum -a 256 ../../docs/runtime-1.md; fi > CONTRACT.sha256
```

## Pinned copies and drift

A consumer copies these files verbatim plus its own lock, and its tests must fail on missing, extra, modified or
version-mismatched entries — a checksum-only pass over listed files silently accepts extras. See
[docs/R3.1.0.md](../../docs/R3.1.0.md) §3 for pin/sync/drift rules and §9 for the local gate.
