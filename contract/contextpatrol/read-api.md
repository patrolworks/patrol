# ContextPatrol read API

The read API uses the same Bearer credential and repository allowlist as `/mcp`. It never writes or fetches a mirror.
Every route is a `GET`; a disallowed repository returns 404 without revealing its configuration. The listing route
answers 200 with `snapshots: 0` and `latest: null` when the mirror is missing or unborn.
The repository parameter has two separate URL-encoded segments, owner and name. Snapshot identifiers are full Git
commit SHAs. Dates are UTC ISO 8601 strings. JSON responses use UTF-8.

- `/v1/repositories` returns `{ repositories: [{ repo, snapshots, latest: { sha, at } | null }] }`; `snapshots` is the
  number of commits reachable from `HEAD`, not stored analyses.
- `/v1/repositories/{owner}/{name}/snapshots?limit=&cursor=` returns `{ snapshots: [{ sha, at, files, imports, cycles }], next }`.
  `limit` is a positive integer no greater than 100. `next` is an opaque cursor or `null`.
- `/v1/repositories/{owner}/{name}/snapshots/{sha}` returns `{ sha, at, summary: { files, imports, cycles, signals }, documents: [{ path, kind, bytes }] }`.
- `/v1/repositories/{owner}/{name}/snapshots/{sha}/documents?path=` returns `text/plain; charset=utf-8`. The path is
  relative to the snapshot root and must not contain `..` segments or point outside the snapshot. Only eligible,
  nonsensitive documents are returned. A document larger than 256 KiB is refused with 413.

Files and graph counts use the bounded analyzer; they do not claim complete coverage when its limits are reached.
For invalid input the API returns 400; missing or invalid Bearer returns 401; unavailable resources return 404; a
non-GET method returns 405; an oversized response returns 413; a full analysis queue returns 503 `service_busy`; an
internal failure returns 500. Errors have the shape
`{ "error": { "code": "snake_case", "message": "human-readable text" } }` and do not expose credentials or local paths.
The JSON examples are in `read-api.example.json`.
