# Operations

Use [deployment](deploy.md) for installation and service operations, [maintenance](maintenance.md) for synchronizing
shared sources, and [shared machines](shared-machine.md) before touching an existing installation.

## Ports

The defaults below are the contract of the current release. An installation may change a port in `patrol.yaml`; the
deploy writes the effective values into each module's configuration.

| Component | Default | Bind |
| --- | --- | --- |
| shell | 3210 | 127.0.0.1 |
| shared PostgreSQL | 5432 | 127.0.0.1 |
| OmniPatrol API | 3204 | 127.0.0.1 |
| TracePatrol gateway (OTLP/HTTP) | 4318 | 127.0.0.1 |
| TracePatrol query (REST and MCP) | 3202 | 127.0.0.1 |
| ContextPatrol MCP and read API | 3212 | 127.0.0.1 |
| NATS (TracePatrol `scale` only) | 4222 | container network |
| ClickHouse (TracePatrol `scale` only) | 8123 | container network |

There is no gRPC listener. The shell is the only browser-facing port and forwards only its declared routes.

## Profiles

- **Shell roles:** `viewer` reads, `operator` reads and writes.
- **TracePatrol storage:** `standard` (PostgreSQL only, the default; ingests and reads immediately) and `scale`
  (NATS and ClickHouse added; reads are eventual and the queue is durable).
- **ContextPatrol:** the CLI and library accept `overview`, `architecture`, `implementation` and `review`; the MCP
  service accepts `implementation` and `review`.
- **Workflow (OmniPatrol):** `handoff: automatic|manual` and `enabled_through: Build` (or an earlier phase).

## Verifying a change

`bun run setup && bun run check` needs an isolated PostgreSQL 17 instance in `PATROL_TEST_POSTGRES_URL`; the helper
creates and removes one database per test. Never point it at data you care about. Docker/Apple `container`, real
GitHub, OpenShell and the harness CLIs are only needed for the integration and live suites, not for the default check.

## Known limits

- The shell hardcodes its route and area allowlists; a new module screen is a shell source change.
- The shell probes `/health` for every module, while the deploy uses the manifest's `health.ready`.
- TracePatrol has no web process: the shell is the UI. Ingestion is OTLP/HTTP only.
- ContextPatrol's MCP `review` profile has no seed paths, so reverse impact is empty over MCP; use the CLI or library
  when impact matters.
- Redaction is best-effort and applies before storage; it is not a confidentiality proof.
- The Linux/Docker path is validated by the hosted CI workflow; a full installation still needs a real Ubuntu host.
