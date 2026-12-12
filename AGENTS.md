# Patrol

## Commands

Run `bun run setup` and `bun run check` with a disposable PostgreSQL 17 server in `PATROL_TEST_POSTGRES_URL`. The check runs type checking, lint, tests, build, and secret detection.

## Where each change goes

- `apps/shell/` contains the shell — the interface of the suite: screens, areas, authentication — and its tests;
  `deploy/` contains deployment planning and execution.
- `contract/` contains shared interfaces; update the source and sync recipients using `scripts/sync-module.ts`.
- `tooling/` is the source of the family tooling; `modules.json` defines sync destinations.
- `.github/workflows/ci.yml` is maintained manually and follows `tooling/ci.yml`.
- `docs/` contains architecture, operations, security, contracts and decisions.

## Rules

Write published code, documentation and messages in English. Keep credentials out of source, arguments and logs. Before
working with services or infrastructure, read `docs/shared-machine.md`. Never touch an existing installation or publish
changes without authorization. Preserve module independence and synced contract sources. `bun run check` also fails on
leftover transition code, on a second way of doing the same thing, on a foreign project name and on personal data.
