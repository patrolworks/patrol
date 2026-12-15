-- Rebuild cards with the canonical CardState, an independent stage field, and the derived column cache.
-- The data copy (v1 state/column validation, idle-to-state derivation, stage from executions, columnOf(state))
-- and the final drop/rename/index step run in the explicit rebuild path in migrations.ts in the same transaction.
create table cards_new (
  key text primary key,
  repo text not null,
  title text not null,
  description text not null default '',
  column_name text not null default 'backlog'
    check (column_name in ('backlog', 'ready', 'running', 'review', 'done', 'blocked', 'discarded')),
  state text not null default 'backlog'
    check (state in ('backlog', 'running', 'awaiting-approval', 'blocked', 'ready', 'deploying', 'done', 'stopped', 'discarded')),
  stage text
    check (stage is null or stage in ('spec', 'spec-review', 'plan', 'plan-review', 'build', 'build-review')),
  workflow text not null default 'default',
  generation integer not null default 1 check (generation >= 1),
  created_at integer not null,
  updated_at integer not null
);
