-- The board and everything a card produces. Columns hold the workflow position; state holds the run state, so a
-- card can be blocked without leaving its column.
create table cards (
  key text primary key,
  repo text not null,
  title text not null,
  description text not null default '',
  column_name text not null default 'backlog'
    check (column_name in ('backlog', 'ready', 'running', 'review', 'done', 'blocked', 'discarded')),
  state text not null default 'idle',
  workflow text not null default 'default',
  generation integer not null default 1 check (generation >= 1),
  created_at integer not null,
  updated_at integer not null
);
create index cards_board_idx on cards (column_name, updated_at);

-- A request is a command the board asks for; claiming it consumes it exactly once.
create table requests (
  id integer primary key autoincrement,
  kind text not null,
  card_key text references cards (key),
  payload text not null default '{}',
  requested_at integer not null,
  claimed_at integer,
  handled_at integer,
  outcome text
);
create index requests_open_idx on requests (kind, claimed_at);

-- One dispatch per card round. `dispatch_key` is the identity of the attempt, so a retried dispatch cannot run
-- twice, and `active_slot` keeps one live execution per slot.
create table executions (
  id text primary key,
  dispatch_key text not null unique,
  card_key text not null references cards (key),
  slot text not null,
  candidate text not null,
  status text not null default 'running' check (status in ('running', 'accepted', 'failed', 'cancelled')),
  attempt integer not null default 1 check (attempt >= 1),
  round integer not null default 1 check (round >= 1),
  started_at integer not null,
  finished_at integer,
  reason text not null default ''
);
create unique index executions_active_slot_idx on executions (slot) where status = 'running';
create index executions_card_idx on executions (card_key, round, attempt);

-- Artifacts are written once: the triggers below refuse update and delete, so a digest cannot drift.
create table artifacts (
  id text primary key,
  card_key text not null references cards (key),
  execution_id text references executions (id),
  kind text not null,
  sha256 text not null,
  size integer not null check (size >= 0),
  data blob not null,
  created_at integer not null
);
create index artifacts_card_idx on artifacts (card_key, kind);
create trigger artifacts_no_update before update on artifacts
begin
  select raise(abort, 'artifacts are immutable');
end;
create trigger artifacts_no_delete before delete on artifacts
begin
  select raise(abort, 'artifacts are immutable');
end;

-- A receipt is the proof of one execution; it is written once per execution.
create table receipts (
  id text primary key,
  execution_id text not null unique references executions (id),
  card_key text not null references cards (key),
  status text not null,
  payload text not null,
  created_at integer not null
);

create table scores (
  id integer primary key autoincrement,
  execution_id text not null references executions (id),
  category text not null,
  score integer not null,
  evidence text not null,
  created_at integer not null,
  unique (execution_id, category)
);

-- A selection is the decision of one round: who won, why, and the digests the decision was made from.
create table selections (
  id text primary key,
  card_key text not null references cards (key),
  round integer not null check (round >= 1),
  winner_execution text references executions (id),
  reason text not null,
  digests text not null default '{}',
  created_at integer not null,
  unique (card_key, round)
);

-- The outbox carries side effects that must happen once per operation key.
create table outbox (
  id integer primary key autoincrement,
  operation_key text not null unique,
  kind text not null,
  payload text not null,
  state text not null default 'pending' check (state in ('pending', 'done')),
  created_at integer not null,
  attempts integer not null default 0,
  done_at integer
);
create index outbox_pending_idx on outbox (state, created_at);

create table quotas (
  harness text primary key,
  expires_at integer not null,
  reason text not null,
  seen_at integer not null
);

create table problems (
  id integer primary key autoincrement,
  card_key text,
  execution_id text,
  kind text not null,
  signature text not null,
  summary text not null,
  happened_at integer not null
);
create index problems_signature_idx on problems (signature);
