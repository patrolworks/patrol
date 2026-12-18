-- Patrol stream cursor migration (version 2): durable public card events and stream epoch.
-- 0001_initial.sql remains byte-for-byte frozen. No backfill is performed; head starts at 0.

CREATE TABLE card_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  card_id TEXT NOT NULL REFERENCES cards (id) ON DELETE RESTRICT,
  version INTEGER NOT NULL CHECK (version >= 0),
  cursor_id BLOB NOT NULL UNIQUE CHECK (length(cursor_id) = 16),
  visibility TEXT NOT NULL CHECK (visibility IN ('blind_public', 'public')),
  kind TEXT NOT NULL CHECK (kind IN ('state_transition', 'barrier', 'reveal', 'collective')),
  repo TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (card_id, version)
) STRICT;

CREATE INDEX card_events_repo_seq_idx ON card_events (repo, seq);

CREATE TABLE stream_epoch (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  epoch BLOB NOT NULL CHECK (length(epoch) = 16)
) STRICT;
