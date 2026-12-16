-- Patrol store initial schema (version 1). Frozen once merged: add new columns/tables in 0002+.
-- All timestamps are caller-injected INTEGER epoch milliseconds (UTC); no SQLite clock functions.
-- All identifiers are caller-provided TEXT; payloads are opaque TEXT unless typed/BLOB below.

CREATE TABLE cards (
  id TEXT NOT NULL PRIMARY KEY,
  repo TEXT NOT NULL,
  key TEXT NOT NULL CHECK (trim(key) <> '' AND key = trim(key)),
  parent_id TEXT NULL REFERENCES cards (id) ON DELETE RESTRICT,
  kind TEXT NOT NULL CHECK (kind IN ('wave', 'card')),
  title TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN (
    'backlog', 'running', 'awaiting-approval', 'blocked', 'ready',
    'deploying', 'done', 'stopped', 'discarded'
  )),
  stage TEXT NULL CHECK (stage IS NULL OR stage IN (
    'spec', 'spec-review', 'plan', 'plan-review', 'build', 'build-review'
  )),
  attempt INTEGER NULL CHECK (attempt IS NULL OR attempt >= 0),
  workflow TEXT NULL,
  version INTEGER NOT NULL CHECK (version >= 0),
  payload TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (repo, key),
  CHECK (kind <> 'wave' OR parent_id IS NULL),
  CHECK (parent_id IS NULL OR parent_id <> id),
  CHECK (parent_id IS NOT NULL OR instr(key, '.') = 0)
) STRICT;

CREATE INDEX cards_parent_idx ON cards (repo, parent_id);
CREATE INDEX cards_state_idx ON cards (repo, state);
CREATE INDEX cards_updated_idx ON cards (repo, updated_at);

CREATE TRIGGER cards_hierarchy_insert BEFORE INSERT ON cards
BEGIN
  SELECT RAISE(ABORT, 'cards: parent must exist')
    WHERE NEW.parent_id IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM cards WHERE id = NEW.parent_id);
  SELECT RAISE(ABORT, 'cards: parent repo must match')
    WHERE NEW.parent_id IS NOT NULL
      AND EXISTS (
        SELECT 1 FROM cards
         WHERE id = NEW.parent_id AND repo <> NEW.repo
      );
  SELECT RAISE(ABORT, 'cards: child key must use parent prefix')
    WHERE NEW.parent_id IS NOT NULL
      AND EXISTS (
        SELECT 1 FROM cards
         WHERE id = NEW.parent_id
           AND (
             length(NEW.key) <= length(key) + 1
             OR substr(NEW.key, 1, length(key) + 1) <> key || '.'
           )
      );
  SELECT RAISE(ABORT, 'cards: child key suffix must not contain a dot')
    WHERE NEW.parent_id IS NOT NULL
      AND EXISTS (
        SELECT 1 FROM cards
         WHERE id = NEW.parent_id
           AND instr(substr(NEW.key, length(key) + 2), '.') > 0
      );
END;

CREATE TRIGGER cards_identity_immutable BEFORE UPDATE ON cards
BEGIN
  SELECT RAISE(ABORT, 'cards: id, repo, key, parent_id and kind are immutable')
    WHERE NEW.id IS NOT OLD.id
       OR NEW.repo IS NOT OLD.repo
       OR NEW.key IS NOT OLD.key
       OR NEW.parent_id IS NOT OLD.parent_id
       OR NEW.kind IS NOT OLD.kind;
END;

CREATE TABLE requests (
  id TEXT NOT NULL PRIMARY KEY,
  actor_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  card_id TEXT NULL REFERENCES cards (id) ON DELETE RESTRICT,
  action TEXT NOT NULL,
  expected_version INTEGER NULL CHECK (expected_version IS NULL OR expected_version >= 0),
  payload TEXT NOT NULL,
  result TEXT NULL,
  status TEXT NOT NULL,
  origin TEXT NOT NULL CHECK (origin IN ('web', 'cli', 'system')),
  created_at INTEGER NOT NULL,
  completed_at INTEGER NULL,
  UNIQUE (actor_id, request_id)
) STRICT;

CREATE INDEX requests_card_idx ON requests (card_id, created_at);

CREATE TABLE executions (
  id TEXT NOT NULL PRIMARY KEY,
  card_id TEXT NOT NULL REFERENCES cards (id) ON DELETE RESTRICT,
  stage TEXT NOT NULL CHECK (stage IN (
    'spec', 'spec-review', 'plan', 'plan-review', 'build', 'build-review'
  )),
  slot TEXT NOT NULL,
  harness TEXT NOT NULL,
  model TEXT NOT NULL,
  attempt INTEGER NOT NULL CHECK (attempt >= 0),
  infra_retry INTEGER NOT NULL CHECK (infra_retry >= 0),
  result_status TEXT NULL,
  candidate_sha TEXT NULL,
  state TEXT NOT NULL CHECK (state IN (
    'intent', 'creating', 'provisioning', 'running', 'collecting',
    'accepted', 'failed', 'cancelled', 'uncertain'
  )),
  dispatch_key TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE UNIQUE INDEX executions_active_slot_idx
  ON executions (card_id, stage, attempt, slot)
  WHERE state NOT IN ('accepted', 'failed', 'cancelled');
CREATE INDEX executions_card_idx ON executions (card_id, created_at);

CREATE TABLE artifacts (
  id TEXT NOT NULL PRIMARY KEY,
  execution_id TEXT NULL REFERENCES executions (id) ON DELETE RESTRICT,
  card_id TEXT NOT NULL REFERENCES cards (id) ON DELETE RESTRICT,
  kind TEXT NOT NULL,
  digest TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL CHECK (size >= 0 AND size = length(content)),
  content BLOB NOT NULL CHECK (length(content) <= 1048576),
  metadata TEXT NOT NULL,
  created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX artifacts_card_idx ON artifacts (card_id, kind);
CREATE INDEX artifacts_execution_idx ON artifacts (execution_id);
CREATE TRIGGER artifacts_no_update BEFORE UPDATE ON artifacts
BEGIN
  SELECT RAISE(ABORT, 'artifacts are immutable');
END;
CREATE TRIGGER artifacts_no_delete BEFORE DELETE ON artifacts
BEGIN
  SELECT RAISE(ABORT, 'artifacts are immutable');
END;

CREATE TABLE receipts (
  id TEXT NOT NULL PRIMARY KEY,
  execution_id TEXT NOT NULL UNIQUE REFERENCES executions (id) ON DELETE RESTRICT,
  card_id TEXT NOT NULL REFERENCES cards (id) ON DELETE RESTRICT,
  status TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX receipts_card_idx ON receipts (card_id, created_at);

CREATE TABLE scores (
  id TEXT NOT NULL PRIMARY KEY,
  execution_id TEXT NOT NULL REFERENCES executions (id) ON DELETE RESTRICT,
  card_id TEXT NOT NULL REFERENCES cards (id) ON DELETE RESTRICT,
  category TEXT NOT NULL,
  score INTEGER NOT NULL,
  evidence TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (execution_id, category)
) STRICT;

CREATE INDEX scores_card_idx ON scores (card_id, created_at);

CREATE TABLE problems (
  id TEXT NOT NULL PRIMARY KEY,
  card_id TEXT NULL REFERENCES cards (id) ON DELETE RESTRICT,
  execution_id TEXT NULL REFERENCES executions (id) ON DELETE RESTRICT,
  kind TEXT NOT NULL,
  signature TEXT NOT NULL,
  summary TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX problems_signature_idx ON problems (signature, created_at);
CREATE INDEX problems_card_idx ON problems (card_id);

CREATE TABLE quotas (
  id TEXT NOT NULL PRIMARY KEY,
  harness TEXT NOT NULL,
  period_start INTEGER NOT NULL,
  period_end INTEGER NULL,
  reason TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (harness, period_start)
) STRICT;

CREATE TABLE quota_holds (
  id TEXT NOT NULL PRIMARY KEY,
  card_id TEXT NOT NULL REFERENCES cards (id) ON DELETE RESTRICT,
  stage TEXT NOT NULL CHECK (stage IN (
    'spec', 'spec-review', 'plan', 'plan-review', 'build', 'build-review'
  )),
  attempt INTEGER NOT NULL CHECK (attempt >= 0),
  slot TEXT NOT NULL,
  harness TEXT NOT NULL,
  infra_retry INTEGER NOT NULL CHECK (infra_retry >= 0),
  reason TEXT NOT NULL,
  until INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  released_at INTEGER NULL
) STRICT;

CREATE UNIQUE INDEX quota_holds_active_idx
  ON quota_holds (card_id, stage, attempt, slot, infra_retry)
  WHERE released_at IS NULL;

CREATE TABLE quota_closures (
  id TEXT NOT NULL PRIMARY KEY,
  card_id TEXT NOT NULL REFERENCES cards (id) ON DELETE RESTRICT,
  stage TEXT NOT NULL CHECK (stage IN (
    'spec', 'spec-review', 'plan', 'plan-review', 'build', 'build-review'
  )),
  attempt INTEGER NOT NULL CHECK (attempt >= 0),
  slot TEXT NOT NULL,
  harness TEXT NOT NULL,
  infra_retry INTEGER NOT NULL CHECK (infra_retry >= 0),
  reason TEXT NOT NULL,
  until INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (card_id, stage, attempt, slot, infra_retry)
) STRICT;

CREATE TABLE selections (
  id TEXT NOT NULL PRIMARY KEY,
  card_id TEXT NOT NULL REFERENCES cards (id) ON DELETE RESTRICT,
  actor_id TEXT NOT NULL,
  initiator_id TEXT NOT NULL,
  approver_id TEXT NULL,
  revision TEXT NOT NULL,
  revision_sha256 TEXT NOT NULL,
  digest TEXT NOT NULL,
  self_approved INTEGER NULL CHECK (self_approved IS NULL OR self_approved IN (0, 1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX selections_card_idx ON selections (card_id, created_at);

CREATE TABLE approvals (
  id TEXT NOT NULL PRIMARY KEY,
  selection_id TEXT NOT NULL REFERENCES selections (id) ON DELETE RESTRICT,
  card_id TEXT NOT NULL REFERENCES cards (id) ON DELETE RESTRICT,
  revision TEXT NOT NULL,
  revision_sha256 TEXT NOT NULL,
  digest TEXT NOT NULL,
  initiator_id TEXT NOT NULL,
  approver_id TEXT NOT NULL,
  self_approved INTEGER NOT NULL CHECK (self_approved IN (0, 1)),
  created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX approvals_selection_idx ON approvals (selection_id);
CREATE INDEX approvals_card_idx ON approvals (card_id, created_at);

CREATE TABLE outbox (
  id TEXT NOT NULL PRIMARY KEY,
  dispatch_key TEXT NOT NULL UNIQUE,
  effect_type TEXT NOT NULL,
  payload TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'claimed', 'done', 'uncertain')),
  claim_id TEXT NULL,
  claimed_at INTEGER NULL,
  lease_until INTEGER NULL,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  result TEXT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX outbox_status_idx ON outbox (status, created_at);

CREATE TABLE users (
  id TEXT NOT NULL PRIMARY KEY,
  username TEXT NOT NULL COLLATE NOCASE UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
  disabled_at INTEGER NULL,
  created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE sessions (
  id TEXT NOT NULL PRIMARY KEY,
  session_hash TEXT NOT NULL UNIQUE CHECK (
    length(session_hash) = 64 AND session_hash NOT GLOB '*[^0-9a-f]*'
  ),
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER NULL
) STRICT;

CREATE INDEX sessions_user_idx ON sessions (user_id, expires_at);

CREATE TABLE tokens (
  id TEXT NOT NULL PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE CHECK (
    length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'
  ),
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
  label TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NULL,
  revoked_at INTEGER NULL,
  last_used_at INTEGER NULL
) STRICT;

CREATE INDEX tokens_user_idx ON tokens (user_id, expires_at);

CREATE TABLE audit_log (
  id TEXT NOT NULL PRIMARY KEY,
  actor_id TEXT NOT NULL,
  actor_kind TEXT NOT NULL,
  session_or_token_id TEXT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NULL,
  repo TEXT NULL,
  card_version INTEGER NULL,
  request_id TEXT NULL,
  result TEXT NOT NULL,
  reason TEXT NULL CHECK (reason IS NULL OR length(CAST(reason AS BLOB)) <= 500),
  origin TEXT NOT NULL CHECK (origin IN ('web', 'cli', 'system')),
  created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX audit_log_created_idx ON audit_log (created_at, id);
CREATE INDEX audit_log_actor_idx ON audit_log (actor_id, created_at);
CREATE INDEX audit_log_target_idx ON audit_log (target_type, target_id, created_at);
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;
