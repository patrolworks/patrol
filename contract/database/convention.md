# Database convention

Use PostgreSQL 17 and Bun `SQL`. Each module owns one database and role. Apply numbered migrations through the shared
runner: `schema_migrations` records versions, an advisory lock serializes runners, and each file is committed separately.
The runner rejects out-of-order history and has no reverse migrations.

Names use snake_case: plural tables, singular columns and foreign keys named for the referenced entity plus `_id`.
Each table has `created_at timestamptz`, and its primary key is `id bigint generated always as identity`, except for a
contract-defined stable text identifier. Use `timestamptz` for instants, `boolean`, `jsonb`, and `text` with a check for
closed sets (columns named `status`, `role` or `state` must have one; a free-form label such as `kind` does not). Indexes are `<table>_<columns>_idx`; unique constraints are `<table>_<columns>_key`.

Tests call `testDatabase()` using the administrative `PATROL_TEST_POSTGRES_URL` of a disposable PostgreSQL 17 server.
Call `drop()` in a `finally` block. Never point this variable at a database that contains valuable data.
