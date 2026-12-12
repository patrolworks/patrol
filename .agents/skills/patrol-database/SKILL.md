---
name: patrol-database
description: >
  Change the database the way a patrol-family project does: the tenant key
  in the primary key when the repository isolates a tenant, schema next to
  the store that owns it, and a forward-only checksummed migration. Use when
  adding a table, column, trigger, foreign key, or migration, rehearsing a
  database upgrade, or storing money or timestamps.
metadata:
  author: patrolworks
  version: "2.0"
---

# Database contract

Every module keeps its state in PostgreSQL 17, one database and one role each,
named by `PATROL_<ID>_DATABASE_URL`. The repository owns one numbered
`0001_init.sql` as its schema; there is no ORM and no catalog to keep in step
with it.

## Migrations, from the first release

Every store with a schema has numbered migrations before anything is
installed. The runner applies numbered files, records each filename and its
SHA-256, checks them before applying, and applies the pending ones in order,
in one transaction where the engine has one. `CREATE ... IF NOT EXISTS` run
at startup is not a migration: it creates, and it never changes what exists.
Two processes starting together apply once. A database newer than the code
is left as it is.

## An analytical store

Append-heavy events that are queried in aggregate (telemetry, usage) may
live in a columnar store, recorded by an ADR. It is never the source of
truth for access, money owed, or anything edited in place. Its ADR states:

- the key that makes a resend replace instead of count twice, and that reads
  apply it;
- how long data is kept, or that it is kept for ever;
- whether it is backed up, and what is lost if its volume is;
- migrations as above, with each file safe to run again, because the engine
  may have no transaction.

## Tenant key

This section applies when the repository isolates a tenant. A single-writer
store whose ADR records no tenant does not gain a tenant column.

Every business table carries the tenant key in its primary key and a foreign
key to the tenant table. The column uses the repository's word for the tenant.

A foreign key that points at another business row carries the same tenant
key, so a row cannot point into another tenant. A table references its own
module's tables or a dependency's, imported from that module's `/db`.

A fitness test fails when a business table omits the key. The exceptions,
named in that test, are the tenant table itself, a table keyed by a
provider's id (the tenant is still a foreign key), and a row meant to
outlive its tenant. Do not drop the key because a join is inconvenient.

## Where the schema lives

The store the repository already uses defines the tables. In the manifest
layout that is the owning module's `src/db/schema.ts`. A repository with no
modules keeps the schema in the host store. Prefer `CHECK` for row-local
rules and `UNIQUE`, `FOREIGN KEY`, or `EXCLUDE` for cross-row rules they can
express. In the manifest layout, put trigger SQL in `src/db/triggers.sql`,
with `--> statement-breakpoint` between statements. A module that needs no
trigger still has the file:

```sql
-- <module>: trigger-enforced invariants. None so far.
```

If an invariant needs a trigger, name the transaction or locking behavior
that keeps it valid across concurrent writes. Test the competing writes with
separate connections against the real database.

## Change procedure

1. Edit the schema or the trigger SQL the repository already uses.
2. Write the next numbered migration the way the repository already does it. Where it has a generator (a
   `db:migration` script), run it with `--name <change>`; SQL-only changes add `--custom`. Where the SQL files are
   written by hand, add the next number under `migrations/`. Do not introduce a generator to follow this step.
3. Append the trigger SQL the new migration needs.
4. Commit the SQL and any metadata the generator keeps together.
5. When SQL, a trigger, a role, or a migration changed, run the repository's integration command if it has one, and `check` otherwise. Verify a clean install and an upgrade from the previous supported schema with representative data.

A released migration is never edited, including the first file. Change the
schema by adding the next file. Where the runner records checksums, the gate
fails when a recorded checksum changes. Do not rewrite a migration that has
been applied anywhere, even when the runner has no checksum yet.

The target is two roles: a migration role owns the schema, and the runtime
role does not. Splitting roles on a running installation needs the owner's
authorization. Do not split them in passing.

No vendor-specific SQL and no helper schema of a hosted provider. TLS
verification is on outside local development.

## Column types

| Value | In the database | On the wire |
| --- | --- | --- |
| Instant | `timestamptz` | ISO 8601 UTC string |
| Calendar day | `date` or a `YYYY-MM-DD` string column | `YYYY-MM-DD` |
| Money | integer in the minor unit, with an explicit currency | decimal string |
| Identity | UUID generated at the edge (client or server) | string |
| Dedup key from outside | its own column | string |

There is no floating-point path for money. A singleton uses a fixed,
documented id. Shipped catalog content uses a stable kebab-case slug. An
ADR may record one instant stored as epoch milliseconds when the order is
the client clock and a revision.

`jsonb` is for a payload the server does not filter, join, or constrain.
A column the server queries is a column.

A list that can grow is read by cursor. A feed clients consume
incrementally carries a monotonic change sequence. Soft deletion exists
only where a sync client needs tombstones. Everywhere else a row is deleted
or reversed, and an audit event keeps the history.

## Names

A table is plural snake_case and says what a row is. Qualify a noun that
two modules could both own (`note_tags`, `file_tags`). Name a pair by
direction when the domain has one.

## Gotchas

- Do not store a status that is the consequence of other rows.
- An index or a constraint that encodes a business rule belongs next to the table that owns the rule, in that module's migration.
- `teardown` and `restore` of a prefix marked production refuse to run unless the operator passes the production flag and types the prefix. Do not weaken that guard.
