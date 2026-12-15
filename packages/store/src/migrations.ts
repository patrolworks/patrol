import type { Database } from "bun:sqlite";
import type { Stage } from "../../contracts/src/index.ts";
import {
  CARD_COLUMNS,
  CARD_STATES,
  type CardColumn,
  type CardState,
  columnOf,
  isCardState,
} from "../../kernel/src/commands.ts";
import { StoreError } from "./errors.ts";
import init from "./migrations/0001_init.sql" with { type: "text" };
import cardStateStage from "./migrations/0002_card_state_stage.sql" with { type: "text" };

export interface Migration {
  version: number;
  name: string;
  sql: string;
  /** Explicit flag for table-rebuild migrations: foreign_keys must be off outside the transaction. */
  rebuild?: boolean;
  /** Deterministic data step run after `sql` inside the same transaction (used by rebuild migrations). */
  data?: (database: Database) => void;
}

const PRIOR_STATES = new Set<string>([...CARD_STATES, "idle"]);
const PRIOR_COLUMNS = new Set<string>(CARD_COLUMNS);
const IDLE_STATE_BY_COLUMN: Readonly<Record<string, CardState>> = {
  backlog: "backlog",
  ready: "ready",
  running: "running",
  review: "awaiting-approval",
  done: "done",
  blocked: "blocked",
  discarded: "discarded",
};

interface PriorCard {
  key: string;
  repo: string;
  title: string;
  description: string;
  column_name: string;
  state: string;
  workflow: string;
  generation: number;
  created_at: number;
  updated_at: number;
}

interface PriorExecution {
  card_key: string;
  dispatch_key: string;
}

function priorStageOf(database: Database): Map<string, Stage | null> {
  const executions = database
    .query("select card_key, dispatch_key from executions")
    .all() as PriorExecution[];
  const stagesByCard = new Map<string, Set<"spec" | "spec-review">>();
  for (const execution of executions) {
    const parts = execution.dispatch_key.split("/");
    const stage = parts[parts.length - 3];
    if (stage !== "spec" && stage !== "spec-review") {
      throw new StoreError(
        "migration",
        `migration 0002_card_state_stage failed: execution ${JSON.stringify(execution.dispatch_key)} for card ${JSON.stringify(execution.card_key)} has unsupported stage ${JSON.stringify(stage)}`,
      );
    }
    let stages = stagesByCard.get(execution.card_key);
    if (stages === undefined) {
      stages = new Set();
      stagesByCard.set(execution.card_key, stages);
    }
    stages.add(stage);
  }
  const result = new Map<string, Stage | null>();
  for (const [cardKey, stages] of stagesByCard) {
    result.set(cardKey, stages.has("spec-review") ? "spec-review" : "spec");
  }
  return result;
}

function migrateCardStateStage(database: Database): void {
  const priorCards = database
    .query(
      "select key, repo, title, description, column_name, state, workflow, generation, created_at, updated_at from cards",
    )
    .all() as PriorCard[];
  const stageByCard = priorStageOf(database);
  const insert = database.query(
    `insert into cards_new
      (key, repo, title, description, column_name, state, stage, workflow, generation, created_at, updated_at)
     values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  for (const card of priorCards) {
    if (!PRIOR_COLUMNS.has(card.column_name)) {
      throw new StoreError(
        "migration",
        `migration 0002_card_state_stage failed: card ${JSON.stringify(card.key)} has invalid column ${JSON.stringify(card.column_name)}`,
      );
    }
    if (!PRIOR_STATES.has(card.state)) {
      throw new StoreError(
        "migration",
        `migration 0002_card_state_stage failed: card ${JSON.stringify(card.key)} has unsupported state ${JSON.stringify(card.state)}`,
      );
    }
    let state: CardState;
    if (card.state === "idle") {
      const derived = IDLE_STATE_BY_COLUMN[card.column_name];
      if (derived === undefined) {
        throw new StoreError(
          "migration",
          `migration 0002_card_state_stage failed: card ${JSON.stringify(card.key)} has invalid column ${JSON.stringify(card.column_name)}`,
        );
      }
      state = derived;
    } else {
      if (!isCardState(card.state)) {
        throw new StoreError(
          "migration",
          `migration 0002_card_state_stage failed: card ${JSON.stringify(card.key)} has unsupported state ${JSON.stringify(card.state)}`,
        );
      }
      state = card.state;
    }
    const column: CardColumn = columnOf(state);
    const stage = stageByCard.get(card.key) ?? null;
    insert.run(
      card.key,
      card.repo,
      card.title,
      card.description,
      column,
      state,
      stage,
      card.workflow,
      card.generation,
      card.created_at,
      card.updated_at,
    );
  }
  database.exec(`
    drop table cards;
    alter table cards_new rename to cards;
    create index cards_board_idx on cards (column_name, updated_at);
  `);
}

/** Numbered, ordered and applied once. Adding one is a new file plus a new entry here. */
export const MIGRATIONS: readonly Migration[] = [
  { version: 1, name: "0001_init", sql: init },
  {
    version: 2,
    name: "0002_card_state_stage",
    sql: cardStateStage,
    rebuild: true,
    data: migrateCardStateStage,
  },
];

function migrationFailure(migration: Migration, error: unknown): StoreError {
  if (error instanceof StoreError && error.code === "migration") return error;
  const reason = error instanceof Error ? error.message : "migration failed";
  return new StoreError("migration", `migration ${migration.name} failed: ${reason}`);
}

function insertApplied(database: Database, migration: Migration, now: number): void {
  database
    .query("insert into schema_migrations (version, name, applied_at) values (?, ?, ?)")
    .run(migration.version, migration.name, now);
}

function applyRebuildMigration(database: Database, migration: Migration, now: number): void {
  database.exec("pragma foreign_keys = off");
  let failure: StoreError | null = null;
  let inTransaction = false;
  try {
    database.exec("begin immediate");
    inTransaction = true;
    database.exec(migration.sql);
    migration.data?.(database);
    const violations = database.query("pragma foreign_key_check").all();
    if (violations.length > 0) {
      throw new StoreError(
        "migration",
        `migration ${migration.name} failed: foreign_key_check reported ${violations.length} violation(s)`,
      );
    }
    insertApplied(database, migration, now);
    database.exec("commit");
    inTransaction = false;
  } catch (error) {
    if (inTransaction) {
      try {
        database.exec("rollback");
      } catch {
        // The transaction may already be closed by SQLite; the original failure is reported below.
      }
    }
    failure = migrationFailure(migration, error);
  } finally {
    try {
      database.exec("pragma foreign_keys = on");
      const row = database.query("pragma foreign_keys").get() as { foreign_keys: number } | null;
      if (row?.foreign_keys !== 1) {
        failure ??= new StoreError(
          "migration",
          `migration ${migration.name} failed: foreign_keys was not restored`,
        );
      }
    } catch (error) {
      failure ??= migrationFailure(migration, error);
    }
  }
  if (failure !== null) throw failure;
  const check = database.query("pragma foreign_keys").get() as { foreign_keys: number } | null;
  if (check?.foreign_keys !== 1) {
    throw new StoreError("migration", `migration ${migration.name} failed: foreign_keys is off`);
  }
}

export function applyMigrations(database: Database, now: number): void {
  database.exec(
    "create table if not exists schema_migrations (version integer primary key, name text not null, applied_at integer not null)",
  );
  const applied = new Set(
    (database.query("select version from schema_migrations").all() as { version: number }[]).map(
      (row) => row.version,
    ),
  );
  for (const migration of MIGRATIONS) {
    if (applied.has(migration.version)) continue;
    if (migration.rebuild === true) {
      applyRebuildMigration(database, migration, now);
      continue;
    }
    const run = database.transaction(() => {
      database.exec(migration.sql);
      if (migration.data !== undefined) migration.data(database);
      insertApplied(database, migration, now);
    });
    try {
      run.immediate();
    } catch (error) {
      throw migrationFailure(migration, error);
    }
  }
}

export function currentVersion(database: Database): number {
  const row = database.query("select max(version) as version from schema_migrations").get() as {
    version: number | null;
  } | null;
  return row?.version ?? 0;
}
