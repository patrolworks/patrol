import type { SQL } from "bun";

export type Migration = { version: number; sql: string };
export async function migrate(sql: SQL, files: readonly Migration[]): Promise<number> {
  for (let i = 0; i < files.length; i++) {
    const item = files[i];
    const previous = files[i - 1];
    if (
      !item ||
      !Number.isSafeInteger(item.version) ||
      item.version < 1 ||
      (previous && item.version <= previous.version)
    )
      throw new Error("Migration files are out of order");
  }
  const connection = await sql.reserve();
  try {
    await connection`select pg_advisory_lock(hashtext('patrol.schema_migrations'))`;
    await connection`create table if not exists schema_migrations (version integer primary key, applied_at timestamptz not null default now())`;
    const rows = (await connection`select version from schema_migrations order by version`) as { version: number }[];
    const applied = rows.map((row) => Number(row.version));
    if (applied.some((version, i) => files[i]?.version !== version))
      throw new Error("Migration history is out of order");
    for (const file of files.slice(applied.length))
      await connection.begin(async (tx) => {
        await tx.unsafe(file.sql);
        await tx`insert into schema_migrations(version) values (${file.version})`;
      });
    return files.length - applied.length;
  } finally {
    try {
      await connection`select pg_advisory_unlock(hashtext('patrol.schema_migrations'))`;
    } finally {
      connection.release();
    }
  }
}
