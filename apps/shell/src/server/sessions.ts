import { createHash, randomBytes } from "node:crypto";
import type { SQL } from "bun";
import type { User } from "./users.ts";

export type Session = User;
const digest = (id: string) => createHash("sha256").update(id).digest("hex");
const ABSOLUTE = 12 * 60 * 60;
const IDLE = 2 * 60 * 60;
export async function createSession(db: SQL, userId: number, now: number): Promise<{ id: string }> {
  const id = randomBytes(32).toString("base64url");
  const date = new Date(now * 1000);
  const rows =
    await db`insert into sessions(id_hash,user_id,created_at,last_seen_at) select ${digest(id)},id,${date},${date} from users where id=${userId} and disabled=false returning id`;
  if (!rows.length) throw new Error("user unavailable");
  return { id };
}
export async function getSession(db: SQL, id: string, now: number): Promise<Session | null> {
  if (!/^[A-Za-z0-9_-]{43}$/.test(id)) return null;
  return await db.begin(async (tx) => {
    const rows =
      await tx`select users.id,users.username,users.role,users.disabled,sessions.created_at,sessions.last_seen_at from sessions join users on users.id=sessions.user_id where sessions.id_hash=${digest(id)} for update of sessions`;
    const row = rows[0];
    if (!row) return null;
    const created = new Date(row.created_at).getTime() / 1000;
    const last = new Date(row.last_seen_at).getTime() / 1000;
    if (row.disabled || now < created || now < last || now - created >= ABSOLUTE || now - last >= IDLE) {
      await tx`delete from sessions where id_hash=${digest(id)}`;
      return null;
    }
    await tx`update sessions set last_seen_at=${new Date(now * 1000)} where id_hash=${digest(id)}`;
    return { id: Number(row.id), username: String(row.username), role: row.role as User["role"], disabled: false };
  });
}
export async function destroySession(db: SQL, id: string): Promise<void> {
  await db`delete from sessions where id_hash=${digest(id)}`;
}
