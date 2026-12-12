import type { SQL } from "bun";
export type ThrottleStatus = { blocked: boolean; retryAfter: number };
const WINDOW = 15 * 60;
export async function isBlocked(db: SQL, username: string, ip: string, now: number): Promise<ThrottleStatus> {
  const lower = new Date((now - WINDOW) * 1000);
  const upper = new Date(now * 1000);
  const rows =
    await db`select extract(epoch from min(attempt)) as earliest, count(*) as attempts from login_attempts, unnest(failure_history) attempt where username=${username} and ip=${ip} and attempt > ${lower} and attempt <= ${upper}`;
  const row = rows[0];
  const earliest = Number(row?.earliest);
  return row && Number(row.attempts) >= 5
    ? { blocked: true, retryAfter: Math.max(1, earliest + WINDOW - now) }
    : { blocked: false, retryAfter: 0 };
}
export async function recordFailure(db: SQL, username: string, ip: string, now: number): Promise<ThrottleStatus> {
  const date = new Date(now * 1000);
  const cutoff = new Date((now - WINDOW) * 1000);
  await db`insert into login_attempts(username,ip,failure_history) values (${username},${ip},array[${date}]::timestamptz[]) on conflict (username,ip) do update set failure_history = array(select attempt from unnest(login_attempts.failure_history) attempt where attempt > ${cutoff} and attempt <= ${date} order by attempt desc limit 4) || ${date}::timestamptz`;
  return isBlocked(db, username, ip, now);
}
export async function clearFailures(db: SQL, username: string, ip: string): Promise<void> {
  await db`delete from login_attempts where username=${username} and ip=${ip}`;
}
