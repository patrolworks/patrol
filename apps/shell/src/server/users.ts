import type { SQL } from "bun";

export type User = { id: number; username: string; role: "viewer" | "operator"; disabled: boolean };
type UserRow = User & { password_hash: string };
const dummyHash = Bun.password.hash(crypto.randomUUID(), { algorithm: "argon2id" });
const hash = (password: string) => Bun.password.hash(password, { algorithm: "argon2id" });
function passwordValid(password: string) {
  if (password.length < 8) throw new Error("password must have at least 8 characters");
  if (password.length > 4096) throw new Error("password must have at most 4096 characters");
}
export async function addUser(
  db: SQL,
  input: { username: string; password: string; role: "viewer" | "operator" },
): Promise<void> {
  if (!/^[a-z0-9._-]{3,32}$/.test(input.username)) throw new Error("invalid username");
  if (input.role !== "viewer" && input.role !== "operator") throw new Error("invalid role");
  passwordValid(input.password);
  const encoded = await hash(input.password);
  await db`insert into users(username,password_hash,role) values (${input.username},${encoded},${input.role})`;
}
export async function setPassword(db: SQL, username: string, password: string): Promise<void> {
  passwordValid(password);
  const encoded = await hash(password);
  await db.begin(async (tx) => {
    const rows = await tx`update users set password_hash=${encoded} where username=${username} returning id`;
    const [user] = rows;
    if (!user) throw new Error("user not found");
    await tx`delete from sessions where user_id=${user.id}`;
  });
}
export async function setDisabled(db: SQL, username: string, disabled: boolean): Promise<void> {
  await db.begin(async (tx) => {
    const rows = await tx`update users set disabled=${disabled} where username=${username} returning id`;
    const [user] = rows;
    if (!user) throw new Error("user not found");
    if (disabled) await tx`delete from sessions where user_id=${user.id}`;
  });
}
export async function listUsers(
  db: SQL,
): Promise<{ username: string; role: "viewer" | "operator"; disabled: boolean }[]> {
  return (await db`select username,role,disabled from users order by username`) as {
    username: string;
    role: "viewer" | "operator";
    disabled: boolean;
  }[];
}
export async function verifyCredentials(
  db: SQL,
  username: string,
  password: string,
): Promise<{ user: User; hash: string } | null> {
  const rows = await db`select id,username,password_hash,role,disabled from users where username=${username}`;
  const row = rows[0] as UserRow | undefined;
  const matches = await Bun.password.verify(password, row?.password_hash ?? (await dummyHash));
  return row && matches && !row.disabled
    ? { user: { id: Number(row.id), username: row.username, role: row.role, disabled: false }, hash: row.password_hash }
    : null;
}
export async function verifyLogin(db: SQL, username: string, password: string): Promise<User | null> {
  return (await verifyCredentials(db, username, password))?.user ?? null;
}
/** Inside a transaction: the account is still enabled and still has the password that was verified. */
export async function stillCurrent(tx: SQL, userId: number, hash: string): Promise<boolean> {
  return (
    (await tx`select 1 from users where id=${userId} and password_hash=${hash} and disabled=false for share`).length > 0
  );
}
