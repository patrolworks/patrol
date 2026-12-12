import { StringDecoder } from "node:string_decoder";
import { defaultPaths } from "./main.ts";
import { openShellDb } from "./server/db.ts";
import { loadShellSecrets } from "./server/secrets.ts";
import { addUser, listUsers, setDisabled, setPassword } from "./server/users.ts";

async function passwordFromInput(): Promise<string> {
  if (!process.stdin.isTTY) return (await Bun.stdin.text()).replace(/\r?\n$/, "");
  process.stderr.write("Password: ");
  return new Promise((resolve, reject) => {
    const input = process.stdin;
    const decoder = new StringDecoder("utf8");
    let value = "";
    const finish = (error?: Error) => {
      input.off("data", onData);
      input.setRawMode(false);
      input.pause();
      process.stderr.write("\n");
      if (error) reject(error);
      else resolve(value);
    };
    const onData = (chunk: Buffer) => {
      for (const char of decoder.write(chunk)) {
        if (char === "\u0003") {
          finish(new Error("input cancelled"));
          return;
        }
        if (char === "\r" || char === "\n") {
          finish();
          return;
        }
        if (char === "\u007f" || char === "\b") value = Array.from(value).slice(0, -1).join("");
        else if (char >= " ") value += char;
      }
    };
    input.setRawMode(true);
    input.on("data", onData);
    input.resume();
  });
}

async function main(args: string[]): Promise<void> {
  const [group, command, username, role, ...extra] = args;
  if (group !== "user" || extra.length || !command || !["add", "passwd", "disable", "enable", "list"].includes(command))
    throw new Error("usage: user add|passwd|disable|enable|list");
  if (command === "list" ? username !== undefined : !username) throw new Error("invalid arguments");
  if (command === "add" ? role !== "viewer" && role !== "operator" : role !== undefined)
    throw new Error("invalid arguments");
  const secrets = loadShellSecrets(defaultPaths().secrets);
  if (!secrets.PATROL_SHELL_DATABASE_URL) throw new Error("Shell database URL is missing");
  const db = await openShellDb(secrets.PATROL_SHELL_DATABASE_URL);
  try {
    if (command === "list")
      for (const user of await listUsers(db))
        process.stdout.write(`${user.username}\t${user.role}\t${user.disabled ? "disabled" : "enabled"}\n`);
    else if (command === "add")
      await addUser(db, {
        username: username as string,
        password: await passwordFromInput(),
        role: role as "viewer" | "operator",
      });
    else if (command === "passwd") await setPassword(db, username as string, await passwordFromInput());
    else await setDisabled(db, username as string, command === "disable");
  } finally {
    await db.end();
  }
}

if (import.meta.main)
  main(process.argv.slice(2)).catch(() => {
    process.stderr.write("command failed\n");
    process.exitCode = 1;
  });
