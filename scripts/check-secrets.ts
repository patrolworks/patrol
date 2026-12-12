import { readFile } from "node:fs/promises";

/** Credential shapes that must never reach the repository, built in pieces so this file does not match itself. */
const patterns = [
  new RegExp(["-----BEGIN ", "(?:RSA |EC |OPENSSH )?PRIVATE KEY-----"].join("")),
  new RegExp(["gh", "p_[A-Za-z0-9]{36}"].join("")),
  new RegExp(["AK", "IA[0-9A-Z]{16}"].join("")),
];
const secretFile = /(?:^|\/)[^/]*secrets\.env$|\.(?:pem|key)$/;
const assignment = /\bPATROL_[A-Z0-9_]*(?:TOKEN|PASSWORD)\s*=\s*([^\s\\]+)/g;
const databaseUrl = /\bPATROL_[A-Z0-9_]*DATABASE_URL\s*=\s*([^\s\\]+)/g;
/** A value is not a credential if it is a placeholder or too short to be one. */
const placeholder = /^(?:<[^>]*>|\$\{[^}]*\}|\$[A-Z_]+|["']?(?:changeme|example|password|secret|xxx+|\.\.\.)["']?)$/i;

const isPlaceholder = (value: string) => value.length < 8 || placeholder.test(value);

function carriesCredential(content: string): boolean {
  for (const match of content.matchAll(assignment)) {
    if (!isPlaceholder(match[1] ?? "")) return true;
  }
  for (const match of content.matchAll(databaseUrl)) {
    const password = /^[a-z]+:\/\/[^:@/\s]+:([^@/\s]+)@/i.exec(match[1] ?? "")?.[1];
    if (password !== undefined && !isPlaceholder(password)) return true;
  }
  return false;
}

/** The paths that look like they hold a credential, without ever returning what they hold. */
export function findSecrets(files: { path: string; content: string }[]): string[] {
  return files
    .filter(
      ({ path, content }) =>
        secretFile.test(path) || patterns.some((pattern) => pattern.test(content)) || carriesCredential(content),
    )
    .map(({ path }) => path);
}

if (import.meta.main) {
  const listed = Bun.spawnSync(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"]);
  if (listed.exitCode !== 0) throw new Error("Unable to enumerate repository files");
  const files: { path: string; content: string }[] = [];
  for (const path of listed.stdout.toString().split("\0").filter(Boolean)) {
    if (path === "bun.lock" || path.endsWith(".png") || path.endsWith(".woff2")) continue;
    files.push({ path, content: await readFile(path, "utf8").catch(() => "") });
  }
  const matches = findSecrets(files);
  if (matches.length) throw new Error(`Possible credentials in: ${matches.join(", ")}`);
  console.log("Secret scan passed");
}
