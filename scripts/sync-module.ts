import {
  type Dirent,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmSync,
  type Stats,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";

const REPOSITORY = "https://github.com/patrolworks/patrol";
const SKILLS = ".agents/skills";
const CONTEXT_CONTRACT = "contract/contextpatrol";
/** The one redaction policy, in the same path in every module that holds a copy. */
const REDACT_CONTRACT = "contract/redact";

type ModuleConfig = {
  packageName: string;
  correlation?: string;
  contract?: { document: string; fixtures: string; version: string };
  contextContract?: string;
  redactContract?: string;
};

/** A directory every module carries a copy of, at the path the family standard gives it. */
type ManifestConfig = { dir: string; destination: string; files?: string[] };

/** The files every repository of the family takes from `tooling/`, and where each one lands. */
type ToolingConfig = {
  dir: string;
  /** The repository that owns the shared files: it receives their copies and nothing else. */
  self: { packageName: string };
  files: Record<string, string>;
};

export function sourceSnapshot(root: string): { revision: string; files: Map<string, Uint8Array> } {
  const revision = gitText(root, ["rev-parse", "HEAD"]);
  const archive = gitBytes(root, [
    "archive",
    revision,
    ".agents/skills",
    "contract",
    "tooling",
    "scripts/ci",
    "modules.json",
  ]);
  return { revision, files: readArchive(archive) };
}

export function moduleSnapshot(
  moduleName: string,
  checkout: string,
  revision: string,
  source: Map<string, Uint8Array>,
): { expected: Map<string, Uint8Array>; obsolete: Set<string> } {
  const registry = JSON.parse(decode(mustGet(source, "modules.json"))) as Record<string, unknown>;
  const tooling = registry.tooling as ToolingConfig | undefined;
  const manifest = registry.manifest as ManifestConfig | undefined;
  const database = registry.database as ManifestConfig | undefined;
  const runtime = registry.runtime as ManifestConfig | undefined;
  const configContract = registry.config as ManifestConfig | undefined;
  const ci = registry.ci as ManifestConfig | undefined;
  delete registry.release; // the release matrix is not a module
  delete registry.tooling; // the shared files are not a module either
  delete registry.database;
  delete registry.runtime;
  delete registry.config; // nor is the configuration contract
  delete registry.ci; // nor is the CI the family runs
  delete registry.manifest; // the manifest contract is not a module either
  const modules = registry as Record<string, ModuleConfig>;
  const packageJson = JSON.parse(readFileSync(lexicalJoin(checkout, "package.json"), "utf8")) as { name?: string };
  if (moduleName === "tooling") {
    // The repository that owns `tooling/` takes the copies of the shared files, and no lock.
    if (tooling === undefined) throw new Error("modules.json has no tooling entry");
    if (packageJson.name !== tooling.self.packageName) {
      throw new Error(`${checkout} is not the repository that owns tooling`);
    }
    return { expected: toolingFiles(source, tooling), obsolete: new Set<string>() };
  }
  const config = Object.hasOwn(modules, moduleName) ? modules[moduleName] : undefined;
  if (!config) {
    throw new Error(`unknown module '${moduleName}', choose from ${Object.keys(modules).join(", ")}`);
  }
  if (packageJson.name !== config.packageName) {
    throw new Error(`${checkout} does not match the package registered for ${moduleName}`);
  }
  if (config.correlation === undefined) {
    throw new Error(`${moduleName} has no correlation path in modules.json`);
  }

  const expected = new Map<string, Uint8Array>();
  for (const [path, data] of toolingFiles(source, tooling)) expected.set(path, data);
  for (const [path, data] of source) {
    if (isPatrolSkill(path)) expected.set(path, data);
  }
  expected.set(config.correlation, mustGet(source, "contract/correlation.md"));
  const managed = managedSkills(checkout);

  const contract = config.contract;
  if (contract) {
    expected.set(contract.document, mustGet(source, "contract/README.md"));
    expected.set(contract.version, mustGet(source, "contract/version"));
    for (const [path, data] of source) {
      if (parentPath(path) === "contract/fixtures" && suffix(path) === ".json") {
        expected.set(posixJoin(contract.fixtures, fileName(path)), data);
      }
    }
    for (const path of globJson(checkout, contract.fixtures)) managed.add(path);
  }

  const contextContract = config.contextContract;
  if (contextContract) {
    for (const [path, data] of source) {
      const relative = relativeTo(path, CONTEXT_CONTRACT);
      if (relative !== undefined && relative !== "") expected.set(posixJoin(contextContract, relative), data);
    }
    for (const path of rglobFilesAndSymlinks(lexicalJoin(checkout, contextContract), contextContract)) {
      managed.add(path);
    }
  }

  const redactContract = config.redactContract;
  if (redactContract) {
    for (const [path, data] of source) {
      const relative = relativeTo(path, REDACT_CONTRACT);
      if (relative !== undefined && relative !== "") expected.set(posixJoin(redactContract, relative), data);
    }
    for (const path of rglobFilesAndSymlinks(lexicalJoin(checkout, redactContract), redactContract)) {
      managed.add(path);
    }
  }

  for (const shared of [manifest, database, runtime, configContract, ci]) {
    if (!shared) continue;
    for (const [path, data] of source) {
      const relative = relativeTo(path, shared.dir);
      if (relative === undefined || relative === "") continue;
      // A directory of the family may be partly shared: `files` names the part that is, and the rest is the base's own.
      if (shared.files !== undefined && !shared.files.includes(relative)) continue;
      expected.set(posixJoin(shared.destination, relative), data);
    }
    if (shared.files !== undefined) {
      // What the module already has of the shared part is what a sync may remove: a name it never carried is not stale.
      for (const name of shared.files) {
        const relative = posixJoin(shared.destination, name);
        if (existsSync(lexicalJoin(checkout, relative))) managed.add(relative);
      }
    } else
      for (const path of rglobFilesAndSymlinks(lexicalJoin(checkout, shared.destination), shared.destination))
        managed.add(path);
  }

  const lock: Record<string, string> = { repository: REPOSITORY, revision };
  if (contract) lock.contractVersion = decode(mustGet(source, "contract/version")).trim();
  if (contextContract) lock.contextContractVersion = decode(mustGet(source, `${CONTEXT_CONTRACT}/version`)).trim();
  if (redactContract) lock.redactContractVersion = decode(mustGet(source, `${REDACT_CONTRACT}/version`)).trim();
  expected.set("patrol.lock.json", encode(`${JSON.stringify(lock, null, 2)}\n`));

  const obsolete = new Set<string>();
  for (const path of managed) {
    if (!expected.has(path)) obsolete.add(path);
  }
  return { expected, obsolete };
}

export function sync(
  checkout: string,
  expected: Map<string, Uint8Array>,
  obsolete: Set<string>,
  check: boolean,
): boolean {
  for (const relative of [...expected.keys(), ...obsolete]) assertSafe(checkout, relative);

  const changed = [...expected.entries()]
    .filter(([relative, data]) => !equivalent(checkout, relative, data))
    .map(([relative]) => relative)
    .sort(comparePath);

  for (const relative of changed) {
    console.log(`${check ? "outdated" : "update"} ${relative}`);
    if (!check) {
      const target = lexicalJoin(checkout, relative);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, mustGet(expected, relative));
    }
  }
  for (const relative of [...obsolete].sort(comparePath)) {
    console.log(`${check ? "obsolete" : "remove"} ${relative}`);
    if (!check) unlinkSync(lexicalJoin(checkout, relative));
  }
  return !(check && (changed.length > 0 || obsolete.size > 0));
}

function main(): number {
  const args = process.argv.slice(2).filter((arg) => arg !== "--");
  const check = args.includes("--check");
  const positional = args.filter((arg) => arg !== "--check");
  const [moduleArgument, checkoutArgument] = positional;
  if (positional.length !== 2 || moduleArgument === undefined || checkoutArgument === undefined) {
    console.error("sync-module: module and checkout are required");
    return 1;
  }
  try {
    const checkout = realpathSync(resolve(checkoutArgument));
    const root = resolve(import.meta.dir, "..");
    const { revision, files } = sourceSnapshot(root);
    const { expected, obsolete } = moduleSnapshot(moduleArgument, checkout, revision, files);
    if (!sync(checkout, expected, obsolete, check)) return 1;
    console.log(`${positional[0]}: patrol ${revision}`);
    return 0;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`sync-module: ${message}`);
    return 1;
  }
}

if (import.meta.main) process.exit(main());

function gitText(root: string, args: string[]): string {
  return decode(gitBytes(root, args)).trim();
}

function gitBytes(root: string, args: string[]): Uint8Array {
  const result = Bun.spawnSync({
    cmd: ["git", "-C", root, ...args],
    stdout: "pipe",
    stderr: "pipe",
  });
  if (result.exitCode !== 0) {
    throw new Error(result.stderr.toString().trim() || `git exited ${result.exitCode}`);
  }
  return result.stdout;
}

function readArchive(archive: Uint8Array): Map<string, Uint8Array> {
  const dir = mkdtempSync(`${tmpdir()}/patrol-archive-`);
  const extracted = `${dir}/tree`;
  try {
    mkdirSync(extracted);
    writeFileSync(`${dir}/archive.tar`, archive);
    const result = Bun.spawnSync({
      cmd: ["tar", "-x", "-f", `${dir}/archive.tar`, "-C", extracted],
      stdout: "ignore",
      stderr: "pipe",
    });
    if (result.exitCode !== 0) {
      throw new Error(result.stderr.toString().trim() || "tar failed");
    }
    return readTree(extracted);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function readTree(dir: string): Map<string, Uint8Array> {
  const files = new Map<string, Uint8Array>();
  const walk = (absolute: string, relative: string) => {
    for (const entry of readdirSync(absolute, { withFileTypes: true })) {
      const path = relative ? `${relative}/${entry.name}` : entry.name;
      const next = `${absolute}/${entry.name}`;
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        walk(next, path);
        continue;
      }
      if (entry.isFile()) files.set(path.replace(/^\.\//, ""), new Uint8Array(readFileSync(next)));
    }
  };
  walk(dir, "");
  return files;
}

function mustGet(source: Map<string, Uint8Array>, path: string): Uint8Array {
  const value = source.get(path);
  if (!value) throw new Error(`'${path}'`);
  return value;
}

function isPatrolSkill(path: string): boolean {
  const parts = path.split("/");
  return (
    parts.length > 2 && parts[0] === ".agents" && parts[1] === "skills" && parts[2]?.startsWith("patrol-") === true
  );
}

/** The shared files, as they must land in a repository: `tooling/<name>` becomes its registered path. */
function toolingFiles(source: Map<string, Uint8Array>, tooling: ToolingConfig | undefined): Map<string, Uint8Array> {
  const files = new Map<string, Uint8Array>();
  if (tooling === undefined) return files;
  for (const [name, destination] of Object.entries(tooling.files)) {
    files.set(destination, mustGet(source, `${tooling.dir}/${name}`));
  }
  return files;
}

function managedSkills(checkout: string): Set<string> {
  const managed = new Set<string>();
  const skillsDir = lexicalJoin(checkout, SKILLS);
  let entries: Dirent[];
  try {
    entries = readdirSync(skillsDir, { withFileTypes: true });
  } catch {
    return managed;
  }
  for (const entry of entries) {
    if (!entry.name.startsWith("patrol-")) continue;
    const relative = `${SKILLS}/${entry.name}`;
    for (const path of rglobFilesAndSymlinks(`${skillsDir}/${entry.name}`, relative)) managed.add(path);
  }
  return managed;
}

function globJson(checkout: string, directory: string): string[] {
  const absolute = lexicalJoin(checkout, directory);
  try {
    return readdirSync(absolute)
      .filter((name) => name.endsWith(".json"))
      .map((name) => posixJoin(directory, name));
  } catch {
    return [];
  }
}

// Follows a symlinked root, but lists deeper symlinks as entries instead of descending into them.
function rglobFilesAndSymlinks(absolute: string, relative: string): string[] {
  let listed: Dirent[];
  try {
    const stat = lstatSync(absolute);
    if (stat.isSymbolicLink()) {
      if (!statFollowsDirectory(absolute)) return [];
    } else if (!stat.isDirectory()) {
      return [];
    }
    listed = readdirSync(absolute, { withFileTypes: true });
  } catch {
    return [];
  }
  const found: string[] = [];
  const walk = (entries: typeof listed, dirAbsolute: string, dirRelative: string) => {
    for (const entry of entries) {
      const path = `${dirRelative}/${entry.name}`;
      const next = `${dirAbsolute}/${entry.name}`;
      if (entry.isSymbolicLink()) {
        found.push(path);
        continue;
      }
      if (entry.isDirectory()) {
        walk(readdirSync(next, { withFileTypes: true }), next, path);
        continue;
      }
      if (entry.isFile()) found.push(path);
    }
  };
  walk(listed, absolute, relative);
  return found;
}

function statFollowsDirectory(absolute: string): boolean {
  try {
    return lstatSync(realpathSync(absolute)).isDirectory();
  } catch {
    return false;
  }
}

function equivalent(checkout: string, relative: string, data: Uint8Array): boolean {
  const target = lexicalJoin(checkout, relative);
  let current: Uint8Array;
  try {
    if (!lstatSync(target).isFile()) return false;
    current = new Uint8Array(readFileSync(target));
  } catch {
    return false;
  }
  if (sameBytes(current, data)) return true;
  if (suffix(relative) !== ".json") return false;
  try {
    return canonicalJson(JSON.parse(decode(current))) === canonicalJson(JSON.parse(decode(data)));
  } catch {
    return false;
  }
}

function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean" || typeof value === "number") return JSON.stringify(value);
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(", ")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const body = Object.keys(record)
      .sort()
      .map((key) => `${JSON.stringify(key)}: ${canonicalJson(record[key])}`)
      .join(", ");
    return `{${body}}`;
  }
  throw new Error("not json");
}

function assertSafe(checkout: string, relative: string): void {
  // Joined lexically so the error shows the path as given, ".." included.
  const target = lexicalJoin(checkout, relative);
  let symlink = false;
  try {
    symlink = lstatSync(target).isSymbolicLink();
  } catch {
    symlink = false;
  }
  if (symlink || !hasParent(resolveFollowingLinks(target), checkout)) {
    throw new Error(`unsafe snapshot path ${target}`);
  }
}

function resolveFollowingLinks(target: string, seen = new Set<string>()): string {
  const absolute = target.startsWith("/") ? target : `${process.cwd()}/${target}`;
  const parts = absolute.split("/");
  let resolved = "/";
  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index] ?? "";
    if (part === "" || part === ".") continue;
    if (part === "..") {
      resolved = parentOf(resolved);
      continue;
    }
    const next = resolved === "/" ? `/${part}` : `${resolved}/${part}`;
    let stat: Stats;
    try {
      stat = lstatSync(next);
    } catch {
      return appendRemainder(resolved, parts.slice(index));
    }
    if (stat.isSymbolicLink()) {
      if (seen.has(next)) throw new Error(`Too many levels of symbolic links: '${target}'`);
      seen.add(next);
      const link = readlinkSync(next);
      const linked = link.startsWith("/") ? link : `${resolved}/${link}`;
      const rest = parts.slice(index + 1).join("/");
      return resolveFollowingLinks(rest ? `${linked}/${rest}` : linked, seen);
    }
    resolved = next;
  }
  return resolved;
}

function appendRemainder(base: string, parts: string[]): string {
  let current = base;
  for (const part of parts) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      current = parentOf(current);
      continue;
    }
    current = current === "/" ? `/${part}` : `${current}/${part}`;
  }
  return current;
}

function hasParent(resolved: string, checkout: string): boolean {
  let current = parentOf(resolved);
  while (current !== "/") {
    if (current === checkout) return true;
    current = parentOf(current);
  }
  return checkout === "/";
}

function parentOf(path: string): string {
  if (path === "/") return "/";
  const index = path.lastIndexOf("/");
  return index <= 0 ? "/" : path.slice(0, index);
}

function lexicalJoin(base: string, relative: string): string {
  if (relative.startsWith("/")) return relative;
  return `${base.replace(/\/+$/, "")}/${relative}`;
}

function posixJoin(base: string, relative: string): string {
  return `${base.replace(/\/+$/, "")}/${relative.replace(/^\/+/, "")}`;
}

function parentPath(path: string): string {
  const index = path.lastIndexOf("/");
  return index === -1 ? "" : path.slice(0, index);
}

function fileName(path: string): string {
  const index = path.lastIndexOf("/");
  return index === -1 ? path : path.slice(index + 1);
}

function suffix(path: string): string {
  const name = fileName(path);
  const index = name.lastIndexOf(".");
  if (index <= 0) return "";
  return name.slice(index);
}

function relativeTo(path: string, base: string): string | undefined {
  if (path === base) return "";
  const prefix = `${base}/`;
  if (!path.startsWith(prefix)) return undefined;
  return path.slice(prefix.length);
}

function comparePath(left: string, right: string): number {
  const a = left.split("/");
  const b = right.split("/");
  const length = Math.min(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    if ((a[index] ?? "") < (b[index] ?? "")) return -1;
    if ((a[index] ?? "") > (b[index] ?? "")) return 1;
  }
  return a.length - b.length;
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  for (let index = 0; index < left.byteLength; index += 1) {
    if (left[index] !== right[index]) return false;
  }
  return true;
}

function decode(value: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: true }).decode(value);
}

function encode(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}
