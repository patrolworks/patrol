/**
 * The shared PostgreSQL 17 of the installation: one container, one volume, one superuser, and one database and role per
 * module. The superuser password lives in `postgres-secrets.env` (0600); the container reads it from an environment file
 * and the tools inside the container reach the server over its own socket, so no password is ever an argument.
 */
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import {
  type ContainerInfo,
  type ContainerRuntime,
  installationNames,
  mine,
  PREFIX_LABEL,
} from "../contract/runtime/index.ts";
import { DEFAULT_POSTGRES_PORT, readNamespace, readPostgresPort } from "./config.ts";
import type { Layout } from "./layout.ts";
import type { Module } from "./plan.ts";

export const IMAGE = "docker.io/library/postgres:17";
export const PORT = DEFAULT_POSTGRES_PORT;
export const CONTAINER = "postgres";
export const SUPERUSER = "postgres";
export const SECRETS_FILE = "postgres-secrets.env";
const PASSWORD_VAR = "PATROL_POSTGRES_PASSWORD";
/** The backups the container writes and reads, mounted from the installation's own folder. */
/** The backups folder inside the container: the one place a statement reaches `psql` as a file. */
export const BACKUPS_IN_CONTAINER = "/backups";
const DATA_IN_CONTAINER = "/var/lib/postgresql/data";
const SOCKET = "/var/run/postgresql";

export type PortProbe = (port: number) => Promise<boolean>;

/** The port PostgreSQL answers on inside its own container; the published port is the host's business. */
export const LISTEN_PORT = 5432;

/**
 * The readiness probe. It asks the TCP port, which only the server that stays up listens on: the official image
 * initializes a new volume behind a temporary server on its Unix socket alone (`listen_addresses=''`), shuts it down,
 * and only then starts the definitive one. A probe of the socket passes inside that window, and the statement that
 * follows falls into the shutdown.
 */
export const READY_PROBE: readonly string[] = [
  "pg_isready",
  "--host",
  "127.0.0.1",
  "--port",
  String(LISTEN_PORT),
  "--username",
  SUPERUSER,
  "--quiet",
];

export const READY_PAUSE_MS = 500;
/** One answer is not enough: the temporary server of a first initialization answers once and is gone. */
export const READY_STREAK = 2;

/**
 * Waits for `probe` to answer `consecutive` times in a row, `pauseMs` apart, at most `attempts` times. Readiness is a
 * streak and not a moment, because a server that is being replaced answers once and then does not.
 */
export async function waitUntilReady(
  container: string,
  probe: () => Promise<boolean>,
  options: {
    attempts?: number;
    consecutive?: number;
    pauseMs?: number;
    sleep?: (ms: number) => Promise<void>;
  } = {},
): Promise<void> {
  const attempts = options.attempts ?? 120;
  const needed = options.consecutive ?? READY_STREAK;
  const pauseMs = options.pauseMs ?? READY_PAUSE_MS;
  const sleep = options.sleep ?? ((ms: number) => Bun.sleep(ms));
  let streak = 0;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    streak = (await probe()) ? streak + 1 : 0;
    if (streak >= needed) return;
    await sleep(pauseMs);
  }
  throw new Error(`${container} did not become ready`);
}

export type PostgresOptions = {
  runtime: ContainerRuntime;
  layout: Layout;
  prefix?: string;
  port?: number;
  portInUse?: PortProbe;
};

/** Checks whether `127.0.0.1:<port>` is already bound by another local listener. */
export async function isPortInUse(port: number): Promise<boolean> {
  try {
    const listener = Bun.listen({
      hostname: "127.0.0.1",
      port,
      socket: { data() {} },
    });
    listener.stop(true);
    return false;
  } catch {
    return true;
  }
}

/** The module's environment file and the variable it reads its own database from. */
export function secretsOf(layout: Layout, module: Module): { path: string; variable: string } {
  const id = module === "patrol" ? "shell" : module;
  return {
    path: join(layout.configDir, `${id}-secrets.env`),
    variable: `PATROL_${id.toUpperCase().replaceAll("-", "_")}_DATABASE_URL`,
  };
}

export function roleOf(module: Module): string {
  if (!/^[a-z][a-z0-9-]*$/.test(module)) throw new Error("Invalid module id");
  return module;
}

export function databaseOf(module: Module): string {
  return roleOf(module);
}

const identifier = (value: string) => (value.includes("-") ? `"${value}"` : value);

export function writePrivate(path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(path, content, { mode: 0o600 });
  chmodSync(path, 0o600);
}

export function readEnvFile(path: string): Map<string, string> {
  const found = new Map<string, string>();
  if (!existsSync(path)) return found;
  for (const raw of readFileSync(path, "utf8").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const at = line.indexOf("=");
    if (at > 0) found.set(line.slice(0, at), line.slice(at + 1).trim());
  }
  return found;
}

/** Sets one variable in a file of `NAME=value` lines, keeping the others, mode 0600, and prints nothing. */
export function setEnvValue(path: string, name: string, value: string): void {
  const found = readEnvFile(path);
  found.set(name, value);
  writePrivate(path, [...found.entries()].map(([key, item]) => `${key}=${item}\n`).join(""));
}

export const newPassword = (): string => `p${randomBytes(24).toString("hex")}`;

/** `postgres://role:password@127.0.0.1:<port>/database`; the only place the shape is built. */
export function urlOf(role: string, secret: string, database: string, port: number = PORT): string {
  return `postgres://${encodeURIComponent(role)}:${encodeURIComponent(secret)}@127.0.0.1:${port}/${database}`;
}

/** The superuser password, created once and kept where the container finds it. Never returned to a caller that prints. */
export function superuserPassword(layout: Layout): string {
  const path = join(layout.configDir, SECRETS_FILE);
  const found = readEnvFile(path).get(PASSWORD_VAR);
  if (found) return found;
  const created = newPassword();
  setEnvValue(path, PASSWORD_VAR, created);
  return created;
}

export type Postgres = ReturnType<typeof postgres>;

export function postgres(options: PostgresOptions) {
  const { runtime, layout: at } = options;
  const requested = options.prefix ?? readNamespace(at.config, at.home);
  const names = installationNames(requested === "patrol" ? undefined : requested);
  const prefix = names.prefix;
  const port = options.port ?? readPostgresPort(at.config);
  const probePort = options.portInUse ?? isPortInUse;
  const container = names.postgres;
  const volume = names.postgresVolume;
  const labels = { [PREFIX_LABEL]: prefix };
  const backups = at.backups;
  // The container is this installation's only when it carries this prefix: a homonym without a label, or with another
  // installation's, is somebody else's and is refused rather than adopted.
  const belongs = (info: ContainerInfo): boolean => info.name === container && mine(info, prefix);

  /** The environment the container starts with: a file the engine reads, never an argument. */
  const envFile = (secret: string): string => {
    const path = join(at.root, "postgres.env");
    writePrivate(path, `POSTGRES_PASSWORD=${secret}\nPGDATA=${DATA_IN_CONTAINER}/pgdata\n`);
    return path;
  };

  /**
   * One statement through `psql` on the container's own socket (trust for local, no password), handed over as a private
   * file the container reads from the mounted backups folder: a statement can carry a generated password, so it is never
   * an argument and never a line of a log.
   */
  const sql = async (statement: string): Promise<string> => {
    mkdirSync(backups, { recursive: true, mode: 0o700 });
    const file = join(backups, `statement-${crypto.randomUUID()}.sql`);
    writePrivate(file, `${statement};\n`);
    let result: Awaited<ReturnType<ContainerRuntime["exec"]>>;
    try {
      result = await runtime.exec(container, [
        "psql",
        "--host",
        SOCKET,
        "--username",
        SUPERUSER,
        "--dbname",
        "postgres",
        "--no-psqlrc",
        "--quiet",
        "--tuples-only",
        "--no-align",
        "--set",
        "ON_ERROR_STOP=1",
        "--file",
        `${BACKUPS_IN_CONTAINER}/${basename(file)}`,
      ]);
    } finally {
      rmSync(file, { force: true });
    }
    if (result.code !== 0) throw new Error(`postgres refused ${what(statement)}: ${firstLine(result.err)}`);
    return result.out.trim();
  };

  /** Ready is the definitive server answering, on the port only it listens on. */
  const ready = async (): Promise<boolean> => (await runtime.exec(container, READY_PROBE)).code === 0;

  const wait = (attempts = 120): Promise<void> => waitUntilReady(container, ready, { attempts });

  const api = {
    container,
    volume,
    port,

    /** Creates what is missing; a container of another installation with the same name or an occupied port is refused. */
    async install(): Promise<void> {
      const resources = [
        { expected: names.network, info: await runtime.inspectNetwork(names.network) },
        { expected: volume, info: await runtime.inspectVolume(volume) },
      ];
      for (const { expected, info: resource } of resources) {
        if (!resource) continue;
        const owner = resource.labels[PREFIX_LABEL];
        if (resource.name !== expected || owner !== prefix)
          throw new Error(
            `${resource.name} is not part of this installation: it does not carry ${PREFIX_LABEL}=${prefix}; ` +
              "remove it, or choose another namespace or state directory",
          );
      }
      const found = await runtime.inspect(container);
      if (found && !belongs(found))
        throw new Error(
          `${container} is not part of this installation: it does not carry ${PREFIX_LABEL}=${prefix}; ` +
            "remove it, or choose another namespace or state directory",
        );
      if (!found?.running && (await probePort(port))) {
        throw new Error(
          `port 127.0.0.1:${port} is already in use by another process; stop it or set postgres.port in ${at.config} before running install`,
        );
      }
      if (!found) {
        const secret = superuserPassword(at);
        mkdirSync(backups, { recursive: true, mode: 0o700 });
        await runtime.image(IMAGE);
        await runtime.network(names.network, { labels });
        await runtime.volume(volume, { labels });
        await runtime.run({
          name: container,
          image: IMAGE,
          labels,
          network: names.network,
          publish: [`127.0.0.1:${port}:5432`],
          envFile: envFile(secret),
          mounts: [
            { source: volume, target: DATA_IN_CONTAINER },
            { source: backups, target: BACKUPS_IN_CONTAINER },
          ],
        });
      } else if (!found.running) {
        await runtime.start(container);
      }
      await wait();
    },

    ready,
    wait,

    /**
     * The role and the database of a module, and its URL in the module's secrets file. A resource that is already there
     * with its URL is kept as it is, so this can run on every install.
     */
    async provision(module: Module): Promise<"created" | "kept"> {
      const role = roleOf(module);
      const database = databaseOf(module);
      const target = secretsOf(at, module);
      const roleThere = (await sql(`select 1 from pg_roles where rolname = '${role}'`)) === "1";
      const databaseThere = (await sql(`select 1 from pg_database where datname = '${database}'`)) === "1";
      const stored = readEnvFile(target.path).get(target.variable);
      if (roleThere && databaseThere && stored) return "kept";
      const secret = newPassword();
      await sql(
        roleThere
          ? `alter role ${identifier(role)} with login password '${secret}'`
          : `create role ${identifier(role)} with login password '${secret}'`,
      );
      if (!databaseThere) await sql(`create database ${identifier(database)} owner ${identifier(role)}`);
      await sql(`revoke connect on database ${identifier(database)} from public`);
      await sql(`grant connect on database ${identifier(database)} to ${identifier(role)}`);
      setEnvValue(target.path, target.variable, urlOf(role, secret, database, port));
      return "created";
    },

    /** Remove only the selected module's database and role, after caller confirmation. */
    async purge(module: Module): Promise<void> {
      const found = await runtime.inspect(container);
      if (!found || !belongs(found)) throw new Error(`${container} is not part of this installation`);
      if (!found.running) throw new Error(`${container} is not running`);
      const name = identifier(databaseOf(module));
      const role = identifier(roleOf(module));
      await sql(`drop database if exists ${name} with (force)`);
      await sql(`drop role if exists ${role}`);
    },

    /** One database as a custom-format dump in the installation's backups folder, mode 0600, and its path. */
    async backup(module: Module): Promise<string> {
      mkdirSync(backups, { recursive: true, mode: 0o700 });
      const name = `${module}-${stamp()}.dump`;
      const result = await runtime.exec(container, [
        "pg_dump",
        "--host",
        SOCKET,
        "--username",
        SUPERUSER,
        "--dbname",
        databaseOf(module),
        "--format",
        "custom",
        "--file",
        `${BACKUPS_IN_CONTAINER}/${name}`,
      ]);
      if (result.code !== 0) throw new Error(`pg_dump of ${module} failed: ${firstLine(result.err)}`);
      const path = join(backups, name);
      if (!existsSync(path)) throw new Error(`pg_dump of ${module} wrote nothing to ${path}`);
      chmodSync(path, 0o600);
      return path;
    },

    /** Reads a dump from the backups folder back into its database, dropping what is there first. */
    async restore(module: Module, path: string): Promise<void> {
      const file = resolve(path);
      if (!file.startsWith(`${resolve(backups)}/`)) throw new Error(`backups of this installation live in ${backups}`);
      if (!existsSync(file)) throw new Error(`there is no backup at ${file}`);
      const result = await runtime.exec(container, [
        "pg_restore",
        "--host",
        SOCKET,
        "--username",
        SUPERUSER,
        "--dbname",
        databaseOf(module),
        "--clean",
        "--if-exists",
        `${BACKUPS_IN_CONTAINER}/${basename(file)}`,
      ]);
      if (result.code !== 0) throw new Error(`pg_restore of ${module} failed: ${firstLine(result.err)}`);
    },

    /** The dumps this installation holds, newest first. */
    backups(): string[] {
      if (!existsSync(backups)) return [];
      return readdirSync(backups)
        .filter((name) => name.endsWith(".dump"))
        .sort()
        .reverse()
        .map((name) => join(backups, name));
    },
  };
  return api;
}

/** Enough of a statement for an error: its verbs, never a value that could be a secret. */
function what(statement: string): string {
  const words = statement
    .trim()
    .split(/\s+/)
    .map((word) => word.toLowerCase());
  const [first = "", second = ""] = words;
  if (first === "select") return "a query";
  return ["role", "database", "connect"].includes(second) ? `"${first} ${second}"` : `"${first}"`;
}

/** The first line of a message: enough to say what failed, without dumping a wall of text into a log. */
function firstLine(text: string): string {
  return (text.split("\n").find((line) => line.trim() !== "") ?? "").trim().slice(0, 200);
}

function stamp(): string {
  return new Date().toISOString().replaceAll("-", "").replaceAll(":", "").replace(/\..+$/, "").replace("T", "-");
}
