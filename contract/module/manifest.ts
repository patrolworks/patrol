import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

export const MANIFEST_FILE = "patrol.module.json";

export type ModuleCredential = { secret: string; role: "read" | "operator" };

/** One address of an offer: a port (default `listen.port`) and an optional path. */
export type OfferUrl = { port?: number; path?: string };

/**
 * What a module provides to other modules. `static`: the consumer receives the value of the provider's own `credential`.
 * `scoped`: the deploy asks the provider's `lifecycle.grant` for a token bound to the consumer.
 */
export type ModuleOffer =
  | { name: string; grant: "static"; credential: string; urls: Record<string, OfferUrl> }
  | { name: string; grant: "scoped"; urls: Record<string, OfferUrl> };

/** What a module consumes from another module, and the secret the deploy writes the token into. */
export type ModuleUse = { name: string; secret: string };

/** The manifest of one module, as `contract/module/module.schema.json` describes it. */
export type ModuleManifest = {
  id: string;
  title: string;
  version: string;
  health: { live: string; ready: string };
  services: { name: string; command: string }[];
  secrets: string[];
  credentials?: ModuleCredential[];
  config: string;
  database: "postgres" | null;
  listen: { port: number };
  lifecycle: {
    install: string;
    upgrade: string;
    rollback: string;
    verify: string;
    backup?: string;
    drain?: string;
    purge?: string;
    configure?: string;
    grant?: string;
    setup?: string;
    pending?: string;
    doctor?: string;
  };
  offers?: ModuleOffer[];
  uses?: ModuleUse[];
  external?: string[];
};

const ID = /^[a-z][a-z0-9-]*$/;
const VERSION = /^\d+\.\d+\.\d+$/;
const SECRET = /^[A-Z][A-Z0-9_]*$/;
const CONFIG = /^[a-z][a-z0-9-]*\.yaml$/;
const NAME = /^[a-z][a-z0-9-]{1,30}$/;
const URL_KEY = /^[a-z][a-z0-9-]*$/;
const OPTIONAL_COMMANDS = ["backup", "drain", "purge", "configure", "grant", "setup", "pending", "doctor"] as const;
const FIELDS = [
  "id",
  "title",
  "version",
  "health",
  "services",
  "secrets",
  "credentials",
  "config",
  "database",
  "lifecycle",
  "offers",
  "uses",
  "external",
  "listen",
] as const;

/** One manifest, checked field by field; an error names the field that is wrong or missing. */
export function parseManifest(value: unknown): ModuleManifest {
  const manifest = object(value, "manifest");
  closed(manifest, FIELDS, "manifest");
  const id = text(manifest.id, "id");
  if (!ID.test(id)) throw new Error(`id '${id}' must be a lowercase module name`);
  const title = text(manifest.title, "title");
  const version = text(manifest.version, "version");
  if (!VERSION.test(version)) throw new Error(`version '${version}' must be x.y.z`);
  const health = object(manifest.health, "health");
  closed(health, ["live", "ready"], "health");
  const services = list(manifest.services, "services").map((item, index) => {
    const service = object(item, `services[${index}]`);
    closed(service, ["name", "command"], `services[${index}]`);
    const name = text(service.name, `services[${index}].name`);
    if (!ID.test(name)) throw new Error(`services[${index}].name '${name}' must be a lowercase module name`);
    return { name, command: text(service.command, `services[${index}].command`) };
  });
  const secrets = list(manifest.secrets, "secrets").map((item, index) => {
    const name = text(item, `secrets[${index}]`);
    if (!SECRET.test(name)) throw new Error(`secrets[${index}] '${name}' must be an upper case name`);
    return name;
  });
  const credentials: ModuleCredential[] | undefined =
    manifest.credentials === undefined
      ? undefined
      : list(manifest.credentials, "credentials").map((item, index): ModuleCredential => {
          const entry = object(item, `credentials[${index}]`);
          closed(entry, ["secret", "role"], `credentials[${index}]`);
          const secret = text(entry.secret, `credentials[${index}].secret`);
          if (!SECRET.test(secret)) throw new Error(`credentials[${index}].secret '${secret}' must be upper case`);
          if (!secrets.includes(secret))
            throw new Error(`credentials[${index}].secret '${secret}' must be listed in secrets`);
          const role = entry.role;
          if (role !== "read" && role !== "operator")
            throw new Error(`credentials[${index}].role must be read or operator`);
          return { secret, role };
        });
  if (credentials && new Set(credentials.map((entry) => entry.role)).size !== credentials.length)
    throw new Error("credentials role must be unique");
  const rawLifecycle = object(manifest.lifecycle, "lifecycle");
  closed(rawLifecycle, ["install", "upgrade", "rollback", "verify", ...OPTIONAL_COMMANDS], "lifecycle");
  const command = (value: unknown, field: string) => {
    const result = text(value, field);
    if (/[\r\n]/.test(result)) throw new Error(`${field} must be one line`);
    return result;
  };
  const lifecycle: ModuleManifest["lifecycle"] = {
    install: command(rawLifecycle.install, "lifecycle.install"),
    upgrade: command(rawLifecycle.upgrade, "lifecycle.upgrade"),
    rollback: command(rawLifecycle.rollback, "lifecycle.rollback"),
    verify: command(rawLifecycle.verify, "lifecycle.verify"),
  };
  for (const name of OPTIONAL_COMMANDS) {
    if (rawLifecycle[name] !== undefined) lifecycle[name] = command(rawLifecycle[name], `lifecycle.${name}`);
  }
  const offers = manifest.offers === undefined ? undefined : parseOffers(manifest.offers, secrets);
  if (offers?.some((offer) => offer.grant === "scoped") && lifecycle.grant === undefined)
    throw new Error("lifecycle.grant is required by a scoped offer");
  const uses =
    manifest.uses === undefined
      ? undefined
      : list(manifest.uses, "uses").map((item, index): ModuleUse => {
          const entry = object(item, `uses[${index}]`);
          closed(entry, ["name", "secret"], `uses[${index}]`);
          return {
            name: integration(entry.name, `uses[${index}].name`),
            secret: listed(entry.secret, `uses[${index}].secret`, secrets),
          };
        });
  unique(
    uses?.map((use) => use.name),
    "uses name",
  );
  const external =
    manifest.external === undefined
      ? undefined
      : list(manifest.external, "external").map((item, index) => listed(item, `external[${index}]`, secrets));
  unique(external, "external");
  const generated = new Set([
    ...(credentials ?? []).map((entry) => entry.secret),
    ...(uses ?? []).map((use) => use.secret),
  ]);
  for (const name of external ?? []) {
    if (generated.has(name)) throw new Error(`external '${name}' is generated by the deploy`);
  }
  const listen = object(manifest.listen, "listen");
  closed(listen, ["port"], "listen");
  if (typeof listen.port !== "number" || !Number.isInteger(listen.port) || listen.port < 1 || listen.port > 65535)
    throw new Error("listen.port must be an integer between 1 and 65535");
  const port = listen.port;
  const database = manifest.database;
  if (database !== "postgres" && database !== null) throw new Error("database must be postgres or null");
  const config = text(manifest.config, "config");
  if (!CONFIG.test(config)) throw new Error(`config '${config}' must be <id>.yaml`);
  return {
    id,
    title,
    version,
    health: { live: route(health.live, "health.live"), ready: route(health.ready, "health.ready") },
    services,
    secrets,
    ...(credentials === undefined ? {} : { credentials }),
    config,
    database,
    lifecycle,
    listen: { port },
    ...(offers === undefined ? {} : { offers }),
    ...(uses === undefined ? {} : { uses }),
    ...(external === undefined ? {} : { external }),
  };
}

/** Reads `<directory>/patrol.module.json`; a module without it cannot be installed. */
export function readManifest(directory: string): ModuleManifest {
  const file = join(directory, MANIFEST_FILE);
  if (!existsSync(file)) throw new Error(`${directory} has no ${MANIFEST_FILE}`);
  return parseManifest(JSON.parse(readFileSync(file, "utf8")));
}

/** Every directory must carry a manifest, and no two modules may claim the same id. */
export function readManifests(directories: readonly string[]): ModuleManifest[] {
  const manifests = directories.map(readManifest);
  const seen = new Set<string>();
  for (const { id } of manifests) {
    if (seen.has(id)) throw new Error(`${id} is declared by two manifests`);
    seen.add(id);
  }
  return manifests;
}

function parseOffers(value: unknown, secrets: readonly string[]): ModuleOffer[] {
  const offers = list(value, "offers").map((item, index): ModuleOffer => {
    const field = `offers[${index}]`;
    const entry = object(item, field);
    closed(entry, ["name", "grant", "credential", "urls"], field);
    const name = integration(entry.name, `${field}.name`);
    const urls = parseUrls(entry.urls, `${field}.urls`);
    if (entry.grant === "static")
      return { name, grant: "static", credential: listed(entry.credential, `${field}.credential`, secrets), urls };
    if (entry.grant === "scoped") {
      if (entry.credential !== undefined) throw new Error(`${field}.credential is only for a static grant`);
      return { name, grant: "scoped", urls };
    }
    throw new Error(`${field}.grant must be static or scoped`);
  });
  unique(
    offers.map((offer) => offer.name),
    "offers name",
  );
  return offers;
}

function parseUrls(value: unknown, field: string): Record<string, OfferUrl> {
  const urls = object(value, field);
  const keys = Object.keys(urls);
  if (keys.length === 0) throw new Error(`${field} must name at least one address`);
  const result: Record<string, OfferUrl> = {};
  for (const key of keys.sort()) {
    if (!URL_KEY.test(key)) throw new Error(`${field}.${key} must be a lowercase name`);
    const url = object(urls[key], `${field}.${key}`);
    closed(url, ["port", "path"], `${field}.${key}`);
    const entry: OfferUrl = {};
    if (url.port !== undefined) {
      if (typeof url.port !== "number" || !Number.isInteger(url.port) || url.port < 1 || url.port > 65535)
        throw new Error(`${field}.${key}.port must be an integer between 1 and 65535`);
      entry.port = url.port;
    }
    if (url.path !== undefined) entry.path = route(url.path, `${field}.${key}.path`);
    result[key] = entry;
  }
  return result;
}

function integration(value: unknown, field: string): string {
  const name = text(value, field);
  if (!NAME.test(name)) throw new Error(`${field} '${name}' must be a lowercase integration name`);
  return name;
}

function listed(value: unknown, field: string, secrets: readonly string[]): string {
  const name = text(value, field);
  if (!secrets.includes(name)) throw new Error(`${field} '${name}' must be listed in secrets`);
  return name;
}

function unique(values: readonly string[] | undefined, field: string): void {
  if (values && new Set(values).size !== values.length) throw new Error(`${field} must be unique`);
}

function object(value: unknown, field: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    throw new Error(`${field} must be an object`);
  return value as Record<string, unknown>;
}

function closed(value: Record<string, unknown>, fields: readonly string[], field: string): void {
  for (const key of Object.keys(value)) {
    if (!fields.includes(key)) throw new Error(`${field} has an unknown field '${key}'`);
  }
}

function text(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim() === "") throw new Error(`${field} must be a non-empty string`);
  return value;
}

function list(value: unknown, field: string): unknown[] {
  if (!Array.isArray(value)) throw new Error(`${field} must be an array`);
  return value;
}

function route(value: unknown, field: string): string {
  const path = text(value, field);
  if (!path.startsWith("/") || path.includes("?") || path.includes("#")) {
    throw new Error(`${field} must be an absolute path`);
  }
  return path;
}
