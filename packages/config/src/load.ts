/** Strict loading of patrol.yaml using Bun's built-in YAML parser. */

import { readFileSync } from "node:fs";
import { basename } from "node:path";
import type { WorkflowSpec } from "../../kernel/src/foundation/model.ts";
import { ConfigError, fail, type ParseContext } from "./errors.ts";
import {
  asMapping,
  closed,
  integerValue,
  optionalInteger,
  requiredKey,
  stringArray,
  textValue,
  validatePlainData,
} from "./validate.ts";
import { NAME_PATTERN, parseWorkflowLimits, parseWorkflows, REPO_NAME } from "./workflows.ts";

export type RuntimeConfig = {
  pollSeconds: number;
  maxActive: number;
  standardTimeoutSeconds: number;
  buildTimeoutSeconds: number;
};

export type LocalBackendConfig = {
  kind: "local";
  path: string;
  branch: string;
  checks: Record<string, string[]>;
};

export type RepoConfig = {
  backend: LocalBackendConfig;
};

export type Config = {
  version: 1;
  workflows: Record<string, WorkflowSpec>;
  defaultWorkflow: string;
  workflowLimits: Record<string, number>;
  runtime: RuntimeConfig;
  repos: Record<string, RepoConfig>;
  extensions: Record<string, Record<string, unknown>>;
  workflowOf(name?: string | null): WorkflowSpec;
};

export const ROOT_KEYS = [
  "version",
  "workflows",
  "workflow_limits",
  "runtime",
  "repos",
  "extensions",
] as const;

const RUNTIME_KEYS = [
  "poll_seconds",
  "max_active",
  "max_active_executions",
  "standard_timeout_seconds",
  "build_timeout_seconds",
] as const;

const REPO_KEYS = ["backend"] as const;
const BACKEND_KEYS = ["kind", "path", "branch", "checks"] as const;

export type ParseConfigOptions = { file?: string };

export function parseConfigData(raw: unknown, options: ParseConfigOptions = {}): Config {
  const file = options.file ?? "patrol.yaml";
  const ctx: ParseContext = { file };
  const root = asMapping(raw, "", ctx);
  closed(root, ROOT_KEYS, "", ctx);

  const version = requiredKey(root, "version", "", ctx);
  if (version !== 1) fail(ctx, "version", "must be 1");

  const { workflows, defaultWorkflow } = parseWorkflows(
    requiredKey(root, "workflows", "", ctx),
    file,
  );
  const workflowLimits = parseWorkflowLimits(requiredKey(root, "workflow_limits", "", ctx), file);
  const runtime = parseRuntime(requiredKey(root, "runtime", "", ctx), ctx);
  const repos = parseRepos(requiredKey(root, "repos", "", ctx), ctx);
  const extensions = parseExtensions(root.extensions, ctx);

  const config: Config = {
    version: 1,
    workflows,
    defaultWorkflow,
    workflowLimits,
    runtime,
    repos,
    extensions,
    workflowOf(name) {
      const target = name === undefined || name === null || name === "" ? defaultWorkflow : name;
      const found = workflows[target];
      if (!found) fail(ctx, "workflows", `unknown workflow ${target}`);
      return found;
    },
  };
  return config;
}

export function parseConfigText(text: string, options: ParseConfigOptions = {}): Config {
  const file = options.file ?? "patrol.yaml";
  let raw: unknown;
  try {
    raw = Bun.YAML.parse(text);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new ConfigError(file, "", `invalid YAML: ${detail}`);
  }
  return parseConfigData(raw, { file });
}

export function loadConfig(path: string): Config {
  const file = basename(path);
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    const code = error instanceof Error && "code" in error ? String(error.code) : "error";
    throw new ConfigError(file, "", `unreadable (${code})`);
  }
  return parseConfigText(text, { file });
}

function parseRuntime(raw: unknown, ctx: ParseContext): RuntimeConfig {
  const obj = asMapping(raw, "runtime", ctx);
  closed(obj, RUNTIME_KEYS, "runtime", ctx);

  const hasMax = Object.hasOwn(obj, "max_active");
  const hasMaxExecutions = Object.hasOwn(obj, "max_active_executions");
  if (hasMax && hasMaxExecutions) {
    fail(ctx, "runtime", "use only one of max_active or max_active_executions");
  }
  let maxActiveValue: unknown;
  let maxActivePath = "runtime.max_active";
  if (hasMax) {
    maxActiveValue = obj.max_active;
  } else if (hasMaxExecutions) {
    maxActiveValue = obj.max_active_executions;
    maxActivePath = "runtime.max_active_executions";
  } else {
    fail(ctx, "runtime.max_active", "is missing");
  }
  const maxActive = integerValue(maxActiveValue, maxActivePath, ctx, { min: 1 });
  const pollSeconds =
    optionalInteger(obj.poll_seconds, "runtime.poll_seconds", ctx, { min: 1 }) ?? 30;
  const standardTimeoutSeconds = integerValue(
    requiredKey(obj, "standard_timeout_seconds", "runtime", ctx),
    "runtime.standard_timeout_seconds",
    ctx,
    { min: 1 },
  );
  const buildTimeoutSeconds = integerValue(
    requiredKey(obj, "build_timeout_seconds", "runtime", ctx),
    "runtime.build_timeout_seconds",
    ctx,
    { min: 1 },
  );
  return { pollSeconds, maxActive, standardTimeoutSeconds, buildTimeoutSeconds };
}

function parseRepos(raw: unknown, ctx: ParseContext): Record<string, RepoConfig> {
  const obj = asMapping(raw, "repos", ctx);
  const names = Object.keys(obj).sort();
  if (names.length === 0) fail(ctx, "repos", "must configure at least one repository");
  const repos: Record<string, RepoConfig> = {};
  for (const name of names) {
    const path = `repos.${name}`;
    if (!REPO_NAME.test(name)) fail(ctx, path, "repository name must be <owner>/<name>");
    repos[name] = parseRepo(obj[name], path, ctx);
  }
  return repos;
}

function parseRepo(raw: unknown, path: string, ctx: ParseContext): RepoConfig {
  const obj = asMapping(raw, path, ctx);
  closed(obj, REPO_KEYS, path, ctx);
  const backendRaw = requiredKey(obj, "backend", path, ctx);
  const backendPath = `${path}.backend`;
  const backend = asMapping(backendRaw, backendPath, ctx);
  closed(backend, BACKEND_KEYS, backendPath, ctx);
  const kind = requiredKey(backend, "kind", backendPath, ctx);
  if (kind !== "local") fail(ctx, `${backendPath}.kind`, "must be local");
  const localPath = textValue(
    requiredKey(backend, "path", backendPath, ctx),
    `${backendPath}.path`,
    ctx,
  );
  const branch = textValue(
    requiredKey(backend, "branch", backendPath, ctx),
    `${backendPath}.branch`,
    ctx,
  );
  const checks = parseChecks(backend.checks, `${backendPath}.checks`, ctx);
  return { backend: { kind: "local", path: localPath, branch, checks } };
}

function parseChecks(raw: unknown, path: string, ctx: ParseContext): Record<string, string[]> {
  if (raw === undefined) return {};
  const obj = asMapping(raw, path, ctx);
  const checks: Record<string, string[]> = {};
  for (const name of Object.keys(obj).sort()) {
    const checkPath = `${path}.${name}`;
    if (name.trim() === "") fail(ctx, checkPath, "check name must be a non-empty string");
    checks[name] = stringArray(obj[name], checkPath, ctx, { minItems: 1 });
  }
  return checks;
}

function parseExtensions(raw: unknown, ctx: ParseContext): Record<string, Record<string, unknown>> {
  if (raw === undefined) return {};
  const obj = asMapping(raw, "extensions", ctx);
  const extensions: Record<string, Record<string, unknown>> = {};
  for (const name of Object.keys(obj).sort()) {
    const path = `extensions.${name}`;
    if (!NAME_PATTERN.test(name)) {
      fail(ctx, path, "extension name must match ^[a-z][a-z0-9-]{0,30}$");
    }
    const section = asMapping(obj[name], path, ctx);
    validatePlainData(section, path, ctx);
    extensions[name] = section;
  }
  return extensions;
}

export type { ContextKind } from "../../contracts/src/index.ts";
export type {
  AgentSpec,
  CandidateSpec,
  Effort,
  StageSpec,
  WorkflowSpec,
} from "../../kernel/src/foundation/model.ts";
export { ConfigError } from "./errors.ts";
export {
  AGENT_REF,
  CONTEXT_KINDS,
  EFFORTS,
  HARNESSES,
  type Harness,
  parseWorkflowLimits,
  parseWorkflows,
  REPO_NAME,
  WORKFLOW_NAME,
} from "./workflows.ts";
