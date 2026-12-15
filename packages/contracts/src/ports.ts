/**
 * Documented placeholder contracts for the optional extension ports.
 *
 * These interfaces fix the version ids and the narrowest useful shape for the extension repositories.
 * The core ships local defaults; extensions implement one port each and never call another extension.
 * Breaking changes to a port require a new version id (`runtime/2`, ...), never a silent edit of `.../1`.
 */

export const RUNTIME_CONTRACT = "runtime/1" as const;
export const TRACE_CONTRACT = "trace/1" as const;
export const CONTEXT_CONTRACT = "context/1" as const;
export const MODULE_CONTRACT = "module/1" as const;

export const PORT_CONTRACTS = {
  runtime: RUNTIME_CONTRACT,
  trace: TRACE_CONTRACT,
  context: CONTEXT_CONTRACT,
  module: MODULE_CONTRACT,
} as const;

/* -------------------------------------------------------------------------- */
/* runtime/1 — sandbox and turn lifecycle (default: LocalWorktreeRuntime)     */
/* -------------------------------------------------------------------------- */

export type RuntimeIsolation = "local-trusted" | "sandboxed";
export type RuntimeTurnState =
  | "intent"
  | "running"
  | "completed"
  | "failed"
  | "cancelled"
  | "uncertain";

export type RuntimePaths = {
  workdir: string;
  inDir: string;
  outDir: string;
  skillsDir: string;
  runDir: string;
};

export type RuntimeWorkspace = {
  id: string;
  isolation: RuntimeIsolation;
  paths: RuntimePaths;
};

export type RuntimeTurn = {
  id: string;
  execution_id: string;
  state: RuntimeTurnState;
};

export type RuntimeCreateRequest = {
  execution_id: string;
  base_sha: string;
  repository_path: string;
};

export type RuntimeTurnRequest = {
  execution_id: string;
  prompt_digest: string;
  /** Opaque task/contract id carried to the harness adapter; never a credential. */
  contract: "task/1";
};

/** Port `runtime/1`: owns workspace creation, files/digest inspection and turn lifecycle. */
export interface RuntimePort {
  readonly contract: typeof RUNTIME_CONTRACT;
  create(request: RuntimeCreateRequest): Promise<RuntimeWorkspace>;
  checkout(workspaceId: string, sha: string): Promise<void>;
  files(workspaceId: string): Promise<string[]>;
  digest(workspaceId: string): Promise<string>;
  startTurn(workspaceId: string, request: RuntimeTurnRequest): Promise<RuntimeTurn>;
  turnState(workspaceId: string, turnId: string): Promise<RuntimeTurnState>;
  follow(workspaceId: string, turnId: string): AsyncIterable<unknown>;
  stopTurn(workspaceId: string, turnId: string): Promise<void>;
  delete(workspaceId: string): Promise<void>;
}

/* -------------------------------------------------------------------------- */
/* trace/1 — telemetry export and memory recall (default: local receipt)      */
/* -------------------------------------------------------------------------- */

export type TraceAttribute = string | number | boolean;
export type TraceEvent = {
  name: string;
  at: number;
  attributes?: Record<string, TraceAttribute>;
};
export type TraceScore = {
  execution_id: string;
  rubric_sha256: string;
  categories: Record<string, { score: number; evidence: string }>;
};
export type TokenUsage = {
  input_tokens: number;
  output_tokens: number;
  cost_micros?: number;
};

export type MemoryQuery = {
  repository: string;
  stage: string;
  query: string;
  limit: number;
};

export type MemoryItem = {
  id: string;
  text: string;
  score?: number;
};

/** Port `trace/1`: optional telemetry sink; failures degrade visibly and never block a turn. */
export interface TelemetryPort {
  readonly contract: typeof TRACE_CONTRACT;
  emit(event: TraceEvent): Promise<void>;
  recordScore(score: TraceScore): Promise<void>;
  recordUsage(executionId: string, usage: TokenUsage): Promise<void>;
}

/** Port `trace/1`: optional memory recall; an absent reader returns no items. */
export interface MemoryRecall {
  readonly contract: typeof TRACE_CONTRACT;
  recall(query: MemoryQuery, signal?: AbortSignal): Promise<MemoryItem[]>;
}

/* -------------------------------------------------------------------------- */
/* context/1 — deterministic repository context (default: local builder)      */
/* -------------------------------------------------------------------------- */

export type ContextCapability = "codebase" | "memory" | "repo" | "impact";
export type ContextKind = ContextCapability;

export type ContextBudget = {
  max_bytes: number;
  max_files?: number;
};

export type ContextQuery = {
  repository: string;
  base_sha: string;
  stage: string;
  paths?: string[];
  budget: ContextBudget;
};

export type ContextArtifact = {
  kind: "codebase" | "impact" | "graph";
  digest: string;
  content: string;
  truncated: boolean;
};

export type ContextHealth = {
  ok: boolean;
  capabilities: ContextCapability[];
  detail?: string;
};

/** Port `context/1`: query repository context; missing required capabilities fail closed. */
export interface ContextPort {
  readonly contract: typeof CONTEXT_CONTRACT;
  check(): Promise<ContextHealth>;
  repository(path: string): Promise<void>;
  query(request: ContextQuery, signal?: AbortSignal): Promise<ContextArtifact>;
}

/* -------------------------------------------------------------------------- */
/* module/1 — extension module manifest and lifecycle (placeholder)           */
/* -------------------------------------------------------------------------- */

export type ModuleLifecycle = {
  configure?: string;
  pending?: string;
  grant?: string;
};

export type ModuleHealthCommand = {
  command: string;
  timeout_seconds: number;
};

export type ModuleManifestV1 = {
  schema: typeof MODULE_CONTRACT;
  id: string;
  version: string;
  description: string;
  /** Contracts this module provides or consumes, e.g. `runtime/1`, `trace/1`, `context/1`. */
  contracts: string[];
  health?: ModuleHealthCommand;
  lifecycle?: ModuleLifecycle;
};

/** Port `module/1`: validation entry point implemented by each module repository. */
export interface ModulePort {
  readonly contract: typeof MODULE_CONTRACT;
  validate(manifest: ModuleManifestV1): Promise<void>;
}
