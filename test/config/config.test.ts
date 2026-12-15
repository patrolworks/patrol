import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  type Config,
  ConfigError,
  loadConfig,
  parseConfigData,
  parseConfigText,
} from "../../packages/config/src/index.ts";

const ROOT = join(import.meta.dir, "../../packages/config");
const EXAMPLE = join(ROOT, "patrol.example.yaml");

type Raw = Record<string, unknown>;

function parseExample(): Raw {
  return Bun.YAML.parse(readFileSync(EXAMPLE, "utf8")) as Raw;
}

function cloneExample(): Raw {
  return structuredClone(parseExample());
}

function at(node: unknown, ...keys: string[]): Raw {
  let current: unknown = node;
  for (const key of keys) {
    current = (current as Raw)[key];
  }
  return current as Raw;
}

function list(node: unknown): unknown[] {
  return node as unknown[];
}

function errorFor(raw: unknown, file = "fixture.yaml"): ConfigError {
  try {
    parseConfigData(raw, { file });
  } catch (error) {
    expect(error).toBeInstanceOf(ConfigError);
    return error as ConfigError;
  }
  throw new Error("expected config validation to fail");
}

function minimal(): Raw {
  return {
    version: 1,
    workflows: {
      main: {
        default: true,
        stages: {
          Spec: {
            candidates: [{ agent: "demo:analyst", harness: "claude", model: "model-a" }],
            reviewer: { agent: "demo:reviewer", harness: "codex", model: "model-b" },
            rubric: "rubrics/spec.yaml",
          },
          Plan: {
            candidates: [{ agent: "demo:architect", harness: "claude", model: "model-a" }],
            reviewer: { agent: "demo:reviewer", harness: "codex", model: "model-b" },
            rubric: "rubrics/plan.yaml",
          },
          Build: {
            candidates: [{ agent: "demo:developer", harness: "claude", model: "model-a" }],
            reviewer: { agent: "demo:reviewer", harness: "codex", model: "model-b" },
            rubric: "rubrics/build.yaml",
          },
        },
      },
    },
    workflow_limits: { claude: 2, codex: 1 },
    runtime: {
      max_active: 2,
      standard_timeout_seconds: 60,
      build_timeout_seconds: 180,
    },
    repos: {
      "acme/web": {
        backend: { kind: "local", path: "./web", branch: "main" },
      },
    },
  };
}

describe("example configuration", () => {
  test("loads default and fast workflows with strict normalized values", () => {
    const config: Config = loadConfig(EXAMPLE);
    expect(config.version).toBe(1);
    expect(Object.keys(config.workflows).sort()).toEqual(["default", "fast"]);
    expect(config.defaultWorkflow).toBe("default");
    expect(config.workflowOf().name).toBe("default");
    expect(config.workflowOf(null).name).toBe("default");
    expect(config.workflowOf("fast").name).toBe("fast");
    expect(() => config.workflowOf("missing")).toThrow(ConfigError);

    const defaultWorkflow = config.workflowOf("default");
    expect(defaultWorkflow.default).toBe(true);
    expect(defaultWorkflow.handoff).toBe("automatic");
    expect(defaultWorkflow.maxReviewAttempts).toBe(3);
    expect(defaultWorkflow.maxInfraRetries).toBe(2);
    expect(defaultWorkflow.enabledThrough).toBe("Build");
    expect(defaultWorkflow.stages.Spec.candidates).toHaveLength(2);
    expect(defaultWorkflow.stages.Spec.candidates.map((candidate) => candidate.slot)).toEqual([
      "A",
      "B",
    ]);
    expect(defaultWorkflow.stages.Spec.candidates[0]?.agent).toBe("patrol-workflow:analyst");
    expect(defaultWorkflow.stages.Spec.candidates[0]?.effort).toBeNull();
    expect(defaultWorkflow.stages.Spec.candidates[0]?.contexts).toEqual([]);
    expect(defaultWorkflow.stages.Spec.reviewer.harness).toBe("codex");
    expect(defaultWorkflow.stages.Spec.reviewerFallback?.harness).toBe("opencode");
    expect(defaultWorkflow.stages.Build.reviewer.contexts).toEqual(["impact"]);

    const fast = config.workflowOf("fast");
    expect(fast.default).toBe(false);
    expect(fast.handoff).toBe("manual");
    expect(fast.maxReviewAttempts).toBe(2);
    expect(fast.maxInfraRetries).toBe(1);
    expect(fast.enabledThrough).toBe("Plan");
    expect(fast.stages.Spec.candidates).toHaveLength(1);
    expect(fast.stages.Plan.candidates[0]?.contexts).toEqual(["codebase", "memory"]);

    expect(config.workflowLimits).toEqual({
      agy: 2,
      claude: 2,
      codex: 1,
      grok: 2,
      opencode: 2,
      pi: 2,
    });
    expect(config.runtime).toEqual({
      pollSeconds: 30,
      maxActive: 4,
      standardTimeoutSeconds: 1200,
      buildTimeoutSeconds: 3600,
    });
    expect(config.repos["acme/web"]?.backend).toEqual({
      kind: "local",
      path: "./web",
      branch: "main",
      checks: { test: ["bun", "test"] },
    });
    expect(config.extensions).toEqual({
      telemetry: { provider: "local" },
      context: { provider: "local" },
    });
  });

  test("a minimal config gets the documented defaults", () => {
    const config = parseConfigData(minimal(), { file: "minimal.yaml" });
    const workflow = config.workflowOf();
    expect(workflow.description).toBe("");
    expect(workflow.handoff).toBe("automatic");
    expect(workflow.maxReviewAttempts).toBe(3);
    expect(workflow.maxInfraRetries).toBe(2);
    expect(workflow.enabledThrough).toBe("Build");
    expect(workflow.stages.Spec.reviewerFallback).toBeNull();
    expect(workflow.stages.Spec.candidates[0]).toEqual({
      agent: "demo:analyst",
      harness: "claude",
      model: "model-a",
      effort: null,
      contexts: [],
      slot: "A",
    });
    expect(config.runtime.pollSeconds).toBe(30);
    expect(config.repos["acme/web"]?.backend.checks).toEqual({});
    expect(config.extensions).toEqual({});
  });

  test("max_active_executions is accepted as the runtime alias of max_active", () => {
    const raw = minimal();
    const runtime = at(raw, "runtime");
    delete runtime.max_active;
    runtime.max_active_executions = 5;
    expect(parseConfigData(raw, { file: "alias.yaml" }).runtime.maxActive).toBe(5);
  });
});

describe("errors name the file, key and workflow", () => {
  test("unknown root key", () => {
    const raw = cloneExample();
    raw.extra = true;
    const error = errorFor(raw);
    expect(error.message).toBe("fixture.yaml: extra: unknown key");
    expect(error.file).toBe("fixture.yaml");
    expect(error.path).toBe("extra");
  });

  test("unknown workflow key names file, key and workflow", () => {
    const raw = cloneExample();
    at(raw, "workflows", "default").mystery = true;
    const error = errorFor(raw);
    expect(error.message).toBe("fixture.yaml: workflows.default.mystery: unknown key");
    expect(error.workflow).toBe("default");
  });

  test("unknown stage and unknown stage key name the workflow", () => {
    const raw = cloneExample();
    at(raw, "workflows", "fast", "stages").Deploy = at(raw, "workflows", "fast", "stages", "Spec");
    expect(errorFor(raw).message).toContain("workflows.fast.stages.Deploy: unknown key");

    const raw2 = cloneExample();
    at(raw2, "workflows", "fast", "stages", "Spec").extra = "x";
    const error = errorFor(raw2);
    expect(error.message).toBe("fixture.yaml: workflows.fast.stages.Spec.extra: unknown key");
    expect(error.workflow).toBe("fast");
  });

  test("invalid workflow name", () => {
    const raw = cloneExample();
    at(raw, "workflows").Bad_Name = { ...at(raw, "workflows", "fast"), default: false };
    expect(errorFor(raw).message).toContain("workflows.Bad_Name");
  });

  test("exactly one default workflow", () => {
    const none = cloneExample();
    at(none, "workflows", "default").default = false;
    const noneError = errorFor(none);
    expect(noneError.path).toBe("workflows");
    expect(noneError.message).toContain("exactly one workflow must set default: true");
    expect(noneError.message).toContain("default, fast");

    const both = cloneExample();
    at(both, "workflows", "fast").default = true;
    const bothError = errorFor(both);
    expect(bothError.message).toContain("found 2");
  });

  test("reviewer harness must differ from every candidate harness", () => {
    const raw = cloneExample();
    at(raw, "workflows", "default", "stages", "Spec", "reviewer").harness = "pi";
    const error = errorFor(raw);
    expect(error.message).toBe(
      "fixture.yaml: workflows.default.stages.Spec.reviewer.harness: harness pi also produces a candidate; reviewer must differ from every candidate",
    );
    expect(error.workflow).toBe("default");
  });

  test("reviewer fallback must differ from the reviewer and from every candidate", () => {
    const sameReviewer = cloneExample();
    at(sameReviewer, "workflows", "fast", "stages", "Build", "reviewer_fallback").harness = "codex";
    expect(errorFor(sameReviewer).message).toContain(
      "workflows.fast.stages.Build.reviewer_fallback.harness: must differ from the reviewer harness (codex)",
    );

    const sameCandidate = cloneExample();
    at(sameCandidate, "workflows", "fast", "stages", "Build", "reviewer_fallback").harness =
      "claude";
    expect(errorFor(sameCandidate).message).toContain(
      "workflows.fast.stages.Build.reviewer_fallback.harness: harness claude also produces a candidate",
    );
  });

  test("candidate count, agent reference, harness and effort are validated", () => {
    const empty = cloneExample();
    at(empty, "workflows", "fast", "stages", "Spec").candidates = [];
    expect(errorFor(empty).message).toBe(
      "fixture.yaml: workflows.fast.stages.Spec.candidates: must have at least 1 items",
    );

    const tooMany = cloneExample();
    const specCandidates = list(at(tooMany, "workflows", "default", "stages", "Spec").candidates);
    specCandidates.push(structuredClone(specCandidates[0]), structuredClone(specCandidates[0]));
    expect(errorFor(tooMany).message).toContain(
      "workflows.default.stages.Spec.candidates: must have at most 3 items",
    );

    const badAgent = cloneExample();
    const candidate = list(
      at(badAgent, "workflows", "fast", "stages", "Spec").candidates,
    )[0] as Raw;
    candidate.agent = "patrol-workflow";
    expect(errorFor(badAgent).message).toContain(
      "workflows.fast.stages.Spec.candidates[0].agent: must be <plugin>:<persona>",
    );

    const badHarness = cloneExample();
    const candidate2 = list(
      at(badHarness, "workflows", "fast", "stages", "Spec").candidates,
    )[0] as Raw;
    candidate2.harness = "unknown";
    expect(errorFor(badHarness).message).toContain(
      "workflows.fast.stages.Spec.candidates[0].harness: must be one of",
    );

    const badEffort = cloneExample();
    const candidate3 = list(
      at(badEffort, "workflows", "fast", "stages", "Spec").candidates,
    )[0] as Raw;
    candidate3.effort = "extreme";
    expect(errorFor(badEffort).message).toContain(
      "workflows.fast.stages.Spec.candidates[0].effort: must be one of",
    );
  });

  test("contexts are strict, unique and respect blind review", () => {
    const repeated = cloneExample();
    const candidate = list(
      at(repeated, "workflows", "fast", "stages", "Spec").candidates,
    )[0] as Raw;
    candidate.contexts = ["codebase", "codebase"];
    expect(errorFor(repeated).message).toBe(
      "fixture.yaml: workflows.fast.stages.Spec.candidates[0].contexts[1]: repeated context codebase",
    );

    const candidateImpact = cloneExample();
    const candidate2 = list(
      at(candidateImpact, "workflows", "fast", "stages", "Spec").candidates,
    )[0] as Raw;
    candidate2.contexts = ["impact"];
    expect(errorFor(candidateImpact).message).toContain(
      "workflows.fast.stages.Spec.candidates[0].contexts: impact context is only allowed for the Build reviewer",
    );

    const reviewerMemory = cloneExample();
    at(reviewerMemory, "workflows", "fast", "stages", "Spec", "reviewer").contexts = ["memory"];
    expect(errorFor(reviewerMemory).message).toContain(
      "workflows.fast.stages.Spec.reviewer.contexts: reviewers never receive memory context",
    );

    const reviewerImpact = cloneExample();
    at(reviewerImpact, "workflows", "fast", "stages", "Spec", "reviewer").contexts = ["impact"];
    expect(errorFor(reviewerImpact).message).toContain(
      "workflows.fast.stages.Spec.reviewer.contexts: impact context is only allowed for the Build reviewer",
    );
  });

  test("workflow fields and required keys", () => {
    const handoff = cloneExample();
    at(handoff, "workflows", "fast").handoff = "sometimes";
    expect(errorFor(handoff).message).toContain(
      "workflows.fast.handoff: must be one of automatic, manual",
    );

    const attempts = cloneExample();
    at(attempts, "workflows", "fast").max_review_attempts = 0;
    expect(errorFor(attempts).message).toContain(
      "workflows.fast.max_review_attempts: must be >= 1",
    );

    const retries = cloneExample();
    at(retries, "workflows", "fast").max_infra_retries = -1;
    expect(errorFor(retries).message).toContain("workflows.fast.max_infra_retries: must be >= 0");

    const enabled = cloneExample();
    at(enabled, "workflows", "fast").enabled_through = "Deploy";
    expect(errorFor(enabled).message).toContain(
      "workflows.fast.enabled_through: must be one of Spec, Plan, Build",
    );

    const missingStage = cloneExample();
    delete at(missingStage, "workflows", "fast", "stages").Plan;
    expect(errorFor(missingStage).message).toBe(
      "fixture.yaml: workflows.fast.stages.Plan: is missing",
    );

    const missingRubric = cloneExample();
    delete at(missingRubric, "workflows", "fast", "stages", "Spec").rubric;
    expect(errorFor(missingRubric).message).toBe(
      "fixture.yaml: workflows.fast.stages.Spec.rubric: is missing",
    );
  });

  test("workflow_limits, runtime, repos and extensions", () => {
    const badLimitHarness = cloneExample();
    at(badLimitHarness, "workflow_limits").unknown = 2;
    expect(errorFor(badLimitHarness).message).toBe(
      "fixture.yaml: workflow_limits.unknown: unknown harness; expected one of claude, codex, opencode, pi, agy, grok, fake, http",
    );

    const badLimit = cloneExample();
    at(badLimit, "workflow_limits").codex = 0;
    expect(errorFor(badLimit).message).toContain("workflow_limits.codex: must be >= 1");

    const missingRuntime = cloneExample();
    delete at(missingRuntime, "runtime").max_active;
    expect(errorFor(missingRuntime).message).toBe("fixture.yaml: runtime.max_active: is missing");

    const bothRuntime = cloneExample();
    at(bothRuntime, "runtime").max_active_executions = 4;
    expect(errorFor(bothRuntime).message).toContain(
      "runtime: use only one of max_active or max_active_executions",
    );

    const badTimeout = cloneExample();
    at(badTimeout, "runtime").standard_timeout_seconds = 0;
    expect(errorFor(badTimeout).message).toContain(
      "runtime.standard_timeout_seconds: must be >= 1",
    );

    const unknownRuntime = cloneExample();
    at(unknownRuntime, "runtime").extra = 1;
    expect(errorFor(unknownRuntime).message).toBe("fixture.yaml: runtime.extra: unknown key");

    const emptyRepos = cloneExample();
    emptyRepos.repos = {};
    expect(errorFor(emptyRepos).message).toBe(
      "fixture.yaml: repos: must configure at least one repository",
    );

    const badRepoName = cloneExample();
    at(badRepoName, "repos").web = at(badRepoName, "repos", "acme/web");
    delete at(badRepoName, "repos")["acme/web"];
    expect(errorFor(badRepoName).message).toContain(
      "repos.web: repository name must be <owner>/<name>",
    );

    const badBackend = cloneExample();
    at(badBackend, "repos", "acme/web", "backend").kind = "github";
    expect(errorFor(badBackend).message).toBe(
      "fixture.yaml: repos.acme/web.backend.kind: must be local",
    );

    const emptyChecks = cloneExample();
    at(emptyChecks, "repos", "acme/web", "backend", "checks").test = [];
    expect(errorFor(emptyChecks).message).toContain(
      "repos.acme/web.backend.checks.test: must have at least 1 items",
    );

    const badExtension = cloneExample();
    at(badExtension, "extensions").Bad = {};
    expect(errorFor(badExtension).message).toContain("extensions.Bad: extension name must match");

    const nonMappingExtension = cloneExample();
    at(nonMappingExtension, "extensions").telemetry = "local";
    expect(errorFor(nonMappingExtension).message).toBe(
      "fixture.yaml: extensions.telemetry: must be a mapping",
    );
  });

  test("invalid YAML names the file", () => {
    let caught: unknown;
    try {
      parseConfigText("version: [", { file: "broken.yaml" });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(ConfigError);
    const error = caught as ConfigError;
    expect(error.file).toBe("broken.yaml");
    expect(error.message.startsWith("broken.yaml:")).toBe(true);
    expect(error.message).toContain("invalid YAML");
  });
});
