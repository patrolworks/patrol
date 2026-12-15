import type { GateId, Rubric } from "./rubrics.ts";

/** Objective checks the controller runs itself; a failed gate makes a candidate ineligible. */
export const CHECK_STATES = ["success", "failure", "pending", "infra"] as const;
export type CheckState = (typeof CHECK_STATES)[number];

export interface GateResult {
  id: GateId;
  passed: boolean;
  detail: string;
}

export interface ArtifactFacts {
  /** The candidate text: a specification, a plan or a patch. */
  text: string;
  /** Whether the patch applies to the base, when the candidate is a patch. */
  patchApplies?: boolean;
  /** CI state for the candidate, when the stage runs checks. */
  checks?: CheckState;
  /** Engine fact: the producer result passed the contract checks. Missing is a failed gate. */
  contractValid?: boolean;
  /** Plan fact: the plan covers every requirement. Missing is a failed gate. */
  requirementsCovered?: boolean;
  /** Plan fact: every plan task names its proving test. Missing is a failed gate. */
  tasksHaveTests?: boolean;
}

const REQUIREMENT = /^\s*(?:[-*]\s+)?(?:\*\*)?(R\d+)(?:\*\*)?\s*[:.)]/gm;
const HEADING = /^#{1,3}\s+(.+?)\s*$/gm;
const DELETED = /^diff --git a\/(\S+) b\/\S+\n(?:old mode .*\n|new mode .*\n)*deleted file mode/gm;
const TEST_PATH = /(^|\/)tests?\/|(^|\/)test_[^/]*\.py$|_test\.(py|go)$|\.(test|spec)\.[jt]sx?$/;

function gate(id: GateId, passed: boolean, detail = ""): GateResult {
  return { id, passed, detail };
}

function byteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

export function sectionsGate(text: string, required: readonly string[]): GateResult {
  const have = new Set([...text.matchAll(HEADING)].map((match) => (match[1] ?? "").toLowerCase()));
  const missing = required.filter((section) => !have.has(section.toLowerCase()));
  return gate(
    "required_sections",
    missing.length === 0,
    missing.length > 0 ? `missing: ${missing.join(", ")}` : "",
  );
}

export function requirementIds(text: string): string[] {
  const ids = new Set([...text.matchAll(REQUIREMENT)].map((match) => match[1] ?? ""));
  return [...ids]
    .filter((id) => id.length > 0)
    .sort((left, right) => Number(left.slice(1)) - Number(right.slice(1)));
}

export function requirementsGate(text: string): GateResult {
  const ids = requirementIds(text);
  return gate(
    "requirement_ids",
    ids.length > 0,
    ids.length > 0 ? "" : "no requirement written as `R1: ...`",
  );
}

export function maxSizeGate(text: string, maxBytes: number | null): GateResult {
  const bytes = byteLength(text);
  const passed = maxBytes === null || bytes <= maxBytes;
  return gate("max_size", passed, passed ? "" : `${bytes} bytes > ${maxBytes}`);
}

export function patchGate(applies: boolean, whyNot = ""): GateResult {
  return gate("patch_applies", applies, applies ? "" : whyNot || "the patch does not apply");
}

export function checksGate(checks: CheckState): GateResult {
  return gate(
    "required_checks_pass",
    checks === "success",
    checks === "success" ? "" : `required checks: ${checks}`,
  );
}

export function deletedTestsGate(text: string): GateResult {
  const deleted = [...text.matchAll(DELETED)]
    .map((match) => match[1] ?? "")
    .filter((path) => TEST_PATH.test(path));
  return gate(
    "no_tests_deleted",
    deleted.length === 0,
    deleted.length > 0 ? `deletes ${deleted.slice(0, 5).join(", ")}` : "",
  );
}

function factGate(
  id: GateId,
  fact: boolean | undefined,
  missing: string,
  failed: string,
): GateResult {
  if (fact === undefined) return gate(id, false, missing);
  return gate(id, fact, fact ? "" : failed);
}

/**
 * Run the gates the rubric asks for, in the rubric's order. A gate whose facts are not available for this
 * artifact is refused rather than assumed to pass: a missing contract, stage fact, patch or CI state cannot be
 * silent.
 */
export function runGates(rubric: Rubric, facts: ArtifactFacts): GateResult[] {
  return rubric.gates.map((id) => {
    switch (id) {
      case "contract_valid":
        return factGate(
          "contract_valid",
          facts.contractValid,
          "the producer result was not validated",
          "the producer result failed the contract",
        );
      case "required_sections":
        return sectionsGate(facts.text, rubric.requiredSections);
      case "requirement_ids":
        return requirementsGate(facts.text);
      case "max_size":
        return maxSizeGate(facts.text, rubric.maxBytes);
      case "requirements_covered":
        return factGate(
          "requirements_covered",
          facts.requirementsCovered,
          "the requirement coverage was not checked",
          "the plan does not cover every requirement",
        );
      case "tasks_have_tests":
        return factGate(
          "tasks_have_tests",
          facts.tasksHaveTests,
          "the task tests were not checked",
          "a task has no test",
        );
      case "patch_applies":
        return facts.patchApplies === undefined
          ? gate("patch_applies", false, "the patch was not checked")
          : patchGate(facts.patchApplies);
      case "required_checks_pass":
        return facts.checks === undefined
          ? gate("required_checks_pass", false, "the checks were not reported")
          : checksGate(facts.checks);
      case "no_tests_deleted":
        return deletedTestsGate(facts.text);
      default: {
        const unknown: never = id;
        throw new Error(`unknown gate ${String(unknown)}`);
      }
    }
  });
}

export function failedGates(results: readonly GateResult[]): GateResult[] {
  return results.filter((result) => !result.passed);
}

export function gateSummary(results: readonly GateResult[]): string {
  return failedGates(results)
    .map((result) => `${result.id}${result.detail ? `: ${result.detail}` : ""}`)
    .join("; ");
}
