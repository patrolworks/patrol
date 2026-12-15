/** Rubric contract (`patrol.rubric.v1`), shared with the pure decision kernel. */

import type { Phase } from "./stages.ts";

export const RUBRIC_SCHEMA = "patrol.rubric.v1" as const;

export const GATE_IDS = [
  "contract_valid",
  "required_sections",
  "requirement_ids",
  "max_size",
  "requirements_covered",
  "tasks_have_tests",
  "patch_applies",
  "required_checks_pass",
  "no_tests_deleted",
] as const;
export type GateId = (typeof GATE_IDS)[number];

export type AnchorScore = "0" | "1" | "2" | "3" | "4";
export type CategoryAnchors = Partial<Record<AnchorScore, string>>;

export type RubricCategory = {
  id: string;
  weight: number;
  floor: number;
  question: string;
  /** Optional per-category anchors for scores 0..4; the global scale lives in the scoring kernel. */
  anchors?: CategoryAnchors;
};

export type Rubric = {
  schema: typeof RUBRIC_SCHEMA;
  stage: Phase;
  threshold: number;
  tie_margin?: number;
  max_bytes?: number | null;
  required_sections?: string[];
  gates: GateId[];
  categories: RubricCategory[];
};
