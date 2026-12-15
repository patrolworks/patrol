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

export type RubricCategory = {
  id: string;
  weight: number;
  floor: number;
  question: string;
};

export type Rubric = {
  schema: typeof RUBRIC_SCHEMA;
  stage: Phase;
  threshold: number;
  /** Defaults to 0 when omitted from the document. */
  tie_margin?: number;
  /** Defaults to null when omitted from the document. */
  max_bytes?: number | null;
  /** Defaults to [] when omitted from the document. */
  required_sections?: string[];
  gates: GateId[];
  categories: RubricCategory[];
};
