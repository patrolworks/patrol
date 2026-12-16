/** Task envelope contract: the single input document of one candidate execution. */

import type { Stage } from "./stages.ts";

export type InputRef = {
  kind: string;
  id: string;
  sha256: string;
};

export type IssueRef = {
  number: number;
  snapshot_sha256: string;
};

export type RepositoryRef = {
  base_sha: string;
  expected_head_sha: string;
};

export type ProfileRef = {
  name: string;
  sha256: string;
};

export type TaskLimits = {
  deadline_seconds: number;
};

export type TaskEnvelope = {
  schema_version: 1;
  execution_id: string;
  card_id: string;
  generation: number;
  stage: Stage;
  attempt: number;
  /**
   * Opaque candidate identity: the producer slot (A/B/C) in a producer envelope, the blind
   * candidateId in a reviewer envelope. Never a structure the reviewer can map back to a slot.
   */
  candidate: string;
  issue: IssueRef;
  repository: RepositoryRef;
  profile: ProfileRef;
  inputs: InputRef[];
  feedback: string[];
  limits: TaskLimits;
};
