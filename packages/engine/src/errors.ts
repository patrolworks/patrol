/** Stable engine error codes, so the CLI and tests branch without parsing messages. */

export type EngineErrorCode =
  | "input"
  | "blind"
  | "card"
  | "state"
  | "config"
  | "workflow"
  | "phase"
  | "plugin"
  | "rubric"
  | "harness"
  | "contract"
  | "score"
  | "selection"
  | "store";

export class EngineError extends Error {
  readonly code: EngineErrorCode;

  constructor(code: EngineErrorCode, message: string) {
    super(message);
    this.name = "EngineError";
    this.code = code;
  }
}
