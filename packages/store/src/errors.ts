/** Stable error codes for the store, so callers can branch without reading messages. */
export type StoreErrorCode = "open" | "lock" | "migration" | "constraint" | "immutable" | "closed";

export class StoreError extends Error {
  readonly code: StoreErrorCode;

  constructor(code: StoreErrorCode, message: string) {
    super(message);
    this.name = "StoreError";
    this.code = code;
  }
}
