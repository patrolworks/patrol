export type RequestToken = {
  signal: AbortSignal;
  isCurrent: () => boolean;
};

export type RequestGuard = {
  begin: () => RequestToken;
  cancel: () => void;
};

/** Coordinates overlapping async requests so only the latest non-cancelled request may commit state. */
export function createRequestGuard(): RequestGuard {
  let seq = 0;
  let activeController: AbortController | null = null;

  return {
    begin() {
      seq += 1;
      const id = seq;
      activeController?.abort();
      const controller = new AbortController();
      activeController = controller;
      return {
        signal: controller.signal,
        isCurrent: () => seq === id && !controller.signal.aborted,
      };
    },
    cancel() {
      seq += 1;
      activeController?.abort();
      activeController = null;
    },
  };
}
