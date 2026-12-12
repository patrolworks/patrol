/** Where an error was raised: the file and line of the first frame of its stack, which is a path and never a message. */
export function whereOf(error: unknown): string | undefined {
  const frame = String((error as { stack?: unknown } | null)?.stack ?? "")
    .split("\n")
    .slice(1)
    .find((line) => /^\s*at /.test(line));
  const found = /([^/\\():\s]+:\d+):\d+\)?\s*$/.exec(frame ?? "");
  return found?.[1];
}

/**
 * A new error with a message of our own that keeps what is safe to say about its cause: its kind, its code and where it was
 * raised. The cause's own message can carry a host, a path or a credential, so it is dropped.
 */
export function wrapped(message: string, cause: unknown): Error {
  return Object.assign(new Error(message), {
    name: cause instanceof Error ? cause.name : "Error",
    code: (cause as { code?: unknown } | null)?.code,
    where: (cause as { where?: unknown } | null)?.where ?? whereOf(cause),
  });
}
