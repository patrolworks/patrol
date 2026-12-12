import { knownForms } from "../../../../contract/redact/redact.ts";

/** Prevent a service credential from being reflected to the browser, including across chunk boundaries. */
export function redactStream(
  input: ReadableStream<Uint8Array>,
  secrets: readonly string[],
): ReadableStream<Uint8Array> {
  const values = [
    ...new Set(
      secrets.filter(Boolean).flatMap((value) => {
        const forms = knownForms(value);
        // A URL can carry the password where the URL's own forms do not reach it: the password is a value of its own.
        try {
          const { password } = new URL(value);
          if (password) {
            forms.push(...knownForms(password));
            try {
              const decoded = decodeURIComponent(password);
              if (decoded !== password) forms.push(...knownForms(decoded));
            } catch {
              // A percent escape that cannot be decoded is still a form of the encoded password above.
            }
          }
        } catch {
          // Not a URL: the value's own forms are all there is.
        }
        return forms;
      }),
    ),
  ];
  if (values.length === 0) return input;
  const needles = values.map((value) => Buffer.from(value));
  const replacement = Buffer.from("[redacted]");
  let pending = Buffer.alloc(0);
  const transform = (controller: TransformStreamDefaultController<Uint8Array>, final: boolean) => {
    let retain = 0;
    if (!final) {
      for (const needle of needles) {
        for (let length = Math.min(needle.length - 1, pending.length); length > retain; length--) {
          if (pending.subarray(pending.length - length).equals(needle.subarray(0, length))) {
            retain = length;
            break;
          }
        }
      }
    }
    const limit = pending.length - retain;
    let cursor = 0;
    while (cursor < limit) {
      let index = pending.length;
      let match: Buffer | undefined;
      for (const needle of needles) {
        const found = pending.indexOf(needle, cursor);
        if (found >= 0 && found < index) {
          index = found;
          match = needle;
        }
      }
      if (!match || index >= limit) break;
      if (index > cursor) controller.enqueue(pending.subarray(cursor, index));
      controller.enqueue(replacement);
      cursor = index + match.length;
    }
    const end = Math.max(cursor, limit);
    if (end > cursor) controller.enqueue(pending.subarray(cursor, end));
    pending = Buffer.from(pending.subarray(end));
  };
  return input.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        pending = Buffer.concat([pending, chunk]);
        transform(controller, false);
      },
      flush(controller) {
        transform(controller, true);
      },
    }),
  );
}
