/**
 * The family's one policy for masking credentials in text and in structured values. Pure: no I/O, no dependency, no
 * clock. Every module applies it before a secret can reach a log, a database, a comment or a browser.
 *
 * The base is the kernel policy of TracePatrol, which is the only one with a test suite of its own, plus the formats
 * only ContextPatrol recognized (AWS, certificates, `token:`, an environment line) and the ones only OmniPatrol
 * recognized (`sk-`, `Bearer`, JWT). The list is closed: a new format enters `SECRET_SHAPES` and nowhere else.
 *
 * A mask protects against accidental leakage. It is not a barrier against someone who wants to hide a secret. The one
 * marker is `[redacted]`.
 */

/** The only marker. Anyone searching a log for a masked value searches for this. */
export const REDACTED = "[redacted]";

/** One recognized format, named so a scanner can report which one matched. */
export type SecretShape = { name: string; pattern: RegExp };

/**
 * Every pattern takes time in proportion to the text: none retries a long run from each of its positions. Text arrives
 * from outside, megabytes at a time.
 */
const SHAPES: readonly SecretShape[] = [
  {
    name: "private key",
    // Cut off before its end, it is masked to the end.
    pattern:
      /-----BEGIN [A-Z0-9 ]{0,40}(?:PRIVATE KEY|CERTIFICATE)-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,40}(?:PRIVATE KEY|CERTIFICATE)-----|$)/g,
  },
  { name: "bearer", pattern: /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}\b/gi },
  { name: "basic", pattern: /\b(Basic\s+)[A-Za-z0-9+/=]{8,}\b/gi },
  { name: "aws access key", pattern: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b/g },
  { name: "github fine-grained token", pattern: /\bgithub_pat_[A-Za-z0-9_]{12,}\b/g },
  { name: "github token", pattern: /\bgh[pousr]_[A-Za-z0-9]{12,}\b/g },
  { name: "langfuse key", pattern: /\b(?:sk|pk)-lf-[A-Za-z0-9_-]{8,}\b/g },
  // Ten after the dash, not sixteen: the bridge masked a delta that only grew to a short `sk-` token, and a floor
  // high enough to miss it was a leak, not a precision.
  { name: "api key", pattern: /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{10,}\b/g },
  { name: "slack token", pattern: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g },
  { name: "google api key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
];

/**
 * `user:password@` in any scheme: the whole credential goes, the user included — a credential is often carried in the
 * user field itself (`https://<token>:x-oauth-basic@host`). A url with no password is not a credential and is left alone.
 */
const URL_CREDENTIAL = /\b([a-z][a-z0-9+.-]{0,31}:\/\/)([^:@/\s]+):([^@/\s]+)@/gi;

/**
 * `name = value` and `name: value` in free text: a shell line, a YAML document, a query string, a quoted map, a
 * header. The value ends at a space, a comma, a semicolon or a quote, and a value that is already the marker is left
 * alone, which is what makes the mask idempotent.
 */
const TEXT_NAME =
  "aws[_-]?secret[_-]?access[_-]?key|aws[_-]?access[_-]?key[_-]?id|api[_-]?key|apikey|secret(?:[_-]?key)?|" +
  "access[_-]?key|private[_-]?key|password|passwd|token|auth[_-]?token|access[_-]?token|refresh[_-]?token|" +
  "authorization|cookie|set-cookie|credential|_authToken|AccountKey";
/**
 * A quoted value may carry the quote it is quoted with, escaped (`"a\"b"`), and may span lines (a template literal, a
 * multi-line string). Each alternative consumes one character or one escape at a time and the two are disjoint, so the
 * cost stays linear in the length of the text — an unclosed quote is the case that punishes a nested quantifier.
 */
const QUOTED = (quote: string) => `${quote}(?:[^${quote}\\\\]|\\\\[\\s\\S])*${quote}`;
const TEXT_VALUE = `${QUOTED('"')}|${QUOTED("'")}|${QUOTED("`")}|[^\\s,;]+`;
const TEXT_PATTERN = new RegExp(`\\b((?:[A-Za-z0-9_]*[_-])?(?:${TEXT_NAME})["']?\\s*[:=]\\s*)(?:${TEXT_VALUE})`, "gi");

/** Each run of token characters, once. */
const DOTTED = /(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]+/g;

/** A JSON Web Token: two parts that start as base64 JSON, and a signature. */
function maskJwt(run: string): string {
  const parts = run.split(".");
  // Written as it goes: moving the rest of the list for each token would be quadratic.
  const out: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const head = parts[i] as string;
    const claims = parts[i + 1] ?? "";
    const start = head.indexOf("eyJ");
    if (
      start >= 0 &&
      head.length - start >= 13 &&
      claims.startsWith("eyJ") &&
      claims.length >= 13 &&
      (parts[i + 2] ?? "").length >= 10
    ) {
      out.push(head.slice(0, start) + REDACTED);
      i += 2;
    } else out.push(head);
  }
  return out.join(".");
}

const SECRET_KEY =
  /(?:^|[._-])(authorization|password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|cookie|set-cookie|credential|accountkey|_authtoken|access[_-]?key)(?:$|[._-])/i;

/** OpenTelemetry GenAI attributes whose name has a `token` segment but whose value is a token kind. */
const NOT_SECRET_KEYS = new Set(["gen_ai.token.type", "gen_ai.token.modality"]);

/** `JSON.rawJSON` keeps a number as it was written; TypeScript does not know it yet. */
const raw = JSON as unknown as {
  rawJSON(source: string): unknown;
  isRawJSON(value: unknown): boolean;
};

/** Serialized maps and lists (message content, tool arguments) are masked field by field, and stay JSON. */
function redactJson(input: string): string | null {
  // A byte order mark is not part of the JSON, and `JSON.parse` refuses it.
  const text = input.startsWith("\uFEFF") ? input.slice(1) : input;
  if (!/^\s*[[{]/.test(text)) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text, (_key, value, context?: { source: string }) =>
      typeof value === "number" && context ? raw.rawJSON(context.source) : value,
    );
  } catch (error) {
    // Too deep even to read is not the same as not being JSON.
    return error instanceof RangeError ? REDACTED : null;
  }
  try {
    const clean = JSON.stringify(redactValue(parsed));
    // The text stays byte for byte as it came only when it says exactly what was checked: a repeated key, of which
    // parsing keeps the last, would otherwise carry its first value through unseen.
    const bare = (value: string) => value.replace(/\s/g, "");
    return bare(clean) === bare(text) ? input : clean;
  } catch {
    // Too deep to walk: what cannot be checked is not let through.
    return REDACTED;
  }
}

/** A text with every credential-shaped run masked. */
export function redactText(input: string): string {
  const json = redactJson(input);
  if (json !== null) return json;
  let out = input.replace(DOTTED, maskJwt);
  out = out.replace(URL_CREDENTIAL, `$1${REDACTED}@`);
  for (const shape of SHAPES) out = out.replace(shape.pattern, formatReplacement(shape));
  return out.replace(TEXT_PATTERN, `$1${REDACTED}`);
}

/** `bearer` and `basic` keep their scheme, the rest replace the whole match. */
function formatReplacement(shape: SecretShape): string {
  return shape.name === "bearer" || shape.name === "basic" ? `$1${REDACTED}` : REDACTED;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") return false;
  if (raw.isRawJSON(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/** The same policy by structure: keys by name, strings by content, arrays and JSON kept valid. */
export function redactValue<T>(value: T): T {
  if (typeof value === "string") return redactText(value) as T;
  if (Array.isArray(value)) return value.map((item) => redactValue(item)) as T;
  // Only plain maps are walked: a Date or a byte array is a value, not a container of attributes.
  if (isPlainObject(value)) {
    // `fromEntries` defines each key: assigning `__proto__` would change the prototype and hide the map.
    return Object.fromEntries(
      Object.entries(value).map(([key, member]) => [
        key,
        SECRET_KEY.test(key) && !NOT_SECRET_KEYS.has(key) && member !== null && member !== undefined && member !== ""
          ? REDACTED
          : redactValue(member),
      ]),
    ) as T;
  }
  return value;
}

/** A quoted value under a secret key, as written: parsing keeps only the last of a repeated key. */
const WRITTEN =
  /"(?:authorization|api[_-]?key|secret(?:[_-]?key)?|password|passwd|(?:access|refresh|auth)[_-]?token)"\s*:\s*"(?!\[redacted\]")[^"]+"/i;

/**
 * Whether the mask would hide something, which is not the same as whether it would write the text differently (JSON
 * loses its escapes). For content that cannot be rewritten in place, such as bytes.
 */
export function holdsSecret(input: string): boolean {
  const text = input.startsWith("\uFEFF") ? input.slice(1) : input;
  if (/^\s*[[{]/.test(text)) {
    try {
      const parsed = JSON.parse(text);
      if (JSON.stringify(redactValue(parsed)) !== JSON.stringify(parsed)) return true;
      return (
        WRITTEN.test(text) ||
        SHAPES.some((shape) => text.search(nonGlobal(shape.pattern)) >= 0) ||
        text.replace(DOTTED, maskJwt) !== text ||
        new RegExp(URL_CREDENTIAL.source, "i").test(text)
      );
    } catch (error) {
      if (error instanceof RangeError) return true;
      // Not JSON after all.
    }
  }
  return redactText(text) !== text;
}

/** A copy without the flags that carry position between calls, for `test` and `search` on long texts. */
function nonGlobal(pattern: RegExp): RegExp {
  return new RegExp(pattern.source, pattern.flags.replaceAll("g", ""));
}

/**
 * The closed list of the formats the mask recognizes, named so whoever reports a masked value can say which one matched.
 * The patterns carry no state between calls. (The four `check-secrets` scanners keep their own stricter thresholds: a
 * mask wants recall, a scanner that fails a build wants precision. Unifying them is a card after 1.0.)
 */
export const SECRET_SHAPES: readonly SecretShape[] = Object.freeze(
  SHAPES.map((shape) => ({ name: shape.name, pattern: nonGlobal(shape.pattern) })),
);

/** How one known value can appear, in the encodings a log or a URL uses. */
export function knownForms(value: string): string[] {
  const forms = new Set<string>([value, JSON.stringify(value).slice(1, -1), encodeURIComponent(value)]);
  const base64 = Buffer.from(value, "utf8").toString("base64");
  forms.add(base64);
  forms.add(base64.replaceAll("=", ""));
  return [...forms].filter((form) => form !== "");
}

/**
 * Masks the values the caller already knows (an environment, a secrets file, a database URL) in every form they can
 * take. This is not a replacement for `redactText`: a known value is masked wherever it appears, and an unknown one is
 * still caught by its shape.
 */
export function maskKnown(text: string, values: readonly (string | undefined)[]): string {
  let out = text;
  for (const value of values) {
    if (typeof value !== "string" || value.length < 6) continue;
    for (const form of knownForms(value).sort((a, b) => b.length - a.length)) out = out.split(form).join(REDACTED);
  }
  return out;
}
