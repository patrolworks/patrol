/** One shape for everything that went wrong (`patrol.problem.v1`), so repetitions can be counted. */

export const PROBLEM_SCHEMA = "patrol.problem.v1" as const;
export const PROBLEM_KINDS = [
  "quota",
  "infra",
  "contract",
  "checkout",
  "ineligible",
  "ci",
  "blocked",
] as const;
export type ProblemKind = (typeof PROBLEM_KINDS)[number];

export type ProblemDefinition = {
  retryable: boolean;
  description: string;
};

/** Typed registry of known problems; consumers can group by kind without stringly-typed checks. */
export const PROBLEM_REGISTRY: Record<ProblemKind, ProblemDefinition> = {
  quota: { retryable: true, description: "Provider usage or rate limit reached." },
  infra: {
    retryable: true,
    description: "Runtime, harness or environment failed before a result.",
  },
  contract: { retryable: false, description: "A task or result did not satisfy the contract." },
  checkout: {
    retryable: false,
    description: "The expected checkout or commit could not be observed.",
  },
  ineligible: { retryable: false, description: "No candidate reached the review bar." },
  ci: { retryable: true, description: "A required check failed or could not finish cleanly." },
  blocked: {
    retryable: false,
    description: "The workflow needs an operator decision or prerequisite.",
  },
};

export type ProblemRow = {
  card_id: string;
  /** The issue a person knows the card by. */
  issue: string;
  execution_id: string | null;
  kind: ProblemKind;
  signature: string;
  summary: string;
  at: number;
};

export type ProblemGroup = {
  kind: ProblemKind;
  signature: string;
  count: number;
  issues: string[];
  last: number;
  example: string;
};

export function isProblemKind(value: string): value is ProblemKind {
  return (PROBLEM_KINDS as readonly string[]).includes(value);
}

export function signature(summary: string): string {
  let text = summary.toLowerCase().trim();
  const noise: Array<[RegExp, string]> = [
    [/\b[a-z]{3} \d{1,2}(?:st|nd|rd|th)?, \d{4},? \d{1,2}:\d{2} ?[ap]m\b/g, "<time>"],
    [/\b(?:[a-z]-)?[0-9a-f]{7,64}\b/g, "<id>"],
    [/https?:\/\/\S+/g, "<url>"],
    [/\d+/g, "#"],
    [/\s+/g, " "],
  ];
  for (const [pattern, replacement] of noise) text = text.replace(pattern, replacement);
  return text.slice(0, 200);
}

export function classify(reason: string): ProblemKind {
  if (reason.startsWith("quota: ")) return "quota";
  if (
    reason.startsWith("invalid result") ||
    reason.startsWith("result observed") ||
    reason.includes("final message")
  ) {
    return "contract";
  }
  if (reason.startsWith("contract")) return "contract";
  if (reason.startsWith("checkout")) return "checkout";
  // A blocked step is a decision the workflow waits on, never infrastructure that failed. Only the explicit
  // blocked prefixes count: an infra/other reason that happens to mention "blocked" stays in its own kind.
  const lowered = reason.trimStart().toLowerCase();
  if (
    lowered.startsWith("producer blocked") ||
    lowered.startsWith("blocked:") ||
    lowered === "blocked"
  ) {
    return "blocked";
  }
  if (reason.toLowerCase().includes("no eligible") || reason.toLowerCase().includes("ineligible"))
    return "ineligible";
  if (reason.toLowerCase().includes("ci ")) return "ci";
  return "infra";
}

export function group(rows: readonly ProblemRow[]): ProblemGroup[] {
  const groups = new Map<string, ProblemRow[]>();
  for (const row of rows) {
    const key = `${row.kind}\0${row.signature}`;
    const list = groups.get(key);
    if (list) list.push(row);
    else groups.set(key, [row]);
  }
  const out: ProblemGroup[] = [];
  for (const list of groups.values()) {
    const last = list.reduce((best, row) => (row.at >= best.at ? row : best));
    out.push({
      kind: last.kind,
      signature: last.signature,
      count: list.length,
      issues: [...new Set(list.map((row) => row.issue))].sort(),
      last: last.at,
      example: last.summary,
    });
  }
  return out.sort((a, b) => b.count - a.count || b.last - a.last);
}
