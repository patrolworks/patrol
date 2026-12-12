/** Which side of the reusable install workflow a run is on, decided by inputs and never by `event_name`. */
export type CallInputs = {
  repository?: string;
  ref?: string;
  cases?: string;
  omnipatrol?: string;
  tracepatrol?: string;
  contextpatrol?: string;
};

export type CallMode =
  | { mode: "standalone" }
  | { mode: "caller"; module: "omnipatrol" | "tracepatrol" | "contextpatrol"; sha: string }
  | { mode: "invalid"; reason: string };

const SHA = /^[0-9a-f]{40}$/;
const REPOSITORY = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const MODULES = ["omnipatrol", "tracepatrol", "contextpatrol"] as const;
type Module = (typeof MODULES)[number];

/**
 * A reusable workflow sees the caller's `github` context: on a pull request, `event_name` is `pull_request`, not
 * `workflow_call`. The only safe discriminator is the set of inputs the caller passed, validated as a whole.
 */
export function callMode(inputs: CallInputs, eventName: string): CallMode {
  const repository = (inputs.repository ?? "").trim();
  const ref = (inputs.ref ?? "").trim();
  const cases = (inputs.cases ?? "").trim();
  const omnipatrol = (inputs.omnipatrol ?? "").trim();
  const tracepatrol = (inputs.tracepatrol ?? "").trim();
  const contextpatrol = (inputs.contextpatrol ?? "").trim();
  const given = [repository, ref, cases, omnipatrol, tracepatrol, contextpatrol];
  if (given.every((value) => value === "")) {
    if (eventName === "workflow_call") return { mode: "invalid", reason: "a reusable call needs its inputs" };
    return { mode: "standalone" };
  }
  if (!repository || !REPOSITORY.test(repository)) return { mode: "invalid", reason: "invalid repository" };
  if (!ref || !SHA.test(ref)) return { mode: "invalid", reason: "invalid ref" };
  const module = MODULES.find((id) => id === cases);
  if (!module) return { mode: "invalid", reason: "cases must name exactly one module" };
  const own = { omnipatrol, tracepatrol, contextpatrol }[module];
  const foreign =
    (module === "omnipatrol" ? tracepatrol + contextpatrol : "") +
    (module === "tracepatrol" ? omnipatrol + contextpatrol : "") +
    (module === "contextpatrol" ? omnipatrol + tracepatrol : "");
  if (foreign !== "") return { mode: "invalid", reason: "only the case's own SHA input may be set" };
  if (!own || !SHA.test(own)) return { mode: "invalid", reason: "invalid module sha" };
  return { mode: "caller", module, sha: own };
}
