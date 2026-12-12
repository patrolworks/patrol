/**
 * What the install-e2e job has to find on its runner before it can run an install: a container engine that answers,
 * and the two tools every step of an install uses. Each proof answers one line the job prints, and whether it is met.
 * Nothing here names an engine or a platform: the runtime port says which engine this machine gets.
 */
import type { ContainerRuntime } from "../../contract/runtime/index.ts";
import { type Exec, firstLine, why } from "./exec.ts";

export type Probe = { ok: boolean; detail: string };

export const SERVICE_MANAGERS = ["platform", "foreground"] as const;
/** `platform` is the adapter of the deploy for this machine; `foreground` is the supervised processes of this job. */
export type ServiceManagerChoice = (typeof SERVICE_MANAGERS)[number];

/** The container the probe asks for: a name no installation of the family ever uses. */
export const PROBE_CONTAINER = "patrol-install-e2e-probe";

/**
 * The engine the job builds and runs containers with, whichever this platform gets. A binary that is not there
 * answers like a container that is not there, so the executor's own 127 is what tells the two apart; anything else
 * than an absence has to be the engine saying why it did not answer.
 */
export async function probeEngine(exec: Exec, runtime: ContainerRuntime): Promise<Probe> {
  const asked = await exec([runtime.cli, "inspect", PROBE_CONTAINER]);
  if (asked.code === 127) return { ok: false, detail: `${runtime.cli} is not installed` };
  if (asked.code === 0 || /no such|not found/i.test(`${asked.out} ${asked.err}`))
    return { ok: true, detail: `${runtime.kind} answers as ${runtime.cli}` };
  return { ok: false, detail: `${runtime.kind} does not answer: ${why(asked)}` };
}

/** The two tools every step of an install uses: nothing is cloned, built or configured without them. */
export async function probeTools(exec: Exec): Promise<Probe> {
  const found: string[] = [];
  const missing: string[] = [];
  for (const tool of ["bun", "git"] as const) {
    const result = await exec([tool, "--version"]);
    if (result.code === 0) found.push(`${tool} ${firstLine(result.out)}`);
    else missing.push(`${tool} does not answer: ${why(result)}`);
  }
  return missing.length === 0 ? { ok: true, detail: found.join(", ") } : { ok: false, detail: missing.join("; ") };
}
