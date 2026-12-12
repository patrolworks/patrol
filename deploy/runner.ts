#!/usr/bin/env bun
/**
 * Runs the deploys the bridge was asked for: `<state_dir>/deploy/requests` in, `results` out, one at a time. The
 * command is derived from the operator configuration; nothing in a request says what to run.
 */
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";

export type RunnerDeps = {
  stateDir: string;
  command(repo: string): string[] | null;
  run(argv: string[], env: Record<string, string>): Promise<{ code: number; out: string }>;
  log(line: string): void;
  /** A deploy that did not end by itself may have left its module draining. */
  interrupted?(repo: string): Promise<void>;
};

type Request = { id: string; repo: string; card: string; sha: string; confirm: boolean };
type Status = "ok" | "confirm" | "failed";

/** The script's exit code when it wants `/deploy confirm`. */
export const NEEDS_CONFIRM = 3;
const MESSAGE = 4000;

export async function runPending(deps: RunnerDeps): Promise<number> {
  const at = (name: string) => join(deps.stateDir, "deploy", name);
  for (const name of ["requests", "running", "results", "bad"]) mkdirSync(at(name), { recursive: true, mode: 0o700 });
  const unlock = lock(at("lock"));
  if (!unlock) return 0;
  try {
    // Left by a runner that died: what it did is unknown, so it is said and not repeated.
    for (const name of files(at("running"))) {
      const request = read(join(at("running"), name));
      if (!request) renameSync(join(at("running"), name), join(at("bad"), name));
      else {
        answer(at("results"), request, "failed", "interrupted: check what is installed before asking again");
        rmSync(join(at("running"), name));
        await deps.interrupted?.(request.repo);
      }
    }
    let ran = 0;
    for (const name of files(at("requests"))) {
      const request = read(join(at("requests"), name));
      if (!request) {
        deps.log(`set aside: ${name}`);
        refuse(at("results"), join(at("requests"), name));
        renameSync(join(at("requests"), name), join(at("bad"), name));
        continue;
      }
      renameSync(join(at("requests"), name), join(at("running"), name));
      const [status, message] = await perform(deps, request);
      deps.log(`${request.card} ${request.repo} ${request.sha.slice(0, 12)}: ${status}`);
      answer(at("results"), request, status, message);
      rmSync(join(at("running"), name));
      ran += 1;
    }
    return ran;
  } finally {
    unlock();
  }
}

async function perform(deps: RunnerDeps, request: Request): Promise<[Status, string]> {
  const argv = deps.command(request.repo);
  if (!argv) return ["failed", `no deploy is configured for ${request.repo}`];
  try {
    const { code, out } = await deps.run(argv, {
      PATROL_REPO: request.repo,
      PATROL_SHA: request.sha,
      PATROL_CARD: request.card,
      PATROL_CONFIRM: request.confirm ? "1" : "",
    });
    // Above 128 the script was killed: it undid nothing.
    if (code > 128) await deps.interrupted?.(request.repo);
    return [code === 0 ? "ok" : code === NEEDS_CONFIRM ? "confirm" : "failed", out];
  } catch (error) {
    return ["failed", (error as Error).message];
  }
}

function answer(folder: string, request: Request, status: Status, message: string): void {
  const result = { id: request.id, card: request.card, status, message: message.trim().slice(-MESSAGE) };
  const path = join(folder, `${request.id}.json`);
  writeFileSync(`${path}.tmp`, JSON.stringify(result), { mode: 0o600 });
  renameSync(`${path}.tmp`, path);
}

/** Said on the issue when the request names a card; without an answer the bridge would show it as waiting. */
function refuse(folder: string, path: string): void {
  try {
    const raw = JSON.parse(readFileSync(path, "utf8")) as { id?: unknown; card?: unknown };
    if (typeof raw.card !== "string" || !/^[A-Za-z0-9_-]{1,40}$/.test(raw.card)) return;
    const id = String(raw.id)
      .replace(/[^A-Za-z0-9_-]/g, "-")
      .slice(0, 80);
    const request = { id, card: raw.card } as Request;
    answer(folder, request, "failed", "the deploy service refused the request: nothing was run");
  } catch {
    // Not even JSON: nothing says whom to answer.
  }
}

/** The values reach a script's environment: each is held to its shape. */
function read(path: string): Request | null {
  try {
    const raw = JSON.parse(readFileSync(path, "utf8")) as Request;
    const fine =
      /^[A-Za-z0-9_-]{1,80}$/.test(raw.id) &&
      /^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(raw.repo) &&
      /^[A-Za-z0-9_-]{1,40}$/.test(raw.card) &&
      /^[0-9a-f]{40}$/.test(raw.sha) &&
      typeof raw.confirm === "boolean";
    return fine ? raw : null;
  } catch {
    return null;
  }
}

/** Oldest first. */
function files(folder: string): string[] {
  return readdirSync(folder)
    .filter((name) => name.endsWith(".json"))
    .map((name) => ({ name, at: statSync(join(folder, name)).mtimeMs }))
    .sort((a, b) => a.at - b.at || a.name.localeCompare(b.name))
    .map((file) => file.name);
}

function lock(path: string): (() => void) | null {
  if (existsSync(path)) {
    const pid = Number(readFileSync(path, "utf8"));
    if (alive(pid)) return null;
    rmSync(path, { force: true });
  }
  try {
    const fd = openSync(path, "wx", 0o600);
    writeSync(fd, String(process.pid));
    closeSync(fd);
  } catch {
    return null;
  }
  return () => rmSync(path, { force: true });
}

function alive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}
