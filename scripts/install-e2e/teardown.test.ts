/**
 * The teardown of a run, against the engine's own listings: the columns each resource really prints, the names of
 * another installation never touched, and a listing that did not answer failing the cleanup instead of passing for an
 * empty engine. The last one is what left a volume and a network behind in the hosted validation.
 */
import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ServiceManager } from "../../deploy/platform/manager.ts";
import { FAMILY_CONTAINER, FAMILY_VOLUME, type Run, residueNetwork, teardown, teardownVerbs } from "./live.ts";

const HOSTED = { CI: "true", GITHUB_ACTIONS: "true", RUNNER_TEMP: "/tmp", RUNNER_ENVIRONMENT: "github-hosted" };

/** An engine that answers what the test says it holds, and takes a name out of its listing when it is removed. */
function engine(answers: (argv: readonly string[]) => { code?: number; out?: string } | undefined) {
  const seen: string[] = [];
  const run: Run = async (argv) => {
    seen.push(argv.join(" "));
    const given = answers(argv);
    const answer = { code: given?.code ?? 0, out: given?.out ?? "", err: "" };
    return answer;
  };
  return { seen, run };
}

test("each resource is listed with the column the engine prints", () => {
  // Docker: containers are `.Names`; volumes and networks are `.Name`. One template for the three is the defect.
  expect(teardownVerbs.docker.containers.join(" ")).toContain("{{.Names}}");
  expect(teardownVerbs.docker.volumes.join(" ")).toContain("{{.Name}}");
  expect(teardownVerbs.docker.networks.join(" ")).toContain("{{.Name}}");
  expect(teardownVerbs.docker.volumes.join(" ")).not.toContain("{{.Names}}");
  expect(teardownVerbs.docker.networks.join(" ")).not.toContain("{{.Names}}");
  // Apple's engine prints names with `--quiet`, for the same three resources.
  for (const verb of [teardownVerbs.apple.containers, teardownVerbs.apple.volumes, teardownVerbs.apple.networks])
    expect(verb.join(" ")).toContain("--quiet");
  // And the removals are each resource's own: a volume is not removed with the container verb.
  expect(teardownVerbs.docker.removeVolume("v").join(" ")).toBe("volume rm v");
  expect(teardownVerbs.docker.removeNetwork("n").join(" ")).toBe("network rm n");
  expect(teardownVerbs.docker.remove("c").join(" ")).toBe("rm --force c");
  expect(teardownVerbs.apple.removeVolume("v").join(" ")).toBe("volume delete v");
  expect(teardownVerbs.apple.removeNetwork("n").join(" ")).toBe("network delete n");
});

test("the family's own resources are taken back, and another installation's are left alone", async () => {
  const containers = ["patrol-postgres", "patrol-shell", "someone-elses-api"];
  const volumes = ["patrol_postgres", "other_volume"];
  const networks = ["patrol", "e2eabc123", "bridge", "host"];
  const { seen, run } = engine((argv) => {
    const verb = argv.slice(1).join(" ");
    const name = argv.at(-1) ?? "";
    if (verb.startsWith("ps -a")) return { out: `${containers.join("\n")}\n` };
    if (verb.startsWith("volume ls")) return { out: `${volumes.join("\n")}\n` };
    if (verb.startsWith("network ls")) return { out: `${networks.join("\n")}\n` };
    if (verb.startsWith("stop ")) return { out: "" };
    if (verb.startsWith("rm --force ")) {
      const at = containers.indexOf(name);
      if (at >= 0) containers.splice(at, 1);
      return { out: "" };
    }
    if (verb.startsWith("volume rm ")) {
      const at = volumes.indexOf(name);
      if (at >= 0) volumes.splice(at, 1);
      return { out: "" };
    }
    if (verb.startsWith("network rm ")) {
      const at = networks.indexOf(name);
      if (at >= 0) networks.splice(at, 1);
      return { out: "" };
    }
    return { out: "" };
  });
  const removed = await teardown({ run, kind: "docker", cli: "docker", env: HOSTED, user: "runner", log: () => {} });
  expect(removed).toEqual([
    "container patrol-postgres",
    "container patrol-shell",
    "volume patrol_postgres",
    "network patrol",
    "network e2eabc123",
  ]);
  // Nothing of a stranger is stopped, removed or listed for removal.
  for (const forbidden of ["someone-elses-api", "other_volume", "bridge", "host"]) {
    expect(seen.some((line) => line.includes(forbidden))).toBe(false);
  }
  // The three listings happened, each with its own column.
  expect(seen).toContain("docker ps -a --format {{.Names}}");
  expect(seen).toContain("docker volume ls --format {{.Name}}");
  expect(seen).toContain("docker network ls --format {{.Name}}");
});

test("a listing that did not answer fails the cleanup, instead of passing for an empty engine", async () => {
  const { run } = engine((argv) => {
    if (argv.slice(1).join(" ").startsWith("volume ls")) return { code: 1, out: "" };
    return { out: "" };
  });
  await expect(
    teardown({
      run,
      kind: "docker",
      cli: "docker",
      env: HOSTED,
      user: "runner",
      log: () => {},
    }),
  ).rejects.toThrow("docker volume ls --format {{.Name}}:");
});

test("the family patterns are the only ones taken back, and they are the ones the deploy names", () => {
  for (const name of [
    "patrol-postgres",
    "omnipatrol-api",
    "tracepatrol-gateway",
    "patrol-contextpatrol",
    "e2eabc123-shell",
  ])
    expect([name, FAMILY_CONTAINER.test(name)]).toEqual([name, true]);
  for (const name of ["lastro-api", "forgejo-postgres", "someone-elses-db"])
    expect(FAMILY_CONTAINER.test(name)).toBe(false);
  expect(FAMILY_VOLUME.test("patrol_postgres")).toBe(true);
  expect(FAMILY_VOLUME.test("lastro_recebiveis_20261110")).toBe(false);
  for (const name of ["patrol", "e2eabc123"]) expect([name, residueNetwork(name)]).toEqual([name, true]);
  for (const name of ["bridge", "host", "agents"]) expect([name, residueNetwork(name)]).toEqual([name, false]);
});

/** A unit of the instance, as the deploy writes it, and a manager whose units this test can stop. */
function instance(state: string, names: string[]) {
  mkdirSync(join(state, "foreground"), { recursive: true });
  for (const name of names)
    writeFileSync(
      join(state, "foreground", `${name}.unit.json`),
      JSON.stringify({
        name,
        command: "/bin/sh",
        args: ["-c", "true"],
        env: {},
        workdir: state,
        keepAlive: true,
        runAtLoad: true,
        logs: join(state, "logs", `${name}.log`),
      }),
    );
  const running = new Set(names);
  const stopped: string[] = [];
  const manager: ServiceManager = {
    async install() {},
    async start() {},
    async stop(unit) {
      stopped.push(unit.name);
      running.delete(unit.name);
    },
    async restart() {},
    async status() {
      return "stopped";
    },
    async remove() {},
    installed() {
      return true;
    },
    async running(unit) {
      return running.has(unit.name);
    },
  };
  return { manager, stopped, running };
}

test("the instance's units are stopped before its containers, so a keep-alive service cannot recreate them", async () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-teardown-units-"));
  const state = join(home, ".patrol");
  const units = instance(state, ["patrol-deploy", "patrol-shell"]);
  // The engine lists its container again whenever it is asked, for as long as a unit is alive: that is the recreation.
  const containers = ["patrol-postgres"];
  const order: string[] = [];
  const run: Run = async (argv) => {
    const verb = argv.slice(1).join(" ");
    if (verb.startsWith("ps -a")) {
      if (units.running.size > 0) containers.splice(0, containers.length, "patrol-postgres");
      return { code: 0, out: `${containers.join("\n")}\n`, err: "" };
    }
    if (verb.startsWith("volume ls") || verb.startsWith("network ls")) return { code: 0, out: "", err: "" };
    if (verb.startsWith("stop ")) return { code: 0, out: "", err: "" };
    order.push(verb);
    if (verb.startsWith("rm --force ")) containers.splice(0, containers.length);
    return { code: 0, out: "", err: "" };
  };
  const removed = await teardown({
    run,
    state,
    units: "foreground",
    manager: units.manager,
    kind: "docker",
    cli: "docker",
    env: HOSTED,
    user: "runner",
    log: () => {},
  });
  // deploy first, then the shell; both stopped before the container was removed.
  expect(units.stopped).toEqual(["patrol-deploy", "patrol-shell"]);
  expect(order).toEqual(["rm --force patrol-postgres"]);
  expect(removed).toEqual(["container patrol-postgres"]);
  expect(units.running.size).toBe(0);
});

test("a unit that does not stop fails the cleanup, and the containers are not touched", async () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-teardown-refuses-"));
  const state = join(home, ".patrol");
  const units = instance(state, ["patrol-shell"]);
  units.manager.stop = async () => {
    throw new Error("did not stop: 1 process(es) of its group 42 are still there (43)");
  };
  const ran: string[] = [];
  const run: Run = async (argv) => {
    ran.push(argv.join(" "));
    if (argv.slice(1).join(" ").startsWith("ps -a")) return { code: 0, out: "patrol-postgres\n", err: "" };
    return { code: 0, out: "", err: "" };
  };
  await expect(
    teardown({
      run,
      state,
      units: "foreground",
      manager: units.manager,
      kind: "docker",
      cli: "docker",
      env: HOSTED,
      user: "runner",
      log: () => {},
    }),
  ).rejects.toThrow("did not stop this instance's units, so its containers were not touched");
  // Not one removal reached the engine: a container removed under a live supervisor comes back.
  expect(ran.some((line) => line.includes("rm "))).toBe(false);
});
