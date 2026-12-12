import { expect, test } from "bun:test";
import { appleRuntime, dockerRuntime } from "../../contract/runtime/index.ts";
import { PROBE_CONTAINER, probeEngine, probeTools } from "./probes.ts";
import { fakeExec } from "./testing.ts";

const ABSENT = { code: 1, err: "Error: No such object: patrol-install-e2e-probe\n" };

test("an engine that answers is the proof, whichever engine this platform gets", async () => {
  for (const [make, cli, kind] of [
    [dockerRuntime, "docker", "docker"],
    [appleRuntime, "container", "apple"],
  ] as const) {
    const exec = fakeExec({ [`${cli} inspect ${PROBE_CONTAINER}`]: ABSENT });
    expect(
      await probeEngine(
        exec,
        make((argv) => exec([...argv])),
      ),
    ).toEqual({
      ok: true,
      detail: `${kind} answers as ${cli}`,
    });
    // One question, and it is the port's own: nothing here knows an engine's verbs beyond what the port uses.
    expect(exec.calls).toEqual([[cli, "inspect", PROBE_CONTAINER]]);
  }
});

test("a binary that is not there is named, apart from an engine whose daemon is down", async () => {
  const missing = fakeExec({ [`docker inspect ${PROBE_CONTAINER}`]: { code: 127, err: "not found: docker\n" } });
  expect(
    await probeEngine(
      missing,
      dockerRuntime((argv) => missing([...argv])),
    ),
  ).toEqual({
    ok: false,
    detail: "docker is not installed",
  });

  const down = fakeExec({
    [`docker inspect ${PROBE_CONTAINER}`]: { code: 1, err: "Cannot connect to the Docker daemon\n" },
  });
  const probe = await probeEngine(
    down,
    dockerRuntime((argv) => down([...argv])),
  );
  expect(probe.ok).toBe(false);
  expect(probe.detail).toContain("does not answer");
  expect(probe.detail).toContain("Cannot connect to the Docker daemon");
});

test("the tools every step of an install uses are asked by name", async () => {
  const exec = fakeExec({ "bun --version": { out: "1.4.0\n" }, "git --version": { out: "git version 2.54.0\n" } });
  expect(await probeTools(exec)).toEqual({ ok: true, detail: "bun 1.4.0, git git version 2.54.0" });
  expect(exec.calls).toEqual([
    ["bun", "--version"],
    ["git", "--version"],
  ]);

  const noBun = fakeExec({ "git --version": { out: "git version 2.54.0\n" } });
  const found = await probeTools(noBun);
  expect(found.ok).toBe(false);
  expect(found.detail).toContain("bun does not answer");
  expect(found.detail).not.toContain("git does not answer");
});
