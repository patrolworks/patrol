import { expect, test } from "bun:test";
import { installationNames } from "./index.ts";

test("names are stable per namespace and preserve the existing default", () => {
  expect(installationNames()).toEqual({
    prefix: "patrol",
    network: "patrol",
    servicePrefix: "",
    postgres: "patrol-postgres",
    testDatabase: "patrol-db-test",
    postgresVolume: "patrol_postgres",
    tracePrefix: "tracepatrol",
    context: "patrol-contextpatrol",
  });
  expect(installationNames("")).toEqual(installationNames());
  expect(installationNames("ci-4821")).toEqual({
    prefix: "ci-4821",
    network: "ci-4821",
    servicePrefix: "ci-4821-",
    postgres: "ci-4821-postgres",
    testDatabase: "ci-4821-db-test",
    postgresVolume: "ci-4821_postgres",
    tracePrefix: "ci-4821-tracepatrol",
    context: "ci-4821-contextpatrol",
  });
  for (const name of ["patrol", "1abc", "Upper", "bad_name", "a".repeat(20)])
    expect(() => installationNames(name)).toThrow();
});

test("both engines inspect resource labels and distinguish absence from errors", async () => {
  const { appleRuntime, dockerRuntime } = await import("./index.ts");
  for (const make of [appleRuntime, dockerRuntime]) {
    const calls: string[][] = [];
    const runtime = make(async (argv) => {
      calls.push([...argv]);
      if (argv.at(-1) === "missing") return { code: 1, out: "", err: "not found" };
      if (argv.at(-1) === "broken") return { code: 1, out: "", err: "engine offline" };
      return { code: 0, out: JSON.stringify([{ Name: "owned", Labels: { "patrol.prefix": "ci-a" } }]), err: "" };
    });
    expect(await runtime.inspectVolume("owned")).toEqual({ name: "owned", labels: { "patrol.prefix": "ci-a" } });
    expect(await runtime.inspectNetwork("owned")).toEqual({ name: "owned", labels: { "patrol.prefix": "ci-a" } });
    expect(await runtime.inspectVolume("missing")).toBeNull();
    await expect(runtime.inspectNetwork("broken")).rejects.toThrow("engine offline");
    expect(calls[0]?.slice(1)).toEqual(["volume", "inspect", "owned"]);
    expect(calls[1]?.slice(1)).toEqual(["network", "inspect", "owned"]);
  }
});
