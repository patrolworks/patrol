/** The port, checked with a fake engine: the arguments each adapter builds, and what `auto` chooses. */
import { expect, test } from "bun:test";
import { appleRuntime } from "./apple.ts";
import { dockerRuntime } from "./docker.ts";
import { autoKind, runtimeOf } from "./index.ts";
import type { Result, RunSpec, RuntimeExec } from "./runtime.ts";

type Answer = { code?: number; out?: string; err?: string };

/** A CLI that records what it was asked and answers from a table keyed by the first two verbs. */
function fakeEngine(answers: Record<string, Answer> = {}) {
  const calls: string[][] = [];
  const stdins: (string | undefined)[] = [];
  const exec: RuntimeExec = async (argv, options) => {
    calls.push([...argv]);
    stdins.push(options?.stdin);
    const key = `${argv[1] ?? ""} ${argv[2] ?? ""}`;
    const answer = answers[key] ?? answers[argv[1] ?? ""] ?? {};
    const result: Result = { code: answer.code ?? 0, out: answer.out ?? "", err: answer.err ?? "" };
    return result;
  };
  return { calls, stdins, exec, argv: (index: number) => calls[index]?.slice(1) ?? [] };
}

const spec: RunSpec = {
  name: "patrol-postgres",
  image: "docker.io/library/postgres:17",
  labels: { "patrol.prefix": "patrol" },
  network: "patrol",
  publish: ["127.0.0.1:5432:5432"],
  envFile: "/home/operator/.config/patrol/postgres.env",
  mounts: [
    { source: "patrol-postgres", target: "/var/lib/postgresql/data" },
    { source: "/home/operator/.config/patrol/postgres-secrets.env", target: "/run/secrets/postgres", readOnly: true },
  ],
};

const absent: Record<string, Answer> = {
  "image inspect": { code: 1, err: "Error: image not found" },
  "network inspect": { code: 1, err: "Error: network not found" },
  "volume inspect": { code: 1, err: "Error: volume not found" },
};

test("the apple adapter runs the container CLI, and never an environment value in an argument", async () => {
  const fake = fakeEngine(absent);
  const runtime = appleRuntime(fake.exec);
  await runtime.image(spec.image);
  await runtime.network("patrol", { subnet: "10.0.0.0/24" });
  await runtime.volume("patrol-postgres", { labels: { "patrol.prefix": "patrol" } });
  await runtime.run(spec);
  await runtime.stop(spec.name);
  await runtime.remove(spec.name);

  expect(fake.argv(0)).toEqual(["image", "inspect", spec.image]);
  expect(fake.argv(1)).toEqual(["image", "pull", spec.image]);
  expect(fake.argv(3)).toEqual(["network", "create", "--subnet", "10.0.0.0/24", "patrol"]);
  expect(fake.argv(5)).toEqual(["volume", "create", "--label", "patrol.prefix=patrol", "patrol-postgres"]);
  expect(fake.argv(6)).toEqual([
    "run",
    "--detach",
    "--name",
    "patrol-postgres",
    "--network",
    "patrol",
    "--env-file",
    "/home/operator/.config/patrol/postgres.env",
    "--publish",
    "127.0.0.1:5432:5432",
    "--volume",
    "patrol-postgres:/var/lib/postgresql/data",
    "--volume",
    "/home/operator/.config/patrol/postgres-secrets.env:/run/secrets/postgres:ro",
    "--label",
    "patrol.prefix=patrol",
    "docker.io/library/postgres:17",
  ]);
  expect(fake.argv(7)).toEqual(["stop", "patrol-postgres"]);
  expect(fake.argv(8)).toEqual(["delete", "--force", "patrol-postgres"]);
  for (const call of fake.calls) {
    // A secret would have to be an argument here; the port offers no way to pass one.
    expect(call).not.toContain("--env");
    expect(call).not.toContain("-e");
    expect(call.join(" ")).not.toContain("PASSWORD");
  }
});

test("the docker adapter speaks docker, and podman when it is the binary", async () => {
  const docker = fakeEngine(absent);
  await dockerRuntime(docker.exec).run(spec);
  expect(docker.argv(0)?.slice(0, 3)).toEqual(["run", "--detach", "--name"]);
  expect(docker.argv(0)?.at(-1)).toBe(spec.image);

  const podman = fakeEngine(absent);
  const runtime = dockerRuntime(podman.exec, "podman");
  await runtime.image(spec.image);
  await runtime.remove(spec.name);
  expect(podman.argv(0)).toEqual(["image", "inspect", spec.image]);
  expect(podman.argv(2)).toEqual(["rm", "--force", "patrol-postgres"]);
});

test("a container that is not there is an absence; a failure to ask is an error", async () => {
  const missing = fakeEngine({ inspect: { code: 1, err: "Error: container not found" } });
  expect(await dockerRuntime(missing.exec).inspect("patrol-postgres")).toBeNull();

  const broken = fakeEngine({ inspect: { code: 1, err: "cannot connect to the daemon" } });
  await expect(dockerRuntime(broken.exec).inspect("patrol-postgres")).rejects.toThrow("could not ask about");
});

test("inspect reads the state, the labels and the address of a container", async () => {
  const found = fakeEngine({
    inspect: {
      out: JSON.stringify([
        {
          configuration: { labels: { "patrol.prefix": "patrol" } },
          status: { state: "running", networks: [{ ipv4Address: "10.0.0.2/24" }] },
        },
      ]),
    },
  });
  expect(await dockerRuntime(found.exec).inspect("patrol-postgres")).toEqual({
    name: "patrol-postgres",
    running: true,
    labels: { "patrol.prefix": "patrol" },
    address: "10.0.0.2",
  });
});

test("a statement reaches the container through stdin, never as an argument", async () => {
  const fake = fakeEngine();
  await dockerRuntime(fake.exec).exec("patrol-postgres", ["psql", "--command", "-"], { stdin: "select 1" });
  expect(fake.argv(0)).toEqual(["exec", "patrol-postgres", "psql", "--command", "-"]);
  expect(fake.stdins[0]).toBe("select 1");
});

test("auto picks the engine by the platform, and an unknown platform says what to pass", () => {
  expect(autoKind("darwin")).toBe("apple");
  expect(autoKind("linux")).toBe("docker");
  expect(() => autoKind("win32")).toThrow("pass --runtime apple or --runtime docker");
  const fake = fakeEngine();
  expect(runtimeOf("auto", fake.exec, {}, "linux").cli).toBe("docker");
  expect(runtimeOf("apple", fake.exec).kind).toBe("apple");
  expect(runtimeOf("docker", fake.exec, { PATROL_DOCKER_CLI: "podman" }, "linux").cli).toBe("podman");
});

test("each runtime starts an existing container with its own CLI", async () => {
  for (const [make, expected] of [
    [appleRuntime, "container"],
    [dockerRuntime, "docker"],
  ] as const) {
    const calls: string[][] = [];
    const exec: RuntimeExec = async (argv) => {
      calls.push([...argv]);
      return { code: 0, out: "", err: "" };
    };
    await make(exec).start("owned");
    expect(calls).toEqual([[expected, "start", "owned"]]);
    await expect(make(async () => ({ code: 1, out: "", err: "failed" })).start("owned")).rejects.toThrow("start");
  }
});

test("docker inspect reads native Docker state and ownership labels", async () => {
  const found = fakeEngine({
    inspect: {
      out: JSON.stringify([
        {
          Name: "/patrol-postgres",
          State: { Status: "running" },
          Config: { Labels: { "patrol.prefix": "patrol" } },
          NetworkSettings: { Networks: { patrol: { IPAddress: "10.0.0.2" } } },
        },
      ]),
    },
  });
  expect(await dockerRuntime(found.exec).inspect("patrol-postgres")).toEqual({
    name: "patrol-postgres",
    running: true,
    labels: { "patrol.prefix": "patrol" },
    address: "10.0.0.2",
  });
});

test("each runtime builds an image and reads logs with its own CLI", async () => {
  for (const [make, expected] of [
    [appleRuntime, "container"],
    [dockerRuntime, "docker"],
  ] as const) {
    const calls: string[][] = [];
    const exec: RuntimeExec = async (argv) => {
      calls.push([...argv]);
      return { code: 0, out: "line one\n", err: "" };
    };
    const runtime = make(exec);
    await runtime.build("app:abc", "/src");
    await runtime.build("app:abc", "/src", { dockerfile: "/src/deploy/Dockerfile", labels: { "patrol.prefix": "p" } });
    const read = await runtime.logs("owned");
    await runtime.logs("owned", { tail: 20 });
    expect(read.out).toBe("line one\n");
    const tail = expected === "container" ? ["-n", "20"] : ["--tail", "20"];
    expect(calls).toEqual([
      [expected, "build", "-t", "app:abc", "/src"],
      [expected, "build", "-t", "app:abc", "-f", "/src/deploy/Dockerfile", "--label", "patrol.prefix=p", "/src"],
      [expected, "logs", "owned"],
      [expected, "logs", ...tail, "owned"],
    ]);
    await expect(make(async () => ({ code: 1, out: "", err: "no space" })).build("app:abc", "/src")).rejects.toThrow(
      `${expected} build app:abc`,
    );
    // A container with no logs, or no such container, is a result the caller reads, not a thrown failure.
    expect((await make(async () => ({ code: 1, out: "", err: "not found" })).logs("gone")).code).toBe(1);
  }
});

test("each runtime labels a network and limits a container's resources with the same flags", async () => {
  for (const [make, expected] of [
    [appleRuntime, "container"],
    [dockerRuntime, "docker"],
  ] as const) {
    const calls: string[][] = [];
    const exec: RuntimeExec = async (argv) => {
      calls.push([...argv]);
      return argv[1] === "network" && argv[2] === "inspect"
        ? { code: 1, out: "", err: "not found" }
        : { code: 0, out: "", err: "" };
    };
    const runtime = make(exec);
    await runtime.network("stack", { subnet: "10.99.76.0/24", labels: { "patrol.prefix": "p" } });
    await runtime.run({ name: "c", image: "img", cpus: 1, memoryMb: 512 });
    expect(calls[1]).toEqual([
      expected,
      "network",
      "create",
      "--subnet",
      "10.99.76.0/24",
      "--label",
      "patrol.prefix=p",
      "stack",
    ]);
    expect(calls[2]).toEqual([expected, "run", "--detach", "--name", "c", "--cpus", "1", "--memory", "512M", "img"]);
  }
});

test("a container runs as the user its caller names, on both engines, and as the image's own when it names none", async () => {
  for (const [make, cli] of [
    [appleRuntime, "container"],
    [dockerRuntime, "docker"],
  ] as const) {
    const calls: string[][] = [];
    const exec: RuntimeExec = async (argv) => {
      calls.push([...argv]);
      return { code: 0, out: "", err: "" };
    };
    const runtime = make(exec);
    // A bind mount keeps the owner it has on the host, so a private file of the installation is only readable by the
    // container when the container runs as the user that installed it.
    await runtime.run({ name: "mine", image: "img", cpus: 1, memoryMb: 512, user: "1001:1001", envFile: "/run/env" });
    await runtime.run({ name: "theirs", image: "img" });
    expect(calls[0]).toEqual([
      cli,
      "run",
      "--detach",
      "--name",
      "mine",
      "--cpus",
      "1",
      "--memory",
      "512M",
      "--user",
      "1001:1001",
      "--env-file",
      "/run/env",
      "img",
    ]);
    expect(calls[1]).toEqual([cli, "run", "--detach", "--name", "theirs", "img"]);
  }
});

test("each runtime removes images and volumes with its own CLI, and an absence is not a failure", async () => {
  for (const [make, expected, image, volume] of [
    [appleRuntime, "container", ["image", "delete"], ["volume", "delete"]],
    [dockerRuntime, "docker", ["image", "rm"], ["volume", "rm"]],
  ] as const) {
    const calls: string[][] = [];
    const exec: RuntimeExec = async (argv) => {
      calls.push([...argv]);
      return { code: 0, out: "", err: "" };
    };
    const runtime = make(exec);
    await runtime.imageRemove(["app:one", "app:two"]);
    await runtime.volumeRemove(["data-a", "data-b"]);
    expect(calls).toEqual([
      [expected, ...image, "app:one", "app:two"],
      [expected, ...volume, "data-a", "data-b"],
    ]);
    const gone = make(async () => ({ code: 1, out: "", err: "Error: image not found" }));
    await gone.imageRemove(["app:one"]);
    await gone.volumeRemove(["data-a"]);
    const broken = make(async () => ({ code: 1, out: "", err: "permission denied" }));
    await expect(broken.imageRemove(["app:one"])).rejects.toThrow(`${expected} ${image.join(" ")}`);
    await expect(broken.volumeRemove(["data-a"])).rejects.toThrow(`${expected} ${volume.join(" ")}`);
    // Nothing to remove is nothing to run.
    const none: string[][] = [];
    await make(async (argv) => {
      none.push([...argv]);
      return { code: 0, out: "", err: "" };
    }).volumeRemove([]);
    expect(none).toEqual([]);
  }
});

/**
 * The labels of the three resources, read from the payloads the two engines really answer. The ownership of an
 * installation rests on them: a reader that loses a label makes a resource of this installation look foreign, and one
 * that invents it makes a stranger's look ours.
 */
test("the container, volume and network of both engines are read with their labels", async () => {
  const { parseInspect, inspectResource } = await import("./engine.ts");
  const answer = (payload: unknown) => async () => ({ code: 0, out: JSON.stringify(payload), err: "" });

  // Docker: the container carries its labels under `Config`, the volume and the network at the top.
  expect(
    parseInspect(
      JSON.stringify([
        {
          Name: "/patrol-postgres",
          State: { Status: "running" },
          Config: { Labels: { "patrol.prefix": "patrol" } },
          NetworkSettings: { Networks: { patrol: { IPAddress: "172.18.0.2" } } },
        },
      ]),
      "patrol-postgres",
    ),
  ).toEqual({ name: "patrol-postgres", running: true, labels: { "patrol.prefix": "patrol" }, address: "172.18.0.2" });
  expect(
    await inspectResource(
      answer([{ Name: "patrol_postgres", Labels: { "patrol.prefix": "patrol" } }]),
      "docker",
      "volume",
      "patrol_postgres",
    ),
  ).toEqual({
    name: "patrol_postgres",
    labels: { "patrol.prefix": "patrol" },
  });
  expect(
    await inspectResource(
      answer([{ Name: "patrol", Labels: { "patrol.prefix": "patrol" } }]),
      "docker",
      "network",
      "patrol",
    ),
  ).toEqual({
    name: "patrol",
    labels: { "patrol.prefix": "patrol" },
  });

  // Apple: the same three under `configuration`, as the engine answers them.
  expect(
    parseInspect(
      JSON.stringify([
        {
          name: "patrol-postgres",
          status: { state: "running", networks: [{ ipv4Address: "192.0.2.2/24" }] },
          configuration: { labels: { "patrol.prefix": "patrol" } },
        },
      ]),
      "patrol-postgres",
    ),
  ).toEqual({ name: "patrol-postgres", running: true, labels: { "patrol.prefix": "patrol" }, address: "192.0.2.2" });
  for (const kind of ["volume", "network"] as const)
    expect(
      await inspectResource(
        answer([{ configuration: { labels: { "patrol.prefix": "patrol" }, name: `patrol_${kind}` } }]),
        "container",
        kind,
        `patrol_${kind}`,
      ),
    ).toEqual({ name: `patrol_${kind}`, labels: { "patrol.prefix": "patrol" } });
});
