import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ConfigError, parseConfigureInput, parseGrantInput, parsePatrolConfig, parsePendingItem } from "./config.ts";

const HOME = "/home/example";
const read = (name: string) => readFileSync(join(import.meta.dir, name), "utf8");
const yaml = (name: string) => Bun.YAML.parse(read(name)) as Record<string, unknown>;
const json = (name: string) => JSON.parse(read(name)) as Record<string, unknown>;

test("the example is valid, with defaults filled and ~ expanded", () => {
  const config = parsePatrolConfig(yaml("example.yaml"), HOME);
  expect(config.state_dir).toBe("/home/example/.patrol");
  expect(Object.keys(config.repositories)).toEqual(["acme/api", "acme/web"]);
  expect(config.github.project).toEqual({ number: 1, stage_field: "Status" });
  expect(config.modules.omnipatrol).toEqual({});
});

test("the smallest file takes every default", () => {
  const config = parsePatrolConfig(
    {
      version: 1,
      instance: "box",
      github: { owner: "acme" },
      deploy: { operators: ["alice"] },
      repositories: { "acme/web": { operators: ["alice"] } },
    },
    HOME,
  );
  expect(config.postgres.port).toBe(5432);
  expect(config.shell).toEqual({ port: 3210, trusted_hosts: [] });
  expect(config.github).toEqual({ owner: "acme", app_login: null, project: null });
  expect(config.repositories["acme/web"]?.required_checks).toEqual([]);
  expect(config.modules).toEqual({});
});

test("the invalid example names the unknown key", () => {
  expect(() => parsePatrolConfig(yaml("invalid.example.yaml"), HOME)).toThrow("repository: unknown key");
});

test("every error is a ConfigError with the path of the key", () => {
  const valid = yaml("example.yaml");
  const cases: [Record<string, unknown>, string][] = [
    [{ ...valid, version: 2 }, "version: must be 1"],
    [{ ...valid, instance: "Box" }, "instance:"],
    [{ ...valid, state_dir: "relative" }, "state_dir: must be absolute"],
    [{ ...valid, postgres: { port: 0 } }, "postgres.port:"],
    [{ ...valid, shell: { tls: true } }, "shell.tls: unknown key"],
    [{ ...valid, github: { owner: "acme", project: { number: 0 } } }, "github.project.number:"],
    [{ ...valid, deploy: { operators: [] } }, "deploy.operators: must name at least one login"],
    [{ ...valid, repositories: {} }, "repositories: must name at least one repository"],
    [{ ...valid, repositories: { web: { operators: ["alice"] } } }, "repositories.web: must be owner/name"],
    [{ ...valid, modules: { Omni: {} } }, "modules.Omni: must be a module id"],
    [{ ...valid, github: undefined }, "github: is missing"],
  ];
  for (const [value, message] of cases) {
    let error: unknown;
    try {
      parsePatrolConfig(value, HOME);
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(ConfigError);
    expect([message, (error as Error).message.includes(message)]).toEqual([message, true]);
  }
});

test("the schema and the parser agree on the keys", () => {
  const schema = json("patrol.schema.json") as { required: string[]; properties: Record<string, unknown> };
  expect(Object.keys(schema.properties).sort()).toEqual(
    [
      "deploy",
      "github",
      "instance",
      "module_ports",
      "modules",
      "namespace",
      "postgres",
      "repositories",
      "shell",
      "state_dir",
      "version",
    ].sort(),
  );
  expect(schema.required.sort()).toEqual(["deploy", "github", "instance", "repositories", "version"]);
});

test("each module's ConfigureInput fixture is valid and its repositories come from the example", () => {
  const config = parsePatrolConfig(yaml("example.yaml"), HOME);
  for (const id of ["omnipatrol", "tracepatrol", "contextpatrol"]) {
    const input = parseConfigureInput(json(`fixtures/${id}.input.json`));
    expect(input.module).toBe(id);
    expect(input.repositories).toEqual(config.repositories);
    expect(input.mirrors).toBe(join(config.state_dir, "mirrors"));
  }
  expect(Object.keys(parseConfigureInput(json("fixtures/omnipatrol.input.json")).integrations)).toEqual([
    "context",
    "telemetry",
  ]);
  expect(() => parseConfigureInput({ ...json("fixtures/omnipatrol.input.json"), extra: 1 })).toThrow(
    "extra: unknown key",
  );
});

test("GrantInput and PendingItem fixtures are valid, and broken ones are refused", () => {
  const grant = json("fixtures/grant.input.json");
  expect(parseGrantInput(grant).repositories).toEqual(["acme/api", "acme/web"]);
  expect(() => parseGrantInput({ ...grant, role: "write" })).toThrow("role:");
  const lines = read("fixtures/pending.jsonl").trim().split("\n").map(parsePendingItem);
  expect(lines.map((item) => item.blocking)).toEqual([true, false]);
  expect(() => parsePendingItem("not json")).toThrow("pending:");
  expect(() => parsePendingItem(JSON.stringify({ id: "x", title: "t", how: "h" }))).toThrow("pending.blocking");
});

test("namespace is optional, validated and never inferred from instance", () => {
  const base = {
    version: 1,
    instance: "example-host",
    github: { owner: "team" },
    deploy: { operators: ["alice"] },
    repositories: { "team/repo": { operators: ["alice"] } },
  };
  expect(parsePatrolConfig(base, "/tmp").namespace).toBeUndefined();
  expect(
    parsePatrolConfig(
      { ...base, namespace: "ci-123", postgres: { port: 55444, test_port: 55443 }, shell: { port: 55445 } },
      "/tmp",
    ).namespace,
  ).toBe("ci-123");
  for (const namespace of ["", "9bad", "Bad", "patrol", "a".repeat(20)])
    expect(() => parsePatrolConfig({ ...base, namespace }, "/tmp")).toThrow("namespace");
});

test("namespaced installations require explicit base ports and accept closed module port mappings", () => {
  const base = {
    version: 1,
    instance: "local",
    namespace: "ci-a",
    github: { owner: "team" },
    deploy: { operators: ["alice"] },
    repositories: { "team/repo": { operators: ["alice"] } },
  };
  expect(() => parsePatrolConfig(base, "/tmp")).toThrow("postgres.port");
  expect(() => parsePatrolConfig({ ...base, postgres: { port: 55444 } }, "/tmp")).toThrow("postgres.test_port");
  const raw = {
    ...base,
    postgres: { port: 55444, test_port: 55443 },
    shell: { port: 55445 },
    module_ports: { example: { listen: 55446, endpoints: { otlp: 55447 } } },
  };
  expect(parsePatrolConfig(raw, "/tmp").module_ports?.example).toEqual({ listen: 55446, endpoints: { otlp: 55447 } });
  expect(() => parsePatrolConfig({ ...raw, module_ports: { example: { listen: 55446, bad: 1 } } }, "/tmp")).toThrow(
    "module_ports.example.bad",
  );
});
