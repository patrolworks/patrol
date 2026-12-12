import { expect, test } from "bun:test";
import { parseConfig } from "./config.ts";

test("the deploy derives its policy and ports from the shared patrol configuration", () => {
  const text = `version: 1\ninstance: example-host\nstate_dir: ~/.patrol/state\npostgres: {port: 55601}\nshell: {port: 3211, trusted_hosts: [example.test]}\ngithub: {owner: acme}\ndeploy: {operators: [alice], required_checks: [lint, test]}\nrepositories:\n  acme/web: {operators: [bob], required_checks: [test]}\nmodules: {}\n`;
  const config = parseConfig(text, "/home/example");
  expect(config.stateDir).toBe("/home/example/.patrol/state");
  expect(config.postgresPort).toBe(55601);
  expect(config.operators("acme/web")).toEqual(["bob"]);
  expect(config.requiredChecks("acme/web")).toEqual(["test"]);
  expect(config.operators("patrolworks/patrol")).toEqual(["alice"]);
  expect(() => parseConfig(`${text}unexpected: true\n`, "/home/example")).toThrow("unexpected");
});
