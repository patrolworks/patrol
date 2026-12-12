import { expect, test } from "bun:test";
import { machineExec, must, why } from "./exec.ts";

test("a binary the runner does not have is an answer, not a fall over", async () => {
  const exec = machineExec({ PATH: "/usr/bin:/bin" });
  const result = await exec(["patrol-install-e2e-no-such-command"]);
  expect(result.code).toBe(127);
  expect(why(result)).toContain("patrol-install-e2e-no-such-command");
});

test("a command that has to work says what was run and why it stopped", async () => {
  const exec = machineExec({ PATH: "/usr/bin:/bin" });
  await expect(must(exec, ["patrol-install-e2e-no-such-command"])).rejects.toThrow(
    "patrol-install-e2e-no-such-command failed:",
  );
  expect(await must(exec, ["printf", "done"])).toBe("done");
});
