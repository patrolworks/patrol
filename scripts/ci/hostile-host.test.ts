import { expect, test } from "bun:test";
import { ALLOWED_FAILURE, failuresOf, HOSTILE_PORTS, unexpected } from "./hostile-host.ts";

const report = (cases: string) => `<testsuite>${cases}</testsuite>`;
const failing = (name: string, file: string, message: string) =>
  `<testcase name="${name}" file="${file}"><failure message="${message}" /></testcase>`;

test("only the missing database is an allowed failure, and every other one is named", () => {
  const xml = report(
    [
      failing("a database test", "deploy/a.test.ts", ALLOWED_FAILURE),
      failing("a test that needed the host", "deploy/b.test.ts", "127.0.0.1:55432 is held by something else"),
      `<testcase name="a passing test" file="deploy/c.test.ts" />`,
      // A file whose tests never started is a failure of the suite, and allowed only for the same reason.
      `<testcase name="" file="apps/x.test.ts"><error message="${ALLOWED_FAILURE}" /></testcase>`,
    ].join(""),
  );
  const failures = failuresOf(xml);
  expect(failures.map((failure) => failure.name).sort()).toEqual([
    "",
    "a database test",
    "a test that needed the host",
  ]);
  expect(unexpected(failures).map((failure) => failure.name)).toEqual(["a test that needed the host"]);
  // The three ports are the ones a developer's machine answers on: PostgreSQL's, the test database's and the shell's.
  expect([...HOSTILE_PORTS]).toEqual([5432, 55432, 3210]);
});
