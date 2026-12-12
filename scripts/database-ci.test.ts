import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "..");
test("both CI test jobs start a disposable Postgres 17 of their own", () => {
  // The published lane: a Docker service container of GitHub's own Ubuntu runner, and the URL the suites read.
  for (const path of ["tooling/ci.yml", ".github/workflows/ci.yml"]) {
    const text = readFileSync(join(root, path), "utf8");
    expect(text).toContain("runs-on: ubuntu-24.04");
    expect(text).toContain("services:");
    expect(text).toContain("image: postgres:17");
    expect(text).toContain("POSTGRES_HOST_AUTH_METHOD: trust");
    expect(text).toContain("PATROL_TEST_POSTGRES_URL: postgres://postgres@127.0.0.1:5432/postgres");
    expect(text).toContain("--health-cmd pg_isready");
    expect(text).not.toContain("container run --detach");
  }
});
