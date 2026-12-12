import { describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

describe("deploy.sh", () => {
  function go(
    args: string[] = ["deploy"],
    options: { content?: string; mode?: number; createSecrets?: boolean; pathPrefix?: string; manager?: string } = {},
  ) {
    const dir = mkdtempSync(join(tmpdir(), "patrol-deploy-sh-"));
    try {
      const script = join(dir, "deploy.sh");
      writeFileSync(script, readFileSync(join(import.meta.dir, "deploy.sh")));
      chmodSync(script, 0o755);
      const bun = join(dir, "bun");
      writeFileSync(bun, "#!/bin/sh\necho ARGS $@\nenv\n");
      chmodSync(bun, 0o755);
      const secrets = join(dir, "secrets.env");
      if (options.createSecrets ?? true) {
        writeFileSync(secrets, options.content ?? "PATROL_APP_ID=1\n");
        chmodSync(secrets, options.mode ?? 0o600);
      }
      const path = options.pathPrefix
        ? `${options.pathPrefix}:${process.env.PATH ?? "/usr/bin:/bin"}`
        : (process.env.PATH ?? "/usr/bin:/bin");
      const done = Bun.spawnSync([script, ...args], {
        env: {
          ...process.env,
          PATH: path,
          PATROL_SECRETS: secrets,
          PATROL_BUN: bun,
          GH_TOKEN: "leak",
          PATROL_SHA: "abc",
          PATROL_CONFIRM: "1",
          PATROL_INSTALL_HEAD: "1",
          PATROL_SERVICE_MANAGER: options.manager ?? "",
        },
      });
      return { code: done.exitCode, out: done.stdout.toString(), err: done.stderr.toString() };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  test("loads the secrets file for GitHub commands, passes what was asked, and nothing else", () => {
    const done = go(["deploy"]);
    expect(done.code).toBe(0);
    expect(done.out).toContain("main.ts deploy");
    expect(done.out).toContain("PATROL_APP_ID=1");
    expect(done.out).toContain("PATROL_SHA=abc");
    expect(done.out).toContain("PATROL_CONFIRM=1");
    expect(done.out).not.toContain("GH_TOKEN");
  });

  test("passes the explicit development HEAD flag", () => {
    expect(go(["install"]).out).toContain("PATROL_INSTALL_HEAD=1");
  });

  test("only the foreground service manager passes the wrapper", () => {
    expect(go(["status"], { manager: "foreground" }).out).toContain("PATROL_SERVICE_MANAGER=foreground");
    expect(go(["status"], { manager: "arbitrary" }).out).not.toContain("PATROL_SERVICE_MANAGER=");
    expect(go(["install"], { content: "PATROL_SERVICE_MANAGER=arbitrary\n" }).out).not.toContain(
      "PATROL_SERVICE_MANAGER=",
    );
  }, 30000);

  test("a public installation needs no secrets file, and a file that is there is still held to its rules", () => {
    // The reads of a public installation are anonymous: install, deploy and run-pending reach main.ts with no file.
    for (const command of ["install", "deploy", "run-pending"]) {
      const public_ = go([command], { createSecrets: false });
      expect(public_.code).toBe(0);
      expect(public_.out).toContain(`main.ts ${command}`);
      expect(public_.out).not.toContain("PATROL_APP_ID");
    }
    // A file that is there is checked as it always was: the App is not weakened by a public installation.
    for (const command of ["install", "deploy", "run-pending"]) {
      expect(go([command], { mode: 0o644 }).code).toBe(78);
    }
    expect(go(["deploy"], { content: "GH_TOKEN=x\n" }).code).toBe(78);
  }, 30000);

  test("a partial App reaches main.ts as it was written, for the deploy to name what is missing", () => {
    const done = go(["install"], { content: "PATROL_APP_ID=1\n" });
    expect(done.code).toBe(0);
    expect(done.out).toContain("PATROL_APP_ID=1");
    expect(done.out).not.toContain("PATROL_APP_KEY_FILE=");
  }, 30000);

  test("does not require or load secrets.env for status, rotate, doctor, or db test", () => {
    for (const args of [["status"], ["rotate", "example"], ["doctor"], ["db", "test"]]) {
      const missing = go(args, { createSecrets: false });
      expect(missing.code).toBe(0);
      expect(missing.out).toContain(`main.ts ${args.join(" ")}`);
      expect(missing.out).not.toContain("PATROL_APP_ID");

      const present = go(args, { content: "PATROL_APP_ID=1\n", mode: 0o600 });
      expect(present.code).toBe(0);
      expect(present.out).not.toContain("PATROL_APP_ID");
    }
  }, 30000);

  test("setup loads the secrets file when there is one, and runs without it", () => {
    // The setup is what writes the file, so a first run has none and still has to reach main.ts.
    const first = go(["setup", "--check"], { createSecrets: false });
    expect(first.code).toBe(0);
    expect(first.out).toContain("main.ts setup --check");
    expect(first.out).not.toContain("PATROL_APP_ID");

    // A later run installs modules, which clone with the App: what is in the file goes on.
    const later = go(["setup"], { content: "PATROL_APP_ID=1\n", mode: 0o600 });
    expect(later.code).toBe(0);
    expect(later.out).toContain("PATROL_APP_ID=1");

    // And a file that is there is held to the same rules as the one an install reads.
    expect(go(["setup"], { mode: 0o644 }).code).toBe(78);
    expect(go(["setup"], { content: "GH_TOKEN=x\n" }).code).toBe(78);
    // Only the foreground service manager passes, here as it does for every other command.
    expect(go(["setup"], { content: "PATROL_SERVICE_MANAGER=arbitrary\n" }).out).not.toContain(
      "PATROL_SERVICE_MANAGER=",
    );
    expect(go(["setup", "--check"], { manager: "foreground" }).out).toContain("PATROL_SERVICE_MANAGER=foreground");
  });

  test("uses stat -c when GNU stat is available", () => {
    const bin = mkdtempSync(join(tmpdir(), "patrol-gnu-stat-"));
    try {
      const fakeStat = join(bin, "stat");
      writeFileSync(
        fakeStat,
        `#!/bin/sh
if [ "$1" = "-c" ]; then
  echo "600 $(id -u)"
  exit 0
fi
exit 1
`,
      );
      chmodSync(fakeStat, 0o755);
      const ok = go(["deploy"], { pathPrefix: bin });
      expect(ok.code).toBe(0);
      expect(ok.out).toContain("PATROL_APP_ID=1");
    } finally {
      rmSync(bin, { recursive: true, force: true });
    }
  }, 30000);
});
