import { mock } from "bun:test";

mock.module("./server/secrets.ts", () => ({
  loadShellSecrets: () => ({ PATROL_SHELL_DATABASE_URL: process.env.TEST_DATABASE_URL }),
  credentialsOf: () => () => null,
}));
