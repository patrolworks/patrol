import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { z } from "zod";

const moduleConfig = z.strictObject({
  url: z.string().refine((value) => {
    try {
      return ["http:", "https:"].includes(new URL(value).protocol);
    } catch {
      return false;
    }
  }, "module URL must use HTTP or HTTPS"),
});
const schema = z.strictObject({
  shell: z.strictObject({
    host: z.string().min(1),
    port: z.number().int().min(1).max(65535),
    trusted_hosts: z.array(z.string().min(1)),
  }),
  modules: z.record(z.string().min(1), moduleConfig),
});
export type ShellConfig = z.infer<typeof schema>;
export function loadShellConfig(path: string): ShellConfig {
  return schema.parse(parse(readFileSync(path, "utf8")));
}
