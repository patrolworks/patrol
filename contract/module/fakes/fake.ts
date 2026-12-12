/**
 * The behaviour of the fake modules in this directory, for tests of the deploy and of a module's own pairing.
 * `configure` prints the ConfigureInput back as canonical JSON (valid YAML), so a test can read what the module got.
 * `grant` prints a new token per call, counted in `<cwd>/.fake-grants`. `pending` reports a missing sign-in until
 * `setup` has run once. Nothing here opens the network except `serve`, which answers the health routes.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { parseConfigureInput, parseGrantInput } from "../../config/config.ts";

const verb = process.argv[2];
const SIGNED_IN = ".fake-signed-in";

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object")
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((key) => [key, canonical((value as Record<string, unknown>)[key])]),
    );
  return value;
}

async function stdin(): Promise<unknown> {
  return JSON.parse(await Bun.stdin.text());
}

switch (verb) {
  case "noop":
    break;
  case "configure": {
    const input = parseConfigureInput(await stdin());
    const unknown = Object.keys(input.settings).filter((key) => key !== "label");
    if (unknown.length > 0) {
      console.error(`modules.${input.module}.${unknown[0]}: unknown key`);
      process.exit(1);
    }
    process.stdout.write(`${JSON.stringify(canonical(input))}\n`);
    break;
  }
  case "grant": {
    const input = parseGrantInput(await stdin());
    const count = existsSync(".fake-grants") ? Number(readFileSync(".fake-grants", "utf8")) + 1 : 1;
    writeFileSync(".fake-grants", String(count));
    process.stdout.write(`fake-grant.${input.consumer}.${input.instance}.${count}\n`);
    break;
  }
  case "setup":
    writeFileSync(SIGNED_IN, "yes");
    break;
  case "pending":
    if (!existsSync(SIGNED_IN))
      process.stdout.write(
        `${JSON.stringify({ id: "harness:fake", title: "Sign in to the fake harness", how: "patrol setup", blocking: true })}\n`,
      );
    break;
  case "doctor":
    process.exit(existsSync(SIGNED_IN) || !existsSync("patrol.module.json") ? 0 : 1);
    break;
  case "serve": {
    const id = JSON.parse(readFileSync("patrol.module.json", "utf8")).id as string;
    const prefix = `PATROL_${id.toUpperCase().replaceAll("-", "_")}`;
    Bun.serve({
      hostname: process.env[`${prefix}_HOST`] ?? "127.0.0.1",
      port: Number(process.env[`${prefix}_PORT`] ?? 0),
      fetch: (request) =>
        new URL(request.url).pathname.startsWith("/health")
          ? Response.json({ status: "ok" })
          : new Response("not found", { status: 404 }),
    });
    break;
  }
  default:
    console.error(`unknown verb ${verb}`);
    process.exit(2);
}
