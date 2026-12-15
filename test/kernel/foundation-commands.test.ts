import { describe, expect, test } from "bun:test";
import {
  applyIntent,
  authorize,
  type CardState,
  type Command,
  type CommandKind,
  checkState,
  parse,
  transition,
  validate,
} from "../../packages/kernel/src/commands.ts";

const exact: Array<[string, Command]> = [
  ["/add", { kind: "add", arg: null }],
  ["/start", { kind: "start", arg: null }],
  ["/start fast", { kind: "start", arg: "fast" }],
  ["/approve r-1", { kind: "approve", arg: "r-1" }],
  ["/retry", { kind: "retry", arg: null }],
  ["/revise do it", { kind: "revise", arg: "do it" }],
  ["/restart spec", { kind: "restart", arg: "spec" }],
  ["/restart plan", { kind: "restart", arg: "plan" }],
  ["/restart build", { kind: "restart", arg: "build" }],
  ["/stop", { kind: "stop", arg: null }],
  ["/fix", { kind: "fix", arg: null }],
  ["/review", { kind: "review", arg: null }],
  ["/improve", { kind: "improve", arg: null }],
  ["/deploy", { kind: "deploy", arg: null }],
  ["/deploy confirm", { kind: "deploy", arg: "confirm" }],
  ["/deploy-confirm", { kind: "deploy-confirm", arg: null }],
];

describe("parse", () => {
  test("discard accepts an optional first-line reason", () => {
    expect(parse("/discard")).toEqual({ kind: "discard", arg: null });
    expect(parse("/discard   ")).toEqual({ kind: "discard", arg: null });
    expect(parse("/discard already covered by #12\nignored")).toEqual({
      kind: "discard",
      arg: "already covered by #12",
    });
  });
  for (const [body, want] of exact) {
    test(body, () => expect(parse(body)).toEqual(want));
  }

  test("crlf and trailing spaces", () => {
    expect(parse("/approve r-1 \r\nok")).toEqual({ kind: "approve", arg: "r-1" });
    expect(parse("/stop\r\n")).toEqual({ kind: "stop", arg: null });
    expect(parse("/fix\nthis note is the text")).toEqual({
      kind: "fix",
      arg: "this note is the text",
    });
  });

  for (const body of [
    "please /stop",
    " /stop",
    "hi\n/stop",
    "> /stop",
    "`/stop`",
    "```\n/stop\n```",
    "",
    "/unknown",
    "/Stop",
    "/stopnow",
  ]) {
    test(`not a command: ${JSON.stringify(body)}`, () => expect(parse(body)).toBeNull());
  }

  test("revise and fix multiline feedback", () => {
    expect(parse("/revise first\r\nsecond\nthird")).toEqual({
      kind: "revise",
      arg: "first\nsecond\nthird",
    });
    expect(parse("/revise\nonly body")).toEqual({ kind: "revise", arg: "only body" });
    expect(parse("/revise")).toBeNull();
    expect(parse(`/revise ${"x".repeat(20_000)}`)).toBeNull();
    expect(parse("/fix\nfirst line\nsecond line")).toEqual({
      kind: "fix",
      arg: "first line\nsecond line",
    });
  });

  for (const body of [
    "/restart",
    "/restart deploy",
    "/approve",
    "/approve a b",
    "/start two words",
    "/retry please",
    "/stop it",
    "/add please",
  ]) {
    test(`bad argument: ${body}`, () => expect(parse(body)).toBeNull());
  }
});

describe("validate", () => {
  test("discard reason is one line and at most 500 UTF-8 bytes", () => {
    expect(validate({ kind: "discard", arg: "a\nb" })).not.toBeNull();
    expect(validate({ kind: "discard", arg: "x".repeat(501) })).not.toBeNull();
    expect(validate({ kind: "discard", arg: "é".repeat(251) })).not.toBeNull();
    expect(validate({ kind: "discard", arg: "x".repeat(500) })).toBeNull();
  });

  test("a command of the catalog with its argument is well formed", () => {
    for (const command of [
      { kind: "add", arg: null },
      { kind: "start", arg: null },
      { kind: "start", arg: "fast" },
      { kind: "approve", arg: "r-1" },
      { kind: "revise", arg: "do it" },
      { kind: "restart", arg: "plan" },
      { kind: "fix", arg: null },
      { kind: "review", arg: null },
      { kind: "improve", arg: null },
      { kind: "deploy", arg: "confirm" },
      { kind: "deploy-confirm", arg: null },
    ] satisfies Command[]) {
      expect(validate(command)).toBeNull();
    }
  });

  test("validate refuses revise above 16 KiB", () => {
    const text = "x".repeat(20_000);
    expect(validate({ kind: "revise", arg: text })).toBe("revise feedback is over 16 KiB");
    expect(parse(`/revise ${text}`)).toBeNull();
  });

  test("missing or wrong arguments are named", () => {
    expect(validate({ kind: "approve", arg: null })).toBe("approve needs a selection id");
    expect(validate({ kind: "start", arg: "two words" })).toBe(
      "start takes at most one workflow name",
    );
    expect(validate({ kind: "restart", arg: "deploy" })).toBe("restart needs spec, plan or build");
    expect(validate({ kind: "revise", arg: null })).toBe("revise needs the feedback");
    expect(validate({ kind: "review", arg: "now" })).toBe("review takes no argument");
    expect(validate({ kind: "deploy", arg: "later" })).toBe("deploy takes no argument or confirm");
  });

  test("parse and validate agree", () => {
    for (const body of [
      "/add",
      "/start",
      "/start fast",
      "/approve a",
      "/revise x",
      "/restart spec",
      "/review",
      "/deploy confirm",
      "/deploy-confirm",
      "/fix note",
      "/improve better",
    ]) {
      const command = parse(body);
      expect(command).not.toBeNull();
      expect(validate(command as Command)).toBeNull();
    }
  });
});

const operators = new Set(["Alice"]);
const comment = (author = "alice", bot = false, updated = 1) => ({
  id: 1,
  author,
  author_is_bot: bot,
  body: "/stop",
  created_at: 1,
  updated_at: updated,
});
const ok = (value = comment(), permission = "write") =>
  authorize(value, { operators, permission, bot_login: "patrol[bot]" });

describe("authorize", () => {
  test("operator case insensitive", () => {
    expect(ok()).toBe(true);
    expect(ok(comment("ALICE"))).toBe(true);
  });

  test("rejects bot, self, edited and non-operator", () => {
    expect(ok(comment("alice", true))).toBe(false);
    expect(ok(comment("alice", false, 2))).toBe(false);
    expect(ok(comment("mallory"))).toBe(false);
    expect(
      authorize(comment("patrol[bot]"), {
        operators: new Set(["patrol[bot]"]),
        permission: "admin",
        bot_login: "patrol[bot]",
      }),
    ).toBe(false);
  });

  for (const [permission, want] of [
    ["admin", true],
    ["maintain", true],
    ["write", true],
    ["triage", false],
    ["read", false],
    ["none", false],
    ["", false],
  ] as const) {
    test(`permission ${permission || "empty"}`, () => expect(ok(comment(), permission)).toBe(want));
  }
});

describe("state rules and intents", () => {
  function exampleArg(kind: CommandKind): string | null {
    if (kind === "approve") return "r-1";
    if (kind === "revise") return "do it";
    if (kind === "restart") return "plan";
    return null;
  }

  const states: CardState[] = [
    "backlog",
    "running",
    "awaiting-approval",
    "blocked",
    "ready",
    "deploying",
    "done",
    "stopped",
    "discarded",
  ];

  test("a command is refused outside its allowed state and names the command", () => {
    const approve: Command = { kind: "approve", arg: "r-1" };
    expect(checkState(approve, "awaiting-approval")).toBeNull();
    expect(checkState(approve, "running")).toBe(
      "approve is not allowed in state running (allowed: awaiting-approval)",
    );
    expect(transition(approve, "running")).toBeNull();
    expect(transition(approve, "awaiting-approval")).toBe("running");
  });

  test("applyIntent validates syntax and state together", () => {
    const start = applyIntent({ kind: "start", arg: "fast" }, "backlog");
    expect(start).toEqual({
      ok: true,
      command: { kind: "start", arg: "fast" },
      from: "backlog",
      to: "running",
    });
    const badState = applyIntent({ kind: "start", arg: "fast" }, "done");
    expect(badState.ok).toBe(false);
    if (!badState.ok) expect(badState.reason).toContain("start is not allowed in state done");
    const badSyntax = applyIntent({ kind: "restart", arg: "deploy" }, "running");
    expect(badSyntax.ok).toBe(false);
    if (!badSyntax.ok) expect(badSyntax.reason).toBe("restart needs spec, plan or build");
  });

  test("the lifecycle maps every command to a deterministic next state", () => {
    const moves: Array<[CommandKind, CardState, CardState]> = [
      ["add", "backlog", "backlog"],
      ["start", "backlog", "running"],
      ["start", "stopped", "running"],
      ["approve", "awaiting-approval", "running"],
      ["retry", "blocked", "running"],
      ["revise", "blocked", "running"],
      ["restart", "ready", "running"],
      ["stop", "running", "stopped"],
      ["discard", "backlog", "discarded"],
      ["review", "ready", "ready"],
      ["review", "done", "done"],
      ["fix", "done", "running"],
      ["improve", "done", "running"],
      ["deploy", "done", "deploying"],
      ["deploy-confirm", "deploying", "done"],
    ];
    for (const [kind, from, to] of moves) {
      const command = { kind, arg: exampleArg(kind) } satisfies Command;
      expect(applyIntent(command, from)).toEqual({ ok: true, command, from, to });
    }
  });

  test("discarded cards accept no further commands", () => {
    for (const kind of [
      "start",
      "approve",
      "retry",
      "revise",
      "restart",
      "stop",
      "discard",
      "deploy",
    ] as const) {
      const command = { kind, arg: exampleArg(kind) } satisfies Command;
      const result = applyIntent(command, "discarded");
      expect(result.ok).toBe(false);
    }
    for (const state of states) {
      if (state === "backlog") continue;
      expect(applyIntent({ kind: "add", arg: null }, state).ok).toBe(false);
    }
  });
});
