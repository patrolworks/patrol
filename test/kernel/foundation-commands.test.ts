import { describe, expect, test } from "bun:test";
import * as commandModule from "../../packages/kernel/src/commands.ts";
import {
  applyIntent,
  authorize,
  CARD_COLUMNS,
  CARD_STATES,
  type CardCursor,
  type CardState,
  COLUMN_OF_STATE,
  type Command,
  type CommandKind,
  columnOf,
  isCardState,
  isStage,
  parse,
  validate,
  validateCardCursor,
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

  function commandOf(kind: CommandKind): Command {
    return { kind, arg: exampleArg(kind) };
  }

  function cursor(state: CardState, stage: CardCursor["stage"] = null): CardCursor {
    return { state, stage };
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

  test("the canonical state and column sets and their single map are exact", () => {
    expect([...CARD_STATES]).toEqual(states);
    expect(CARD_COLUMNS).toEqual([
      "backlog",
      "ready",
      "running",
      "review",
      "done",
      "blocked",
      "discarded",
    ]);
    expect(COLUMN_OF_STATE).toEqual({
      backlog: "backlog",
      ready: "ready",
      running: "running",
      "awaiting-approval": "review",
      blocked: "blocked",
      deploying: "running",
      stopped: "blocked",
      done: "done",
      discarded: "discarded",
    });
    for (const state of states) expect(columnOf(state)).toBe(COLUMN_OF_STATE[state]);
    expect(isCardState("running")).toBe(true);
    expect(isCardState("idle")).toBe(false);
    expect(isStage("spec-review")).toBe(true);
    expect(isStage("review")).toBe(false);
    expect(validateCardCursor({ state: "done", stage: "spec-review" })).toBeNull();
    expect(validateCardCursor({ state: "idle" as CardState, stage: null })).not.toBeNull();
    expect(validateCardCursor({ state: "done", stage: "review" as never })).not.toBeNull();
  });

  test("checkState and transition are internal and not exported", () => {
    expect("checkState" in commandModule).toBe(false);
    expect("transition" in commandModule).toBe(false);
  });

  test("a command is refused outside its allowed state and names the command", () => {
    const approve = commandOf("approve");
    const refused = applyIntent(approve, cursor("running", "spec"));
    expect(refused.ok).toBe(false);
    if (!refused.ok) {
      expect(refused.reason).toBe(
        "approve is not allowed in state running (allowed: awaiting-approval)",
      );
    }
    const accepted = applyIntent(approve, cursor("awaiting-approval", "spec"));
    expect(accepted).toEqual({
      ok: true,
      intent: approve,
      from: { state: "awaiting-approval", stage: "spec" },
      to: { state: "running", stage: "spec" },
    });
  });

  test("applyIntent validates syntax and state together", () => {
    const startIntent: Command = { kind: "start", arg: "fast" };
    const start = applyIntent(startIntent, cursor("backlog"));
    expect(start).toEqual({
      ok: true,
      intent: startIntent,
      from: { state: "backlog", stage: null },
      to: { state: "running", stage: null },
    });
    const badState = applyIntent(startIntent, cursor("done"));
    expect(badState.ok).toBe(false);
    if (!badState.ok) expect(badState.reason).toContain("start is not allowed in state done");
    const badSyntax = applyIntent({ kind: "restart", arg: "deploy" }, cursor("running"));
    expect(badSyntax.ok).toBe(false);
    if (!badSyntax.ok) expect(badSyntax.reason).toBe("restart needs spec, plan or build");
  });

  test("the lifecycle maps every command to its deterministic next state", () => {
    const moves: Array<[CommandKind, CardState, CardState]> = [
      ["add", "backlog", "backlog"],
      ["start", "backlog", "running"],
      ["start", "stopped", "running"],
      ["approve", "awaiting-approval", "running"],
      ["retry", "blocked", "running"],
      ["revise", "blocked", "running"],
      ["restart", "ready", "running"],
      ["stop", "backlog", "stopped"],
      ["stop", "ready", "stopped"],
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
      const command = commandOf(kind);
      expect(applyIntent(command, cursor(from, "spec-review"))).toEqual({
        ok: true,
        intent: command,
        from: { state: from, stage: "spec-review" },
        to: { state: to, stage: kind === "discard" ? null : "spec-review" },
      });
    }
  });

  test("only stop gained backlog and ready; every other command keeps its allowed states", () => {
    const allowed: Record<CommandKind, readonly CardState[]> = {
      add: ["backlog"],
      start: ["backlog", "stopped"],
      approve: ["awaiting-approval"],
      retry: ["blocked", "stopped"],
      revise: ["awaiting-approval", "blocked", "ready", "stopped"],
      restart: ["running", "awaiting-approval", "blocked", "ready", "stopped", "deploying"],
      stop: ["backlog", "ready", "running", "awaiting-approval", "blocked", "deploying"],
      discard: [
        "backlog",
        "running",
        "awaiting-approval",
        "blocked",
        "ready",
        "stopped",
        "deploying",
      ],
      review: ["ready", "done"],
      fix: ["ready", "done"],
      improve: ["backlog", "done"],
      deploy: ["done"],
      "deploy-confirm": ["deploying"],
    };
    for (const kind of Object.keys(allowed) as CommandKind[]) {
      const command = commandOf(kind);
      for (const state of states) {
        const result = applyIntent(command, cursor(state, "spec"));
        if (allowed[kind].includes(state)) {
          expect(result.ok, `${kind} in ${state}`).toBe(true);
        } else {
          expect(result.ok, `${kind} in ${state}`).toBe(false);
          if (!result.ok) {
            expect(result.reason).toBe(
              `${kind} is not allowed in state ${state} (allowed: ${allowed[kind].join(", ")})`,
            );
          }
        }
      }
    }
  });

  test("stop refuses done, stopped and discarded cards", () => {
    for (const state of ["done", "stopped", "discarded"] as const) {
      const result = applyIntent({ kind: "stop", arg: null }, cursor(state, "spec-review"));
      expect(result.ok).toBe(false);
    }
  });

  test("enter-stage only changes the stage of a running card", () => {
    const enter = { kind: "enter-stage", stage: "spec-review" } as const;
    expect(applyIntent(enter, cursor("running", "spec"))).toEqual({
      ok: true,
      intent: enter,
      from: { state: "running", stage: "spec" },
      to: { state: "running", stage: "spec-review" },
    });
    for (const state of states) {
      if (state === "running") continue;
      const result = applyIntent(enter, cursor(state, "spec"));
      expect(result.ok, state).toBe(false);
      if (!result.ok)
        expect(result.reason).toContain(`enter-stage is not allowed in state ${state}`);
    }
    const invalid = applyIntent(
      { kind: "enter-stage", stage: "review" as never },
      cursor("running", "spec"),
    );
    expect(invalid.ok).toBe(false);
  });

  test("finish-stage requires running with a non-null stage and preserves that stage", () => {
    for (const [outcome, state] of [
      ["done", "done"],
      ["blocked", "blocked"],
    ] as const) {
      const intent = { kind: "finish-stage", outcome } as const;
      expect(applyIntent(intent, cursor("running", "spec-review"))).toEqual({
        ok: true,
        intent,
        from: { state: "running", stage: "spec-review" },
        to: { state, stage: "spec-review" },
      });
    }
    const missingStage = applyIntent(
      { kind: "finish-stage", outcome: "done" },
      cursor("running", null),
    );
    expect(missingStage.ok).toBe(false);
    for (const state of states) {
      if (state === "running") continue;
      for (const outcome of ["done", "blocked"] as const) {
        const result = applyIntent({ kind: "finish-stage", outcome }, cursor(state, "spec-review"));
        expect(result.ok, `${state}/${outcome}`).toBe(false);
      }
    }
    const invalidOutcome = applyIntent(
      { kind: "finish-stage", outcome: "stopped" as never },
      cursor("running", "spec"),
    );
    expect(invalidOutcome.ok).toBe(false);
  });

  test("discarded cards accept no further commands and add only starts in backlog", () => {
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
      expect(applyIntent(commandOf(kind), cursor("discarded")).ok).toBe(false);
    }
    for (const state of states) {
      if (state === "backlog") continue;
      expect(applyIntent({ kind: "add", arg: null }, cursor(state)).ok).toBe(false);
    }
  });

  test("await-approval moves a staged running card to awaiting-approval preserving the stage", () => {
    const intent = { kind: "await-approval" } as const;
    expect(applyIntent(intent, cursor("running", "spec-review"))).toEqual({
      ok: true,
      intent,
      from: { state: "running", stage: "spec-review" },
      to: { state: "awaiting-approval", stage: "spec-review" },
    });
    const missingStage = applyIntent(intent, cursor("running", null));
    expect(missingStage.ok).toBe(false);
    for (const state of states) {
      if (state === "running") continue;
      const result = applyIntent(intent, cursor(state, "spec-review"));
      expect(result.ok, state).toBe(false);
      if (!result.ok)
        expect(result.reason).toContain(`await-approval is not allowed in state ${state}`);
    }
  });
});
